// Package intel enriches findings with exploit intelligence: membership in
// the CISA Known Exploited Vulnerabilities catalog and EPSS — FIRST.org's
// Exploit Prediction Scoring System — probabilities. A CVE in the KEV
// catalog is confirmed exploited in the wild; the EPSS score is the
// probability the CVE is exploited within 30 days.
//
// Both sources are free and public, and both are cached on disk like the
// NVD and OSV data. Enrichment is best-effort: a source that cannot be
// reached leaves its part of the overlay empty and reports the error — it
// never fails the scan.
package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/abecher22/cvescan/internal/cache"
	"github.com/abecher22/cvescan/internal/util"
)

const (
	// The CISA KEV catalog and the EPSS model both refresh daily.
	kevURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	epssURL = "https://api.first.org/data/v1/epss"

	intelTTL = 24 * time.Hour

	// epssBatch is how many CVE IDs one EPSS request names. The API caps
	// the cve parameter at 2000 characters including commas; a CVE ID plus
	// its comma is 18 bytes, so 100 stays comfortably inside the limit.
	epssBatch = 100
)

// Enrichment is the exploit-intelligence overlay for one CVE.
type Enrichment struct {
	// InKEV reports membership in the CISA Known Exploited Vulnerabilities
	// catalog: the vulnerability is confirmed exploited in the wild.
	InKEV bool
	// KEVDueDate is the catalog's remediation due date (YYYY-MM-DD), ""
	// when the CVE is not in the catalog.
	KEVDueDate string
	// EPSS is the probability (0-1) that the CVE is exploited in the wild
	// within 30 days, 0 when FIRST.org publishes no score for it.
	EPSS float64
}

// Lookup is the outcome of an enrichment pass: the overlay per CVE, plus
// the error of each source when one could not be fetched. A source that
// failed contributes nothing to ByCVE; the other source still applies.
type Lookup struct {
	ByCVE   map[string]Enrichment
	KEVErr  error
	EPSSErr error
}

// KEVEntry is one vulnerability in the CISA Known Exploited Vulnerabilities
// catalog. The triage pass matches catalog entries against the inventory by
// name, so the fields that identify the affected software matter most.
type KEVEntry struct {
	CVEID          string
	VendorProject  string
	Product        string
	VulnName       string
	Description    string
	RequiredAction string
	DateAdded      string
	DueDate        string
	RansomwareUse  string
}

// Client fetches the KEV catalog and EPSS scores, caching both on disk so
// repeat scans need no requests.
type Client struct {
	http      *http.Client
	cache     *cache.Cache
	refresh   bool
	kevURL    string
	epssURL   string
	retryBase time.Duration
}

// NewClient returns an intel client. When refresh is true, cached
// responses are ignored and re-fetched.
func NewClient(refresh bool, timeout time.Duration) *Client {
	return &Client{
		http:      &http.Client{Timeout: timeout},
		cache:     cache.New(),
		refresh:   refresh,
		kevURL:    kevURL,
		epssURL:   epssURL,
		retryBase: 2 * time.Second,
	}
}

// Lookup fetches the KEV catalog and the EPSS scores of the named CVEs and
// merges them into one overlay per CVE. It never fails the run: each source
// is independent, and a failure rides in the result. CVE IDs are fetched in
// batches of at most epssBatch; IDs outside the CVE namespace are skipped
// (neither catalog knows them).
func (c *Client) Lookup(ctx context.Context, cveIDs []string) Lookup {
	out := Lookup{ByCVE: make(map[string]Enrichment)}

	ids := make([]string, 0, len(cveIDs))
	seen := make(map[string]bool, len(cveIDs))
	for _, id := range cveIDs {
		if !strings.HasPrefix(id, "CVE-") || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return out
	}

	kev, kevErr := c.kev(ctx)
	if kevErr != nil {
		out.KEVErr = kevErr
	}
	// Only the requested CVEs ride along — the catalog itself is far
	// larger than any scan's finding set.
	for _, id := range ids {
		if due, ok := kev[id]; ok {
			out.ByCVE[id] = Enrichment{InKEV: true, KEVDueDate: due}
		}
	}

	epss, epssErr := c.epss(ctx, ids)
	if epssErr != nil {
		out.EPSSErr = epssErr
	}
	for id, score := range epss {
		e := out.ByCVE[id]
		e.EPSS = score
		out.ByCVE[id] = e
	}
	return out
}

// Catalog fetches the full CISA KEV catalog. The response is cached like
// every other fetch, so the triage pass and the enrichment step share a
// single request per day.
func (c *Client) Catalog(ctx context.Context) ([]KEVEntry, error) {
	body, err := c.get(ctx, c.kevURL)
	if err != nil {
		return nil, err
	}
	var catalog struct {
		Vulnerabilities []struct {
			CVEID          string `json:"cveID"`
			VendorProject  string `json:"vendorProject"`
			Product        string `json:"product"`
			VulnName       string `json:"vulnerabilityName"`
			Description    string `json:"shortDescription"`
			RequiredAction string `json:"requiredAction"`
			DateAdded      string `json:"dateAdded"`
			DueDate        string `json:"dueDate"`
			RansomwareUse  string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &catalog); err != nil {
		return nil, fmt.Errorf("decoding the KEV catalog: %w", err)
	}
	entries := make([]KEVEntry, 0, len(catalog.Vulnerabilities))
	for _, v := range catalog.Vulnerabilities {
		entries = append(entries, KEVEntry{
			CVEID:          v.CVEID,
			VendorProject:  v.VendorProject,
			Product:        v.Product,
			VulnName:       v.VulnName,
			Description:    v.Description,
			RequiredAction: v.RequiredAction,
			DateAdded:      v.DateAdded,
			DueDate:        v.DueDate,
			RansomwareUse:  v.RansomwareUse,
		})
	}
	return entries, nil
}

// kev fetches the CISA KEV catalog and maps each catalogued CVE ID to its
// remediation due date.
func (c *Client) kev(ctx context.Context) (map[string]string, error) {
	entries, err := c.Catalog(ctx)
	if err != nil {
		return nil, err
	}
	dues := make(map[string]string, len(entries))
	for _, e := range entries {
		if e.CVEID != "" {
			dues[e.CVEID] = e.DueDate
		}
	}
	return dues, nil
}

// epss fetches the EPSS scores of the named CVEs in batches. A failed batch
// is reported but does not discard the scores the other batches answered.
func (c *Client) epss(ctx context.Context, ids []string) (map[string]float64, error) {
	scores := make(map[string]float64)
	var lastErr error
	for i := 0; i < len(ids); i += epssBatch {
		end := min(i+epssBatch, len(ids))
		q := url.Values{}
		q.Set("cve", strings.Join(ids[i:end], ","))
		body, err := c.get(ctx, c.epssURL+"?"+q.Encode())
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break // the run is over; stop fetching batches
			}
			continue
		}
		var resp struct {
			Data []struct {
				CVE  string `json:"cve"`
				EPSS string `json:"epss"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			lastErr = fmt.Errorf("decoding the EPSS response: %w", err)
			continue
		}
		for _, d := range resp.Data {
			score, err := strconv.ParseFloat(d.EPSS, 64)
			if err != nil || d.CVE == "" {
				continue
			}
			scores[d.CVE] = score
		}
	}
	if lastErr != nil {
		return scores, lastErr
	}
	return scores, nil
}

// get performs a cached GET with retries. The cache key is the request URL.
func (c *Client) get(ctx context.Context, target string) ([]byte, error) {
	if !c.refresh {
		if data, ok := c.cache.Get("GET "+target, intelTTL); ok {
			return data, nil
		}
	}

	const maxAttempts = 3
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = err
			if serr := util.SleepCtx(ctx, c.backoff(attempt)); serr != nil {
				return nil, serr
			}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 128<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}

		switch {
		case resp.StatusCode == http.StatusOK:
			c.cache.Set("GET "+target, data)
			return data, nil
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			// Transient: back off and try again.
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			if serr := util.SleepCtx(ctx, c.backoff(attempt)); serr != nil {
				return nil, serr
			}
		default:
			return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, util.Truncate(string(data), 200))
		}
	}
	return nil, fmt.Errorf("request failed after %d attempts: %w", maxAttempts, lastErr)
}

// backoff is the retry delay after a failed attempt.
func (c *Client) backoff(attempt int) time.Duration {
	return time.Duration(attempt+1) * c.retryBase
}
