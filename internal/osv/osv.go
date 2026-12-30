// Package osv is a client for the OSV.dev vulnerability API — the secondary
// data source cvescan uses for language packages (pip, npm, gem, cargo, go
// install). OSV records vulnerabilities per package ecosystem, and its query
// API matches the installed version server-side, so a scan needs one request
// per package instead of the CPE-dictionary walk the NVD path does.
package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/abecher22/cvescan/internal/cache"
	"github.com/abecher22/cvescan/internal/util"
)

const (
	osvBaseURL = "https://api.osv.dev/v1"

	// OSV advisories are refreshed daily, like the NVD CVE feed.
	vulnTTL = 24 * time.Hour

	// maxPages caps the pagination of one query, so a runaway token loop
	// can never spin forever.
	maxPages = 20
)

// ---------------------------------------------------------------------------
// OSV API types
// ---------------------------------------------------------------------------

// Vuln is one OSV vulnerability record (an advisory from any of the OSV
// data sources — GitHub Advisory Database, PyPI, Go, Rust, RubyGems, …).
type Vuln struct {
	ID      string   `json:"id"`
	Aliases []string `json:"aliases,omitempty"`
	// Upstream lists the upstream advisories this record addresses — the CVEs
	// a distribution's record is about. A distro advisory can bundle several
	// upstream fixes, so it carries the CVEs here rather than as aliases.
	Upstream  []string `json:"upstream,omitempty"`
	Summary   string   `json:"summary,omitempty"`
	Details   string   `json:"details,omitempty"`
	Published string   `json:"published,omitempty"`
	Modified  string   `json:"modified,omitempty"`

	// Severity carries the CVSS vectors of the advisory. The score is the
	// vector string, not a number; ScoreInfo computes the base score.
	Severity []Severity `json:"severity,omitempty"`

	// Affected lists the packages and version ranges the advisory covers.
	Affected []Affected `json:"affected,omitempty"`

	References []Reference `json:"references,omitempty"`

	// DatabaseSpecific is the data source's own metadata (GitHub's
	// advisory database, for instance, carries a severity label there).
	DatabaseSpecific json.RawMessage `json:"database_specific,omitempty"`
}

// Severity is one CVSS rating of an advisory. Score holds the vector string
// ("CVSS:3.1/AV:N/AC:L/…"), for CVSS_V3 and CVSS_V4 types.
type Severity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// Affected is one package's portion of an advisory: the package it names,
// the version ranges covering it, and any explicitly listed versions.
type Affected struct {
	Package  AffectedPackage `json:"package"`
	Ranges   []Range         `json:"ranges,omitempty"`
	Versions []string        `json:"versions,omitempty"`
}

// AffectedPackage names the package an advisory affects.
type AffectedPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
	PURL      string `json:"purl,omitempty"`
}

// Range is a version range of an affected package: a sequence of boundary
// events. A range opens at an "introduced" event and closes at a "fixed"
// one; consecutive pairs describe the affected segments.
type Range struct {
	Type   string  `json:"type,omitempty"`
	Events []Event `json:"events,omitempty"`
}

// Event is one boundary of an affected version range.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// Reference is one URL the advisory cites.
type Reference struct {
	Type string `json:"type,omitempty"`
	URL  string `json:"url"`
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

// queryRequest is the body of a /v1/query call.
type queryRequest struct {
	Package packageRef `json:"package"`
	Version string     `json:"version,omitempty"`
	Page    string     `json:"page_token,omitempty"`
}

type packageRef struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type queryResponse struct {
	Vulns         []Vuln `json:"vulns"`
	NextPageToken string `json:"next_page_token,omitempty"`
}

// Client queries the OSV.dev API. Responses are cached on disk (like the
// NVD client's) so repeat scans need no requests.
type Client struct {
	http    *http.Client
	cache   *cache.Cache
	refresh bool
	// baseURL is the API root; tests point it at a local server.
	baseURL string
	// retryBase is the base delay of the transient-error backoff.
	retryBase time.Duration
}

// NewClient returns an OSV client. When refresh is true, cached responses
// are ignored and re-fetched.
func NewClient(refresh bool, timeout time.Duration) *Client {
	return &Client{
		http:      &http.Client{Timeout: timeout},
		cache:     cache.New(),
		refresh:   refresh,
		baseURL:   osvBaseURL,
		retryBase: 2 * time.Second,
	}
}

// Query returns every OSV advisory affecting package@version. OSV matches
// the version server-side, so the returned advisories all affect it; an
// empty version asks for every advisory of the package regardless of
// version.
func (c *Client) Query(ctx context.Context, ecosystem, name, version string) ([]Vuln, error) {
	var all []Vuln
	page := ""
	for p := 0; p < maxPages; p++ {
		req := queryRequest{
			Package: packageRef{Name: name, Ecosystem: ecosystem},
			Version: version,
			Page:    page,
		}
		body, err := c.get(ctx, "/query", req)
		if err != nil {
			return nil, err
		}
		var resp queryResponse
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("decoding OSV response: %w", err)
		}
		all = append(all, resp.Vulns...)
		if resp.NextPageToken == "" {
			break
		}
		page = resp.NextPageToken
	}
	return all, nil
}

// get performs a cached POST against the OSV API at the given path with
// retries. The cache key is the path and request body: the same request
// always hashes to the same entry.
func (c *Client) get(ctx context.Context, path string, req any) ([]byte, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	key := "POST " + c.baseURL + path + " " + string(body)

	if !c.refresh {
		if data, ok := c.cache.Get(key, vulnTTL); ok {
			return data, nil
		}
	}

	const maxAttempts = 4
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, strings.NewReader(string(body)))
		if err != nil {
			return nil, err
		}
		httpReq.Header.Set("Content-Type", "application/json")

		resp, err := c.http.Do(httpReq)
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
			c.cache.Set(key, data)
			return data, nil
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			// OSV asks for reasonable use and retries transient
			// hiccups; back off and try again.
			lastErr = fmt.Errorf("OSV transient error (HTTP %d)", resp.StatusCode)
			if serr := util.SleepCtx(ctx, c.backoff(attempt)); serr != nil {
				return nil, serr
			}
		default:
			return nil, fmt.Errorf("OSV returned HTTP %d: %s", resp.StatusCode, util.Truncate(string(data), 200))
		}
	}
	return nil, fmt.Errorf("OSV request failed after %d attempts: %w", maxAttempts, lastErr)
}

// backoff is the retry delay after a failed attempt: two base intervals
// apart, so transient hiccups clear without hammering the API.
func (c *Client) backoff(attempt int) time.Duration {
	return time.Duration(attempt+1) * c.retryBase
}
