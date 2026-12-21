package nvd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/abecher22/cvescan/internal/cache"
	"github.com/abecher22/cvescan/internal/util"
	"github.com/abecher22/cvescan/internal/version"
)

const (
	nvdBaseURL = "https://services.nvd.nist.gov/rest/json"

	// The CPE dictionary changes slowly; CVE data is refreshed daily.
	cpeTTL = 30 * 24 * time.Hour
	cveTTL = 24 * time.Hour

	maxResultsPerPage = 2000

	// An incremental CVE fetch filters NVD by last-modified date. NVD
	// allows a date-range window of at most 120 consecutive days, so a
	// stored set older than this is re-fetched in full instead. The
	// ceiling here sits a day under NVD's limit to stay safely inside it.
	maxIncrementalAge = 119 * 24 * time.Hour
	// incrementalOverlap is subtracted from the stored fetch time when
	// computing an incremental window, so a CVE modified right at the
	// boundary is never missed. The merge de-duplicates, so re-fetching a
	// few CVEs is harmless.
	incrementalOverlap = 24 * time.Hour
	// dateRangeResultsPerPage is the page size for date-filtered queries.
	// NVD rejects (HTTP 404) requests that combine a date range with a
	// page size above 1000, so incremental fetches page at 1000.
	dateRangeResultsPerPage = 1000
)

// ParseCPE splits a CPE 2.3 formatted string into its core fields.
func ParseCPE(s string) (part, vendor, product, ver string, err error) {
	fields := strings.Split(s, ":")
	if len(fields) < 6 || fields[0] != "cpe" || fields[1] != "2.3" {
		return "", "", "", "", fmt.Errorf("malformed CPE string %q", s)
	}
	return fields[2], fields[3], fields[4], fields[5], nil
}

// ---------------------------------------------------------------------------
// NVD API response types
// ---------------------------------------------------------------------------

type cvePage struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE CVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type CVE struct {
	ID             string                  `json:"id"`
	Descriptions   []Text                  `json:"descriptions"`
	Metrics        map[string][]CVSSMetric `json:"metrics"`
	Configurations []Configuration         `json:"configurations"`
	References     []Reference             `json:"references"`
	Published      string                  `json:"published"`
	LastModified   string                  `json:"lastModified"`
}

type Text struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type CVSSMetric struct {
	Type     string `json:"type"`
	CVSSData struct {
		Version      string  `json:"version"`
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

type Configuration struct {
	Operator string `json:"operator,omitempty"`
	Negate   bool   `json:"negate,omitempty"`
	Nodes    []Node `json:"nodes"`
}

type Node struct {
	Operator string     `json:"operator"`
	Negate   bool       `json:"negate,omitempty"`
	CPEMatch []CPEMatch `json:"cpeMatch"`
	Nodes    []Node     `json:"nodes"`
}

type CPEMatch struct {
	// Vulnerable is a pointer because NVD omits the field on most entries;
	// an explicit false marks a configuration that is *not* vulnerable.
	Vulnerable            *bool  `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

type Reference struct {
	URL string `json:"url"`
}

type cpePage struct {
	TotalResults int          `json:"totalResults"`
	Products     []CPEProduct `json:"products"`
}

type CPEProduct struct {
	CPE CPEItem `json:"cpe"`
}

type CPEItem struct {
	CPEName    string     `json:"cpeName"`
	Deprecated bool       `json:"deprecated"`
	Titles     []CPETitle `json:"titles"`
}

type CPETitle struct {
	Title string `json:"title"`
	Lang  string `json:"lang"`
}

// ---------------------------------------------------------------------------
// Rate limiter (token bucket matching NVD's published limits)
// ---------------------------------------------------------------------------

// rateLimiter implements NVD's request limits: 5 requests per rolling 30
// seconds without an API key, 50 per 30 seconds with one.
type rateLimiter struct {
	mu     sync.Mutex
	burst  float64
	rate   float64 // tokens per second
	tokens float64
	last   time.Time
}

func newRateLimiter(hasKey bool) *rateLimiter {
	burst := 5.0
	if hasKey {
		burst = 50.0
	}
	return &rateLimiter{
		burst:  burst,
		rate:   burst / 30.0,
		tokens: burst,
		last:   time.Now(),
	}
}

// wait blocks until a request token is available or ctx is cancelled.
func (l *rateLimiter) wait(ctx context.Context) error {
	for {
		l.mu.Lock()
		now := time.Now()
		l.tokens = math.Min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
		l.last = now
		if l.tokens >= 1 {
			l.tokens--
			l.mu.Unlock()
			return nil
		}
		need := time.Duration((1 - l.tokens) / l.rate * float64(time.Second))
		l.mu.Unlock()
		if err := util.SleepCtx(ctx, need); err != nil {
			return err
		}
	}
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

type Client struct {
	http    *http.Client
	apiKey  string
	cache   *cache.Cache
	refresh bool
	rl      *rateLimiter
	// cveStore keeps each product's complete CVE list on disk so a repeat
	// scan can refresh it incrementally instead of re-fetching everything.
	cveStore *cveStore
	// baseURL is the API root; tests point it at a local server.
	baseURL string
	// retryBase is the base delay of the transient-error backoff.
	retryBase time.Duration
	// limitWait is the pause after a rate-limit response (HTTP 403 or
	// 429): the API's window is 30 seconds, so the wait outlasts it.
	limitWait time.Duration
}

func NewClient(apiKey string, refresh bool, timeout time.Duration) *Client {
	return &Client{
		http:      &http.Client{Timeout: timeout},
		apiKey:    strings.TrimSpace(apiKey),
		cache:     cache.New(),
		refresh:   refresh,
		rl:        newRateLimiter(strings.TrimSpace(apiKey) != ""),
		cveStore:  newCveStore(),
		baseURL:   nvdBaseURL,
		retryBase: 10 * time.Second,
		limitWait: 35 * time.Second,
	}
}

// get performs a cached, rate-limited GET against the NVD API with retries.
func (c *Client) get(ctx context.Context, endpoint string, query url.Values, ttl time.Duration) ([]byte, error) {
	full := c.baseURL + endpoint + "?" + query.Encode()

	if !c.refresh {
		if data, ok := c.cache.Get(full, ttl); ok {
			return data, nil
		}
	}

	const maxAttempts = 6
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := c.rl.wait(ctx); err != nil {
			return nil, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, full, nil)
		if err != nil {
			return nil, err
		}
		if c.apiKey != "" {
			req.Header.Set("apiKey", c.apiKey)
		}

		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = err
			if serr := util.SleepCtx(ctx, c.backoff(attempt)); serr != nil {
				return nil, serr
			}
			continue
		}

		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 128<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}

		if resp.StatusCode == http.StatusOK {
			c.cache.Set(full, body)
			return body, nil
		}

		switch {
		case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
			lastErr = fmt.Errorf("NVD rate limit (HTTP %d)", resp.StatusCode)
			if c.apiKey != "" && attempt >= 2 {
				return nil, fmt.Errorf("%w — the API key may be invalid or revoked; check NVD_API_KEY", lastErr)
			}
			if serr := util.SleepCtx(ctx, c.limitWait); serr != nil {
				return nil, serr
			}
		case resp.StatusCode >= 500:
			lastErr = fmt.Errorf("NVD server error (HTTP %d)", resp.StatusCode)
			if serr := util.SleepCtx(ctx, c.backoff(attempt)); serr != nil {
				return nil, serr
			}
		default:
			return nil, fmt.Errorf("NVD returned HTTP %d: %s", resp.StatusCode, util.Truncate(string(body), 200))
		}
	}
	return nil, fmt.Errorf("NVD request failed after %d attempts: %w", maxAttempts, lastErr)
}

// backoff is the retry delay after a failed attempt: one more base interval
// each time, so transient hiccups clear without hammering the API.
func (c *Client) backoff(attempt int) time.Duration {
	return time.Duration(attempt+1) * c.retryBase
}

// Info is a resolved CPE product for an application name.
type Info struct {
	Part    string
	Vendor  string
	Product string
	CPEName string
	Title   string
}

// ResolveCPE searches the NVD CPE dictionary for an application name and
// returns the best-matching product, or nil when nothing plausible exists.
// installedVersion (may be empty) is used to disambiguate between products
// that share a title but live on different version tracks — e.g. Docker
// Engine (18.x) versus Docker Desktop (4.x).
func (c *Client) ResolveCPE(ctx context.Context, appName, installedVersion string) (*Info, error) {
	var products []CPEProduct
	startIndex := 0
	for {
		q := url.Values{}
		q.Set("keywordSearch", appName)
		q.Set("resultsPerPage", strconv.Itoa(maxResultsPerPage))
		if startIndex > 0 {
			q.Set("startIndex", strconv.Itoa(startIndex))
		}
		body, err := c.get(ctx, "/cpes/2.0", q, cpeTTL)
		if err != nil {
			return nil, err
		}
		var page cpePage
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("decoding NVD CPE response: %w", err)
		}
		products = append(products, page.Products...)
		if len(page.Products) == 0 || len(products) >= page.TotalResults || startIndex > 20000 {
			break
		}
		startIndex += len(page.Products)
	}

	best := PickBestCPE(products, appName, installedVersion)
	if best == nil {
		return nil, nil
	}
	return best, nil
}

// FetchCVEsForProduct returns every CVE whose configuration references the
// given product (any version). Version filtering happens locally.
//
// The product's complete CVE list is cached on disk. A repeat scan inside
// cveTTL is served from that cache without an API call. Past it, when the
// stored set is young enough to fit inside NVD's 120-day date-range window,
// the scan fetches only the CVEs NVD has modified since the store was last
// written and merges them into the stored set; an older (or missing) set is
// re-fetched in full. --refresh always re-fetches the full list.
func (c *Client) FetchCVEsForProduct(ctx context.Context, part, vendor, product string) ([]CVE, error) {
	key := productKey(part, vendor, product)
	if c.cveStore != nil && !c.refresh {
		if cached, ok := c.cveStore.get(key); ok {
			if time.Since(cached.FetchedAt) < cveTTL {
				return cached.CVEs, nil
			}
			if start, end, ok := incrementalWindow(cached.FetchedAt); ok {
				updated, err := c.fetchCVEPages(ctx, part, vendor, product, start, end)
				if err != nil {
					return nil, err
				}
				merged := mergeCVEs(cached.CVEs, updated)
				c.cveStore.set(key, cveSet{FetchedAt: time.Now().UTC(), CVEs: merged})
				return merged, nil
			}
			// The stored set is older than NVD's date-range window: fall
			// through and re-fetch the full list.
		}
	}
	cves, err := c.fetchCVEPages(ctx, part, vendor, product, time.Time{}, time.Time{})
	if err != nil {
		return nil, err
	}
	if c.cveStore != nil {
		c.cveStore.set(key, cveSet{FetchedAt: time.Now().UTC(), CVEs: cves})
	}
	return cves, nil
}

// fetchCVEPages pages through the NVD CVE API for one product. When start and
// end are both set, the query is narrowed to CVEs last modified inside that
// window (an incremental fetch, paged at the smaller date-range size); with
// zero times it fetches every CVE referencing the product.
func (c *Client) fetchCVEPages(ctx context.Context, part, vendor, product string, start, end time.Time) ([]CVE, error) {
	match := fmt.Sprintf("cpe:2.3:%s:%s:%s:*:*:*:*:*:*:*:*", part, vendor, product)
	windowed := !start.IsZero() && !end.IsZero()
	perPage := maxResultsPerPage
	if windowed {
		perPage = dateRangeResultsPerPage
	}
	var all []CVE
	startIndex := 0
	for {
		q := url.Values{}
		q.Set("virtualMatchString", match)
		q.Set("resultsPerPage", strconv.Itoa(perPage))
		if windowed {
			q.Set("lastModStartDate", start.UTC().Format(time.RFC3339))
			q.Set("lastModEndDate", end.UTC().Format(time.RFC3339))
		}
		if startIndex > 0 {
			q.Set("startIndex", strconv.Itoa(startIndex))
		}
		body, err := c.get(ctx, "/cves/2.0", q, cveTTL)
		if err != nil {
			return nil, err
		}
		var page cvePage
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("decoding NVD CVE response: %w", err)
		}
		for _, v := range page.Vulnerabilities {
			all = append(all, v.CVE)
		}
		if len(page.Vulnerabilities) == 0 || len(all) >= page.TotalResults || startIndex > 40000 {
			break
		}
		startIndex += len(page.Vulnerabilities)
	}
	return all, nil
}

// productKey identifies a product in the CVE store by its CPE part, vendor,
// and product.
func productKey(part, vendor, product string) string {
	return part + ":" + vendor + ":" + product
}

// incrementalWindow computes the date-range window for refreshing a set last
// written at fetchedAt. It reports ok=false when the window would exceed
// NVD's 120-day limit (the caller re-fetches the full list instead) or when
// fetchedAt is unusable — zero, or clock-skewed to the future.
func incrementalWindow(fetchedAt time.Time) (start, end time.Time, ok bool) {
	if fetchedAt.IsZero() {
		return time.Time{}, time.Time{}, false
	}
	end = time.Now().UTC()
	start = fetchedAt.Add(-incrementalOverlap)
	if end.Sub(start) > maxIncrementalAge || !start.Before(end) {
		return time.Time{}, time.Time{}, false
	}
	return start, end, true
}

// mergeCVEs folds an incremental fetch's results into the stored set. The two
// are combined by CVE ID, keeping the record with the more recent
// lastModified: a CVE NVD has revised since the store was written is replaced
// by the newer data, and everything else carries over untouched.
func mergeCVEs(stored, updated []CVE) []CVE {
	byID := make(map[string]CVE, len(stored))
	var order []string
	for _, cve := range stored {
		if _, ok := byID[cve.ID]; !ok {
			order = append(order, cve.ID)
		}
		byID[cve.ID] = cve
	}
	for _, cve := range updated {
		if cur, ok := byID[cve.ID]; ok {
			// Keep the newer record; an unparseable timestamp sorts as
			// oldest, so a freshly fetched record wins a tie.
			if !cveModified(cur).After(cveModified(cve)) {
				byID[cve.ID] = cve
			}
			continue
		}
		order = append(order, cve.ID)
		byID[cve.ID] = cve
	}
	merged := make([]CVE, 0, len(order))
	for _, id := range order {
		merged = append(merged, byID[id])
	}
	return merged
}

// cveModifiedLayouts are the ISO-8601 shapes NVD has been seen to use for a
// CVE's lastModified field.
var cveModifiedLayouts = []string{
	time.RFC3339,
	"2006-01-02T15:04:05.000Z07:00",
	"2006-01-02T15:04:05.000",
	"2006-01-02T15:04:05",
}

// cveModified parses a CVE's lastModified timestamp. It returns the zero time
// when the field is absent or unparseable, which sorts as oldest.
func cveModified(cve CVE) time.Time {
	for _, layout := range cveModifiedLayouts {
		if t, err := time.Parse(layout, strings.TrimSpace(cve.LastModified)); err == nil {
			return t
		}
	}
	return time.Time{}
}

// cpeGroup aggregates dictionary entries that share one CPE product
// (part:vendor:product). Title matching is scored per entry and kept at the
// group's best; the version family is the set of all entry versions.
type cpeGroup struct {
	key        string // part:vendor:product
	titleScore int    // best title match score for the app name (0 = none)
	appPart    bool   // product has at least one application (part "a") entry
	versions   []string
	repTitle   string // title of the representative entry
	repVersion string // its version ("" when unknown)
	repCPEName string
}

// PickBestCPE chooses the CPE product whose title best matches appName.
//
// Scoring:
//   - title exactly equals the app name (after stripping a trailing
//     version): 4; title contains the name: 2; name contains title: 1
//   - +1 for products with application (part "a") entries over
//     OS/component-only products
//   - +5 when the installed version exists verbatim in the product's
//     dictionary versions, +3 when only its major component does. This is
//     what keeps Docker Desktop (4.x) from matching Docker Engine (18.x)
//     CVEs, and similar cross-version-track lookalikes.
//
// Ties are broken toward the shorter representative title ("Docker Desktop"
// over "Docker Desktop for Edge"), then by dictionary order. The returned
// info describes the winning product; its representative entry is the one
// matching the installed version exactly, else the highest version.
func PickBestCPE(products []CPEProduct, appName, installedVersion string) *Info {
	name := strings.ToLower(strings.TrimSpace(appName))
	if name == "" {
		return nil
	}

	groups := make(map[string]*cpeGroup)
	var order []*cpeGroup
	for i := range products {
		p := &products[i]
		if p.CPE.Deprecated {
			continue
		}
		key, cver, hasVersion := cpeFamilyInfo(p.CPE.CPEName)
		if key == "" {
			continue
		}
		g := groups[key]
		if g == nil {
			g = &cpeGroup{key: key}
			groups[key] = g
			order = append(order, g)
		}
		if strings.HasPrefix(p.CPE.CPEName, "cpe:2.3:a:") {
			g.appPart = true
		}
		if hasVersion {
			g.versions = append(g.versions, cver)
		}
		original := cpeTitleOf(*p)
		title := strings.ToLower(original)
		if title == "" {
			continue
		}
		if s := TitleMatchScore(title, name); s > g.titleScore {
			g.titleScore = s
		}
		if betterRep(g, title, cver, hasVersion, p.CPE.CPEName, installedVersion) {
			g.repTitle, g.repVersion, g.repCPEName = original, cverIfKnown(cver, hasVersion), p.CPE.CPEName
		}
	}

	var best *cpeGroup
	bestScore, bestTitleLen := 0, 1<<30
	for _, g := range order {
		score := g.titleScore
		if score == 0 {
			continue
		}
		if g.appPart {
			score++
		}
		switch familyBonus(g.versions, installedVersion) {
		case exact:
			score += 5
		case major:
			score += 3
		}
		if score > bestScore || (score == bestScore && len(g.repTitle) < bestTitleLen) {
			best, bestScore, bestTitleLen = g, score, len(g.repTitle)
		}
	}
	if best == nil {
		return nil
	}
	part, rest, _ := strings.Cut(best.key, ":")
	vendor, product, _ := strings.Cut(rest, ":")
	return &Info{
		Part:    part,
		Vendor:  vendor,
		Product: product,
		CPEName: best.repCPEName,
		Title:   best.repTitle,
	}
}

// foreignPlatforms are the platform markers (in a lowercased CPE title) that
// identify a product built for a specific platform. A product must not match
// one of these, even when the name lines up — e.g. the Warp terminal is not
// "Cloudflare WARP for Windows", and DuckDuckGo's Mac app is not the iOS
// browser. macOS markers ("for macos", "for mac", "for os x") are absent
// from this list on purpose.
var foreignPlatforms = []string{
	"windows", "iphone", "ipad", "ios", "android", "linux",
	"chrome os", "chromeos", "apple tv", "tvos", "watchos",
	"apple watch", "unix", "solaris", "freebsd", "hp-ux", "aix",
}

// hasForeignPlatformMarker reports whether a lowercased CPE title names a
// platform other than the one this binary runs on.
func hasForeignPlatformMarker(title string) bool {
	return titleHasForeignPlatform(title, runtime.GOOS)
}

// titleHasForeignPlatform reports whether a lowercased CPE title names a
// platform other than goos. The markers of the platform being scanned are
// home turf: on Linux a "for linux" title is not foreign.
func titleHasForeignPlatform(title, goos string) bool {
	for _, p := range foreignPlatforms {
		if goos == "linux" && p == "linux" {
			continue
		}
		if strings.Contains(title, "for "+p) {
			return true
		}
	}
	return false
}

// TitleMatchScore scores how well a (lowercased) CPE title matches the
// (lowercased) app name: 4 exact after stripping a trailing version,
// 2 the name's words appear consecutively in the title, 1 vice versa,
// 0 unrelated. Word-boundary matching keeps compounds like "Claude-Mem"
// from matching the app "Claude". A title for a foreign platform scores 0.
func TitleMatchScore(title, name string) int {
	if hasForeignPlatformMarker(title) {
		return 0
	}
	switch {
	case StripTrailingVersion(title) == name:
		return 4
	case containsWordSequence(title, name):
		return 2
	case containsWordSequence(name, title):
		return 1
	}
	return 0
}

// containsWordSequence reports whether the space-separated words of name
// appear consecutively among the words of title.
func containsWordSequence(title, name string) bool {
	tw := strings.Fields(title)
	nw := strings.Fields(name)
	if len(nw) == 0 || len(nw) > len(tw) {
		return false
	}
	for i := 0; i+len(nw) <= len(tw); i++ {
		match := true
		for j, w := range nw {
			if tw[i+j] != w {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// cpeFamilyInfo splits a CPE name into its product key and version
// component. hasVersion is false for wildcards ("-") and malformed names
// (which yield an empty key).
func cpeFamilyInfo(cpeName string) (key, version string, hasVersion bool) {
	part, vendor, product, cver, err := ParseCPE(cpeName)
	if err != nil {
		return "", "", false
	}
	key = part + ":" + vendor + ":" + product
	if cver == "" || cver == "*" || cver == "-" || cver == "NA" {
		return key, "", false
	}
	return key, cver, true
}

func cverIfKnown(cver string, hasVersion bool) string {
	if hasVersion {
		return cver
	}
	return ""
}

// betterRep reports whether a candidate entry should become the group's
// representative: an entry whose version equals the installed version wins,
// then the highest version, then any titled entry.
func betterRep(g *cpeGroup, title, cver string, hasVersion bool, cpeName, installed string) bool {
	if g.repTitle == "" {
		return true
	}
	if installed != "" && hasVersion {
		if version.Compare(cver, installed) == 0 {
			return g.repVersion == "" || version.Compare(g.repVersion, installed) != 0
		}
		if g.repVersion != "" && version.Compare(g.repVersion, installed) == 0 {
			return false
		}
	}
	if !hasVersion {
		return false // prefer versioned entries
	}
	if g.repVersion == "" {
		return true
	}
	return version.Compare(cver, g.repVersion) > 0
}

type familyMatch int

const (
	noMatch familyMatch = iota
	major
	exact
)

// familyBonus reports how strongly installedVersion belongs to the version
// family. An exact match wins over a major-component match regardless of
// dictionary order.
func familyBonus(versions []string, installedVersion string) familyMatch {
	if installedVersion == "" {
		return noMatch
	}
	installedMajor := strings.SplitN(installedVersion, ".", 2)[0]
	best := noMatch
	for _, v := range versions {
		if version.Compare(v, installedVersion) == 0 {
			return exact
		}
		if best == noMatch && strings.SplitN(v, ".", 2)[0] == installedMajor {
			best = major
		}
	}
	return best
}

func cpeTitleOf(p CPEProduct) string {
	title := ""
	for _, t := range p.CPE.Titles {
		if t.Lang == "en" {
			return t.Title
		}
		if title == "" {
			title = t.Title
		}
	}
	return title
}

// StripTrailingVersion removes version-like tokens from the end of a CPE
// title, e.g. "Google Chrome 120.0.6099.109" -> "Google Chrome".
func StripTrailingVersion(s string) string {
	fields := strings.Fields(s)
	for len(fields) > 0 && isVersionLike(fields[len(fields)-1]) {
		fields = fields[:len(fields)-1]
	}
	return strings.Join(fields, " ")
}

func isVersionLike(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || r == '.' || r == '-' || r == '+') {
			return false
		}
	}
	return true
}
