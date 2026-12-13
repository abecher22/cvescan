package nvd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cvescan/internal/version"
)

const (
	nvdBaseURL = "https://services.nvd.nist.gov/rest/json"

	// The CPE dictionary changes slowly; CVE data is refreshed daily.
	cpeTTL = 30 * 24 * time.Hour
	cveTTL = 24 * time.Hour

	maxResultsPerPage = 2000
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
	Nodes []Node `json:"nodes"`
}

type Node struct {
	Operator string     `json:"operator"`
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
		if err := sleepCtx(ctx, need); err != nil {
			return err
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ---------------------------------------------------------------------------
// Disk cache
// ---------------------------------------------------------------------------

// diskCache stores raw API responses keyed by their request URL. The file
// modification time doubles as the fetch timestamp.
type diskCache struct {
	dir string
}

func newDiskCache() *diskCache {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	dir = filepath.Join(dir, "cvescan")
	_ = os.MkdirAll(dir, 0o755)
	return &diskCache{dir: dir}
}

func (c *diskCache) path(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(c.dir, hex.EncodeToString(sum[:])+".json")
}

func (c *diskCache) get(key string, ttl time.Duration) ([]byte, bool) {
	p := c.path(key)
	info, err := os.Stat(p)
	if err != nil {
		return nil, false
	}
	if time.Since(info.ModTime()) > ttl {
		return nil, false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	return data, true
}

// cacheSeq makes cache temp filenames unique, so concurrent workers that
// fetch the same URL never write the same temp file.
var cacheSeq atomic.Uint64

func (c *diskCache) set(key string, data []byte) {
	p := c.path(key)
	tmp := fmt.Sprintf("%s.%d.tmp", p, cacheSeq.Add(1))
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		_ = os.Remove(tmp)
		return
	}
	_ = os.Rename(tmp, p)
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

type Client struct {
	http    *http.Client
	apiKey  string
	cache   *diskCache
	refresh bool
	rl      *rateLimiter
}

func NewClient(apiKey string, refresh bool, timeout time.Duration) *Client {
	return &Client{
		http:    &http.Client{Timeout: timeout},
		apiKey:  strings.TrimSpace(apiKey),
		cache:   newDiskCache(),
		refresh: refresh,
		rl:      newRateLimiter(strings.TrimSpace(apiKey) != ""),
	}
}

// get performs a cached, rate-limited GET against the NVD API with retries.
func (c *Client) get(ctx context.Context, endpoint string, query url.Values, ttl time.Duration) ([]byte, error) {
	full := nvdBaseURL + endpoint + "?" + query.Encode()

	if !c.refresh {
		if data, ok := c.cache.get(full, ttl); ok {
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
			if serr := sleepCtx(ctx, time.Duration(attempt+1)*10*time.Second); serr != nil {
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
			c.cache.set(full, body)
			return body, nil
		}

		switch {
		case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
			lastErr = fmt.Errorf("NVD rate limit (HTTP %d)", resp.StatusCode)
			if c.apiKey != "" && attempt >= 2 {
				return nil, fmt.Errorf("%w — the API key may be invalid or revoked; check NVD_API_KEY", lastErr)
			}
			if serr := sleepCtx(ctx, 35*time.Second); serr != nil {
				return nil, serr
			}
		case resp.StatusCode >= 500:
			lastErr = fmt.Errorf("NVD server error (HTTP %d)", resp.StatusCode)
			if serr := sleepCtx(ctx, time.Duration(attempt+1)*10*time.Second); serr != nil {
				return nil, serr
			}
		default:
			return nil, fmt.Errorf("NVD returned HTTP %d: %s", resp.StatusCode, truncate(string(body), 200))
		}
	}
	return nil, fmt.Errorf("NVD request failed after %d attempts: %w", maxAttempts, lastErr)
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
			return nil, fmt.Errorf("decoding NVD CPE response: %v", err)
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
func (c *Client) FetchCVEsForProduct(ctx context.Context, part, vendor, product string) ([]CVE, error) {
	match := fmt.Sprintf("cpe:2.3:%s:%s:%s:*:*:*:*:*:*:*:*", part, vendor, product)
	var all []CVE
	startIndex := 0
	for {
		q := url.Values{}
		q.Set("virtualMatchString", match)
		q.Set("resultsPerPage", strconv.Itoa(maxResultsPerPage))
		if startIndex > 0 {
			q.Set("startIndex", strconv.Itoa(startIndex))
		}
		body, err := c.get(ctx, "/cves/2.0", q, cveTTL)
		if err != nil {
			return nil, err
		}
		var page cvePage
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("decoding NVD CVE response: %v", err)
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

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
