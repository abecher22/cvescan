package nvd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abecher22/cvescan/internal/cache"
)

// newTestClient points a client at a local server with caching in a temp
// directory and instant backoffs, so no case waits on real delays.
func newTestClient(t *testing.T, srv *httptest.Server, apiKey string) *Client {
	t.Helper()
	c := NewClient(apiKey, true, 5*time.Second)
	c.baseURL = srv.URL
	c.refresh = true // skip the shared disk cache
	c.retryBase = 10 * time.Millisecond
	c.limitWait = 10 * time.Millisecond
	c.cache = cache.NewAt(t.TempDir())
	c.cveStore = newCveStoreAt(t.TempDir())
	return c
}

const cvePageFixture = `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001"}}]}`

func TestFetchCVEsRetriesServerErrors(t *testing.T) {
	var attempts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(cvePageFixture))
	}))
	defer srv.Close()

	cves, err := newTestClient(t, srv, "").FetchCVEsForProduct(context.Background(), "a", "apple", "safari")
	if err != nil {
		t.Fatal(err)
	}
	if len(cves) != 1 || cves[0].ID != "CVE-2026-0001" {
		t.Fatalf("cves = %+v", cves)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
}

func TestFetchCVEsReportsPermanentErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"invalid virtualMatchString"}`))
	}))
	defer srv.Close()

	_, err := newTestClient(t, srv, "").FetchCVEsForProduct(context.Background(), "a", "apple", "safari")
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") {
		t.Fatalf("err = %v, want an HTTP 400 error", err)
	}
}

func TestFetchCVEsFollowsPagination(t *testing.T) {
	var startIndexes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startIndexes = append(startIndexes, r.URL.Query().Get("startIndex"))
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("startIndex") == "" {
			_, _ = w.Write([]byte(`{"totalResults":3,"vulnerabilities":[
				{"cve":{"id":"CVE-1"}},{"cve":{"id":"CVE-2"}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"totalResults":3,"vulnerabilities":[{"cve":{"id":"CVE-3"}}]}`))
	}))
	defer srv.Close()

	cves, err := newTestClient(t, srv, "").FetchCVEsForProduct(context.Background(), "a", "apple", "safari")
	if err != nil {
		t.Fatal(err)
	}
	if len(cves) != 3 {
		t.Fatalf("cves = %+v, want all 3 across the pages", cves)
	}
	if len(startIndexes) != 2 || startIndexes[0] != "" || startIndexes[1] != "2" {
		t.Fatalf("startIndexes = %v, want [\"\" \"2\"]", startIndexes)
	}
}

func TestFetchCVEsRetriesTransportErrors(t *testing.T) {
	// A server that is already closed: every attempt fails to connect,
	// and the client gives up after its tries.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close()

	// A key lifts the burst to 50, so six attempts never wait on tokens.
	c := newTestClient(t, srv, "test-key")
	_, err := c.FetchCVEsForProduct(context.Background(), "a", "apple", "safari")
	if err == nil || !strings.Contains(err.Error(), "failed after 6 attempts") {
		t.Fatalf("err = %v, want the exhausted-retries error", err)
	}
}

func TestResolveCPEFollowsPagination(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("startIndex") == "" {
			_, _ = w.Write([]byte(`{"totalResults":3,"products":[
				{"cpe":{"cpeName":"cpe:2.3:a:apple:safari:18.0:*:*:*:*:*:*:*:*",
					"titles":[{"title":"Apple Safari","lang":"en"}]}},
				{"cpe":{"cpeName":"cpe:2.3:a:google:chrome:120.0.6099.109:*:*:*:*:*:*:*:*",
					"titles":[{"title":"Google Chrome","lang":"en"}]}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"totalResults":3,"products":[
			{"cpe":{"cpeName":"cpe:2.3:a:mozilla:firefox:133.0:*:*:*:*:*:*:*:*",
				"titles":[{"title":"Mozilla Firefox","lang":"en"}]}}]}`))
	}))
	defer srv.Close()

	info, err := newTestClient(t, srv, "").ResolveCPE(context.Background(), "Safari", "18.0")
	if err != nil {
		t.Fatal(err)
	}
	if info == nil {
		t.Fatal("expected a resolved CPE")
	}
	if info.Vendor != "apple" || info.Product != "safari" {
		t.Fatalf("resolved %s/%s, want apple/safari", info.Vendor, info.Product)
	}
	if requests != 2 {
		t.Fatalf("requests = %d, want 2 pages", requests)
	}
}

func TestForbiddenWithKeyReportsInvalidKey(t *testing.T) {
	// A key that keeps coming back 403 is invalid or revoked: say so
	// instead of retrying for minutes.
	var attempts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if r.Header.Get("apiKey") != "test-key" {
			t.Errorf("apiKey header = %q", r.Header.Get("apiKey"))
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	_, err := newTestClient(t, srv, "test-key").FetchCVEsForProduct(context.Background(), "a", "apple", "safari")
	if err == nil || !strings.Contains(err.Error(), "may be invalid or revoked") {
		t.Fatalf("err = %v, want the invalid-key error", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3 (the keyed client gives up sooner)", attempts)
	}
}

func TestGetCachesResponses(t *testing.T) {
	// With caching on, a repeat fetch of the same product is served from
	// disk: the server sees one request, not two.
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(cvePageFixture))
	}))
	defer srv.Close()

	c := newTestClient(t, srv, "")
	c.refresh = false // the point of the test: exercise the cache
	ctx := context.Background()
	if _, err := c.FetchCVEsForProduct(ctx, "a", "apple", "safari"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.FetchCVEsForProduct(ctx, "a", "apple", "safari"); err != nil {
		t.Fatal(err)
	}
	if hits != 1 {
		t.Fatalf("server hit %d times, want the cache to serve the second fetch", hits)
	}
}

func TestRateLimiterWait(t *testing.T) {
	l := newRateLimiter(false) // burst 5, like the keyless API
	// The first burst of requests goes through without waiting.
	for range 5 {
		if err := l.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	// The sixth must wait for a token to refill: with a short deadline
	// the wait reports the context's error instead of sleeping for it.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := l.wait(ctx); err == nil {
		t.Fatal("the sixth request should wait for a token")
	}
	// A keyed limiter allows a much bigger burst.
	if l2 := newRateLimiter(true); l2.burst != 50 {
		t.Fatalf("keyed burst = %v, want 50", l2.burst)
	}
}

// ---------------------------------------------------------------------------
// incremental CVE fetching
// ---------------------------------------------------------------------------

func TestFetchCVEsServesFreshStoreWithoutAPI(t *testing.T) {
	// A store written moments ago is served without an API call at all.
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(cvePageFixture))
	}))
	defer srv.Close()

	c := newTestClient(t, srv, "")
	c.refresh = false
	c.cveStore.set(productKey("a", "apple", "safari"), cveSet{
		FetchedAt: time.Now().UTC(),
		CVEs:      []CVE{{ID: "CVE-CACHED"}},
	})

	cves, err := c.FetchCVEsForProduct(context.Background(), "a", "apple", "safari")
	if err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Fatalf("server hit %d times, want the fresh store to serve without one", hits)
	}
	if len(cves) != 1 || cves[0].ID != "CVE-CACHED" {
		t.Fatalf("cves = %+v, want the stored set", cves)
	}
}

func TestFetchCVEsIncrementalWhenStoreStale(t *testing.T) {
	// A store a couple of days old triggers a date-filtered fetch whose
	// results merge into the stored set: the revised CVE-1 is replaced by
	// the newer record and the new CVE-2 is added.
	var startDate, endDate string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		startDate, endDate = q.Get("lastModStartDate"), q.Get("lastModEndDate")
		_, _ = w.Write([]byte(`{"totalResults":2,"vulnerabilities":[
			{"cve":{"id":"CVE-1","lastModified":"2026-01-02T00:00:00Z"}},
			{"cve":{"id":"CVE-2","lastModified":"2026-01-03T00:00:00Z"}}]}`))
	}))
	defer srv.Close()

	c := newTestClient(t, srv, "")
	c.refresh = false
	c.cveStore.set(productKey("a", "apple", "safari"), cveSet{
		FetchedAt: time.Now().Add(-48 * time.Hour).UTC(),
		CVEs:      []CVE{{ID: "CVE-1", LastModified: "2026-01-01T00:00:00Z"}},
	})

	cves, err := c.FetchCVEsForProduct(context.Background(), "a", "apple", "safari")
	if err != nil {
		t.Fatal(err)
	}
	if startDate == "" || endDate == "" {
		t.Fatalf("incremental fetch sent no date range: start=%q end=%q", startDate, endDate)
	}
	if len(cves) != 2 {
		t.Fatalf("cves = %+v, want 2 after the merge", cves)
	}
	if cves[0].ID != "CVE-1" || cves[0].LastModified != "2026-01-02T00:00:00Z" {
		t.Errorf("CVE-1 = %+v, want the newer record", cves[0])
	}
	if cves[1].ID != "CVE-2" {
		t.Errorf("second finding = %+v, want CVE-2", cves[1])
	}
}

func TestFetchCVEsFullWhenStoreTooOld(t *testing.T) {
	// A store far beyond the 120-day window is re-fetched in full, with no
	// date filter on the request.
	var startDate string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startDate = r.URL.Query().Get("lastModStartDate")
		_, _ = w.Write([]byte(cvePageFixture))
	}))
	defer srv.Close()

	c := newTestClient(t, srv, "")
	c.refresh = false
	c.cveStore.set(productKey("a", "apple", "safari"), cveSet{
		FetchedAt: time.Now().Add(-200 * 24 * time.Hour).UTC(),
		CVEs:      []CVE{{ID: "CVE-STALE"}},
	})

	cves, err := c.FetchCVEsForProduct(context.Background(), "a", "apple", "safari")
	if err != nil {
		t.Fatal(err)
	}
	if startDate != "" {
		t.Errorf("a too-old store should trigger a full fetch, but lastModStartDate=%q", startDate)
	}
	if len(cves) != 1 || cves[0].ID != "CVE-2026-0001" {
		t.Fatalf("cves = %+v, want the full re-fetch", cves)
	}
}

func TestFetchCVEsRefreshIgnoresStore(t *testing.T) {
	// --refresh re-fetches the full list even when a fresh store exists.
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(cvePageFixture))
	}))
	defer srv.Close()

	c := newTestClient(t, srv, "") // refresh = true
	c.cveStore.set(productKey("a", "apple", "safari"), cveSet{
		FetchedAt: time.Now().UTC(),
		CVEs:      []CVE{{ID: "CVE-CACHED"}},
	})

	cves, err := c.FetchCVEsForProduct(context.Background(), "a", "apple", "safari")
	if err != nil {
		t.Fatal(err)
	}
	if hits != 1 {
		t.Fatalf("server hit %d times, want --refresh to re-fetch", hits)
	}
	if len(cves) != 1 || cves[0].ID != "CVE-2026-0001" {
		t.Fatalf("cves = %+v, want the re-fetched set", cves)
	}
}

func TestMergeCVEs(t *testing.T) {
	stored := []CVE{
		{ID: "CVE-1", LastModified: "2026-01-01T00:00:00Z"},
		{ID: "CVE-2", LastModified: "2026-01-01T00:00:00Z"},
	}
	updated := []CVE{
		{ID: "CVE-1", LastModified: "2026-02-01T00:00:00Z"}, // revised: newer wins
		{ID: "CVE-3", LastModified: "2026-02-01T00:00:00Z"}, // new: added
	}
	merged := mergeCVEs(stored, updated)
	if len(merged) != 3 {
		t.Fatalf("merged = %+v, want 3", merged)
	}
	byID := make(map[string]CVE, len(merged))
	for _, cve := range merged {
		byID[cve.ID] = cve
	}
	if byID["CVE-1"].LastModified != "2026-02-01T00:00:00Z" {
		t.Errorf("CVE-1 = %+v, want the newer record", byID["CVE-1"])
	}
	if byID["CVE-2"].ID == "" {
		t.Error("CVE-2 (untouched) went missing")
	}
	if byID["CVE-3"].ID == "" {
		t.Error("CVE-3 (new) went missing")
	}
}

func TestMergeCVEsKeepsNewerStoredRecord(t *testing.T) {
	// The stored record is newer than the fetched one: the stored one wins.
	stored := []CVE{{ID: "CVE-1", LastModified: "2026-03-01T00:00:00Z"}}
	updated := []CVE{{ID: "CVE-1", LastModified: "2026-01-01T00:00:00Z"}}
	merged := mergeCVEs(stored, updated)
	if len(merged) != 1 || merged[0].LastModified != "2026-03-01T00:00:00Z" {
		t.Fatalf("merged = %+v, want the stored (newer) record", merged)
	}
}

func TestIncrementalWindow(t *testing.T) {
	now := time.Now()
	if _, _, ok := incrementalWindow(now.Add(-48 * time.Hour)); !ok {
		t.Error("a two-day-old set should be incremental")
	}
	if _, _, ok := incrementalWindow(now.Add(-200 * 24 * time.Hour)); ok {
		t.Error("a set beyond the 120-day window should not be incremental")
	}
	if _, _, ok := incrementalWindow(time.Time{}); ok {
		t.Error("a zero fetch time should not be incremental")
	}
	// A fetch time more than the overlap into the future (clock skew) puts
	// the window start at or after now: not incremental.
	if _, _, ok := incrementalWindow(now.Add(48 * time.Hour)); ok {
		t.Error("a future fetch time (clock skew) should not be incremental")
	}
}
