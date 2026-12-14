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
