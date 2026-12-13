package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newTestClient points a client at a local server with caching disabled
// from stale state: a fresh cache directory per test keeps entries from
// leaking between cases.
func newTestClient(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	c := NewClient(false, 5*time.Second)
	c.baseURL = srv.URL
	c.refresh = true // skip the shared disk cache
	c.retryBase = 10 * time.Millisecond
	return c
}

func TestQueryDecodesAndMatchesRequest(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/query" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q", ct)
		}
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decoding request body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-x","aliases":["CVE-2024-1"],"summary":"s"}]}`))
	}))
	defer srv.Close()

	vulns, err := newTestClient(t, srv).Query(context.Background(), "PyPI", "requests", "2.28.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 || vulns[0].ID != "GHSA-x" {
		t.Fatalf("vulns = %+v", vulns)
	}
	pkg, _ := gotBody["package"].(map[string]any)
	if pkg["name"] != "requests" || pkg["ecosystem"] != "PyPI" {
		t.Fatalf("request package = %v", gotBody["package"])
	}
	if gotBody["version"] != "2.28.0" {
		t.Fatalf("request version = %v", gotBody["version"])
	}
}

func TestQueryFollowsPagination(t *testing.T) {
	var pages int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages++
		w.Header().Set("Content-Type", "application/json")
		if pages == 1 {
			_, _ = w.Write([]byte(`{"vulns":[{"id":"A"}],"next_page_token":"p2"}`))
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[{"id":"B"}]}`))
	}))
	defer srv.Close()

	vulns, err := newTestClient(t, srv).Query(context.Background(), "npm", "x", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 2 || vulns[0].ID != "A" || vulns[1].ID != "B" {
		t.Fatalf("vulns = %+v, want both pages", vulns)
	}
	if pages != 2 {
		t.Fatalf("pages = %d, want 2", pages)
	}
}

func TestQueryRetriesTransientErrors(t *testing.T) {
	var attempts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	}))
	defer srv.Close()

	vulns, err := newTestClient(t, srv).Query(context.Background(), "npm", "x", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 0 {
		t.Fatalf("vulns = %+v, want none", vulns)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
}

func TestQueryReportsPermanentErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":3,"message":"invalid ecosystem"}`))
	}))
	defer srv.Close()

	_, err := newTestClient(t, srv).Query(context.Background(), "nope", "x", "1.0.0")
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") {
		t.Fatalf("err = %v, want an HTTP 400 error", err)
	}
}

func TestQueryEmptyResponse(t *testing.T) {
	// OSV answers queries with no matches as an empty object.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	vulns, err := newTestClient(t, srv).Query(context.Background(), "npm", "nothing", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 0 {
		t.Fatalf("vulns = %+v, want none", vulns)
	}
}
