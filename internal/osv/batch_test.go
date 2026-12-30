package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// echoBatchHandler answers a /querybatch request by returning one result per
// query, each carrying the query's package name as a vulnerability ID. Tests
// use it to verify that QueryBatch's results align by index with its queries.
func echoBatchHandler(w http.ResponseWriter, r *http.Request) {
	var req batchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp := batchResponse{Results: make([]queryResponse, len(req.Queries))}
	for i, q := range req.Queries {
		resp.Results[i] = queryResponse{Vulns: []Vuln{{ID: q.Package.Name}}}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func TestQueryBatchDecodesAndMatchesRequest(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/querybatch" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q", ct)
		}
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decoding request body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-x","aliases":["CVE-2024-1"]}]},{"vulns":[]}]}`))
	}))
	defer srv.Close()

	queries := []PackageQuery{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.4"},
		{Ecosystem: "npm", Name: "clean-pkg", Version: "1.0.0"},
	}
	results, err := newTestClient(t, srv).QueryBatch(context.Background(), queries)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v, want 2", results)
	}
	if len(results[0]) != 1 || results[0][0].ID != "GHSA-x" {
		t.Fatalf("results[0] = %+v, want GHSA-x", results[0])
	}
	if len(results[0][0].Aliases) != 1 || results[0][0].Aliases[0] != "CVE-2024-1" {
		t.Fatalf("results[0][0].Aliases = %+v, want CVE-2024-1", results[0][0].Aliases)
	}
	if len(results[1]) != 0 {
		t.Fatalf("results[1] = %+v, want none", results[1])
	}

	queryList, ok := gotBody["queries"].([]any)
	if !ok || len(queryList) != 2 {
		t.Fatalf("queries = %v, want a list of 2", gotBody["queries"])
	}
	first, _ := queryList[0].(map[string]any)
	pkg, _ := first["package"].(map[string]any)
	if pkg["name"] != "lodash" || pkg["ecosystem"] != "npm" {
		t.Fatalf("request package = %v, want lodash/npm", first["package"])
	}
	if first["version"] != "4.17.4" {
		t.Fatalf("request version = %v, want 4.17.4", first["version"])
	}
}

func TestQueryBatchAlignsResultsByIndex(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(echoBatchHandler))
	defer srv.Close()

	queries := []PackageQuery{
		{Ecosystem: "npm", Name: "a", Version: "1.0.0"},
		{Ecosystem: "PyPI", Name: "b", Version: "2.0.0"},
		{Ecosystem: "Go", Name: "c", Version: "3.0.0"},
	}
	results, err := newTestClient(t, srv).QueryBatch(context.Background(), queries)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != len(queries) {
		t.Fatalf("results = %+v, want %d", results, len(queries))
	}
	for i, q := range queries {
		if len(results[i]) != 1 || results[i][0].ID != q.Name {
			t.Fatalf("results[%d] = %+v, want id %q", i, results[i], q.Name)
		}
	}
}

func TestQueryBatchChunksOverLimit(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		echoBatchHandler(w, r)
	}))
	defer srv.Close()

	queries := make([]PackageQuery, batchQueryLimit+500)
	for i := range queries {
		queries[i] = PackageQuery{Ecosystem: "npm", Name: fmt.Sprintf("pkg-%04d", i), Version: "1.0.0"}
	}
	results, err := newTestClient(t, srv).QueryBatch(context.Background(), queries)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("batch calls = %d, want 2", calls)
	}
	if len(results) != len(queries) {
		t.Fatalf("results = %d, want %d", len(results), len(queries))
	}
	for i, q := range queries {
		if len(results[i]) != 1 || results[i][0].ID != q.Name {
			t.Fatalf("results[%d] = %+v, want id %q", i, results[i], q.Name)
		}
	}
}

func TestQueryBatchFallsBackToPerPackage(t *testing.T) {
	// The batch endpoint answers with fewer results than queries, which is an
	// error; the client must fall back to one /query request per package so
	// the scan still completes.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/querybatch":
			_, _ = w.Write([]byte(`{"results":[]}`))
		case "/query":
			var req queryRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decoding request body: %v", err)
			}
			_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-` + req.Package.Name + `"}]}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	queries := []PackageQuery{
		{Ecosystem: "npm", Name: "a", Version: "1.0.0"},
		{Ecosystem: "npm", Name: "b", Version: "2.0.0"},
	}
	results, err := newTestClient(t, srv).QueryBatch(context.Background(), queries)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != len(queries) {
		t.Fatalf("results = %+v, want %d", results, len(queries))
	}
	for i, q := range queries {
		if len(results[i]) != 1 || results[i][0].ID != "GHSA-"+q.Name {
			t.Fatalf("results[%d] = %+v, want id GHSA-%s", i, results[i], q.Name)
		}
	}
}
