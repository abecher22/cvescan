package intel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abecher22/cvescan/internal/cache"
)

const kevFixture = `{
  "title": "CISA Catalog of Known Exploited Vulnerabilities",
  "catalogVersion": "2026.12.11",
  "count": 2,
  "vulnerabilities": [
    {"cveID": "CVE-2021-44228", "dueDate": "2026-12-25"},
    {"cveID": "CVE-2014-0160", "dueDate": "2027-01-15"}
  ]
}`

// fullKevFixture carries every catalog field the triage pass reads.
const fullKevFixture = `{
  "title": "CISA Catalog of Known Exploited Vulnerabilities",
  "catalogVersion": "2026.12.11",
  "count": 1,
  "vulnerabilities": [
    {
      "cveID": "CVE-2021-44228",
      "vendorProject": "Apache",
      "product": "Log4j",
      "vulnerabilityName": "Apache Log4j2 Remote Code Execution",
      "dateAdded": "2021-12-10",
      "shortDescription": "Apache Log4j2 processes user-controlled input, allowing remote code execution.",
      "requiredAction": "Apply updates per vendor instructions.",
      "dueDate": "2026-12-25",
      "knownRansomwareCampaignUse": "Unknown"
    }
  ]
}`

func epssFixture(cves ...string) string {
	var b strings.Builder
	b.WriteString(`{"status":"OK","data":[`)
	for i, cve := range cves {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"cve":"%s","epss":"0.8700000","percentile":"0.9900000"}`, cve)
	}
	b.WriteString(`]}`)
	return b.String()
}

// newTestClient points a client at a local server with caching in a temp
// directory, so no case leaks state into another.
func newTestClient(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	c := NewClient(true, 5*time.Second)
	c.kevURL = srv.URL + "/kev"
	c.epssURL = srv.URL + "/epss"
	c.refresh = true // skip the shared disk cache
	c.retryBase = 10 * time.Millisecond
	c.cache = cache.NewAt(t.TempDir())
	return c
}

func TestLookupMergesKEVAndEPSS(t *testing.T) {
	var kevHits, epssHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			kevHits++
			_, _ = w.Write([]byte(kevFixture))
		case "/epss":
			epssHits++
			cves := strings.Split(r.URL.Query().Get("cve"), ",")
			_, _ = w.Write([]byte(epssFixture(cves...)))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	lookup := newTestClient(t, srv).Lookup(context.Background(),
		[]string{"CVE-2021-44228", "CVE-2020-9999"})

	if kevHits != 1 || epssHits != 1 {
		t.Fatalf("hits: kev=%d epss=%d, want 1 each", kevHits, epssHits)
	}
	// In the KEV catalog: flagged, with the catalog's due date.
	if e := lookup.ByCVE["CVE-2021-44228"]; !e.InKEV || e.KEVDueDate != "2026-12-25" || e.EPSS != 0.87 {
		t.Fatalf("CVE-2021-44228 = %+v, want KEV member due 2026-12-25 with EPSS 0.87", e)
	}
	// Not in the catalog: EPSS only.
	if e := lookup.ByCVE["CVE-2020-9999"]; e.InKEV || e.EPSS != 0.87 {
		t.Fatalf("CVE-2020-9999 = %+v, want EPSS-only enrichment", e)
	}
	if lookup.KEVErr != nil || lookup.EPSSErr != nil {
		t.Fatalf("errors = %v / %v, want none", lookup.KEVErr, lookup.EPSSErr)
	}
}

func TestLookupSkipsNonCVEIDs(t *testing.T) {
	// An OSV record without a CVE alias (a GHSA ID) names no catalog entry
	// and no EPSS score; asking for it would be noise.
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`{"vulnerabilities":[],"data":[]}`))
	}))
	defer srv.Close()

	lookup := newTestClient(t, srv).Lookup(context.Background(),
		[]string{"GHSA-36p3-wjhj-9498", ""})
	if hits != 0 {
		t.Fatalf("server hit %d times, want 0 for non-CVE IDs", hits)
	}
	if len(lookup.ByCVE) != 0 {
		t.Fatalf("ByCVE = %+v, want empty", lookup.ByCVE)
	}
}

func TestLookupBatchesEPSS(t *testing.T) {
	// 150 CVEs go out in batches of at most epssBatch (100): two requests,
	// the second naming the remaining 50.
	var batches []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			_, _ = w.Write([]byte(kevFixture))
		case "/epss":
			cves := strings.Split(r.URL.Query().Get("cve"), ",")
			batches = append(batches, len(cves))
			_, _ = w.Write([]byte(epssFixture(cves...)))
		}
	}))
	defer srv.Close()

	ids := make([]string, 150)
	for i := range ids {
		ids[i] = fmt.Sprintf("CVE-2020-%04d", i)
	}
	lookup := newTestClient(t, srv).Lookup(context.Background(), ids)

	if len(batches) != 2 || batches[0] != epssBatch || batches[1] != 50 {
		t.Fatalf("batches = %v, want [%d 50]", batches, epssBatch)
	}
	if len(lookup.ByCVE) != 150 {
		t.Fatalf("ByCVE = %d entries, want 150", len(lookup.ByCVE))
	}
}

func TestLookupKEVFailureLeavesEPSS(t *testing.T) {
	// A KEV fetch that keeps failing is reported; the EPSS scores still
	// apply.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/kev" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(epssFixture("CVE-2021-44228")))
	}))
	defer srv.Close()

	lookup := newTestClient(t, srv).Lookup(context.Background(),
		[]string{"CVE-2021-44228"})
	if lookup.KEVErr == nil {
		t.Fatal("expected a KEV error")
	}
	if lookup.EPSSErr != nil {
		t.Fatalf("EPSSErr = %v, want none", lookup.EPSSErr)
	}
	if e := lookup.ByCVE["CVE-2021-44228"]; e.InKEV || e.EPSS != 0.87 {
		t.Fatalf("enrichment = %+v, want EPSS-only", e)
	}
}

func TestLookupUsesCache(t *testing.T) {
	// With caching on, the second Lookup serves both sources from disk.
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/kev":
			_, _ = w.Write([]byte(kevFixture))
		case "/epss":
			_, _ = w.Write([]byte(epssFixture("CVE-2021-44228")))
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	c.refresh = false // the point of the test: exercise the cache
	c.cache = cache.NewAt(t.TempDir())
	ids := []string{"CVE-2021-44228"}
	c.Lookup(context.Background(), ids)
	first := hits
	c.Lookup(context.Background(), ids)
	if hits != first {
		t.Fatalf("server hit %d times after the first pass, want the cache to serve the second", hits)
	}
}

func TestCatalogParsesFullEntries(t *testing.T) {
	// The triage pass reads the whole catalog entry, not just the CVE ID
	// and due date; the enrichment lookup still works off the same fetch.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			_, _ = w.Write([]byte(fullKevFixture))
		case "/epss":
			_, _ = w.Write([]byte(epssFixture("CVE-2021-44228")))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	entries, err := c.Catalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	e := entries[0]
	if e.CVEID != "CVE-2021-44228" || e.VendorProject != "Apache" || e.Product != "Log4j" ||
		e.VulnName != "Apache Log4j2 Remote Code Execution" || e.DateAdded != "2021-12-10" ||
		e.DueDate != "2026-12-25" || e.RansomwareUse != "Unknown" {
		t.Fatalf("entry = %+v", e)
	}
	if e.Description == "" || e.RequiredAction == "" {
		t.Fatalf("entry = %+v, want description and required action", e)
	}

	lookup := c.Lookup(context.Background(), []string{"CVE-2021-44228"})
	if lookup.KEVErr != nil {
		t.Fatal(lookup.KEVErr)
	}
	if enc := lookup.ByCVE["CVE-2021-44228"]; !enc.InKEV || enc.KEVDueDate != "2026-12-25" {
		t.Fatalf("enrichment = %+v, want KEV membership with the due date", enc)
	}
}
