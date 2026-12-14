package nvd

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCveStoreRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cvestore")
	s := newCveStoreAt(dir)
	key := productKey("a", "apple", "safari")
	want := cveSet{
		FetchedAt: time.Now().UTC().Truncate(time.Millisecond),
		CVEs:      []CVE{{ID: "CVE-2026-0001"}, {ID: "CVE-2026-0002"}},
	}
	s.set(key, want)

	got, ok := s.get(key)
	if !ok {
		t.Fatal("get reported no entry after set")
	}
	if !got.FetchedAt.Equal(want.FetchedAt) {
		t.Errorf("FetchedAt = %v, want %v", got.FetchedAt, want.FetchedAt)
	}
	if len(got.CVEs) != 2 || got.CVEs[0].ID != "CVE-2026-0001" || got.CVEs[1].ID != "CVE-2026-0002" {
		t.Errorf("CVEs = %+v, want the stored set", got.CVEs)
	}
}

func TestCveStoreMissingAndMalformed(t *testing.T) {
	s := newCveStoreAt(t.TempDir())
	// A key that was never stored reports no entry.
	if _, ok := s.get("a:b:c"); ok {
		t.Error("get reported an entry for a missing key")
	}
	// A malformed entry reports no entry rather than failing.
	if err := os.WriteFile(s.path("a:b:c"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.get("a:b:c"); ok {
		t.Error("get reported an entry for a malformed file")
	}
}

func TestProductKeyIsStable(t *testing.T) {
	if productKey("a", "apple", "safari") != "a:apple:safari" {
		t.Errorf("productKey = %q", productKey("a", "apple", "safari"))
	}
}
