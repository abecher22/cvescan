package history

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abecher22/cvescan/internal/report"
)

func sampleResult() *report.Result {
	return &report.Result{
		ScanTime:    time.Now(),
		OSVersion:   "26.1",
		AppsScanned: 3,
		Findings: []report.Finding{
			{CVEID: "CVE-2026-0001", App: "Safari", AppVersion: "26.1", Severity: "HIGH", Score: 7.5},
		},
	}
}

// TestSaveAndLastRoundTrip checks a saved scan comes back out as the most
// recent entry, in a format report.Load understands.
func TestSaveAndLastRoundTrip(t *testing.T) {
	s := &Store{dir: t.TempDir()}

	if _, err := s.Last(); err == nil {
		t.Fatal("Last on an empty history should error")
	}
	if _, err := s.Resolve("last"); err == nil {
		t.Fatal(`Resolve("last") on an empty history should error`)
	}

	path, err := s.Save(sampleResult())
	if err != nil {
		t.Fatal(err)
	}
	last, err := s.Last()
	if err != nil || last != path {
		t.Fatalf("Last = %q, %v — want %q", last, err, path)
	}

	loaded, err := report.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Findings) != 1 || loaded.Findings[0].CVEID != "CVE-2026-0001" {
		t.Fatalf("loaded findings = %+v — want the saved finding", loaded.Findings)
	}
	if loaded.OSVersion != "26.1" || loaded.AppsScanned != 3 {
		t.Fatalf("loaded result = %+v — want the saved metadata", loaded)
	}
}

// TestResolvePassesPathsThrough checks only "last" is remapped; a file
// path is used as given.
func TestResolvePassesPathsThrough(t *testing.T) {
	s := &Store{dir: t.TempDir()}
	p, err := s.Resolve("/some/baseline.json")
	if err != nil || p != "/some/baseline.json" {
		t.Fatalf("Resolve = %q, %v — want the path unchanged", p, err)
	}
}

// TestSaveTwiceInSameSecond keeps both entries: the nanosecond timestamp in
// the name means two scans finishing close together never overwrite each
// other, and neither leaves a partial file behind.
func TestSaveTwiceKeepsBothEntries(t *testing.T) {
	s := &Store{dir: t.TempDir()}
	first, err := s.Save(sampleResult())
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Save(sampleResult())
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatalf("both saves wrote the same path: %s", first)
	}
	names, err := s.entries()
	if err != nil || len(names) != 2 {
		t.Fatalf("entries = %v, %v — want both saves", names, err)
	}
	// The last save is the most recent entry.
	last, err := s.Last()
	if err != nil || last != second {
		t.Fatalf("Last = %q, %v — want %q", last, err, second)
	}
	for _, p := range []string{first, second} {
		if _, err := report.Load(p); err != nil {
			t.Fatalf("saved entry %s does not load: %v", p, err)
		}
	}
	// No temp files are left behind.
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

// TestSavePrunesOldEntries checks the directory stays bounded: past Keep,
// the oldest entries are removed and the newest survives.
func TestSavePrunesOldEntries(t *testing.T) {
	dir := t.TempDir()
	// Seed older entries, one per day back from today — distinct
	// timestamped names, all older than the scan about to be saved.
	now := time.Now()
	for i := Keep + 3; i >= 1; i-- {
		name := "scan-" + now.AddDate(0, 0, -i).UTC().Format("2006-01-02T15-04-05Z") + ".json"
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	s := &Store{dir: dir}
	saved, err := s.Save(sampleResult())
	if err != nil {
		t.Fatal(err)
	}

	names, err := s.entries()
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != Keep {
		t.Fatalf("history holds %d entries, want %d", len(names), Keep)
	}
	last, err := s.Last()
	if err != nil || last != saved {
		t.Fatalf("Last = %q, %v — want %q", last, err, saved)
	}
	// The oldest seeded entry is gone.
	oldest := "scan-" + now.AddDate(0, 0, -(Keep+3)).UTC().Format("2006-01-02T15-04-05Z") + ".json"
	if _, err := os.Stat(filepath.Join(dir, oldest)); !os.IsNotExist(err) {
		t.Fatalf("the oldest entry (%s) should have been pruned", oldest)
	}
}
