package ack

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// at returns a path inside a fresh temp directory for the duration of the
// test.
func at(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "cvescan", FileName)
}

// writeFile creates the directory at needs and writes data to path.
func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadMissingFileIsEmpty(t *testing.T) {
	entries, err := LoadAt(at(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("entries = %+v, want none", entries)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := at(t)
	want := []Entry{
		{CVE: "CVE-2026-0001", App: "Safari", Reason: "not reachable here",
			Expires: "2027-01-01", Acknowledged: "2026-12-19T10:00:00Z"},
		{CVE: "CVE-2026-0002", Reason: "accepted risk"},
	}
	if err := SaveAt(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadAt(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("entries = %+v, want 2", got)
	}
	// SaveAt sorts by CVE, so the order is deterministic.
	if got[0].CVE != "CVE-2026-0001" || got[0].App != "Safari" ||
		got[0].Reason != "not reachable here" || got[0].Expires != "2027-01-01" ||
		got[0].Acknowledged != "2026-12-19T10:00:00Z" {
		t.Fatalf("first entry = %+v", got[0])
	}
	if got[1].CVE != "CVE-2026-0002" || got[1].App != "" ||
		got[1].Reason != "accepted risk" {
		t.Fatalf("second entry = %+v", got[1])
	}
}

func TestLoadMalformedIsError(t *testing.T) {
	path := at(t)
	writeFile(t, path, "not: [yaml")
	if _, err := LoadAt(path); err == nil {
		t.Fatal("malformed YAML should be an error")
	}
}

func TestLoadEntryWithoutCVEIsError(t *testing.T) {
	path := at(t)
	writeFile(t, path, "- app: Safari\n  reason: no CVE\n")
	_, err := LoadAt(path)
	if err == nil || !strings.Contains(err.Error(), "no CVE ID") {
		t.Fatalf("err = %v, want the missing-CVE error", err)
	}
}

func TestLoadInvalidExpiryIsError(t *testing.T) {
	path := at(t)
	writeFile(t, path, "- cve: CVE-2026-0001\n  expires: soon\n")
	_, err := LoadAt(path)
	if err == nil || !strings.Contains(err.Error(), "invalid expiry") {
		t.Fatalf("err = %v, want the invalid-expiry error", err)
	}
}

func TestAddStampsAndSaves(t *testing.T) {
	path := at(t)
	entries, err := AddAt(path, Entry{CVE: "CVE-2026-0001", App: "Safari", Reason: "why"})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want 1", entries)
	}
	if entries[0].Acknowledged == "" {
		t.Fatal("Add should stamp the acknowledgement time")
	}
	if _, err := time.Parse(time.RFC3339, entries[0].Acknowledged); err != nil {
		t.Fatalf("stamp %q is not RFC 3339: %v", entries[0].Acknowledged, err)
	}
	// The write landed on disk.
	onDisk, err := LoadAt(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(onDisk) != 1 || onDisk[0].CVE != "CVE-2026-0001" {
		t.Fatalf("on disk = %+v", onDisk)
	}
}

func TestAddRejectsEmptyCVE(t *testing.T) {
	if _, err := AddAt(at(t), Entry{App: "Safari"}); err == nil {
		t.Fatal("an entry without a CVE ID should be rejected")
	}
}

func TestAddReplacesSameCVEAndApp(t *testing.T) {
	path := at(t)
	if _, err := AddAt(path, Entry{CVE: "CVE-2026-0001", App: "Safari", Reason: "first"}); err != nil {
		t.Fatal(err)
	}
	entries, err := AddAt(path, Entry{CVE: "cve-2026-0001", App: "safari", Reason: "second"})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want the replacement only", entries)
	}
	if entries[0].Reason != "second" {
		t.Fatalf("reason = %q, want the new one", entries[0].Reason)
	}
}

func TestAddKeepsDifferentAppsApart(t *testing.T) {
	path := at(t)
	if _, err := AddAt(path, Entry{CVE: "CVE-2026-0001", App: "Safari"}); err != nil {
		t.Fatal(err)
	}
	entries, err := AddAt(path, Entry{CVE: "CVE-2026-0001", App: "Chrome"})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want both apps", entries)
	}
}

func TestRemoveDropsScopedAndGlobalEntries(t *testing.T) {
	path := at(t)
	if _, err := AddAt(path, Entry{CVE: "CVE-2026-0001", App: "Safari"}); err != nil {
		t.Fatal(err)
	}
	if _, err := AddAt(path, Entry{CVE: "CVE-2026-0001"}); err != nil {
		t.Fatal(err)
	}
	if _, err := AddAt(path, Entry{CVE: "CVE-2026-0002", App: "Chrome"}); err != nil {
		t.Fatal(err)
	}
	// Removing the Safari finding drops its scoped entry and the global
	// one that suppresses it, but leaves the other CVE alone.
	entries, removed, err := RemoveAt(path, "CVE-2026-0001", "Safari")
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatal("removal should report that something was removed")
	}
	if len(entries) != 1 || entries[0].CVE != "CVE-2026-0002" {
		t.Fatalf("entries = %+v, want the Chrome entry only", entries)
	}
}

func TestRemoveMissingIsNotAnError(t *testing.T) {
	path := at(t)
	if _, err := AddAt(path, Entry{CVE: "CVE-2026-0001", App: "Safari"}); err != nil {
		t.Fatal(err)
	}
	entries, removed, err := RemoveAt(path, "CVE-2026-9999", "Safari")
	if err != nil {
		t.Fatal(err)
	}
	if removed {
		t.Fatal("nothing matches, so nothing was removed")
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want the list untouched", entries)
	}
}

func TestMatchesScoping(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		entry Entry
		cve   string
		app   string
		want  bool
	}{
		{"exact", Entry{CVE: "CVE-2026-0001", App: "Safari"}, "CVE-2026-0001", "Safari", true},
		{"case-insensitive", Entry{CVE: "cve-2026-0001", App: "safari"}, "CVE-2026-0001", "Safari", true},
		{"global entry", Entry{CVE: "CVE-2026-0001"}, "CVE-2026-0001", "Chrome", true},
		{"wrong app", Entry{CVE: "CVE-2026-0001", App: "Safari"}, "CVE-2026-0001", "Chrome", false},
		{"wrong CVE", Entry{CVE: "CVE-2026-0001", App: "Safari"}, "CVE-2026-0002", "Safari", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.entry.Matches(c.cve, c.app, now); got != c.want {
				t.Fatalf("Matches = %v, want %v", got, c.want)
			}
		})
	}
}

func TestMatchesExpiry(t *testing.T) {
	e := Entry{CVE: "CVE-2026-0001", Expires: "2026-06-01"}
	before := time.Date(2026, 5, 31, 23, 59, 59, 0, time.UTC)
	on := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	after := time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC)
	if !e.Matches("CVE-2026-0001", "Safari", before) {
		t.Fatal("an unexpired entry should match before the expiry")
	}
	if e.Matches("CVE-2026-0001", "Safari", on) {
		t.Fatal("the entry should stop matching on its expiry date")
	}
	if e.Matches("CVE-2026-0001", "Safari", after) {
		t.Fatal("the entry should stop matching after its expiry")
	}
}

func TestParseExpiresAcceptsDateAndTimestamp(t *testing.T) {
	if _, err := parseExpires("2027-01-01"); err != nil {
		t.Fatal(err)
	}
	if _, err := parseExpires("2027-01-01T12:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := parseExpires("January"); err == nil {
		t.Fatal("a bare month should be rejected")
	}
}

func TestFindReturnsFirstMatch(t *testing.T) {
	entries := []Entry{
		{CVE: "CVE-2026-0001", App: "Safari", Reason: "scoped"},
		{CVE: "CVE-2026-0001", Reason: "global"},
	}
	e, ok := Find(entries, "CVE-2026-0001", "Safari")
	if !ok || e.Reason != "scoped" {
		t.Fatalf("Find = %+v (ok=%v), want the scoped entry", e, ok)
	}
	e, ok = Find(entries, "CVE-2026-0001", "Chrome")
	if !ok || e.Reason != "global" {
		t.Fatalf("Find = %+v (ok=%v), want the global entry", e, ok)
	}
	if _, ok := Find(entries, "CVE-2026-9999", "Chrome"); ok {
		t.Fatal("Find should not match an unknown CVE")
	}
}

func TestRemoveCVEDropsEveryScope(t *testing.T) {
	// RemoveCVE clears the CVE entirely, whatever its app scope, while
	// RemoveCVE's sibling Remove follows the rule that suppresses one
	// finding. The other CVEs stay.
	path := at(t)
	if _, err := AddAt(path, Entry{CVE: "CVE-2026-0001", App: "Safari"}); err != nil {
		t.Fatal(err)
	}
	if _, err := AddAt(path, Entry{CVE: "CVE-2026-0001"}); err != nil {
		t.Fatal(err)
	}
	if _, err := AddAt(path, Entry{CVE: "CVE-2026-0002", App: "Chrome"}); err != nil {
		t.Fatal(err)
	}
	entries, removed, err := RemoveCVEAt(path, "CVE-2026-0001")
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatal("removal should report that something was removed")
	}
	if len(entries) != 1 || entries[0].CVE != "CVE-2026-0002" {
		t.Fatalf("entries = %+v, want the other CVE only", entries)
	}
}

func TestRemoveCVEMissingIsNotAnError(t *testing.T) {
	path := at(t)
	if _, err := AddAt(path, Entry{CVE: "CVE-2026-0001", App: "Safari"}); err != nil {
		t.Fatal(err)
	}
	entries, removed, err := RemoveCVEAt(path, "CVE-2026-9999")
	if err != nil {
		t.Fatal(err)
	}
	if removed {
		t.Fatal("nothing matches, so nothing was removed")
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want the list untouched", entries)
	}
}

func TestAddRejectsInvalidExpiry(t *testing.T) {
	// The expiry is validated before the write, so a malformed one never
	// lands in a file the next load would reject.
	path := at(t)
	_, err := AddAt(path, Entry{CVE: "CVE-2026-0001", Expires: "soon"})
	if err == nil || !strings.Contains(err.Error(), "invalid expiry") {
		t.Fatalf("err = %v, want the invalid-expiry error", err)
	}
	// The file was not created.
	if _, err := LoadAt(path); err != nil && !os.IsNotExist(err) {
		t.Fatalf("load after the rejected write: %v", err)
	}
}

func TestIsExpired(t *testing.T) {
	e := Entry{CVE: "CVE-2026-0001", Expires: "2026-06-01"}
	before := time.Date(2026, 5, 31, 0, 0, 0, 0, time.UTC)
	on := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if e.IsExpired(before) {
		t.Fatal("an unexpired entry should not read as expired")
	}
	if !e.IsExpired(on) {
		t.Fatal("the entry should read as expired on its expiry date")
	}
	none := Entry{CVE: "CVE-2026-0001"}
	if none.IsExpired(on) {
		t.Fatal("an entry with no expiry never expires")
	}
}
