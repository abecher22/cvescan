package cache

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestCacheRoundTrip checks Set/Get through the real filesystem, with the
// cache directory pointed at a temp dir.
func TestCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	c := &Cache{dir: dir}

	if _, ok := c.Get("missing", time.Hour); ok {
		t.Fatal("Get on a missing key reported a hit")
	}
	c.Set("key", []byte("value"))
	data, ok := c.Get("key", time.Hour)
	if !ok || string(data) != "value" {
		t.Fatalf("Get = %q, %v — want the stored value", data, ok)
	}
	// The entry landed in the cache directory, not somewhere else.
	if _, err := os.Stat(c.path("key")); err != nil {
		t.Fatalf("cache file missing: %v", err)
	}
}

func TestCacheTTL(t *testing.T) {
	c := &Cache{dir: t.TempDir()}
	c.Set("key", []byte("value"))

	if _, ok := c.Get("key", time.Hour); !ok {
		t.Fatal("a fresh entry missed")
	}
	// Age the file past the TTL: backdate its modification time.
	p := c.path("key")
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(p, past, past); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get("key", time.Hour); ok {
		t.Fatal("a stale entry hit")
	}
	// …but with a generous TTL it is back.
	if _, ok := c.Get("key", 3*time.Hour); !ok {
		t.Fatal("the entry should be within a 3h TTL")
	}
}

func TestCacheAtomicOverwrite(t *testing.T) {
	c := &Cache{dir: t.TempDir()}
	c.Set("key", []byte("first"))
	c.Set("key", []byte("second"))
	data, ok := c.Get("key", time.Hour)
	if !ok || string(data) != "second" {
		t.Fatalf("Get = %q, %v — want the latest value", data, ok)
	}
	// No temp files are left behind.
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if len(e.Name()) > 5 && e.Name()[len(e.Name())-5:] == ".tmp" {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestCachePrune(t *testing.T) {
	c := &Cache{dir: t.TempDir()}
	c.Set("fresh", []byte("value"))
	c.Set("old", []byte("value"))
	// Backdate one entry past the pruning age.
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(c.path("old"), past, past); err != nil {
		t.Fatal(err)
	}

	if n := c.Prune(24 * time.Hour); n != 1 {
		t.Fatalf("Prune removed %d entries, want 1", n)
	}
	if _, ok := c.Get("old", 72*time.Hour); ok {
		t.Error("the aged entry survived pruning")
	}
	if _, ok := c.Get("fresh", time.Hour); !ok {
		t.Error("pruning removed a fresh entry")
	}
	// Subdirectories are left to their owners: pruning does not touch them.
	sub := filepath.Join(c.dir, "subdir")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	c.Prune(time.Nanosecond) // everything is "old" now
	if _, err := os.Stat(filepath.Join(sub, "file")); err != nil {
		t.Errorf("pruning removed a subdirectory's file: %v", err)
	}
}

func TestCacheClean(t *testing.T) {
	root := t.TempDir()
	// A response-cache file, a CVE store, a remediation cache, and the scan
	// history all live under the root.
	if err := os.WriteFile(filepath.Join(root, "response.json"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"cvestore", "remediate", "history"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dir, "entry"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if n := cleanAt(root); n != 3 {
		t.Fatalf("cleanAt removed %d entries, want 3 (response file + cvestore + remediate)", n)
	}
	if _, err := os.Stat(filepath.Join(root, "response.json")); !os.IsNotExist(err) {
		t.Error("the response-cache file survived cleaning")
	}
	if _, err := os.Stat(filepath.Join(root, "cvestore")); !os.IsNotExist(err) {
		t.Error("the CVE store survived cleaning")
	}
	if _, err := os.Stat(filepath.Join(root, "remediate")); !os.IsNotExist(err) {
		t.Error("the remediation cache survived cleaning")
	}
	// The scan history is a record, not cache: it stays.
	if _, err := os.Stat(filepath.Join(root, "history", "entry")); err != nil {
		t.Errorf("cleaning removed the scan history: %v", err)
	}
	// A missing root is not an error; it cleans nothing.
	if n := cleanAt(filepath.Join(root, "gone")); n != 0 {
		t.Errorf("cleanAt(missing) removed %d entries, want 0", n)
	}
}
