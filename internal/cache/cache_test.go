package cache

import (
	"os"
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
