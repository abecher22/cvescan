// Package cache provides a small disk-backed cache for HTTP responses.
// Values are stored under the user's cache directory, keyed by a hash of
// their request key; the file modification time doubles as the fetch
// timestamp, so Get can enforce a TTL.
package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// Cache stores values on disk under the user's cache directory, in a
// "cvescan" subdirectory. It is safe for concurrent use: writers publish
// through a unique temp file and an atomic rename.
type Cache struct {
	dir string
}

// Dir returns the cache directory cvescan keeps every cache under: the user's
// cache directory, in a "cvescan" subdirectory, falling back to the system
// temporary directory when the cache directory cannot be resolved.
func Dir() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "cvescan")
}

// New returns a Cache rooted at the user's cache directory, falling back to
// the system temporary directory when the cache directory cannot be
// resolved.
func New() *Cache {
	return NewAt(Dir())
}

// NewAt returns a Cache rooted at dir, creating the directory when it is
// missing.
func NewAt(dir string) *Cache {
	_ = os.MkdirAll(dir, 0o755)
	return &Cache{dir: dir}
}

// pruneMaxAge is the longest TTL a cached response lives for — the CPE
// dictionary's thirty days. A response older than this is stale for every
// consumer, so pruning at it bounds the cache without dropping anything a
// scan would still use.
const pruneMaxAge = 30 * 24 * time.Hour

// historyDir is the scan-history subdirectory of the cache root. Clean keeps
// it: saved scans are records the user may still diff or load, not
// regenerable cache.
const historyDir = "history"

// Prune removes the cache files older than maxAge and reports how many were
// removed. It walks the cache directory itself and not any subdirectory, so a
// store that owns a subdirectory prunes it on its own. Removal is
// best-effort: a file that cannot be read or removed is skipped.
func (c *Cache) Prune(maxAge time.Duration) int {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return 0
	}
	cutoff := time.Now().Add(-maxAge)
	removed := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) &&
			os.Remove(filepath.Join(c.dir, e.Name())) == nil {
			removed++
		}
	}
	return removed
}

// PruneStale removes the response-cache entries that have outlived the
// longest TTL cvescan caches responses under, bounding the cache directory's
// growth. It reports how many entries were removed.
func PruneStale() int {
	return New().Prune(pruneMaxAge)
}

// Clean removes every regenerable cache under the cache root — the
// response-cache files, the per-product CVE store, the remediation cache —
// and keeps the scan history. It reports how many entries were removed.
// Removal is best-effort.
func Clean() int {
	return cleanAt(Dir())
}

// cleanAt is Clean over an explicit root, so tests can drive it without
// touching the user's cache directory.
func cleanAt(root string) int {
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		if e.Name() == historyDir {
			continue
		}
		path := filepath.Join(root, e.Name())
		var err error
		if e.IsDir() {
			err = os.RemoveAll(path)
		} else {
			err = os.Remove(path)
		}
		if err == nil {
			removed++
		}
	}
	return removed
}

// path returns the cache file for key. The key is hashed so arbitrary
// request strings (URLs, query bodies) map to safe filenames.
func (c *Cache) path(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(c.dir, hex.EncodeToString(sum[:])+".json")
}

// Get returns the cached value for key when one exists and is no older than
// ttl. A missing, unreadable, or stale entry reports false.
func (c *Cache) Get(key string, ttl time.Duration) ([]byte, bool) {
	p := c.path(key)
	info, err := os.Stat(p)
	if err != nil {
		return nil, false
	}
	if time.Since(info.ModTime()) > ttl {
		return nil, false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	return data, true
}

// Delete removes the entry stored under key, reporting whether it existed.
// A missing or unreadable file reports false, so callers never need to
// distinguish "was not there" from "could not be removed".
func (c *Cache) Delete(key string) bool {
	return os.Remove(c.path(key)) == nil
}

// cacheSeq makes cache temp filenames unique, so concurrent writers that
// store the same key never write the same temp file.
var cacheSeq atomic.Uint64

// Set stores data under key, atomically: the value is written to a unique
// temp file and renamed into place, so a reader never sees a partial entry.
func (c *Cache) Set(key string, data []byte) {
	p := c.path(key)
	tmp := fmt.Sprintf("%s.%d.tmp", p, cacheSeq.Add(1))
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		_ = os.Remove(tmp)
		return
	}
	_ = os.Rename(tmp, p)
}
