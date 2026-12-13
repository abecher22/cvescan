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

// New returns a Cache rooted at the user's cache directory, falling back to
// the system temporary directory when the cache directory cannot be
// resolved.
func New() *Cache {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return NewAt(filepath.Join(dir, "cvescan"))
}

// NewAt returns a Cache rooted at dir, creating the directory when it is
// missing.
func NewAt(dir string) *Cache {
	_ = os.MkdirAll(dir, 0o755)
	return &Cache{dir: dir}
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
