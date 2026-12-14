package remediate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/abecher22/cvescan/internal/cache"
	"github.com/abecher22/cvescan/internal/report"
)

const cacheTTL = 7 * 24 * time.Hour

// Cache stores AI remediation suggestions on disk. It is a thin layer over
// the shared disk cache, so writes are atomic: a concurrent Set for the
// same key, or a crash mid-write, can never leave a partial entry.
type Cache struct {
	store *cache.Cache
}

// NewCache creates a cache under ~/Library/Caches/cvescan/remediate.
func NewCache() *Cache {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return &Cache{store: cache.NewAt(filepath.Join(dir, "cvescan", "remediate"))}
}

// NewCacheAt is like NewCache but uses an explicit directory (for tests).
func NewCacheAt(dir string) *Cache {
	return &Cache{store: cache.NewAt(dir)}
}

func cacheKey(provider string, f report.Finding) string {
	raw := provider + "|" + f.CVEID + "|" + f.App + "|" + f.AppVersion + "|" + f.AffectedRange
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// Get returns cached tips when present and fresh.
func (c *Cache) Get(provider string, f report.Finding) ([]string, bool) {
	if c == nil {
		return nil, false
	}
	data, ok := c.store.Get(cacheKey(provider, f), cacheTTL)
	if !ok {
		return nil, false
	}
	var tips []string
	if err := json.Unmarshal(data, &tips); err != nil || len(tips) == 0 {
		return nil, false
	}
	return tips, true
}

// Set writes tips to the cache.
func (c *Cache) Set(provider string, f report.Finding, tips []string) {
	if c == nil || len(tips) == 0 {
		return
	}
	data, err := json.Marshal(tips)
	if err != nil {
		return
	}
	c.store.Set(cacheKey(provider, f), data)
}
