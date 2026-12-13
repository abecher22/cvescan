package remediate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/abecher22/cvescan/internal/report"
)

const cacheTTL = 7 * 24 * time.Hour

// Cache stores AI remediation suggestions on disk.
type Cache struct {
	dir string
}

// NewCache creates a cache under ~/Library/Caches/cvescan/remediate.
func NewCache() *Cache {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	dir = filepath.Join(dir, "cvescan", "remediate")
	_ = os.MkdirAll(dir, 0o755)
	return &Cache{dir: dir}
}

// NewCacheAt is like NewCache but uses an explicit directory (for tests).
func NewCacheAt(dir string) *Cache {
	_ = os.MkdirAll(dir, 0o755)
	return &Cache{dir: dir}
}

func cacheKey(provider string, f report.Finding) string {
	raw := provider + "|" + f.CVEID + "|" + f.App + "|" + f.AppVersion + "|" + f.AffectedRange
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (c *Cache) path(provider string, f report.Finding) string {
	return filepath.Join(c.dir, cacheKey(provider, f)+".json")
}

// Get returns cached tips when present and fresh.
func (c *Cache) Get(provider string, f report.Finding) ([]string, bool) {
	if c == nil {
		return nil, false
	}
	p := c.path(provider, f)
	info, err := os.Stat(p)
	if err != nil || time.Since(info.ModTime()) > cacheTTL {
		return nil, false
	}
	data, err := os.ReadFile(p)
	if err != nil {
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
	p := c.path(provider, f)
	tmp := p + ".tmp"
	if os.WriteFile(tmp, data, 0o644) != nil {
		return
	}
	_ = os.Rename(tmp, p)
}
