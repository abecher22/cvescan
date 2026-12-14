package nvd

// The per-product CVE store: the complete CVE list for one product, kept on
// disk so a repeat scan can refresh it incrementally. The store records when
// it was last fetched, which is the timestamp a later incremental fetch
// filters NVD by (lastModStartDate) — so a scan that runs days apart pulls
// only the CVEs NVD touched in between instead of the product's whole history.
//
// Entries are written through a unique temp file and an atomic rename, the
// same crash-safe pattern the response cache uses, so a reader never sees a
// partial entry.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// cveSet is the cached complete CVE list for one product, with the moment it
// was fetched. FetchedAt is the incremental fetch's lastModStartDate.
type cveSet struct {
	FetchedAt time.Time `json:"fetchedAt"`
	CVEs      []CVE     `json:"cves"`
}

// cveStore reads and writes per-product CVE sets under a directory.
type cveStore struct {
	dir string
}

// newCveStore returns a store rooted in the user's cache directory — the
// same root the response cache and scan history use — falling back to the
// system temporary directory when the cache directory cannot be resolved.
func newCveStore() *cveStore {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return newCveStoreAt(filepath.Join(dir, "cvescan", "cvestore"))
}

// newCveStoreAt returns a store rooted at dir, creating the directory when it
// is missing. A directory that cannot be created degrades the store to a
// no-op (get reports no entry, set drops the write); a scan still works.
func newCveStoreAt(dir string) *cveStore {
	_ = os.MkdirAll(dir, 0o755)
	return &cveStore{dir: dir}
}

// path returns the store file for productKey. The key is hashed so arbitrary
// product names map to safe filenames.
func (s *cveStore) path(productKey string) string {
	sum := sha256.Sum256([]byte(productKey))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:])+".json")
}

// get returns the stored CVE set for productKey. A missing, unreadable, or
// malformed entry reports false.
func (s *cveStore) get(productKey string) (cveSet, bool) {
	data, err := os.ReadFile(s.path(productKey))
	if err != nil {
		return cveSet{}, false
	}
	var set cveSet
	if err := json.Unmarshal(data, &set); err != nil {
		return cveSet{}, false
	}
	return set, true
}

// storeSeq makes store temp filenames unique, so concurrent writers that
// store the same key never write the same temp file.
var storeSeq atomic.Uint64

// set stores the CVE set for productKey atomically: the value is written to
// a unique temp file and renamed into place. A write that cannot be completed
// is dropped — the store is a cache, never a source of truth.
func (s *cveStore) set(productKey string, set cveSet) {
	data, err := json.Marshal(set)
	if err != nil {
		return
	}
	p := s.path(productKey)
	tmp := fmt.Sprintf("%s.%d.tmp", p, storeSeq.Add(1))
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		_ = os.Remove(tmp)
		return
	}
	_ = os.Rename(tmp, p)
}
