// Package history stores recent scan results on disk, so --diff and --load
// can compare against or reopen them ("last") without the user keeping
// track of saved files. Every fresh scan is saved; the directory holds a
// bounded number of the most recent results.
package history

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/abecher22/cvescan/internal/report"
)

// Keep is how many saved scans the history directory holds. Older entries
// are removed as new ones land, so the directory cannot grow without
// bound.
const Keep = 20

// Store reads and writes the scan history under a directory.
type Store struct {
	dir string
}

// New returns a Store in the user's cache directory — the same root the
// NVD response cache uses — falling back to the system temporary directory
// when the cache directory cannot be resolved.
func New() *Store {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return NewAt(filepath.Join(dir, "cvescan", "history"))
}

// NewAt returns a Store rooted at dir, for callers (tests) that keep the
// history somewhere other than the user's cache directory.
func NewAt(dir string) *Store {
	return &Store{dir: dir}
}

// Resolve maps the "last" shorthand to the most recent saved scan. Any
// other spec is a file path and is returned unchanged.
func (s *Store) Resolve(spec string) (string, error) {
	if spec != "last" {
		return spec, nil
	}
	return s.Last()
}

// Save writes result to a timestamped file in the history directory and
// returns its path. The entry is written in the --json format, so it loads
// back with report.Load and diffs like any saved result. Once Keep is
// exceeded, the oldest entries are removed.
//
// The entry is written through a temp file and renamed into place, so a
// crash mid-write can never leave a partial entry behind, and the name
// carries a nanosecond timestamp, so two scans finishing in the same
// second never overwrite each other.
func (s *Store) Save(result *report.Result) (string, error) {
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return "", fmt.Errorf("creating the history directory: %w", err)
	}
	name := "scan-" + time.Now().UTC().Format("2006-01-02T15-04-05.000000000Z") + ".json"
	path := filepath.Join(s.dir, name)
	tmp, err := os.CreateTemp(s.dir, "scan-*.tmp")
	if err != nil {
		return "", fmt.Errorf("writing %s: %w", path, err)
	}
	tmpName := tmp.Name()
	if err := report.WriteJSON(tmp, result, false); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("encoding the scan result: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("writing %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("writing %s: %w", path, err)
	}
	s.prune()
	return path, nil
}

// Last returns the path of the most recent saved scan. An empty history is
// an error, so "last" never silently resolves to nothing.
func (s *Store) Last() (string, error) {
	names, err := s.entries()
	if err != nil {
		return "", fmt.Errorf("no scan history yet (%s): %w", s.dir, err)
	}
	if len(names) == 0 {
		return "", fmt.Errorf("no scan history yet (%s is empty)", s.dir)
	}
	return filepath.Join(s.dir, names[len(names)-1]), nil
}

// entries lists the saved scan file names, oldest first. The timestamped
// names sort chronologically, so the order is the file names' own.
func (s *Store) entries() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

// prune removes every entry beyond the Keep most recent. A pruning failure
// is not worth failing a scan over: the history keeps working, just a
// little larger.
func (s *Store) prune() {
	names, err := s.entries()
	if err != nil || len(names) <= Keep {
		return
	}
	for _, name := range names[:len(names)-Keep] {
		_ = os.Remove(filepath.Join(s.dir, name))
	}
}
