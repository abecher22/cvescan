// Package ack stores the CVE acknowledgements: the findings the user has
// decided to accept. An acknowledged finding is suppressed from the risk
// score, the --fail-on gate, and the SARIF output, while staying visible in
// the table, the JSON, and the TUI — marked, never hidden.
//
// The list is a YAML file in the user's config directory (the same
// directory the config file lives in), so it survives --clean-cache like
// the scan history does, and it can be hand-edited: the TUI writes entries
// with the x key, and every field below is a plain YAML key.
package ack

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// FileName is the acknowledgement file name inside the config directory.
const FileName = "acknowledged.yaml"

// Entry is one acknowledgement: the CVE it covers, optionally scoped to one
// app, with the reason it was acknowledged and an optional expiry.
type Entry struct {
	// CVE is the CVE ID the entry acknowledges, matched case-insensitively.
	CVE string `yaml:"cve"`
	// App scopes the entry to one app (matched case-insensitively). Empty
	// acknowledges the CVE for every app.
	App string `yaml:"app,omitempty"`
	// Reason is the free-form note the acknowledgee recorded.
	Reason string `yaml:"reason,omitempty"`
	// Expires is an optional end date ("2006-01-02" or an RFC 3339
	// timestamp). Past it the entry stops acknowledging; the entry itself
	// stays in the file until the next edit replaces or removes it.
	Expires string `yaml:"expires,omitempty"`
	// Acknowledged is when the entry was written (RFC 3339, UTC).
	Acknowledged string `yaml:"acknowledged,omitempty"`
}

// DefaultPath returns the acknowledgement file location,
// <user config dir>/cvescan/acknowledged.yaml — the same directory the
// config file lives in.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolving the config directory: %w", err)
	}
	return filepath.Join(dir, "cvescan", FileName), nil
}

// Load reads the acknowledgement list at the default path. A missing file is
// an empty list, not an error; a malformed one is.
func Load() ([]Entry, error) {
	path, err := DefaultPath()
	if err != nil {
		return nil, err
	}
	return LoadAt(path)
}

// LoadAt reads and validates the acknowledgement list at path. A missing
// file is an empty list, not an error.
func LoadAt(path string) ([]Entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var entries []Entry
	if err := yaml.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	for i, e := range entries {
		if strings.TrimSpace(e.CVE) == "" {
			return nil, fmt.Errorf("%s: entry %d has no CVE ID", path, i+1)
		}
		if e.Expires != "" {
			if _, err := parseExpires(e.Expires); err != nil {
				return nil, fmt.Errorf("%s: entry %d: %w", path, i+1, err)
			}
		}
	}
	return entries, nil
}

// Save writes the list to the default path.
func Save(entries []Entry) error {
	path, err := DefaultPath()
	if err != nil {
		return err
	}
	return SaveAt(path, entries)
}

// SaveAt writes the list to path through a temp file and a rename, so a
// crash mid-write can never leave a partial list behind. Entries are sorted
// by CVE and app first, so the file stays readable after every edit.
func SaveAt(path string, entries []Entry) error {
	sorted := append([]Entry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if ai, bi := strings.ToLower(a.CVE), strings.ToLower(b.CVE); ai != bi {
			return ai < bi
		}
		return strings.ToLower(a.App) < strings.ToLower(b.App)
	})
	data, err := yaml.Marshal(sorted)
	if err != nil {
		return fmt.Errorf("encoding the acknowledgement list: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("creating the config directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+FileName+"-*")
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

// Add acknowledges a CVE at the default path: it stamps the entry with the
// current time, replaces any existing entry for the same CVE and app, and
// writes the list back. It returns the updated list.
func Add(e Entry) ([]Entry, error) {
	path, err := DefaultPath()
	if err != nil {
		return nil, err
	}
	return AddAt(path, e)
}

// AddAt acknowledges a CVE at path; see Add.
func AddAt(path string, e Entry) ([]Entry, error) {
	entries, err := LoadAt(path)
	if err != nil {
		return nil, err
	}
	e.CVE = strings.TrimSpace(e.CVE)
	e.App = strings.TrimSpace(e.App)
	if e.CVE == "" {
		return nil, fmt.Errorf("acknowledging: no CVE ID given")
	}
	if strings.TrimSpace(e.Expires) != "" {
		// The expiry is validated before the write, so a malformed one
		// never lands in a file the next load would reject.
		if _, err := parseExpires(e.Expires); err != nil {
			return nil, err
		}
	}
	if e.Acknowledged == "" {
		e.Acknowledged = time.Now().UTC().Format(time.RFC3339)
	}
	replaced := false
	for i := range entries {
		if strings.EqualFold(entries[i].CVE, e.CVE) &&
			strings.EqualFold(entries[i].App, e.App) {
			entries[i] = e
			replaced = true
			break
		}
	}
	if !replaced {
		entries = append(entries, e)
	}
	if err := SaveAt(path, entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// Remove drops every entry acknowledging the CVE for the app at the default
// path — the entries that suppress the finding, whether scoped to the app or
// written for every app — and returns the updated list and whether anything
// was removed.
func Remove(cveID, app string) ([]Entry, bool, error) {
	path, err := DefaultPath()
	if err != nil {
		return nil, false, err
	}
	return RemoveAt(path, cveID, app)
}

// RemoveAt drops the entries acknowledging the CVE for the app at path; see
// Remove. An entry suppresses the finding when its CVE matches and its app
// is empty or matches, so removal follows the same rule.
func RemoveAt(path, cveID, app string) ([]Entry, bool, error) {
	entries, err := LoadAt(path)
	if err != nil {
		return nil, false, err
	}
	kept := make([]Entry, 0, len(entries))
	removed := false
	for _, e := range entries {
		if matchesScope(e, cveID, app) {
			removed = true
			continue
		}
		kept = append(kept, e)
	}
	if !removed {
		return entries, false, nil
	}
	if err := SaveAt(path, kept); err != nil {
		return nil, false, err
	}
	return kept, true, nil
}

// RemoveCVE drops every entry acknowledging the CVE at the default path —
// whatever its app scope — and returns the updated list and whether anything
// was removed. It is the whole-CVE counterpart of Remove: Remove follows
// the rule that suppresses one finding, this one clears the CVE entirely.
func RemoveCVE(cveID string) ([]Entry, bool, error) {
	path, err := DefaultPath()
	if err != nil {
		return nil, false, err
	}
	return RemoveCVEAt(path, cveID)
}

// RemoveCVEAt drops every entry acknowledging the CVE at path; see
// RemoveCVE.
func RemoveCVEAt(path, cveID string) ([]Entry, bool, error) {
	entries, err := LoadAt(path)
	if err != nil {
		return nil, false, err
	}
	kept := make([]Entry, 0, len(entries))
	removed := false
	for _, e := range entries {
		if strings.EqualFold(strings.TrimSpace(e.CVE), strings.TrimSpace(cveID)) {
			removed = true
			continue
		}
		kept = append(kept, e)
	}
	if !removed {
		return entries, false, nil
	}
	if err := SaveAt(path, kept); err != nil {
		return nil, false, err
	}
	return kept, true, nil
}

// Find returns the first entry acknowledging the CVE for the app, whether
// scoped to it or written for every app.
func Find(entries []Entry, cveID, app string) (Entry, bool) {
	for _, e := range entries {
		if matchesScope(e, cveID, app) {
			return e, true
		}
	}
	return Entry{}, false
}

// Matches reports whether the entry acknowledges the CVE for the app right
// now: the CVE matches case-insensitively, the entry's app is empty or
// matches case-insensitively, and the entry has not expired.
func (e Entry) Matches(cveID, app string, now time.Time) bool {
	return matchesScope(e, cveID, app) && !e.IsExpired(now)
}

// IsExpired reports whether the entry's expiry date has passed. An entry
// with no expiry never expires.
func (e Entry) IsExpired(now time.Time) bool {
	if strings.TrimSpace(e.Expires) == "" {
		return false
	}
	t, err := parseExpires(e.Expires)
	if err != nil {
		// Unreachable through LoadAt, which rejects an invalid expiry;
		// an entry built in memory with a bad date simply never expires.
		return false
	}
	return !now.Before(t)
}

// matchesScope reports whether the entry acknowledges the CVE for the app,
// ignoring expiry: the CVE matches case-insensitively and the entry's app is
// empty or matches case-insensitively.
func matchesScope(e Entry, cveID, app string) bool {
	if !strings.EqualFold(strings.TrimSpace(e.CVE), strings.TrimSpace(cveID)) {
		return false
	}
	scope := strings.TrimSpace(e.App)
	return scope == "" || strings.EqualFold(scope, strings.TrimSpace(app))
}

// parseExpires parses an expiry as a bare date ("2006-01-02", UTC midnight)
// or a full RFC 3339 timestamp.
func parseExpires(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("invalid expiry %q: want a date such as 2027-01-01", s)
}
