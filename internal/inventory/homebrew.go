package inventory

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/abecher22/cvescan/internal/version"
)

// Homebrew installs a large amount of software that system_profiler never
// reports: the CLI tools and libraries under the brew prefix. Cask apps are
// deliberately not enumerated — they install into /Applications and are
// already covered by the bundle passes. Everything here is best-effort:
// when brew is missing or reports nothing, the result is simply empty.

// HomebrewApplications returns the installed Homebrew formulae as
// application inventory entries. Names are kept as brew spells them
// ("openssl@3"); the version is reduced to the upstream form (a trailing
// Homebrew revision like "_1" is dropped, because NVD CPE ranges are written
// against the upstream version). The path is the formula's Cellar directory,
// used for the installed-date lookup.
func HomebrewApplications(ctx context.Context) []App {
	out, err := exec.CommandContext(ctx, "brew", "list", "--versions", "--formula").Output()
	if err != nil {
		return nil
	}
	entries := parseBrewVersions(string(out))
	if len(entries) == 0 {
		return nil
	}
	prefix := ""
	if p, err := exec.CommandContext(ctx, "brew", "--prefix").Output(); err == nil {
		prefix = strings.TrimSpace(string(p))
	}
	apps := make([]App, 0, len(entries))
	for _, e := range entries {
		app := App{
			Name:    e.name,
			Version: brewUpstreamVersion(e.raw),
			Source:  "homebrew",
		}
		if prefix != "" {
			// The Cellar directory is named with the full version,
			// revision included.
			app.Path = filepath.Join(prefix, "Cellar", e.name, e.raw)
		}
		apps = append(apps, app)
	}
	return apps
}

// brewEntry is one parsed formula line: the name as brew spells it and the
// full version, revision included.
type brewEntry struct {
	name string
	raw  string
}

// parseBrewVersions parses "brew list --versions --formula" output: one
// formula per line as "name version", or "name v1 v2 …" when several
// versions are installed side by side. The highest version is kept. Lines
// that are not a name-version pair are skipped.
func parseBrewVersions(out string) []brewEntry {
	var entries []brewEntry
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		best := fields[1]
		for _, v := range fields[1:] {
			if version.Compare(v, best) > 0 {
				best = v
			}
		}
		entries = append(entries, brewEntry{name: fields[0], raw: best})
	}
	return entries
}

// brewUpstreamVersion reduces a Homebrew version to the upstream form NVD
// CPE ranges are written against: trailing packaging revisions are dropped.
// "3.5.1_1" becomes "3.5.1"; "20260817.0" is unchanged.
func brewUpstreamVersion(v string) string {
	for {
		i := strings.LastIndexByte(v, '_')
		if i < 0 {
			return v
		}
		digits := v[i+1:]
		allDigits := len(digits) > 0
		for _, r := range digits {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if !allDigits {
			return v
		}
		v = v[:i]
	}
}
