// Package repo discovers the dependencies a source repository pins in its
// lock and manifest files, so they can be checked for CVEs the same way
// installed language packages are. It is the repository-scan front end: it
// walks a repository, parses every ecosystem's lock file it recognises, and
// hands back a flat, deduplicated dependency list. It never queries a
// vulnerability database — that is the scan layer's job — and it never
// guesses a version it cannot read.
package repo

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The OSV.dev package ecosystems the recognised lock files map to. These are
// the exact, case-sensitive strings OSV keys its records on, so a mismatch
// here would silently query nothing.
const (
	EcoNPM       = "npm"
	EcoPyPI      = "PyPI"
	EcoGo        = "Go"
	EcoCratesIO  = "crates.io"
	EcoRubyGems  = "RubyGems"
	EcoPackagist = "Packagist"
	EcoNuGet     = "NuGet"
	EcoMaven     = "Maven"
	EcoHex       = "Hex"
	EcoPub       = "Pub"
	EcoSwift     = "SwiftURL"
)

// Ecosystems for package managers OSV has no coverage of. They are kept as
// labels so the dependency list and reports can name them honestly; a
// dependency in one of these is listed but never queried (see Queryable).
const (
	EcoConan = "Conan"
	EcoVcpkg = "vcpkg"
)

// Dependency is one package a repository pins in a lock or manifest file.
type Dependency struct {
	// Name is the package name as the ecosystem records it.
	Name string
	// Version is the pinned version. When Unresolved is set it carries the
	// raw version spec instead (a range, a git ref), not a version OSV can
	// match.
	Version string
	// Ecosystem is the OSV ecosystem the package lives in ("npm", "PyPI",
	// …), or a manager label ("Conan", "vcpkg") for managers OSV does not
	// cover.
	Ecosystem string
	// Direct marks a dependency the repository declares itself, as opposed
	// to one pulled in transitively. It is false when the lock file does
	// not record the distinction.
	Direct bool
	// Dev marks a development-only dependency (test, lint, build tooling).
	Dev bool
	// File is the lock or manifest file the dependency was read from,
	// relative to the repository root.
	File string
	// Unresolved marks a dependency whose version could not be pinned to a
	// concrete release — a version range, a git or path reference, or a
	// placeholder. OSV cannot match it, so it is listed with its reason
	// rather than guessed.
	Unresolved bool
	// Reason explains why the dependency is unresolved or why it cannot be
	// scanned. Empty for a dependency that is scanned normally.
	Reason string
}

// Queryable reports whether the dependency can be checked against OSV.dev:
// it needs an OSV ecosystem, a pinned version, and a manager OSV covers.
func (d Dependency) Queryable() bool {
	if d.Unresolved || d.Version == "" {
		return false
	}
	switch d.Ecosystem {
	case EcoConan, EcoVcpkg:
		return false
	}
	return d.Ecosystem != ""
}

// Options configures discovery.
type Options struct {
	// Prod skips development dependencies (--prod).
	Prod bool
}

// Discovery is the result of scanning one or more repositories for
// dependencies.
type Discovery struct {
	// Roots are the repository paths that were scanned.
	Roots []string
	// Dependencies are every dependency found across all lock files,
	// deduplicated and sorted.
	Dependencies []Dependency
	// Notes are informational messages: lock files that could not be
	// parsed, dependencies that could not be resolved, and ecosystems OSV
	// cannot query. They explain gaps in the dependency list.
	Notes []string
}

// Ecosystems lists the distinct ecosystems present, sorted.
func (d *Discovery) Ecosystems() []string {
	seen := map[string]bool{}
	var out []string
	for _, dep := range d.Dependencies {
		if !seen[dep.Ecosystem] {
			seen[dep.Ecosystem] = true
			out = append(out, dep.Ecosystem)
		}
	}
	sort.Strings(out)
	return out
}

// DirectCount is the number of dependencies the repositories declare
// themselves, as opposed to transitive ones.
func (d *Discovery) DirectCount() int {
	n := 0
	for _, dep := range d.Dependencies {
		if dep.Direct {
			n++
		}
	}
	return n
}

// Discover walks each repository root, parses every lock and manifest file
// it recognises, and returns the deduplicated dependency list. A root that
// does not exist, or is not a directory, is an error; a lock file that
// cannot be parsed is a note, not a failure, so one bad file never aborts
// the scan.
func Discover(roots []string, opts Options) (*Discovery, error) {
	if len(roots) == 0 {
		return nil, fmt.Errorf("no repository paths given")
	}
	disc := &Discovery{Roots: roots}
	var deps []Dependency
	seenFile := map[string]bool{}

	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			return nil, fmt.Errorf("repository path %s: %w", root, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("repository path %s is not a directory", root)
		}
		abs, err := filepath.Abs(root)
		if err != nil {
			abs = root
		}
		files, err := walkRoot(abs)
		if err != nil {
			disc.Notes = append(disc.Notes, fmt.Sprintf("warning: could not walk %s: %v", root, err))
			continue
		}
		for _, f := range files {
			if seenFile[f] {
				continue
			}
			seenFile[f] = true
			parsed, err := parseLockFile(f)
			if err != nil {
				disc.Notes = append(disc.Notes, fmt.Sprintf("warning: %s: %v", relOrSelf(abs, f), err))
				continue
			}
			for i := range parsed {
				parsed[i].File = relOrSelf(abs, f)
			}
			deps = append(deps, parsed...)
		}
	}

	if opts.Prod {
		filtered := deps[:0:0]
		for _, dep := range deps {
			if !dep.Dev {
				filtered = append(filtered, dep)
			}
		}
		deps = filtered
	}

	disc.Dependencies = dedupe(deps)
	disc.Notes = append(disc.Notes, coverageNotes(deps)...)
	return disc, nil
}

// skipDir reports whether a directory should not be walked: version-control
// and editor metadata (anything hidden), dependency caches that would
// re-scan installed copies, and build-output trees.
func skipDir(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	switch name {
	case "node_modules", "bower_components", "vendor", "target",
		"__pycache__", "venv", "Pods", "DerivedData",
		"build", "dist", "out":
		return true
	}
	return false
}

// walkRoot returns every lock or manifest file under root, as absolute
// paths, in a deterministic order. Symlinked directories are not followed.
func walkRoot(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// An unreadable directory is skipped, not fatal.
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if path != root && skipDir(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if _, ok := parsers[d.Name()]; ok {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// parseLockFile parses one lock or manifest file by name. The parser reads
// any sibling files it needs to correlate (Cargo.toml alongside Cargo.lock)
// itself.
func parseLockFile(path string) ([]Dependency, error) {
	parser, ok := parsers[filepath.Base(path)]
	if !ok {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parser(path, data)
}

// relOrSelf makes path relative to root for display, falling back to the
// path itself when they share no prefix.
func relOrSelf(root, path string) string {
	if rel, err := filepath.Rel(root, path); err == nil {
		return rel
	}
	return path
}

// dedupe collapses dependencies that share an ecosystem, name, and version,
// preferring a direct, non-dev record when the same package is seen more
// than once, and sorts the result deterministically.
func dedupe(deps []Dependency) []Dependency {
	type key struct{ eco, name, version string }
	byKey := make(map[key]Dependency, len(deps))
	var order []key
	for _, dep := range deps {
		k := key{dep.Ecosystem, dep.Name, dep.Version}
		cur, ok := byKey[k]
		if !ok {
			byKey[k] = dep
			order = append(order, k)
			continue
		}
		// Prefer the record that carries more signal: direct over
		// transitive, and a concrete reason over a bare one.
		if dep.Direct && !cur.Direct {
			byKey[k] = dep
		}
	}
	out := make([]Dependency, 0, len(order))
	for _, k := range order {
		out = append(out, byKey[k])
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	return out
}

// coverageNotes summarises the gaps a scan leaves: unresolved versions and
// ecosystems OSV cannot query. They are aggregate, one line each, so a
// repository with hundreds of unpinned requirements does not drown the
// output.
func coverageNotes(deps []Dependency) []string {
	var notes []string
	unresolved, unscanable := 0, 0
	managers := map[string]bool{}
	for _, dep := range deps {
		if dep.Unresolved {
			unresolved++
		}
		if dep.Ecosystem == EcoConan || dep.Ecosystem == EcoVcpkg {
			unscanable++
			managers[dep.Ecosystem] = true
		}
	}
	if unresolved > 0 {
		notes = append(notes, fmt.Sprintf(
			"note: %d dependenc%s carry a version range or reference instead of a pinned version and were listed, not scanned",
			unresolved, plural(unresolved, "y", "ies")))
	}
	if unscanable > 0 {
		var names []string
		for m := range managers {
			names = append(names, m)
		}
		sort.Strings(names)
		notes = append(notes, fmt.Sprintf(
			"note: %d %s package(s) listed; OSV has no ecosystem for %s, so they were not scanned",
			unscanable, plural(unscanable, "package", "packages"), strings.Join(names, " and ")))
	}
	return notes
}

// plural picks the singular or plural suffix for a count.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
