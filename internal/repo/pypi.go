package repo

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

// ---------------------------------------------------------------------------
// poetry.lock
// ---------------------------------------------------------------------------

type poetryLockPackage struct {
	Name     string `toml:"name"`
	Version  string `toml:"version"`
	Optional bool   `toml:"optional"`
	Category string `toml:"category"`
}

type poetryLockFile struct {
	Package []poetryLockPackage `toml:"package"`
}

func parsePoetryLock(path string, data []byte) ([]Dependency, error) {
	var lock poetryLockFile
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, fmt.Errorf("parsing poetry.lock: %w", err)
	}
	direct := pypiManifestDirect(filepath.Join(filepath.Dir(path), "pyproject.toml"))
	var deps []Dependency
	for _, pkg := range lock.Package {
		if pkg.Name == "" || pkg.Version == "" {
			continue
		}
		dev := pkg.Optional || strings.EqualFold(pkg.Category, "dev")
		deps = append(deps, Dependency{
			Name:      pkg.Name,
			Version:   pkg.Version,
			Ecosystem: EcoPyPI,
			Direct:    direct[pkg.Name],
			Dev:       dev,
		})
	}
	return deps, nil
}

// ---------------------------------------------------------------------------
// uv.lock
// ---------------------------------------------------------------------------

type uvLockPackage struct {
	Name    string `toml:"name"`
	Version string `toml:"version"`
	Dev     bool   `toml:"dev"`
}

type uvLockFile struct {
	Package []uvLockPackage `toml:"package"`
}

func parseUvLock(path string, data []byte) ([]Dependency, error) {
	var lock uvLockFile
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, fmt.Errorf("parsing uv.lock: %w", err)
	}
	direct := pypiManifestDirect(filepath.Join(filepath.Dir(path), "pyproject.toml"))
	var deps []Dependency
	for _, pkg := range lock.Package {
		if pkg.Name == "" || pkg.Version == "" {
			continue
		}
		deps = append(deps, Dependency{
			Name:      pkg.Name,
			Version:   pkg.Version,
			Ecosystem: EcoPyPI,
			Direct:    direct[pkg.Name],
			Dev:       pkg.Dev,
		})
	}
	return deps, nil
}

// ---------------------------------------------------------------------------
// pdm.lock
// ---------------------------------------------------------------------------

type pdmLockPackage struct {
	Name    string `toml:"name"`
	Version string `toml:"version"`
	// Groups is present when a package was pulled in by a dev group.
	Groups []string `toml:"groups"`
}

type pdmLockFile struct {
	Package []pdmLockPackage `toml:"package"`
}

func parsePdmLock(path string, data []byte) ([]Dependency, error) {
	var lock pdmLockFile
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, fmt.Errorf("parsing pdm.lock: %w", err)
	}
	direct := pypiManifestDirect(filepath.Join(filepath.Dir(path), "pyproject.toml"))
	var deps []Dependency
	for _, pkg := range lock.Package {
		if pkg.Name == "" || pkg.Version == "" {
			continue
		}
		dev := false
		for _, g := range pkg.Groups {
			if strings.EqualFold(g, "dev") {
				dev = true
				break
			}
		}
		deps = append(deps, Dependency{
			Name:      pkg.Name,
			Version:   pkg.Version,
			Ecosystem: EcoPyPI,
			Direct:    direct[pkg.Name],
			Dev:       dev,
		})
	}
	return deps, nil
}

// ---------------------------------------------------------------------------
// Pipfile.lock
// ---------------------------------------------------------------------------

type pipfileLock struct {
	Default map[string]pipfileEntry `json:"default"`
	Develop map[string]pipfileEntry `json:"develop"`
}

type pipfileEntry struct {
	Version string `json:"version"`
}

func parsePipfileLock(path string, data []byte) ([]Dependency, error) {
	var lock pipfileLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parsing Pipfile.lock: %w", err)
	}
	var deps []Dependency
	collect := func(entries map[string]pipfileEntry, dev bool) {
		for name, entry := range entries {
			d := Dependency{Name: name, Ecosystem: EcoPyPI, Direct: true, Dev: dev}
			applyPinnedVersion(&d, entry.Version)
			deps = append(deps, d)
		}
	}
	collect(lock.Default, false)
	collect(lock.Develop, true)
	return deps, nil
}

// ---------------------------------------------------------------------------
// requirements.txt
// ---------------------------------------------------------------------------

func parseRequirementsTxt(path string, data []byte) ([]Dependency, error) {
	var deps []Dependency
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "-") {
			continue // option line: -r, -e, -c, --index-url, ...
		}
		if i := strings.Index(line, ";"); i >= 0 {
			line = strings.TrimSpace(line[:i]) // strip environment marker
		}
		name, version, pinned := splitRequirement(line)
		if name == "" {
			continue
		}
		d := Dependency{Name: name, Ecosystem: EcoPyPI, Direct: true}
		if pinned && version != "" {
			d.Version = version
		} else {
			d.Unresolved = true
			d.Version = strings.TrimSpace(strings.TrimPrefix(line, name))
			d.Reason = "version range or reference, not a pinned release"
		}
		deps = append(deps, d)
	}
	return deps, nil
}

// splitRequirement breaks a requirements.txt line into name, version, and
// whether it is pinned with "==". Extras such as "pkg[extra]" and any other
// version specifier are cut away so the name is the bare package name.
func splitRequirement(line string) (name, version string, pinned bool) {
	spec := line
	version = ""
	if i := strings.Index(spec, "=="); i >= 0 {
		version = strings.TrimSpace(spec[i+2:])
		pinned = true
		spec = spec[:i]
	}
	// Cut the name at the first extras bracket or specifier character so a
	// ranged line like "flask>=2.0" yields the name "flask", not the whole
	// specifier.
	if i := strings.IndexAny(spec, "[<>=!~ "); i >= 0 {
		spec = spec[:i]
	}
	return strings.TrimSpace(spec), version, pinned
}

// applyPinnedVersion records a Pipfile.lock version spec, which is usually
// prefixed with "==". A bare "*" or a range is reported unresolved.
func applyPinnedVersion(d *Dependency, spec string) {
	spec = strings.TrimSpace(spec)
	spec = strings.TrimPrefix(spec, "==")
	if spec == "" || spec == "*" {
		d.Unresolved = true
		d.Reason = "version not pinned in Pipfile.lock"
		return
	}
	if strings.ContainsAny(spec, "<>=!~") {
		d.Unresolved = true
		d.Reason = "version range, not a pinned release"
	}
	d.Version = spec
}

// pypiManifestDirect returns the set of package names a pyproject.toml
// declares directly, combining poetry's [tool.poetry.dependencies] with PEP
// 621 [project.dependencies]. A missing manifest yields an empty set.
func pypiManifestDirect(pyprojectPath string) map[string]bool {
	direct := map[string]bool{}
	data, err := os.ReadFile(pyprojectPath)
	if err != nil {
		return direct
	}
	var doc struct {
		Tool struct {
			Poetry struct {
				Dependencies map[string]any `toml:"dependencies"`
			} `toml:"poetry"`
		} `toml:"tool"`
		Project struct {
			Dependencies []string `toml:"dependencies"`
		} `toml:"project"`
	}
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return direct
	}
	for name := range doc.Tool.Poetry.Dependencies {
		if name != "python" {
			direct[name] = true
		}
	}
	for _, req := range doc.Project.Dependencies {
		if name := pep621Name(req); name != "" {
			direct[name] = true
		}
	}
	return direct
}

// pep621Name extracts the package name from a PEP 508 requirement string such
// as "requests[security]>=2.28.0" or "flask ; python_version>='3.8'".
func pep621Name(req string) string {
	if i := strings.Index(req, ";"); i >= 0 {
		req = strings.TrimSpace(req[:i])
	}
	cut := len(req)
	for _, sep := range []string{"[", "<", ">", "=", "!", "~", " ", "("} {
		if i := strings.Index(req, sep); i >= 0 && i < cut {
			cut = i
		}
	}
	return strings.TrimSpace(req[:cut])
}
