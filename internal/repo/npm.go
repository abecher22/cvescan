package repo

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ---------------------------------------------------------------------------
// package-lock.json (lockfileVersion 1, 2 and 3)
// ---------------------------------------------------------------------------

// npmPackageLock models the parts of a package-lock.json this scanner needs.
type npmPackageLock struct {
	LockfileVersion int                       `json:"lockfileVersion"`
	Packages        map[string]npmLockPackage `json:"packages"`
	Dependencies    map[string]npmLockNode    `json:"dependencies"`
}

type npmLockPackage struct {
	Version string `json:"version"`
	Dev     bool   `json:"dev"`
	DevOpt  bool   `json:"devOptional"`
	Link    string `json:"link"`
}

// npmLockNode is one entry of the v1 nested dependency tree.
type npmLockNode struct {
	Version      string                 `json:"version"`
	Dev          bool                   `json:"dev"`
	Dependencies map[string]npmLockNode `json:"dependencies"`
}

func parseNPMPackageLock(path string, data []byte) ([]Dependency, error) {
	var lock npmPackageLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parsing package-lock.json: %w", err)
	}
	direct := npmDirectNames(path)
	var deps []Dependency
	if len(lock.Packages) > 0 {
		// v2/v3: the flattened "packages" map is authoritative.
		for key, pkg := range lock.Packages {
			if key == "" || pkg.Link != "" {
				continue // root entry and workspace symlinks
			}
			name := npmPackageName(key)
			if name == "" || pkg.Version == "" {
				continue
			}
			deps = append(deps, Dependency{
				Name:      name,
				Version:   pkg.Version,
				Ecosystem: EcoNPM,
				Direct:    direct[name],
				Dev:       pkg.Dev || pkg.DevOpt,
			})
		}
		return deps, nil
	}
	// v1: walk the nested tree.
	var walk func(nodes map[string]npmLockNode)
	walk = func(nodes map[string]npmLockNode) {
		for name, node := range nodes {
			if node.Version != "" {
				deps = append(deps, Dependency{
					Name:      name,
					Version:   node.Version,
					Ecosystem: EcoNPM,
					Direct:    direct[name],
					Dev:       node.Dev,
				})
			}
			walk(node.Dependencies)
		}
	}
	walk(lock.Dependencies)
	return deps, nil
}

// npmPackageName extracts the package name from a packages-map key such as
// "node_modules/lodash" or "node_modules/a/node_modules/@scope/pkg". The name
// is whatever follows the last "node_modules/" segment.
func npmPackageName(key string) string {
	const seg = "node_modules/"
	if i := strings.LastIndex(key, seg); i >= 0 {
		return key[i+len(seg):]
	}
	return ""
}

// npmDirectNames returns the set of package names the repository declares
// itself, read from a sibling package.json when one exists. The lock file
// alone does not reliably record directness, so this is the best signal.
func npmDirectNames(path string) map[string]bool {
	direct := map[string]bool{}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(path), "package.json"))
	if err != nil {
		return direct
	}
	var pkg struct {
		Dependencies         map[string]json.RawMessage `json:"dependencies"`
		DevDependencies      map[string]json.RawMessage `json:"devDependencies"`
		OptionalDependencies map[string]json.RawMessage `json:"optionalDependencies"`
		PeerDependencies     map[string]json.RawMessage `json:"peerDependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return direct
	}
	for _, group := range []map[string]json.RawMessage{
		pkg.Dependencies, pkg.DevDependencies,
		pkg.OptionalDependencies, pkg.PeerDependencies,
	} {
		for name := range group {
			direct[name] = true
		}
	}
	return direct
}

// ---------------------------------------------------------------------------
// yarn.lock (v1 and berry)
// ---------------------------------------------------------------------------

func parseYarnLock(path string, data []byte) ([]Dependency, error) {
	text := string(data)
	berry := strings.Contains(text, "__metadata:")
	direct := npmDirectNames(path)
	var deps []Dependency
	var current string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indented := strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
		if !indented {
			current = yarnHeaderName(trimmed, berry)
			continue
		}
		if current == "" {
			continue
		}
		if version, ok := yarnVersionOf(trimmed); ok {
			deps = append(deps, Dependency{
				Name:      current,
				Version:   version,
				Ecosystem: EcoNPM,
				Direct:    direct[current],
			})
		}
	}
	return deps, nil
}

// yarnHeaderName pulls the package name out of a yarn.lock header line. It
// handles v1 (`lodash@^4.0.0:` or `"@scope/x@^1":`), berry
// (`"lodash@npm:^4":`), and the `__metadata:` block key.
func yarnHeaderName(header string, berry bool) string {
	if header == "__metadata:" {
		return ""
	}
	header = strings.TrimSuffix(header, ":")
	// A header may list several comma-separated specs; use the first.
	spec := strings.Split(header, ",")[0]
	spec = strings.TrimSpace(strings.Trim(spec, `"`))
	if berry {
		// Strip the "name@npm:" protocol prefix down to just the name.
		if i := strings.Index(spec, "@npm:"); i >= 0 {
			spec = spec[:i]
		}
	}
	return npmNameFromSpec(spec)
}

// npmNameFromSpec extracts the package name from a dependency specifier such
// as "lodash@^4.17.0" or "@scope/pkg@~1.0.0".
func npmNameFromSpec(spec string) string {
	spec = strings.TrimSpace(spec)
	if strings.HasPrefix(spec, "@") {
		if i := strings.Index(spec[1:], "@"); i >= 0 {
			return spec[:i+1]
		}
		return spec
	}
	if i := strings.Index(spec, "@"); i >= 0 {
		return spec[:i]
	}
	return spec
}

// yarnVersionOf reads the version out of an indented lock-file line, handling
// both v1 (`version "1.2.3"`) and berry (`version: 1.2.3`) syntax.
func yarnVersionOf(line string) (string, bool) {
	if !strings.HasPrefix(line, "version") {
		return "", false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(line, "version"))
	rest = strings.TrimPrefix(rest, ":")
	rest = strings.TrimSpace(rest)
	rest = strings.Trim(rest, `"`)
	if rest == "" {
		return "", false
	}
	return rest, true
}

// ---------------------------------------------------------------------------
// pnpm-lock.yaml
// ---------------------------------------------------------------------------

type pnpmLock struct {
	Importers map[string]struct {
		Dependencies    map[string]pnpmImporterDep `yaml:"dependencies"`
		DevDependencies map[string]pnpmImporterDep `yaml:"devDependencies"`
	} `yaml:"importers"`
	// Values are not inspected — only the "name@version" keys are read — so
	// any YAML node is accepted. (json.RawMessage would reject the mapping
	// values real pnpm-lock.yaml files use.)
	Packages map[string]any `yaml:"packages"`
}

type pnpmImporterDep struct {
	Specifier string `yaml:"specifier"`
	Version   string `yaml:"version"`
}

func parsePnpmLock(path string, data []byte) ([]Dependency, error) {
	var lock pnpmLock
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parsing pnpm-lock.yaml: %w", err)
	}
	direct, dev := map[string]bool{}, map[string]bool{}
	for _, imp := range lock.Importers {
		for name := range imp.Dependencies {
			direct[name] = true
		}
		for name := range imp.DevDependencies {
			dev[name] = true
		}
	}
	var deps []Dependency
	for key := range lock.Packages {
		name, version := splitNameVersion(key)
		if name == "" || version == "" {
			continue
		}
		deps = append(deps, Dependency{
			Name:      name,
			Version:   version,
			Ecosystem: EcoNPM,
			Direct:    direct[name],
			Dev:       dev[name],
		})
	}
	return deps, nil
}

// ---------------------------------------------------------------------------
// bun.lock (best-effort JSON)
// ---------------------------------------------------------------------------

func parseBunLock(path string, data []byte) ([]Dependency, error) {
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parsing bun.lock: %w", err)
	}
	direct := npmDirectNames(path)
	var deps []Dependency
	for key, pkg := range lock.Packages {
		name := npmNameFromSpec(key)
		if name == "" || pkg.Version == "" {
			continue
		}
		deps = append(deps, Dependency{
			Name:      name,
			Version:   pkg.Version,
			Ecosystem: EcoNPM,
			Direct:    direct[name],
		})
	}
	return deps, nil
}

// splitNameVersion splits a pnpm package key like "lodash@4.17.21" or
// "@scope/pkg@1.0.0(peer@1.0.0)" into its name and version, ignoring any
// peer-dependency suffix.
func splitNameVersion(key string) (string, string) {
	key = strings.TrimPrefix(key, "/")
	if i := strings.Index(key, "("); i >= 0 {
		key = key[:i]
	}
	if strings.HasPrefix(key, "@") {
		if i := strings.Index(key[1:], "@"); i >= 0 {
			return key[:i+1], key[i+2:]
		}
		return key, ""
	}
	if i := strings.Index(key, "@"); i >= 0 {
		return key[:i], key[i+1:]
	}
	return key, ""
}
