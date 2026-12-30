package repo

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/BurntSushi/toml"
)

// cargoLockFile models the [[package]] entries of a Cargo.lock.
type cargoLockFile struct {
	Package []struct {
		Name    string `toml:"name"`
		Version string `toml:"version"`
		// Source is the registry or git URL; it is absent for local
		// workspace members, which are the repository's own code rather
		// than an external dependency.
		Source string `toml:"source"`
	} `toml:"package"`
}

// parseCargoLock reads a Cargo.lock. Packages without a source are local
// workspace members and are skipped. Direct and development membership is
// recovered from the sibling Cargo.toml when one is present.
func parseCargoLock(path string, data []byte) ([]Dependency, error) {
	var lock cargoLockFile
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, fmt.Errorf("parsing Cargo.lock: %w", err)
	}
	direct, dev := cargoManifestSets(filepath.Join(filepath.Dir(path), "Cargo.toml"))
	var deps []Dependency
	for _, pkg := range lock.Package {
		if pkg.Source == "" || pkg.Name == "" || pkg.Version == "" {
			continue // local workspace member, not an external dependency
		}
		deps = append(deps, Dependency{
			Name:      pkg.Name,
			Version:   pkg.Version,
			Ecosystem: EcoCratesIO,
			Direct:    direct[pkg.Name],
			Dev:       dev[pkg.Name],
		})
	}
	return deps, nil
}

// cargoManifestSets reads a Cargo.toml and returns the sets of direct and
// development dependency names. A missing or unreadable manifest yields empty
// sets, in which case every locked package is reported as transitive.
func cargoManifestSets(manifestPath string) (direct, dev map[string]bool) {
	direct, dev = map[string]bool{}, map[string]bool{}
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return direct, dev
	}
	var manifest struct {
		Dependencies      map[string]any `toml:"dependencies"`
		DevDependencies   map[string]any `toml:"dev-dependencies"`
		BuildDependencies map[string]any `toml:"build-dependencies"`
	}
	if _, err := toml.Decode(string(data), &manifest); err != nil {
		return direct, dev
	}
	for name := range manifest.Dependencies {
		direct[name] = true
	}
	for name := range manifest.BuildDependencies {
		direct[name] = true
	}
	for name := range manifest.DevDependencies {
		dev[name] = true
	}
	return direct, dev
}
