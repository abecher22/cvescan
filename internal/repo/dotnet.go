package repo

import (
	"encoding/json"
	"fmt"
	"strings"
)

// packagesLockEntry models one package entry of a packages.lock.json
// dependency map. Requested carries the version constraint the project asked
// for; Resolved is the exact version NuGet pinned.
type packagesLockEntry struct {
	Type      string `json:"type"`
	Requested string `json:"requested"`
	Resolved  string `json:"resolved"`
}

// packagesLockFile models a packages.lock.json, which NuGet writes when lock
// file restore is enabled. The dependencies map is keyed by target framework
// moniker, and each framework maps package names to their pinned entries. The
// same package can appear under several frameworks.
type packagesLockFile struct {
	Dependencies map[string]map[string]packagesLockEntry `json:"dependencies"`
}

// parsePackagesLockJson reads a packages.lock.json. Dependencies are nested
// under their target framework; the entry type records whether the package is
// declared directly or pulled in transitively. The same package pinned under
// multiple frameworks is reported once per distinct version; discovery
// collapses exact duplicates.
func parsePackagesLockJson(path string, data []byte) ([]Dependency, error) {
	var lock packagesLockFile
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parsing packages.lock.json: %w", err)
	}
	var deps []Dependency
	for _, packages := range lock.Dependencies {
		for name, entry := range packages {
			if name == "" {
				continue
			}
			d := Dependency{
				Name:      name,
				Version:   entry.Resolved,
				Ecosystem: EcoNuGet,
				Direct:    strings.EqualFold(entry.Type, "Direct"),
			}
			if d.Version == "" {
				d.Unresolved = true
				d.Reason = "no resolved version in lock file"
			}
			deps = append(deps, d)
		}
	}
	return deps, nil
}
