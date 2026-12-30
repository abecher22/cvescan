package repo

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// composerLockPackage models one entry of a composer.lock package list.
type composerLockPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// composerLockFile models a composer.lock. "packages" holds production
// requirements and "packages-dev" holds development requirements.
type composerLockFile struct {
	Packages    []composerLockPackage `json:"packages"`
	PackagesDev []composerLockPackage `json:"packages-dev"`
}

// parseComposerLock reads a composer.lock. Direct membership comes from the
// sibling composer.json when one is present; the packages-dev list marks
// development requirements.
func parseComposerLock(path string, data []byte) ([]Dependency, error) {
	var lock composerLockFile
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parsing composer.lock: %w", err)
	}
	direct, dev := composerManifestSets(filepath.Join(filepath.Dir(path), "composer.json"))
	var deps []Dependency
	collect := func(pkgs []composerLockPackage, isDev bool) {
		for _, pkg := range pkgs {
			if pkg.Name == "" || pkg.Version == "" {
				continue
			}
			deps = append(deps, Dependency{
				Name:      pkg.Name,
				Version:   pkg.Version,
				Ecosystem: EcoPackagist,
				Direct:    direct[pkg.Name],
				Dev:       isDev || dev[pkg.Name],
			})
		}
	}
	collect(lock.Packages, false)
	collect(lock.PackagesDev, true)
	return deps, nil
}

// composerManifestSets reads a composer.json and returns the sets of direct
// and development requirement names. A missing or unreadable manifest yields
// empty sets, in which case every locked package is reported as transitive.
func composerManifestSets(manifestPath string) (direct, dev map[string]bool) {
	direct, dev = map[string]bool{}, map[string]bool{}
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return direct, dev
	}
	var manifest struct {
		Require    map[string]any `json:"require"`
		RequireDev map[string]any `json:"require-dev"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return direct, dev
	}
	for name := range manifest.Require {
		direct[name] = true
	}
	for name := range manifest.RequireDev {
		direct[name] = true
		dev[name] = true
	}
	return direct, dev
}
