package repo

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// pubspecEntry models one package entry in a pubspec.lock.
type pubspecEntry struct {
	Dependency string `yaml:"dependency"`
	Source     string `yaml:"source"`
	Version    string `yaml:"version"`
}

// pubspecLockFile models a pubspec.lock.
type pubspecLockFile struct {
	Packages map[string]pubspecEntry `yaml:"packages"`
}

// parsePubspecLock reads a pubspec.lock. The dependency field records
// whether a package is a direct requirement ("direct main", "direct dev",
// or in older lock files "main"/"dev") or transitive. SDK packages ship
// with the Dart or Flutter SDK rather than pub.dev and are skipped.
func parsePubspecLock(path string, data []byte) ([]Dependency, error) {
	var lock pubspecLockFile
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parsing pubspec.lock: %w", err)
	}
	var deps []Dependency
	for name, entry := range lock.Packages {
		if entry.Source == "sdk" {
			continue
		}
		dep := strings.ToLower(entry.Dependency)
		d := Dependency{
			Name:      name,
			Ecosystem: EcoPub,
			Direct:    strings.HasPrefix(dep, "direct") || dep == "main",
			Dev:       strings.Contains(dep, "dev"),
		}
		if entry.Version == "" {
			d.Unresolved = true
			d.Reason = "no version pinned in pubspec.lock"
		} else {
			d.Version = entry.Version
		}
		deps = append(deps, d)
	}
	return deps, nil
}
