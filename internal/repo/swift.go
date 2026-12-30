package repo

import (
	"encoding/json"
	"fmt"
	"strings"
)

// swiftPin models one pin in a Package.resolved. Version 1 and version 2/3
// use different field names for the package name and repository URL.
type swiftPin struct {
	Identity      string `json:"identity"`
	Package       string `json:"package"`
	Location      string `json:"location"`
	RepositoryURL string `json:"repositoryURL"`
	State         struct {
		Revision string `json:"revision"`
		Version  string `json:"version"`
	} `json:"state"`
}

// swiftResolved models a Package.resolved. Version 1 nests the pins under
// "object"; version 2 and 3 list them at the top level.
type swiftResolved struct {
	Pins   []swiftPin `json:"pins"`
	Object struct {
		Pins []swiftPin `json:"pins"`
	} `json:"object"`
}

// parsePackageResolved reads a Package.resolved. OSV's SwiftURL ecosystem
// keys packages on the git URL without its scheme, so the name is derived
// from the pin's location rather than its identity. Pins recorded only by
// revision carry no version and are listed as unresolved.
func parsePackageResolved(path string, data []byte) ([]Dependency, error) {
	var resolved swiftResolved
	if err := json.Unmarshal(data, &resolved); err != nil {
		return nil, fmt.Errorf("parsing Package.resolved: %w", err)
	}
	pins := resolved.Pins
	if len(pins) == 0 {
		pins = resolved.Object.Pins // version 1 nests pins under "object"
	}
	var deps []Dependency
	for _, pin := range pins {
		deps = append(deps, swiftPinToDependency(pin))
	}
	return deps, nil
}

// swiftPinToDependency converts one pin. The name is the git URL OSV keys
// on; a pin with no location or no version is listed as unresolved.
func swiftPinToDependency(pin swiftPin) Dependency {
	name := swiftURLName(pin.Location)
	if name == "" {
		name = swiftURLName(pin.RepositoryURL)
	}
	d := Dependency{Name: name, Ecosystem: EcoSwift}
	if name == "" {
		d.Name = pin.Identity
		if d.Name == "" {
			d.Name = pin.Package
		}
		d.Unresolved = true
		d.Reason = "local package, no registry URL"
		return d
	}
	if pin.State.Version == "" {
		d.Unresolved = true
		d.Reason = "pinned by revision, not a version tag"
	} else {
		d.Version = pin.State.Version
	}
	return d
}

// swiftURLName reduces a package location to the git URL form OSV's
// SwiftURL ecosystem keys on: scheme stripped, trailing slash or ".git"
// removed.
func swiftURLName(location string) string {
	location = strings.TrimSpace(location)
	for _, scheme := range []string{"https://", "http://", "ssh://", "git://"} {
		if strings.HasPrefix(location, scheme) {
			location = location[len(scheme):]
			break
		}
	}
	location = strings.TrimSuffix(location, "/")
	location = strings.TrimSuffix(location, ".git")
	return location
}
