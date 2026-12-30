package repo

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// conan.lock
// ---------------------------------------------------------------------------

// conanLockFile models a conan.lock. Requirements are listed as
// "name/version#revision" strings.
type conanLockFile struct {
	Requires      []string `json:"requires"`
	BuildRequires []string `json:"build_requires"`
}

// parseConanLock reads a conan.lock. OSV has no ecosystem for Conan, so
// these dependencies are listed but never queried.
func parseConanLock(path string, data []byte) ([]Dependency, error) {
	var lock conanLockFile
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parsing conan.lock: %w", err)
	}
	var deps []Dependency
	collect := func(entries []string, dev bool) {
		for _, entry := range entries {
			name, version := splitConanRef(entry)
			if name == "" {
				continue
			}
			d := Dependency{
				Name:      name,
				Ecosystem: EcoConan,
				Direct:    true,
				Dev:       dev,
			}
			if version == "" {
				d.Unresolved = true
				d.Reason = "no version in requirement"
			} else {
				d.Version = version
			}
			deps = append(deps, d)
		}
	}
	collect(lock.Requires, false)
	collect(lock.BuildRequires, true)
	return deps, nil
}

// splitConanRef breaks a conan.lock requirement of the form
// "zlib/1.3#revision" or "zlib/1.3@user/channel#revision" into its name and
// version, dropping the recipe revision and user/channel.
func splitConanRef(ref string) (name, version string) {
	ref = strings.TrimSpace(ref)
	if i := strings.Index(ref, "#"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.Index(ref, "/"); i >= 0 {
		return ref[:i], ref[i+1:]
	}
	return ref, ""
}

// ---------------------------------------------------------------------------
// vcpkg.json
// ---------------------------------------------------------------------------

// parseVcpkgJson reads a vcpkg.json manifest. OSV has no ecosystem for
// vcpkg, so these dependencies are listed but never queried.
func parseVcpkgJson(path string, data []byte) ([]Dependency, error) {
	var manifest struct {
		Dependencies []json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("parsing vcpkg.json: %w", err)
	}
	var deps []Dependency
	for _, raw := range manifest.Dependencies {
		if d, ok := vcpkgDependencyFrom(raw); ok {
			deps = append(deps, d)
		}
	}
	return deps, nil
}

// vcpkgDependencyFrom reads one vcpkg.json dependency entry, which is
// either a bare package name or an object with a name and an optional
// version constraint.
func vcpkgDependencyFrom(raw json.RawMessage) (Dependency, bool) {
	var name string
	if err := json.Unmarshal(raw, &name); err == nil {
		if name == "" {
			return Dependency{}, false
		}
		return Dependency{
			Name:       name,
			Ecosystem:  EcoVcpkg,
			Direct:     true,
			Unresolved: true,
			Reason:     "version not pinned in vcpkg.json",
		}, true
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return Dependency{}, false
	}
	nameRaw, ok := obj["name"]
	if !ok {
		return Dependency{}, false
	}
	if err := json.Unmarshal(nameRaw, &name); err != nil || name == "" {
		return Dependency{}, false
	}
	d := Dependency{Name: name, Ecosystem: EcoVcpkg, Direct: true}
	if v, ok := obj["version"]; ok {
		var version string
		if err := json.Unmarshal(v, &version); err == nil && version != "" {
			d.Version = version
			return d, true
		}
	}
	for _, key := range []string{"version>=", "version<=", "version==", "version>", "version<"} {
		if v, ok := obj[key]; ok {
			var version string
			if err := json.Unmarshal(v, &version); err == nil {
				d.Version = version
			}
			d.Unresolved = true
			d.Reason = "version constraint, not a pinned release"
			return d, true
		}
	}
	d.Unresolved = true
	d.Reason = "version not pinned in vcpkg.json"
	return d, true
}
