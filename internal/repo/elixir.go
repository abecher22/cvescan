package repo

import (
	"fmt"
	"regexp"
)

// mixHexRe matches a hex dependency entry in mix.lock, of the form
// "name": {:hex, :name, "version", ...}.
var mixHexRe = regexp.MustCompile(`"([^"]+)":\s*\{:hex,\s*:[^,]+,\s*"([^"]+)"`)

// mixOtherRe matches any dependency entry in mix.lock, capturing the name
// and the source kind (hex, git, or path).
var mixOtherRe = regexp.MustCompile(`"([^"]+)":\s*\{:(git|path|hex),`)

// parseMixLock reads a mix.lock. Hex dependencies carry a pinned version;
// git and path dependencies do not and are listed as unresolved. The file
// does not record which entries are direct, so they are reported as
// transitive.
func parseMixLock(path string, data []byte) ([]Dependency, error) {
	text := string(data)
	var deps []Dependency
	seen := map[string]bool{}
	for _, m := range mixHexRe.FindAllStringSubmatch(text, -1) {
		name, version := m[1], m[2]
		if name == "" || version == "" || seen[name] {
			continue
		}
		seen[name] = true
		deps = append(deps, Dependency{
			Name:      name,
			Version:   version,
			Ecosystem: EcoHex,
		})
	}
	for _, m := range mixOtherRe.FindAllStringSubmatch(text, -1) {
		name, kind := m[1], m[2]
		if kind == "hex" || name == "" || seen[name] {
			continue
		}
		seen[name] = true
		deps = append(deps, Dependency{
			Name:       name,
			Ecosystem:  EcoHex,
			Unresolved: true,
			Reason:     fmt.Sprintf("%s dependency, no registry version", kind),
		})
	}
	return deps, nil
}
