package repo

import "strings"

// parseGoMod reads the require directives from a go.mod file. A requirement
// commented "// indirect" is transitive; the rest are declared by the module
// itself and are direct. Single-line and block require directives are both
// handled.
func parseGoMod(path string, data []byte) ([]Dependency, error) {
	var deps []Dependency
	inRequire := false
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "require ("):
			inRequire = true
		case inRequire && line == ")":
			inRequire = false
		case inRequire:
			if d, ok := parseGoRequire(line); ok {
				deps = append(deps, d)
			}
		case strings.HasPrefix(line, "require "):
			if d, ok := parseGoRequire(strings.TrimPrefix(line, "require ")); ok {
				deps = append(deps, d)
			}
		}
	}
	return deps, nil
}

// parseGoRequire parses one "name version" requirement, detecting an
// "// indirect" marker that marks it transitive.
func parseGoRequire(line string) (Dependency, bool) {
	indirect := strings.Contains(line, "// indirect")
	if i := strings.Index(line, "//"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return Dependency{}, false
	}
	return Dependency{
		Name:      fields[0],
		Version:   fields[1],
		Ecosystem: EcoGo,
		Direct:    !indirect,
	}, true
}
