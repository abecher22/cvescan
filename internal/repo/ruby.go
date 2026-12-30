package repo

import "strings"

// parseGemfileLock reads a Gemfile.lock. The GEM specs section lists every
// bundled gem; the DEPENDENCIES section lists the ones the Gemfile declares
// directly, which is how direct-ness is recovered.
func parseGemfileLock(path string, data []byte) ([]Dependency, error) {
	var specs []Dependency
	dependencies := map[string]bool{}
	section := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if line == trimmed {
			section = trimmed // GEM, PLATFORMS, DEPENDENCIES, BUNDLED WITH, ...
			continue
		}
		switch section {
		case "DEPENDENCIES":
			if name := gemDepName(trimmed); name != "" {
				dependencies[name] = true
			}
		case "GEM", "GIT", "PATH":
			if name, version, ok := gemSpecLine(trimmed); ok {
				specs = append(specs, Dependency{
					Name:      name,
					Version:   version,
					Ecosystem: EcoRubyGems,
				})
			}
		}
	}
	// The DEPENDENCIES section appears after the GEM specs in the file, so
	// direct-ness can only be applied once the whole file has been read.
	for i := range specs {
		specs[i].Direct = dependencies[specs[i].Name]
	}
	return specs, nil
}

// gemSpecLine parses a bundled-gem line such as "actionpack (7.0.4)" or a
// nested requirement "actionpack (= 7.0.4)", returning name and version.
func gemSpecLine(line string) (string, string, bool) {
	i := strings.Index(line, " (")
	if i <= 0 {
		return "", "", false
	}
	name := line[:i]
	version := strings.TrimSuffix(line[i+2:], ")")
	version = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(version), "= "))
	if name == "" || version == "" {
		return "", "", false
	}
	return name, version, true
}

// gemDepName extracts the gem name from a DEPENDENCIES line such as
// "rails (~> 7.0.4)", a bare "pg", or a non-rubygems source marked with a
// trailing "!" ("foo-bar!").
func gemDepName(line string) string {
	if i := strings.Index(line, " ("); i > 0 {
		line = line[:i]
	}
	return strings.TrimSuffix(strings.TrimSpace(line), "!")
}
