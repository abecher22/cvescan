package repo

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ---------------------------------------------------------------------------
// gradle.lockfile
// ---------------------------------------------------------------------------

// parseGradleLockfile reads a gradle.lockfile, which Gradle writes when
// dependency locking is enabled. Each line pins one group:artifact at a
// version for the listed configurations. The file does not record which
// entries are direct, so they are reported as transitive.
func parseGradleLockfile(path string, data []byte) ([]Dependency, error) {
	var deps []Dependency
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		coord, configs, ok := strings.Cut(line, "=")
		if !ok || coord == "empty" {
			continue
		}
		name, version, ok := splitGradleCoord(coord)
		if !ok {
			continue
		}
		deps = append(deps, Dependency{
			Name:      name,
			Version:   version,
			Ecosystem: EcoMaven,
			Dev:       strings.Contains(configs, "test"),
		})
	}
	return deps, nil
}

// splitGradleCoord splits a gradle.lockfile coordinate of the form
// "group:artifact:version" into the OSV Maven name "group:artifact" and the
// version. A bare "name:version" is accepted as a fallback.
func splitGradleCoord(coord string) (name, version string, ok bool) {
	parts := strings.Split(coord, ":")
	switch len(parts) {
	case 3:
		return parts[0] + ":" + parts[1], parts[2], true
	case 2:
		return parts[0], parts[1], true
	default:
		return "", "", false
	}
}

// ---------------------------------------------------------------------------
// pom.xml
// ---------------------------------------------------------------------------

// pomDependency models one <dependency> element of a pom.xml.
type pomDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Optional   string `xml:"optional"`
}

// parsePomXml reads a pom.xml and collects every <dependency> it declares,
// including those inside build profiles. Dependencies listed under
// <dependencyManagement> are version constraints rather than requirements
// and are skipped.
func parsePomXml(path string, data []byte) ([]Dependency, error) {
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	inDepMgmt := 0
	var deps []Dependency
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parsing pom.xml: %w", err)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			switch el.Name.Local {
			case "dependencyManagement":
				inDepMgmt++
			case "dependency":
				if inDepMgmt > 0 {
					if err := skipElement(dec); err != nil {
						return nil, fmt.Errorf("parsing pom.xml: %w", err)
					}
					continue
				}
				var dep pomDependency
				if err := dec.DecodeElement(&dep, &el); err != nil {
					return nil, fmt.Errorf("parsing pom.xml: %w", err)
				}
				if d, ok := pomToDependency(dep); ok {
					deps = append(deps, d)
				}
			}
		case xml.EndElement:
			if el.Name.Local == "dependencyManagement" && inDepMgmt > 0 {
				inDepMgmt--
			}
		}
	}
	return deps, nil
}

// skipElement consumes tokens until the element whose start tag was just
// read has been closed, so a <dependency> inside dependencyManagement is
// ignored.
func skipElement(dec *xml.Decoder) error {
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch tok.(type) {
		case xml.StartElement:
			depth++
		case xml.EndElement:
			depth--
		}
	}
	return nil
}

// pomToDependency converts a parsed <dependency> element. A version that is
// empty or a property placeholder cannot be resolved and is listed as such.
func pomToDependency(dep pomDependency) (Dependency, bool) {
	if dep.GroupID == "" || dep.ArtifactID == "" {
		return Dependency{}, false
	}
	d := Dependency{
		Name:      dep.GroupID + ":" + dep.ArtifactID,
		Ecosystem: EcoMaven,
		Direct:    true,
		Dev:       strings.EqualFold(dep.Scope, "test") || strings.EqualFold(dep.Optional, "true"),
	}
	switch {
	case dep.Version == "":
		d.Unresolved = true
		d.Reason = "version not declared; managed elsewhere"
	case strings.Contains(dep.Version, "${"):
		d.Unresolved = true
		d.Reason = "version is a property reference"
	default:
		d.Version = dep.Version
	}
	return d, true
}
