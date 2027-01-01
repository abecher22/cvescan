package image

import (
	"strings"

	"github.com/abecher22/cvescan/internal/version"
)

// parseDpkgStatus parses the state of an image's dpkg database, the
// /var/lib/dpkg/status file (or its legacy /etc/dpkg/status location):
// stanzas of "key: value" lines separated by blank lines. A stanza is the
// package's record, and only records whose Status field ends in "installed"
// are installed — the field is "install ok installed", so the last word is
// the state, and the other states (uninstalled, half-installed, …) carry
// packages that are not present in the image.
func parseDpkgStatus(data string) []Pkg {
	var pkgs []Pkg
	for _, stanza := range strings.Split(data, "\n\n") {
		fields := dpkgStanzaFields(stanza)
		if fields["Package"] == "" || fields["Version"] == "" {
			continue
		}
		status := fields["Status"]
		if status == "" || lastWord(status) != "installed" {
			continue
		}
		name := fields["Package"]
		source := name
		if s := fields["Source"]; s != "" {
			source = firstWord(s)
		}
		pkgs = append(pkgs, Pkg{
			Source:         "dpkg",
			Name:           name,
			Version:        version.DebianUpstream(fields["Version"]),
			PackageVersion: fields["Version"],
			SourceName:     source,
		})
	}
	return pkgs
}

// dpkgStanzaFields splits one status stanza into its "key: value" fields.
// A field's value may be empty; keys are case-sensitive as dpkg writes
// them (Package, Source, Version, Status).
func dpkgStanzaFields(stanza string) map[string]string {
	fields := map[string]string{}
	for _, line := range strings.Split(stanza, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		fields[key] = strings.TrimSpace(val)
	}
	return fields
}

// firstWord reports the first whitespace-separated word of s; "" when s has
// none.
func firstWord(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// lastWord reports the last whitespace-separated word of s; "" when s has
// none.
func lastWord(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[len(fields)-1]
}
