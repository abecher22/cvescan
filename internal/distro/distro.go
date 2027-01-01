// Package distro maps a Linux distribution to the OSV.dev ecosystem its
// security data is published under. Distro packages are scanned against the
// distro's own vulnerability data — which records backported fixes — instead
// of upstream NVD CPE matching, which cannot see them and so reports a
// backported package as still vulnerable.
//
// The mapping is deliberately conservative: a distribution is listed only
// when OSV publishes its security data under a known ecosystem and the
// installed package's version is the form that data is written against.
// Anything else reports no ecosystem, and the caller falls back to NVD.
package distro

import (
	"os"
	"strings"
)

// osReleasePath is the file cvescan reads the distribution identity from. It
// is a var so tests can point it at a fixture.
var osReleasePath = "/etc/os-release"

// debianCovered and ubuntuCovered list the releases OSV actually publishes
// security data for, verified by querying the OSV API: Debian majors 7
// through 14, and the Ubuntu releases the API returns data for. Debian 6 and
// earlier and Ubuntu's interim and EOL releases are absent because the API
// answers queries for them with zero vulnerabilities rather than an error —
// without this gate a scan of an unsupported release would silently report
// clean instead of falling back to NVD.
var debianCovered = map[string]bool{
	"7":  true,
	"8":  true,
	"9":  true,
	"10": true,
	"11": true,
	"12": true,
	"13": true,
	"14": true,
}

// alpineCovered lists the Alpine releases OSV actually publishes security
// data for, verified by querying the OSV API: base releases 3.9 through
// 3.24. OSV names the ecosystem "Alpine:v3.20" — with the "v" — and writes
// the records against the full "-rN" packaged version, so the packages
// cvescan inventories from an image's /lib/apk/db/installed are the form
// that data is keyed on. Older releases answer with zero vulnerabilities
// rather than an error, which is why they are gated out here.
var alpineCovered = map[string]bool{
	"3.9":  true,
	"3.10": true,
	"3.11": true,
	"3.12": true,
	"3.13": true,
	"3.14": true,
	"3.15": true,
	"3.16": true,
	"3.17": true,
	"3.18": true,
	"3.19": true,
	"3.20": true,
	"3.21": true,
	"3.22": true,
	"3.23": true,
	"3.24": true,
}

var ubuntuCovered = map[string]bool{
	"14.04": true,
	"16.04": true,
	"18.04": true,
	"20.04": true,
	"22.04": true,
	"24.04": true,
	"25.10": true,
	"26.04": true,
	"26.10": true,
}

// Ecosystem returns the OSV.dev ecosystem the distribution described by the
// /etc/os-release content is published under, and whether cvescan scans that
// distribution's packages against the distro's own security data. ok is
// false for a distribution OSV does not cover, or an os-release without a
// usable release identity: the caller falls back to NVD CPE matching.
func Ecosystem(osRelease string) (string, bool) {
	vals := parse(osRelease)
	release := strings.TrimSpace(vals["VERSION_ID"])
	if release == "" && strings.ToLower(strings.TrimSpace(vals["ID"])) == "alpine" {
		// Alpine's os-release carries no VERSION_ID: its release is in
		// PRETTY_NAME ("Alpine Linux v3.20").
		release = alpineReleaseFromPretty(vals["PRETTY_NAME"])
	}
	if release == "" {
		return "", false
	}
	switch strings.ToLower(strings.TrimSpace(vals["ID"])) {
	case "debian":
		// Debian's VERSION_ID is already the release number ("12"). Only
		// majors OSV covers get an ecosystem; anything else falls back to NVD.
		if major := majorVersion(release); debianCovered[major] {
			return "Debian:" + major, true
		}
	case "ubuntu":
		// Ubuntu's VERSION_ID is the release ("24.04"). OSV files LTS and
		// non-LTS records under ecosystems that resolve from this base form,
		// but only for the releases it covers; anything else falls back to NVD.
		if ubuntuCovered[release] {
			return "Ubuntu:" + release, true
		}
	case "alpine":
		// Alpine's VERSION_ID is the full release ("3.20.10"); OSV keys
		// Alpine's data by base release and names the ecosystem with the
		// "v" prefix ("Alpine:v3.20").
		if base := alpineBaseRelease(release); alpineCovered[base] {
			return "Alpine:v" + base, true
		}
	}
	return "", false
}

// Detect reads /etc/os-release and reports the distribution's OSV ecosystem.
// A missing or unreadable file — a non-Linux host — reports no ecosystem.
func Detect() (string, bool) {
	data, err := os.ReadFile(osReleasePath)
	if err != nil {
		return "", false
	}
	return Ecosystem(string(data))
}

// Identity is the distribution identity a Package URL is built from: the
// family that namespaces the purl ("debian", "ubuntu", "fedora", …) and the
// release that qualifies it (the os-release VERSION_ID).
type Identity struct {
	Family  string
	Release string
}

// ParseIdentity extracts the distribution identity from the content of an
// /etc/os-release file. The family is the lowercased ID field; the release is
// the VERSION_ID field. Either is empty when the file does not carry it.
func ParseIdentity(osRelease string) Identity {
	vals := parse(osRelease)
	return Identity{
		Family:  strings.ToLower(strings.TrimSpace(vals["ID"])),
		Release: strings.TrimSpace(vals["VERSION_ID"]),
	}
}

// DetectIdentity reads /etc/os-release and reports the distribution identity.
// A missing or unreadable file — a non-Linux host — reports the zero identity.
func DetectIdentity() Identity {
	data, err := os.ReadFile(osReleasePath)
	if err != nil {
		return Identity{}
	}
	return ParseIdentity(string(data))
}

// parse extracts the key=value fields of an /etc/os-release file. Values may
// be double- or single-quoted; the quotes are stripped.
func parse(content string) map[string]string {
	vals := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		vals[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(val), `"'`)
	}
	return vals
}

// alpineReleaseFromPretty extracts the release of an Alpine PRETTY_NAME:
// the last field of "Alpine Linux v3.20", with its leading "v" dropped. It
// reports "" when the name carries no such field.
func alpineReleaseFromPretty(pretty string) string {
	fields := strings.Fields(pretty)
	if len(fields) == 0 {
		return ""
	}
	return strings.TrimPrefix(fields[len(fields)-1], "v")
}

// alpineBaseRelease returns the base release of an Alpine VERSION_ID: the
// major.minor of "3.20.10". OSV publishes Alpine's security data per base
// release, so the point release is dropped.
func alpineBaseRelease(release string) string {
	parts := strings.Split(release, ".")
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	return release
}

// majorVersion returns the leading component of a dotted release ("9.4" → "9").
func majorVersion(release string) string {
	if i := strings.IndexByte(release, '.'); i >= 0 {
		return release[:i]
	}
	return release
}
