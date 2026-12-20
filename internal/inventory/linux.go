//go:build linux

package inventory

// The Linux inventory: the distro's package manager records every piece of
// installed software — dpkg on Debian and Ubuntu, rpm on Fedora, RHEL, and
// openSUSE, pacman on Arch. The enumerator queries whichever of them the
// system has, without root. Versions are reduced to the upstream form NVD
// CPE ranges are written against.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"

	"github.com/abecher22/cvescan/internal/version"
)

// ListApplications enumerates the installed software of the system: the
// packages of the distro package manager (dpkg, rpm, pacman — whichever
// the system has), plus any snap and flatpak applications, which live
// outside the distro database and are enumerated in addition to it.
func ListApplications(ctx context.Context) ([]App, error) {
	var (
		apps      []App
		distroErr error
		hasDistro bool
	)
	managers := []struct {
		bin  string
		list func(context.Context) ([]App, error)
	}{
		{"dpkg-query", listApplicationsDpkg},
		{"rpm", listApplicationsRpm},
		{"pacman", listApplicationsPacman},
	}
	for _, m := range managers {
		if _, err := exec.LookPath(m.bin); err == nil {
			hasDistro = true
			apps, distroErr = m.list(ctx)
			break
		}
	}

	// Snap and flatpak installs are best-effort: a manager that is present
	// but fails to answer simply contributes nothing.
	sandboxed := []struct {
		bin  string
		list func(context.Context) ([]App, error)
	}{
		{"snap", listApplicationsSnap},
		{"flatpak", listApplicationsFlatpak},
	}
	for _, s := range sandboxed {
		if _, err := exec.LookPath(s.bin); err != nil {
			continue
		}
		extra, err := s.list(ctx)
		if err != nil {
			continue
		}
		apps = append(apps, extra...)
	}

	if distroErr != nil {
		return nil, distroErr
	}
	if !hasDistro && len(apps) == 0 {
		return nil, fmt.Errorf("no supported package manager found (dpkg, rpm, pacman, snap, or flatpak)")
	}
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps, nil
}

// listApplicationsDpkg returns every installed package of the dpkg database
// as application inventory entries, sorted by name. The path is empty: the
// package database records no per-package install location. The query also
// asks for the source package and the full packaged version, which the distro
// security data (OSV) is keyed on.
func listApplicationsDpkg(ctx context.Context) ([]App, error) {
	cmd := exec.CommandContext(ctx, "dpkg-query", "-W",
		"-f=${binary:Package}\t${source:Package}\t${Version}\t${db:Status-Status}\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, fmt.Errorf("dpkg-query not found")
		}
		return nil, fmt.Errorf("dpkg-query failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	apps := parseDpkgQuery(string(out))
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps, nil
}

// parseDpkgQuery parses the output of
// "dpkg-query -W -f='${binary:Package}\t${source:Package}\t${Version}\t${db:Status-Status}\n'",
// keeping only installed packages: the database also holds entries whose
// software was removed (config-files) or never fully installed. Version is
// reduced to the upstream form NVD CPE ranges are written against; the full
// packaged version and the source package ride along for the distro security
// data.
func parseDpkgQuery(out string) []App {
	var apps []App
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 4 {
			continue
		}
		name := strings.TrimSpace(fields[0])
		source := strings.TrimSpace(fields[1])
		ver := strings.TrimSpace(fields[2])
		status := strings.TrimSpace(fields[3])
		if name == "" || status != "installed" {
			continue
		}
		apps = append(apps, App{
			Name:           name,
			Version:        version.Normalize(dpkgUpstreamVersion(ver)),
			Source:         "dpkg",
			PackageVersion: ver,
			SourceName:     source,
		})
	}
	return apps
}

// dpkgUpstreamVersion reduces a dpkg version to the upstream form NVD CPE
// ranges are written against. A dpkg version is
// "[epoch:]upstream_version[-debian_revision]" (deb-version(7)): the epoch
// is dropped, and dpkg itself breaks the version apart at the last hyphen
// to separate the upstream version from the Debian revision. The "+really"
// rollback convention is honored: the part following it is the true upstream
// version.
func dpkgUpstreamVersion(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		if _, err := strconv.ParseUint(v[:i], 10, 64); err == nil {
			v = v[i+1:]
		}
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	if i := strings.LastIndex(v, "+really"); i >= 0 {
		v = v[i+len("+really"):]
	}
	return v
}

// listApplicationsRpm returns every installed package of the rpm database
// (Fedora, RHEL, openSUSE), sorted by name. The query asks for the upstream
// version and the distro release, so the packaged version — what the SBOM's
// Package URL is written against — can be recorded alongside.
func listApplicationsRpm(ctx context.Context) ([]App, error) {
	cmd := exec.CommandContext(ctx, "rpm", "-qa", "--queryformat=%{NAME}\t%{VERSION}\t%{RELEASE}\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, fmt.Errorf("rpm not found")
		}
		return nil, fmt.Errorf("rpm failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	apps := parseRpmQuery(string(out))
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps, nil
}

// parseRpmQuery parses the output of "rpm -qa --queryformat", one
// name, upstream-version, and distro-release triple per line. Version is the
// upstream form NVD CPE ranges are written against; the packaged version —
// what the SBOM's Package URL is written against — combines the two.
func parseRpmQuery(out string) []App {
	var apps []App
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimSpace(fields[0])
		ver := strings.TrimSpace(fields[1])
		if name == "" {
			continue
		}
		app := App{
			Name:    name,
			Version: version.Normalize(ver),
			Source:  "rpm",
		}
		// The packaged version carries the distro release; a package with
		// no release records the upstream version alone.
		rel := ""
		if len(fields) > 2 {
			rel = strings.TrimSpace(fields[2])
		}
		if rel != "" {
			app.PackageVersion = ver + "-" + rel
		} else {
			app.PackageVersion = ver
		}
		apps = append(apps, app)
	}
	return apps
}

// listApplicationsPacman returns every installed package of the pacman
// database (Arch), sorted by name.
func listApplicationsPacman(ctx context.Context) ([]App, error) {
	cmd := exec.CommandContext(ctx, "pacman", "-Q")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, fmt.Errorf("pacman not found")
		}
		return nil, fmt.Errorf("pacman failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	apps := parsePacmanQuery(string(out))
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps, nil
}

// parsePacmanQuery parses the output of "pacman -Q": one "name version"
// pair per line. The version is the packaged form; the packaging revision
// is dropped.
func parsePacmanQuery(out string) []App {
	var apps []App
	for _, line := range strings.Split(out, "\n") {
		name, ver, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		ver = strings.TrimSpace(ver)
		if name == "" {
			continue
		}
		apps = append(apps, App{
			Name:    name,
			Version: version.Normalize(pacmanUpstreamVersion(ver)),
			Source:  "pacman",
		})
	}
	return apps
}

// pacmanUpstreamVersion reduces an Arch version to the upstream form NVD CPE
// ranges are written against. An Arch version is "[epoch:]pkgver-pkgrel":
// the epoch is dropped and pkgrel is the part after the last hyphen.
func pacmanUpstreamVersion(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		if _, err := strconv.ParseUint(v[:i], 10, 64); err == nil {
			v = v[i+1:]
		}
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	return v
}

// listApplicationsSnap returns the installed snaps. "snap list" prints one
// line per snap — "Name Version Rev Tracking Publisher Notes" — and snap
// names cannot contain spaces, so splitting the line on whitespace is safe.
func listApplicationsSnap(ctx context.Context) ([]App, error) {
	cmd := exec.CommandContext(ctx, "snap", "list")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("snap list failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	apps := parseSnapList(string(out))
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps, nil
}

// parseSnapList parses the output of "snap list", keeping one entry per
// snap. The header line is skipped; the version is reduced to the upstream
// form snapd's packaging revision allows.
func parseSnapList(out string) []App {
	var apps []App
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name, ver := fields[0], fields[1]
		if name == "" || name == "Name" {
			continue // the header line
		}
		apps = append(apps, App{
			Name:    name,
			Version: version.Normalize(snapUpstreamVersion(ver)),
			Source:  "snap",
		})
	}
	return apps
}

// snapUpstreamVersion reduces a snap version to the upstream form NVD CPE
// ranges are written against. snapd appends a numeric packaging revision
// after a hyphen ("138.0.4-1"); the suffix is dropped when it is purely
// numeric, so a version that genuinely contains a hyphen ("3.0.6-rc1")
// survives.
func snapUpstreamVersion(v string) string {
	i := strings.LastIndexByte(v, '-')
	if i < 0 {
		return v
	}
	suffix := v[i+1:]
	if suffix == "" || !isAllDigits(suffix) {
		return v
	}
	return v[:i]
}

// isAllDigits reports whether s is non-empty and made entirely of digits.
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// listApplicationsFlatpak returns the installed flatpak applications. The
// query asks flatpak for exactly two columns — name and version — which
// flatpak (1.2 and newer) renders one line per application. An older
// flatpak that rejects the option simply fails, and the scan proceeds
// without flatpak.
func listApplicationsFlatpak(ctx context.Context) ([]App, error) {
	cmd := exec.CommandContext(ctx, "flatpak", "list", "--app", "--columns=name,version")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("flatpak list failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	apps := parseFlatpakList(string(out))
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps, nil
}

// parseFlatpakList parses the two-column output of
// "flatpak list --app --columns=name,version". The version is the last
// field of each line and application names may contain spaces, so the name
// is everything before it. The header line is skipped.
func parseFlatpakList(out string) []App {
	var apps []App
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.Join(fields[:len(fields)-1], " ")
		if name == "Name" {
			continue // the header line
		}
		apps = append(apps, App{
			Name:    name,
			Version: version.Normalize(fields[len(fields)-1]),
			Source:  "flatpak",
		})
	}
	return apps
}

// OSVersion returns the distribution's human-readable name and version
// from /etc/os-release, e.g. "Ubuntu 24.04.3 LTS".
func OSVersion(_ context.Context) (string, error) {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "", fmt.Errorf("reading /etc/os-release: %w", err)
	}
	if v := parseOSRelease(string(data)); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("no usable product name in /etc/os-release")
}

// DiskApplications is a no-op on Linux, where .app bundles do not exist;
// the distro package manager inventory is complete without it.
func DiskApplications(ctx context.Context, known map[string]bool) ([]App, error) {
	return nil, nil
}

// KernelRelease returns the running kernel's release as uname -r reports it
// ("6.8.0-52-generic") together with the upstream version NVD CPE ranges are
// written against ("6.8.0"). The two are equal when the kernel carries no
// distribution suffix. The kernel is the OS scan target on Linux; other
// platforms report their OS through OSVersion instead.
func KernelRelease(ctx context.Context) (release, upstream string, err error) {
	out, err := exec.CommandContext(ctx, "uname", "-r").Output()
	if err != nil {
		return "", "", fmt.Errorf("uname -r failed: %w", err)
	}
	release = strings.TrimSpace(string(out))
	upstream = kernelUpstreamVersion(release)
	if upstream == "" {
		return "", "", fmt.Errorf("uname -r returned no version")
	}
	return release, upstream, nil
}

// kernelUpstreamVersion cuts the distribution suffix off a uname -r
// version: distros append it after the upstream version ("6.8.0-52-generic"
// on Ubuntu, "6.8.9-200.fc38.x86_64" on Fedora, "6.1.0-18-amd64" on
// Debian), and NVD writes kernel CPEs against the upstream form.
func kernelUpstreamVersion(v string) string {
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	return v
}

// parseOSRelease picks the human-readable product description from the
// key=value content of /etc/os-release: PRETTY_NAME when present, else NAME
// with VERSION_ID.
func parseOSRelease(content string) string {
	vals := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		vals[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(val), `"'`)
	}
	if p := vals["PRETTY_NAME"]; p != "" {
		return p
	}
	name, ver := vals["NAME"], vals["VERSION_ID"]
	if name != "" && ver != "" {
		return name + " " + ver
	}
	return name
}
