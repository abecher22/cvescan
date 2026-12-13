package inventory

import (
	"context"
	"fmt"
	"runtime"
	"sort"
	"strings"

	"cvescan/internal/version"
)

// App is one installed piece of software: an application bundle (a
// system_profiler entry or one found on disk), a Homebrew formula, a
// package of the distro package manager (dpkg, rpm, pacman), a snap or
// flatpak application, or a language package (pip, npm, gem, cargo, go
// install).
type App struct {
	Name    string
	Version string
	Path    string
	Source  string
}

// managedSource reports whether source names a package or formula manager
// whose entries are all scan targets — unlike system_profiler entries, which
// are narrowed by installation path.
func managedSource(source string) bool {
	switch source {
	case "homebrew", "dpkg", "rpm", "pacman", "snap", "flatpak",
		"pip", "npm", "gem", "cargo", "gobin":
		return true
	}
	return false
}

// Ecosystem returns the OSV package ecosystem an inventory source's
// packages live in ("PyPI", "npm", …), or "" when the source is scanned
// through the NVD CPE dictionary instead. It decides both the scan path a
// target takes and, with the name, what counts as one piece of software
// (see SelectScanTargets).
func Ecosystem(source string) string {
	switch source {
	case "pip":
		return "PyPI"
	case "npm":
		return "npm"
	case "gem":
		return "RubyGems"
	case "cargo":
		return "crates.io"
	case "gobin":
		return "Go"
	}
	return ""
}

// ListApplications returns the installed software of this platform, sorted
// by name: the application bundles a Mac's system knows about, or — on
// Linux — the packages of the distro's package manager plus any snap and
// flatpak applications. No deduplication is performed; use SelectScanTargets
// for that.
func ListApplications(ctx context.Context) ([]App, error) {
	switch runtime.GOOS {
	case "darwin":
		return listApplicationsSystemProfiler(ctx)
	case "linux":
		return listApplicationsLinux(ctx)
	default:
		return nil, fmt.Errorf("software enumeration is not implemented for %s", runtime.GOOS)
	}
}

// SelectScanTargets narrows the inventory down to what should be scanned:
// by default only "real" applications (paths under /Applications or
// /System/Applications), Homebrew formulae, package-manager packages, and
// language packages, or everything when all is true. The result is
// deduplicated by name and scan path, keeping the highest version seen: two
// entries sharing a name that would scan through the same pipeline are one
// piece of software, but a language package and an application (or a
// package of another ecosystem) sharing a name are not — they are separate
// targets of separate data sources.
func SelectScanTargets(apps []App, all bool) []App {
	var candidates []App
	for _, a := range apps {
		if all || managedSource(a.Source) ||
			strings.HasPrefix(a.Path, "/Applications/") ||
			strings.HasPrefix(a.Path, "/System/Applications/") {
			candidates = append(candidates, a)
		}
	}

	byName := make(map[string]App)
	for _, a := range candidates {
		key := a.Name + "\x00" + Ecosystem(a.Source)
		if cur, ok := byName[key]; !ok || version.Compare(a.Version, cur.Version) > 0 {
			byName[key] = a
		}
	}

	out := make([]App, 0, len(byName))
	for _, a := range byName {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

// OSVersion returns the operating system version a scan reports: the macOS
// product version on a Mac ("26.1"), the distribution's name and version on
// Linux ("Ubuntu 24.04.3 LTS").
func OSVersion(ctx context.Context) (string, error) {
	switch runtime.GOOS {
	case "darwin":
		return macOSVersion(ctx)
	case "linux":
		return osVersionLinux()
	default:
		return "", fmt.Errorf("OS version detection is not implemented for %s", runtime.GOOS)
	}
}
