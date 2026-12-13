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
// package of the distro package manager (dpkg, rpm, pacman), or a snap or
// flatpak application.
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
	case "homebrew", "dpkg", "rpm", "pacman", "snap", "flatpak":
		return true
	}
	return false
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
// /System/Applications), Homebrew formulae, and package-manager packages, or
// everything when all is true. The result is deduplicated by name, keeping
// the highest version seen.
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
		if cur, ok := byName[a.Name]; !ok || version.Compare(a.Version, cur.Version) > 0 {
			byName[a.Name] = a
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
