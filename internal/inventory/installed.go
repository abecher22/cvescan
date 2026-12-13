package inventory

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/abecher22/cvescan/internal/extensions"
	"github.com/abecher22/cvescan/internal/version"
)

// The kinds of software the installed-software list covers.
const (
	KindApplication = "application"
	KindExtension   = "extension"
)

// Item is one piece of installed software: an application or a browser
// extension, with its installed date.
type Item struct {
	Name    string
	Version string
	// Kind is KindApplication or KindExtension.
	Kind string
	// Browser names the browser hosting the extension; "" for applications.
	Browser string
	// Path is the app bundle, extension directory, or .xpi file.
	Path string
	// InstalledAt is the date the software was installed on this machine —
	// the bundle's creation (birth) time. It is the zero time when unknown.
	InstalledAt time.Time
}

// Bundle is one pass of the installed-software enumeration: the raw
// application inventory (system_profiler, disk bundles, Homebrew formulae,
// or the distro package manager on Linux), the browser extensions, and the
// dated software list built from them. The TUI runs one pass at startup and
// shares it between the scan and the installed-software screen.
type Bundle struct {
	Apps       []App
	Extensions []extensions.Extension
	Software   []Item
	// Err is set when the application enumeration failed; the other fields
	// hold whatever succeeded.
	Err error
}

// ListBundle performs the full enumeration in one pass. The disk
// enumeration, Homebrew, language packages, and individual date lookups
// are best-effort; only a failed application enumeration sets Err.
func ListBundle(ctx context.Context) Bundle {
	apps, err := ListApplications(ctx)
	if err != nil {
		return Bundle{Err: err}
	}
	known := make(map[string]bool, len(apps))
	for _, a := range apps {
		known[strings.ToLower(a.Name)] = true
	}
	if extra, err := DiskApplications(ctx, known); err == nil {
		apps = append(apps, extra...)
	}
	apps = append(apps, HomebrewApplications(ctx)...)
	apps = append(apps, LanguagePackages(ctx)...)
	exts := extensions.List()
	return Bundle{
		Apps:       apps,
		Extensions: exts,
		Software:   buildItems(apps, exts),
	}
}

// buildItems turns enumerated applications and extensions into the software
// list. It is split out from ListBundle so tests can feed it fixtures.
func buildItems(apps []App, exts []extensions.Extension) []Item {
	var items []Item
	for _, a := range selectInstalledApps(apps) {
		items = append(items, Item{
			Name:        a.Name,
			Version:     a.Version,
			Kind:        KindApplication,
			Path:        a.Path,
			InstalledAt: installedAt(a.Path),
		})
	}
	for _, e := range exts {
		items = append(items, Item{
			Name:        e.Name,
			Version:     e.Version,
			Kind:        KindExtension,
			Browser:     e.Browser,
			Path:        e.Path,
			InstalledAt: installedAt(e.Path),
		})
	}
	return items
}

// selectInstalledApps narrows the raw inventory to user-facing software:
// bundles under /Applications, /System/Applications, or ~/Applications,
// Homebrew formulae, and package-manager packages, deduplicated by name
// keeping the highest version. It mirrors SelectScanTargets, extended with
// the user's own Applications directory.
func selectInstalledApps(apps []App) []App {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	return selectInstalledAppsIn(apps, home)
}

// selectInstalledAppsIn is selectInstalledApps with the home directory
// injected, so tests can point it at a fixture.
func selectInstalledAppsIn(apps []App, home string) []App {
	userApps := ""
	if home != "" {
		userApps = filepath.Join(home, "Applications") + string(filepath.Separator)
	}
	byName := make(map[string]App)
	for _, a := range apps {
		if !managedSource(a.Source) &&
			!strings.HasPrefix(a.Path, "/Applications/") &&
			!strings.HasPrefix(a.Path, "/System/Applications/") &&
			!(userApps != "" && strings.HasPrefix(a.Path, userApps)) {
			continue
		}
		// The dedup key matches SelectScanTargets: name plus scan path,
		// so a language package beside an application of the same name is
		// listed as the separate piece of software it is.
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

// installedAt returns the installed date of the file or directory at path —
// its creation (birth) time, which for app bundles and extension folders is
// when they landed on this machine. It returns the zero time when the date
// is unavailable. It is a var so tests can stub it.
var installedAt = func(path string) time.Time {
	// BSD stat reports the birth time with -f %B; GNU stat uses -c %W and
	// prints "0" or "-" when the filesystem records no birth time.
	flag, format := "-f", "%B"
	if runtime.GOOS != "darwin" {
		flag, format = "-c", "%W"
	}
	out, err := exec.Command("stat", flag, format, path).Output()
	if err != nil {
		return time.Time{}
	}
	secs, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil || secs <= 0 {
		return time.Time{}
	}
	return time.Unix(secs, 0)
}
