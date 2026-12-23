package extensions

import (
	"archive/zip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/abecher22/cvescan/internal/version"
)

// Browser extensions live inside the browsers themselves rather than in
// the application inventory, so they are enumerated separately from the
// profile directories browsers keep: ~/Library/Application Support on a Mac,
// the XDG config directory (~/.config) and the Firefox profile roots on
// Linux. This lets them be scanned like any other installed software.
//
// Safari extensions are deliberately not covered: they are installed and
// managed by the App Store, and their containers under ~/Library/Containers
// hold only per-extension data — there is no reliable on-disk bundle to
// enumerate.

// Extension is one browser extension found in a browser profile.
type Extension struct {
	Browser string // e.g. "Chrome", "Edge", "Firefox"
	Name    string // display name from the extension manifest
	ID      string // extension ID (Chromium) or add-on ID (Firefox)
	Version string // version declared by the manifest
	Path    string // directory holding manifest.json, or the .xpi file
}

// extManifest is the subset of a browser-extension manifest.json the
// scanner needs. Chromium and Firefox share the format; the gecko ID
// fields are Firefox-specific.
type extManifest struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	DefaultLocale string `json:"default_locale"`

	BrowserSpecificSettings struct {
		Gecko struct {
			ID string `json:"id"`
		} `json:"gecko"`
	} `json:"browser_specific_settings"`
	Applications struct {
		Gecko struct {
			ID string `json:"id"`
		} `json:"gecko"`
	} `json:"applications"`
}

// extensionManifest is a parsed manifest with its display name resolved.
type extensionManifest struct {
	name    string
	version string
	id      string // gecko add-on ID, when the manifest declares one
}

// browserProfile is one Chromium-family browser: its display name and the
// directory, relative to the platform's config base, that keeps its
// profiles.
type browserProfile struct{ name, dir string }

// darwinChromiumBrowsers are the browsers whose profiles keep extensions
// under an "Extensions" subdirectory. The paths are relative to
// ~/Library/Application Support. DuckDuckGo and Arc are macOS-only
// browsers.
var darwinChromiumBrowsers = []browserProfile{
	{"Chrome", "Google/Chrome"},
	{"Chrome Canary", "Google/Chrome Canary"},
	{"Chrome Dev", "Google/Chrome Dev"},
	{"Chrome Beta", "Google/Chrome Beta"},
	{"Chromium", "Chromium"},
	{"Edge", "Microsoft Edge"},
	{"Edge Beta", "Microsoft Edge Beta"},
	{"Edge Dev", "Microsoft Edge Dev"},
	{"Edge Canary", "Microsoft Edge Canary"},
	{"Brave", "BraveSoftware/Brave-Browser"},
	{"Vivaldi", "Vivaldi"},
	{"Vivaldi Snapshot", "Vivaldi Snapshot"},
	{"Opera", "com.operasoftware.Opera"},
	{"DuckDuckGo", "com.duckduckgo.macos.browser"},
	{"Arc", "Arc"},
}

// linuxChromiumBrowsers are the same family under the XDG config directory
// (~/.config, or $XDG_CONFIG_HOME). Edge has no Canary channel on Linux;
// Chrome's channel directories follow the names Chromium itself uses.
var linuxChromiumBrowsers = []browserProfile{
	{"Chrome", "google-chrome"},
	{"Chrome Beta", "google-chrome-beta"},
	{"Chrome Dev", "google-chrome-unstable"},
	{"Chrome Canary", "google-chrome-canary"},
	{"Chromium", "chromium"},
	{"Edge", "microsoft-edge"},
	{"Edge Beta", "microsoft-edge-beta"},
	{"Edge Dev", "microsoft-edge-dev"},
	{"Brave", "BraveSoftware/Brave-Browser"},
	{"Vivaldi", "vivaldi"},
	{"Vivaldi Snapshot", "vivaldi-snapshot"},
	{"Opera", "opera"},
}

// sandboxedBrowser is a Chromium-family browser installed through a sandbox
// (snap or flatpak): its display name, the sandbox identifier — the snap name
// or the flatpak app ID — and the config directory the sandbox keeps under
// that identifier.
type sandboxedBrowser struct{ name, sandbox, dir string }

// linuxChromiumSnapBrowsers are the Chromium-family browsers that ship a
// snap. The snap sandbox keeps its home under ~/snap/<name>/current and its
// config under ~/snap/<name>/current/.config.
var linuxChromiumSnapBrowsers = []sandboxedBrowser{
	{"Brave", "brave", "BraveSoftware/Brave-Browser"},
	{"Chromium", "chromium", "chromium"},
	{"Opera", "opera", "opera"},
}

// linuxChromiumFlatpakBrowsers are the Chromium-family browsers that ship a
// flatpak. The flatpak sandbox keeps its config under
// ~/.var/app/<app-id>/config.
var linuxChromiumFlatpakBrowsers = []sandboxedBrowser{
	{"Brave", "com.brave.Browser", "BraveSoftware/Brave-Browser"},
	{"Chromium", "org.chromium.Chromium", "chromium"},
	{"Edge", "com.microsoft.Edge", "microsoft-edge"},
	{"Vivaldi", "com.vivaldi.Vivaldi", "vivaldi"},
}

// List enumerates every browser extension on disk, across all supported
// browsers of this platform. It is best-effort: unreadable or malformed
// profiles are skipped rather than reported as errors.
func List() []Extension {
	switch runtime.GOOS {
	case "darwin":
		support, err := appSupportDir()
		if err != nil {
			return nil
		}
		return ListIn(support)
	case "linux":
		configDir, err := os.UserConfigDir()
		if err != nil {
			return nil
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		return linuxExtensions(configDir, home)
	default:
		return nil
	}
}

// appSupportDir returns the directory browsers keep their profiles in.
func appSupportDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "Application Support"), nil
}

// ListIn enumerates extensions under one Application Support directory; it
// is split out so tests can point it at a fixture tree.
func ListIn(support string) []Extension {
	var exts []Extension
	for _, b := range darwinChromiumBrowsers {
		exts = append(exts, chromiumExtensions(b.name, filepath.Join(support, b.dir))...)
	}
	exts = append(exts, firefoxExtensions(filepath.Join(support, "Firefox", "Profiles"))...)
	return dedupeExtensions(exts)
}

// linuxExtensions enumerates extensions under the XDG config directory, the
// snap and flatpak sandboxes of the Chromium-family browsers, and the Linux
// Firefox profile roots; it is split out so tests can point it at a fixture
// tree.
func linuxExtensions(configDir, home string) []Extension {
	var exts []Extension
	for _, b := range linuxChromiumBrowsers {
		exts = append(exts, chromiumExtensions(b.name, filepath.Join(configDir, b.dir))...)
	}
	for _, b := range linuxChromiumSnapBrowsers {
		exts = append(exts, chromiumExtensions(b.name, filepath.Join(home, "snap", b.sandbox, "current", ".config", b.dir))...)
	}
	for _, b := range linuxChromiumFlatpakBrowsers {
		exts = append(exts, chromiumExtensions(b.name, filepath.Join(home, ".var", "app", b.sandbox, "config", b.dir))...)
	}
	for _, root := range linuxFirefoxRoots(home) {
		exts = append(exts, firefoxExtensions(root)...)
	}
	return dedupeExtensions(exts)
}

// linuxFirefoxRoots are the Firefox profile roots of a Linux home directory:
// the native install, the Ubuntu snap, and the flatpak install. The profile
// directories sit directly under the root — there is no "Profiles" level as
// on a Mac — with profiles.ini alongside them.
func linuxFirefoxRoots(home string) []string {
	return []string{
		filepath.Join(home, ".mozilla", "firefox"),
		filepath.Join(home, "snap", "firefox", "common", ".mozilla", "firefox"),
		filepath.Join(home, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox"),
	}
}

// chromiumExtensions returns the extensions of one Chromium-family
// browser. Profiles usually sit directly under the base directory; some
// browsers (Arc) nest them one level deeper.
func chromiumExtensions(browser, base string) []Extension {
	profiles, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var exts []Extension
	for _, profile := range profiles {
		if !profile.IsDir() {
			continue
		}
		pdir := filepath.Join(base, profile.Name())
		exts = append(exts, chromiumProfileExtensions(browser, filepath.Join(pdir, "Extensions"))...)
		// Nested layout: <base>/<dir>/<profile>/Extensions (Arc).
		inner, err := os.ReadDir(pdir)
		if err != nil {
			continue
		}
		for _, e := range inner {
			if e.IsDir() {
				exts = append(exts, chromiumProfileExtensions(browser, filepath.Join(pdir, e.Name(), "Extensions"))...)
			}
		}
	}
	return exts
}

// chromiumProfileExtensions reads one profile's Extensions directory,
// laid out as <id>/<version>/manifest.json. The version directory name
// carries a Chrome revision suffix (e.g. "8.12.48.25_0"), so the version
// is taken from the manifest, not the directory.
func chromiumProfileExtensions(browser, dir string) []Extension {
	ids, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var exts []Extension
	for _, id := range ids {
		if !id.IsDir() {
			continue // e.g. the "Temp" scratch directory
		}
		idDir := filepath.Join(dir, id.Name())
		versions, err := os.ReadDir(idDir)
		if err != nil {
			continue
		}
		for _, v := range versions {
			if !v.IsDir() {
				continue
			}
			verDir := filepath.Join(idDir, v.Name())
			m, ok := readDirManifest(verDir)
			if !ok {
				continue
			}
			exts = append(exts, Extension{
				Browser: browser,
				Name:    m.name,
				ID:      id.Name(),
				Version: m.version,
				Path:    verDir,
			})
		}
	}
	return exts
}

// firefoxExtensions returns the add-ons of every Firefox profile. The root
// is the profile root directory holding the profile directories themselves:
// ~/Library/Application Support/Firefox/Profiles on a Mac,
// ~/.mozilla/firefox on a native Linux install. Profiles keep extensions
// under "extensions/" as .xpi archives (the normal case) or unpacked
// directories (development add-ons).
func firefoxExtensions(profileRoot string) []Extension {
	profiles, err := os.ReadDir(profileRoot)
	if err != nil {
		return nil
	}
	var exts []Extension
	for _, p := range profiles {
		if !p.IsDir() {
			continue
		}
		extDir := filepath.Join(profileRoot, p.Name(), "extensions")
		entries, err := os.ReadDir(extDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			path := filepath.Join(extDir, e.Name())
			var m extensionManifest
			var ok bool
			switch {
			case strings.HasSuffix(e.Name(), ".xpi"):
				m, ok = readXPIManifest(path)
			case e.IsDir():
				m, ok = readDirManifest(path)
			default:
				continue
			}
			if !ok {
				continue
			}
			id := m.id
			if id == "" {
				id = strings.TrimSuffix(e.Name(), ".xpi")
			}
			exts = append(exts, Extension{
				Browser: "Firefox",
				Name:    m.name,
				ID:      id,
				Version: m.version,
				Path:    path,
			})
		}
	}
	return exts
}

// readDirManifest parses the manifest of an unpacked extension directory.
func readDirManifest(dir string) (extensionManifest, bool) {
	open := func(rel string) ([]byte, bool) {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		return data, err == nil
	}
	locales := func() []string {
		entries, err := os.ReadDir(filepath.Join(dir, "_locales"))
		if err != nil {
			return nil
		}
		var names []string
		for _, e := range entries {
			if e.IsDir() {
				names = append(names, e.Name())
			}
		}
		return names
	}
	return parseExtensionManifest(open, locales)
}

// readXPIManifest parses the manifest of a Firefox .xpi archive (a plain
// zip with manifest.json at its root).
func readXPIManifest(path string) (extensionManifest, bool) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return extensionManifest{}, false
	}
	defer func() { _ = zr.Close() }()

	byName := make(map[string]*zip.File, 16)
	localeSet := make(map[string]bool)
	for _, f := range zr.File {
		byName[f.Name] = f
		if loc, ok := xpiLocale(f.Name); ok {
			localeSet[loc] = true
		}
	}
	open := func(rel string) ([]byte, bool) {
		f, ok := byName[rel]
		if !ok || f.FileInfo().IsDir() {
			return nil, false
		}
		rc, err := f.Open()
		if err != nil {
			return nil, false
		}
		defer func() { _ = rc.Close() }()
		data, err := io.ReadAll(io.LimitReader(rc, 4<<20))
		return data, err == nil
	}
	localeNames := make([]string, 0, len(localeSet))
	for l := range localeSet {
		localeNames = append(localeNames, l)
	}
	sort.Strings(localeNames)
	return parseExtensionManifest(open, func() []string { return localeNames })
}

// xpiLocale extracts the locale name from a "_locales/<loc>/messages.json"
// path inside an archive.
func xpiLocale(name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, "_locales/")
	if !ok {
		return "", false
	}
	loc, rest, ok := strings.Cut(rest, "/")
	if !ok || rest != "messages.json" || loc == "" {
		return "", false
	}
	return loc, true
}

// parseExtensionManifest parses a manifest from the given file lookup and
// resolves the display name, including the __MSG_…__ localization form.
// An extension with no usable name is rejected.
func parseExtensionManifest(open func(string) ([]byte, bool), locales func() []string) (extensionManifest, bool) {
	data, ok := open("manifest.json")
	if !ok {
		return extensionManifest{}, false
	}
	var raw extManifest
	if err := json.Unmarshal(data, &raw); err != nil {
		return extensionManifest{}, false
	}
	m := extensionManifest{
		name:    strings.TrimSpace(raw.Name),
		version: strings.TrimSpace(raw.Version),
		id:      raw.BrowserSpecificSettings.Gecko.ID,
	}
	if m.id == "" {
		m.id = raw.Applications.Gecko.ID
	}
	if strings.HasPrefix(m.name, "__MSG_") && strings.HasSuffix(m.name, "__") && len(m.name) > 10 {
		m.name = localizedMessage(m.name[6:len(m.name)-2], raw.DefaultLocale, open, locales)
	}
	return m, m.name != ""
}

// localizedMessage resolves a __MSG_key__ reference to its message text,
// trying the manifest's default locale, then English, then any locale the
// extension ships.
func localizedMessage(key, defaultLocale string, open func(string) ([]byte, bool), locales func() []string) string {
	candidates := make([]string, 0, 4)
	if defaultLocale != "" {
		candidates = append(candidates, defaultLocale)
	}
	for _, c := range []string{"en", "en_US"} {
		if c != defaultLocale {
			candidates = append(candidates, c)
		}
	}
	for _, l := range locales() {
		if l != defaultLocale && l != "en" && l != "en_US" {
			candidates = append(candidates, l)
		}
	}
	for _, l := range candidates {
		data, ok := open("_locales/" + l + "/messages.json")
		if !ok {
			continue
		}
		var messages map[string]struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal(data, &messages); err != nil {
			continue
		}
		if msg := strings.TrimSpace(messages[key].Message); msg != "" {
			return msg
		}
	}
	return ""
}

// dedupeExtensions removes repeated extensions (the same ID seen in more
// than one profile or version folder), keeping the highest version of each,
// and orders the result by browser, then name.
func dedupeExtensions(exts []Extension) []Extension {
	type key struct{ browser, id string }
	best := make(map[key]Extension, len(exts))
	for _, e := range exts {
		k := key{e.Browser, e.ID}
		if cur, ok := best[k]; !ok || version.Compare(e.Version, cur.Version) > 0 {
			best[k] = e
		}
	}
	out := make([]Extension, 0, len(best))
	for _, e := range best {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Browser != out[j].Browser {
			return out[i].Browser < out[j].Browser
		}
		if out[i].Name != out[j].Name {
			return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
		}
		return out[i].ID < out[j].ID
	})
	return out
}
