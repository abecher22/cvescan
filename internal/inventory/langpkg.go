package inventory

// Language package managers install a large amount of software that neither
// system_profiler nor the distro package manager reports: pip, npm, gem,
// cargo, and `go install` each keep their own database of installed
// packages. Everything here is best-effort: a manager that is missing or
// fails to answer simply contributes nothing.
//
// The entries are scanned against OSV.dev — the ecosystem data source —
// rather than the NVD CPE dictionary, which has almost no CPEs for language
// packages; the Source names the manager and scan maps it to the OSV
// ecosystem.

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/abecher22/cvescan/internal/version"
)

// maxGoBinPackages caps how many `go install` binaries are inspected: each
// one costs a `go version -m` call, and a bin directory with hundreds of
// entries is a developer's long tail, not a scan's headline.
const maxGoBinPackages = 200

// LanguagePackages returns the software installed by the language package
// managers of this machine — pip, npm, gem, cargo, and go install — as
// inventory entries.
func LanguagePackages(ctx context.Context) []App {
	var apps []App
	apps = append(apps, pipPackages(ctx)...)
	apps = append(apps, npmPackages(ctx)...)
	apps = append(apps, gemPackages(ctx)...)
	apps = append(apps, cargoPackages(ctx)...)
	apps = append(apps, goBinPackages(ctx)...)
	return apps
}

// ---------------------------------------------------------------------------
// pip
// ---------------------------------------------------------------------------

func pipPackages(ctx context.Context) []App {
	for _, bin := range []string{"pip", "pip3"} {
		if _, err := exec.LookPath(bin); err != nil {
			continue
		}
		if apps, ok := pipListJSON(ctx, bin); ok {
			return apps
		}
		if apps, ok := pipListPlain(ctx, bin); ok {
			return apps
		}
	}
	return nil
}

// pipListJSON reads "pip list --format=json", the machine-readable form
// (pip 21.3 and newer).
func pipListJSON(ctx context.Context, bin string) ([]App, bool) {
	out, err := exec.CommandContext(ctx, bin, "list", "--format=json").Output()
	if err != nil {
		return nil, false
	}
	var entries []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(out, &entries); err != nil {
		return nil, false
	}
	apps := make([]App, 0, len(entries))
	for _, e := range entries {
		if strings.TrimSpace(e.Name) == "" {
			continue
		}
		apps = append(apps, App{Name: strings.TrimSpace(e.Name), Version: strings.TrimSpace(e.Version), Source: "pip"})
	}
	return apps, true
}

// pipListPlain reads the two-column "pip list" output of older pip
// versions: a "Package Version" header, a dashed rule, then one package
// per line.
func pipListPlain(ctx context.Context, bin string) ([]App, bool) {
	out, err := exec.CommandContext(ctx, bin, "list").Output()
	if err != nil {
		return nil, false
	}
	apps := parsePipPlain(string(out))
	return apps, true
}

func parsePipPlain(out string) []App {
	var apps []App
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if strings.EqualFold(fields[0], "Package") || strings.HasPrefix(fields[0], "-") {
			continue // header or an editable-install marker
		}
		if strings.Trim(fields[0], "-") == "" {
			continue // the dashed rule
		}
		// The second column must be a version; anything else is a
		// stray warning line.
		if fields[1] == "" || (fields[1][0] < '0' || fields[1][0] > '9') {
			continue
		}
		apps = append(apps, App{Name: fields[0], Version: fields[1], Source: "pip"})
	}
	return apps
}

// ---------------------------------------------------------------------------
// npm
// ---------------------------------------------------------------------------

func npmPackages(ctx context.Context) []App {
	if _, err := exec.LookPath("npm"); err != nil {
		return nil
	}
	// npm exits non-zero when the global tree has invalid or missing
	// dependencies, but still prints the tree — parse whatever came out.
	out, _ := exec.CommandContext(ctx, "npm", "ls", "--global", "--json", "--depth=0").Output()
	if len(strings.TrimSpace(string(out))) == 0 {
		return nil
	}
	return parseNpmGlobal(string(out))
}

func parseNpmGlobal(out string) []App {
	var tree struct {
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal([]byte(out), &tree); err != nil {
		return nil
	}
	apps := make([]App, 0, len(tree.Dependencies))
	for name, dep := range tree.Dependencies {
		if strings.TrimSpace(name) == "" {
			continue
		}
		apps = append(apps, App{Name: name, Version: strings.TrimSpace(dep.Version), Source: "npm"})
	}
	return apps
}

// ---------------------------------------------------------------------------
// gem
// ---------------------------------------------------------------------------

func gemPackages(ctx context.Context) []App {
	if _, err := exec.LookPath("gem"); err != nil {
		return nil
	}
	out, err := exec.CommandContext(ctx, "gem", "list").Output()
	if err != nil {
		return nil
	}
	return parseGemList(string(out))
}

// parseGemList parses "gem list" output: one line per gem as
// "name (versions)", where the versions are comma-separated and each may
// carry a "default:" marker. Section headers ("*** LOCAL GEMS ***") are
// skipped; when several versions are installed, the highest is kept.
func parseGemList(out string) []App {
	var apps []App
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "*") {
			continue
		}
		name, rest, ok := strings.Cut(line, "(")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			continue
		}
		rest = strings.TrimSuffix(strings.TrimSpace(rest), ")")
		best := ""
		for _, v := range strings.Split(rest, ",") {
			v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "default:"))
			if v == "" {
				continue
			}
			if best == "" || version.Compare(v, best) > 0 {
				best = v
			}
		}
		if best == "" {
			continue
		}
		apps = append(apps, App{Name: name, Version: best, Source: "gem"})
	}
	return apps
}

// ---------------------------------------------------------------------------
// cargo
// ---------------------------------------------------------------------------

func cargoPackages(ctx context.Context) []App {
	if _, err := exec.LookPath("cargo"); err != nil {
		return nil
	}
	out, err := exec.CommandContext(ctx, "cargo", "install", "--list").Output()
	if err != nil {
		return nil
	}
	return parseCargoInstallList(string(out))
}

// parseCargoInstallList parses "cargo install --list" output: one line per
// crate as "name vX.Y.Z:" (the version may or may not carry the v
// prefix), followed by indented lines naming the binaries it installed.
func parseCargoInstallList(out string) []App {
	var apps []App
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue // a binary the crate installed
		}
		line = strings.TrimSuffix(strings.TrimSpace(line), ":")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		ver := strings.TrimPrefix(fields[1], "v")
		if name == "" || ver == "" {
			continue
		}
		apps = append(apps, App{Name: name, Version: ver, Source: "cargo"})
	}
	return apps
}

// ---------------------------------------------------------------------------
// go install
// ---------------------------------------------------------------------------

func goBinPackages(ctx context.Context) []App {
	if _, err := exec.LookPath("go"); err != nil {
		return nil
	}
	dir, ok := goBinDir(ctx)
	if !ok {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var apps []App
	for _, e := range entries {
		if len(apps) >= maxGoBinPackages {
			break
		}
		if e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name())
		// The target is named by the module the binary came from — that
		// is the identity OSV records vulnerabilities under — with the
		// binary's own path kept for the installed-date lookup.
		mod, modVer, ok := goModuleOf(ctx, path)
		if !ok {
			continue
		}
		apps = append(apps, App{Name: mod, Version: modVer, Path: path, Source: "gobin"})
	}
	return apps
}

// goBinDir returns the directory `go install` puts binaries in: $GOBIN, or
// the bin directory of the first $GOPATH entry.
func goBinDir(ctx context.Context) (string, bool) {
	if out, err := exec.CommandContext(ctx, "go", "env", "GOBIN").Output(); err == nil {
		if d := strings.TrimSpace(string(out)); d != "" {
			return d, true
		}
	}
	out, err := exec.CommandContext(ctx, "go", "env", "GOPATH").Output()
	if err != nil {
		return "", false
	}
	gopath := strings.TrimSpace(string(out))
	if gopath == "" {
		return "", false
	}
	if first, _, ok := strings.Cut(gopath, string(os.PathListSeparator)); ok {
		gopath = first
	}
	return filepath.Join(gopath, "bin"), true
}

// goModuleOf reports the module path and version a binary was built from,
// read from its embedded build info ("go version -m"). ok is false when the
// binary carries no module info or was built without a version (a "devel"
// build).
func goModuleOf(ctx context.Context, path string) (mod, ver string, ok bool) {
	out, err := exec.CommandContext(ctx, "go", "version", "-m", path).Output()
	if err != nil {
		return "", "", false
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "mod" {
			ver = fields[2]
			if ver == "" || ver == "(devel)" {
				return "", "", false
			}
			return fields[1], ver, true
		}
	}
	return "", "", false
}
