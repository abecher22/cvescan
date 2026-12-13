package inventory

import (
	"strings"
	"testing"
)

func TestParsePipPlain(t *testing.T) {
	out := strings.Join([]string{
		"Package    Version",
		"---------- -------",
		"pip        23.0.1",
		"requests   2.28.0",
		"WARNING: the index is unreachable ", // a stray line, not a package
		"",
	}, "\n")
	apps := parsePipPlain(out)
	if len(apps) != 2 {
		t.Fatalf("apps = %+v, want 2 packages", apps)
	}
	if apps[0].Name != "pip" || apps[0].Version != "23.0.1" || apps[0].Source != "pip" {
		t.Fatalf("apps[0] = %+v", apps[0])
	}
	if apps[1].Name != "requests" || apps[1].Version != "2.28.0" {
		t.Fatalf("apps[1] = %+v", apps[1])
	}
}

func TestParseNpmGlobal(t *testing.T) {
	out := `{
	  "name": null,
	  "version": null,
	  "dependencies": {
	    "typescript": { "version": "5.3.3", "resolved": "..." },
	    "gopls": { "version": "0.14.2" }
	  }
	}`
	apps := parseNpmGlobal(out)
	if len(apps) != 2 {
		t.Fatalf("apps = %+v, want 2 packages", apps)
	}
	byName := map[string]string{}
	for _, a := range apps {
		if a.Source != "npm" {
			t.Fatalf("source = %q, want npm", a.Source)
		}
		byName[a.Name] = a.Version
	}
	if byName["typescript"] != "5.3.3" || byName["gopls"] != "0.14.2" {
		t.Fatalf("versions = %v", byName)
	}
}

func TestParseNpmGlobalNoDependencies(t *testing.T) {
	if apps := parseNpmGlobal(`{}`); len(apps) != 0 {
		t.Fatalf("apps = %+v, want none", apps)
	}
	if apps := parseNpmGlobal(`not json`); len(apps) != 0 {
		t.Fatalf("apps = %+v, want none on garbage", apps)
	}
}

func TestParseGemList(t *testing.T) {
	out := strings.Join([]string{
		"*** LOCAL GEMS ***",
		"",
		"abbrev (default: 0.1.2)",
		"activesupport (7.2.2, 8.0.1)",
		"bundler (default: 2.4.19, 2.5.6)",
		"json (1.8.6)",
		"warn: something",
	}, "\n")
	apps := parseGemList(out)
	// The "*** LOCAL GEMS ***" header is skipped; "warn: something" has
	// no version parenthesization and is skipped too.
	if len(apps) != 4 {
		t.Fatalf("apps = %+v, want 4 gems", apps)
	}
	byName := map[string]string{}
	for _, a := range apps {
		if a.Source != "gem" {
			t.Fatalf("source = %q, want gem", a.Source)
		}
		byName[a.Name] = a.Version
	}
	// Several versions installed: the highest is kept, and the
	// "default:" marker is dropped.
	if byName["abbrev"] != "0.1.2" {
		t.Fatalf("abbrev = %q", byName["abbrev"])
	}
	if byName["activesupport"] != "8.0.1" {
		t.Fatalf("activesupport = %q, want the highest version", byName["activesupport"])
	}
	if byName["bundler"] != "2.5.6" {
		t.Fatalf("bundler = %q, want the highest version", byName["bundler"])
	}
	if byName["json"] != "1.8.6" {
		t.Fatalf("json = %q", byName["json"])
	}
}

func TestParseCargoInstallList(t *testing.T) {
	out := strings.Join([]string{
		"bacon v2.12.0:",
		"    bacon",
		"bat 0.24.0:",
		"    bat",
		"    batdiff",
		"ripgrep v14.1.0:",
		"    rg",
	}, "\n")
	apps := parseCargoInstallList(out)
	if len(apps) != 3 {
		t.Fatalf("apps = %+v, want 3 crates", apps)
	}
	byName := map[string]string{}
	for _, a := range apps {
		if a.Source != "cargo" {
			t.Fatalf("source = %q, want cargo", a.Source)
		}
		byName[a.Name] = a.Version
	}
	// The v prefix is stripped; indented binary lines are not crates.
	if byName["bacon"] != "2.12.0" || byName["bat"] != "0.24.0" || byName["ripgrep"] != "14.1.0" {
		t.Fatalf("versions = %v", byName)
	}
}

func TestParsePipPlainEditableMarker(t *testing.T) {
	out := "-e git+https://example.com/pkg#egg=pkg (0.1)\nrealpkg 1.0.0\n"
	apps := parsePipPlain(out)
	if len(apps) != 1 || apps[0].Name != "realpkg" {
		t.Fatalf("apps = %+v, want only the non-editable package", apps)
	}
}
