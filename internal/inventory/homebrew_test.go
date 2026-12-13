package inventory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseBrewVersions(t *testing.T) {
	out := `abseil 20260817.0
ada-url 4.1.1_1
multi 1.5.0 2.0.0_1 1.0.0
orphan
`
	entries := parseBrewVersions(out)
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3: %+v", len(entries), entries)
	}
	byName := map[string]string{}
	for _, e := range entries {
		byName[e.name] = e.raw
	}
	if byName["abseil"] != "20260817.0" {
		t.Errorf("abseil = %q", byName["abseil"])
	}
	if byName["ada-url"] != "4.1.1_1" {
		t.Errorf("ada-url = %q (the raw version keeps the revision)", byName["ada-url"])
	}
	// The highest of several side-by-side versions is kept.
	if byName["multi"] != "2.0.0_1" {
		t.Errorf("multi = %q, want 2.0.0_1", byName["multi"])
	}
}

func TestBrewUpstreamVersion(t *testing.T) {
	cases := []struct{ in, want string }{
		{"3.5.1_1", "3.5.1"},
		{"4.1.1_1", "4.1.1"},
		{"20260817.0", "20260817.0"}, // no revision
		{"1.2.3", "1.2.3"},
		{"1.2_beta_1", "1.2_beta"}, // only trailing numeric revisions drop
		{"openssl_x", "openssl_x"}, // non-numeric suffix is kept
		{"_1", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := brewUpstreamVersion(tc.in); got != tc.want {
			t.Errorf("brewUpstreamVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// writeFakeBrew puts a stand-in "brew" on PATH that answers the two
// subcommands the enumerator runs.
func writeFakeBrew(t *testing.T, listOutput string) {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$1\" in\n" +
		"list) printf '" + strings.ReplaceAll(listOutput, "'", "'\\''") + "';;\n" +
		"--prefix) echo /fake/prefix;;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "brew"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
}

func TestHomebrewApplications(t *testing.T) {
	writeFakeBrew(t, "openssl@3 3.5.1_1\nwget 1.25.0\n")

	apps := HomebrewApplications(context.Background())
	if len(apps) != 2 {
		t.Fatalf("got %d apps, want 2: %+v", len(apps), apps)
	}
	ssl := apps[0]
	if ssl.Name != "openssl@3" || ssl.Source != "homebrew" {
		t.Fatalf("unexpected app: %+v", ssl)
	}
	// The displayed version is the upstream form; the Cellar path keeps
	// the raw version (revision included), which is what the directory is
	// actually named.
	if ssl.Version != "3.5.1" {
		t.Errorf("openssl@3 version = %q, want 3.5.1", ssl.Version)
	}
	if want := "/fake/prefix/Cellar/openssl@3/3.5.1_1"; ssl.Path != want {
		t.Errorf("openssl@3 path = %q, want %q", ssl.Path, want)
	}
	if apps[1].Name != "wget" || apps[1].Version != "1.25.0" {
		t.Fatalf("unexpected app: %+v", apps[1])
	}
}

func TestHomebrewApplicationsNoBrew(t *testing.T) {
	// An empty PATH: brew is missing, enumeration is best-effort.
	t.Setenv("PATH", t.TempDir())
	if got := HomebrewApplications(context.Background()); len(got) != 0 {
		t.Fatalf("got %d apps without brew, want 0: %+v", len(got), got)
	}
}

func TestSelectScanTargetsKeepsHomebrew(t *testing.T) {
	apps := []App{
		{Name: "openssl@3", Version: "3.5.1", Path: "/opt/homebrew/Cellar/openssl@3/3.5.1_1", Source: "homebrew"},
		{Name: "Helper", Version: "1.0", Path: "/Library/Helper.app"},
		{Name: "Docker", Version: "4.30.0", Path: "/Applications/Docker.app"},
	}
	got := SelectScanTargets(apps, false)
	// The formula is kept without --all; the out-of-directory helper is not.
	if len(got) != 2 {
		t.Fatalf("got %d targets, want 2: %+v", len(got), got)
	}
	if got[0].Name != "Docker" || got[1].Name != "openssl@3" {
		t.Fatalf("unexpected selection: %+v", got)
	}
}
