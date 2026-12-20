//go:build linux

package inventory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseDpkgQuery(t *testing.T) {
	out := "openssl\topenssl\t3.0.13-0ubuntu3.1\tinstalled\n" +
		"libcurl4\tcurl\t8.5.0-2ubuntu10.4\tinstalled\n" +
		"removed-pkg\tremoved-pkg\t1.0-2\tconfig-files\n" +
		"never-installed\tnever-installed\t2.0-1\tnot-installed\n" +
		"\n" +
		"malformed line without tabs\n"
	apps := parseDpkgQuery(out)
	if len(apps) != 2 {
		t.Fatalf("got %d apps, want 2 (only installed): %+v", len(apps), apps)
	}
	// The packaged version is reduced to the upstream form NVD CPE ranges
	// are written against; the full packaged version and the source package
	// ride along for the distro security data.
	if apps[0].Name != "openssl" || apps[0].Version != "3.0.13" || apps[0].Source != "dpkg" {
		t.Fatalf("openssl = %+v, want openssl 3.0.13 (dpkg)", apps[0])
	}
	if apps[0].PackageVersion != "3.0.13-0ubuntu3.1" || apps[0].SourceName != "openssl" {
		t.Fatalf("openssl packaged/source = %+v, want 3.0.13-0ubuntu3.1 / openssl", apps[0])
	}
	if apps[1].Name != "libcurl4" || apps[1].Version != "8.5.0" {
		t.Fatalf("libcurl4 = %+v, want libcurl4 8.5.0", apps[1])
	}
	if apps[1].PackageVersion != "8.5.0-2ubuntu10.4" || apps[1].SourceName != "curl" {
		t.Fatalf("libcurl4 packaged/source = %+v, want 8.5.0-2ubuntu10.4 / curl", apps[1])
	}
	// The package database records no install location.
	if apps[0].Path != "" {
		t.Fatalf("dpkg app should have no path, got %q", apps[0].Path)
	}
}

func TestDpkgUpstreamVersion(t *testing.T) {
	cases := []struct{ in, want string }{
		{"3.0.13-0ubuntu3.1", "3.0.13"},  // Ubuntu revision dropped
		{"9.7-3", "9.7"},                 // Debian revision dropped
		{"6.8.0-31.31~22.04.1", "6.8.0"}, // Ubuntu kernel
		{"1:2.3.4-5", "2.3.4"},           // epoch and revision dropped
		{"1:1.2.3", "1.2.3"},             // epoch only
		{"1.2.3-4.5-6", "1.2.3-4.5"},     // only the last hyphen separates
		{"1.5-0+deb10u1", "1.5"},         // backport revision
		{"2.06-13", "2.06"},              //
		{"1.2.3", "1.2.3"},               // native package, no revision
		{"2.0+really1.5-1", "1.5"},       // rollback convention
	}
	for _, tc := range cases {
		if got := dpkgUpstreamVersion(tc.in); got != tc.want {
			t.Errorf("dpkgUpstreamVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseOSRelease(t *testing.T) {
	ubuntu := "NAME=\"Ubuntu\"\n" +
		"VERSION_ID=\"24.04\"\n" +
		"PRETTY_NAME=\"Ubuntu 24.04.3 LTS (Noble Numbat)\"\n" +
		"ID=ubuntu\n"
	if got := parseOSRelease(ubuntu); got != "Ubuntu 24.04.3 LTS (Noble Numbat)" {
		t.Errorf("PRETTY_NAME should win: %q", got)
	}
	debian := "PRETTY_NAME='Debian GNU/Linux 12 (bookworm)'\n"
	if got := parseOSRelease(debian); got != "Debian GNU/Linux 12 (bookworm)" {
		t.Errorf("single-quoted value: %q", got)
	}
	// Without PRETTY_NAME the name and version id combine.
	fallback := "NAME=Alpine\nVERSION_ID=3.19\n"
	if got := parseOSRelease(fallback); got != "Alpine 3.19" {
		t.Errorf("NAME+VERSION_ID fallback: %q", got)
	}
	nameOnly := "NAME=Bare\n"
	if got := parseOSRelease(nameOnly); got != "Bare" {
		t.Errorf("name-only fallback: %q", got)
	}
	if got := parseOSRelease(""); got != "" {
		t.Errorf("empty content: %q", got)
	}
}

// writeFakeBin puts a stand-in binary named name into dir that prints a
// fixed output.
func writeFakeBin(t *testing.T, dir, name, output string) {
	t.Helper()
	script := "#!/bin/sh\nprintf '" + strings.ReplaceAll(output, "'", "'\\''") + "'\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestListApplicationsDpkg(t *testing.T) {
	dir := t.TempDir()
	writeFakeBin(t, dir, "dpkg-query", "openssl\topenssl\t3.0.13-0ubuntu3.1\tinstalled\n"+
		"removed-pkg\tremoved-pkg\t1.0-2\tconfig-files\n"+
		"wget\twget\t1.25.0-1\tnot-installed\n")
	t.Setenv("PATH", dir)

	apps, err := listApplicationsDpkg(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 1 {
		t.Fatalf("got %d apps, want 1: %+v", len(apps), apps)
	}
	if apps[0].Name != "openssl" || apps[0].Version != "3.0.13" || apps[0].Source != "dpkg" {
		t.Fatalf("unexpected app: %+v", apps[0])
	}
	if apps[0].PackageVersion != "3.0.13-0ubuntu3.1" || apps[0].SourceName != "openssl" {
		t.Fatalf("unexpected packaged/source: %+v", apps[0])
	}
}

func TestListApplicationsDpkgMissing(t *testing.T) {
	// An empty PATH: dpkg-query is missing. The picker only calls the
	// enumerator when its binary exists, so this guards the race where it
	// disappears in between.
	t.Setenv("PATH", t.TempDir())
	_, err := listApplicationsDpkg(context.Background())
	if err == nil || !strings.Contains(err.Error(), "dpkg-query not found") {
		t.Fatalf("missing dpkg-query should error clearly, got: %v", err)
	}
}

func TestParseRpmQuery(t *testing.T) {
	out := "openssl\t3.2.2\t1.fc38\ncurl\t8.7.0\t1.fc39\nbroken line without a tab\n"
	apps := parseRpmQuery(out)
	if len(apps) != 2 {
		t.Fatalf("got %d apps, want 2: %+v", len(apps), apps)
	}
	// rpm keeps the upstream version in its own field; it is used as is. The
	// packaged version — what the SBOM's Package URL is written against —
	// combines the upstream version and the distro release.
	if apps[0].Name != "openssl" || apps[0].Version != "3.2.2" || apps[0].Source != "rpm" {
		t.Fatalf("openssl = %+v, want openssl 3.2.2 (rpm)", apps[0])
	}
	if apps[0].PackageVersion != "3.2.2-1.fc38" {
		t.Fatalf("openssl packaged = %q, want 3.2.2-1.fc38", apps[0].PackageVersion)
	}
	if apps[1].Name != "curl" || apps[1].Version != "8.7.0" {
		t.Fatalf("curl = %+v, want curl 8.7.0", apps[1])
	}
	if apps[1].PackageVersion != "8.7.0-1.fc39" {
		t.Fatalf("curl packaged = %q, want 8.7.0-1.fc39", apps[1].PackageVersion)
	}
}

func TestParseRpmQueryNoRelease(t *testing.T) {
	// A package with no distro release records the upstream version alone as
	// its packaged version; a two-field line (an older query) still parses.
	apps := parseRpmQuery("vim\t9.1.0\n")
	if len(apps) != 1 {
		t.Fatalf("got %d apps, want 1: %+v", len(apps), apps)
	}
	if apps[0].Version != "9.1.0" || apps[0].PackageVersion != "9.1.0" {
		t.Fatalf("vim = %+v, want upstream and packaged 9.1.0", apps[0])
	}
}

func TestListApplicationsRpm(t *testing.T) {
	dir := t.TempDir()
	writeFakeBin(t, dir, "rpm", "openssl\t3.2.2\t1.fc38\ncurl\t8.7.0\t1.fc39\n")
	t.Setenv("PATH", dir)

	apps, err := listApplicationsRpm(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 2 || apps[0].Name != "curl" || apps[1].Name != "openssl" {
		t.Fatalf("unexpected apps (sorted by name): %+v", apps)
	}
	if apps[1].Source != "rpm" || apps[1].Version != "3.2.2" {
		t.Fatalf("unexpected app: %+v", apps[1])
	}
	if apps[1].PackageVersion != "3.2.2-1.fc38" {
		t.Fatalf("unexpected packaged version: %q", apps[1].PackageVersion)
	}
}

func TestParsePacmanQuery(t *testing.T) {
	out := "openssl 3.2.2-1\nlinux 6.9.3.arch1-1\nbroken\n"
	apps := parsePacmanQuery(out)
	if len(apps) != 2 {
		t.Fatalf("got %d apps, want 2: %+v", len(apps), apps)
	}
	if apps[0].Name != "openssl" || apps[0].Version != "3.2.2" || apps[0].Source != "pacman" {
		t.Fatalf("openssl = %+v, want openssl 3.2.2 (pacman)", apps[0])
	}
	// The packaging revision is dropped, the Arch version track kept.
	if apps[1].Name != "linux" || apps[1].Version != "6.9.3.arch1" {
		t.Fatalf("linux = %+v, want linux 6.9.3.arch1", apps[1])
	}
}

func TestPacmanUpstreamVersion(t *testing.T) {
	cases := []struct{ in, want string }{
		{"3.2.2-1", "3.2.2"},             // pkgrel dropped
		{"6.9.3.arch1-1", "6.9.3.arch1"}, // Arch version track kept
		{"1:2.3-1", "2.3"},               // epoch dropped
		{"1.0-rc1-1", "1.0-rc1"},         // only the last hyphen separates
		{"2.3", "2.3"},                   // no revision
	}
	for _, tc := range cases {
		if got := pacmanUpstreamVersion(tc.in); got != tc.want {
			t.Errorf("pacmanUpstreamVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestListApplicationsPacman(t *testing.T) {
	dir := t.TempDir()
	writeFakeBin(t, dir, "pacman", "openssl 3.2.2-1\nlinux 6.9.3.arch1-1\n")
	t.Setenv("PATH", dir)

	apps, err := listApplicationsPacman(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 2 || apps[0].Name != "linux" || apps[1].Name != "openssl" {
		t.Fatalf("unexpected apps (sorted by name): %+v", apps)
	}
	if apps[1].Source != "pacman" || apps[1].Version != "3.2.2" {
		t.Fatalf("unexpected app: %+v", apps[1])
	}
}

func TestListApplicationsLinuxPicksPackageManager(t *testing.T) {
	// With both installed, dpkg wins; the rpm stand-in would report a
	// different version.
	dir := t.TempDir()
	writeFakeBin(t, dir, "dpkg-query", "openssl\topenssl\t3.0.13-0ubuntu3.1\tinstalled\n")
	writeFakeBin(t, dir, "rpm", "openssl\t3.2.2\n")
	t.Setenv("PATH", dir)

	apps, err := ListApplications(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 1 || apps[0].Source != "dpkg" || apps[0].Version != "3.0.13" {
		t.Fatalf("dpkg should win: %+v", apps)
	}
}

func TestListApplicationsLinuxPicksPacman(t *testing.T) {
	dir := t.TempDir()
	writeFakeBin(t, dir, "pacman", "openssl 3.2.2-1\n")
	t.Setenv("PATH", dir)

	apps, err := ListApplications(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 1 || apps[0].Source != "pacman" || apps[0].Version != "3.2.2" {
		t.Fatalf("pacman should be picked: %+v", apps)
	}
}

func TestListApplicationsLinuxNone(t *testing.T) {
	// An empty PATH: no package manager at all.
	t.Setenv("PATH", t.TempDir())
	_, err := ListApplications(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no supported package manager") {
		t.Fatalf("missing package managers should error clearly, got: %v", err)
	}
}

func TestSelectScanTargetsKeepsPackageManagerSources(t *testing.T) {
	apps := []App{
		{Name: "openssl", Version: "3.0.13", Source: "dpkg"},
		{Name: "vim", Version: "9.1", Source: "rpm"},
		{Name: "neovim", Version: "0.10.0", Source: "pacman"},
		{Name: "Helper", Version: "1.0", Path: "/Library/Helper.app"},
	}
	got := SelectScanTargets(apps, false)
	// The packages are kept without --all; the macOS-style helper is not.
	if len(got) != 3 {
		t.Fatalf("got %d targets, want 3: %+v", len(got), got)
	}
	if got[0].Name != "neovim" || got[1].Name != "openssl" || got[2].Name != "vim" {
		t.Fatalf("unexpected selection: %+v", got)
	}
}

func TestSelectInstalledAppsInKeepsPackageManagerSources(t *testing.T) {
	apps := []App{
		{Name: "curl", Version: "8.5.0", Source: "dpkg"},
		{Name: "vim", Version: "9.1", Source: "rpm"},
		{Name: "neovim", Version: "0.10.0", Source: "pacman"},
		{Name: "Helper", Version: "1.0", Path: "/Library/Helper.app"},
	}
	got := selectInstalledAppsIn(apps, "/home/tester")
	if len(got) != 3 {
		t.Fatalf("got %d apps, want 3: %+v", len(got), got)
	}
}

func TestKernelUpstreamVersion(t *testing.T) {
	cases := []struct{ in, want string }{
		{"6.8.0-52-generic", "6.8.0"},      // Ubuntu
		{"6.8.9-200.fc38.x86_64", "6.8.9"}, // Fedora
		{"6.1.0-18-amd64", "6.1.0"},        // Debian
		{"6.6.32-1-lts", "6.6.32"},         // Arch LTS
		{"5.15.0-1071-aws", "5.15.0"},      // cloud kernel
		{"6.9.7", "6.9.7"},                 // no suffix
	}
	for _, tc := range cases {
		if got := kernelUpstreamVersion(tc.in); got != tc.want {
			t.Errorf("kernelUpstreamVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestKernelReleaseLinux(t *testing.T) {
	dir := t.TempDir()
	writeFakeBin(t, dir, "uname", "6.8.0-52-generic\n")
	t.Setenv("PATH", dir)
	release, upstream, err := KernelRelease(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if release != "6.8.0-52-generic" || upstream != "6.8.0" {
		t.Fatalf("KernelRelease = (%q, %q), want the raw release and its upstream form", release, upstream)
	}
}

func TestKernelReleaseLinuxNoSuffix(t *testing.T) {
	dir := t.TempDir()
	writeFakeBin(t, dir, "uname", "6.9.7\n")
	t.Setenv("PATH", dir)
	release, upstream, err := KernelRelease(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if release != "6.9.7" || upstream != "6.9.7" {
		t.Fatalf("KernelRelease = (%q, %q), want the release reported twice", release, upstream)
	}
}

func TestKernelReleaseLinuxEmpty(t *testing.T) {
	dir := t.TempDir()
	writeFakeBin(t, dir, "uname", "")
	t.Setenv("PATH", dir)
	if _, _, err := KernelRelease(context.Background()); err == nil {
		t.Fatal("an empty uname -r should error")
	}
}

func TestKernelReleaseLinuxMissing(t *testing.T) {
	// An empty PATH: uname is missing.
	t.Setenv("PATH", t.TempDir())
	if _, _, err := KernelRelease(context.Background()); err == nil {
		t.Fatal("missing uname should error")
	}
}

func TestParseSnapList(t *testing.T) {
	out := "Name                       Version       Rev    Tracking        Publisher   Notes\n" +
		"bare                       1.0           5      latest/stable   canonical✓  base\n" +
		"firefox                    138.0.4-1     6198   latest/stable/…  mozilla✓    -\n" +
		"weird                      3.0.6-rc1     10     latest/stable   example✓    -\n" +
		"orphan\n"
	apps := parseSnapList(out)
	if len(apps) != 3 {
		t.Fatalf("got %d apps, want 3 (header and orphan line skipped): %+v", len(apps), apps)
	}
	// The snapd packaging revision is dropped from the version.
	if apps[0].Name != "bare" || apps[0].Version != "1.0" || apps[0].Source != "snap" {
		t.Fatalf("bare = %+v, want bare 1.0 (snap)", apps[0])
	}
	if apps[1].Name != "firefox" || apps[1].Version != "138.0.4" {
		t.Fatalf("firefox = %+v, want firefox 138.0.4", apps[1])
	}
	// A version whose hyphenated suffix is not purely numeric survives.
	if apps[2].Name != "weird" || apps[2].Version != "3.0.6-rc1" {
		t.Fatalf("weird = %+v, want weird 3.0.6-rc1", apps[2])
	}
}

func TestSnapUpstreamVersion(t *testing.T) {
	cases := []struct{ in, want string }{
		{"138.0.4-1", "138.0.4"},   // snapd packaging revision dropped
		{"3.0.6", "3.0.6"},         // no revision
		{"3.0.6-rc1", "3.0.6-rc1"}, // genuine hyphen in the upstream version
		{"0+git.22198be", "0+git.22198be"},
		{"20231129-2", "20231129"},
		{"1.0-", "1.0-"}, // empty suffix is not a revision
	}
	for _, tc := range cases {
		if got := snapUpstreamVersion(tc.in); got != tc.want {
			t.Errorf("snapUpstreamVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestListApplicationsSnap(t *testing.T) {
	dir := t.TempDir()
	writeFakeBin(t, dir, "snap", "Name Version Rev Tracking Publisher Notes\n"+
		"firefox 138.0.4-1 6198 latest/stable mozilla✓ -\n")
	t.Setenv("PATH", dir)

	apps, err := listApplicationsSnap(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 1 || apps[0].Name != "firefox" || apps[0].Version != "138.0.4" ||
		apps[0].Source != "snap" {
		t.Fatalf("unexpected apps: %+v", apps)
	}
}

func TestParseFlatpakList(t *testing.T) {
	out := "Name           Version\n" +
		"Firefox      133.0\n" +
		"GNU Debugger 14.2\n" +
		"orphan\n"
	apps := parseFlatpakList(out)
	if len(apps) != 2 {
		t.Fatalf("got %d apps, want 2 (header and orphan line skipped): %+v", len(apps), apps)
	}
	// The version is the last field; a multi-word name survives.
	if apps[0].Name != "Firefox" || apps[0].Version != "133.0" || apps[0].Source != "flatpak" {
		t.Fatalf("Firefox = %+v, want Firefox 133.0 (flatpak)", apps[0])
	}
	if apps[1].Name != "GNU Debugger" || apps[1].Version != "14.2" {
		t.Fatalf("GNU Debugger = %+v, want GNU Debugger 14.2", apps[1])
	}
}

func TestListApplicationsFlatpak(t *testing.T) {
	dir := t.TempDir()
	writeFakeBin(t, dir, "flatpak", "Name Version\nFirefox 133.0\n")
	t.Setenv("PATH", dir)

	apps, err := listApplicationsFlatpak(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 1 || apps[0].Name != "Firefox" || apps[0].Version != "133.0" ||
		apps[0].Source != "flatpak" {
		t.Fatalf("unexpected apps: %+v", apps)
	}
}

func TestListApplicationsLinuxAddsSandboxedApps(t *testing.T) {
	// snap and flatpak installs join the distro packages rather than
	// replacing them; the combined list is sorted by name.
	dir := t.TempDir()
	writeFakeBin(t, dir, "dpkg-query", "openssl\topenssl\t3.0.13-0ubuntu3.1\tinstalled\n")
	writeFakeBin(t, dir, "snap", "Name Version Rev Tracking Publisher Notes\n"+
		"spotify 1.2.26-5 100 latest/stable spotify✓ -\n")
	writeFakeBin(t, dir, "flatpak", "Name Version\nFirefox 133.0\n")
	t.Setenv("PATH", dir)

	apps, err := ListApplications(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 3 {
		t.Fatalf("got %d apps, want 3: %+v", len(apps), apps)
	}
	if apps[0].Name != "Firefox" || apps[1].Name != "openssl" || apps[2].Name != "spotify" {
		t.Fatalf("unexpected ordering: %+v", apps)
	}
	if apps[0].Source != "flatpak" || apps[1].Source != "dpkg" || apps[2].Source != "snap" {
		t.Fatalf("unexpected sources: %+v", apps)
	}
}

func TestListApplicationsLinuxSandboxedOnly(t *testing.T) {
	// No distro package manager, but snap exists: its apps are the
	// inventory instead of an error.
	dir := t.TempDir()
	writeFakeBin(t, dir, "snap", "Name Version Rev Tracking Publisher Notes\n"+
		"firefox 138.0.4-1 6198 latest/stable mozilla✓ -\n")
	t.Setenv("PATH", dir)

	apps, err := ListApplications(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 1 || apps[0].Source != "snap" || apps[0].Version != "138.0.4" {
		t.Fatalf("unexpected apps: %+v", apps)
	}
}
