package image

import (
	"strings"
	"testing"
)

// TestBuildInfoRpm covers the rpm image: its package database — the
// Berkeley DB file RHEL 8 and earlier keep, or the SQLite database RHEL 9
// and later keep — is parsed like any other, and an image that carries
// both keeps the newer database's record.
func TestBuildInfoRpm(t *testing.T) {
	ref := Ref{Registry: "docker.io", Name: "library/rockylinux", Tag: "9"}
	blob := testRpmBlob("bash", "4.4.20", "5.el8", 0, "bash-4.4.20-5.el8.src.rpm")
	// The Berkeley DB database, RHEL 8 and earlier.
	db, err := buildInfo(ref, "sha256:x", map[string][]byte{
		rpmPackagesPath: testRpmBDBFile(t, false, []testBDBEntry{{1, blob}}),
	})
	if err != nil {
		t.Fatalf("buildInfo(Berkeley DB): %v", err)
	}
	if db.PkgDB != "rpm" || len(db.Packages) != 1 || db.Packages[0].Name != "bash" {
		t.Errorf("the Berkeley DB image = %s %+v, want the one package parsed from it", db.PkgDB, db.Packages)
	}
	// The SQLite database, RHEL 9 and later.
	db, err = buildInfo(ref, "sha256:x", map[string][]byte{
		rpmSQLitePath: testRpmSQLiteFile("Packages", blob),
	})
	if err != nil {
		t.Fatalf("buildInfo(SQLite): %v", err)
	}
	if db.PkgDB != "rpm" || len(db.Packages) != 1 || db.Packages[0].Name != "bash" {
		t.Errorf("the SQLite image = %s %+v, want the one package parsed from it", db.PkgDB, db.Packages)
	}
	// Both present: the SQLite database is the newer format, and wins.
	db, err = buildInfo(ref, "sha256:x", map[string][]byte{
		rpmPackagesPath: testRpmBDBFile(t, false, []testBDBEntry{{1, testRpmBlob("stale", "1.0", "1", 0, "")}}),
		rpmSQLitePath:   testRpmSQLiteFile("Packages", blob),
	})
	if err != nil {
		t.Fatalf("buildInfo(both databases): %v", err)
	}
	if len(db.Packages) != 1 || db.Packages[0].Name != "bash" {
		t.Errorf("the image with both databases = %+v, want the one the SQLite database holds", db.Packages)
	}
	// A dpkg image is still parsed, whatever else is present.
	_, err = buildInfo(ref, "sha256:x", map[string][]byte{
		dpkgStatusPath: []byte("Package: a\nVersion: 1\nStatus: install ok installed\n"),
		rpmSQLitePath:  testRpmSQLiteFile("Packages", blob),
	})
	if err != nil {
		t.Errorf("a dpkg image must parse: %v", err)
	}
}

// TestBuildInfoNoDatabase reports the error for an image without a
// recognizable package database.
func TestBuildInfoNoDatabase(t *testing.T) {
	_, err := buildInfo(Ref{Registry: "docker.io", Name: "library/busybox", Tag: "latest"}, "sha256:x", map[string][]byte{})
	if err == nil || !strings.Contains(err.Error(), "no package database") {
		t.Errorf("buildInfo(no db) error = %v, want the no-database error", err)
	}
}

// TestResolveTrackedLinks covers the Debian/Ubuntu usrmerge shape:
// /etc/os-release is a symlink to /usr/lib/os-release.
func TestResolveTrackedLinks(t *testing.T) {
	files := map[string][]byte{
		"usr/lib/os-release":  []byte("ID=debian\nVERSION_ID=12\n"),
		"var/lib/dpkg/status": []byte("Package: a\nVersion: 1\nStatus: install ok installed\n"),
	}
	links := map[string]string{
		"etc/os-release": "../usr/lib/os-release",
	}
	resolveTrackedLinks(files, links)
	if got := string(files["etc/os-release"]); got != "ID=debian\nVERSION_ID=12\n" {
		t.Errorf("etc/os-release = %q, want the file the symlink points at", got)
	}
	// A file that a layer stored directly is left alone.
	if got := string(files["var/lib/dpkg/status"]); got != "Package: a\nVersion: 1\nStatus: install ok installed\n" {
		t.Errorf("the regular dpkg status was disturbed: %q", got)
	}
}

// TestResolveLinkChains follows a chain of symlinks and the edge cases: a
// dangling link, and a link that escapes the image root.
func TestResolveLink(t *testing.T) {
	files := map[string][]byte{
		"etc/resolved": []byte("content"),
	}
	links := map[string]string{
		"etc/a":        "b",
		"etc/b":        "../etc/resolved",
		"etc/dangling": "nowhere",
		"etc/escape":   "/etc/resolved",
	}
	if got := string(resolveLink(files, links, "etc/a")); got != "content" {
		t.Errorf("resolveLink(chain) = %q, want the end of the chain", got)
	}
	if got := resolveLink(files, links, "etc/dangling"); got != nil {
		t.Errorf("resolveLink(dangling) = %q, want nil", got)
	}
	// An absolute target is taken as-is.
	if got := string(resolveLink(files, links, "etc/escape")); got != "content" {
		t.Errorf("resolveLink(absolute) = %q, want the file", got)
	}
}
