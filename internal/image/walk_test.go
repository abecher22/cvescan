package image

import (
	"strings"
	"testing"
)

// TestBuildInfoRpmUnsupported covers the rpm image: its database is
// recognized (Berkeley DB or SQLite) and reported as not yet parseable,
// rather than silently reported clean.
func TestBuildInfoRpmUnsupported(t *testing.T) {
	ref := Ref{Registry: "docker.io", Name: "library/rockylinux", Tag: "9"}
	for _, db := range []string{rpmPackagesPath, rpmSQLitePath} {
		_, err := buildInfo(ref, "sha256:x", map[string][]byte{db: []byte{1}})
		if err == nil || !strings.Contains(err.Error(), "rpm database") {
			t.Errorf("buildInfo(%s) error = %v, want the rpm-not-parsed error", db, err)
		}
	}
	// A dpkg image is still parsed, whatever else is present.
	_, err := buildInfo(ref, "sha256:x", map[string][]byte{
		dpkgStatusPath: []byte("Package: a\nVersion: 1\nStatus: install ok installed\n"),
		rpmSQLitePath:  []byte{1},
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
