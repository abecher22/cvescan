package image

import (
	"reflect"
	"testing"
)

// apkInstalledFixture is the real /lib/apk/db/installed shape: each entry
// opens with its "C:" content checksum, names the package on the "P:" line,
// and records its version on the "V:" line; the file list and file
// checksums ("F:" and "Z:" lines) trail the entry.
const apkInstalledFixture = `C:Q1qKcZ+j23xssAXmgQhkOO8dHnbWw=
P:alpine-baselayout
V:3.6.5-r0
A:x86_64
S:8515
T:Alpine base dir structure and init scripts
L:GPL-2.0-only
o:alpine-baselayout
m:Natanael Copa <ncopa@alpinelinux.org>
F:dev
Z:Q1SLkS9hBidUbPwwrw+XR0Whv3ww8=
F:etc
R:motd

C:Q1TwA1yDv1o8rJWH0U5/XBXuMCHbc=
P:busybox
V:1.36.1-r26
A:x86_64
S:1044
T:Size-optimized BINUTILS, E2FSPROGS and Shell
L:GPL-2.0-only
o:busybox
m:busybox
F:bin/ash
Z:Q1vfk1apUWI4yLJGhhNRd0kJixfvY=

C:Q1XJRj/lNPVuAQNkAppGBMWIHpdlc=
P:curl
V:8.10.1-r0
A:x86_64
S:408
T:command line tool for transferring data with URL syntax
L:MIT
o:curl
m:curl
F:bin/curl
Z:Q1WUbh6TBYNVK7e4Y+uUvLs/7viqk=

# a comment line between entries
C:Q1aO0qnRrUwglfFuvEajfWlPUUAXk=
P:openssl
V:3.3.2-r0
A:x86_64
S:1196
T:The OpenSSL Project is a large crypto project
L:Apache-2.0
o:openssl
m:openssl
F:lib/libcrypto.so.3
Z:Q1R9ZP0tsvI8T8g9RLcTlCnsFt8l4=
`

func TestParseApkInstalled(t *testing.T) {
	pkgs := parseApkInstalled(apkInstalledFixture)
	want := []Pkg{
		{Source: "apk", Name: "alpine-baselayout", Version: "3.6.5", PackageVersion: "3.6.5-r0", SourceName: "alpine-baselayout"},
		{Source: "apk", Name: "busybox", Version: "1.36.1", PackageVersion: "1.36.1-r26", SourceName: "busybox"},
		{Source: "apk", Name: "curl", Version: "8.10.1", PackageVersion: "8.10.1-r0", SourceName: "curl"},
		{Source: "apk", Name: "openssl", Version: "3.3.2", PackageVersion: "3.3.2-r0", SourceName: "openssl"},
	}
	if !reflect.DeepEqual(pkgs, want) {
		t.Errorf("parseApkInstalled =\n%+v\nwant\n%+v", pkgs, want)
	}
}

func TestApkUpstreamVersion(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"3.4.3-r0", "3.4.3"},
		{"1.36.1-r26", "1.36.1"},
		{"1.0-rc1", "1.0-rc1"},       // a pre-release, not a revision
		{"2.5", "2.5"},               // no revision at all
		{"1.0-r0beta", "1.0-r0beta"}, // "r0beta" is not a pure revision
		{"1.0-1-2-r3", "1.0-1-2"},    // the revision is the last component
	}
	for _, tc := range tests {
		if got := apkUpstreamVersion(tc.in); got != tc.want {
			t.Errorf("apkUpstreamVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
