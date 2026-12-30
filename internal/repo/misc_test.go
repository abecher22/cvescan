package repo

import (
	"path/filepath"
	"testing"
)

func TestParseMixLock(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "mix.lock", `%{
  "telemetry": {:hex, :telemetry, "1.2.1", "sha256-abc", [hash: "abc"], :hex, "h": 6},
  "jason": {:hex, :jason, "1.4.1", "sha256-def", [hash: "def"], :hex, "h": 6},
  "my_git": {:git, "https://github.com/foo/bar.git", "abc123", [opts]},
  "my_path": {:path, "my_path"}
}
`)

	deps, err := parseLockFile(filepath.Join(dir, "mix.lock"))
	if err != nil {
		t.Fatalf("parseLockFile: %v", err)
	}
	byName := map[string]Dependency{}
	for _, d := range deps {
		byName[d.Name] = d
	}

	tel := byName["telemetry"]
	if tel.Version != "1.2.1" || tel.Ecosystem != EcoHex {
		t.Errorf("telemetry = %+v", tel)
	}
	git := byName["my_git"]
	if !git.Unresolved {
		t.Errorf("git dep should be unresolved: %+v", git)
	}
	path := byName["my_path"]
	if !path.Unresolved {
		t.Errorf("path dep should be unresolved: %+v", path)
	}
}

func TestParsePackageResolved(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "Package.resolved", `{
  "pins": [
    {
      "identity": "jwt-kit",
      "location": "https://github.com/vapor/jwt-kit.git",
      "state": {"revision": "abc123", "version": "7.3.0"}
    },
    {
      "identity": "rev-only",
      "location": "https://github.com/foo/rev.git",
      "state": {"revision": "def456", "version": ""}
    }
  ],
  "version": 2
}
`)

	deps, err := parseLockFile(filepath.Join(dir, "Package.resolved"))
	if err != nil {
		t.Fatalf("parseLockFile: %v", err)
	}
	byName := map[string]Dependency{}
	for _, d := range deps {
		byName[d.Name] = d
	}

	jwt := byName["github.com/vapor/jwt-kit"]
	if jwt.Version != "7.3.0" || jwt.Ecosystem != EcoSwift {
		t.Errorf("jwt-kit (named by git URL) = %+v", jwt)
	}
	rev := byName["github.com/foo/rev"]
	if !rev.Unresolved {
		t.Errorf("revision-only pin should be unresolved: %+v", rev)
	}
}

func TestParsePubspecLock(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "pubspec.lock", `packages:
  http:
    dependency: "direct main"
    description:
      name: http
      url: "https://pub.dev"
    source: hosted
    version: "1.2.1"
  test:
    dependency: "direct dev"
    source: hosted
    version: "1.24.0"
  transitive_pkg:
    dependency: "transitive"
    source: hosted
    version: "0.1.0"
  flutter:
    dependency: "direct main"
    source: sdk
    version: "0.0.0"
sdks:
  dart: ">=3.0.0"
`)

	deps, err := parseLockFile(filepath.Join(dir, "pubspec.lock"))
	if err != nil {
		t.Fatalf("parseLockFile: %v", err)
	}
	byName := map[string]Dependency{}
	for _, d := range deps {
		byName[d.Name] = d
	}

	http := byName["http"]
	if http.Version != "1.2.1" || !http.Direct || http.Dev || http.Ecosystem != EcoPub {
		t.Errorf("http = %+v", http)
	}
	test := byName["test"]
	if !test.Dev {
		t.Errorf("test should be Dev: %+v", test)
	}
	tr := byName["transitive_pkg"]
	if tr.Direct || tr.Dev {
		t.Errorf("transitive pkg should be neither direct nor dev: %+v", tr)
	}
	if _, ok := byName["flutter"]; ok {
		t.Errorf("sdk package should be skipped: %+v", deps)
	}
}

func TestParseConanAndVcpkg(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "conan.lock", `{
  "version": "0.4",
  "requires": ["zlib/1.3#abc123", "openssl/3.2.0@user/channel#def"],
  "build_requires": ["cmake/3.27.0#ghi"]
}
`)
	writeFixture(t, dir, "vcpkg.json", `{
  "name": "myproject",
  "dependencies": [
    "zlib",
    {"name": "openssl", "version>=": "3.0.0"},
    {"name": "fmt", "version": "10.1.1"}
  ]
}
`)

	conan, err := parseLockFile(filepath.Join(dir, "conan.lock"))
	if err != nil {
		t.Fatalf("parseLockFile conan: %v", err)
	}
	byName := map[string]Dependency{}
	for _, d := range conan {
		byName[d.Name] = d
	}
	if z := byName["zlib"]; z.Version != "1.3" || z.Ecosystem != EcoConan || !z.Direct {
		t.Errorf("zlib = %+v", z)
	}
	if o := byName["openssl"]; o.Version != "3.2.0" {
		t.Errorf("openssl (user/channel stripped) = %+v", o)
	}
	if c := byName["cmake"]; !c.Dev {
		t.Errorf("build_requires should be Dev: %+v", c)
	}
	for _, d := range conan {
		if d.Queryable() {
			t.Errorf("Conan deps must never be queryable: %+v", d)
		}
	}

	vcpkg, err := parseLockFile(filepath.Join(dir, "vcpkg.json"))
	if err != nil {
		t.Fatalf("parseLockFile vcpkg: %v", err)
	}
	byName = map[string]Dependency{}
	for _, d := range vcpkg {
		byName[d.Name] = d
	}
	if z := byName["zlib"]; !z.Unresolved || z.Ecosystem != EcoVcpkg {
		t.Errorf("bare vcpkg name should be unresolved: %+v", z)
	}
	if o := byName["openssl"]; !o.Unresolved || o.Version != "3.0.0" {
		t.Errorf("vcpkg constraint = %+v", o)
	}
	if f := byName["fmt"]; f.Version != "10.1.1" || f.Unresolved {
		t.Errorf("pinned vcpkg version = %+v", f)
	}
	for _, d := range vcpkg {
		if d.Queryable() {
			t.Errorf("vcpkg deps must never be queryable: %+v", d)
		}
	}
}
