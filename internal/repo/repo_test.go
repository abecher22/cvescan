package repo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeFixture creates path (relative to dir) with the given contents, making
// parent directories as needed.
func writeFixture(t *testing.T, dir, path, contents string) {
	t.Helper()
	full := filepath.Join(dir, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, []byte(contents), 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func TestDiscoverRejectsBadRoots(t *testing.T) {
	if _, err := Discover(nil, Options{}); err == nil {
		t.Fatal("expected error for no roots, got nil")
	}
	if _, err := Discover([]string{}, Options{}); err == nil {
		t.Fatal("expected error for empty roots, got nil")
	}

	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := Discover([]string{missing}, Options{}); err == nil {
		t.Fatal("expected error for missing root, got nil")
	}

	file := filepath.Join(t.TempDir(), "afile")
	writeFixture(t, filepath.Dir(file), filepath.Base(file), "x")
	if _, err := Discover([]string{file}, Options{}); err == nil {
		t.Fatal("expected error for non-directory root, got nil")
	}
}

func TestDiscoverFindsGoAndNPM(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "go.mod", `module example.com/app

go 1.25

require (
	github.com/foo/bar v1.2.3
	github.com/baz/qux v0.1.0 // indirect
)
`)
	writeFixture(t, root, "package.json", `{"dependencies":{"lodash":"^4.17.0"}}`)
	writeFixture(t, root, "package-lock.json", `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/lodash": {"version": "4.17.21"},
    "node_modules/express": {"version": "4.18.2", "dev": true}
  }
}`)

	disc, err := Discover([]string{root}, Options{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	got := map[string]Dependency{}
	for _, d := range disc.Dependencies {
		got[d.Ecosystem+"/"+d.Name] = d
	}

	bar, ok := got["Go/github.com/foo/bar"]
	if !ok {
		t.Fatalf("missing go direct dep; got %+v", disc.Dependencies)
	}
	if bar.Version != "v1.2.3" || !bar.Direct || bar.Dev {
		t.Errorf("go direct dep = %+v", bar)
	}
	qux := got["Go/github.com/baz/qux"]
	if qux.Direct {
		t.Errorf("indirect dep should not be Direct: %+v", qux)
	}

	lodash := got["npm/lodash"]
	if !lodash.Direct {
		t.Errorf("lodash should be Direct (listed in package.json): %+v", lodash)
	}
	if lodash.Version != "4.17.21" {
		t.Errorf("lodash version = %q", lodash.Version)
	}
	express := got["npm/express"]
	if !express.Dev {
		t.Errorf("express should be Dev: %+v", express)
	}
}

func TestDiscoverSkipsIgnoredDirs(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "go.mod", "module x\n\ngo 1.25\n\nrequire github.com/a/b v1.0.0\n")
	// A lock file inside node_modules and a hidden dir must not be walked.
	writeFixture(t, root, "node_modules/pkg/go.mod", "module evil\n\nrequire github.com/evil/evil v9.9.9\n")
	writeFixture(t, root, ".hidden/go.mod", "module hidden\n\nrequire github.com/h/h v1.0.0\n")

	disc, err := Discover([]string{root}, Options{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	for _, d := range disc.Dependencies {
		if strings.Contains(d.Name, "evil") || strings.Contains(d.Name, "github.com/h/h") {
			t.Errorf("ignored dir was walked: %+v", d)
		}
	}
	if len(disc.Dependencies) != 1 {
		t.Errorf("expected exactly 1 dep, got %+v", disc.Dependencies)
	}
}

func TestDiscoverProdFiltersDev(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "go.mod", "module x\n\ngo 1.25\n\nrequire github.com/a/b v1.0.0\n")
	writeFixture(t, root, "package.json", `{"devDependencies":{"left-pad":"^1.0.0"}}`)
	writeFixture(t, root, "package-lock.json", `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/left-pad": {"version": "1.3.0", "dev": true}
  }
}`)

	all, err := Discover([]string{root}, Options{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	prod, err := Discover([]string{root}, Options{Prod: true})
	if err != nil {
		t.Fatalf("Discover prod: %v", err)
	}

	if len(all.Dependencies) != 2 {
		t.Fatalf("expected 2 deps without --prod, got %+v", all.Dependencies)
	}
	for _, d := range prod.Dependencies {
		if d.Dev {
			t.Errorf("--prod should drop dev deps, still saw %+v", d)
		}
	}
	if len(prod.Dependencies) != 1 {
		t.Errorf("expected 1 dep with --prod, got %+v", prod.Dependencies)
	}
}
