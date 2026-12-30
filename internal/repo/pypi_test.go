package repo

import (
	"path/filepath"
	"testing"
)

func TestParsePoetryLock(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "pyproject.toml", `[tool.poetry.dependencies]
python = "^3.11"
requests = "^2.31.0"
`)
	writeFixture(t, dir, "poetry.lock", `[[package]]
name = "requests"
version = "2.31.0"
description = "HTTP library"
optional = false
python-versions = ">=3.7"

[[package]]
name = "pytest"
version = "7.4.0"
description = "testing"
optional = true
category = "dev"
python-versions = ">=3.7"

[metadata]
lock-version = "2.0"
python-versions = "^3.11"
content-hash = "abc"
`)

	deps, err := parseLockFile(filepath.Join(dir, "poetry.lock"))
	if err != nil {
		t.Fatalf("parseLockFile: %v", err)
	}
	byName := map[string]Dependency{}
	for _, d := range deps {
		byName[d.Name] = d
	}

	req := byName["requests"]
	if req.Version != "2.31.0" || !req.Direct || req.Ecosystem != EcoPyPI {
		t.Errorf("requests = %+v", req)
	}
	pytest := byName["pytest"]
	if !pytest.Dev {
		t.Errorf("pytest should be Dev: %+v", pytest)
	}
}

func TestParseRequirementsTxt(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "requirements.txt", `# a comment
-r other.txt
requests==2.31.0
flask>=2.0.0
django[argon2]==4.2.0 ; python_version >= "3.8"
`)

	deps, err := parseLockFile(filepath.Join(dir, "requirements.txt"))
	if err != nil {
		t.Fatalf("parseLockFile: %v", err)
	}
	byName := map[string]Dependency{}
	for _, d := range deps {
		byName[d.Name] = d
	}

	if req := byName["requests"]; req.Version != "2.31.0" || req.Unresolved {
		t.Errorf("requests = %+v", req)
	}
	if fl := byName["flask"]; !fl.Unresolved {
		t.Errorf("flask (range) should be unresolved: %+v", fl)
	}
	if dj := byName["django"]; dj.Version != "4.2.0" || dj.Unresolved {
		t.Errorf("django (extras+marker) = %+v", dj)
	}
	if _, ok := byName["other.txt"]; ok {
		t.Errorf("-r option line should be skipped: %+v", deps)
	}
	for _, d := range deps {
		if !d.Queryable() && d.Version != "" && d.Name != "flask" {
			t.Errorf("pinned dep should be queryable: %+v", d)
		}
	}
}

func TestParsePipfileLock(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "Pipfile.lock", `{
  "_meta": {"hash": {"sha256": "abc"}},
  "default": {
    "requests": {"version": "==2.31.0"}
  },
  "develop": {
    "pytest": {"version": "==7.4.0"}
  }
}`)

	deps, err := parseLockFile(filepath.Join(dir, "Pipfile.lock"))
	if err != nil {
		t.Fatalf("parseLockFile: %v", err)
	}
	byName := map[string]Dependency{}
	for _, d := range deps {
		byName[d.Name] = d
	}

	req := byName["requests"]
	if req.Version != "2.31.0" || !req.Direct || req.Dev {
		t.Errorf("requests = %+v", req)
	}
	pytest := byName["pytest"]
	if !pytest.Dev {
		t.Errorf("pytest should be Dev: %+v", pytest)
	}
}
