package repo

import (
	"path/filepath"
	"testing"
)

func TestParseGemfileLock(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "Gemfile.lock", `GEM
  remote: https://rubygems.org/
  specs:
    rake (13.0.6)
    nokogiri (1.15.0)
      racc (~> 1.4)

PLATFORMS
  arm64-darwin-22

DEPENDENCIES
  nokogiri
  rake

BUNDLED WITH
   2.4.0
`)

	deps, err := parseLockFile(filepath.Join(dir, "Gemfile.lock"))
	if err != nil {
		t.Fatalf("parseLockFile: %v", err)
	}
	byName := map[string]Dependency{}
	for _, d := range deps {
		byName[d.Name] = d
	}

	rake := byName["rake"]
	if rake.Version != "13.0.6" || !rake.Direct || rake.Ecosystem != EcoRubyGems {
		t.Errorf("rake = %+v", rake)
	}
	nokogiri := byName["nokogiri"]
	if nokogiri.Version != "1.15.0" || !nokogiri.Direct {
		t.Errorf("nokogiri = %+v", nokogiri)
	}
}

func TestParseGemfileLockGitSpec(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "Gemfile.lock", `GIT
  remote: https://github.com/foo/bar.git
  revision: abc123
  specs:
    foo-bar (0.1.0)

GEM
  remote: https://rubygems.org/
  specs:
    rake (13.0.6)

DEPENDENCIES
  foo-bar!
  rake
`)

	deps, err := parseLockFile(filepath.Join(dir, "Gemfile.lock"))
	if err != nil {
		t.Fatalf("parseLockFile: %v", err)
	}
	byName := map[string]Dependency{}
	for _, d := range deps {
		byName[d.Name] = d
	}
	if rake := byName["rake"]; rake.Version != "13.0.6" || !rake.Direct {
		t.Errorf("rake = %+v", byName["rake"])
	}
	// "foo-bar!" in DEPENDENCIES marks the git-sourced spec as direct.
	if foo := byName["foo-bar"]; foo.Version != "0.1.0" || !foo.Direct {
		t.Errorf("git spec foo-bar should be present and Direct: %+v", foo)
	}
}
