package inventory

import "testing"

// TestSelectScanTargetsDeduplicatesByScanPath checks that the dedup key is
// the name plus the scan path: two entries sharing a name that scan through
// the same pipeline are one piece of software, but a language package and
// an application (or a package of another ecosystem) sharing a name are not.
func TestSelectScanTargetsDeduplicatesByScanPath(t *testing.T) {
	apps := []App{
		// The same Homebrew formula reported twice: one target, highest
		// version kept.
		{Name: "wget", Version: "1.25.0", Source: "homebrew"},
		{Name: "wget", Version: "1.24.5", Source: "homebrew"},
		// An application and a pip package that share a name: both are
		// scan targets, through different data sources.
		{Name: "certifi", Version: "2026.11.20", Source: "homebrew"},
		{Name: "certifi", Version: "2025.11.12", Source: "pip"},
		// The same package name in two ecosystems: both are targets.
		{Name: "left-pad", Version: "1.3.0", Source: "npm"},
		{Name: "left-pad", Version: "0.1.0", Source: "cargo"},
	}
	sel := SelectScanTargets(apps, false)
	if len(sel) != 5 {
		t.Fatalf("selected = %+v, want 5 targets", sel)
	}
	byKey := map[string]App{}
	for _, a := range sel {
		byKey[a.Name+"\x00"+Ecosystem(a.Source)] = a
	}
	if wget := byKey["wget\x00"]; wget.Version != "1.25.0" {
		t.Fatalf("wget = %+v, want the highest version of the one target", wget)
	}
	if pip := byKey["certifi\x00PyPI"]; pip.Version != "2025.11.12" {
		t.Fatalf("pip certifi = %+v, want the pip entry kept beside the formula", pip)
	}
	if brew := byKey["certifi\x00"]; brew.Version != "2026.11.20" {
		t.Fatalf("brew certifi = %+v, want the formula kept beside the package", brew)
	}
	if npm := byKey["left-pad\x00npm"]; npm.Version != "1.3.0" {
		t.Fatalf("npm left-pad = %+v", npm)
	}
	if cargo := byKey["left-pad\x00crates.io"]; cargo.Version != "0.1.0" {
		t.Fatalf("cargo left-pad = %+v", cargo)
	}
}

// TestEcosystem covers the source-to-ecosystem mapping.
func TestEcosystem(t *testing.T) {
	cases := map[string]string{
		"pip":      "PyPI",
		"npm":      "npm",
		"gem":      "RubyGems",
		"cargo":    "crates.io",
		"gobin":    "Go",
		"homebrew": "",
		"dpkg":     "",
		"apple":    "",
		"":         "",
	}
	for source, want := range cases {
		if got := Ecosystem(source); got != want {
			t.Errorf("Ecosystem(%q) = %q, want %q", source, got, want)
		}
	}
}
