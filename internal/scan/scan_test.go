package scan

import (
	"context"
	"testing"

	"cvescan/internal/extensions"
	"cvescan/internal/inventory"
)

func TestCPEAccepted(t *testing.T) {
	if !CPEAccepted(true, "apple") {
		t.Fatal("apple app should accept apple vendor")
	}
	if CPEAccepted(true, "microsoft") {
		t.Fatal("apple app must reject non-apple vendor")
	}
	if !CPEAccepted(false, "microsoft") {
		t.Fatal("non-apple app should accept any vendor")
	}
}

func TestBuildTargetsHomebrewQueryName(t *testing.T) {
	apps := []inventory.App{
		{Name: "openssl@3", Version: "3.5.1", Path: "/opt/homebrew/Cellar/openssl@3/3.5.1_1", Source: "homebrew"},
		{Name: "wget", Version: "1.25.0", Path: "/opt/homebrew/Cellar/wget/1.25.0", Source: "homebrew"},
		{Name: "Helper", Version: "1.0", Path: "/Library/Helper.app"},
	}
	targets, count := buildTargets(context.Background(), apps, "26.1", Options{NoOS: true}, func(Event) {})
	if count != 2 {
		t.Fatalf("count = %d, want 2 (the out-of-directory helper is not a scan target)", count)
	}
	byName := make(map[string]Target, len(targets))
	for _, tg := range targets {
		byName[tg.Name] = tg
	}
	// A versioned formula resolves as its upstream product; a plain name
	// needs no query override.
	if q := byName["openssl@3"].QueryName; q != "openssl" {
		t.Fatalf("openssl@3 QueryName = %q, want %q", q, "openssl")
	}
	if q := byName["wget"].QueryName; q != "" {
		t.Fatalf("wget QueryName = %q, want empty", q)
	}
	for _, tg := range targets {
		if tg.AppleApp {
			t.Fatalf("homebrew target %q must not be an Apple app", tg.Name)
		}
	}
}

func TestBuildExtensionTargets(t *testing.T) {
	exts := []extensions.Extension{
		{Name: "uBlock Origin", Version: "1.0", Path: "/ext/ublock"},
		{Name: "Safari", Version: "1.0", Path: "/ext/safari"}, // collides with app
	}
	appNames := map[string]bool{"safari": true}
	targets, collided := BuildExtensionTargets(exts, appNames)
	if len(targets) != 1 || targets[0].Name != "uBlock Origin" || !targets[0].Extension {
		t.Fatalf("targets = %+v", targets)
	}
	if len(collided) != 1 || collided[0].Name != "Safari" {
		t.Fatalf("collided = %+v", collided)
	}
}

func TestSplitTerms(t *testing.T) {
	got := SplitTerms(" Safari, Chrome , ,docker ")
	want := []string{"safari", "chrome", "docker"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

func TestUseTUI(t *testing.T) {
	if !UseTUI(Options{}, true) {
		t.Fatal("TTY should open TUI by default")
	}
	if UseTUI(Options{JSONOut: true}, true) {
		t.Fatal("--json disables TUI")
	}
	if UseTUI(Options{NoTUI: true}, true) {
		t.Fatal("--no-tui disables TUI")
	}
	if !UseTUI(Options{TUI: true}, false) {
		t.Fatal("--tui forces TUI even without TTY")
	}
}
