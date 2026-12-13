package scan

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"cvescan/internal/extensions"
	"cvescan/internal/inventory"
	"cvescan/internal/nvd"
	"cvescan/internal/report"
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
	if UseTUI(Options{Diff: "prev.json"}, true) {
		t.Fatal("--diff disables TUI")
	}
	if UseTUI(Options{Diff: "prev.json", TUI: true}, false) {
		t.Fatal("--diff disables TUI even when --tui forces it")
	}
}

// stubScanTargets replaces the per-target scan with a canned outcome for
// the duration of the test.
func stubScanTargets(t *testing.T, fn func(ctx context.Context, client *nvd.Client, t Target, verbose bool) (outcome, error)) {
	old := scanTargetFn
	scanTargetFn = fn
	t.Cleanup(func() { scanTargetFn = old })
}

func TestRunTargetPoolProcessesEveryTarget(t *testing.T) {
	stubScanTargets(t, func(_ context.Context, _ *nvd.Client, tg Target, _ bool) (outcome, error) {
		time.Sleep(time.Millisecond) // let the workers interleave
		if tg.Name == "app03" || tg.Name == "app07" {
			return outcome{skipped: true}, nil
		}
		return outcome{findings: []report.Finding{{App: tg.Name, CVEID: "CVE-" + tg.Name}}}, nil
	})

	targets := make([]Target, 12)
	for i := range targets {
		targets[i] = Target{Name: fmt.Sprintf("app%02d", i), Version: "1.0"}
	}

	var (
		mu            sync.Mutex
		starts, dones int
		result        = &report.Result{}
	)
	runTargetPool(context.Background(), targets, nil, false, result, func(e Event) {
		mu.Lock()
		defer mu.Unlock()
		switch e.Kind {
		case EvTargetStart:
			starts++
		case EvTargetDone:
			dones++
		}
	})

	if starts != 12 || dones != 12 {
		t.Fatalf("events: %d starts, %d dones — want 12 of each", starts, dones)
	}
	if len(result.Findings) != 10 {
		t.Fatalf("findings = %d, want 10 (12 targets, 2 skipped)", len(result.Findings))
	}
	// The pool may finish targets in any order, but every target must be
	// represented exactly once.
	seen := make(map[string]int, len(result.Findings))
	for _, f := range result.Findings {
		seen[f.App]++
	}
	for i := range targets {
		if targets[i].Name == "app03" || targets[i].Name == "app07" {
			continue
		}
		if seen[targets[i].Name] != 1 {
			t.Fatalf("target %q seen %d times, want 1", targets[i].Name, seen[targets[i].Name])
		}
	}
}

func TestRunTargetPoolInterrupted(t *testing.T) {
	stubScanTargets(t, func(context.Context, *nvd.Client, Target, bool) (outcome, error) {
		t.Error("a cancelled scan must not start new targets")
		return outcome{}, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var notes int
	result := &report.Result{}
	runTargetPool(ctx, []Target{{Name: "a", Version: "1"}, {Name: "b", Version: "1"}}, nil, false, result,
		func(e Event) {
			if e.Kind == EvNote {
				notes++
			}
		})

	if len(result.Findings) != 0 {
		t.Fatalf("interrupted scan reported %d findings, want none", len(result.Findings))
	}
	if notes != 1 {
		t.Fatalf("notes = %d, want the one interrupted note", notes)
	}
}

func TestExecuteSortsSkippedDeterministically(t *testing.T) {
	stubScanTargets(t, func(_ context.Context, _ *nvd.Client, tg Target, _ bool) (outcome, error) {
		switch tg.Name {
		case "zeta", "delta":
			return outcome{skipped: true}, nil
		default:
			return outcome{findings: []report.Finding{{App: tg.Name, CVEID: "CVE-1", Severity: "LOW", Score: 3.0}}}, nil
		}
	})

	apps := []inventory.App{
		{Name: "zeta", Version: "1.0", Path: "/Applications/Zeta.app"},
		{Name: "alpha", Version: "2.0", Path: "/Applications/Alpha.app"},
		{Name: "delta", Version: "3.0", Path: "/Applications/Delta.app"},
		{Name: "beta", Version: "4.0", Path: "/Applications/Beta.app"},
	}
	result, err := Execute(context.Background(), Options{
		Inventory:    &inventory.Bundle{Apps: apps},
		NoOS:         true,
		NoExtensions: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(result.Findings))
	}
	// Completion order varies between runs; the reported skipped list must
	// not.
	if len(result.Skipped) != 2 || result.Skipped[0] != "delta" || result.Skipped[1] != "zeta" {
		t.Fatalf("skipped = %v, want [delta zeta] sorted", result.Skipped)
	}
}
