package scan

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abecher22/cvescan/internal/extensions"
	"github.com/abecher22/cvescan/internal/intel"
	"github.com/abecher22/cvescan/internal/inventory"
	"github.com/abecher22/cvescan/internal/nvd"
	"github.com/abecher22/cvescan/internal/osv"
	"github.com/abecher22/cvescan/internal/report"
)

func TestBuildTargetsLanguagePackageEcosystem(t *testing.T) {
	apps := []inventory.App{
		{Name: "requests", Version: "2.28.0", Source: "pip"},
		{Name: "typescript", Version: "5.3.3", Source: "npm"},
		{Name: "rails", Version: "7.2.2", Source: "gem"},
		{Name: "ripgrep", Version: "14.1.0", Source: "cargo"},
		{Name: "github.com/golangci/golangci-lint/v2", Version: "v2.16.0", Source: "gobin"},
		{Name: "openssl@3", Version: "3.5.1", Source: "homebrew"},
		{Name: "Safari", Version: "26.1", Path: "/Applications/Safari.app"},
	}
	targets, count := buildTargets(context.Background(), apps, "26.1", Options{NoOS: true}, func(Event) {})
	if count != 7 {
		t.Fatalf("count = %d, want 7", count)
	}
	byName := make(map[string]Target, len(targets))
	for _, tg := range targets {
		byName[tg.Name] = tg
	}
	want := map[string]string{
		"requests":                             "PyPI",
		"typescript":                           "npm",
		"rails":                                "RubyGems",
		"ripgrep":                              "crates.io",
		"github.com/golangci/golangci-lint/v2": "Go",
		"openssl@3":                            "", // Homebrew keeps the NVD path
		"Safari":                               "", // applications keep the NVD path
	}
	for name, eco := range want {
		if got := byName[name].Ecosystem; got != eco {
			t.Errorf("target %q ecosystem = %q, want %q", name, got, eco)
		}
	}
}

func TestOsvTargetUnknownVersionSkipped(t *testing.T) {
	stubOSVQueries(t, func(context.Context, *osv.Client, string, string, string) ([]osv.Vuln, error) {
		t.Error("a package with no known version must not be queried")
		return nil, nil
	})
	outcome, err := osvTarget(context.Background(), nil, Target{Name: "x", Ecosystem: "npm"})
	if err != nil {
		t.Fatal(err)
	}
	if !outcome.skipped {
		t.Fatal("a package with no known version must be skipped")
	}
}

func TestOsvFindingsDedupesByCVE(t *testing.T) {
	// One CVE recorded twice (a GHSA and a PYSEC entry aliased to it):
	// the higher-scoring one is kept.
	tg := Target{Name: "requests", Version: "2.28.0", Ecosystem: "PyPI"}
	vulns := []osv.Vuln{
		{ID: "GHSA-a", Aliases: []string{"CVE-2024-1"},
			Severity: []osv.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"}}},
		{ID: "PYSEC-1", Aliases: []string{"CVE-2024-1"},
			Severity: []osv.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}},
		{ID: "GHSA-b"}, // no CVE alias: kept under its OSV ID
	}
	findings := osvFindings(tg, vulns)
	if len(findings) != 2 {
		t.Fatalf("findings = %+v, want 2", findings)
	}
	byID := map[string]report.Finding{}
	for _, f := range findings {
		byID[f.CVEID] = f
	}
	if f := byID["CVE-2024-1"]; f.Score != 9.8 || f.Severity != "CRITICAL" {
		t.Fatalf("CVE-2024-1 = %+v, want the 9.8 CRITICAL record", f)
	}
	if f := byID["GHSA-b"]; f.Severity != "NONE" {
		t.Fatalf("GHSA-b = %+v, want an unaliased, unrated record", f)
	}
}

func TestExecuteRoutesLanguagePackagesToOSV(t *testing.T) {
	// The application target keeps the NVD path; stub it out so the test
	// exercises routing, not the API.
	stubScanTargets(t, func(_ context.Context, _ *nvd.Client, _ Target, _ bool) (outcome, error) {
		return outcome{}, nil
	})

	var queried []string
	stubOSVQueries(t, func(_ context.Context, _ *osv.Client, ecosystem, name, version string) ([]osv.Vuln, error) {
		queried = append(queried, ecosystem+":"+name+"@"+version)
		return []osv.Vuln{{ID: "GHSA-x", Aliases: []string{"CVE-2024-9"},
			Severity: []osv.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}},
			Affected: []osv.Affected{{Package: osv.AffectedPackage{Name: name, Ecosystem: ecosystem},
				Ranges: []osv.Range{{Events: []osv.Event{{Introduced: "0"}, {Fixed: "2.28.1"}}}}}}}}, nil
	})

	apps := []inventory.App{
		{Name: "requests", Version: "2.28.0", Source: "pip"},
		{Name: "Safari", Version: "26.1", Path: "/Applications/Safari.app"},
	}
	result, err := Execute(context.Background(), Options{
		Inventory:    &inventory.Bundle{Apps: apps},
		NoOS:         true,
		NoExtensions: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The pip package went to OSV; the application kept the NVD path,
	// whose stubbed-out scan found nothing.
	if len(queried) != 1 || queried[0] != "PyPI:requests@2.28.0" {
		t.Fatalf("queried = %v, want the pip package only", queried)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %+v, want 1", result.Findings)
	}
	f := result.Findings[0]
	if f.CVEID != "CVE-2024-9" || f.App != "requests" || f.Score != 7.5 {
		t.Fatalf("finding = %+v", f)
	}
	if f.AffectedRange != "<2.28.1" {
		t.Fatalf("affected range = %q, want <2.28.1", f.AffectedRange)
	}
}

func TestExecuteRunsNvdAndOsvPassesConcurrently(t *testing.T) {
	// The NVD and OSV passes hit different APIs with independent rate
	// limiters, so they run concurrently. Stub the NVD target to wait until
	// the OSV query has started: if the passes were sequential, the OSV query
	// would never start while the NVD target waits, and the wait would time
	// out.
	osvStarted := make(chan struct{})
	var once sync.Once
	stubOSVQueries(t, func(_ context.Context, _ *osv.Client, _, _, _ string) ([]osv.Vuln, error) {
		once.Do(func() { close(osvStarted) })
		return nil, nil
	})
	stubScanTargets(t, func(ctx context.Context, _ *nvd.Client, _ Target, _ bool) (outcome, error) {
		select {
		case <-osvStarted:
		case <-time.After(2 * time.Second):
			t.Error("the NVD pass ran before the OSV pass started — the passes are not concurrent")
		}
		return outcome{}, nil
	})

	apps := []inventory.App{
		{Name: "requests", Version: "2.28.0", Source: "pip"},
		{Name: "Safari", Version: "26.1", Path: "/Applications/Safari.app"},
	}
	if _, err := Execute(context.Background(), Options{
		Inventory:    &inventory.Bundle{Apps: apps},
		NoOS:         true,
		NoExtensions: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestExecuteEnrichesExploits(t *testing.T) {
	// Findings come back annotated with the exploit intelligence: KEV
	// membership (with the catalog's due date) and the EPSS score.
	stubScanTargets(t, func(_ context.Context, _ *nvd.Client, tg Target, _ bool) (outcome, error) {
		return outcome{findings: []report.Finding{
			{App: tg.Name, CVEID: "CVE-2021-44228", Severity: "CRITICAL", Score: 9.8},
			{App: tg.Name, CVEID: "CVE-2020-9999", Severity: "HIGH", Score: 7.5},
		}}, nil
	})

	var asked []string
	old := intelLookup
	intelLookup = func(_ context.Context, _ bool, _ time.Duration, cveIDs []string) intel.Lookup {
		asked = cveIDs
		return intel.Lookup{ByCVE: map[string]intel.Enrichment{
			"CVE-2021-44228": {InKEV: true, KEVDueDate: "2026-12-25", EPSS: 0.87},
			"CVE-2020-9999":  {EPSS: 0.12},
		}}
	}
	t.Cleanup(func() { intelLookup = old })

	result, err := Execute(context.Background(), Options{
		Inventory:    &inventory.Bundle{Apps: []inventory.App{{Name: "Log4j", Version: "2.14", Path: "/Applications/Log4j.app"}}},
		NoOS:         true,
		NoExtensions: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || asked[0] != "CVE-2021-44228" || asked[1] != "CVE-2020-9999" {
		t.Fatalf("looked up %v, want both CVE IDs once each", asked)
	}
	byID := map[string]report.Finding{}
	for _, f := range result.Findings {
		byID[f.CVEID] = f
	}
	if f := byID["CVE-2021-44228"]; !f.InKEV || f.KEVDueDate != "2026-12-25" || f.EPSS != 0.87 {
		t.Fatalf("CVE-2021-44228 = %+v, want KEV member with EPSS", f)
	}
	if f := byID["CVE-2020-9999"]; f.InKEV || f.EPSS != 0.12 {
		t.Fatalf("CVE-2020-9999 = %+v, want EPSS-only enrichment", f)
	}
}

func TestExecuteEnrichFailuresAreNotes(t *testing.T) {
	// A source that cannot be reached is a warning, not a failed run: the
	// findings stand, unannotated.
	stubScanTargets(t, func(_ context.Context, _ *nvd.Client, tg Target, _ bool) (outcome, error) {
		return outcome{findings: []report.Finding{
			{App: tg.Name, CVEID: "CVE-2021-44228", Severity: "CRITICAL", Score: 9.8},
		}}, nil
	})
	old := intelLookup
	intelLookup = func(context.Context, bool, time.Duration, []string) intel.Lookup {
		return intel.Lookup{KEVErr: fmt.Errorf("request failed after 3 attempts"),
			EPSSErr: fmt.Errorf("HTTP 503")}
	}
	t.Cleanup(func() { intelLookup = old })

	var notes []string
	result, err := Execute(context.Background(), Options{
		Inventory:    &inventory.Bundle{Apps: []inventory.App{{Name: "Log4j", Version: "2.14", Path: "/Applications/Log4j.app"}}},
		NoOS:         true,
		NoExtensions: true,
	}, func(e Event) {
		if e.Kind == EvNote {
			notes = append(notes, e.Text)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].InKEV {
		t.Fatalf("findings = %+v, want the unenriched finding", result.Findings)
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "CISA KEV") || !strings.Contains(joined, "EPSS") {
		t.Fatalf("notes = %v, want warnings for both sources", notes)
	}
}

// stubOSVQueries replaces the OSV query step for the duration of the test.
func stubOSVQueries(t *testing.T, fn func(ctx context.Context, client *osv.Client, ecosystem, name, version string) ([]osv.Vuln, error)) {
	t.Helper()
	old := osvQueryFn
	osvQueryFn = fn
	t.Cleanup(func() { osvQueryFn = old })
}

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
	if UseTUI(Options{SARIFOut: true}, true) {
		t.Fatal("--sarif disables TUI")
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
	runTargetPool(context.Background(), targets, nil, Options{}, &scanProgress{total: len(targets)}, result, func(e Event) {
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
	runTargetPool(ctx, []Target{{Name: "a", Version: "1"}, {Name: "b", Version: "1"}}, nil, Options{}, &scanProgress{total: 2}, result,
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

func TestRunTargetPoolRecordsScanErrors(t *testing.T) {
	// A target that fails to scan is recorded on the result — the JSON and
	// SARIF consumers need to know which parts went unchecked — while the
	// targets that answered still report.
	stubScanTargets(t, func(_ context.Context, _ *nvd.Client, tg Target, _ bool) (outcome, error) {
		if tg.Name == "bad" {
			return outcome{}, fmt.Errorf("NVD request failed")
		}
		return outcome{findings: []report.Finding{{App: tg.Name, CVEID: "CVE-1"}}}, nil
	})

	result := &report.Result{}
	runTargetPool(context.Background(), []Target{
		{Name: "bad", Version: "1.0"},
		{Name: "good", Version: "2.0"},
	}, nil, Options{}, &scanProgress{total: 2}, result, func(Event) {})

	if len(result.Findings) != 1 || result.Findings[0].App != "good" {
		t.Fatalf("findings = %+v, want the good target only", result.Findings)
	}
	if len(result.Errors) != 1 {
		t.Fatalf("errors = %+v, want 1", result.Errors)
	}
	if result.Errors[0].App != "bad" || result.Errors[0].Version != "1.0" ||
		!strings.Contains(result.Errors[0].Error, "NVD request failed") {
		t.Fatalf("error = %+v", result.Errors[0])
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

func TestPoolSizeAdaptsToRateLimit(t *testing.T) {
	// No override: the pool is sized from the NVD rate limit in effect — the
	// keyless API allows a small pool, the keyed API a fuller one.
	if got := poolSize(Options{}); got != defaultScanWorkers {
		t.Errorf("poolSize(keyless) = %d, want %d", got, defaultScanWorkers)
	}
	if got := poolSize(Options{APIKey: "  some-key  "}); got != keyedScanWorkers {
		t.Errorf("poolSize(keyed) = %d, want %d", got, keyedScanWorkers)
	}
	// A whitespace-only key is no key.
	if got := poolSize(Options{APIKey: "   "}); got != defaultScanWorkers {
		t.Errorf("poolSize(blank key) = %d, want %d", got, defaultScanWorkers)
	}
	// An explicit override wins over the adaptive default.
	if got := poolSize(Options{Workers: 9}); got != 9 {
		t.Errorf("poolSize(Workers=9) = %d, want 9", got)
	}
	// An explicit override is capped, even with a key in play.
	if got := poolSize(Options{APIKey: "k", Workers: maxScanWorkers + 100}); got != maxScanWorkers {
		t.Errorf("poolSize(over cap) = %d, want %d", got, maxScanWorkers)
	}
}

func TestTargetOsvQuery(t *testing.T) {
	// A language package queries through Ecosystem and Name/Version.
	lang := Target{Name: "requests", Version: "2.28.0", Ecosystem: "PyPI"}
	if eco, name, ver := lang.osvQuery(); eco != "PyPI" || name != "requests" || ver != "2.28.0" {
		t.Errorf("language osvQuery = (%q, %q, %q), want (PyPI, requests, 2.28.0)", eco, name, ver)
	}
	// A distro package queries through DistroEcosystem, SourceName, and
	// PackageVersion — the source package and packaged version the distro's
	// own security data is keyed on.
	distro := Target{Name: "libcurl4", Version: "8.5.0",
		DistroEcosystem: "Ubuntu:24.04", SourceName: "curl",
		PackageVersion: "8.5.0-2ubuntu10.4"}
	if eco, name, ver := distro.osvQuery(); eco != "Ubuntu:24.04" || name != "curl" || ver != "8.5.0-2ubuntu10.4" {
		t.Errorf("distro osvQuery = (%q, %q, %q), want (Ubuntu:24.04, curl, 8.5.0-2ubuntu10.4)", eco, name, ver)
	}
	// A distro package with no source name falls back to the binary name.
	noSource := Target{Name: "openssl", Version: "3.0.13",
		DistroEcosystem: "Debian:12", PackageVersion: "3.0.13-0ubuntu3.1"}
	if _, name, _ := noSource.osvQuery(); name != "openssl" {
		t.Errorf("distro osvQuery name = %q, want the binary name openssl", name)
	}
}

func TestBuildTargetsRoutesDistroPackages(t *testing.T) {
	old := detectDistro
	detectDistro = func() string { return "Ubuntu:24.04" }
	t.Cleanup(func() { detectDistro = old })

	apps := []inventory.App{
		{Name: "libcurl4", Version: "8.5.0", Source: "dpkg",
			PackageVersion: "8.5.0-2ubuntu10.4", SourceName: "curl"},
		{Name: "requests", Version: "2.28.0", Source: "pip"},
	}
	targets, _ := buildTargets(context.Background(), apps, "24.04", Options{NoOS: true}, func(Event) {})
	byName := make(map[string]Target, len(targets))
	for _, tg := range targets {
		byName[tg.Name] = tg
	}

	curl := byName["libcurl4"]
	if curl.DistroEcosystem != "Ubuntu:24.04" {
		t.Errorf("libcurl4 DistroEcosystem = %q, want Ubuntu:24.04", curl.DistroEcosystem)
	}
	if curl.SourceName != "curl" || curl.PackageVersion != "8.5.0-2ubuntu10.4" {
		t.Errorf("libcurl4 distro fields = source %q version %q, want curl / 8.5.0-2ubuntu10.4",
			curl.SourceName, curl.PackageVersion)
	}
	if byName["requests"].DistroEcosystem != "" {
		t.Error("a language package must not take the distro path")
	}
}

func TestBuildTargetsKeepsNvdPathForUnsupportedDistro(t *testing.T) {
	// A distribution OSV does not cover keeps its packages on the NVD path.
	old := detectDistro
	detectDistro = func() string { return "" }
	t.Cleanup(func() { detectDistro = old })

	apps := []inventory.App{
		{Name: "openssl", Version: "3.0.13", Source: "dpkg",
			PackageVersion: "3.0.13-0ubuntu3.1", SourceName: "openssl"},
	}
	targets, _ := buildTargets(context.Background(), apps, "", Options{NoOS: true}, func(Event) {})
	if len(targets) != 1 {
		t.Fatalf("targets = %+v, want 1", targets)
	}
	if targets[0].DistroEcosystem != "" {
		t.Errorf("an unsupported distro's package must keep the NVD path, got DistroEcosystem %q",
			targets[0].DistroEcosystem)
	}
}

func TestExecuteRoutesDistroPackagesToOSV(t *testing.T) {
	old := detectDistro
	detectDistro = func() string { return "Debian:12" }
	t.Cleanup(func() { detectDistro = old })

	// Exploit intelligence is stubbed so the test makes no network calls.
	oldIntel := intelLookup
	intelLookup = func(context.Context, bool, time.Duration, []string) intel.Lookup {
		return intel.Lookup{ByCVE: map[string]intel.Enrichment{}}
	}
	t.Cleanup(func() { intelLookup = oldIntel })

	stubScanTargets(t, func(_ context.Context, _ *nvd.Client, _ Target, _ bool) (outcome, error) {
		t.Error("a distro package must not take the NVD path")
		return outcome{}, nil
	})

	var queried []string
	stubOSVQueries(t, func(_ context.Context, _ *osv.Client, ecosystem, name, version string) ([]osv.Vuln, error) {
		queried = append(queried, ecosystem+":"+name+"@"+version)
		return []osv.Vuln{{ID: "DEBIAN-CVE-2024-1", Aliases: []string{"CVE-2024-1"},
			Severity: []osv.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}}}, nil
	})

	apps := []inventory.App{
		{Name: "libcurl4", Version: "8.5.0", Source: "dpkg",
			PackageVersion: "8.5.0-2ubuntu10.4", SourceName: "curl"},
	}
	result, err := Execute(context.Background(), Options{
		Inventory:    &inventory.Bundle{Apps: apps},
		NoOS:         true,
		NoExtensions: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The distro package was queried by source name and packaged version
	// against the distro ecosystem — not by binary name and upstream version.
	if len(queried) != 1 || queried[0] != "Debian:12:curl@8.5.0-2ubuntu10.4" {
		t.Fatalf("queried = %v, want the distro package by source/packaged version", queried)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %+v, want 1", result.Findings)
	}
	f := result.Findings[0]
	if f.App != "libcurl4" {
		t.Errorf("finding App = %q, want the binary name libcurl4", f.App)
	}
	if f.AppVersion != "8.5.0-2ubuntu10.4" {
		t.Errorf("finding AppVersion = %q, want the packaged version", f.AppVersion)
	}
}
