package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abecher22/cvescan/internal/ack"
	"github.com/abecher22/cvescan/internal/completion"
	"github.com/abecher22/cvescan/internal/config"
	"github.com/abecher22/cvescan/internal/history"
	"github.com/abecher22/cvescan/internal/inventory"
	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/scan"
)

// ---------------------------------------------------------------------------
// seams and helpers
// ---------------------------------------------------------------------------

// headless wires the seams so run()/runMain() behave deterministically in a
// test: stdout is never a terminal, the scan history lives in a fresh temp
// directory, and cache maintenance is stubbed so no test ever touches the
// user's real cache directory. It returns the history directory.
func headless(t *testing.T) string {
	t.Helper()
	oldTTY := stdoutIsTerminal
	stdoutIsTerminal = func() bool { return false }
	dir := t.TempDir()
	oldStore := newHistoryStore
	newHistoryStore = func() *history.Store { return history.NewAt(dir) }
	oldPrune := pruneCache
	pruneCache = func() int { return 0 }
	oldClean := cleanCache
	cleanCache = func() int { return 0 }
	// The acknowledgement list stays empty unless a test says otherwise,
	// so no test ever reads the user's real config directory.
	oldAcks := loadAcks
	loadAcks = func() ([]ack.Entry, error) { return nil, nil }
	t.Cleanup(func() {
		stdoutIsTerminal = oldTTY
		newHistoryStore = oldStore
		pruneCache = oldPrune
		cleanCache = oldClean
		loadAcks = oldAcks
	})
	return dir
}

// stubScan replaces the scan step with a canned result for the duration of
// the test.
func stubScan(t *testing.T, result *report.Result, err error) {
	t.Helper()
	old := executeScan
	executeScan = func(context.Context, scan.Options, func(scan.Event)) (*report.Result, error) {
		return result, err
	}
	t.Cleanup(func() { executeScan = old })
}

// stubScanCapture replaces the scan step and records the options it was
// called with, so a test can assert what the merged configuration produced.
func stubScanCapture(t *testing.T, result *report.Result) *scan.Options {
	t.Helper()
	captured := &scan.Options{}
	old := executeScan
	executeScan = func(_ context.Context, opts scan.Options, _ func(scan.Event)) (*report.Result, error) {
		*captured = opts
		return result, nil
	}
	t.Cleanup(func() { executeScan = old })
	return captured
}

// writeJSONFile writes a result to path in the --json format.
func writeJSONFile(t *testing.T, path string, result *report.Result) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	// The data is written and flushed by WriteJSON before this returns; a
	// close error on a temp file is not worth failing a test over.
	defer func() { _ = f.Close() }()
	if err := report.WriteJSON(f, result, false); err != nil {
		t.Fatal(err)
	}
}

func finding(app, cve, severity string, score float64) report.Finding {
	return report.Finding{App: app, AppVersion: "1.0", CVEID: cve, Severity: severity, Score: score}
}

// ---------------------------------------------------------------------------
// validation and exit-code helpers
// ---------------------------------------------------------------------------

func TestValidateFailOn(t *testing.T) {
	for _, band := range []string{"", "critical", "High", " medium ", "LOW"} {
		if err := validateFailOn(band); err != nil {
			t.Errorf("validateFailOn(%q) = %v, want nil", band, err)
		}
	}
	for _, band := range []string{"urgent", "criticals"} {
		if err := validateFailOn(band); err == nil {
			t.Errorf("validateFailOn(%q) = nil, want an error", band)
		}
	}
}

func TestValidateOptions(t *testing.T) {
	// A well-formed option set passes.
	if err := validateOptions(scan.Options{FailOn: "high", Workers: 4}); err != nil {
		t.Errorf("validateOptions = %v, want nil", err)
	}
	// --json with --sarif is rejected.
	if err := validateOptions(scan.Options{JSONOut: true, SARIFOut: true}); err == nil ||
		!strings.Contains(err.Error(), "--json") || !strings.Contains(err.Error(), "--sarif") {
		t.Errorf("validateOptions(json+sarif) = %v, want the mutually-exclusive error", err)
	}
	// --fix is one of the outputs: it cannot ride along with another.
	for _, opts := range []scan.Options{
		{Fix: true, JSONOut: true},
		{Fix: true, SARIFOut: true},
		{Fix: true, SBOM: "spdx"},
		{Fix: true, Diff: "prev.json"},
	} {
		if err := validateOptions(opts); err == nil ||
			!strings.Contains(err.Error(), "--fix") {
			t.Errorf("validateOptions(%+v) = %v, want the --fix exclusivity error", opts, err)
		}
	}
	// --fix with --fail-on is allowed: the gate still applies.
	if err := validateOptions(scan.Options{Fix: true, FailOn: "high"}); err != nil {
		t.Errorf("validateOptions(fix+fail-on) = %v, want nil", err)
	}
	// An unknown severity band is rejected.
	if err := validateOptions(scan.Options{FailOn: "urgent"}); err == nil {
		t.Error("validateOptions(bad band) = nil, want an error")
	}
	// A negative worker count is rejected.
	if err := validateOptions(scan.Options{Workers: -1}); err == nil {
		t.Error("validateOptions(negative workers) = nil, want an error")
	}
}

func TestValidateOptionsRepo(t *testing.T) {
	// A plain --repo run passes.
	if err := validateOptions(scan.Options{Repo: []string{"."}}); err != nil {
		t.Errorf("validateOptions(repo) = %v, want nil", err)
	}
	// Output and gating options ride along: --json, --sarif, --vex, --diff,
	// and --fail-on describe or gate the result, not the scan mode.
	for _, opts := range []scan.Options{
		{Repo: []string{"."}, JSONOut: true},
		{Repo: []string{"."}, SARIFOut: true},
		{Repo: []string{"."}, VEX: true},
		{Repo: []string{"."}, Diff: "prev.json"},
		{Repo: []string{"."}, FailOn: "high"},
	} {
		if err := validateOptions(opts); err != nil {
			t.Errorf("validateOptions(%+v) = %v, want nil", opts, err)
		}
	}
	// --sbom, --fix, and --load are scan modes a repository scan cannot
	// share: the SBOM export and the replay read the installed inventory,
	// and the upgrade commands are for installed software.
	for _, opts := range []scan.Options{
		{Repo: []string{"."}, SBOM: "spdx"},
		{Repo: []string{"."}, Fix: true},
		{Repo: []string{"."}, Load: "saved.json"},
	} {
		if err := validateOptions(opts); err == nil || !strings.Contains(err.Error(), "--repo") {
			t.Errorf("validateOptions(%+v) = %v, want the --repo exclusivity error", opts, err)
		}
	}
}

func TestValidateOptionsImage(t *testing.T) {
	// A plain --image run passes.
	if err := validateOptions(scan.Options{Image: "alpine:3.20"}); err != nil {
		t.Errorf("validateOptions(image) = %v, want nil", err)
	}
	// Output and gating options ride along, like on a --repo run.
	for _, opts := range []scan.Options{
		{Image: "alpine:3.20", JSONOut: true},
		{Image: "alpine:3.20", SARIFOut: true},
		{Image: "alpine:3.20", VEX: true},
		{Image: "alpine:3.20", Diff: "prev.json"},
		{Image: "alpine:3.20", FailOn: "high"},
	} {
		if err := validateOptions(opts); err != nil {
			t.Errorf("validateOptions(%+v) = %v, want nil", opts, err)
		}
	}
	// --repo, --sbom, --fix, and --load are scan modes an image scan cannot
	// share: the repository scan reads lock files, the SBOM export and the
	// replay read the installed inventory, and the upgrade commands are for
	// installed software, not for image packages.
	for _, opts := range []scan.Options{
		{Image: "alpine:3.20", Repo: []string{"."}},
		{Image: "alpine:3.20", SBOM: "spdx"},
		{Image: "alpine:3.20", Fix: true},
		{Image: "alpine:3.20", Load: "saved.json"},
	} {
		if err := validateOptions(opts); err == nil || !strings.Contains(err.Error(), "--image") {
			t.Errorf("validateOptions(%+v) = %v, want the --image exclusivity error", opts, err)
		}
	}
}

func TestValidateOptionsSBOM(t *testing.T) {
	// Both SBOM formats are valid on their own.
	for _, format := range []string{"spdx", "cyclonedx"} {
		if err := validateOptions(scan.Options{SBOM: format}); err != nil {
			t.Errorf("validateOptions(sbom=%s) = %v, want nil", format, err)
		}
	}
	// An unknown format is rejected.
	if err := validateOptions(scan.Options{SBOM: "xml"}); err == nil {
		t.Error("validateOptions(bad sbom format) = nil, want an error")
	}
	// --sbom cannot be combined with another output format.
	if err := validateOptions(scan.Options{SBOM: "spdx", JSONOut: true}); err == nil {
		t.Error("validateOptions(sbom+json) = nil, want an error")
	}
	if err := validateOptions(scan.Options{SBOM: "spdx", SARIFOut: true}); err == nil {
		t.Error("validateOptions(sbom+sarif) = nil, want an error")
	}
	// --sbom cannot be combined with a saved-result replay.
	if err := validateOptions(scan.Options{SBOM: "spdx", Load: "saved.json"}); err == nil {
		t.Error("validateOptions(sbom+load) = nil, want an error")
	}
	if err := validateOptions(scan.Options{SBOM: "spdx", Diff: "baseline.json"}); err == nil {
		t.Error("validateOptions(sbom+diff) = nil, want an error")
	}
}

func TestValidateOptionsVEX(t *testing.T) {
	// --vex is valid on its own.
	if err := validateOptions(scan.Options{VEX: true}); err != nil {
		t.Errorf("validateOptions(vex) = %v, want nil", err)
	}
	// --vex cannot be combined with another output format.
	for _, opts := range []scan.Options{
		{VEX: true, JSONOut: true},
		{VEX: true, SARIFOut: true},
		{VEX: true, Fix: true},
		{VEX: true, SBOM: "spdx"},
	} {
		if err := validateOptions(opts); err == nil || !strings.Contains(err.Error(), "--vex") {
			t.Errorf("validateOptions(%+v) = %v, want a --vex error", opts, err)
		}
	}
	// Unlike --sbom, --vex is a scan-result format, so it may replay a
	// saved result or compare against a baseline.
	if err := validateOptions(scan.Options{VEX: true, Load: "saved.json"}); err != nil {
		t.Errorf("validateOptions(vex+load) = %v, want nil", err)
	}
	if err := validateOptions(scan.Options{VEX: true, Diff: "baseline.json"}); err != nil {
		t.Errorf("validateOptions(vex+diff) = %v, want nil", err)
	}
	if err := validateOptions(scan.Options{VEX: true, FailOn: "high"}); err != nil {
		t.Errorf("validateOptions(vex+fail-on) = %v, want nil", err)
	}
}

func TestFailOnExit(t *testing.T) {
	high := &report.Result{Findings: []report.Finding{finding("Safari", "CVE-1", "HIGH", 7.5)}}
	low := &report.Result{Findings: []report.Finding{finding("Safari", "CVE-2", "LOW", 3.0)}}

	// No band, or no result: never fails.
	if err := failOnExit(high, ""); err != nil {
		t.Errorf("failOnExit(no band) = %v, want nil", err)
	}
	if err := failOnExit(nil, "high"); err != nil {
		t.Errorf("failOnExit(nil result) = %v, want nil", err)
	}
	// A finding below the band does not fail.
	if err := failOnExit(low, "high"); err != nil {
		t.Errorf("failOnExit(low vs high) = %v, want nil", err)
	}
	// A finding at or above the band fails with the threshold error.
	err := failOnExit(high, "high")
	if !errors.Is(err, errFailOnThreshold) {
		t.Errorf("failOnExit(high vs high) = %v, want errFailOnThreshold", err)
	}
	// The worst band still fails a lower gate.
	if err := failOnExit(high, "low"); !errors.Is(err, errFailOnThreshold) {
		t.Errorf("failOnExit(high vs low) = %v, want errFailOnThreshold", err)
	}
}

func TestFailOnExitSkipsAcknowledged(t *testing.T) {
	// An acknowledged finding is decided: it never fails the gate.
	acked := &report.Result{Findings: []report.Finding{finding("Safari", "CVE-1", "HIGH", 7.5)}}
	acked.Findings[0].Acknowledged = true
	if err := failOnExit(acked, "high"); err != nil {
		t.Errorf("failOnExit(acked high vs high) = %v, want nil", err)
	}
	// A mix: the unacknowledged one still fails.
	mixed := &report.Result{Findings: []report.Finding{
		{App: "Safari", CVEID: "CVE-1", Severity: "HIGH", Score: 7.5, Acknowledged: true},
		{App: "Chrome", CVEID: "CVE-2", Severity: "HIGH", Score: 8.0},
	}}
	if err := failOnExit(mixed, "high"); !errors.Is(err, errFailOnThreshold) {
		t.Errorf("failOnExit(mixed vs high) = %v, want errFailOnThreshold", err)
	}
}

func TestWriteResultRoutesFormat(t *testing.T) {
	result := &report.Result{Findings: []report.Finding{finding("Safari", "CVE-1", "LOW", 3.0)}}

	var buf bytes.Buffer
	if err := writeResult(result, scan.Options{JSONOut: true}, &buf); err != nil {
		t.Fatal(err)
	}
	var got report.Result
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("JSON output is not valid JSON: %v\n%s", err, buf.String())
	}
	if len(got.Findings) != 1 || got.Findings[0].CVEID != "CVE-1" {
		t.Errorf("JSON findings = %+v", got.Findings)
	}

	buf.Reset()
	if err := writeResult(result, scan.Options{SARIFOut: true}, &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "CVE-1") || !strings.Contains(buf.String(), "2.1.0") {
		t.Errorf("SARIF output missing expected content:\n%s", buf.String())
	}

	buf.Reset()
	fixResult := &report.Result{Findings: []report.Finding{
		{App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew", CVEID: "CVE-1", Severity: "HIGH", Score: 7.5},
	}}
	if err := writeResult(fixResult, scan.Options{Fix: true}, &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "brew upgrade openssl@3") {
		t.Errorf("--fix output missing the upgrade command:\n%s", buf.String())
	}

	buf.Reset()
	if err := writeResult(result, scan.Options{VEX: true}, &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "openvex.dev") || !strings.Contains(buf.String(), "CVE-1") {
		t.Errorf("VEX output missing expected content:\n%s", buf.String())
	}

	buf.Reset()
	if err := writeResult(result, scan.Options{}, &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Safari") || !strings.Contains(buf.String(), "CVE-1") {
		t.Errorf("table output missing expected content:\n%s", buf.String())
	}
}

// ---------------------------------------------------------------------------
// --sbom export
// ---------------------------------------------------------------------------

// stubBundle replaces the inventory enumeration with a canned bundle for the
// duration of the test.
func stubBundle(t *testing.T, bundle inventory.Bundle) {
	t.Helper()
	old := listBundle
	listBundle = func(context.Context) inventory.Bundle { return bundle }
	t.Cleanup(func() { listBundle = old })
}

func TestRunSBOMExport(t *testing.T) {
	dir := headless(t)
	stubBundle(t, inventory.Bundle{
		Apps: []inventory.App{
			{Name: "requests", Version: "2.28.0", Source: "pip"},
			{Name: "Safari", Version: "26.1", Source: "apple", Path: "/Applications/Safari.app"},
		},
	})

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), scan.Options{SBOM: "spdx"}, false, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	if !strings.Contains(out, "SPDXRef-DOCUMENT") || !strings.Contains(out, "pkg:pypi/requests@2.28.0") {
		t.Errorf("SPDX output missing expected content:\n%s", out)
	}
	// An SBOM export never joins the scan history.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("history holds %d entries, want 0 for an SBOM export", len(entries))
	}

	stdout.Reset()
	if err := run(context.Background(), scan.Options{SBOM: "cyclonedx"}, false, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "CycloneDX") || !strings.Contains(stdout.String(), "pkg:pypi/requests@2.28.0") {
		t.Errorf("CycloneDX output missing expected content:\n%s", stdout.String())
	}
}

func TestRunSBOMEnumerationError(t *testing.T) {
	headless(t)
	stubBundle(t, inventory.Bundle{Err: errors.New("enumeration failed")})
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), scan.Options{SBOM: "spdx"}, false, &stdout, &stderr); err == nil {
		t.Fatal("expected the enumeration error to surface")
	}
}

func TestRunMainSBOM(t *testing.T) {
	// Keep any real config file out of the precedence path.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	stubBundle(t, inventory.Bundle{
		Apps: []inventory.App{{Name: "requests", Version: "2.28.0", Source: "pip"}},
	})
	var stdout, stderr bytes.Buffer
	if code := runMain(context.Background(), []string{"--sbom", "cyclonedx"}, &stdout, &stderr); code != 0 {
		t.Fatalf("code = %d, want 0\nstderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "CycloneDX") {
		t.Errorf("stdout missing CycloneDX content:\n%s", stdout.String())
	}
}

// ---------------------------------------------------------------------------
// --vex export
// ---------------------------------------------------------------------------

func TestRunVEXExport(t *testing.T) {
	headless(t)
	stubScan(t, &report.Result{
		ScanTime: time.Now(),
		Findings: []report.Finding{finding("Safari", "CVE-1", "HIGH", 7.5)},
	}, nil)
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), scan.Options{VEX: true}, false, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	if !strings.Contains(out, "openvex.dev") || !strings.Contains(out, "CVE-1") {
		t.Errorf("VEX output missing expected content:\n%s", out)
	}
	// An unacked finding is exported as under_review.
	if !strings.Contains(out, "under_review") {
		t.Errorf("VEX output missing under_review status:\n%s", out)
	}
}

func TestRunVEXLoadReplay(t *testing.T) {
	headless(t)
	saved := &report.Result{
		ScanTime: time.Now(),
		Findings: []report.Finding{finding("Safari", "CVE-9", "HIGH", 7.5)},
	}
	path := filepath.Join(t.TempDir(), "saved.json")
	writeJSONFile(t, path, saved)
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), scan.Options{VEX: true, Load: path}, false, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	if !strings.Contains(out, "openvex.dev") || !strings.Contains(out, "CVE-9") {
		t.Errorf("VEX replay output missing expected content:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// config loading, precedence, and AI bridging
// ---------------------------------------------------------------------------

func TestApplyConfigPrecedence(t *testing.T) {
	cfg := &config.Config{
		NVDAPIKey: "config-key",
		Timeout:   config.Duration(120 * time.Second),
		FailOn:    "high",
		Workers:   8,
	}

	// Nothing set on the command line: the config fills everything.
	opts := scan.Options{}
	applyConfig(&opts, map[string]bool{}, cfg)
	if opts.APIKey != "config-key" {
		t.Errorf("APIKey = %q, want config-key", opts.APIKey)
	}
	if opts.Timeout != 120*time.Second {
		t.Errorf("Timeout = %v, want 120s", opts.Timeout)
	}
	if opts.FailOn != "high" {
		t.Errorf("FailOn = %q, want high", opts.FailOn)
	}
	if opts.Workers != 8 {
		t.Errorf("Workers = %d, want 8", opts.Workers)
	}

	// A flag wins over the config.
	opts = scan.Options{APIKey: "flag-key", FailOn: "low", Workers: 2}
	set := map[string]bool{"api-key": true, "fail-on": true, "workers": true}
	applyConfig(&opts, set, cfg)
	if opts.APIKey != "flag-key" || opts.FailOn != "low" || opts.Workers != 2 {
		t.Errorf("flag did not win: %+v", opts)
	}
	// timeout was not flagged, so the config still fills it.
	if opts.Timeout != 120*time.Second {
		t.Errorf("Timeout = %v, want 120s from config", opts.Timeout)
	}

	// The environment wins over the config: --api-key defaults to
	// $NVD_API_KEY, so a non-empty key means flag-or-env already supplied it.
	opts = scan.Options{APIKey: "env-key"}
	applyConfig(&opts, map[string]bool{}, cfg)
	if opts.APIKey != "env-key" {
		t.Errorf("APIKey = %q, want env-key (env wins over config)", opts.APIKey)
	}
}

func TestBridgeAIOnlyFillsUnset(t *testing.T) {
	t.Setenv("CVESCAN_AI_PROVIDER", "")
	t.Setenv("CVESCAN_AI_MODEL", "")

	bridgeAI(&config.Config{AI: config.AI{Provider: "xai", Model: "grok-4"}})
	if got := os.Getenv("CVESCAN_AI_PROVIDER"); got != "xai" {
		t.Errorf("CVESCAN_AI_PROVIDER = %q, want xai", got)
	}
	if got := os.Getenv("CVESCAN_AI_MODEL"); got != "grok-4" {
		t.Errorf("CVESCAN_AI_MODEL = %q, want grok-4", got)
	}

	// An environment variable still wins over the config file.
	t.Setenv("CVESCAN_AI_PROVIDER", "openai")
	bridgeAI(&config.Config{AI: config.AI{Provider: "gemini"}})
	if got := os.Getenv("CVESCAN_AI_PROVIDER"); got != "openai" {
		t.Errorf("CVESCAN_AI_PROVIDER = %q, want openai (env wins)", got)
	}
}

func TestResolveOptionsMergesConfig(t *testing.T) {
	t.Setenv("NVD_API_KEY", "")
	t.Setenv("CVESCAN_AI_PROVIDER", "")
	t.Setenv("CVESCAN_AI_MODEL", "")
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	body := "nvd_api_key: cfg-key\nfail_on: high\nworkers: 9\ntimeout: 45s\n" +
		"ai:\n  provider: xai\n  model: grok-4\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	f := &flags{set: map[string]bool{}, configPath: cfgPath}
	if err := resolveOptions(f); err != nil {
		t.Fatal(err)
	}
	if f.opts.APIKey != "cfg-key" {
		t.Errorf("APIKey = %q, want cfg-key", f.opts.APIKey)
	}
	if f.opts.FailOn != "high" {
		t.Errorf("FailOn = %q, want high", f.opts.FailOn)
	}
	if f.opts.Workers != 9 {
		t.Errorf("Workers = %d, want 9", f.opts.Workers)
	}
	if f.opts.Timeout != 45*time.Second {
		t.Errorf("Timeout = %v, want 45s", f.opts.Timeout)
	}
	// The AI settings are exported for the remediation client to read.
	if got := os.Getenv("CVESCAN_AI_PROVIDER"); got != "xai" {
		t.Errorf("CVESCAN_AI_PROVIDER = %q, want xai", got)
	}
	if got := os.Getenv("CVESCAN_AI_MODEL"); got != "grok-4" {
		t.Errorf("CVESCAN_AI_MODEL = %q, want grok-4", got)
	}
}

func TestLoadConfigExplicitMissingIsError(t *testing.T) {
	f := &flags{configPath: filepath.Join(t.TempDir(), "nope.yaml")}
	if _, err := loadConfig(f); err == nil {
		t.Fatal("expected an error for a missing explicit config file")
	}
}

func TestLoadConfigMalformedIsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("nvd_api_key: [unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &flags{configPath: path}
	if _, err := loadConfig(f); err == nil {
		t.Fatal("expected an error for a malformed config file")
	}
}

func TestLoadConfigDefaultMissingIsEmpty(t *testing.T) {
	// Point the default config location at an empty temp dir on every
	// platform, so there is no config.yaml to find.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	cfg, err := loadConfig(&flags{})
	if err != nil {
		t.Fatalf("a missing default config must not be an error: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected a non-nil empty config")
	}
}

func TestLoadConfigDefaultExists(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	path, err := config.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("fail_on: low\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(&flags{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FailOn != "low" {
		t.Errorf("FailOn = %q, want low", cfg.FailOn)
	}
}

// ---------------------------------------------------------------------------
// run(): the headless orchestration
// ---------------------------------------------------------------------------

func TestRunRejectsJSONAndSARIFTogether(t *testing.T) {
	headless(t)
	err := run(context.Background(), scan.Options{JSONOut: true, SARIFOut: true}, false, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "--json") || !strings.Contains(err.Error(), "--sarif") {
		t.Fatalf("err = %v, want the mutually-exclusive error", err)
	}
}

func TestRunFreshScanJSON(t *testing.T) {
	dir := headless(t)
	stubScan(t, &report.Result{Findings: []report.Finding{finding("Safari", "CVE-1", "LOW", 3.0)}}, nil)

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), scan.Options{JSONOut: true}, false, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var got report.Result
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("JSON output is not valid JSON: %v\n%s", err, stdout.String())
	}
	if len(got.Findings) != 1 || got.Findings[0].CVEID != "CVE-1" {
		t.Errorf("findings = %+v, want CVE-1", got.Findings)
	}
	// A fresh scan joins the history.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("history holds %d entries, want 1", len(entries))
	}
}

func TestRunFreshScanNoHistory(t *testing.T) {
	dir := headless(t)
	stubScan(t, &report.Result{}, nil)

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), scan.Options{JSONOut: true}, true, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	// --no-history saves nothing.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("history holds %d entries, want 0 with --no-history", len(entries))
	}
}

func TestRunFailOnThreshold(t *testing.T) {
	headless(t)
	stubScan(t, &report.Result{Findings: []report.Finding{finding("Safari", "CVE-9", "HIGH", 7.5)}}, nil)

	var stdout, stderr bytes.Buffer
	err := run(context.Background(), scan.Options{NoTUI: true, FailOn: "high"}, false, &stdout, &stderr)
	if !errors.Is(err, errFailOnThreshold) {
		t.Fatalf("err = %v, want errFailOnThreshold", err)
	}
}

func TestRunMainFix(t *testing.T) {
	// --fix prints the upgrade commands for the findings and exits 0. The
	// unmanaged finding is counted, not listed.
	headless(t)
	stubScan(t, &report.Result{Findings: []report.Finding{
		{App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew", CVEID: "CVE-1", Severity: "HIGH", Score: 7.5},
		{App: "Safari", AppVersion: "26.1", CVEID: "CVE-2", Severity: "CRITICAL", Score: 9.8},
	}}, nil)

	var stdout, stderr bytes.Buffer
	code := runMain(context.Background(), []string{"--fix"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, want 0\nstderr: %s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "brew upgrade openssl@3") {
		t.Errorf("output missing the upgrade command:\n%s", out)
	}
	if !strings.Contains(out, "1 of 2 active findings has a command") {
		t.Errorf("output missing the coverage note:\n%s", out)
	}
	if !strings.Contains(out, "1 does not") {
		t.Errorf("output missing the unmanaged note:\n%s", out)
	}
}

func TestRunMainFixFailOn(t *testing.T) {
	// --fix with --fail-on: the commands still print, and the gate still
	// decides the exit code.
	headless(t)
	stubScan(t, &report.Result{Findings: []report.Finding{
		{App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew", CVEID: "CVE-1", Severity: "HIGH", Score: 7.5},
	}}, nil)

	var stdout, stderr bytes.Buffer
	code := runMain(context.Background(), []string{"--fix", "--fail-on", "high"}, &stdout, &stderr)
	if code != exitFailOn {
		t.Fatalf("code = %d, want %d — the gate still applies", code, exitFailOn)
	}
	if !strings.Contains(stdout.String(), "brew upgrade openssl@3") {
		t.Errorf("output missing the upgrade command:\n%s", stdout.String())
	}
}

func TestRunLoadHeadless(t *testing.T) {
	dir := headless(t)
	saved := &report.Result{Findings: []report.Finding{finding("Safari", "CVE-5", "MEDIUM", 5.0)}}
	savedPath := filepath.Join(t.TempDir(), "saved.json")
	writeJSONFile(t, savedPath, saved)

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), scan.Options{JSONOut: true, Load: savedPath}, false, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var got report.Result
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 1 || got.Findings[0].CVEID != "CVE-5" {
		t.Errorf("findings = %+v, want CVE-5", got.Findings)
	}
	// A --load session replays a file; it does not extend the history.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("history holds %d entries, want 0 for a --load run", len(entries))
	}
}

func TestRunLoadHeadlessAppliesAcks(t *testing.T) {
	// A loaded result is re-marked against the current acknowledgement
	// list: an acknowledged finding no longer fails the --fail-on gate.
	headless(t)
	old := loadAcks
	loadAcks = func() ([]ack.Entry, error) {
		return []ack.Entry{{CVE: "CVE-5", App: "Safari", Reason: "decided"}}, nil
	}
	t.Cleanup(func() { loadAcks = old })

	saved := &report.Result{Findings: []report.Finding{finding("Safari", "CVE-5", "HIGH", 7.5)}}
	savedPath := filepath.Join(t.TempDir(), "saved.json")
	writeJSONFile(t, savedPath, saved)

	var stdout, stderr bytes.Buffer
	err := run(context.Background(), scan.Options{JSONOut: true, Load: savedPath, FailOn: "high"}, false, &stdout, &stderr)
	if err != nil {
		t.Fatalf("run = %v, want the acknowledged finding to pass the gate", err)
	}
	var got report.Result
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 1 || !got.Findings[0].Acknowledged {
		t.Fatalf("findings = %+v, want the finding marked acknowledged", got.Findings)
	}
	if got.Acknowledged != 1 {
		t.Fatalf("acknowledged = %d, want 1", got.Acknowledged)
	}
}

func TestRunLoadLast(t *testing.T) {
	dir := headless(t)
	store := history.NewAt(dir)
	saved := &report.Result{Findings: []report.Finding{finding("Docker", "CVE-7", "HIGH", 7.5)}}
	if _, err := store.Save(saved); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), scan.Options{JSONOut: true, Load: "last"}, false, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var got report.Result
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 1 || got.Findings[0].CVEID != "CVE-7" {
		t.Errorf("findings = %+v, want CVE-7 from the most recent scan", got.Findings)
	}
}

func TestRunLoadMissingFileErrors(t *testing.T) {
	headless(t)
	var stdout, stderr bytes.Buffer
	err := run(context.Background(), scan.Options{JSONOut: true, Load: filepath.Join(t.TempDir(), "gone.json")}, false, &stdout, &stderr)
	if err == nil {
		t.Fatal("expected an error for a missing --load file")
	}
}

func TestRunDiffHeadless(t *testing.T) {
	headless(t)
	stubScan(t, &report.Result{Findings: []report.Finding{finding("Safari", "CVE-2", "LOW", 3.0)}}, nil)
	baseline := &report.Result{Findings: []report.Finding{finding("Old", "CVE-1", "LOW", 3.0)}}
	baselinePath := filepath.Join(t.TempDir(), "baseline.json")
	writeJSONFile(t, baselinePath, baseline)

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), scan.Options{JSONOut: true, Diff: baselinePath}, false, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var got report.Result
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Diff == nil {
		t.Fatal("expected a diff attached to the result")
	}
	if got.Diff.PreviousFile != baselinePath {
		t.Errorf("diff.PreviousFile = %q, want %q", got.Diff.PreviousFile, baselinePath)
	}
}

func TestSaveHistorySkipsWhenDisabled(t *testing.T) {
	// --no-history never writes, and a nil result is never saved: both
	// must be silent no-ops rather than errors.
	store := history.NewAt(t.TempDir())
	saveHistory(nil, store, true, false, &bytes.Buffer{})
	saveHistory(&report.Result{}, store, true, false, &bytes.Buffer{})
}

func TestSaveHistoryWarnsOnFailure(t *testing.T) {
	// A history directory that cannot be created makes Save fail; the run
	// still succeeds, but a warning lands on stderr.
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Point the store at a path whose parent is a file, so MkdirAll fails.
	store := history.NewAt(filepath.Join(blocker, "history"))
	var stderr bytes.Buffer
	saveHistory(&report.Result{}, store, false, false, &stderr)
	if !strings.Contains(stderr.String(), "warning") {
		t.Errorf("stderr = %q, want a warning", stderr.String())
	}
}

// ---------------------------------------------------------------------------
// cache maintenance
// ---------------------------------------------------------------------------

func TestRunMainCleanCache(t *testing.T) {
	old := cleanCache
	var calls int
	cleanCache = func() int { calls++; return 3 }
	t.Cleanup(func() { cleanCache = old })

	var stdout, stderr bytes.Buffer
	if code := runMain(context.Background(), []string{"--clean-cache"}, &stdout, &stderr); code != 0 {
		t.Fatalf("code = %d, want 0\nstderr: %s", code, stderr.String())
	}
	if calls != 1 {
		t.Errorf("cleanCache called %d times, want 1", calls)
	}
	if !strings.Contains(stdout.String(), "3 cache entries") {
		t.Errorf("stdout = %q, want the removed count", stdout.String())
	}
}

func TestRunMainCleanCacheEmpty(t *testing.T) {
	old := cleanCache
	cleanCache = func() int { return 0 }
	t.Cleanup(func() { cleanCache = old })

	var stdout, stderr bytes.Buffer
	if code := runMain(context.Background(), []string{"--clean-cache"}, &stdout, &stderr); code != 0 {
		t.Fatalf("code = %d, want 0\nstderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "empty") {
		t.Errorf("stdout = %q, want the empty-cache note", stdout.String())
	}
}

// ---------------------------------------------------------------------------
// --completion
// ---------------------------------------------------------------------------

func TestRunMainCompletion(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		var stdout, stderr bytes.Buffer
		if code := runMain(context.Background(), []string{"--completion", shell}, &stdout, &stderr); code != 0 {
			t.Fatalf("code = %d for --completion %s, want 0\nstderr: %s", code, shell, stderr.String())
		}
		if stdout.Len() == 0 {
			t.Errorf("--completion %s printed nothing", shell)
		}
	}
}

func TestRunMainCompletionUnknownShell(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runMain(context.Background(), []string{"--completion", "powershell"}, &stdout, &stderr); code != 1 {
		t.Fatalf("code = %d for an unknown shell, want 1", code)
	}
	if !strings.Contains(stderr.String(), "powershell") {
		t.Errorf("stderr = %q, want the unknown shell named", stderr.String())
	}
}

func TestCompletionCoversEveryFlag(t *testing.T) {
	// The completion set must cover every flag the CLI registers: a flag
	// added to newFlagSet but not to the completion set fails here, and vice
	// versa. The two lists live in different packages, so this is the only
	// guard against them drifting apart.
	registered := map[string]bool{}
	newFlagSet(&flags{}, io.Discard).VisitAll(func(fl *flag.Flag) { registered[fl.Name] = true })

	completed := map[string]bool{}
	for _, f := range completion.Flags {
		completed[f.Name] = true
	}
	for name := range registered {
		if !completed[name] {
			t.Errorf("flag --%s is registered but missing from the completion set", name)
		}
	}
	for _, f := range completion.Flags {
		if !registered[f.Name] {
			t.Errorf("completion set has --%s but the CLI does not register it", f.Name)
		}
	}
}

func TestRunPrunesStaleCache(t *testing.T) {
	// A scan run bounds the cache's growth by pruning stale responses
	// first; the prune is best-effort and says nothing unless verbose.
	headless(t)
	stubScan(t, &report.Result{}, nil)
	oldPrune := pruneCache
	var pruned int
	pruneCache = func() int { pruned++; return 0 }
	t.Cleanup(func() { pruneCache = oldPrune })

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), scan.Options{JSONOut: true}, false, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if pruned != 1 {
		t.Errorf("pruneCache called %d times, want 1", pruned)
	}
}

// ---------------------------------------------------------------------------
// runMain(): flags, config, and exit codes
// ---------------------------------------------------------------------------

func TestRunMainVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runMain(context.Background(), []string{"--version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "cvescan") {
		t.Errorf("stdout = %q, want the version line", stdout.String())
	}
}

func TestRunMainHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runMain(context.Background(), []string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
}

func TestRunMainBadFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runMain(context.Background(), []string{"-nope"}, &stdout, &stderr); code != 1 {
		t.Fatalf("code = %d, want 1 for a bad flag", code)
	}
}

func TestRunMainConfigError(t *testing.T) {
	headless(t)
	var stdout, stderr bytes.Buffer
	args := []string{"--config", filepath.Join(t.TempDir(), "gone.yaml"), "--no-tui"}
	if code := runMain(context.Background(), args, &stdout, &stderr); code != 1 {
		t.Fatalf("code = %d, want 1 for a missing explicit config", code)
	}
}

func TestRunMainFailOnExitCode(t *testing.T) {
	headless(t)
	stubScan(t, &report.Result{Findings: []report.Finding{finding("Safari", "CVE-9", "CRITICAL", 9.8)}}, nil)
	var stdout, stderr bytes.Buffer
	args := []string{"--no-tui", "--fail-on", "high"}
	if code := runMain(context.Background(), args, &stdout, &stderr); code != exitFailOn {
		t.Fatalf("code = %d, want %d", code, exitFailOn)
	}
}

func TestRunMainConfigDrivesOptions(t *testing.T) {
	headless(t)
	t.Setenv("NVD_API_KEY", "") // keep the environment out of the precedence check
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	body := "nvd_api_key: cfg-key\nfail_on: high\nworkers: 9\ntimeout: 45s\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	captured := stubScanCapture(t, &report.Result{Findings: []report.Finding{finding("Safari", "CVE-9", "HIGH", 7.5)}})

	var stdout, stderr bytes.Buffer
	args := []string{"--config", cfgPath, "--no-tui"}
	code := runMain(context.Background(), args, &stdout, &stderr)
	if code != exitFailOn {
		t.Fatalf("code = %d, want %d (config fail-on should gate)", code, exitFailOn)
	}
	if captured.APIKey != "cfg-key" {
		t.Errorf("APIKey = %q, want cfg-key from config", captured.APIKey)
	}
	if captured.Workers != 9 {
		t.Errorf("Workers = %d, want 9 from config", captured.Workers)
	}
	if captured.Timeout != 45*time.Second {
		t.Errorf("Timeout = %v, want 45s from config", captured.Timeout)
	}
	if captured.FailOn != "high" {
		t.Errorf("FailOn = %q, want high from config", captured.FailOn)
	}
}

func TestRunMainFlagBeatsConfig(t *testing.T) {
	headless(t)
	t.Setenv("NVD_API_KEY", "")
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("fail_on: high\nworkers: 9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The command line asks for a low gate and 3 workers; the config's high
	// gate and 9 workers must lose.
	captured := stubScanCapture(t, &report.Result{Findings: []report.Finding{finding("Safari", "CVE-9", "HIGH", 7.5)}})

	var stdout, stderr bytes.Buffer
	args := []string{"--config", cfgPath, "--no-tui", "--fail-on", "low", "--workers", "3"}
	code := runMain(context.Background(), args, &stdout, &stderr)
	if code != exitFailOn {
		t.Fatalf("code = %d, want %d", code, exitFailOn)
	}
	if captured.FailOn != "low" {
		t.Errorf("FailOn = %q, want low (flag wins over config)", captured.FailOn)
	}
	if captured.Workers != 3 {
		t.Errorf("Workers = %d, want 3 (flag wins over config)", captured.Workers)
	}
}

func TestRunMainRepoFlags(t *testing.T) {
	headless(t)
	captured := stubScanCapture(t, &report.Result{Findings: []report.Finding{finding("lodash", "CVE-9", "HIGH", 7.5)}})

	var stdout, stderr bytes.Buffer
	args := []string{"--repo", ".", "--repo", "other", "--prod", "--no-tui"}
	code := runMain(context.Background(), args, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	if len(captured.Repo) != 2 || captured.Repo[0] != "." || captured.Repo[1] != "other" {
		t.Errorf("Repo = %+v, want [. other]", captured.Repo)
	}
	if !captured.Prod {
		t.Error("Prod = false, want true from --prod")
	}
}

func TestRunMainRepoConflicts(t *testing.T) {
	// The modes --repo cannot share are rejected before any scan runs.
	headless(t)
	stubScanCapture(t, &report.Result{})

	for _, args := range [][]string{
		{"--repo", ".", "--sbom", "spdx"},
		{"--repo", ".", "--fix"},
		{"--repo", ".", "--load", "saved.json"},
	} {
		var stdout, stderr bytes.Buffer
		code := runMain(context.Background(), args, &stdout, &stderr)
		if code != 1 {
			t.Errorf("runMain(%v) = %d, want 1 (stderr: %s)", args, code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "--repo") {
			t.Errorf("runMain(%v) stderr = %q, want the --repo conflict message", args, stderr.String())
		}
	}
}

// ---------------------------------------------------------------------------
// --ack / --unack / --list-acks
// ---------------------------------------------------------------------------

// ackHome isolates the acknowledgement list in a fresh temp directory: the
// list lives in the user's config directory, and no test may touch the real
// one.
func ackHome(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
}

// noScan fails the test if the run reaches the scan step: the ack
// operations act on the list and exit.
func noScan(t *testing.T) {
	t.Helper()
	old := executeScan
	executeScan = func(context.Context, scan.Options, func(scan.Event)) (*report.Result, error) {
		t.Error("the ack operation reached the scan step")
		return nil, nil
	}
	t.Cleanup(func() { executeScan = old })
}

func TestRunMainAck(t *testing.T) {
	ackHome(t)
	noScan(t)
	var stdout, stderr bytes.Buffer
	code := runMain(context.Background(), []string{
		"--ack", "CVE-2021-44228", "--ack-app", "Log4j", "--ack-reason", "not reachable",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, want 0\nstderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "acknowledged CVE-2021-44228 for Log4j") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	// The entry landed on disk, scoped to the app with its reason.
	entries, err := ack.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].CVE != "CVE-2021-44228" ||
		entries[0].App != "Log4j" || entries[0].Reason != "not reachable" {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Acknowledged == "" {
		t.Fatal("the entry should carry the acknowledgement time")
	}
}

func TestRunMainAckGlobalAndExpiry(t *testing.T) {
	ackHome(t)
	noScan(t)
	var stdout, stderr bytes.Buffer
	code := runMain(context.Background(), []string{
		"--ack", "CVE-2021-44228", "--ack-reason", "accepted", "--ack-expires", "2027-01-01",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, want 0\nstderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "for every app") {
		t.Fatalf("stdout = %q, want the global scope", stdout.String())
	}
	entries, err := ack.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].App != "" || entries[0].Expires != "2027-01-01" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestRunMainAckInvalidExpiry(t *testing.T) {
	ackHome(t)
	noScan(t)
	var stdout, stderr bytes.Buffer
	code := runMain(context.Background(), []string{
		"--ack", "CVE-2021-44228", "--ack-expires", "soon",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "invalid expiry") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	// Nothing was written.
	entries, err := ack.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("entries = %+v, want none", entries)
	}
}

func TestRunMainUnack(t *testing.T) {
	ackHome(t)
	noScan(t)
	// Seed the CVE twice — scoped and global — plus an unrelated entry.
	if _, err := ack.Add(ack.Entry{CVE: "CVE-2021-44228", App: "Log4j"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ack.Add(ack.Entry{CVE: "CVE-2021-44228"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ack.Add(ack.Entry{CVE: "CVE-2020-1111", App: "Chrome"}); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runMain(context.Background(), []string{"--unack", "CVE-2021-44228"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, want 0\nstderr: %s", code, stderr.String())
	}
	// Both entries for the CVE are gone; the unrelated one stays.
	entries, err := ack.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].CVE != "CVE-2020-1111" {
		t.Fatalf("entries = %+v, want the unrelated entry only", entries)
	}
}

func TestRunMainUnackScoped(t *testing.T) {
	ackHome(t)
	noScan(t)
	if _, err := ack.Add(ack.Entry{CVE: "CVE-2021-44228", App: "Log4j"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ack.Add(ack.Entry{CVE: "CVE-2021-44228", App: "Chrome"}); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runMain(context.Background(), []string{
		"--unack", "CVE-2021-44228", "--ack-app", "Log4j",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, want 0\nstderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "for Log4j") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	// Only the Log4j entry went; Chrome's stays.
	entries, err := ack.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].App != "Chrome" {
		t.Fatalf("entries = %+v, want the Chrome entry only", entries)
	}
}

func TestRunMainUnackMissing(t *testing.T) {
	ackHome(t)
	noScan(t)
	var stdout, stderr bytes.Buffer
	code := runMain(context.Background(), []string{"--unack", "CVE-2021-44228"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, want 0 — removing nothing is not an error", code)
	}
	if !strings.Contains(stdout.String(), "no acknowledgement found") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestRunMainListAcks(t *testing.T) {
	ackHome(t)
	noScan(t)
	if _, err := ack.Add(ack.Entry{
		CVE: "CVE-2021-44228", App: "Log4j", Reason: "not reachable", Expires: "2027-01-01",
	}); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runMain(context.Background(), []string{"--list-acks"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, want 0\nstderr: %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"1 acknowledgement in", "CVE-2021-44228", "Log4j", "not reachable", "expires 2027-01-01"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
}

func TestRunMainListAcksEmpty(t *testing.T) {
	ackHome(t)
	noScan(t)
	var stdout, stderr bytes.Buffer
	code := runMain(context.Background(), []string{"--list-acks"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "the acknowledgement list is empty") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestRunMainAckCombinations(t *testing.T) {
	ackHome(t)
	noScan(t)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"ack and unack", []string{"--ack", "CVE-1", "--unack", "CVE-2"}, "choose one of --ack, --unack, --list-acks, or --import-vex"},
		{"ack and list", []string{"--ack", "CVE-1", "--list-acks"}, "choose one of --ack, --unack, --list-acks, or --import-vex"},
		{"import-vex and ack", []string{"--import-vex", "doc.json", "--ack", "CVE-1"}, "choose one of --ack, --unack, --list-acks, or --import-vex"},
		{"modifier alone", []string{"--ack-reason", "orphan"}, "--ack-app, --ack-reason, and --ack-expires need --ack or --unack"},
		{"app alone", []string{"--ack-app", "Log4j"}, "--ack-app, --ack-reason, and --ack-expires need --ack or --unack"},
		{"import-vex with modifier", []string{"--import-vex", "doc.json", "--ack-reason", "orphan"}, "--ack-app, --ack-reason, and --ack-expires belong to --ack and --unack, not --import-vex"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runMain(context.Background(), c.args, &stdout, &stderr)
			if code != 1 {
				t.Errorf("code = %d, want 1", code)
			}
			if !strings.Contains(stderr.String(), c.want) {
				t.Errorf("stderr = %q, want %q", stderr.String(), c.want)
			}
		})
	}
}

func TestRunMainImportVEX(t *testing.T) {
	ackHome(t)
	noScan(t)
	doc := `{
  "@context": "https://openvex.dev/docs/v2.1.0",
  "@type": "OpenVEX",
  "author": "cvescan",
  "timestamp": "2026-01-02T03:04:05Z",
  "statements": [
    {
      "vulnerability": {"@id": "CVE-2021-44228", "name": ["CVE-2021-44228"]},
      "products": [{"@id": "cvescan:app/Safari"}],
      "status": "not_affected",
      "impactStatement": {"lastEvaluated": "2026-01-02T03:04:05Z", "state": "not_affected", "action_statement": "reviewed and dismissed"}
    },
    {
      "vulnerability": {"@id": "CVE-2023-0001"},
      "products": [{"@id": "pkg:brew/homebrew/openssl@3@3.5.1"}],
      "status": "not_affected"
    },
    {
      "vulnerability": {"@id": "CVE-9999-00001"},
      "products": [{"@id": "cvescan:app/WezTerm"}],
      "status": "under_review"
    }
  ]
}`
	path := filepath.Join(t.TempDir(), "statements.vex.json")
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runMain(context.Background(), []string{"--import-vex", path}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d, want 0\nstderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "imported 2 acknowledgements") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	// The two not_affected statements became acks; the under_review one
	// was skipped. The list sorts by CVE, then app.
	entries, err := ack.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want the two not_affected statements", entries)
	}
	if entries[0].CVE != "CVE-2021-44228" || entries[0].App != "Safari" ||
		entries[0].Reason != "reviewed and dismissed" || entries[0].Acknowledged == "" {
		t.Fatalf("first entry = %+v", entries[0])
	}
	if entries[1].CVE != "CVE-2023-0001" || entries[1].App != "openssl@3" ||
		entries[1].Reason != "imported from VEX" {
		t.Fatalf("second entry = %+v", entries[1])
	}
}

func TestRunMainImportVEXMissingFile(t *testing.T) {
	ackHome(t)
	noScan(t)
	var stdout, stderr bytes.Buffer
	code := runMain(context.Background(), []string{"--import-vex", filepath.Join(t.TempDir(), "missing.json")}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "cvescan:") || !strings.Contains(stderr.String(), "missing.json") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}
