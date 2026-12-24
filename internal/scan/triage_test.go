package scan

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/abecher22/cvescan/internal/intel"
	"github.com/abecher22/cvescan/internal/inventory"
	"github.com/abecher22/cvescan/internal/nvd"
	"github.com/abecher22/cvescan/internal/report"
)

func TestKevTriageMatchesProductName(t *testing.T) {
	// Exact and word-boundary-suffix matches, case-insensitive, with the
	// Homebrew version track dropped through the query name.
	stubKevCatalog(t, []intel.KEVEntry{
		{CVEID: "CVE-2024-1", VendorProject: "Google", Product: "Chrome", DueDate: "2026-12-25"},
		{CVEID: "CVE-2024-2", Product: "openssl", DueDate: "2027-01-15"},
	}, nil)

	targets := []Target{
		{Name: "Google Chrome", Version: "131.0"},
		{Name: "openssl@3", Version: "3.1.4", QueryName: "openssl"},
	}
	var events []Event
	findings := kevTriage(context.Background(), targets, Options{}, func(e Event) {
		events = append(events, e)
	})

	if len(findings) != 2 {
		t.Fatalf("findings = %+v, want 2", findings)
	}
	if findings[0].CVEID != "CVE-2024-1" || findings[0].App != "Google Chrome" {
		t.Fatalf("first finding = %+v", findings[0])
	}
	if findings[0].AppVersion != "131.0" || findings[0].Severity != "NONE" ||
		!findings[0].InKEV || !findings[0].KEVNameMatch || findings[0].KEVDueDate != "2026-12-25" {
		t.Fatalf("first finding = %+v", findings[0])
	}
	if findings[1].CVEID != "CVE-2024-2" || findings[1].App != "openssl@3" {
		t.Fatalf("second finding = %+v", findings[1])
	}
	// The pass announces itself and reports the hits once.
	if len(events) != 2 || events[0].Kind != EvPhase || events[1].Kind != EvTriage ||
		len(events[1].Findings) != 2 {
		t.Fatalf("events = %+v", events)
	}
}

func TestKevTriageWordBoundary(t *testing.T) {
	// The suffix must land on a word boundary: "Google Chrome" matches the
	// product "Chrome", while "Chromium" shares only a prefix and does
	// not.
	stubKevCatalog(t, []intel.KEVEntry{
		{CVEID: "CVE-2024-3", VendorProject: "Google", Product: "Chrome"},
	}, nil)

	targets := []Target{
		{Name: "Google Chrome"},
		{Name: "Chromium"},
	}
	findings := kevTriage(context.Background(), targets, Options{}, func(Event) {})
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want only the Google Chrome match", findings)
	}
	if findings[0].App != "Google Chrome" {
		t.Fatalf("finding = %+v", findings[0])
	}
}

func TestKevTriageNoMatchIsSilent(t *testing.T) {
	// A catalog with nothing to match reports nothing: no EvTriage event,
	// no findings.
	stubKevCatalog(t, []intel.KEVEntry{
		{CVEID: "CVE-2024-4", Product: "Windows"},
	}, nil)

	var events []Event
	findings := kevTriage(context.Background(), []Target{{Name: "curl"}}, Options{}, func(e Event) {
		events = append(events, e)
	})
	if len(findings) != 0 {
		t.Fatalf("findings = %+v, want none", findings)
	}
	for _, e := range events {
		if e.Kind == EvTriage {
			t.Fatalf("unexpected EvTriage event: %+v", e)
		}
	}
}

func TestKevTriageFetchFailureIsANote(t *testing.T) {
	// A catalog that cannot be reached is a warning, not a failed pass:
	// the full scan proceeds without triage findings.
	stubKevCatalog(t, nil, errors.New("dial tcp: connection refused"))

	var events []Event
	findings := kevTriage(context.Background(), []Target{{Name: "curl"}}, Options{}, func(e Event) {
		events = append(events, e)
	})
	if len(findings) != 0 {
		t.Fatalf("findings = %+v, want none", findings)
	}
	var noted bool
	for _, e := range events {
		if e.Kind == EvTriage {
			t.Fatalf("unexpected EvTriage event: %+v", e)
		}
		if e.Kind == EvNote && strings.Contains(e.Text, "could not check the CISA KEV catalog") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("events = %+v, want a warning note", events)
	}
}

func TestKevTriageVendorCorroboratesSuffixMatch(t *testing.T) {
	// A single generic product word is only as good as the vendor that
	// names it: TrueConf's "Client" entry must not match an unrelated app
	// that happens to end in "Client", but must match the real thing. The
	// exact product phrase needs no vendor.
	stubKevCatalog(t, []intel.KEVEntry{
		{CVEID: "CVE-2026-3502", VendorProject: "TrueConf", Product: "Client", DueDate: "2026-04-16"},
	}, nil)

	targets := []Target{
		{Name: "Some Other Client"},
		{Name: "TrueConf Client"},
		{Name: "Client"},
	}
	findings := kevTriage(context.Background(), targets, Options{}, func(Event) {})
	if len(findings) != 2 {
		t.Fatalf("findings = %+v, want the TrueConf Client and exact Client matches only", findings)
	}
	for _, f := range findings {
		if f.App == "Some Other Client" {
			t.Fatalf("finding = %+v, want the unrelated Client app to be skipped", f)
		}
		if f.CVEID != "CVE-2026-3502" || f.KEVDueDate != "2026-04-16" {
			t.Fatalf("finding = %+v", f)
		}
	}
}

func TestKevTriageSkipsUninstallers(t *testing.T) {
	// An uninstaller stub removes the software rather than being it, so
	// triage skips it even when the vendor name corroborates the match.
	stubKevCatalog(t, []intel.KEVEntry{
		{CVEID: "CVE-2026-3503", VendorProject: "Google", Product: "Chrome"},
	}, nil)

	targets := []Target{
		{Name: "Uninstall Google Chrome"},
		{Name: "Google Chrome Uninstaller"},
		{Name: "Google Chrome"},
	}
	findings := kevTriage(context.Background(), targets, Options{}, func(Event) {})
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want the Google Chrome match only", findings)
	}
	if findings[0].App != "Google Chrome" {
		t.Fatalf("finding = %+v", findings[0])
	}
}

func TestMergeTriageKeepsFullRecord(t *testing.T) {
	// The full scan is authoritative for every target it checked: triage
	// findings for those apps are dropped, confirmed or not. A triage
	// finding for an app the full scan could not check stands on its own.
	full := []report.Finding{
		{App: "Google Chrome", CVEID: "CVE-2024-1", Severity: "HIGH", Score: 8.8},
	}
	triage := []report.Finding{
		{App: "Google Chrome", CVEID: "CVE-2024-1", Severity: "NONE", KEVNameMatch: true},
		{App: "Google Chrome", CVEID: "CVE-2024-9", Severity: "NONE", KEVNameMatch: true},
		{App: "Firefox", CVEID: "CVE-2024-7", Severity: "NONE", KEVNameMatch: true},
	}
	unchecked := map[string]bool{"Google Chrome": true}

	merged := mergeTriage(full, triage, unchecked)
	if len(merged) != 2 {
		t.Fatalf("merged = %+v, want 2", merged)
	}
	if merged[0].Severity != "HIGH" || merged[0].KEVNameMatch {
		t.Fatalf("merged[0] = %+v, want the full scan's record", merged[0])
	}
	if merged[1].CVEID != "CVE-2024-9" || !merged[1].KEVNameMatch {
		t.Fatalf("merged[1] = %+v, want the triage finding for the unchecked app", merged[1])
	}

	// Nothing unchecked: every triage finding is dropped.
	if got := mergeTriage(full, triage, nil); len(got) != 1 {
		t.Fatalf("merged = %+v, want the full results only", got)
	}

	// No triage findings: the full results come back untouched.
	if got := mergeTriage(full, nil, unchecked); len(got) != 1 {
		t.Fatalf("merged = %+v, want the full results only", got)
	}
}

func TestExecuteDropsTriageForCheckedTargets(t *testing.T) {
	// The triage pass runs as part of every scan, but the full scan is
	// authoritative for every target it checks: the triage-only CVE-2024-9
	// is dropped, and the CVE the full scan confirms keeps its richer,
	// version-verified record.
	stubKevCatalog(t, []intel.KEVEntry{
		{CVEID: "CVE-2024-1", VendorProject: "Google", Product: "Chrome", DueDate: "2026-12-25"},
		{CVEID: "CVE-2024-9", VendorProject: "Google", Product: "Chrome", DueDate: "2027-01-15"},
	}, nil)
	stubScanTargets(t, func(_ context.Context, _ *nvd.Client, tg Target, _ bool) (outcome, error) {
		return outcome{findings: []report.Finding{
			{App: tg.Name, CVEID: "CVE-2024-1", Severity: "HIGH", Score: 8.8},
		}}, nil
	})
	stubIntel(t, intel.Lookup{ByCVE: map[string]intel.Enrichment{
		"CVE-2024-1": {InKEV: true, KEVDueDate: "2026-12-25"},
		"CVE-2024-9": {InKEV: true, KEVDueDate: "2027-01-15"},
	}})

	apps := []inventory.App{
		{Name: "Google Chrome", Version: "131.0", Source: "homebrew"},
	}
	result, err := Execute(context.Background(), Options{
		Inventory:    &inventory.Bundle{Apps: apps},
		NoOS:         true,
		NoExtensions: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %+v, want only the full scan's record", result.Findings)
	}
	f := result.Findings[0]
	if f.CVEID != "CVE-2024-1" || f.Severity != "HIGH" || f.Score != 8.8 || f.KEVNameMatch {
		t.Fatalf("finding = %+v, want the full scan's record for CVE-2024-1", f)
	}
	if !f.InKEV || f.KEVDueDate != "2026-12-25" {
		t.Fatalf("finding = %+v, want KEV enrichment", f)
	}
}

func TestExecuteTriageSurvivesForSkippedTarget(t *testing.T) {
	// A target the full scan skips has no version-verified record, so the
	// triage finding stands on its own: name-matched, flagged, and enriched
	// with KEV membership and the remediation due date.
	stubKevCatalog(t, []intel.KEVEntry{
		{CVEID: "CVE-2024-1", VendorProject: "Google", Product: "Chrome", DueDate: "2026-12-25"},
	}, nil)
	stubScanTargets(t, func(context.Context, *nvd.Client, Target, bool) (outcome, error) {
		return outcome{skipped: true}, nil
	})
	stubIntel(t, intel.Lookup{ByCVE: map[string]intel.Enrichment{
		"CVE-2024-1": {InKEV: true, KEVDueDate: "2026-12-25"},
	}})

	apps := []inventory.App{
		{Name: "Google Chrome", Version: "131.0", Source: "homebrew"},
	}
	result, err := Execute(context.Background(), Options{
		Inventory:    &inventory.Bundle{Apps: apps},
		NoOS:         true,
		NoExtensions: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Skipped) != 1 {
		t.Fatalf("skipped = %v, want the target skipped", result.Skipped)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %+v, want the triage finding", result.Findings)
	}
	f := result.Findings[0]
	if f.CVEID != "CVE-2024-1" || f.App != "Google Chrome" || f.AppVersion != "131.0" {
		t.Fatalf("finding = %+v, want the triage record", f)
	}
	if f.Severity != "NONE" || !f.KEVNameMatch || !f.InKEV || f.KEVDueDate != "2026-12-25" {
		t.Fatalf("finding = %+v, want the enriched triage record", f)
	}
}

func TestExecuteTriageSurvivesForErroredTarget(t *testing.T) {
	// A target whose scan errored has no version-verified record either, so
	// its triage finding stands on its own.
	stubKevCatalog(t, []intel.KEVEntry{
		{CVEID: "CVE-2024-1", VendorProject: "Google", Product: "Chrome", DueDate: "2026-12-25"},
	}, nil)
	stubScanTargets(t, func(context.Context, *nvd.Client, Target, bool) (outcome, error) {
		return outcome{}, errors.New("boom")
	})
	stubIntel(t, intel.Lookup{ByCVE: map[string]intel.Enrichment{
		"CVE-2024-1": {InKEV: true, KEVDueDate: "2026-12-25"},
	}})

	apps := []inventory.App{
		{Name: "Google Chrome", Version: "131.0", Source: "homebrew"},
	}
	result, err := Execute(context.Background(), Options{
		Inventory:    &inventory.Bundle{Apps: apps},
		NoOS:         true,
		NoExtensions: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Errors) != 1 {
		t.Fatalf("errors = %v, want the target errored", result.Errors)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %+v, want the triage finding", result.Findings)
	}
	f := result.Findings[0]
	if f.CVEID != "CVE-2024-1" || f.Severity != "NONE" || !f.KEVNameMatch || !f.InKEV {
		t.Fatalf("finding = %+v, want the enriched triage record", f)
	}
}
