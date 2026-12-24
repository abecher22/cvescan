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
	// The full scan's record wins for a CVE it also confirmed — it carries
	// the verified affected range and CVSS — and a triage finding the full
	// scan did not confirm stands on its own.
	full := []report.Finding{
		{App: "Google Chrome", CVEID: "CVE-2024-1", Severity: "HIGH", Score: 8.8},
	}
	triage := []report.Finding{
		{App: "Google Chrome", CVEID: "CVE-2024-1", Severity: "NONE", KEVNameMatch: true},
		{App: "Google Chrome", CVEID: "CVE-2024-9", Severity: "NONE", KEVNameMatch: true},
	}

	merged := mergeTriage(full, triage)
	if len(merged) != 2 {
		t.Fatalf("merged = %+v, want 2", merged)
	}
	if merged[0].Severity != "HIGH" || merged[0].KEVNameMatch {
		t.Fatalf("merged[0] = %+v, want the full scan's record", merged[0])
	}
	if merged[1].CVEID != "CVE-2024-9" || !merged[1].KEVNameMatch {
		t.Fatalf("merged[1] = %+v, want the triage finding", merged[1])
	}

	// No triage findings: the full results come back untouched.
	if got := mergeTriage(full, nil); len(got) != 1 {
		t.Fatalf("merged = %+v, want the full results only", got)
	}
}

func TestExecuteTriageFindsAndMerges(t *testing.T) {
	// The triage pass runs as part of every scan: a CVE the full scan also
	// confirms keeps the full scan's richer record, and a CVE it misses
	// (here: no CPE coverage for the product) stands as a name-matched
	// triage finding.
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
	if len(result.Findings) != 2 {
		t.Fatalf("findings = %+v, want 2", result.Findings)
	}
	for _, f := range result.Findings {
		switch f.CVEID {
		case "CVE-2024-1":
			if f.Severity != "HIGH" || f.Score != 8.8 || f.KEVNameMatch {
				t.Fatalf("CVE-2024-1 = %+v, want the full scan's record", f)
			}
			if !f.InKEV || f.KEVDueDate != "2026-12-25" {
				t.Fatalf("CVE-2024-1 = %+v, want KEV enrichment", f)
			}
		case "CVE-2024-9":
			if f.Severity != "NONE" || !f.KEVNameMatch || !f.InKEV ||
				f.KEVDueDate != "2027-01-15" || f.App != "Google Chrome" || f.AppVersion != "131.0" {
				t.Fatalf("CVE-2024-9 = %+v, want the triage record", f)
			}
		default:
			t.Fatalf("unexpected finding %+v", f)
		}
	}
}
