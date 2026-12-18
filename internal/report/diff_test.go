package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCompareSplitsFindingsIntoChanges(t *testing.T) {
	previous := &Result{Findings: []Finding{
		{CVEID: "CVE-KEEP", App: "Safari", Severity: "LOW", Score: 3.0},
		{CVEID: "CVE-GONE", App: "Docker", Severity: "HIGH", Score: 7.5},
		{CVEID: "CVE-MOVED", App: "Firefox", Severity: "MEDIUM", Score: 5.0},
	}}
	current := &Result{Findings: []Finding{
		{CVEID: "CVE-KEEP", App: "Safari", Severity: "LOW", Score: 3.0},
		{CVEID: "CVE-NEW", App: "Firefox", Severity: "CRITICAL", Score: 9.8},
		{CVEID: "CVE-MOVED", App: "Firefox", Severity: "HIGH", Score: 7.8},
	}}

	d := Compare(previous, current)
	if len(d.New) != 1 || d.New[0].CVEID != "CVE-NEW" {
		t.Fatalf("new = %+v, want CVE-NEW", d.New)
	}
	if len(d.Resolved) != 1 || d.Resolved[0].CVEID != "CVE-GONE" {
		t.Fatalf("resolved = %+v, want CVE-GONE", d.Resolved)
	}
	if len(d.Changed) != 1 {
		t.Fatalf("changed = %+v, want one change", d.Changed)
	}
	c := d.Changed[0]
	if c.CVEID != "CVE-MOVED" || c.OldSeverity != "MEDIUM" || c.NewSeverity != "HIGH" ||
		!closeEnough(c.OldScore, 5.0) || !closeEnough(c.NewScore, 7.8) {
		t.Fatalf("change = %+v, want CVE-MOVED MEDIUM(5.0) → HIGH(7.8)", c)
	}
}

func TestCompareKeyedByAppAndExtension(t *testing.T) {
	// The same CVE affecting two apps — and the same app name as an
	// application and an extension — are distinct findings.
	previous := &Result{Findings: []Finding{
		{CVEID: "CVE-1", App: "Firefox"},
		{CVEID: "CVE-1", App: "Chrome"},
		{CVEID: "CVE-1", App: "uBlock", Extension: true},
	}}
	current := &Result{Findings: []Finding{
		{CVEID: "CVE-1", App: "Firefox"},
		{CVEID: "CVE-1", App: "uBlock"}, // no longer an extension
	}}

	d := Compare(previous, current)
	if len(d.Resolved) != 2 {
		t.Fatalf("resolved = %+v, want the Chrome finding and the extension finding", d.Resolved)
	}
	if len(d.New) != 1 || d.New[0].App != "uBlock" || d.New[0].Extension {
		t.Fatalf("new = %+v, want the plain-uBlock finding", d.New)
	}
	if len(d.Changed) != 0 {
		t.Fatalf("changed = %+v, want none", d.Changed)
	}
}

func TestCompareOutputIsDeterministic(t *testing.T) {
	previous := &Result{Findings: []Finding{
		{CVEID: "CVE-A", App: "Zeta"},
		{CVEID: "CVE-B", App: "Alpha"},
		{CVEID: "CVE-C", App: "Beta"},
	}}
	current := &Result{Findings: []Finding{
		{CVEID: "CVE-A", App: "Zeta", Severity: "HIGH"},
		{CVEID: "CVE-D", App: "Delta"},
		{CVEID: "CVE-E", App: "Echo"},
	}}

	var first, second *Diff
	for i := 0; i < 20; i++ {
		first = Compare(previous, current)
		second = Compare(previous, current)
		if len(first.New) != len(second.New) || len(first.Resolved) != len(second.Resolved) ||
			len(first.Changed) != len(second.Changed) {
			t.Fatal("diff lengths vary between runs")
		}
		for j := range first.New {
			if first.New[j].CVEID != second.New[j].CVEID || first.Resolved[j].CVEID != second.Resolved[j].CVEID {
				t.Fatal("diff ordering varies between runs")
			}
		}
	}
	if len(first.New) != 2 || first.New[0].CVEID != "CVE-D" || first.New[1].CVEID != "CVE-E" {
		t.Fatalf("new = %+v, want CVE-D then CVE-E", first.New)
	}
	if len(first.Resolved) != 2 || first.Resolved[0].CVEID != "CVE-B" || first.Resolved[1].CVEID != "CVE-C" {
		t.Fatalf("resolved = %+v, want CVE-B then CVE-C", first.Resolved)
	}
}

func TestCompareNoChanges(t *testing.T) {
	r := &Result{Findings: []Finding{{CVEID: "CVE-1", App: "Safari", Severity: "LOW", Score: 2.0}}}
	d := Compare(r, r)
	if len(d.New) != 0 || len(d.Resolved) != 0 || len(d.Changed) != 0 {
		t.Fatalf("comparing a result with itself found changes: %+v", d)
	}
}

func TestCompareKevMovement(t *testing.T) {
	// A finding whose KEV membership moved between the two scans lands in
	// KevExploited (added to the catalog) or KevCleared (dropped from it);
	// one whose membership did not move lands in neither.
	previous := &Result{Findings: []Finding{
		{CVEID: "CVE-ADDED", App: "Safari", InKEV: false},
		{CVEID: "CVE-DROPPED", App: "Docker", InKEV: true},
		{CVEID: "CVE-PLAIN", App: "Firefox"},
	}}
	current := &Result{Findings: []Finding{
		{CVEID: "CVE-ADDED", App: "Safari", InKEV: true, KEVDueDate: "2026-12-25"},
		{CVEID: "CVE-DROPPED", App: "Docker", InKEV: false},
		{CVEID: "CVE-PLAIN", App: "Firefox"},
	}}

	d := Compare(previous, current)
	if len(d.KevExploited) != 1 || d.KevExploited[0].CVEID != "CVE-ADDED" {
		t.Fatalf("kevExploited = %+v, want CVE-ADDED", d.KevExploited)
	}
	if len(d.KevCleared) != 1 || d.KevCleared[0].CVEID != "CVE-DROPPED" {
		t.Fatalf("kevCleared = %+v, want CVE-DROPPED", d.KevCleared)
	}
	if len(d.New) != 0 || len(d.Resolved) != 0 || len(d.Changed) != 0 {
		t.Fatalf("KEV movement should not register as new/resolved/changed: %+v", d)
	}
}

func TestWriteDiffRendersSection(t *testing.T) {
	scanTime := time.Date(2026, 5, 14, 10, 15, 11, 0, time.UTC)
	d := &Diff{
		PreviousFile:     "prev.json",
		PreviousScanTime: &scanTime,
		New:              []Finding{{CVEID: "CVE-NEW", App: "Firefox", AppVersion: "133.0", Severity: "CRITICAL", Score: 9.8}},
		Resolved:         []Finding{{CVEID: "CVE-GONE", App: "Docker", AppVersion: "4.24.0", Severity: "HIGH", Score: 7.5}},
		Changed: []DiffChange{{
			App: "Safari", AppVersion: "26.1", CVEID: "CVE-MOVED",
			OldSeverity: "MEDIUM", OldScore: 5.0, NewSeverity: "HIGH", NewScore: 7.8,
		}},
	}
	r := &Result{Diff: d}
	r.Summarize()

	var buf bytes.Buffer
	WriteTable(&buf, r, false)
	out := buf.String()
	for _, want := range []string{
		"Changes since",
		"prev.json",
		"NEW", "CVE-NEW", "Firefox",
		"RESOLVED", "CVE-GONE", "Docker",
		"CHANGED", "CVE-MOVED", "MEDIUM → HIGH",
		"1 new, 1 resolved, 1 changed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table output missing %q:\n%s", want, out)
		}
	}
}

func TestWriteDiffNoChangesMessage(t *testing.T) {
	r := &Result{Diff: &Diff{PreviousFile: "prev.json"}}
	var buf bytes.Buffer
	WriteTable(&buf, r, false)
	if !strings.Contains(buf.String(), "no changes") {
		t.Fatalf("table output missing the no-changes message:\n%s", buf.String())
	}
}

func TestWriteDiffRendersKevSection(t *testing.T) {
	// KEV movement alone still counts as a change, the exploited section
	// names the catalog's remediation due date, and the summary line
	// counts both directions of KEV movement.
	d := &Diff{
		PreviousFile: "prev.json",
		KevExploited: []Finding{{CVEID: "CVE-KEV", App: "Safari", AppVersion: "26.1", KEVDueDate: "2026-12-25"}},
		KevCleared:   []Finding{{CVEID: "CVE-DROPPED", App: "Docker", AppVersion: "4.24.0"}},
	}
	r := &Result{Diff: d}
	r.Summarize()

	var buf bytes.Buffer
	WriteTable(&buf, r, false)
	out := buf.String()
	for _, want := range []string{
		"Newly exploited in the wild (CISA KEV)",
		"KEV+", "CVE-KEV", "Safari",
		"remediate by 2026-12-25",
		"KEV-", "CVE-DROPPED",
		"1 newly exploited, 1 cleared from KEV",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "no changes") {
		t.Fatalf("KEV movement should not report no changes:\n%s", out)
	}
}

func TestWriteDiffCapsLongLists(t *testing.T) {
	d := &Diff{}
	for i := 0; i < diffListCap+3; i++ {
		d.New = append(d.New, Finding{CVEID: "CVE-X", App: "App"})
	}
	var buf bytes.Buffer
	writeDiff(&buf, d)
	out := buf.String()
	if !strings.Contains(out, "3 more new") {
		t.Fatalf("table output missing the overflow count:\n%s", out)
	}
	if strings.Count(out, "CVE-X") != diffListCap {
		t.Fatalf("table listed %d findings, want the cap of %d", strings.Count(out, "CVE-X"), diffListCap)
	}
}

func TestJSONRoundTripCarriesDiff(t *testing.T) {
	scanTime := time.Date(2026, 5, 14, 10, 15, 11, 0, time.UTC)
	r := &Result{
		ScanTime: scanTime,
		Findings: []Finding{{CVEID: "CVE-1", App: "Safari"}},
		Summary:  map[string]int{},
		Diff:     &Diff{PreviousFile: "prev.json", New: []Finding{{CVEID: "CVE-1", App: "Safari"}}},
	}
	r.Summarize()
	r.Diff.PreviousScanTime = &scanTime

	var buf bytes.Buffer
	if err := WriteJSON(&buf, r, false); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Diff *Diff `json:"diff"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Diff == nil || len(doc.Diff.New) != 1 || doc.Diff.PreviousFile != "prev.json" {
		t.Fatalf("JSON did not carry the diff: %s", buf.String())
	}

	// Loading the saved file drops the diff: it described the run that
	// saved it, not the run that loads it.
	path := filepath.Join(t.TempDir(), "results.json")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Diff != nil {
		t.Fatalf("loaded result kept the saved diff: %+v", loaded.Diff)
	}
}
