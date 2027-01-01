package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abecher22/cvescan/internal/ack"
	"github.com/abecher22/cvescan/internal/nvd"
)

func closeEnough(a, b float64) bool {
	d := a - b
	if d < 0 {
		d = -d
	}
	return d < 0.01
}

func TestLoadLegacyOSVersionKey(t *testing.T) {
	// Results saved by earlier releases used the macOSVersion key; loading
	// one must still report the OS version.
	data := []byte(`{"scanTime":"2026-05-14T10:15:11Z","macOSVersion":"26.1","appsScanned":2,"findings":[]}`)
	path := filepath.Join(t.TempDir(), "results.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if res.OSVersion != "26.1" {
		t.Fatalf("OSVersion = %q, want 26.1", res.OSVersion)
	}
}

func TestAssessRiskNoFindings(t *testing.T) {
	r := AssessRisk(nil)
	if r.Score != 0 || r.Level != "NONE" || r.WorstCVE != "" {
		t.Fatalf("empty findings: %+v", r)
	}
}

func TestAssessRiskAnchorsToWorstFinding(t *testing.T) {
	r := AssessRisk([]Finding{
		{CVEID: "CVE-LOW", App: "A", Score: 3.1, Severity: "LOW"},
		{CVEID: "CVE-CRIT", App: "B", Score: 9.8, Severity: "CRITICAL"},
		{CVEID: "CVE-MED", App: "C", Score: 5.0, Severity: "MEDIUM"},
	})
	if !closeEnough(r.Score, 98) || r.Level != "CRITICAL" {
		t.Fatalf("score/level = %.1f/%s, want 98/CRITICAL", r.Score, r.Level)
	}
	if r.WorstCVE != "CVE-CRIT" || r.WorstApp != "B" {
		t.Fatalf("worst = %s in %s", r.WorstCVE, r.WorstApp)
	}
}

func TestAssessRiskFindsMaxRegardlessOfOrder(t *testing.T) {
	fs := []Finding{
		{CVEID: "CVE-1", App: "A", Score: 9.0},
		{CVEID: "CVE-2", App: "B", Score: 4.0},
	}
	r1 := AssessRisk(fs)
	r2 := AssessRisk([]Finding{fs[1], fs[0]})
	if r1.WorstCVE != r2.WorstCVE || !closeEnough(r1.Score, r2.Score) {
		t.Fatalf("order-dependent: %+v vs %+v", r1, r2)
	}
}

func TestAssessRiskLevelBands(t *testing.T) {
	cases := []struct {
		score float64
		level string
	}{
		{9.0, "CRITICAL"},
		{7.0, "HIGH"},
		{4.0, "MEDIUM"},
		{0.1, "LOW"},
		{0, "NONE"},
	}
	for _, c := range cases {
		r := AssessRisk([]Finding{{Score: c.score, CVEID: "X", App: "A"}})
		if c.score == 0 {
			r = AssessRisk(nil)
		}
		if r.Level != c.level {
			t.Errorf("score %.1f: level %s, want %s", c.score, r.Level, c.level)
		}
	}
}

func TestAssessRiskCapsAt100(t *testing.T) {
	r := AssessRisk([]Finding{{Score: 10.0, CVEID: "X", App: "A"}})
	if r.Score != 100 {
		t.Fatalf("score = %.1f, want 100", r.Score)
	}
}

func TestSummarizeSetsRisk(t *testing.T) {
	res := &Result{Findings: []Finding{
		{Severity: "HIGH", Score: 8.0, CVEID: "CVE-1", App: "App"},
		{Severity: "LOW", Score: 2.0, CVEID: "CVE-2", App: "App"},
	}}
	res.Summarize()
	if res.Summary["HIGH"] != 1 || res.Summary["LOW"] != 1 {
		t.Fatalf("summary = %#v", res.Summary)
	}
	if res.Risk.Level != "HIGH" || !closeEnough(res.Risk.Score, 80) {
		t.Fatalf("risk = %+v", res.Risk)
	}
}

func TestSortFindingsOrdersBySeverityThenApp(t *testing.T) {
	fs := []Finding{
		{CVEID: "CVE-1", App: "zeta", Severity: "HIGH", Score: 8.0},
		{CVEID: "CVE-2", App: "alpha", Severity: "CRITICAL", Score: 9.8},
		{CVEID: "CVE-3", App: "beta", Severity: "HIGH", Score: 7.5},
		{CVEID: "CVE-4", App: "alpha", Severity: "HIGH", Score: 7.5},
		{CVEID: "CVE-5", App: "alpha", Severity: "MEDIUM", Score: 5.0},
	}
	SortFindings(fs)
	got := make([]string, len(fs))
	for i, f := range fs {
		got[i] = f.CVEID
	}
	want := []string{"CVE-2", "CVE-4", "CVE-3", "CVE-1", "CVE-5"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
}

func TestSeverityAtLeast(t *testing.T) {
	cases := []struct {
		severity, band string
		want           bool
	}{
		{"CRITICAL", "critical", true},
		{"HIGH", "high", true},
		{"HIGH", "critical", false},
		{"MEDIUM", "medium", true},
		{"LOW", "low", true},
		{"LOW", "medium", false},
		{"NONE", "low", false},    // unranked severities never match
		{"", "low", false},        // missing severity never matches
		{"HIGH", "banana", false}, // unknown band matches nothing
		{"HIGH", " HIGH ", true},  // trimmed and case-insensitive
	}
	for _, c := range cases {
		if got := SeverityAtLeast(c.severity, c.band); got != c.want {
			t.Errorf("SeverityAtLeast(%q, %q) = %v, want %v", c.severity, c.band, got, c.want)
		}
	}
}

func TestWriteJSONStampsSchemaVersion(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, &Result{}, false); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		SchemaVersion int `json:"schemaVersion"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SchemaVersion != SchemaVersion {
		t.Fatalf("schemaVersion = %d, want %d", doc.SchemaVersion, SchemaVersion)
	}
}

func TestLoadBackFillsSchemaVersion(t *testing.T) {
	// Results saved before schemaVersion existed must load with the current
	// version stamped in, like the legacy macOSVersion key.
	data := []byte(`{"scanTime":"2026-05-14T10:15:11Z","osVersion":"26.1","findings":[]}`)
	path := filepath.Join(t.TempDir(), "results.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if res.SchemaVersion != SchemaVersion {
		t.Fatalf("SchemaVersion = %d, want %d", res.SchemaVersion, SchemaVersion)
	}
	// A file that already declares a version keeps it.
	data = []byte(`{"schemaVersion":7,"scanTime":"2026-05-14T10:15:11Z","findings":[]}`)
	path = filepath.Join(t.TempDir(), "results.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if res.SchemaVersion != 7 {
		t.Fatalf("SchemaVersion = %d, want 7 (the file's own)", res.SchemaVersion)
	}
}

func TestFindJSONOutputRoundTrips(t *testing.T) {
	// The --json document must carry everything --load needs to restore a
	// session: findings, risk, and the schema marker.
	in := &Result{
		ScanTime:  time.Now().UTC(),
		OSVersion: "26.1",
		Findings:  []Finding{{App: "Safari", AppVersion: "26.1", CVEID: "CVE-2026-0001", Severity: "HIGH", Score: 7.5}},
	}
	in.Summarize()
	var buf bytes.Buffer
	if err := WriteJSON(&buf, in, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"schemaVersion"`) {
		t.Fatal("JSON output is missing schemaVersion")
	}
	path := filepath.Join(t.TempDir(), "results.json")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Findings) != 1 || out.Findings[0].CVEID != "CVE-2026-0001" {
		t.Fatalf("round trip lost the finding: %+v", out.Findings)
	}
	if out.SchemaVersion != SchemaVersion {
		t.Fatalf("SchemaVersion = %d, want %d", out.SchemaVersion, SchemaVersion)
	}
}

func TestJSONCarriesScanErrors(t *testing.T) {
	// Targets that failed to scan ride along in the document, so a
	// consumer can tell "never checked" from "checked and clean".
	in := &Result{
		Findings: []Finding{{App: "Safari", CVEID: "CVE-1", Severity: "LOW", Score: 3.0}},
		Errors: []TargetError{
			{App: "Docker", Version: "4.36", Error: "NVD request failed"},
		},
	}
	in.Summarize()
	var buf bytes.Buffer
	if err := WriteJSON(&buf, in, false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "results.json")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Errors) != 1 || out.Errors[0].App != "Docker" || out.Errors[0].Error != "NVD request failed" {
		t.Fatalf("errors = %+v, want the failed target", out.Errors)
	}
}

func TestMarkAcknowledgedMatchesCVEAndApp(t *testing.T) {
	// An entry acknowledges its CVE for the app it names, or for every
	// app when it names none; an expired entry acknowledges nothing; the
	// match is case-insensitive.
	entries := []ack.Entry{
		{CVE: "CVE-2026-0001", App: "Safari"},
		{CVE: "CVE-2026-0002"},
		{CVE: "CVE-2026-0003", Expires: "2020-01-01"},
	}
	findings := []Finding{
		{CVEID: "CVE-2026-0001", App: "Safari"},
		{CVEID: "CVE-2026-0001", App: "Chrome"},
		{CVEID: "cve-2026-0002", App: "Chrome"},
		{CVEID: "CVE-2026-0003", App: "Safari"},
		{CVEID: "CVE-2026-0004", App: "Safari"},
	}
	if n := MarkAcknowledged(findings, entries); n != 2 {
		t.Fatalf("marked = %d, want 2", n)
	}
	want := []bool{true, false, true, false, false}
	for i, f := range findings {
		if f.Acknowledged != want[i] {
			t.Errorf("finding %d (%s in %s): acknowledged = %v, want %v",
				i, f.CVEID, f.App, f.Acknowledged, want[i])
		}
	}
}

func TestMarkAcknowledgedReDerives(t *testing.T) {
	// Marking runs against the whole list every time: a finding whose
	// entry was removed is unmarked again, so a re-derived result reports
	// the decisions as they stand now.
	findings := []Finding{{CVEID: "CVE-2026-0001", App: "Safari", Acknowledged: true}}
	MarkAcknowledged(findings, []ack.Entry{{CVE: "CVE-2026-0001", App: "Safari"}})
	if !findings[0].Acknowledged {
		t.Fatal("the entry should keep the finding marked")
	}
	MarkAcknowledged(findings, nil)
	if findings[0].Acknowledged {
		t.Fatal("with no entries, the finding should be unmarked")
	}
}

func TestSummarizeExcludesAcknowledged(t *testing.T) {
	// An acknowledged finding is decided: it never counts toward the
	// summary or the risk score, and the result carries the count.
	res := &Result{Findings: []Finding{
		{Severity: "CRITICAL", Score: 9.8, CVEID: "CVE-1", App: "App", Acknowledged: true},
		{Severity: "HIGH", Score: 8.0, CVEID: "CVE-2", App: "App"},
		{Severity: "LOW", Score: 2.0, CVEID: "CVE-3", App: "App"},
	}}
	res.Summarize()
	if res.Acknowledged != 1 {
		t.Fatalf("acknowledged = %d, want 1", res.Acknowledged)
	}
	if _, ok := res.Summary["CRITICAL"]; ok {
		t.Fatalf("summary = %#v, want the acknowledged critical excluded", res.Summary)
	}
	if res.Summary["HIGH"] != 1 || res.Summary["LOW"] != 1 {
		t.Fatalf("summary = %#v", res.Summary)
	}
	if res.Risk.Level != "HIGH" || !closeEnough(res.Risk.Score, 80) {
		t.Fatalf("risk = %+v, want the worst unacknowledged finding", res.Risk)
	}
}

func TestAssessRiskSkipsAcknowledged(t *testing.T) {
	// The risk anchors to the worst finding that is still active.
	r := AssessRisk([]Finding{
		{CVEID: "CVE-1", App: "A", Score: 9.8, Severity: "CRITICAL", Acknowledged: true},
		{CVEID: "CVE-2", App: "B", Score: 5.0, Severity: "MEDIUM"},
	})
	if r.WorstCVE != "CVE-2" || !closeEnough(r.Score, 50) {
		t.Fatalf("risk = %+v, want CVE-2 at 50", r)
	}
	// With every finding acknowledged there is nothing left to act on.
	r = AssessRisk([]Finding{{CVEID: "CVE-1", App: "A", Score: 9.8, Acknowledged: true}})
	if r.Score != 0 || r.Level != "NONE" {
		t.Fatalf("risk = %+v, want 0/NONE", r)
	}
}

func TestWriteTableMarksAcknowledged(t *testing.T) {
	// The table keeps acknowledged findings, marked, and says how many
	// dropped out of the risk score.
	res := &Result{Findings: []Finding{
		{Severity: "CRITICAL", Score: 9.8, CVEID: "CVE-1", App: "Safari", AppVersion: "26.1", Acknowledged: true},
		{Severity: "HIGH", Score: 8.0, CVEID: "CVE-2", App: "Chrome", AppVersion: "131"},
	}}
	res.Summarize()
	var buf bytes.Buffer
	WriteTable(&buf, res, false)
	out := buf.String()
	if !strings.Contains(out, "[acked]") {
		t.Fatalf("table is missing the acked marker:\n%s", out)
	}
	if !strings.Contains(out, "| 1 acknowledged") {
		t.Fatalf("table header is missing the acknowledged count:\n%s", out)
	}
	if !strings.Contains(out, "1 finding acknowledged — excluded from the risk score and --fail-on") {
		t.Fatalf("table is missing the acknowledged note:\n%s", out)
	}
}

func TestWriteTableImage(t *testing.T) {
	// A --image scan reports per-image: the image line, not the apps line.
	res := &Result{
		Image:       "docker.io/library/alpine:3.20",
		OSVersion:   "Alpine Linux v3.20",
		AppsScanned: 5,
		Findings:    []Finding{{Severity: "HIGH", Score: 7.5, CVEID: "CVE-1", App: "curl", AppVersion: "8.10.1-r0"}},
	}
	res.Summarize()
	var buf bytes.Buffer
	WriteTable(&buf, res, false)
	out := buf.String()
	if !strings.Contains(out, "image docker.io/library/alpine:3.20 Alpine Linux v3.20 | 5 packages scanned | 1 findings") {
		t.Fatalf("table is missing the image line:\n%s", out)
	}
	if strings.Contains(out, "apps scanned") {
		t.Fatalf("an image scan must not print the apps line:\n%s", out)
	}

	// A clean image scan says the packages matched nothing.
	clean := &Result{Image: "docker.io/library/alpine:3.20", AppsScanned: 5}
	clean.Summarize()
	buf.Reset()
	WriteTable(&buf, clean, false)
	if !strings.Contains(buf.String(), "No known CVEs matched the packages in the image.") {
		t.Fatalf("table is missing the image no-findings line:\n%s", buf.String())
	}
}

func TestJSONCarriesAcknowledged(t *testing.T) {
	// The document carries the per-finding flag and the result count, so
	// a consumer can tell decided from active.
	in := &Result{Findings: []Finding{
		{Severity: "HIGH", Score: 8.0, CVEID: "CVE-1", App: "Safari", Acknowledged: true},
		{Severity: "LOW", Score: 2.0, CVEID: "CVE-2", App: "Chrome"},
	}}
	in.Summarize()
	var buf bytes.Buffer
	if err := WriteJSON(&buf, in, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"acked": true`) {
		t.Fatalf("JSON is missing the acked flag:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), `"acknowledged": 1`) {
		t.Fatalf("JSON is missing the acknowledged count:\n%s", buf.String())
	}
	// The flags survive a round trip through Load.
	path := filepath.Join(t.TempDir(), "results.json")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if out.Acknowledged != 1 || !out.Findings[0].Acknowledged {
		t.Fatalf("round trip lost the acknowledgement: %+v", out)
	}
}

func TestBuildFindingCarriesSource(t *testing.T) {
	// The finding names the manager that installed the software, so
	// remediation can turn it into the exact upgrade command.
	cve := nvd.CVE{ID: "CVE-2026-0001"}
	f := BuildFinding("openssl@3", "3.5.1", "homebrew", "/opt/homebrew/Cellar/openssl@3/3.5.1", false, cve, "<3.5.2")
	if f.Source != "homebrew" {
		t.Fatalf("Source = %q, want homebrew", f.Source)
	}
	if f.Path != "/opt/homebrew/Cellar/openssl@3/3.5.1" {
		t.Fatalf("Path = %q, want the Cellar location", f.Path)
	}
	if f.CVEID != "CVE-2026-0001" || f.App != "openssl@3" {
		t.Fatalf("finding = %+v", f)
	}
}

func TestJSONCarriesSource(t *testing.T) {
	// The source rides along in the document, so a consumer can tell which
	// manager installed what.
	in := &Result{Findings: []Finding{
		{App: "openssl@3", CVEID: "CVE-1", Severity: "HIGH", Score: 7.5, Source: "homebrew"},
		{App: "Safari", CVEID: "CVE-2", Severity: "LOW", Score: 3.0},
	}}
	in.Summarize()
	var buf bytes.Buffer
	if err := WriteJSON(&buf, in, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"source": "homebrew"`) {
		t.Fatalf("JSON is missing the source:\n%s", buf.String())
	}
	// An app bundle carries no source: the key is omitted, not empty.
	if strings.Contains(buf.String(), `"source": ""`) {
		t.Fatalf("JSON should omit the empty source:\n%s", buf.String())
	}
	// The source survives a round trip through Load.
	path := filepath.Join(t.TempDir(), "results.json")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Findings) != 2 || out.Findings[0].Source != "homebrew" {
		t.Fatalf("round trip lost the source: %+v", out.Findings)
	}
}
