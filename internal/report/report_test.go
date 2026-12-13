package report

import (
	"os"
	"path/filepath"
	"testing"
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
