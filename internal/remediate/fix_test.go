package remediate

import (
	"bytes"
	"strings"
	"testing"

	"github.com/abecher22/cvescan/internal/report"
)

func TestWriteFix(t *testing.T) {
	// The commands ride out one per line, deduplicated (two findings on
	// the same formula share one command), with the unmanaged finding
	// counted, not listed.
	r := &report.Result{Findings: []report.Finding{
		{App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew", CVEID: "CVE-1", Severity: "CRITICAL", Score: 9.8},
		{App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew", CVEID: "CVE-2", Severity: "HIGH", Score: 7.5},
		{App: "requests", AppVersion: "2.28.0", Source: "pip", CVEID: "CVE-3", Severity: "MEDIUM", Score: 5.0},
		{App: "Safari", AppVersion: "26.1", CVEID: "CVE-4", Severity: "LOW", Score: 3.0},
	}}
	var buf bytes.Buffer
	if err := WriteFix(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"cvescan — 2 upgrade commands",
		"brew upgrade openssl@3",
		"pip install --upgrade requests",
		"3 of 4 active findings have a command",
		"1 does not",
		"Verify each command before running it.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	// The deduplicated command appears exactly once.
	if n := strings.Count(out, "brew upgrade openssl@3"); n != 1 {
		t.Errorf("the shared command appears %d times, want 1:\n%s", n, out)
	}
}

func TestWriteFixSkipsAcknowledged(t *testing.T) {
	// An acknowledged finding is decided: it is left out of the commands
	// and counted in the note.
	r := &report.Result{Findings: []report.Finding{
		{App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew", CVEID: "CVE-1", Severity: "CRITICAL", Score: 9.8, Acknowledged: true},
		{App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew", CVEID: "CVE-2", Severity: "HIGH", Score: 7.5},
		{App: "requests", AppVersion: "2.28.0", Source: "pip", CVEID: "CVE-3", Severity: "MEDIUM", Score: 5.0, Acknowledged: true},
	}}
	var buf bytes.Buffer
	if err := WriteFix(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "cvescan — 1 upgrade command") {
		t.Errorf("output missing the command count:\n%s", out)
	}
	if strings.Contains(out, "pip install") {
		t.Errorf("the acknowledged pip finding should be left out:\n%s", out)
	}
	if !strings.Contains(out, "1 of 1 active finding has a command") {
		t.Errorf("output missing the coverage note:\n%s", out)
	}
	if !strings.Contains(out, "2 acknowledged findings were left out") {
		t.Errorf("output missing the acknowledged note:\n%s", out)
	}
}

func TestWriteFixNoFindings(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFix(&buf, &report.Result{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "no findings: nothing to upgrade") {
		t.Fatalf("output = %q", buf.String())
	}
}

func TestWriteFixNoCommands(t *testing.T) {
	// Every finding is unmanaged: the report says so instead of listing
	// nothing.
	r := &report.Result{Findings: []report.Finding{
		{App: "Safari", AppVersion: "26.1", CVEID: "CVE-1", Severity: "HIGH", Score: 7.5},
		{App: "macOS", AppVersion: "26.1", CVEID: "CVE-2", Severity: "LOW", Score: 3.0},
	}}
	var buf bytes.Buffer
	if err := WriteFix(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "cvescan — 0 upgrade commands") {
		t.Errorf("output missing the command count:\n%s", out)
	}
	if !strings.Contains(out, "0 of 2 active findings have a command; 2 do not") {
		t.Errorf("output missing the coverage note:\n%s", out)
	}
}

func TestBuildFixTracksWorstSeverityAndCVEs(t *testing.T) {
	plan := BuildFix([]report.Finding{
		{App: "openssl@3", Source: "homebrew", CVEID: "CVE-1", Severity: "MEDIUM"},
		{App: "openssl@3", Source: "homebrew", CVEID: "CVE-2", Severity: "CRITICAL"},
		{App: "openssl@3", Source: "homebrew", CVEID: "CVE-1", Severity: "LOW"},
		{App: "requests", Source: "pip", CVEID: "CVE-3", Severity: "HIGH", Acknowledged: true},
		{App: "Safari", CVEID: "CVE-4", Severity: "LOW"},
	})
	if plan.Total != 5 || plan.Covered != 3 || plan.Uncovered != 1 || plan.Acked != 1 {
		t.Fatalf("counts = %+v", plan)
	}
	if len(plan.Items) != 1 {
		t.Fatalf("items = %+v, want 1", plan.Items)
	}
	it := plan.Items[0]
	if it.Command != "brew upgrade openssl@3" || it.Severity != "CRITICAL" || len(it.CVEs) != 2 {
		t.Fatalf("item = %+v", it)
	}
}
