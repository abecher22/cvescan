package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func sarifFinding(app, version, cve, severity string, score float64) Finding {
	return Finding{
		App:           app,
		AppVersion:    version,
		CVEID:         cve,
		Severity:      severity,
		Score:         score,
		AffectedRange: "<" + version,
		Description:   severity + " issue in " + app,
		Reference:     "https://example.test/" + strings.ToLower(cve),
	}
}

func TestWriteSARIF(t *testing.T) {
	r := &Result{Findings: []Finding{
		sarifFinding("Safari", "26.1", "CVE-1", "CRITICAL", 9.8),
		sarifFinding("Chrome", "131", "CVE-2", "HIGH", 8.8),
		sarifFinding("Safari", "26.1", "CVE-1", "CRITICAL", 9.8), // same CVE, same app
		sarifFinding("Docker", "4.36", "CVE-3", "MEDIUM", 4.3),
		sarifFinding("Firefox", "133", "CVE-4", "LOW", 3.1),
	}}
	r.Summarize()

	var buf bytes.Buffer
	if err := WriteSARIF(&buf, r); err != nil {
		t.Fatal(err)
	}

	var doc struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name            string `json:"name"`
					SemanticVersion string `json:"semanticVersion"`
					InformationURI  string `json:"informationUri"`
					Rules           []struct {
						ID         string `json:"id"`
						HelpURI    string `json:"helpUri"`
						Properties struct {
							Tags []string `json:"tags"`
						} `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Properties struct {
					SecuritySeverity string `json:"security-severity"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}

	if doc.Version != "2.1.0" {
		t.Fatalf("version = %q, want 2.1.0", doc.Version)
	}
	if !strings.HasPrefix(doc.Schema, "https://") || !strings.Contains(doc.Schema, "sarif-schema-2.1.0") {
		t.Fatalf("schema = %q", doc.Schema)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(doc.Runs))
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Name != "cvescan" {
		t.Fatalf("driver name = %q", run.Tool.Driver.Name)
	}
	if run.Tool.Driver.InformationURI == "" {
		t.Fatal("driver informationUri is empty")
	}

	// One rule per distinct CVE: the duplicate finding shares CVE-1's.
	if len(run.Tool.Driver.Rules) != 4 {
		t.Fatalf("rules = %d, want 4 (one per distinct CVE)", len(run.Tool.Driver.Rules))
	}
	ruleTags := run.Tool.Driver.Rules[0].Properties.Tags
	if len(ruleTags) != 1 || ruleTags[0] != "security" {
		t.Fatalf("rule tags = %v, want [security]", ruleTags)
	}
	if run.Tool.Driver.Rules[0].HelpURI == "" {
		t.Fatal("rule helpUri is empty")
	}

	// One result per finding, levels mirroring the severity bands.
	if len(run.Results) != 5 {
		t.Fatalf("results = %d, want 5", len(run.Results))
	}
	levels := map[string]string{}
	for _, res := range run.Results {
		levels[res.RuleID] = res.Level
	}
	want := map[string]string{
		"CVE-1": "error",   // CRITICAL
		"CVE-2": "error",   // HIGH
		"CVE-3": "warning", // MEDIUM
		"CVE-4": "note",    // LOW
	}
	for cve, level := range want {
		if levels[cve] != level {
			t.Errorf("level for %s = %q, want %q", cve, levels[cve], level)
		}
	}
	// The security-severity property carries the CVSS score.
	for _, res := range run.Results {
		if res.RuleID == "CVE-1" && res.Properties.SecuritySeverity != "9.8" {
			t.Errorf("CVE-1 security-severity = %q, want 9.8", res.Properties.SecuritySeverity)
		}
	}
	// The message names the app, version, CVE, and range.
	msg := run.Results[0].Message.Text
	if !strings.Contains(msg, "Safari 26.1") || !strings.Contains(msg, "CVE-1") || !strings.Contains(msg, "(<26.1)") {
		t.Errorf("message = %q", msg)
	}
}

// TestWriteSARIFLocations checks that every result carries a physical
// location — the target's path when the inventory knows it, the app name
// otherwise — code scanning platforms reject results without one.
func TestWriteSARIFLocations(t *testing.T) {
	r := &Result{Findings: []Finding{
		sarifFinding("Safari", "26.1", "CVE-1", "CRITICAL", 9.8),
		sarifFinding("Chrome", "131", "CVE-2", "HIGH", 8.8),
	}}
	r.Findings[0].Path = "/System/Applications/Safari.app"
	r.Summarize()
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, r); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation *struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
	res := doc.Runs[0].Results
	if len(res) != 2 {
		t.Fatalf("results = %d, want 2", len(res))
	}
	for i, want := range []string{"/System/Applications/Safari.app", "Chrome"} {
		loc := res[i].Locations
		if len(loc) != 1 || loc[0].PhysicalLocation == nil || loc[0].PhysicalLocation.ArtifactLocation.URI != want {
			t.Errorf("result %d location = %+v, want %q", i, loc, want)
		}
	}
}

func TestWriteSARIFNoFindings(t *testing.T) {
	r := &Result{}
	r.Summarize()
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, r); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	// An empty scan still produces a valid document with an empty
	// results array, not an omitted one.
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 0 {
		t.Fatalf("runs = %+v, want one run with an empty results array", doc.Runs)
	}
}

func TestWriteSARIFNoVersionMessage(t *testing.T) {
	r := &Result{Findings: []Finding{{
		App:      "requests",
		CVEID:    "CVE-9",
		Severity: "HIGH",
		Score:    7.5,
	}}}
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "requests is affected by CVE-9") {
		t.Fatalf("message should read without a version: %s", buf.String())
	}
}

func TestSarifVersion(t *testing.T) {
	cases := map[string]string{
		"0.1.0-dev":        "0.1.0-dev",
		"v1.2.3":           "1.2.3",
		"v0.2.0-5-gabc123": "0.2.0-5-gabc123",
		"dev":              "",
		"":                 "",
		"abc123":           "",
	}
	for in, want := range cases {
		if got := sarifVersion(in); got != want {
			t.Errorf("sarifVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSarifFingerprintsAreStableAndDistinct(t *testing.T) {
	// The fingerprint identifies the CVE, the app, and its version: the
	// same finding fingerprints the same, a version bump does not.
	a := sarifFinding("Safari", "26.1", "CVE-1", "CRITICAL", 9.8)
	b := sarifFinding("Safari", "26.1", "CVE-1", "CRITICAL", 9.8)
	c := sarifFinding("Safari", "26.2", "CVE-1", "CRITICAL", 9.8)
	if findingFingerprint(a) != findingFingerprint(b) {
		t.Fatal("the same finding must fingerprint the same")
	}
	if findingFingerprint(a) == findingFingerprint(c) {
		t.Fatal("a version bump must change the fingerprint")
	}

	// The fingerprint rides along on every result.
	r := &Result{Findings: []Finding{a}}
	r.Summarize()
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, r); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				Properties struct {
					Fingerprints map[string]string `json:"partialFingerprints"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	got := doc.Runs[0].Results[0].Properties.Fingerprints["cvescan/v1"]
	if got != findingFingerprint(a) {
		t.Fatalf("result fingerprint = %q, want %q", got, findingFingerprint(a))
	}
}

func TestSarifCarriesExploitIntelligence(t *testing.T) {
	// Enriched findings carry KEV membership and the EPSS probability as
	// properties; unenriched ones carry neither.
	r := &Result{Findings: []Finding{
		{App: "log4j", CVEID: "CVE-2021-44228", Severity: "CRITICAL", Score: 9.8,
			InKEV: true, KEVDueDate: "2026-12-25", EPSS: 0.87},
		{App: "Safari", CVEID: "CVE-2", Severity: "LOW", Score: 3.1},
	}}
	r.Summarize()
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, r); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID     string `json:"ruleId"`
				Properties struct {
					KEV        *bool   `json:"kev"`
					KEVDueDate string  `json:"kevDueDate"`
					EPSS       float64 `json:"epss"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, res := range doc.Runs[0].Results {
		switch res.RuleID {
		case "CVE-2021-44228":
			if res.Properties.KEV == nil || !*res.Properties.KEV {
				t.Errorf("kev = %v, want true", res.Properties.KEV)
			}
			if res.Properties.KEVDueDate != "2026-12-25" {
				t.Errorf("kevDueDate = %q", res.Properties.KEVDueDate)
			}
			if res.Properties.EPSS != 0.87 {
				t.Errorf("epss = %v, want 0.87", res.Properties.EPSS)
			}
		case "CVE-2":
			if res.Properties.KEV != nil {
				t.Errorf("unenriched finding carries kev = %v", *res.Properties.KEV)
			}
			if res.Properties.EPSS != 0 {
				t.Errorf("unenriched finding carries epss = %v", res.Properties.EPSS)
			}
		}
	}
}

func TestSarifReportsScanErrorsAsNotifications(t *testing.T) {
	r := &Result{
		Findings: []Finding{sarifFinding("Safari", "26.1", "CVE-1", "HIGH", 8.0)},
		Errors: []TargetError{
			{App: "Docker", Version: "4.36", Error: "NVD request failed after 6 attempts"},
			{App: "Firefox", Error: "decoding NVD CVE response: unexpected token"},
		},
	}
	r.Summarize()
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, r); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Invocations []struct {
				ToolExecutionNotifications []struct {
					Level   string `json:"level"`
					Message struct {
						Text string `json:"text"`
					} `json:"message"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Runs[0].Invocations) != 1 {
		t.Fatalf("invocations = %+v, want one invocation", doc.Runs[0].Invocations)
	}
	notes := doc.Runs[0].Invocations[0].ToolExecutionNotifications
	if len(notes) != 2 {
		t.Fatalf("notifications = %+v, want 2", notes)
	}
	for _, n := range notes {
		if n.Level != "warning" {
			t.Errorf("notification level = %q, want warning", n.Level)
		}
	}
	if !strings.Contains(notes[0].Message.Text, "Docker 4.36 could not be scanned") {
		t.Errorf("first notification = %q", notes[0].Message.Text)
	}
	if !strings.Contains(notes[1].Message.Text, "Firefox could not be scanned") {
		t.Errorf("second notification = %q", notes[1].Message.Text)
	}
}

func TestWriteSARIFFiltersAcknowledged(t *testing.T) {
	// An acknowledged finding is not reported to the platform — it would
	// keep the alert open forever — and an invocation execution notification
	// carries the exclusion's count.
	r := &Result{Findings: []Finding{
		sarifFinding("Safari", "26.1", "CVE-1", "CRITICAL", 9.8),
		sarifFinding("Chrome", "131", "CVE-2", "HIGH", 8.8),
	}}
	r.Findings[1].Acknowledged = true
	r.Summarize()

	var buf bytes.Buffer
	if err := WriteSARIF(&buf, r); err != nil {
		t.Fatal(err)
	}

	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
			Invocations []struct {
				ToolExecutionNotifications []struct {
					Level   string `json:"level"`
					Message struct {
						Text string `json:"text"`
					} `json:"message"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
	run := doc.Runs[0]
	if len(run.Results) != 1 || run.Results[0].RuleID != "CVE-1" {
		t.Fatalf("results = %+v, want the unacknowledged finding only", run.Results)
	}
	if len(run.Tool.Driver.Rules) != 1 || run.Tool.Driver.Rules[0].ID != "CVE-1" {
		t.Fatalf("rules = %+v, want the CVE-1 rule only", run.Tool.Driver.Rules)
	}
	if len(run.Invocations) != 1 {
		t.Fatalf("invocations = %+v, want one invocation", run.Invocations)
	}
	notes := run.Invocations[0].ToolExecutionNotifications
	if len(notes) != 1 {
		t.Fatalf("notifications = %+v, want one", notes)
	}
	n := notes[0]
	if n.Level != "note" || !strings.Contains(n.Message.Text, "1 finding acknowledged") {
		t.Fatalf("notification = %+v, want the acknowledged count", n)
	}
}
