package osv

import (
	"encoding/json"
	"testing"
)

// TestCVSS3BaseScore checks the formula against vectors whose base scores
// are published by FIRST.org and NVD.
func TestCVSS3BaseScore(t *testing.T) {
	cases := []struct {
		vector string
		want   float64
	}{
		// AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H — the classic 9.8.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		// Log4Shell's vector (scope changed): the maximum 10.0.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0},
		// Availability-only read: 7.5.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5},
		// Local, low-privilege, confidentiality-low: 3.3.
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 3.3},
		// CVSS 3.0 vectors share the 3.1 formula.
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		// No impact at all: 0.0.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0},
		// A bare numeric score is accepted.
		{"9.8", 9.8},
	}
	for _, c := range cases {
		got, ok := CVSS3BaseScore(c.vector)
		if !ok {
			t.Errorf("CVSS3BaseScore(%q): not ok", c.vector)
			continue
		}
		if got != c.want {
			t.Errorf("CVSS3BaseScore(%q) = %v, want %v", c.vector, got, c.want)
		}
	}
}

func TestCVSS3BaseScoreRejectsGarbage(t *testing.T) {
	for _, bad := range []string{
		"",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",     // missing A
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // unknown AV
		"CVSS:3.1/AV:N/AC:L/PR:Z/UI:N/S:U/C:H/I:H/A:H", // unknown PR
		"hello",
		"11.0", // out of range
	} {
		if _, ok := CVSS3BaseScore(bad); ok {
			t.Errorf("CVSS3BaseScore(%q) should not be ok", bad)
		}
	}
}

func TestSeverityFromScore(t *testing.T) {
	cases := []struct {
		score float64
		want  string
	}{
		{9.8, "CRITICAL"}, {9.0, "CRITICAL"},
		{7.5, "HIGH"}, {7.0, "HIGH"},
		{4.0, "MEDIUM"}, {3.9, "LOW"}, {0.1, "LOW"},
		{0.0, "NONE"},
	}
	for _, c := range cases {
		if got := severityFromScore(c.score); got != c.want {
			t.Errorf("severityFromScore(%v) = %q, want %q", c.score, got, c.want)
		}
	}
}

func TestScoreInfoPrefersCVSSVector(t *testing.T) {
	v := Vuln{
		ID: "GHSA-test",
		Severity: []Severity{
			{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"},
			{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		},
	}
	info := v.ScoreInfo()
	if info.Score != 9.8 || info.Severity != "CRITICAL" {
		t.Fatalf("ScoreInfo = %+v, want 9.8 CRITICAL", info)
	}
	if info.Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Fatalf("Vector = %q", info.Vector)
	}
	if info.Version != "3.1" {
		t.Fatalf("Version = %q, want 3.1", info.Version)
	}
}

// TestScoreInfoFallsBackToLabel covers advisories whose only rating is the
// data source's label (a CVSS 4.0 vector or none at all). The finding is
// scored at the bottom of its band, so a CRITICAL label never ranks below a
// scored finding.
func TestScoreInfoFallsBackToLabel(t *testing.T) {
	v := Vuln{
		ID:               "GHSA-test",
		Severity:         []Severity{{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"}},
		DatabaseSpecific: json.RawMessage(`{"severity":"MODERATE"}`),
	}
	info := v.ScoreInfo()
	if info.Severity != "MEDIUM" || info.Score != 4.0 {
		t.Fatalf("ScoreInfo = %+v, want MEDIUM scored at the band floor", info)
	}
	if severityFromScore(info.Score) != "MEDIUM" {
		t.Fatalf("band floor %v does not round-trip to its band", info.Score)
	}

	crit := Vuln{DatabaseSpecific: json.RawMessage(`{"severity":"CRITICAL"}`)}
	if info := crit.ScoreInfo(); info.Score != 9.0 || info.Severity != "CRITICAL" {
		t.Fatalf("CRITICAL label = %+v, want 9.0 CRITICAL", info)
	}

	none := Vuln{ID: "GHSA-bare"}
	if info := none.ScoreInfo(); info.Severity != "NONE" {
		t.Fatalf("bare advisory Severity = %q, want NONE", info.Severity)
	}
}

func TestCVEAlias(t *testing.T) {
	v := Vuln{ID: "PYSEC-2026-1872", Aliases: []string{"GHSA-9hjg-9r4m-mvj7", "CVE-2024-47081"}}
	if got := v.CVEAlias(); got != "CVE-2024-47081" {
		t.Fatalf("CVEAlias = %q, want the CVE alias", got)
	}
	v2 := Vuln{ID: "RUSTSEC-2024-0336"}
	if got := v2.CVEAlias(); got != "RUSTSEC-2024-0336" {
		t.Fatalf("CVEAlias = %q, want the OSV ID when unaliased", got)
	}
}

func TestDescription(t *testing.T) {
	v := Vuln{Summary: "short", Details: "long"}
	if got := v.Description(); got != "short" {
		t.Fatalf("Description = %q, want the summary", got)
	}
	v2 := Vuln{Details: "long"}
	if got := v2.Description(); got != "long" {
		t.Fatalf("Description = %q, want the details without a summary", got)
	}
}

func TestAffectedRange(t *testing.T) {
	v := Vuln{Affected: []Affected{{
		Package: AffectedPackage{Name: "golang.org/x/crypto", Ecosystem: "Go"},
		Ranges:  []Range{{Events: []Event{{Introduced: "0"}, {Fixed: "0.52.0"}}}},
	}}}
	if got := v.AffectedRange("Go", "golang.org/x/crypto"); got != "<0.52.0" {
		t.Fatalf("AffectedRange = %q, want <0.52.0", got)
	}

	bounded := Vuln{Affected: []Affected{{
		Package: AffectedPackage{Name: "requests", Ecosystem: "PyPI"},
		Ranges: []Range{
			{Events: []Event{{Introduced: "4.0.0"}, {Fixed: "4.1.0"}}},
			{Events: []Event{{Introduced: "4.0.0"}, {Fixed: "4.1.0"}}}, // duplicate
			{Events: []Event{{Introduced: "2.0.0"}}},                   // open-ended
		},
	}}}
	if got := bounded.AffectedRange("PyPI", "requests"); got != ">=4.0.0,<4.1.0 | >=2.0.0" {
		t.Fatalf("AffectedRange = %q", got)
	}

	// A foreign package name yields nothing of its own, but the query
	// matched the package, so the advisory's ranges still describe it.
	if got := v.AffectedRange("npm", "lodash"); got != "<0.52.0" {
		t.Fatalf("AffectedRange (foreign name) = %q, want the ranges anyway", got)
	}

	versions := Vuln{Affected: []Affected{{
		Package:  AffectedPackage{Name: "left-pad", Ecosystem: "npm"},
		Versions: []string{"1.3.0"},
	}}}
	if got := versions.AffectedRange("npm", "left-pad"); got != "1.3.0" {
		t.Fatalf("AffectedRange = %q, want the version list", got)
	}

	empty := Vuln{ID: "GHSA-empty"}
	if got := empty.AffectedRange("npm", "x"); got != "unknown" {
		t.Fatalf("AffectedRange = %q, want unknown", got)
	}
}
