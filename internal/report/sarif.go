package report

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/abecher22/cvescan/internal/util"
	"github.com/abecher22/cvescan/internal/version"
)

// sarifSchema is the SARIF 2.1.0 schema every consumer validates against.
const sarifSchema = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

// WriteSARIF prints the result as a SARIF 2.1.0 document — the format code
// scanning platforms (GitHub's, for one) ingest. Each CVE becomes a rule;
// each finding becomes a result referencing it, carrying the CVSS score in
// the security-severity property platforms sort and filter by. Findings
// without a CVE ID (an OSV record with no CVE alias) keep their own ID as
// the rule.
func WriteSARIF(w io.Writer, r *Result) error {
	doc := sarifDocument{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:            "cvescan",
				SemanticVersion: sarifVersion(version.AppVersion),
				InformationURI:  "https://github.com/abecher22/cvescan",
			}},
			Results: []sarifResult{},
		}},
	}
	run := &doc.Runs[0]
	ruleIndex := make(map[string]int, len(r.Findings))
	for _, f := range r.Findings {
		if _, ok := ruleIndex[f.CVEID]; !ok {
			ruleIndex[f.CVEID] = len(run.Tool.Driver.Rules)
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRuleFor(f))
		}
		run.Results = append(run.Results, sarifResultFor(f))
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// sarifRuleFor describes the CVE a finding belongs to. One rule is declared
// per distinct CVE ID; the first finding carrying it supplies the
// description and reference.
func sarifRuleFor(f Finding) sarifRule {
	rule := sarifRule{
		ID:         f.CVEID,
		Properties: map[string]any{"tags": []string{"security"}},
	}
	if f.Description != "" {
		rule.ShortDescription = sarifMessage{Text: util.TruncateWords(f.Description, 120)}
		rule.FullDescription = &sarifMessage{Text: f.Description}
	}
	if f.Reference != "" {
		rule.HelpURI = f.Reference
	}
	return rule
}

// sarifResultFor renders one finding. The SARIF level mirrors the severity
// band: CRITICAL and HIGH are errors, MEDIUM a warning, LOW and unrated
// findings notes.
func sarifResultFor(f Finding) sarifResult {
	level := "note"
	switch f.Severity {
	case "CRITICAL", "HIGH":
		level = "error"
	case "MEDIUM":
		level = "warning"
	}

	var msg strings.Builder
	fmt.Fprintf(&msg, "%s", f.App)
	if f.AppVersion != "" {
		fmt.Fprintf(&msg, " %s", f.AppVersion)
	}
	fmt.Fprintf(&msg, " is affected by %s", f.CVEID)
	if f.AffectedRange != "" {
		fmt.Fprintf(&msg, " (%s)", f.AffectedRange)
	}

	return sarifResult{
		RuleID:  f.CVEID,
		Level:   level,
		Message: sarifMessage{Text: msg.String()},
		Properties: map[string]any{
			// The property code scanning platforms read the numeric
			// severity from; a scoreless finding reports 0.0.
			"security-severity": fmt.Sprintf("%.1f", f.Score),
		},
	}
}

// semverPattern matches the start of a semantic version.
var semverPattern = regexp.MustCompile(`^\d+\.\d+\.\d+`)

// sarifVersion returns v for the SARIF semanticVersion field when it looks
// like a semantic version, and "" otherwise: the version stamp is a git
// description ("v0.2.0-5-gabc1234", "dev") that is not always a valid
// semantic version, and a malformed field is worse than an absent one.
func sarifVersion(v string) string {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if semverPattern.MatchString(v) {
		return v
	}
	return ""
}

// ---------------------------------------------------------------------------
// SARIF 2.1.0 document types
// ---------------------------------------------------------------------------

type sarifDocument struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	InformationURI  string      `json:"informationUri"`
	Rules           []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifMessage   `json:"shortDescription,omitempty"`
	FullDescription  *sarifMessage  `json:"fullDescription,omitempty"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string         `json:"ruleId"`
	Level      string         `json:"level"`
	Message    sarifMessage   `json:"message"`
	Properties map[string]any `json:"properties,omitempty"`
}
