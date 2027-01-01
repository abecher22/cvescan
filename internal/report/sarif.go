package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/abecher22/cvescan/internal/util"
	"github.com/abecher22/cvescan/internal/version"
)

// sarifSchema is the SARIF 2.1.0 schema every consumer validates against.
const sarifSchema = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

// WriteSARIF prints the result as a SARIF 2.1.0 document — the format code
// scanning platforms (GitHub's, for one) ingest. Each CVE becomes a rule;
// each finding becomes a result referencing it, carrying the CVSS score in
// the security-severity property platforms sort and filter by, and a stable
// fingerprint platforms dedupe across uploads with. Findings without a CVE
// ID (an OSV record with no CVE alias) keep their own ID as the rule. Scan
// targets that failed to scan are reported as invocation execution
// notifications, so an incomplete scan is visible to the platform too.
// Acknowledged findings are not reported — a platform would keep them open
// as alerts — and an execution notification carries the exclusion's count.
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
	acked := 0
	for _, f := range r.Findings {
		if f.Acknowledged {
			// An acknowledged finding is decided on this machine:
			// it is not reported to the platform, which would keep
			// it open as an alert. The execution notification below
			// keeps the exclusion visible.
			acked++
			continue
		}
		if _, ok := ruleIndex[f.CVEID]; !ok {
			ruleIndex[f.CVEID] = len(run.Tool.Driver.Rules)
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRuleFor(f))
		}
		run.Results = append(run.Results, sarifResultFor(f))
	}
	// Run-level notes live on the invocation, not the run: SARIF 2.1.0 has
	// no run-level "notifications" property, and a platform rejects the
	// whole document over one it does not recognize.
	notifications := []sarifNotification{}
	if acked > 0 {
		noun := "findings"
		if acked == 1 {
			noun = "finding"
		}
		notifications = append(notifications, sarifNotification{
			Level:   "note",
			Message: sarifMessage{Text: fmt.Sprintf("%d %s acknowledged and not reported", acked, noun)},
		})
	}
	for _, e := range r.Errors {
		target := e.App
		if e.Version != "" {
			target += " " + e.Version
		}
		notifications = append(notifications, sarifNotification{
			Level:   "warning",
			Message: sarifMessage{Text: fmt.Sprintf("%s could not be scanned: %s", target, e.Error)},
		})
	}
	if len(notifications) > 0 {
		run.Invocations = []sarifInvocation{{
			ToolExecutionNotifications: notifications,
		}}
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
// findings notes. Every result carries a physical location — code scanning
// platforms reject results without one (GitHub: GH1001) — pointing at the
// target the finding affects, or at the app itself when no location is
// known.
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

	props := map[string]any{
		// The property code scanning platforms read the numeric
		// severity from; a scoreless finding reports 0.0.
		"security-severity": fmt.Sprintf("%.1f", f.Score),
		// A stable fingerprint of the finding: platforms dedupe
		// across uploads with it, so re-uploading the same scan
		// does not re-report every finding as new. The fingerprint
		// names the CVE, the app, and its version — not the
		// severity or the exploit intelligence, which may be
		// refined between scans without making the finding new.
		"partialFingerprints": map[string]string{
			"cvescan/v1": findingFingerprint(f),
		},
	}
	// Exploit intelligence, when the scan enriched the finding: KEV
	// membership and the EPSS probability, for platforms and readers
	// that filter on them.
	if f.InKEV {
		props["kev"] = true
		if f.KEVDueDate != "" {
			props["kevDueDate"] = f.KEVDueDate
		}
	}
	if f.EPSS > 0 {
		props["epss"] = f.EPSS
	}

	// The artifact location: the target's path when the inventory
	// knows it, the app name otherwise (the OS itself and browser
	// extensions have no on-disk location).
	uri := f.Path
	if uri == "" {
		uri = f.App
	}

	return sarifResult{
		RuleID:     f.CVEID,
		Level:      level,
		Message:    sarifMessage{Text: msg.String()},
		Properties: props,
		Locations: []sarifLocation{{
			PhysicalLocation: &sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: uri},
			},
		}},
	}
}

// findingFingerprint is the stable identity of a finding: its CVE ID, the
// app it affects, and the installed version.
func findingFingerprint(f Finding) string {
	sum := sha256.Sum256([]byte(f.CVEID + "\x00" + f.App + "\x00" + f.AppVersion))
	return hex.EncodeToString(sum[:])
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
	Tool        sarifTool         `json:"tool"`
	Results     []sarifResult     `json:"results"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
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

// sarifLocation, sarifPhysicalLocation, and sarifArtifactLocation are the
// minimal physical location GitHub code scanning requires on every result:
// an artifact URI pointing at where the affected target lives.
type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifMessage    `json:"message"`
	Properties map[string]any  `json:"properties,omitempty"`
	Locations  []sarifLocation `json:"locations,omitempty"`
}

// sarifInvocation records one execution of the tool. SARIF hangs the
// run-level notes a scanner wants to surface — here, the targets it could
// not scan and the findings it excluded — off the invocation's execution
// notifications.
type sarifInvocation struct {
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

// sarifNotification is a tool-execution note: cvescan uses it to report the
// scan targets it could not scan and the findings it excluded.
type sarifNotification struct {
	Level   string       `json:"level"`
	Message sarifMessage `json:"message"`
}
