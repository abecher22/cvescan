package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/abecher22/cvescan/internal/ack"
	"github.com/abecher22/cvescan/internal/nvd"
	"github.com/abecher22/cvescan/internal/severity"
	"github.com/abecher22/cvescan/internal/util"
)

// SchemaVersion identifies the --json output format. It is stamped on
// every JSON cvescan writes and back-filled when older files are loaded,
// so consumers can tell which shape a document has. It is bumped on
// breaking changes only: optional fields added along the way (the errors
// list, the exploit-intelligence fields) ride the version they ship in.
const SchemaVersion = 1

// Finding is one CVE that affects one installed target.
type Finding struct {
	App        string `json:"app"`
	AppVersion string `json:"appVersion"`
	// Source names the inventory the finding came from — the package or
	// formula manager that installed the software ("homebrew", "dpkg",
	// "pip", …) — so remediation can turn it into the exact upgrade
	// command. Empty for the built-in OS target and browser extensions.
	Source string `json:"source,omitempty"`
	// Extension marks findings whose target is a browser extension rather
	// than an application.
	Extension bool `json:"extension,omitempty"`
	// Path is where the target lives — the app bundle or package location,
	// or the lock/manifest file for repository dependencies — so the
	// SARIF output can point each result at it. Empty when the inventory
	// has no location for the target.
	Path          string   `json:"path,omitempty"`
	CVEID         string   `json:"cveId"`
	Severity      string   `json:"severity"`
	Score         float64  `json:"score"`
	AffectedRange string   `json:"affectedRange"`
	Description   string   `json:"description"`
	Reference     string   `json:"reference,omitempty"`
	References    []string `json:"references,omitempty"`
	CVSSVector    string   `json:"cvssVector,omitempty"`
	CVSSVersion   string   `json:"cvssVersion,omitempty"`
	Published     string   `json:"published,omitempty"`
	LastModified  string   `json:"lastModified,omitempty"`
	// InKEV marks a finding whose CVE is in the CISA Known Exploited
	// Vulnerabilities catalog — confirmed exploited in the wild.
	InKEV bool `json:"kev,omitempty"`
	// KEVDueDate is the catalog's remediation due date for the CVE
	// (YYYY-MM-DD); empty when the CVE is not in the catalog.
	KEVDueDate string `json:"kevDueDate,omitempty"`
	// EPSS is the FIRST.org Exploit Prediction Scoring System probability
	// (0-1) that the CVE is exploited in the wild within 30 days; 0 when
	// no score is published.
	EPSS float64 `json:"epss,omitempty"`
	// Acknowledged marks a finding the user has acknowledged on this
	// machine: it stays in the report, marked, but drops out of the risk
	// score, the summary, the --fail-on gate, and the SARIF output.
	Acknowledged bool `json:"acked,omitempty"`
}

// TargetError records a scan target that could not be scanned — an NVD
// lookup that failed, for instance. The scan still completes with the
// targets that did answer; the errors tell a consumer which parts of the
// system went unchecked.
type TargetError struct {
	App     string `json:"app"`
	Version string `json:"version,omitempty"`
	Error   string `json:"error"`
}

// Result is the complete output of a scan.
type Result struct {
	// SchemaVersion identifies the --json output format (see SchemaVersion).
	SchemaVersion int `json:"schemaVersion"`

	ScanTime  time.Time `json:"scanTime"`
	OSVersion string    `json:"osVersion"`
	// Image names the container image a --image scan checked, fully
	// qualified. It is empty for inventory and --repo scans.
	Image string `json:"image,omitempty"`
	// AppsScanned is the number of scan targets checked: the installed
	// applications on a host scan, the image's packages on a --image scan.
	AppsScanned       int            `json:"appsScanned"`
	ExtensionsScanned int            `json:"extensionsScanned"`
	Findings          []Finding      `json:"findings"`
	Summary           map[string]int `json:"summary,omitempty"`
	Risk              RiskAssessment `json:"risk"`
	Skipped           []string       `json:"skippedApps,omitempty"`
	// Errors lists the scan targets that failed to scan. A run with errors
	// is incomplete: those targets were never checked, not
	// checked-and-clean.
	Errors []TargetError `json:"errors,omitempty"`
	// Acknowledged is the number of findings the user has acknowledged:
	// they are listed in Findings (marked) but excluded from the summary,
	// the risk score, the --fail-on gate, and the SARIF output.
	Acknowledged int `json:"acknowledged,omitempty"`
	// Diff is set when the run compared this scan against a previous one
	// (--diff). It is omitted otherwise, and is not carried over when a
	// saved result is loaded — the diff belongs to the run that computed
	// it; --diff recomputes one.
	Diff *Diff `json:"diff,omitempty"`

	// Repos names the repository paths a --repo scan discovered
	// dependencies in. It is empty for inventory scans.
	Repos []string `json:"repos,omitempty"`
	// DepsScanned is the number of dependencies a --repo scan checked
	// against OSV.dev. It is 0 for inventory scans.
	DepsScanned int `json:"depsScanned,omitempty"`
}

// UnmarshalJSON accepts the osVersion key and the macOSVersion key that
// earlier releases saved, so --load keeps reporting older files
// consistently.
func (r *Result) UnmarshalJSON(data []byte) error {
	type plain Result // avoids the method's recursion
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*r = Result(p)
	if r.OSVersion == "" {
		var legacy struct {
			MacOSVersion string `json:"macOSVersion"`
		}
		if err := json.Unmarshal(data, &legacy); err == nil {
			r.OSVersion = legacy.MacOSVersion
		}
	}
	return nil
}

// RiskAssessment is the overall security-risk posture of the scanned system,
// derived from the findings using industry-standard conventions (see
// assessRisk).
type RiskAssessment struct {
	// Score is the overall risk on a 0-100 scale, where 100 is the worst
	// possible. It is the worst finding's CVSS base score rescaled to 0-100.
	Score float64 `json:"score"`
	// Level is the CVSS qualitative band of the worst finding: CRITICAL,
	// HIGH, MEDIUM, LOW, or NONE when there are no findings.
	Level string `json:"level"`
	// WorstCVE and WorstApp identify the finding the score is anchored to.
	WorstCVE string `json:"worstCve,omitempty"`
	WorstApp string `json:"worstApp,omitempty"`
}

// buildFinding converts an NVD CVE that matched a target into a Finding.
func BuildFinding(app, appVersion, source, path string, extension bool, cve nvd.CVE, affectedRange string) Finding {
	metric := bestMetric(cve)
	return Finding{
		App:           app,
		AppVersion:    appVersion,
		Source:        source,
		Path:          path,
		Extension:     extension,
		CVEID:         cve.ID,
		Severity:      metric.Severity,
		Score:         metric.Score,
		AffectedRange: affectedRange,
		Description:   englishDescription(cve),
		Reference:     firstReference(cve),
		References:    allReferences(cve),
		CVSSVector:    metric.Vector,
		CVSSVersion:   metric.Version,
		Published:     cve.Published,
		LastModified:  cve.LastModified,
	}
}

// allReferences returns every reference URL of a CVE.
func allReferences(cve nvd.CVE) []string {
	if len(cve.References) == 0 {
		return nil
	}
	refs := make([]string, 0, len(cve.References))
	for _, r := range cve.References {
		refs = append(refs, r.URL)
	}
	return refs
}

// cvssInfo is the most informative CVSS metric of a CVE.
type cvssInfo struct {
	Score    float64
	Severity string
	Vector   string
	Version  string
}

// bestMetric picks the most informative CVSS metric available for a CVE,
// preferring CVSS 4.0, then 3.1, 3.0, then 2.0. A "Primary" metric is
// preferred over vendor-supplied "Secondary" ones.
func bestMetric(cve nvd.CVE) cvssInfo {
	for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		metrics := cve.Metrics[key]
		if len(metrics) == 0 {
			continue
		}
		m := metrics[0]
		for _, candidate := range metrics {
			if strings.EqualFold(candidate.Type, "Primary") {
				m = candidate
				break
			}
		}
		label := strings.ToUpper(strings.TrimSpace(m.CVSSData.BaseSeverity))
		if label == "" {
			label = severity.FromScore(m.CVSSData.BaseScore)
		}
		return cvssInfo{
			Score:    m.CVSSData.BaseScore,
			Severity: label,
			Vector:   m.CVSSData.VectorString,
			Version:  m.CVSSData.Version,
		}
	}
	return cvssInfo{Severity: "NONE"}
}

func englishDescription(cve nvd.CVE) string {
	for _, d := range cve.Descriptions {
		if d.Lang == "en" {
			return d.Value
		}
	}
	if len(cve.Descriptions) > 0 {
		return cve.Descriptions[0].Value
	}
	return ""
}

func firstReference(cve nvd.CVE) string {
	if len(cve.References) == 0 {
		return ""
	}
	return cve.References[0].URL
}

// SeverityAtLeast reports whether a severity label reaches the named band
// (critical, high, medium, or low), matched case-insensitively. An unknown
// band or an unranked severity (NONE, missing) never matches.
func SeverityAtLeast(sev, band string) bool {
	need := severity.Rank(strings.ToUpper(strings.TrimSpace(band)))
	if need == 0 {
		return false
	}
	return severity.Rank(sev) >= need
}

// SortFindings orders findings by severity, then app name, then score, then
// CVE ID.
func SortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if ri, rj := severity.Rank(a.Severity), severity.Rank(b.Severity); ri != rj {
			return ri > rj
		}
		if ai, bi := strings.ToLower(a.App), strings.ToLower(b.App); ai != bi {
			return ai < bi
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.CVEID < b.CVEID
	})
}

func (r *Result) Summarize() {
	r.Summary = make(map[string]int)
	r.Acknowledged = 0
	for _, f := range r.Findings {
		if f.Acknowledged {
			// An acknowledged finding is decided: it never counts
			// toward the summary or the risk score.
			r.Acknowledged++
			continue
		}
		r.Summary[f.Severity]++
	}
	r.Risk = AssessRisk(r.Findings)
}

// MarkAcknowledged stamps the findings the acknowledgement list covers and
// reports how many it marked. An entry acknowledges a finding when its CVE
// matches and its app is empty or matches; an expired entry acknowledges
// nothing. The flags are re-derived from the list, so a finding whose entry
// was removed is unmarked again.
func MarkAcknowledged(findings []Finding, entries []ack.Entry) int {
	now := time.Now()
	marked := 0
	for i := range findings {
		f := &findings[i]
		f.Acknowledged = false
		for _, e := range entries {
			if e.Matches(f.CVEID, f.App, now) {
				f.Acknowledged = true
				break
			}
		}
		if f.Acknowledged {
			marked++
		}
	}
	return marked
}

// assessRisk computes the system's overall risk from its findings, using
// industry-standard conventions:
//
//   - CVSS (FIRST.org) is the standard metric for scoring a vulnerability,
//     and every finding carries its CVSS base score (0.0-10.0).
//   - A system's single risk figure is anchored to its worst vulnerability —
//     the convention scanners such as Nessus, Qualys, and OpenVAS use when
//     they assign a host one "risk factor". The worst CVSS is rescaled to a
//     0-100 score (score = CVSS * 10).
//   - The level is the CVSS qualitative band of that worst finding:
//     CRITICAL >= 9.0, HIGH >= 7.0, MEDIUM >= 4.0, LOW > 0, NONE = 0.
//
// Acknowledged findings never anchor the risk: they are decided, so the
// score answers "what is left to act on". With no active findings the system
// scores 0 / NONE.
func AssessRisk(findings []Finding) RiskAssessment {
	var worst *Finding
	for i := range findings {
		f := &findings[i]
		if f.Acknowledged {
			continue
		}
		if worst == nil || f.Score > worst.Score {
			worst = f
		}
	}
	if worst == nil {
		return RiskAssessment{Score: 0, Level: "NONE"}
	}
	score := worst.Score * 10
	if score > 100 {
		score = 100
	}
	return RiskAssessment{
		Score:    score,
		Level:    severity.FromScore(worst.Score),
		WorstCVE: worst.CVEID,
		WorstApp: worst.App,
	}
}

// writeFindingsTable prints the findings: severity, score, app, version,
// CVE, and affected range columns, with a truncated description line under
// each row. An acknowledged finding stays in the table, marked: it is
// decided, not hidden.
func writeFindingsTable(w io.Writer, r *Result) {
	appW, verW := len("APP"), len("VERSION")
	for _, f := range r.Findings {
		if len(f.App) > appW {
			appW = len(f.App)
		}
		if len(f.AppVersion) > verW {
			verW = len(f.AppVersion)
		}
	}
	fmt.Fprintf(w, "%-8s  %5s  %-*s  %-*s  %-16s  %s\n",
		"SEVERITY", "SCORE", appW, "APP", verW, "VERSION", "CVE", "AFFECTED")
	for _, f := range r.Findings {
		acked := ""
		if f.Acknowledged {
			acked = "  [acked]"
		}
		fmt.Fprintf(w, "%-8s  %5.1f  %-*s  %-*s  %-16s  %s%s\n",
			f.Severity, f.Score, appW, f.App, verW, f.AppVersion, f.CVEID, f.AffectedRange, acked)
		if f.Description != "" {
			fmt.Fprintf(w, "          %s\n", util.TruncateWords(f.Description, 100))
		}
	}
}

// writeTable prints a human-readable report.
func WriteTable(w io.Writer, r *Result, verbose bool) {
	fmt.Fprintf(w, "cvescan — %s\n", r.ScanTime.Local().Format("2006-01-02 15:04 MST"))
	extSeg := ""
	if r.ExtensionsScanned > 0 {
		extSeg = fmt.Sprintf(" | %d extensions scanned", r.ExtensionsScanned)
	}
	osSeg := ""
	if r.OSVersion != "" {
		osSeg = r.OSVersion + " | "
	}
	ackedSeg := ""
	if r.Acknowledged > 0 {
		ackedSeg = fmt.Sprintf(" | %d acknowledged", r.Acknowledged)
	}
	if len(r.Repos) > 0 {
		repoNoun := "repositories"
		if len(r.Repos) == 1 {
			repoNoun = "repository"
		}
		fmt.Fprintf(w, "%d %s scanned | %d dependencies checked | %d findings%s\n\n",
			len(r.Repos), repoNoun, r.DepsScanned, len(r.Findings), ackedSeg)
	} else if r.Image != "" {
		fmt.Fprintf(w, "image %s %s%d packages scanned | %d findings%s\n\n",
			r.Image, osSeg, r.AppsScanned, len(r.Findings), ackedSeg)
	} else {
		fmt.Fprintf(w, "%s%d apps scanned%s | %d findings%s\n\n", osSeg, r.AppsScanned, extSeg, len(r.Findings), ackedSeg)
	}

	if len(r.Findings) == 0 {
		switch {
		case len(r.Repos) > 0:
			fmt.Fprintln(w, "No known CVEs matched the pinned dependencies.")
		case r.Image != "":
			fmt.Fprintln(w, "No known CVEs matched the packages in the image.")
		default:
			fmt.Fprintln(w, "No known CVEs matched the installed software.")
		}
	} else {
		writeFindingsTable(w, r)
	}

	if len(r.Summary) > 0 {
		var parts []string
		for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"} {
			if n := r.Summary[sev]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(sev)))
			}
		}
		fmt.Fprintf(w, "\nSummary: %s\n", strings.Join(parts, ", "))
	}
	if r.Acknowledged > 0 {
		noun := "findings"
		if r.Acknowledged == 1 {
			noun = "finding"
		}
		fmt.Fprintf(w, "%d %s acknowledged — excluded from the risk score and --fail-on\n",
			r.Acknowledged, noun)
	}
	if len(r.Skipped) > 0 {
		fmt.Fprintf(w, "%d items had no matching CPE in the NVD dictionary.\n", len(r.Skipped))
		if verbose {
			for _, name := range r.Skipped {
				fmt.Fprintf(w, "  - %s\n", name)
			}
		} else {
			fmt.Fprintln(w, "  (use --verbose to list them)")
		}
	}
	if len(r.Errors) > 0 {
		fmt.Fprintf(w, "%d target(s) could not be scanned — the results below are incomplete.\n", len(r.Errors))
		if verbose {
			for _, e := range r.Errors {
				target := e.App
				if e.Version != "" {
					target += " " + e.Version
				}
				fmt.Fprintf(w, "  - %s: %s\n", target, e.Error)
			}
		} else {
			fmt.Fprintln(w, "  (use --verbose to list them)")
		}
	}

	// What changed since the previous scan, when one was compared against.
	writeDiff(w, r.Diff)

	// The overall risk score is the headline result, so it comes last.
	fmt.Fprintf(w, "\nSYSTEM RISK SCORE: %.0f/100 (%s)\n", r.Risk.Score, r.Risk.Level)
	if r.Risk.WorstCVE != "" {
		fmt.Fprintf(w, "worst finding: %s in %s\n", r.Risk.WorstCVE, r.Risk.WorstApp)
	}
}

// writeJSON prints the machine-readable report.
func WriteJSON(w io.Writer, r *Result, verbose bool) error {
	out := *r
	// The JSON declares the schema of the document being written.
	out.SchemaVersion = SchemaVersion
	if out.Findings == nil {
		out.Findings = []Finding{}
	}
	if !verbose {
		out.Skipped = nil
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// Load reads a scan result previously written with --json. Findings are
// re-sorted and the summary re-derived so an older file still reports
// consistently.
func Load(path string) (*Result, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var result Result
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if result.SchemaVersion == 0 {
		result.SchemaVersion = SchemaVersion // written before schemaVersion existed
	}
	// A diff in the file described the run that saved it, not this one;
	// --diff recomputes one against whatever runs now.
	result.Diff = nil
	SortFindings(result.Findings)
	result.Summarize()
	return &result, nil
}
