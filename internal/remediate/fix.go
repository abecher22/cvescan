package remediate

// The --fix report: the upgrade commands for a result's findings. The
// commands come from UpgradeCommand — the inventory names the manager that
// installed each piece of software, and this turns that into what to run.

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/severity"
)

// FixItem is one deduplicated upgrade command in a FixPlan, together with
// the package metadata and active CVEs it addresses.
type FixItem struct {
	Command  string
	App      string
	Source   string
	Severity string
	CVEs     []string
}

// FixPlan is the deduplicated upgrade plan for a set of findings, paired
// with the counts of covered, uncovered, and acknowledged findings.
type FixPlan struct {
	Items     []FixItem
	Total     int
	Covered   int
	Uncovered int
	Acked     int
}

// BuildFix computes the deduplicated upgrade commands for findings in their
// own order (severity first for a finished scan). Acknowledged findings are
// decided and left out; findings without a package manager command are
// counted as uncovered.
func BuildFix(findings []report.Finding) FixPlan {
	plan := FixPlan{Total: len(findings)}
	byCmd := make(map[string]int)
	for _, f := range findings {
		if f.Acknowledged {
			plan.Acked++
			continue
		}
		cmd := UpgradeCommand(f)
		if cmd == "" {
			plan.Uncovered++
			continue
		}
		plan.Covered++
		if idx, ok := byCmd[cmd]; ok {
			item := &plan.Items[idx]
			if severity.Rank(f.Severity) > severity.Rank(item.Severity) {
				item.Severity = f.Severity
			}
			if f.CVEID != "" && !slices.Contains(item.CVEs, f.CVEID) {
				item.CVEs = append(item.CVEs, f.CVEID)
			}
			continue
		}
		byCmd[cmd] = len(plan.Items)
		var cves []string
		if f.CVEID != "" {
			cves = []string{f.CVEID}
		}
		plan.Items = append(plan.Items, FixItem{
			Command:  cmd,
			App:      f.App,
			Source:   f.Source,
			Severity: f.Severity,
			CVEs:     cves,
		})
	}
	return plan
}

// Summary returns the coverage sentence describing how many active findings
// have an upgrade command, how many do not, and how many acknowledged
// findings were left out.
func (p FixPlan) Summary() string {
	var b strings.Builder
	// The noun follows the total and the verb the count, so the singular
	// cases read as well as the plural ones.
	covVerb, uncVerb := "have", "do"
	if p.Covered == 1 {
		covVerb = "has"
	}
	if p.Uncovered == 1 {
		uncVerb = "does"
	}
	active := p.Covered + p.Uncovered
	fmt.Fprintf(&b, "%d of %d active %s %s a command",
		p.Covered, active, plural(active, "finding", "findings"), covVerb)
	if p.Uncovered > 0 {
		fmt.Fprintf(&b, "; %d %s not — app bundles, the built-in OS, and browser extensions are updated outside a package manager",
			p.Uncovered, uncVerb)
	}
	b.WriteString(".")
	if p.Acked > 0 {
		fmt.Fprintf(&b, " %d acknowledged %s %s left out.",
			p.Acked, plural(p.Acked, "finding", "findings"), plural(p.Acked, "was", "were"))
	}
	return b.String()
}

// WriteFix prints the upgrade commands for a result's findings: one command
// per line, deduplicated, in the findings' own order (severity first).
// Acknowledged findings are decided and left out; findings with no package
// manager to upgrade through are counted, not listed. The report is advice:
// it says what to verify and run, and never executes anything itself.
func WriteFix(w io.Writer, r *report.Result) error {
	var findings []report.Finding
	if r != nil {
		findings = r.Findings
	}
	plan := BuildFix(findings)

	var b strings.Builder
	if plan.Total == 0 {
		b.WriteString("cvescan — no findings: nothing to upgrade\n")
	} else {
		fmt.Fprintf(&b, "cvescan — %d upgrade %s\n", len(plan.Items), plural(len(plan.Items), "command", "commands"))
		for _, it := range plan.Items {
			fmt.Fprintf(&b, "\n%s", it.Command)
		}
		fmt.Fprintf(&b, "\n\n%s\nVerify each command before running it.\n", plan.Summary())
	}
	_, err := fmt.Fprint(w, b.String())
	return err
}

// plural returns the singular or the plural of word, picked by n.
func plural(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}
