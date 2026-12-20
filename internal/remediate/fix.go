package remediate

// The --fix report: the upgrade commands for a result's findings. The
// commands come from UpgradeCommand — the inventory names the manager that
// installed each piece of software, and this turns that into what to run.

import (
	"fmt"
	"io"
	"strings"

	"github.com/abecher22/cvescan/internal/report"
)

// WriteFix prints the upgrade commands for a result's findings: one command
// per line, deduplicated, in the findings' own order (severity first).
// Acknowledged findings are decided and left out; findings with no package
// manager to upgrade through are counted, not listed. The report is advice:
// it says what to verify and run, and never executes anything itself.
func WriteFix(w io.Writer, r *report.Result) error {
	var (
		cmds      []string
		seen      = make(map[string]bool)
		covered   int // active findings with a command
		uncovered int // active findings without one
		acked     int // decided findings, left out
	)
	for _, f := range r.Findings {
		if f.Acknowledged {
			acked++
			continue
		}
		cmd := UpgradeCommand(f)
		if cmd == "" {
			uncovered++
			continue
		}
		covered++
		if !seen[cmd] {
			seen[cmd] = true
			cmds = append(cmds, cmd)
		}
	}

	var b strings.Builder
	if len(r.Findings) == 0 {
		b.WriteString("cvescan — no findings: nothing to upgrade\n")
	} else {
		noun := "commands"
		if len(cmds) == 1 {
			noun = "command"
		}
		fmt.Fprintf(&b, "cvescan — %d upgrade %s\n", len(cmds), noun)
		for _, c := range cmds {
			fmt.Fprintf(&b, "\n%s", c)
		}
		// The coverage note. The noun follows the total and the verb the
		// count, so the singular cases read as well as the plural ones.
		covVerb, uncVerb := "have", "do"
		if covered == 1 {
			covVerb = "has"
		}
		if uncovered == 1 {
			uncVerb = "does"
		}
		fmt.Fprintf(&b, "\n\n%d of %d active %s %s a command",
			covered, covered+uncovered, plural(covered+uncovered, "finding", "findings"), covVerb)
		if uncovered > 0 {
			fmt.Fprintf(&b, "; %d %s not — app bundles, the built-in OS, and browser extensions are updated outside a package manager", uncovered, uncVerb)
		}
		b.WriteString(".")
		if acked > 0 {
			fmt.Fprintf(&b, " %d acknowledged %s %s left out.",
				acked, plural(acked, "finding", "findings"), plural(acked, "was", "were"))
		}
		b.WriteString("\nVerify each command before running it.\n")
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
