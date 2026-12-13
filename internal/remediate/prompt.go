package remediate

import (
	"fmt"
	"strings"

	"github.com/abecher22/cvescan/internal/report"
)

const systemPrompt = `You are a security assistant. Given a CVE finding for software installed on this machine, suggest 3-5 short, actionable remediation steps. Use plain bullet lines starting with "- ". No preamble, no markdown headings, no code fences. Be specific to the app and version when possible. Treat advice as advisory.`

func userPrompt(f report.Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "CVE: %s\n", f.CVEID)
	fmt.Fprintf(&b, "App: %s %s\n", f.App, f.AppVersion)
	if f.Extension {
		b.WriteString("Type: browser extension\n")
	}
	fmt.Fprintf(&b, "Severity: %s (%.1f)\n", f.Severity, f.Score)
	if f.InKEV {
		b.WriteString("Exploit intelligence: confirmed exploited in the wild (CISA KEV")
		if f.KEVDueDate != "" {
			fmt.Fprintf(&b, ", remediate by %s", f.KEVDueDate)
		}
		b.WriteString(").\n")
	}
	if f.EPSS > 0 {
		fmt.Fprintf(&b, "EPSS: %.2f probability of exploitation in the next 30 days\n", f.EPSS)
	}
	fmt.Fprintf(&b, "Affected range: %s\n", f.AffectedRange)
	desc := strings.TrimSpace(f.Description)
	if len(desc) > 800 {
		desc = desc[:800] + "…"
	}
	if desc != "" {
		fmt.Fprintf(&b, "Description: %s\n", desc)
	}
	refs := f.References
	if len(refs) > 5 {
		refs = refs[:5]
	}
	if len(refs) > 0 {
		b.WriteString("References:\n")
		for _, r := range refs {
			fmt.Fprintf(&b, "- %s\n", r)
		}
	}
	return b.String()
}

func parseTips(content string) []string {
	var tips []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		for _, prefix := range []string{"- ", "* ", "• "} {
			if strings.HasPrefix(line, prefix) {
				line = strings.TrimSpace(line[len(prefix):])
				break
			}
		}
		// Numbered lists: "1. foo"
		if len(line) > 2 && line[0] >= '1' && line[0] <= '9' && (line[1] == '.' || line[1] == ')') {
			line = strings.TrimSpace(line[2:])
		}
		if line == "" {
			continue
		}
		tips = append(tips, line)
		if len(tips) >= 8 {
			break
		}
	}
	return tips
}
