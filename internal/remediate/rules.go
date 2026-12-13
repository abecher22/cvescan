// Package remediate produces remediation recommendations for CVE findings:
// instant rule-based tips, plus optional on-demand AI suggestions.
package remediate

import (
	"fmt"
	"strings"

	"github.com/abecher22/cvescan/internal/report"
)

// Disclaimer is always appended to rule-based tips so AI output (when used)
// is clearly advisory.
const Disclaimer = "AI suggestions (key a) are advisory — verify before applying changes."

// Rules returns deterministic remediation tips for a finding.
func Rules(f report.Finding) []string {
	var tips []string

	if f.Extension {
		tips = append(tips, "Update or remove the extension in the browser's extension manager; host-app CVEs may not apply to the extension itself.")
	}

	apple := strings.EqualFold(f.App, "macOS") ||
		strings.HasPrefix(strings.ToLower(f.App), "apple ") ||
		strings.EqualFold(f.App, "Safari") ||
		strings.EqualFold(f.App, "Mail") ||
		strings.EqualFold(f.App, "Notes")
	if apple || strings.EqualFold(f.App, "macOS") {
		tips = append(tips, "Apply the latest macOS security update (System Settings → General → Software Update).")
	}

	if bound, ok := upperBound(f.AffectedRange); ok {
		tips = append(tips, fmt.Sprintf(
			"Upgrade %s past %s if the vendor has released that version (installed: %s).",
			f.App, bound, nonempty(f.AppVersion, "unknown")))
	}

	if len(tips) == 0 {
		tips = append(tips, "Check the vendor's site or the References below for a patched build; prefer upgrading over workarounds.")
	} else if !f.Extension && !apple {
		tips = append(tips, "Prefer upgrading to a patched build from the vendor over temporary workarounds.")
	}

	if len(f.References) > 0 {
		tips = append(tips, "Review the References below for vendor advisories and fixed-version notes.")
	}

	tips = append(tips, Disclaimer)
	return tips
}

// upperBound extracts a simple upper version bound from ranges like "<18.0",
// ">=10.15,<12.0", or the " | "-joined segments of an OSV advisory.
func upperBound(rng string) (string, bool) {
	rng = strings.TrimSpace(rng)
	if rng == "" || rng == "all versions" {
		return "", false
	}
	parts := strings.FieldsFunc(rng, func(r rune) bool { return r == ',' || r == '|' })
	for _, p := range parts {
		p = strings.TrimSpace(p)
		switch {
		case strings.HasPrefix(p, "<=") && len(p) > 2:
			return strings.TrimSpace(p[2:]), true
		case strings.HasPrefix(p, "<") && len(p) > 1:
			return strings.TrimSpace(p[1:]), true
		}
	}
	return "", false
}

func nonempty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
