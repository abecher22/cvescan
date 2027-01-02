package tui

// The CVE detail pane: opening a finding's detail, keeping its viewport in
// step with the model, and rendering everything the scan kept about the
// CVE — including the exploit intelligence (CISA KEV, EPSS).

import (
	"fmt"
	"strings"

	"charm.land/bubbles/v2/viewport"
	"charm.land/lipgloss/v2"

	"github.com/abecher22/cvescan/internal/ack"
	"github.com/abecher22/cvescan/internal/remediate"
	"github.com/abecher22/cvescan/internal/report"
)

// openDetail builds the detail pane for the selected finding.
func (m *tuiModel) openDetail() {
	m.cancelAI()
	f := m.rows[m.nav.cursor]
	m.detailLinks = append([]string(nil), f.References...)
	if len(m.detailLinks) > 0 {
		m.linkIdx = 0
	} else {
		m.linkIdx = -1
	}
	m.ruleTips = remediate.Rules(f)
	m.aiTips = nil
	if tips, ok := aiClient.Cached(f); ok {
		m.aiTips = tips
	}
	m.detail = viewport.New(viewport.WithWidth(max(20, m.width-4)), viewport.WithHeight(m.bodyHeight()))
	m.refreshDetail(false)
}

// refreshDetail redraws the detail viewport for the current finding and
// focused link. When scrollToLink is set, the viewport moves so the focused
// reference stays visible.
func (m *tuiModel) refreshDetail(scrollToLink bool) {
	if len(m.rows) == 0 || m.nav.cursor >= len(m.rows) {
		return
	}
	f := m.rows[m.nav.cursor]
	w := max(20, m.width-4)
	// The acknowledgement rides into the pane when the finding carries
	// one: when it was recorded, the reason, and the expiry.
	ackNote := ""
	if f.Acknowledged {
		if e, ok := ack.Find(m.acks, f.CVEID, f.App); ok {
			ackNote = ackNoteText(e)
		} else {
			ackNote = "acknowledged"
		}
	}
	content, linkLine := detailContent(f, w, m.linkIdx, m.ruleTips, m.aiTips, ackNote)
	y := m.detail.YOffset()
	m.detail.SetWidth(w)
	m.detail.SetHeight(m.bodyHeight())
	m.detail.SetContent(content)
	if scrollToLink && linkLine >= 0 {
		bh := m.bodyHeight()
		if linkLine < y {
			m.detail.SetYOffset(linkLine)
		} else if linkLine >= y+bh {
			m.detail.SetYOffset(max(0, linkLine-bh+1))
		}
	} else if !scrollToLink {
		// Preserve scroll when redrawing after AI tips arrive mid-view.
		if len(m.aiTips) > 0 && y > 0 {
			m.detail.SetYOffset(y)
		} else {
			m.detail.GotoTop()
		}
	} else {
		m.detail.SetYOffset(y)
	}
}

// ---------------------------------------------------------------------------
// Detail content
// ---------------------------------------------------------------------------

// detailContent renders the full detail pane for a finding: everything the
// scan kept about the CVE. selectedLink is the focused reference index
// (-1 for none). ackNote is the pre-rendered acknowledgement text, "" when
// the finding carries none. The returned linkLine is the 0-based content
// line of that focused reference, or -1 when none is focused.
func detailContent(f report.Finding, width, selectedLink int, ruleTips, aiTips []string, ackNote string) (content string, linkLine int) {
	if width < 20 {
		width = 20
	}
	var b strings.Builder
	linkLine = -1
	line := 0
	write := func(s string) {
		b.WriteString(s)
		line += strings.Count(s, "\n")
	}

	// Title line: CVE id, severity band, score.
	write(detailTitleStyle.Render(f.CVEID))
	write("   ")
	write(severityStyle(f.Severity).Render(strings.ToUpper(f.Severity)))
	write("  ")
	write(detailDimStyle.Render(fmt.Sprintf("%.1f", f.Score)))
	write("\n")
	write(detailDimStyle.Render(strings.Repeat("─", min(width, 72))))
	write("\n\n")

	field := func(name, value string) {
		write(detailDimStyle.Render(fmt.Sprintf("%-11s", name)) + "  " + value + "\n")
	}

	appLine := f.App
	if f.Extension {
		appLine += "  " + detailDimStyle.Render("(browser extension)")
	}
	field("App", appLine+"  "+detailDimStyle.Render(f.AppVersion))
	field("Affected", f.AffectedRange)
	if f.Published != "" {
		field("Published", dateOnly(f.Published))
	}
	if f.LastModified != "" {
		field("Modified", dateOnly(f.LastModified))
	}
	cvss := fmt.Sprintf("%.1f %s", f.Score, f.Severity)
	if f.CVSSVersion != "" {
		cvss += "  " + detailDimStyle.Render("(CVSS "+f.CVSSVersion+")")
	}
	field("CVSS", severityStyle(f.Severity).Render(cvss))
	if f.CVSSVector != "" {
		field("Vector", detailVectorStyle.Render(f.CVSSVector))
	}
	if ackNote != "" {
		field("Ack", tuiAckedStyle.Render(ackNote))
	}

	if f.InKEV || f.EPSS > 0 {
		write("\n")
		write(detailSectionStyle.Render("Exploit intelligence"))
		write("\n")
		if f.InKEV {
			du := ""
			if f.KEVDueDate != "" {
				du = " — remediate by " + f.KEVDueDate
			}
			field("CISA KEV", "⚡ confirmed exploited in the wild"+du)
		}
		if f.EPSS > 0 {
			field("EPSS", fmt.Sprintf("%.2f — probability of exploitation in the next 30 days", f.EPSS))
		}
	}

	if f.Description != "" {
		write("\n")
		write(detailSectionStyle.Render("Description"))
		write("\n")
		write(indentBlock(wrapText(f.Description, width-4), "  ") + "\n")
	}

	if rec := recommendationsSection(width, ruleTips, aiTips); rec != "" {
		write(rec)
	}

	if len(f.References) > 0 {
		write("\n")
		write(detailSectionStyle.Render("References"))
		write("\n")
		for i, r := range f.References {
			bullet := detailDimStyle.Render("•")
			if i == selectedLink {
				bullet = tuiKeyStyle.Render("▸")
				linkLine = line
			}
			write("  " + bullet + " " + renderLink(r, i == selectedLink) + "\n")
		}
	}
	return b.String(), linkLine
}

// recommendationsSection renders the Recommendations section: the
// deterministic rule tips, then any AI suggestions (or the prompt to ask
// for them). It is "" when there are no tips at all.
func recommendationsSection(width int, ruleTips, aiTips []string) string {
	if len(ruleTips) == 0 && len(aiTips) == 0 {
		return ""
	}
	var b strings.Builder
	writeTip := func(bullet, tip string) {
		wrapped := wrapText(tip, max(8, width-6))
		parts := strings.Split(wrapped, "\n")
		b.WriteString("  " + bullet + " " + parts[0] + "\n")
		for _, p := range parts[1:] {
			b.WriteString("    " + p + "\n")
		}
	}
	b.WriteString("\n")
	b.WriteString(detailSectionStyle.Render("Recommendations"))
	b.WriteString("\n")
	for _, tip := range ruleTips {
		writeTip(detailDimStyle.Render("•"), tip)
	}
	if len(aiTips) > 0 {
		b.WriteString("\n")
		b.WriteString(detailDimStyle.Render("  AI suggestions (advisory)"))
		b.WriteString("\n")
		for _, tip := range aiTips {
			writeTip(tuiKeyStyle.Render("•"), tip)
		}
	} else {
		b.WriteString("\n")
		b.WriteString(detailDimStyle.Render("  Press a to ask AI for more tips (xai, chatgpt, gemini, claude, antigravity, opencode)."))
		b.WriteString("\n")
	}
	return b.String()
}

// renderLink styles a reference URL as a hyperlink. Supporting terminals
// also get an OSC 8 hyperlink so a mouse click opens the URL directly.
func renderLink(url string, selected bool) string {
	style := detailLinkStyle
	if selected {
		style = detailLinkSelectedStyle
	}
	text := style.Render(url)
	return "\x1b]8;;" + url + "\x1b\\" + text + "\x1b]8;;\x1b\\"
}

// truncateURL shortens a URL for status-line feedback.
func truncateURL(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	if n < 2 {
		return s[:n]
	}
	return s[:n-1] + "…"
}

// dateOnly keeps the date part of an NVD timestamp
// ("2026-05-14T10:15:11.123" → "2026-05-14").
func dateOnly(s string) string {
	if len(s) >= 10 && s[4] == '-' && s[7] == '-' {
		return s[:10]
	}
	return s
}

// ackNoteText renders the acknowledgement for the detail pane: when it was
// recorded, the reason if one was given, and the expiry if the entry has
// one.
func ackNoteText(e ack.Entry) string {
	var b strings.Builder
	b.WriteString("acknowledged")
	if e.Acknowledged != "" {
		b.WriteString(" " + dateOnly(e.Acknowledged))
	}
	if e.Reason != "" {
		b.WriteString(" — " + e.Reason)
	}
	if e.Expires != "" {
		b.WriteString(" (expires " + e.Expires + ")")
	}
	return b.String()
}

// wrapText wraps s to lines of at most width visible columns, breaking on
// word boundaries where possible.
func wrapText(s string, width int) string {
	if width < 1 {
		width = 1
	}
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			lines = append(lines, "")
			continue
		}
		line := words[0]
		for _, w := range words[1:] {
			if lipgloss.Width(line)+1+lipgloss.Width(w) > width {
				lines = append(lines, line)
				line = w
			} else {
				line += " " + w
			}
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// indentBlock prefixes every line of s with prefix.
func indentBlock(s, prefix string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return strings.Join(lines, "\n")
}
