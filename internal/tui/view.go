package tui

// The view: the screen chrome — header, status line, footer, help — and
// the table vocabulary (columns, cell padding, row layout) both list
// screens render with.

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/version"
)

func (m tuiModel) View() tea.View {
	if m.width == 0 || m.height == 0 {
		v := tea.NewView("starting…")
		v.AltScreen = true
		return v
	}
	if m.mode == tuiIntro {
		v := tea.NewView(m.renderIntroScreen())
		v.AltScreen = true
		return v
	}

	header := m.renderHeader()
	var body string
	switch m.mode {
	case tuiDetail:
		body = m.detail.View()
	case tuiHelp:
		body = m.renderHelp()
	case tuiSoftware:
		body = m.renderSoftware()
	case tuiFix:
		body = m.renderFix()
	default:
		body = m.renderTable()
	}

	// Pad the body to its full height so the status and footer stay at the
	// bottom of the screen.
	bodyLines := strings.Split(body, "\n")
	for len(bodyLines) < m.bodyHeight() {
		bodyLines = append(bodyLines, "")
	}
	if len(bodyLines) > m.bodyHeight() {
		bodyLines = bodyLines[:m.bodyHeight()]
	}

	v := tea.NewView(lipgloss.JoinVertical(lipgloss.Left,
		header,
		strings.Join(bodyLines, "\n"),
		m.renderStatus(),
		m.renderFooter(),
	))
	v.AltScreen = true
	return v
}

func (m tuiModel) renderHeader() string {
	if m.width < 5 {
		// Lipgloss enforces a 5-column minimum box; on anything narrower,
		// render the bare title so the frame cannot overflow.
		return ansi.Truncate(tuiTitleStyle.Render("cvescan"), max(1, m.width), "…")
	}
	// The box's borders add one column on each side, so the width applied
	// to the content is m.width-2 and the padding leaves m.width-4 for
	// text. Every line is truncated to that room so nothing can wrap: a
	// wrapped chrome line would push the frame past the screen height, and
	// the renderer drops the top line of an over-tall frame.
	text := max(1, m.width-4)
	var lines []string
	if m.introFits() {
		// The big banner: the intro's logo, left justified, with a
		// small-print caption carrying the version and tagline. The risk
		// readout sits on the right, vertically centered against the logo
		// when there is room beside it; otherwise a compact form joins
		// the caption.
		logo := introLogoLines()
		block := m.riskBlock()
		side := text-introLogoWidth()-maxLineWidth(block) >= 2
		offset := (len(logo) - len(block)) / 2
		for i, l := range logo {
			line := ansi.Truncate(tuiLogoStyle.Render(l), text, "")
			if side && i >= offset && i-offset < len(block) {
				right := block[i-offset]
				line += strings.Repeat(" ", max(1, text-lipgloss.Width(line)-lipgloss.Width(right))) + right
			}
			lines = append(lines, line)
		}
		caption := fmt.Sprintf("cvescan v%s · %s", version.AppVersion, introTagline)
		room, compact := text, ""
		if !side {
			compact = m.riskCompact()
			if cw := lipgloss.Width(compact); cw+1 >= text {
				compact = ""
			} else {
				room = text - lipgloss.Width(compact) - 1
			}
		}
		captionLine := ansi.Truncate(tuiCaptionStyle.Render(caption), room, "…")
		if compact != "" {
			captionLine += strings.Repeat(" ", max(1, text-lipgloss.Width(captionLine)-lipgloss.Width(compact))) + compact
		}
		lines = append(lines, captionLine)
	} else {
		// The narrow fallback: the one-line title with the compact risk
		// readout right-aligned beside it when it fits.
		title := ansi.Truncate(tuiTitleStyle.Render("cvescan"), text, "…")
		if compact := m.riskCompact(); lipgloss.Width(compact)+1 < text {
			title += strings.Repeat(" ", max(1, text-lipgloss.Width(title)-lipgloss.Width(compact))) + compact
		}
		lines = append(lines, title)
	}
	return tuiHeaderBoxStyle.Width(m.width).Render(strings.Join(lines, "\n"))
}

// maxLineWidth is the widest visible line of lines.
func maxLineWidth(lines []string) int {
	w := 0
	for _, l := range lines {
		if n := lipgloss.Width(l); n > w {
			w = n
		}
	}
	return w
}

// riskValue renders the overall risk readout: the score and its CVSS band,
// following the scanner convention implemented in report.AssessRisk (the
// worst finding's CVSS base score rescaled to 0-100). While a scan is in
// flight with no findings confirmed yet, the score is not known and renders
// as a dash.
func (m tuiModel) riskValue() string {
	if len(m.findings) == 0 && !m.scanDone {
		return tuiCaptionStyle.Render("—/100")
	}
	risk := report.AssessRisk(m.findings)
	return tuiTitleStyle.Render(fmt.Sprintf("%.0f/100", risk.Score)) +
		tuiSepStyle.Render(" · ") + severityStyle(risk.Level).Render(risk.Level)
}

// riskBlock is the header's right-side readout: a dim label over the score,
// with the CVE tally underneath it.
func (m tuiModel) riskBlock() []string {
	block := []string{tuiCaptionStyle.Render("SYSTEM RISK"), m.riskValue()}
	if tally := m.cveCountLine(); tally != "" {
		block = append(block, tally)
	}
	return block
}

// riskCompact is the one-line form of the readout, used when the block does
// not fit beside the logo.
func (m tuiModel) riskCompact() string {
	return tuiCaptionStyle.Render("RISK") + " " + m.riskValue()
}

// severityBands lists the CVSS qualitative bands in display order, worst
// first.
var severityBands = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}

// cveCountLine renders the header's CVE tally: how many CVEs the system has
// and how they break down by severity, each band's count in its band color —
// "12 CVEs · 2C 5H 3M 2L". With a filter active it counts the matching
// findings instead, shown against the whole — "3 of 12 CVEs · …" — so the
// filtered view never reads as the system. It is empty while a scan is in
// flight with nothing confirmed yet.
func (m tuiModel) cveCountLine() string {
	if len(m.findings) == 0 && !m.scanDone {
		return ""
	}
	// The tally follows the filter: the matching rows when one is active,
	// everything otherwise.
	source := m.findings
	if m.filterText != "" {
		source = m.rows
	}
	counts := severityCounts(source)
	// Display order: the known bands worst-first, then any severity outside
	// them — the NVD data is not always tidy — alphabetically, so the
	// breakdown always sums to the total.
	order := append([]string{}, severityBands...)
	for _, s := range slices.Sorted(maps.Keys(counts)) {
		if !slices.Contains(severityBands, s) {
			order = append(order, s)
		}
	}
	var parts []string
	for _, s := range order {
		n := counts[s]
		if n == 0 {
			continue
		}
		letter := "?"
		if rs := []rune(s); len(rs) > 0 {
			letter = string(rs[0])
		}
		parts = append(parts, severityStyle(s).Render(fmt.Sprintf("%d%s", n, letter)))
	}
	noun := "CVEs"
	if len(m.findings) == 1 {
		noun = "CVE"
	}
	head := fmt.Sprintf("%d %s", len(source), noun)
	if m.filterText != "" {
		head = fmt.Sprintf("%d of %d %s", len(source), len(m.findings), noun)
	}
	line := tuiCaptionStyle.Render(head)
	if len(parts) > 0 {
		line += tuiSepStyle.Render(" · ") + strings.Join(parts, " ")
	}
	// The acknowledged count rides beside the breakdown: the decided
	// findings are still findings, they just no longer count.
	if acked := acknowledgedCount(source); acked > 0 {
		line += tuiSepStyle.Render(" · ") + tuiCaptionStyle.Render(fmt.Sprintf("%d acked", acked))
	}
	return line
}

// acknowledgedCount tallies the acknowledged findings.
func acknowledgedCount(findings []report.Finding) int {
	n := 0
	for _, f := range findings {
		if f.Acknowledged {
			n++
		}
	}
	return n
}

// severityCounts tallies the findings by severity.
func severityCounts(findings []report.Finding) map[string]int {
	counts := make(map[string]int)
	for _, f := range findings {
		counts[f.Severity]++
	}
	return counts
}

// ---------------------------------------------------------------------------
// Geometry
// ---------------------------------------------------------------------------

// headerHeight is the height of the header chrome: the boxed logo banner
// when the terminal is wide enough, the boxed one-line title otherwise.
// The box contributes its two border lines.
func (m tuiModel) headerHeight() int {
	n := 1
	if m.introFits() {
		n = len(introLogoLines()) + 1 // logo lines + caption
	}
	return n + 2
}

// bodyHeight is the height of the table/detail area: everything except the
// header, status, and footer lines.
func (m tuiModel) bodyHeight() int {
	h := m.height - m.headerHeight() - 2
	if h < 1 {
		h = 1
	}
	return h
}

// ---------------------------------------------------------------------------
// Table vocabulary
// ---------------------------------------------------------------------------

// column is one column of a list screen's table.
type column struct {
	title string
	width int
}

// renderRowCells lays one table row out: every cell truncated to its
// column and padded, the row truncated to the terminal width, and the
// selected row highlighted. Truncating rather than wrapping keeps an
// over-wide cell from pushing the frame past the screen height, which
// would make the renderer drop the top line.
func renderRowCells(cells []string, cols []column, selected bool, width int) string {
	padded := make([]string, 0, len(cols))
	for i, c := range cols {
		padded = append(padded, padCell(ansi.Truncate(cells[i], c.width, "…"), c.width))
	}
	row := ansi.Truncate(strings.Join(padded, "  "), width, "")
	if selected {
		return tuiSelectStyle.Width(width).Render(padCell(row, width))
	}
	return padCell(row, width)
}

// padCell pads s to w visible columns (ANSI-aware).
func padCell(s string, w int) string {
	if gap := w - lipgloss.Width(s); gap > 0 {
		return s + strings.Repeat(" ", gap)
	}
	return s
}

// ---------------------------------------------------------------------------
// Status, footer, help
// ---------------------------------------------------------------------------

func (m tuiModel) renderStatus() string {
	var text string
	switch {
	case m.filtering:
		text = m.filter.View()
	case m.swFiltering:
		text = m.swFilter.View()
	case m.ackPrompt:
		text = m.ackReason.View()
	default:
		text = m.note
		if text == "" {
			text = " "
		}
		// Keep a multi-line note to its first line.
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			text = text[:i]
		}
	}
	// Truncate rather than wrap, for the same reason as the header.
	text = ansi.Truncate(text, max(1, m.width-2), "…")
	return tuiStatusStyle.Width(m.width).Render(text)
}

func (m tuiModel) renderFooter() string {
	var keys [][2]string
	switch {
	case m.ackPrompt:
		keys = [][2]string{{"enter", "acknowledge"}, {"esc", "cancel"}}
	case m.mode == tuiHelp:
		keys = [][2]string{{"q/esc", "close"}}
	case m.mode == tuiDetail:
		keys = [][2]string{
			{"j/k", "scroll"}, {"tab", "link"}, {"enter", "open"},
			{"a", "ask AI"}, {"x", "ack"}, {"y", "yank"}, {"esc/q", "back"},
		}
	case m.mode == tuiSoftware:
		keys = [][2]string{
			{"j/k", "move"}, {"n/v/d/t", "sort"}, {"e", "extensions"},
			{"R", "rescan"}, {"/", "filter"}, {"esc", "back"}, {"q", "quit"},
		}
	case m.mode == tuiFix:
		keys = [][2]string{
			{"j/k", "move"}, {"enter", "filter"}, {"y", "yank cmd"},
			{"Y", "yank all"}, {"F/esc", "back"}, {"?", "help"}, {"q", "quit"},
		}
	case m.filtering:
		keys = [][2]string{{"enter", "apply"}, {"esc", "clear"}}
	default:
		keys = [][2]string{
			{"j/k", "move"}, {"g/G", "top/bottom"}, {"/", "filter"},
			{"S/o/a/v/c/f", "sort"},
			{"s", "software"}, {"F", "fix"}, {"R", "rescan"}, {"r", "resume"},
			{"x", "ack"}, {"enter", "details"},
			{"y", "yank"}, {"?", "help"}, {"q", "quit"},
		}
	}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, tuiKeyStyle.Render(k[0])+" "+k[1])
	}
	bar := strings.Join(parts, tuiSepStyle.Render("  ·  "))
	bar = ansi.Truncate(bar, max(1, m.width-2), "…")
	return tuiFooterStyle.Width(m.width).Render(bar)
}

func (m tuiModel) renderHelp() string {
	section := func(name string, keys [][2]string) []string {
		lines := []string{"", tuiHelpSectionStyle.Render(name)}
		for _, k := range keys {
			lines = append(lines, "  "+tuiKeyStyle.Render(fmt.Sprintf("%-9s", k[0]))+" "+k[1])
		}
		return lines
	}
	var lines []string
	lines = append(lines, "", tuiTitleStyle.Render(" cvescan keys "))
	lines = append(lines, section("list view", [][2]string{
		{"j/↓  k/↑", "move"},
		{"g / G", "top / bottom"},
		{"ctrl-d/u", "half page"},
		{"/", "filter"},
		{"S", "sort by severity"},
		{"o", "sort by score"},
		{"a", "sort by app"},
		{"v", "sort by version"},
		{"c", "sort by CVE"},
		{"f", "sort by affected range"},
		{"(same key again)", "reverse the direction"},
		{"s", "installed software"},
		{"F", "upgrade commands (--fix)"},
		{"R", "rescan from scratch"},
		{"r", "resume interrupted scan"},
		{"enter / d", "CVE details"},
		{"x", "acknowledge the selected CVE"},
		{"x (again)", "remove its acknowledgement"},
		{"y", "yank CVE as JSON"},
		{"?", "this help"},
		{"q", "quit"},
	})...)
	lines = append(lines, section("installed software", [][2]string{
		{"j/↓  k/↑", "move"},
		{"g / G", "top / bottom"},
		{"ctrl-d/u", "half page"},
		{"n", "sort by name"},
		{"v", "sort by version"},
		{"d", "sort by installed date"},
		{"t", "sort by type"},
		{"(same key again)", "reverse the direction"},
		{"e", "browser extensions only"},
		{"R", "rescan the software list"},
		{"/", "filter"},
		{"s / esc", "back to findings"},
		{"q", "quit"},
	})...)
	lines = append(lines, section("upgrade commands", [][2]string{
		{"j/↓  k/↑", "move"},
		{"g / G", "top / bottom"},
		{"enter", "filter findings to package"},
		{"y / Y", "yank command / yank all"},
		{"F / esc", "back to findings"},
		{"q", "quit"},
	})...)
	lines = append(lines, section("CVE details", [][2]string{
		{"j/k", "scroll"},
		{"g / G", "top / bottom"},
		{"ctrl-d/u", "half page"},
		{"tab / S-tab", "next / previous link"},
		{"enter / o", "open focused link in browser"},
		{"a", "ask AI (xai/chatgpt/gemini/…)"},
		{"x", "acknowledge the selected CVE"},
		{"y", "yank CVE as JSON"},
		{"esc", "cancel AI / back"},
		{"q", "back"},
	})...)
	lines = append(lines, "", tuiStatusStyle.Render(" press q, esc, or ? to close "))
	return strings.Join(lines, "\n")
}
