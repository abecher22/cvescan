package tui

// The findings list screen: filtering, the cursor over the rows, and the
// table rendering. The software screen (software.go) shares the listWindow
// and the table vocabulary in view.go.

import (
	"cmp"
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/severity"
	"github.com/abecher22/cvescan/internal/version"
)

// ---------------------------------------------------------------------------
// Rows, cursor, and filtering
// ---------------------------------------------------------------------------

// rebuildRows applies the current filter and the active sort key to the
// findings and refreshes the visible rows, clamping the cursor. With no sort
// key set the rows keep the report's own order (severity first while a scan
// builds, the saved order when a result is loaded).
func (m *tuiModel) rebuildRows() {
	kept := filterFindings(m.findings, m.filterText)
	if m.sortKey != "" {
		// Sort a copy so the cached master list keeps its own order.
		sorted := append([]report.Finding(nil), kept...)
		sortFindings(sorted, m.sortKey, m.sortDesc)
		kept = sorted
	}
	m.rows = kept
	m.nav.clamp(len(m.rows))
	m.rebuildFix()
}

// filterFindings keeps the findings matching the query (case-insensitive
// substring over CVE ID, app, version, severity, and affected range). An
// empty query keeps everything.
func filterFindings(findings []report.Finding, query string) []report.Finding {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return findings
	}
	var kept []report.Finding
	for _, f := range findings {
		if strings.Contains(strings.ToLower(f.CVEID), q) ||
			strings.Contains(strings.ToLower(f.App), q) ||
			strings.Contains(strings.ToLower(f.AppVersion), q) ||
			strings.Contains(strings.ToLower(f.Severity), q) ||
			strings.Contains(strings.ToLower(f.AffectedRange), q) {
			kept = append(kept, f)
		}
	}
	return kept
}

// sortFindings orders findings by key, reversed when desc is set. It is a
// stable sort, so findings that compare equal keep the order rebuildRows
// handed it.
func sortFindings(items []report.Finding, key string, desc bool) {
	sort.SliceStable(items, func(i, j int) bool {
		c := compareFindings(items[i], items[j], key)
		if desc {
			return c > 0
		}
		return c < 0
	})
}

// compareFindings compares two findings by the active sort key, falling back
// to app name and CVE ID so the order is deterministic.
func compareFindings(a, b report.Finding, key string) int {
	var c int
	switch key {
	case "severity":
		c = severity.Rank(a.Severity) - severity.Rank(b.Severity)
	case "score":
		c = cmp.Compare(a.Score, b.Score)
	case "app":
		c = strings.Compare(strings.ToLower(a.App), strings.ToLower(b.App))
	case "version":
		c = version.Compare(a.AppVersion, b.AppVersion)
	case "cve":
		c = strings.Compare(a.CVEID, b.CVEID)
	case "affected":
		c = strings.Compare(a.AffectedRange, b.AffectedRange)
	}
	if c == 0 {
		c = strings.Compare(strings.ToLower(a.App), strings.ToLower(b.App))
	}
	if c == 0 {
		c = strings.Compare(a.CVEID, b.CVEID)
	}
	return c
}

// sortLabel names a sort key for the status line.
func sortLabel(key string) string {
	switch key {
	case "severity":
		return "severity"
	case "score":
		return "score"
	case "app":
		return "app"
	case "version":
		return "version"
	case "cve":
		return "CVE"
	case "affected":
		return "affected range"
	default:
		return key
	}
}

// sortTitleKey maps a findings column title to its sort key.
func sortTitleKey(title string) string {
	switch title {
	case "SEVERITY":
		return "severity"
	case "SCORE":
		return "score"
	case "APP":
		return "app"
	case "VERSION":
		return "version"
	case "CVE":
		return "cve"
	case "AFFECTED":
		return "affected"
	default:
		return ""
	}
}

// moveCursor shifts the selection and keeps it visible.
func (m *tuiModel) moveCursor(n int) {
	m.nav.move(len(m.rows), m.bodyHeight(), n)
}

// clearFilter removes the active filter and rebuilds the rows from the top.
func (m *tuiModel) clearFilter() {
	m.filterText = ""
	m.filter.SetValue("")
	m.rebuildRows()
	m.nav.gotoTop()
	m.note = "filter cleared"
}

// ensureCursorVisible scrolls the row window so the cursor is on screen.
func (m *tuiModel) ensureCursorVisible() {
	m.nav.ensureVisible(m.bodyHeight())
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

// findingColumns sizes the table columns: fixed widths for severity, score,
// and CVE; content-driven (capped) widths for app and version; whatever
// room is left goes to the affected range. On very narrow terminals the
// optional columns are dropped so the essential ones always fit.
func findingColumns(rows []report.Finding, width int) []column {
	appW, verW := len("APP"), len("VERSION")
	for _, f := range rows {
		if n := lipgloss.Width(f.App); n > appW {
			appW = n
		}
		if n := lipgloss.Width(f.AppVersion); n > verW {
			verW = n
		}
	}
	appW = min(appW, 28)
	verW = min(verW, 16)

	// The CVE column grows by two when any row carries an acknowledgement:
	// the checkmark needs room beside the ID.
	cveW := 16
	for _, f := range rows {
		if f.Acknowledged {
			cveW = 18
			break
		}
	}

	// 8 + 5 + app + ver + cve + five 2-space gaps + 1 margin
	affW := width - (8 + 5 + appW + verW + cveW + 10 + 1)
	for affW < 8 && appW > 10 {
		appW--
		affW++
	}
	for affW < 8 && verW > 8 {
		verW--
		affW++
	}

	cols := []column{
		{"SEVERITY", 8},
		{"SCORE", 5},
		{"APP", appW},
	}
	if width >= 56 {
		cols = append(cols, column{"VERSION", verW})
	}
	cols = append(cols, column{"CVE", cveW})
	if affW >= 8 {
		cols = append(cols, column{"AFFECTED", affW})
	}
	return cols
}

func (m tuiModel) renderTable() string {
	cols := findingColumns(m.rows, m.width)

	var hdr []string
	for _, c := range cols {
		// The active sort column is marked with an underline, matching the
		// software screen.
		style := tuiHeaderRowStyle
		if sortTitleKey(c.title) == m.sortKey {
			style = tuiHeaderRowStyle.Underline(true)
		}
		hdr = append(hdr, padCell(style.Render(c.title), c.width))
	}
	lines := []string{strings.Join(hdr, "  ")}

	if len(m.rows) == 0 {
		return strings.Join(append(lines, m.renderEmptyRow()), "\n")
	}

	end := min(len(m.rows), m.nav.scroll+m.bodyHeight()-1)
	for i := m.nav.scroll; i < end; i++ {
		lines = append(lines, m.renderRow(cols, i))
	}
	return strings.Join(lines, "\n")
}

// renderEmptyRow is the placeholder shown when no rows match.
func (m tuiModel) renderEmptyRow() string {
	var msg string
	switch {
	case m.filterText != "" && len(m.findings) > 0:
		msg = fmt.Sprintf("no CVEs match %q", m.filterText)
	case !m.scanDone && m.scanTotal > 0:
		msg = fmt.Sprintf("scanning %d/%d — %s", m.scanCurrent, m.scanTotal, m.scanName)
	case !m.scanDone:
		msg = "enumerating installed software…"
	case len(m.findings) == 0:
		msg = "no known CVEs matched the installed software"
	default:
		msg = " "
	}
	return tuiStatusStyle.Render(msg)
}

func (m tuiModel) renderRow(cols []column, i int) string {
	f := m.rows[i]
	cells := make([]string, 0, len(cols))
	for _, c := range cols {
		var cell string
		switch c.title {
		case "SEVERITY":
			cell = severityStyle(f.Severity).Render(f.Severity)
		case "SCORE":
			cell = fmt.Sprintf("%.1f", f.Score)
		case "APP":
			cell = f.App
		case "VERSION":
			cell = f.AppVersion
		case "CVE":
			cell = tuiCVEStyle.Render(f.CVEID)
			if f.InKEV {
				// A lightning bolt marks a CVE the CISA catalog
				// confirms is exploited in the wild.
				cell += " ⚡"
			}
			if f.Acknowledged {
				// A checkmark marks a CVE the user has acknowledged:
				// decided, not hidden.
				cell += tuiAckedStyle.Render(" ✓")
			}
		case "AFFECTED":
			cell = tuiAffectedStyle.Render(f.AffectedRange)
		}
		cells = append(cells, cell)
	}
	if f.Acknowledged {
		// The row renders dimmed except for its severity and the CVE
		// marker: the band is still factual, the finding is decided.
		for j, c := range cols {
			switch c.title {
			case "SCORE", "APP", "VERSION":
				cells[j] = tuiAckedStyle.Render(cells[j])
			}
		}
	}
	return renderRowCells(cells, cols, i == m.nav.cursor, m.width)
}
