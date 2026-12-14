package tui

// The findings list screen: filtering, the cursor over the rows, and the
// table rendering. The software screen (software.go) shares the listWindow
// and the table vocabulary in view.go.

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/abecher22/cvescan/internal/report"
)

// ---------------------------------------------------------------------------
// Rows, cursor, and filtering
// ---------------------------------------------------------------------------

// rebuildRows applies the current filter to the findings and refreshes the
// visible rows, clamping the cursor.
func (m *tuiModel) rebuildRows() {
	m.rows = filterFindings(m.findings, m.filterText)
	m.nav.clamp(len(m.rows))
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

// moveCursor shifts the selection and keeps it visible.
func (m *tuiModel) moveCursor(n int) {
	m.nav.move(len(m.rows), m.bodyHeight(), n)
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

	// 8 + 5 + app + ver + 16 + five 2-space gaps + 1 margin
	affW := width - (8 + 5 + appW + verW + 16 + 10 + 1)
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
	cols = append(cols, column{"CVE", 16})
	if affW >= 8 {
		cols = append(cols, column{"AFFECTED", affW})
	}
	return cols
}

func (m tuiModel) renderTable() string {
	cols := findingColumns(m.rows, m.width)

	var hdr []string
	for _, c := range cols {
		hdr = append(hdr, padCell(tuiHeaderRowStyle.Render(c.title), c.width))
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
		case "AFFECTED":
			cell = tuiAffectedStyle.Render(f.AffectedRange)
		}
		cells = append(cells, cell)
	}
	return renderRowCells(cells, cols, i == m.nav.cursor, m.width)
}
