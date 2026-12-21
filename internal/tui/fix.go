package tui

// The upgrade commands (--fix) screen: deduplicated package-manager upgrade
// commands derived from the active findings, with clipboard yank for a
// single command or the whole list. It shares listWindow and the table
// vocabulary in view.go with the findings and software screens.

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/abecher22/cvescan/internal/remediate"
)

// rebuildFix refreshes the upgrade plan from the session's findings and
// clamps the fix-screen cursor.
func (m *tuiModel) rebuildFix() {
	m.fixPlan = remediate.BuildFix(m.findings)
	m.fixNav.clamp(len(m.fixPlan.Items))
}

// enterFix opens the upgrade commands screen with a status summary.
func (m tuiModel) enterFix() (tea.Model, tea.Cmd) {
	m.rebuildFix()
	m.mode = tuiFix
	n := len(m.fixPlan.Items)
	switch {
	case len(m.findings) == 0 && !m.scanDone:
		m.note = "scanning for findings…"
	case n == 0:
		m.note = "no package-manager upgrade commands for current findings"
	case n == 1:
		m.note = "1 upgrade command — verify before running"
	default:
		m.note = fmt.Sprintf("%d upgrade commands — verify before running", n)
	}
	return m, nil
}

// handleFixKey processes keys while the upgrade commands screen is open.
func (m tuiModel) handleFixKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q", "ctrl+c":
		return m, tea.Quit
	case "F", "esc":
		m.mode = tuiScan
	case "?":
		m.helpFrom = tuiFix
		m.mode = tuiHelp
	case "j", "down":
		m.moveFixCursor(1)
	case "k", "up":
		m.moveFixCursor(-1)
	case "g":
		m.fixNav.gotoTop()
	case "G":
		m.fixNav.gotoBottom(len(m.fixPlan.Items))
		m.ensureFixCursorVisible()
	case "pgdown", "ctrl+d":
		m.moveFixCursor(max(1, m.fixRowCapacity()/2))
	case "pgup", "ctrl+u":
		m.moveFixCursor(-max(1, m.fixRowCapacity()/2))
	case "y":
		return m.yankFixSelected()
	case "Y":
		return m.yankFixAll()
	case "enter":
		if len(m.fixPlan.Items) > 0 && m.fixNav.cursor < len(m.fixPlan.Items) {
			app := m.fixPlan.Items[m.fixNav.cursor].App
			m.filterText = app
			m.filter.SetValue(app)
			m.rebuildRows()
			m.nav.gotoTop()
			m.mode = tuiScan
			m.note = fmt.Sprintf("filtered to %s (%d findings)", app, len(m.rows))
		}
	}
	return m, nil
}

// moveFixCursor shifts the fix selection and keeps it visible.
func (m *tuiModel) moveFixCursor(n int) {
	m.fixNav.move(len(m.fixPlan.Items), m.fixRowCapacity(), n)
}

// ensureFixCursorVisible scrolls the fix window so the cursor is on screen.
func (m *tuiModel) ensureFixCursorVisible() {
	m.fixNav.ensureVisible(m.fixRowCapacity())
}

// fixSummaryLines renders the coverage summary shown below the fix table.
func (m tuiModel) fixSummaryLines() []string {
	if m.fixPlan.Total == 0 {
		return nil
	}
	w := max(20, m.width-2)
	lines := []string{""}
	for _, l := range strings.Split(wrapText(m.fixPlan.Summary(), w), "\n") {
		lines = append(lines, detailDimStyle.Render(l))
	}
	lines = append(lines, detailDimStyle.Render("Verify each command before running it."))
	return lines
}

// fixRowCapacity returns how many command rows fit in the fix screen body
// alongside the column header and summary lines.
func (m tuiModel) fixRowCapacity() int {
	bh := m.bodyHeight()
	summary := m.fixSummaryLines()
	// Leave out the summary when the terminal is too short to show both.
	if bh-1-len(summary) < 1 {
		return max(1, bh-1)
	}
	return bh - 1 - len(summary)
}

// fixColumns sizes the fix-table columns: severity, optional source and CVE
// count, and the upgrade command filling the remaining width.
func fixColumns(width int) []column {
	cols := []column{{"SEVERITY", 8}}
	used := 8 + 1 // severity + right margin
	if width >= 60 {
		cols = append(cols, column{"SOURCE", 10})
		used += 10 + 2
	}
	if width >= 46 {
		cols = append(cols, column{"CVES", 4})
		used += 4 + 2
	}
	cmdW := max(12, width-used-2)
	cols = append(cols, column{"COMMAND", cmdW})
	return cols
}

func (m tuiModel) renderFix() string {
	cols := fixColumns(m.width)
	hdr := make([]string, 0, len(cols))
	for _, c := range cols {
		hdr = append(hdr, padCell(tuiHeaderRowStyle.Render(c.title), c.width))
	}
	lines := []string{strings.Join(hdr, "  ")}

	if len(m.fixPlan.Items) == 0 {
		lines = append(lines, m.renderFixEmptyRow())
		if m.fixPlan.Total > 0 {
			lines = append(lines, m.fixSummaryLines()...)
		}
		return strings.Join(lines, "\n")
	}

	capRows := m.fixRowCapacity()
	end := min(len(m.fixPlan.Items), m.fixNav.scroll+capRows)
	for i := m.fixNav.scroll; i < end; i++ {
		lines = append(lines, m.renderFixRow(cols, i))
	}
	if summary := m.fixSummaryLines(); len(lines)+len(summary) <= m.bodyHeight() {
		lines = append(lines, summary...)
	}
	return strings.Join(lines, "\n")
}

// renderFixEmptyRow is the placeholder shown when there are no commands.
func (m tuiModel) renderFixEmptyRow() string {
	switch {
	case len(m.findings) == 0 && !m.scanDone:
		return tuiStatusStyle.Render("scanning for findings…")
	case len(m.findings) == 0:
		return tuiStatusStyle.Render("no findings — nothing to upgrade")
	default:
		return tuiStatusStyle.Render("no package-manager upgrade commands apply")
	}
}

func (m tuiModel) renderFixRow(cols []column, i int) string {
	it := m.fixPlan.Items[i]
	cells := make([]string, 0, len(cols))
	for _, c := range cols {
		var cell string
		switch c.title {
		case "SEVERITY":
			cell = severityStyle(it.Severity).Render(it.Severity)
		case "SOURCE":
			cell = tuiAffectedStyle.Render(it.Source)
		case "CVES":
			cell = fmt.Sprintf("%d", len(it.CVEs))
		case "COMMAND":
			cell = tuiCVEStyle.Render(it.Command)
		}
		cells = append(cells, cell)
	}
	return renderRowCells(cells, cols, i == m.fixNav.cursor, m.width)
}

// yankFixSelected copies the selected upgrade command to the clipboard.
func (m tuiModel) yankFixSelected() (tea.Model, tea.Cmd) {
	if len(m.fixPlan.Items) == 0 || m.fixNav.cursor >= len(m.fixPlan.Items) {
		m.note = "no upgrade command to yank"
		return m, nil
	}
	cmd := m.fixPlan.Items[m.fixNav.cursor].Command
	if err := clipboardCopy([]byte(cmd)); err != nil {
		m.note = fmt.Sprintf("yank failed: %v", err)
	} else {
		m.note = fmt.Sprintf("yanked command: %s", cmd)
	}
	return m, nil
}

// yankFixAll copies every upgrade command (one per line) to the clipboard.
func (m tuiModel) yankFixAll() (tea.Model, tea.Cmd) {
	if len(m.fixPlan.Items) == 0 {
		m.note = "no upgrade commands to yank"
		return m, nil
	}
	cmds := make([]string, 0, len(m.fixPlan.Items))
	for _, it := range m.fixPlan.Items {
		cmds = append(cmds, it.Command)
	}
	if err := clipboardCopy([]byte(strings.Join(cmds, "\n"))); err != nil {
		m.note = fmt.Sprintf("yank failed: %v", err)
	} else {
		noun := "commands"
		if len(cmds) == 1 {
			noun = "command"
		}
		m.note = fmt.Sprintf("yanked %d upgrade %s to clipboard", len(cmds), noun)
	}
	return m, nil
}
