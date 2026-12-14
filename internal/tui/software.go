package tui

// The installed-software screen: the list state (extensions-only toggle,
// sorting, filtering), its cursor, and its table rendering. It shares the
// listWindow and the table vocabulary in view.go with the findings screen.

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/abecher22/cvescan/internal/inventory"
	"github.com/abecher22/cvescan/internal/version"
)

// ---------------------------------------------------------------------------
// Software rows, cursor, filtering, and sorting
// ---------------------------------------------------------------------------

// rebuildSwRows applies the extensions-only toggle and the filter to the
// software list, orders it by the active sort key, and clamps the cursor.
func (m *tuiModel) rebuildSwRows() {
	items := m.software
	if m.swExtOnly {
		var exts []inventory.Item
		for _, it := range items {
			if it.Kind == inventory.KindExtension {
				exts = append(exts, it)
			}
		}
		items = exts
	}
	kept := filterSoftware(items, m.swFilterText)
	// Sort a copy so the cached master list keeps its own order.
	sorted := append([]inventory.Item(nil), kept...)
	sortSoftware(sorted, m.swSortKey, m.swSortDesc)
	m.swRows = sorted
	m.swNav.clamp(len(m.swRows))
}

// filterSoftware keeps the items matching the query (case-insensitive
// substring over name, version, browser, and kind). An empty query keeps
// everything.
func filterSoftware(items []inventory.Item, query string) []inventory.Item {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return items
	}
	var kept []inventory.Item
	for _, it := range items {
		if strings.Contains(strings.ToLower(it.Name), q) ||
			strings.Contains(strings.ToLower(it.Version), q) ||
			strings.Contains(strings.ToLower(it.Browser), q) ||
			strings.Contains(strings.ToLower(it.Kind), q) {
			kept = append(kept, it)
		}
	}
	return kept
}

// sortSoftware orders items by key, reversed when desc is set. Items with
// an unknown installed date sort last under the date key in either
// direction.
func sortSoftware(items []inventory.Item, key string, desc bool) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if key == "date" && a.InstalledAt.IsZero() != b.InstalledAt.IsZero() {
			return b.InstalledAt.IsZero() // known dates first, either direction
		}
		c := compareSoftware(a, b, key)
		if desc {
			return c > 0
		}
		return c < 0
	})
}

// compareSoftware compares two items by the active sort key, falling back
// to name and browser so the order is deterministic.
func compareSoftware(a, b inventory.Item, key string) int {
	var c int
	switch key {
	case "version":
		c = version.Compare(a.Version, b.Version)
	case "date":
		switch {
		case a.InstalledAt.Before(b.InstalledAt):
			c = -1
		case a.InstalledAt.After(b.InstalledAt):
			c = 1
		}
	case "type":
		c = strings.Compare(a.Kind, b.Kind)
		if c == 0 {
			c = strings.Compare(strings.ToLower(a.Browser), strings.ToLower(b.Browser))
		}
	}
	if c == 0 {
		c = strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	}
	if c == 0 {
		c = strings.Compare(strings.ToLower(a.Browser), strings.ToLower(b.Browser))
	}
	return c
}

// swSortLabel names a sort key for the status line.
func swSortLabel(key string) string {
	switch key {
	case "version":
		return "version"
	case "date":
		return "installed date"
	case "type":
		return "type"
	default:
		return "name"
	}
}

// softwareCounts splits a software list into application and extension
// counts.
func softwareCounts(items []inventory.Item) (apps, exts int) {
	for _, it := range items {
		if it.Kind == inventory.KindExtension {
			exts++
		} else {
			apps++
		}
	}
	return
}

// moveSwCursor shifts the software selection and keeps it visible.
func (m *tuiModel) moveSwCursor(n int) {
	m.swNav.move(len(m.swRows), m.bodyHeight(), n)
}

// ensureSwCursorVisible scrolls the software row window so the cursor is on
// screen.
func (m *tuiModel) ensureSwCursorVisible() {
	m.swNav.ensureVisible(m.bodyHeight())
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

// softwareColumns sizes the software table columns: content-driven (capped)
// widths for name and version; fixed widths for the date, type, and browser.
// On narrow terminals the browser column is dropped so the essential ones
// always fit.
func softwareColumns(rows []inventory.Item, width int) []column {
	nameW, verW := len("NAME"), len("VERSION")
	for _, it := range rows {
		if n := lipgloss.Width(it.Name); n > nameW {
			nameW = n
		}
		if n := lipgloss.Width(it.Version); n > verW {
			verW = n
		}
	}
	nameW = min(nameW, 32)
	verW = min(verW, 16)

	browser := width >= 88
	// date + type + gaps + margin; the browser column adds itself plus a gap
	fixed := 12 + 11 + 6 + 1
	if browser {
		fixed += 14 + 2
	}
	// Shrink version first, then name, so both keep a usable width.
	avail := width - fixed
	need := nameW + verW
	for need > avail && verW > 8 {
		verW--
		need--
	}
	for need > avail && nameW > 10 {
		nameW--
		need--
	}

	cols := []column{
		{"NAME", nameW},
		{"VERSION", verW},
		{"INSTALLED", 12},
		{"TYPE", 11},
	}
	if browser {
		cols = append(cols, column{"BROWSER", 14})
	}
	return cols
}

func (m tuiModel) renderSoftware() string {
	if m.software == nil {
		if m.swLoading {
			return tuiStatusStyle.Render("enumerating installed software…")
		}
		return tuiStatusStyle.Render("software list unavailable — press R to retry")
	}
	// While a rescan is in flight the previous list stays on screen.
	cols := softwareColumns(m.swRows, m.width)

	var hdr []string
	for _, c := range cols {
		// All headers are white now, so the active sort column is marked
		// with an underline instead of a color.
		style := tuiHeaderRowStyle
		if swSortTitleKey(c.title) == m.swSortKey {
			style = tuiHeaderRowStyle.Underline(true)
		}
		hdr = append(hdr, padCell(style.Render(c.title), c.width))
	}
	lines := []string{strings.Join(hdr, "  ")}

	if len(m.swRows) == 0 {
		return strings.Join(append(lines, m.renderSoftwareEmptyRow()), "\n")
	}

	end := min(len(m.swRows), m.swNav.scroll+m.bodyHeight()-1)
	for i := m.swNav.scroll; i < end; i++ {
		lines = append(lines, m.renderSoftwareRow(cols, i))
	}
	return strings.Join(lines, "\n")
}

// swSortTitleKey maps a software column title to its sort key.
func swSortTitleKey(title string) string {
	switch title {
	case "VERSION":
		return "version"
	case "INSTALLED":
		return "date"
	case "TYPE":
		return "type"
	default:
		return "name"
	}
}

// renderSoftwareEmptyRow is the placeholder shown when no software matches.
func (m tuiModel) renderSoftwareEmptyRow() string {
	var msg string
	switch {
	case m.swFilterText != "" && len(m.software) > 0:
		msg = fmt.Sprintf("no software matches %q", m.swFilterText)
	case m.swExtOnly:
		msg = "no browser extensions found"
	default:
		msg = "no installed software found"
	}
	return tuiStatusStyle.Render(msg)
}

func (m tuiModel) renderSoftwareRow(cols []column, i int) string {
	it := m.swRows[i]
	cells := make([]string, 0, len(cols))
	for _, c := range cols {
		var cell string
		switch c.title {
		case "NAME":
			cell = it.Name
		case "VERSION":
			cell = it.Version
		case "INSTALLED":
			cell = installedDate(it.InstalledAt)
		case "TYPE":
			cell = it.Kind
		case "BROWSER":
			cell = it.Browser
		}
		cells = append(cells, cell)
	}
	return renderRowCells(cells, cols, i == m.swNav.cursor, m.width)
}

// installedDate formats an installed date for the table; unknown dates
// render as an em dash.
func installedDate(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Local().Format("2006-01-02")
}
