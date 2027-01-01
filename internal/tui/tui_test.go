package tui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/abecher22/cvescan/internal/ack"
	"github.com/abecher22/cvescan/internal/inventory"
	"github.com/abecher22/cvescan/internal/nvd"
	"github.com/abecher22/cvescan/internal/remediate"
	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/scan"
	"github.com/abecher22/cvescan/internal/version"
)

func sampleFindings() []report.Finding {
	return []report.Finding{
		{
			App: "Safari", AppVersion: "18.0", CVEID: "CVE-2026-0001",
			Severity: "CRITICAL", Score: 9.8, AffectedRange: "<18.1",
			Description:  "A critical issue.",
			Published:    "2026-05-14T10:15:11.123",
			LastModified: "2026-05-20T09:00:00Z",
			References:   []string{"https://example.org/1", "https://example.org/2"},
			Reference:    "https://example.org/1",
			CVSSVector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			CVSSVersion:  "3.1",
		},
		{
			App: "Chrome", AppVersion: "120.0", CVEID: "CVE-2026-0002",
			Severity: "MEDIUM", Score: 5.0, AffectedRange: "<121.0",
			Description: "A medium issue.",
			Published:   "2026-07-01T00:00:00Z",
		},
	}
}

func TestFilterFindings(t *testing.T) {
	fs := sampleFindings()
	if got := filterFindings(fs, ""); len(got) != 2 {
		t.Fatalf("empty filter: %d", len(got))
	}
	got := filterFindings(fs, "safari")
	if len(got) != 1 || got[0].CVEID != "CVE-2026-0001" {
		t.Fatalf("safari filter: %+v", got)
	}
	got = filterFindings(fs, "CRITICAL")
	if len(got) != 1 || got[0].Severity != "CRITICAL" {
		t.Fatalf("severity filter: %+v", got)
	}
}

func TestHandleScanEventSortsWhileStreaming(t *testing.T) {
	m := newTUIModel(nil)
	m.width, m.height = 120, 40
	// Stream the MEDIUM finding first, then the CRITICAL one: the table
	// must reorder as findings arrive, not only when the scan ends.
	updated, _ := m.Update(scanMsg{seq: m.scanSeq, ev: scan.Event{Kind: scan.EvTargetDone, Current: 1, Total: 2,
		Name: "Chrome", Version: "120.0", Findings: sampleFindings()[1:]}})
	m = updated.(tuiModel)
	if len(m.rows) != 1 || m.rows[0].Severity != "MEDIUM" {
		t.Fatalf("first stream: %+v", m.rows)
	}
	updated, _ = m.Update(scanMsg{seq: m.scanSeq, ev: scan.Event{Kind: scan.EvTargetDone, Current: 2, Total: 2,
		Name: "Safari", Version: "18.0", Findings: sampleFindings()[:1]}})
	m = updated.(tuiModel)
	if len(m.rows) != 2 || m.rows[0].Severity != "CRITICAL" || m.rows[0].CVEID != "CVE-2026-0001" {
		t.Fatalf("rows not sorted by severity while streaming: %+v", m.rows)
	}
}

func TestNewTUIModelLoadsInitial(t *testing.T) {
	initial := &report.Result{Findings: sampleFindings(), OSVersion: "26.1"}
	m := newTUIModel(initial)
	if !m.scanDone || len(m.rows) != 2 {
		t.Fatalf("model = done=%v rows=%d", m.scanDone, len(m.rows))
	}
}

func TestHandleScanEventStreamsFindings(t *testing.T) {
	m := newTUIModel(nil)
	m.width, m.height = 120, 40
	updated, _ := m.Update(scanMsg{seq: m.scanSeq, ev: scan.Event{Kind: scan.EvTargetDone, Current: 1, Total: 3,
		Name: "Safari", Version: "18.0", Findings: sampleFindings()[:1]}})
	m = updated.(tuiModel)
	if len(m.findings) != 1 {
		t.Fatalf("findings after target done: %d", len(m.findings))
	}
	updated, _ = m.Update(scanMsg{seq: m.scanSeq, ev: scan.Event{Kind: scan.EvDone, Result: &report.Result{
		Findings: sampleFindings(), OSVersion: "26.1",
	}}})
	m = updated.(tuiModel)
	if !m.scanDone || len(m.rows) != 2 {
		t.Fatalf("after done: done=%v rows=%d", m.scanDone, len(m.rows))
	}
}

func TestRescanRestartsScan(t *testing.T) {
	started := make(chan struct{})
	old := scanRunner
	scanRunner = func(ctx context.Context, opts scan.Options, emit func(scan.Event)) error {
		emit(scan.Event{Kind: scan.EvDone, Result: &report.Result{Findings: sampleFindings()}})
		close(started)
		return nil
	}
	t.Cleanup(func() { scanRunner = old })

	// A loaded result has no live feed; R starts one.
	m := newTUIModel(&report.Result{Findings: sampleFindings(), OSVersion: "26.1"})
	m.width, m.height = 120, 40
	updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
	m = updated.(tuiModel)
	if cmd == nil {
		t.Fatal("expected a rearm command after rescan")
	}
	if len(m.findings) != 0 || m.scanDone || m.result != nil {
		t.Fatal("rescan should clear the previous result")
	}
	<-started

	// The new feed's done event repopulates the table.
	msg := cmd()
	sm, ok := msg.(scanMsg)
	if !ok || sm.seq != m.scanSeq {
		t.Fatalf("msg = %#v (seq %d)", msg, m.scanSeq)
	}
	// An event from a superseded run is ignored.
	stale := scanMsg{seq: m.scanSeq - 1, ev: scan.Event{Kind: scan.EvDone,
		Result: &report.Result{Findings: sampleFindings()[:1]}}}
	updated, _ = m.Update(stale)
	if after := updated.(tuiModel); after.scanDone {
		t.Fatal("stale event should be ignored")
	}
	updated, _ = m.Update(sm)
	m = updated.(tuiModel)
	if !m.scanDone || len(m.findings) != 2 {
		t.Fatalf("after rescan events: done=%v findings=%d", m.scanDone, len(m.findings))
	}
}

func TestRescanCancelsPreviousRun(t *testing.T) {
	canceled := make(chan struct{})
	var once sync.Once
	old := scanRunner
	scanRunner = func(ctx context.Context, opts scan.Options, emit func(scan.Event)) error {
		<-ctx.Done()
		once.Do(func() { close(canceled) })
		return ctx.Err()
	}
	t.Cleanup(func() { scanRunner = old })

	m := newTUIModel(nil)
	m.width, m.height = 120, 40
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
	m = updated.(tuiModel)
	// R again restarts: the first run's context is cancelled.
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
	m = updated.(tuiModel)
	if m.scanSeq != 2 {
		t.Fatalf("scanSeq = %d, want 2", m.scanSeq)
	}
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("previous scan run was not cancelled")
	}
	if m.scanCancel != nil {
		m.scanCancel() // let the second run's goroutine exit
	}
}

func TestCursorMovement(t *testing.T) {
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 120, 40
	m.moveCursor(1)
	if m.nav.cursor != 1 {
		t.Fatalf("cursor=%d", m.nav.cursor)
	}
	m.moveCursor(10)
	if m.nav.cursor != 1 {
		t.Fatalf("cursor should clamp to last row, got %d", m.nav.cursor)
	}
}

func TestDetailContentIncludesFields(t *testing.T) {
	f := sampleFindings()[0]
	rules := []string{"Upgrade Safari past 18.1 if available."}
	out, linkLine := detailContent(f, 80, 0, rules, nil, "")
	for _, want := range []string{"CVE-2026-0001", "CRITICAL", "Safari", "Published", "References", "https://example.org/1", "Recommendations", "Upgrade Safari"} {
		if !strings.Contains(out, want) {
			t.Errorf("detail missing %q in:\n%s", want, out)
		}
	}
	if linkLine < 0 {
		t.Fatal("expected a focused link line")
	}
	// Selected link should carry an OSC 8 hyperlink wrapper.
	if !strings.Contains(out, "\x1b]8;;https://example.org/1\x1b\\") {
		t.Fatal("expected OSC 8 hyperlink for focused reference")
	}
}

func TestOpenDetailShowsRuleTips(t *testing.T) {
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 100, 40
	m.mode = tuiDetail
	m.openDetail()
	if len(m.ruleTips) == 0 {
		t.Fatal("expected rule tips")
	}
	view := m.View()
	if !strings.Contains(view, "Recommendations") {
		t.Fatalf("view missing Recommendations:\n%s", view)
	}
}

func TestOpenDetailShowsUpgradeCommand(t *testing.T) {
	// A finding from a managed inventory carries the exact upgrade
	// command in the detail pane's recommendations.
	f := report.Finding{
		App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew",
		CVEID: "CVE-2026-0003", Severity: "HIGH", Score: 7.5, AffectedRange: "<3.5.2",
	}
	m := newTUIModel(&report.Result{Findings: []report.Finding{f}})
	m.width, m.height = 100, 40
	m.mode = tuiDetail
	m.openDetail()
	view := m.View()
	if !strings.Contains(view, "Upgrade with: brew upgrade openssl@3") {
		t.Fatalf("view missing the upgrade command:\n%s", view)
	}
}

func TestAskAIWithoutKey(t *testing.T) {
	old := aiClient
	aiClient = remediate.NewClientWith("", "http://example.invalid", nil, nil)
	t.Cleanup(func() { aiClient = old })

	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 100, 40
	m.mode = tuiDetail
	m.openDetail()
	updated, cmd := m.requestAI()
	m = updated.(tuiModel)
	if cmd != nil {
		t.Fatal("expected no async cmd without API key")
	}
	if m.note == "" {
		t.Fatal("expected unavailable hint")
	}

}

func TestAskAIPopulatesTips(t *testing.T) {
	old := aiClient
	aiClient = remediate.NewClientWith("test-key", "http://example.invalid", nil, remediate.NewCacheAt(t.TempDir()))
	t.Cleanup(func() { aiClient = old })

	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 100, 40
	m.mode = tuiDetail
	m.openDetail()

	updated, _ := m.Update(aiResultMsg{
		seq:  m.aiSeq,
		tips: []string{"Update Safari via Software Update."},
	})
	m = updated.(tuiModel)
	if len(m.aiTips) != 1 {
		t.Fatalf("aiTips = %v", m.aiTips)
	}
	if !strings.Contains(m.View(), "AI suggestions") {
		t.Fatal("expected AI suggestions section in view")
	}
}

func TestDetailLinkNavigationOpensURL(t *testing.T) {
	var opened []string
	old := openURL
	openURL = func(url string) error {
		opened = append(opened, url)
		return nil
	}
	t.Cleanup(func() { openURL = old })

	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 100, 40
	m.mode = tuiDetail
	m.openDetail()
	if len(m.detailLinks) != 2 || m.linkIdx != 0 {
		t.Fatalf("links=%v idx=%d", m.detailLinks, m.linkIdx)
	}

	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m = updated.(tuiModel)
	if m.linkIdx != 1 {
		t.Fatalf("after tab: linkIdx=%d", m.linkIdx)
	}

	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = updated.(tuiModel)
	if len(opened) != 1 || opened[0] != "https://example.org/2" {
		t.Fatalf("opened = %v", opened)
	}
	if !strings.Contains(m.note, "opened") {
		t.Fatalf("note = %q", m.note)
	}
}

func TestDetailContentShowsExploitIntel(t *testing.T) {
	f := sampleFindings()[0]
	f.InKEV = true
	f.KEVDueDate = "2026-12-25"
	f.EPSS = 0.87
	out, _ := detailContent(f, 80, -1, nil, nil, "")
	for _, want := range []string{"Exploit intelligence", "confirmed exploited in the wild", "2026-12-25", "EPSS", "0.87"} {
		if !strings.Contains(out, want) {
			t.Errorf("detail missing %q in:\n%s", want, out)
		}
	}
	// An unenriched finding carries no exploit-intelligence section.
	plain, _ := detailContent(sampleFindings()[1], 80, -1, nil, nil, "")
	if strings.Contains(plain, "Exploit intelligence") {
		t.Fatalf("unenriched detail should not show the section:\n%s", plain)
	}
}

func TestViewMarksKEVFindings(t *testing.T) {
	// A finding the CISA catalog confirms is exploited in the wild carries
	// a lightning bolt in the table's CVE column.
	m := newTUIModel(&report.Result{Findings: []report.Finding{
		{App: "log4j", AppVersion: "2.14", CVEID: "CVE-1", Severity: "CRITICAL", Score: 9.8, InKEV: true},
		{App: "Safari", AppVersion: "18.0", CVEID: "CVE-2", Severity: "HIGH", Score: 7.5},
	}})
	m.width, m.height = 120, 40
	view := m.View()
	if !strings.Contains(view, "⚡") {
		t.Fatalf("view missing the KEV marker:\n%s", view)
	}
}

func TestCtrlCQuitsFromEveryPane(t *testing.T) {
	// q, ctrl-c — quit, everywhere: the detail and help panes used to
	// swallow ctrl+c without quitting.
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 100, 40

	m.mode = tuiDetail
	m.openDetail()
	if _, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC}); cmd == nil {
		t.Fatal("expected ctrl+c to quit from the detail pane")
	}

	m.mode = tuiHelp
	if _, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC}); cmd == nil {
		t.Fatal("expected ctrl+c to quit from the help pane")
	}
}

func TestListWindowMovement(t *testing.T) {
	var w listWindow
	// An empty list never moves.
	w.move(0, 10, 1)
	if w.cursor != 0 || w.scroll != 0 {
		t.Fatalf("empty list: cursor=%d scroll=%d", w.cursor, w.scroll)
	}
	// The cursor clamps to the last row and stays visible.
	w.move(5, 3, 10)
	if w.cursor != 4 {
		t.Fatalf("cursor = %d, want 4 (clamped)", w.cursor)
	}
	if w.scroll != 2 {
		t.Fatalf("scroll = %d, want 2 (cursor visible in a 3-line window)", w.scroll)
	}
	// gotoTop and gotoBottom.
	w.gotoBottom(5)
	w.ensureVisible(3)
	w.gotoTop()
	if w.cursor != 0 || w.scroll != 0 {
		t.Fatalf("gotoTop: cursor=%d scroll=%d", w.cursor, w.scroll)
	}
	// clamp pulls a shrunken list's cursor and scroll back inside.
	w2 := listWindow{cursor: 9, scroll: 9}
	w2.clamp(3)
	if w2.cursor != 2 || w2.scroll != 2 {
		t.Fatalf("clamp: cursor=%d scroll=%d, want 2/2", w2.cursor, w2.scroll)
	}
}

func TestViewOrdersRowsBySeverity(t *testing.T) {
	// The rendered table lists the worst findings first — the order the
	// user sees, not just the order the model holds.
	m := newTUIModel(&report.Result{Findings: []report.Finding{
		{App: "Safari", AppVersion: "18.0", CVEID: "CVE-2026-0001", Severity: "CRITICAL", Score: 9.8, AffectedRange: "<18.1"},
		{App: "Chrome", AppVersion: "120.0", CVEID: "CVE-2026-0002", Severity: "MEDIUM", Score: 5.0, AffectedRange: "<121.0"},
		{App: "Docker", AppVersion: "4.36", CVEID: "CVE-2026-0003", Severity: "HIGH", Score: 8.1, AffectedRange: "<4.37"},
		{App: "Firefox", AppVersion: "133", CVEID: "CVE-2026-0004", Severity: "LOW", Score: 3.1, AffectedRange: "<134"},
	}})
	m.width, m.height = 120, 40
	report.SortFindings(m.findings)
	m.rebuildRows()
	view := ansi.Strip(m.View())
	crit := strings.Index(view, "CVE-2026-0001")
	high := strings.Index(view, "CVE-2026-0003")
	med := strings.Index(view, "CVE-2026-0002")
	low := strings.Index(view, "CVE-2026-0004")
	if crit < 0 || high < 0 || med < 0 || low < 0 {
		t.Fatalf("view missing a row:\n%s", view)
	}
	if !(crit < high && high < med && med < low) {
		t.Fatalf("rows not in severity order: %d %d %d %d", crit, high, med, low)
	}
}

func TestCVECountLineFollowsFilter(t *testing.T) {
	// With a filter active the tally counts the matching findings, shown
	// against the whole so the filtered view never reads as the system.
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 120, 40

	// Unfiltered: the whole system.
	if got := ansi.Strip(m.cveCountLine()); !strings.Contains(got, "2 CVEs") || !strings.Contains(got, "1C") {
		t.Fatalf("unfiltered tally = %q", got)
	}

	// Filtered to the MEDIUM finding: 1 of 2, and only its band.
	m.filterText = "chrome"
	m.rebuildRows()
	if got := ansi.Strip(m.cveCountLine()); !strings.Contains(got, "1 of 2 CVEs") ||
		!strings.Contains(got, "1M") || strings.Contains(got, "1C") {
		t.Fatalf("filtered tally = %q, want 1 of 2 CVEs · 1M", got)
	}

	// A filter matching nothing still states the whole.
	m.filterText = "zzz"
	m.rebuildRows()
	if got := ansi.Strip(m.cveCountLine()); !strings.Contains(got, "0 of 2 CVEs") {
		t.Fatalf("empty-filter tally = %q", got)
	}

	// Clearing the filter restores the whole-system tally.
	m.filterText = ""
	m.rebuildRows()
	if got := ansi.Strip(m.cveCountLine()); !strings.Contains(got, "2 CVEs") {
		t.Fatalf("cleared tally = %q", got)
	}
}

func TestDateOnly(t *testing.T) {
	if got := dateOnly("2026-05-14T10:15:11.123"); got != "2026-05-14" {
		t.Fatalf("got %q", got)
	}
	if got := dateOnly("not-a-date"); got != "not-a-date" {
		t.Fatalf("passthrough got %q", got)
	}
}

func TestViewRendersTable(t *testing.T) {
	m := newTUIModel(&report.Result{Findings: sampleFindings(), OSVersion: "26.1"})
	m.width, m.height = 120, 40
	view := m.View()
	if !strings.Contains(view, "CVE-2026-0001") || !strings.Contains(view, "Safari") {
		t.Fatalf("view missing findings:\n%s", view)
	}
}

func TestHeaderShowsLogoAndVersion(t *testing.T) {
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 120, 40
	view := m.View()
	if !strings.Contains(view, "_______") {
		t.Fatalf("header missing logo:\n%s", view)
	}
	if !strings.Contains(view, "cvescan v"+version.AppVersion) {
		t.Fatalf("header missing version:\n%s", view)
	}
	// The whole header sits in a single box.
	if !strings.Contains(view, "╭") || !strings.Contains(view, "╰") {
		t.Fatalf("header missing box borders:\n%s", view)
	}
}

func TestHeaderNarrowFallback(t *testing.T) {
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 40, 24
	view := m.View()
	if strings.Contains(view, "_______") {
		t.Fatalf("narrow header should fall back to the one-line title:\n%s", view)
	}
	if !strings.Contains(view, "cvescan") {
		t.Fatal("narrow header missing title")
	}
	if !strings.Contains(view, "╭") {
		t.Fatalf("narrow header missing box borders:\n%s", view)
	}
	// The compact risk readout rides along on the title line when it fits.
	if !strings.Contains(view, "RISK") || !strings.Contains(view, "98/100") {
		t.Fatalf("narrow header missing risk:\n%s", view)
	}
}

func TestHeaderShowsRiskScore(t *testing.T) {
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 120, 40
	view := m.View()
	if !strings.Contains(view, "SYSTEM RISK") {
		t.Fatalf("header missing risk label:\n%s", view)
	}
	// The worst sample finding is CVE-2026-0001 at 9.8 → 98/100 CRITICAL.
	if !strings.Contains(view, "98/100") || !strings.Contains(view, "CRITICAL") {
		t.Fatalf("header missing risk score:\n%s", view)
	}
}

func TestHeaderShowsSeverityCounts(t *testing.T) {
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 120, 40
	view := m.View()
	// Under the score, the tally counts the two sample findings and breaks
	// them down by band: one CRITICAL (1C), one MEDIUM (1M).
	if !strings.Contains(view, "2 CVEs") || !strings.Contains(view, "1C") || !strings.Contains(view, "1M") {
		t.Fatalf("header missing CVE tally:\n%s", view)
	}
}

func TestHeaderTallyCleanScan(t *testing.T) {
	// A clean scan still states its total: zero CVEs.
	m := newTUIModel(&report.Result{})
	m.width, m.height = 120, 40
	if got := m.cveCountLine(); !strings.Contains(got, "0 CVEs") {
		t.Fatalf("clean scan tally = %q", got)
	}
}

func TestCVECountLineOrdersBands(t *testing.T) {
	m := newTUIModel(nil)
	m.scanDone = true
	m.findings = []report.Finding{
		{Severity: "MEDIUM"}, {Severity: "HIGH"}, {Severity: "CRITICAL"},
		{Severity: "LOW"}, {Severity: "HIGH"}, {Severity: "NONE"},
		{Severity: "WEIRD"},
	}
	plain := ansi.Strip(m.cveCountLine())
	for _, want := range []string{"7 CVEs", "1C", "2H", "1M", "1L", "1N", "1W"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("tally missing %q: %q", want, plain)
		}
	}
	// The bands render worst-first, unknown severities last.
	prev := -1
	for _, tok := range []string{"1C", "2H", "1M", "1L", "1N", "1W"} {
		i := strings.Index(plain, tok)
		if i <= prev {
			t.Fatalf("tally order wrong at %q: %q", tok, plain)
		}
		prev = i
	}
}

func TestHeaderRiskPendingScan(t *testing.T) {
	// A scan in flight with no findings yet has no score to show.
	m := newTUIModel(nil)
	m.width, m.height = 120, 40
	view := m.View()
	if !strings.Contains(view, "SYSTEM RISK") || !strings.Contains(view, "—/100") {
		t.Fatalf("header missing pending risk:\n%s", view)
	}
	// Nothing is confirmed yet, so there is no tally to show either.
	if got := m.cveCountLine(); got != "" {
		t.Fatalf("pending header should show no CVE tally, got %q", got)
	}
}

func TestHeaderRiskUpdatesWhileStreaming(t *testing.T) {
	m := newTUIModel(nil)
	m.width, m.height = 120, 40
	updated, _ := m.Update(scanMsg{seq: m.scanSeq, ev: scan.Event{Kind: scan.EvTargetDone, Current: 1, Total: 1,
		Name: "Safari", Version: "18.0", Findings: sampleFindings()[:1]}})
	m = updated.(tuiModel)
	// The readout reflects the findings confirmed so far, before the scan
	// ends.
	if !strings.Contains(m.View(), "98/100") {
		t.Fatalf("header risk not updated while streaming:\n%s", m.View())
	}
	// The tally counts the findings confirmed so far, too.
	if !strings.Contains(m.View(), "1 CVE") {
		t.Fatalf("header tally not updated while streaming:\n%s", m.View())
	}
}

func TestBodyHeightFollowsHeader(t *testing.T) {
	m := newTUIModel(nil)
	m.width, m.height = 120, 40
	if got := m.headerHeight(); got != 8 {
		t.Fatalf("headerHeight = %d, want 8", got)
	}
	if got := m.bodyHeight(); got != 30 {
		t.Fatalf("bodyHeight = %d, want 30", got)
	}
	m.width = 40
	if got := m.headerHeight(); got != 3 {
		t.Fatalf("narrow headerHeight = %d, want 3", got)
	}
	if got := m.bodyHeight(); got != 35 {
		t.Fatalf("narrow bodyHeight = %d, want 35", got)
	}
}

func TestKeyQuit(t *testing.T) {
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 80, 24
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if cmd == nil {
		t.Fatal("expected quit command")
	}
}

func TestLoadScanResultRoundTrip(t *testing.T) {
	res := &report.Result{
		OSVersion:   "26.1",
		AppsScanned: 2,
		Findings:    sampleFindings(),
	}
	res.Summarize()
	path := filepath.Join(t.TempDir(), "results.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := report.WriteJSON(f, res, true); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	loaded, err := report.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Findings) != 2 || loaded.OSVersion != "26.1" {
		t.Fatalf("loaded = %+v", loaded)
	}
	if loaded.Risk.Level == "" {
		t.Fatal("expected risk to be re-derived")
	}

	if _, err := report.Load(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestBuildFindingPopulatesExtendedFields(t *testing.T) {
	cve := nvd.CVE{
		ID:           "CVE-2026-9999",
		Descriptions: []nvd.Text{{Lang: "en", Value: "desc"}},
		References:   []nvd.Reference{{URL: "https://a"}, {URL: "https://b"}},
		Published:    "2026-05-14T10:15:11.123",
		LastModified: "2026-05-20T09:00:00Z",
		Metrics: map[string][]nvd.CVSSMetric{
			"cvssMetricV31": {{
				Type: "Primary",
				CVSSData: struct {
					Version      string  `json:"version"`
					VectorString string  `json:"vectorString"`
					BaseScore    float64 `json:"baseScore"`
					BaseSeverity string  `json:"baseSeverity"`
				}{Version: "3.1", VectorString: "CVSS:3.1/AV:N", BaseScore: 9.1, BaseSeverity: "CRITICAL"},
			}},
		},
	}
	f := report.BuildFinding("Safari", "18.0", "", "/System/Applications/Safari.app", false, cve, "<18.1")
	if f.CVEID != "CVE-2026-9999" || f.Score != 9.1 || f.Severity != "CRITICAL" {
		t.Fatalf("basic fields: %+v", f)
	}
	if len(f.References) != 2 || f.Reference != "https://a" {
		t.Errorf("references = %q / %q", f.Reference, f.References)
	}
	if f.Published != "2026-05-14T10:15:11.123" || f.LastModified != "2026-05-20T09:00:00Z" {
		t.Errorf("dates = %q / %q", f.Published, f.LastModified)
	}
	if f.CVSSVector == "" || f.CVSSVersion != "3.1" {
		t.Errorf("cvss = %q / %q", f.CVSSVector, f.CVSSVersion)
	}
}

// ---------------------------------------------------------------------------
// Installed-software screen
// ---------------------------------------------------------------------------

func sampleSoftware() []inventory.Item {
	return []inventory.Item{
		{Name: "Safari", Version: "26.0", Kind: inventory.KindApplication,
			Path:        "/System/Applications/Safari.app",
			InstalledAt: time.Date(2026, 11, 5, 12, 0, 0, 0, time.Local)},
		{Name: "Docker", Version: "4.30.0", Kind: inventory.KindApplication,
			Path:        "/Applications/Docker.app",
			InstalledAt: time.Date(2025, 3, 14, 12, 0, 0, 0, time.Local)},
		{Name: "uBlock Origin", Version: "1.56.0", Kind: inventory.KindExtension,
			Browser: "Chrome", Path: "/ext/cjhl/1.56.0",
			InstalledAt: time.Date(2025, 12, 1, 12, 0, 0, 0, time.Local)},
		{Name: "Consent-O-Matic", Version: "1.34", Kind: inventory.KindExtension,
			Browser: "Firefox", Path: "/ext/consent@firefox.org"},
	}
}

func itemNames(items []inventory.Item) []string {
	names := make([]string, len(items))
	for i, it := range items {
		names[i] = it.Name
	}
	return names
}

func TestSortSoftware(t *testing.T) {
	cases := []struct {
		key  string
		desc bool
		want string
	}{
		{"name", false, "Consent-O-Matic,Docker,Safari,uBlock Origin"},
		{"name", true, "uBlock Origin,Safari,Docker,Consent-O-Matic"},
		{"version", false, "Consent-O-Matic,uBlock Origin,Docker,Safari"},
		{"version", true, "Safari,Docker,uBlock Origin,Consent-O-Matic"},
		// Unknown installed dates sort last in either direction.
		{"date", false, "Docker,uBlock Origin,Safari,Consent-O-Matic"},
		{"date", true, "Safari,uBlock Origin,Docker,Consent-O-Matic"},
		{"type", false, "Docker,Safari,uBlock Origin,Consent-O-Matic"},
		{"type", true, "Consent-O-Matic,uBlock Origin,Safari,Docker"},
	}
	for _, tc := range cases {
		items := sampleSoftware()
		sortSoftware(items, tc.key, tc.desc)
		if got := strings.Join(itemNames(items), ","); got != tc.want {
			t.Errorf("sort %s desc=%v: got %s, want %s", tc.key, tc.desc, got, tc.want)
		}
	}
}

func TestFilterSoftware(t *testing.T) {
	items := sampleSoftware()
	if got := filterSoftware(items, ""); len(got) != 4 {
		t.Fatalf("empty filter: %d", len(got))
	}
	if got := filterSoftware(items, "chrome"); len(got) != 1 || got[0].Name != "uBlock Origin" {
		t.Fatalf("browser filter: %+v", got)
	}
	if got := filterSoftware(items, "EXTENSION"); len(got) != 2 {
		t.Fatalf("kind filter: %+v", got)
	}
	if got := filterSoftware(items, "4.30"); len(got) != 1 || got[0].Name != "Docker" {
		t.Fatalf("version filter: %+v", got)
	}
}

func TestSoftwareScreenLifecycle(t *testing.T) {
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 120, 40

	// s opens the screen and starts the (async) enumeration.
	updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	m = updated.(tuiModel)
	if m.mode != tuiSoftware {
		t.Fatalf("mode after s = %v", m.mode)
	}
	if !m.swLoading || cmd == nil {
		t.Fatalf("expected enumeration to start: loading=%v cmd=%v", m.swLoading, cmd != nil)
	}
	if !strings.Contains(m.View(), "enumerating") {
		t.Fatal("expected loading state in view")
	}

	// The enumeration result populates the list.
	updated, _ = m.Update(softwareMsg{seq: m.swSeq, items: sampleSoftware()})
	m = updated.(tuiModel)
	if m.swLoading || len(m.software) != 4 || len(m.swRows) != 4 {
		t.Fatalf("after softwareMsg: loading=%v software=%d rows=%d", m.swLoading, len(m.software), len(m.swRows))
	}

	// Re-entering the screen is instant (the list is cached).
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	m = updated.(tuiModel)
	if m.mode != tuiScan {
		t.Fatalf("mode after second s = %v", m.mode)
	}
	updated, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	m = updated.(tuiModel)
	if m.mode != tuiSoftware || cmd != nil || m.swLoading {
		t.Fatalf("re-enter: mode=%v cmd=%v loading=%v", m.mode, cmd != nil, m.swLoading)
	}

	// esc goes back to the findings screen.
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = updated.(tuiModel)
	if m.mode != tuiScan {
		t.Fatalf("mode after esc = %v", m.mode)
	}
}

func TestSoftwareScreenKeys(t *testing.T) {
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 120, 40
	m.software = sampleSoftware()
	m.mode = tuiSoftware
	m.rebuildSwRows()

	key := func(r rune) {
		updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = updated.(tuiModel)
	}

	// e toggles the extensions-only view.
	key('e')
	if !m.swExtOnly || len(m.swRows) != 2 {
		t.Fatalf("after e: extOnly=%v rows=%d", m.swExtOnly, len(m.swRows))
	}
	for _, it := range m.swRows {
		if it.Kind != inventory.KindExtension {
			t.Fatalf("extensions-only view contains %q", it.Name)
		}
	}
	key('e')
	if m.swExtOnly || len(m.swRows) != 4 {
		t.Fatalf("after second e: extOnly=%v rows=%d", m.swExtOnly, len(m.swRows))
	}

	// v sorts by version; pressing it again reverses the direction.
	key('v')
	if m.swSortKey != "version" || m.swSortDesc {
		t.Fatalf("after v: key=%q desc=%v", m.swSortKey, m.swSortDesc)
	}
	if got := strings.Join(itemNames(m.swRows), ","); got != "Consent-O-Matic,uBlock Origin,Docker,Safari" {
		t.Fatalf("version asc: %s", got)
	}
	key('v')
	if !m.swSortDesc {
		t.Fatal("second v should reverse the direction")
	}
	if got := strings.Join(itemNames(m.swRows), ","); got != "Safari,Docker,uBlock Origin,Consent-O-Matic" {
		t.Fatalf("version desc: %s", got)
	}

	// n switches to name sorting (ascending by default).
	key('n')
	if m.swSortKey != "name" || m.swSortDesc {
		t.Fatalf("after n: key=%q desc=%v", m.swSortKey, m.swSortDesc)
	}

	// j/k move the cursor.
	key('j')
	if m.swNav.cursor != 1 {
		t.Fatalf("cursor after j = %d", m.swNav.cursor)
	}
	key('k')
	if m.swNav.cursor != 0 {
		t.Fatalf("cursor after k = %d", m.swNav.cursor)
	}
}

func TestSoftwareScreenRenders(t *testing.T) {
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 120, 40
	m.software = sampleSoftware()
	m.mode = tuiSoftware
	m.rebuildSwRows()

	view := m.View()
	for _, want := range []string{
		"NAME", "VERSION", "INSTALLED", "TYPE", "BROWSER",
		"uBlock Origin", "Chrome", "application", "extension",
		"2025-03-14", "—", // dated row and the em dash for an unknown date
	} {
		if !strings.Contains(view, want) {
			t.Errorf("view missing %q in:\n%s", want, view)
		}
	}
}

func TestSoftwareColumnsSizing(t *testing.T) {
	// Wide enough: all five columns.
	cols := softwareColumns(sampleSoftware(), 120)
	if cols[len(cols)-1].title != "BROWSER" {
		t.Fatalf("expected a BROWSER column at width 120: %+v", cols)
	}
	// Narrow: the browser column is dropped so the essential ones fit.
	cols = softwareColumns(sampleSoftware(), 70)
	if cols[len(cols)-1].title == "BROWSER" {
		t.Fatalf("BROWSER should be dropped at width 70: %+v", cols)
	}
	total := 0
	for i, c := range cols {
		if i > 0 {
			total += 2 // inter-column gap
		}
		total += c.width
	}
	if total > 70 {
		t.Fatalf("columns total %d > 70: %+v", total, cols)
	}
}

func TestBootstrapFeedsScanAndSoftwareList(t *testing.T) {
	old := scanRunner
	started := make(chan struct{})
	var optsSeen scan.Options
	scanRunner = func(ctx context.Context, opts scan.Options, emit func(scan.Event)) error {
		optsSeen = opts
		close(started)
		return nil
	}
	t.Cleanup(func() { scanRunner = old })

	m := newTUIModel(nil) // live mode: no loaded result
	m.width, m.height = 120, 40
	m.swLoading = true // Run marks the startup enumeration as running

	updated, _ := m.Update(bootstrapMsg{bundle: inventory.Bundle{
		Apps:     []inventory.App{{Name: "Docker", Version: "4.30.0", Path: "/Applications/Docker.app"}},
		Software: sampleSoftware(),
	}})
	m = updated.(tuiModel)
	<-started

	if m.swLoading || len(m.software) != 4 {
		t.Fatalf("loading=%v software=%d", m.swLoading, len(m.software))
	}
	// The scan started from the shared enumeration instead of running its
	// own inventory pass.
	if optsSeen.Inventory == nil || len(optsSeen.Inventory.Apps) != 1 {
		t.Fatal("the scan should share the startup enumeration")
	}
}

func TestBootstrapDoesNotScanLoadedResult(t *testing.T) {
	old := scanRunner
	ran := false
	scanRunner = func(ctx context.Context, opts scan.Options, emit func(scan.Event)) error {
		ran = true
		return nil
	}
	t.Cleanup(func() { scanRunner = old })

	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 120, 40

	updated, _ := m.Update(bootstrapMsg{bundle: inventory.Bundle{Software: sampleSoftware()}})
	m = updated.(tuiModel)
	if ran {
		t.Fatal("a loaded result should not auto-start a scan")
	}
	if len(m.software) != 4 {
		t.Fatalf("software=%d, want 4", len(m.software))
	}
}

func TestSoftwareScreenRescansWithR(t *testing.T) {
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 120, 40
	m.software = sampleSoftware()
	m.mode = tuiSoftware
	m.rebuildSwRows()

	updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
	m = updated.(tuiModel)
	if cmd == nil || !m.swLoading {
		t.Fatalf("cmd=%v loading=%v", cmd != nil, m.swLoading)
	}
	if len(m.software) != 4 {
		t.Fatal("the previous list should stay on screen during a rescan")
	}
	if !strings.Contains(m.note, "rescanning") {
		t.Fatalf("note = %q", m.note)
	}

	// The fresh list replaces it when it arrives.
	updated, _ = m.Update(softwareMsg{seq: m.swSeq, items: sampleSoftware()})
	m = updated.(tuiModel)
	if m.swLoading || len(m.software) != 4 {
		t.Fatalf("loading=%v software=%d", m.swLoading, len(m.software))
	}
	if !strings.Contains(m.note, "applications") {
		t.Fatalf("note = %q", m.note)
	}
}

func TestRescanKeepsSoftwareList(t *testing.T) {
	old := scanRunner
	scanRunner = func(ctx context.Context, opts scan.Options, emit func(scan.Event)) error {
		return nil
	}
	t.Cleanup(func() { scanRunner = old })

	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 120, 40
	m.software = sampleSoftware()

	// The CVE rescan has its own lifecycle and leaves the software list
	// cached.
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
	m = updated.(tuiModel)
	if len(m.software) != 4 || m.swLoading {
		t.Fatalf("software=%d loading=%v", len(m.software), m.swLoading)
	}
}

// ---------------------------------------------------------------------------
// Findings list sorting
// ---------------------------------------------------------------------------

// sortSampleFindings returns four findings whose columns each order
// distinctly, so every sort key has an unambiguous expected result.
func sortSampleFindings() []report.Finding {
	return []report.Finding{
		{App: "Safari", AppVersion: "18.0", CVEID: "CVE-2026-0001", Severity: "CRITICAL", Score: 9.8, AffectedRange: "<18.1"},
		{App: "Chrome", AppVersion: "120.0", CVEID: "CVE-2026-0002", Severity: "MEDIUM", Score: 5.0, AffectedRange: "<121.0"},
		{App: "Docker", AppVersion: "4.36", CVEID: "CVE-2026-0003", Severity: "HIGH", Score: 8.1, AffectedRange: "<4.37"},
		{App: "Firefox", AppVersion: "133", CVEID: "CVE-2026-0004", Severity: "LOW", Score: 3.1, AffectedRange: "<134"},
	}
}

func findingApps(findings []report.Finding) []string {
	apps := make([]string, len(findings))
	for i, f := range findings {
		apps[i] = f.App
	}
	return apps
}

func TestSortFindings(t *testing.T) {
	cases := []struct {
		key  string
		desc bool
		want string
	}{
		{"severity", false, "Firefox,Chrome,Docker,Safari"},
		{"severity", true, "Safari,Docker,Chrome,Firefox"},
		{"score", false, "Firefox,Chrome,Docker,Safari"},
		{"score", true, "Safari,Docker,Chrome,Firefox"},
		{"app", false, "Chrome,Docker,Firefox,Safari"},
		{"app", true, "Safari,Firefox,Docker,Chrome"},
		{"version", false, "Docker,Safari,Chrome,Firefox"},
		{"version", true, "Firefox,Chrome,Safari,Docker"},
		{"cve", false, "Safari,Chrome,Docker,Firefox"},
		{"cve", true, "Firefox,Docker,Chrome,Safari"},
		{"affected", false, "Chrome,Firefox,Safari,Docker"},
		{"affected", true, "Docker,Safari,Firefox,Chrome"},
	}
	for _, tc := range cases {
		findings := sortSampleFindings()
		sortFindings(findings, tc.key, tc.desc)
		if got := strings.Join(findingApps(findings), ","); got != tc.want {
			t.Errorf("sort %s desc=%v: got %s, want %s", tc.key, tc.desc, got, tc.want)
		}
	}
}

func TestFindingsScreenSortKeys(t *testing.T) {
	m := newTUIModel(&report.Result{Findings: sortSampleFindings()})
	m.width, m.height = 120, 40
	m.rebuildRows()

	key := func(r rune) {
		updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = updated.(tuiModel)
	}

	// S sorts by severity, worst first; pressing it again reverses.
	key('S')
	if m.sortKey != "severity" || !m.sortDesc {
		t.Fatalf("after S: key=%q desc=%v", m.sortKey, m.sortDesc)
	}
	if got := strings.Join(findingApps(m.rows), ","); got != "Safari,Docker,Chrome,Firefox" {
		t.Fatalf("severity desc: %s", got)
	}
	if !strings.Contains(m.note, "severity") {
		t.Fatalf("note = %q", m.note)
	}
	key('S')
	if m.sortKey != "severity" || m.sortDesc {
		t.Fatalf("after second S: key=%q desc=%v", m.sortKey, m.sortDesc)
	}
	if got := strings.Join(findingApps(m.rows), ","); got != "Firefox,Chrome,Docker,Safari" {
		t.Fatalf("severity asc: %s", got)
	}

	// a switches to app sorting (ascending by default).
	key('a')
	if m.sortKey != "app" || m.sortDesc {
		t.Fatalf("after a: key=%q desc=%v", m.sortKey, m.sortDesc)
	}
	if got := strings.Join(findingApps(m.rows), ","); got != "Chrome,Docker,Firefox,Safari" {
		t.Fatalf("app asc: %s", got)
	}

	// v, c, o, and f each set their own key.
	for _, tc := range []struct {
		r    rune
		want string
	}{
		{'v', "version"}, {'c', "cve"}, {'o', "score"}, {'f', "affected"},
	} {
		key(tc.r)
		if m.sortKey != tc.want {
			t.Fatalf("after %c: key=%q, want %q", tc.r, m.sortKey, tc.want)
		}
	}
}

func TestSortKeyDoesNotHijackDetails(t *testing.T) {
	// Regression: the sort keys are new; d and enter must still open the
	// detail pane rather than sorting.
	m := newTUIModel(&report.Result{Findings: sortSampleFindings()})
	m.width, m.height = 120, 40
	m.rebuildRows()

	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m = updated.(tuiModel)
	if m.mode != tuiDetail {
		t.Fatalf("mode after d = %v, want detail", m.mode)
	}
	if m.sortKey != "" {
		t.Fatalf("d should not set a sort key, got %q", m.sortKey)
	}
}

func TestSortActiveColumnUnderlined(t *testing.T) {
	// The header marks the active sort column; with none set, no column is
	// the sort key, and once set the key matches the column title.
	m := newTUIModel(&report.Result{Findings: sortSampleFindings()})
	m.width, m.height = 120, 40
	if sortTitleKey("SEVERITY") != "severity" || sortTitleKey("AFFECTED") != "affected" {
		t.Fatal("sortTitleKey mapping is wrong")
	}
	if m.sortKey != "" {
		t.Fatalf("default sort key = %q, want empty", m.sortKey)
	}
	m.setSort("score")
	if sortTitleKey("SCORE") != m.sortKey {
		t.Fatalf("after sorting by score, SCORE column key %q != sort key %q", sortTitleKey("SCORE"), m.sortKey)
	}
}

func TestResumePrompt(t *testing.T) {
	old := hasCheckpoint
	hasCheckpoint = func() bool { return true }
	t.Cleanup(func() { hasCheckpoint = old })

	started := make(chan scan.Options, 1)
	oldRunner := scanRunner
	scanRunner = func(ctx context.Context, opts scan.Options, emit func(scan.Event)) error {
		select {
		case started <- opts:
		default:
		}
		emit(scan.Event{Kind: scan.EvDone, Result: &report.Result{}})
		return nil
	}
	t.Cleanup(func() { scanRunner = oldRunner })

	m := newTUIModel(nil)
	m.width, m.height = 120, 40

	// r offers the resume when a checkpoint exists.
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	m = updated.(tuiModel)
	if !m.resumePrompt || !strings.Contains(m.note, "resume") {
		t.Fatalf("after r: prompt=%v note=%q", m.resumePrompt, m.note)
	}

	// Anything other than y cancels the prompt.
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	m = updated.(tuiModel)
	if m.resumePrompt {
		t.Fatal("n should cancel the resume prompt")
	}

	// r again, then y: the scan restarts with Resume set.
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	m = updated.(tuiModel)
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m = updated.(tuiModel)
	select {
	case opts := <-started:
		if !opts.Resume {
			t.Fatal("the resumed scan must carry Resume")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("resume did not restart the scan")
	}
}

func TestResumeWithoutCheckpoint(t *testing.T) {
	old := hasCheckpoint
	hasCheckpoint = func() bool { return false }
	t.Cleanup(func() { hasCheckpoint = old })

	m := newTUIModel(nil)
	m.width, m.height = 120, 40
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	m = updated.(tuiModel)
	if m.resumePrompt {
		t.Fatal("r must not prompt when no checkpoint exists")
	}
	if !strings.Contains(m.note, "no interrupted scan") {
		t.Fatalf("note = %q, want the no-checkpoint note", m.note)
	}
}

func TestScanETAStatusLine(t *testing.T) {
	m := newTUIModel(nil)
	m.width, m.height = 120, 40
	m.scanStart = time.Now().Add(-30 * time.Second)

	start := scan.Event{Kind: scan.EvTargetStart, Current: 10, Total: 100, Name: "openssl"}
	updated, _ := m.Update(scanMsg{seq: m.scanSeq, ev: start})
	m = updated.(tuiModel)
	if !strings.Contains(m.note, "ETA") {
		t.Fatalf("note = %q, want an ETA", m.note)
	}

	// A resumed run withholds the estimate: its replayed targets complete
	// near-instantly and would skew the rate.
	m.scanOpts.Resume = true
	updated, _ = m.Update(scanMsg{seq: m.scanSeq, ev: start})
	m = updated.(tuiModel)
	if strings.Contains(m.note, "ETA") {
		t.Fatalf("resumed scan note = %q, want no ETA", m.note)
	}
}

func TestFormatDuration(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{45 * time.Second, "45s"},
		{90 * time.Second, "1m30s"},
		{59*time.Minute + 5*time.Second, "59m05s"},
		{2 * time.Hour, "2h00m"},
		{90 * time.Minute, "1h30m"},
	}
	for _, c := range cases {
		if got := formatDuration(c.d); got != c.want {
			t.Errorf("formatDuration(%v) = %q, want %q", c.d, got, c.want)
		}
	}
}

// ---------------------------------------------------------------------------
// Acknowledging CVEs
// ---------------------------------------------------------------------------

func TestAcknowledgeFlow(t *testing.T) {
	// x opens the reason prompt for the selected finding; enter writes
	// the acknowledgement, marks the finding, and the finished result's
	// counts follow the decision.
	var added []ack.Entry
	oldAdd := ackAdd
	ackAdd = func(e ack.Entry) ([]ack.Entry, error) {
		added = append(added, e)
		return []ack.Entry{e}, nil
	}
	t.Cleanup(func() { ackAdd = oldAdd })

	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 100, 40

	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	m = updated.(tuiModel)
	if !m.ackPrompt {
		t.Fatal("x should open the acknowledgement prompt")
	}
	if !strings.Contains(m.ackReason.Prompt, "CVE-2026-0001") {
		t.Fatalf("prompt = %q, want the CVE id", m.ackReason.Prompt)
	}

	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("no")})
	m = updated.(tuiModel)
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = updated.(tuiModel)

	if m.ackPrompt {
		t.Fatal("enter should close the prompt")
	}
	if len(added) != 1 || added[0].CVE != "CVE-2026-0001" ||
		added[0].App != "Safari" || added[0].Reason != "no" {
		t.Fatalf("added = %+v, want the selected finding with its reason", added)
	}
	if len(m.rows) == 0 || !m.rows[0].Acknowledged {
		t.Fatalf("rows = %+v, want the finding marked", m.rows)
	}
	if !strings.Contains(m.note, "acknowledged CVE-2026-0001") {
		t.Fatalf("note = %q", m.note)
	}
	if m.result == nil || m.result.Acknowledged != 1 {
		t.Fatalf("result acknowledged = %+v, want 1", m.result)
	}
}

func TestAcknowledgePromptCancel(t *testing.T) {
	// esc cancels the prompt without writing anything.
	called := false
	oldAdd := ackAdd
	ackAdd = func(ack.Entry) ([]ack.Entry, error) {
		called = true
		return nil, nil
	}
	t.Cleanup(func() { ackAdd = oldAdd })

	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 100, 40
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	m = updated.(tuiModel)
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = updated.(tuiModel)

	if called {
		t.Fatal("esc should not write the acknowledgement")
	}
	if m.ackPrompt {
		t.Fatal("esc should close the prompt")
	}
	if m.note != "acknowledge cancelled" {
		t.Fatalf("note = %q", m.note)
	}
	if len(m.rows) == 0 || m.rows[0].Acknowledged {
		t.Fatal("the finding should stay unmarked")
	}
}

func TestAcknowledgeWriteFailureIsANote(t *testing.T) {
	// A list that cannot be written is a note, not a crash: the finding
	// stays unmarked and the session goes on.
	oldAdd := ackAdd
	ackAdd = func(ack.Entry) ([]ack.Entry, error) {
		return nil, fmt.Errorf("disk full")
	}
	t.Cleanup(func() { ackAdd = oldAdd })

	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 100, 40
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	m = updated.(tuiModel)
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = updated.(tuiModel)

	if !strings.Contains(m.note, "acknowledge failed") {
		t.Fatalf("note = %q", m.note)
	}
	if len(m.rows) == 0 || m.rows[0].Acknowledged {
		t.Fatal("the finding should stay unmarked")
	}
}

func TestUnacknowledgeFlow(t *testing.T) {
	// x on an acknowledged finding removes its acknowledgement without a
	// prompt: the entry is gone and the finding counts again.
	var removedCVE, removedApp string
	oldRemove := ackRemove
	ackRemove = func(cve, app string) ([]ack.Entry, bool, error) {
		removedCVE, removedApp = cve, app
		return nil, true, nil
	}
	t.Cleanup(func() { ackRemove = oldRemove })

	f := sampleFindings()[0]
	f.Acknowledged = true
	m := newTUIModel(&report.Result{Findings: []report.Finding{f}})
	m.width, m.height = 100, 40
	m.acks = []ack.Entry{{CVE: f.CVEID, App: f.App}}

	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	m = updated.(tuiModel)

	if removedCVE != "CVE-2026-0001" || removedApp != "Safari" {
		t.Fatalf("removed %s in %s", removedCVE, removedApp)
	}
	if m.ackPrompt {
		t.Fatal("unacknowledging should not open the prompt")
	}
	if len(m.rows) == 0 || m.rows[0].Acknowledged {
		t.Fatal("the finding should be unmarked")
	}
	if !strings.Contains(m.note, "removed") {
		t.Fatalf("note = %q", m.note)
	}
	if m.result == nil || m.result.Acknowledged != 0 {
		t.Fatalf("result acknowledged = %+v, want 0", m.result)
	}
}

func TestAcknowledgeFromDetailPane(t *testing.T) {
	// x works from the detail pane too: it addresses the same selected
	// row, and the reason prompt keeps the keys from the detail pane —
	// typing a reason and confirming writes the acknowledgement.
	var added []ack.Entry
	oldAdd := ackAdd
	ackAdd = func(e ack.Entry) ([]ack.Entry, error) {
		added = append(added, e)
		return []ack.Entry{e}, nil
	}
	t.Cleanup(func() { ackAdd = oldAdd })

	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 100, 40
	m.mode = tuiDetail
	m.openDetail()
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	m = updated.(tuiModel)
	if !m.ackPrompt {
		t.Fatal("x should open the prompt from the detail pane")
	}
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("ok")})
	m = updated.(tuiModel)
	if m.ackReason.Value() != "ok" {
		t.Fatalf("the prompt should keep typed keys, value = %q", m.ackReason.Value())
	}
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = updated.(tuiModel)
	if len(added) != 1 || added[0].CVE != "CVE-2026-0001" || added[0].Reason != "ok" {
		t.Fatalf("added = %+v, want the selected finding with its reason", added)
	}
	if len(m.rows) == 0 || !m.rows[0].Acknowledged {
		t.Fatal("the finding should be marked")
	}
}

func TestEvDoneReMarksWithSessionAcks(t *testing.T) {
	// A scan that finished after the list was read carries the flags as
	// the scan saw them; the session's list re-marks its findings, so an
	// acknowledge written mid-scan still shows when the scan lands.
	m := newTUIModel(nil)
	m.width, m.height = 100, 40
	m.acks = []ack.Entry{{CVE: "CVE-2026-0001", App: "Safari"}}
	updated, _ := m.Update(scanMsg{seq: m.scanSeq, ev: scan.Event{Kind: scan.EvDone,
		Result: &report.Result{Findings: sampleFindings()}}})
	m = updated.(tuiModel)
	if len(m.rows) == 0 || !m.rows[0].Acknowledged {
		t.Fatalf("rows = %+v, want the Safari finding marked", m.rows)
	}
	if m.result == nil || m.result.Acknowledged != 1 {
		t.Fatalf("result acknowledged = %+v, want 1", m.result)
	}
}

func TestViewMarksAcknowledged(t *testing.T) {
	// An acknowledged row carries a checkmark in the CVE column, and the
	// header tally counts the decided findings.
	f := sampleFindings()[0]
	f.Acknowledged = true
	m := newTUIModel(&report.Result{Findings: []report.Finding{f}})
	m.width, m.height = 120, 40
	view := m.View()
	if !strings.Contains(view, "✓") {
		t.Fatalf("view missing the acked marker:\n%s", view)
	}
	if !strings.Contains(view, "1 acked") {
		t.Fatalf("view missing the acked tally:\n%s", view)
	}
}

func TestDetailContentShowsAck(t *testing.T) {
	// The detail pane carries the acknowledgement: when, why, and until
	// when.
	f := sampleFindings()[0]
	f.Acknowledged = true
	out, _ := detailContent(f, 80, -1, nil, nil, "acknowledged 2026-12-19 — not reachable (expires 2027-01-01)")
	if !strings.Contains(out, "Ack") || !strings.Contains(out, "not reachable") ||
		!strings.Contains(out, "expires 2027-01-01") {
		t.Fatalf("detail content missing the acknowledgement:\n%s", out)
	}
}

func TestAckNoteText(t *testing.T) {
	// The note renders the stamp, the reason, and the expiry as given;
	// missing pieces are simply left out.
	got := ackNoteText(ack.Entry{
		Acknowledged: "2026-12-19T14:03:00Z",
		Reason:       "not reachable",
		Expires:      "2027-01-01",
	})
	if got != "acknowledged 2026-12-19 — not reachable (expires 2027-01-01)" {
		t.Fatalf("ackNoteText = %q", got)
	}
	got = ackNoteText(ack.Entry{})
	if got != "acknowledged" {
		t.Fatalf("ackNoteText = %q, want the bare stamp", got)
	}
}

func TestFixScreenRenderNavigateAndYank(t *testing.T) {
	findings := []report.Finding{
		{App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew", CVEID: "CVE-2026-0001", Severity: "CRITICAL", Score: 9.8},
		{App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew", CVEID: "CVE-2026-0002", Severity: "HIGH", Score: 7.5},
		{App: "requests", AppVersion: "2.28.0", Source: "pip", CVEID: "CVE-2026-0003", Severity: "MEDIUM", Score: 5.0},
		{App: "Safari", AppVersion: "18.0", CVEID: "CVE-2026-0004", Severity: "LOW", Score: 3.0},
		{App: "curl", AppVersion: "8.0", Source: "homebrew", CVEID: "CVE-2026-0005", Severity: "HIGH", Score: 7.0, Acknowledged: true},
	}

	var copied []string
	oldCopy := clipboardCopy
	clipboardCopy = func(data []byte) error {
		copied = append(copied, string(data))
		return nil
	}
	t.Cleanup(func() { clipboardCopy = oldCopy })

	m := newTUIModel(&report.Result{Findings: findings})
	m.width, m.height = 120, 40

	// Pressing F opens the fix screen with deduplicated commands and summary.
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("F")})
	m = updated.(tuiModel)
	if m.mode != tuiFix {
		t.Fatalf("mode = %v, want tuiFix", m.mode)
	}
	view := m.View()
	for _, want := range []string{
		"brew upgrade openssl@3",
		"pip install --upgrade requests",
		"3 of 4 active findings have a command",
		"1 acknowledged finding was left out",
		"Verify each command before running it.",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("fix view missing %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "brew upgrade curl") {
		t.Fatalf("acknowledged finding should not appear in fix view:\n%s", view)
	}

	// Move down to the second command and yank it.
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("j")})
	m = updated.(tuiModel)
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	m = updated.(tuiModel)
	if len(copied) != 1 || copied[0] != "pip install --upgrade requests" {
		t.Fatalf("yank single = %q, want pip command", copied)
	}

	// Y yanks all commands, one per line.
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("Y")})
	m = updated.(tuiModel)
	wantAll := "brew upgrade openssl@3\npip install --upgrade requests"
	if len(copied) != 2 || copied[1] != wantAll {
		t.Fatalf("yank all = %q, want %q", copied, wantAll)
	}

	// Enter filters the findings list to the selected command's app.
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = updated.(tuiModel)
	if m.mode != tuiScan || m.filterText != "requests" || len(m.rows) != 1 {
		t.Fatalf("after enter: mode=%v filter=%q rows=%d", m.mode, m.filterText, len(m.rows))
	}

	// F opens fix again, ? opens help from fix and returns to fix, esc goes back.
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("F")})
	m = updated.(tuiModel)
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("?")})
	m = updated.(tuiModel)
	if m.mode != tuiHelp || m.helpFrom != tuiFix {
		t.Fatalf("help from fix: mode=%v helpFrom=%v", m.mode, m.helpFrom)
	}
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = updated.(tuiModel)
	if m.mode != tuiFix {
		t.Fatalf("esc from help: mode=%v, want tuiFix", m.mode)
	}
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = updated.(tuiModel)
	if m.mode != tuiScan {
		t.Fatalf("esc from fix: mode=%v, want tuiScan", m.mode)
	}
}

func TestFixScreenEmptyStates(t *testing.T) {
	// No findings yet while scanning.
	m := newTUIModel(nil)
	m.width, m.height = 100, 30
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("F")})
	m = updated.(tuiModel)
	if !strings.Contains(m.View(), "scanning for findings") {
		t.Fatalf("scanning view:\n%s", m.View())
	}

	// Finished scan with no findings.
	m.scanDone = true
	if !strings.Contains(m.View(), "nothing to upgrade") {
		t.Fatalf("empty findings view:\n%s", m.View())
	}

	// Only unmanaged findings.
	m = newTUIModel(&report.Result{Findings: []report.Finding{
		{App: "Safari", CVEID: "CVE-1", Severity: "HIGH", Score: 7.5},
	}})
	m.width, m.height = 100, 30
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("F")})
	m = updated.(tuiModel)
	view := m.View()
	if !strings.Contains(view, "no package-manager upgrade commands apply") ||
		!strings.Contains(view, "0 of 1 active finding") {
		t.Fatalf("unmanaged-only fix view:\n%s", view)
	}
}
