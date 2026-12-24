package tui

// The update loop: every message and key the TUI handles, and the scan
// lifecycle (start, restart, cancel) around them.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/abecher22/cvescan/internal/ack"
	"github.com/abecher22/cvescan/internal/inventory"
	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/scan"
)

// beginScan starts (or restarts) the live scan: it cancels any previous
// run, wires a fresh event feed tagged with a new run sequence, and returns
// the command that reads the first event. When useInventory is set and a
// startup enumeration exists, the scan reuses it instead of enumerating
// the inventory again.
func (m *tuiModel) beginScan(useInventory bool) tea.Cmd {
	if m.scanCancel != nil {
		m.scanCancel()
	}
	base := m.baseCtx
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithCancel(base)
	m.scanCancel = cancel
	m.scanSeq++
	seq := m.scanSeq
	m.scanStart = time.Now()
	opts := m.scanOpts
	if useInventory && m.bundle != nil {
		opts.Inventory = m.bundle
	}

	events := make(chan scanMsg, 256)
	m.events = events
	// Capture the runner now, not in the goroutine, so a test that swaps
	// the global cannot race with (or be picked up by) a late goroutine.
	runner := scanRunner
	go func() {
		defer close(events)
		err := runner(ctx, opts, func(e scan.Event) {
			select {
			case events <- scanMsg{seq: seq, ev: e}:
			case <-ctx.Done():
			}
		})
		if err != nil {
			select {
			case events <- scanMsg{seq: seq, ev: scan.Event{Kind: scan.EvError, Err: err}}:
			case <-ctx.Done():
			}
		}
	}()
	return waitScanMsg(events, seq)
}

// rescan restarts the live scan from scratch, discarding the current
// findings. It works from a finished scan, a scan in progress (which is
// cancelled), or a loaded result.
func (m tuiModel) rescan() (tea.Model, tea.Cmd) {
	m.findings = nil
	m.rows = nil
	m.nav.gotoTop()
	m.result = nil
	m.scanDone = false
	m.scanCurrent, m.scanTotal, m.scanName = 0, 0, ""
	// The software list has its own lifecycle (enumerated at startup,
	// rescanned with R on the software screen), so the CVE rescan leaves
	// it alone. The rescan itself enumerates from scratch.
	m.note = "rescanning…"
	cmd := m.beginScan(false)
	return m, cmd
}

func (m tuiModel) Init() tea.Cmd {
	var cmds []tea.Cmd
	if m.mode == tuiIntro {
		cmds = append(cmds, introTick(0))
	}
	if m.events != nil {
		cmds = append(cmds, waitScanMsg(m.events, m.scanSeq))
	}
	// One enumeration pass at startup feeds both the scan and the software
	// screen.
	cmds = append(cmds, m.enumerateBundle)
	if len(cmds) == 0 {
		return nil
	}
	return tea.Batch(cmds...)
}

// waitScanMsg reads the next scan event as a tea message.
func waitScanMsg(events <-chan scanMsg, seq int) tea.Cmd {
	return func() tea.Msg {
		sm, ok := <-events
		if !ok {
			return scanClosedMsg{seq: seq}
		}
		return sm
	}
}

// rearmScan returns the command that reads the next scan event, or nil when
// there is no live feed.
func (m tuiModel) rearmScan() tea.Cmd {
	if m.events == nil {
		return nil
	}
	return waitScanMsg(m.events, m.scanSeq)
}

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.filter.Width = max(8, m.width-4)
		m.swFilter.Width = max(8, m.width-4)
		m.ackReason.Width = max(8, m.width-4)
		if m.mode == tuiDetail && len(m.rows) > 0 && m.nav.cursor < len(m.rows) {
			m.refreshDetail(false)
		}
		return m, nil

	case scanMsg:
		if msg.seq != m.scanSeq {
			return m, nil // event from a superseded scan run
		}
		return m.handleScanEvent(msg.ev)

	case scanClosedMsg:
		// The feed ended without a done event; nothing more to do. A
		// superseded run's feed closing is ignored the same way.
		return m, nil

	case softwareMsg:
		if msg.seq != m.swSeq {
			return m, nil // stale response from a superseded request
		}
		m.swLoading = false
		if msg.err != nil {
			m.note = fmt.Sprintf("software list failed: %v", msg.err)
			return m, nil
		}
		m.software = msg.items
		m.rebuildSwRows()
		m.swNav.gotoTop()
		if m.mode == tuiSoftware {
			apps, exts := softwareCounts(m.software)
			m.note = fmt.Sprintf("%d applications · %d browser extensions", apps, exts)
		}
		return m, nil

	case bootstrapMsg:
		m.bundle = &msg.bundle
		m.swLoading = false
		m.software = msg.bundle.Software
		if msg.bundle.Err != nil {
			m.note = fmt.Sprintf("installed software enumeration failed: %v", msg.bundle.Err)
		} else if m.mode == tuiSoftware {
			apps, exts := softwareCounts(m.software)
			m.note = fmt.Sprintf("%d applications · %d browser extensions", apps, exts)
		}
		m.rebuildSwRows()
		// The live scan starts here, sharing the enumeration; a loaded
		// result or a scan already running is left alone.
		if m.events == nil && !m.scanDone {
			return m, m.beginScan(msg.bundle.Err == nil)
		}
		return m, nil

	case introFrameMsg:
		if m.mode != tuiIntro {
			return m, nil // a stale frame from a finished intro
		}
		m.introFrame = msg.frame
		if msg.frame >= m.introTotal() {
			m.endIntro()
			return m, nil
		}
		return m, introTick(msg.frame)

	case aiResultMsg:
		if msg.seq != m.aiSeq {
			return m, nil // stale response from a cancelled request
		}
		m.aiLoading = false
		m.aiCancel = nil
		if msg.err != nil {
			m.note = fmt.Sprintf("AI: %v", msg.err)
		} else {
			m.aiTips = msg.tips
			m.note = fmt.Sprintf("AI suggestions ready (%d)", len(msg.tips))
			m.refreshDetail(false)
		}
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

// ---------------------------------------------------------------------------
// Key handling
// ---------------------------------------------------------------------------

func (m tuiModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	// The acknowledgement reason prompt owns every key until answered,
	// from the list and the detail pane alike — it is checked before the
	// pane dispatch so the prompt keeps the keys in both.
	if m.ackPrompt {
		return m.handleAckPromptKey(msg)
	}

	switch m.mode {
	case tuiIntro:
		return m.handleIntroKey(msg)
	case tuiHelp:
		switch msg.String() {
		case "ctrl+c":
			return m, tea.Quit
		case "q", "esc", "?", "enter":
			m.mode = m.helpFrom
		}
		return m, nil
	case tuiDetail:
		return m.handleDetailKey(msg)
	case tuiSoftware:
		return m.handleSoftwareKey(msg)
	case tuiFix:
		return m.handleFixKey(msg)
	}

	if m.filtering {
		return m.handleFilterKey(msg)
	}

	// The resume confirmation owns every key until it is answered.
	if m.resumePrompt {
		return m.answerResumePrompt(msg)
	}

	return m.handleListKey(msg)
}

func (m tuiModel) handleListKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q", "ctrl+c":
		return m, tea.Quit
	case "/":
		m.filtering = true
		m.filter.SetValue(m.filterText)
		m.filter.CursorEnd()
		return m, m.filter.Focus()
	case "esc":
		if m.filterText != "" {
			m.clearFilter()
		}
		return m, nil
	case "j", "down":
		m.moveCursor(1)
	case "k", "up":
		m.moveCursor(-1)
	case "g":
		m.nav.gotoTop()
	case "G":
		m.nav.gotoBottom(len(m.rows))
		m.ensureCursorVisible()
	case "pgdown", "ctrl+d":
		m.moveCursor(m.bodyHeight() / 2)
	case "pgup", "ctrl+u":
		m.moveCursor(-m.bodyHeight() / 2)
	case "enter", "d":
		if len(m.rows) > 0 {
			m.mode = tuiDetail
			m.openDetail()
		}
	case "s":
		return m.enterSoftware()
	case "F":
		return m.enterFix()
	case "R":
		return m.rescan()
	case "r":
		if hasCheckpoint() {
			m.resumePrompt = true
			m.note = "resume the interrupted scan? [y/N]"
		} else {
			m.note = "no interrupted scan to resume"
		}
	case "x":
		return m.toggleAcknowledge()
	case "y":
		return m.yankSelected()
	case "S":
		m.setSort("severity")
	case "o":
		m.setSort("score")
	case "a":
		m.setSort("app")
	case "v":
		m.setSort("version")
	case "c":
		m.setSort("cve")
	case "f":
		m.setSort("affected")
	case "?":
		m.helpFrom = tuiScan
		m.mode = tuiHelp
	}
	return m, nil
}

// answerResumePrompt is the resume confirmation, which owns every key until
// it is answered: y resumes the interrupted scan from its checkpoint, q
// quits, and anything else cancels.
func (m tuiModel) answerResumePrompt(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.resumePrompt = false
	switch msg.String() {
	case "y", "Y":
		m.scanOpts.Resume = true
		return m.rescan()
	case "q", "ctrl+c":
		return m, tea.Quit
	default:
		m.note = "resume cancelled"
	}
	return m, nil
}

// ---------------------------------------------------------------------------
// Acknowledging CVEs
// ---------------------------------------------------------------------------

// toggleAcknowledge is the x key: it acknowledges the selected finding —
// opening the reason prompt — or removes the acknowledgement when the
// finding is already acknowledged. It works from the list and the detail
// pane alike; both address the same selected row.
func (m tuiModel) toggleAcknowledge() (tea.Model, tea.Cmd) {
	if len(m.rows) == 0 || m.nav.cursor >= len(m.rows) {
		return m, nil
	}
	f := m.rows[m.nav.cursor]
	if f.Acknowledged {
		return m.unacknowledge(f)
	}
	// The reason prompt owns every key until it is answered; enter
	// acknowledges with the reason typed (or none), esc cancels.
	m.ackPrompt = true
	m.ackReason.SetValue("")
	m.ackReason.Prompt = fmt.Sprintf("ack %s: ", f.CVEID)
	return m, m.ackReason.Focus()
}

// handleAckPromptKey feeds the reason prompt: enter acknowledges the
// selected finding with the reason typed, esc cancels, ctrl+c quits, and
// every other key goes to the input.
func (m tuiModel) handleAckPromptKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c":
		return m, tea.Quit
	case "enter":
		m.ackPrompt = false
		m.ackReason.Blur()
		return m.acknowledgeSelected(strings.TrimSpace(m.ackReason.Value()))
	case "esc":
		m.ackPrompt = false
		m.ackReason.Blur()
		m.note = "acknowledge cancelled"
		return m, nil
	}
	var cmd tea.Cmd
	m.ackReason, cmd = m.ackReason.Update(msg)
	return m, cmd
}

// acknowledgeSelected writes the acknowledgement of the selected finding to
// the list and re-marks what it suppresses.
func (m tuiModel) acknowledgeSelected(reason string) (tea.Model, tea.Cmd) {
	if len(m.rows) == 0 || m.nav.cursor >= len(m.rows) {
		return m, nil
	}
	f := m.rows[m.nav.cursor]
	entries, err := ackAdd(ack.Entry{CVE: f.CVEID, App: f.App, Reason: reason})
	if err != nil {
		m.note = fmt.Sprintf("acknowledge failed: %v", err)
		return m, nil
	}
	m.acks = entries
	m.applyAcks()
	m.note = fmt.Sprintf("acknowledged %s — suppressed from the risk score and --fail-on", f.CVEID)
	if m.mode == tuiDetail {
		m.refreshDetail(false)
	}
	return m, nil
}

// unacknowledge removes the entries acknowledging the finding — the ones
// scoped to its app and any written for every app — and re-marks the list.
func (m tuiModel) unacknowledge(f report.Finding) (tea.Model, tea.Cmd) {
	entries, removed, err := ackRemove(f.CVEID, f.App)
	if err != nil {
		m.note = fmt.Sprintf("could not update the acknowledgement list: %v", err)
		return m, nil
	}
	m.acks = entries
	m.applyAcks()
	if removed {
		m.note = fmt.Sprintf("acknowledgement of %s removed — it counts toward the risk score again", f.CVEID)
	} else {
		m.note = fmt.Sprintf("no acknowledgement found for %s", f.CVEID)
	}
	if m.mode == tuiDetail {
		m.refreshDetail(false)
	}
	return m, nil
}

// applyAcks re-derives the acknowledgement flags of the findings against the
// current list, refreshes the rows, and re-summarizes a finished result so
// the risk readout and the counts follow the decision.
func (m *tuiModel) applyAcks() {
	report.MarkAcknowledged(m.findings, m.acks)
	m.rebuildRows()
	if m.result != nil {
		m.result.Summarize()
	}
}

// setSort sorts the findings list by key. Pressing the active key again
// reverses the direction. The risk columns (severity, score) open
// worst-first; the name-like columns (app, version, CVE, affected range)
// open ascending.
func (m *tuiModel) setSort(key string) {
	if m.sortKey == key {
		m.sortDesc = !m.sortDesc
	} else {
		m.sortKey = key
		m.sortDesc = key == "severity" || key == "score"
	}
	m.rebuildRows()
	m.nav.gotoTop()
	dir := "ascending"
	if m.sortDesc {
		dir = "descending"
	}
	m.note = fmt.Sprintf("sorted by %s (%s)", sortLabel(m.sortKey), dir)
}

// handleIntroKey skips the intro banner: q quits, any other key advances
// to the main screen.
func (m tuiModel) handleIntroKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q", "ctrl+c":
		return m, tea.Quit
	}
	m.endIntro()
	return m, nil
}

// endIntro finishes the intro banner and reveals the main screen.
func (m *tuiModel) endIntro() {
	m.mode = tuiScan
}

func (m tuiModel) handleDetailKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c":
		return m, tea.Quit
	case "esc":
		if m.aiLoading {
			m.cancelAI()
			m.note = "AI request cancelled"
			return m, nil
		}
		m.leaveDetail()
		return m, nil
	case "q", "d":
		m.leaveDetail()
		return m, nil
	case "a":
		return m.requestAI()
	case "enter", "o":
		if len(m.detailLinks) == 0 {
			// No links to open — enter still backs out of the detail pane.
			m.leaveDetail()
			return m, nil
		}
		if m.linkIdx < 0 || m.linkIdx >= len(m.detailLinks) {
			return m, nil
		}
		url := m.detailLinks[m.linkIdx]
		if err := openURL(url); err != nil {
			m.note = fmt.Sprintf("open failed: %v", err)
		} else {
			m.note = fmt.Sprintf("opened %s", truncateURL(url, 48))
		}
		return m, nil
	case "tab":
		if len(m.detailLinks) == 0 {
			return m, nil
		}
		m.linkIdx = (m.linkIdx + 1) % len(m.detailLinks)
		m.refreshDetail(true)
	case "shift+tab":
		if len(m.detailLinks) == 0 {
			return m, nil
		}
		m.linkIdx--
		if m.linkIdx < 0 {
			m.linkIdx = len(m.detailLinks) - 1
		}
		m.refreshDetail(true)
	case "j", "down":
		m.detail.ScrollDown(1)
	case "k", "up":
		m.detail.ScrollUp(1)
	case "ctrl+d":
		m.detail.HalfPageDown()
	case "ctrl+u":
		m.detail.HalfPageUp()
	case "pgdown", " ":
		m.detail.PageDown()
	case "pgup":
		m.detail.PageUp()
	case "g":
		m.detail.GotoTop()
	case "G":
		m.detail.GotoBottom()
	case "x":
		return m.toggleAcknowledge()
	case "y":
		return m.yankSelected()
	}
	return m, nil
}

func (m *tuiModel) leaveDetail() {
	m.cancelAI()
	m.mode = tuiScan
	m.detailLinks = nil
	m.linkIdx = -1
	m.ruleTips = nil
	m.aiTips = nil
}

func (m *tuiModel) cancelAI() {
	if m.aiCancel != nil {
		m.aiCancel()
		m.aiCancel = nil
	}
	m.aiLoading = false
	m.aiSeq++ // invalidate in-flight responses
}

func (m tuiModel) requestAI() (tea.Model, tea.Cmd) {
	if m.aiLoading {
		m.note = "AI request already in progress"
		return m, nil
	}
	if len(m.rows) == 0 || m.nav.cursor >= len(m.rows) {
		return m, nil
	}
	if !aiClient.Available() {
		m.note = aiClient.UnavailableHint()
		return m, nil
	}
	f := m.rows[m.nav.cursor]
	if tips, ok := aiClient.Cached(f); ok {
		m.aiTips = tips
		m.note = fmt.Sprintf("AI suggestions (cached, %d)", len(tips))
		m.refreshDetail(false)
		return m, nil
	}

	m.cancelAI() // bump seq, clear prior cancel
	// The request rides the program's context, so quitting the TUI cancels
	// it instead of leaving the HTTP call running to completion.
	base := m.baseCtx
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithCancel(base)
	m.aiCancel = cancel
	m.aiLoading = true
	m.aiSeq++
	seq := m.aiSeq
	m.note = fmt.Sprintf("asking AI (%s)…", aiClient.Name())
	finding := f
	return m, func() tea.Msg {
		tips, err := aiClient.Suggest(ctx, finding)
		return aiResultMsg{seq: seq, tips: tips, err: err}
	}
}

func (m tuiModel) handleFilterKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.filtering = false
		m.filter.Blur()
		m.filterText = ""
		m.filter.SetValue("")
		m.rebuildRows()
		m.nav.gotoTop()
		m.note = "filter cleared"
		return m, nil
	case "enter":
		m.filtering = false
		m.filter.Blur()
		return m, nil
	}
	var cmd tea.Cmd
	m.filter, cmd = m.filter.Update(msg)
	m.filterText = m.filter.Value()
	m.rebuildRows()
	m.nav.gotoTop()
	return m, cmd
}

// ---------------------------------------------------------------------------
// Installed-software screen
// ---------------------------------------------------------------------------

// bootstrapMsg is delivered when the startup enumeration finishes.
type bootstrapMsg struct {
	bundle inventory.Bundle
}

// enumerateBundle runs the startup enumeration in the background: the
// result feeds both the scan and the installed-software screen. It rides
// the program's context, so quitting the TUI cancels it.
func (m tuiModel) enumerateBundle() tea.Msg {
	ctx := m.baseCtx
	if ctx == nil {
		ctx = context.Background()
	}
	return bootstrapMsg{bundle: inventory.ListBundle(ctx)}
}

// softwareEnum enumerates the installed software in the background and
// delivers the list tagged with the request sequence. It rides the
// program's context, so quitting the TUI cancels it.
func (m tuiModel) softwareEnum() tea.Cmd {
	ctx := m.baseCtx
	if ctx == nil {
		ctx = context.Background()
	}
	seq := m.swSeq
	return func() tea.Msg {
		bundle := inventory.ListBundle(ctx)
		if bundle.Err != nil {
			return softwareMsg{seq: seq, err: bundle.Err}
		}
		return softwareMsg{seq: seq, items: bundle.Software}
	}
}

// startSoftwareEnum begins a fresh enumeration and returns the command
// that delivers its result.
func (m *tuiModel) startSoftwareEnum() tea.Cmd {
	m.swLoading = true
	m.swSeq++
	return m.softwareEnum()
}

// enterSoftware switches to the installed-software screen. The list is
// enumerated in the background from startup, so this is normally instant;
// while the startup enumeration is still running the loading state shows,
// and a failed one is retried here.
func (m tuiModel) enterSoftware() (tea.Model, tea.Cmd) {
	m.mode = tuiSoftware
	if m.software != nil || m.swLoading {
		m.rebuildSwRows()
		return m, nil
	}
	return m, m.startSoftwareEnum()
}

// softwareRescan re-enumerates the installed software list. The current
// list stays on screen until the fresh one arrives.
func (m tuiModel) softwareRescan() (tea.Model, tea.Cmd) {
	m.note = "rescanning installed software…"
	return m, m.startSoftwareEnum()
}

func (m tuiModel) handleSoftwareKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.swFiltering {
		return m.handleSwFilterKey(msg)
	}
	switch msg.String() {
	case "q", "ctrl+c":
		return m, tea.Quit
	case "s", "esc":
		m.mode = tuiScan
		return m, nil
	case "/":
		m.swFiltering = true
		m.swFilter.SetValue(m.swFilterText)
		m.swFilter.CursorEnd()
		return m, m.swFilter.Focus()
	case "j", "down":
		m.moveSwCursor(1)
	case "k", "up":
		m.moveSwCursor(-1)
	case "g":
		m.swNav.gotoTop()
	case "G":
		m.swNav.gotoBottom(len(m.swRows))
		m.ensureSwCursorVisible()
	case "pgdown", "ctrl+d":
		m.moveSwCursor(m.bodyHeight() / 2)
	case "pgup", "ctrl+u":
		m.moveSwCursor(-m.bodyHeight() / 2)
	case "e":
		m.swExtOnly = !m.swExtOnly
		m.rebuildSwRows()
		m.swNav.gotoTop()
		if m.swExtOnly {
			m.note = fmt.Sprintf("showing browser extensions only (%d)", len(m.swRows))
		} else {
			m.note = "showing all installed software"
		}
	case "R":
		return m.softwareRescan()
	case "n":
		m.setSwSort("name")
	case "v":
		m.setSwSort("version")
	case "d":
		m.setSwSort("date")
	case "t":
		m.setSwSort("type")
	case "?":
		m.helpFrom = tuiSoftware
		m.mode = tuiHelp
	}
	return m, nil
}

func (m tuiModel) handleSwFilterKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.swFiltering = false
		m.swFilter.Blur()
		m.swFilterText = ""
		m.swFilter.SetValue("")
		m.rebuildSwRows()
		m.swNav.gotoTop()
		m.note = "filter cleared"
		return m, nil
	case "enter":
		m.swFiltering = false
		m.swFilter.Blur()
		return m, nil
	}
	var cmd tea.Cmd
	m.swFilter, cmd = m.swFilter.Update(msg)
	m.swFilterText = m.swFilter.Value()
	m.rebuildSwRows()
	m.swNav.gotoTop()
	return m, cmd
}

// setSwSort sorts the software list by key, reversing the direction when the
// active key is pressed again.
func (m *tuiModel) setSwSort(key string) {
	if m.swSortKey == key {
		m.swSortDesc = !m.swSortDesc
	} else {
		m.swSortKey = key
		m.swSortDesc = false
	}
	m.rebuildSwRows()
	m.swNav.gotoTop()
	dir := "ascending"
	if m.swSortDesc {
		dir = "descending"
	}
	m.note = fmt.Sprintf("sorted by %s (%s)", swSortLabel(m.swSortKey), dir)
}

// handleScanEvent folds one live-scan progress message into the model.
func (m tuiModel) handleScanEvent(e scan.Event) (tea.Model, tea.Cmd) {
	switch e.Kind {
	case scan.EvPhase:
		m.note = e.Text
	case scan.EvNote:
		m.note = e.Text
	case scan.EvTargetStart:
		m.scanCurrent, m.scanTotal = e.Current, e.Total
		m.scanName = e.Name
		m.note = fmt.Sprintf("scanning %d/%d — %s", e.Current, e.Total, e.Name)
		if eta := m.scanETA(e.Current, e.Total); eta != "" {
			// The ETA goes ahead of the target name: the status line is
			// truncated from the end, so the name takes the cut, not the
			// estimate.
			m.note = fmt.Sprintf("scanning %d/%d (ETA %s) — %s", e.Current, e.Total, eta, e.Name)
		}
	case scan.EvTargetDone:
		if e.Err != nil {
			m.note = fmt.Sprintf("%s %s — error: %v", e.Name, e.Version, e.Err)
			break
		}
		if len(e.Findings) > 0 {
			m.findings = append(m.findings, e.Findings...)
			// Keep the table ordered while it is still building, so the
			// worst findings surface as soon as they are confirmed.
			report.SortFindings(m.findings)
			m.rebuildRows()
		}
	case scan.EvTriage:
		// The KEV triage pass surfaced confirmed-exploited findings before
		// the full passes finished: show them now, marked, and let the
		// full scan's richer records replace them when they arrive.
		m.findings = append(m.findings, e.Findings...)
		report.SortFindings(m.findings)
		m.rebuildRows()
		m.note = fmt.Sprintf("KEV triage — %d finding(s) confirmed exploited in the wild", len(e.Findings))
	case scan.EvDone:
		m.scanDone = true
		m.result = e.Result
		m.findings = e.Result.Findings
		// Re-apply the session's acknowledgement list: an acknowledge
		// written after the scan read the list still marks its
		// findings, and the result's counts follow the decision.
		report.MarkAcknowledged(m.findings, m.acks)
		if m.result != nil {
			m.result.Summarize()
		}
		m.rebuildRows()
		m.nav.gotoTop()
		m.note = fmt.Sprintf("scan complete — %d findings", len(e.Result.Findings))
	case scan.EvError:
		m.note = fmt.Sprintf("error: %v", e.Err)
	}
	return m, m.rearmScan()
}

// scanETA estimates how long the live scan has left, from the rate of
// targets completed so far. It is heuristic — the NVD rate limit makes the
// early rate unrepresentative — and is withheld on resumed runs, whose
// replayed targets complete near-instantly and would skew the estimate.
func (m tuiModel) scanETA(current, total int) string {
	if m.scanOpts.Resume || m.scanStart.IsZero() || current <= 0 || total <= current {
		return ""
	}
	elapsed := time.Since(m.scanStart)
	left := time.Duration(float64(elapsed) * float64(total-current) / float64(current))
	return formatDuration(left)
}

// formatDuration renders a duration for the status line: "35s", "2m05s",
// or "1h04m".
func formatDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	default:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
}

// yankSelected copies the selected finding as JSON to the system clipboard.
func (m tuiModel) yankSelected() (tea.Model, tea.Cmd) {
	if len(m.rows) == 0 || m.nav.cursor >= len(m.rows) {
		return m, nil
	}
	f := m.rows[m.nav.cursor]
	data, err := json.MarshalIndent(f, "", "  ")
	if err == nil {
		err = clipboardCopy(data)
	}
	if err != nil {
		m.note = fmt.Sprintf("yank failed: %v", err)
	} else {
		m.note = fmt.Sprintf("yanked %s to clipboard", f.CVEID)
	}
	return m, nil
}
