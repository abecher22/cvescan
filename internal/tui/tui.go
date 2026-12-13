package tui

// The interactive TUI: a k9s-style full-screen browser for scan results.
// It opens with an animated intro banner (any key skips it). The main pane
// is the table of CVE findings, kept up to date while a live scan streams
// them in; selecting a finding opens a detail pane with everything the NVD
// reported about that CVE. The s key opens a second screen listing the
// installed software itself — applications and browser extensions with
// their versions and installed dates — with sorting and an extensions-only
// toggle.
//
// Keys follow k9s conventions: j/k to move, g/G to the ends, / to filter,
// enter or d for details, a for AI remediation tips, y to yank, s for the
// software screen, R to rescan, ? for help, q to quit.

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/abecher22/cvescan/internal/inventory"
	"github.com/abecher22/cvescan/internal/remediate"
	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/scan"
	"github.com/abecher22/cvescan/internal/version"
)

// ---------------------------------------------------------------------------
// Palette and styles
// ---------------------------------------------------------------------------

// TUI palette: a k9s-style dark chrome with severity-coded findings.
var (
	tuiChromeBG = lipgloss.Color("#26263c")
	tuiChromeFG = lipgloss.Color("#eaeaea")
	tuiDimFG    = lipgloss.Color("#8a8aac")
	tuiAccent   = lipgloss.Color("#9d7cd8")
	tuiSelectBG = lipgloss.Color("#34345a")

	tuiTitleStyle   = lipgloss.NewStyle().Bold(true).Foreground(tuiChromeFG)
	tuiLogoStyle    = lipgloss.NewStyle().Bold(true).Foreground(tuiChromeFG)
	tuiCaptionStyle = lipgloss.NewStyle().Foreground(tuiDimFG)
	tuiSepStyle     = lipgloss.NewStyle().Foreground(tuiDimFG)
	// No background: the header sits on the terminal's default.
	tuiHeaderBoxStyle = lipgloss.NewStyle().Foreground(tuiChromeFG).
				Border(lipgloss.RoundedBorder()).BorderForeground(tuiDimFG).Padding(0, 1)
	tuiHeaderRowStyle   = lipgloss.NewStyle().Bold(true).Foreground(tuiChromeFG)
	tuiStatusStyle      = lipgloss.NewStyle().Foreground(tuiDimFG).Padding(0, 1)
	tuiFooterStyle      = lipgloss.NewStyle().Background(tuiChromeBG).Foreground(tuiDimFG).Padding(0, 1)
	tuiKeyStyle         = lipgloss.NewStyle().Bold(true).Foreground(tuiChromeFG)
	tuiSelectStyle      = lipgloss.NewStyle().Background(tuiSelectBG)
	tuiCVEStyle         = lipgloss.NewStyle().Bold(true).Foreground(tuiChromeFG)
	tuiAffectedStyle    = lipgloss.NewStyle().Foreground(tuiDimFG)
	tuiHelpSectionStyle = lipgloss.NewStyle().Bold(true).Foreground(tuiAccent)

	detailTitleStyle   = lipgloss.NewStyle().Bold(true).Foreground(tuiChromeFG)
	detailSectionStyle = lipgloss.NewStyle().Bold(true).Foreground(tuiAccent)
	detailDimStyle     = lipgloss.NewStyle().Foreground(tuiDimFG)
	detailVectorStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("#7aa2f7"))
	// Reference URLs look like hyperlinks; the focused one is highlighted.
	detailLinkStyle         = lipgloss.NewStyle().Foreground(lipgloss.Color("#7aa2f7")).Underline(true)
	detailLinkSelectedStyle = lipgloss.NewStyle().Foreground(tuiChromeFG).Background(tuiSelectBG).Underline(true)
)

// openURL launches url in the default browser. It is a package var so tests
// can stub it; the platform implementation lives in host_*.go.
var openURL = openSystemURL

// aiClient is the remediation AI client (xAI, Claude, or OpenCode).
// Tests may replace it.
var aiClient = remediate.NewClient()

// severityColor maps a CVSS qualitative band to its table color.
func severityColor(severity string) lipgloss.Color {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		return lipgloss.Color("#ff5faf")
	case "HIGH":
		return lipgloss.Color("#ff5f5f")
	case "MEDIUM":
		return lipgloss.Color("#ffd75f")
	case "LOW":
		return lipgloss.Color("#5fafd7")
	default:
		return tuiDimFG
	}
}

// severityStyle renders a severity label in its band color; the two worst
// bands are bolded.
func severityStyle(severity string) lipgloss.Style {
	st := lipgloss.NewStyle().Foreground(severityColor(severity))
	if strings.EqualFold(severity, "CRITICAL") || strings.EqualFold(severity, "HIGH") {
		st = st.Bold(true)
	}
	return st
}

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

// tuiMode is the pane the TUI is currently showing.
type tuiMode int

const (
	tuiScan     tuiMode = iota // the findings list
	tuiDetail                  // full-screen CVE detail
	tuiHelp                    // keybinding help
	tuiSoftware                // the installed-software list
	tuiIntro                   // the animated intro banner
)

// tuiModel is the Bubble Tea model of the interactive scanner.
type tuiModel struct {
	events <-chan scanMsg // live-scan events (nil when browsing a saved result)

	mode   tuiMode
	width  int
	height int

	// scan state
	scanCurrent int
	scanTotal   int
	scanName    string
	scanDone    bool

	scanOpts   scan.Options       // options for (re)starting the live scan
	baseCtx    context.Context    // parent of scan contexts; nil → Background
	scanSeq    int                // correlates scan events with the active run
	scanCancel context.CancelFunc // cancels the active scan run

	bundle *inventory.Bundle // the startup enumeration, shared by scan and software screen

	// data
	result   *report.Result   // set when the scan finishes (or when loaded)
	findings []report.Finding // all findings; discovery order until the scan ends
	rows     []report.Finding // findings matching the current filter
	cursor   int              // index into rows
	scroll   int              // first visible row

	filterText string
	filtering  bool
	filter     textinput.Model

	detail      viewport.Model
	detailLinks []string // reference URLs for the open detail pane
	linkIdx     int      // focused reference; -1 when none

	ruleTips  []string // deterministic remediation tips
	aiTips    []string // on-demand AI suggestions
	aiLoading bool
	aiCancel  context.CancelFunc
	aiSeq     int // correlates async AI responses with the active request

	// installed-software screen
	software   []inventory.Item // nil until enumerated
	swLoading  bool
	swSeq      int    // correlates the async enumeration with the active request
	swSortKey  string // "name", "version", "date", or "type"
	swSortDesc bool
	swExtOnly  bool

	swFilterText string
	swFiltering  bool
	swFilter     textinput.Model

	swRows   []inventory.Item // software matching the toggle and filter
	swCursor int              // index into swRows
	swScroll int              // first visible row

	helpFrom   tuiMode // the screen help was opened from
	introFrame int     // frames elapsed in the intro banner

	note string // transient status message
}

// softwareMsg is delivered when the installed-software enumeration finishes.
type softwareMsg struct {
	seq   int
	items []inventory.Item
	err   error
}

// aiResultMsg is delivered when an on-demand AI suggestion finishes.
type aiResultMsg struct {
	seq  int
	tips []string
	err  error
}

// newTUIModel builds the model. When initial is non-nil the TUI opens that
// saved result instead of scanning.
func newTUIModel(initial *report.Result) tuiModel {
	ti := textinput.New()
	ti.Prompt = "/"
	ti.PromptStyle = lipgloss.NewStyle().Foreground(tuiAccent)
	ti.Placeholder = "filter by CVE, app, or severity"

	sfi := textinput.New()
	sfi.Prompt = "/"
	sfi.PromptStyle = lipgloss.NewStyle().Foreground(tuiAccent)
	sfi.Placeholder = "filter by name, version, or browser"

	m := tuiModel{filter: ti, swFilter: sfi, swSortKey: "name"}
	if initial != nil {
		m.result = initial
		m.findings = initial.Findings
		m.scanDone = true
		m.rebuildRows()
	}
	return m
}

// scanMsg tags a scan event with the run that produced it, so events from
// a superseded scan are ignored.
type scanMsg struct {
	seq int
	ev  scan.Event
}

// scanClosedMsg signals that the live-scan event channel closed.
type scanClosedMsg struct{ seq int }

// scanRunner runs a live scan, reporting progress through emit. It is a var
// so tests can stub it.
var scanRunner = func(ctx context.Context, opts scan.Options, emit func(scan.Event)) error {
	_, err := scan.Execute(ctx, opts, emit)
	return err
}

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
	m.cursor = 0
	m.scroll = 0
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
	cmds = append(cmds, bootstrap)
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
		if m.mode == tuiDetail && len(m.rows) > 0 && m.cursor < len(m.rows) {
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
		m.swCursor = 0
		m.swScroll = 0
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
	switch m.mode {
	case tuiIntro:
		return m.handleIntroKey(msg)
	case tuiHelp:
		switch msg.String() {
		case "q", "esc", "?", "enter":
			m.mode = m.helpFrom
		}
		return m, nil
	case tuiDetail:
		return m.handleDetailKey(msg)
	case tuiSoftware:
		return m.handleSoftwareKey(msg)
	}

	if m.filtering {
		return m.handleFilterKey(msg)
	}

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
			m.filterText = ""
			m.filter.SetValue("")
			m.rebuildRows()
			m.cursor = 0
			m.scroll = 0
			m.note = "filter cleared"
		}
		return m, nil
	case "j", "down":
		m.moveCursor(1)
	case "k", "up":
		m.moveCursor(-1)
	case "g":
		m.cursor = 0
		m.scroll = 0
	case "G":
		m.cursor = max(0, len(m.rows)-1)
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
	case "R":
		return m.rescan()
	case "y":
		return m.yankSelected()
	case "?":
		m.helpFrom = tuiScan
		m.mode = tuiHelp
	}
	return m, nil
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
	if len(m.rows) == 0 || m.cursor >= len(m.rows) {
		return m, nil
	}
	if !aiClient.Available() {
		m.note = aiClient.UnavailableHint()
		return m, nil
	}
	f := m.rows[m.cursor]
	if tips, ok := aiClient.Cached(f); ok {
		m.aiTips = tips
		m.note = fmt.Sprintf("AI suggestions (cached, %d)", len(tips))
		m.refreshDetail(false)
		return m, nil
	}

	m.cancelAI() // bump seq, clear prior cancel
	ctx, cancel := context.WithCancel(context.Background())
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
		m.cursor = 0
		m.scroll = 0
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
	m.cursor = 0
	m.scroll = 0
	return m, cmd
}

// ---------------------------------------------------------------------------
// Installed-software screen
// ---------------------------------------------------------------------------

// bootstrapMsg is delivered when the startup enumeration finishes.
type bootstrapMsg struct {
	bundle inventory.Bundle
}

// bootstrap enumerates the installed software once, in the background: the
// result feeds both the scan and the installed-software screen.
func bootstrap() tea.Msg {
	return bootstrapMsg{bundle: inventory.ListBundle(context.Background())}
}

// softwareEnum enumerates the installed software in the background and
// delivers the list tagged with the request sequence.
func softwareEnum(seq int) tea.Cmd {
	return func() tea.Msg {
		bundle := inventory.ListBundle(context.Background())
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
	return softwareEnum(m.swSeq)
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
		m.swCursor = 0
		m.swScroll = 0
	case "G":
		m.swCursor = max(0, len(m.swRows)-1)
		m.ensureSwCursorVisible()
	case "pgdown", "ctrl+d":
		m.moveSwCursor(m.bodyHeight() / 2)
	case "pgup", "ctrl+u":
		m.moveSwCursor(-m.bodyHeight() / 2)
	case "e":
		m.swExtOnly = !m.swExtOnly
		m.rebuildSwRows()
		m.swCursor = 0
		m.swScroll = 0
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
		m.swCursor = 0
		m.swScroll = 0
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
	m.swCursor = 0
	m.swScroll = 0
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
	m.swCursor = 0
	m.swScroll = 0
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
	case scan.EvDone:
		m.scanDone = true
		m.result = e.Result
		m.findings = e.Result.Findings
		m.rebuildRows()
		m.cursor = 0
		m.scroll = 0
		m.note = fmt.Sprintf("scan complete — %d findings", len(e.Result.Findings))
	case scan.EvError:
		m.note = fmt.Sprintf("error: %v", e.Err)
	}
	return m, m.rearmScan()
}

// ---------------------------------------------------------------------------
// Rows, cursor, and filtering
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

// rebuildRows applies the current filter to the findings and refreshes the
// visible rows, clamping the cursor.
func (m *tuiModel) rebuildRows() {
	m.rows = filterFindings(m.findings, m.filterText)
	if m.cursor >= len(m.rows) {
		m.cursor = max(0, len(m.rows)-1)
	}
	if m.scroll > m.cursor {
		m.scroll = m.cursor
	}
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
	if len(m.rows) == 0 {
		return
	}
	m.cursor += n
	m.cursor = max(0, min(m.cursor, len(m.rows)-1))
	m.ensureCursorVisible()
}

// ensureCursorVisible scrolls the row window so the cursor is on screen.
func (m *tuiModel) ensureCursorVisible() {
	bh := m.bodyHeight()
	if m.cursor < m.scroll {
		m.scroll = m.cursor
	}
	if m.cursor >= m.scroll+bh {
		m.scroll = m.cursor - bh + 1
	}
}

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
	if m.swCursor >= len(m.swRows) {
		m.swCursor = max(0, len(m.swRows)-1)
	}
	if m.swScroll > m.swCursor {
		m.swScroll = m.swCursor
	}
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
	if len(m.swRows) == 0 {
		return
	}
	m.swCursor += n
	m.swCursor = max(0, min(m.swCursor, len(m.swRows)-1))
	m.ensureSwCursorVisible()
}

// ensureSwCursorVisible scrolls the software row window so the cursor is on
// screen.
func (m *tuiModel) ensureSwCursorVisible() {
	bh := m.bodyHeight()
	if m.swCursor < m.swScroll {
		m.swScroll = m.swCursor
	}
	if m.swCursor >= m.swScroll+bh {
		m.swScroll = m.swCursor - bh + 1
	}
}

// openDetail builds the detail pane for the selected finding.
func (m *tuiModel) openDetail() {
	m.cancelAI()
	f := m.rows[m.cursor]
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
	m.detail = viewport.New(max(20, m.width-4), m.bodyHeight())
	m.refreshDetail(false)
}

// refreshDetail redraws the detail viewport for the current finding and
// focused link. When scrollToLink is set, the viewport moves so the focused
// reference stays visible.
func (m *tuiModel) refreshDetail(scrollToLink bool) {
	if len(m.rows) == 0 || m.cursor >= len(m.rows) {
		return
	}
	f := m.rows[m.cursor]
	w := max(20, m.width-4)
	content, linkLine := detailContent(f, w, m.linkIdx, m.ruleTips, m.aiTips)
	y := m.detail.YOffset
	m.detail.Width = w
	m.detail.Height = m.bodyHeight()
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

// yankSelected copies the selected finding as JSON to the system clipboard.
func (m tuiModel) yankSelected() (tea.Model, tea.Cmd) {
	if len(m.rows) == 0 || m.cursor >= len(m.rows) {
		return m, nil
	}
	f := m.rows[m.cursor]
	data, err := json.MarshalIndent(f, "", "  ")
	if err == nil {
		err = copyToClipboard(data)
	}
	if err != nil {
		m.note = fmt.Sprintf("yank failed: %v", err)
	} else {
		m.note = fmt.Sprintf("yanked %s to clipboard", f.CVEID)
	}
	return m, nil
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

func (m tuiModel) View() string {
	if m.width == 0 || m.height == 0 {
		return "starting…"
	}
	if m.mode == tuiIntro {
		return m.renderIntroScreen()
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

	return lipgloss.JoinVertical(lipgloss.Left,
		header,
		strings.Join(bodyLines, "\n"),
		m.renderStatus(),
		m.renderFooter(),
	)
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
	return tuiHeaderBoxStyle.Width(m.width - 2).Render(strings.Join(lines, "\n"))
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
// "12 CVEs · 2C 5H 3M 2L". It is empty while a scan is in flight with
// nothing confirmed yet.
func (m tuiModel) cveCountLine() string {
	if len(m.findings) == 0 && !m.scanDone {
		return ""
	}
	counts := severityCounts(m.findings)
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
	line := tuiCaptionStyle.Render(fmt.Sprintf("%d %s", len(m.findings), noun))
	if len(parts) > 0 {
		line += tuiSepStyle.Render(" · ") + strings.Join(parts, " ")
	}
	return line
}

// severityCounts tallies the findings by severity.
func severityCounts(findings []report.Finding) map[string]int {
	counts := make(map[string]int)
	for _, f := range findings {
		counts[f.Severity]++
	}
	return counts
}

// findingColumn is one column of the findings table.
type findingColumn struct {
	title string
	width int
}

// findingColumns sizes the table columns: fixed widths for severity, score,
// and CVE; content-driven (capped) widths for app and version; whatever
// room is left goes to the affected range. On very narrow terminals the
// optional columns are dropped so the essential ones always fit.
func findingColumns(rows []report.Finding, width int) []findingColumn {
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

	cols := []findingColumn{
		{"SEVERITY", 8},
		{"SCORE", 5},
		{"APP", appW},
	}
	if width >= 56 {
		cols = append(cols, findingColumn{"VERSION", verW})
	}
	cols = append(cols, findingColumn{"CVE", 16})
	if affW >= 8 {
		cols = append(cols, findingColumn{"AFFECTED", affW})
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

	end := min(len(m.rows), m.scroll+m.bodyHeight()-1)
	for i := m.scroll; i < end; i++ {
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

func (m tuiModel) renderRow(cols []findingColumn, i int) string {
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
		// Truncate rather than wrap: an over-wide cell would push the frame
		// past the screen height and the renderer would drop the top line.
		cells = append(cells, padCell(ansi.Truncate(cell, c.width, "…"), c.width))
	}
	row := ansi.Truncate(strings.Join(cells, "  "), m.width, "")
	if i == m.cursor {
		return tuiSelectStyle.Width(m.width).Render(padCell(row, m.width))
	}
	return padCell(row, m.width)
}

// ---------------------------------------------------------------------------
// Installed-software screen rendering
// ---------------------------------------------------------------------------

// softwareColumn is one column of the software table.
type softwareColumn struct {
	title string
	width int
}

// softwareColumns sizes the software table columns: content-driven (capped)
// widths for name and version; fixed widths for the date, type, and browser.
// On narrow terminals the browser column is dropped so the essential ones
// always fit.
func softwareColumns(rows []inventory.Item, width int) []softwareColumn {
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

	cols := []softwareColumn{
		{"NAME", nameW},
		{"VERSION", verW},
		{"INSTALLED", 12},
		{"TYPE", 11},
	}
	if browser {
		cols = append(cols, softwareColumn{"BROWSER", 14})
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

	end := min(len(m.swRows), m.swScroll+m.bodyHeight()-1)
	for i := m.swScroll; i < end; i++ {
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

func (m tuiModel) renderSoftwareRow(cols []softwareColumn, i int) string {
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
		cells = append(cells, padCell(ansi.Truncate(cell, c.width, "…"), c.width))
	}
	row := ansi.Truncate(strings.Join(cells, "  "), m.width, "")
	if i == m.swCursor {
		return tuiSelectStyle.Width(m.width).Render(padCell(row, m.width))
	}
	return padCell(row, m.width)
}

// installedDate formats an installed date for the table; unknown dates
// render as an em dash.
func installedDate(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Local().Format("2006-01-02")
}

func (m tuiModel) renderStatus() string {
	var text string
	switch {
	case m.filtering:
		text = m.filter.View()
	case m.swFiltering:
		text = m.swFilter.View()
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
	case m.mode == tuiHelp:
		keys = [][2]string{{"q/esc", "close"}}
	case m.mode == tuiDetail:
		keys = [][2]string{
			{"j/k", "scroll"}, {"tab", "link"}, {"enter", "open"},
			{"a", "ask AI"}, {"y", "yank"}, {"esc/q", "back"},
		}
	case m.mode == tuiSoftware:
		keys = [][2]string{
			{"j/k", "move"}, {"n/v/d/t", "sort"}, {"e", "extensions"},
			{"R", "rescan"}, {"/", "filter"}, {"esc", "back"}, {"q", "quit"},
		}
	case m.filtering:
		keys = [][2]string{{"enter", "apply"}, {"esc", "clear"}}
	default:
		keys = [][2]string{
			{"j/k", "move"}, {"g/G", "top/bottom"}, {"/", "filter"},
			{"s", "software"}, {"R", "rescan"}, {"enter", "details"},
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
		{"s", "installed software"},
		{"R", "rescan from scratch"},
		{"enter / d", "CVE details"},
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
	lines = append(lines, section("CVE details", [][2]string{
		{"j/k", "scroll"},
		{"g / G", "top / bottom"},
		{"ctrl-d/u", "half page"},
		{"tab / S-tab", "next / previous link"},
		{"enter / o", "open focused link in browser"},
		{"a", "ask AI (xai/chatgpt/gemini/…)"},
		{"y", "yank CVE as JSON"},
		{"esc", "cancel AI / back"},
		{"q", "back"},
	})...)
	lines = append(lines, "", tuiStatusStyle.Render(" press q, esc, or ? to close "))
	return strings.Join(lines, "\n")
}

// ---------------------------------------------------------------------------
// Detail pane
// ---------------------------------------------------------------------------

// detailContent renders the full detail pane for a finding: everything the
// scan kept about the CVE. selectedLink is the focused reference index
// (-1 for none). The returned linkLine is the 0-based content line of that
// focused reference, or -1 when none is focused.
func detailContent(f report.Finding, width, selectedLink int, ruleTips, aiTips []string) (content string, linkLine int) {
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

	if len(ruleTips) > 0 || len(aiTips) > 0 {
		write("\n")
		write(detailSectionStyle.Render("Recommendations"))
		write("\n")
		writeTip := func(bullet, tip string) {
			wrapped := wrapText(tip, max(8, width-6))
			parts := strings.Split(wrapped, "\n")
			write("  " + bullet + " " + parts[0] + "\n")
			for _, p := range parts[1:] {
				write("    " + p + "\n")
			}
		}
		for _, tip := range ruleTips {
			writeTip(detailDimStyle.Render("•"), tip)
		}
		if len(aiTips) > 0 {
			write("\n")
			write(detailDimStyle.Render("  AI suggestions (advisory)"))
			write("\n")
			for _, tip := range aiTips {
				writeTip(tuiKeyStyle.Render("•"), tip)
			}
		} else {
			write("\n")
			write(detailDimStyle.Render("  Press a to ask AI for more tips (xai, chatgpt, gemini, claude, opencode)."))
			write("\n")
		}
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

// padCell pads s to w visible columns (ANSI-aware).
func padCell(s string, w int) string {
	if gap := w - lipgloss.Width(s); gap > 0 {
		return s + strings.Repeat(" ", gap)
	}
	return s
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

// Run runs the interactive scanner. When initial is non-nil, the TUI
// opens that saved result instead of scanning; R rescans from scratch.
// It returns the result the session ended with — the loaded one, or the
// one the last scan produced — so callers can act on it (e.g. --fail-on)
// once the TUI has quit.
func Run(ctx context.Context, opts scan.Options, initial *report.Result) (*report.Result, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	m := newTUIModel(initial)
	m.scanOpts = opts
	m.baseCtx = ctx
	m.mode = tuiIntro
	// One enumeration pass runs in the background from startup and feeds
	// both the scan and the software screen; Init() arms it. The scan
	// itself starts when the enumeration lands.
	m.swLoading = true
	if initial == nil {
		m.note = "enumerating installed software…"
	} else {
		m.note = fmt.Sprintf("loaded %s — %d findings", opts.Load, len(initial.Findings))
	}

	p := tea.NewProgram(m, tea.WithAltScreen())
	final, err := p.Run()
	if err != nil {
		return nil, err
	}
	if tm, ok := final.(tuiModel); ok {
		return tm.result, nil
	}
	return nil, nil
}
