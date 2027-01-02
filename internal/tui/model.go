package tui

// The model: the state the TUI carries, the palette and styles it renders
// with, and the shared cursor-and-scroll window both list screens use.

import (
	"context"
	"image/color"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	"charm.land/lipgloss/v2"

	"github.com/abecher22/cvescan/internal/ack"
	"github.com/abecher22/cvescan/internal/inventory"
	"github.com/abecher22/cvescan/internal/remediate"
	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/scan"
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
	// An acknowledged row renders dimmed: decided, not hidden.
	tuiAckedStyle = lipgloss.NewStyle().Foreground(tuiDimFG)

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

// clipboardCopy writes data to the system clipboard. Tests may stub it.
var clipboardCopy = copyToClipboard

// aiClient is the remediation AI client (xAI, ChatGPT, Gemini, Claude,
// Antigravity, or OpenCode).
// Tests may replace it.
var aiClient = remediate.NewClient()

// SetAIClient replaces the remediation AI client. main calls it with a client
// built after the config file and environment have been merged, so
// config-driven provider and model settings are honored; it must run before
// the TUI opens.
func SetAIClient(c *remediate.Client) { aiClient = c }

// severityColor maps a CVSS qualitative band to its table color.
func severityColor(severity string) color.Color {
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
	tuiFix                     // the upgrade commands (--fix) screen
	tuiIntro                   // the animated intro banner
)

// tuiModel is the Bubble Tea model of the interactive scanner.
type tuiModel struct {
	events <-chan scanMsg // live-scan events (nil when browsing a saved result)

	mode   tuiMode
	width  int
	height int

	// scan state
	scanCurrent  int
	scanTotal    int
	scanName     string
	scanDone     bool
	scanStart    time.Time // when the live scan began; the ETA base
	resumePrompt bool      // waiting for y/N to resume an interrupted scan

	scanOpts   scan.Options       // options for (re)starting the live scan
	baseCtx    context.Context    // parent of scan contexts; nil → Background
	scanSeq    int                // correlates scan events with the active run
	scanCancel context.CancelFunc // cancels the active scan run

	bundle *inventory.Bundle // the startup enumeration, shared by scan and software screen

	// data
	result   *report.Result   // set when the scan finishes (or when loaded)
	findings []report.Finding // all findings; discovery order until the scan ends
	rows     []report.Finding // findings matching the current filter
	nav      listWindow       // cursor and scroll over rows

	sortKey  string // active sort column; "" keeps the report's own order
	sortDesc bool

	filterText string
	filtering  bool
	filter     textinput.Model

	// acknowledgement state: the list the x key works against, and the
	// reason prompt it opens for a finding that is not yet acknowledged.
	acks      []ack.Entry
	ackPrompt bool
	ackReason textinput.Model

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

	swRows []inventory.Item // software matching the toggle and filter
	swNav  listWindow       // cursor and scroll over swRows

	// upgrade commands (--fix) screen
	fixPlan remediate.FixPlan
	fixNav  listWindow

	helpFrom   tuiMode // the screen help was opened from
	introFrame int     // frames elapsed in the intro banner

	note string // transient status message
}

// listWindow is the cursor-and-scroll window of one list screen: the
// cursor indexes the visible rows, the scroll is the first visible one.
// The findings and software screens share it.
type listWindow struct {
	cursor int // index into the visible rows
	scroll int // first visible row
}

// move shifts the cursor by delta within nRows rows, clamped to the
// bounds, and keeps it visible in a window bodyHeight lines tall.
func (w *listWindow) move(nRows, bodyHeight, delta int) {
	if nRows == 0 {
		return
	}
	w.cursor += delta
	w.cursor = max(0, min(w.cursor, nRows-1))
	w.ensureVisible(bodyHeight)
}

// gotoTop moves the cursor to the first row.
func (w *listWindow) gotoTop() {
	w.cursor = 0
	w.scroll = 0
}

// gotoBottom moves the cursor to the last row.
func (w *listWindow) gotoBottom(nRows int) {
	w.cursor = max(0, nRows-1)
}

// clamp pulls the cursor and the scroll back inside nRows.
func (w *listWindow) clamp(nRows int) {
	if w.cursor >= nRows {
		w.cursor = max(0, nRows-1)
	}
	if w.scroll > w.cursor {
		w.scroll = w.cursor
	}
}

// ensureVisible scrolls the window so the cursor is on screen.
func (w *listWindow) ensureVisible(bodyHeight int) {
	if w.cursor < w.scroll {
		w.scroll = w.cursor
	}
	if w.cursor >= w.scroll+bodyHeight {
		w.scroll = w.cursor - bodyHeight + 1
	}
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
	tiSt := textinput.DefaultStyles(true)
	tiSt.Focused.Prompt = lipgloss.NewStyle().Foreground(tuiAccent)
	ti.SetStyles(tiSt)
	ti.Placeholder = "filter by CVE, app, or severity"

	sfi := textinput.New()
	sfi.Prompt = "/"
	sfiSt := textinput.DefaultStyles(true)
	sfiSt.Focused.Prompt = lipgloss.NewStyle().Foreground(tuiAccent)
	sfi.SetStyles(sfiSt)
	sfi.Placeholder = "filter by name, version, or browser"

	ari := textinput.New()
	ari.Prompt = "ack "
	ariSt := textinput.DefaultStyles(true)
	ariSt.Focused.Prompt = lipgloss.NewStyle().Foreground(tuiAccent)
	ari.SetStyles(ariSt)
	ari.Placeholder = "reason (optional — enter skips it)"

	m := tuiModel{filter: ti, swFilter: sfi, ackReason: ari, swSortKey: "name"}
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

// hasCheckpoint reports whether a resumable checkpoint of an interrupted
// scan exists. It is a var so tests can stub it.
var hasCheckpoint = scan.HasCheckpoint

// The acknowledgement-list seams: the TUI reads the list at startup and the
// x key writes it. They are vars so tests can stub them without touching the
// user's config directory.
var (
	ackLoad   = ack.Load
	ackAdd    = ack.Add
	ackRemove = ack.Remove
)
