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
// software screen, R to rescan, r to resume an interrupted scan, ? for
// help, q to quit.
//
// The package is split by concern: model.go holds the state and the shared
// list window, update.go the message and key handling, view.go the screen
// chrome and table vocabulary, table.go the findings list, software.go the
// installed-software list, and detail.go the CVE detail pane.

import (
	"context"
	"fmt"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/scan"
)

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
