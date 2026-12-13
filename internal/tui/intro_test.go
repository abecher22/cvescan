package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/abecher22/cvescan/internal/report"
)

func introModel() tuiModel {
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	m.width, m.height = 100, 30
	m.mode = tuiIntro
	return m
}

func TestIntroScreenRenders(t *testing.T) {
	m := introModel()
	view := m.View()
	if !strings.Contains(view, introHint) {
		t.Fatalf("intro missing skip hint:\n%s", view)
	}
	// The unrevealed logo shows as dim ghosts, so the art is present from
	// the first frame. (Color assertions are omitted: lipgloss renders
	// plain text when the tests run off a terminal.)
	if !strings.Contains(view, "_______") {
		t.Fatalf("intro missing logo art:\n%s", view)
	}
}

func TestIntroAdvancesOnItsOwn(t *testing.T) {
	m := introModel()
	// While the intro plays, frames advance it and re-tick.
	updated, cmd := m.Update(introFrameMsg{frame: 1})
	m = updated.(tuiModel)
	if m.mode != tuiIntro || cmd == nil {
		t.Fatalf("mode=%v cmd=%v", m.mode, cmd != nil)
	}
	if m.introFrame != 1 {
		t.Fatalf("introFrame = %d", m.introFrame)
	}
	// Enough frames end the intro on their own.
	total := m.introTotal()
	for i := 2; i <= total+2 && m.mode == tuiIntro; i++ {
		updated, _ = m.Update(introFrameMsg{frame: i})
		m = updated.(tuiModel)
	}
	if m.mode != tuiScan {
		t.Fatalf("intro did not end on its own: mode=%v", m.mode)
	}
	// A stale frame arriving after the intro is ignored.
	updated, cmd = m.Update(introFrameMsg{frame: total + 5})
	if after := updated.(tuiModel); after.mode != tuiScan || cmd != nil {
		t.Fatalf("stale frame: mode=%v cmd=%v", after.mode, cmd != nil)
	}
}

func TestIntroSkipKeys(t *testing.T) {
	m := introModel()
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	if m2 := updated.(tuiModel); m2.mode != tuiScan {
		t.Fatalf("skip key: mode=%v", m2.mode)
	}
	// q still quits during the intro.
	m = introModel()
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if cmd == nil {
		t.Fatal("q should quit during the intro")
	}
}

func TestIntroTaglineTypesOut(t *testing.T) {
	m := introModel()
	found := false
	for i := 1; i <= m.introTotal()-1; i++ {
		updated, _ := m.Update(introFrameMsg{frame: i})
		m = updated.(tuiModel)
		if m.mode != tuiIntro {
			t.Fatal("intro ended before the tagline finished typing")
		}
		if strings.Contains(m.View(), introTagline) {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("tagline never appeared in full")
	}
}

func TestIntroNarrowFallback(t *testing.T) {
	m := introModel()
	m.width = 40 // the logo does not fit
	if m.introFits() {
		t.Fatal("logo should not fit at width 40")
	}
	view := m.View()
	if strings.Contains(view, "_______") {
		t.Fatalf("narrow intro should not show the full logo:\n%s", view)
	}
	if !strings.Contains(view, introHint) {
		t.Fatalf("narrow intro missing skip hint:\n%s", view)
	}
}

func TestIntroShowsScanProgress(t *testing.T) {
	m := introModel()
	m.note = "scanning 3/199 — Docker"
	view := m.View()
	if !strings.Contains(view, "scanning 3/199") {
		t.Fatalf("intro missing scan progress:\n%s", view)
	}
	// The skip hint stays visible too.
	if !strings.Contains(view, introHint) {
		t.Fatalf("intro missing skip hint:\n%s", view)
	}
}

func TestIntroColor(t *testing.T) {
	c := string(introColor(0.0))
	if !strings.HasPrefix(c, "#") || len(c) != 7 {
		t.Fatalf("introColor(0) = %q", c)
	}
	// The phase wraps, so 0.25 and 1.25 are the same color.
	if introColor(0.25) != introColor(1.25) {
		t.Fatal("introColor should wrap")
	}
}

func TestRunOpensWithIntro(t *testing.T) {
	// The intro is a startup-only screen: the model built for tests stays
	// on the findings list, while Run flips the mode before the program
	// starts. Here we only pin the model-side default.
	m := newTUIModel(&report.Result{Findings: sampleFindings()})
	if m.mode != tuiScan {
		t.Fatalf("default mode = %v, want tuiScan", m.mode)
	}
}
