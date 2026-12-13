package tui

// The animated intro banner: the CVESCAN logo revealed column by column
// under a moving rainbow with a bright reveal frontier, followed by a typed
// tagline and a shimmer hold. It plays full-screen when the TUI opens,
// advances on its own after a couple of seconds, and any key skips it.

import (
	"fmt"
	"math"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// introLogo is the CVESCAN logo (figlet "slant").
const introLogo = `   _______    _____________ _________    _   __
  / ____/ |  / / ____/ ___// ____/   |  / | / /
 / /    | | / / __/  \__ \/ /   / /| | /  |/ /
/ /___  | |/ / /___ ___/ / /___/ ___ |/ /|  /
\____/  |___/_____//____/\____/_/  |_/_/ |_/`

// introTagline is typed out beneath the logo once the reveal finishes.
const introTagline = "every app · every extension · every CVE"

// introHint is the dim line under the tagline.
const introHint = "press any key to skip"

// introCompactTitle stands in for the logo on narrow terminals.
const introCompactTitle = "C V E S C A N"

const (
	introTickEvery  = 60 * time.Millisecond
	introRevealStep = 3 // logo columns revealed per frame
	introTypeStep   = 2 // tagline characters typed per frame
	introHoldFrames = 8 // shimmer frames after the tagline completes
)

// Intro colors: unrevealed columns are dim ghosts, the reveal frontier is
// bright white, and revealed columns sweep the rainbow.
const (
	introGhostFG    = "#3a3a55"
	introFrontierFG = "#ffffff"
)

var (
	introGhostStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color(introGhostFG))
	introFrontierStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(introFrontierFG))
)

// introFrameMsg advances the intro animation by one frame.
type introFrameMsg struct{ frame int }

// introTick returns the command that delivers the next intro frame.
func introTick(frame int) tea.Cmd {
	return tea.Tick(introTickEvery, func(time.Time) tea.Msg {
		return introFrameMsg{frame: frame + 1}
	})
}

// introLogoLines splits the logo into its lines.
func introLogoLines() []string {
	return strings.Split(introLogo, "\n")
}

// introLogoWidth is the widest logo line.
func introLogoWidth() int {
	w := 0
	for _, l := range introLogoLines() {
		if n := lipgloss.Width(l); n > w {
			w = n
		}
	}
	return w
}

// introFits reports whether the logo banner fits the terminal: the intro
// and the TUI header both show the logo at this width or wider. The margin
// leaves room to center the logo inside the header padding.
func (m tuiModel) introFits() bool {
	return introLogoWidth()+9 <= m.width
}

// introTotal is the number of frames the intro plays before it advances on
// its own: the logo reveal, the tagline typing, and a shimmer hold. On
// narrow terminals the compact title needs no reveal.
func (m tuiModel) introTotal() int {
	reveal := 0
	if m.introFits() {
		reveal = (introLogoWidth() + introRevealStep - 1) / introRevealStep
	}
	typing := (len([]rune(introTagline)) + introTypeStep - 1) / introTypeStep
	return reveal + typing + introHoldFrames + 2
}

// introColor returns the rainbow color at phase p (which wraps): a
// full-saturation HSV sweep rendered as hex.
func introColor(p float64) lipgloss.Color {
	h := (p - math.Floor(p)) * 6 // wrap the phase into [0,6)
	f := h - math.Floor(h)
	const s, v = 1.0, 1.0 // full saturation and value: a pure rainbow
	down := v * (1 - s)
	up := v * (1 - (1-f)*s)
	mid := v * (1 - f*s)
	var r, g, b float64
	switch int(h) {
	case 0:
		r, g, b = v, up, down
	case 1:
		r, g, b = mid, v, down
	case 2:
		r, g, b = down, v, up
	case 3:
		r, g, b = down, mid, v
	case 4:
		r, g, b = up, down, v
	default:
		r, g, b = v, down, mid
	}
	return lipgloss.Color(fmt.Sprintf("#%02x%02x%02x",
		int(r*255+0.5), int(g*255+0.5), int(b*255+0.5)))
}

// introWaveStyle colors one revealed logo column: the hue sweeps across
// the art and flows forward with the frames.
func introWaveStyle(col, frame int) lipgloss.Style {
	return lipgloss.NewStyle().
		Foreground(introColor(float64(col)*0.022 + float64(frame)*0.055))
}

// introRenderLine paints one logo line: revealed columns in the moving
// rainbow, the reveal frontier in bright white while the reveal is still
// in progress, and upcoming columns as dim ghosts.
func introRenderLine(line string, revealed, frame int) string {
	logoW := introLogoWidth()
	var b strings.Builder
	col := 0
	for _, r := range line {
		w := lipgloss.Width(string(r))
		if w == 0 {
			continue
		}
		var st lipgloss.Style
		switch {
		case col >= revealed:
			st = introGhostStyle
		case revealed < logoW && col == revealed-1:
			st = introFrontierStyle
		default:
			st = introWaveStyle(col, frame)
		}
		b.WriteString(st.Render(string(r)))
		col += w
	}
	return b.String()
}

// introRenderCompactTitle paints the narrow-terminal stand-in: the name
// spelled out, each letter in the moving rainbow.
func introRenderCompactTitle(frame int) string {
	var b strings.Builder
	col := 0
	for _, r := range introCompactTitle {
		w := lipgloss.Width(string(r))
		if w == 0 {
			continue
		}
		st := lipgloss.NewStyle().Bold(true).
			Foreground(introColor(float64(col)*0.09 + float64(frame)*0.055))
		b.WriteString(st.Render(string(r)))
		col += w
	}
	return b.String()
}

// introCenter centers s horizontally in width.
func introCenter(s string, width int) string {
	pad := (width - lipgloss.Width(s)) / 2
	if pad < 0 {
		pad = 0
	}
	return strings.Repeat(" ", pad) + s
}

// renderIntroScreen draws the full-screen intro banner for the current
// frame: the logo reveal, the typed tagline, and the skip hint, centered
// vertically in the terminal.
func (m tuiModel) renderIntroScreen() string {
	frame := m.introFrame
	fits := m.introFits()
	logoW := introLogoWidth()

	revealFrames := 0
	revealed := 0
	if fits {
		revealFrames = (logoW + introRevealStep - 1) / introRevealStep
		revealed = frame * introRevealStep
		if revealed > logoW {
			revealed = logoW
		}
	}

	// The tagline types out once the reveal is done; a block cursor blinks
	// while it types. Slicing is rune-based: the tagline's separators are
	// multibyte.
	tag := ""
	typing := false
	if frame >= revealFrames {
		runes := []rune(introTagline)
		n := (frame - revealFrames) * introTypeStep
		if n > len(runes) {
			n = len(runes)
		}
		tag = string(runes[:n])
		typing = n < len(runes)
	}

	// Assemble the banner block and center it vertically.
	var block []string
	if fits {
		for _, l := range introLogoLines() {
			block = append(block, introCenter(introRenderLine(l, revealed, frame), m.width))
		}
	} else {
		block = append(block, introCenter(introRenderCompactTitle(frame), m.width))
	}
	block = append(block, "")

	tagStyle := lipgloss.NewStyle().Bold(true).Foreground(tuiAccent)
	tagLine := tagStyle.Render(tag)
	if typing && frame%2 == 0 {
		tagLine += tagStyle.Render("▌")
	}
	block = append(block, introCenter(tagLine, m.width))
	block = append(block, "")
	block = append(block, introCenter(tuiStatusStyle.Render(introHint), m.width))

	pad := (m.height - len(block)) / 2
	if pad < 0 {
		pad = 0
	}
	lines := make([]string, 0, m.height)
	for i := 0; i < pad; i++ {
		lines = append(lines, "")
	}
	lines = append(lines, block...)
	for len(lines) < m.height {
		lines = append(lines, "")
	}
	if len(lines) > m.height {
		lines = lines[:m.height]
	}

	// The scan runs behind the banner; surface its progress along the very
	// bottom so the intro is not dead time.
	if note := strings.TrimSpace(m.note); note != "" && m.height > 0 {
		if i := strings.IndexByte(note, '\n'); i >= 0 {
			note = note[:i]
		}
		note = ansi.Truncate(note, max(1, m.width-2), "…")
		lines[m.height-1] = tuiStatusStyle.Render(note)
	}
	return strings.Join(lines, "\n")
}
