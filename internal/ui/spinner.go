package ui

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// spinner renders a progress animation on stderr while a long phase runs.
// It is used when stderr is a terminal and --verbose was not given; in every
// other situation it is inactive, its methods become no-ops or plain prints,
// and callers keep their existing behavior.
type Spinner struct {
	mu      sync.Mutex
	enabled bool
	running bool
	text    string
	frame   int
	stopCh  chan struct{}
	exited  chan struct{}
}

// spinnerFrames are braille characters cycled for the animation.
var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// stderrIsTerminal reports whether stderr is attached to a terminal, in
// which case escape-code animation is safe to emit.
func StderrIsTerminal() bool {
	fi, err := os.Stderr.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// stdoutIsTerminal reports whether stdout is attached to a terminal, which
// decides whether the interactive TUI opens by default.
func StdoutIsTerminal() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// newSpinner returns a spinner that renders only if enabled and stderr is a
// terminal. The render goroutine starts lazily via start.
func NewSpinner(enabled bool) *Spinner {
	return &Spinner{enabled: enabled && StderrIsTerminal()}
}

// active reports whether the spinner will render.
func (s *Spinner) Active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled
}

// update sets the status text shown next to the animation.
func (s *Spinner) Update(text string) {
	s.mu.Lock()
	s.text = text
	s.mu.Unlock()
}

// start begins rendering if the spinner is enabled and not already running.
func (s *Spinner) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.running {
		return
	}
	s.running = true
	s.stopCh = make(chan struct{})
	s.exited = make(chan struct{})
	go s.render(s.stopCh, s.exited)
}

// halt stops rendering and erases the animation line. It waits for the
// render goroutine to exit, so no frame can be written afterwards.
func (s *Spinner) Halt() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	stopCh, exited := s.stopCh, s.exited
	s.mu.Unlock()

	close(stopCh)
	<-exited
	fmt.Fprint(os.Stderr, "\r\x1b[K")
}

// render animates until stop is closed.
func (s *Spinner) render(stop <-chan struct{}, exited chan<- struct{}) {
	defer close(exited)
	ticker := time.NewTicker(90 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			s.mu.Lock()
			frame := spinnerFrames[s.frame%len(spinnerFrames)]
			s.frame++
			fmt.Fprintf(os.Stderr, "\r\x1b[K%s %s", frame, s.text)
			s.mu.Unlock()
		}
	}
}

// line prints a complete line to stderr. If the spinner is rendering, it is
// paused around the print and resumed afterwards, so messages never mix
// with the animation.
func (s *Spinner) Line(format string, args ...any) {
	s.Halt()
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	s.Start()
}

// stop disables the spinner for good, erasing any animation. It is safe to
// call more than once.
func (s *Spinner) Stop() {
	s.mu.Lock()
	s.enabled = false
	s.mu.Unlock()
	s.Halt()
}
