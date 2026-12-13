package ui

import "testing"

func TestSpinnerInactiveIsNoop(t *testing.T) {
	s := NewSpinner(false)
	if s.Active() {
		t.Fatal("disabled spinner should be inactive")
	}
	// Methods must not panic when inactive.
	s.Update("hello")
	s.Start()
	s.Line("note %d", 1)
	s.Stop()
}

func TestSpinnerTracksTerminalState(t *testing.T) {
	s := NewSpinner(true)
	// Active only when stderr is a TTY; in CI/piped runs it stays false.
	want := StderrIsTerminal()
	if s.Active() != want {
		t.Fatalf("Active() = %v, want %v (stderr TTY)", s.Active(), want)
	}
	s.Stop()
}
