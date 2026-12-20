package ui

import (
	"os"
	"testing"
)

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

func TestStdoutIsTerminalRejectsDevNull(t *testing.T) {
	// /dev/null is a character device, so a ModeCharDevice test read it as
	// a terminal and a run redirected there tried to open the TUI. The
	// OS-level check must not.
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	old := os.Stdout
	os.Stdout = f
	t.Cleanup(func() { os.Stdout = old })
	if StdoutIsTerminal() {
		t.Fatal("/dev/null must not read as a terminal")
	}
}
