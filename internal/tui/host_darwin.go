//go:build darwin

package tui

// The macOS half of the TUI's system helpers: opening links and copying to
// the clipboard, via the tools every Mac has.

import (
	"bytes"
	"os/exec"
)

// openSystemURL launches url in the default browser with open(1).
func openSystemURL(url string) error {
	return exec.Command("open", url).Start()
}

// copyToClipboard copies data to the system clipboard with pbcopy(1).
func copyToClipboard(data []byte) error {
	cmd := exec.Command("pbcopy")
	cmd.Stdin = bytes.NewReader(data)
	return cmd.Run()
}
