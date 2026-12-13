//go:build !darwin && !linux

package tui

// System helpers on platforms cvescan does not target: the TUI still runs,
// but opening links and the clipboard report why they cannot work.

import (
	"fmt"
	"runtime"
)

// openSystemURL reports that opening links is not supported here.
func openSystemURL(url string) error {
	return fmt.Errorf("opening links is not supported on %s", runtime.GOOS)
}

// copyToClipboard reports that the clipboard is not supported here.
func copyToClipboard([]byte) error {
	return fmt.Errorf("the clipboard is not supported on %s", runtime.GOOS)
}
