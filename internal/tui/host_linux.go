//go:build linux

package tui

// The Linux half of the TUI's system helpers: opening links with xdg-open
// and copying to the clipboard through whichever clipboard tool the session
// provides — wl-copy on Wayland, xclip or xsel on X11.

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

// openSystemURL launches url in the default browser with xdg-open(1).
func openSystemURL(url string) error {
	if _, err := exec.LookPath("xdg-open"); err != nil {
		return fmt.Errorf("xdg-open not found — install it to open links from the TUI")
	}
	return exec.Command("xdg-open", url).Start()
}

// clipboardTools are the clipboard utilities tried in order: wl-copy for
// Wayland sessions, xclip and xsel for X11. A tool that is installed but
// fails (a Wayland tool on an X11-only session, say) hands over to the
// next.
var clipboardTools = []struct {
	name string
	args []string
}{
	{"wl-copy", nil},
	{"xclip", []string{"-selection", "clipboard"}},
	{"xsel", []string{"--clipboard", "--input"}},
}

// copyToClipboard copies data to the system clipboard, trying wl-copy,
// xclip, and xsel in turn.
func copyToClipboard(data []byte) error {
	var failures []string
	for _, tool := range clipboardTools {
		path, err := exec.LookPath(tool.name)
		if err != nil {
			continue
		}
		cmd := exec.Command(path, tool.args...)
		cmd.Stdin = bytes.NewReader(data)
		if err := cmd.Run(); err == nil {
			return nil
		} else {
			failures = append(failures, fmt.Sprintf("%s: %v", tool.name, err))
		}
	}
	if len(failures) == 0 {
		return fmt.Errorf("no clipboard tool found — install wl-clipboard, xclip, or xsel")
	}
	return fmt.Errorf("clipboard copy failed (%s)", strings.Join(failures, "; "))
}
