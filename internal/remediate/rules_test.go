package remediate

import (
	"strings"
	"testing"

	"github.com/abecher22/cvescan/internal/report"
)

func TestRulesVersionBound(t *testing.T) {
	tips := Rules(report.Finding{
		App: "Docker Desktop", AppVersion: "4.20", AffectedRange: "<4.25.0",
	})
	joined := strings.Join(tips, "\n")
	if !strings.Contains(joined, "past 4.25.0") {
		t.Fatalf("expected upgrade tip: %v", tips)
	}
	if tips[len(tips)-1] != Disclaimer {
		t.Fatal("expected disclaimer last")
	}
}

func TestRulesApple(t *testing.T) {
	tips := Rules(report.Finding{App: "macOS", AppVersion: "15.0", AffectedRange: "<15.2"})
	joined := strings.Join(tips, "\n")
	if !strings.Contains(joined, "Software Update") {
		t.Fatalf("expected macOS update tip: %v", tips)
	}
}

func TestRulesExtension(t *testing.T) {
	tips := Rules(report.Finding{
		App: "uBlock Origin", Extension: true, AppVersion: "1.0", AffectedRange: "all versions",
	})
	joined := strings.Join(tips, "\n")
	if !strings.Contains(joined, "extension") {
		t.Fatalf("expected extension tip: %v", tips)
	}
}

func TestRulesGeneric(t *testing.T) {
	tips := Rules(report.Finding{App: "WeirdApp", AppVersion: "1.0"})
	joined := strings.Join(tips, "\n")
	if !strings.Contains(joined, "vendor") {
		t.Fatalf("expected generic vendor tip: %v", tips)
	}
}

func TestUpperBound(t *testing.T) {
	cases := map[string]string{
		"<18.0":         "18.0",
		">=10.15,<12.0": "12.0",
		"<=9.1":         "9.1",
		// An OSV advisory's segments are " | "-joined.
		">=1.16.0,<2.2.10 | >=2.2.11,<2.2.18": "2.2.10",
		"all versions":                        "",
		"":                                    "",
	}
	for in, want := range cases {
		got, ok := upperBound(in)
		if want == "" {
			if ok {
				t.Errorf("%q: unexpected bound %q", in, got)
			}
			continue
		}
		if !ok || got != want {
			t.Errorf("%q: got %q/%v want %q", in, got, ok, want)
		}
	}
}

func TestUpgradeCommand(t *testing.T) {
	// The inventory names the manager that installed the software; the
	// command is how you upgrade through it.
	cases := []struct {
		source string
		app    string
		want   string
	}{
		{"homebrew", "openssl@3", "brew upgrade openssl@3"},
		{"dpkg", "libcurl4", "sudo apt-get install --only-upgrade libcurl4"},
		{"rpm", "glibc", "sudo dnf upgrade glibc"},
		{"pacman", "glibc", "sudo pacman -Syu glibc"},
		{"snap", "firefox", "sudo snap refresh firefox"},
		{"flatpak", "org.mozilla.firefox", "flatpak update org.mozilla.firefox"},
		{"pip", "requests", "pip install --upgrade requests"},
		{"npm", "typescript", "npm install -g typescript@latest"},
		{"gem", "rails", "gem update rails"},
		{"cargo", "ripgrep", "cargo install ripgrep"},
		{"gobin", "github.com/golangci/golangci-lint/v2", "go install github.com/golangci/golangci-lint/v2@latest"},
		// No manager to ask: the OS target, extensions, and app bundles.
		{"", "macOS", ""},
		{"", "Safari", ""},
		{"", "uBlock Origin", ""},
		{"apple", "Safari", ""},
		{"disk", "Docker", ""},
		// An empty name never produces a command.
		{"homebrew", "  ", ""},
	}
	for _, c := range cases {
		got := UpgradeCommand(report.Finding{App: c.app, Source: c.source})
		if got != c.want {
			t.Errorf("UpgradeCommand(%q, %q) = %q, want %q", c.source, c.app, got, c.want)
		}
	}
}

func TestRulesCommandHint(t *testing.T) {
	// A finding from a managed inventory carries the exact upgrade
	// command alongside the version-bound tip.
	tips := Rules(report.Finding{
		App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew", AffectedRange: "<3.5.2",
	})
	joined := strings.Join(tips, "\n")
	if !strings.Contains(joined, "Upgrade with: brew upgrade openssl@3") {
		t.Fatalf("expected the command tip: %v", tips)
	}
	if !strings.Contains(joined, "past 3.5.2") {
		t.Fatalf("expected the version-bound tip too: %v", tips)
	}
	if tips[len(tips)-1] != Disclaimer {
		t.Fatal("expected disclaimer last")
	}
}

func TestRulesNoCommandHintForUnmanaged(t *testing.T) {
	// An app bundle has no manager to upgrade through: no command tip.
	tips := Rules(report.Finding{App: "Docker Desktop", AppVersion: "4.20", AffectedRange: "<4.25.0"})
	joined := strings.Join(tips, "\n")
	if strings.Contains(joined, "Upgrade with:") {
		t.Fatalf("unexpected command tip: %v", tips)
	}
}
