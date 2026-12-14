package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadFullConfig(t *testing.T) {
	path := writeConfig(t, `
nvd_api_key: "abc123"
timeout: 120s
fail_on: high
workers: 8
ai:
  provider: xai
  model: grok-4
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NVDAPIKey != "abc123" {
		t.Errorf("NVDAPIKey = %q", cfg.NVDAPIKey)
	}
	if cfg.Timeout.Duration() != 120*time.Second {
		t.Errorf("Timeout = %v", cfg.Timeout.Duration())
	}
	if cfg.FailOn != "high" {
		t.Errorf("FailOn = %q", cfg.FailOn)
	}
	if cfg.Workers != 8 {
		t.Errorf("Workers = %d", cfg.Workers)
	}
	if cfg.AI.Provider != "xai" || cfg.AI.Model != "grok-4" {
		t.Errorf("AI = %+v", cfg.AI)
	}
}

func TestLoadEmptyFileIsZeroConfig(t *testing.T) {
	// An empty (or comment-only) file is a valid, empty config — not an
	// error: every value falls through to the environment and defaults.
	cfg, err := Load(writeConfig(t, "# nothing set here\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NVDAPIKey != "" || cfg.FailOn != "" || cfg.Workers != 0 || cfg.Timeout.Duration() != 0 {
		t.Fatalf("cfg = %+v, want zero", cfg)
	}
}

func TestLoadIgnoresUnknownKeys(t *testing.T) {
	// A stray key must not brick a scan: config files are hand-edited.
	cfg, err := Load(writeConfig(t, "nvd_api_key: k\nsome_future_key: 42\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NVDAPIKey != "k" {
		t.Errorf("NVDAPIKey = %q, want k", cfg.NVDAPIKey)
	}
}

func TestLoadMalformedYAMLErrors(t *testing.T) {
	if _, err := Load(writeConfig(t, "nvd_api_key: [unclosed\n")); err == nil {
		t.Fatal("expected an error for malformed YAML")
	}
}

func TestLoadBadDurationErrors(t *testing.T) {
	_, err := Load(writeConfig(t, "timeout: quite a while\n"))
	if err == nil || !strings.Contains(err.Error(), "duration") {
		t.Fatalf("err = %v, want a duration error", err)
	}
}

func TestDefaultPathEndsWithConfigFile(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path, err := DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) != FileName {
		t.Errorf("DefaultPath = %q, want it to end in %q", path, FileName)
	}
	if filepath.Base(filepath.Dir(path)) != "cvescan" {
		t.Errorf("DefaultPath = %q, want a cvescan directory", path)
	}
}
