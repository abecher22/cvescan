// Package config loads optional user defaults from a YAML config file, so
// the settings you reach for every run — the NVD API key, the request
// timeout, the severity gate — can live on disk instead of being re-exported
// or re-typed each time.
//
// The config file is the lowest layer of a three-layer precedence: a command-
// line flag wins, then the environment, then the config file, then the
// built-in default. Loading it is best-effort in the sense that a missing
// file is normal; a malformed one is an error the run reports.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// FileName is the config file name inside the config directory.
const FileName = "config.yaml"

// Config is the on-disk shape of the config file. Every field is optional;
// an unset field falls through to the environment and then the default.
type Config struct {
	// NVDAPIKey is the NVD API key — the same value NVD_API_KEY and
	// --api-key carry. A free key raises the NVD request rate roughly tenfold.
	NVDAPIKey string `yaml:"nvd_api_key"`
	// Timeout is the per-request HTTP timeout, written as a Go duration
	// ("90s", "2m").
	Timeout Duration `yaml:"timeout"`
	// FailOn is the default --fail-on severity band (critical, high, medium,
	// low).
	FailOn string `yaml:"fail_on"`
	// Workers is the default target worker pool size. Zero leaves the pool
	// sized by the adaptive default.
	Workers int `yaml:"workers"`
	// AI holds the remediation AI defaults.
	AI AI `yaml:"ai"`
}

// AI is the ai section of the config file.
type AI struct {
	// Provider selects the remediation AI backend (auto, xai, chatgpt,
	// gemini, claude, antigravity, opencode) — the same values
	// CVESCAN_AI_PROVIDER takes.
	Provider string `yaml:"provider"`
	// Model overrides the model the selected provider uses — the same value
	// CVESCAN_AI_MODEL and the provider-specific model variables take.
	Model string `yaml:"model"`
}

// Duration is a time.Duration that unmarshals from a Go duration string, so
// the config file reads naturally (timeout: 120s).
type Duration time.Duration

// Duration returns the underlying time.Duration.
func (d Duration) Duration() time.Duration { return time.Duration(d) }

// UnmarshalYAML parses a Go duration string into a Duration, reporting a
// helpful error for anything that is not one.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return fmt.Errorf("expected a duration string such as \"90s\": %w", err)
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

// DefaultPath returns the default config file location,
// <user config dir>/cvescan/config.yaml — ~/Library/Application Support on a
// Mac, $XDG_CONFIG_HOME (or ~/.config) on Linux.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "cvescan", FileName), nil
}

// Load reads and parses the config file at path. Unknown keys are ignored:
// config files are hand-edited, and a stray key should not brick a scan.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	return &cfg, nil
}
