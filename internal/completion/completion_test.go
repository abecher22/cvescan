package completion

import (
	"strings"
	"testing"
)

func TestScriptKnownShells(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		script, ok := Script(shell)
		if !ok {
			t.Fatalf("Script(%q) reported the shell unknown", shell)
		}
		if script == "" {
			t.Fatalf("Script(%q) returned an empty script", shell)
		}
		// Every flag must be completed by every script.
		for _, f := range Flags {
			if !strings.Contains(script, f.Name) {
				t.Errorf("the %s script does not mention --%s", shell, f.Name)
			}
		}
	}
}

func TestScriptNormalizesShell(t *testing.T) {
	// Case and surrounding whitespace are trimmed before the lookup.
	if _, ok := Script("  Bash "); !ok {
		t.Error("Script should normalize the shell name")
	}
}

func TestScriptUnknownShell(t *testing.T) {
	if _, ok := Script("powershell"); ok {
		t.Error("Script should report an unknown shell")
	}
	if _, ok := Script(""); ok {
		t.Error("Script should report the empty shell unknown")
	}
}

func TestScriptValueSets(t *testing.T) {
	cases := []struct {
		shell string
		want  []string
	}{
		{"bash", []string{"spdx cyclonedx", "critical high medium low", "bash zsh fish"}},
		{"zsh", []string{"(spdx cyclonedx)", "(critical high medium low)", "(bash zsh fish)"}},
		{"fish", []string{"-xa 'spdx cyclonedx'", "-xa 'critical high medium low'", "-xa 'bash zsh fish'"}},
	}
	for _, tc := range cases {
		script, _ := Script(tc.shell)
		for _, want := range tc.want {
			if !strings.Contains(script, want) {
				t.Errorf("the %s script is missing %q", tc.shell, want)
			}
		}
	}
}

func TestScriptFileFlags(t *testing.T) {
	// The path-valued flags are completed as files.
	bash, _ := Script("bash")
	for _, flag := range []string{"load", "diff", "config"} {
		if !strings.Contains(bash, "--"+flag+")") {
			t.Errorf("the bash script has no file case for --%s", flag)
		}
	}
	fish, _ := Script("fish")
	if !strings.Contains(fish, "-l load -d 'load a saved --json scan result instead of scanning' -r") {
		t.Error("the fish script should require a value for --load")
	}
}
