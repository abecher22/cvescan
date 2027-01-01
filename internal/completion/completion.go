// Package completion generates the shell completion scripts cvescan prints
// for --completion. The flag set below mirrors the flags parseFlags registers
// in cmd/cvescan; the two are updated together when a flag is added.
package completion

import (
	"fmt"
	"strings"
)

// Flag is one cvescan flag as completion sees it.
type Flag struct {
	// Name is the flag without its leading dashes.
	Name string
	// Desc is the one-line description the shells show.
	Desc string
	// Values is the fixed set of values the flag completes to. It is empty
	// when the flag takes no value or a free-form one.
	Values []string
	// Value marks a flag that takes a value completion does not enumerate
	// (a free-form term, a number, a key).
	Value bool
	// Files marks a flag whose value is a file path, so completion offers
	// file names.
	Files bool
}

// Flags is the completion set: every flag cvescan accepts, in the order the
// usage text lists them.
var Flags = []Flag{
	{Name: "json", Desc: "print results as JSON"},
	{Name: "sarif", Desc: "print results as SARIF 2.1.0"},
	{Name: "fix", Desc: "print the upgrade commands for the findings and exit"},
	{Name: "sbom", Desc: "export the installed-software inventory as an SBOM", Values: []string{"spdx", "cyclonedx"}},
	{Name: "vex", Desc: "export the findings as an OpenVEX document"},
	{Name: "repo", Desc: "scan a repository for pinned dependencies (repeatable)", Files: true},
	{Name: "prod", Desc: "skip development dependencies in --repo mode"},
	{Name: "image", Desc: "scan a container image instead of this machine", Value: true},
	{Name: "import-vex", Desc: "import an OpenVEX document: acknowledge its not_affected statements and exit"},
	{Name: "refresh", Desc: "ignore cached NVD responses and re-fetch"},
	{Name: "all", Desc: "include everything, not just user-facing applications"},
	{Name: "no-os", Desc: "skip the built-in OS target"},
	{Name: "no-extensions", Desc: "skip browser extension scanning"},
	{Name: "tui", Desc: "open the interactive TUI"},
	{Name: "no-tui", Desc: "print the table instead of opening the TUI"},
	{Name: "no-history", Desc: "do not save this scan to the scan history"},
	{Name: "load", Desc: "load a saved --json scan result instead of scanning", Files: true},
	{Name: "diff", Desc: "compare against a saved --json scan result", Files: true},
	{Name: "apps", Desc: "only scan apps whose name contains one of these terms", Value: true},
	{Name: "fail-on", Desc: "exit non-zero when a finding reaches this severity", Values: []string{"critical", "high", "medium", "low"}},
	{Name: "api-key", Desc: "NVD API key", Value: true},
	{Name: "timeout", Desc: "timeout for a single NVD request", Value: true},
	{Name: "workers", Desc: "parallel scan workers", Value: true},
	{Name: "resume", Desc: "resume an interrupted scan from its checkpoint"},
	{Name: "config", Desc: "path to a YAML config file", Files: true},
	{Name: "verbose", Desc: "show extra detail"},
	{Name: "version", Desc: "print the cvescan version and exit"},
	{Name: "clean-cache", Desc: "remove every cached entry and exit"},
	{Name: "completion", Desc: "print a shell completion script and exit", Values: []string{"bash", "zsh", "fish"}},
	{Name: "ack", Desc: "acknowledge a CVE and write it to the list, then exit", Value: true},
	{Name: "unack", Desc: "remove a CVE's acknowledgements from the list and exit", Value: true},
	{Name: "list-acks", Desc: "print the acknowledgement list and exit"},
	{Name: "ack-app", Desc: "scope --ack/--unack to one app", Value: true},
	{Name: "ack-reason", Desc: "reason recorded with --ack", Value: true},
	{Name: "ack-expires", Desc: "expiry for --ack, a date such as 2027-01-01", Value: true},
}

// Script returns the completion script for shell — bash, zsh, or fish — and
// reports whether shell is known.
func Script(shell string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "bash":
		return bash(), true
	case "zsh":
		return zsh(), true
	case "fish":
		return fish(), true
	default:
		return "", false
	}
}

// bash is the bash completion: flag names are completed for any word starting
// with a dash, and the value of a flag that takes a fixed set or a path is
// completed from the word after it.
func bash() string {
	names := make([]string, 0, len(Flags))
	for _, f := range Flags {
		names = append(names, "--"+f.Name)
	}
	var b strings.Builder
	b.WriteString("# cvescan bash completion\n")
	b.WriteString("_cvescan() {\n")
	b.WriteString("    local cur prev\n")
	b.WriteString("    cur=\"${COMP_WORDS[COMP_CWORD]}\"\n")
	b.WriteString("    prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n")
	b.WriteString("    case \"$prev\" in\n")
	for _, f := range Flags {
		switch {
		case len(f.Values) > 0:
			fmt.Fprintf(&b, "        --%s)\n            COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") ); return 0 ;;\n",
				f.Name, strings.Join(f.Values, " "))
		case f.Files:
			fmt.Fprintf(&b, "        --%s)\n            COMPREPLY=( $(compgen -f -- \"$cur\") ); return 0 ;;\n",
				f.Name)
		}
	}
	b.WriteString("    esac\n")
	fmt.Fprintf(&b, "    if [[ \"$cur\" == -* ]]; then\n        COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") )\n    fi\n",
		strings.Join(names, " "))
	b.WriteString("    return 0\n")
	b.WriteString("}\n")
	b.WriteString("complete -F _cvescan cvescan\n")
	return b.String()
}

// zsh is the zsh completion, built from _arguments specs: one per flag, with
// the fixed value sets and file paths completed from the word after it.
func zsh() string {
	var b strings.Builder
	b.WriteString("#compdef cvescan\n")
	b.WriteString("_cvescan() {\n")
	b.WriteString("    local -a flags\n")
	b.WriteString("    flags=(\n")
	for _, f := range Flags {
		switch {
		case len(f.Values) > 0:
			fmt.Fprintf(&b, "        '--%s[%s]:value:(%s)'\n", f.Name, f.Desc, strings.Join(f.Values, " "))
		case f.Files:
			fmt.Fprintf(&b, "        '--%s[%s]:value:_files'\n", f.Name, f.Desc)
		case f.Value:
			fmt.Fprintf(&b, "        '--%s[%s]:value:'\n", f.Name, f.Desc)
		default:
			fmt.Fprintf(&b, "        '--%s[%s]'\n", f.Name, f.Desc)
		}
	}
	b.WriteString("    )\n")
	b.WriteString("    _arguments $flags\n")
	b.WriteString("}\n")
	b.WriteString("_cvescan \"$@\"\n")
	return b.String()
}

// fish is the fish completion, one complete line per flag. A fixed value set
// is completed with -xa (no files), a path flag requires a value (-r, which
// fish completes as a path), and a free-form value requires one without
// offering paths (-r -x).
func fish() string {
	var b strings.Builder
	b.WriteString("# cvescan fish completion\n")
	for _, f := range Flags {
		line := "complete -c cvescan -l " + f.Name + " -d '" + f.Desc + "'"
		switch {
		case len(f.Values) > 0:
			line += " -xa '" + strings.Join(f.Values, " ") + "'"
		case f.Files:
			line += " -r"
		case f.Value:
			line += " -r -x"
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}
