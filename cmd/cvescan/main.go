// Command cvescan detects known CVEs affecting software installed on this
// machine by querying the NVD (National Vulnerability Database) API.
//
// It enumerates installed applications — with system_profiler on macOS,
// with the distro package manager (dpkg, rpm, pacman) on Linux — resolves
// each app name to a CPE product in the NVD dictionary, fetches every CVE
// for that product, and evaluates the CVE's version ranges against the
// version you have installed. Browser extensions are enumerated from the
// browsers' profile directories and scanned the same way.
//
// Results open in an interactive k9s-style TUI by default; --no-tui (or a
// piped stdout) prints the plain table, --json prints machine-readable
// output, and --sarif prints SARIF 2.1.0 for code scanning platforms. The
// TUI can also open a saved --json result (--load). Every fresh scan is
// saved to an on-disk scan history, which --diff last and --load last use
// as the previous scan without any baseline bookkeeping.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/abecher22/cvescan/internal/history"
	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/scan"
	"github.com/abecher22/cvescan/internal/tui"
	"github.com/abecher22/cvescan/internal/ui"
	"github.com/abecher22/cvescan/internal/version"
)

// exitFailOn is the exit code for a scan that reached the --fail-on
// severity threshold — distinct from 1 (a failed run), so scripts can tell
// "this machine is vulnerable" from "the scan did not run".
const exitFailOn = 2

// errFailOnThreshold marks a run whose findings reached the --fail-on
// threshold; main maps it to exitFailOn.
var errFailOnThreshold = errors.New("--fail-on threshold reached")

func main() {
	var opts scan.Options
	var showVersion bool
	var noHistory bool
	flag.BoolVar(&opts.JSONOut, "json", false, "print results as JSON")
	flag.BoolVar(&opts.SARIFOut, "sarif", false, "print results as SARIF 2.1.0 (for code scanning platforms)")
	flag.BoolVar(&opts.Refresh, "refresh", false, "ignore cached NVD responses and re-fetch")
	flag.BoolVar(&opts.All, "all", false, "include everything, not just the user-facing applications")
	flag.BoolVar(&opts.NoOS, "no-os", false, "skip the built-in OS target (macOS, Linux kernel)")
	flag.BoolVar(&opts.NoExtensions, "no-extensions", false, "skip browser extension scanning")
	flag.BoolVar(&opts.TUI, "tui", false, "open the interactive TUI (the default when stdout is a terminal)")
	flag.BoolVar(&opts.NoTUI, "no-tui", false, "print the table instead of opening the TUI")
	flag.BoolVar(&noHistory, "no-history", false, "do not save this scan to the scan history")
	flag.StringVar(&opts.Load, "load", "", "load a saved --json scan result instead of scanning (or \"last\" for the most recent)")
	flag.StringVar(&opts.Diff, "diff", "", "compare against a saved --json scan result and report what changed (or \"last\")")
	flag.StringVar(&opts.AppsFilter, "apps", "", "comma-separated terms; only scan apps whose name contains one of them")
	flag.StringVar(&opts.FailOn, "fail-on", "", "exit non-zero when a finding reaches this severity (critical, high, medium, low)")
	flag.StringVar(&opts.APIKey, "api-key", os.Getenv("NVD_API_KEY"), "NVD API key (defaults to $NVD_API_KEY)")
	flag.DurationVar(&opts.Timeout, "timeout", 90*time.Second, "timeout for a single NVD request")
	flag.BoolVar(&opts.Verbose, "verbose", false, "show extra detail (skipped apps, resolved CPEs)")
	flag.BoolVar(&showVersion, "version", false, "print the cvescan version and exit")
	flag.Parse()

	if showVersion {
		fmt.Println("cvescan", version.AppVersion)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, opts, noHistory); err != nil {
		fmt.Fprintln(os.Stderr, "cvescan:", err)
		if errors.Is(err, errFailOnThreshold) {
			os.Exit(exitFailOn)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, opts scan.Options, noHistory bool) error {
	if err := validateFailOn(opts.FailOn); err != nil {
		return err
	}
	if opts.JSONOut && opts.SARIFOut {
		return errors.New("choose one of --json or --sarif, not both")
	}

	// Resolve the "last" shorthands of --load and --diff before the run:
	// the current scan joins the history only once it has finished, so
	// both must resolve against the history as it stood before this run.
	store := history.New()
	if opts.Load != "" {
		loaded, err := store.Resolve(opts.Load)
		if err != nil {
			return err
		}
		opts.Load = loaded
	}
	if opts.Diff != "" {
		previous, err := store.Resolve(opts.Diff)
		if err != nil {
			return err
		}
		opts.Diff = previous
	}

	// --diff reports headlessly; when the run would have opened the TUI,
	// say on stderr why it did not.
	if opts.Diff != "" && !opts.JSONOut && !opts.SARIFOut && !opts.NoTUI && (opts.TUI || ui.StdoutIsTerminal()) {
		fmt.Fprintln(os.Stderr, "note: --diff reports headlessly; the TUI is skipped")
	}

	if scan.UseTUI(opts, ui.StdoutIsTerminal()) {
		var initial *report.Result
		if opts.Load != "" {
			loaded, err := report.Load(opts.Load)
			if err != nil {
				return err
			}
			initial = loaded
		}
		result, err := tui.Run(ctx, opts, initial)
		if err != nil {
			return err
		}
		// A fresh scan joins the history; a --load session replays a
		// file that is already on disk, so it does not extend it.
		if initial == nil {
			saveHistory(result, store, noHistory, opts.Verbose)
		}
		return failOnExit(result, opts.FailOn)
	}

	if opts.Load != "" {
		result, err := report.Load(opts.Load)
		if err != nil {
			return err
		}
		if err := attachDiff(result, opts); err != nil {
			return err
		}
		if err := writeResult(result, opts); err != nil {
			return err
		}
		return failOnExit(result, opts.FailOn)
	}

	spin := ui.NewSpinner(!opts.Verbose)
	defer spin.Stop()

	result, err := scan.Execute(ctx, opts, scan.HeadlessEmitter(spin, opts))
	if err != nil {
		return err
	}
	// File the result in the history before anything that can fail (the
	// --diff baseline load, the output write): the scan succeeded, and
	// its result should not be lost because of what comes after.
	saveHistory(result, store, noHistory, opts.Verbose)
	if err := attachDiff(result, opts); err != nil {
		return err
	}
	if err := writeResult(result, opts); err != nil {
		return err
	}
	return failOnExit(result, opts.FailOn)
}

// saveHistory records a finished scan in the scan history. It is
// best-effort: a failure is a warning on stderr, never a failed run — the
// result is in hand, and reporting it matters more than filing a copy.
func saveHistory(result *report.Result, store *history.Store, noHistory, verbose bool) {
	if noHistory || result == nil {
		return
	}
	path, err := store.Save(result)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cvescan: warning: could not save the scan history:", err)
		return
	}
	if verbose {
		fmt.Fprintln(os.Stderr, "history: saved", path)
	}
}

// writeResult prints the result in the format the flags ask for: SARIF
// (--sarif), JSON (--json), or the plain table.
func writeResult(result *report.Result, opts scan.Options) error {
	switch {
	case opts.SARIFOut:
		return report.WriteSARIF(os.Stdout, result)
	case opts.JSONOut:
		return report.WriteJSON(os.Stdout, result, opts.Verbose)
	default:
		report.WriteTable(os.Stdout, result, opts.Verbose)
		return nil
	}
}

// attachDiff loads the previous scan named by --diff and attaches the
// comparison to the result. It is a no-op when --diff was not given.
func attachDiff(result *report.Result, opts scan.Options) error {
	if opts.Diff == "" || result == nil {
		return nil
	}
	previous, err := report.Load(opts.Diff)
	if err != nil {
		return err
	}
	d := report.Compare(previous, result)
	d.PreviousFile = opts.Diff
	if !previous.ScanTime.IsZero() {
		d.PreviousScanTime = &previous.ScanTime
	}
	result.Diff = d
	return nil
}

// validateFailOn rejects --fail-on values that are not a severity band.
func validateFailOn(band string) error {
	if band == "" {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(band)) {
	case "critical", "high", "medium", "low":
		return nil
	}
	return fmt.Errorf("invalid --fail-on %q: want critical, high, medium, or low", band)
}

// failOnExit reports whether the result holds a finding at or above the
// --fail-on severity band. A threshold hit is wrapped in
// errFailOnThreshold so main can exit distinctly from a failed run.
func failOnExit(result *report.Result, band string) error {
	if band == "" || result == nil {
		return nil
	}
	hits := 0
	for _, f := range result.Findings {
		if report.SeverityAtLeast(f.Severity, band) {
			hits++
		}
	}
	if hits == 0 {
		return nil
	}
	return fmt.Errorf("%w — %d finding(s) at or above %s severity",
		errFailOnThreshold, hits, strings.ToUpper(band))
}
