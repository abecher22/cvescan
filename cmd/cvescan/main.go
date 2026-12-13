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
// piped stdout) prints the plain table, and --json prints machine-readable
// output. The TUI can also open a saved --json result (--load).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"cvescan/internal/report"
	"cvescan/internal/scan"
	"cvescan/internal/tui"
	"cvescan/internal/ui"
	"cvescan/internal/version"
)

func main() {
	var opts scan.Options
	var showVersion bool
	flag.BoolVar(&opts.JSONOut, "json", false, "print results as JSON")
	flag.BoolVar(&opts.Refresh, "refresh", false, "ignore cached NVD responses and re-fetch")
	flag.BoolVar(&opts.All, "all", false, "include everything, not just the user-facing applications")
	flag.BoolVar(&opts.NoOS, "no-os", false, "skip the built-in OS target (macOS, Linux kernel)")
	flag.BoolVar(&opts.NoExtensions, "no-extensions", false, "skip browser extension scanning")
	flag.BoolVar(&opts.TUI, "tui", false, "open the interactive TUI (the default when stdout is a terminal)")
	flag.BoolVar(&opts.NoTUI, "no-tui", false, "print the table instead of opening the TUI")
	flag.StringVar(&opts.Load, "load", "", "load a saved --json scan result instead of scanning")
	flag.StringVar(&opts.AppsFilter, "apps", "", "comma-separated terms; only scan apps whose name contains one of them")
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

	if err := run(ctx, opts); err != nil {
		fmt.Fprintln(os.Stderr, "cvescan:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, opts scan.Options) error {
	if scan.UseTUI(opts, ui.StdoutIsTerminal()) {
		var initial *report.Result
		if opts.Load != "" {
			loaded, err := report.Load(opts.Load)
			if err != nil {
				return err
			}
			initial = loaded
		}
		return tui.Run(ctx, opts, initial)
	}

	if opts.Load != "" {
		result, err := report.Load(opts.Load)
		if err != nil {
			return err
		}
		if opts.JSONOut {
			return report.WriteJSON(os.Stdout, result, opts.Verbose)
		}
		report.WriteTable(os.Stdout, result, opts.Verbose)
		return nil
	}

	spin := ui.NewSpinner(!opts.Verbose)
	defer spin.Stop()

	result, err := scan.Execute(ctx, opts, scan.HeadlessEmitter(spin, opts))
	if err != nil {
		return err
	}

	if opts.JSONOut {
		return report.WriteJSON(os.Stdout, result, opts.Verbose)
	}
	report.WriteTable(os.Stdout, result, opts.Verbose)
	return nil
}
