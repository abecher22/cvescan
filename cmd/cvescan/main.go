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
//
// Recurring settings — the NVD API key, the request timeout, the severity
// gate — can live in a YAML config file instead of being re-exported or
// re-typed each run. A command-line flag wins, then the environment, then
// the config file, then the built-in default.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/abecher22/cvescan/internal/ack"
	"github.com/abecher22/cvescan/internal/cache"
	"github.com/abecher22/cvescan/internal/completion"
	"github.com/abecher22/cvescan/internal/config"
	"github.com/abecher22/cvescan/internal/history"
	"github.com/abecher22/cvescan/internal/inventory"
	"github.com/abecher22/cvescan/internal/remediate"
	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/sbom"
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

// Seams tests replace to drive the CLI without a real scan, history
// directory, or terminal. Production wiring uses the defaults.
var (
	executeScan      = scan.Execute
	newHistoryStore  = history.New
	stdoutIsTerminal = ui.StdoutIsTerminal
	listBundle       = inventory.ListBundle
	cleanCache       = cache.Clean
	pruneCache       = cache.PruneStale
	loadAcks         = ack.Load
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(runMain(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// runMain is the CLI entry point, split out so tests can drive it with
// injected streams. It returns the process exit code: 0 on success, 1 on a
// failed run (bad flags, config errors, a failed scan), and exitFailOn when
// the --fail-on threshold is reached.
func runMain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	f, err := parseFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0 // the usage text was already printed
		}
		// The flag package already reported the parse error to stderr.
		return 1
	}
	if f.showVersion {
		fmt.Fprintln(stdout, "cvescan", version.AppVersion)
		return 0
	}
	if f.completion != "" {
		return completionRun(f.completion, stdout, stderr)
	}
	if f.cleanCache {
		return cleanCacheRun(stdout)
	}
	if f.ackCVE != "" || f.unackCVE != "" || f.listAcks || f.importVEX != "" ||
		f.ackApp != "" || f.ackReason != "" || f.ackExpires != "" {
		return ackRun(f, stdout, stderr)
	}

	if err := resolveOptions(f); err != nil {
		fmt.Fprintln(stderr, "cvescan:", err)
		return 1
	}

	if err := run(ctx, f.opts, f.noHistory, stdout, stderr); err != nil {
		fmt.Fprintln(stderr, "cvescan:", err)
		if errors.Is(err, errFailOnThreshold) {
			return exitFailOn
		}
		return 1
	}
	return 0
}

// flags is the parsed command line: the scan options, the run's local
// extras, and the names of the flags the user actually passed, so config and
// environment fill in only where the command line is silent.
type flags struct {
	opts        scan.Options
	noHistory   bool
	showVersion bool
	cleanCache  bool
	completion  string
	configPath  string
	set         map[string]bool

	// The acknowledgement-list operations: each acts on the list and
	// exits; none of them scans.
	ackCVE     string
	unackCVE   string
	listAcks   bool
	ackApp     string
	ackReason  string
	ackExpires string
	importVEX  string
}

// parseFlags parses the command line into a flags value. It uses a local
// flag set (not the global one) so the set of explicitly-passed flags is
// known and the parser can be driven from tests.
func parseFlags(args []string, stderr io.Writer) (*flags, error) {
	f := &flags{set: map[string]bool{}}
	fs := newFlagSet(f, stderr)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	fs.Visit(func(fl *flag.Flag) { f.set[fl.Name] = true })
	// Normalize the SBOM format so validation and routing see one shape.
	f.opts.SBOM = strings.ToLower(strings.TrimSpace(f.opts.SBOM))
	return f, nil
}

// newFlagSet builds the cvescan flag set, registering every flag the CLI
// accepts. It is split out from parseFlags so tests can enumerate the
// registered flags and check they match the completion set.
func newFlagSet(f *flags, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("cvescan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&f.opts.JSONOut, "json", false, "print results as JSON")
	fs.BoolVar(&f.opts.SARIFOut, "sarif", false, "print results as SARIF 2.1.0 (for code scanning platforms)")
	fs.BoolVar(&f.opts.Fix, "fix", false, "print the upgrade commands for the findings and exit (nothing is executed)")
	fs.StringVar(&f.opts.SBOM, "sbom", "", "export the installed-software inventory as an SBOM (spdx, cyclonedx)")
	fs.BoolVar(&f.opts.VEX, "vex", false, "export the findings as an OpenVEX document")
	fs.Var((*repoPaths)(&f.opts.Repo), "repo", "scan a repository for pinned dependencies (repeatable)")
	fs.BoolVar(&f.opts.Prod, "prod", false, "skip development dependencies in --repo mode")
	fs.StringVar(&f.opts.Image, "image", "", "scan a container image instead of this machine (pulls the image and inventories its package database)")
	fs.BoolVar(&f.opts.Refresh, "refresh", false, "ignore cached NVD responses and re-fetch")
	fs.BoolVar(&f.opts.All, "all", false, "include everything, not just the user-facing applications")
	fs.BoolVar(&f.opts.NoOS, "no-os", false, "skip the built-in OS target (macOS, Linux kernel)")
	fs.BoolVar(&f.opts.NoExtensions, "no-extensions", false, "skip browser extension scanning")
	fs.BoolVar(&f.opts.TUI, "tui", false, "open the interactive TUI (the default when stdout is a terminal)")
	fs.BoolVar(&f.opts.NoTUI, "no-tui", false, "print the table instead of opening the TUI")
	fs.BoolVar(&f.noHistory, "no-history", false, "do not save this scan to the scan history")
	fs.StringVar(&f.opts.Load, "load", "", "load a saved --json scan result instead of scanning (or \"last\" for the most recent)")
	fs.StringVar(&f.opts.Diff, "diff", "", "compare against a saved --json scan result and report what changed (or \"last\")")
	fs.StringVar(&f.opts.AppsFilter, "apps", "", "comma-separated terms; only scan apps whose name contains one of them")
	fs.StringVar(&f.opts.FailOn, "fail-on", "", "exit non-zero when a finding reaches this severity (critical, high, medium, low)")
	fs.StringVar(&f.opts.APIKey, "api-key", os.Getenv("NVD_API_KEY"), "NVD API key (defaults to $NVD_API_KEY)")
	fs.DurationVar(&f.opts.Timeout, "timeout", 90*time.Second, "timeout for a single NVD request")
	fs.IntVar(&f.opts.Workers, "workers", 0, "parallel scan workers (default: 4 without an API key, 16 with one)")
	fs.BoolVar(&f.opts.Resume, "resume", false, "resume an interrupted scan from its checkpoint instead of re-scanning")
	fs.StringVar(&f.configPath, "config", "", "path to a YAML config file (default: the cvescan config directory)")
	fs.BoolVar(&f.opts.Verbose, "verbose", false, "show extra detail (skipped apps, resolved CPEs)")
	fs.BoolVar(&f.showVersion, "version", false, "print the cvescan version and exit")
	fs.BoolVar(&f.cleanCache, "clean-cache", false, "remove every cached response, CVE store, and remediation entry, and exit (the scan history is kept)")
	fs.StringVar(&f.completion, "completion", "", "print a shell completion script (bash, zsh, fish) and exit")
	fs.StringVar(&f.ackCVE, "ack", "", "acknowledge a CVE — write it to the acknowledgement list — and exit")
	fs.StringVar(&f.unackCVE, "unack", "", "remove a CVE's acknowledgements from the list and exit")
	fs.BoolVar(&f.listAcks, "list-acks", false, "print the acknowledgement list and exit")
	fs.StringVar(&f.ackApp, "ack-app", "", "scope --ack/--unack to one app; the default covers every app")
	fs.StringVar(&f.ackReason, "ack-reason", "", "reason recorded with --ack")
	fs.StringVar(&f.ackExpires, "ack-expires", "", "expiry for --ack: a date such as 2027-01-01")
	fs.StringVar(&f.importVEX, "import-vex", "", "import an OpenVEX document: acknowledge its not_affected statements and exit")
	return fs
}

// resolveOptions merges the config file into the options and exports the AI
// settings the remediation client reads, so a config-driven provider and
// model are honored. Flags and environment win over the config file; see
// applyConfig and bridgeAI.
func resolveOptions(f *flags) error {
	cfg, err := loadConfig(f)
	if err != nil {
		return err
	}
	applyConfig(&f.opts, f.set, cfg)
	bridgeAI(cfg)
	// Rebuild the remediation AI client now that the config file and
	// environment are merged. The TUI builds its client at import time,
	// before any config is read, so this replaces it with one that sees the
	// merged settings.
	tui.SetAIClient(remediate.NewClient())
	return nil
}

// loadConfig reads the config file: the --config path when given (a missing
// file is an error the user should hear about), else the default location
// (a missing file there is normal — scan without one).
func loadConfig(f *flags) (*config.Config, error) {
	if f.configPath != "" {
		return config.Load(f.configPath)
	}
	path, err := config.DefaultPath()
	if err != nil {
		return nil, fmt.Errorf("resolving the config location: %w", err)
	}
	if _, err := os.Stat(path); err != nil {
		return &config.Config{}, nil
	}
	return config.Load(path)
}

// applyConfig fills scan options from the config file for anything the user
// did not set on the command line (and, for the API key, the environment).
// The order is: flag, then environment, then config file, then default.
func applyConfig(opts *scan.Options, set map[string]bool, cfg *config.Config) {
	if cfg == nil {
		return
	}
	// --api-key already defaulted to $NVD_API_KEY, so a non-empty APIKey
	// means the flag or the environment supplied it; the config file only
	// fills a still-empty key.
	if !set["api-key"] && strings.TrimSpace(opts.APIKey) == "" {
		opts.APIKey = strings.TrimSpace(cfg.NVDAPIKey)
	}
	if !set["timeout"] && cfg.Timeout.Duration() > 0 {
		opts.Timeout = cfg.Timeout.Duration()
	}
	if !set["fail-on"] && strings.TrimSpace(cfg.FailOn) != "" {
		opts.FailOn = strings.TrimSpace(cfg.FailOn)
	}
	if !set["workers"] && cfg.Workers != 0 {
		opts.Workers = cfg.Workers
	}
}

// bridgeAI exports config-file AI settings into the environment the remediate
// package reads, so the config file and the environment share one path. It
// only fills unset variables: environment variables still win.
func bridgeAI(cfg *config.Config) {
	if cfg == nil {
		return
	}
	setEnvIfUnset("CVESCAN_AI_PROVIDER", cfg.AI.Provider)
	setEnvIfUnset("CVESCAN_AI_MODEL", cfg.AI.Model)
}

// setEnvIfUnset exports value under name when name is not already set.
func setEnvIfUnset(name, value string) {
	value = strings.TrimSpace(value)
	if value == "" || strings.TrimSpace(os.Getenv(name)) != "" {
		return
	}
	_ = os.Setenv(name, value)
}

// run validates the options, then performs the scan or replays a saved
// result, writing the result to stdout and diagnostics to stderr. An --sbom
// run exports the installed-software inventory and returns before any scan.
func run(ctx context.Context, opts scan.Options, noHistory bool, stdout, stderr io.Writer) error {
	if err := validateOptions(opts); err != nil {
		return err
	}

	// --sbom is an export, not a scan: enumerate the inventory and write the
	// SBOM document. It never touches the history or the NVD.
	if opts.SBOM != "" {
		return writeSBOM(ctx, opts, stdout)
	}

	// Bound the cache's growth: drop the responses that have outlived every
	// TTL cvescan uses. Best-effort — a pruning hiccup never fails a run.
	if n := pruneCache(); n > 0 && opts.Verbose {
		fmt.Fprintf(stderr, "cache: pruned %d stale response(s)\n", n)
	}

	// Resolve the "last" shorthands of --load and --diff before the run:
	// the current scan joins the history only once it has finished, so
	// both must resolve against the history as it stood before this run.
	store := newHistoryStore()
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
	if opts.Diff != "" && !opts.JSONOut && !opts.SARIFOut && !opts.NoTUI && (opts.TUI || stdoutIsTerminal()) {
		fmt.Fprintln(stderr, "note: --diff reports headlessly; the TUI is skipped")
	}

	if scan.UseTUI(opts, stdoutIsTerminal()) {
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
			saveHistory(result, store, noHistory, opts.Verbose, stderr)
		}
		return failOnExit(result, opts.FailOn)
	}

	if opts.Load != "" {
		result, err := report.Load(opts.Load)
		if err != nil {
			return err
		}
		applyLoadedAcks(result, stderr)
		if err := attachDiff(result, opts); err != nil {
			return err
		}
		if err := writeResult(result, opts, stdout); err != nil {
			return err
		}
		return failOnExit(result, opts.FailOn)
	}

	spin := ui.NewSpinner(!opts.Verbose)
	defer spin.Stop()

	result, err := executeScan(ctx, opts, scan.HeadlessEmitter(spin, opts))
	if err != nil {
		return err
	}
	// File the result in the history before anything that can fail (the
	// --diff baseline load, the output write): the scan succeeded, and
	// its result should not be lost because of what comes after.
	saveHistory(result, store, noHistory, opts.Verbose, stderr)
	if err := attachDiff(result, opts); err != nil {
		return err
	}
	if err := writeResult(result, opts, stdout); err != nil {
		return err
	}
	return failOnExit(result, opts.FailOn)
}

// completionRun prints the shell completion script for the named shell. An
// unknown shell is the run's error: the shells with a script are bash, zsh,
// and fish.
func completionRun(shell string, stdout, stderr io.Writer) int {
	script, ok := completion.Script(shell)
	if !ok {
		fmt.Fprintf(stderr, "cvescan: unknown shell %q for --completion: want bash, zsh, or fish\n", shell)
		return 1
	}
	fmt.Fprint(stdout, script)
	return 0
}

// cleanCacheRun removes every regenerable cache and reports what was
// reclaimed. It is the --clean-cache maintenance operation: it never scans,
// and the scan history is kept.
func cleanCacheRun(stdout io.Writer) int {
	n := cleanCache()
	if n == 0 {
		fmt.Fprintln(stdout, "cvescan: the cache is empty — nothing to remove")
	} else {
		entr := "entries"
		if n == 1 {
			entr = "entry"
		}
		fmt.Fprintf(stdout, "cvescan: removed %d cache %s from %s\n", n, entr, cache.Dir())
	}
	return 0
}

// ackRun handles the acknowledgement-list operations — --ack, --unack,
// --list-acks, and --import-vex. Each acts on the list and exits; none of
// them scans. The operations are mutually exclusive, and the modifiers
// belong to --ack or --unack.
func ackRun(f *flags, stdout, stderr io.Writer) int {
	ops := 0
	for _, on := range []bool{f.ackCVE != "", f.unackCVE != "", f.listAcks, f.importVEX != ""} {
		if on {
			ops++
		}
	}
	if ops > 1 {
		fmt.Fprintln(stderr, "cvescan: choose one of --ack, --unack, --list-acks, or --import-vex, not more")
		return 1
	}
	if ops == 0 {
		fmt.Fprintln(stderr, "cvescan: --ack-app, --ack-reason, and --ack-expires need --ack or --unack")
		return 1
	}
	if f.importVEX != "" && (f.ackApp != "" || f.ackReason != "" || f.ackExpires != "") {
		fmt.Fprintln(stderr, "cvescan: --ack-app, --ack-reason, and --ack-expires belong to --ack and --unack, not --import-vex")
		return 1
	}
	switch {
	case f.listAcks:
		return listAcksRun(stdout, stderr)
	case f.ackCVE != "":
		return ackAddRun(f, stdout, stderr)
	case f.importVEX != "":
		return ackImportVEXRun(f, stdout, stderr)
	default:
		return ackRemoveRun(f, stdout, stderr)
	}
}

// ackAddRun writes one acknowledgement to the list: the CVE, its app scope
// (empty covers every app), the reason, and the optional expiry. The list
// validates the expiry before the write, so a malformed one is the run's
// error.
func ackAddRun(f *flags, stdout, stderr io.Writer) int {
	e := ack.Entry{
		CVE:     f.ackCVE,
		App:     f.ackApp,
		Reason:  f.ackReason,
		Expires: f.ackExpires,
	}
	if _, err := ack.Add(e); err != nil {
		fmt.Fprintln(stderr, "cvescan:", err)
		return 1
	}
	scope := "every app"
	if app := strings.TrimSpace(f.ackApp); app != "" {
		scope = app
	}
	fmt.Fprintf(stdout, "cvescan: acknowledged %s for %s\n", strings.TrimSpace(f.ackCVE), scope)
	return 0
}

// ackRemoveRun drops a CVE's acknowledgements: every entry when no app is
// named, the entries suppressing that app's findings — its own and any
// written for every app — when one is. Removing nothing is not an error:
// the run says so and exits 0.
func ackRemoveRun(f *flags, stdout, stderr io.Writer) int {
	cve := strings.TrimSpace(f.unackCVE)
	app := strings.TrimSpace(f.ackApp)
	var (
		removed bool
		err     error
	)
	if app != "" {
		_, removed, err = ack.Remove(cve, app)
	} else {
		_, removed, err = ack.RemoveCVE(cve)
	}
	if err != nil {
		fmt.Fprintln(stderr, "cvescan:", err)
		return 1
	}
	if !removed {
		fmt.Fprintf(stdout, "cvescan: no acknowledgement found for %s\n", cve)
		return 0
	}
	if app != "" {
		fmt.Fprintf(stdout, "cvescan: removed the acknowledgement of %s for %s\n", cve, app)
	} else {
		fmt.Fprintf(stdout, "cvescan: removed the acknowledgements of %s\n", cve)
	}
	return 0
}

// ackImportVEXRun imports an OpenVEX document: every not_affected
// statement becomes an acknowledgement for the app its product names, and
// the run exits. Statements with any other status are not adjudications
// and are skipped, so the import round-trips the --vex export: exported
// not_affected statements come back as acks.
func ackImportVEXRun(f *flags, stdout, stderr io.Writer) int {
	statements, err := report.ReadVEXFile(f.importVEX)
	if err != nil {
		fmt.Fprintln(stderr, "cvescan:", err)
		return 1
	}
	imported := 0
	for _, s := range statements {
		if s.Status != "not_affected" {
			continue
		}
		reason := s.ActionStatement
		if reason == "" {
			reason = "imported from VEX"
		}
		for _, product := range s.Products {
			app := report.VEXApp(product)
			if app == "" {
				continue
			}
			if _, err := ack.Add(ack.Entry{CVE: s.CVEID, App: app, Reason: reason}); err != nil {
				fmt.Fprintln(stderr, "cvescan:", err)
				return 1
			}
			imported++
		}
	}
	if imported == 0 {
		fmt.Fprintf(stdout, "cvescan: no not_affected statements to import from %s\n", f.importVEX)
		return 0
	}
	fmt.Fprintf(stdout, "cvescan: imported %d acknowledgements from %s\n", imported, f.importVEX)
	return 0
}

// listAcksRun prints the acknowledgement list: the file's location and one
// line per entry, expired ones marked. An empty or missing list is not an
// error: the run says so.
func listAcksRun(stdout, stderr io.Writer) int {
	entries, err := ack.Load()
	if err != nil {
		fmt.Fprintln(stderr, "cvescan:", err)
		return 1
	}
	path, err := ack.DefaultPath()
	if err != nil {
		fmt.Fprintln(stderr, "cvescan:", err)
		return 1
	}
	if len(entries) == 0 {
		fmt.Fprintf(stdout, "cvescan: the acknowledgement list is empty (%s)\n", path)
		return 0
	}
	noun := "acknowledgements"
	if len(entries) == 1 {
		noun = "acknowledgement"
	}
	fmt.Fprintf(stdout, "cvescan: %d %s in %s\n\n", len(entries), noun, path)
	fmt.Fprintf(stdout, "  %-16s  %-20s  %s\n", "CVE", "APP", "REASON")
	now := time.Now()
	for _, e := range entries {
		scope := "every app"
		if app := strings.TrimSpace(e.App); app != "" {
			scope = app
		}
		reason := strings.TrimSpace(e.Reason)
		if reason == "" {
			reason = "no reason given"
		}
		if exp := strings.TrimSpace(e.Expires); exp != "" {
			reason += "  (expires " + exp
			if e.IsExpired(now) {
				reason += " — expired"
			}
			reason += ")"
		}
		fmt.Fprintf(stdout, "  %-16s  %-20s  %s\n", e.CVE, scope, reason)
	}
	return 0
}

// repoPaths collects the repeatable --repo flag: every occurrence appends a
// repository path.
type repoPaths []string

func (r *repoPaths) String() string {
	return strings.Join(*r, string(os.PathListSeparator))
}

func (r *repoPaths) Set(v string) error {
	if strings.TrimSpace(v) == "" {
		return errors.New("empty repository path")
	}
	*r = append(*r, v)
	return nil
}

// validateOptions rejects option combinations and values the run cannot
// honor: an unknown --fail-on band, --json with --sarif, --vex combined with
// another output format, an --sbom combined with another output or a
// saved-result replay, an unknown SBOM format, a negative --workers, a
// --repo combined with --sbom, --fix, or --load, and an --image combined
// with --repo, --sbom, --fix, or --load.
func validateOptions(opts scan.Options) error {
	if err := validateFailOn(opts.FailOn); err != nil {
		return err
	}
	if opts.JSONOut && opts.SARIFOut {
		return errors.New("choose one of --json or --sarif, not both")
	}
	if opts.Fix && (opts.JSONOut || opts.SARIFOut || opts.SBOM != "" || opts.Diff != "") {
		return errors.New("choose one of --fix, --json, --sarif, --sbom, or --diff, not more")
	}
	if opts.VEX && (opts.JSONOut || opts.SARIFOut || opts.Fix || opts.SBOM != "") {
		return errors.New("choose one of --vex, --json, --sarif, --fix, or --sbom, not more")
	}
	if len(opts.Repo) > 0 {
		if opts.SBOM != "" {
			return errors.New("--repo scans repositories; it cannot be combined with --sbom, which exports the installed-software inventory")
		}
		if opts.Fix {
			return errors.New("--repo scans repositories; it cannot be combined with --fix: upgrade commands are for installed software, not for pinned dependencies")
		}
		if opts.Load != "" {
			return errors.New("--repo scans repositories; it cannot be combined with --load, which replays a saved result")
		}
	}
	if opts.Image != "" {
		if len(opts.Repo) > 0 {
			return errors.New("--image scans a container image; it cannot be combined with --repo, which scans repositories")
		}
		if opts.SBOM != "" {
			return errors.New("--image scans a container image; it cannot be combined with --sbom, which exports the installed-software inventory")
		}
		if opts.Fix {
			return errors.New("--image scans a container image; it cannot be combined with --fix: upgrade commands are for installed software, not for image packages")
		}
		if opts.Load != "" {
			return errors.New("--image scans a container image; it cannot be combined with --load, which replays a saved result")
		}
	}
	if opts.SBOM != "" {
		if err := validateSBOM(opts); err != nil {
			return err
		}
	}
	if opts.Workers < 0 {
		return fmt.Errorf("invalid --workers %d: want a positive number", opts.Workers)
	}
	return nil
}

// validateSBOM rejects an --sbom run combined with another output format or a
// saved-result replay, and an unknown SBOM format. The SBOM export describes
// the inventory on this machine, so it has no meaning alongside --json,
// --sarif, --load, or --diff.
func validateSBOM(opts scan.Options) error {
	if opts.JSONOut || opts.SARIFOut {
		return errors.New("choose one of --sbom, --json, or --sarif, not both")
	}
	if opts.Load != "" || opts.Diff != "" {
		return errors.New("--sbom exports the installed-software inventory; it cannot be combined with --load or --diff")
	}
	switch opts.SBOM {
	case "spdx", "cyclonedx":
		return nil
	}
	return fmt.Errorf("invalid --sbom %q: want spdx or cyclonedx", opts.SBOM)
}

// saveHistory records a finished scan in the scan history. It is
// best-effort: a failure is a warning on stderr, never a failed run — the
// result is in hand, and reporting it matters more than filing a copy.
func saveHistory(result *report.Result, store *history.Store, noHistory, verbose bool, stderr io.Writer) {
	if noHistory || result == nil {
		return
	}
	path, err := store.Save(result)
	if err != nil {
		fmt.Fprintln(stderr, "cvescan: warning: could not save the scan history:", err)
		return
	}
	if verbose {
		fmt.Fprintln(stderr, "history: saved", path)
	}
}

// writeResult prints the result in the format the flags ask for: SARIF
// (--sarif), JSON (--json), the upgrade commands (--fix), the OpenVEX
// document (--vex), or the plain table.
func writeResult(result *report.Result, opts scan.Options, w io.Writer) error {
	switch {
	case opts.SARIFOut:
		return report.WriteSARIF(w, result)
	case opts.JSONOut:
		return report.WriteJSON(w, result, opts.Verbose)
	case opts.Fix:
		return remediate.WriteFix(w, result)
	case opts.VEX:
		return report.WriteVEX(w, result)
	default:
		report.WriteTable(w, result, opts.Verbose)
		return nil
	}
}

// writeSBOM enumerates the installed software and writes it as an SBOM in the
// format --sbom names. It is the --sbom export path: no CVE scan, no history,
// no NVD. A failed enumeration is the run's error.
func writeSBOM(ctx context.Context, opts scan.Options, w io.Writer) error {
	bundle := listBundle(ctx)
	if bundle.Err != nil {
		return bundle.Err
	}
	switch opts.SBOM {
	case "spdx":
		return sbom.WriteSPDX(w, bundle)
	case "cyclonedx":
		return sbom.WriteCycloneDX(w, bundle)
	}
	// Unreachable: validateOptions rejected an unknown format already.
	return fmt.Errorf("invalid --sbom %q", opts.SBOM)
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
// --fail-on severity band. Acknowledged findings never fail the gate: they
// are decided. A threshold hit is wrapped in errFailOnThreshold so main can
// exit distinctly from a failed run.
func failOnExit(result *report.Result, band string) error {
	if band == "" || result == nil {
		return nil
	}
	hits := 0
	for _, f := range result.Findings {
		if f.Acknowledged {
			continue
		}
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

// applyLoadedAcks re-derives the acknowledgement flags of a loaded result
// from the current acknowledgement list, so a replayed result reports the
// decisions as they stand now rather than as they stood when it was saved.
// A list that cannot be read is a warning, not a failed run: the result
// keeps the flags it was saved with.
func applyLoadedAcks(result *report.Result, stderr io.Writer) {
	if result == nil {
		return
	}
	entries, err := loadAcks()
	if err != nil {
		fmt.Fprintln(stderr, "cvescan: warning: the acknowledgement list could not be read:", err)
		return
	}
	report.MarkAcknowledged(result.Findings, entries)
	result.Summarize()
}
