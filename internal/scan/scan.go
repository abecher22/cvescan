// Package scan orchestrates inventory, NVD lookups, OSV.dev lookups for
// language packages, and version matching.
package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/abecher22/cvescan/internal/ack"
	"github.com/abecher22/cvescan/internal/cache"
	"github.com/abecher22/cvescan/internal/distro"
	"github.com/abecher22/cvescan/internal/extensions"
	"github.com/abecher22/cvescan/internal/identity"
	"github.com/abecher22/cvescan/internal/intel"
	"github.com/abecher22/cvescan/internal/inventory"
	"github.com/abecher22/cvescan/internal/match"
	"github.com/abecher22/cvescan/internal/nvd"
	"github.com/abecher22/cvescan/internal/osv"
	"github.com/abecher22/cvescan/internal/repo"
	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/ui"
)

// Options holds CLI / scan configuration.
type Options struct {
	JSONOut      bool
	SARIFOut     bool
	Refresh      bool
	All          bool
	NoOS         bool
	NoExtensions bool
	TUI          bool
	NoTUI        bool

	// Resume resumes a prior interrupted scan from its checkpoint when the
	// checkpoint targets the same OS and release. It is ignored when no
	// usable checkpoint exists, so a fresh run is unaffected.
	Resume bool

	// SBOM names the SBOM format to export (--sbom spdx, --sbom cyclonedx).
	// It is an export mode, not a scan: the run enumerates the inventory and
	// writes the document instead of scanning for CVEs.
	SBOM string

	// Fix is the --fix mode: the run prints the upgrade commands for the
	// findings instead of the normal report. It is headless, like the other
	// output modes, and never executes anything.
	Fix bool

	// VEX is the --vex mode: the run writes the findings as an OpenVEX
	// document instead of the normal report. Like the other output modes it
	// is headless, and unlike --sbom it is a scan-result format, so it works
	// on a fresh scan and on a --load replay alike.
	VEX bool

	Load       string
	AppsFilter string
	FailOn     string
	// Diff names a saved --json result to compare this run against; the
	// comparison is headless (the TUI does not open for a diff run).
	Diff    string
	APIKey  string
	Timeout time.Duration
	// Workers is the size of the target worker pool. Zero (the default) lets
	// poolSize pick it from the NVD rate limit actually in effect; a positive
	// value overrides that.
	Workers int
	Verbose bool
	// Inventory is a pre-enumerated picture of installed software (the TUI
	// shares one startup pass between the scan and the software screen).
	// When nil, Execute enumerates the inventory itself.
	Inventory *inventory.Bundle

	// Repo names the repository paths to scan for pinned dependencies
	// (--repo). It is a scan mode like --sbom: the run discovers dependencies
	// from lock and manifest files instead of the installed inventory. It is
	// mutually exclusive with the inventory-based modes.
	Repo []string

	// Prod skips development dependencies when scanning repositories
	// (--prod). It is ignored outside --repo mode.
	Prod bool

	// Image names a container image to scan instead of this machine
	// (--image): the run pulls the image from its registry without a
	// container runtime, inventories its package database, and checks the
	// image's packages the way it checks the machine's — distro packages
	// against OSV.dev's backported-fix data, everything else against the
	// NVD CPE dictionary. Findings are reported per-image.
	Image string
}

// Target is one thing to scan: an application, the OS, or an extension.
type Target struct {
	Name    string
	Version string
	// Path is the app bundle location, used for the developer cross-check.
	Path string
	// Source names the inventory the target came from — the package or
	// formula manager that installed it ("homebrew", "dpkg", "pip", …). It
	// is "" for the built-in OS target and browser extensions, which have no
	// manager to upgrade through. Remediation turns it into the exact
	// upgrade command.
	Source string
	// AppleApp marks Apple system applications. They may only match
	// Apple-vendor CPEs; a non-Apple match is a name collision.
	AppleApp bool
	// Extension marks browser extensions.
	Extension bool
	// Ecosystem names the OSV package ecosystem the target belongs to
	// ("PyPI", "npm", …) when it is a language package; empty targets are
	// scanned through the NVD CPE dictionary instead.
	Ecosystem string
	// QueryName is the name CPE resolution searches for when it differs
	// from the display name: Homebrew's versioned formulae ("openssl@3")
	// resolve as their upstream product ("openssl").
	QueryName string
	// Part/Vendor/Product are preset for the built-in macOS target; apps
	// get theirs resolved through the CPE dictionary at scan time.
	Part    string
	Vendor  string
	Product string

	// DistroEcosystem is the OSV.dev ecosystem the target's distribution
	// publishes its security data under ("Ubuntu:24.04", "Debian:12"). When
	// set, the target is a distro package scanned against the distro's own
	// vulnerability data — which records backported fixes — instead of the
	// NVD CPE dictionary. It is set only for distro packages on a
	// distribution OSV covers; those keep an empty Ecosystem and the NVD
	// path is skipped for them.
	DistroEcosystem string
	// SourceName is the source package the OSV distro record is keyed on
	// (e.g. "curl" for the binary "libcurl4"). Empty falls back to Name.
	SourceName string
	// PackageVersion is the version the distro security data is written
	// against (epoch and distro revision included).
	PackageVersion string
}

type outcome struct {
	findings []report.Finding
	skipped  bool
	cpeTitle string
}

// checkpointKey is the cache entry holding the scan checkpoint, and
// checkpointTTL is how long a checkpoint stays usable across runs.
const (
	checkpointKey = "scan-checkpoint.json"
	checkpointTTL = 24 * time.Hour
)

// Checkpoint is the on-disk record of a partially completed scan: which OS
// release the targets were built for, and the completed targets keyed by
// target key. A resumed run replays the completed targets and rescans the
// targets that never finished.
type Checkpoint struct {
	OS      string                      `json:"os"`
	Release string                      `json:"release"`
	Targets map[string]checkpointTarget `json:"targets"`
}

// checkpointTarget is the completed outcome of one target: its findings,
// whether it was skipped, and the CPE title a CPE hit carries. All three are
// needed to replay the target exactly as the interrupted run would have.
type checkpointTarget struct {
	Findings []report.Finding `json:"findings"`
	Skipped  bool             `json:"skipped"`
	CPETitle string           `json:"cpeTitle,omitempty"`
}

// checkpointCache is the disk cache the checkpoint is stored under. It is
// built lazily so merely importing the package never touches the disk.
var checkpointCache = sync.OnceValue(func() *cache.Cache {
	return cache.New()
})

// targetKey is the checkpoint key for a target: every field that decides the
// queries it runs, so a resumed run rebuilds the same targets and matches the
// same entries.
func targetKey(t Target) string {
	return strings.Join([]string{
		t.Name, t.Version, t.Path, strconv.FormatBool(t.AppleApp),
		strconv.FormatBool(t.Extension), t.Ecosystem, t.QueryName,
		t.Part, t.Vendor, t.Product, t.DistroEcosystem, t.SourceName,
		t.PackageVersion,
	}, "|")
}

// loadCheckpoint reads the saved checkpoint if one exists and is not stale.
func loadCheckpoint() *Checkpoint {
	data, ok := checkpointCache().Get(checkpointKey, checkpointTTL)
	if !ok {
		return nil
	}
	var cp Checkpoint
	if err := json.Unmarshal(data, &cp); err != nil {
		return nil
	}
	if cp.Targets == nil {
		cp.Targets = map[string]checkpointTarget{}
	}
	return &cp
}

// saveCheckpoint writes the checkpoint for the current scan state. It is
// best-effort: a write that fails leaves the previous checkpoint in place.
func saveCheckpoint(cp *Checkpoint) {
	data, err := json.Marshal(cp)
	if err != nil {
		return
	}
	checkpointCache().Set(checkpointKey, data)
}

// clearCheckpoint removes any saved checkpoint.
func clearCheckpoint() {
	checkpointCache().Delete(checkpointKey)
}

// HasCheckpoint reports whether a usable checkpoint exists. The TUI uses it
// to offer resuming an interrupted scan.
func HasCheckpoint() bool {
	_, ok := checkpointCache().Get(checkpointKey, checkpointTTL)
	return ok
}

// pendingTargets filters out the targets the checkpoint already completed,
// leaving only the ones a resumed run must scan again. With no checkpoint it
// returns the targets unchanged.
func pendingTargets(targets []Target, cp *Checkpoint) []Target {
	if cp == nil || len(cp.Targets) == 0 {
		return targets
	}
	pending := make([]Target, 0, len(targets))
	for _, t := range targets {
		if _, done := cp.Targets[targetKey(t)]; !done {
			pending = append(pending, t)
		}
	}
	return pending
}

// replayCheckpoint replays the targets the checkpoint completed: it emits the
// same start/done events the interrupted run emitted for them and appends
// their outcomes to the result, so the resumed run reports a complete
// picture. It runs before the pools start, so the progress counters need no
// locking. Checkpoint entries with no matching target — the inventory changed
// since the interrupt — are simply not replayed.
func replayCheckpoint(cp *Checkpoint, nvdTargets, osvTargets []Target, result *report.Result, emit func(Event), prog *scanProgress) {
	matched := 0
	for _, group := range [][]Target{nvdTargets, osvTargets} {
		for _, t := range group {
			if _, ok := cp.Targets[targetKey(t)]; ok {
				matched++
			}
		}
	}
	emit(Event{Kind: EvNote, Text: fmt.Sprintf("note: resuming from checkpoint — %d of %d targets already scanned", matched, prog.total)})
	for _, group := range [][]Target{nvdTargets, osvTargets} {
		for _, t := range group {
			ct, ok := cp.Targets[targetKey(t)]
			if !ok {
				continue
			}
			prog.started++
			prog.finished++
			emit(Event{Kind: EvTargetStart, Current: prog.started, Total: prog.total, Name: t.Name})
			if ct.Skipped {
				result.Skipped = append(result.Skipped, t.Name)
				emit(Event{Kind: EvTargetDone, Current: prog.started, Total: prog.total,
					Name: t.Name, Version: t.Version, Extension: t.Extension, Skipped: true})
			} else {
				result.Findings = append(result.Findings, ct.Findings...)
				emit(Event{Kind: EvTargetDone, Current: prog.started, Total: prog.total,
					Name: t.Name, Version: t.Version, Extension: t.Extension,
					Findings: ct.Findings, CPETitle: ct.CPETitle})
			}
		}
	}
}

// prepareCheckpoint wires the checkpoint into a scan: it creates the
// progress value, attaches a fresh checkpoint when the run may record one,
// and — with --resume — replays a usable checkpoint and narrows the targets
// to the ones that never finished. It returns the progress value and the
// targets the pools must scan. A run with a supplied inventory (the TUI
// sharing its startup pass, --load bundles) records and resumes nothing.
func prepareCheckpoint(opts Options, osVersion string, nvdTargets, osvTargets []Target, result *report.Result, emit func(Event)) (*scanProgress, []Target, []Target) {
	prog := &scanProgress{total: len(nvdTargets) + len(osvTargets)}
	if opts.Inventory != nil {
		return prog, nvdTargets, osvTargets
	}
	prog.cp = &Checkpoint{OS: runtime.GOOS, Release: osVersion, Targets: map[string]checkpointTarget{}}
	if !opts.Resume {
		return prog, nvdTargets, osvTargets
	}
	cp := loadCheckpoint()
	if cp == nil {
		emit(Event{Kind: EvNote, Text: "note: --resume found no usable checkpoint (none, or older than 24h); scanning from scratch"})
		return prog, nvdTargets, osvTargets
	}
	if cp.OS != runtime.GOOS || cp.Release != osVersion {
		emit(Event{Kind: EvNote, Text: fmt.Sprintf(
			"note: checkpoint is for %s %s, this run is %s %s; rescanning from scratch",
			cp.OS, cp.Release, runtime.GOOS, osVersion)})
		return prog, nvdTargets, osvTargets
	}
	prog.cp = cp
	replayCheckpoint(cp, nvdTargets, osvTargets, result, emit, prog)
	return prog, pendingTargets(nvdTargets, cp), pendingTargets(osvTargets, cp)
}

// EventKind discriminates the progress messages Execute emits.
type EventKind int

const (
	EvPhase       EventKind = iota // a phase is beginning
	EvNote                         // informational note
	EvTargetStart                  // a target is about to be scanned
	EvTargetDone                   // a target finished
	EvDone                         // the whole scan finished; Result is set
	EvError                        // the scan failed
)

// Event is one progress message of a scan. The headless path renders
// events exactly as the CLI always has; the TUI consumes them while it runs.
type Event struct {
	Kind EventKind
	// Text is the phase/note text. Plain is the line printed when no
	// spinner renders ("" prints nothing).
	Text  string
	Plain string

	// EvTargetStart / EvTargetDone
	Current   int
	Total     int
	Name      string
	Version   string
	Extension bool
	Findings  []report.Finding
	Skipped   bool
	CPETitle  string
	Err       error

	// EvDone
	Result *report.Result
}

// UseTUI reports whether the interactive TUI should open: by default on a
// terminal, unless --json, --sarif, --sbom, --fix, --vex, --no-tui, or --diff
// was given. --tui forces it. A diff run is always headless: the comparison
// is a report, not a session. An SBOM run is headless too: it exports a
// document. A --fix run is headless: it prints commands, not a session. A
// --vex run is headless: it exports an OpenVEX document. A --repo run is
// headless as well: its software screen would show the installed inventory,
// which a repository scan does not read. A --image run is headless for the
// same reason: its software screen would show the machine, not the image.
func UseTUI(opts Options, stdoutTTY bool) bool {
	return len(opts.Repo) == 0 && opts.Image == "" && !opts.JSONOut && !opts.SARIFOut && opts.SBOM == "" && !opts.Fix && !opts.VEX && !opts.NoTUI && opts.Diff == "" && (opts.TUI || stdoutTTY)
}

// Execute performs the full scan, reporting progress through emit (a nil
// emit discards it). The returned result is sorted and summarized. A --repo
// run performs the repository scan instead: it discovers dependencies pinned
// in repository lock and manifest files and checks them against OSV.dev. An
// --image run performs the image scan instead: it pulls the named container
// image and checks the packages its package database records.
func Execute(ctx context.Context, opts Options, emit func(Event)) (*report.Result, error) {
	if emit == nil {
		emit = func(Event) {}
	}

	if len(opts.Repo) > 0 {
		return executeRepoScan(ctx, opts, emit)
	}
	if opts.Image != "" {
		return executeImageScan(ctx, opts, emit)
	}

	apps, exts, err := enumerateInventory(ctx, opts, emit)
	if err != nil {
		return nil, err
	}

	osVersion, err := inventory.OSVersion(ctx)
	if err != nil {
		return nil, err
	}

	targets, appCount := buildTargets(ctx, apps, osVersion, opts, emit)
	if appCount == 0 && !opts.NoOS {
		emit(Event{Kind: EvNote, Text: "note: no applications matched the --apps filter"})
	}

	var extTargets []Target
	if !opts.NoExtensions {
		targets, extTargets = addExtensionTargets(opts, apps, exts, targets, emit)
	}

	// Language packages and distro packages are checked against OSV.dev —
	// the ecosystem and distro data source — instead of the NVD CPE
	// dictionary, which has almost no CPEs for language packages and cannot
	// see a distro's backported fixes. Everything else keeps the NVD path.
	var nvdTargets, osvTargets []Target
	for _, t := range targets {
		if t.Ecosystem != "" || t.DistroEcosystem != "" {
			osvTargets = append(osvTargets, t)
		} else {
			nvdTargets = append(nvdTargets, t)
		}
	}

	client := nvd.NewClient(opts.APIKey, opts.Refresh, opts.Timeout)
	nvdKeyNote(opts, nvdTargets, emit)

	result := &report.Result{
		SchemaVersion:     report.SchemaVersion,
		ScanTime:          time.Now().UTC(),
		OSVersion:         osVersion,
		AppsScanned:       appCount,
		ExtensionsScanned: len(extTargets),
	}

	prog, nvdTargets, osvTargets := prepareCheckpoint(opts, osVersion, nvdTargets, osvTargets, result, emit)

	// The two passes hit different APIs with independent rate limiters, so
	// they run concurrently.
	runPasses(ctx, nvdTargets, osvTargets, client, opts, result, emit, prog)

	// A fully successful run has nothing left to resume; an interrupted or
	// errored one keeps the checkpoint so --resume can pick it up.
	if prog.cp != nil && ctx.Err() == nil {
		clearCheckpoint()
	}

	return finishResult(ctx, result, opts, emit)
}

// nvdKeyNote reports, when an NVD pass will run without an API key, that the
// public API is rate-limited and how to lift it.
func nvdKeyNote(opts Options, nvdTargets []Target, emit func(Event)) {
	if opts.APIKey == "" && len(nvdTargets) > 0 {
		cacheDir, err := os.UserCacheDir()
		if err != nil {
			cacheDir = os.TempDir()
		}
		emit(Event{Kind: EvNote, Text: "note: no NVD API key set — the public API allows 5 requests per 30s,\n" +
			"      so a full scan is slow on first run. Set NVD_API_KEY (free at\n" +
			"      https://nvd.nist.gov/developers/request-an-api-key) for ~10x speed.\n" +
			"      Results are cached in " + filepath.Join(cacheDir, "cvescan") + " for future runs."})
	}
}

// finishResult post-processes a completed scan: exploit intelligence,
// acknowledgements, deterministic ordering, the summary, and the EvDone
// event. Every scan mode — the host scan, the --repo scan, the --image scan
// — ends in it.
func finishResult(ctx context.Context, result *report.Result, opts Options, emit func(Event)) (*report.Result, error) {
	// Exploit intelligence: KEV membership and EPSS scores ride along on
	// the findings. Best-effort — a source that cannot be reached leaves
	// the findings unannotated.
	if len(result.Findings) > 0 && ctx.Err() == nil {
		enrichExploits(ctx, result, opts, emit)
	}

	// Acknowledgements: findings the user has acknowledged on this machine
	// are marked and drop out of the risk score, the summary, and the
	// --fail-on gate.
	applyAcknowledgements(result, emit)

	// The pool finishes targets in completion order; sorting the skipped
	// names keeps --json and verbose output deterministic run to run.
	sort.SliceStable(result.Skipped, func(i, j int) bool {
		return strings.ToLower(result.Skipped[i]) < strings.ToLower(result.Skipped[j])
	})
	sort.SliceStable(result.Errors, func(i, j int) bool {
		return strings.ToLower(result.Errors[i].App) < strings.ToLower(result.Errors[j].App)
	})

	report.SortFindings(result.Findings)
	result.Summarize()
	emit(Event{Kind: EvDone, Result: result})
	return result, nil
}

// addExtensionTargets converts browser extensions into scan targets and
// appends them to targets. An extension whose name matches an installed
// app is not scanned — its NVD CPE would be ambiguous. It returns the
// extended targets and the extension targets themselves, whose count feeds
// ExtensionsScanned.
func addExtensionTargets(opts Options, apps []inventory.App, exts []extensions.Extension, targets []Target, emit func(Event)) ([]Target, []Target) {
	if opts.Inventory == nil {
		emit(Event{Kind: EvPhase, Text: "Enumerating browser extensions…"})
		exts = extensions.List()
	}
	if len(exts) == 0 {
		return targets, nil
	}
	appNames := make(map[string]bool, len(apps))
	for _, a := range apps {
		appNames[strings.ToLower(strings.TrimSpace(a.Name))] = true
	}
	extTargets, extCollided := BuildExtensionTargets(exts, appNames)
	emit(Event{Kind: EvNote, Text: fmt.Sprintf("note: found %d browser extension(s)%s", len(exts), extensionBreakdown(exts))})
	if len(extCollided) > 0 {
		emit(Event{Kind: EvNote, Text: fmt.Sprintf("note: %d extension(s) not scanned — their name matches an installed app, so the NVD CPE would be ambiguous", len(extCollided))})
		if opts.Verbose {
			for _, e := range extCollided {
				emit(Event{Kind: EvNote, Text: fmt.Sprintf("  - %s (%s %s)", e.Name, e.Browser, e.Version)})
			}
		}
	}
	return append(targets, extTargets...), extTargets
}

// enumerateInventory builds the application inventory and the browser
// extensions: the caller's pre-enumerated bundle when it has one, else a
// full pass — the distro/system enumeration, then the disk bundles,
// Homebrew formulae, and language packages that fill its gaps. Only a
// failed application enumeration is an error; the gap-fillers are
// best-effort and report through emit.
func enumerateInventory(ctx context.Context, opts Options, emit func(Event)) ([]inventory.App, []extensions.Extension, error) {
	if opts.Inventory != nil {
		// The caller enumerated the inventory already; reuse it.
		return opts.Inventory.Apps, opts.Inventory.Extensions, nil
	}

	emit(Event{Kind: EvPhase,
		Text:  "Enumerating installed applications…",
		Plain: enumerationHint(),
	})
	apps, err := inventory.ListApplications(ctx)
	if err != nil {
		return nil, nil, err
	}

	known := make(map[string]bool, len(apps))
	for _, a := range apps {
		known[strings.ToLower(a.Name)] = true
	}
	extra, err := inventory.DiskApplications(ctx, known)
	if err != nil {
		emit(Event{Kind: EvNote, Text: fmt.Sprintf("warning: disk enumeration failed: %v", err)})
	} else if len(extra) > 0 {
		if opts.Verbose {
			names := make([]string, len(extra))
			for i, a := range extra {
				names[i] = a.Name
			}
			emit(Event{Kind: EvNote, Text: fmt.Sprintf("note: added %d app(s) missing from system_profiler: %s", len(extra), strings.Join(names, ", "))})
		}
		apps = append(apps, extra...)
	}

	if brew := inventory.HomebrewApplications(ctx); len(brew) > 0 {
		apps = append(apps, brew...)
		if opts.Verbose {
			emit(Event{Kind: EvNote, Text: fmt.Sprintf("note: added %d Homebrew formula(s)", len(brew))})
		}
	}

	if lang := inventory.LanguagePackages(ctx); len(lang) > 0 {
		apps = append(apps, lang...)
		if opts.Verbose {
			emit(Event{Kind: EvNote, Text: fmt.Sprintf("note: added %d language package(s) (pip, npm, gem, cargo, go install)", len(lang))})
		}
	}
	return apps, nil, nil
}

// The worker pool is sized from the NVD rate limit actually in effect: the
// keyless API allows 5 requests per 30s, so a small pool keeps the pipeline
// full, while a keyed API allows ~10x that rate and rewards a fuller
// pipeline. The token-bucket limiter in the NVD client is what actually
// enforces the request rate, so the pool size is a throughput choice, not a
// correctness one — surplus workers simply wait for a token.
const (
	// defaultScanWorkers is the pool size without an API key and no override.
	defaultScanWorkers = 4
	// keyedScanWorkers is the pool size with an API key and no override.
	keyedScanWorkers = 16
	// maxScanWorkers caps an explicit --workers override.
	maxScanWorkers = 64
)

// poolSize reports how many workers the target pool should run. An explicit
// positive opts.Workers wins (capped at maxScanWorkers); otherwise the pool
// adapts to the NVD rate limit: a keyed API allows a fuller pipeline than the
// keyless one.
func poolSize(opts Options) int {
	if opts.Workers > 0 {
		return min(opts.Workers, maxScanWorkers)
	}
	if strings.TrimSpace(opts.APIKey) != "" {
		return keyedScanWorkers
	}
	return defaultScanWorkers
}

// scanProgress is the shared progress state of a scan's worker pools. The
// NVD and OSV pools run concurrently, so the mutex serializes their emit
// calls and result updates across pools, and the counters give one combined
// progress across them. noted records that the interrupted note has been
// emitted, so the two pools do not both report it.
type scanProgress struct {
	mu       sync.Mutex // serializes emit calls and result updates
	started  int        // targets picked up by workers
	finished int        // targets that ran to an outcome
	total    int        // targets across all pools
	noted    bool       // the interrupted note has been emitted

	cp         *Checkpoint // checkpoint being written into; nil disables checkpointing
	cpDirty    int         // completions recorded since the last save
	cpLastSave time.Time   // time of the last save
}

// recordCheckpoint stores a completed target in the checkpoint and saves it
// when enough completions have piled up — or enough time has passed since the
// last save — that writing after every target would dominate the scan. The
// caller holds prog.mu.
func (p *scanProgress) recordCheckpoint(t Target, ct checkpointTarget) {
	if p.cp == nil {
		return
	}
	p.cp.Targets[targetKey(t)] = ct
	p.cpDirty++
	now := time.Now()
	if p.cpDirty >= 8 || now.Sub(p.cpLastSave) >= 2*time.Second {
		p.cpLastSave = now
		p.cpDirty = 0
		saveCheckpoint(p.cp)
	}
}

// runPasses runs the NVD and OSV target pools concurrently. The two passes
// hit different APIs with independent rate limiters, so the OSV pass needs no
// token bucket and simply waits on nothing while the NVD pass is rate-limited.
// The caller supplies the shared progress value so it can pre-count replayed
// checkpoint entries and attach the checkpoint the pools write into.
func runPasses(ctx context.Context, nvdTargets, osvTargets []Target, client *nvd.Client, opts Options, result *report.Result, emit func(Event), prog *scanProgress) {
	var passes sync.WaitGroup
	passes.Add(1)
	go func() {
		defer passes.Done()
		runTargetPool(ctx, nvdTargets, client, opts, prog, result, emit)
	}()
	if len(osvTargets) > 0 {
		emit(Event{Kind: EvPhase,
			Text: fmt.Sprintf("Checking %d package(s) against OSV.dev…", len(osvTargets))})
		if opts.Verbose {
			emit(Event{Kind: EvNote, Text: "note: language and distro packages are checked against OSV.dev, not the NVD CPE dictionary"})
		}
		passes.Add(1)
		go func() {
			defer passes.Done()
			runOSVPass(ctx, osvTargets, osv.NewClient(opts.Refresh, opts.Timeout), opts, prog, result, emit)
		}()
	}
	passes.Wait()
}

// runTargetPool scans the NVD-path targets with the worker pool.
func runTargetPool(ctx context.Context, targets []Target, client *nvd.Client, opts Options, prog *scanProgress, result *report.Result, emit func(Event)) {
	runPool(ctx, targets, func(ctx context.Context, t Target) (outcome, error) {
		return scanTargetFn(ctx, client, t, opts.Verbose)
	}, poolSize(opts), prog, result, emit)
}

// runOSVPass checks the language-package targets against OSV.dev with the
// same worker pool. OSV's query API has no published rate limit, so the pool
// needs no limiter of its own.
func runOSVPass(ctx context.Context, targets []Target, client *osv.Client, opts Options, prog *scanProgress, result *report.Result, emit func(Event)) {
	runPool(ctx, targets, func(ctx context.Context, t Target) (outcome, error) {
		return osvTarget(ctx, client, t)
	}, poolSize(opts), prog, result, emit)
}

// runPool scans the targets with the given number of workers. Progress events
// are emitted as targets start and finish; emit calls and result updates are
// serialized through prog, so consumers see one event at a time even when
// several pools run concurrently. An interrupted scan reports what was
// scanned so far.
func runPool(ctx context.Context, targets []Target, scanFn func(ctx context.Context, t Target) (outcome, error), workers int, prog *scanProgress, result *report.Result, emit func(Event)) {
	if len(targets) == 0 {
		return
	}

	jobs := make(chan int)
	workers = min(max(workers, 1), len(targets))

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				t := targets[i]

				prog.mu.Lock()
				prog.started++
				current := prog.started
				emit(Event{Kind: EvTargetStart, Current: current, Total: prog.total, Name: t.Name})
				prog.mu.Unlock()

				outcome, err := scanFn(ctx, t)

				prog.mu.Lock()
				prog.finished++
				switch {
				case err != nil && ctx.Err() != nil:
					// Interrupted: the note below reports the partial
					// result; a canceled request is not an error worth
					// printing.
				case err != nil:
					// The target went unchecked: record it so the
					// result — JSON, SARIF, or table — says which
					// parts of the system were never scanned. It is
					// not checkpointed, so a resumed run retries it.
					result.Errors = append(result.Errors, report.TargetError{
						App:     t.Name,
						Version: t.Version,
						Error:   err.Error(),
					})
					emit(Event{Kind: EvTargetDone, Current: current, Total: prog.total,
						Name: t.Name, Version: t.Version, Err: err})
				case outcome.skipped:
					result.Skipped = append(result.Skipped, t.Name)
					prog.recordCheckpoint(t, checkpointTarget{Skipped: true})
					emit(Event{Kind: EvTargetDone, Current: current, Total: prog.total,
						Name: t.Name, Version: t.Version, Extension: t.Extension, Skipped: true})
				default:
					result.Findings = append(result.Findings, outcome.findings...)
					prog.recordCheckpoint(t, checkpointTarget{Findings: outcome.findings, CPETitle: outcome.cpeTitle})
					emit(Event{Kind: EvTargetDone, Current: current, Total: prog.total,
						Name: t.Name, Version: t.Version, Extension: t.Extension,
						Findings: outcome.findings, CPETitle: outcome.cpeTitle})
				}
				prog.mu.Unlock()
			}
		}()
	}

	go func() {
		defer close(jobs)
		for i := range targets {
			select {
			case jobs <- i:
			case <-ctx.Done():
				return
			}
		}
	}()
	wg.Wait()

	prog.mu.Lock()
	// Flush whatever completions piled up since the last throttled save, so
	// an interrupt right after the pool drains still resumes from here.
	if prog.cp != nil && prog.cpDirty > 0 {
		saveCheckpoint(prog.cp)
		prog.cpDirty = 0
	}
	interrupted := ctx.Err() != nil && prog.finished < prog.total && !prog.noted
	if interrupted {
		prog.noted = true
	}
	prog.mu.Unlock()
	if interrupted {
		emit(Event{Kind: EvNote, Text: "interrupted — reporting what was scanned so far"})
	}
}

// intelLookup is the exploit-intelligence step: it fetches the CISA KEV
// catalog and the EPSS scores of the named CVEs. It is a var so tests can
// stub it without touching the network.
var intelLookup = func(ctx context.Context, refresh bool, timeout time.Duration, cveIDs []string) intel.Lookup {
	return intel.NewClient(refresh, timeout).Lookup(ctx, cveIDs)
}

// enrichExploits annotates the findings with exploit intelligence: KEV
// membership and EPSS scores, one lookup for the whole result. It is
// best-effort — a source that fails is reported as a note and the findings
// keep whatever the other source answered.
func enrichExploits(ctx context.Context, result *report.Result, opts Options, emit func(Event)) {
	ids := make([]string, 0, len(result.Findings))
	seen := make(map[string]bool, len(result.Findings))
	for _, f := range result.Findings {
		// Only CVE IDs name catalog entries; an OSV record without a CVE
		// alias (a GHSA ID) has neither KEV membership nor an EPSS score.
		if strings.HasPrefix(f.CVEID, "CVE-") && !seen[f.CVEID] {
			seen[f.CVEID] = true
			ids = append(ids, f.CVEID)
		}
	}
	if len(ids) == 0 {
		return
	}

	emit(Event{Kind: EvPhase,
		Text: fmt.Sprintf("Checking exploit intelligence (CISA KEV · EPSS) for %d CVE(s)…", len(ids))})
	lookup := intelLookup(ctx, opts.Refresh, opts.Timeout, ids)
	if lookup.KEVErr != nil {
		emit(Event{Kind: EvNote, Text: fmt.Sprintf("warning: could not check the CISA KEV catalog: %v", lookup.KEVErr)})
	}
	if lookup.EPSSErr != nil {
		emit(Event{Kind: EvNote, Text: fmt.Sprintf("warning: could not fetch EPSS scores: %v", lookup.EPSSErr)})
	}

	kevCount := 0
	for i := range result.Findings {
		f := &result.Findings[i]
		e, ok := lookup.ByCVE[f.CVEID]
		if !ok {
			continue
		}
		f.InKEV = e.InKEV
		f.KEVDueDate = e.KEVDueDate
		f.EPSS = e.EPSS
		if e.InKEV {
			kevCount++
		}
	}
	if kevCount > 0 {
		emit(Event{Kind: EvNote, Text: fmt.Sprintf("note: %d finding(s) are in the CISA KEV catalog — known exploited in the wild", kevCount)})
	}
}

// loadAcks reads the acknowledgement list. It is a var so tests can stub it
// without touching the user's config directory.
var loadAcks = ack.Load

// applyAcknowledgements marks the findings the acknowledgement list covers
// and reports how many it suppressed. A list that cannot be read is a
// warning, not a failed run: the findings stand, unmarked.
func applyAcknowledgements(result *report.Result, emit func(Event)) {
	entries, err := loadAcks()
	if err != nil {
		emit(Event{Kind: EvNote, Text: fmt.Sprintf("warning: the acknowledgement list could not be read: %v", err)})
		return
	}
	if n := report.MarkAcknowledged(result.Findings, entries); n > 0 {
		emit(Event{Kind: EvNote, Text: fmt.Sprintf("note: %d finding(s) acknowledged — suppressed from the risk score and --fail-on", n)})
	}
}

// HeadlessEmitter renders scan events the way the CLI always has: spinner
// text on a terminal, plain progress lines when stderr is piped.
func HeadlessEmitter(spin *ui.Spinner, opts Options) func(Event) {
	return func(e Event) {
		switch e.Kind {
		case EvPhase:
			spin.Update(e.Text)
			if spin.Active() {
				spin.Start()
			} else if e.Plain != "" {
				fmt.Fprintln(os.Stderr, e.Plain)
			}
		case EvNote:
			spin.Line("%s", e.Text)
		case EvTargetStart:
			spin.Update(fmt.Sprintf("Scanning %d/%d — %s", e.Current, e.Total, e.Name))
		case EvTargetDone:
			kind := ""
			if e.Extension {
				kind = " (extension)"
			}
			if e.Err != nil {
				spin.Line("[%d/%d] %s %s — error: %v", e.Current, e.Total, e.Name, e.Version, e.Err)
				return
			}
			if e.Skipped {
				if opts.Verbose {
					spin.Line("[%d/%d] %s %s%s — no CPE match in NVD", e.Current, e.Total, e.Name, e.Version, kind)
				}
				return
			}
			status := "clean"
			if len(e.Findings) > 0 {
				status = fmt.Sprintf("%d finding(s)", len(e.Findings))
			}
			switch {
			case opts.Verbose && e.CPETitle != "":
				spin.Line("[%d/%d] %s %s%s (as %q) — %s", e.Current, e.Total, e.Name, e.Version, kind, e.CPETitle, status)
			case opts.Verbose:
				spin.Line("[%d/%d] %s %s%s — %s", e.Current, e.Total, e.Name, e.Version, kind, status)
			case !spin.Active():
				spin.Line("[%d/%d] %s %s — %s", e.Current, e.Total, e.Name, e.Version, status)
			}
		}
	}
}

// enumerationHint is the plain-text phase message for the inventory pass:
// system_profiler is the slow part on a Mac; the dpkg database is instant.
func enumerationHint() string {
	if runtime.GOOS == "darwin" {
		return "Enumerating installed applications (system_profiler, this can take a minute)…"
	}
	return "Enumerating installed applications…"
}

// kernelBuildNote is the note a distribution kernel's scan carries: NVD
// matches the kernel's upstream version, which cannot see the distribution's
// backported fixes, so kernel findings may overstate what the running kernel
// is vulnerable to. It is "" when the kernel carries no distribution suffix.
func kernelBuildNote(release, upstream string) string {
	if release == "" || release == upstream {
		return ""
	}
	return fmt.Sprintf("note: the kernel is a distribution build (%s); NVD matches its upstream version (%s), which cannot see backported fixes — the distribution's security tracker is authoritative for kernel CVEs", release, upstream)
}

// detectDistro reports the OSV.dev ecosystem the host's distribution
// publishes its security data under, or "" when the host is not Linux or the
// distribution is one OSV does not cover — distro packages keep the NVD path
// in that case. It is a var so tests can stub it.
var detectDistro = func() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	eco, _ := distro.Detect()
	return eco
}

func buildTargets(ctx context.Context, apps []inventory.App, osVersion string, opts Options, emit func(Event)) ([]Target, int) {
	var targets []Target
	if !opts.NoOS {
		switch runtime.GOOS {
		case "darwin":
			// The built-in OS target is the Mac itself.
			targets = append(targets, Target{
				Name:    "macOS",
				Version: osVersion,
				Part:    "o",
				Vendor:  "apple",
				Product: "macos",
			})
		case "linux":
			// Linux scans the running kernel; NVD writes kernel CVEs
			// against the upstream version.
			release, kv, err := inventory.KernelRelease(ctx)
			if err != nil {
				emit(Event{Kind: EvNote, Text: fmt.Sprintf("note: skipping the kernel target: %v", err)})
				break
			}
			targets = append(targets, Target{
				Name:    "Linux kernel",
				Version: kv,
				Part:    "o",
				Vendor:  "linux",
				Product: "linux_kernel",
			})
			if note := kernelBuildNote(release, kv); note != "" {
				emit(Event{Kind: EvNote, Text: note})
			}
		}
	}

	scanned := inventory.SelectScanTargets(apps, opts.All)
	if opts.AppsFilter != "" {
		names := make([]string, len(scanned))
		for i, a := range scanned {
			names[i] = a.Name
		}
		kept := filterNames(SplitTerms(opts.AppsFilter), names, "installed app", emit)
		if len(kept) < len(names) {
			ok := make(map[string]bool, len(kept))
			for _, n := range kept {
				ok[n] = true
			}
			var filtered []inventory.App
			for _, a := range scanned {
				if ok[a.Name] {
					filtered = append(filtered, a)
				}
			}
			scanned = filtered
		}
	}

	// Distro packages are scanned against the distro's own security data
	// (OSV) when the distribution is one OSV covers; the ecosystem is a
	// property of the system, so detect it once. Every other distribution —
	// and every non-Linux host — reports no ecosystem and keeps the NVD path.
	distroEco := detectDistro()

	for _, a := range scanned {
		appleApp := a.Source == "apple" || strings.HasPrefix(a.Path, "/System/")
		target := Target{
			Name:      a.Name,
			Version:   a.Version,
			Path:      a.Path,
			Source:    a.Source,
			AppleApp:  appleApp,
			Ecosystem: inventory.Ecosystem(a.Source),
		}
		if a.Source == "homebrew" {
			// "openssl@3" resolves as "openssl"; the installed version
			// disambiguates the product's version track.
			if name, _, ok := strings.Cut(a.Name, "@"); ok {
				target.QueryName = name
			}
		}
		// A distro package on a distribution OSV covers is scanned against
		// the distro's own security data instead of the NVD CPE dictionary,
		// which cannot see a distro's backported fixes.
		if a.Source == "dpkg" && distroEco != "" {
			target.DistroEcosystem = distroEco
			target.SourceName = a.SourceName
			target.PackageVersion = a.PackageVersion
		}
		targets = append(targets, target)
	}
	return targets, len(scanned)
}

// SplitTerms splits a comma-separated --apps filter into lowercased terms.
func SplitTerms(s string) []string {
	var terms []string
	for _, part := range strings.Split(s, ",") {
		if t := strings.ToLower(strings.TrimSpace(part)); t != "" {
			terms = append(terms, t)
		}
	}
	return terms
}

// filterNames keeps the names that contain at least one of the --apps terms
// (case-insensitively) and warns about the terms that matched nothing. noun
// is what the terms are matched against, for the warning — "installed app"
// on a host scan, "package in the image" on an --image scan.
func filterNames(terms []string, names []string, noun string, emit func(Event)) []string {
	var kept []string
	matched := make(map[string]bool)
	for _, name := range names {
		lname := strings.ToLower(name)
		for _, term := range terms {
			if strings.Contains(lname, term) {
				kept = append(kept, name)
				matched[term] = true
				break
			}
		}
	}
	for _, term := range terms {
		if !matched[term] {
			emit(Event{Kind: EvNote, Text: fmt.Sprintf("warning: --apps term %q matched no %s", term, noun)})
		}
	}
	return kept
}

// BuildExtensionTargets turns enumerated browser extensions into scan
// targets. Extensions whose name matches an installed application are
// excluded. The excluded ones are returned separately for reporting.
func BuildExtensionTargets(exts []extensions.Extension, appNames map[string]bool) (targets []Target, collided []extensions.Extension) {
	for _, e := range exts {
		if appNames[strings.ToLower(strings.TrimSpace(e.Name))] {
			collided = append(collided, e)
			continue
		}
		targets = append(targets, Target{
			Name:      e.Name,
			Version:   e.Version,
			Path:      e.Path,
			Extension: true,
		})
	}
	return targets, collided
}

func extensionBreakdown(exts []extensions.Extension) string {
	counts := make(map[string]int)
	var order []string
	for _, e := range exts {
		if counts[e.Browser] == 0 {
			order = append(order, e.Browser)
		}
		counts[e.Browser]++
	}
	parts := make([]string, 0, len(order))
	for _, b := range order {
		parts = append(parts, fmt.Sprintf("%s %d", b, counts[b]))
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// CPEAccepted reports whether a resolved CPE vendor is acceptable for a
// target. Apple system applications may only match Apple-vendor CPEs.
func CPEAccepted(appleApp bool, vendor string) bool {
	return !appleApp || strings.EqualFold(vendor, "apple")
}

// scanTargetFn is the per-target scan function. It is a var so tests can
// stub it without touching the NVD API.
var scanTargetFn = scanTarget

func scanTarget(ctx context.Context, client *nvd.Client, t Target, verbose bool) (outcome, error) {
	part, vendor, product := t.Part, t.Vendor, t.Product
	title := ""
	if part == "" {
		name := t.Name
		if t.QueryName != "" {
			name = t.QueryName
		}
		info, err := client.ResolveCPE(ctx, name, match.NormalizeVersion(t.Version))
		if err != nil {
			return outcome{}, err
		}
		if info == nil {
			return outcome{skipped: true}, nil
		}
		if !CPEAccepted(t.AppleApp, info.Vendor) {
			return outcome{skipped: true}, nil
		}
		if t.Extension && nvd.TitleMatchScore(strings.ToLower(info.Title), strings.ToLower(t.Name)) < 4 {
			return outcome{skipped: true}, nil
		}
		if !t.AppleApp && t.Path != "" && !identity.VendorPlausiblyMatchesApp(t.Path, info.Vendor) {
			return outcome{skipped: true}, nil
		}
		part, vendor, product, title = info.Part, info.Vendor, info.Product, info.Title
	}

	cves, err := client.FetchCVEsForProduct(ctx, part, vendor, product)
	if err != nil {
		return outcome{}, err
	}

	prod := match.ProductTarget{Part: part, Vendor: vendor, Product: product, Platform: runtime.GOOS}
	installed := match.NormalizeVersion(t.Version)

	var findings []report.Finding
	for _, cve := range cves {
		if affected, rng := match.ConfigurationsAffect(cve.Configurations, prod, installed); affected {
			findings = append(findings, report.BuildFinding(t.Name, t.Version, t.Source, t.Path, t.Extension, cve, rng))
		}
	}
	return outcome{findings: findings, cpeTitle: title}, nil
}

// osvQueryFn is the OSV query step. It is a var so tests can stub it
// without touching the OSV API.
var osvQueryFn = func(ctx context.Context, client *osv.Client, ecosystem, name, version string) ([]osv.Vuln, error) {
	return client.Query(ctx, ecosystem, name, version)
}

// osvQuery returns the OSV lookup parameters for the target: the ecosystem
// to query, the package name the OSV record is keyed on, and the version the
// OSV data is written against. Language packages query through Ecosystem and
// Name/Version; distro packages through DistroEcosystem, SourceName, and
// PackageVersion — the source package and packaged version the distro's own
// security data is keyed on, which an upstream version cannot express.
func (t Target) osvQuery() (ecosystem, name, version string) {
	ecosystem, name, version = t.Ecosystem, t.Name, t.Version
	if t.DistroEcosystem != "" {
		ecosystem = t.DistroEcosystem
		if name = t.SourceName; name == "" {
			name = t.Name
		}
		version = t.PackageVersion
	}
	return ecosystem, name, version
}

// osvTarget checks one language or distro package against OSV.dev. OSV
// matches the installed version server-side, so every advisory it returns
// affects the installed version; a package with no known version cannot be
// checked and is reported skipped.
func osvTarget(ctx context.Context, client *osv.Client, t Target) (outcome, error) {
	ecosystem, name, version := t.osvQuery()
	if strings.TrimSpace(version) == "" {
		return outcome{skipped: true}, nil
	}
	vulns, err := osvQueryFn(ctx, client, ecosystem, name, version)
	if err != nil {
		return outcome{}, err
	}
	return outcome{findings: osvFindings(t, vulns)}, nil
}

// osvFindings converts OSV advisories into findings, deduplicating by CVE
// ID: one CVE can be recorded in more than one OSV entry (a GHSA and a
// PYSEC entry aliased to the same CVE, for instance), and between those the
// higher-scoring one is kept.
func osvFindings(t Target, vulns []osv.Vuln) []report.Finding {
	byID := make(map[string]report.Finding, len(vulns))
	var order []string
	for _, v := range vulns {
		f := osvFinding(t, v)
		if cur, ok := byID[f.CVEID]; ok {
			if f.Score > cur.Score {
				byID[f.CVEID] = f
			}
			continue
		}
		byID[f.CVEID] = f
		order = append(order, f.CVEID)
	}
	findings := make([]report.Finding, 0, len(order))
	for _, id := range order {
		findings = append(findings, byID[id])
	}
	return findings
}

// osvFinding converts one OSV advisory into a finding against the target.
func osvFinding(t Target, v osv.Vuln) report.Finding {
	info := v.ScoreInfo()
	ecosystem, name, version := t.osvQuery()
	f := report.Finding{
		App:           t.Name,
		AppVersion:    version,
		Source:        t.Source,
		Path:          t.Path,
		CVEID:         v.CVEAlias(),
		Severity:      info.Severity,
		Score:         info.Score,
		AffectedRange: v.AffectedRange(ecosystem, name),
		Description:   v.Description(),
		CVSSVector:    info.Vector,
		CVSSVersion:   info.Version,
		Published:     v.Published,
		LastModified:  v.Modified,
	}
	refs := make([]string, 0, len(v.References))
	for _, r := range v.References {
		refs = append(refs, r.URL)
	}
	f.References = refs
	if len(refs) > 0 {
		f.Reference = refs[0]
	}
	return f
}

// osvBatchQueryFn is the batched OSV query step used by repository scans. It
// is a var so tests can stub it without touching the OSV API.
var osvBatchQueryFn = func(ctx context.Context, client *osv.Client, queries []osv.PackageQuery) ([][]osv.Vuln, error) {
	return client.QueryBatch(ctx, queries)
}

// executeRepoScan is the --repo scan mode: it discovers dependencies pinned
// in repository lock and manifest files and checks them against OSV.dev,
// instead of the installed inventory. There is no checkpoint: the scan is a
// single batched OSV call, so an interrupted run simply fails and is re-run.
func executeRepoScan(ctx context.Context, opts Options, emit func(Event)) (*report.Result, error) {
	noun := "repositories"
	if len(opts.Repo) == 1 {
		noun = "repository"
	}
	emit(Event{Kind: EvPhase, Text: fmt.Sprintf("Discovering dependencies in %d %s…", len(opts.Repo), noun)})
	disc, err := repo.Discover(opts.Repo, repo.Options{Prod: opts.Prod})
	if err != nil {
		return nil, err
	}
	for _, note := range disc.Notes {
		emit(Event{Kind: EvNote, Text: note})
	}

	result := &report.Result{
		SchemaVersion: report.SchemaVersion,
		ScanTime:      time.Now().UTC(),
		Repos:         disc.Roots,
	}

	var queries []osv.PackageQuery
	queryable := make([]repo.Dependency, 0, len(disc.Dependencies))
	for _, dep := range disc.Dependencies {
		if !dep.Queryable() {
			continue
		}
		queryable = append(queryable, dep)
		queries = append(queries, osv.PackageQuery{Ecosystem: dep.Ecosystem, Name: dep.Name, Version: dep.Version})
	}
	result.DepsScanned = len(queryable)

	if len(queries) == 0 {
		emit(Event{Kind: EvNote, Text: "note: no pinned dependencies to check"})
	} else {
		emit(Event{Kind: EvPhase, Text: fmt.Sprintf("Checking %d dependencies against OSV.dev…", len(queries))})
		client := osv.NewClient(opts.Refresh, opts.Timeout)
		all, err := osvBatchQueryFn(ctx, client, queries)
		if err != nil {
			return nil, err
		}
		for i, vulns := range all {
			result.Findings = append(result.Findings, osvFindings(repoTarget(queryable[i]), vulns)...)
		}
	}

	return finishResult(ctx, result, opts, emit)
}

// repoTarget is the scan target for a repository dependency. Source carries
// the OSV ecosystem label ("npm", "PyPI", …) so a finding says which
// ecosystem pinned the dependency.
func repoTarget(dep repo.Dependency) Target {
	return Target{
		Name:      dep.Name,
		Version:   dep.Version,
		Ecosystem: dep.Ecosystem,
		Source:    dep.Ecosystem,
		Path:      dep.File,
	}
}
