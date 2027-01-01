package scan

import (
	"context"
	"fmt"
	"time"

	"github.com/abecher22/cvescan/internal/distro"
	"github.com/abecher22/cvescan/internal/image"
	"github.com/abecher22/cvescan/internal/nvd"
	"github.com/abecher22/cvescan/internal/report"
)

// imageInventoryFn inventories a container image. It is a var so tests can
// stub it without pulling anything.
var imageInventoryFn = image.Inventory

// executeImageScan is the --image scan mode: it pulls the named container
// image from its registry — without a container runtime — and checks the
// packages its package database records, with the same matching engine a
// host scan uses. When the image's distro is one OSV publishes security
// data for (Debian, Ubuntu, Alpine), every package goes to OSV.dev, which
// sees the distro's backported fixes; any other distro falls back to the
// NVD CPE path. There is no OS target and no extensions: the image carries
// its distro and its packages, and nothing else. There is no checkpoint,
// like --repo: the scan is a pull and two API passes, so an interrupted
// run is simply re-run.
func executeImageScan(ctx context.Context, opts Options, emit func(Event)) (*report.Result, error) {
	emit(Event{Kind: EvPhase, Text: "Pulling image " + opts.Image + "…"})
	inv, err := imageInventoryFn(ctx, opts.Image)
	if err != nil {
		return nil, fmt.Errorf("scanning the image: %w", err)
	}
	emit(Event{Kind: EvNote, Text: "note: resolved " + inv.Digest})
	where := inv.Ref
	if inv.OSPretty != "" {
		where += " (" + inv.OSPretty + ")"
	}
	emit(Event{Kind: EvNote, Text: fmt.Sprintf("note: %s — %d packages, %s package database", where, len(inv.Packages), inv.PkgDB)})

	// The distro ecosystem is a property of the image, so compute it once.
	// Covered distros scan their packages against OSV.dev — the only data
	// source that sees a distro's backported fixes; the rest fall back to
	// NVD, the way a host scan on an uncovered distro does.
	distroEco, covered := distro.Ecosystem(inv.OSRelease)
	if !covered {
		name := inv.OSPretty
		if name == "" {
			name = "the image's distro"
		}
		emit(Event{Kind: EvNote, Text: fmt.Sprintf("note: %s is not covered by OSV's distro data; packages checked via NVD CPE", name)})
	}

	var targets []Target
	for _, p := range inv.Packages {
		targets = append(targets, Target{
			Name:            p.Name,
			Version:         p.Version,
			Source:          p.Source,
			DistroEcosystem: distroEco,
			SourceName:      p.SourceName,
			PackageVersion:  p.PackageVersion,
		})
	}

	if opts.AppsFilter != "" {
		names := make([]string, len(targets))
		for i, t := range targets {
			names[i] = t.Name
		}
		kept := filterNames(SplitTerms(opts.AppsFilter), names, "package in the image", emit)
		if len(kept) < len(names) {
			ok := make(map[string]bool, len(kept))
			for _, n := range kept {
				ok[n] = true
			}
			var filtered []Target
			for _, t := range targets {
				if ok[t.Name] {
					filtered = append(filtered, t)
				}
			}
			targets = filtered
		}
	}
	if len(targets) == 0 {
		emit(Event{Kind: EvNote, Text: "note: no packages matched the --apps filter"})
	}

	// Same split as the host scan: ecosystem and distro packages go to
	// OSV.dev, everything else to the NVD CPE dictionary.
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
		SchemaVersion: report.SchemaVersion,
		ScanTime:      time.Now().UTC(),
		Image:         inv.Ref,
		OSVersion:     inv.OSPretty,
		AppsScanned:   len(targets),
	}

	// No checkpoint: the progress carries no checkpoint to save.
	prog := &scanProgress{total: len(nvdTargets) + len(osvTargets)}
	runPasses(ctx, nvdTargets, osvTargets, client, opts, result, emit, prog)

	return finishResult(ctx, result, opts, emit)
}
