package scan

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/abecher22/cvescan/internal/image"
	"github.com/abecher22/cvescan/internal/intel"
	"github.com/abecher22/cvescan/internal/nvd"
	"github.com/abecher22/cvescan/internal/osv"
	"github.com/abecher22/cvescan/internal/report"
)

// imageInfo builds the image inventory the image-scan tests invent: the
// reference it was pulled as, the distro's os-release, and its packages.
func imageInfo(pretty, osRelease string, pkgs ...image.Pkg) *image.Info {
	return &image.Info{
		Ref:       "docker.io/library/debian:12",
		Digest:    "sha256:abc123",
		OSRelease: osRelease,
		OSPretty:  pretty,
		PkgDB:     "dpkg",
		Packages:  pkgs,
	}
}

const debian12OSRelease = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=12\n"
const fedora40OSRelease = "PRETTY_NAME=\"Fedora Linux 40\"\nID=fedora\nVERSION_ID=40\n"

// stubImageInventory replaces the image-inventory step for the duration of
// the test, so an image-scan test never pulls anything.
func stubImageInventory(t *testing.T, info *image.Info, err error) {
	t.Helper()
	old := imageInventoryFn
	imageInventoryFn = func(_ context.Context, _ string) (*image.Info, error) { return info, err }
	t.Cleanup(func() { imageInventoryFn = old })
}

func TestExecuteImageScanOSVDistro(t *testing.T) {
	// A covered distro's packages go to OSV.dev by source name and
	// packaged version — the backported-fix path — never to NVD.
	stubImageInventory(t, imageInfo("Debian GNU/Linux 12 (bookworm)", debian12OSRelease,
		image.Pkg{Source: "dpkg", Name: "curl", Version: "7.88.1", PackageVersion: "1:7.88.1-10+deb12u10", SourceName: "curl"},
		image.Pkg{Source: "dpkg", Name: "openssl", Version: "3.0.15", PackageVersion: "3:3.0.15-1~deb12u1", SourceName: "openssl"},
	), nil)

	stubScanTargets(t, func(_ context.Context, _ *nvd.Client, _ Target, _ bool) (outcome, error) {
		t.Error("a covered distro's package must not take the NVD path")
		return outcome{}, nil
	})

	var (
		mu      sync.Mutex
		queried []string
	)
	stubOSVQueries(t, func(_ context.Context, _ *osv.Client, ecosystem, name, version string) ([]osv.Vuln, error) {
		mu.Lock()
		queried = append(queried, ecosystem+":"+name+"@"+version)
		mu.Unlock()
		if name == "curl" {
			return []osv.Vuln{{ID: "DEBIAN-CVE-2024-1", Upstream: []string{"CVE-2024-1"},
				Severity: []osv.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}}}, nil
		}
		return nil, nil
	})
	stubIntel(t, intel.Lookup{ByCVE: map[string]intel.Enrichment{}})
	stubAcksEmpty(t)

	var notes []string
	emit := func(e Event) {
		if e.Kind == EvNote {
			notes = append(notes, e.Text)
		}
	}

	result, err := Execute(context.Background(), Options{Image: "debian:12"}, emit)
	if err != nil {
		t.Fatal(err)
	}

	// Both packages were queried by source name and packaged version
	// against the image's distro.
	if len(queried) != 2 {
		t.Fatalf("queried = %v, want both packages", queried)
	}
	want := map[string]bool{
		"Debian:12:curl@1:7.88.1-10+deb12u10":  true,
		"Debian:12:openssl@3:3.0.15-1~deb12u1": true,
	}
	for _, q := range queried {
		if !want[q] {
			t.Errorf("query %q, want the distro package by source/packaged version", q)
		}
		delete(want, q)
	}
	if len(want) != 0 {
		t.Errorf("queried = %v, want both distro packages", queried)
	}

	// The result is reported per-image.
	if result.Image != "docker.io/library/debian:12" {
		t.Errorf("result.Image = %q, want the image's fully-qualified reference", result.Image)
	}
	if result.OSVersion != "Debian GNU/Linux 12 (bookworm)" {
		t.Errorf("result.OSVersion = %q, want the image's product name", result.OSVersion)
	}
	if result.AppsScanned != 2 {
		t.Errorf("result.AppsScanned = %d, want the image's package count", result.AppsScanned)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %+v, want the one OSV finding", result.Findings)
	}
	f := result.Findings[0]
	if f.App != "curl" || f.AppVersion != "1:7.88.1-10+deb12u10" || f.CVEID != "CVE-2024-1" {
		t.Errorf("finding = %+v, want the per-image finding", f)
	}

	// The run named the image it pulled and its resolved digest.
	if !strings.Contains(strings.Join(notes, "\n"), "sha256:abc123") {
		t.Errorf("notes = %v, want the resolved digest", notes)
	}
}

func TestExecuteImageScanNVDFallback(t *testing.T) {
	// An uncovered distro's packages keep the NVD path, and the run says
	// so.
	// The source is dpkg here — rpm images report an inventory error — but
	// the point of this test is the distro-routing fallback, which the
	// source does not influence.
	stubImageInventory(t, imageInfo("Fedora Linux 40", fedora40OSRelease,
		image.Pkg{Source: "dpkg", Name: "curl", Version: "7.88.1", PackageVersion: "7.88.1-10.fc40", SourceName: "curl"},
	), nil)

	var (
		mu      sync.Mutex
		scanned []string
	)
	stubScanTargets(t, func(_ context.Context, _ *nvd.Client, tg Target, _ bool) (outcome, error) {
		mu.Lock()
		scanned = append(scanned, tg.Name)
		mu.Unlock()
		return outcome{findings: []report.Finding{{
			App:        tg.Name,
			AppVersion: tg.Version,
			CVEID:      "CVE-2024-2",
			Severity:   "HIGH",
		}}}, nil
	})

	var osvCalls int
	stubOSVQueries(t, func(_ context.Context, _ *osv.Client, _, _, _ string) ([]osv.Vuln, error) {
		mu.Lock()
		osvCalls++
		mu.Unlock()
		t.Error("an uncovered distro's package must not take the OSV path")
		return nil, nil
	})
	stubIntel(t, intel.Lookup{ByCVE: map[string]intel.Enrichment{}})
	stubAcksEmpty(t)

	var notes []string
	emit := func(e Event) {
		if e.Kind == EvNote {
			notes = append(notes, e.Text)
		}
	}

	result, err := Execute(context.Background(), Options{Image: "fedora:40"}, emit)
	if err != nil {
		t.Fatal(err)
	}
	if len(scanned) != 1 || scanned[0] != "curl" {
		t.Fatalf("scanned = %v, want the NVD-path package", scanned)
	}
	if osvCalls != 0 {
		t.Errorf("OSV queries = %d, want none", osvCalls)
	}
	if result.Image != "docker.io/library/debian:12" {
		t.Errorf("result.Image = %q, want the image's reference", result.Image)
	}
	if len(result.Findings) != 1 || result.Findings[0].App != "curl" {
		t.Fatalf("findings = %+v, want the NVD finding", result.Findings)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "not covered by OSV") {
		t.Errorf("notes = %v, want the NVD fallback note", notes)
	}
}

func TestExecuteImageScanAppsFilter(t *testing.T) {
	stubImageInventory(t, imageInfo("Debian GNU/Linux 12 (bookworm)", debian12OSRelease,
		image.Pkg{Source: "dpkg", Name: "curl", Version: "7.88.1", PackageVersion: "1:7.88.1-10+deb12u10", SourceName: "curl"},
		image.Pkg{Source: "dpkg", Name: "openssl", Version: "3.0.15", PackageVersion: "3:3.0.15-1~deb12u1", SourceName: "openssl"},
	), nil)

	var (
		mu      sync.Mutex
		queried []string
	)
	stubOSVQueries(t, func(_ context.Context, _ *osv.Client, _, name, _ string) ([]osv.Vuln, error) {
		mu.Lock()
		queried = append(queried, name)
		mu.Unlock()
		return nil, nil
	})
	stubIntel(t, intel.Lookup{ByCVE: map[string]intel.Enrichment{}})
	stubAcksEmpty(t)

	var notes []string
	emit := func(e Event) {
		if e.Kind == EvNote {
			notes = append(notes, e.Text)
		}
	}

	result, err := Execute(context.Background(), Options{Image: "debian:12", AppsFilter: "curl,zzz"}, emit)
	if err != nil {
		t.Fatal(err)
	}
	if len(queried) != 1 || queried[0] != "curl" {
		t.Fatalf("queried = %v, want the filtered package only", queried)
	}
	if result.AppsScanned != 1 {
		t.Errorf("result.AppsScanned = %d, want the filtered package count", result.AppsScanned)
	}
	if !strings.Contains(strings.Join(notes, "\n"), `--apps term "zzz" matched no package in the image`) {
		t.Errorf("notes = %v, want the unmatched-term warning", notes)
	}
}

func TestExecuteImageScanInventoryError(t *testing.T) {
	stubImageInventory(t, nil, context.DeadlineExceeded)
	stubAcksEmpty(t)

	_, err := Execute(context.Background(), Options{Image: "debian:12"}, nil)
	if err == nil || !strings.Contains(err.Error(), "scanning the image") {
		t.Errorf("Execute error = %v, want the image-scan error", err)
	}
}
