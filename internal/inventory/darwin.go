//go:build darwin

package inventory

// The Mac inventory: application bundles via system_profiler, the bundles
// on disk that recent macOS versions hide from it, and the product version
// via sw_vers.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/abecher22/cvescan/internal/version"
)

type rawApp struct {
	Name    string `json:"_name"`
	Version string `json:"version"`
	Path    string `json:"path"`
	Source  string `json:"obtained_from"`
}

// ListApplications returns every application bundle system_profiler knows
// about, sorted by name. No deduplication is performed; use SelectScanTargets
// for that.
func ListApplications(ctx context.Context) ([]App, error) {
	cmd := exec.CommandContext(ctx, "system_profiler", "SPApplicationsDataType", "-json")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("system_profiler failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	out = bytes.TrimSpace(out)

	// system_profiler output is either a bare array or an object keyed by
	// data type, depending on the macOS version.
	var raw []rawApp
	if len(out) > 0 && out[0] == '[' {
		if err := json.Unmarshal(out, &raw); err != nil {
			return nil, fmt.Errorf("parsing system_profiler output: %w", err)
		}
	} else {
		var wrapper map[string][]rawApp
		if err := json.Unmarshal(out, &wrapper); err != nil {
			return nil, fmt.Errorf("parsing system_profiler output: %w", err)
		}
		for _, v := range wrapper {
			raw = append(raw, v...)
		}
	}

	apps := make([]App, 0, len(raw))
	for _, a := range raw {
		name := strings.TrimSpace(a.Name)
		if name == "" {
			continue
		}
		apps = append(apps, App{
			Name:    name,
			Version: version.Normalize(strings.TrimSpace(a.Version)),
			Path:    a.Path,
			Source:  a.Source,
		})
	}
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps, nil
}

// OSVersion returns the installed macOS product version, e.g. "26.1".
func OSVersion(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, "sw_vers", "-productVersion").Output()
	if err != nil {
		return "", fmt.Errorf("sw_vers failed: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// KernelRelease reports that kernel version detection is not implemented on
// macOS: the Mac's OS scan target is the product version OSVersion reports.
// Linux is the platform with a kernel scan target.
func KernelRelease(ctx context.Context) (release, upstream string, err error) {
	return "", "", fmt.Errorf("kernel version detection is not implemented for darwin")
}

// diskAppDirs are the standard locations of user-facing application bundles.
var diskAppDirs = []string{
	"/Applications",
	"/Applications/Utilities",
	"/System/Applications",
	"/System/Applications/Utilities",
}

// DiskApplications enumerates .app bundles in the standard application
// directories whose names are absent from known. Recent macOS versions hide
// system-protected bundles (Safari, Find My, …) from system_profiler, so
// this fills the inventory gaps. Versions come from each bundle's
// Info.plist via `defaults read`.
func DiskApplications(ctx context.Context, known map[string]bool) ([]App, error) {
	var apps []App
	var failures []error
	for _, dir := range diskAppDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			failures = append(failures, err)
			continue
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".app") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			// Stat (not the DirEntry) so symlinks like the Cryptexes-hosted
			// Safari.app are followed.
			info, err := os.Stat(path)
			if err != nil || !info.IsDir() {
				continue
			}
			name := strings.TrimSuffix(e.Name(), ".app")
			if known[strings.ToLower(name)] {
				continue
			}
			apps = append(apps, App{
				Name:    name,
				Version: bundleVersion(ctx, path),
				Path:    path,
				Source:  "disk",
			})
		}
	}
	if len(failures) > 0 && len(apps) == 0 {
		return nil, failures[0]
	}
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps, nil
}

// bundleVersion reads CFBundleShortVersionString from an app bundle. It
// returns "" when the value is unavailable.
func bundleVersion(ctx context.Context, bundlePath string) string {
	out, err := exec.CommandContext(ctx, "defaults", "read",
		filepath.Join(bundlePath, "Contents", "Info"), "CFBundleShortVersionString").Output()
	if err != nil {
		return ""
	}
	return version.Normalize(strings.TrimSpace(string(out)))
}
