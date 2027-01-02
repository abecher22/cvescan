//go:build (!darwin && !linux && !windows)

package inventory

// The inventory for platforms that are neither macOS nor Linux: enumeration
// is not implemented here, and the scan reports the platform as unsupported.
// DiskApplications keeps its no-op shape so callers do not need to guard.

import (
	"context"
	"fmt"
	"runtime"
)

// ListApplications reports that software enumeration is not implemented
// for this platform.
func ListApplications(ctx context.Context) ([]App, error) {
	return nil, fmt.Errorf("software enumeration is not implemented for %s", runtime.GOOS)
}

// OSVersion reports that OS version detection is not implemented for this
// platform.
func OSVersion(ctx context.Context) (string, error) {
	return "", fmt.Errorf("OS version detection is not implemented for %s", runtime.GOOS)
}

// KernelRelease reports that kernel version detection is not implemented
// for this platform.
func KernelRelease(ctx context.Context) (release, upstream string, err error) {
	return "", "", fmt.Errorf("kernel version detection is not implemented for %s", runtime.GOOS)
}

// DiskApplications is a no-op, where .app bundles do not exist.
func DiskApplications(ctx context.Context, known map[string]bool) ([]App, error) {
	return nil, nil
}
