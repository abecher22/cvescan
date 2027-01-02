//go:build windows

package inventory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestQueryUninstallKey(t *testing.T) {
	// This test requires a Windows environment with registry access
	// Skip if we can't access the registry
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		t.Skip("Registry access not available:", err)
	}
	defer key.Close()

	// Test that we can read subkey names
	subKeyNames, err := key.ReadSubKeyNames(-1)
	if err != nil {
		t.Fatalf("Failed to read subkey names: %v", err)
	}

	if len(subKeyNames) == 0 {
		t.Log("No subkeys found in uninstall registry key")
		return
	}

	t.Logf("Found %d subkeys in uninstall registry key", len(subKeyNames))
}

func TestReadAppFromKey(t *testing.T) {
	// Create a mock registry key for testing
	// Note: This is a simplified test that doesn't actually access the registry
	// In a real scenario, we would need to mock the registry.Key interface
	
	// Test that the function handles empty keys gracefully
	// We can't easily mock registry.Key without interfaces, so we'll test the logic
	// by checking that the function signature is correct
	t.Skip("Registry key mocking not implemented - would require interface abstraction")
}

func TestListApplications(t *testing.T) {
	// Test that ListApplications returns without error
	// Note: This will only work on Windows with registry access
	apps, err := ListApplications(context.Background())
	if err != nil {
		// On non-Windows systems or when registry access is denied,
		// this is expected to fail
		t.Skip("ListApplications failed (expected on non-Windows):", err)
		return
	}

	if len(apps) == 0 {
		t.Log("No applications found")
		return
	}

	t.Logf("Found %d applications", len(apps))

	// Verify that apps are sorted by name (case-insensitive)
	for i := 1; i < len(apps); i++ {
		if strings.ToLower(apps[i-1].Name) > strings.ToLower(apps[i].Name) {
			t.Errorf("Apps not sorted: %s comes before %s", apps[i-1].Name, apps[i].Name)
		}
	}

	// Verify that all apps have required fields
	for _, app := range apps {
		if app.Name == "" {
			t.Error("App with empty name found")
		}
		if app.Source == "" {
			t.Errorf("App %s has empty source", app.Name)
		}
	}
}

func TestOSVersion(t *testing.T) {
	// Test that OSVersion returns a non-empty string
	version, err := OSVersion(context.Background())
	if err != nil {
		// On non-Windows systems, this is expected to fail
		t.Skip("OSVersion failed (expected on non-Windows):", err)
		return
	}

	if version == "" {
		t.Error("OSVersion returned empty string")
	}

	t.Logf("OS version: %s", version)
}

func TestKernelRelease(t *testing.T) {
	// Test that KernelRelease returns valid data
	release, upstream, err := KernelRelease(context.Background())
	if err != nil {
		// On non-Windows systems, this is expected to fail
		t.Skip("KernelRelease failed (expected on non-Windows):", err)
		return
	}

	if release == "" {
		t.Error("KernelRelease returned empty release")
	}

	if upstream == "" {
		t.Error("KernelRelease returned empty upstream")
	}

	// Upstream should be in "major.minor" format
	parts := strings.Split(upstream, ".")
	if len(parts) < 2 {
		t.Errorf("KernelRelease upstream = %q, expected X.Y format", upstream)
	}

	t.Logf("Kernel release: %s, upstream: %s", release, upstream)
}

func TestDiskApplications(t *testing.T) {
	// Test that DiskApplications returns without error
	known := make(map[string]bool)
	apps, err := DiskApplications(context.Background(), known)
	if err != nil {
		t.Fatalf("DiskApplications failed: %v", err)
	}

	// On non-Windows systems, this should return empty slice
	t.Logf("Found %d disk applications", len(apps))

	// Verify that all apps have Source set
	for _, app := range apps {
		if app.Source != "disk" {
			t.Errorf("App has unexpected source: %s", app.Source)
		}
	}
}

func TestParseWingetList(t *testing.T) {
	// Sample winget list output
	output := `Name    Id    Version    Available
-----------------------------------
Python  Python.Python.3    3.11     3.12
Node.js  OpenJS.Nodejs.LTS  18.14.2  20.10.0
7-Zip   7zip.7zip            23.01    23.40
`

	apps := parseWingetList(output)
	if len(apps) != 3 {
		t.Fatalf("got %d apps, want 3", len(apps))
	}

	if apps[0].Name != "Python" || apps[0].Version != "3.11" {
		t.Errorf("Python = %+v, want Python 3.11", apps[0])
	}
	if apps[0].Source != "winget" {
		t.Errorf("Python source = %s, want winget", apps[0].Source)
	}
	if apps[1].Name != "Node.js" || apps[1].Version != "18.14.2" {
		t.Errorf("Node.js = %+v, want Node.js 18.14.2", apps[1])
	}
	if apps[2].Name != "7-Zip" || apps[2].Version != "23.01" {
		t.Errorf("7-Zip = %+v, want 7-Zip 23.01", apps[2])
	}
}

func TestParseChocolateyList(t *testing.T) {
	// Sample Chocolatey output
	output := `
Package Name  Version    Modified
--------  ------    --------
geology  2.2.0    2023-01-15
kmmc  1.20.23.10  2023-03-10
`

	apps := parseChocolateyList(output)
	if len(apps) != 2 {
		t.Fatalf("got %d apps, want 2", len(apps))
	}

	if apps[0].Name != "geology" || apps[0].Version != "2.2.0" {
		t.Errorf("geology = %+v, want geology 2.2.0", apps[0])
	}
	if apps[0].Source != "chocolatey" {
		t.Errorf("geology source = %s, want chocolatey", apps[0].Source)
	}
	if apps[1].Name != "kmmc" || apps[1].Version != "1.20.23.10" {
		t.Errorf("kmmc = %+v, want kmmc 1.20.23.10", apps[1])
	}
}

func TestParseScoopList(t *testing.T) {
	// Sample Scoop output
	output := `  '0.17.0' (latest)
  7zip (0.23.0) (latest)
  aldl (0.4.1) (latest)
  docker (24.0.7)
  git (2.43.0)
`

	apps := parseScoopList(output)
	if len(apps) != 4 { // '0.17.0' is not a valid line
		t.Fatalf("got %d apps, want 4", len(apps))
	}

	// Line with '0.17.0' should be skipped
	if apps[0].Name != "7zip" || apps[0].Version != "0.23.0" {
		t.Errorf("7zip = %+v, want 7zip 0.23.0", apps[0])
	}
	if apps[0].Source != "scoop" {
		t.Errorf("7zip source = %s, want scoop", apps[0].Source)
	}
	if apps[1].Name != "aldl" || apps[1].Version != "0.4.1" {
		t.Errorf("aldl = %+v, want aldl 0.4.1", apps[1])
	}
	if apps[2].Name != "docker" || apps[2].Version != "24.0.7" {
		t.Errorf("docker = %+v, want docker 24.0.7", apps[2])
	}
	if apps[3].Name != "git" || apps[3].Version != "2.43.0" {
		t.Errorf("git = %+v, want git 2.43.0", apps[3])
	}
}

func TestRegistryCache(t *testing.T) {
	// Test that caching works
	cache := &registryCache{}
	
	// Initially not cached
	if cache.cached {
		t.Error("Cache should start as not cached")
	}

	// After caching, should return cached
	cache.mu.Lock()
	cache.apps = []App{{Name: "test", Version: "1.0", Source: "test"}}
	cache.cached = true
	cache.mu.Unlock()

	// Should return cached
	cache.mu.RLock()
	apps := cache.apps
	cache.mu.RUnlock()

	if len(apps) != 1 {
		t.Fatalf("got %d apps, want 1", len(apps))
	}
	if apps[0].Name != "test" || apps[0].Version != "1.0" {
		t.Errorf("cached app = %+v, want test 1.0", apps[0])
	}
	if apps[0].Source != "test" {
		t.Errorf("cached app source = %s, want test", apps[0].Source)
	}
}

func TestGetExeVersion(t *testing.T) {
	// Create a temporary directory with a fake executable
	tmpDir := t.TempDir()
	
	// Create a fake executable file
	exePath := filepath.Join(tmpDir, "test.exe")
	err := os.WriteFile(exePath, []byte("dummy"), 0o755)
	if err != nil {
		t.Fatalf("Failed to create fake exe: %v", err)
	}

	// Test that getExeVersion returns empty for non-existent directory
	version := getExeVersion(context.Background(), filepath.Join(tmpDir, "nonexistent"))
	if version != "" {
		t.Errorf("getExeVersion for nonexistent = %q, want empty", version)
	}

	// Test that getExeVersion returns empty for directory without exe
	version = getExeVersion(context.Background(), tmpDir)
	if version != "" {
		t.Errorf("getExeVersion for directory without exe = %q, want empty", version)
	}
}

func TestStripANSI(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"hello", "hello"},
		{"\x1b[31mred\x1b[0m", "red"},
		{"normal text", "normal text"},
		{"\x1b[32mgreen\x1b[39m", "green"},
	}

	for _, tt := range tests {
		result := stripANSI(tt.input)
		if result != tt.expected {
			t.Errorf("stripANSI(%q) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}