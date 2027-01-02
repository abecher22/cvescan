//go:build windows

package inventory

// The Windows inventory: installed software enumeration via the registry,
// OS version from the registry, and kernel version from the system.

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/abecher22/cvescan/internal/version"
	"golang.org/x/sys/windows/registry"
)

// registryCache caches registry query results to avoid repeated lookups.
type registryCache struct {
	mu     sync.RWMutex
	apps   []App
	cached bool
}

var regCache = &registryCache{}

// ListApplications returns the installed software on the system by querying
// the Windows Registry for uninstall entries and package managers, sorted by name.
// No deduplication is performed; use SelectScanTargets for that.
func ListApplications(ctx context.Context) ([]App, error) {
	// Check cache first
	regCache.mu.RLock()
	if regCache.cached {
		apps := regCache.apps
		regCache.mu.RUnlock()
		return apps, nil
	}
	regCache.mu.RUnlock()

	var apps []App
	var hasManager bool

	// Query package managers first (winget, chocolatey, scoop)
	managers := []struct {
		bin  string
		list func(context.Context) ([]App, error)
	}{
		{"winget", listApplicationsWinget},
		{"choco", listApplicationsChocolatey},
		{"scoop", listApplicationsScoop},
	}

	for _, m := range managers {
		if _, err := exec.LookPath(m.bin); err == nil {
			log.Printf("windows: found package manager %s\n", m.bin)
			hasManager = true
			extra, err := m.list(ctx)
			if err != nil {
				log.Printf("windows: %s list failed: %v\n", m.bin, err)
				continue
			}
			apps = append(apps, extra...)
		}
	}

	// Query both HKLM and HKCU uninstall keys
	// HKLM: system-wide installations
	// HKCU: per-user installations
	registryKeys := []struct {
		root registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
	}

	for _, regKey := range registryKeys {
		entries, err := queryUninstallKey(ctx, regKey.root, regKey.path)
		if err != nil {
			log.Printf("windows: registry key %s\\%s failed: %v\n", regKey.root, regKey.path, err)
			continue
		}
		apps = append(apps, entries...)
	}

	// Also check standard installation directories for executables
	diskApps, err := DiskApplications(ctx, make(map[string]bool))
	if err == nil {
		apps = append(apps, diskApps...)
	}

	if !hasManager && len(apps) == 0 {
		return nil, fmt.Errorf("no supported package manager found (winget, chocolatey, or scoop)")
	}

	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})

	// Store in cache
	regCache.mu.Lock()
	regCache.apps = apps
	regCache.cached = true
	regCache.mu.Unlock()

	return apps, nil
}

// queryUninstallKey queries a registry key for uninstall entries using the native Windows registry API.
func queryUninstallKey(ctx context.Context, rootKey registry.Key, keyPath string) ([]App, error) {
	log.Printf("windows: querying registry key %s\\%s\n", rootKey, keyPath)
	
	key, err := registry.OpenKey(rootKey, keyPath, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, fmt.Errorf("failed to open registry key %s\\%s: %w", rootKey, keyPath, err)
	}
	defer key.Close()

	var apps []App

	// Enumerate subkeys (each subkey is an installed application)
	subKeyNames, err := key.ReadSubKeyNames(-1)
	if err != nil {
		return nil, fmt.Errorf("failed to read subkey names: %w", err)
	}

	log.Printf("windows: found %d subkeys in %s\\%s\n", len(subKeyNames), rootKey, keyPath)

	for _, subKeyName := range subKeyNames {
		// Open the subkey using the full path
		subKeyPath := keyPath + "\\" + subKeyName
		subKey, err := registry.OpenKey(rootKey, subKeyPath, registry.QUERY_VALUE)
		if err != nil {
			// Skip keys that can't be accessed
			continue
		}

		app, err := readAppFromKey(subKey)
		subKey.Close()
		if err != nil || app.Name == "" {
			continue
		}

		apps = append(apps, app)
	}

	return apps, nil
}

// readAppFromKey reads application information from a registry key.
func readAppFromKey(key registry.Key) (App, error) {
	var app App

	// Read the display name
	name, _, err := key.GetStringValue("DisplayName")
	if err != nil {
		return app, fmt.Errorf("failed to read DisplayName: %w", err)
	}
	if name == "" {
		return app, fmt.Errorf("DisplayName is empty")
	}

	// Read the version
	versionStr, _, err := key.GetStringValue("DisplayVersion")
	if err != nil {
		// Version might not exist, that's ok
		versionStr = ""
	}

	// Read the install location
	installLocation, _, err := key.GetStringValue("InstallLocation")
	if err != nil {
		// InstallLocation might not exist, try to get from other sources
		installLocation = ""
	}

	log.Printf("windows: found application %s version %s\n", name, versionStr)

	return App{
		Name:    name,
		Version: version.Normalize(strings.TrimSpace(versionStr)),
		Path:    installLocation,
		Source:  "registry",
	}, nil
}

// parseRegQuery parses the output of "reg query" command.
func parseRegQuery(output string) []App {
	var apps []App
	currentApp := make(map[string]string)
	currentKey := ""

	lines := strings.Split(output, "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Look for keys (lines starting with HKEY_)
		if strings.HasPrefix(line, "HKEY_") {
			if currentKey != "" && currentApp["DisplayName"] != "" {
				apps = append(apps, mapToApp(currentKey, currentApp))
			}
			currentKey = line
			currentApp = make(map[string]string)
			continue
		}

		// Look for value entries
		parts := strings.Split(line, "    ")
		if len(parts) >= 2 {
			valueName := strings.TrimSpace(parts[0])
			valueData := strings.TrimSpace(parts[1])
			currentApp[valueName] = valueData
		}
	}

	// Don't forget the last entry
	if currentKey != "" && currentApp["DisplayName"] != "" {
		apps = append(apps, mapToApp(currentKey, currentApp))
	}

	return apps
}

// mapToApp converts a map of registry values to an App.
func mapToApp(key string, values map[string]string) App {
	name := values["DisplayName"]
	if name == "" {
		name = values["Name"]
	}
	if name == "" {
		return App{}
	}

	version := values["DisplayVersion"]
	if version == "" {
		version = values["Version"]
	}

	// Build a pseudo-path for the display
	path := values["InstallLocation"]
	if path == "" {
		path = values["OSVersion"]
	}

	return App{
		Name:    name,
		Version: version.Normalize(strings.TrimSpace(version)),
		Path:    path,
		Source:  "registry",
	}
}

// OSVersion returns the human-readable Windows version.
func OSVersion(_ context.Context) (string, error) {
	// Read from registry: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return "", fmt.Errorf("failed to open registry key: %w", err)
	}
	defer key.Close()

	// Try ProductName first (Windows 10/11), fallback to DisplayVersion
	productName, _, err := key.GetStringValue("ProductName")
	if err == nil && productName != "" {
		// Extract version number from product name
		return productName, nil
	}

	// Fallback to reading the version
	return "", fmt.Errorf("ProductName not found in registry")
}

// parseVerOutput parses the output of the "ver" command.
func parseVerOutput(ver string) string {
	ver = strings.TrimSpace(ver)
	if ver == "" {
		return ""
	}

	// Remove ANSI coloring if present
	ver = stripANSI(ver)

	// Try to extract version in format "Microsoft Windows [Version X.Y.Z]"
	// or just return the cleaned up string
	ver = strings.Replace(ver, "Microsoft Windows [Version ", "", 1)
	ver = strings.TrimSuffix(ver, "]")

	return ver
}

// stripANSI removes ANSI escape sequences from a string.
func stripANSI(str string) string {
	var out bytes.Buffer
	es := false
	for _, c := range str {
		if c == 0x1B {
			es = true
			continue
		}
		if es {
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				es = false
			}
			continue
		}
		out.WriteRune(c)
	}
	return out.String()
}

// KernelRelease returns the kernel version as a release and upstream string.
// For Windows, the kernel version is the NT kernel version (e.g., "10.0.22621").
func KernelRelease(ctx context.Context) (release, upstream string, err error) {
	// Read from registry: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return "", "", fmt.Errorf("failed to open registry key: %w", err)
	}
	defer key.Close()

	build, _, err := key.GetStringValue("CurrentBuildNumber")
	if err != nil || build == "" {
		return "", "", fmt.Errorf("CurrentBuildNumber not found in registry")
	}

	version, _, err := key.GetStringValue("CurrentVersion")
	if err != nil || version == "" {
		return "", "", fmt.Errorf("CurrentVersion not found in registry")
	}

	// Return both the build number and the version
	release = version + "." + build
	upstream = version

	return release, upstream, nil
}

// parseRegValue parses a value from "reg query" output.
func parseRegValue(output, valueName string) string {
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		parts := strings.Split(line, "    ")
		if len(parts) >= 2 {
			name := strings.TrimSpace(parts[0])
			if name == valueName {
				return strings.TrimSpace(parts[1])
			}
		}
	}
	return ""
}

// DiskApplications enumerates the installed software in standard Windows
// installation directories.
func DiskApplications(ctx context.Context, known map[string]bool) ([]App, error) {
	var apps []App
	var failures []error

	// Standard Windows program directories
	programDirs := []string{
		filepath.Join(os.Getenv("ProgramFiles")),
		filepath.Join(os.Getenv("ProgramFiles(x86)")),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs"),
	}

	for _, dir := range programDirs {
		if dir == "" {
			continue
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			failures = append(failures, err)
			continue
		}

		for _, e := range entries {
			if !e.IsDir() {
				continue
			}

			name := e.Name()
			if known[strings.ToLower(name)] {
				continue
			}

			path := filepath.Join(dir, name)
			
			// Try to get version from executable
			version := getExeVersion(ctx, path)
			
			apps = append(apps, App{
				Name:    name,
				Version: version,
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

// getExeVersion attempts to get the version of an executable.
func getExeVersion(ctx context.Context, dir string) string {
	// Look for the main executable in the directory
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		
		name := e.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".exe") {
			continue
		}

		// Try to get version using PowerShell
		path := filepath.Join(dir, name)
		cmd := exec.CommandContext(ctx, "powershell", "-Command",
			fmt.Sprintf("(Get-Item '%s').VersionInfo.FileVersion", 
				strings.ReplaceAll(path, "'", "''")))
		
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			continue
		}

		version := strings.TrimSpace(string(out))
		if version != "" {
			return version.Normalize(version)
		}
	}

	return ""
}

// listApplicationsWinget returns the installed packages from winget.
func listApplicationsWinget(ctx context.Context) ([]App, error) {
	cmd := exec.CommandContext(ctx, "winget", "list", "--accept-source-agreements")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("winget list failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}

	apps := parseWingetList(string(out))
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps, nil
}

// parseWingetList parses the output of "winget list".
func parseWingetList(output string) []App {
	var apps []App
	lines := strings.Split(output, "\n")
	
	// Skip header lines (usually first 2-3 lines)
	startIdx := 0
	for i, line := range lines {
		if strings.Contains(line, "Name") && strings.Contains(line, "Version") {
			startIdx = i + 1
			break
		}
	}

	for _, line := range lines[startIdx:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// winget list output is typically: Name    Id    Version    Available
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		name := fields[0]
		version := ""
		
		// Try to find version field (usually the 3rd field)
		if len(fields) >= 3 {
			version = fields[2]
		}

		if name == "" || name == "Name" {
			continue
		}

		apps = append(apps, App{
			Name:    name,
			Version: version.Normalize(version),
			Source:  "winget",
		})
	}

	return apps
}

// listApplicationsChocolatey returns the installed packages from Chocolatey.
func listApplicationsChocolatey(ctx context.Context) ([]App, error) {
	cmd := exec.CommandContext(ctx, "choco", "list", "--local-only", "--limit-output")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("choco list failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}

	apps := parseChocolateyList(string(out))
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps, nil
}

// parseChocolateyList parses the output of "choco list --local-only --limit-output".
func parseChocolateyList(output string) []App {
	var apps []App
	lines := strings.Split(output, "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Chocolatey output is typically: PackageName|Version
		parts := strings.Split(line, "|")
		if len(parts) < 2 {
			continue
		}

		name := strings.TrimSpace(parts[0])
		version := strings.TrimSpace(parts[1])

		if name == "" || name == "Package Name" {
			continue
		}

		apps = append(apps, App{
			Name:    name,
			Version: version.Normalize(version),
			Source:  "chocolatey",
		})
	}

	return apps
}

// listApplicationsScoop returns the installed packages from Scoop.
func listApplicationsScoop(ctx context.Context) ([]App, error) {
	cmd := exec.CommandContext(ctx, "scoop", "list")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("scoop list failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}

	apps := parseScoopList(string(out))
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps, nil
}

// parseScoopList parses the output of "scoop list".
func parseScoopList(output string) []App {
	var apps []App
	lines := strings.Split(output, "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Scoop output is typically: PackageName (Version)
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}

		name := parts[0]
		version := strings.Trim(parts[1], "()")

		if name == "" || name == "Package" {
			continue
		}

		apps = append(apps, App{
			Name:    name,
			Version: version.Normalize(version),
			Source:  "scoop",
		})
	}

	return apps
}