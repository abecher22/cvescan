package inventory

import (
	"strings"
	"testing"
	"time"

	"github.com/abecher22/cvescan/internal/extensions"
)

func TestSelectInstalledAppsIn(t *testing.T) {
	apps := []App{
		{Name: "Safari", Version: "26.0", Path: "/System/Applications/Safari.app"},
		{Name: "Docker", Version: "4.28.0", Path: "/Applications/Docker.app"},
		{Name: "Docker", Version: "4.30.0", Path: "/Applications/Docker.app"},
		{Name: "iTerm", Version: "3.5.0", Path: "/Users/tester/Applications/iTerm.app"},
		{Name: "Helper", Version: "1.0", Path: "/Library/PrivateFrameworks/Helper.app"},
		{Name: "System Settings", Version: "26.0", Path: "/System/Applications/System Settings.app"},
		{Name: "openssl@3", Version: "3.5.1", Path: "/opt/homebrew/Cellar/openssl@3/3.5.1_1", Source: "homebrew"},
	}
	got := selectInstalledAppsIn(apps, "/Users/tester")

	// Helper lives outside the user-facing directories and is excluded; the
	// duplicate Docker keeps the highest version; the Homebrew formula is
	// kept; results are name-sorted.
	want := []struct{ name, version string }{
		{"Docker", "4.30.0"},
		{"iTerm", "3.5.0"},
		{"openssl@3", "3.5.1"},
		{"Safari", "26.0"},
		{"System Settings", "26.0"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d apps, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].Name != w.name || got[i].Version != w.version {
			t.Errorf("app %d = %+v, want %s %s", i, got[i], w.name, w.version)
		}
	}
}

func TestSelectInstalledAppsInNoHome(t *testing.T) {
	apps := []App{
		{Name: "Docker", Version: "4.30.0", Path: "/Applications/Docker.app"},
	}
	if got := selectInstalledAppsIn(apps, ""); len(got) != 1 {
		t.Fatalf("empty home should not drop /Applications: %+v", got)
	}
}

func TestBuildItems(t *testing.T) {
	old := installedAt
	installedAt = func(path string) time.Time {
		if strings.Contains(path, "Docker") {
			return time.Date(2025, 3, 14, 0, 0, 0, 0, time.UTC)
		}
		return time.Time{}
	}
	t.Cleanup(func() { installedAt = old })

	apps := []App{
		{Name: "Docker", Version: "4.30.0", Path: "/Applications/Docker.app"},
		{Name: "Helper", Version: "1.0", Path: "/Library/Helper.app"},
	}
	exts := []extensions.Extension{
		{Browser: "Chrome", Name: "uBlock Origin", ID: "cjhl", Version: "1.56.0", Path: "/ext/cjhl/1.56.0"},
	}

	items := buildItems(apps, exts)
	if len(items) != 2 {
		t.Fatalf("got %d items, want 2: %+v", len(items), items)
	}

	docker, ublock := items[0], items[1]
	if docker.Kind != KindApplication || docker.Name != "Docker" || docker.Browser != "" {
		t.Errorf("docker item = %+v", docker)
	}
	if !docker.InstalledAt.Equal(time.Date(2025, 3, 14, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("docker installed date = %v", docker.InstalledAt)
	}
	if ublock.Kind != KindExtension || ublock.Browser != "Chrome" {
		t.Errorf("ublock item = %+v", ublock)
	}
	if !ublock.InstalledAt.IsZero() {
		t.Errorf("ublock should have no installed date, got %v", ublock.InstalledAt)
	}
}
