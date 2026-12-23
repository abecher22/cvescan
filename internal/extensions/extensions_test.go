package extensions

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func buildXPI(t *testing.T, path string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zw := zip.NewWriter(f)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestListExtensionsInChromiumProfiles(t *testing.T) {
	root := t.TempDir()
	extDir := filepath.Join(root, "Google/Chrome/Default/Extensions/abcdefghijklmnop/1.2.3_0")
	mustWriteFile(t, filepath.Join(extDir, "manifest.json"), `{"name":"Test Ext","version":"1.2.3"}`)

	exts := ListIn(root)
	if len(exts) != 1 {
		t.Fatalf("got %d exts: %+v", len(exts), exts)
	}
	e := exts[0]
	if e.Browser != "Chrome" || e.Name != "Test Ext" || e.Version != "1.2.3" || e.ID != "abcdefghijklmnop" {
		t.Fatalf("unexpected ext: %+v", e)
	}
}

func TestChromiumExtensionsNestedUserData(t *testing.T) {
	root := t.TempDir()
	extDir := filepath.Join(root, "Arc/User Data/Default/Extensions/nestedid/2.0.0_0")
	mustWriteFile(t, filepath.Join(extDir, "manifest.json"), `{"name":"Arc Ext","version":"2.0.0"}`)

	exts := ListIn(root)
	found := false
	for _, e := range exts {
		if e.Browser == "Arc" && e.Name == "Arc Ext" {
			found = true
		}
	}
	if !found {
		t.Fatalf("nested Arc extension not found: %+v", exts)
	}
}

func TestListExtensionsInFirefox(t *testing.T) {
	root := t.TempDir()
	xpi := filepath.Join(root, "Firefox/Profiles/abcd.default/extensions/addon@example.com.xpi")
	buildXPI(t, xpi, map[string]string{
		"manifest.json": `{"name":"FF Addon","version":"3.1.0","browser_specific_settings":{"gecko":{"id":"addon@example.com"}}}`,
	})

	exts := ListIn(root)
	if len(exts) != 1 {
		t.Fatalf("got %d exts: %+v", len(exts), exts)
	}
	e := exts[0]
	if e.Browser != "Firefox" || e.Name != "FF Addon" || e.Version != "3.1.0" {
		t.Fatalf("unexpected: %+v", e)
	}
}

func TestLinuxExtensionsChromium(t *testing.T) {
	config, home := t.TempDir(), t.TempDir()
	extDir := filepath.Join(config, "google-chrome", "Default", "Extensions", "abcdefghijklmnop", "1.2.3_0")
	mustWriteFile(t, filepath.Join(extDir, "manifest.json"), `{"name":"Test Ext","version":"1.2.3"}`)

	exts := linuxExtensions(config, home)
	if len(exts) != 1 {
		t.Fatalf("got %d exts: %+v", len(exts), exts)
	}
	e := exts[0]
	if e.Browser != "Chrome" || e.Name != "Test Ext" || e.Version != "1.2.3" || e.ID != "abcdefghijklmnop" {
		t.Fatalf("unexpected ext: %+v", e)
	}
}

func TestLinuxExtensionsFirefoxRoots(t *testing.T) {
	config, home := t.TempDir(), t.TempDir()
	// The native and the snap roots each hold a different profile;
	// profiles.ini is a file alongside them and must be skipped.
	native := filepath.Join(home, ".mozilla", "firefox", "abcd.default", "extensions", "native@example.com.xpi")
	snap := filepath.Join(home, "snap", "firefox", "common", ".mozilla", "firefox", "efgh.default", "extensions", "snap@example.org.xpi")
	buildXPI(t, native, map[string]string{
		"manifest.json": `{"name":"Native Addon","version":"3.1.0","browser_specific_settings":{"gecko":{"id":"native@example.com"}}}`,
	})
	buildXPI(t, snap, map[string]string{
		"manifest.json": `{"name":"Snap Addon","version":"1.0.0","browser_specific_settings":{"gecko":{"id":"snap@example.org"}}}`,
	})
	mustWriteFile(t, filepath.Join(home, ".mozilla", "firefox", "profiles.ini"), "[Profile0]\n")

	exts := linuxExtensions(config, home)
	if len(exts) != 2 {
		t.Fatalf("got %d exts, want 2 (one per root): %+v", len(exts), exts)
	}
	names := []string{exts[0].Name, exts[1].Name}
	if names[0] != "Native Addon" || names[1] != "Snap Addon" {
		t.Fatalf("unexpected: %+v", exts)
	}
}

func TestLinuxExtensionsChromiumSandboxRoots(t *testing.T) {
	config, home := t.TempDir(), t.TempDir()
	// The snap and the flatpak sandboxes each hold a browser profile with
	// an extension under the browser's config directory.
	snap := filepath.Join(home, "snap", "brave", "current", ".config", "BraveSoftware", "Brave-Browser", "Default", "Extensions", "aaabbbb", "1.0.0_0")
	flatpakBrave := filepath.Join(home, ".var", "app", "com.brave.Browser", "config", "BraveSoftware", "Brave-Browser", "Default", "Extensions", "ccccddd", "2.0.0_0")
	flatpakChromium := filepath.Join(home, ".var", "app", "org.chromium.Chromium", "config", "chromium", "Default", "Extensions", "eeeefff", "3.0.0_0")
	mustWriteFile(t, filepath.Join(snap, "manifest.json"), `{"name":"Snap Ext","version":"1.0.0"}`)
	mustWriteFile(t, filepath.Join(flatpakBrave, "manifest.json"), `{"name":"Flatpak Ext","version":"2.0.0"}`)
	mustWriteFile(t, filepath.Join(flatpakChromium, "manifest.json"), `{"name":"Flatpak Chromium Ext","version":"3.0.0"}`)

	exts := linuxExtensions(config, home)
	if len(exts) != 3 {
		t.Fatalf("got %d exts, want 3 (one per sandbox): %+v", len(exts), exts)
	}
	// Sorted by browser then name: the two Brave entries first, then Chromium.
	want := []string{"Flatpak Ext", "Snap Ext", "Flatpak Chromium Ext"}
	for i, name := range want {
		if exts[i].Name != name {
			t.Fatalf("ext %d = %q, want %q: %+v", i, exts[i].Name, name, exts)
		}
	}
	if exts[0].Browser != "Brave" || exts[2].Browser != "Chromium" {
		t.Fatalf("unexpected browsers: %+v", exts)
	}
}

func TestDedupeExtensions(t *testing.T) {
	in := []Extension{
		{Browser: "Chrome", ID: "a", Version: "1", Name: "A"},
		{Browser: "Chrome", ID: "a", Version: "1", Name: "A"},
		{Browser: "Chrome", ID: "b", Version: "1", Name: "B"},
	}
	out := dedupeExtensions(in)
	if len(out) != 2 {
		t.Fatalf("got %d, want 2", len(out))
	}
}

func TestDedupeExtensionsKeepsHighestVersion(t *testing.T) {
	in := []Extension{
		{Browser: "Chrome", ID: "a", Version: "0.3.1", Name: "A"},
		{Browser: "Chrome", ID: "a", Version: "0.4.0", Name: "A"},
		{Browser: "Chrome", ID: "a", Version: "1.56.0", Name: "A"},
		{Browser: "Firefox", ID: "a", Version: "2.0", Name: "A"},
	}
	out := dedupeExtensions(in)
	if len(out) != 2 {
		t.Fatalf("got %d, want 2: %+v", len(out), out)
	}
	// The same ID in more than one version folder collapses to the
	// highest version; the same ID in another browser is kept separately.
	for _, e := range out {
		switch e.Browser {
		case "Chrome":
			if e.Version != "1.56.0" {
				t.Fatalf("chrome kept %s, want 1.56.0", e.Version)
			}
		case "Firefox":
			if e.Version != "2.0" {
				t.Fatalf("firefox kept %s, want 2.0", e.Version)
			}
		default:
			t.Fatalf("unexpected browser %q", e.Browser)
		}
	}
}
