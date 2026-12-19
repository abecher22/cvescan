package sbom

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/abecher22/cvescan/internal/distro"
	"github.com/abecher22/cvescan/internal/extensions"
	"github.com/abecher22/cvescan/internal/inventory"
)

func TestPurl(t *testing.T) {
	cases := []struct {
		source, name, ver, want string
	}{
		{"pip", "requests", "2.28.0", "pkg:pypi/requests@2.28.0"},
		{"npm", "typescript", "5.3.3", "pkg:npm/typescript@5.3.3"},
		{"gem", "rails", "7.2.2", "pkg:gem/rails@7.2.2"},
		{"cargo", "ripgrep", "14.1.0", "pkg:cargo/ripgrep@14.1.0"},
		{"gobin", "github.com/foo/bar", "v1.0.0", "pkg:golang/github.com/foo/bar@v1.0.0"},
		{"homebrew", "openssl@3", "3.5.1", ""}, // no standard purl type
		{"apple", "Safari", "26.1", ""},
		{"extension", "uBlock Origin", "1.55.0", ""},
		{"pip", "", "1.0", ""}, // missing name
		{"pip", "x", "", ""},   // missing version
	}
	for _, tc := range cases {
		if got := purl(tc.source, tc.name, tc.ver); got != tc.want {
			t.Errorf("purl(%q, %q, %q) = %q, want %q", tc.source, tc.name, tc.ver, got, tc.want)
		}
	}
}

func TestComponentPURLDistro(t *testing.T) {
	ubuntu := distro.Identity{Family: "ubuntu", Release: "24.04"}
	fedora := distro.Identity{Family: "fedora", Release: "39"}
	cases := []struct {
		comp Component
		id   distro.Identity
		want string
	}{
		// A dpkg package is a deb purl: the family namespaces it, the
		// packaged version pins it, the release qualifies it.
		{Component{Name: "curl", PackageVersion: "8.5.0-2ubuntu10.4", Source: "dpkg"}, ubuntu,
			"pkg:deb/ubuntu/curl@8.5.0-2ubuntu10.4?distro=24.04"},
		// An rpm package is an rpm purl.
		{Component{Name: "curl", PackageVersion: "8.7.0-1.fc39", Source: "rpm"}, fedora,
			"pkg:rpm/fedora/curl@8.7.0-1.fc39?distro=39"},
		// A distro package with no packaged version falls back to upstream.
		{Component{Name: "vim", Version: "9.1.0", Source: "dpkg"}, ubuntu,
			"pkg:deb/ubuntu/vim@9.1.0?distro=24.04"},
		// No release leaves the qualifier off.
		{Component{Name: "curl", PackageVersion: "8.5.0-2", Source: "dpkg"},
			distro.Identity{Family: "ubuntu"}, "pkg:deb/ubuntu/curl@8.5.0-2"},
		// An unknown family, name, or version identifies nothing.
		{Component{Name: "curl", PackageVersion: "8.5.0", Source: "dpkg"}, distro.Identity{}, ""},
		{Component{Name: "", PackageVersion: "8.5.0", Source: "dpkg"}, ubuntu, ""},
		{Component{Name: "curl", Source: "dpkg"}, ubuntu, ""},
		// Language packages and applications route through the plain purl.
		{Component{Name: "requests", Version: "2.28.0", Source: "pip"}, ubuntu,
			"pkg:pypi/requests@2.28.0"},
		{Component{Name: "Safari", Version: "26.1", Source: "apple"}, ubuntu, ""},
	}
	for _, tc := range cases {
		if got := componentPURL(tc.comp, tc.id); got != tc.want {
			t.Errorf("componentPURL(%+v) = %q, want %q", tc.comp, got, tc.want)
		}
	}
}

func TestWriteSPDXDistroPURL(t *testing.T) {
	old := detectIdentity
	detectIdentity = func() distro.Identity {
		return distro.Identity{Family: "ubuntu", Release: "24.04"}
	}
	t.Cleanup(func() { detectIdentity = old })

	bundle := inventory.Bundle{
		Apps: []inventory.App{
			{Name: "curl", Version: "8.5.0", PackageVersion: "8.5.0-2ubuntu10.4", Source: "dpkg"},
		},
	}
	var buf bytes.Buffer
	if err := WriteSPDX(&buf, bundle); err != nil {
		t.Fatal(err)
	}
	var doc spdxDocument
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("SPDX output is not valid JSON: %v\n%s", err, buf.String())
	}
	if len(doc.Packages) != 1 {
		t.Fatalf("packages = %d, want 1", len(doc.Packages))
	}
	refs := doc.Packages[0].ExternalRefs
	if len(refs) != 1 || refs[0].ReferenceLocator != "pkg:deb/ubuntu/curl@8.5.0-2ubuntu10.4?distro=24.04" {
		t.Errorf("curl externalRefs = %+v, want the deb purl", refs)
	}
}

func TestWriteCycloneDXDistroPURL(t *testing.T) {
	old := detectIdentity
	detectIdentity = func() distro.Identity {
		return distro.Identity{Family: "fedora", Release: "39"}
	}
	t.Cleanup(func() { detectIdentity = old })

	bundle := inventory.Bundle{
		Apps: []inventory.App{
			{Name: "curl", Version: "8.7.0", PackageVersion: "8.7.0-1.fc39", Source: "rpm"},
		},
	}
	var buf bytes.Buffer
	if err := WriteCycloneDX(&buf, bundle); err != nil {
		t.Fatal(err)
	}
	var doc cycloneDocument
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("CycloneDX output is not valid JSON: %v\n%s", err, buf.String())
	}
	if len(doc.Components) != 1 {
		t.Fatalf("components = %d, want 1", len(doc.Components))
	}
	c := doc.Components[0]
	if c.PURL != "pkg:rpm/fedora/curl@8.7.0-1.fc39?distro=39" {
		t.Errorf("curl purl = %q, want the rpm purl", c.PURL)
	}
	if c.BOMRef != c.PURL {
		t.Errorf("bom-ref = %q, want the purl %q", c.BOMRef, c.PURL)
	}
}

func TestComponentType(t *testing.T) {
	library := []string{"homebrew", "pip", "npm", "gem", "cargo", "gobin", "dpkg", "rpm", "pacman"}
	for _, s := range library {
		if got := componentType(s); got != "library" {
			t.Errorf("componentType(%q) = %q, want library", s, got)
		}
	}
	application := []string{"apple", "disk", "snap", "flatpak", "extension"}
	for _, s := range application {
		if got := componentType(s); got != "application" {
			t.Errorf("componentType(%q) = %q, want application", s, got)
		}
	}
}

func TestBuildComponentsDedupesAndSorts(t *testing.T) {
	apps := []inventory.App{
		{Name: "openssl@3", Version: "3.5.1", Source: "homebrew"},
		{Name: "openssl@3", Version: "3.0.0", Source: "homebrew"}, // lower: dropped
		{Name: "requests", Version: "2.28.0", Source: "pip"},
		{Name: "certifi", Version: "2024.1.1", Source: "homebrew"},
		{Name: "Safari", Version: "26.1", Source: "apple", Path: "/Applications/Safari.app"},
	}
	exts := []extensions.Extension{
		{Name: "uBlock Origin", Version: "1.55.0", Browser: "Chrome"},
	}
	comps := BuildComponents(apps, exts)

	// openssl@3 keeps the higher version and appears once.
	var opensslCount int
	var certifiCount int
	for _, c := range comps {
		switch c.Name {
		case "openssl@3":
			opensslCount++
			if c.Version != "3.5.1" {
				t.Errorf("openssl@3 version = %q, want the higher 3.5.1", c.Version)
			}
		case "certifi":
			certifiCount++
		}
	}
	if opensslCount != 1 {
		t.Errorf("openssl@3 appears %d times, want 1 (deduped)", opensslCount)
	}
	if certifiCount != 1 {
		t.Errorf("certifi appears %d times, want 1", certifiCount)
	}
	// The extension is included with its browser.
	var foundExt bool
	for _, c := range comps {
		if c.Name == "uBlock Origin" {
			foundExt = true
			if c.Source != "extension" || c.Browser != "Chrome" {
				t.Errorf("extension component = %+v, want source=extension browser=Chrome", c)
			}
		}
	}
	if !foundExt {
		t.Error("the browser extension went missing")
	}
	// Sorted by name (case-insensitive).
	names := make([]string, len(comps))
	for i, c := range comps {
		names[i] = strings.ToLower(c.Name)
	}
	for i := 1; i < len(names); i++ {
		if names[i] < names[i-1] {
			t.Fatalf("components not sorted by name: %v", names)
		}
	}
}

func TestBuildComponentsSameNameDifferentSource(t *testing.T) {
	// "certifi" as a Homebrew formula and as a pip package are separate
	// pieces of software and are both kept.
	apps := []inventory.App{
		{Name: "certifi", Version: "2024.1.1", Source: "homebrew"},
		{Name: "certifi", Version: "2023.11.17", Source: "pip"},
	}
	comps := BuildComponents(apps, nil)
	if len(comps) != 2 {
		t.Fatalf("components = %+v, want 2 (one per source)", comps)
	}
}

func TestWriteSPDXStructure(t *testing.T) {
	bundle := inventory.Bundle{
		Apps: []inventory.App{
			{Name: "requests", Version: "2.28.0", Source: "pip"},
			{Name: "Safari", Version: "26.1", Source: "apple", Path: "/Applications/Safari.app"},
		},
		Extensions: []extensions.Extension{
			{Name: "uBlock Origin", Version: "1.55.0", Browser: "Chrome"},
		},
	}
	var buf bytes.Buffer
	if err := WriteSPDX(&buf, bundle); err != nil {
		t.Fatal(err)
	}
	var doc spdxDocument
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("SPDX output is not valid JSON: %v\n%s", err, buf.String())
	}
	if doc.SPDXID != "SPDXRef-DOCUMENT" || doc.SPDXVersion != "SPDX-2.3" {
		t.Errorf("document header = %+v", doc)
	}
	if doc.DataLicense != "CC0-1.0" || doc.Name == "" || doc.DocumentNamespace == "" {
		t.Errorf("missing required document fields: %+v", doc)
	}
	if len(doc.CreationInfo.Creators) == 0 || doc.CreationInfo.Created == "" {
		t.Errorf("missing creationInfo: %+v", doc.CreationInfo)
	}
	if len(doc.Packages) != 3 {
		t.Fatalf("packages = %d, want 3", len(doc.Packages))
	}
	// The pip package carries a purl external ref; the app does not.
	var pipPkg, safariPkg string
	for _, p := range doc.Packages {
		if p.Name == "requests" {
			pipPkg = p.VersionInfo
			if len(p.ExternalRefs) != 1 || p.ExternalRefs[0].ReferenceLocator != "pkg:pypi/requests@2.28.0" {
				t.Errorf("requests externalRefs = %+v, want the pypi purl", p.ExternalRefs)
			}
		}
		if p.Name == "Safari" {
			safariPkg = p.VersionInfo
			if len(p.ExternalRefs) != 0 {
				t.Errorf("Safari externalRefs = %+v, want none", p.ExternalRefs)
			}
		}
		if p.DownloadLocation != "NOASSERTION" {
			t.Errorf("package %q downloadLocation = %q, want NOASSERTION", p.Name, p.DownloadLocation)
		}
	}
	if pipPkg != "2.28.0" || safariPkg != "26.1" {
		t.Errorf("versions = %q/%q", pipPkg, safariPkg)
	}
	// SPDX IDs are unique.
	seen := make(map[string]bool)
	for _, p := range doc.Packages {
		if seen[p.SPDXID] {
			t.Errorf("duplicate SPDXID %q", p.SPDXID)
		}
		seen[p.SPDXID] = true
	}
}

func TestWriteCycloneDXStructure(t *testing.T) {
	bundle := inventory.Bundle{
		Apps: []inventory.App{
			{Name: "typescript", Version: "5.3.3", Source: "npm"},
			{Name: "Safari", Version: "26.1", Source: "apple", Path: "/Applications/Safari.app"},
		},
		Extensions: []extensions.Extension{
			{Name: "uBlock Origin", Version: "1.55.0", Browser: "Chrome"},
		},
	}
	var buf bytes.Buffer
	if err := WriteCycloneDX(&buf, bundle); err != nil {
		t.Fatal(err)
	}
	var doc cycloneDocument
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("CycloneDX output is not valid JSON: %v\n%s", err, buf.String())
	}
	if doc.BomFormat != "CycloneDX" || doc.SpecVersion != "1.5" || doc.Version != 1 {
		t.Errorf("document header = %+v", doc)
	}
	if doc.Metadata.Timestamp == "" {
		t.Error("missing metadata timestamp")
	}
	if len(doc.Components) != 3 {
		t.Fatalf("components = %d, want 3", len(doc.Components))
	}
	// The npm package is a library with a purl; the app is an application.
	var npm, safari *cycloneComponent
	for i := range doc.Components {
		c := &doc.Components[i]
		switch c.Name {
		case "typescript":
			npm = c
			if c.Type != "library" {
				t.Errorf("typescript type = %q, want library", c.Type)
			}
			if c.PURL != "pkg:npm/typescript@5.3.3" {
				t.Errorf("typescript purl = %q", c.PURL)
			}
			if c.BOMRef == "" {
				t.Error("typescript missing bom-ref")
			}
		case "Safari":
			safari = c
			if c.Type != "application" {
				t.Errorf("Safari type = %q, want application", c.Type)
			}
			if c.PURL != "" {
				t.Errorf("Safari purl = %q, want empty", c.PURL)
			}
		}
	}
	if npm == nil || safari == nil {
		t.Fatal("missing expected components")
	}
	// The extension records its browser as a property.
	for _, c := range doc.Components {
		if c.Name == "uBlock Origin" {
			var hasBrowser bool
			for _, p := range c.Properties {
				if p.Name == "cvescan:browser" && p.Value == "Chrome" {
					hasBrowser = true
				}
			}
			if !hasBrowser {
				t.Errorf("extension properties = %+v, want a cvescan:browser property", c.Properties)
			}
		}
	}
}

func TestWriteEmptyInventory(t *testing.T) {
	// An empty inventory still produces valid, well-formed documents.
	var spdxBuf, cdxBuf bytes.Buffer
	if err := WriteSPDX(&spdxBuf, inventory.Bundle{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(spdxBuf.String(), "SPDXRef-DOCUMENT") {
		t.Error("SPDX output missing the document header")
	}
	if err := WriteCycloneDX(&cdxBuf, inventory.Bundle{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cdxBuf.String(), "CycloneDX") {
		t.Error("CycloneDX output missing the bom format")
	}
}
