// Package sbom writes the installed-software inventory as a Software Bill of
// Materials (SBOM): an SPDX 2.3 or CycloneDX 1.5 JSON document describing
// every piece of software enumerated on the machine — applications, Homebrew
// formulae, distro packages, language packages, and browser extensions.
//
// The SBOM describes what is installed, not what is vulnerable: it is the
// inventory a vulnerability scanner or supply-chain tool consumes. Language
// packages carry a Package URL (purl) for their ecosystem, and distro packages
// carry a deb or rpm purl qualified by the distribution release — the
// identifiers dependency tooling matches advisories against; the remaining
// sources have no standard purl type and are listed by name and version alone.
package sbom

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/abecher22/cvescan/internal/distro"
	"github.com/abecher22/cvescan/internal/extensions"
	"github.com/abecher22/cvescan/internal/inventory"
	"github.com/abecher22/cvescan/internal/version"
)

// Component is one piece of installed software in the SBOM.
type Component struct {
	Name    string
	Version string
	// PackageVersion is the packaged version for distro packages (dpkg,
	// rpm) — the form their Package URL is written against. Empty for the
	// other sources.
	PackageVersion string
	// Source is the inventory source the software came from (homebrew, pip,
	// apple, disk, dpkg, …); it decides the purl and the component type.
	Source string
	// Kind is "application" or "extension".
	Kind string
	// Browser names the browser hosting the extension; "" otherwise.
	Browser string
}

// BuildComponents turns an enumerated inventory into the SBOM component list:
// every application and package, plus every browser extension, de-duplicated
// by name and source (the highest version kept when the same name and source
// appear twice) and sorted by name.
func BuildComponents(apps []inventory.App, exts []extensions.Extension) []Component {
	byKey := make(map[string]Component, len(apps)+len(exts))
	var order []string
	add := func(key string, comp Component) {
		if cur, ok := byKey[key]; ok {
			if version.Compare(comp.Version, cur.Version) <= 0 {
				return // keep the higher version already stored
			}
		} else {
			order = append(order, key)
		}
		byKey[key] = comp
	}
	for _, a := range apps {
		add("app\x00"+strings.ToLower(a.Name)+"\x00"+a.Source, Component{
			Name:           a.Name,
			Version:        a.Version,
			PackageVersion: a.PackageVersion,
			Source:         a.Source,
			Kind:           inventory.KindApplication,
		})
	}
	for _, e := range exts {
		add("ext\x00"+strings.ToLower(e.Name)+"\x00"+strings.ToLower(e.Browser), Component{
			Name:    e.Name,
			Version: e.Version,
			Source:  "extension",
			Kind:    inventory.KindExtension,
			Browser: e.Browser,
		})
	}
	comps := make([]Component, 0, len(order))
	for _, key := range order {
		comps = append(comps, byKey[key])
	}
	sort.Slice(comps, func(i, j int) bool {
		ni, nj := strings.ToLower(comps[i].Name), strings.ToLower(comps[j].Name)
		if ni != nj {
			return ni < nj
		}
		return comps[i].Source < comps[j].Source
	})
	return comps
}

// detectIdentity is the distribution identity seam: tests replace it so the
// deb and rpm Package URLs are built from a fixture instead of the host's
// /etc/os-release.
var detectIdentity = distro.DetectIdentity

// purl returns the Package URL identifying a language package in its
// ecosystem, or "" when the source has no standard purl type. Only the
// language package managers map to a purl type; applications, formulae, and
// extensions are listed by name and version alone. Distro packages are handled
// by componentPURL instead.
func purl(source, name, ver string) string {
	var ptype string
	switch source {
	case "pip":
		ptype = "pypi"
	case "npm":
		ptype = "npm"
	case "gem":
		ptype = "gem"
	case "cargo":
		ptype = "cargo"
	case "gobin":
		ptype = "golang"
	default:
		return ""
	}
	if strings.TrimSpace(name) == "" || strings.TrimSpace(ver) == "" {
		return ""
	}
	return "pkg:" + ptype + "/" + name + "@" + ver
}

// componentPURL returns the Package URL identifying a component, or "" when
// its source has no standard purl type. Language packages map to their
// ecosystem's type; distro packages map to the deb or rpm type, written
// against the packaged version and qualified by the distribution release.
func componentPURL(comp Component, id distro.Identity) string {
	switch comp.Source {
	case "dpkg":
		return distroPURL("deb", comp.Name, packagedVersion(comp), id)
	case "rpm":
		return distroPURL("rpm", comp.Name, packagedVersion(comp), id)
	default:
		return purl(comp.Source, comp.Name, comp.Version)
	}
}

// packagedVersion is the version a distro package's Package URL is written
// against: the packaged version, falling back to the upstream one when the
// package manager recorded no packaged form.
func packagedVersion(comp Component) string {
	if strings.TrimSpace(comp.PackageVersion) != "" {
		return comp.PackageVersion
	}
	return comp.Version
}

// distroPURL builds a deb or rpm Package URL: the distribution family
// namespaces it, the packaged version pins it, and the release qualifies it.
// It returns "" when the name, version, or family is unknown — a purl without
// them would identify nothing.
func distroPURL(ptype, name, ver string, id distro.Identity) string {
	if strings.TrimSpace(name) == "" || strings.TrimSpace(ver) == "" ||
		strings.TrimSpace(id.Family) == "" {
		return ""
	}
	p := "pkg:" + ptype + "/" + id.Family + "/" + name + "@" + ver
	if id.Release != "" {
		p += "?distro=" + id.Release
	}
	return p
}

// componentType maps an inventory source to a CycloneDX component type: code
// installed by a package manager is a library; application bundles, sandboxed
// apps, and browser extensions are applications.
func componentType(source string) string {
	switch source {
	case "homebrew", "pip", "npm", "gem", "cargo", "gobin", "dpkg", "rpm", "pacman":
		return "library"
	default:
		return "application"
	}
}

// WriteSPDX writes the inventory as an SPDX 2.3 JSON document.
func WriteSPDX(w io.Writer, bundle inventory.Bundle) error {
	comps := BuildComponents(bundle.Apps, bundle.Extensions)
	id := detectIdentity()
	doc := spdxDocument{
		SPDXID:            "SPDXRef-DOCUMENT",
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		Name:              "cvescan-inventory",
		DocumentNamespace: "https://spdx.org/spdxdocs/cvescan-" + newDocumentID(),
		CreationInfo: spdxCreationInfo{
			Created:  time.Now().UTC().Format(time.RFC3339),
			Creators: []string{"Tool: cvescan-" + version.AppVersion},
		},
		Packages: make([]spdxPackage, 0, len(comps)),
	}
	for i, comp := range comps {
		pkg := spdxPackage{
			SPDXID:           fmt.Sprintf("SPDXRef-Package-%04d", i+1),
			Name:             comp.Name,
			VersionInfo:      comp.Version,
			DownloadLocation: "NOASSERTION",
			FilesAnalyzed:    false,
		}
		if p := componentPURL(comp, id); p != "" {
			pkg.ExternalRefs = []spdxExternalRef{{
				ReferenceCategory: "PACKAGE-MANAGER",
				ReferenceType:     "purl",
				ReferenceLocator:  p,
			}}
		}
		doc.Packages = append(doc.Packages, pkg)
	}
	return writeJSON(w, doc)
}

// WriteCycloneDX writes the inventory as a CycloneDX 1.5 JSON document.
func WriteCycloneDX(w io.Writer, bundle inventory.Bundle) error {
	comps := BuildComponents(bundle.Apps, bundle.Extensions)
	id := detectIdentity()
	doc := cycloneDocument{
		BomFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: cycloneMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
		Components: make([]cycloneComponent, 0, len(comps)),
	}
	for _, comp := range comps {
		cc := cycloneComponent{
			Type:    componentType(comp.Source),
			Name:    comp.Name,
			Version: comp.Version,
			Properties: []cycloneProperty{
				{Name: "cvescan:source", Value: comp.Source},
			},
		}
		if p := componentPURL(comp, id); p != "" {
			cc.PURL = p
			cc.BOMRef = p
		}
		if comp.Browser != "" {
			cc.Properties = append(cc.Properties, cycloneProperty{
				Name: "cvescan:browser", Value: comp.Browser,
			})
		}
		doc.Components = append(doc.Components, cc)
	}
	return writeJSON(w, doc)
}

// writeJSON encodes doc as indented JSON.
func writeJSON(w io.Writer, doc any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// newDocumentID returns a random hex identifier that makes an SPDX document
// namespace unique across runs.
func newDocumentID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return hex.EncodeToString(b)
}

// ---------------------------------------------------------------------------
// SPDX 2.3 document types
// ---------------------------------------------------------------------------

type spdxDocument struct {
	SPDXID            string           `json:"SPDXID"`
	SPDXVersion       string           `json:"spdxVersion"`
	DataLicense       string           `json:"dataLicense"`
	Name              string           `json:"name"`
	DocumentNamespace string           `json:"documentNamespace"`
	CreationInfo      spdxCreationInfo `json:"creationInfo"`
	Packages          []spdxPackage    `json:"packages"`
}

type spdxCreationInfo struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type spdxPackage struct {
	SPDXID           string            `json:"SPDXID"`
	Name             string            `json:"name"`
	VersionInfo      string            `json:"versionInfo,omitempty"`
	DownloadLocation string            `json:"downloadLocation"`
	FilesAnalyzed    bool              `json:"filesAnalyzed"`
	ExternalRefs     []spdxExternalRef `json:"externalRefs,omitempty"`
}

type spdxExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

// ---------------------------------------------------------------------------
// CycloneDX 1.5 document types
// ---------------------------------------------------------------------------

type cycloneDocument struct {
	BomFormat   string             `json:"bomFormat"`
	SpecVersion string             `json:"specVersion"`
	Version     int                `json:"version"`
	Metadata    cycloneMetadata    `json:"metadata"`
	Components  []cycloneComponent `json:"components"`
}

type cycloneMetadata struct {
	Timestamp string `json:"timestamp"`
}

type cycloneComponent struct {
	Type       string            `json:"type"`
	BOMRef     string            `json:"bom-ref,omitempty"`
	Name       string            `json:"name"`
	Version    string            `json:"version,omitempty"`
	PURL       string            `json:"purl,omitempty"`
	Properties []cycloneProperty `json:"properties,omitempty"`
}

type cycloneProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
