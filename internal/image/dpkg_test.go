package image

import "testing"

const dpkgStatusFixture = `Package: curl
Source: curl
Version: 1:7.88.1-10+deb12u10
Status: install ok installed
Description: command line tool for transferring data with URL syntax

Package: libcurl4
Source: curl
Version: 1:7.88.1-10+deb12u10
Status: install ok installed
Description: Easy to use client-side URL transfer library

Package: wget
Source: wget
Version: 1.21.3-1+deb12u1
Status: install ok installed
Description: utility to retrieve files from the web

Package: bash
Version: 5.2.15-2+deb12u1
Status: install ok installed
Description: GNU Bourne Again SHell

Package: vim-common
Source: vim
Version: 2:9.0.1378-2
Status: install ok installed
Description: Vi IMproved - an enhanced VI editor

Package: not-installed
Version: 1.0-1
Status: install ok not-installed
Description: a package that is not in the image

Package: half
Version: 1.0-1
Status: half-configured
Description: a half-configured package

Package: bogus
Description: a stanza without a Package or Version field
`

func TestParseDpkgStatus(t *testing.T) {
	pkgs := parseDpkgStatus(dpkgStatusFixture)

	byName := make(map[string]Pkg, len(pkgs))
	for _, p := range pkgs {
		byName[p.Name] = p
	}

	// Only the installed records survive.
	if len(pkgs) != 5 {
		t.Fatalf("got %d packages, want 5: %+v", len(pkgs), pkgs)
	}
	if _, ok := byName["not-installed"]; ok {
		t.Error("a not-installed package was kept")
	}
	if _, ok := byName["half"]; ok {
		t.Error("a half-configured package was kept")
	}
	if _, ok := byName["bogus"]; ok {
		t.Error("a stanza without Package/Version was kept")
	}

	// The upstream reduction: the epoch is dropped and dpkg breaks the
	// version apart at the last hyphen, so the Debian revision (and the
	// "+deb12u10" suffix inside it) is cut away.
	curl := byName["curl"]
	if curl.Version != "7.88.1" {
		t.Errorf("curl Version = %q, want %q", curl.Version, "7.88.1")
	}
	if curl.PackageVersion != "1:7.88.1-10+deb12u10" {
		t.Errorf("curl PackageVersion = %q, want the full dpkg form", curl.PackageVersion)
	}
	if curl.SourceName != "curl" {
		t.Errorf("curl SourceName = %q, want curl", curl.SourceName)
	}
	if curl.Source != "dpkg" {
		t.Errorf("curl Source = %q, want dpkg", curl.Source)
	}

	// A package without a Source field is keyed on its own name.
	bash := byName["bash"]
	if bash.SourceName != "bash" {
		t.Errorf("bash SourceName = %q, want bash", bash.SourceName)
	}
	if bash.Version != "5.2.15" {
		t.Errorf("bash Version = %q, want %q", bash.Version, "5.2.15")
	}

	// A source package that carries its own version in parentheses.
	vim := byName["vim-common"]
	if vim.SourceName != "vim" {
		t.Errorf("vim-common SourceName = %q, want vim", vim.SourceName)
	}
}

func TestParseDpkgStatusEpochAndRevision(t *testing.T) {
	// A version whose Debian revision follows the upstream one, an epoch
	// on a package with no Source, and a +really rollback.
	data := `Package: openssl
Version: 3:3.0.15-1~deb12u1
Status: install ok installed
Description: OpenSSL command line tool and library

Package: git
Source: git
Version: 1:2.39.5-0+deb12u1
Status: install ok installed
Description: the fast distributed version control system

Package: perl-base
Version: 5.36.0-7+really5.36.0-7
Status: install ok installed
Description: minimal Perl runtime
`
	pkgs := parseDpkgStatus(data)
	byName := make(map[string]Pkg, len(pkgs))
	for _, p := range pkgs {
		byName[p.Name] = p
	}
	if byName["openssl"].Version != "3.0.15" {
		t.Errorf("openssl Version = %q, want the upstream form without epoch or revision", byName["openssl"].Version)
	}
	if byName["git"].Version != "2.39.5" {
		t.Errorf("git Version = %q, want the upstream form without epoch or revision", byName["git"].Version)
	}
	// The +really convention: the true upstream version follows it — and
	// the last-hyphen cut lands on the revision that follows, leaving the
	// "5.36.0" part before "+really".
	if byName["perl-base"].Version != "5.36.0" {
		t.Errorf("perl-base Version = %q, want the +really reduction", byName["perl-base"].Version)
	}
}
