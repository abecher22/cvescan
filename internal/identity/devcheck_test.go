package identity

import "testing"

func TestCanonicalOrg(t *testing.T) {
	cases := map[string]string{
		"AgileBits Inc.":     "agilebits",
		"duck duck go, inc.": "duckduckgo",
		"Foo LLC":            "foo",
		"Bar Corporation":    "bar",
		"":                   "",
		"Acme GmbH":          "acme",
	}
	for in, want := range cases {
		if got := CanonicalOrg(in); got != want {
			t.Errorf("CanonicalOrg(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBundleDeveloperToken(t *testing.T) {
	cases := map[string]string{
		"com.nousresearch.hermes.setup": "nousresearch",
		"org.example.app":               "example",
		"app.foo.bar":                   "foo",
		"nousresearch.hermes":           "nousresearch",
		"":                              "",
	}
	for in, want := range cases {
		if got := BundleDeveloperToken(in); got != want {
			t.Errorf("BundleDeveloperToken(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestVendorMatchesIdentityRejectsCollisions(t *testing.T) {
	// Known signer/bundle for one product, unrelated CPE vendor.
	if VendorMatchesIdentity("Warp.dev, Inc", "dev.warp.Warp-Stable", "cloudflare") {
		t.Fatal("expected cloudflare vendor to be rejected for Warp.dev identity")
	}
	if VendorMatchesIdentity("Hermes Developer", "com.nousresearch.hermes", "facebook") {
		t.Fatal("expected facebook vendor to be rejected for nousresearch identity")
	}
}

func TestVendorMatchesIdentityAcceptsGenuine(t *testing.T) {
	if !VendorMatchesIdentity("AgileBits Inc.", "com.agilebits.onepassword7", "agilebits") {
		t.Fatal("expected agilebits vendor to match AgileBits identity")
	}
	if !VendorMatchesIdentity("Duck Duck Go, Inc.", "com.duckduckgo.macos.browser", "duckduckgo") {
		t.Fatal("expected duckduckgo vendor to match DuckDuckGo identity")
	}
}

func TestVendorMatchesIdentityUncertainAccepts(t *testing.T) {
	// Incomplete identity must not suppress findings.
	if !VendorMatchesIdentity("", "", "anything") {
		t.Fatal("empty identity should accept")
	}
	if !VendorMatchesIdentity("", "com.unknown.app", "vendor") {
		t.Fatal("missing signer with non-matching bundle still accepts when either side empty after canonicalization path")
	}
	// When both identities are present and neither matches, reject.
	if VendorMatchesIdentity("Acme Inc", "com.acme.app", "othercorp") {
		t.Fatal("expected rejection when both identities disagree with vendor")
	}
}
