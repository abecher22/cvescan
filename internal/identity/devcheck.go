package identity

import (
	"os/exec"
	"strings"
)

// The developer cross-check suppresses name-collision false positives. An app
// whose name is a common word (Warp, Hermes, Puzzle, …) can match a CPE for a
// completely unrelated product made by a different company. By comparing the
// app's code-signing developer and bundle-identifier namespace against the CPE
// vendor, we keep only CPEs that plausibly belong to the app itself.

// orgSuffixes are company-name suffixes dropped when normalizing a name.
var orgSuffixes = map[string]bool{
	"inc": true, "incorporated": true, "llc": true, "corp": true,
	"corporation": true, "ltd": true, "limited": true, "co": true,
	"company": true, "gmbh": true, "plc": true, "nv": true, "ag": true,
	"sa": true, "srl": true, "bv": true, "ab": true, "oy": true,
}

// bundleTLDs are common leading bundle-identifier components.
var bundleTLDs = map[string]bool{
	"com": true, "org": true, "net": true, "dev": true, "io": true,
	"app": true, "edu": true, "gov": true, "me": true, "sh": true,
}

// canonicalOrg reduces a developer or vendor name to lowercase alphanumeric
// characters, dropping company suffixes and punctuation. For example
// "AgileBits Inc." and "duck duck go, inc." become "agilebits" and
// "duckduckgo".
func CanonicalOrg(s string) string {
	var b strings.Builder
	for _, w := range strings.Fields(strings.ToLower(s)) {
		w = strings.Trim(w, ".,;:")
		if w == "" || orgSuffixes[w] {
			continue
		}
		for _, r := range w {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// orgNameMatches reports whether two canonicalized organization names refer
// to the same entity: equal, or one containing the other (both at least four
// characters, to avoid trivial hits like "io" inside "version").
func orgNameMatches(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	if len(a) >= 4 && len(b) >= 4 && (strings.Contains(a, b) || strings.Contains(b, a)) {
		return true
	}
	return false
}

// bundleDeveloperToken returns the developer/namespace component of a bundle
// identifier — the first element after a leading TLD. For example
// "com.nousresearch.hermes.setup" yields "nousresearch". It deliberately
// ignores the trailing app-name elements so the app's own name cannot
// accidentally match an unrelated vendor.
func BundleDeveloperToken(bundleID string) string {
	fields := strings.Split(strings.ToLower(strings.TrimSpace(bundleID)), ".")
	if len(fields) > 1 && bundleTLDs[fields[0]] {
		fields = fields[1:]
	}
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// readBundleID reads CFBundleIdentifier from an app bundle, or "" on failure.
func readBundleID(bundlePath string) string {
	out, err := exec.Command("defaults", "read",
		bundlePath+"/Contents/Info", "CFBundleIdentifier").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// readCodeSignDeveloper returns the Developer ID Application name an app is
// signed by, or "" when it has none (Mac App Store, ad-hoc, or unsigned).
func readCodeSignDeveloper(bundlePath string) string {
	out, _ := exec.Command("codesign", "-dv", "--verbose=2", bundlePath).CombinedOutput()
	const prefix = "Authority=Developer ID Application:"
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			name := strings.TrimPrefix(line, prefix)
			if i := strings.Index(name, " ("); i >= 0 {
				name = name[:i]
			}
			return strings.TrimSpace(name)
		}
	}
	return ""
}

// vendorMatchesIdentity is the pure decision: does the CPE vendor plausibly
// belong to the app described by signer and bundleID? It accepts when either
// identity matches the vendor, and also accepts whenever an identity could not
// be determined, so uncertainty never suppresses a finding.
func VendorMatchesIdentity(signer, bundleID, vendor string) bool {
	v := CanonicalOrg(vendor)
	if v == "" {
		return true
	}
	s := CanonicalOrg(signer)
	b := CanonicalOrg(BundleDeveloperToken(bundleID))
	if orgNameMatches(s, v) {
		return true
	}
	if orgNameMatches(b, v) {
		return true
	}
	if s == "" || b == "" {
		return true // incomplete identity: do not suppress
	}
	return false
}

// vendorPlausiblyMatchesApp applies vendorMatchesIdentity to the app at
// bundlePath. The bundle identifier is checked first so the slower codesign
// call is only made when the bundle namespace does not already match.
func VendorPlausiblyMatchesApp(bundlePath, vendor string) bool {
	v := CanonicalOrg(vendor)
	if v == "" {
		return true
	}
	b := CanonicalOrg(BundleDeveloperToken(readBundleID(bundlePath)))
	if orgNameMatches(b, v) {
		return true
	}
	s := CanonicalOrg(readCodeSignDeveloper(bundlePath))
	if orgNameMatches(s, v) {
		return true
	}
	if s == "" || b == "" {
		return true
	}
	return false
}
