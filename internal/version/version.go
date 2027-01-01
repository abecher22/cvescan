package version

import (
	"strconv"
	"strings"
)

// AppVersion is the cvescan release version. The TUI header shows it in
// small print, and --version prints it. Release builds stamp the git tag
// in via -ldflags "-X <module>/internal/version.AppVersion=<version>" (the
// module is github.com/abecher22/cvescan); the default is what a plain
// development build reports.
var AppVersion = "0.1.0-dev"

// Normalize strips leading non-numeric junk that system_profiler sometimes
// includes in the version field, e.g. "Adobe Updater 6.2.0.1474" becomes
// "6.2.0.1474".
func Normalize(v string) string {
	v = strings.TrimSpace(v)
	for i, r := range v {
		if r >= '0' && r <= '9' {
			if i > 0 {
				v = v[i:]
			}
			break
		}
	}
	return v
}

// DebianUpstream reduces a dpkg version to the upstream form NVD CPE ranges
// are written against. A dpkg version is
// "[epoch:]upstream_version[-debian_revision]" (deb-version(7)): the epoch is
// dropped, and dpkg itself breaks the version apart at the last hyphen to
// separate the upstream version from the Debian revision. The "+really"
// rollback convention is honored: the part following it is the true upstream
// version.
func DebianUpstream(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		if _, err := strconv.ParseUint(v[:i], 10, 64); err == nil {
			v = v[i+1:]
		}
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	if i := strings.LastIndex(v, "+really"); i >= 0 {
		v = v[i+len("+really"):]
	}
	return v
}

// Compare compares two version strings, returning -1, 0 or 1.
//
// Versions are parsed semver-style: an optional leading "v" (only when
// followed by a digit), a dot-separated numeric core, an optional "-"
// pre-release part, and optional "+build" metadata, which is ignored per
// semver §10. Each core component is split into a leading numeric prefix
// and a trailing suffix; the prefixes are compared numerically and, when
// equal, the suffixes are compared lexicographically with a bare component
// ranking above a suffixed one (so "26" > "26h1"). Missing components are
// treated as "0".
//
// When the cores are equal, the pre-release decides: a pre-release version
// ranks below the release (1.2.3-rc1 < 1.2.3), fixing the old behavior
// where the hyphen made the whole component lexicographic and ordered an
// RC after the final release. Pre-release identifiers are compared per
// semver §11: numeric identifiers rank below alphanumeric ones, numeric
// identifiers compare numerically (007 == 7), and fewer dot-separated
// fields rank lower when all shared identifiers are equal.
func Compare(a, b string) int {
	ac, ap := splitVersion(a)
	bc, bp := splitVersion(b)
	if c := compareCores(ac, bc); c != 0 {
		return c
	}
	// Cores are equal: the pre-release part decides, if any.
	switch {
	case ap == "" && bp == "":
		return 0
	case ap == "":
		return 1 // the release outranks any pre-release
	case bp == "":
		return -1
	}
	return comparePre(ap, bp)
}

// splitVersion trims a version, strips an optional leading v/V when
// followed by a digit (so "v1.2.3" equals "1.2.3", consistent with
// Normalize), drops +build metadata at the first "+", and splits off the
// pre-release part at the first "-" of the remainder.
func splitVersion(v string) (core, pre string) {
	v = strings.TrimSpace(v)
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		v = v[1:]
	}
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

// compareCores compares two dot-separated core strings, treating missing
// components as "0".
func compareCores(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		ac, bc := "0", "0"
		if i < len(as) && as[i] != "" {
			ac = as[i]
		}
		if i < len(bs) && bs[i] != "" {
			bc = bs[i]
		}
		if c := compareComponent(ac, bc); c != 0 {
			return c
		}
	}
	return 0
}

// comparePre compares two pre-release strings per semver §11: dot-
// separated identifiers compared left to right, with a shorter identifier
// list ranking lower when all shared identifiers are equal.
func comparePre(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	n := len(as)
	if len(bs) < n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		if c := comparePreIdent(as[i], bs[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	}
	return 0
}

// comparePreIdent compares one pair of pre-release identifiers. Numeric
// identifiers (digits only) rank below alphanumeric ones.
func comparePreIdent(a, b string) int {
	an, aNum := numericIdent(a)
	bn, bNum := numericIdent(b)
	switch {
	case aNum && !bNum:
		return -1
	case !aNum && bNum:
		return 1
	}
	if aNum {
		return compareNumeric(an, bn)
	}
	return strings.Compare(a, b)
}

// numericIdent reports whether s is a non-empty run of ASCII digits and
// returns it with leading zeros stripped.
func numericIdent(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", false
		}
	}
	i := 0
	for i < len(s)-1 && s[i] == '0' {
		i++
	}
	return s[i:], true
}

// compareNumeric compares two digit-only strings numerically without
// parsing them, so arbitrarily long numbers are safe: after leading-zero
// stripping, the longer one is larger, and equal-length ones compare
// lexicographically.
func compareNumeric(a, b string) int {
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return strings.Compare(a, b)
}

// compareComponent compares one core component by splitting it into a
// leading numeric prefix and a trailing suffix: the prefixes are compared
// by value and, when equal, the suffixes are compared lexicographically
// with a bare component ranking above a suffixed one (so "26" > "26h1").
// This keeps numeric releases like "26.5.0" above half-year release
// streams like "26h1" that share the same numeric core, instead of falling
// back to lexicographic order where "26" < "26h1". A component with no
// numeric prefix ("abc") ranks below one with a numeric prefix.
func compareComponent(a, b string) int {
	an, as := splitNumericPrefix(a)
	bn, bs := splitNumericPrefix(b)
	switch {
	case an != "" && bn == "":
		return 1
	case an == "" && bn != "":
		return -1
	case an != "" && bn != "":
		if c := compareNumeric(an, bn); c != 0 {
			return c
		}
	}
	// Equal numeric prefixes (or both empty): a bare component outranks a
	// suffixed one; the rest is compared lexicographically.
	switch {
	case as == "" && bs != "":
		return 1
	case as != "" && bs == "":
		return -1
	}
	return strings.Compare(as, bs)
}

// splitNumericPrefix splits s into its leading run of digits and the
// remainder, stripping leading zeros from the numeric part. It returns
// ("", s) unchanged when s does not start with a digit.
func splitNumericPrefix(s string) (num, rest string) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return "", s
	}
	num = strings.TrimLeft(s[:i], "0")
	if num == "" {
		num = "0"
	}
	return num, s[i:]
}
