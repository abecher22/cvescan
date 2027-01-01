package version

import (
	"strings"
	"testing"
)

// FuzzCompare checks the properties version.Compare must satisfy for every
// input pair: it never panics, only answers -1, 0, or 1, is reflexive, and
// is antisymmetric.
func FuzzCompare(f *testing.F) {
	seeds := [][2]string{
		{"1.2.3", "1.2.4"},
		{"1.2", "1.2.0"},
		{"", "0"},
		{"10.0", "9.9"},
		{"abc", "abd"},
		{"1.2.3-rc1", "1.2.3"},
		{"20231129", "77.0"},
		{"1.2.3 ", " 1.2.3"},
		{"v1.2.3", "1.2.3"},
		{"007", "7"},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1])
	}

	f.Fuzz(func(t *testing.T, a, b string) {
		ab, ba := Compare(a, b), Compare(b, a)
		if ab < -1 || ab > 1 {
			t.Fatalf("Compare(%q, %q) = %d, want -1, 0, or 1", a, b, ab)
		}
		if ab != -ba {
			t.Fatalf("Compare(%q, %q) = %d but Compare(%q, %q) = %d: not antisymmetric", a, b, ab, b, a, ba)
		}
		if got := Compare(a, a); got != 0 {
			t.Fatalf("Compare(%q, %q) = %d, want 0: not reflexive", a, a, got)
		}
	})
}

// TestCompareSemver checks the ordering rules Compare implements: a
// pre-release ranks below its release, build metadata is ignored, "v"
// prefixes are equal to unprefixed versions, and pre-release identifiers
// follow semver §11.
func TestCompareSemver(t *testing.T) {
	cases := []struct {
		name string
		a, b string
		want int
	}{
		// The core fix: an RC ranks below the final release, the way
		// the old dot-splitting comparison got backwards.
		{"rc below release", "1.2.3-rc1", "1.2.3", -1},
		{"release above rc", "1.2.3", "1.2.3-rc1", 1},
		{"alpha below beta below rc below release", "1.0.0-alpha", "1.0.0-beta", -1},
		{"beta below rc", "1.0.0-beta", "1.0.0-rc.1", -1},
		{"rc below release dotted", "1.0.0-rc.1", "1.0.0", -1},
		{"rc versions ordered", "1.2.3-rc1", "1.2.3-rc2", -1},
		// Leading v is cosmetic.
		{"v prefix equal", "v1.2.3", "1.2.3", 0},
		{"V prefix equal", "V1.2.3", "1.2.3", 0},
		{"v prefix with prerelease", "v1.2.3-rc1", "1.2.3-rc1", 0},
		// Build metadata is ignored per semver §10.
		{"build metadata ignored", "1.2.3+build1", "1.2.3", 0},
		{"build metadata equal", "1.2.3+build1", "1.2.3+build2", 0},
		{"build after prerelease", "1.2.3-rc1+exp.sha.5114f85", "1.2.3-rc1", 0},
		{"prerelease still below release with build", "1.2.3-rc1+build", "1.2.3", -1},
		// Missing components are zero.
		{"missing components", "1.0", "1.0.0", 0},
		{"numeric cores", "1.2", "1.10", -1},
		{"numeric cores major", "2.0", "1.9.9", 1},
		{"zero-padded equal", "007", "7", 0},
		{"empty equals zero", "", "0", 0},
		// Pre-release identifier rules (semver §11).
		{"numeric identifier ranks below alphanumeric", "1.0.0-1", "1.0.0-alpha", -1},
		{"numeric identifiers compared numerically", "1.0.0-rc.007", "1.0.0-rc.7", 0},
		{"numeric identifier magnitude", "1.0.0-rc.2", "1.0.0-rc.11", -1},
		{"fewer fields rank lower", "1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"alphanumeric compared lexically", "1.0.0-alpha.beta", "1.0.0-alpha.beta.1", -1},
		// Whitespace and non-numeric junk keep working.
		{"whitespace trimmed", "1.2.3 ", " 1.2.3", 0},
		{"lexicographic fallback", "abc", "abd", -1},
		{"date-like cores", "20231129", "77.0", 1},
		// Half-year release streams (VMware Fusion style).
		{"numeric release above half-year stream", "26.5.0", "26h1", 1},
		{"numeric release above half-year update", "26.5.0", "26h1u1", 1},
		{"half-year stream below next", "25h2", "26h1", -1},
		{"half-year update above base", "26h1", "26h1u1", -1},
		{"half-year update below next stream", "26h1u1", "26h2", -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Compare(tc.a, tc.b); got != tc.want {
				t.Errorf("Compare(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
			}
			if got := Compare(tc.b, tc.a); got != -tc.want {
				t.Errorf("Compare(%q, %q) = %d, want %d (antisymmetry)", tc.b, tc.a, got, -tc.want)
			}
		})
	}
}

// FuzzNormalize checks that Normalize never panics, is idempotent, and
// either returns its input unchanged (when it holds no digits at all) or a
// string that starts with a digit.
func FuzzNormalize(f *testing.F) {
	seeds := []string{
		"6.2.0.1474",
		"Adobe Updater 6.2.0.1474",
		"",
		"   ",
		"v1.2.3",
		"138.0.4-1",
		"no digits here",
		"\t 1.0",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, v string) {
		n := Normalize(v)
		if again := Normalize(n); again != n {
			t.Fatalf("Normalize(%q) = %q, but Normalize of that = %q: not idempotent", v, n, again)
		}
		firstDigit := -1
		for i, r := range v {
			if r >= '0' && r <= '9' {
				firstDigit = i
				break
			}
		}
		if firstDigit < 0 {
			// No digits: the input comes back trimmed and otherwise whole.
			if n != strings.TrimSpace(v) {
				t.Fatalf("Normalize(%q) = %q, want it unchanged", v, n)
			}
		} else if n == "" || (n[0] < '0' || n[0] > '9') {
			t.Fatalf("Normalize(%q) = %q, want a leading digit", v, n)
		}
	})
}

func TestDebianUpstream(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		// The plain shape: upstream version, no revision.
		{"7.88.1", "7.88.1"},
		// A Debian revision is everything after the last hyphen.
		{"7.88.1-10+deb12u10", "7.88.1"},
		{"5.2.15-2+deb12u1", "5.2.15"},
		{"3.0.15-1~deb12u1", "3.0.15"},
		// An epoch is dropped, whatever follows it.
		{"1:7.88.1-10+deb12u10", "7.88.1"},
		{"3:3.0.15-1~deb12u1", "3.0.15"},
		{"2:9.0.1378-2", "9.0.1378"},
		// A colon that is not a numeric epoch is part of the version.
		{"7.88:1", "7.88:1"},
		// The +really rollback convention: the true upstream version
		// follows "+really".
		{"5.36.0-7+really5.36.0-7", "5.36.0"},
		// Nothing to reduce.
		{"", ""},
	}
	for _, tc := range cases {
		if got := DebianUpstream(tc.in); got != tc.want {
			t.Errorf("DebianUpstream(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
