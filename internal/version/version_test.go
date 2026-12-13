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
