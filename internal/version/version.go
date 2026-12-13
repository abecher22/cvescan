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

// Compare compares two dot-separated version strings, returning -1, 0 or 1.
// Numeric components are compared numerically; anything else is compared
// lexicographically. Missing components are treated as "0".
func Compare(a, b string) int {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == b {
		return 0
	}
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

func compareComponent(a, b string) int {
	an, aerr := strconv.ParseUint(a, 10, 64)
	bn, berr := strconv.ParseUint(b, 10, 64)
	if aerr == nil && berr == nil {
		switch {
		case an < bn:
			return -1
		case an > bn:
			return 1
		default:
			return 0
		}
	}
	return strings.Compare(a, b)
}
