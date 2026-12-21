package match

import (
	"fmt"
	"strings"

	"github.com/abecher22/cvescan/internal/nvd"
	"github.com/abecher22/cvescan/internal/version"
)

// ProductTarget identifies a product within the CPE namespace, e.g. the
// application "apple:safari" (part "a") or the OS "apple:macos" (part "o").
type ProductTarget struct {
	Part    string
	Vendor  string
	Product string
	// Platform is the GOOS name of the machine being scanned ("darwin",
	// "linux"). cpeMatch entries whose target_sw names a platform other
	// than it describe a foreign product and are skipped.
	Platform string
}

// NormalizeVersion strips leading non-numeric junk from a version string.
func NormalizeVersion(v string) string { return version.Normalize(v) }

// CompareVersions compares two dot-separated version strings.
func CompareVersions(a, b string) int { return version.Compare(a, b) }

// knownPlatforms are CPE target_sw values that identify a product built for
// a specific platform. A cpeMatch naming one of these describes a different
// platform's product — e.g. DuckDuckGo's iOS/Android browser rather than the
// local app — so it is skipped when scanning a machine of another platform.
// Values we do not recognize are deliberately kept, so an unfamiliar
// target_sw never hides a finding.
var knownPlatforms = map[string]bool{
	"windows": true, "windows_phone": true, "windows_rt": true,
	"windows_server": true, "android": true, "iphone_os": true,
	"ios": true, "ipad_os": true, "macos": true, "mac_os": true,
	"darwin": true, "linux": true, "linux_kernel": true,
	"unix": true, "solaris": true, "freebsd": true, "openbsd": true,
	"netbsd": true, "hp-ux": true, "hpux": true, "aix": true,
	"chrome": true, "chromeos": true, "tizen": true,
	"blackberry": true, "webos": true, "watchos": true, "tvos": true,
	"wearable": true,
}

// homePlatforms are the target_sw values that name each platform's own OS,
// by machine platform (GOOS name): entries carrying them are kept when
// scanning that platform.
var homePlatforms = map[string][]string{
	"darwin": {"macos", "mac_os", "darwin"},
	"linux":  {"linux", "linux_kernel"},
}

// foreignTargetSW reports whether targetSW names a platform other than the
// one being scanned (goos). An unknown platform or an unrecognized value is
// not foreign: only a value that names a known platform is.
func foreignTargetSW(goos, targetSW string) bool {
	targetSW = strings.ToLower(strings.TrimSpace(targetSW))
	if targetSW == "" {
		return false
	}
	for _, home := range homePlatforms[goos] {
		if targetSW == home {
			return false
		}
	}
	return knownPlatforms[targetSW]
}

// cpeTargetSW returns the target_sw field of a CPE 2.3 criteria string, or ""
// when the string is too short to carry one.
func cpeTargetSW(criteria string) string {
	fields := strings.Split(criteria, ":")
	if len(fields) > 10 {
		return fields[10]
	}
	return ""
}

// cpeMatchApplies reports whether a single cpeMatch entry covers the
// installed version of the target product, along with a human-readable
// description of the affected range.
func CPEMatchApplies(m nvd.CPEMatch, target ProductTarget, installed string) (bool, string) {
	if m.Vulnerable != nil && !*m.Vulnerable {
		return false, ""
	}
	part, vendor, product, cver, err := nvd.ParseCPE(m.Criteria)
	if err != nil {
		return false, ""
	}
	if part != target.Part || vendor != target.Vendor || product != target.Product {
		return false, ""
	}
	// Skip entries explicitly targeted at a foreign platform.
	if foreignTargetSW(target.Platform, cpeTargetSW(m.Criteria)) {
		return false, ""
	}

	// A pinned version in the criteria means "exactly this version".
	if cver != "" && cver != "*" && cver != "-" && cver != "NA" {
		if version.Compare(cver, installed) != 0 {
			return false, ""
		}
		return true, affectedRange(m)
	}

	if installed == "" {
		// Unknown installed version: only match when the entry carries no
		// version constraints at all, to avoid false positives.
		if hasVersionConstraints(m) {
			return false, ""
		}
		return true, affectedRange(m)
	}

	if !hasVersionConstraints(m) {
		// The entry names the product but carries no version information,
		// and we do know the installed version. NVD data cannot establish
		// that this version is affected — such entries are almost always
		// pre-2002 artifacts or paired "fixed in" markers — so we do not
		// report them.
		return false, ""
	}

	if !compatibleVersionScheme(m, installed) {
		return false, ""
	}

	if m.VersionStartIncluding != "" && version.Compare(installed, m.VersionStartIncluding) < 0 {
		return false, ""
	}
	if m.VersionStartExcluding != "" && version.Compare(installed, m.VersionStartExcluding) <= 0 {
		return false, ""
	}
	if m.VersionEndIncluding != "" && version.Compare(installed, m.VersionEndIncluding) > 0 {
		return false, ""
	}
	if m.VersionEndExcluding != "" && version.Compare(installed, m.VersionEndExcluding) >= 0 {
		return false, ""
	}
	return true, affectedRange(m)
}

type versionScheme int

const (
	schemeNumeric versionScheme = iota
	schemeYear                  // 4-digit calendar year major, e.g. "2002" or "2024.1"
	schemeDate                  // 8-digit YYYYMMDD major, e.g. "20210501"
)

// classifyVersionScheme identifies the numbering family of a version string's
// major component so range checks do not compare incompatible tracks against
// each other (for example, Microsoft Outlook 16.118 against a legacy NVD bound
// of <=2002, which names the Outlook 2002 marketing year rather than a numeric
// version).
func classifyVersionScheme(v string) versionScheme {
	v = strings.TrimSpace(v)
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		v = v[1:]
	}
	if i := strings.IndexAny(v, ".+-"); i >= 0 {
		v = v[:i]
	}
	switch len(v) {
	case 4:
		if y, ok := parseASCIIUint(v); ok && y >= 1970 && y <= 2099 {
			return schemeYear
		}
	case 8:
		if y, ok := parseASCIIUint(v[:4]); ok && y >= 1970 && y <= 2099 {
			m, mok := parseASCIIUint(v[4:6])
			d, dok := parseASCIIUint(v[6:8])
			if mok && dok && m >= 1 && m <= 12 && d >= 1 && d <= 31 {
				return schemeDate
			}
		}
	}
	return schemeNumeric
}

func parseASCIIUint(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}

// compatibleVersionScheme reports whether installed shares a version scheme
// with at least one bound on m. Ranges whose bounds all live on a different
// scheme (such as a marketing-year <=2002 bound evaluated against 16.118, or
// a >=1.0 bound evaluated against 2024.1) describe a different numbering track
// and cannot be ordered reliably against installed. Ranges that explicitly
// span schemes (e.g. >=15.0,<2016.2) still match versions in either scheme.
func compatibleVersionScheme(m nvd.CPEMatch, installed string) bool {
	want := classifyVersionScheme(installed)
	for _, bound := range []string{
		m.VersionStartIncluding,
		m.VersionStartExcluding,
		m.VersionEndIncluding,
		m.VersionEndExcluding,
	} {
		if bound != "" && classifyVersionScheme(bound) == want {
			return true
		}
	}
	return false
}

func hasVersionConstraints(m nvd.CPEMatch) bool {
	return m.VersionStartIncluding != "" || m.VersionStartExcluding != "" ||
		m.VersionEndIncluding != "" || m.VersionEndExcluding != ""
}

// affectedRange renders the version bounds of a cpeMatch entry, e.g.
// "<18.0" or ">=10.15,<12.0".
func affectedRange(m nvd.CPEMatch) string {
	var b strings.Builder
	if m.VersionStartIncluding != "" {
		fmt.Fprintf(&b, ">=%s", m.VersionStartIncluding)
	}
	if m.VersionStartExcluding != "" {
		fmt.Fprintf(&b, ">%s", m.VersionStartExcluding)
	}
	if b.Len() > 0 {
		b.WriteString(",")
	}
	if m.VersionEndIncluding != "" {
		fmt.Fprintf(&b, "<=%s", m.VersionEndIncluding)
	}
	if m.VersionEndExcluding != "" {
		fmt.Fprintf(&b, "<%s", m.VersionEndExcluding)
	}
	if b.Len() == 0 {
		return "all versions"
	}
	return b.String()
}

// nodeAffects evaluates one node of a CVE configuration tree. Operands that
// refer to products we did not resolve evaluate to false, which is the
// conservative choice: an AND node then fails (no proven impact) and an OR
// node still succeeds when one of our products matches.
func nodeAffects(node nvd.Node, target ProductTarget, installed string) (bool, string) {
	if len(node.CPEMatch) > 0 {
		results := make([]bool, len(node.CPEMatch))
		var matched string
		for i, m := range node.CPEMatch {
			ok, r := CPEMatchApplies(m, target, installed)
			results[i] = ok
			if ok && matched == "" {
				matched = r
			}
		}
		if combineResults(results, node.Operator) {
			return true, matched
		}
		return false, ""
	}
	if len(node.Nodes) > 0 {
		results := make([]bool, len(node.Nodes))
		var matched string
		for i, child := range node.Nodes {
			ok, r := nodeAffects(child, target, installed)
			results[i] = ok
			if ok && matched == "" {
				matched = r
			}
		}
		if combineResults(results, node.Operator) {
			return true, matched
		}
		return false, ""
	}
	return false, ""
}

func combineResults(results []bool, operator string) bool {
	if len(results) == 0 {
		return false
	}
	if strings.EqualFold(operator, "AND") {
		for _, ok := range results {
			if !ok {
				return false
			}
		}
		return true
	}
	// OR (also the default when the operator is empty)
	for _, ok := range results {
		if ok {
			return true
		}
	}
	return false
}

// configurationsAffect reports whether any configuration of the CVE covers
// the installed version of the target product.
func ConfigurationsAffect(configs []nvd.Configuration, target ProductTarget, installed string) (bool, string) {
	for _, cfg := range configs {
		for _, node := range cfg.Nodes {
			if ok, r := nodeAffects(node, target, installed); ok {
				return true, r
			}
		}
	}
	return false, ""
}
