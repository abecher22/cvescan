package osv

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"

	"github.com/abecher22/cvescan/internal/severity"
)

// ScoreInfo is the severity of an advisory as cvescan reports it: the CVSS
// base score when one can be computed, otherwise a label from the data
// source's own metadata.
type ScoreInfo struct {
	// Score is the CVSS base score (0.0-10.0), or 0 when no numeric score
	// is available.
	Score float64
	// Severity is the qualitative band: CRITICAL, HIGH, MEDIUM, LOW, or
	// NONE when nothing is known.
	Severity string
	// Vector is the CVSS vector string the score was computed from, when
	// there is one.
	Vector string
	// Version is the CVSS version of the vector ("3.1", "3.0"), when the
	// score came from one.
	Version string
}

// ScoreInfo rates the advisory. It prefers a CVSS 3.x vector — the base
// score is computed from the vector with the FIRST.org formula — and falls
// back to the severity label the data source carries in its metadata (GitHub
// publishes one for its advisories, e.g. "MODERATE") when no computable
// vector exists. A CVSS 4.0 vector is reported as a vector but not scored:
// the 4.0 specification's macros are out of scope, so the label (or NONE)
// stands in.
//
// A label-only finding is scored at the bottom of its band (CRITICAL 9.0,
// HIGH 7.0, MEDIUM 4.0, LOW 0.1): the data source asserts the band but not
// a number, and the floor keeps the risk score, the SARIF severity, and the
// report's sort in agreement with the label instead of ranking a CRITICAL
// advisory below every scored finding.
func (v Vuln) ScoreInfo() ScoreInfo {
	for _, s := range v.Severity {
		switch s.Type {
		case "CVSS_V3":
			if score, ok := CVSS3BaseScore(s.Score); ok {
				return ScoreInfo{
					Score:    score,
					Severity: severity.FromScore(score),
					Vector:   s.Score,
					Version:  cvssVectorVersion(s.Score),
				}
			}
		case "CVSS_V4":
			// Recorded but not scored; the label fallback below carries
			// the rating.
		}
	}
	if label := v.databaseSeverity(); label != "" {
		return ScoreInfo{Score: bandFloor(label), Severity: label}
	}
	return ScoreInfo{Severity: "NONE"}
}

// bandFloor is the lowest base score of a severity band: the score a
// label-only finding carries.
func bandFloor(severity string) float64 {
	switch severity {
	case "CRITICAL":
		return 9.0
	case "HIGH":
		return 7.0
	case "MEDIUM":
		return 4.0
	case "LOW":
		return 0.1
	}
	return 0
}

// databaseSeverity returns the severity label of the data source's own
// metadata, mapped onto cvescan's bands. GitHub's advisory database carries
// its four-tier rating (LOW/MODERATE/HIGH/CRITICAL) under
// database_specific.severity.
func (v Vuln) databaseSeverity() string {
	if len(v.DatabaseSpecific) == 0 {
		return ""
	}
	var ds struct {
		Severity string `json:"severity"`
	}
	if err := json.Unmarshal(v.DatabaseSpecific, &ds); err != nil {
		return ""
	}
	switch strings.ToUpper(strings.TrimSpace(ds.Severity)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MODERATE", "MEDIUM":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	}
	return ""
}

// CVEAlias returns the advisory's CVE ID: the CVE among its aliases, else
// the single upstream CVE the record addresses, else the OSV ID. A
// distribution advisory bundling several CVEs (a livepatch notice, for
// example) keeps its own ID — no single CVE stands for all of them.
func (v Vuln) CVEAlias() string {
	for _, a := range v.Aliases {
		if id, ok := cveID(a); ok {
			return id
		}
	}
	cve, count := "", 0
	for _, u := range v.Upstream {
		if id, ok := cveID(u); ok {
			cve, count = id, count+1
		}
	}
	if count == 1 {
		return cve
	}
	return v.ID
}

// cveID normalizes an advisory ID, reporting whether it is a CVE ID.
func cveID(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToUpper(s), "CVE-") {
		return s, true
	}
	return "", false
}

// Description returns the advisory's summary, or its details when it has no
// summary.
func (v Vuln) Description() string {
	if strings.TrimSpace(v.Summary) != "" {
		return v.Summary
	}
	return v.Details
}

// ---------------------------------------------------------------------------
// CVSS 3.x base score (FIRST.org specification)
// ---------------------------------------------------------------------------

// CVSS3BaseScore computes the base score of a CVSS 3.x vector string, e.g.
// "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H". It accepts 3.0 and 3.1
// vectors (the two share the formula) and a bare numeric score. ok is false
// when the input is not a usable vector or score.
func CVSS3BaseScore(vector string) (score float64, ok bool) {
	vector = strings.TrimSpace(vector)
	if vector == "" {
		return 0, false
	}
	// Some sources carry the bare score instead of a vector.
	if !strings.HasPrefix(strings.ToUpper(vector), "CVSS:") {
		if n, err := strconv.ParseFloat(vector, 64); err == nil && n >= 0 && n <= 10 {
			return n, true
		}
		return 0, false
	}

	metrics := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		key, value, found := strings.Cut(part, ":")
		if !found {
			return 0, false
		}
		metrics[strings.ToUpper(strings.TrimSpace(key))] = strings.ToUpper(strings.TrimSpace(value))
	}

	av, okAV := avWeight(metrics["AV"])
	ac, okAC := acWeight(metrics["AC"])
	pr, okPR := prWeight(metrics["PR"], metrics["S"] == "C")
	ui, okUI := uiWeight(metrics["UI"])
	scopeChanged := metrics["S"] == "C"
	c, okC := ciaWeight(metrics["C"])
	i, okI := ciaWeight(metrics["I"])
	a, okA := ciaWeight(metrics["A"])
	if !okAV || !okAC || !okPR || !okUI || !okC || !okI || !okA {
		return 0, false
	}

	iss := 1 - ((1 - c) * (1 - i) * (1 - a))
	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * av * ac * pr * ui
	if scopeChanged {
		score = math.Min(1.08*(impact+exploitability), 10)
	} else {
		score = math.Min(impact+exploitability, 10)
	}
	// The specification rounds up to one decimal place.
	return math.Ceil(score*10) / 10, true
}

func avWeight(v string) (float64, bool) {
	switch v {
	case "N":
		return 0.85, true
	case "A":
		return 0.62, true
	case "L":
		return 0.55, true
	case "P":
		return 0.2, true
	}
	return 0, false
}

func acWeight(v string) (float64, bool) {
	switch v {
	case "L":
		return 0.77, true
	case "H":
		return 0.44, true
	}
	return 0, false
}

// prWeight returns the privileges-required weight; the weights differ by
// scope.
func prWeight(v string, scopeChanged bool) (float64, bool) {
	if scopeChanged {
		switch v {
		case "N":
			return 0.85, true
		case "L":
			return 0.68, true
		case "H":
			return 0.5, true
		}
	} else {
		switch v {
		case "N":
			return 0.85, true
		case "L":
			return 0.62, true
		case "H":
			return 0.27, true
		}
	}
	return 0, false
}

func uiWeight(v string) (float64, bool) {
	switch v {
	case "N":
		return 0.85, true
	case "R":
		return 0.62, true
	}
	return 0, false
}

func ciaWeight(v string) (float64, bool) {
	switch v {
	case "H":
		return 0.56, true
	case "L":
		return 0.22, true
	case "N":
		return 0.0, true
	}
	return 0, false
}

// cvssVectorVersion extracts the version from a vector's prefix
// ("CVSS:3.1/…" → "3.1").
func cvssVectorVersion(vector string) string {
	rest, _, _ := strings.Cut(strings.TrimSpace(vector), "/")
	_, ver, _ := strings.Cut(rest, ":")
	return ver
}

// ---------------------------------------------------------------------------
// Affected version ranges
// ---------------------------------------------------------------------------

// AffectedRange renders the version range of the advisory that covers the
// named package, the way a reader of the report expects it: ">=1.2,<2.0",
// "<0.52.0", or — when the advisory lists explicit versions instead of
// ranges — the version list. It returns "unknown" when the advisory carries
// no usable version information.
func (v Vuln) AffectedRange(ecosystem, name string) string {
	var segs []string
	seen := map[string]bool{}
	collect := func(match func(Affected) bool) {
		for _, a := range v.Affected {
			if !match(a) {
				continue
			}
			for _, r := range a.Ranges {
				start := ""
				for _, ev := range r.Events {
					switch {
					case ev.Introduced != "":
						start = ev.Introduced
					case ev.Fixed != "":
						seg := renderSegment(start, ev.Fixed)
						if !seen[seg] {
							seen[seg] = true
							segs = append(segs, seg)
						}
						start = ""
					}
				}
				if start != "" {
					seg := ">=" + start
					if !seen[seg] {
						seen[seg] = true
						segs = append(segs, seg)
					}
				}
			}
		}
	}

	ours := func(a Affected) bool {
		return strings.EqualFold(a.Package.Name, name) &&
			strings.EqualFold(a.Package.Ecosystem, ecosystem)
	}
	collect(ours)
	if len(segs) == 0 {
		// The query matched the package somehow (a normalized name, a
		// purl); the advisory's own ranges are still the best description.
		collect(func(Affected) bool { return true })
	}
	if len(segs) > 0 {
		return strings.Join(segs, " | ")
	}

	// Explicit version lists: report them (truncated) when they name the
	// package.
	var versions []string
	for _, a := range v.Affected {
		if strings.EqualFold(a.Package.Name, name) &&
			strings.EqualFold(a.Package.Ecosystem, ecosystem) {
			versions = append(versions, a.Versions...)
		}
	}
	if len(versions) == 0 {
		return "unknown"
	}
	joined := strings.Join(versions, ", ")
	if len(joined) > 60 {
		joined = joined[:60] + "…"
	}
	return joined
}

// renderSegment renders one affected segment: ">=start,<fixed", or
// "<fixed" when the segment opens at the beginning of the version line.
func renderSegment(start, fixed string) string {
	if start == "" || start == "0" {
		return "<" + fixed
	}
	return ">=" + start + ",<" + fixed
}
