// Package severity holds the CVSS qualitative bands cvescan reports, so the
// NVD path, the OSV path, and the reports all band a score the same way.
package severity

import "strings"

// FromScore derives the qualitative band of a CVSS base score: the FIRST.org
// bands cvescan reports everywhere — CRITICAL >= 9.0, HIGH >= 7.0,
// MEDIUM >= 4.0, LOW > 0, and NONE otherwise. It is used when a data source
// omits a severity label.
func FromScore(s float64) string {
	switch {
	case s >= 9.0:
		return "CRITICAL"
	case s >= 7.0:
		return "HIGH"
	case s >= 4.0:
		return "MEDIUM"
	case s > 0:
		return "LOW"
	default:
		return "NONE"
	}
}

// Rank returns the numeric rank of a severity label — CRITICAL 4 down to
// LOW 1 — so bands can be compared and sorted. An unknown or missing label
// ranks 0, below every band.
func Rank(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}
