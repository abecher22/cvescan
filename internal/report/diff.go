package report

// The scan diff: what changed between two scans. --diff computes one
// against a previously saved --json result and attaches it to the result
// being printed, so both the table and the JSON carry the movement.

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// diffListCap is how many findings of each kind the table section lists
// before collapsing the rest into a count; the JSON keeps all of them.
const diffListCap = 25

// Diff describes how a scan's findings changed relative to a previous one.
type Diff struct {
	// PreviousFile is the --json file the comparison ran against, and
	// PreviousScanTime the scan time that file recorded (nil when it
	// recorded none).
	PreviousFile     string     `json:"previousFile,omitempty"`
	PreviousScanTime *time.Time `json:"previousScanTime,omitempty"`
	// New holds the findings the current scan reports that the previous
	// scan did not; Resolved holds the findings the previous scan reported
	// that the current scan no longer does.
	New      []Finding `json:"new"`
	Resolved []Finding `json:"resolved"`
	// Changed holds the findings both scans report but whose severity or
	// score moved.
	Changed []DiffChange `json:"changed,omitempty"`
}

// DiffChange is one finding present in both scans whose severity or score
// moved between them.
type DiffChange struct {
	App         string  `json:"app"`
	AppVersion  string  `json:"appVersion"`
	CVEID       string  `json:"cveId"`
	OldSeverity string  `json:"oldSeverity"`
	OldScore    float64 `json:"oldScore"`
	NewSeverity string  `json:"severity"`
	NewScore    float64 `json:"score"`
}

// Compare computes the diff between two scans: the findings added, the
// findings dropped, and the findings whose severity or score moved. A
// finding is identified by its CVE ID and the app it affects — the same CVE
// affecting two apps is two findings — so an app that disappeared between
// the scans (uninstalled, or no longer enumerated) accounts for its
// findings being resolved.
func Compare(previous, current *Result) *Diff {
	old := indexFindings(previous.Findings)
	cur := indexFindings(current.Findings)

	d := &Diff{}
	for key, f := range cur {
		if _, ok := old[key]; !ok {
			d.New = append(d.New, f)
		}
	}
	for key, o := range old {
		c, ok := cur[key]
		switch {
		case !ok:
			d.Resolved = append(d.Resolved, o)
		case o.Severity != c.Severity || o.Score != c.Score:
			d.Changed = append(d.Changed, DiffChange{
				App:         c.App,
				AppVersion:  c.AppVersion,
				CVEID:       c.CVEID,
				OldSeverity: o.Severity,
				OldScore:    o.Score,
				NewSeverity: c.Severity,
				NewScore:    c.Score,
			})
		}
	}
	SortFindings(d.New)
	SortFindings(d.Resolved)
	sort.Slice(d.Changed, func(i, j int) bool {
		a, b := d.Changed[i], d.Changed[j]
		if ai, bi := strings.ToLower(a.App), strings.ToLower(b.App); ai != bi {
			return ai < bi
		}
		return a.CVEID < b.CVEID
	})
	return d
}

// indexFindings maps each finding to its identity key.
func indexFindings(findings []Finding) map[string]Finding {
	m := make(map[string]Finding, len(findings))
	for _, f := range findings {
		m[findingKey(f)] = f
	}
	return m
}

// findingKey is a finding's identity: CVE ID plus the app it affects. The
// extension flag is part of the key so an extension finding and an
// application finding of the same name never collide.
func findingKey(f Finding) string {
	ext := ""
	if f.Extension {
		ext = "\x00extension"
	}
	return f.CVEID + "\x00" + f.App + ext
}

// writeDiff renders the changes section of the table report. It is a no-op
// when no diff is attached.
func writeDiff(w io.Writer, d *Diff) {
	if d == nil {
		return
	}
	header := "Changes since the previous scan"
	switch {
	case d.PreviousFile != "" && d.PreviousScanTime != nil:
		header = fmt.Sprintf("Changes since %s (%s)",
			d.PreviousScanTime.Local().Format("2006-01-02 15:04 MST"), d.PreviousFile)
	case d.PreviousFile != "":
		header = fmt.Sprintf("Changes since %s", d.PreviousFile)
	}
	fmt.Fprintf(w, "\n%s:\n", header)

	total := len(d.New) + len(d.Resolved) + len(d.Changed)
	if total == 0 {
		fmt.Fprintln(w, "  no changes — the previous scan reported the same findings")
		return
	}

	writeDiffFindings(w, "NEW", d.New)
	writeDiffFindings(w, "RESOLVED", d.Resolved)
	for i, c := range d.Changed {
		if i == diffListCap {
			fmt.Fprintf(w, "  … %d more changed\n", len(d.Changed)-diffListCap)
			break
		}
		fmt.Fprintf(w, "  %-8s %-16s %s %s  %s → %s\n",
			"CHANGED", c.CVEID, c.App, c.AppVersion, c.OldSeverity, c.NewSeverity)
	}
	fmt.Fprintf(w, "\n%d new, %d resolved, %d changed\n",
		len(d.New), len(d.Resolved), len(d.Changed))
}

// writeDiffFindings lists up to diffListCap findings of one kind, then a
// count of the rest.
func writeDiffFindings(w io.Writer, label string, findings []Finding) {
	for i, f := range findings {
		if i == diffListCap {
			fmt.Fprintf(w, "  … %d more %s\n", len(findings)-diffListCap, strings.ToLower(label))
			break
		}
		fmt.Fprintf(w, "  %-8s %-16s %s %s  %s\n",
			label, f.CVEID, f.App, f.AppVersion, f.Severity)
	}
}
