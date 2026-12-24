package scan

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/abecher22/cvescan/internal/intel"
	"github.com/abecher22/cvescan/internal/report"
)

// kevCatalogFn is the KEV triage step: it fetches the CISA Known Exploited
// Vulnerabilities catalog. It is a package-level variable so tests can stub
// it without touching the CISA endpoint.
var kevCatalogFn = func(ctx context.Context, refresh bool, timeout time.Duration) ([]intel.KEVEntry, error) {
	return intel.NewClient(refresh, timeout).Catalog(ctx)
}

// kevTriage is the fast first pass of a scan: it name-matches the whole
// inventory against the CISA KEV catalog — a single cached HTTP request — so
// software with a confirmed exploited vulnerability surfaces in seconds,
// while the full NVD and OSV passes run.
//
// The match is by name only: the installed version is not verified against
// the CVE's affected range, so findings it surfaces carry KEVNameMatch and
// are provisional. The full scan is authoritative for every target it
// checks — a triage finding for one of them is dropped, confirmed or not —
// and a triage finding survives only for a target the full scan could not
// check.
//
// Triage is best-effort: a catalog that cannot be reached is a note, and the
// full passes proceed.
func kevTriage(ctx context.Context, targets []Target, opts Options, emit func(Event)) []report.Finding {
	if len(targets) == 0 || ctx.Err() != nil {
		return nil
	}
	emit(Event{Kind: EvPhase, Text: "Triaging the inventory against the CISA KEV catalog…"})
	entries, err := kevCatalogFn(ctx, opts.Refresh, opts.Timeout)
	if err != nil {
		emit(Event{Kind: EvNote, Text: fmt.Sprintf("warning: could not check the CISA KEV catalog: %v", err)})
		return nil
	}
	findings := matchKEV(targets, entries)
	if len(findings) == 0 {
		return nil
	}
	emit(Event{Kind: EvTriage, Findings: findings})
	return findings
}

// matchKEV name-matches the scan targets against the KEV catalog. A target
// matches an entry when its name equals the entry's product, or ends with
// the product's words on a word boundary ("Google Chrome" matches the
// product "Chrome"; "Chromium" does not) and the entry's vendor name appears
// in the target — a single generic product word ("Client") is only as good
// as the vendor that names it, so "Uninstall AWS VPN Client" does not match
// TrueConf's "Client". Homebrew version tracks are dropped first
// ("openssl@3" matches "OpenSSL"). Uninstaller stubs ("Uninstall X", "X
// Uninstaller") remove the software rather than being it, and are skipped.
func matchKEV(targets []Target, entries []intel.KEVEntry) []report.Finding {
	byProduct := make(map[string][]intel.KEVEntry)
	for _, e := range entries {
		key := normalizeKEVName(e.Product)
		if key == "" || e.CVEID == "" {
			continue
		}
		byProduct[key] = append(byProduct[key], e)
	}
	// Sorted iteration keeps the finding order deterministic.
	products := make([]string, 0, len(byProduct))
	for p := range byProduct {
		products = append(products, p)
	}
	sort.Strings(products)

	var findings []report.Finding
	for _, t := range targets {
		if isUninstallerName(normalizeKEVName(t.Name)) {
			continue
		}
		names := []string{t.Name}
		if t.QueryName != "" && t.QueryName != t.Name {
			names = append(names, t.QueryName)
		}
		seen := make(map[string]bool)
		for _, name := range names {
			key := normalizeKEVName(name)
			if key == "" {
				continue
			}
			for _, product := range products {
				exact := key == product
				if !exact && !endsWithWords(key, product) {
					continue
				}
				for _, e := range byProduct[product] {
					if seen[e.CVEID] {
						continue
					}
					// A suffix match needs the entry's vendor name in the
					// target: an exact match is the product phrase itself,
					// but a suffix landing on a generic word is only as
					// good as the vendor that corroborates it.
					if !exact && !vendorMentions(key, e.VendorProject) {
						continue
					}
					seen[e.CVEID] = true
					findings = append(findings, kevFinding(t, e))
				}
			}
		}
	}
	return findings
}

// endsWithWords reports whether name ends with the words of product on a
// word boundary: "google chrome" ends with "chrome", "chromium" does not.
// Both arguments are already normalized. An exact match is handled by the
// caller, so equal inputs return false.
func endsWithWords(name, product string) bool {
	nameWords := strings.Fields(name)
	productWords := strings.Fields(product)
	if len(nameWords) <= len(productWords) {
		return false
	}
	return strings.Join(nameWords[len(nameWords)-len(productWords):], " ") == product
}

// vendorMentions reports whether the vendor's name appears as words in the
// (already normalized) target name: "google" mentions in "google chrome".
// An empty vendor names nothing, so it corroborates nothing.
func vendorMentions(target, vendor string) bool {
	vendorWords := strings.Fields(normalizeKEVName(vendor))
	targetWords := strings.Fields(target)
	for _, v := range vendorWords {
		for _, w := range targetWords {
			if v == w {
				return true
			}
		}
	}
	return false
}

// isUninstallerName reports whether an already normalized name is an
// uninstaller stub rather than the software: "uninstall X" or "X
// uninstaller". The stub removes the software rather than being it, so
// triage skips it.
func isUninstallerName(key string) bool {
	words := strings.Fields(key)
	if len(words) == 0 {
		return false
	}
	if words[0] == "uninstall" || words[0] == "uninstaller" {
		return true
	}
	return words[len(words)-1] == "uninstaller"
}

// normalizeKEVName reduces a product or app name to the shape matching
// compares: lowercase, Homebrew version tracks dropped ("openssl@3" →
// "openssl" — an @ at position 0 keeps an npm scope intact), and runs of
// non-alphanumeric characters collapsed to single spaces.
func normalizeKEVName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "@"); i > 0 {
		s = s[:i]
	}
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			space = false
			continue
		}
		if !space && b.Len() > 0 {
			b.WriteRune(' ')
			space = true
		}
	}
	return b.String()
}

// kevFinding turns a catalog entry into the finding for a matched target.
// KEV publishes no CVSS, so the finding carries no severity or score; its
// value is the confirmed exploitation and the remediation due date.
func kevFinding(t Target, e intel.KEVEntry) report.Finding {
	return report.Finding{
		App:          t.Name,
		AppVersion:   t.Version,
		Source:       t.Source,
		Extension:    t.Extension,
		CVEID:        e.CVEID,
		Severity:     "NONE",
		Description:  e.Description,
		InKEV:        true,
		KEVDueDate:   e.DueDate,
		KEVNameMatch: true,
	}
}

// mergeTriage folds the triage findings into the full scan's results. The
// full scan is version-verified and authoritative for every target it
// checked: a triage finding for one of them is dropped, because the CVE is
// either confirmed — the full scan's record already stands in its place — or
// refuted by the installed version. A triage finding for an app the full scan
// could not check (skipped or errored) stands on its own.
func mergeTriage(full, triage []report.Finding, unchecked map[string]bool) []report.Finding {
	if len(triage) == 0 {
		return full
	}
	confirmed := make(map[string]bool, len(full))
	for _, f := range full {
		confirmed[f.App+"\x00"+f.CVEID] = true
	}
	for _, f := range triage {
		if !unchecked[f.App] {
			continue
		}
		if confirmed[f.App+"\x00"+f.CVEID] {
			continue
		}
		full = append(full, f)
	}
	return full
}

// finalizeFindings folds the triage findings into the full scan's results —
// the full scan is authoritative for every target it checked, so triage
// findings for those targets are dropped, and a triage finding survives only
// for a target the full scan could not check — and then enriches everything
// with exploit intelligence: KEV membership and EPSS scores ride along on the
// findings. Both steps are best-effort: a source that cannot be reached
// leaves the findings unannotated.
func finalizeFindings(ctx context.Context, result *report.Result, triage []report.Finding, opts Options, emit func(Event)) {
	unchecked := make(map[string]bool)
	for _, name := range result.Skipped {
		unchecked[name] = true
	}
	for _, e := range result.Errors {
		unchecked[e.App] = true
	}
	result.Findings = mergeTriage(result.Findings, triage, unchecked)
	if len(result.Findings) > 0 && ctx.Err() == nil {
		enrichExploits(ctx, result, opts, emit)
	}
}
