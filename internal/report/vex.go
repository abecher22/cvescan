package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/abecher22/cvescan/internal/util"
)

// WriteVEX writes r as an OpenVEX document (the OpenVEX spec's v2.1.0
// context) to w.
//
// cvescan does not make exploitability decisions, so the statuses are
// deliberately conservative and match the tool's own semantics:
//
//   - Acked findings become "not_affected" statements. The user has
//     already adjudicated them — either reviewed and dismissed or
//     accepted risk — and VEX is the format that makes that
//     adjudication portable.
//   - Unacked findings become "under_review". cvescan reports candidate
//     matches with version evidence; it does not confirm exploitability,
//     so "affected" would be an overstatement and "not_affected" would be
//     a claim cvescan has not earned.
//
// Document shape (kept minimal on purpose):
//
//	{
//	  "@context": "https://openvex.dev/docs/v2.1.0",
//	  "@type": "OpenVEX",
//	  "author": "cvescan",
//	  "timestamp": "...",
//	  "statements": [{
//	    "vulnerability": {"@id": "CVE-...", ...names},
//	    "products": [{"@id": "pkg:brew/..." | "cvescan:app/..."}],
//	    "status": "...",
//	    "impactStatement": {"lastEvaluated": "...", "state": "..."}
//	  }]
//	}
//
// Product identifiers follow the OpenVEX spec: pURLs for package-manager
// targets (the spec's recommended form) and a cvescan:app/ scheme for
// inventoried applications that have no package identity.
func WriteVEX(w io.Writer, r *Result) error {
	doc := vexDocument{
		Context:    "https://openvex.dev/docs/v2.1.0",
		Type:       "OpenVEX",
		Author:     "cvescan",
		Timestamp:  r.ScanTime.UTC().Format(time.RFC3339),
		Statements: []vexStatement{},
	}

	for _, f := range r.Findings {
		statement := vexStatement{
			Vulnerability: vexVulnerability{
				ID:   f.CVEID,
				Name: []string{f.CVEID},
			},
			Products: []vexProduct{
				{ID: vexProductID(f)},
			},
			ImpactStatement: &vexImpactStatement{
				LastEvaluated: r.ScanTime.UTC().Format(time.RFC3339),
				State:         vexStateFor(f),
			},
		}

		if f.Acknowledged {
			statement.Status = "not_affected"
		} else {
			statement.Status = "under_review"
		}

		if desc := strings.TrimSpace(f.Description); desc != "" {
			statement.ImpactStatement.ActionStatement = util.TruncateWords(desc, 120)
		}

		doc.Statements = append(doc.Statements, statement)
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return fmt.Errorf("encode VEX: %w", err)
	}
	return nil
}

// --- VEX import ---

// VEXStatement is the parsed form of one OpenVEX statement, reduced to
// what cvescan needs: the vulnerability ID, the products the statement
// applies to, the status, and the action statement when present.
type VEXStatement struct {
	CVEID           string
	Products        []string
	Status          string
	ActionStatement string
}

// ParseVEX parses an OpenVEX document and returns its statements. It
// rejects documents that are not OpenVEX (a missing or non-openvex.dev
// @context) and statements without a vulnerability @id, since neither
// can be mapped back to an acknowledgement.
func ParseVEX(data []byte) ([]VEXStatement, error) {
	var doc vexDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse VEX: %w", err)
	}
	if !strings.Contains(doc.Context, "openvex.dev") {
		return nil, errors.New("parse VEX: not an OpenVEX document (missing openvex.dev @context)")
	}
	statements := make([]VEXStatement, 0, len(doc.Statements))
	for _, s := range doc.Statements {
		cve := strings.TrimSpace(s.Vulnerability.ID)
		if cve == "" {
			return nil, errors.New("parse VEX: statement without a vulnerability @id")
		}
		out := VEXStatement{CVEID: cve, Status: strings.TrimSpace(s.Status)}
		for _, p := range s.Products {
			if id := strings.TrimSpace(p.ID); id != "" {
				out.Products = append(out.Products, id)
			}
		}
		if s.ImpactStatement != nil {
			out.ActionStatement = strings.TrimSpace(s.ImpactStatement.ActionStatement)
		}
		statements = append(statements, out)
	}
	return statements, nil
}

// ReadVEXFile reads and parses the OpenVEX document at path.
func ReadVEXFile(path string) ([]VEXStatement, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	return ParseVEX(data)
}

// VEXApp maps a VEX product identifier back to the app name cvescan
// acknowledges: the cvescan:app/ scheme yields its name directly, and a
// purl yields its package name — the segment after the last "/", with
// any @version and ?qualifiers stripped. It returns "" for identifiers
// that name no app (CPEs, garbage), leaving the caller to skip them.
func VEXApp(product string) string {
	product = strings.TrimSpace(product)
	if name, ok := strings.CutPrefix(product, "cvescan:app/"); ok {
		return strings.TrimSpace(name)
	}
	if !strings.HasPrefix(product, "pkg:") {
		return ""
	}
	// Strip qualifiers: pkg:type/ns/name@ver?qualifiers
	if i := strings.Index(product, "?"); i >= 0 {
		product = product[:i]
	}
	// A golang purl carries the module path with slashes
	// (pkg:golang/<module>@<ver>), so the module — the app name — is
	// everything after the type rather than the last path segment.
	if module, ok := strings.CutPrefix(product, "pkg:golang/"); ok {
		if j := strings.LastIndex(module, "@"); j > 0 {
			module = module[:j]
		}
		return strings.TrimSpace(module)
	}
	i := strings.LastIndex(product, "/")
	if i < 0 || i == len(product)-1 {
		return ""
	}
	name := product[i+1:]
	// Strip the @version suffix, but only when something precedes it:
	// package names may contain @ (openssl@3), and a leading @ is not a
	// version separator.
	if j := strings.LastIndex(name, "@"); j > 0 {
		name = name[:j]
	}
	return strings.TrimSpace(name)
}

// vexStateFor maps a finding to the OpenVEX impactStatement.state field.
func vexStateFor(f Finding) string {
	if f.Acknowledged {
		return "not_affected"
	}
	if f.InKEV {
		return "exploited"
	}
	return "in_triage"
}

// vexProductID returns the spec-recommended product identifier for a
// finding: a Package URL when the finding came from a package manager
// whose ecosystem can be named, and a cvescan:app/ scheme otherwise.
func vexProductID(f Finding) string {
	if f.Source != "" && f.App != "" {
		if purl := vexPURL(f); purl != "" {
			return purl
		}
	}
	name := f.App
	if name == "" {
		name = "unknown"
	}
	return "cvescan:app/" + name
}

// vexPURL builds a Package URL for a finding from its inventory source
// and version. Returns "" when the source is not a package ecosystem
// cvescan can express as a purl, leaving the caller to fall back to the
// cvescan:app scheme.
//
// The language ecosystems name the package straight after the type
// (pkg:pypi/<name>, pkg:npm/<name>, …); a Go module carries its namespace
// in the module path itself (pkg:golang/<module>). The formula and distro
// ecosystems namespace the package: the tap for brew, the distribution
// family for deb and rpm.
func vexPURL(f Finding) string {
	name := strings.TrimSpace(f.App)
	if name == "" {
		return ""
	}
	versionPart := ""
	if v := strings.TrimSpace(f.AppVersion); v != "" {
		versionPart = "@" + v
	}

	switch f.Source {
	case "pip":
		return "pkg:pypi/" + name + versionPart
	case "npm":
		return "pkg:npm/" + name + versionPart
	case "gem":
		return "pkg:gem/" + name + versionPart
	case "cargo":
		return "pkg:cargo/" + name + versionPart
	case "gobin":
		return "pkg:golang/" + name + versionPart
	}

	var namespace, purlType string
	switch f.Source {
	case "homebrew":
		namespace, purlType = "homebrew", "brew"
	case "dpkg":
		namespace, purlType = "debian", "deb"
	case "rpm":
		namespace, purlType = "rpm", "rpm"
	default:
		return ""
	}
	return fmt.Sprintf("pkg:%s/%s/%s%s", purlType, namespace, name, versionPart)
}

// --- VEX document types ---

type vexDocument struct {
	Context    string         `json:"@context"`
	Type       string         `json:"@type"`
	Author     string         `json:"author,omitempty"`
	Timestamp  string         `json:"timestamp,omitempty"`
	Statements []vexStatement `json:"statements"`
}

type vexStatement struct {
	Vulnerability   vexVulnerability    `json:"vulnerability"`
	Products        []vexProduct        `json:"products"`
	Status          string              `json:"status"`
	ImpactStatement *vexImpactStatement `json:"impactStatement,omitempty"`
}

type vexVulnerability struct {
	ID   string   `json:"@id"`
	Name []string `json:"name,omitempty"`
}

type vexProduct struct {
	ID string `json:"@id"`
}

type vexImpactStatement struct {
	LastEvaluated   string `json:"lastEvaluated,omitempty"`
	State           string `json:"state,omitempty"`
	ActionStatement string `json:"action_statement,omitempty"`
}
