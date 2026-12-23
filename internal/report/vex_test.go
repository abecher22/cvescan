package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// vexScanTime is the fixed scan time the VEX tests use so the document's
// timestamp and lastEvaluated are deterministic.
var vexScanTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// vexDoc mirrors the emitted document so tests can unmarshal it.
type vexDoc struct {
	Context    string `json:"@context"`
	Type       string `json:"@type"`
	Author     string `json:"author"`
	Timestamp  string `json:"timestamp"`
	Statements []struct {
		Vulnerability struct {
			ID   string   `json:"@id"`
			Name []string `json:"name"`
		} `json:"vulnerability"`
		Products []struct {
			ID string `json:"@id"`
		} `json:"products"`
		Status          string `json:"status"`
		ImpactStatement struct {
			LastEvaluated   string `json:"lastEvaluated"`
			State           string `json:"state"`
			ActionStatement string `json:"action_statement"`
		} `json:"impactStatement"`
	} `json:"statements"`
}

func decodeVEX(t *testing.T, buf *bytes.Buffer) vexDoc {
	t.Helper()
	var doc vexDoc
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("VEX output is not valid JSON: %v\n%s", err, buf.String())
	}
	return doc
}

func TestWriteVEX(t *testing.T) {
	r := &Result{
		ScanTime: vexScanTime,
		Findings: []Finding{
			{App: "Safari", AppVersion: "26.1", CVEID: "CVE-1", Severity: "HIGH", Score: 7.5,
				Description: "Use-after-free in Safari's WebKit layer."},
			{App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew", CVEID: "CVE-2", Severity: "CRITICAL", Score: 9.8,
				Acknowledged: true},
			{App: "Chrome", AppVersion: "131", CVEID: "CVE-3", Severity: "HIGH", Score: 8.8,
				InKEV: true},
		},
	}

	var buf bytes.Buffer
	if err := WriteVEX(&buf, r); err != nil {
		t.Fatal(err)
	}
	doc := decodeVEX(t, &buf)

	if doc.Context != "https://openvex.dev/docs/v2.1.0" {
		t.Errorf("@context = %q", doc.Context)
	}
	if doc.Type != "OpenVEX" {
		t.Errorf("@type = %q, want OpenVEX", doc.Type)
	}
	if doc.Author != "cvescan" {
		t.Errorf("author = %q, want cvescan", doc.Author)
	}
	if doc.Timestamp != "2026-01-02T03:04:05Z" {
		t.Errorf("timestamp = %q, want the RFC3339 UTC scan time", doc.Timestamp)
	}
	if len(doc.Statements) != 3 {
		t.Fatalf("statements = %d, want 3", len(doc.Statements))
	}

	// Statement order mirrors the findings.
	st := doc.Statements

	// An unacked finding is under_review with an in_triage state, and its
	// description becomes the action statement.
	if st[0].Vulnerability.ID != "CVE-1" || len(st[0].Vulnerability.Name) != 1 || st[0].Vulnerability.Name[0] != "CVE-1" {
		t.Errorf("statement 0 vulnerability = %+v", st[0].Vulnerability)
	}
	if st[0].Status != "under_review" {
		t.Errorf("statement 0 status = %q, want under_review", st[0].Status)
	}
	if st[0].ImpactStatement.State != "in_triage" {
		t.Errorf("statement 0 state = %q, want in_triage", st[0].ImpactStatement.State)
	}
	if st[0].ImpactStatement.LastEvaluated != "2026-01-02T03:04:05Z" {
		t.Errorf("statement 0 lastEvaluated = %q", st[0].ImpactStatement.LastEvaluated)
	}
	if st[0].ImpactStatement.ActionStatement != "Use-after-free in Safari's WebKit layer." {
		t.Errorf("statement 0 action_statement = %q", st[0].ImpactStatement.ActionStatement)
	}
	if len(st[0].Products) != 1 {
		t.Fatalf("statement 0 products = %d, want 1", len(st[0].Products))
	}

	// An acked finding is not_affected with a not_affected state; it has
	// no description, so no action statement.
	if st[1].Status != "not_affected" {
		t.Errorf("statement 1 status = %q, want not_affected", st[1].Status)
	}
	if st[1].ImpactStatement.State != "not_affected" {
		t.Errorf("statement 1 state = %q, want not_affected", st[1].ImpactStatement.State)
	}
	if st[1].ImpactStatement.ActionStatement != "" {
		t.Errorf("statement 1 action_statement = %q, want empty", st[1].ImpactStatement.ActionStatement)
	}

	// A KEV finding stays under_review (cvescan did not ack it) but its
	// state is exploited.
	if st[2].Status != "under_review" {
		t.Errorf("statement 2 status = %q, want under_review", st[2].Status)
	}
	if st[2].ImpactStatement.State != "exploited" {
		t.Errorf("statement 2 state = %q, want exploited", st[2].ImpactStatement.State)
	}
}

func TestWriteVEXProductIDs(t *testing.T) {
	cases := []struct {
		name string
		f    Finding
		want string
	}{
		{"homebrew purl", Finding{App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew"}, "pkg:brew/homebrew/openssl@3@3.5.1"},
		{"dpkg purl", Finding{App: "curl", AppVersion: "8.5.0", Source: "dpkg"}, "pkg:deb/debian/curl@8.5.0"},
		{"purl without version", Finding{App: "requests", Source: "pip"}, "pkg:pypi/requests"},
		{"npm purl", Finding{App: "lodash", AppVersion: "4.17.21", Source: "npm"}, "pkg:npm/lodash@4.17.21"},
		{"gem purl", Finding{App: "rails", AppVersion: "7.0.4", Source: "gem"}, "pkg:gem/rails@7.0.4"},
		{"cargo purl", Finding{App: "serde", AppVersion: "1.0.0", Source: "cargo"}, "pkg:cargo/serde@1.0.0"},
		{"gobin purl", Finding{App: "github.com/golangci/golangci-lint/v2", AppVersion: "v2.16.0", Source: "gobin"}, "pkg:golang/github.com/golangci/golangci-lint/v2@v2.16.0"},
		{"app without source", Finding{App: "Safari", AppVersion: "26.1"}, "cvescan:app/Safari"},
		{"unknown source falls back", Finding{App: "WezTerm", Source: "mystery"}, "cvescan:app/WezTerm"},
		{"empty app is unknown", Finding{}, "cvescan:app/unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &Result{ScanTime: vexScanTime, Findings: []Finding{tc.f}}
			var buf bytes.Buffer
			if err := WriteVEX(&buf, r); err != nil {
				t.Fatal(err)
			}
			doc := decodeVEX(t, &buf)
			if len(doc.Statements) != 1 || len(doc.Statements[0].Products) != 1 {
				t.Fatalf("statements = %+v", doc.Statements)
			}
			if got := doc.Statements[0].Products[0].ID; got != tc.want {
				t.Errorf("product id = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWriteVEXNoFindings(t *testing.T) {
	r := &Result{ScanTime: vexScanTime}
	var buf bytes.Buffer
	if err := WriteVEX(&buf, r); err != nil {
		t.Fatal(err)
	}
	doc := decodeVEX(t, &buf)
	if len(doc.Statements) != 0 {
		t.Fatalf("statements = %+v, want none", doc.Statements)
	}
	if !strings.Contains(buf.String(), `"statements": []`) {
		t.Errorf("empty document should carry an empty statements array:\n%s", buf.String())
	}
}

// TestVEXRoundTrip writes a result, parses the document back, and checks
// the statements survive the trip: the acked finding's status and product
// id come back so --import-vex can turn them into acks.
func TestVEXRoundTrip(t *testing.T) {
	r := &Result{
		ScanTime: vexScanTime,
		Findings: []Finding{
			{App: "Safari", AppVersion: "26.1", CVEID: "CVE-1", Severity: "HIGH", Score: 7.5,
				Description: "Use-after-free in WebKit."},
			{App: "openssl@3", AppVersion: "3.5.1", Source: "homebrew", CVEID: "CVE-2",
				Severity: "CRITICAL", Score: 9.8, Acknowledged: true},
		},
	}
	var buf bytes.Buffer
	if err := WriteVEX(&buf, r); err != nil {
		t.Fatal(err)
	}
	statements, err := ParseVEX(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(statements) != 2 {
		t.Fatalf("statements = %+v, want 2", statements)
	}
	if statements[0].CVEID != "CVE-1" || statements[0].Status != "under_review" ||
		len(statements[0].Products) != 1 || statements[0].Products[0] != "cvescan:app/Safari" ||
		statements[0].ActionStatement != "Use-after-free in WebKit." {
		t.Fatalf("statement 0 = %+v", statements[0])
	}
	if statements[1].CVEID != "CVE-2" || statements[1].Status != "not_affected" ||
		len(statements[1].Products) != 1 || statements[1].Products[0] != "pkg:brew/homebrew/openssl@3@3.5.1" {
		t.Fatalf("statement 1 = %+v", statements[1])
	}
}

func TestParseVEX(t *testing.T) {
	const valid = `{
  "@context": "https://openvex.dev/docs/v2.1.0",
  "@type": "OpenVEX",
  "statements": [
    {
      "vulnerability": {"@id": "CVE-1"},
      "products": [{"@id": "cvescan:app/Safari"}, {"@id": ""}],
      "status": "not_affected",
      "impactStatement": {"action_statement": "reviewed"}
    }
  ]
}`
	statements, err := ParseVEX([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if len(statements) != 1 {
		t.Fatalf("statements = %+v, want 1", statements)
	}
	s := statements[0]
	if s.CVEID != "CVE-1" || s.Status != "not_affected" || s.ActionStatement != "reviewed" {
		t.Fatalf("statement = %+v", s)
	}
	// The empty product id is dropped; the real one survives.
	if len(s.Products) != 1 || s.Products[0] != "cvescan:app/Safari" {
		t.Fatalf("products = %+v", s.Products)
	}

	if _, err := ParseVEX([]byte(`{not json`)); err == nil {
		t.Error("ParseVEX(malformed) = nil, want an error")
	}
	if _, err := ParseVEX([]byte(`{"@context": "https://example.com/docs", "statements": []}`)); err == nil {
		t.Error("ParseVEX(non-VEX context) = nil, want an error")
	}
	const noID = `{
  "@context": "https://openvex.dev/docs/v2.1.0",
  "statements": [{"vulnerability": {"@id": ""}, "products": [], "status": "not_affected"}]
}`
	if _, err := ParseVEX([]byte(noID)); err == nil {
		t.Error("ParseVEX(statement without @id) = nil, want an error")
	}
}

func TestVEXApp(t *testing.T) {
	cases := []struct {
		product string
		want    string
	}{
		{"cvescan:app/Safari", "Safari"},
		{"cvescan:app/openssl@3", "openssl@3"},
		{"pkg:brew/homebrew/openssl@3@3.5.1", "openssl@3"},
		{"pkg:pypi/requests", "requests"},
		{"pkg:npm/lodash@4.17.21?qualifiers=1", "lodash"},
		{"pkg:golang/github.com/golangci/golangci-lint/v2@v2.16.0", "github.com/golangci/golangci-lint/v2"},
		{"pkg:golang/github.com/foo/bar", "github.com/foo/bar"},
		{"pkg:golang/", ""},
		{"cpe:/a:apple:safari", ""},
		{"", ""},
		{"garbage", ""},
		{"pkg:brew/homebrew/", ""},
	}
	for _, tc := range cases {
		if got := VEXApp(tc.product); got != tc.want {
			t.Errorf("VEXApp(%q) = %q, want %q", tc.product, got, tc.want)
		}
	}
}
