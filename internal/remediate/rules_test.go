package remediate

import (
	"strings"
	"testing"

	"github.com/abecher22/cvescan/internal/report"
)

func TestRulesVersionBound(t *testing.T) {
	tips := Rules(report.Finding{
		App: "Docker Desktop", AppVersion: "4.20", AffectedRange: "<4.25.0",
	})
	joined := strings.Join(tips, "\n")
	if !strings.Contains(joined, "past 4.25.0") {
		t.Fatalf("expected upgrade tip: %v", tips)
	}
	if tips[len(tips)-1] != Disclaimer {
		t.Fatal("expected disclaimer last")
	}
}

func TestRulesApple(t *testing.T) {
	tips := Rules(report.Finding{App: "macOS", AppVersion: "15.0", AffectedRange: "<15.2"})
	joined := strings.Join(tips, "\n")
	if !strings.Contains(joined, "Software Update") {
		t.Fatalf("expected macOS update tip: %v", tips)
	}
}

func TestRulesExtension(t *testing.T) {
	tips := Rules(report.Finding{
		App: "uBlock Origin", Extension: true, AppVersion: "1.0", AffectedRange: "all versions",
	})
	joined := strings.Join(tips, "\n")
	if !strings.Contains(joined, "extension") {
		t.Fatalf("expected extension tip: %v", tips)
	}
}

func TestRulesGeneric(t *testing.T) {
	tips := Rules(report.Finding{App: "WeirdApp", AppVersion: "1.0"})
	joined := strings.Join(tips, "\n")
	if !strings.Contains(joined, "vendor") {
		t.Fatalf("expected generic vendor tip: %v", tips)
	}
}

func TestUpperBound(t *testing.T) {
	cases := map[string]string{
		"<18.0":         "18.0",
		">=10.15,<12.0": "12.0",
		"<=9.1":         "9.1",
		// An OSV advisory's segments are " | "-joined.
		">=1.16.0,<2.2.10 | >=2.2.11,<2.2.18": "2.2.10",
		"all versions":                        "",
		"":                                    "",
	}
	for in, want := range cases {
		got, ok := upperBound(in)
		if want == "" {
			if ok {
				t.Errorf("%q: unexpected bound %q", in, got)
			}
			continue
		}
		if !ok || got != want {
			t.Errorf("%q: got %q/%v want %q", in, got, ok, want)
		}
	}
}
