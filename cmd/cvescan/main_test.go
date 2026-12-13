package main

import (
	"context"
	"strings"
	"testing"

	"cvescan/internal/scan"
)

func TestValidateFailOn(t *testing.T) {
	for _, band := range []string{"", "critical", "High", " medium ", "LOW"} {
		if err := validateFailOn(band); err != nil {
			t.Errorf("validateFailOn(%q) = %v, want nil", band, err)
		}
	}
	for _, band := range []string{"urgent", "criticals"} {
		if err := validateFailOn(band); err == nil {
			t.Errorf("validateFailOn(%q) = nil, want an error", band)
		}
	}
}

func TestRunRejectsJSONAndSARIFTogether(t *testing.T) {
	err := run(context.Background(), scan.Options{JSONOut: true, SARIFOut: true})
	if err == nil || !strings.Contains(err.Error(), "--json") || !strings.Contains(err.Error(), "--sarif") {
		t.Fatalf("err = %v, want the mutually-exclusive error", err)
	}
}
