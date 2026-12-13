package main

import (
	"context"
	"strings"
	"testing"

	"github.com/abecher22/cvescan/internal/history"
	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/scan"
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
	err := run(context.Background(), scan.Options{JSONOut: true, SARIFOut: true}, false)
	if err == nil || !strings.Contains(err.Error(), "--json") || !strings.Contains(err.Error(), "--sarif") {
		t.Fatalf("err = %v, want the mutually-exclusive error", err)
	}
}

func TestSaveHistorySkipsWhenDisabled(t *testing.T) {
	// --no-history never writes, and a nil result is never saved: both
	// must be silent no-ops rather than errors.
	store := history.New()
	saveHistory(nil, store, true, false)
	saveHistory(&report.Result{}, store, true, false)
}
