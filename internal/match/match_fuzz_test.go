package match

import (
	"encoding/json"
	"testing"

	"github.com/abecher22/cvescan/internal/nvd"
)

// fuzzTarget is the product the match fuzz targets evaluate against.
var fuzzTarget = ProductTarget{Part: "a", Vendor: "apple", Product: "safari", Platform: "linux"}

// FuzzCPEMatchApplies checks that evaluating an arbitrary cpeMatch entry
// against an arbitrary installed version never panics: a true answer always
// carries an affected range, and the evaluation is deterministic.
func FuzzCPEMatchApplies(f *testing.F) {
	seeds := []struct{ criteria, installed, start, end string }{
		{"cpe:2.3:a:apple:safari:15.2:*:*:*:*:*:*:*", "15.2", "", ""},
		{"cpe:2.3:a:apple:safari", "16.0", "10.15", "17.0"},
		{"cpe:2.3:o:linux:linux_kernel", "6.8.0", "5.0", ""},
		{"garbage", "1.0", "1.0", "2.0"},
		{"cpe:2.3:a:apple:safari", "", "", ""},
		{"cpe:2.3:a:apple:safari", "15.2", "15.2", "15.2"},
		{"cpe:2.3:a:apple:safari", "15.2", "", "15.2"},
	}
	for _, s := range seeds {
		f.Add(s.criteria, s.installed, s.start, s.end)
	}

	f.Fuzz(func(t *testing.T, criteria, installed, start, end string) {
		m := nvd.CPEMatch{
			Criteria:              criteria,
			VersionStartIncluding: start,
			VersionEndExcluding:   end,
		}
		ok, rng := CPEMatchApplies(m, fuzzTarget, installed)
		if ok && rng == "" {
			t.Fatalf("CPEMatchApplies matched %q at %q with an empty range", criteria, installed)
		}
		ok2, rng2 := CPEMatchApplies(m, fuzzTarget, installed)
		if ok != ok2 || rng != rng2 {
			t.Fatalf("CPEMatchApplies is not deterministic for %q", criteria)
		}
	})
}

// FuzzConfigurationsAffect feeds adversarial NVD-shaped configuration JSON
// through the whole evaluation path: a document that fails to parse never
// reaches the matcher, and one that parses must evaluate without panicking.
func FuzzConfigurationsAffect(f *testing.F) {
	seeds := []string{
		`[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:apple:safari","versionEndExcluding":"16.0"}]}]}]`,
		`[{"nodes":[{"operator":"AND","nodes":[{"cpeMatch":[{"criteria":"cpe:2.3:a:apple:safari:15.2"}]},{"criteria":"cpe:2.3:a:apple:safari:16.0"}]}]}]`,
		`[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:a:apple:safari"}]}]}]`,
		`[]`,
		`not json`,
		`{"nodes":{}}`,
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, doc string) {
		var configs []nvd.Configuration
		if err := json.Unmarshal([]byte(doc), &configs); err != nil {
			return // malformed documents never reach the matcher
		}
		affected, rng := ConfigurationsAffect(configs, fuzzTarget, "15.2")
		if affected && rng == "" {
			t.Fatalf("ConfigurationsAffect matched with an empty range on %q", doc)
		}
	})
}
