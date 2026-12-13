package match

import (
	"testing"

	"github.com/abecher22/cvescan/internal/nvd"
)

func boolPtr(b bool) *bool { return &b }

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0.0", "1.0", 0},
		{"1.2", "1.10", -1},
		{"2.0", "1.9.9", 1},
		{"18.0", "4.0", 1},
		{"", "", 0},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestNormalizeVersion(t *testing.T) {
	cases := map[string]string{
		"Adobe Updater 6.2.0.1474": "6.2.0.1474",
		"  1.2.3  ":                "1.2.3",
		"v2.0":                     "2.0",
		"":                         "",
	}
	for in, want := range cases {
		if got := NormalizeVersion(in); got != want {
			t.Errorf("NormalizeVersion(%q)=%q want %q", in, got, want)
		}
	}
}

func TestCpeMatchSkipsForeignPlatform(t *testing.T) {
	target := ProductTarget{Part: "a", Vendor: "duckduckgo", Product: "duckduckgo"}
	m := nvd.CPEMatch{
		Criteria:            "cpe:2.3:a:duckduckgo:duckduckgo:*:*:*:*:*:iphone_os:*:*",
		VersionEndExcluding: "8.0",
	}
	ok, _ := CPEMatchApplies(m, target, "7.0")
	if ok {
		t.Fatal("expected iphone_os target_sw to be skipped")
	}
}

func TestCpeMatchPlatformFiltering(t *testing.T) {
	// A Linux-targeted entry belongs to a Linux scan and is foreign to a
	// Mac scan; the reverse holds for a macOS-targeted entry.
	target := ProductTarget{Part: "a", Vendor: "vendor", Product: "product"}
	linux := nvd.CPEMatch{Criteria: "cpe:2.3:a:vendor:product:1.0:*:*:*:*:linux:*:*"}
	mac := nvd.CPEMatch{Criteria: "cpe:2.3:a:vendor:product:1.0:*:*:*:*:macos:*:*"}

	target.Platform = "linux"
	if ok, _ := CPEMatchApplies(linux, target, "1.0"); !ok {
		t.Fatal("linux target_sw must be kept when scanning Linux")
	}
	if ok, _ := CPEMatchApplies(mac, target, "1.0"); ok {
		t.Fatal("macos target_sw must be skipped when scanning Linux")
	}

	target.Platform = "darwin"
	if ok, _ := CPEMatchApplies(linux, target, "1.0"); ok {
		t.Fatal("linux target_sw must be skipped when scanning a Mac")
	}
	if ok, _ := CPEMatchApplies(mac, target, "1.0"); !ok {
		t.Fatal("macos target_sw must be kept when scanning a Mac")
	}
}

func TestCpeMatchApplies(t *testing.T) {
	target := ProductTarget{Part: "a", Vendor: "apple", Product: "safari"}
	t.Run("version range", func(t *testing.T) {
		m := nvd.CPEMatch{
			Criteria:            "cpe:2.3:a:apple:safari:*:*:*:*:*:*:*:*",
			VersionEndExcluding: "18.0",
		}
		ok, rng := CPEMatchApplies(m, target, "17.5")
		if !ok || rng != "<18.0" {
			t.Fatalf("got ok=%v rng=%q", ok, rng)
		}
		ok, _ = CPEMatchApplies(m, target, "18.0")
		if ok {
			t.Fatal("18.0 should be outside <18.0")
		}
	})
	t.Run("vulnerable false", func(t *testing.T) {
		m := nvd.CPEMatch{
			Vulnerable:          boolPtr(false),
			Criteria:            "cpe:2.3:a:apple:safari:*:*:*:*:*:*:*:*",
			VersionEndExcluding: "18.0",
		}
		if ok, _ := CPEMatchApplies(m, target, "17.0"); ok {
			t.Fatal("vulnerable:false must not match")
		}
	})
	t.Run("unconstrained with known version", func(t *testing.T) {
		m := nvd.CPEMatch{Criteria: "cpe:2.3:a:apple:safari:*:*:*:*:*:*:*:*"}
		if ok, _ := CPEMatchApplies(m, target, "17.0"); ok {
			t.Fatal("unconstrained entry with known version must not match")
		}
	})
	t.Run("pinned version", func(t *testing.T) {
		m := nvd.CPEMatch{Criteria: "cpe:2.3:a:apple:safari:17.5:*:*:*:*:*:*:*"}
		ok, _ := CPEMatchApplies(m, target, "17.5")
		if !ok {
			t.Fatal("pinned 17.5 should match installed 17.5")
		}
		ok, _ = CPEMatchApplies(m, target, "17.6")
		if ok {
			t.Fatal("pinned 17.5 should not match 17.6")
		}
	})
}

func TestConfigurationsAffectORNode(t *testing.T) {
	target := ProductTarget{Part: "a", Vendor: "apple", Product: "safari"}
	configs := []nvd.Configuration{{
		Nodes: []nvd.Node{{
			Operator: "OR",
			CPEMatch: []nvd.CPEMatch{
				{Criteria: "cpe:2.3:a:other:product:*:*:*:*:*:*:*:*", VersionEndExcluding: "2.0"},
				{Criteria: "cpe:2.3:a:apple:safari:*:*:*:*:*:*:*:*", VersionEndExcluding: "18.0"},
			},
		}},
	}}
	ok, rng := ConfigurationsAffect(configs, target, "17.0")
	if !ok || rng != "<18.0" {
		t.Fatalf("got ok=%v rng=%q", ok, rng)
	}
}
