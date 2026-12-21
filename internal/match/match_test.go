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

func TestCpeMatchVersionSchemeMismatch(t *testing.T) {
	outlook := ProductTarget{Part: "a", Vendor: "microsoft", Product: "outlook", Platform: "darwin"}
	criteria := "cpe:2.3:a:microsoft:outlook:*:*:*:*:*:*:*:*"

	cases := []struct {
		name      string
		startInc  string
		endInc    string
		endExc    string
		installed string
		want      bool
	}{
		{"numeric vs year upper bound (CVE-2001-0538)", "", "2002", "", "16.118", false},
		{"numeric vs dotted CalVer upper bound", "", "", "2024.2", "16.118", false},
		{"year vs numeric lower bound", "1.0", "", "", "2024.1", false},
		{"year vs year upper bound matches", "", "2002", "", "2000", true},
		{"CalVer vs CalVer upper bound matches", "", "", "2024.2", "2024.1", true},
		{"CalVer above CalVer upper bound", "", "", "2024.2", "2024.2", false},
		{"numeric vs YYYYMMDD upper bound", "", "20210501", "", "16.118", false},
		{"year vs YYYYMMDD upper bound", "", "20210501", "", "2026.1", false},
		{"YYYYMMDD vs YYYYMMDD upper bound matches", "", "", "20220101", "20210501", true},
		{"explicit cross-scheme range matches numeric", "15.0", "", "2016.2", "15.5", true},
		{"explicit cross-scheme range matches year", "15.0", "", "2016.2", "2016.1", true},
		{"v-prefixed year matches year bound", "", "", "v2025.0", "v2024.3", true},
		{"non-year 4-digit major stays numeric", "", "", "3000", "16.118", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := nvd.CPEMatch{
				Criteria:              criteria,
				VersionStartIncluding: tc.startInc,
				VersionEndIncluding:   tc.endInc,
				VersionEndExcluding:   tc.endExc,
			}
			got, _ := CPEMatchApplies(m, outlook, tc.installed)
			if got != tc.want {
				t.Fatalf("CPEMatchApplies(%+v, %q) = %v, want %v", m, tc.installed, got, tc.want)
			}
		})
	}
}

func TestConfigurationsAffectANDPlatformFilter(t *testing.T) {
	appMatch := nvd.CPEMatch{
		Criteria:            "cpe:2.3:a:vendor:app:*:*:*:*:*:*:*:*",
		VersionEndExcluding: "2.0",
	}
	andCfg := func(osCriteria ...string) []nvd.Configuration {
		osMatches := make([]nvd.CPEMatch, len(osCriteria))
		for i, c := range osCriteria {
			osMatches[i] = nvd.CPEMatch{Vulnerable: boolPtr(false), Criteria: c}
		}
		return []nvd.Configuration{{
			Operator: "AND",
			Nodes: []nvd.Node{
				{Operator: "OR", CPEMatch: []nvd.CPEMatch{appMatch}},
				{Operator: "OR", CPEMatch: osMatches},
			},
		}}
	}

	cases := []struct {
		name     string
		platform string
		configs  []nvd.Configuration
		want     bool
	}{
		{"windows-only skipped on darwin", "darwin", andCfg("cpe:2.3:o:microsoft:windows_10:-:*:*:*:*:*:*:*", "cpe:2.3:o:microsoft:windows_11_24h2:-:*:*:*:*:*:*:*"), false},
		{"windows-only skipped on linux", "linux", andCfg("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"), false},
		{"macos-only kept on darwin", "darwin", andCfg("cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"), true},
		{"mac_os_x kept on darwin", "darwin", andCfg("cpe:2.3:o:apple:mac_os_x:-:*:*:*:*:*:*:*"), true},
		{"macos-only skipped on linux", "linux", andCfg("cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"), false},
		{"linux-only kept on linux", "linux", andCfg("cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"), true},
		{"ubuntu-only kept on linux", "linux", andCfg("cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*"), true},
		{"linux-only skipped on darwin", "darwin", andCfg("cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*"), false},
		{"windows or macos kept on darwin", "darwin", andCfg("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*", "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"), true},
		{"windows or macos skipped on linux", "linux", andCfg("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*", "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"), false},
		{"ios-only skipped on darwin", "darwin", andCfg("cpe:2.3:o:apple:iphone_os:-:*:*:*:*:*:*:*"), false},
		{"android-only skipped on linux", "linux", andCfg("cpe:2.3:o:google:android:-:*:*:*:*:*:*:*"), false},
		{"unrecognized OS conservatively kept", "darwin", andCfg("cpe:2.3:o:acme:custom_os:-:*:*:*:*:*:*:*"), true},
		{"non-OS companion app kept", "darwin", andCfg("cpe:2.3:a:other:host_app:1.0:*:*:*:*:*:*:*"), true},
		{"empty platform keeps windows-only", "", andCfg("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"), true},
		{"negated windows node does not exclude darwin", "darwin", []nvd.Configuration{{
			Operator: "AND",
			Nodes: []nvd.Node{
				{Operator: "OR", CPEMatch: []nvd.CPEMatch{appMatch}},
				{Operator: "OR", Negate: true, CPEMatch: []nvd.CPEMatch{{Vulnerable: boolPtr(false), Criteria: "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}}},
			},
		}}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := ProductTarget{Part: "a", Vendor: "vendor", Product: "app", Platform: tc.platform}
			got, _ := ConfigurationsAffect(tc.configs, target, "1.5")
			if got != tc.want {
				t.Fatalf("ConfigurationsAffect(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestConfigurationsAffectMultiPlatformANDConfigs(t *testing.T) {
	// Different fixed versions per OS: 1.8 is vulnerable on Windows (<2.0)
	// but already fixed on macOS (<1.5).
	configs := []nvd.Configuration{
		{
			Operator: "AND",
			Nodes: []nvd.Node{
				{Operator: "OR", CPEMatch: []nvd.CPEMatch{{Criteria: "cpe:2.3:a:vendor:app:*:*:*:*:*:*:*:*", VersionEndExcluding: "2.0"}}},
				{Operator: "OR", CPEMatch: []nvd.CPEMatch{{Vulnerable: boolPtr(false), Criteria: "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}}},
			},
		},
		{
			Operator: "AND",
			Nodes: []nvd.Node{
				{Operator: "OR", CPEMatch: []nvd.CPEMatch{{Criteria: "cpe:2.3:a:vendor:app:*:*:*:*:*:*:*:*", VersionEndExcluding: "1.5"}}},
				{Operator: "OR", CPEMatch: []nvd.CPEMatch{{Vulnerable: boolPtr(false), Criteria: "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"}}},
			},
		},
	}
	target := ProductTarget{Part: "a", Vendor: "vendor", Product: "app", Platform: "darwin"}
	if ok, _ := ConfigurationsAffect(configs, target, "1.8"); ok {
		t.Fatal("1.8 should not match Windows <2.0 config when scanning darwin")
	}
	if ok, rng := ConfigurationsAffect(configs, target, "1.4"); !ok || rng != "<1.5" {
		t.Fatalf("1.4 on darwin got ok=%v rng=%q, want ok=true rng=<1.5", ok, rng)
	}
}
