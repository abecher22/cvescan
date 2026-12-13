package nvd

import "testing"

func TestStripTrailingVersion(t *testing.T) {
	cases := map[string]string{
		"Google Chrome 120.0.6099.109": "Google Chrome",
		"Safari":                       "Safari",
		"App 1.2.3":                    "App",
		"":                             "",
	}
	for in, want := range cases {
		if got := StripTrailingVersion(in); got != want {
			t.Errorf("StripTrailingVersion(%q)=%q want %q", in, got, want)
		}
	}
}

func TestTitleMatchScoreRejectsForeignPlatform(t *testing.T) {
	if TitleMatchScore("cloudflare warp for windows", "warp") != 0 {
		t.Fatal("foreign platform title must score 0")
	}
	if TitleMatchScore("duckduckgo for ios", "duckduckgo") != 0 {
		t.Fatal("ios title must score 0")
	}
}

func TestTitleHasForeignPlatform(t *testing.T) {
	// On a Mac every listed platform is foreign, Linux included.
	if !titleHasForeignPlatform("some app for linux", "darwin") {
		t.Fatal("linux title must be foreign when scanning a Mac")
	}
	// On Linux the platform's own titles are home turf; the others stay
	// foreign.
	if titleHasForeignPlatform("some app for linux", "linux") {
		t.Fatal("linux title must not be foreign when scanning Linux")
	}
	if !titleHasForeignPlatform("some app for windows", "linux") {
		t.Fatal("windows title must stay foreign when scanning Linux")
	}
	if !titleHasForeignPlatform("some app for ios", "linux") {
		t.Fatal("ios title must stay foreign when scanning Linux")
	}
}

func TestTitleMatchScoreWordBoundaries(t *testing.T) {
	if TitleMatchScore("claude-mem helper", "claude") != 0 {
		t.Fatal("compound word must not match as consecutive words")
	}
	if TitleMatchScore("google chrome", "chrome") != 2 {
		t.Fatal("expected consecutive word match score 2")
	}
	if TitleMatchScore("safari", "safari") != 4 {
		t.Fatal("exact title should score 4")
	}
}

func TestPickBestCPEPrefersVersionFamily(t *testing.T) {
	products := []CPEProduct{
		{CPE: CPEItem{
			CPEName: "cpe:2.3:a:docker:docker:18.09.0:*:*:*:*:*:*:*",
			Titles:  []CPETitle{{Title: "Docker", Lang: "en"}},
		}},
		{CPE: CPEItem{
			CPEName: "cpe:2.3:a:docker:desktop:4.25.0:*:*:*:*:*:*:*",
			Titles:  []CPETitle{{Title: "Docker Desktop", Lang: "en"}},
		}},
	}
	info := PickBestCPE(products, "Docker Desktop", "4.25.0")
	if info == nil {
		t.Fatal("expected a CPE")
	}
	if info.Product != "desktop" {
		t.Fatalf("product = %q, want desktop (version family)", info.Product)
	}
}

func TestFamilyBonusPrefersExactOverMajor(t *testing.T) {
	if familyBonus([]string{"4.25.0", "18.09.0"}, "4.25.0") != exact {
		t.Fatal("want exact")
	}
	if familyBonus([]string{"4.0.0", "18.09.0"}, "4.25.0") != major {
		t.Fatal("want major")
	}
	if familyBonus([]string{"18.09.0"}, "4.25.0") != noMatch {
		t.Fatal("want noMatch")
	}
}

func TestParseCPE(t *testing.T) {
	part, vendor, product, ver, err := ParseCPE("cpe:2.3:a:apple:safari:17.0:*:*:*:*:*:*:*")
	if err != nil || part != "a" || vendor != "apple" || product != "safari" || ver != "17.0" {
		t.Fatalf("got %s %s %s %s err=%v", part, vendor, product, ver, err)
	}
	if _, _, _, _, err := ParseCPE("not-a-cpe"); err == nil {
		t.Fatal("expected error")
	}
}
