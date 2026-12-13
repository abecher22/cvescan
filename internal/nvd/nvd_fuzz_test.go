package nvd

import "testing"

// FuzzParseCPE checks that splitting an arbitrary string as a CPE never
// panics, and that a successful parse is consistent with itself: the same
// input always yields the same fields and the same verdict.
func FuzzParseCPE(f *testing.F) {
	seeds := []string{
		"cpe:2.3:a:apple:safari:15.2:*:*:*:*:*:*:*",
		"cpe:2.3:o:linux:linux_kernel",
		"cpe:2.2:a:apple:safari",
		"cpe:2.3:a:apple:safari:",
		"garbage",
		"",
		"cpe:",
		"cpe:2.3::",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, s string) {
		part, vendor, product, ver, err := ParseCPE(s)
		part2, vendor2, product2, ver2, err2 := ParseCPE(s)
		if (err == nil) != (err2 == nil) || part != part2 || vendor != vendor2 ||
			product != product2 || ver != ver2 {
			t.Fatalf("ParseCPE(%q) is not deterministic: (%q,%q,%q,%q,%v) vs (%q,%q,%q,%q,%v)",
				s, part, vendor, product, ver, err, part2, vendor2, product2, ver2, err2)
		}
	})
}
