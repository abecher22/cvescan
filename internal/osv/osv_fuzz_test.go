package osv

import "testing"

// FuzzCVSS3BaseScore drives the CVSS vector parser with arbitrary input:
// any vector must either score within 0-10 or be rejected, never panic.
func FuzzCVSS3BaseScore(f *testing.F) {
	f.Add("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	f.Add("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:C/C:L/I:N/A:N")
	f.Add("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
	f.Add("9.8")
	f.Add("garbage")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		score, ok := CVSS3BaseScore(s)
		if !ok {
			return
		}
		if score < 0 || score > 10 {
			t.Fatalf("score %v out of range for %q", score, s)
		}
	})
}
