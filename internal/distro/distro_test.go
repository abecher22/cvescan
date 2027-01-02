package distro

import "testing"

type ecosystemCase struct {
	name    string
	content string
	want    string
	wantOK  bool
}

func TestEcosystem(t *testing.T) {
	cases := []ecosystemCase{
		{
			name:    "debian bookworm",
			content: "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n",
			want:    "Debian:12",
			wantOK:  true,
		},
		{
			name:    "debian bullseye",
			content: "ID=debian\nVERSION_ID='11'\n",
			want:    "Debian:11",
			wantOK:  true,
		},
		{
			name:    "ubuntu noble LTS",
			content: "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.3 LTS (Noble Numbat)\"\nID=ubuntu\n",
			want:    "Ubuntu:24.04",
			wantOK:  true,
		},
		{
			name:    "ubuntu jammy",
			content: "ID=ubuntu\nVERSION_ID=22.04\n",
			want:    "Ubuntu:22.04",
			wantOK:  true,
		},
		{
			name:    "debian uppercase id normalised",
			content: "ID=Debian\nVERSION_ID=12\n",
			want:    "Debian:12",
			wantOK:  true,
		},
		{
			name:    "alpine stable",
			content: "ID=alpine\nVERSION_ID=\"3.19\"\n",
			want:    "Alpine:v3.19",
			wantOK:  true,
		},
		// Alpine's real os-release carries no VERSION_ID: the release is
		// in PRETTY_NAME.
		{
			name: "alpine os-release without version",
			content: `NAME="Alpine Linux"
ID=alpine
PRETTY_NAME="Alpine Linux v3.20"
HOME_URL="https://alpinelinux.org/"`,
			want:   "Alpine:v3.20",
			wantOK: true,
		},
		// A point release drops to its base release: 3.20.10 is covered
		// when 3.20 is.
		{
			name:    "alpine point release",
			content: "ID=alpine\nVERSION_ID=\"3.20.10\"\n",
			want:    "Alpine:v3.20",
			wantOK:  true,
		},
	}
	runEcosystemCases(t, cases)
}

func TestEcosystemUncovered(t *testing.T) {
	cases := []ecosystemCase{
		// Releases OSV does not cover fall back to NVD rather than
		// silently reporting clean: the API answers queries for them
		// with zero results, not an error.
		{
			name:    "debian squeeze predates OSV coverage",
			content: "ID=debian\nVERSION_ID=\"6\"\n",
			want:    "",
			wantOK:  false,
		},
		{
			name:    "ubuntu interim release is not covered",
			content: "ID=ubuntu\nVERSION_ID=\"25.04\"\n",
			want:    "",
			wantOK:  false,
		},
		{
			name:    "alpine old release is not covered",
			content: "ID=alpine\nVERSION_ID=\"3.8.9\"\n",
			want:    "",
			wantOK:  false,
		},
		{
			name:    "arch is not mapped",
			content: "ID=arch\n",
			want:    "",
			wantOK:  false,
		},
		{
			name:    "fedora is not mapped",
			content: "ID=fedora\nVERSION_ID=\"38\"\n",
			want:    "",
			wantOK:  false,
		},
		{
			name:    "rocky is not mapped yet",
			content: "ID=\"rocky\"\nVERSION_ID=\"9.4\"\n",
			want:    "",
			wantOK:  false,
		},
		// Malformed or identity-less input.
		{
			name:    "empty content",
			content: "",
			want:    "",
			wantOK:  false,
		},
		{
			name:    "no version id",
			content: "ID=debian\nPRETTY_NAME=\"Debian\"\n",
			want:    "",
			wantOK:  false,
		},
		{
			name:    "unknown id",
			content: "ID=gentoo\nVERSION_ID=\"2.14\"\n",
			want:    "",
			wantOK:  false,
		},
	}
	runEcosystemCases(t, cases)
}

func runEcosystemCases(t *testing.T, cases []ecosystemCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := Ecosystem(tc.content)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("Ecosystem() = (%q, %v), want (%q, %v)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestParse(t *testing.T) {
	content := "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME='Ubuntu 24.04'\n# comment\n\nBAD LINE\n"
	vals := parse(content)
	if vals["ID"] != "ubuntu" {
		t.Errorf("ID = %q", vals["ID"])
	}
	if vals["VERSION_ID"] != "24.04" {
		t.Errorf("VERSION_ID = %q (quotes should be stripped)", vals["VERSION_ID"])
	}
	if vals["PRETTY_NAME"] != "Ubuntu 24.04" {
		t.Errorf("PRETTY_NAME = %q", vals["PRETTY_NAME"])
	}
	if _, ok := vals["BAD LINE"]; ok {
		t.Error("a line without = should be skipped")
	}
}

func TestMajorVersion(t *testing.T) {
	cases := []struct{ in, want string }{
		{"12", "12"},
		{"9.4", "9"},
		{"24.04", "24"},
		{"3", "3"},
	}
	for _, tc := range cases {
		if got := majorVersion(tc.in); got != tc.want {
			t.Errorf("majorVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDetectMissingFile(t *testing.T) {
	// On a host without /etc/os-release (macOS, or a stripped container)
	// Detect reports no ecosystem rather than failing.
	old := osReleasePath
	osReleasePath = t.TempDir() + "/does-not-exist"
	t.Cleanup(func() { osReleasePath = old })
	if _, ok := Detect(); ok {
		t.Error("Detect() should report no ecosystem when the file is missing")
	}
	if id := DetectIdentity(); id != (Identity{}) {
		t.Errorf("DetectIdentity() = %+v, want the zero identity when the file is missing", id)
	}
}

func TestParseIdentity(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    Identity
	}{
		{
			name:    "ubuntu noble LTS",
			content: "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.3 LTS (Noble Numbat)\"\nID=ubuntu\n",
			want:    Identity{Family: "ubuntu", Release: "24.04"},
		},
		{
			name:    "debian bookworm",
			content: "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n",
			want:    Identity{Family: "debian", Release: "12"},
		},
		{
			name:    "uppercase id is lowercased",
			content: "ID=Debian\nVERSION_ID=12\n",
			want:    Identity{Family: "debian", Release: "12"},
		},
		{
			name:    "fedora carries no OSV ecosystem but a purl identity",
			content: "ID=fedora\nVERSION_ID=\"38\"\n",
			want:    Identity{Family: "fedora", Release: "38"},
		},
		{
			name:    "no version id leaves the release empty",
			content: "ID=arch\n",
			want:    Identity{Family: "arch"},
		},
		{
			name:    "empty content is the zero identity",
			content: "",
			want:    Identity{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParseIdentity(tc.content); got != tc.want {
				t.Errorf("ParseIdentity() = %+v, want %+v", got, tc.want)
			}
		})
	}
}
