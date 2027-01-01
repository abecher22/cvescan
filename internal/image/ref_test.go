package image

import "testing"

func TestParse(t *testing.T) {
	tests := []struct {
		in   string
		want Ref
	}{
		{"alpine", Ref{Registry: "docker.io", Name: "library/alpine", Tag: "latest"}},
		{"alpine:3.20", Ref{Registry: "docker.io", Name: "library/alpine", Tag: "3.20"}},
		{"redis", Ref{Registry: "docker.io", Name: "library/redis", Tag: "latest"}},
		{"myorg/app:v1", Ref{Registry: "docker.io", Name: "myorg/app", Tag: "v1"}},
		{"myorg/app", Ref{Registry: "docker.io", Name: "myorg/app", Tag: "latest"}},
		{"quay.io/org/app:1.2", Ref{Registry: "quay.io", Name: "org/app", Tag: "1.2"}},
		{"quay.io/org/app", Ref{Registry: "quay.io", Name: "org/app", Tag: "latest"}},
		{"localhost:5000/app", Ref{Registry: "localhost:5000", Name: "app", Tag: "latest"}},
		{"localhost:5000/app:dev", Ref{Registry: "localhost:5000", Name: "app", Tag: "dev"}},
		{"10.0.0.1:5000/team/app:v2", Ref{Registry: "10.0.0.1:5000", Name: "team/app", Tag: "v2"}},
		{"ghcr.io/o/r@sha256:" + "ab", Ref{Registry: "ghcr.io", Name: "o/r", Digest: "sha256:ab"}},
		{"alpine@sha256:" + "cd", Ref{Registry: "docker.io", Name: "library/alpine", Digest: "sha256:cd"}},
		{"  alpine:3.20  ", Ref{Registry: "docker.io", Name: "library/alpine", Tag: "3.20"}},
		// A tag with a hyphen, and a namespace that looks like a version.
		{"nginx:1.25-alpine", Ref{Registry: "docker.io", Name: "library/nginx", Tag: "1.25-alpine"}},
		{"registry.example.com:8080/a/b/c", Ref{Registry: "registry.example.com:8080", Name: "a/b/c", Tag: "latest"}},
	}
	for _, tc := range tests {
		got, err := Parse(tc.in)
		if err != nil {
			t.Errorf("Parse(%q) error = %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("Parse(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{
		"", "   ",
		"alpine@sha:abcd@sha:ef01", // two @ separators
		"alpine:",                  // empty tag
		"alpine@:",                 // empty digest
		"alpine@sha256",            // no colon in the digest
		"alpine@sha:xyz",           // non-hex digest
		"@sha256:ab",               // no repository
	} {
		if _, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = nil error, want an error", in)
		}
	}
}

func TestRefString(t *testing.T) {
	tests := []struct {
		ref  Ref
		want string
	}{
		{Ref{Registry: "docker.io", Name: "library/alpine", Tag: "latest"}, "docker.io/library/alpine:latest"},
		{Ref{Registry: "docker.io", Name: "myorg/app", Tag: "v1"}, "docker.io/myorg/app:v1"},
		{Ref{Registry: "quay.io", Name: "o/r", Digest: "sha256:ab"}, "quay.io/o/r@sha256:ab"},
	}
	for _, tc := range tests {
		if got := tc.ref.String(); got != tc.want {
			t.Errorf("String() = %q, want %q", got, tc.want)
		}
	}
	// The round trip: parsing a reference and re-rendering it is stable.
	in := "registry.example.com:5000/team/app:1.2"
	r, err := Parse(in)
	if err != nil {
		t.Fatalf("Parse(%q) error = %v", in, err)
	}
	if got := r.String(); got != in {
		t.Errorf("String() = %q, want %q", got, in)
	}
}
