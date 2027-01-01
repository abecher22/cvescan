// Package image inventories a container image for scanning: it resolves the
// image reference, pulls the image's layers from a registry over the v2
// protocol — without a container runtime — and reads the image's operating
// system identity and package database from the layers. The scan package
// turns the inventory into the same distro/NVD targets a host scan builds.
package image

import (
	"errors"
	"fmt"
	"strings"
)

// Ref is a container image reference in canonical form: the registry that
// hosts it, the repository name (namespace included), and the tag or digest
// that pins the exact image. A reference that names neither a tag nor a
// digest resolves to the registry's "latest" tag.
type Ref struct {
	// Registry is the host that hosts the image; "docker.io" when the
	// reference names none.
	Registry string
	// Name is the repository path within the registry, namespace included
	// ("library/alpine", "ghcr.io images: owner/image"). A name without a
	// namespace is a Docker Hub image and gets the "library/" prefix.
	Name string
	// Tag names the image within the repository ("3.20"); "latest" when the
	// reference names none. It is empty when the reference pins a digest
	// alone — the tag a digest resolves to is unknown until the pull.
	Tag string
	// Digest pins the exact image manifest ("sha256:<hex>") when the
	// reference carries an "@".
	Digest string
}

// Parse resolves a container image reference into its canonical form. The
// reference may name a registry host (a first path component with a dot, a
// port, or the literal "localhost"), a repository with or without a
// namespace, a tag, and a digest pin:
//
//	"alpine"                 docker.io/library/alpine:latest
//	"alpine:3.20"            docker.io/library/alpine:3.20
//	"redis"                  docker.io/library/redis:latest
//	"myorg/app:v1"           docker.io/myorg/app:v1
//	"quay.io/org/app:1.2"    quay.io/org/app:1.2
//	"localhost:5000/app"     localhost:5000/app:latest
//	"ghcr.io/o/r@sha256:ab…" ghcr.io/o/r@sha256:ab…
//
// The digest pin wins over the tag for the pull; both may be present, and
// String reports them the way the reference did.
func Parse(s string) (Ref, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Ref{}, errors.New("the image reference is empty")
	}
	if strings.Count(s, "@") > 1 {
		return Ref{}, errors.New("an image reference has at most one \"@\" separator")
	}

	r := Ref{Registry: "docker.io", Tag: "latest"}

	namePart := s
	if before, digestPart, ok := strings.Cut(s, "@"); ok {
		r.Digest = digestPart
		if err := validateDigest(r.Digest); err != nil {
			return Ref{}, err
		}
		namePart = before
	}

	// A tag is the component after a ":" that comes after the last "/":
	// a ":" inside the first path component belongs to a registry host
	// with a port, not a tag.
	if i := strings.LastIndexByte(namePart, ':'); i > strings.LastIndexByte(namePart, '/') {
		r.Tag = namePart[i+1:]
		namePart = namePart[:i]
	}
	if r.Tag == "" {
		return Ref{}, errors.New("the image reference names an empty tag")
	}

	// A registry host is the first path component when it carries a domain
	// or a port, or is the literal "localhost"; anything else points at
	// docker.io. A component without a following path is a repository name,
	// not a host.
	if i := strings.IndexByte(namePart, '/'); i >= 0 {
		host := namePart[:i]
		if host == "localhost" || strings.ContainsAny(host, ".:") {
			r.Registry = host
			namePart = namePart[i+1:]
		}
	}

	if namePart == "" {
		return Ref{}, errors.New("the image reference names no repository")
	}
	// A single-component name is a Docker Hub image and carries the
	// "library/" namespace; other registries have no such namespace, so
	// "localhost:5000/app" names the repository "app".
	if r.Registry == "docker.io" && !strings.Contains(namePart, "/") {
		namePart = "library/" + namePart
	}
	r.Name = namePart

	// A digest pin supersedes the tag: the tag a digest resolves to is
	// unknown until the pull, and the manifest is fetched by digest.
	if r.Digest != "" {
		r.Tag = ""
	}
	return r, nil
}

// validateDigest reports whether d has the "algo:hex" shape of a registry
// content digest.
func validateDigest(d string) error {
	algo, hex, ok := strings.Cut(d, ":")
	if !ok || algo == "" || hex == "" {
		return fmt.Errorf("invalid image digest %q: want algo:hex", d)
	}
	for _, c := range hex {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return fmt.Errorf("invalid image digest %q: the hex part is not hexadecimal", d)
		}
	}
	return nil
}

// String returns the fully-qualified reference: the registry, the name, and
// the tag and/or digest pin. A digest pin without a tag is the digest alone;
// with a tag, the tag leads ("name:tag@digest").
func (r Ref) String() string {
	s := r.Registry + "/" + r.Name
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}
