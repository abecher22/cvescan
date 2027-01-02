package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// useTestScheme points the registry client at plain HTTP so tests can run a
// local server, and restores the production scheme afterwards.
func useTestScheme(t *testing.T) {
	t.Helper()
	old := registryScheme
	registryScheme = "http"
	t.Cleanup(func() { registryScheme = old })
}

// buildTar packs the named files (no leading slash, the way layer tars
// store them) into a deterministic tar archive.
func buildTar(files map[string]string) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	for i := range keys {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	for _, name := range keys {
		content := files[name]
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			panic(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			panic(err)
		}
	}
	if err := tw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// gzipBytes compresses b with gzip, the container layer's content form.
func gzipBytes(b []byte) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(b); err != nil {
		panic(err)
	}
	if err := gz.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// childManifest is the platform-specific image manifest with the given
// layers (content digests).
func childManifest(layers ...string) []byte {
	l := make([]map[string]any, 0, len(layers))
	for _, d := range layers {
		l = append(l, map[string]any{
			"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
			"size":      1,
			"digest":    d,
		})
	}
	m := map[string]any{
		"schemaVersion": 2,
		"mediaType":     mediaTypeDockerManifest,
		"config":        map[string]any{"mediaType": "application/vnd.docker.container.image.v1+json", "size": 2, "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
		"layers":        l,
	}
	b, _ := json.Marshal(m)
	return b
}

// manifestList builds a manifest list pointing at the given children.
func manifestList(children ...map[string]any) []byte {
	m := map[string]any{
		"schemaVersion": 2,
		"mediaType":     mediaTypeDockerManifestList,
		"manifests":     children,
	}
	b, _ := json.Marshal(m)
	return b
}

func childEntry(digest, arch string) map[string]any {
	return map[string]any{
		"mediaType": mediaTypeDockerManifest,
		"digest":    digest,
		"size":      1,
		"platform":  map[string]any{"architecture": arch, "os": "linux"},
	}
}

// descPlatformOf unwraps a childEntry's platform into a desc.
func descPlatformOf(entry map[string]any) *desc {
	plat := entry["platform"].(map[string]any)
	return &desc{
		Digest:   entry["digest"].(string),
		Platform: &descPlatform{OS: plat["os"].(string), Architecture: plat["architecture"].(string)},
	}
}

// TestPickPlatform covers the platform-selection fallbacks.
func TestPickPlatform(t *testing.T) {
	arm := childEntry("sha256:arm", "arm64")
	amd := childEntry("sha256:amd", "amd64")
	win := childEntry("sha256:win", "amd64")
	win["platform"] = map[string]any{"architecture": "amd64", "os": "windows"}
	arm32 := childEntry("sha256:arm32", "arm")

	if _, err := pickPlatform([]desc{}); err == nil {
		t.Error("pickPlatform(empty) = nil error, want an error")
	}
	// Without any linux image, the first entry is the fallback.
	if e, err := pickPlatform([]desc{*descPlatformOf(win)}); err != nil || e.Digest != "sha256:win" {
		t.Errorf("pickPlatform(windows only) = %+v, %v; want the windows entry", e, err)
	}
	// A linux image of the host architecture wins over amd64.
	if runtime.GOARCH == "arm64" {
		if e, err := pickPlatform([]desc{*descPlatformOf(amd), *descPlatformOf(arm)}); err != nil || e.Digest != "sha256:arm" {
			t.Errorf("pickPlatform(amd64+arm64 on arm64) = %+v, %v; want arm64", e, err)
		}
	}
	// Without a host-arch linux image, amd64 wins over other linux archs.
	if e, err := pickPlatform([]desc{*descPlatformOf(arm32), *descPlatformOf(amd)}); err != nil || e.Digest != "sha256:amd" {
		t.Errorf("pickPlatform(arm+amd64) = %+v, %v; want amd64", e, err)
	}
}

func TestParseChallenge(t *testing.T) {
	scheme, params := parseChallenge(`Bearer realm="https://auth.example/token",service="registry.example",scope="repository:org/app:pull"`)
	if scheme != "Bearer" {
		t.Errorf("scheme = %q, want Bearer", scheme)
	}
	if params["realm"] != "https://auth.example/token" || params["service"] != "registry.example" || params["scope"] != "repository:org/app:pull" {
		t.Errorf("params = %+v, want the challenge's three parameters", params)
	}
	if scheme, _ := parseChallenge("Basic"); scheme != "Basic" {
		t.Errorf("scheme = %q, want Basic", scheme)
	}
}

func TestDockerCredentials(t *testing.T) {
	dir := t.TempDir()
	cfg := `{
		"auths": {
			"index.docker.io": {"auth": "` + base64.StdEncoding.EncodeToString([]byte("user:pass")) + `"},
			"quay.io":         {"auth": "` + base64.StdEncoding.EncodeToString([]byte("q-user:q-pass")) + `"}
		}
	}`
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	old := dockerConfigPath
	dockerConfigPath = func() (string, error) { return path, nil }
	t.Cleanup(func() { dockerConfigPath = old })

	// Both spellings of the Docker Hub host match the auth entry.
	for _, host := range []string{"docker.io", "index.docker.io", "index.docker.io/v1"} {
		u, p, ok := dockerCredentials(host)
		if !ok || u != "user" || p != "pass" {
			t.Errorf("dockerCredentials(%q) = %q, %q, %v; want user/pass", host, u, p, ok)
		}
	}
	u, p, ok := dockerCredentials("quay.io")
	if !ok || u != "q-user" || p != "q-pass" {
		t.Errorf("dockerCredentials(quay.io) = %q, %q, %v", u, p, ok)
	}
	if _, _, ok := dockerCredentials("registry.example"); ok {
		t.Error("dockerCredentials(unknown) = ok, want no credentials")
	}
	// A missing config file.
	dockerConfigPath = func() (string, error) { return filepath.Join(dir, "absent"), nil }
	if _, _, ok := dockerCredentials("docker.io"); ok {
		t.Error("dockerCredentials(missing config) = ok, want no credentials")
	}
}

// fakeRegistry is an in-process registry v2 server for the image library
// "library/alpine".
type fakeRegistry struct {
	t          *testing.T
	srv        *httptest.Server
	token      bool // true: the registry demands a bearer token
	authChecks int
	authFailed bool
	tokenScope string
	childBody  []byte
	blobs      map[string][]byte
}

func newFakeRegistry(t *testing.T, demandToken bool) *fakeRegistry {
	fr := &fakeRegistry{t: t, token: demandToken, blobs: map[string][]byte{}}
	fr.srv = httptest.NewServer(http.HandlerFunc(fr.handle))
	t.Cleanup(fr.srv.Close)
	return fr
}

// record writes the stub's answer to the response; a failed answer write is
// a test failure, not registry behaviour to exercise.
func (fr *fakeRegistry) record(w http.ResponseWriter, data []byte) {
	if _, err := w.Write(data); err != nil {
		fr.t.Errorf("writing the registry answer: %v", err)
	}
}

func (fr *fakeRegistry) handle(w http.ResponseWriter, r *http.Request) {
	fr.t.Helper()
	switch {
	case r.URL.Path == "/v2/":
		if fr.token {
			w.Header().Set("WWW-Authenticate",
				fmt.Sprintf(`Bearer realm="%s/token",service="test-registry"`, fr.srv.URL))
			w.WriteHeader(http.StatusUnauthorized)
			fr.record(w, []byte(`{"errors":[{"code":"UNAUTHORIZED"}]}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		fr.record(w, []byte(`{"version":"2.0"}`))
	case r.URL.Path == "/token":
		fr.tokenScope = r.URL.Query().Get("scope")
		fr.record(w, []byte(`{"token":"tok-123"}`))
	case r.URL.Path == "/v2/library/alpine/manifests/3.20":
		if !fr.checkAuth(w, r) {
			return
		}
		if got := r.Header.Get("Accept"); !strings.Contains(got, mediaTypeDockerManifestList) {
			fr.t.Errorf("manifest request Accept = %q, want the manifest list media type", got)
		}
		// The list carries a linux image of the host architecture (or an
		// amd64 image on any other architecture) plus a non-linux entry.
		arch := runtime.GOARCH
		if arch != "amd64" && arch != "arm64" {
			arch = "amd64"
		}
		w.Header().Set("Content-Type", mediaTypeDockerManifestList)
		fr.record(w, manifestList(childEntry("sha256:child", arch), childEntry("sha256:win", "amd64")))
	case strings.HasPrefix(r.URL.Path, "/v2/library/alpine/manifests/"):
		if !fr.checkAuth(w, r) {
			return
		}
		w.Header().Set("Content-Type", mediaTypeDockerManifest)
		fr.record(w, fr.childBody)
	case strings.HasPrefix(r.URL.Path, "/v2/library/alpine/blobs/"):
		if !fr.checkAuth(w, r) {
			return
		}
		digest := strings.TrimPrefix(r.URL.Path, "/v2/library/alpine/blobs/")
		blob, ok := fr.blobs[digest]
		if !ok {
			fr.t.Errorf("unknown layer %s requested", digest)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fr.record(w, blob)
	default:
		fr.t.Errorf("unexpected registry request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

// checkAuth enforces the registry's authentication: the bearer token when
// the registry demands one, and no Authorization header at all otherwise. A
// token-registry request that carries no token at all is the client's first
// attempt — the registry answers 401, the client authenticates, and the
// request is retried; that is the protocol, not a failure. It reports
// whether the request may proceed.
func (fr *fakeRegistry) checkAuth(w http.ResponseWriter, r *http.Request) bool {
	got := r.Header.Get("Authorization")
	if fr.token {
		if got == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		fr.authChecks++
		if got != "Bearer tok-123" {
			fr.authFailed = true
			fr.t.Errorf("request %s Authorization = %q, want the bearer token", r.URL.Path, got)
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		return true
	}
	if got != "" {
		fr.authFailed = true
		fr.t.Errorf("anonymous request %s carried Authorization %q", r.URL.Path, got)
		w.WriteHeader(http.StatusUnauthorized)
		return false
	}
	return true
}

func TestDialHost(t *testing.T) {
	// Docker Hub's registry lives at registry-1.docker.io; every other
	// registry is dialed as named.
	if got := dialHost("docker.io"); got != "registry-1.docker.io" {
		t.Errorf("dialHost(docker.io) = %q, want registry-1.docker.io", got)
	}
	for _, host := range []string{"quay.io", "ghcr.io", "localhost:5000"} {
		if got := dialHost(host); got != host {
			t.Errorf("dialHost(%q) = %q, want the host unchanged", host, got)
		}
	}
}

// hostClient points a registry client at the fake server.
func hostClient(t *testing.T, fr *fakeRegistry) *Client {
	client := NewClient(Ref{Registry: "docker.io", Name: "library/alpine", Tag: "3.20"})
	client.ref.Registry = strings.TrimPrefix(fr.srv.URL, "http://")
	return client
}

// TestClientManifestTokenFlow walks the full pull: the 401 ping, the token
// request for the repository's pull scope, and the manifest fetches with the
// bearer token — including the manifest list's platform selection.
func TestClientManifestTokenFlow(t *testing.T) {
	useTestScheme(t)
	fr := newFakeRegistry(t, true)
	fr.childBody = childManifest("sha256:layer")
	fr.blobs[digestOf(fr.childBody)] = gzipBytes(buildTar(map[string]string{}))

	client := hostClient(t, fr)
	m, digest, err := client.Manifest(context.Background())
	if err != nil {
		t.Fatalf("Manifest error = %v", err)
	}
	if digest != digestOf(fr.childBody) {
		t.Errorf("digest = %s, want the platform manifest's digest", digest)
	}
	if len(m.Layers) != 1 || m.Layers[0].Digest != "sha256:layer" {
		t.Errorf("layers = %+v, want the single layer", m.Layers)
	}
	if fr.tokenScope != "repository:library/alpine:pull" {
		t.Errorf("token scope = %q, want the repository's pull scope", fr.tokenScope)
	}
	if fr.authChecks != 2 {
		t.Errorf("token-bearing requests = %d, want the two manifest fetches", fr.authChecks)
	}
	if fr.authFailed {
		t.Error("a request reached the registry without the bearer token")
	}
}

// TestClientManifestAnonymous covers a registry that allows anonymous pulls:
// no token request, no Authorization header.
func TestClientManifestAnonymous(t *testing.T) {
	useTestScheme(t)
	fr := newFakeRegistry(t, false)
	fr.childBody = childManifest("sha256:layer")

	client := hostClient(t, fr)
	if _, _, err := client.Manifest(context.Background()); err != nil {
		t.Fatalf("Manifest error = %v", err)
	}
	if fr.tokenScope != "" {
		t.Errorf("the anonymous registry saw a token request (scope %q)", fr.tokenScope)
	}
	if fr.authFailed {
		t.Error("an anonymous request carried an Authorization header")
	}
}

// TestInventory walks a real pull of a two-layer image: the first layer
// installs the distro, the second updates it, so the topmost content wins.
func TestInventory(t *testing.T) {
	useTestScheme(t)
	fr := newFakeRegistry(t, true)

	osReleaseV11 := "PRETTY_NAME=\"Debian GNU/Linux 11 (bullseye)\"\nID=debian\nVERSION_ID=11\n"
	osReleaseV12 := "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=12\n"
	dpkgStatus := "Package: curl\nVersion: 1:7.88.1-10+deb12u10\nStatus: install ok installed\nDescription: c\n\n"

	layer1 := gzipBytes(buildTar(map[string]string{
		"etc/os-release":      osReleaseV11,
		"var/lib/dpkg/status": dpkgStatus,
		"usr/bin/hello":       "v1",
	}))
	layer2 := gzipBytes(buildTar(map[string]string{
		"etc/os-release": osReleaseV12,
		".wh.hello":      "",
	}))
	fr.childBody = childManifest(digestOf(layer1), digestOf(layer2))
	fr.blobs[digestOf(layer1)] = layer1
	fr.blobs[digestOf(layer2)] = layer2

	client := hostClient(t, fr)
	inv, err := inventoryRef(context.Background(), client, Ref{Registry: "docker.io", Name: "library/alpine", Tag: "3.20"})
	if err != nil {
		t.Fatalf("Inventory error = %v", err)
	}
	if inv.Ref != "docker.io/library/alpine:3.20" {
		t.Errorf("Ref = %q, want the fully-qualified reference", inv.Ref)
	}
	if inv.Digest != digestOf(fr.childBody) {
		t.Errorf("Digest = %s, want the platform manifest's digest", inv.Digest)
	}
	if inv.OSPretty != "Debian GNU/Linux 12 (bookworm)" {
		t.Errorf("OSPretty = %q, want the topmost layer's os-release", inv.OSPretty)
	}
	if !strings.Contains(inv.OSRelease, "VERSION_ID=12") {
		t.Errorf("OSRelease = %q, want the updated os-release", inv.OSRelease)
	}
	if inv.PkgDB != "dpkg" {
		t.Errorf("PkgDB = %q, want dpkg", inv.PkgDB)
	}
	if len(inv.Packages) != 1 {
		t.Fatalf("Packages = %+v, want the one installed package", inv.Packages)
	}
	p := inv.Packages[0]
	if p.Name != "curl" || p.PackageVersion != "1:7.88.1-10+deb12u10" || p.Version != "7.88.1" || p.SourceName != "curl" || p.Source != "dpkg" {
		t.Errorf("package = %+v, want the dpkg-reduced curl", p)
	}
	if fr.authFailed {
		t.Error("a request reached the registry without the bearer token")
	}
}

// buildTarWithLink packs the named files plus one symlink entry, the shape
// of the Debian/Ubuntu usrmerge layers.
func buildTarWithLink(files map[string]string, linkName, linkTarget string) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	entries := map[string]tarEntry{}
	for name, content := range files {
		entries[name] = tarEntry{reg: content}
	}
	entries[linkName] = tarEntry{link: linkTarget}
	for _, name := range sortedKeysOf(entries) {
		e := entries[name]
		hdr := &tar.Header{Name: name, Mode: 0o644}
		switch {
		case e.reg != "":
			hdr.Typeflag = tar.TypeReg
			hdr.Size = int64(len(e.reg))
		case e.link != "":
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = e.link
		}
		if err := tw.WriteHeader(hdr); err != nil {
			panic(err)
		}
		if e.reg != "" {
			if _, err := tw.Write([]byte(e.reg)); err != nil {
				panic(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// tarEntry is one buildTarWithLink entry: a regular file or a symlink.
type tarEntry struct {
	reg  string
	link string
}

// sortedKeysOf orders the keys of a tarEntry map, so buildTarWithLink's
// output is deterministic.
func sortedKeysOf(m map[string]tarEntry) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := range keys {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}

// TestInventorySymlinkedOSRelease covers the Debian/Ubuntu usrmerge shape:
// /etc/os-release is a symlink, so the walk resolves it to the file its
// link points at.
func TestInventorySymlinkedOSRelease(t *testing.T) {
	useTestScheme(t)
	fr := newFakeRegistry(t, true)

	osRelease := "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=12\n"
	dpkgStatus := "Package: curl\nVersion: 1:7.88.1-10+deb12u10\nStatus: install ok installed\nDescription: c\n\n"
	layer := gzipBytes(buildTarWithLink(map[string]string{
		"usr/lib/os-release":  osRelease,
		"var/lib/dpkg/status": dpkgStatus,
	}, "etc/os-release", "../usr/lib/os-release"))
	fr.childBody = childManifest(digestOf(layer))
	fr.blobs[digestOf(layer)] = layer

	client := hostClient(t, fr)
	inv, err := inventoryRef(context.Background(), client, Ref{Registry: "docker.io", Name: "library/debian", Tag: "bookworm"})
	if err != nil {
		t.Fatalf("Inventory error = %v", err)
	}
	if inv.OSPretty != "Debian GNU/Linux 12 (bookworm)" {
		t.Errorf("OSPretty = %q, want the content the symlinked os-release points at", inv.OSPretty)
	}
	if inv.PkgDB != "dpkg" || len(inv.Packages) != 1 {
		t.Errorf("PkgDB = %q, packages = %+v, want the dpkg inventory", inv.PkgDB, inv.Packages)
	}
}

// TestInventoryNoPackageDB reports the error for an image without a
// recognizable package database.
func TestInventoryNoPackageDB(t *testing.T) {
	useTestScheme(t)
	fr := newFakeRegistry(t, true)
	layer := gzipBytes(buildTar(map[string]string{
		"etc/os-release": "PRETTY_NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.20\n",
	}))
	fr.childBody = childManifest(digestOf(layer))
	fr.blobs[digestOf(layer)] = layer

	client := hostClient(t, fr)
	_, err := inventoryRef(context.Background(), client, Ref{Registry: "docker.io", Name: "library/alpine", Tag: "3.20"})
	if err == nil || !strings.Contains(err.Error(), "package database") {
		t.Errorf("inventory error = %v, want the no-package-database error", err)
	}
}
