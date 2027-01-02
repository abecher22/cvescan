package image

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// The registry media types cvescan accepts. The image manifest types are the
// actual image description; the list and index types name the
// platform-specific children of a multi-architecture image.
const (
	mediaTypeDockerManifest     = "application/vnd.docker.distribution.manifest.v2+json"
	mediaTypeOCIManifest        = "application/vnd.oci.image.manifest.v1+json"
	mediaTypeDockerManifestList = "application/vnd.docker.distribution.manifest.list.v2+json"
	mediaTypeOCIIndex           = "application/vnd.oci.image.index.v1+json"
)

// registryScheme is the scheme the registry client dials. It is a var so
// tests can point the client at a plain-HTTP test server.
var registryScheme = "https"

// dockerConfigPath locates the Docker credentials file. It is a var so
// tests can point it at a fixture.
var dockerConfigPath = func() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".docker", "config.json"), nil
}

// Client talks to one registry's v2 API: it authenticates, resolves the
// image manifest of a reference, and streams the image's layers. It holds no
// state beyond the bearer token the registry hands out, and makes no request
// of its own — every operation takes the caller's context.
type Client struct {
	ref   Ref
	http  *http.Client
	token string
}

// NewClient builds a registry client for the reference's registry host. The
// client has no timeout of its own: a layer pull can run for minutes, and
// only the caller's context bounds the work.
func NewClient(ref Ref) *Client {
	return &Client{
		ref:  ref,
		http: &http.Client{},
	}
}

// dialHost returns the host the client actually dials for a registry:
// Docker Hub's official registry lives at registry-1.docker.io, not at
// docker.io — the name the references carry.
func dialHost(registry string) string {
	if registry == "docker.io" {
		return "registry-1.docker.io"
	}
	return registry
}

// manifest is the registry's image manifest (the Docker v2 and OCI shapes
// share the fields cvescan reads) and, for a multi-architecture image, the
// manifest list that points at the platform-specific manifests.
type manifest struct {
	SchemaVersion int    `json:"schemaVersion"`
	MediaType     string `json:"mediaType"`
	// Config is the descriptor of the image's configuration blob; cvescan
	// does not read the blob itself.
	Config desc `json:"config"`
	// Manifests is set on a manifest list or index: the platform-specific
	// children.
	Manifests []desc `json:"manifests"`
	// Layers is set on an image manifest: the layer blobs, in the order the
	// image applies them.
	Layers []desc `json:"layers"`
}

// desc is a content-addressed blob descriptor.
type desc struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	// Platform names the child manifest's target platform; set on manifest
	// list entries.
	Platform *descPlatform `json:"platform"`
}

type descPlatform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant"`
}

// Manifest resolves the reference to the image manifest of the platform the
// host runs: when the registry answers with a manifest list or index, it
// follows the entry for a linux image of the host architecture, falling back
// to a linux amd64 image, then to any entry. The digest of the manifest it
// settles on — the image's identity — is reported alongside.
func (c *Client) Manifest(ctx context.Context) (*manifest, string, error) {
	reference := c.ref.Digest
	if reference == "" {
		reference = c.ref.Tag
	}
	if reference == "" {
		reference = "latest"
	}
	m, digest, err := c.fetchManifest(ctx, reference)
	if err != nil {
		return nil, "", err
	}
	if len(m.Manifests) == 0 {
		return m, digest, nil
	}
	child, err := pickPlatform(m.Manifests)
	if err != nil {
		return nil, "", err
	}
	m, digest, err = c.fetchManifest(ctx, child.Digest)
	if err != nil {
		return nil, "", err
	}
	if len(m.Manifests) != 0 {
		return nil, "", errors.New("the platform manifest is itself a manifest list")
	}
	return m, digest, nil
}

// fetchManifest fetches the manifest named by reference (a tag or a digest)
// from the registry. A registry that demands a bearer token is authenticated
// on the first 401, and the request is retried once.
func (c *Client) fetchManifest(ctx context.Context, reference string) (*manifest, string, error) {
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			registryScheme+"://"+dialHost(c.ref.Registry)+"/v2/"+c.ref.Name+"/manifests/"+reference, nil)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("Accept", strings.Join([]string{
			mediaTypeDockerManifest, mediaTypeOCIManifest,
			mediaTypeDockerManifestList, mediaTypeOCIIndex,
		}, ", "))
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, "", fmt.Errorf("fetching the manifest: %w", err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return nil, "", fmt.Errorf("reading the manifest: %w", err)
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 && c.token == "" {
			if err := c.authenticate(ctx); err != nil {
				return nil, "", err
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, "", fmt.Errorf("the registry answered %d for %s: %s", resp.StatusCode, reference, firstLine(body))
		}
		var m manifest
		if err := json.Unmarshal(body, &m); err != nil {
			return nil, "", fmt.Errorf("the manifest is not JSON: %w", err)
		}
		return &m, digestOf(body), nil
	}
	return nil, "", errors.New("the registry keeps refusing the pull")
}

// authenticate resolves a bearer token from the registry's challenge: a
// 401 to the version ping names the token service in its WWW-Authenticate
// header, and the token is requested for the repository's pull scope with
// the credentials ~/.docker/config.json records for the host, when it has
// any. A 200 ping needs no token: the registry allows anonymous pulls.
func (c *Client) authenticate(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, registryScheme+"://"+dialHost(c.ref.Registry)+"/v2/", nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("contacting the registry: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized:
		scheme, params := parseChallenge(resp.Header.Get("WWW-Authenticate"))
		if scheme != "Bearer" {
			return fmt.Errorf("the registry asks for %q authentication, which cvescan does not support", scheme)
		}
		realm := params["realm"]
		if realm == "" {
			return errors.New("the registry's challenge names no token realm")
		}
		u, err := url.Parse(realm)
		if err != nil {
			return fmt.Errorf("the token realm is not a URL: %w", err)
		}
		q := u.Query()
		if service := params["service"]; service != "" {
			q.Set("service", service)
		}
		scope := params["scope"]
		if scope == "" {
			scope = "repository:" + c.ref.Name + ":pull"
		}
		q.Set("scope", scope)
		u.RawQuery = q.Encode()

		treq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return err
		}
		if user, pass, ok := dockerCredentials(c.ref.Registry); ok {
			treq.SetBasicAuth(user, pass)
		}
		tresp, err := c.http.Do(treq)
		if err != nil {
			return fmt.Errorf("fetching the pull token: %w", err)
		}
		tbody, err := io.ReadAll(io.LimitReader(tresp.Body, 1<<20))
		_ = tresp.Body.Close()
		if err != nil {
			return fmt.Errorf("reading the token: %w", err)
		}
		if tresp.StatusCode != http.StatusOK {
			return fmt.Errorf("the token service answered %d", tresp.StatusCode)
		}
		var tok struct {
			Token       string `json:"token"`
			AccessToken string `json:"access_token"`
		}
		if err := json.Unmarshal(tbody, &tok); err != nil {
			return fmt.Errorf("the token service's answer is not JSON: %w", err)
		}
		c.token = tok.Token
		if c.token == "" {
			c.token = tok.AccessToken
		}
		if c.token == "" {
			return errors.New("the token service returned no token")
		}
		return nil
	default:
		return fmt.Errorf("the registry answered %d to the version ping: %s", resp.StatusCode, firstLine(body))
	}
}

// openBlob streams the layer at digest from the registry. The caller closes
// the reader.
func (c *Client) openBlob(ctx context.Context, digest string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		registryScheme+"://"+dialHost(c.ref.Registry)+"/v2/"+c.ref.Name+"/blobs/"+digest, nil)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("pulling the layer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("the registry answered %d for the layer %s", resp.StatusCode, digest)
	}
	return resp.Body, nil
}

// pickPlatform chooses the manifest-list entry the host can run: a linux
// image of the host architecture first, then a linux amd64 image, then any
// linux image, then the first entry.
func pickPlatform(entries []desc) (desc, error) {
	arch := runtime.GOARCH
	var amd64, anyLinux desc
	haveAmd64, haveLinux := false, false
	for _, e := range entries {
		if e.Platform == nil || e.Platform.OS != "linux" {
			continue
		}
		if e.Platform.Architecture == arch {
			return e, nil
		}
		if e.Platform.Architecture == "amd64" && !haveAmd64 {
			amd64, haveAmd64 = e, true
		}
		if !haveLinux {
			anyLinux, haveLinux = e, true
		}
	}
	switch {
	case haveAmd64:
		return amd64, nil
	case haveLinux:
		return anyLinux, nil
	case len(entries) > 0:
		return entries[0], nil
	}
	return desc{}, errors.New("the image manifest list names no platform")
}

// parseChallenge splits a WWW-Authenticate header into its scheme and its
// key="value" parameters.
func parseChallenge(header string) (string, map[string]string) {
	params := map[string]string{}
	scheme := strings.TrimSpace(header)
	if i := strings.IndexByte(header, ' '); i >= 0 {
		scheme = strings.TrimSpace(header[:i])
		header = strings.TrimSpace(header[i+1:])
	}
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if i := strings.IndexByte(part, '='); i >= 0 {
			params[strings.TrimSpace(part[:i])] = strings.Trim(strings.TrimSpace(part[i+1:]), `"`)
		}
	}
	return scheme, params
}

// dockerConfig is the shape of ~/.docker/config.json as cvescan reads it:
// the per-registry credentials.
type dockerConfig struct {
	Auths map[string]struct {
		// Auth is the base64-encoded "user:password" pair.
		Auth string `json:"auth"`
	} `json:"auths"`
}

// dockerCredentials returns the credentials ~/.docker/config.json records
// for the registry host, when it records any. The config keys the host under
// several spellings ("docker.io", "index.docker.io", "index.docker.io/v1"),
// so the comparison normalizes both sides.
func dockerCredentials(host string) (user, pass string, ok bool) {
	path, err := dockerConfigPath()
	if err != nil {
		return "", "", false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", false
	}
	var cfg dockerConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return "", "", false
	}
	want := normalizeHost(host)
	for key, entry := range cfg.Auths {
		k := normalizeHost(key)
		if k != want && !(want == "docker.io" && k == "index.docker.io") {
			continue
		}
		if u, p, found := decodeDockerAuth(entry.Auth); found {
			return u, p, true
		}
	}
	return "", "", false
}

// normalizeHost reduces a registry host to its bare host: no scheme, no
// path, case-folded.
func normalizeHost(h string) string {
	h = strings.TrimPrefix(h, "https://")
	h = strings.TrimPrefix(h, "http://")
	if i := strings.IndexByte(h, '/'); i >= 0 {
		h = h[:i]
	}
	return strings.ToLower(h)
}

// decodeDockerAuth decodes the base64 "user:password" pair a Docker config
// records under auth.
func decodeDockerAuth(encoded string) (string, string, bool) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", "", false
	}
	user, pass, found := strings.Cut(string(raw), ":")
	if !found {
		return "", "", false
	}
	return user, pass, true
}

// firstLine reports the first non-empty line of b, truncated — the shape of
// a registry's one-line error answer.
func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return s
}
