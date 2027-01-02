package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// The image files the inventory keeps. A container layer stores its paths
// without a leading slash. The usrmerge location is tracked because Debian
// and Ubuntu ship /etc/os-release as a symlink to /usr/lib/os-release. The
// rpm database paths are tracked so an rpm image is inventoried like any
// other: RHEL 8 and earlier keep the database in a Berkeley DB file, RHEL
// 9 and later in a SQLite database whose write-ahead log — when the image
// carries a non-empty one — holds pages that replace the database file's.
const (
	osReleasePath         = "etc/os-release"
	usrmergeOSReleasePath = "usr/lib/os-release"
	dpkgStatusPath        = "var/lib/dpkg/status"
	legacyDpkgStatusPath  = "etc/dpkg/status"
	rpmPackagesPath       = "var/lib/rpm/Packages"     // RHEL 8 and earlier: a Berkeley DB file
	rpmSQLitePath         = "var/lib/rpm/rpmdb.sqlite" // RHEL 9 and later: a SQLite database
	rpmSQLiteWALPath      = "var/lib/rpm/rpmdb.sqlite-wal"
	apkInstalledPath      = "lib/apk/db/installed"
)

// trackedFiles is the set of layer paths the walk records.
var trackedFiles = map[string]bool{
	osReleasePath:         true,
	usrmergeOSReleasePath: true,
	dpkgStatusPath:        true,
	legacyDpkgStatusPath:  true,
	rpmPackagesPath:       true,
	rpmSQLitePath:         true,
	rpmSQLiteWALPath:      true,
	apkInstalledPath:      true,
}

// layerMediaTypes are the layer content types cvescan walks: the Docker v2
// and OCI spellings of the same compressed tars. Anything else in a
// manifest's layer list (a build history blob, for instance) is skipped.
var layerMediaTypes = map[string]bool{
	"application/vnd.docker.image.rootfs.diff.tar.gzip": true,
	"application/vnd.oci.image.layer.v1.tar+gzip":       true,
	"application/vnd.docker.image.rootfs.diff.tar":      true,
	"application/vnd.oci.image.layer.v1.tar":            true,
	"application/vnd.oci.image.layer.v1.tar+zstd":       true,
}

// Info is the inventory of one image: where it came from, the operating
// system identity its layers install, and the packages its package database
// records.
type Info struct {
	// Ref is the fully-qualified reference the image was pulled as.
	Ref string
	// Digest is the content digest of the platform manifest the pull
	// settled on — the image's identity, independent of the tags it carries.
	Digest string
	// OSRelease is the image's /etc/os-release content, as the topmost
	// layer left it. Empty when no layer carries the file.
	OSRelease string
	// OSPretty is the image's human-readable product name (its
	// PRETTY_NAME); empty when os-release carries none.
	OSPretty string
	// PkgDB names the package database the image carries: "dpkg", "apk",
	// or "rpm". Empty when the image has none — Inventory then reports an
	// error, so a returned Info always has one.
	PkgDB string
	// Packages is the image's installed packages, sorted by name.
	Packages []Pkg
}

// Pkg is one package of an image's package database.
type Pkg struct {
	// Source names the package database the package came from ("dpkg",
	// "apk", or "rpm").
	Source string
	// Name is the package name as the database records it.
	Name string
	// Version is the upstream version, reduced the way the host inventory
	// reduces it — the form NVD CPE ranges are written against.
	Version string
	// PackageVersion is the packaged version the database records (epoch
	// and distro revision included) — the form the distro security data is
	// written against.
	PackageVersion string
	// SourceName is the source package the record is keyed on, when the
	// database distinguishes it; otherwise the package name.
	SourceName string
}

// Inventory pulls the named image — without a container runtime, straight
// from its registry — and inventories it: the image's /etc/os-release and
// the packages its package database records. The layers are walked in the
// order the image applies them, so when a later layer rewrites a tracked
// file, the later content is the one that is kept.
func Inventory(ctx context.Context, refStr string) (*Info, error) {
	ref, err := Parse(refStr)
	if err != nil {
		return nil, err
	}
	return inventoryRef(ctx, NewClient(ref), ref)
}

// inventoryRef inventories the reference through the registry client; it is
// the body of Inventory, split out so tests can point the client at a test
// registry.
func inventoryRef(ctx context.Context, client *Client, ref Ref) (*Info, error) {
	m, digest, err := client.Manifest(ctx)
	if err != nil {
		return nil, err
	}

	files := map[string][]byte{}
	links := map[string]string{}
	for _, layer := range m.Layers {
		if layer.MediaType != "" && !layerMediaTypes[layer.MediaType] {
			continue
		}
		r, err := client.openBlob(ctx, layer.Digest)
		if err != nil {
			return nil, fmt.Errorf("pulling the layer %s: %w", layer.Digest, err)
		}
		err = walkLayer(r, files, links)
		if cerr := r.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, fmt.Errorf("reading the layer %s: %w", layer.Digest, err)
		}
	}

	// A tracked path that a layer left as a symlink (Debian and Ubuntu's
	// /etc/os-release → /usr/lib/os-release) is resolved to the file its
	// link points at.
	resolveTrackedLinks(files, links)

	info, err := buildInfo(ref, digest, files)
	if err != nil {
		return nil, err
	}
	return info, nil
}

// resolveTrackedLinks resolves the tracked paths a layer walk found as
// symlinks: the link target is joined with the link's directory, cleaned,
// and followed to the tracked regular file it lands on.
func resolveTrackedLinks(files map[string][]byte, links map[string]string) {
	for name := range trackedFiles {
		if len(files[name]) > 0 {
			continue
		}
		if data := resolveLink(files, links, name); data != nil {
			files[name] = data
		}
	}
}

// resolveLink follows the symlink chain starting at name, up to eight
// hops. A relative target is resolved against the link's directory; the
// result is reported from the first link in the chain that is a tracked
// regular file.
func resolveLink(files map[string][]byte, links map[string]string, name string) []byte {
	cur := name
	for i := 0; i < 8; i++ {
		if data, ok := files[cur]; ok {
			return data
		}
		target, ok := links[cur]
		if !ok {
			return nil
		}
		next := target
		if !path.IsAbs(target) {
			next = path.Join(path.Dir(cur), target)
		}
		next = strings.TrimLeft(path.Clean(next), "/")
		if next == "" || next == cur {
			return nil
		}
		cur = next
	}
	return nil
}

// buildInfo turns the tracked files a layer walk kept into the inventory.
// The package database wins over the os-release identity: an image without
// one is not scannable, whatever its /etc/os-release claims.
func buildInfo(ref Ref, digest string, files map[string][]byte) (*Info, error) {
	info := &Info{
		Ref:       ref.String(),
		Digest:    digest,
		OSRelease: string(files[osReleasePath]),
		OSPretty:  prettyName(files[osReleasePath]),
	}
	hasDpkg := len(files[dpkgStatusPath]) > 0 || len(files[legacyDpkgStatusPath]) > 0
	hasApk := len(files[apkInstalledPath]) > 0
	hasRpm := len(files[rpmPackagesPath]) > 0 || len(files[rpmSQLitePath]) > 0

	var pkgs []Pkg
	var err error
	switch {
	case hasDpkg:
		data := files[dpkgStatusPath]
		if len(data) == 0 {
			data = files[legacyDpkgStatusPath]
		}
		info.PkgDB = "dpkg"
		pkgs = parseDpkgStatus(string(data))
	case hasApk:
		info.PkgDB = "apk"
		pkgs = parseApkInstalled(string(files[apkInstalledPath]))
	case hasRpm:
		// The image's package database is an rpm one: a SQLite database on
		// RHEL 9 and later, a Berkeley DB hash file on RHEL 8 and earlier.
		// An image that carries both (an in-place upgrade) keeps the newer
		// database's record.
		info.PkgDB = "rpm"
		if len(files[rpmSQLitePath]) > 0 {
			pkgs, err = parseRpmSQLite(files[rpmSQLitePath], files[rpmSQLiteWALPath])
		} else {
			pkgs, err = parseRpmBDB(files[rpmPackagesPath])
		}
		if err != nil {
			return nil, fmt.Errorf("parsing the image's rpm database: %w", err)
		}
	}
	if info.PkgDB == "" {
		return nil, errors.New("the image carries no package database cvescan reads (dpkg, apk, or rpm)")
	}
	sort.Slice(pkgs, func(i, j int) bool {
		return strings.ToLower(pkgs[i].Name) < strings.ToLower(pkgs[j].Name)
	})
	info.Packages = pkgs
	return info, nil
}

// walkLayer decompresses one layer by its magic bytes and walks its tar
// entries. A layer that is neither gzip- nor zstd-compressed is read as a
// plain tar, which is what the uncompressed layer content type declares.
func walkLayer(r io.Reader, files map[string][]byte, links map[string]string) error {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(r, hdr); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil // an empty layer
		}
		return fmt.Errorf("reading the layer header: %w", err)
	}
	in := io.MultiReader(bytes.NewReader(hdr), r)
	var closer io.Closer
	switch {
	case hdr[0] == 0x1f && hdr[1] == 0x8b:
		gz, err := gzip.NewReader(in)
		if err != nil {
			return fmt.Errorf("the layer is not gzip: %w", err)
		}
		closer = gz
		in = gz
	case hdr[0] == 0x28 && hdr[1] == 0xb5 && hdr[2] == 0x2f && hdr[3] == 0xfd:
		zr, err := zstd.NewReader(in, zstd.WithDecoderConcurrency(1))
		if err != nil {
			return fmt.Errorf("the layer is not zstd: %w", err)
		}
		defer zr.Close()
		in = zr
	}

	err := walkTar(in, files, links)
	if closer != nil {
		if cerr := closer.Close(); err == nil {
			err = cerr
		}
	}
	return err
}

// walkTar walks the layer's tar entries and records the tracked files,
// letting a later entry overwrite an earlier one. A tracked path that a
// layer stores as a symlink is recorded as a link, so the inventory can
// resolve it after the walk. Whiteout files — the markers the container
// runtime deletes files with — are not honored: an image whose package
// database is whiteout'd is not something cvescan will see, and honoring
// them would add churn for little value.
func walkTar(r io.Reader, files map[string][]byte, links map[string]string) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading the layer: %w", err)
		}
		name := normalizePath(hdr.Name)
		if name == "" || isWhiteout(name) || !trackedFiles[name] {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeReg:
			data, err := io.ReadAll(tr)
			if err != nil {
				return fmt.Errorf("reading %s: %w", name, err)
			}
			files[name] = data
			delete(links, name) // a later layer replaced the link with a file
		case tar.TypeSymlink:
			links[name] = hdr.Linkname
			delete(files, name) // a later layer replaced the file with a link
		}
	}
}

// normalizePath reduces a tar entry name to the tracked-file spelling: the
// leading "/" and "./" are stripped and the path is cleaned.
func normalizePath(name string) string {
	name = strings.TrimPrefix(name, "./")
	name = strings.TrimLeft(name, "/")
	if name == "" || name == "." {
		return ""
	}
	return name
}

// isWhiteout reports whether the path is a container whiteout marker
// (".wh.<name>", including the opaque-directory marker).
func isWhiteout(name string) bool {
	base := name
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		base = name[i+1:]
	}
	return strings.HasPrefix(base, ".wh.")
}

// prettyName picks the human-readable product name of os-release content:
// the PRETTY_NAME field, else the NAME and VERSION_ID fields.
func prettyName(data []byte) string {
	vals := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		vals[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(val), `"'`)
	}
	if p := vals["PRETTY_NAME"]; p != "" {
		return p
	}
	name, ver := vals["NAME"], vals["VERSION_ID"]
	if name != "" && ver != "" {
		return name + " " + ver
	}
	return name
}

// digestOf computes the registry content digest of a blob: "sha256:<hex>".
func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
