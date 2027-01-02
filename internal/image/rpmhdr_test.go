package image

import (
	"encoding/binary"
	"testing"
)

// testRpmBlob builds the header record rpm's package databases store for
// a package: the index entries for the fields the test names, and the
// store they point at. The blob has no magic — rpm writes the header's
// magic only into .rpm package files.
func testRpmBlob(name, ver, rel string, epoch int32, sourcerpm string) []byte {
	type field struct {
		tag  uint32
		typ  uint32
		data []byte
	}
	var fields []field
	str := func(tag uint32, s string) {
		if s != "" {
			fields = append(fields, field{tag, 6, append([]byte(s), 0)})
		}
	}
	str(1000, name)
	str(1001, ver)
	str(1002, rel)
	if epoch != 0 {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(epoch))
		fields = append(fields, field{1003, 4, b})
	}
	str(1044, sourcerpm)

	store := make([]byte, 0)
	type entry struct{ tag, typ uint32 }
	var entries []entry
	offsets := make(map[uint32]uint32)
	for _, f := range fields {
		entries = append(entries, entry{f.tag, f.typ})
		offsets[f.tag] = uint32(len(store))
		store = append(store, f.data...)
	}
	out := make([]byte, 8+16*len(entries)+len(store))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(entries)))
	binary.BigEndian.PutUint32(out[4:8], uint32(len(store)))
	for i, e := range entries {
		binary.BigEndian.PutUint32(out[8+16*i:12+16*i], e.tag)
		binary.BigEndian.PutUint32(out[12+16*i:16+16*i], e.typ)
		binary.BigEndian.PutUint32(out[16+16*i:20+16*i], offsets[e.tag])
		binary.BigEndian.PutUint32(out[20+16*i:24+16*i], 1)
	}
	copy(out[8+16*len(entries):], store)
	return out
}

func TestParseRpmHeaderBlob(t *testing.T) {
	blob := testRpmBlob("bash", "4.4.20", "5.el8", 0, "bash-4.4.20-5.el8.src.rpm")
	store, tags, err := parseRpmHeaderBlob(blob)
	if err != nil {
		t.Fatalf("parseRpmHeaderBlob: %v", err)
	}
	if got, ok := rpmTagString(store, tags, 1000); !ok || got != "bash" {
		t.Errorf("NAME = %q, ok = %v, want bash", got, ok)
	}
	if got, ok := rpmTagString(store, tags, 1001); !ok || got != "4.4.20" {
		t.Errorf("VERSION = %q, ok = %v, want 4.4.20", got, ok)
	}
	if got, ok := rpmTagString(store, tags, 1002); !ok || got != "5.el8" {
		t.Errorf("RELEASE = %q, ok = %v, want 5.el8", got, ok)
	}
	if got, ok := rpmTagString(store, tags, 1044); !ok || got != "bash-4.4.20-5.el8.src.rpm" {
		t.Errorf("SOURCERPM = %q, ok = %v, want the source rpm name", got, ok)
	}
	if _, ok := rpmTagInt32(store, tags, 1003); ok {
		t.Errorf("an epoch-less record must not report an epoch")
	}

	for _, bad := range []struct {
		name string
		blob []byte
	}{
		{"short", []byte{1, 2, 3}},
		{"sizes do not add up", append([]byte{}, blob[:6]...)},
	} {
		bad := bad
		// Rebuild a blob whose declared sizes mismatch its length.
		if bad.name == "sizes do not add up" {
			bad.blob = append(blob, 0)
		}
		if _, _, err := parseRpmHeaderBlob(bad.blob); err == nil {
			t.Errorf("parseRpmHeaderBlob(%s): wanted an error", bad.name)
		}
	}
}

func TestRpmPkgFromBlob(t *testing.T) {
	pkg, ok := rpmPkgFromBlob(testRpmBlob("device-mapper-libs", "1.02.197", "2.el8", 8, "device-mapper-1.02.197-2.el8.src.rpm"))
	if !ok {
		t.Fatal("rpmPkgFromBlob: wanted a package")
	}
	want := Pkg{
		Source:         "rpm",
		Name:           "device-mapper-libs",
		Version:        "1.02.197",
		PackageVersion: "8:1.02.197-2.el8",
		SourceName:     "device-mapper",
	}
	if pkg != want {
		t.Errorf("package = %+v, want %+v", pkg, want)
	}
	// No epoch, no release: the packaged version is the version alone.
	pkg, ok = rpmPkgFromBlob(testRpmBlob("basesystem", "11", "", 0, ""))
	if !ok {
		t.Fatal("rpmPkgFromBlob: wanted a package")
	}
	if pkg.PackageVersion != "11" || pkg.SourceName != "basesystem" {
		t.Errorf("package = %+v, want version 11 and its own source name", pkg)
	}
	// A record without the fields a package must have.
	if _, ok := rpmPkgFromBlob(testRpmBlob("", "1.0", "1", 0, "")); ok {
		t.Errorf("a nameless record must not parse")
	}
}

func TestRpmSourceName(t *testing.T) {
	for in, want := range map[string]string{
		"coreutils-8.30-15.el8.src.rpm":          "coreutils",
		"libsss-nss-infobase-1.16-5.el8.src.rpm": "libsss-nss-infobase",
		"ncurses-6.1-10.20180224.el8.src.rpm":    "ncurses",
		"weird-no-dashes-1.0-1.el8.src.rpm":      "weird-no-dashes",
		"":                                       "",
	} {
		if got := rpmSourceName(in); got != want {
			t.Errorf("rpmSourceName(%q) = %q, want %q", in, got, want)
		}
	}
}
