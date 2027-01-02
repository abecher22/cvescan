package image

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/abecher22/cvescan/internal/version"
)

// The header fields the inventory needs, by tag number (rpm's
// include/rpm/rpmtag.h).
const (
	rpmTagNAME      = 1000
	rpmTagVERSION   = 1001
	rpmTagRELEASE   = 1002
	rpmTagEPOCH     = 1003
	rpmTagSOURCERPM = 1044
)

// The data types a header index entry can name (rpm's rpmds.h): only the
// two the inventory reads.
const (
	rpmTypeINT32  = 4
	rpmTypeSTRING = 6
)

// rpmTagEntry is one entry of a header's index: the type of the tag's
// data, its offset into the header's store, and the number of items.
type rpmTagEntry struct {
	typ    uint32
	offset uint32
	count  uint32
}

// parseRpmHeaderBlob parses one package record the way rpm stores it in
// its package databases: a big-endian index count and store (data) size,
// then the index — sixteen-byte entries of {tag, type, store offset, item
// count} — and finally the store, whose strings are NUL-terminated. The
// record has no magic of its own: rpm writes the header's magic bytes only
// into .rpm package files, not into the databases.
//
// It returns the store and the index, with the first entry kept when a
// tag appears twice (the split the signature region makes in some
// headers).
func parseRpmHeaderBlob(blob []byte) (store []byte, tags map[uint32]rpmTagEntry, err error) {
	if len(blob) < 8 {
		return nil, nil, fmt.Errorf("the record is %d bytes, too short to be a header", len(blob))
	}
	il := binary.BigEndian.Uint32(blob[0:4])
	dl := binary.BigEndian.Uint32(blob[4:8])
	// rpm's own limits on the counts, and the record's total size: the
	// index and the store must fill the record exactly.
	if il > 0x0000ffff || int64(il)*16+int64(dl)+8 != int64(len(blob)) {
		return nil, nil, fmt.Errorf("the record's sizes do not add up (%d index entries, %d bytes of data, %d bytes total)", il, dl, len(blob))
	}
	tags = make(map[uint32]rpmTagEntry, il)
	for i := uint32(0); i < il; i++ {
		e := blob[8+16*i : 8+16*(i+1)]
		tag := binary.BigEndian.Uint32(e[0:4])
		if _, ok := tags[tag]; ok {
			continue
		}
		tags[tag] = rpmTagEntry{
			typ:    binary.BigEndian.Uint32(e[4:8]),
			offset: binary.BigEndian.Uint32(e[8:12]),
			count:  binary.BigEndian.Uint32(e[12:16]),
		}
	}
	return blob[8+16*il:], tags, nil
}

// rpmTagString returns the first NUL-terminated string of a STRING-type
// tag's store entry.
func rpmTagString(store []byte, tags map[uint32]rpmTagEntry, tag uint32) (string, bool) {
	e, ok := tags[tag]
	if !ok || e.typ != rpmTypeSTRING || int(e.offset) > len(store) {
		return "", false
	}
	end := bytes.IndexByte(store[e.offset:], 0)
	if end < 0 {
		return "", false
	}
	return string(store[e.offset : e.offset+uint32(end)]), true
}

// rpmTagInt32 returns the big-endian 32-bit integer of an INT32-type tag's
// store entry.
func rpmTagInt32(store []byte, tags map[uint32]rpmTagEntry, tag uint32) (int32, bool) {
	e, ok := tags[tag]
	if !ok || e.typ != rpmTypeINT32 || int(e.offset)+4 > len(store) {
		return 0, false
	}
	return int32(binary.BigEndian.Uint32(store[e.offset : e.offset+4])), true
}

// rpmPkgFromBlob builds the inventory record of one package from the
// header blob its package database stores for it, reporting ok=false when
// the blob does not carry the name and version fields a package record
// must have.
func rpmPkgFromBlob(blob []byte) (Pkg, bool) {
	store, tags, err := parseRpmHeaderBlob(blob)
	if err != nil {
		return Pkg{}, false
	}
	name, okName := rpmTagString(store, tags, rpmTagNAME)
	ver, okVer := rpmTagString(store, tags, rpmTagVERSION)
	if !okName || name == "" || !okVer || ver == "" {
		return Pkg{}, false
	}
	rel, _ := rpmTagString(store, tags, rpmTagRELEASE)
	epoch, _ := rpmTagInt32(store, tags, rpmTagEPOCH)
	sourcerpm, _ := rpmTagString(store, tags, rpmTagSOURCERPM)
	return rpmPkg(name, ver, rel, epoch, sourcerpm), true
}

// rpmPkg builds the inventory record of one package from its header
// fields. The package version is the header's VERSION alone — the form
// NVD's CPE data is written against — while the packaged version carries
// the epoch and the distro's release.
func rpmPkg(name, ver, rel string, epoch int32, sourcerpm string) Pkg {
	pv := ver
	if rel != "" {
		pv += "-" + rel
	}
	if epoch > 0 {
		pv = strconv.FormatInt(int64(epoch), 10) + ":" + pv
	}
	src := name
	if n := rpmSourceName(sourcerpm); n != "" {
		src = n
	}
	return Pkg{
		Source:         "rpm",
		Name:           name,
		Version:        version.Normalize(ver),
		PackageVersion: pv,
		SourceName:     src,
	}
}

// rpmSourceName reduces a source package's file name (its SOURCERPM tag,
// e.g. "coreutils-8.30-15.el8.src.rpm") to the source package's name: the
// "-release" and "-version" parts are cut off from the right, which keeps
// the dashes a package name may itself carry ("libsss-nss-infobase").
func rpmSourceName(s string) string {
	s = strings.TrimSuffix(s, ".src.rpm")
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		s = s[:i]
	}
	return s
}
