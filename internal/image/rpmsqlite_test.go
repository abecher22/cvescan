package image

import (
	"encoding/binary"
	"strings"
	"testing"
)

// testSQLiteVarint encodes one SQLite variable-length integer: one to nine
// bytes, seven bits per byte, the high bit marking continuation, the most
// significant group first.
func testSQLiteVarint(v uint64) []byte {
	if v < 0x80 {
		return []byte{byte(v)}
	}
	var groups []byte
	for {
		groups = append([]byte{byte(v & 0x7f)}, groups...)
		v >>= 7
		if v == 0 {
			break
		}
	}
	out := make([]byte, 0, len(groups))
	for i, g := range groups {
		if i < len(groups)-1 {
			g |= 0x80
		}
		out = append(out, g)
	}
	return out
}

type testSQLiteCol struct {
	serial uint64 // the value's serial type
	data   []byte // the value's bytes
}

// testSQLiteTextCol builds a column holding a text value: its serial type
// is 13 plus twice the value's length.
func testSQLiteTextCol(s string) testSQLiteCol {
	return testSQLiteCol{serial: uint64(13 + 2*len(s)), data: []byte(s)}
}

// testSQLiteRecord builds one SQLite record: its header's size, one serial
// type per column, then the values, each sized by its serial type.
func testSQLiteRecord(cols ...testSQLiteCol) []byte {
	var header []byte
	for _, c := range cols {
		header = append(header, testSQLiteVarint(c.serial)...)
	}
	out := append(testSQLiteVarint(uint64(len(header))), header...)
	for _, c := range cols {
		out = append(out, c.data...)
	}
	return out
}

// testSQLiteMasterPage builds page 1 of a database: the 100-byte database
// header, then the B-tree leaf holding the sqlite_master row for the named
// table, whose root page is rootpage.
func testSQLiteMasterPage(ps, pagecount, rootpage int, table string) []byte {
	p := make([]byte, ps)
	copy(p, "SQLite format 3\x00")
	binary.BigEndian.PutUint16(p[16:18], uint16(ps))
	p[18], p[19] = 2, 2 // the write and read format versions
	binary.BigEndian.PutUint32(p[28:32], uint32(pagecount))
	// The B-tree header at offset 100: a table leaf with one cell.
	p[100] = 0x0d
	binary.BigEndian.PutUint16(p[103:105], 1)
	binary.BigEndian.PutUint16(p[105:107], 110)
	rec := testSQLiteRecord(
		testSQLiteTextCol("table"),
		testSQLiteTextCol(table),
		testSQLiteTextCol(table),
		testSQLiteCol{serial: 1, data: []byte{byte(rootpage)}},
		testSQLiteTextCol("CREATE TABLE "+table+" (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)"),
	)
	cell := make([]byte, 0, len(rec)+2)
	cell = append(cell, testSQLiteVarint(uint64(len(rec)))...)
	cell = append(cell, testSQLiteVarint(1)...)
	cell = append(cell, rec...)
	cp := ps - len(cell) - 8
	copy(p[cp:], cell)
	binary.BigEndian.PutUint16(p[108:110], uint16(cp))
	return p
}

// testSQLitePackagesLeaf builds the Packages table's leaf page: one row per
// header blob, the row's record holding the row's rowid-alias column — a
// NULL, the way a rowid-alias column is stored — ahead of the blob. A blob
// too large for the page is split the way SQLite splits it: the page keeps
// its local share and a big-endian pointer to the chain's first page, and
// the overflow pages the rest spills onto are returned, in their order.
func testSQLitePackagesLeaf(ps int, blobs ...[]byte) (leaf []byte, overflow [][]byte) {
	usable := ps
	minLocal := (usable-12)*32/255 - 23
	maxLocal := usable - 35
	leaf = make([]byte, ps)
	leaf[0] = 0x0d
	next := 3 // the first page after the leaf
	cellPtrs := make([]int, 0, len(blobs))
	cursor := ps
	for i, blob := range blobs {
		rec := testSQLiteRecord(testSQLiteCol{}, testSQLiteCol{serial: uint64(12 + 2*len(blob)), data: blob})
		local := len(rec)
		if local > maxLocal {
			local = minLocal + (local-minLocal)%(usable-4)
			if local > maxLocal {
				local = minLocal
			}
		}
		cell := make([]byte, 0, len(rec)+6)
		cell = append(cell, testSQLiteVarint(uint64(len(rec)))...)
		cell = append(cell, testSQLiteVarint(uint64(i+1))...)
		cell = append(cell, rec[:local]...)
		if local < len(rec) {
			cell = append(cell, 0, 0, 0, 0) // the overflow pointer
		}
		cursor -= len(cell)
		if cursor < 12 {
			panic("the synthetic Packages leaf does not fit its page")
		}
		cellPtrs = append(cellPtrs, cursor)
		copy(leaf[cursor:], cell)
		if local < len(rec) {
			binary.BigEndian.PutUint32(leaf[cursor+len(cell)-4:], uint32(next))
			rest := rec[local:]
			for len(rest) > 0 {
				seg := rest
				if len(seg) > usable-4 {
					seg = seg[:usable-4]
				}
				op := make([]byte, ps)
				copy(op[4:], seg)
				overflow = append(overflow, op)
				rest = rest[len(seg):]
				next++
			}
		}
	}
	// The overflow pages' next pointers: each to the next, the last to
	// none.
	for i := range overflow {
		binary.BigEndian.PutUint32(overflow[i][0:4], 0)
		if i+1 < len(overflow) {
			binary.BigEndian.PutUint32(overflow[i][0:4], uint32(3+i+1))
		}
	}
	for i, cp := range cellPtrs {
		binary.BigEndian.PutUint16(leaf[8+2*i:10+2*i], uint16(cp))
	}
	binary.BigEndian.PutUint16(leaf[3:5], uint16(len(cellPtrs)))
	binary.BigEndian.PutUint16(leaf[5:7], uint16(8+2*len(cellPtrs)))
	return leaf, overflow
}

// testRpmSQLiteFile builds the SQLite database RHEL 9 and later keep their
// package database in, its sqlite_master naming the table: page 1 the
// master leaf, page 2 the table's leaf, and the rows' overflow pages.
func testRpmSQLiteFile(table string, blobs ...[]byte) []byte {
	const ps = 4096
	leaf, overflow := testSQLitePackagesLeaf(ps, blobs...)
	file := testSQLiteMasterPage(ps, 2+len(overflow), 2, table)
	file = append(file, leaf...)
	for _, op := range overflow {
		file = append(file, op...)
	}
	return file
}

func TestParseRpmSQLite(t *testing.T) {
	blobs := [][]byte{
		testRpmBlob("bash", "5.1.8", "9.el9", 0, "bash-5.1.8-9.el9.src.rpm"),
		testRpmBlob("glibc", "2.34", "290.el9_9", 0, "glibc-2.34-290.el9_9.src.rpm"),
		testRpmBlob("openssl-libs", "3.5.9", "1.el9_9", 1, "openssl-3.5.9-1.el9_9.src.rpm"),
	}
	for _, wal := range [][]byte{nil, {}} {
		pkgs, err := parseRpmSQLite(testRpmSQLiteFile("Packages", blobs...), wal)
		if err != nil {
			t.Fatalf("parseRpmSQLite: %v", err)
		}
		if len(pkgs) != 3 {
			t.Fatalf("%d packages, want 3", len(pkgs))
		}
		want := []Pkg{
			{Source: "rpm", Name: "bash", Version: "5.1.8", PackageVersion: "5.1.8-9.el9", SourceName: "bash"},
			{Source: "rpm", Name: "glibc", Version: "2.34", PackageVersion: "2.34-290.el9_9", SourceName: "glibc"},
			{Source: "rpm", Name: "openssl-libs", Version: "3.5.9", PackageVersion: "1:3.5.9-1.el9_9", SourceName: "openssl"},
		}
		for i := range want {
			if pkgs[i] != want[i] {
				t.Errorf("package %d = %+v, want %+v", i, pkgs[i], want[i])
			}
		}
	}
}

func TestParseRpmSQLiteOverflow(t *testing.T) {
	// A blob too large for its page: the row's record splits between the
	// page's local share and a chain of overflow pages, the last of which
	// holds only what is left.
	full := testRpmBlob(strings.Repeat("a", 10000), "1.0", "1", 0, "")
	partial := testRpmBlob(strings.Repeat("b", 8178), "1.0", "1", 0, "")
	pkgs, err := parseRpmSQLite(testRpmSQLiteFile("Packages", full, partial), nil)
	if err != nil {
		t.Fatalf("parseRpmSQLite: %v", err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("%d packages, want 2", len(pkgs))
	}
	if pkgs[0].Name != strings.Repeat("a", 10000) {
		t.Errorf("the first package's name is %d bytes, want 10000", len(pkgs[0].Name))
	}
	if pkgs[1].Name != strings.Repeat("b", 8178) {
		t.Errorf("the second package's name is %d bytes, want 8178", len(pkgs[1].Name))
	}
}

func TestParseRpmSQLiteInteriorPages(t *testing.T) {
	// The Packages table's root as an interior page: its cells and its
	// rightmost pointer walk down to the table's leaves.
	const ps = 4096
	a := testRpmBlob("alpha", "1.0", "1", 0, "")
	b := testRpmBlob("beta", "2.0", "2", 0, "")
	leafA, ovfA := testSQLitePackagesLeaf(ps, a)
	leafB, ovfB := testSQLitePackagesLeaf(ps, b)
	interior := make([]byte, ps)
	interior[0] = 0x05 // an interior table page
	binary.BigEndian.PutUint16(interior[3:5], 1)
	binary.BigEndian.PutUint16(interior[5:7], 14)
	binary.BigEndian.PutUint32(interior[8:12], 4) // the rightmost child
	cell := make([]byte, 5)
	binary.BigEndian.PutUint32(cell[0:4], 3) // the child
	cell[4] = 1                              // the separator key
	copy(interior[4091:], cell)
	binary.BigEndian.PutUint16(interior[12:14], 4091)
	file := testSQLiteMasterPage(ps, 4+len(ovfA)+len(ovfB), 2, "Packages")
	file = append(file, interior...)
	file = append(file, leafA...)
	file = append(file, leafB...)
	for _, op := range ovfA {
		file = append(file, op...)
	}
	for _, op := range ovfB {
		file = append(file, op...)
	}
	pkgs, err := parseRpmSQLite(file, nil)
	if err != nil {
		t.Fatalf("parseRpmSQLite: %v", err)
	}
	if len(pkgs) != 2 || pkgs[0].Name != "alpha" || pkgs[1].Name != "beta" {
		t.Errorf("packages = %+v, want alpha and beta in their rowid order", pkgs)
	}
}

type testWALFrame struct {
	pageno int
	commit bool // the frame ends a committed transaction
	image  []byte
}

// testSQLiteWAL builds a write-ahead log: its 32-byte header — magic,
// format version, page size, salts, and the header's own checksum — and
// one frame per the frames named, each a 24-byte header of {page number,
// transaction size, salts, checksum} and a copy of the page it writes.
func testSQLiteWAL(ps int, frames ...testWALFrame) []byte {
	w := make([]byte, 32)
	binary.BigEndian.PutUint32(w[0:4], 0x377f0682) // checksums over big-endian words
	binary.BigEndian.PutUint32(w[4:8], 3007000)
	binary.BigEndian.PutUint32(w[8:12], uint32(ps))
	binary.BigEndian.PutUint32(w[16:20], 0x11111111)
	binary.BigEndian.PutUint32(w[20:24], 0x22222222)
	s1, s2 := walChecksum(binary.BigEndian.Uint32, 0, 0, w[0:24])
	binary.BigEndian.PutUint32(w[24:28], s1)
	binary.BigEndian.PutUint32(w[28:32], s2)
	for _, f := range frames {
		fh := make([]byte, 24)
		binary.BigEndian.PutUint32(fh[0:4], uint32(f.pageno))
		if f.commit {
			binary.BigEndian.PutUint32(fh[4:8], 1)
		}
		binary.BigEndian.PutUint32(fh[8:12], 0x11111111)
		binary.BigEndian.PutUint32(fh[12:16], 0x22222222)
		s1, s2 = walChecksum(binary.BigEndian.Uint32, s1, s2, fh[0:8])
		s1, s2 = walChecksum(binary.BigEndian.Uint32, s1, s2, f.image)
		binary.BigEndian.PutUint32(fh[16:20], s1)
		binary.BigEndian.PutUint32(fh[20:24], s2)
		w = append(w, fh...)
		w = append(w, f.image...)
	}
	return w
}

func TestParseRpmSQLiteWAL(t *testing.T) {
	const ps = 4096
	alpha := testRpmBlob("alpha", "1.0", "1", 0, "")
	beta := testRpmBlob("beta", "2.0", "2", 0, "")
	gamma := testRpmBlob("gamma", "3.0", "3", 0, "")
	file := testRpmSQLiteFile("Packages", alpha)
	leafBeta, _ := testSQLitePackagesLeaf(ps, beta)
	leafGamma, _ := testSQLitePackagesLeaf(ps, gamma)

	for _, tc := range []struct {
		name string
		wal  []byte
		want []string // the packages' names; nil wants an error
	}{
		{
			name: "a committed frame replaces the page in the main file",
			wal:  testSQLiteWAL(ps, testWALFrame{2, true, leafBeta}),
			want: []string{"beta"},
		},
		{
			name: "uncommitted work is ignored",
			wal:  testSQLiteWAL(ps, testWALFrame{2, false, leafBeta}),
			want: []string{"alpha"},
		},
		{
			name: "frames after the last commit are uncommitted work",
			wal:  testSQLiteWAL(ps, testWALFrame{2, true, leafGamma}, testWALFrame{2, false, leafBeta}),
			want: []string{"gamma"},
		},
		{
			name: "a frame with stale salts belongs to an older log",
			wal:  mutate(testSQLiteWAL(ps, testWALFrame{2, true, leafBeta}), func(w []byte) { w[32+8] ^= 0xff }),
			want: []string{"alpha"},
		},
		{
			name: "a frame that does not verify ends the usable run",
			wal:  mutate(testSQLiteWAL(ps, testWALFrame{2, true, leafBeta}), func(w []byte) { w[32+16] ^= 1 }),
			want: []string{"alpha"},
		},
		{
			name: "a log whose page size does not match",
			wal:  testSQLiteWAL(1024, testWALFrame{2, true, make([]byte, 1024)}),
		},
		{
			name: "a log with a wrong magic",
			wal:  mutate(testSQLiteWAL(ps, testWALFrame{2, true, leafBeta}), func(w []byte) { w[0] ^= 0xff }),
		},
		{
			name: "a log with a bad header checksum",
			wal:  mutate(testSQLiteWAL(ps, testWALFrame{2, true, leafBeta}), func(w []byte) { w[25] ^= 1 }),
		},
		{
			name: "a log too short for its header",
			wal:  testSQLiteWAL(ps, testWALFrame{2, true, leafBeta})[:20],
		},
	} {
		pkgs, err := parseRpmSQLite(file, tc.wal)
		if tc.want == nil {
			if err == nil {
				t.Errorf("%s: wanted an error", tc.name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if len(pkgs) != len(tc.want) || pkgs[0].Name != tc.want[0] {
			t.Errorf("%s: packages = %+v, want %v", tc.name, pkgs, tc.want)
		}
	}
}

func TestParseRpmSQLiteErrors(t *testing.T) {
	blob := testRpmBlob("bash", "4.4.20", "5.el8", 0, "")
	file := testRpmSQLiteFile("Packages", blob)
	for _, tc := range []struct {
		name string
		db   []byte
	}{
		{"a short file", []byte{1, 2, 3}},
		{"a damaged magic", mutate(file, func(f []byte) { f[0] = 'X' })},
		{"a one-byte page size", mutate(file, func(f []byte) { binary.BigEndian.PutUint16(f[16:18], 1) })},
		{"a truncated file", file[:len(file)-1]},
		{"a database with no Packages table", testRpmSQLiteFile("Other", blob)},
		{"a table with a damaged page type", mutate(file, func(f []byte) { f[4096] = 0x07 })},
	} {
		if _, err := parseRpmSQLite(tc.db, nil); err == nil {
			t.Errorf("parseRpmSQLite(%s): wanted an error", tc.name)
		}
	}
}
