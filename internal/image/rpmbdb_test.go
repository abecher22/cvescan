package image

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// testBDBEntry is one entry of a synthetic Packages database: the
// package's header number as the key, and its header blob as the value.
type testBDBEntry struct {
	hdrnum uint32
	blob   []byte
}

// testRpmBDBFile builds the Berkeley DB hash database RHEL 8 and earlier
// keep their package database in, holding the named entries: page 0 is the
// 512-byte header, page 1 the hash's one bucket, and the remaining pages
// the overflow chains the entries' values spill onto — a value too large
// for the page is stored there, behind a twelve-byte reference of {first
// page, total length}.
func testRpmBDBFile(t *testing.T, be bool, entries []testBDBEntry) []byte {
	t.Helper()
	const ps = 4096
	put16 := binary.LittleEndian.PutUint16
	put32 := binary.LittleEndian.PutUint32
	if be {
		put16 = binary.BigEndian.PutUint16
		put32 = binary.BigEndian.PutUint32
	}
	n := len(entries)
	// Each entry's key and value take room in the hash page: an inline
	// key is its storage flag plus the four header-number bytes, and an
	// inline value its flag plus the blob — a value that would not fit
	// the page takes the twelve-byte overflow reference instead.
	klen := make([]int, n)
	vlen := make([]int, n)
	for i, e := range entries {
		klen[i] = 5
		if 1+len(e.blob) <= ps/2 {
			vlen[i] = 1 + len(e.blob)
		} else {
			vlen[i] = 12
		}
	}
	// The entries' data, laid out from the end of the page down: each key
	// above its value, the first key running to the end of the page.
	type slot struct{ koff, voff int }
	slots := make([]slot, n)
	cursor := ps
	for i := range entries {
		slots[i].koff = cursor - klen[i]
		cursor -= klen[i]
		slots[i].voff = cursor - vlen[i]
		cursor -= vlen[i]
	}
	if cursor < 26+4*n { // the entry table's end
		t.Fatalf("the synthetic database's %d entries do not fit its page", n)
	}

	page := make([]byte, ps)
	put32(page[8:12], 1)            // the page's number
	put16(page[20:22], uint16(2*n)) // the entry table's 16-bit words
	put16(page[22:24], uint16(26+4*n))
	page[25] = 13 // a hash page
	for i := range entries {
		put16(page[26+4*i:28+4*i], uint16(slots[i].koff))
		put16(page[28+4*i:30+4*i], uint16(slots[i].voff))
	}
	// The keys and values, at their slots.
	overflow := make([][]byte, 0)
	nextPage := 2
	for i := range entries {
		koff, voff := slots[i].koff, slots[i].voff
		page[koff] = 1 // the key is inline
		put32(page[koff+1:koff+5], entries[i].hdrnum)
		if vlen[i] == 12 { // the value overflows
			blob := entries[i].blob
			first := nextPage
			for len(blob) > 0 {
				seg := blob
				if len(seg) > ps-26 {
					seg = seg[:ps-26]
				}
				op := make([]byte, ps)
				put32(op[8:12], uint32(nextPage))
				put16(op[22:24], uint16(len(seg)))
				op[25] = 7 // an overflow page
				copy(op[26:], seg)
				overflow = append(overflow, op)
				blob = blob[len(seg):]
				nextPage++
			}
			page[voff] = 3 // the value's storage flag: overflow
			put32(page[voff+4:voff+8], uint32(first))
			put32(page[voff+8:voff+12], uint32(len(entries[i].blob)))
		} else { // the value is inline
			page[voff] = 1
			copy(page[voff+1:], entries[i].blob)
		}
	}
	// The overflow pages' next pointers: each to the next, the last to
	// none.
	for i := range overflow {
		put32(overflow[i][16:20], uint32(0))
		if i+1 < len(overflow) {
			put32(overflow[i][16:20], uint32(2+i+1))
		}
	}

	// Page 0: the 512-byte header, the rest of the page free.
	page0 := make([]byte, ps)
	if be {
		copy(page0[12:16], []byte{0x00, 0x06, 0x15, 0x61})
	} else {
		copy(page0[12:16], []byte{0x61, 0x15, 0x06, 0x00})
	}
	put32(page0[16:20], 9) // the hash's version
	put32(page0[20:24], ps)
	put32(page0[32:36], uint32(1+len(overflow))) // the last page, 0-based
	put32(page0[72:76], 0)                       // one bucket
	put32(page0[96:100], 1)                      // bucket 0's page
	file := make([]byte, 0, (2+len(overflow))*ps)
	file = append(file, page0...)
	file = append(file, page...)
	for _, op := range overflow {
		file = append(file, op...)
	}
	return file
}

func TestParseRpmBDB(t *testing.T) {
	entries := []testBDBEntry{
		{1, testRpmBlob("bash", "4.4.20", "5.el8", 0, "bash-4.4.20-5.el8.src.rpm")},
		{2, testRpmBlob("glibc", "2.28", "251.el8_10.2", 0, "glibc-2.28-251.el8_10.2.src.rpm")},
		{3, testRpmBlob("device-mapper-libs", "1.02.197", "2.el8", 8, "device-mapper-1.02.197-2.el8.src.rpm")},
		{0, testRpmBlob("basesystem", "11", "", 0, "")}, // header number zero marks no package
	}
	for _, be := range []bool{false, true} {
		name := "little-endian"
		if be {
			name = "big-endian"
		}
		pkgs, err := parseRpmBDB(testRpmBDBFile(t, be, entries))
		if err != nil {
			t.Fatalf("parseRpmBDB(%s): %v", name, err)
		}
		if len(pkgs) != 3 {
			t.Fatalf("%s: %d packages, want 3 (the header number zero is no package)", name, len(pkgs))
		}
		want := []Pkg{
			{Source: "rpm", Name: "bash", Version: "4.4.20", PackageVersion: "4.4.20-5.el8", SourceName: "bash"},
			{Source: "rpm", Name: "glibc", Version: "2.28", PackageVersion: "2.28-251.el8_10.2", SourceName: "glibc"},
			{Source: "rpm", Name: "device-mapper-libs", Version: "1.02.197", PackageVersion: "8:1.02.197-2.el8", SourceName: "device-mapper"},
		}
		for i := range want {
			if pkgs[i] != want[i] {
				t.Errorf("%s: package %d = %+v, want %+v", name, i, pkgs[i], want[i])
			}
		}
	}
}

func TestRpmBDBOverflow(t *testing.T) {
	// A value larger than the hash page's data area sits in a chain of
	// overflow pages; the reference in the page names the chain's first
	// page and the value's total length.
	blob := make([]byte, 9000) // three overflow pages: 4070, 4070, 860
	for i := range blob {
		blob[i] = byte(i % 251)
	}
	for _, be := range []bool{false, true} {
		db, err := openRpmBDB(testRpmBDBFile(t, be, []testBDBEntry{{7, blob}}))
		if err != nil {
			t.Fatalf("openRpmBDB: %v", err)
		}
		page, err := db.page(1)
		if err != nil {
			t.Fatalf("db.page: %v", err)
		}
		koff := int(db.u16(page[26:28]))
		voff := int(db.u16(page[28:30]))
		val, err := db.readKV(page, voff, koff-voff)
		if err != nil {
			t.Fatalf("readKV(overflow): %v", err)
		}
		if !bytes.Equal(val, blob) {
			t.Errorf("the overflow chain reassembles %d bytes, want %d", len(val), len(blob))
		}
	}
}

func TestParseRpmBDBErrors(t *testing.T) {
	entries := []testBDBEntry{{1, testRpmBlob("bash", "4.4.20", "5.el8", 0, "")}}
	file := testRpmBDBFile(t, false, entries)
	koff := int(binary.LittleEndian.Uint16(file[4096+26 : 4096+28]))
	voff := int(binary.LittleEndian.Uint16(file[4096+28 : 4096+30]))
	overflowFile := testRpmBDBFile(t, false, []testBDBEntry{{7, make([]byte, 9000)}})
	ovfVoff := int(binary.LittleEndian.Uint16(overflowFile[4096+28 : 4096+30]))
	for _, tc := range []struct {
		name string
		file []byte
	}{
		{"a short file", []byte{1, 2, 3}},
		{"a damaged magic", mutate(file, func(f []byte) { f[12] = 0 })},
		{"an unsupported version", mutate(file, func(f []byte) { binary.LittleEndian.PutUint32(f[16:20], 7) })},
		{"an unusable page size", mutate(file, func(f []byte) { binary.LittleEndian.PutUint32(f[20:24], 1000) })},
		{"a truncated file", file[:len(file)-1]},
		{"a damaged page number", mutate(file, func(f []byte) { binary.LittleEndian.PutUint32(f[4096+8:4096+12], 5) })},
		{"a page that is not a hash page", mutate(file, func(f []byte) { f[4096+25] = 0 })},
		{"an unknown storage flag", mutate(file, func(f []byte) { f[4096+koff] = 2 })},
		{"an overflow reference of the wrong length", mutate(file, func(f []byte) { f[4096+voff] = 3 })},
		{"an overflow chain broken", mutate(overflowFile, func(f []byte) { binary.LittleEndian.PutUint32(f[8192+16:8192+20], 0) })},
		{"an overflow page that is not one", mutate(overflowFile, func(f []byte) { f[8192+25] = 0 })},
		{"an overflow reference past the last page", mutate(overflowFile, func(f []byte) { binary.LittleEndian.PutUint32(f[4096+ovfVoff+4:4096+ovfVoff+8], 99) })},
	} {
		if _, err := parseRpmBDB(tc.file); err == nil {
			t.Errorf("parseRpmBDB(%s): wanted an error", tc.name)
		}
	}
	// A torn slot — an offset that does not reach the page's data area —
	// is skipped, the undamaged entries are still read.
	te := []testBDBEntry{
		{1, testRpmBlob("stale", "1.0", "1", 0, "")},
		{2, testRpmBlob("bash", "4.4.20", "5.el8", 0, "")},
	}
	tf := testRpmBDBFile(t, false, te)
	binary.LittleEndian.PutUint16(tf[4096+26:4096+28], 30) // below the entry table's end
	pkgs, err := parseRpmBDB(tf)
	if err != nil {
		t.Fatalf("parseRpmBDB(torn slot): %v", err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "bash" {
		t.Errorf("the undamaged entries = %+v, want the one package the torn slot left", pkgs)
	}
}

// mutate returns a copy of f with the corruption applied.
func mutate(f []byte, corrupt func([]byte)) []byte {
	out := make([]byte, len(f))
	copy(out, f)
	corrupt(out)
	return out
}
