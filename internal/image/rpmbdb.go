package image

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// parseRpmBDB parses the Berkeley DB hash file RHEL 8 and earlier keep
// their package database in (/var/lib/rpm/Packages) and returns the
// image's packages.
//
// The layout follows the Berkeley DB 1.x hash format rpm's read-only BDB
// driver reads (lib/backend/bdb_ro.c): a 512-byte header, then pages. A
// hash page keeps a table of (key offset, value offset) pairs; the keys
// and values are stored in the page's data area above the table, newest
// first — each value at its offset, each key above it, the first key
// running to the end of the page. A key or value too large for its page
// is stored in a chain of overflow pages instead: a twelve-byte reference
// of {page number, total length} that the chain walks.
//
// The Packages database keys each entry on the package's 4-byte header
// number; the entry's value is the package's header blob (the format
// parseRpmHeaderBlob reads), and the header number zero marks no package.
func parseRpmBDB(data []byte) ([]Pkg, error) {
	db, err := openRpmBDB(data)
	if err != nil {
		return nil, err
	}
	return db.entries()
}

// rpmBDB is one opened Berkeley DB hash database: the file's bytes and
// the header fields the walk needs. The u16/u32 readers match the file's
// endianness: the header's magic carries it (little-endian files — the
// x86 and arm ones — write 0x00061561 at offset 12, big-endian files —
// s390x — the byte-reversed 0x61150600).
type rpmBDB struct {
	data     []byte
	u16      func(p []byte) uint16
	u32      func(p []byte) uint32
	pagesize uint32
	lastpage uint32
	// The hash's bucket plan: bucket b's first page is b plus a spare
	// page that depends on the bucket's significance, and each bucket's
	// pages chain through their next-page pointers.
	maxbucket uint32
	spares    [32]uint32
}

// openRpmBDB reads and validates the database's header.
func openRpmBDB(data []byte) (*rpmBDB, error) {
	if len(data) < 224 {
		return nil, fmt.Errorf("the file is %d bytes, too short to be a Berkeley DB database", len(data))
	}
	db := &rpmBDB{data: data}
	switch magic := data[12:16]; {
	case bytes.Equal(magic, []byte{0x61, 0x15, 0x06, 0x00}):
		db.u16, db.u32 = binary.LittleEndian.Uint16, binary.LittleEndian.Uint32
	case bytes.Equal(magic, []byte{0x00, 0x06, 0x15, 0x61}):
		db.u16, db.u32 = binary.BigEndian.Uint16, binary.BigEndian.Uint32
	default:
		return nil, fmt.Errorf("the file is not a Berkeley DB hash database (its magic is %x)", magic)
	}
	if ver := db.u32(data[16:20]); ver < 8 || ver > 10 {
		return nil, fmt.Errorf("the database is of an unsupported Berkeley DB version (%d)", ver)
	}
	db.pagesize = db.u32(data[20:24])
	if db.pagesize < 512 || db.pagesize > 65536 || db.pagesize&(db.pagesize-1) != 0 {
		return nil, fmt.Errorf("the database's page size (%d) is not usable", db.pagesize)
	}
	db.lastpage = db.u32(data[32:36])
	if uint64(db.lastpage+1)*uint64(db.pagesize) != uint64(len(data)) {
		return nil, fmt.Errorf("the database has %d pages of %d bytes but the file holds %d bytes", db.lastpage+1, db.pagesize, len(data))
	}
	db.maxbucket = db.u32(data[72:76])
	for i := 0; i < 32; i++ {
		db.spares[i] = db.u32(data[96+4*i : 100+4*i])
	}
	return db, nil
}

// page returns the database's page n (1-based), checking the page number
// it carries in its own header.
func (db *rpmBDB) page(n uint32) ([]byte, error) {
	if n == 0 || n > db.lastpage {
		return nil, fmt.Errorf("the database points at page %d, which it does not have", n)
	}
	off := int64(n) * int64(db.pagesize)
	p := db.data[off : off+int64(db.pagesize)]
	if got := db.u32(p[8:12]); got != n {
		return nil, fmt.Errorf("page %d of the database is damaged (it claims to be page %d)", n, got)
	}
	return p, nil
}

// bucketPage returns the page that holds bucket b's entries.
func (db *rpmBDB) bucketPage(bucket uint32) uint32 {
	depth := 0
	for b := bucket; b != 0; b >>= 1 {
		depth++
	}
	return bucket + db.spares[depth]
}

// readKV returns the key or value stored at page offset off with length
// length. The first byte is a storage flag: 1 marks the data inline (the
// data follows the flag), 3 a chain of overflow pages (the reference is
// twelve bytes: the flag, three spare bytes, the first page's number, and
// the data's total length).
func (db *rpmBDB) readKV(page []byte, off, length int) ([]byte, error) {
	if off < 0 || off+length > len(page) {
		return nil, fmt.Errorf("the entry at offset %d runs past its page", off)
	}
	switch page[off] {
	case 1:
		return page[off+1 : off+length], nil
	case 3:
		if length != 12 {
			return nil, fmt.Errorf("the overflow reference at offset %d is %d bytes, not 12", off, length)
		}
		pageno := db.u32(page[off+4 : off+8])
		total := db.u32(page[off+8 : off+12])
		out := make([]byte, 0, total)
		for total > 0 {
			op, err := db.page(pageno)
			if err != nil {
				return nil, err
			}
			if op[25] != 7 {
				return nil, fmt.Errorf("the overflow chain points at page %d, which is not an overflow page", pageno)
			}
			seglen := int(db.u16(op[22:24]))
			if seglen+26 > len(op) || seglen > int(total) {
				return nil, fmt.Errorf("overflow page %d of the database is damaged", pageno)
			}
			out = append(out, op[26:26+seglen]...)
			total -= uint32(seglen)
			pageno = db.u32(op[16:20])
		}
		return out, nil
	default:
		return nil, fmt.Errorf("the entry at offset %d has an unknown storage flag (%d)", off, page[off])
	}
}

// entries walks the hash's buckets — each bucket's pages in their chain,
// then the next bucket — and returns the packages the entries' values
// record.
func (db *rpmBDB) entries() ([]Pkg, error) {
	var pkgs []Pkg
	bucket := uint32(0)
	pg := db.bucketPage(bucket)
	for pg != 0 {
		page, err := db.page(pg)
		if err != nil {
			return nil, err
		}
		switch page[25] {
		case 2, 8, 13: // the hash page types
		default:
			return nil, fmt.Errorf("page %d of the database is not a hash page (type %d)", pg, page[25])
		}
		// The entry table is a flat array of 16-bit offsets, one pair
		// per entry: {key offset, value offset}.
		nval := int(db.u16(page[20:22]))
		if max := (len(page) - 26) / 2; nval > max {
			nval = max
		}
		minoff := 26 + nval*2
		for e := 0; e < nval/2; e++ {
			koff := int(db.u16(page[26+4*e : 28+4*e]))
			voff := int(db.u16(page[28+4*e : 30+4*e]))
			if koff < minoff || voff < minoff || koff >= len(page) || voff >= len(page) {
				continue // a torn slot: the offsets do not reach the page's data area
			}
			var klen int
			if e == 0 {
				klen = len(page) - koff // the first key runs to the end of the page
			} else {
				klen = int(db.u16(page[26+4*e-2:28+4*e-2])) - koff
			}
			vlen := koff - voff
			if klen < 2 || vlen < 2 {
				continue
			}
			key, err := db.readKV(page, koff, klen)
			if err != nil {
				return nil, err
			}
			val, err := db.readKV(page, voff, vlen)
			if err != nil {
				return nil, err
			}
			if len(key) != 4 {
				continue
			}
			if db.u32(key) != 0 { // header number zero marks no package
				if pkg, ok := rpmPkgFromBlob(val); ok {
					pkgs = append(pkgs, pkg)
				}
			}
		}
		if nxt := db.u32(page[16:20]); nxt != 0 {
			pg = nxt
		} else if bucket < db.maxbucket {
			bucket++
			pg = db.bucketPage(bucket)
		} else {
			pg = 0
		}
	}
	return pkgs, nil
}
