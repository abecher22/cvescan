package image

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// parseRpmSQLite parses the SQLite database RHEL 9 and later keep their
// package database in (/var/lib/rpm/rpmdb.sqlite) and returns the image's
// packages: the database's Packages table stores one row per installed
// package, the package's header number as the row's rowid and its header
// blob — the format parseRpmHeaderBlob reads — as the row's last column.
//
// A database that keeps a write-ahead log does not read as its main file
// says: SQLite applies the log's committed frames over the file's pages
// before it reads anything, and so does this reader (parseSQLiteWAL). A
// zero-length log — what a cleanly closed database keeps — changes
// nothing.
func parseRpmSQLite(db []byte, wal []byte) ([]Pkg, error) {
	d, err := openSQLiteDB(db)
	if err != nil {
		return nil, err
	}
	if len(wal) > 0 {
		d.overlay, err = parseSQLiteWAL(d, wal)
		if err != nil {
			return nil, err
		}
	}
	root, err := d.packagesRoot()
	if err != nil {
		return nil, err
	}
	rows, err := d.tableRows(root)
	if err != nil {
		return nil, fmt.Errorf("reading the database's Packages table: %w", err)
	}
	var pkgs []Pkg
	for _, row := range rows {
		blob, ok := rpmBlobColumn(row)
		if !ok {
			continue
		}
		if pkg, ok := rpmPkgFromBlob(blob); ok {
			pkgs = append(pkgs, pkg)
		}
	}
	return pkgs, nil
}

// sqliteDB is one opened SQLite 3 database: the file's bytes, the header
// fields the page walk needs, and the page images a write-ahead log's
// committed frames replace in the file.
type sqliteDB struct {
	data      []byte
	pagesize  int
	usable    int // the page size minus the header's reserved space
	pagecount int
	overlay   map[int][]byte
}

// openSQLiteDB reads and validates the database's 100-byte header, which
// page 1 carries ahead of its B-tree page header.
func openSQLiteDB(data []byte) (*sqliteDB, error) {
	if len(data) < 100 {
		return nil, fmt.Errorf("the file is %d bytes, too short to be a SQLite database", len(data))
	}
	if !bytes.Equal(data[0:16], []byte("SQLite format 3\x00")) {
		return nil, fmt.Errorf("the file is not a SQLite database")
	}
	d := &sqliteDB{data: data}
	ps := int(binary.BigEndian.Uint16(data[16:18]))
	if ps == 0 || ps == 1 { // the 1-byte page: the empty-database marker
		return nil, fmt.Errorf("the database's page size is 1 byte")
	}
	if ps < 512 || ps > 65536 || ps&(ps-1) != 0 {
		return nil, fmt.Errorf("the database's page size (%d) is not usable", ps)
	}
	d.pagesize = int(ps)
	if reserved := int(data[20]); reserved >= d.pagesize {
		return nil, fmt.Errorf("the database's reserved page space (%d) leaves no usable room", reserved)
	}
	d.usable = d.pagesize - int(data[20])
	d.pagecount = int(binary.BigEndian.Uint32(data[28:32]))
	if d.pagecount < 1 || uint64(d.pagecount)*uint64(d.pagesize) != uint64(len(data)) {
		return nil, fmt.Errorf("the database has %d pages of %d bytes but the file holds %d bytes", d.pagecount, d.pagesize, len(data))
	}
	return d, nil
}

// readPage returns the database's page n (1-based): the write-ahead
// log's replacement of it, when the log has one, else the file's copy.
func (d *sqliteDB) readPage(n int) ([]byte, error) {
	if p, ok := d.overlay[n]; ok {
		return p, nil
	}
	if n < 1 || n > d.pagecount {
		return nil, fmt.Errorf("the database points at page %d, which it does not have", n)
	}
	off := (n - 1) * d.pagesize
	return d.data[off : off+d.pagesize], nil
}

// btreePageHeader returns a B-tree page's header fields: its type byte,
// its cell pointers, and the start of its cell content area. Page 1's
// B-tree header sits after the database's 100-byte header. An interior
// page keeps a rightmost-page pointer in the four bytes after its
// fragmented-byte count, so its cell pointers begin at header offset
// twelve; a leaf page's begin at offset eight.
func (d *sqliteDB) btreePageHeader(n int) (byte, []uint16, uint16, error) {
	page, err := d.readPage(n)
	if err != nil {
		return 0, nil, 0, err
	}
	start := 0
	if n == 1 {
		start = 100
	}
	if len(page) < start+8 {
		return 0, nil, 0, fmt.Errorf("page %d of the database is too short for its B-tree header", n)
	}
	switch page[start] {
	case 0x02: // interior index page
	case 0x05: // interior table page
	case 0x0a: // index leaf page
	case 0x0d: // table leaf page
	default:
		return 0, nil, 0, fmt.Errorf("page %d of the database is not a B-tree page (type %d)", n, page[start])
	}
	cells := binary.BigEndian.Uint16(page[start+3 : start+5])
	content := binary.BigEndian.Uint16(page[start+5 : start+7])
	ptrsAt := start + 8
	if page[start] == 0x02 || page[start] == 0x05 { // the interior page types
		ptrsAt = start + 12
	}
	if int(content) < ptrsAt+2*int(cells) {
		return 0, nil, 0, fmt.Errorf("page %d of the database is damaged (its content area overlaps its cell table)", n)
	}
	ptrs := make([]uint16, cells)
	for i := range ptrs {
		ptrs[i] = binary.BigEndian.Uint16(page[ptrsAt+2*i : ptrsAt+2*i+2])
	}
	return page[start], ptrs, content, nil
}

// sqliteVarint decodes one SQLite variable-length integer (one to nine
// bytes, seven bits per byte, the high bit marking continuation) and the
// offset that follows it.
func sqliteVarint(b []byte, off int) (uint64, int, error) {
	var v uint64
	for i := 0; i < 9; i++ {
		if off+i >= len(b) {
			return 0, 0, fmt.Errorf("the varint at offset %d runs past its page", off)
		}
		c := b[off+i]
		if i == 8 {
			return v<<8 | uint64(c), off + 9, nil
		}
		v = v<<7 | uint64(c&0x7f)
		if c&0x80 == 0 {
			return v, off + i + 1, nil
		}
	}
	return 0, 0, fmt.Errorf("the varint at offset %d is malformed", off)
}

// tableLeafCell returns one table-leaf cell's rowid and record payload.
// A payload too large for the page is kept in a chain of overflow pages:
// the cell stores its first bytes and a pointer to the chain's first
// page, each of which carries its payload slice and the next page's
// number.
func (d *sqliteDB) tableLeafCell(page []byte, off uint16) (uint64, []byte, error) {
	plen, off2, err := sqliteVarint(page, int(off))
	if err != nil {
		return 0, nil, err
	}
	rowid, off3, err := sqliteVarint(page, off2)
	if err != nil {
		return 0, nil, err
	}
	payload, err := d.recordPayload(page, off3, int(plen))
	if err != nil {
		return 0, nil, err
	}
	return rowid, payload, nil
}

// recordPayload returns a cell's full record payload, walking its
// overflow pages when the payload is too large to sit in the page.
//
// The payload's split between the page's share and the overflow chain's
// follows SQLite's: the page keeps a local share between minLocal and
// maxLocal bytes — for a leaf page, up to the page's usable size minus
// thirty-five bytes — chosen so the overflow pages fill up as evenly as
// it can be made to. A local share that overflows is followed by a
// big-endian 4-byte pointer to the chain's first page; each overflow
// page carries its next page's number in its first four bytes and its
// payload slice in the rest, the last page holding only what is left.
func (d *sqliteDB) recordPayload(page []byte, off, plen int) ([]byte, error) {
	if plen < 0 {
		return nil, fmt.Errorf("the cell at offset %d names a payload of %d bytes", off, plen)
	}
	maxLocal := d.usable - 35
	minLocal := (d.usable-12)*32/255 - 23
	if plen <= maxLocal {
		if off+plen > len(page) {
			return nil, fmt.Errorf("the cell at offset %d runs past its page", off)
		}
		return page[off : off+plen], nil
	}
	local := minLocal + (plen-minLocal)%(d.usable-4)
	if local > maxLocal {
		local = minLocal
	}
	if off+local+4 > len(page) {
		return nil, fmt.Errorf("the cell at offset %d runs past its page", off)
	}
	out := make([]byte, 0, plen)
	out = append(out, page[off:off+local]...)
	pageno := binary.BigEndian.Uint32(page[off+local : off+local+4])
	for i := 0; len(out) < plen; i++ {
		if i >= d.pagecount {
			return nil, fmt.Errorf("the record's overflow chain loops before its payload ends")
		}
		if pageno == 0 {
			return nil, fmt.Errorf("the record's overflow chain breaks before its payload ends")
		}
		op, err := d.readPage(int(pageno))
		if err != nil {
			return nil, err
		}
		next := binary.BigEndian.Uint32(op[0:4])
		n := d.usable - 4
		if rem := plen - len(out); n > rem {
			n = rem // the last overflow page holds only what is left
		}
		out = append(out, op[4:4+n]...)
		pageno = next
	}
	return out, nil
}

// sqliteRecordColumns returns a record's columns: each column's value as
// raw bytes (TEXT and BLOB alike), in the record's column order. The
// record opens with its header's size, then one serial type per column,
// then the values, each sized by its serial type.
func sqliteRecordColumns(payload []byte) ([][]byte, error) {
	hsize, off, err := sqliteVarint(payload, 0)
	if err != nil {
		return nil, err
	}
	if int(hsize) > len(payload) {
		return nil, fmt.Errorf("the record's header runs past its payload")
	}
	// The serial types are packed into the record's header; the values
	// follow, in the same order.
	var sizes []int
	for off < int(hsize) {
		st, next, err := sqliteVarint(payload, off)
		if err != nil {
			return nil, err
		}
		size, err := sqliteValueSize(st)
		if err != nil {
			return nil, err
		}
		sizes = append(sizes, size)
		off = next
	}
	var cols [][]byte
	for _, size := range sizes {
		if off+size > len(payload) {
			return nil, fmt.Errorf("the record's values run past its payload")
		}
		cols = append(cols, payload[off:off+size])
		off += size
	}
	if off != len(payload) {
		return nil, fmt.Errorf("the record's payload holds %d bytes its header does not name", len(payload)-off)
	}
	return cols, nil
}

// sqliteValueSize returns the size, in bytes, of a value its serial type
// describes: 0 for the NULL and the two constant integers, the type's
// number for the small integers and 8 for the large one and the
// floating-point number, and half the serial type minus six for BLOBs
// (even types) and TEXT (odd).
func sqliteValueSize(st uint64) (int, error) {
	switch {
	case st < 12:
		switch st {
		case 0, 8, 9, 10: // NULL, the integers zero and one, and the empty blob
			return 0, nil
		case 1:
			return 1, nil
		case 2:
			return 2, nil
		case 3:
			return 3, nil
		case 4:
			return 4, nil
		case 5:
			return 6, nil
		case 6, 7:
			return 8, nil
		}
		return 0, fmt.Errorf("the record names a value of unknown serial type %d", st)
	case st%2 == 0:
		return int(st-12) / 2, nil
	}
	return int(st-13) / 2, nil
}

// packagesRoot returns the Packages table's root page, looked up in
// sqlite_master — the database's first table, rooted on page 1, whose
// rows are (type, name, table name, root page, schema).
func (d *sqliteDB) packagesRoot() (int, error) {
	rows, err := d.tableRows(1)
	if err != nil {
		return 0, fmt.Errorf("reading the database's schema: %w", err)
	}
	for _, row := range rows {
		cols, err := sqliteRecordColumns(row)
		if err != nil || len(cols) < 4 {
			continue
		}
		if string(cols[0]) == "table" && string(cols[1]) == "Packages" {
			// The rootpage value is a big-endian integer of whatever
			// width its serial type names; read it as such.
			var root uint64
			for _, c := range cols[3] {
				root = root<<8 | uint64(c)
			}
			if root < 1 {
				return 0, fmt.Errorf("the database's Packages table has no root page")
			}
			return int(root), nil
		}
	}
	return 0, fmt.Errorf("the database has no Packages table")
}

// tableRows walks a table's B-tree — interior pages down to their leaf
// children — and returns its rows' record payloads, in the table's rowid
// order.
func (d *sqliteDB) tableRows(root int) ([][]byte, error) {
	var rows [][]byte
	var walk func(n int) error
	walk = func(n int) error {
		typ, cells, _, err := d.btreePageHeader(n)
		if err != nil {
			return err
		}
		page, err := d.readPage(n)
		if err != nil {
			return err
		}
		switch typ {
		case 0x0d: // table leaf: each cell is a whole row
			for _, cp := range cells {
				_, payload, err := d.tableLeafCell(page, cp)
				if err != nil {
					return err
				}
				rows = append(rows, payload)
			}
		case 0x02, 0x05: // an interior page (a table's or an index's):
			// each cell points at one of the page's subtrees, and the
			// page's header keeps the rightmost subtree's pointer
			for _, cp := range cells {
				child, err := d.interiorChildPage(page, cp)
				if err != nil {
					return err
				}
				if err := walk(int(child)); err != nil {
					return err
				}
			}
			start := 0
			if n == 1 {
				start = 100
			}
			return walk(int(binary.BigEndian.Uint32(page[start+8 : start+12])))
		default:
			return fmt.Errorf("page %d of the table is not a table page", n)
		}
		return nil
	}
	if err := walk(root); err != nil {
		return nil, err
	}
	return rows, nil
}

// interiorChildPage returns the page number an interior page's cell
// points at: every interior cell — a table page's or an index page's —
// opens with the child page's number in its first four bytes.
func (d *sqliteDB) interiorChildPage(page []byte, off uint16) (uint32, error) {
	if int(off)+4 > len(page) {
		return 0, fmt.Errorf("the cell at offset %d runs past its page", off)
	}
	return binary.BigEndian.Uint32(page[off : off+4]), nil
}

// rpmBlobColumn returns a Packages table row's header blob: the row's
// record holds the row's rowid-alias column, stored as a NULL, ahead of
// the blob, so the blob is the record's last column.
func rpmBlobColumn(payload []byte) ([]byte, bool) {
	cols, err := sqliteRecordColumns(payload)
	if err != nil || len(cols) < 1 {
		return nil, false
	}
	return cols[len(cols)-1], true
}

// parseSQLiteWAL parses a write-ahead log's committed frames into the
// page images they replace in the main file.
//
// The log is a 32-byte header — magic (its low bit naming the endianness
// the checksums use), format version, page size, two salt values, and the
// header's own checksum — followed by frames: a 24-byte header of {page
// number, transaction size, salts, checksum} and a copy of the page the
// frame writes. The salts change when a checkpoint starts a new log, so
// a frame whose salts do not match the header's is stale; the checksums
// chain from the header through every frame, so a frame that does not
// verify ends the usable run; and a frame whose transaction size is
// nonzero ends a committed transaction, so the frames after the last
// such frame are uncommitted work — a crashed writer's leftovers — that
// SQLite, like this reader, discards.
func parseSQLiteWAL(d *sqliteDB, wal []byte) (map[int][]byte, error) {
	if len(wal) < 32 {
		return nil, fmt.Errorf("the write-ahead log is %d bytes, too short", len(wal))
	}
	u32 := binary.BigEndian.Uint32
	switch binary.BigEndian.Uint32(wal[0:4]) {
	case 0x377f0682: // checksums over big-endian words
	case 0x377f0683:
		u32 = binary.LittleEndian.Uint32
	default:
		return nil, fmt.Errorf("the file is not a SQLite write-ahead log")
	}
	if got := binary.BigEndian.Uint32(wal[4:8]); got != 3007000 {
		return nil, fmt.Errorf("the write-ahead log is of an unsupported format version (%d)", got)
	}
	if got := int(binary.BigEndian.Uint32(wal[8:12])); got != d.pagesize {
		return nil, fmt.Errorf("the write-ahead log's page size (%d) does not match the database's", got)
	}
	salt1 := binary.BigEndian.Uint32(wal[16:20])
	salt2 := binary.BigEndian.Uint32(wal[20:24])
	s1, s2 := walChecksum(u32, 0, 0, wal[0:24])
	if s1 != binary.BigEndian.Uint32(wal[24:28]) || s2 != binary.BigEndian.Uint32(wal[28:32]) {
		return nil, fmt.Errorf("the write-ahead log's header checksum is wrong")
	}

	type frame struct {
		pageno uint32
		off    int
	}
	var frames []frame
	lastCommit := 0
	off := 32
	for i := 1; off+24+d.pagesize <= len(wal); i++ {
		fh := wal[off : off+24]
		pageno := binary.BigEndian.Uint32(fh[0:4])
		commitSize := binary.BigEndian.Uint32(fh[4:8])
		if binary.BigEndian.Uint32(fh[8:12]) != salt1 || binary.BigEndian.Uint32(fh[12:16]) != salt2 {
			break // past a checkpoint: the frames belong to an older log
		}
		s1, s2 = walChecksum(u32, s1, s2, fh[0:8])
		s1, s2 = walChecksum(u32, s1, s2, wal[off+24:off+24+d.pagesize])
		if s1 != binary.BigEndian.Uint32(fh[16:20]) || s2 != binary.BigEndian.Uint32(fh[20:24]) {
			break // the frame does not verify: the rest of the log is unusable
		}
		if pageno == 0 || int(pageno) > d.pagecount {
			break
		}
		frames = append(frames, frame{pageno, off + 24})
		if commitSize > 0 {
			lastCommit = len(frames)
		}
		off += 24 + d.pagesize
	}
	pages := make(map[int][]byte, lastCommit)
	for _, f := range frames[:lastCommit] {
		pages[int(f.pageno)] = wal[f.off : f.off+d.pagesize]
	}
	return pages, nil
}

// walChecksum runs the write-ahead log's checksum over one stretch of
// the log: pairs of 32-bit words folded into the running pair, the words
// read in the endianness the log's magic selects.
func walChecksum(u32 func(p []byte) uint32, s1, s2 uint32, b []byte) (uint32, uint32) {
	for off := 0; off+8 <= len(b); off += 8 {
		s1 += u32(b[off:]) + s2
		s2 += u32(b[off+4:]) + s1
	}
	return s1, s2
}
