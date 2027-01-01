package compactset

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"math/bits"
	"slices"

	"github.com/cespare/xxhash/v2"
)

// Page: mask width and palette length (one byte each), palette, packed
// selectors (or raw masks), block index, blocks, zero guard. The index is
// omitted for a single block. All offsets are relative to the page.
const (
	pageBlock   = 32
	pageGuard   = 8 // unaligned mask loads and lookahead through two extended lengths
	pageMaxSize = min(math.MaxUint32, math.MaxInt)
)

type namePage struct {
	id    uint16
	count uint32
	data  []byte

	// Derived only by check, before publishing a newly mapped page.
	wildcards bool
	shortest  int // length of the shortest code
	guide     *[65]uint16
}

func pageBlocks(count uint32) int { return int((count-1)/pageBlock) + 1 }

func pageMinSize(count uint32) int64 {
	// Header, at least one mask, at least 11 bits per key, guard.
	return 3 + (int64(count)*11+7)/8 + pageGuard
}

// A palette is ordered by first occurrence. The seventeenth distinct
// mask switches the whole page to fixed-width masks.
type pagePalette struct {
	values [16]uint64
	n      int
	width  int
}

func (m *pagePalette) add(v uint64) {
	m.width = max(m.width, 1, (bits.Len64(v)+7)/8)
	if m.n <= len(m.values) && !slices.Contains(m.values[:m.n], v) {
		if m.n < len(m.values) {
			m.values[m.n] = v
		}
		m.n++
	}
}

func (m *pagePalette) length(count uint32) int {
	// Very small runs can cost more in palette entries than they save.
	if m.n > len(m.values) || m.n > 1 && pageIndex(count, m.width, m.n) >= pageIndex(count, m.width, 0) {
		return 0
	}
	return m.n
}

func selectorBits(n int) int {
	switch {
	case n <= 1:
		return 0
	case n == 2:
		return 1
	case n <= 4:
		return 2
	default:
		return 4
	}
}

func pageIndex(count uint32, width, n int) int64 {
	if n == 0 {
		return 2 + int64(count)*int64(width)
	}
	return 2 + int64(n*width) + (int64(count)*int64(selectorBits(n))+7)/8
}

func (p *namePage) indexStart() int {
	return int(pageIndex(p.count, int(p.data[0]), int(p.data[1])))
}

func (p *namePage) selector(rank int) int {
	n := int(p.data[1])
	if n == 0 {
		return rank
	}
	if n == 1 {
		return 0
	}
	w := selectorBits(n)
	i := 2 + n*int(p.data[0]) + rank/8*w + (rank&7)*w/8
	return int(p.data[i]) >> (rank * w & 7) & (1<<w - 1)
}

func (p *namePage) mask(rank int) uint64 {
	width := int(p.data[0])
	v := binary.LittleEndian.Uint64(p.data[2+p.selector(rank)*width:])
	return v & (uint64(1)<<(8*width) - 1)
}

// Codes sort as infinite zero-padded bit strings because their last byte
// is nonzero. The index compares the first four bytes after the partition.
func pagePrefix(code []byte) uint32 {
	if len(code) >= 5 {
		return binary.BigEndian.Uint32(code[1:])
	}
	var b [4]byte
	copy(b[:], code[1:])
	return binary.BigEndian.Uint32(b[:])
}

func pageCommon(a, b []byte) int {
	for i, v := range b {
		if i < len(a) {
			v ^= a[i]
		}
		if v != 0 {
			return 8*i + bits.LeadingZeros8(v)
		}
	}
	return 8 * len(b)
}

func pageFirst(b []byte) (code, rest []byte) {
	n := int(b[0])
	b = b[1:]
	if n == 0 {
		n = int(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	return b[:n], b[n:]
}

func (p *namePage) block(i int) []byte {
	ix := p.indexStart()
	if p.count <= pageBlock {
		return p.data[ix:]
	}
	return p.data[binary.BigEndian.Uint32(p.data[ix+i*8+4:]):]
}

// Before publishing a large base page, narrow each binary search to
// restart keys with the same six bits after the partition byte.
func (p *namePage) accelerate() {
	blocks := pageBlocks(p.count)
	if blocks < 64 || blocks > math.MaxUint16 {
		return
	}
	ix := p.data[p.indexStart():]
	p.guide = new([65]uint16)
	var block uint16
	for g := range p.guide {
		for int(block) < blocks && int(ix[int(block)*8]>>2) < g {
			block++
		}
		p.guide[g] = block
	}
}

// Last block starting at or below code, or -1. Check the full restart
// key only on ties (many blocks can share the same index prefix).
func (p *namePage) search(code []byte, lo int) int {
	ix := p.data[p.indexStart():]
	v := pagePrefix(code)
	hi := pageBlocks(p.count)
	if p.guide != nil {
		g := v >> 26
		lo = max(lo, int(p.guide[g]))
		hi = int(p.guide[g+1])
	}
	for lo < hi {
		mid := (lo + hi) / 2
		entry := ix[mid*8:]
		u := binary.BigEndian.Uint32(entry)
		le := u < v
		if u == v {
			first, _ := pageFirst(p.data[binary.BigEndian.Uint32(entry[4:]):])
			le = bytes.Compare(first, code) <= 0
		}
		if le {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo - 1
}

// The initial prefix length in bits at each block restart is part of the file format.
const pageInitialPrefix = 16

// A block begins with a byte-aligned length and literal code. Subsequent
// records store the change in common prefix length, then the
// number of bits after the first difference. The differing bit is always
// one, as is the last significant bit. Neither is stored, even when they
// coincide. Only the intervening bits follow the header.
const (
	pageDelta = 5
	pageBias  = 1<<(pageDelta-1) - 1
	pageHead  = pageDelta + 6
)

func pagePeek(b []byte, pos int) uint32 {
	return binary.BigEndian.Uint32(b[pos/8:]) << (pos & 7)
}

// A header field at its maximum is followed by the value itself: in seven
// bits, or from 127 on in fifteen bits after seven ones. The prefix comes
// before the tail.
func pageExtend(b []byte, pos int) (int, int) {
	v := pagePeek(b, pos)
	if v>>25 != 127 {
		return int(v >> 25), pos + 7
	}
	return int(v >> 10 & 32767), pos + 22
}

func pageHeader(b []byte, pos, prev int) (prefix, tail, next int) {
	v := pagePeek(b, pos)
	delta := int(v >> (32 - pageDelta))
	prefix = prev + delta - pageBias
	tail = int(v >> (32 - pageHead) & 63)
	next = pos + pageHead
	if delta == 2*pageBias+1 {
		prefix, next = pageExtend(b, next)
	}
	if tail == 63 {
		tail, next = pageExtend(b, next)
	}
	return prefix, tail, next
}

func pageHeadSize(prefix, tail, prev int) int {
	n := pageHead
	if prefix < prev-pageBias || prefix > prev+pageBias {
		n += 7
		if prefix >= 127 {
			n += 15
		}
	}
	if tail >= 63 {
		n += 7
		if tail >= 127 {
			n += 15
		}
	}
	return n
}

// Queries need not have guard bytes.
func pageQuery(q []byte, pos int) uint32 {
	i := pos / 8
	if i+4 <= len(q) {
		return pagePeek(q, pos)
	}
	var b [4]byte
	if i < len(q) {
		copy(b[:], q[i:])
	}
	return binary.BigEndian.Uint32(b[:]) << (pos & 7)
}

// Compare the residual without reconstructing the code. The result is
// the first differing bit and the sign of candidate minus query.
func pageCompare(b []byte, pos, tail int, q []byte, at, end int) (int, int) {
	for tail > 1 {
		n := min(24, tail-1)
		x, y := pagePeek(b, pos), pageQuery(q, at)
		if z := bits.LeadingZeros32(x ^ y); z < n {
			if x < y {
				return at + z, -1
			}
			return at + z, 1
		}
		tail -= n
		at += n
		pos += n
	}
	if tail != 0 {
		if at >= end || q[at/8]&(128>>(at&7)) == 0 {
			return at, 1
		}
		at++
	}
	for at < end {
		if v := pageQuery(q, at); v != 0 {
			return at + bits.LeadingZeros32(v), -1
		}
		at += 24
	}
	return end, 0
}

func (p *namePage) find(code []byte) int {
	if len(code) == 0 || len(code) > maxCode || uint16(code[0]) != p.id || code[len(code)-1] == 0 {
		return -1
	}
	rank := 0
	if p.count > pageBlock {
		rank = p.search(code, 0) * pageBlock
		if rank < 0 {
			return -1
		}
	}
	first, b := pageFirst(p.block(rank / pageBlock))
	if cmp := bytes.Compare(first, code); cmp >= 0 {
		if cmp == 0 {
			return rank
		}
		return -1
	}
	limit := min(pageBlock, int(p.count)-rank)
	i, _, _ := findInBlock(b, first, code, pageInitialPrefix, 0, 1, limit)
	if i < 0 {
		return -1
	}
	return rank + i
}

// Search after first, returning the block-relative index and the decoder
// state just past the match, so a later query can resume there.
func findInBlock(b, first, code []byte, prev, pos, start, limit int) (int, int, int) {
	end := len(code)*8 - bits.TrailingZeros8(code[len(code)-1])
	diff := pageCommon(first, code)
	for i := start; i < limit; i++ {
		prefix, tail, next := pageHeader(b, pos, prev)
		prev, pos = prefix, next+max(0, tail-1)
		// The previous code is below the query. A shorter common
		// prefix overshoots it; a longer one stays below it.
		if prefix < diff {
			break
		}
		if prefix == diff {
			var cmp int
			diff, cmp = pageCompare(b, next, tail, code, prefix+1, end)
			if cmp == 0 {
				return i, prev, pos
			}
			if cmp > 0 {
				break
			}
		}
	}
	return -1, 0, 0
}

func pagePut(b []byte, pos int, v uint32, n int) {
	i := pos / 8
	r := pos & 7
	left := uint32(b[i]) << 24 & (uint32(0xff000000) << (8 - r))
	binary.BigEndian.PutUint32(b[i:], left|v<<(32-r-n))
}

func pageCopy(dst []byte, at int, src []byte, pos, size int) {
	for size > 0 {
		n := min(size, 24)
		pagePut(dst, at, pagePeek(src, pos)>>(32-n), n)
		at += n
		pos += n
		size -= n
	}
}

func pageDecode(code, b []byte, pos, prefix, tail int) []byte {
	n := (prefix+tail)/8 + 1
	if prefix/8 >= len(code) {
		clear(code[len(code) : prefix/8+1])
	}
	dst := code[:n+4]
	pagePut(dst, prefix, 1, 1)
	if tail != 0 {
		pageCopy(dst, prefix+1, b, pos, tail-1)
		pagePut(dst, prefix+tail, 1, 1)
	}
	return dst[:n]
}

type pageCursor struct {
	page   *namePage
	code   []byte
	index  int
	block  []byte
	pos    int
	prefix int
}

func (c *pageCursor) rewind(p *namePage) {
	c.page, c.index, c.block = p, -1, nil
	c.code = c.code[:0]
}

func (c *pageCursor) start(p *namePage) {
	c.rewind(p)
	c.advance()
}

func (c *pageCursor) exhausted() bool { return c.index >= int(c.page.count) }

func (c *pageCursor) advance() {
	c.index++
	if c.exhausted() {
		return
	}
	if c.index%pageBlock == 0 {
		first, b := pageFirst(c.page.block(c.index / pageBlock))
		c.block, c.pos, c.prefix = b, 0, pageInitialPrefix
		c.code = append(c.code[:0], first...)
		return
	}
	prefix, tail, next := pageHeader(c.block, c.pos, c.prefix)
	c.prefix, c.pos = prefix, next+max(0, tail-1)
	need := (prefix+tail)/8 + 5
	if need > cap(c.code) {
		c.code = slices.Grow(c.code, max(256, need)-len(c.code))
	}
	c.code = pageDecode(c.code, c.block, next, prefix, tail)
}

func (c *pageCursor) advanceTo(rank int) {
	c.index = max(c.index, rank/pageBlock*pageBlock-1)
	for c.index < rank {
		c.advance()
	}
}

func (c *pageCursor) seek(code []byte) bool {
	if c.exhausted() {
		return false
	}
	p := c.page
	next := c.index/pageBlock + 1
	if next < pageBlocks(p.count) {
		first, _ := pageFirst(p.block(next))
		if bytes.Compare(first, code) <= 0 {
			if uint16(code[0]) > p.id {
				c.index = int(p.count)
				return false
			}
			c.index = p.search(code, next+1)*pageBlock - 1
		}
	}
	if c.index < 0 {
		c.advance()
	}
	for !c.exhausted() {
		if cmp := bytes.Compare(c.code, code); cmp >= 0 {
			return cmp == 0
		}
		c.advance()
	}
	return false
}

func pageHash(h *xxhash.Digest, code []byte, mask uint64) {
	var b [10]byte
	binary.LittleEndian.PutUint16(b[:], uint16(len(code))) //nolint:gosec // G115: bounded by maxCode.
	binary.LittleEndian.PutUint64(b[2:], mask)
	_, _ = h.Write(b[:])
	_, _ = h.Write(code)
}

// Base pages have a catalog digest. Segment pages can contain tombstones
// and every key, including a deletion, must be covered by the filter.
func (p *namePage) check(ctx context.Context, owners int, segment *rollingSegmentMap) (uint64, error) {
	b := p.data
	if p.count == 0 || uint64(p.count) > math.MaxInt || len(b) > pageMaxSize ||
		int64(len(b)) < pageMinSize(p.count) || owners < 0 || owners > 64 {
		return 0, errRolling
	}
	width, n := int(b[0]), int(b[1])
	if width < 1 || width > 8 || n > 16 {
		return 0, errRolling
	}
	ix := pageIndex(p.count, width, n)
	start := ix
	if p.count > pageBlock {
		start += 8 * int64(pageBlocks(p.count))
	}
	limit := len(b) - pageGuard
	if start >= int64(limit) || binary.BigEndian.Uint64(b[limit:]) != 0 {
		return 0, errRolling
	}
	if used := int(p.count) * selectorBits(n) & 7; used != 0 && b[ix-1]>>used != 0 {
		return 0, errRolling
	}
	var masks pagePalette
	var buf [maxCode + 4]byte
	code := buf[:0]
	var h xxhash.Digest
	if segment == nil {
		h.Reset()
	}
	off := int(start)
	shortest, wildcards := maxCode, false
	for i := 0; i < int(p.count); {
		if i&1023 == 0 && ctx.Err() != nil {
			return 0, context.Cause(ctx)
		}
		if off >= limit {
			return 0, errRolling
		}
		size, head := int(b[off]), 1
		if size == 0 {
			size, head = int(binary.BigEndian.Uint16(b[off+1:])), 3
			if size < 256 {
				return 0, errRolling
			}
		}
		if size > maxCode || head+size > limit-off {
			return 0, errRolling
		}
		first := b[off+head : off+head+size]
		if uint16(first[0]) != p.id || first[size-1] == 0 || bytes.Compare(code, first) >= 0 {
			return 0, errRolling
		}
		if p.count > pageBlock {
			entry := b[int(ix)+8*(i/pageBlock):]
			if binary.BigEndian.Uint32(entry) != pagePrefix(first) || int(binary.BigEndian.Uint32(entry[4:])) != off {
				return 0, errRolling
			}
		}
		off += head + size
		block := b[off:]
		prev, pos := pageInitialPrefix, 0
		code = append(code[:0], first...)
		for j := 0; j < pageBlock && i < int(p.count); j++ {
			if j != 0 {
				if pos/8 >= limit-off {
					return 0, errRolling
				}
				prefix, tail, next := pageHeader(block, pos, prev)
				// A zero at the differing position proves strict order,
				// including when the previous key ends before that bit.
				if prefix < 8 || prefix+tail >= maxCode*8 ||
					prefix/8 < len(code) && code[prefix/8]&(128>>(prefix&7)) != 0 ||
					next-pos != pageHeadSize(prefix, tail, prev) {
					return 0, errRolling
				}
				prev, pos = prefix, next+max(0, tail-1)
				if (pos+7)/8 > limit-off {
					return 0, errRolling
				}
				code = pageDecode(code, block, next, prefix, tail)
			}
			s := p.selector(i)
			if n != 0 && s >= n {
				return 0, errRolling
			}
			mask := p.mask(i)
			masks.add(mask)
			if mask>>owners != 0 || n != 0 && (s >= masks.n || masks.values[s] != mask) {
				return 0, errRolling
			}
			if segment == nil {
				if mask == 0 {
					return 0, errRolling
				}
				shortest = min(shortest, len(code))
				wildcards = wildcards || isWildcard(code)
				pageHash(&h, code, mask)
			} else {
				hash := xxhash.Sum64(code)
				if !segment.mayContain(uint32(hash>>32), rollingFilterBits(hash)) {
					return 0, errRolling
				}
			}
			i++
		}
		if pos&7 != 0 && block[pos/8]<<(pos&7) != 0 {
			return 0, errRolling
		}
		off += (pos + 7) / 8
	}
	if off != limit || width != masks.width || n != masks.length(p.count) {
		return 0, errRolling
	}
	if segment != nil {
		return 0, nil
	}
	p.shortest, p.wildcards = shortest, wildcards
	return h.Sum64(), nil
}

type pageLayout struct {
	id    uint16
	count uint32
	size  uint64
	masks pagePalette
}

func (l *pageLayout) indexStart() int64 {
	return pageIndex(l.count, l.masks.width, l.masks.n)
}

func (l *pageLayout) bodyStart() int64 {
	off := l.indexStart()
	if l.count > pageBlock {
		off += int64(pageBlocks(l.count)) * 8
	}
	return off
}

type pageMeasure struct {
	part   pageLayout
	prev   []byte
	prefix int
	pos    int
}

func (m *pageMeasure) reset(id uint16) {
	m.part = pageLayout{id: id}
	m.prev = m.prev[:0]
	m.pos = 0
}

func pageTail(code []byte, prefix int) int {
	return len(code)*8 - bits.TrailingZeros8(code[len(code)-1]) - prefix - 1
}

func (m *pageMeasure) add(code []byte, mask uint64) error {
	p := &m.part
	if len(code) == 0 || len(code) > maxCode || code[len(code)-1] == 0 || uint16(code[0]) != p.id ||
		bytes.Compare(m.prev, code) >= 0 || p.count == min(math.MaxUint32, math.MaxInt) {
		return errRolling
	}
	if p.count%pageBlock == 0 {
		m.prefix, m.pos = pageInitialPrefix, 8+8*len(code)
		if len(code) >= 256 {
			m.pos += 16
		}
	} else {
		prefix := pageCommon(m.prev, code)
		tail := pageTail(code, prefix)
		m.pos += pageHeadSize(prefix, tail, m.prefix) + max(0, tail-1)
		m.prefix = prefix
	}
	p.size += uint64(m.pos / 8) //nolint:gosec // G115: nonnegative record size.
	m.pos &= 7
	if p.count%pageBlock == pageBlock-1 && m.pos != 0 {
		p.size++
		m.pos = 0
	}
	p.count++
	p.masks.add(mask)
	m.prev = append(m.prev[:0], code...)
	// At most eight raw bytes and one byte of index per key. Avoid
	// finalizing and copying a layout per record on ordinary pages.
	if p.size+9*uint64(p.count)+3+pageGuard > pageMaxSize && m.layout().size > pageMaxSize {
		return errRolling
	}
	return nil
}

func (m *pageMeasure) layout() pageLayout {
	p := m.part
	p.masks.n = p.masks.length(p.count)
	p.size += uint64(p.bodyStart()) + pageGuard //nolint:gosec // G115: nonnegative table lengths.
	if m.pos != 0 {
		p.size++
	}
	return p
}

// Each stream is bounded by the measured range. Even if the second
// input pass changes it cannot overwrite a neighbouring partition.
type pageStream struct {
	file     io.WriterAt
	off, end int64
	buf      []byte
	n        int
}

func (s *pageStream) flush() error {
	if s.n == 0 {
		return nil
	}
	if int64(s.n) > s.end-s.off {
		return errRolling
	}
	if _, err := s.file.WriteAt(s.buf[:s.n], s.off); err != nil {
		return err
	}
	s.off += int64(s.n)
	s.n = 0
	return nil
}

type pageWriter struct {
	layout pageLayout
	origin int64
	count  uint32
	prev   []byte
	prefix int
	pos    int

	masks, index, keys pageStream
	maskBuf            [2048]byte
	indexBuf           [1024]byte
	keyBuf             [8192]byte
}

func (w *pageWriter) start(f io.WriterAt, origin int64, l pageLayout) {
	w.layout, w.origin, w.count, w.pos = l, origin, 0, 0
	w.prev = w.prev[:0]
	index, body := origin+l.indexStart(), origin+l.bodyStart()
	w.masks = pageStream{f, origin, index, w.maskBuf[:], 2}
	w.index = pageStream{f, index, body, w.indexBuf[:], 0}
	w.keys = pageStream{f, body, origin + int64(l.size), w.keyBuf[:], 0} //nolint:gosec // G115: measured pages fit uint32.
	w.maskBuf[0], w.maskBuf[1] = byte(l.masks.width), byte(l.masks.n)    //nolint:gosec // G115: width <= 8, palette <= 16.
	for _, v := range l.masks.values[:l.masks.n] {
		binary.LittleEndian.PutUint64(w.maskBuf[w.masks.n:], v)
		w.masks.n += l.masks.width
	}
}

func (w *pageWriter) writeMask(mask uint64) error {
	m := &w.layout.masks
	s := &w.masks
	if m.n == 0 {
		if len(s.buf)-s.n < 8 {
			if err := s.flush(); err != nil {
				return err
			}
		}
		binary.LittleEndian.PutUint64(s.buf[s.n:], mask)
		s.n += m.width
		return nil
	}
	v := slices.Index(m.values[:m.n], mask)
	if v < 0 {
		return errRolling
	}
	if m.n > 1 {
		shift := int(w.count) * selectorBits(m.n) & 7
		if shift == 0 {
			if s.n == len(s.buf) {
				if err := s.flush(); err != nil {
					return err
				}
			}
			s.buf[s.n] = 0
			s.n++
		}
		s.buf[s.n-1] |= byte(v) << shift //nolint:gosec // G115: v is a palette index.
	}
	return nil
}

func pagePutExtended(b []byte, pos, v int) int {
	pagePut(b, pos, uint32(min(v, 127)), 7) //nolint:gosec // G115: lengths are nonnegative.
	if v < 127 {
		return pos + 7
	}
	pagePut(b, pos+7, uint32(v), 15) //nolint:gosec // G115: length < maxCode*8.
	return pos + 22
}

func (w *pageWriter) restart(code []byte) error {
	s := &w.keys
	if w.layout.count > pageBlock {
		x := &w.index
		if x.n == len(x.buf) {
			if err := x.flush(); err != nil {
				return err
			}
		}
		binary.BigEndian.PutUint32(x.buf[x.n:], pagePrefix(code))
		binary.BigEndian.PutUint32(x.buf[x.n+4:], uint32(s.off-w.origin+int64(s.n))) //nolint:gosec // G115: offset within measured page.
		x.n += 8
	}
	if len(code) >= 256 {
		s.buf[s.n] = 0
		binary.BigEndian.PutUint16(s.buf[s.n+1:], uint16(len(code))) //nolint:gosec // G115: maxCode fits uint16.
		s.n += 3
	} else {
		s.buf[s.n] = byte(len(code)) //nolint:gosec // G115: length below 256.
		s.n++
	}
	s.n += copy(s.buf[s.n:], code)
	w.prefix = pageInitialPrefix
	return nil
}

func (w *pageWriter) add(code []byte, mask uint64) error {
	if w.count >= w.layout.count || len(code) == 0 || len(code) > maxCode || code[len(code)-1] == 0 ||
		uint16(code[0]) != w.layout.id || bytes.Compare(w.prev, code) >= 0 || mask>>(8*w.layout.masks.width) != 0 {
		return errRolling
	}
	if err := w.writeMask(mask); err != nil {
		return err
	}
	s := &w.keys
	// Beside the code there must be room for a started byte, the extended
	// header, and pagePut's four-byte writes.
	if len(s.buf)-s.n < len(code)+24 {
		last := s.buf[s.n]
		if err := s.flush(); err != nil {
			return err
		}
		s.buf[0] = last
	}
	if w.count%pageBlock == 0 {
		if err := w.restart(code); err != nil {
			return err
		}
	} else {
		prefix := pageCommon(w.prev, code)
		tail := pageTail(code, prefix)
		delta := prefix - w.prefix + pageBias
		if delta < 0 || delta > 2*pageBias {
			delta = 2*pageBias + 1
		}
		b := s.buf[s.n:]
		pagePut(b, w.pos, uint32(delta<<6|min(tail, 63)), pageHead) //nolint:gosec // G115: packed unsigned header.
		w.pos += pageHead
		if delta == 2*pageBias+1 {
			w.pos = pagePutExtended(b, w.pos, prefix)
		}
		if tail >= 63 {
			w.pos = pagePutExtended(b, w.pos, tail)
		}
		for at := prefix + 1; tail > 1; {
			n := min(24, tail-1)
			pagePut(b, w.pos, pageQuery(code, at)>>(32-n), n)
			w.pos += n
			at += n
			tail -= n
		}
		w.prefix = prefix
		s.n += w.pos / 8
		w.pos &= 7
		if w.count%pageBlock == pageBlock-1 && w.pos != 0 {
			s.n++
			w.pos = 0
		}
	}
	w.count++
	w.prev = append(w.prev[:0], code...)
	return nil
}

func (w *pageWriter) flush() error {
	if w.count != w.layout.count {
		return errRolling
	}
	if w.pos != 0 {
		w.keys.n++
	}
	clear(w.keyBuf[w.keys.n : w.keys.n+pageGuard])
	w.keys.n += pageGuard
	for _, s := range []*pageStream{&w.masks, &w.index, &w.keys} {
		if err := s.flush(); err != nil {
			return err
		}
		if s.off != s.end {
			return errRolling
		}
	}
	return nil
}
