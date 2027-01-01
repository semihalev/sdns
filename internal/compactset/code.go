package compactset

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"math/bits"
	"slices"
	"sync"
)

// MaxKey covers a DNS name even in escaped presentation form.
const MaxKey = 1024

const (
	alphabet  = "abcdefghijklmnopqrstuvwxyz0123456789-_*."
	escapeSym = len(alphabet)
	dotSym    = escapeSym - 1
	nsyms     = escapeSym + 1
	tldBase   = nsyms * nsyms
	startCtx  = tldBase + nsyms
	maxCode   = (20*(MaxKey+1) + 8) / 8 // up to 12 Huffman bits + literal, marker and terminator
)

var symbol = func() (s [256]int) {
	for i := range s {
		s[i] = escapeSym
	}
	for i := range alphabet {
		s[alphabet[i]] = i
	}
	return
}()

type codeRow struct {
	enc   [nsyms]uint16
	tree  [nsyms - 1][2]byte
	first [64]byte
}

type codeModel struct {
	index [startCtx + 1]uint16
	next  [startCtx + 1]uint16
	rows  [512]codeRow
}

// Format v5. See gen_model.go for training and input snapshots.
//
//go:embed code_model.bin
var modelData string

var nameModel = sync.OnceValue(func() *codeModel {
	m := new(codeModel)
	for i := range m.index {
		m.index[i] = binary.LittleEndian.Uint16([]byte(modelData[2*i : 2*i+2]))
		m.next[i] = uint16(i % nsyms * nsyms)
		if i >= tldBase {
			m.next[i] = uint16(tldBase)
		}
	}
	data := modelData[2*len(m.index):]
	for i := range m.rows {
		var widths [nsyms]byte
		for j := range widths {
			k := i*nsyms + j
			widths[j] = data[k/2] >> (4 * (k % 2)) & 15
		}
		m.rows[i].init(widths)
	}
	return m
})

// Canonical Huffman codes. Each encode entry holds the code above a
// four-bit width. Decode six bits at a time, then walk the tree only for
// longer codes. The high bit distinguishes a leaf from a subtree index.
func (r *codeRow) init(widths [nsyms]byte) {
	var count, base [13]uint16
	for _, n := range widths {
		count[n]++
	}
	for n := 1; n <= 12; n++ {
		base[n] = (base[n-1] + count[n-1]) * 2
	}
	next := byte(1)
	for s, n := range widths {
		v := base[n]
		base[n]++
		r.enc[s] = v<<4 | uint16(n)
		var node byte
		for j := n - 1; j > 0; j-- {
			p := &r.tree[node][v>>j&1]
			if *p == 0 {
				*p = next
				next++
			}
			node = *p
		}
		r.tree[node][v&1] = 128 + byte(s)
	}
	for i := range r.first {
		var node byte
		for j := 5; j >= 0 && node < 128; j-- {
			node = r.tree[node][i>>j&1]
		}
		r.first[i] = node
	}
}

// follow returns the context for the symbol after s: the last two symbols,
// only the last one within the top-level domain, and always the same
// context after a dot. gen_model.go must match.
func (m *codeModel) follow(ctx, s int) int {
	if s == dotSym {
		return dotSym*nsyms + dotSym
	}
	return int(m.next[ctx]) + s
}

// Pending bits are left aligned. A snapshot can be terminated without
// consuming them, then extended with the next label.
type codeBits struct {
	v   uint32
	n   uint
	ctx int
}

func (w *codeBits) put(dst []byte, v uint32, n uint) []byte {
	w.n += n
	w.v |= v << (32 - w.n)
	for w.n >= 8 {
		dst = append(dst, byte(w.v>>24))
		w.v <<= 8
		w.n -= 8
	}
	return dst
}

func (w *codeBits) label(m *codeModel, dst, label []byte) []byte {
	ctx, v, n := w.ctx, w.v, w.n
	for _, c := range label {
		s := symbol[c]
		h := m.rows[m.index[ctx]].enc[s]
		n += uint(h & 15)
		v |= uint32(h>>4) << (32 - n)
		if s == escapeSym {
			n += 8
			v |= uint32(c) << (32 - n)
		}
		for n >= 8 {
			dst = append(dst, byte(v>>24))
			v <<= 8
			n -= 8
		}
		ctx = m.follow(ctx, s)
	}
	w.ctx, w.v, w.n = ctx, v, n
	return dst
}

func (w *codeBits) dot(m *codeModel, dst []byte) []byte {
	h := m.rows[m.index[w.ctx]].enc[dotSym]
	w.ctx = dotSym*nsyms + dotSym
	return w.put(dst, uint32(h>>4), uint(h&15))
}

func (w codeBits) finish(dst []byte) []byte { return append(dst, byte(w.v>>24)|128>>w.n) }

// Omit the final dot. Escaped newline is reserved for names without one.
func (w *codeBits) begin(m *codeModel, dst, name []byte) ([]byte, int) {
	*w = codeBits{ctx: startCtx}
	end := len(name)
	if name[end-1] == '.' {
		return dst, end - 1
	}
	return w.label(m, dst, []byte("\n")), end
}

func appendCode(dst, name []byte) []byte {
	m := nameModel()
	var w codeBits
	dst, end := w.begin(m, dst, name)
	for {
		i := bytes.LastIndexByte(name[:end], '.')
		dst = w.label(m, dst, name[i+1:end])
		if i < 0 {
			return w.finish(dst)
		}
		dst = w.dot(m, dst)
		end = i
	}
}

// Cache the bytes and pending bits after a TLD and its separator. Copy
// both label and output: the scanner and destination are reused.
type feedEncoder struct {
	m    *codeModel
	tlds [128]struct {
		label, code  [8]byte
		bits         codeBits
		size, length int
	}
}

func (e *feedEncoder) encode(dst, name []byte) []byte {
	end := len(name) - 1
	if name[end] != '.' {
		return appendCode(dst, name)
	}
	i := bytes.LastIndexByte(name[:end], '.')
	tld := name[i+1 : end]
	// Single labels and long TLDs use the general encoder.
	if i < 0 || len(tld) == 0 || len(tld) > 8 {
		return appendCode(dst, name)
	}
	m := e.m
	c := &e.tlds[(tld[0]*31+tld[len(tld)-1])&127]
	var w codeBits
	// Always compare the full label: collisions only cost a cache miss.
	if c.length == len(tld) && bytes.Equal(tld, c.label[:len(tld)]) {
		dst = append(dst, c.code[:c.size]...)
		w = c.bits
	} else {
		w.ctx = startCtx
		start := len(dst)
		dst = w.label(m, dst, tld)
		dst = w.dot(m, dst)
		if size := len(dst) - start; size <= len(c.code) {
			copy(c.label[:], tld)
			copy(c.code[:], dst[start:])
			c.bits, c.size, c.length = w, size, len(tld)
		}
	}
	for {
		end = i
		i = bytes.LastIndexByte(name[:end], '.')
		dst = w.pairLabel(m, dst, name[i+1:end])
		if i < 0 {
			return w.finish(dst)
		}
		dst = w.dot(m, dst)
	}
}

// Below the TLD, two ordinary symbols fully determine the next context.
// Their at most 24 bits fit together alongside up to 7 pending bits.
func (w *codeBits) pairLabel(m *codeModel, dst, label []byte) []byte {
	ctx, v, n := w.ctx, w.v, w.n
	prev := dotSym // every call starts immediately after a separator
	for len(label) >= 2 {
		a, b := symbol[label[0]], symbol[label[1]]
		if a == escapeSym || b == escapeSym {
			break
		}
		h := m.rows[m.index[ctx]].enc[a]
		k := m.rows[m.index[prev*nsyms+a]].enc[b]
		n += uint(h & 15)
		v |= uint32(h>>4) << (32 - n)
		n += uint(k & 15)
		v |= uint32(k>>4) << (32 - n)
		for n >= 8 {
			dst = append(dst, byte(v>>24))
			v <<= 8
			n -= 8
		}
		ctx = a*nsyms + b
		prev = b
		label = label[2:]
	}
	w.ctx, w.v, w.n = ctx, v, n
	if len(label) != 0 {
		return w.label(m, dst, label)
	}
	return dst
}

func appendName(dst, code []byte) ([]byte, bool) {
	if len(code) == 0 || len(code) > maxCode || code[len(code)-1] == 0 {
		return dst, false
	}
	end := len(code)*8 - 1 - bits.TrailingZeros8(code[len(code)-1])
	m := nameModel()
	out := dst
	label := len(out)
	ctx := startCtx
	dotted := true
	for p := 0; p < end; {
		r := &m.rows[m.index[ctx]]
		i := p >> 3
		v := uint16(code[i]) << 8
		if i+1 < len(code) {
			v |= uint16(code[i+1])
		}
		node := r.first[v<<(p&7)>>10]
		if node >= 128 {
			p += int(r.enc[node-128] & 15)
			if p > end {
				return dst, false
			}
		} else {
			p += 6
			for node < 128 {
				if p >= end {
					return dst, false
				}
				node = r.tree[node][code[p>>3]>>(7-(p&7))&1]
				p++
			}
		}
		s := int(node) - 128
		var c byte
		if s == escapeSym {
			if p+8 > end {
				return dst, false
			}
			c = code[p>>3]<<(p&7) | code[p>>3+1]>>(8-(p&7))
			p += 8
			if symbol[c] != escapeSym {
				return dst, false
			}
			if c == '\n' {
				if ctx != startCtx {
					return dst, false
				}
				dotted = false
				ctx = m.follow(ctx, s)
				continue
			}
		} else {
			c = alphabet[s]
		}
		if len(out)-len(dst) >= MaxKey {
			return dst, false
		}
		if c == '.' {
			if !dotted && len(out) == len(dst) {
				return dst, false
			}
			slices.Reverse(out[label:])
			label = len(out) + 1
		}
		out = append(out, c)
		ctx = m.follow(ctx, s)
	}
	slices.Reverse(out[label:])
	slices.Reverse(out[len(dst):])
	if dotted {
		if len(out)-len(dst) >= MaxKey {
			return dst, false
		}
		out = append(out, '.')
	}
	return out, len(out) > len(dst)
}

// isWildcard reports whether code holds a name that starts with "*.". A star
// after a dot always has the same code, so few other names need decoding.
func isWildcard(code []byte) bool {
	m := nameModel()
	star := m.rows[m.index[m.follow(startCtx, dotSym)]].enc[symbol['*']]
	var v uint32
	for _, c := range code[max(0, len(code)-3):] {
		v = v<<8 | uint32(c)
	}
	v >>= bits.TrailingZeros32(v) + 1
	if (v^uint32(star>>4))&(1<<(star&15)-1) != 0 {
		return false
	}
	var buf [MaxKey]byte
	name, ok := appendName(buf[:0], code)
	return ok && bytes.HasPrefix(name, []byte("*."))
}

// The caller supplies a smaller stack buffer for ordinary queries.
type queryCodes struct {
	name   []byte
	end, n int
	w      codeBits
	m      *codeModel
	buf    []byte
}

// Return by value: assigning name and storage through a pointer receiver
// makes both escape to the heap, even when the setter is inlined.
func newQueryCodes(name, storage []byte) queryCodes {
	q := queryCodes{name: name, buf: storage[:0]}
	if len(name) == 0 || len(name) > MaxKey || bytes.IndexByte(name, '\n') >= 0 {
		q.end = -1
		return q
	}
	q.m = nameModel()
	b, end := q.w.begin(q.m, q.buf[:0], name)
	q.end = end
	q.n = len(b)
	return q
}

func (q *queryCodes) next() (offset int, exact []byte) {
	if q.end < 0 {
		return 0, nil
	}
	b := q.buf[:q.n]
	for {
		i := bytes.LastIndexByte(q.name[:q.end], '.')
		if q.end < len(q.name)-1 {
			b = q.w.dot(q.m, b)
		}
		b = q.w.label(q.m, b, q.name[i+1:q.end])
		q.end = i
		// Escaped dots participate in the codec but aren't DNS boundaries.
		j := i
		for j > 0 && q.name[j-1] == '\\' {
			j--
		}
		if (i-j)%2 == 0 {
			break
		}
	}
	q.n = len(b)
	return q.end + 1, q.w.finish(b)
}

// Overwrite the exact terminator, leaving the prefix and pending bits
// intact for the next label.
func (q *queryCodes) wildcard() []byte {
	t := q.w
	b := t.label(q.m, q.buf[:q.n], []byte(".*"))
	return t.finish(b)
}
