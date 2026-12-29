package compactset

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/cespare/xxhash/v2"
)

type pageBytes []byte

func (b pageBytes) WriteAt(src []byte, off int64) (int, error) {
	n := copy(b[off:], src)
	if n != len(src) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

func buildTestPage(t testing.TB, records map[string]uint64) namePage {
	t.Helper()
	keys := slices.Sorted(maps.Keys(records))
	var m pageMeasure
	m.reset(uint16(keys[0][0]))
	for _, k := range keys {
		if err := m.add([]byte(k), records[k]); err != nil {
			t.Fatal(err)
		}
	}
	l := m.layout()
	b := pageBytes(bytes.Repeat([]byte{0xaa}, int(l.size)+2)) //nolint:gosec // G115: measured page fits int.
	var w pageWriter
	w.start(b, 1, l)
	h := xxhash.New()
	for _, k := range keys {
		pageHash(h, []byte(k), records[k])
		if err := w.add([]byte(k), records[k]); err != nil {
			t.Fatal(err)
		}
	}
	err := w.flush()
	if err != nil || b[0] != 0xaa || b[len(b)-1] != 0xaa {
		t.Fatalf("page bounds or flush: %v", err)
	}
	p := namePage{id: l.id, count: l.count, data: b[1 : len(b)-1]}
	if got, err := p.check(context.Background(), 64, nil); err != nil || got != h.Sum64() {
		t.Fatalf("check: %x, %v; want digest %x", got, err, h.Sum64())
	}
	p.accelerate()
	return p
}

func comparePage(t *testing.T, records map[string]uint64) {
	t.Helper()
	p := buildTestPage(t, records)
	var scan, seek pageCursor
	scan.start(&p)
	seek.rewind(&p)
	keys := slices.Sorted(maps.Keys(records))
	for i, k := range keys {
		if scan.index != i || string(scan.code) != k || p.find([]byte(k)) != i || p.mask(i) != records[k] {
			t.Fatalf("rank %d: scan %d, find %d, mask %x (want %x)", i, scan.index, p.find([]byte(k)), p.mask(i), records[k])
		}
		if i%73 == 0 && (!seek.seek([]byte(k)) || seek.index != i || string(seek.code) != k) {
			t.Fatalf("seek %d: got %d", i, seek.index)
		}
		probe := k + "\x00\x01"
		_, ok := records[probe]
		if (p.find([]byte(probe)) >= 0) != ok {
			t.Fatalf("wrong result for extension of key %d", i)
		}
		scan.advance()
	}
	if !scan.exhausted() {
		t.Fatal("extra records")
	}
	seek.rewind(&p)
	for i := 0; i < len(keys); i += 43 {
		// Trailing zero bytes are not valid keys, but do have an
		// unambiguous insertion point in the byte ordering.
		if seek.seek([]byte(keys[i]+"\x00")) || seek.index != i+1 {
			t.Fatalf("seek past %d: got %d", i, seek.index)
		}
	}
	seek.rewind(&p)
	for i := 0; i < len(keys); i += 51 {
		seek.advanceTo(i)
		if seek.index != i || string(seek.code) != keys[i] {
			t.Fatalf("advanceTo %d: got %d", i, seek.index)
		}
	}
}

func TestPage(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: deterministic test data.
	for _, n := range []int{1, 2, 3, 4, 5, 16, 17, 64} {
		records := map[string]uint64{"\x01": 1, "\x01\x00\x01": 1, "\x01\x00\x03": 1}
		for i := range 5000 {
			code := []byte{1}
			for range rng.IntN(80) {
				code = append(code, byte(rng.Uint32()&255))
			}
			code = append(code, 1)
			mask := uint64(1) << (i % n)
			if n == 64 {
				mask = rng.Uint64()
			}
			records[string(code)] = mask
		}
		comparePage(t, records)
	}
	comparePage(t, map[string]uint64{"\xff": 1})
	comparePage(t, map[string]uint64{strings.Repeat("a", 256): 1}) // first size that needs two length bytes
	long := make([]byte, maxCode)
	records := map[string]uint64{string([]byte{0, 1}): 1 << 63}
	for i := uint32(1); i < 200; i++ {
		binary.BigEndian.PutUint32(long[len(long)-4:], i)
		records[string(long)] = uint64(i)
	}
	comparePage(t, records)
	p := buildTestPage(t, records)
	if _, err := p.check(t.Context(), 63, nil); err == nil {
		t.Fatal("accepted unknown owner")
	}
	p.id++
	if _, err := p.check(t.Context(), 64, nil); err == nil {
		t.Fatal("accepted wrong partition")
	}
}

func pageSamples(t testing.TB) []namePage {
	ps := []namePage{buildTestPage(t, map[string]uint64{"\x00\x80": 1})}
	for _, n := range []int{3, 11, 16, 40} {
		records := make(map[string]uint64)
		for i := 1; i <= n; i++ {
			mask := uint64(i) << 32
			if n == 11 {
				mask = uint64(i%3 + 1)
			}
			records[string([]byte{42, byte(i)})] = mask
		}
		ps = append(ps, buildTestPage(t, records))
	}
	return ps
}

func exercisePage(t *testing.T, p namePage) {
	t.Helper()
	if _, err := p.check(t.Context(), 64, nil); err != nil {
		return
	}
	var c, seek pageCursor
	c.start(&p)
	seek.rewind(&p)
	for i := 0; !c.exhausted(); i++ {
		if i >= int(p.count) || p.find(c.code) != i || !seek.seek(c.code) || seek.index != i {
			t.Fatalf("invalid rank %d after successful validation", i)
		}
		_ = p.mask(i)
		c.advance()
	}
}

func TestPageCorruption(t *testing.T) {
	for _, p := range pageSamples(t) {
		for i := range p.data {
			cut := p
			cut.data = p.data[:i:i]
			if _, err := cut.check(t.Context(), 64, nil); err == nil {
				t.Fatalf("accepted truncation at byte %d/%d", i, len(p.data))
			}
			for bit := range 8 {
				p.data[i] ^= 1 << bit
				exercisePage(t, p)
				p.data[i] ^= 1 << bit
			}
		}
	}
}

func TestPageNames(t *testing.T) {
	groups := make(map[byte]map[string]uint64)
	shortest := make(map[byte]int)
	for _, name := range []string{"example.com.", "www.example.com.", "*.example.com.", "google.com.", "cloudflare.com.", "amazonaws.com.", "example.org.", "."} {
		key := appendCode(nil, []byte(name))
		if groups[key[0]] == nil {
			groups[key[0]] = make(map[string]uint64)
			shortest[key[0]] = maxCode
		}
		groups[key[0]][string(key)] = 1
		shortest[key[0]] = min(shortest[key[0]], len(key))
	}
	for id, records := range groups {
		comparePage(t, records)
		p := buildTestPage(t, records)
		if _, err := p.check(t.Context(), 1, nil); err != nil {
			t.Fatal(err)
		}
		if p.shortest != shortest[id] {
			t.Fatalf("shortest code has %d bytes, want %d", p.shortest, shortest[id])
		}
		wild := appendCode(nil, []byte("*.example.com."))
		if p.wildcards != (p.id == uint16(wild[0])) {
			t.Fatal("incorrect wildcard detection")
		}
	}
}

func FuzzNamePage(f *testing.F) {
	for _, p := range pageSamples(f) {
		f.Add(p.id, p.count, p.data)
	}
	f.Fuzz(func(t *testing.T, id uint16, count uint32, data []byte) {
		exercisePage(t, namePage{id: id, count: count, data: data})
	})
}
