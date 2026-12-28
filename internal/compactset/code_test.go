package compactset

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/bits"
	"strings"
	"testing"
)

func TestCodeModel(t *testing.T) {
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(modelData))); got != "461232530653b455f11ae4bc0741de38e4010bfceaef38f8b80cd11dc86c0928" {
		t.Fatalf("on-disk code model changed: %s", got)
	}
}

var awkwardNames = []string{
	".", "..", "...", "a", "a.", "a..", ".a.", "a..b.c.", ".a..b.c", "*", "*.", "*.example.", "example.", "_a._b.", "EXAMPLE.", "\xff.\x00\x80.", `a\.b.c.`, `a\\.b.c.`, `a\\\.b.c`, `\255.\000.`, strings.Repeat("\xff", MaxKey), strings.Repeat(".", MaxKey),
}

func TestNameCodes(t *testing.T) {
	seen := map[string]string{}
	var storage [2 * (maxCode + 5)]byte
	for _, key := range awkwardNames {
		name := []byte(key)
		code := appendCode(nil, name)
		if prev, ok := seen[string(code)]; ok {
			t.Fatalf("collision %q and %q", prev, key)
		}
		seen[string(code)] = key
		if out, ok := appendName(nil, code); !ok || !bytes.Equal(out, name) {
			t.Fatalf("round trip %q: %q", key, out)
		}
		suffixes := map[string]bool{key: true}
		escaped := false
		for i, c := range name {
			if c == '.' && !escaped && i+1 < len(name) {
				suffixes[key[i+1:]] = true
			}
			escaped = c == '\\' && !escaped
		}
		q := newQueryCodes(name, storage[:])
		for {
			suffix, exact, wild, ok := q.next()
			if !ok {
				break
			}
			if !suffixes[string(suffix)] || !bytes.Equal(exact, appendCode(nil, suffix)) || !bytes.Equal(wild, appendCode(nil, append([]byte("*."), suffix...))) {
				t.Fatalf("%q: bad suffix %q exact %x wildcard %x", name, suffix, exact, wild)
			}
			if len(suffix)+2 <= MaxKey && !isWildcard(wild) {
				t.Fatalf("%q: wildcard for suffix %q not recognised", key, suffix)
			}
			delete(suffixes, string(suffix))
			n := len(exact)*8 - 1 - bits.TrailingZeros8(exact[len(exact)-1])
			for j := range n {
				if (exact[j/8]^code[j/8])&(128>>(j%8)) != 0 {
					t.Fatalf("%q: %q not a prefix at bit %d", key, suffix, j)
				}
			}
		}
		if len(suffixes) > 0 {
			t.Fatalf("%q: missing suffixes %v", key, suffixes)
		}
	}
}

func TestQueryRejectsNewline(t *testing.T) {
	// Leading newline would alias the missing-final-dot marker. A newline
	// in a later label must also reject the query before yielding a parent.
	for _, name := range []string{"\nexample.", "bad\nlabel.example."} {
		var storage [512]byte
		q := newQueryCodes([]byte(name), storage[:])
		if suffix, _, _, ok := q.next(); ok {
			t.Fatalf("invalid query %q yielded suffix %q", name, suffix)
		}
	}
}

func TestInvalidNameCodes(t *testing.T) {
	// Replace an escaped literal by a character with its own symbol.
	w := codeBits{ctx: startCtx}
	m := nameModel()
	h := m.rows[m.index[startCtx]].enc[escapeSym]
	b := w.put(nil, uint32(h>>4), uint(h&15))
	truncated := w.finish(append([]byte(nil), b...))
	b = w.put(b, 'a', 8)
	for _, code := range [][]byte{
		nil, {0}, {128, 0}, truncated, w.finish(b),
		appendCode(nil, []byte("a\nb.")), // marker outside start context
		appendCode(nil, []byte("\n.")),   // marker without a name
		appendCode(nil, []byte(".\n.")),  // undotted name ending in a dot
		appendCode(nil, bytes.Repeat([]byte("a"), MaxKey+1)),
		appendCode(nil, bytes.Repeat([]byte("."), MaxKey+1)),
	} {
		if out, ok := appendName(nil, code); ok {
			t.Fatalf("accepted invalid %x as %q", code, out)
		}
	}
}

func FuzzNameCode(f *testing.F) {
	for _, name := range awkwardNames {
		f.Add([]byte(name))
		f.Add(appendCode(nil, []byte(name)))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 0 && len(b) <= MaxKey && !bytes.Contains(b, []byte("\n")) {
			code := appendCode([]byte{9}, b)
			out, ok := appendName([]byte{7}, code[1:])
			if !ok || code[0] != 9 || out[0] != 7 || !bytes.Equal(out[1:], b) {
				t.Fatalf("%q encoded as %x, decoded as %q", b, code, out)
			}
		}
		if name, ok := appendName(nil, b); ok && (!bytes.Equal(appendCode(nil, name), b) || bytes.IndexByte(name, '\n') >= 0 || len(name) > MaxKey) {
			t.Fatalf("noncanonical %x decoded as %q", b, name)
		}
	})
}

func BenchmarkNameCode(b *testing.B) {
	name := []byte("ads.tracker1.example.com.")
	code := appendCode(nil, name)
	b.Run("encode", func(b *testing.B) {
		var buf [maxCode]byte
		for b.Loop() {
			appendCode(buf[:0], name)
		}
	})
	b.Run("decode", func(b *testing.B) {
		var buf [MaxKey]byte
		for b.Loop() {
			appendName(buf[:0], code)
		}
	})
	b.Run("suffixes", func(b *testing.B) {
		for b.Loop() {
			var storage [512]byte
			q := newQueryCodes(name, storage[:])
			for {
				if _, _, _, ok := q.next(); !ok {
					break
				}
			}
		}
	})
}
