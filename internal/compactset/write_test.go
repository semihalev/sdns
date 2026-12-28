package compactset

import (
	"io"
	"testing"
)

func TestInvalidPackedRuns(t *testing.T) {
	for _, data := range [][]byte{
		{0x11, 1},           // prefix without a previous code
		{0x01, 1, 0x21, 2},  // prefix longer than the previous code
		{0x01, 1, 0x10},     // empty tail
		{0x02, 1},           // short tail
		{0, 1, 2},           // short extended header
		{0, 0, 0, 16, 0},    // missing extended tail
		{0, 0, 0, 255, 255}, // oversized code
	} {
		store := rollingRunStore{data: map[string][]byte{"run": data}}
		it, err := store.open("run", 4096)
		if err != nil {
			t.Fatal(err)
		}
		for it.valid {
			it.advance()
		}
		if it.err == nil {
			t.Fatalf("accepted malformed run %x", data)
		}
	}
}

func TestTruncatedPackedRecord(t *testing.T) {
	for _, data := range [][]byte{{0}, {1}, {0, 0, 0, 16, 0}} {
		store := rollingRunStore{data: map[string][]byte{"run": data}}
		it, err := store.open("run", 4096)
		if err != nil {
			t.Fatal(err)
		}
		if it.err != io.ErrUnexpectedEOF {
			t.Fatalf("run %x: got %v, want unexpected EOF", data, it.err)
		}
	}
}
