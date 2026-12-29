package compactset

import (
	"io"
	"testing"
)

func TestInvalidPackedRuns(t *testing.T) {
	for _, tc := range []struct {
		data []byte
		want error
	}{
		{[]byte{0x11, 1}, errRolling},                 // prefix without a previous code
		{[]byte{0x01, 1, 0x21, 2}, errRolling},        // prefix longer than the previous code
		{[]byte{0x01, 1, 0x10}, errRolling},           // empty tail
		{[]byte{0, 0, 0, 255, 255}, errRolling},       // oversized code
		{[]byte{1}, io.ErrUnexpectedEOF},              // missing tail
		{[]byte{0x02, 1}, io.ErrUnexpectedEOF},        // short tail
		{[]byte{0}, io.ErrUnexpectedEOF},              // missing extended header
		{[]byte{0, 1, 2}, io.ErrUnexpectedEOF},        // short extended header
		{[]byte{0, 0, 0, 16, 0}, io.ErrUnexpectedEOF}, // missing extended tail
	} {
		store := rollingRunStore{data: map[string][]byte{"run": tc.data}}
		it, err := store.open("run", 4096)
		if err != nil {
			t.Fatal(err)
		}
		for it.valid {
			it.advance()
		}
		if it.err != tc.want {
			t.Errorf("run %x: got %v, want %v", tc.data, it.err, tc.want)
		}
	}
}
