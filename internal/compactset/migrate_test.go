//go:build linux || darwin

package compactset

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Generated with 9ef93a8: BuildRolling with 64 owners, then Diff/Apply
// twice on owner 3 (a0 -> a1, z0/z1/z2 -> z1/z3 -> z2/z4), folding one
// slice each time. The first diff adds a 65,535-byte key; the second deletes it.
// Includes one oversized local name, a checkpoint and two pending journals.
func v4Fixture(t *testing.T, damage string) (RollingOptions, RollingManifest) {
	t.Helper()
	f, err := os.Open("testdata/v4.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	dir := t.TempDir()
	r := tar.NewReader(z)
	var checkpoint struct{ Rolling RollingManifest }
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Name == "manifest.json" {
			if err := json.NewDecoder(r).Decode(&checkpoint); err != nil {
				t.Fatal(err)
			}
		} else if IsV4Artifact(h.Name) {
			data, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if damage != "" && strings.HasPrefix(h.Name, damage) {
				data[len(data)-1] ^= 1
				damage = ""
			}
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(h.Name)), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return RollingOptions{Dir: dir, Owners: checkpoint.Rolling.Owners}, checkpoint.Rolling
}

func TestMigrateV4RejectsDamageToCount(t *testing.T) {
	opt, old := v4Fixture(t, "")
	// Matching the count after skipping the oversized name isn't enough.
	old.Count--
	if _, err := MigrateV4(t.Context(), opt, 8<<20, old); err == nil || !strings.Contains(err.Error(), "manifest count") {
		t.Fatalf("damaged v4 count: %v", err)
	}
}

func TestMigrateV4(t *testing.T) {
	opt, old := v4Fixture(t, "")
	// A refused write must leave the entire old generation available for retry.
	opt.AdmitWrite = func(uint64, uint64) error { return syscall.ENOSPC }
	if _, err := MigrateV4(t.Context(), opt, 8<<20, old); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("disk refusal: %v", err)
	}
	opt.AdmitWrite = nil
	m, err := MigrateV4(t.Context(), opt, 8<<20, old)
	if err != nil {
		t.Fatal(err)
	}
	r, err := OpenRolling(t.Context(), opt, m)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	want := map[string]uint64{
		"added.example.": 1, "removed.example.": 2 | 8, "local.example.": 4,
		"high.example.": 1 << 63, "z1.example.": 1 << 63,
		"a1.example.": 8, "z2.example.": 8, "z4.example.": 8,
	}
	if m.Count != len(want) {
		t.Errorf("got %d live names, want %d", m.Count, len(want))
	}
	for name, mask := range want {
		if got := r.OwnerMask([]byte(name)); got != mask {
			t.Errorf("%s: got mask %x, want %x", name, got, mask)
		}
	}
}

func TestMigrateV4RejectsDamage(t *testing.T) {
	for _, prefix := range []string{v4Catalog, v4SegmentPrefix, v4Part, v4Mask} {
		t.Run(prefix, func(t *testing.T) {
			opt, m := v4Fixture(t, prefix)
			if _, err := MigrateV4(t.Context(), opt, 8<<20, m); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
				t.Fatalf("corrupt %s: %v", prefix, err)
			}
		})
	}
}
