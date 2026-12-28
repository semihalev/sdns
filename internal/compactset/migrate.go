package compactset

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"path/filepath"
	"slices"

	"github.com/cespare/xxhash/v2"
)

const (
	v4Catalog       = "rolling-catalog-"
	v4SegmentPrefix = "rolling-segment-"
	v4Part          = "rolling-part-"
	v4Mask          = "rolling-mask-"
	v4Entry         = 46
	// MaxV4Key bounds both old partitions and journals retained across migration.
	MaxV4Key = 65535
)

// IsV4Artifact identifies old files for cleanup after the manifest switch.
func IsV4Artifact(name string) bool {
	return rollingArtifactName(name, v4Catalog, ".bin", false) ||
		rollingArtifactName(name, v4SegmentPrefix, ".bin", false) ||
		rollingArtifactName(name, v4Part, ".psn", true) ||
		rollingArtifactName(name, v4Mask, ".bin", true)
}

// CheckV4Layout checks the old partition range before taking the store lock.
func CheckV4Layout(m RollingManifest) error {
	if m.Version != 4 {
		return errRolling
	}
	return m.checkLayout(1 << 16)
}

// V4Files lists the files needed to retry a migration. Never return a
// partial set: one unreadable catalog could hide many live partitions.
func V4Files(ctx context.Context, dir string, m RollingManifest) (map[string]bool, error) {
	if err := CheckV4Layout(m); err != nil {
		return nil, err
	}
	files := make(map[string]bool)
	for _, seg := range m.Segments {
		if !rollingArtifactName(seg.Name, v4SegmentPrefix, ".bin", false) {
			return nil, errRolling
		}
		files[seg.Name] = true
	}
	for _, slice := range m.Slices {
		files[slice.Catalog.Name] = true
	}
	err := walkV4Catalogs(ctx, dir, m, func(_ uint32, base []byte, _ uint64) error {
		if base != nil {
			part, mask := v4PartitionFiles(base)
			files[part], files[mask] = true, true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

func v4PartitionFiles(base []byte) (string, string) {
	name := fmt.Sprintf("%04x-%x", le.Uint16(base), base[6:22])
	return v4Part + name + ".psn", v4Mask + name + ".bin"
}

// MigrateV4 stages a new base without modifying the old generation. The caller
// publishes just the rolling portion of its checkpoint, keeping the same journal.
// The count difference is the number of live names too long for DNS queries.
func MigrateV4(ctx context.Context, opt RollingOptions, workspace int64, m RollingManifest) (RollingManifest, error) {
	if err := CheckV4Layout(m); err != nil {
		return RollingManifest{}, err
	}
	if !slices.Equal(m.Owners, opt.Owners) {
		return RollingManifest{}, errRolling
	}
	// BuildRolling consumes owners serially. The first pass discovers empty
	// owners (usually both API slots and operator-local) so they cost no rescan.
	var live uint64
	owners := make(map[string]func() (io.ReadCloser, error), len(m.Owners))
	for i, id := range m.Owners {
		owners[id] = func() (io.ReadCloser, error) {
			bit := uint64(1) << i
			if i != 0 && live&bit == 0 {
				return io.NopCloser(bytes.NewReader(nil)), nil
			}
			r, w := io.Pipe()
			done := make(chan struct{})
			scanCtx, cancel := context.WithCancel(ctx)
			go func() {
				defer close(done)
				out := bufio.NewWriter(w)
				s := v4Scan{dir: opt.Dir, owners: len(m.Owners), bit: bit, out: out}
				err := s.scan(scanCtx, m)
				if err == nil {
					live = s.live
					err = out.Flush()
				}
				_ = w.CloseWithError(err)
			}()
			return v4Reader{r, cancel, done}, nil
		}
	}
	return BuildRolling(ctx, opt, workspace, owners, &m)
}

type v4Reader struct {
	*io.PipeReader
	cancel context.CancelFunc
	done   <-chan struct{}
}

func (r v4Reader) Close() error {
	r.cancel()
	err := r.PipeReader.Close()
	<-r.done
	return err
}

type v4Segment struct {
	data, entries, filter []byte
	salt, blocks          uint32
	sequence              uint64
}

func (s *v4Segment) open(data []byte, ref rollingSegment) error {
	if len(data) < 30 || string(data[:8]) != "CMPRSEG2" {
		return errRolling
	}
	s.data, s.sequence = data, ref.Sequence
	n := le.Uint32(data[8:])
	s.blocks, s.salt = le.Uint32(data[12:]), le.Uint32(data[16:])
	if n > 1<<16 || s.blocks > rollingFilterBlocks(ref.Count) || (s.blocks == 0) != (ref.Count == 0) {
		return errRolling
	}
	start := 20 + (n+1)*10
	if uint64(start)+uint64(s.blocks)*8 > uint64(len(data)) {
		return errRolling
	}
	s.entries, s.filter = data[20:start], data[len(data)-int(s.blocks)*8:]
	last := s.entries[n*10:]
	if le.Uint32(s.entries[2:]) != start || le.Uint32(s.entries[6:]) != 0 ||
		le.Uint16(last) != 0 || int(le.Uint32(last[2:])) != len(data)-len(s.filter) || le.Uint32(last[6:]) != ref.Count {
		return errRolling
	}
	for i := range n {
		e := s.entries[i*10:]
		if (i+1 < n && le.Uint16(e) >= le.Uint16(e[10:])) || le.Uint32(e[2:]) >= le.Uint32(e[12:]) || le.Uint32(e[6:]) >= le.Uint32(e[16:]) {
			return errRolling
		}
	}
	return nil
}

// A run is one legacy front-coded partition. Validate even folded records:
// the old opener checked every block offset, key, owner mask and filter bit.
type v4Run struct {
	data, masks, key []byte
	pos              int
	id               uint16
	count, index     uint32
	mask             uint64
	segment          *v4Segment
}

func (r *v4Run) start(id uint16, data, masks []byte, count uint32, seg *v4Segment) error {
	header := 4 + 4*int((count-1)/16+1)
	if count == 0 || int64(header)+2*int64(count) > int64(len(data)) || le.Uint32(data) != count {
		return errRolling
	}
	r.id, r.data, r.masks, r.count, r.segment = id, data, masks, count, seg
	r.key, r.index, r.pos = r.key[:0], 0, header
	return nil
}

func (r *v4Run) advance(s *v4Scan) error {
	if r.index == r.count {
		r.key = r.key[:0]
		if r.pos != len(r.data) {
			return errRolling
		}
		return nil
	}
	data := r.data[r.pos:]
	prefix, a := binary.Uvarint(data)
	if a <= 0 || prefix > uint64(len(r.key)) || a > 1 && data[a-1] == 0 {
		return errRolling
	}
	suffix, b := binary.Uvarint(data[a:])
	if b <= 0 || suffix == 0 || suffix > MaxV4Key-prefix || suffix > uint64(len(data[a+b:])) || b > 1 && data[a+b-1] == 0 {
		return errRolling
	}
	if r.index%16 == 0 && (prefix != 0 || int(le.Uint32(r.data[4+4*(r.index/16):])) != r.pos) {
		return errRolling
	}
	tail := data[a+b:][:suffix]
	if bytes.IndexByte(tail, '\n') >= 0 || bytes.Compare(r.key[prefix:], tail) >= 0 {
		return errRolling
	}
	// Long local names may have been deleted. Decode them before applying
	// the new size limit; reserve the extra byte used for LF framing.
	r.key = slices.Grow(r.key[:prefix], len(tail)+1)
	r.key = append(r.key, tail...)
	id := uint16(r.key[0]) << 8
	if len(r.key) > 1 {
		id |= uint16(r.key[1])
	}
	r.mask = 0
	for i, v := range r.masks[:s.width] {
		r.mask |= uint64(v) << (8 * i)
	}
	if r.id != id || r.mask>>s.owners != 0 {
		return errRolling
	}
	if seg := r.segment; seg != nil {
		h := xxhash.Sum64(r.key)
		off := rollingFilterOffset(uint32(h>>32), seg.salt, seg.blocks)
		if le.Uint64(seg.filter[off:])&rollingFilterBits(h) != rollingFilterBits(h) {
			return errRolling
		}
	} else {
		if r.mask == 0 {
			return errRolling
		}
		_, _ = s.digest.Write(append(r.key, '\n'))
	}
	r.pos += a + b + len(tail)
	r.index++
	r.masks = r.masks[s.width:]
	return nil
}

type v4Scan struct {
	dir           string
	out           *bufio.Writer
	bit, live     uint64
	count         int64
	owners, width int
	digest        xxhash.Digest
	runs          [rollingSlices]v4Run
	segments      []v4Segment
}

func (s *v4Scan) scan(ctx context.Context, m RollingManifest) error {
	// Masks used the smallest of 1, 2, 4 or 8 bytes that fit all owners.
	s.width = 1 << max(0, bits.Len(uint(s.owners-1))-3)
	s.segments = make([]v4Segment, len(m.Segments))
	for i, seg := range m.Segments {
		data, err := rollingMapReference(ctx, s.dir, v4SegmentPrefix, seg.rollingFile)
		if err != nil {
			return err
		}
		defer unmapFile(data)
		if err := s.segments[i].open(data, seg); err != nil {
			return fmt.Errorf("rolling segment %s: %w", seg.Name, err)
		}
	}
	if err := walkV4Catalogs(ctx, s.dir, m, func(id uint32, base []byte, folded uint64) error {
		return s.catalogEntry(ctx, id, base, folded)
	}); err != nil {
		return err
	}
	if s.count != int64(m.Count) {
		return fmt.Errorf("%w: manifest count %d, found %d", errRolling, m.Count, s.count)
	}
	return nil
}

func walkV4Catalogs(ctx context.Context, dir string, m RollingManifest, visit func(uint32, []byte, uint64) error) error {
	for _, slice := range m.Slices {
		data, err := rollingMapReference(ctx, dir, v4Catalog, slice.Catalog)
		if err != nil {
			return err
		}
		err = walkV4Catalog(slice, data, visit)
		_ = unmapFile(data)
		if err != nil {
			return fmt.Errorf("rolling catalog %s: %w", slice.Catalog.Name, err)
		}
	}
	return nil
}

func walkV4Catalog(slice rollingSlice, data []byte, visit func(uint32, []byte, uint64) error) error {
	if len(data) < 20 || string(data[:8]) != "CMPRCAT4" || le.Uint32(data[12:]) != slice.Start || le.Uint32(data[16:]) != slice.End ||
		uint64(len(data)) != 20+uint64(le.Uint32(data[8:]))*v4Entry {
		return errRolling
	}
	entries := data[20:]
	for id := slice.Start; id < slice.End; id++ {
		var base []byte
		if len(entries) != 0 && uint32(le.Uint16(entries)) == id {
			base, entries = entries[:v4Entry], entries[v4Entry:]
		}
		if err := visit(id, base, slice.FoldedThrough); err != nil {
			return err
		}
	}
	if len(entries) != 0 {
		return errRolling
	}
	return nil
}

func (s *v4Scan) catalogEntry(ctx context.Context, id uint32, base []byte, folded uint64) error {
	n := 1
	for i := range s.segments {
		seg := &s.segments[i]
		e := seg.entries
		if len(e) == 10 || uint32(le.Uint16(e)) != id {
			continue
		}
		seg.entries = e[10:]
		run := seg.data[le.Uint32(e[2:]):le.Uint32(e[12:])]
		count := le.Uint32(e[16:]) - le.Uint32(e[6:])
		if int64(count)*int64(s.width) > int64(len(run)) {
			return errRolling
		}
		end := len(run) - int(count)*s.width
		if err := s.runs[n].start(le.Uint16(e), run[:end], run[end:], count, seg); err != nil {
			return err
		}
		n++
	}
	if base != nil || n > 1 {
		return s.partition(ctx, base, n, folded)
	}
	return nil
}

func (s *v4Scan) partition(ctx context.Context, base []byte, n int, folded uint64) error {
	runs := s.runs[1:n]
	if base != nil {
		id, count := le.Uint16(base), le.Uint32(base[2:])
		part, mask := v4PartitionFiles(base)
		data, err := rollingMapFile(ctx, filepath.Join(s.dir, part), 4, le.Uint64(base[30:]))
		if err != nil {
			return err
		}
		defer unmapFile(data)
		masks, err := rollingMapFile(ctx, filepath.Join(s.dir, mask), 1, le.Uint64(base[38:]))
		if err != nil {
			return err
		}
		defer unmapFile(masks)
		if int64(len(masks)) != int64(count)*int64(s.width) {
			return errRolling
		}
		runs = s.runs[:n]
		if err := runs[0].start(id, data, masks, count, nil); err != nil {
			return err
		}
		s.digest.Reset()
	}
	for i := range runs {
		if err := runs[i].advance(s); err != nil {
			return err
		}
	}
	for step := 0; ; step++ {
		if step&1023 == 0 && ctx.Err() != nil {
			return context.Cause(ctx)
		}
		var key []byte
		var mask uint64
		var owner int
		// Base first, then segments in sequence order. The newest applicable
		// record replaces the entire mask, including a zero (deletion).
		for i := range runs {
			r := &runs[i]
			if len(r.key) == 0 {
				continue
			}
			if key == nil || bytes.Compare(r.key, key) < 0 {
				key, mask, owner = r.key, 0, i
			}
			if bytes.Equal(key, r.key) && (r.segment == nil || r.segment.sequence > folded) {
				mask = r.mask
			}
		}
		if key == nil {
			break
		}
		if mask != 0 {
			// Count even unmatchable names when verifying the old manifest.
			s.count++
		}
		if mask != 0 && len(key) <= MaxKey {
			s.live |= mask
			if mask&s.bit != 0 {
				if _, err := s.out.Write(append(key, '\n')); err != nil {
					return err
				}
			}
		}
		// Advancing the first matching cursor overwrites key. Stop there.
		for i := len(runs) - 1; i >= owner; i-- {
			if bytes.Equal(runs[i].key, key) {
				if err := runs[i].advance(s); err != nil {
					return err
				}
			}
		}
	}
	if base != nil && s.digest.Sum64() != le.Uint64(base[22:]) {
		return fmt.Errorf("%w: key digest mismatch for partition %04x", errRolling, le.Uint16(base))
	}
	return nil
}
