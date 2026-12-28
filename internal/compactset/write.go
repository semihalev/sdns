package compactset

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"syscall"
	"unsafe"

	"github.com/cespare/xxhash/v2"
)

// rollingLayouts also counts the names read and those of them not live in base.
func rollingLayouts(read func(func([]byte, uint64) error) error, base *Rolling) (out []pageLayout, n, added int, err error) {
	var measure pageMeasure
	var id uint16
	err = read(func(key []byte, mask uint64) error {
		if n == math.MaxInt {
			return errRolling
		}
		if n == 0 || uint16(key[0]) != id {
			if n != 0 {
				out = append(out, measure.layout())
			}
			id = uint16(key[0])
			measure.reset(id)
		}
		n++
		var before uint64
		if base != nil {
			before = base.codeMask(key)
		}
		if before == 0 {
			added++
		}
		// Segment inputs are changes. Measure the replacement palette, not the
		// changed bits: different previous masks may produce different results.
		return measure.add(key, mask^before)
	})
	if n != 0 {
		out = append(out, measure.layout())
	}
	return out, n, added, err
}

type rollingBaseWriter struct {
	files    *rollingFiles
	output   pageWriter
	part     *os.File
	meta     rollingPartMeta
	hashBuf  []byte
	partHash xxhash.Digest
}

func (w *rollingBaseWriter) start(p pageLayout) (err error) {
	w.meta = rollingPartMeta{id: p.id, count: p.count, nonce: rollingNonce()}
	w.part, err = w.files.create(w.meta.partName(), p.size)
	if err != nil {
		return err
	}
	w.output.start(w.part, 0, p)
	w.partHash.Reset()
	return nil
}

func (w *rollingBaseWriter) add(code []byte, mask uint64) error {
	pageHash(&w.partHash, code, mask)
	return w.output.add(code, mask)
}

func (w *rollingBaseWriter) close() (err error) {
	if w.part != nil {
		err = w.part.Close()
		w.part = nil
	}
	return err
}

func (w *rollingBaseWriter) finish(ctx context.Context) (p rollingPartMeta, err error) {
	p = w.meta
	if err = w.output.flush(); err != nil {
		return p, err
	}
	p.keyDigest = w.partHash.Sum64()
	if w.hashBuf == nil {
		w.hashBuf = make([]byte, 32<<10)
	}
	w.partHash.Reset()
	// The offset writers have not changed the descriptor's read position.
	_, err = io.CopyBuffer(&w.partHash, rollingContextReader{ctx, w.part}, w.hashBuf)
	p.partitionDigest = w.partHash.Sum64()
	return p, errors.Join(err, w.close())
}

func (f *rollingFiles) catalog(start, end uint32, entries []rollingPartMeta) (ref rollingFile, err error) {
	name := fmt.Sprintf(rollingCatalogPrefix+"%x"+rollingBinarySuffix, rollingNonce())
	size := uint64(rollingCatalogHeader) + uint64(len(entries))*rollingCatalogEntryBytes
	file, err := f.create(name, size)
	if err != nil {
		return ref, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	h := xxhash.New()
	w := bufio.NewWriterSize(io.MultiWriter(file, h), int(min(size, 16<<10)))
	var buf [rollingCatalogEntryBytes]byte
	copy(buf[:], rollingCatalogMagic)
	le.PutUint32(buf[8:], uint32(len(entries))) //nolint:gosec // G115: at most 256 partitions.
	le.PutUint32(buf[12:], start)
	le.PutUint32(buf[16:], end)
	if _, err = w.Write(buf[:rollingCatalogHeader]); err != nil {
		return ref, err
	}
	for _, p := range entries {
		p.encode(buf[:])
		if _, err = w.Write(buf[:]); err != nil {
			return ref, err
		}
	}
	if err = w.Flush(); err != nil {
		return ref, err
	}
	return rollingReference(name, h.Sum64()), nil
}

func rollingBuildSlices(layouts []pageLayout) []rollingSlice {
	const n = rollingSlices
	var weights [rollingIDs + 1]uint64
	for _, p := range layouts {
		weights[int(p.id)+1] = p.size
	}
	for i := 1; i <= rollingIDs; i++ {
		weights[i] += weights[i-1]
	}
	out := make([]rollingSlice, n)
	start := 0
	for i := range n - 1 {
		low, high := start+1, rollingIDs-(n-i-1)
		end := (i + 1) * rollingIDs / n
		if total := weights[rollingIDs]; total != 0 {
			weight := total/uint64(n)*uint64(i+1) + (total%uint64(n))*uint64(i+1)/uint64(n)
			end = low + sort.Search(high-low+1, func(j int) bool { return weights[low+j] >= weight })
			if end > low && (end > high || weight-weights[end-1] < weights[end]-weight) {
				end--
			}
		}
		out[i] = rollingSlice{Start: uint32(start), End: uint32(end)} //nolint:gosec // G115: boundaries are within [0, rollingIDs].
		start = end
	}
	out[n-1] = rollingSlice{Start: uint32(start), End: rollingIDs}
	return out
}

const rollingInstallSortMemory = 8 << 20

// BuildRolling installs canonical, possibly unsorted LF-delimited owner streams.
// Sorted runs stay in memory if admitted, otherwise they go to scratch files.
// A small first load can append a segment instead of rebuilding the base.
// The new policy files are synced before returning the publishable manifest.
// The caller must create the store directory before building.
// Every build requires exclusive store ownership, serialized with sweeps.
// A full rebuild advances the predecessor's sequence and folds every slice through it.
func BuildRolling(ctx context.Context, opt RollingOptions, workspace int64, owners map[string]func() (io.ReadCloser, error), previous *RollingManifest) (m RollingManifest, err error) {
	var sequence uint64
	if previous != nil {
		if previous.Sequence == math.MaxUint64 {
			return m, fmt.Errorf("%w: rolling sequence exhausted", errRolling)
		}
		sequence = previous.Sequence + 1
	}
	if err := context.Cause(ctx); err != nil {
		return m, err
	}
	err = rollingOwners(opt.Owners)
	if err != nil {
		return m, err
	}
	if opt.Dir == "" || len(owners) != len(opt.Owners) {
		return m, errRolling
	}
	for _, id := range opt.Owners {
		if owners[id] == nil {
			return m, fmt.Errorf("%w: missing owner %q", errRolling, id)
		}
	}
	// On Linux the final syncfs also flushes ancestor entries on this device.
	if previous == nil && !rollingUsesSyncfs {
		if err = syncRollingParents(opt.Dir, rollingDevice, syncRollingParent); err != nil {
			return m, err
		}
	}
	budget := min(rollingInstallSortMemory, max(2*maxCode, rollingBudget(workspace)))
	runBuffer := 4 << 10
	if budget >= 1<<20 {
		runBuffer = 64 << 10
	}
	scratch, err := os.MkdirTemp(opt.Dir, rollingBuildPrefix)
	if err != nil {
		return m, err
	}
	files := rollingFiles{admitWrite: opt.AdmitWrite}
	store := rollingRunStore{admitRun: opt.AdmitRun, admitWrite: opt.AdmitWrite}
	defer func() {
		err = errors.Join(err, os.RemoveAll(scratch))
		if files.dir != nil {
			files.finish(&err)
		}
	}()
	type ownerRuns struct {
		owner, pass, count int
	}
	active := make([]ownerRuns, 0, len(opt.Owners))
	runName := func(owner, pass, run int) string {
		return filepath.Join(scratch, fmt.Sprintf("%d-%d-%d", owner, pass, run))
	}
	// Tighten the reader bound as nonempty streams are found. Keep opening
	// streams serially, and reduce the raw runs before opening the next one.
	var sorter rollingInstallSorter
	sortOwner := func(i int, body io.ReadCloser, openErr error) (int, error) {
		if openErr != nil {
			return 0, openErr
		}
		if body == nil {
			return 0, errRolling
		}
		runs, err := sorter.sortRuns(ctx, rollingScanner(body, 4<<10), func(run int) string {
			return runName(i, 0, run)
		}, budget, runBuffer, &store)
		return runs, errors.Join(err, body.Close())
	}
	reduceOwner := func(r *ownerRuns, keep int) error {
		if r.count <= keep {
			return nil
		}
		sorter.release()
		pass, count, _, err := store.reduceRuns(ctx, func(pass, run int) string {
			return runName(r.owner, r.pass+pass, run)
		}, r.count, keep, fanIn, 4<<10)
		if err == nil {
			r.pass, r.count = r.pass+pass, count
		}
		return err
	}
	var named uint64
	addOwner := func(i int, id string) error {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		body, openErr := owners[id]()
		runs, err := sortOwner(i, body, openErr)
		candidate := ownerRuns{owner: i, count: runs}
		if err == nil && opt.CheckOwner != nil {
			err = opt.CheckOwner(id, func(visit func([]byte) error) error {
				if err := reduceOwner(&candidate, fanIn); err != nil {
					return err
				}
				var readers [fanIn]*rollingKeyReader
				return rollingReadMerged(ctx, readers[:candidate.count], func(run int) (*rollingKeyReader, uint64, error) {
					it, err := store.open(runName(i, candidate.pass, run), 4<<10)
					return it, 0, err
				}, visitNames(visit))
			})
		}
		if err != nil && opt.RetryOwner != nil && ctx.Err() == nil {
			if retained := opt.RetryOwner(id, err); retained != nil {
				for run := range candidate.count {
					if e := store.remove(runName(i, candidate.pass, run)); e != nil {
						return errors.Join(e, retained.Close())
					}
				}
				runs, err = sortOwner(i, retained, nil)
				candidate.pass, candidate.count = 0, runs
			}
		}
		if err != nil {
			return err
		}
		if candidate.count == 0 {
			return nil
		}
		active = append(active, candidate)
		named |= 1 << i
		keep := min(fanIn, max(1, 2*fanIn/len(active)))
		for j := range active {
			if err := reduceOwner(&active[j], keep); err != nil {
				return err
			}
		}
		return nil
	}
	addOwners := func(mask uint64) error {
		for i, id := range opt.Owners {
			if mask&(1<<i) != 0 {
				if err := addOwner(i, id); err != nil {
					return err
				}
			}
		}
		return nil
	}
	first := opt.FirstSegment
	mask := ^uint64(0)
	if first != nil {
		mask = first.Owners
	}
	if err := addOwners(mask); err != nil {
		return m, err
	}
	prepare := func() func(func([]byte, uint64) error) error {
		sorter.release()
		pathCount := 0
		for _, r := range active {
			pathCount += r.count
		}
		type ownerRun struct {
			path string
			bit  uint64
		}
		paths := make([]ownerRun, 0, pathCount)
		for _, r := range active {
			for i := range r.count {
				paths = append(paths, ownerRun{runName(r.owner, r.pass, i), 1 << r.owner})
			}
		}
		// Reuse part of the sort budget for read-ahead across all runs.
		readBuffer := max(4<<10, min(runBuffer, int(budget)/4/max(1, pathCount)))
		readers := make([]*rollingKeyReader, len(paths))
		return func(visit func([]byte, uint64) error) error {
			return rollingReadMerged(ctx, readers, func(i int) (*rollingKeyReader, uint64, error) {
				run := paths[i]
				it, err := store.open(run.path, readBuffer)
				return it, run.bit, err
			}, visit)
		}
	}
	read := prepare()
	readFinal := func(visit func([]byte, uint64) error) error {
		err := read(visit)
		store.data = nil
		return err
	}
	// The read phase merges the sorted runs to size the output partitions.
	var base *Rolling
	if first != nil {
		base = first.Base
	}
	measure := func(base *Rolling) ([]pageLayout, int, error) {
		layouts, count, added, err := rollingLayouts(read, base)
		if err == nil && opt.CheckBuild != nil {
			err = opt.CheckBuild(named, count, added)
		}
		return layouts, count, err
	}
	layouts, count, err := measure(base)
	if err != nil {
		return m, err
	}
	if first != nil {
		if count <= first.MaxKeys {
			f := first.Base.BeginRefresh(workspace, opt.AdmitWrite)
			return f.applyMerged(ctx, layouts, count, readFinal, rollingSyncFiles)
		}
		before := len(active)
		if err := addOwners(^mask); err != nil {
			return m, err
		}
		if len(active) != before {
			read = prepare()
			layouts, count, err = measure(nil)
			if err != nil {
				return m, err
			}
		}
	}

	// Open before writing so Linux's syncfs can report intervening writeback errors.
	files.dir, err = os.Open(opt.Dir)
	if err != nil {
		return m, err
	}
	w := rollingBaseWriter{files: &files}
	defer w.close()
	entries := make([]rollingPartMeta, 0, len(layouts))
	finish := func() error {
		if w.part == nil {
			return nil
		}
		p, e := w.finish(ctx)
		if e == nil {
			entries = append(entries, p)
		}
		return e
	}
	err = readFinal(func(key []byte, mask uint64) error {
		if w.part == nil || uint16(key[0]) != w.meta.id {
			if e := finish(); e != nil {
				return e
			}
			if e := w.start(layouts[len(entries)]); e != nil {
				return e
			}
		}
		return w.add(key, mask)
	})
	if err != nil {
		return m, err
	}
	if err = finish(); err != nil {
		return m, err
	}
	ranges := rollingBuildSlices(layouts)
	for i := range ranges {
		if err := context.Cause(ctx); err != nil {
			return m, err
		}
		ranges[i].FoldedThrough = sequence
		n := sort.Search(len(entries), func(j int) bool { return uint32(entries[j].id) >= ranges[i].End })
		if ranges[i].Catalog, err = files.catalog(ranges[i].Start, ranges[i].End, entries[:n]); err != nil {
			return m, err
		}
		entries = entries[n:]
	}

	if err = files.sync(rollingSyncFiles); err != nil {
		return m, err
	}
	if err = context.Cause(ctx); err != nil {
		return m, err
	}
	m = RollingManifest{Version: rollingVersion, Owners: slices.Clone(opt.Owners), Slices: ranges, Sequence: sequence, Count: count}
	return m, nil
}

//nolint:gosec // G115: counts are bounded before encoding; segment offsets fit uint32, and salt deliberately wraps.
func (r *Rolling) writeSegment(ctx context.Context, files *rollingFiles, layouts []pageLayout, count int, read func(func([]byte, uint64) error) error, union *int, available int64) (out rollingSegment, err error) {
	if count < 0 || uint64(count) > math.MaxUint32 {
		return out, errRolling
	}
	blocks := rollingFilterBlocks(uint32(count))
	if blocks != 0 {
		// Share the budget with the retained owner diffs. One word is the
		// minimum even when those diffs have consumed all budget.
		blocks = uint32(min(int64(blocks), max(1, available/8)))
	}
	filterSize := uint64(blocks) * 8
	header := uint64(rollingSegmentHeader) + (uint64(len(layouts))+1)*rollingSegmentEntryBytes
	size := header + filterSize
	for _, p := range layouts {
		size += p.size
		if size > pageMaxSize {
			return out, errRolling
		}
	}
	name := fmt.Sprintf(rollingSegmentPrefix+"%x"+rollingBinarySuffix, rollingNonce())
	f, err := files.create(name, size)
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	salt := uint32(r.m.Sequence+1) * 0x9e3779b9
	w := bufio.NewWriterSize(f, 16<<10)
	var h [rollingSegmentHeader]byte
	copy(h[:], rollingSegmentMagic)
	le.PutUint32(h[8:], uint32(len(layouts)))
	le.PutUint32(h[12:], blocks)
	le.PutUint32(h[16:], salt)
	if _, err = w.Write(h[:]); err != nil {
		return out, err
	}
	off, index := header, uint32(0)
	var b [rollingSegmentEntryBytes]byte
	for _, p := range layouts {
		next := off + p.size
		le.PutUint16(b[:], p.id)
		le.PutUint32(b[2:], uint32(off))
		le.PutUint32(b[6:], index)
		if _, err = w.Write(b[:]); err != nil {
			return out, err
		}
		off, index = next, index+p.count
	}
	// The final directory entry ends the last run; consecutive offsets
	// and indexes describe each run's complete span and mask count.
	le.PutUint16(b[:], 0)
	le.PutUint32(b[2:], uint32(off))
	le.PutUint32(b[6:], index)
	if _, err = w.Write(b[:]); err != nil {
		return out, err
	}
	if err = w.Flush(); err != nil {
		return out, err
	}
	var output pageWriter
	var part int
	pos := header
	start := func(p pageLayout) {
		output.start(f, int64(pos), p)
		pos += p.size
	}
	if len(layouts) != 0 {
		start(layouts[0])
	}
	filter := make([]byte, int(filterSize))
	err = read(func(key []byte, bits uint64) error {
		if part >= len(layouts) {
			return errRolling
		}
		if uint16(key[0]) != layouts[part].id {
			if e := output.flush(); e != nil {
				return e
			}
			part++
			if part >= len(layouts) {
				return errRolling
			}
			start(layouts[part])
		}
		before := r.codeMask(key)
		after := before ^ bits
		if before == 0 {
			if *union == math.MaxInt {
				return errRolling
			}
			*union++
		}
		if after == 0 {
			*union--
		}
		h := xxhash.Sum64(key)
		o := rollingFilterOffset(uint32(h>>32), salt, blocks)
		le.PutUint64(filter[o:], le.Uint64(filter[o:])|rollingFilterBits(h))
		return output.add(key, after)
	})
	if err != nil {
		return out, err
	}
	if len(layouts) != 0 {
		if err = output.flush(); err != nil {
			return out, err
		}
	}
	if len(filter) != 0 {
		if _, err = f.WriteAt(filter, int64(off)); err != nil {
			return out, err
		}
	}
	var fileHash xxhash.Digest
	fileHash.Reset()
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return out, err
	}
	if _, err = io.CopyBuffer(&fileHash, rollingContextReader{ctx, f}, make([]byte, 32<<10)); err != nil {
		return out, err
	}
	sum := fileHash.Sum64()
	return rollingSegment{Sequence: r.m.Sequence + 1, Count: uint32(count), rollingFile: rollingReference(name, sum)}, nil
}

// Avoid file.WriteTo so the checksum observes cancellation between reads.
type rollingContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r rollingContextReader) Read(p []byte) (int, error) {
	if err := context.Cause(r.ctx); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// A rollingUpdate is a staged successor whose count was computed by applying
// the owner changes to the verified predecessor. It does not own the files
// or the predecessor, which must remain open until Open returns.
type rollingUpdate struct {
	store    *Rolling
	manifest RollingManifest
}

// Manifest returns a detached checkpoint for the caller to publish.
func (u rollingUpdate) Manifest() RollingManifest { return u.manifest.clone() }

// Open maps and validates the staged files. The count need not be reconstructed:
// the manifest is the private result of applying the changes, not caller input.
func (u rollingUpdate) Open(ctx context.Context) (*Rolling, error) {
	if u.store == nil || len(u.store.catalog) == 0 {
		return nil, errRolling
	}
	return openRolling(ctx, u.store.dir, u.store.m.Owners, u.manifest, u.store, true)
}

// Apply stages and syncs a successor without changing the current view.
func (f *RollingRefresh) Apply(ctx context.Context, changes []*RollingChange) (rollingUpdate, error) {
	m, err := f.apply(ctx, changes, rollingSyncFiles)
	if err != nil {
		return rollingUpdate{}, err
	}
	return rollingUpdate{store: f.store, manifest: m}, nil
}

func (f *RollingRefresh) apply(ctx context.Context, changes []*RollingChange, syncFiles func(*os.File, []string) error) (m RollingManifest, err error) {
	if err := context.Cause(ctx); err != nil {
		return m, err
	}
	r := f.store
	if len(r.catalog) == 0 || r.m.Sequence == math.MaxUint64 {
		return m, errRolling
	}
	var changed uint64
	for _, c := range changes {
		if c == nil || c.refresh != f || changed&(1<<c.owner) != 0 {
			return m, fmt.Errorf("%w: duplicate or stale owner diff", errRolling)
		}
		changed |= 1 << c.owner
	}
	readers := make([]*rollingKeyReader, len(changes))
	read := func(visit func([]byte, uint64) error) error {
		return rollingReadMerged(ctx, readers, func(i int) (*rollingKeyReader, uint64, error) {
			c := changes[i]
			it, err := c.reader()
			return it, 1 << c.owner, err
		}, visit)
	}
	layouts, n, _, err := rollingLayouts(read, r)
	if err != nil {
		return m, err
	}
	return f.applyMerged(ctx, layouts, n, read, syncFiles)
}

func (f *RollingRefresh) applyMerged(ctx context.Context, layouts []pageLayout, n int, read func(func([]byte, uint64) error) error, syncFiles func(*os.File, []string) error) (m RollingManifest, err error) {
	r := f.store

	dir, err := os.Open(r.dir)
	if err != nil {
		return m, err
	}
	files := rollingFiles{dir: dir, admitWrite: f.admitWrite}
	defer files.finish(&err)
	m = r.m
	m.Slices = slices.Clone(m.Slices)
	m.Segments = make([]rollingSegment, len(r.m.Segments)+1)
	copy(m.Segments, r.m.Segments)
	seg, err := r.writeSegment(ctx, &files, layouts, n, read, &m.Count, f.budget-f.retained)
	if err != nil {
		return m, err
	}
	m.Sequence, m.Segments[len(m.Segments)-1] = seg.Sequence, seg

	// This mapping is for folding. If the segment survives, rollingUpdate.Open
	// validates it at its final pathname before publication.
	data, err := rollingMapReference(ctx, r.dir, rollingSegmentPrefix, seg.rollingFile)
	if err != nil {
		return m, err
	}
	defer unmapFile(data)
	pending := rollingSegmentMap{data: data}
	if err = pending.validate(ctx, seg.Count, len(m.Owners)); err != nil {
		return m, err
	}
	segments := make([]rollingSegmentMap, len(r.segments)+1)
	copy(segments, r.segments)
	segments[len(r.segments)] = pending
	next := Rolling{m: m, base: r.base, segments: segments}
	if err = next.index(ctx); err != nil {
		return m, err
	}
	var perSlice [rollingSlices]int64
	var pendingEntries int64
	for _, p := range next.parts {
		if p.start == p.end {
			continue
		}
		idx := next.sliceFor(p.id)
		for _, o := range next.overlay[p.start:p.end] {
			count := int64(next.segments[o.segment].count(int(o.run)))
			perSlice[idx] += count
			pendingEntries += count
		}
	}

	// Reserve one quarter of the refresh budget at an estimated eight
	// bytes per pending operation. Drain sequentially, never skip slices.
	limit, remaining := f.budget/32, pendingEntries-perSlice[m.Cursor]
	fold := 1
	for fold < len(m.Slices) && remaining > limit {
		remaining -= perSlice[(m.Cursor+fold)%len(m.Slices)]
		fold++
	}
	if err = r.foldPartitions(ctx, &next, &files, fold, &perSlice); err != nil {
		return m, err
	}
	m.Cursor = (m.Cursor + fold) % len(m.Slices)
	through := m.Sequence
	for _, s := range m.Slices {
		through = min(through, s.FoldedThrough)
	}
	drop := sort.Search(len(m.Segments), func(i int) bool { return m.Segments[i].Sequence > through })
	clear(m.Segments[:drop])
	m.Segments = m.Segments[drop:]
	if drop == len(segments) {
		if err = os.Remove(filepath.Join(r.dir, seg.Name)); err != nil {
			return m, err
		}
		files.names = slices.Delete(files.names, 0, 1) // The segment was staged first.
	}

	if err = context.Cause(ctx); err != nil {
		return m, err
	}

	if err = files.sync(syncFiles); err != nil {
		return m, err
	}
	if err = context.Cause(ctx); err != nil {
		return m, err
	}
	return m, nil
}

func (r *Rolling) foldPartitions(ctx context.Context, next *Rolling, files *rollingFiles, fold int, perSlice *[rollingSlices]int64) error {
	w := rollingBaseWriter{files: files}
	defer w.close()
	var entries []rollingPartMeta
	for i := range fold {
		idx := (next.m.Cursor + i) % len(next.m.Slices)
		s := &next.m.Slices[idx]
		s.FoldedThrough = next.m.Sequence
		if perSlice[idx] == 0 {
			continue
		}
		start := sort.Search(len(next.parts), func(j int) bool { return uint32(next.parts[j].id) >= s.Start })
		end := start + sort.Search(len(next.parts)-start, func(j int) bool { return uint32(next.parts[start+j].id) >= s.End })
		var updated bool
		var err error
		entries, updated, err = r.foldSlice(ctx, next, next.parts[start:end], r.catalog[idx], &w, entries[:0])
		if err != nil {
			return err
		}
		if updated {
			if s.Catalog, err = files.catalog(s.Start, s.End, entries); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *Rolling) foldSlice(ctx context.Context, next *Rolling, parts []rollingLookup, catalog rollingCatalogMap, w *rollingBaseWriter, entries []rollingPartMeta) ([]rollingPartMeta, bool, error) {
	updated := false
	var merge rollingPartMerge
	var base rollingPartCursor
	var measure pageMeasure
	for _, p := range parts {
		if err := context.Cause(ctx); err != nil {
			return nil, false, err
		}
		if p.start == p.end {
			if p.base >= 0 {
				entries = append(entries, catalog.entry(int(p.base)-catalog.first))
			}
			continue
		}
		next.mergePart(&merge, p)
		measure.reset(p.id)
		same := p.base >= 0
		if same {
			base.rewind(r.base[p.base])
			base.advance()
		}
		for n, v := 0, merge.next(); v != nil; n, v = n+1, merge.next() {
			if n&1023 == 0 && ctx.Err() != nil {
				return nil, false, context.Cause(ctx)
			}
			mask := v.run.part.mask(v.index)
			if mask == 0 {
				continue
			}
			if same {
				same = !base.exhausted() && bytes.Equal(base.code, v.code) && base.run.part.mask(base.index) == mask
				if same {
					base.advance()
				}
			}
			if err := measure.add(v.code, mask); err != nil {
				return nil, false, err
			}
		}
		if same && base.exhausted() {
			entries = append(entries, catalog.entry(int(p.base)-catalog.first))
			continue
		}
		layout := measure.layout()
		if layout.count == 0 {
			updated = updated || p.base >= 0
			continue
		}
		if err := w.start(layout); err != nil {
			return nil, false, err
		}
		next.mergePart(&merge, p)
		for n, v := 0, merge.next(); v != nil; n, v = n+1, merge.next() {
			if n&1023 == 0 && ctx.Err() != nil {
				return nil, false, context.Cause(ctx)
			}
			if mask := v.run.part.mask(v.index); mask != 0 {
				if err := w.add(v.code, mask); err != nil {
					return nil, false, err
				}
			}
		}
		out, err := w.finish(ctx)
		if err != nil {
			return nil, false, err
		}
		entries = append(entries, out)
		updated = true
	}
	return entries, updated, nil
}

func rollingBudget(workspace int64) int64 {
	return min(max(0, workspace), int64(^uint32(0)))
}

func rollingNonce() (n [16]byte) {
	_, _ = rand.Read(n[:])
	return n
}

type rollingFiles struct {
	dir        *os.File
	names      []string
	admitWrite func(oldSize, newSize uint64) error
}

func (f *rollingFiles) create(name string, size uint64) (*os.File, error) {
	if f.admitWrite != nil {
		if err := f.admitWrite(0, size); err != nil {
			return nil, err
		}
	}
	out, err := os.OpenFile(filepath.Join(f.dir.Name(), name), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600) //nolint:gosec // G304: generated basename in the store directory.
	if err == nil {
		f.names = append(f.names, name)
	}
	return out, err
}

func (f *rollingFiles) finish(err *error) {
	if closeErr := f.dir.Close(); closeErr != nil {
		*err = errors.Join(*err, closeErr)
	}
	if *err == nil {
		return
	}
	for _, name := range f.names {
		_ = os.Remove(filepath.Join(f.dir.Name(), name))
	}
}

func (f *rollingFiles) sync(syncFiles func(*os.File, []string) error) error {
	if err := syncFiles(f.dir, f.names); err != nil {
		return fmt.Errorf("sync rolling data: %w", err)
	}
	if rollingUsesSyncfs {
		return nil
	}
	return f.dir.Sync()
}

func syncRollingParents(dir string, device func(string) (uint64, error), syncDir func(string) error) error {
	storeDev, err := device(dir)
	if err != nil {
		return fmt.Errorf("stat compact store %s: %w", dir, err)
	}
	for parent := filepath.Dir(dir); parent != dir; parent = filepath.Dir(dir) {
		dev, err := device(parent)
		if err != nil {
			return fmt.Errorf("stat compact store ancestor %s: %w", parent, err)
		}
		if dev != storeDev {
			break
		}
		if err := syncDir(parent); err != nil {
			return fmt.Errorf("sync compact store ancestor %s: %w", parent, err)
		}
		dir = parent
	}
	return nil
}

func syncRollingParent(path string) error {
	f, err := os.Open(path) //nolint:gosec // G304: parent of the store directory.
	if runtime.GOOS == "darwin" && errors.Is(err, syscall.EACCES) {
		// Darwin O_SEARCH opens a searchable directory without read permission.
		const darwinOSearch = 0x40100000
		f, err = os.OpenFile(path, darwinOSearch, 0) //nolint:gosec // G304: parent of the store directory.
	}
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func rollingReference(name string, sum uint64) rollingFile {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], sum)
	var encoded [16]byte
	hex.Encode(encoded[:], b[:])
	return rollingFile{Name: name, XXH64: string(encoded[:])}
}

// Bounded external sorting.

const fanIn = 16

func rollingScanner(r io.Reader, size int) *bufio.Scanner {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, size), MaxKey+2)
	s.Split(splitKeyLine)
	return s
}

// Unlike bufio.ScanLines, splitKeyLine preserves a trailing carriage return.
func splitKeyLine(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

type span struct{ start, end uint32 }

const spanBytes = int64(unsafe.Sizeof(span{}))

type rollingInstallSorter struct {
	arena  []byte
	spans  []span
	writer *runWriter
}

func (s *rollingInstallSorter) release() {
	if s.writer != nil {
		// Release the sort backing stores before opening merge readers.
		*s = rollingInstallSorter{}
		runtime.GC()
	}
}

type rollingRunStore struct {
	data       map[string][]byte
	held       uint64
	admitRun   func(held, size uint64) bool
	admitWrite func(oldSize, newSize uint64) error
}

// Sorted runs share whole bytes with the previous code. A zero header
// escapes to two full lengths; unique, increasing keys always have a tail.
func runPrefix(prev, code []byte) int {
	n := min(len(prev), len(code))
	return pageCommon(prev, code[:n]) / 8
}

func runSize(prefix, tail int) int {
	if prefix < 16 && tail < 16 {
		return 1 + tail
	}
	return 5 + tail
}

func appendRun(dst, code []byte, prefix int) []byte {
	tail := len(code) - prefix
	if prefix < 16 && tail < 16 {
		dst = append(dst, byte(prefix<<4|tail)) //nolint:gosec // G115: two four-bit lengths.
	} else {
		dst = append(dst, 0)
		dst = le.AppendUint16(dst, uint16(prefix)) //nolint:gosec // G115: bounded by maxCode.
		dst = le.AppendUint16(dst, uint16(tail))   //nolint:gosec // G115: bounded by maxCode.
	}
	return append(dst, code[prefix:]...)
}

type runWriter struct {
	*bufio.Writer
	prev []byte
}

func newRunWriter(size int) *runWriter {
	return &runWriter{Writer: bufio.NewWriterSize(io.Discard, size)}
}

func (w *runWriter) Reset(out io.Writer) {
	w.Writer.Reset(out)
	w.prev = w.prev[:0]
}

func (w *runWriter) write(code []byte) error {
	prefix := runPrefix(w.prev, code)
	if w.Available() < runSize(prefix, len(code)-prefix) {
		if err := w.Flush(); err != nil {
			return err
		}
	}
	_, err := w.Write(appendRun(w.AvailableBuffer(), code, prefix))
	w.prev = append(w.prev[:0], code...)
	return err
}

func (s *rollingRunStore) keep(path string, arena []byte, spans []span, size uint64) bool {
	if s.admitRun == nil || !s.admitRun(s.held, size) {
		return false
	}
	if s.data == nil {
		s.data = make(map[string][]byte)
	}
	buf := make([]byte, 0, size)
	var prev []byte
	for _, p := range spans {
		code := arena[p.start:p.end]
		buf = appendRun(buf, code, runPrefix(prev, code))
		prev = code
	}
	s.data[path] = buf
	s.held += size
	return true
}

func (s *rollingRunStore) remove(path string) error {
	if data, ok := s.data[path]; ok {
		s.held -= uint64(len(data))
		delete(s.data, path)
		return nil
	}
	return os.Remove(path)
}

// sortRuns produces runs that are unique internally, not necessarily across runs.
func (s *rollingInstallSorter) sortRuns(ctx context.Context, scan *bufio.Scanner, name func(int) string, memory int64, bufferSize int, store *rollingRunStore) (int, error) {
	if !scan.Scan() {
		return 0, scan.Err()
	}
	if s.writer == nil {
		// Charge run buffering beyond 4 KiB to the arena.
		memory -= int64(bufferSize - 4096)
		s.arena = make([]byte, 0, int(memory/2))
		s.spans = make([]span, 0, int(memory/2/spanBytes))
		s.writer = newRunWriter(bufferSize)
	}
	workers := rollingWorkers()
	w, arena, spans := s.writer, s.arena, s.spans
	defer w.Reset(io.Discard)
	runs := 0
	flush := func() error {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		sortRunSpans(arena, spans, workers)
		unique := spans[:0]
		var size uint64
		var prev []byte
		for _, p := range spans {
			b := arena[p.start:p.end]
			if prev != nil && bytes.Equal(prev, b) {
				continue
			}
			unique = append(unique, p)
			prefix := runPrefix(prev, b)
			size += uint64(runSize(prefix, len(b)-prefix)) //nolint:gosec // G115: at most maxCode+5.
			prev = b
		}
		path := name(runs)
		if store.keep(path, arena, unique, size) {
			runs++
			arena, spans = arena[:0], spans[:0]
			return nil
		}
		f, e := os.Create(path) //nolint:gosec // G304: generated run name inside the private build directory.
		if e != nil {
			return e
		}
		w.Reset(admitRunWrites(f, store.admitWrite))
		for i, p := range unique {
			if i&1023 == 0 && ctx.Err() != nil {
				e = context.Cause(ctx)
				break
			}
			if e = w.write(arena[p.start:p.end]); e != nil {
				break
			}
		}
		if e == nil {
			e = w.Flush()
		}
		ce := f.Close()
		if e == nil {
			e = ce
		}
		if e != nil {
			return e
		}
		runs++
		arena = arena[:0]
		spans = spans[:0]
		return nil
	}
	var buf [maxCode]byte
	encoder := feedEncoder{m: nameModel()}
	for n, more := 0, true; more; n, more = n+1, scan.Scan() {
		if n&1023 == 0 && ctx.Err() != nil {
			return 0, context.Cause(ctx)
		}
		b := scan.Bytes()
		if len(b) == 0 || len(b) > MaxKey {
			return runs, fmt.Errorf("%w: expected a name of 1–%d bytes", errRolling, MaxKey)
		}
		b = encoder.encode(buf[:0], b)
		if len(arena)+len(b) > cap(arena) || len(spans) == cap(spans) {
			if err := flush(); err != nil {
				return runs, err
			}
		}
		if len(b) > cap(arena) {
			return runs, fmt.Errorf("compactset: key exceeds sort chunk budget")
		}
		start := len(arena)
		arena = append(arena, b...)
		spans = append(spans, span{uint32(start), uint32(len(arena))}) //nolint:gosec // G115: the install arena is at most 8 MiB.
	}
	if err := scan.Err(); err != nil {
		return runs, err
	}
	if err := flush(); err != nil {
		return runs, err
	}
	return runs, nil
}

func sortRunSpans(arena []byte, spans []span, workers int) {
	compare := func(a, b span) int {
		return bytes.Compare(arena[a.start:a.end], arena[b.start:b.end])
	}
	if workers < 2 || len(spans) < 4096 {
		sortRunPrefix(arena, spans, 0)
		return
	}
	// Split the existing arena's index in place. Exclude equal keys so a
	// duplicate-heavy feed cannot consume all the work in one child.
	a, pivot, c := spans[len(spans)/4], spans[len(spans)/2], spans[len(spans)*3/4]
	if compare(a, pivot) > 0 {
		a, pivot = pivot, a
	}
	if compare(pivot, c) > 0 {
		pivot = c
		if compare(a, pivot) > 0 {
			pivot = a
		}
	}
	lo, hi := 0, len(spans)
	for i := 0; i < hi; {
		switch d := compare(spans[i], pivot); {
		case d < 0:
			spans[lo], spans[i] = spans[i], spans[lo]
			lo++
			i++
		case d > 0:
			hi--
			spans[hi], spans[i] = spans[i], spans[hi]
		default:
			i++
		}
	}
	left, right := spans[:lo], spans[hi:]
	if len(left) < 2048 || len(right) < 2048 {
		sortRunPrefix(arena, left, 0)
		sortRunPrefix(arena, right, 0)
		return
	}
	done := make(chan struct{})
	go func() {
		sortRunPrefix(arena, left, 0)
		close(done)
	}()
	sortRunPrefix(arena, right, 0)
	<-done
}

// Group large runs by their first two code bytes before comparison sorting.
// Short keys share the zero bucket with NUL bytes and are ordered by the
// full comparison within that bucket.
func sortRunPrefix(arena []byte, spans []span, depth uint32) {
	if len(spans) < 4096 || depth == 2 {
		slices.SortFunc(spans, func(a, b span) int {
			return bytes.Compare(arena[a.start:a.end], arena[b.start:b.end])
		})
		return
	}
	prefix := func(s span) byte {
		if s.end-s.start <= depth {
			return 0
		}
		return arena[s.start+depth]
	}
	var next, end [256]int
	for _, s := range spans {
		end[prefix(s)]++
	}
	pos := 0
	for i, n := range end {
		next[i] = pos
		pos += n
		end[i] = pos
	}
	pos = 0
	for i, stop := range end {
		for next[i] < stop {
			at := next[i]
			id := prefix(spans[at])
			if int(id) == i {
				next[i]++
				continue
			}
			to := next[id]
			spans[at], spans[to] = spans[to], spans[at]
			next[id]++
		}
		sortRunPrefix(arena, spans[pos:stop], depth+1)
		pos = stop
	}
}

// Reduce runs in numbered passes without retaining a list of all spill paths.
func (s *rollingRunStore) reduceRuns(ctx context.Context, name func(pass, run int) string, runs, keep, fan, bufSize int) (pass, remaining, records int, err error) {
	for ; runs > keep; pass++ {
		out := 0
		for first := 0; first < runs; first += fan {
			if err := context.Cause(ctx); err != nil {
				return 0, 0, 0, err
			}
			var batch [fanIn]string
			paths := batch[:min(fan, runs-first)]
			for i := range paths {
				paths[i] = name(pass, first+i)
			}
			records, err = s.mergeRuns(ctx, paths, name(pass+1, out), bufSize)
			if err != nil {
				return 0, 0, 0, err
			}
			for _, path := range paths {
				if err := s.remove(path); err != nil {
					return 0, 0, 0, err
				}
			}
			out++
		}
		runs = out
	}
	return pass, runs, records, nil
}

func (s *rollingRunStore) mergeRuns(ctx context.Context, paths []string, out string, bufSize int) (count int, err error) {
	f, err := os.Create(out) //nolint:gosec // G304: generated merge run in the private scratch directory.
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	w := newRunWriter(bufSize)
	w.Reset(admitRunWrites(f, s.admitWrite))
	var readers [fanIn]*rollingKeyReader
	if err := rollingReadMerged(ctx, readers[:len(paths)], func(i int) (*rollingKeyReader, uint64, error) {
		it, err := s.open(paths[i], bufSize)
		return it, 0, err
	}, func(key []byte, _ uint64) error {
		count++
		return w.write(key)
	}); err != nil {
		return 0, err
	}
	return count, w.Flush()
}

func rollingReadMerged(ctx context.Context, readers []*rollingKeyReader, open func(int) (*rollingKeyReader, uint64, error), visit func([]byte, uint64) error) error {
	defer func() {
		for _, it := range readers {
			it.close()
		}
		clear(readers)
	}()
	for i := range readers {
		it, bit, err := open(i)
		if err != nil {
			readers = readers[:i]
			return err
		}
		it.bit = bit
		readers[i] = it
	}
	for n := 0; ; n++ {
		if n&1023 == 0 && ctx.Err() != nil {
			return context.Cause(ctx)
		}
		first := -1
		for i, it := range readers {
			if it.err != nil {
				return it.err
			}
			if it.valid && (first < 0 || bytes.Compare(it.key, readers[first].key) < 0) {
				first = i
			}
		}
		if first < 0 {
			return nil
		}
		it := readers[first]
		mask := it.bit
		for i := first + 1; i < len(readers); i++ {
			next := readers[i]
			if next.valid && bytes.Equal(it.key, next.key) {
				mask |= next.bit
				next.advance()
			}
		}
		if err := visit(it.key, mask); err != nil {
			return err
		}
		it.advance()
	}
}

func admitRunWrites(w io.Writer, admit func(uint64, uint64) error) io.Writer {
	if admit == nil {
		return w
	}
	return &admittedRunWriter{out: w, admit: admit}
}

type admittedRunWriter struct {
	out   io.Writer
	admit func(uint64, uint64) error
	size  uint64
}

func (w *admittedRunWriter) Write(p []byte) (int, error) {
	if err := w.admit(w.size, w.size+uint64(len(p))); err != nil {
		return 0, err
	}
	n, err := w.out.Write(p)
	w.size += uint64(n) //nolint:gosec // G115: io.Writer returns a nonnegative byte count.
	return n, err
}

// A sorted key source (in memory or scratch) also carries an owner bit for
// multi-owner merges. Readers reuse key and length storage across records.
type rollingKeyReader struct {
	key    []byte
	valid  bool
	err    error
	file   *os.File
	input  *bufio.Reader
	header [4]byte
	arena  []byte
	spans  []span
	bit    uint64
	ranges []rollingKeySet
}

func (s *rollingRunStore) open(path string, size int) (*rollingKeyReader, error) {
	it := &rollingKeyReader{}
	if data, ok := s.data[path]; ok {
		it.input = bufio.NewReader(bytes.NewReader(data))
	} else if err := it.openRun(path, size); err != nil {
		return nil, err
	}
	it.advance()
	return it, nil
}

func (it *rollingKeyReader) openRun(path string, size int) error {
	f, err := os.Open(path) //nolint:gosec // G304: generated run in the private scratch directory.
	if err != nil {
		return err
	}
	it.file = f
	if it.input == nil {
		it.input = bufio.NewReaderSize(f, size)
	} else {
		it.input.Reset(f)
	}
	return nil
}

func (it *rollingKeyReader) close() {
	if it.file != nil {
		_ = it.file.Close()
	}
	it.file = nil
}

func (it *rollingKeyReader) advance() {
	it.valid = false
	it.advanceKey()
	for !it.valid && it.err == nil && len(it.ranges) != 0 {
		it.close()
		it.key = nil // The previous key may alias an in-memory range.
		p := &it.ranges[0]
		it.ranges = it.ranges[1:]
		it.arena, it.spans = p.arena, p.spans
		if p.path != "" {
			if it.err = it.openRun(p.path, 4<<10); it.err != nil {
				return
			}
		} else {
			it.input = nil
		}
		it.advanceKey()
	}
}

// Once the first header byte has been read, EOF means a truncated record.
func (it *rollingKeyReader) readRecordBytes(dst []byte) error {
	_, err := io.ReadFull(it.input, dst)
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (it *rollingKeyReader) advanceKey() {
	if it.input == nil {
		if len(it.spans) == 0 {
			return
		}
		s := it.spans[0]
		it.spans = it.spans[1:]
		it.key, it.valid = it.arena[s.start:s.end], true
		return
	}
	h, err := it.input.ReadByte()
	if err != nil {
		if err != io.EOF {
			it.err = err
		}
		return
	}
	prefix, tail := int(h>>4), int(h&15)
	if h == 0 {
		if it.err = it.readRecordBytes(it.header[:]); it.err != nil {
			return
		}
		prefix, tail = int(le.Uint16(it.header[:])), int(le.Uint16(it.header[2:]))
	}
	if prefix > len(it.key) || tail == 0 || prefix+tail > maxCode {
		it.err = errRolling
		return
	}
	it.key = slices.Grow(it.key[:prefix], tail)[:prefix+tail]
	it.err = it.readRecordBytes(it.key[prefix:])
	it.valid = it.err == nil
}
