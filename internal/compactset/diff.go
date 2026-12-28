package compactset

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
)

// RollingRefresh stages a single, serial batch of owner diffs for one view.
// Close each returned change when it is no longer needed.
type RollingRefresh struct {
	store      *Rolling
	budget     int64
	retained   int64
	admitWrite func(oldSize, newSize uint64) error
}

// BeginRefresh fixes the memory budget for all diffs and the fold.
// admitWrite has the same contract as RollingOptions.AdmitWrite and is shared
// by all scratch and policy files created by this refresh.
func (r *Rolling) BeginRefresh(workspace int64, admitWrite func(oldSize, newSize uint64) error) *RollingRefresh {
	return &RollingRefresh{store: r, budget: rollingBudget(workspace), admitWrite: admitWrite}
}

// RollingChange holds the unique changes for one full owner body, bound to the
// refresh that produced it. Close releases its scratch after Apply, or if it
// is discarded. Apply does not consume it.
type RollingChange struct {
	refresh *RollingRefresh
	owner   int
	ranges  []rollingKeySet
	dir     string
	// Adds and Removes count owner membership changes.
	Adds, Removes int
	// Kept counts distinct names present in both the snapshot and body.
	Kept int
}

// Close releases the diff's memory and removes its scratch files.
func (c *RollingChange) Close() error {
	if c.refresh != nil {
		c.refresh.retained -= c.retainedBytes()
	}
	c.ranges, c.refresh = nil, nil
	if c.dir == "" {
		return nil
	}
	err := os.RemoveAll(c.dir)
	if err == nil {
		c.dir = ""
	}
	return err
}

func (c *RollingChange) retainedBytes() (n int64) {
	for i := range c.ranges {
		n += c.ranges[i].retainedBytes()
	}
	return n
}

func (c *RollingChange) reader() (*rollingKeyReader, error) {
	it := &rollingKeyReader{ranges: c.ranges}
	it.advance()
	if it.err != nil {
		it.close()
		return nil, it.err
	}
	return it, nil
}

// Iterate visits each unique key the change adds or removes, without saying
// which. Call it before Close. Each key is borrowed, read-only, and valid only
// until visit returns.
func (c *RollingChange) Iterate(ctx context.Context, visit func([]byte) error) error {
	var readers [1]*rollingKeyReader
	return rollingReadMerged(ctx, readers[:], func(int) (*rollingKeyReader, uint64, error) {
		it, err := c.reader()
		return it, 1 << c.owner, err
	}, visitNames(visit))
}

type rollingKeySet struct {
	arena []byte
	spans []span
	path  string
}

func (k *rollingKeySet) retainedBytes() int64 {
	return int64(cap(k.arena)) + spanBytes*int64(cap(k.spans))
}

type rollingSeen []byte

func (s rollingSeen) mark(i int) {
	s[i/8] |= 1 << (i % 8)
}

func (s rollingSeen) has(i int) bool {
	return s[i/8]&(1<<(i%8)) != 0
}

func (s rollingSeen) nextUnseen(ctx context.Context, i, end int) int {
	if i < end {
		b := ^s[i/8] >> (i % 8)
		if b != 0 {
			return min(end, i+bits.TrailingZeros8(b))
		}
		for j := i/8 + 1; j <= (end-1)/8; j++ {
			if j&4095 == 0 && ctx.Err() != nil {
				return end
			}
			if b := ^s[j]; b != 0 {
				return min(end, j*8+bits.TrailingZeros8(b))
			}
		}
	}
	return end
}

type rollingPartCursor struct {
	run rollingRun
	pageCursor
	source int
}

func (c *rollingPartCursor) rewind(run rollingRun) {
	c.run = run
	c.pageCursor.rewind(&c.run.part)
}

// Only overlay runs enter the heap. Equal keys prefer the newer cursor,
// including when its record is a tombstone. The larger base run is merged
// separately so advancing it never touches the heap.
type rollingPartMerge struct {
	base    rollingPartCursor
	cursors []rollingPartCursor
	heap    []int
	baseWon bool
	hasBase bool
	started bool
}

func (m *rollingPartMerge) reset() {
	m.heap, m.started = m.heap[:0], false
	m.baseWon, m.hasBase = false, false
}

func (m *rollingPartMerge) add(run rollingRun, source int) {
	i := len(m.heap)
	if i == len(m.cursors) {
		m.cursors = append(m.cursors, rollingPartCursor{})
	}
	c := &m.cursors[i]
	c.rewind(run)
	c.source = source
	c.advance()
	if !c.exhausted() {
		m.heap = append(m.heap, i)
	}
}

func (m *rollingPartMerge) less(a, b int) bool {
	cmp := bytes.Compare(m.cursors[a].code, m.cursors[b].code)
	return cmp < 0 || (cmp == 0 && a < b)
}

func (m *rollingPartMerge) siftDown(i int) {
	root := m.heap[i]
	for child := 2*i + 1; child < len(m.heap); child = 2*i + 1 {
		if right := child + 1; right < len(m.heap) && m.less(m.heap[right], m.heap[child]) {
			child = right
		}
		if !m.less(m.heap[child], root) {
			break
		}
		m.heap[i], i = m.heap[child], child
	}
	m.heap[i] = root
}

// Only the root or a child tied with it is advanced. An exhausted child can
// therefore be replaced with the last heap entry without sifting up.
func (m *rollingPartMerge) advance(i int) {
	c := &m.cursors[m.heap[i]]
	c.advance()
	if c.exhausted() {
		last := len(m.heap) - 1
		m.heap[i] = m.heap[last]
		m.heap = m.heap[:last]
		if i == last {
			return
		}
	}
	m.siftDown(i)
}

func (m *rollingPartMerge) next() *rollingPartCursor {
	switch {
	case !m.started:
		for i := len(m.heap)/2 - 1; i >= 0; i-- {
			m.siftDown(i)
		}
		m.started = true
	case m.baseWon:
		m.base.advance()
		m.hasBase = !m.base.exhausted()
	case len(m.heap) != 0:
		// Keep the previous winner untouched until the consumer is done.
		m.advance(0)
	}
	if len(m.heap) == 0 {
		m.baseWon = m.hasBase
		if m.hasBase {
			return &m.base
		}
		return nil
	}
	winner := &m.cursors[m.heap[0]]
	if m.hasBase {
		cmp := bytes.Compare(m.base.code, winner.code)
		if cmp < 0 {
			m.baseWon = true
			return &m.base
		}
		if cmp == 0 {
			m.base.advance()
			m.hasBase = !m.base.exhausted()
		}
	}
	// A subtree can only contain another copy if its minimum is a copy.
	for i := 1; i <= 2; i++ {
		for i < len(m.heap) && bytes.Equal(winner.code, m.cursors[m.heap[i]].code) {
			m.advance(i)
		}
	}
	m.baseWon = false
	return winner
}

func (r *Rolling) mergePart(m *rollingPartMerge, p rollingLookup) {
	m.reset()
	for _, o := range r.overlay[p.start:p.end] {
		m.add(r.segments[o.segment].run(int(o.run)), int(o.segment)+1)
	}
	if p.base >= 0 {
		m.base.rewind(r.base[p.base])
		m.base.advance()
		m.hasBase = !m.base.exhausted()
	}
}

// Diff compares a canonical, LF-delimited owner body with the effective
// snapshot. The input need not be sorted or unique.
func (f *RollingRefresh) Diff(ctx context.Context, owner string, body io.Reader) (_ *RollingChange, err error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	r := f.store
	idx := slices.Index(r.m.Owners, owner)
	if idx < 0 || len(r.catalog) == 0 || body == nil {
		return nil, errRolling
	}
	c := &RollingChange{owner: idx}
	defer func() {
		if err != nil {
			err = errors.Join(err, c.Close())
		}
	}()
	available := max(0, f.budget-f.retained)
	ends := r.rollingDiffEnds()
	c.ranges = make([]rollingKeySet, len(ends))
	type job struct {
		out     rollingCollector
		parts   []rollingLookup
		removes int
	}
	jobs := make([]job, len(ends))
	defer func() {
		for i := range jobs {
			if z := &jobs[i].out; z.file != nil {
				err = errors.Join(err, z.file.Close())
			}
		}
	}()
	var scratchOnce sync.Once
	var scratchErr error
	scratch := func() (string, error) {
		scratchOnce.Do(func() { c.dir, scratchErr = os.MkdirTemp(r.dir, rollingDiffPrefix) })
		return c.dir, scratchErr
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var admitMu sync.Mutex
	admit := func(oldSize, newSize uint64) error {
		admitMu.Lock()
		defer admitMu.Unlock()
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if f.admitWrite != nil {
			if err := f.admitWrite(oldSize, newSize); err != nil {
				cancel(err)
				return err
			}
		}
		return nil
	}
	seen := r.diffSeen(&available)
	lo := 0
	for i, end := range ends {
		hi := lo + sort.Search(len(r.parts)-lo, func(j int) bool { return int(r.parts[lo+j].id) >= end })
		j := &jobs[i]
		j.parts = r.parts[lo:hi]
		lo = hi
		j.out = rollingCollector{keys: &c.ranges[i], scratch: scratch, tag: fmt.Sprintf("out-%d", i), admitWrite: admit}
	}
	budget := min(max(0, available)/int64(len(jobs)), int64(int(^uint(0)>>1))/2)
	if budget >= 32<<10 {
		budget -= min(budget/3, r.diffScratchBudget())
	}
	for i := range jobs {
		jobs[i].out.budget = budget
	}
	bit := uint64(1) << idx
	// A feed often returns to the same block after visiting other TLDs.
	// Keep independent positions, but never rely on monotonic input.
	var positions [rollingIDs]diffPosition
	scan := rollingScanner(body, 64<<10)
	var buf [maxCode]byte
	for n := 0; scan.Scan(); n++ {
		if n&1023 == 0 && ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		key := scan.Bytes()
		if len(key) == 0 || len(key) > MaxKey {
			return nil, fmt.Errorf("%w: expected a name of 1–%d bytes", errRolling, MaxKey)
		}
		key = appendCode(buf[:0], key)
		if !r.markOwner(key, bit, seen, &positions[key[0]]) {
			i := sort.SearchInts(ends, int(key[0])+1)
			if err := jobs[i].out.add(key); err != nil {
				return nil, err
			}
		}
	}
	if err = scan.Err(); err != nil {
		return nil, err
	}
	var wg sync.WaitGroup
	finish := func(i int) {
		j := &jobs[i]
		err := r.diffRemoves(ctx, j.parts, bit, seen, func(key []byte) error {
			j.removes++
			return j.out.add(key)
		})
		if err == nil {
			err = j.out.finish(ctx)
		}
		if err != nil {
			cancel(err)
		}
	}
	for i := 1; i < len(jobs); i++ {
		wg.Go(func() { finish(i) })
	}
	finish(0)
	wg.Wait()
	err = context.Cause(ctx)
	if err != nil {
		return nil, err
	}
	for i := range jobs {
		j := &jobs[i]
		c.Adds += j.out.count - j.removes
		c.Removes += j.removes
	}
	for _, bitmap := range seen {
		for _, b := range bitmap {
			c.Kept += bits.OnesCount8(b)
		}
	}
	c.refresh = f
	f.retained += c.retainedBytes()
	return c, nil
}

func (r *Rolling) diffScratchBudget() int64 {
	maxRuns := uint32(0)
	for _, p := range r.parts {
		maxRuns = max(maxRuns, p.end-p.start)
	}
	// Allow for one base cursor, the scanner, and spill I/O. Very small
	// budgets reserve a fraction instead of assuming every key is maximal.
	return (int64(maxRuns)+2)*(maxCode+256) + 80<<10
}

// Split by record volume, including older versions that the merge visits.
func (r *Rolling) rollingDiffEnds() []int {
	workers := rollingWorkers()
	ends := make([]int, 0, workers)
	weight := func(p rollingLookup) int64 {
		var n int64
		if p.base >= 0 {
			n = int64(r.base[p.base].part.count)
		}
		for _, o := range r.overlay[p.start:p.end] {
			n += int64(r.segments[o.segment].count(int(o.run)))
		}
		return n
	}
	if workers > 1 && len(r.parts) > 0 {
		var total int64
		for _, p := range r.parts {
			total += weight(p)
		}
		var seen int64
		for i, p := range r.parts[:len(r.parts)-1] {
			seen += weight(p)
			if 2*seen >= total {
				ends = append(ends, int(r.parts[i+1].id))
				break
			}
		}
	}
	return append(ends, rollingIDs)
}

// Only the serial input pass writes the bitmaps. The removal workers read
// them after EOF, so even the bytes at range boundaries can be shared.
func (r *Rolling) diffSeen(available *int64) []rollingSeen {
	seen := make([]rollingSeen, len(r.segments)+1)
	for i := range seen {
		n := r.baseCount
		if i > 0 {
			n = int(r.m.Segments[i-1].Count)
		}
		size := n/8 + (n%8+7)/8
		seen[i] = make(rollingSeen, size)
		*available -= int64(size)
	}
	return seen
}

// Stop on the first exact match, including a tombstone. Only the newest
// version of a key can be seen or removed for this owner.
func (r *Rolling) markOwner(key []byte, bit uint64, seen []rollingSeen, pos *diffPosition) bool {
	i := r.route[key[0]]
	if i == 0 {
		return false
	}
	p := r.parts[i-1]
	if p.start != p.end {
		mask, source, index := r.overlayMatch(p, key)
		if source != 0 {
			if mask&bit == 0 {
				return false
			}
			seen[source].mark(index)
			return true
		}
	}
	if p.base < 0 {
		return false
	}
	run := &r.base[p.base]
	rank := pos.find(&run.part, key)
	if rank < 0 || run.part.mask(rank)&bit == 0 {
		return false
	}
	seen[0].mark(run.index + rank)
	return true
}

// Borrow the mapped restart keys bounding the last block. For short
// matches also save the decoder position just after the matched code.
type diffPosition struct {
	lo, hi, block             []byte
	rank, offset, prefix, pos int
	last                      [24]byte
	n                         int
}

func (s *diffPosition) find(p *namePage, code []byte) int {
	if s.lo == nil || bytes.Compare(code, s.lo) < 0 || s.hi != nil && bytes.Compare(code, s.hi) >= 0 {
		block := 0
		if p.count > pageBlock {
			block = p.search(code, 0)
			if block < 0 {
				return -1
			}
		}
		s.rank = block * pageBlock
		s.lo, s.block = pageFirst(p.block(block))
		s.hi, s.n = nil, 0
		if int(p.count)-s.rank > pageBlock {
			s.hi, _ = pageFirst(p.block(block + 1))
		}
	}
	first, prev, pos, start := s.lo, pageInitialPrefix, 0, 1
	if s.n != 0 && bytes.Compare(code, s.last[:s.n]) > 0 {
		first, prev, pos, start = s.last[:s.n], s.prefix, s.pos, s.offset+1
	} else if cmp := bytes.Compare(first, code); cmp >= 0 {
		if cmp == 0 {
			return s.rank
		}
		return -1
	}
	limit := min(pageBlock, int(p.count)-s.rank)
	i, prefix, after := findInBlock(s.block, first, code, prev, pos, start, limit)
	if i < 0 {
		return -1
	}
	if len(code) <= len(s.last) {
		s.n = copy(s.last[:], code)
		s.prefix, s.pos, s.offset = prefix, after, i
	}
	return s.rank + i
}

func (r *Rolling) diffRemoves(ctx context.Context, parts []rollingLookup, bit uint64, seen []rollingSeen, remove func([]byte) error) error {
	var merge rollingPartMerge
	for _, p := range parts {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if p.start == p.end {
			run := &r.base[p.base]
			s := seen[0]
			end := run.index + int(run.part.count)
			cur := &merge.base.pageCursor
			cur.rewind(&run.part)
			for n, at := 0, run.index; at < end; n, at = n+1, at+1 {
				if n&1023 == 0 && ctx.Err() != nil {
					return context.Cause(ctx)
				}
				at = s.nextUnseen(ctx, at, end)
				if at == end {
					break
				}
				if run.part.mask(at-run.index)&bit != 0 {
					cur.advanceTo(at - run.index)
					if err := remove(cur.code); err != nil {
						return err
					}
				}
			}
			continue
		}
		// With overlays the merge must still visit seen records: they can
		// hide older versions that would otherwise look like removals.
		r.mergePart(&merge, p)
		for n, v := 0, merge.next(); v != nil; n, v = n+1, merge.next() {
			if n&1023 == 0 && ctx.Err() != nil {
				return context.Cause(ctx)
			}
			if v.run.part.mask(v.index)&bit != 0 && !seen[v.source].has(v.run.index+v.index) {
				if err := remove(v.code); err != nil {
					return err
				}
			}
		}
	}
	return context.Cause(ctx)
}

type rollingCollector struct {
	keys       *rollingKeySet
	scratch    func() (string, error)
	tag, dir   string
	unsorted   bool
	budget     int64
	runs       int
	count      int // records in the current run, or in the finished change set
	file       *os.File
	writer     *bufio.Writer
	last       []byte
	maxRecord  int
	admitWrite func(uint64, uint64) error
}

func (z *rollingCollector) add(key []byte) error {
	c := z.keys
	if !z.unsorted && len(c.spans) != 0 {
		s := c.spans[len(c.spans)-1]
		cmp := bytes.Compare(c.arena[s.start:s.end], key)
		if cmp == 0 {
			return nil
		}
		z.unsorted = cmp > 0
	}
	if c.required(key) > z.budget && len(c.spans) > 0 {
		if err := z.flush(); err != nil {
			return err
		}
	}
	c.appendKey(key, z.budget)
	if int64(len(key))+spanBytes > z.budget {
		return z.flush()
	}
	return nil
}

func (c *rollingKeySet) required(key []byte) int64 {
	return int64(max(cap(c.arena), len(c.arena)+len(key))) + spanBytes*int64(max(cap(c.spans), len(c.spans)+1))
}

func (c *rollingKeySet) appendKey(key []byte, limit int64) {
	if len(c.arena)+len(key) > cap(c.arena) || len(c.spans) == cap(c.spans) {
		c.grow(key, limit)
	}
	start := len(c.arena)
	c.arena = append(c.arena, key...)
	c.spans = append(c.spans, span{uint32(start), uint32(len(c.arena))}) //nolint:gosec // G115: arena length is capped by the refresh budget, at most MaxUint32.
}

func (c *rollingKeySet) grow(key []byte, limit int64) {
	budget := max(limit, c.required(key))
	grow := func(n int) int64 {
		if n >= 4<<10 {
			return int64(n) + int64(n)/2
		}
		return int64(n) + int64(n)/4
	}
	start := len(c.arena)
	n := start + len(key)
	if n > cap(c.arena) {
		limit := budget - spanBytes*int64(max(cap(c.spans), len(c.spans)+1))
		buf := make([]byte, start, min(grow(n), limit))
		copy(buf, c.arena)
		c.arena = buf
	}
	n = len(c.spans) + 1
	if n > cap(c.spans) {
		limit := (budget - int64(cap(c.arena))) / spanBytes
		buf := make([]span, n-1, min(grow(n), limit))
		copy(buf, c.spans)
		c.spans = buf
	}
}

func (c *rollingKeySet) sort() {
	slices.SortFunc(c.spans, func(a, b span) int { return bytes.Compare(c.arena[a.start:a.end], c.arena[b.start:b.end]) })
	c.spans = slices.CompactFunc(c.spans, func(a, b span) bool { return bytes.Equal(c.arena[a.start:a.end], c.arena[b.start:b.end]) })
}

func (z *rollingCollector) name(pass, run int) string {
	return filepath.Join(z.dir, fmt.Sprintf("%s-%d-%d", z.tag, pass, run))
}

func (z *rollingCollector) flush() (err error) {
	c := z.keys
	if z.dir == "" {
		z.dir, err = z.scratch()
		if err != nil {
			return err
		}
		// Permit one I/O buffer's worth of records once spilling has
		// started; a zero budget must not create one file per key.
		z.budget = max(z.budget, 4<<10)
	}
	if z.unsorted {
		c.sort()
	}
	if len(c.spans) == 0 {
		return nil
	}
	s := c.spans[0]
	cmp := 1
	if z.runs != 0 {
		cmp = bytes.Compare(c.arena[s.start:s.end], z.last)
	}
	if z.runs == 0 || cmp < 0 {
		if err = z.closeRun(); err != nil {
			return err
		}
		z.file, err = os.Create(z.name(0, z.runs))
		if err != nil {
			return err
		}
		if z.writer == nil {
			z.writer = bufio.NewWriterSize(io.Discard, 4<<10)
		}
		z.writer.Reset(admitRunWrites(z.file, z.admitWrite))
		z.runs++
		z.count = 0
	}
	spans := c.spans
	if cmp == 0 {
		spans = spans[1:]
	}
	z.count += len(spans)
	var header [4]byte
	for _, s := range spans {
		key := c.arena[s.start:s.end]
		z.maxRecord = max(z.maxRecord, len(key))
		if err = writeRecord(z.writer, key, &header); err != nil {
			return err
		}
	}
	s = c.spans[len(c.spans)-1]
	z.last = append(z.last[:0], c.arena[s.start:s.end]...)
	c.arena, c.spans = c.arena[:0], c.spans[:0]
	z.unsorted = false
	return nil
}

func (z *rollingCollector) closeRun() error {
	if z.file == nil {
		return nil
	}
	err := errors.Join(z.writer.Flush(), z.file.Close())
	z.file = nil
	return err
}

func (z *rollingCollector) finish(ctx context.Context) error {
	c := z.keys
	if z.runs == 0 {
		if z.unsorted {
			c.sort()
		}
		z.count = len(c.spans)
		return nil
	}
	if len(c.spans) != 0 {
		if err := z.flush(); err != nil {
			return err
		}
	}
	if err := z.closeRun(); err != nil {
		return err
	}
	z.writer, z.last = nil, nil
	c.arena, c.spans = nil, nil
	// Use small I/O blocks under pressure. Two readers and one writer
	// are the minimum working set for reducing a set of spill runs.
	bufSize := int(min(4<<10, max(256, z.budget/8)))
	keySize := max(256, 2*z.maxRecord)
	fan := int(min(fanIn, max(2, (z.budget-int64(bufSize))/int64(keySize+bufSize))))
	store := rollingRunStore{admitWrite: z.admitWrite}
	pass, _, count, err := store.reduceRuns(ctx, z.name, z.runs, 1, fan, bufSize)
	if err != nil {
		return err
	}
	if pass != 0 {
		z.count = count
	}
	c.path = z.name(pass, 0)
	return nil
}
