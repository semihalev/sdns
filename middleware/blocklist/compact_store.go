package blocklist

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strings"
	"time"

	"github.com/semihalev/sdns/internal/compactset"
	"github.com/semihalev/zlog/v2"
)

const compactManifestName = "manifest.json"

var errCompactManifestSize = errors.New("compact manifest exceeds 1 MiB")

type compactCheckpoint struct {
	manifest compactManifest
	files    map[string]bool
}

var errCompactUncertainCommit = errors.New("compact file durability uncertain; restart required")

func (c *compactManager) writeError() error {
	c.checkpointMu.Lock()
	defer c.checkpointMu.Unlock()
	return c.failed
}

// On an uncertain commit neither generation can be collected.
func (c *compactManager) disableCompactWrites(err error) error {
	c.checkpointMu.Lock()
	c.failed = err
	c.checkpointMu.Unlock()
	c.cancelRefresh()
	return err
}

func compactRollingFiles(set *compactset.Rolling) map[string]bool {
	if set == nil {
		return nil
	}
	files := make(map[string]bool)
	set.Files(files)
	return files
}

// Ages follow activation of feed or local rules, not checkpoint completion or API edits.
func (c *compactManager) compactPolicyAges() (active, durable time.Duration) {
	c.checkpointMu.Lock()
	defer c.checkpointMu.Unlock()
	now := time.Now()
	age := func(at time.Time) time.Duration {
		if at.IsZero() {
			return 0
		}
		return max(0, now.Sub(at))
	}
	return age(c.manifest.ActivatedAt), age(c.durable.manifest.ActivatedAt)
}

// captureActive requires checkpointMu. Catalogs are immutable and the
// publisher cannot unmap the current catalog while we copy its shard names.
func (c *compactManager) captureActive() *compactCheckpoint {
	return &compactCheckpoint{manifest: c.manifest, files: compactRollingFiles(c.base)}
}

// publishCompactRevision requires mu (or exclusive startup ownership).
// Manifest maps are immutable after publication; refresh replaces them rather
// than editing them, so a checkpoint can pin a manifest without copying.
func (b *BlockList) publishCompactRevision(m compactManifest, set *compactset.Rolling) error {
	c := b.compact
	// Both startup builds await durability. API folds reopen the durable
	// policy using the active owner's layout, so they must agree.
	oldRolling := c.manifest.Rolling
	metadataOnly := m.Rolling == oldRolling
	checkpointNow := oldRolling == nil || (!metadataOnly && !slices.Equal(oldRolling.Owners, m.Rolling.Owners))
	if checkpointNow {
		m.ActivatedAt = time.Now()
		if err := c.writeCompactManifest(m); err != nil {
			return err
		}
		c.durable = compactCheckpoint{manifest: m, files: compactRollingFiles(set)}
	}

	c.journalMu.Lock()
	old := c.base
	var length int
	if old != set {
		length = c.countLive(set, m.Rolling.Count, c.configured)
	}
	c.checkpointMu.Lock()
	if c.failed != nil {
		err := c.failed
		c.checkpointMu.Unlock()
		c.journalMu.Unlock()
		return err
	}
	if old != set {
		b.mu.Lock()
	}
	if err := c.refreshContext.Err(); err != nil {
		if old != set {
			b.mu.Unlock()
		}
		c.checkpointMu.Unlock()
		c.journalMu.Unlock()
		return err
	}
	now := time.Now()
	if old != set {
		c.base, c.length = set, length
		b.mu.Unlock()
	}
	if !checkpointNow && !metadataOnly {
		m.ActivatedAt = now
	}
	previous := c.manifest
	// Keep the expired view open until captured, without blocking queries.
	if !checkpointNow && c.readyCheckpoint == nil && !c.checkpointDeadline.IsZero() && !now.Before(c.checkpointDeadline) {
		c.readyCheckpoint = &compactCheckpoint{manifest: previous, files: compactRollingFiles(old)}
		c.checkpointDeadline = time.Time{}
	}
	c.manifest = m
	if !checkpointNow && c.checkpointDeadline.IsZero() {
		c.checkpointDeadline = now.Add(c.checkpointWindow)
		c.wakeCheckpoint()
	}
	c.checkpointMu.Unlock()
	c.journalMu.Unlock()
	if old != nil && old != set {
		_ = old.Close()
	}

	if !metadataOnly {
		active, durable := c.compactPolicyAges()
		zlog.Info("Compact blocklist policy activated", "active_policy_age", active.String(), "last_durable_policy_age", durable.String())
		if checkpointNow {
			zlog.Info("Compact blocklist checkpoint complete", "active_policy_age", active.String(), "last_durable_policy_age", durable.String())
		}
	}
	return nil
}

func (c *compactManager) wakeCheckpoint() {
	select {
	case c.checkpointWake <- struct{}{}:
	default:
	}
}

func (c *compactManager) wakeFold() {
	select {
	case c.foldWake <- struct{}{}:
	default:
	}
}

// Caller holds journalMu and BlockList.mu.
func (c *compactManager) wakeFoldIfNeeded(journalBytes int64) {
	if len(c.pending) >= compactFoldKeys || journalBytes >= compactDeltaBytes {
		c.wakeFold()
	}
}

const compactRetryMax = 5 * time.Minute

func (b *BlockList) runCompactCheckpointsAndFolds() {
	c := b.compact
	var retryAt time.Time
	var foldRetryDelay time.Duration
	var requested bool
	for {
		c.checkpointMu.Lock()
		deadline, failed := c.checkpointDeadline, c.failed != nil
		ready := c.readyCheckpoint != nil
		c.checkpointMu.Unlock()
		if failed || c.refreshContext.Err() != nil {
			return
		}
		if ready || !deadline.IsZero() && !time.Now().Before(deadline) {
			_ = c.checkpointCompact()
			c.wakeFold()
			continue
		}
		if !retryAt.IsZero() && !time.Now().Before(retryAt) {
			retryAt = time.Time{}
			select {
			case <-c.foldWake:
			default:
			}
			requested = true
		}
		if requested && c.mu.TryLock() {
			c.checkpointMu.Lock()
			due := c.readyCheckpoint != nil || !c.checkpointDeadline.IsZero() && !time.Now().Before(c.checkpointDeadline)
			c.checkpointMu.Unlock()
			if due {
				c.mu.Unlock()
				continue
			}
			err := b.foldCompactEditsLocked()
			c.mu.Unlock()
			if errors.Is(err, errCompactUncertainCommit) {
				zlog.Error("Compact blocklist API fold failed", "error", err.Error())
				return
			}
			if err == nil {
				foldRetryDelay = 0
			} else if c.refreshContext.Err() == nil {
				if foldRetryDelay == 0 {
					zlog.Error("Compact blocklist API fold failed", "error", err.Error())
				}
				foldRetryDelay = min(compactRetryMax, max(time.Second, 2*foldRetryDelay))
				retryAt = time.Now().Add(foldRetryDelay)
			}
			requested = false
			continue
		}
		wake := c.foldWake
		if !retryAt.IsZero() {
			wake = nil
			if deadline.IsZero() || retryAt.Before(deadline) {
				deadline = retryAt
			}
		}
		var timer *time.Timer
		var due <-chan time.Time
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			due = timer.C
		}
		select {
		case <-c.refreshContext.Done():
		case <-c.checkpointWake:
		case <-due:
		case <-wake:
			requested = true
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// Seal without waiting for a builder. A later activation can open the next
// window while this capture is written.
func (c *compactManager) checkpointCompact() error {
	c.checkpointMu.Lock()
	if c.failed != nil {
		err := c.failed
		c.checkpointMu.Unlock()
		return err
	}
	if c.refreshContext.Err() != nil || c.inflight != nil || (c.readyCheckpoint == nil && c.checkpointDeadline.IsZero()) {
		c.checkpointMu.Unlock()
		return nil
	}
	p := c.readyCheckpoint
	if p == nil {
		p = c.captureActive()
		// The first activation after capture starts its own fixed window.
		c.checkpointDeadline = time.Time{}
	}
	c.readyCheckpoint = nil
	c.inflight = p
	c.checkpointMu.Unlock()

	err := c.writeCompactManifest(p.manifest)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checkpointMu.Lock()
	if err == nil {
		c.durable = *p
		c.checkpointBackoff = 0
	} else if c.failed == nil {
		// Retry the latest active policy. It includes any revision sealed
		// during this write and may advance further before the retry.
		c.readyCheckpoint = nil
		c.checkpointBackoff = min(compactRetryMax, max(time.Second, 2*c.checkpointBackoff))
		c.checkpointDeadline = time.Now().Add(c.checkpointBackoff)
	}
	c.inflight = nil
	c.checkpointMu.Unlock()
	active, durable := c.compactPolicyAges()
	if err != nil {
		zlog.Error("Compact blocklist checkpoint failed", "error", err.Error(), "active_policy_age", active.String(), "last_durable_policy_age", durable.String())
	} else {
		zlog.Info("Compact blocklist checkpoint complete", "active_policy_age", active.String(), "last_durable_policy_age", durable.String())
	}
	c.sweepCompactFiles("checkpoint", nil)
	return err
}

// The manifest is the commit point for the immutable rolling feed files.
type compactManifest struct {
	Journal               string
	ActivatedAt           time.Time
	Rolling               *compactset.RollingManifest
	RollingLocalSHA       string
	RollingSourceMetadata map[string]compactRollingSourceMetadata `json:",omitempty"`
}

func readCompactManifest(dir string) (compactManifest, error) {
	path := filepath.Join(dir, compactManifestName)
	var manifest compactManifest
	f, err := openCompactStateFile(path, os.O_RDONLY)
	if os.IsNotExist(err) {
		// Older stores used a separate codec marker. Its presence is not
		// evidence of an interrupted install of this format.
		if _, markerErr := os.Lstat(filepath.Join(dir, "codec")); markerErr == nil {
			return manifest, errors.New("incompatible compact blocklist codec marker")
		} else if !os.IsNotExist(markerErr) {
			return manifest, markerErr
		}
	}
	if err != nil {
		return manifest, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, compactManifestAllowance+1))
	if err != nil {
		return manifest, err
	}
	if len(data) > compactManifestAllowance {
		return manifest, fmt.Errorf("manifest %q: %w", path, errCompactManifestSize)
	}
	// Reject unknown and duplicate keys at every level before trusting
	// the checkpoint as an inventory of owned policy files.
	if err := jsonv2.Unmarshal(data, &manifest, jsonv2.RejectUnknownMembers(true)); err != nil {
		return manifest, fmt.Errorf("decode manifest %q: %w", path, err)
	}
	if manifest.Rolling == nil || manifest.ActivatedAt.IsZero() {
		return manifest, fmt.Errorf("incompatible compact blocklist manifest %q", path)
	}
	return manifest, nil
}

// Write a fixed-width activation timestamp so preparing a revision and
// capturing it both reserve the same number of manifest bytes.
func compactManifestBytes(m compactManifest) ([]byte, error) {
	const activationLayout = "2006-01-02T15:04:05.000000000Z"
	wire := struct {
		compactManifest
		ActivatedAt string
	}{m, m.ActivatedAt.UTC().Format(activationLayout)}
	return json.Marshal(wire)
}

func (c *compactManager) admittedCompactManifestBytes(m compactManifest) ([]byte, error) {
	data, err := compactManifestBytes(m)
	if err != nil {
		return nil, err
	}
	if len(data) > compactManifestAllowance {
		return nil, errCompactManifestSize
	}
	if err := c.admitCheckpointManifest(uint64(len(data))); err != nil {
		return nil, err
	}
	return data, nil
}

// The caller serializes manifest commits. An unconfirmed rename disables
// writes before checkpoint finalization can wait for the builder lock.
func (c *compactManager) writeCompactManifest(m compactManifest) error {
	data, err := c.admittedCompactManifestBytes(m)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(c.dir, compactTempManifestPrefix+"*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	e := f.Close()
	if err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	d, err := os.Open(c.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	// Persist the referenced names before making the new manifest visible.
	// The builders and journal have already synced their file contents.
	if c.syncBeforeRename != nil {
		err = c.syncBeforeRename(d)
	} else {
		err = d.Sync()
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(c.dir, compactManifestName)); err != nil {
		return err
	}
	if c.syncDirectory != nil {
		err = c.syncDirectory(d)
	} else {
		err = d.Sync()
	}
	if err != nil {
		return c.disableCompactWrites(fmt.Errorf("%w: %s: %w", errCompactUncertainCommit, compactManifestName, err))
	}
	return nil
}

// A failed sweep is retried before the next rolling admission sample.
func (c *compactManager) sweepCompactFiles(stage string, closeErr error) {
	err := c.cleanupCompactFiles(false)
	if errors.Is(err, errCompactUncertainCommit) {
		return
	}
	c.cleanupPending = err != nil
	if err := errors.Join(closeErr, err); err != nil {
		zlog.Error("Compact blocklist cleanup failed", "stage", stage, "error", err.Error())
	}
}

func (c *compactManager) retryCompactCleanup() {
	if c.cleanupPending {
		c.sweepCompactFiles("retry", nil)
	}
}

// Caller excludes builders with mu (or has exclusive startup ownership).
// Shutdown keeps the durable artifacts and its journal generation and successors.
func (c *compactManager) cleanupCompactFiles(closing bool) error {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return err
	}
	var activeFiles, inflightFiles, readyFiles map[string]bool
	var active *compactset.Rolling
	c.checkpointMu.Lock()
	if !closing && c.failed != nil {
		err := c.failed
		c.checkpointMu.Unlock()
		return err
	}
	if !closing && c.manifest.Rolling != c.durable.manifest.Rolling {
		active = c.base
	}
	journal := c.durable.manifest.Journal
	journalPrefix, _, _ := compactJournalGeneration(journal)
	durableFiles := c.durable.files
	if !closing {
		if c.inflight != nil {
			inflightFiles = c.inflight.files
		}
		if c.readyCheckpoint != nil {
			readyFiles = c.readyCheckpoint.files
		}
	}
	// A capture after ReadDir cannot have created an entry in this list.
	writingManifest := c.inflight != nil
	c.checkpointMu.Unlock()
	if active != nil {
		activeFiles = compactRollingFiles(active)
	}
	var firstErr error
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() && compactset.IsScratchDir(name) {
			if err := os.RemoveAll(filepath.Join(c.dir, name)); err != nil && firstErr == nil {
				firstErr = err
			}
			continue
		}
		// A failed migration may leave new artifacts, but the v4 manifest
		// and journal are still authoritative until the atomic switch.
		if c.manifest.Rolling != nil && c.manifest.Rolling.Version == 4 && (compactset.IsV4Artifact(name) || strings.HasPrefix(name, compactJournalPrefix)) {
			continue
		}
		prefix, _, isJournal := compactJournalGeneration(name)
		retiredJournal := isJournal && (prefix != journalPrefix || name < journal)
		owned := retiredJournal || compactset.IsArtifact(name) || !writingManifest && compactTempManifest(name)
		if owned && !e.IsDir() && !durableFiles[name] && !activeFiles[name] && !inflightFiles[name] && !readyFiles[name] {
			if err := os.Remove(filepath.Join(c.dir, name)); err != nil && !os.IsNotExist(err) && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

const compactTempManifestPrefix = "manifest-"

// Temporary manifests have the decimal suffix chosen by os.CreateTemp.
func compactTempManifest(name string) bool {
	suffix, ok := strings.CutPrefix(name, compactTempManifestPrefix)
	if !ok || suffix == "" {
		return false
	}
	for i := range len(suffix) {
		b := suffix[i]
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}

const (
	compactAPIAdd            = "api-add"
	compactAPIRemove         = "api-remove"
	compactRollingLocalOwner = "operator-local"
)

const (
	compactAPIAddSlot = iota
	compactAPIRemoveSlot
	compactLocalSlot
	compactReservedOwners
)

const compactAPIRemoveBit uint64 = 1 << compactAPIRemoveSlot
const compactFeedOwners uint64 = 1<<64 - 1<<compactReservedOwners

type compactRollingSourceMetadata struct {
	ETag         string `json:",omitempty"`
	LastModified string `json:",omitempty"`
}

func compactRollingOwners(uris []string) []string {
	owners := make([]string, compactReservedOwners, len(uris)+compactReservedOwners)
	owners[compactAPIAddSlot], owners[compactAPIRemoveSlot], owners[compactLocalSlot] = compactAPIAdd, compactAPIRemove, compactRollingLocalOwner
	for _, uri := range uris {
		owners = append(owners, compactSourceID(uri))
	}
	slices.Sort(owners[compactReservedOwners:])
	return slices.Compact(owners)
}

func (c *compactManager) rollingOptions(uris []string) compactset.RollingOptions {
	return compactset.RollingOptions{Dir: c.dir, Owners: compactRollingOwners(uris)}
}

func (c *compactManager) checkRollingManifest(m compactManifest) (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("manifest %q: %w", filepath.Join(c.dir, compactManifestName), err)
		}
	}()
	if m.Rolling != nil {
		if m.Rolling.Version == 4 {
			err = compactset.CheckV4Layout(*m.Rolling)
		} else {
			err = m.Rolling.CheckLayout()
		}
		if err != nil {
			return err
		}
	}
	_, _, validJournal := compactJournalGeneration(m.Journal)
	if m.Rolling == nil ||
		len(m.RollingLocalSHA) != sha256.Size*2 || !compactLowerHex(m.RollingLocalSHA) ||
		!validJournal || len(m.Rolling.Owners) != compactReservedOwners+len(m.RollingSourceMetadata) {
		return fmt.Errorf("incompatible compact rolling state")
	}
	owners := m.Rolling.Owners
	if len(owners) > 64 || !slices.Equal(owners[:compactReservedOwners], []string{compactAPIAdd, compactAPIRemove, compactRollingLocalOwner}) {
		return fmt.Errorf("invalid compact rolling owner layout")
	}
	feeds := owners[compactReservedOwners:]
	for i, id := range feeds {
		if len(id) != sha256.Size*2 || !compactLowerHex(id) || i != 0 && feeds[i-1] >= id {
			return fmt.Errorf("invalid compact rolling feed owner")
		}
		if _, ok := m.RollingSourceMetadata[id]; !ok {
			return fmt.Errorf("invalid compact rolling source metadata for %s", id)
		}
	}
	return nil
}

// Sample all live owner counts once, only when comparing a potential shrink.
func (c *compactManager) rollingOwnerCount() func(string) (int, error) {
	var counts [64]int
	sampled := false
	return func(id string) (int, error) {
		slot := slices.Index(c.manifest.Rolling.Owners, id)
		if slot < 0 {
			return 0, nil
		}
		if !sampled {
			var err error
			counts, err = c.base.OwnerCounts(c.refreshContext)
			if err != nil {
				return 0, err
			}
			sampled = true
		}
		return counts[slot], nil
	}
}

// compactFeedFingerprint holds two seeded hashes of the unique keys, each
// combined with XOR so that a delta's changed keys turn the stored rules'
// hashes into the candidate's, and the unique key count.
type compactFeedFingerprint struct {
	xor1, xor2 uint64
	count      int
}

var compactFeedSeed1, compactFeedSeed2 = maphash.MakeSeed(), maphash.MakeSeed()

func (f *compactFeedFingerprint) add(key []byte) error {
	f.xor1 ^= compactFeedMix(maphash.Bytes(compactFeedSeed1, key))
	f.xor2 ^= compactFeedMix(maphash.Bytes(compactFeedSeed2, key))
	f.count++
	return nil
}

// compactFeedMix is the murmur3 finalizer. maphash can XOR the hashes of a long
// key's blocks together, so XORing its results directly would match two lists
// that swap blocks between keys.
func compactFeedMix(x uint64) uint64 {
	x ^= x >> 33
	x *= 0xff51afd7ed558ccd
	x ^= x >> 33
	x *= 0xc4ceb9fe1a85ec53
	return x ^ x>>33
}

func (c *compactManager) checkCompactFeedShrink(uris []string, uri, id string, before int, fingerprint compactFeedFingerprint) error {
	after := fingerprint.count
	if before > 0 && after < before-after {
		if prior, held := c.priorFeedShrinks[id]; !held || prior != fingerprint {
			if c.pendingFeedShrinks == nil {
				c.pendingFeedShrinks = make(map[string]compactFeedFingerprint)
			}
			c.pendingFeedShrinks[id] = fingerprint
			return compactFeedFailure{compactFeedError(uris, uri, fmt.Errorf(
				"feed shrunk from %d to %d rules; waiting for confirmation", before, after))}
		}
	}
	return nil
}

var errRollingNoFeedNames = compactFeedFailure{errors.New("no feed delivered any names")}

// Count heap pages still backed by the OS, including freed scratch that
// the scavenger hasn't returned yet. Sampling doesn't force a collection.
func rollingHeapBytes() uint64 {
	s := [...]metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
	}
	metrics.Read(s[:])
	return s[0].Value.Uint64() + s[1].Value.Uint64() + s[2].Value.Uint64()
}

// A full GC is expensive on routers. Only force one after a substantial
// increase, once the builder and its temporary buffers are out of scope.
func trimRollingHeap(before uint64) {
	if rollingHeapBytes() >= before+8<<20 {
		debug.FreeOSMemory()
	}
}

func (b *BlockList) buildRolling(refreshRemote bool, available, workspace uint64, first bool) error {
	defer trimRollingHeap(rollingHeapBytes())
	uris := b.cfg.BlockLists
	c := b.compact
	stage, message := "install", "Compact blocklist installed"
	previous := c.manifest.Rolling
	if first {
		stage, message = "first load", "Compact blocklist first load complete"
	} else if previous != nil {
		stage, message = "rebuild", "Compact blocklist rebuilt"
	}
	input := rollingInstallInput{manager: c, available: available}
	ledger := rollingLedger(workspace)
	fingerprint, err := b.compactLocalFingerprint(ledger)
	if err != nil {
		return err
	}
	opt := c.rollingOptions(uris)
	if first {
		// Empty or failed feeds may leave nothing to write.
		var admitWrite func(uint64, uint64) error
		opt.AdmitWrite = func(old, next uint64) error {
			if admitWrite == nil {
				var err error
				admitWrite, err = c.rollingWriteAdmission(stage)
				if err != nil {
					return err
				}
			}
			return admitWrite(old, next)
		}
	} else {
		opt.AdmitWrite, err = c.rollingWriteAdmission(stage)
		if err != nil {
			return err
		}
	}
	var memoryBytes, diskBytes uint64
	opt.AdmitRun = func(used, size uint64) bool {
		keep := b.keepRollingRun(workspace, used, size)
		if keep {
			memoryBytes += size
		} else {
			diskBytes += size
		}
		return keep
	}
	metadata := make(map[string]compactRollingSourceMetadata, len(uris))
	owners := make(map[string]func() (io.ReadCloser, error), len(uris)+compactReservedOwners)
	current := c.base
	if current != nil {
		defer func() {
			// A successful rebuild opens fresh mappings and closes current.
			if c.base == current {
				current.ReleasePages()
			}
		}()
	}
	var feedErrors []error
	var beforeFeed rollingInstallInput
	var feedURI, feedID string
	stored := func(id string) io.ReadCloser {
		_, feed := c.manifest.RollingSourceMetadata[id]
		if previous == nil || first && feed || !slices.Contains(previous.Owners, id) {
			return io.NopCloser(strings.NewReader(""))
		}
		return openCompactScanPipe(c.refreshContext, func(ctx context.Context, w io.Writer) error {
			return emitRollingOwner(ctx, input.wrap(w), current, id, nil)
		})
	}
	owners[compactRollingLocalOwner] = func() (io.ReadCloser, error) {
		if opt.FirstSegment != nil {
			// Keep the same local snapshot even if a large download forces a rebuild.
			return stored(compactRollingLocalOwner), nil
		}
		return openCompactScanPipe(c.refreshContext, func(ctx context.Context, w io.Writer) error {
			return b.emitRollingLocal(ctx, input.wrap(w), ledger, fingerprint)
		}), nil
	}
	for _, id := range [...]string{compactAPIAdd, compactAPIRemove} {
		owners[id] = func() (io.ReadCloser, error) { return stored(id), nil }
	}
	if current != nil && refreshRemote {
		// Only this build's results count for the next shrink check.
		c.pendingFeedShrinks = nil
		ownerCount := c.rollingOwnerCount()
		opt.CheckOwner = func(id string, keys func(func([]byte) error) error) error {
			if first || id != feedID {
				return nil
			}
			before, err := ownerCount(id)
			if err != nil || before == 0 {
				return err
			}
			var fingerprint compactFeedFingerprint
			if err := keys(fingerprint.add); err != nil {
				return err
			}
			return c.checkCompactFeedShrink(uris, feedURI, id, before, fingerprint)
		}
		opt.RetryOwner = func(id string, err error) io.ReadCloser {
			if !onlyCompactFeedFailures(err) {
				return nil
			}
			zlog.Warn("Keeping stored compact blocklist feed", "error", err.Error())
			feedErrors = append(feedErrors, err)
			input = beforeFeed
			metadata[id] = c.manifest.RollingSourceMetadata[id]
			return stored(id)
		}
		if first && fingerprint == c.manifest.RollingLocalSHA {
			_, retained := previous.RecordCounts()
			opt.FirstSegment = &compactset.RollingFirstSegment{Base: current, Owners: compactFeedOwners, MaxKeys: firstSegmentLimit(retained)}
			opt.CheckBuild = func(owners uint64) error {
				if owners&compactFeedOwners == 0 {
					return errRollingNoFeedNames
				}
				return nil
			}
		}
	}
	for _, uri := range uris {
		id := compactSourceID(uri)
		owners[id] = func() (io.ReadCloser, error) {
			next := c.manifest.RollingSourceMetadata[id]
			if !refreshRemote {
				metadata[id] = next
				return stored(id), nil
			}
			feedID = ""
			beforeFeed = input
			body, transport, err := requestCompactSource(c.refreshContext, uri, next)
			if err != nil {
				return nil, compactFeedFailure{compactFeedError(uris, uri, err)}
			}
			c.feedSucceeded = true
			metadata[id] = transport
			if body == nil {
				return stored(id), nil
			}
			if current != nil {
				feedURI, feedID = uri, id
			}
			return c.openRollingFeed(uris, uri, body, input.wrap), nil
		}
	}
	m, err := compactset.BuildRolling(c.refreshContext, opt, int64(workspace), owners, previous) //nolint:gosec // workspace is capped at 1 GiB
	if errors.Is(err, errRollingNoFeedNames) && onlyCompactFeedFailures(err) {
		return errors.Join(append(feedErrors, b.publishRollingMetadata(metadata, fingerprint))...)
	}
	if err != nil {
		return err
	}
	names, retained := m.RecordCounts()
	if err := c.checkRollingReplacement(stage+" publication", available, rollingInstallMemory(names, input.bytes), names, retained); err != nil {
		return err
	}
	open := func() (*compactset.Rolling, error) { return compactset.OpenRolling(c.refreshContext, opt, m) }
	if err := b.publishRolling(&m, metadata, fingerprint, open); err != nil {
		return err
	}
	if first {
		// Save the first feed names now, so they survive an offline restart.
		// After a failed save, wait as long as its retry would.
		c.checkpointMu.Lock()
		if soon := time.Now().Add(c.checkpointBackoff); soon.Before(c.checkpointDeadline) {
			c.checkpointDeadline = soon
			c.wakeCheckpoint()
		}
		c.checkpointMu.Unlock()
	}
	zlog.Info(message, "revision", m.Sequence, "rolling_keys", m.Count, "sort_memory_bytes", memoryBytes, "sort_disk_bytes", diskBytes)
	return errors.Join(feedErrors...)
}

// A failed feed keeps its rules. Local edits can take effect before the first download.
func (b *BlockList) refreshRolling(refreshRemote bool) error {
	c := b.compact
	if c.closed {
		return errCompactClosed
	}
	if err := c.writeError(); err != nil {
		return err
	}
	if err := c.refreshContext.Err(); err != nil {
		return err
	}
	var uris []string
	if refreshRemote {
		uris = b.cfg.BlockLists
		// A delta and its fallback rebuild belong to the same pass. Neither
		// may confirm a candidate first seen by the other.
		c.priorFeedShrinks = c.pendingFeedShrinks
		c.pendingFeedShrinks = nil
		defer func() { c.priorFeedShrinks = nil }()
	}
	c.retryCompactCleanup()
	// A refused startup migration leaves the old feeds in place. Apply local
	// deltas without trying to fetch or rebuild against the new owners.
	if !slices.Equal(c.manifest.Rolling.Owners, compactRollingOwners(b.cfg.BlockLists)) {
		_, err := b.refreshRollingDelta(nil)
		return err
	}
	first := false
	if len(uris) != 0 {
		named, err := c.base.HasNames(c.refreshContext, compactFeedOwners)
		if err != nil {
			return err
		}
		first = !named
		if first {
			// Apply local edits first so the feed segment only changes feed bits.
			uris = nil
		}
	}
	failedLocalWorkspace, err := b.refreshRollingDelta(uris)
	if err == nil && !first {
		return nil
	}
	localExhausted := failedLocalWorkspace != 0 && errors.Is(err, errCompactFeedWorking)
	if err != nil && !localExhausted && !errors.Is(err, errRollingRAM) && !errors.Is(err, errRollingChurn) {
		return err
	}
	if err := c.refreshContext.Err(); err != nil {
		return err
	}
	// All diff scratch is closed. Return unreachable arenas before sampling
	// a workspace for the fallback, not while both builders are alive.
	debug.FreeOSMemory()
	c.retryCompactCleanup()
	available, workspace, admissionErr := c.admitRolling(admitInstall, "rebuild")
	if admissionErr != nil {
		return errors.Join(err, admissionErr)
	}
	if localExhausted {
		if workspace <= failedLocalWorkspace {
			return err
		}
		err = c.rollingRAMError("refresh", err)
	}
	if !first {
		zlog.Info("Rebuilding compact blocklist", "reason", err.Error())
	}
	supersedesUndurable := c.manifest.Rolling != c.durable.manifest.Rolling
	buildErr := b.buildRolling(refreshRemote, available, workspace, first)
	buildFailed := buildErr != nil && !onlyCompactFeedFailures(buildErr)
	if buildFailed || supersedesUndurable {
		c.sweepCompactFiles("rebuild", nil)
	}
	if buildFailed {
		return errors.Join(err, buildErr)
	}
	return buildErr
}

// A nonzero failedLocalWorkspace is the budget exhausted by local input.
func (b *BlockList) refreshRollingDelta(uris []string) (failedLocalWorkspace uint64, err error) {
	c := b.compact
	var available uint64
	workspace := uint64(compactFeedWorkingLimit)
	var admissionErr error
	if len(uris) != 0 {
		available, workspace, admissionErr = c.admitRolling(admitRefresh, "refresh")
	}
	ledger := rollingLedger(workspace)
	fingerprint, err := b.compactLocalFingerprint(ledger)
	if len(uris) == 0 && (errors.Is(err, errCompactFeedWorking) || err == nil && fingerprint != c.manifest.RollingLocalSHA) {
		available, workspace, admissionErr = c.admitRolling(admitRefresh, "refresh")
		ledger = rollingLedger(workspace)
		if err != nil {
			if admissionErr != nil {
				return compactFeedWorkingLimit, errors.Join(admissionErr, err)
			}
			if workspace <= compactFeedWorkingLimit {
				return compactFeedWorkingLimit, err
			}
			fingerprint, err = b.compactLocalFingerprint(ledger)
		}
	}
	if errors.Is(err, errCompactFeedWorking) {
		return workspace, errors.Join(err, admissionErr)
	}
	if err != nil {
		return 0, err
	}
	localChanged := fingerprint != c.manifest.RollingLocalSHA
	if len(uris) == 0 && !localChanged {
		return 0, nil
	}
	var before uint64
	var refresh *compactset.RollingRefresh
	metadata := c.manifest.RollingSourceMetadata
	if len(uris) != 0 {
		metadata = make(map[string]compactRollingSourceMetadata, len(uris))
	}
	changes := make([]*compactset.RollingChange, 0, len(uris)+1)
	var adds, removes uint64
	diff := func(id string, open func() compactKeyPipe, check func(*compactset.RollingChange) error) error {
		if admissionErr != nil {
			return admissionErr
		}
		if refresh == nil {
			admitWrite, err := c.rollingWriteAdmission("refresh")
			if err != nil {
				return err
			}
			before = rollingHeapBytes()
			refresh = c.base.BeginRefresh(int64(workspace), admitWrite) //nolint:gosec // workspace is capped at 1 GiB
		}
		change, err := compactOwnerDiff(c.refreshContext, refresh, id, open())
		if err != nil {
			return err
		}
		if check != nil {
			if err := check(change); err != nil {
				if change != nil {
					err = errors.Join(err, change.Close())
				}
				return err
			}
		}
		if change == nil {
			return nil
		}
		adds = compactSizeAdd(adds, uint64(change.Adds))          //nolint:gosec // counts are nonnegative
		removes = compactSizeAdd(removes, uint64(change.Removes)) //nolint:gosec // counts are nonnegative
		changes = append(changes, change)
		ops := compactSizeAdd(adds, removes)
		if ops > rollingRefreshChurnLimit {
			return fmt.Errorf("%w: %d operations exceed %d", errRollingChurn, ops, rollingRefreshChurnLimit)
		}
		return nil
	}
	supersedesUndurable := false
	defer func() {
		var closeErr error
		for _, change := range changes {
			closeErr = errors.Join(closeErr, change.Close())
		}
		failed := err != nil && !onlyCompactFeedFailures(err)
		if failed || supersedesUndurable || closeErr != nil {
			c.sweepCompactFiles("refresh", closeErr)
		}
		if refresh != nil {
			// Resolve the live view under c.mu: publication may have closed
			// the predecessor, retaining only some of its mappings.
			c.base.ReleasePages()
		}
		// A fallback rebuild already collects before admission.
		if refresh != nil && !failed {
			trimRollingHeap(before)
		}
	}()
	if localChanged {
		if err := diff(compactRollingLocalOwner, func() compactKeyPipe {
			return openCompactScanPipe(c.refreshContext, func(ctx context.Context, w io.Writer) error {
				return b.emitRollingLocal(ctx, w, ledger, fingerprint)
			})
		}, nil); err != nil {
			if errors.Is(err, errCompactFeedWorking) {
				return workspace, err
			}
			return 0, err
		}
	}
	var feedErrors []error
	ownerCount := c.rollingOwnerCount()
	for _, uri := range uris {
		id := compactSourceID(uri)
		if _, seen := metadata[id]; seen {
			continue
		}
		next, ok := c.manifest.RollingSourceMetadata[id]
		if !ok {
			return 0, fmt.Errorf("unknown compact rolling source %s", id)
		}
		body, transport, err := requestCompactSource(c.refreshContext, uri, next)
		if err == nil {
			c.feedSucceeded = true
		}
		switch {
		case err != nil:
			err = compactFeedFailure{compactFeedError(b.cfg.BlockLists, uri, err)}
		case body != nil:
			opened := false
			err = diff(id, func() compactKeyPipe {
				opened = true
				return c.openRollingFeed(b.cfg.BlockLists, uri, body, nil)
			}, func(change *compactset.RollingChange) error {
				if change == nil || change.Removes <= change.Adds {
					return nil
				}
				before, err := ownerCount(id)
				if err != nil {
					return err
				}
				after := before - change.Removes + change.Adds
				if after >= before-after {
					return nil
				}
				var fingerprint compactFeedFingerprint
				if err := c.base.IterateOwner(c.refreshContext, id, fingerprint.add); err != nil {
					return err
				}
				if err := change.Iterate(c.refreshContext, fingerprint.add); err != nil {
					return err
				}
				fingerprint.count = after
				return c.checkCompactFeedShrink(b.cfg.BlockLists, uri, id, before, fingerprint)
			})
			if !opened {
				_ = body.Close()
			}
		}
		if err != nil {
			if ctxErr := c.refreshContext.Err(); ctxErr != nil {
				return 0, ctxErr
			}
			if !onlyCompactFeedFailures(err) {
				return 0, err
			}
			zlog.Warn("Keeping stored compact blocklist feed", "error", err.Error())
			feedErrors = append(feedErrors, err)
			transport = next
		}
		metadata[id] = transport
	}
	if len(changes) == 0 {
		return 0, errors.Join(append(feedErrors, b.publishRollingMetadata(metadata, fingerprint))...)
	}
	if err := c.refreshContext.Err(); err != nil {
		return 0, err
	}
	m, open, err := c.stageRollingRefresh("refresh", c.manifest.Rolling, refresh, changes, available, adds, compactSizeAdd(adds, removes))
	if err != nil {
		return 0, err
	}
	// The durable manifest pins its own files. Collect superseded files
	// that were never checkpointed so they cannot accumulate.
	supersedesUndurable = c.manifest.Rolling != c.durable.manifest.Rolling
	if err := b.publishRolling(&m, metadata, fingerprint, open); err != nil {
		return 0, err
	}
	zlog.Info("Compact blocklist updated", "revision", m.Sequence, "rolling_keys", m.Count)
	return 0, errors.Join(feedErrors...)
}

// publishRollingMetadata keeps the active policy and saves what else changed.
func (b *BlockList) publishRollingMetadata(metadata map[string]compactRollingSourceMetadata, fingerprint string) error {
	m := b.compact.manifest
	if fingerprint != m.RollingLocalSHA || !maps.Equal(metadata, m.RollingSourceMetadata) {
		if err := b.publishRolling(m.Rolling, metadata, fingerprint, nil); err != nil {
			return err
		}
	}
	zlog.Debug("Compact blocklist refresh unchanged")
	return nil
}

func (b *BlockList) publishRolling(rolling *compactset.RollingManifest, metadata map[string]compactRollingSourceMetadata, fingerprint string, open func() (*compactset.Rolling, error)) (err error) {
	c := b.compact
	if err = c.refreshContext.Err(); err != nil {
		return err
	}
	m := c.manifest
	m.Rolling = rolling
	m.RollingLocalSHA, m.RollingSourceMetadata = fingerprint, metadata
	if _, err = c.admittedCompactManifestBytes(m); err != nil {
		return err
	}
	if rolling == c.manifest.Rolling {
		return b.publishCompactRevision(m, c.base)
	}
	base, err := open()
	if err != nil {
		return fmt.Errorf("open compact rolling policy: %w", err)
	}
	defer func() {
		if err != nil {
			_ = base.Close()
		}
	}()
	return b.publishCompactRevision(m, base)
}

func (c *compactManager) stageRollingRefresh(stage string, previous *compactset.RollingManifest, refresh *compactset.RollingRefresh, changes []*compactset.RollingChange, available, growth, ops uint64) (compactset.RollingManifest, func() (*compactset.Rolling, error), error) {
	names, retained := previous.RecordCounts()
	working := rollingRefreshMemory(names, ops)
	if err := c.checkRollingReplacement(stage+" apply", available, working, compactSizeAdd(names, growth), compactSizeAdd(retained, ops)); err != nil {
		return compactset.RollingManifest{}, nil, err
	}
	if err := c.refreshContext.Err(); err != nil {
		return compactset.RollingManifest{}, nil, err
	}
	update, err := refresh.Apply(c.refreshContext, changes)
	if err != nil {
		return compactset.RollingManifest{}, nil, err
	}
	m := update.Manifest()
	names, retained = m.RecordCounts()
	if err := c.checkRollingReplacement(stage+" publication", available, working, names, retained); err != nil {
		return compactset.RollingManifest{}, nil, err
	}
	return m, func() (*compactset.Rolling, error) { return update.Open(c.refreshContext) }, nil
}

func emitRollingOwner(ctx context.Context, w io.Writer, base *compactset.Rolling, owner string, edits map[string]bool) error {
	out := bufio.NewWriterSize(w, 64<<10)
	if base != nil {
		if err := base.IterateOwner(ctx, owner, func(key []byte) error {
			if _, edited := edits[string(key)]; edited {
				return nil
			}
			if _, err := out.Write(key); err != nil {
				return err
			}
			return out.WriteByte('\n')
		}); err != nil {
			return err
		}
	}
	for key, add := range edits {
		if err := ctx.Err(); err != nil {
			return err
		}
		if add != (owner == compactAPIAdd) {
			continue
		}
		if _, err := out.WriteString(key); err != nil {
			return err
		}
		if err := out.WriteByte('\n'); err != nil {
			return err
		}
	}
	return out.Flush()
}

type compactKeyPipe struct {
	*io.PipeReader
	done   <-chan struct{}
	cancel context.CancelFunc
}

func (p compactKeyPipe) Close() error {
	if p.cancel != nil {
		p.cancel()
	}
	_ = p.PipeReader.Close()
	<-p.done
	return nil
}

// The consumer must close the pipe exactly once, even on failure.
func openCompactKeyPipe(emit func(io.Writer) error, cancel context.CancelFunc) compactKeyPipe {
	r, w := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = w.CloseWithError(emit(w))
	}()
	return compactKeyPipe{r, done, cancel}
}

func openCompactScanPipe(parent context.Context, emit func(context.Context, io.Writer) error) compactKeyPipe {
	ctx, cancel := context.WithCancel(parent)
	return openCompactKeyPipe(func(w io.Writer) error { return emit(ctx, w) }, cancel)
}

func compactOwnerDiff(ctx context.Context, refresh *compactset.RollingRefresh, id string, pipe compactKeyPipe) (*compactset.RollingChange, error) {
	// Close and join even if Diff stops reading early.
	defer pipe.Close()
	change, err := refresh.Diff(ctx, id, pipe)
	if err == nil && change.Adds == 0 && change.Removes == 0 {
		return nil, change.Close()
	}
	return change, err
}
