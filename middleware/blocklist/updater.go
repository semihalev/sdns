package blocklist

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/internal/atomicfile"
	"github.com/semihalev/zlog/v2"
)

// hostCounter tracks download counts for each host in a type-safe way.
type hostCounter struct {
	mu     sync.RWMutex
	counts map[string]*atomic.Int64
}

func newHostCounter() *hostCounter {
	return &hostCounter{
		counts: make(map[string]*atomic.Int64),
	}
}

func (h *hostCounter) increment(host string) int64 {
	h.mu.RLock()
	counter, exists := h.counts[host]
	h.mu.RUnlock()

	if exists {
		return counter.Add(1)
	}

	// Need to create new counter
	h.mu.Lock()
	defer h.mu.Unlock()

	// Double-check after acquiring write lock
	if counter, exists := h.counts[host]; exists {
		return counter.Add(1)
	}

	// Create new counter starting at 1
	counter = &atomic.Int64{}
	counter.Store(1)
	h.counts[host] = counter
	return 1
}

const blocklistHTTPTimeout = 30 * time.Second

var (
	timesSeen = newHostCounter()

	// httpClient is a shared HTTP client with reasonable timeout.
	httpClient = &http.Client{
		Timeout: blocklistHTTPTimeout,
	}
)

// maxBlocklistBytes caps the size of a single downloaded blocklist.
// 200 MiB is well above the largest real-world aggregated blocklists
// (Steven Black ~5 MiB, OISD ~15 MiB, URLhaus full ~30 MiB) while
// stopping a runaway or hostile remote from filling disk.
const maxBlocklistBytes = 200 << 20

// sdns keeps unfinished downloads and saves in a folder it creates in the list
// directory, where a finished save can be renamed into place. Only the marker
// shows that sdns created a folder. Any other folder is the user's, whatever
// its name: it is loaded and never changed.
const (
	unfinishedPrefix = ".sdns-tmp-"
	unfinishedMarker = ".sdns-owned"
)

// unfinishedText is the marker's content. It names the folder, so the marker in
// a renamed or copied folder is not valid. It is a comment, so a cut-off marker
// adds no rules.
func unfinishedText(dir string) string {
	return "# sdns keeps unfinished blocklist files in " + filepath.Base(dir) + " and removes this folder at startup.\n"
}

// isUnfinishedDir reports whether sdns created dir, an entry of the list
// directory, for unfinished files.
func isUnfinishedDir(dir string) bool {
	if !strings.HasPrefix(filepath.Base(dir), unfinishedPrefix) {
		return false
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return false
	}
	marker, want := filepath.Join(dir, unfinishedMarker), unfinishedText(dir)
	info, err := os.Lstat(marker)
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(want)) {
		return false
	}
	text, err := os.ReadFile(marker) //nolint:gosec // G304 - path in the configured list directory
	return err == nil && string(text) == want
}

// ensureUnfinishedDir returns the folder for unfinished files. A new one is
// marked before anything else is written to it.
func (b *BlockList) ensureUnfinishedDir() (string, error) {
	b.unfinishedMu.Lock()
	defer b.unfinishedMu.Unlock()
	if b.unfinished != "" && isUnfinishedDir(b.unfinished) {
		return b.unfinished, nil
	}
	dir, err := os.MkdirTemp(b.cfg.BlockListDir, unfinishedPrefix+"*")
	if err != nil {
		return "", err
	}
	if err := markUnfinishedDir(dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	b.unfinished = dir
	return dir, nil
}

// markUnfinishedDir syncs the marker and its folder, so a power cut does not
// keep an unfinished file but lose the marker. Not every filesystem can sync a
// folder or change its mode, so those two steps may fail.
func markUnfinishedDir(dir string) error {
	// Compact mode may run as another user and has to recognize the folder.
	_ = os.Chmod(dir, 0755) //nolint:gosec // G302 - the files inside keep their own modes

	f, err := os.OpenFile(filepath.Join(dir, unfinishedMarker), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644) //nolint:gosec // G302, G304 - marker without private data
	if err != nil {
		return err
	}
	_ = f.Chmod(0644) // whatever the umask
	_, err = f.WriteString(unfinishedText(dir))
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	_ = atomicfile.SyncDir(dir)
	return err
}

// cleanUnfinished removes the folders that stopped processes left behind.
func (b *BlockList) cleanUnfinished() {
	entries, err := os.ReadDir(b.cfg.BlockListDir)
	if err != nil {
		return // reported when the lists are read
	}
	for _, e := range entries {
		dir := filepath.Join(b.cfg.BlockListDir, e.Name())
		if !isUnfinishedDir(dir) {
			continue
		}
		// Read-only list directories can still serve local rules.
		if err := removeUnfinishedDir(dir); err != nil && !errors.Is(err, os.ErrPermission) && !errors.Is(err, syscall.EROFS) {
			zlog.Warn("Unfinished blocklist cleanup failed", "dir", dir, "error", err.Error())
		}
	}
}

// removeUnfinishedDir removes the marker last. Without it, files left by an
// interrupted cleanup would be loaded as the user's.
func removeUnfinishedDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() == unfinishedMarker {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	_ = atomicfile.SyncDir(dir)
	return os.RemoveAll(dir)
}

// loadInitial applies configured whitelist/blocklist entries and
// reads any existing local blocklist files. Runs synchronously
// from New so filtering is active before the first query.
func (b *BlockList) loadInitial() {
	if b.cfg.BlockListDir == "" {
		b.cfg.BlockListDir = filepath.Join(b.cfg.Directory, "blacklists")
	}

	b.mu.Lock()
	for _, entry := range b.cfg.Whitelist {
		b.w[dns.CanonicalName(entry)] = true
	}
	b.configured = b.cfg.Blocklist
	b.mu.Unlock()

	for _, entry := range b.cfg.Blocklist {
		b.set(entry)
	}

	if _, err := os.Stat(b.cfg.BlockListDir); err == nil {
		b.cleanUnfinished()
		if err := b.readBlocklists(); err != nil {
			zlog.Warn("Read local blocklists failed", "dir", b.cfg.BlockListDir, "error", err.Error())
		}
	}
}

// refreshRemote downloads remote blocklists and re-reads the
// directory to merge the refreshed entries. Runs as a goroutine
// so New can return once local state is loaded.
func (b *BlockList) refreshRemote() {
	<-time.After(time.Second)

	if _, err := os.Stat(b.cfg.BlockListDir); os.IsNotExist(err) {
		if err := os.Mkdir(b.cfg.BlockListDir, 0750); err != nil {
			zlog.Error("Create blocklist directory failed", "error", err.Error())
			return
		}
	}

	b.fetchBlocklist()

	if err := b.readBlocklists(); err != nil {
		zlog.Error("Read blocklists after refresh failed", "dir", b.cfg.BlockListDir, "error", err.Error())
	}
}

func (b *BlockList) downloadBlocklist(uri, name string) (path string, err error) {
	dir, err := b.ensureUnfinishedDir()
	if err != nil {
		return "", err
	}
	filePath := filepath.Join(dir, name)

	output, err := os.Create(filePath) //nolint:gosec // G304 - path from config, not user input
	if err != nil {
		return "", fmt.Errorf("error creating file: %w", err)
	}

	// Only hand complete downloads to the parser.
	defer func() {
		if closeErr := output.Close(); closeErr != nil && err == nil {
			path, err = "", fmt.Errorf("error closing file: %w", closeErr)
		}
		if err != nil {
			if rmErr := os.Remove(filePath); rmErr != nil && !os.IsNotExist(rmErr) {
				zlog.Warn("Partial blocklist cleanup failed", "path", filePath, "error", rmErr.Error())
			}
		}
	}()

	response, err := httpClient.Get(uri)
	if err != nil {
		return "", fmt.Errorf("error downloading source: %w", err)
	}
	defer response.Body.Close()

	// Check response status
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected status code: %d", response.StatusCode)
	}

	// Cap the download so a runaway or malicious remote can't fill
	// disk. Reading one byte past the cap distinguishes "exactly at
	// the cap" from "oversize" so we can fail loudly instead of
	// silently truncating.
	n, err := io.Copy(output, io.LimitReader(response.Body, maxBlocklistBytes+1))
	if err != nil {
		return "", fmt.Errorf("error copying output: %w", err)
	}
	if n > maxBlocklistBytes {
		return "", fmt.Errorf("blocklist exceeds %d bytes", maxBlocklistBytes)
	}

	return filePath, nil
}

// fileNameForHost makes a URL host safe to use as a file name, and keeps
// distinct hosts distinct.
//
// A host carrying a port, "lists.example:8080", spells a name Windows
// refuses to create, and the download was then discarded with only a log
// line, so a list configured with an explicit port silently never loaded
// there. Replacing the offending characters fixes that but is not
// injective: "lists.example:8080" and "lists.example_8080" would collapse
// onto one name and two concurrent downloads would truncate each other's
// file. The digest keeps them apart, and also settles reserved names like
// "con" and hosts too long to be a filename.
func fileNameForHost(host string) string {
	sum := sha256.Sum256([]byte(host))
	return fmt.Sprintf("%s-%x", sanitizeHostLabel(host), sum[:6])
}

// sanitizeHostLabel keeps the readable part of a file name within what every
// filesystem accepts. It is a label, not an identity, fileNameForHost
// appends the digest that makes the name unique.
func sanitizeHostLabel(host string) string {
	const maxLabel = 48

	label := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9', r == '.', r == '-':
			return r
		}
		return '_'
	}, host)

	if len(label) > maxLabel {
		label = label[:maxLabel]
	}
	return label
}

func (b *BlockList) fetchBlocklist() {
	var wg sync.WaitGroup
	downloads := make([]string, len(b.cfg.BlockLists))

	for i, uri := range b.cfg.BlockLists {
		u, err := url.Parse(uri)
		if err != nil {
			zlog.Error("Invalid blocklist URL", "uri", uri, "error", err.Error())
			continue
		}

		host := u.Host
		if host == "" {
			zlog.Error("Invalid blocklist URL: missing host", "uri", uri)
			continue
		}

		// Atomically increment the counter using our type-safe counter
		count := timesSeen.increment(host)
		fileName := fmt.Sprintf("%s.%d.tmp", fileNameForHost(host), count)

		wg.Add(1)
		go func() {
			defer wg.Done()

			zlog.Info("Fetching blacklist", "uri", uri)
			path, err := b.downloadBlocklist(uri, fileName)
			if err != nil {
				zlog.Error("Fetching blacklist", "uri", uri, "error", err.Error())
				return
			}
			downloads[i] = path
		}()
	}

	wg.Wait()
	// A name is skipped if its parent is already blocked, so the order matters
	// once the parent is removed. Keep the order of a directory scan.
	slices.Sort(downloads)
	for _, path := range downloads {
		if path == "" {
			continue
		}
		if err := b.readBlocklist(path); err != nil {
			zlog.Error("Read downloaded blocklist failed", "path", path, "error", err.Error())
		}
		if err := os.Remove(path); err != nil {
			zlog.Warn("Downloaded blocklist cleanup failed", "path", path, "error", err.Error())
		}
	}
}

func (b *BlockList) readBlocklists() error {
	zlog.Info("Loading blocked domains...", "path", b.cfg.BlockListDir)

	if _, err := os.Stat(b.cfg.BlockListDir); os.IsNotExist(err) {
		zlog.Warn("Path not found, skipping...", "path", b.cfg.BlockListDir)
		return nil
	}

	root := filepath.Clean(b.cfg.BlockListDir)
	err := filepath.Walk(b.cfg.BlockListDir, func(path string, f os.FileInfo, walkErr error) error {
		// When Walk reports an error (unreadable dir, concurrent
		// removal, permission flip), f may be nil. Log and skip
		// that entry instead of dereferencing nil and panicking
		// the background updater.
		if walkErr != nil {
			zlog.Warn("Skipping blocklist path", "path", path, "error", walkErr.Error())
			return nil
		}
		if f == nil {
			return nil
		}
		if f.IsDir() {
			if path != b.cfg.BlockListDir && filepath.Dir(path) == root && b.skipUnfinishedDir(path) {
				return filepath.SkipDir
			}
			return nil
		}
		return b.readBlocklist(path)
	})

	if err != nil {
		return fmt.Errorf("error walking location: %w", err)
	}

	zlog.Info("Blocked domains loaded", "total", b.Length())

	return nil
}

// skipUnfinishedDir waits for a folder being created to get its marker.
func (b *BlockList) skipUnfinishedDir(dir string) bool {
	b.unfinishedMu.Lock()
	defer b.unfinishedMu.Unlock()
	return isUnfinishedDir(dir)
}

func (b *BlockList) readBlocklist(path string) error {
	file, err := os.Open(path) //nolint:gosec // G304 - local list or download
	if err != nil {
		return fmt.Errorf("error opening file: %w", err)
	}
	defer file.Close()
	if err := b.parseHostFile(file); err != nil {
		return fmt.Errorf("error parsing hostfile: %w", err)
	}
	return nil
}

func (b *BlockList) parseHostFile(file *os.File) error {
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		line = strings.TrimSpace(line)

		// Skip comments and empty lines
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Handle inline comments using strings.Cut
		if domain, _, found := strings.Cut(line, "#"); found {
			line = strings.TrimSpace(domain)
		}

		// Parse hosts file format (IP domain)
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		// hosts-style "<ip> <name> [name...]" lines can list
		// multiple aliases; take every name field. For a bare
		// domain line, fields[0] is itself the name. An inline
		// "#" starts a trailing comment.
		var names []string
		if len(fields) == 1 {
			names = fields
		} else {
			names = fields[1:]
		}
		for _, n := range names {
			if strings.HasPrefix(n, "#") {
				break
			}
			canonical := dns.CanonicalName(n)
			if !b.Exists(canonical) {
				b.set(canonical)
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error scanning hostfile: %w", err)
	}

	return nil
}
