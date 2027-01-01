package blocklist

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/semihalev/sdns/config"
	"github.com/semihalev/zlog/v2"
)

const (
	testDomain = "www.google.com"
)

// Drive map-mode startup without scheduling New's background refresh.
func mapFixture(cfg *config.Config) *BlockList {
	b := &BlockList{cfg: cfg, m: map[string]bool{}, wild: map[string]bool{}, w: map[string]bool{}}
	b.loadInitial()
	return b
}

// checkNoUnfinishedFiles wants the given number of folders for unfinished
// files, with nothing but the marker inside.
func checkNoUnfinishedFiles(t *testing.T, root string, folders int) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	owned := 0
	for _, e := range entries {
		dir := filepath.Join(root, e.Name())
		if !isUnfinishedDir(dir) {
			continue
		}
		owned++
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 1 {
			t.Errorf("%s: got %v, error %v; want only the marker", dir, files, err)
		}
	}
	if owned != folders {
		t.Errorf("got %d folders for unfinished files, want %d", owned, folders)
	}
}

func Test_UpdateBlocklists(t *testing.T) {
	logger := zlog.NewStructured()
	logger.SetWriter(zlog.StdoutTerminal())
	logger.SetLevel(zlog.LevelDebug)
	zlog.SetDefault(logger)

	// A directory of this test's own. The shared one under TempDir kept
	// whatever earlier runs had downloaded, so this passed on a machine that
	// already had lists lying about and proved nothing on a clean one.
	cfg := new(config.Config)
	cfg.BlockListDir = t.TempDir()
	cfg.Whitelist = append(cfg.Whitelist, testDomain)
	cfg.Blocklist = append(cfg.Blocklist, testDomain)

	// Served locally rather than fetched from a third party: the list this
	// used to download could change or disappear, and a blocklist test has
	// no business depending on someone else's repository being up.
	var served, failed atomic.Int32
	list := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served.Add(1)
		_, _ = io.WriteString(w, "0.0.0.0 ads.example.\n0.0.0.0 tracker.example.\n")
	}))
	defer list.Close()

	// A source that fails must not take the whole update down with it.
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		failed.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer broken.Close()

	var malformed atomic.Int32
	longRow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		malformed.Add(1)
		_, _ = io.WriteString(w, strings.Repeat("x", bufio.MaxScanTokenSize+1)+"\n")
	}))
	defer longRow.Close()

	cfg.BlockLists = []string{longRow.URL, list.URL, broken.URL}
	b := mapFixture(cfg)
	userFile := filepath.Join(cfg.BlockListDir, "mine.1.tmp")
	if err := os.WriteFile(userFile, []byte("mine.test"), 0o600); err != nil {
		t.Fatal(err)
	}

	b.fetchBlocklist()
	if got := served.Load(); got != 1 {
		t.Fatalf("the working list was requested %d times, want once", got)
	}
	if got := failed.Load(); got != 1 {
		t.Fatalf("the failing list was requested %d times, want once", got)
	}
	if got := malformed.Load(); got != 1 {
		t.Fatalf("the malformed list was requested %d times, want once", got)
	}

	// The entries from the source that worked are in place, and the source
	// that failed did not prevent them from being loaded.
	for _, blocked := range []string{"ads.example.", "tracker.example."} {
		if !b.Exists(blocked) {
			t.Errorf("%s was served by the working list but is not blocked", blocked)
		}
	}
	checkNoUnfinishedFiles(t, cfg.BlockListDir, 1)
	if err := b.readBlocklists(); err != nil {
		t.Fatalf("read blocklists: %v", err)
	}
	if data, err := os.ReadFile(userFile); err != nil || string(data) != "mine.test" || !b.Exists("mine.test") { //nolint:gosec // G304 - test temp file
		t.Fatalf("user list not retained and loaded: %q, error %v", data, err)
	}
}

func TestDownloadedListsKeepScanOrder(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := "example.org"
		if r.URL.Path == "/child" {
			name = "ads.example.org"
		}
		_, _ = io.WriteString(w, name)
	})
	first, last := httptest.NewServer(handler), httptest.NewServer(handler)
	defer first.Close()
	defer last.Close()
	if fileNameForHost(first.Listener.Addr().String()) > fileNameForHost(last.Listener.Addr().String()) {
		first, last = last, first
	}
	b := mapFixture(&config.Config{BlockListDir: t.TempDir(), BlockLists: []string{last.URL + "/parent", first.URL + "/child"}})
	b.fetchBlocklist()
	if !b.Remove("example.org") {
		t.Fatal("parent not loaded")
	}
	if !b.Exists("ads.example.org") {
		t.Error("removing the parent also removed a name with its own row")
	}
}

func TestBlockListPersistLocal(t *testing.T) {
	dir := t.TempDir()
	b := mapFixture(&config.Config{BlockListDir: dir})
	if !b.Set("api.test") || !b.Set("second.test") {
		t.Fatal("API add refused")
	}
	if data, err := os.ReadFile(filepath.Join(dir, "local")); err != nil || !strings.Contains(string(data), "\napi.test.\n") { //nolint:gosec // G304 - test temp file
		t.Fatalf("saved list %q, error %v", data, err)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Name() != "local" && !isUnfinishedDir(filepath.Join(dir, f.Name())) {
			t.Errorf("unexpected file %q", f.Name())
		}
	}
	checkNoUnfinishedFiles(t, dir, 1)
}

// TestFileNameForHost pins that a host is turned into something every
// filesystem will accept. A list configured with an explicit port used to
// produce a name Windows refuses, and the download was dropped with only a
// log line to show for it.
func TestFileNameForHost(t *testing.T) {
	hosts := []string{
		"lists.example",
		"lists.example:8080",
		// Sanitising alone would fold this onto the one above, and two
		// concurrent downloads would then truncate each other's file.
		"lists.example_8080",
		"127.0.0.1:51542",
		"[::1]:53",
		"con",
		strings.Repeat("very-long-host.", 20) + "example",
	}

	seen := make(map[string]string, len(hosts))
	for _, host := range hosts {
		name := fileNameForHost(host)

		if strings.ContainsAny(name, `:/\<>"|?*`) {
			t.Errorf("fileNameForHost(%q) = %q, which not every filesystem accepts", host, name)
		}
		if len(name) > 96 {
			t.Errorf("fileNameForHost(%q) is %d characters", host, len(name))
		}
		if other, clash := seen[name]; clash {
			t.Errorf("%q and %q both map to %q", other, host, name)
		}
		seen[name] = host
	}
}
