package blocklist

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/config"
	"github.com/semihalev/sdns/internal/compactset"
	"github.com/semihalev/zlog/v2"
)

func (b *BlockList) runCompactRefresh() {
	c := b.compact
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	interval := b.cfg.BlocklistRefreshInterval.Duration
	const lastStartupRetry = 32 * time.Second
	retry := time.Second
	var confirmation time.Duration
	for {
		var err error
		var pending, feedSucceeded bool
		select {
		case <-timer.C:
			c.mu.Lock()
			err = b.refreshRolling(true)
			compactHTTPClient.CloseIdleConnections()
			pending = len(c.pendingFeedShrinks) != 0
			feedSucceeded = c.feedSucceeded
			c.finishCompactBuilder()
			if err != nil && !onlyCompactFeedFailures(err) &&
				(c.refreshContext.Err() == nil || errors.Is(err, errCompactUncertainCommit)) {
				c.logRefreshFailure(err)
			}
		case <-c.refreshContext.Done():
			return
		}
		if c.refreshContext.Err() != nil || len(b.cfg.BlockLists) == 0 {
			return
		}
		// Wait after each pass rather than queueing overlapping refreshes.
		wait := interval
		// The configured interval already spaces out confirmations, and
		// waiting longer would also delay the other feeds.
		confirmation = compactConfirmationDelay(confirmation, pending && interval == 0)
		switch {
		case err == nil || feedSucceeded && !compactFeedBrokeOff(err):
			// A confirmation still needs a download that may fail.
			if !pending {
				retry = 0
			}
		case retry > 0 && retry <= lastStartupRetry:
			// At startup this server may not be listening as the system's
			// resolver yet, or a connection may break. Retry early for those,
			// without making it a steady-state poll.
			if wait <= 0 || retry < wait {
				wait = retry
			}
			retry *= 2
		}
		if pending {
			// A reduced feed needs a later pass to confirm it, and not one
			// so soon that it reads the same half-written file.
			wait = max(wait, time.Minute, confirmation)
		}
		if wait <= 0 {
			if err != nil {
				zlog.Warn("Compact blocklist refresh stopped until restart", "blocklist_refresh_interval", "0s")
			}
			return
		}
		timer.Reset(wait)
	}
}

func compactConfirmationDelay(previous time.Duration, pending bool) time.Duration {
	if !pending {
		return 0
	}
	return min(time.Hour, max(time.Minute, 2*previous))
}

func compactSourceID(uri string) string {
	sum := sha256.Sum256([]byte(uri))
	return fmt.Sprintf("%x", sum)
}

func (c *compactManager) logRefreshFailure(err error) {
	active, durable := c.compactPolicyAges()
	zlog.Error("Compact blocklist refresh failed", "error", err.Error(), "active_policy_age", active.String(), "last_durable_policy_age", durable.String())
}

func compactFeedError(uris []string, uri string, err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = compactFeedRequestError{urlErr}
	}
	var host string
	if u, parseErr := url.Parse(uri); parseErr == nil {
		host = u.Host
	}
	return fmt.Errorf("blocklists[%d] %s: %w", slices.Index(uris, uri)+1, host, err)
}

type compactFeedFailure struct{ cause error }

func (e compactFeedFailure) Error() string { return e.cause.Error() }
func (e compactFeedFailure) Unwrap() error { return e.cause }

// A stream error may be joined with an unrelated scratch cleanup error.
func onlyCompactFeedFailures(err error) bool {
	switch err := err.(type) {
	case compactFeedFailure:
		return true
	case interface{ Unwrap() []error }:
		for _, cause := range err.Unwrap() {
			if !onlyCompactFeedFailures(cause) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// compactFeedInterrupted marks a response whose body could not be read to its end.
type compactFeedInterrupted struct{ error }

func (e compactFeedInterrupted) Unwrap() error { return e.error }

// Another download can only help if nothing but the feeds failed.
func compactFeedBrokeOff(err error) bool {
	var interrupted compactFeedInterrupted
	return onlyCompactFeedFailures(err) && errors.As(err, &interrupted)
}

func (c *compactManager) openRollingFeed(uris []string, uri string, body *compactFeedHTTPBody) compactKeyPipe {
	return openCompactKeyPipe(func(w io.Writer) error {
		skipped, err := c.emitRollingResponse(w, body)
		err = errors.Join(err, body.Close())
		if skipped != 0 && err == nil {
			zlog.Warn("Skipped rows or names in compact blocklist; it accepts plain names and hosts rows", "feed_id", compactSourceID(uri), "rows", skipped)
		}
		if err != nil {
			err = compactFeedFailure{compactFeedError(uris, uri, err)}
		}
		return err
	}, body.cancel)
}

// A redirect failure can contain a complete Location, even after unwrapping
// url.Error. Only render details from known transport errors.
type compactFeedRequestError struct{ cause *url.Error }

func (e compactFeedRequestError) Error() string {
	cause := e.cause.Err
	switch {
	case errors.Is(cause, context.DeadlineExceeded):
		return context.DeadlineExceeded.Error()
	case errors.Is(cause, context.Canceled):
		return context.Canceled.Error()
	case errors.Is(cause, http.ErrSchemeMismatch):
		return http.ErrSchemeMismatch.Error()
	}
	var dnsErr *net.DNSError
	if errors.As(cause, &dnsErr) {
		if dnsErr.IsNotFound {
			return "DNS name not found"
		}
		if dnsErr.Timeout() {
			return "DNS lookup timed out"
		}
		return "DNS lookup failed"
	}
	switch err := cause.(type) {
	case syscall.Errno:
		return err.Error()
	case *net.OpError:
		var errno syscall.Errno
		if errors.As(err.Err, &errno) {
			return err.Op + ": " + errno.Error()
		}
		if err.Timeout() {
			return "network operation timed out"
		}
		return "network operation failed"
	case *tls.CertificateVerificationError, x509.HostnameError, x509.UnknownAuthorityError, x509.CertificateInvalidError:
		return "TLS certificate verification failed"
	case tls.RecordHeaderError, tls.AlertError:
		return "TLS handshake failed: " + err.Error()
	case net.Error:
		if err.Timeout() {
			return "network operation timed out"
		}
	}
	return "feed request failed"
}
func (e compactFeedRequestError) Unwrap() error { return e.cause }

func requestCompactSource(ctx context.Context, uri string, meta compactRollingSourceMetadata) (*compactFeedHTTPBody, compactRollingSourceMetadata, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, meta, err
	}
	if meta.ETag != "" {
		request.Header.Set("If-None-Match", meta.ETag)
	}
	if meta.LastModified != "" {
		request.Header.Set("If-Modified-Since", meta.LastModified)
	}
	// Transparent decoding hides Content-Length on close-delimited connections.
	request.Header.Set("Accept-Encoding", "gzip")
	response, body, err := doCompactFeedRequest(compactHTTPClient, request)
	if err != nil {
		return nil, meta, err
	}
	tag := compactHTTPETag(response.Header.Get("ETag"))
	modified := compactHTTPLastModified(response.Header.Get("Last-Modified"))
	conditional := response.Request != nil && (response.Request.Header.Get("If-None-Match") != "" ||
		response.Request.Header.Get("If-Modified-Since") != "")
	compressed := strings.EqualFold(response.Header.Get("Content-Encoding"), "gzip")
	framed := response.ContentLength >= 0 || len(response.TransferEncoding) != 0
	switch {
	case response.StatusCode == http.StatusNotModified && conditional:
		if tag != "" {
			meta.ETag = tag
		}
		if modified != "" {
			meta.LastModified = modified
		}
		return nil, meta, body.Close()
	case response.StatusCode == http.StatusNotModified:
		err = fmt.Errorf("304 without a conditional request")
	case response.StatusCode != http.StatusOK:
		err = fmt.Errorf("unexpected status %d", response.StatusCode)
	case !compressed && response.ContentLength > maxBlocklistBytes:
		err = fmt.Errorf("blocklist exceeds %d bytes", maxBlocklistBytes)
	case !compressed && !framed:
		err = errors.New("cannot detect a truncated blocklist: response has no Content-Length, chunked encoding or gzip trailer")
	default:
		if compressed {
			body.body = &compactGzipBody{ReadCloser: body.body, framed: framed}
		}
		meta.ETag, meta.LastModified = tag, modified
		return body, meta, nil
	}
	_ = body.Close()
	return nil, meta, err
}

// Allow two 1 KiB JSON values per owner in the checkpoint envelope.
func compactHTTPETag(value string) string {
	const limit = 1 << 10
	value = strings.Trim(value, " \t")
	tag := strings.TrimPrefix(value, "W/")
	if len(tag) < 2 || tag[0] != '"' || tag[len(tag)-1] != '"' || len(value) > limit-2 || !utf8.ValidString(value) {
		return ""
	}
	for i := 1; i < len(tag)-1; i++ {
		if b := tag[i]; b <= ' ' || b == '"' || b == 0x7f {
			return ""
		}
	}
	encoded, _ := json.Marshal(value)
	if len(encoded) > limit {
		return ""
	}
	return value
}

func compactHTTPLastModified(value string) string {
	if len(value) > 1<<10 {
		return ""
	}
	value = strings.Trim(value, " \t")
	if value == "" {
		return ""
	}
	for _, layout := range [...]string{http.TimeFormat, time.RFC850, time.ANSIC} {
		t, err := time.ParseInLocation(layout, value, time.UTC)
		if err != nil {
			continue
		}
		// Unknown zone abbreviations parse with a fabricated zero offset.
		if zone, _ := t.Zone(); zone == "GMT" || zone == "UTC" {
			return t.UTC().Format(http.TimeFormat)
		}
		break
	}
	return ""
}

// HTTP/2 can buffer 4 MiB per stream while the builder processes names.
// Keep proxy settings and connection reuse without that read-ahead.
var compactHTTPClient = func() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxResponseHeaderBytes = 256 << 10
	// Replace the cloned config, which already offers "h2".
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetHTTP1(true)
	return &http.Client{Transport: transport}
}()

// The client deadline would also run while blocklist processing is not reading the body.
// Count only Do (including redirects) and time spent inside response body reads.
func doCompactFeedRequest(client *http.Client, request *http.Request) (*http.Response, *compactFeedHTTPBody, error) {
	ctx, cancel := context.WithCancel(request.Context())
	request = request.WithContext(ctx)
	body := &compactFeedHTTPBody{cancel: cancel, remaining: blocklistHTTPTimeout}
	started := time.Now()
	body.timer = time.AfterFunc(body.remaining, cancel)
	response, err := client.Do(request)
	inTime := body.stop(started)
	if err != nil {
		cancel()
		// net/http already closed any response returned with an error.
		if !inTime {
			err = context.DeadlineExceeded
		}
		return nil, nil, err
	}
	if !inTime {
		_ = response.Body.Close()
		return nil, nil, context.DeadlineExceeded
	}
	body.body = response.Body
	return response, body, nil
}

type compactFeedHTTPBody struct {
	body      io.ReadCloser
	cancel    context.CancelFunc
	timer     *time.Timer
	remaining time.Duration
}

// Create the reader on the first Read, so that waiting for the gzip header
// counts against the download's time limit.
type compactGzipBody struct {
	io.ReadCloser
	reader *gzip.Reader
	framed bool
}

func (b *compactGzipBody) Read(p []byte) (int, error) {
	if b.reader == nil {
		reader, err := gzip.NewReader(b.ReadCloser)
		if err == io.EOF && !b.framed {
			// The connection was lost before the first gzip member.
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return 0, err
		}
		b.reader = reader
	}
	return b.reader.Read(p)
}

func (b *compactFeedHTTPBody) stop(started time.Time) bool {
	b.remaining -= time.Since(started)
	if !b.timer.Stop() || b.remaining <= 0 {
		b.remaining = 0
		b.cancel()
		return false
	}
	return true
}

func (b *compactFeedHTTPBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, context.DeadlineExceeded
	}
	started := time.Now()
	// Only rearm a timer that stop successfully disarmed; a callback that
	// already started can never race a later read using this timer.
	b.timer.Reset(b.remaining)
	n, err := b.body.Read(p)
	if !b.stop(started) {
		err = context.DeadlineExceeded
	} else {
		// Earn a second per 128 KiB decoded. Even a 200 MiB list can
		// buy at most 1600 extra seconds, never bank more than 30.
		b.remaining = min(blocklistHTTPTimeout, b.remaining+time.Duration(n)*time.Second/(128<<10))
	}
	// Text wrongly labelled as gzip is no better on a second download.
	if err != nil && err != io.EOF && !errors.Is(err, gzip.ErrHeader) {
		err = compactFeedInterrupted{err}
	}
	return n, err
}

func (b *compactFeedHTTPBody) Close() error {
	b.cancel()
	return b.body.Close()
}

type compactFeedReader struct {
	r   io.Reader
	ctx context.Context
}

func (r compactFeedReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// Fail the pipe before EOF on an invalid, truncated
// or oversized transfer. The builder never accepts a partial inventory.
func (c *compactManager) emitRollingResponse(out io.Writer, body io.Reader) (int, error) {
	limited := &io.LimitedReader{R: body, N: maxBlocklistBytes + 1}
	input := compactFeedReader{r: limited, ctx: c.refreshContext}
	writer := bufio.NewWriterSize(out, 64<<10) // covered by compactStreamMemory
	skipped, err := scanRollingHosts(input, writer, false)
	if limited.N == 0 {
		return skipped, fmt.Errorf("blocklist exceeds %d bytes", maxBlocklistBytes)
	}
	if err != nil {
		return skipped, err
	}
	if err = writer.Flush(); err != nil {
		return skipped, err
	}
	return skipped, c.refreshContext.Err()
}

func scanRollingHosts(input io.Reader, out *bufio.Writer, local bool) (skipped int, err error) {
	reader := bufio.NewReaderSize(input, bufio.MaxScanTokenSize)
	usable := false
rows:
	for firstRow, eof := true, false; !eof; firstRow = false {
		line, readErr := reader.ReadSlice('\n')
		long := readErr == bufio.ErrBufferFull
		if readErr != nil && readErr != io.EOF && !long {
			return skipped, readErr
		}
		eof = readErr == io.EOF
		if firstRow {
			line = bytes.TrimPrefix(line, []byte("\ufeff"))
		}
		line, rest, _ := bytes.Cut(bytes.TrimSpace(line), []byte{'#'})
		// "site.test##.ad" hides an element on a page in Adblock lists. It does
		// not block the site. Hosts rows may still end in a "##" comment.
		element := len(line) != 0 && bytes.HasPrefix(bytes.TrimLeft(rest, "@?$%"), []byte{'#'}) && bytes.IndexFunc(line, unicode.IsSpace) < 0
		line = bytes.TrimSpace(line)
		if !local && !usable && len(line) != 0 && (line[0] == '<' || line[0] == '{' || line[0] == '[' && rollingJSONArrayStart(line)) {
			return skipped + 1, fmt.Errorf("feed returned an HTML, XML, or JSON document")
		}
		if long {
			// Only the start of an oversized row is checked; the row is dropped.
			skipped++
			for readErr == bufio.ErrBufferFull {
				_, readErr = reader.ReadSlice('\n')
			}
			if readErr != nil && readErr != io.EOF {
				return skipped, readErr
			}
			eof = readErr == io.EOF
			continue
		}
		if len(line) == 0 {
			continue
		}
		// Adblock headers and comments hold words, not names to block.
		if element || line[0] == '!' || line[0] == '[' || !local && line[0] == '<' {
			skipped++
			continue
		}
		if !local {
			if !rollingIPAddress(line) {
				if done, err := writeRollingPlainName(out, line); err != nil {
					return skipped, err
				} else if done {
					usable = true
					continue
				}
			}
		}
		var first []byte
		for first = range bytes.FieldsSeq(line) {
			break
		}
		names := bytes.TrimSpace(line[len(first):])
		if (len(names) == 0) == rollingIPAddress(first) {
			skipped++
			continue
		}
		if len(names) == 0 {
			names = first
		}
		valid := validRollingName
		if local {
			valid = func(field []byte) bool { return utf8.Valid(field) && !hasOtherListSyntax(field) }
		}
		// Validate the whole row before writing any of its aliases.
		for field := range bytes.FieldsSeq(names) {
			if !valid(field) {
				skipped++
				continue rows
			}
		}
		oversized := false
		for field := range bytes.FieldsSeq(names) {
			// Drop only the long name, as the conversion from version 4 does.
			if local && (len(field) > compactset.MaxKey || len(field) == compactset.MaxKey && !dns.IsFqdn(string(field))) {
				oversized = true
				continue
			}
			if err := emitRollingName(out, field, local); err != nil {
				return skipped, err
			}
		}
		if oversized {
			skipped++
		}
		usable = true
	}
	if !local && !usable && skipped != 0 {
		return skipped, fmt.Errorf("feed has no plain names or hosts rows (%d skipped rows)", skipped)
	}
	return skipped, nil
}

// A bracketed line opens a JSON array if three tokens decode or the line ends
// first, even inside a token cut short at a '#'.
func rollingJSONArrayStart(line []byte) bool {
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber() // a number beyond float64 is still JSON
	for range 3 { // "[", the first value or "]", and what follows it
		if _, err := d.Token(); err != nil {
			return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		}
	}
	return true
}

// rollingIPAddress accepts what may start a hosts row. Some lists shorten
// 0.0.0.0 to 0.
func rollingIPAddress(field []byte) bool {
	// Avoid building a netip parse error for ordinary domain rows.
	first, last := field[0], field[len(field)-1]
	if len(field) == 1 && first == '0' {
		return true
	}
	if (first < '0' || first > '9' || last < '0' || last > '9') && bytes.IndexByte(field, ':') < 0 {
		return false
	}
	_, err := netip.ParseAddr(string(field))
	return err == nil
}

// otherListSyntax marks characters of Adblock, dnsmasq, Unbound, zone file and
// URL rows. Such rows would load as names that never match a query, or worse,
// turn a word like "in" into a rule for a top-level domain.
var otherListSyntax = [256]bool{'"': true, '$': true, ':': true, ';': true, '=': true, '^': true, '|': true}

func hasOtherListSyntax(field []byte) bool {
	for i := 0; i < len(field); i++ {
		if field[i] == '\\' {
			i++ // an escaped character is part of the name
		} else if otherListSyntax[field[i]] {
			return true
		}
	}
	return false
}

func validRollingName(field []byte) bool {
	if !utf8.Valid(field) || hasOtherListSyntax(field) {
		return false
	}
	name := string(field)
	_, ok := dns.IsDomainName(name)
	return ok && dns.IsFqdn(dns.Fqdn(name))
}

func emitRollingName(out *bufio.Writer, field []byte, local bool) error {
	if !local {
		if done, err := writeRollingPlainName(out, field); done || err != nil {
			return err
		}
	}
	if _, err := out.WriteString(dns.CanonicalName(string(field))); err != nil {
		return err
	}
	return out.WriteByte('\n')
}

// Check for a single plain ASCII name and lowercase it directly into the
// buffered writer. Hosts rows, escapes and non-ASCII use the full parser.
func writeRollingPlainName(out *bufio.Writer, field []byte) (bool, error) {
	const dnsPresentationLimit = 256 // dns.IsDomainName's unescaped wire-length limit
	if len(field) > dnsPresentationLimit {
		return false, nil
	}
	if out.Available() < len(field)+2 {
		if err := out.Flush(); err != nil {
			return false, err
		}
	}
	record := out.AvailableBuffer()[:len(field)]
	label := 0
	for i, ch := range field {
		switch {
		case ch == '\\' || ch >= 0x80 || ch == ' ' || ch >= '\t' && ch <= '\r' || otherListSyntax[ch]:
			return false, nil
		case ch == '.':
			if label == 0 && len(field) != 1 {
				return false, nil
			}
			label = 0
		default:
			label++
			if label == 64 {
				return false, nil
			}
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
		}
		record[i] = ch
	}
	if label != 0 {
		if len(field) == dnsPresentationLimit {
			return false, nil
		}
		record = append(record, '.')
	}
	_, err := out.Write(append(record, '\n'))
	return true, err
}

const compactLocalEmitBuffer = 64 << 10 // covered by compactStreamMemory

func (b *BlockList) emitRollingLocal(ctx context.Context, out io.Writer, ledger *compactFeedLedger, fingerprint string) error {
	h := newCompactLocalHash()
	writer := bufio.NewWriterSize(out, compactLocalEmitBuffer)
	err := walkCompactFeedLocal(ctx, b.cfg.BlockListDir, b.compact.dir, ledger, func(path string, f *os.File, info os.FileInfo) error {
		frameCompactLocalFile(h, path, info.Size())
		skipped, err := scanRollingHosts(compactFeedReader{r: io.TeeReader(f, h), ctx: ctx}, writer, true)
		if skipped != 0 && err == nil {
			zlog.Warn("Skipped rows or names in compact blocklist; it accepts plain names and hosts rows", "path", path, "rows", skipped)
		}
		return err
	})
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != fingerprint {
		return fmt.Errorf("local blocklist files changed during compact replacement")
	}
	return writer.Flush()
}

// Preserve filepath.Walk's lexical traversal for the local feed
// fingerprint, without loading an unbounded directory listing. The fixed
// read batch and file-read buffers belong to compactStreamMemory; retained
// directory entries and paths are charged before growth.
func walkCompactFeedLocal(ctx context.Context, dir, state string, l *compactFeedLedger, visit func(string, *os.File, os.FileInfo) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Follow the configured root. Inside it, follow symlinks only to files.
	root, info, stateInfo, err := config.ResolveCompactBlocklistRoots(state, dir, true)
	if err != nil {
		return fmt.Errorf("local blocklist directory %q: %w", dir, err)
	}
	if root == "" {
		return nil
	}
	var rootPrefix string
	if root != dir && root != "." {
		rootPrefix = root
		if !os.IsPathSeparator(root[len(root)-1]) {
			rootPrefix += string(os.PathSeparator)
		}
	}
	var walk func(string, os.FileInfo) error
	walk = func(path string, info os.FileInfo) error {
		if !info.IsDir() {
			// Left by an interrupted download or save in map mode.
			if unfinishedList(root, path, info) {
				return nil
			}
			target := path
			if info.Mode()&os.ModeSymlink != 0 {
				var err error
				target, err = filepath.EvalSymlinks(path)
				if err != nil {
					return err
				}
				info, err = os.Stat(target)
				if err != nil {
					return err
				}
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			// Keep the logical path in the fingerprint.
			logical := path
			if root != dir {
				logical = filepath.Join(dir, path[len(rootPrefix):])
			}
			f, st, err := openCompactLocalFile(target)
			if err != nil || f == nil {
				return err
			}
			err = visit(logical, f, st)
			if closeErr := f.Close(); err == nil {
				err = closeErr
			}
			if err != nil {
				return fmt.Errorf("read local blocklist %q: %w", path, err)
			}
			return nil
		}
		used := l.used
		defer func() { l.used = used }()
		names, err := compactFeedLocalNames(ctx, path, l, stateInfo)
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return err
			}
			cost := len(path) + 1 + compactFeedKeyCost(name)
			if err := l.reserve(cost); err != nil {
				return err
			}
			child := filepath.Join(path, name)
			info, err := os.Lstat(child)
			if err == nil {
				err = walk(child, info)
			}
			l.used -= cost
			if err != nil {
				return err
			}
		}
		return nil
	}
	return walk(root, info)
}

func compactFeedLocalNames(ctx context.Context, path string, l *compactFeedLedger, state os.FileInfo) (names []string, err error) {
	f, err := openCompactFeedDirectory(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
	}()
	if info, err := f.Stat(); err != nil {
		return nil, err
	} else if os.SameFile(info, state) {
		return nil, fmt.Errorf("local blocklist directory %q is the compact state directory", path)
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		batch, readErr := f.Readdirnames(32)
		if readErr != nil && readErr != io.EOF {
			return nil, readErr
		}
		for _, name := range batch {
			if err := l.reserve(compactFeedKeyCost(name)); err != nil {
				return nil, err
			}
			names = append(names, name)
		}
		if readErr == io.EOF {
			slices.Sort(names)
			return names, nil
		}
	}
}

func (b *BlockList) compactLocalFingerprint(l *compactFeedLedger) (string, error) {
	ctx := b.compact.refreshContext
	h := newCompactLocalHash()
	var buf [32 << 10]byte
	err := walkCompactFeedLocal(ctx, b.cfg.BlockListDir, b.compact.dir, l, func(path string, f *os.File, info os.FileInfo) error {
		frameCompactLocalFile(h, path, info.Size())
		return copyCompactFingerprint(ctx, h, f, buf[:])
	})
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// newCompactLocalHash starts with a version. Change it when scanRollingHosts
// starts to read local rows differently, so that unchanged files are read again.
func newCompactLocalHash() hash.Hash {
	h := sha256.New()
	h.Write([]byte("rows 2:"))
	return h
}

func frameCompactLocalFile(h io.Writer, path string, size int64) {
	fmt.Fprintf(h, "%d:%s:%d:", len(path), path, size)
}

func copyCompactFingerprint(ctx context.Context, dst io.Writer, src io.Reader, buf []byte) error {
	_, err := io.CopyBuffer(dst, compactFeedReader{r: src, ctx: ctx}, buf)
	return err
}
