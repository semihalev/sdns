package blocklist

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestCompactFeedHTTP1(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	server.StartTLS()
	defer server.Close()

	transport := compactHTTPClient.Transport.(*http.Transport).Clone()
	// Trust the test server, but keep offering the protocols used in production.
	transport.TLSClientConfig.RootCAs = server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	client := &http.Client{Transport: transport}
	defer client.CloseIdleConnections()
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Proto != "HTTP/1.1" || resp.TLS.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("got %s after negotiating %q", resp.Proto, resp.TLS.NegotiatedProtocol)
	}
}

func TestCompactFeedHeaderLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Padding", strings.Repeat("x", 256<<10))
		_, _ = io.WriteString(w, "feed.test\n")
	}))
	defer server.Close()
	body, _, err := requestCompactSource(t.Context(), server.URL, compactRollingSourceMetadata{})
	if body != nil {
		_ = body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "response headers exceeded") {
		t.Fatalf("oversized headers: %v", err)
	}
}

func TestCompactFeedEmptyGzip(t *testing.T) {
	var compressed bytes.Buffer
	if err := gzip.NewWriter(&compressed).Close(); err != nil {
		t.Fatal(err)
	}
	for _, framing := range []string{"length", "chunked", "close"} {
		t.Run(framing, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Connection", "close")
				// net/http sets Content-Length for a small buffered response.
				switch framing {
				case "chunked":
					w.Header().Set("Transfer-Encoding", "chunked")
				case "close":
					w.Header().Set("Transfer-Encoding", "identity")
				}
				_, _ = w.Write(compressed.Bytes())
			}))
			defer server.Close()
			body, _, err := requestCompactSource(t.Context(), server.URL, compactRollingSourceMetadata{})
			if err != nil {
				t.Fatal(err)
			}
			n, err := io.Copy(io.Discard, body)
			if err = errors.Join(err, body.Close()); err != nil || n != 0 {
				t.Fatalf("empty gzip: %d bytes, %v", n, err)
			}
		})
	}
}

func TestCompactFeedFraming(t *testing.T) {
	const partial = "partial.test\n"
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	_, _ = io.WriteString(z, partial)
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	const modified = "Wed, 21 Oct 2015 07:28:00 GMT"
	for _, tc := range []struct {
		name, header, data, wantErr string
	}{
		{"short", "Content-Length: 100\r\n", partial, "unexpected EOF"},
		{"chunked", "Transfer-Encoding: chunked\r\n", fmt.Sprintf("%x\r\n%s\r\n", len(partial), partial), "unexpected EOF"},
		{"close", "", partial, "no Content-Length"},
		{"cut gzip", "Content-Encoding: gzip\r\n", compressed.String()[:compressed.Len()-1], "unexpected EOF"},
		{"no gzip data", "Content-Encoding: gzip\r\n", "", "unexpected EOF"},
		{"complete gzip", "Content-Encoding: gzip\r\n", compressed.String(), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var updating atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !updating.Load() {
					w.Header().Set("ETag", `"saved"`)
					w.Header().Set("Last-Modified", modified)
					_, _ = io.WriteString(w, "kept.test\n")
					return
				}
				// Bypass net/http's automatic length and final chunk.
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nConnection: close\r\nETag: \"new\"\r\n%s\r\n%s", tc.header, tc.data)
			}))
			defer server.Close()
			cfg := compactConfig(t)
			cfg.BlockLists = []string{server.URL}
			b := compactFixture(t, cfg)
			updating.Store(true)
			err := b.refreshCompact(true)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				rollingExpect(t, b, true, "partial.test")
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("refresh = %v, want %s", err, tc.wantErr)
			}
			for i := range 2 {
				if i != 0 {
					b = reopenCompactFixture(t, b)
				}
				rollingExpect(t, b, true, "kept.test")
				rollingExpect(t, b, false, "partial.test")
				meta := b.compact.manifest.RollingSourceMetadata[compactSourceID(server.URL)]
				if meta.ETag != `"saved"` || meta.LastModified != modified {
					t.Fatalf("validators changed to %q, %q", meta.ETag, meta.LastModified)
				}
			}
		})
	}
}

func TestCompactFeedProgress(t *testing.T) {
	for _, tc := range []struct {
		name  string
		bytes int // sent every 100 ms for a minute of virtual time
	}{
		{"2 Mbit/s", 25000},
		{"stalled", 0},
		{"trickle", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, server := net.Pipe()
				transport := compactHTTPClient.Transport.(*http.Transport).Clone()
				transport.Proxy = nil
				transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
					return conn, nil
				}
				client := &http.Client{Transport: transport}
				defer client.CloseIdleConnections()
				go func() {
					defer server.Close()
					if _, err := http.ReadRequest(bufio.NewReader(server)); err != nil {
						t.Error(err)
						return
					}
					_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 15000000\r\nConnection: close\r\n\r\n")
					if tc.bytes == 0 {
						// A fast start must not bank more than 30 seconds.
						_, _ = server.Write(make([]byte, 256<<10))
						_, _ = io.Copy(io.Discard, server) // Wait for client cancellation.
						return
					}
					tick := time.NewTicker(100 * time.Millisecond)
					defer tick.Stop()
					buf := make([]byte, tc.bytes)
					for range 600 {
						select {
						case <-t.Context().Done():
							return
						case <-tick.C:
						}
						if _, err := server.Write(buf); err != nil {
							return
						}
					}
				}()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://feed.test/", nil)
				if err != nil {
					t.Fatal(err)
				}
				_, body, err := doCompactFeedRequest(client, req)
				if err != nil {
					t.Fatal(err)
				}
				defer body.Close()
				start := time.Now()
				n, err := io.Copy(io.Discard, body)
				if tc.bytes == 25000 {
					if err != nil || n != 15_000_000 {
						t.Fatalf("steady transfer: %d bytes, %v", n, err)
					}
				} else if elapsed := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || elapsed < 30*time.Second || elapsed > 31*time.Second {
					t.Fatalf("transfer ended after %v: %v", elapsed, err)
				}
			})
		})
	}
}

func TestCompactFeedSteadyDownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, w := io.Pipe()
		defer r.Close()
		go func() {
			defer w.Close()
			buf := make([]byte, 128<<10)
			for range 65 {
				time.Sleep(time.Second)
				if _, err := w.Write(buf); err != nil {
					return
				}
			}
		}()
		client := &http.Client{Transport: compactFeedTransport(func(r2 *http.Request) (*http.Response, error) {
			return &http.Response{Request: r2, StatusCode: http.StatusOK, Body: r}, nil
		})}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://feed.test/", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, body, err := doCompactFeedRequest(client, request)
		if err != nil {
			t.Fatal(err)
		}
		defer body.Close()
		if _, err := io.Copy(io.Discard, body); err != nil {
			t.Fatal(err)
		}
	})
}

func TestCompactConfirmationDelay(t *testing.T) {
	var delay time.Duration
	for _, minutes := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60, 0, 1} {
		delay = compactConfirmationDelay(delay, minutes != 0)
		if delay != minutes*time.Minute {
			t.Fatalf("delay = %v, want %d min", delay, minutes)
		}
	}
}
