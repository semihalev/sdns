package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/semihalev/sdns/internal/metric"
)

func refused(err error) bool {
	var transportErr *quic.TransportError
	return errors.As(err, &transportErr) && transportErr.ErrorCode == quic.ConnectionRefused
}

// firstInitial is the first datagram a QUIC client sends, its ClientHello
// made too long for one packet, so the datagram alone never lets a
// server finish reading it.
func firstInitial(t *testing.T) []byte {
	t.Helper()
	sink, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer sink.Close()

	protos := []string{http3.NextProtoH3}
	for i := range 16 {
		protos = append(protos, fmt.Sprintf("%0100d", i))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _ = quic.DialAddr(ctx, sink.LocalAddr().String(), &tls.Config{NextProtos: protos}, nil) //nolint:gosec // never completes
	}()

	buf := make([]byte, 2048)
	_ = sink.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := sink.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no Initial from the client: %v", err)
	}
	return buf[:n]
}

// A connection counts from its first packet, so one whose ClientHello
// never finishes arriving takes a place too, for as long as the server
// keeps its handshake state. Past half the bound, only a client that
// answers a Retry is counted.
func TestDoH3ConnectionCapCountsHandshakes(t *testing.T) {
	certs := &fakeCerts{cfg: minimalTLSConfig(t)}
	httpOK := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	d := newDOH3Listener([]string{"127.0.0.1:0"}, httpOK, certs, resourcePlan{doh3Conns: 4})
	addr := serveListener(t, d)[0]

	// sendHalf sends one half handshake from a socket of its own, so
	// each is a connection of its own.
	sendHalf := func() net.Conn {
		half, err := net.Dial("udp", addr)
		if err != nil {
			t.Fatalf("dial udp: %v", err)
		}
		t.Cleanup(func() { _ = half.Close() })
		if _, err := half.Write(firstInitial(t)); err != nil {
			t.Fatalf("send Initial: %v", err)
		}
		return half
	}

	// Under half the bound, a half handshake is let in and counted.
	for want := int64(1); want <= 2; want++ {
		sendHalf()
		for deadline := time.Now().Add(3 * time.Second); d.conns.Load() != want; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("a connection whose ClientHello is half sent was not counted: %d held, want %d", d.conns.Load(), want)
			}
		}
	}

	// From half the bound, an Initial without a token gets a Retry and
	// takes no place: spoofed Initials cannot fill the rest.
	half := sendHalf()
	buf := make([]byte, 2048)
	_ = half.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := half.Read(buf)
	if err != nil {
		t.Fatalf("no reply to an Initial past half the bound: %v", err)
	}
	if n == 0 || buf[0]&0x80 == 0 || (buf[0]&0x30)>>4 != 3 {
		t.Fatalf("reply to an Initial past half the bound is not a Retry: first byte %#x", buf[0])
	}
	if got := d.conns.Load(); got != 2 {
		t.Fatalf("%d connections held after a Retry, want 2", got)
	}

	// A client that receives at its address passes the Retry.
	insecure := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // loopback test server
	rt := &http3.Transport{TLSClientConfig: insecure}
	defer rt.Close()
	resp, err := (&http.Client{Transport: rt, Timeout: 3 * time.Second}).Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("a real client past half the bound: %v", err)
	}
	_ = resp.Body.Close()
}

// dohHTTPErrors reads dns_doh_http_errors_total for code out of the
// default registry: the counter is unexported in package doh.
func dohHTTPErrors(code string) float64 {
	metric.FlushAll()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		return 0
	}
	for _, f := range families {
		if f.GetName() != "dns_doh_http_errors_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "code" && l.GetValue() == code {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

// Requests beyond the plan's jobs are answered 503 at once instead of
// being held, whatever the connection's stream limit allows.
func TestDoH3RequestCap(t *testing.T) {
	certs := &fakeCerts{cfg: minimalTLSConfig(t)}
	entered, release := make(chan struct{}, 1), make(chan struct{})
	blocking := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		entered <- struct{}{}
		<-release
	})
	addr := serveListener(t, newDOH3Listener([]string{"127.0.0.1:0"}, blocking, certs, resourcePlan{doh3Conns: 4, doh3Jobs: 1}))[0]
	// A failure must not leave the handler holding the drain open.
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	insecure := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // loopback test server
	rt := &http3.Transport{TLSClientConfig: insecure}
	defer rt.Close()
	c := &http.Client{Transport: rt, Timeout: 3 * time.Second}

	first := make(chan error, 1)
	go func() {
		resp, err := c.Get("https://" + addr + "/")
		if err == nil {
			_ = resp.Body.Close()
		}
		first <- err
	}()
	select {
	case <-entered:
	case err := <-first:
		t.Fatalf("the first request ended before its handler ran: %v", err)
	}

	before := dohHTTPErrors("503")
	resp, err := c.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("second request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("second request: status %d, want 503", resp.StatusCode)
	}
	// The refusal is a DoH error like any other: a page on another
	// origin can read it, and the error metric counts it.
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("503 Access-Control-Allow-Origin = %q, want *", got)
	}
	if got := dohHTTPErrors("503") - before; got != 1 {
		t.Fatalf("dns_doh_http_errors_total{code=503} rose by %v, want 1", got)
	}

	unblock()
	if err := <-first; err != nil {
		t.Fatalf("first request: %v", err)
	}
}

// A request whose body stalls holds its slot only until the read
// deadline: the next request is served, not answered 503.
func TestDoH3StalledBodyGivesSlotBack(t *testing.T) {
	certs := &fakeCerts{cfg: minimalTLSConfig(t)}
	readBody := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
	})
	d := newDOH3Listener([]string{"127.0.0.1:0"}, readBody, certs, resourcePlan{doh3Conns: 4, doh3Jobs: 1})
	d.readTimeout = 200 * time.Millisecond
	addr := serveListener(t, d)[0]

	insecure := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // loopback test server
	rt := &http3.Transport{TLSClientConfig: insecure}
	defer rt.Close()
	c := &http.Client{Transport: rt, Timeout: 3 * time.Second}

	// The body's first bytes arrive, the rest never does. The client has
	// no timeout of its own: only the server may end the request.
	body, stall := io.Pipe()
	defer stall.Close()
	go func() {
		resp, err := (&http.Client{Transport: rt}).Post("https://"+addr+"/", "application/dns-message", body)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	if _, err := stall.Write([]byte{0, 1}); err != nil {
		t.Fatalf("write body: %v", err)
	}
	for deadline := time.Now().Add(3 * time.Second); len(d.jobs) != 1; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the stalled request never took the slot")
		}
	}

	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		resp, err := c.Get("https://" + addr + "/")
		if err != nil {
			t.Fatalf("next request: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a stalled body kept the slot: next request got %d", resp.StatusCode)
		}
	}
}

// Once Shutdown starts, a new connection is refused while a request
// already being served still gets its answer.
func TestDoH3ShutdownRefusesNewConnections(t *testing.T) {
	certs := &fakeCerts{cfg: minimalTLSConfig(t)}
	entered, release := make(chan struct{}, 1), make(chan struct{})
	blocking := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		entered <- struct{}{}
		<-release
	})
	d := newDOH3Listener([]string{"127.0.0.1:0"}, blocking, certs, resourcePlan{doh3Conns: 4, doh3Jobs: 1})
	addr := serveListener(t, d)[0]
	// A failure must not leave the handler holding the drain open.
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	insecure := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // loopback test server
	rt := &http3.Transport{TLSClientConfig: insecure}
	defer rt.Close()
	first := make(chan error, 1)
	go func() {
		resp, err := (&http.Client{Transport: rt, Timeout: 5 * time.Second}).Get("https://" + addr + "/")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				err = fmt.Errorf("status %d", resp.StatusCode)
			}
		}
		first <- err
	}()
	select {
	case <-entered:
	case err := <-first:
		t.Fatalf("the first request ended before its handler ran: %v", err)
	}

	shut := make(chan error, 1)
	go func() { shut <- d.Shutdown(context.Background()) }()

	// Serving goes false once every accept loop has stopped; past that
	// no one accepts a connection, so none may finish a handshake.
	for deadline := time.Now().Add(3 * time.Second); d.Serving(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the accept loops did not stop at shutdown")
		}
	}
	h3 := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}} //nolint:gosec // loopback test server
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	conn, err := quic.DialAddr(ctx, addr, h3, nil)
	cancel()
	if err == nil {
		_ = conn.CloseWithError(0, "")
		t.Fatal("a new connection completed its handshake during shutdown")
	}

	unblock()
	if err := <-first; err != nil {
		t.Fatalf("the request in flight at shutdown: %v", err)
	}
	if err := <-shut; err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

// A request stream that never sends its headers is reset once the header
// timeout passes, instead of being held while the connection lives.
func TestDoH3StalledHeadersAreReset(t *testing.T) {
	certs := &fakeCerts{cfg: minimalTLSConfig(t)}
	httpOK := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	d := newDOH3Listener([]string{"127.0.0.1:0"}, httpOK, certs, resourcePlan{doh3Conns: 1})
	d.headerTimeout = 100 * time.Millisecond
	addr := serveListener(t, d)[0]

	h3 := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}} //nolint:gosec // loopback test server
	conn, err := quic.DialAddr(context.Background(), addr, h3, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.CloseWithError(0, "") }()
	str, err := conn.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// The start of a HEADERS frame (type 0x01, 16 bytes long) and none
	// of its body: the server takes the stream and waits for the rest.
	if _, err := str.Write([]byte{0x01, 0x10}); err != nil {
		t.Fatal(err)
	}
	_ = str.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = str.Read(make([]byte, 1))
	var streamErr *quic.StreamError
	if !errors.As(err, &streamErr) {
		t.Fatalf("a stream without headers read %v, want it reset", err)
	}
}

// GHSA-mx7p-r4hr-m2jx: the DoH3 listener holds at most the plan's
// connections. One past the bound is refused, and a connection that
// closes gives its place back.
func TestDoH3ConnectionCap(t *testing.T) {
	certs := &fakeCerts{cfg: minimalTLSConfig(t)}
	httpOK := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	addr := serveListener(t, newDOH3Listener([]string{"127.0.0.1:0"}, httpOK, certs, resourcePlan{doh3Conns: 1}))[0]

	insecure := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // loopback test server
	get := func(rt *http3.Transport) error {
		c := &http.Client{Transport: rt, Timeout: 3 * time.Second}
		resp, err := c.Get("https://" + addr + "/")
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		return nil
	}

	first := &http3.Transport{TLSClientConfig: insecure}
	if err := get(first); err != nil {
		t.Fatalf("first connection: %v", err)
	}

	second := &http3.Transport{TLSClientConfig: insecure}
	defer second.Close()
	if err := get(second); !refused(err) {
		t.Fatalf("second connection: got %v, want CONNECTION_REFUSED", err)
	}

	_ = first.Close()
	for deadline := time.Now().Add(3 * time.Second); ; {
		third := &http3.Transport{TLSClientConfig: insecure}
		err := get(third)
		_ = third.Close()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a closed connection did not give its place back: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
