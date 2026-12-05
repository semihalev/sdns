package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/semihalev/sdns/server/doh"
	"github.com/semihalev/zlog/v2"
)

// doh3Listener serves DNS-over-HTTPS over HTTP/3 (RFC 9250 §4).
// Non-critical: HTTP/3 is optional transport. Several addresses are one
// HTTP/3 server serving each of their sockets.
type doh3Listener struct {
	addrs   []string
	handler http.Handler
	certs   certProvider
	// maxConns is the plan's bound on connections held at once, and
	// conns the number held now. jobs holds a slot for each request
	// being served.
	maxConns int64
	conns    atomic.Int64
	jobs     chan struct{}
	// headerTimeout bounds reading a request's headers, before it holds
	// a slot. readTimeout bounds reading a request once it holds a slot,
	// and writeTimeout serving it whole, the resolution included.
	headerTimeout, readTimeout, writeTimeout time.Duration

	mu      sync.Mutex
	srv     *http3.Server
	pcs     []net.PacketConn
	trs     []*quic.Transport
	lns     []*quic.EarlyListener
	serving atomic.Bool
}

func newDOH3Listener(addrs []string, h http.Handler, certs certProvider, plan resourcePlan) *doh3Listener {
	d := &doh3Listener{
		addrs: addrs, certs: certs,
		maxConns: int64(max(plan.doh3Conns, 1)), jobs: make(chan struct{}, max(plan.doh3Jobs, 1)),
		// A body fits the stream's receive window, so a client sends it
		// in one flight; the header and write bounds are DoH over TCP's
		// ReadHeaderTimeout and WriteTimeout.
		headerTimeout: 5 * time.Second, readTimeout: 5 * time.Second, writeTimeout: 30 * time.Second,
	}
	d.handler = d.limit(h)
	return d
}

var errDoH3Busy = errors.New("doh3: connection bound reached")

// admit counts a connection in from its first packet for as long as it
// lives, handshake included, or refuses it when the listener already
// holds its bound: a client opening connections must not grow memory
// without limit.
func (d *doh3Listener) admit(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
	if d.conns.Add(1) > d.maxConns {
		d.conns.Add(-1)
		return ctx, errDoH3Busy
	}
	// ctx ends when the connection closes or its handshake fails.
	context.AfterFunc(ctx, func() { d.conns.Add(-1) })
	return ctx, nil
}

// underLoad sends a Retry to a client without an address token once
// half the bound is held. admit runs on a connection's first packet, so
// without this an Initial spoofed from any address, with no way to
// answer, would hold a place for the whole handshake timeout. Past
// half, only a client that receives at its address gets to admit; the
// Retry costs it a round trip and 0-RTT.
func (d *doh3Listener) underLoad(net.Addr) bool {
	return d.conns.Load() >= d.maxConns/2
}

// limit serves a request only while a job slot is free, and answers 503
// at once otherwise, before the request's body is read: the plan prices
// each slot, not each of the streams every connection may open. A
// request holding a slot has its stream's deadlines set, so a client
// that stalls its body or stops reading the reply cannot keep the slot.
func (d *doh3Listener) limit(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case d.jobs <- struct{}{}:
			defer func() { <-d.jobs }()
			rc, now := http.NewResponseController(w), time.Now()
			_ = rc.SetReadDeadline(now.Add(d.readTimeout))
			_ = rc.SetWriteDeadline(now.Add(d.writeTimeout))
			h.ServeHTTP(w, r)
		default:
			setDoHHeaders(w)
			doh.WriteHTTPError(w, http.StatusServiceUnavailable)
		}
	})
}

func (d *doh3Listener) Proto() string  { return "doh3" }
func (d *doh3Listener) Addr() string   { return strings.Join(d.addrs, ", ") }
func (d *doh3Listener) Critical() bool { return false }
func (d *doh3Listener) Serving() bool  { return d.serving.Load() }

func (d *doh3Listener) Bind(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.srv != nil {
		return errors.New("doh3 listener: Bind called twice")
	}
	if d.certs == nil {
		return errors.New("no TLS certificate configured")
	}
	tlsConfig := d.certs.GetTLSConfig()
	if tlsConfig == nil {
		return errors.New("TLS certificate not available")
	}

	pcs, err := listenUDPAll(ctx, d.addrs)
	if err != nil {
		return err
	}
	quicConfig := &quic.Config{
		Allow0RTT: true,
		// Cap per-connection streams so a single client can't
		// monopolise the server by opening every stream the
		// default (100) allows and parking them. DoH3 is a
		// request/response protocol, 16 concurrent queries per
		// connection is plenty for any real client, and each open
		// stream is priced in the plan (doh3StreamBytes).
		MaxIncomingStreams:    doh3Streams,
		MaxIncomingUniStreams: 8,
		// 5m idle covers keep-alive patterns for real DoH3
		// clients (Firefox, Chrome) without letting dead
		// connections squat indefinitely.
		MaxIdleTimeout: 5 * time.Minute,
		// Fixed windows, priced in the plan: what a client can make the
		// server buffer unread stays one request's worth per connection.
		InitialStreamReceiveWindow:     doh3StreamWindow,
		MaxStreamReceiveWindow:         doh3StreamWindow,
		InitialConnectionReceiveWindow: doh3ConnWindow,
		MaxConnectionReceiveWindow:     doh3ConnWindow,
	}
	// A transport of our own per socket, so admit sees a connection
	// before its handshake, not once HTTP/3 accepts it. The session
	// ticket keys live only as long as the process, so a 0-RTT ticket
	// never meets settings other than the ones that issued it.
	h3TLS := http3.ConfigureTLSConfig(tlsConfig)
	for _, pc := range pcs {
		tr := &quic.Transport{Conn: pc, ConnContext: d.admit, VerifySourceAddress: d.underLoad}
		ln, err := tr.ListenEarly(h3TLS, quicConfig)
		if err != nil {
			for _, tr := range d.trs {
				_ = tr.Close()
			}
			for _, pc := range pcs {
				_ = pc.Close()
			}
			d.trs, d.lns = nil, nil
			return err
		}
		d.trs = append(d.trs, tr)
		d.lns = append(d.lns, ln)
	}
	d.pcs = pcs
	d.srv = &http3.Server{
		Handler: d.handler,
		// The same 16 KiB as DoH over TCP: the default 1 MiB lets a GET
		// carry a query string far past any DNS message.
		MaxHeaderBytes: 16 << 10,
		// A stream whose headers stall is reset instead of being held
		// for as long as the connection stays alive.
		ReadHeaderTimeout: d.headerTimeout,
	}
	return nil
}

func (d *doh3Listener) Serve(_ context.Context) error {
	d.mu.Lock()
	srv, lns := d.srv, d.lns
	d.mu.Unlock()
	if srv == nil {
		return errListenerNotBound
	}

	zlog.Info("DNS server listening", "net", "doh-h3", "addr", d.Addr())
	d.serving.Store(true)
	defer d.serving.Store(false)
	errs := make(chan error, len(lns))
	for _, ln := range lns {
		go func() { errs <- srv.ServeListener(ln) }()
	}
	var serveErr error
	for range lns {
		err := <-errs
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, quic.ErrServerClosed) {
			serveErr = errors.Join(serveErr, err)
		}
	}
	return serveErr
}

func (d *doh3Listener) Shutdown(ctx context.Context) error {
	d.mu.Lock()
	srv := d.srv
	pcs := d.pcs
	trs := d.trs
	lns := d.lns
	d.mu.Unlock()
	if srv == nil {
		return nil
	}

	zlog.Info("DNS server stopping", "net", "doh-h3", "addr", d.Addr())
	// srv.Shutdown closes only listeners it opened itself, so ours would
	// go on finishing handshakes no one accepts while the drain runs.
	// Closed first, they refuse new connections and leave the accepted
	// ones to finish their requests.
	for _, ln := range lns {
		_ = ln.Close()
	}
	// Shutdown sends a GOAWAY and waits for in-flight requests to
	// complete within ctx, rather than aborting them mid-stream the
	// way Close would. If ctx fires before drain completes, Shutdown
	// returns its error and we fall through to Close to kill the
	// remaining handlers so the port still releases promptly.
	err := srv.Shutdown(ctx)
	if err != nil {
		_ = srv.Close()
	}
	// http3.Server.Shutdown / Close stop accepting but close neither a
	// listener handed to ServeListener nor the socket under it. Close
	// the transports, then the sockets, so the UDP port is actually
	// released and graceful restart / repeated start-stop cycles don't
	// leak the bind.
	for _, tr := range trs {
		_ = tr.Close()
	}
	for _, pc := range pcs {
		if cerr := pc.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) && err == nil {
			err = cerr
		}
	}
	return err
}
