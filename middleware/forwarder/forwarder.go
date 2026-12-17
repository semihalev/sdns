package forwarder

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/semihalev/sdns/config"
	"github.com/semihalev/sdns/internal/contextutil"
	"github.com/semihalev/sdns/internal/dnsclient"
	"github.com/semihalev/sdns/internal/dnsutil"
	"github.com/semihalev/sdns/internal/metric"
	"github.com/semihalev/sdns/middleware"
	"github.com/semihalev/zlog/v2"
)

var (
	// forwarderFailures counts upstream exchanges that returned an
	// error (timeout, connection refused, TLS handshake failure,
	// etc). Bumped per upstream tried, so an SDNS configured with
	// two forwarders that both fail increments by 2 for one client
	// query. That matches "operator wants to know upstream health"
	// better than a per-client increment would.
	forwarderFailures = metric.NewCounter(nil, prometheus.CounterOpts{
		Name: "dns_forwarder_failures_total",
		Help: "Total upstream forwarder exchange failures",
	})

	// forwarderResponseMismatch counts responses whose question
	// section did not match the outstanding query. A non-zero rate
	// is a security signal, a real upstream never returns a
	// mismatched question, so persistent counts here suggest a
	// poisoning attempt or a broken upstream.
	forwarderResponseMismatch = metric.NewCounter(nil, prometheus.CounterOpts{
		Name: "dns_forwarder_response_mismatch_total",
		Help: "Total upstream responses dropped due to question-section mismatch (potential poisoning signal)",
	})
)

type server struct {
	Addr  string
	Proto string // "udp" | "tcp-tls" | "doh"

	// DoT only, set when the upstream names what it must authenticate as
	// ("tls://ip:port#name"): the name, and the TLS config that sends it as
	// SNI and verifies the certificate against it. The connection still goes
	// to Addr. nil keeps the default, a certificate valid for Addr's IP.
	AuthName  string
	TLSConfig *tls.Config

	// DoH-only fields. Populated by newDoHServer when Proto=="doh";
	// nil for plain UDP and DoT entries.
	DoHURL    string
	DoHClient *http.Client
}

// Forwarder type.
type Forwarder struct {
	servers   []*server
	dnssec    bool
	tlsConfig *tls.Config

	// zones holds the per-zone upstreams, keyed by canonical zone apex.
	// Empty on a server that only uses the whole-server list.
	zones map[string][]*server
	// cfg supplies the zone matcher, so which zone a question belongs to is
	// decided in exactly one place for both this and the resolver's handover.
	cfg *config.Config

	// queryTimeout caps the total time ServeDNS spends across every
	// configured upstream, mirroring how the resolver handler
	// enforces cfg.QueryTimeout. Without it, three slow upstreams
	// could take ~3 * per-upstream-timeout, which contradicts the
	// README description of querytimeout as the maximum time for
	// any one client-facing query.
	queryTimeout time.Duration

	// dialTimeout is the per-upstream dial+read budget for UDP/DoT
	// exchanges, sourced from cfg.Timeout. It mirrors the historical
	// per-query timeout that the stock dns.Client default imposed, so
	// one slow upstream cannot eat the whole queryTimeout budget. DoH
	// upstreams carry their own timeout on the reused http.Client.
	dialTimeout time.Duration
}

// New return forwarder.
//
// Accepted forwarder_servers formats:
//   - "1.1.1.1:53": plain UDP (TCP fallback on TC)
//   - "tls://1.1.1.1:853": DoT (RFC 7858) over TCP-TLS, the certificate
//     verified for the IP address
//   - "tls://9.9.9.9:853#dns.quad9.net": DoT to that address, the
//     certificate verified for the name after #, which is also sent as SNI
//     and never resolved (RFC 8310's IP address plus authentication name)
//   - "https://1.1.1.1/dns-query": DoH (RFC 8484) with IP literal
//   - "https://dns.example.com/dns-query": DoH with hostname (bootstrapped
//     via the system resolver once at startup; resolved IPs are pinned for
//     the process lifetime, no per-query DNS dependency)
//
// DoH servers honour cfg.Timeout (per-IP dial budget) and
// cfg.QueryTimeout (full request budget), operators tune both via
// the existing top-level config keys, no DoH-specific knob.
//
// Each entry is parsed independently; a malformed or unreachable
// entry is logged and skipped so one bad upstream does not abort
// startup if others are usable.
func New(cfg *config.Config) *Forwarder {
	dialTimeout := cfg.Timeout.Duration
	if dialTimeout <= 0 {
		dialTimeout = 2 * time.Second
	}
	requestTimeout := cfg.QueryTimeout.Duration
	if requestTimeout <= 0 {
		requestTimeout = 10 * time.Second
	}

	f := &Forwarder{
		servers:      parseServers(cfg.ForwarderServers, dialTimeout, requestTimeout, "forwarder"),
		dnssec:       cfg.DNSSEC == "on",
		queryTimeout: requestTimeout,
		dialTimeout:  dialTimeout,
		cfg:          cfg,
	}
	for i := range cfg.ForwardZones {
		zone := &cfg.ForwardZones[i]
		servers := parseServers(zone.Servers, dialTimeout, requestTimeout, "forward zone "+zone.Name)
		if len(servers) == 0 {
			// Left out of the map, so serversFor returns nothing for it and
			// the query fails. It deliberately does not fall through to the
			// whole-server list: those are public upstreams, and an internal
			// zone's questions must not reach them.
			zlog.Error("Forward zone has no usable server. Check your config.", "zone", zone.Name)
			continue
		}
		if f.zones == nil {
			f.zones = make(map[string][]*server, len(cfg.ForwardZones))
		}
		f.zones[dns.CanonicalName(zone.Name)] = servers
	}
	return f
}

// parseServers turns configured upstream strings into dialable endpoints,
// dropping duplicates and anything unusable. label names the setting in log
// lines so an operator can tell which list an error came from.
func parseServers(list []string, dialTimeout, requestTimeout time.Duration, label string) []*server {
	forwarderservers := []*server{}
	seen := make(map[string]struct{})
	appendServer := func(srv *server) {
		endpoint := srv.Addr
		if srv.Proto == "doh" {
			endpoint = srv.DoHURL
		}
		// The authentication name is part of what an upstream is: one
		// address under two names is two servers, each held to its own. A
		// certificate matches a name in any case, so the key folds it: a
		// repeat in another case is the same server, not another attempt.
		key := srv.Proto + "\x00" + middleware.CanonicalResolutionEndpoint(endpoint) + "#" + strings.ToLower(srv.AuthName)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		forwarderservers = append(forwarderservers, srv)
	}
	for _, s := range list {
		switch {
		case strings.HasPrefix(s, "https://"):
			srv, err := newDoHServer(s, dialTimeout, requestTimeout)
			if err != nil {
				zlog.Error("DoH server not usable", "list", label, "server", s, "error", err.Error())
				continue
			}
			appendServer(srv)

		case strings.HasPrefix(s, "tls://"):
			addr, authName, ok := config.SplitDoTUpstream(strings.TrimPrefix(s, "tls://"))
			if !ok || !validForwarderAddr(addr) {
				zlog.Error("Server is not correct. Check your config.", "list", label, "server", s)
				continue
			}
			srv := &server{Addr: addr, Proto: "tcp-tls", AuthName: authName}
			if authName != "" {
				srv.TLSConfig = &tls.Config{ServerName: authName, MinVersion: tls.VersionTLS12}
			}
			appendServer(srv)

		default:
			if !validForwarderAddr(s) {
				zlog.Error("Server is not correct. Check your config.", "list", label, "server", s)
				continue
			}
			appendServer(&server{Addr: s, Proto: "udp"})
		}
	}

	return forwarderservers
}

// serversFor picks the upstreams for one question: those of the most specific
// forward zone covering it, or the whole-server list when no zone does. The
// match itself comes from the config so the resolver's decision to hand the
// query over and this choice of where to send it cannot drift apart.
func (f *Forwarder) serversFor(qname string) []*server {
	if f.cfg == nil || len(f.cfg.ForwardZones) == 0 {
		return f.servers
	}
	zone := f.cfg.ForwardZoneFor(qname)
	if zone == nil {
		return f.servers
	}
	// A matched zone whose upstreams all turned out unusable does not
	// quietly borrow the whole-server list. Those are the public
	// forwarders, and sending an internal zone's questions there is the
	// leak configuring the zone was meant to prevent, so this returns
	// nothing and the caller fails the query visibly instead.
	return f.zones[dns.CanonicalName(zone.Name)]
}

// validForwarderAddr reports whether addr is a host:port string with
// an IPv4 or IPv6 host literal. Preserves the pre-DoH validation
// (which only accepted IP literals for UDP / DoT).
func validForwarderAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return net.ParseIP(host) != nil
}

// (*Forwarder).Name name return middleware name.
func (f *Forwarder) Name() string { return name }

// (*Forwarder).ServeDNS serveDNS implements the Handle interface.
func (f *Forwarder) ServeDNS(ctx context.Context, ch *middleware.Chain) {
	ctx, req := ch.Materialize(ctx)
	if req == nil {
		return
	}
	w := ch.Writer

	if len(req.Question) == 0 {
		ch.CancelWithRcode(dns.RcodeServerFailure, true)
		return
	}
	servers := f.serversFor(req.Question[0].Name)
	if len(servers) == 0 {
		ch.CancelWithRcode(dns.RcodeServerFailure, true)
		return
	}
	ctx, _ = middleware.EnsureResolutionAttemptGuard(ctx)

	// Wrap ctx with the shared per-query budget so the dispatch
	// loop below cannot exceed cfg.QueryTimeout regardless of how
	// many upstreams are configured. Each individual call still
	// respects its own per-upstream timeout (dns.Client default for
	// UDP/DoT, http.Client.Timeout for DoH); ctx cancellation
	// short-circuits the loop when the overall budget is gone.
	//
	// Guard against zero queryTimeout, that would create an
	// already-expired context. Production goes through New() which
	// always sets a positive value; this branch keeps the package
	// robust if a Forwarder is constructed directly (mostly tests).
	if f.queryTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, f.queryTimeout)
		defer cancel()
	}

	// Preserve the client's CD bit. We may set CD=1 on the
	// upstream query when this server isn't doing DNSSEC, but
	// the response written back to the client must reflect
	// what the client asked for, otherwise the cache dedup
	// key (CD=client) and the stored entry's CD diverge, and
	// CD=1 clients re-miss every lookup in forwarder mode.
	clientCD := req.CheckingDisabled
	if !clientCD && !f.dnssec {
		req.CheckingDisabled = true
	}
	defer func() { req.CheckingDisabled = clientCD }()

	var (
		failureResponse *dns.Msg
		requestLocalErr error
	)
	for _, server := range servers {
		// Build a lightweight client per upstream. For DoH this
		// references the reused, pinned-IP http.Client created at
		// startup (never per query); for DoT it picks up the
		// forwarder's TLS config dynamically. The question-section
		// guard and ID match live inside Exchange.
		endpoint := server.Addr
		if server.Proto == "doh" {
			endpoint = server.DoHURL
		}
		client := dnsclient.Client{
			Proto:   server.Proto,
			Timeout: f.dialTimeout,
			BeforeAttempt: func(proto string) error {
				if err := middleware.BeginResolutionAttempt(ctx, req.Question[0], endpoint, proto); err != nil {
					return err
				}
				return middleware.DebitRecursionWork(ctx, middleware.RecursionWorkOutboundQuery)
			},
		}
		switch server.Proto {
		case "doh":
			client.DoHURL = server.DoHURL
			client.DoHClient = server.DoHClient
		case "tcp-tls":
			client.TLSConfig = f.tlsConfig
			if server.TLSConfig != nil {
				client.TLSConfig = server.TLSConfig
			}
		}

		// The client chose req.Id, so sending it upstream would hand an
		// off-path spoofer the 16 bits of entropy the ID is there to give
		// (RFC 5452 §9.2). Each upstream query gets its own random ID; the
		// client's goes back on whatever is written to it.
		clientID := req.Id
		req.Id = dns.Id()
		resp, _, err := client.Exchange(ctx, req, server.Addr)
		if err == nil && resp.Rcode == dns.RcodeRefused {
			if retry := addresslessECSQuery(req); retry != nil {
				// Keep the original diagnostic if this retry fails too.
				if failureResponse == nil {
					resp.Id = clientID
					resp.CheckingDisabled = clientCD
					failureResponse = resp
				}
				for retry.Id == req.Id {
					retry.Id = dns.Id()
				}
				resp, _, err = client.Exchange(ctx, retry, server.Addr)
			}
		}
		req.Id = clientID
		if err != nil {
			if errors.Is(err, middleware.ErrResolutionAttemptLimit) {
				// The request-local guard says nothing about this upstream's
				// health. Try another endpoint without failure telemetry.
				if requestLocalErr == nil {
					requestLocalErr = err
				}
				continue
			}
			if errors.Is(err, middleware.ErrRecursionWorkLimit) {
				// Policy exhaustion is request-local, not an upstream
				// health failure. Preserve the client's CD/DO bits and
				// return the same EDE used by the iterative resolver.
				req.CheckingDisabled = clientCD
				do := false
				if opt := req.IsEdns0(); opt != nil {
					do = opt.Do()
				}
				edeCode, edeText := middleware.RecursionWorkErrorEDE(ctx, err)
				_ = w.WriteMsg(dnsutil.SetRcodeWithEDE(
					req,
					dns.RcodeServerFailure,
					do,
					edeCode,
					edeText,
				))
				ch.Cancel()
				return
			}
			// Only the shared Forwarder context represents the request's
			// overall query window. A dnsclient per-endpoint timeout can
			// return a timeout error while this context is still live; that
			// remains evidence about the upstream and is safe to share.
			if ctxErr := contextutil.EffectiveError(ctx); ctxErr != nil {
				if requestLocalErr == nil {
					requestLocalErr = ctxErr
				}
				break
			}

			// A mismatched question section is a security signal
			// (potential cache poisoning), not a generic upstream
			// failure, count it separately. Every other error is a
			// plain forwarder failure.
			if errors.Is(err, dnsclient.ErrQuestion) {
				forwarderResponseMismatch.Inc()
				zlog.Info("forwarder dropped response with mismatched question",
					"query", dnsutil.FormatQuestion(req.Question[0]))
			} else {
				forwarderFailures.Inc()
				zlog.Info("forwarder query failed", "query", dnsutil.FormatQuestion(req.Question[0]), "error", err.Error())
			}
			continue
		}

		resp.Id = req.Id
		resp.CheckingDisabled = clientCD
		responseType, _ := dnsutil.ClassifyResponse(resp, time.Now())
		if responseType == dnsutil.TypeServerFailure {
			// A DNS response is not necessarily a useful response. RFC 9520
			// requires a resolution failure only after the available servers
			// have failed, so keep the first diagnostic reply and continue to
			// a healthy configured peer.
			if failureResponse == nil {
				failureResponse = resp
			}
			continue
		}

		_ = w.WriteMsg(resp)
		return
	}

	// Restore the client's CD before synthesising the
	// all-upstreams-failed SERVFAIL. CancelWithRcode calls
	// SetReply under the hood, which copies
	// req.CheckingDisabled into the response; leaving the
	// overridden CD in place would hand the cache a SERVFAIL
	// stored under CD=true while the lookup keyed on CD=false.
	// The deferred restore above still covers the early
	// return on success.
	req.CheckingDisabled = clientCD
	if failureResponse != nil {
		if requestLocalErr != nil {
			// A fresh request may still reach a tuple this request had to
			// skip, so even a real SERVFAIL from another peer is not safe to
			// share as the terminal pool result. The same applies when the
			// request's overall query window expired before every peer could
			// be tried.
			middleware.MarkRequestLocalFailureResponse(ctx, failureResponse, requestLocalErr)
		}
		_ = w.WriteMsg(failureResponse)
		return
	}
	if requestLocalErr != nil {
		// Preserve CancelWithRcode's historical plain-SERVFAIL wire shape;
		// provenance is request-local metadata, not a new EDE contract.
		resp := new(dns.Msg)
		resp.Extra = req.Extra
		resp.SetRcode(req, dns.RcodeServerFailure)
		resp.RecursionAvailable = true
		resp.RecursionDesired = true
		if opt := resp.IsEdns0(); opt != nil {
			opt.SetDo(true)
		}
		middleware.MarkRequestLocalFailureResponse(ctx, resp, requestLocalErr)
		_ = w.WriteMsg(resp)
		ch.Cancel()
		return
	}
	ch.CancelWithRcode(dns.RcodeServerFailure, true)
}

// RFC 7871 §7.1.3: REFUSED on an ECS query carrying address bits must
// be retried without those bits. /0 retains the opt-out and other EDNS options.
func addresslessECSQuery(req *dns.Msg) *dns.Msg {
	opt := req.IsEdns0()
	if opt == nil {
		return nil
	}
	var retry *dns.Msg
	for i, option := range opt.Option {
		sub, ok := option.(*dns.EDNS0_SUBNET)
		if !ok || sub.SourceNetmask == 0 {
			continue
		}
		if retry == nil {
			retry = req.Copy()
		}
		sub = retry.IsEdns0().Option[i].(*dns.EDNS0_SUBNET)
		sub.SourceNetmask = 0 // miekg/dns encodes no address bytes for /0.
		sub.SourceScope = 0
	}
	return retry
}

const name = "forwarder"
