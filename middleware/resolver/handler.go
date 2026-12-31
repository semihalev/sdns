package resolver

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/config"
	"github.com/semihalev/sdns/internal/authority"
	"github.com/semihalev/sdns/internal/cache"
	"github.com/semihalev/sdns/internal/contextutil"
	"github.com/semihalev/sdns/internal/debugenv"
	"github.com/semihalev/sdns/internal/dnsutil"
	"github.com/semihalev/sdns/middleware"
	"github.com/semihalev/zlog/v2"
)

// DNSHandler type.
type DNSHandler struct {
	resolver *Resolver
	cfg      *config.Config
}

// contextKey is a type-safe key for context values (Go 1.21+ pattern).
type contextKey int

const (
	contextKeyRequestID  contextKey = iota
	contextKeyNSL                   // nameserver lookup marker
	contextKeyDnameDepth            // DNAME alias chain depth
	contextKeyRenewing              // key of the delegation a refresh is renewing: no provisional entry under it
)

// contextKeyNSList is the base for the per-qtype nameserver-list keys.
// checkLoop derives a key as contextKeyNSList + contextKey(qtype), so the
// base must sit far enough above the fixed keys above that adding a 16-bit
// qtype can never collide with them. Keeping it as a separate const with an
// explicit offset (rather than another iota line) makes that invariant
// independent of the order/number of fixed keys: e.g. an A query (qtype 1)
// used to land on contextKeyDnameDepth and read an int as a []string, which
// panicked in checkLoop.
const contextKeyNSList contextKey = 1 << 16

// maxDnameDepth caps the number of DNAME redirections a single client
// query may trigger. Each DNAME follow-up is a fresh internal exchange,
// which resets the per-resolve depth counter, so without an explicit
// chain-depth guard two zones that cross-DNAME each other produce a
// validated ping-pong bounded only by netTimeout. BIND uses 16 for
// CNAME/DNAME chains; 10 is stricter without impacting real-world use
// (legitimate DNAME chains are nearly always length 1).
const maxDnameDepth = 10

// debugns is initialized once at startup. It is atomic for the tests that
// turn it on while lookups left running by earlier tests read it.
var debugns atomic.Bool

func init() { debugns.Store(debugenv.DebugNS()) }

// New returns a new Handler.
func New(cfg *config.Config) *DNSHandler {
	if cfg.Maxdepth == 0 {
		cfg.Maxdepth = 30
	}

	if cfg.QueryTimeout.Duration == 0 {
		cfg.QueryTimeout.Duration = 10 * time.Second
	}

	return &DNSHandler{
		resolver: NewResolver(cfg),
		cfg:      cfg,
	}
}

// (*DNSHandler).Name name return middleware name.
func (h *DNSHandler) Name() string { return name }

// (*DNSHandler).ServeDNS serveDNS implements the Handle interface.
func (h *DNSHandler) ServeDNS(ctx context.Context, ch *middleware.Chain) {
	// ANY, zone transfers, NXNAME and every class but IN are declined on
	// every path, the forwarding ones included: the policy is this server's,
	// not an upstream's, so a forwarder never sees the question. Read off
	// the wire facts, so a server that hands its questions on still pays no
	// decode for them.
	if ch.Request != nil && isDeclined(ch.Request.Qtype(), ch.Request.Qclass()) {
		if _, req := ch.Materialize(ctx); req != nil {
			_ = ch.Writer.WriteMsg(declined(req))
		}
		return
	}

	// The debug nameserver stats are this server's too, read from its own
	// delegation cache: answered here, ahead of any forwarding, so the
	// question never leaves the server. The cache passes it by, as it does
	// every class but IN, and it must be answerable where it lands, on a
	// transport reader that may not block included.
	if ch.Request != nil && isDebugNSStats(ch.Request.Qtype(), ch.Request.Qclass()) {
		if _, req := ch.Materialize(ctx); req != nil {
			_ = ch.Writer.WriteMsg(h.nsStats(req))
		}
		return
	}

	// Skip resolver if forwarders are configured
	if len(h.cfg.ForwarderServers) > 0 {
		ch.Next(ctx)
		return
	}

	ctx, req := ch.Materialize(ctx)
	if req == nil {
		return
	}

	// A forward zone hands its subtree to its own upstreams; everything else
	// still resolves here. The question is needed to decide, so this sits
	// after materialization rather than beside the whole-server check above,
	// and the request was going to be materialized anyway, so a server with
	// no forward zones pays only the length check.
	if len(h.cfg.ForwardZones) > 0 && len(req.Question) > 0 &&
		h.cfg.ForwardZoneFor(req.Question[0].Name) != nil {
		ch.Next(ctx)
		return
	}

	w := ch.Writer

	// Ensure request ID is in context for tracking. It is request-lifetime
	// state, so pin it to the deadline carrier when there is one; a foreign
	// context still gets a value node.
	if requestIDFromContext(ctx) == nil {
		if !contextutil.TryPinValue(ctx, contextKeyRequestID, req.Id) {
			ctx = context.WithValue(ctx, contextKeyRequestID, req.Id)
		}
	}
	// Ensure a ResponseMeta sink exists so resolve() can report the
	// delegation-cut deadline that bounds caching of this answer.
	// Normally the cache middleware established one already (and
	// reads it back on WriteMsg); this covers cache-less pipelines,
	// where the sink is simply never consumed.
	if middleware.ResponseMetaFrom(ctx) == nil {
		ctx = middleware.WithResponseMeta(ctx, &ch.Meta)
	}
	msg := h.handle(ctx, req)

	_ = w.WriteMsg(msg)
}

func (h *DNSHandler) handle(ctx context.Context, req *dns.Msg) (resp *dns.Msg) {
	// The resolution clears RD on the request it works from, and the
	// replies built on the way assert it. The client's own RD is what every
	// reply echoes (RFC 1035 §4.1.1), and what the request holds again once
	// this returns, a panic included, for any handler that answers after.
	clientRD := req.RecursionDesired
	defer func() {
		req.RecursionDesired = clientRD
		if resp != nil {
			resp.RecursionDesired = clientRD
		}
	}()

	if len(req.Question) == 0 {
		return dnsutil.SetRcode(req, dns.RcodeFormatError, false)
	}

	q := req.Question[0]

	// Extract DNSSEC OK bit from EDNS0
	do := false
	if opt := req.IsEdns0(); opt != nil {
		do = opt.Do()
	}

	if isDeclined(q.Qtype, q.Qclass) {
		return declined(req)
	}

	// CHAOS queries: debug nameserver stats (HINFO) or cache purge (NULL)
	if isDebugNSStats(q.Qtype, q.Qclass) {
		return h.nsStats(req)
	}

	if q.Name != rootzone && !req.RecursionDesired {
		return dnsutil.SetRcode(req, dns.RcodeServerFailure, do)
	}

	// Pin the request-tree guard before deriving the resolver deadline so a
	// terminal request-local cause can be attached to the exact response and
	// observed by outer cache/queryer wrappers.
	ctx, _ = middleware.EnsureResolutionAttemptGuard(ctx)

	// Prepare request for authoritative servers
	// Clear RD and AD flags as we're querying authoritative servers
	req.RecursionDesired = false
	req.AuthenticatedData = false

	// Set CD flag based on DNSSEC support
	originalCD := req.CheckingDisabled
	if !req.CheckingDisabled {
		req.CheckingDisabled = !h.resolver.dnssec
	}

	// Set query timeout
	ctx, cancel := withQueryDeadline(ctx, h.cfg.QueryTimeout.Duration)
	defer cancel()

	// Start recursive resolution from root servers
	depth := h.cfg.Maxdepth
	isRootQuery := q.Name == rootzone
	resp, err := h.resolver.Resolve(ctx, req, h.resolver.rootServers, true, depth, 0, false, nil, isRootQuery)
	requestCtxErr := contextutil.EffectiveError(ctx)

	// Restore original CD flag if DNSSEC is not supported
	if !h.resolver.dnssec {
		req.CheckingDisabled = originalCD
		if resp != nil {
			resp.CheckingDisabled = originalCD
		}
	}

	if err != nil {
		// A signature the DNS library refused is a verdict on whatever
		// path it surfaced. The verification returns name it; this names
		// it for any path that does not. dns.ErrRdata stays out: it also
		// comes from a malformed response, which is no verdict.
		if errors.Is(err, dns.ErrSig) || errors.Is(err, dns.ErrAlg) {
			err = asBogus(err)
		}
		classifyResolverErr(err)
		zlog.Info("Resolve query failed", "query", dnsutil.FormatQuestion(q), "error", err.Error())

		// Add Extended DNS Error information for recursor validation failures
		edeCode, edeText := dnsutil.ErrorToEDE(err)
		resp := dnsutil.SetRcodeWithEDE(req, dns.RcodeServerFailure, do, edeCode, edeText)
		switch {
		case middleware.IsRequestLocalResolutionError(err):
			middleware.MarkRequestLocalFailureResponse(ctx, resp, err)
		case requestCtxErr != nil:
			middleware.MarkRequestLocalFailureResponse(ctx, resp, requestCtxErr)
		case isValidationFailure(err):
			middleware.MarkValidationFailureResponse(ctx, resp)
		}
		return resp
	}

	// Convert certain response codes to SERVFAIL with appropriate EDE
	switch resp.Rcode {
	case dns.RcodeRefused:
		return dnsutil.SetRcodeWithEDE(req, dns.RcodeServerFailure, do,
			dns.ExtendedErrorCodeBlocked, "Upstream server refused the query")
	case dns.RcodeNotZone:
		return dnsutil.SetRcodeWithEDE(req, dns.RcodeServerFailure, do,
			dns.ExtendedErrorCodeNotAuthoritative, "Upstream server is not authoritative for zone")
	}

	return resp
}

// requestIDFromContext reads the request's tracking ID wherever the request
// anchored it: the request-lifetime pin first, then the ordinary value chain
// (detached v6 lookups carry it as a value node).
func requestIDFromContext(ctx context.Context) any {
	if v, ok := contextutil.PinnedValue(ctx, contextKeyRequestID); ok {
		return v
	}
	return ctx.Value(contextKeyRequestID)
}

// noopCancel is returned by withQueryDeadline when the parent context needs
// no child; a shared value keeps the call-site's defer allocation-free.
var noopCancel context.CancelFunc = func() {}

// withQueryDeadline bounds ctx by the configured query timeout. The server
// bounds every request context the same way on entry, so on the ordinary
// path the parent's deadline is this one shifted earlier by the queueing
// delay, deriving a child context there would allocate a cancelCtx whose
// deadline can never fire first. Only a context that arrives unbounded, or
// bounded later than the timeout, gets a child.
func withQueryDeadline(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(timeout)
	if parent, ok := ctx.Deadline(); ok && !parent.After(deadline) {
		return ctx, noopCancel
	}
	return context.WithDeadline(ctx, deadline)
}

func (h *DNSHandler) nsStats(req *dns.Msg) *dns.Msg {
	q := req.Question[0]

	msg := new(dns.Msg)
	msg.SetReply(req)

	msg.Authoritative = false
	msg.RecursionAvailable = true

	// Default to root servers
	servers := h.resolver.rootServers
	const ttl = uint32(0)
	name := rootzone

	// Try to get cached nameservers for the query name
	if q.Name != rootzone {
		nsQuestion := dns.Question{Name: q.Name, Qtype: dns.TypeNS, Qclass: dns.ClassINET}

		// Try with current CD flag first
		if ns, err := h.resolver.delegations.Get(cache.Key(nsQuestion, msg.CheckingDisabled), q.Name); err == nil {
			servers = ns.Servers
			name = q.Name
		} else if ns, err := h.resolver.delegations.Get(cache.Key(nsQuestion, !msg.CheckingDisabled), q.Name); err == nil {
			// Try with opposite CD flag
			servers = ns.Servers
			name = q.Name
		}
	}

	// Copy server list under read lock
	servers.RLock()
	serversList := make([]*authority.Server, len(servers.List))
	copy(serversList, servers.List)
	servers.RUnlock()

	authority.Sort(serversList)

	rrHeader := dns.RR_Header{
		Name:   name,
		Rrtype: dns.TypeHINFO,
		Class:  dns.ClassCHAOS,
		Ttl:    ttl,
	}

	for _, server := range serversList {
		hinfo := &dns.HINFO{Hdr: rrHeader, Cpu: "Host", Os: server.String()}
		msg.Ns = append(msg.Ns, hinfo)
	}

	return msg
}

// (*DNSHandler).Purge removes the nameserver cache entry for q
// under both CD=true and CD=false. Only TypeNS is acted on,
// purging A/AAAA or other record types is the cache middleware's
// concern, not the resolver's NS cache. Implements
// middleware.Purger so the api purge endpoint reaches both stores.
func (h *DNSHandler) Purge(q dns.Question) {
	if q.Qtype != dns.TypeNS {
		return
	}
	nsQuestion := dns.Question{Name: q.Name, Qtype: dns.TypeNS, Qclass: dns.ClassINET}
	h.resolver.delegations.Remove(cache.Key(nsQuestion, false))
	h.resolver.delegations.Remove(cache.Key(nsQuestion, true))
}

// (*DNSHandler).SetStore installs the cache store used by subQuery
// for internal DNSSEC record lookups. Auto-wired during
// middleware.Setup via middleware.StoreSetter.
func (h *DNSHandler) SetStore(s middleware.Store) { h.resolver.store.Store(&s) }

// (*DNSHandler).SetQueryer installs the sub-pipeline runner used
// for policy-aware internal lookups (NS A/AAAA, DNAME target).
// Auto-wired during middleware.Setup via middleware.QueryerSetter.
func (h *DNSHandler) SetQueryer(q middleware.Queryer) { h.resolver.queryer.Store(&q) }

// SetPrefetchQueryer implements middleware.PrefetchQueryerSetter: the
// pipeline without the answer cache, which nameserver-address refreshes
// go through so they reach the authority (see refreshGlue).
func (h *DNSHandler) SetPrefetchQueryer(q middleware.Queryer) { h.resolver.refreshQueryer.Store(&q) }

// DNSSECCryptoLimiter exposes the resolver-owned concurrency gate through the
// narrow middleware wiring interface. Optional cache-side hashing uses
// non-blocking admission on the same gate as required DNSSEC validation.
func (h *DNSHandler) DNSSECCryptoLimiter() middleware.DNSSECCryptoLimiter {
	return h.resolver.cryptoLimiter
}

// TrustAnchors returns a copy of the live trust anchor set: the configured
// keys as RFC 5011 upkeep and its tombstones have left them.
func (h *DNSHandler) TrustAnchors() []dns.RR {
	h.resolver.RLock()
	defer h.resolver.RUnlock()
	return slices.Clone(h.resolver.rootKeys)
}

// (*DNSHandler).Stop stop gracefully shuts down the resolver.
func (h *DNSHandler) Stop() {
	if h.resolver.tcpPool != nil {
		h.resolver.tcpPool.Close()
	}
}

const name = "resolver"

// declined is the answer to a question isDeclined names, with the client's
// DO echoed on the OPT:
//
//   - NXNAME, in any class: FORMERR, EDE 30 (Invalid Query Type), RFC 9824
//     §3.5.
//   - CHAOS, a name the chaos middleware did not answer: REFUSED.
//   - Any other class but IN: NOTIMP, EDE 21 (Not Supported).
//   - ANY: NOTIMP, EDE 21 (Not Supported).
//   - AXFR, IXFR: REFUSED. A resolver serves no zones to transfer.
//
// It is a policy answer about the question, not a resolution failure, and
// the cache passes these questions by, so the answer is neither stored nor
// recorded as a failure.
func declined(req *dns.Msg) *dns.Msg {
	do := false
	if opt := req.IsEdns0(); opt != nil {
		do = opt.Do()
	}
	var resp *dns.Msg
	q := req.Question[0]
	switch {
	case q.Qtype == dns.TypeNXNAME:
		// RFC 9824 §3.5 names no class: FORMERR in every one.
		resp = declinedQtype(req, do)
	case q.Qclass == dns.ClassCHAOS:
		// The CHAOS names this server answers are the chaos middleware's;
		// any other is refused, not resolved at the roots.
		resp = dnsutil.SetRcode(req, dns.RcodeRefused, do)
	case dnsutil.DeclinedClass(q.Qclass):
		resp = dnsutil.SetRcode(req, dns.RcodeNotImplemented, do)
		dnsutil.SetEDE(resp, dns.ExtendedErrorCodeNotSupported, "")
	default:
		resp = declinedQtype(req, do)
	}
	// The client's RD, echoed: ServeDNS answers these before the resolution
	// touches the request, and SetRcode asserts RD for internal replies.
	resp.RecursionDesired = req.RecursionDesired
	return resp
}

// isDeclined reports whether a question is one declined answers: a qtype
// dnsutil.DeclinedQtype names, or a class other than IN, except the CHAOS
// HINFO question the debug nameserver stats answer.
func isDeclined(qtype, qclass uint16) bool {
	if isDebugNSStats(qtype, qclass) {
		return false
	}
	return dnsutil.DeclinedQtype(qtype) || dnsutil.DeclinedClass(qclass)
}

// isDebugNSStats reports whether a question asks for the debug nameserver
// stats, CHAOS HINFO with SDNS_DEBUGNS set.
func isDebugNSStats(qtype, qclass uint16) bool {
	return debugns.Load() && qclass == dns.ClassCHAOS && qtype == dns.TypeHINFO
}

// declinedQtype is declined's answer for an IN question of a declined type.
func declinedQtype(req *dns.Msg, do bool) *dns.Msg {
	var resp *dns.Msg
	switch req.Question[0].Qtype {
	case dns.TypeAXFR, dns.TypeIXFR:
		resp = dnsutil.SetRcode(req, dns.RcodeRefused, do)
	case dns.TypeNXNAME:
		resp = dnsutil.SetRcode(req, dns.RcodeFormatError, do)
		dnsutil.SetEDE(resp, dns.ExtendedErrorCodeInvalidQueryType, "")
	default:
		resp = dnsutil.SetRcode(req, dns.RcodeNotImplemented, do)
		dnsutil.SetEDE(resp, dns.ExtendedErrorCodeNotSupported, "")
	}
	return resp
}
