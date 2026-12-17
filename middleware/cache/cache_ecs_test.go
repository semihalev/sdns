package cache

import (
	"context"
	"net"
	"net/netip"
	"os"
	"reflect"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/config"
	internalcache "github.com/semihalev/sdns/internal/cache"
	"github.com/semihalev/sdns/internal/lease"
	"github.com/semihalev/sdns/internal/mock"
	"github.com/semihalev/sdns/middleware"
)

// makeECSTestConfig builds a config with ECS enabled at /24 IPv4
// and /56 IPv6 ceilings, matching the defaults the production
// builder applies. Tests opt into specific cardinality knobs via
// the returned config.
func makeECSTestConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := makeTestConfig()
	cfg.ECS = config.ECSConfig{
		Enabled:      true,
		ForwardV4Max: 24,
		ForwardV6Max: 56,
		MinScopeV4:   24,
		MinScopeV6:   56,
	}
	return cfg
}

// reqWithECS builds an A query for `name` carrying an ECS option
// at the requested family / netmask / address, mirrors what the
// edns middleware would leave on req.Extra after clamping.
func reqWithECS(name string, family uint16, src uint8, addr string) *dns.Msg {
	req := new(dns.Msg)
	req.SetQuestion(name, dns.TypeA)
	req.SetEdns0(4096, false)
	opt := req.IsEdns0()
	parsed := net.ParseIP(addr)
	if family == 1 {
		parsed = parsed.To4()
	}
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: family,
		SourceNetmask: src, SourceScope: 0,
		Address: parsed,
	})
	return req
}

// reply builds an upstream response for `req` with one A record and
// (optionally) an ECS SCOPE the test wants to simulate.
func reply(req *dns.Msg, aRecord string, scopeNetmask uint8) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Answer = []dns.RR{
		makeRR(req.Question[0].Name + " 300 IN A " + aRecord),
	}
	if scopeNetmask > 0 {
		o := new(dns.OPT)
		o.Hdr.Name = "."
		o.Hdr.Rrtype = dns.TypeOPT
		// Mirror the request's ECS Source so RFC 7871 §7.1.2 is
		// satisfied: SCOPE never wider than SOURCE.
		var srcAddr net.IP
		var family uint16
		if reqOpt := req.IsEdns0(); reqOpt != nil {
			for _, opt := range reqOpt.Option {
				if v, ok := opt.(*dns.EDNS0_SUBNET); ok {
					srcAddr = v.Address
					family = v.Family
					break
				}
			}
		}
		o.Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: family,
			SourceNetmask: scopeNetmask,
			SourceScope:   scopeNetmask,
			Address:       srcAddr,
		}}
		m.Extra = []dns.RR{o}
	}
	return m
}

// echoHandler is a downstream middleware that returns a canned A
// record plus the ECS SCOPE the test asked for. Records how many
// times it was invoked so dedup / cache-hit semantics can be
// asserted from the test side.
type echoHandler struct {
	aRecord    string
	scopeBits  uint8 // 0 = no SCOPE (treated as shared by cache)
	mu         sync.Mutex
	callCount  int
	lastClient string
}

func (h *echoHandler) ServeDNS(_ context.Context, ch *middleware.Chain) {
	h.mu.Lock()
	h.callCount++
	h.lastClient = ch.Writer.RemoteAddr().String()
	h.mu.Unlock()

	resp := reply(ch.Request.Msg(), h.aRecord, h.scopeBits)
	_ = ch.Writer.WriteMsg(resp)
}

func (h *echoHandler) Name() string { return "echo" }

func (h *echoHandler) Calls() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.callCount
}

// answerA returns the first A record on the response, or "" if
// none. Tests use this as the proxy for "did the client get
// audience-A's answer or audience-B's?"
func answerA(m *dns.Msg) string {
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.String()
		}
	}
	return ""
}

// sendAndExpect runs `req` through `c` + `h`, returning the message
// the client would have received.
//
// Drives the chain with ch.Next so the chain index advances through
// the handlers normally. Calling c.ServeDNS directly would dispatch
// the cache at chain index 0, then the cache's own ch.Next would
// re-dispatch index 0 (itself) instead of advancing to h, causing
// recursive entry on the same dedup key. The follower path would
// then wait 15 s for the leader to release.
func sendAndExpect(t *testing.T, c *Cache, h middleware.Handler, req *dns.Msg, clientIP string) *dns.Msg {
	t.Helper()
	mw := mock.NewWriter("udp", clientIP+":0")
	ch := middleware.NewChain([]middleware.Handler{c, h})
	ch.Reset(mw, req)
	ch.Next(context.Background())
	if !(mw.Written()) {
		t.Fatalf("%s: mw.Written() is false", "writer was not written")
	}
	return mw.Msg()
}

// TestECSCache_NoCrossContamination is the verbatim #417 regression.
// Two clients in different /24s query the same name; each should see
// their own audience's answer, never the other's.
func TestECSCache_NoCrossContamination(t *testing.T) {
	cfg := makeECSTestConfig(t)
	defer os.RemoveAll(cfg.Directory)
	c := New(cfg)
	defer c.Stop()

	// Two responses keyed by client subnet. We swap which is "live"
	// by mutating echoHandler.aRecord between calls.
	h := &echoHandler{aRecord: "10.20.30.40", scopeBits: 24}

	// First: client A in 203.0.113.0/24 gets 10.20.30.40 (cached
	// under scope 203.0.113.0/24).
	respA := sendAndExpect(t, c, h, reqWithECS("cdn.example.", 1, 24, "203.0.113.0"), "203.0.113.5")
	if !reflect.DeepEqual("10.20.30.40", answerA(respA)) {
		t.Errorf("%s: answerA(respA) = %v, want %v", "client A first lookup", answerA(respA), "10.20.30.40")
	}
	if !reflect.DeepEqual(1, h.Calls()) {
		t.Fatalf("%s: h.Calls() = %v, want %v", "upstream called once for client A", h.Calls(), 1)
	}

	// Authority now answers a different address for the next miss.
	h.aRecord = "10.20.30.99"

	// Second: client B in 198.51.100.0/24, must NOT see client A's
	// cached answer (#417 regression). The cache miss falls through
	// to the upstream which serves the new audience-B answer.
	respB := sendAndExpect(t, c, h, reqWithECS("cdn.example.", 1, 24, "198.51.100.0"), "198.51.100.5")
	if !reflect.DeepEqual("10.20.30.99", answerA(respB)) {
		t.Errorf("%s: answerA(respB) = %v, want %v", "client B must NOT inherit client A's cached answer", answerA(respB), "10.20.30.99")
	}
	if !reflect.DeepEqual(2, h.Calls()) {
		t.Fatalf("%s: h.Calls() = %v, want %v", "upstream called once for client B (no cache cross-contamination)", h.Calls(), 2)
	}

	// Third: client A again. Must hit the cache (no third upstream
	// call), still serving 10.20.30.40.
	respA2 := sendAndExpect(t, c, h, reqWithECS("cdn.example.", 1, 24, "203.0.113.0"), "203.0.113.5")
	if !reflect.DeepEqual("10.20.30.40", answerA(respA2)) {
		t.Errorf("%s: answerA(respA2) = %v, want %v", "client A second lookup hits scoped cache", answerA(respA2), "10.20.30.40")
	}
	if !reflect.DeepEqual(2, h.Calls()) {
		t.Errorf("%s: h.Calls() = %v, want %v", "no extra upstream call for client A's cache hit", h.Calls(), 2)
	}
}

// TestECSCache_SharedKeyOnGlobalScope verifies that a SCOPE=0
// response is cached under the shared key, so a later non-ECS
// client hits the same entry (RFC 7871 §6 "global" answers).
func TestECSCache_SharedKeyOnGlobalScope(t *testing.T) {
	cfg := makeECSTestConfig(t)
	defer os.RemoveAll(cfg.Directory)
	c := New(cfg)
	defer c.Stop()

	// Authority returns NO scope on the response → treat as global.
	h := &echoHandler{aRecord: "10.0.0.1", scopeBits: 0}

	// ECS client populates the cache under the shared key (because
	// the response had SCOPE=0).
	respECS := sendAndExpect(t, c, h, reqWithECS("global.example.", 1, 24, "203.0.113.0"), "203.0.113.5")
	if !reflect.DeepEqual("10.0.0.1", answerA(respECS)) {
		t.Errorf("answerA(respECS) = %v, want %v", answerA(respECS), "10.0.0.1")
	}
	if !reflect.DeepEqual(1, h.Calls()) {
		t.Fatalf("h.Calls() = %v, want %v", h.Calls(), 1)
	}

	// Plain (non-ECS) client must hit the same entry.
	plain := new(dns.Msg)
	plain.SetQuestion("global.example.", dns.TypeA)
	respPlain := sendAndExpect(t, c, h, plain, "10.0.0.2")
	if !reflect.DeepEqual("10.0.0.1", answerA(respPlain)) {
		t.Errorf("%s: answerA(respPlain) = %v, want %v", "non-ECS client must hit the SCOPE=0 shared entry", answerA(respPlain), "10.0.0.1")
	}
	if !reflect.DeepEqual(1, h.Calls()) {
		t.Errorf("%s: h.Calls() = %v, want %v", "no extra upstream, shared-key hit", h.Calls(), 1)
	}
}

// TestECSCache_PreStage2EntriesStillHit pins migration safety: a
// cache entry written by today's shared-key path (the test seeds
// the store directly with the unscoped Key) must still hit on a
// later non-ECS lookup. The Stage 2 hash routing falls through to
// the same Key() for Scope.IsZero(), but verifying end-to-end here
// catches accidental key drift.
func TestECSCache_PreStage2EntriesStillHit(t *testing.T) {
	cfg := makeECSTestConfig(t)
	defer os.RemoveAll(cfg.Directory)
	c := New(cfg)
	defer c.Stop()

	// Seed the cache as the pre-Stage-2 code would have done.
	req := new(dns.Msg)
	req.SetQuestion("legacy.example.", dns.TypeA)
	pre := reply(req, "192.0.2.50", 0)
	sharedKey := internalcache.Key(req.Question[0], false)
	c.store.SetFromResponseWithKey(sharedKey, pre, lease.Lease{})

	// Plain client lookup hits without an upstream call.
	h := &echoHandler{aRecord: "should-not-be-used", scopeBits: 0}
	resp := sendAndExpect(t, c, h, req, "10.0.0.7")
	if !reflect.DeepEqual("192.0.2.50", answerA(resp)) {
		t.Errorf("answerA(resp) = %v, want %v", answerA(resp), "192.0.2.50")
	}
	if !reflect.DeepEqual(0, h.Calls()) {
		t.Errorf("%s: h.Calls() = %v, want %v", "pre-Stage-2 entry must hit without upstream", h.Calls(), 0)
	}
}

// TestECSCache_SupernetHit covers the longest-prefix-match fallback:
// an entry cached at /22 should serve a /24 client whose address
// falls inside that /22 supernet (the cache probes /24 first, then
// /23, then /22).
func TestECSCache_SupernetHit(t *testing.T) {
	cfg := makeECSTestConfig(t)
	cfg.ECS.MinScopeV4 = 22 // allow lookups to widen down to /22
	defer os.RemoveAll(cfg.Directory)
	c := New(cfg)
	defer c.Stop()

	// Seed at /22 directly so the test doesn't depend on routing a
	// matching SCOPE through the writer path. The shape mirrors
	// what ResponseWriter.WriteMsg would have stored.
	req := new(dns.Msg)
	req.SetQuestion("super.example.", dns.TypeA)
	scope, err := netip.ParsePrefix("203.0.112.0/22")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	key := CacheKey{Question: req.Question[0], CD: false, Scope: scope}.Hash()
	c.store.SetFromResponseScoped(key, reply(req, "10.1.1.1", 22), scope, lease.Lease{})

	// Client at 203.0.113.42, its /24 is 203.0.113.0, which falls
	// inside 203.0.112.0/22. Lookup probes /24 (miss), /23 (miss),
	// /22 (hit).
	h := &echoHandler{aRecord: "should-not-be-used", scopeBits: 0}
	resp := sendAndExpect(t, c, h, reqWithECS("super.example.", 1, 24, "203.0.113.0"), "203.0.113.42")
	if !reflect.DeepEqual("10.1.1.1", answerA(resp)) {
		t.Errorf("answerA(resp) = %v, want %v", answerA(resp), "10.1.1.1")
	}
	if !reflect.DeepEqual(0, h.Calls()) {
		t.Errorf("%s: h.Calls() = %v, want %v", "supernet probe must hit without upstream", h.Calls(), 0)
	}
}

// TestECSCache_PolicyOffBypassesEverything: even an ECS-laden
// request hits the shared-key path bit-for-bit when [ecs].enabled
// is false. Stage 2 does not change behaviour for operators that
// haven't opted in.
func TestECSCache_PolicyOffBypassesEverything(t *testing.T) {
	cfg := makeTestConfig() // ECS unset → disabled
	defer os.RemoveAll(cfg.Directory)
	c := New(cfg)
	defer c.Stop()

	h := &echoHandler{aRecord: "10.10.10.10", scopeBits: 24}

	// Two clients in different /24s with ECS in the request still
	// see the same cached answer, because policy is off and the
	// cache keys both under the shared key.
	respA := sendAndExpect(t, c, h, reqWithECS("nopolicy.example.", 1, 24, "203.0.113.0"), "203.0.113.5")
	if !reflect.DeepEqual("10.10.10.10", answerA(respA)) {
		t.Errorf("answerA(respA) = %v, want %v", answerA(respA), "10.10.10.10")
	}
	if !reflect.DeepEqual(1, h.Calls()) {
		t.Fatalf("h.Calls() = %v, want %v", h.Calls(), 1)
	}

	h.aRecord = "10.10.10.99" // never observed because cache hits
	respB := sendAndExpect(t, c, h, reqWithECS("nopolicy.example.", 1, 24, "198.51.100.0"), "198.51.100.5")
	if !reflect.DeepEqual("10.10.10.10", answerA(respB)) {
		t.Errorf("%s: answerA(respB) = %v, want %v", "policy off → client B sees client A's cached answer (today's behaviour)", answerA(respB), "10.10.10.10")
	}
	if !reflect.DeepEqual(1, h.Calls()) {
		t.Errorf("%s: h.Calls() = %v, want %v", "policy off → no extra upstream call", h.Calls(), 1)
	}
}

// TestECSCache_ScopedEntryNotPrefetched: a scoped entry's
// PrefetchEligible() must return false so the prefetch worker
// (which has no client IP) doesn't refresh it as a shared-key
// answer and pollute the scope.
func TestECSCache_ScopedEntryNotPrefetched(t *testing.T) {
	scoped := NewScopedCacheEntry(new(dns.Msg), 60_000_000_000, 0, netip.MustParsePrefix("203.0.113.0/24"))
	if scoped.PrefetchEligible() {
		t.Errorf("scoped entry must NOT be prefetch-eligible")
	}
	unscoped := NewCacheEntry(new(dns.Msg), 60_000_000_000, 0)
	if !unscoped.PrefetchEligible() {
		t.Errorf("unscoped entry must be prefetch-eligible")
	}
}

// TestECSCache_PurgeRemovesScopedEntries pins the ultrareview P2
// fix: Store.Purge must also remove ECS-keyed entries, not just
// the two unscoped CD keys. Otherwise an API-triggered purge
// reports success while stale geo-tailored answers continue to
// be served until their TTL expires.
func TestECSCache_PurgeRemovesScopedEntries(t *testing.T) {
	cfg := makeECSTestConfig(t)
	defer os.RemoveAll(cfg.Directory)
	c := New(cfg)
	defer c.Stop()

	req := new(dns.Msg)
	req.SetQuestion("purge.example.", dns.TypeA)

	// Seed two scoped entries and one unscoped (shared-key) entry
	// for the same qname/qtype/qclass.
	for _, addr := range []string{"203.0.113.0/24", "198.51.100.0/24"} {
		scope := netip.MustParsePrefix(addr)
		key := CacheKey{Question: req.Question[0], CD: false, Scope: scope}.Hash()
		c.store.SetFromResponseScoped(key, reply(req, "10.0.0.1", 24), scope, lease.Lease{})
		if _, ok := c.store.LookupByKey(key); !ok {
			t.Fatalf("scoped seed for %s did not land in cache", addr)
		}
	}
	sharedKey := CacheKey{Question: req.Question[0], CD: false}.Hash()
	c.store.SetFromResponseWithKey(sharedKey, reply(req, "10.0.0.99", 0), lease.Lease{})

	c.store.Purge(req.Question[0])

	if _, ok := c.store.LookupByKey(sharedKey); ok {
		t.Errorf("shared-key entry survived Purge")
	}
	for _, addr := range []string{"203.0.113.0/24", "198.51.100.0/24"} {
		scope := netip.MustParsePrefix(addr)
		key := CacheKey{Question: req.Question[0], CD: false, Scope: scope}.Hash()
		if _, ok := c.store.LookupByKey(key); ok {
			t.Errorf("scoped entry %s survived Purge", addr)
		}
	}
}

func TestECSCache_LongerScopeRequiresExactSource(t *testing.T) {
	for _, tc := range []struct {
		name, address string
		family        uint16
		source, scope uint8
	}{
		{"IPv4", "198.51.0.0", 1, 16, 24},
		{"IPv6", "2001:db8:1200::", 2, 48, 56},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(makeECSTestConfig(t))
			t.Cleanup(c.Stop)
			calls := 0
			upstream := middleware.HandlerFunc(func(_ context.Context, ch *middleware.Chain) {
				calls++
				req := ch.Request.Msg()
				subnet := *req.IsEdns0().Option[0].(*dns.EDNS0_SUBNET)
				subnet.SourceScope = tc.scope
				address := "192.0.2.11"
				if subnet.SourceNetmask == tc.scope {
					address = "192.0.2.22"
				}
				resp := reply(req, address, 0).SetEdns0(1232, false)
				resp.IsEdns0().Option = []dns.EDNS0{&subnet}
				_ = ch.Writer.WriteMsg(resp)
			})
			for _, query := range []struct {
				bits  uint8
				want  string
				calls int
			}{
				{tc.source, "192.0.2.11", 1},
				{tc.source, "192.0.2.11", 1},
				{tc.scope, "192.0.2.22", 2},
				{tc.source, "192.0.2.11", 2},
			} {
				req := reqWithECS("exact-source.example.", tc.family, query.bits, tc.address)
				resp := sendAndExpect(t, c, upstream, req, "192.0.2.1")
				if got := answerA(resp); got != query.want || calls != query.calls {
					t.Fatalf("source /%d: answer %s, upstream calls %d; want %s, %d", query.bits, got, calls, query.want, query.calls)
				}
			}
		})
	}
}

func TestECSCache_StaleLongerScopeRequiresExactSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New(&config.Config{CacheSize: 1024, ServeStale: true, ECS: config.ECSConfig{Enabled: true}})
		defer c.Stop()
		upstream := middleware.HandlerFunc(func(_ context.Context, ch *middleware.Chain) {
			req := ch.Request.Msg()
			resp := reply(req, "192.0.2.11", 24)
			resp.IsEdns0().Option[0].(*dns.EDNS0_SUBNET).SourceNetmask = 16
			_ = ch.Writer.WriteMsg(resp)
		})
		req := reqWithECS("stale-exact-source.example.", 1, 16, "198.51.0.0")
		sendAndExpect(t, c, upstream, req, "192.0.2.1")
		time.Sleep(301 * time.Second) // Past the answer's 300-second TTL.

		if resp, _ := c.staleResponse(t.Context(), req, false, netip.MustParsePrefix("198.51.0.0/16")); resp == nil {
			t.Fatal("same /16 couldn't use its stale answer")
		}
		other := reqWithECS("stale-exact-source.example.", 1, 24, "198.51.0.0")
		if resp, _ := c.staleResponse(t.Context(), other, false, netip.MustParsePrefix("198.51.0.0/24")); resp != nil {
			t.Fatalf("/24 reused /16's stale answer: %v", resp)
		}

		zero := middleware.HandlerFunc(func(_ context.Context, ch *middleware.Chain) {
			resp := reply(ch.Request.Msg(), "192.0.2.12", 24)
			resp.Answer[0].Header().Ttl = 0
			resp.Authoritative = true
			_ = ch.Writer.WriteMsg(resp)
		})
		if got := sendAndExpect(t, c, zero, other, "192.0.2.1"); answerA(got) != "192.0.2.12" || got.Answer[0].Header().Ttl != 0 {
			t.Fatalf("/24 didn't receive the new zero-TTL answer: %v", got)
		}
		if resp, _ := c.staleResponse(t.Context(), req, false, netip.MustParsePrefix("198.51.0.0/16")); resp == nil {
			t.Fatal("/24 zero-TTL refresh retired /16's exact-source answer")
		}
	})
}

func TestECSCache_DirectScopedWriteRespectsExactSource(t *testing.T) {
	c := New(&config.Config{CacheSize: 1024})
	t.Cleanup(c.Stop)
	req := reqWithECS("direct-exact-source.example.", 1, 16, "198.51.0.0")
	resp := reply(req, "192.0.2.11", 24)
	replyECS := resp.IsEdns0().Option[0].(*dns.EDNS0_SUBNET)
	replyECS.SourceNetmask = 16
	q := req.Question[0]
	for _, addr := range []string{"198.0.0.0/8", "0.0.0.0/0"} {
		scope := netip.MustParsePrefix(addr)
		key := CacheKey{Question: q, Scope: scope}.Hash()
		c.store.SetFromResponseScoped(key, resp, scope, lease.Lease{})
		if _, ok := c.store.LookupByKey(key); ok {
			t.Fatalf("stored exact-source answer under broader scope %s", scope)
		}
	}
	source := netip.MustParsePrefix("198.51.0.0/16")
	c.store.SetFromResponseScoped(CacheKey{Question: q, Scope: source}.Hash(), resp, source, lease.Lease{})
	if entry, _, _ := c.scopedLookup(q, false, source); entry == nil {
		t.Fatal("direct scoped write missed on the same /16")
	}
	if entry, _, _ := c.scopedLookup(q, false, netip.MustParsePrefix("198.51.0.0/24")); entry != nil {
		t.Fatal("direct scoped write reused the /16 answer on a /24")
	}
}

// TestECSCache_BroaderScopeOnNormalClientHits pins the fifth-round
// ultrareview P2 fix: when an authority returns a broader-than-min
// SCOPE for a normal client (the common case, a /24 source with a
// /20 SCOPE response, meaning "this answer covers the whole /20"),
// the inserted /20 entry must be reachable by the same /24 client
// on its next query. The earlier loop capped probes at min_scope_v4
// = 24, so a /24 client only probed /24 and never found the /20
// entry it had just caused to be stored.
//
// Distinct from BroaderThanMinClientScopeHits: that test exercises
// a /20 *client* source. This one exercises the much more common
// /24 *client* source with a broader *response* SCOPE.
func TestECSCache_BroaderScopeOnNormalClientHits(t *testing.T) {
	cfg := makeECSTestConfig(t) // defaults: ForwardV4Max=24, MinScopeV4=24
	defer os.RemoveAll(cfg.Directory)
	c := New(cfg)
	defer c.Stop()

	// Authority claims the answer is valid for the whole /20 around
	// the client, even though the client itself sent a /24 source.
	// RFC 7871 allows SCOPE wider than SOURCE (it's the authority
	// saying "I'd give the same answer to a broader audience").
	h := &echoHandler{aRecord: "10.1.2.3", scopeBits: 20}

	// First /24 query inserts the /20 entry.
	respA := sendAndExpect(t, c, h,
		reqWithECS("broad-scope.example.", 1, 24, "203.0.112.0"),
		"203.0.112.5")
	if !reflect.DeepEqual("10.1.2.3", answerA(respA)) {
		t.Errorf("answerA(respA) = %v, want %v", answerA(respA), "10.1.2.3")
	}
	if !reflect.DeepEqual(1, h.Calls()) {
		t.Fatalf("h.Calls() = %v, want %v", h.Calls(), 1)
	}

	// Second /24 query from the same client must HIT, same source
	// prefix, the stored /20 entry covers it.
	h.aRecord = "should-not-be-used"
	respB := sendAndExpect(t, c, h,
		reqWithECS("broad-scope.example.", 1, 24, "203.0.112.0"),
		"203.0.112.5")
	if !reflect.DeepEqual("10.1.2.3", answerA(respB)) {
		t.Errorf("%s: answerA(respB) = %v, want %v", "second /24 query missed the /20 entry the first query inserted", answerA(respB), "10.1.2.3")
	}
	if !reflect.DeepEqual(1, h.Calls()) {
		t.Errorf("%s: h.Calls() = %v, want %v", "second /24 query went upstream instead of hitting the broader cached entry", h.Calls(), 1)
	}

	// A different /24 *within* the same /20 must also hit, that's
	// the whole point of caching at a broader SCOPE.
	respC := sendAndExpect(t, c, h,
		reqWithECS("broad-scope.example.", 1, 24, "203.0.113.0"),
		"203.0.113.42")
	if !reflect.DeepEqual("10.1.2.3", answerA(respC)) {
		t.Errorf("%s: answerA(respC) = %v, want %v", "sibling /24 within the same /20 missed the broader entry", answerA(respC), "10.1.2.3")
	}
	if !reflect.DeepEqual(1, h.Calls()) {
		t.Errorf("%s: h.Calls() = %v, want %v", "sibling /24 went upstream needlessly", h.Calls(), 1)
	}
}

// TestECSCache_BroaderThanMinClientScopeHits pins the fourth-round
// ultrareview P2 fix: a client whose source prefix is broader than
// the policy's min_scope (e.g. /20 with min_scope_v4=24) must still
// be able to look up an entry it just inserted. The earlier
// scopedLookup loop's `bits >= minBits` bound did zero probes when
// the client's own bits fell below min_scope, even though Policy.Clamp
// passed the /20 source through unchanged and the insert path
// happily stored a /20 entry. After the fifth-round fix lookup
// probes down to /1 unconditionally, so this is implicitly covered;
// kept as a focused regression for the broader-client axis.
func TestECSCache_BroaderThanMinClientScopeHits(t *testing.T) {
	cfg := makeECSTestConfig(t) // defaults: ForwardV4Max=24, MinScopeV4=24
	cfg.ECS.ForwardV4Max = 20   // allow /20 sources through
	defer os.RemoveAll(cfg.Directory)
	c := New(cfg)
	defer c.Stop()

	// echoHandler returns SCOPE=20 to match the client's /20 source,
	// RFC 7871 §7.1.2 forbids SCOPE > SOURCE, so /20 is the strictest
	// scope this authority can claim for this audience.
	h := &echoHandler{aRecord: "10.20.30.40", scopeBits: 20}

	// First request inserts the /20 entry.
	req := reqWithECS("broad.example.", 1, 20, "203.0.96.0")
	respA := sendAndExpect(t, c, h, req, "203.0.96.5")
	if !reflect.DeepEqual("10.20.30.40", answerA(respA)) {
		t.Errorf("answerA(respA) = %v, want %v", answerA(respA), "10.20.30.40")
	}
	if !reflect.DeepEqual(1, h.Calls()) {
		t.Fatalf("h.Calls() = %v, want %v", h.Calls(), 1)
	}

	// Second request from the same /20 must HIT the cache.
	h.aRecord = "should-not-be-used"
	respB := sendAndExpect(t, c, h, reqWithECS("broad.example.", 1, 20, "203.0.96.0"), "203.0.96.5")
	if !reflect.DeepEqual("10.20.30.40", answerA(respB)) {
		t.Errorf("%s: answerA(respB) = %v, want %v", "second /20 query missed the /20 entry just inserted", answerA(respB), "10.20.30.40")
	}
	if !reflect.DeepEqual(1, h.Calls()) {
		t.Errorf("%s: h.Calls() = %v, want %v", "second /20 query went upstream instead of hitting the cache", h.Calls(), 1)
	}
}

// TestECSCache_LookupsMetricCountsOnlyECSPaths pins the sixth-round
// ultrareview P3 fix: dns_cache_ecs_lookups_total{outcome=...} must
// count every request that went through the ECS-aware lookup path
// exactly once (no skipped misses). Non-ECS lookups stay on the
// existing dns_cache_hits_total / dns_cache_misses_total counters,
// we don't duplicate them here.
func TestECSCache_LookupsMetricCountsOnlyECSPaths(t *testing.T) {
	cfg := makeECSTestConfig(t)
	defer os.RemoveAll(cfg.Directory)
	c := New(cfg)
	defer c.Stop()

	// Counter is package-global; snapshot before / after so we
	// don't depend on whatever previous tests left behind.
	hitScopedBefore := metricValue(t, "hit_scoped")
	hitSharedBefore := metricValue(t, "hit_shared")
	missBefore := metricValue(t, "miss")

	h := &echoHandler{aRecord: "10.20.30.40", scopeBits: 24}

	// (1) ECS request, cache empty → miss, then store.
	_ = sendAndExpect(t, c, h,
		reqWithECS("metric.example.", 1, 24, "203.0.113.0"),
		"203.0.113.5")

	// (2) Same ECS request → hit_scoped.
	_ = sendAndExpect(t, c, h,
		reqWithECS("metric.example.", 1, 24, "203.0.113.0"),
		"203.0.113.5")

	// (3) Non-ECS request, must NOT touch the ECS metric at all.
	plain := new(dns.Msg)
	plain.SetQuestion("metric.example.", dns.TypeA)
	_ = sendAndExpect(t, c, h, plain, "10.0.0.7")

	// (4) Another non-ECS that misses (different qname so no hit).
	plainMiss := new(dns.Msg)
	plainMiss.SetQuestion("absent.example.", dns.TypeA)
	_ = sendAndExpect(t, c, h, plainMiss, "10.0.0.8")

	gotMiss := metricValue(t, "miss") - missBefore
	gotHitScoped := metricValue(t, "hit_scoped") - hitScopedBefore
	gotHitShared := metricValue(t, "hit_shared") - hitSharedBefore

	if gotMiss != 1 {
		t.Errorf("miss delta = %v, want 1", gotMiss)
	}
	if gotHitScoped != 1 {
		t.Errorf("hit_scoped delta = %v, want 1", gotHitScoped)
	}
	if gotHitShared != 0 {
		t.Errorf("hit_shared delta = %v, want 0", gotHitShared)
	}
}

// metricValue reads the live counter value for an ecsLookups
// outcome via metric.Counter.Value (cross-shard sum). No flush
// needed because Value reads the shards directly, not Prometheus.
func metricValue(t *testing.T, outcome string) float64 {
	t.Helper()
	return float64(ecsLookups.WithLabelValues(outcome).Value())
}

// TestECSCache_BuildPolicyFailClosed covers the error path of
// buildCacheECSPolicy: a malformed [ecs] config (bad CIDR in
// client_networks, out-of-range forward ceiling, etc.) disables
// ECS-aware caching with a single log line. The cache continues
// to operate, just on the unscoped key path, matching what
// the edns middleware does on the forwarding side.
func TestECSCache_BuildPolicyFailClosed(t *testing.T) {
	cfg := makeTestConfig()
	cfg.ECS = config.ECSConfig{
		Enabled:        true,
		ForwardV4Max:   24,
		ClientNetworks: []string{"10.0.0.0/33"}, // intentional typo
	}
	defer os.RemoveAll(cfg.Directory)
	c := New(cfg)
	defer c.Stop()

	if c.ecsPolicy != nil {
		t.Fatal("invalid client_networks must disable ECS-aware caching")
	}

	// Non-ECS traffic still works (the path the cache falls back to).
	h := &echoHandler{aRecord: "10.0.0.1", scopeBits: 0}
	plain := new(dns.Msg)
	plain.SetQuestion("disabled-policy.example.", dns.TypeA)
	resp := sendAndExpect(t, c, h, plain, "10.0.0.7")
	if !reflect.DeepEqual("10.0.0.1", answerA(resp)) {
		t.Errorf("answerA(resp) = %v, want %v", answerA(resp), "10.0.0.1")
	}

	// And an ECS-bearing request goes through the shared-key path
	// because requestScope short-circuits on c.ecsPolicy == nil.
	ecs := reqWithECS("disabled-policy.example.", 1, 24, "203.0.113.0")
	resp2 := sendAndExpect(t, c, h, ecs, "203.0.113.5")
	if !reflect.DeepEqual("10.0.0.1", answerA(resp2)) {
		t.Errorf("%s: answerA(resp2) = %v, want %v", "ECS request with disabled policy must hit the shared-key entry", answerA(resp2), "10.0.0.1")
	}
}

// TestECSCache_RequestScopeMalformedReturnsZero covers the
// defensive branches of requestScope: a client whose ECS option
// has an unparseable address, or an OPT carrying no ECS, must
// fall through to the unscoped (shared-key) lookup path rather
// than panicking or building a bogus prefix.
func TestECSCache_RequestScopeMalformedReturnsZero(t *testing.T) {
	cfg := makeECSTestConfig(t)
	defer os.RemoveAll(cfg.Directory)
	c := New(cfg)
	defer c.Stop()

	client := netip.MustParseAddr("203.0.113.5")

	t.Run("nil OPT", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("noopt.example.", dns.TypeA)
		if got := c.requestScope(req, client); got.IsValid() {
			t.Errorf("expected zero prefix, got %s", got)
		}
	})

	t.Run("OPT without ECS option", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("nosubnet.example.", dns.TypeA)
		req.SetEdns0(4096, false)
		req.IsEdns0().Option = append(req.IsEdns0().Option, &dns.EDNS0_COOKIE{
			Code: dns.EDNS0COOKIE, Cookie: "deadbeefcafefade",
		})
		if got := c.requestScope(req, client); got.IsValid() {
			t.Errorf("expected zero prefix, got %s", got)
		}
	})

	t.Run("ECS option with empty Address", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("emptyaddr.example.", dns.TypeA)
		req.SetEdns0(4096, false)
		req.IsEdns0().Option = append(req.IsEdns0().Option, &dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24,
			// Address intentionally nil, AddrFromSlice should fail
			// and requestScope returns the zero prefix.
		})
		if got := c.requestScope(req, client); got.IsValid() {
			t.Errorf("expected zero prefix, got %s", got)
		}
	})

	t.Run("ECS option with absurd SourceNetmask", func(t *testing.T) {
		req := new(dns.Msg)
		req.SetQuestion("badmask.example.", dns.TypeA)
		req.SetEdns0(4096, false)
		req.IsEdns0().Option = append(req.IsEdns0().Option, &dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: 1,
			SourceNetmask: 200, // > 32, Addr.Prefix returns an error
			Address:       net.ParseIP("203.0.113.0").To4(),
		})
		if got := c.requestScope(req, client); got.IsValid() {
			t.Errorf("expected zero prefix, got %s", got)
		}
	})
}

// TestECSCache_PurgeIsCaseInsensitive pins the third-round
// ultrareview P2 fix: the scoped purge sweep compares names
// directly, but cache keys lowercase the name during hashing.
// An entry whose stored Question carries upper-case characters
// (because the upstream response echoed the client's case) must
// still be removed by a purge of the lowercase form.
func TestECSCache_PurgeIsCaseInsensitive(t *testing.T) {
	cfg := makeECSTestConfig(t)
	defer os.RemoveAll(cfg.Directory)
	c := New(cfg)
	defer c.Stop()

	// Seed under the stored Question with mixed case, that's what
	// the cache would record if the client (or upstream response)
	// used mixed case. The hash key itself is case-insensitive
	// (Key + KeyWithPrefix both lowercase during hashing), so the
	// stored question Name diverges from the lowercase form the
	// operator-facing purge API will use.
	req := new(dns.Msg)
	req.SetQuestion("Mixed.Example.", dns.TypeA)
	scope := netip.MustParsePrefix("203.0.113.0/24")
	key := CacheKey{Question: req.Question[0], CD: false, Scope: scope}.Hash()
	c.store.SetFromResponseScoped(key, reply(req, "10.0.0.1", 24), scope, lease.Lease{})
	if !(func() bool { _, ok := c.store.LookupByKey(key); return ok }()) {
		t.Fatalf("%s: func() bool { _, ok := c.store.LookupByKey(key); return ok }() is false", "seed did not land in cache")
	}

	// Operator purges via the canonical lowercase FQDN.
	c.store.Purge(dns.Question{
		Name:   "mixed.example.",
		Qtype:  dns.TypeA,
		Qclass: dns.ClassINET,
	})

	if _, ok := c.store.LookupByKey(key); ok {
		t.Errorf("scoped entry stored under mixed-case Question survived a lowercase purge")
	}
}

// TestECSCache_CacheLimitTTLCapsScopedWrites pins the ultrareview
// P2 fix: cache_limit_ttl must clamp the TTL of scoped entries so
// a misbehaving upstream sending a multi-hour TTL on a /24 answer
// can't pin that audience to a stale CDN node.
func TestECSCache_CacheLimitTTLCapsScopedWrites(t *testing.T) {
	cfg := makeECSTestConfig(t)
	cfg.ECS.CacheLimitTTL.Duration = 30 * time.Second
	defer os.RemoveAll(cfg.Directory)
	c := New(cfg)
	defer c.Stop()

	// Build a response with a 1-hour TTL, well over the 30 s cap.
	req := new(dns.Msg)
	req.SetQuestion("ttlcap.example.", dns.TypeA)
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Answer = []dns.RR{makeRR("ttlcap.example. 3600 IN A 10.0.0.1")}
	o := new(dns.OPT)
	o.Hdr.Name = "."
	o.Hdr.Rrtype = dns.TypeOPT
	o.Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1,
		SourceNetmask: 24, SourceScope: 24,
		Address: net.ParseIP("203.0.113.0").To4(),
	}}
	resp.Extra = []dns.RR{o}

	scope := netip.MustParsePrefix("203.0.113.0/24")
	key := CacheKey{Question: req.Question[0], CD: false, Scope: scope}.Hash()
	c.store.SetFromResponseScoped(key, resp, scope, lease.Lease{})

	entry, ok := c.store.LookupByKey(key)
	if !(ok) {
		t.Fatalf("%s: ok is false", "scoped seed did not land in cache")
	}
	if entry.ttl > cfg.ECS.CacheLimitTTL.Duration {
		t.Errorf("scoped TTL %s exceeded cache_limit_ttl cap %s",
			entry.ttl, cfg.ECS.CacheLimitTTL.Duration)
	}

	// Unscoped writes must NOT be capped. The cap is per
	// CacheConfig.ECSMaxTTL gated by `scoped == true`.
	plainKey := CacheKey{Question: req.Question[0], CD: false}.Hash()
	c.store.SetFromResponseWithKey(plainKey, resp, lease.Lease{})
	plain, ok := c.store.LookupByKey(plainKey)
	if !(ok) {
		t.Fatalf("ok is false")
	}
	if plain.ttl <= cfg.ECS.CacheLimitTTL.Duration {
		t.Errorf("unscoped TTL %s was capped at %s (should not be)",
			plain.ttl, cfg.ECS.CacheLimitTTL.Duration)
	}
}
