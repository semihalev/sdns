package resolver

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/internal/authority"
	"github.com/semihalev/sdns/internal/cache"
	"github.com/semihalev/sdns/internal/lease"
	"github.com/semihalev/sdns/middleware"
	answercache "github.com/semihalev/sdns/middleware/cache"
)

// setReferralTTL makes the root hand out z's delegation, its NS set and
// glue, with ttl, so a test can watch a lease end in seconds.
func setReferralTTL(n *hermeticNet, z *hermeticZone, ttl uint32) {
	n.root.mu.Lock()
	defer n.root.mu.Unlock()
	ref := n.root.children[z.name]
	for _, rr := range ref.ns {
		if rr.Header().Rrtype == dns.TypeNS {
			rr.Header().Ttl = ttl
		}
	}
	for _, rr := range ref.extra {
		rr.Header().Ttl = ttl
	}
}

// withRefreshShare widens the refresh window for a test: share 2 is the
// last half of a lease.
func withRefreshShare(t *testing.T, share int64) {
	old := delegationRefreshShare.Swap(share)
	t.Cleanup(func() { delegationRefreshShare.Store(old) })
}

func resolveA(t *testing.T, h *DNSHandler, name string) *dns.Msg {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(name, dns.TypeA)
	req.SetEdns0(1232, true)
	ctx := middleware.WithResponseMeta(context.Background(), new(middleware.ResponseMeta))
	resp := h.handle(ctx, req)
	if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
		t.Fatalf("%s: %v, want an answer", name, resp)
	}
	return resp
}

// TestDelegationRefreshedBeforeItsLeaseEnds: a delegation used near the end
// of its lease is renewed from the parent, so resolution under it goes on
// past the old end without asking the parent again, and the renewed lease
// is the fresh referral's, never more.
func TestDelegationRefreshedBeforeItsLeaseEnds(t *testing.T) {
	withRefreshShare(t, 2)
	const ttl = 4 // seconds, the referral's NS and glue TTL

	net := newHermeticNet(t)
	// The root refuses recursion, as authorities may: walks ask it
	// iteratively, the refresh included.
	net.root.mu.Lock()
	net.root.refuseRD = true
	net.root.mu.Unlock()
	zone := net.DelegateInsecure("refresh.test.")
	setReferralTTL(net, zone, ttl)
	for _, name := range []string{"a", "b", "c"} {
		zone.Serve(mustRR(t, name+".refresh.test. 300 IN A 192.0.2.80"))
	}
	h := net.Handler()
	r := h.resolver
	key := cache.Key(dns.Question{Name: "refresh.test.", Qtype: dns.TypeNS, Qclass: dns.ClassINET}, false)

	resolveA(t, h, "a.refresh.test.")
	first, err := r.delegations.Get(key, "refresh.test.")
	if err != nil {
		t.Fatalf("delegation not cached: %v", err)
	}
	oldEnd := first.Lease.Mono().Until
	referrals := net.root.asked("refresh.test.", dns.TypeA) + net.root.asked("refresh.test.", dns.TypeNS)
	renewedBefore := delegationRefreshes.renewed.Value()

	// Into the last half of the lease, with time to spare for the refresh
	// to run before the old end: this use schedules it.
	time.Sleep(time.Until(oldEnd.Add(-1800 * time.Millisecond)))
	refreshAt := time.Now()
	resolveA(t, h, "b.refresh.test.")
	childNS := zone.asked("refresh.test.", dns.TypeNS)

	var renewed time.Time
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if d, err := r.delegations.Get(key, "refresh.test."); err == nil && d != first {
			renewed = d.Lease.Mono().Until
			break
		}
	}
	if renewed.IsZero() {
		t.Fatal("delegation was not renewed before its lease ended")
	}
	if !renewed.After(oldEnd) {
		t.Fatalf("renewed lease ends %v, not after the old end %v", renewed, oldEnd)
	}
	if limit := time.Now().Add(ttl * time.Second); renewed.After(limit) || renewed.Before(refreshAt) {
		t.Fatalf("renewed lease ends %v, want within the fresh referral's %ds", renewed, ttl)
	}
	// The refresh stops once renewed: the zone's own servers are not asked
	// for an NS set nothing would use.
	time.Sleep(100 * time.Millisecond)
	if got := zone.asked("refresh.test.", dns.TypeNS); got != childNS {
		t.Fatalf("the zone was asked for its NS set after the renewal (%d, was %d)", got, childNS)
	}

	// Past the old end: the renewed delegation serves, the root is not
	// asked for it again. The renewed lease enters its own last half at
	// about the old end, so a use there would rightly schedule the next
	// refresh, and that refresh asks the root too. Narrow the window so
	// the use below schedules none: a root query it makes is then the walk
	// the renewal should have spared.
	delegationRefreshShare.Store(1000)
	time.Sleep(time.Until(oldEnd.Add(200 * time.Millisecond)))
	afterRefresh := net.root.asked("refresh.test.", dns.TypeA) + net.root.asked("refresh.test.", dns.TypeNS)
	resolveA(t, h, "c.refresh.test.")
	if got := net.root.asked("refresh.test.", dns.TypeA) + net.root.asked("refresh.test.", dns.TypeNS); got != afterRefresh {
		t.Fatalf("root asked again past the old lease end (%d, was %d): the renewed delegation was not used", got, afterRefresh)
	}
	if afterRefresh <= referrals {
		t.Fatalf("the refresh never asked the root (%d, was %d)", afterRefresh, referrals)
	}
	if delegationRefreshes.renewed.Value() <= renewedBefore {
		t.Fatal("the renewal was not counted")
	}
}

// TestDelegationRefreshFailureKeepsTheOldLease: a refresh that cannot reach
// the parent changes nothing; the delegation serves to its old end and is
// gone after it, as without a refresh.
func TestDelegationRefreshFailureKeepsTheOldLease(t *testing.T) {
	withRefreshShare(t, 2)
	net := newHermeticNet(t)
	zone := net.DelegateInsecure("refresh.test.")
	setReferralTTL(net, zone, 2)
	for _, name := range []string{"a", "b"} {
		zone.Serve(mustRR(t, name+".refresh.test. 300 IN A 192.0.2.80"))
	}
	h := net.Handler()
	r := h.resolver
	key := cache.Key(dns.Question{Name: "refresh.test.", Qtype: dns.TypeNS, Qclass: dns.ClassINET}, false)

	resolveA(t, h, "a.refresh.test.")
	first, err := r.delegations.Get(key, "refresh.test.")
	if err != nil {
		t.Fatal(err)
	}
	oldEnd := first.Lease.Mono().Until

	net.root.silence()
	asked := net.root.asked("refresh.test.", dns.TypeNS)
	failedBefore := delegationRefreshes.failed.Value()
	time.Sleep(time.Until(oldEnd.Add(-700 * time.Millisecond)))
	resolveA(t, h, "b.refresh.test.")

	// The refresh runs against the silent root while the old lease runs
	// out; the entry is the very one stored to its end and gone after it.
	time.Sleep(time.Until(oldEnd.Add(-100 * time.Millisecond)))
	if d, err := r.delegations.Get(key, "refresh.test."); err != nil || d != first {
		t.Fatalf("the delegation did not serve to its old end unchanged (err %v)", err)
	}
	time.Sleep(time.Until(oldEnd.Add(100 * time.Millisecond)))
	if _, err := r.delegations.Get(key, "refresh.test."); err == nil {
		t.Fatal("the delegation outlived its lease after a failed refresh")
	}

	// The refresh fails, is counted as such, and gives its claim back.
	for deadline := time.Now().Add(15 * time.Second); delegationRefreshes.failed.Value() <= failedBefore; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the failed refresh was not counted")
		}
	}
	if net.root.asked("refresh.test.", dns.TypeNS) == asked {
		t.Fatal("no refresh asked the root")
	}
	if !first.ClaimRefresh() {
		t.Fatal("the failed refresh kept its claim")
	}
}

// TestDelegationRefreshInheritsTheParentCut: a renewed delegation is bound
// by its parent's lease as any referral is, however long the fresh referral
// grants: the refresh renews, it never outlives an ancestor.
func TestDelegationRefreshInheritsTheParentCut(t *testing.T) {
	withRefreshShare(t, 2)
	net := newHermeticNet(t)
	zone := net.DelegateInsecure("refresh.test.")
	setReferralTTL(net, zone, 4)
	for _, name := range []string{"a", "b"} {
		zone.Serve(mustRR(t, name+".refresh.test. 300 IN A 192.0.2.80"))
	}
	h := net.Handler()
	r := h.resolver
	key := cache.Key(dns.Question{Name: "refresh.test.", Qtype: dns.TypeNS, Qclass: dns.ClassINET}, false)

	resolveA(t, h, "a.refresh.test.")
	first, err := r.delegations.Get(key, "refresh.test.")
	if err != nil {
		t.Fatal(err)
	}
	oldEnd := first.Lease.Mono().Until

	// The fresh referral would grant a minute; the parent above it, a
	// "test." delegation served by the same root, has far less left, and
	// is far from due itself, so the refresh walk starts at it.
	setReferralTTL(net, zone, 60)
	time.Sleep(time.Until(oldEnd.Add(-1800 * time.Millisecond)))
	parentEnd := time.Now().Add(10 * time.Second)
	parentKey := cache.Key(dns.Question{Name: "test.", Qtype: dns.TypeNS, Qclass: dns.ClassINET}, false)
	r.delegations.SetUntil(parentKey, nil, &authority.Servers{
		Zone: "test.",
		List: []*authority.Server{authority.NewServer(net.root.addr, authority.IPv4)},
	}, lease.Until(parentEnd))
	resolveA(t, h, "b.refresh.test.")

	var renewed time.Time
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if d, err := r.delegations.Get(key, "refresh.test."); err == nil && d != first {
			renewed = d.Lease.Mono().Until
			break
		}
	}
	if renewed.IsZero() {
		t.Fatal("delegation was not renewed")
	}
	if renewed.After(parentEnd) {
		t.Fatalf("renewed lease ends %v, after its parent's %v", renewed, parentEnd)
	}
}

// TestLocalRootDelegationRenewedFromTheCopy: under a local root copy, a due
// TLD delegation is renewed from the copy, the referral the walk would have
// asked a root server for, and the walk takes the renewed entry. A walk that
// is not a refresh leaves the live entry alone.
func TestLocalRootDelegationRenewedFromTheCopy(t *testing.T) {
	withRefreshShare(t, 1) // every live entry is due
	r, _ := localRootTestResolver(t)
	key := cache.Key(dns.Question{Name: "com.", Qtype: dns.TypeNS, Qclass: dns.ClassINET}, false)

	if _, handled := r.consultLocalRoot(context.Background(), localRootState("www.example.com.", dns.TypeA, false)); handled {
		t.Fatal("referral consult synthesized an answer")
	}
	first, err := r.delegations.Get(key, "com.")
	if err != nil {
		t.Fatalf("TLD delegation not installed: %v", err)
	}

	again := localRootState("www.example.com.", dns.TypeA, false)
	r.consultLocalRoot(context.Background(), again)
	if d, _ := r.delegations.Get(key, "com."); d != first || again.servers != first.Servers {
		t.Fatal("a walk that is not a refresh renewed the TLD delegation")
	}

	refresh := localRootState("example.com.", dns.TypeNS, false)
	target := &refreshTarget{key: key, from: first}
	refresh.refresh = target
	r.consultLocalRoot(context.Background(), refresh)
	renewed, err := r.delegations.Get(key, "com.")
	if err != nil || renewed == first || !target.renewed.Load() {
		t.Fatalf("refresh did not renew the TLD delegation from the copy (err %v)", err)
	}
	if refresh.servers != renewed.Servers {
		t.Fatal("the refresh walk did not take the renewed entry")
	}
	snap := r.localRoot.Load().Active()
	if now := time.Now(); leaseLeft(renewed.Lease, now) > leaseLeft(snap.ValidUntil(), now) {
		t.Fatalf("renewed lease %+v outlives the copy's horizon %+v", renewed.Lease, snap.ValidUntil())
	}

	// A refresh whose entry was replaced since renews nothing: the newer
	// entry stands, and the walk takes it.
	stale := localRootState("example.com.", dns.TypeNS, false)
	staleTarget := &refreshTarget{key: key, from: first}
	stale.refresh = staleTarget
	r.consultLocalRoot(context.Background(), stale)
	if d, _ := r.delegations.Get(key, "com."); d != renewed || staleTarget.renewed.Load() || stale.servers != renewed.Servers {
		t.Fatal("a refresh overwrote the entry that replaced the one it set out from")
	}

	// A refresh whose entry was purged installs nothing.
	r.delegations.Remove(key)
	gone := localRootState("example.com.", dns.TypeNS, false)
	gone.refresh = &refreshTarget{key: key, from: renewed}
	if _, handled := r.consultLocalRoot(context.Background(), gone); handled {
		t.Fatal("referral consult synthesized an answer")
	}
	if _, err := r.delegations.Get(key, "com."); err == nil {
		t.Fatal("a refresh brought back a purged TLD delegation")
	}
}

// TestGlueRefreshedWhenReadNearItsEnd: a nameserver's address read from the
// glue cache near the end of its lifetime is resolved again in the
// background and stored afresh, so glue a delegation is built from is
// renewed while in use; read earlier, it is left alone.
func TestGlueRefreshedWhenReadNearItsEnd(t *testing.T) {
	world := newHermeticNet(t)
	helper := world.Delegate("helper.test.")
	shop := world.DelegateVia("shop.test.", "ns1.helper.test.")
	for _, name := range []string{"a", "b", "c"} {
		shop.Serve(mustRR(t, name+".shop.test. 300 IN A 192.0.2.60"))
	}
	helper.Serve(mustRR(t, "ns1.helper.test. 300 IN A "+shop.glue.String()))
	h := world.Handler()
	r := h.resolver
	shopKey := cache.Key(dns.Question{Name: "shop.test.", Qtype: dns.TypeNS, Qclass: dns.ClassINET}, false)
	glueKey := cache.Key(dns.Question{Name: "ns1.helper.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET})

	resolveA(t, h, "a.shop.test.")
	first, ok := r.glueV4.Get(glueKey)
	if !ok {
		t.Fatal("the nameserver's address was not cached as glue")
	}
	asked := helper.asked("ns1.helper.test.", dns.TypeA)

	// Early in its life: rebuilding the delegation reads the glue and
	// leaves it alone.
	r.delegations.Remove(shopKey)
	resolveA(t, h, "b.shop.test.")
	time.Sleep(200 * time.Millisecond)
	if got, _ := r.glueV4.Get(glueKey); got != first || helper.asked("ns1.helper.test.", dns.TypeA) != asked {
		t.Fatal("glue read early in its life was refreshed")
	}

	// Near its end, every live entry being due: the read renews it.
	withRefreshShare(t, 1)
	r.delegations.Remove(shopKey)
	resolveA(t, h, "c.shop.test.")
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if got, ok := r.glueV4.Get(glueKey); ok && got != first {
			if helper.asked("ns1.helper.test.", dns.TypeA) == asked {
				t.Fatal("glue replaced without asking its zone again")
			}
			return
		}
	}
	t.Fatal("glue read near its end was not refreshed")
}

// TestDelegationRefreshRenewsOnlyItsOwnEntry: a refresh renews the entry it
// set out from and nothing else. One purged while the refresh waited is not
// learned again in its place, and one replaced meanwhile is not overwritten.
func TestDelegationRefreshRenewsOnlyItsOwnEntry(t *testing.T) {
	withRefreshShare(t, 1) // every live entry is due
	net := newHermeticNet(t)
	zone := net.DelegateInsecure("refresh.test.")
	zone.Serve(mustRR(t, "a.refresh.test. 300 IN A 192.0.2.80"))
	h := net.Handler()
	r := h.resolver
	key := cache.Key(dns.Question{Name: "refresh.test.", Qtype: dns.TypeNS, Qclass: dns.ClassINET}, false)

	resolveA(t, h, "a.refresh.test.")
	first, err := r.delegations.Get(key, "refresh.test.")
	if err != nil {
		t.Fatal(err)
	}

	r.delegations.Remove(key)
	if r.refreshDelegation(context.Background(), "refresh.test.", false, first) {
		t.Fatal("a refresh of a purged delegation reported a renewal")
	}
	if _, err := r.delegations.Get(key, "refresh.test."); err == nil {
		t.Fatal("a refresh brought back a purged delegation")
	}

	resolveA(t, h, "a.refresh.test.")
	newer, err := r.delegations.Get(key, "refresh.test.")
	if err != nil {
		t.Fatal(err)
	}
	if r.refreshDelegation(context.Background(), "refresh.test.", false, first) {
		t.Fatal("a refresh of a replaced delegation reported a renewal")
	}
	if d, err := r.delegations.Get(key, "refresh.test."); err != nil || d != newer {
		t.Fatal("a refresh overwrote the delegation that replaced its own")
	}

	if !r.refreshDelegation(context.Background(), "refresh.test.", false, newer) {
		t.Fatal("a refresh of the live delegation did not renew it")
	}
	if d, err := r.delegations.Get(key, "refresh.test."); err != nil || d == newer {
		t.Fatal("the live delegation was not renewed")
	}
}

// glueWithAnswerCache wires h the way production does for nameserver
// lookups: the resolver's internal queries go through the answer cache,
// its refreshes through the pipeline without it.
func glueWithAnswerCache(t *testing.T, world *hermeticNet, h *DNSHandler) {
	t.Helper()
	cfg := world.Config()
	cfg.CacheSize = 1024
	h.SetQueryer(pipelineQueryer{handlers: []middleware.Handler{answercache.New(cfg), h}})
	h.SetPrefetchQueryer(pipelineQueryer{handlers: []middleware.Handler{h}})
}

// TestGlueRefreshAsksTheAuthority: a glue refresh is not answered from the
// answer cache, which holds the very addresses being renewed: it reaches
// the zone that publishes them.
func TestGlueRefreshAsksTheAuthority(t *testing.T) {
	world := newHermeticNet(t)
	helper := world.Delegate("helper.test.")
	shop := world.DelegateVia("shop.test.", "ns1.helper.test.")
	for _, name := range []string{"a", "b"} {
		shop.Serve(mustRR(t, name+".shop.test. 300 IN A 192.0.2.60"))
	}
	helper.Serve(mustRR(t, "ns1.helper.test. 300 IN A "+shop.glue.String()))
	h := world.Handler()
	glueWithAnswerCache(t, world, h)
	r := h.resolver
	shopKey := cache.Key(dns.Question{Name: "shop.test.", Qtype: dns.TypeNS, Qclass: dns.ClassINET}, false)
	glueKey := cache.Key(dns.Question{Name: "ns1.helper.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET})

	resolveA(t, h, "a.shop.test.")
	first, ok := r.glueV4.Get(glueKey)
	if !ok {
		t.Fatal("the nameserver's address was not cached as glue")
	}
	asked := helper.asked("ns1.helper.test.", dns.TypeA)

	withRefreshShare(t, 1)
	r.delegations.Remove(shopKey)
	resolveA(t, h, "b.shop.test.")
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if got, ok := r.glueV4.Get(glueKey); ok && got != first {
			if helper.asked("ns1.helper.test.", dns.TypeA) == asked {
				t.Fatal("glue renewed from the answer cache without asking its zone")
			}
			return
		}
	}
	t.Fatal("glue read near its end was not refreshed")
}

// TestGlueRefreshLeavesNewerGlue: a glue refresh that finishes after its
// entry was replaced does not overwrite the newer addresses.
func TestGlueRefreshLeavesNewerGlue(t *testing.T) {
	world := newHermeticNet(t)
	helper := world.Delegate("helper.test.")
	shop := world.DelegateVia("shop.test.", "ns1.helper.test.")
	shop.Serve(mustRR(t, "a.shop.test. 300 IN A 192.0.2.60"))
	helper.Serve(mustRR(t, "ns1.helper.test. 300 IN A "+shop.glue.String()))
	h := world.Handler()
	r := h.resolver
	glueKey := cache.Key(dns.Question{Name: "ns1.helper.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET})

	resolveA(t, h, "a.shop.test.")
	first, ok := r.glueV4.Get(glueKey)
	if !ok {
		t.Fatal("the nameserver's address was not cached as glue")
	}
	newer := netip.MustParseAddr("192.0.2.20")
	r.addIPv4Cache(map[string]nsAddrs{"ns1.helper.test.": {addrs: []netip.Addr{newer}, ttl: 300}})

	if r.refreshGlue(context.Background(), r.glueV4, first, "ns1.helper.test.", dns.TypeA, false) {
		t.Fatal("a refresh of replaced glue reported a renewal")
	}
	got, ok := r.glueV4.Get(glueKey)
	if !ok || len(got.addrs) != 1 || got.addrs[0] != newer {
		t.Fatalf("glue %v, want the newer %v kept", got, newer)
	}
}

// TestRenewingStoresNoProvisionalDelegation: while a refresh builds the
// delegation it renews, the nameserver-address lookups store no provisional
// entry under its key, inline or from a deferred enrichment job, so one
// purged while they ran is not put back for a minute. Lookups for any other
// delegation still store theirs.
func TestRenewingStoresNoProvisionalDelegation(t *testing.T) {
	cfg := makeTestConfig()
	cfg.DNSSEC = "off"
	r := newWiredTestResolver(cfg)

	const host = "ns1.lease.example."
	const key = uint64(0xBEEF)
	q := dns.Question{Name: "www.lease.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	servers := func() *authority.Servers {
		s := &authority.Servers{Zone: "lease.example."}
		s.List = append(s.List, authority.NewServerFromAddrPort(netip.MustParseAddrPort("192.0.2.1:53")))
		return s
	}
	r.addIPv4Cache(map[string]nsAddrs{host: {addrs: []netip.Addr{netip.MustParseAddr("192.0.2.2")}, ttl: 300}})
	renewing := context.WithValue(context.Background(), contextKeyRenewing, key)

	if _, err := r.resolveV4Host(renewing, q, servers(), key, nil, host, false, lease.Lease{}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.delegations.Get(key, "lease.example."); err == nil {
		t.Fatal("a renewing lookup stored a provisional delegation")
	}

	// Deferred: the job carries the mark. It has run once the address it
	// resolves is in the server list.
	deferred := servers()
	r.enqueueV4Enrich(renewing, q, deferred, key, nil, []string{host}, false, lease.Lease{})
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		deferred.RLock()
		n := len(deferred.List)
		deferred.RUnlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the deferred enrichment never ran")
		}
	}
	if _, err := r.delegations.Get(key, "lease.example."); err == nil {
		t.Fatal("a deferred renewing lookup stored a provisional delegation")
	}

	// The mark is the renewed key's alone.
	other := context.WithValue(context.Background(), contextKeyRenewing, key+1)
	if _, err := r.resolveV4Host(other, q, servers(), key, nil, host, false, lease.Lease{}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.delegations.Get(key, "lease.example."); err != nil {
		t.Fatal("a lookup for another delegation lost its provisional entry")
	}
}
