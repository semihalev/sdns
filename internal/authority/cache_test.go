package authority

import (
	"reflect"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/internal/cache"
	"github.com/semihalev/sdns/internal/lease"
)

func Test_Cache(t *testing.T) {
	nscache := NewCache()

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn("example.com."), dns.TypeA)
	key := cache.Key(m.Question[0])

	a := NewServer("0.0.0.0:53", IPv4)
	_ = a.String()

	servers := &Servers{List: []*Server{a}}

	_, err := nscache.Get(key, "")
	if err == nil {
		t.Errorf("expected an error, got nil")
	}
	if !reflect.DeepEqual(err.Error(), "cache not found") {
		t.Errorf("'cache not found' = %v, want %v", "cache not found", err.Error())
	}

	nscache.Set(key, nil, servers, time.Hour)

	_, err = nscache.Get(key, "")
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	nscache.now = func() time.Time {
		return time.Now().Add(30 * time.Minute)
	}
	_, err = nscache.Get(key, "")
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	nscache.now = func() time.Time {
		return time.Now().Add(2 * time.Hour)
	}
	_, err = nscache.Get(key, "")
	if err == nil {
		t.Errorf("expected an error, got nil")
	}
	if !reflect.DeepEqual(err.Error(), "cache expired") {
		t.Errorf("'cache expired' = %v, want %v", "cache expired", err.Error())
	}

	_, err = nscache.Get(key, "")
	if err == nil {
		t.Errorf("expected an error, got nil")
	}

	nscache.Remove(key)
}

// Test_CacheSetTTL locks in the ghost-domain (GHSA-mqfw-f48p-2vc8) lease
// semantics: the parent-granted TTL is honoured exactly (no lower floor),
// only the 12h ceiling is applied, and non-positive TTLs are not cached. The
// old code floored any sub-1h TTL to one hour, which is what let a withdrawn
// child survive.
func Test_CacheSetTTL(t *testing.T) {
	nscache := NewCache()
	base := time.Now()
	nscache.now = func() time.Time { return base }

	servers := &Servers{List: []*Server{NewServer("1.2.3.4:53", IPv4)}}

	const (
		capped = uint64(1) // 24h -> clamped to 12h
		short  = uint64(2) // 4s  -> honoured exactly (used to be floored to 1h)
		zero   = uint64(3) // 0   -> not cached
		neg    = uint64(4) // <0  -> not cached
	)

	nscache.Set(capped, nil, servers, 24*time.Hour)
	nscache.Set(short, nil, servers, 4*time.Second)
	nscache.Set(zero, nil, servers, 0)
	nscache.Set(neg, nil, servers, -time.Second)

	// A 4s delegation is valid at 3s and expired by 5s, proving it was NOT
	// inflated to the old one-hour floor.
	nscache.now = func() time.Time { return base.Add(3 * time.Second) }
	if _, err := nscache.Get(short, ""); err != nil {
		t.Fatalf("4s delegation should be valid at 3s: %v", err)
	}
	nscache.now = func() time.Time { return base.Add(5 * time.Second) }
	if _, err := nscache.Get(short, ""); err == nil {
		t.Fatal("4s delegation must be expired by 5s (old code floored it to 1h)")
	}

	// 24h TTL is capped to 12h: valid at 11h, expired by 13h.
	nscache.now = func() time.Time { return base.Add(11 * time.Hour) }
	if _, err := nscache.Get(capped, ""); err != nil {
		t.Fatalf("24h TTL should be capped to 12h and valid at 11h: %v", err)
	}
	nscache.now = func() time.Time { return base.Add(13 * time.Hour) }
	if _, err := nscache.Get(capped, ""); err == nil {
		t.Fatal("24h TTL capped to 12h must be expired by 13h")
	}

	// Non-positive TTLs are never cached.
	nscache.now = func() time.Time { return base }
	if _, err := nscache.Get(zero, ""); err == nil {
		t.Fatal("zero-TTL delegation must not be cached")
	}
	if _, err := nscache.Get(neg, ""); err == nil {
		t.Fatal("negative-TTL delegation must not be cached")
	}
}

// Test_CacheSetUntil locks in the absolute-deadline semantics that the
// Phoenix T2 inheritance fix depends on: the supplied deadline is stored
// verbatim (never re-anchored), past/equal deadlines are not cached, and the
// 12h ceiling still applies.
func Test_CacheSetUntil(t *testing.T) {
	nscache := NewCache()
	base := time.Now()
	nscache.now = func() time.Time { return base }

	servers := &Servers{List: []*Server{NewServer("1.2.3.4:53", IPv4)}}

	const (
		exact  = uint64(1) // stored verbatim
		past   = uint64(2) // before now -> not cached
		atNow  = uint64(3) // equal to now -> not cached
		capped = uint64(4) // beyond 12h -> capped
	)

	deadline := base.Add(10 * time.Second)
	nscache.SetUntil(exact, nil, servers, lease.Until(deadline))
	nscache.SetUntil(past, nil, servers, lease.Until(base.Add(-time.Second)))
	nscache.SetUntil(atNow, nil, servers, lease.Until(base))
	nscache.SetUntil(capped, nil, servers, lease.Until(base.Add(24*time.Hour)))

	// The absolute deadline is stored exactly as supplied.
	d, err := nscache.Get(exact, "")
	if err != nil {
		t.Fatalf("SetUntil entry should be cached: %v", err)
	}
	if got := d.Lease.Mono().Until; !got.Equal(deadline) {
		t.Fatalf("lease = %v, want the supplied deadline %v (re-anchored?)", got, deadline)
	}

	// Valid strictly before the deadline, expired exactly at it.
	nscache.now = func() time.Time { return deadline.Add(-time.Nanosecond) }
	if _, err := nscache.Get(exact, ""); err != nil {
		t.Fatalf("entry should be valid just before its deadline: %v", err)
	}
	nscache.now = func() time.Time { return deadline }
	if _, err := nscache.Get(exact, ""); err == nil {
		t.Fatal("entry must be expired exactly at its deadline")
	}

	// Past and now-equal deadlines are never cached.
	nscache.now = func() time.Time { return base }
	if _, err := nscache.Get(past, ""); err == nil {
		t.Fatal("past deadline must not be cached")
	}
	if _, err := nscache.Get(atNow, ""); err == nil {
		t.Fatal("deadline equal to now must not be cached")
	}

	// A deadline beyond the ceiling is capped to now+12h.
	d, err = nscache.Get(capped, "")
	if err != nil {
		t.Fatalf("capped entry should be cached: %v", err)
	}
	if want, got := base.Add(12*time.Hour), d.Lease.Mono().Until; !got.Equal(want) {
		t.Fatalf("lease = %v, want ceiling %v", got, want)
	}
}

// TestSetUntilIfAbsent pins the provisional writer's contract: a live lease
// always survives it, an absent or expired slot accepts it. The concurrent
// leg hammers provisional writes against a live lease. The guard runs under
// the segment lock, so none of them may displace it.
func TestSetUntilIfAbsent(t *testing.T) {
	nscache := NewCache()
	servers := &Servers{List: []*Server{NewServer("192.0.2.1:53", IPv4)}}
	provisional := &Servers{List: []*Server{NewServer("192.0.2.2:53", IPv4)}}
	const key = uint64(0x1234)

	t.Run("absent slot accepts the provisional", func(t *testing.T) {
		nscache.SetUntilIfAbsent(key, nil, provisional, lease.Until(time.Now().Add(time.Minute)))
		d, err := nscache.Get(key, "")
		if err != nil {
			t.Fatalf("provisional not stored: %v", err)
		}
		if d.Servers != provisional {
			t.Fatal("stored someone else's servers")
		}
	})

	t.Run("a live lease survives provisional writers", func(t *testing.T) {
		until := time.Now().Add(time.Hour)
		nscache.SetUntil(key, nil, servers, lease.Until(until))

		done := make(chan struct{})
		for i := 0; i < 8; i++ {
			go func() {
				defer func() { done <- struct{}{} }()
				for j := 0; j < 200; j++ {
					nscache.SetUntilIfAbsent(key, nil, provisional, lease.Until(time.Now().Add(time.Minute)))
				}
			}()
		}
		for i := 0; i < 8; i++ {
			<-done
		}

		d, err := nscache.Get(key, "")
		if err != nil {
			t.Fatalf("lease vanished: %v", err)
		}
		if d.Servers != servers || !d.Lease.Mono().Until.Equal(until) {
			t.Fatalf("live lease displaced: servers=%v expires=%v", d.Servers == servers, d.Lease.Mono().Until)
		}
	})

	t.Run("an expired slot accepts the provisional", func(t *testing.T) {
		past := time.Now().Add(-2 * time.Hour)
		nscache.now = func() time.Time { return past }
		nscache.SetUntil(key, nil, servers, lease.Until(past.Add(time.Minute)))
		nscache.now = time.Now

		nscache.SetUntilIfAbsent(key, nil, provisional, lease.Until(time.Now().Add(time.Minute)))
		d, err := nscache.Get(key, "")
		if err != nil {
			t.Fatalf("expired slot not replaced: %v", err)
		}
		if d.Servers != provisional {
			t.Fatal("the expired lease survived the provisional writer")
		}
	})
}

// TestDelegationBelongsToItsZone: an entry is found only for the zone it was
// stored for, whichever case the zone is spelled in, and a provisional store
// for another zone replaces it instead of returning it.
func TestDelegationBelongsToItsZone(t *testing.T) {
	nscache := NewCache()
	const key = uint64(0x1234)
	one := &Servers{Zone: "one.example.", List: []*Server{NewServer("192.0.2.1:53", IPv4)}}
	two := &Servers{Zone: "two.example.", List: []*Server{NewServer("192.0.2.2:53", IPv4)}}

	nscache.SetUntil(key, nil, one, lease.Until(time.Now().Add(time.Hour)))
	if d, err := nscache.Get(key, "two.example."); err != cache.ErrCacheNotFound || d != nil {
		t.Fatalf("two.example. got (%v, %v), want not found", d, err)
	}
	if d, err := nscache.Get(key, "ONE.example."); err != nil || d.Servers != one {
		t.Fatalf("one.example. lost its own delegation: %v", err)
	}

	live := nscache.SetUntilIfAbsent(key, nil, two, lease.Until(time.Now().Add(time.Minute)))
	if live == nil || live.Servers != two {
		t.Fatalf("the provisional store returned %v, want two.example.'s own delegation", live)
	}
	if d, err := nscache.Get(key, "two.example."); err != nil || d != live {
		t.Fatalf("two.example.'s delegation was not stored: %v", err)
	}
}

// Prune removes a delegation once its lease has run out and its expiry
// record has come due, through either door that stores one, and keeps the
// ones still live. Get alone reports an expired delegation and leaves it.
func TestPruneRemovesExpiredDelegations(t *testing.T) {
	nscache := NewCache()
	base := time.Now()
	cur := base
	nscache.now = func() time.Time { return cur }
	nscache.cache.SetExpiryClock(func() time.Time { return cur })
	servers := &Servers{List: []*Server{NewServer("1.2.3.4:53", IPv4)}}

	nscache.SetUntil(1, nil, servers, lease.Until(base.Add(10*time.Second)))
	nscache.SetUntilIfAbsent(2, nil, servers, lease.Until(base.Add(20*time.Second)))
	nscache.SetUntil(3, nil, servers, lease.Until(base.Add(time.Hour)))

	// Buckets are 12h/256, about 169 s wide: both short leases have run
	// out and their buckets have passed by 400 s.
	cur = base.Add(400 * time.Second)
	if _, err := nscache.Get(1, ""); err == nil {
		t.Fatal("the 10 s delegation is live at 400 s")
	}
	if n := nscache.Len(); n != 3 {
		t.Fatalf("Get dropped something: %d held, want 3", n)
	}
	if removed := nscache.Prune(); removed != 2 {
		t.Fatalf("pruned %d, want the 2 expired", removed)
	}
	if _, err := nscache.Get(3, ""); err != nil {
		t.Fatalf("the live delegation: %v", err)
	}
	cur = base.Add(time.Hour + 400*time.Second)
	if removed := nscache.Prune(); removed != 1 || nscache.Len() != 0 {
		t.Fatalf("pruned %d, %d left once the hour ran out; want 1 and 0", removed, nscache.Len())
	}
}

// TestDelegationGrantedAndRenew pins what a refresh relies on: an entry
// records what its lease granted when it was stored, capped as the lease is;
// one refresh holds the claim at a time; and Renew replaces only the very
// entry the refresh set out from, never one replaced or removed meanwhile.
func TestDelegationGrantedAndRenew(t *testing.T) {
	nscache := NewCache()
	base := time.Now()
	nscache.now = func() time.Time { return base }
	servers := &Servers{List: []*Server{NewServer("192.0.2.1:53", IPv4)}}
	const key = uint64(0x5151)

	nscache.SetUntil(key, nil, servers, lease.Until(base.Add(24*time.Hour)))
	old, err := nscache.Get(key, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := old.Granted(); got != 12*time.Hour {
		t.Fatalf("granted %v, want the capped 12h", got)
	}
	if prov := nscache.SetUntilIfAbsent(uint64(0x5152), nil, servers, lease.Until(base.Add(time.Minute))); prov.Granted() != time.Minute {
		t.Fatalf("provisional granted %v, want 1m", prov.Granted())
	}

	if !old.ClaimRefresh() {
		t.Fatal("first claim refused")
	}
	if old.ClaimRefresh() {
		t.Fatal("second claim taken while the first holds it")
	}
	old.ReleaseRefresh()
	if !old.ClaimRefresh() {
		t.Fatal("claim not taken after release")
	}

	later := base.Add(11 * time.Hour)
	nscache.now = func() time.Time { return later }
	renewed := &Servers{List: []*Server{NewServer("192.0.2.2:53", IPv4)}}
	if !nscache.Renew(key, old, nil, renewed, lease.Until(later.Add(2*time.Hour))) {
		t.Fatal("Renew refused the entry it set out from")
	}
	cur, err := nscache.Get(key, "")
	if err != nil || cur.Servers != renewed {
		t.Fatalf("renewed entry not stored: %v", err)
	}
	if want := later.Add(2 * time.Hour); !cur.Lease.Mono().Until.Equal(want) || cur.Granted() != 2*time.Hour {
		t.Fatalf("renewed lease %v granted %v, want %v and 2h", cur.Lease.Mono().Until, cur.Granted(), want)
	}
	if !cur.ClaimRefresh() {
		t.Fatal("a renewed entry must start unclaimed")
	}

	// The old entry is gone: a second refresh from it renews nothing.
	if nscache.Renew(key, old, nil, servers, lease.Until(later.Add(time.Hour))) {
		t.Fatal("Renew replaced an entry it did not set out from")
	}
	// A removed entry is not brought back.
	nscache.Remove(key)
	if nscache.Renew(key, cur, nil, servers, lease.Until(later.Add(time.Hour))) {
		t.Fatal("Renew brought back a removed entry")
	}
	if _, err := nscache.Get(key, ""); err == nil {
		t.Fatal("removed entry is cached again")
	}
	// A past lease renews nothing.
	nscache.SetUntil(key, nil, servers, lease.Until(later.Add(time.Hour)))
	cur, _ = nscache.Get(key, "")
	if nscache.Renew(key, cur, nil, servers, lease.Until(later.Add(-time.Second))) {
		t.Fatal("Renew stored a past lease")
	}
}
