package authority

import (
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/internal/cache"
	"github.com/semihalev/sdns/internal/dnsname"
	"github.com/semihalev/sdns/internal/lease"
)

// Delegation represents a cache entry holding the authoritative
// servers for a zone plus the DS RRset that proves the delegation.
//
// Lease is the immutable absolute expiry, always bounded. Storing the
// absolute deadlines, rather than a duration re-anchored at insertion, is
// what lets a descendant delegation inherit an ancestor's shorter lease
// without a scheduler pause between "compute remaining" and "store"
// silently re-inflating it (GHSA-mqfw-f48p-2vc8, Phoenix
// downward-delegation variant). A delegation served from a verified root
// copy also inherits the copy's signature expiration, a wall-clock
// instant, and the lease keeps it on that clock.
type Delegation struct {
	Servers *Servers
	DSSet   []dns.RR
	Lease   lease.Lease

	granted time.Duration    // what Lease had left when it was stored
	expiry  cache.ExpiryMark // the delegation cache's expiry index mark; its flag is the refresh claim
}

// Granted is how much of its lease the delegation had when it was stored,
// the measure a refresh judges what is left against.
func (d *Delegation) Granted() time.Duration { return d.granted }

// ClaimRefresh takes the delegation's one scheduled refresh, and reports
// whether this caller has it: a delegation is the target of one refresh at
// a time. A refresh walk passing through a due ancestor renews that one
// unclaimed; the compare-and-swap in Renew keeps a second walk doing the
// same from replacing the first one's result.
func (d *Delegation) ClaimRefresh() bool { return d.expiry.CompareAndSwapFlag(false, true) }

// ReleaseRefresh gives the claim back, for a refresh that is over, renewed
// or not.
func (d *Delegation) ReleaseRefresh() { d.expiry.SetFlag(false) }

// Cache type.
type Cache struct {
	cache *cache.Cache[*Delegation]

	now func() time.Time
}

// NewCache return new cache.
func NewCache() *Cache {
	n := &Cache{
		cache: cache.NewWithExpiry(defaultCap, maximumTTL, func(d *Delegation) *cache.ExpiryMark { return &d.expiry }),
		now:   time.Now,
	}

	return n
}

// (*Cache).Get returns the delegation entry for zone, held under key, or an
// error. The key is a hash of the zone, not the zone itself, so an entry
// stored for a different zone is not found.
func (n *Cache) Get(key uint64, zone string) (*Delegation, error) {
	d, ok := n.cache.Get(key)

	if !ok || !dnsname.EqualFold(d.Servers.Zone, zone) {
		return nil, cache.ErrCacheNotFound
	}

	// now() retains the monotonic clock reading, so a wall-clock step
	// cannot extend or prematurely expire a monotonic deadline, and a
	// wall-clock one ends when the wall clock reaches it.
	if d.Lease.Expired(n.now()) {
		return nil, cache.ErrCacheExpired
	}

	return d, nil
}

// (*Cache).Set stores a delegation entry that expires ttl from now.
//
// The lease must honour the parent-granted TTL. The former one-hour lower
// clamp inflated a short referral TTL (e.g. a 4s delegation) into a one-hour
// lease, which let a withdrawn child zone be kept alive indefinitely from its
// own authoritative NS answer, the ghost-domain vulnerability
// (GHSA-mqfw-f48p-2vc8). Only the upper bound is clamped now; a non-positive
// TTL is not cached at all (caching an already-expired entry is pointless and
// a zero TTL means "do not cache").
func (n *Cache) Set(key uint64, dsSet []dns.RR, servers *Servers, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	if ttl > maximumTTL {
		ttl = maximumTTL
	}

	n.store(key, dsSet, servers, lease.Until(n.now().Add(ttl)))
}

// (*Cache).SetUntil stores a delegation with an ABSOLUTE expiry, capped at
// the 12h ceiling. Resolver writes use this so a parent-granted deadline,
// possibly inherited from a shorter-lived ancestor, is stored verbatim
// rather than reconstructed from time.Until(deadline): any delay (including a
// scheduler pause) between computing the remaining duration and Set's
// now.Add(ttl) would otherwise restart the lease.
func (n *Cache) SetUntil(key uint64, dsSet []dns.RR, servers *Servers, expiresAt lease.Lease) {
	expiresAt, ok := n.admit(expiresAt)
	if !ok {
		return
	}

	n.store(key, dsSet, servers, expiresAt)
}

// admit caps a lease at the 12h ceiling and refuses one that is unbounded
// or already past: a delegation always has a lease, and caching an expired
// one is pointless.
func (n *Cache) admit(expiresAt lease.Lease) (lease.Lease, bool) {
	now := n.now()
	if expiresAt.IsZero() || expiresAt.Expired(now) {
		return lease.Lease{}, false
	}
	return expiresAt.Min(lease.Until(now.Add(maximumTTL))), true
}

// (*Cache).SetUntilIfAbsent is SetUntil for provisional writers: it stores
// only when the key holds no live delegation, absent, or present but past
// its expiry. A live entry always wins, atomically: the absent case inserts
// under the segment write lock (AddIfAbsent), and the expired case replaces
// exactly the expired value it examined (CompareAndSwap), so a real lease
// published by a concurrent walk can never be displaced by the provisional
// one racing it. An entry held for another zone is no delegation of
// this one, and is replaced as an expired one is.
//
// It returns the delegation that is live under the key afterwards, the one
// it stored, or the one that beat it. Callers that go on to use the
// delegation must use the returned value and not their own inputs: servers,
// DS set and expiry belong to one entry, and pairing a winner's servers
// with a loser's DS chain would validate one delegation's answers against
// another's keys. A nil return means nothing is live (a past deadline is
// not stored).
func (n *Cache) SetUntilIfAbsent(key uint64, dsSet []dns.RR, servers *Servers, expiresAt lease.Lease) *Delegation {
	expiresAt, ok := n.admit(expiresAt)
	if !ok {
		return nil
	}

	d := n.newDelegation(dsSet, servers, expiresAt)
	for {
		cur, ok := n.cache.Get(key)
		if !ok {
			if n.cache.AddIfAbsentUntil(key, d, leaseEnd(expiresAt)) {
				return d
			}
			// Lost the insert race; re-examine what landed.
			continue
		}
		if dnsname.EqualFold(cur.Servers.Zone, servers.Zone) && !cur.Lease.Expired(n.now()) {
			return cur
		}
		if n.cache.CompareAndSwapUntil(key, cur, d, leaseEnd(expiresAt)) {
			return d
		}
		// The value was replaced under us; re-examine the newer one.
	}
}

// (*Cache).Renew replaces old with a delegation holding the given servers,
// DS set and lease, if old is still the delegation under key, and reports
// whether it did. A refresh renews exactly the entry it set out from: one
// another writer replaced, or a purge removed, meanwhile is left alone.
// The lease is admitted as SetUntil admits one, capped and never past.
func (n *Cache) Renew(key uint64, old *Delegation, dsSet []dns.RR, servers *Servers, expiresAt lease.Lease) bool {
	expiresAt, ok := n.admit(expiresAt)
	if !ok {
		return false
	}
	return n.cache.CompareAndSwapUntil(key, old, n.newDelegation(dsSet, servers, expiresAt), leaseEnd(expiresAt))
}

func (n *Cache) store(key uint64, dsSet []dns.RR, servers *Servers, expiresAt lease.Lease) {
	n.cache.AddUntil(key, n.newDelegation(dsSet, servers, expiresAt), leaseEnd(expiresAt))
}

// newDelegation builds an entry for an admitted lease, recording what the
// lease grants from now.
func (n *Cache) newDelegation(dsSet []dns.RR, servers *Servers, expiresAt lease.Lease) *Delegation {
	granted, _ := expiresAt.Remaining(n.now())
	return &Delegation{
		Servers: servers,
		DSSet:   dsSet,
		Lease:   expiresAt,
		granted: granted,
	}
}

// leaseEnd is the instant a delegation's expiry record is filed for: its
// monotonic deadline when it has one, else its wall-clock one. A lease
// runs out at the earlier of the two, so either is at or after the end;
// a wall-clock one read early, the clock since stepped back, only comes
// round again.
func leaseEnd(l lease.Lease) time.Time {
	if until := l.Mono().Until; !until.IsZero() {
		return until
	}
	return l.Wall().Until
}

// Prune removes the delegations whose leases have run out and whose
// expiry records have come due, and returns how many. A delegation is
// otherwise only replaced or evicted, never dropped for having expired:
// Get reports it expired and leaves it in place.
func (n *Cache) Prune() int {
	return n.cache.Expire(func(d *Delegation) (cache.Verdict, time.Time) {
		now := n.now()
		left, bounded := d.Lease.Remaining(now)
		switch {
		case !bounded:
			return cache.Alive, time.Time{}
		case left <= 0:
			return cache.Dead, time.Time{}
		}
		return cache.Alive, now.Add(left)
	})
}

// Len returns how many delegations the cache holds, expired ones not yet
// pruned included.
func (n *Cache) Len() int {
	return n.cache.Len()
}

// (*Cache).Remove remove remove a cache.
func (n *Cache) Remove(key uint64) {
	n.cache.Remove(key)
}

const (
	maximumTTL = 12 * time.Hour
	defaultCap = 1024 * 256
)
