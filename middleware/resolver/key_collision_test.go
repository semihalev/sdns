package resolver

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/internal/authority"
	"github.com/semihalev/sdns/internal/cache"
)

// The cache keys are a 64-bit hash without a secret, so the owner of any
// zone can name a child whose key is another zone's. These two names share
// the key of a CD=0 NS question.
const (
	collisionVictim   = "bank.lab."
	collisionAttacker = "xymqpsluko7c6v2msqivs3k55u5q2wy6qb8.evil.lab."
)

func requireCollision(t *testing.T) {
	t.Helper()
	key := func(name string) uint64 {
		return cache.Key(dns.Question{Name: name, Qtype: dns.TypeNS, Qclass: dns.ClassINET}, false)
	}
	if key(collisionVictim) != key(collisionAttacker) {
		t.Fatal("the two names no longer collide, this test needs a new pair")
	}
}

// TestCollidingZoneDoesNotTakeOverDelegation: once a zone that collides
// with the victim's is cached, the victim's names still resolve at the
// victim's servers, and the attacker's at its own, in either order.
func TestCollidingZoneDoesNotTakeOverDelegation(t *testing.T) {
	requireCollision(t)
	for _, tc := range []struct {
		name   string
		signed bool
	}{{"unsigned victim", false}, {"signed victim", true}} {
		t.Run(tc.name, func(t *testing.T) {
			hnet := newHermeticNet(t)
			delegate := hnet.DelegateInsecure
			if tc.signed {
				delegate = hnet.Delegate
			}
			delegate(collisionVictim).Serve(mustRR(t, "www."+collisionVictim+" 300 IN A 192.0.2.111"))
			// The attacker's servers answer for the victim's name too.
			attacker := hnet.DelegateInsecure(collisionAttacker)
			attacker.Serve(mustRR(t, "x."+collisionAttacker+" 300 IN A 203.0.113.66"))
			attacker.server.serve("www."+collisionVictim, dns.TypeA, mustRR(t, "www."+collisionVictim+" 300 IN A 203.0.113.66"))
			h := hnet.Handler()

			check := func(name, want string) {
				t.Helper()
				var got []string
				for _, rr := range resolveA(t, h, name).Answer {
					if a, ok := rr.(*dns.A); ok {
						got = append(got, a.A.String())
					}
				}
				if len(got) != 1 || got[0] != want {
					t.Fatalf("%s = %v, want %s", name, got, want)
				}
			}
			check("x."+collisionAttacker, "203.0.113.66")
			check("www."+collisionVictim, "192.0.2.111")
			check("x."+collisionAttacker, "203.0.113.66")
		})
	}
}

// TestCollidingZoneNotShownAsNameservers: the nameserver report for a zone
// does not list a colliding zone's servers under its name.
func TestCollidingZoneNotShownAsNameservers(t *testing.T) {
	requireCollision(t)
	root := &authority.Servers{Zone: rootzone, List: []*authority.Server{authority.NewServer("192.0.2.1:53", authority.IPv4)}}
	r := &Resolver{delegations: authority.NewCache(), rootServers: root}
	r.delegations.Set(cache.Key(dns.Question{Name: collisionAttacker, Qtype: dns.TypeNS, Qclass: dns.ClassINET}, false), nil,
		&authority.Servers{Zone: collisionAttacker, List: []*authority.Server{authority.NewServer("203.0.113.66:53", authority.IPv4)}}, time.Hour)

	resp := (&DNSHandler{resolver: r}).nsStats(new(dns.Msg).SetQuestion(collisionVictim, dns.TypeNULL))
	if len(resp.Ns) != 1 || resp.Ns[0].Header().Name != rootzone {
		t.Fatalf("report = %v, want the root servers", resp.Ns)
	}
}

// TestCollidingLookupsAreNotGrouped: two questions in flight at the same
// servers are one lookup only when they are the same question. Grouped by a
// colliding hash, the second would be handed the first one's response.
func TestCollidingLookupsAreNotGrouped(t *testing.T) {
	requireCollision(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	arrived, release, ready := make(chan struct{}), make(chan struct{}), make(chan struct{})
	// The resolver sends the question again when the held answer is late.
	arrive := sync.OnceFunc(func() { close(arrived) })
	srv := &dns.Server{PacketConn: conn, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if q.Question[0].Name == collisionAttacker {
			arrive()
			select {
			case <-release:
			case <-ctx.Done():
				return
			}
		}
		m := new(dns.Msg).SetReply(q)
		m.Authoritative = true
		m.Answer = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: q.Question[0].Name, Class: dns.ClassINET, Rrtype: dns.TypeNS, Ttl: 60}, Ns: "ns.example."}}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })
	servers := &authority.Servers{Zone: ".", List: []*authority.Server{authority.NewServer(conn.LocalAddr().String(), authority.IPv4)}}
	r := newAttackHarnessResolver(servers)

	type result struct {
		msg *dns.Msg
		err error
	}
	lookup := func(ctx context.Context, name string, done chan<- result) {
		msg, err := r.groupLookup(ctx, &resolveState{}, new(dns.Msg).SetQuestion(name, dns.TypeNS), servers, false)
		done <- result{msg, err}
	}
	first, second := make(chan result, 1), make(chan result, 1)
	go lookup(ctx, collisionAttacker, first)
	select {
	case <-arrived:
	case <-ctx.Done():
		t.Fatal("the first lookup did not reach the authority")
	}
	// Done is evaluated after groupLookup registers its singleflight call.
	follower := &attemptGuardSignalContext{Context: ctx, ready: make(chan struct{})}
	go lookup(follower, collisionVictim, second)
	select {
	case <-follower.ready:
	case <-ctx.Done():
		t.Fatal("the second lookup did not reach singleflight")
	}
	close(release)

	for name, done := range map[string]chan result{collisionAttacker: first, collisionVictim: second} {
		got := <-done
		if got.err != nil || got.msg == nil || len(got.msg.Answer) != 1 {
			t.Fatalf("%s: (%v, %v), want one answer", name, got.msg, got.err)
		}
		if owner := got.msg.Answer[0].Header().Name; owner != name {
			t.Errorf("%s was handed the response for %s", name, owner)
		}
	}
}
