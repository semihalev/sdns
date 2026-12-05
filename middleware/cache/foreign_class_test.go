package cache

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/config"
	"github.com/semihalev/sdns/internal/lease"
	"github.com/semihalev/sdns/internal/mock"
	"github.com/semihalev/sdns/middleware"
)

// An upstream's answer to an IN question may carry records of another
// class beside the IN ones. They must not reach the client, be stored
// under the IN key and replayed, or, a CNAME, be followed
// (GHSA-9xw3-783g-gxxw).
func TestForeignClassRecordsAreDropped(t *testing.T) {
	in := &dns.A{
		Hdr: dns.RR_Header{Name: "mixed.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP("192.0.2.1").To4(),
	}
	ch := &dns.A{
		Hdr: dns.RR_Header{Name: "mixed.test.", Rrtype: dns.TypeA, Class: dns.ClassCHAOS, Ttl: 300},
		A:   net.ParseIP("198.51.100.66").To4(),
	}
	alias := &dns.CNAME{
		Hdr:    dns.RR_Header{Name: "alias.test.", Rrtype: dns.TypeCNAME, Class: dns.ClassCHAOS, Ttl: 300},
		Target: "attacker.test.",
	}

	for _, tc := range []struct {
		name    string
		qname   string
		answer  []dns.RR
		wantLen int
	}{
		{"mixed IN and CH answer", "mixed.test.", []dns.RR{in, ch}, 1},
		{"CH CNAME", "alias.test.", []dns.RR{alias}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(&config.Config{CacheSize: 1024, Expire: 300})
			defer c.Stop()
			q := &stubQueryer{responses: map[string]*dns.Msg{}}
			c.queryer = q

			upstream := 0
			next := middleware.HandlerFunc(func(ctx context.Context, chain *middleware.Chain) {
				upstream++
				resp := new(dns.Msg)
				resp.SetReply(chain.Request.Msg())
				resp.Answer = append([]dns.RR(nil), tc.answer...)
				_ = chain.Writer.WriteMsg(resp)
				chain.Cancel()
			})

			for i := range 2 {
				req := new(dns.Msg)
				req.SetQuestion(tc.qname, dns.TypeA)
				w := mock.NewWriter("udp", "127.0.0.1:0")
				chain := middleware.NewChain([]middleware.Handler{c, next})
				chain.Reset(w, req)
				chain.Next(context.Background())

				if !w.Written() {
					t.Fatalf("query %d: no reply written", i+1)
				}
				got := w.Msg().Answer
				if len(got) != tc.wantLen {
					t.Fatalf("query %d: %d answers, want %d: %v", i+1, len(got), tc.wantLen, got)
				}
				for _, rr := range got {
					if rr.Header().Class != dns.ClassINET {
						t.Fatalf("query %d: a %s record reached the client", i+1, dns.ClassToString[rr.Header().Class])
					}
				}
			}
			if q.calls != 0 {
				t.Fatalf("the chase asked %d times: a CH CNAME was followed", q.calls)
			}
			if tc.wantLen > 0 && upstream != 1 {
				t.Fatalf("upstream asked %d times, want 1: the IN answer was not cached", upstream)
			}
		})
	}
}

// A prefetch refresh and the resolver's own store write reach the Store
// directly, past ResponseWriter.WriteMsg. The class rule holds there too.
func TestForeignClassDroppedOnDirectStoreWrites(t *testing.T) {
	q := dns.Question{Name: "mixed.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	key := CacheKey{Question: q}.Hash()
	mixed := func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(q.Name, q.Qtype)
		m.Response = true
		m.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("192.0.2.1").To4(),
			},
			&dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassCHAOS, Ttl: 300},
				A:   net.ParseIP("198.51.100.66").To4(),
			},
		}
		return m
	}
	onlyIN := func(t *testing.T, s *Store, what string) {
		t.Helper()
		entry, ok := s.LookupByKey(key)
		if !ok {
			t.Fatalf("%s: nothing stored", what)
		}
		got := entry.storedMsg().Answer
		if len(got) != 1 || got[0].Header().Class != dns.ClassINET {
			t.Fatalf("%s: stored answer %v, want the IN record alone", what, got)
		}
	}

	s := NewStore(
		NewPositiveCache(1024, minTTL, maxTTL, &CacheMetrics{}),
		NewNegativeCache(1024, minTTL, time.Hour, &CacheMetrics{}),
		CacheConfig{},
	)
	s.SetFromResponseWithCut(mixed(), false, lease.Lease{})
	onlyIN(t, s, "direct write")

	current, _ := s.LookupByKey(key)
	if !s.ReplaceIfCurrent(key, current, mixed(), lease.Lease{}) {
		t.Fatal("refresh of the current entry was not stored")
	}
	onlyIN(t, s, "refresh")

	c := New(&config.Config{CacheSize: 1024, Expire: 300})
	defer c.Stop()
	c.Set(key, mixed())
	onlyIN(t, c.store, "plugin Set")
}
