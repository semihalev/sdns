package cache

import (
	"context"
	"net"
	"net/netip"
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

// The class filter runs on a truncated reply passed through too, and its
// filtered copy of a request-local SERVFAIL keeps the request-local mark,
// so the failure stays out of the shared RFC 9520 cache, and its copy of a
// validation SERVFAIL keeps the validation mark, so failover does not
// replace the verdict and the cache records it as one.
func TestForeignClassFilterKeepsTCAndRequestLocalMark(t *testing.T) {
	chRR := func(name string) dns.RR {
		return &dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassCHAOS, Ttl: 300},
			A:   net.ParseIP("198.51.100.66").To4(),
		}
	}
	run := func(t *testing.T, c *Cache, qname string, next middleware.HandlerFunc) (*dns.Msg, *dns.Msg) {
		t.Helper()
		req := new(dns.Msg)
		req.SetQuestion(qname, dns.TypeA)
		w := mock.NewWriter("udp", "127.0.0.1:0")
		chain := middleware.NewChain([]middleware.Handler{c, next})
		chain.Reset(w, req)
		chain.Next(context.Background())
		if !w.Written() {
			t.Fatal("no reply written")
		}
		return req, w.Msg()
	}

	t.Run("truncated", func(t *testing.T) {
		c := New(&config.Config{CacheSize: 1024, Expire: 300})
		defer c.Stop()
		_, got := run(t, c, "tc.test.", func(_ context.Context, ch *middleware.Chain) {
			resp := new(dns.Msg)
			resp.SetReply(ch.Request.Msg())
			resp.Truncated = true
			resp.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: "tc.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("192.0.2.1").To4(),
				},
				chRR("tc.test."),
			}
			resp.Ns = []dns.RR{chRR("tc.test.")}
			_ = ch.Writer.WriteMsg(resp)
			ch.Cancel()
		})
		if !got.Truncated {
			t.Fatal("TC bit lost")
		}
		if len(got.Answer) != 1 || got.Answer[0].Header().Class != dns.ClassINET || len(got.Ns) != 0 {
			t.Fatalf("truncated reply kept a CH record: answer %v, authority %v", got.Answer, got.Ns)
		}
	})

	t.Run("request-local SERVFAIL", func(t *testing.T) {
		c := New(&config.Config{CacheSize: 1024, Expire: 300})
		defer c.Stop()
		req, got := run(t, c, "local.test.", func(ctx context.Context, ch *middleware.Chain) {
			resp := new(dns.Msg)
			resp.SetRcode(ch.Request.Msg(), dns.RcodeServerFailure)
			resp.Ns = []dns.RR{chRR("local.test.")}
			markCtx, _ := middleware.EnsureResolutionAttemptGuard(ctx)
			middleware.MarkRequestLocalFailureResponse(markCtx, resp, middleware.ErrResolutionAttemptLimit)
			_ = ch.Writer.WriteMsg(resp)
			ch.Cancel()
		})
		if got.Rcode != dns.RcodeServerFailure || len(got.Ns) != 0 {
			t.Fatalf("reply rcode %d authority %v, want SERVFAIL without the CH record", got.Rcode, got.Ns)
		}
		if hit, cached := c.store.LookupFailure(req, netip.Prefix{}); cached {
			t.Fatalf("a request-local failure entered the shared cache: %#v", hit)
		}
	})

	t.Run("validation SERVFAIL", func(t *testing.T) {
		c := New(&config.Config{CacheSize: 1024, Expire: 300})
		defer c.Stop()
		verdict := false
		req := new(dns.Msg)
		req.SetQuestion("bogus.test.", dns.TypeA)
		w := mock.NewWriter("udp", "127.0.0.1:0")
		chain := middleware.NewChain([]middleware.Handler{
			middleware.HandlerFunc(func(ctx context.Context, ch *middleware.Chain) {
				ch.Writer = &verdictWriter{ResponseWriter: ch.Writer, ctx: ctx, verdict: &verdict}
				ch.Next(ctx)
			}),
			c,
			middleware.HandlerFunc(func(ctx context.Context, ch *middleware.Chain) {
				resp := new(dns.Msg)
				resp.SetRcode(ch.Request.Msg(), dns.RcodeServerFailure)
				resp.Ns = []dns.RR{chRR("bogus.test.")}
				middleware.MarkValidationFailureResponse(ctx, resp)
				_ = ch.Writer.WriteMsg(resp)
				ch.Cancel()
			}),
		})
		chain.Reset(w, req)
		chain.Next(context.Background())
		if !w.Written() {
			t.Fatal("no reply written")
		}
		if got := w.Msg(); got.Rcode != dns.RcodeServerFailure || len(got.Ns) != 0 {
			t.Fatalf("reply rcode %d authority %v, want SERVFAIL without the CH record", got.Rcode, got.Ns)
		}
		if !verdict {
			t.Fatal("the filtered reply lost the validation failure mark on its way out")
		}
		hit, cached := c.store.LookupFailure(req, netip.Prefix{})
		if !cached || hit.Provenance != FailureProvenanceValidation {
			t.Fatalf("failure cache entry %#v (cached %v), want validation provenance", hit, cached)
		}
	})
}

// verdictWriter records whether the reply it passes on carries the
// validation failure mark, as the failover wrapper reads it.
type verdictWriter struct {
	middleware.ResponseWriter
	ctx     context.Context
	verdict *bool
}

func (w *verdictWriter) WriteMsg(m *dns.Msg) error {
	*w.verdict = middleware.IsValidationFailureResponse(w.ctx, m)
	return w.ResponseWriter.WriteMsg(m)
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
