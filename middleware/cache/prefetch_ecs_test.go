package cache

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/config"
	"github.com/semihalev/sdns/internal/mock"
	"github.com/semihalev/sdns/middleware"
	"github.com/semihalev/sdns/middleware/edns"
	"github.com/semihalev/sdns/middleware/forwarder"
)

func TestPrefetchKeepsAddresslessScopedReplyOutOfSharedEntry(t *testing.T) {
	for _, stale := range []bool{false, true} {
		name := "prefetch"
		if stale {
			name = "stale"
		}
		t.Run(name, func(t *testing.T) {
			const domain = "prefetch.example."
			var calls, ecsCalls atomic.Int32
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ready := make(chan struct{})
			srv := &dns.Server{
				PacketConn: pc, NotifyStartedFunc: func() { close(ready) },
				Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
					calls.Add(1)
					resp := staleTestAnswer(q, "192.0.2.1")
					if opt := q.IsEdns0(); opt != nil {
						for _, option := range opt.Option {
							sub, ok := option.(*dns.EDNS0_SUBNET)
							if !ok {
								continue
							}
							ecsCalls.Add(1)
							if sub.SourceNetmask > 0 {
								_ = w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeRefused))
								return
							}
							sub.SourceScope = 24
							resp = staleTestAnswer(q, "192.0.2.42")
							resp.SetEdns0(1232, true).IsEdns0().Option = []dns.EDNS0{sub}
						}
					}
					_ = w.WriteMsg(resp)
				}),
			}
			go func() { _ = srv.ActivateAndServe() }()
			<-ready
			t.Cleanup(func() { _ = srv.Shutdown() })

			cfg := &config.Config{
				ForwarderServers: []string{pc.LocalAddr().String()},
				ECS:              config.ECSConfig{Enabled: true}, CacheSize: 1024, Prefetch: 10,
				ServeStale: stale, ServeStaleMode: "immediate",
			}
			c := New(cfg)
			t.Cleanup(c.Stop)
			r := middleware.NewRegistry()
			r.Register("edns", func(cfg *config.Config) middleware.Handler { return edns.New(cfg) })
			r.Register("cache", func(*config.Config) middleware.Handler { return c })
			r.Register("forwarder", func(cfg *config.Config) middleware.Handler { return forwarder.New(cfg) })
			p := r.Build(cfg)
			c.SetPrefetchQueryer(middleware.NewPipelineQueryer(p.SubPipeline("cache")))
			lookup := func(q *dns.Msg) string {
				w := mock.NewWriter("udp", "198.51.100.7:53000")
				ch := p.NewChain()
				defer p.PutChain(ch)
				ch.Reset(w, q)
				ch.Next(t.Context())
				return answerA(w.Msg())
			}

			q := new(dns.Msg).SetQuestion(domain, dns.TypeA)
			key := CacheKey{Question: q.Question[0]}.Hash()
			entry := newCacheEntryAt(staleTestAnswer(q, "192.0.2.1"), 300*time.Second, 0, time.Now().Add(-275*time.Second))
			if stale {
				entry = seedStaleEntry(t, c, staleTestAnswer(q, "192.0.2.1"), netip.Prefix{}, time.Second, time.Hour)
			} else {
				c.positive.Set(key, entry)
			}
			q.SetEdns0(1232, true).IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
				Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0),
			}}
			if stale {
				// ECS clients cannot serve stale through the foreground path.
				// Exercise the stale worker with the same triggering request to
				// ensure its write-back has the same global audience invariant.
				c.prefetchQueue.processPrefetch(PrefetchRequest{Request: q, Key: key, Cache: c, Entry: entry, Stale: true})
			} else if got := lookup(q); got != "192.0.2.1" {
				t.Fatalf("initial shared hit = %s", got)
			}
			deadline := time.Now().Add(3 * time.Second)
			for entry.prefetch.Load() {
				if time.Now().After(deadline) {
					t.Fatal("prefetch did not finish")
				}
				time.Sleep(time.Millisecond)
			}
			if got := lookup(new(dns.Msg).SetQuestion(domain, dns.TypeA)); got != "192.0.2.1" {
				t.Errorf("client without ECS got %s after refresh, want 192.0.2.1", got)
			}
			if calls.Load() != 1 || ecsCalls.Load() != 0 {
				t.Errorf("refresh sent %d queries (%d with ECS), want one ECS-free query", calls.Load(), ecsCalls.Load())
			}
		})
	}
}

func TestGlobalPrefetchRemovesOnlyECSFromRequestCopy(t *testing.T) {
	c := New(&config.Config{CacheSize: 1024, Prefetch: 10})
	t.Cleanup(c.Stop)
	q := new(dns.Msg).SetQuestion("prefetch-options.example.", dns.TypeA).SetEdns0(1232, false)
	q.CheckingDisabled = true
	q.IsEdns0().Option = []dns.EDNS0{
		&dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "cafe"},
		&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0)},
	}
	original := q.Copy()
	key := CacheKey{Question: q.Question[0], CD: true}.Hash()
	entry := NewCacheEntry(staleTestAnswer(q, "192.0.2.1"), time.Minute, 0)
	c.positive.Set(key, entry)
	c.SetPrefetchQueryer(queryerFunc(func(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
		opt := req.IsEdns0()
		if !req.CheckingDisabled || opt == nil || !opt.Do() || opt.UDPSize() != 1232 || len(opt.Option) != 1 {
			t.Fatalf("refresh must retain CD and EDNS, force DO, and omit ECS: %v", req)
		}
		if nsid, ok := opt.Option[0].(*dns.EDNS0_NSID); !ok || nsid.Nsid != "cafe" {
			t.Fatalf("refresh lost NSID: %v", opt)
		}
		return staleTestAnswer(req, "192.0.2.1"), nil
	}))
	c.prefetchQueue.processPrefetch(PrefetchRequest{Request: q, Key: key, Cache: c, Entry: entry})
	if q.String() != original.String() {
		t.Fatalf("refresh mutated original query: %v", q)
	}
}
