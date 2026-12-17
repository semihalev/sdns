package main

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/config"
	"github.com/semihalev/sdns/internal/mock"
	"github.com/semihalev/sdns/middleware"
	"github.com/semihalev/sdns/middleware/cache"
	"github.com/semihalev/sdns/middleware/forwarder"
	"github.com/semihalev/sdns/middleware/resolver"
)

func TestZeroTTLAnswerIsNotReused(t *testing.T) {
	for _, mode := range []string{"recursive", "forwarding"} {
		t.Run(mode, func(t *testing.T) {
			const name = "zero.test."
			var queries atomic.Uint32
			upstream, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ready := make(chan struct{})
			srv := &dns.Server{
				PacketConn:        upstream,
				NotifyStartedFunc: func() { close(ready) },
				Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
					resp := new(dns.Msg)
					resp.SetReply(req)
					resp.Authoritative, resp.RecursionAvailable = true, true
					if req.Question[0].Name == name && req.Question[0].Qtype == dns.TypeA {
						addr := net.IPv4(192, 0, 2, 2)
						if queries.Add(1) == 1 {
							addr = net.IPv4(192, 0, 2, 1)
						}
						resp.Answer = []dns.RR{&dns.A{
							Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
							A:   addr,
						}}
					}
					_ = w.WriteMsg(resp)
				}),
			}
			serveErr := make(chan error, 1)
			go func() { serveErr <- srv.ActivateAndServe() }()
			select {
			case <-ready:
			case err := <-serveErr:
				_ = upstream.Close()
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Shutdown(); <-serveErr })

			cfg := &config.Config{
				DNSSEC:                "off",
				CacheSize:             1024,
				RootServers:           []string{upstream.LocalAddr().String()},
				QnameMaxMinimizeCount: new(int),
			}
			if mode == "forwarding" {
				cfg.ForwarderServers = cfg.RootServers
			}
			c := cache.New(cfg)
			t.Cleanup(c.Stop)
			r := resolver.New(cfg)
			t.Cleanup(r.Stop)
			r.SetStore(c.Store())
			handlers := []middleware.Handler{c, r, forwarder.New(cfg)}

			for _, octet := range []byte{1, 2} {
				req := new(dns.Msg)
				req.SetQuestion(name, dns.TypeA)
				w := mock.NewWriter("udp", "192.0.2.10:5300")
				ch := middleware.NewChain(handlers)
				ch.Reset(w, req)
				ch.Next(t.Context())
				resp := w.Msg()
				if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
					t.Fatalf("query %d: expected one A record, got %v", octet, resp)
				}
				a, ok := resp.Answer[0].(*dns.A)
				if !ok || a.Hdr.Ttl != 0 || !a.A.Equal(net.IPv4(192, 0, 2, octet)) {
					t.Errorf("query %d: got %v, want 192.0.2.%d with TTL 0", octet, resp.Answer[0], octet)
				}
			}
			if got := queries.Load(); got != 2 {
				t.Errorf("got %d upstream queries, want 2", got)
			}
		})
	}
}
