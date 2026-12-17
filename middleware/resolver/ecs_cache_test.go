package resolver

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/config"
	"github.com/semihalev/sdns/internal/authority"
	"github.com/semihalev/sdns/internal/mock"
	"github.com/semihalev/sdns/middleware"
	answercache "github.com/semihalev/sdns/middleware/cache"
	"github.com/semihalev/sdns/middleware/edns"
)

func TestRecursiveExchangeValidatesECS(t *testing.T) {
	sent := dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(198, 51, 100, 0)}
	const name = "answer.ecs.test."
	for _, tc := range []struct {
		name          string
		response      *dns.EDNS0_SUBNET
		formerr       bool
		wantRejection bool
	}{
		{name: "without ECS"},
		{name: "matching global scope", response: &sent},
		{name: "wrong family", response: &dns.EDNS0_SUBNET{Family: 2, SourceNetmask: 24, Address: net.ParseIP("2001:d00::")}, wantRejection: true},
		{name: "wrong source", response: &dns.EDNS0_SUBNET{Family: 1, SourceNetmask: 16, Address: sent.Address}, wantRejection: true},
		{name: "wrong address", response: &dns.EDNS0_SUBNET{Family: 1, SourceNetmask: 24, Address: net.IPv4(203, 0, 113, 0)}, wantRejection: true},
		{name: "unsolicited ECS after FORMERR", response: &sent, formerr: true, wantRejection: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ready := make(chan struct{})
			upstream := &dns.Server{
				PacketConn: pc, NotifyStartedFunc: func() { close(ready) },
				Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
					m := new(dns.Msg).SetReply(req)
					m.Authoritative = true
					if tc.formerr && req.IsEdns0() != nil {
						m.Rcode = dns.RcodeFormatError
					} else {
						m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.IPv4(192, 0, 2, 11)}}
						if tc.response != nil {
							m.SetEdns0(1232, false).IsEdns0().Option = []dns.EDNS0{tc.response}
						}
					}
					_ = w.WriteMsg(m)
				}),
			}
			go func() { _ = upstream.ActivateAndServe() }()
			<-ready
			t.Cleanup(func() { _ = upstream.Shutdown() })

			req := new(dns.Msg).SetQuestion(name, dns.TypeA).SetEdns0(1232, false)
			req.IsEdns0().Option = []dns.EDNS0{&sent}
			server := authority.NewServer(pc.LocalAddr().String(), authority.IPv4)
			r := probeResolver(0)
			resp, err := r.exchange(t.Context(), new(resolveState), nil, "udp", req.Copy(), server, 0)
			if !tc.wantRejection {
				if err != nil || resp == nil || len(resp.Answer) != 1 {
					t.Fatalf("expected valid authority answer, got %v, %v", resp, err)
				}
				return
			}
			if err == nil || resp != nil {
				t.Fatalf("expected ECS response to be discarded, got %v, %v", resp, err)
			}
			good, hits := countingUpstream(t, true)
			servers := &authority.Servers{Zone: "ecs.test.", List: []*authority.Server{server, authority.NewServer(good, authority.IPv4)}}
			resp, err = r.lookup(t.Context(), new(resolveState), req, servers)
			if err != nil || resp == nil || len(resp.Answer) != 1 || hits.Load() != 1 || resp.IsEdns0() != nil {
				t.Fatalf("expected ECS-less answer from alternate authority, got %v, %v (alternate hits: %d)", resp, err, hits.Load())
			}
		})
	}
}

func TestRecursiveECSCacheScope(t *testing.T) {
	for _, tc := range []struct {
		name      string
		scope     uint8
		wantOther string
		wantCalls int32
	}{
		{"scoped", 24, "192.0.2.22", 2},
		{"global", 0, "192.0.2.11", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const name = "cache.ecs.test."
			const upstreamOption = 65001
			var calls atomic.Int32
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ready := make(chan struct{})
			authority := &dns.Server{
				Net: "udp4", PacketConn: pc, NotifyStartedFunc: func() { close(ready) },
				Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
					m := new(dns.Msg).SetReply(req)
					m.Authoritative = true
					if req.Question[0].Name == name {
						calls.Add(1)
						if opt := req.IsEdns0(); opt != nil {
							for _, option := range opt.Option {
								sub, ok := option.(*dns.EDNS0_SUBNET)
								if !ok || sub.SourceNetmask != 24 {
									continue
								}
								ip := net.IPv4(192, 0, 2, 11)
								if sub.Address.Equal(net.IPv4(203, 0, 113, 0)) {
									ip = net.IPv4(192, 0, 2, 22)
								}
								m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: ip}}
								responseSubnet := *sub
								responseSubnet.SourceScope = tc.scope
								m.SetEdns0(1232, false).IsEdns0().Option = []dns.EDNS0{
									&responseSubnet, &dns.EDNS0_LOCAL{Code: upstreamOption, Data: []byte{1}},
								}
								break
							}
						}
					}
					_ = w.WriteMsg(m)
				}),
			}
			go func() { _ = authority.ActivateAndServe() }()
			<-ready
			t.Cleanup(func() { _ = authority.Shutdown() })

			cfg := &config.Config{
				Directory: t.TempDir(), RootServers: []string{pc.LocalAddr().String()}, DNSSEC: "off", CacheSize: 1024,
				QnameMaxMinimizeCount: new(0), ECS: config.ECSConfig{Enabled: true, ForwardV4Max: 24},
			}
			cfg.Timeout.Duration = time.Second
			handler := New(cfg)
			t.Cleanup(handler.Stop)
			cache := answercache.New(cfg)
			t.Cleanup(cache.Stop)
			ch := middleware.NewChain([]middleware.Handler{edns.New(cfg), cache, handler})
			for _, query := range []struct {
				subnet, want string
				calls        int32
			}{
				{"198.51.100.3", "192.0.2.11", 1},
				{"198.51.100.44", "192.0.2.11", 1},
				{"203.0.113.8", tc.wantOther, tc.wantCalls},
			} {
				req := new(dns.Msg).SetQuestion(name, dns.TypeA).SetEdns0(1232, false)
				req.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
					Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP(query.subnet),
				}}
				w := mock.NewWriter("udp", "127.0.0.1:0")
				ch.Reset(w, req)
				ch.Next(t.Context())
				m := w.Msg()
				if m == nil || m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
					t.Fatalf("ECS %s: want one A answer, got %v", query.subnet, m)
				}
				if a, ok := m.Answer[0].(*dns.A); !ok || a.A.String() != query.want {
					t.Errorf("ECS %s: answer %v, want %s", query.subnet, m.Answer, query.want)
				}
				if n := calls.Load(); n != query.calls {
					t.Errorf("ECS %s: %d authority queries, want %d", query.subnet, n, query.calls)
				}
				if opt := m.IsEdns0(); opt != nil {
					for _, option := range opt.Option {
						if option.Option() == dns.EDNS0SUBNET || option.Option() == upstreamOption {
							t.Errorf("ECS %s: upstream EDNS option reached the client: %v", query.subnet, option)
						}
					}
				}
			}
		})
	}
}

func TestAnswerOPTRequiresMatchingECS(t *testing.T) {
	query := new(dns.Msg).SetEdns0(1232, true).IsEdns0()
	sent := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(198, 51, 100, 0)}
	query.Option = []dns.EDNS0{sent}
	for _, tc := range []struct {
		name   string
		mutate func(*dns.EDNS0_SUBNET)
	}{
		{"different family", func(sub *dns.EDNS0_SUBNET) { sub.Family = 2 }},
		{"different prefix length", func(sub *dns.EDNS0_SUBNET) { sub.SourceNetmask = 16 }},
		{"different network", func(sub *dns.EDNS0_SUBNET) { sub.Address = net.IPv4(203, 0, 113, 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := *sent
			rr.SourceScope = 24
			tc.mutate(&rr)
			reply := new(dns.Msg).SetEdns0(1232, true).IsEdns0()
			reply.Option = []dns.EDNS0{&rr}
			if got := answerOPT(query, reply); got != query {
				t.Fatalf("non-matching scope replaced query OPT: %v", got)
			}
		})
	}
}

func TestAnswerOPTCopiesScopeWithoutMutatingQuery(t *testing.T) {
	for _, tc := range []struct {
		name, address string
		family        uint16
		prefix        uint8
	}{
		{"IPv4", "198.51.100.0", 1, 24},
		{"IPv6", "2001:db8:1200::", 2, 56},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := new(dns.Msg).SetEdns0(1232, true).IsEdns0()
			sent := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: tc.family, SourceNetmask: tc.prefix, Address: net.ParseIP(tc.address)}
			query.Option = []dns.EDNS0{sent}
			reply := new(dns.Msg).SetEdns0(4096, false).IsEdns0()
			upstream := *sent
			upstream.SourceScope = tc.prefix
			reply.Option = []dns.EDNS0{&upstream}
			got := answerOPT(query, reply)
			if got == query || got.Hdr != query.Hdr || len(got.Option) != 1 {
				t.Fatalf("expected copied query OPT header and one option, got %v", got)
			}
			if sub, ok := got.Option[0].(*dns.EDNS0_SUBNET); !ok || sub.SourceScope != tc.prefix || sent.SourceScope != 0 {
				t.Fatalf("response must carry the scope without mutating the query: got %v, query %v", got.Option, sent)
			}
		})
	}
}
