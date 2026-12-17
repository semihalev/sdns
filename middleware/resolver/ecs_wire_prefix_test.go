package resolver

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/config"
)

func TestResolveAcceptsEchoOfWireECSPrefix(t *testing.T) {
	const name = "ecs.example."
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	srv := &dns.Server{
		PacketConn: pc, NotifyStartedFunc: func() { close(ready) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			m := new(dns.Msg).SetReply(req)
			m.Authoritative = true
			if req.Question[0].Name == name && req.IsEdns0() != nil {
				for _, opt := range req.IsEdns0().Option {
					if sub, ok := opt.(*dns.EDNS0_SUBNET); ok {
						sub.SourceScope = sub.SourceNetmask
						m.SetEdns0(1232, false).IsEdns0().Option = []dns.EDNS0{sub}
						m.Answer = []dns.RR{&dns.A{
							Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
							A:   net.IPv4(192, 0, 2, 11),
						}}
					}
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })
	for _, tc := range []struct {
		ip     string
		family uint16
		bits   uint8
	}{
		{"198.51.100.77", 1, 24},
		{"198.51.100.177", 1, 25},
		{"2001:db8:0:1ff::1", 2, 56},
	} {
		t.Run(tc.ip, func(t *testing.T) {
			cfg := &config.Config{
				Directory: t.TempDir(), RootServers: []string{pc.LocalAddr().String()},
				DNSSEC: "off", QnameMaxMinimizeCount: new(0), ECS: config.ECSConfig{Enabled: true},
			}
			cfg.Timeout.Duration = time.Second
			h := New(cfg)
			t.Cleanup(h.Stop)
			// Resolve is called directly, so the address still has host bits until packing.
			q := new(dns.Msg).SetQuestion(name, dns.TypeA).SetEdns0(1232, true)
			q.CheckingDisabled = true
			sent := &dns.EDNS0_SUBNET{
				Code: dns.EDNS0SUBNET, Family: tc.family, SourceNetmask: tc.bits, Address: net.ParseIP(tc.ip),
			}
			q.IsEdns0().Option = []dns.EDNS0{sent}
			resp, err := h.resolver.Resolve(t.Context(), q, nil, true, 30, 0, false, nil)
			if err != nil || resp == nil || len(resp.Answer) != 1 {
				t.Fatalf("expected an answer for %s/%d, got %v, %v", tc.ip, tc.bits, resp, err)
			}
			if q.IsEdns0().Option[0] != sent || !sent.Address.Equal(net.ParseIP(tc.ip)) || sent.SourceScope != 0 {
				t.Fatalf("Resolve changed the query ECS option: %v", q.IsEdns0().Option)
			}
		})
	}
}
