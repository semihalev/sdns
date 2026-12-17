package resolver

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/internal/authority"
)

func TestGroupLookupECSPrefix(t *testing.T) {
	for _, tc := range []struct {
		name, firstIP, secondIP, otherPrefix, secondAnswer string
		family                                             uint16
		bits                                               uint8
		wantCalls                                          int32
	}{
		{"different IPv4 prefix", "198.51.100.1", "203.0.113.1", "203.0.113.0", "192.0.2.22", 1, 24, 2},
		{"same IPv4 prefix", "198.51.100.1", "198.51.100.2", "203.0.113.0", "192.0.2.11", 1, 24, 1},
		{"different IPv6 prefix", "2001:db8:0:100::1", "2001:db8:0:200::1", "2001:db8:0:200::", "192.0.2.22", 2, 56, 2},
		{"same IPv6 prefix", "2001:db8:0:100::1", "2001:db8:0:1ff::2", "2001:db8:0:200::", "192.0.2.11", 2, 56, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const name = "ecs-group.example."
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var calls atomic.Int32
			arrived, release, ready := make(chan struct{}), make(chan struct{}), make(chan struct{})
			conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			srv := &dns.Server{PacketConn: conn, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				if calls.Add(1) == 1 {
					close(arrived)
					select {
					case <-release:
					case <-ctx.Done():
						return
					}
				}
				m := new(dns.Msg).SetReply(q)
				m.Authoritative = true
				if opt := q.IsEdns0(); opt != nil {
					for _, option := range opt.Option {
						if sub, ok := option.(*dns.EDNS0_SUBNET); ok {
							a := net.IPv4(192, 0, 2, 11)
							if sub.Address.Equal(net.ParseIP(tc.otherPrefix)) {
								a = net.IPv4(192, 0, 2, 22)
							}
							m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Class: dns.ClassINET, Rrtype: dns.TypeA, Ttl: 60}, A: a}}
						}
					}
				}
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
			lookup := func(ctx context.Context, ip string, done chan<- result) {
				q := new(dns.Msg).SetQuestion(name, dns.TypeA).SetEdns0(1232, false)
				q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: tc.family, SourceNetmask: tc.bits, Address: net.ParseIP(ip)}}
				msg, err := r.groupLookup(ctx, &resolveState{}, q, servers, false)
				done <- result{msg, err}
			}
			first, second := make(chan result, 1), make(chan result, 1)
			go lookup(ctx, tc.firstIP, first)
			select {
			case <-arrived:
			case <-ctx.Done():
				t.Fatal("first lookup did not reach the authority")
			}
			// Done is evaluated after groupLookup registers its singleflight call.
			follower := &attemptGuardSignalContext{Context: ctx, ready: make(chan struct{})}
			go lookup(follower, tc.secondIP, second)
			select {
			case <-follower.ready:
			case <-ctx.Done():
				t.Fatal("second lookup did not reach singleflight")
			}
			close(release)
			check := func(got result, want string) {
				t.Helper()
				if got.err != nil || got.msg == nil || len(got.msg.Answer) != 1 {
					t.Fatalf("lookup = (%v, %v), want one answer", got.msg, got.err)
				}
				if a, ok := got.msg.Answer[0].(*dns.A); !ok || a.A.String() != want {
					t.Errorf("answer = %v, want %s", got.msg.Answer[0], want)
				}
			}
			check(<-first, "192.0.2.11")
			check(<-second, tc.secondAnswer)
			if got := calls.Load(); got != tc.wantCalls {
				t.Errorf("authority calls = %d, want %d", got, tc.wantCalls)
			}
		})
	}
}
