package forwarder

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/internal/dnsutil"
	"github.com/semihalev/sdns/internal/mock"
	"github.com/semihalev/sdns/middleware"
)

func TestForwarderECSRefusedRetry(t *testing.T) {
	for _, tt := range []struct {
		name         string
		prefix       int // -1 omits ECS
		ipv6         bool
		retryRefused bool
		peer         bool
		attemptCap   bool
		outboundCap  bool
		wantCalls    int
		wantRcode    int
	}{
		{name: "retry succeeds", prefix: 24, wantCalls: 2, wantRcode: dns.RcodeSuccess},
		{name: "retry omits IPv6 address", prefix: 56, ipv6: true, wantCalls: 2, wantRcode: dns.RcodeSuccess},
		{name: "retry refused", prefix: 24, retryRefused: true, wantCalls: 2, wantRcode: dns.RcodeRefused},
		{name: "tries peer after retry refused", prefix: 24, retryRefused: true, peer: true, wantCalls: 2, wantRcode: dns.RcodeSuccess},
		{name: "already addressless", prefix: 0, wantCalls: 1, wantRcode: dns.RcodeRefused},
		{name: "no ECS", prefix: -1, wantCalls: 1, wantRcode: dns.RcodeRefused},
		{name: "attempt limit", prefix: 24, attemptCap: true, wantCalls: 1, wantRcode: dns.RcodeRefused},
		{name: "outbound work limit", prefix: 24, outboundCap: true, wantCalls: 1, wantRcode: dns.RcodeServerFailure},
	} {
		t.Run(tt.name, func(t *testing.T) {
			packets := make(chan *dns.Msg, 4)
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ready := make(chan struct{})
			srv := &dns.Server{
				Net: "udp4", PacketConn: pc, NotifyStartedFunc: func() { close(ready) },
				Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
					first := len(packets) == 0
					packets <- req
					rcode := dns.RcodeSuccess
					if first || tt.retryRefused {
						rcode = dns.RcodeRefused
					}
					_ = w.WriteMsg(new(dns.Msg).SetRcode(req, rcode))
				}),
			}
			go func() { _ = srv.ActivateAndServe() }()
			<-ready
			t.Cleanup(func() { _ = srv.Shutdown() })
			addr := pc.LocalAddr().String()
			f := &Forwarder{servers: []*server{{Addr: addr, Proto: "udp"}}, dialTimeout: time.Second}
			if tt.peer {
				peer, calls, stop := startForwarderRcodeServer(t, dns.RcodeSuccess)
				t.Cleanup(stop)
				f.servers = append(f.servers, &server{Addr: peer, Proto: "udp"})
				t.Cleanup(func() {
					if n := calls.Load(); n != 1 {
						t.Errorf("peer got %d queries, want 1", n)
					}
				})
			}

			req := new(dns.Msg).SetQuestion("retry.example.", dns.TypeA).SetEdns0(1232, true)
			opt := req.IsEdns0()
			opt.Option = []dns.EDNS0{&dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "cafe"}}
			family, address := uint16(1), net.IPv4(192, 0, 2, 0)
			if tt.ipv6 {
				family, address = 2, net.ParseIP("2001:db8:abcd:ef00::")
			}
			if tt.prefix >= 0 && tt.prefix <= 128 {
				opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: family,
					SourceNetmask: uint8(tt.prefix), Address: address})
			}
			original := req.Copy()
			ctx, _ := middleware.EnsureResolutionAttemptGuard(context.Background())
			if tt.attemptCap {
				for range 2 {
					if err := middleware.BeginResolutionAttempt(ctx, req.Question[0], addr, "udp"); err != nil {
						t.Fatal(err)
					}
				}
			}
			if tt.outboundCap {
				ctx = middleware.WithRecursionWork(ctx, middleware.NewRecursionWorkLedger(middleware.RecursionWorkPolicy{
					Mode: middleware.RecursionWorkEnforce, MaxOutboundQueries: 1,
				}))
			}
			mw := mock.NewWriter("udp", "127.0.0.1:0")
			ch := middleware.NewChain([]middleware.Handler{f})
			ch.Reset(mw, req)
			ch.Next(ctx)

			resp := mw.Msg()
			if resp == nil || resp.Id != original.Id || resp.Rcode != tt.wantRcode {
				t.Errorf("response = %v, want ID %d and rcode %s", resp, original.Id, dns.RcodeToString[tt.wantRcode])
			}
			if !tt.outboundCap && req.String() != original.String() {
				t.Errorf("client request changed:\n%s\noriginal:\n%s", req, original)
			}
			if tt.attemptCap && !errors.Is(middleware.RequestLocalFailureForResponse(ctx, resp), middleware.ErrResolutionAttemptLimit) {
				t.Error("attempt-limited retry should mark the original refusal request-local")
			}
			if tt.outboundCap && dnsutil.GetEDE(resp) == nil {
				t.Error("outbound work limit should include an EDE")
			}
			if got := len(packets); got != tt.wantCalls {
				t.Fatalf("upstream calls = %d, want %d", got, tt.wantCalls)
			}
			first := <-packets
			if tt.wantCalls != 2 {
				return
			}
			retry := <-packets
			firstOPT, retryOPT := first.IsEdns0(), retry.IsEdns0()
			addressBytes := (tt.prefix + 7) / 8
			if retry.Id == first.Id || retry.Len() != first.Len()-addressBytes ||
				retryOPT == nil || retryOPT.UDPSize() != firstOPT.UDPSize() || !retryOPT.Do() || len(retryOPT.Option) != 2 {
				t.Fatalf("retry should use a fresh ID and omit only the %d ECS address bytes: %v", addressBytes, retry)
			}
			nsid, _ := retryOPT.Option[0].(*dns.EDNS0_NSID)
			sub, _ := retryOPT.Option[1].(*dns.EDNS0_SUBNET)
			if nsid == nil || nsid.Nsid != "cafe" || sub == nil || sub.Family != family ||
				sub.SourceNetmask != 0 || sub.SourceScope != 0 || !sub.Address.IsUnspecified() {
				t.Fatalf("retry should retain NSID and send addressless ECS in family %d: %v", family, retryOPT)
			}
		})
	}
}
