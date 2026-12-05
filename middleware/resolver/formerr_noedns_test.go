package resolver

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/config"
	"github.com/semihalev/sdns/internal/authority"
)

// An authority that does not speak EDNS answers any query carrying an OPT
// record with FORMERR and an empty question section, and answers normally
// without one. The exchange must retry without EDNS and return the answer.
func TestExchangeRetriesWithoutEDNSOnBareFormErr(t *testing.T) {
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packet.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, readErr := packet.ReadFrom(buf)
			if readErr != nil {
				return
			}
			req := new(dns.Msg)
			if req.Unpack(buf[:n]) != nil {
				continue
			}
			reply := new(dns.Msg)
			if req.IsEdns0() != nil {
				reply.Id = req.Id
				reply.Response = true
				reply.Rcode = dns.RcodeFormatError
			} else {
				reply.SetReply(req)
				reply.Authoritative = true
				rr, _ := dns.NewRR(req.Question[0].Name + " 60 IN A 192.0.2.1")
				reply.Answer = []dns.RR{rr}
			}
			out, packErr := reply.Pack()
			if packErr != nil {
				continue
			}
			_, _ = packet.WriteTo(out, addr)
		}
	}()

	r := &Resolver{cfg: new(config.Config), netTimeout: time.Second}
	server := authority.NewServer(packet.LocalAddr().String(), authority.IPv4)
	req := new(dns.Msg)
	req.SetQuestion("host.mail.protection.example.", dns.TypeA)
	req.SetEdns0(1232, true)

	resp, err := r.exchange(context.Background(), &resolveState{}, nil, "udp", req, server, 0)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("expected the answer from the EDNS-less retry, got %v", resp)
	}
}

// formErrToEDNS answers a query that carries an OPT record with a bare
// FORMERR and any other with an A record, counting both kinds.
func formErrToEDNS(withOPT, withoutOPT *atomic.Int32) dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		reply := new(dns.Msg)
		if req.IsEdns0() != nil {
			withOPT.Add(1)
			reply.Id = req.Id
			reply.Response = true
			reply.Rcode = dns.RcodeFormatError
		} else {
			withoutOPT.Add(1)
			reply.SetReply(req)
			reply.Authoritative = true
			rr, _ := dns.NewRR(req.Question[0].Name + " 60 IN A 192.0.2.1")
			reply.Answer = []dns.RR{rr}
		}
		_ = w.WriteMsg(reply)
	}
}

// With tcpkeepalive on, a TCP query to a TLD server gets the keepalive
// option, and so an OPT record. The retry without EDNS must not get one
// back, or the authority sees the query it refused again.
func TestExchangeRetriesWithoutEDNSOverPooledTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var withOPT, withoutOPT atomic.Int32
	srv := &dns.Server{Net: "tcp", Listener: ln, Handler: formErrToEDNS(&withOPT, &withoutOPT)}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	r := &Resolver{
		cfg:        &config.Config{TCPKeepalive: true},
		netTimeout: time.Second,
		tcpPool:    NewTCPConnPool(5*time.Second, 10*time.Second, 2),
	}
	t.Cleanup(r.tcpPool.Close)
	server := authority.NewServer(ln.Addr().String(), authority.IPv4)
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA) // two labels: a TLD server
	req.SetEdns0(1232, true)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := r.exchange(ctx, &resolveState{}, nil, "tcp", req, server, 0)
	if err != nil {
		t.Fatalf("exchange: %v (queries with OPT %d, without %d)", err, withOPT.Load(), withoutOPT.Load())
	}
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("expected the answer from the EDNS-less retry, got %v", resp)
	}
	if got := withOPT.Load(); got != 1 {
		t.Fatalf("authority saw %d queries with OPT, want 1", got)
	}
}
