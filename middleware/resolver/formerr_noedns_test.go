package resolver

import (
	"context"
	"net"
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
