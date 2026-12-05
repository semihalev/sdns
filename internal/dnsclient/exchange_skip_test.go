package dnsclient

import (
	"errors"
	"testing"

	"github.com/miekg/dns"
)

func packed(t *testing.T, m *dns.Msg) []byte {
	t.Helper()
	b, err := m.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	return b
}

func skipReq() *dns.Msg {
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	req.Id = 0x1234
	req.SetEdns0(1232, true)
	return req
}

func skipAnswer(t *testing.T, req *dns.Msg) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetReply(req)
	rr, _ := dns.NewRR("example.com. 60 IN A 192.0.2.1")
	m.Answer = []dns.RR{rr}
	return packed(t, m)
}

// One injected datagram ahead of the genuine reply, a runt, one that
// does not unpack, or one with our ID but another question, must not end
// the exchange: the real answer arrives inside the deadline.
func TestExchange_UDP_SkipsInjectedDatagrams(t *testing.T) {
	req := skipReq()

	wrongQ := new(dns.Msg)
	wrongQ.SetQuestion("victim.test.", dns.TypeA)
	wrongQ.Response = true
	wrongQ.Id = req.Id

	// A header claiming one question whose name runs past the end.
	broken := []byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x'}
	if err := new(dns.Msg).Unpack(broken); err == nil {
		t.Fatal("the unparsable datagram unpacks")
	}

	query := skipReq() // our own query echoed back, QR clear

	notify := new(dns.Msg)
	notify.SetReply(req)
	notify.Opcode = dns.OpcodeNotify

	for name, bad := range map[string][]byte{
		"runt":           {0, 1, 2, 3, 4},
		"qr clear":       packed(t, query),
		"other opcode":   packed(t, notify),
		"unparsable":     broken,
		"wrong question": packed(t, wrongQ),
	} {
		t.Run(name, func(t *testing.T) {
			co := &Conn{Conn: &fakeSeqPacketConn{datagrams: [][]byte{bad, skipAnswer(t, req)}}}
			resp, _, err := co.Exchange(req)
			if err != nil {
				t.Fatalf("the injected datagram ended the exchange: %v", err)
			}
			if len(resp.Answer) != 1 {
				t.Fatalf("expected the genuine answer, got %v", resp)
			}
		})
	}
}

// When the deadline ends the read and the only reply with our ID asked
// another question, the caller still hears ErrQuestion, not a timeout.
func TestExchange_UDP_MismatchThenDeadlineIsErrQuestion(t *testing.T) {
	req := skipReq()
	wrongQ := new(dns.Msg)
	wrongQ.SetQuestion("victim.test.", dns.TypeA)
	wrongQ.Response = true
	wrongQ.Id = req.Id

	co := &Conn{Conn: &fakeSeqPacketConn{datagrams: [][]byte{packed(t, wrongQ)}}}
	if _, _, err := co.Exchange(req); !errors.Is(err, ErrQuestion) {
		t.Fatalf("err = %v, want ErrQuestion", err)
	}
}

// A responder that cannot parse an EDNS query answers FORMERR with an
// empty question section (RFC 6891 §7). For a caller that retries
// without EDNS that reply passes the question guard, as it carries
// nothing to cache; one that carries records does not.
func TestExchange_BareFormErr(t *testing.T) {
	req := skipReq()

	bare := new(dns.Msg)
	bare.Id = req.Id
	bare.Response = true
	bare.Rcode = dns.RcodeFormatError

	co := &Conn{Conn: &fakeSeqPacketConn{datagrams: [][]byte{packed(t, bare)}}, AcceptBareFormErr: true}
	resp, _, err := co.Exchange(req)
	if err != nil {
		t.Fatalf("bare FORMERR rejected: %v", err)
	}
	if resp.Rcode != dns.RcodeFormatError {
		t.Fatalf("rcode = %d, want FORMERR", resp.Rcode)
	}

	for name, mod := range map[string]func(*dns.Msg){
		"answer": func(m *dns.Msg) {
			rr, _ := dns.NewRR("victim.test. 60 IN A 192.0.2.66")
			m.Answer = []dns.RR{rr}
		},
		"authority": func(m *dns.Msg) {
			rr, _ := dns.NewRR("victim.test. 60 IN NS ns.evil.test.")
			m.Ns = []dns.RR{rr}
		},
		"additional": func(m *dns.Msg) {
			rr, _ := dns.NewRR("ns.evil.test. 60 IN A 192.0.2.66")
			m.Extra = []dns.RR{rr}
		},
		"noerror": func(m *dns.Msg) { m.Rcode = dns.RcodeSuccess },
	} {
		t.Run(name, func(t *testing.T) {
			m := bare.Copy()
			mod(m)
			co := &Conn{Conn: &fakeSeqPacketConn{datagrams: [][]byte{packed(t, m)}}, AcceptBareFormErr: true}
			if _, _, err := co.Exchange(req); !errors.Is(err, ErrQuestion) {
				t.Fatalf("err = %v, want ErrQuestion", err)
			}
		})
	}
}

// Where a bare FORMERR is not the EDNS refusal a caller retries, the
// caller does not take it, or the query has no OPT, it is skipped in
// the UDP read loop like any other mismatch, and the genuine answer
// behind it is still read.
func TestExchange_BareFormErrSkippedUnlessRetried(t *testing.T) {
	noEDNS := skipReq()
	noEDNS.Extra = nil

	for name, tc := range map[string]struct {
		req    *dns.Msg
		accept bool
	}{
		"caller without retry": {skipReq(), false},
		"query without OPT":    {noEDNS, true},
	} {
		t.Run(name, func(t *testing.T) {
			bare := new(dns.Msg)
			bare.Id = tc.req.Id
			bare.Response = true
			bare.Rcode = dns.RcodeFormatError

			co := &Conn{
				Conn:              &fakeSeqPacketConn{datagrams: [][]byte{packed(t, bare), skipAnswer(t, tc.req)}},
				AcceptBareFormErr: tc.accept,
			}
			resp, _, err := co.Exchange(tc.req)
			if err != nil {
				t.Fatalf("the bare FORMERR ended the exchange: %v", err)
			}
			if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
				t.Fatalf("expected the genuine answer, got %v", resp)
			}
		})
	}
}
