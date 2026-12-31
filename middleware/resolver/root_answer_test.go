package resolver

import (
	"testing"

	"github.com/miekg/dns"
)

// shape amends every reply the server gives to an A question for name.
func (s *hermeticServer) shape(name string, amend func(*dns.Msg)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shapeReply = func(m *dns.Msg) {
		if m.Question[0].Name != name || m.Question[0].Qtype != dns.TypeA {
			return
		}
		m.Authoritative = true
		m.Rcode = dns.RcodeSuccess
		m.Answer, m.Ns = nil, nil
		amend(m)
	}
}

// A final reply for a signed name has to carry the proof of what it says,
// from the root as from any other zone: the chain starts at the trust
// anchor, not at the first referral.
func TestUnprovenFinalReplyIsRefused(t *testing.T) {
	const name = "www.signed.test."
	forged := mustRR(t, name+" 300 IN A 203.0.113.250")
	soa := mustRR(t, ". 300 IN SOA ns. hostmaster. 1 3600 600 86400 300")
	otherKey := newHermeticKey(t, "signed.test.")

	replies := map[string]func(*dns.Msg){
		"unsigned address": func(m *dns.Msg) { m.Answer = []dns.RR{forged} },
		"address with a signature by another key": func(m *dns.Msg) {
			m.Answer = []dns.RR{forged, otherKey.sign(t, []dns.RR{forged})}
		},
		"unsigned NXDOMAIN": func(m *dns.Msg) {
			m.Rcode = dns.RcodeNameError
			m.Ns = []dns.RR{soa}
		},
		"unsigned NODATA": func(m *dns.Msg) { m.Ns = []dns.RR{soa} },
		"empty NXDOMAIN":  func(m *dns.Msg) { m.Rcode = dns.RcodeNameError },
		"empty NOERROR":   func(*dns.Msg) {},
	}
	for reply, amend := range replies {
		for _, from := range []string{"root", "zone"} {
			for _, minimize := range []int{0, 5} {
				t.Run(reply+" from the "+from, func(t *testing.T) {
					net := newHermeticNet(t)
					zone := net.Delegate("signed.test.")
					zone.Serve(mustRR(t, name+" 300 IN A 192.0.2.10"))
					server := net.root
					if from == "zone" {
						server = zone.server
					}
					server.shape(name, amend)
					if from == "root" && minimize != 0 {
						// Keep the walk at the root up to the full name.
						server.mu.Lock()
						full := server.shapeReply
						server.shapeReply = func(m *dns.Msg) {
							if q := m.Question[0]; q.Name == "signed.test." && q.Qtype == dns.TypeA {
								m.Answer, m.Ns = nil, nil
							}
							full(m)
						}
						server.mu.Unlock()
					}
					cfg := net.Config()
					cfg.QnameMinLevel = minimize

					resp := hermeticAsk(t, net.handlerWithConfig(cfg), name, dns.TypeA)

					if server.asked(name, dns.TypeA) == 0 {
						t.Fatal("the forged reply was never asked for")
					}
					if resp.Rcode != dns.RcodeServerFailure || len(resp.Answer) != 0 {
						t.Fatalf("minimize %d: got %s with %v, want SERVFAIL", minimize, dns.RcodeToString[resp.Rcode], resp.Answer)
					}
				})
			}
		}
	}
}

// The root may answer for a name itself when it also serves the zone, as
// the root servers do for theirs. That zone's lack of a DS is proven, so
// what it says needs no signature.
func TestFinalReplyFromTheRootForAnInsecureName(t *testing.T) {
	const name = "www.plain."
	replies := map[string]struct {
		rcode int
		amend func(*dns.Msg)
	}{
		"address": {dns.RcodeSuccess, func(m *dns.Msg) {
			m.Answer = []dns.RR{mustRR(t, name+" 300 IN A 192.0.2.80")}
		}},
		"NXDOMAIN": {dns.RcodeNameError, func(m *dns.Msg) {
			m.Rcode = dns.RcodeNameError
			m.Ns = []dns.RR{mustRR(t, "plain. 300 IN SOA ns.plain. hostmaster.plain. 1 3600 600 86400 300")}
		}},
		"empty NXDOMAIN": {dns.RcodeNameError, func(m *dns.Msg) { m.Rcode = dns.RcodeNameError }},
		"empty NOERROR":  {dns.RcodeSuccess, func(*dns.Msg) {}},
	}
	for reply, tc := range replies {
		for _, from := range []string{"root", "zone"} {
			t.Run(reply+" from the "+from, func(t *testing.T) {
				net := newHermeticNet(t)
				zone := net.DelegateInsecure("plain.")
				server := net.root
				if from == "zone" {
					server = zone.server
				}
				server.shape(name, tc.amend)

				resp := hermeticAsk(t, net.Handler(), name, dns.TypeA)

				if server.asked(name, dns.TypeA) == 0 {
					t.Fatal("the reply under test was never asked for")
				}
				if resp.Rcode != tc.rcode || resp.AuthenticatedData {
					t.Fatalf("got %s, AD %t, want %s without AD", dns.RcodeToString[resp.Rcode],
						resp.AuthenticatedData, dns.RcodeToString[tc.rcode])
				}
				if reply == "address" && len(resp.Answer) != 1 {
					t.Fatalf("answer %v", resp.Answer)
				}
			})
		}
	}
}

// What the root says about its own zone is signed with its own key, and
// stays authenticated.
func TestRootZoneAnswersStayAuthenticated(t *testing.T) {
	net := newHermeticNet(t)
	net.Delegate("signed.")
	net.DelegateInsecure("plain.")
	handler := net.Handler()
	for _, tc := range []struct {
		name  string
		qtype uint16
		rcode int
	}{
		{".", dns.TypeNS, dns.RcodeSuccess},
		{".", dns.TypeDNSKEY, dns.RcodeSuccess},
		{".", dns.TypeSOA, dns.RcodeSuccess},
		{".", dns.TypeTXT, dns.RcodeSuccess},
		{"signed.", dns.TypeDS, dns.RcodeSuccess},
		{"plain.", dns.TypeDS, dns.RcodeSuccess},
		{"absent.", dns.TypeA, dns.RcodeNameError},
	} {
		resp := hermeticAsk(t, handler, tc.name, tc.qtype)
		if resp.Rcode != tc.rcode || !resp.AuthenticatedData {
			t.Errorf("%s %s: got %s, AD %t, want %s with AD", tc.name, dns.TypeToString[tc.qtype],
				dns.RcodeToString[resp.Rcode], resp.AuthenticatedData, dns.RcodeToString[tc.rcode])
		}
	}
}
