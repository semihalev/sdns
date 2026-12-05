package resolver

import (
	"context"
	"testing"

	"github.com/miekg/dns"
)

// GHSA-9j6c-f37f-262f: a DNSKEY RRset is authenticated only by a
// signature from a key the parent DS points at (RFC 4035 §5.2). A
// response can carry the real, DS-matched key beside a key of its own
// and sign the RRset with the latter; that RRset must stay bogus, or
// every answer the extra key signs is served as secure.
func TestVerifyDNSSECDNSKEYSignedByKeyWithoutDS(t *testing.T) {
	zone := "example.test."
	ksk, kskPriv := makeZoneKeyRes(t, zone)
	rogue, roguePriv := makeZoneKeyRes(t, zone)
	parentDS := []dns.RR{ksk.ToDS(dns.SHA256)}

	keyResp := func(sig *dns.RRSIG) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(zone, dns.TypeDNSKEY)
		m.Response = true
		m.Answer = []dns.RR{ksk, rogue, sig}
		return m
	}
	rrset := []dns.RR{ksk, rogue}

	r := &Resolver{}
	ctx := context.Background()

	ok, err := r.verifyDNSSEC(ctx, zone, zone, keyResp(signRRSetRes(t, rogue, roguePriv, rrset)), parentDS)
	if ok || err == nil {
		t.Fatalf("DNSKEY RRset signed only by a key without a DS: verifyDNSSEC = (%v, %v), want bogus", ok, err)
	}

	ok, err = r.verifyDNSSEC(ctx, zone, zone, keyResp(signRRSetRes(t, ksk, kskPriv, rrset)), parentDS)
	if !ok || err != nil {
		t.Fatalf("DNSKEY RRset signed by the DS-matched key: verifyDNSSEC = (%v, %v), want secure", ok, err)
	}
}

// The same attack end to end: the zone publishes its real key beside a
// rogue one, and the rogue key signs both the DNSKEY RRset and the
// answer. The control signs the DNSKEY RRset with the real key, which
// makes the rogue key a legitimate member of the set, and the answer it
// signs secure.
func TestHermeticDNSSECDNSKEYSignedByKeyWithoutDS(t *testing.T) {
	for _, tc := range []struct {
		name        string
		signByDSKey bool
		want        int
	}{
		{"rogue key signs the DNSKEY RRset", false, dns.RcodeServerFailure},
		{"DS key signs the DNSKEY RRset", true, dns.RcodeSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			net := newHermeticNet(t)
			zone := net.Delegate("rogue.test.")
			rogue := newHermeticKey(t, "rogue.test.")

			keys := []dns.RR{zone.key.key, rogue.key}
			keySigner := rogue
			if tc.signByDSKey {
				keySigner = zone.key
			}
			zone.server.serve("rogue.test.", dns.TypeDNSKEY, append(keys, keySigner.sign(t, keys))...)
			a := mustRR(t, "www.rogue.test. 300 IN A 198.51.100.66")
			zone.server.serve("www.rogue.test.", dns.TypeA, a, rogue.sign(t, []dns.RR{a}))

			resp := hermeticAsk(t, net.Handler(), "www.rogue.test.", dns.TypeA)
			if resp.Rcode != tc.want {
				t.Fatalf("rcode = %s, want %s", dns.RcodeToString[resp.Rcode], dns.RcodeToString[tc.want])
			}
			if tc.want == dns.RcodeSuccess && !resp.AuthenticatedData {
				t.Fatal("an answer under a DS-authenticated DNSKEY RRset must carry AD")
			}
			if tc.want != dns.RcodeSuccess && (resp.AuthenticatedData || len(resp.Answer) != 0) {
				t.Fatalf("bogus answer leaked: AD=%v, %d answers", resp.AuthenticatedData, len(resp.Answer))
			}
		})
	}
}
