package resolver

import (
	"context"
	"crypto"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/config"
	"github.com/semihalev/sdns/internal/dnsutil"
	"github.com/semihalev/sdns/middleware"
	"github.com/semihalev/sdns/middleware/resolver/dnssec"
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

// The DNSKEY response verifyDNSSEC validates an answer with can come
// from the shared cache, which also holds replies nothing validated.
// Its RRset must still be authenticated by a DS-matched key before any
// key in it signs the answer.
func TestVerifyDNSSECCachedDNSKEYSignedByKeyWithoutDS(t *testing.T) {
	zone := "example.test."
	ksk, kskPriv := makeZoneKeyRes(t, zone)
	rogue, roguePriv := makeZoneKeyRes(t, zone)
	parentDS := []dns.RR{ksk.ToDS(dns.SHA256)}
	keys := []dns.RR{ksk, rogue}

	a := &dns.A{
		Hdr: dns.RR_Header{Name: "www." + zone, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP("198.51.100.66").To4(),
	}
	resp := new(dns.Msg)
	resp.SetQuestion(a.Hdr.Name, dns.TypeA)
	resp.Response = true
	resp.Answer = []dns.RR{a, signRRSetRes(t, rogue, roguePriv, []dns.RR{a})}

	for _, tc := range []struct {
		name   string
		signer *dns.DNSKEY
		priv   crypto.PrivateKey
		secure bool
	}{
		{"rogue key signs the cached DNSKEY RRset", rogue, roguePriv, false},
		{"DS key signs the cached DNSKEY RRset", ksk, kskPriv, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyResp := new(dns.Msg)
			keyResp.SetQuestion(zone, dns.TypeDNSKEY)
			keyResp.Response = true
			keyResp.Answer = append(append([]dns.RR(nil), keys...), signRRSetRes(t, tc.signer, tc.priv, keys))

			r := &Resolver{}
			var store middleware.Store = &cannedDNSSECStore{byQtype: map[uint16]*dns.Msg{dns.TypeDNSKEY: keyResp}}
			r.store.Store(&store)

			ok, err := r.verifyDNSSEC(context.Background(), zone, zone, resp, parentDS)
			if tc.secure && (!ok || err != nil) {
				t.Fatalf("verifyDNSSEC = (%v, %v), want secure", ok, err)
			}
			if !tc.secure && (ok || err == nil) {
				t.Fatalf("verifyDNSSEC = (%v, %v), want bogus", ok, err)
			}
		})
	}
}

// Only the DNSKEY RRset is held to the DS-matched key. Every other RRset
// in the same response, here a SOA in the authority section, is signed
// by whichever key of the authenticated set the zone uses, a ZSK.
func TestVerifyDNSSECDNSKEYResponseAuthoritySignedByZSK(t *testing.T) {
	zone := "example.test."
	ksk, kskPriv := makeZoneKeyRes(t, zone)
	zsk, zskPriv := makeZoneKeyRes(t, zone)
	parentDS := []dns.RR{ksk.ToDS(dns.SHA256)}
	keys := []dns.RR{ksk, zsk}

	soa := &dns.SOA{
		Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
		Ns:  "ns." + zone, Mbox: "hostmaster." + zone, Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 300,
	}
	resp := new(dns.Msg)
	resp.SetQuestion(zone, dns.TypeDNSKEY)
	resp.Response = true
	resp.Answer = append(append([]dns.RR(nil), keys...), signRRSetRes(t, ksk, kskPriv, keys))
	resp.Ns = []dns.RR{soa, signRRSetRes(t, zsk, zskPriv, []dns.RR{soa})}

	ok, err := (&Resolver{}).verifyDNSSEC(context.Background(), zone, zone, resp, parentDS)
	if !ok || err != nil {
		t.Fatalf("verifyDNSSEC = (%v, %v), want secure", ok, err)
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

// With the delegation cached and the zone's keys not, an answer fetches
// the DNSKEY RRset, and that resolution authenticates it against the DS.
// The answer's own check does not verify the same signature again: two
// signature checks, the key set's and the answer's.
func TestHermeticDNSSECFetchedKeysVerifiedOnce(t *testing.T) {
	net := newHermeticNet(t)
	zone := net.Delegate("once.test.")
	zone.Serve(mustRR(t, "a.once.test. 300 IN A 192.0.2.1"))
	zone.Serve(mustRR(t, "b.once.test. 300 IN A 192.0.2.2"))
	handler := net.Handler()

	if resp := hermeticAsk(t, handler, "a.once.test.", dns.TypeA); resp.Rcode != dns.RcodeSuccess || !resp.AuthenticatedData {
		t.Fatalf("warm-up: rcode %s, AD %v", dns.RcodeToString[resp.Rcode], resp.AuthenticatedData)
	}

	limits := config.RecursionFirewallConfig{Mode: config.RecursionFirewallModeEnforce, MaxSignatureChecks: 2}
	ctx, ledger := middleware.EnsureRecursionWork(context.Background(), middleware.MustRecursionWorkPolicyFromConfig(limits))
	req := new(dns.Msg)
	req.SetEdns0(dnsutil.DefaultMsgSize, true)
	req.SetQuestion("b.once.test.", dns.TypeA)
	resp := handler.handle(ctx, req)
	if resp.Rcode != dns.RcodeSuccess || !resp.AuthenticatedData {
		t.Fatalf("rcode %s, AD %v, signature checks %d: want a secure answer within two",
			dns.RcodeToString[resp.Rcode], resp.AuthenticatedData, ledger.Snapshot().SignatureChecks)
	}
	if got := ledger.Snapshot().SignatureChecks; got != 2 {
		t.Fatalf("signature checks = %d, want 2", got)
	}
}

// A question for the signer's keys in another case is still the signer's
// DNSKEY response. Its own RRset, here signed by a rogue key, is what the
// DS check must judge, not the one a lookup for the keys finds, here a
// cached RRset that the real key signs and that lists the rogue key.
func TestVerifyDNSSECMixedCaseDNSKEYQuestion(t *testing.T) {
	zone := "example.test."
	ksk, kskPriv := makeZoneKeyRes(t, zone)
	rogue, roguePriv := makeZoneKeyRes(t, zone)
	parentDS := []dns.RR{ksk.ToDS(dns.SHA256)}
	keys := []dns.RR{ksk, rogue}

	cached := new(dns.Msg)
	cached.SetQuestion(zone, dns.TypeDNSKEY)
	cached.Response = true
	cached.Answer = append(append([]dns.RR(nil), keys...), signRRSetRes(t, ksk, kskPriv, keys))

	resp := new(dns.Msg)
	resp.SetQuestion("Example.TEST.", dns.TypeDNSKEY)
	resp.Response = true
	resp.Answer = append(append([]dns.RR(nil), keys...), signRRSetRes(t, rogue, roguePriv, keys))

	r := &Resolver{}
	var store middleware.Store = &cannedDNSSECStore{byQtype: map[uint16]*dns.Msg{dns.TypeDNSKEY: cached}}
	r.store.Store(&store)

	if ok, err := r.verifyDNSSEC(context.Background(), zone, zone, resp, parentDS); ok || err == nil {
		t.Fatalf("mixed-case DNSKEY response signed by a key without a DS: verifyDNSSEC = (%v, %v), want bogus", ok, err)
	}
}

// In a KSK rollover the parent lists the old and the new KSK while only
// the old one signs the DNSKEY RRset. The new one proves nothing yet, so
// the chain costs the one digest of the key that signs.
func TestVerifyDNSSECRolloverDigestsOnlyTheSigningKSK(t *testing.T) {
	zone := "example.test."
	oldKSK, oldPriv, newKSK, _ := orderedKSKs(t, zone)
	parentDS := []dns.RR{oldKSK.ToDS(dns.SHA256), newKSK.ToDS(dns.SHA256)}
	keys := []dns.RR{oldKSK, newKSK}

	resp := new(dns.Msg)
	resp.SetQuestion(zone, dns.TypeDNSKEY)
	resp.Response = true
	resp.Answer = append(append([]dns.RR(nil), keys...), signRRSetRes(t, oldKSK, oldPriv, keys))

	ctx, ledger := middleware.EnsureRecursionWork(context.Background(), middleware.RecursionWorkPolicy{
		Mode:                    middleware.RecursionWorkEnforce,
		MaxDNSKEYCandidates:     4,
		MaxRRsetSignatureChecks: 8,
		MaxSignatureChecks:      8,
		MaxDSDigests:            1,
		MaxNSEC3Hashes:          8,
		MaxConcurrentCrypto:     1,
	})
	ok, err := (&Resolver{}).verifyDNSSEC(ctx, zone, zone, resp, parentDS)
	if !ok || err != nil {
		t.Fatalf("verifyDNSSEC with one DS digest = (%v, %v), want secure", ok, err)
	}
	if got := ledger.Snapshot().DSDigests; got != 1 {
		t.Fatalf("DS digests = %d, want 1", got)
	}
}

// In a double-signed KSK rollover both keys sign the DNSKEY RRset and
// the parent lists both. The first DS-matched key's signature proves
// it, so the second key is never digested: one DS digest and one
// signature check, as with a single KSK.
func TestVerifyDNSSECDoubleSignedRolloverStopsAtFirstProof(t *testing.T) {
	zone := "example.test."
	oldKSK, oldPriv, newKSK, newPriv := orderedKSKs(t, zone)
	parentDS := []dns.RR{oldKSK.ToDS(dns.SHA256), newKSK.ToDS(dns.SHA256)}
	keys := []dns.RR{oldKSK, newKSK}

	resp := new(dns.Msg)
	resp.SetQuestion(zone, dns.TypeDNSKEY)
	resp.Response = true
	resp.Answer = append(append([]dns.RR(nil), keys...),
		signRRSetRes(t, oldKSK, oldPriv, keys), signRRSetRes(t, newKSK, newPriv, keys))

	ctx, ledger := middleware.EnsureRecursionWork(context.Background(), middleware.RecursionWorkPolicy{
		Mode:                    middleware.RecursionWorkEnforce,
		MaxDNSKEYCandidates:     4,
		MaxRRsetSignatureChecks: 8,
		MaxSignatureChecks:      8,
		MaxDSDigests:            1,
		MaxNSEC3Hashes:          8,
		MaxConcurrentCrypto:     1,
	})
	ok, err := (&Resolver{}).verifyDNSSEC(ctx, zone, zone, resp, parentDS)
	if !ok || err != nil {
		t.Fatalf("verifyDNSSEC with one DS digest = (%v, %v), want secure", ok, err)
	}
	snap := ledger.Snapshot()
	if snap.DSDigests != 1 || snap.SignatureChecks != 1 {
		t.Fatalf("DS digests = %d, signature checks = %d, want 1 and 1", snap.DSDigests, snap.SignatureChecks)
	}
}

// dsWorkPolicy enforces the budgets the DNSKEY DS check spends, with
// room left in the others.
func dsWorkPolicy(dsDigests, rrsetChecks uint32) middleware.RecursionWorkPolicy {
	return middleware.RecursionWorkPolicy{
		Mode:                    middleware.RecursionWorkEnforce,
		MaxDNSKEYCandidates:     4,
		MaxRRsetSignatureChecks: rrsetChecks,
		MaxSignatureChecks:      8,
		MaxDSDigests:            dsDigests,
		MaxNSEC3Hashes:          8,
		MaxConcurrentCrypto:     1,
	}
}

// orderedKSKs returns two KSKs of zone, the first with the lower tag,
// so the first is the one whose signature is tried first.
func orderedKSKs(t *testing.T, zone string) (first *dns.DNSKEY, firstPriv crypto.PrivateKey, second *dns.DNSKEY, secondPriv crypto.PrivateKey) {
	t.Helper()
	for {
		first, firstPriv = makeZoneKeyRes(t, zone)
		second, secondPriv = makeZoneKeyRes(t, zone)
		if first.KeyTag() > second.KeyTag() {
			first, firstPriv, second, secondPriv = second, secondPriv, first, firstPriv
		}
		if first.KeyTag() != second.KeyTag() {
			return
		}
	}
}

// An expired signature costs no DS digest: in a rollover where the old
// KSK's signature, tried first, has expired and the new one's is valid,
// the one digest allowed goes to the new key.
func TestVerifyDNSSECExpiredSignatureSpendsNoDSDigest(t *testing.T) {
	zone := "example.test."
	oldKSK, oldPriv, newKSK, newPriv := orderedKSKs(t, zone)
	parentDS := []dns.RR{oldKSK.ToDS(dns.SHA256), newKSK.ToDS(dns.SHA256)}
	keys := []dns.RR{oldKSK, newKSK}

	expired := signRRSetRes(t, oldKSK, oldPriv, keys)
	expired.Inception = uint32(time.Now().Add(-48 * time.Hour).Unix())  //nolint:gosec // G115 - RFC 4034 serial-arithmetic timestamp
	expired.Expiration = uint32(time.Now().Add(-24 * time.Hour).Unix()) //nolint:gosec // G115 - RFC 4034 serial-arithmetic timestamp
	if err := expired.Sign(oldPriv.(crypto.Signer), keys); err != nil {
		t.Fatalf("sign: %v", err)
	}

	resp := new(dns.Msg)
	resp.SetQuestion(zone, dns.TypeDNSKEY)
	resp.Response = true
	resp.Answer = append(append([]dns.RR(nil), keys...), expired, signRRSetRes(t, newKSK, newPriv, keys))

	ctx, ledger := middleware.EnsureRecursionWork(context.Background(), dsWorkPolicy(1, 8))
	ok, err := (&Resolver{}).verifyDNSSEC(ctx, zone, zone, resp, parentDS)
	if !ok || err != nil {
		t.Fatalf("verifyDNSSEC with one DS digest = (%v, %v), want secure", ok, err)
	}
	if got := ledger.Snapshot().DSDigests; got != 1 {
		t.Fatalf("DS digests = %d, want 1", got)
	}
}

// One RRset's signature checks are counted across every key tried on
// it: a bad signature from the first KSK and a good one from the second
// are two checks of one RRset, over a limit of one. The second key, never
// tried, costs no DS digest.
func TestVerifyDNSSECRRsetSignatureLimitSpansKeys(t *testing.T) {
	zone := "example.test."
	firstKSK, _, secondKSK, secondPriv := orderedKSKs(t, zone)
	parentDS := []dns.RR{firstKSK.ToDS(dns.SHA256), secondKSK.ToDS(dns.SHA256)}
	keys := []dns.RR{firstKSK, secondKSK}

	// Signed by the second key's private key under the first key's tag,
	// it fails the first key's public-key check.
	bad := signRRSetRes(t, secondKSK, secondPriv, keys)
	bad.KeyTag = firstKSK.KeyTag()

	resp := new(dns.Msg)
	resp.SetQuestion(zone, dns.TypeDNSKEY)
	resp.Response = true
	resp.Answer = append(append([]dns.RR(nil), keys...), bad, signRRSetRes(t, secondKSK, secondPriv, keys))

	ctx, ledger := middleware.EnsureRecursionWork(context.Background(), dsWorkPolicy(8, 1))
	ok, err := (&Resolver{}).verifyDNSSEC(ctx, zone, zone, resp, parentDS)
	if ok || !dnssec.IsWorkError(err) {
		t.Fatalf("verifyDNSSEC over the RRset signature limit = (%v, %v), want a work error", ok, err)
	}
	snap := ledger.Snapshot()
	if snap.SignatureChecks != 1 || snap.DSDigests != 1 {
		t.Fatalf("signature checks = %d, DS digests = %d, want 1 and 1", snap.SignatureChecks, snap.DSDigests)
	}
}

// A key the parent lists no DS for is ruled out without a digest, so it
// does not ask the RRset signature limit, spent by the key ahead of it:
// the check ends in the ordinary DS failure, cacheable and not EDE 5,
// and shadow mode records no crossing.
func TestVerifyDNSSECKeyWithoutDSSkipsRRsetSignatureLimit(t *testing.T) {
	zone := "example.test."
	firstKSK, _, secondKSK, secondPriv := orderedKSKs(t, zone)
	parentDS := []dns.RR{firstKSK.ToDS(dns.SHA256)}
	keys := []dns.RR{firstKSK, secondKSK}

	// Signed by the second key's private key under the first key's tag,
	// it fails the first key's public-key check and spends the limit.
	bad := signRRSetRes(t, secondKSK, secondPriv, keys)
	bad.KeyTag = firstKSK.KeyTag()

	resp := new(dns.Msg)
	resp.SetQuestion(zone, dns.TypeDNSKEY)
	resp.Response = true
	resp.Answer = append(append([]dns.RR(nil), keys...), bad, signRRSetRes(t, secondKSK, secondPriv, keys))

	for _, mode := range []middleware.RecursionWorkMode{middleware.RecursionWorkEnforce, middleware.RecursionWorkShadow} {
		policy := dsWorkPolicy(8, 1)
		policy.Mode = mode
		ctx, ledger := middleware.EnsureRecursionWork(context.Background(), policy)
		ok, err := (&Resolver{}).verifyDNSSEC(ctx, zone, zone, resp, parentDS)
		if ok || err == nil || dnssec.IsWorkError(err) {
			t.Fatalf("mode %d: verifyDNSSEC = (%v, %v), want an ordinary failure", mode, ok, err)
		}
		snap := ledger.Snapshot()
		if snap.RRsetSignatureChecksExhausted {
			t.Fatalf("mode %d: the RRset signature limit was recorded as crossed", mode)
		}
		if snap.SignatureChecks != 1 || snap.DSDigests != 1 {
			t.Fatalf("mode %d: signature checks = %d, DS digests = %d, want 1 and 1", mode, snap.SignatureChecks, snap.DSDigests)
		}
	}
}

// A DS whose digest is too short for its type matches no key, so no key
// is hashed for it.
func TestVerifyDNSSECShortDSDigestHashesNoKey(t *testing.T) {
	zone := "example.test."
	ksk, priv := makeZoneKeyRes(t, zone)
	keys := []dns.RR{ksk}
	ds := ksk.ToDS(dns.SHA256)
	ds.Digest = ds.Digest[:len(ds.Digest)-2]

	resp := new(dns.Msg)
	resp.SetQuestion(zone, dns.TypeDNSKEY)
	resp.Response = true
	resp.Answer = append(append([]dns.RR(nil), keys...), signRRSetRes(t, ksk, priv, keys))

	ctx, ledger := middleware.EnsureRecursionWork(context.Background(), dsWorkPolicy(8, 8))
	ok, err := (&Resolver{}).verifyDNSSEC(ctx, zone, zone, resp, []dns.RR{ds})
	if ok || err == nil {
		t.Fatalf("verifyDNSSEC with a short DS digest = (%v, %v), want a failure", ok, err)
	}
	if got := ledger.Snapshot().DSDigests; got != 0 {
		t.Fatalf("DS digests = %d, want 0", got)
	}
}

// Two KSKs may share a tag (RFC 4034 Appendix B.1). Each is matched to
// the DS on its own and its signature tried at once, so when the first
// proves the RRset the second is never digested. The keys are drawn
// until the first key tried (the lower public key) has the first
// signature but the second DS: its digest, found wanting against the
// first DS, is compared to the second without hashing the key again.
func TestVerifyDNSSECSameTagKSKsStopAtFirstProof(t *testing.T) {
	zone := "example.test."
	var (
		a, b       *dns.DNSKEY
		sigA, sigB *dns.RRSIG
		dsA, dsB   *dns.DS
		byTag      = make(map[uint16]*dns.DNSKEY)
		privs      = make(map[*dns.DNSKEY]crypto.PrivateKey)
		keys       []dns.RR
		keygens    = 0
	)
	for a == nil {
		if keygens++; keygens > 50000 {
			t.Fatal("no two keys shared a tag in the wanted order")
		}
		k, priv := makeZoneKeyRes(t, zone)
		privs[k] = priv
		other, found := byTag[k.KeyTag()]
		byTag[k.KeyTag()] = k
		if !found {
			continue
		}
		first, second := other, k
		if first.PublicKey > second.PublicKey {
			first, second = second, first
		}
		dsFirst, dsSecond := first.ToDS(dns.SHA256), second.ToDS(dns.SHA256)
		if dsFirst.Digest < dsSecond.Digest {
			continue
		}
		keys = []dns.RR{first, second}
		// ECDSA signatures are randomized: sign again until the first
		// key's sorts first.
		for range 64 {
			sigA, sigB = signRRSetRes(t, first, privs[first], keys), signRRSetRes(t, second, privs[second], keys)
			if sigA.Signature < sigB.Signature {
				a, b, dsA, dsB = first, second, dsFirst, dsSecond
				break
			}
		}
	}
	parentDS := []dns.RR{dsA, dsB}

	resp := new(dns.Msg)
	resp.SetQuestion(zone, dns.TypeDNSKEY)
	resp.Response = true
	resp.Answer = append(append([]dns.RR(nil), a, b), sigA, sigB)

	ctx, ledger := middleware.EnsureRecursionWork(context.Background(), dsWorkPolicy(1, 8))
	ok, err := (&Resolver{}).verifyDNSSEC(ctx, zone, zone, resp, parentDS)
	if !ok || err != nil {
		t.Fatalf("verifyDNSSEC with one DS digest = (%v, %v), want secure", ok, err)
	}
	if got := ledger.Snapshot().DSDigests; got != 1 {
		t.Fatalf("DS digests = %d, want 1", got)
	}
}

// A same-tag key the DS rejects still counts as a candidate: with
// max_dnskey_candidates=1 the second key is not digested, however many
// DS digests the request has left.
func TestVerifyDNSSECSameTagCandidateCapBoundsDSDigests(t *testing.T) {
	zone := "example.test."
	byTag := make(map[uint16]*dns.DNSKEY)
	privs := make(map[*dns.DNSKEY]crypto.PrivateKey)
	var a, b *dns.DNSKEY
	for keygens := 0; a == nil; keygens++ {
		if keygens > 50000 {
			t.Fatal("no two keys shared a tag")
		}
		k, priv := makeZoneKeyRes(t, zone)
		privs[k] = priv
		if other, found := byTag[k.KeyTag()]; found {
			a, b = other, k
		}
		byTag[k.KeyTag()] = k
	}
	keys := []dns.RR{a, b}
	ds := a.ToDS(dns.SHA256)
	ds.Digest = strings.Repeat("0", len(ds.Digest)) // matches neither key

	resp := new(dns.Msg)
	resp.SetQuestion(zone, dns.TypeDNSKEY)
	resp.Response = true
	resp.Answer = append(append([]dns.RR(nil), keys...), signRRSetRes(t, a, privs[a], keys))

	policy := dsWorkPolicy(8, 8)
	policy.MaxDNSKEYCandidates = 1
	ctx, ledger := middleware.EnsureRecursionWork(context.Background(), policy)
	ok, err := (&Resolver{}).verifyDNSSEC(ctx, zone, zone, resp, []dns.RR{ds})
	if ok || !dnssec.IsWorkError(err) {
		t.Fatalf("verifyDNSSEC over the candidate cap = (%v, %v), want a work error", ok, err)
	}
	if got := ledger.Snapshot().DSDigests; got != 1 {
		t.Fatalf("DS digests = %d, want 1", got)
	}
}

// A DNSKEY response with one signature costs one signature check: the
// RRset the DS check verified is not verified again with the full key
// set.
func TestVerifyDNSSECDNSKEYResponseOneSignatureCheck(t *testing.T) {
	zone := "example.test."
	ksk, kskPriv := makeZoneKeyRes(t, zone)
	parentDS := []dns.RR{ksk.ToDS(dns.SHA256)}

	resp := new(dns.Msg)
	resp.SetQuestion(zone, dns.TypeDNSKEY)
	resp.Response = true
	resp.Answer = []dns.RR{ksk, signRRSetRes(t, ksk, kskPriv, []dns.RR{ksk})}

	ctx, ledger := middleware.EnsureRecursionWork(context.Background(), middleware.RecursionWorkPolicy{
		Mode:                    middleware.RecursionWorkEnforce,
		MaxDNSKEYCandidates:     4,
		MaxRRsetSignatureChecks: 8,
		MaxSignatureChecks:      1,
		MaxDSDigests:            8,
		MaxNSEC3Hashes:          8,
		MaxConcurrentCrypto:     1,
	})
	ok, err := (&Resolver{}).verifyDNSSEC(ctx, zone, zone, resp, parentDS)
	if !ok || err != nil {
		t.Fatalf("verifyDNSSEC with one signature check = (%v, %v), want secure", ok, err)
	}
	if got := ledger.Snapshot().SignatureChecks; got != 1 {
		t.Fatalf("signature checks = %d, want 1", got)
	}
}
