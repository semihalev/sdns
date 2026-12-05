package dnssec

import (
	"slices"
	"testing"

	"github.com/miekg/dns"
)

// MatchDSWithWork returns every key a parent DS points at, across all DS
// records (a rollover publishes two), and none other: those keys alone may
// sign the DNSKEY RRset (GHSA-9j6c-f37f-262f). A key the SHA-1 DS already
// matched is not digested again for its SHA-256 DS.
func TestMatchDSWithWorkReturnsOnlyDSKeys(t *testing.T) {
	zone := "example.test."
	oldKSK, _ := makeZoneKey(t, zone)
	newKSK, _ := makeZoneKey(t, zone)
	rogue, _ := makeZoneKey(t, zone)

	keyMap := make(map[uint16][]*dns.DNSKEY)
	for _, k := range []*dns.DNSKEY{oldKSK, newKSK, rogue} {
		keyMap[k.KeyTag()] = append(keyMap[k.KeyTag()], k)
	}
	parentDS := []dns.RR{oldKSK.ToDS(dns.SHA1), oldKSK.ToDS(dns.SHA256), newKSK.ToDS(dns.SHA256)}

	work := &countingVerifyWork{}
	matched, unsupportedOnly, err := MatchDSWithWork(keyMap, parentDS, work)
	if err != nil || unsupportedOnly {
		t.Fatalf("MatchDSWithWork = (%v, %v), want both KSKs matched", unsupportedOnly, err)
	}

	var got []*dns.DNSKEY
	for _, keys := range matched {
		got = append(got, keys...)
	}
	if len(got) != 2 || !slices.Contains(got, oldKSK) || !slices.Contains(got, newKSK) {
		t.Fatalf("matched %d keys, want exactly the two KSKs the DS records name", len(got))
	}
	if slices.Contains(got, rogue) {
		t.Fatal("a key no DS names was matched")
	}
	if work.digests != 2 {
		t.Fatalf("digests = %d, want 2: one per distinct key", work.digests)
	}
}

// VerifyDSWithWork only asks whether some DS matches, so it stops at the
// first match: two trusted keys cost one digest, not two.
func TestVerifyDSWithWorkStopsAtFirstMatch(t *testing.T) {
	zone := "example.test."
	k1, _ := makeZoneKey(t, zone)
	k2, _ := makeZoneKey(t, zone)

	keyMap := make(map[uint16][]*dns.DNSKEY)
	for _, k := range []*dns.DNSKEY{k1, k2} {
		keyMap[k.KeyTag()] = append(keyMap[k.KeyTag()], k)
	}
	parentDS := []dns.RR{k1.ToDS(dns.SHA256), k2.ToDS(dns.SHA256)}

	work := &countingVerifyWork{}
	if unsupportedOnly, err := VerifyDSWithWork(keyMap, parentDS, work); err != nil || unsupportedOnly {
		t.Fatalf("VerifyDSWithWork = (%v, %v), want a match", unsupportedOnly, err)
	}
	if work.digests != 1 {
		t.Fatalf("digests = %d, want 1", work.digests)
	}
}
