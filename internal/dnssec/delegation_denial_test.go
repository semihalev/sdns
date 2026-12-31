package dnssec

import (
	"errors"
	"testing"

	"github.com/miekg/dns"
)

func typedNSEC(owner, next string, types ...uint16) *dns.NSEC {
	n := nsec(owner, next)
	n.TypeBitMap = types
	return n
}

// exampleNSEC3 is the NSEC3 example. holds for name, covering nothing.
func exampleNSEC3(t *testing.T, name string, types ...uint16) *dns.NSEC3 {
	t.Helper()
	n := makeNSEC3(name, "", false, types)
	hash := dns.HashName(name, dns.SHA1, 0, "")
	n.Hdr.Name = hash + ".example."
	n.NextDomain = adjacentNSEC3Hash(t, hash, 1)
	return n
}

func negativeReply(name string, qtype uint16, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.Response = true
	m.Rcode = rcode
	return m
}

// The records an NSEC proof is made of in the zone example., which delegates
// child.example. and redirects moved.example. with a DNAME.
var (
	exampleApexNSEC = typedNSEC("example.", "child.example.",
		dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY)
	childCutNSEC = typedNSEC("child.example.", "moved.example.",
		dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC)
	insecureCutNSEC = typedNSEC("child.example.", "moved.example.",
		dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC)
	movedNSEC = typedNSEC("moved.example.", "zoo.example.",
		dns.TypeDNAME, dns.TypeRRSIG, dns.TypeNSEC)
)

// RFC 6840 §4.1: the NSEC a zone holds at a delegation or a DNAME proves
// nothing about the names below it, whatever type is asked.
func TestNSECAtACutDeniesNothingBelowIt(t *testing.T) {
	for name, tc := range map[string]struct {
		qname string
		nsec  *dns.NSEC
	}{
		"signed delegation":   {"www.child.example.", childCutNSEC},
		"unsigned delegation": {"www.child.example.", insecureCutNSEC},
		"DNAME":               {"www.moved.example.", movedNSEC},
		"several labels down": {"a.b.c.child.example.", childCutNSEC},
		"other letter case":   {"www.CHILD.example.", childCutNSEC},
	} {
		t.Run(name, func(t *testing.T) {
			set := []dns.RR{exampleApexNSEC, tc.nsec}
			for _, qtype := range []uint16{dns.TypeA, dns.TypeDS} {
				if err := VerifyNameErrorNSEC(negativeReply(tc.qname, qtype, dns.RcodeNameError), set); !errors.Is(err, ErrNSECMissingCoverage) {
					t.Errorf("NXDOMAIN for %s: err = %v, want missing coverage", dns.TypeToString[qtype], err)
				}
				// The wildcard's own interval ends before the name.
				wildcard := typedNSEC("*."+tc.nsec.Hdr.Name, "a."+tc.nsec.Hdr.Name, dns.TypeTXT)
				if err := VerifyNODATANSEC(negativeReply(tc.qname, qtype, dns.RcodeSuccess), append(set, wildcard)); !errors.Is(err, ErrNSECMissingCoverage) {
					t.Errorf("wildcard NODATA for %s: err = %v, want missing coverage", dns.TypeToString[qtype], err)
				}
			}
		})
	}
}

// The wildcard that could have answered lies below the cut too when the
// closest encloser is the cut itself.
func TestNSECAtACutDeniesNoWildcardBelowIt(t *testing.T) {
	covering := typedNSEC("mail.child.example.", "zz.child.example.", dns.TypeA)
	set := []dns.RR{covering, childCutNSEC}
	if err := VerifyNameErrorNSEC(negativeReply("www.child.example.", dns.TypeA, dns.RcodeNameError), set); !errors.Is(err, ErrNSECMissingCoverage) {
		t.Fatalf("err = %v, want missing coverage", err)
	}
}

func TestNSECAtACutIsNoWildcardAnswerProof(t *testing.T) {
	for _, tc := range []struct {
		owner string
		nsec  *dns.NSEC
		want  error
	}{
		{"www.child.example.", childCutNSEC, ErrWildcardNoDenial},
		{"www.moved.example.", movedNSEC, ErrWildcardNoDenial},
		// Beside the cut it is an ordinary interval.
		{"lost.example.", childCutNSEC, nil},
	} {
		resp := new(dns.Msg)
		labels := uint8(dns.CountLabel(tc.owner) - 1) //nolint:gosec // two or three labels
		resp.Answer = []dns.RR{aRR(tc.owner), wildcardSig(tc.owner, labels)}
		resp.Ns = []dns.RR{tc.nsec}
		if err := VerifyWildcardAnswer(resp); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.owner, err, tc.want)
		}
	}
}

// At the cut's own name the parent speaks for the DS and for nothing else.
func TestDenialAtACutIsOnlyForDS(t *testing.T) {
	const cut = "child.example."
	insecure := []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC}
	apex := []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY}
	for name, tc := range map[string]struct {
		qtype uint16
		types []uint16
		want  error
	}{
		"address at a delegation":     {dns.TypeA, insecure, ErrNSECBadDelegation},
		"mail at a delegation":        {dns.TypeMX, insecure, ErrNSECBadDelegation},
		"SOA at a delegation":         {dns.TypeSOA, insecure, ErrNSECBadDelegation},
		"address at a DS delegation":  {dns.TypeA, append([]uint16{dns.TypeDS}, insecure...), ErrNSECBadDelegation},
		"DS at a delegation":          {dns.TypeDS, insecure, nil},
		"address at the child's apex": {dns.TypeA, apex, nil},
		"DS at the child's apex":      {dns.TypeDS, apex, ErrNSECBadDelegation},
		"address at a DNAME":          {dns.TypeA, []uint16{dns.TypeDNAME}, nil},
		"DS where there is no cut":    {dns.TypeDS, []uint16{dns.TypeTXT}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			msg := negativeReply(cut, tc.qtype, dns.RcodeSuccess)
			if err := VerifyNODATANSEC(msg, []dns.RR{typedNSEC(cut, "moved.example.", tc.types...)}); !errors.Is(err, tc.want) {
				t.Errorf("NSEC: err = %v, want %v", err, tc.want)
			}
			if err := VerifyNODATA(msg, []dns.RR{exampleNSEC3(t, cut, tc.types...)}); !errors.Is(err, tc.want) {
				t.Errorf("NSEC3: err = %v, want %v", err, tc.want)
			}
		})
	}
}

// A wildcard that is itself a delegation speaks for its DS alone as well.
func TestWildcardDelegationIsNoNODATAProof(t *testing.T) {
	msg := negativeReply("www.example.", dns.TypeA, dns.RcodeSuccess)
	wildcardTypes := []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC}

	if err := VerifyNODATANSEC(msg, []dns.RR{
		typedNSEC("*.example.", "zoo.example.", wildcardTypes...),
	}); !errors.Is(err, ErrNSECBadDelegation) {
		t.Errorf("NSEC: err = %v, want bad delegation", err)
	}
	if err := VerifyNODATA(msg, []dns.RR{
		exampleNSEC3(t, "example.", dns.TypeNS, dns.TypeSOA),
		exampleNSEC3(t, "*.example.", wildcardTypes...),
		makeNSEC3Coverer(t, "www.example.", "example."),
	}); !errors.Is(err, ErrNSECBadDelegation) {
		t.Errorf("NSEC3: err = %v, want bad delegation", err)
	}
}

// What the same records do prove stays proven: names beside the cut, and
// names below an apex, whose NSEC has the NS bit too but also the SOA.
func TestNSECAtACutStillDeniesItsSiblings(t *testing.T) {
	for _, tc := range []struct {
		qname string
		set   []dns.RR
	}{
		{"lost.example.", []dns.RR{exampleApexNSEC, childCutNSEC}},
		{"nested.lost.example.", []dns.RR{exampleApexNSEC, childCutNSEC}},
		{"north.example.", []dns.RR{exampleApexNSEC, movedNSEC}},
		{"alpha.example.", []dns.RR{exampleApexNSEC}},
	} {
		if err := VerifyNameErrorNSEC(negativeReply(tc.qname, dns.TypeA, dns.RcodeNameError), tc.set); err != nil {
			t.Errorf("%s: %v", tc.qname, err)
		}
	}
}
