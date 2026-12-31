package resolver

import (
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// moveBelow hands child's delegation from the root to parent, so the chain to
// it is root, parent, child.
func (n *hermeticNet) moveBelow(parent, child *hermeticZone) {
	n.tb.Helper()

	key := hermeticRRSetKey{child.name, dns.TypeDS}
	n.root.mu.Lock()
	referral := n.root.children[child.name]
	delete(n.root.children, child.name)
	delete(n.root.records, key)
	delete(n.root.proofs, key)
	n.root.mu.Unlock()

	ns := referral.ns[:1:1]
	if len(child.ds) != 0 {
		signed := append(slices.Clone(child.ds), parent.key.sign(n.tb, child.ds))
		parent.server.serve(child.name, dns.TypeDS, signed...)
		ns = append(ns, signed...)
	} else {
		denyType(n.tb, parent.server, parent.key, child.name, "zz-"+child.name, dns.TypeDS, dns.TypeNS)
	}
	parent.server.mu.Lock()
	parent.server.children[child.name] = &hermeticReferral{zone: child.name, ns: ns, extra: referral.extra}
	parent.server.mu.Unlock()
}

// The records a parent signs at a zone cut are public and genuine, and they
// say what the parent knows: that the cut is there, and which DS it has. A
// child's name or type is not denied by them.
func TestParentRecordsDenyNothingInTheChild(t *testing.T) {
	const (
		parentName = "example."
		childName  = "child.example."
		below      = "www.child.example."
	)
	cutTypes := []uint16{dns.TypeNS, dns.TypeDS, dns.TypeRRSIG}
	apexTypes := []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY}

	nsec := []dns.RR{&dns.NSEC{
		Hdr:        dns.RR_Header{Name: childName, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		NextDomain: "zoo.example.",
		TypeBitMap: append(slices.Clone(cutTypes), dns.TypeNSEC),
	}}
	// The parent's whole NSEC3 chain: its apex and the cut.
	nsec3For := func(owner, next string, types []uint16) dns.RR {
		return &dns.NSEC3{
			Hdr: dns.RR_Header{
				Name:   dns.HashName(owner, dns.SHA1, 0, "") + "." + parentName,
				Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300,
			},
			Hash: dns.SHA1, HashLength: 20,
			NextDomain: dns.HashName(next, dns.SHA1, 0, ""),
			TypeBitMap: types,
		}
	}
	nsec3 := []dns.RR{nsec3For(parentName, childName, apexTypes), nsec3For(childName, parentName, cutTypes)}

	for name, tc := range map[string]struct {
		qname string
		qtype uint16
		rcode int
		proof []dns.RR
	}{
		"NSEC for a name below":              {below, dns.TypeA, dns.RcodeNameError, nsec},
		"NSEC for a type at the cut":         {childName, dns.TypeMX, dns.RcodeSuccess, nsec},
		"NSEC3 for a name below":             {below, dns.TypeA, dns.RcodeNameError, nsec3},
		"NSEC3 without the cut's own record": {below, dns.TypeA, dns.RcodeNameError, nsec3[:1]},
		"NSEC3 for a type at the cut":        {childName, dns.TypeMX, dns.RcodeSuccess, nsec3},
	} {
		t.Run(name, func(t *testing.T) {
			net := newHermeticNet(t)
			parent, child := net.Delegate(parentName), net.Delegate(childName)
			net.moveBelow(parent, child)
			child.Serve(mustRR(t, below+" 300 IN A 192.0.2.10"))
			child.Serve(mustRR(t, "mail.child.example. 300 IN A 192.0.2.11"))
			child.Serve(mustRR(t, childName+" 300 IN MX 10 mail.child.example."))

			proof := slices.Clone(parent.server.soaProof)
			for _, rr := range tc.proof {
				proof = append(proof, rr, parent.key.sign(t, []dns.RR{rr}))
			}
			child.server.mu.Lock()
			child.server.shapeReply = func(m *dns.Msg) {
				if q := m.Question[0]; !strings.EqualFold(q.Name, tc.qname) || q.Qtype != tc.qtype {
					return
				}
				m.Rcode, m.Answer, m.Ns = tc.rcode, nil, proof
			}
			child.server.mu.Unlock()
			handler := net.Handler()

			if resp := hermeticAsk(t, handler, "mail.child.example.", dns.TypeA); resp.Rcode != dns.RcodeSuccess || !resp.AuthenticatedData {
				t.Fatalf("control: got %s, AD %t", dns.RcodeToString[resp.Rcode], resp.AuthenticatedData)
			}
			resp := hermeticAsk(t, handler, tc.qname, tc.qtype)
			if child.asked(tc.qname, tc.qtype) == 0 {
				t.Fatal("the reply under test was never asked for")
			}
			if resp.Rcode != dns.RcodeServerFailure || resp.AuthenticatedData {
				t.Fatalf("got %s, AD %t, want SERVFAIL", dns.RcodeToString[resp.Rcode], resp.AuthenticatedData)
			}
		})
	}
}

// The DS is the one type the parent answers for at the cut, with a denial
// when the child is unsigned.
func TestParentDeniesTheDSOfAnUnsignedChild(t *testing.T) {
	net := newHermeticNet(t)
	parent, child := net.Delegate("example."), net.DelegateInsecure("plain.example.")
	net.moveBelow(parent, child)
	child.ServeUnsigned(mustRR(t, "www.plain.example. 300 IN A 192.0.2.20"))
	handler := net.Handler()

	if resp := hermeticAsk(t, handler, "plain.example.", dns.TypeDS); resp.Rcode != dns.RcodeSuccess ||
		len(resp.Answer) != 0 || !resp.AuthenticatedData {
		t.Errorf("DS: got %s, AD %t, %v, want an authenticated denial",
			dns.RcodeToString[resp.Rcode], resp.AuthenticatedData, resp.Answer)
	}
	if resp := hermeticAsk(t, handler, "www.plain.example.", dns.TypeA); resp.Rcode != dns.RcodeSuccess ||
		len(resp.Answer) != 1 || resp.AuthenticatedData {
		t.Errorf("address: got %s, AD %t, %v, want it without AD",
			dns.RcodeToString[resp.Rcode], resp.AuthenticatedData, resp.Answer)
	}
}
