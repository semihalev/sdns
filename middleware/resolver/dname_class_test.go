package resolver

import (
	"context"
	"testing"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/middleware"
)

// A DNAME of another class than the question redirects nothing: it
// starts no sub-query, so no target's rcode is taken into the answer.
// One of the question's class still does.
func TestCheckDnameIgnoresForeignClass(t *testing.T) {
	q := &resolverErrorQueryer{}
	var queryer middleware.Queryer = q
	r := &Resolver{}
	r.queryer.Store(&queryer)

	dname := func(class uint16) *dns.Msg {
		resp := new(dns.Msg)
		resp.SetQuestion("www.sub.example.", dns.TypeA)
		resp.Answer = []dns.RR{&dns.DNAME{
			Hdr:    dns.RR_Header{Name: "sub.example.", Rrtype: dns.TypeDNAME, Class: class, Ttl: 60},
			Target: "nxdomain.test.",
		}}
		return resp
	}

	msg, _, err := r.checkDname(context.Background(), dname(dns.ClassCHAOS))
	if msg != nil || err != nil {
		t.Fatalf("a CHAOS DNAME for an IN question was followed: msg %v, err %v", msg, err)
	}
	if n := q.calls.Load(); n != 0 {
		t.Fatalf("a CHAOS DNAME for an IN question started %d sub-queries, want 0", n)
	}

	_, _, _ = r.checkDname(context.Background(), dname(dns.ClassINET))
	if n := q.calls.Load(); n != 1 {
		t.Fatalf("an IN DNAME for an IN question started %d sub-queries, want 1", n)
	}
}
