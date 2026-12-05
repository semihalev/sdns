package dnsutil

import (
	"strings"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/internal/dnsname"
)

// ExtractRRSet returns every RR in `in` whose owner equals `name`
// (case-insensitive; pass "" to skip the name match) and whose Rrtype
// is one of `t`. The returned slice is a fresh copy and shares no
// storage with the input.
func ExtractRRSet(in []dns.RR, name string, t ...uint16) []dns.RR {
	if len(in) == 0 {
		return nil
	}

	// Pre-allocate with reasonable capacity
	out := make([]dns.RR, 0, min(len(in)/2, 10))

	// Optimize for common single-type queries
	if len(t) == 1 {
		targetType := t[0]
		for _, r := range in {
			if r.Header().Rrtype == targetType {
				if name != "" && !strings.EqualFold(name, r.Header().Name) {
					continue
				}
				out = append(out, r)
			}
		}
		return out
	}

	// For multiple types, use map
	template := make(map[uint16]struct{}, len(t))
	for _, typ := range t {
		template[typ] = struct{}{}
	}
	for _, r := range in {
		if _, ok := template[r.Header().Rrtype]; ok {
			if name != "" && !strings.EqualFold(name, r.Header().Name) {
				continue
			}
			out = append(out, r)
		}
	}
	return out
}

// FilterRRsToZone returns the subset of rrs whose owner is in zone.
// For NSEC records the NextDomain field is also checked: a legitimate
// NSEC's NextDomain is always another owner in the same zone (the last
// NSEC wraps back to the zone apex), so an in-zone owner paired with an
// out-of-zone NextDomain is either a broken zone or an attacker-crafted
// record and must be discarded. Without this the structural coverage
// helpers would accept a forged NSEC whose NextDomain is picked to
// canonically straddle the qname.
func FilterRRsToZone(rrs []dns.RR, zone string) []dns.RR {
	z := dns.CanonicalName(zone)
	out := make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		name := dns.CanonicalName(rr.Header().Name)
		if !NameInZone(name, z) {
			continue
		}
		if nsec, ok := rr.(*dns.NSEC); ok {
			next := dns.CanonicalName(nsec.NextDomain)
			if !NameInZone(next, z) {
				continue
			}
		}
		out = append(out, rr)
	}
	return out
}

// HasNSEC3OptOut reports whether rrs contains an in-zone NSEC3 record with
// the Opt-Out flag. Such a span can hide an insecure delegation, so it cannot
// support RFC 8020 subtree synthesis even when its enclosing NXDOMAIN is
// otherwise cryptographically valid.
func HasNSEC3OptOut(rrs []dns.RR, zone string) bool {
	z := dns.CanonicalName(zone)
	for _, rr := range rrs {
		nsec3, ok := rr.(*dns.NSEC3)
		if !ok || !NameInZone(dns.CanonicalName(nsec3.Hdr.Name), z) {
			continue
		}
		if nsec3.Flags&1 != 0 {
			return true
		}
	}
	return false
}

// NameInZone reports whether name is the zone apex or a descendant of
// zone. Both arguments are expected to be lowercase FQDNs.
//
// The separator has to be a real one. In presentation format a dot inside
// a label is written `\.`, so `foo\.example.com.` is the two labels
// `foo.example` and `com`. It ends with the text of `example.com.`
// without being anywhere below that zone. Reading it as a descendant
// would let a key for example.com. authenticate an owner it has no
// authority over.
func NameInZone(name, zone string) bool {
	if zone == "." || zone == "" {
		return true
	}
	if name == zone {
		return true
	}
	if len(name) <= len(zone) {
		return false
	}
	// Compared in place rather than against "."+zone. The concatenation
	// stays on the stack while it fits the runtime's temporary buffer,
	// so a short zone never paid for it, but a zone name of 32 octets
	// or more heap-allocated on every call, and this runs for every
	// RRset of every signed response.
	cut := len(name) - len(zone)
	if name[cut-1] != '.' || name[cut:] != zone {
		return false
	}
	return !escapedDot(name, cut-1)
}

// escapedDot reports whether the dot at i is a literal dot within a label
// rather than a label separator.
//
// A backslash escapes the character after it, and escapes itself as `\\`,
// so the dot is a separator exactly when an even number of backslashes
// precede it.
func escapedDot(name string, i int) bool {
	backslashes := 0
	for j := i - 1; j >= 0 && name[j] == '\\'; j-- {
		backslashes++
	}
	return backslashes%2 == 1
}

// DnameTarget returns the synthesized CNAME target for the question
// given a DNAME in msg.Answer, or "" if no redirect applies. Per RFC
// 6672 §2.3 the DNAME owner itself is *not* redirected, and only names
// strictly below the owner are substituted.
//
// dns.CompareDomainName counts matching trailing labels regardless of
// whether one name is actually an ancestor of the other, so a DNAME at
// sub.example.com. and a query for other.example.com. both share the
// two-label suffix example.com., but sub.example.com. is a *sibling*
// of other.example.com., not an ancestor, and must not rewrite the
// query. Require the shared count to exactly equal the DNAME owner's
// label count (i.e. owner is a proper suffix sequence of qname), and
// that qname has strictly more labels (rules out exact match), before
// synthesizing.
func DnameTarget(msg *dns.Msg) string {
	if len(msg.Question) == 0 {
		return ""
	}
	q := msg.Question[0]

	for _, r := range msg.Answer {
		dname, ok := r.(*dns.DNAME)
		// A DNAME of another class redirects nothing in the question's:
		// it would start a sub-query whose rcode the answer then takes.
		if !ok || dname.Hdr.Class != q.Qclass {
			continue
		}
		ownerLabels := dns.CountLabel(dname.Header().Name)
		qLabels := dns.CountLabel(q.Name)
		if ownerLabels == 0 || qLabels <= ownerLabels {
			// Exact-owner (per RFC 6672 §2.3) or the owner has more
			// labels than qname. Neither can apply.
			return ""
		}
		if dnsname.CompareSuffix(dname.Header().Name, q.Name) != ownerLabels {
			// Shared trailing-label count is less than the DNAME
			// owner's full name, meaning the owner is a cousin or
			// unrelated sibling, not an ancestor of qname.
			return ""
		}
		prev, _ := dns.PrevLabel(q.Name, ownerLabels)
		return q.Name[:prev] + dname.Target
	}

	return ""
}
