package resolver

import (
	"errors"
	"fmt"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/internal/dnsutil"
)

// Network and authority errors. DNSSEC-specific sentinels live in
// the dnssec package.
var (
	errMaxDepth = &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeOther,
		Message: "Maximum recursion depth exceeded",
	}
	errParentDetection = &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeOther,
		Message: "Delegation loop detected",
	}
	errNoReachableAuth = &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeNoReachableAuthority,
		Message: "No reachable authoritative servers",
	}
	errConnectionFailed = &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeNoReachableAuthority,
		Message: "All authoritative servers failed",
	}
	errNoRootServers = &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeNoReachableAuthority,
		Message: "Unable to reach root servers",
	}
	// errResolutionCapacity is the load-shedding sentinel: every in-flight
	// resolution slot is occupied, which in practice means upstream
	// authorities have stopped answering and slots are pinned for their
	// full timeouts. Failing fast keeps the resolver's goroutine count
	// bounded instead of queueing new arrivals behind dead servers.
	errResolutionCapacity = &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeNoReachableAuthority,
		Message: "Resolver at in-flight resolution capacity",
	}
	// errZoneCapacity is destination-scoped shedding: THIS zone's in-flight
	// quota is exhausted (its authorities are almost certainly not
	// answering), while lookups for other zones continue unaffected.
	errZoneCapacity = &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeNoReachableAuthority,
		Message: "Zone at in-flight lookup capacity",
	}
	errTruncated = &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeOther,
		Message: "Response truncated",
	}
	errEDNSRefused = &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeOther,
		Message: "EDNS query refused",
	}
	errMismatchedECS = &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeInvalidData,
		Message: "Response ECS does not match the query",
	}
)

// NewNetworkError creates a network error with EDE information.
func NewNetworkError(err error) *dnsutil.EDEError {
	return &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeNetworkError,
		Message: "network error",
		Err:     err,
	}
}

// NewNoReachableAuthorityError creates an error for unreachable servers.
func NewNoReachableAuthorityError(message string) *dnsutil.EDEError {
	return &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeNoReachableAuthority,
		Message: message,
	}
}

// asBogus gives the DNSSEC Bogus code to a verification error the DNS
// library returns bare: a signature that does not verify (dns.ErrSig), one
// under an algorithm it cannot verify (dns.ErrAlg), a record it cannot put
// in canonical form (dns.ErrRdata). With the code the client is told why,
// the failure is counted as a DNSSEC one, and failover knows it for a
// verdict. Anything else passes through unchanged: the same return also
// carries a failure to fetch the DS, which is no verdict about the data.
// The original error stays reachable through errors.Is. An error already
// named bogus is returned as it is, so the handler's net does not name a
// verification return's verdict a second time.
func asBogus(err error) error {
	if !errors.Is(err, dns.ErrSig) && !errors.Is(err, dns.ErrAlg) && !errors.Is(err, dns.ErrRdata) {
		return err
	}
	if ede, ok := errors.AsType[*dnsutil.EDEError](err); ok && ede.Code == dns.ExtendedErrorCodeDNSBogus {
		return err
	}
	return &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeDNSBogus,
		Message: "DNSSEC validation failed",
		Err:     err,
	}
}

// NoReachableAuthAtZone creates an error with zone context.
func NoReachableAuthAtZone(zone string) *dnsutil.EDEError {
	return &dnsutil.EDEError{
		Code:    dns.ExtendedErrorCodeNoReachableAuthority,
		Message: fmt.Sprintf("at delegation %s", zone),
	}
}
