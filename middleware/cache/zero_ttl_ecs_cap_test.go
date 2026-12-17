package cache

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/config"
	"github.com/semihalev/sdns/middleware"
)

func TestZeroTTLRefreshWithCappedECSScope(t *testing.T) {
	testCappedECSRefresh(t, 0, 1, 23, 24, "198.51.100.0", netip.Prefix{})
}

func TestPositiveTTLRefreshWithCappedECSScope(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) {
		testCappedECSRefresh(t, 60, 1, 23, 24, "198.51.100.0", netip.MustParsePrefix("198.51.100.0/22"))
	})
	t.Run("IPv6", func(t *testing.T) {
		testCappedECSRefresh(t, 60, 2, 55, 56, "2001:db8:1200::", netip.MustParsePrefix("2001:db8:1200::/54"))
	})
}

func testCappedECSRefresh(t *testing.T, ttl uint32, family uint16, source, scope uint8, addr string, oldScope netip.Prefix) {
	t.Helper()
	c := New(&config.Config{
		CacheSize: 1024, ServeStale: true,
		ECS: config.ECSConfig{Enabled: true, ForwardV4Max: 24, MinScopeV4: 22, ForwardV6Max: 56, MinScopeV6: 54},
	})
	t.Cleanup(c.Stop)
	req := reqWithECS("capped-refresh.example.", family, source, addr)
	seedStaleEntry(t, c, staleTestAnswer(req, "192.0.2.43"), oldScope, time.Second, time.Hour)

	// The exact-source answer cannot be stored under the widened scope. It still refreshes the request.
	upstream := middleware.HandlerFunc(func(_ context.Context, ch *middleware.Chain) {
		q := ch.Request.Msg()
		resp := staleTestAnswer(q, "192.0.2.45").SetEdns0(1232, false)
		resp.Authoritative = true
		resp.Answer[0].Header().Ttl = ttl
		sub := *q.IsEdns0().Option[0].(*dns.EDNS0_SUBNET)
		sub.SourceScope = scope
		resp.IsEdns0().Option = []dns.EDNS0{&sub}
		_ = ch.Writer.WriteMsg(resp)
	})
	resp := runStaleQuery(t, c, req.Copy(), upstream, t.Context())
	if answerA(resp) != "192.0.2.45" || resp.Answer[0].Header().Ttl != ttl {
		t.Fatalf("expected the new answer with TTL %d, got %v", ttl, resp)
	}

	calls := 0
	resp = runStaleQuery(t, c, req.Copy(), servfailHandler(&calls), t.Context())
	if resp.Rcode != dns.RcodeServerFailure || calls != 1 {
		t.Fatalf("expected SERVFAIL after refresh, got %v, upstream calls %d", resp, calls)
	}
}
