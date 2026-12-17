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
	c := New(&config.Config{
		CacheSize: 1024, ServeStale: true,
		ECS: config.ECSConfig{Enabled: true, ForwardV4Max: 24, MinScopeV4: 22},
	})
	t.Cleanup(c.Stop)
	req := reqWithECS("capped-refresh.example.", 1, 23, "198.51.100.0")
	seedStaleEntry(t, c, staleTestAnswer(req, "192.0.2.43"), netip.Prefix{}, time.Second, time.Hour)

	// The /23 answer cannot be stored at /22. It still refreshes the request.
	upstream := middleware.HandlerFunc(func(_ context.Context, ch *middleware.Chain) {
		q := ch.Request.Msg()
		resp := staleTestAnswer(q, "192.0.2.45").SetEdns0(1232, false)
		resp.Authoritative = true
		resp.Answer[0].Header().Ttl = 0
		sub := *q.IsEdns0().Option[0].(*dns.EDNS0_SUBNET)
		sub.SourceScope = 24
		resp.IsEdns0().Option = []dns.EDNS0{&sub}
		_ = ch.Writer.WriteMsg(resp)
	})
	resp := runStaleQuery(t, c, req.Copy(), upstream, t.Context())
	if answerA(resp) != "192.0.2.45" || resp.Answer[0].Header().Ttl != 0 {
		t.Fatalf("expected current zero-TTL answer, got %v", resp)
	}

	calls := 0
	resp = runStaleQuery(t, c, req.Copy(), servfailHandler(&calls), t.Context())
	if resp.Rcode != dns.RcodeServerFailure || calls != 1 {
		t.Fatalf("expected SERVFAIL after refresh, got %v, upstream calls %d", resp, calls)
	}
}
