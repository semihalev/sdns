package cache

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/semihalev/sdns/config"
	"github.com/semihalev/sdns/middleware"
)

func TestZeroTTLRefreshRetiresStaleFallbacks(t *testing.T) {
	for _, tc := range []struct {
		name           string
		multipleScopes bool
		refreshScope   uint8
	}{
		{"overlapping prefixes then global refresh", true, 0},
		{"shared entry then scoped refresh", false, 24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := New(&config.Config{CacheSize: 1024, ServeStale: true, ECS: config.ECSConfig{Enabled: true}})
				defer c.Stop()
				const name = "refresh.example."
				req := reqWithECS(name, 1, 24, "198.51.100.0")
				resolve := func(q *dns.Msg, ip string, scope uint8, ttl uint32) {
					t.Helper()
					authority := middleware.HandlerFunc(func(_ context.Context, ch *middleware.Chain) {
						resp := staleTestAnswer(ch.Request.Msg(), ip)
						resp.Authoritative = true
						resp.Answer[0].Header().Ttl = ttl
						sub := *ch.Request.Msg().IsEdns0().Option[0].(*dns.EDNS0_SUBNET)
						sub.SourceScope = scope
						resp.SetEdns0(1232, false).IsEdns0().Option = []dns.EDNS0{&sub}
						_ = ch.Writer.WriteMsg(resp)
					})
					resp := runStaleQuery(t, c, q.Copy(), authority, t.Context())
					if answerA(resp) != ip || resp.Answer[0].Header().Ttl != ttl {
						t.Fatalf("expected %s TTL %d, got %v", ip, ttl, resp)
					}
				}
				if tc.multipleScopes {
					resolve(req, "192.0.2.44", 20, 60)
					resolve(reqWithECS(name, 1, 24, "198.51.160.0"), "192.0.2.43", 16, 60)
				} else {
					resolve(req, "192.0.2.43", 0, 60)
				}
				time.Sleep(61 * time.Second)
				resolve(req, "192.0.2.45", tc.refreshScope, 0)
				calls := 0
				resp := runStaleQuery(t, c, req.Copy(), servfailHandler(&calls), t.Context())
				if resp.Rcode != dns.RcodeServerFailure || calls != 1 {
					t.Fatalf("expected SERVFAIL after refresh, got %v, upstream calls %d", resp, calls)
				}
			})
		})
	}
}

func TestZeroTTLAddresslessScopedReplyDoesNotRetireShared(t *testing.T) {
	c := New(&config.Config{CacheSize: 1024, ServeStale: true, ECS: config.ECSConfig{Enabled: true}})
	t.Cleanup(c.Stop)
	req := reqWithECS("addressless-refresh.example.", 1, 24, "198.51.100.0")
	old := seedStaleEntry(t, c, staleTestAnswer(req, "192.0.2.44"), netip.Prefix{}, time.Second, time.Hour)
	upstream := middleware.HandlerFunc(func(_ context.Context, ch *middleware.Chain) {
		resp := staleTestAnswer(ch.Request.Msg(), "192.0.2.45").SetEdns0(1232, false)
		resp.Answer[0].Header().Ttl = 0
		resp.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: 1, SourceScope: 24, Address: netip.IPv4Unspecified().AsSlice(),
		}}
		_ = ch.Writer.WriteMsg(resp)
	})
	if got := answerA(runStaleQuery(t, c, req.Copy(), upstream, t.Context())); got != "192.0.2.45" {
		t.Fatalf("expected the current zero-TTL answer, got %s", got)
	}
	if got, _ := c.store.LookupByKey(CacheKey{Question: req.Question[0]}.Hash()); got != old {
		t.Fatal("addressless scoped response changed shared stale entry")
	}
}
