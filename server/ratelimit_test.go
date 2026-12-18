package server

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestTokenBucketRefillsAndScopesKeys(t *testing.T) {
	limiter := newTokenBuckets(RateLimitConfig{
		Enabled: true, RefillPerMinute: 60, Burst: 2,
	})
	if !limiter.check("alice", 0) || !limiter.check("alice", 0) || limiter.check("alice", 0) {
		t.Fatal("expected two-token burst")
	}
	if !limiter.check("bob", 0) {
		t.Fatal("caller buckets should be independent")
	}
	if !limiter.check("alice", 1_000) || limiter.check("alice", 1_000) {
		t.Fatal("expected one token refilled after one second")
	}
}

func TestTokenBucketCostAndSweep(t *testing.T) {
	limiter := newTokenBuckets(RateLimitConfig{
		Enabled: true, RefillPerMinute: 0, Burst: 10, IdleTTLMillis: 100,
	})
	if !limiter.checkCost("global", 0, 7) || limiter.checkCost("global", 0, 4) {
		t.Fatal("cost exceeded token balance")
	}
	limiter.sweep(100)
	if !limiter.checkCost("global", 100, 10) {
		t.Fatal("idle bucket wasn't evicted")
	}
	if limiter.checkCost("global", 100, 0) {
		t.Fatal("zero-cost requests must not create free bucket operations")
	}
}

func TestAbuseRejectionIsNeverLogged(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	adapter := &Adapter{
		abuse: AbuseProtectionConfig{LogRejections: true},
		now:   func() int64 { return 0 },
		requests: newTokenBuckets(RateLimitConfig{
			Enabled: true, Burst: 0,
		}),
	}
	if err := adapter.checkRequest("caller-pubkey-must-not-leak", "msg_post"); err == nil {
		t.Fatal("expected the rate limiter to reject the request")
	}
	if strings.Contains(output.String(), "caller-pubkey-must-not-leak") || output.Len() != 0 {
		t.Fatalf("rejection emitted a request log: %s", output.String())
	}
}
