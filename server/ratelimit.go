package server

import (
	"sync"
	"time"
)

type RateLimitConfig struct {
	Enabled         bool
	RefillPerMinute float64
	Burst           float64
	IdleTTLMillis   int64
}

type KeyPackageQuotaConfig struct {
	MaxPerIdentity           int
	MaxLastResortPerIdentity int
}

type AbuseProtectionConfig struct {
	RateLimit       RateLimitConfig
	InboundByteRate RateLimitConfig
	KeyPackageQuota KeyPackageQuotaConfig
	// Retained for config compatibility. Request-level rejections are never
	// logged, regardless of this value, to avoid exposing caller activity.
	LogRejections bool
}

func DefaultAbuseProtectionConfig() AbuseProtectionConfig {
	return AbuseProtectionConfig{
		RateLimit: RateLimitConfig{
			Enabled: true, RefillPerMinute: 500, Burst: 160, IdleTTLMillis: 3_600_000,
		},
		InboundByteRate: RateLimitConfig{
			Enabled: true, RefillPerMinute: 32 * 1024 * 1024, Burst: 8 * 1024 * 1024,
		},
		KeyPackageQuota: KeyPackageQuotaConfig{
			MaxPerIdentity: 50, MaxLastResortPerIdentity: 1,
		},
		LogRejections: false,
	}
}

type bucket struct {
	tokens     float64
	lastRefill int64
	lastSeen   int64
}

type tokenBuckets struct {
	mu              sync.Mutex
	values          map[string]bucket
	enabled         bool
	burst           float64
	refillPerMinute float64
	idleTTLMillis   int64
}

func newTokenBuckets(config RateLimitConfig) *tokenBuckets {
	burst := config.Burst
	if burst < 0 {
		burst = 0
	}
	refill := config.RefillPerMinute
	if refill < 0 {
		refill = 0
	}
	return &tokenBuckets{
		values: make(map[string]bucket), enabled: config.Enabled, burst: burst,
		refillPerMinute: refill, idleTTLMillis: config.IdleTTLMillis,
	}
}

func (l *tokenBuckets) check(key string, now int64) bool {
	return l.checkCost(key, now, 1)
}

func (l *tokenBuckets) checkCost(key string, now int64, cost float64) bool {
	if !l.enabled {
		return true
	}
	if cost <= 0 || cost > l.burst {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.values[key]
	if !ok {
		l.values[key] = bucket{tokens: l.burst - cost, lastRefill: now, lastSeen: now}
		return true
	}
	elapsed := now - b.lastRefill
	if elapsed < 0 {
		elapsed = 0
	}
	available := b.tokens + float64(elapsed)*l.refillPerMinute/60_000
	if available > l.burst {
		available = l.burst
	}
	b.lastRefill, b.lastSeen = now, now
	if available < cost {
		b.tokens = available
		l.values[key] = b
		return false
	}
	b.tokens = available - cost
	l.values[key] = b
	return true
}

func (l *tokenBuckets) sweep(now int64) {
	if l.idleTTLMillis <= 0 {
		return
	}
	l.mu.Lock()
	for key, b := range l.values {
		if now-b.lastSeen >= l.idleTTLMillis {
			delete(l.values, key)
		}
	}
	l.mu.Unlock()
}

func sweepInterval(ttl int64) time.Duration {
	if ttl > 60_000 {
		ttl = 60_000
	}
	if ttl <= 0 {
		ttl = 60_000
	}
	return time.Duration(ttl) * time.Millisecond
}
