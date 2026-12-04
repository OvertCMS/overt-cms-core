package ratelimit

import (
	"context"
	"testing"
	"time"
)

func BenchmarkNormalizeRateLimitKey_IPv4(b *testing.B) {
	b.ReportAllocs()
	var out string
	for b.Loop() {
		out = NormalizeRateLimitKey("ip:203.0.113.42")
	}
	_ = out
}

func BenchmarkNormalizeRateLimitKey_IPv6(b *testing.B) {
	b.ReportAllocs()
	var out string
	for b.Loop() {
		out = NormalizeRateLimitKey("auth:login:2001:db8:cafe:1::dead:beef")
	}
	_ = out
}

func BenchmarkNormalizeRateLimitKey_IPv6CanonicalPrefix(b *testing.B) {
	b.ReportAllocs()
	var out string
	for b.Loop() {
		out = NormalizeRateLimitKey("ip:2001:db8:cafe:1::/64")
	}
	_ = out
}

func BenchmarkNormalizeRateLimitKey_NonIP(b *testing.B) {
	b.ReportAllocs()
	var out string
	for b.Loop() {
		out = NormalizeRateLimitKey("key_01JXYZABCDEF123456")
	}
	_ = out
}

func BenchmarkMemoryLimiter_AllowRequest_IPv4(b *testing.B) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	lim := NewMemoryLimiterWithClock(func() time.Time { return now })
	ctx := context.Background()

	b.ReportAllocs()
	for b.Loop() {
		lim.AllowRequest(ctx, "ip:203.0.113.42", 1000000)
	}
}

func BenchmarkMemoryLimiter_AllowWindow_PublicIPv6(b *testing.B) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	lim := NewMemoryLimiterWithClock(func() time.Time { return now })
	ctx := context.Background()

	b.ReportAllocs()
	for b.Loop() {
		lim.AllowWindow(ctx, "public:delivery:2001:db8:cafe:1::1", 1000000, time.Minute)
	}
}
