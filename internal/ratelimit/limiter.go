package ratelimit

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"
)

// ErrNilClient is returned by RedisLimiter when invoked without an initialized Redis client.
var ErrNilClient = errors.New("ratelimit: redis client is nil")

// Limiter defines the unified context-aware rate-limiting and daily quota contract
// used across all planes and core services.
type Limiter interface {
	AllowRequest(ctx context.Context, keyID string, rpm int) (allowed bool, retryAfterSec int)
	AllowDailyWrite(ctx context.Context, keyID string, dailyCap int) bool
	AllowDailyWriteN(ctx context.Context, keyID string, count int, dailyCap int) bool
	AllowDailyMediaBytes(ctx context.Context, keyID string, bytes int64, dailyCap int64) bool
	AllowWindow(ctx context.Context, keyID string, limit int, window time.Duration) (allowed bool, retryAfterSec int)
}

// Backend is the error-returning rate-limiting contract implemented by distributed backends
// (such as Redis/Valkey) so FallbackLimiter can compose any primary Backend with any fallback Limiter.
type Backend interface {
	AllowRequest(ctx context.Context, keyID string, rpm int) (allowed bool, retryAfterSec int, err error)
	AllowDailyWrite(ctx context.Context, keyID string, dailyCap int) (allowed bool, err error)
	AllowDailyWriteN(ctx context.Context, keyID string, count int, dailyCap int) (allowed bool, err error)
	AllowDailyMediaBytes(ctx context.Context, keyID string, bytes int64, dailyCap int64) (allowed bool, err error)
	AllowWindow(ctx context.Context, keyID string, limit int, window time.Duration) (allowed bool, retryAfterSec int, err error)
}

// NormalizeIPKey canonicalizes an IP address string for rate-limit bucketing:
//   - trims whitespace, brackets, and optional port (host:port)
//   - strips IPv6 zone identifiers and unmaps IPv4-mapped IPv6 addresses (::ffff:a.b.c.d -> a.b.c.d)
//   - groups IPv6 addresses into their /64 prefix (e.g. 2001:db8:1:2::dead -> 2001:db8:1:2::/64)
//     so a single IPv6 host cannot forge thousands of distinct rate-limit keys
//   - returns non-IP inputs trimmed unchanged (and is idempotent on already-normalized /64 prefixes).
func NormalizeIPKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if normalized, ok := normalizeIPString(trimmed); ok {
		return normalized
	}
	return trimmed
}

func normalizeIPString(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	// Parse host:port strictly with netip.ParseAddrPort (zero-alloc, requires numeric port,
	// never misparses colon-delimited strings like "1.2.3.4:attacker" as IP 1.2.3.4).
	if ap, err := netip.ParseAddrPort(s); err == nil {
		addr := ap.Addr()
		if addr.Zone() != "" {
			addr = addr.WithZone("")
		}
		addr = addr.Unmap()
		var buf [64]byte
		if addr.Is6() {
			if pfx, pErr := addr.Prefix(64); pErr == nil {
				out := pfx.AppendTo(buf[:0])
				if string(out) == raw {
					return raw, true
				}
				return string(out), true
			}
		}
		out := addr.AppendTo(buf[:0])
		if string(out) == raw {
			return raw, true
		}
		return string(out), true
	}
	if s[0] == '[' && s[len(s)-1] == ']' {
		s = s[1 : len(s)-1]
	}
	var buf [64]byte
	if strings.IndexByte(s, '/') < 0 {
		if addr, err := netip.ParseAddr(s); err == nil {
			if addr.Zone() != "" {
				addr = addr.WithZone("")
			}
			addr = addr.Unmap()
			if addr.Is6() {
				if pfx, pErr := addr.Prefix(64); pErr == nil {
					out := pfx.AppendTo(buf[:0])
					if string(out) == raw {
						return raw, true
					}
					return string(out), true
				}
			}
			out := addr.AppendTo(buf[:0])
			if string(out) == raw {
				return raw, true
			}
			return string(out), true
		}
		return "", false
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		addr := pfx.Addr()
		if addr.Zone() != "" {
			addr = addr.WithZone("")
		}
		addr = addr.Unmap()
		bits := pfx.Bits()
		if pfx.Addr().Is4In6() && bits >= 96 {
			bits -= 96
		}
		if addr.Is6() && bits >= 64 {
			if p64, pErr := addr.Prefix(64); pErr == nil {
				out := p64.AppendTo(buf[:0])
				if string(out) == raw {
					return raw, true
				}
				return string(out), true
			}
		}
		if addr.Is4() && bits == 32 {
			out := addr.AppendTo(buf[:0])
			if string(out) == raw {
				return raw, true
			}
			return string(out), true
		}
	}
	return "", false
}

// NormalizeRateLimitKey normalizes any IP component embedded in known IP-bearing rate-limit
// key namespaces (ip:, auth:, pw_reset_ip:, pw_reset_confirm:, collab_token:ip:, public:, login_email:)
// so IPv6 hosts within the same /64 allocation share a single bucket across all limiter backends.
func NormalizeRateLimitKey(keyID string) string {
	switch {
	case strings.HasPrefix(keyID, "ip:"):
		rest := keyID[len("ip:"):]
		if norm, ok := normalizeIPString(rest); ok {
			if norm == rest {
				return keyID
			}
			return "ip:" + norm
		}
	case strings.HasPrefix(keyID, "pw_reset_ip:"):
		rest := keyID[len("pw_reset_ip:"):]
		if norm, ok := normalizeIPString(rest); ok {
			if norm == rest {
				return keyID
			}
			return "pw_reset_ip:" + norm
		}
	case strings.HasPrefix(keyID, "pw_reset_confirm:"):
		rest := keyID[len("pw_reset_confirm:"):]
		if norm, ok := normalizeIPString(rest); ok {
			if norm == rest {
				return keyID
			}
			return "pw_reset_confirm:" + norm
		}
	case strings.HasPrefix(keyID, "collab_token:ip:"):
		rest := keyID[len("collab_token:ip:"):]
		if norm, ok := normalizeIPString(rest); ok {
			if norm == rest {
				return keyID
			}
			return "collab_token:ip:" + norm
		}
	case strings.HasPrefix(keyID, "auth:"):
		rest := keyID[len("auth:"):]
		if norm, ok := normalizeIPString(rest); ok {
			if norm == rest {
				return keyID
			}
			return "auth:" + norm
		}
		if bucket, subject, hasSep := strings.Cut(rest, ":"); hasSep {
			if norm, ok := normalizeIPString(subject); ok {
				if norm == subject {
					return keyID
				}
				return "auth:" + bucket + ":" + norm
			}
		}
	case strings.HasPrefix(keyID, "public:"):
		rest := keyID[len("public:"):]
		if norm, ok := normalizeIPString(rest); ok {
			if norm == rest {
				return keyID
			}
			return "public:" + norm
		}
		if bucket, subject, hasSep := strings.Cut(rest, ":"); hasSep {
			if norm, ok := normalizeIPString(subject); ok {
				if norm == subject {
					return keyID
				}
				return "public:" + bucket + ":" + norm
			}
		}
	case strings.HasPrefix(keyID, "login_email:"):
		rest := keyID[len("login_email:"):]
		if orgID, afterOrg, ok1 := strings.Cut(rest, ":"); ok1 {
			if email, ipPart, ok2 := strings.Cut(afterOrg, ":"); ok2 && strings.ContainsRune(email, '@') {
				if norm, ok := normalizeIPString(ipPart); ok {
					if norm == ipPart {
						return keyID
					}
					return "login_email:" + orgID + ":" + email + ":" + norm
				}
			}
		}
	}
	return keyID
}
