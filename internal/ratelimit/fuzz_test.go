package ratelimit

import (
	"testing"
)

func FuzzNormalizeRateLimitKey(f *testing.F) {
	seeds := []string{
		"ip:203.0.113.5",
		"ip:2001:db8:1:2::dead",
		"ip:[2001:db8:1:2::beef]:443",
		"ip:::ffff:192.0.2.10",
		"ip:fe80::1%eth0",
		"ip:2001:db8:1:2::/64",
		"auth:login:2001:db8:cafe:1::1",
		"public:delivery:198.51.100.7",
		"login_email:org1:user@example.com:2001:db8:1:2::99",
		"mfa_user:usr_123",
		"",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, key string) {
		if len(key) > 1024 {
			return
		}
		once := NormalizeRateLimitKey(key)
		twice := NormalizeRateLimitKey(once)
		if once != twice {
			t.Fatalf("NormalizeRateLimitKey is not idempotent: input=%q once=%q twice=%q", key, once, twice)
		}

		ipOnce := NormalizeIPKey(key)
		ipTwice := NormalizeIPKey(ipOnce)
		if ipOnce != ipTwice {
			t.Fatalf("NormalizeIPKey is not idempotent: input=%q once=%q twice=%q", key, ipOnce, ipTwice)
		}
	})
}
