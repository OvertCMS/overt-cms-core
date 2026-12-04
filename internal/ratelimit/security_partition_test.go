package ratelimit_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/ratelimit"
)

func TestSecurityPartitionSurvivesPublicLRUFloodAndColonEmailCollisionBlocked(t *testing.T) {
	lim := ratelimit.NewMemoryLimiter()
	ctx := context.Background()

	// 1. Colon-bearing email MUST NOT parse as another victim's IP key!
	victimKey := ratelimit.NormalizeRateLimitKey("login_email:org1:victim@example.com:203.0.113.10")
	spoofKey := ratelimit.NormalizeRateLimitKey("login_email:org1:victim@example.com:203.0.113.10:198.51.100.77")
	if spoofKey == victimKey {
		t.Fatalf("colon email collision detected: spoof=%q == victim=%q", spoofKey, victimKey)
	}

	// 2. Exhaust login_user and pw_reset_user security keys, then flood public LRU with 50,000 keys.
	for i := 0; i < 5; i++ {
		if ok, _ := lim.AllowWindow(ctx, "pw_reset_user:victim-id", 5, 15*time.Minute); !ok {
			t.Fatalf("expected pw_reset_user attempt %d allowed", i+1)
		}
		if ok, _ := lim.AllowWindow(ctx, "login_user:victim-id", 5, 5*time.Minute); !ok {
			t.Fatalf("expected login_user attempt %d allowed", i+1)
		}
	}
	if ok, _ := lim.AllowWindow(ctx, "pw_reset_user:victim-id", 5, 15*time.Minute); ok {
		t.Fatal("expected pw_reset_user 6th attempt denied")
	}
	if ok, _ := lim.AllowWindow(ctx, "login_user:victim-id", 5, 5*time.Minute); ok {
		t.Fatal("expected login_user 6th attempt denied")
	}

	// Flood public LRU partition with 40,000 distinct attacker keys (exceeding MaxTrackedPublicKeys).
	for i := 0; i < 40000; i++ {
		lim.AllowWindow(ctx, fmt.Sprintf("public:2001:db8:%x::1", i), 100, time.Minute)
	}

	// Victim's login_user and pw_reset_user counters MUST still be denied (never evicted by public flood!).
	if ok, _ := lim.AllowWindow(ctx, "pw_reset_user:victim-id", 5, 15*time.Minute); ok {
		t.Fatal("pw_reset_user counter was evicted by public LRU flood!")
	}
	if ok, _ := lim.AllowWindow(ctx, "login_user:victim-id", 5, 5*time.Minute); ok {
		t.Fatal("login_user counter was evicted by public LRU flood!")
	}
}
