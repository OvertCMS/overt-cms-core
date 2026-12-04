package config_test

import (
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/config"
)

func TestConfigSecurityValidation(t *testing.T) {
	validSecret := "0123456789abcdef0123456789abcdef"

	cases := []struct {
		name    string
		env     map[string]string
		wantSub string
	}{
		{
			name: "whitespace-only 32-space secret key rejected",
			env: map[string]string{
				"OVERTCMS_SECRET_KEY": strings.Repeat(" ", 40),
			},
			wantSub: "at least 32 bytes",
		},
		{
			name: "empty secret key rejected with postgres and auth required",
			env: map[string]string{
				"OVERTCMS_DB_DRIVER": "postgres",
				"OVERTCMS_DB_DSN":    "postgres://u:p@localhost:5432/cms",
			},
			wantSub: "secret key is required",
		},
		{
			name: "empty secret key rejected with redis and auth required",
			env: map[string]string{
				"OVERTCMS_REDIS_URL": "redis://localhost:6379/0",
			},
			wantSub: "secret key is required",
		},
		{
			name: "managed dashboard url rejects javascript scheme",
			env: map[string]string{
				"OVERTCMS_MANAGED_DASHBOARD_URL": "javascript:alert(1)",
			},
			wantSub: "invalid managed dashboard url",
		},
		{
			name: "webauthn rp origin rejects trailing slash",
			env: map[string]string{
				"OVERTCMS_WEBAUTHN_RP_ORIGIN": "https://cms.example.com/",
			},
			wantSub: "invalid webauthn rp origin",
		},
		{
			name: "webauthn rp origin rejects path and query",
			env: map[string]string{
				"OVERTCMS_WEBAUTHN_RP_ORIGIN": "https://cms.example.com/admin?x=1",
			},
			wantSub: "invalid webauthn rp origin",
		},
		{
			name: "webauthn rp origin rejects userinfo",
			env: map[string]string{
				"OVERTCMS_WEBAUTHN_RP_ORIGIN": "https://user:pass@cms.example.com",
			},
			wantSub: "invalid webauthn rp origin",
		},
		{
			name: "webauthn rp origin rejects non-loopback http when cookie-secure enabled",
			env: map[string]string{
				"OVERTCMS_COOKIE_SECURE":      "true",
				"OVERTCMS_WEBAUTHN_RP_ORIGIN": "http://cms.example.com",
			},
			wantSub: "https scheme required",
		},
		{
			name: "redis url rejects empty host",
			env: map[string]string{
				"OVERTCMS_SECRET_KEY": validSecret,
				"OVERTCMS_REDIS_URL":  "redis://:6379",
			},
			wantSub: "host must not be empty",
		},
		{
			name: "redis url rejects non-numeric db index",
			env: map[string]string{
				"OVERTCMS_SECRET_KEY": validSecret,
				"OVERTCMS_REDIS_URL":  "redis://localhost:6379/notadb",
			},
			wantSub: "invalid db index",
		},
		{
			name: "redis url rejects negative db index",
			env: map[string]string{
				"OVERTCMS_SECRET_KEY": validSecret,
				"OVERTCMS_REDIS_URL":  "redis://localhost:6379/-1",
			},
			wantSub: "invalid db index",
		},
		{
			name: "media cdn url template rejects protocol-relative prefix",
			env: map[string]string{
				"OVERTCMS_MEDIA_CDN_URL_TEMPLATE": "//evil.example.com/{key}",
			},
			wantSub: "protocol-relative",
		},
		{
			name: "wildcard vs 0.0.0.0 bind collision detected",
			env: map[string]string{
				"OVERTCMS_DELIVERY_BIND": ":8081",
				"OVERTCMS_AGENT_BIND":    "0.0.0.0:8081",
			},
			wantSub: "duplicate bind address",
		},
		{
			name: "wildcard vs [::] bind collision detected",
			env: map[string]string{
				"OVERTCMS_DELIVERY_BIND": ":8081",
				"OVERTCMS_AGENT_BIND":    "[::]:8081",
			},
			wantSub: "duplicate bind address",
		},
		{
			name: "wildcard vs 127.0.0.1 bind collision detected",
			env: map[string]string{
				"OVERTCMS_DELIVERY_BIND": ":8081",
				"OVERTCMS_AGENT_BIND":    "127.0.0.1:8081",
			},
			wantSub: "duplicate bind address",
		},
		{
			name: "canonical IPv6 loopback collision detected",
			env: map[string]string{
				"OVERTCMS_DELIVERY_BIND": "[0:0:0:0:0:0:0:1]:8081",
				"OVERTCMS_AGENT_BIND":    "[::1]:8081",
			},
			wantSub: "duplicate bind address",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.Load(nil, envMap(tc.env))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %q", tc.wantSub, err.Error())
			}
		})
	}

	t.Run("disabled plane bind does not collide with active combined bind and IsSplitMode respects Planes", func(t *testing.T) {
		cfg, err := config.Load(nil, envMap(map[string]string{
			"OVERTCMS_PLANES":        "admin",
			"OVERTCMS_BIND":          ":8080",
			"OVERTCMS_DELIVERY_BIND": ":8080", // delivery is disabled
		}))
		if err != nil {
			t.Fatalf("expected disabled plane bind not to collide with active combined bind, got %v", err)
		}
		if cfg.IsSplitMode() {
			t.Fatal("expected IsSplitMode() == false when only disabled plane has a dedicated bind")
		}
	})

	t.Run("valid managed dashboard url, relative media cdn template, and postgres with auth=false", func(t *testing.T) {
		cfg, err := config.Load(nil, envMap(map[string]string{
			"OVERTCMS_DB_DRIVER":              "postgres",
			"OVERTCMS_DB_DSN":                 "postgres://u:p@localhost:5432/cms",
			"OVERTCMS_AUTH_REQUIRED":          "false",
			"OVERTCMS_MANAGED_DASHBOARD_URL":  "https://cloud.overtcms.com/projects/1",
			"OVERTCMS_MEDIA_CDN_URL_TEMPLATE": "/cdn/{key}",
		}))
		if err != nil {
			t.Fatalf("expected valid config, got %v", err)
		}
		if cfg.ManagedDashboardURL != "https://cloud.overtcms.com/projects/1" {
			t.Fatalf("unexpected ManagedDashboardURL: %q", cfg.ManagedDashboardURL)
		}
	})

	t.Run("LoadWithLookup allows explicitly clearing default trusted proxy CIDRs via empty env", func(t *testing.T) {
		env := map[string]string{
			"OVERTCMS_TRUSTED_PROXY_CIDRS": "",
		}
		cfg, err := config.LoadWithLookup(nil, func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		})
		if err != nil {
			t.Fatalf("LoadWithLookup: %v", err)
		}
		if len(cfg.TrustedProxyCIDRs) != 0 {
			t.Fatalf("expected explicitly empty OVERTCMS_TRUSTED_PROXY_CIDRS to clear defaults, got %v", cfg.TrustedProxyCIDRs)
		}
	})
}

func TestProductionKnobsValidation(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		args    []string
		wantSub string
	}{
		{
			name: "short previous secret key rejected",
			env: map[string]string{
				"OVERTCMS_PREVIOUS_SECRET_KEY": "too-short-secret",
			},
			wantSub: "previous secret key must be at least 32 bytes",
		},
		{
			name: "whitespace-only 40-space previous secret key rejected",
			env: map[string]string{
				"OVERTCMS_PREVIOUS_SECRET_KEY": strings.Repeat(" ", 40),
			},
			wantSub: "previous secret key must be at least 32 bytes",
		},
		{
			name:    "whitespace-only previous secret key rejected via flag",
			args:    []string{"--previous-secret-key=" + strings.Repeat(" ", 40)},
			wantSub: "previous secret key must be at least 32 bytes",
		},
		{
			name: "negative db max conns via env rejected",
			env: map[string]string{
				"OVERTCMS_DB_MAX_CONNS": "-1",
			},
			wantSub: "invalid db max conns",
		},
		{
			name:    "negative db max conns via flag rejected",
			args:    []string{"--db-max-conns=-5"},
			wantSub: "invalid db max conns",
		},
		{
			name: "negative db min conns via env rejected",
			env: map[string]string{
				"OVERTCMS_DB_MIN_CONNS": "-1",
			},
			wantSub: "invalid db min conns",
		},
		{
			name:    "negative db min conns via flag rejected",
			args:    []string{"--db-min-conns=-2"},
			wantSub: "invalid db min conns",
		},
		{
			name: "db min conns exceeding db max conns rejected",
			env: map[string]string{
				"OVERTCMS_DB_MAX_CONNS": "5",
				"OVERTCMS_DB_MIN_CONNS": "6",
			},
			wantSub: "must not exceed db max conns",
		},
		{
			name: "negative db max conn lifetime rejected",
			env: map[string]string{
				"OVERTCMS_DB_MAX_CONN_LIFETIME": "-1m",
			},
			wantSub: "invalid db max conn lifetime",
		},
		{
			name: "negative shutdown pre-drain delay rejected",
			env: map[string]string{
				"OVERTCMS_SHUTDOWN_PRE_DRAIN_DELAY": "-500ms",
			},
			wantSub: "invalid shutdown pre-drain delay",
		},
		{
			name: "invalid metrics bind syntax rejected",
			env: map[string]string{
				"OVERTCMS_METRICS_BIND": "not-a-host-port",
			},
			wantSub: "invalid metrics bind address",
		},
		{
			name: "invalid metrics bind port out of range rejected",
			env: map[string]string{
				"OVERTCMS_METRICS_BIND": "127.0.0.1:70000",
			},
			wantSub: "invalid metrics bind address",
		},
		{
			name: "metrics bind colliding with active combined bind rejected",
			env: map[string]string{
				"OVERTCMS_BIND":         ":8080",
				"OVERTCMS_METRICS_BIND": ":8080",
			},
			wantSub: "duplicate bind address",
		},
		{
			name: "metrics bind colliding with active combined wildcard bind via loopback rejected",
			env: map[string]string{
				"OVERTCMS_BIND":         ":8080",
				"OVERTCMS_METRICS_BIND": "127.0.0.1:8080",
			},
			wantSub: "duplicate bind address",
		},
		{
			name: "metrics bind colliding with enabled delivery plane bind rejected",
			env: map[string]string{
				"OVERTCMS_DELIVERY_BIND": "127.0.0.1:8081",
				"OVERTCMS_METRICS_BIND":  "127.0.0.1:8081",
			},
			wantSub: "duplicate bind address",
		},
		{
			name: "metrics bind colliding with enabled agent plane bind rejected",
			env: map[string]string{
				"OVERTCMS_AGENT_BIND":   ":8082",
				"OVERTCMS_METRICS_BIND": "0.0.0.0:8082",
			},
			wantSub: "duplicate bind address",
		},
		{
			name: "metrics bind colliding with enabled admin plane bind rejected",
			env: map[string]string{
				"OVERTCMS_ADMIN_BIND":   "[::1]:8083",
				"OVERTCMS_METRICS_BIND": "[0:0:0:0:0:0:0:1]:8083",
			},
			wantSub: "duplicate bind address",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.Load(tc.args, envMap(tc.env))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %q", tc.wantSub, err.Error())
			}
		})
	}

	t.Run("metrics bind does not collide with inactive combined bind in full split mode", func(t *testing.T) {
		cfg, err := config.Load(nil, envMap(map[string]string{
			"OVERTCMS_BIND":          ":8080",
			"OVERTCMS_DELIVERY_BIND": ":8081",
			"OVERTCMS_AGENT_BIND":    ":8082",
			"OVERTCMS_ADMIN_BIND":    ":8083",
			"OVERTCMS_METRICS_BIND":  ":8080",
		}))
		if err != nil {
			t.Fatalf("expected metrics bind not to collide with unused combined bind, got %v", err)
		}
		if cfg.MetricsBind != ":8080" {
			t.Fatalf("unexpected MetricsBind: %q", cfg.MetricsBind)
		}
	})

	t.Run("metrics bind does not collide with disabled plane bind", func(t *testing.T) {
		cfg, err := config.Load(nil, envMap(map[string]string{
			"OVERTCMS_PLANES":        "admin",
			"OVERTCMS_BIND":          ":8080",
			"OVERTCMS_DELIVERY_BIND": ":9090", // delivery is disabled
			"OVERTCMS_METRICS_BIND":  ":9090",
		}))
		if err != nil {
			t.Fatalf("expected metrics bind not to collide with disabled plane bind, got %v", err)
		}
		if cfg.MetricsBind != ":9090" {
			t.Fatalf("unexpected MetricsBind: %q", cfg.MetricsBind)
		}
	})

	t.Run("ephemeral metrics bind allowed alongside ephemeral combined bind", func(t *testing.T) {
		cfg, err := config.Load(nil, envMap(map[string]string{
			"OVERTCMS_BIND":         "127.0.0.1:0",
			"OVERTCMS_METRICS_BIND": "127.0.0.1:0",
		}))
		if err != nil {
			t.Fatalf("expected ephemeral metrics bind to be valid, got %v", err)
		}
		if cfg.MetricsBind != "127.0.0.1:0" {
			t.Fatalf("unexpected MetricsBind: %q", cfg.MetricsBind)
		}
	})
}
