package config_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string {
		return m[k]
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := config.Load(nil, envMap(nil))
	if err != nil {
		t.Fatalf("expected default config to be valid, got %v", err)
	}
	if cfg.DBDriver != config.DriverSQLite {
		t.Fatalf("expected driver sqlite, got %q", cfg.DBDriver)
	}
	if cfg.DBDSN != config.DefaultSQLiteDSN {
		t.Fatalf("expected default dsn %q, got %q", config.DefaultSQLiteDSN, cfg.DBDSN)
	}
	if cfg.Bind != ":8080" {
		t.Fatalf("expected default bind :8080, got %q", cfg.Bind)
	}
	if len(cfg.Planes) != 4 {
		t.Fatalf("expected 4 default planes, got %v", cfg.Planes)
	}
	if cfg.DefaultSiteTimezone != "UTC" {
		t.Fatalf("expected default timezone UTC, got %q", cfg.DefaultSiteTimezone)
	}
	if cfg.MediaDriver != config.MediaDriverLocal {
		t.Fatalf("expected default media driver local, got %q", cfg.MediaDriver)
	}
	if cfg.MediaLocalDir != config.DefaultMediaLocalDir {
		t.Fatalf("expected default media local dir %q, got %q", config.DefaultMediaLocalDir, cfg.MediaLocalDir)
	}
	if cfg.MediaMaxDirectBytes != config.DefaultMediaMaxDirectBytes {
		t.Fatalf("expected default max direct bytes %d, got %d", config.DefaultMediaMaxDirectBytes, cfg.MediaMaxDirectBytes)
	}
	if cfg.MediaMaxPresignedBytes != config.DefaultMediaMaxPresignedBytes {
		t.Fatalf("expected default max presigned bytes %d, got %d", config.DefaultMediaMaxPresignedBytes, cfg.MediaMaxPresignedBytes)
	}
	if cfg.PreviousSecretKey != "" {
		t.Fatalf("expected empty default PreviousSecretKey, got %q", cfg.PreviousSecretKey)
	}
	if cfg.DBMaxConns != 20 {
		t.Fatalf("expected default DBMaxConns 20, got %d", cfg.DBMaxConns)
	}
	if cfg.DBMinConns != 2 {
		t.Fatalf("expected default DBMinConns 2, got %d", cfg.DBMinConns)
	}
	if cfg.DBMaxConnLifetime != 30*time.Minute {
		t.Fatalf("expected default DBMaxConnLifetime 30m, got %v", cfg.DBMaxConnLifetime)
	}
	if cfg.DBMigrationTimeout != 5*time.Minute {
		t.Fatalf("expected default DBMigrationTimeout 5m, got %v", cfg.DBMigrationTimeout)
	}
	if cfg.OIDCAutoProvision {
		t.Fatal("expected default OIDCAutoProvision false")
	}
	if len(cfg.OIDCAllowedDomains) != 0 {
		t.Fatalf("expected empty default OIDCAllowedDomains, got %v", cfg.OIDCAllowedDomains)
	}
	if cfg.ShutdownPreDrainDelay != 0 {
		t.Fatalf("expected default ShutdownPreDrainDelay 0, got %v", cfg.ShutdownPreDrainDelay)
	}
	if cfg.MetricsBind != "" {
		t.Fatalf("expected empty default MetricsBind, got %q", cfg.MetricsBind)
	}
}

func TestLoadEnvAndFlagPrecedence(t *testing.T) {
	env := envMap(map[string]string{
		"OVERTCMS_DB_DRIVER":             "postgres",
		"OVERTCMS_DB_DSN":                "postgres://user:pass@localhost:5432/cms",
		"OVERTCMS_SECRET_KEY":            "0123456789abcdef0123456789abcdef",
		"OVERTCMS_PLANES":                "delivery,agent",
		"OVERTCMS_BIND":                  ":9000",
		"OVERTCMS_LOG_LEVEL":             "debug",
		"OVERTCMS_LOG_FORMAT":            "text",
		"OVERTCMS_DEFAULT_SITE_NAME":     "Acme News",
		"OVERTCMS_DEFAULT_SITE_SLUG":     "acme-news",
		"OVERTCMS_DEFAULT_SITE_BASE_URL": "https://acme.example.com",
		"OVERTCMS_DEFAULT_SITE_TIMEZONE": "America/New_York",
	})

	cfg, err := config.Load([]string{"--planes=delivery", "--log-level=warn"}, env)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.DBDriver != "postgres" {
		t.Fatalf("expected postgres, got %q", cfg.DBDriver)
	}
	if len(cfg.Planes) != 1 || cfg.Planes[0] != "delivery" {
		t.Fatalf("expected flag to override planes to [delivery], got %v", cfg.Planes)
	}
	if cfg.LogLevel != "warn" {
		t.Fatalf("expected flag to override log level to warn, got %q", cfg.LogLevel)
	}
	if cfg.LogFormat != "text" {
		t.Fatalf("expected env log format text, got %q", cfg.LogFormat)
	}
	if cfg.DefaultSiteSlug != "acme-news" {
		t.Fatalf("expected default site slug acme-news, got %q", cfg.DefaultSiteSlug)
	}
}

func TestValidationRejections(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		args    []string
		wantSub string
	}{
		{
			name:    "invalid db driver",
			env:     map[string]string{"OVERTCMS_DB_DRIVER": "mysql"},
			wantSub: "invalid db driver",
		},
		{
			name:    "postgres without dsn",
			env:     map[string]string{"OVERTCMS_DB_DRIVER": "postgres"},
			wantSub: "db dsn must not be empty",
		},
		{
			name:    "invalid plane name",
			env:     map[string]string{"OVERTCMS_PLANES": "delivery,bogus"},
			wantSub: "invalid plane",
		},
		{
			name:    "empty plane entry",
			env:     map[string]string{"OVERTCMS_PLANES": "delivery,"},
			wantSub: "empty entry",
		},
		{
			name:    "invalid timezone",
			env:     map[string]string{"OVERTCMS_DEFAULT_SITE_TIMEZONE": "Mars/Olympus_Mons"},
			wantSub: "invalid default site timezone",
		},
		{
			name:    "invalid base url scheme",
			env:     map[string]string{"OVERTCMS_DEFAULT_SITE_BASE_URL": "ftp://example.com"},
			wantSub: "invalid default site base url",
		},
		{
			name:    "invalid log level",
			env:     map[string]string{"OVERTCMS_LOG_LEVEL": "trace"},
			wantSub: "invalid log level",
		},
		{
			name:    "invalid log format",
			env:     map[string]string{"OVERTCMS_LOG_FORMAT": "xml"},
			wantSub: "invalid log format",
		},
		{
			name: "duplicate separate binds",
			env: map[string]string{
				"OVERTCMS_DELIVERY_BIND": ":8081",
				"OVERTCMS_AGENT_BIND":    ":8081",
			},
			wantSub: "duplicate bind address",
		},
		{
			name: "separate bind duplicates combined bind",
			env: map[string]string{
				"OVERTCMS_BIND":          ":8080",
				"OVERTCMS_DELIVERY_BIND": ":8080",
			},
			wantSub: "duplicate bind address",
		},
		{
			name: "invalid bind syntax",
			env: map[string]string{
				"OVERTCMS_ADMIN_BIND": "not-a-host-port",
			},
			wantSub: "invalid admin bind address",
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
}

func TestEphemeralSplitBindsAllowed(t *testing.T) {
	cfg, err := config.Load(nil, envMap(map[string]string{
		"OVERTCMS_DELIVERY_BIND": "127.0.0.1:0",
		"OVERTCMS_AGENT_BIND":    "127.0.0.1:0",
		"OVERTCMS_ADMIN_BIND":    "127.0.0.1:0",
	}))
	if err != nil {
		t.Fatalf("expected ephemeral :0 split binds to be valid, got %v", err)
	}
	if !cfg.IsSplitMode() {
		t.Fatal("expected IsSplitMode() to be true")
	}
}

func TestMediaConfigS3AndValidation(t *testing.T) {
	cfg, err := config.Load(nil, envMap(map[string]string{
		"OVERTCMS_MEDIA_DRIVER":              "s3",
		"OVERTCMS_MEDIA_MAX_DIRECT_BYTES":    "10485760",
		"OVERTCMS_MEDIA_MAX_PRESIGNED_BYTES": "104857600",
		"OVERTCMS_MEDIA_CDN_URL_TEMPLATE":    "https://cdn.example.com/{key}",
		"OVERTCMS_S3_ENDPOINT":               "https://r2.example.com",
		"OVERTCMS_S3_REGION":                 "auto",
		"OVERTCMS_S3_BUCKET":                 "media-prod",
		"OVERTCMS_S3_ACCESS_KEY_ID":          "AKIAEXAMPLE",
		"OVERTCMS_S3_SECRET_ACCESS_KEY":      "SECRETEXAMPLE",
		"OVERTCMS_S3_FORCE_PATH_STYLE":       "true",
	}))
	if err != nil {
		t.Fatalf("expected valid s3 config, got %v", err)
	}
	if cfg.MediaDriver != config.MediaDriverS3 || !cfg.S3ForcePathStyle || cfg.S3Bucket != "media-prod" || cfg.MediaCDNURLTemplate != "https://cdn.example.com/{key}" {
		t.Fatalf("unexpected s3 config: %+v", cfg)
	}

	// Invalid media driver
	if _, err := config.Load(nil, envMap(map[string]string{"OVERTCMS_MEDIA_DRIVER": "gcs"})); err == nil || !strings.Contains(err.Error(), "invalid media driver") {
		t.Fatalf("expected invalid media driver error, got %v", err)
	}
	// S3 without bucket
	if _, err := config.Load(nil, envMap(map[string]string{"OVERTCMS_MEDIA_DRIVER": "s3"})); err == nil || !strings.Contains(err.Error(), "s3 bucket") {
		t.Fatalf("expected s3 bucket error, got %v", err)
	}
}

func TestAuthConfigDefaultsAndValidation(t *testing.T) {
	def, err := config.Load(nil, envMap(nil))
	if err != nil {
		t.Fatalf("default config error: %v", err)
	}
	if !def.AuthRequired {
		t.Fatal("expected AuthRequired default true")
	}
	if def.DeliveryRequireAPIKey {
		t.Fatal("expected DeliveryRequireAPIKey default false")
	}
	if def.AccessTokenTTL != config.DefaultAccessTokenTTL || def.RefreshTokenTTL != config.DefaultRefreshTokenTTL || def.StepUpMFATTL != config.DefaultStepUpMFATTL {
		t.Fatalf("unexpected default token TTLs: %+v", def)
	}
	if !def.CookieSecure || def.WebAuthnRPID != "localhost" || def.WebAuthnRPOrigin != "http://localhost:8080" {
		t.Fatalf("unexpected default cookie/webauthn config: %+v", def)
	}

	custom, err := config.Load(nil, envMap(map[string]string{
		"OVERTCMS_SECRET_KEY":               "0123456789abcdef0123456789abcdef",
		"OVERTCMS_AUTH_REQUIRED":            "false",
		"OVERTCMS_DELIVERY_REQUIRE_API_KEY": "true",
		"OVERTCMS_ACCESS_TOKEN_TTL":         "10m",
		"OVERTCMS_REFRESH_TOKEN_TTL":        "168h",
		"OVERTCMS_STEP_UP_MFA_TTL":          "5m",
		"OVERTCMS_COOKIE_SECURE":            "false",
		"OVERTCMS_WEBAUTHN_RP_ID":           "cms.example.com",
		"OVERTCMS_WEBAUTHN_RP_ORIGIN":       "https://cms.example.com",
		"OVERTCMS_OIDC_ISSUER":              "https://idp.example.com",
		"OVERTCMS_OIDC_CLIENT_ID":           "overtcms-web",
		"OVERTCMS_OIDC_CLIENT_SECRET":       "super-secret",
		"OVERTCMS_OIDC_REDIRECT_URL":        "https://cms.example.com/admin-api/v1/auth/oidc/callback",
	}))
	if err != nil {
		t.Fatalf("expected valid custom auth config, got %v", err)
	}
	if custom.AuthRequired || !custom.DeliveryRequireAPIKey || custom.CookieSecure || custom.OIDCClientID != "overtcms-web" {
		t.Fatalf("unexpected custom auth config: %+v", custom)
	}

	if _, err := config.Load(nil, envMap(map[string]string{"OVERTCMS_SETUP_TOKEN": "too-short"})); err == nil {
		t.Fatal("expected short setup token to be rejected")
	}
	flagCfg, err := config.Load([]string{"--setup-token=cli-operator-setup-token-0123456789"}, envMap(nil))
	if err != nil {
		t.Fatalf("expected valid --setup-token flag, got %v", err)
	}
	if flagCfg.SetupToken != "cli-operator-setup-token-0123456789" {
		t.Fatalf("unexpected SetupToken from flag: %q", flagCfg.SetupToken)
	}
	if _, err := config.Load([]string{"--setup-token=too-short"}, envMap(nil)); err == nil {
		t.Fatal("expected short --setup-token flag to be rejected")
	}
	// Short secret key rejected
	if _, err := config.Load(nil, envMap(map[string]string{"OVERTCMS_SECRET_KEY": "too-short"})); err == nil || !strings.Contains(err.Error(), "at least 32 bytes") {
		t.Fatalf("expected short secret key error, got %v", err)
	}
	// OIDC issuer without client ID rejected
	if _, err := config.Load(nil, envMap(map[string]string{"OVERTCMS_OIDC_ISSUER": "https://idp.example.com"})); err == nil || !strings.Contains(err.Error(), "oidc client id") {
		t.Fatalf("expected oidc client id error, got %v", err)
	}
}

func TestRedisCDNWorkerConfig(t *testing.T) {
	def, err := config.Load(nil, envMap(nil))
	if err != nil {
		t.Fatalf("default config error: %v", err)
	}
	if def.RedisURL != "" || def.CDNPurgeWebhookURL != "" || def.CDNPurgeSecret != "" {
		t.Fatalf("expected empty default redis/cdn fields, got %+v", def)
	}
	if def.WorkerPollInterval != config.DefaultWorkerPollInterval {
		t.Fatalf("expected default worker poll interval %v, got %v", config.DefaultWorkerPollInterval, def.WorkerPollInterval)
	}
	if def.WebhookAllowPrivateIPs {
		t.Fatal("expected WebhookAllowPrivateIPs default false")
	}

	custom, err := config.Load([]string{"--worker-poll-interval=2s", "--webhook-allow-private-ips=true"}, envMap(map[string]string{
		"OVERTCMS_SECRET_KEY":            "0123456789abcdef0123456789abcdef",
		"OVERTCMS_REDIS_URL":             "redis://:secret@127.0.0.1:6379/2",
		"OVERTCMS_CDN_PURGE_WEBHOOK_URL": "https://cdn.example.com/purge",
		"OVERTCMS_CDN_PURGE_SECRET":      "cdn-secret-123",
		"OVERTCMS_WORKER_POLL_INTERVAL":  "10s",
	}))
	if err != nil {
		t.Fatalf("expected valid worker config, got %v", err)
	}
	if custom.RedisURL != "redis://:secret@127.0.0.1:6379/2" {
		t.Fatalf("unexpected RedisURL: %q", custom.RedisURL)
	}
	if custom.CDNPurgeWebhookURL != "https://cdn.example.com/purge" || custom.CDNPurgeSecret != "cdn-secret-123" {
		t.Fatalf("unexpected CDN purge config: %+v", custom)
	}
	if custom.WorkerPollInterval != 2*time.Second {
		t.Fatalf("expected flag override 2s, got %v", custom.WorkerPollInterval)
	}
	if !custom.WebhookAllowPrivateIPs {
		t.Fatal("expected WebhookAllowPrivateIPs true from flag")
	}

	if _, err := config.Load(nil, envMap(map[string]string{"OVERTCMS_REDIS_URL": "http://localhost:6379"})); err == nil || !strings.Contains(err.Error(), "invalid redis url") {
		t.Fatalf("expected invalid redis url error, got %v", err)
	}
	if _, err := config.Load(nil, envMap(map[string]string{"OVERTCMS_CDN_PURGE_WEBHOOK_URL": "ftp://cdn.example.com"})); err == nil || !strings.Contains(err.Error(), "invalid cdn purge webhook url") {
		t.Fatalf("expected invalid cdn purge webhook url error, got %v", err)
	}
	if _, err := config.Load(nil, envMap(map[string]string{"OVERTCMS_WORKER_POLL_INTERVAL": "-1s"})); err == nil || !strings.Contains(err.Error(), "worker poll interval must be positive") {
		t.Fatalf("expected positive worker poll interval error, got %v", err)
	}
}

func TestSMTPAndAdminBaseURLConfig(t *testing.T) {
	// Default: SMTP is completely optional and produces zero errors
	def, err := config.Load(nil, envMap(nil))
	if err != nil {
		t.Fatalf("default config error: %v", err)
	}
	if def.SMTPHost != "" || def.SMTPPort != config.DefaultSMTPPort || def.SMTPTLSMode != config.SMTPTLSModeAuto || def.AdminBaseURL != "" {
		t.Fatalf("unexpected default smtp config: %+v", def)
	}

	// Valid SMTP + AdminBaseURL via env and CLI flag override
	custom, err := config.Load([]string{"--smtp-port=2525", "--smtp-tls-mode=none"}, envMap(map[string]string{
		"OVERTCMS_SMTP_HOST":      "smtp.example.com",
		"OVERTCMS_SMTP_PORT":      "587",
		"OVERTCMS_SMTP_USERNAME":  "mailer-user",
		"OVERTCMS_SMTP_PASSWORD":  "  secret-with-spaces  ",
		"OVERTCMS_SMTP_FROM":      "OvertCMS <noreply@example.com>",
		"OVERTCMS_SMTP_TLS_MODE":  "starttls",
		"OVERTCMS_ADMIN_BASE_URL": "https://admin.example.com",
	}))
	if err != nil {
		t.Fatalf("expected valid smtp config, got %v", err)
	}
	if custom.SMTPHost != "smtp.example.com" || custom.SMTPPort != 2525 || custom.SMTPTLSMode != "none" {
		t.Fatalf("unexpected custom smtp config: %+v", custom)
	}
	if custom.SMTPPassword != "  secret-with-spaces  " {
		t.Fatalf("expected smtp password to be preserved verbatim, got %q", custom.SMTPPassword)
	}
	if custom.AdminBaseURL != "https://admin.example.com" {
		t.Fatalf("unexpected AdminBaseURL: %q", custom.AdminBaseURL)
	}

	// Validation rejections
	cases := []struct {
		name    string
		env     map[string]string
		wantSub string
	}{
		{
			name: "missing smtp from",
			env: map[string]string{
				"OVERTCMS_SMTP_HOST": "smtp.example.com",
			},
			wantSub: "smtp from address must not be empty",
		},
		{
			name: "invalid smtp port",
			env: map[string]string{
				"OVERTCMS_SMTP_HOST": "smtp.example.com",
				"OVERTCMS_SMTP_PORT": "70000",
				"OVERTCMS_SMTP_FROM": "noreply@example.com",
			},
			wantSub: "invalid smtp port",
		},
		{
			name: "invalid smtp from address",
			env: map[string]string{
				"OVERTCMS_SMTP_HOST": "smtp.example.com",
				"OVERTCMS_SMTP_FROM": "not-an-email",
			},
			wantSub: "invalid smtp from address",
		},
		{
			name: "crlf in smtp from",
			env: map[string]string{
				"OVERTCMS_SMTP_HOST": "smtp.example.com",
				"OVERTCMS_SMTP_FROM": "noreply@example.com\r\nBcc: evil@example.com",
			},
			wantSub: "must not contain CR or LF",
		},
		{
			name: "invalid smtp tls mode",
			env: map[string]string{
				"OVERTCMS_SMTP_HOST":     "smtp.example.com",
				"OVERTCMS_SMTP_FROM":     "noreply@example.com",
				"OVERTCMS_SMTP_TLS_MODE": "sslv3",
			},
			wantSub: "invalid smtp tls mode",
		},
		{
			name: "invalid admin base url",
			env: map[string]string{
				"OVERTCMS_ADMIN_BASE_URL": "ftp://admin.example.com",
			},
			wantSub: "invalid admin base url",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.Load(nil, envMap(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

func TestConfigValidationWorkerIntervalAndPortRange(t *testing.T) {
	if _, err := config.Load(nil, envMap(map[string]string{
		"OVERTCMS_WORKER_POLL_INTERVAL": "10ms",
	})); err == nil || !strings.Contains(err.Error(), "at least 100ms") {
		t.Fatalf("expected >=100ms worker poll interval error, got %v", err)
	}
	if _, err := config.Load(nil, envMap(map[string]string{
		"OVERTCMS_BIND": "127.0.0.1:99999",
	})); err == nil || !strings.Contains(err.Error(), "port") {
		t.Fatalf("expected invalid port error for 99999, got %v", err)
	}
	if _, err := config.Load(nil, envMap(map[string]string{
		"OVERTCMS_BIND": "127.0.0.1:notaport",
	})); err == nil || !strings.Contains(err.Error(), "port") {
		t.Fatalf("expected invalid port error for non-numeric port, got %v", err)
	}
}

func TestProductionKnobsEnvAndFlags(t *testing.T) {
	prevKeyEnv := "env-previous-secret-key-0123456789abcdef"
	prevKeyFlag := "cli-previous-secret-key-fedcba9876543210"

	t.Run("loaded from env vars", func(t *testing.T) {
		cfg, err := config.Load(nil, envMap(map[string]string{
			"OVERTCMS_PREVIOUS_SECRET_KEY":      prevKeyEnv,
			"OVERTCMS_DB_MAX_CONNS":             "50",
			"OVERTCMS_DB_MIN_CONNS":             "5",
			"OVERTCMS_DB_MAX_CONN_LIFETIME":     "45m",
			"OVERTCMS_SHUTDOWN_PRE_DRAIN_DELAY": "3s",
			"OVERTCMS_METRICS_BIND":             "127.0.0.1:9090",
		}))
		if err != nil {
			t.Fatalf("unexpected error loading env knobs: %v", err)
		}
		if cfg.PreviousSecretKey != prevKeyEnv {
			t.Fatalf("expected PreviousSecretKey %q, got %q", prevKeyEnv, cfg.PreviousSecretKey)
		}
		if cfg.DBMaxConns != 50 {
			t.Fatalf("expected DBMaxConns 50, got %d", cfg.DBMaxConns)
		}
		if cfg.DBMinConns != 5 {
			t.Fatalf("expected DBMinConns 5, got %d", cfg.DBMinConns)
		}
		if cfg.DBMaxConnLifetime != 45*time.Minute {
			t.Fatalf("expected DBMaxConnLifetime 45m, got %v", cfg.DBMaxConnLifetime)
		}
		if cfg.ShutdownPreDrainDelay != 3*time.Second {
			t.Fatalf("expected ShutdownPreDrainDelay 3s, got %v", cfg.ShutdownPreDrainDelay)
		}
		if cfg.MetricsBind != "127.0.0.1:9090" {
			t.Fatalf("expected MetricsBind 127.0.0.1:9090, got %q", cfg.MetricsBind)
		}
	})

	t.Run("CLI flags override env vars", func(t *testing.T) {
		cfg, err := config.Load([]string{
			"--previous-secret-key=" + prevKeyFlag,
			"--db-max-conns=100",
			"--db-min-conns=10",
			"--db-max-conn-lifetime=1h",
			"--shutdown-pre-drain-delay=7s",
			"--metrics-bind=:9100",
		}, envMap(map[string]string{
			"OVERTCMS_PREVIOUS_SECRET_KEY":      prevKeyEnv,
			"OVERTCMS_DB_MAX_CONNS":             "50",
			"OVERTCMS_DB_MIN_CONNS":             "5",
			"OVERTCMS_DB_MAX_CONN_LIFETIME":     "45m",
			"OVERTCMS_SHUTDOWN_PRE_DRAIN_DELAY": "3s",
			"OVERTCMS_METRICS_BIND":             "127.0.0.1:9090",
		}))
		if err != nil {
			t.Fatalf("unexpected error loading flag overrides: %v", err)
		}
		if cfg.PreviousSecretKey != prevKeyFlag {
			t.Fatalf("expected flag PreviousSecretKey %q, got %q", prevKeyFlag, cfg.PreviousSecretKey)
		}
		if cfg.DBMaxConns != 100 {
			t.Fatalf("expected flag DBMaxConns 100, got %d", cfg.DBMaxConns)
		}
		if cfg.DBMinConns != 10 {
			t.Fatalf("expected flag DBMinConns 10, got %d", cfg.DBMinConns)
		}
		if cfg.DBMaxConnLifetime != time.Hour {
			t.Fatalf("expected flag DBMaxConnLifetime 1h, got %v", cfg.DBMaxConnLifetime)
		}
		if cfg.ShutdownPreDrainDelay != 7*time.Second {
			t.Fatalf("expected flag ShutdownPreDrainDelay 7s, got %v", cfg.ShutdownPreDrainDelay)
		}
		if cfg.MetricsBind != ":9100" {
			t.Fatalf("expected flag MetricsBind :9100, got %q", cfg.MetricsBind)
		}
	})

	t.Run("zero values allowed for pool and durations", func(t *testing.T) {
		cfg, err := config.Load([]string{
			"--db-max-conns=0",
			"--db-min-conns=4",
			"--db-max-conn-lifetime=0s",
			"--shutdown-pre-drain-delay=0s",
		}, envMap(nil))
		if err != nil {
			t.Fatalf("expected zero DBMaxConns/durations to be valid, got %v", err)
		}
		if cfg.DBMaxConns != 0 || cfg.DBMinConns != 4 || cfg.DBMaxConnLifetime != 0 || cfg.ShutdownPreDrainDelay != 0 {
			t.Fatalf("unexpected zero-knob values: %+v", cfg)
		}
	})

	t.Run("invalid env parse errors for new knobs", func(t *testing.T) {
		parseCases := []struct {
			name    string
			env     map[string]string
			wantSub string
		}{
			{
				name:    "non-integer db max conns",
				env:     map[string]string{"OVERTCMS_DB_MAX_CONNS": "many"},
				wantSub: "OVERTCMS_DB_MAX_CONNS",
			},
			{
				name:    "overflow int32 db min conns",
				env:     map[string]string{"OVERTCMS_DB_MIN_CONNS": "9999999999999"},
				wantSub: "OVERTCMS_DB_MIN_CONNS",
			},
			{
				name:    "invalid db max conn lifetime",
				env:     map[string]string{"OVERTCMS_DB_MAX_CONN_LIFETIME": "forever"},
				wantSub: "OVERTCMS_DB_MAX_CONN_LIFETIME",
			},
			{
				name:    "invalid shutdown pre-drain delay",
				env:     map[string]string{"OVERTCMS_SHUTDOWN_PRE_DRAIN_DELAY": "soon"},
				wantSub: "OVERTCMS_SHUTDOWN_PRE_DRAIN_DELAY",
			},
		}
		for _, tc := range parseCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := config.Load(nil, envMap(tc.env))
				if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
				}
			})
		}
	})
}

func TestConfigSecretJSONRedaction(t *testing.T) {
	secrets := map[string]string{
		"SecretKey":         "REDACT_CHECK_SECRET_KEY_0123456789abcdef",
		"PreviousSecretKey": "REDACT_CHECK_PREV_SECRET_KEY_fedcba987654",
		"SetupToken":        "REDACT_CHECK_SETUP_TOKEN_0123456789abcdef",
		"S3SecretAccessKey": "REDACT_CHECK_S3_SECRET_ACCESS_KEY_value",
		"OIDCClientSecret":  "REDACT_CHECK_OIDC_CLIENT_SECRET_value",
		"CDNPurgeSecret":    "REDACT_CHECK_CDN_PURGE_SECRET_value",
		"SMTPPassword":      "REDACT_CHECK_SMTP_PASSWORD_value",
	}

	cfg := config.Default()
	cfg.SecretKey = secrets["SecretKey"]
	cfg.PreviousSecretKey = secrets["PreviousSecretKey"]
	cfg.SetupToken = secrets["SetupToken"]
	cfg.S3SecretAccessKey = secrets["S3SecretAccessKey"]
	cfg.OIDCClientSecret = secrets["OIDCClientSecret"]
	cfg.CDNPurgeSecret = secrets["CDNPurgeSecret"]
	cfg.SMTPPassword = secrets["SMTPPassword"]

	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal(cfg): %v", err)
	}
	encoded := string(raw)

	for field, val := range secrets {
		if strings.Contains(encoded, val) {
			t.Errorf("json.Marshal(cfg) leaked secret field %s value %q", field, val)
		}
		if strings.Contains(encoded, `"`+field+`"`) {
			t.Errorf("json.Marshal(cfg) included secret field key %q in output", field)
		}
	}

	if !strings.Contains(encoded, `"DBDriver":"sqlite"`) {
		t.Fatalf("expected non-secret fields to still marshal cleanly, got %s", encoded)
	}
}

func TestLoadWithLookupEmptyVsUnsetSemantics(t *testing.T) {
	lookupFrom := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		}
	}

	// Explicitly empty OVERTCMS_DB_DSN must clear DefaultSQLiteDSN and fail validation.
	if _, err := config.LoadWithLookup(nil, lookupFrom(map[string]string{
		"OVERTCMS_DB_DSN": "",
	})); err == nil || !strings.Contains(err.Error(), "db dsn must not be empty") {
		t.Fatalf("expected explicitly empty OVERTCMS_DB_DSN to fail validation, got %v", err)
	}

	// Explicitly empty numeric/duration/enum env vars preserve defaults.
	cfg, err := config.LoadWithLookup(nil, lookupFrom(map[string]string{
		"OVERTCMS_DB_DRIVER":                "",
		"OVERTCMS_DB_MAX_CONNS":             "",
		"OVERTCMS_DB_MIN_CONNS":             "   ",
		"OVERTCMS_DB_MAX_CONN_LIFETIME":     "",
		"OVERTCMS_SHUTDOWN_PRE_DRAIN_DELAY": "",
	}))
	if err != nil {
		t.Fatalf("expected empty optional typed env vars to keep defaults, got %v", err)
	}
	if cfg.DBDriver != config.DriverSQLite || cfg.DBMaxConns != config.DefaultDBMaxConns || cfg.DBMinConns != config.DefaultDBMinConns || cfg.DBMaxConnLifetime != config.DefaultDBMaxConnLifetime {
		t.Fatalf("expected defaults preserved, got %+v", cfg)
	}
}

func TestOIDCProvisioningAndMigrationTimeoutConfig(t *testing.T) {
	cfg, err := config.Load(nil, envMap(map[string]string{
		"OVERTCMS_OIDC_AUTO_PROVISION":  "true",
		"OVERTCMS_OIDC_ALLOWED_DOMAINS": " Corp.Example.COM, sub.example.org , corp.example.com ",
		"OVERTCMS_DB_MIGRATION_TIMEOUT": "10m",
	}))
	if err != nil {
		t.Fatalf("expected valid OIDC & migration timeout config, got %v", err)
	}
	if !cfg.OIDCAutoProvision {
		t.Fatal("expected OIDCAutoProvision=true")
	}
	if len(cfg.OIDCAllowedDomains) != 2 || cfg.OIDCAllowedDomains[0] != "corp.example.com" || cfg.OIDCAllowedDomains[1] != "sub.example.org" {
		t.Fatalf("unexpected OIDCAllowedDomains: %v", cfg.OIDCAllowedDomains)
	}
	if cfg.DBMigrationTimeout != 10*time.Minute {
		t.Fatalf("expected DBMigrationTimeout 10m, got %v", cfg.DBMigrationTimeout)
	}

	// CLI flag overrides
	flagCfg, err := config.Load([]string{
		"--oidc-auto-provision=false",
		"--oidc-allowed-domains=override.example.net",
		"--db-migration-timeout=2m",
	}, envMap(map[string]string{
		"OVERTCMS_OIDC_AUTO_PROVISION":  "true",
		"OVERTCMS_OIDC_ALLOWED_DOMAINS": "corp.example.com",
		"OVERTCMS_DB_MIGRATION_TIMEOUT": "10m",
	}))
	if err != nil {
		t.Fatalf("flag override error: %v", err)
	}
	if flagCfg.OIDCAutoProvision {
		t.Fatal("expected flag --oidc-auto-provision=false to override env")
	}
	if len(flagCfg.OIDCAllowedDomains) != 1 || flagCfg.OIDCAllowedDomains[0] != "override.example.net" {
		t.Fatalf("unexpected flag OIDCAllowedDomains: %v", flagCfg.OIDCAllowedDomains)
	}
	if flagCfg.DBMigrationTimeout != 2*time.Minute {
		t.Fatalf("expected flag DBMigrationTimeout 2m, got %v", flagCfg.DBMigrationTimeout)
	}

	// Validation rejections
	for _, tc := range []struct {
		name    string
		env     map[string]string
		wantSub string
	}{
		{
			name:    "empty domain entry",
			env:     map[string]string{"OVERTCMS_OIDC_ALLOWED_DOMAINS": "example.com,"},
			wantSub: "empty entry",
		},
		{
			name:    "wildcard domain rejected",
			env:     map[string]string{"OVERTCMS_OIDC_ALLOWED_DOMAINS": "*.example.com"},
			wantSub: "invalid oidc allowed domain",
		},
		{
			name:    "email instead of domain rejected",
			env:     map[string]string{"OVERTCMS_OIDC_ALLOWED_DOMAINS": "user@example.com"},
			wantSub: "invalid oidc allowed domain",
		},
		{
			name:    "non-positive migration timeout rejected",
			env:     map[string]string{"OVERTCMS_DB_MIGRATION_TIMEOUT": "0s"},
			wantSub: "invalid db migration timeout",
		},
		{
			name:    "negative migration timeout rejected",
			env:     map[string]string{"OVERTCMS_DB_MIGRATION_TIMEOUT": "-5s"},
			wantSub: "invalid db migration timeout",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.Load(nil, envMap(tc.env)); err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

func TestLoadRejectsUnexpectedPositionalArgs(t *testing.T) {
	_, err := config.Load([]string{"false", "--db-dsn", "/tmp/ignored.db"}, envMap(nil))
	if err == nil || !strings.Contains(err.Error(), "unexpected positional argument") {
		t.Fatalf("expected unexpected positional argument error, got %v", err)
	}
}

func TestSQLiteRejectsSchemeDSNAndRedactsURLCredentials(t *testing.T) {
	secret := "SUPERSECRETPG999"
	_, err := config.Load([]string{"--db-dsn", "postgres://app:" + secret + "@127.0.0.1:5432/cms"}, envMap(nil))
	if err == nil {
		t.Fatal("expected sqlite driver to reject postgres:// DSN")
	}
	if !strings.Contains(err.Error(), "postgres://") {
		t.Fatalf("expected error to mention postgres:// scheme, got %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("config error leaked DB password: %v", err)
	}

	// Valid SQLite file: URI remains accepted.
	if _, err := config.Load([]string{"--db-dsn", "file:/tmp/overtcms-test.db?mode=ro"}, envMap(nil)); err != nil {
		t.Fatalf("expected sqlite file: URI to remain valid, got %v", err)
	}

	// Invalid Redis URL with embedded password MUST NOT echo password in error.
	redisSecret := "REDISPASS_SECRET_XYZ"
	_, err = config.Load(nil, envMap(map[string]string{
		"OVERTCMS_REDIS_URL":  "http://user:" + redisSecret + "@127.0.0.1:6379/0",
		"OVERTCMS_SECRET_KEY": strings.Repeat("k", 32),
	}))
	if err == nil {
		t.Fatal("expected invalid redis url error")
	}
	if strings.Contains(err.Error(), redisSecret) {
		t.Fatalf("redis url validation error leaked password: %v", err)
	}
}

func TestMediaMaxConcurrentStreamsConfig(t *testing.T) {
	def, err := config.Load(nil, envMap(nil))
	if err != nil {
		t.Fatalf("default config: %v", err)
	}
	if def.MediaMaxConcurrentStreams != config.DefaultMediaMaxConcurrentStreams {
		t.Fatalf("expected default MediaMaxConcurrentStreams=%d, got %d", config.DefaultMediaMaxConcurrentStreams, def.MediaMaxConcurrentStreams)
	}

	envCfg, err := config.Load(nil, envMap(map[string]string{
		"OVERTCMS_MEDIA_MAX_CONCURRENT_STREAMS": "512",
	}))
	if err != nil {
		t.Fatalf("env override: %v", err)
	}
	if envCfg.MediaMaxConcurrentStreams != 512 {
		t.Fatalf("expected 512 from env, got %d", envCfg.MediaMaxConcurrentStreams)
	}

	flagCfg, err := config.Load([]string{"--media-max-concurrent-streams=128"}, envMap(map[string]string{
		"OVERTCMS_MEDIA_MAX_CONCURRENT_STREAMS": "512",
	}))
	if err != nil {
		t.Fatalf("flag override: %v", err)
	}
	if flagCfg.MediaMaxConcurrentStreams != 128 {
		t.Fatalf("expected 128 from flag, got %d", flagCfg.MediaMaxConcurrentStreams)
	}

	for _, bad := range []string{"0", "-5"} {
		if _, err := config.Load(nil, envMap(map[string]string{"OVERTCMS_MEDIA_MAX_CONCURRENT_STREAMS": bad})); err == nil {
			t.Fatalf("expected invalid OVERTCMS_MEDIA_MAX_CONCURRENT_STREAMS=%s to fail", bad)
		}
	}
}
