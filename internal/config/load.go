package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// envReader decodes typed environment variables while recording the first parse
// error and preserving unset vs explicitly-empty semantics.
type envReader struct {
	lookup func(string) (string, bool)
	err    error
}

func (r *envReader) str(key string, dst *string) bool {
	if r.err != nil {
		return false
	}
	v, ok := r.lookup(key)
	if !ok {
		return false
	}
	*dst = v
	return true
}

func (r *envReader) strTrim(key string, dst *string) bool {
	if r.err != nil {
		return false
	}
	v, ok := r.lookup(key)
	if !ok {
		return false
	}
	*dst = strings.TrimSpace(v)
	return true
}

func (r *envReader) strLowerNonEmpty(key string, dst *string) {
	if r.err != nil {
		return
	}
	v, ok := r.lookup(key)
	if !ok {
		return
	}
	if trimmed := strings.TrimSpace(v); trimmed != "" {
		*dst = strings.ToLower(trimmed)
	}
}

func (r *envReader) bool(key string, dst *bool) {
	if r.err != nil {
		return
	}
	v, ok := r.lookup(key)
	if !ok {
		return
	}
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return
	}
	parsed, err := strconv.ParseBool(trimmed)
	if err != nil {
		r.err = fmt.Errorf("invalid %s %q: %w", key, v, err)
		return
	}
	*dst = parsed
}

func (r *envReader) int(key string, dst *int) {
	if r.err != nil {
		return
	}
	v, ok := r.lookup(key)
	if !ok {
		return
	}
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return
	}
	parsed, err := strconv.Atoi(trimmed)
	if err != nil {
		r.err = fmt.Errorf("invalid %s %q: %w", key, v, err)
		return
	}
	*dst = parsed
}

func (r *envReader) int32(key string, dst *int32) {
	if r.err != nil {
		return
	}
	v, ok := r.lookup(key)
	if !ok {
		return
	}
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return
	}
	parsed, err := strconv.ParseInt(trimmed, 10, 32)
	if err != nil {
		r.err = fmt.Errorf("invalid %s %q: %w", key, v, err)
		return
	}
	*dst = int32(parsed)
}

func (r *envReader) int64(key string, dst *int64) {
	if r.err != nil {
		return
	}
	v, ok := r.lookup(key)
	if !ok {
		return
	}
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return
	}
	parsed, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		r.err = fmt.Errorf("invalid %s %q: %w", key, v, err)
		return
	}
	*dst = parsed
}

func (r *envReader) duration(key string, dst *time.Duration) {
	if r.err != nil {
		return
	}
	v, ok := r.lookup(key)
	if !ok {
		return
	}
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return
	}
	parsed, err := time.ParseDuration(trimmed)
	if err != nil {
		r.err = fmt.Errorf("invalid %s %q: %w", key, v, err)
		return
	}
	*dst = parsed
}

type int32Flag int32

func (f *int32Flag) String() string {
	return strconv.FormatInt(int64(*f), 10)
}

func (f *int32Flag) Set(raw string) error {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 32)
	if err != nil {
		return err
	}
	*f = int32Flag(v)
	return nil
}

// Load reads configuration from defaults, environment variables, and CLI flags
// (in increasing order of precedence), then validates the result.
func Load(args []string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		return LoadWithLookup(args, os.LookupEnv)
	}
	return LoadWithLookup(args, func(key string) (string, bool) {
		v := getenv(key)
		if v == "" {
			return "", false
		}
		return v, true
	})
}

// LoadWithLookup reads configuration from defaults, environment variables (distinguishing
// unset variables from explicitly empty strings), and CLI flags, then validates the result.
func LoadWithLookup(args []string, lookup func(string) (string, bool)) (Config, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}

	cfg := Default()
	planesRaw := strings.Join(cfg.Planes, ",")
	trustedProxyCIDRsRaw := strings.Join(cfg.TrustedProxyCIDRs, ",")
	oidcAllowedDomainsRaw := strings.Join(cfg.OIDCAllowedDomains, ",")

	env := envReader{lookup: lookup}

	env.strLowerNonEmpty("OVERTCMS_DB_DRIVER", &cfg.DBDriver)
	dsnExplicit := env.strTrim("OVERTCMS_DB_DSN", &cfg.DBDSN)
	env.int32("OVERTCMS_DB_MAX_CONNS", &cfg.DBMaxConns)
	env.int32("OVERTCMS_DB_MIN_CONNS", &cfg.DBMinConns)
	env.duration("OVERTCMS_DB_MAX_CONN_LIFETIME", &cfg.DBMaxConnLifetime)
	env.duration("OVERTCMS_DB_MIGRATION_TIMEOUT", &cfg.DBMigrationTimeout)

	env.str("OVERTCMS_PLANES", &planesRaw)

	env.strTrim("OVERTCMS_BIND", &cfg.Bind)
	env.strTrim("OVERTCMS_DELIVERY_BIND", &cfg.DeliveryBind)
	env.strTrim("OVERTCMS_AGENT_BIND", &cfg.AgentBind)
	env.strTrim("OVERTCMS_ADMIN_BIND", &cfg.AdminBind)
	env.strTrim("OVERTCMS_METRICS_BIND", &cfg.MetricsBind)
	env.duration("OVERTCMS_SHUTDOWN_PRE_DRAIN_DELAY", &cfg.ShutdownPreDrainDelay)

	env.strLowerNonEmpty("OVERTCMS_LOG_LEVEL", &cfg.LogLevel)
	env.strLowerNonEmpty("OVERTCMS_LOG_FORMAT", &cfg.LogFormat)

	env.strTrim("OVERTCMS_DEFAULT_SITE_NAME", &cfg.DefaultSiteName)
	env.strTrim("OVERTCMS_DEFAULT_SITE_SLUG", &cfg.DefaultSiteSlug)
	env.strTrim("OVERTCMS_DEFAULT_SITE_BASE_URL", &cfg.DefaultSiteBaseURL)
	env.strTrim("OVERTCMS_DEFAULT_SITE_TIMEZONE", &cfg.DefaultSiteTimezone)
	env.strLowerNonEmpty("OVERTCMS_DEFAULT_BLUEPRINT", &cfg.DefaultBlueprint)

	env.strLowerNonEmpty("OVERTCMS_MEDIA_DRIVER", &cfg.MediaDriver)
	env.strTrim("OVERTCMS_MEDIA_LOCAL_DIR", &cfg.MediaLocalDir)
	env.int64("OVERTCMS_MEDIA_MAX_DIRECT_BYTES", &cfg.MediaMaxDirectBytes)
	env.int64("OVERTCMS_MEDIA_MAX_PRESIGNED_BYTES", &cfg.MediaMaxPresignedBytes)
	env.int64("OVERTCMS_MEDIA_MAX_TOTAL_BYTES", &cfg.MediaMaxTotalBytes)
	env.int("OVERTCMS_MEDIA_MAX_CONCURRENT_STREAMS", &cfg.MediaMaxConcurrentStreams)
	env.strTrim("OVERTCMS_MEDIA_CDN_URL_TEMPLATE", &cfg.MediaCDNURLTemplate)

	env.strTrim("OVERTCMS_S3_ENDPOINT", &cfg.S3Endpoint)
	env.strTrim("OVERTCMS_S3_REGION", &cfg.S3Region)
	env.strTrim("OVERTCMS_S3_BUCKET", &cfg.S3Bucket)
	env.strTrim("OVERTCMS_S3_ACCESS_KEY_ID", &cfg.S3AccessKeyID)
	env.strTrim("OVERTCMS_S3_SECRET_ACCESS_KEY", &cfg.S3SecretAccessKey)
	env.bool("OVERTCMS_S3_FORCE_PATH_STYLE", &cfg.S3ForcePathStyle)

	env.strTrim("OVERTCMS_SETUP_TOKEN", &cfg.SetupToken)
	env.str("OVERTCMS_SECRET_KEY", &cfg.SecretKey)
	env.str("OVERTCMS_PREVIOUS_SECRET_KEY", &cfg.PreviousSecretKey)
	env.bool("OVERTCMS_AUTH_REQUIRED", &cfg.AuthRequired)
	env.bool("OVERTCMS_DELIVERY_REQUIRE_API_KEY", &cfg.DeliveryRequireAPIKey)
	env.duration("OVERTCMS_ACCESS_TOKEN_TTL", &cfg.AccessTokenTTL)
	env.duration("OVERTCMS_REFRESH_TOKEN_TTL", &cfg.RefreshTokenTTL)
	env.duration("OVERTCMS_STEP_UP_MFA_TTL", &cfg.StepUpMFATTL)
	env.bool("OVERTCMS_COOKIE_SECURE", &cfg.CookieSecure)
	env.strTrim("OVERTCMS_WEBAUTHN_RP_ID", &cfg.WebAuthnRPID)
	env.strTrim("OVERTCMS_WEBAUTHN_RP_ORIGIN", &cfg.WebAuthnRPOrigin)

	env.strTrim("OVERTCMS_OIDC_ISSUER", &cfg.OIDCIssuer)
	env.strTrim("OVERTCMS_OIDC_CLIENT_ID", &cfg.OIDCClientID)
	env.strTrim("OVERTCMS_OIDC_CLIENT_SECRET", &cfg.OIDCClientSecret)
	env.strTrim("OVERTCMS_OIDC_REDIRECT_URL", &cfg.OIDCRedirectURL)
	env.bool("OVERTCMS_OIDC_AUTO_PROVISION", &cfg.OIDCAutoProvision)
	env.str("OVERTCMS_OIDC_ALLOWED_DOMAINS", &oidcAllowedDomainsRaw)

	env.strTrim("OVERTCMS_REDIS_URL", &cfg.RedisURL)
	env.strTrim("OVERTCMS_CDN_PURGE_WEBHOOK_URL", &cfg.CDNPurgeWebhookURL)
	env.str("OVERTCMS_CDN_PURGE_SECRET", &cfg.CDNPurgeSecret)
	env.duration("OVERTCMS_WORKER_POLL_INTERVAL", &cfg.WorkerPollInterval)
	env.bool("OVERTCMS_WEBHOOK_ALLOW_PRIVATE_IPS", &cfg.WebhookAllowPrivateIPs)

	env.strTrim("OVERTCMS_SMTP_HOST", &cfg.SMTPHost)
	env.int("OVERTCMS_SMTP_PORT", &cfg.SMTPPort)
	env.strTrim("OVERTCMS_SMTP_USERNAME", &cfg.SMTPUsername)
	env.str("OVERTCMS_SMTP_PASSWORD", &cfg.SMTPPassword)
	env.strTrim("OVERTCMS_SMTP_FROM", &cfg.SMTPFrom)
	env.strLowerNonEmpty("OVERTCMS_SMTP_TLS_MODE", &cfg.SMTPTLSMode)
	env.strTrim("OVERTCMS_ADMIN_BASE_URL", &cfg.AdminBaseURL)

	env.bool("OVERTCMS_TRUST_PROXY_HEADERS", &cfg.TrustProxyHeaders)
	env.str("OVERTCMS_TRUSTED_PROXY_CIDRS", &trustedProxyCIDRsRaw)

	env.bool("OVERTCMS_MANAGED_MODE", &cfg.ManagedMode)
	env.strTrim("OVERTCMS_MANAGED_PLAN", &cfg.ManagedPlan)
	env.strTrim("OVERTCMS_MANAGED_DASHBOARD_URL", &cfg.ManagedDashboardURL)
	env.str("OVERTCMS_MANAGED_BRIDGE_SECRET", &cfg.ManagedBridgeSecret)
	env.strTrim("OVERTCMS_MANAGED_PROJECT_ID", &cfg.ManagedProjectID)
	env.int("OVERTCMS_MAX_USERS", &cfg.MaxUsers)
	env.int("OVERTCMS_MAX_SITES", &cfg.MaxSites)
	env.bool("OVERTCMS_MCP_OAUTH_ENABLED", &cfg.MCPOAuthEnabled)
	env.strTrim("OVERTCMS_MCP_OAUTH_ISSUER", &cfg.MCPOAuthIssuer)

	if env.err != nil {
		return Config{}, env.err
	}

	fs := flag.NewFlagSet("overtcms", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	fs.StringVar(&cfg.DBDriver, "db-driver", cfg.DBDriver, "Database driver (sqlite|postgres)")
	fs.StringVar(&cfg.DBDSN, "db-dsn", cfg.DBDSN, "Database DSN")
	fs.Var((*int32Flag)(&cfg.DBMaxConns), "db-max-conns", "Maximum database pool connections (0 = driver default)")
	fs.Var((*int32Flag)(&cfg.DBMinConns), "db-min-conns", "Minimum idle database pool connections")
	fs.DurationVar(&cfg.DBMaxConnLifetime, "db-max-conn-lifetime", cfg.DBMaxConnLifetime, "Maximum database connection lifetime (0 = unlimited)")
	fs.DurationVar(&cfg.DBMigrationTimeout, "db-migration-timeout", cfg.DBMigrationTimeout, "Database schema migration timeout")
	fs.StringVar(&planesRaw, "planes", planesRaw, "Comma-separated enabled planes (delivery,agent,admin,worker)")
	fs.StringVar(&cfg.Bind, "bind", cfg.Bind, "Combined HTTP bind address")
	fs.StringVar(&cfg.DeliveryBind, "delivery-bind", cfg.DeliveryBind, "Isolated Delivery plane bind address")
	fs.StringVar(&cfg.AgentBind, "agent-bind", cfg.AgentBind, "Isolated Agent plane bind address")
	fs.StringVar(&cfg.AdminBind, "admin-bind", cfg.AdminBind, "Isolated Admin plane bind address")
	fs.StringVar(&cfg.MetricsBind, "metrics-bind", cfg.MetricsBind, "Optional dedicated Prometheus metrics listener bind address")
	fs.DurationVar(&cfg.ShutdownPreDrainDelay, "shutdown-pre-drain-delay", cfg.ShutdownPreDrainDelay, "Delay before closing listeners on shutdown to let load balancers drain")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "Log level (debug|info|warn|error)")
	fs.StringVar(&cfg.LogFormat, "log-format", cfg.LogFormat, "Log format (json|text)")
	fs.StringVar(&cfg.DefaultSiteName, "default-site-name", cfg.DefaultSiteName, "Default site name")
	fs.StringVar(&cfg.DefaultSiteSlug, "default-site-slug", cfg.DefaultSiteSlug, "Default site slug")
	fs.StringVar(&cfg.DefaultSiteBaseURL, "default-site-base-url", cfg.DefaultSiteBaseURL, "Default site base URL")
	fs.StringVar(&cfg.DefaultSiteTimezone, "default-site-timezone", cfg.DefaultSiteTimezone, "Default site IANA timezone")
	fs.StringVar(&cfg.DefaultBlueprint, "default-blueprint", cfg.DefaultBlueprint, "Optional starter schema blueprint applied on fresh site bootstrap (blank|editorial-blog|docs-hub|company-marketing)")
	fs.StringVar(&cfg.MediaDriver, "media-driver", cfg.MediaDriver, "Media storage driver (local|s3)")
	fs.StringVar(&cfg.MediaLocalDir, "media-local-dir", cfg.MediaLocalDir, "Local media storage directory")
	fs.Int64Var(&cfg.MediaMaxDirectBytes, "media-max-direct-bytes", cfg.MediaMaxDirectBytes, "Maximum direct upload / sideload size in bytes")
	fs.Int64Var(&cfg.MediaMaxPresignedBytes, "media-max-presigned-bytes", cfg.MediaMaxPresignedBytes, "Maximum presigned upload size in bytes")
	fs.Int64Var(&cfg.MediaMaxTotalBytes, "media-max-total-bytes", cfg.MediaMaxTotalBytes, "Optional total stored media byte cap across all sites (0 = unlimited)")
	fs.IntVar(&cfg.MediaMaxConcurrentStreams, "media-max-concurrent-streams", cfg.MediaMaxConcurrentStreams, "Maximum concurrent media download streams served directly by the Delivery plane")
	fs.StringVar(&cfg.MediaCDNURLTemplate, "media-cdn-url-template", cfg.MediaCDNURLTemplate, "Optional CDN URL template (e.g. https://cdn.example.com/{key})")
	fs.StringVar(&cfg.S3Endpoint, "s3-endpoint", cfg.S3Endpoint, "Custom S3/R2 endpoint URL")
	fs.StringVar(&cfg.S3Region, "s3-region", cfg.S3Region, "S3 region")
	fs.StringVar(&cfg.S3Bucket, "s3-bucket", cfg.S3Bucket, "S3 bucket name")
	fs.StringVar(&cfg.S3AccessKeyID, "s3-access-key-id", cfg.S3AccessKeyID, "S3 access key ID")
	fs.StringVar(&cfg.S3SecretAccessKey, "s3-secret-access-key", cfg.S3SecretAccessKey, "S3 secret access key")
	fs.BoolVar(&cfg.S3ForcePathStyle, "s3-force-path-style", cfg.S3ForcePathStyle, "Use path-style S3 addressing")
	fs.StringVar(&cfg.SecretKey, "secret-key", cfg.SecretKey, "32+ byte secret key for HMAC API key hashing, JWT signing, and TOTP encryption")
	fs.StringVar(&cfg.PreviousSecretKey, "previous-secret-key", cfg.PreviousSecretKey, "Optional previous 32+ byte secret key accepted during zero-downtime key rotation")
	fs.StringVar(&cfg.SetupToken, "setup-token", cfg.SetupToken, "32+ byte operator setup token required to claim initial owner setup")
	fs.BoolVar(&cfg.AuthRequired, "auth-required", cfg.AuthRequired, "Require authentication on Agent and Admin planes")
	fs.BoolVar(&cfg.DeliveryRequireAPIKey, "delivery-require-api-key", cfg.DeliveryRequireAPIKey, "Require a valid public_read API key on the Delivery plane")
	fs.DurationVar(&cfg.AccessTokenTTL, "access-token-ttl", cfg.AccessTokenTTL, "Access JWT lifetime")
	fs.DurationVar(&cfg.RefreshTokenTTL, "refresh-token-ttl", cfg.RefreshTokenTTL, "Refresh session lifetime")
	fs.DurationVar(&cfg.StepUpMFATTL, "step-up-mfa-ttl", cfg.StepUpMFATTL, "Step-up MFA freshness window")
	fs.BoolVar(&cfg.CookieSecure, "cookie-secure", cfg.CookieSecure, "Set Secure flag on auth cookies")
	fs.StringVar(&cfg.WebAuthnRPID, "webauthn-rp-id", cfg.WebAuthnRPID, "WebAuthn Relying Party ID")
	fs.StringVar(&cfg.WebAuthnRPOrigin, "webauthn-rp-origin", cfg.WebAuthnRPOrigin, "WebAuthn Relying Party Origin")
	fs.StringVar(&cfg.OIDCIssuer, "oidc-issuer", cfg.OIDCIssuer, "OIDC Issuer URL")
	fs.StringVar(&cfg.OIDCClientID, "oidc-client-id", cfg.OIDCClientID, "OIDC Client ID")
	fs.StringVar(&cfg.OIDCClientSecret, "oidc-client-secret", cfg.OIDCClientSecret, "OIDC Client Secret")
	fs.StringVar(&cfg.OIDCRedirectURL, "oidc-redirect-url", cfg.OIDCRedirectURL, "OIDC Redirect URL")
	fs.BoolVar(&cfg.OIDCAutoProvision, "oidc-auto-provision", cfg.OIDCAutoProvision, "Auto-provision new Viewer accounts on first OIDC login")
	fs.StringVar(&oidcAllowedDomainsRaw, "oidc-allowed-domains", oidcAllowedDomainsRaw, "Comma-separated lowercase email domains allowed for OIDC login")
	fs.StringVar(&cfg.RedisURL, "redis-url", cfg.RedisURL, "Optional Redis/Valkey URL (redis://[:pass@]host:port[/db]) for L2 cache and rate limiting")
	fs.StringVar(&cfg.CDNPurgeWebhookURL, "cdn-purge-webhook-url", cfg.CDNPurgeWebhookURL, "Optional HTTP endpoint to receive Surrogate-Key CDN purge notifications")
	fs.StringVar(&cfg.CDNPurgeSecret, "cdn-purge-secret", cfg.CDNPurgeSecret, "Optional HMAC-SHA-256 signing secret for CDN purge webhook requests")
	fs.DurationVar(&cfg.WorkerPollInterval, "worker-poll-interval", cfg.WorkerPollInterval, "Async worker polling interval")
	fs.BoolVar(&cfg.WebhookAllowPrivateIPs, "webhook-allow-private-ips", cfg.WebhookAllowPrivateIPs, "Allow webhooks and CDN purges to target private/loopback IPs (for local dev/tests only)")
	fs.StringVar(&cfg.SMTPHost, "smtp-host", cfg.SMTPHost, "Optional SMTP server hostname for outbound email notifications")
	fs.IntVar(&cfg.SMTPPort, "smtp-port", cfg.SMTPPort, "SMTP server port (1-65535)")
	fs.StringVar(&cfg.SMTPUsername, "smtp-username", cfg.SMTPUsername, "Optional SMTP authentication username")
	fs.StringVar(&cfg.SMTPPassword, "smtp-password", cfg.SMTPPassword, "Optional SMTP authentication password")
	fs.StringVar(&cfg.SMTPFrom, "smtp-from", cfg.SMTPFrom, "Sender address (RFC 5322) for outbound SMTP emails")
	fs.StringVar(&cfg.SMTPTLSMode, "smtp-tls-mode", cfg.SMTPTLSMode, "SMTP TLS mode (auto|starttls|tls|none)")
	fs.StringVar(&cfg.AdminBaseURL, "admin-base-url", cfg.AdminBaseURL, "Optional Admin UI base URL used for invitation links")
	fs.BoolVar(&cfg.TrustProxyHeaders, "trust-proxy-headers", cfg.TrustProxyHeaders, "Trust X-Forwarded-For / X-Real-IP headers from peers in trusted-proxy-cidrs")
	fs.StringVar(&trustedProxyCIDRsRaw, "trusted-proxy-cidrs", trustedProxyCIDRsRaw, "Comma-separated CIDR ranges or IPs of trusted reverse proxies")
	fs.BoolVar(&cfg.ManagedMode, "managed-mode", cfg.ManagedMode, "Mark this Core instance as hosted on OvertCMS Managed Cloud")
	fs.StringVar(&cfg.ManagedPlan, "managed-plan", cfg.ManagedPlan, "Managed Cloud plan tier (e.g. free, starter, pro, enterprise)")
	fs.StringVar(&cfg.ManagedDashboardURL, "managed-dashboard-url", cfg.ManagedDashboardURL, "Optional Managed Cloud project dashboard URL")
	fs.IntVar(&cfg.MaxUsers, "max-users", cfg.MaxUsers, "Optional maximum active CMS users/seats (0 = unlimited)")
	fs.IntVar(&cfg.MaxSites, "max-sites", cfg.MaxSites, "Optional maximum sites in this instance (0 = unlimited)")

	if err := fs.Parse(args); err != nil {
		return Config{}, fmt.Errorf("parse flags: %w", err)
	}
	if fs.NArg() > 0 {
		return Config{}, fmt.Errorf("unexpected positional argument(s) (%d unexpected argument(s))", fs.NArg())
	}

	fs.Visit(func(f *flag.Flag) {
		if f.Name == "db-dsn" {
			dsnExplicit = true
		}
	})

	cfg.normalize(dsnExplicit)

	planes, err := parsePlanes(planesRaw)
	if err != nil {
		return Config{}, err
	}
	cfg.Planes = planes

	trustedCIDRs, err := parseTrustedProxyCIDRs(trustedProxyCIDRsRaw)
	if err != nil {
		return Config{}, err
	}
	cfg.TrustedProxyCIDRs = trustedCIDRs

	oidcDomains, err := parseOIDCAllowedDomains(oidcAllowedDomainsRaw)
	if err != nil {
		return Config{}, err
	}
	cfg.OIDCAllowedDomains = oidcDomains

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c *Config) normalize(dsnExplicit bool) {
	for _, p := range []*string{
		&c.DBDriver,
		&c.LogLevel,
		&c.LogFormat,
		&c.MediaDriver,
		&c.SMTPTLSMode,
		&c.ManagedPlan,
	} {
		*p = strings.ToLower(strings.TrimSpace(*p))
	}

	switch {
	case dsnExplicit:
		c.DBDSN = strings.TrimSpace(c.DBDSN)
	case c.DBDriver == DriverSQLite:
		c.DBDSN = DefaultSQLiteDSN
	default:
		c.DBDSN = ""
	}

	// SecretKey, PreviousSecretKey, CDNPurgeSecret, and SMTPPassword are preserved verbatim.
	for _, p := range []*string{
		&c.Bind,
		&c.DeliveryBind,
		&c.AgentBind,
		&c.AdminBind,
		&c.MetricsBind,
		&c.DefaultSiteName,
		&c.DefaultSiteSlug,
		&c.DefaultSiteBaseURL,
		&c.DefaultSiteTimezone,
		&c.DefaultBlueprint,
		&c.MediaLocalDir,
		&c.MediaCDNURLTemplate,
		&c.S3Endpoint,
		&c.S3Region,
		&c.S3Bucket,
		&c.S3AccessKeyID,
		&c.S3SecretAccessKey,
		&c.SetupToken,
		&c.WebAuthnRPID,
		&c.WebAuthnRPOrigin,
		&c.OIDCIssuer,
		&c.OIDCClientID,
		&c.OIDCClientSecret,
		&c.OIDCRedirectURL,
		&c.RedisURL,
		&c.CDNPurgeWebhookURL,
		&c.SMTPHost,
		&c.SMTPUsername,
		&c.SMTPFrom,
		&c.AdminBaseURL,
		&c.ManagedDashboardURL,
	} {
		*p = strings.TrimSpace(*p)
	}
}

func parsePlanes(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		name := strings.ToLower(strings.TrimSpace(p))
		if name == "" {
			return nil, errors.New("planes list contains an empty entry")
		}
		if _, ok := validPlanes[name]; !ok {
			return nil, fmt.Errorf("invalid plane %q: must be one of delivery, agent, admin, worker", name)
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil, errors.New("at least one plane must be enabled")
	}
	return out, nil
}

func parseTrustedProxyCIDRs(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		entry := strings.TrimSpace(p)
		if entry == "" {
			return nil, errors.New("trusted proxy cidrs list contains an empty entry")
		}
		out = append(out, entry)
	}
	if err := validateTrustedProxyCIDRs(out); err != nil {
		return nil, err
	}
	return out, nil
}

func parseOIDCAllowedDomains(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		domain := strings.ToLower(strings.TrimSpace(p))
		if domain == "" {
			return nil, errors.New("oidc allowed domains list contains an empty entry")
		}
		if _, dup := seen[domain]; dup {
			continue
		}
		seen[domain] = struct{}{}
		out = append(out, domain)
	}
	if err := validateOIDCAllowedDomains(out); err != nil {
		return nil, err
	}
	return out, nil
}
