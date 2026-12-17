package config

import (
	"io"
	"log/slog"
	"os"
	"time"
)

const (
	DriverSQLite   = "sqlite"
	DriverPostgres = "postgres"

	PlaneDelivery = "delivery"
	PlaneAgent    = "agent"
	PlaneAdmin    = "admin"
	PlaneWorker   = "worker"

	DefaultSQLiteDSN                = "./.data/overtcms.db"
	DefaultDBMaxConns         int32 = 20
	DefaultDBMinConns         int32 = 2
	DefaultDBMaxConnLifetime        = 30 * time.Minute
	DefaultDBMigrationTimeout       = 5 * time.Minute

	MediaDriverLocal = "local"
	MediaDriverS3    = "s3"

	DefaultMediaLocalDir                   = "./.data/media"
	DefaultMediaMaxDirectBytes       int64 = 26214400  // 25 MiB
	DefaultMediaMaxPresignedBytes    int64 = 524288000 // 500 MiB
	DefaultMediaMaxConcurrentStreams       = 256

	DefaultAccessTokenTTL   = 15 * time.Minute
	DefaultRefreshTokenTTL  = 720 * time.Hour // 30 days
	DefaultStepUpMFATTL     = 15 * time.Minute
	DefaultWebAuthnRPID     = "localhost"
	DefaultWebAuthnRPOrigin = "http://localhost:8080"
	MinSecretKeyBytes       = 32

	DefaultWorkerPollInterval = 5 * time.Second

	DefaultSMTPPort     = 587
	SMTPTLSModeAuto     = "auto"
	SMTPTLSModeStartTLS = "starttls"
	SMTPTLSModeTLS      = "tls"
	SMTPTLSModeNone     = "none"
)

var validPlanes = map[string]struct{}{
	PlaneDelivery: {},
	PlaneAgent:    {},
	PlaneAdmin:    {},
	PlaneWorker:   {},
}

// Config holds all runtime configuration for OvertCMS Core.
type Config struct {
	DBDriver           string
	DBDSN              string
	DBMaxConns         int32
	DBMinConns         int32
	DBMaxConnLifetime  time.Duration
	DBMigrationTimeout time.Duration

	Planes []string

	Bind                  string
	DeliveryBind          string
	AgentBind             string
	AdminBind             string
	MetricsBind           string
	ShutdownPreDrainDelay time.Duration

	LogLevel  string
	LogFormat string

	DefaultSiteName     string
	DefaultSiteSlug     string
	DefaultSiteBaseURL  string
	DefaultSiteTimezone string
	DefaultBlueprint    string

	MediaDriver               string
	MediaLocalDir             string
	MediaMaxDirectBytes       int64
	MediaMaxPresignedBytes    int64
	MediaMaxTotalBytes        int64
	MediaMaxConcurrentStreams int
	MediaCDNURLTemplate       string

	S3Endpoint        string
	S3Region          string
	S3Bucket          string
	S3AccessKeyID     string
	S3SecretAccessKey string `json:"-"`
	S3ForcePathStyle  bool

	SecretKey             string `json:"-"`
	PreviousSecretKey     string `json:"-"`
	SetupToken            string `json:"-"`
	AuthRequired          bool
	DeliveryRequireAPIKey bool
	AccessTokenTTL        time.Duration
	RefreshTokenTTL       time.Duration
	StepUpMFATTL          time.Duration
	CookieSecure          bool
	WebAuthnRPID          string
	WebAuthnRPOrigin      string

	OIDCIssuer         string
	OIDCClientID       string
	OIDCClientSecret   string `json:"-"`
	OIDCRedirectURL    string
	OIDCAutoProvision  bool
	OIDCAllowedDomains []string

	RedisURL               string
	CDNPurgeWebhookURL     string
	CDNPurgeSecret         string `json:"-"`
	WorkerPollInterval     time.Duration
	WebhookAllowPrivateIPs bool

	SMTPHost     string
	SMTPPort     int
	SMTPUsername string
	SMTPPassword string `json:"-"`
	SMTPFrom     string
	SMTPTLSMode  string
	AdminBaseURL string

	TrustProxyHeaders bool
	TrustedProxyCIDRs []string

	ManagedMode         bool
	ManagedPlan         string
	ManagedDashboardURL string
	ManagedBridgeSecret string `json:"-"`
	ManagedProjectID    string
	// MaxUsers optionally caps active CMS seats (0 = unlimited, the default for self-hosted deployments).
	MaxUsers int
	// MaxSites optionally caps total sites inside this instance (0 = unlimited, the default for self-hosted deployments).
	MaxSites int

	// MCPOAuthEnabled enables opt-in single-instance OAuth 2.1 for self-hosted /mcp connectors.
	MCPOAuthEnabled bool
	// MCPOAuthIssuer optionally pins the public HTTPS base URL for OAuth 2.1 metadata (e.g. https://cms.example.com).
	MCPOAuthIssuer string
}

// DefaultTrustedProxyCIDRs returns a copy of the default private/loopback CIDRs
// trusted when TrustProxyHeaders is enabled.
func DefaultTrustedProxyCIDRs() []string {
	return []string{
		"127.0.0.1/32",
		"::1/128",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"fc00::/7",
	}
}

// Default returns the default single-node configuration.
func Default() Config {
	return Config{
		DBDriver:                  DriverSQLite,
		DBDSN:                     DefaultSQLiteDSN,
		DBMaxConns:                DefaultDBMaxConns,
		DBMinConns:                DefaultDBMinConns,
		DBMaxConnLifetime:         DefaultDBMaxConnLifetime,
		DBMigrationTimeout:        DefaultDBMigrationTimeout,
		Planes:                    []string{PlaneDelivery, PlaneAgent, PlaneAdmin, PlaneWorker},
		Bind:                      ":8080",
		MetricsBind:               "",
		ShutdownPreDrainDelay:     0,
		LogLevel:                  "info",
		LogFormat:                 "json",
		DefaultSiteName:           "Default Site",
		DefaultSiteSlug:           "default",
		DefaultSiteBaseURL:        "",
		DefaultSiteTimezone:       "UTC",
		DefaultBlueprint:          "",
		MediaDriver:               MediaDriverLocal,
		MediaLocalDir:             DefaultMediaLocalDir,
		MediaMaxDirectBytes:       DefaultMediaMaxDirectBytes,
		MediaMaxPresignedBytes:    DefaultMediaMaxPresignedBytes,
		MediaMaxConcurrentStreams: DefaultMediaMaxConcurrentStreams,
		MediaCDNURLTemplate:       "",
		S3Region:                  "us-east-1",
		AuthRequired:              true,
		DeliveryRequireAPIKey:     false,
		AccessTokenTTL:            DefaultAccessTokenTTL,
		RefreshTokenTTL:           DefaultRefreshTokenTTL,
		StepUpMFATTL:              DefaultStepUpMFATTL,
		CookieSecure:              true,
		WebAuthnRPID:              DefaultWebAuthnRPID,
		WebAuthnRPOrigin:          DefaultWebAuthnRPOrigin,
		WorkerPollInterval:        DefaultWorkerPollInterval,
		WebhookAllowPrivateIPs:    false,
		SMTPPort:                  DefaultSMTPPort,
		SMTPTLSMode:               SMTPTLSModeAuto,
		TrustProxyHeaders:         false,
		TrustedProxyCIDRs:         DefaultTrustedProxyCIDRs(),
	}
}

// HasPlane returns true if the given plane is enabled.
func (c Config) HasPlane(plane string) bool {
	for _, p := range c.Planes {
		if p == plane {
			return true
		}
	}
	return false
}

// PlaneBind returns the dedicated bind address for an HTTP plane, or "" if unset.
func (c Config) PlaneBind(plane string) string {
	switch plane {
	case PlaneDelivery:
		return c.DeliveryBind
	case PlaneAgent:
		return c.AgentBind
	case PlaneAdmin:
		return c.AdminBind
	default:
		return ""
	}
}

// IsSplitMode returns true when any enabled HTTP plane has a plane-specific bind address configured.
func (c Config) IsSplitMode() bool {
	for _, plane := range []string{PlaneDelivery, PlaneAgent, PlaneAdmin} {
		if c.HasPlane(plane) && c.PlaneBind(plane) != "" {
			return true
		}
	}
	return false
}

// SlogLevel maps LogLevel to slog.Level.
func (c Config) SlogLevel() slog.Level {
	switch c.LogLevel {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// NewLogger constructs a configured *slog.Logger writing to w.
func (c Config) NewLogger(w io.Writer) *slog.Logger {
	if w == nil {
		w = os.Stdout
	}
	opts := &slog.HandlerOptions{
		Level: c.SlogLevel(),
	}
	if c.LogFormat == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}
