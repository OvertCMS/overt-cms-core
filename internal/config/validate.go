package config

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	slugPattern       = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	oidcDomainPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$`)
)

// Validate checks all configuration invariants strictly.
func (c Config) Validate() error {
	switch c.DBDriver {
	case DriverSQLite, DriverPostgres:
	default:
		return fmt.Errorf("invalid db driver %q: must be sqlite or postgres", c.DBDriver)
	}

	if strings.TrimSpace(c.DBDSN) == "" {
		return fmt.Errorf("db dsn must not be empty for driver %q", c.DBDriver)
	}
	if c.DBDriver == DriverSQLite {
		if scheme, hasScheme := extractURLScheme(c.DBDSN); hasScheme && !strings.EqualFold(scheme, "file") {
			hint := ""
			if strings.EqualFold(scheme, "postgres") || strings.EqualFold(scheme, "postgresql") {
				hint = "; set --db-driver=postgres (or OVERTCMS_DB_DRIVER=postgres)"
			}
			return fmt.Errorf("db dsn uses %q scheme, which is incompatible with db driver %q%s", scheme+"://", c.DBDriver, hint)
		}
	}
	if c.DBMaxConns < 0 {
		return fmt.Errorf("invalid db max conns %d: must be >= 0", c.DBMaxConns)
	}
	if c.DBMinConns < 0 {
		return fmt.Errorf("invalid db min conns %d: must be >= 0", c.DBMinConns)
	}
	if c.DBMaxConns > 0 && c.DBMinConns > c.DBMaxConns {
		return fmt.Errorf("invalid db min conns %d: must not exceed db max conns %d", c.DBMinConns, c.DBMaxConns)
	}
	if c.DBMaxConnLifetime < 0 {
		return fmt.Errorf("invalid db max conn lifetime %s: must be >= 0", c.DBMaxConnLifetime)
	}
	if c.DBMigrationTimeout <= 0 {
		return fmt.Errorf("invalid db migration timeout %s: must be positive", c.DBMigrationTimeout)
	}
	if c.ShutdownPreDrainDelay < 0 {
		return fmt.Errorf("invalid shutdown pre-drain delay %s: must be >= 0", c.ShutdownPreDrainDelay)
	}

	if len(c.Planes) == 0 {
		return errors.New("at least one plane must be enabled")
	}
	for _, p := range c.Planes {
		if _, ok := validPlanes[p]; !ok {
			return fmt.Errorf("invalid plane %q: must be one of delivery, agent, admin, worker", p)
		}
	}

	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid log level %q: must be debug, info, warn, or error", c.LogLevel)
	}

	switch c.LogFormat {
	case "json", "text":
	default:
		return fmt.Errorf("invalid log format %q: must be json or text", c.LogFormat)
	}

	if strings.TrimSpace(c.DefaultSiteName) == "" {
		return errors.New("default site name must not be empty")
	}
	if c.MaxUsers < 0 {
		return fmt.Errorf("invalid max-users %d: must be >= 0", c.MaxUsers)
	}
	if c.MaxSites < 0 {
		return fmt.Errorf("invalid max-sites %d: must be >= 0", c.MaxSites)
	}
	if !slugPattern.MatchString(c.DefaultSiteSlug) {
		return fmt.Errorf("invalid default site slug %q: must match ^[a-z0-9]+(?:-[a-z0-9]+)*$", c.DefaultSiteSlug)
	}
	if strings.TrimSpace(c.DefaultSiteTimezone) == "" {
		return errors.New("default site timezone must not be empty")
	}
	if _, err := time.LoadLocation(c.DefaultSiteTimezone); err != nil {
		return fmt.Errorf("invalid default site timezone %q: %w", c.DefaultSiteTimezone, err)
	}
	if c.DefaultSiteBaseURL != "" {
		if err := ValidateBaseURL(c.DefaultSiteBaseURL); err != nil {
			return fmt.Errorf("invalid default site base url %q: %w", c.DefaultSiteBaseURL, err)
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.DefaultBlueprint)) {
	case "", "blank", "editorial-blog", "docs-hub", "company-marketing":
	default:
		return fmt.Errorf("invalid default blueprint %q: must be one of blank, editorial-blog, docs-hub, company-marketing", c.DefaultBlueprint)
	}

	if c.ManagedDashboardURL != "" {
		if err := ValidateBaseURL(c.ManagedDashboardURL); err != nil {
			return fmt.Errorf("invalid managed dashboard url %q: %w", c.ManagedDashboardURL, err)
		}
	}

	if err := c.validateBinds(); err != nil {
		return err
	}

	if err := c.validateMedia(); err != nil {
		return err
	}

	if err := c.validateWorkerAndCache(); err != nil {
		return err
	}

	if err := c.validateAuth(); err != nil {
		return err
	}

	if err := c.validateSMTP(); err != nil {
		return err
	}

	if err := validateTrustedProxyCIDRs(c.TrustedProxyCIDRs); err != nil {
		return err
	}

	return nil
}

func validateTrustedProxyCIDRs(cidrs []string) error {
	for _, raw := range cidrs {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			return errors.New("trusted proxy cidr must not be empty")
		}
		if _, err := netip.ParsePrefix(entry); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(entry); err == nil {
			continue
		}
		return fmt.Errorf("invalid trusted proxy cidr/ip %q", raw)
	}
	return nil
}

func (c Config) validateSMTP() error {
	if c.AdminBaseURL != "" {
		if err := ValidateBaseURL(c.AdminBaseURL); err != nil {
			return fmt.Errorf("invalid admin base url %q: %w", c.AdminBaseURL, err)
		}
	}
	if strings.TrimSpace(c.SMTPHost) == "" {
		return nil
	}
	if strings.ContainsAny(c.SMTPHost, " \t\r\n") {
		return errors.New("invalid smtp host: must not contain whitespace")
	}
	if c.SMTPPort < 1 || c.SMTPPort > 65535 {
		return fmt.Errorf("invalid smtp port %d: must be between 1 and 65535", c.SMTPPort)
	}
	if strings.TrimSpace(c.SMTPFrom) == "" {
		return errors.New("smtp from address must not be empty when smtp host is configured")
	}
	if strings.ContainsAny(c.SMTPFrom, "\r\n") {
		return errors.New("invalid smtp from address: must not contain CR or LF")
	}
	if _, err := mail.ParseAddress(c.SMTPFrom); err != nil {
		return fmt.Errorf("invalid smtp from address %q: %w", c.SMTPFrom, err)
	}
	switch strings.ToLower(strings.TrimSpace(c.SMTPTLSMode)) {
	case SMTPTLSModeAuto, SMTPTLSModeStartTLS, SMTPTLSModeTLS, SMTPTLSModeNone:
	default:
		return fmt.Errorf("invalid smtp tls mode %q: must be auto, starttls, tls, or none", c.SMTPTLSMode)
	}
	return nil
}

func (c Config) validateWorkerAndCache() error {
	if c.RedisURL != "" {
		safeRedis := redactURLForError(c.RedisURL)
		if strings.ContainsAny(c.RedisURL, " \t\r\n") {
			return errors.New("invalid redis url: must not contain whitespace")
		}
		u, err := url.Parse(c.RedisURL)
		if err != nil {
			return fmt.Errorf("invalid redis url %q: malformed url", safeRedis)
		}
		if u.Scheme != "redis" && u.Scheme != "rediss" {
			return fmt.Errorf("invalid redis url %q: scheme must be redis or rediss", safeRedis)
		}
		if u.Hostname() == "" {
			return fmt.Errorf("invalid redis url %q: host must not be empty", safeRedis)
		}
		if p := u.Port(); p != "" {
			portNum, pErr := strconv.Atoi(p)
			if pErr != nil || portNum < 1 || portNum > 65535 {
				return fmt.Errorf("invalid redis url %q: invalid port %q", safeRedis, p)
			}
		}
		trimmedPath := strings.TrimPrefix(strings.TrimSpace(u.Path), "/")
		if trimmedPath != "" {
			if strings.Contains(trimmedPath, "/") {
				return fmt.Errorf("invalid redis url %q: invalid db index %q", safeRedis, trimmedPath)
			}
			dbIdx, dbErr := strconv.Atoi(trimmedPath)
			if dbErr != nil || dbIdx < 0 {
				return fmt.Errorf("invalid redis url %q: invalid db index %q", safeRedis, trimmedPath)
			}
		}
	}
	if c.CDNPurgeWebhookURL != "" {
		if err := ValidateBaseURL(c.CDNPurgeWebhookURL); err != nil {
			return fmt.Errorf("invalid cdn purge webhook url %q: %w", redactURLForError(c.CDNPurgeWebhookURL), err)
		}
	}
	if c.WorkerPollInterval <= 0 {
		return errors.New("worker poll interval must be positive")
	}
	if c.WorkerPollInterval < 100*time.Millisecond {
		return errors.New("worker poll interval must be at least 100ms")
	}
	return nil
}

func (c Config) validateAuth() error {
	if c.SetupToken != "" && len(c.SetupToken) < 32 {
		return errors.New("setup token must be at least 32 bytes when configured")
	}
	if c.SecretKey != "" {
		if len(strings.TrimSpace(c.SecretKey)) < MinSecretKeyBytes {
			return fmt.Errorf("secret key must be at least %d bytes when configured (non-whitespace)", MinSecretKeyBytes)
		}
	} else if c.AuthRequired && (c.DBDriver == DriverPostgres || strings.TrimSpace(c.RedisURL) != "") {
		return errors.New("secret key is required when auth is enabled with postgres or redis")
	}
	if c.PreviousSecretKey != "" {
		if len(strings.TrimSpace(c.PreviousSecretKey)) < MinSecretKeyBytes {
			return fmt.Errorf("previous secret key must be at least %d bytes when configured (non-whitespace)", MinSecretKeyBytes)
		}
	}
	if c.AccessTokenTTL <= 0 {
		return errors.New("access token ttl must be positive")
	}
	if c.RefreshTokenTTL <= 0 {
		return errors.New("refresh token ttl must be positive")
	}
	if c.StepUpMFATTL <= 0 {
		return errors.New("step-up mfa ttl must be positive")
	}
	if strings.TrimSpace(c.WebAuthnRPID) == "" {
		return errors.New("webauthn rp id must not be empty")
	}
	if c.WebAuthnRPOrigin != "" {
		scheme, host, err := ValidateCanonicalOrigin(c.WebAuthnRPOrigin)
		if err != nil {
			return fmt.Errorf("invalid webauthn rp origin %q: %w", c.WebAuthnRPOrigin, err)
		}
		if c.CookieSecure && scheme == "http" && !isLoopbackHostname(host) {
			return fmt.Errorf("invalid webauthn rp origin %q: https scheme required when cookie-secure is enabled for non-loopback origins", c.WebAuthnRPOrigin)
		}
	}
	if c.OIDCIssuer != "" {
		if err := ValidateBaseURL(c.OIDCIssuer); err != nil {
			return fmt.Errorf("invalid oidc issuer %q: %w", redactURLForError(c.OIDCIssuer), err)
		}
		if strings.TrimSpace(c.OIDCClientID) == "" {
			return errors.New("oidc client id must not be empty when oidc issuer is configured")
		}
		if strings.TrimSpace(c.OIDCRedirectURL) == "" {
			return errors.New("oidc redirect url must not be empty when oidc issuer is configured")
		}
		if err := ValidateBaseURL(c.OIDCRedirectURL); err != nil {
			return fmt.Errorf("invalid oidc redirect url %q: %w", redactURLForError(c.OIDCRedirectURL), err)
		}
	}
	if err := validateOIDCAllowedDomains(c.OIDCAllowedDomains); err != nil {
		return err
	}
	return nil
}

func validateOIDCAllowedDomains(domains []string) error {
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" {
			return errors.New("oidc allowed domain must not be empty")
		}
		if !oidcDomainPattern.MatchString(d) {
			return fmt.Errorf("invalid oidc allowed domain %q: must be a valid DNS domain name", raw)
		}
	}
	return nil
}

func (c Config) validateMedia() error {
	driver := c.MediaDriver
	if driver == "" {
		driver = MediaDriverLocal
	}
	switch driver {
	case MediaDriverLocal:
		if strings.TrimSpace(c.MediaLocalDir) == "" {
			return errors.New("media local dir must not be empty when media driver is local")
		}
	case MediaDriverS3:
		if strings.TrimSpace(c.S3Bucket) == "" {
			return errors.New("s3 bucket must not be empty when media driver is s3")
		}
		if strings.TrimSpace(c.S3AccessKeyID) == "" {
			return errors.New("s3 access key id must not be empty when media driver is s3")
		}
		if strings.TrimSpace(c.S3SecretAccessKey) == "" {
			return errors.New("s3 secret access key must not be empty when media driver is s3")
		}
		if c.S3Endpoint != "" {
			if err := ValidateBaseURL(c.S3Endpoint); err != nil {
				return fmt.Errorf("invalid s3 endpoint %q: %w", redactURLForError(c.S3Endpoint), err)
			}
		}
	default:
		return fmt.Errorf("invalid media driver %q: must be local or s3", c.MediaDriver)
	}

	if c.MediaMaxDirectBytes <= 0 {
		return errors.New("media max direct bytes must be positive")
	}
	if c.MediaMaxPresignedBytes <= 0 {
		return errors.New("media max presigned bytes must be positive")
	}
	if c.MediaMaxTotalBytes < 0 {
		return errors.New("media max total bytes must be non-negative")
	}
	if c.MediaMaxConcurrentStreams <= 0 {
		return errors.New("media max concurrent streams must be positive")
	}
	if c.MediaCDNURLTemplate != "" {
		if strings.ContainsAny(c.MediaCDNURLTemplate, " \t\r\n") {
			return errors.New("media cdn url template must not contain whitespace")
		}
		if strings.HasPrefix(c.MediaCDNURLTemplate, "//") {
			return errors.New("media cdn url template must not be protocol-relative (//)")
		}
		if !strings.HasPrefix(c.MediaCDNURLTemplate, "http://") &&
			!strings.HasPrefix(c.MediaCDNURLTemplate, "https://") &&
			!strings.HasPrefix(c.MediaCDNURLTemplate, "/") {
			return errors.New("media cdn url template must start with http://, https://, or /")
		}
	}
	return nil
}

type normalizedBind struct {
	name       string
	raw        string
	host       string
	port       int
	isWildcard bool
}

func (a normalizedBind) collidesWith(b normalizedBind) bool {
	if a.port == 0 || b.port == 0 || a.port != b.port {
		return false
	}
	return a.isWildcard || b.isWildcard || a.host == b.host
}

func (c Config) validateBinds() error {
	if c.Bind != "" {
		if _, err := parseNormalizedBind("combined", c.Bind); err != nil {
			return fmt.Errorf("invalid bind address %q: %w", c.Bind, err)
		}
	}

	separate := []struct {
		name string
		addr string
	}{
		{name: PlaneDelivery, addr: c.DeliveryBind},
		{name: PlaneAgent, addr: c.AgentBind},
		{name: PlaneAdmin, addr: c.AdminBind},
	}

	activeBinds := make([]normalizedBind, 0, 5)
	for _, s := range separate {
		if s.addr == "" {
			continue
		}
		nb, err := parseNormalizedBind(s.name, s.addr)
		if err != nil {
			return fmt.Errorf("invalid %s bind address %q: %w", s.name, s.addr, err)
		}
		// Only enforce bind collision checks for enabled planes; disabled planes are never bound.
		if !c.HasPlane(s.name) {
			continue
		}
		for _, prev := range activeBinds {
			if nb.collidesWith(prev) {
				return fmt.Errorf("duplicate bind address %q configured for %s and %s", s.addr, prev.name, s.name)
			}
		}
		activeBinds = append(activeBinds, nb)
	}

	needsCombined := false
	for _, plane := range []string{PlaneDelivery, PlaneAgent, PlaneAdmin} {
		if !c.HasPlane(plane) {
			continue
		}
		if c.PlaneBind(plane) == "" {
			needsCombined = true
		}
	}

	if needsCombined {
		if c.Bind == "" {
			return errors.New("bind address must not be empty when HTTP planes share the combined listener")
		}
		nbCombined, err := parseNormalizedBind("combined", c.Bind)
		if err != nil {
			return fmt.Errorf("invalid bind address %q: %w", c.Bind, err)
		}
		for _, prev := range activeBinds {
			if nbCombined.collidesWith(prev) {
				return fmt.Errorf("duplicate bind address %q configured for combined listener and %s", c.Bind, prev.name)
			}
		}
		activeBinds = append(activeBinds, nbCombined)
	}

	if c.MetricsBind != "" {
		nbMetrics, err := parseNormalizedBind("metrics", c.MetricsBind)
		if err != nil {
			return fmt.Errorf("invalid metrics bind address %q: %w", c.MetricsBind, err)
		}
		for _, prev := range activeBinds {
			if nbMetrics.collidesWith(prev) {
				return fmt.Errorf("duplicate bind address %q configured for %s and metrics", c.MetricsBind, prev.name)
			}
		}
	}

	return nil
}

// parseNormalizedBind validates host:port syntax and canonicalizes IPv4/IPv6/wildcard addresses
// for accurate bind-collision detection. Ephemeral port 0 never collides because the OS assigns
// distinct ports to each listener.
func parseNormalizedBind(name, addr string) (normalizedBind, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return normalizedBind{}, err
	}
	if port == "" {
		return normalizedBind{}, errors.New("port must not be empty")
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 0 || portNum > 65535 {
		return normalizedBind{}, fmt.Errorf("invalid port %q (must be 0-65535)", port)
	}
	trimmedHost := strings.TrimSpace(host)
	if trimmedHost == "" {
		return normalizedBind{name: name, raw: addr, host: "*", port: portNum, isWildcard: true}, nil
	}
	if ip, ipErr := netip.ParseAddr(trimmedHost); ipErr == nil {
		ip = ip.Unmap()
		if ip.IsUnspecified() {
			return normalizedBind{name: name, raw: addr, host: "*", port: portNum, isWildcard: true}, nil
		}
		return normalizedBind{name: name, raw: addr, host: ip.String(), port: portNum}, nil
	}
	return normalizedBind{name: name, raw: addr, host: strings.ToLower(trimmedHost), port: portNum}, nil
}

// ValidateCanonicalOrigin checks that raw is strictly a canonical "scheme://host[:port]"
// origin (http or https, non-empty host, no userinfo/path/query/fragment/whitespace).
func ValidateCanonicalOrigin(raw string) (scheme string, hostname string, err error) {
	if strings.ContainsAny(raw, " \t\r\n") {
		return "", "", errors.New("must not contain whitespace")
	}
	if strings.ContainsAny(raw, "?#") {
		return "", "", errors.New("origin must not contain query or fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", err
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", errors.New("scheme must be http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", "", errors.New("host must not be empty")
	}
	if u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "", errors.New("origin must not contain userinfo, path, trailing slash, query, or fragment")
	}
	return scheme, strings.ToLower(u.Hostname()), nil
}

func isLoopbackHostname(hostname string) bool {
	h := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(hostname), "]"), "[")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

// ValidateBaseURL checks that a non-empty base URL is a valid http or https URL
// with a host and no whitespace.
func ValidateBaseURL(raw string) error {
	if strings.ContainsAny(raw, " \t\r\n") {
		return errors.New("must not contain whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("malformed url")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("scheme must be http or https")
	}
	if u.Host == "" {
		return errors.New("host must not be empty")
	}
	return nil
}

// extractURLScheme returns (scheme, true) if raw starts with an RFC 3986 scheme followed by "://".
func extractURLScheme(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	idx := strings.Index(s, "://")
	if idx <= 0 {
		return "", false
	}
	scheme := s[:idx]
	for i := 0; i < len(scheme); i++ {
		c := scheme[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if i == 0 {
			if !isLetter {
				return "", false
			}
			continue
		}
		isValid := isLetter || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'
		if !isValid {
			return "", false
		}
	}
	return strings.ToLower(scheme), true
}

// redactURLForError strips any embedded userinfo credentials (e.g. redis://:pass@host)
// before formatting a URL into a validation error message.
func redactURLForError(raw string) string {
	s := strings.TrimSpace(raw)
	if u, err := url.Parse(s); err == nil && u.User != nil {
		u.User = url.UserPassword("REDACTED", "REDACTED")
		return u.String()
	}
	if idx := strings.Index(s, "://"); idx > 0 {
		rest := s[idx+3:]
		if at := strings.Index(rest, "@"); at >= 0 {
			return s[:idx+3] + "REDACTED@" + rest[at+1:]
		}
	}
	return s
}
