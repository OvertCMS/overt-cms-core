package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

// CreateAPIKeyInput configures creation of a new scoped programmatic API key.
type CreateAPIKeyInput struct {
	Name               string            `json:"name"`
	Env                string            `json:"env,omitempty"` // "live" (default) or "test"
	Preset             string            `json:"preset"`        // public_read | agent_drafter | agent_publisher | schema_admin
	Scopes             []string          `json:"scopes,omitempty"`
	AllowedPostTypes   map[string]string `json:"allowedPostTypes,omitempty"`
	AllowedIPs         []string          `json:"allowedIps,omitempty"`
	RateLimitRPM       int               `json:"rateLimitRpm,omitempty"`
	DailyWriteCap      int               `json:"dailyWriteCap,omitempty"`
	DailyMediaBytesCap int64             `json:"dailyMediaBytesCap,omitempty"`
	ExpiresAt          *time.Time        `json:"expiresAt,omitempty"`
}

// CreateAPIKeyResult returns the persisted APIKey metadata alongside the one-time plaintext key.
type CreateAPIKeyResult struct {
	APIKey       *domain.APIKey `json:"apiKey"`
	PlaintextKey string         `json:"plaintextKey"`
}

// CreateAPIKey creates and persists a scoped API key, returning the plaintext secret ONCE.
func (e *Engine) CreateAPIKey(ctx context.Context, siteSlug string, actor domain.Actor, input CreateAPIKeyInput) (*CreateAPIKeyResult, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}

	issues := make([]domain.ValidationIssue, 0)

	name := strings.TrimSpace(input.Name)
	if name == "" {
		issues = append(issues, domain.ValidationIssue{
			Field:   "name",
			Label:   "API Key Name",
			Code:    "required",
			Message: "name is required",
		})
	} else if len(name) > 200 {
		issues = append(issues, domain.ValidationIssue{
			Field:   "name",
			Label:   "API Key Name",
			Code:    "max_length",
			Message: "name must be at most 200 characters",
		})
	}

	env := strings.TrimSpace(input.Env)
	if env == "" {
		env = auth.APIKeyEnvLive
	}
	if env != auth.APIKeyEnvLive && env != auth.APIKeyEnvTest {
		issues = append(issues, domain.ValidationIssue{
			Field:   "env",
			Label:   "Environment",
			Code:    "invalid_enum",
			Message: fmt.Sprintf("env must be %q or %q", auth.APIKeyEnvLive, auth.APIKeyEnvTest),
		})
	}

	preset := strings.TrimSpace(input.Preset)
	defaultScopes, ok := auth.PresetScopes(preset)
	if !ok {
		issues = append(issues, domain.ValidationIssue{
			Field:   "preset",
			Label:   "Preset",
			Code:    "invalid_enum",
			Message: fmt.Sprintf("invalid preset %q", preset),
			Constraint: map[string]any{
				"allowedValues": []string{
					auth.PresetPublicRead,
					auth.PresetAgentDrafter,
					auth.PresetAgentPublisher,
					auth.PresetSchemaAdmin,
				},
			},
		})
	}

	scopes := defaultScopes
	if len(input.Scopes) > 0 {
		cleaned := make([]string, 0, len(input.Scopes))
		seen := make(map[string]struct{}, len(input.Scopes))
		for _, s := range input.Scopes {
			t := strings.TrimSpace(s)
			if t == "" {
				issues = append(issues, domain.ValidationIssue{
					Field:   "scopes",
					Label:   "Scopes",
					Code:    "invalid_enum",
					Message: "API key scope must not be empty",
				})
				continue
			}
			if !auth.IsValidAPIKeyScope(t) {
				issues = append(issues, domain.ValidationIssue{
					Field:   "scopes",
					Label:   "Scopes",
					Code:    "invalid_enum",
					Message: fmt.Sprintf("invalid API key scope %q", t),
				})
				continue
			}
			if ok && !auth.PresetContainsScope(preset, t) {
				issues = append(issues, domain.ValidationIssue{
					Field:   "scopes",
					Label:   "Scopes",
					Code:    "scope_exceeds_preset",
					Message: fmt.Sprintf("API key scope %q is not permitted by preset %q", t, preset),
				})
				continue
			}
			if _, dup := seen[t]; dup {
				continue
			}
			seen[t] = struct{}{}
			cleaned = append(cleaned, t)
		}
		if len(cleaned) == 0 && len(issues) == 0 {
			issues = append(issues, domain.ValidationIssue{
				Field:   "scopes",
				Label:   "Scopes",
				Code:    "required",
				Message: "scopes must contain at least one valid scope",
			})
		}
		scopes = cleaned
	}

	allowedPT := map[string]string{}
	for pt, level := range input.AllowedPostTypes {
		ptKey := strings.TrimSpace(pt)
		lvl := strings.TrimSpace(level)
		if ptKey == "" || (lvl != "read" && lvl != "write") {
			issues = append(issues, domain.ValidationIssue{
				Field:   "allowedPostTypes",
				Label:   "Allowed Post Types",
				Code:    "invalid_value",
				Message: fmt.Sprintf("invalid post type rule %q: %q (must be \"read\" or \"write\")", pt, level),
			})
			continue
		}
		allowedPT[ptKey] = lvl
	}

	if err := auth.ValidateAllowedIPs(input.AllowedIPs); err != nil {
		issues = append(issues, domain.ValidationIssue{
			Field:   "allowedIps",
			Label:   "Allowed IPs",
			Code:    "invalid_cidr",
			Message: err.Error(),
		})
	}

	if input.RateLimitRPM < 0 {
		issues = append(issues, domain.ValidationIssue{
			Field:   "rateLimitRpm",
			Label:   "Rate Limit RPM",
			Code:    "min",
			Message: "rateLimitRpm must be non-negative",
		})
	}
	if input.DailyWriteCap < 0 {
		issues = append(issues, domain.ValidationIssue{
			Field:   "dailyWriteCap",
			Label:   "Daily Write Cap",
			Code:    "min",
			Message: "dailyWriteCap must be non-negative",
		})
	}
	if input.DailyMediaBytesCap < 0 {
		issues = append(issues, domain.ValidationIssue{
			Field:   "dailyMediaBytesCap",
			Label:   "Daily Media Bytes Cap",
			Code:    "min",
			Message: "dailyMediaBytesCap must be non-negative",
		})
	}

	now := e.now()
	var expiresAt *time.Time
	if input.ExpiresAt != nil {
		u := input.ExpiresAt.UTC()
		if !u.After(now) {
			issues = append(issues, domain.ValidationIssue{
				Field:   "expiresAt",
				Label:   "Expires At",
				Code:    "invalid_time",
				Message: "expiresAt must be in the future",
			})
		} else {
			expiresAt = &u
		}
	}

	if len(issues) > 0 {
		return nil, domain.ErrValidation("api key validation failed", issues...)
	}

	generated, err := auth.GenerateAPIKey(env, e.secretKey)
	if err != nil {
		return nil, domain.ErrInternal("failed to generate api key", err)
	}

	allowedIPs := make([]string, 0, len(input.AllowedIPs))
	for _, ip := range input.AllowedIPs {
		allowedIPs = append(allowedIPs, strings.TrimSpace(ip))
	}

	key := &domain.APIKey{
		ID:                 domain.NewID(),
		SiteID:             site.ID,
		Name:               name,
		KeyPrefix:          generated.KeyPrefix,
		SecretHash:         generated.SecretHash,
		Preset:             preset,
		Scopes:             scopes,
		AllowedPostTypes:   allowedPT,
		AllowedIPs:         allowedIPs,
		RateLimitRPM:       input.RateLimitRPM,
		DailyWriteCap:      input.DailyWriteCap,
		DailyMediaBytesCap: input.DailyMediaBytesCap,
		ExpiresAt:          expiresAt,
		CreatedBy:          actor.ID,
		CreatedAt:          now,
	}

	if err := e.store.APIKeys().Create(ctx, key); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, domain.ErrConflict("api_key_conflict", "api key conflict")
		}
		return nil, domain.ErrInternal("failed to store api key", err)
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "api_key.created",
		ResourceType:   "api_key",
		ResourceID:     key.ID,
		DiffSummary: map[string]any{
			"name":             key.Name,
			"keyPrefix":        key.KeyPrefix,
			"preset":           key.Preset,
			"allowedPostTypes": key.AllowedPostTypes,
		},
	})

	return &CreateAPIKeyResult{
		APIKey:       key,
		PlaintextKey: generated.Plaintext,
	}, nil
}

// ListAPIKeys returns all API keys for a site (never returning secret or secret hash).
func (e *Engine) ListAPIKeys(ctx context.Context, siteSlug string) ([]domain.APIKey, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	keys, err := e.store.APIKeys().ListBySite(ctx, site.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list api keys", err)
	}
	return keys, nil
}

// RevokeAPIKey immediately revokes an API key by ID and emits an audit event on the actual active -> revoked transition.
func (e *Engine) RevokeAPIKey(ctx context.Context, siteSlug, keyID string, actor domain.Actor) error {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return err
	}
	revokedNow, err := e.store.APIKeys().RevokeAtomic(ctx, site.ID, keyID, e.now())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("api_key_not_found", fmt.Sprintf("api key %q not found", keyID))
		}
		return domain.ErrInternal("failed to revoke api key", err)
	}

	if revokedNow {
		e.RecordAudit(ctx, AuditEvent{
			OrganizationID: site.OrganizationID,
			SiteID:         site.ID,
			Actor:          actor,
			Action:         "api_key.revoked",
			ResourceType:   "api_key",
			ResourceID:     keyID,
		})
	}
	return nil
}

// AuthenticateAPIKey validates a plaintext API key, verifies its HMAC-SHA-256 hash in constant time,
// checks revocation, expiration, and IP/CIDR allowlist, and safely updates last_used_at.
func (e *Engine) AuthenticateAPIKey(ctx context.Context, plaintext, remoteIP string) (*domain.APIKey, error) {
	prefix, providedHash, ok := auth.ParseAndHashAPIKey(plaintext, e.secretKey)
	if !ok {
		return nil, domain.ErrUnauthorizedCode("invalid_api_key", "invalid API key format")
	}

	key, err := e.store.APIKeys().GetByPrefix(ctx, prefix)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrUnauthorizedCode("invalid_api_key", "invalid API key")
		}
		return nil, domain.ErrInternal("failed to verify api key", err)
	}

	matchedCurrent := auth.VerifyAPIKeyHash(providedHash, key.SecretHash)
	matchedPrevious := false
	if !matchedCurrent && len(e.previousSecretKey) > 0 {
		if _, prevHash, prevOK := auth.ParseAndHashAPIKey(plaintext, e.previousSecretKey); prevOK {
			matchedPrevious = auth.VerifyAPIKeyHash(prevHash, key.SecretHash)
		}
	}
	if !matchedCurrent && !matchedPrevious {
		return nil, domain.ErrUnauthorizedCode("invalid_api_key", "invalid API key")
	}
	if key.RevokedAt != nil {
		return nil, domain.ErrUnauthorizedCode("api_key_revoked", "API key has been revoked")
	}
	if strings.TrimSpace(key.SiteID) != "" {
		if _, siteErr := e.store.Sites().GetByID(ctx, key.SiteID); siteErr != nil {
			if errors.Is(siteErr, store.ErrNotFound) {
				return nil, domain.ErrUnauthorizedCode("site_unavailable", "API key belongs to a trashed or unavailable site")
			}
			return nil, domain.ErrInternal("failed to verify site availability for api key", siteErr)
		}
	}
	now := e.now()
	if key.ExpiresAt != nil && !key.ExpiresAt.After(now) {
		return nil, domain.ErrUnauthorizedCode("api_key_expired", "API key has expired")
	}
	if !auth.MatchesAllowedIPs(remoteIP, key.AllowedIPs) {
		return nil, domain.ErrForbidden("ip_not_allowed", "client IP address is not in this API key's allowedIps list")
	}
	if matchedPrevious {
		// Lazily migrate the stored HMAC-SHA256 hash to the active secret key via CAS
		// so subsequent authentications succeed after OVERTCMS_PREVIOUS_SECRET_KEY is removed.
		if rotated, rotErr := e.store.APIKeys().RotateSecretHash(ctx, key.ID, key.SecretHash, providedHash); rotErr != nil {
			if e.logger != nil {
				e.logger.Warn("failed to lazily rotate api key secret hash",
					"api_key_id", key.ID,
					"error", rotErr,
				)
			}
		} else if rotated {
			key.SecretHash = providedHash
		}
	}

	// Throttle last_used_at DB writes to at most once per minute per key.
	if key.LastUsedAt == nil || now.Sub(*key.LastUsedAt) >= time.Minute {
		// Safely record last_used_at without failing the authenticated request if the touch fails.
		_ = e.store.APIKeys().TouchLastUsed(ctx, key.ID, now)
		key.LastUsedAt = &now
	}
	return key, nil
}

// CheckAPIKeyRateLimit checks the per-key sliding-window RPM quota.
func (e *Engine) CheckAPIKeyRateLimit(ctx context.Context, key *domain.APIKey) (int, error) {
	if key == nil || key.RateLimitRPM <= 0 || e.rateLimiter == nil {
		return 0, nil
	}
	allowed, retryAfter := e.rateLimiter.AllowRequest(ctx, key.ID, key.RateLimitRPM)
	if !allowed {
		e.RecordRateLimitDecision("deny")
		return retryAfter, domain.ErrRateLimited(fmt.Sprintf("API key rate limit (%d req/min) exceeded", key.RateLimitRPM))
	}
	e.RecordRateLimitDecision("allow")
	return 0, nil
}

// CheckAuthRateLimit enforces a sliding-window RPM limit for authentication endpoints
// keyed by bucket (e.g. "login", "refresh", "mfa") and subject (e.g. IP or email).
func (e *Engine) CheckAuthRateLimit(ctx context.Context, bucket, subject string, rpm int) (int, error) {
	if rpm <= 0 || e.rateLimiter == nil {
		return 0, nil
	}
	bucket = strings.TrimSpace(bucket)
	subject = strings.TrimSpace(subject)
	if bucket == "" || subject == "" {
		return 0, nil
	}
	key := "auth:" + bucket + ":" + subject
	allowed, retryAfter := e.rateLimiter.AllowRequest(ctx, key, rpm)
	if !allowed {
		e.RecordRateLimitDecision("deny")
		return retryAfter, domain.ErrRateLimited(fmt.Sprintf("too many %s attempts; retry after %d seconds", bucket, retryAfter))
	}
	e.RecordRateLimitDecision("allow")
	return 0, nil
}

// CheckAPIKeyDailyWrite enforces the per-key daily write count cap.
func (e *Engine) CheckAPIKeyDailyWrite(ctx context.Context, key *domain.APIKey) error {
	return e.CheckAPIKeyDailyWriteN(ctx, key, 1)
}

// CheckAPIKeyDailyWriteN atomically charges count writes against the per-key daily write count cap.
func (e *Engine) CheckAPIKeyDailyWriteN(ctx context.Context, key *domain.APIKey, count int) error {
	if key == nil || key.DailyWriteCap <= 0 || count <= 0 || e.rateLimiter == nil {
		return nil
	}
	if !e.rateLimiter.AllowDailyWriteN(ctx, key.ID, count, key.DailyWriteCap) {
		e.RecordRateLimitDecision("deny")
		return domain.ErrRateLimited(fmt.Sprintf("API key daily write cap (%d) exceeded", key.DailyWriteCap))
	}
	e.RecordRateLimitDecision("allow")
	return nil
}

// CheckAPIKeyDailyMediaBytes enforces the per-key daily media byte upload cap.
func (e *Engine) CheckAPIKeyDailyMediaBytes(ctx context.Context, key *domain.APIKey, bytes int64) error {
	if key == nil || key.DailyMediaBytesCap <= 0 || e.rateLimiter == nil {
		return nil
	}
	if !e.rateLimiter.AllowDailyMediaBytes(ctx, key.ID, bytes, key.DailyMediaBytesCap) {
		e.RecordRateLimitDecision("deny")
		return domain.ErrRateLimited(fmt.Sprintf("API key daily media quota (%d bytes) exceeded", key.DailyMediaBytesCap))
	}
	e.RecordRateLimitDecision("allow")
	return nil
}

// SetAgentWritesPaused toggles a site's instant agent_writes_paused kill switch and logs an audit event.
func (e *Engine) SetAgentWritesPaused(ctx context.Context, siteSlug string, actor domain.Actor, paused bool) (*domain.Site, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	now := e.now()
	killSwitchChanged, err := e.store.Sites().SetAgentWritesPausedAtomic(ctx, site.ID, paused, now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("site_not_found", fmt.Sprintf("site %q not found", siteSlug))
		}
		return nil, domain.ErrInternal("failed to update agent_writes_paused", err)
	}
	site.AgentWritesPaused = paused
	if !killSwitchChanged {
		return site, nil
	}
	site.UpdatedAt = now

	action := "site.agent_writes_resumed"
	if paused {
		action = "site.agent_writes_paused"
	}
	actorCtx := WithActor(ctx, actor)
	e.RecordAudit(actorCtx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         action,
		ResourceType:   "site",
		ResourceID:     site.ID,
		DiffSummary: map[string]any{
			"slug":              site.Slug,
			"agentWritesPaused": site.AgentWritesPaused,
		},
	})
	e.InvalidateDeliveryCache(ctx, "site:"+site.Slug)
	e.notifyAgentKillSwitch(actorCtx, site, site.AgentWritesPaused)
	return site, nil
}
