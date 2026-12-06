package core

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

// CompleteManagedSSOLogin validates a short-lived single-use HS256 Managed Cloud SSO
// handoff token (signed with this instance's OVERTCMS_SECRET_KEY) and issues a normal
// Admin session for the matching active user.
//
// Only enabled when OVERTCMS_MANAGED_MODE=true.
func (e *Engine) CompleteManagedSSOLogin(ctx context.Context, rawToken, ipAddress, userAgent string) (*AuthResult, error) {
	if !e.cfg.ManagedMode {
		return nil, domain.ErrNotFound("managed_sso_disabled", "managed cloud SSO is not enabled on this instance")
	}
	tok := strings.TrimSpace(rawToken)
	if tok == "" {
		return nil, domain.ErrUnauthorizedCode("invalid_managed_sso_token", "missing managed SSO token")
	}

	now := e.now()
	claims, err := auth.ParseManagedSSOTokenWithKeys(tok, e.secretKey, e.previousSecretKey, now)
	if err != nil {
		return nil, domain.ErrUnauthorizedCode("invalid_managed_sso_token", "managed SSO token is invalid or expired")
	}

	// Single-use replay protection backed by the engine's ephemeral store (Redis or memory).
	ttl := time.Unix(claims.ExpiresAt, 0).UTC().Sub(now.UTC())
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	if e.ephemeralStore == nil {
		return nil, domain.ErrInternal("ephemeral store unavailable for managed SSO replay protection", nil)
	}
	claimed, setErr := e.ephemeralStore.SetNX(ctx, "managed_sso:jti:"+claims.JTI, []byte("1"), ttl+30*time.Second)
	if setErr != nil {
		return nil, domain.ErrInternal("failed to record managed SSO token consumption", setErr)
	}
	if !claimed {
		return nil, domain.ErrUnauthorizedCode("managed_sso_token_reused", "managed SSO token has already been used")
	}

	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}

	user, err := e.lookupActiveManagedSSOUser(ctx, org.ID, claims.Email, claims.FallbackEmail)
	if err != nil {
		return nil, err
	}

	res, err := e.issueSession(ctx, org, user, nil, ipAddress, userAgent, false)
	if err != nil {
		return nil, err
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
		Action:         "auth.managed_sso_login",
		ResourceType:   "user",
		ResourceID:     user.ID,
		DiffSummary:    map[string]any{"email": user.Email},
	})
	return res, nil
}

func (e *Engine) lookupActiveManagedSSOUser(ctx context.Context, orgID, email, fallbackEmail string) (*domain.User, error) {
	candidates := make([]string, 0, 2)
	if primary := strings.ToLower(strings.TrimSpace(email)); primary != "" {
		candidates = append(candidates, primary)
	}
	if fb := strings.ToLower(strings.TrimSpace(fallbackEmail)); fb != "" && (len(candidates) == 0 || candidates[0] != fb) {
		candidates = append(candidates, fb)
	}
	for _, candidate := range candidates {
		u, err := e.store.Users().GetByEmail(ctx, orgID, candidate)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return nil, domain.ErrInternal("failed to load user for managed SSO", err)
		}
		if u.Status != domain.UserStatusActive {
			continue
		}
		return u, nil
	}
	return nil, domain.ErrForbidden("managed_sso_user_not_found", "no active CMS user account matches this Cloud user")
}
