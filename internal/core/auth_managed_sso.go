package core

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

const (
	managedSSOFamilyPrefix = "msso:"
)

func managedSSOSubjectTag(cloudUserID, email string) string {
	if id := strings.TrimSpace(cloudUserID); id != "" {
		return "uid:" + id
	}
	if em := strings.ToLower(strings.TrimSpace(email)); em != "" {
		return "email:" + em
	}
	return "unknown"
}

// CompleteManagedSSOLogin validates a short-lived single-use HS256 Managed Cloud SSO
// handoff token (signed with this instance's OVERTCMS_SECRET_KEY) and issues a short,
// non-refreshable Admin session tagged with the control-plane user identity.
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

	familyID := managedSSOFamilyPrefix + managedSSOSubjectTag(claims.CloudUserID, claims.Email) + ":" + domain.NewID()
	res, err := e.issueManagedSSOSession(ctx, org, user, familyID, ipAddress, userAgent)
	if err != nil {
		return nil, err
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
		Action:         "auth.managed_sso_login",
		ResourceType:   "user",
		ResourceID:     user.ID,
		DiffSummary: map[string]any{
			"email":       user.Email,
			"cloudUserId": claims.CloudUserID,
			"cloudEmail":  claims.Email,
		},
	})
	return res, nil
}

// RevokeManagedSSOSessions validates a single-use signed revocation token from the control plane
// and revokes all active managed-SSO sessions tagged with that control-plane user without
// affecting normal local sessions of the underlying CMS account.
func (e *Engine) RevokeManagedSSOSessions(ctx context.Context, rawToken string) (int64, error) {
	if !e.cfg.ManagedMode {
		return 0, domain.ErrNotFound("managed_sso_disabled", "managed cloud SSO is not enabled on this instance")
	}
	tok := strings.TrimSpace(rawToken)
	if tok == "" {
		return 0, domain.ErrUnauthorizedCode("invalid_managed_sso_token", "missing managed SSO revoke token")
	}
	now := e.now()
	claims, err := auth.ParseManagedSSORevokeTokenWithKeys(tok, e.secretKey, e.previousSecretKey, now)
	if err != nil {
		return 0, domain.ErrUnauthorizedCode("invalid_managed_sso_token", "managed SSO revoke token is invalid or expired")
	}
	ttl := time.Unix(claims.ExpiresAt, 0).UTC().Sub(now.UTC())
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	if e.ephemeralStore == nil {
		return 0, domain.ErrInternal("ephemeral store unavailable for managed SSO replay protection", nil)
	}
	claimed, setErr := e.ephemeralStore.SetNX(ctx, "managed_sso_revoke:jti:"+claims.JTI, []byte("1"), ttl+30*time.Second)
	if setErr != nil {
		return 0, domain.ErrInternal("failed to record managed SSO revoke token consumption", setErr)
	}
	if !claimed {
		return 0, domain.ErrUnauthorizedCode("managed_sso_token_reused", "managed SSO revoke token has already been used")
	}

	var total int64
	if id := strings.TrimSpace(claims.CloudUserID); id != "" {
		n, rErr := e.store.Users().RevokeSessionsByFamilyPrefix(ctx, managedSSOFamilyPrefix+"uid:"+id+":", now)
		if rErr != nil {
			return 0, domain.ErrInternal("failed to revoke managed SSO sessions", rErr)
		}
		total += n
	}
	if em := strings.ToLower(strings.TrimSpace(claims.Email)); em != "" {
		n, rErr := e.store.Users().RevokeSessionsByFamilyPrefix(ctx, managedSSOFamilyPrefix+"email:"+em+":", now)
		if rErr != nil {
			return 0, domain.ErrInternal("failed to revoke managed SSO sessions", rErr)
		}
		total += n
	}

	if org, oErr := e.ensureDefaultOrg(ctx); oErr == nil && org != nil {
		e.RecordAudit(ctx, AuditEvent{
			OrganizationID: org.ID,
			Actor:          domain.Actor{Kind: domain.ActorKindSystem, ID: "managed_sso", Name: "Managed SSO"},
			Action:         "auth.managed_sso_revoked",
			ResourceType:   "session",
			ResourceID:     managedSSOSubjectTag(claims.CloudUserID, claims.Email),
			DiffSummary: map[string]any{
				"cloudUserId":  claims.CloudUserID,
				"cloudEmail":   claims.Email,
				"revokedCount": total,
			},
		})
	}
	return total, nil
}

func (e *Engine) issueManagedSSOSession(ctx context.Context, org *domain.Organization, user *domain.User, familyID, ip, ua string) (*AuthResult, error) {
	now := e.now()
	refreshPlain, refreshHash, err := auth.GenerateOpaqueToken()
	if err != nil {
		return nil, domain.ErrInternal("failed to generate session token", err)
	}
	refreshTTL := e.cfg.RefreshTokenTTL
	if refreshTTL <= 0 {
		refreshTTL = config.DefaultRefreshTokenTTL
	}
	sess := &domain.UserSession{
		ID:               domain.NewID(),
		UserID:           user.ID,
		FamilyID:         familyID,
		RefreshTokenHash: refreshHash,
		State:            domain.SessionStateActive,
		IPAddress:        ip,
		UserAgent:        ua,
		ExpiresAt:        now.Add(refreshTTL),
		CreatedAt:        now,
	}
	if err := e.store.Users().CreateSession(ctx, sess); err != nil {
		if errors.Is(err, store.ErrUserDisabled) {
			return nil, domain.ErrForbidden("user_disabled", "user account is disabled")
		}
		return nil, domain.ErrInternal("failed to create managed SSO session", err)
	}
	accessToken, accessExp, err := e.signAccessTokenForSession(user, sess, now)
	if err != nil {
		return nil, domain.ErrInternal("failed to sign access token", err)
	}
	return &AuthResult{
		User:         user,
		Session:      sess,
		AccessToken:  accessToken,
		RefreshToken: refreshPlain,
		ExpiresAt:    &accessExp,
	}, nil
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
