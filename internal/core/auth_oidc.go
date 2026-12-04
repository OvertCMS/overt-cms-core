package core

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/cache"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

func (e *Engine) buildOIDCLoginRecord(ctx context.Context) (string, oidcStateRecord, error) {
	if e.oidcClient == nil {
		return "", oidcStateRecord{}, domain.ErrBadRequest("oidc_not_configured", "OIDC SSO is not configured on this server")
	}
	state, _, err := auth.GenerateOpaqueToken()
	if err != nil {
		return "", oidcStateRecord{}, domain.ErrInternal("failed to generate oidc state", err)
	}
	nonce, _, err := auth.GenerateOpaqueToken()
	if err != nil {
		return "", oidcStateRecord{}, domain.ErrInternal("failed to generate oidc nonce", err)
	}
	verifier, challenge, err := auth.GeneratePKCE()
	if err != nil {
		return "", oidcStateRecord{}, domain.ErrInternal("failed to generate pkce", err)
	}

	authURL, err := e.oidcClient.BuildAuthURL(ctx, state, nonce, challenge)
	if err != nil {
		return "", oidcStateRecord{}, domain.ErrServiceUnavailable("OIDC provider discovery failed: " + err.Error())
	}

	rec := oidcStateRecord{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		ExpiresAt:    e.now().Add(oidcStateTTL),
	}
	return authURL, rec, nil
}

// StartOIDCLogin initiates an OIDC Authorization Code + PKCE (S256) flow with CSRF state and nonce
// persisted in the ephemeral store (for direct programmatic callers without browser cookies).
func (e *Engine) StartOIDCLogin(ctx context.Context) (*StartOIDCLoginResult, error) {
	authURL, rec, err := e.buildOIDCLoginRecord(ctx)
	if err != nil {
		return nil, err
	}
	if err := e.putOIDCState(ctx, rec); err != nil {
		return nil, err
	}
	return &StartOIDCLoginResult{
		AuthURL: authURL,
		State:   rec.State,
	}, nil
}

// StartOIDCLoginStateless initiates an OIDC Authorization Code + PKCE (S256) flow sealing
// state, nonce, PKCE verifier, and expiry inside an AEAD-encrypted cookie payload so
// unauthenticated /auth/oidc/login requests allocate zero server-side ephemeral memory.
func (e *Engine) StartOIDCLoginStateless(ctx context.Context) (*StartOIDCLoginResult, error) {
	authURL, rec, err := e.buildOIDCLoginRecord(ctx)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return nil, domain.ErrInternal("failed to encode oidc state", err)
	}
	sealed, err := auth.EncryptSecret(string(payload), e.secretKey)
	if err != nil {
		return nil, domain.ErrInternal("failed to seal oidc state cookie", err)
	}
	return &StartOIDCLoginResult{
		AuthURL:     authURL,
		State:       rec.State,
		SealedState: sealed,
	}, nil
}

// CompleteOIDCCallbackStateless validates an AEAD-sealed OIDC cookie against the query state
// parameter without requiring server-side ephemeral state storage, then completes the OIDC flow.
func (e *Engine) CompleteOIDCCallbackStateless(ctx context.Context, sealedState, state, code, ipAddress, userAgent string) (*AuthResult, error) {
	if e.oidcClient == nil {
		return nil, domain.ErrBadRequest("oidc_not_configured", "OIDC SSO is not configured on this server")
	}
	sealedState = strings.TrimSpace(sealedState)
	state = strings.TrimSpace(state)
	code = strings.TrimSpace(code)
	if sealedState == "" || state == "" || code == "" {
		return nil, domain.ErrUnauthorizedCode("invalid_oidc_state", "missing or invalid OIDC state")
	}
	plain, err := e.decryptSecret(sealedState)
	if err != nil {
		return nil, domain.ErrUnauthorizedCode("invalid_oidc_state", "invalid or tampered OIDC state cookie")
	}
	var rec oidcStateRecord
	if err := json.Unmarshal([]byte(plain), &rec); err != nil {
		return nil, domain.ErrUnauthorizedCode("invalid_oidc_state", "malformed OIDC state cookie")
	}
	now := e.now()
	if subtle.ConstantTimeCompare([]byte(rec.State), []byte(state)) != 1 || !rec.ExpiresAt.After(now) {
		return nil, domain.ErrUnauthorizedCode("invalid_oidc_state", "mismatched or expired OIDC state")
	}
	return e.completeOIDCCallbackWithRecord(ctx, rec, code, ipAddress, userAgent, now)
}

// CompleteOIDCCallback validates state, exchanges the authorization code with PKCE verifier,
// verifies the JWKS-signed ID token + nonce, links or creates the user, and issues a session.
func (e *Engine) CompleteOIDCCallback(ctx context.Context, state, code, ipAddress, userAgent string) (*AuthResult, error) {
	if e.oidcClient == nil {
		return nil, domain.ErrBadRequest("oidc_not_configured", "OIDC SSO is not configured on this server")
	}
	state = strings.TrimSpace(state)
	code = strings.TrimSpace(code)
	if state == "" || code == "" {
		return nil, domain.ErrBadRequest("invalid_oidc_callback", "state and code parameters are required")
	}
	now := e.now()
	rec, ok := e.consumeOIDCState(ctx, state, now)
	if !ok {
		return nil, domain.ErrUnauthorizedCode("invalid_oidc_state", "invalid or expired OIDC state parameter")
	}
	return e.completeOIDCCallbackWithRecord(ctx, rec, code, ipAddress, userAgent, now)
}

func (e *Engine) completeOIDCCallbackWithRecord(ctx context.Context, rec oidcStateRecord, code, ipAddress, userAgent string, now time.Time) (*AuthResult, error) {
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}
	initialized, err := e.isOrgInitialized(ctx, org.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to check organization bootstrap state", err)
	}
	if !initialized {
		return nil, domain.ErrConflict("setup_required", "initial owner setup must be completed before OIDC sign-in")
	}

	ident, err := e.oidcClient.ExchangeAndVerify(ctx, code, rec.CodeVerifier, rec.Nonce)
	if err != nil {
		return nil, domain.ErrUnauthorizedCode("oidc_verification_failed", err.Error())
	}

	normalizedEmail := strings.ToLower(strings.TrimSpace(ident.Email))
	if len(e.cfg.OIDCAllowedDomains) > 0 {
		if !ident.EmailVerified || normalizedEmail == "" {
			return nil, domain.ErrForbidden("oidc_domain_not_allowed", "OIDC login requires a verified email address in an allowed domain")
		}
		if !isOIDCEmailDomainAllowed(normalizedEmail, e.cfg.OIDCAllowedDomains) {
			return nil, domain.ErrForbidden("oidc_domain_not_allowed", "email domain is not permitted for OIDC sign-in")
		}
	}

	user, err := e.store.Users().GetByOIDCSubject(ctx, org.ID, ident.Subject)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, domain.ErrInternal("failed to lookup oidc user", err)
	}
	if user == nil && normalizedEmail != "" {
		byEmail, eErr := e.store.Users().GetByEmail(ctx, org.ID, normalizedEmail)
		if eErr != nil && !errors.Is(eErr, store.ErrNotFound) {
			return nil, domain.ErrInternal("failed to lookup user by email", eErr)
		}
		if byEmail != nil {
			if byEmail.Status != domain.UserStatusActive {
				return nil, domain.ErrForbidden("user_disabled", "user account is disabled")
			}
			if byEmail.OIDCSubject != "" && byEmail.OIDCSubject != ident.Subject {
				return nil, domain.ErrForbidden("oidc_account_conflict", "an account with this email is already linked to a different OIDC identity")
			}
			if !ident.EmailVerified {
				return nil, domain.ErrForbidden("oidc_email_unverified", "cannot link an existing account to an unverified OIDC email")
			}
			if err := e.store.Users().LinkOIDCSubjectAtomic(ctx, byEmail.ID, ident.Subject, now); err != nil {
				if errors.Is(err, store.ErrUserDisabled) {
					return nil, domain.ErrForbidden("user_disabled", "user account is disabled")
				}
				if errors.Is(err, store.ErrConflict) {
					return nil, domain.ErrForbidden("oidc_account_conflict", "an account with this email is already linked to a different OIDC identity")
				}
				return nil, domain.ErrInternal("failed to link oidc subject", err)
			}
			byEmail.OIDCSubject = ident.Subject
			byEmail.UpdatedAt = now
			user = byEmail
			e.RecordAudit(ctx, AuditEvent{
				OrganizationID: org.ID,
				Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
				Action:         "auth.oidc.linked",
				ResourceType:   "user",
				ResourceID:     user.ID,
				DiffSummary:    map[string]any{"oidcSubject": ident.Subject, "email": user.Email},
				IPAddress:      ipAddress,
				UserAgent:      userAgent,
			})
		}
	}
	if user == nil {
		if !e.cfg.OIDCAutoProvision {
			return nil, domain.ErrForbidden("oidc_provisioning_disabled", "automatic OIDC user provisioning is disabled; an administrator must invite this user first")
		}
		email := ""
		if ident.EmailVerified && strings.TrimSpace(ident.Email) != "" {
			email = strings.ToLower(strings.TrimSpace(ident.Email))
		} else {
			email = ident.Subject + "@oidc.local"
		}
		displayName := ident.Name
		if displayName == "" {
			displayName = strings.Split(email, "@")[0]
		}
		// Never auto-promote OIDC users to Owner; initial Owner must go through SetupInitialOwner.
		role := auth.RoleViewer
		user = &domain.User{
			ID:               domain.NewID(),
			OrganizationID:   org.ID,
			Email:            email,
			DisplayName:      displayName,
			Timezone:         "UTC",
			Locale:           DefaultLocale,
			Role:             role,
			AllowedPostTypes: []string{},
			OIDCSubject:      ident.Subject,
			Status:           domain.UserStatusActive,
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		if createErr := e.store.Users().CreateWithinSeatLimit(ctx, user, e.cfg.MaxUsers, now); createErr != nil {
			if errors.Is(createErr, store.ErrSeatLimitExceeded) {
				activeCount, pendingCount, _ := e.countSeats(ctx, org.ID, now, email)
				return nil, seatLimitError(e.cfg.MaxUsers, activeCount, pendingCount)
			}
			return nil, domain.ErrInternal("failed to provision oidc user", createErr)
		}
	}

	if user.Status != domain.UserStatusActive {
		return nil, domain.ErrForbidden("user_disabled", "user account is disabled")
	}

	// Do NOT bypass local 2FA or grant free step-up MFA on OIDC login.
	methods, _, err := e.userEnabledMFAMethods(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if len(methods) > 0 {
		challengeToken, err := e.signMFAChallengeTokenWithJTI(auth.MFAChallengeClaims{
			Sub:       user.ID,
			OrgID:     org.ID,
			Methods:   methods,
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(mfaChallengeTTL).Unix(),
		})
		if err != nil {
			return nil, domain.ErrInternal("failed to issue mfa challenge token", err)
		}
		return &AuthResult{
			MFARequired:       true,
			MFAMethods:        methods,
			MFAChallengeToken: challengeToken,
		}, nil
	}

	res, err := e.issueSession(ctx, org, user, nil, ipAddress, userAgent, false)
	if err != nil {
		return nil, err
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
		Action:         "auth.oidc.login",
		ResourceType:   "user",
		ResourceID:     user.ID,
		DiffSummary:    map[string]any{"oidcSubject": ident.Subject, "email": user.Email},
		IPAddress:      ipAddress,
		UserAgent:      userAgent,
	})
	return res, nil
}

func (e *Engine) putOIDCState(ctx context.Context, rec oidcStateRecord) error {
	if e.ephemeralStore == nil {
		return domain.ErrServiceUnavailable("failed to store oidc state")
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return domain.ErrInternal("failed to encode oidc state", err)
	}
	if err := e.ephemeralStore.Set(ctx, "oidc:state:"+rec.State, payload, oidcStateTTL); err != nil {
		if errors.Is(err, cache.ErrEphemeralCapacityExceeded) {
			return domain.ErrRateLimited("too many pending OIDC login flows; retry shortly")
		}
		return domain.ErrServiceUnavailable("failed to store oidc state")
	}
	return nil
}

func (e *Engine) consumeOIDCState(ctx context.Context, state string, now time.Time) (oidcStateRecord, bool) {
	if state == "" || e.ephemeralStore == nil {
		return oidcStateRecord{}, false
	}
	raw, ok, err := e.ephemeralStore.GetDel(ctx, "oidc:state:"+state)
	if err != nil {
		e.logger.Warn("ephemeral oidc state consume failed", slog.Any("error", err))
		return oidcStateRecord{}, false
	}
	if !ok {
		return oidcStateRecord{}, false
	}
	var rec oidcStateRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return oidcStateRecord{}, false
	}
	if rec.State != state || !rec.ExpiresAt.After(now) {
		return oidcStateRecord{}, false
	}
	return rec, true
}

func isOIDCEmailDomainAllowed(email string, allowedDomains []string) bool {
	normalized, err := normalizeAndValidateEmail(email)
	if err != nil {
		return false
	}
	at := strings.LastIndex(normalized, "@")
	if at <= 0 || at == len(normalized)-1 {
		return false
	}
	domainPart := normalized[at+1:]
	for _, allowed := range allowedDomains {
		if strings.EqualFold(strings.TrimSpace(allowed), domainPart) {
			return true
		}
	}
	return false
}
