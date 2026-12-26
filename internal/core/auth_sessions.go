package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/ratelimit"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

// Login authenticates a human user with Argon2id password verification and enforces 2FA challenges
// and organization MFA policies.
func (e *Engine) Login(ctx context.Context, input LoginInput) (*AuthResult, error) {
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}

	email := strings.ToLower(strings.TrimSpace(input.Email))
	if email == "" || input.Password == "" || len(input.Password) > maxPasswordLength {
		return nil, domain.ErrUnauthorizedCode("invalid_credentials", "invalid email or password")
	}
	// Reject malformed or colon-bearing emails before building composite rate-limit keys so
	// attacker-crafted emails can never collide with another user's IP-scoped key.
	if _, mailErr := normalizeAndValidateEmail(email); mailErr != nil || strings.ContainsRune(email, ':') {
		_, _ = auth.VerifyPassword(input.Password, dummyArgon2Hash)
		return nil, domain.ErrUnauthorizedCode("invalid_credentials", "invalid email or password")
	}

	ipKey := ratelimit.NormalizeIPKey(input.IPAddress)
	if ipKey != "" {
		if allowed, retryAfter := e.CheckWindowRateLimit(ctx, "login_email:"+org.ID+":"+email+":"+ipKey, 20, 5*time.Minute); !allowed {
			return nil, domain.ErrRateLimited(fmt.Sprintf("too many login attempts for this account; retry after %d seconds", retryAfter))
		}
		if allowed, retryAfter := e.CheckWindowRateLimit(ctx, "login_email:"+org.ID+":"+email, 100, 5*time.Minute); !allowed {
			return nil, domain.ErrRateLimited(fmt.Sprintf("too many login attempts for this account; retry after %d seconds", retryAfter))
		}
	} else {
		if allowed, retryAfter := e.CheckWindowRateLimit(ctx, "login_email:"+org.ID+":"+email, 20, 5*time.Minute); !allowed {
			return nil, domain.ErrRateLimited(fmt.Sprintf("too many login attempts for this account; retry after %d seconds", retryAfter))
		}
	}

	user, err := e.store.Users().GetByEmail(ctx, org.ID, email)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_, _ = auth.VerifyPassword(input.Password, dummyArgon2Hash)
			e.RecordAudit(ctx, AuditEvent{
				OrganizationID: org.ID,
				Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: "anonymous", Name: email},
				Action:         "auth.login.failed",
				ResourceType:   "user",
				DiffSummary:    map[string]any{"reason": "unknown_email"},
				IPAddress:      input.IPAddress,
				UserAgent:      input.UserAgent,
			})
			return nil, domain.ErrUnauthorizedCode("invalid_credentials", "invalid email or password")
		}
		return nil, domain.ErrInternal("failed to lookup user", err)
	}

	// Charge a per-user counter in the non-evictable security partition so flooding
	// the public LRU cannot reset brute-force protection for an existing account.
	// Return constant-time invalid_credentials (after dummy Argon2 work) rather than 429
	// so an attacker who evicts login_email from the public LRU cannot use 429 vs 401
	// as an account-existence oracle.
	if allowed, _ := e.CheckWindowRateLimit(ctx, "login_user:"+user.ID, 100, 5*time.Minute); !allowed {
		_, _ = auth.VerifyPassword(input.Password, dummyArgon2Hash)
		e.RecordAudit(ctx, AuditEvent{
			OrganizationID: org.ID,
			Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
			Action:         "auth.login.failed",
			ResourceType:   "user",
			ResourceID:     user.ID,
			DiffSummary:    map[string]any{"reason": "user_rate_limited"},
			IPAddress:      input.IPAddress,
			UserAgent:      input.UserAgent,
		})
		return nil, domain.ErrUnauthorizedCode("invalid_credentials", "invalid email or password")
	}

	// Always verify password BEFORE checking disabled status so callers cannot enumerate
	// account existence or disabled status without proving knowledge of the password.
	hashToCheck := user.PasswordHash
	hasPassword := hashToCheck != ""
	if !hasPassword {
		hashToCheck = dummyArgon2Hash
	}
	ok, err := auth.VerifyPassword(input.Password, hashToCheck)
	if !hasPassword || err != nil || !ok {
		e.RecordAudit(ctx, AuditEvent{
			OrganizationID: org.ID,
			Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
			Action:         "auth.login.failed",
			ResourceType:   "user",
			ResourceID:     user.ID,
			DiffSummary:    map[string]any{"reason": "bad_password"},
			IPAddress:      input.IPAddress,
			UserAgent:      input.UserAgent,
		})
		return nil, domain.ErrUnauthorizedCode("invalid_credentials", "invalid email or password")
	}

	if user.Status != domain.UserStatusActive {
		e.RecordAudit(ctx, AuditEvent{
			OrganizationID: org.ID,
			Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
			Action:         "auth.login.failed",
			ResourceType:   "user",
			ResourceID:     user.ID,
			DiffSummary:    map[string]any{"reason": "user_disabled"},
			IPAddress:      input.IPAddress,
			UserAgent:      input.UserAgent,
		})
		return nil, domain.ErrForbidden("user_disabled", "user account is disabled")
	}

	methods, mfaRec, err := e.userEnabledMFAMethods(ctx, user.ID)
	if err != nil {
		return nil, err
	}

	now := e.now()
	if len(methods) > 0 {
		// Support optional inline TOTP or recovery code during login, charging the same
		// per-user MFA attempt limiter as VerifyMFAChallenge.
		if strings.TrimSpace(input.TOTPCode) != "" {
			if allowed, retryAfter := e.CheckWindowRateLimit(ctx, "mfa_user:"+user.ID, 10, 5*time.Minute); !allowed {
				return nil, domain.ErrRateLimited(fmt.Sprintf("too many MFA attempts; retry after %d seconds", retryAfter))
			}
			if err := e.verifyAndAdvanceTOTP(ctx, mfaRec, input.TOTPCode, now); err != nil {
				e.RecordAudit(ctx, AuditEvent{
					OrganizationID: org.ID,
					Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
					Action:         "auth.mfa.failed",
					ResourceType:   "user",
					ResourceID:     user.ID,
					DiffSummary:    map[string]any{"method": "totp"},
					IPAddress:      input.IPAddress,
					UserAgent:      input.UserAgent,
				})
				return nil, err
			}
			res, err := e.issueSession(ctx, org, user, &now, input.IPAddress, input.UserAgent, true)
			if err != nil {
				return nil, err
			}
			e.RecordAudit(ctx, AuditEvent{
				OrganizationID: org.ID,
				Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
				Action:         "auth.login.success",
				ResourceType:   "user",
				ResourceID:     user.ID,
				DiffSummary:    map[string]any{"mfa": "totp"},
				IPAddress:      input.IPAddress,
				UserAgent:      input.UserAgent,
			})
			return res, nil
		}

		if strings.TrimSpace(input.RecoveryCode) != "" {
			if allowed, retryAfter := e.CheckWindowRateLimit(ctx, "mfa_user:"+user.ID, 10, 5*time.Minute); !allowed {
				return nil, domain.ErrRateLimited(fmt.Sprintf("too many MFA attempts; retry after %d seconds", retryAfter))
			}
			if mfaRec == nil || !mfaRec.TOTPEnabled || len(input.RecoveryCode) > maxRecoveryCodeLen {
				return nil, domain.ErrUnauthorizedCode("invalid_recovery_code", "invalid or already-used recovery code")
			}
			if err := e.verifyAndConsumeRecoveryCode(ctx, mfaRec, input.RecoveryCode, now); err != nil {
				e.RecordAudit(ctx, AuditEvent{
					OrganizationID: org.ID,
					Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
					Action:         "auth.mfa.failed",
					ResourceType:   "user",
					ResourceID:     user.ID,
					DiffSummary:    map[string]any{"method": "recovery_code"},
					IPAddress:      input.IPAddress,
					UserAgent:      input.UserAgent,
				})
				return nil, err
			}
			res, err := e.issueSession(ctx, org, user, &now, input.IPAddress, input.UserAgent, true)
			if err != nil {
				return nil, err
			}
			e.RecordAudit(ctx, AuditEvent{
				OrganizationID: org.ID,
				Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
				Action:         "auth.login.success",
				ResourceType:   "user",
				ResourceID:     user.ID,
				DiffSummary:    map[string]any{"mfa": "recovery_code"},
				IPAddress:      input.IPAddress,
				UserAgent:      input.UserAgent,
			})
			return res, nil
		}

		// User has MFA enabled and did not supply a second factor: issue pre-auth challenge token ONLY.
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

	res, err := e.issueSession(ctx, org, user, nil, input.IPAddress, input.UserAgent, false)
	if err != nil {
		return nil, err
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
		Action:         "auth.login.success",
		ResourceType:   "user",
		ResourceID:     user.ID,
		DiffSummary:    map[string]any{"mfaEnrollmentRequired": res.MFAEnrollmentRequired},
		IPAddress:      input.IPAddress,
		UserAgent:      input.UserAgent,
	})
	return res, nil
}

// RefreshSession rotates a refresh token. If an already-rotated refresh token is replayed,
// the ENTIRE session family is immediately revoked and 401 session_compromised is returned.
func (e *Engine) RefreshSession(ctx context.Context, refreshToken, ipAddress, userAgent string) (*AuthResult, error) {
	refreshToken = strings.TrimSpace(refreshToken)
	if refreshToken == "" {
		return nil, domain.ErrUnauthorizedCode("invalid_refresh_token", "refresh token is required")
	}
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}

	tokenHash := auth.HashOpaqueToken(refreshToken)
	sess, err := e.store.Users().GetSessionByRefreshHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrUnauthorizedCode("invalid_refresh_token", "invalid refresh token")
		}
		return nil, domain.ErrInternal("failed to load session", err)
	}

	now := e.now()

	// Check revoked and expired BEFORE rotated so already-logged-out or expired sessions
	// do not trigger false family compromise alerts or disconnect unrelated sessions.
	if sess.State == domain.SessionStateRevoked || sess.RevokedAt != nil {
		return nil, domain.ErrUnauthorizedCode("session_revoked", "session has been revoked")
	}
	if !sess.ExpiresAt.After(now) {
		return nil, domain.ErrUnauthorizedCode("session_expired", "session has expired")
	}
	isManagedSSO := strings.HasPrefix(sess.FamilyID, managedSSOFamilyPrefix)

	// Replay detection: reusing an unrevoked, unexpired already-rotated token compromises the entire session family!
	if sess.State == domain.SessionStateRotated || sess.RotatedAt != nil {
		if revokeErr := e.store.Users().RevokeSessionFamily(ctx, sess.FamilyID, now); revokeErr != nil {
			e.logger.Warn("failed to revoke compromised session family",
				slog.String("family_id", sess.FamilyID),
				slog.String("user_id", sess.UserID),
				slog.Any("error", revokeErr),
			)
		}
		if e.collabHub != nil {
			e.collabHub.DisconnectUserContext(ctx, sess.UserID)
		}
		if e.collabTickets != nil {
			e.collabTickets.RevokeByUserContext(ctx, sess.UserID)
		}
		e.RecordAudit(ctx, AuditEvent{
			OrganizationID: org.ID,
			Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: sess.UserID, Name: sess.UserID},
			Action:         "auth.session.compromised",
			ResourceType:   "session",
			ResourceID:     sess.FamilyID,
			DiffSummary:    map[string]any{"reusedSessionId": sess.ID, "action": "family_revoked"},
			IPAddress:      ipAddress,
			UserAgent:      userAgent,
		})
		return nil, domain.ErrUnauthorizedCode("session_compromised", "refresh token reuse detected; session family revoked")
	}

	user, err := e.store.Users().GetByID(ctx, sess.UserID)
	if err != nil {
		return nil, domain.ErrUnauthorizedCode("invalid_session", "user not found")
	}
	if user.Status != domain.UserStatusActive {
		if revokeErr := e.store.Users().RevokeSessionFamily(ctx, sess.FamilyID, now); revokeErr != nil {
			e.logger.Warn("failed to revoke disabled user session family",
				slog.String("family_id", sess.FamilyID),
				slog.String("user_id", sess.UserID),
				slog.Any("error", revokeErr),
			)
		}
		if e.collabHub != nil {
			e.collabHub.DisconnectUserContext(ctx, sess.UserID)
		}
		if e.collabTickets != nil {
			e.collabTickets.RevokeByUserContext(ctx, sess.UserID)
		}
		return nil, domain.ErrForbidden("user_disabled", "user account is disabled")
	}

	newRefreshPlain, newRefreshHash, err := auth.GenerateOpaqueToken()
	if err != nil {
		return nil, domain.ErrInternal("failed to generate refresh token", err)
	}

	refreshTTL := e.cfg.RefreshTokenTTL
	if refreshTTL <= 0 {
		refreshTTL = config.DefaultRefreshTokenTTL
	}
	expiresAt := now.Add(refreshTTL)
	if isManagedSSO {
		// Managed SSO sessions rotate within their original bounded TTL and never slide to 30 days.
		expiresAt = sess.ExpiresAt
	}
	newSession := &domain.UserSession{
		ID:               domain.NewID(),
		UserID:           user.ID,
		FamilyID:         sess.FamilyID,
		RefreshTokenHash: newRefreshHash,
		State:            domain.SessionStateActive,
		MFAVerifiedAt:    sess.MFAVerifiedAt,
		IPAddress:        ipAddress,
		UserAgent:        userAgent,
		ExpiresAt:        expiresAt,
		CreatedAt:        now,
	}

	if err := e.store.Users().RotateSession(ctx, sess.ID, now, newSession); err != nil {
		switch {
		case errors.Is(err, store.ErrUserDisabled):
			if revokeErr := e.store.Users().RevokeSessionFamily(ctx, sess.FamilyID, now); revokeErr != nil {
				e.logger.Warn("failed to revoke disabled user session family",
					slog.String("family_id", sess.FamilyID),
					slog.String("user_id", sess.UserID),
					slog.Any("error", revokeErr),
				)
			}
			if e.collabHub != nil {
				e.collabHub.DisconnectUserContext(ctx, sess.UserID)
			}
			if e.collabTickets != nil {
				e.collabTickets.RevokeByUserContext(ctx, sess.UserID)
			}
			return nil, domain.ErrForbidden("user_disabled", "user account is disabled")
		case errors.Is(err, store.ErrSessionRevoked):
			return nil, domain.ErrUnauthorizedCode("session_revoked", "session has been revoked")
		case errors.Is(err, store.ErrSessionExpired):
			return nil, domain.ErrUnauthorizedCode("session_expired", "session has expired")
		case errors.Is(err, store.ErrSessionReused), errors.Is(err, store.ErrConflict):
			// Concurrent rotation race or replay: revoke entire family and audit!
			if revokeErr := e.store.Users().RevokeSessionFamily(ctx, sess.FamilyID, now); revokeErr != nil {
				e.logger.Warn("failed to revoke replayed session family",
					slog.String("family_id", sess.FamilyID),
					slog.String("user_id", sess.UserID),
					slog.Any("error", revokeErr),
				)
			}
			if e.collabHub != nil {
				e.collabHub.DisconnectUserContext(ctx, sess.UserID)
			}
			if e.collabTickets != nil {
				e.collabTickets.RevokeByUserContext(ctx, sess.UserID)
			}
			e.RecordAudit(ctx, AuditEvent{
				OrganizationID: org.ID,
				Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: sess.UserID, Name: user.DisplayName},
				Action:         "auth.session.compromised",
				ResourceType:   "session",
				ResourceID:     sess.FamilyID,
				DiffSummary:    map[string]any{"reusedSessionId": sess.ID, "action": "family_revoked", "concurrentReplay": true},
				IPAddress:      ipAddress,
				UserAgent:      userAgent,
			})
			return nil, domain.ErrUnauthorizedCode("session_compromised", "refresh token reuse detected; session family revoked")
		default:
			return nil, domain.ErrInternal("failed to rotate session", err)
		}
	}
	if e.collabTickets != nil {
		e.collabTickets.RevokeBySessionContext(ctx, sess.ID)
	}

	accessToken, accessExp, err := e.signAccessTokenForSession(user, newSession, now)
	if err != nil {
		return nil, domain.ErrInternal("failed to sign access token", err)
	}

	methods, _, _ := e.userEnabledMFAMethods(ctx, user.ID)
	enrollRequired := len(methods) == 0 && auth.RoleRequiresMFAUnderPolicy(org.MFAPolicy, user.Role)

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
		Action:         "auth.session.refreshed",
		ResourceType:   "session",
		ResourceID:     newSession.ID,
		IPAddress:      ipAddress,
		UserAgent:      userAgent,
	})

	return &AuthResult{
		User:                  user,
		Session:               newSession,
		AccessToken:           accessToken,
		RefreshToken:          newRefreshPlain,
		ExpiresAt:             &accessExp,
		MFAEnrollmentRequired: enrollRequired,
	}, nil
}

// Logout revokes the active session and its entire refresh-token rotation family.
func (e *Engine) Logout(ctx context.Context, sessionID string, actor domain.Actor) error {
	if sessionID == "" {
		return nil
	}
	now := e.now()
	sess, err := e.store.Users().GetSessionByID(ctx, sessionID)
	switch {
	case err != nil:
		if !errors.Is(err, store.ErrNotFound) {
			return domain.ErrInternal("failed to load session", err)
		}
		if err := e.store.Users().RevokeSession(ctx, sessionID, now); err != nil {
			return domain.ErrInternal("failed to revoke session", err)
		}
	case sess.FamilyID != "":
		if err := e.store.Users().RevokeSessionFamily(ctx, sess.FamilyID, now); err != nil {
			return domain.ErrInternal("failed to revoke session family", err)
		}
	default:
		if err := e.store.Users().RevokeSession(ctx, sessionID, now); err != nil {
			return domain.ErrInternal("failed to revoke session", err)
		}
	}
	if e.collabHub != nil {
		e.collabHub.DisconnectSessionContext(ctx, sessionID)
		if sess != nil && sess.UserID != "" {
			e.collabHub.DisconnectUserContext(ctx, sess.UserID)
		}
	}
	if e.collabTickets != nil {
		e.collabTickets.RevokeBySessionContext(ctx, sessionID)
	}
	e.RecordAudit(ctx, AuditEvent{
		Actor:        actor,
		Action:       "auth.logout",
		ResourceType: "session",
		ResourceID:   sessionID,
	})
	return nil
}

// RevokeAllUserSessions revokes every active session for targetUserID.
func (e *Engine) RevokeAllUserSessions(ctx context.Context, targetUserID string, actor domain.Actor) error {
	if err := e.store.Users().RevokeAllUserSessions(ctx, targetUserID, e.now()); err != nil {
		return domain.ErrInternal("failed to revoke sessions", err)
	}
	if e.collabHub != nil {
		e.collabHub.DisconnectUserContext(ctx, targetUserID)
	}
	if e.collabTickets != nil {
		e.collabTickets.RevokeByUserContext(ctx, targetUserID)
	}
	e.RecordAudit(ctx, AuditEvent{
		Actor:        actor,
		Action:       "auth.sessions.revoked_all",
		ResourceType: "user",
		ResourceID:   targetUserID,
	})
	if e.mailer != nil && e.mailer.IsVerified() {
		if targetUser, err := e.store.Users().GetByID(ctx, targetUserID); err == nil && targetUser != nil {
			e.notifySecurityAlert(ctx, targetUser.OrganizationID, targetUser.Email,
				"Signed out of all devices on your OvertCMS account",
				fmt.Sprintf("Hello %s,\n\nAll active sessions on your OvertCMS account (%s) were signed out.\n\nIf you did not initiate this action, please contact your workspace administrator immediately.\n",
					targetUser.DisplayName, targetUser.Email),
			)
		}
	}
	return nil
}

// AuthenticateAccessToken validates a signed Access JWT and verifies that the backing session
// is still active (not revoked, not expired) and the user is active.
func (e *Engine) AuthenticateAccessToken(ctx context.Context, accessToken string) (*AuthenticatedUser, error) {
	now := e.now()
	claims, err := auth.ParseAccessTokenWithKeys(strings.TrimSpace(accessToken), e.secretKey, e.previousSecretKey, now)
	if err != nil {
		return nil, domain.ErrUnauthorizedCode("invalid_token", "invalid or expired access token")
	}

	sess, err := e.store.Users().GetSessionByID(ctx, claims.SessionID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrUnauthorizedCode("invalid_session", "session not found")
		}
		return nil, domain.ErrInternal("failed to load session", err)
	}
	if sess.State == domain.SessionStateRevoked || sess.RevokedAt != nil {
		return nil, domain.ErrUnauthorizedCode("session_revoked", "session has been revoked")
	}
	if sess.State == domain.SessionStateRotated || sess.RotatedAt != nil {
		return nil, domain.ErrUnauthorizedCode("session_revoked", "session has been rotated")
	}
	if !sess.ExpiresAt.After(now) {
		return nil, domain.ErrUnauthorizedCode("session_expired", "session has expired")
	}
	if sess.UserID != claims.Sub {
		return nil, domain.ErrUnauthorizedCode("invalid_token", "token subject mismatch")
	}

	user, err := e.store.Users().GetByID(ctx, claims.Sub)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrUnauthorizedCode("invalid_token", "user not found")
		}
		return nil, domain.ErrInternal("failed to load user", err)
	}
	if user.Status != domain.UserStatusActive {
		return nil, domain.ErrForbidden("user_disabled", "user account is disabled")
	}

	methods, _, err := e.userEnabledMFAMethods(ctx, user.ID)
	if err != nil {
		return nil, err
	}

	// Database session state is strictly authoritative for MFA verification status.
	return &AuthenticatedUser{
		User:          user,
		Session:       sess,
		MFAVerifiedAt: sess.MFAVerifiedAt,
		HasMFAEnabled: len(methods) > 0,
	}, nil
}

func (e *Engine) issueSession(ctx context.Context, org *domain.Organization, user *domain.User, mfaVerifiedAt *time.Time, ip, ua string, hasMFA bool) (*AuthResult, error) {
	now := e.now()
	refreshPlain, refreshHash, err := auth.GenerateOpaqueToken()
	if err != nil {
		return nil, domain.ErrInternal("failed to generate refresh token", err)
	}

	refreshTTL := e.cfg.RefreshTokenTTL
	if refreshTTL <= 0 {
		refreshTTL = config.DefaultRefreshTokenTTL
	}

	sess := &domain.UserSession{
		ID:               domain.NewID(),
		UserID:           user.ID,
		FamilyID:         domain.NewID(),
		RefreshTokenHash: refreshHash,
		State:            domain.SessionStateActive,
		MFAVerifiedAt:    mfaVerifiedAt,
		IPAddress:        ip,
		UserAgent:        ua,
		ExpiresAt:        now.Add(refreshTTL),
		CreatedAt:        now,
	}
	if err := e.store.Users().CreateSession(ctx, sess); err != nil {
		if errors.Is(err, store.ErrUserDisabled) {
			return nil, domain.ErrForbidden("user_disabled", "user account is disabled")
		}
		return nil, domain.ErrInternal("failed to create session", err)
	}

	accessToken, accessExp, err := e.signAccessTokenForSession(user, sess, now)
	if err != nil {
		return nil, domain.ErrInternal("failed to sign access token", err)
	}

	enrollRequired := !hasMFA && auth.RoleRequiresMFAUnderPolicy(org.MFAPolicy, user.Role)
	return &AuthResult{
		User:                  user,
		Session:               sess,
		AccessToken:           accessToken,
		RefreshToken:          refreshPlain,
		ExpiresAt:             &accessExp,
		MFAEnrollmentRequired: enrollRequired,
	}, nil
}

func (e *Engine) signAccessTokenForSession(user *domain.User, sess *domain.UserSession, now time.Time) (string, time.Time, error) {
	ttl := e.cfg.AccessTokenTTL
	if ttl <= 0 {
		ttl = config.DefaultAccessTokenTTL
	}
	exp := now.Add(ttl)
	if !sess.ExpiresAt.IsZero() && sess.ExpiresAt.Before(exp) {
		exp = sess.ExpiresAt
	}
	var mfaUnix int64
	if sess.MFAVerifiedAt != nil {
		mfaUnix = sess.MFAVerifiedAt.UTC().Unix()
	}
	tok, err := auth.SignAccessToken(auth.AccessClaims{
		Sub:           user.ID,
		OrgID:         user.OrganizationID,
		Role:          user.Role,
		SessionID:     sess.ID,
		MFAVerifiedAt: mfaUnix,
		IssuedAt:      now.Unix(),
		ExpiresAt:     exp.Unix(),
	}, e.secretKey)
	return tok, exp, err
}
