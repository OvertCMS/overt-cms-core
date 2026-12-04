package core

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/cache"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

func (e *Engine) signMFAChallengeTokenWithJTI(claims auth.MFAChallengeClaims) (string, error) {
	if strings.TrimSpace(claims.JTI) == "" {
		claims.JTI = domain.NewID()
	}
	return auth.SignMFAChallengeToken(claims, e.secretKey)
}

func (e *Engine) parseMFAChallengeTokenWithJTI(rawToken string, now time.Time) (*auth.MFAChallengeClaims, string, error) {
	tok := strings.TrimSpace(rawToken)
	claims, err := auth.ParseMFAChallengeTokenWithKeys(tok, e.secretKey, e.previousSecretKey, now)
	if err != nil {
		return nil, "", err
	}
	jti := strings.TrimSpace(claims.JTI)
	if jti == "" {
		return nil, "", errors.New("mfa challenge token missing jti")
	}
	return claims, jti, nil
}

// consumeMFAChallengeJTI atomically marks a single-use MFA challenge JTI as consumed across
// the full TTL window without fixed-epoch bucketing or random eviction.
// Fails closed on ephemeral store errors or capacity exhaustion.
func (e *Engine) consumeMFAChallengeJTI(ctx context.Context, jti string, ttl time.Duration, _ time.Time) bool {
	if jti == "" || e.ephemeralStore == nil {
		return false
	}
	if ttl < 60*time.Second {
		ttl = 60 * time.Second
	}
	ok, err := e.ephemeralStore.SetNX(ctx, "mfa:jti:"+jti, []byte("1"), ttl)
	if err != nil || !ok {
		return false
	}
	return true
}

func (e *Engine) isMFAChallengeJTIConsumed(ctx context.Context, jti string, _ time.Time) bool {
	if jti == "" || e.ephemeralStore == nil {
		return true
	}
	_, exists, err := e.ephemeralStore.Get(ctx, "mfa:jti:"+jti)
	if err != nil || exists {
		return true
	}
	return false
}

// VerifyMFAChallenge completes a pre-auth 2FA challenge via TOTP, recovery code, or WebAuthn assertion.
func (e *Engine) VerifyMFAChallenge(ctx context.Context, input VerifyMFAChallengeInput) (*AuthResult, error) {
	now := e.now()
	claims, jti, err := e.parseMFAChallengeTokenWithJTI(input.MFAChallengeToken, now)
	if err != nil {
		return nil, domain.ErrUnauthorizedCode("invalid_mfa_challenge", "invalid or expired MFA challenge token")
	}

	if e.isMFAChallengeJTIConsumed(ctx, jti, now) {
		return nil, domain.ErrUnauthorizedCode("invalid_mfa_challenge", "MFA challenge already used")
	}

	if allowed, retryAfter := e.CheckWindowRateLimit(ctx, "mfa_user:"+claims.Sub, 10, 5*time.Minute); !allowed {
		return nil, domain.ErrRateLimited(fmt.Sprintf("too many MFA attempts; retry after %d seconds", retryAfter))
	}
	if allowed, retryAfter := e.CheckWindowRateLimit(ctx, "mfa_jti_try:"+jti, 5, 10*time.Minute); !allowed {
		return nil, domain.ErrRateLimited(fmt.Sprintf("too many MFA attempts for this challenge; retry after %d seconds", retryAfter))
	}

	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}
	user, err := e.store.Users().GetByID(ctx, claims.Sub)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrUnauthorizedCode("invalid_mfa_challenge", "user not found")
		}
		return nil, domain.ErrInternal("failed to load user", err)
	}
	if claims.OrgID != "" && claims.OrgID != user.OrganizationID {
		return nil, domain.ErrUnauthorizedCode("invalid_mfa_challenge", "MFA challenge organization mismatch")
	}
	if user.Status != domain.UserStatusActive {
		return nil, domain.ErrForbidden("user_disabled", "user account is disabled")
	}

	resolvedMethod := resolveSecondFactorMethod(input.Method, input.TOTPCode, input.RecoveryCode, input.WebAuthn)
	if len(claims.Methods) > 0 && resolvedMethod != "" && !containsString(claims.Methods, resolvedMethod) {
		return nil, domain.ErrUnauthorizedCode("invalid_mfa_method", fmt.Sprintf("MFA method %q is not permitted for this challenge", resolvedMethod))
	}

	method, err := e.verifyUserSecondFactor(ctx, user.ID, resolvedMethod, input.TOTPCode, input.RecoveryCode, input.WebAuthn, "login", now)
	if err != nil {
		e.RecordAudit(ctx, AuditEvent{
			OrganizationID: org.ID,
			Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
			Action:         "auth.mfa.failed",
			ResourceType:   "user",
			ResourceID:     user.ID,
			DiffSummary:    map[string]any{"method": method},
			IPAddress:      input.IPAddress,
			UserAgent:      input.UserAgent,
		})
		return nil, err
	}

	// Enforce single-use MFA challenge consumption atomically (non-bucketed) after second-factor
	// verification succeeds and before issuing a session.
	if !e.consumeMFAChallengeJTI(ctx, jti, 10*time.Minute, now) {
		return nil, domain.ErrUnauthorizedCode("invalid_mfa_challenge", "MFA challenge already used")
	}

	res, err := e.issueSession(ctx, org, user, &now, input.IPAddress, input.UserAgent, true)
	if err != nil {
		return nil, err
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
		Action:         "auth.mfa.verified",
		ResourceType:   "user",
		ResourceID:     user.ID,
		DiffSummary:    map[string]any{"method": method},
		IPAddress:      input.IPAddress,
		UserAgent:      input.UserAgent,
	})
	return res, nil
}

// --- Step-Up MFA ---

// VerifyStepUpMFA enforces fresh MFA verification within StepUpMFATTL for sensitive operations
// whenever the user has MFA enabled (or when org mfa_policy requires MFA for their role).
func (e *Engine) VerifyStepUpMFA(ctx context.Context, au *AuthenticatedUser) error {
	if au == nil || au.User == nil {
		return nil
	}
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return domain.ErrInternal("failed to load organization", err)
	}

	if !au.HasMFAEnabled {
		if auth.RoleRequiresMFAUnderPolicy(org.MFAPolicy, au.User.Role) {
			return domain.ErrForbidden("mfa_enrollment_required", "organization MFA policy requires enrolling 2FA before performing this operation")
		}
		return nil
	}

	ttl := e.cfg.StepUpMFATTL
	if ttl <= 0 {
		ttl = config.DefaultStepUpMFATTL
	}
	now := e.now()
	if au.MFAVerifiedAt == nil || now.Sub(*au.MFAVerifiedAt) > ttl {
		return domain.ErrForbidden("step_up_mfa_required", "recent 2FA verification (step-up MFA) is required for this sensitive operation")
	}
	return nil
}

// PerformStepUpMFA re-verifies the logged-in user's 2FA (TOTP, recovery code, or WebAuthn),
// updates the session's mfa_verified_at timestamp, and returns a refreshed access JWT.
func (e *Engine) PerformStepUpMFA(ctx context.Context, au *AuthenticatedUser, input StepUpMFAInput) (*StepUpMFAResult, error) {
	if au == nil || au.User == nil || au.Session == nil {
		return nil, domain.ErrUnauthorized("authentication required")
	}
	if allowed, retryAfter := e.CheckWindowRateLimit(ctx, "mfa_user:"+au.User.ID, 10, 5*time.Minute); !allowed {
		return nil, domain.ErrRateLimited(fmt.Sprintf("too many MFA attempts; retry after %d seconds", retryAfter))
	}
	now := e.now()
	method, err := e.verifyUserSecondFactor(ctx, au.User.ID, input.Method, input.TOTPCode, input.RecoveryCode, input.WebAuthn, "step_up", now)
	if err != nil {
		return nil, err
	}

	if err := e.store.Users().UpdateSessionMFAVerified(ctx, au.Session.ID, now); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrUnauthorizedCode("session_revoked", "session is no longer active")
		}
		return nil, domain.ErrInternal("failed to update session mfa timestamp", err)
	}
	au.Session.MFAVerifiedAt = &now
	au.MFAVerifiedAt = &now

	accessToken, _, err := e.signAccessTokenForSession(au.User, au.Session, now)
	if err != nil {
		return nil, domain.ErrInternal("failed to sign refreshed access token", err)
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: au.User.OrganizationID,
		Actor:          au.Actor(),
		Action:         "auth.mfa.step_up",
		ResourceType:   "session",
		ResourceID:     au.Session.ID,
		DiffSummary:    map[string]any{"method": method},
	})

	return &StepUpMFAResult{
		AccessToken:   accessToken,
		MFAVerifiedAt: now,
	}, nil
}

// --- TOTP Enrollment ---

// BeginTOTPEnrollment generates a new RFC 6238 TOTP secret, stores it encrypted at rest with
// totp_enabled=false until confirmed, and returns the secret & otpauth URL for QR provisioning.
// If the user already has MFA enabled, fresh step-up MFA is required before re-enrolling TOTP.
func (e *Engine) BeginTOTPEnrollment(ctx context.Context, au *AuthenticatedUser) (*auth.TOTPEnrollment, error) {
	if au == nil || au.User == nil {
		return nil, domain.ErrUnauthorized("authentication required")
	}
	if au.HasMFAEnabled {
		if err := e.VerifyStepUpMFA(ctx, au); err != nil {
			return nil, err
		}
	}
	enroll, err := auth.GenerateTOTPSecret("OvertCMS", au.User.Email)
	if err != nil {
		return nil, domain.ErrInternal("failed to generate totp secret", err)
	}
	enc, err := auth.EncryptSecret(enroll.SecretBase32, e.secretKey)
	if err != nil {
		return nil, domain.ErrInternal("failed to encrypt totp secret", err)
	}

	now := e.now()
	if err := e.store.Users().BeginTOTPEnrollmentAtomic(ctx, au.User.ID, enc, now.Add(totpPendingTTL), now); err != nil {
		return nil, domain.ErrInternal("failed to store totp enrollment", err)
	}
	return &enroll, nil
}

// ConfirmTOTPEnrollment verifies an initial TOTP code before activating TOTP 2FA,
// generates 10 Argon2id-hashed single-use recovery codes, and returns the plaintexts ONCE.
func (e *Engine) ConfirmTOTPEnrollment(ctx context.Context, au *AuthenticatedUser, code string) (*ConfirmTOTPEnrollmentResult, error) {
	if au == nil || au.User == nil {
		return nil, domain.ErrUnauthorized("authentication required")
	}
	if au.HasMFAEnabled {
		if err := e.VerifyStepUpMFA(ctx, au); err != nil {
			return nil, err
		}
	}
	if allowed, retryAfter := e.CheckWindowRateLimit(ctx, "totp_confirm:"+au.User.ID, 10, 5*time.Minute); !allowed {
		return nil, domain.ErrRateLimited(fmt.Sprintf("too many TOTP confirmation attempts; retry after %d seconds", retryAfter))
	}
	mfa, err := e.store.Users().GetMFA(ctx, au.User.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrBadRequest("totp_not_initiated", "call TOTP enroll before confirming")
		}
		return nil, domain.ErrInternal("failed to load mfa state", err)
	}

	now := e.now()
	candidateEnc := mfa.PendingTOTPSecretEncrypted
	lastStepForVerify := int64(0)
	if candidateEnc != "" {
		if mfa.PendingExpiresAt != nil && !mfa.PendingExpiresAt.After(now) {
			return nil, domain.ErrBadRequest("totp_enrollment_expired", "pending TOTP enrollment has expired; start enrollment again")
		}
	} else {
		if !mfa.TOTPEnabled && mfa.TOTPSecretEncrypted != "" {
			candidateEnc = mfa.TOTPSecretEncrypted
			lastStepForVerify = mfa.TOTPLastUsedStep
		} else {
			return nil, domain.ErrBadRequest("totp_not_initiated", "TOTP enrollment has not been initiated")
		}
	}

	secret, usedPrevKey, err := e.decryptSecretWithFallback(candidateEnc)
	if err != nil {
		return nil, domain.ErrInternal("failed to decrypt totp secret", err)
	}

	matchedStep, ok := auth.VerifyTOTP(secret, code, now.Unix(), lastStepForVerify)
	if !ok {
		return nil, domain.ErrUnauthorizedCode("invalid_totp_code", "invalid or replayed TOTP verification code")
	}

	plainCodes, hashes, err := auth.GenerateRecoveryCodes(10)
	if err != nil {
		return nil, domain.ErrInternal("failed to generate recovery codes", err)
	}

	if err := e.store.Users().ConfirmTOTPEnrollmentAtomic(ctx, au.User.ID, candidateEnc, matchedStep, hashes, now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, domain.ErrConflict("totp_enrollment_expired", "pending TOTP enrollment expired or was superseded")
		}
		return nil, domain.ErrInternal("failed to activate totp", err)
	}
	if usedPrevKey {
		if newEnc, encErr := auth.EncryptSecret(secret, e.secretKey); encErr == nil {
			if _, rotErr := e.store.Users().RotateTOTPSecretEncrypted(ctx, au.User.ID, candidateEnc, newEnc, now); rotErr != nil && e.logger != nil {
				e.logger.Warn("failed to lazily re-encrypt confirmed totp secret",
					"user_id", au.User.ID,
					"error", rotErr,
				)
			}
		}
	}

	if au.Session != nil {
		if mfaErr := e.store.Users().UpdateSessionMFAVerified(ctx, au.Session.ID, now); mfaErr != nil {
			e.logger.Warn("failed to record session mfa verification",
				slog.String("session_id", au.Session.ID),
				slog.Any("error", mfaErr),
			)
		}
		au.Session.MFAVerifiedAt = &now
		au.MFAVerifiedAt = &now
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: au.User.OrganizationID,
		Actor:          au.Actor(),
		Action:         "auth.mfa.totp_enrolled",
		ResourceType:   "user",
		ResourceID:     au.User.ID,
	})
	e.notifySecurityAlert(ctx, au.User.OrganizationID, au.User.Email,
		"Two-factor authentication enabled on your OvertCMS account",
		fmt.Sprintf("Hello %s,\n\nAuthenticator app two-factor authentication (TOTP) has been enabled on your OvertCMS account (%s).\n\nIf you did not make this change, contact your workspace administrator immediately.\n",
			au.User.DisplayName, au.User.Email),
	)

	return &ConfirmTOTPEnrollmentResult{
		Enabled:       true,
		RecoveryCodes: plainCodes,
	}, nil
}

// --- WebAuthn / Passkeys ---

// BeginWebAuthnRegistration generates a short-lived WebAuthn registration challenge for au.
func (e *Engine) BeginWebAuthnRegistration(ctx context.Context, au *AuthenticatedUser) (*BeginWebAuthnChallengeResult, error) {
	if au == nil || au.User == nil {
		return nil, domain.ErrUnauthorized("authentication required")
	}
	if au.HasMFAEnabled {
		if err := e.VerifyStepUpMFA(ctx, au); err != nil {
			return nil, err
		}
	}
	challenge, err := e.putWebAuthnChallenge(ctx, au.User.ID, "register")
	if err != nil {
		return nil, err
	}
	return &BeginWebAuthnChallengeResult{
		Challenge: challenge,
		RPID:      e.webAuthnRPID(),
		Origin:    e.webAuthnRPOrigin(),
	}, nil
}

// FinishWebAuthnRegistration verifies the ES256 credential registration and persists the public key.
func (e *Engine) FinishWebAuthnRegistration(ctx context.Context, au *AuthenticatedUser, input FinishWebAuthnRegistrationInput) (*domain.WebAuthnCredential, error) {
	if au == nil || au.User == nil {
		return nil, domain.ErrUnauthorized("authentication required")
	}
	if au.HasMFAEnabled {
		if err := e.VerifyStepUpMFA(ctx, au); err != nil {
			return nil, err
		}
	}

	clientDataBytes, err := auth.DecodeBase64Flexible(input.ClientDataJSON)
	if err != nil {
		return nil, domain.ErrBadRequest("invalid_client_data", fmt.Sprintf("invalid clientDataJson: %v", err))
	}
	submittedChallenge, err := auth.ParseWebAuthnClientDataChallenge(clientDataBytes)
	if err != nil {
		return nil, domain.ErrBadRequest("invalid_client_data", fmt.Sprintf("invalid clientDataJson: %v", err))
	}
	challenge, ok := e.consumeWebAuthnChallenge(ctx, au.User.ID, "register", submittedChallenge)
	if !ok {
		return nil, domain.ErrBadRequest("webauthn_challenge_missing", "no active WebAuthn registration challenge; call register/begin first")
	}

	authDataBytes, err := auth.DecodeBase64Flexible(input.AuthenticatorData)
	if err != nil {
		return nil, domain.ErrBadRequest("invalid_authenticator_data", fmt.Sprintf("invalid authenticatorData: %v", err))
	}
	spkiBytes, err := auth.DecodeBase64Flexible(input.PublicKeySPKI)
	if err != nil {
		return nil, domain.ErrBadRequest("invalid_public_key", fmt.Sprintf("invalid publicKeySpki: %v", err))
	}

	verified, err := auth.VerifyWebAuthnRegistration(auth.WebAuthnRegistrationInput{
		ExpectedChallenge: challenge,
		ExpectedOrigin:    e.webAuthnRPOrigin(),
		ExpectedRPID:      e.webAuthnRPID(),
		CredentialID:      input.CredentialID,
		ClientDataJSON:    clientDataBytes,
		AuthenticatorData: authDataBytes,
		PublicKeySPKI:     spkiBytes,
	})
	if err != nil {
		return nil, domain.ErrUnauthorizedCode("webauthn_registration_failed", err.Error())
	}

	now := e.now()
	label := strings.TrimSpace(input.Label)
	if label == "" {
		label = "Passkey"
	}
	cred := &domain.WebAuthnCredential{
		ID:            domain.NewID(),
		UserID:        au.User.ID,
		CredentialID:  verified.CredentialID,
		Label:         label,
		PublicKeySPKI: verified.PublicKeySPKI,
		SignCount:     verified.SignCount,
		CreatedAt:     now,
	}
	if err := e.store.Users().CreateWebAuthnCredential(ctx, cred); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, domain.ErrConflict("webauthn_credential_exists", "WebAuthn credential is already registered")
		}
		return nil, domain.ErrInternal("failed to store webauthn credential", err)
	}

	if !au.HasMFAEnabled && au.Session != nil {
		if mfaErr := e.store.Users().UpdateSessionMFAVerified(ctx, au.Session.ID, now); mfaErr != nil {
			e.logger.Warn("failed to record session mfa verification",
				slog.String("session_id", au.Session.ID),
				slog.Any("error", mfaErr),
			)
		}
		au.Session.MFAVerifiedAt = &now
		au.MFAVerifiedAt = &now
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: au.User.OrganizationID,
		Actor:          au.Actor(),
		Action:         "auth.webauthn.registered",
		ResourceType:   "webauthn_credential",
		ResourceID:     cred.ID,
		DiffSummary:    map[string]any{"label": cred.Label},
	})
	e.notifySecurityAlert(ctx, au.User.OrganizationID, au.User.Email,
		"New passkey added to your OvertCMS account",
		fmt.Sprintf("Hello %s,\n\nA new passkey (%q) was registered on your OvertCMS account (%s).\n\nIf you did not add this passkey, remove it and contact your workspace administrator immediately.\n",
			au.User.DisplayName, cred.Label, au.User.Email),
	)
	return cred, nil
}

// BeginWebAuthnAssertion issues a WebAuthn assertion challenge for either a pre-auth MFA challenge
// token (purpose="login") or an authenticated user performing step-up MFA (purpose="step_up").
func (e *Engine) BeginWebAuthnAssertion(ctx context.Context, mfaChallengeToken string, au *AuthenticatedUser) (*BeginWebAuthnChallengeResult, error) {
	var userID, purpose string
	switch {
	case strings.TrimSpace(mfaChallengeToken) != "":
		now := e.now()
		claims, jti, err := e.parseMFAChallengeTokenWithJTI(mfaChallengeToken, now)
		if err != nil {
			return nil, domain.ErrUnauthorizedCode("invalid_mfa_challenge", "invalid or expired MFA challenge token")
		}
		if e.isMFAChallengeJTIConsumed(ctx, jti, now) {
			return nil, domain.ErrUnauthorizedCode("invalid_mfa_challenge", "MFA challenge already used")
		}
		userID = claims.Sub
		purpose = "login"
	case au != nil && au.User != nil:
		userID = au.User.ID
		purpose = "step_up"
	default:
		return nil, domain.ErrUnauthorized("authentication or mfaChallengeToken required")
	}

	creds, err := e.store.Users().ListWebAuthnCredentials(ctx, userID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list webauthn credentials", err)
	}
	if len(creds) == 0 {
		return nil, domain.ErrBadRequest("no_webauthn_credentials", "user has no registered WebAuthn credentials")
	}

	challenge, err := e.putWebAuthnChallenge(ctx, userID, purpose)
	if err != nil {
		return nil, err
	}

	allowIDs := make([]string, 0, len(creds))
	for _, c := range creds {
		allowIDs = append(allowIDs, c.CredentialID)
	}
	return &BeginWebAuthnChallengeResult{
		Challenge: challenge,
		RPID:      e.webAuthnRPID(),
		Origin:    e.webAuthnRPOrigin(),
		AllowIDs:  allowIDs,
	}, nil
}

// ListWebAuthnCredentials returns registered WebAuthn credentials for userID (excluding public key material).
func (e *Engine) ListWebAuthnCredentials(ctx context.Context, userID string) ([]domain.WebAuthnCredential, error) {
	creds, err := e.store.Users().ListWebAuthnCredentials(ctx, userID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list webauthn credentials", err)
	}
	return creds, nil
}

// DeleteWebAuthnCredential removes a registered WebAuthn credential owned by userID.
// Removing an MFA factor requires fresh step-up MFA and refuses to delete the last MFA factor
// when the organization's MFA policy requires MFA for the user's role.
func (e *Engine) DeleteWebAuthnCredential(ctx context.Context, au *AuthenticatedUser, credID string) error {
	if au == nil || au.User == nil {
		return domain.ErrUnauthorized("authentication required")
	}
	if au.HasMFAEnabled {
		if err := e.VerifyStepUpMFA(ctx, au); err != nil {
			return err
		}
	}
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return domain.ErrInternal("failed to load organization", err)
	}
	requireMFA := auth.RoleRequiresMFAUnderPolicy(org.MFAPolicy, au.User.Role)
	if err := e.store.Users().DeleteWebAuthnCredentialAtomic(ctx, au.User.ID, credID, requireMFA); err != nil {
		if errors.Is(err, store.ErrLastMFAFactorProtected) {
			return domain.ErrForbidden("mfa_enrollment_required", "cannot remove your last 2FA factor while organization MFA policy requires MFA for your role")
		}
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("webauthn_credential_not_found", "WebAuthn credential not found")
		}
		return domain.ErrInternal("failed to delete webauthn credential", err)
	}
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: au.User.OrganizationID,
		Actor:          au.Actor(),
		Action:         "auth.webauthn.deleted",
		ResourceType:   "webauthn_credential",
		ResourceID:     credID,
	})
	e.notifySecurityAlert(ctx, au.User.OrganizationID, au.User.Email,
		"Passkey removed from your OvertCMS account",
		fmt.Sprintf("Hello %s,\n\nA passkey was removed from your OvertCMS account (%s).\n\nIf you did not make this change, contact your workspace administrator immediately.\n",
			au.User.DisplayName, au.User.Email),
	)
	return nil
}

func (e *Engine) userEnabledMFAMethods(ctx context.Context, userID string) ([]string, *domain.UserMFA, error) {
	methods := make([]string, 0, 3)

	mfaRec, err := e.store.Users().GetMFA(ctx, userID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, nil, domain.ErrInternal("failed to check user mfa", err)
	}
	if mfaRec != nil && mfaRec.TOTPEnabled {
		methods = append(methods, "totp")
		if len(mfaRec.RecoveryCodeHashes) > 0 {
			methods = append(methods, "recovery_code")
		}
	}

	creds, err := e.store.Users().ListWebAuthnCredentials(ctx, userID)
	if err != nil {
		return nil, nil, domain.ErrInternal("failed to check webauthn credentials", err)
	}
	if len(creds) > 0 {
		methods = append(methods, "webauthn")
	}

	return methods, mfaRec, nil
}

func resolveSecondFactorMethod(method, totpCode, recoveryCode string, webauthnPayload *WebAuthnAssertionPayload) string {
	m := strings.TrimSpace(strings.ToLower(method))
	if m != "" {
		return m
	}
	switch {
	case webauthnPayload != nil:
		return "webauthn"
	case strings.TrimSpace(recoveryCode) != "":
		return "recovery_code"
	case strings.TrimSpace(totpCode) != "":
		return "totp"
	default:
		return ""
	}
}

func (e *Engine) verifyUserSecondFactor(
	ctx context.Context,
	userID, method, totpCode, recoveryCode string,
	webauthnPayload *WebAuthnAssertionPayload,
	webauthnPurpose string,
	now time.Time,
) (string, error) {
	method = resolveSecondFactorMethod(method, totpCode, recoveryCode, webauthnPayload)

	switch method {
	case "totp":
		mfaRec, err := e.store.Users().GetMFA(ctx, userID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return "totp", domain.ErrUnauthorizedCode("mfa_not_enabled", "TOTP MFA is not enabled for this user")
			}
			return "totp", domain.ErrInternal("failed to load user mfa state", err)
		}
		if !mfaRec.TOTPEnabled {
			return "totp", domain.ErrUnauthorizedCode("mfa_not_enabled", "TOTP MFA is not enabled for this user")
		}
		return "totp", e.verifyAndAdvanceTOTP(ctx, mfaRec, totpCode, now)

	case "recovery_code":
		if len(recoveryCode) > maxRecoveryCodeLen {
			return "recovery_code", domain.ErrUnauthorizedCode("invalid_recovery_code", "invalid recovery code")
		}
		mfaRec, err := e.store.Users().GetMFA(ctx, userID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return "recovery_code", domain.ErrUnauthorizedCode("invalid_recovery_code", "no recovery codes available")
			}
			return "recovery_code", domain.ErrInternal("failed to load user mfa state", err)
		}
		if !mfaRec.TOTPEnabled || len(mfaRec.RecoveryCodeHashes) == 0 {
			return "recovery_code", domain.ErrUnauthorizedCode("invalid_recovery_code", "no recovery codes available")
		}
		return "recovery_code", e.verifyAndConsumeRecoveryCode(ctx, mfaRec, recoveryCode, now)

	case "webauthn":
		if webauthnPayload == nil {
			return "webauthn", domain.ErrBadRequest("missing_webauthn_payload", "webauthn assertion payload is required")
		}
		cdBytes, err := auth.DecodeBase64Flexible(webauthnPayload.ClientDataJSON)
		if err != nil {
			return "webauthn", domain.ErrBadRequest("invalid_client_data", "invalid clientDataJson")
		}
		submittedChallenge, err := auth.ParseWebAuthnClientDataChallenge(cdBytes)
		if err != nil {
			return "webauthn", domain.ErrBadRequest("invalid_client_data", "invalid clientDataJson")
		}
		challenge, ok := e.consumeWebAuthnChallenge(ctx, userID, webauthnPurpose, submittedChallenge)
		if !ok {
			return "webauthn", domain.ErrBadRequest("webauthn_challenge_missing", "no active WebAuthn assertion challenge; call login/begin first")
		}
		var cred *domain.WebAuthnCredential
		for _, cand := range auth.WebAuthnCredentialIDLookupCandidates(webauthnPayload.CredentialID) {
			c, lookupErr := e.store.Users().GetWebAuthnCredentialByCredentialID(ctx, cand)
			if lookupErr == nil {
				cred = c
				break
			}
			if !errors.Is(lookupErr, store.ErrNotFound) {
				return "webauthn", domain.ErrInternal("failed to load webauthn credential", lookupErr)
			}
		}
		if cred == nil {
			return "webauthn", domain.ErrUnauthorizedCode("invalid_webauthn_credential", "WebAuthn credential not found for user")
		}
		if cred.UserID != userID {
			return "webauthn", domain.ErrUnauthorizedCode("invalid_webauthn_credential", "WebAuthn credential not found for user")
		}
		adBytes, err := auth.DecodeBase64Flexible(webauthnPayload.AuthenticatorData)
		if err != nil {
			return "webauthn", domain.ErrBadRequest("invalid_authenticator_data", "invalid authenticatorData")
		}
		sigBytes, err := auth.DecodeBase64Flexible(webauthnPayload.Signature)
		if err != nil {
			return "webauthn", domain.ErrBadRequest("invalid_signature", "invalid signature")
		}
		newSignCount, err := auth.VerifyWebAuthnAssertion(auth.WebAuthnAssertionInput{
			ExpectedChallenge:   challenge,
			ExpectedOrigin:      e.webAuthnRPOrigin(),
			ExpectedRPID:        e.webAuthnRPID(),
			StoredPublicKeySPKI: cred.PublicKeySPKI,
			StoredSignCount:     cred.SignCount,
			ClientDataJSON:      cdBytes,
			AuthenticatorData:   adBytes,
			Signature:           sigBytes,
		})
		if err != nil {
			if errors.Is(err, auth.ErrWebAuthnClonedCredential) {
				return "webauthn", domain.ErrUnauthorizedCode("webauthn_cloned_credential", err.Error())
			}
			return "webauthn", domain.ErrUnauthorizedCode("webauthn_assertion_failed", err.Error())
		}
		if err := e.store.Users().UpdateWebAuthnSignCountAtomic(ctx, cred.ID, cred.SignCount, newSignCount, now); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return "webauthn", domain.ErrUnauthorizedCode("webauthn_cloned_credential", "WebAuthn sign count conflict or cloned credential detected")
			}
			return "webauthn", domain.ErrInternal("failed to update webauthn signCount", err)
		}
		return "webauthn", nil

	default:
		return method, domain.ErrBadRequest("invalid_mfa_method", "MFA method must be totp, recovery_code, or webauthn")
	}
}

func (e *Engine) verifyAndAdvanceTOTP(ctx context.Context, mfaRec *domain.UserMFA, code string, now time.Time) error {
	if mfaRec == nil || !mfaRec.TOTPEnabled || mfaRec.TOTPSecretEncrypted == "" {
		return domain.ErrUnauthorizedCode("mfa_not_enabled", "TOTP is not enabled")
	}
	secret, usedPrevKey, err := e.decryptSecretWithFallback(mfaRec.TOTPSecretEncrypted)
	if err != nil {
		return domain.ErrInternal("failed to decrypt totp secret", err)
	}
	matchedStep, ok := auth.VerifyTOTP(secret, code, now.Unix(), mfaRec.TOTPLastUsedStep)
	if !ok {
		return domain.ErrUnauthorizedCode("invalid_totp_code", "invalid or already-used TOTP code")
	}
	if err := e.store.Users().AdvanceTOTPStep(ctx, mfaRec.UserID, matchedStep, now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return domain.ErrUnauthorizedCode("invalid_totp_code", "invalid or already-used TOTP code")
		}
		return domain.ErrInternal("failed to persist totp replay guard", err)
	}
	if usedPrevKey {
		if newEnc, encErr := auth.EncryptSecret(secret, e.secretKey); encErr == nil {
			if rotated, rotErr := e.store.Users().RotateTOTPSecretEncrypted(ctx, mfaRec.UserID, mfaRec.TOTPSecretEncrypted, newEnc, now); rotErr != nil {
				if e.logger != nil {
					e.logger.Warn("failed to lazily re-encrypt totp secret",
						"user_id", mfaRec.UserID,
						"error", rotErr,
					)
				}
			} else if rotated {
				mfaRec.TOTPSecretEncrypted = newEnc
			}
		}
	}
	mfaRec.TOTPLastUsedStep = matchedStep
	mfaRec.UpdatedAt = now
	return nil
}

func (e *Engine) verifyAndConsumeRecoveryCode(ctx context.Context, mfaRec *domain.UserMFA, code string, now time.Time) error {
	if mfaRec == nil || len(mfaRec.RecoveryCodeHashes) == 0 {
		return domain.ErrUnauthorizedCode("invalid_recovery_code", "invalid recovery code")
	}
	remaining, ok := auth.ConsumeRecoveryCode(code, mfaRec.RecoveryCodeHashes)
	if !ok {
		return domain.ErrUnauthorizedCode("invalid_recovery_code", "invalid or already-used recovery code")
	}
	if err := e.store.Users().ConsumeRecoveryCodeAtomic(ctx, mfaRec.UserID, mfaRec.UpdatedAt, remaining, now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return domain.ErrUnauthorizedCode("invalid_recovery_code", "invalid or already-used recovery code")
		}
		return domain.ErrInternal("failed to consume recovery code", err)
	}
	mfaRec.RecoveryCodeHashes = remaining
	mfaRec.UpdatedAt = now
	return nil
}

func (e *Engine) webAuthnRPID() string {
	if e.cfg.WebAuthnRPID != "" {
		return e.cfg.WebAuthnRPID
	}
	return config.DefaultWebAuthnRPID
}

func (e *Engine) webAuthnRPOrigin() string {
	if e.cfg.WebAuthnRPOrigin != "" {
		return e.cfg.WebAuthnRPOrigin
	}
	return config.DefaultWebAuthnRPOrigin
}

const maxActiveWebAuthnChallengesPerUser = 4

func webAuthnSlotKey(userID, purpose string, slot uint8) string {
	return "webauthn:slot:" + userID + ":" + purpose + ":" + strconv.Itoa(int(slot))
}

func generateSlottedWebAuthnChallenge(slot uint8) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate webauthn challenge: %w", err)
	}
	// Embed the 2-bit ring slot (0..3) in the low bits of byte 0 (leaving 254 bits
	// of CSPRNG entropy) so every replica writes to at most 4 fixed keys per (user, purpose)
	// and consumes with one atomic GetDel — zero key-count races across Redis replicas.
	b[0] = (b[0] & 0xFC) | (slot & 0x03)
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func decodeWebAuthnChallengeSlot(challenge string) (uint8, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil || len(raw) == 0 {
		return 0, false
	}
	return raw[0] & 0x03, true
}

func (e *Engine) putWebAuthnChallenge(ctx context.Context, userID, purpose string) (string, error) {
	if e.ephemeralStore == nil {
		return "", domain.ErrServiceUnavailable("failed to store webauthn challenge")
	}
	now := e.now()
	var b [1]byte
	_, _ = rand.Read(b[:])
	start := b[0] & 0x03

	// Atomically claim an unoccupied slot via SetNX starting from a cryptographic random
	// offset so concurrent tabs on the same replica OR across Redis replicas never overwrite
	// each other via a check-then-set race.
	var fallbackChallenge string
	var fallbackPayload []byte
	for i := uint8(0); i < maxActiveWebAuthnChallengesPerUser; i++ {
		slot := (start + i) & 0x03
		challenge, err := generateSlottedWebAuthnChallenge(slot)
		if err != nil {
			return "", domain.ErrInternal("failed to generate webauthn challenge", err)
		}
		rec := webauthnChallengeRecord{
			UserID:    userID,
			Purpose:   purpose,
			Challenge: challenge,
			ExpiresAt: now.Add(webauthnChallengeTTL),
		}
		payload, err := json.Marshal(rec)
		if err != nil {
			return "", domain.ErrInternal("failed to encode webauthn challenge", err)
		}
		if i == 0 {
			fallbackChallenge = challenge
			fallbackPayload = payload
		}
		slotKey := webAuthnSlotKey(userID, purpose, slot)
		acquired, err := e.ephemeralStore.SetNX(ctx, slotKey, payload, webauthnChallengeTTL)
		if err != nil {
			if errors.Is(err, cache.ErrEphemeralCapacityExceeded) {
				return "", domain.ErrRateLimited("too many pending WebAuthn challenges; retry shortly")
			}
			return "", domain.ErrServiceUnavailable("failed to store webauthn challenge")
		}
		if acquired {
			return challenge, nil
		}
	}

	// All 4 slots are currently occupied: atomically CAS-evict the oldest slot via
	// CompareAndDelete + SetNX (retrying across slots if a concurrent put already rotated it)
	// so two racing puts can NEVER destroy each other's freshly-issued challenge.
	const maxCASEvictionAttempts = int(maxActiveWebAuthnChallengesPerUser) * 2
	for attempt := 0; attempt < maxCASEvictionAttempts; attempt++ {
		evictSlot := start
		var oldestExpiry time.Time
		var oldestRaw []byte
		foundEmpty := false
		for i := uint8(0); i < maxActiveWebAuthnChallengesPerUser; i++ {
			cand := (start + i) & 0x03
			raw, ok, gErr := e.ephemeralStore.Get(ctx, webAuthnSlotKey(userID, purpose, cand))
			if gErr != nil {
				continue
			}
			if !ok {
				evictSlot = cand
				oldestRaw = nil
				foundEmpty = true
				break
			}
			var existing webauthnChallengeRecord
			if json.Unmarshal(raw, &existing) != nil {
				evictSlot = cand
				oldestRaw = raw
				break
			}
			if oldestExpiry.IsZero() || existing.ExpiresAt.Before(oldestExpiry) {
				oldestExpiry = existing.ExpiresAt
				evictSlot = cand
				oldestRaw = raw
			}
		}
		evictChallenge := fallbackChallenge
		evictPayload := fallbackPayload
		if evictSlot != start {
			var err error
			evictChallenge, err = generateSlottedWebAuthnChallenge(evictSlot)
			if err != nil {
				return "", domain.ErrInternal("failed to generate webauthn challenge", err)
			}
			rec := webauthnChallengeRecord{
				UserID:    userID,
				Purpose:   purpose,
				Challenge: evictChallenge,
				ExpiresAt: now.Add(webauthnChallengeTTL),
			}
			evictPayload, err = json.Marshal(rec)
			if err != nil {
				return "", domain.ErrInternal("failed to encode webauthn challenge", err)
			}
		}
		slotKey := webAuthnSlotKey(userID, purpose, evictSlot)
		if !foundEmpty && oldestRaw != nil {
			deleted, dErr := e.ephemeralStore.CompareAndDelete(ctx, slotKey, oldestRaw)
			if dErr != nil {
				return "", domain.ErrServiceUnavailable("failed to store webauthn challenge")
			}
			if !deleted {
				continue // another replica already rotated this slot; pick the next oldest
			}
		}
		acquired, sErr := e.ephemeralStore.SetNX(ctx, slotKey, evictPayload, webauthnChallengeTTL)
		if sErr != nil {
			if errors.Is(sErr, cache.ErrEphemeralCapacityExceeded) {
				return "", domain.ErrRateLimited("too many pending WebAuthn challenges; retry shortly")
			}
			return "", domain.ErrServiceUnavailable("failed to store webauthn challenge")
		}
		if acquired {
			return evictChallenge, nil
		}
	}
	// If every slot rotated concurrently across all CAS attempts, reject rather than blindly
	// clobbering a fresher challenge issued by a concurrent tab.
	return "", domain.ErrRateLimited("too many concurrent WebAuthn challenges; retry shortly")
}

func (e *Engine) consumeWebAuthnChallenge(ctx context.Context, userID, purpose, challenge string) (string, bool) {
	challenge = strings.TrimSpace(challenge)
	if userID == "" || purpose == "" || challenge == "" || e.ephemeralStore == nil {
		return "", false
	}
	slot, ok := decodeWebAuthnChallengeSlot(challenge)
	if !ok {
		return "", false
	}

	now := e.now()
	slotKey := webAuthnSlotKey(userID, purpose, slot)
	peekRaw, peekOK, peekErr := e.ephemeralStore.Get(ctx, slotKey)
	if peekErr != nil {
		e.logger.Warn("ephemeral webauthn challenge lookup failed", slog.Any("error", peekErr))
		return "", false
	}
	if !peekOK {
		return "", false
	}
	var peekRec webauthnChallengeRecord
	if err := json.Unmarshal(peekRaw, &peekRec); err != nil ||
		peekRec.UserID != userID || peekRec.Purpose != purpose || !peekRec.ExpiresAt.After(now) ||
		subtle.ConstantTimeCompare([]byte(peekRec.Challenge), []byte(challenge)) != 1 {
		return "", false
	}

	// Single atomic CompareAndDelete ensures strictly at-most-once consumption across all
	// replicas AND guarantees a concurrent double-finish can NEVER delete a freshly-issued
	// challenge that later reused the same slot key.
	deleted, err := e.ephemeralStore.CompareAndDelete(ctx, slotKey, peekRaw)
	if err != nil {
		e.logger.Warn("ephemeral webauthn challenge consume failed", slog.Any("error", err))
		return "", false
	}
	if !deleted {
		return "", false
	}
	return peekRec.Challenge, true
}
