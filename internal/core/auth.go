package core

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
	"unicode"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/ratelimit"
)

const (
	mfaChallengeTTL         = 5 * time.Minute
	webauthnChallengeTTL    = 5 * time.Minute
	totpPendingTTL          = 15 * time.Minute
	oidcStateTTL            = 10 * time.Minute
	defaultInviteTTL        = 7 * 24 * time.Hour
	minPasswordLength       = 8
	maxPasswordLength       = auth.MaxPasswordBytes
	maxRecoveryCodeLen      = 64
	maxEphemeralAuthEntries = 16384
	// dummyArgon2Hash matches auth.DefaultArgon2Params (m=19456,t=2,p=1) so unknown-email
	// and empty-password-hash logins perform equal Argon2id work (preventing timing enumeration).
	dummyArgon2Hash = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

type webauthnChallengeRecord struct {
	UserID    string    `json:"userId"`
	Purpose   string    `json:"purpose"` // "register" | "login" | "step_up"
	Challenge string    `json:"challenge"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type oidcStateRecord struct {
	State        string    `json:"state"`
	Nonce        string    `json:"nonce"`
	CodeVerifier string    `json:"codeVerifier"`
	ExpiresAt    time.Time `json:"expiresAt"`
}

// AuthenticatedUser represents a verified Admin Plane human principal and session.
type AuthenticatedUser struct {
	User          *domain.User
	Session       *domain.UserSession
	MFAVerifiedAt *time.Time
	HasMFAEnabled bool
}

// Actor returns the canonical domain.Actor representation of the authenticated user.
func (a *AuthenticatedUser) Actor() domain.Actor {
	if a == nil || a.User == nil {
		return domain.Actor{Kind: domain.ActorKindUser, ID: "admin-user", Name: "Admin User"}
	}
	name := a.User.DisplayName
	if name == "" {
		name = a.User.Email
	}
	return domain.Actor{
		Kind: domain.ActorKindUser,
		ID:   a.User.ID,
		Name: name,
	}
}

// --- DTOs ---

// SetupOwnerInput bootstraps the initial organization owner when 0 users exist.
type SetupOwnerInput struct {
	SetupToken              string `json:"setupToken"`
	Email                   string `json:"email"`
	Password                string `json:"password"`
	DisplayName             string `json:"displayName"`
	RecommendPasswordChange bool   `json:"recommendPasswordChange,omitempty"`
	IPAddress               string `json:"-"`
	UserAgent               string `json:"-"`
}

// ChangePasswordInput updates an authenticated user's password after verifying their current password.
type ChangePasswordInput struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
	IPAddress       string `json:"-"`
	UserAgent       string `json:"-"`
}

// LoginInput authenticates a human user via email and password (plus optional inline TOTP/recovery code).
type LoginInput struct {
	Email        string `json:"email"`
	Password     string `json:"password"`
	TOTPCode     string `json:"totpCode,omitempty"`
	RecoveryCode string `json:"recoveryCode,omitempty"`
	IPAddress    string `json:"-"`
	UserAgent    string `json:"-"`
}

// AuthResult is returned on successful setup, login, MFA verification, token refresh, or OIDC callback.
type AuthResult struct {
	User                  *domain.User        `json:"user,omitempty"`
	Session               *domain.UserSession `json:"session,omitempty"`
	AccessToken           string              `json:"accessToken,omitempty"`
	RefreshToken          string              `json:"refreshToken,omitempty"`
	ExpiresAt             *time.Time          `json:"expiresAt,omitempty"`
	MFARequired           bool                `json:"mfaRequired,omitempty"`
	MFAMethods            []string            `json:"mfaMethods,omitempty"`
	MFAChallengeToken     string              `json:"mfaChallengeToken,omitempty"`
	MFAEnrollmentRequired bool                `json:"mfaEnrollmentRequired,omitempty"`
}

// WebAuthnAssertionPayload is the JSON payload sent by a client completing a WebAuthn assertion.
type WebAuthnAssertionPayload struct {
	CredentialID      string `json:"credentialId"`
	ClientDataJSON    string `json:"clientDataJson"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
}

// VerifyMFAChallengeInput completes a pre-auth 2FA challenge using TOTP, a recovery code, or WebAuthn.
type VerifyMFAChallengeInput struct {
	MFAChallengeToken string                    `json:"mfaChallengeToken"`
	Method            string                    `json:"method,omitempty"` // "totp" | "recovery_code" | "webauthn"
	TOTPCode          string                    `json:"totpCode,omitempty"`
	RecoveryCode      string                    `json:"recoveryCode,omitempty"`
	WebAuthn          *WebAuthnAssertionPayload `json:"webauthn,omitempty"`
	IPAddress         string                    `json:"-"`
	UserAgent         string                    `json:"-"`
}

// StepUpMFAInput re-verifies a logged-in user's second factor to refresh their step-up MFA window.
type StepUpMFAInput struct {
	Method       string                    `json:"method,omitempty"`
	TOTPCode     string                    `json:"totpCode,omitempty"`
	RecoveryCode string                    `json:"recoveryCode,omitempty"`
	WebAuthn     *WebAuthnAssertionPayload `json:"webauthn,omitempty"`
}

// StepUpMFAResult returns the updated access JWT carrying the fresh mfaVerifiedAt claim.
type StepUpMFAResult struct {
	AccessToken   string    `json:"accessToken"`
	MFAVerifiedAt time.Time `json:"mfaVerifiedAt"`
}

// ConfirmTOTPEnrollmentResult confirms TOTP activation and returns 10 single-use recovery codes ONCE.
type ConfirmTOTPEnrollmentResult struct {
	Enabled       bool     `json:"enabled"`
	RecoveryCodes []string `json:"recoveryCodes"`
}

// BeginWebAuthnChallengeResult returns a WebAuthn registration or assertion challenge.
type BeginWebAuthnChallengeResult struct {
	Challenge string   `json:"challenge"`
	RPID      string   `json:"rpId"`
	Origin    string   `json:"origin"`
	AllowIDs  []string `json:"allowCredentialIds,omitempty"`
}

// FinishWebAuthnRegistrationInput completes registering an ES256 passkey/security key.
type FinishWebAuthnRegistrationInput struct {
	Label             string `json:"label"`
	CredentialID      string `json:"credentialId"`
	ClientDataJSON    string `json:"clientDataJson"`
	AuthenticatorData string `json:"authenticatorData"`
	PublicKeySPKI     string `json:"publicKeySpki"`
}

// StartOIDCLoginResult returns the OIDC authorization redirect URL and CSRF state token.
type StartOIDCLoginResult struct {
	AuthURL     string `json:"authUrl"`
	State       string `json:"state"`
	SealedState string `json:"-"` // AEAD-encrypted state+nonce+PKCE cookie payload for stateless HTTP flows
}

// CreateInvitationInput creates a team member invitation.
type CreateInvitationInput struct {
	Email            string   `json:"email"`
	Role             string   `json:"role"`
	AllowedPostTypes []string `json:"allowedPostTypes,omitempty"`
}

// CreateInvitationResult returns the invitation record, the one-time plaintext invitation token,
// and optional SMTP delivery status.
type CreateInvitationResult struct {
	Invitation  *domain.UserInvitation `json:"invitation"`
	InviteToken string                 `json:"inviteToken"`
	EmailSent   bool                   `json:"emailSent"`
	EmailError  string                 `json:"emailError,omitempty"`
}

// AcceptInvitationInput accepts a pending invitation and creates the user account.
type AcceptInvitationInput struct {
	Token       string `json:"token"`
	Password    string `json:"password"`
	DisplayName string `json:"displayName"`
	IPAddress   string `json:"-"`
	UserAgent   string `json:"-"`
}

// UpdateUserProfileInput updates editable user profile fields.
type UpdateUserProfileInput struct {
	DisplayName         *string `json:"displayName"`
	AvatarAssetID       *string `json:"avatarAssetId"`
	Bio                 *string `json:"bio"`
	Title               *string `json:"title"`
	Timezone            *string `json:"timezone"`
	Locale              *string `json:"locale"`
	LinkedAuthorEntryID *string `json:"linkedAuthorEntryId"`
}

// UpdateUserRoleInput updates a user's RBAC role, allowed post types, or active/disabled status.
type UpdateUserRoleInput struct {
	Role             *string   `json:"role"`
	AllowedPostTypes *[]string `json:"allowedPostTypes"`
	Status           *string   `json:"status"`
}

// UpdateOrganizationInput updates organization-wide security and notification settings.
type UpdateOrganizationInput struct {
	Name          *string                      `json:"name"`
	MFAPolicy     *string                      `json:"mfaPolicy"`
	Notifications *domain.NotificationSettings `json:"notifications"`
}

// ManagedRuntimeInfo reports whether this instance is hosted on a managed cloud platform.
type ManagedRuntimeInfo struct {
	Enabled      bool   `json:"enabled"`
	Plan         string `json:"plan,omitempty"`
	DashboardURL string `json:"dashboardUrl,omitempty"`
}

// AuthStatus reports public, non-secret authentication bootstrap state for the Admin UI.
type AuthStatus struct {
	SetupRequired        bool                `json:"setupRequired"`
	SetupTokenRequired   bool                `json:"setupTokenRequired"`
	SetupTokenConfigured bool                `json:"setupTokenConfigured"`
	OIDCEnabled          bool                `json:"oidcEnabled"`
	SMTPVerified         bool                `json:"smtpVerified"`
	PasswordResetEnabled bool                `json:"passwordResetEnabled"`
	Managed              *ManagedRuntimeInfo `json:"managed,omitempty"`
}

// SeatUsage summarizes configured CMS seat capacity and active usage when OVERTCMS_MAX_USERS > 0.
type SeatUsage struct {
	MaxUsers       int `json:"maxUsers"`
	ActiveUsers    int `json:"activeUsers"`
	PendingInvites int `json:"pendingInvites"`
	Remaining      int `json:"remaining"`
}

// ManagedInfo returns the configured managed-hosting metadata.
func (e *Engine) ManagedInfo() ManagedRuntimeInfo {
	return ManagedRuntimeInfo{
		Enabled:      e.cfg.ManagedMode,
		Plan:         e.cfg.ManagedPlan,
		DashboardURL: e.cfg.ManagedDashboardURL,
	}
}

func (e *Engine) isOrgInitialized(ctx context.Context, orgID string) (bool, error) {
	state, err := e.store.Organizations().GetBootstrapState(ctx, orgID)
	if err != nil {
		return false, err
	}
	if state == domain.OrgBootstrapInitialized {
		return true, nil
	}
	count, err := e.store.Users().CountByOrg(ctx, orgID)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// GetAuthStatus reports whether initial owner setup is still required, whether OIDC SSO is enabled,
// and whether outbound SMTP has been verified.
func (e *Engine) GetAuthStatus(ctx context.Context) (*AuthStatus, error) {
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}
	initialized, err := e.isOrgInitialized(ctx, org.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to check organization bootstrap state", err)
	}
	smtpOK := e.mailer != nil && e.mailer.IsVerified()
	st := &AuthStatus{
		SetupRequired:        !initialized,
		SetupTokenRequired:   true,
		SetupTokenConfigured: e.cfg.SetupToken != "",
		OIDCEnabled:          strings.TrimSpace(e.cfg.OIDCIssuer) != "",
		SMTPVerified:         smtpOK,
		PasswordResetEnabled: smtpOK,
	}
	if e.cfg.ManagedMode {
		m := e.ManagedInfo()
		st.Managed = &m
	}
	return st, nil
}

// CheckWindowRateLimit enforces an arbitrary sliding-window rate limit using the active ratelimit.Limiter.
func (e *Engine) CheckWindowRateLimit(ctx context.Context, key string, limit int, window time.Duration) (bool, int) {
	if limit <= 0 || key == "" || window <= 0 || e.rateLimiter == nil {
		return true, 0
	}
	allowed, retryAfter := e.rateLimiter.AllowWindow(ctx, ratelimit.NormalizeRateLimitKey(key), limit, window)
	if allowed {
		e.RecordRateLimitDecision("allow")
	} else {
		e.RecordRateLimitDecision("deny")
	}
	return allowed, retryAfter
}

// AllowAuthWindow enforces an arbitrary sliding-window rate limit for auth endpoints.
func (e *Engine) AllowAuthWindow(ctx context.Context, key string, limit int, window time.Duration) (bool, int) {
	return e.CheckWindowRateLimit(ctx, key, limit, window)
}

func (e *Engine) notifySecurityAlert(ctx context.Context, orgID, recipientEmail, subject, body string) {
	if e.mailer == nil || !e.mailer.IsVerified() || strings.TrimSpace(recipientEmail) == "" {
		return
	}
	var (
		org *domain.Organization
		err error
	)
	if orgID != "" {
		org, err = e.store.Organizations().GetByID(ctx, orgID)
	} else {
		org, err = e.ensureDefaultOrg(ctx)
	}
	if err != nil || org == nil || !org.Notifications.SecurityAlerts {
		return
	}
	e.sendNotificationAsync(ctx, recipientEmail, subject, body)
}

func (e *Engine) decryptSecret(encrypted string) (string, error) {
	plain, _, err := e.decryptSecretWithFallback(encrypted)
	return plain, err
}

func (e *Engine) decryptSecretWithFallback(encrypted string) (string, bool, error) {
	plain, err := auth.DecryptSecret(encrypted, e.secretKey)
	if err == nil {
		return plain, false, nil
	}
	if len(e.previousSecretKey) > 0 {
		if prevPlain, prevErr := auth.DecryptSecret(encrypted, e.previousSecretKey); prevErr == nil {
			return prevPlain, true, nil
		}
	}
	return "", false, err
}

// RotateSecretsSummary reports the counts of encrypted secrets migrated from
// OVERTCMS_PREVIOUS_SECRET_KEY to OVERTCMS_SECRET_KEY.
type RotateSecretsSummary struct {
	TOTPSecretsRotated        int      `json:"totpSecretsRotated"`
	PendingTOTPSecretsRotated int      `json:"pendingTotpSecretsRotated"`
	WebhookSecretsRotated     int      `json:"webhookSecretsRotated"`
	FormCaptchaSecretsRotated int      `json:"formCaptchaSecretsRotated,omitempty"`
	AlreadyCurrent            int      `json:"alreadyCurrent"`
	FailedCount               int      `json:"failedCount,omitempty"`
	Errors                    []string `json:"errors,omitempty"`
}

// RotateEncryptedSecrets re-encrypts every AES-GCM secret stored in the database
// (active/pending TOTP secrets and webhook signing secrets) that currently decrypts under
// OVERTCMS_PREVIOUS_SECRET_KEY so it is encrypted under OVERTCMS_SECRET_KEY.
// Each row is updated via compare-and-swap so concurrent live rotations remain safe.
// Individual row failures are recorded and skipped so one unreadable row never blocks
// migrating the rest of the database; any per-row failures are returned via errors.Join
// alongside the partial summary.
func (e *Engine) RotateEncryptedSecrets(ctx context.Context) (*RotateSecretsSummary, error) {
	if len(e.secretKey) == 0 {
		return nil, domain.ErrInternal("secret key is not configured", nil)
	}
	summary := &RotateSecretsSummary{}
	now := e.now()
	var rowErrs []error
	recordRowErr := func(msg string, cause error) {
		err := domain.ErrInternal(msg, cause)
		rowErrs = append(rowErrs, err)
		summary.FailedCount++
		summary.Errors = append(summary.Errors, fmt.Sprintf("%s: %v", msg, cause))
	}

	mfaRows, err := e.store.Users().ListAllMFA(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to list user_mfa records for secret rotation", err)
	}
	for _, rec := range mfaRows {
		if rec.TOTPSecretEncrypted != "" {
			plain, usedPrev, decErr := e.decryptSecretWithFallback(rec.TOTPSecretEncrypted)
			switch {
			case decErr != nil:
				recordRowErr(fmt.Sprintf("failed to decrypt totp secret for user %s", rec.UserID), decErr)
			case !usedPrev:
				summary.AlreadyCurrent++
			default:
				newEnc, encErr := auth.EncryptSecret(plain, e.secretKey)
				if encErr != nil {
					recordRowErr(fmt.Sprintf("failed to re-encrypt totp secret for user %s", rec.UserID), encErr)
				} else if rotated, rotErr := e.store.Users().RotateTOTPSecretEncrypted(ctx, rec.UserID, rec.TOTPSecretEncrypted, newEnc, now); rotErr != nil {
					recordRowErr(fmt.Sprintf("failed to persist rotated totp secret for user %s", rec.UserID), rotErr)
				} else if rotated {
					summary.TOTPSecretsRotated++
				}
			}
		}
		if rec.PendingTOTPSecretEncrypted != "" {
			plain, usedPrev, decErr := e.decryptSecretWithFallback(rec.PendingTOTPSecretEncrypted)
			switch {
			case decErr != nil:
				recordRowErr(fmt.Sprintf("failed to decrypt pending totp secret for user %s", rec.UserID), decErr)
			case !usedPrev:
				summary.AlreadyCurrent++
			default:
				newEnc, encErr := auth.EncryptSecret(plain, e.secretKey)
				if encErr != nil {
					recordRowErr(fmt.Sprintf("failed to re-encrypt pending totp secret for user %s", rec.UserID), encErr)
				} else if rotated, rotErr := e.store.Users().RotatePendingTOTPSecretEncrypted(ctx, rec.UserID, rec.PendingTOTPSecretEncrypted, newEnc, now); rotErr != nil {
					recordRowErr(fmt.Sprintf("failed to persist rotated pending totp secret for user %s", rec.UserID), rotErr)
				} else if rotated {
					summary.PendingTOTPSecretsRotated++
				}
			}
		}
	}

	webhooks, err := e.store.Webhooks().ListAll(ctx)
	if err != nil {
		return summary, domain.ErrInternal("failed to list webhooks for secret rotation", err)
	}
	for _, wh := range webhooks {
		if wh.SecretEncrypted != "" {
			plain, usedPrev, decErr := e.decryptSecretWithFallback(wh.SecretEncrypted)
			switch {
			case decErr != nil:
				recordRowErr(fmt.Sprintf("failed to decrypt webhook secret for webhook %s", wh.ID), decErr)
			case !usedPrev:
				summary.AlreadyCurrent++
			default:
				newEnc, encErr := auth.EncryptSecret(plain, e.secretKey)
				if encErr != nil {
					recordRowErr(fmt.Sprintf("failed to re-encrypt webhook secret for webhook %s", wh.ID), encErr)
				} else {
					rotated, rotErr := e.store.Webhooks().RotateSecretEncrypted(ctx, wh.ID, wh.SecretEncrypted, newEnc, now)
					if rotErr != nil {
						recordRowErr(fmt.Sprintf("failed to persist rotated webhook secret for webhook %s", wh.ID), rotErr)
					} else if rotated {
						summary.WebhookSecretsRotated++
					}
				}
			}
		}
		if wh.HeadersEncrypted != "" {
			plain, usedPrev, decErr := e.decryptSecretWithFallback(wh.HeadersEncrypted)
			switch {
			case decErr != nil:
				recordRowErr(fmt.Sprintf("failed to decrypt webhook headers for webhook %s", wh.ID), decErr)
			case !usedPrev:
				summary.AlreadyCurrent++
			default:
				newEnc, encErr := auth.EncryptSecret(plain, e.secretKey)
				if encErr != nil {
					recordRowErr(fmt.Sprintf("failed to re-encrypt webhook headers for webhook %s", wh.ID), encErr)
				} else {
					rotated, rotErr := e.store.Webhooks().RotateHeadersEncrypted(ctx, wh.ID, wh.HeadersEncrypted, newEnc, now)
					if rotErr != nil {
						recordRowErr(fmt.Sprintf("failed to persist rotated webhook headers for webhook %s", wh.ID), rotErr)
					} else if rotated {
						summary.WebhookSecretsRotated++
					}
				}
			}
		}
	}

	if e.store.Forms() != nil {
		forms, fErr := e.store.Forms().ListAllForms(ctx)
		if fErr != nil {
			return summary, domain.ErrInternal("failed to list forms for secret rotation", fErr)
		}
		for _, fm := range forms {
			if fm.CaptchaSecretEncrypted == "" {
				continue
			}
			plain, usedPrev, decErr := e.decryptSecretWithFallback(fm.CaptchaSecretEncrypted)
			switch {
			case decErr != nil:
				recordRowErr(fmt.Sprintf("failed to decrypt captcha secret for form %s", fm.ID), decErr)
			case !usedPrev:
				summary.AlreadyCurrent++
			default:
				newEnc, encErr := auth.EncryptSecret(plain, e.secretKey)
				if encErr != nil {
					recordRowErr(fmt.Sprintf("failed to re-encrypt captcha secret for form %s", fm.ID), encErr)
				} else {
					rotated, rotErr := e.store.Forms().RotateCaptchaSecretEncrypted(ctx, fm.ID, fm.CaptchaSecretEncrypted, newEnc, now)
					if rotErr != nil {
						recordRowErr(fmt.Sprintf("failed to persist rotated captcha secret for form %s", fm.ID), rotErr)
					} else if rotated {
						summary.FormCaptchaSecretsRotated++
					}
				}
			}
		}
	}

	if len(rowErrs) > 0 {
		return summary, errors.Join(rowErrs...)
	}
	return summary, nil
}

func normalizeAndValidateEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" {
		return "", errors.New("email is required")
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || !strings.Contains(email, "@") {
		return "", fmt.Errorf("invalid email address %q", raw)
	}
	return email, nil
}

// hasVisiblePasswordChar returns true if s contains at least one visible,
// non-whitespace, non-control, non-invisible-filler character.
func hasVisiblePasswordChar(s string) bool {
	for _, r := range s {
		if r == unicode.ReplacementChar {
			continue
		}
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		switch r {
		case '\u115F', '\u1160', '\u17B4', '\u17B5', '\u180E', '\u2800', '\u3164', '\uFFA0':
			continue
		}
		if unicode.IsGraphic(r) {
			return true
		}
	}
	return false
}

func cleanStringSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}
