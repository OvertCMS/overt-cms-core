package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/ratelimit"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

const passwordResetTokenTTL = 30 * time.Minute

// RequestPasswordResetInput triggers a single-use password recovery email when SMTP is verified.
type RequestPasswordResetInput struct {
	Email     string `json:"email"`
	IPAddress string `json:"-"`
	UserAgent string `json:"-"`
}

// ConfirmPasswordResetInput completes password recovery using a single-use email token.
type ConfirmPasswordResetInput struct {
	Token       string `json:"token"`
	NewPassword string `json:"newPassword"`
	IPAddress   string `json:"-"`
	UserAgent   string `json:"-"`
}

// ResetPasswordCLIInput performs an operator/CLI break-glass password reset (no SMTP required).
type ResetPasswordCLIInput struct {
	Email    string
	Password string // Optional: when empty, a strong temporary password is generated and password_change_recommended is set.
	ClearMFA bool
}

// ResetPasswordCLIResult reports the outcome of a break-glass CLI password reset.
type ResetPasswordCLIResult struct {
	UserID          string `json:"userId"`
	Email           string `json:"email"`
	Role            string `json:"role"`
	Password        string `json:"password"`
	Generated       bool   `json:"generated"`
	MFACleared      bool   `json:"mfaCleared"`
	SessionsRevoked bool   `json:"sessionsRevoked"`
}

const (
	minPasswordResetResponseFloor   = 50 * time.Millisecond
	passwordResetMailEnqueueMaxWait = 10 * time.Millisecond
)

// RequestPasswordReset initiates self-serve email password recovery.
// Returns 503 when SMTP is not configured/verified. Otherwise always returns nil for valid email syntax
// (even if the account does not exist, is disabled, or uses OIDC-only auth) to prevent account enumeration.
func (e *Engine) RequestPasswordReset(ctx context.Context, input RequestPasswordResetInput) (retErr error) {
	if e.mailer == nil || !e.mailer.IsVerified() {
		return domain.ErrServiceUnavailableCode("smtp_not_configured", "password reset via email requires a verified SMTP server; self-hosted operators can run `overtcms reset-password`")
	}

	startedAt := time.Now()
	defer func() {
		// Normalize timing on all successful (nil) responses so existing vs non-existent
		// accounts cannot be distinguished by token-insert DB latency (~118us vs ~40us).
		if retErr != nil {
			return
		}
		if rem := minPasswordResetResponseFloor - time.Since(startedAt); rem > 0 {
			timer := time.NewTimer(rem)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
		}
	}()

	ipKey := ratelimit.NormalizeIPKey(input.IPAddress)
	if ipKey == "" {
		ipKey = "unknown"
	}
	if allowed, retryAfter := e.CheckWindowRateLimit(ctx, "pw_reset_ip:"+ipKey, 15, 15*time.Minute); !allowed {
		return domain.ErrRateLimited(fmt.Sprintf("too many password reset requests; retry after %d seconds", retryAfter))
	}

	email, err := normalizeAndValidateEmail(input.Email)
	if err != nil {
		return domain.ErrValidation("password reset validation failed", domain.ValidationIssue{
			Field:   "email",
			Label:   "Email",
			Code:    "invalid_email",
			Message: err.Error(),
		})
	}
	if allowed, retryAfter := e.CheckWindowRateLimit(ctx, "pw_reset_email:"+email, 5, 15*time.Minute); !allowed {
		return domain.ErrRateLimited(fmt.Sprintf("too many password reset requests for this email; retry after %d seconds", retryAfter))
	}

	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return domain.ErrInternal("failed to load organization", err)
	}
	user, err := e.store.Users().GetByEmail(ctx, org.ID, email)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return domain.ErrInternal("failed to look up user", err)
	}
	if user == nil || user.Status != domain.UserStatusActive || user.PasswordHash == "" {
		return nil
	}
	// Charge per-user reset counter in the non-evictable security partition so flooding
	// the public LRU cannot bypass per-account password-reset rate limits. Suppress the
	// outbound email silently (returning nil) rather than 429 so an attacker who evicts
	// pw_reset_email from the public LRU cannot distinguish existing vs non-existent accounts.
	if allowed, _ := e.CheckWindowRateLimit(ctx, "pw_reset_user:"+user.ID, 5, 15*time.Minute); !allowed {
		e.logger.Warn("password reset suppressed by per-user rate limit", slog.String("user_id", user.ID))
		return nil
	}

	subject, body, err := e.preparePasswordResetEmail(ctx, org, user)
	if err != nil {
		e.logger.Warn("failed to prepare password reset email", slog.String("email", redactEmail(user.Email)), slog.Any("error", err))
		return nil
	}
	// Bound the synchronous enqueue wait strictly inside minPasswordResetResponseFloor so a
	// saturated mail queue never creates a multi-second timing oracle between existing and
	// non-existent accounts.
	enqueueCtx, enqueueCancel := context.WithTimeout(ctx, passwordResetMailEnqueueMaxWait)
	e.sendNotificationBlocking(enqueueCtx, user.Email, subject, body)
	enqueueCancel()
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		Actor:          domain.Actor{Kind: domain.ActorKindSystem, ID: "password-reset", Name: "Password Reset"},
		Action:         "auth.password_reset_requested",
		ResourceType:   "user",
		ResourceID:     user.ID,
		IPAddress:      input.IPAddress,
		UserAgent:      input.UserAgent,
	})
	return nil
}

func (e *Engine) preparePasswordResetEmail(ctx context.Context, org *domain.Organization, user *domain.User) (string, string, error) {
	plainToken, tokenHash, err := auth.GenerateOpaqueToken()
	if err != nil {
		return "", "", domain.ErrInternal("failed to generate password reset token", err)
	}
	now := e.now()
	tok := &domain.PasswordResetToken{
		ID:        domain.NewID(),
		UserID:    user.ID,
		TokenHash: tokenHash,
		ExpiresAt: now.Add(passwordResetTokenTTL),
		CreatedAt: now,
	}
	if err := e.store.Users().CreatePasswordResetToken(ctx, tok); err != nil {
		return "", "", domain.ErrInternal("failed to store password reset token", err)
	}

	subject := fmt.Sprintf("Reset your %s password", org.Name)
	var body strings.Builder
	name := strings.TrimSpace(user.DisplayName)
	if name == "" {
		name = user.Email
	}
	fmt.Fprintf(&body, "Hello %s,\n\nWe received a request to reset the password for your %s account (%s).\n\n", name, org.Name, user.Email)
	if base := strings.TrimRight(strings.TrimSpace(e.cfg.AdminBaseURL), "/"); base != "" {
		resetURL := base + "/reset-password?token=" + url.QueryEscape(plainToken)
		fmt.Fprintf(&body, "Reset your password:\n%s\n\n", resetURL)
	}
	fmt.Fprintf(&body, "One-time reset code:\n%s\n\n", plainToken)
	fmt.Fprintf(&body, "This link is single-use and expires in %d minutes (at %s). If you did not request this, you can safely ignore this email.\n",
		int(passwordResetTokenTTL/time.Minute), tok.ExpiresAt.UTC().Format(time.RFC1123))
	return subject, body.String(), nil
}

func (e *Engine) issueAndEmailPasswordReset(ctx context.Context, org *domain.Organization, user *domain.User, actor domain.Actor, ipAddress, userAgent string) error {
	subject, body, err := e.preparePasswordResetEmail(ctx, org, user)
	if err != nil {
		return err
	}

	sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	sendErr := e.mailer.SendPlainText(sendCtx, user.Email, subject, body)
	cancel()
	if sendErr != nil {
		return sendErr
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		Actor:          actor,
		Action:         "auth.password_reset_requested",
		ResourceType:   "user",
		ResourceID:     user.ID,
		IPAddress:      ipAddress,
		UserAgent:      userAgent,
	})
	return nil
}

// ConfirmPasswordReset validates a single-use reset token, updates the Argon2id password hash,
// clears password_change_recommended, and revokes all active sessions for that user.
func (e *Engine) ConfirmPasswordReset(ctx context.Context, input ConfirmPasswordResetInput) error {
	ipKey := ratelimit.NormalizeIPKey(input.IPAddress)
	if ipKey == "" {
		ipKey = "unknown"
	}
	if allowed, retryAfter := e.CheckWindowRateLimit(ctx, "pw_reset_confirm:"+ipKey, 15, 15*time.Minute); !allowed {
		return domain.ErrRateLimited(fmt.Sprintf("too many password reset attempts; retry after %d seconds", retryAfter))
	}

	rawToken := strings.TrimSpace(input.Token)
	if rawToken == "" {
		return domain.ErrValidation("password reset validation failed", domain.ValidationIssue{
			Field:   "token",
			Label:   "Reset Token",
			Code:    "required",
			Message: "reset token is required",
		})
	}
	if len(input.NewPassword) < minPasswordLength {
		return domain.ErrValidation("password reset validation failed", domain.ValidationIssue{
			Field:   "newPassword",
			Label:   "New Password",
			Code:    "min_length",
			Message: fmt.Sprintf("new password must be at least %d characters", minPasswordLength),
			Constraint: map[string]any{
				"minLength": minPasswordLength,
			},
		})
	}
	if len(input.NewPassword) > maxPasswordLength {
		return domain.ErrValidation("password reset validation failed", domain.ValidationIssue{
			Field:   "newPassword",
			Label:   "New Password",
			Code:    "max_length",
			Message: fmt.Sprintf("new password must be %d characters or fewer", maxPasswordLength),
		})
	}
	if !hasVisiblePasswordChar(input.NewPassword) {
		return domain.ErrValidation("password reset validation failed", domain.ValidationIssue{
			Field:   "newPassword",
			Label:   "New Password",
			Code:    "invalid_password",
			Message: "new password must contain at least one visible non-whitespace character",
		})
	}

	newHash, err := auth.HashPassword(input.NewPassword)
	if err != nil {
		return domain.ErrInternal("failed to hash new password", err)
	}

	tokenHash := auth.HashOpaqueToken(rawToken)
	now := e.now()
	user, err := e.store.Users().ConsumePasswordResetTokenAndUpdatePasswordAtomic(ctx, tokenHash, newHash, now)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrPasswordResetInvalid):
			return domain.ErrBadRequest("invalid_reset_token", "password reset token is invalid or has already been used")
		case errors.Is(err, store.ErrPasswordResetExpired):
			return domain.ErrBadRequest("expired_reset_token", "password reset token has expired; please request a new one")
		case errors.Is(err, store.ErrUserDisabled):
			return domain.ErrForbidden("user_disabled", "user account is disabled")
		default:
			return domain.ErrInternal("failed to reset password", err)
		}
	}

	if e.collabHub != nil {
		e.collabHub.DisconnectUserContext(ctx, user.ID)
	}
	if e.collabTickets != nil {
		e.collabTickets.RevokeByUserContext(ctx, user.ID)
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: user.OrganizationID,
		Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.Email},
		Action:         "auth.password_reset_completed",
		ResourceType:   "user",
		ResourceID:     user.ID,
		IPAddress:      input.IPAddress,
		UserAgent:      input.UserAgent,
	})
	e.notifySecurityAlert(ctx, user.OrganizationID, user.Email,
		"Your OvertCMS password was reset",
		fmt.Sprintf("Hello %s,\n\nThe password for your OvertCMS account (%s) was just reset and all existing sessions were signed out.\n\nIf you did not perform this reset, contact your workspace administrator immediately.\n",
			user.DisplayName, user.Email),
	)
	return nil
}

// ResetPasswordCLI performs a local break-glass password reset (and optional MFA clear)
// for self-hosted operators and Managed Cloud recovery without requiring SMTP.
func (e *Engine) ResetPasswordCLI(ctx context.Context, input ResetPasswordCLIInput) (*ResetPasswordCLIResult, error) {
	email, err := normalizeAndValidateEmail(input.Email)
	if err != nil {
		return nil, domain.ErrBadRequest("invalid_email", err.Error())
	}

	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}
	target, err := e.store.Users().GetByEmail(ctx, org.ID, email)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("user_not_found", fmt.Sprintf("no user found with email %q", email))
		}
		return nil, domain.ErrInternal("failed to load user", err)
	}

	password := input.Password
	generated := false
	if password == "" {
		buf := make([]byte, 18)
		if _, err := rand.Read(buf); err != nil {
			return nil, domain.ErrInternal("failed to generate temporary password", err)
		}
		password = "ocms_" + hex.EncodeToString(buf)
		generated = true
	} else {
		if len(password) < minPasswordLength {
			return nil, domain.ErrBadRequest("password_too_short", fmt.Sprintf("password must be at least %d characters", minPasswordLength))
		}
		if len(password) > maxPasswordLength {
			return nil, domain.ErrBadRequest("password_too_long", fmt.Sprintf("password must be %d characters or fewer", maxPasswordLength))
		}
		if !hasVisiblePasswordChar(password) {
			return nil, domain.ErrBadRequest("invalid_password", "password must contain at least one visible non-whitespace character")
		}
	}

	newHash, err := auth.HashPassword(password)
	if err != nil {
		return nil, domain.ErrInternal("failed to hash password", err)
	}

	now := e.now()
	updated, err := e.store.Users().ForceResetPasswordAtomic(ctx, target.ID, newHash, generated, input.ClearMFA, now)
	if err != nil {
		if errors.Is(err, store.ErrUserDisabled) {
			return nil, domain.ErrForbidden("user_disabled", "cannot reset password for a disabled user")
		}
		return nil, domain.ErrInternal("failed to force reset password", err)
	}

	if e.collabHub != nil {
		e.collabHub.DisconnectUserContext(ctx, updated.ID)
	}
	if e.collabTickets != nil {
		e.collabTickets.RevokeByUserContext(ctx, updated.ID)
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: updated.OrganizationID,
		Actor:          domain.Actor{Kind: domain.ActorKindSystem, ID: "cli", Name: "CLI Recovery"},
		Action:         "auth.password_reset_cli",
		ResourceType:   "user",
		ResourceID:     updated.ID,
		DiffSummary: map[string]any{
			"email":      updated.Email,
			"generated":  generated,
			"mfaCleared": input.ClearMFA,
		},
	})

	return &ResetPasswordCLIResult{
		UserID:          updated.ID,
		Email:           updated.Email,
		Role:            updated.Role,
		Password:        password,
		Generated:       generated,
		MFACleared:      input.ClearMFA,
		SessionsRevoked: true,
	}, nil
}

// AdminResetUserMFA clears a teammate's TOTP and WebAuthn credentials and revokes their sessions
// so a locked-out member can re-enroll MFA cleanly.
func (e *Engine) AdminResetUserMFA(ctx context.Context, actor domain.Actor, targetUserID string) error {
	user, err := e.store.Users().GetByID(ctx, targetUserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("user_not_found", "user not found")
		}
		return domain.ErrInternal("failed to load user", err)
	}
	now := e.now()
	if err := e.store.Users().ClearUserMFAAtomic(ctx, user.ID, now); err != nil {
		return domain.ErrInternal("failed to clear user MFA", err)
	}
	if e.collabHub != nil {
		e.collabHub.DisconnectUserContext(ctx, user.ID)
	}
	if e.collabTickets != nil {
		e.collabTickets.RevokeByUserContext(ctx, user.ID)
	}
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: user.OrganizationID,
		Actor:          actor,
		Action:         "user.mfa_reset",
		ResourceType:   "user",
		ResourceID:     user.ID,
		DiffSummary:    map[string]any{"email": user.Email},
	})
	e.notifySecurityAlert(ctx, user.OrganizationID, user.Email,
		"Your OvertCMS two-factor authentication was reset",
		fmt.Sprintf("Hello %s,\n\nAn administrator reset the two-factor authentication (TOTP and passkeys) on your OvertCMS account (%s) and signed out active sessions.\n\nPlease sign in and re-enroll two-factor authentication.\n",
			user.DisplayName, user.Email),
	)
	return nil
}

// AdminSendPasswordReset emails a single-use password reset link to a team member when SMTP is verified.
func (e *Engine) AdminSendPasswordReset(ctx context.Context, actor domain.Actor, targetUserID, ipAddress, userAgent string) error {
	if e.mailer == nil || !e.mailer.IsVerified() {
		return domain.ErrServiceUnavailableCode("smtp_not_configured", "sending password reset emails requires a verified SMTP server")
	}
	user, err := e.store.Users().GetByID(ctx, targetUserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("user_not_found", "user not found")
		}
		return domain.ErrInternal("failed to load user", err)
	}
	if user.Status != domain.UserStatusActive {
		return domain.ErrForbidden("user_disabled", "cannot send password reset to a disabled user")
	}
	if user.PasswordHash == "" {
		return domain.ErrBadRequest("password_auth_not_configured", "this account uses single sign-on and does not have a local password")
	}
	org, err := e.store.Organizations().GetByID(ctx, user.OrganizationID)
	if err != nil {
		return domain.ErrInternal("failed to load organization", err)
	}
	if err := e.issueAndEmailPasswordReset(ctx, org, user, actor, ipAddress, userAgent); err != nil {
		return domain.ErrServiceUnavailableCode("smtp_send_failed", "failed to send password reset email: "+err.Error())
	}
	return nil
}
