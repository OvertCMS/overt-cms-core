package core

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

// SetupInitialOwner creates the very first Owner user when the organization is uninitialized.
// Once initialized, it returns 409 setup_already_completed.
func (e *Engine) SetupInitialOwner(ctx context.Context, input SetupOwnerInput) (*AuthResult, error) {
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}

	initialized, err := e.isOrgInitialized(ctx, org.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to check organization bootstrap state", err)
	}
	if initialized {
		return nil, domain.ErrConflict("setup_already_completed", "initial owner setup has already been completed")
	}

	if e.cfg.SetupToken == "" || subtle.ConstantTimeCompare([]byte(input.SetupToken), []byte(e.cfg.SetupToken)) != 1 {
		return nil, domain.ErrForbidden("setup_token_required", "a valid operator setup token is required")
	}

	email, err := normalizeAndValidateEmail(input.Email)
	if err != nil {
		return nil, domain.ErrValidation("owner setup validation failed", domain.ValidationIssue{
			Field:   "email",
			Label:   "Email",
			Code:    "invalid_email",
			Message: err.Error(),
		})
	}
	if len(input.Password) < minPasswordLength {
		return nil, domain.ErrValidation("owner setup validation failed", domain.ValidationIssue{
			Field:   "password",
			Label:   "Password",
			Code:    "min_length",
			Message: fmt.Sprintf("password must be at least %d characters", minPasswordLength),
			Constraint: map[string]any{
				"minLength": minPasswordLength,
			},
		})
	}
	if len(input.Password) > maxPasswordLength {
		return nil, domain.ErrValidation("owner setup validation failed", domain.ValidationIssue{
			Field:   "password",
			Label:   "Password",
			Code:    "max_length",
			Message: fmt.Sprintf("password must be at most %d bytes", maxPasswordLength),
			Constraint: map[string]any{
				"maxLength": maxPasswordLength,
			},
		})
	}
	if !hasVisiblePasswordChar(input.Password) {
		return nil, domain.ErrValidation("owner setup validation failed", domain.ValidationIssue{
			Field:   "password",
			Label:   "Password",
			Code:    "invalid_password",
			Message: "password must contain at least one visible non-whitespace character",
		})
	}

	displayName := strings.TrimSpace(input.DisplayName)
	if displayName == "" {
		displayName = strings.Split(email, "@")[0]
	}

	pwHash, err := auth.HashPassword(input.Password)
	if err != nil {
		return nil, domain.ErrInternal("failed to hash password", err)
	}

	now := e.now()
	user := &domain.User{
		ID:                        domain.NewID(),
		OrganizationID:            org.ID,
		Email:                     email,
		PasswordHash:              pwHash,
		DisplayName:               displayName,
		Timezone:                  "UTC",
		Locale:                    DefaultLocale,
		Role:                      auth.RoleOwner,
		AllowedPostTypes:          []string{},
		Status:                    domain.UserStatusActive,
		PasswordChangeRecommended: input.RecommendPasswordChange || e.cfg.ManagedMode,
		CreatedAt:                 now,
		UpdatedAt:                 now,
	}

	if err := e.store.Users().CreateInitialOwner(ctx, org.ID, user); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, domain.ErrConflict("setup_already_completed", "initial owner setup has already been completed")
		}
		return nil, domain.ErrInternal("failed to create owner user", err)
	}

	res, err := e.issueSession(ctx, org, user, nil, input.IPAddress, input.UserAgent, false)
	if err != nil {
		return nil, err
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
		Action:         "auth.setup_owner",
		ResourceType:   "user",
		ResourceID:     user.ID,
		DiffSummary:    map[string]any{"email": user.Email, "role": user.Role},
		IPAddress:      input.IPAddress,
		UserAgent:      input.UserAgent,
	})

	return res, nil
}

// ChangePassword updates the authenticated user's password after verifying their current password,
// clears any recommended password-change prompt, and revokes all other active sessions while
// keeping the caller's current session active.
func (e *Engine) ChangePassword(ctx context.Context, au *AuthenticatedUser, input ChangePasswordInput) (*domain.User, error) {
	if au == nil || au.User == nil {
		return nil, domain.ErrUnauthorized("authentication required")
	}
	if allowed, retryAfter := e.CheckWindowRateLimit(ctx, "change_password:"+au.User.ID, 10, 5*time.Minute); !allowed {
		return nil, domain.ErrRateLimited(fmt.Sprintf("too many password change attempts; retry after %d seconds", retryAfter))
	}

	user, err := e.store.Users().GetByID(ctx, au.User.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrUnauthorized("user not found")
		}
		return nil, domain.ErrInternal("failed to load user", err)
	}
	if user.Status != domain.UserStatusActive {
		return nil, domain.ErrForbidden("user_disabled", "user account is disabled")
	}
	if user.PasswordHash == "" {
		return nil, domain.ErrBadRequest("password_auth_not_configured", "this account uses single sign-on and does not have a local password")
	}

	if input.CurrentPassword == "" {
		return nil, domain.ErrValidation("password change validation failed", domain.ValidationIssue{
			Field:   "currentPassword",
			Label:   "Current Password",
			Code:    "required",
			Message: "current password is required",
		})
	}
	if len(input.CurrentPassword) > maxPasswordLength {
		return nil, domain.ErrValidation("password change validation failed", domain.ValidationIssue{
			Field:   "currentPassword",
			Label:   "Current Password",
			Code:    "invalid_current_password",
			Message: "current password is incorrect",
		})
	}
	ok, err := auth.VerifyPassword(input.CurrentPassword, user.PasswordHash)
	if err != nil || !ok {
		return nil, domain.ErrValidation("password change validation failed", domain.ValidationIssue{
			Field:   "currentPassword",
			Label:   "Current Password",
			Code:    "invalid_current_password",
			Message: "current password is incorrect",
		})
	}

	if len(input.NewPassword) < minPasswordLength {
		return nil, domain.ErrValidation("password change validation failed", domain.ValidationIssue{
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
		return nil, domain.ErrValidation("password change validation failed", domain.ValidationIssue{
			Field:   "newPassword",
			Label:   "New Password",
			Code:    "max_length",
			Message: fmt.Sprintf("new password must be %d characters or fewer", maxPasswordLength),
		})
	}
	if !hasVisiblePasswordChar(input.NewPassword) {
		return nil, domain.ErrValidation("password change validation failed", domain.ValidationIssue{
			Field:   "newPassword",
			Label:   "New Password",
			Code:    "invalid_password",
			Message: "new password must contain at least one visible non-whitespace character",
		})
	}
	if input.NewPassword == input.CurrentPassword {
		return nil, domain.ErrValidation("password change validation failed", domain.ValidationIssue{
			Field:   "newPassword",
			Label:   "New Password",
			Code:    "same_password",
			Message: "new password must be different from your current password",
		})
	}

	newHash, err := auth.HashPassword(input.NewPassword)
	if err != nil {
		return nil, domain.ErrInternal("failed to hash new password", err)
	}

	now := e.now()
	keepSessionID := ""
	if au.Session != nil {
		keepSessionID = au.Session.ID
	}
	// Atomically verify user is still active, CAS password_hash, clear prompt, and revoke other sessions in one TX.
	if err := e.store.Users().UpdatePasswordAtomic(ctx, user.ID, user.PasswordHash, newHash, keepSessionID, now); err != nil {
		if errors.Is(err, store.ErrUserDisabled) {
			return nil, domain.ErrForbidden("user_disabled", "user account is disabled")
		}
		if errors.Is(err, store.ErrConflict) {
			return nil, domain.ErrConflict("password_conflict", "password was updated concurrently; please retry")
		}
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrUnauthorized("user not found")
		}
		return nil, domain.ErrInternal("failed to update user password", err)
	}
	user.PasswordHash = newHash
	user.PasswordChangeRecommended = false
	user.UpdatedAt = now

	if e.collabHub != nil {
		e.collabHub.DisconnectUserContext(ctx, user.ID)
	}
	if e.collabTickets != nil {
		e.collabTickets.RevokeByUserContext(ctx, user.ID)
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: user.OrganizationID,
		Actor:          au.Actor(),
		Action:         "auth.password_changed",
		ResourceType:   "user",
		ResourceID:     user.ID,
		IPAddress:      input.IPAddress,
		UserAgent:      input.UserAgent,
	})
	e.notifySecurityAlert(ctx, user.OrganizationID, user.Email,
		"Your OvertCMS password was changed",
		fmt.Sprintf("Hello %s,\n\nThe password for your OvertCMS account (%s) was just updated. Other active sessions were signed out.\n\nIf you did not make this change, contact your workspace administrator immediately.\n",
			user.DisplayName, user.Email),
	)
	return user, nil
}

// DismissPasswordChangePrompt clears the non-blocking recommended password-change banner for the current user.
func (e *Engine) DismissPasswordChangePrompt(ctx context.Context, au *AuthenticatedUser) (*domain.User, error) {
	if au == nil || au.User == nil {
		return nil, domain.ErrUnauthorized("authentication required")
	}
	user, err := e.store.Users().GetByID(ctx, au.User.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrUnauthorized("user not found")
		}
		return nil, domain.ErrInternal("failed to load user", err)
	}
	if !user.PasswordChangeRecommended {
		return user, nil
	}
	now := e.now()
	if err := e.store.Users().DismissPasswordChangePrompt(ctx, user.ID, now); err != nil {
		return nil, domain.ErrInternal("failed to update user", err)
	}
	user.PasswordChangeRecommended = false
	user.UpdatedAt = now
	return user, nil
}

// --- Invitations, Users & Profiles, Roles, Org MFA Policy ---

// CreateInvitation creates a single-use invitation token for a new organization member,
// atomically superseding any prior pending invitation for the same email.
func (e *Engine) CreateInvitation(ctx context.Context, actor domain.Actor, input CreateInvitationInput) (*CreateInvitationResult, error) {
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}
	initialized, err := e.isOrgInitialized(ctx, org.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to check organization bootstrap state", err)
	}
	if !initialized {
		return nil, domain.ErrConflict("setup_required", "initial owner setup must be completed before creating invitations")
	}

	email, err := normalizeAndValidateEmail(input.Email)
	if err != nil {
		return nil, domain.ErrValidation("invitation validation failed", domain.ValidationIssue{
			Field:   "email",
			Label:   "Email",
			Code:    "invalid_email",
			Message: err.Error(),
		})
	}
	role := strings.TrimSpace(input.Role)
	if !auth.IsValidRole(role) {
		return nil, domain.ErrValidation("invitation validation failed", domain.ValidationIssue{
			Field:   "role",
			Label:   "Role",
			Code:    "invalid_enum",
			Message: fmt.Sprintf("invalid role %q", role),
			Constraint: map[string]any{
				"allowedValues": []string{auth.RoleOwner, auth.RoleAdmin, auth.RoleEditor, auth.RoleWriter, auth.RoleViewer},
			},
		})
	}

	// Re-verify human actor's live role and status from the database so a user recently
	// demoted to viewer or disabled cannot use a stale session claim to invite members.
	if actor.Kind == domain.ActorKindUser && strings.TrimSpace(actor.ID) != "" {
		actorUser, aErr := e.store.Users().GetByID(ctx, actor.ID)
		if aErr != nil {
			if errors.Is(aErr, store.ErrNotFound) {
				return nil, domain.ErrUnauthorized("actor user no longer exists")
			}
			return nil, domain.ErrInternal("failed to verify inviting actor", aErr)
		}
		if actorUser.OrganizationID != org.ID || actorUser.Status != domain.UserStatusActive {
			return nil, domain.ErrForbidden("user_inactive", "actor account is not active")
		}
		if !auth.RoleHasCapability(actorUser.Role, auth.CapUserManage) {
			return nil, domain.ErrForbidden("insufficient_role", "actor role does not permit creating invitations")
		}
		if (role == auth.RoleOwner || role == auth.RoleAdmin) && !auth.RoleHasCapability(actorUser.Role, auth.CapOrgManage) {
			return nil, domain.ErrForbidden("insufficient_role", "only organization owners may invite owner or admin users")
		}
	}

	existing, err := e.store.Users().GetByEmail(ctx, org.ID, email)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, domain.ErrInternal("failed to lookup existing user", err)
	}
	if existing != nil {
		return nil, domain.ErrConflict("user_already_exists", fmt.Sprintf("user %q already exists in organization", email))
	}

	plainToken, tokenHash, err := auth.GenerateOpaqueToken()
	if err != nil {
		return nil, domain.ErrInternal("failed to generate invite token", err)
	}

	allowedPT := cleanStringSlice(input.AllowedPostTypes)
	now := e.now()
	inv := &domain.UserInvitation{
		ID:               domain.NewID(),
		OrganizationID:   org.ID,
		Email:            email,
		Role:             role,
		AllowedPostTypes: allowedPT,
		TokenHash:        tokenHash,
		Status:           domain.InvitationStatusPending,
		ExpiresAt:        now.Add(defaultInviteTTL),
		CreatedBy:        actor.ID,
		CreatedAt:        now,
	}
	if createErr := e.store.Users().CreateInvitationSupersedingPendingWithinSeatLimit(ctx, inv, e.cfg.MaxUsers, now); createErr != nil {
		if errors.Is(createErr, store.ErrSeatLimitExceeded) {
			activeCount, otherPending, _ := e.countSeats(ctx, org.ID, now, email)
			return nil, seatLimitError(e.cfg.MaxUsers, activeCount, otherPending)
		}
		return nil, domain.ErrInternal("failed to create invitation", createErr)
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		Actor:          actor,
		Action:         "user.invited",
		ResourceType:   "user_invitation",
		ResourceID:     inv.ID,
		DiffSummary:    map[string]any{"email": inv.Email, "role": inv.Role, "allowedPostTypes": inv.AllowedPostTypes},
	})

	res := &CreateInvitationResult{
		Invitation:  inv,
		InviteToken: plainToken,
	}
	if e.mailer != nil && e.mailer.IsVerified() && org.Notifications.SendInvitations {
		subject := fmt.Sprintf("You have been invited to join %s on OvertCMS", org.Name)
		var body strings.Builder
		fmt.Fprintf(&body, "Hello,\n\nYou have been invited to join %s on OvertCMS with the %q role.\n\n", org.Name, inv.Role)
		if strings.TrimSpace(e.cfg.AdminBaseURL) != "" {
			inviteURL := strings.TrimRight(strings.TrimSpace(e.cfg.AdminBaseURL), "/") + "/accept-invite?token=" + url.QueryEscape(plainToken)
			fmt.Fprintf(&body, "Accept your invitation:\n%s\n\n", inviteURL)
		}
		fmt.Fprintf(&body, "One-time invitation code:\n%s\n\n", plainToken)
		fmt.Fprintf(&body, "This invitation is single-use and expires on %s.\n", inv.ExpiresAt.UTC().Format(time.RFC1123))

		sendCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		sendErr := e.mailer.SendPlainText(sendCtx, inv.Email, subject, body.String())
		cancel()
		if sendErr != nil {
			res.EmailError = sendErr.Error()
			e.logger.Warn("failed to send invitation email", slog.String("email", redactEmail(inv.Email)), slog.Any("error", sendErr))
		} else {
			res.EmailSent = true
		}
	}

	return res, nil
}

// ListInvitations lists invitations for the default organization.
func (e *Engine) ListInvitations(ctx context.Context) ([]domain.UserInvitation, error) {
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}
	invs, err := e.store.Users().ListInvitationsByOrg(ctx, org.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list invitations", err)
	}
	return invs, nil
}

// RevokeInvitation atomically transitions a pending invitation to revoked.
func (e *Engine) RevokeInvitation(ctx context.Context, actor domain.Actor, inviteID string) error {
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return domain.ErrInternal("failed to load organization", err)
	}
	inviteID = strings.TrimSpace(inviteID)
	if inviteID == "" {
		return domain.ErrBadRequest("invalid_invitation", "invitation id is required")
	}
	if err := e.store.Users().RevokeInvitation(ctx, org.ID, inviteID, e.now()); err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			return domain.ErrNotFound("invitation_not_found", fmt.Sprintf("invitation %q not found", inviteID))
		case errors.Is(err, store.ErrInvitationAlreadyAccepted):
			return domain.ErrConflict("invitation_already_accepted", "invitation has already been accepted")
		case errors.Is(err, store.ErrInvitationRevoked), errors.Is(err, store.ErrConflict):
			return domain.ErrConflict("invitation_revoked", "invitation has already been revoked or superseded")
		default:
			return domain.ErrInternal("failed to revoke invitation", err)
		}
	}
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		Actor:          actor,
		Action:         "user.invite_revoked",
		ResourceType:   "user_invitation",
		ResourceID:     inviteID,
	})
	return nil
}

// AcceptInvitation consumes an invitation token, creates the user with the invited role & allowedPostTypes,
// and returns an active session.
func (e *Engine) AcceptInvitation(ctx context.Context, input AcceptInvitationInput) (*AuthResult, error) {
	token := strings.TrimSpace(input.Token)
	if token == "" {
		return nil, domain.ErrBadRequest("invalid_invitation", "invitation token is required")
	}
	if len(input.Password) < minPasswordLength {
		return nil, domain.ErrValidation("accept invitation validation failed", domain.ValidationIssue{
			Field:   "password",
			Label:   "Password",
			Code:    "min_length",
			Message: fmt.Sprintf("password must be at least %d characters", minPasswordLength),
		})
	}
	if len(input.Password) > maxPasswordLength {
		return nil, domain.ErrValidation("accept invitation validation failed", domain.ValidationIssue{
			Field:   "password",
			Label:   "Password",
			Code:    "max_length",
			Message: fmt.Sprintf("password must be at most %d bytes", maxPasswordLength),
		})
	}
	if !hasVisiblePasswordChar(input.Password) {
		return nil, domain.ErrValidation("accept invitation validation failed", domain.ValidationIssue{
			Field:   "password",
			Label:   "Password",
			Code:    "invalid_password",
			Message: "password must contain at least one visible non-whitespace character",
		})
	}

	inv, err := e.store.Users().GetInvitationByTokenHash(ctx, auth.HashOpaqueToken(token))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("invitation_not_found", "invitation token is invalid")
		}
		return nil, domain.ErrInternal("failed to load invitation", err)
	}

	now := e.now()
	if inv.Status == domain.InvitationStatusAccepted || inv.AcceptedAt != nil {
		return nil, domain.ErrConflict("invitation_already_accepted", "invitation has already been accepted")
	}
	if inv.Status == domain.InvitationStatusRevoked || inv.Status == domain.InvitationStatusSuperseded || inv.RevokedAt != nil {
		return nil, domain.ErrConflict("invitation_revoked", "invitation has been revoked or superseded")
	}
	if !inv.ExpiresAt.After(now) {
		return nil, domain.ErrBadRequest("invitation_expired", "invitation has expired")
	}

	pwHash, err := auth.HashPassword(input.Password)
	if err != nil {
		return nil, domain.ErrInternal("failed to hash password", err)
	}

	displayName := strings.TrimSpace(input.DisplayName)
	if displayName == "" {
		displayName = strings.Split(inv.Email, "@")[0]
	}

	user := &domain.User{
		ID:               domain.NewID(),
		OrganizationID:   inv.OrganizationID,
		Email:            inv.Email,
		PasswordHash:     pwHash,
		DisplayName:      displayName,
		Timezone:         "UTC",
		Locale:           DefaultLocale,
		Role:             inv.Role,
		AllowedPostTypes: inv.AllowedPostTypes,
		Status:           domain.UserStatusActive,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	acceptErr := e.store.Users().AcceptInvitationAtomicWithinSeatLimit(ctx, inv.ID, e.cfg.MaxUsers, now, user)
	if acceptErr != nil {
		switch {
		case errors.Is(acceptErr, store.ErrSeatLimitExceeded):
			activeCount, pendingCount, _ := e.countSeats(ctx, inv.OrganizationID, now, "")
			return nil, seatLimitError(e.cfg.MaxUsers, activeCount, pendingCount)
		case errors.Is(acceptErr, store.ErrUniqueViolation):
			return nil, domain.ErrConflict("user_already_exists", "user already exists")
		case errors.Is(acceptErr, store.ErrInvitationExpired):
			return nil, domain.ErrBadRequest("invitation_expired", "invitation has expired")
		case errors.Is(acceptErr, store.ErrInvitationRevoked):
			return nil, domain.ErrConflict("invitation_revoked", "invitation has been revoked or superseded")
		case errors.Is(acceptErr, store.ErrInvitationAlreadyAccepted), errors.Is(acceptErr, store.ErrConflict):
			return nil, domain.ErrConflict("invitation_already_accepted", "invitation has already been accepted")
		default:
			return nil, domain.ErrInternal("failed to accept invitation", acceptErr)
		}
	}

	org, err := e.store.Organizations().GetByID(ctx, inv.OrganizationID)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}

	res, err := e.issueSession(ctx, org, user, nil, input.IPAddress, input.UserAgent, false)
	if err != nil {
		return nil, err
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		Actor:          domain.Actor{Kind: domain.ActorKindUser, ID: user.ID, Name: user.DisplayName},
		Action:         "user.invite_accepted",
		ResourceType:   "user",
		ResourceID:     user.ID,
		DiffSummary:    map[string]any{"email": user.Email, "role": user.Role},
		IPAddress:      input.IPAddress,
		UserAgent:      input.UserAgent,
	})
	return res, nil
}

func (e *Engine) countSeats(ctx context.Context, orgID string, now time.Time, excludePendingEmail string) (activeUsers int, pendingInvites int, err error) {
	users, err := e.store.Users().ListByOrg(ctx, orgID)
	if err != nil {
		return 0, 0, err
	}
	for _, u := range users {
		if u.Status == domain.UserStatusActive {
			activeUsers++
		}
	}
	invites, err := e.store.Users().ListInvitationsByOrg(ctx, orgID)
	if err != nil {
		return 0, 0, err
	}
	for _, inv := range invites {
		if inv.Status != domain.InvitationStatusPending || !inv.ExpiresAt.After(now) {
			continue
		}
		if excludePendingEmail != "" && strings.EqualFold(strings.TrimSpace(inv.Email), strings.TrimSpace(excludePendingEmail)) {
			continue
		}
		pendingInvites++
	}
	return activeUsers, pendingInvites, nil
}

func seatLimitError(maxUsers, activeUsers, pendingInvites int) *domain.APIError {
	used := activeUsers + pendingInvites
	if used > maxUsers {
		used = maxUsers
	}
	apiErr := domain.ErrForbidden(
		"seat_limit_reached",
		fmt.Sprintf("user seat limit reached (%d of %d seats used)", used, maxUsers),
	)
	apiErr.Details = map[string]any{
		"maxUsers":       maxUsers,
		"activeUsers":    activeUsers,
		"pendingInvites": pendingInvites,
	}
	return apiErr
}

// GetSeatUsage returns active seat usage when OVERTCMS_MAX_USERS > 0, or nil when unlimited.
func (e *Engine) GetSeatUsage(ctx context.Context) (*SeatUsage, error) {
	if e.cfg.MaxUsers <= 0 {
		return nil, nil
	}
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}
	active, pending, err := e.countSeats(ctx, org.ID, e.now(), "")
	if err != nil {
		return nil, domain.ErrInternal("failed to compute seat usage", err)
	}
	rem := e.cfg.MaxUsers - active - pending
	if rem < 0 {
		rem = 0
	}
	return &SeatUsage{
		MaxUsers:       e.cfg.MaxUsers,
		ActiveUsers:    active,
		PendingInvites: pending,
		Remaining:      rem,
	}, nil
}

// ListUsers returns all human users in the default organization.
func (e *Engine) ListUsers(ctx context.Context) ([]domain.User, error) {
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}
	users, err := e.store.Users().ListByOrg(ctx, org.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list users", err)
	}
	return users, nil
}

// GetUser fetches a single user by ID.
func (e *Engine) GetUser(ctx context.Context, userID string) (*domain.User, error) {
	usr, err := e.store.Users().GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("user_not_found", fmt.Sprintf("user %q not found", userID))
		}
		return nil, domain.ErrInternal("failed to load user", err)
	}
	return usr, nil
}

// UpdateUserProfile updates a user's writer/editorial profile fields (including linkedAuthorEntryId).
func (e *Engine) UpdateUserProfile(ctx context.Context, userID string, actor domain.Actor, input UpdateUserProfileInput) (*domain.User, error) {
	usr, err := e.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}

	// Enforce core-level RBAC: non-self profile updates require CapUserManage.
	if actor.Kind == domain.ActorKindUser && actor.ID != "" && actor.ID != "admin-user" && actor.ID != userID {
		actorUser, aErr := e.store.Users().GetByID(ctx, actor.ID)
		if aErr != nil {
			if errors.Is(aErr, store.ErrNotFound) {
				return nil, domain.ErrForbidden("insufficient_permissions", "actor user not found")
			}
			return nil, domain.ErrInternal("failed to load actor user", aErr)
		}
		if actorUser.Status != domain.UserStatusActive {
			return nil, domain.ErrForbidden("user_disabled", "actor account is disabled")
		}
		if !auth.RoleHasCapability(actorUser.Role, auth.CapUserManage) {
			return nil, domain.ErrForbidden("insufficient_permissions", fmt.Sprintf("role %q cannot edit other users' profiles", actorUser.Role))
		}
	}

	if input.DisplayName != nil {
		dn := strings.TrimSpace(*input.DisplayName)
		if dn == "" {
			return nil, domain.ErrValidation("profile validation failed", domain.ValidationIssue{
				Field:   "displayName",
				Label:   "Display Name",
				Code:    "required",
				Message: "displayName must not be empty",
			})
		}
		usr.DisplayName = dn
	}
	if input.AvatarAssetID != nil {
		usr.AvatarAssetID = strings.TrimSpace(*input.AvatarAssetID)
	}
	if input.Bio != nil {
		usr.Bio = strings.TrimSpace(*input.Bio)
	}
	if input.Title != nil {
		usr.Title = strings.TrimSpace(*input.Title)
	}
	if input.Timezone != nil {
		tz := strings.TrimSpace(*input.Timezone)
		if _, err := time.LoadLocation(tz); err != nil || tz == "" {
			return nil, domain.ErrValidation("profile validation failed", domain.ValidationIssue{
				Field:   "timezone",
				Label:   "Timezone",
				Code:    "invalid_timezone",
				Message: fmt.Sprintf("invalid timezone %q", tz),
			})
		}
		usr.Timezone = tz
	}
	if input.Locale != nil {
		loc := strings.TrimSpace(*input.Locale)
		if loc != "" {
			usr.Locale = loc
		}
	}
	if input.LinkedAuthorEntryID != nil {
		usr.LinkedAuthorEntryID = strings.TrimSpace(*input.LinkedAuthorEntryID)
	}

	usr.UpdatedAt = e.now()
	if err := e.store.Users().UpdateProfile(ctx, usr); err != nil {
		return nil, domain.ErrInternal("failed to update user profile", err)
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: usr.OrganizationID,
		Actor:          actor,
		Action:         "user.profile_updated",
		ResourceType:   "user",
		ResourceID:     usr.ID,
		DiffSummary: map[string]any{
			"displayName":         usr.DisplayName,
			"linkedAuthorEntryId": usr.LinkedAuthorEntryID,
		},
	})
	return usr, nil
}

// UpdateUserRole updates a user's RBAC role, allowedPostTypes, and/or status while
// enforcing core-level RBAC guards, atomically revoking sessions on disable, and
// strictly preventing demoting or disabling the last active Owner.
func (e *Engine) UpdateUserRole(ctx context.Context, targetUserID string, actor domain.Actor, input UpdateUserRoleInput) (*domain.User, error) {
	usr, err := e.GetUser(ctx, targetUserID)
	if err != nil {
		return nil, err
	}

	prevRole := usr.Role
	prevStatus := usr.Status

	nextRole := usr.Role
	if input.Role != nil {
		r := strings.TrimSpace(*input.Role)
		if !auth.IsValidRole(r) {
			return nil, domain.ErrValidation("role update validation failed", domain.ValidationIssue{
				Field:   "role",
				Label:   "Role",
				Code:    "invalid_enum",
				Message: fmt.Sprintf("invalid role %q", r),
			})
		}
		nextRole = r
	}

	nextStatus := usr.Status
	if input.Status != nil {
		st := strings.TrimSpace(*input.Status)
		if st != domain.UserStatusActive && st != domain.UserStatusDisabled {
			return nil, domain.ErrValidation("role update validation failed", domain.ValidationIssue{
				Field:   "status",
				Label:   "Status",
				Code:    "invalid_enum",
				Message: "status must be active or disabled",
			})
		}
		nextStatus = st
	}

	nextAllowedPT := usr.AllowedPostTypes
	if input.AllowedPostTypes != nil {
		nextAllowedPT = cleanStringSlice(*input.AllowedPostTypes)
	}

	// Enforce core-level RBAC guards for authenticated user actors. The same check runs both
	// pre-transaction (for fast rejection) and again inside UpdateUserAccessAtomic against the
	// locked actor and target rows so a concurrent actor demotion or disabling cannot be bypassed.
	validateActor := func(actorUser *domain.User, targetExistingRole, targetNextRole string) error {
		if actorUser == nil {
			return domain.ErrForbidden("insufficient_permissions", "actor user not found")
		}
		if actorUser.Status != domain.UserStatusActive {
			return domain.ErrForbidden("user_disabled", "actor account is disabled")
		}
		if !auth.RoleHasCapability(actorUser.Role, auth.CapUserManage) {
			return domain.ErrForbidden("insufficient_permissions", fmt.Sprintf("role %q lacks user:manage capability", actorUser.Role))
		}
		if !auth.RoleHasCapability(actorUser.Role, auth.CapOrgManage) {
			if targetExistingRole == auth.RoleOwner || targetNextRole == auth.RoleOwner {
				return domain.ErrForbidden("insufficient_permissions", "only an organization owner can assign or modify the owner role")
			}
		}
		if actorUser.Role != auth.RoleOwner && actorUser.ID == targetUserID {
			return domain.ErrForbidden("insufficient_permissions", "cannot modify your own role, post types, or status")
		}
		if input.AllowedPostTypes != nil && len(actorUser.AllowedPostTypes) > 0 && !containsString(actorUser.AllowedPostTypes, "*") {
			if len(nextAllowedPT) == 0 {
				return domain.ErrForbidden("post_type_not_allowed", "restricted administrators cannot grant unrestricted post type access")
			}
			for _, pt := range nextAllowedPT {
				if pt == "*" || !auth.UserAllowedPostType(actorUser.AllowedPostTypes, pt) {
					return domain.ErrForbidden("post_type_not_allowed", fmt.Sprintf("actor is not permitted to grant access to post type %q", pt))
				}
			}
		}
		return nil
	}

	requireNonOwner := false
	actorUserID := ""
	var txValidateActor func(actorUser *domain.User, targetExistingRole, targetNextRole string) error
	if actor.Kind == domain.ActorKindUser && actor.ID != "" && actor.ID != "admin-user" {
		actorUser, aErr := e.store.Users().GetByID(ctx, actor.ID)
		if aErr != nil {
			if errors.Is(aErr, store.ErrNotFound) {
				return nil, domain.ErrForbidden("insufficient_permissions", "actor user not found")
			}
			return nil, domain.ErrInternal("failed to load actor user", aErr)
		}
		if vErr := validateActor(actorUser, prevRole, nextRole); vErr != nil {
			return nil, vErr
		}
		if !auth.RoleHasCapability(actorUser.Role, auth.CapOrgManage) {
			requireNonOwner = true
		}
		actorUserID = actorUser.ID
		txValidateActor = validateActor
	}

	now := e.now()
	roleArg := ""
	if input.Role != nil {
		roleArg = nextRole
	}
	statusArg := ""
	if input.Status != nil {
		statusArg = nextStatus
	}
	updateErr := e.store.Users().UpdateUserAccessAtomic(ctx, store.UserAccessUpdateParams{
		UserID:              usr.ID,
		ActorUserID:         actorUserID,
		ValidateActor:       txValidateActor,
		Role:                roleArg,
		AllowedPostTypes:    nextAllowedPT,
		SetAllowedPostTypes: input.AllowedPostTypes != nil,
		Status:              statusArg,
		MaxUsers:            e.cfg.MaxUsers,
		RequireNonOwner:     requireNonOwner,
		Now:                 now,
	})
	if updateErr != nil {
		var apiErr *domain.APIError
		if errors.As(updateErr, &apiErr) {
			return nil, apiErr
		}
		if errors.Is(updateErr, store.ErrForbidden) {
			return nil, domain.ErrForbidden("insufficient_permissions", "only an organization owner can assign or modify the owner role")
		}
		if errors.Is(updateErr, store.ErrSeatLimitExceeded) {
			activeCount, pendingCount, _ := e.countSeats(ctx, usr.OrganizationID, now, "")
			return nil, seatLimitError(e.cfg.MaxUsers, activeCount, pendingCount)
		}
		if errors.Is(updateErr, store.ErrConflict) {
			return nil, domain.ErrConflict("last_owner_protected", "cannot demote or disable the last active organization owner")
		}
		if errors.Is(updateErr, store.ErrNotFound) {
			return nil, domain.ErrNotFound("user_not_found", fmt.Sprintf("user %q not found", targetUserID))
		}
		return nil, domain.ErrInternal("failed to update user role", updateErr)
	}
	if fresh, gErr := e.store.Users().GetByID(ctx, usr.ID); gErr == nil && fresh != nil {
		usr.Role = fresh.Role
		usr.Status = fresh.Status
		usr.AllowedPostTypes = fresh.AllowedPostTypes
		usr.UpdatedAt = fresh.UpdatedAt
	} else {
		usr.Role = nextRole
		if input.Status != nil {
			usr.Status = nextStatus
		}
		usr.AllowedPostTypes = nextAllowedPT
		usr.UpdatedAt = now
	}

	if nextStatus == domain.UserStatusDisabled || nextRole != prevRole || input.AllowedPostTypes != nil {
		if e.collabHub != nil {
			e.collabHub.DisconnectUserContext(ctx, usr.ID)
		}
		if e.collabTickets != nil {
			e.collabTickets.RevokeByUserContext(ctx, usr.ID)
		}
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: usr.OrganizationID,
		Actor:          actor,
		Action:         "user.role_updated",
		ResourceType:   "user",
		ResourceID:     usr.ID,
		DiffSummary: map[string]any{
			"previousRole":     prevRole,
			"role":             usr.Role,
			"previousStatus":   prevStatus,
			"status":           usr.Status,
			"allowedPostTypes": usr.AllowedPostTypes,
		},
	})
	e.notifySecurityAlert(ctx, usr.OrganizationID, usr.Email,
		"Your OvertCMS workspace permissions were updated",
		fmt.Sprintf("Hello %s,\n\nYour permissions on OvertCMS were updated by %s.\n\nRole: %s -> %s\nStatus: %s -> %s\n",
			usr.DisplayName, actor.Name, prevRole, usr.Role, prevStatus, usr.Status),
	)
	return usr, nil
}

// GetOrganization returns the default organization.
func (e *Engine) GetOrganization(ctx context.Context) (*domain.Organization, error) {
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}
	return org, nil
}

// UpdateOrganization updates organization name and/or MFA policy.
func (e *Engine) UpdateOrganization(ctx context.Context, actor domain.Actor, input UpdateOrganizationInput) (*domain.Organization, error) {
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}
	prevPolicy := org.MFAPolicy

	if input.Name != nil {
		n := strings.TrimSpace(*input.Name)
		if n == "" {
			return nil, domain.ErrValidation("organization validation failed", domain.ValidationIssue{
				Field:   "name",
				Label:   "Organization Name",
				Code:    "required",
				Message: "organization name must not be empty",
			})
		}
		if strings.ContainsAny(n, "\r\n") {
			return nil, domain.ErrValidation("organization validation failed", domain.ValidationIssue{
				Field:   "name",
				Label:   "Organization Name",
				Code:    "invalid_characters",
				Message: "organization name must not contain newline characters",
			})
		}
		org.Name = n
	}
	if input.MFAPolicy != nil {
		p := strings.TrimSpace(*input.MFAPolicy)
		switch p {
		case domain.MFAPolicyOptional, domain.MFAPolicyRequiredForPublishers, domain.MFAPolicyRequiredForAll:
			org.MFAPolicy = p
		default:
			return nil, domain.ErrValidation("organization validation failed", domain.ValidationIssue{
				Field:   "mfaPolicy",
				Label:   "MFA Policy",
				Code:    "invalid_enum",
				Message: fmt.Sprintf("invalid mfaPolicy %q", p),
				Constraint: map[string]any{
					"allowedValues": []string{
						domain.MFAPolicyOptional,
						domain.MFAPolicyRequiredForPublishers,
						domain.MFAPolicyRequiredForAll,
					},
				},
			})
		}
	}

	if input.Notifications != nil {
		org.Notifications = *input.Notifications
	}

	org.UpdatedAt = e.now()
	if err := e.store.Organizations().Update(ctx, org); err != nil {
		return nil, domain.ErrInternal("failed to update organization", err)
	}

	action := "org.updated"
	if input.MFAPolicy != nil {
		action = "org.mfa_policy_updated"
	}
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		Actor:          actor,
		Action:         action,
		ResourceType:   "organization",
		ResourceID:     org.ID,
		DiffSummary: map[string]any{
			"previousMfaPolicy": prevPolicy,
			"mfaPolicy":         org.MFAPolicy,
			"name":              org.Name,
			"notifications":     org.Notifications,
		},
	})
	return org, nil
}
