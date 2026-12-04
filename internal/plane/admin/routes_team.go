package admin

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerTeamRoutes mounts organization settings, user management and invitations.
func registerTeamRoutes(authed chi.Router, engine *core.Engine) {
	// --- Organization Settings & MFA Policy ---
	authed.Get("/admin-api/v1/organization", func(w http.ResponseWriter, r *http.Request) {
		org, err := engine.GetOrganization(r.Context())
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"organization": org})
	})

	authed.Patch("/admin-api/v1/organization", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapOrgManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.UpdateOrganizationInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if input.MFAPolicy != nil {
			if err := engine.VerifyStepUpMFA(r.Context(), httpx.AuthUserFromContext(r.Context())); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		org, err := engine.UpdateOrganization(r.Context(), httpx.AdminActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"organization": org})
	})

	// --- Users, Profiles, Roles & Invitations ---
	authed.Get("/admin-api/v1/users", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.CheckAdminCapability(r, auth.CapUserManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		users, err := engine.ListUsers(r.Context())
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		payload := map[string]any{"users": users}
		if seatUsage, sErr := engine.GetSeatUsage(r.Context()); sErr == nil && seatUsage != nil {
			payload["seatLimit"] = seatUsage
		}
		httpx.WriteJSON(w, http.StatusOK, payload)
	})

	authed.Get("/admin-api/v1/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		targetID := chi.URLParam(r, "id")
		au := httpx.AuthUserFromContext(r.Context())
		if au != nil && au.User != nil && au.User.ID != targetID {
			if err := httpx.CheckAdminCapability(r, auth.CapUserManage); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		usr, err := engine.GetUser(r.Context(), targetID)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"user": usr})
	})

	authed.Patch("/admin-api/v1/users/{id}/profile", func(w http.ResponseWriter, r *http.Request) {
		targetID := chi.URLParam(r, "id")
		au := httpx.AuthUserFromContext(r.Context())
		if au != nil && au.User != nil && au.User.ID != targetID {
			if err := httpx.CheckAdminCapability(r, auth.CapUserManage); err != nil {
				httpx.WriteError(w, err)
				return
			}
			targetUser, err := engine.GetUser(r.Context(), targetID)
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			if targetUser.Role == auth.RoleOwner {
				if err := httpx.CheckAdminCapability(r, auth.CapOrgManage); err != nil {
					httpx.WriteError(w, err)
					return
				}
			}
			if err := checkAdminAllowedPostTypesSubset(au, targetUser.AllowedPostTypes); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		var input core.UpdateUserProfileInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		usr, err := engine.UpdateUserProfile(r.Context(), targetID, httpx.AdminActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"user": usr})
	})

	authed.Patch("/admin-api/v1/users/{id}/role", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapUserManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		targetID := chi.URLParam(r, "id")
		au := httpx.AuthUserFromContext(r.Context())
		if au != nil && au.User != nil && targetID == au.User.ID {
			httpx.WriteError(w, domain.ErrForbidden("self_role_modification_forbidden", "users cannot modify their own role or permissions"))
			return
		}
		targetUser, err := engine.GetUser(r.Context(), targetID)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.UpdateUserRoleInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		touchesOwner := targetUser.Role == auth.RoleOwner || (input.Role != nil && strings.TrimSpace(*input.Role) == auth.RoleOwner)
		if touchesOwner {
			if err := httpx.CheckAdminCapability(r, auth.CapOrgManage); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		if err := engine.VerifyStepUpMFA(r.Context(), au); err != nil {
			httpx.WriteError(w, err)
			return
		}
		// A restricted Admin cannot modify unrestricted users or assign post types outside their own scope.
		if err := checkAdminAllowedPostTypesSubset(au, targetUser.AllowedPostTypes); err != nil {
			httpx.WriteError(w, err)
			return
		}
		effectiveAllowed := targetUser.AllowedPostTypes
		if input.AllowedPostTypes != nil {
			effectiveAllowed = *input.AllowedPostTypes
		}
		if err := checkAdminAllowedPostTypesSubset(au, effectiveAllowed); err != nil {
			httpx.WriteError(w, err)
			return
		}
		usr, err := engine.UpdateUserRole(r.Context(), targetID, httpx.AdminActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"user": usr})
	})

	authed.Post("/admin-api/v1/users/{id}/reset-mfa", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.CheckAdminCapability(r, auth.CapUserManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		targetID := chi.URLParam(r, "id")
		au := httpx.AuthUserFromContext(r.Context())
		if au != nil && au.User != nil && targetID == au.User.ID {
			httpx.WriteError(w, domain.ErrForbidden("self_mfa_reset_forbidden", "use your own account security settings or CLI recovery to reset your own MFA"))
			return
		}
		targetUser, err := engine.GetUser(r.Context(), targetID)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if targetUser.Role == auth.RoleOwner {
			if err := httpx.CheckAdminCapability(r, auth.CapOrgManage); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		if err := engine.VerifyStepUpMFA(r.Context(), au); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := checkAdminAllowedPostTypesSubset(au, targetUser.AllowedPostTypes); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := engine.AdminResetUserMFA(r.Context(), httpx.AdminActorFromRequest(r), targetID); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"mfaCleared": true})
	})

	authed.Post("/admin-api/v1/users/{id}/revoke-sessions", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.CheckAdminCapability(r, auth.CapUserManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		targetID := chi.URLParam(r, "id")
		au := httpx.AuthUserFromContext(r.Context())
		targetUser, err := engine.GetUser(r.Context(), targetID)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if targetUser.Role == auth.RoleOwner {
			if err := httpx.CheckAdminCapability(r, auth.CapOrgManage); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		if err := checkAdminAllowedPostTypesSubset(au, targetUser.AllowedPostTypes); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := engine.RevokeAllUserSessions(r.Context(), targetID, httpx.AdminActorFromRequest(r)); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"revoked": true})
	})

	authed.Post("/admin-api/v1/users/{id}/send-password-reset", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.CheckAdminCapability(r, auth.CapUserManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		targetID := chi.URLParam(r, "id")
		au := httpx.AuthUserFromContext(r.Context())
		targetUser, err := engine.GetUser(r.Context(), targetID)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if targetUser.Role == auth.RoleOwner {
			if err := httpx.CheckAdminCapability(r, auth.CapOrgManage); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		if err := checkAdminAllowedPostTypesSubset(au, targetUser.AllowedPostTypes); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := engine.AdminSendPasswordReset(r.Context(), httpx.AdminActorFromRequest(r), targetID, httpx.ClientIPForConfig(r, engine.Config()), r.UserAgent()); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"sent": true})
	})

	authed.Post("/admin-api/v1/invitations", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.CheckAdminCapability(r, auth.CapUserManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.CreateInvitationInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		au := httpx.AuthUserFromContext(r.Context())
		invRole := strings.TrimSpace(input.Role)
		if invRole == auth.RoleOwner {
			if err := httpx.CheckAdminCapability(r, auth.CapOrgManage); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		if invRole == auth.RoleOwner || invRole == auth.RoleAdmin {
			if err := engine.VerifyStepUpMFA(r.Context(), au); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		if err := checkAdminAllowedPostTypesSubset(au, input.AllowedPostTypes); err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := engine.CreateInvitation(r.Context(), httpx.AdminActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, res)
	})

	authed.Get("/admin-api/v1/invitations", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.CheckAdminCapability(r, auth.CapUserManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		invs, err := engine.ListInvitations(r.Context())
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"invitations": invs})
	})

	authed.Delete("/admin-api/v1/invitations/{id}", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.CheckAdminCapability(r, auth.CapUserManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		invID := strings.TrimSpace(chi.URLParam(r, "id"))
		au := httpx.AuthUserFromContext(r.Context())
		invs, err := engine.ListInvitations(r.Context())
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		for i := range invs {
			if invs[i].ID == invID {
				inv := invs[i]
				if inv.Role == auth.RoleOwner {
					if err := httpx.CheckAdminCapability(r, auth.CapOrgManage); err != nil {
						httpx.WriteError(w, err)
						return
					}
				}
				if inv.Role == auth.RoleOwner || inv.Role == auth.RoleAdmin {
					if err := engine.VerifyStepUpMFA(r.Context(), au); err != nil {
						httpx.WriteError(w, err)
						return
					}
				}
				if err := checkAdminAllowedPostTypesSubset(au, inv.AllowedPostTypes); err != nil {
					httpx.WriteError(w, err)
					return
				}
				break
			}
		}
		if err := engine.RevokeInvitation(r.Context(), httpx.AdminActorFromRequest(r), invID); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": invID})
	})
}
