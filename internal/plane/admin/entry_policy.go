package admin

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/entryapi"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// entryPolicy authorizes shared entry routes for human users: 5-role capabilities, per-user
// allowedPostTypes and writer ownership (via httpx.CheckAdminCanEditEntry).
type entryPolicy struct {
	engine *core.Engine
}

var _ entryapi.Policy = (*entryPolicy)(nil)

func (p *entryPolicy) SiteSlug(r *http.Request) string { return chi.URLParam(r, "siteSlug") }

func (p *entryPolicy) Actor(r *http.Request) domain.Actor { return httpx.AdminActorFromRequest(r) }

func (p *entryPolicy) CanPublish(r *http.Request) bool {
	return httpx.CheckAdminCapability(r, auth.CapEntryPublish) == nil
}

// requireCapabilityAndPostType checks the role capability, then post-type access, in that order.
func requireCapabilityAndPostType(r *http.Request, capability, postType string) error {
	if err := httpx.CheckAdminCapability(r, capability); err != nil {
		return err
	}
	return httpx.CheckAdminPostType(r, postType)
}

func (p *entryPolicy) AuthorizeRead(r *http.Request, postType string) error {
	return requireCapabilityAndPostType(r, auth.CapEntryRead, postType)
}

func (p *entryPolicy) ReferenceTargetFilter(r *http.Request) func(string) bool {
	au := httpx.AuthUserFromContext(r.Context())
	if au == nil || au.User == nil || len(au.User.AllowedPostTypes) == 0 {
		return nil
	}
	allowed := au.User.AllowedPostTypes
	return func(pt string) bool {
		return auth.UserAllowedPostType(allowed, pt)
	}
}

func (p *entryPolicy) AuthorizePreviewToken(r *http.Request, postType string) error {
	return requireCapabilityAndPostType(r, auth.CapEntryCreate, postType)
}

func (p *entryPolicy) AuthorizeCreate(r *http.Request, postType string) error {
	return requireCapabilityAndPostType(r, auth.CapEntryCreate, postType)
}

func (p *entryPolicy) AuthorizeCreateInput(r *http.Request, input *core.CreateEntryInput) error {
	if st := strings.TrimSpace(input.Status); st != "" && st != domain.EntryStatusDraft {
		if err := httpx.CheckAdminCapability(r, auth.CapEntryPublish); err != nil {
			return err
		}
	}
	if !p.CanPublish(r) {
		input.DisallowPublishMutations = true
	}
	return nil
}

func (p *entryPolicy) AuthorizeBatch(r *http.Request, postType string) error {
	return httpx.CheckAdminPostType(r, postType)
}

func (p *entryPolicy) AuthorizeBatchInput(r *http.Request, _, _ string, input *core.BatchEntriesInput) error {
	if len(input.Items) == 0 {
		if err := httpx.CheckAdminCapability(r, auth.CapEntryCreate); err != nil {
			return err
		}
	}
	for _, item := range input.Items {
		switch strings.ToLower(strings.TrimSpace(item.Op)) {
		case "create":
			if err := httpx.CheckAdminCapability(r, auth.CapEntryCreate); err != nil {
				return err
			}
			if st := strings.TrimSpace(item.Status); (st != "" && st != domain.EntryStatusDraft) || item.ScheduledAt != nil || item.UnpublishAt != nil {
				if err := httpx.CheckAdminCapability(r, auth.CapEntryPublish); err != nil {
					return err
				}
			}
		case "update":
			if err := httpx.CheckAdminCapability(r, auth.CapEntryEditAll); err != nil {
				return err
			}
			if item.UnpublishAt != nil || item.ClearUnpublishAt {
				if err := httpx.CheckAdminCapability(r, auth.CapEntryPublish); err != nil {
					return err
				}
			}
		case "publish", "schedule", "unpublish", "archive":
			if err := httpx.CheckAdminCapability(r, auth.CapEntryPublish); err != nil {
				return err
			}
		case "trash":
			if err := httpx.CheckAdminCapability(r, auth.CapEntryDelete); err != nil {
				return err
			}
		default:
			if err := httpx.CheckAdminCapability(r, auth.CapEntryEditAll); err != nil {
				return err
			}
		}
	}
	if !p.CanPublish(r) {
		input.DisallowPublishMutations = true
	}
	return nil
}

// AuthorizeEdit enforces post-type access, edit capability and writer ownership, returning the
// resolved canonical entry so mutations target entry.ID rather than a raw slug.
func (p *entryPolicy) AuthorizeEdit(r *http.Request, siteSlug, postType, idOrSlug, locale string) (*domain.Entry, error) {
	return httpx.CheckAdminCanEditEntry(r, p.engine, siteSlug, postType, idOrSlug, locale)
}

func (p *entryPolicy) AuthorizeUpdateInput(r *http.Request, existing *domain.Entry, input *core.UpdateEntryInput) error {
	if existing.Status == domain.EntryStatusScheduled ||
		((input.UnpublishAt != nil || input.ClearUnpublishAt) && core.IsEntryScheduledOrPublished(existing.Status)) {
		if err := httpx.CheckAdminCapability(r, auth.CapEntryPublish); err != nil {
			return err
		}
	}
	if !p.CanPublish(r) {
		input.DisallowPublishMutations = true
	}
	return nil
}

func (p *entryPolicy) AuthorizeRestore(r *http.Request, existing *domain.Entry) error {
	switch existing.Status {
	case domain.EntryStatusTrashed:
		return httpx.CheckAdminCapability(r, auth.CapEntryDelete)
	case domain.EntryStatusArchived:
		return httpx.CheckAdminCapability(r, auth.CapEntryPublish)
	}
	return nil
}

func (p *entryPolicy) AuthorizeTrash(r *http.Request, postType string) error {
	return requireCapabilityAndPostType(r, auth.CapEntryDelete, postType)
}

// AllowForceAndPurge is true: humans with entry.delete may force-trash and permanently purge.
func (p *entryPolicy) AllowForceAndPurge() bool { return true }

func (p *entryPolicy) AuthorizeTrashInput(*http.Request, *core.TrashEntryInput) error { return nil }

func (p *entryPolicy) AuthorizeTransition(r *http.Request, postType string) error {
	return requireCapabilityAndPostType(r, auth.CapEntryPublish, postType)
}

func (p *entryPolicy) AuthorizeVersionRestore(r *http.Request, siteSlug, postType, id, locale string) (*domain.Entry, error) {
	return httpx.CheckAdminCanEditEntry(r, p.engine, siteSlug, postType, id, locale)
}

func (p *entryPolicy) PrepareVersionRestoreInput(*http.Request, *core.RestoreEntryInput) {}

func (p *entryPolicy) AuthorizeSingletonUpdate(r *http.Request, slug string) error {
	return requireCapabilityAndPostType(r, auth.CapEntryEditAll, slug)
}
