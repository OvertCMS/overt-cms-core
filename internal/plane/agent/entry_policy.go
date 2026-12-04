package agent

import (
	"net/http"
	"strings"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/entryapi"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// entryPolicy authorizes shared entry routes with scoped API keys: entries:read/write/publish/
// delete scopes, per-key allowedPostTypes, the site agent-writes kill switch and daily write caps.
type entryPolicy struct {
	engine *core.Engine
}

var _ entryapi.Policy = (*entryPolicy)(nil)

func (p *entryPolicy) SiteSlug(r *http.Request) string { return httpx.ResolveSiteSlug(r, p.engine) }

func (p *entryPolicy) Actor(r *http.Request) domain.Actor { return httpx.AgentActorFromRequest(r) }

func (p *entryPolicy) CanPublish(r *http.Request) bool {
	return httpx.CheckAgentScope(r, auth.ScopeEntriesPublish) == nil
}

// requireScopeAndPostType checks scope, then post-type access, in that order.
func requireScopeAndPostType(r *http.Request, scope, postType, access string) error {
	if err := httpx.CheckAgentScope(r, scope); err != nil {
		return err
	}
	return httpx.CheckAgentPostType(r, postType, access)
}

func (p *entryPolicy) AuthorizeRead(r *http.Request, postType string) error {
	return requireScopeAndPostType(r, auth.ScopeEntriesRead, postType, "read")
}

func (p *entryPolicy) ReferenceTargetFilter(r *http.Request) func(string) bool {
	key := httpx.APIKeyFromContext(r.Context())
	if key == nil || len(key.AllowedPostTypes) == 0 {
		return nil
	}
	allowed := key.AllowedPostTypes
	return func(pt string) bool {
		return auth.APIKeyAllowsPostType(allowed, pt, "read")
	}
}

func (p *entryPolicy) AuthorizePreviewToken(r *http.Request, postType string) error {
	if err := requireScopeAndPostType(r, auth.ScopeEntriesWrite, postType, "write"); err != nil {
		return err
	}
	return httpx.CheckAgentWriteAllowed(r, p.engine, true)
}

func (p *entryPolicy) AuthorizeCreate(r *http.Request, postType string) error {
	return requireScopeAndPostType(r, auth.ScopeEntriesWrite, postType, "write")
}

func (p *entryPolicy) AuthorizeCreateInput(r *http.Request, input *core.CreateEntryInput) error {
	// Creating directly in any non-draft status (e.g. published/scheduled) or setting
	// scheduledAt/unpublishAt requires publish scope.
	if st := strings.TrimSpace(input.Status); st != "" && st != domain.EntryStatusDraft {
		if err := httpx.CheckAgentScope(r, auth.ScopeEntriesPublish); err != nil {
			return err
		}
	} else if input.ScheduledAt != nil || input.UnpublishAt != nil {
		if !p.CanPublish(r) {
			return domain.ErrForbidden("publish_permission_required", "creating published/scheduled entries or setting scheduledAt/unpublishAt requires publish permission")
		}
	}
	if !p.CanPublish(r) {
		input.DisallowPublishMutations = true
	}
	if !input.DryRun {
		return httpx.CheckAgentWriteAllowed(r, p.engine, true)
	}
	return nil
}

func (p *entryPolicy) AuthorizeBatch(r *http.Request, postType string) error {
	return requireScopeAndPostType(r, auth.ScopeEntriesWrite, postType, "write")
}

func (p *entryPolicy) AuthorizeBatchInput(r *http.Request, siteSlug, postType string, input *core.BatchEntriesInput) error {
	chargeableItems := 0
	for _, item := range input.Items {
		op := strings.ToLower(strings.TrimSpace(item.Op))
		switch op {
		case "publish", "schedule", "unpublish", "archive":
			if err := httpx.CheckAgentScope(r, auth.ScopeEntriesPublish); err != nil {
				return err
			}
			if strings.TrimSpace(item.ID) != "" && (op != "schedule" || item.ScheduledAt != nil) {
				chargeableItems++
			}
		case "trash":
			if err := httpx.CheckAgentScope(r, auth.ScopeEntriesDelete); err != nil {
				return err
			}
			if strings.TrimSpace(item.ID) != "" {
				chargeableItems++
			}
		case "create":
			if st := strings.TrimSpace(item.Status); (st != "" && st != domain.EntryStatusDraft) || item.ScheduledAt != nil || item.UnpublishAt != nil {
				if err := httpx.CheckAgentScope(r, auth.ScopeEntriesPublish); err != nil {
					return err
				}
			}
			chargeableItems++
		case "update":
			if item.UnpublishAt != nil || item.ClearUnpublishAt {
				if err := httpx.CheckAgentScope(r, auth.ScopeEntriesPublish); err != nil {
					return err
				}
			}
			if strings.TrimSpace(item.ID) != "" {
				chargeableItems++
			}
		}
	}
	if !p.CanPublish(r) {
		input.DisallowPublishMutations = true
	}
	if err := httpx.CheckAgentWriteAllowed(r, p.engine, false); err != nil {
		return err
	}
	if len(input.Items) > 0 && len(input.Items) <= core.MaxBatchItems && chargeableItems > 0 {
		if _, err := p.engine.GetPostType(r.Context(), siteSlug, postType); err != nil {
			return err
		}
		if key := httpx.APIKeyFromContext(r.Context()); key != nil {
			if err := p.engine.CheckAPIKeyDailyWriteN(r.Context(), key, chargeableItems); err != nil {
				return err
			}
		}
	}
	return nil
}

// AuthorizeEdit checks scope and post-type access only; the shared handler resolves the entry.
func (p *entryPolicy) AuthorizeEdit(r *http.Request, _, postType, _, _ string) (*domain.Entry, error) {
	return nil, requireScopeAndPostType(r, auth.ScopeEntriesWrite, postType, "write")
}

func (p *entryPolicy) AuthorizeUpdateInput(r *http.Request, existing *domain.Entry, input *core.UpdateEntryInput) error {
	if existing.Status == domain.EntryStatusScheduled ||
		((input.UnpublishAt != nil || input.ClearUnpublishAt) && core.IsEntryScheduledOrPublished(existing.Status)) {
		if err := httpx.CheckAgentScope(r, auth.ScopeEntriesPublish); err != nil {
			return err
		}
	}
	if !p.CanPublish(r) {
		input.DisallowPublishMutations = true
	}
	return httpx.CheckAgentWriteAllowed(r, p.engine, true)
}

func (p *entryPolicy) AuthorizeRestore(r *http.Request, existing *domain.Entry) error {
	switch existing.Status {
	case domain.EntryStatusTrashed:
		if err := httpx.CheckAgentScope(r, auth.ScopeEntriesDelete); err != nil {
			return err
		}
	case domain.EntryStatusArchived:
		if err := httpx.CheckAgentScope(r, auth.ScopeEntriesPublish); err != nil {
			return err
		}
	}
	return httpx.CheckAgentWriteAllowed(r, p.engine, true)
}

func (p *entryPolicy) AuthorizeTrash(r *http.Request, postType string) error {
	return requireScopeAndPostType(r, auth.ScopeEntriesDelete, postType, "write")
}

// AllowForceAndPurge is false: agents can never force-delete strong references or purge.
func (p *entryPolicy) AllowForceAndPurge() bool { return false }

func (p *entryPolicy) AuthorizeTrashInput(r *http.Request, input *core.TrashEntryInput) error {
	if err := httpx.CheckAgentWriteAllowed(r, p.engine, true); err != nil {
		return err
	}
	input.Force = false // Agents can NEVER force-delete strong references.
	return nil
}

// AuthorizeTransition: lifecycle transitions strictly require the entries:publish scope.
func (p *entryPolicy) AuthorizeTransition(r *http.Request, postType string) error {
	if err := requireScopeAndPostType(r, auth.ScopeEntriesPublish, postType, "write"); err != nil {
		return err
	}
	return httpx.CheckAgentWriteAllowed(r, p.engine, true)
}

func (p *entryPolicy) AuthorizeVersionRestore(r *http.Request, _, postType, _, _ string) (*domain.Entry, error) {
	if err := requireScopeAndPostType(r, auth.ScopeEntriesWrite, postType, "write"); err != nil {
		return nil, err
	}
	return nil, httpx.CheckAgentWriteAllowed(r, p.engine, true)
}

func (p *entryPolicy) PrepareVersionRestoreInput(_ *http.Request, input *core.RestoreEntryInput) {
	input.EnforceWritePermissions = true
}

func (p *entryPolicy) AuthorizeSingletonUpdate(r *http.Request, slug string) error {
	if err := requireScopeAndPostType(r, auth.ScopeEntriesWrite, slug, "write"); err != nil {
		return err
	}
	return httpx.CheckAgentWriteAllowed(r, p.engine, true)
}
