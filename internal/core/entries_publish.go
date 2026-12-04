package core

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

// PublishEntry re-validates draft_data in publish mode, promotes draft_data -> published_data,
// resets published_at = now() when publishing a scheduled entry early, and auto-creates a 301 redirect
// when a previously published entry's slug changes.
func (e *Engine) PublishEntry(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, actor domain.Actor, input PublishEntryInput) (*domain.Entry, error) {
	site, pt, compMap, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}
	if !pt.Capabilities.Publish {
		return nil, domain.ErrUnprocessable("capability_disabled", fmt.Sprintf("publish capability is disabled on post type %q", pt.Slug))
	}

	entry, err := e.resolveEntry(ctx, site.ID, pt.Slug, idOrSlug, "")
	if err != nil {
		return nil, err
	}
	if entry.Status == domain.EntryStatusTrashed {
		return nil, domain.ErrConflict("entry_trashed", "trashed entries cannot be published; restore the entry first")
	}
	if !domain.CanPublishFromStatus(entry.Status) {
		return nil, domain.ErrConflict("invalid_status_transition", fmt.Sprintf("entries in status %q cannot be published; restore to draft first", entry.Status))
	}
	if err := enforceOptimisticLock(entry, input.ExpectedVersion, input.ExpectedETag); err != nil {
		return nil, err
	}

	valRes, issues := validate.ValidateEntry(entry.DraftData, validate.EntryValidationOptions{
		PostType:             *pt,
		Components:           compMap,
		Mode:                 validate.ModePublish,
		ActorKind:            actor.Kind,
		SkipWritePermissions: true,
	})
	if len(issues) > 0 {
		return nil, domain.ErrValidation("entry publish validation failed", issues...)
	}

	targetPostTypesByID, refErr := e.verifyReferences(ctx, site.ID, *pt, compMap, valRes.References)
	if refErr != nil {
		return nil, refErr
	}
	pubAddedRefs, pubAddedRefErr := e.filterNewlyAddedReferenceTargets(ctx, site.ID, entry.ID, valRes.References)
	if pubAddedRefErr != nil {
		return nil, pubAddedRefErr
	}
	pubVerifyCycles := len(pubAddedRefs) > 0
	if pubVerifyCycles {
		if cycleErr := e.checkReferenceCycles(ctx, site.ID, entry.ID, pt.Slug, pubAddedRefs); cycleErr != nil {
			return nil, cycleErr
		}
	}
	sideloadRollback, err := e.sideloadInlineHTMLMediaWithRollback(ctx, site, actor, compMap, &valRes, false)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed && sideloadRollback != nil {
			sideloadRollback()
		}
	}()
	verifiedAssets, err := e.verifyMediaRefs(ctx, site.ID, valRes.MediaRefs)
	if err != nil {
		return nil, err
	}
	if len(verifiedAssets) > 0 {
		if err := e.canonicalizeInlineMediaSrcs(*pt, compMap, valRes.NormalizedData, verifiedAssets); err != nil {
			return nil, domain.ErrInternal("failed to canonicalize inline media URLs", err)
		}
	}

	now := e.now()
	if input.ClearUnpublishAt && input.UnpublishAt != nil {
		return nil, domain.ErrUnprocessable("invalid_unpublish_time", "cannot both set and clear unpublishAt in the same request")
	}
	nextUnpublishAt := entry.UnpublishAt
	if input.ClearUnpublishAt {
		nextUnpublishAt = nil
	} else if input.UnpublishAt != nil {
		u := input.UnpublishAt.UTC()
		nextUnpublishAt = &u
	}
	if nextUnpublishAt != nil && !nextUnpublishAt.After(now.Add(minScheduleLeadTime)) {
		return nil, domain.ErrUnprocessable("invalid_unpublish_time", "unpublishAt must be at least 30 seconds in the future")
	}

	prevPublishedSlug := entry.LastPublishedSlug
	if prevPublishedSlug == "" && entry.PublishedData != nil {
		prevPublishedSlug = entry.Slug
	}
	wasPublishedBefore := entry.PublishedData != nil || prevPublishedSlug != ""
	newSlug := extractSlug(*pt, "", valRes.NormalizedData)
	if newSlug == "" && entry.DraftSlug != "" {
		newSlug = entry.DraftSlug
	}
	if newSlug == "" {
		newSlug = entry.Slug
	}
	if newSlug != "" && newSlug != entry.Slug {
		if existing, err := e.store.Entries().GetBySlug(ctx, site.ID, pt.Slug, entry.Locale, newSlug); err == nil && existing != nil && existing.ID != entry.ID {
			return nil, domain.ErrConflict("slug_already_exists", fmt.Sprintf("slug %q already exists for %s in locale %q", newSlug, pt.Slug, entry.Locale))
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrInternal("failed to check slug uniqueness", err)
		}
	}
	if err := e.checkUniqueFields(ctx, site.ID, *pt, entry.Locale, entry.ID, valRes.NormalizedData); err != nil {
		return nil, err
	}

	newPublicURL, newPublicPath := computePublicURL(site.BaseURL, pt.URLTemplate, newSlug, entry.Locale)
	_, oldPublicPath := computePublicURL(site.BaseURL, pt.URLTemplate, prevPublishedSlug, entry.Locale)

	var (
		redirect             *domain.Redirect
		collapseRedirectFrom string
		collapseRedirectTo   string
	)
	if wasPublishedBefore && pt.URLTemplate != "" && prevPublishedSlug != "" && newSlug != "" && prevPublishedSlug != newSlug && oldPublicPath != "" && newPublicPath != "" && oldPublicPath != newPublicPath {
		redirect = &domain.Redirect{
			ID:         domain.NewID(),
			SiteID:     site.ID,
			FromPath:   oldPublicPath,
			ToPath:     newPublicPath,
			EntryID:    entry.ID,
			StatusCode: 301,
			CreatedAt:  now,
		}
		collapseRedirectFrom = oldPublicPath
		collapseRedirectTo = newPublicPath
	}

	prevVersion := entry.Version
	updated := *entry
	updated.Status = domain.EntryStatusPublished
	updated.DraftData = valRes.NormalizedData
	updated.PublishedData = CloneDataMap(valRes.NormalizedData)
	updated.Slug = newSlug
	updated.LastPublishedSlug = newSlug
	updated.DraftSlug = ""
	updated.PublicURL = newPublicURL
	updated.UnpublishAt = nextUnpublishAt
	updated.ScheduledAt = nil
	updated.TrashedAt = nil
	// Critical rule: transitioning from scheduled -> published now MUST reset published_at = now()!
	if entry.Status == domain.EntryStatusScheduled || updated.PublishedAt == nil {
		p := now
		updated.PublishedAt = &p
	}
	pu := now
	updated.PublishedUpdatedAt = &pu
	updated.Version = prevVersion + 1
	updated.SchemaVersionAtWrite = pt.SchemaVersion
	updated.UpdatedAt = now
	updated.UpdatedBy = actor
	if err := domain.ValidateEntryStateInvariants(&updated); err != nil {
		return nil, domain.ErrUnprocessable("invalid_entry_state", err.Error())
	}
	updated.DisplayLabel, updated.LabelKey, updated.SearchKey = extractDisplayLabelAndSearchKey(*pt, updated.Slug, updated.PublishedData)
	updated.ETag = ComputeEntryETagForEntry(&updated)

	ver := &domain.EntryVersion{
		ID:             domain.NewID(),
		EntryID:        updated.ID,
		SiteID:         site.ID,
		Version:        updated.Version,
		Status:         updated.Status,
		DataSnapshot:   updated.PublishedData,
		DiffSummary:    "published",
		CommitMessage:  strings.TrimSpace(input.CommitMessage),
		Actor:          actor,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		CreatedAt:      now,
	}

	fieldIdx := buildFieldIndexRows(site.ID, pt.ID, updated.ID, *pt, compMap, updated.PublishedData)
	refRows, err := e.buildDualSnapshotRefs(ctx, site.ID, *pt, compMap, updated.ID, valRes.References, targetPostTypesByID, updated.Status, updated.PublishedData, true)
	if err != nil {
		return nil, err
	}
	mediaRefRows, err := e.buildDualSnapshotMediaRefs(ctx, site.ID, updated.ID, *pt, compMap, valRes.MediaRefs, updated.Status, updated.PublishedData, true)
	if err != nil {
		return nil, err
	}
	uniqueVals := extractEntryUniqueValues(pt, site.ID, updated.ID, updated.Locale, updated.Status, updated.DraftData, updated.PublishedData)

	surrogateKeys := entrySurrogateKeys(site.Slug, pt.Slug, updated.ID, true, redirect != nil || newPublicPath != "")
	outboxEv := newOutboxEvent(site.ID, domain.EventEntryPublished, "entry", updated.ID, map[string]any{
		"postType":  pt.Slug,
		"slug":      updated.Slug,
		"locale":    updated.Locale,
		"status":    updated.Status,
		"version":   updated.Version,
		"publicUrl": updated.PublicURL,
	}, surrogateKeys, now)

	auditEv := AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "entry.published",
		ResourceType:   "entry",
		ResourceID:     updated.ID,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		DiffSummary:    map[string]any{"postType": pt.Slug, "slug": updated.Slug, "version": updated.Version},
	}
	auditLog := e.buildAuditLog(ctx, auditEv)

	if err := e.store.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
		Entry:                         &updated,
		Version:                       ver,
		FieldIndex:                    fieldIdx,
		References:                    refRows,
		MediaRefs:                     mediaRefRows,
		UniqueValues:                  uniqueVals,
		ReplaceUniqueValues:           true,
		Redirect:                      redirect,
		Outbox:                        outboxEv,
		AuditLog:                      auditLog,
		ExpectedVersion:               prevVersion,
		ExpectedPostTypeSchemaVersion: pt.SchemaVersion,
		ExpectedStatuses:              domain.EntryPublishableStatuses(),
		VerifyReferenceTargets:        true,
		VerifyReferenceCycles:         pubVerifyCycles,
		ClearRedirectFromPath:         newPublicPath,
		CollapseRedirectFrom:          collapseRedirectFrom,
		CollapseRedirectTo:            collapseRedirectTo,
	}); err != nil {
		return nil, e.mapEntryUpdateErr(ctx, site.ID, entry.ID, input.ExpectedVersion, err)
	}
	committed = true

	e.InvalidateDeliveryCache(ctx, surrogateKeys...)

	if auditLog == nil {
		e.RecordAudit(ctx, auditEv)
	}
	e.broadcastEntrySaved(ctx, site.ID, &updated, actor)

	return &updated, nil
}

// ScheduleEntry validates draft_data in publish mode and schedules the entry for future publication.
func (e *Engine) ScheduleEntry(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, actor domain.Actor, input ScheduleEntryInput) (*domain.Entry, error) {
	site, pt, compMap, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}
	if !pt.Capabilities.Schedule {
		return nil, domain.ErrUnprocessable("capability_disabled", fmt.Sprintf("schedule capability is disabled on post type %q", pt.Slug))
	}

	entry, err := e.resolveEntry(ctx, site.ID, pt.Slug, idOrSlug, "")
	if err != nil {
		return nil, err
	}
	if entry.Status == domain.EntryStatusTrashed {
		return nil, domain.ErrConflict("entry_trashed", "trashed entries cannot be scheduled; restore the entry first")
	}
	if !domain.CanScheduleFromStatus(entry.Status) {
		return nil, domain.ErrConflict("invalid_status_transition", fmt.Sprintf("entries in status %q cannot be scheduled; transition to draft first", entry.Status))
	}
	if err := enforceOptimisticLock(entry, input.ExpectedVersion, input.ExpectedETag); err != nil {
		return nil, err
	}

	now := e.now()
	schedAt := input.ScheduledAt.UTC()
	if schedAt.IsZero() || !schedAt.After(now.Add(minScheduleLeadTime)) {
		return nil, domain.ErrUnprocessable("schedule_in_past", "scheduledAt must be at least 30 seconds in the future", domain.ValidationIssue{
			Field:   "scheduledAt",
			Label:   "Scheduled At",
			Code:    "schedule_in_past",
			Message: "scheduledAt must be strictly more than 30 seconds in the future",
		})
	}
	unpublishAt := entry.UnpublishAt
	if input.UnpublishAt != nil {
		u := input.UnpublishAt.UTC()
		unpublishAt = &u
	}
	if unpublishAt != nil && !unpublishAt.After(schedAt) {
		return nil, domain.ErrUnprocessable("invalid_unpublish_time", "unpublishAt must be strictly after scheduledAt", domain.ValidationIssue{
			Field:   "unpublishAt",
			Label:   "Unpublish At",
			Code:    "invalid_unpublish_time",
			Message: "unpublishAt must be strictly after scheduledAt",
		})
	}

	valRes, issues := validate.ValidateEntry(entry.DraftData, validate.EntryValidationOptions{
		PostType:             *pt,
		Components:           compMap,
		Mode:                 validate.ModePublish,
		ActorKind:            actor.Kind,
		SkipWritePermissions: true,
	})
	if len(issues) > 0 {
		return nil, domain.ErrValidation("entry schedule validation failed", issues...)
	}

	targetPostTypesByID, refErr := e.verifyReferences(ctx, site.ID, *pt, compMap, valRes.References)
	if refErr != nil {
		return nil, refErr
	}
	pubAddedRefs, pubAddedRefErr := e.filterNewlyAddedReferenceTargets(ctx, site.ID, entry.ID, valRes.References)
	if pubAddedRefErr != nil {
		return nil, pubAddedRefErr
	}
	pubVerifyCycles := len(pubAddedRefs) > 0
	if pubVerifyCycles {
		if cycleErr := e.checkReferenceCycles(ctx, site.ID, entry.ID, pt.Slug, pubAddedRefs); cycleErr != nil {
			return nil, cycleErr
		}
	}
	sideloadRollback, err := e.sideloadInlineHTMLMediaWithRollback(ctx, site, actor, compMap, &valRes, false)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed && sideloadRollback != nil {
			sideloadRollback()
		}
	}()
	verifiedAssets, err := e.verifyMediaRefs(ctx, site.ID, valRes.MediaRefs)
	if err != nil {
		return nil, err
	}
	if len(verifiedAssets) > 0 {
		if err := e.canonicalizeInlineMediaSrcs(*pt, compMap, valRes.NormalizedData, verifiedAssets); err != nil {
			return nil, domain.ErrInternal("failed to canonicalize inline media URLs", err)
		}
	}
	if err := e.checkUniqueFields(ctx, site.ID, *pt, entry.Locale, entry.ID, valRes.NormalizedData); err != nil {
		return nil, err
	}

	prevVersion := entry.Version
	updated := *entry
	updated.Status = domain.EntryStatusScheduled
	updated.DraftData = valRes.NormalizedData
	updated.PublishedData = nil
	updated.ScheduledAt = &schedAt
	updated.UnpublishAt = unpublishAt
	updated.TrashedAt = nil
	updated.Version = prevVersion + 1
	updated.UpdatedAt = now
	updated.UpdatedBy = actor
	if err := domain.ValidateEntryStateInvariants(&updated); err != nil {
		return nil, domain.ErrUnprocessable("invalid_entry_state", err.Error())
	}
	updated.DisplayLabel, updated.LabelKey, updated.SearchKey = extractDisplayLabelAndSearchKey(*pt, updated.Slug, updated.DraftData)
	updated.ETag = ComputeEntryETagForEntry(&updated)

	ver := &domain.EntryVersion{
		ID:             domain.NewID(),
		EntryID:        updated.ID,
		SiteID:         site.ID,
		Version:        updated.Version,
		Status:         updated.Status,
		DataSnapshot:   CloneDataMap(updated.DraftData),
		DiffSummary:    "scheduled",
		CommitMessage:  strings.TrimSpace(input.CommitMessage),
		Actor:          actor,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		CreatedAt:      now,
	}

	fieldIdx := buildFieldIndexRows(site.ID, pt.ID, updated.ID, *pt, compMap, updated.DraftData)
	refRows, err := e.buildDualSnapshotRefs(ctx, site.ID, *pt, compMap, updated.ID, valRes.References, targetPostTypesByID, updated.Status, updated.PublishedData, false)
	if err != nil {
		return nil, err
	}
	mediaRefRows, err := e.buildDualSnapshotMediaRefs(ctx, site.ID, updated.ID, *pt, compMap, valRes.MediaRefs, updated.Status, updated.PublishedData, false)
	if err != nil {
		return nil, err
	}
	uniqueVals := extractEntryUniqueValues(pt, site.ID, updated.ID, updated.Locale, updated.Status, updated.DraftData, updated.PublishedData)

	outboxEv := newOutboxEvent(site.ID, domain.EventEntryScheduled, "entry", updated.ID, map[string]any{
		"postType":    pt.Slug,
		"slug":        updated.Slug,
		"locale":      updated.Locale,
		"status":      updated.Status,
		"scheduledAt": updated.ScheduledAt,
	}, entrySurrogateKeys(site.Slug, pt.Slug, updated.ID, false, false), now)

	if err := e.store.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
		Entry:                         &updated,
		Version:                       ver,
		FieldIndex:                    fieldIdx,
		References:                    refRows,
		MediaRefs:                     mediaRefRows,
		UniqueValues:                  uniqueVals,
		ReplaceUniqueValues:           true,
		Outbox:                        outboxEv,
		ExpectedVersion:               prevVersion,
		ExpectedPostTypeSchemaVersion: pt.SchemaVersion,
		ExpectedStatuses:              domain.EntrySchedulableStatuses(),
		VerifyReferenceTargets:        true,
		VerifyReferenceCycles:         pubVerifyCycles,
	}); err != nil {
		return nil, e.mapEntryUpdateErr(ctx, site.ID, entry.ID, input.ExpectedVersion, err)
	}
	committed = true

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "entry.scheduled",
		ResourceType:   "entry",
		ResourceID:     updated.ID,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		DiffSummary:    map[string]any{"postType": pt.Slug, "slug": updated.Slug, "scheduledAt": updated.ScheduledAt},
	})
	e.broadcastEntrySaved(ctx, site.ID, &updated, actor)

	return &updated, nil
}

// UnpublishEntry moves an entry back to draft status, requiring confirmUnpublish: true if live.
func (e *Engine) UnpublishEntry(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, actor domain.Actor, input TakedownEntryInput) (*domain.Entry, error) {
	return e.takedownEntry(ctx, siteSlug, postTypeSlug, idOrSlug, actor, domain.EntryStatusDraft, "unpublished", input)
}

// ArchiveEntry moves an entry to archived status, requiring confirmUnpublish: true if live.
func (e *Engine) ArchiveEntry(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, actor domain.Actor, input TakedownEntryInput) (*domain.Entry, error) {
	return e.takedownEntry(ctx, siteSlug, postTypeSlug, idOrSlug, actor, domain.EntryStatusArchived, "archived", input)
}

func (e *Engine) takedownEntry(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, actor domain.Actor, targetStatus, summary string, input TakedownEntryInput) (*domain.Entry, error) {
	site, pt, compMap, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}

	entry, err := e.resolveEntry(ctx, site.ID, pt.Slug, idOrSlug, "")
	if err != nil {
		return nil, err
	}
	if entry.Status == domain.EntryStatusTrashed {
		return nil, domain.ErrConflict("entry_trashed", "trashed entries cannot be unpublished or archived")
	}
	var expectedStatuses []string
	switch {
	case targetStatus == domain.EntryStatusDraft:
		if !domain.CanUnpublishFromStatus(entry.Status) {
			return nil, domain.ErrConflict("invalid_status_transition", fmt.Sprintf("entries in status %q cannot be unpublished", entry.Status))
		}
		expectedStatuses = domain.EntryUnpublishableStatuses()
	case targetStatus == domain.EntryStatusArchived:
		if !domain.CanArchiveFromStatus(entry.Status) {
			return nil, domain.ErrConflict("invalid_status_transition", fmt.Sprintf("entries in status %q cannot be archived", entry.Status))
		}
		expectedStatuses = domain.EntryArchivableStatuses()
	case !domain.CanTransitionEntryStatus(entry.Status, targetStatus):
		return nil, domain.ErrConflict("invalid_status_transition", fmt.Sprintf("cannot transition entry from %q to %q", entry.Status, targetStatus))
	}
	if err := enforceOptimisticLock(entry, input.ExpectedVersion, input.ExpectedETag); err != nil {
		return nil, err
	}
	if entry.Status == domain.EntryStatusPublished && !input.ConfirmUnpublish {
		return nil, domain.ErrConflictWithDetails(
			"live_takedown_confirmation_required",
			"taking down a published entry requires confirmUnpublish: true",
			map[string]any{
				"entryId":      entry.ID,
				"status":       entry.Status,
				"confirmField": "confirmUnpublish",
			},
		)
	}

	now := e.now()
	prevVersion := entry.Version
	updated := *entry
	if entry.Status == domain.EntryStatusPublished && updated.LastPublishedSlug == "" && entry.Slug != "" {
		updated.LastPublishedSlug = entry.Slug
	}
	updated.Status = targetStatus
	updated.PublishedData = nil
	updated.ScheduledAt = nil
	updated.UnpublishAt = nil
	updated.TrashedAt = nil
	updated.Version = prevVersion + 1
	updated.UpdatedAt = now
	updated.UpdatedBy = actor
	if err := domain.ValidateEntryStateInvariants(&updated); err != nil {
		return nil, domain.ErrUnprocessable("invalid_entry_state", err.Error())
	}
	updated.ETag = ComputeEntryETagForEntry(&updated)

	ver := &domain.EntryVersion{
		ID:             domain.NewID(),
		EntryID:        updated.ID,
		SiteID:         site.ID,
		Version:        updated.Version,
		Status:         updated.Status,
		DataSnapshot:   CloneDataMap(updated.DraftData),
		DiffSummary:    summary,
		CommitMessage:  strings.TrimSpace(input.CommitMessage),
		Actor:          actor,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		CreatedAt:      now,
	}

	fieldIdx := buildFieldIndexRows(site.ID, pt.ID, updated.ID, *pt, compMap, updated.DraftData)
	refRows, mediaRefRows, _, err := e.extractDraftGraphRows(ctx, site.ID, *pt, compMap, updated.ID, updated.DraftData)
	if err != nil {
		return nil, err
	}
	uniqueVals := extractEntryUniqueValues(pt, site.ID, updated.ID, updated.Locale, updated.Status, updated.DraftData, updated.PublishedData)

	surrogateKeys := entrySurrogateKeys(site.Slug, pt.Slug, updated.ID, true, false)
	eventType := domain.EventEntryUnpublished
	if targetStatus == domain.EntryStatusArchived {
		eventType = domain.EventEntryArchived
	}
	outboxEv := newOutboxEvent(site.ID, eventType, "entry", updated.ID, map[string]any{
		"postType": pt.Slug,
		"slug":     updated.Slug,
		"locale":   updated.Locale,
		"status":   updated.Status,
		"version":  updated.Version,
	}, surrogateKeys, now)

	if err := e.store.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
		Entry:                         &updated,
		Version:                       ver,
		FieldIndex:                    fieldIdx,
		References:                    refRows,
		MediaRefs:                     mediaRefRows,
		UniqueValues:                  uniqueVals,
		ReplaceUniqueValues:           true,
		Outbox:                        outboxEv,
		ExpectedVersion:               prevVersion,
		ExpectedPostTypeSchemaVersion: pt.SchemaVersion,
		ExpectedStatuses:              expectedStatuses,
		RevokePreviewTokens:           true,
		RevokePreviewTokensAt:         now,
	}); err != nil {
		return nil, e.mapEntryUpdateErr(ctx, site.ID, entry.ID, input.ExpectedVersion, err)
	}

	e.InvalidateDeliveryCache(ctx, surrogateKeys...)

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "entry." + summary,
		ResourceType:   "entry",
		ResourceID:     updated.ID,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		DiffSummary:    map[string]any{"postType": pt.Slug, "slug": updated.Slug, "status": updated.Status},
	})
	e.broadcastEntrySaved(ctx, site.ID, &updated, actor)

	return &updated, nil
}

// ListEntryVersions returns historical snapshots for an entry (newest first).
func (e *Engine) ListEntryVersions(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, limit int) ([]domain.EntryVersion, error) {
	site, pt, _, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}
	entry, err := e.resolveEntry(ctx, site.ID, pt.Slug, idOrSlug, "")
	if err != nil {
		return nil, err
	}
	versions, err := e.store.Entries().ListVersions(ctx, site.ID, entry.ID, limit)
	if err != nil {
		return nil, domain.ErrInternal("failed to list entry versions", err)
	}
	return versions, nil
}

// RestoreEntryVersion restores draft_data from a historical version as a new incremented version.
func (e *Engine) RestoreEntryVersion(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, targetVersion int, actor domain.Actor, input RestoreEntryInput) (*domain.Entry, error) {
	site, pt, compMap, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}
	entry, err := e.resolveEntry(ctx, site.ID, pt.Slug, idOrSlug, "")
	if err != nil {
		return nil, err
	}
	if entry.Status == domain.EntryStatusTrashed {
		return nil, domain.ErrConflict("entry_trashed", "trashed entries cannot restore versions; restore the entry first")
	}
	if !domain.CanEditEntryStatus(entry.Status) {
		return nil, domain.ErrConflict("invalid_status_transition", fmt.Sprintf("entries in status %q cannot restore versions; restore to draft first", entry.Status))
	}
	if input.DisallowPublishMutations && (entry.Status == domain.EntryStatusPublished || entry.Status == domain.EntryStatusScheduled) {
		return nil, domain.ErrForbidden("publish_permission_required", "restoring a version on a published or scheduled entry requires publish permission")
	}
	if err := enforceOptimisticLock(entry, input.ExpectedVersion, input.ExpectedETag); err != nil {
		return nil, err
	}

	hist, err := e.store.Entries().GetVersion(ctx, site.ID, entry.ID, targetVersion)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("version_not_found", fmt.Sprintf("version %d not found for entry %q", targetVersion, entry.ID))
		}
		return nil, domain.ErrInternal("failed to load historical version", err)
	}

	valMode := validate.ModeDraft
	if entry.Status == domain.EntryStatusScheduled {
		valMode = validate.ModePublish
	}
	var (
		valRes validate.ValidationResult
		issues []domain.ValidationIssue
	)
	if input.EnforceWritePermissions {
		patchData := make(map[string]any)
		var clearFields []string
		for k, curVal := range entry.DraftData {
			if curVal == nil {
				continue
			}
			histVal, exists := hist.DataSnapshot[k]
			if !exists || histVal == nil {
				clearFields = append(clearFields, k)
			}
		}
		sort.Strings(clearFields)
		for k, histVal := range hist.DataSnapshot {
			if histVal == nil {
				continue
			}
			curVal, exists := entry.DraftData[k]
			if !exists || !CanonicalJSONEqual(curVal, histVal) {
				patchData[k] = histVal
			}
		}
		valRes, issues = validate.MergePatchDataContext(ctx, validate.MergePatchOptions{
			Existing:    entry.DraftData,
			Patch:       patchData,
			ClearFields: clearFields,
			PostType:    *pt,
			Components:  compMap,
			Mode:        valMode,
			ActorKind:   actor.Kind,
		})
	} else {
		valRes, issues = validate.ValidateEntry(hist.DataSnapshot, validate.EntryValidationOptions{
			PostType:             *pt,
			Components:           compMap,
			Mode:                 valMode,
			ActorKind:            actor.Kind,
			SkipWritePermissions: true,
		})
	}
	if len(issues) > 0 {
		return nil, domain.ErrValidation("historical version fails current schema validation", issues...)
	}

	targetPostTypesByID, refErr := e.verifyReferences(ctx, site.ID, *pt, compMap, valRes.References)
	if refErr != nil {
		return nil, refErr
	}
	pubAddedRefs, pubAddedRefErr := e.filterNewlyAddedReferenceTargets(ctx, site.ID, entry.ID, valRes.References)
	if pubAddedRefErr != nil {
		return nil, pubAddedRefErr
	}
	pubVerifyCycles := len(pubAddedRefs) > 0
	if pubVerifyCycles {
		if cycleErr := e.checkReferenceCycles(ctx, site.ID, entry.ID, pt.Slug, pubAddedRefs); cycleErr != nil {
			return nil, cycleErr
		}
	}
	sideloadRollback, err := e.sideloadInlineHTMLMediaWithRollback(ctx, site, actor, compMap, &valRes, false)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed && sideloadRollback != nil {
			sideloadRollback()
		}
	}()
	verifiedAssets, err := e.verifyMediaRefs(ctx, site.ID, valRes.MediaRefs)
	if err != nil {
		return nil, err
	}
	if len(verifiedAssets) > 0 {
		if err := e.canonicalizeInlineMediaSrcs(*pt, compMap, valRes.NormalizedData, verifiedAssets); err != nil {
			return nil, domain.ErrInternal("failed to canonicalize inline media URLs", err)
		}
	}

	now := e.now()
	prevVersion := entry.Version
	updated := *entry
	updated.DraftData = valRes.NormalizedData
	updated.Version = prevVersion + 1
	updated.SchemaVersionAtWrite = pt.SchemaVersion
	updated.UpdatedAt = now
	updated.UpdatedBy = actor
	if updated.Status != domain.EntryStatusPublished {
		s := extractSlug(*pt, "", updated.DraftData)
		if s != "" {
			if s != entry.Slug {
				if existing, err := e.store.Entries().GetBySlug(ctx, site.ID, pt.Slug, entry.Locale, s); err == nil && existing != nil && existing.ID != entry.ID {
					return nil, domain.ErrConflict("slug_already_exists", fmt.Sprintf("slug %q already exists for %s in locale %q", s, pt.Slug, entry.Locale))
				} else if err != nil && !errors.Is(err, store.ErrNotFound) {
					return nil, domain.ErrInternal("failed to check slug uniqueness", err)
				}
			}
			updated.Slug = s
			updated.PublicURL, _ = computePublicURL(site.BaseURL, pt.URLTemplate, updated.Slug, updated.Locale)
		} else {
			// Preserve current entry.Slug when restored snapshot has no slug value.
			updated.Slug = entry.Slug
			updated.PublicURL, _ = computePublicURL(site.BaseURL, pt.URLTemplate, updated.Slug, updated.Locale)
		}
	}
	if err := e.checkUniqueFields(ctx, site.ID, *pt, entry.Locale, entry.ID, valRes.NormalizedData); err != nil {
		return nil, err
	}
	if err := domain.ValidateEntryStateInvariants(&updated); err != nil {
		return nil, domain.ErrUnprocessable("invalid_entry_state", err.Error())
	}
	updated.DisplayLabel, updated.LabelKey, updated.SearchKey = extractDisplayLabelAndSearchKey(*pt, updated.Slug, updated.DraftData)
	updated.ETag = ComputeEntryETagForEntry(&updated)

	commitMsg := strings.TrimSpace(input.CommitMessage)
	if commitMsg == "" {
		commitMsg = fmt.Sprintf("Restored from version %d", targetVersion)
	}
	ver := &domain.EntryVersion{
		ID:             domain.NewID(),
		EntryID:        updated.ID,
		SiteID:         site.ID,
		Version:        updated.Version,
		Status:         updated.Status,
		DataSnapshot:   CloneDataMap(updated.DraftData),
		DiffSummary:    fmt.Sprintf("restored_version_%d", targetVersion),
		CommitMessage:  commitMsg,
		Actor:          actor,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		CreatedAt:      now,
	}

	indexSource := updated.DraftData
	if updated.Status == domain.EntryStatusPublished && updated.PublishedData != nil {
		indexSource = updated.PublishedData
	}
	fieldIdx := buildFieldIndexRows(site.ID, pt.ID, updated.ID, *pt, compMap, indexSource)
	refRows, err := e.buildDualSnapshotRefs(ctx, site.ID, *pt, compMap, updated.ID, valRes.References, targetPostTypesByID, updated.Status, updated.PublishedData, false)
	if err != nil {
		return nil, err
	}
	mediaRefRows, err := e.buildDualSnapshotMediaRefs(ctx, site.ID, updated.ID, *pt, compMap, valRes.MediaRefs, updated.Status, updated.PublishedData, false)
	if err != nil {
		return nil, err
	}
	uniqueVals := extractEntryUniqueValues(pt, site.ID, updated.ID, updated.Locale, updated.Status, updated.DraftData, updated.PublishedData)

	outboxEv := newOutboxEvent(site.ID, domain.EventEntryUpdated, "entry", updated.ID, map[string]any{
		"postType":        pt.Slug,
		"slug":            updated.Slug,
		"locale":          updated.Locale,
		"status":          updated.Status,
		"version":         updated.Version,
		"restoredVersion": targetVersion,
	}, entrySurrogateKeys(site.Slug, pt.Slug, updated.ID, false, false), now)

	if err := e.store.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
		Entry:                         &updated,
		Version:                       ver,
		FieldIndex:                    fieldIdx,
		References:                    refRows,
		MediaRefs:                     mediaRefRows,
		UniqueValues:                  uniqueVals,
		ReplaceUniqueValues:           true,
		Outbox:                        outboxEv,
		ExpectedVersion:               prevVersion,
		ExpectedPostTypeSchemaVersion: pt.SchemaVersion,
		ExpectedStatuses:              domain.EntryEditableStatuses(),
		VerifyReferenceTargets:        true,
		VerifyReferenceCycles:         pubVerifyCycles,
	}); err != nil {
		return nil, e.mapEntryUpdateErr(ctx, site.ID, entry.ID, input.ExpectedVersion, err)
	}
	committed = true

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "entry.restore_version",
		ResourceType:   "entry",
		ResourceID:     updated.ID,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		DiffSummary: map[string]any{
			"entryId":             updated.ID,
			"siteId":              site.ID,
			"postType":            pt.Slug,
			"restoredFromVersion": targetVersion,
			"newVersion":          updated.Version,
		},
	})
	e.broadcastEntrySaved(ctx, site.ID, &updated, actor)

	return &updated, nil
}

// --- Signed Single-Entry Preview Tokens ---

// CreatePreviewToken issues a single-entry, time-limited preview token stored only as SHA-256 hash.
func (e *Engine) CreatePreviewToken(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, actor domain.Actor, input CreatePreviewTokenInput) (*PreviewTokenResult, error) {
	site, pt, _, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}
	entry, err := e.resolveEntry(ctx, site.ID, pt.Slug, idOrSlug, strings.TrimSpace(input.Locale))
	if err != nil {
		return nil, err
	}
	if entry.Status == domain.EntryStatusTrashed {
		return nil, domain.ErrConflict("entry_trashed", "trashed entries cannot be previewed")
	}

	ttl := defaultPreviewTTL
	if input.TTLSeconds > 0 {
		ttl = time.Duration(input.TTLSeconds) * time.Second
		if ttl > maxPreviewTTL {
			ttl = maxPreviewTTL
		}
	}

	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return nil, domain.ErrInternal("failed to generate preview token", err)
	}
	plaintext := "pv_" + base64.RawURLEncoding.EncodeToString(rawBytes)
	hash := hashToken(plaintext)

	now := e.now()
	tok := &domain.PreviewToken{
		ID:        domain.NewID(),
		SiteID:    site.ID,
		EntryID:   entry.ID,
		TokenHash: hash,
		ExpiresAt: now.Add(ttl),
		CreatedBy: actor,
		CreatedAt: now,
	}
	if err := e.store.PreviewTokens().Create(ctx, tok); err != nil {
		return nil, domain.ErrInternal("failed to store preview token", err)
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "entry.preview_token_created",
		ResourceType:   "entry",
		ResourceID:     entry.ID,
		DiffSummary: map[string]any{
			"postType":  pt.Slug,
			"slug":      entry.Slug,
			"expiresAt": tok.ExpiresAt,
		},
	})

	return &PreviewTokenResult{
		Token:     plaintext,
		EntryID:   entry.ID,
		ExpiresAt: tok.ExpiresAt,
	}, nil
}

// ResolvePreviewToken validates a plaintext preview token against siteID and entryID.
func (e *Engine) ResolvePreviewToken(ctx context.Context, siteID, entryID, plaintext string) (*domain.PreviewToken, error) {
	plaintext = strings.TrimSpace(plaintext)
	if plaintext == "" {
		return nil, domain.ErrUnauthorizedCode("invalid_preview_token", "preview token is required")
	}
	tok, err := e.store.PreviewTokens().GetByHash(ctx, hashToken(plaintext))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrUnauthorizedCode("invalid_preview_token", "invalid or unknown preview token")
		}
		return nil, domain.ErrInternal("failed to verify preview token", err)
	}
	if tok.SiteID != siteID || tok.EntryID != entryID || !tok.ExpiresAt.After(e.now()) {
		return nil, domain.ErrUnauthorizedCode("invalid_preview_token", "preview token is expired or not valid for this entry")
	}
	return tok, nil
}
