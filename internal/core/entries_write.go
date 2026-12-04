package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

// CreateEntry validates, checks references & uniqueness, and atomically creates a new entry
// (or returns a dry-run preview without modifying the database when input.DryRun is true).
func (e *Engine) CreateEntry(ctx context.Context, siteSlug, postTypeSlug string, actor domain.Actor, input CreateEntryInput) (*CreateEntryResult, error) {
	site, pt, compMap, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}
	if !input.DryRun {
		if err := checkAgentWriteAllowed(site, actor); err != nil {
			return nil, err
		}
	}

	locale := strings.TrimSpace(input.Locale)
	if locale == "" {
		locale = site.DefaultLocale
	}
	if !containsString(site.Locales, locale) {
		return nil, domain.ErrUnprocessable("invalid_locale", fmt.Sprintf("locale %q is not enabled on site %q", locale, site.Slug), domain.ValidationIssue{
			Field:      "locale",
			Label:      "Locale",
			Code:       "invalid_locale",
			Message:    fmt.Sprintf("locale %q is not configured for site %q", locale, site.Slug),
			Constraint: map[string]any{"allowedValues": site.Locales},
		})
	}

	if pt.EffectiveKind() == schema.PostTypeKindSingleton {
		cnt, err := e.store.Entries().CountNonTrashedByPostTypeLocale(ctx, site.ID, pt.ID, locale)
		if err != nil {
			return nil, domain.ErrInternal("failed to check singleton existence", err)
		}
		if cnt > 0 {
			return nil, domain.ErrConflict("singleton_already_exists", fmt.Sprintf("singleton %q already exists for locale %q", pt.Slug, locale))
		}
	}

	status := strings.TrimSpace(input.Status)
	if status == "" {
		status = domain.EntryStatusDraft
	}
	if input.DisallowPublishMutations {
		if (strings.TrimSpace(input.Status) != "" && status != domain.EntryStatusDraft) || input.ScheduledAt != nil || input.UnpublishAt != nil {
			return nil, domain.ErrForbidden("publish_permission_required", "creating published/scheduled entries or setting scheduledAt/unpublishAt requires publish permission")
		}
	}
	switch status {
	case domain.EntryStatusDraft:
		if !pt.Capabilities.Draft {
			return nil, domain.ErrUnprocessable("capability_disabled", fmt.Sprintf("draft capability is disabled on post type %q", pt.Slug))
		}
	case domain.EntryStatusPublished:
		if !pt.Capabilities.Publish {
			return nil, domain.ErrUnprocessable("capability_disabled", fmt.Sprintf("publish capability is disabled on post type %q", pt.Slug))
		}
	case domain.EntryStatusScheduled:
		if !pt.Capabilities.Schedule {
			return nil, domain.ErrUnprocessable("capability_disabled", fmt.Sprintf("schedule capability is disabled on post type %q", pt.Slug))
		}
	default:
		return nil, domain.ErrUnprocessable("invalid_status", fmt.Sprintf("status %q is not allowed on create (allowed: draft, published, scheduled)", status))
	}

	now := e.now()
	var scheduledAt, unpublishAt *time.Time
	switch {
	case status == domain.EntryStatusScheduled:
		if input.ScheduledAt == nil || !input.ScheduledAt.UTC().After(now.Add(minScheduleLeadTime)) {
			return nil, domain.ErrUnprocessable("schedule_in_past", "scheduledAt must be at least 30 seconds in the future", domain.ValidationIssue{
				Field:   "scheduledAt",
				Label:   "Scheduled At",
				Code:    "schedule_in_past",
				Message: "scheduledAt must be strictly more than 30 seconds in the future",
			})
		}
		s := input.ScheduledAt.UTC()
		scheduledAt = &s
		if input.UnpublishAt != nil {
			u := input.UnpublishAt.UTC()
			if !u.After(s) {
				return nil, domain.ErrUnprocessable("invalid_unpublish_time", "unpublishAt must be strictly after scheduledAt", domain.ValidationIssue{
					Field:   "unpublishAt",
					Label:   "Unpublish At",
					Code:    "invalid_unpublish_time",
					Message: "unpublishAt must be strictly after scheduledAt",
				})
			}
			unpublishAt = &u
		}
	case status == domain.EntryStatusPublished:
		if input.UnpublishAt != nil {
			u := input.UnpublishAt.UTC()
			if !u.After(now.Add(minScheduleLeadTime)) {
				return nil, domain.ErrUnprocessable("invalid_unpublish_time", "unpublishAt must be at least 30 seconds in the future", domain.ValidationIssue{
					Field:   "unpublishAt",
					Label:   "Unpublish At",
					Code:    "invalid_unpublish_time",
					Message: "unpublishAt must be strictly more than 30 seconds in the future",
				})
			}
			unpublishAt = &u
		}
	case input.UnpublishAt != nil:
		return nil, domain.ErrUnprocessable("invalid_unpublish_time", "unpublishAt can only be set on published or scheduled entries", domain.ValidationIssue{
			Field:   "unpublishAt",
			Label:   "Unpublish At",
			Code:    "invalid_unpublish_time",
			Message: "unpublishAt is only permitted when status is published or scheduled",
		})
	}

	data := CloneDataMap(input.Data)
	if data == nil {
		data = map[string]any{}
	}
	// Validate top-level slug against slug field and default slug constraints.
	slugFieldKey := findSlugFieldKey(*pt)
	trimmedInputSlug := strings.TrimSpace(input.Slug)
	if err := validateInputSlugConflictAndFormat(trimmedInputSlug, slugFieldKey, data); err != nil {
		return nil, err
	}
	if trimmedInputSlug != "" && slugFieldKey != "" {
		if _, exists := data[slugFieldKey]; !exists {
			data[slugFieldKey] = trimmedInputSlug
		}
	}

	valMode := validate.ModeDraft
	if status == domain.EntryStatusPublished || status == domain.EntryStatusScheduled {
		valMode = validate.ModePublish
	}

	valRes, issues := validate.ValidateEntry(data, validate.EntryValidationOptions{
		PostType:   *pt,
		Components: compMap,
		Mode:       valMode,
		ActorKind:  actor.Kind,
	})
	if len(issues) > 0 {
		return nil, domain.ErrValidation("entry validation failed", issues...)
	}

	newID := domain.NewID()
	targetPostTypesByID, refErr := e.verifyReferences(ctx, site.ID, *pt, compMap, valRes.References)
	if refErr != nil {
		return nil, refErr
	}
	sideloadRollback, err := e.sideloadInlineHTMLMediaWithRollback(ctx, site, actor, compMap, &valRes, input.DryRun)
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
	if !input.DryRun && len(verifiedAssets) > 0 {
		if err := e.canonicalizeInlineMediaSrcs(*pt, compMap, valRes.NormalizedData, verifiedAssets); err != nil {
			return nil, domain.ErrInternal("failed to canonicalize inline media URLs", err)
		}
	}

	slug := extractSlug(*pt, trimmedInputSlug, valRes.NormalizedData)
	if slug != "" {
		if existing, err := e.store.Entries().GetBySlug(ctx, site.ID, pt.Slug, locale, slug); err == nil && existing != nil {
			return nil, domain.ErrConflict("slug_already_exists", fmt.Sprintf("slug %q already exists for %s in locale %q", slug, pt.Slug, locale))
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrInternal("failed to check slug uniqueness", err)
		}
	}
	if err := e.checkUniqueFields(ctx, site.ID, *pt, locale, "", valRes.NormalizedData); err != nil {
		return nil, err
	}

	publicURL, publicPath := computePublicURL(site.BaseURL, pt.URLTemplate, slug, locale)

	if input.DryRun {
		return &CreateEntryResult{
			DryRun:         true,
			Valid:          true,
			NormalizedData: valRes.NormalizedData,
			Warnings:       valRes.Warnings,
			PublicURL:      publicURL,
		}, nil
	}

	displayLabel, labelKey, searchKey := extractDisplayLabelAndSearchKey(*pt, slug, valRes.NormalizedData)

	var (
		publishedData      map[string]any
		publishedAt        *time.Time
		publishedUpdatedAt *time.Time
		lastPublishedSlug  string
	)
	if status == domain.EntryStatusPublished {
		publishedData = CloneDataMap(valRes.NormalizedData)
		p := now
		publishedAt = &p
		pu := now
		publishedUpdatedAt = &pu
		lastPublishedSlug = slug
	}

	entry := &domain.Entry{
		ID:                   newID,
		SiteID:               site.ID,
		PostTypeID:           pt.ID,
		PostTypeSlug:         pt.Slug,
		Locale:               locale,
		TranslationGroupID:   strings.TrimSpace(input.TranslationGroupID),
		Status:               status,
		Slug:                 slug,
		LastPublishedSlug:    lastPublishedSlug,
		PublicURL:            publicURL,
		Version:              1,
		SchemaVersionAtWrite: pt.SchemaVersion,
		DraftData:            valRes.NormalizedData,
		PublishedData:        publishedData,
		DisplayLabel:         displayLabel,
		LabelKey:             labelKey,
		SearchKey:            searchKey,
		PublishedAt:          publishedAt,
		PublishedUpdatedAt:   publishedUpdatedAt,
		ScheduledAt:          scheduledAt,
		UnpublishAt:          unpublishAt,
		CreatedAt:            now,
		UpdatedAt:            now,
		CreatedBy:            actor,
		UpdatedBy:            actor,
	}
	if err := domain.ValidateEntryStateInvariants(entry); err != nil {
		return nil, domain.ErrUnprocessable("invalid_entry_state", err.Error())
	}
	entry.ETag = ComputeEntryETagForEntry(entry)

	ver := &domain.EntryVersion{
		ID:             domain.NewID(),
		EntryID:        entry.ID,
		SiteID:         site.ID,
		Version:        1,
		Status:         entry.Status,
		DataSnapshot:   CloneDataMap(entry.DraftData),
		DiffSummary:    "created",
		CommitMessage:  strings.TrimSpace(input.CommitMessage),
		Actor:          actor,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		CreatedAt:      now,
	}

	fieldIdx := buildFieldIndexRows(site.ID, pt.ID, entry.ID, *pt, compMap, entry.DraftData)
	refRows, err := e.buildDualSnapshotRefs(ctx, site.ID, *pt, compMap, entry.ID, valRes.References, targetPostTypesByID, entry.Status, entry.PublishedData, true)
	if err != nil {
		return nil, err
	}
	mediaRefRows, err := e.buildDualSnapshotMediaRefs(ctx, site.ID, entry.ID, *pt, compMap, valRes.MediaRefs, entry.Status, entry.PublishedData, true)
	if err != nil {
		return nil, err
	}
	uniqueVals := extractEntryUniqueValues(pt, site.ID, entry.ID, entry.Locale, entry.Status, entry.DraftData, entry.PublishedData)

	clearRedirectFrom := ""
	includeRedirects := false
	if status == domain.EntryStatusPublished && publicPath != "" {
		clearRedirectFrom = publicPath
		includeRedirects = true
	}

	surrogateKeys := entrySurrogateKeys(site.Slug, pt.Slug, entry.ID, status == domain.EntryStatusPublished, includeRedirects)
	eventType := domain.EventEntryCreated
	eventPayload := map[string]any{
		"postType":  pt.Slug,
		"slug":      entry.Slug,
		"locale":    entry.Locale,
		"status":    entry.Status,
		"version":   entry.Version,
		"publicUrl": entry.PublicURL,
	}
	switch status {
	case domain.EntryStatusPublished:
		eventType = domain.EventEntryPublished
	case domain.EntryStatusScheduled:
		eventType = domain.EventEntryScheduled
		eventPayload["scheduledAt"] = entry.ScheduledAt
	}
	outboxEv := newOutboxEvent(site.ID, eventType, "entry", entry.ID, eventPayload, surrogateKeys, now)

	auditEv := AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "entry.created",
		ResourceType:   "entry",
		ResourceID:     entry.ID,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		DiffSummary:    map[string]any{"postType": pt.Slug, "slug": entry.Slug, "status": entry.Status},
	}
	auditLog := e.buildAuditLog(ctx, auditEv)

	if err := e.store.Entries().CreateAtomic(ctx, store.EntryWriteParams{
		Entry:                         entry,
		Version:                       ver,
		FieldIndex:                    fieldIdx,
		References:                    refRows,
		MediaRefs:                     mediaRefRows,
		UniqueValues:                  uniqueVals,
		ReplaceUniqueValues:           true,
		Outbox:                        outboxEv,
		AuditLog:                      auditLog,
		ExpectedPostTypeSchemaVersion: pt.SchemaVersion,
		VerifyReferenceTargets:        true,
		VerifyReferenceCycles:         true,
		ClearRedirectFromPath:         clearRedirectFrom,
	}); err != nil {
		if errors.Is(err, store.ErrSerializationFailure) {
			return nil, domain.ErrServiceUnavailableCode("serialization_conflict", "database serialization or deadlock conflict; retry request")
		}
		if errors.Is(err, store.ErrVersionConflict) {
			return nil, domain.ErrConflict("schema_version_conflict", "post type schema changed concurrently; retry with latest schema")
		}
		if errors.Is(err, store.ErrReferenceTargetNotFound) {
			return nil, domain.ErrUnprocessable("reference_target_not_found", "one or more referenced entries no longer exist or were trashed")
		}
		if errors.Is(err, store.ErrReferenceGraphTooLarge) {
			return nil, domain.ErrUnprocessable("reference_graph_too_large", "reference graph exceeded maximum traversal depth")
		}
		if errors.Is(err, store.ErrReferenceCycle) {
			return nil, domain.ErrUnprocessable("reference_cycle_detected", "reference creates a cycle in the entry graph")
		}
		if errors.Is(err, store.ErrUniqueFieldConflict) {
			if pt.EffectiveKind() == schema.PostTypeKindSingleton {
				if cnt, cntErr := e.store.Entries().CountNonTrashedByPostTypeLocale(ctx, site.ID, pt.ID, locale); cntErr == nil && cnt > 0 {
					return nil, domain.ErrConflict("singleton_already_exists", fmt.Sprintf("singleton %q already has an active entry for locale %q", pt.Slug, locale))
				}
			}
			return nil, domain.ErrConflict("unique_field_conflict", "an active entry already uses this unique field value")
		}
		if errors.Is(err, store.ErrUniqueViolation) {
			return nil, domain.ErrConflict("slug_already_exists", fmt.Sprintf("entry conflict for slug %q in %s (%s)", slug, pt.Slug, locale))
		}
		if errors.Is(err, store.ErrForeignKeyViolation) {
			return nil, domain.ErrUnprocessable("reference_not_found", "referenced resource does not exist")
		}
		if errors.Is(err, store.ErrConflict) {
			return nil, domain.ErrConflict("entry_conflict", "entry create conflicted with an existing record")
		}
		return nil, domain.ErrInternal("failed to persist entry", err)
	}
	committed = true

	if status == domain.EntryStatusPublished {
		e.InvalidateDeliveryCache(ctx, surrogateKeys...)
	}

	if auditLog == nil {
		e.RecordAudit(ctx, auditEv)
	}

	return &CreateEntryResult{
		Entry:    entry,
		Warnings: valRes.Warnings,
	}, nil
}

// UpdateEntry applies a partial PATCH to an entry with mandatory optimistic locking,
// dual-snapshot isolation, reference & cycle verification, and no-op detection.
func (e *Engine) UpdateEntry(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, actor domain.Actor, input UpdateEntryInput) (*UpdateEntryResult, error) {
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
		return nil, domain.ErrConflict("entry_trashed", "trashed entries cannot be edited; restore the entry first")
	}
	if !domain.CanEditEntryStatus(entry.Status) {
		return nil, domain.ErrConflict("invalid_status_transition", fmt.Sprintf("entries in status %q cannot be edited; restore the entry to draft first", entry.Status))
	}
	if input.DisallowPublishMutations {
		if entry.Status == domain.EntryStatusScheduled {
			return nil, domain.ErrForbidden("publish_scope_required", "editing a scheduled entry requires publish permission")
		}
		if input.UnpublishAt != nil || input.ClearUnpublishAt {
			return nil, domain.ErrForbidden("publish_scope_required", "modifying unpublishAt requires publish permission")
		}
	}

	if err := enforceOptimisticLock(entry, input.ExpectedVersion, input.ExpectedETag); err != nil {
		return nil, err
	}

	patchData := CloneDataMap(input.Data)
	slugFieldKey := findSlugFieldKey(*pt)
	trimmedInputSlug := strings.TrimSpace(input.Slug)
	if err := validateInputSlugConflictAndFormat(trimmedInputSlug, slugFieldKey, patchData); err != nil {
		return nil, err
	}
	if trimmedInputSlug != "" && slugFieldKey != "" {
		if patchData == nil {
			patchData = map[string]any{}
		}
		if _, exists := patchData[slugFieldKey]; !exists {
			patchData[slugFieldKey] = trimmedInputSlug
		}
	}

	valMode := validate.ModeDraft
	if entry.Status == domain.EntryStatusScheduled {
		valMode = validate.ModePublish
	}

	valRes, issues := validate.MergePatchDataContext(ctx, validate.MergePatchOptions{
		Existing:    entry.DraftData,
		Patch:       patchData,
		ClearFields: input.ClearFields,
		BodyPatches: input.BodyPatches,
		NullClears:  input.NullClears,
		PostType:    *pt,
		Components:  compMap,
		Mode:        valMode,
		ActorKind:   actor.Kind,
	})
	if len(issues) > 0 {
		return nil, domain.ErrValidation("entry update validation failed", issues...)
	}

	targetPostTypesByID, refErr := e.verifyReferences(ctx, site.ID, *pt, compMap, valRes.References)
	if refErr != nil {
		return nil, refErr
	}
	addedRefs, addedRefErr := e.filterNewlyAddedReferenceTargets(ctx, site.ID, entry.ID, valRes.References)
	if addedRefErr != nil {
		return nil, addedRefErr
	}
	verifyCycles := len(addedRefs) > 0
	if verifyCycles {
		if cycleErr := e.checkReferenceCycles(ctx, site.ID, entry.ID, pt.Slug, addedRefs); cycleErr != nil {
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
	nextUnpublishAt := entry.UnpublishAt
	if input.ClearUnpublishAt && input.UnpublishAt != nil {
		return nil, domain.ErrUnprocessable("invalid_unpublish_time", "cannot both set and clear unpublishAt in the same request")
	}
	if input.ClearUnpublishAt {
		nextUnpublishAt = nil
	} else if input.UnpublishAt != nil {
		if entry.Status != domain.EntryStatusPublished && entry.Status != domain.EntryStatusScheduled {
			return nil, domain.ErrUnprocessable("invalid_unpublish_time", "unpublishAt can only be set on published or scheduled entries")
		}
		u := input.UnpublishAt.UTC()
		if !u.After(now) {
			return nil, domain.ErrUnprocessable("invalid_unpublish_time", "unpublishAt must be strictly in the future")
		}
		if entry.Status == domain.EntryStatusScheduled && entry.ScheduledAt != nil && !u.After(*entry.ScheduledAt) {
			return nil, domain.ErrUnprocessable("invalid_unpublish_time", "unpublishAt must be strictly after scheduledAt")
		}
		if entry.Status == domain.EntryStatusPublished && !u.After(now.Add(minScheduleLeadTime)) {
			return nil, domain.ErrUnprocessable("invalid_unpublish_time", "unpublishAt must be at least 30 seconds in the future")
		}
		nextUnpublishAt = &u
	}

	// Determine next slug.
	// Dual-snapshot invariant: while published, entry.Slug and entry.PublicURL stay pinned
	// to the live published snapshot so Delivery URLs remain live until PublishEntry promotes draft_data.
	candidateSlug := extractSlug(*pt, trimmedInputSlug, valRes.NormalizedData)
	nextSlug := entry.Slug
	nextDraftSlug := entry.DraftSlug
	nextPublicURL := entry.PublicURL
	nextPublicPath := ""
	if entry.Status != domain.EntryStatusPublished {
		if trimmedInputSlug == "" && slugFieldKey == "" && entry.DraftSlug != "" {
			nextSlug = entry.DraftSlug
		} else if candidateSlug != "" || slugFieldKey != "" || pt.SlugSourceField != "" {
			nextSlug = candidateSlug
		}
		nextDraftSlug = ""
		if nextSlug != "" && nextSlug != entry.Slug {
			if existing, err := e.store.Entries().GetBySlug(ctx, site.ID, pt.Slug, entry.Locale, nextSlug); err == nil && existing != nil && existing.ID != entry.ID {
				return nil, domain.ErrConflict("slug_already_exists", fmt.Sprintf("slug %q already exists for %s in locale %q", nextSlug, pt.Slug, entry.Locale))
			} else if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, domain.ErrInternal("failed to check slug uniqueness", err)
			}
		}
		nextPublicURL, nextPublicPath = computePublicURL(site.BaseURL, pt.URLTemplate, nextSlug, entry.Locale)
	} else {
		// For post types without a dedicated slug field, preserve top-level input.Slug as a
		// pending draft slug so PublishEntry promotes it cleanly (creating a 301 redirect).
		if slugFieldKey == "" && trimmedInputSlug != "" {
			if trimmedInputSlug == entry.Slug {
				nextDraftSlug = ""
			} else {
				if existing, err := e.store.Entries().GetBySlug(ctx, site.ID, pt.Slug, entry.Locale, trimmedInputSlug); err == nil && existing != nil && existing.ID != entry.ID {
					return nil, domain.ErrConflict("slug_already_exists", fmt.Sprintf("slug %q already exists for %s in locale %q", trimmedInputSlug, pt.Slug, entry.Locale))
				} else if err != nil && !errors.Is(err, store.ErrNotFound) {
					return nil, domain.ErrInternal("failed to check slug uniqueness", err)
				}
				nextDraftSlug = trimmedInputSlug
			}
		}
		_, nextPublicPath = computePublicURL(site.BaseURL, pt.URLTemplate, nextSlug, entry.Locale)
	}
	if err := e.checkUniqueFields(ctx, site.ID, *pt, entry.Locale, entry.ID, valRes.NormalizedData); err != nil {
		return nil, err
	}

	// No-op detection: no data, slug, draftSlug, or unpublishAt change => no version bump.
	if CanonicalJSONEqual(entry.DraftData, valRes.NormalizedData) &&
		nextSlug == entry.Slug &&
		nextDraftSlug == entry.DraftSlug &&
		timePtrEqual(entry.UnpublishAt, nextUnpublishAt) {
		return &UpdateEntryResult{
			Changed:  false,
			Entry:    entry,
			Warnings: valRes.Warnings,
		}, nil
	}

	prevVersion := entry.Version
	updated := *entry
	updated.DraftData = valRes.NormalizedData
	// PublishedData and PublishedUpdatedAt are deliberately untouched during draft PATCH!
	updated.Slug = nextSlug
	updated.DraftSlug = nextDraftSlug
	updated.PublicURL = nextPublicURL
	updated.UnpublishAt = nextUnpublishAt
	updated.Version = prevVersion + 1
	updated.SchemaVersionAtWrite = pt.SchemaVersion
	updated.UpdatedAt = now
	updated.UpdatedBy = actor

	if err := domain.ValidateEntryStateInvariants(&updated); err != nil {
		return nil, domain.ErrUnprocessable("invalid_entry_state", err.Error())
	}

	// Indexing uses PublishedData when live so Delivery filter/sort never leaks unpublished draft values,
	// and DraftData when not published.
	indexSourceData := updated.DraftData
	if updated.Status == domain.EntryStatusPublished && updated.PublishedData != nil {
		indexSourceData = updated.PublishedData
	}
	updated.DisplayLabel, updated.LabelKey, updated.SearchKey = extractDisplayLabelAndSearchKey(*pt, updated.Slug, updated.DraftData)
	updated.ETag = ComputeEntryETagForEntry(&updated)

	ver := &domain.EntryVersion{
		ID:             domain.NewID(),
		EntryID:        updated.ID,
		SiteID:         site.ID,
		Version:        updated.Version,
		Status:         updated.Status,
		DataSnapshot:   updated.DraftData,
		DiffSummary:    "updated",
		CommitMessage:  strings.TrimSpace(input.CommitMessage),
		Actor:          actor,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		CreatedAt:      now,
	}

	fieldIdx := buildFieldIndexRows(site.ID, pt.ID, updated.ID, *pt, compMap, indexSourceData)
	refRows, err := e.buildDualSnapshotRefs(ctx, site.ID, *pt, compMap, updated.ID, valRes.References, targetPostTypesByID, updated.Status, updated.PublishedData, false)
	if err != nil {
		return nil, err
	}
	mediaRefRows, err := e.buildDualSnapshotMediaRefs(ctx, site.ID, updated.ID, *pt, compMap, valRes.MediaRefs, updated.Status, updated.PublishedData, false)
	if err != nil {
		return nil, err
	}
	uniqueVals := extractEntryUniqueValues(pt, site.ID, updated.ID, updated.Locale, updated.Status, updated.DraftData, updated.PublishedData)

	clearRedirectFrom := ""
	if updated.Status == domain.EntryStatusPublished && nextPublicPath != "" {
		clearRedirectFrom = nextPublicPath
	}

	outboxEv := newOutboxEvent(site.ID, domain.EventEntryUpdated, "entry", updated.ID, map[string]any{
		"postType": pt.Slug,
		"slug":     updated.Slug,
		"locale":   updated.Locale,
		"status":   updated.Status,
		"version":  updated.Version,
	}, entrySurrogateKeys(site.Slug, pt.Slug, updated.ID, false, false), now)

	auditEv := AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "entry.updated",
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
		Outbox:                        outboxEv,
		AuditLog:                      auditLog,
		ExpectedVersion:               prevVersion,
		ExpectedPostTypeSchemaVersion: pt.SchemaVersion,
		ExpectedStatuses:              domain.EntryEditableStatuses(),
		VerifyReferenceTargets:        true,
		VerifyReferenceCycles:         verifyCycles,
		ClearRedirectFromPath:         clearRedirectFrom,
	}); err != nil {
		return nil, e.mapEntryUpdateErr(ctx, site.ID, entry.ID, input.ExpectedVersion, err)
	}
	committed = true

	if auditLog == nil {
		e.RecordAudit(ctx, auditEv)
	}
	e.broadcastEntrySaved(ctx, site.ID, &updated, actor)

	return &UpdateEntryResult{
		Changed:  true,
		Entry:    &updated,
		Warnings: valRes.Warnings,
	}, nil
}

// UpdateSingleton patches an existing singleton entry (or creates it if none exists yet and no version lock was sent).
func (e *Engine) UpdateSingleton(ctx context.Context, siteSlug, singletonSlug, locale string, actor domain.Actor, input UpdateEntryInput) (*UpdateEntryResult, error) {
	site, pt, _, err := e.loadEntryContext(ctx, siteSlug, singletonSlug)
	if err != nil {
		return nil, err
	}
	if pt.EffectiveKind() != schema.PostTypeKindSingleton {
		return nil, domain.ErrNotFound("singleton_not_found", fmt.Sprintf("post type %q is not a singleton", singletonSlug))
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}
	if strings.TrimSpace(locale) == "" {
		locale = site.DefaultLocale
	}

	existing, err := e.GetSingleton(ctx, siteSlug, singletonSlug, locale)
	if err != nil {
		var apiErr *domain.APIError
		if errors.As(err, &apiErr) && apiErr.Code == "entry_not_found" && input.ExpectedVersion == 0 && strings.TrimSpace(input.ExpectedETag) == "" {
			created, createErr := e.CreateEntry(ctx, siteSlug, singletonSlug, actor, CreateEntryInput{
				Locale:                   locale,
				Status:                   domain.EntryStatusDraft,
				Slug:                     input.Slug,
				Data:                     input.Data,
				UnpublishAt:              input.UnpublishAt,
				DisallowPublishMutations: input.DisallowPublishMutations,
				CommitMessage:            input.CommitMessage,
				IdempotencyKey:           input.IdempotencyKey,
			})
			if createErr != nil {
				return nil, createErr
			}
			e.broadcastEntrySaved(ctx, site.ID, created.Entry, actor)
			return &UpdateEntryResult{
				Changed:  true,
				Entry:    created.Entry,
				Warnings: created.Warnings,
			}, nil
		}
		return nil, err
	}

	return e.UpdateEntry(ctx, siteSlug, singletonSlug, existing.ID, actor, input)
}

// TrashEntry soft-deletes an entry after checking live takedown confirmation and O(1) strong references.
func (e *Engine) TrashEntry(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, actor domain.Actor, input TrashEntryInput) (*domain.Entry, error) {
	site, pt, _, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}
	if !pt.Capabilities.Delete {
		return nil, domain.ErrUnprocessable("capability_disabled", fmt.Sprintf("delete capability is disabled on post type %q", pt.Slug))
	}

	entry, err := e.resolveEntry(ctx, site.ID, pt.Slug, idOrSlug, "")
	if err != nil {
		return nil, err
	}
	if !domain.CanTrashFromStatus(entry.Status) {
		return nil, domain.ErrConflict("invalid_status_transition", fmt.Sprintf("entries in status %q cannot be trashed", entry.Status))
	}
	if err := enforceOptimisticLock(entry, input.ExpectedVersion, input.ExpectedETag); err != nil {
		return nil, err
	}
	if entry.Status == domain.EntryStatusPublished && !input.ConfirmUnpublish {
		return nil, domain.ErrConflictWithDetails(
			"live_takedown_confirmation_required",
			"trashing a published entry requires confirmUnpublish: true",
			map[string]any{
				"entryId":      entry.ID,
				"status":       entry.Status,
				"confirmField": "confirmUnpublish",
			},
		)
	}

	allowForce := input.Force && actor.Kind == domain.ActorKindUser
	if !allowForce {
		if refErr := e.checkIncomingStrongReferences(ctx, site.ID, entry.ID); refErr != nil {
			return nil, refErr
		}
	}

	now := e.now()
	prevVersion := entry.Version
	updated := *entry
	if entry.Status == domain.EntryStatusPublished && updated.LastPublishedSlug == "" && entry.Slug != "" {
		updated.LastPublishedSlug = entry.Slug
	}
	updated.Status = domain.EntryStatusTrashed
	updated.PublishedData = nil
	updated.ScheduledAt = nil
	updated.UnpublishAt = nil
	updated.TrashedAt = &now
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
		DiffSummary:    "trashed",
		CommitMessage:  strings.TrimSpace(input.CommitMessage),
		Actor:          actor,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		CreatedAt:      now,
	}

	// Retain existing outgoing references so RestoreEntry restores graph integrity cleanly;
	// ListIncomingReferences already excludes trashed sources.
	existingOut, err := e.store.Entries().ListOutgoingReferences(ctx, site.ID, entry.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to read outgoing references", err)
	}
	existingMediaRefs, err := e.store.Media().ListMediaRefsByEntry(ctx, site.ID, entry.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to read entry media references", err)
	}

	surrogateKeys := entrySurrogateKeys(site.Slug, pt.Slug, updated.ID, true, false)
	outboxEv := newOutboxEvent(site.ID, domain.EventEntryTrashed, "entry", updated.ID, map[string]any{
		"postType": pt.Slug,
		"slug":     updated.Slug,
		"locale":   updated.Locale,
		"status":   updated.Status,
		"version":  updated.Version,
	}, surrogateKeys, now)

	if err := e.store.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
		Entry:                   &updated,
		Version:                 ver,
		FieldIndex:              nil,
		References:              existingOut,
		MediaRefs:               existingMediaRefs,
		UniqueValues:            nil,
		ReplaceUniqueValues:     true,
		Outbox:                  outboxEv,
		ExpectedVersion:         prevVersion,
		ExpectedStatuses:        domain.EntryTrashableStatuses(),
		CheckIncomingStrongRefs: !allowForce,
		RevokePreviewTokens:     true,
		RevokePreviewTokensAt:   now,
	}); err != nil {
		if !allowForce && errors.Is(err, store.ErrConflict) && !errors.Is(err, store.ErrUniqueViolation) && !errors.Is(err, store.ErrForeignKeyViolation) && !errors.Is(err, store.ErrInvalidStateTransition) {
			if refErr := e.checkIncomingStrongReferences(ctx, site.ID, entry.ID); refErr != nil {
				return nil, refErr
			}
			return nil, domain.ErrConflict("reference_in_use", fmt.Sprintf("entry %q is strongly referenced by active entries and cannot be trashed", entry.ID))
		}
		return nil, e.mapEntryUpdateErr(ctx, site.ID, entry.ID, input.ExpectedVersion, err)
	}

	e.InvalidateDeliveryCache(ctx, surrogateKeys...)

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "entry.trashed",
		ResourceType:   "entry",
		ResourceID:     updated.ID,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		DiffSummary:    map[string]any{"postType": pt.Slug, "slug": updated.Slug},
	})
	e.broadcastEntrySaved(ctx, site.ID, &updated, actor)

	return &updated, nil
}

// RestoreEntry moves a trashed or archived entry back to draft status, checking slug and singleton collisions.
func (e *Engine) RestoreEntry(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, actor domain.Actor, input RestoreEntryInput) (*domain.Entry, error) {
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
	if !domain.CanRestoreFromStatus(entry.Status) {
		return nil, domain.ErrConflict("invalid_status_transition", fmt.Sprintf("only trashed or archived entries can be restored (current status: %q)", entry.Status))
	}
	if err := e.authorizeRestoreEntry(ctx, site, pt, entry, actor, input); err != nil {
		return nil, err
	}
	if err := enforceOptimisticLock(entry, input.ExpectedVersion, input.ExpectedETag); err != nil {
		return nil, err
	}

	if entry.Status == domain.EntryStatusTrashed && pt.EffectiveKind() == schema.PostTypeKindSingleton {
		cnt, err := e.store.Entries().CountNonTrashedByPostTypeLocale(ctx, site.ID, pt.ID, entry.Locale)
		if err != nil {
			return nil, domain.ErrInternal("failed to check singleton existence", err)
		}
		if cnt > 0 {
			return nil, domain.ErrConflict("singleton_already_exists", fmt.Sprintf("an active singleton %q already exists for locale %q", pt.Slug, entry.Locale))
		}
	}

	if entry.Slug != "" {
		if existing, err := e.store.Entries().GetBySlug(ctx, site.ID, pt.Slug, entry.Locale, entry.Slug); err == nil && existing != nil && existing.ID != entry.ID {
			return nil, domain.ErrConflict("slug_already_exists", fmt.Sprintf("slug %q is already in use by another entry", entry.Slug))
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrInternal("failed to check slug uniqueness", err)
		}
	}
	if err := e.checkUniqueFields(ctx, site.ID, *pt, entry.Locale, entry.ID, entry.DraftData); err != nil {
		return nil, err
	}

	now := e.now()
	prevVersion := entry.Version
	updated := *entry
	updated.Status = domain.EntryStatusDraft
	updated.PublishedData = nil
	updated.TrashedAt = nil
	updated.ScheduledAt = nil
	updated.UnpublishAt = nil
	updated.Version = prevVersion + 1
	updated.UpdatedAt = now
	updated.UpdatedBy = actor
	if err := domain.ValidateEntryStateInvariants(&updated); err != nil {
		return nil, domain.ErrUnprocessable("invalid_entry_state", err.Error())
	}
	updated.ETag = ComputeEntryETagForEntry(&updated)

	refRows, mediaRefRows, extractedRefs, err := e.extractDraftGraphRows(ctx, site.ID, *pt, compMap, updated.ID, updated.DraftData)
	if err != nil {
		return nil, err
	}
	// Restoring an entry with zero incoming active references cannot form a cycle, even if
	// a previously referenced downstream entry later grew a deep chain.
	restoreCycleRefs := extractedRefs
	if len(restoreCycleRefs) > 0 {
		if incoming, inErr := e.store.Entries().ListIncomingReferences(ctx, site.ID, updated.ID); inErr == nil && len(incoming) == 0 {
			// Still check direct self-reference.
			selfOnly := make([]validate.ExtractedReference, 0)
			for _, r := range restoreCycleRefs {
				if r.TargetID == updated.ID {
					selfOnly = append(selfOnly, r)
				}
			}
			restoreCycleRefs = selfOnly
		}
	}
	if cycleErr := e.checkReferenceCycles(ctx, site.ID, updated.ID, pt.Slug, restoreCycleRefs); cycleErr != nil {
		return nil, cycleErr
	}

	ver := &domain.EntryVersion{
		ID:             domain.NewID(),
		EntryID:        updated.ID,
		SiteID:         site.ID,
		Version:        updated.Version,
		Status:         updated.Status,
		DataSnapshot:   CloneDataMap(updated.DraftData),
		DiffSummary:    "restored",
		CommitMessage:  strings.TrimSpace(input.CommitMessage),
		Actor:          actor,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		CreatedAt:      now,
	}

	fieldIdx := buildFieldIndexRows(site.ID, pt.ID, updated.ID, *pt, compMap, updated.DraftData)
	uniqueVals := extractEntryUniqueValues(pt, site.ID, updated.ID, updated.Locale, updated.Status, updated.DraftData, updated.PublishedData)

	outboxEv := newOutboxEvent(site.ID, domain.EventEntryUpdated, "entry", updated.ID, map[string]any{
		"postType": pt.Slug,
		"slug":     updated.Slug,
		"locale":   updated.Locale,
		"status":   updated.Status,
		"version":  updated.Version,
		"restored": true,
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
		ExpectedStatuses:              []string{entry.Status},
		VerifyReferenceTargets:        true,
		VerifyReferenceCycles:         true,
	}); err != nil {
		if errors.Is(err, store.ErrUniqueFieldConflict) && entry.Status == domain.EntryStatusTrashed && pt.EffectiveKind() == schema.PostTypeKindSingleton {
			if cnt, cntErr := e.store.Entries().CountNonTrashedByPostTypeLocale(ctx, site.ID, pt.ID, entry.Locale); cntErr == nil && cnt > 0 {
				return nil, domain.ErrConflict("singleton_already_exists", fmt.Sprintf("an active singleton %q already exists for locale %q", pt.Slug, entry.Locale))
			}
		}
		return nil, e.mapEntryUpdateErr(ctx, site.ID, entry.ID, input.ExpectedVersion, err)
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "entry.restored",
		ResourceType:   "entry",
		ResourceID:     updated.ID,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		DiffSummary:    map[string]any{"postType": pt.Slug, "slug": updated.Slug, "status": updated.Status},
	})
	e.broadcastEntrySaved(ctx, site.ID, &updated, actor)

	return &updated, nil
}

// authorizeRestoreEntry enforces status-specific delete/publish authorization atomically against
// the resolved entry's actual status inside core, closing TOCTOU privilege escalation between
// router pre-checks and RestoreEntry execution.
func (e *Engine) authorizeRestoreEntry(
	ctx context.Context,
	site *domain.Site,
	pt *schema.PostType,
	entry *domain.Entry,
	actor domain.Actor,
	input RestoreEntryInput,
) error {
	if entry.Status == domain.EntryStatusTrashed && input.DisallowRestoreTrashed {
		return domain.ErrForbidden("insufficient_permissions", "restoring a trashed entry requires delete permission")
	}
	if entry.Status == domain.EntryStatusArchived && (input.DisallowRestoreArchived || input.DisallowPublishMutations) {
		return domain.ErrForbidden("insufficient_permissions", "restoring an archived entry requires publish permission")
	}

	switch actor.Kind {
	case domain.ActorKindAPIKey, domain.ActorKindMCP:
		key := APIKeyFromContext(ctx)
		if key == nil && e.store != nil && e.store.APIKeys() != nil && strings.TrimSpace(actor.ID) != "" {
			loaded, err := e.store.APIKeys().GetByID(ctx, site.ID, actor.ID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return domain.ErrInternal("failed to load api key for restore authorization", err)
			}
			key = loaded
		}
		if key != nil {
			if !auth.APIKeyAllowsPostType(key.AllowedPostTypes, pt.Slug, "write") {
				return domain.ErrForbidden("post_type_not_allowed", fmt.Sprintf("API key is not permitted write access to post type %q", pt.Slug))
			}
			switch entry.Status {
			case domain.EntryStatusTrashed:
				if !auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeEntriesDelete) {
					return domain.ErrForbidden("insufficient_scope", fmt.Sprintf("API key preset %q lacks required scope %q to restore trashed entry", key.Preset, auth.ScopeEntriesDelete))
				}
			case domain.EntryStatusArchived:
				if !auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeEntriesPublish) {
					return domain.ErrForbidden("insufficient_scope", fmt.Sprintf("API key preset %q lacks required scope %q to restore archived entry", key.Preset, auth.ScopeEntriesPublish))
				}
			}
		}
	case domain.ActorKindUser:
		if e.store != nil && e.store.Users() != nil && strings.TrimSpace(actor.ID) != "" {
			usr, err := e.store.Users().GetByID(ctx, actor.ID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return nil
				}
				return domain.ErrInternal("failed to load user for restore authorization", err)
			}
			if usr.Status != domain.UserStatusActive {
				return domain.ErrForbidden("user_disabled", "actor account is disabled")
			}
			if !auth.UserAllowedPostType(usr.AllowedPostTypes, pt.Slug) {
				return domain.ErrForbidden("post_type_not_allowed", fmt.Sprintf("user is not permitted to access post type %q", pt.Slug))
			}
			if !auth.RoleHasCapability(usr.Role, auth.CapEntryEditAll) {
				if !auth.CanUserEditEntry(usr.Role, usr.ID, entry.CreatedBy.ID) {
					return domain.ErrForbidden("forbidden_not_owner", "writers may only restore entries they created")
				}
			}
			switch entry.Status {
			case domain.EntryStatusTrashed:
				if !auth.RoleHasCapability(usr.Role, auth.CapEntryDelete) {
					return domain.ErrForbidden("insufficient_permissions", fmt.Sprintf("role %q lacks required capability %q to restore trashed entry", usr.Role, auth.CapEntryDelete))
				}
			case domain.EntryStatusArchived:
				if !auth.RoleHasCapability(usr.Role, auth.CapEntryPublish) {
					return domain.ErrForbidden("insufficient_permissions", fmt.Sprintf("role %q lacks required capability %q to restore archived entry", usr.Role, auth.CapEntryPublish))
				}
			}
		}
	}
	return nil
}

// PurgeEntry permanently deletes a trashed entry from the database (Admin-only).
func (e *Engine) PurgeEntry(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, actor domain.Actor, input TrashEntryInput) error {
	if actor.Kind != domain.ActorKindUser {
		return domain.ErrForbidden("forbidden", "permanent entry purge is restricted to admin users")
	}
	site, pt, _, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return err
	}
	if !pt.Capabilities.Delete {
		return domain.ErrUnprocessable("capability_disabled", fmt.Sprintf("delete capability is disabled on post type %q", pt.Slug))
	}
	entry, err := e.resolveEntry(ctx, site.ID, pt.Slug, idOrSlug, "")
	if err != nil {
		return err
	}
	if !domain.CanPurgeFromStatus(entry.Status) {
		return domain.ErrConflict("invalid_status_transition", fmt.Sprintf("only trashed entries can be permanently purged (current status: %q); trash the entry first", entry.Status))
	}
	if err := enforceOptimisticLock(entry, input.ExpectedVersion, input.ExpectedETag); err != nil {
		return err
	}
	if !input.Force {
		if refErr := e.checkIncomingStrongReferences(ctx, site.ID, entry.ID); refErr != nil {
			return refErr
		}
	}

	surrogateKeys := entrySurrogateKeys(site.Slug, pt.Slug, entry.ID, true, false)
	outboxEv := newOutboxEvent(site.ID, domain.EventEntryPurged, "entry", entry.ID, map[string]any{
		"postType": pt.Slug,
		"slug":     entry.Slug,
		"locale":   entry.Locale,
	}, surrogateKeys, e.now())

	if err := e.store.Entries().DeletePermanentAtomicWithStatuses(ctx, site.ID, entry.ID, entry.Version, []string{domain.EntryStatusTrashed}, !input.Force, outboxEv); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("entry_not_found", fmt.Sprintf("entry %q not found", idOrSlug))
		}
		if errors.Is(err, store.ErrVersionConflict) {
			if fresh, getErr := e.store.Entries().GetByID(ctx, site.ID, entry.ID); getErr == nil {
				return buildVersionConflictErr(fresh, input.ExpectedVersion)
			}
			return domain.ErrConflict("version_conflict", "entry was modified concurrently")
		}
		if errors.Is(err, store.ErrInvalidStateTransition) {
			return domain.ErrConflict("invalid_status_transition", "only trashed entries can be permanently purged")
		}
		if errors.Is(err, store.ErrConflict) {
			if !input.Force {
				if refErr := e.checkIncomingStrongReferences(ctx, site.ID, entry.ID); refErr != nil {
					return refErr
				}
			}
			return domain.ErrConflict("entry_purge_conflict", "entry could not be purged due to concurrent modification or active strong references")
		}
		return domain.ErrInternal("failed to purge entry", err)
	}
	e.InvalidateDeliveryCache(ctx, surrogateKeys...)
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "entry.purged",
		ResourceType:   "entry",
		ResourceID:     entry.ID,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		DiffSummary:    map[string]any{"postType": pt.Slug, "slug": entry.Slug},
	})
	return nil
}
