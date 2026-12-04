package entryapi

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// Mount registers the shared entry routes under prefix (e.g. "/agent/v1" or
// "/admin-api/v1/sites/{siteSlug}"). Callers mount it inside their authenticated,
// idempotency-wrapped route group.
func Mount(r chi.Router, prefix string, engine *core.Engine, p Policy) {
	h := &handlers{engine: engine, p: p}
	coll := prefix + "/collections/{postType}"

	r.Post(coll+"/entries/{id}/preview-token", h.previewToken)
	r.Get(coll+"/entries", h.list)
	r.Post(coll+"/entries", h.create)
	r.Post(coll+"/batch", h.batch)
	r.Get(coll+"/fields/{fieldKey}/options", h.referenceOptions)

	r.Get(coll+"/entries/{idOrSlug}", h.get)
	r.Patch(coll+"/entries/{idOrSlug}", h.update)
	r.Delete(coll+"/entries/{idOrSlug}", h.trash)

	r.Post(coll+"/entries/{id}/publish", h.transition(transitionPublish))
	r.Post(coll+"/entries/{id}/schedule", h.transition(transitionSchedule))
	r.Post(coll+"/entries/{id}/unpublish", h.transition(transitionUnpublish))
	r.Post(coll+"/entries/{id}/archive", h.transition(transitionArchive))
	r.Post(coll+"/entries/{id}/restore", h.restore)

	r.Get(coll+"/entries/{id}/versions", h.listVersions)
	r.Get(coll+"/entries/{id}/versions/{from}/diff/{to}", h.diffVersions)
	r.Post(coll+"/entries/{id}/versions/{version}/restore", h.restoreVersion)

	r.Get(prefix+"/singletons/{slug}", h.getSingleton)
	r.Patch(prefix+"/singletons/{slug}", h.updateSingleton)
}

type handlers struct {
	engine *core.Engine
	p      Policy
}

// --- shared request/response helpers ---

func idempotencyKey(r *http.Request) string {
	return strings.TrimSpace(r.Header.Get(httpx.HeaderIdempotencyKey))
}

// expectedETag returns the body-supplied ETag, falling back to the If-Match header.
func expectedETag(r *http.Request, fromBody string) string {
	if fromBody == "" {
		return r.Header.Get(httpx.HeaderIfMatch)
	}
	return fromBody
}

func nullClears(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get(httpx.HeaderNullSemantics)), "clear")
}

func setETag(w http.ResponseWriter, etag string) {
	w.Header().Set("ETag", `"`+etag+`"`)
}

// writeEntry writes the canonical {"entry": ...} envelope with its ETag.
func writeEntry(w http.ResponseWriter, entry *domain.Entry) {
	setETag(w, entry.ETag)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"entry": entry})
}

// --- collection reads ---

func (h *handlers) list(w http.ResponseWriter, r *http.Request) {
	siteSlug := h.p.SiteSlug(r)
	postType := chi.URLParam(r, "postType")
	if err := h.p.AuthorizeRead(r, postType); err != nil {
		httpx.WriteError(w, err)
		return
	}
	q := r.URL.Query()
	limit, _, err := httpx.ParseOptionalPositiveIntQuery(r, "limit")
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	includeTrashed, _, err := httpx.ParseOptionalBoolQuery(r, "includeTrashed")
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	filters, err := core.ParseFilterQueryParamsStrict(q)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	res, err := h.engine.ListEntries(r.Context(), siteSlug, postType, core.ListEntriesInput{
		Statuses:       httpx.ParseCSV(q.Get("status")),
		IncludeTrashed: includeTrashed,
		Locale:         q.Get("locale"),
		Query:          q.Get("q"),
		Filters:        filters,
		Sort:           q.Get("sort"),
		Limit:          limit,
		Cursor:         q.Get("cursor"),
	})
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (h *handlers) get(w http.ResponseWriter, r *http.Request) {
	siteSlug := h.p.SiteSlug(r)
	postType := chi.URLParam(r, "postType")
	idOrSlug := chi.URLParam(r, "idOrSlug")
	if err := h.p.AuthorizeRead(r, postType); err != nil {
		httpx.WriteError(w, err)
		return
	}
	entry, err := h.engine.GetEntry(r.Context(), siteSlug, postType, idOrSlug, r.URL.Query().Get("locale"))
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	writeEntry(w, entry)
}

func (h *handlers) referenceOptions(w http.ResponseWriter, r *http.Request) {
	siteSlug := h.p.SiteSlug(r)
	postType := chi.URLParam(r, "postType")
	fieldKey := chi.URLParam(r, "fieldKey")
	if err := h.p.AuthorizeRead(r, postType); err != nil {
		httpx.WriteError(w, err)
		return
	}
	q := r.URL.Query()
	limit, _, err := httpx.ParseOptionalPositiveIntQuery(r, "limit")
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	res, err := h.engine.SearchReferenceOptions(r.Context(), siteSlug, postType, fieldKey, core.SearchReferenceOptionsInput{
		Query:            q.Get("q"),
		Target:           q.Get("target"),
		Limit:            limit,
		Cursor:           q.Get("cursor"),
		AllowedPostTypes: h.p.ReferenceTargetFilter(r),
	})
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (h *handlers) listVersions(w http.ResponseWriter, r *http.Request) {
	siteSlug := h.p.SiteSlug(r)
	postType := chi.URLParam(r, "postType")
	id := chi.URLParam(r, "id")
	if err := h.p.AuthorizeRead(r, postType); err != nil {
		httpx.WriteError(w, err)
		return
	}
	limit, _, err := httpx.ParseOptionalPositiveIntQuery(r, "limit")
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	versions, err := h.engine.ListEntryVersions(r.Context(), siteSlug, postType, id, limit)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"versions": versions})
}

func (h *handlers) diffVersions(w http.ResponseWriter, r *http.Request) {
	siteSlug := h.p.SiteSlug(r)
	postType := chi.URLParam(r, "postType")
	id := chi.URLParam(r, "id")
	if err := h.p.AuthorizeRead(r, postType); err != nil {
		httpx.WriteError(w, err)
		return
	}
	fromVer, err := strconv.Atoi(chi.URLParam(r, "from"))
	if err != nil || fromVer <= 0 {
		httpx.WriteError(w, domain.ErrBadRequest("invalid_version", "from version must be a positive integer"))
		return
	}
	toVer, err := strconv.Atoi(chi.URLParam(r, "to"))
	if err != nil || toVer <= 0 {
		httpx.WriteError(w, domain.ErrBadRequest("invalid_version", "to version must be a positive integer"))
		return
	}
	includeValues, hasIncludeValues, err := httpx.ParseOptionalBoolQuery(r, "includeValues")
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	input := core.DiffEntryVersionsInput{
		FromVersion: fromVer,
		ToVersion:   toVer,
		Locale:      r.URL.Query().Get("locale"),
	}
	if hasIncludeValues {
		input.IncludeValues = &includeValues
	}
	diff, err := h.engine.DiffEntryVersions(r.Context(), siteSlug, postType, id, input)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"diff": diff})
}

// --- preview tokens ---

func (h *handlers) previewToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	siteSlug := h.p.SiteSlug(r)
	postType := chi.URLParam(r, "postType")
	id := chi.URLParam(r, "id")
	if err := h.p.AuthorizePreviewToken(r, postType); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var input core.CreatePreviewTokenInput
	if err := httpx.DecodeOptionalJSON(w, r, &input); err != nil {
		httpx.WriteError(w, err)
		return
	}
	res, err := h.engine.CreatePreviewToken(r.Context(), siteSlug, postType, id, h.p.Actor(r), input)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, res)
}

// --- create & batch ---

func (h *handlers) create(w http.ResponseWriter, r *http.Request) {
	siteSlug := h.p.SiteSlug(r)
	postType := chi.URLParam(r, "postType")
	if err := h.p.AuthorizeCreate(r, postType); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var input core.CreateEntryInput
	if err := httpx.DecodeJSON(w, r, &input); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if dryRun, present, err := httpx.ParseOptionalBoolQuery(r, "dryRun"); err != nil {
		httpx.WriteError(w, err)
		return
	} else if present && dryRun {
		input.DryRun = true
	}
	if err := h.p.AuthorizeCreateInput(r, &input); err != nil {
		httpx.WriteError(w, err)
		return
	}
	input.IdempotencyKey = idempotencyKey(r)

	res, err := h.engine.CreateEntry(r.Context(), siteSlug, postType, h.p.Actor(r), input)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if warnings := httpx.SchemaWarningsFromContext(r.Context()); len(warnings) > 0 {
		res.SchemaWarnings = warnings
	}
	if res.DryRun {
		httpx.WriteJSON(w, http.StatusOK, res)
		return
	}
	if res.Entry != nil {
		setETag(w, res.Entry.ETag)
	}
	httpx.WriteJSON(w, http.StatusCreated, res)
}

func (h *handlers) batch(w http.ResponseWriter, r *http.Request) {
	siteSlug := h.p.SiteSlug(r)
	postType := chi.URLParam(r, "postType")
	if err := h.p.AuthorizeBatch(r, postType); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var input core.BatchEntriesInput
	if err := httpx.DecodeJSON(w, r, &input); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := h.p.AuthorizeBatchInput(r, siteSlug, postType, &input); err != nil {
		httpx.WriteError(w, err)
		return
	}
	input.IdempotencyKey = idempotencyKey(r)
	res, err := h.engine.BatchEntries(r.Context(), siteSlug, postType, h.p.Actor(r), input)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if warnings := httpx.SchemaWarningsFromContext(r.Context()); len(warnings) > 0 {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"results":        res.Results,
			"schemaWarnings": warnings,
		})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

// --- update & trash ---

// resolveEditable runs Policy.AuthorizeEdit and, when the policy did not resolve the entry
// itself, loads it.
func (h *handlers) resolveEditable(ctx context.Context, pre *domain.Entry, siteSlug, postType, idOrSlug, locale string) (*domain.Entry, error) {
	if pre != nil {
		return pre, nil
	}
	return h.engine.GetEntry(ctx, siteSlug, postType, idOrSlug, locale)
}

func (h *handlers) update(w http.ResponseWriter, r *http.Request) {
	siteSlug := h.p.SiteSlug(r)
	postType := chi.URLParam(r, "postType")
	idOrSlug := chi.URLParam(r, "idOrSlug")
	locale := r.URL.Query().Get("locale")
	pre, err := h.p.AuthorizeEdit(r, siteSlug, postType, idOrSlug, locale)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	var input core.UpdateEntryInput
	if err := httpx.DecodeJSON(w, r, &input); err != nil {
		httpx.WriteError(w, err)
		return
	}
	existing, err := h.resolveEditable(r.Context(), pre, siteSlug, postType, idOrSlug, locale)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := h.p.AuthorizeUpdateInput(r, existing, &input); err != nil {
		httpx.WriteError(w, err)
		return
	}
	input.ExpectedETag = expectedETag(r, input.ExpectedETag)
	input.NullClears = nullClears(r)
	input.IdempotencyKey = idempotencyKey(r)

	res, err := h.engine.UpdateEntry(r.Context(), siteSlug, postType, existing.ID, h.p.Actor(r), input)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if warnings := httpx.SchemaWarningsFromContext(r.Context()); len(warnings) > 0 {
		res.SchemaWarnings = warnings
	}
	if res.Entry != nil {
		setETag(w, res.Entry.ETag)
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (h *handlers) trash(w http.ResponseWriter, r *http.Request) {
	siteSlug := h.p.SiteSlug(r)
	postType := chi.URLParam(r, "postType")
	idOrSlug := chi.URLParam(r, "idOrSlug")
	if err := h.p.AuthorizeTrash(r, postType); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var input core.TrashEntryInput
	if err := httpx.DecodeOptionalJSON(w, r, &input); err != nil {
		httpx.WriteError(w, err)
		return
	}
	input.ExpectedETag = expectedETag(r, input.ExpectedETag)
	if parsed, present, err := httpx.ParseOptionalBoolQuery(r, "confirmUnpublish"); err != nil {
		httpx.WriteError(w, err)
		return
	} else if present && parsed {
		input.ConfirmUnpublish = true
	}
	allowPurge := h.p.AllowForceAndPurge()
	if allowPurge {
		if parsed, present, err := httpx.ParseOptionalBoolQuery(r, "force"); err != nil {
			httpx.WriteError(w, err)
			return
		} else if present && parsed {
			input.Force = true
		}
	}
	if parsed, present, err := httpx.ParseOptionalPositiveIntQuery(r, "expectedVersion"); err != nil {
		httpx.WriteError(w, err)
		return
	} else if present && input.ExpectedVersion == 0 {
		input.ExpectedVersion = parsed
	}
	permanent := false
	if allowPurge {
		parsed, _, err := httpx.ParseOptionalBoolQuery(r, "permanent")
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		permanent = parsed
	}
	if err := h.p.AuthorizeTrashInput(r, &input); err != nil {
		httpx.WriteError(w, err)
		return
	}
	input.IdempotencyKey = idempotencyKey(r)

	if permanent {
		if err := h.engine.PurgeEntry(r.Context(), siteSlug, postType, idOrSlug, h.p.Actor(r), input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"purged": true, "id": idOrSlug})
		return
	}
	entry, err := h.engine.TrashEntry(r.Context(), siteSlug, postType, idOrSlug, h.p.Actor(r), input)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	writeEntry(w, entry)
}

// --- lifecycle transitions ---

type transitionKind int

const (
	transitionPublish transitionKind = iota
	transitionSchedule
	transitionUnpublish
	transitionArchive
)

func (h *handlers) transition(kind transitionKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		siteSlug := h.p.SiteSlug(r)
		postType := chi.URLParam(r, "postType")
		id := chi.URLParam(r, "id")
		if err := h.p.AuthorizeTransition(r, postType); err != nil {
			httpx.WriteError(w, err)
			return
		}
		ctx := r.Context()
		actor := h.p.Actor(r)

		var (
			entry *domain.Entry
			err   error
		)
		switch kind {
		case transitionPublish:
			var input core.PublishEntryInput
			if err := httpx.DecodeOptionalJSON(w, r, &input); err != nil {
				httpx.WriteError(w, err)
				return
			}
			input.ExpectedETag = expectedETag(r, input.ExpectedETag)
			input.IdempotencyKey = idempotencyKey(r)
			entry, err = h.engine.PublishEntry(ctx, siteSlug, postType, id, actor, input)
		case transitionSchedule:
			var input core.ScheduleEntryInput
			if err := httpx.DecodeJSON(w, r, &input); err != nil {
				httpx.WriteError(w, err)
				return
			}
			input.ExpectedETag = expectedETag(r, input.ExpectedETag)
			input.IdempotencyKey = idempotencyKey(r)
			entry, err = h.engine.ScheduleEntry(ctx, siteSlug, postType, id, actor, input)
		case transitionUnpublish, transitionArchive:
			var input core.TakedownEntryInput
			if err := httpx.DecodeOptionalJSON(w, r, &input); err != nil {
				httpx.WriteError(w, err)
				return
			}
			input.ExpectedETag = expectedETag(r, input.ExpectedETag)
			input.IdempotencyKey = idempotencyKey(r)
			if kind == transitionUnpublish {
				entry, err = h.engine.UnpublishEntry(ctx, siteSlug, postType, id, actor, input)
			} else {
				entry, err = h.engine.ArchiveEntry(ctx, siteSlug, postType, id, actor, input)
			}
		}
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		writeEntry(w, entry)
	}
}

func (h *handlers) restore(w http.ResponseWriter, r *http.Request) {
	siteSlug := h.p.SiteSlug(r)
	postType := chi.URLParam(r, "postType")
	id := chi.URLParam(r, "id")
	locale := r.URL.Query().Get("locale")
	pre, err := h.p.AuthorizeEdit(r, siteSlug, postType, id, locale)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	existing, err := h.resolveEditable(r.Context(), pre, siteSlug, postType, id, locale)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := h.p.AuthorizeRestore(r, existing); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var input core.RestoreEntryInput
	if err := httpx.DecodeOptionalJSON(w, r, &input); err != nil {
		httpx.WriteError(w, err)
		return
	}
	input.ExpectedETag = expectedETag(r, input.ExpectedETag)
	input.IdempotencyKey = idempotencyKey(r)

	entry, err := h.engine.RestoreEntry(r.Context(), siteSlug, postType, existing.ID, h.p.Actor(r), input)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	writeEntry(w, entry)
}

func (h *handlers) restoreVersion(w http.ResponseWriter, r *http.Request) {
	siteSlug := h.p.SiteSlug(r)
	postType := chi.URLParam(r, "postType")
	id := chi.URLParam(r, "id")
	resolved, err := h.p.AuthorizeVersionRestore(r, siteSlug, postType, id, r.URL.Query().Get("locale"))
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	verNum, err := strconv.Atoi(chi.URLParam(r, "version"))
	if err != nil || verNum <= 0 {
		httpx.WriteError(w, domain.ErrBadRequest("invalid_version", "version must be a positive integer"))
		return
	}
	var input core.RestoreEntryInput
	if err := httpx.DecodeOptionalJSON(w, r, &input); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !h.p.CanPublish(r) {
		input.DisallowPublishMutations = true
	}
	h.p.PrepareVersionRestoreInput(r, &input)
	input.ExpectedETag = expectedETag(r, input.ExpectedETag)
	input.IdempotencyKey = idempotencyKey(r)

	targetID := id
	if resolved != nil {
		targetID = resolved.ID
	}
	entry, err := h.engine.RestoreEntryVersion(r.Context(), siteSlug, postType, targetID, verNum, h.p.Actor(r), input)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	writeEntry(w, entry)
}

// --- singletons ---

func (h *handlers) getSingleton(w http.ResponseWriter, r *http.Request) {
	siteSlug := h.p.SiteSlug(r)
	slug := chi.URLParam(r, "slug")
	if err := h.p.AuthorizeRead(r, slug); err != nil {
		httpx.WriteError(w, err)
		return
	}
	entry, err := h.engine.GetSingleton(r.Context(), siteSlug, slug, r.URL.Query().Get("locale"))
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	writeEntry(w, entry)
}

func (h *handlers) updateSingleton(w http.ResponseWriter, r *http.Request) {
	siteSlug := h.p.SiteSlug(r)
	slug := chi.URLParam(r, "slug")
	if err := h.p.AuthorizeSingletonUpdate(r, slug); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var input core.UpdateEntryInput
	if err := httpx.DecodeJSON(w, r, &input); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !h.p.CanPublish(r) {
		input.DisallowPublishMutations = true
	}
	input.ExpectedETag = expectedETag(r, input.ExpectedETag)
	input.NullClears = nullClears(r)
	input.IdempotencyKey = idempotencyKey(r)

	res, err := h.engine.UpdateSingleton(r.Context(), siteSlug, slug, r.URL.Query().Get("locale"), h.p.Actor(r), input)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if warnings := httpx.SchemaWarningsFromContext(r.Context()); len(warnings) > 0 {
		res.SchemaWarnings = warnings
	}
	if res.Entry != nil {
		setETag(w, res.Entry.ETag)
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}
