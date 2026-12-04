package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/OvertCMS/overt-cms-core/internal/collab"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

const (
	minScheduleLeadTime   = 30 * time.Second
	defaultPreviewTTL     = 30 * time.Minute
	maxPreviewTTL         = 24 * time.Hour
	maxCycleWalkNodes     = 256
	emptyRescueThreshold  = 50
	emptyRescueMaxResults = 10
	maxFilterInValues     = 100
	maxSlugLength         = 255
)

var defaultEntrySlugRe = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// IsEntryScheduledOrPublished reports whether status represents a live or scheduled entry
// requiring publish-level permissions to mutate scheduling/live metadata.
func IsEntryScheduledOrPublished(status string) bool {
	return status == domain.EntryStatusPublished || status == domain.EntryStatusScheduled
}

func isAgentActor(kind domain.ActorKind) bool {
	return kind == domain.ActorKindAPIKey || kind == domain.ActorKindMCP
}

func checkAgentWriteAllowed(site *domain.Site, actor domain.Actor) error {
	if isAgentActor(actor.Kind) && site.AgentWritesPaused {
		return domain.ErrServiceUnavailableCode(
			"agent_writes_paused",
			fmt.Sprintf("agent writes are currently paused for site %q", site.Slug),
		)
	}
	return nil
}

// --- Input / Output DTOs ---

// CreateEntryInput defines inputs for creating a new entry.
type CreateEntryInput struct {
	Locale                   string         `json:"locale,omitempty"`
	TranslationGroupID       string         `json:"translationGroupId,omitempty"`
	Status                   string         `json:"status,omitempty"`
	Slug                     string         `json:"slug,omitempty"`
	Data                     map[string]any `json:"data"`
	ScheduledAt              *time.Time     `json:"scheduledAt,omitempty"`
	UnpublishAt              *time.Time     `json:"unpublishAt,omitempty"`
	DisallowPublishMutations bool           `json:"-"`
	CommitMessage            string         `json:"commitMessage,omitempty"`
	IdempotencyKey           string         `json:"-"`
	DryRun                   bool           `json:"dryRun,omitempty"`
}

// CreateEntryResult returns either the created entry or a dry-run validation preview.
type CreateEntryResult struct {
	Entry          *domain.Entry          `json:"entry,omitempty"`
	DryRun         bool                   `json:"dryRun,omitempty"`
	Valid          bool                   `json:"valid,omitempty"`
	NormalizedData map[string]any         `json:"normalizedData,omitempty"`
	Warnings       []validate.HTMLWarning `json:"warnings,omitempty"`
	SchemaWarnings []SchemaWarning        `json:"schemaWarnings,omitempty"`
	PublicURL      string                 `json:"publicUrl,omitempty"`
}

// UpdateEntryInput defines partial PATCH inputs for updating an existing entry.
type UpdateEntryInput struct {
	ExpectedVersion          int                             `json:"expectedVersion,omitempty"`
	ExpectedETag             string                          `json:"expectedEtag,omitempty"`
	Slug                     string                          `json:"slug,omitempty"`
	Data                     map[string]any                  `json:"data,omitempty"`
	ClearFields              []string                        `json:"clearFields,omitempty"`
	BodyPatches              map[string][]validate.BodyPatch `json:"bodyPatches,omitempty"`
	NullClears               bool                            `json:"-"`
	UnpublishAt              *time.Time                      `json:"unpublishAt,omitempty"`
	ClearUnpublishAt         bool                            `json:"clearUnpublishAt,omitempty"`
	DisallowPublishMutations bool                            `json:"-"`
	CommitMessage            string                          `json:"commitMessage,omitempty"`
	IdempotencyKey           string                          `json:"-"`
}

// UpdateEntryResult returns the updated entry and whether any persisted change occurred.
type UpdateEntryResult struct {
	Changed        bool                   `json:"changed"`
	Entry          *domain.Entry          `json:"entry"`
	Warnings       []validate.HTMLWarning `json:"warnings,omitempty"`
	SchemaWarnings []SchemaWarning        `json:"schemaWarnings,omitempty"`
}

// PublishEntryInput defines options for publishing an entry.
type PublishEntryInput struct {
	ExpectedVersion  int        `json:"expectedVersion,omitempty"`
	ExpectedETag     string     `json:"expectedEtag,omitempty"`
	UnpublishAt      *time.Time `json:"unpublishAt,omitempty"`
	ClearUnpublishAt bool       `json:"clearUnpublishAt,omitempty"`
	CommitMessage    string     `json:"commitMessage,omitempty"`
	IdempotencyKey   string     `json:"-"`
}

// ScheduleEntryInput defines options for scheduling an entry for future publication.
type ScheduleEntryInput struct {
	ExpectedVersion int        `json:"expectedVersion,omitempty"`
	ExpectedETag    string     `json:"expectedEtag,omitempty"`
	ScheduledAt     time.Time  `json:"scheduledAt"`
	UnpublishAt     *time.Time `json:"unpublishAt,omitempty"`
	CommitMessage   string     `json:"commitMessage,omitempty"`
	IdempotencyKey  string     `json:"-"`
}

// TakedownEntryInput defines options for unpublishing or archiving an entry.
type TakedownEntryInput struct {
	ExpectedVersion  int    `json:"expectedVersion,omitempty"`
	ExpectedETag     string `json:"expectedEtag,omitempty"`
	ConfirmUnpublish bool   `json:"confirmUnpublish,omitempty"`
	CommitMessage    string `json:"commitMessage,omitempty"`
	IdempotencyKey   string `json:"-"`
}

// TrashEntryInput defines options for trashing or purging an entry.
type TrashEntryInput struct {
	ExpectedVersion  int    `json:"expectedVersion,omitempty"`
	ExpectedETag     string `json:"expectedEtag,omitempty"`
	ConfirmUnpublish bool   `json:"confirmUnpublish,omitempty"`
	Force            bool   `json:"force,omitempty"` // Admin-only override for strong references.
	CommitMessage    string `json:"commitMessage,omitempty"`
	IdempotencyKey   string `json:"-"`
}

// RestoreEntryInput defines options for restoring a trashed/archived entry or historical version.
type RestoreEntryInput struct {
	ExpectedVersion          int    `json:"expectedVersion,omitempty"`
	ExpectedETag             string `json:"expectedEtag,omitempty"`
	CommitMessage            string `json:"commitMessage,omitempty"`
	IdempotencyKey           string `json:"-"`
	DisallowPublishMutations bool   `json:"-"`
	DisallowRestoreTrashed   bool   `json:"-"`
	DisallowRestoreArchived  bool   `json:"-"`
	EnforceWritePermissions  bool   `json:"-"`
}

// RestoreEntryVersionInput is an alias for RestoreEntryInput.
type RestoreEntryVersionInput = RestoreEntryInput

// ListEntriesInput configures keyset-paginated entry listings on Agent and Admin planes.
type ListEntriesInput struct {
	Statuses       []string
	IncludeTrashed bool
	Locale         string
	Query          string
	Filters        map[string]map[string]string // field -> op -> value
	Sort           string
	Limit          int
	Cursor         string
}

// ListEntriesResult holds one keyset-paginated page of entries.
type ListEntriesResult struct {
	Entries    []domain.Entry `json:"entries"`
	NextCursor string         `json:"nextCursor,omitempty"`
	HasMore    bool           `json:"hasMore"`
}

// SearchReferenceOptionsInput configures searchable reference options lookup.
type SearchReferenceOptionsInput struct {
	Query            string
	Target           string
	Limit            int
	Cursor           string
	AllowedPostTypes func(postType string) bool
}

// SearchReferenceOptionsResult returns paginated reference options plus optional empty-search rescue suggestions.
type SearchReferenceOptionsResult struct {
	Field            string                  `json:"field"`
	Targets          []string                `json:"targets"`
	Items            []store.ReferenceOption `json:"items"`
	NextCursor       string                  `json:"nextCursor,omitempty"`
	HasMore          bool                    `json:"hasMore"`
	TotalEligible    int64                   `json:"totalEligible"`
	SuggestedOptions []store.ReferenceOption `json:"suggestedOptions,omitempty"`
}

// CreatePreviewTokenInput configures single-entry preview token generation.
type CreatePreviewTokenInput struct {
	TTLSeconds int    `json:"ttlSeconds,omitempty"`
	Locale     string `json:"locale,omitempty"`
}

// PreviewTokenResult returns the generated plaintext preview token once alongside metadata.
type PreviewTokenResult struct {
	Token     string    `json:"token"`
	EntryID   string    `json:"entryId"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// UpsertRedirectInput defines fields for creating or updating a site redirect rule.
type UpsertRedirectInput struct {
	FromPath   string `json:"fromPath"`
	ToPath     string `json:"toPath"`
	StatusCode int    `json:"statusCode,omitempty"` // 301 (default), 302, 307, or 308
}

func (e *Engine) broadcastEntrySaved(ctx context.Context, siteID string, entry *domain.Entry, actor domain.Actor) {
	if e == nil || e.collabHub == nil || entry == nil {
		return
	}
	ev := collab.EntrySavedEvent{
		Type:     "entry.saved",
		EntryID:  entry.ID,
		PostType: entry.PostTypeSlug,
		Version:  entry.Version,
		ETag:     entry.ETag,
		Status:   entry.Status,
		Actor: collab.EventActor{
			Kind: string(actor.Kind),
			ID:   actor.ID,
			Name: actor.Name,
		},
		UpdatedAt: entry.UpdatedAt,
	}
	if col := deferredBatchEffectsFromContext(ctx); col != nil {
		col.addBroadcast(siteID, entry.ID, ev)
		return
	}
	e.collabHub.BroadcastEntrySavedContext(ctx, siteID, entry.ID, ev)
}

// --- Internal Entry Helpers ---

func hashToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

type preloadedEntryContextKey struct{}

type preloadedEntryContext struct {
	siteSlug     string
	postTypeSlug string
	site         *domain.Site
	pt           *schema.PostType
	compMap      map[string]schema.Component
}

func withPreloadedEntryContext(ctx context.Context, siteSlug, postTypeSlug string, site *domain.Site, pt *schema.PostType, compMap map[string]schema.Component) context.Context {
	return context.WithValue(ctx, preloadedEntryContextKey{}, preloadedEntryContext{
		siteSlug:     siteSlug,
		postTypeSlug: postTypeSlug,
		site:         site,
		pt:           pt,
		compMap:      compMap,
	})
}

func (e *Engine) loadSiteAndPostType(ctx context.Context, siteSlug, postTypeSlug string) (*domain.Site, *schema.PostType, error) {
	if pre, ok := ctx.Value(preloadedEntryContextKey{}).(preloadedEntryContext); ok &&
		pre.site != nil && pre.pt != nil &&
		pre.siteSlug == siteSlug && pre.postTypeSlug == postTypeSlug {
		return pre.site, pre.pt, nil
	}
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, nil, err
	}
	pt, err := e.store.PostTypes().GetBySlug(ctx, site.ID, postTypeSlug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, domain.ErrNotFound("post_type_not_found", fmt.Sprintf("post type %q not found", postTypeSlug))
		}
		return nil, nil, domain.ErrInternal("failed to load post type", err)
	}
	return site, pt, nil
}

func (e *Engine) loadEntryContext(ctx context.Context, siteSlug, postTypeSlug string) (*domain.Site, *schema.PostType, map[string]schema.Component, error) {
	if pre, ok := ctx.Value(preloadedEntryContextKey{}).(preloadedEntryContext); ok &&
		pre.site != nil && pre.pt != nil &&
		pre.siteSlug == siteSlug && pre.postTypeSlug == postTypeSlug {
		return pre.site, pre.pt, pre.compMap, nil
	}
	site, pt, err := e.loadSiteAndPostType(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, nil, nil, err
	}
	comps, err := e.store.Components().ListBySite(ctx, site.ID)
	if err != nil {
		return nil, nil, nil, domain.ErrInternal("failed to load site components", err)
	}
	return site, pt, componentSliceToMap(comps), nil
}

func (e *Engine) resolveEntry(ctx context.Context, siteID, postTypeSlug, idOrSlug, locale string) (*domain.Entry, error) {
	idOrSlug = strings.TrimSpace(idOrSlug)
	if idOrSlug == "" {
		return nil, domain.ErrNotFound("entry_not_found", "entry identifier must not be empty")
	}
	if entry, err := e.store.Entries().GetByID(ctx, siteID, idOrSlug); err == nil {
		if entry.PostTypeSlug != postTypeSlug {
			return nil, domain.ErrNotFound("entry_not_found", fmt.Sprintf("entry %q not found in post type %q", idOrSlug, postTypeSlug))
		}
		return entry, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, domain.ErrInternal("failed to load entry by id", err)
	}

	entry, err := e.store.Entries().GetBySlug(ctx, siteID, postTypeSlug, locale, idOrSlug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("entry_not_found", fmt.Sprintf("entry %q not found in post type %q", idOrSlug, postTypeSlug))
		}
		return nil, domain.ErrInternal("failed to load entry by slug", err)
	}
	return entry, nil
}

func enforceOptimisticLock(entry *domain.Entry, expectedVersion int, expectedETag string) error {
	expectedETag = NormalizeETag(expectedETag)
	if expectedVersion <= 0 && expectedETag == "" {
		return domain.ErrBadRequest("precondition_required", "expectedVersion or If-Match header is required for entry mutations")
	}
	if expectedVersion > 0 && expectedVersion != entry.Version {
		return buildVersionConflictErr(entry, expectedVersion)
	}
	if expectedETag != "" && expectedETag != NormalizeETag(entry.ETag) {
		return buildVersionConflictErr(entry, expectedVersion)
	}
	return nil
}

func buildVersionConflictErr(entry *domain.Entry, expectedVersion int) *domain.APIError {
	details := map[string]any{
		"currentVersion": entry.Version,
		"currentEtag":    entry.ETag,
		"updatedBy":      entry.UpdatedBy,
		"updatedAt":      entry.UpdatedAt,
	}
	if expectedVersion > 0 {
		details["expectedVersion"] = expectedVersion
	}
	return domain.ErrConflictWithDetails(
		"version_conflict",
		fmt.Sprintf("entry %q was modified concurrently (current version is %d)", entry.ID, entry.Version),
		details,
	)
}

type batchGroupTxKey struct{}

var errBatchRequiresOutOfTxSideload = errors.New("batch item requires out-of-transaction media sideloading")

func withBatchGroupTx(ctx context.Context) context.Context {
	return context.WithValue(ctx, batchGroupTxKey{}, true)
}

func isBatchGroupTx(ctx context.Context) bool {
	v, _ := ctx.Value(batchGroupTxKey{}).(bool)
	return v
}

func (e *Engine) sideloadInlineHTMLMediaWithRollback(
	ctx context.Context,
	site *domain.Site,
	actor domain.Actor,
	compMap map[string]schema.Component,
	valRes *validate.ValidationResult,
	dryRun bool,
) (func(), error) {
	if dryRun || valRes == nil || len(valRes.ExternalImageURLs) == 0 {
		return nil, e.sideloadInlineHTMLMedia(ctx, site, actor, compMap, valRes, dryRun)
	}
	if isBatchGroupTx(ctx) {
		// Never perform external HTTP sideloading while holding a SQLite batch group write lock.
		// Signal BatchEntries to commit prior items, release the lock, and run this item outside the tx.
		return nil, errBatchRequiresOutOfTxSideload
	}
	beforeIDs := make(map[string]struct{}, len(valRes.MediaRefs))
	for _, ref := range valRes.MediaRefs {
		if ref.AssetID != "" {
			beforeIDs[ref.AssetID] = struct{}{}
		}
	}
	startedAt := e.now().Add(-time.Millisecond)
	if err := e.sideloadInlineHTMLMedia(ctx, site, actor, compMap, valRes, false); err != nil {
		return nil, err
	}
	candidateSet := make(map[string]struct{})
	candidateIDs := make([]string, 0)
	for _, ref := range valRes.MediaRefs {
		if ref.AssetID == "" {
			continue
		}
		if _, existed := beforeIDs[ref.AssetID]; existed {
			continue
		}
		if _, dup := candidateSet[ref.AssetID]; dup {
			continue
		}
		candidateSet[ref.AssetID] = struct{}{}
		candidateIDs = append(candidateIDs, ref.AssetID)
	}
	if len(candidateIDs) == 0 {
		return nil, nil
	}
	assets, lookupErr := e.store.Media().GetByIDs(ctx, site.ID, candidateIDs)
	if lookupErr != nil {
		// Best-effort rollback tracking: sideloading already succeeded, so do not fail the entry write.
		if e.logger != nil {
			e.logger.Warn("sideload_rollback_lookup_failed", "site_id", site.ID, "error", lookupErr)
		}
		assets = nil
	}
	if len(assets) == 0 {
		return nil, nil
	}
	created := make([]domain.MediaAsset, 0, len(assets))
	for _, a := range assets {
		if !a.IsEphemeral && !a.CreatedAt.Before(startedAt) {
			created = append(created, a)
		}
	}
	if len(created) == 0 {
		return nil, nil
	}
	siteID := site.ID
	return func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		for _, asset := range created {
			if err := e.store.Media().DeleteIfUnreferenced(cleanCtx, siteID, asset.ID); err == nil {
				if e.mediaStorage != nil && asset.StorageKey != "" {
					_ = e.mediaStorage.Delete(cleanCtx, asset.StorageKey)
				}
			}
		}
	}, nil
}

func (e *Engine) mapEntryUpdateErr(ctx context.Context, siteID, entryID string, expectedVersion int, err error) error {
	if errors.Is(err, store.ErrSerializationFailure) {
		return domain.ErrServiceUnavailableCode("serialization_conflict", "database serialization or deadlock conflict; retry request")
	}
	if errors.Is(err, store.ErrSchemaVersionConflict) {
		return domain.ErrConflict("schema_version_conflict", "post type schema was modified concurrently; reload schema and retry")
	}
	if errors.Is(err, store.ErrVersionConflict) {
		if fresh, getErr := e.store.Entries().GetByID(ctx, siteID, entryID); getErr == nil {
			return buildVersionConflictErr(fresh, expectedVersion)
		}
		return domain.ErrConflict("version_conflict", "entry was modified concurrently")
	}
	if errors.Is(err, store.ErrInvalidStateTransition) {
		return domain.ErrConflict("invalid_status_transition", err.Error())
	}
	if errors.Is(err, store.ErrReferenceTargetNotFound) {
		return domain.ErrUnprocessable("reference_target_not_found", "one or more referenced entries no longer exist or were trashed")
	}
	if errors.Is(err, store.ErrReferenceGraphTooLarge) {
		return domain.ErrUnprocessable("reference_graph_too_large", "reference graph exceeded maximum traversal depth")
	}
	if errors.Is(err, store.ErrReferenceCycle) {
		return domain.ErrUnprocessable("reference_cycle_detected", "reference creates a cycle in the entry graph")
	}
	if errors.Is(err, store.ErrNotFound) {
		return domain.ErrNotFound("entry_not_found", fmt.Sprintf("entry %q not found", entryID))
	}
	if errors.Is(err, store.ErrUniqueFieldConflict) {
		return domain.ErrConflict("unique_field_conflict", "an active entry already uses this unique field value")
	}
	if errors.Is(err, store.ErrUniqueViolation) {
		return domain.ErrConflict("slug_already_exists", "entry update conflicted with an existing unique slug")
	}
	if errors.Is(err, store.ErrForeignKeyViolation) {
		return domain.ErrUnprocessable("reference_not_found", "referenced resource does not exist")
	}
	if errors.Is(err, store.ErrConflict) {
		return domain.ErrConflict("entry_conflict", "entry update conflicted with an existing record")
	}
	return domain.ErrInternal("failed to update entry", err)
}

// maxIndexedTextBytes caps indexed text values safely below PostgreSQL's 2704-byte
// B-tree index tuple limit (accounting for site_id/post_type_id/field_key/entry_id overhead).
const maxIndexedTextBytes = 2000

func truncateIndexedText(s string) string {
	if len(s) <= maxIndexedTextBytes {
		return s
	}
	cut := maxIndexedTextBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func buildFieldIndexRows(siteID, postTypeID, entryID string, pt schema.PostType, compMap map[string]schema.Component, data map[string]any) []domain.EntryFieldIndexRow {
	rows := make([]domain.EntryFieldIndexRow, 0)
	for _, f := range pt.Fields {
		if !f.Filterable && !f.Sortable && !f.Unique {
			continue
		}
		if f.Type == schema.FieldTypeReference {
			// Reference fields are indexed in entry_references.
			continue
		}
		raw, ok := data[f.Key]
		if !ok || raw == nil {
			continue
		}
		switch f.Type {
		case schema.FieldTypeString, schema.FieldTypeText, schema.FieldTypeSlug, schema.FieldTypeURL, schema.FieldTypeDate, schema.FieldTypeTime:
			if s, ok := raw.(string); ok {
				sVal := truncateIndexedText(s)
				row := domain.EntryFieldIndexRow{
					SiteID:     siteID,
					PostTypeID: postTypeID,
					EntryID:    entryID,
					FieldKey:   f.Key,
					ValueText:  &sVal,
				}
				if f.Type == schema.FieldTypeDate {
					if t, err := time.Parse("2006-01-02", s); err == nil {
						u := t.UTC()
						row.ValueTime = &u
					}
				}
				rows = append(rows, row)
			}
		case schema.FieldTypeSelect:
			switch v := raw.(type) {
			case string:
				sVal := truncateIndexedText(v)
				rows = append(rows, domain.EntryFieldIndexRow{
					SiteID:     siteID,
					PostTypeID: postTypeID,
					EntryID:    entryID,
					FieldKey:   f.Key,
					ValueText:  &sVal,
				})
			case []string:
				for _, item := range v {
					sVal := truncateIndexedText(item)
					rows = append(rows, domain.EntryFieldIndexRow{
						SiteID:     siteID,
						PostTypeID: postTypeID,
						EntryID:    entryID,
						FieldKey:   f.Key,
						ValueText:  &sVal,
					})
				}
			case []any:
				for _, item := range v {
					if s, ok := item.(string); ok {
						sVal := truncateIndexedText(s)
						rows = append(rows, domain.EntryFieldIndexRow{
							SiteID:     siteID,
							PostTypeID: postTypeID,
							EntryID:    entryID,
							FieldKey:   f.Key,
							ValueText:  &sVal,
						})
					}
				}
			}
		case schema.FieldTypeNumber:
			if n, ok := toFloat64(raw); ok {
				nVal := n
				rows = append(rows, domain.EntryFieldIndexRow{
					SiteID:     siteID,
					PostTypeID: postTypeID,
					EntryID:    entryID,
					FieldKey:   f.Key,
					ValueNum:   &nVal,
				})
			}
		case schema.FieldTypeBoolean:
			if b, ok := raw.(bool); ok {
				bVal := b
				rows = append(rows, domain.EntryFieldIndexRow{
					SiteID:     siteID,
					PostTypeID: postTypeID,
					EntryID:    entryID,
					FieldKey:   f.Key,
					ValueBool:  &bVal,
				})
			}
		case schema.FieldTypeDateTime:
			if s, ok := raw.(string); ok {
				if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
					u := t.UTC().Truncate(time.Microsecond)
					sVal := u.Format(time.RFC3339Nano)
					rows = append(rows, domain.EntryFieldIndexRow{
						SiteID:     siteID,
						PostTypeID: postTypeID,
						EntryID:    entryID,
						FieldKey:   f.Key,
						ValueText:  &sVal,
						ValueTime:  &u,
					})
				}
			}
		case schema.FieldTypeList:
			if items, ok := raw.([]any); ok {
				for _, item := range items {
					switch v := item.(type) {
					case string:
						sVal := truncateIndexedText(v)
						rows = append(rows, domain.EntryFieldIndexRow{
							SiteID:     siteID,
							PostTypeID: postTypeID,
							EntryID:    entryID,
							FieldKey:   f.Key,
							ValueText:  &sVal,
						})
					case float64:
						nVal := v
						rows = append(rows, domain.EntryFieldIndexRow{
							SiteID:     siteID,
							PostTypeID: postTypeID,
							EntryID:    entryID,
							FieldKey:   f.Key,
							ValueNum:   &nVal,
						})
					case json.Number:
						if nVal, err := v.Float64(); err == nil && !math.IsNaN(nVal) && !math.IsInf(nVal, 0) {
							rows = append(rows, domain.EntryFieldIndexRow{
								SiteID:     siteID,
								PostTypeID: postTypeID,
								EntryID:    entryID,
								FieldKey:   f.Key,
								ValueNum:   &nVal,
							})
						}
					case bool:
						bVal := v
						rows = append(rows, domain.EntryFieldIndexRow{
							SiteID:     siteID,
							PostTypeID: postTypeID,
							EntryID:    entryID,
							FieldKey:   f.Key,
							ValueBool:  &bVal,
						})
					}
				}
			}
		}
	}
	for _, blockSlug := range validate.ExtractCMSBlockSlugs(pt, compMap, data) {
		slugVal := blockSlug
		rows = append(rows, domain.EntryFieldIndexRow{
			SiteID:     siteID,
			PostTypeID: postTypeID,
			EntryID:    entryID,
			FieldKey:   domain.SystemFieldBlocks,
			ValueText:  &slugVal,
		})
	}
	return rows
}

func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func findSlugFieldKey(pt schema.PostType) string {
	for _, f := range pt.Fields {
		if f.Type == schema.FieldTypeSlug {
			return f.Key
		}
	}
	return ""
}

func extractSlug(pt schema.PostType, explicitSlug string, data map[string]any) string {
	if s := strings.TrimSpace(explicitSlug); s != "" {
		return s
	}
	if key := findSlugFieldKey(pt); key != "" {
		if s, ok := data[key].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	if s, ok := data["slug"].(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	if pt.SlugSourceField != "" {
		if s, ok := data[pt.SlugSourceField].(string); ok && strings.TrimSpace(s) != "" {
			return SlugifyText(s)
		}
	}
	return ""
}

func extractDisplayLabelAndSearchKey(pt schema.PostType, slug string, data map[string]any) (string, string, string) {
	displayLabel := ""
	if pt.DisplayField != "" {
		if s, ok := data[pt.DisplayField].(string); ok && strings.TrimSpace(s) != "" {
			displayLabel = strings.TrimSpace(s)
		}
	}
	if displayLabel == "" {
		for _, fallbackKey := range []string{"title", "name", "label"} {
			if s, ok := data[fallbackKey].(string); ok && strings.TrimSpace(s) != "" {
				displayLabel = strings.TrimSpace(s)
				break
			}
		}
	}
	if displayLabel == "" {
		for _, f := range pt.Fields {
			if f.Type == schema.FieldTypeString {
				if s, ok := data[f.Key].(string); ok && strings.TrimSpace(s) != "" {
					displayLabel = strings.TrimSpace(s)
					break
				}
			}
		}
	}
	if displayLabel == "" {
		displayLabel = slug
	}

	labelKey := FoldText(displayLabel)

	var searchParts []string
	if labelKey != "" {
		searchParts = append(searchParts, labelKey)
	}
	if slug != "" {
		searchParts = append(searchParts, FoldText(slug))
	}
	for _, f := range pt.Fields {
		if f.Type == schema.FieldTypeString || f.Type == schema.FieldTypeText || f.Type == schema.FieldTypeSlug {
			if s, ok := data[f.Key].(string); ok && strings.TrimSpace(s) != "" {
				folded := FoldText(s)
				if folded != "" && folded != labelKey {
					searchParts = append(searchParts, folded)
				}
			}
		}
	}
	searchKey := truncateUTF8Bytes(strings.Join(searchParts, " "), 2000)
	return displayLabel, labelKey, searchKey
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	cut := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cut = i
	}
	if cut == 0 && len(s) > 0 {
		_, size := utf8.DecodeRuneInString(s)
		if size <= maxBytes {
			return s[:size]
		}
		return ""
	}
	return s[:cut]
}

func computePublicURL(baseURL, urlTemplate, slug, locale string) (publicURL, publicPath string) {
	tpl := strings.TrimSpace(urlTemplate)
	if tpl == "" {
		return "", ""
	}
	rendered := strings.ReplaceAll(tpl, "{slug}", slug)
	rendered = strings.ReplaceAll(rendered, "{locale}", locale)
	if !strings.HasPrefix(rendered, "/") {
		rendered = "/" + rendered
	}
	publicPath = rendered
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base != "" {
		publicURL = base + publicPath
	} else {
		publicURL = publicPath
	}
	return publicURL, publicPath
}

func timePtrEqual(a, b *time.Time) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.UTC().Equal(b.UTC())
}

func stripArrayIndices(path string) string {
	var b strings.Builder
	b.Grow(len(path))
	inBracket := false
	for i := 0; i < len(path); i++ {
		ch := path[i]
		if ch == '[' {
			inBracket = true
			continue
		}
		if ch == ']' {
			inBracket = false
			continue
		}
		if !inBracket {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func findFieldDefByPath(fields []schema.FieldDefinition, comps map[string]schema.Component, path string) *schema.FieldDefinition {
	clean := stripArrayIndices(strings.TrimSpace(path))
	if clean == "" {
		return nil
	}
	parts := strings.Split(clean, ".")
	return walkFieldDefPath(fields, comps, parts)
}

func walkFieldDefPath(fields []schema.FieldDefinition, comps map[string]schema.Component, parts []string) *schema.FieldDefinition {
	if len(parts) == 0 {
		return nil
	}
	head := parts[0]
	for i := range fields {
		f := &fields[i]
		if f.Key != head {
			continue
		}
		if len(parts) == 1 {
			if f.Type == schema.FieldTypeList && f.Constraints.Of != nil && f.Constraints.Of.Type == schema.FieldTypeReference {
				synth := *f
				synth.Type = schema.FieldTypeReference
				if f.Constraints.Of.Constraints != nil {
					synth.Constraints = *f.Constraints.Of.Constraints
				}
				return &synth
			}
			return f
		}
		rest := parts[1:]
		// Object inline fields or componentRef
		if f.Type == schema.FieldTypeObject {
			if len(f.Constraints.Fields) > 0 {
				if found := walkFieldDefPath(f.Constraints.Fields, comps, rest); found != nil {
					return found
				}
			}
			if f.Constraints.ComponentRef != "" {
				if c, ok := comps[f.Constraints.ComponentRef]; ok {
					if found := walkFieldDefPath(c.Fields, comps, rest); found != nil {
						return found
					}
				}
			}
		}
		// List inline fields, componentRef, nested of.Constraints, or variants
		if f.Type == schema.FieldTypeList && f.Constraints.Of != nil {
			of := f.Constraints.Of
			if len(of.Fields) > 0 {
				if found := walkFieldDefPath(of.Fields, comps, rest); found != nil {
					return found
				}
			}
			if of.ComponentRef != "" {
				if c, ok := comps[of.ComponentRef]; ok {
					if found := walkFieldDefPath(c.Fields, comps, rest); found != nil {
						return found
					}
				}
			}
			if of.Constraints != nil {
				if len(of.Constraints.Fields) > 0 {
					if found := walkFieldDefPath(of.Constraints.Fields, comps, rest); found != nil {
						return found
					}
				}
				if of.Constraints.ComponentRef != "" {
					if c, ok := comps[of.Constraints.ComponentRef]; ok {
						if found := walkFieldDefPath(c.Fields, comps, rest); found != nil {
							return found
						}
					}
				}
			}
			for _, v := range of.Variants {
				vFields := v.Fields
				if len(vFields) == 0 && v.ComponentRef != "" {
					if c, ok := comps[v.ComponentRef]; ok {
						vFields = c.Fields
					}
				}
				if len(rest) > 1 && rest[0] == v.Type {
					if found := walkFieldDefPath(vFields, comps, rest[1:]); found != nil {
						return found
					}
				}
				if found := walkFieldDefPath(vFields, comps, rest); found != nil {
					return found
				}
			}
		}
	}
	return nil
}
