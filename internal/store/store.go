package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

const (
	canonicalCursorTimeFormat = "2006-01-02T15:04:05.000000000Z"

	// DefaultOutboxMaxAttempts is the maximum number of delivery/reclaim attempts
	// before an outbox event transitions to dead_letter.
	DefaultOutboxMaxAttempts = 5
)

var (
	// ErrNotFound indicates a requested record does not exist.
	ErrNotFound = errors.New("store: not found")
	// ErrConflict indicates a unique or referential integrity constraint violation.
	ErrConflict = errors.New("store: conflict")
	// ErrUniqueViolation indicates a unique or primary key constraint violation.
	ErrUniqueViolation = fmt.Errorf("%w: unique constraint", ErrConflict)
	// ErrUniqueFieldConflict indicates an atomic unique-field constraint violation in entry_unique_values.
	ErrUniqueFieldConflict = fmt.Errorf("%w: unique field conflict", ErrUniqueViolation)
	// ErrForeignKeyViolation indicates a foreign key constraint violation.
	ErrForeignKeyViolation = fmt.Errorf("%w: foreign key constraint", ErrConflict)
	// ErrVersionConflict indicates an optimistic locking version mismatch during atomic update.
	ErrVersionConflict = errors.New("store: version conflict")
	// ErrSchemaVersionConflict indicates a post type schema_version fence mismatch during an atomic entry write.
	ErrSchemaVersionConflict = fmt.Errorf("%w: post type schema version conflict", ErrVersionConflict)
	// ErrInvalidStateTransition indicates a status guard failed during an atomic state transition.
	ErrInvalidStateTransition = fmt.Errorf("%w: invalid state transition", ErrConflict)
	// ErrReferenceTargetNotFound indicates a referenced target entry is missing or trashed inside an atomic write.
	ErrReferenceTargetNotFound = fmt.Errorf("%w: reference target not found", ErrConflict)
	// ErrReferenceCycle indicates a reference cycle was detected atomically inside a write transaction.
	ErrReferenceCycle = fmt.Errorf("%w: reference cycle detected", ErrConflict)
	// ErrReferenceGraphTooLarge indicates reference cycle traversal exceeded the bounded node cap.
	ErrReferenceGraphTooLarge = fmt.Errorf("%w: reference graph traversal limit exceeded", ErrConflict)
	// ErrSerializationFailure indicates a retryable database deadlock or serialization failure (e.g. SQLSTATE 40P01/40001).
	ErrSerializationFailure = errors.New("store: database serialization or deadlock conflict")
	// ErrInvalidCursor indicates a malformed or invalid keyset pagination cursor.
	ErrInvalidCursor = errors.New("store: invalid cursor")

	// Auth state machine typed conflict errors (all wrap ErrConflict for compatibility).
	ErrUserDisabled              = fmt.Errorf("%w: user disabled", ErrConflict)
	ErrSessionRevoked            = fmt.Errorf("%w: session revoked", ErrConflict)
	ErrSessionExpired            = fmt.Errorf("%w: session expired", ErrConflict)
	ErrSessionReused             = fmt.Errorf("%w: session reused", ErrConflict)
	ErrInvitationExpired         = fmt.Errorf("%w: invitation expired", ErrConflict)
	ErrPasswordResetInvalid      = fmt.Errorf("%w: password reset token invalid or already used", ErrConflict)
	ErrPasswordResetExpired      = fmt.Errorf("%w: password reset token expired", ErrConflict)
	ErrInvitationRevoked         = fmt.Errorf("%w: invitation revoked", ErrConflict)
	ErrInvitationAlreadyAccepted = fmt.Errorf("%w: invitation already accepted", ErrConflict)
	// ErrLastMFAFactorProtected indicates removing/disabling the last MFA factor is forbidden.
	ErrLastMFAFactorProtected = fmt.Errorf("%w: last mfa factor protected", ErrConflict)
	ErrSeatLimitExceeded      = fmt.Errorf("%w: user seat limit exceeded", ErrConflict)
	// ErrForbidden indicates an atomic in-transaction authorization invariant failed (e.g. non-owner modifying an owner).
	ErrForbidden = errors.New("store: forbidden")
	// ErrSubmissionLimitReached indicates a form's maxSubmissions non-spam cap was reached atomically inside the insert tx.
	ErrSubmissionLimitReached = fmt.Errorf("%w: form submission limit reached", ErrConflict)
)

func normalizeCursorTimestamp(raw string) (string, error) {
	ts, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return "", fmt.Errorf("%w: invalid cursor timestamp: %v", ErrInvalidCursor, err)
	}
	return ts.UTC().Format(canonicalCursorTimeFormat), nil
}

// Store is the dual-database persistence contract implemented by SQLite and PostgreSQL.
type Store interface {
	Driver() string
	Ping(ctx context.Context) error
	Migrate(ctx context.Context) error
	Close() error
	Organizations() OrganizationStore
	Sites() SiteStore
	Components() ComponentStore
	PostTypes() PostTypeStore
	Entries() EntryStore
	Operations() OperationStore
	PreviewTokens() PreviewTokenStore
	Media() MediaStore
	APIKeys() APIKeyStore
	Users() UserStore
	AuditLogs() AuditLogStore
	Webhooks() WebhookStore
	Outbox() OutboxStore
	Leases() LeaseStore
	Forms() FormStore
}

// BatchTxStore is an optional extension implemented by single-writer embedded stores
// (such as SQLite) that support savepoint-isolated group commits across independent
// batch items, collapsing N WAL syncs into 1 while preserving per-item rollback isolation.
type BatchTxStore interface {
	WithTx(ctx context.Context, fn func(ctx context.Context) error) error
}

// OrganizationStore manages Organization persistence.
type OrganizationStore interface {
	Create(ctx context.Context, org *domain.Organization) error
	GetByID(ctx context.Context, id string) (*domain.Organization, error)
	GetBySlug(ctx context.Context, slug string) (*domain.Organization, error)
	GetBootstrapState(ctx context.Context, orgID string) (string, error)
	List(ctx context.Context) ([]domain.Organization, error)
	Update(ctx context.Context, org *domain.Organization) error
}

// SiteStore manages Site persistence and site-level schema version history.
type SiteStore interface {
	Create(ctx context.Context, site *domain.Site) error
	GetByID(ctx context.Context, id string) (*domain.Site, error)
	GetBySlug(ctx context.Context, orgID, slug string) (*domain.Site, error)
	GetDeletedBySlug(ctx context.Context, orgID, slug string) (*domain.Site, error)
	ListByOrg(ctx context.Context, orgID string) ([]domain.Site, error)
	ListDeletedByOrg(ctx context.Context, orgID string) ([]domain.Site, error)
	SoftDelete(ctx context.Context, siteID string, deletedAt time.Time) error
	Restore(ctx context.Context, siteID string, updatedAt time.Time) error
	HardDelete(ctx context.Context, siteID string) error
	Update(ctx context.Context, site *domain.Site) error
	UpdateMetadata(ctx context.Context, site *domain.Site) error
	UpdateMetadataSafe(ctx context.Context, site *domain.Site, expectedMetadataVersion int64) error
	UpdateVisibility(ctx context.Context, siteID string, visibility domain.VisibilitySettings, updatedAt time.Time) error
	SetAgentWritesPaused(ctx context.Context, siteID string, paused bool, updatedAt time.Time) error
	SetAgentWritesPausedAtomic(ctx context.Context, siteID string, paused bool, updatedAt time.Time) (bool, error)
	BumpSchemaVersionAtomic(ctx context.Context, siteID, fingerprint string, snapshot *schema.SiteSchemaVersion, outbox *domain.OutboxEvent, updatedAt time.Time) (int, error)
	CreateSchemaVersion(ctx context.Context, ver *schema.SiteSchemaVersion) error
	GetSchemaVersionByFingerprint(ctx context.Context, siteID, fingerprint string) (*schema.SiteSchemaVersion, error)
}

// ComponentStore manages reusable Component persistence.
type ComponentStore interface {
	Create(ctx context.Context, comp *schema.Component) error
	GetBySlug(ctx context.Context, siteID, slug string) (*schema.Component, error)
	ListBySite(ctx context.Context, siteID string) ([]schema.Component, error)
	Update(ctx context.Context, comp *schema.Component) error
	Delete(ctx context.Context, siteID, slug string) error
}

// SchemaEntryRecord is the minimal entry snapshot loaded inside a schema mutation
// transaction or keyset-paged reindex to reconcile singleton cardinality, unique field
// constraints, and field indexes.
type SchemaEntryRecord struct {
	ID            string
	Version       int
	Locale        string
	Status        string
	DraftData     map[string]any
	PublishedData map[string]any
}

// SchemaReindexJob tracks durable, resumable post-commit field-index rebuilds for one post type.
type SchemaReindexJob struct {
	SiteID              string
	PostTypeID          string
	TargetSchemaVersion int
	LastEntryID         string
	ComponentsDigest    string
	Attempts            int
	NextAttemptAt       time.Time
	LastError           string
	UpdatedAt           time.Time
}

// SchemaMutationTx executes schema reads, CAS writes, dependent cascades, entry invariant
// reconciliation, schema version snapshots, site schema bumps, durable reindex job enqueues,
// and outbox inserts inside one site-locked atomic database transaction.
type SchemaMutationTx interface {
	ListComponents(ctx context.Context) ([]schema.Component, error)
	GetComponentBySlug(ctx context.Context, slug string) (*schema.Component, error)
	CreateComponent(ctx context.Context, comp *schema.Component) error
	UpdateComponentCAS(ctx context.Context, comp *schema.Component, expectedVersion int) error
	DeleteComponent(ctx context.Context, slug string) error

	ListPostTypes(ctx context.Context) ([]schema.PostType, error)
	GetPostTypeBySlug(ctx context.Context, slug string) (*schema.PostType, error)
	CreatePostType(ctx context.Context, pt *schema.PostType) error
	UpdatePostTypeCAS(ctx context.Context, pt *schema.PostType, expectedVersion int) error
	DeletePostType(ctx context.Context, slug string) error
	CreatePostTypeSchemaVersion(ctx context.Context, ver *schema.PostTypeSchemaVersion) error

	CountEntriesByPostType(ctx context.Context, postTypeSlug string) (int64, error)
	HasDuplicateActiveLocaleEntries(ctx context.Context, postTypeID string) (string, bool, error)
	HasPostTypeBlockIndexValue(ctx context.Context, postTypeID, blockSlug string) (bool, error)
	ListEntriesByPostType(ctx context.Context, postTypeID string) ([]SchemaEntryRecord, error)
	ListEntryUniqueFieldValuesAfter(ctx context.Context, postTypeID string, fieldKeys []string, afterID string, limit int) ([]SchemaEntryRecord, error)
	ReplacePostTypeFieldIndex(ctx context.Context, postTypeID string, rows []domain.EntryFieldIndexRow) error
	ClearPostTypeUniqueValues(ctx context.Context, postTypeID string) error
	InsertPostTypeUniqueValuesBatch(ctx context.Context, postTypeID string, rows []domain.EntryUniqueValueRow) error
	ReplacePostTypeUniqueValues(ctx context.Context, postTypeID string, rows []domain.EntryUniqueValueRow) error
	EnqueueSchemaReindex(ctx context.Context, postTypeID string, targetSchemaVersion int, updatedAt time.Time) error
	BumpSchemaReindexTargetVersion(ctx context.Context, postTypeID string, newTargetSchemaVersion int, updatedAt time.Time) error
	HasPendingSchemaReindexJob(ctx context.Context, postTypeID string) (bool, error)
	UpdateSiteMetadataSafe(ctx context.Context, site *domain.Site, expectedMetadataVersion int64) error
	GetSiteVisibility(ctx context.Context) (domain.VisibilitySettings, error)
	UpdateSiteVisibility(ctx context.Context, visibility domain.VisibilitySettings, updatedAt time.Time) error

	BumpSiteSchemaVersion(ctx context.Context, fingerprint string, snapshot *schema.SiteSchemaVersion, outbox *domain.OutboxEvent, updatedAt time.Time) (int, error)
}

// PostTypeStore manages PostType persistence, schema version snapshots, and durable reindex jobs.
type PostTypeStore interface {
	Create(ctx context.Context, pt *schema.PostType) error
	GetBySlug(ctx context.Context, siteID, slug string) (*schema.PostType, error)
	ListBySite(ctx context.Context, siteID string) ([]schema.PostType, error)
	Update(ctx context.Context, pt *schema.PostType) error
	Delete(ctx context.Context, siteID, slug string) error
	CreateSchemaVersion(ctx context.Context, ver *schema.PostTypeSchemaVersion) error
	ListSchemaVersions(ctx context.Context, postTypeID string) ([]schema.PostTypeSchemaVersion, error)
	GetSchemaVersionByFingerprint(ctx context.Context, siteID, fingerprint string) (*schema.PostTypeSchemaVersion, error)
	RunSchemaMutationTx(ctx context.Context, siteID string, fn func(ctx context.Context, tx SchemaMutationTx) error) error
	GetSchemaReindexJob(ctx context.Context, siteID, postTypeID string) (*SchemaReindexJob, error)
	ListPendingSchemaReindexJobs(ctx context.Context, now time.Time, limit int) ([]SchemaReindexJob, error)
	AdvanceSchemaReindexJob(ctx context.Context, siteID, postTypeID string, targetSchemaVersion, expectedSiteSchemaVersion int, expectedDigest, lastEntryID, componentsDigest string, updatedAt time.Time) error
	RecordSchemaReindexJobFailure(ctx context.Context, siteID, postTypeID string, targetSchemaVersion int, lastError string, nextAttemptAt, updatedAt time.Time) error
	CompleteSchemaReindexJob(ctx context.Context, siteID, postTypeID string, targetSchemaVersion, expectedSiteSchemaVersion int, expectedDigest string) error
}

// EntryWriteParams carries all records persisted atomically inside one DB transaction.
type EntryWriteParams struct {
	Entry                         *domain.Entry
	Version                       *domain.EntryVersion
	FieldIndex                    []domain.EntryFieldIndexRow
	References                    []domain.EntryReferenceRow
	MediaRefs                     []domain.EntryMediaRefRow
	UniqueValues                  []domain.EntryUniqueValueRow
	ReplaceUniqueValues           bool // When true on UpdateAtomic, replaces entry_unique_values rows with UniqueValues (clearing when empty).
	Redirect                      *domain.Redirect
	Outbox                        *domain.OutboxEvent
	AuditLog                      *domain.AuditLog // When non-nil, persisted atomically in the same transaction as the entry write.
	ExpectedVersion               int              // When > 0 on UpdateAtomic, enforces WHERE version = ExpectedVersion.
	ExpectedPostTypeSchemaVersion int              // When > 0, enforces post_types.schema_version == ExpectedPostTypeSchemaVersion inside the write tx.
	ExpectedStatuses              []string         // When non-empty on UpdateAtomic, enforces WHERE status IN (ExpectedStatuses).
	CheckIncomingStrongRefs       bool             // When true on UpdateAtomic, atomically rejects if active strong references target this entry.
	VerifyReferenceTargets        bool             // When true, atomically verifies all target entries in References exist and are non-trashed inside the tx.
	VerifyReferenceCycles         bool             // When true, atomically checks for reference graph cycles inside the tx.
	PreserveExistingRefs          bool             // When true on UpdateAtomic, preserves existing entry_references and entry_media_refs rows.
	RevokePreviewTokens           bool             // When true on UpdateAtomic, atomically revokes active preview tokens for this entry.
	RevokePreviewTokensAt         time.Time        // Timestamp recorded on revoked_at when RevokePreviewTokens is true.
	ClearRedirectFromPath         string           // When non-empty, deletes any redirect whose from_path matches.
	CollapseRedirectFrom          string           // When paired with CollapseRedirectTo, collapses chains targeting this path.
	CollapseRedirectTo            string           // Target path for redirect chain collapse.
}

// Filter value type constants used by EntryFilter and EntrySort.
const (
	IndexValueSystemText = "system_text"
	IndexValueSystemTime = "system_time"
	IndexValueText       = "text"
	IndexValueNum        = "num"
	IndexValueBool       = "bool"
	IndexValueTime       = "time"
	IndexValueRef        = "ref"
)

// EntryFilter describes one validated filter predicate on a system field, indexed field, or reference field.
type EntryFilter struct {
	Field     string
	Op        string // "eq", "in", "contains", "gte", "lte", "is_null"
	Values    []string
	ValueType string
}

// EntrySort describes one validated sort order on a system field or indexed field.
type EntrySort struct {
	Field     string
	Desc      bool
	ValueType string
}

// EntryCursor is the opaque keyset pagination cursor for EntryStore.List.
type EntryCursor struct {
	SortField string   `json:"f"`
	Desc      bool     `json:"d"`
	SortNull  bool     `json:"n,omitempty"`
	SortText  string   `json:"t,omitempty"`
	SortNum   *float64 `json:"v,omitempty"`
	SortBool  *bool    `json:"b,omitempty"`
	SortTime  string   `json:"ts,omitempty"`
	ID        string   `json:"id"`
}

// EncodeEntryCursor serializes an EntryCursor to an opaque URL-safe base64 string.
func EncodeEntryCursor(c EntryCursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeEntryCursor parses and validates an opaque cursor string back into an EntryCursor.
func DecodeEntryCursor(raw string) (*EntryCursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid cursor encoding: %v", ErrInvalidCursor, err)
	}
	var c EntryCursor
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%w: invalid cursor payload: %v", ErrInvalidCursor, err)
	}
	if c.ID == "" {
		return nil, fmt.Errorf("%w: cursor missing id", ErrInvalidCursor)
	}
	if c.SortNum != nil && (math.IsNaN(*c.SortNum) || math.IsInf(*c.SortNum, 0)) {
		return nil, fmt.Errorf("%w: invalid numeric sort value", ErrInvalidCursor)
	}
	if c.SortTime != "" {
		norm, err := normalizeCursorTimestamp(c.SortTime)
		if err != nil {
			return nil, err
		}
		c.SortTime = norm
	} else if !c.SortNull && (c.SortField == "createdAt" || c.SortField == "updatedAt" || c.SortField == "publishedAt") {
		return nil, fmt.Errorf("%w: cursor missing timestamp for sort field %q", ErrInvalidCursor, c.SortField)
	}
	return &c, nil
}

// EntryListQuery configures keyset-paginated entry queries.
type EntryListQuery struct {
	SiteID         string
	PostTypeID     string
	PostTypeSlug   string
	Statuses       []string // empty = all non-trashed unless IncludeTrashed is true
	IncludeTrashed bool
	PublishedOnly  bool
	Locale         string
	SearchFolded   string // accent/case-folded search term matching label_key, search_key, or slug
	Filters        []EntryFilter
	Sort           EntrySort
	Limit          int
	Cursor         *EntryCursor
}

// EntryListResult returns one page of entries with an optional opaque next cursor.
type EntryListResult struct {
	Entries    []domain.Entry
	NextCursor string
	HasMore    bool
}

// ReferenceCursor is the opaque keyset cursor for SearchReferenceOptions.
type ReferenceCursor struct {
	LabelKey string `json:"l"`
	ID       string `json:"id"`
}

// EncodeReferenceCursor serializes a ReferenceCursor to URL-safe base64.
func EncodeReferenceCursor(c ReferenceCursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeReferenceCursor parses a base64 ReferenceCursor.
func DecodeReferenceCursor(raw string) (*ReferenceCursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid cursor encoding: %v", ErrInvalidCursor, err)
	}
	var c ReferenceCursor
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%w: invalid cursor payload: %v", ErrInvalidCursor, err)
	}
	if c.ID == "" {
		return nil, fmt.Errorf("%w: cursor missing id", ErrInvalidCursor)
	}
	return &c, nil
}

// ReferenceSearchQuery configures accent/case-folded keyset-paginated reference option lookups.
type ReferenceSearchQuery struct {
	SiteID          string
	TargetPostTypes []string
	FoldedQuery     string
	Limit           int
	Cursor          *ReferenceCursor
}

// ReferenceOption is a compact option returned by SearchReferenceOptions.
type ReferenceOption struct {
	ID           string `json:"id"`
	PostType     string `json:"postType"`
	Slug         string `json:"slug"`
	DisplayLabel string `json:"displayLabel"`
	Status       string `json:"status"`
	LabelKey     string `json:"-"`
}

// ReferenceSearchResult holds paginated reference options plus total eligible count.
type ReferenceSearchResult struct {
	Items         []ReferenceOption
	NextCursor    string
	HasMore       bool
	TotalEligible int64
}

// EntryStore manages atomic entry persistence, normalized indexes, references, versions, redirects, and sitemap.
type EntryStore interface {
	// ImportEntriesAtomic replaces the specified entries and reference graphs as one unit.
	// ExpectedVersion is zero for new entries and the preflight version for existing ones.
	ImportEntriesAtomic(ctx context.Context, writes []EntryWriteParams) error
	CreateAtomic(ctx context.Context, params EntryWriteParams) error
	UpdateAtomic(ctx context.Context, params EntryWriteParams) error
	GetByID(ctx context.Context, siteID, id string) (*domain.Entry, error)
	GetBySlug(ctx context.Context, siteID, postTypeSlug, locale, slug string) (*domain.Entry, error)
	GetPublishedBySlug(ctx context.Context, siteID, postTypeID, slug, locale string) (*domain.Entry, error)
	GetByIDs(ctx context.Context, siteID string, ids []string) ([]domain.Entry, error)
	List(ctx context.Context, query EntryListQuery) (EntryListResult, error)
	CountByPostType(ctx context.Context, siteID, postTypeSlug string) (int64, error)
	CountNonTrashedByPostTypeLocale(ctx context.Context, siteID, postTypeID, locale string) (int64, error)
	SearchReferenceOptions(ctx context.Context, query ReferenceSearchQuery) (ReferenceSearchResult, error)
	ListIncomingReferences(ctx context.Context, siteID, targetEntryID string) ([]domain.EntryReferenceRow, error)
	ListOutgoingReferences(ctx context.Context, siteID, sourceEntryID string) ([]domain.EntryReferenceRow, error)
	ListVersions(ctx context.Context, siteID, entryID string, limit int) ([]domain.EntryVersion, error)
	GetVersion(ctx context.Context, siteID, entryID string, version int) (*domain.EntryVersion, error)
	DeletePermanent(ctx context.Context, siteID, entryID string) error
	DeletePermanentAtomic(ctx context.Context, siteID, entryID string, expectedVersion int, checkStrongRefs bool, outbox *domain.OutboxEvent) error
	DeletePermanentAtomicWithStatuses(ctx context.Context, siteID, entryID string, expectedVersion int, expectedStatuses []string, checkStrongRefs bool, outbox *domain.OutboxEvent) error
	ListPublishedSitemap(ctx context.Context, siteID string) ([]domain.SitemapItem, error)
	ListRedirects(ctx context.Context, siteID string) ([]domain.Redirect, error)
	UpsertRedirect(ctx context.Context, red *domain.Redirect) error
	DeleteRedirect(ctx context.Context, siteID, id string) error
	ListDueScheduled(ctx context.Context, now time.Time, limit int) ([]domain.Entry, error)
	ListDueScheduledAfter(ctx context.Context, now time.Time, afterTS *time.Time, afterID string, limit int) ([]domain.Entry, error)
	ListDueUnpublish(ctx context.Context, now time.Time, limit int) ([]domain.Entry, error)
	ListDueUnpublishAfter(ctx context.Context, now time.Time, afterTS *time.Time, afterID string, limit int) ([]domain.Entry, error)
	ListSchemaRecordsAfter(ctx context.Context, siteID, postTypeID, afterID string, limit int) ([]SchemaEntryRecord, error)
	ReplaceEntriesFieldIndexBatch(ctx context.Context, siteID, postTypeID string, expectedSchemaVersion, expectedSiteSchemaVersion int, expectedVersions map[string]int, rows []domain.EntryFieldIndexRow) error
	ReplaceEntriesUniqueValuesBatch(ctx context.Context, siteID, postTypeID string, expectedSchemaVersion int, expectedVersions map[string]int, rows []domain.EntryUniqueValueRow) error
}

// OperationStore manages idempotent HTTP mutation operations.
type OperationStore interface {
	Claim(ctx context.Context, op *domain.Operation) (*domain.Operation, bool, error)
	Complete(ctx context.Context, siteID, idempotencyKey, status string, responseStatus int, responseBody json.RawMessage) error
	CompleteWithTTL(ctx context.Context, siteID, idempotencyKey, status string, statusCode int, responseBody json.RawMessage, expiresAt time.Time) error
	CompleteWithTTLByID(ctx context.Context, siteID, idempotencyKey, claimID, status string, statusCode int, responseBody json.RawMessage, expiresAt time.Time) error
	CompleteWithDurationByID(ctx context.Context, siteID, idempotencyKey, claimID, status string, statusCode int, responseBody json.RawMessage, now time.Time, ttl time.Duration) error
	Delete(ctx context.Context, siteID, idempotencyKey string) error
	DeleteByID(ctx context.Context, siteID, idempotencyKey, claimID string) error
	RenewLeaseByID(ctx context.Context, siteID, idempotencyKey, claimID string, ttl time.Duration) (bool, error)
	RenewLeaseByIDAt(ctx context.Context, siteID, idempotencyKey, claimID string, now time.Time, ttl time.Duration) (bool, error)
	GetByKey(ctx context.Context, siteID, idempotencyKey string) (*domain.Operation, error)
	GetActiveByKey(ctx context.Context, siteID, idempotencyKey string, now time.Time) (*domain.Operation, error)
	GetByAnyActorKey(ctx context.Context, siteID, rawKey string) (*domain.Operation, error)
	GetActiveByAnyActorKey(ctx context.Context, siteID, rawKey string, now time.Time) (*domain.Operation, error)
	DeleteExpired(ctx context.Context, before time.Time) (int64, error)
	PruneExpiredOperationsBatch(ctx context.Context, before time.Time, limit int) (int64, error)
}

// PreviewTokenStore manages single-entry signed draft preview tokens.
type PreviewTokenStore interface {
	Create(ctx context.Context, tok *domain.PreviewToken) error
	GetByHash(ctx context.Context, tokenHash string) (*domain.PreviewToken, error)
	RevokeByEntry(ctx context.Context, siteID, entryID string, revokedAt time.Time) (int64, error)
	DeleteExpired(ctx context.Context, before time.Time) (int64, error)
	PruneExpiredBatch(ctx context.Context, before time.Time, limit int) (int64, error)
}

// MediaCursor is the opaque keyset cursor for MediaStore.List (ordered by created_at DESC, id DESC).
type MediaCursor struct {
	CreatedAt string `json:"ts"`
	ID        string `json:"id"`
}

// EncodeMediaCursor serializes a MediaCursor to URL-safe base64.
func EncodeMediaCursor(c MediaCursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeMediaCursor parses and validates a base64 MediaCursor.
func DecodeMediaCursor(raw string) (*MediaCursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid cursor encoding: %v", ErrInvalidCursor, err)
	}
	var c MediaCursor
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%w: invalid cursor payload: %v", ErrInvalidCursor, err)
	}
	if c.ID == "" || c.CreatedAt == "" {
		return nil, fmt.Errorf("%w: cursor missing required fields", ErrInvalidCursor)
	}
	norm, err := normalizeCursorTimestamp(c.CreatedAt)
	if err != nil {
		return nil, err
	}
	c.CreatedAt = norm
	return &c, nil
}

// MediaListQuery configures keyset-paginated media queries.
type MediaListQuery struct {
	SiteID string
	Kind   string
	Status string
	Query  string
	Limit  int
	Cursor *MediaCursor
}

// MediaListResult holds one keyset-paginated page of media assets.
type MediaListResult struct {
	Assets     []domain.MediaAsset
	NextCursor string
	HasMore    bool
}

var (
	// ErrMediaProcessing indicates an operation was rejected because the media asset is actively processing.
	ErrMediaProcessing = fmt.Errorf("%w: media asset is currently processing", ErrConflict)
	// ErrMediaReferenced indicates a media asset cannot be deleted while referenced by entries.
	ErrMediaReferenced = fmt.Errorf("%w: media asset is referenced by entries", ErrConflict)
	// ErrInvalidMediaState indicates a media asset state transition or operation is invalid for its current status.
	ErrInvalidMediaState = fmt.Errorf("%w: invalid media state", ErrConflict)
)

// MediaPromoteParams carries strictly binary/delivery fields written during processing -> ready.
// Editorial metadata (default_alt, default_caption, default_title, credit, focal_point) is never overwritten.
type MediaPromoteParams struct {
	SHA256     string
	Kind       string
	MIMEType   string
	Extension  string
	ByteSize   int64
	Width      int
	Height     int
	DurationMs int64
	StorageKey string
	URL        string
	UpdatedAt  time.Time
}

// MediaMetadataPatch specifies column-scoped editorial metadata updates applied atomically on ready assets.
type MediaMetadataPatch struct {
	SetDefaultAlt     bool
	DefaultAlt        string
	SetDefaultCaption bool
	DefaultCaption    string
	SetDefaultTitle   bool
	DefaultTitle      string
	SetCredit         bool
	Credit            string
	SetFocalPoint     bool
	FocalPoint        *domain.FocalPoint
	UpdatedAt         time.Time
}

// MediaDeletedKeys captures the exact authoritative keys committed in DB at the instant of atomic deletion.
type MediaDeletedKeys struct {
	StorageKey    string
	QuarantineKey string
	Filename      string
	Status        domain.MediaStatus
}

// MediaStore manages media_assets persistence and entry_media_refs lookups.
type MediaStore interface {
	Create(ctx context.Context, asset *domain.MediaAsset) error
	GetByID(ctx context.Context, siteID, id string) (*domain.MediaAsset, error)
	GetByIDs(ctx context.Context, siteID string, ids []string) ([]domain.MediaAsset, error)
	GetBySHA256(ctx context.Context, siteID, sha256 string) (*domain.MediaAsset, error)
	List(ctx context.Context, query MediaListQuery) (MediaListResult, error)
	Update(ctx context.Context, asset *domain.MediaAsset) error
	UpdateMetadata(ctx context.Context, siteID, id, defaultAlt, defaultCaption, defaultTitle, credit string, focalPoint *domain.FocalPoint, updatedAt time.Time) (*domain.MediaAsset, error)
	UpdateIfStatus(ctx context.Context, asset *domain.MediaAsset, expectedStatus domain.MediaStatus) (bool, error)
	Delete(ctx context.Context, siteID, id string) error
	DeleteIfUnreferenced(ctx context.Context, siteID, mediaID string) error
	DeletePendingIfUnreferenced(ctx context.Context, siteID, id string) (bool, error)
	ListReferencingEntries(ctx context.Context, siteID, mediaAssetID string) ([]domain.EntryMediaRefRow, error)
	ListMediaRefsByEntry(ctx context.Context, siteID, entryID string) ([]domain.EntryMediaRefRow, error)
	ListExpiredEphemeral(ctx context.Context, now time.Time, limit int) ([]domain.MediaAsset, error)
	ListStalePendingUploads(ctx context.Context, olderThan time.Time, limit int) ([]domain.MediaAsset, error)

	// Explicit atomic media pipeline state machine transitions.
	MarkUploadedIfPending(ctx context.Context, siteID, id string, updatedAt time.Time) (bool, error)
	ClaimProcessing(ctx context.Context, siteID, id, quarantineKey string, now time.Time) (*domain.MediaAsset, error)
	PromoteToReady(ctx context.Context, siteID, id string, params MediaPromoteParams) (*domain.MediaAsset, error)
	MarkFailedFromProcessing(ctx context.Context, siteID, id string, updatedAt time.Time) (bool, error)
	PromoteEphemeralToPermanent(ctx context.Context, siteID, id string, updatedAt time.Time) (*domain.MediaAsset, error)
	UpdateMetadataAtomic(ctx context.Context, siteID, id string, patch MediaMetadataPatch) (*domain.MediaAsset, error)
	DeleteAtomicReturningKeys(ctx context.Context, siteID, id string, allowedStatuses []domain.MediaStatus, requireUnreferenced bool) (*MediaDeletedKeys, error)
	DeleteExpiredEphemeralReturningKeys(ctx context.Context, siteID, id string, now time.Time) (*MediaDeletedKeys, error)
	TotalSizeBytes(ctx context.Context) (int64, error)
	DeleteStaleUploadReturningKeys(ctx context.Context, siteID, id string, pendingCutoff, processingCutoff time.Time) (*MediaDeletedKeys, error)
	ListStaleUploads(ctx context.Context, pendingOlderThan, processingOlderThan time.Time, limit int) ([]domain.MediaAsset, error)
}

// APIKeyStore manages scoped programmatic API key persistence.
type APIKeyStore interface {
	Create(ctx context.Context, key *domain.APIKey) error
	GetByID(ctx context.Context, siteID, id string) (*domain.APIKey, error)
	GetByPrefix(ctx context.Context, keyPrefix string) (*domain.APIKey, error)
	ListBySite(ctx context.Context, siteID string) ([]domain.APIKey, error)
	Revoke(ctx context.Context, siteID, id string, revokedAt time.Time) error
	RevokeAtomic(ctx context.Context, siteID, id string, revokedAt time.Time) (bool, error)
	TouchLastUsed(ctx context.Context, id string, usedAt time.Time) error
	RotateSecretHash(ctx context.Context, id, expectedOldHash, newHash string) (bool, error)
}

// UserAccessUpdateParams specifies an atomic partial update to a user's RBAC access and status.
// Any omitted field (Role == "", Status == "", SetAllowedPostTypes == false) preserves the live
// value locked inside the transaction so concurrent role, scope, and status edits never clobber
// each other. When RequireNonOwner is true, the transaction rejects with ErrForbidden if the
// locked target user is currently an owner or is being promoted to owner. When ActorUserID and
// ValidateActor are set, the actor row is re-read and locked inside the same transaction so
// concurrent actor demotion, disabling, or scope restriction cannot be bypassed.
type UserAccessUpdateParams struct {
	UserID              string
	ActorUserID         string
	ValidateActor       func(actor *domain.User, targetExistingRole, targetNextRole string) error
	Role                string
	AllowedPostTypes    []string
	SetAllowedPostTypes bool
	Status              string
	MaxUsers            int
	RequireNonOwner     bool
	Now                 time.Time
}

// UserStore manages human users, invitations, rotating sessions, TOTP MFA, and WebAuthn credentials.
type UserStore interface {
	Create(ctx context.Context, user *domain.User) error
	CreateWithinSeatLimit(ctx context.Context, user *domain.User, maxUsers int, now time.Time) error
	CreateInitialOwner(ctx context.Context, orgID string, user *domain.User) error
	GetByID(ctx context.Context, id string) (*domain.User, error)
	GetByEmail(ctx context.Context, orgID, email string) (*domain.User, error)
	GetByOIDCSubject(ctx context.Context, orgID, subject string) (*domain.User, error)
	ListByOrg(ctx context.Context, orgID string) ([]domain.User, error)
	CountByOrg(ctx context.Context, orgID string) (int64, error)
	CountActiveByRole(ctx context.Context, orgID, role string) (int64, error)
	Update(ctx context.Context, user *domain.User) error
	UpdateProfile(ctx context.Context, user *domain.User) error
	DismissPasswordChangePrompt(ctx context.Context, userID string, updatedAt time.Time) error
	UpdatePasswordAtomic(ctx context.Context, userID, expectedPasswordHash, newPasswordHash, keepSessionID string, now time.Time) error
	UpdateRoleAtomic(ctx context.Context, user *domain.User, ensureAtLeastOneOwner bool) error
	UpdateRoleAndStatusAtomic(ctx context.Context, userID, role string, allowedPostTypes []string, status string, now time.Time) error
	UpdateRoleAndStatusAtomicWithinSeatLimit(ctx context.Context, userID, role string, allowedPostTypes []string, status string, maxUsers int, now time.Time) error
	UpdateUserAccessAtomic(ctx context.Context, params UserAccessUpdateParams) error
	LinkOIDCSubjectAtomic(ctx context.Context, userID, oidcSubject string, updatedAt time.Time) error

	CreateInvitation(ctx context.Context, inv *domain.UserInvitation) error
	CreateInvitationSupersedingPending(ctx context.Context, inv *domain.UserInvitation, now time.Time) error
	CreateInvitationSupersedingPendingWithinSeatLimit(ctx context.Context, inv *domain.UserInvitation, maxUsers int, now time.Time) error
	RevokeInvitation(ctx context.Context, orgID, id string, revokedAt time.Time) error
	GetInvitationByTokenHash(ctx context.Context, tokenHash string) (*domain.UserInvitation, error)
	ListInvitationsByOrg(ctx context.Context, orgID string) ([]domain.UserInvitation, error)
	MarkInvitationAccepted(ctx context.Context, id string, acceptedAt time.Time) error
	AcceptInvitationAtomic(ctx context.Context, invID string, now time.Time, user *domain.User) error
	AcceptInvitationAtomicWithinSeatLimit(ctx context.Context, invID string, maxUsers int, now time.Time, user *domain.User) error
	PruneExpiredInvitations(ctx context.Context, before time.Time, limit int) (int64, error)

	CreateSession(ctx context.Context, sess *domain.UserSession) error
	GetSessionByID(ctx context.Context, id string) (*domain.UserSession, error)
	GetSessionByRefreshHash(ctx context.Context, refreshTokenHash string) (*domain.UserSession, error)
	RotateSession(ctx context.Context, oldSessionID string, rotatedAt time.Time, newSession *domain.UserSession) error
	UpdateSessionMFAVerified(ctx context.Context, sessionID string, verifiedAt time.Time) error
	RevokeSession(ctx context.Context, sessionID string, revokedAt time.Time) error
	RevokeSessionFamily(ctx context.Context, familyID string, revokedAt time.Time) error
	RevokeSessionsByFamilyPrefix(ctx context.Context, familyPrefix string, revokedAt time.Time) (int64, error)
	RevokeAllUserSessions(ctx context.Context, userID string, revokedAt time.Time) error
	RevokeOtherUserSessions(ctx context.Context, userID, keepSessionID string, revokedAt time.Time) error
	DeleteExpiredSessions(ctx context.Context, before time.Time) (int64, error)
	PruneExpiredSessionsBatch(ctx context.Context, before time.Time, limit int) (int64, error)

	UpsertMFA(ctx context.Context, mfa *domain.UserMFA) error
	BeginTOTPEnrollmentAtomic(ctx context.Context, userID, pendingSecretEnc string, pendingExpiresAt, now time.Time) error
	ConfirmTOTPEnrollmentAtomic(ctx context.Context, userID, expectedPendingEnc string, matchedStep int64, recoveryCodeHashes []string, now time.Time) error
	GetMFA(ctx context.Context, userID string) (*domain.UserMFA, error)
	ListAllMFA(ctx context.Context) ([]domain.UserMFA, error)
	RotateTOTPSecretEncrypted(ctx context.Context, userID, expectedOldEnc, newEnc string, now time.Time) (bool, error)
	RotatePendingTOTPSecretEncrypted(ctx context.Context, userID, expectedOldEnc, newEnc string, now time.Time) (bool, error)
	AdvanceTOTPStep(ctx context.Context, userID string, newStep int64, updatedAt time.Time) error
	ConsumeRecoveryCodeAtomic(ctx context.Context, userID string, expectedUpdatedAt time.Time, remainingHashes []string, updatedAt time.Time) error

	CreateWebAuthnCredential(ctx context.Context, cred *domain.WebAuthnCredential) error
	GetWebAuthnCredentialByCredentialID(ctx context.Context, credentialID string) (*domain.WebAuthnCredential, error)
	ListWebAuthnCredentials(ctx context.Context, userID string) ([]domain.WebAuthnCredential, error)
	UpdateWebAuthnSignCount(ctx context.Context, id string, signCount uint32, lastUsedAt time.Time) error
	UpdateWebAuthnSignCountAtomic(ctx context.Context, credID string, prevSignCount, newSignCount uint32, usedAt time.Time) error
	DeleteWebAuthnCredential(ctx context.Context, userID, id string) error
	DeleteWebAuthnCredentialAtomic(ctx context.Context, userID, id string, requireMFA bool) error

	CreatePasswordResetToken(ctx context.Context, tok *domain.PasswordResetToken) error
	ConsumePasswordResetTokenAndUpdatePasswordAtomic(ctx context.Context, tokenHash, newPasswordHash string, now time.Time) (*domain.User, error)
	PruneExpiredPasswordResetTokens(ctx context.Context, before time.Time, limit int) (int64, error)
	ForceResetPasswordAtomic(ctx context.Context, userID, newPasswordHash string, recommendChange, clearMFA bool, now time.Time) (*domain.User, error)
	ClearUserMFAAtomic(ctx context.Context, userID string, now time.Time) error
}

// AuditCursor is the opaque keyset cursor for AuditLogStore.List (ordered by created_at DESC, id DESC).
type AuditCursor struct {
	CreatedAt string `json:"ts"`
	ID        string `json:"id"`
}

// EncodeAuditCursor serializes an AuditCursor to URL-safe base64.
func EncodeAuditCursor(c AuditCursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeAuditCursor parses and validates a base64 AuditCursor.
func DecodeAuditCursor(raw string) (*AuditCursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid cursor encoding: %v", ErrInvalidCursor, err)
	}
	var c AuditCursor
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%w: invalid cursor payload: %v", ErrInvalidCursor, err)
	}
	if c.ID == "" || c.CreatedAt == "" {
		return nil, fmt.Errorf("%w: cursor missing required fields", ErrInvalidCursor)
	}
	norm, err := normalizeCursorTimestamp(c.CreatedAt)
	if err != nil {
		return nil, err
	}
	c.CreatedAt = norm
	return &c, nil
}

// AuditLogListQuery configures keyset-paginated audit log queries.
type AuditLogListQuery struct {
	OrganizationID string
	SiteID         string
	Action         string
	ActorID        string
	ResourceType   string
	ResourceID     string
	Limit          int
	Cursor         *AuditCursor
}

// AuditLogListResult holds one page of immutable audit logs.
type AuditLogListResult struct {
	Logs       []domain.AuditLog
	NextCursor string
	HasMore    bool
}

// AuditLogStore manages append-only immutable audit_logs persistence.
type AuditLogStore interface {
	Create(ctx context.Context, log *domain.AuditLog) error
	List(ctx context.Context, query AuditLogListQuery) (AuditLogListResult, error)
	PruneOlderThanBatch(ctx context.Context, before time.Time, limit int) (int64, error)
}

// WebhookDeliveryCursor is the opaque keyset cursor for WebhookStore.ListDeliveries (created_at DESC, id DESC).
type WebhookDeliveryCursor struct {
	CreatedAt string `json:"ts"`
	ID        string `json:"id"`
}

// EncodeWebhookDeliveryCursor serializes a WebhookDeliveryCursor to URL-safe base64.
func EncodeWebhookDeliveryCursor(c WebhookDeliveryCursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeWebhookDeliveryCursor parses and validates a base64 WebhookDeliveryCursor.
func DecodeWebhookDeliveryCursor(raw string) (*WebhookDeliveryCursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid cursor encoding: %v", ErrInvalidCursor, err)
	}
	var c WebhookDeliveryCursor
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%w: invalid cursor payload: %v", ErrInvalidCursor, err)
	}
	if c.ID == "" || c.CreatedAt == "" {
		return nil, fmt.Errorf("%w: cursor missing required fields", ErrInvalidCursor)
	}
	norm, err := normalizeCursorTimestamp(c.CreatedAt)
	if err != nil {
		return nil, err
	}
	c.CreatedAt = norm
	return &c, nil
}

// WebhookDeliveryListQuery configures keyset-paginated webhook delivery queries.
type WebhookDeliveryListQuery struct {
	WebhookID string
	Status    string
	Limit     int
	Cursor    *WebhookDeliveryCursor
}

// WebhookDeliveryListResult holds one keyset-paginated page of webhook deliveries.
type WebhookDeliveryListResult struct {
	Deliveries []domain.WebhookDelivery
	NextCursor string
	HasMore    bool
}

// Webhook-specific sentinel errors wrapping canonical store sentinels.
var (
	// ErrWebhookNotFound indicates the parent webhook subscription does not exist for the site.
	ErrWebhookNotFound = fmt.Errorf("%w: webhook", ErrNotFound)
	// ErrWebhookDisabled indicates an operation (such as delivery replay) was rejected because the webhook is disabled.
	ErrWebhookDisabled = fmt.Errorf("%w: webhook disabled", ErrConflict)
)

// WebhookStore manages outbound webhook subscriptions and delivery logs/DLQ.
type WebhookStore interface {
	Create(ctx context.Context, wh *domain.Webhook) error
	GetByID(ctx context.Context, siteID, id string) (*domain.Webhook, error)
	GetByIDAnySite(ctx context.Context, id string) (*domain.Webhook, error)
	ListBySite(ctx context.Context, siteID string) ([]domain.Webhook, error)
	ListAll(ctx context.Context) ([]domain.Webhook, error)
	RotateSecretEncrypted(ctx context.Context, id, expectedOldEnc, newEnc string, now time.Time) (bool, error)
	RotateHeadersEncrypted(ctx context.Context, id, expectedOldEnc, newEnc string, now time.Time) (bool, error)
	Update(ctx context.Context, wh *domain.Webhook) error
	UpdateWithVersion(ctx context.Context, wh *domain.Webhook, expectedVersion int64) error
	Delete(ctx context.Context, siteID, id string) error

	CreateDelivery(ctx context.Context, d *domain.WebhookDelivery) error
	CreateDeliveryIfNew(ctx context.Context, d *domain.WebhookDelivery) (bool, error)
	GetDeliveryByID(ctx context.Context, webhookID, deliveryID string) (*domain.WebhookDelivery, error)
	ListDeliveries(ctx context.Context, query WebhookDeliveryListQuery) (WebhookDeliveryListResult, error)
	ListDueDeliveries(ctx context.Context, now time.Time, limit int) ([]domain.WebhookDelivery, error)
	ClaimDueDeliveries(ctx context.Context, now time.Time, leaseTTL time.Duration, limit int) ([]domain.WebhookDelivery, error)
	UpdateDelivery(ctx context.Context, d *domain.WebhookDelivery) error
	UpdateDeliveryIfMatch(ctx context.Context, d *domain.WebhookDelivery, expectedStatus string, expectedAttempts int) (bool, error)
	CompleteDeliveryWithLease(ctx context.Context, d *domain.WebhookDelivery, leaseToken string) (bool, error)
	ReleaseDeliveryLease(ctx context.Context, id, leaseToken, fallbackStatus string, nextAttemptAt, now time.Time) (bool, error)
	ReplayDeliveryAtomic(ctx context.Context, siteID, webhookID, deliveryID string, now time.Time) (*domain.WebhookDelivery, error)
	PruneDeliveries(ctx context.Context, olderThan time.Time, limit int) (int64, error)
}

// OutboxStore manages durable transactional outbox events.
type OutboxStore interface {
	Create(ctx context.Context, ev *domain.OutboxEvent) error
	ListDue(ctx context.Context, now time.Time, limit int) ([]domain.OutboxEvent, error)
	ClaimDue(ctx context.Context, holderID string, now time.Time, leaseTTL time.Duration, limit int) ([]domain.OutboxEvent, error)
	MarkProcessed(ctx context.Context, id string, processedAt time.Time) error
	MarkProcessedWithLease(ctx context.Context, id, leaseToken string, processedAt time.Time) (bool, error)
	MarkFailed(ctx context.Context, id string, attempts int, nextAttemptAt time.Time, lastError string, terminal bool) error
	MarkFailedWithLease(ctx context.Context, id, leaseToken string, attempts int, nextAttemptAt time.Time, lastError string, terminal bool, now time.Time) (bool, error)
	ReleaseLease(ctx context.Context, id, leaseToken, fallbackStatus string, nextAttemptAt time.Time) (bool, error)
	PruneCompleted(ctx context.Context, olderThan time.Time, limit int) (int64, error)
}

// LeaseStore coordinates distributed worker mutual-exclusion leases across worker replicas.
type LeaseStore interface {
	Acquire(ctx context.Context, leaseName, holderID string, now time.Time, ttl time.Duration) (bool, error)
	Renew(ctx context.Context, leaseName, holderID string, now time.Time, ttl time.Duration) (bool, error)
	Release(ctx context.Context, leaseName, holderID string) error
}

// FormSubmissionCursor is an opaque keyset pagination cursor ordered by (created_at DESC, id DESC).
type FormSubmissionCursor struct {
	CreatedAt string `json:"c"`
	ID        string `json:"i"`
}

// EncodeFormSubmissionCursor encodes a FormSubmissionCursor into URL-safe base64.
func EncodeFormSubmissionCursor(createdAt time.Time, id string) string {
	raw, _ := json.Marshal(FormSubmissionCursor{
		CreatedAt: createdAt.UTC().Format(canonicalCursorTimeFormat),
		ID:        id,
	})
	return base64.RawURLEncoding.EncodeToString(raw)
}

// DecodeFormSubmissionCursor decodes and validates a FormSubmissionCursor token.
func DecodeFormSubmissionCursor(token string) (*FormSubmissionCursor, error) {
	if token == "" {
		return nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid form submission cursor encoding", ErrInvalidCursor)
	}
	var c FormSubmissionCursor
	if err := json.Unmarshal(raw, &c); err != nil || c.CreatedAt == "" || c.ID == "" {
		return nil, fmt.Errorf("%w: malformed form submission cursor", ErrInvalidCursor)
	}
	norm, err := normalizeCursorTimestamp(c.CreatedAt)
	if err != nil {
		return nil, err
	}
	c.CreatedAt = norm
	return &c, nil
}

// FormSubmissionListQuery configures keyset-paginated form submission queries.
type FormSubmissionListQuery struct {
	SiteID  string
	FormID  string
	Status  string
	Starred *bool
	Query   string
	From    *time.Time
	To      *time.Time
	Limit   int
	Cursor  *FormSubmissionCursor
}

// FormSubmissionListResult holds one keyset-paginated page of form submissions.
type FormSubmissionListResult struct {
	Submissions []domain.FormSubmission
	NextCursor  string
	HasMore     bool
}

// FormBulkOp identifies an atomic bulk inbox mutation over a slice of submission IDs.
type FormBulkOp string

const (
	FormBulkOpMarkNew  FormBulkOp = "mark_new"
	FormBulkOpMarkRead FormBulkOp = "mark_read"
	FormBulkOpMarkSpam FormBulkOp = "mark_spam"
	FormBulkOpArchive  FormBulkOp = "archive"
	FormBulkOpStar     FormBulkOp = "star"
	FormBulkOpUnstar   FormBulkOp = "unstar"
	FormBulkOpDelete   FormBulkOp = "delete"
)

// FormStore manages headless Form definitions and stored submissions.
type FormStore interface {
	CreateForm(ctx context.Context, form *domain.Form) error
	GetFormByID(ctx context.Context, siteID, id string) (*domain.Form, error)
	GetFormBySlug(ctx context.Context, siteID, slug string) (*domain.Form, error)
	ListFormsBySite(ctx context.Context, siteID string) ([]domain.Form, error)
	ListAllForms(ctx context.Context) ([]domain.Form, error)
	RotateCaptchaSecretEncrypted(ctx context.Context, id, expectedOldEnc, newEnc string, now time.Time) (bool, error)
	UpdateFormWithVersion(ctx context.Context, form *domain.Form, expectedVersion int64) error
	DeleteForm(ctx context.Context, siteID, id string) error

	CreateSubmission(ctx context.Context, sub *domain.FormSubmission, outbox *domain.OutboxEvent, maxSubmissions int64) error
	FindRecentDuplicateSubmission(ctx context.Context, formID, dedupeHash string, since time.Time) (*domain.FormSubmission, error)
	FindSubmissionByIdempotencyKey(ctx context.Context, formID, idempotencyKey string) (*domain.FormSubmission, error)
	CountNonSpamSubmissions(ctx context.Context, formID string) (int64, error)
	GetSubmissionByID(ctx context.Context, siteID, formID, id string) (*domain.FormSubmission, error)
	ListSubmissions(ctx context.Context, query FormSubmissionListQuery) (FormSubmissionListResult, error)
	UpdateSubmission(ctx context.Context, sub *domain.FormSubmission) error
	DeleteSubmission(ctx context.Context, siteID, formID, id string) error
	BulkUpdateSubmissions(ctx context.Context, siteID, formID string, ids []string, op FormBulkOp, now time.Time) (int64, error)
	GetFormStats(ctx context.Context, siteID, formID string) (domain.FormSubmissionCounts, *time.Time, error)
	ListDiscoveredKeys(ctx context.Context, siteID, formID string, sampleLimit int) ([]string, error)
	ListAllDiscoveredKeys(ctx context.Context, query FormSubmissionListQuery) ([]string, error)
}
