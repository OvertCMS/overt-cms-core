package domain

import (
	"encoding/json"
	"time"
)

// Pure 5-state entry lifecycle constants.
const (
	EntryStatusDraft     = "draft"
	EntryStatusScheduled = "scheduled"
	EntryStatusPublished = "published"
	EntryStatusArchived  = "archived"
	EntryStatusTrashed   = "trashed"
)

// IsValidEntryStatus reports whether s is one of the 5 canonical entry statuses.
func IsValidEntryStatus(s string) bool {
	switch s {
	case EntryStatusDraft, EntryStatusScheduled, EntryStatusPublished, EntryStatusArchived, EntryStatusTrashed:
		return true
	default:
		return false
	}
}

// Operation idempotency lifecycle constants.
const (
	OperationStatusInProgress = "in_progress"
	OperationStatusCompleted  = "completed"
	OperationStatusFailed     = "failed"
)

// IsValidOperationStatus reports whether s is one of the 3 canonical operation statuses.
func IsValidOperationStatus(s string) bool {
	switch s {
	case OperationStatusInProgress, OperationStatusCompleted, OperationStatusFailed:
		return true
	default:
		return false
	}
}

// Entry represents a content entry with dual draft/published snapshots and optimistic locking metadata.
type Entry struct {
	ID                   string         `json:"id"`
	SiteID               string         `json:"siteId"`
	PostTypeID           string         `json:"postTypeId"`
	PostTypeSlug         string         `json:"postTypeSlug"`
	Locale               string         `json:"locale"`
	TranslationGroupID   string         `json:"translationGroupId,omitempty"`
	Status               string         `json:"status"`
	Slug                 string         `json:"slug"`
	LastPublishedSlug    string         `json:"lastPublishedSlug,omitempty"`
	DraftSlug            string         `json:"draftSlug,omitempty"`
	PublicURL            string         `json:"publicUrl"`
	Version              int            `json:"version"`
	ETag                 string         `json:"etag"`
	SchemaVersionAtWrite int            `json:"schemaVersionAtWrite"`
	DraftData            map[string]any `json:"draftData"`
	PublishedData        map[string]any `json:"publishedData,omitempty"`
	DisplayLabel         string         `json:"displayLabel"`
	LabelKey             string         `json:"labelKey"`
	SearchKey            string         `json:"searchKey"`
	PublishedAt          *time.Time     `json:"publishedAt,omitempty"`
	PublishedUpdatedAt   *time.Time     `json:"publishedUpdatedAt,omitempty"`
	ScheduledAt          *time.Time     `json:"scheduledAt,omitempty"`
	UnpublishAt          *time.Time     `json:"unpublishAt,omitempty"`
	CreatedAt            time.Time      `json:"createdAt"`
	UpdatedAt            time.Time      `json:"updatedAt"`
	TrashedAt            *time.Time     `json:"trashedAt,omitempty"`
	CreatedBy            Actor          `json:"createdBy"`
	UpdatedBy            Actor          `json:"updatedBy"`
}

// Normalize ensures non-nil DraftData.
func (e *Entry) Normalize() {
	if e.DraftData == nil {
		e.DraftData = map[string]any{}
	}
}

// EntryVersion records an immutable historical snapshot of an Entry version.
type EntryVersion struct {
	ID             string         `json:"id"`
	EntryID        string         `json:"entryId"`
	SiteID         string         `json:"siteId"`
	Version        int            `json:"version"`
	Status         string         `json:"status"`
	DataSnapshot   map[string]any `json:"dataSnapshot"`
	DiffSummary    string         `json:"diffSummary,omitempty"`
	CommitMessage  string         `json:"commitMessage,omitempty"`
	Actor          Actor          `json:"actor"`
	IdempotencyKey string         `json:"idempotencyKey,omitempty"`
	CreatedAt      time.Time      `json:"createdAt"`
}

// SystemFieldBlocks is the reserved entry_field_index field key storing distinct
// embedded <cms-block type="..."> component slugs extracted from rich_html fields.
const SystemFieldBlocks = "_blocks"

// EntryFieldIndexRow stores one typed, indexed value for a filterable/sortable field on an Entry.
type EntryFieldIndexRow struct {
	SiteID     string
	PostTypeID string
	EntryID    string
	FieldKey   string
	ValueText  *string
	ValueNum   *float64
	ValueBool  *bool
	ValueTime  *time.Time
}

// EntryUniqueValueRow stores one unique-constrained field value for atomic DB-level uniqueness enforcement.
type EntryUniqueValueRow struct {
	SiteID     string
	PostTypeID string
	Locale     string
	FieldKey   string
	ValueKey   string
	EntryID    string
}

// Snapshot constants for dual draft/published reference tracking.
const (
	SnapshotDraft     = "draft"
	SnapshotPublished = "published"
)

// EntryReferenceRow stores one normalized outgoing reference edge between entries.
type EntryReferenceRow struct {
	SiteID             string `json:"siteId"`
	SourceEntryID      string `json:"sourceEntryId"`
	SourcePostTypeSlug string `json:"sourcePostTypeSlug"`
	FieldKey           string `json:"fieldKey"`
	TargetEntryID      string `json:"targetEntryId"`
	TargetPostTypeSlug string `json:"targetPostTypeSlug"`
	Integrity          string `json:"integrity"`
	Snapshot           string `json:"snapshot,omitempty"`
}

// Redirect represents an automatic 301 redirect created when a published entry's slug changes.
type Redirect struct {
	ID         string    `json:"id"`
	SiteID     string    `json:"siteId"`
	FromPath   string    `json:"fromPath"`
	ToPath     string    `json:"toPath"`
	EntryID    string    `json:"entryId,omitempty"`
	StatusCode int       `json:"statusCode"`
	CreatedAt  time.Time `json:"createdAt"`
}

// Operation records an idempotent HTTP mutation receipt keyed by (site_id, idempotency_key).
type Operation struct {
	ID             string          `json:"id"`
	SiteID         string          `json:"siteId"`
	IdempotencyKey string          `json:"idempotencyKey"`
	ActorID        string          `json:"actorId,omitempty"`
	ActorScope     string          `json:"-"`
	Method         string          `json:"method"`
	Path           string          `json:"path"`
	RequestHash    string          `json:"requestHash"`
	Status         string          `json:"status"`
	ResponseStatus int             `json:"responseStatus"`
	ResponseBody   json.RawMessage `json:"responseBody,omitempty"`
	CreatedAt      time.Time       `json:"createdAt"`
	ExpiresAt      time.Time       `json:"expiresAt"`
}

// PreviewToken is a single-entry, time-limited signed draft preview credential.
type PreviewToken struct {
	ID        string     `json:"id"`
	SiteID    string     `json:"siteId"`
	EntryID   string     `json:"entryId"`
	TokenHash string     `json:"-"`
	ExpiresAt time.Time  `json:"expiresAt"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
	CreatedBy Actor      `json:"createdBy"`
	CreatedAt time.Time  `json:"createdAt"`
}

// SitemapItem is a lightweight published entry record returned by /delivery/v1/sitemap.json.
type SitemapItem struct {
	URL       string    `json:"url"`
	PostType  string    `json:"postType"`
	Slug      string    `json:"slug"`
	UpdatedAt time.Time `json:"updatedAt"`
}
