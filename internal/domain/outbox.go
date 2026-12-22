package domain

import (
	"encoding/json"
	"time"
)

// Outbox event lifecycle statuses.
const (
	OutboxStatusPending    = "pending"
	OutboxStatusProcessing = "processing"
	OutboxStatusProcessed  = "processed"
	OutboxStatusFailed     = "failed"
	OutboxStatusDeadLetter = "dead_letter"
)

// IsValidOutboxStatus reports whether status is a valid outbox event lifecycle status.
func IsValidOutboxStatus(status string) bool {
	switch status {
	case OutboxStatusPending, OutboxStatusProcessing, OutboxStatusProcessed, OutboxStatusFailed, OutboxStatusDeadLetter:
		return true
	default:
		return false
	}
}

// CanTransitionOutboxStatus enforces the canonical outbox event state machine:
//   - pending -> processing
//   - processing -> processed | failed | dead_letter | pending (lease release) | processing (expired reclaim)
//   - failed -> processing
//   - processed, dead_letter -> terminal (no transitions)
func CanTransitionOutboxStatus(from, to string) bool {
	switch from {
	case OutboxStatusPending:
		return to == OutboxStatusProcessing
	case OutboxStatusProcessing:
		return to == OutboxStatusProcessed ||
			to == OutboxStatusFailed ||
			to == OutboxStatusDeadLetter ||
			to == OutboxStatusPending ||
			to == OutboxStatusProcessing
	case OutboxStatusFailed:
		return to == OutboxStatusProcessing
	case OutboxStatusProcessed, OutboxStatusDeadLetter:
		return false
	default:
		return false
	}
}

// Webhook delivery lifecycle statuses.
const (
	WebhookDeliveryStatusPending    = "pending"
	WebhookDeliveryStatusInFlight   = "in_flight"
	WebhookDeliveryStatusDelivered  = "delivered"
	WebhookDeliveryStatusFailed     = "failed"
	WebhookDeliveryStatusDeadLetter = "dead_letter"
)

// IsValidWebhookDeliveryStatus reports whether status is a valid webhook delivery lifecycle status.
func IsValidWebhookDeliveryStatus(status string) bool {
	switch status {
	case WebhookDeliveryStatusPending, WebhookDeliveryStatusInFlight, WebhookDeliveryStatusDelivered, WebhookDeliveryStatusFailed, WebhookDeliveryStatusDeadLetter:
		return true
	default:
		return false
	}
}

// CanTransitionWebhookDeliveryStatus enforces the canonical webhook delivery state machine:
//   - pending -> in_flight
//   - in_flight -> delivered | failed | dead_letter | pending (lease release) | in_flight (expired reclaim)
//   - failed -> in_flight | pending (manual replay)
//   - dead_letter -> pending (manual replay)
//   - delivered -> terminal (no transitions)
func CanTransitionWebhookDeliveryStatus(from, to string) bool {
	switch from {
	case WebhookDeliveryStatusPending:
		return to == WebhookDeliveryStatusInFlight
	case WebhookDeliveryStatusInFlight:
		return to == WebhookDeliveryStatusDelivered ||
			to == WebhookDeliveryStatusFailed ||
			to == WebhookDeliveryStatusDeadLetter ||
			to == WebhookDeliveryStatusPending ||
			to == WebhookDeliveryStatusInFlight
	case WebhookDeliveryStatusFailed:
		return to == WebhookDeliveryStatusInFlight || to == WebhookDeliveryStatusPending
	case WebhookDeliveryStatusDeadLetter:
		return to == WebhookDeliveryStatusPending
	case WebhookDeliveryStatusDelivered:
		return false
	default:
		return false
	}
}

// Canonical CMS domain event types emitted into the transactional outbox.
const (
	EventEntryCreated          = "entry.created"
	EventEntryUpdated          = "entry.updated"
	EventEntryPublished        = "entry.published"
	EventEntryUnpublished      = "entry.unpublished"
	EventEntryScheduled        = "entry.scheduled"
	EventEntryArchived         = "entry.archived"
	EventEntryTrashed          = "entry.trashed"
	EventEntryPurged           = "entry.purged"
	EventSchemaUpdated         = "schema.updated"
	EventSiteUpdated           = "site.updated"
	EventSiteVisibilityUpdated = "site.visibility.updated"
	EventRedirectUpdated       = "redirect.updated"
	EventRedirectDeleted       = "redirect.deleted"
	EventMediaCreated          = "media.created"
	EventMediaDeleted          = "media.deleted"
	EventFormCreated           = "form.created"
	EventFormUpdated           = "form.updated"
	EventFormDeleted           = "form.deleted"
	EventFormSubmitted         = "form.submitted"
)

// DefaultWebhookMaxAttempts is the maximum number of delivery attempts before transitioning to dead_letter.
const DefaultWebhookMaxAttempts = 5

var validWebhookEvents = map[string]bool{
	"*":                        true,
	EventEntryCreated:          true,
	EventEntryUpdated:          true,
	EventEntryPublished:        true,
	EventEntryUnpublished:      true,
	EventEntryScheduled:        true,
	EventEntryArchived:         true,
	EventEntryTrashed:          true,
	EventEntryPurged:           true,
	EventSchemaUpdated:         true,
	EventSiteUpdated:           true,
	EventSiteVisibilityUpdated: true,
	EventRedirectUpdated:       true,
	EventRedirectDeleted:       true,
	EventMediaCreated:          true,
	EventMediaDeleted:          true,
	EventFormCreated:           true,
	EventFormUpdated:           true,
	EventFormDeleted:           true,
	EventFormSubmitted:         true,
}

// IsValidWebhookEvent reports whether ev is a supported webhook event selector.
func IsValidWebhookEvent(ev string) bool {
	return validWebhookEvents[ev]
}

// Webhook represents a site-scoped outbound HMAC-signed webhook subscription.
// SecretEncrypted and HeadersEncrypted are NEVER serialized to JSON responses.
type Webhook struct {
	ID               string    `json:"id"`
	SiteID           string    `json:"siteId"`
	Name             string    `json:"name"`
	URL              string    `json:"url"`
	SecretEncrypted  string    `json:"-"`
	HeadersEncrypted string    `json:"-"`
	HeaderKeys       []string  `json:"headerKeys,omitempty"`
	PayloadTemplate  string    `json:"payloadTemplate,omitempty"`
	Events           []string  `json:"events"`
	Enabled          bool      `json:"enabled"`
	Version          int64     `json:"version"`
	CreatedBy        string    `json:"createdBy,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

// Normalize ensures non-nil slices and valid defaults on Webhook.
func (w *Webhook) Normalize() {
	if w.Events == nil {
		w.Events = []string{}
	}
	if w.HeaderKeys == nil {
		w.HeaderKeys = []string{}
	}
	if w.Version <= 0 {
		w.Version = 1
	}
}

// MatchesEvent reports whether this enabled webhook is subscribed to eventType.
func (w Webhook) MatchesEvent(eventType string) bool {
	if !w.Enabled {
		return false
	}
	for _, ev := range w.Events {
		if ev == "*" || ev == eventType {
			return true
		}
	}
	return false
}

// OutboxEvent is a durable transactional outbox record driving cache invalidation,
// CDN Surrogate-Key purges, and webhook fan-out.
type OutboxEvent struct {
	ID             string          `json:"id"`
	SiteID         string          `json:"siteId"`
	EventType      string          `json:"eventType"`
	ResourceType   string          `json:"resourceType"`
	ResourceID     string          `json:"resourceId"`
	Payload        json.RawMessage `json:"payload"`
	SurrogateKeys  []string        `json:"surrogateKeys"`
	Status         string          `json:"status"`
	Attempts       int             `json:"attempts"`
	NextAttemptAt  time.Time       `json:"nextAttemptAt"`
	LastError      string          `json:"lastError,omitempty"`
	CreatedAt      time.Time       `json:"createdAt"`
	ProcessedAt    *time.Time      `json:"processedAt,omitempty"`
	LeaseHolder    string          `json:"leaseHolder,omitempty"`
	LeaseToken     string          `json:"-"`
	LeaseExpiresAt *time.Time      `json:"leaseExpiresAt,omitempty"`
}

// Normalize ensures non-nil JSON payload and slices on OutboxEvent.
func (o *OutboxEvent) Normalize() {
	if len(o.Payload) == 0 {
		o.Payload = json.RawMessage("{}")
	}
	if o.SurrogateKeys == nil {
		o.SurrogateKeys = []string{}
	}
	if o.Status == "" {
		o.Status = OutboxStatusPending
	}
}

// WebhookDelivery tracks an individual outbound HTTP delivery attempt and its retry/DLQ state.
type WebhookDelivery struct {
	ID             string          `json:"id"`
	WebhookID      string          `json:"webhookId"`
	OutboxEventID  string          `json:"outboxEventId"`
	EventType      string          `json:"eventType"`
	RequestURL     string          `json:"requestUrl"`
	Payload        json.RawMessage `json:"payload"`
	Status         string          `json:"status"`
	HTTPStatus     int             `json:"httpStatus,omitempty"`
	Attempts       int             `json:"attempts"`
	MaxAttempts    int             `json:"maxAttempts"`
	NextAttemptAt  time.Time       `json:"nextAttemptAt"`
	LastError      string          `json:"lastError,omitempty"`
	DeliveredAt    *time.Time      `json:"deliveredAt,omitempty"`
	CreatedAt      time.Time       `json:"createdAt"`
	LeaseToken     string          `json:"-"`
	LeaseExpiresAt *time.Time      `json:"leaseExpiresAt,omitempty"`
	UpdatedAt      time.Time       `json:"updatedAt,omitempty"`
}

// Normalize ensures non-nil defaults on WebhookDelivery.
func (d *WebhookDelivery) Normalize() {
	if len(d.Payload) == 0 {
		d.Payload = json.RawMessage("{}")
	}
	if d.Status == "" {
		d.Status = WebhookDeliveryStatusPending
	}
	if d.MaxAttempts <= 0 {
		d.MaxAttempts = DefaultWebhookMaxAttempts
	}
	if d.UpdatedAt.IsZero() && !d.CreatedAt.IsZero() {
		d.UpdatedAt = d.CreatedAt
	}
}

// WorkerLease represents a distributed mutual-exclusion lease held by an async worker instance.
type WorkerLease struct {
	LeaseName string    `json:"leaseName"`
	HolderID  string    `json:"holderId"`
	ExpiresAt time.Time `json:"expiresAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}
