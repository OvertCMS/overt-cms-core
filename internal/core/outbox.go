package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/textproto"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

// --- Webhook Admin DTOs ---

// CreateWebhookInput configures a new site-scoped outbound webhook subscription.
type CreateWebhookInput struct {
	Name            string            `json:"name"`
	URL             string            `json:"url"`
	Events          []string          `json:"events"`
	Headers         map[string]string `json:"headers,omitempty"`
	PayloadTemplate string            `json:"payloadTemplate,omitempty"`
	Enabled         *bool             `json:"enabled,omitempty"`
}

// CreateWebhookResult returns the persisted webhook alongside the one-time plaintext signing secret.
type CreateWebhookResult struct {
	Webhook       *domain.Webhook `json:"webhook"`
	SigningSecret string          `json:"signingSecret"`
}

// UpdateWebhookInput defines partial PATCH updates for a webhook subscription.
type UpdateWebhookInput struct {
	Name            *string            `json:"name,omitempty"`
	URL             *string            `json:"url,omitempty"`
	Events          *[]string          `json:"events,omitempty"`
	Headers         *map[string]string `json:"headers,omitempty"`
	PayloadTemplate *string            `json:"payloadTemplate,omitempty"`
	Enabled         *bool              `json:"enabled,omitempty"`
	RotateSecret    bool               `json:"rotateSecret,omitempty"`
}

// UpdateWebhookResult returns the updated webhook and an optional new signing secret if rotated.
type UpdateWebhookResult struct {
	Webhook       *domain.Webhook `json:"webhook"`
	SigningSecret string          `json:"signingSecret,omitempty"`
}

// ListWebhookDeliveriesResult holds a keyset-paginated page of webhook deliveries.
type ListWebhookDeliveriesResult struct {
	Deliveries []domain.WebhookDelivery `json:"deliveries"`
	NextCursor string                   `json:"nextCursor,omitempty"`
	HasMore    bool                     `json:"hasMore"`
}

// --- Transactional Outbox Helpers ---

func newOutboxEvent(siteID, eventType, resourceType, resourceID string, payload map[string]any, surrogateKeys []string, now time.Time) *domain.OutboxEvent {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC().Truncate(time.Microsecond)
	if payload == nil {
		payload = map[string]any{}
	}
	envelope := map[string]any{
		"event":        eventType,
		"siteId":       siteID,
		"resourceType": resourceType,
		"resourceId":   resourceID,
		"timestamp":    now.Format(time.RFC3339Nano),
		"data":         payload,
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		raw = []byte("{}")
	}

	dedupKeys := make([]string, 0, len(surrogateKeys))
	seen := make(map[string]struct{}, len(surrogateKeys))
	for _, k := range surrogateKeys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if _, dup := seen[k]; !dup {
			seen[k] = struct{}{}
			dedupKeys = append(dedupKeys, k)
		}
	}

	return &domain.OutboxEvent{
		ID:            domain.NewID(),
		SiteID:        siteID,
		EventType:     eventType,
		ResourceType:  resourceType,
		ResourceID:    resourceID,
		Payload:       raw,
		SurrogateKeys: dedupKeys,
		Status:        domain.OutboxStatusPending,
		Attempts:      0,
		NextAttemptAt: now,
		CreatedAt:     now,
	}
}

func (e *Engine) emitOutboxEvent(ctx context.Context, ev *domain.OutboxEvent) {
	if e == nil || e.store == nil || e.store.Outbox() == nil || ev == nil {
		return
	}
	if err := e.store.Outbox().Create(ctx, ev); err != nil && e.logger != nil {
		e.logger.Warn("outbox_emit_failed", "event_type", ev.EventType, "resource_id", ev.ResourceID, "error", err)
	}
}

func entrySurrogateKeys(siteSlug, postTypeSlug, entryID string, includeSitemap, includeRedirects bool) []string {
	// Draft-only mutations (neither sitemap/feed nor redirect changes) do not alter
	// public Delivery output; scope their surrogate key to the entry itself so draft saves
	// never purge the entire site or post-type delivery cache / CDN.
	if !includeSitemap && !includeRedirects {
		return []string{"entry:" + entryID}
	}
	keys := []string{"site:" + siteSlug, "type:" + postTypeSlug, "entry:" + entryID}
	if includeSitemap {
		keys = append(keys, "sitemap", "rss", "llms")
	}
	if includeRedirects {
		keys = append(keys, "redirects")
	}
	return keys
}

// --- Webhook Service Methods ---

func generateWebhookSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "whsec_" + hex.EncodeToString(buf), nil
}

func validateWebhookEvents(events []string) ([]string, *domain.ValidationIssue) {
	if len(events) == 0 {
		return nil, &domain.ValidationIssue{
			Field:      "events",
			Label:      "Events",
			Code:       "required",
			Message:    "at least one event subscription is required (or \"*\")",
			Constraint: map[string]any{"minItems": 1},
		}
	}
	cleaned := make([]string, 0, len(events))
	seen := make(map[string]struct{}, len(events))
	for _, ev := range events {
		trimmed := strings.TrimSpace(ev)
		if !domain.IsValidWebhookEvent(trimmed) {
			return nil, &domain.ValidationIssue{
				Field:   "events",
				Label:   "Events",
				Code:    "invalid_enum",
				Message: fmt.Sprintf("unsupported webhook event %q", trimmed),
			}
		}
		if _, dup := seen[trimmed]; !dup {
			seen[trimmed] = struct{}{}
			cleaned = append(cleaned, trimmed)
		}
	}
	return cleaned, nil
}

func validateWebhookURLSSRF(rawURL string, allowPrivate bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid webhook url: %v", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("scheme %q is not allowed (only http and https)", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return errors.New("webhook url host is empty")
	}
	if !allowPrivate {
		lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
		if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
			return errors.New("webhook target host is not allowed (localhost/private addresses blocked)")
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr.Zone() != "" || !media.IsPublicIP(addr.AsSlice()) {
				return errors.New("webhook target IP address is not publicly routable")
			}
		}
	}
	return nil
}

// CreateWebhook validates and creates an outbound webhook with an AES-256-GCM encrypted signing secret.
func (e *Engine) CreateWebhook(ctx context.Context, siteSlug string, actor domain.Actor, input CreateWebhookInput) (*CreateWebhookResult, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}

	var issues []domain.ValidationIssue
	name := strings.TrimSpace(input.Name)
	if name == "" {
		issues = append(issues, domain.ValidationIssue{
			Field: "name", Label: "Webhook Name", Code: "required", Message: "name is required",
		})
	} else if len(name) > 200 {
		issues = append(issues, domain.ValidationIssue{
			Field: "name", Label: "Webhook Name", Code: "max_length", Message: "name must be at most 200 characters",
		})
	}

	rawURL := strings.TrimSpace(input.URL)
	if rawURL == "" {
		issues = append(issues, domain.ValidationIssue{
			Field: "url", Label: "Webhook URL", Code: "required", Message: "url is required",
		})
	} else if err := config.ValidateBaseURL(rawURL); err != nil {
		issues = append(issues, domain.ValidationIssue{
			Field: "url", Label: "Webhook URL", Code: "invalid_url", Message: fmt.Sprintf("invalid webhook url: %v", err),
		})
	} else if err := validateWebhookURLSSRF(rawURL, e.cfg.WebhookAllowPrivateIPs); err != nil {
		issues = append(issues, domain.ValidationIssue{
			Field: "url", Label: "Webhook URL", Code: "webhook_ssrf_blocked", Message: err.Error(),
		})
	}

	events, evIssue := validateWebhookEvents(input.Events)
	if evIssue != nil {
		issues = append(issues, *evIssue)
	}
	cleanHeaders, headerKeys, hdrIssues := validateWebhookHeaders(input.Headers)
	if len(hdrIssues) > 0 {
		issues = append(issues, hdrIssues...)
	}
	payloadTemplate, tplIssue := ValidateWebhookPayloadTemplate(input.PayloadTemplate)
	if tplIssue != nil {
		issues = append(issues, *tplIssue)
	}

	if len(issues) > 0 {
		return nil, domain.ErrValidation("webhook validation failed", issues...)
	}

	plainSecret, err := generateWebhookSecret()
	if err != nil {
		return nil, domain.ErrInternal("failed to generate webhook secret", err)
	}
	encrypted, err := auth.EncryptSecret(plainSecret, e.secretKey)
	if err != nil {
		return nil, domain.ErrInternal("failed to encrypt webhook secret", err)
	}
	headersEncrypted, err := e.encryptWebhookHeaders(cleanHeaders)
	if err != nil {
		return nil, domain.ErrInternal("failed to encrypt webhook headers", err)
	}

	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	now := e.now()
	wh := &domain.Webhook{
		ID:               domain.NewID(),
		SiteID:           site.ID,
		Name:             name,
		URL:              rawURL,
		SecretEncrypted:  encrypted,
		HeadersEncrypted: headersEncrypted,
		HeaderKeys:       headerKeys,
		PayloadTemplate:  payloadTemplate,
		Events:           events,
		Enabled:          enabled,
		Version:          1,
		CreatedBy:        actor.ID,
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	if err := e.store.Webhooks().Create(ctx, wh); err != nil {
		return nil, domain.ErrInternal("failed to create webhook", err)
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "webhook.created",
		ResourceType:   "webhook",
		ResourceID:     wh.ID,
		DiffSummary:    map[string]any{"name": wh.Name, "url": wh.URL, "events": wh.Events},
	})

	return &CreateWebhookResult{
		Webhook:       wh,
		SigningSecret: plainSecret,
	}, nil
}

// GetWebhook returns one webhook by ID for a site (never returning its secret).
func (e *Engine) GetWebhook(ctx context.Context, siteSlug, webhookID string) (*domain.Webhook, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	wh, err := e.store.Webhooks().GetByID(ctx, site.ID, webhookID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("webhook_not_found", fmt.Sprintf("webhook %q not found", webhookID))
		}
		return nil, domain.ErrInternal("failed to load webhook", err)
	}
	return wh, nil
}

// ListWebhooks lists all webhooks configured for a site.
func (e *Engine) ListWebhooks(ctx context.Context, siteSlug string) ([]domain.Webhook, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	list, err := e.store.Webhooks().ListBySite(ctx, site.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list webhooks", err)
	}
	return list, nil
}

// UpdateWebhook applies partial updates (and optional signing secret rotation) to a webhook.
func (e *Engine) UpdateWebhook(ctx context.Context, siteSlug, webhookID string, actor domain.Actor, input UpdateWebhookInput) (*UpdateWebhookResult, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	wh, err := e.store.Webhooks().GetByID(ctx, site.ID, webhookID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("webhook_not_found", fmt.Sprintf("webhook %q not found", webhookID))
		}
		return nil, domain.ErrInternal("failed to load webhook", err)
	}

	var issues []domain.ValidationIssue
	if input.Name != nil {
		name := strings.TrimSpace(*input.Name)
		switch {
		case name == "":
			issues = append(issues, domain.ValidationIssue{
				Field: "name", Label: "Webhook Name", Code: "required", Message: "name must not be empty",
			})
		case len(name) > 200:
			issues = append(issues, domain.ValidationIssue{
				Field: "name", Label: "Webhook Name", Code: "max_length", Message: "name must be at most 200 characters",
			})
		default:
			wh.Name = name
		}
	}
	if input.URL != nil {
		rawURL := strings.TrimSpace(*input.URL)
		if err := config.ValidateBaseURL(rawURL); err != nil {
			issues = append(issues, domain.ValidationIssue{
				Field: "url", Label: "Webhook URL", Code: "invalid_url", Message: fmt.Sprintf("invalid webhook url: %v", err),
			})
		} else if err := validateWebhookURLSSRF(rawURL, e.cfg.WebhookAllowPrivateIPs); err != nil {
			issues = append(issues, domain.ValidationIssue{
				Field: "url", Label: "Webhook URL", Code: "webhook_ssrf_blocked", Message: err.Error(),
			})
		} else {
			wh.URL = rawURL
		}
	}
	if input.Events != nil {
		events, evIssue := validateWebhookEvents(*input.Events)
		if evIssue != nil {
			issues = append(issues, *evIssue)
		} else {
			wh.Events = events
		}
	}
	var (
		updateHeaders    bool
		cleanHeaders     map[string]string
		updateHeaderKeys []string
	)
	if input.Headers != nil {
		updateHeaders = true
		var hdrIssues []domain.ValidationIssue
		cleanHeaders, updateHeaderKeys, hdrIssues = validateWebhookHeaders(*input.Headers)
		if len(hdrIssues) > 0 {
			issues = append(issues, hdrIssues...)
		}
	}
	if input.PayloadTemplate != nil {
		tpl, tplIssue := ValidateWebhookPayloadTemplate(*input.PayloadTemplate)
		if tplIssue != nil {
			issues = append(issues, *tplIssue)
		} else {
			wh.PayloadTemplate = tpl
		}
	}
	if input.Enabled != nil {
		wh.Enabled = *input.Enabled
	}

	if len(issues) > 0 {
		return nil, domain.ErrValidation("webhook update validation failed", issues...)
	}

	if updateHeaders {
		encHeaders, err := e.encryptWebhookHeaders(cleanHeaders)
		if err != nil {
			return nil, domain.ErrInternal("failed to encrypt webhook headers", err)
		}
		wh.HeadersEncrypted = encHeaders
		wh.HeaderKeys = updateHeaderKeys
	}

	var newSecret string
	if input.RotateSecret {
		plain, err := generateWebhookSecret()
		if err != nil {
			return nil, domain.ErrInternal("failed to rotate webhook secret", err)
		}
		enc, err := auth.EncryptSecret(plain, e.secretKey)
		if err != nil {
			return nil, domain.ErrInternal("failed to encrypt rotated webhook secret", err)
		}
		wh.SecretEncrypted = enc
		newSecret = plain
	}

	expectedVersion := wh.Version
	if expectedVersion <= 0 {
		expectedVersion = 1
	}
	wh.UpdatedAt = e.now()
	if err := e.store.Webhooks().UpdateWithVersion(ctx, wh, expectedVersion); err != nil {
		if errors.Is(err, store.ErrVersionConflict) {
			return nil, domain.ErrConflict("webhook_conflict", fmt.Sprintf("webhook %q was modified concurrently", webhookID))
		}
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("webhook_not_found", fmt.Sprintf("webhook %q not found", webhookID))
		}
		return nil, domain.ErrInternal("failed to update webhook", err)
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "webhook.updated",
		ResourceType:   "webhook",
		ResourceID:     wh.ID,
		DiffSummary:    map[string]any{"name": wh.Name, "enabled": wh.Enabled, "rotatedSecret": input.RotateSecret},
	})

	return &UpdateWebhookResult{
		Webhook:       wh,
		SigningSecret: newSecret,
	}, nil
}

// DeleteWebhook deletes a webhook and cascades its delivery logs.
func (e *Engine) DeleteWebhook(ctx context.Context, siteSlug, webhookID string, actor domain.Actor) error {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return err
	}
	if err := e.store.Webhooks().Delete(ctx, site.ID, webhookID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("webhook_not_found", fmt.Sprintf("webhook %q not found", webhookID))
		}
		return domain.ErrInternal("failed to delete webhook", err)
	}
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "webhook.deleted",
		ResourceType:   "webhook",
		ResourceID:     webhookID,
	})
	return nil
}

// ListWebhookDeliveries returns keyset-paginated delivery history for a webhook.
func (e *Engine) ListWebhookDeliveries(ctx context.Context, siteSlug, webhookID, status string, limit int, cursorRaw string) (*ListWebhookDeliveriesResult, error) {
	if _, err := e.GetWebhook(ctx, siteSlug, webhookID); err != nil {
		return nil, err
	}
	var cursor *store.WebhookDeliveryCursor
	if strings.TrimSpace(cursorRaw) != "" {
		c, err := store.DecodeWebhookDeliveryCursor(strings.TrimSpace(cursorRaw))
		if err != nil {
			return nil, domain.ErrBadRequest("invalid_cursor", fmt.Sprintf("invalid cursor: %v", err))
		}
		cursor = c
	}
	res, err := e.store.Webhooks().ListDeliveries(ctx, store.WebhookDeliveryListQuery{
		WebhookID: webhookID,
		Status:    status,
		Limit:     limit,
		Cursor:    cursor,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalidCursor) {
			return nil, domain.ErrBadRequest("invalid_cursor", err.Error())
		}
		return nil, domain.ErrInternal("failed to list webhook deliveries", err)
	}
	return &ListWebhookDeliveriesResult{
		Deliveries: res.Deliveries,
		NextCursor: res.NextCursor,
		HasMore:    res.HasMore,
	}, nil
}

// ReplayWebhookDelivery atomically resets a failed or dead_letter delivery back to pending for immediate retry,
// verifying the parent webhook is enabled and syncing request_url to the webhook's current URL.
func (e *Engine) ReplayWebhookDelivery(ctx context.Context, siteSlug, webhookID, deliveryID string, actor domain.Actor) (*domain.WebhookDelivery, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	d, err := e.store.Webhooks().ReplayDeliveryAtomic(ctx, site.ID, webhookID, deliveryID, e.now())
	if err != nil {
		if errors.Is(err, store.ErrWebhookNotFound) {
			return nil, domain.ErrNotFound("webhook_not_found", fmt.Sprintf("webhook %q not found", webhookID))
		}
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("webhook_delivery_not_found", fmt.Sprintf("webhook delivery %q not found", deliveryID))
		}
		if errors.Is(err, store.ErrWebhookDisabled) {
			return nil, domain.ErrConflict("webhook_disabled", fmt.Sprintf("webhook %q is disabled and cannot replay deliveries", webhookID))
		}
		if errors.Is(err, store.ErrConflict) {
			return nil, domain.ErrConflict("invalid_delivery_status", "only failed or dead_letter deliveries can be replayed")
		}
		return nil, domain.ErrInternal("failed to replay webhook delivery", err)
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "webhook.delivery_replayed",
		ResourceType:   "webhook_delivery",
		ResourceID:     d.ID,
		DiffSummary:    map[string]any{"webhookId": webhookID},
	})
	return d, nil
}

// TestWebhook sends an immediate synchronous test delivery using the webhook's current URL,
// custom headers, signing secret, and optional payloadTemplate, persisting the attempt in
// webhook_deliveries so admins can verify third-party integrations (such as GitHub Actions)
// without mutating real content.
func (e *Engine) TestWebhook(ctx context.Context, siteSlug, webhookID string, actor domain.Actor) (*domain.WebhookDelivery, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	wh, err := e.store.Webhooks().GetByID(ctx, site.ID, webhookID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("webhook_not_found", fmt.Sprintf("webhook %q not found", webhookID))
		}
		return nil, domain.ErrInternal("failed to load webhook", err)
	}

	secret, err := e.DecryptWebhookSecretForWebhook(ctx, wh)
	if err != nil {
		return nil, domain.ErrInternal("failed to decrypt webhook secret", err)
	}
	customHeaders, err := e.DecryptWebhookHeadersForWebhook(ctx, wh)
	if err != nil {
		return nil, domain.ErrInternal("failed to decrypt webhook headers", err)
	}

	now := e.now().UTC()
	testEventID := domain.NewID()
	sampleEnvelope := newOutboxEvent(
		site.ID,
		"webhook.test",
		"webhook",
		wh.ID,
		map[string]any{
			"test":        true,
			"siteSlug":    site.Slug,
			"webhookId":   wh.ID,
			"webhookName": wh.Name,
			"postType":    "sample",
			"slug":        "webhook-test",
			"locale":      "en",
			"status":      "published",
			"publicUrl":   "/webhook-test",
		},
		nil,
		now,
	)
	renderedPayload := RenderWebhookPayload(wh.PayloadTemplate, sampleEnvelope.Payload)

	delivery := &domain.WebhookDelivery{
		ID:            domain.NewID(),
		WebhookID:     wh.ID,
		OutboxEventID: testEventID,
		EventType:     "webhook.test",
		RequestURL:    wh.URL,
		Payload:       renderedPayload,
		Status:        domain.WebhookDeliveryStatusPending,
		Attempts:      1,
		MaxAttempts:   1,
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	client := BuildWebhookHTTPClient(e.cfg.WebhookAllowPrivateIPs, 2)
	defer client.CloseIdleConnections()

	statusCode, sendErr := DeliverWebhookHTTP(ctx, client, e.cfg.WebhookAllowPrivateIPs, delivery, secret, customHeaders, now)
	completedAt := e.now().UTC()
	delivery.HTTPStatus = statusCode
	delivery.UpdatedAt = completedAt
	if sendErr == nil {
		delivery.Status = domain.WebhookDeliveryStatusDelivered
		delivery.LastError = ""
		delivery.DeliveredAt = &completedAt
	} else {
		delivery.Status = domain.WebhookDeliveryStatusFailed
		delivery.LastError = sendErr.Error()
	}

	if err := e.store.Webhooks().CreateDelivery(ctx, delivery); err != nil {
		return nil, domain.ErrInternal("failed to record test webhook delivery", err)
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "webhook.tested",
		ResourceType:   "webhook",
		ResourceID:     wh.ID,
		DiffSummary: map[string]any{
			"deliveryId": delivery.ID,
			"status":     delivery.Status,
			"httpStatus": delivery.HTTPStatus,
		},
	})
	return delivery, nil
}

// DecryptWebhookSecret decrypts an encrypted webhook signing secret for the async worker plane,
// transparently falling back to PreviousSecretKey during zero-downtime key rotation.
func (e *Engine) DecryptWebhookSecret(encrypted string) (string, error) {
	return e.decryptSecret(encrypted)
}

// DecryptWebhookSecretForWebhook decrypts wh.SecretEncrypted using the primary SecretKey or,
// during rotation, PreviousSecretKey. When decrypted with PreviousSecretKey, it transparently
// re-encrypts and persists the secret under the current SecretKey (best-effort, version-checked).
func (e *Engine) DecryptWebhookSecretForWebhook(ctx context.Context, wh *domain.Webhook) (string, error) {
	if wh == nil {
		return "", errors.New("webhook is nil")
	}
	plain, err := auth.DecryptSecret(wh.SecretEncrypted, e.secretKey)
	if err == nil {
		return plain, nil
	}
	if len(e.previousSecretKey) > 0 {
		if prevPlain, prevErr := auth.DecryptSecret(wh.SecretEncrypted, e.previousSecretKey); prevErr == nil {
			if reencrypted, encErr := auth.EncryptSecret(prevPlain, e.secretKey); encErr == nil && e.store != nil && e.store.Webhooks() != nil {
				// Clone wh so concurrent worker goroutines sharing a cached *domain.Webhook never race.
				updated := *wh
				expectedVersion := updated.Version
				if expectedVersion <= 0 {
					expectedVersion = 1
				}
				updated.SecretEncrypted = reencrypted
				updated.UpdatedAt = e.now()
				saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
				_ = e.store.Webhooks().UpdateWithVersion(saveCtx, &updated, expectedVersion)
				cancel()
			}
			return prevPlain, nil
		}
	}
	return "", err
}

// DecryptWebhookHeadersForWebhook decrypts wh.HeadersEncrypted into custom HTTP headers for
// outbound webhook delivery, falling back to PreviousSecretKey during zero-downtime key rotation.
func (e *Engine) DecryptWebhookHeadersForWebhook(ctx context.Context, wh *domain.Webhook) (map[string]string, error) {
	if wh == nil || strings.TrimSpace(wh.HeadersEncrypted) == "" {
		return nil, nil
	}
	plain, usedPrev, err := e.decryptSecretWithFallback(wh.HeadersEncrypted)
	if err != nil {
		return nil, err
	}
	var headers map[string]string
	if err := json.Unmarshal([]byte(plain), &headers); err != nil {
		return nil, fmt.Errorf("unmarshal webhook headers: %w", err)
	}
	if usedPrev && e.store != nil && e.store.Webhooks() != nil {
		if reencrypted, encErr := auth.EncryptSecret(plain, e.secretKey); encErr == nil {
			saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			_, _ = e.store.Webhooks().RotateHeadersEncrypted(saveCtx, wh.ID, wh.HeadersEncrypted, reencrypted, e.now())
			cancel()
		}
	}
	return headers, nil
}

const (
	maxWebhookCustomHeaders = 20
	maxWebhookHeaderNameLen = 128
	maxWebhookHeaderValLen  = 4096
)

var reservedWebhookHeaders = map[string]bool{
	"host":              true,
	"content-length":    true,
	"transfer-encoding": true,
	"connection":        true,
	"keep-alive":        true,
	"upgrade":           true,
	"te":                true,
	"trailer":           true,
	"proxy-connection":  true,
}

func isValidHTTPHeaderToken(s string) bool {
	if s == "" || len(s) > maxWebhookHeaderNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && strings.IndexByte("!#$%&'*+-.^_`|~", c) < 0 {
			return false
		}
	}
	return true
}

func validateWebhookHeaders(raw map[string]string) (map[string]string, []string, []domain.ValidationIssue) {
	if len(raw) == 0 {
		return nil, []string{}, nil
	}
	if len(raw) > maxWebhookCustomHeaders {
		return nil, nil, []domain.ValidationIssue{{
			Field:   "headers",
			Label:   "Custom Headers",
			Code:    "max_items",
			Message: fmt.Sprintf("at most %d custom headers are allowed per webhook", maxWebhookCustomHeaders),
		}}
	}
	// Iterate in deterministic key order so validation issues are deterministic.
	rawKeys := make([]string, 0, len(raw))
	for k := range raw {
		rawKeys = append(rawKeys, k)
	}
	sort.Strings(rawKeys)

	clean := make(map[string]string, len(raw))
	seenLower := make(map[string]string, len(raw))
	var issues []domain.ValidationIssue
	for _, origKey := range rawKeys {
		k := strings.TrimSpace(origKey)
		v := strings.TrimSpace(raw[origKey])
		if !isValidHTTPHeaderToken(k) {
			issues = append(issues, domain.ValidationIssue{
				Field:   "headers",
				Label:   "Custom Headers",
				Code:    "invalid_header_name",
				Message: fmt.Sprintf("header name %q must be a valid HTTP token (1-%d characters)", k, maxWebhookHeaderNameLen),
			})
			continue
		}
		lower := strings.ToLower(k)
		if reservedWebhookHeaders[lower] || strings.HasPrefix(lower, "x-overtcms-") {
			issues = append(issues, domain.ValidationIssue{
				Field:   "headers." + k,
				Label:   "Custom Headers",
				Code:    "reserved_header",
				Message: fmt.Sprintf("header %q is reserved by OvertCMS and cannot be overridden", k),
			})
			continue
		}
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if prev, dup := seenLower[lower]; dup {
			issues = append(issues, domain.ValidationIssue{
				Field:   "headers." + k,
				Label:   "Custom Headers",
				Code:    "duplicate_header",
				Message: fmt.Sprintf("duplicate header %q (conflicts with %q)", k, prev),
			})
			continue
		}
		if v == "" {
			issues = append(issues, domain.ValidationIssue{
				Field:   "headers." + k,
				Label:   "Custom Headers",
				Code:    "required",
				Message: fmt.Sprintf("header %q must have a non-empty value", k),
			})
			continue
		}
		if len(v) > maxWebhookHeaderValLen {
			issues = append(issues, domain.ValidationIssue{
				Field:   "headers." + k,
				Label:   "Custom Headers",
				Code:    "max_length",
				Message: fmt.Sprintf("header %q value must be at most %d characters", k, maxWebhookHeaderValLen),
			})
			continue
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			issues = append(issues, domain.ValidationIssue{
				Field:   "headers." + k,
				Label:   "Custom Headers",
				Code:    "invalid_header_value",
				Message: fmt.Sprintf("header %q value must not contain CR, LF, or NUL characters", k),
			})
			continue
		}
		seenLower[lower] = k
		clean[canon] = v
	}
	if len(issues) > 0 {
		return nil, nil, issues
	}
	keys := make([]string, 0, len(clean))
	for k := range clean {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return clean, keys, nil
}

func (e *Engine) encryptWebhookHeaders(headers map[string]string) (string, error) {
	if len(headers) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(headers)
	if err != nil {
		return "", err
	}
	return auth.EncryptSecret(string(raw), e.secretKey)
}

// --- Distributed-Lease Scheduler Execution ---

const (
	schedulerPageSize = 100
	maxSchedulerPages = 20
)

// RunScheduledPublications publishes due scheduled entries (scheduled_at <= now) and
// unpublishes due published entries (unpublish_at <= now) atomically through the Core Engine,
// keyset-paginating past failures to guarantee non-starvation across sites.
func (e *Engine) RunScheduledPublications(ctx context.Context, now time.Time) (publishedCount int, unpublishedCount int, err error) {
	if now.IsZero() {
		now = e.now()
	}
	schedulerActor := domain.Actor{
		Kind: domain.ActorKindSystem,
		ID:   "scheduler",
		Name: "OvertCMS Scheduler",
	}

	// 1. Auto-publish due scheduled entries (paginated with keyset cursor).
	var (
		schedAfterTS *time.Time
		schedAfterID string
	)
	for page := 0; page < maxSchedulerPages; page++ {
		if ctx.Err() != nil {
			break
		}
		dueScheduled, listErr := e.store.Entries().ListDueScheduledAfter(ctx, now, schedAfterTS, schedAfterID, schedulerPageSize)
		if listErr != nil {
			return publishedCount, unpublishedCount, fmt.Errorf("list due scheduled entries: %w", listErr)
		}
		if len(dueScheduled) == 0 {
			break
		}
		cache := newSchedulerLookupCache(e.store)
		for _, entry := range dueScheduled {
			if ctx.Err() != nil {
				break
			}
			wasPublished, pubErr := e.publishDueScheduledEntry(ctx, entry, schedulerActor, now, cache)
			if errors.Is(pubErr, store.ErrSchemaVersionConflict) {
				cache.evictPostType(entry.SiteID, entry.PostTypeSlug)
				wasPublished, pubErr = e.publishDueScheduledEntry(ctx, entry, schedulerActor, now, cache)
			}
			if pubErr != nil {
				if e.logger != nil {
					e.logger.Warn("scheduler_publish_failed", "entry_id", entry.ID, "error", pubErr)
				}
				continue
			}
			if wasPublished {
				publishedCount++
			} else {
				unpublishedCount++
			}
		}
		last := dueScheduled[len(dueScheduled)-1]
		if last.ScheduledAt != nil {
			ts := last.ScheduledAt.UTC()
			schedAfterTS = &ts
		}
		schedAfterID = last.ID
		if len(dueScheduled) < schedulerPageSize {
			break
		}
	}

	// 2. Auto-unpublish due published entries with unpublish_at <= now (paginated with keyset cursor).
	unpubDone, unpubErr := e.RunScheduledUnpublications(ctx, now)
	unpublishedCount += unpubDone
	if unpubErr != nil {
		return publishedCount, unpublishedCount, unpubErr
	}

	return publishedCount, unpublishedCount, nil
}

// schedulerLookupCache caches site, post-type, and component lookups within a single
// scheduler page so processing N due entries for the same site avoids 3N metadata queries.
type schedulerLookupCache struct {
	st         store.Store
	sites      map[string]*domain.Site
	postTypes  map[string]*schema.PostType
	components map[string]map[string]schema.Component
}

func newSchedulerLookupCache(st store.Store) *schedulerLookupCache {
	return &schedulerLookupCache{
		st:         st,
		sites:      make(map[string]*domain.Site),
		postTypes:  make(map[string]*schema.PostType),
		components: make(map[string]map[string]schema.Component),
	}
}

func (c *schedulerLookupCache) resolve(ctx context.Context, siteID, postTypeSlug string) (*domain.Site, *schema.PostType, map[string]schema.Component, error) {
	site, ok := c.sites[siteID]
	if !ok {
		loaded, err := c.st.Sites().GetByID(ctx, siteID)
		if err != nil {
			return nil, nil, nil, err
		}
		site = loaded
		c.sites[siteID] = site
	}

	ptKey := site.ID + "\x00" + postTypeSlug
	pt, ok := c.postTypes[ptKey]
	if !ok {
		loaded, err := c.st.PostTypes().GetBySlug(ctx, site.ID, postTypeSlug)
		if err != nil {
			return nil, nil, nil, err
		}
		pt = loaded
		c.postTypes[ptKey] = pt
		// Whenever a post type is loaded fresh, drop cached components for this site so
		// entries are never validated against stale component schemas alongside a fresh post type.
		delete(c.components, site.ID)
	}

	compMap, ok := c.components[site.ID]
	if !ok {
		comps, err := c.st.Components().ListBySite(ctx, site.ID)
		if err != nil {
			return nil, nil, nil, err
		}
		compMap = componentSliceToMap(comps)
		c.components[site.ID] = compMap
	}
	return site, pt, compMap, nil
}

func (c *schedulerLookupCache) evictPostType(siteID, postTypeSlug string) {
	delete(c.postTypes, siteID+"\x00"+postTypeSlug)
	delete(c.components, siteID)
}

// RunScheduledUnpublications auto-unpublishes due published entries (unpublish_at <= now)
// across all organizations using keyset pagination so failing entries cannot starve later entries or sites.
func (e *Engine) RunScheduledUnpublications(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = e.now()
	}
	schedulerActor := domain.Actor{
		Kind: domain.ActorKindSystem,
		ID:   "scheduler",
		Name: "OvertCMS Scheduler",
	}

	unpublishedCount := 0
	var (
		unpubAfterTS *time.Time
		unpubAfterID string
	)
	for page := 0; page < maxSchedulerPages; page++ {
		select {
		case <-ctx.Done():
			return unpublishedCount, nil
		default:
		}
		dueUnpublish, err := e.store.Entries().ListDueUnpublishAfter(ctx, now, unpubAfterTS, unpubAfterID, schedulerPageSize)
		if err != nil {
			return unpublishedCount, fmt.Errorf("list due unpublish entries: %w", err)
		}
		if len(dueUnpublish) == 0 {
			break
		}
		cache := newSchedulerLookupCache(e.store)
		for _, entry := range dueUnpublish {
			select {
			case <-ctx.Done():
				return unpublishedCount, nil
			default:
			}
			uErr := e.unpublishDuePublishedEntry(ctx, entry, schedulerActor, now, cache)
			if errors.Is(uErr, store.ErrSchemaVersionConflict) {
				cache.evictPostType(entry.SiteID, entry.PostTypeSlug)
				uErr = e.unpublishDuePublishedEntry(ctx, entry, schedulerActor, now, cache)
			}
			if uErr != nil {
				if e.logger != nil {
					e.logger.Warn("scheduler_unpublish_failed", "entry_id", entry.ID, "site_id", entry.SiteID, "error", uErr)
				}
				continue
			}
			unpublishedCount++
		}
		last := dueUnpublish[len(dueUnpublish)-1]
		if last.UnpublishAt != nil {
			ts := last.UnpublishAt.UTC()
			unpubAfterTS = &ts
		}
		unpubAfterID = last.ID
		if len(dueUnpublish) < schedulerPageSize {
			break
		}
	}
	return unpublishedCount, nil
}

// updateEntryWithSchedulerFallbacks executes UpdateAtomic for scheduler takedown/demotion paths,
// falling back cleanly if a broken draft has stale unique-field conflicts or dangling foreign-key references
// so expired live content is always taken down and broken scheduled entries never spin forever.
func (e *Engine) updateEntryWithSchedulerFallbacks(ctx context.Context, writeParams store.EntryWriteParams) error {
	for attempt := 0; attempt < 3; attempt++ {
		err := e.store.Entries().UpdateAtomic(ctx, writeParams)
		if err == nil {
			return nil
		}
		if errors.Is(err, store.ErrUniqueFieldConflict) && writeParams.ReplaceUniqueValues {
			// Preserve existing valid unique reservations rather than blocking takedown/demotion.
			writeParams.UniqueValues = nil
			writeParams.ReplaceUniqueValues = false
			continue
		}
		if errors.Is(err, store.ErrForeignKeyViolation) && (len(writeParams.References) > 0 || len(writeParams.MediaRefs) > 0) {
			// A broken draft referencing a deleted entry/asset must not prevent unpublishing expired live content.
			writeParams.References = nil
			writeParams.MediaRefs = nil
			continue
		}
		return err
	}
	return e.store.Entries().UpdateAtomic(ctx, writeParams)
}

// unpublishDuePublishedEntry performs a site-scoped scheduled unpublish directly by entry.SiteID
// (supporting all organizations, not just DefaultOrgSlug) and degrades gracefully on broken drafts.
func (e *Engine) unpublishDuePublishedEntry(ctx context.Context, entry domain.Entry, actor domain.Actor, now time.Time, cache *schedulerLookupCache) error {
	if cache == nil {
		cache = newSchedulerLookupCache(e.store)
	}
	site, pt, compMap, err := cache.resolve(ctx, entry.SiteID, entry.PostTypeSlug)
	if err != nil {
		return err
	}

	p := now.UTC().Truncate(time.Microsecond)
	prevVersion := entry.Version
	updated := entry
	if updated.LastPublishedSlug == "" && entry.Slug != "" {
		updated.LastPublishedSlug = entry.Slug
	}
	updated.Status = domain.EntryStatusDraft
	updated.PublishedData = nil
	updated.ScheduledAt = nil
	updated.UnpublishAt = nil
	updated.Version = prevVersion + 1
	updated.UpdatedAt = p
	updated.UpdatedBy = actor
	updated.ETag = ComputeEntryETagForEntry(&updated)

	refRows, mediaRefRows, _, err := e.extractDraftGraphRows(ctx, site.ID, *pt, compMap, updated.ID, updated.DraftData)
	if err != nil {
		if e.logger != nil {
			e.logger.Warn("scheduler_unpublish_draft_graph_fallback", "entry_id", entry.ID, "error", err)
		}
		refRows = nil
		mediaRefRows = nil
	}
	fieldIdx := buildFieldIndexRows(site.ID, pt.ID, updated.ID, *pt, compMap, updated.DraftData)
	uniqueVals := extractEntryUniqueValues(pt, site.ID, updated.ID, updated.Locale, updated.Status, updated.DraftData, updated.PublishedData)

	ver := &domain.EntryVersion{
		ID:            domain.NewID(),
		EntryID:       updated.ID,
		SiteID:        site.ID,
		Version:       updated.Version,
		Status:        updated.Status,
		DataSnapshot:  CloneDataMap(updated.DraftData),
		DiffSummary:   "unpublished",
		CommitMessage: "Auto-unpublished at scheduled unpublish_at",
		Actor:         actor,
		CreatedAt:     p,
	}

	surrogateKeys := entrySurrogateKeys(site.Slug, pt.Slug, updated.ID, true, false)
	outboxEv := newOutboxEvent(site.ID, domain.EventEntryUnpublished, "entry", updated.ID, map[string]any{
		"postType": pt.Slug,
		"slug":     updated.Slug,
		"locale":   updated.Locale,
		"status":   updated.Status,
		"version":  updated.Version,
	}, surrogateKeys, p)

	writeParams := store.EntryWriteParams{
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
		ExpectedStatuses:              []string{domain.EntryStatusPublished},
		RevokePreviewTokens:           true,
		RevokePreviewTokensAt:         p,
	}
	if err := e.updateEntryWithSchedulerFallbacks(ctx, writeParams); err != nil {
		return err
	}

	e.InvalidateDeliveryCache(ctx, surrogateKeys...)
	e.broadcastEntrySaved(ctx, site.ID, &updated, actor)
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "entry.unpublished",
		ResourceType:   "entry",
		ResourceID:     updated.ID,
		DiffSummary:    map[string]any{"postType": pt.Slug, "slug": updated.Slug, "status": updated.Status, "scheduledAutoUnpublish": true},
	})
	return nil
}

func isDeterministicClientAPIError(err error) (*domain.APIError, bool) {
	var apiErr *domain.APIError
	if errors.As(err, &apiErr) && apiErr != nil && apiErr.Status >= 400 && apiErr.Status < 500 {
		return apiErr, true
	}
	return nil, false
}

func (e *Engine) demoteFailedScheduledEntry(
	ctx context.Context,
	site *domain.Site,
	pt *schema.PostType,
	compMap map[string]schema.Component,
	entry domain.Entry,
	actor domain.Actor,
	now time.Time,
	reason string,
) {
	prevVersion := entry.Version
	updated := entry
	updated.Status = domain.EntryStatusDraft
	updated.ScheduledAt = nil
	updated.UnpublishAt = nil
	updated.Version = prevVersion + 1
	updated.UpdatedAt = now
	updated.UpdatedBy = actor
	updated.ETag = ComputeEntryETagForEntry(&updated)

	refRows, mediaRefRows, _, err := e.extractDraftGraphRows(ctx, site.ID, *pt, compMap, updated.ID, updated.DraftData)
	if err != nil {
		if e.logger != nil {
			e.logger.Warn("scheduler_demote_graph_fallback", "entry_id", entry.ID, "error", err)
		}
		refRows = nil
		mediaRefRows = nil
	}
	uniqueVals := extractEntryUniqueValues(pt, site.ID, updated.ID, updated.Locale, updated.Status, updated.DraftData, updated.PublishedData)
	ver := &domain.EntryVersion{
		ID:            domain.NewID(),
		EntryID:       updated.ID,
		SiteID:        site.ID,
		Version:       updated.Version,
		Status:        updated.Status,
		DataSnapshot:  CloneDataMap(updated.DraftData),
		DiffSummary:   "schedule_failed_to_draft",
		CommitMessage: "Scheduled publication failed: " + reason,
		Actor:         actor,
		CreatedAt:     now,
	}
	surrogateKeys := entrySurrogateKeys(site.Slug, pt.Slug, updated.ID, false, false)
	outboxEv := newOutboxEvent(site.ID, domain.EventEntryUpdated, "entry", updated.ID, map[string]any{
		"postType":       pt.Slug,
		"slug":           updated.Slug,
		"locale":         updated.Locale,
		"status":         updated.Status,
		"version":        updated.Version,
		"scheduleFailed": true,
	}, surrogateKeys, now)

	writeParams := store.EntryWriteParams{
		Entry:                         &updated,
		Version:                       ver,
		FieldIndex:                    buildFieldIndexRows(site.ID, pt.ID, updated.ID, *pt, compMap, updated.DraftData),
		References:                    refRows,
		MediaRefs:                     mediaRefRows,
		UniqueValues:                  uniqueVals,
		ReplaceUniqueValues:           true,
		Outbox:                        outboxEv,
		ExpectedVersion:               prevVersion,
		ExpectedPostTypeSchemaVersion: pt.SchemaVersion,
		ExpectedStatuses:              []string{domain.EntryStatusScheduled},
	}
	if err := e.updateEntryWithSchedulerFallbacks(ctx, writeParams); err != nil {
		if e.logger != nil {
			e.logger.Warn("scheduler_demote_failed", "entry_id", entry.ID, "error", err)
		}
		return
	}

	e.InvalidateDeliveryCache(ctx, surrogateKeys...)
	e.broadcastEntrySaved(ctx, site.ID, &updated, actor)
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "entry.schedule_failed",
		ResourceType:   "entry",
		ResourceID:     updated.ID,
		DiffSummary: map[string]any{
			"postType":        pt.Slug,
			"slug":            updated.Slug,
			"error":           reason,
			"demotedToStatus": updated.Status,
		},
	})
}

func (e *Engine) publishDueScheduledEntry(ctx context.Context, entry domain.Entry, actor domain.Actor, now time.Time, cache *schedulerLookupCache) (bool, error) {
	if cache == nil {
		cache = newSchedulerLookupCache(e.store)
	}
	site, pt, compMap, err := cache.resolve(ctx, entry.SiteID, entry.PostTypeSlug)
	if err != nil {
		return false, err
	}
	p := now.UTC().Truncate(time.Microsecond)

	// If the scheduled unpublish window has already passed before the scheduler ran,
	// transition directly to draft without ever publishing stale content.
	if entry.UnpublishAt != nil && !entry.UnpublishAt.After(p) {
		wasPublished := entry.PublishedData != nil
		prevVersion := entry.Version
		updated := entry
		updated.Status = domain.EntryStatusDraft
		updated.PublishedData = nil
		updated.ScheduledAt = nil
		updated.UnpublishAt = nil
		updated.Version = prevVersion + 1
		updated.UpdatedAt = p
		updated.UpdatedBy = actor
		updated.ETag = ComputeEntryETagForEntry(&updated)

		refRows, mediaRefRows, _, err := e.extractDraftGraphRows(ctx, site.ID, *pt, compMap, updated.ID, updated.DraftData)
		if err != nil {
			if e.logger != nil {
				e.logger.Warn("scheduler_expired_window_graph_fallback", "entry_id", entry.ID, "error", err)
			}
			refRows = nil
			mediaRefRows = nil
		}
		uniqueVals := extractEntryUniqueValues(pt, site.ID, updated.ID, updated.Locale, updated.Status, updated.DraftData, updated.PublishedData)
		ver := &domain.EntryVersion{
			ID:            domain.NewID(),
			EntryID:       updated.ID,
			SiteID:        site.ID,
			Version:       updated.Version,
			Status:        updated.Status,
			DataSnapshot:  CloneDataMap(updated.DraftData),
			DiffSummary:   "schedule_expired_to_draft",
			CommitMessage: "Skipped publish because unpublish_at already passed",
			Actor:         actor,
			CreatedAt:     p,
		}
		eventType := domain.EventEntryUpdated
		auditAction := "entry.schedule_expired"
		surrogateKeys := entrySurrogateKeys(site.Slug, pt.Slug, updated.ID, false, false)
		payload := map[string]any{
			"postType":        pt.Slug,
			"slug":            updated.Slug,
			"locale":          updated.Locale,
			"status":          updated.Status,
			"version":         updated.Version,
			"scheduleExpired": true,
		}
		if wasPublished {
			eventType = domain.EventEntryUnpublished
			auditAction = "entry.unpublished"
			surrogateKeys = entrySurrogateKeys(site.Slug, pt.Slug, updated.ID, true, false)
		}
		outboxEv := newOutboxEvent(site.ID, eventType, "entry", updated.ID, payload, surrogateKeys, p)

		writeParams := store.EntryWriteParams{
			Entry:                         &updated,
			Version:                       ver,
			FieldIndex:                    buildFieldIndexRows(site.ID, pt.ID, updated.ID, *pt, compMap, updated.DraftData),
			References:                    refRows,
			MediaRefs:                     mediaRefRows,
			UniqueValues:                  uniqueVals,
			ReplaceUniqueValues:           true,
			Outbox:                        outboxEv,
			ExpectedVersion:               prevVersion,
			ExpectedPostTypeSchemaVersion: pt.SchemaVersion,
			ExpectedStatuses:              []string{domain.EntryStatusScheduled},
			RevokePreviewTokens:           wasPublished,
			RevokePreviewTokensAt:         p,
		}
		if err := e.updateEntryWithSchedulerFallbacks(ctx, writeParams); err != nil {
			return false, err
		}
		e.InvalidateDeliveryCache(ctx, surrogateKeys...)
		e.broadcastEntrySaved(ctx, site.ID, &updated, actor)
		e.RecordAudit(ctx, AuditEvent{
			OrganizationID: site.OrganizationID,
			SiteID:         site.ID,
			Actor:          actor,
			Action:         auditAction,
			ResourceType:   "entry",
			ResourceID:     updated.ID,
			DiffSummary:    map[string]any{"postType": pt.Slug, "slug": updated.Slug, "scheduledUnpublishWindowPassed": true},
		})
		return false, nil
	}

	failOrDemote := func(err error) (bool, error) {
		if apiErr, ok := isDeterministicClientAPIError(err); ok {
			e.demoteFailedScheduledEntry(ctx, site, pt, compMap, entry, actor, p, apiErr.Message)
		}
		return false, err
	}

	if !pt.Capabilities.Publish {
		return failOrDemote(domain.ErrConflict("publish_disabled", fmt.Sprintf("post type %q does not allow publishing", pt.Slug)))
	}

	valRes, issues := validate.ValidateEntry(entry.DraftData, validate.EntryValidationOptions{
		PostType:             *pt,
		Components:           compMap,
		Mode:                 validate.ModePublish,
		ActorKind:            actor.Kind,
		SkipWritePermissions: true,
	})
	if len(issues) > 0 {
		return failOrDemote(domain.ErrValidation("scheduled entry publish validation failed", issues...))
	}

	targetPostTypesByID, refErr := e.verifyReferences(ctx, site.ID, *pt, compMap, valRes.References)
	if refErr != nil {
		return failOrDemote(refErr)
	}
	addedCycleRefs, err := e.filterNewlyAddedReferenceTargets(ctx, site.ID, entry.ID, valRes.References)
	if err != nil {
		return false, err
	}
	if cycleErr := e.checkReferenceCycles(ctx, site.ID, entry.ID, pt.Slug, addedCycleRefs); cycleErr != nil {
		return failOrDemote(cycleErr)
	}
	verifiedAssets, err := e.verifyMediaRefs(ctx, site.ID, valRes.MediaRefs)
	if err != nil {
		return failOrDemote(err)
	}
	if len(verifiedAssets) > 0 {
		if err := e.canonicalizeInlineMediaSrcs(*pt, compMap, valRes.NormalizedData, verifiedAssets); err != nil {
			return false, domain.ErrInternal("failed to canonicalize inline media URLs", err)
		}
	}

	prevPublishedSlug := strings.TrimSpace(entry.LastPublishedSlug)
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
			return failOrDemote(domain.ErrConflict("slug_already_exists", fmt.Sprintf("slug %q already exists for %s in locale %q", newSlug, pt.Slug, entry.Locale)))
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return false, domain.ErrInternal("failed to check slug uniqueness", err)
		}
	}
	if err := e.checkUniqueFields(ctx, site.ID, *pt, entry.Locale, entry.ID, valRes.NormalizedData); err != nil {
		return failOrDemote(err)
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
			CreatedAt:  p,
		}
		collapseRedirectFrom = oldPublicPath
		collapseRedirectTo = newPublicPath
	}

	prevVersion := entry.Version
	updated := entry
	updated.Status = domain.EntryStatusPublished
	updated.DraftData = valRes.NormalizedData
	updated.PublishedData = CloneDataMap(valRes.NormalizedData)
	updated.Slug = newSlug
	updated.LastPublishedSlug = newSlug
	updated.DraftSlug = ""
	updated.PublicURL = newPublicURL
	updated.PublishedAt = &p
	pu := p
	updated.PublishedUpdatedAt = &pu
	updated.ScheduledAt = nil
	updated.TrashedAt = nil
	updated.Version = prevVersion + 1
	updated.SchemaVersionAtWrite = pt.SchemaVersion
	updated.UpdatedAt = p
	updated.UpdatedBy = actor
	if err := domain.ValidateEntryStateInvariants(&updated); err != nil {
		return failOrDemote(domain.ErrUnprocessable("invalid_entry_state", err.Error()))
	}
	updated.DisplayLabel, updated.LabelKey, updated.SearchKey = extractDisplayLabelAndSearchKey(*pt, updated.Slug, updated.PublishedData)
	updated.ETag = ComputeEntryETagForEntry(&updated)

	ver := &domain.EntryVersion{
		ID:            domain.NewID(),
		EntryID:       updated.ID,
		SiteID:        site.ID,
		Version:       updated.Version,
		Status:        updated.Status,
		DataSnapshot:  CloneDataMap(updated.PublishedData),
		DiffSummary:   "published",
		CommitMessage: "Auto-published at scheduled_at",
		Actor:         actor,
		CreatedAt:     p,
	}

	surrogateKeys := entrySurrogateKeys(site.Slug, pt.Slug, updated.ID, true, redirect != nil || newPublicPath != "")
	outboxEv := newOutboxEvent(site.ID, domain.EventEntryPublished, "entry", updated.ID, map[string]any{
		"postType":  pt.Slug,
		"slug":      updated.Slug,
		"locale":    updated.Locale,
		"status":    updated.Status,
		"version":   updated.Version,
		"publicUrl": updated.PublicURL,
	}, surrogateKeys, p)

	fieldIdx := buildFieldIndexRows(site.ID, pt.ID, updated.ID, *pt, compMap, updated.PublishedData)
	refRows, err := e.buildDualSnapshotRefs(ctx, site.ID, *pt, compMap, updated.ID, valRes.References, targetPostTypesByID, updated.Status, updated.PublishedData, true)
	if err != nil {
		return false, err
	}
	mediaRefRows, err := e.buildDualSnapshotMediaRefs(ctx, site.ID, updated.ID, *pt, compMap, valRes.MediaRefs, updated.Status, updated.PublishedData, true)
	if err != nil {
		return false, err
	}
	uniqueVals := extractEntryUniqueValues(pt, site.ID, updated.ID, updated.Locale, updated.Status, updated.DraftData, updated.PublishedData)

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
		ExpectedVersion:               prevVersion,
		ExpectedPostTypeSchemaVersion: pt.SchemaVersion,
		ExpectedStatuses:              []string{domain.EntryStatusScheduled},
		VerifyReferenceTargets:        true,
		VerifyReferenceCycles:         true,
		ClearRedirectFromPath:         newPublicPath,
		CollapseRedirectFrom:          collapseRedirectFrom,
		CollapseRedirectTo:            collapseRedirectTo,
	}); err != nil {
		if errors.Is(err, store.ErrUniqueFieldConflict) {
			return failOrDemote(domain.ErrConflict("unique_field_conflict", "an active entry already uses this unique field value"))
		}
		if errors.Is(err, store.ErrUniqueViolation) {
			return failOrDemote(domain.ErrConflict("slug_already_exists", fmt.Sprintf("slug %q already exists for %s in locale %q", newSlug, pt.Slug, entry.Locale)))
		}
		if errors.Is(err, store.ErrReferenceTargetNotFound) {
			return failOrDemote(domain.ErrUnprocessable("reference_target_not_found", "one or more referenced entries no longer exist or were trashed"))
		}
		if errors.Is(err, store.ErrReferenceGraphTooLarge) {
			return failOrDemote(domain.ErrUnprocessable("reference_graph_too_large", "reference graph exceeded maximum traversal depth"))
		}
		if errors.Is(err, store.ErrReferenceCycle) {
			return failOrDemote(domain.ErrUnprocessable("reference_cycle_detected", "reference creates a cycle in the entry graph"))
		}
		if errors.Is(err, store.ErrForeignKeyViolation) {
			return failOrDemote(domain.ErrUnprocessable("reference_not_found", "referenced resource does not exist"))
		}
		return false, err
	}

	e.InvalidateDeliveryCache(ctx, surrogateKeys...)
	e.broadcastEntrySaved(ctx, site.ID, &updated, actor)
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "entry.published",
		ResourceType:   "entry",
		ResourceID:     updated.ID,
		DiffSummary:    map[string]any{"postType": pt.Slug, "slug": updated.Slug, "scheduledAutoPublish": true},
	})
	return true, nil
}
