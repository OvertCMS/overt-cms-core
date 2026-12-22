package core

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/ratelimit"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

const (
	maxFormSlugLen             = 64
	maxFormNameRunes           = 160
	maxFormDescriptionRunes    = 2000
	maxFormFields              = 100
	maxFormSubmissionKeys      = 64
	maxFormFieldKeyLen         = 64
	maxFormStringValueRunes    = 10_000
	maxFormArrayValueItems     = 100
	maxFormJSONDepth           = 3
	maxFormJSONNodes           = 64
	maxFormNotesRunes          = 4000
	maxFormBulkIDs             = 200
	maxFormNotifyEmails        = 10
	maxFormAllowedOrigins      = 25
	formDedupeWindow           = 10 * time.Second
	formSubmitTokenMaxAge      = 24 * time.Hour
	formCaptchaVerifyTimeout   = 5 * time.Second
	MaxFormSubmissionBodyBytes = 64 << 10 // 64 KiB public submission wire cap
)

var (
	formSlugRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	formFieldKeyRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	formEmailRe    = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
)

// CreateFormInput configures a new site-scoped headless form bucket.
type CreateFormInput struct {
	Slug          string              `json:"slug"`
	Name          string              `json:"name"`
	Description   string              `json:"description,omitempty"`
	Status        string              `json:"status,omitempty"`
	Fields        []domain.FormField  `json:"fields,omitempty"`
	Settings      domain.FormSettings `json:"settings,omitempty"`
	CaptchaSecret string              `json:"captchaSecret,omitempty"`
}

// UpdateFormInput defines partial PATCH updates for a form bucket.
// Settings uses pointer fields so unspecified protection settings are never clobbered.
type UpdateFormInput struct {
	Slug               *string                   `json:"slug,omitempty"`
	Name               *string                   `json:"name,omitempty"`
	Description        *string                   `json:"description,omitempty"`
	Status             *string                   `json:"status,omitempty"`
	Fields             *[]domain.FormField       `json:"fields,omitempty"`
	Settings           *domain.FormSettingsPatch `json:"settings,omitempty"`
	CaptchaSecret      *string                   `json:"captchaSecret,omitempty"`
	ClearCaptchaSecret bool                      `json:"clearCaptchaSecret,omitempty"`
	ExpectedVersion    *int64                    `json:"expectedVersion,omitempty"`
}

// SubmitFormInput carries a public or server-proxied submission payload and request metadata.
type SubmitFormInput struct {
	Data           map[string]any
	Origin         string
	Referer        string
	UserAgent      string
	ClientIP       string
	VisitorIP      string // Optional end-user IP forwarded by an authenticated server-side proxy.
	ContentType    string
	Source         string // "json" | "form"
	IdempotencyKey string
	APIKey         *domain.APIKey
}

// SubmitFormResult is returned after processing a form submission.
type SubmitFormResult struct {
	Submission  *domain.FormSubmission `json:"submission"`
	Message     string                 `json:"message"`
	RedirectURL string                 `json:"redirectUrl,omitempty"`
	Duplicate   bool                   `json:"duplicate,omitempty"`
}

// FormSubmissionsFilter filters inbox listing and exports.
type FormSubmissionsFilter struct {
	Status  string
	Starred *bool
	Query   string
	From    *time.Time
	To      *time.Time
	Limit   int
	Cursor  string
}

// ListFormSubmissionsResult returns one keyset-paginated page plus inbox stats and discovered field keys.
type ListFormSubmissionsResult struct {
	Form           *domain.Form                `json:"form"`
	Submissions    []domain.FormSubmission     `json:"submissions"`
	Counts         domain.FormSubmissionCounts `json:"counts"`
	DiscoveredKeys []string                    `json:"discoveredKeys"`
	NextCursor     string                      `json:"nextCursor,omitempty"`
	HasMore        bool                        `json:"hasMore"`
}

// UpdateFormSubmissionInput defines partial inbox updates on one submission.
type UpdateFormSubmissionInput struct {
	Status  *string `json:"status,omitempty"`
	Starred *bool   `json:"starred,omitempty"`
	Notes   *string `json:"notes,omitempty"`
}

// BulkFormSubmissionsInput applies one inbox action across multiple submission IDs.
type BulkFormSubmissionsInput struct {
	Action string   `json:"action"` // mark_new | mark_read | mark_spam | archive | star | unstar | delete
	IDs    []string `json:"ids"`
}

// SetFormCaptchaClient overrides the HTTP client and optional verify URLs used for CAPTCHA checks (for tests).
func (e *Engine) SetFormCaptchaClient(client *http.Client, verifyURLs map[string]string) {
	e.formCaptchaMu.Lock()
	defer e.formCaptchaMu.Unlock()
	e.formCaptchaClient = client
	if verifyURLs != nil {
		cp := make(map[string]string, len(verifyURLs))
		for k, v := range verifyURLs {
			cp[k] = v
		}
		e.formCaptchaVerifyURLs = cp
	} else {
		e.formCaptchaVerifyURLs = nil
	}
}

// CreateForm creates a new site-scoped headless Form bucket.
func (e *Engine) CreateForm(ctx context.Context, siteSlug string, actor domain.Actor, input CreateFormInput) (*domain.Form, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}

	slug := strings.TrimSpace(strings.ToLower(input.Slug))
	if !formSlugRe.MatchString(slug) {
		return nil, domain.ErrUnprocessable("invalid_form_slug", "form slug must be 1-64 lowercase alphanumeric characters, hyphens, or underscores", domain.ValidationIssue{
			Field:       "slug",
			Code:        "invalid_form_slug",
			Message:     "must match ^[a-z0-9][a-z0-9_-]{0,63}$",
			Instruction: "Use lowercase letters, numbers, hyphens, or underscores starting with a letter or digit.",
		})
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = slug
	}
	if utf8.RuneCountInString(name) > maxFormNameRunes {
		return nil, domain.ErrUnprocessable("invalid_form_name", fmt.Sprintf("form name must not exceed %d characters", maxFormNameRunes))
	}
	desc := strings.TrimSpace(input.Description)
	if utf8.RuneCountInString(desc) > maxFormDescriptionRunes {
		return nil, domain.ErrUnprocessable("invalid_form_description", fmt.Sprintf("form description must not exceed %d characters", maxFormDescriptionRunes))
	}
	status := strings.TrimSpace(input.Status)
	if status == "" {
		status = domain.FormStatusActive
	}
	if !domain.IsValidFormStatus(status) {
		return nil, domain.ErrUnprocessable("invalid_form_status", "status must be active, paused, or closed")
	}

	fields, err := validateFormFields(input.Fields)
	if err != nil {
		return nil, err
	}
	settings, err := validateFormSettings(input.Settings, fields)
	if err != nil {
		return nil, err
	}

	var captchaEnc string
	if sec := strings.TrimSpace(input.CaptchaSecret); sec != "" {
		enc, err := auth.EncryptSecret(sec, e.secretKey)
		if err != nil {
			return nil, domain.ErrInternal("failed to encrypt form captcha secret", err)
		}
		captchaEnc = enc
	}
	if settings.CaptchaProvider != "" && captchaEnc == "" {
		return nil, domain.ErrUnprocessable("captcha_secret_required", "captchaSecret is required when captchaProvider is enabled", domain.ValidationIssue{
			Field:       "captchaSecret",
			Code:        "required",
			Message:     "captchaSecret is required when captchaProvider is set",
			Instruction: "Provide the provider's secret key or leave captchaProvider empty.",
		})
	}

	now := e.now().UTC().Truncate(time.Microsecond)
	form := &domain.Form{
		ID:                     domain.NewID(),
		SiteID:                 site.ID,
		Slug:                   slug,
		Name:                   name,
		Description:            desc,
		Status:                 status,
		Fields:                 fields,
		Settings:               settings,
		CaptchaSecretEncrypted: captchaEnc,
		Version:                1,
		CreatedBy:              actor.ID,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	form.Normalize()

	if err := e.store.Forms().CreateForm(ctx, form); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return nil, domain.ErrConflict("form_slug_exists", fmt.Sprintf("a form with slug %q already exists in this site", slug))
		}
		return nil, domain.ErrInternal("failed to create form", err)
	}

	counts := domain.FormSubmissionCounts{}
	form.SubmissionCounts = &counts

	e.emitOutboxEvent(ctx, newOutboxEvent(
		site.ID,
		domain.EventFormCreated,
		"form",
		form.ID,
		map[string]any{"formId": form.ID, "slug": form.Slug, "name": form.Name, "status": form.Status},
		nil,
		now,
	))
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "form.create",
		ResourceType:   "form",
		ResourceID:     form.ID,
		DiffSummary:    map[string]any{"slug": form.Slug, "name": form.Name, "status": form.Status},
	})
	return form, nil
}

// GetForm fetches a form by ID or slug within siteSlug along with its inbox stats.
func (e *Engine) GetForm(ctx context.Context, siteSlug, idOrSlug string) (*domain.Form, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	form, err := e.resolveForm(ctx, site.ID, idOrSlug)
	if err != nil {
		return nil, err
	}
	counts, lastAt, err := e.store.Forms().GetFormStats(ctx, site.ID, form.ID)
	if err == nil {
		form.SubmissionCounts = &counts
		form.LastSubmissionAt = lastAt
	}
	return form, nil
}

// GetFormConfig fetches a form by ID or slug without scanning submission counts (fast path for public routes).
func (e *Engine) GetFormConfig(ctx context.Context, siteSlug, idOrSlug string) (*domain.Form, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	return e.resolveForm(ctx, site.ID, idOrSlug)
}

func (e *Engine) resolveForm(ctx context.Context, siteID, idOrSlug string) (*domain.Form, error) {
	key := strings.TrimSpace(idOrSlug)
	if key == "" || strings.ContainsRune(key, 0) {
		return nil, domain.ErrNotFound("form_not_found", "form not found")
	}
	form, err := e.store.Forms().GetFormByID(ctx, siteID, key)
	if err == nil {
		return form, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, domain.ErrInternal("failed to load form", err)
	}
	form, err = e.store.Forms().GetFormBySlug(ctx, siteID, strings.ToLower(key))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("form_not_found", fmt.Sprintf("form %q not found", key))
		}
		return nil, domain.ErrInternal("failed to load form", err)
	}
	return form, nil
}

// ListForms lists all headless form buckets for siteSlug with aggregated submission counts.
func (e *Engine) ListForms(ctx context.Context, siteSlug string) ([]domain.Form, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	forms, err := e.store.Forms().ListFormsBySite(ctx, site.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list forms", err)
	}
	return forms, nil
}

// UpdateForm applies partial PATCH updates to a form bucket with optimistic version checking.
func (e *Engine) UpdateForm(ctx context.Context, siteSlug, idOrSlug string, actor domain.Actor, input UpdateFormInput) (*domain.Form, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	existing, err := e.resolveForm(ctx, site.ID, idOrSlug)
	if err != nil {
		return nil, err
	}
	expectedVersion := existing.Version
	if input.ExpectedVersion != nil && *input.ExpectedVersion != existing.Version {
		return nil, domain.ErrConflict("version_conflict", "form was modified concurrently; reload and retry")
	}

	updated := *existing
	if input.Slug != nil {
		slug := strings.TrimSpace(strings.ToLower(*input.Slug))
		if !formSlugRe.MatchString(slug) {
			return nil, domain.ErrUnprocessable("invalid_form_slug", "form slug must be 1-64 lowercase alphanumeric characters, hyphens, or underscores")
		}
		updated.Slug = slug
	}
	if input.Name != nil {
		name := strings.TrimSpace(*input.Name)
		if name == "" || utf8.RuneCountInString(name) > maxFormNameRunes {
			return nil, domain.ErrUnprocessable("invalid_form_name", fmt.Sprintf("form name must be 1-%d characters", maxFormNameRunes))
		}
		updated.Name = name
	}
	if input.Description != nil {
		desc := strings.TrimSpace(*input.Description)
		if utf8.RuneCountInString(desc) > maxFormDescriptionRunes {
			return nil, domain.ErrUnprocessable("invalid_form_description", fmt.Sprintf("form description must not exceed %d characters", maxFormDescriptionRunes))
		}
		updated.Description = desc
	}
	if input.Status != nil {
		st := strings.TrimSpace(*input.Status)
		if !domain.IsValidFormStatus(st) {
			return nil, domain.ErrUnprocessable("invalid_form_status", "status must be active, paused, or closed")
		}
		updated.Status = st
	}
	if input.Fields != nil {
		fields, err := validateFormFields(*input.Fields)
		if err != nil {
			return nil, err
		}
		updated.Fields = fields
	}
	if input.Settings != nil {
		merged := input.Settings.ApplyTo(updated.Settings)
		settings, err := validateFormSettings(merged, updated.Fields)
		if err != nil {
			return nil, err
		}
		updated.Settings = settings
	} else {
		// Re-check honeypot vs newly updated fields even when settings wasn't patched.
		if _, err := validateFormSettings(updated.Settings, updated.Fields); err != nil {
			return nil, err
		}
	}
	if input.ClearCaptchaSecret {
		updated.CaptchaSecretEncrypted = ""
	} else if input.CaptchaSecret != nil {
		sec := strings.TrimSpace(*input.CaptchaSecret)
		if sec == "" {
			updated.CaptchaSecretEncrypted = ""
		} else {
			enc, err := auth.EncryptSecret(sec, e.secretKey)
			if err != nil {
				return nil, domain.ErrInternal("failed to encrypt form captcha secret", err)
			}
			updated.CaptchaSecretEncrypted = enc
		}
	}
	if updated.Settings.CaptchaProvider != "" && updated.CaptchaSecretEncrypted == "" {
		return nil, domain.ErrUnprocessable("captcha_secret_required", "captchaSecret is required when captchaProvider is enabled", domain.ValidationIssue{
			Field:       "captchaSecret",
			Code:        "required",
			Message:     "captchaSecret is required when captchaProvider is set",
			Instruction: "Provide the provider's secret key or clear captchaProvider.",
		})
	}

	now := e.now().UTC().Truncate(time.Microsecond)
	updated.Version = expectedVersion + 1
	updated.UpdatedAt = now
	updated.Normalize()

	if err := e.store.Forms().UpdateFormWithVersion(ctx, &updated, expectedVersion); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return nil, domain.ErrConflict("form_slug_exists", fmt.Sprintf("a form with slug %q already exists in this site", updated.Slug))
		}
		if errors.Is(err, store.ErrVersionConflict) {
			return nil, domain.ErrConflict("version_conflict", "form was modified concurrently; reload and retry")
		}
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("form_not_found", "form not found")
		}
		return nil, domain.ErrInternal("failed to update form", err)
	}

	counts, lastAt, err := e.store.Forms().GetFormStats(ctx, site.ID, updated.ID)
	if err == nil {
		updated.SubmissionCounts = &counts
		updated.LastSubmissionAt = lastAt
	}

	e.emitOutboxEvent(ctx, newOutboxEvent(
		site.ID,
		domain.EventFormUpdated,
		"form",
		updated.ID,
		map[string]any{"formId": updated.ID, "slug": updated.Slug, "name": updated.Name, "status": updated.Status, "version": updated.Version},
		nil,
		now,
	))
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "form.update",
		ResourceType:   "form",
		ResourceID:     updated.ID,
		DiffSummary:    map[string]any{"slug": updated.Slug, "status": updated.Status, "version": updated.Version},
	})
	return &updated, nil
}

// DeleteForm deletes a form bucket and cascades its stored submissions.
func (e *Engine) DeleteForm(ctx context.Context, siteSlug, idOrSlug string, actor domain.Actor) error {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return err
	}
	existing, err := e.resolveForm(ctx, site.ID, idOrSlug)
	if err != nil {
		return err
	}
	if err := e.store.Forms().DeleteForm(ctx, site.ID, existing.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("form_not_found", "form not found")
		}
		return domain.ErrInternal("failed to delete form", err)
	}
	now := e.now().UTC().Truncate(time.Microsecond)
	e.emitOutboxEvent(ctx, newOutboxEvent(
		site.ID,
		domain.EventFormDeleted,
		"form",
		existing.ID,
		map[string]any{"formId": existing.ID, "slug": existing.Slug},
		nil,
		now,
	))
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "form.delete",
		ResourceType:   "form",
		ResourceID:     existing.ID,
		DiffSummary:    map[string]any{"slug": existing.Slug},
	})
	return nil
}

// GetPublicForm returns safe public metadata for GET /delivery/v1/forms/{slug} (fast path, no stats query),
// including a stateless HMAC-signed submitToken for optional minSubmitMs anti-spam verification.
func (e *Engine) GetPublicForm(ctx context.Context, siteSlug, formSlug, clientIP string) (*domain.PublicForm, *domain.Form, error) {
	// Lightweight per-IP rate limit on public form discovery (120/min per IPv4 or IPv6 /64).
	normIP := ratelimit.NormalizeIPKey(clientIP)
	if normIP != "" {
		allowed, retryAfter := e.CheckWindowRateLimit(ctx, "form-get:"+normIP, 120, time.Minute)
		if !allowed {
			err := domain.ErrRateLimited(fmt.Sprintf("too many requests; try again in %d seconds", retryAfter))
			err.Details = map[string]any{"retryAfterSeconds": retryAfter}
			return nil, nil, err
		}
	}

	if strings.ContainsRune(siteSlug, 0) || strings.ContainsRune(formSlug, 0) {
		return nil, nil, domain.ErrNotFound("form_not_found", "form not found")
	}

	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, nil, err
	}
	form, err := e.store.Forms().GetFormBySlug(ctx, site.ID, strings.TrimSpace(strings.ToLower(formSlug)))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, domain.ErrNotFound("form_not_found", fmt.Sprintf("form %q not found", formSlug))
		}
		return nil, nil, domain.ErrInternal("failed to load form", err)
	}
	pub := &domain.PublicForm{
		Slug:            form.Slug,
		Name:            form.Name,
		Description:     form.Description,
		Status:          form.Status,
		Fields:          form.Fields,
		StrictFields:    form.Settings.StrictFields,
		HoneypotField:   form.Settings.HoneypotField,
		MinSubmitMs:     form.Settings.MinSubmitMs,
		CaptchaProvider: form.Settings.CaptchaProvider,
		CaptchaSiteKey:  form.Settings.CaptchaSiteKey,
		SuccessMessage:  form.Settings.SuccessMessage,
		SubmitToken:     e.signFormSubmitToken(form.ID, e.now()),
	}
	return pub, form, nil
}

// SubmitForm ingests, validates, spam-screens, deduplicates, stores, and broadcasts one form submission.
func (e *Engine) SubmitForm(ctx context.Context, siteSlug, formSlug string, input SubmitFormInput) (*SubmitFormResult, *domain.Form, error) {
	if strings.ContainsRune(siteSlug, 0) || strings.ContainsRune(formSlug, 0) {
		return nil, nil, domain.ErrNotFound("form_not_found", "form not found")
	}
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, nil, err
	}
	form, err := e.store.Forms().GetFormBySlug(ctx, site.ID, strings.TrimSpace(strings.ToLower(formSlug)))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, domain.ErrNotFound("form_not_found", fmt.Sprintf("form %q not found", formSlug))
		}
		return nil, nil, domain.ErrInternal("failed to load form", err)
	}

	// Enforce API key binding and scope when requireApiKey is enabled.
	if form.Settings.RequireAPIKey {
		if input.APIKey == nil {
			return nil, form, domain.ErrUnauthorizedCode("api_key_required", "this form requires a valid API key")
		}
		if input.APIKey.SiteID != site.ID {
			return nil, form, domain.ErrForbidden("site_mismatch", "API key is not authorized for this site")
		}
		if !auth.APIKeyHasScope(input.APIKey.Preset, input.APIKey.Scopes, auth.ScopeFormsSubmit) {
			return nil, form, domain.ErrForbidden("insufficient_scope", "API key lacks required scope forms:submit")
		}
	}

	isAuthedSiteKey := input.APIKey != nil && input.APIKey.SiteID == site.ID &&
		auth.APIKeyHasScope(input.APIKey.Preset, input.APIKey.Scopes, auth.ScopeFormsSubmit)
	// Always enforce the API key's own rate limit whenever a valid site key is presented,
	// even on public forms (requireApiKey: false), so a site key can never bypass rate limits.
	if isAuthedSiteKey {
		if retryAfter, err := e.CheckAPIKeyRateLimit(ctx, input.APIKey); err != nil {
			var apiErr *domain.APIError
			if errors.As(err, &apiErr) && retryAfter > 0 {
				if apiErr.Details == nil {
					apiErr.Details = map[string]any{}
				}
				apiErr.Details["retryAfterSeconds"] = retryAfter
			}
			return nil, form, err
		}
	}

	if form.Status != domain.FormStatusActive {
		return nil, form, domain.ErrForbidden("form_unavailable", fmt.Sprintf("form %q is currently %s", form.Slug, form.Status))
	}

	now := e.now().UTC().Truncate(time.Microsecond)

	// Normalize client IP (collapsing IPv6 to /64) BEFORE hashing so IPv6 clients cannot bypass rate limits.
	effectiveIP := input.ClientIP
	if isAuthedSiteKey && strings.TrimSpace(input.VisitorIP) != "" {
		effectiveIP = strings.TrimSpace(input.VisitorIP)
	}
	normIP := ratelimit.NormalizeIPKey(effectiveIP)
	ipHash := e.hashFormIP(form.ID, normIP)

	// Per-IP + per-form rate limit.
	// Always enforced on public forms (requireApiKey: false), whenever VisitorIP is forwarded,
	// or when an authenticated server-side key has no explicit per-key RPM limit configured.
	if !form.Settings.RequireAPIKey || !isAuthedSiteKey || strings.TrimSpace(input.VisitorIP) != "" || input.APIKey.RateLimitRPM <= 0 {
		limit := form.Settings.RateLimitPerMinute
		if limit <= 0 {
			limit = domain.DefaultFormRateLimitPerMinute
		}
		allowed, retryAfter := e.CheckWindowRateLimit(ctx, "form:"+form.ID+":"+ipHash, limit, time.Minute)
		if !allowed {
			err := domain.ErrRateLimited(fmt.Sprintf("too many submissions; try again in %d seconds", retryAfter))
			err.Details = map[string]any{"retryAfterSeconds": retryAfter}
			return nil, form, err
		}
	}

	// Extract reserved fields and sanitize payload early so idempotency & dedupe compare canonical payloads.
	honeypotKey := form.Settings.HoneypotField
	if honeypotKey == "" {
		honeypotKey = domain.DefaultFormHoneypotField
	}
	cleanData, reserved, err := sanitizeFormSubmissionData(input.Data, honeypotKey, form.Fields)
	if err != nil {
		return nil, form, err
	}

	// Compute IP-independent payload hash BEFORE strictFields drops undeclared keys so safe HTTP retries
	// with the same Idempotency-Key succeed across mobile/proxy IP changes and strictFields stripping.
	payloadHash := computeFormPayloadHash(form.ID, cleanData)
	dedupeHash := computeFormDedupeHash(form.ID, ipHash, cleanData)
	resolvedRedirect := resolveFormRedirectURL(site.BaseURL, form.Settings.RedirectURL)

	// Idempotency-Key check: replay matching payload, reject mismatched payload with 409 Conflict.
	// Note: initial spam submissions never populate the idempotency_key column, so any row found here
	// was originally accepted as non-spam (even if a moderator later marked it as spam).
	idemKey := sanitizeShortText(input.IdempotencyKey, 128)
	if idemKey != "" {
		if existing, err := e.store.Forms().FindSubmissionByIdempotencyKey(ctx, form.ID, idemKey); err == nil {
			if existing.PayloadHash != "" && existing.PayloadHash != payloadHash {
				return nil, form, domain.ErrConflict("idempotency_key_conflict", "Idempotency-Key was already used with a different submission payload")
			}
			existing.FormSlug = form.Slug
			return &SubmitFormResult{
				Submission:  existing,
				Message:     form.Settings.SuccessMessage,
				RedirectURL: resolvedRedirect,
				Duplicate:   true,
			}, form, nil
		}
	}

	spamReason := ""
	if reserved.honeypotFilled {
		spamReason = "honeypot"
	} else if form.Settings.MinSubmitMs > 0 {
		if reserved.submitToken == "" {
			spamReason = "missing_token"
		} else if issuedAt, ok := e.verifyFormSubmitToken(form.ID, reserved.submitToken, now); !ok {
			spamReason = "invalid_token"
		} else if now.Sub(issuedAt) < time.Duration(form.Settings.MinSubmitMs)*time.Millisecond {
			spamReason = "too_fast"
		}
	}

	if spamReason == "" {
		// Validate fields BEFORE verifying single-use CAPTCHA tokens so user typos don't burn tokens.
		fieldIssues := validateSubmissionAgainstFields(cleanData, form.Fields)
		if len(fieldIssues) > 0 {
			return nil, form, domain.ErrUnprocessable("validation_failed", "one or more form fields are invalid", fieldIssues...)
		}
		if form.Settings.StrictFields && len(form.Fields) > 0 {
			allowedKeys := make(map[string]struct{}, len(form.Fields))
			for _, f := range form.Fields {
				allowedKeys[f.Key] = struct{}{}
			}
			for k := range cleanData {
				if _, ok := allowedKeys[k]; !ok {
					delete(cleanData, k)
				}
			}
			dedupeHash = computeFormDedupeHash(form.ID, ipHash, cleanData)
		}

		if len(cleanData) == 0 {
			return nil, form, domain.ErrUnprocessable("empty_submission", "submission must include at least one field")
		}

		// CAPTCHA verification: fail closed with 503 if provider is set without a configured secret.
		if form.Settings.CaptchaProvider != "" {
			if form.CaptchaSecretEncrypted == "" {
				return nil, form, domain.ErrServiceUnavailableCode("captcha_not_configured", "form CAPTCHA provider is enabled but its secret is not configured")
			}
			if err := e.verifyFormCaptcha(ctx, form, reserved.captchaToken, effectiveIP); err != nil {
				return nil, form, err
			}
		}

		// Short accidental double-click deduplication (excludes spam rows).
		if dup, err := e.store.Forms().FindRecentDuplicateSubmission(ctx, form.ID, dedupeHash, now.Add(-formDedupeWindow)); err == nil {
			dup.FormSlug = form.Slug
			return &SubmitFormResult{
				Submission:  dup,
				Message:     form.Settings.SuccessMessage,
				RedirectURL: resolvedRedirect,
				Duplicate:   true,
			}, form, nil
		}
	}

	status := domain.FormSubmissionStatusNew
	if spamReason != "" {
		status = domain.FormSubmissionStatusSpam
	}

	rawIP := ""
	if form.Settings.StoreRawIP {
		rawIP = sanitizeShortText(effectiveIP, 64)
	}

	// Do not reserve the unique Idempotency-Key column for spam rows so a legitimate retry
	// (e.g. after waiting for minSubmitMs or supplying a valid submitToken) is saved rather than replaying spam.
	storedIdemKey := idemKey
	if status == domain.FormSubmissionStatusSpam {
		storedIdemKey = ""
	}

	sub := &domain.FormSubmission{
		ID:       domain.NewID(),
		SiteID:   site.ID,
		FormID:   form.ID,
		FormSlug: form.Slug,
		Status:   status,
		Starred:  false,
		Data:     cleanData,
		Meta: domain.FormSubmissionMeta{
			Origin:         sanitizeShortText(input.Origin, 256),
			Referer:        sanitizeShortText(input.Referer, 512),
			UserAgent:      sanitizeShortText(input.UserAgent, 300),
			PageURL:        sanitizeShortText(reserved.pageURL, 512),
			Locale:         sanitizeShortText(reserved.locale, 32),
			ContentType:    sanitizeShortText(input.ContentType, 100),
			Source:         sanitizeShortText(input.Source, 16),
			SpamReason:     spamReason,
			IdempotencyKey: idemKey,
		},
		IPHash:         ipHash,
		RawIP:          rawIP,
		DedupeHash:     dedupeHash,
		PayloadHash:    payloadHash,
		IdempotencyKey: storedIdemKey,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	// Emit form.submitted with ZERO surrogate cache keys so visitor submissions never purge site cache/CDN.
	var outbox *domain.OutboxEvent
	if status != domain.FormSubmissionStatusSpam {
		outbox = newOutboxEvent(
			site.ID,
			domain.EventFormSubmitted,
			"form_submission",
			sub.ID,
			map[string]any{
				"formId":       form.ID,
				"formSlug":     form.Slug,
				"formName":     form.Name,
				"submissionId": sub.ID,
				"data":         sub.Data,
				"meta":         sub.Meta,
				"createdAt":    sub.CreatedAt.Format(time.RFC3339Nano),
			},
			nil,
			now,
		)
	}

	if err := e.store.Forms().CreateSubmission(ctx, sub, outbox, form.Settings.MaxSubmissions); err != nil {
		if errors.Is(err, store.ErrSubmissionLimitReached) {
			return nil, form, domain.ErrUnprocessable("form_submission_limit_reached", "this form is no longer accepting new submissions")
		}
		if storedIdemKey != "" && errors.Is(err, store.ErrUniqueViolation) {
			if existing, ferr := e.store.Forms().FindSubmissionByIdempotencyKey(ctx, form.ID, storedIdemKey); ferr == nil {
				if existing.PayloadHash != "" && existing.PayloadHash != payloadHash {
					return nil, form, domain.ErrConflict("idempotency_key_conflict", "Idempotency-Key was already used with a different submission payload")
				}
				existing.FormSlug = form.Slug
				return &SubmitFormResult{
					Submission:  existing,
					Message:     form.Settings.SuccessMessage,
					RedirectURL: resolvedRedirect,
					Duplicate:   true,
				}, form, nil
			}
		}
		return nil, form, domain.ErrInternal("failed to store form submission", err)
	}

	// Best-effort async plain-text email notifications for non-spam submissions when SMTP is verified.
	if status != domain.FormSubmissionStatusSpam && len(form.Settings.NotifyEmails) > 0 {
		subject := sanitizeEmailHeader(fmt.Sprintf("[%s] New submission: %s", site.Name, form.Name))
		body := formatFormSubmissionEmailBody(site.Name, form, sub)
		for _, recipient := range form.Settings.NotifyEmails {
			e.sendNotificationAsync(ctx, recipient, subject, body)
		}
	}

	return &SubmitFormResult{
		Submission:  sub,
		Message:     form.Settings.SuccessMessage,
		RedirectURL: resolvedRedirect,
	}, form, nil
}

// ListFormSubmissions returns a keyset-paginated inbox page plus counts and discovered keys.
func (e *Engine) ListFormSubmissions(ctx context.Context, siteSlug, formIDOrSlug string, filter FormSubmissionsFilter) (*ListFormSubmissionsResult, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	form, err := e.resolveForm(ctx, site.ID, formIDOrSlug)
	if err != nil {
		return nil, err
	}
	if filter.Status != "" && !domain.IsValidFormSubmissionStatus(filter.Status) {
		return nil, domain.ErrUnprocessable("invalid_status", "status must be new, read, spam, or archived")
	}
	var cursor *store.FormSubmissionCursor
	if filter.Cursor != "" {
		c, err := store.DecodeFormSubmissionCursor(filter.Cursor)
		if err != nil {
			return nil, domain.ErrBadRequest("invalid_cursor", "invalid pagination cursor")
		}
		cursor = c
	}

	page, err := e.store.Forms().ListSubmissions(ctx, store.FormSubmissionListQuery{
		SiteID:  site.ID,
		FormID:  form.ID,
		Status:  filter.Status,
		Starred: filter.Starred,
		Query:   filter.Query,
		From:    filter.From,
		To:      filter.To,
		Limit:   filter.Limit,
		Cursor:  cursor,
	})
	if err != nil {
		return nil, domain.ErrInternal("failed to list form submissions", err)
	}
	for i := range page.Submissions {
		page.Submissions[i].FormSlug = form.Slug
	}
	counts, lastAt, err := e.store.Forms().GetFormStats(ctx, site.ID, form.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to load form stats", err)
	}
	form.SubmissionCounts = &counts
	form.LastSubmissionAt = lastAt

	discovered, err := e.store.Forms().ListDiscoveredKeys(ctx, site.ID, form.ID, 250)
	if err != nil {
		discovered = []string{}
	}

	return &ListFormSubmissionsResult{
		Form:           form,
		Submissions:    page.Submissions,
		Counts:         counts,
		DiscoveredKeys: discovered,
		NextCursor:     page.NextCursor,
		HasMore:        page.HasMore,
	}, nil
}

// GetFormSubmission loads one stored submission inside a form bucket.
func (e *Engine) GetFormSubmission(ctx context.Context, siteSlug, formIDOrSlug, submissionID string) (*domain.FormSubmission, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	form, err := e.resolveForm(ctx, site.ID, formIDOrSlug)
	if err != nil {
		return nil, err
	}
	sub, err := e.store.Forms().GetSubmissionByID(ctx, site.ID, form.ID, strings.TrimSpace(submissionID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("submission_not_found", "form submission not found")
		}
		return nil, domain.ErrInternal("failed to load form submission", err)
	}
	sub.FormSlug = form.Slug
	return sub, nil
}

// UpdateFormSubmission updates inbox status, starred state, or internal notes on one submission.
func (e *Engine) UpdateFormSubmission(ctx context.Context, siteSlug, formIDOrSlug, submissionID string, actor domain.Actor, input UpdateFormSubmissionInput) (*domain.FormSubmission, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	form, err := e.resolveForm(ctx, site.ID, formIDOrSlug)
	if err != nil {
		return nil, err
	}
	sub, err := e.store.Forms().GetSubmissionByID(ctx, site.ID, form.ID, strings.TrimSpace(submissionID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("submission_not_found", "form submission not found")
		}
		return nil, domain.ErrInternal("failed to load form submission", err)
	}

	if input.Status != nil {
		st := strings.TrimSpace(*input.Status)
		if !domain.IsValidFormSubmissionStatus(st) {
			return nil, domain.ErrUnprocessable("invalid_status", "status must be new, read, spam, or archived")
		}
		sub.Status = st
	}
	if input.Starred != nil {
		sub.Starred = *input.Starred
	}
	if input.Notes != nil {
		notes := strings.TrimSpace(*input.Notes)
		if utf8.RuneCountInString(notes) > maxFormNotesRunes {
			return nil, domain.ErrUnprocessable("invalid_notes", fmt.Sprintf("notes must not exceed %d characters", maxFormNotesRunes))
		}
		sub.Notes = stripControlChars(notes, true)
	}
	sub.UpdatedAt = e.now().UTC().Truncate(time.Microsecond)

	if err := e.store.Forms().UpdateSubmission(ctx, sub); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("submission_not_found", "form submission not found")
		}
		return nil, domain.ErrInternal("failed to update form submission", err)
	}
	sub.FormSlug = form.Slug
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "form_submission.update",
		ResourceType:   "form_submission",
		ResourceID:     sub.ID,
		DiffSummary:    map[string]any{"formSlug": form.Slug, "status": sub.Status, "starred": sub.Starred},
	})
	return sub, nil
}

// DeleteFormSubmission permanently removes one submission.
func (e *Engine) DeleteFormSubmission(ctx context.Context, siteSlug, formIDOrSlug, submissionID string, actor domain.Actor) error {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return err
	}
	form, err := e.resolveForm(ctx, site.ID, formIDOrSlug)
	if err != nil {
		return err
	}
	if err := e.store.Forms().DeleteSubmission(ctx, site.ID, form.ID, strings.TrimSpace(submissionID)); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("submission_not_found", "form submission not found")
		}
		return domain.ErrInternal("failed to delete form submission", err)
	}
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "form_submission.delete",
		ResourceType:   "form_submission",
		ResourceID:     submissionID,
		DiffSummary:    map[string]any{"formSlug": form.Slug},
	})
	return nil
}

// BulkUpdateFormSubmissions applies one inbox action across up to 200 submission IDs atomically.
func (e *Engine) BulkUpdateFormSubmissions(ctx context.Context, siteSlug, formIDOrSlug string, actor domain.Actor, input BulkFormSubmissionsInput) (int64, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return 0, err
	}
	form, err := e.resolveForm(ctx, site.ID, formIDOrSlug)
	if err != nil {
		return 0, err
	}
	if len(input.IDs) == 0 {
		return 0, domain.ErrUnprocessable("empty_ids", "ids must contain at least one submission id")
	}
	if len(input.IDs) > maxFormBulkIDs {
		return 0, domain.ErrUnprocessable("too_many_ids", fmt.Sprintf("bulk actions support at most %d ids per request", maxFormBulkIDs))
	}
	op := store.FormBulkOp(strings.TrimSpace(input.Action))
	switch op {
	case store.FormBulkOpMarkNew, store.FormBulkOpMarkRead, store.FormBulkOpMarkSpam,
		store.FormBulkOpArchive, store.FormBulkOpStar, store.FormBulkOpUnstar, store.FormBulkOpDelete:
	default:
		return 0, domain.ErrUnprocessable("invalid_bulk_action", "action must be mark_new, mark_read, mark_spam, archive, star, unstar, or delete")
	}

	deduped := make([]string, 0, len(input.IDs))
	seen := make(map[string]struct{}, len(input.IDs))
	for _, id := range input.IDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			deduped = append(deduped, id)
		}
	}
	if len(deduped) == 0 {
		return 0, domain.ErrUnprocessable("empty_ids", "ids must contain at least one non-empty submission id")
	}

	affected, err := e.store.Forms().BulkUpdateSubmissions(ctx, site.ID, form.ID, deduped, op, e.now().UTC().Truncate(time.Microsecond))
	if err != nil {
		return 0, domain.ErrInternal("failed to apply bulk form submission update", err)
	}
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "form_submission.bulk_" + string(op),
		ResourceType:   "form",
		ResourceID:     form.ID,
		DiffSummary:    map[string]any{"formSlug": form.Slug, "count": affected},
	})
	return affected, nil
}

// ValidateFormExport pre-validates form existence, format, and filter BEFORE HTTP streaming begins.
func (e *Engine) ValidateFormExport(ctx context.Context, siteSlug, formIDOrSlug, format string, filter FormSubmissionsFilter) (*domain.Form, string, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, "", err
	}
	form, err := e.resolveForm(ctx, site.ID, formIDOrSlug)
	if err != nil {
		return nil, "", err
	}
	if filter.Status != "" && !domain.IsValidFormSubmissionStatus(filter.Status) {
		return nil, "", domain.ErrUnprocessable("invalid_status", "status must be new, read, spam, or archived")
	}
	normFmt := strings.TrimSpace(strings.ToLower(format))
	if normFmt == "" {
		normFmt = "csv"
	}
	if normFmt != "csv" && normFmt != "json" && normFmt != "ndjson" {
		return nil, "", domain.ErrUnprocessable("invalid_format", "format must be csv, json, or ndjson")
	}
	return form, normFmt, nil
}

// ExportFormSubmissions streams filtered submissions as csv, json, or ndjson using keyset pagination.
// Both CSV headers and cell values are protected against spreadsheet formula injection (=, +, -, @, tab, CR).
func (e *Engine) ExportFormSubmissions(ctx context.Context, siteSlug, formIDOrSlug, format string, filter FormSubmissionsFilter, w io.Writer) error {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return err
	}
	form, normFmt, err := e.ValidateFormExport(ctx, siteSlug, formIDOrSlug, format, filter)
	if err != nil {
		return err
	}

	baseQuery := store.FormSubmissionListQuery{
		SiteID:  site.ID,
		FormID:  form.ID,
		Status:  filter.Status,
		Starred: filter.Starred,
		Query:   filter.Query,
		From:    filter.From,
		To:      filter.To,
		Limit:   200,
	}

	var csvWriter *csv.Writer
	var dataCols []string
	switch normFmt {
	case "csv":
		discovered, err := e.store.Forms().ListAllDiscoveredKeys(ctx, baseQuery)
		if err != nil {
			return domain.ErrInternal("failed to scan form columns for CSV export", err)
		}
		dataCols = orderedFormColumns(form.Fields, discovered)
		csvWriter = csv.NewWriter(w)
		header := make([]string, 0, len(dataCols)+6)
		header = append(header, "id", "created_at", "status", "starred")
		for _, col := range dataCols {
			header = append(header, escapeCSVFormula(col))
		}
		header = append(header, "page_url", "notes")
		if err := csvWriter.Write(header); err != nil {
			return err
		}
	case "json":
		if _, err := io.WriteString(w, "["); err != nil {
			return err
		}
	}

	firstJSON := true
	var exportedCount int
	var cursor *store.FormSubmissionCursor
	for {
		q := baseQuery
		q.Cursor = cursor
		page, err := e.store.Forms().ListSubmissions(ctx, q)
		if err != nil {
			return domain.ErrInternal("failed to export form submissions", err)
		}
		for _, sub := range page.Submissions {
			sub.FormSlug = form.Slug
			exportedCount++
			switch normFmt {
			case "csv":
				row := make([]string, 0, len(dataCols)+6)
				row = append(row,
					sub.ID,
					sub.CreatedAt.UTC().Format(time.RFC3339),
					sub.Status,
					strconv.FormatBool(sub.Starred),
				)
				for _, col := range dataCols {
					row = append(row, escapeCSVFormula(formatFormCSVCell(sub.Data[col])))
				}
				row = append(row,
					escapeCSVFormula(sub.Meta.PageURL),
					escapeCSVFormula(sub.Notes),
				)
				if err := csvWriter.Write(row); err != nil {
					return err
				}
			case "ndjson":
				raw, err := json.Marshal(sub)
				if err != nil {
					return err
				}
				raw = append(raw, '\n')
				if _, err := w.Write(raw); err != nil {
					return err
				}
			case "json":
				if !firstJSON {
					if _, err := io.WriteString(w, ","); err != nil {
						return err
					}
				}
				firstJSON = false
				raw, err := json.Marshal(sub)
				if err != nil {
					return err
				}
				if _, err := w.Write(raw); err != nil {
					return err
				}
			}
		}
		if csvWriter != nil {
			csvWriter.Flush()
			if err := csvWriter.Error(); err != nil {
				return err
			}
		}
		if !page.HasMore || page.NextCursor == "" {
			break
		}
		nextCur, err := store.DecodeFormSubmissionCursor(page.NextCursor)
		if err != nil {
			return err
		}
		cursor = nextCur
	}

	if normFmt == "json" {
		if _, err := io.WriteString(w, "]\n"); err != nil {
			return err
		}
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          ActorFromContext(ctx),
		Action:         "form_submission.export",
		ResourceType:   "form",
		ResourceID:     form.ID,
		DiffSummary:    map[string]any{"formSlug": form.Slug, "format": normFmt, "count": exportedCount},
	})
	return nil
}

// --- Validation, Sanitization & Anti-Abuse Helpers ---

func validateFormFields(fields []domain.FormField) ([]domain.FormField, error) {
	if len(fields) > maxFormFields {
		return nil, domain.ErrUnprocessable("too_many_fields", fmt.Sprintf("a form may define at most %d field hints", maxFormFields))
	}
	out := make([]domain.FormField, 0, len(fields))
	seen := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		key := strings.TrimSuffix(strings.TrimSpace(f.Key), "[]")
		if !formFieldKeyRe.MatchString(key) {
			return nil, domain.ErrUnprocessable("invalid_field_key", fmt.Sprintf("invalid form field key %q", f.Key), domain.ValidationIssue{
				Field:       "fields",
				Code:        "invalid_field_key",
				Message:     fmt.Sprintf("invalid field key %q", f.Key),
				Instruction: "Field keys must start with a letter or number and contain only letters, numbers, underscores, hyphens, or dots.",
			})
		}
		if _, dup := seen[key]; dup {
			return nil, domain.ErrUnprocessable("duplicate_field_key", fmt.Sprintf("duplicate form field key %q", key))
		}
		seen[key] = struct{}{}
		ft := strings.TrimSpace(strings.ToLower(f.Type))
		if !domain.IsValidFormFieldType(ft) {
			return nil, domain.ErrUnprocessable("invalid_field_type", fmt.Sprintf("unsupported form field type %q", f.Type))
		}
		opts := make([]string, 0, len(f.Options))
		for _, opt := range f.Options {
			o := strings.TrimSpace(opt)
			if o != "" {
				opts = append(opts, o)
			}
		}
		out = append(out, domain.FormField{
			Key:      key,
			Label:    sanitizeShortText(f.Label, 120),
			Type:     ft,
			Required: f.Required,
			Hidden:   f.Hidden,
			Options:  opts,
		})
	}
	return out, nil
}

func validateFormSettings(s domain.FormSettings, fields []domain.FormField) (domain.FormSettings, error) {
	out := s
	out.HoneypotField = strings.TrimSpace(out.HoneypotField)
	if out.HoneypotField == "" {
		out.HoneypotField = domain.DefaultFormHoneypotField
	}
	if len(out.HoneypotField) > maxFormFieldKeyLen {
		return out, domain.ErrUnprocessable("invalid_honeypot", "honeypotField is too long")
	}
	for _, f := range fields {
		if f.Key == out.HoneypotField {
			return out, domain.ErrUnprocessable("honeypot_field_collision", fmt.Sprintf("honeypotField %q cannot match a declared form field key", out.HoneypotField), domain.ValidationIssue{
				Field:       "settings.honeypotField",
				Code:        "honeypot_field_collision",
				Message:     "honeypotField collides with a real field key",
				Instruction: "Use a dedicated hidden field name such as _gotcha.",
			})
		}
	}
	if out.MinSubmitMs < 0 || out.MinSubmitMs > 60_000 {
		return out, domain.ErrUnprocessable("invalid_min_submit_ms", "minSubmitMs must be between 0 and 60000")
	}
	if out.RateLimitPerMinute <= 0 {
		out.RateLimitPerMinute = domain.DefaultFormRateLimitPerMinute
	}
	if out.RateLimitPerMinute > domain.MaxFormRateLimitPerMinute {
		return out, domain.ErrUnprocessable("invalid_rate_limit", fmt.Sprintf("rateLimitPerMinute must not exceed %d", domain.MaxFormRateLimitPerMinute))
	}
	if out.MaxSubmissions < 0 {
		return out, domain.ErrUnprocessable("invalid_max_submissions", "maxSubmissions cannot be negative")
	}

	out.SuccessMessage = sanitizeShortText(out.SuccessMessage, 500)
	if out.SuccessMessage == "" {
		out.SuccessMessage = domain.DefaultFormSuccessMessage
	}

	out.RedirectURL = strings.TrimSpace(out.RedirectURL)
	if out.RedirectURL != "" {
		if !isSafeRedirectURL(out.RedirectURL) {
			return out, domain.ErrUnprocessable("invalid_redirect_url", "redirectUrl must be an http(s) URL or a relative path starting with /")
		}
	}

	if len(out.AllowedOrigins) > maxFormAllowedOrigins {
		return out, domain.ErrUnprocessable("too_many_origins", fmt.Sprintf("at most %d allowedOrigins are supported", maxFormAllowedOrigins))
	}
	cleanedOrigins := make([]string, 0, len(out.AllowedOrigins))
	for _, raw := range out.AllowedOrigins {
		o := strings.TrimSpace(raw)
		if o == "" {
			continue
		}
		if o == "*" {
			cleanedOrigins = append(cleanedOrigins, "*")
			continue
		}
		norm, ok := NormalizeFormOrigin(o)
		if !ok {
			return out, domain.ErrUnprocessable("invalid_allowed_origin", fmt.Sprintf("invalid origin %q; expected http(s)://host", o))
		}
		cleanedOrigins = append(cleanedOrigins, norm)
	}
	out.AllowedOrigins = cleanedOrigins

	if len(out.NotifyEmails) > maxFormNotifyEmails {
		return out, domain.ErrUnprocessable("too_many_notify_emails", fmt.Sprintf("at most %d notifyEmails are supported", maxFormNotifyEmails))
	}
	cleanedEmails := make([]string, 0, len(out.NotifyEmails))
	for _, raw := range out.NotifyEmails {
		addrStr := strings.TrimSpace(raw)
		if addrStr == "" {
			continue
		}
		if strings.ContainsAny(addrStr, "\r\n") {
			return out, domain.ErrUnprocessable("invalid_notify_email", "notify email contains invalid characters")
		}
		parsed, err := mail.ParseAddress(addrStr)
		if err != nil || parsed.Address == "" || !formEmailRe.MatchString(parsed.Address) {
			return out, domain.ErrUnprocessable("invalid_notify_email", fmt.Sprintf("invalid email address %q", addrStr))
		}
		cleanedEmails = append(cleanedEmails, parsed.Address)
	}
	out.NotifyEmails = cleanedEmails

	out.CaptchaProvider = strings.TrimSpace(strings.ToLower(out.CaptchaProvider))
	if !domain.IsValidFormCaptchaProvider(out.CaptchaProvider) {
		return out, domain.ErrUnprocessable("invalid_captcha_provider", "captchaProvider must be empty, turnstile, or hcaptcha")
	}
	out.CaptchaSiteKey = sanitizeShortText(out.CaptchaSiteKey, 256)
	return out, nil
}

// NormalizeFormOrigin canonicalizes an http(s) origin and strips redundant default ports (:80 / :443).
func NormalizeFormOrigin(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.ToLower(u.Host)
	if scheme == "https" && strings.HasSuffix(host, ":443") {
		host = strings.TrimSuffix(host, ":443")
	} else if scheme == "http" && strings.HasSuffix(host, ":80") {
		host = strings.TrimSuffix(host, ":80")
	}
	return scheme + "://" + host, true
}

func isSafeRedirectURL(raw string) bool {
	if strings.ContainsAny(raw, "\r\n") {
		return false
	}
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return (scheme == "http" || scheme == "https") && u.Host != ""
}

func resolveFormRedirectURL(siteBaseURL, redirectURL string) string {
	r := strings.TrimSpace(redirectURL)
	if r == "" {
		return ""
	}
	if strings.HasPrefix(r, "/") && !strings.HasPrefix(r, "//") {
		base := strings.TrimRight(strings.TrimSpace(siteBaseURL), "/")
		if base != "" {
			if u, err := url.Parse(base); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
				return base + r
			}
		}
	}
	return r
}

type reservedSubmissionFields struct {
	honeypotFilled bool
	submitToken    string
	pageURL        string
	locale         string
	captchaToken   string
}

func isHoneypotFilled(v any) bool {
	if v == nil {
		return false
	}
	switch tv := v.(type) {
	case bool:
		return tv
	case string:
		return strings.TrimSpace(tv) != ""
	case []string:
		for _, item := range tv {
			if strings.TrimSpace(item) != "" {
				return true
			}
		}
		return false
	case []any:
		return len(tv) > 0
	default:
		return strings.TrimSpace(stringifyScalar(tv)) != ""
	}
}

func sanitizeFormSubmissionData(raw map[string]any, honeypotKey string, declaredFields []domain.FormField) (map[string]any, reservedSubmissionFields, error) {
	var res reservedSubmissionFields
	if raw == nil {
		return map[string]any{}, res, nil
	}
	if len(raw) > maxFormSubmissionKeys+8 {
		return nil, res, domain.ErrUnprocessable("too_many_fields", fmt.Sprintf("submission exceeds maximum of %d fields", maxFormSubmissionKeys))
	}

	fieldTypes := make(map[string]string, len(declaredFields))
	for _, f := range declaredFields {
		fieldTypes[f.Key] = f.Type
	}

	clean := make(map[string]any, len(raw))
	for k, v := range raw {
		rawKey := strings.TrimSpace(k)
		if rawKey == "" {
			continue
		}
		if rawKey == honeypotKey {
			if isHoneypotFilled(v) {
				res.honeypotFilled = true
			}
			continue
		}
		switch rawKey {
		case "_token", "_submitToken":
			res.submitToken = strings.TrimSpace(stringifyScalar(v))
			continue
		case "_pageUrl", "_page_url":
			res.pageURL = strings.TrimSpace(stringifyScalar(v))
			continue
		case "_locale":
			res.locale = strings.TrimSpace(stringifyScalar(v))
			continue
		case "_captchaToken", "cf-turnstile-response", "h-captcha-response":
			if res.captchaToken == "" {
				res.captchaToken = strings.TrimSpace(stringifyScalar(v))
			}
			continue
		}

		// Normalize HTML multi-checkbox array suffix (e.g. topics[] -> topics).
		isArraySyntax := strings.HasSuffix(rawKey, "[]")
		key := strings.TrimSuffix(rawKey, "[]")
		if len(clean) >= maxFormSubmissionKeys {
			return nil, res, domain.ErrUnprocessable("too_many_fields", fmt.Sprintf("submission exceeds maximum of %d fields", maxFormSubmissionKeys))
		}
		if len(key) == 0 || len(key) > maxFormFieldKeyLen || strings.ContainsAny(key, "\x00\r\n") {
			return nil, res, domain.ErrUnprocessable("invalid_field_key", fmt.Sprintf("invalid field key %q", rawKey))
		}

		allowObject := fieldTypes[key] == domain.FormFieldTypeJSON
		sv, err := sanitizeFormValue(key, v, allowObject)
		if err != nil {
			return nil, res, err
		}
		if isArraySyntax || fieldTypes[key] == domain.FormFieldTypeMultiSelect {
			if typed, ok := sv.(string); ok {
				if strings.TrimSpace(typed) == "" {
					sv = []string{}
				} else {
					sv = []string{typed}
				}
			}
		}
		clean[key] = sv
	}
	return clean, res, nil
}

func sanitizeFiniteNumber(key string, v any) (any, error) {
	switch tv := v.(type) {
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return nil, domain.ErrUnprocessable("invalid_number", fmt.Sprintf("field %q must be a finite number", key), domain.ValidationIssue{
				Field:   key,
				Code:    "invalid_number",
				Message: "number is out of range or non-finite",
			})
		}
		return tv, nil
	case float32:
		f := float64(tv)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, domain.ErrUnprocessable("invalid_number", fmt.Sprintf("field %q must be a finite number", key))
		}
		return f, nil
	case int:
		return int64(tv), nil
	case int64:
		return tv, nil
	case json.Number:
		s := strings.TrimSpace(tv.String())
		if len(s) > 64 {
			return nil, domain.ErrUnprocessable("invalid_number", fmt.Sprintf("field %q numeric literal is too large", key), domain.ValidationIssue{
				Field:   key,
				Code:    "invalid_number",
				Message: "numeric value exceeds allowed precision/range",
			})
		}
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv, nil
		}
		fv, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
			return nil, domain.ErrUnprocessable("invalid_number", fmt.Sprintf("field %q must be a finite IEEE-754 number", key), domain.ValidationIssue{
				Field:   key,
				Code:    "invalid_number",
				Message: "number is out of range or non-finite",
			})
		}
		return fv, nil
	default:
		return nil, domain.ErrUnprocessable("invalid_number", fmt.Sprintf("field %q must be a valid number", key))
	}
}

func sanitizeBoundedJSON(key string, v any, depth int, nodes *int) (any, error) {
	if depth > maxFormJSONDepth {
		return nil, domain.ErrUnprocessable("json_too_deep", fmt.Sprintf("field %q exceeds maximum nesting depth of %d", key, maxFormJSONDepth))
	}
	*nodes++
	if *nodes > maxFormJSONNodes {
		return nil, domain.ErrUnprocessable("json_too_large", fmt.Sprintf("field %q exceeds maximum JSON complexity", key))
	}
	switch tv := v.(type) {
	case nil:
		return nil, nil
	case string:
		s := stripControlChars(tv, true)
		if utf8.RuneCountInString(s) > maxFormStringValueRunes {
			return nil, domain.ErrUnprocessable("field_too_long", fmt.Sprintf("field %q exceeds %d characters", key, maxFormStringValueRunes))
		}
		return s, nil
	case bool:
		return tv, nil
	case float64, float32, int, int64, json.Number:
		return sanitizeFiniteNumber(key, tv)
	case []any:
		if len(tv) > maxFormArrayValueItems {
			return nil, domain.ErrUnprocessable("field_too_many_items", fmt.Sprintf("field %q exceeds %d items", key, maxFormArrayValueItems))
		}
		out := make([]any, 0, len(tv))
		for _, item := range tv {
			sv, err := sanitizeBoundedJSON(key, item, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			out = append(out, sv)
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(tv))
		for mk, mv := range tv {
			if len(mk) == 0 || len(mk) > maxFormFieldKeyLen || strings.ContainsAny(mk, "\x00\r\n") {
				return nil, domain.ErrUnprocessable("invalid_field_key", fmt.Sprintf("invalid nested key %q in field %q", mk, key))
			}
			sv, err := sanitizeBoundedJSON(key, mv, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			out[mk] = sv
		}
		return out, nil
	default:
		return nil, domain.ErrUnprocessable("invalid_field_value", fmt.Sprintf("field %q contains an unsupported JSON value", key))
	}
}

func sanitizeFormValue(key string, v any, allowObject bool) (any, error) {
	if v == nil {
		return "", nil
	}
	switch typed := v.(type) {
	case string:
		s := stripControlChars(typed, true)
		if utf8.RuneCountInString(s) > maxFormStringValueRunes {
			return nil, domain.ErrUnprocessable("field_too_long", fmt.Sprintf("field %q exceeds %d characters", key, maxFormStringValueRunes), domain.ValidationIssue{
				Field:      key,
				Code:       "field_too_long",
				Message:    "too long",
				Constraint: map[string]any{"maxLength": maxFormStringValueRunes},
			})
		}
		return s, nil
	case bool:
		return typed, nil
	case float64, float32, int, int64, json.Number:
		return sanitizeFiniteNumber(key, typed)
	case []string:
		if len(typed) > maxFormArrayValueItems {
			return nil, domain.ErrUnprocessable("field_too_many_items", fmt.Sprintf("field %q exceeds %d items", key, maxFormArrayValueItems), domain.ValidationIssue{
				Field:      key,
				Code:       "field_too_many_items",
				Message:    "too many items",
				Constraint: map[string]any{"maxItems": maxFormArrayValueItems},
			})
		}
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			s := stripControlChars(item, true)
			if utf8.RuneCountInString(s) > maxFormStringValueRunes {
				return nil, domain.ErrUnprocessable("field_too_long", fmt.Sprintf("field %q item exceeds %d characters", key, maxFormStringValueRunes), domain.ValidationIssue{Field: key, Code: "field_too_long", Message: "item too long"})
			}
			out = append(out, s)
		}
		return out, nil
	case []any:
		if len(typed) > maxFormArrayValueItems {
			return nil, domain.ErrUnprocessable("field_too_many_items", fmt.Sprintf("field %q exceeds %d items", key, maxFormArrayValueItems), domain.ValidationIssue{
				Field:      key,
				Code:       "field_too_many_items",
				Message:    "too many items",
				Constraint: map[string]any{"maxItems": maxFormArrayValueItems},
			})
		}
		out := make([]any, 0, len(typed))
		for _, item := range typed {
			switch iv := item.(type) {
			case string:
				s := stripControlChars(iv, true)
				if utf8.RuneCountInString(s) > maxFormStringValueRunes {
					return nil, domain.ErrUnprocessable("field_too_long", fmt.Sprintf("field %q item exceeds %d characters", key, maxFormStringValueRunes), domain.ValidationIssue{Field: key, Code: "field_too_long", Message: "item too long"})
				}
				out = append(out, s)
			case bool:
				out = append(out, iv)
			case float64, float32, int, int64, json.Number:
				num, err := sanitizeFiniteNumber(key, iv)
				if err != nil {
					return nil, err
				}
				out = append(out, num)
			default:
				if allowObject {
					nodes := 0
					sv, err := sanitizeBoundedJSON(key, iv, 1, &nodes)
					if err != nil {
						return nil, err
					}
					out = append(out, sv)
					continue
				}
				return nil, domain.ErrUnprocessable("invalid_field_value", fmt.Sprintf("field %q array items must be scalar values", key), domain.ValidationIssue{Field: key, Code: "invalid_field_value", Message: "nested objects are not supported"})
			}
		}
		return out, nil
	case map[string]any:
		if allowObject {
			nodes := 0
			return sanitizeBoundedJSON(key, typed, 1, &nodes)
		}
		return nil, domain.ErrUnprocessable("invalid_field_value", fmt.Sprintf("field %q must be a scalar value or declare type 'json' to accept objects", key), domain.ValidationIssue{
			Field:       key,
			Code:        "invalid_field_value",
			Message:     "nested objects require a field with type 'json'",
			Instruction: "Send flat scalar values, or declare this field with type 'json'.",
		})
	default:
		return nil, domain.ErrUnprocessable("invalid_field_value", fmt.Sprintf("field %q must be a string, number, boolean, or array of scalar values", key), domain.ValidationIssue{Field: key, Code: "invalid_field_value", Message: "unsupported value type"})
	}
}

func validateSubmissionAgainstFields(data map[string]any, fields []domain.FormField) []domain.ValidationIssue {
	if len(fields) == 0 {
		return nil
	}
	var issues []domain.ValidationIssue
	for _, f := range fields {
		raw, exists := data[f.Key]
		empty := !exists || isFormValueEmpty(raw)
		if f.Required && (empty || (f.Type == domain.FormFieldTypeBoolean && isFormBooleanFalse(raw))) {
			issues = append(issues, domain.ValidationIssue{
				Field:       f.Key,
				Label:       f.Label,
				Code:        "required",
				Message:     "is required",
				Constraint:  map[string]any{"required": true},
				Instruction: "Provide a non-empty value for this field.",
			})
			continue
		}
		if empty || f.Type == "" || f.Type == domain.FormFieldTypeText || f.Type == domain.FormFieldTypeTextarea || f.Type == domain.FormFieldTypeTel || f.Type == domain.FormFieldTypeJSON {
			continue
		}
		switch f.Type {
		case domain.FormFieldTypeEmail:
			s := strings.TrimSpace(stringifyScalar(raw))
			if !formEmailRe.MatchString(s) {
				issues = append(issues, domain.ValidationIssue{
					Field:       f.Key,
					Label:       f.Label,
					Code:        "invalid_email",
					Message:     "must be a valid email address",
					Constraint:  map[string]any{"type": "email"},
					Instruction: "Enter a valid email address such as name@example.com.",
				})
			}
		case domain.FormFieldTypeURL:
			s := strings.TrimSpace(stringifyScalar(raw))
			u, err := url.Parse(s)
			scheme := ""
			if u != nil {
				scheme = strings.ToLower(u.Scheme)
			}
			if err != nil || (scheme != "http" && scheme != "https") || u.Host == "" {
				issues = append(issues, domain.ValidationIssue{
					Field:       f.Key,
					Label:       f.Label,
					Code:        "invalid_url",
					Message:     "must be a valid http(s) URL",
					Constraint:  map[string]any{"schemes": []string{"http", "https"}},
					Instruction: "Enter a URL starting with https:// or http://.",
				})
			}
		case domain.FormFieldTypeNumber:
			switch tv := raw.(type) {
			case float64:
				if math.IsNaN(tv) || math.IsInf(tv, 0) {
					issues = append(issues, domain.ValidationIssue{Field: f.Key, Label: f.Label, Code: "invalid_number", Message: "must be a finite number"})
				}
			case float32, int, int64:
			case json.Number:
				if fv, err := strconv.ParseFloat(strings.TrimSpace(tv.String()), 64); err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
					issues = append(issues, domain.ValidationIssue{Field: f.Key, Label: f.Label, Code: "invalid_number", Message: "must be a finite number"})
				}
			case string:
				if fv, err := strconv.ParseFloat(strings.TrimSpace(tv), 64); err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
					issues = append(issues, domain.ValidationIssue{Field: f.Key, Label: f.Label, Code: "invalid_number", Message: "must be a finite number"})
				}
			default:
				issues = append(issues, domain.ValidationIssue{Field: f.Key, Label: f.Label, Code: "invalid_number", Message: "must be a finite number"})
			}
		case domain.FormFieldTypeBoolean:
			switch tv := raw.(type) {
			case bool:
			case string:
				low := strings.ToLower(strings.TrimSpace(tv))
				if low != "true" && low != "false" && low != "1" && low != "0" && low != "on" && low != "off" && low != "yes" && low != "no" {
					issues = append(issues, domain.ValidationIssue{Field: f.Key, Label: f.Label, Code: "invalid_boolean", Message: "must be a boolean value"})
				}
			default:
				issues = append(issues, domain.ValidationIssue{Field: f.Key, Label: f.Label, Code: "invalid_boolean", Message: "must be a boolean value"})
			}
		case domain.FormFieldTypeDate:
			s := strings.TrimSpace(stringifyScalar(raw))
			if _, err := time.Parse("2006-01-02", s); err != nil {
				if _, err2 := time.Parse(time.RFC3339, s); err2 != nil {
					issues = append(issues, domain.ValidationIssue{
						Field:       f.Key,
						Label:       f.Label,
						Code:        "invalid_date",
						Message:     "must be a valid YYYY-MM-DD or RFC3339 date",
						Constraint:  map[string]any{"format": "YYYY-MM-DD | RFC3339"},
						Instruction: "Provide a date like 2026-12-22.",
					})
				}
			}
		case domain.FormFieldTypeSelect:
			if len(f.Options) > 0 {
				s := strings.TrimSpace(stringifyScalar(raw))
				if !stringSliceContains(f.Options, s) {
					issues = append(issues, domain.ValidationIssue{
						Field:      f.Key,
						Label:      f.Label,
						Code:       "invalid_option",
						Message:    "must be one of the allowed options",
						Constraint: map[string]any{"options": f.Options},
					})
				}
			}
		case domain.FormFieldTypeMultiSelect:
			vals, ok := strictStringSlice(raw)
			if !ok {
				issues = append(issues, domain.ValidationIssue{
					Field:      f.Key,
					Label:      f.Label,
					Code:       "invalid_multi_select",
					Message:    "must be an array of strings",
					Constraint: map[string]any{"type": "array<string>"},
				})
				continue
			}
			if len(f.Options) > 0 {
				for _, v := range vals {
					if !stringSliceContains(f.Options, v) {
						issues = append(issues, domain.ValidationIssue{
							Field:      f.Key,
							Label:      f.Label,
							Code:       "invalid_option",
							Message:    "contains an unsupported option",
							Constraint: map[string]any{"options": f.Options},
						})
						break
					}
				}
			}
		}
	}
	return issues
}

func isFormBooleanFalse(v any) bool {
	switch tv := v.(type) {
	case bool:
		return !tv
	case string:
		low := strings.ToLower(strings.TrimSpace(tv))
		return low == "false" || low == "0" || low == "off" || low == "no"
	default:
		return false
	}
}

func isFormValueEmpty(v any) bool {
	if v == nil {
		return true
	}
	switch tv := v.(type) {
	case string:
		return strings.TrimSpace(tv) == ""
	case []string:
		return len(tv) == 0
	case []any:
		return len(tv) == 0
	case map[string]any:
		return len(tv) == 0
	default:
		return false
	}
}

func stringifyScalar(v any) string {
	switch tv := v.(type) {
	case nil:
		return ""
	case string:
		return tv
	case bool:
		return strconv.FormatBool(tv)
	case float64:
		return strconv.FormatFloat(tv, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(tv, 10)
	case json.Number:
		return tv.String()
	case []string:
		return strings.Join(tv, ", ")
	default:
		return fmt.Sprint(tv)
	}
}

func strictStringSlice(v any) ([]string, bool) {
	switch tv := v.(type) {
	case []string:
		return tv, true
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	case string:
		if strings.TrimSpace(tv) == "" {
			return nil, true
		}
		return []string{tv}, true
	default:
		return nil, false
	}
}

func stringSliceContains(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func stripControlChars(s string, keepNewlines bool) string {
	return strings.Map(func(r rune) rune {
		if r == 0 {
			return -1
		}
		if keepNewlines && (r == '\n' || r == '\t') {
			return r
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

func sanitizeShortText(s string, maxRunes int) string {
	clean := strings.TrimSpace(stripControlChars(s, false))
	if maxRunes <= 0 || utf8.RuneCountInString(clean) <= maxRunes {
		return clean
	}
	runes := []rune(clean)
	return string(runes[:maxRunes])
}

func sanitizeEmailHeader(s string) string {
	return sanitizeShortText(strings.NewReplacer("\r", " ", "\n", " ").Replace(s), 200)
}

func (e *Engine) hashFormIP(formID, normalizedIP string) string {
	ip := strings.TrimSpace(normalizedIP)
	if ip == "" {
		return ""
	}
	mac := hmac.New(sha256.New, e.secretKey)
	_, _ = mac.Write([]byte("form-ip:"))
	_, _ = mac.Write([]byte(formID))
	_, _ = mac.Write([]byte(":"))
	_, _ = mac.Write([]byte(ip))
	return hex.EncodeToString(mac.Sum(nil))
}

func (e *Engine) signFormSubmitToken(formID string, issuedAt time.Time) string {
	ms := strconv.FormatInt(issuedAt.UTC().UnixMilli(), 10)
	return ms + "." + signFormTokenWithKey(e.secretKey, formID, ms)
}

func signFormTokenWithKey(key []byte, formID, ms string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("form-ts:"))
	_, _ = mac.Write([]byte(formID))
	_, _ = mac.Write([]byte(":"))
	_, _ = mac.Write([]byte(ms))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func (e *Engine) verifyFormSubmitToken(formID, token string, now time.Time) (time.Time, bool) {
	parts := strings.SplitN(strings.TrimSpace(token), ".", 2)
	if len(parts) != 2 {
		return time.Time{}, false
	}
	ms, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || ms <= 0 {
		return time.Time{}, false
	}
	sig := []byte(parts[1])
	valid := hmac.Equal([]byte(signFormTokenWithKey(e.secretKey, formID, parts[0])), sig)
	if !valid && len(e.previousSecretKey) > 0 {
		valid = hmac.Equal([]byte(signFormTokenWithKey(e.previousSecretKey, formID, parts[0])), sig)
	}
	if !valid {
		return time.Time{}, false
	}
	issued := time.UnixMilli(ms).UTC()
	if issued.After(now.Add(5*time.Second)) || now.Sub(issued) > formSubmitTokenMaxAge {
		return time.Time{}, false
	}
	return issued, true
}

func computeFormPayloadHash(formID string, data map[string]any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(data)
	sum := sha256.Sum256([]byte(formID + "\x00payload\x00" + strings.TrimSuffix(buf.String(), "\n")))
	return hex.EncodeToString(sum[:])
}

func computeFormDedupeHash(formID, ipHash string, data map[string]any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(data)
	sum := sha256.Sum256([]byte(formID + "\x00" + ipHash + "\x00" + strings.TrimSuffix(buf.String(), "\n")))
	return hex.EncodeToString(sum[:])
}

func (e *Engine) verifyFormCaptcha(ctx context.Context, form *domain.Form, token, remoteIP string) error {
	if strings.TrimSpace(token) == "" {
		return domain.ErrUnprocessable("captcha_required", "captcha verification token is required")
	}
	secret, err := e.decryptSecret(form.CaptchaSecretEncrypted)
	if err != nil || strings.TrimSpace(secret) == "" {
		return domain.ErrInternal("failed to decrypt form captcha secret", err)
	}

	e.formCaptchaMu.RLock()
	client := e.formCaptchaClient
	overrideURL := ""
	if e.formCaptchaVerifyURLs != nil {
		overrideURL = e.formCaptchaVerifyURLs[form.Settings.CaptchaProvider]
	}
	e.formCaptchaMu.RUnlock()

	if client == nil {
		client = http.DefaultClient
	}

	endpoint := overrideURL
	if endpoint == "" {
		switch form.Settings.CaptchaProvider {
		case domain.FormCaptchaTurnstile:
			endpoint = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
		case domain.FormCaptchaHCaptcha:
			endpoint = "https://api.hcaptcha.com/siteverify"
		default:
			return nil
		}
	}

	formVals := url.Values{}
	formVals.Set("secret", secret)
	formVals.Set("response", token)
	if strings.TrimSpace(remoteIP) != "" {
		formVals.Set("remoteip", strings.TrimSpace(remoteIP))
	}

	vctx, cancel := context.WithTimeout(ctx, formCaptchaVerifyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(vctx, http.MethodPost, endpoint, strings.NewReader(formVals.Encode()))
	if err != nil {
		return domain.ErrInternal("failed to create captcha verification request", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.Do(req)
	if err != nil {
		return domain.ErrServiceUnavailableCode("captcha_unavailable", "captcha verification service is unreachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return domain.ErrServiceUnavailableCode("captcha_unavailable", "captcha verification service returned a server error")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return domain.ErrServiceUnavailableCode("captcha_unavailable", "failed to read captcha verification response")
	}
	var parsed struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return domain.ErrServiceUnavailableCode("captcha_unavailable", "captcha verification service returned an invalid response")
	}
	if !parsed.Success {
		return domain.ErrUnprocessable("captcha_failed", "captcha verification failed")
	}
	return nil
}

func formatFormSubmissionEmailBody(siteName string, form *domain.Form, sub *domain.FormSubmission) string {
	var b strings.Builder
	fmt.Fprintf(&b, "New submission received for %s (%s)\n", form.Name, siteName)
	fmt.Fprintf(&b, "Form ID: %s\n", form.Slug)
	fmt.Fprintf(&b, "Submission ID: %s\n", sub.ID)
	fmt.Fprintf(&b, "Submitted at: %s\n\n", sub.CreatedAt.UTC().Format(time.RFC3339))
	keys := make([]string, 0, len(sub.Data))
	for k := range sub.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %s\n", k, formatFormCSVCell(sub.Data[k]))
	}
	if sub.Meta.PageURL != "" {
		fmt.Fprintf(&b, "\nPage URL: %s\n", sub.Meta.PageURL)
	}
	return b.String()
}

func orderedFormColumns(declared []domain.FormField, discovered []string) []string {
	cols := make([]string, 0, len(declared)+len(discovered))
	seen := make(map[string]struct{}, len(declared)+len(discovered))
	for _, f := range declared {
		if _, ok := seen[f.Key]; !ok {
			seen[f.Key] = struct{}{}
			cols = append(cols, f.Key)
		}
	}
	for _, k := range discovered {
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			cols = append(cols, k)
		}
	}
	return cols
}

func formatFormCSVCell(v any) string {
	if v == nil {
		return ""
	}
	switch tv := v.(type) {
	case string:
		return tv
	case []string:
		return strings.Join(tv, "; ")
	case []any:
		parts := make([]string, 0, len(tv))
		for _, item := range tv {
			parts = append(parts, stringifyScalar(item))
		}
		return strings.Join(parts, "; ")
	case map[string]any:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(tv)
		return strings.TrimSuffix(buf.String(), "\n")
	default:
		return stringifyScalar(tv)
	}
}

// escapeCSVFormula neutralizes spreadsheet formula injection (OWASP CSV injection) by prefixing
// any cell or header whose first character (or first non-whitespace character) is =, +, -, @, tab, or CR.
func escapeCSVFormula(cell string) string {
	if cell == "" {
		return ""
	}
	first := cell[0]
	trimmed := strings.TrimLeft(cell, " \t\r\n")
	if first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r' ||
		(trimmed != "" && (trimmed[0] == '=' || trimmed[0] == '+' || trimmed[0] == '-' || trimmed[0] == '@')) {
		return "'" + cell
	}
	return cell
}
