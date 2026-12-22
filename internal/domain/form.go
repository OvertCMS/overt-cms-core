package domain

import "time"

// Form lifecycle statuses.
const (
	FormStatusActive = "active"
	FormStatusPaused = "paused"
	FormStatusClosed = "closed"
)

// IsValidFormStatus reports whether status is a supported Form lifecycle status.
func IsValidFormStatus(status string) bool {
	switch status {
	case FormStatusActive, FormStatusPaused, FormStatusClosed:
		return true
	default:
		return false
	}
}

// Form submission inbox statuses.
const (
	FormSubmissionStatusNew      = "new"
	FormSubmissionStatusRead     = "read"
	FormSubmissionStatusSpam     = "spam"
	FormSubmissionStatusArchived = "archived"
)

// IsValidFormSubmissionStatus reports whether status is a supported submission inbox status.
func IsValidFormSubmissionStatus(status string) bool {
	switch status {
	case FormSubmissionStatusNew, FormSubmissionStatusRead, FormSubmissionStatusSpam, FormSubmissionStatusArchived:
		return true
	default:
		return false
	}
}

// Optional form field type hints (used for lightweight validation and table/export formatting).
const (
	FormFieldTypeText        = "text"
	FormFieldTypeTextarea    = "textarea"
	FormFieldTypeEmail       = "email"
	FormFieldTypeURL         = "url"
	FormFieldTypeTel         = "tel"
	FormFieldTypeNumber      = "number"
	FormFieldTypeBoolean     = "boolean"
	FormFieldTypeDate        = "date"
	FormFieldTypeSelect      = "select"
	FormFieldTypeMultiSelect = "multi_select"
	FormFieldTypeJSON        = "json"
)

// IsValidFormFieldType reports whether t is a supported optional form field type hint.
func IsValidFormFieldType(t string) bool {
	switch t {
	case "", FormFieldTypeText, FormFieldTypeTextarea, FormFieldTypeEmail, FormFieldTypeURL,
		FormFieldTypeTel, FormFieldTypeNumber, FormFieldTypeBoolean, FormFieldTypeDate,
		FormFieldTypeSelect, FormFieldTypeMultiSelect, FormFieldTypeJSON:
		return true
	default:
		return false
	}
}

// Supported optional CAPTCHA providers for public form submission endpoints.
const (
	FormCaptchaNone      = ""
	FormCaptchaTurnstile = "turnstile"
	FormCaptchaHCaptcha  = "hcaptcha"
)

// IsValidFormCaptchaProvider reports whether p is a supported CAPTCHA provider.
func IsValidFormCaptchaProvider(p string) bool {
	switch p {
	case FormCaptchaNone, FormCaptchaTurnstile, FormCaptchaHCaptcha:
		return true
	default:
		return false
	}
}

// DefaultFormHoneypotField is the default hidden anti-spam field name checked on public submissions.
const DefaultFormHoneypotField = "_gotcha"

// DefaultFormSuccessMessage is returned on successful public submissions when no custom message is set.
const DefaultFormSuccessMessage = "Thank you for your submission."

// DefaultFormRateLimitPerMinute is the default per-IP per-form submission rate limit.
const DefaultFormRateLimitPerMinute = 10

// MaxFormRateLimitPerMinute is the upper bound for per-form rate limits.
const MaxFormRateLimitPerMinute = 600

// FormField is an optional column hint / lightweight validation rule on a headless Form bucket.
// When Form.Fields is empty, the form is 100% schemaless and accepts any flat key-value payload.
type FormField struct {
	Key      string   `json:"key"`
	Label    string   `json:"label,omitempty"`
	Type     string   `json:"type,omitempty"`
	Required bool     `json:"required,omitempty"`
	Hidden   bool     `json:"hidden,omitempty"`
	Options  []string `json:"options,omitempty"`
}

// FormSettings configures anti-spam, CORS, rate-limiting, notifications, and storage behavior for a Form.
type FormSettings struct {
	HoneypotField      string   `json:"honeypotField,omitempty"`
	MinSubmitMs        int      `json:"minSubmitMs,omitempty"`
	StrictFields       bool     `json:"strictFields,omitempty"`
	AllowedOrigins     []string `json:"allowedOrigins,omitempty"`
	RedirectURL        string   `json:"redirectUrl,omitempty"`
	SuccessMessage     string   `json:"successMessage,omitempty"`
	RateLimitPerMinute int      `json:"rateLimitPerMinute,omitempty"`
	MaxSubmissions     int64    `json:"maxSubmissions,omitempty"`
	StoreRawIP         bool     `json:"storeRawIp,omitempty"`
	RequireAPIKey      bool     `json:"requireApiKey,omitempty"`
	NotifyEmails       []string `json:"notifyEmails,omitempty"`
	CaptchaProvider    string   `json:"captchaProvider,omitempty"`
	CaptchaSiteKey     string   `json:"captchaSiteKey,omitempty"`
}

// FormSettingsPatch carries pointer fields so PATCH updates merge only explicitly provided settings
// without resetting unspecified protection settings (requireApiKey, allowedOrigins, captchaProvider, etc.).
type FormSettingsPatch struct {
	HoneypotField      *string   `json:"honeypotField,omitempty"`
	MinSubmitMs        *int      `json:"minSubmitMs,omitempty"`
	StrictFields       *bool     `json:"strictFields,omitempty"`
	AllowedOrigins     *[]string `json:"allowedOrigins,omitempty"`
	RedirectURL        *string   `json:"redirectUrl,omitempty"`
	SuccessMessage     *string   `json:"successMessage,omitempty"`
	RateLimitPerMinute *int      `json:"rateLimitPerMinute,omitempty"`
	MaxSubmissions     *int64    `json:"maxSubmissions,omitempty"`
	StoreRawIP         *bool     `json:"storeRawIp,omitempty"`
	RequireAPIKey      *bool     `json:"requireApiKey,omitempty"`
	NotifyEmails       *[]string `json:"notifyEmails,omitempty"`
	CaptchaProvider    *string   `json:"captchaProvider,omitempty"`
	CaptchaSiteKey     *string   `json:"captchaSiteKey,omitempty"`
}

// ApplyTo merges non-nil fields from p onto base and returns the resulting FormSettings.
func (p *FormSettingsPatch) ApplyTo(base FormSettings) FormSettings {
	if p == nil {
		return base
	}
	out := base
	if p.HoneypotField != nil {
		out.HoneypotField = *p.HoneypotField
	}
	if p.MinSubmitMs != nil {
		out.MinSubmitMs = *p.MinSubmitMs
	}
	if p.StrictFields != nil {
		out.StrictFields = *p.StrictFields
	}
	if p.AllowedOrigins != nil {
		out.AllowedOrigins = append([]string(nil), (*p.AllowedOrigins)...)
	}
	if p.RedirectURL != nil {
		out.RedirectURL = *p.RedirectURL
	}
	if p.SuccessMessage != nil {
		out.SuccessMessage = *p.SuccessMessage
	}
	if p.RateLimitPerMinute != nil {
		out.RateLimitPerMinute = *p.RateLimitPerMinute
	}
	if p.MaxSubmissions != nil {
		out.MaxSubmissions = *p.MaxSubmissions
	}
	if p.StoreRawIP != nil {
		out.StoreRawIP = *p.StoreRawIP
	}
	if p.RequireAPIKey != nil {
		out.RequireAPIKey = *p.RequireAPIKey
	}
	if p.NotifyEmails != nil {
		out.NotifyEmails = append([]string(nil), (*p.NotifyEmails)...)
	}
	if p.CaptchaProvider != nil {
		out.CaptchaProvider = *p.CaptchaProvider
	}
	if p.CaptchaSiteKey != nil {
		out.CaptchaSiteKey = *p.CaptchaSiteKey
	}
	return out
}

// FormSubmissionCounts summarizes inbox counts for one Form bucket.
type FormSubmissionCounts struct {
	Total    int64 `json:"total"`
	New      int64 `json:"new"`
	Read     int64 `json:"read"`
	Spam     int64 `json:"spam"`
	Archived int64 `json:"archived"`
	Starred  int64 `json:"starred"`
}

// Form represents a site-scoped headless form submission bucket.
// CaptchaSecretEncrypted is NEVER serialized to JSON responses or portable exports.
type Form struct {
	ID                     string                `json:"id"`
	SiteID                 string                `json:"siteId"`
	Slug                   string                `json:"slug"`
	Name                   string                `json:"name"`
	Description            string                `json:"description,omitempty"`
	Status                 string                `json:"status"`
	Fields                 []FormField           `json:"fields"`
	Settings               FormSettings          `json:"settings"`
	CaptchaSecretEncrypted string                `json:"-"`
	HasCaptchaSecret       bool                  `json:"hasCaptchaSecret,omitempty"`
	Version                int64                 `json:"version"`
	CreatedBy              string                `json:"createdBy,omitempty"`
	CreatedAt              time.Time             `json:"createdAt"`
	UpdatedAt              time.Time             `json:"updatedAt"`
	SubmissionCounts       *FormSubmissionCounts `json:"submissionCounts,omitempty"`
	LastSubmissionAt       *time.Time            `json:"lastSubmissionAt,omitempty"`
}

// Normalize ensures non-nil slices and canonical defaults on Form.
func (f *Form) Normalize() {
	if f == nil {
		return
	}
	if f.Fields == nil {
		f.Fields = []FormField{}
	}
	if f.Settings.AllowedOrigins == nil {
		f.Settings.AllowedOrigins = []string{}
	}
	if f.Settings.NotifyEmails == nil {
		f.Settings.NotifyEmails = []string{}
	}
	if f.Settings.HoneypotField == "" {
		f.Settings.HoneypotField = DefaultFormHoneypotField
	}
	if f.Settings.SuccessMessage == "" {
		f.Settings.SuccessMessage = DefaultFormSuccessMessage
	}
	if f.Settings.RateLimitPerMinute <= 0 {
		f.Settings.RateLimitPerMinute = DefaultFormRateLimitPerMinute
	}
	f.HasCaptchaSecret = f.CaptchaSecretEncrypted != ""
}

// PublicForm is the safe public metadata served by GET /delivery/v1/forms/{slug}.
// Private settings (notifyEmails, captchaSecret, allowedOrigins, rateLimit) are NEVER included.
type PublicForm struct {
	Slug            string      `json:"slug"`
	Name            string      `json:"name"`
	Description     string      `json:"description,omitempty"`
	Status          string      `json:"status"`
	Fields          []FormField `json:"fields"`
	StrictFields    bool        `json:"strictFields,omitempty"`
	HoneypotField   string      `json:"honeypotField,omitempty"`
	MinSubmitMs     int         `json:"minSubmitMs,omitempty"`
	CaptchaProvider string      `json:"captchaProvider,omitempty"`
	CaptchaSiteKey  string      `json:"captchaSiteKey,omitempty"`
	SuccessMessage  string      `json:"successMessage"`
	SubmitToken     string      `json:"submitToken,omitempty"`
}

// FormSubmissionMeta records request context captured at submission time.
type FormSubmissionMeta struct {
	Origin         string `json:"origin,omitempty"`
	Referer        string `json:"referer,omitempty"`
	UserAgent      string `json:"userAgent,omitempty"`
	PageURL        string `json:"pageUrl,omitempty"`
	Locale         string `json:"locale,omitempty"`
	ContentType    string `json:"contentType,omitempty"`
	Source         string `json:"source,omitempty"`
	SpamReason     string `json:"spamReason,omitempty"`
	IdempotencyKey string `json:"idempotencyKey,omitempty"`
}

// FormSubmission represents a single stored submission inside a Form bucket.
type FormSubmission struct {
	ID             string             `json:"id"`
	SiteID         string             `json:"siteId"`
	FormID         string             `json:"formId"`
	FormSlug       string             `json:"formSlug,omitempty"`
	Status         string             `json:"status"`
	Starred        bool               `json:"starred"`
	Data           map[string]any     `json:"data"`
	Meta           FormSubmissionMeta `json:"meta"`
	IPHash         string             `json:"ipHash,omitempty"`
	RawIP          string             `json:"rawIp,omitempty"`
	DedupeHash     string             `json:"-"`
	PayloadHash    string             `json:"-"`
	IdempotencyKey string             `json:"-"`
	Notes          string             `json:"notes,omitempty"`
	CreatedAt      time.Time          `json:"createdAt"`
	UpdatedAt      time.Time          `json:"updatedAt"`
}

// Normalize ensures Data is never nil.
func (s *FormSubmission) Normalize() {
	if s == nil {
		return
	}
	if s.Data == nil {
		s.Data = map[string]any{}
	}
}
