package domain

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	MFAPolicyOptional              = "optional"
	MFAPolicyRequiredForPublishers = "required_for_publishers_and_admins"
	MFAPolicyRequiredForAll        = "required_for_all"
)

// NewID generates a time-ordered UUIDv7 string for database primary keys.
func NewID() string {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.NewString()
	}
	return id.String()
}

// NotificationSettings controls optional outbound SMTP notification categories
// for an organization. Missing fields default to true for backwards compatibility.
type NotificationSettings struct {
	SendInvitations       bool `json:"sendInvitations"`
	SecurityAlerts        bool `json:"securityAlerts"`
	AgentKillSwitchAlerts bool `json:"agentKillSwitchAlerts"`
}

// DefaultNotificationSettings returns the default enabled notification settings.
func DefaultNotificationSettings() NotificationSettings {
	return NotificationSettings{
		SendInvitations:       true,
		SecurityAlerts:        true,
		AgentKillSwitchAlerts: true,
	}
}

// ParseNotificationSettings decodes persisted JSON notification settings,
// defaulting missing or empty fields to true so existing records upgrade cleanly.
func ParseNotificationSettings(raw []byte) NotificationSettings {
	def := DefaultNotificationSettings()
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return def
	}
	var partial struct {
		SendInvitations       *bool `json:"sendInvitations"`
		SecurityAlerts        *bool `json:"securityAlerts"`
		AgentKillSwitchAlerts *bool `json:"agentKillSwitchAlerts"`
	}
	if err := json.Unmarshal(raw, &partial); err != nil {
		return def
	}
	if partial.SendInvitations != nil {
		def.SendInvitations = *partial.SendInvitations
	}
	if partial.SecurityAlerts != nil {
		def.SecurityAlerts = *partial.SecurityAlerts
	}
	if partial.AgentKillSwitchAlerts != nil {
		def.AgentKillSwitchAlerts = *partial.AgentKillSwitchAlerts
	}
	return def
}

// Organization represents a top-level tenant owning one or more sites.
type Organization struct {
	ID            string               `json:"id"`
	Slug          string               `json:"slug"`
	Name          string               `json:"name"`
	MFAPolicy     string               `json:"mfaPolicy"`
	Notifications NotificationSettings `json:"notifications"`
	CreatedAt     time.Time            `json:"createdAt"`
	UpdatedAt     time.Time            `json:"updatedAt"`
}

// Site represents a content site belonging to an Organization.
type Site struct {
	ID                string             `json:"id"`
	OrganizationID    string             `json:"organizationId"`
	Slug              string             `json:"slug"`
	Name              string             `json:"name"`
	BaseURL           string             `json:"baseUrl"`
	Timezone          string             `json:"timezone"`
	DefaultLocale     string             `json:"defaultLocale"`
	Locales           []string           `json:"locales"`
	Instruction       string             `json:"instruction"`
	Visibility        VisibilitySettings `json:"visibility"`
	AgentWritesPaused bool               `json:"agentWritesPaused"`
	MetadataVersion   int64              `json:"metadataVersion,omitempty"`
	SchemaVersion     int                `json:"schemaVersion"`
	SchemaFingerprint string             `json:"schemaFingerprint"`
	CreatedAt         time.Time          `json:"createdAt"`
	UpdatedAt         time.Time          `json:"updatedAt"`
	DeletedAt         *time.Time         `json:"deletedAt,omitempty"`
}

// Normalize ensures JSON-sensitive defaults (empty slices / JSON objects) are valid.
func (s *Site) Normalize() {
	if s.Locales == nil {
		s.Locales = []string{}
	}
	s.Visibility.Normalize()
}

// ActorKind identifies the class of principal performing an operation.
type ActorKind string

const (
	ActorKindUser   ActorKind = "user"
	ActorKindAPIKey ActorKind = "api_key"
	ActorKindMCP    ActorKind = "mcp"
	ActorKindSystem ActorKind = "system"
)

// Actor identifies who initiated an action.
type Actor struct {
	Kind ActorKind `json:"kind"`
	ID   string    `json:"id"`
	Name string    `json:"name"`
}
