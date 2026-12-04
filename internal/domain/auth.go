package domain

import (
	"encoding/json"
	"time"
)

// Explicit Auth, Organization Bootstrap, Session, TOTP, and Invitation state machine constants.
const (
	UserStatusActive   = "active"
	UserStatusDisabled = "disabled"

	OrgBootstrapUninitialized = "uninitialized"
	OrgBootstrapInitialized   = "initialized"

	SessionStateActive  = "active"
	SessionStateRotated = "rotated"
	SessionStateRevoked = "revoked"

	TOTPStateUnconfigured    = "unconfigured"
	TOTPStatePendingInitial  = "pending_initial"
	TOTPStateEnabled         = "enabled"
	TOTPStatePendingRotation = "pending_rotation"

	InvitationStatusPending    = "pending"
	InvitationStatusAccepted   = "accepted"
	InvitationStatusRevoked    = "revoked"
	InvitationStatusSuperseded = "superseded"
)

// APIKey represents a scoped programmatic credential for Agent or Delivery access.
// SecretHash is never serialized into JSON responses.
type APIKey struct {
	ID                 string            `json:"id"`
	SiteID             string            `json:"siteId"`
	Name               string            `json:"name"`
	KeyPrefix          string            `json:"keyPrefix"`
	SecretHash         string            `json:"-"`
	Preset             string            `json:"preset"`
	Scopes             []string          `json:"scopes"`
	AllowedPostTypes   map[string]string `json:"allowedPostTypes"`
	AllowedIPs         []string          `json:"allowedIps"`
	RateLimitRPM       int               `json:"rateLimitRpm"`
	DailyWriteCap      int               `json:"dailyWriteCap"`
	DailyMediaBytesCap int64             `json:"dailyMediaBytesCap"`
	ExpiresAt          *time.Time        `json:"expiresAt,omitempty"`
	LastUsedAt         *time.Time        `json:"lastUsedAt,omitempty"`
	RevokedAt          *time.Time        `json:"revokedAt,omitempty"`
	CreatedBy          string            `json:"createdBy"`
	CreatedAt          time.Time         `json:"createdAt"`
}

// Normalize ensures JSON-serializable slices and maps are non-nil.
func (k *APIKey) Normalize() {
	if k.Scopes == nil {
		k.Scopes = []string{}
	}
	if k.AllowedPostTypes == nil {
		k.AllowedPostTypes = map[string]string{}
	}
	if k.AllowedIPs == nil {
		k.AllowedIPs = []string{}
	}
}

// User represents a human identity on the Admin Plane.
type User struct {
	ID                        string    `json:"id"`
	OrganizationID            string    `json:"organizationId"`
	Email                     string    `json:"email"`
	PasswordHash              string    `json:"-"`
	DisplayName               string    `json:"displayName"`
	AvatarAssetID             string    `json:"avatarAssetId,omitempty"`
	Bio                       string    `json:"bio,omitempty"`
	Title                     string    `json:"title,omitempty"`
	Timezone                  string    `json:"timezone"`
	Locale                    string    `json:"locale"`
	Role                      string    `json:"role"`
	AllowedPostTypes          []string  `json:"allowedPostTypes"`
	LinkedAuthorEntryID       string    `json:"linkedAuthorEntryId,omitempty"`
	OIDCSubject               string    `json:"oidcSubject,omitempty"`
	Status                    string    `json:"status"`
	PasswordChangeRecommended bool      `json:"passwordChangeRecommended,omitempty"`
	CreatedAt                 time.Time `json:"createdAt"`
	UpdatedAt                 time.Time `json:"updatedAt"`
}

// Normalize ensures non-nil slices and sensible defaults.
func (u *User) Normalize() {
	if u.AllowedPostTypes == nil {
		u.AllowedPostTypes = []string{}
	}
	if u.Status == "" {
		u.Status = UserStatusActive
	}
	if u.Timezone == "" {
		u.Timezone = "UTC"
	}
	if u.Locale == "" {
		u.Locale = "en"
	}
}

// UserInvitation represents a team invite sent by an Admin or Owner.
type UserInvitation struct {
	ID               string     `json:"id"`
	OrganizationID   string     `json:"organizationId"`
	Email            string     `json:"email"`
	Role             string     `json:"role"`
	AllowedPostTypes []string   `json:"allowedPostTypes"`
	TokenHash        string     `json:"-"`
	Status           string     `json:"status"`
	ExpiresAt        time.Time  `json:"expiresAt"`
	AcceptedAt       *time.Time `json:"acceptedAt,omitempty"`
	RevokedAt        *time.Time `json:"revokedAt,omitempty"`
	CreatedBy        string     `json:"createdBy"`
	CreatedAt        time.Time  `json:"createdAt"`
}

// Normalize ensures non-nil AllowedPostTypes and canonical invitation status.
func (inv *UserInvitation) Normalize() {
	if inv.AllowedPostTypes == nil {
		inv.AllowedPostTypes = []string{}
	}
	if inv.Status == "" {
		switch {
		case inv.AcceptedAt != nil:
			inv.Status = InvitationStatusAccepted
		case inv.RevokedAt != nil:
			inv.Status = InvitationStatusRevoked
		default:
			inv.Status = InvitationStatusPending
		}
	}
}

// PasswordResetToken represents a single-use, hashed password recovery token.
type PasswordResetToken struct {
	ID        string     `json:"id"`
	UserID    string     `json:"userId"`
	TokenHash string     `json:"-"`
	ExpiresAt time.Time  `json:"expiresAt"`
	UsedAt    *time.Time `json:"usedAt,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
}

// UserSession represents an authenticated human session backed by a rotating refresh token.
type UserSession struct {
	ID               string     `json:"id"`
	UserID           string     `json:"userId"`
	FamilyID         string     `json:"familyId"`
	RefreshTokenHash string     `json:"-"`
	State            string     `json:"state"`
	MFAVerifiedAt    *time.Time `json:"mfaVerifiedAt,omitempty"`
	IPAddress        string     `json:"ipAddress,omitempty"`
	UserAgent        string     `json:"userAgent,omitempty"`
	ExpiresAt        time.Time  `json:"expiresAt"`
	RotatedAt        *time.Time `json:"rotatedAt,omitempty"`
	RevokedAt        *time.Time `json:"revokedAt,omitempty"`
	CreatedAt        time.Time  `json:"createdAt"`
}

// Normalize ensures canonical explicit session state.
func (s *UserSession) Normalize() {
	if s.State == "" {
		switch {
		case s.RevokedAt != nil:
			s.State = SessionStateRevoked
		case s.RotatedAt != nil:
			s.State = SessionStateRotated
		default:
			s.State = SessionStateActive
		}
	}
}

// UserMFA stores encrypted TOTP state and Argon2id-hashed single-use recovery codes for a user.
type UserMFA struct {
	UserID                     string     `json:"userId"`
	TOTPSecretEncrypted        string     `json:"-"`
	PendingTOTPSecretEncrypted string     `json:"-"`
	PendingExpiresAt           *time.Time `json:"pendingExpiresAt,omitempty"`
	TOTPState                  string     `json:"totpState"`
	TOTPEnabled                bool       `json:"totpEnabled"`
	TOTPLastUsedStep           int64      `json:"-"`
	RecoveryCodeHashes         []string   `json:"-"`
	UpdatedAt                  time.Time  `json:"updatedAt"`
}

// Normalize ensures RecoveryCodeHashes is non-nil and TOTPState is canonical.
func (m *UserMFA) Normalize() {
	if m.RecoveryCodeHashes == nil {
		m.RecoveryCodeHashes = []string{}
	}
	if m.TOTPState == "" {
		switch {
		case m.TOTPEnabled && m.PendingTOTPSecretEncrypted != "":
			m.TOTPState = TOTPStatePendingRotation
		case m.TOTPEnabled:
			m.TOTPState = TOTPStateEnabled
		case m.PendingTOTPSecretEncrypted != "" || m.TOTPSecretEncrypted != "":
			m.TOTPState = TOTPStatePendingInitial
		default:
			m.TOTPState = TOTPStateUnconfigured
		}
	}
}

// WebAuthnCredential stores a registered FIDO2/Passkey credential for a user.
type WebAuthnCredential struct {
	ID            string     `json:"id"`
	UserID        string     `json:"userId"`
	CredentialID  string     `json:"credentialId"`
	Label         string     `json:"label"`
	PublicKeySPKI string     `json:"-"`
	SignCount     uint32     `json:"signCount"`
	CreatedAt     time.Time  `json:"createdAt"`
	LastUsedAt    *time.Time `json:"lastUsedAt,omitempty"`
}

// AuditLog is an immutable security and content activity log record.
type AuditLog struct {
	ID             string          `json:"id"`
	OrganizationID string          `json:"organizationId"`
	SiteID         string          `json:"siteId,omitempty"`
	ActorKind      ActorKind       `json:"actorKind"`
	ActorID        string          `json:"actorId"`
	ActorName      string          `json:"actorName"`
	Action         string          `json:"action"`
	ResourceType   string          `json:"resourceType"`
	ResourceID     string          `json:"resourceId,omitempty"`
	DiffSummary    json.RawMessage `json:"diffSummary"`
	IPAddress      string          `json:"ipAddress,omitempty"`
	UserAgent      string          `json:"userAgent,omitempty"`
	IdempotencyKey string          `json:"idempotencyKey,omitempty"`
	CreatedAt      time.Time       `json:"createdAt"`
}

// Normalize ensures DiffSummary is always valid JSON.
func (a *AuditLog) Normalize() {
	if len(a.DiffSummary) == 0 {
		a.DiffSummary = json.RawMessage("{}")
	}
}
