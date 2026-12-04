package collab

import (
	"hash/fnv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// MaxActiveFieldRunes caps the rune length of a collaborator's activeField label.
	MaxActiveFieldRunes = 120
)

// accessiblePalette provides deterministic, high-contrast Google Docs-style cursor/avatar colors.
var accessiblePalette = []string{
	"#2563EB", // Royal Blue
	"#DC2626", // Crimson
	"#059669", // Emerald
	"#D97706", // Amber
	"#7C3AED", // Violet
	"#DB2777", // Magenta
	"#0891B2", // Cyan
	"#4F46E5", // Indigo
	"#EA580C", // Orange
	"#0D9488", // Teal
	"#9333EA", // Purple
	"#BE123C", // Rose
}

// ColorForUser derives a deterministic, accessible hex color from userID.
func ColorForUser(userID string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(userID))
	idx := int(h.Sum32()) % len(accessiblePalette)
	if idx < 0 {
		idx = -idx
	}
	return accessiblePalette[idx]
}

// PeerIdentity describes the server-verified identity and edit authorization of a collaborator.
type PeerIdentity struct {
	UserID        string `json:"userId"`
	SessionID     string `json:"sessionId,omitempty"`
	Name          string `json:"name"`
	Email         string `json:"email"`
	Role          string `json:"role"`
	AvatarAssetID string `json:"avatarAssetId,omitempty"`
	CanEdit       bool   `json:"canEdit"`
}

// EditorPresence describes an active collaborator in an entry room (deduplicated across tabs).
type EditorPresence struct {
	UserID        string    `json:"userId"`
	Name          string    `json:"name"`
	Email         string    `json:"email"`
	Role          string    `json:"role"`
	AvatarAssetID string    `json:"avatarAssetId,omitempty"`
	Color         string    `json:"color"`
	CanEdit       bool      `json:"canEdit"`
	ActiveField   string    `json:"activeField,omitempty"`
	Tabs          int       `json:"tabs"`
	ConnectedAt   time.Time `json:"connectedAt"`
	LastSeenAt    time.Time `json:"lastSeenAt"`
}

// EventActor identifies the principal that performed an authoritative entry mutation.
type EventActor struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// EntrySavedEvent is broadcast over WebSocket text frames whenever an entry or singleton
// is persisted via Core Engine (from Admin Plane, Agent Plane, MCP, or Batch).
type EntrySavedEvent struct {
	Type      string     `json:"type"`
	EntryID   string     `json:"entryId"`
	PostType  string     `json:"postType"`
	Version   int        `json:"version"`
	ETag      string     `json:"etag"`
	Status    string     `json:"status"`
	Actor     EventActor `json:"actor"`
	UpdatedAt time.Time  `json:"updatedAt"`
}

// RoomMeta provides the authoritative entry metadata sent in the welcome message on join.
type RoomMeta struct {
	SiteID       string
	EntryID      string
	EntryVersion int
	EntryETag    string
	EntryStatus  string
}

// SanitizeActiveField trims whitespace, strips ASCII control characters, and bounds
// the field identifier to MaxActiveFieldRunes runes.
func SanitizeActiveField(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	count := 0
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f || !utf8.ValidRune(r) {
			continue
		}
		if count >= MaxActiveFieldRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}
