package domain

import (
	"fmt"
	"time"
)

// MediaStatus represents the lifecycle state of a MediaAsset.
// Aliased to string to remain 100% compatible with existing string fields and callers.
type MediaStatus = string

// Media asset lifecycle status constants.
const (
	MediaStatusPendingUpload MediaStatus = "pending_upload"
	MediaStatusUploaded      MediaStatus = "uploaded"
	MediaStatusProcessing    MediaStatus = "processing"
	MediaStatusReady         MediaStatus = "ready"
	MediaStatusFailed        MediaStatus = "failed"
)

// Canonical media kind constants.
const (
	MediaKindImage    = "image"
	MediaKindAudio    = "audio"
	MediaKindVideo    = "video"
	MediaKindDocument = "document"
)

// IsValidMediaStatus reports whether s is a canonical MediaAsset lifecycle status.
func IsValidMediaStatus(s MediaStatus) bool {
	switch s {
	case MediaStatusPendingUpload,
		MediaStatusUploaded,
		MediaStatusProcessing,
		MediaStatusReady,
		MediaStatusFailed:
		return true
	default:
		return false
	}
}

// IsValidMediaKind reports whether k is a canonical MediaAsset kind.
func IsValidMediaKind(k string) bool {
	switch k {
	case MediaKindImage, MediaKindAudio, MediaKindVideo, MediaKindDocument:
		return true
	default:
		return false
	}
}

// CanTransitionMediaStatus enforces the canonical MediaAsset lifecycle transition table:
//   - pending_upload -> uploaded | processing | failed
//   - uploaded       -> processing | failed
//   - processing     -> ready | failed
//   - ready          -> ready (editorial metadata / ephemeral promotion only)
//   - failed         -> (terminal; delete only)
func CanTransitionMediaStatus(from, to MediaStatus) bool {
	switch from {
	case MediaStatusPendingUpload:
		return to == MediaStatusUploaded || to == MediaStatusProcessing || to == MediaStatusFailed
	case MediaStatusUploaded:
		return to == MediaStatusProcessing || to == MediaStatusFailed
	case MediaStatusProcessing:
		return to == MediaStatusReady || to == MediaStatusFailed
	case MediaStatusReady:
		return to == MediaStatusReady
	case MediaStatusFailed:
		return false
	default:
		return false
	}
}

// ValidateMediaTransition returns an error if transitioning from -> to is not allowed.
func ValidateMediaTransition(from, to MediaStatus) error {
	if !IsValidMediaStatus(from) {
		return fmt.Errorf("domain: unknown source media status %q", from)
	}
	if !IsValidMediaStatus(to) {
		return fmt.Errorf("domain: unknown target media status %q", to)
	}
	if !CanTransitionMediaStatus(from, to) {
		return fmt.Errorf("domain: invalid media status transition %q -> %q", from, to)
	}
	return nil
}

// FocalPoint specifies normalized [0, 1] focal coordinates for smart image cropping.
type FocalPoint struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

// MediaAsset represents a stored media file and its verified metadata.
type MediaAsset struct {
	ID                  string      `json:"id"`
	SiteID              string      `json:"siteId"`
	SHA256              string      `json:"sha256,omitempty"`
	Kind                string      `json:"kind"`
	MIMEType            string      `json:"mimeType"`
	Extension           string      `json:"extension"`
	Filename            string      `json:"filename"`
	ByteSize            int64       `json:"byteSize"`
	Width               int         `json:"width,omitempty"`
	Height              int         `json:"height,omitempty"`
	DurationMs          int64       `json:"durationMs,omitempty"`
	FocalPoint          *FocalPoint `json:"focalPoint,omitempty"`
	StorageKey          string      `json:"storageKey"`
	QuarantineKey       string      `json:"-"`
	URL                 string      `json:"url"`
	Status              string      `json:"status"`
	ProcessingStartedAt *time.Time  `json:"-"`
	Version             int64       `json:"version,omitempty"`
	DefaultAlt          string      `json:"defaultAlt,omitempty"`
	DefaultCaption      string      `json:"defaultCaption,omitempty"`
	DefaultTitle        string      `json:"defaultTitle,omitempty"`
	Credit              string      `json:"credit,omitempty"`
	IsEphemeral         bool        `json:"isEphemeral"`
	ExpiresAt           *time.Time  `json:"expiresAt,omitempty"`
	CreatedBy           Actor       `json:"createdBy"`
	CreatedAt           time.Time   `json:"createdAt"`
	UpdatedAt           time.Time   `json:"updatedAt"`
}

// EntryMediaRefRow records one normalized reference from an entry field (or rich_html body)
// to a MediaAsset, enabling O(1) media-in-use checks.
type EntryMediaRefRow struct {
	SiteID       string `json:"siteId"`
	EntryID      string `json:"entryId"`
	FieldKey     string `json:"fieldKey"`
	MediaAssetID string `json:"mediaAssetId"`
	Kind         string `json:"kind"`
	Snapshot     string `json:"snapshot,omitempty"`
}
