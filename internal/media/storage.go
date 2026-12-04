package media

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"
)

// PresignedUpload describes a time-limited direct upload target returned to a client.
type PresignedUpload struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Expires time.Time         `json:"expiresAt"`
}

// StorageDriver is the pluggable object storage contract implemented by LocalStorage and S3Storage.
type StorageDriver interface {
	Driver() string
	Put(ctx context.Context, key string, data []byte, contentType string) error
	PutStream(ctx context.Context, key string, r io.Reader, size int64, contentType string) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	ReadHead(ctx context.Context, key string, maxBytes int64) ([]byte, error)
	Stat(ctx context.Context, key string) (int64, error)
	Delete(ctx context.Context, key string) error
	PresignPut(ctx context.Context, key string, contentType string, maxBytes int64, ttl time.Duration) (*PresignedUpload, error)
}

// StagingStorage is an optional interface implemented by storage drivers that support
// copying objects (e.g., promoting verified staged uploads to their final storage key).
type StagingStorage interface {
	CopyObject(ctx context.Context, srcKey, dstKey string) error
}

// MetadataStagingStorage extends StagingStorage with explicit metadata replacement
// so untrusted client-supplied S3 headers are never copied onto promoted objects.
type MetadataStagingStorage interface {
	StagingStorage
	CopyObjectWithMetadata(ctx context.Context, srcKey, dstKey, contentType, contentDisposition string) error
}

// RangeObject holds a streamed object or byte-range response from a RangeStorage backend.
type RangeObject struct {
	Body          io.ReadCloser
	StatusCode    int
	ContentRange  string
	ContentLength int64
	ContentType   string
	ETag          string
}

// RangeStorage is an optional interface implemented by storage drivers (such as S3Storage)
// that support forwarding HTTP Range headers directly to the backing object store.
type RangeStorage interface {
	GetRange(ctx context.Context, key, rangeHeader string) (*RangeObject, error)
}

// ValidateStorageKey verifies that key is safe against path traversal, empty segments, and control characters.
func ValidateStorageKey(key string) error {
	if key == "" {
		return fmt.Errorf("%w: key must not be empty", ErrInvalidKey)
	}
	if strings.HasPrefix(key, "/") || strings.ContainsRune(key, '\\') || strings.ContainsRune(key, '\x00') {
		return fmt.Errorf("%w: unsafe characters in key %q", ErrInvalidKey, key)
	}
	parts := strings.Split(key, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return fmt.Errorf("%w: invalid path segment in key %q", ErrInvalidKey, key)
		}
		for i := 0; i < len(p); i++ {
			if p[i] < 0x20 || p[i] == 0x7F {
				return fmt.Errorf("%w: control character in key %q", ErrInvalidKey, key)
			}
		}
	}
	return nil
}

// ValidateSiteStorageKey verifies that key is safe and strictly scoped to siteID
// ("<siteID>/..." or, when allowStaging is true, "_staging/<siteID>/...").
func ValidateSiteStorageKey(siteID, key string, allowStaging bool) error {
	if err := ValidateStorageKey(key); err != nil {
		return err
	}
	siteID = strings.TrimSpace(siteID)
	if siteID == "" || strings.ContainsAny(siteID, "/\\") {
		return fmt.Errorf("%w: invalid site id %q", ErrInvalidKey, siteID)
	}
	if strings.HasPrefix(key, siteID+"/") {
		return nil
	}
	if allowStaging && strings.HasPrefix(key, "_staging/"+siteID+"/") {
		return nil
	}
	return fmt.Errorf("%w: key %q is outside site %q scope", ErrInvalidKey, key, siteID)
}

// ValidateSiteQuarantineKey verifies that key is a safe server-private quarantine key
// strictly scoped to "quarantine/<siteID>/...".
func ValidateSiteQuarantineKey(siteID, key string) error {
	if err := ValidateStorageKey(key); err != nil {
		return err
	}
	siteID = strings.TrimSpace(siteID)
	if siteID == "" || strings.ContainsAny(siteID, "/\\") {
		return fmt.Errorf("%w: invalid site id %q", ErrInvalidKey, siteID)
	}
	if strings.HasPrefix(key, "quarantine/"+siteID+"/") {
		return nil
	}
	return fmt.Errorf("%w: quarantine key %q is outside site %q scope", ErrInvalidKey, key, siteID)
}
