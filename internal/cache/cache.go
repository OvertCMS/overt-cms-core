package cache

import (
	"context"
	"time"
)

// CachedResponse holds a serialized public Delivery Plane HTTP response cached by Surrogate-Key tags.
type CachedResponse struct {
	Status        int      `json:"status"`
	ContentType   string   `json:"contentType"`
	ETag          string   `json:"etag,omitempty"`
	SurrogateKeys []string `json:"surrogateKeys,omitempty"`
	CacheControl  string   `json:"cacheControl,omitempty"`
	Body          []byte   `json:"body"`
}

// DeliveryCache defines the pluggable L2 cache contract for public Delivery Plane responses.
type DeliveryCache interface {
	Get(ctx context.Context, key string) (*CachedResponse, bool)
	Set(ctx context.Context, key string, resp CachedResponse, ttl time.Duration)
	InvalidateTags(ctx context.Context, tags []string) error
	Close() error
}

// VersionedDeliveryCache is an optional extension implemented by caches that snapshot
// tag versions BEFORE computing a response so concurrent InvalidateTags calls during
// DB reads cannot be overwritten by stale responses.
type VersionedDeliveryCache interface {
	SnapshotTagVersions(ctx context.Context, tags []string) map[string]int64
	SetWithTagVersions(ctx context.Context, key string, resp CachedResponse, ttl time.Duration, tagVersions map[string]int64) error
}

// ReadOnlyDeliveryCache is an optional zero-copy read extension implemented by in-memory
// caches whose stored CachedResponse values are strictly immutable after insertion.
// Callers MUST NOT mutate the returned *CachedResponse, its Body slice, or its SurrogateKeys slice.
type ReadOnlyDeliveryCache interface {
	GetReadOnly(ctx context.Context, key string) (*CachedResponse, bool)
}
