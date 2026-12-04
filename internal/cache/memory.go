package cache

import (
	"container/list"
	"context"
	"sync"
	"time"
)

var (
	_ DeliveryCache          = (*MemoryDeliveryCache)(nil)
	_ VersionedDeliveryCache = (*MemoryDeliveryCache)(nil)
	_ ReadOnlyDeliveryCache  = (*MemoryDeliveryCache)(nil)
)

const (
	defaultMaxMemoryCacheEntries = 2048
	defaultMaxMemoryCacheBytes   = 64 << 20 // 64 MiB
	maxMemoryTagVersions         = 50000
	mapCompactEmptyMinPeak       = 256
	mapCompactSparseMinPeak      = 1024
)

func shouldCompactMap(peak, current int) bool {
	return (peak >= mapCompactEmptyMinPeak && current == 0) ||
		(peak >= mapCompactSparseMinPeak && current <= peak/4)
}

func compactMapIfSparse[K comparable, V any](m map[K]V, peak *int) map[K]V {
	if m == nil || !shouldCompactMap(*peak, len(m)) {
		return m
	}
	rebuilt := make(map[K]V, len(m))
	for k, v := range m {
		rebuilt[k] = v
	}
	*peak = len(rebuilt)
	return rebuilt
}

type memEntry struct {
	key       string
	resp      CachedResponse
	expiresAt time.Time
	sizeBytes int64
	elem      *list.Element
}

// MemoryDeliveryCache is a concurrency-safe bounded in-memory L2 DeliveryCache
// with O(1) LRU eviction, entry and byte-size bounds, and Surrogate-Key tag invalidation.
type MemoryDeliveryCache struct {
	mu            sync.Mutex
	maxEntries    int
	maxBytes      int64
	curBytes      int64
	now           func() time.Time
	entries       map[string]*memEntry
	peakEntries   int
	lru           *list.List
	tagIndex      map[string]map[string]struct{}
	peakTags      int
	tagVersions   map[string]int64
	tagLastMutSeq map[string]int64
	globalGen     int64
	mutationSeq   int64
	resetSeq      int64
}

// NewMemoryDeliveryCache creates a bounded in-memory L2 cache.
func NewMemoryDeliveryCache(maxEntries int) *MemoryDeliveryCache {
	return NewMemoryDeliveryCacheWithClock(maxEntries, nil)
}

// NewMemoryDeliveryCacheWithClock creates a bounded in-memory L2 cache with an injectable clock.
func NewMemoryDeliveryCacheWithClock(maxEntries int, nowFn func() time.Time) *MemoryDeliveryCache {
	return NewMemoryDeliveryCacheWithLimits(maxEntries, defaultMaxMemoryCacheBytes, nowFn)
}

// NewMemoryDeliveryCacheWithLimits creates a bounded in-memory L2 cache with explicit entry and byte limits.
func NewMemoryDeliveryCacheWithLimits(maxEntries int, maxBytes int64, nowFn func() time.Time) *MemoryDeliveryCache {
	if maxEntries <= 0 {
		maxEntries = defaultMaxMemoryCacheEntries
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxMemoryCacheBytes
	}
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &MemoryDeliveryCache{
		maxEntries:    maxEntries,
		maxBytes:      maxBytes,
		now:           nowFn,
		entries:       make(map[string]*memEntry),
		lru:           list.New(),
		tagIndex:      make(map[string]map[string]struct{}),
		tagVersions:   make(map[string]int64),
		tagLastMutSeq: make(map[string]int64),
	}
}

func (c *MemoryDeliveryCache) getEntry(key string) (*memEntry, bool) {
	if key == "" {
		return nil, false
	}
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()

	ent, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	if !ent.expiresAt.IsZero() && !now.Before(ent.expiresAt) {
		c.deleteLocked(key)
		c.compactLocked()
		return nil, false
	}
	c.lru.MoveToFront(ent.elem)
	return ent, true
}

func (c *MemoryDeliveryCache) Get(_ context.Context, key string) (*CachedResponse, bool) {
	ent, ok := c.getEntry(key)
	if !ok {
		return nil, false
	}
	cp := cloneCachedResponse(ent.resp)
	return &cp, true
}

// GetReadOnly returns a direct read-only pointer to the immutable cached response without
// cloning Body or SurrogateKeys. Callers MUST NOT mutate the returned struct or slices.
func (c *MemoryDeliveryCache) GetReadOnly(_ context.Context, key string) (*CachedResponse, bool) {
	ent, ok := c.getEntry(key)
	if !ok {
		return nil, false
	}
	return &ent.resp, true
}

func (c *MemoryDeliveryCache) Set(_ context.Context, key string, resp CachedResponse, ttl time.Duration) {
	if key == "" || ttl <= 0 {
		return
	}
	now := c.now()
	cp := cloneCachedResponse(resp)
	size := estimateCachedResponseBytes(key, cp)

	c.mu.Lock()
	defer c.mu.Unlock()

	if size > c.maxBytes {
		c.deleteLocked(key)
		return
	}
	c.setLocked(key, cp, now, ttl, size)
}

func (c *MemoryDeliveryCache) SnapshotTagVersions(_ context.Context, tags []string) map[string]int64 {
	snap := make(map[string]int64, len(tags)+1)
	if c == nil {
		return snap
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Record the pre-read global mutation sequence under "" so SetWithTagVersions can detect
	// invalidations of dynamically discovered Surrogate-Keys (e.g. expanded references) that
	// were not known at snapshot time.
	snap[""] = c.mutationSeq
	for _, tag := range tags {
		if tag == "" {
			continue
		}
		snap[tag] = c.currentTagVersionLocked(tag)
	}
	return snap
}

func (c *MemoryDeliveryCache) SetWithTagVersions(_ context.Context, key string, resp CachedResponse, ttl time.Duration, tagVersions map[string]int64) error {
	if c == nil || key == "" || ttl <= 0 {
		return nil
	}
	// Do not cache tagged responses when no pre-read snapshot was provided.
	if tagVersions == nil && len(resp.SurrogateKeys) > 0 {
		return nil
	}
	now := c.now()
	cp := cloneCachedResponse(resp)
	size := estimateCachedResponseBytes(key, cp)

	c.mu.Lock()
	defer c.mu.Unlock()

	if size > c.maxBytes {
		c.deleteLocked(key)
		return nil
	}

	for tag, snapVer := range tagVersions {
		if tag == "" {
			continue
		}
		if c.currentTagVersionLocked(tag) != snapVer {
			return nil
		}
	}

	// Verify dynamically discovered Surrogate-Keys (absent from baseline tagVersions) were
	// not invalidated after SnapshotTagVersions ran.
	if snapSeq, hasSeq := tagVersions[""]; hasSeq {
		for _, tag := range cp.SurrogateKeys {
			if tag == "" {
				continue
			}
			if _, explicitlySnapshotted := tagVersions[tag]; explicitlySnapshotted {
				continue
			}
			if snapSeq < c.resetSeq || c.tagLastMutSeq[tag] > snapSeq {
				return nil
			}
		}
	}

	c.setLocked(key, cp, now, ttl, size)
	return nil
}

func (c *MemoryDeliveryCache) setLocked(key string, cp CachedResponse, now time.Time, ttl time.Duration, size int64) {
	if _, exists := c.entries[key]; exists {
		c.deleteLocked(key)
	}

	// Evict least-recently-used entries in O(1) until within entry and byte limits.
	for len(c.entries) >= c.maxEntries || c.curBytes+size > c.maxBytes {
		back := c.lru.Back()
		if back == nil {
			break
		}
		evictKey, _ := back.Value.(string)
		c.deleteLocked(evictKey)
	}

	elem := c.lru.PushFront(key)
	c.entries[key] = &memEntry{
		key:       key,
		resp:      cp,
		expiresAt: now.Add(ttl),
		sizeBytes: size,
		elem:      elem,
	}
	if len(c.entries) > c.peakEntries {
		c.peakEntries = len(c.entries)
	}
	c.curBytes += size

	for _, tag := range cp.SurrogateKeys {
		if tag == "" {
			continue
		}
		keys, ok := c.tagIndex[tag]
		if !ok {
			keys = make(map[string]struct{})
			c.tagIndex[tag] = keys
		}
		keys[key] = struct{}{}
	}
	if len(c.tagIndex) > c.peakTags {
		c.peakTags = len(c.tagIndex)
	}
}

func (c *MemoryDeliveryCache) InvalidateTags(_ context.Context, tags []string) error {
	if len(tags) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	toDelete := make([]string, 0)
	seen := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		if tag == "" {
			continue
		}
		if _, dup := seen[tag]; dup {
			continue
		}
		seen[tag] = struct{}{}

		c.bumpTagVersionLocked(tag)

		keys, ok := c.tagIndex[tag]
		if !ok {
			continue
		}
		for k := range keys {
			toDelete = append(toDelete, k)
		}
	}
	for _, k := range toDelete {
		c.deleteLocked(k)
	}
	c.compactLocked()
	return nil
}

func (c *MemoryDeliveryCache) compactLocked() {
	c.entries = compactMapIfSparse(c.entries, &c.peakEntries)
	c.tagIndex = compactMapIfSparse(c.tagIndex, &c.peakTags)
}

func (c *MemoryDeliveryCache) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[string]*memEntry)
	c.peakEntries = 0
	c.lru = list.New()
	c.tagIndex = make(map[string]map[string]struct{})
	c.peakTags = 0
	c.advanceGlobalGenLocked()
	c.curBytes = 0
	return nil
}

func (c *MemoryDeliveryCache) currentTagVersionLocked(tag string) int64 {
	if v, ok := c.tagVersions[tag]; ok {
		return v
	}
	return c.globalGen
}

func (c *MemoryDeliveryCache) bumpTagVersionLocked(tag string) {
	if c.tagVersions == nil {
		c.tagVersions = make(map[string]int64)
	}
	if c.tagLastMutSeq == nil {
		c.tagLastMutSeq = make(map[string]int64)
	}
	if _, exists := c.tagVersions[tag]; !exists && len(c.tagVersions) >= maxMemoryTagVersions {
		c.advanceGlobalGenLocked()
	}
	c.mutationSeq++
	c.tagVersions[tag] = c.currentTagVersionLocked(tag) + 1
	c.tagLastMutSeq[tag] = c.mutationSeq
}

func (c *MemoryDeliveryCache) advanceGlobalGenLocked() {
	maxVer := c.globalGen
	for _, v := range c.tagVersions {
		if v > maxVer {
			maxVer = v
		}
	}
	c.mutationSeq++
	c.resetSeq = c.mutationSeq
	c.globalGen = maxVer + 1
	c.tagVersions = make(map[string]int64)
	c.tagLastMutSeq = make(map[string]int64)
}

func (c *MemoryDeliveryCache) deleteLocked(key string) {
	ent, ok := c.entries[key]
	if !ok {
		return
	}
	delete(c.entries, key)
	if ent.elem != nil {
		c.lru.Remove(ent.elem)
	}
	c.curBytes -= ent.sizeBytes
	if c.curBytes < 0 {
		c.curBytes = 0
	}
	for _, tag := range ent.resp.SurrogateKeys {
		if set, exists := c.tagIndex[tag]; exists {
			delete(set, key)
			if len(set) == 0 {
				delete(c.tagIndex, tag)
			}
		}
	}
}

func estimateCachedResponseBytes(key string, resp CachedResponse) int64 {
	n := int64(len(key) + len(resp.Body) + len(resp.ContentType) + len(resp.ETag) + len(resp.CacheControl))
	for _, tag := range resp.SurrogateKeys {
		n += int64(len(tag))
	}
	return n
}

func cloneCachedResponse(in CachedResponse) CachedResponse {
	out := in
	if in.Body != nil {
		out.Body = make([]byte, len(in.Body))
		copy(out.Body, in.Body)
	}
	if in.SurrogateKeys != nil {
		out.SurrogateKeys = make([]string, len(in.SurrogateKeys))
		copy(out.SurrogateKeys, in.SurrogateKeys)
	}
	return out
}
