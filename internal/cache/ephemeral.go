package cache

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	defaultMaxEphemeralEntries = 4096
	redisEphemeralKeyPrefix    = "overtcms:{ephemeral}:"
	defaultEphemeralOpTimeout  = 2 * time.Second

	ephemeralNamespaceDefault  = "default"
	ephemeralNamespaceMFA      = "mfa"
	ephemeralNamespaceOIDC     = "oidc"
	ephemeralNamespaceWebAuthn = "webauthn"
	ephemeralNamespaceCollab   = "collab"
)

func ephemeralNamespaceForKey(key string) string {
	switch {
	case strings.HasPrefix(key, "mfa:"):
		return ephemeralNamespaceMFA
	case strings.HasPrefix(key, "oidc:"):
		return ephemeralNamespaceOIDC
	case strings.HasPrefix(key, "webauthn:"):
		return ephemeralNamespaceWebAuthn
	case strings.HasPrefix(key, "collab:"):
		return ephemeralNamespaceCollab
	default:
		return ephemeralNamespaceDefault
	}
}

var (
	// ErrEphemeralCapacityExceeded is returned by bounded EphemeralStore implementations
	// when a namespace partition is full of unexpired entries and refuses to evict live security state.
	ErrEphemeralCapacityExceeded = errors.New("cache: ephemeral store capacity exceeded")
)

// EphemeralStore provides TTL-bounded key-value and atomic single-use operations
// for multi-node HA ephemeral auth/replay state (WebAuthn challenges, OIDC state, MFA JTIs).
type EphemeralStore interface {
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	SetNX(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error)
	Get(ctx context.Context, key string) ([]byte, bool, error)
	GetDel(ctx context.Context, key string) ([]byte, bool, error)
	CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error)
	Delete(ctx context.Context, key string) error
	Close() error
}

var (
	_ EphemeralStore = (*MemoryEphemeralStore)(nil)
	_ EphemeralStore = (*RedisEphemeralStore)(nil)
)

type memEphemeralEntry struct {
	value     []byte
	expiresAt time.Time
}

type ephemeralPartition struct {
	entries        map[string]memEphemeralEntry
	peakEntries    int
	earliestExpiry time.Time
}

// MemoryEphemeralStore is a concurrency-safe, bounded, TTL-aware in-memory EphemeralStore.
// Capacity is partitioned by key prefix namespace ("mfa:", "oidc:", "webauthn:", "collab:", and default),
// with each namespace bounded independently by maxEntries and failing closed with
// ErrEphemeralCapacityExceeded so floods in one namespace (e.g. unauthenticated OIDC login starts)
// can never exhaust or evict live security state in another namespace (e.g. MFA JTI replay guards).
type MemoryEphemeralStore struct {
	mu         sync.Mutex
	maxEntries int
	now        func() time.Time
	partitions map[string]*ephemeralPartition
}

// NewMemoryEphemeralStore creates a bounded in-memory EphemeralStore using wall-clock UTC time.
func NewMemoryEphemeralStore(maxEntries int) *MemoryEphemeralStore {
	return NewMemoryEphemeralStoreWithClock(maxEntries, nil)
}

// NewMemoryEphemeralStoreWithClock creates a bounded in-memory EphemeralStore with an injectable clock.
func NewMemoryEphemeralStoreWithClock(maxEntries int, nowFn func() time.Time) *MemoryEphemeralStore {
	if maxEntries <= 0 {
		maxEntries = defaultMaxEphemeralEntries
	}
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &MemoryEphemeralStore{
		maxEntries: maxEntries,
		now:        nowFn,
		partitions: make(map[string]*ephemeralPartition),
	}
}

func (s *MemoryEphemeralStore) maxPerNamespace() int {
	if s.maxEntries <= 0 {
		return defaultMaxEphemeralEntries
	}
	return s.maxEntries
}

func (s *MemoryEphemeralStore) nowUTC() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func (s *MemoryEphemeralStore) getPartitionLocked(key string, create bool) *ephemeralPartition {
	ns := ephemeralNamespaceForKey(key)
	if s.partitions == nil {
		if !create {
			return nil
		}
		s.partitions = make(map[string]*ephemeralPartition)
	}
	p := s.partitions[ns]
	if p == nil && create {
		p = &ephemeralPartition{
			entries: make(map[string]memEphemeralEntry),
		}
		s.partitions[ns] = p
	}
	return p
}

func prunePartitionLocked(p *ephemeralPartition, now time.Time) {
	if p == nil || len(p.entries) == 0 {
		return
	}
	// earliestExpiry is a conservative lower bound on all entry expirations in p;
	// if it is strictly after now, zero entries in this partition can be expired.
	if !p.earliestExpiry.IsZero() && p.earliestExpiry.After(now) {
		return
	}
	var nextEarliest time.Time
	for k, ent := range p.entries {
		if !ent.expiresAt.After(now) {
			delete(p.entries, k)
			continue
		}
		if nextEarliest.IsZero() || ent.expiresAt.Before(nextEarliest) {
			nextEarliest = ent.expiresAt
		}
	}
	p.earliestExpiry = nextEarliest
	p.entries = compactMapIfSparse(p.entries, &p.peakEntries)
}

func (s *MemoryEphemeralStore) Set(_ context.Context, key string, value []byte, ttl time.Duration) error {
	if key == "" {
		return errors.New("cache: ephemeral key must not be empty")
	}
	if ttl <= 0 {
		return errors.New("cache: ephemeral ttl must be positive")
	}
	now := s.nowUTC()
	exp := now.Add(ttl)

	s.mu.Lock()
	defer s.mu.Unlock()

	p := s.getPartitionLocked(key, true)
	prunePartitionLocked(p, now)
	if _, exists := p.entries[key]; !exists && len(p.entries) >= s.maxPerNamespace() {
		return ErrEphemeralCapacityExceeded
	}
	p.entries[key] = memEphemeralEntry{
		value:     cloneBytes(value),
		expiresAt: exp,
	}
	if p.earliestExpiry.IsZero() || exp.Before(p.earliestExpiry) {
		p.earliestExpiry = exp
	}
	if len(p.entries) > p.peakEntries {
		p.peakEntries = len(p.entries)
	}
	return nil
}

func (s *MemoryEphemeralStore) SetNX(_ context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	if key == "" {
		return false, errors.New("cache: ephemeral key must not be empty")
	}
	if ttl <= 0 {
		return false, errors.New("cache: ephemeral ttl must be positive")
	}
	now := s.nowUTC()
	exp := now.Add(ttl)

	s.mu.Lock()
	defer s.mu.Unlock()

	p := s.getPartitionLocked(key, true)
	prunePartitionLocked(p, now)
	if ent, exists := p.entries[key]; exists && ent.expiresAt.After(now) {
		return false, nil
	}
	if len(p.entries) >= s.maxPerNamespace() {
		return false, ErrEphemeralCapacityExceeded
	}
	p.entries[key] = memEphemeralEntry{
		value:     cloneBytes(value),
		expiresAt: exp,
	}
	if p.earliestExpiry.IsZero() || exp.Before(p.earliestExpiry) {
		p.earliestExpiry = exp
	}
	if len(p.entries) > p.peakEntries {
		p.peakEntries = len(p.entries)
	}
	return true, nil
}

func (s *MemoryEphemeralStore) Get(_ context.Context, key string) ([]byte, bool, error) {
	if key == "" {
		return nil, false, nil
	}
	now := s.nowUTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	p := s.getPartitionLocked(key, false)
	if p == nil {
		return nil, false, nil
	}
	ent, ok := p.entries[key]
	if !ok {
		return nil, false, nil
	}
	if !ent.expiresAt.After(now) {
		delete(p.entries, key)
		if len(p.entries) == 0 {
			p.earliestExpiry = time.Time{}
		}
		p.entries = compactMapIfSparse(p.entries, &p.peakEntries)
		return nil, false, nil
	}
	return cloneBytes(ent.value), true, nil
}

func (s *MemoryEphemeralStore) GetDel(_ context.Context, key string) ([]byte, bool, error) {
	if key == "" {
		return nil, false, nil
	}
	now := s.nowUTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	p := s.getPartitionLocked(key, false)
	if p == nil {
		return nil, false, nil
	}
	ent, ok := p.entries[key]
	if !ok {
		return nil, false, nil
	}
	delete(p.entries, key)
	if len(p.entries) == 0 {
		p.earliestExpiry = time.Time{}
	}
	p.entries = compactMapIfSparse(p.entries, &p.peakEntries)
	if !ent.expiresAt.After(now) {
		return nil, false, nil
	}
	return cloneBytes(ent.value), true, nil
}

func (s *MemoryEphemeralStore) CompareAndDelete(_ context.Context, key string, expected []byte) (bool, error) {
	if key == "" {
		return false, nil
	}
	now := s.nowUTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	p := s.getPartitionLocked(key, false)
	if p == nil {
		return false, nil
	}
	ent, ok := p.entries[key]
	if !ok {
		return false, nil
	}
	if !ent.expiresAt.After(now) {
		delete(p.entries, key)
		if len(p.entries) == 0 {
			p.earliestExpiry = time.Time{}
		}
		p.entries = compactMapIfSparse(p.entries, &p.peakEntries)
		return false, nil
	}
	if !bytes.Equal(ent.value, expected) {
		return false, nil
	}
	delete(p.entries, key)
	if len(p.entries) == 0 {
		p.earliestExpiry = time.Time{}
	}
	p.entries = compactMapIfSparse(p.entries, &p.peakEntries)
	return true, nil
}

func (s *MemoryEphemeralStore) Delete(_ context.Context, key string) error {
	if key == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.getPartitionLocked(key, false)
	if p == nil {
		return nil
	}
	delete(p.entries, key)
	if len(p.entries) == 0 {
		p.earliestExpiry = time.Time{}
	}
	p.entries = compactMapIfSparse(p.entries, &p.peakEntries)
	return nil
}

func (s *MemoryEphemeralStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.partitions = make(map[string]*ephemeralPartition)
	return nil
}

// ephemeralGetDelScript atomically fetches and deletes KEYS[1] in a single round-trip
// via EVALSHA/EVAL for universal compatibility across Redis, Valkey, and miniredis.
var ephemeralGetDelScript = redis.NewScript(`
local v = redis.call('GET', KEYS[1])
if v == false then
	return nil
end
redis.call('DEL', KEYS[1])
return v
`)

var ephemeralCompareAndDeleteScript = redis.NewScript(`
local v = redis.call('GET', KEYS[1])
if v == false or v ~= ARGV[1] then
	return 0
end
redis.call('DEL', KEYS[1])
return 1
`)

// RedisEphemeralStore implements EphemeralStore backed by go-redis UniversalClient.
type RedisEphemeralStore struct {
	client redis.UniversalClient
}

// NewRedisEphemeralStore wraps a redis.UniversalClient as an EphemeralStore.
func NewRedisEphemeralStore(client redis.UniversalClient) *RedisEphemeralStore {
	return &RedisEphemeralStore{client: client}
}

func (s *RedisEphemeralStore) opCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, defaultEphemeralOpTimeout)
}

func clampTTLMs(ttl time.Duration) int64 {
	ms := ttl.Milliseconds()
	if ms < 1 {
		return 1
	}
	return ms
}

func (s *RedisEphemeralStore) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if s == nil || s.client == nil {
		return ErrRedisClosed
	}
	if key == "" {
		return errors.New("cache: ephemeral key must not be empty")
	}
	if ttl <= 0 {
		return errors.New("cache: ephemeral ttl must be positive")
	}
	opCtx, cancel := s.opCtx(ctx)
	defer cancel()
	return s.client.Do(opCtx, "SET", redisEphemeralKeyPrefix+key, value, "PX", clampTTLMs(ttl)).Err()
}

func (s *RedisEphemeralStore) SetNX(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	if s == nil || s.client == nil {
		return false, ErrRedisClosed
	}
	if key == "" {
		return false, errors.New("cache: ephemeral key must not be empty")
	}
	if ttl <= 0 {
		return false, errors.New("cache: ephemeral ttl must be positive")
	}
	opCtx, cancel := s.opCtx(ctx)
	defer cancel()
	err := s.client.Do(opCtx, "SET", redisEphemeralKeyPrefix+key, value, "NX", "PX", clampTTLMs(ttl)).Err()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (s *RedisEphemeralStore) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if s == nil || s.client == nil {
		return nil, false, ErrRedisClosed
	}
	if key == "" {
		return nil, false, nil
	}
	opCtx, cancel := s.opCtx(ctx)
	defer cancel()
	raw, err := s.client.Get(opCtx, redisEphemeralKeyPrefix+key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

func (s *RedisEphemeralStore) GetDel(ctx context.Context, key string) ([]byte, bool, error) {
	if s == nil || s.client == nil {
		return nil, false, ErrRedisClosed
	}
	if key == "" {
		return nil, false, nil
	}
	opCtx, cancel := s.opCtx(ctx)
	defer cancel()
	raw, err := ephemeralGetDelScript.Run(opCtx, s.client, []string{redisEphemeralKeyPrefix + key}).Text()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return []byte(raw), true, nil
}

func (s *RedisEphemeralStore) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if s == nil || s.client == nil {
		return false, ErrRedisClosed
	}
	if key == "" {
		return false, nil
	}
	opCtx, cancel := s.opCtx(ctx)
	defer cancel()
	n, err := ephemeralCompareAndDeleteScript.Run(opCtx, s.client, []string{redisEphemeralKeyPrefix + key}, string(expected)).Int()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (s *RedisEphemeralStore) Delete(ctx context.Context, key string) error {
	if s == nil || s.client == nil {
		return ErrRedisClosed
	}
	if key == "" {
		return nil
	}
	opCtx, cancel := s.opCtx(ctx)
	defer cancel()
	return s.client.Del(opCtx, redisEphemeralKeyPrefix+key).Err()
}

// Close is a no-op because RedisEphemeralStore does not own the lifecycle of its shared RedisClient.
func (s *RedisEphemeralStore) Close() error {
	return nil
}

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
