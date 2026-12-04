package cache

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// Redis Cluster Hash-Tag Trade-off ({cache}):
	//
	// All Delivery Plane L2 cache keys (response envelopes, tag version counters,
	// and the monotonic tag sequence counter) intentionally share the static hash
	// tag {cache}. In Redis/Valkey Cluster mode, multi-key commands (MGET) and Lua
	// scripts (bumpTagVersionsScript, casSetCacheEntryScript) require every key in
	// KEYS[] to map to the same hash slot or the cluster rejects them with
	// -CROSSSLOT. Co-locating these keys under {cache} guarantees single-round-trip
	// atomic multi-tag invalidation and CAS-checked cache writes across arbitrarily
	// many surrogate keys (site, post type, entry, taxonomy, global).
	//
	// Trade-off: pinning all L2 delivery cache keys to one hash slot concentrates
	// delivery cache memory and QPS onto a single primary shard in a multi-shard
	// Redis Cluster rather than horizontally sharding keys across all 16,384 slots.
	// Because Delivery Plane responses are short-TTL JSON envelopes typically
	// front-ended by CDN/edge caching (via Surrogate-Key purges), a single shard
	// comfortably handles high read throughput; deployments whose L2 cache volume
	// outgrows one shard should front Delivery with an edge CDN or partition the
	// hash tag per site (accepting site-scoped invalidation atomicity).
	redisRespKeyPrefix   = "overtcms:{cache}:resp:"
	redisTagVerKeyPrefix = "overtcms:{cache}:tagver:"
	redisTagSeqKey       = "overtcms:{cache}:tagseq"
	redisTagVerTTLSec    = 86400 // 24 hours: outlives 60s delivery TTL by 1440x while preventing immortal key leaks
)

// bumpTagVersionsScript atomically advances the global cache tag sequence (KEYS[1])
// and stamps every invalidated tag key (KEYS[2..N]) with that sequence and a 24h TTL
// in a single atomic round-trip across all tags (via EVALSHA with automatic NOSCRIPT fallback).
var bumpTagVersionsScript = redis.NewScript(`
local seq = redis.call('INCR', KEYS[1])
for i = 2, #KEYS do
	redis.call('SET', KEYS[i], seq, 'EX', tonumber(ARGV[1]))
end
return seq
`)

// casSetCacheEntryScript atomically verifies that ALL tag version keys still match
// their expected versions before storing the cached response envelope.
// KEYS[1] = response cache key
// KEYS[2..N+1] = tag version keys
// ARGV[1] = serialized envelope JSON
// ARGV[2] = ttlSeconds
// ARGV[3..N+2] = expected integer version for each tag key
// Returns 1 if written, 0 if aborted due to stale tag version.
var casSetCacheEntryScript = redis.NewScript(`
for i = 2, #KEYS do
	local cur = tonumber(redis.call('GET', KEYS[i]) or '0')
	local exp = tonumber(ARGV[i + 1])
	if cur ~= exp then
		return 0
	end
end
redis.call('SET', KEYS[1], ARGV[1], 'EX', tonumber(ARGV[2]))
return 1
`)

var (
	_ DeliveryCache          = (*RedisDeliveryCache)(nil)
	_ VersionedDeliveryCache = (*RedisDeliveryCache)(nil)
)

type redisCacheEnvelope struct {
	Response    CachedResponse   `json:"response"`
	TagVersions map[string]int64 `json:"tagVersions,omitempty"`
}

// RedisDeliveryCache is a Redis/Valkey-backed L2 DeliveryCache with O(1) per-tag generation
// counter invalidation (zero unbounded tag sets, zero SMEMBERS/giant DEL, cluster hash-tagged).
// Transient Redis errors on reads fail open (cache miss) so Delivery Plane availability is never degraded.
type RedisDeliveryCache struct {
	client redis.UniversalClient
}

// NewRedisDeliveryCache wraps client as a tag-invalidating DeliveryCache.
func NewRedisDeliveryCache(client *RedisClient) *RedisDeliveryCache {
	if client == nil {
		return &RedisDeliveryCache{}
	}
	return &RedisDeliveryCache{client: client.Universal()}
}

// NewRedisDeliveryCacheFromUniversal wraps a redis.UniversalClient directly as a DeliveryCache.
func NewRedisDeliveryCacheFromUniversal(client redis.UniversalClient) *RedisDeliveryCache {
	return &RedisDeliveryCache{client: client}
}

func (c *RedisDeliveryCache) Get(ctx context.Context, key string) (*CachedResponse, bool) {
	if c == nil || c.client == nil || key == "" {
		return nil, false
	}
	raw, err := c.client.Get(ctx, redisRespKeyPrefix+key).Bytes()
	if err != nil {
		return nil, false
	}
	var env redisCacheEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, false
	}
	if len(env.TagVersions) > 0 {
		tags := make([]string, 0, len(env.TagVersions))
		for tag := range env.TagVersions {
			if tag == "" {
				continue
			}
			tags = append(tags, tag)
		}
		if len(tags) > 0 {
			sort.Strings(tags)

			verKeys := make([]string, len(tags))
			for i, tag := range tags {
				verKeys[i] = redisTagVerKeyPrefix + tag
			}
			vals, err := c.client.MGet(ctx, verKeys...).Result()
			if err != nil || len(vals) != len(verKeys) {
				return nil, false
			}
			for i, tag := range tags {
				curVer, err := parseRedisInt64Value(vals[i])
				if err != nil {
					return nil, false
				}
				if curVer != env.TagVersions[tag] {
					return nil, false
				}
			}
		}
	}
	return &env.Response, true
}

func (c *RedisDeliveryCache) Set(ctx context.Context, key string, resp CachedResponse, ttl time.Duration) {
	tags := uniqueNonEmptyStrings(resp.SurrogateKeys)
	var snap map[string]int64
	if len(tags) > 0 {
		snap = c.SnapshotTagVersions(ctx, tags)
		if snap == nil {
			return
		}
	} else {
		snap = map[string]int64{}
	}
	_ = c.SetWithTagVersions(ctx, key, resp, ttl, snap)
}

func (c *RedisDeliveryCache) SnapshotTagVersions(ctx context.Context, tags []string) map[string]int64 {
	uniq := uniqueNonEmptyStrings(tags)
	snap := make(map[string]int64, len(uniq)+1)
	if c == nil || c.client == nil {
		return snap
	}
	// Always snapshot redisTagSeqKey alongside baseline tags so SetWithTagVersions can
	// detect concurrent invalidations on dynamically discovered Surrogate-Keys.
	verKeys := make([]string, 0, len(uniq)+1)
	verKeys = append(verKeys, redisTagSeqKey)
	for _, tag := range uniq {
		verKeys = append(verKeys, redisTagVerKeyPrefix+tag)
	}
	vals, err := c.client.MGet(ctx, verKeys...).Result()
	if err != nil || len(vals) != len(verKeys) {
		return nil
	}
	seq, err := parseRedisInt64Value(vals[0])
	if err != nil {
		return nil
	}
	snap[""] = seq
	for i, tag := range uniq {
		ver, err := parseRedisInt64Value(vals[i+1])
		if err != nil {
			return nil
		}
		snap[tag] = ver
	}
	return snap
}

func (c *RedisDeliveryCache) SetWithTagVersions(ctx context.Context, key string, resp CachedResponse, ttl time.Duration, snap map[string]int64) error {
	if c == nil || c.client == nil || key == "" || ttl <= 0 {
		return nil
	}

	tags := uniqueNonEmptyStrings(resp.SurrogateKeys)
	// If pre-read tag snapshot failed (snap == nil) and this response has invalidation tags,
	// do NOT cache to avoid poisoning L2 with a pre-invalidation body stamped with post-invalidation versions.
	if snap == nil && len(tags) > 0 {
		return nil
	}
	snapSeq, hasSnapSeq := snap[""]

	var tagVersions map[string]int64
	if len(snap) > 0 || len(tags) > 0 {
		tagVersions = make(map[string]int64, len(snap)+len(tags))
		for tag, ver := range snap {
			if tag != "" {
				tagVersions[tag] = ver
			}
		}
		var missing []string
		for _, tag := range tags {
			if _, ok := tagVersions[tag]; !ok {
				missing = append(missing, tag)
			}
		}
		if len(missing) > 0 {
			verKeys := make([]string, len(missing))
			for i, tag := range missing {
				verKeys[i] = redisTagVerKeyPrefix + tag
			}
			vals, err := c.client.MGet(ctx, verKeys...).Result()
			if err != nil {
				return err
			}
			if len(vals) != len(verKeys) {
				return ErrRedisNil
			}
			for i, tag := range missing {
				ver, err := parseRedisInt64Value(vals[i])
				if err != nil {
					return err
				}
				// If this dynamically discovered tag was invalidated AFTER SnapshotTagVersions
				// ran, abort caching to prevent stale-read poisoning.
				if hasSnapSeq && ver > snapSeq {
					return nil
				}
				tagVersions[tag] = ver
			}
		}
	}

	env := redisCacheEnvelope{
		Response:    resp,
		TagVersions: tagVersions,
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	ttlSec := int64(math.Ceil(ttl.Seconds()))
	if ttlSec < 1 {
		ttlSec = 1
	}
	if len(tagVersions) == 0 {
		return c.client.Set(ctx, redisRespKeyPrefix+key, raw, time.Duration(ttlSec)*time.Second).Err()
	}

	// CAS-check EVERY tag in tagVersions (both baseline snap and dynamically discovered tags)
	// so no invalidation occurring between MGet and SET can poison the cache.
	allTags := make([]string, 0, len(tagVersions))
	for tag := range tagVersions {
		if tag != "" {
			allTags = append(allTags, tag)
		}
	}
	sort.Strings(allTags)
	keys := make([]string, 0, 1+len(allTags))
	keys = append(keys, redisRespKeyPrefix+key)
	args := make([]any, 0, 2+len(allTags))
	args = append(args, string(raw), ttlSec)
	for _, tag := range allTags {
		keys = append(keys, redisTagVerKeyPrefix+tag)
		args = append(args, tagVersions[tag])
	}
	_, err = casSetCacheEntryScript.Run(ctx, c.client, keys, args...).Int64()
	return err
}

// InvalidateTags atomically advances all tag version counters in a single Lua EVALSHA/EVAL
// round-trip and returns any Redis transport or server error to callers.
func (c *RedisDeliveryCache) InvalidateTags(ctx context.Context, tags []string) error {
	if c == nil || c.client == nil || len(tags) == 0 {
		return nil
	}
	uniq := uniqueNonEmptyStrings(tags)
	if len(uniq) == 0 {
		return nil
	}
	keys := make([]string, 0, len(uniq)+1)
	keys = append(keys, redisTagSeqKey)
	for _, tag := range uniq {
		keys = append(keys, redisTagVerKeyPrefix+tag)
	}
	_, err := bumpTagVersionsScript.Run(ctx, c.client, keys, redisTagVerTTLSec).Int64()
	return err
}

// Close is a no-op because RedisDeliveryCache does not own the lifecycle of its shared RedisClient.
func (c *RedisDeliveryCache) Close() error {
	return nil
}

func parseRedisInt64Value(v any) (int64, error) {
	switch val := v.(type) {
	case nil:
		return 0, nil
	case string:
		if val == "" {
			return 0, nil
		}
		return strconv.ParseInt(val, 10, 64)
	case []byte:
		if len(val) == 0 {
			return 0, nil
		}
		return strconv.ParseInt(string(val), 10, 64)
	case int64:
		return val, nil
	default:
		return 0, fmt.Errorf("cache: unexpected redis integer type %T", v)
	}
}

func uniqueNonEmptyStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
