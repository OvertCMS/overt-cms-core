package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

// FoldText normalizes text for accent- and case-insensitive search and sorting
// (e.g. "Café Guide" -> "cafe guide").
func FoldText(s string) string {
	if s == "" {
		return ""
	}
	decomposed := norm.NFD.String(strings.ToLower(s))
	var b strings.Builder
	b.Grow(len(decomposed))
	prevSpace := true
	for _, r := range decomposed {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}

// SlugifyText derives a URL-safe ASCII lowercase hyphenated slug from arbitrary text.
func SlugifyText(s string) string {
	decomposed := norm.NFD.String(strings.ToLower(s))
	var b strings.Builder
	prevDash := false
	for _, r := range decomposed {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// ComputeEntryETag produces a deterministic sha256:... ETag for an entry version.
func ComputeEntryETag(entryID string, version int, status, slug string, updatedAt time.Time, draftData, publishedData map[string]any) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%d|%s|%s|%d|", entryID, version, status, slug, updatedAt.UTC().UnixNano())
	if b, err := json.Marshal(draftData); err == nil {
		h.Write(b)
	}
	h.Write([]byte("|"))
	if publishedData != nil {
		if b, err := json.Marshal(publishedData); err == nil {
			h.Write(b)
		}
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func formatOptionalTimeNano(ts *time.Time) string {
	if ts == nil {
		return ""
	}
	return fmt.Sprintf("%d", ts.UTC().UnixNano())
}

// ComputeEntryETagForEntry produces a deterministic sha256:... ETag incorporating
// all mutable entry metadata (timestamps, locale, translation group, draft slug) and snapshots.
func ComputeEntryETagForEntry(e *domain.Entry) string {
	if e == nil {
		return ""
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s|%d|%s|%s|%s|%s|%s|%d|%s|%s|%s|%s|%s|",
		e.ID,
		e.Version,
		e.Status,
		e.Slug,
		e.DraftSlug,
		e.Locale,
		e.TranslationGroupID,
		e.UpdatedAt.UTC().UnixNano(),
		formatOptionalTimeNano(e.PublishedAt),
		formatOptionalTimeNano(e.PublishedUpdatedAt),
		formatOptionalTimeNano(e.ScheduledAt),
		formatOptionalTimeNano(e.UnpublishAt),
		formatOptionalTimeNano(e.TrashedAt),
	)
	if b, err := json.Marshal(e.DraftData); err == nil {
		h.Write(b)
	}
	h.Write([]byte("|"))
	if e.PublishedData != nil {
		if b, err := json.Marshal(e.PublishedData); err == nil {
			h.Write(b)
		}
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// NormalizeETag strips optional HTTP weak prefix (W/) and surrounding quotes for ETag comparison.
func NormalizeETag(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "W/")
	s = strings.TrimPrefix(s, "w/")
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	return s
}

// CanonicalJSONEqual compares two JSON-serializable values via canonical encoding/json semantics.
// Fast-path structural comparison handles standard JSON trees (maps, slices, strings, bools,
// json.Number, numeric scalars) with zero allocations and short-circuits on the first difference,
// falling back to encoding/json for mixed or custom Go types.
func CanonicalJSONEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		// One side may be a typed nil (e.g. map[string]any(nil), []any(nil), (*T)(nil))
		// which marshals to JSON null just like untyped nil.
		return canonicalJSONEqualFallback(a, b)
	}
	switch av := a.(type) {
	case string:
		bv, ok := b.(string)
		return ok && av == bv
	case bool:
		bv, ok := b.(bool)
		return ok && av == bv
	case json.Number:
		if bv, ok := b.(json.Number); ok {
			return av == bv
		}
		return canonicalJSONEqualFallback(a, b)
	case int:
		if bv, ok := b.(int); ok {
			return av == bv
		}
		return canonicalJSONEqualFallback(a, b)
	case int64:
		if bv, ok := b.(int64); ok {
			return av == bv
		}
		return canonicalJSONEqualFallback(a, b)
	case float64:
		if bv, ok := b.(float64); ok {
			if math.IsNaN(av) || math.IsInf(av, 0) || math.IsNaN(bv) || math.IsInf(bv, 0) {
				return false
			}
			if av == 0 && bv == 0 {
				return math.Signbit(av) == math.Signbit(bv)
			}
			return av == bv
		}
		return canonicalJSONEqualFallback(a, b)
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || av == nil || bv == nil {
			return canonicalJSONEqualFallback(a, b)
		}
		if len(av) != len(bv) {
			return false
		}
		for k, valA := range av {
			valB, exists := bv[k]
			if !exists || !CanonicalJSONEqual(valA, valB) {
				return false
			}
		}
		return true
	case []any:
		bv, ok := b.([]any)
		if !ok || av == nil || bv == nil {
			return canonicalJSONEqualFallback(a, b)
		}
		if len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !CanonicalJSONEqual(av[i], bv[i]) {
				return false
			}
		}
		return true
	default:
		return canonicalJSONEqualFallback(a, b)
	}
}

func canonicalJSONEqualFallback(a, b any) bool {
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return bytes.Equal(ab, bb)
}

// CloneDataMap performs a deep copy of a JSON-compatible map[string]any,
// preserving numeric precision (json.Number) without JSON round-trip overhead
// for standard JSON value trees.
func CloneDataMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = cloneJSONValue(v)
	}
	return out
}

func cloneJSONValue(v any) any {
	switch tv := v.(type) {
	case nil, string, bool, json.Number, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return tv
	case map[string]any:
		if tv == nil {
			return nil
		}
		cp := make(map[string]any, len(tv))
		for k, elem := range tv {
			cp[k] = cloneJSONValue(elem)
		}
		return cp
	case []any:
		if tv == nil {
			return nil
		}
		cp := make([]any, len(tv))
		for i, elem := range tv {
			cp[i] = cloneJSONValue(elem)
		}
		return cp
	case []string:
		if tv == nil {
			return nil
		}
		cp := make([]string, len(tv))
		copy(cp, tv)
		return cp
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return v
		}
		var out any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if err := dec.Decode(&out); err != nil {
			return v
		}
		return out
	}
}
