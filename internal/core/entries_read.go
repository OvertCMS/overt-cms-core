package core

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

// GetEntry retrieves a single entry by ID or slug within a site and post type.
func (e *Engine) GetEntry(ctx context.Context, siteSlug, postTypeSlug, idOrSlug, locale string) (*domain.Entry, error) {
	site, pt, _, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}
	return e.resolveEntry(ctx, site.ID, pt.Slug, idOrSlug, locale)
}

// ListEntries returns a keyset-paginated list of entries for Agent/Admin planes.
func (e *Engine) ListEntries(ctx context.Context, siteSlug, postTypeSlug string, input ListEntriesInput) (*ListEntriesResult, error) {
	site, pt, _, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}

	filters, err := parseAndValidateFilters(*pt, input.Filters, true)
	if err != nil {
		return nil, err
	}
	sortSpec, err := parseAndValidateSort(*pt, input.Sort, "createdAt", true)
	if err != nil {
		return nil, err
	}

	var cursor *store.EntryCursor
	if strings.TrimSpace(input.Cursor) != "" {
		c, err := store.DecodeEntryCursor(strings.TrimSpace(input.Cursor))
		if err != nil {
			return nil, domain.ErrBadRequest("invalid_cursor", fmt.Sprintf("invalid cursor: %v", err))
		}
		if c.SortField != sortSpec.Field || c.Desc != sortSpec.Desc {
			return nil, domain.ErrBadRequest("invalid_cursor", "cursor does not match active sort order")
		}
		cursor = c
	}

	res, err := e.store.Entries().List(ctx, store.EntryListQuery{
		SiteID:         site.ID,
		PostTypeID:     pt.ID,
		PostTypeSlug:   pt.Slug,
		Statuses:       input.Statuses,
		IncludeTrashed: input.IncludeTrashed,
		Locale:         strings.TrimSpace(input.Locale),
		SearchFolded:   FoldText(input.Query),
		Filters:        filters,
		Sort:           sortSpec,
		Limit:          input.Limit,
		Cursor:         cursor,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalidCursor) {
			return nil, domain.ErrBadRequest("invalid_cursor", err.Error())
		}
		return nil, domain.ErrInternal("failed to list entries", err)
	}

	return &ListEntriesResult{
		Entries:    res.Entries,
		NextCursor: res.NextCursor,
		HasMore:    res.HasMore,
	}, nil
}

// --- Singleton Convenience Methods ---

// GetSingleton returns the active non-trashed entry for a singleton PostType.
func (e *Engine) GetSingleton(ctx context.Context, siteSlug, singletonSlug, locale string) (*domain.Entry, error) {
	site, pt, _, err := e.loadEntryContext(ctx, siteSlug, singletonSlug)
	if err != nil {
		return nil, err
	}
	if pt.EffectiveKind() != schema.PostTypeKindSingleton {
		return nil, domain.ErrNotFound("singleton_not_found", fmt.Sprintf("post type %q is not a singleton", singletonSlug))
	}
	if strings.TrimSpace(locale) == "" {
		locale = site.DefaultLocale
	}
	res, err := e.store.Entries().List(ctx, store.EntryListQuery{
		SiteID:     site.ID,
		PostTypeID: pt.ID,
		Locale:     locale,
		Limit:      1,
	})
	if err != nil {
		return nil, domain.ErrInternal("failed to load singleton entry", err)
	}
	if len(res.Entries) == 0 {
		return nil, domain.ErrNotFound("entry_not_found", fmt.Sprintf("singleton %q has no entry for locale %q", singletonSlug, locale))
	}
	cp := res.Entries[0]
	return &cp, nil
}

// --- Searchable Reference Options ---

// SearchReferenceOptions searches non-trashed entries in the target post types declared on
// a reference field, using accent/case-folded matching, keyset cursor pagination, and
// empty-search rescue (suggestedOptions when q returns 0 matches and totalEligible <= 50).
func (e *Engine) SearchReferenceOptions(ctx context.Context, siteSlug, postTypeSlug, fieldKey string, input SearchReferenceOptionsInput) (*SearchReferenceOptionsResult, error) {
	site, pt, compMap, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}

	fieldDef := findFieldDefByPath(pt.Fields, compMap, fieldKey)
	if fieldDef == nil {
		return nil, domain.ErrNotFound("field_not_found", fmt.Sprintf("field %q not found on post type %q", fieldKey, postTypeSlug))
	}
	if fieldDef.Type != schema.FieldTypeReference {
		return nil, domain.ErrBadRequest("field_not_reference", fmt.Sprintf("field %q on post type %q is not a reference field", fieldKey, postTypeSlug))
	}

	targets := append([]string(nil), fieldDef.Constraints.Targets...)
	if filterTarget := strings.TrimSpace(input.Target); filterTarget != "" {
		if !containsString(targets, filterTarget) {
			return nil, domain.ErrBadRequest("invalid_reference_target", fmt.Sprintf("target %q is not allowed for field %q", filterTarget, fieldKey))
		}
		if input.AllowedPostTypes != nil && !input.AllowedPostTypes(filterTarget) {
			return nil, domain.ErrForbidden("post_type_not_allowed", fmt.Sprintf("caller is not permitted to access target post type %q", filterTarget))
		}
		targets = []string{filterTarget}
	} else if input.AllowedPostTypes != nil {
		filtered := make([]string, 0, len(targets))
		for _, t := range targets {
			if input.AllowedPostTypes(t) {
				filtered = append(filtered, t)
			}
		}
		targets = filtered
	}
	if len(targets) == 0 {
		return &SearchReferenceOptionsResult{
			Field:         fieldKey,
			Targets:       []string{},
			Items:         []store.ReferenceOption{},
			TotalEligible: 0,
		}, nil
	}

	var cursor *store.ReferenceCursor
	if strings.TrimSpace(input.Cursor) != "" {
		c, err := store.DecodeReferenceCursor(strings.TrimSpace(input.Cursor))
		if err != nil {
			return nil, domain.ErrBadRequest("invalid_cursor", fmt.Sprintf("invalid cursor: %v", err))
		}
		cursor = c
	}

	folded := FoldText(input.Query)
	res, err := e.store.Entries().SearchReferenceOptions(ctx, store.ReferenceSearchQuery{
		SiteID:          site.ID,
		TargetPostTypes: targets,
		FoldedQuery:     folded,
		Limit:           input.Limit,
		Cursor:          cursor,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalidCursor) {
			return nil, domain.ErrBadRequest("invalid_cursor", err.Error())
		}
		return nil, domain.ErrInternal("failed to search reference options", err)
	}

	out := &SearchReferenceOptionsResult{
		Field:         fieldKey,
		Targets:       targets,
		Items:         res.Items,
		NextCursor:    res.NextCursor,
		HasMore:       res.HasMore,
		TotalEligible: res.TotalEligible,
	}

	// Empty-search rescue: when a non-empty search matches 0 items and the target pool
	// has <= 50 eligible entries, return up to 10 existing options so the agent can self-correct.
	if folded != "" && len(res.Items) == 0 && res.TotalEligible > 0 && res.TotalEligible <= emptyRescueThreshold {
		rescue, rescueErr := e.store.Entries().SearchReferenceOptions(ctx, store.ReferenceSearchQuery{
			SiteID:          site.ID,
			TargetPostTypes: targets,
			FoldedQuery:     "",
			Limit:           emptyRescueMaxResults,
		})
		if rescueErr == nil && len(rescue.Items) > 0 {
			out.SuggestedOptions = rescue.Items
		}
	}

	return out, nil
}

// --- Shared Filter / Sort Validation ---

func parseAndValidateFilters(pt schema.PostType, raw map[string]map[string]string, allowStatus bool) ([]store.EntryFilter, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	fieldByKey := make(map[string]schema.FieldDefinition, len(pt.Fields))
	for _, f := range pt.Fields {
		fieldByKey[f.Key] = f
	}

	const (
		maxFiltersPerQuery   = 16
		maxTotalFilterValues = 200
	)
	if len(raw) > maxFiltersPerQuery {
		return nil, domain.ErrBadRequest("too_many_filters", fmt.Sprintf("at most %d filter predicates are allowed per query", maxFiltersPerQuery))
	}

	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	filters := make([]store.EntryFilter, 0, len(keys))
	totalFilterValues := 0
	for _, field := range keys {
		ops := raw[field]
		opKeys := make([]string, 0, len(ops))
		for op := range ops {
			opKeys = append(opKeys, op)
		}
		sort.Strings(opKeys)

		for _, op := range opKeys {
			if len(filters) >= maxFiltersPerQuery {
				return nil, domain.ErrBadRequest("too_many_filters", fmt.Sprintf("at most %d filter predicates are allowed per query", maxFiltersPerQuery))
			}
			val := ops[op]
			if op == "" {
				op = "eq"
			}
			if op != "eq" && op != "in" && op != "contains" && op != "gte" && op != "lte" {
				return nil, domain.ErrBadRequest("invalid_filter_operator", fmt.Sprintf("unsupported filter operator %q on field %q", op, field))
			}

			values := []string{val}
			if op == "in" {
				parts := strings.Split(val, ",")
				values = make([]string, 0, len(parts))
				for _, p := range parts {
					if trimmed := strings.TrimSpace(p); trimmed != "" {
						values = append(values, trimmed)
					}
				}
				if len(values) == 0 {
					return nil, domain.ErrBadRequest("invalid_filter_value", fmt.Sprintf("filter %s[in] requires at least one value", field))
				}
				if len(values) > maxFilterInValues {
					return nil, domain.ErrBadRequest("invalid_filter_value", fmt.Sprintf("filter %s[in] supports at most %d values", field, maxFilterInValues))
				}
			}
			totalFilterValues += len(values)
			if totalFilterValues > maxTotalFilterValues {
				return nil, domain.ErrBadRequest("too_many_filter_values", fmt.Sprintf("total filter values across query must not exceed %d", maxTotalFilterValues))
			}

			// Check system filterable fields first.
			switch field {
			case "locale", "slug":
				filters = append(filters, store.EntryFilter{
					Field:     field,
					Op:        op,
					Values:    values,
					ValueType: store.IndexValueSystemText,
				})
				continue
			case "publishedAt", "createdAt", "updatedAt":
				for _, v := range values {
					if _, err := parseFilterTime(v); err != nil {
						return nil, domain.ErrBadRequest("invalid_filter_value", fmt.Sprintf("invalid timestamp %q for filter %q", v, field))
					}
				}
				filters = append(filters, store.EntryFilter{
					Field:     field,
					Op:        op,
					Values:    values,
					ValueType: store.IndexValueSystemTime,
				})
				continue
			case "status":
				if allowStatus {
					filters = append(filters, store.EntryFilter{
						Field:     field,
						Op:        op,
						Values:    values,
						ValueType: store.IndexValueSystemText,
					})
					continue
				}
			case domain.SystemFieldBlocks:
				if op != "eq" && op != "in" && op != "contains" {
					return nil, domain.ErrBadRequest("invalid_filter_operator", fmt.Sprintf("%s filter supports only eq, in, and contains operators", domain.SystemFieldBlocks))
				}
				cleaned := make([]string, 0, len(values))
				for _, v := range values {
					trimmed := strings.TrimSpace(v)
					if trimmed == "" {
						return nil, domain.ErrBadRequest("invalid_filter_value", fmt.Sprintf("%s filter requires non-empty component slug values", domain.SystemFieldBlocks))
					}
					cleaned = append(cleaned, trimmed)
				}
				effectiveOp := op
				if effectiveOp == "contains" {
					// _blocks holds distinct exact component slugs; normalize contains -> eq
					// so filter[_blocks][contains]=callout matches "callout" via the B-tree
					// covering index without false-matching "pricing_callout".
					effectiveOp = "eq"
				}
				filters = append(filters, store.EntryFilter{
					Field:     domain.SystemFieldBlocks,
					Op:        effectiveOp,
					Values:    cleaned,
					ValueType: store.IndexValueText,
				})
				continue
			}

			fDef, ok := fieldByKey[field]
			if !ok || !fDef.Filterable {
				return nil, domain.ErrBadRequest("field_not_filterable", fmt.Sprintf("field %q is not filterable on post type %q", field, pt.Slug))
			}

			valueType, err := validateFilterValueType(fDef, op, values)
			if err != nil {
				return nil, err
			}
			filters = append(filters, store.EntryFilter{
				Field:     field,
				Op:        op,
				Values:    values,
				ValueType: valueType,
			})
		}
	}
	return filters, nil
}

func validateFilterValueType(f schema.FieldDefinition, op string, values []string) (string, error) {
	switch f.Type {
	case schema.FieldTypeReference:
		if op != "eq" && op != "in" {
			return "", domain.ErrBadRequest("invalid_filter_operator", fmt.Sprintf("reference field %q supports only eq and in operators", f.Key))
		}
		return store.IndexValueRef, nil
	case schema.FieldTypeNumber:
		return validateNumericFilterValues(f.Key, op, values)
	case schema.FieldTypeBoolean:
		return validateBooleanFilterValues(f.Key, op, values)
	case schema.FieldTypeDateTime:
		return validateDateTimeFilterValues(f.Key, op, values)
	case schema.FieldTypeList:
		if f.Constraints.Of != nil {
			switch f.Constraints.Of.Type {
			case schema.FieldTypeNumber:
				return validateNumericFilterValues(f.Key, op, values)
			case schema.FieldTypeBoolean:
				return validateBooleanFilterValues(f.Key, op, values)
			case schema.FieldTypeDateTime:
				return validateDateTimeFilterValues(f.Key, op, values)
			}
		}
		return store.IndexValueText, nil
	default:
		return store.IndexValueText, nil
	}
}

func validateNumericFilterValues(fieldKey, op string, values []string) (string, error) {
	if op == "contains" {
		return "", domain.ErrBadRequest("invalid_filter_operator", fmt.Sprintf("numeric field %q does not support contains", fieldKey))
	}
	for _, v := range values {
		n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
			return "", domain.ErrBadRequest("invalid_filter_value", fmt.Sprintf("invalid number %q for filter %q", v, fieldKey))
		}
	}
	return store.IndexValueNum, nil
}

func validateBooleanFilterValues(fieldKey, op string, values []string) (string, error) {
	if op != "eq" && op != "in" {
		return "", domain.ErrBadRequest("invalid_filter_operator", fmt.Sprintf("boolean field %q supports only eq and in", fieldKey))
	}
	for _, v := range values {
		if _, err := strconv.ParseBool(strings.TrimSpace(v)); err != nil {
			return "", domain.ErrBadRequest("invalid_filter_value", fmt.Sprintf("invalid boolean %q for filter %q", v, fieldKey))
		}
	}
	return store.IndexValueBool, nil
}

func validateDateTimeFilterValues(fieldKey, op string, values []string) (string, error) {
	if op == "contains" {
		return "", domain.ErrBadRequest("invalid_filter_operator", fmt.Sprintf("datetime field %q does not support contains", fieldKey))
	}
	for _, v := range values {
		if _, err := parseFilterTime(v); err != nil {
			return "", domain.ErrBadRequest("invalid_filter_value", fmt.Sprintf("invalid datetime %q for filter %q", v, fieldKey))
		}
	}
	return store.IndexValueTime, nil
}

func parseFilterTime(v string) (time.Time, error) {
	v = strings.TrimSpace(v)
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", v); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid time %q", v)
}

func parseAndValidateSort(pt schema.PostType, rawSort, defaultField string, defaultDesc bool) (store.EntrySort, error) {
	s := strings.TrimSpace(rawSort)
	if s == "" {
		return store.EntrySort{
			Field:     defaultField,
			Desc:      defaultDesc,
			ValueType: store.IndexValueSystemTime,
		}, nil
	}
	desc := false
	if strings.HasPrefix(s, "-") {
		desc = true
		s = strings.TrimPrefix(s, "-")
	} else if strings.HasPrefix(s, "+") {
		s = strings.TrimPrefix(s, "+")
	}

	switch s {
	case "publishedAt", "createdAt", "updatedAt":
		return store.EntrySort{Field: s, Desc: desc, ValueType: store.IndexValueSystemTime}, nil
	case "slug":
		return store.EntrySort{Field: s, Desc: desc, ValueType: store.IndexValueSystemText}, nil
	}

	for _, f := range pt.Fields {
		if f.Key != s {
			continue
		}
		if !f.Sortable {
			return store.EntrySort{}, domain.ErrBadRequest("field_not_sortable", fmt.Sprintf("field %q is not sortable on post type %q", s, pt.Slug))
		}
		vt := store.IndexValueText
		switch f.Type {
		case schema.FieldTypeNumber:
			vt = store.IndexValueNum
		case schema.FieldTypeBoolean:
			vt = store.IndexValueBool
		case schema.FieldTypeDateTime:
			vt = store.IndexValueTime
		}
		return store.EntrySort{Field: s, Desc: desc, ValueType: vt}, nil
	}

	return store.EntrySort{}, domain.ErrBadRequest("field_not_sortable", fmt.Sprintf("field %q is not sortable on post type %q", s, pt.Slug))
}
