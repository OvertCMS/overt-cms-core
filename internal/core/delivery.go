package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

const (
	maxDeliveryExpandDepth = 2
	maxDeliveryTreeDepth   = 5
	maxDeliveryTreeNodes   = 1000
)

// DeliveryEntry is the read-only public projection of a published (or signed-preview) entry.
type DeliveryEntry struct {
	ID       string `json:"id"`
	PostType string `json:"postType"`
	Locale   string `json:"locale"`
	// TranslationGroupID links translations of one entry: siblings share it. A source entry
	// created without one has it empty; its translations carry the source's id, so a
	// client groups entries by TranslationGroupID, falling back to ID.
	TranslationGroupID string                    `json:"translationGroupId,omitempty"`
	Slug               string                    `json:"slug"`
	PublicURL          string                    `json:"publicUrl"`
	PublishedAt        *time.Time                `json:"publishedAt,omitempty"`
	UpdatedAt          time.Time                 `json:"updatedAt"`
	Data               map[string]any            `json:"data"`
	Projections        map[string]map[string]any `json:"projections,omitempty"`
	Children           []DeliveryEntry           `json:"children,omitempty"`
}

// DeliveryListInput configures a Delivery Plane collection query.
type DeliveryListInput struct {
	Locale           string
	Filters          map[string]map[string]string
	Sort             string
	Fields           []string
	Expand           []string
	Depth            int
	Parent           string
	Tree             bool
	Include          []string
	Limit            int
	Cursor           string
	IncludeDrafts    bool
	AllowedPostTypes func(string) bool
}

// ListDeliveryEntriesInput is an alias for DeliveryListInput.
type ListDeliveryEntriesInput = DeliveryListInput

// DeliveryListResponse is the JSON payload returned by GET /delivery/v1/{postType}.
type DeliveryListResponse struct {
	Items      []DeliveryEntry `json:"items"`
	NextCursor string          `json:"nextCursor,omitempty"`
	HasMore    bool            `json:"hasMore"`
}

// DeliveryListResult wraps the response payload with CDN caching metadata.
type DeliveryListResult struct {
	Response      DeliveryListResponse
	SurrogateKeys []string
	ETag          string
}

// DeliveryGetInput configures a Delivery Plane single-entry or singleton read.
type DeliveryGetInput struct {
	Locale           string
	Fields           []string
	Expand           []string
	Depth            int
	Include          []string
	PreviewToken     string
	IncludeDrafts    bool
	AllowedPostTypes func(string) bool
}

// GetDeliveryEntryInput is an alias for DeliveryGetInput.
type GetDeliveryEntryInput = DeliveryGetInput

// GetDeliverySingletonInput is an alias for DeliveryGetInput.
type GetDeliverySingletonInput = DeliveryGetInput

// GetDeliverySitemapInput configures a Delivery Plane sitemap query.
type GetDeliverySitemapInput struct {
	AllowedPostTypes func(string) bool
}

// DeliveryGetResult wraps a single Delivery entry with preview and CDN metadata.
type DeliveryGetResult struct {
	Entry         DeliveryEntry
	IsPreview     bool
	SurrogateKeys []string
	ETag          string
}

// ListDeliveryEntries serves published entries using published_data ONLY, with strict
// filter/sort validation, keyset cursor pagination, batched zero-N+1 reference expansion,
// self-referencing tree assembly, and derived HTML projections.
func (e *Engine) ListDeliveryEntries(ctx context.Context, siteSlug, postTypeSlug string, input DeliveryListInput) (*DeliveryListResult, error) {
	site, pt, err := e.loadSiteAndPostType(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}

	includeSet, err := parseIncludeSet(input.Include)
	if err != nil {
		return nil, err
	}

	filters, err := parseAndValidateFilters(*pt, input.Filters, false)
	if err != nil {
		return nil, err
	}
	defaultSortField := "publishedAt"
	if input.IncludeDrafts {
		defaultSortField = "updatedAt"
	}
	sortSpec, err := parseAndValidateSort(*pt, input.Sort, defaultSortField, true)
	if err != nil {
		return nil, err
	}

	// Self-referencing tree/parent support.
	selfRefField := findSelfReferenceField(*pt)
	parentParam := strings.TrimSpace(input.Parent)
	if parentParam != "" || input.Tree {
		if selfRefField == "" {
			return nil, domain.ErrBadRequest("self_reference_not_supported", fmt.Sprintf("post type %q has no self-referencing field for parent/tree queries", pt.Slug))
		}
		if parentParam == "root" || (input.Tree && parentParam == "") {
			filters = append(filters, store.EntryFilter{
				Field:     selfRefField,
				Op:        "is_null",
				ValueType: store.IndexValueRef,
			})
		} else if parentParam != "" {
			filters = append(filters, store.EntryFilter{
				Field:     selfRefField,
				Op:        "eq",
				Values:    []string{parentParam},
				ValueType: store.IndexValueRef,
			})
		}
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

	statuses := []string{domain.EntryStatusPublished}
	publishedOnly := true
	if input.IncludeDrafts {
		statuses = []string{domain.EntryStatusDraft, domain.EntryStatusPublished, domain.EntryStatusScheduled}
		publishedOnly = false
	}

	res, err := e.store.Entries().List(ctx, store.EntryListQuery{
		SiteID:        site.ID,
		PostTypeID:    pt.ID,
		PostTypeSlug:  pt.Slug,
		Statuses:      statuses,
		PublishedOnly: publishedOnly,
		Locale:        strings.TrimSpace(input.Locale),
		Filters:       filters,
		Sort:          sortSpec,
		Limit:         input.Limit,
		Cursor:        cursor,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalidCursor) {
			return nil, domain.ErrBadRequest("invalid_cursor", err.Error())
		}
		return nil, domain.ErrInternal("failed to list delivery entries", err)
	}

	depth := normalizeExpandDepth(input.Expand, input.Depth)
	fieldSet := toStringSet(input.Fields)
	expandSet := toStringSet(input.Expand)

	var ptBySlug map[string]schema.PostType
	if (len(expandSet) > 0 || (input.Tree && selfRefField != "")) && len(res.Entries) > 0 {
		allPTs, err := e.store.PostTypes().ListBySite(ctx, site.ID)
		if err != nil {
			return nil, domain.ErrInternal("failed to load post types", err)
		}
		ptBySlug = make(map[string]schema.PostType, len(allPTs))
		for _, p := range allPTs {
			ptBySlug[p.Slug] = p
		}
	}

	surrogateSet := map[string]struct{}{}
	var surrogateKeys []string
	if !input.IncludeDrafts {
		surrogateKeys = []string{"site:" + site.Slug, "type:" + pt.Slug}
	}
	addEntrySurrogate := func(id string) {
		if input.IncludeDrafts || id == "" {
			return
		}
		if _, ok := surrogateSet[id]; !ok {
			surrogateSet[id] = struct{}{}
			surrogateKeys = append(surrogateKeys, "entry:"+id)
		}
	}

	// Build unprojected entries with HTML include projections FIRST so both
	// include projections and reference expansion operate on full entry data
	// before fields filtering runs.
	items := make([]DeliveryEntry, 0, len(res.Entries))
	for _, entry := range res.Entries {
		if !input.IncludeDrafts && entry.PublishedData == nil {
			continue
		}
		addEntrySurrogate(entry.ID)
		items = append(items, projectDeliveryEntry(entry, *pt, site.BaseURL, input.IncludeDrafts, includeSet))
	}

	if len(expandSet) > 0 && len(items) > 0 {
		if err := e.expandDeliveryEntriesBatched(ctx, site.ID, site.BaseURL, items, *pt, ptBySlug, expandSet, depth, input.IncludeDrafts, input.AllowedPostTypes, addEntrySurrogate); err != nil {
			return nil, err
		}
	}

	if input.Tree && selfRefField != "" && len(items) > 0 {
		if err := e.populateDeliveryTree(ctx, site.ID, site.BaseURL, *pt, ptBySlug, selfRefField, items, input.Locale, expandSet, depth, includeSet, sortSpec, input.IncludeDrafts, input.AllowedPostTypes, addEntrySurrogate); err != nil {
			return nil, err
		}
	}

	if len(fieldSet) > 0 {
		applyDeliveryFieldsProjection(items, fieldSet, expandSet)
	}

	resp := DeliveryListResponse{
		Items:      items,
		NextCursor: res.NextCursor,
		HasMore:    res.HasMore,
	}
	etag := ""
	if !input.IncludeDrafts {
		etag = computeDeliveryPayloadETag(resp)
	}

	return &DeliveryListResult{
		Response:      resp,
		SurrogateKeys: surrogateKeys,
		ETag:          etag,
	}, nil
}

// GetDeliveryEntry serves a single published entry (using published_data) or, when
// X-Preview-Token is present and valid for that exact entry, serves draft_data with
// IsPreview = true (and zero Surrogate-Keys).
func (e *Engine) GetDeliveryEntry(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, input DeliveryGetInput) (*DeliveryGetResult, error) {
	site, pt, _, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}
	includeSet, err := parseIncludeSet(input.Include)
	if err != nil {
		return nil, err
	}

	locale := strings.TrimSpace(input.Locale)
	previewToken := strings.TrimSpace(input.PreviewToken)

	var (
		entry     *domain.Entry
		isPreview bool
	)

	switch {
	case previewToken != "":
		entry, err = e.resolveEntry(ctx, site.ID, pt.Slug, idOrSlug, locale)
		if err != nil {
			// Do not leak whether a non-existent entry exists if preview token is invalid.
			if _, tokErr := e.ResolvePreviewToken(ctx, site.ID, "", previewToken); tokErr != nil {
				return nil, tokErr
			}
			return nil, err
		}
		if _, err := e.ResolvePreviewToken(ctx, site.ID, entry.ID, previewToken); err != nil {
			return nil, err
		}
		if entry.Status == domain.EntryStatusTrashed {
			return nil, domain.ErrNotFound("entry_not_found", fmt.Sprintf("entry %q not found in %q", idOrSlug, postTypeSlug))
		}
		isPreview = true
	case input.IncludeDrafts:
		entry, err = e.resolveEntry(ctx, site.ID, pt.Slug, idOrSlug, locale)
		if err != nil {
			return nil, err
		}
		if entry.Status == domain.EntryStatusTrashed || entry.Status == domain.EntryStatusArchived {
			return nil, domain.ErrNotFound("entry_not_found", fmt.Sprintf("entry %q not found in %q", idOrSlug, postTypeSlug))
		}
		isPreview = true
	default:
		// Non-preview mode: resolve strictly among published entries so an unpublished draft
		// in another locale can never shadow a live published entry with the same slug.
		trimmed := strings.TrimSpace(idOrSlug)
		if trimmed == "" {
			return nil, domain.ErrNotFound("entry_not_found", "entry identifier must not be empty")
		}
		if byID, idErr := e.store.Entries().GetByID(ctx, site.ID, trimmed); idErr == nil {
			if byID.PostTypeSlug != pt.Slug || byID.Status != domain.EntryStatusPublished || byID.PublishedData == nil {
				return nil, domain.ErrNotFound("entry_not_found", fmt.Sprintf("published entry %q not found in %q", idOrSlug, postTypeSlug))
			}
			entry = byID
		} else if !errors.Is(idErr, store.ErrNotFound) {
			return nil, domain.ErrInternal("failed to load entry by id", idErr)
		} else {
			var (
				bySlug  *domain.Entry
				slugErr error
			)
			if locale == "" && strings.TrimSpace(site.DefaultLocale) != "" {
				bySlug, slugErr = e.store.Entries().GetPublishedBySlug(ctx, site.ID, pt.ID, trimmed, site.DefaultLocale)
				if errors.Is(slugErr, store.ErrNotFound) {
					bySlug, slugErr = e.store.Entries().GetPublishedBySlug(ctx, site.ID, pt.ID, trimmed, "")
				}
			} else {
				bySlug, slugErr = e.store.Entries().GetPublishedBySlug(ctx, site.ID, pt.ID, trimmed, locale)
			}
			if slugErr != nil {
				if errors.Is(slugErr, store.ErrNotFound) {
					return nil, domain.ErrNotFound("entry_not_found", fmt.Sprintf("published entry %q not found in %q", idOrSlug, postTypeSlug))
				}
				return nil, domain.ErrInternal("failed to load published entry by slug", slugErr)
			}
			if bySlug.PublishedData == nil {
				return nil, domain.ErrNotFound("entry_not_found", fmt.Sprintf("published entry %q not found in %q", idOrSlug, postTypeSlug))
			}
			entry = bySlug
		}
	}

	return e.buildSingleDeliveryResult(ctx, site, *pt, *entry, isPreview, input, includeSet)
}

// GetDeliverySingleton serves a published singleton entry (or signed draft preview).
func (e *Engine) GetDeliverySingleton(ctx context.Context, siteSlug, singletonSlug string, input DeliveryGetInput) (*DeliveryGetResult, error) {
	site, pt, _, err := e.loadEntryContext(ctx, siteSlug, singletonSlug)
	if err != nil {
		return nil, err
	}
	if pt.EffectiveKind() != schema.PostTypeKindSingleton {
		return nil, domain.ErrNotFound("singleton_not_found", fmt.Sprintf("post type %q is not a singleton", singletonSlug))
	}
	includeSet, err := parseIncludeSet(input.Include)
	if err != nil {
		return nil, err
	}
	locale := strings.TrimSpace(input.Locale)
	if locale == "" {
		locale = site.DefaultLocale
	}

	var statuses []string
	publishedOnly := false
	if strings.TrimSpace(input.PreviewToken) == "" && !input.IncludeDrafts {
		statuses = []string{domain.EntryStatusPublished}
		publishedOnly = true
	}
	listRes, err := e.store.Entries().List(ctx, store.EntryListQuery{
		SiteID:        site.ID,
		PostTypeID:    pt.ID,
		Locale:        locale,
		Statuses:      statuses,
		PublishedOnly: publishedOnly,
		Limit:         1,
	})
	if err != nil {
		return nil, domain.ErrInternal("failed to load singleton", err)
	}
	if len(listRes.Entries) == 0 {
		if strings.TrimSpace(input.PreviewToken) != "" {
			return nil, domain.ErrUnauthorizedCode("invalid_preview_token", "preview token is invalid for this singleton")
		}
		return nil, domain.ErrNotFound("entry_not_found", fmt.Sprintf("published singleton %q not found for locale %q", singletonSlug, locale))
	}
	entry := listRes.Entries[0]

	isPreview := false
	switch {
	case strings.TrimSpace(input.PreviewToken) != "":
		if _, err := e.ResolvePreviewToken(ctx, site.ID, entry.ID, input.PreviewToken); err != nil {
			return nil, err
		}
		if entry.Status == domain.EntryStatusTrashed {
			return nil, domain.ErrNotFound("entry_not_found", fmt.Sprintf("singleton %q not found for locale %q", singletonSlug, locale))
		}
		isPreview = true
	case input.IncludeDrafts:
		if entry.Status == domain.EntryStatusTrashed || entry.Status == domain.EntryStatusArchived {
			return nil, domain.ErrNotFound("entry_not_found", fmt.Sprintf("singleton %q not found for locale %q", singletonSlug, locale))
		}
		isPreview = true
	case entry.Status != domain.EntryStatusPublished || entry.PublishedData == nil:
		return nil, domain.ErrNotFound("entry_not_found", fmt.Sprintf("published singleton %q not found for locale %q", singletonSlug, locale))
	}

	return e.buildSingleDeliveryResult(ctx, site, *pt, entry, isPreview, input, includeSet)
}

// GetDeliverySitemap returns lightweight published URLs for /delivery/v1/sitemap.json.
func (e *Engine) GetDeliverySitemap(ctx context.Context, siteSlug string) ([]domain.SitemapItem, string, error) {
	return e.GetDeliverySitemapWithInput(ctx, siteSlug, GetDeliverySitemapInput{})
}

// GetDeliverySitemapWithInput returns lightweight published URLs for /delivery/v1/sitemap.json,
// respecting site/model sitemap visibility settings and input.AllowedPostTypes.
func (e *Engine) GetDeliverySitemapWithInput(ctx context.Context, siteSlug string, input GetDeliverySitemapInput) ([]domain.SitemapItem, string, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, "", err
	}
	if !site.Visibility.SEO.Sitemap.Enabled {
		empty := []domain.SitemapItem{}
		return empty, computeDeliveryPayloadETag(empty), nil
	}
	pts, err := e.store.PostTypes().ListBySite(ctx, site.ID)
	if err != nil {
		return nil, "", domain.ErrInternal("failed to list post types for sitemap", err)
	}
	includeModel := make(map[string]bool, len(pts))
	ptBySlug := make(map[string]schema.PostType, len(pts))
	for _, pt := range pts {
		eff, _, _ := resolveModelVisibility(pt, site.Visibility)
		includeModel[pt.Slug] = eff.IncludeInSitemap
		ptBySlug[pt.Slug] = pt
	}

	items, err := e.store.Entries().ListPublishedSitemap(ctx, site.ID)
	if err != nil {
		return nil, "", domain.ErrInternal("failed to build sitemap", err)
	}
	filtered := make([]domain.SitemapItem, 0, len(items))
	for _, item := range items {
		if !includeModel[item.PostType] {
			continue
		}
		if input.AllowedPostTypes != nil && !input.AllowedPostTypes(item.PostType) {
			continue
		}
		if pt, ok := ptBySlug[item.PostType]; ok && strings.TrimSpace(pt.URLTemplate) != "" && !strings.Contains(pt.URLTemplate, "{locale}") {
			if u, _ := computePublicURL(site.BaseURL, pt.URLTemplate, item.Slug, site.DefaultLocale); u != "" {
				item.URL = u
			} else {
				item.URL = rewritePublicURLBase(site.BaseURL, item.URL)
			}
		} else {
			item.URL = rewritePublicURLBase(site.BaseURL, item.URL)
		}
		filtered = append(filtered, item)
	}
	etag := computeDeliveryPayloadETag(filtered)
	return filtered, etag, nil
}

func (e *Engine) buildSingleDeliveryResult(
	ctx context.Context,
	site *domain.Site,
	pt schema.PostType,
	entry domain.Entry,
	isPreview bool,
	input DeliveryGetInput,
	includeSet map[string]bool,
) (*DeliveryGetResult, error) {
	fieldSet := toStringSet(input.Fields)
	expandSet := toStringSet(input.Expand)
	depth := normalizeExpandDepth(input.Expand, input.Depth)

	var surrogateKeys []string
	surrogateSet := map[string]struct{}{}
	addEntrySurrogate := func(id string) {
		if isPreview || id == "" {
			return
		}
		if _, ok := surrogateSet[id]; !ok {
			surrogateSet[id] = struct{}{}
			surrogateKeys = append(surrogateKeys, "entry:"+id)
		}
	}
	if !isPreview {
		surrogateKeys = []string{"site:" + site.Slug, "type:" + pt.Slug}
		addEntrySurrogate(entry.ID)
	}

	items := []DeliveryEntry{projectDeliveryEntry(entry, pt, site.BaseURL, isPreview, includeSet)}

	if len(expandSet) > 0 {
		allPTs, err := e.store.PostTypes().ListBySite(ctx, site.ID)
		if err != nil {
			return nil, domain.ErrInternal("failed to load post types", err)
		}
		ptBySlug := make(map[string]schema.PostType, len(allPTs))
		for _, p := range allPTs {
			ptBySlug[p.Slug] = p
		}
		if err := e.expandDeliveryEntriesBatched(ctx, site.ID, site.BaseURL, items, pt, ptBySlug, expandSet, depth, isPreview, input.AllowedPostTypes, addEntrySurrogate); err != nil {
			return nil, err
		}
	}

	if len(fieldSet) > 0 {
		applyDeliveryFieldsProjection(items, fieldSet, expandSet)
	}

	etag := ""
	if !isPreview {
		etag = computeDeliveryPayloadETag(items[0])
	}
	return &DeliveryGetResult{
		Entry:         items[0],
		IsPreview:     isPreview,
		SurrogateKeys: surrogateKeys,
		ETag:          etag,
	}, nil
}

func projectDeliveryEntry(entry domain.Entry, pt schema.PostType, siteBaseURL string, useDraft bool, includeSet map[string]bool) DeliveryEntry {
	src := entry.PublishedData
	if useDraft {
		src = entry.DraftData
	}
	data := CloneDataMap(src)
	if data == nil {
		data = map[string]any{}
	}

	var projections map[string]map[string]any
	if len(includeSet) > 0 {
		for _, f := range pt.Fields {
			if f.Type != schema.FieldTypeRichHTML {
				continue
			}
			raw, ok := data[f.Key]
			if !ok {
				continue
			}
			htmlStr, ok := raw.(string)
			if !ok {
				continue
			}
			proj := validate.ProjectHTML(htmlStr)
			entryProj := make(map[string]any, len(includeSet))
			if includeSet["plainText"] {
				entryProj["plainText"] = proj.PlainText
			}
			if includeSet["wordCount"] {
				entryProj["wordCount"] = proj.WordCount
			}
			if includeSet["headings"] {
				entryProj["headings"] = proj.Headings
			}
			if includeSet["readingTime"] {
				entryProj["readingTime"] = proj.ReadingTimeMinutes
			}
			if projections == nil {
				projections = make(map[string]map[string]any)
			}
			projections[f.Key] = entryProj
		}
	}

	updatedAt := entry.UpdatedAt
	if !useDraft && entry.PublishedUpdatedAt != nil && !entry.PublishedUpdatedAt.IsZero() {
		updatedAt = *entry.PublishedUpdatedAt
	}

	return DeliveryEntry{
		ID:                 entry.ID,
		PostType:           entry.PostTypeSlug,
		Locale:             entry.Locale,
		TranslationGroupID: entry.TranslationGroupID,
		Slug:               entry.Slug,
		PublicURL:          resolveDeliveryPublicURL(siteBaseURL, pt, entry),
		PublishedAt:        entry.PublishedAt,
		UpdatedAt:          updatedAt,
		Data:               data,
		Projections:        projections,
	}
}

func resolveDeliveryPublicURL(siteBaseURL string, pt schema.PostType, entry domain.Entry) string {
	if strings.TrimSpace(pt.URLTemplate) != "" {
		if u, _ := computePublicURL(siteBaseURL, pt.URLTemplate, entry.Slug, entry.Locale); u != "" {
			return u
		}
	}
	return rewritePublicURLBase(siteBaseURL, entry.PublicURL)
}

func rewritePublicURLBase(siteBaseURL, existingURL string) string {
	trimmed := strings.TrimSpace(existingURL)
	if trimmed == "" {
		return ""
	}
	base := strings.TrimRight(strings.TrimSpace(siteBaseURL), "/")
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		if base == "" {
			return trimmed
		}
		if parsed, err := url.Parse(trimmed); err == nil {
			path := parsed.EscapedPath()
			if path == "" {
				path = "/"
			}
			if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
			out := base + path
			if parsed.RawQuery != "" {
				out += "?" + parsed.RawQuery
			}
			if parsed.Fragment != "" {
				out += "#" + parsed.Fragment
			}
			return out
		}
		return trimmed
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	if base == "" {
		return trimmed
	}
	return base + trimmed
}

func applyDeliveryFieldsProjection(entries []DeliveryEntry, fieldSet map[string]bool, expandSet map[string]bool) {
	if len(fieldSet) == 0 {
		return
	}
	for i := range entries {
		entry := &entries[i]
		projected := make(map[string]any, len(fieldSet)+len(expandSet))
		for k, v := range entry.Data {
			if fieldSet[k] || expandSet[k] {
				projected[k] = v
			}
		}
		entry.Data = projected
		if len(entry.Children) > 0 {
			applyDeliveryFieldsProjection(entry.Children, fieldSet, expandSet)
		}
	}
}

// expandDeliveryEntriesBatched expands reference fields inline up to max depth 2 using
// strictly one batched GetByIDs query per depth level (ZERO N+1 queries) and cycle protection.
func (e *Engine) expandDeliveryEntriesBatched(
	ctx context.Context,
	siteID string,
	siteBaseURL string,
	rootEntries []DeliveryEntry,
	rootPT schema.PostType,
	ptBySlug map[string]schema.PostType,
	expandSet map[string]bool,
	maxDepth int,
	useDraft bool,
	allowedPostTypes func(string) bool,
	addSurrogate func(id string),
) error {
	if maxDepth <= 0 || len(rootEntries) == 0 || len(expandSet) == 0 {
		return nil
	}
	if maxDepth > maxDeliveryExpandDepth {
		maxDepth = maxDeliveryExpandDepth
	}

	// Sort expand keys so budget caps and surrogate key ordering are 100% deterministic.
	expandKeys := make([]string, 0, len(expandSet))
	for fieldKey := range expandSet {
		expandKeys = append(expandKeys, fieldKey)
	}
	sort.Strings(expandKeys)

	// Collect all level-1 referenced IDs across every root entry in a single batch
	// (bounded to prevent unauthenticated expansion amplification DoS).
	const maxDeliveryExpandedIDs = 250
	refFieldDefs := referenceFieldsMap(rootPT)
	level1IDs := make([]string, 0)
	seen1 := make(map[string]struct{})
	for i := range rootEntries {
		root := &rootEntries[i]
		for _, fieldKey := range expandKeys {
			fDef, ok := refFieldDefs[fieldKey]
			if !ok {
				continue
			}
			for _, id := range extractRefIDsFromData(root.Data[fieldKey], fDef.Constraints.Multiple) {
				if id != root.ID {
					if _, dup := seen1[id]; !dup {
						if len(level1IDs) >= maxDeliveryExpandedIDs {
							break
						}
						seen1[id] = struct{}{}
						level1IDs = append(level1IDs, id)
					}
				}
			}
		}
	}
	lvl1ByID := make(map[string]domain.Entry)
	if len(level1IDs) > 0 {
		// Single batched query for level 1!
		lvl1Raw, err := e.store.Entries().GetByIDs(ctx, siteID, level1IDs)
		if err != nil {
			return domain.ErrInternal("failed to expand references (depth 1)", err)
		}
		for _, entry := range lvl1Raw {
			visible := entry.Status == domain.EntryStatusPublished && entry.PublishedData != nil
			if useDraft {
				visible = entry.Status != domain.EntryStatusTrashed && entry.Status != domain.EntryStatusArchived
			}
			if visible {
				if allowedPostTypes == nil || allowedPostTypes(entry.PostTypeSlug) {
					lvl1ByID[entry.ID] = entry
				}
			}
		}
	}

	// Optional depth 2 batch: collect bounded reference IDs from published level-1 targets
	// in deterministic sorted order.
	lvl2ByID := map[string]domain.Entry{}
	if maxDepth >= 2 && len(lvl1ByID) > 0 {
		level2IDs := make([]string, 0)
		seen2 := make(map[string]struct{})
		remainingBudget := maxDeliveryExpandedIDs - len(level1IDs)
		if remainingBudget < 0 {
			remainingBudget = 0
		}
		lvl1Keys := make([]string, 0, len(lvl1ByID))
		for id := range lvl1ByID {
			lvl1Keys = append(lvl1Keys, id)
		}
		sort.Strings(lvl1Keys)
		for _, lvl1ID := range lvl1Keys {
			if len(level2IDs) >= remainingBudget {
				break
			}
			target := lvl1ByID[lvl1ID]
			tPT, ok := ptBySlug[target.PostTypeSlug]
			if !ok {
				continue
			}
			tRefs := referenceFieldsMap(tPT)
			tRefKeys := make([]string, 0, len(tRefs))
			for fk := range tRefs {
				tRefKeys = append(tRefKeys, fk)
			}
			sort.Strings(tRefKeys)
			for _, fk := range tRefKeys {
				fDef := tRefs[fk]
				srcData := target.PublishedData
				if useDraft {
					srcData = target.DraftData
				}
				for _, id := range extractRefIDsFromData(srcData[fk], fDef.Constraints.Multiple) {
					if id == target.ID {
						continue
					}
					if _, alreadyLvl1 := lvl1ByID[id]; alreadyLvl1 {
						lvl2ByID[id] = lvl1ByID[id]
						continue
					}
					if _, dup := seen2[id]; !dup {
						if len(level2IDs) >= remainingBudget {
							break
						}
						seen2[id] = struct{}{}
						level2IDs = append(level2IDs, id)
					}
				}
			}
		}
		if len(level2IDs) > 0 {
			lvl2Raw, err := e.store.Entries().GetByIDs(ctx, siteID, level2IDs)
			if err != nil {
				return domain.ErrInternal("failed to expand references (depth 2)", err)
			}
			for _, entry := range lvl2Raw {
				visible := entry.Status == domain.EntryStatusPublished && entry.PublishedData != nil
				if useDraft {
					visible = entry.Status != domain.EntryStatusTrashed && entry.Status != domain.EntryStatusArchived
				}
				if visible {
					if allowedPostTypes == nil || allowedPostTypes(entry.PostTypeSlug) {
						lvl2ByID[entry.ID] = entry
					}
				}
			}
		}
	}

	// Hydrate root entries inline with cycle protection per ancestor path.
	for i := range rootEntries {
		root := &rootEntries[i]
		rootID := root.ID
		for _, fieldKey := range expandKeys {
			fDef, ok := refFieldDefs[fieldKey]
			if !ok {
				continue
			}
			rawVal, exists := root.Data[fieldKey]
			if !exists || rawVal == nil {
				continue
			}
			ancestors := map[string]bool{rootID: true}
			if fDef.Constraints.Multiple {
				ids := extractRefIDsFromData(rawVal, true)
				expandedSlice := make([]DeliveryEntry, 0, len(ids))
				for _, id := range ids {
					if ancestors[id] {
						continue
					}
					target, ok := lvl1ByID[id]
					if !ok || (allowedPostTypes != nil && !allowedPostTypes(target.PostTypeSlug)) {
						continue
					}
					addSurrogate(target.ID)
					proj := projectExpandedTarget(target, siteBaseURL, ptBySlug, lvl2ByID, maxDepth, useDraft, ancestors, allowedPostTypes, addSurrogate)
					expandedSlice = append(expandedSlice, proj)
				}
				root.Data[fieldKey] = expandedSlice
			} else {
				ids := extractRefIDsFromData(rawVal, false)
				if len(ids) == 1 && !ancestors[ids[0]] {
					if target, ok := lvl1ByID[ids[0]]; ok && (allowedPostTypes == nil || allowedPostTypes(target.PostTypeSlug)) {
						addSurrogate(target.ID)
						root.Data[fieldKey] = projectExpandedTarget(target, siteBaseURL, ptBySlug, lvl2ByID, maxDepth, useDraft, ancestors, allowedPostTypes, addSurrogate)
					} else {
						// Never leak raw unpublished/missing/disallowed target ID strings on expanded single references.
						root.Data[fieldKey] = nil
					}
				} else {
					root.Data[fieldKey] = nil
				}
			}
		}
	}
	return nil
}

func projectExpandedTarget(
	target domain.Entry,
	siteBaseURL string,
	ptBySlug map[string]schema.PostType,
	lvl2ByID map[string]domain.Entry,
	maxDepth int,
	useDraft bool,
	parentAncestors map[string]bool,
	allowedPostTypes func(string) bool,
	addSurrogate func(id string),
) DeliveryEntry {
	tPT := ptBySlug[target.PostTypeSlug]
	proj := projectDeliveryEntry(target, tPT, siteBaseURL, useDraft, nil)
	if maxDepth < 2 {
		return proj
	}

	ancestors := make(map[string]bool, len(parentAncestors)+1)
	for k, v := range parentAncestors {
		ancestors[k] = v
	}
	ancestors[target.ID] = true

	tRefs := referenceFieldsMap(tPT)
	tRefKeys := make([]string, 0, len(tRefs))
	for fk := range tRefs {
		tRefKeys = append(tRefKeys, fk)
	}
	sort.Strings(tRefKeys)
	for _, fk := range tRefKeys {
		fDef := tRefs[fk]
		rawVal, exists := proj.Data[fk]
		if !exists || rawVal == nil {
			continue
		}
		if fDef.Constraints.Multiple {
			ids := extractRefIDsFromData(rawVal, true)
			out := make([]DeliveryEntry, 0, len(ids))
			for _, id := range ids {
				if ancestors[id] {
					continue
				}
				t2, ok := lvl2ByID[id]
				if !ok || (allowedPostTypes != nil && !allowedPostTypes(t2.PostTypeSlug)) {
					continue
				}
				addSurrogate(t2.ID)
				out = append(out, projectDeliveryEntry(t2, ptBySlug[t2.PostTypeSlug], siteBaseURL, useDraft, nil))
			}
			proj.Data[fk] = out
		} else {
			ids := extractRefIDsFromData(rawVal, false)
			if len(ids) == 1 && !ancestors[ids[0]] {
				if t2, ok := lvl2ByID[ids[0]]; ok && (allowedPostTypes == nil || allowedPostTypes(t2.PostTypeSlug)) {
					addSurrogate(t2.ID)
					proj.Data[fk] = projectDeliveryEntry(t2, ptBySlug[t2.PostTypeSlug], siteBaseURL, useDraft, nil)
				} else {
					proj.Data[fk] = nil
				}
			} else {
				proj.Data[fk] = nil
			}
		}
	}
	return proj
}

// populateDeliveryTree attaches nested published children up to maxDeliveryTreeDepth (5)
// using paginated level-by-level queries (breadth-first, cycle-protected, capped at 1000 total nodes)
// and expands references on tree children when expandSet is requested.
func (e *Engine) populateDeliveryTree(
	ctx context.Context,
	siteID string,
	siteBaseURL string,
	pt schema.PostType,
	ptBySlug map[string]schema.PostType,
	selfRefField string,
	roots []DeliveryEntry,
	locale string,
	expandSet map[string]bool,
	expandDepth int,
	includeSet map[string]bool,
	sortSpec store.EntrySort,
	useDraft bool,
	allowedPostTypes func(string) bool,
	addSurrogate func(id string),
) error {
	visited := make(map[string]bool, len(roots))
	frontier := make([]*DeliveryEntry, len(roots))
	for i := range roots {
		visited[roots[i].ID] = true
		frontier[i] = &roots[i]
	}
	totalNodes := len(roots)

	for depth := 1; depth <= maxDeliveryTreeDepth && len(frontier) > 0 && totalNodes < maxDeliveryTreeNodes; depth++ {
		parentIDs := make([]string, 0, len(frontier))
		for _, node := range frontier {
			parentIDs = append(parentIDs, node.ID)
		}

		// Batch parentIDs in chunks of 100 and cursor-paginate each chunk up to maxDeliveryTreeNodes.
		var levelChildren []DeliveryEntry
		var levelParents []string
		for start := 0; start < len(parentIDs) && totalNodes < maxDeliveryTreeNodes; start += 100 {
			end := start + 100
			if end > len(parentIDs) {
				end = len(parentIDs)
			}
			chunkParentIDs := parentIDs[start:end]

			var cursor *store.EntryCursor
			const maxTreePages = 20
			for page := 0; page < maxTreePages && totalNodes < maxDeliveryTreeNodes; page++ {
				remaining := maxDeliveryTreeNodes - totalNodes
				limit := 100
				if remaining < limit {
					limit = remaining
				}
				treeStatuses := []string{domain.EntryStatusPublished}
				treePubOnly := true
				if useDraft {
					treeStatuses = []string{domain.EntryStatusDraft, domain.EntryStatusPublished, domain.EntryStatusScheduled}
					treePubOnly = false
				}
				res, err := e.store.Entries().List(ctx, store.EntryListQuery{
					SiteID:        siteID,
					PostTypeID:    pt.ID,
					PostTypeSlug:  pt.Slug,
					Statuses:      treeStatuses,
					PublishedOnly: treePubOnly,
					Locale:        strings.TrimSpace(locale),
					Filters: []store.EntryFilter{{
						Field:     selfRefField,
						Op:        "in",
						Values:    chunkParentIDs,
						ValueType: store.IndexValueRef,
					}},
					Sort:   sortSpec,
					Limit:  limit,
					Cursor: cursor,
				})
				if err != nil {
					return domain.ErrInternal("failed to load tree children", err)
				}
				if len(res.Entries) == 0 {
					break
				}
				for _, child := range res.Entries {
					if totalNodes >= maxDeliveryTreeNodes {
						break
					}
					if visited[child.ID] {
						continue
					}
					childSrc := child.PublishedData
					if useDraft {
						childSrc = child.DraftData
					}
					pID, _ := childSrc[selfRefField].(string)
					if pID == "" {
						continue
					}
					visited[child.ID] = true
					totalNodes++
					addSurrogate(child.ID)
					levelChildren = append(levelChildren, projectDeliveryEntry(child, pt, siteBaseURL, useDraft, includeSet))
					levelParents = append(levelParents, pID)
				}
				if !res.HasMore || res.NextCursor == "" {
					break
				}
				nextCur, err := store.DecodeEntryCursor(res.NextCursor)
				if err != nil {
					break
				}
				cursor = nextCur
			}
		}

		if len(levelChildren) == 0 {
			break
		}

		if len(expandSet) > 0 {
			if err := e.expandDeliveryEntriesBatched(ctx, siteID, siteBaseURL, levelChildren, pt, ptBySlug, expandSet, expandDepth, useDraft, allowedPostTypes, addSurrogate); err != nil {
				return err
			}
		}

		childrenByParent := make(map[string][]DeliveryEntry)
		for idx, child := range levelChildren {
			pID := levelParents[idx]
			childrenByParent[pID] = append(childrenByParent[pID], child)
		}

		nextFrontier := make([]*DeliveryEntry, 0, len(levelChildren))
		for _, pNode := range frontier {
			kids := childrenByParent[pNode.ID]
			if len(kids) == 0 {
				continue
			}
			pNode.Children = kids
			for i := range pNode.Children {
				nextFrontier = append(nextFrontier, &pNode.Children[i])
			}
		}
		frontier = nextFrontier
	}
	return nil
}

func findSelfReferenceField(pt schema.PostType) string {
	fallback := ""
	for _, f := range pt.Fields {
		if f.Type == schema.FieldTypeReference && !f.Constraints.Multiple && containsString(f.Constraints.Targets, pt.Slug) {
			if f.Key == "parent" {
				return f.Key
			}
			if fallback == "" {
				fallback = f.Key
			}
		}
	}
	return fallback
}

func referenceFieldsMap(pt schema.PostType) map[string]schema.FieldDefinition {
	m := make(map[string]schema.FieldDefinition)
	for _, f := range pt.Fields {
		if f.Type == schema.FieldTypeReference {
			m[f.Key] = f
		}
	}
	return m
}

func extractRefIDsFromData(raw any, multiple bool) []string {
	if raw == nil {
		return nil
	}
	if !multiple {
		if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
			return []string{strings.TrimSpace(s)}
		}
		return nil
	}
	switch arr := raw.(type) {
	case []string:
		out := make([]string, 0, len(arr))
		for _, s := range arr {
			if t := strings.TrimSpace(s); t != "" {
				out = append(out, t)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

func parseIncludeSet(includes []string) (map[string]bool, error) {
	if len(includes) == 0 {
		return nil, nil
	}
	allowed := map[string]bool{
		"plainText":   true,
		"wordCount":   true,
		"headings":    true,
		"readingTime": true,
	}
	out := make(map[string]bool, len(includes))
	for _, inc := range includes {
		s := strings.TrimSpace(inc)
		if s == "" {
			continue
		}
		if !allowed[s] {
			return nil, domain.ErrBadRequest("invalid_include", fmt.Sprintf("unsupported include projection %q (allowed: plainText, wordCount, headings, readingTime)", s))
		}
		out[s] = true
	}
	return out, nil
}

func normalizeExpandDepth(expand []string, depth int) int {
	if len(expand) == 0 {
		return 0
	}
	if depth <= 0 {
		return 1
	}
	if depth > maxDeliveryExpandDepth {
		return maxDeliveryExpandDepth
	}
	return depth
}

func toStringSet(list []string) map[string]bool {
	if len(list) == 0 {
		return nil
	}
	m := make(map[string]bool, len(list))
	for _, s := range list {
		if t := strings.TrimSpace(s); t != "" {
			m[t] = true
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

func computeDeliveryPayloadETag(payload any) string {
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return `"sha256:` + hex.EncodeToString(sum[:]) + `"`
}

// ParseFilterQueryParams extracts filter[field][op]=value (and filter[field]=value) from URL query params.
func ParseFilterQueryParams(query map[string][]string) map[string]map[string]string {
	var out map[string]map[string]string
	keys := make([]string, 0, len(query))
	for k := range query {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		field, op, ok, _ := parseSingleFilterParamKey(k)
		if !ok {
			continue
		}
		vals := query[k]
		if len(vals) == 0 {
			continue
		}
		if out == nil {
			out = make(map[string]map[string]string)
		}
		if out[field] == nil {
			out[field] = make(map[string]string)
		}
		out[field][op] = vals[0]
	}
	return out
}

// ParseFilterQueryParamsStrict extracts filter[field][op]=value (and filter[field]=value) from URL query params
// and returns a 400 Bad Request APIError if any filter parameter has malformed syntax or empty field/operator.
func ParseFilterQueryParamsStrict(query map[string][]string) (map[string]map[string]string, error) {
	var out map[string]map[string]string
	keys := make([]string, 0, len(query))
	for k := range query {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		field, op, ok, malformed := parseSingleFilterParamKey(k)
		if malformed {
			return nil, domain.ErrBadRequest("invalid_filter", fmt.Sprintf("malformed filter query parameter %q", k))
		}
		if !ok {
			continue
		}
		vals := query[k]
		if len(vals) == 0 {
			continue
		}
		if out == nil {
			out = make(map[string]map[string]string)
		}
		if out[field] == nil {
			out[field] = make(map[string]string)
		}
		out[field][op] = vals[0]
	}
	return out, nil
}

func parseSingleFilterParamKey(k string) (field, op string, ok bool, malformed bool) {
	if k == "filter" || strings.HasPrefix(k, "filter]") {
		return "", "", false, true
	}
	if !strings.HasPrefix(k, "filter[") {
		return "", "", false, false
	}
	if !strings.HasSuffix(k, "]") {
		return "", "", false, true
	}
	inner := k[len("filter[") : len(k)-1]
	if inner == "" {
		return "", "", false, true
	}
	if idx := strings.Index(inner, "]["); idx >= 0 {
		rawField := inner[:idx]
		rawOp := inner[idx+2:]
		if strings.ContainsAny(rawField, "[]") || strings.ContainsAny(rawOp, "[]") {
			return "", "", false, true
		}
		field = strings.TrimSpace(rawField)
		op = strings.TrimSpace(rawOp)
		if field == "" || op == "" {
			return "", "", false, true
		}
		return field, op, true, false
	}
	if strings.ContainsAny(inner, "[]") {
		return "", "", false, true
	}
	field = strings.TrimSpace(inner)
	if field == "" {
		return "", "", false, true
	}
	return field, "eq", true, false
}
