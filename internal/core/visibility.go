package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

const (
	maxVisibilityCustomRulesBytes = 8 * 1024
	maxVisibilityCustomMDBytes    = 32 * 1024
	maxLLMsFullOutputBytes        = 2 * 1024 * 1024 // 2 MiB hard ceiling on /llms-full.txt
	maxRSSDescriptionRunes        = 320
	maxLLMsExcerptRunes           = 200
)

// ModelVisibilityOverview describes a Content Model's effective visibility participation
// and available summary/body fields for Admin UI rendering.
type ModelVisibilityOverview struct {
	Slug              string                         `json:"slug"`
	SingularName      string                         `json:"singularName"`
	PluralName        string                         `json:"pluralName"`
	Kind              string                         `json:"kind"`
	URLTemplate       string                         `json:"urlTemplate"`
	DisplayField      string                         `json:"displayField"`
	SummaryCandidates []string                       `json:"summaryCandidates"`
	BodyCandidates    []string                       `json:"bodyCandidates"`
	Effective         ModelVisibilityEffective       `json:"effective"`
	Override          domain.ModelVisibilitySettings `json:"override"`
}

// ModelVisibilityEffective holds resolved booleans/values after merging site defaults with per-model overrides.
type ModelVisibilityEffective struct {
	IncludeInSitemap  bool    `json:"includeInSitemap"`
	ChangeFreq        string  `json:"changeFreq"`
	Priority          float64 `json:"priority"`
	IncludeInRSS      bool    `json:"includeInRss"`
	SummaryField      string  `json:"summaryField"`
	BodyField         string  `json:"bodyField"`
	IncludeInLLMsTxt  bool    `json:"includeInLlmsTxt"`
	IncludeInLLMsFull bool    `json:"includeInLlmsFull"`
}

// VisibilityEndpoints lists canonical public artifact paths for a Site.
type VisibilityEndpoints struct {
	RobotsTxt   string `json:"robotsTxt"`
	SitemapXML  string `json:"sitemapXml"`
	SitemapJSON string `json:"sitemapJson"`
	RSSXML      string `json:"rssXml"`
	LLMsTxt     string `json:"llmsTxt"`
	LLMsFullTxt string `json:"llmsFullTxt"`
	Visibility  string `json:"visibility"`
	Redirects   string `json:"redirects"`
}

// SiteVisibilityView is the Admin Plane view returned by GET/PATCH /admin-api/v1/sites/{siteSlug}/visibility.
type SiteVisibilityView struct {
	SiteSlug       string                    `json:"siteSlug"`
	SiteName       string                    `json:"siteName"`
	BaseURL        string                    `json:"baseUrl"`
	Visibility     domain.VisibilitySettings `json:"visibility"`
	Models         []ModelVisibilityOverview `json:"models"`
	Crawlers       []domain.AICrawlerInfo    `json:"crawlers"`
	Endpoints      VisibilityEndpoints       `json:"endpoints"`
	RedirectsCount int                       `json:"redirectsCount"`
}

// UpdateSiteVisibilityInput updates SEO, AEO, and/or per-model visibility settings on a site.
type UpdateSiteVisibilityInput struct {
	SEO    *domain.SEOVisibilitySettings              `json:"seo"`
	AEO    *domain.AEOVisibilitySettings              `json:"aeo"`
	Models *map[string]domain.ModelVisibilitySettings `json:"models"`
}

// VisibilityPreviewResult returns a live-rendered preview of one public visibility artifact.
type VisibilityPreviewResult struct {
	Artifact    string `json:"artifact"`
	ContentType string `json:"contentType"`
	Enabled     bool   `json:"enabled"`
	Content     string `json:"content"`
	ETag        string `json:"etag"`
}

// PublicVisibilityPayload is the read-only JSON response for GET /delivery/v1/visibility.
type PublicVisibilityPayload struct {
	Site      PublicVisibilitySite `json:"site"`
	SEO       PublicSEOConfig      `json:"seo"`
	AEO       PublicAEOConfig      `json:"aeo"`
	JSONLD    []map[string]any     `json:"jsonLd"`
	Endpoints VisibilityEndpoints  `json:"endpoints"`
}

// PublicVisibilitySite holds non-secret site identity for frontend head tags.
type PublicVisibilitySite struct {
	Slug          string   `json:"slug"`
	Name          string   `json:"name"`
	BaseURL       string   `json:"baseUrl"`
	DefaultLocale string   `json:"defaultLocale"`
	Locales       []string `json:"locales"`
}

// PublicSEOConfig exposes frontend-facing technical SEO defaults.
type PublicSEOConfig struct {
	AllowIndexing      bool   `json:"allowIndexing"`
	TitleTemplate      string `json:"titleTemplate,omitempty"`
	DefaultDescription string `json:"defaultDescription,omitempty"`
	DefaultOGImageURL  string `json:"defaultOgImageUrl,omitempty"`
	TwitterHandle      string `json:"twitterHandle,omitempty"`
	SitemapEnabled     bool   `json:"sitemapEnabled"`
	RSSEnabled         bool   `json:"rssEnabled"`
}

// PublicAEOConfig exposes frontend-facing AEO metadata.
type PublicAEOConfig struct {
	Enabled         bool   `json:"enabled"`
	Summary         string `json:"summary,omitempty"`
	LLMsTxtEnabled  bool   `json:"llmsTxtEnabled"`
	LLMsFullEnabled bool   `json:"llmsFullEnabled"`
	CrawlerPolicy   string `json:"crawlerPolicy"`
}

func defaultVisibilityEndpoints() VisibilityEndpoints {
	return VisibilityEndpoints{
		RobotsTxt:   "/robots.txt",
		SitemapXML:  "/sitemap.xml",
		SitemapJSON: "/delivery/v1/sitemap.json",
		RSSXML:      "/rss.xml",
		LLMsTxt:     "/delivery/v1/llms.txt",
		LLMsFullTxt: "/llms-full.txt",
		Visibility:  "/delivery/v1/visibility",
		Redirects:   "/delivery/v1/redirects",
	}
}

func resolveModelVisibility(pt schema.PostType, vis domain.VisibilitySettings) (ModelVisibilityEffective, []string, []string) {
	hasURL := strings.TrimSpace(pt.URLTemplate) != ""
	isCollection := pt.EffectiveKind() == schema.PostTypeKindCollection

	summaryCandidates := make([]string, 0)
	bodyCandidates := make([]string, 0)
	for _, f := range pt.Fields {
		switch f.Type {
		case schema.FieldTypeText, schema.FieldTypeString:
			if f.Key != pt.DisplayField && f.Key != "slug" {
				summaryCandidates = append(summaryCandidates, f.Key)
			}
		case schema.FieldTypeRichHTML:
			bodyCandidates = append(bodyCandidates, f.Key)
		}
	}

	override := vis.Models[pt.Slug]

	includeSitemap := hasURL
	if override.IncludeInSitemap != nil {
		includeSitemap = *override.IncludeInSitemap
	}

	changeFreq := strings.TrimSpace(override.ChangeFreq)
	if changeFreq == "" {
		changeFreq = vis.SEO.Sitemap.DefaultChangeFreq
	}
	if !domain.IsValidSitemapChangeFreq(changeFreq) {
		changeFreq = domain.DefaultSitemapChangeFreq
	}

	priority := vis.SEO.Sitemap.DefaultPriority
	if override.Priority != nil {
		priority = *override.Priority
	}

	includeRSS := isCollection && hasURL
	if override.IncludeInRSS != nil {
		includeRSS = *override.IncludeInRSS && isCollection
	}

	summaryField := strings.TrimSpace(override.SummaryField)
	if summaryField == "" {
		summaryField = pickPreferredField(summaryCandidates, []string{"excerpt", "summary", "description", "subtitle", "lead", "tagline"})
	}

	bodyField := strings.TrimSpace(override.BodyField)
	if bodyField == "" {
		bodyField = pickPreferredField(bodyCandidates, []string{"body", "content", "article", "markdown", "html"})
	}

	includeLLMsTxt := hasURL
	if override.IncludeInLLMsTxt != nil {
		includeLLMsTxt = *override.IncludeInLLMsTxt
	}

	includeLLMsFull := hasURL
	if override.IncludeInLLMsFull != nil {
		includeLLMsFull = *override.IncludeInLLMsFull
	}

	return ModelVisibilityEffective{
		IncludeInSitemap:  includeSitemap,
		ChangeFreq:        changeFreq,
		Priority:          priority,
		IncludeInRSS:      includeRSS,
		SummaryField:      summaryField,
		BodyField:         bodyField,
		IncludeInLLMsTxt:  includeLLMsTxt,
		IncludeInLLMsFull: includeLLMsFull,
	}, summaryCandidates, bodyCandidates
}

func pickPreferredField(candidates []string, preferred []string) string {
	if len(candidates) == 0 {
		return ""
	}
	lowerMap := make(map[string]string, len(candidates))
	for _, c := range candidates {
		lowerMap[strings.ToLower(c)] = c
	}
	for _, p := range preferred {
		if orig, ok := lowerMap[p]; ok {
			return orig
		}
	}
	return candidates[0]
}

// GetSiteVisibility returns the full Admin visibility configuration, per-model matrix, and crawler catalog.
func (e *Engine) GetSiteVisibility(ctx context.Context, siteSlug string) (*SiteVisibilityView, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	pts, err := e.store.PostTypes().ListBySite(ctx, site.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list post types for visibility", err)
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].Slug < pts[j].Slug })

	redirects, err := e.store.Entries().ListRedirects(ctx, site.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list redirects for visibility", err)
	}

	models := make([]ModelVisibilityOverview, 0, len(pts))
	for _, pt := range pts {
		eff, sumCands, bodyCands := resolveModelVisibility(pt, site.Visibility)
		models = append(models, ModelVisibilityOverview{
			Slug:              pt.Slug,
			SingularName:      pt.SingularName,
			PluralName:        pt.PluralName,
			Kind:              pt.EffectiveKind(),
			URLTemplate:       pt.URLTemplate,
			DisplayField:      pt.DisplayField,
			SummaryCandidates: sumCands,
			BodyCandidates:    bodyCands,
			Effective:         eff,
			Override:          site.Visibility.Models[pt.Slug],
		})
	}

	return &SiteVisibilityView{
		SiteSlug:       site.Slug,
		SiteName:       site.Name,
		BaseURL:        site.BaseURL,
		Visibility:     site.Visibility,
		Models:         models,
		Crawlers:       domain.KnownAICrawlers(),
		Endpoints:      defaultVisibilityEndpoints(),
		RedirectsCount: len(redirects),
	}, nil
}

// UpdateSiteVisibility validates and updates a site's SEO & AEO visibility configuration.
func (e *Engine) UpdateSiteVisibility(ctx context.Context, siteSlug string, actor domain.Actor, input UpdateSiteVisibilityInput) (*SiteVisibilityView, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}

	now := e.now()
	var committedVis domain.VisibilitySettings
	if err := e.store.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
		if err := checkExactSchemaFingerprintTx(txCtx, tx); err != nil {
			return err
		}
		next, vErr := tx.GetSiteVisibility(txCtx)
		if vErr != nil {
			return domain.ErrInternal("failed to load visibility settings", vErr)
		}
		if input.SEO != nil {
			next.SEO = *input.SEO
		}
		if input.AEO != nil {
			next.AEO = *input.AEO
		}
		if input.Models != nil {
			cleaned := make(map[string]domain.ModelVisibilitySettings, len(*input.Models))
			for k, v := range *input.Models {
				slug := strings.TrimSpace(k)
				if slug != "" {
					cleaned[slug] = v
				}
			}
			next.Models = cleaned
		}

		pts, pErr := tx.ListPostTypes(txCtx)
		if pErr != nil {
			return domain.ErrInternal("failed to load post types", pErr)
		}
		ptBySlug := make(map[string]schema.PostType, len(pts))
		for _, pt := range pts {
			ptBySlug[pt.Slug] = pt
		}

		// Prune orphaned inherited references (from post types or media deleted after visibility was
		// previously saved) when the caller did not explicitly submit that section, so updating
		// unrelated settings is never permanently locked out.
		if input.Models == nil && len(next.Models) > 0 {
			pruned := make(map[string]domain.ModelVisibilitySettings, len(next.Models))
			for slug, m := range next.Models {
				if _, ok := ptBySlug[slug]; ok {
					pruned[slug] = m
				}
			}
			next.Models = pruned
		}
		if input.SEO == nil && strings.TrimSpace(next.SEO.DefaultOGImageAssetID) != "" {
			if asset, mErr := e.store.Media().GetByID(txCtx, site.ID, strings.TrimSpace(next.SEO.DefaultOGImageAssetID)); mErr != nil || asset == nil || asset.Status != domain.MediaStatusReady {
				next.SEO.DefaultOGImageAssetID = ""
			}
		}
		if input.AEO == nil && strings.TrimSpace(next.AEO.Entity.LogoAssetID) != "" {
			if asset, mErr := e.store.Media().GetByID(txCtx, site.ID, strings.TrimSpace(next.AEO.Entity.LogoAssetID)); mErr != nil || asset == nil || asset.Status != domain.MediaStatusReady {
				next.AEO.Entity.LogoAssetID = ""
			}
		}

		if err := e.validateVisibilitySettings(txCtx, site.ID, &next, ptBySlug); err != nil {
			return err
		}
		if err := tx.UpdateSiteVisibility(txCtx, next, now); err != nil {
			return domain.ErrInternal("failed to save visibility settings", err)
		}
		committedVis = next
		return nil
	}); err != nil {
		return nil, err
	}

	site.Visibility = committedVis
	site.UpdatedAt = now

	e.InvalidateDeliveryCache(ctx, "site:"+site.Slug, "visibility", "sitemap", "robots", "rss", "llms")
	e.emitOutboxEvent(ctx, newOutboxEvent(site.ID, domain.EventSiteVisibilityUpdated, "site", site.ID, map[string]any{
		"siteSlug":       site.Slug,
		"allowIndexing":  site.Visibility.SEO.AllowIndexing,
		"sitemapEnabled": site.Visibility.SEO.Sitemap.Enabled,
		"rssEnabled":     site.Visibility.SEO.RSS.Enabled,
		"aeoEnabled":     site.Visibility.AEO.Enabled,
		"crawlerPolicy":  site.Visibility.AEO.CrawlerPolicy,
	}, []string{"site:" + site.Slug, "visibility", "sitemap", "robots", "rss", "llms"}, site.UpdatedAt))
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "site.visibility.updated",
		ResourceType:   "site",
		ResourceID:     site.ID,
		DiffSummary: map[string]any{
			"allowIndexing":  site.Visibility.SEO.AllowIndexing,
			"sitemapEnabled": site.Visibility.SEO.Sitemap.Enabled,
			"rssEnabled":     site.Visibility.SEO.RSS.Enabled,
			"aeoEnabled":     site.Visibility.AEO.Enabled,
			"crawlerPolicy":  site.Visibility.AEO.CrawlerPolicy,
		},
	})

	return e.GetSiteVisibility(ctx, site.Slug)
}

func (e *Engine) validateVisibilitySettings(ctx context.Context, siteID string, v *domain.VisibilitySettings, ptBySlug map[string]schema.PostType) error {
	return e.validateVisibilitySettingsWithMedia(ctx, siteID, v, ptBySlug, nil)
}

func (e *Engine) validateVisibilitySettingsWithMedia(ctx context.Context, siteID string, v *domain.VisibilitySettings, ptBySlug map[string]schema.PostType, availableMediaIDs map[string]bool) error {
	var issues []domain.ValidationIssue

	hasReadyMedia := func(assetID string) bool {
		if availableMediaIDs != nil {
			return availableMediaIDs[assetID]
		}
		asset, err := e.store.Media().GetByID(ctx, siteID, assetID)
		return err == nil && asset != nil && asset.Status == domain.MediaStatusReady
	}

	v.SEO.TitleTemplate = strings.TrimSpace(v.SEO.TitleTemplate)
	v.SEO.DefaultDescription = strings.TrimSpace(v.SEO.DefaultDescription)
	v.SEO.DefaultOGImageAssetID = strings.TrimSpace(v.SEO.DefaultOGImageAssetID)
	v.SEO.TwitterHandle = strings.TrimSpace(v.SEO.TwitterHandle)
	v.SEO.RSS.Title = strings.TrimSpace(v.SEO.RSS.Title)
	v.SEO.RSS.Description = strings.TrimSpace(v.SEO.RSS.Description)
	v.AEO.Summary = strings.TrimSpace(v.AEO.Summary)
	v.AEO.CustomMarkdown = strings.TrimSpace(v.AEO.CustomMarkdown)
	v.AEO.Entity.Name = strings.TrimSpace(v.AEO.Entity.Name)
	v.AEO.Entity.LogoAssetID = strings.TrimSpace(v.AEO.Entity.LogoAssetID)

	if len(v.SEO.TitleTemplate) > 200 {
		issues = append(issues, domain.ValidationIssue{Field: "seo.titleTemplate", Code: "max_length", Message: "titleTemplate must be at most 200 characters"})
	}
	if len(v.SEO.DefaultDescription) > 500 {
		issues = append(issues, domain.ValidationIssue{Field: "seo.defaultDescription", Code: "max_length", Message: "defaultDescription must be at most 500 characters"})
	}
	if v.SEO.TwitterHandle != "" && strings.ContainsAny(v.SEO.TwitterHandle, " \t\r\n") {
		issues = append(issues, domain.ValidationIssue{Field: "seo.twitterHandle", Code: "invalid_format", Message: "twitterHandle must not contain whitespace"})
	}

	if v.SEO.DefaultOGImageAssetID != "" {
		if !hasReadyMedia(v.SEO.DefaultOGImageAssetID) {
			issues = append(issues, domain.ValidationIssue{Field: "seo.defaultOgImageAssetId", Code: "media_not_found", Message: "default OG image asset was not found or is not ready on this site"})
		}
	}

	// Robots validation
	cleanDisallow := make([]string, 0, len(v.SEO.Robots.DisallowPaths))
	seenDisallow := make(map[string]struct{}, len(v.SEO.Robots.DisallowPaths))
	for i, rawPath := range v.SEO.Robots.DisallowPaths {
		p := strings.TrimSpace(rawPath)
		if p == "" {
			continue
		}
		if strings.ContainsAny(p, "\r\n") || !strings.HasPrefix(p, "/") {
			issues = append(issues, domain.ValidationIssue{
				Field:   fmt.Sprintf("seo.robots.disallowPaths[%d]", i),
				Code:    "invalid_path",
				Message: "robots disallow path must start with '/' and contain no line breaks",
			})
			continue
		}
		if _, dup := seenDisallow[p]; !dup {
			seenDisallow[p] = struct{}{}
			cleanDisallow = append(cleanDisallow, p)
		}
	}
	v.SEO.Robots.DisallowPaths = cleanDisallow

	v.SEO.Robots.CustomRules = strings.ReplaceAll(strings.TrimSpace(v.SEO.Robots.CustomRules), "\r\n", "\n")
	if len(v.SEO.Robots.CustomRules) > maxVisibilityCustomRulesBytes {
		issues = append(issues, domain.ValidationIssue{Field: "seo.robots.customRules", Code: "max_length", Message: "robots customRules must be at most 8 KiB"})
	}

	// Sitemap validation
	if strings.TrimSpace(v.SEO.Sitemap.DefaultChangeFreq) == "" {
		v.SEO.Sitemap.DefaultChangeFreq = domain.DefaultSitemapChangeFreq
	}
	v.SEO.Sitemap.DefaultChangeFreq = strings.ToLower(strings.TrimSpace(v.SEO.Sitemap.DefaultChangeFreq))
	if !domain.IsValidSitemapChangeFreq(v.SEO.Sitemap.DefaultChangeFreq) {
		issues = append(issues, domain.ValidationIssue{Field: "seo.sitemap.defaultChangeFreq", Code: "invalid_enum", Message: "defaultChangeFreq must be one of always, hourly, daily, weekly, monthly, yearly, never"})
	}
	if v.SEO.Sitemap.DefaultPriority < 0 || v.SEO.Sitemap.DefaultPriority > 1 {
		issues = append(issues, domain.ValidationIssue{Field: "seo.sitemap.defaultPriority", Code: "out_of_range", Message: "defaultPriority must be between 0.0 and 1.0"})
	}

	// RSS validation
	if v.SEO.RSS.MaxItems == 0 {
		v.SEO.RSS.MaxItems = domain.DefaultRSSMaxItems
	}
	if v.SEO.RSS.MaxItems < 1 || v.SEO.RSS.MaxItems > 100 {
		issues = append(issues, domain.ValidationIssue{Field: "seo.rss.maxItems", Code: "out_of_range", Message: "rss.maxItems must be between 1 and 100"})
	}

	// AEO validation
	if len(v.AEO.Summary) > 1000 {
		issues = append(issues, domain.ValidationIssue{Field: "aeo.summary", Code: "max_length", Message: "aeo.summary must be at most 1000 characters"})
	}
	if len(v.AEO.CustomMarkdown) > maxVisibilityCustomMDBytes {
		issues = append(issues, domain.ValidationIssue{Field: "aeo.customMarkdown", Code: "max_length", Message: "aeo.customMarkdown must be at most 32 KiB"})
	}
	if v.AEO.MaxFullEntries == 0 {
		v.AEO.MaxFullEntries = domain.DefaultLLMsMaxFull
	}
	if v.AEO.MaxFullEntries < 1 || v.AEO.MaxFullEntries > 200 {
		issues = append(issues, domain.ValidationIssue{Field: "aeo.maxFullEntries", Code: "out_of_range", Message: "aeo.maxFullEntries must be between 1 and 200"})
	}
	if strings.TrimSpace(v.AEO.CrawlerPolicy) == "" {
		v.AEO.CrawlerPolicy = domain.AICrawlerPolicyAllowAll
	}
	v.AEO.CrawlerPolicy = strings.ToLower(strings.TrimSpace(v.AEO.CrawlerPolicy))
	if !domain.IsValidAICrawlerPolicy(v.AEO.CrawlerPolicy) {
		issues = append(issues, domain.ValidationIssue{Field: "aeo.crawlerPolicy", Code: "invalid_enum", Message: "crawlerPolicy must be one of allow_all, search_only, block_all, custom"})
	}

	cleanedBots := make(map[string]string, len(v.AEO.CustomBotRules))
	for bot, action := range v.AEO.CustomBotRules {
		b := strings.TrimSpace(bot)
		a := strings.ToLower(strings.TrimSpace(action))
		if b == "" {
			continue
		}
		if strings.ContainsAny(b, " \t\r\n") {
			issues = append(issues, domain.ValidationIssue{Field: "aeo.customBotRules." + b, Code: "invalid_format", Message: "crawler user-agent must not contain whitespace"})
			continue
		}
		if a != domain.AICrawlerRuleAllow && a != domain.AICrawlerRuleDisallow {
			issues = append(issues, domain.ValidationIssue{Field: "aeo.customBotRules." + b, Code: "invalid_enum", Message: "bot rule must be 'allow' or 'disallow'"})
			continue
		}
		cleanedBots[b] = a
	}
	v.AEO.CustomBotRules = cleanedBots

	// Entity JSON-LD validation
	if strings.TrimSpace(v.AEO.Entity.Type) == "" {
		v.AEO.Entity.Type = domain.EntityTypeOrganization
	}
	if v.AEO.Entity.Type != domain.EntityTypeOrganization && v.AEO.Entity.Type != domain.EntityTypePerson {
		issues = append(issues, domain.ValidationIssue{Field: "aeo.entity.type", Code: "invalid_enum", Message: "entity.type must be 'Organization' or 'Person'"})
	}
	if v.AEO.Entity.LogoAssetID != "" {
		if !hasReadyMedia(v.AEO.Entity.LogoAssetID) {
			issues = append(issues, domain.ValidationIssue{Field: "aeo.entity.logoAssetId", Code: "media_not_found", Message: "entity logo asset was not found or is not ready on this site"})
		}
	}
	cleanSameAs := make([]string, 0, len(v.AEO.Entity.SameAs))
	seenSameAs := make(map[string]struct{}, len(v.AEO.Entity.SameAs))
	for i, rawURL := range v.AEO.Entity.SameAs {
		u := strings.TrimSpace(rawURL)
		if u == "" {
			continue
		}
		if err := config.ValidateBaseURL(u); err != nil {
			issues = append(issues, domain.ValidationIssue{Field: fmt.Sprintf("aeo.entity.sameAs[%d]", i), Code: "invalid_url", Message: "sameAs entry must be a valid http:// or https:// URL"})
			continue
		}
		if _, dup := seenSameAs[u]; !dup {
			seenSameAs[u] = struct{}{}
			cleanSameAs = append(cleanSameAs, u)
		}
	}
	v.AEO.Entity.SameAs = cleanSameAs

	// Per-model overrides validation
	if v.Models == nil {
		v.Models = map[string]domain.ModelVisibilitySettings{}
	}
	for slug, m := range v.Models {
		pt, ok := ptBySlug[slug]
		if !ok {
			issues = append(issues, domain.ValidationIssue{Field: "models." + slug, Code: "unknown_post_type", Message: fmt.Sprintf("unknown content model %q", slug)})
			continue
		}
		if strings.TrimSpace(m.ChangeFreq) != "" {
			cf := strings.ToLower(strings.TrimSpace(m.ChangeFreq))
			if !domain.IsValidSitemapChangeFreq(cf) {
				issues = append(issues, domain.ValidationIssue{Field: "models." + slug + ".changeFreq", Code: "invalid_enum", Message: "changeFreq must be a valid sitemap frequency"})
			}
			m.ChangeFreq = cf
		}
		if m.Priority != nil && (*m.Priority < 0 || *m.Priority > 1) {
			issues = append(issues, domain.ValidationIssue{Field: "models." + slug + ".priority", Code: "out_of_range", Message: "priority must be between 0.0 and 1.0"})
		}
		fieldKeys := make(map[string]struct{}, len(pt.Fields))
		for _, f := range pt.Fields {
			fieldKeys[f.Key] = struct{}{}
		}
		if sf := strings.TrimSpace(m.SummaryField); sf != "" {
			if _, exists := fieldKeys[sf]; !exists {
				issues = append(issues, domain.ValidationIssue{Field: "models." + slug + ".summaryField", Code: "unknown_field", Message: fmt.Sprintf("summaryField %q does not exist on model %q", sf, slug)})
			}
			m.SummaryField = sf
		}
		if bf := strings.TrimSpace(m.BodyField); bf != "" {
			if _, exists := fieldKeys[bf]; !exists {
				issues = append(issues, domain.ValidationIssue{Field: "models." + slug + ".bodyField", Code: "unknown_field", Message: fmt.Sprintf("bodyField %q does not exist on model %q", bf, slug)})
			}
			m.BodyField = bf
		}
		v.Models[slug] = m
	}

	if len(issues) > 0 {
		return domain.ErrUnprocessable("validation_error", issues[0].Message, issues...)
	}
	v.Normalize()
	return nil
}

// --- Public Delivery Artifact Renderers ---

func joinPublicURL(baseURL, relOrAbs string) string {
	relOrAbs = strings.TrimSpace(relOrAbs)
	if strings.HasPrefix(relOrAbs, "http://") || strings.HasPrefix(relOrAbs, "https://") {
		return relOrAbs
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if relOrAbs == "" {
		return base
	}
	if !strings.HasPrefix(relOrAbs, "/") {
		relOrAbs = "/" + relOrAbs
	}
	if base == "" {
		return relOrAbs
	}
	return base + relOrAbs
}

func computeTextETag(s string) string {
	sum := sha256.Sum256([]byte(s))
	return `"sha256:` + hex.EncodeToString(sum[:]) + `"`
}

// RenderRobotsTxt generates robots.txt honoring allowIndexing, AI crawler policy, custom rules, and Sitemap directive.
func (e *Engine) RenderRobotsTxt(ctx context.Context, siteSlug string) (string, string, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return "", "", err
	}
	v := site.Visibility

	var sb strings.Builder
	if !v.SEO.AllowIndexing {
		sb.WriteString("# Indexing disabled in OvertCMS Visibility settings\n")
		sb.WriteString("User-agent: *\n")
		sb.WriteString("Disallow: /\n")
		out := sb.String()
		return out, computeTextETag(out), nil
	}

	writeDisallowPaths := func() {
		for _, p := range v.SEO.Robots.DisallowPaths {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				fmt.Fprintf(&sb, "Disallow: %s\n", trimmed)
			}
		}
	}

	sb.WriteString("User-agent: *\n")
	sb.WriteString("Allow: /\n")
	writeDisallowPaths()

	// AI Crawler rules. Per RFC 9309, a specific User-agent group overrides User-agent: *,
	// so every allowed bot block repeats site-wide DisallowPaths to prevent bypasses.
	crawlers := domain.KnownAICrawlers()
	switch v.AEO.CrawlerPolicy {
	case domain.AICrawlerPolicySearchOnly:
		sb.WriteString("\n# AI Search & Citation Crawlers (Allowed)\n")
		for _, c := range crawlers {
			if c.Role == domain.AICrawlerRoleSearch {
				fmt.Fprintf(&sb, "User-agent: %s\nAllow: /\n", c.UserAgent)
				writeDisallowPaths()
				sb.WriteString("\n")
			}
		}
		sb.WriteString("# AI Model Training Crawlers (Disallowed)\n")
		for _, c := range crawlers {
			if c.Role == domain.AICrawlerRoleTraining {
				fmt.Fprintf(&sb, "User-agent: %s\nDisallow: /\n\n", c.UserAgent)
			}
		}
	case domain.AICrawlerPolicyBlockAll:
		sb.WriteString("\n# AI Crawlers (Disallowed)\n")
		for _, c := range crawlers {
			fmt.Fprintf(&sb, "User-agent: %s\nDisallow: /\n\n", c.UserAgent)
		}
	case domain.AICrawlerPolicyCustom:
		if len(v.AEO.CustomBotRules) > 0 {
			bots := make([]string, 0, len(v.AEO.CustomBotRules))
			for bot := range v.AEO.CustomBotRules {
				bots = append(bots, bot)
			}
			sort.Strings(bots)
			sb.WriteString("\n# Custom AI Crawler Rules\n")
			for _, bot := range bots {
				rule := v.AEO.CustomBotRules[bot]
				if rule == domain.AICrawlerRuleDisallow {
					fmt.Fprintf(&sb, "User-agent: %s\nDisallow: /\n\n", bot)
				} else {
					fmt.Fprintf(&sb, "User-agent: %s\nAllow: /\n", bot)
					writeDisallowPaths()
					sb.WriteString("\n")
				}
			}
		}
	}

	if strings.TrimSpace(v.SEO.Robots.CustomRules) != "" {
		sb.WriteString("\n")
		sb.WriteString(strings.TrimSpace(v.SEO.Robots.CustomRules))
		sb.WriteString("\n")
	}

	if v.SEO.Sitemap.Enabled && v.SEO.Robots.IncludeSitemapDirective {
		sitemapURL := joinPublicURL(site.BaseURL, "/sitemap.xml")
		fmt.Fprintf(&sb, "\nSitemap: %s\n", sitemapURL)
	}

	out := sb.String()
	return out, computeTextETag(out), nil
}

type xmlURLSet struct {
	XMLName xml.Name    `xml:"urlset"`
	Xmlns   string      `xml:"xmlns,attr"`
	URLs    []xmlURLRow `xml:"url"`
}

type xmlURLRow struct {
	Loc        string `xml:"loc"`
	LastMod    string `xml:"lastmod,omitempty"`
	ChangeFreq string `xml:"changefreq,omitempty"`
	Priority   string `xml:"priority,omitempty"`
}

// RenderSitemapXML renders a standard sitemaps.org XML document for sitemap-enabled models.
func (e *Engine) RenderSitemapXML(ctx context.Context, siteSlug string, allowedPostTypes func(string) bool) (string, string, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return "", "", err
	}
	if !site.Visibility.SEO.Sitemap.Enabled {
		return "", "", domain.ErrNotFound("sitemap_disabled", "XML sitemap is disabled for this site")
	}

	pts, err := e.store.PostTypes().ListBySite(ctx, site.ID)
	if err != nil {
		return "", "", domain.ErrInternal("failed to list post types for sitemap", err)
	}
	effBySlug := make(map[string]ModelVisibilityEffective, len(pts))
	ptBySlug := make(map[string]schema.PostType, len(pts))
	for _, pt := range pts {
		eff, _, _ := resolveModelVisibility(pt, site.Visibility)
		effBySlug[pt.Slug] = eff
		ptBySlug[pt.Slug] = pt
	}

	items, err := e.store.Entries().ListPublishedSitemap(ctx, site.ID)
	if err != nil {
		return "", "", domain.ErrInternal("failed to list sitemap entries", err)
	}

	rows := make([]xmlURLRow, 0, len(items))
	for _, item := range items {
		if allowedPostTypes != nil && !allowedPostTypes(item.PostType) {
			continue
		}
		eff, ok := effBySlug[item.PostType]
		if !ok || !eff.IncludeInSitemap {
			continue
		}
		rawLoc := ""
		if pt, hasPT := ptBySlug[item.PostType]; hasPT && strings.TrimSpace(pt.URLTemplate) != "" && !strings.Contains(pt.URLTemplate, "{locale}") {
			rawLoc, _ = computePublicURL(site.BaseURL, pt.URLTemplate, item.Slug, site.DefaultLocale)
		}
		if rawLoc == "" {
			rawLoc = rewritePublicURLBase(site.BaseURL, item.URL)
		}
		loc := joinPublicURL(site.BaseURL, rawLoc)
		if loc == "" {
			continue
		}
		row := xmlURLRow{
			Loc:        loc,
			ChangeFreq: eff.ChangeFreq,
			Priority:   strconv.FormatFloat(eff.Priority, 'f', 1, 64),
		}
		if !item.UpdatedAt.IsZero() {
			row.LastMod = item.UpdatedAt.UTC().Format(time.RFC3339)
		}
		rows = append(rows, row)
	}

	doc := xmlURLSet{
		Xmlns: "http://www.sitemaps.org/schemas/sitemap/0.9",
		URLs:  rows,
	}
	encoded, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", "", domain.ErrInternal("failed to marshal sitemap xml", err)
	}
	out := xml.Header + string(encoded) + "\n"
	return out, computeTextETag(out), nil
}

type rssDocument struct {
	XMLName xml.Name   `xml:"rss"`
	Version string     `xml:"version,attr"`
	AtomNS  string     `xml:"xmlns:atom,attr"`
	Channel rssChannel `xml:"channel"`
}

type rssAtomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
	Type string `xml:"type,attr"`
}

type rssChannel struct {
	Title         string       `xml:"title"`
	Link          string       `xml:"link"`
	Description   string       `xml:"description"`
	Language      string       `xml:"language,omitempty"`
	LastBuildDate string       `xml:"lastBuildDate,omitempty"`
	AtomLink      *rssAtomLink `xml:"atom:link,omitempty"`
	Items         []rssItem    `xml:"item"`
}

type rssItem struct {
	Title       string  `xml:"title"`
	Link        string  `xml:"link"`
	GUID        rssGUID `xml:"guid"`
	PubDate     string  `xml:"pubDate,omitempty"`
	Category    string  `xml:"category,omitempty"`
	Description string  `xml:"description,omitempty"`
}

type rssGUID struct {
	IsPermaLink bool   `xml:"isPermaLink,attr"`
	Value       string `xml:",chardata"`
}

type publishedFeedEntry struct {
	PostType    schema.PostType
	Effective   ModelVisibilityEffective
	Entry       domain.Entry
	PublishedAt time.Time
}

func (e *Engine) listPublishedEntriesForModels(
	ctx context.Context,
	site *domain.Site,
	pts []schema.PostType,
	predicate func(pt schema.PostType, eff ModelVisibilityEffective) bool,
	perModelLimit int,
) ([]publishedFeedEntry, error) {
	if perModelLimit <= 0 {
		perModelLimit = 50
	}
	all := make([]publishedFeedEntry, 0)
	for _, pt := range pts {
		eff, _, _ := resolveModelVisibility(pt, site.Visibility)
		if !predicate(pt, eff) {
			continue
		}
		var cursor *store.EntryCursor
		collected := 0
		for collected < perModelLimit {
			pageSize := perModelLimit - collected
			if pageSize > 100 {
				pageSize = 100
			}
			res, err := e.store.Entries().List(ctx, store.EntryListQuery{
				SiteID:        site.ID,
				PostTypeID:    pt.ID,
				PostTypeSlug:  pt.Slug,
				PublishedOnly: true,
				Sort: store.EntrySort{
					Field:     "publishedAt",
					Desc:      true,
					ValueType: store.IndexValueSystemTime,
				},
				Limit:  pageSize,
				Cursor: cursor,
			})
			if err != nil {
				return nil, err
			}
			for _, ent := range res.Entries {
				if ent.PublishedData == nil {
					continue
				}
				pubAt := ent.UpdatedAt
				if ent.PublishedAt != nil && !ent.PublishedAt.IsZero() {
					pubAt = *ent.PublishedAt
				}
				all = append(all, publishedFeedEntry{
					PostType:    pt,
					Effective:   eff,
					Entry:       ent,
					PublishedAt: pubAt.UTC(),
				})
				collected++
				if collected >= perModelLimit {
					break
				}
			}
			if !res.HasMore || res.NextCursor == "" {
				break
			}
			dec, err := store.DecodeEntryCursor(res.NextCursor)
			if err != nil {
				break
			}
			cursor = dec
		}
	}

	sort.Slice(all, func(i, j int) bool {
		if !all[i].PublishedAt.Equal(all[j].PublishedAt) {
			return all[i].PublishedAt.After(all[j].PublishedAt)
		}
		return all[i].Entry.ID > all[j].Entry.ID
	})
	return all, nil
}

func extractEntryTitle(pt schema.PostType, entry domain.Entry) string {
	data := entry.PublishedData
	if data == nil {
		data = entry.DraftData
	}
	if pt.DisplayField != "" {
		if s, ok := data[pt.DisplayField].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	for _, key := range []string{"title", "name", "heading", "headline"} {
		if s, ok := data[key].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	// Never fall back to entry.DisplayLabel for published entries because DisplayLabel
	// tracks DraftData edits; scan PublishedData deterministically instead.
	if entry.PublishedData != nil {
		for _, f := range pt.Fields {
			if f.Type == schema.FieldTypeString || f.Type == schema.FieldTypeSlug {
				if s, ok := data[f.Key].(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
	} else if strings.TrimSpace(entry.DisplayLabel) != "" {
		return strings.TrimSpace(entry.DisplayLabel)
	}
	if strings.TrimSpace(entry.Slug) != "" {
		return strings.TrimSpace(entry.Slug)
	}
	return entry.ID
}

func extractEntrySummary(eff ModelVisibilityEffective, entry domain.Entry, maxRunes int) string {
	data := entry.PublishedData
	if data == nil {
		return ""
	}
	if eff.SummaryField != "" {
		if s, ok := data[eff.SummaryField].(string); ok && strings.TrimSpace(s) != "" {
			return truncateRunes(normalizeWhitespace(s), maxRunes)
		}
	}
	if eff.BodyField != "" {
		if htmlStr, ok := data[eff.BodyField].(string); ok && strings.TrimSpace(htmlStr) != "" {
			proj := validate.ProjectHTML(htmlStr)
			if strings.TrimSpace(proj.PlainText) != "" {
				return truncateRunes(proj.PlainText, maxRunes)
			}
		}
	}
	return ""
}

func extractEntryBodyPlainText(pt schema.PostType, eff ModelVisibilityEffective, entry domain.Entry) string {
	data := entry.PublishedData
	if data == nil {
		return ""
	}
	if eff.BodyField != "" {
		if htmlStr, ok := data[eff.BodyField].(string); ok && strings.TrimSpace(htmlStr) != "" {
			proj := validate.ProjectHTML(htmlStr)
			if strings.TrimSpace(proj.PlainText) != "" {
				return strings.TrimSpace(proj.PlainText)
			}
		}
	}
	var parts []string
	for _, f := range pt.Fields {
		if f.Key == pt.DisplayField || f.Key == "slug" {
			continue
		}
		raw, ok := data[f.Key]
		if !ok || raw == nil {
			continue
		}
		switch f.Type {
		case schema.FieldTypeRichHTML:
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				proj := validate.ProjectHTML(s)
				if proj.PlainText != "" {
					parts = append(parts, proj.PlainText)
				}
			}
		case schema.FieldTypeText, schema.FieldTypeString:
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				parts = append(parts, strings.TrimSpace(s))
			}
		}
	}
	return strings.Join(parts, "\n\n")
}

func normalizeWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return strings.TrimSpace(string(runes[:maxRunes-1])) + "…"
}

// RenderRSSXML renders a valid RSS 2.0 feed for all RSS-enabled collections (or one specific postTypeSlug).
func (e *Engine) RenderRSSXML(ctx context.Context, siteSlug, postTypeSlug string, allowedPostTypes func(string) bool) (string, string, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return "", "", err
	}
	if !site.Visibility.SEO.RSS.Enabled {
		return "", "", domain.ErrNotFound("rss_disabled", "RSS feed is disabled for this site")
	}

	pts, err := e.store.PostTypes().ListBySite(ctx, site.ID)
	if err != nil {
		return "", "", domain.ErrInternal("failed to list post types for rss", err)
	}

	targetSlug := strings.TrimSpace(postTypeSlug)
	var targetPT *schema.PostType
	if targetSlug != "" {
		if allowedPostTypes != nil && !allowedPostTypes(targetSlug) {
			return "", "", domain.ErrForbidden("post_type_not_allowed", fmt.Sprintf("post type %q is not accessible", targetSlug))
		}
		for i := range pts {
			if pts[i].Slug == targetSlug {
				targetPT = &pts[i]
				break
			}
		}
		if targetPT == nil {
			return "", "", domain.ErrNotFound("post_type_not_found", fmt.Sprintf("post type %q not found", targetSlug))
		}
		eff, _, _ := resolveModelVisibility(*targetPT, site.Visibility)
		if !eff.IncludeInRSS {
			return "", "", domain.ErrNotFound("rss_disabled", fmt.Sprintf("RSS feed is not enabled for post type %q", targetSlug))
		}
		pts = []schema.PostType{*targetPT}
	}

	maxItems := site.Visibility.SEO.RSS.MaxItems
	if maxItems <= 0 {
		maxItems = domain.DefaultRSSMaxItems
	}

	collected, err := e.listPublishedEntriesForModels(ctx, site, pts, func(pt schema.PostType, eff ModelVisibilityEffective) bool {
		if allowedPostTypes != nil && !allowedPostTypes(pt.Slug) {
			return false
		}
		return eff.IncludeInRSS
	}, maxItems)
	if err != nil {
		return "", "", domain.ErrInternal("failed to query entries for rss", err)
	}
	if len(collected) > maxItems {
		collected = collected[:maxItems]
	}

	feedTitle := strings.TrimSpace(site.Visibility.SEO.RSS.Title)
	if feedTitle == "" {
		feedTitle = site.Name
	}
	if targetPT != nil {
		feedTitle = fmt.Sprintf("%s — %s", feedTitle, targetPT.PluralName)
	}
	feedDesc := strings.TrimSpace(site.Visibility.SEO.RSS.Description)
	if feedDesc == "" {
		feedDesc = strings.TrimSpace(site.Visibility.SEO.DefaultDescription)
	}
	if feedDesc == "" {
		feedDesc = fmt.Sprintf("Latest updates from %s", site.Name)
	}

	selfPath := "/rss.xml"
	if targetPT != nil {
		selfPath = "/delivery/v1/" + url.PathEscape(targetPT.Slug) + "/rss.xml"
	}

	rssItems := make([]rssItem, 0, len(collected))
	var latest time.Time
	for _, row := range collected {
		if row.PublishedAt.After(latest) {
			latest = row.PublishedAt
		}
		link := joinPublicURL(site.BaseURL, resolveDeliveryPublicURL(site.BaseURL, row.PostType, row.Entry))
		if link == "" {
			link = joinPublicURL(site.BaseURL, "/"+row.PostType.Slug+"/"+row.Entry.Slug)
		}
		isPermaLink := strings.HasPrefix(link, "http://") || strings.HasPrefix(link, "https://")
		guidVal := link
		if !isPermaLink {
			guidVal = row.Entry.ID
		}
		rssItems = append(rssItems, rssItem{
			Title:       extractEntryTitle(row.PostType, row.Entry),
			Link:        link,
			GUID:        rssGUID{IsPermaLink: isPermaLink, Value: guidVal},
			PubDate:     row.PublishedAt.Format(time.RFC1123Z),
			Category:    row.PostType.PluralName,
			Description: extractEntrySummary(row.Effective, row.Entry, maxRSSDescriptionRunes),
		})
	}

	channelLink := strings.TrimSpace(site.BaseURL)
	if channelLink == "" {
		channelLink = "/"
	}
	channel := rssChannel{
		Title:       feedTitle,
		Link:        channelLink,
		Description: feedDesc,
		Language:    site.DefaultLocale,
		AtomLink: &rssAtomLink{
			Href: joinPublicURL(site.BaseURL, selfPath),
			Rel:  "self",
			Type: "application/rss+xml",
		},
		Items: rssItems,
	}
	if !latest.IsZero() {
		channel.LastBuildDate = latest.UTC().Format(time.RFC1123Z)
	}

	doc := rssDocument{
		Version: "2.0",
		AtomNS:  "http://www.w3.org/2005/Atom",
		Channel: channel,
	}
	encoded, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", "", domain.ErrInternal("failed to marshal rss xml", err)
	}
	out := xml.Header + string(encoded) + "\n"
	return out, computeTextETag(out), nil
}

func sanitizeMarkdownSingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func escapeMarkdownLinkText(s string) string {
	s = sanitizeMarkdownSingleLine(s)
	s = strings.ReplaceAll(s, "[", `\[`)
	s = strings.ReplaceAll(s, "]", `\]`)
	s = strings.ReplaceAll(s, "(", `\(`)
	s = strings.ReplaceAll(s, ")", `\)`)
	return s
}

func escapeMarkdownLinkURL(u string) string {
	u = strings.ReplaceAll(u, "\r", "")
	u = strings.ReplaceAll(u, "\n", "")
	u = strings.ReplaceAll(u, " ", "%20")
	u = strings.ReplaceAll(u, "(", "%28")
	u = strings.ReplaceAll(u, ")", "%29")
	u = strings.ReplaceAll(u, "<", "%3C")
	u = strings.ReplaceAll(u, ">", "%3E")
	return u
}

func formatMarkdownBlockquote(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\n> ")
}

func markdownContainsHeading(md string) bool {
	for _, line := range strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(trimmed, "#") {
			return true
		}
	}
	return false
}

// RenderPublicLLMsTxt renders a strictly llmstxt.org-compliant Markdown index of published
// AEO-enabled content (H1 title -> blockquote summary -> optional prose details -> H2 link
// sections per model -> standard "## Optional" secondary links; zero internal CMS details).
func (e *Engine) RenderPublicLLMsTxt(ctx context.Context, siteSlug string, allowedPostTypes func(string) bool) (string, string, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return "", "", err
	}
	if !site.Visibility.AEO.Enabled || !site.Visibility.AEO.LLMsTxtEnabled {
		return "", "", domain.ErrNotFound("llms_txt_disabled", "llms.txt is disabled for this site")
	}

	pts, err := e.store.PostTypes().ListBySite(ctx, site.ID)
	if err != nil {
		return "", "", domain.ErrInternal("failed to list post types for llms.txt", err)
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].Slug < pts[j].Slug })

	var sb strings.Builder
	// 1. Required H1 title
	fmt.Fprintf(&sb, "# %s\n", sanitizeMarkdownSingleLine(site.Name))

	// 2. Recommended concise blockquote summary
	summary := strings.TrimSpace(site.Visibility.AEO.Summary)
	if summary == "" {
		summary = strings.TrimSpace(site.Visibility.SEO.DefaultDescription)
	}
	if summary != "" {
		fmt.Fprintf(&sb, "\n> %s\n", formatMarkdownBlockquote(summary))
	}

	// 3. Optional non-heading context/details (per llmstxt.org spec, prose without headings goes before the first H2)
	customMD := strings.TrimSpace(site.Visibility.AEO.CustomMarkdown)
	customHasHeadings := customMD != "" && markdownContainsHeading(customMD)
	if customMD != "" && !customHasHeadings {
		sb.WriteString("\n")
		sb.WriteString(customMD)
		sb.WriteString("\n")
	}

	// 4. H2 link sections grouped by AEO-enabled Content Model
	entries, err := e.listPublishedEntriesForModels(ctx, site, pts, func(pt schema.PostType, eff ModelVisibilityEffective) bool {
		if allowedPostTypes != nil && !allowedPostTypes(pt.Slug) {
			return false
		}
		return eff.IncludeInLLMsTxt
	}, 100)
	if err != nil {
		return "", "", domain.ErrInternal("failed to list entries for llms.txt", err)
	}

	grouped := make(map[string][]publishedFeedEntry)
	for _, row := range entries {
		grouped[row.PostType.Slug] = append(grouped[row.PostType.Slug], row)
	}
	for _, pt := range pts {
		rows := grouped[pt.Slug]
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(&sb, "\n## %s\n\n", sanitizeMarkdownSingleLine(pt.PluralName))
		for _, row := range rows {
			title := escapeMarkdownLinkText(extractEntryTitle(pt, row.Entry))
			link := escapeMarkdownLinkURL(joinPublicURL(site.BaseURL, resolveDeliveryPublicURL(site.BaseURL, pt, row.Entry)))
			excerpt := sanitizeMarkdownSingleLine(extractEntrySummary(row.Effective, row.Entry, maxLLMsExcerptRunes))
			switch {
			case link != "":
				if excerpt != "" {
					fmt.Fprintf(&sb, "- [%s](%s): %s\n", title, link, excerpt)
				} else {
					fmt.Fprintf(&sb, "- [%s](%s)\n", title, link)
				}
			case excerpt != "":
				fmt.Fprintf(&sb, "- %s: %s\n", title, excerpt)
			default:
				fmt.Fprintf(&sb, "- %s\n", title)
			}
		}
	}

	// If the owner authored custom H2 sections in customMarkdown, include them verbatim as H2 sections.
	if customHasHeadings {
		sb.WriteString("\n")
		sb.WriteString(customMD)
		sb.WriteString("\n")
	}

	// 5. Standard llmstxt.org "## Optional" section for secondary/machine-readable resources
	var optionalLinks []string
	if site.Visibility.AEO.LLMsFullEnabled {
		optionalLinks = append(optionalLinks, fmt.Sprintf("- [Full Content Digest](%s): Complete plain-text Markdown corpus of published content.", escapeMarkdownLinkURL(joinPublicURL(site.BaseURL, "/llms-full.txt"))))
	}
	if site.Visibility.SEO.Sitemap.Enabled {
		optionalLinks = append(optionalLinks, fmt.Sprintf("- [XML Sitemap](%s): Complete index of published site URLs.", escapeMarkdownLinkURL(joinPublicURL(site.BaseURL, "/sitemap.xml"))))
	}
	if site.Visibility.SEO.RSS.Enabled {
		optionalLinks = append(optionalLinks, fmt.Sprintf("- [RSS Feed](%s): Chronological RSS 2.0 feed of recent updates.", escapeMarkdownLinkURL(joinPublicURL(site.BaseURL, "/rss.xml"))))
	}
	if len(optionalLinks) > 0 {
		sb.WriteString("\n## Optional\n\n")
		for _, item := range optionalLinks {
			sb.WriteString(item)
			sb.WriteString("\n")
		}
	}

	out := sb.String()
	return out, computeTextETag(out), nil
}

// RenderLLMsFullTxt renders a safely bounded full plain-text/Markdown corpus of published AEO-enabled entries.
func (e *Engine) RenderLLMsFullTxt(ctx context.Context, siteSlug string, allowedPostTypes func(string) bool) (string, string, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return "", "", err
	}
	if !site.Visibility.AEO.Enabled || !site.Visibility.AEO.LLMsFullEnabled {
		return "", "", domain.ErrNotFound("llms_full_disabled", "llms-full.txt is disabled for this site")
	}

	pts, err := e.store.PostTypes().ListBySite(ctx, site.ID)
	if err != nil {
		return "", "", domain.ErrInternal("failed to list post types for llms-full.txt", err)
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].Slug < pts[j].Slug })

	maxEntries := site.Visibility.AEO.MaxFullEntries
	if maxEntries <= 0 {
		maxEntries = domain.DefaultLLMsMaxFull
	}

	entries, err := e.listPublishedEntriesForModels(ctx, site, pts, func(pt schema.PostType, eff ModelVisibilityEffective) bool {
		if allowedPostTypes != nil && !allowedPostTypes(pt.Slug) {
			return false
		}
		return eff.IncludeInLLMsFull
	}, maxEntries)
	if err != nil {
		return "", "", domain.ErrInternal("failed to list entries for llms-full.txt", err)
	}
	if len(entries) > maxEntries {
		entries = entries[:maxEntries]
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "# %s — Full Content Digest\n\n", sanitizeMarkdownSingleLine(site.Name))
	if summary := strings.TrimSpace(site.Visibility.AEO.Summary); summary != "" {
		fmt.Fprintf(&sb, "> %s\n\n", formatMarkdownBlockquote(summary))
	}
	if strings.TrimSpace(site.Visibility.AEO.CustomMarkdown) != "" {
		sb.WriteString(strings.TrimSpace(site.Visibility.AEO.CustomMarkdown))
		sb.WriteString("\n\n---\n\n")
	}

	for _, row := range entries {
		var chunk strings.Builder
		title := sanitizeMarkdownSingleLine(extractEntryTitle(row.PostType, row.Entry))
		link := escapeMarkdownLinkURL(joinPublicURL(site.BaseURL, resolveDeliveryPublicURL(site.BaseURL, row.PostType, row.Entry)))
		fmt.Fprintf(&chunk, "## %s\n\n", title)
		fmt.Fprintf(&chunk, "- Collection: %s\n", sanitizeMarkdownSingleLine(row.PostType.PluralName))
		if link != "" {
			fmt.Fprintf(&chunk, "- URL: %s\n", link)
		}
		if !row.PublishedAt.IsZero() {
			fmt.Fprintf(&chunk, "- Published: %s\n", row.PublishedAt.Format(time.RFC3339))
		}
		body := extractEntryBodyPlainText(row.PostType, row.Effective, row.Entry)
		if body != "" {
			chunk.WriteString("\n")
			chunk.WriteString(body)
			chunk.WriteString("\n")
		}
		chunk.WriteString("\n---\n\n")

		if sb.Len()+chunk.Len() > maxLLMsFullOutputBytes {
			sb.WriteString("_Truncated at maximum 2 MiB corpus size._\n")
			break
		}
		sb.WriteString(chunk.String())
	}

	out := sb.String()
	return out, computeTextETag(out), nil
}

// GetPublicVisibility returns read-only SEO defaults, JSON-LD blocks, and active artifact paths for Delivery frontends.
func (e *Engine) GetPublicVisibility(ctx context.Context, siteSlug string) (*PublicVisibilityPayload, string, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, "", err
	}
	v := site.Visibility

	resolveMediaURL := func(assetID string) string {
		if strings.TrimSpace(assetID) == "" {
			return ""
		}
		asset, err := e.store.Media().GetByID(ctx, site.ID, assetID)
		if err != nil || asset == nil || asset.Status != domain.MediaStatusReady {
			return ""
		}
		return e.buildMediaURL(asset)
	}

	ogURL := resolveMediaURL(v.SEO.DefaultOGImageAssetID)
	logoURL := resolveMediaURL(v.AEO.Entity.LogoAssetID)

	entityName := strings.TrimSpace(v.AEO.Entity.Name)
	if entityName == "" {
		entityName = site.Name
	}
	entityType := v.AEO.Entity.Type
	if entityType == "" {
		entityType = domain.EntityTypeOrganization
	}

	entityLD := map[string]any{
		"@context": "https://schema.org",
		"@type":    entityType,
		"name":     entityName,
	}
	if site.BaseURL != "" {
		entityLD["url"] = site.BaseURL
	}
	if logoURL != "" {
		entityLD["logo"] = joinPublicURL(site.BaseURL, logoURL)
	}
	if len(v.AEO.Entity.SameAs) > 0 {
		entityLD["sameAs"] = append([]string(nil), v.AEO.Entity.SameAs...)
	}

	jsonLD := []map[string]any{entityLD}
	if site.BaseURL != "" {
		webSiteLD := map[string]any{
			"@context": "https://schema.org",
			"@type":    "WebSite",
			"name":     site.Name,
			"url":      site.BaseURL,
		}
		if desc := strings.TrimSpace(v.SEO.DefaultDescription); desc != "" {
			webSiteLD["description"] = desc
		}
		jsonLD = append(jsonLD, webSiteLD)
	}

	locales := make([]string, len(site.Locales))
	copy(locales, site.Locales)

	payload := &PublicVisibilityPayload{
		Site: PublicVisibilitySite{
			Slug:          site.Slug,
			Name:          site.Name,
			BaseURL:       site.BaseURL,
			DefaultLocale: site.DefaultLocale,
			Locales:       locales,
		},
		SEO: PublicSEOConfig{
			AllowIndexing:      v.SEO.AllowIndexing,
			TitleTemplate:      v.SEO.TitleTemplate,
			DefaultDescription: v.SEO.DefaultDescription,
			DefaultOGImageURL:  ogURL,
			TwitterHandle:      v.SEO.TwitterHandle,
			SitemapEnabled:     v.SEO.Sitemap.Enabled,
			RSSEnabled:         v.SEO.RSS.Enabled,
		},
		AEO: PublicAEOConfig{
			Enabled:         v.AEO.Enabled,
			Summary:         v.AEO.Summary,
			LLMsTxtEnabled:  v.AEO.Enabled && v.AEO.LLMsTxtEnabled,
			LLMsFullEnabled: v.AEO.Enabled && v.AEO.LLMsFullEnabled,
			CrawlerPolicy:   v.AEO.CrawlerPolicy,
		},
		JSONLD:    jsonLD,
		Endpoints: defaultVisibilityEndpoints(),
	}

	return payload, computeDeliveryPayloadETag(payload), nil
}

// PreviewVisibilityArtifact renders a live Admin preview of one generated visibility artifact.
func (e *Engine) PreviewVisibilityArtifact(ctx context.Context, siteSlug, artifact string) (*VisibilityPreviewResult, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	v := site.Visibility

	switch strings.ToLower(strings.TrimSpace(artifact)) {
	case "robots.txt", "robots":
		content, etag, err := e.RenderRobotsTxt(ctx, site.Slug)
		if err != nil {
			return nil, err
		}
		return &VisibilityPreviewResult{
			Artifact:    "robots.txt",
			ContentType: "text/plain; charset=utf-8",
			Enabled:     true,
			Content:     content,
			ETag:        etag,
		}, nil
	case "sitemap.xml", "sitemap":
		if !v.SEO.Sitemap.Enabled {
			return &VisibilityPreviewResult{
				Artifact:    "sitemap.xml",
				ContentType: "application/xml; charset=utf-8",
				Enabled:     false,
				Content:     "",
			}, nil
		}
		content, etag, err := e.RenderSitemapXML(ctx, site.Slug, nil)
		if err != nil {
			return nil, err
		}
		return &VisibilityPreviewResult{
			Artifact:    "sitemap.xml",
			ContentType: "application/xml; charset=utf-8",
			Enabled:     true,
			Content:     content,
			ETag:        etag,
		}, nil
	case "rss.xml", "rss":
		if !v.SEO.RSS.Enabled {
			return &VisibilityPreviewResult{
				Artifact:    "rss.xml",
				ContentType: "application/rss+xml; charset=utf-8",
				Enabled:     false,
				Content:     "",
			}, nil
		}
		content, etag, err := e.RenderRSSXML(ctx, site.Slug, "", nil)
		if err != nil {
			return nil, err
		}
		return &VisibilityPreviewResult{
			Artifact:    "rss.xml",
			ContentType: "application/rss+xml; charset=utf-8",
			Enabled:     true,
			Content:     content,
			ETag:        etag,
		}, nil
	case "llms.txt", "llms":
		if !v.AEO.Enabled || !v.AEO.LLMsTxtEnabled {
			return &VisibilityPreviewResult{
				Artifact:    "llms.txt",
				ContentType: "text/markdown; charset=utf-8",
				Enabled:     false,
				Content:     "",
			}, nil
		}
		content, etag, err := e.RenderPublicLLMsTxt(ctx, site.Slug, nil)
		if err != nil {
			return nil, err
		}
		return &VisibilityPreviewResult{
			Artifact:    "llms.txt",
			ContentType: "text/markdown; charset=utf-8",
			Enabled:     true,
			Content:     content,
			ETag:        etag,
		}, nil
	case "llms-full.txt", "llms-full":
		if !v.AEO.Enabled || !v.AEO.LLMsFullEnabled {
			return &VisibilityPreviewResult{
				Artifact:    "llms-full.txt",
				ContentType: "text/markdown; charset=utf-8",
				Enabled:     false,
				Content:     "",
			}, nil
		}
		content, etag, err := e.RenderLLMsFullTxt(ctx, site.Slug, nil)
		if err != nil {
			return nil, err
		}
		return &VisibilityPreviewResult{
			Artifact:    "llms-full.txt",
			ContentType: "text/markdown; charset=utf-8",
			Enabled:     true,
			Content:     content,
			ETag:        etag,
		}, nil
	default:
		return nil, domain.ErrBadRequest("invalid_visibility_artifact", "artifact must be one of robots.txt, sitemap.xml, rss.xml, llms.txt, llms-full.txt")
	}
}

// IsNotFoundVisibilityDisabled checks if an error is one of the disabled-artifact 404 errors.
func IsNotFoundVisibilityDisabled(err error) bool {
	var apiErr *domain.APIError
	if errors.As(err, &apiErr) {
		return apiErr.Status == 404
	}
	return false
}
