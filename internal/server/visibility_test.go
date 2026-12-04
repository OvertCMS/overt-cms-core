package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

func mustJSONDecode(t *testing.T, data []byte, dst any) {
	t.Helper()
	if err := json.Unmarshal(data, dst); err != nil {
		t.Fatalf("json.Unmarshal failed: %v\nbody=%s", err, string(data))
	}
}

func TestVisibilitySEOAndAEOEndToEnd(t *testing.T) {
	ctx := context.Background()
	srv, eng := setupTestServer(t, func(cfg *config.Config) {
		cfg.DefaultSiteName = "Acme Engineering"
		cfg.DefaultSiteBaseURL = "https://acme.example.com"
		cfg.AuthRequired = true
		cfg.DeliveryRequireAPIKey = false
		cfg.CookieSecure = false
		cfg.SecretKey = "0123456789abcdef0123456789abcdef"
		cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin}
		cfg.Bind = "127.0.0.1:0"
	})
	base := "http://" + srv.Addr("combined")

	// 1. Bootstrap initial Owner & create an Editor + Viewer + Agent API key to test RBAC & plane isolation.
	resp, body := doAuthReq(t, http.MethodPost, base+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@acme.example.com",
		"password":    "super-secure-password-123",
		"displayName": "Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup failed: %d %s", resp.StatusCode, body)
	}
	var setupRes struct {
		AccessToken string `json:"accessToken"`
	}
	mustJSONDecode(t, body, &setupRes)
	ownerHdr := map[string]string{"Authorization": "Bearer " + setupRes.AccessToken}

	// Invite an Editor (lacks site:manage)
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations", map[string]any{
		"email": "editor@acme.example.com",
		"role":  "editor",
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite editor failed: %d %s", resp.StatusCode, body)
	}
	var invRes struct {
		InviteToken string `json:"inviteToken"`
	}
	mustJSONDecode(t, body, &invRes)
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations/accept", map[string]any{
		"token":       invRes.InviteToken,
		"password":    "editor-password-123",
		"displayName": "Editor",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("accept editor failed: %d %s", resp.StatusCode, body)
	}
	var editorAuth struct {
		AccessToken string `json:"accessToken"`
	}
	mustJSONDecode(t, body, &editorAuth)
	editorHdr := map[string]string{"Authorization": "Bearer " + editorAuth.AccessToken}

	// RBAC: Editor cannot read or modify visibility settings (requires site:manage).
	resp, body = doAuthReq(t, http.MethodGet, base+"/admin-api/v1/sites/default/visibility", nil, editorHdr)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for editor GET visibility, got %d %s", resp.StatusCode, body)
	}
	resp, body = doAuthReq(t, http.MethodPatch, base+"/admin-api/v1/sites/default/visibility", map[string]any{}, editorHdr)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for editor PATCH visibility, got %d %s", resp.StatusCode, body)
	}

	// 2. Create two Content Models: "posts" (with urlTemplate) and "internal-notes" (no urlTemplate).
	for _, pt := range []map[string]any{
		{
			"slug":            "posts",
			"singularName":    "Post",
			"pluralName":      "Posts",
			"kind":            "collection",
			"urlTemplate":     "/blog/{slug}",
			"displayField":    "title",
			"slugSourceField": "title",
			"fields": []map[string]any{
				{"key": "title", "label": "Title", "type": "string", "required": true, "requiredOn": "draft"},
				{"key": "slug", "label": "Slug", "type": "slug", "required": true, "requiredOn": "publish", "unique": true},
				{"key": "excerpt", "label": "Excerpt", "type": "text"},
				{"key": "body", "label": "Body", "type": "rich_html"},
			},
		},
		{
			"slug":         "internal-notes",
			"singularName": "Internal Note",
			"pluralName":   "Internal Notes",
			"kind":         "collection",
			"displayField": "title",
			"fields": []map[string]any{
				{"key": "title", "label": "Title", "type": "string", "required": true, "requiredOn": "draft"},
			},
		},
	} {
		resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/sites/default/post-types", pt, ownerHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create post type %v failed: %d %s", pt["slug"], resp.StatusCode, body)
		}
	}

	// Publish one post + create one draft post (draft must NEVER leak into sitemap/rss/llms!).
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/sites/default/collections/posts/entries", map[string]any{
		"status": "published",
		"slug":   "introducing-overtcms",
		"data": map[string]any{
			"title":   "Introducing OvertCMS",
			"slug":    "introducing-overtcms",
			"excerpt": "A pure-Go AI-native headless CMS built for humans and agents.",
			"body":    "<h2>Why OvertCMS</h2><p>Clean architecture &amp; strict HTML5 validation.</p>",
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create published post failed: %d %s", resp.StatusCode, body)
	}

	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/sites/default/collections/posts/entries", map[string]any{
		"status": "draft",
		"slug":   "secret-unreleased-roadmap",
		"data": map[string]any{
			"title":   "Secret Unreleased Roadmap",
			"slug":    "secret-unreleased-roadmap",
			"excerpt": "DO_NOT_LEAK_DRAFT",
			"body":    "<p>DO_NOT_LEAK_DRAFT_BODY</p>",
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create draft post failed: %d %s", resp.StatusCode, body)
	}

	// 3. Check default Admin visibility view.
	resp, body = doAuthReq(t, http.MethodGet, base+"/admin-api/v1/sites/default/visibility", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET visibility failed: %d %s", resp.StatusCode, body)
	}
	var visView core.SiteVisibilityView
	mustJSONDecode(t, body, &visView)
	if !visView.Visibility.SEO.AllowIndexing || !visView.Visibility.SEO.Sitemap.Enabled || !visView.Visibility.SEO.RSS.Enabled {
		t.Fatalf("unexpected default SEO visibility: %+v", visView.Visibility.SEO)
	}
	if len(visView.Crawlers) < 5 {
		t.Fatalf("expected canonical AI crawler catalog, got %d", len(visView.Crawlers))
	}
	if len(visView.Models) != 2 {
		t.Fatalf("expected 2 models in visibility overview, got %d", len(visView.Models))
	}

	// 4. Test validation errors on PATCH visibility.
	resp, body = doAuthReq(t, http.MethodPatch, base+"/admin-api/v1/sites/default/visibility", map[string]any{
		"seo": map[string]any{
			"allowIndexing": true,
			"robots":        map[string]any{"disallowPaths": []string{"no-leading-slash"}},
			"sitemap":       map[string]any{"enabled": true, "defaultChangeFreq": "invalid-freq", "defaultPriority": 2.5},
			"rss":           map[string]any{"enabled": true, "maxItems": 999},
		},
		"aeo": map[string]any{
			"enabled":       true,
			"crawlerPolicy": "bogus_policy",
			"entity":        map[string]any{"type": "Alien", "sameAs": []string{"not-a-url"}},
		},
		"models": map[string]any{
			"nonexistent-model": map[string]any{"includeInSitemap": true},
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on invalid visibility payload, got %d %s", resp.StatusCode, body)
	}

	// 5. Update visibility with Search-Only AI policy, disallow paths, AEO summary, JSON-LD entity, and per-model overrides.
	boolTrue := true
	prio := 0.8
	resp, body = doAuthReq(t, http.MethodPatch, base+"/admin-api/v1/sites/default/visibility", map[string]any{
		"seo": map[string]any{
			"allowIndexing":      true,
			"titleTemplate":      "%s | Acme Engineering",
			"defaultDescription": "Engineering stories and platform updates from Acme.",
			"twitterHandle":      "@acme_eng",
			"robots": map[string]any{
				"includeSitemapDirective": true,
				"disallowPaths":           []string{"/preview/", "/internal/"},
				"customRules":             "Crawl-delay: 2",
			},
			"sitemap": map[string]any{
				"enabled":           true,
				"defaultChangeFreq": "daily",
				"defaultPriority":   0.6,
			},
			"rss": map[string]any{
				"enabled":     true,
				"title":       "Acme Engineering Blog",
				"description": "Latest engineering articles.",
				"maxItems":    20,
			},
		},
		"aeo": map[string]any{
			"enabled":         true,
			"summary":         "Acme Engineering builds fast, reliable developer tools.",
			"customMarkdown":  "- Docs: https://acme.example.com/docs",
			"llmsTxtEnabled":  true,
			"llmsFullEnabled": true,
			"maxFullEntries":  30,
			"crawlerPolicy":   domain.AICrawlerPolicySearchOnly,
			"entity": map[string]any{
				"type":   "Organization",
				"name":   "Acme Corp",
				"sameAs": []string{"https://github.com/acme", "https://x.com/acme_eng"},
			},
		},
		"models": map[string]any{
			"posts": map[string]any{
				"includeInSitemap":  boolTrue,
				"changeFreq":        "hourly",
				"priority":          prio,
				"includeInRss":      boolTrue,
				"summaryField":      "excerpt",
				"bodyField":         "body",
				"includeInLlmsTxt":  boolTrue,
				"includeInLlmsFull": boolTrue,
			},
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH visibility failed: %d %s", resp.StatusCode, body)
	}

	// 6. Verify /robots.txt (Search-Only AI policy: OAI-SearchBot Allowed, GPTBot Disallowed, Sitemap line present).
	resp, body = doAuthReq(t, http.MethodGet, base+"/robots.txt", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /robots.txt failed: %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("expected text/plain for robots.txt, got %q", resp.Header.Get("Content-Type"))
	}
	robotsText := string(body)
	for _, want := range []string{
		"Disallow: /preview/",
		"User-agent: OAI-SearchBot\nAllow: /",
		"User-agent: PerplexityBot\nAllow: /",
		"User-agent: GPTBot\nDisallow: /",
		"User-agent: ClaudeBot\nDisallow: /",
		"Crawl-delay: 2",
		"Sitemap: https://acme.example.com/sitemap.xml",
	} {
		if !strings.Contains(robotsText, want) {
			t.Fatalf("robots.txt missing %q:\n%s", want, robotsText)
		}
	}
	// Second request hits L2 cache & supports conditional 304 ETag!
	etag := resp.Header.Get("ETag")
	resp2, _ := doAuthReq(t, http.MethodGet, base+"/robots.txt", nil, map[string]string{"If-None-Match": etag})
	if resp2.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 on robots.txt with matching ETag, got %d", resp2.StatusCode)
	}

	// 7. Verify /sitemap.xml (valid XML, published post included with hourly/0.8, draft excluded).
	resp, body = doAuthReq(t, http.MethodGet, base+"/sitemap.xml", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /sitemap.xml failed: %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "application/xml") {
		t.Fatalf("expected application/xml, got %q", resp.Header.Get("Content-Type"))
	}
	var parsedSitemap struct {
		URLs []struct {
			Loc        string `xml:"loc"`
			ChangeFreq string `xml:"changefreq"`
			Priority   string `xml:"priority"`
		} `xml:"url"`
	}
	if err := xml.Unmarshal(body, &parsedSitemap); err != nil {
		t.Fatalf("invalid sitemap.xml: %v\n%s", err, body)
	}
	if len(parsedSitemap.URLs) != 1 || parsedSitemap.URLs[0].Loc != "https://acme.example.com/blog/introducing-overtcms" {
		t.Fatalf("unexpected sitemap URLs: %+v", parsedSitemap.URLs)
	}
	if parsedSitemap.URLs[0].ChangeFreq != "hourly" || parsedSitemap.URLs[0].Priority != "0.8" {
		t.Fatalf("expected hourly/0.8 override, got %+v", parsedSitemap.URLs[0])
	}
	if strings.Contains(string(body), "secret-unreleased-roadmap") {
		t.Fatalf("draft leaked into sitemap.xml!")
	}

	// 8. Verify /rss.xml AND per-collection /delivery/v1/posts/rss.xml.
	for _, rssPath := range []string{"/rss.xml", "/delivery/v1/rss.xml", "/delivery/v1/posts/rss.xml"} {
		resp, body = doAuthReq(t, http.MethodGet, base+rssPath, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: %d %s", rssPath, resp.StatusCode, body)
		}
		if !strings.Contains(resp.Header.Get("Content-Type"), "application/rss+xml") {
			t.Fatalf("expected application/rss+xml for %s, got %q", rssPath, resp.Header.Get("Content-Type"))
		}
		var parsedRSS struct {
			Channel struct {
				Title string `xml:"title"`
				Items []struct {
					Title       string `xml:"title"`
					Link        string `xml:"link"`
					Description string `xml:"description"`
				} `xml:"item"`
			} `xml:"channel"`
		}
		if err := xml.Unmarshal(body, &parsedRSS); err != nil {
			t.Fatalf("invalid rss xml on %s: %v\n%s", rssPath, err, body)
		}
		if len(parsedRSS.Channel.Items) != 1 || parsedRSS.Channel.Items[0].Title != "Introducing OvertCMS" {
			t.Fatalf("unexpected RSS items on %s: %+v", rssPath, parsedRSS.Channel.Items)
		}
		if strings.Contains(string(body), "DO_NOT_LEAK_DRAFT") {
			t.Fatalf("draft leaked into %s!", rssPath)
		}
	}

	// 9. Verify /delivery/v1/llms.txt AND /llms-full.txt (clean AEO Markdown, no drafts, no secrets).
	resp, body = doAuthReq(t, http.MethodGet, base+"/delivery/v1/llms.txt", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /delivery/v1/llms.txt failed: %d %s", resp.StatusCode, body)
	}
	llmsPub := string(body)
	for _, want := range []string{
		"# Acme Engineering",
		"> Acme Engineering builds fast, reliable developer tools.",
		"https://acme.example.com/docs",
		"## Posts",
		"- [Introducing OvertCMS](https://acme.example.com/blog/introducing-overtcms):",
		"## Optional",
		"- [Full Content Digest](https://acme.example.com/llms-full.txt):",
		"- [XML Sitemap](https://acme.example.com/sitemap.xml):",
		"- [RSS Feed](https://acme.example.com/rss.xml):",
	} {
		if !strings.Contains(llmsPub, want) {
			t.Fatalf("/delivery/v1/llms.txt missing %q:\n%s", want, llmsPub)
		}
	}
	// Verify strict llmstxt.org section order: H1 -> blockquote -> non-heading details -> ## Posts -> ## Optional.
	idxH1 := strings.Index(llmsPub, "# Acme Engineering")
	idxQuote := strings.Index(llmsPub, "> Acme Engineering")
	idxDetails := strings.Index(llmsPub, "https://acme.example.com/docs")
	idxPosts := strings.Index(llmsPub, "## Posts")
	idxOptional := strings.Index(llmsPub, "## Optional")
	if idxH1 >= idxQuote || idxQuote >= idxDetails || idxDetails >= idxPosts || idxPosts >= idxOptional {
		t.Fatalf("llms.txt violated llmstxt.org section ordering (%d, %d, %d, %d, %d):\n%s",
			idxH1, idxQuote, idxDetails, idxPosts, idxOptional, llmsPub)
	}
	if strings.Contains(llmsPub, "DO_NOT_LEAK_DRAFT") {
		t.Fatalf("draft leaked into /delivery/v1/llms.txt!")
	}

	resp, body = doAuthReq(t, http.MethodGet, base+"/llms-full.txt", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /llms-full.txt failed: %d %s", resp.StatusCode, body)
	}
	llmsFull := string(body)
	if !strings.Contains(llmsFull, "Clean architecture & strict HTML5 validation.") {
		t.Fatalf("/llms-full.txt missing plain-text body:\n%s", llmsFull)
	}
	if strings.Contains(llmsFull, "DO_NOT_LEAK_DRAFT") {
		t.Fatalf("draft leaked into /llms-full.txt!")
	}

	// 10. Verify /delivery/v1/visibility JSON-LD & SEO payload.
	resp, body = doAuthReq(t, http.MethodGet, base+"/delivery/v1/visibility", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /delivery/v1/visibility failed: %d %s", resp.StatusCode, body)
	}
	var pubVis core.PublicVisibilityPayload
	mustJSONDecode(t, body, &pubVis)
	if pubVis.SEO.TitleTemplate != "%s | Acme Engineering" || pubVis.AEO.CrawlerPolicy != domain.AICrawlerPolicySearchOnly {
		t.Fatalf("unexpected public visibility payload: %+v", pubVis)
	}
	if len(pubVis.JSONLD) != 2 || pubVis.JSONLD[0]["@type"] != "Organization" || pubVis.JSONLD[0]["name"] != "Acme Corp" {
		t.Fatalf("unexpected JSON-LD payload: %+v", pubVis.JSONLD)
	}

	// 11. Verify Admin live preview endpoint for all 5 artifacts + 400 on unknown artifact.
	for _, art := range []string{"robots.txt", "sitemap.xml", "rss.xml", "llms.txt", "llms-full.txt"} {
		resp, body = doAuthReq(t, http.MethodGet, base+"/admin-api/v1/sites/default/visibility/preview/"+art, nil, ownerHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("preview %s failed: %d %s", art, resp.StatusCode, body)
		}
		var prev core.VisibilityPreviewResult
		mustJSONDecode(t, body, &prev)
		if !prev.Enabled || strings.TrimSpace(prev.Content) == "" {
			t.Fatalf("expected enabled non-empty preview for %s, got %+v", art, prev)
		}
	}
	resp, _ = doAuthReq(t, http.MethodGet, base+"/admin-api/v1/sites/default/visibility/preview/invalid.txt", nil, ownerHdr)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid preview artifact, got %d", resp.StatusCode)
	}

	// 12. Verify staging shield (allowIndexing=false) + disabled sitemap/rss/llms return 404 on Delivery and immediately bust cache!
	resp, body = doAuthReq(t, http.MethodPatch, base+"/admin-api/v1/sites/default/visibility", map[string]any{
		"seo": map[string]any{
			"allowIndexing": false,
			"robots":        map[string]any{"includeSitemapDirective": true},
			"sitemap":       map[string]any{"enabled": false, "defaultChangeFreq": "weekly", "defaultPriority": 0.5},
			"rss":           map[string]any{"enabled": false, "maxItems": 25},
		},
		"aeo": map[string]any{
			"enabled":         false,
			"llmsTxtEnabled":  false,
			"llmsFullEnabled": false,
			"maxFullEntries":  50,
			"crawlerPolicy":   domain.AICrawlerPolicyBlockAll,
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable visibility failed: %d %s", resp.StatusCode, body)
	}

	resp, body = doAuthReq(t, http.MethodGet, base+"/robots.txt", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "User-agent: *\nDisallow: /") {
		t.Fatalf("expected staging shield Disallow: /, got %d %s", resp.StatusCode, body)
	}
	for _, disabledPath := range []string{"/sitemap.xml", "/rss.xml", "/delivery/v1/llms.txt", "/llms-full.txt"} {
		resp, _ = doAuthReq(t, http.MethodGet, base+disabledPath, nil, nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 when disabled on %s, got %d", disabledPath, resp.StatusCode)
		}
	}

	// 13. Verify NDJSON Export & Import round-trip preserves VisibilitySettings cleanly.
	var archive bytes.Buffer
	if _, err := eng.ExportSiteNDJSON(ctx, "default", &archive); err != nil {
		t.Fatalf("export ndjson failed: %v", err)
	}
	if !strings.Contains(archive.String(), `"crawlerPolicy":"block_all"`) {
		t.Fatalf("expected exported NDJSON to contain visibility settings")
	}
	// Reset visibility via API, then import archive back and verify restoration.
	resp, body = doAuthReq(t, http.MethodPatch, base+"/admin-api/v1/sites/default/visibility", map[string]any{
		"seo": map[string]any{"allowIndexing": true, "sitemap": map[string]any{"enabled": true}, "rss": map[string]any{"enabled": true}},
		"aeo": map[string]any{"enabled": true, "llmsTxtEnabled": true, "llmsFullEnabled": true, "crawlerPolicy": domain.AICrawlerPolicyAllowAll},
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset visibility failed: %d %s", resp.StatusCode, body)
	}
	if _, err := eng.ImportSiteNDJSON(ctx, "default", bytes.NewReader(archive.Bytes()), false); err != nil {
		t.Fatalf("import ndjson failed: %v", err)
	}
	restoredSite, err := eng.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get restored site failed: %v", err)
	}
	if restoredSite.Visibility.SEO.AllowIndexing != false || restoredSite.Visibility.AEO.CrawlerPolicy != domain.AICrawlerPolicyBlockAll {
		t.Fatalf("expected visibility restored from NDJSON, got %+v", restoredSite.Visibility)
	}
}

func TestVisibilityDeliveryAPIKeyGating(t *testing.T) {
	srv, _ := setupTestServer(t, func(cfg *config.Config) {
		cfg.AuthRequired = true
		cfg.DeliveryRequireAPIKey = true
		cfg.CookieSecure = false
		cfg.SecretKey = "0123456789abcdef0123456789abcdef"
		cfg.DefaultSiteBaseURL = "https://private.example.com"
		cfg.Planes = []string{config.PlaneDelivery, config.PlaneAdmin}
		cfg.Bind = "127.0.0.1:0"
	})
	base := "http://" + srv.Addr("combined")

	// Without Delivery API key, all visibility Delivery endpoints require 401.
	for _, p := range []string{"/robots.txt", "/sitemap.xml", "/rss.xml", "/delivery/v1/llms.txt", "/llms-full.txt", "/delivery/v1/visibility"} {
		resp, _ := doAuthReq(t, http.MethodGet, base+p, nil, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 without Delivery API key on %s, got %d", p, resp.StatusCode)
		}
	}

	// Bootstrap owner & mint public_read API key.
	resp, body := doAuthReq(t, http.MethodPost, base+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@private.example.com",
		"password":    "super-secure-password-123",
		"displayName": "Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup failed: %d %s", resp.StatusCode, body)
	}
	var setupRes struct {
		AccessToken string `json:"accessToken"`
	}
	mustJSONDecode(t, body, &setupRes)
	ownerHdr := map[string]string{"Authorization": "Bearer " + setupRes.AccessToken}

	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/sites/default/api-keys", map[string]any{
		"name":   "Frontend Key",
		"preset": "public_read",
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create api key failed: %d %s", resp.StatusCode, body)
	}
	var keyRes struct {
		PlaintextKey string `json:"plaintextKey"`
	}
	mustJSONDecode(t, body, &keyRes)
	keyHdr := map[string]string{"Authorization": "Bearer " + keyRes.PlaintextKey}

	// With public_read key, all visibility endpoints return 200 with Cache-Control: private and NO Surrogate-Key.
	for _, p := range []string{"/robots.txt", "/sitemap.xml", "/rss.xml", "/delivery/v1/llms.txt", "/llms-full.txt", "/delivery/v1/visibility"} {
		resp, body = doAuthReq(t, http.MethodGet, base+p, nil, keyHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 with Delivery API key on %s, got %d %s", p, resp.StatusCode, body)
		}
		if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "private") {
			t.Fatalf("expected private Cache-Control on %s, got %q", p, cc)
		}
		if sk := resp.Header.Get("Surrogate-Key"); sk != "" {
			t.Fatalf("expected empty Surrogate-Key on private %s, got %q", p, sk)
		}
	}

	// Sanity check: API key is still strictly rejected on Admin visibility routes!
	resp, _ = doAuthReq(t, http.MethodGet, base+"/admin-api/v1/sites/default/visibility", nil, keyHdr)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when API key calls Admin visibility, got %d", resp.StatusCode)
	}

	// Sanity check: JSON response on /delivery/v1/visibility decodes cleanly.
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("decode visibility json: %v", err)
	}
}
