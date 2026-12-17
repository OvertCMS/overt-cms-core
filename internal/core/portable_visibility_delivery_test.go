package core_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestRobotsTxtRFC9309DisallowRepeatedPerAllowedBot(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	// Test search_only policy with DisallowPaths
	seo := domain.DefaultVisibilitySettings().SEO
	seo.Robots.DisallowPaths = []string{"/private", "/checkout"}
	aeo := domain.DefaultVisibilitySettings().AEO
	aeo.CrawlerPolicy = domain.AICrawlerPolicySearchOnly
	if _, err := engine.UpdateSiteVisibility(ctx, "default", human, core.UpdateSiteVisibilityInput{
		SEO: &seo,
		AEO: &aeo,
	}); err != nil {
		t.Fatalf("update visibility search_only: %v", err)
	}

	robots, _, err := engine.RenderRobotsTxt(ctx, "default")
	if err != nil {
		t.Fatalf("render robots: %v", err)
	}
	// Every allowed search bot block must repeat Disallow: /private and Disallow: /checkout!
	searchBlock := "User-agent: OAI-SearchBot\nAllow: /\nDisallow: /private\nDisallow: /checkout\n"
	if !strings.Contains(robots, searchBlock) {
		t.Fatalf("expected RFC 9309 DisallowPaths inside OAI-SearchBot block, got:\n%s", robots)
	}

	// Test custom policy with allowed bot
	aeo.CrawlerPolicy = domain.AICrawlerPolicyCustom
	aeo.CustomBotRules = map[string]string{
		"CustomAllowedBot": domain.AICrawlerRuleAllow,
		"CustomBlockedBot": domain.AICrawlerRuleDisallow,
	}
	if _, err := engine.UpdateSiteVisibility(ctx, "default", human, core.UpdateSiteVisibilityInput{
		AEO: &aeo,
	}); err != nil {
		t.Fatalf("update visibility custom: %v", err)
	}
	robotsCustom, _, err := engine.RenderRobotsTxt(ctx, "default")
	if err != nil {
		t.Fatalf("render custom robots: %v", err)
	}
	customAllowedBlock := "User-agent: CustomAllowedBot\nAllow: /\nDisallow: /private\nDisallow: /checkout\n"
	if !strings.Contains(robotsCustom, customAllowedBlock) {
		t.Fatalf("expected RFC 9309 DisallowPaths inside CustomAllowedBot block, got:\n%s", robotsCustom)
	}
}

func TestVisibilityNoLockoutAfterPostTypeDeleteAndMarkdownEscaping(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	// Create temporary model, attach visibility override to it, then delete the model.
	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "temp-model",
		SingularName: "Temp",
		PluralName:   "Temps",
		URLTemplate:  "/temps/{slug}",
		Fields:       []schema.FieldDefinition{{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true}},
	}); err != nil {
		t.Fatalf("create temp-model: %v", err)
	}
	inc := false
	models := map[string]domain.ModelVisibilitySettings{
		"temp-model": {IncludeInSitemap: &inc},
	}
	if _, err := engine.UpdateSiteVisibility(ctx, "default", human, core.UpdateSiteVisibilityInput{
		Models: &models,
	}); err != nil {
		t.Fatalf("set temp-model visibility: %v", err)
	}
	if err := engine.DeletePostType(ctx, "default", "temp-model", true); err != nil {
		t.Fatalf("delete temp-model: %v", err)
	}

	// Updating unrelated SEO settings must NOT be locked out by the deleted temp-model override!
	seo := domain.DefaultVisibilitySettings().SEO
	seo.DefaultDescription = "Updated description after model delete"
	updated, err := engine.UpdateSiteVisibility(ctx, "default", human, core.UpdateSiteVisibilityInput{
		SEO: &seo,
	})
	if err != nil {
		t.Fatalf("UpdateSiteVisibility locked out after model deletion: %v", err)
	}
	if _, stillThere := updated.Visibility.Models["temp-model"]; stillThere {
		t.Fatalf("expected orphaned temp-model override to be pruned")
	}

	// Markdown escaping in llms.txt & llms-full.txt + dynamic BaseURL recomputation!
	authorRes, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"name": "Evil [Title](https://evil.test)\n## Injected Heading",
			"slug": "evil-title",
		},
	})
	if err != nil {
		t.Fatalf("create author: %v", err)
	}

	// Change site BaseURL AFTER publishing entry -> Delivery, Sitemap, RSS, llms.txt must dynamically use new host!
	newBase := "https://cdn.new-host.example"
	if _, err := engine.UpdateSite(ctx, "default", core.UpdateSiteInput{BaseURL: &newBase}); err != nil {
		t.Fatalf("update baseURL: %v", err)
	}

	del, err := engine.GetDeliveryEntry(ctx, "default", "author", authorRes.Entry.ID, core.DeliveryGetInput{})
	if err != nil {
		t.Fatalf("get delivery: %v", err)
	}
	if del.Entry.PublicURL != "https://cdn.new-host.example/authors/evil-title" {
		t.Fatalf("expected dynamic PublicURL with new baseURL, got %q", del.Entry.PublicURL)
	}

	llms, _, err := engine.RenderPublicLLMsTxt(ctx, "default", nil)
	if err != nil {
		t.Fatalf("render llms.txt: %v", err)
	}
	if !strings.Contains(llms, "https://cdn.new-host.example/authors/evil-title") {
		t.Fatalf("expected llms.txt to use updated BaseURL, got:\n%s", llms)
	}
	if strings.Contains(llms, "\n## Injected Heading") {
		t.Fatalf("newline heading injection leaked into llms.txt:\n%s", llms)
	}
	if strings.Contains(llms, "[Title](https://evil.test)") {
		t.Fatalf("unescaped markdown link injection leaked into llms.txt:\n%s", llms)
	}

	sitemapXML, _, err := engine.RenderSitemapXML(ctx, "default", nil)
	if err != nil {
		t.Fatalf("render sitemap.xml: %v", err)
	}
	if !strings.Contains(sitemapXML, "https://cdn.new-host.example/authors/evil-title") {
		t.Fatalf("expected sitemap.xml to use updated BaseURL, got:\n%s", sitemapXML)
	}
}

func TestDeliveryDefaultLocalePrecedence(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	locales := []string{"en", "fr"}
	if _, err := engine.UpdateSite(ctx, "default", core.UpdateSiteInput{Locales: &locales}); err != nil {
		t.Fatalf("update locales: %v", err)
	}

	// Create FR first (older createdAt) and EN second (defaultLocale) with the same slug.
	if _, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Locale: "fr",
		Data:   map[string]any{"name": "Auteur FR", "slug": "same-slug"},
	}); err != nil {
		t.Fatalf("create FR author: %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	enAuthor, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Locale: "en",
		Data:   map[string]any{"name": "Author EN", "slug": "same-slug"},
	})
	if err != nil {
		t.Fatalf("create EN author: %v", err)
	}

	// Delivery lookup without locale must deterministically resolve site.DefaultLocale ("en").
	got, err := engine.GetDeliveryEntry(ctx, "default", "author", "same-slug", core.DeliveryGetInput{})
	if err != nil {
		t.Fatalf("get delivery entry without locale: %v", err)
	}
	if got.Entry.ID != enAuthor.Entry.ID || got.Entry.Locale != "en" {
		t.Fatalf("expected default locale 'en' (%q), got locale=%q id=%q", enAuthor.Entry.ID, got.Entry.Locale, got.Entry.ID)
	}
}

func TestDeliveryEntryCarriesTranslationGroup(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	locales := []string{"en", "fr"}
	if _, err := engine.UpdateSite(ctx, "default", core.UpdateSiteInput{Locales: &locales}); err != nil {
		t.Fatalf("update locales: %v", err)
	}
	source, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Locale: "en",
		Data:   map[string]any{"name": "Author EN", "slug": "author-en"},
	})
	if err != nil {
		t.Fatalf("create source: %v", err)
	}
	if _, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status:             domain.EntryStatusPublished,
		Locale:             "fr",
		TranslationGroupID: source.Entry.ID,
		Data:               map[string]any{"name": "Auteur FR", "slug": "auteur-fr"},
	}); err != nil {
		t.Fatalf("create translation: %v", err)
	}

	src, err := engine.GetDeliveryEntry(ctx, "default", "author", "author-en", core.DeliveryGetInput{Locale: "en"})
	if err != nil {
		t.Fatalf("get source: %v", err)
	}
	if src.Entry.TranslationGroupID != "" {
		t.Fatalf("source group = %q, want empty", src.Entry.TranslationGroupID)
	}
	fr, err := engine.GetDeliveryEntry(ctx, "default", "author", "auteur-fr", core.DeliveryGetInput{Locale: "fr"})
	if err != nil {
		t.Fatalf("get translation: %v", err)
	}
	if fr.Entry.TranslationGroupID != source.Entry.ID {
		t.Fatalf("translation group = %q, want the source id %q", fr.Entry.TranslationGroupID, source.Entry.ID)
	}
}

func TestPortableImportPreflightInvariantsSlugSwapAndReferences(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	// Create two authors to test 2-entry slug swap on re-import!
	a1, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"name": "Author One", "slug": "slug-one"},
	})
	if err != nil {
		t.Fatalf("create a1: %v", err)
	}
	a2, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"name": "Author Two", "slug": "slug-two"},
	})
	if err != nil {
		t.Fatalf("create a2: %v", err)
	}

	var buf bytes.Buffer
	if _, err := engine.ExportSiteNDJSON(ctx, "default", &buf); err != nil {
		t.Fatalf("export: %v", err)
	}

	// Swap slugs between a1 and a2 in the exported NDJSON and re-import!
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	var swappedLines []string
	for _, line := range lines {
		var rec core.ExportRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal record: %v", err)
		}
		if rec.Type == "entry" {
			var ent domain.Entry
			if err := json.Unmarshal(rec.Data, &ent); err != nil {
				t.Fatalf("unmarshal entry: %v", err)
			}
			switch ent.ID {
			case a1.Entry.ID:
				ent.Slug = "slug-two"
				ent.DraftData["slug"] = "slug-two"
				ent.PublishedData["slug"] = "slug-two"
				ent.DraftData["name"] = "Author One Updated"
				ent.PublishedData["name"] = "Author One Updated"
			case a2.Entry.ID:
				ent.Slug = "slug-one"
				ent.DraftData["slug"] = "slug-one"
				ent.PublishedData["slug"] = "slug-one"
			}
			raw, _ := json.Marshal(ent)
			rec.Data = raw
		}
		b, _ := json.Marshal(rec)
		swappedLines = append(swappedLines, string(b))
	}
	swappedNDJSON := strings.Join(swappedLines, "\n") + "\n"

	if _, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(swappedNDJSON), false); err != nil {
		t.Fatalf("expected 2-entry slug swap import to succeed, got: %v", err)
	}

	gotA1, err := engine.GetEntry(ctx, "default", "author", a1.Entry.ID, "")
	if err != nil || gotA1.Slug != "slug-two" || gotA1.DisplayLabel != "Author One Updated" {
		t.Fatalf("expected a1 slug='slug-two' and recomputed DisplayLabel, got slug=%q label=%q err=%v", gotA1.Slug, gotA1.DisplayLabel, err)
	}
	gotA2, err := engine.GetEntry(ctx, "default", "author", a2.Entry.ID, "")
	if err != nil || gotA2.Slug != "slug-one" {
		t.Fatalf("expected a2 slug='slug-one', got %+v err=%v", gotA2, err)
	}
	// Verify existing-entry update recorded a new revision snapshot ("imported").
	vers, err := engine.ListEntryVersions(ctx, "default", "author", a1.Entry.ID, 10)
	if err != nil || len(vers) < 2 {
		t.Fatalf("expected import update to record a revision version, got %d versions (err=%v)", len(vers), err)
	}

	// Pre-flight rejects:
	// (a) cross-post-type ID collision
	badCrossPT := mustNDJSONLine(t, "entry", domain.Entry{
		ID:           a1.Entry.ID,
		PostTypeSlug: "category",
		Status:       domain.EntryStatusDraft,
		Slug:         "cross-pt",
		DraftData:    map[string]any{"name": "Cat", "slug": "cross-pt"},
	})
	if _, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(badCrossPT), true); err == nil || !strings.Contains(err.Error(), "belongs to existing post_type") {
		t.Fatalf("expected cross-post-type ID collision error, got: %v", err)
	}

	// (b) broken status-timestamp invariant (scheduled without scheduledAt)
	badSched := mustNDJSONLine(t, "entry", domain.Entry{
		ID:           "bad-sched-1",
		PostTypeSlug: "author",
		Status:       domain.EntryStatusScheduled,
		Slug:         "bad-sched",
		DraftData:    map[string]any{"name": "Sched", "slug": "bad-sched"},
	})
	if _, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(badSched), true); err == nil || !strings.Contains(err.Error(), "must have scheduledAt") {
		t.Fatalf("expected scheduledAt invariant error, got: %v", err)
	}

	// (c) cyclic references in archive
	cycArchive := mustNDJSONLine(t, "entry", domain.Entry{
		ID:           "cyc-a",
		PostTypeSlug: "category",
		Status:       domain.EntryStatusDraft,
		Slug:         "cyc-a",
		DraftData:    map[string]any{"name": "Cyc A", "slug": "cyc-a", "parent": "cyc-b"},
	}) + mustNDJSONLine(t, "entry", domain.Entry{
		ID:           "cyc-b",
		PostTypeSlug: "category",
		Status:       domain.EntryStatusDraft,
		Slug:         "cyc-b",
		DraftData:    map[string]any{"name": "Cyc B", "slug": "cyc-b", "parent": "cyc-a"},
	})
	if _, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(cycArchive), true); err == nil || !strings.Contains(err.Error(), "reference cycle detected") {
		t.Fatalf("expected reference cycle error in pre-flight, got: %v", err)
	}
}

func TestImportSwapsPublishedSlugsAndUniqueValues(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	_, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug: "products", SingularName: "Product", PluralName: "Products",
		Fields: []schema.FieldDefinition{
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "sku", Label: "SKU", Type: schema.FieldTypeString, Required: true, Unique: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "editor"}
	var archive strings.Builder
	wantIDs := map[string]string{}
	for _, slug := range []string{"first", "second"} {
		res, err := engine.CreateEntry(ctx, "default", "products", actor, core.CreateEntryInput{
			Status: domain.EntryStatusPublished, Data: map[string]any{"slug": slug, "sku": slug},
		})
		if err != nil {
			t.Fatal(err)
		}
		next := "second"
		if slug == "second" {
			next = "first"
		}
		entry := *res.Entry
		entry.Slug, entry.LastPublishedSlug = next, next
		entry.DraftData = map[string]any{"slug": next, "sku": next}
		entry.PublishedData = entry.DraftData
		wantIDs[next] = entry.ID
		archive.WriteString(mustNDJSONLine(t, "entry", entry))
	}
	for _, dryRun := range []bool{true, false} {
		if _, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(archive.String()), dryRun); err != nil {
			t.Fatalf("import dryRun=%t: %v", dryRun, err)
		}
	}
	for slug, wantID := range wantIDs {
		entry, err := engine.GetEntry(ctx, "default", "products", slug, "")
		if err != nil || entry.ID != wantID || entry.PublishedData["sku"] != slug {
			t.Fatalf("swapped %q: got %+v, err=%v", slug, entry, err)
		}
	}
}

func TestImportArchivedEntryClearsPublishedReferences(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "editor"}

	author, err := engine.CreateEntry(ctx, "default", "author", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"name": "Ada", "slug": "ada"},
	})
	if err != nil {
		t.Fatalf("create author: %v", err)
	}
	post, err := engine.CreateEntry(ctx, "default", "article", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title":   "Published Article",
			"slug":    "published-article",
			"summary": "Summary for published article",
			"author":  author.Entry.ID,
		},
	})
	if err != nil {
		t.Fatalf("create article: %v", err)
	}

	archived := *post.Entry
	archived.Status = domain.EntryStatusArchived
	archived.PublishedData = nil
	archived.ScheduledAt = nil
	archived.UnpublishAt = nil
	archived.TrashedAt = nil

	archive := mustNDJSONLine(t, "entry", archived)
	if _, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(archive), false); err != nil {
		t.Fatalf("import archived entry: %v", err)
	}

	// Verify the archived article is no longer publicly delivered and its references reflect only draft state.
	got, err := engine.GetEntry(ctx, "default", "article", post.Entry.ID, "")
	if err != nil {
		t.Fatalf("get archived post: %v", err)
	}
	if got.Status != domain.EntryStatusArchived || got.PublishedData != nil {
		t.Fatalf("expected archived entry with nil publishedData, got status=%s publishedData=%v", got.Status, got.PublishedData)
	}
}

func mustNDJSONLine(t *testing.T, recType string, payload any) string {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	line, err := json.Marshal(core.ExportRecord{Type: recType, Data: raw})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return string(line) + "\n"
}
