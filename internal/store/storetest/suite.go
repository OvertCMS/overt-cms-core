package storetest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

// Run executes the shared dual-database repository contract suite against any
// store.Store implementation (SQLite or PostgreSQL).
func Run(t *testing.T, newStore func(t *testing.T) store.Store) {
	t.Helper()

	t.Run("PingAndIdempotentMigrate", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)

		if st.Driver() == "" {
			t.Fatal("expected non-empty driver name")
		}
		if err := st.Ping(ctx); err != nil {
			t.Fatalf("ping failed: %v", err)
		}

		// Migrate multiple times sequentially and concurrently.
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("first migrate failed: %v", err)
		}
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("second migrate failed: %v", err)
		}

		var wg sync.WaitGroup
		errCh := make(chan error, 8)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := st.Migrate(ctx); err != nil {
					errCh <- err
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent migrate failed: %v", err)
		}
	})

	t.Run("OrganizationsCRUD", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		suffix := uuid.NewString()[:8]

		org1 := &domain.Organization{
			ID:        uuid.NewString(),
			Slug:      "org-a-" + suffix,
			Name:      "Org A",
			MFAPolicy: domain.MFAPolicyOptional,
			CreatedAt: now,
			UpdatedAt: now,
		}
		org2 := &domain.Organization{
			ID:        uuid.NewString(),
			Slug:      "org-b-" + suffix,
			Name:      "Org B",
			MFAPolicy: domain.MFAPolicyRequiredForAll,
			CreatedAt: now.Add(time.Second),
			UpdatedAt: now.Add(time.Second),
		}

		if err := st.Organizations().Create(ctx, org1); err != nil {
			t.Fatalf("create org1: %v", err)
		}
		if err := st.Organizations().Create(ctx, org2); err != nil {
			t.Fatalf("create org2: %v", err)
		}

		// Duplicate slug must return store.ErrConflict.
		dup := &domain.Organization{
			ID:        uuid.NewString(),
			Slug:      org1.Slug,
			Name:      "Dup",
			MFAPolicy: domain.MFAPolicyOptional,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, dup); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected store.ErrConflict for duplicate org slug, got %v", err)
		}

		gotByID, err := st.Organizations().GetByID(ctx, org1.ID)
		if err != nil {
			t.Fatalf("get by id: %v", err)
		}
		if gotByID.Slug != org1.Slug || gotByID.Name != org1.Name || gotByID.MFAPolicy != org1.MFAPolicy {
			t.Fatalf("org mismatch: got %+v want %+v", gotByID, org1)
		}

		gotBySlug, err := st.Organizations().GetBySlug(ctx, org2.Slug)
		if err != nil {
			t.Fatalf("get by slug: %v", err)
		}
		if gotBySlug.ID != org2.ID || gotBySlug.MFAPolicy != domain.MFAPolicyRequiredForAll {
			t.Fatalf("org2 mismatch: got %+v want %+v", gotBySlug, org2)
		}

		if _, err := st.Organizations().GetByID(ctx, "non-existent"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}
		if _, err := st.Organizations().GetBySlug(ctx, "non-existent"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}

		listed, err := st.Organizations().List(ctx)
		if err != nil {
			t.Fatalf("list orgs: %v", err)
		}
		idx1, idx2 := -1, -1
		for i, o := range listed {
			if o.ID == org1.ID {
				idx1 = i
			}
			if o.ID == org2.ID {
				idx2 = i
			}
		}
		if idx1 < 0 || idx2 < 0 || idx1 >= idx2 {
			t.Fatalf("expected org1 before org2 in List(), got indices %d, %d", idx1, idx2)
		}
	})

	t.Run("SitesCRUDAndConstraints", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		suffix := uuid.NewString()[:8]

		org1 := &domain.Organization{
			ID:        uuid.NewString(),
			Slug:      "site-org-1-" + suffix,
			Name:      "Site Org 1",
			MFAPolicy: domain.MFAPolicyOptional,
			CreatedAt: now,
			UpdatedAt: now,
		}
		org2 := &domain.Organization{
			ID:        uuid.NewString(),
			Slug:      "site-org-2-" + suffix,
			Name:      "Site Org 2",
			MFAPolicy: domain.MFAPolicyOptional,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org1); err != nil {
			t.Fatalf("create org1: %v", err)
		}
		if err := st.Organizations().Create(ctx, org2); err != nil {
			t.Fatalf("create org2: %v", err)
		}

		site1 := &domain.Site{
			ID:                uuid.NewString(),
			OrganizationID:    org1.ID,
			Slug:              "main",
			Name:              "Main Site",
			BaseURL:           "https://main.example.com",
			Timezone:          "UTC",
			DefaultLocale:     "en",
			Locales:           []string{"en", "fr"},
			Instruction:       "Write clearly.",
			AgentWritesPaused: false,
			SchemaVersion:     1,
			SchemaFingerprint: "sha256:abc123",
			CreatedAt:         now,
			UpdatedAt:         now,
		}

		if err := st.Sites().Create(ctx, site1); err != nil {
			t.Fatalf("create site1: %v", err)
		}

		// Duplicate slug within the same org must conflict.
		dupSite := *site1
		dupSite.ID = uuid.NewString()
		if err := st.Sites().Create(ctx, &dupSite); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict for duplicate site slug in same org, got %v", err)
		}

		// Same slug in a different org must succeed.
		otherOrgSite := *site1
		otherOrgSite.ID = uuid.NewString()
		otherOrgSite.OrganizationID = org2.ID
		if err := st.Sites().Create(ctx, &otherOrgSite); err != nil {
			t.Fatalf("expected same slug in different org to succeed, got %v", err)
		}

		// Foreign key check: site referencing unknown organization must fail with ErrConflict.
		orphanSite := *site1
		orphanSite.ID = uuid.NewString()
		orphanSite.OrganizationID = "missing-org-id"
		orphanSite.Slug = "orphan"
		if err := st.Sites().Create(ctx, &orphanSite); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict on missing foreign key organization, got %v", err)
		}

		// GetByID & GetBySlug
		gotByID, err := st.Sites().GetByID(ctx, site1.ID)
		if err != nil {
			t.Fatalf("get site by id: %v", err)
		}
		if gotByID.Name != "Main Site" || len(gotByID.Locales) != 2 || gotByID.Instruction != "Write clearly." {
			t.Fatalf("unexpected site1 data: %+v", gotByID)
		}

		gotBySlug, err := st.Sites().GetBySlug(ctx, org1.ID, "main")
		if err != nil {
			t.Fatalf("get site by slug: %v", err)
		}
		if gotBySlug.ID != site1.ID {
			t.Fatalf("expected id %q, got %q", site1.ID, gotBySlug.ID)
		}

		// Update
		site1.Name = "Main Site Updated"
		site1.Timezone = "America/New_York"
		site1.Locales = []string{"en", "de", "es"}
		site1.DefaultLocale = "de"
		site1.Instruction = "Always cite primary sources."
		site1.AgentWritesPaused = true
		site1.SchemaVersion = 2
		site1.SchemaFingerprint = "sha256:def456"
		site1.UpdatedAt = now.Add(2 * time.Minute)

		if err := st.Sites().Update(ctx, site1); err != nil {
			t.Fatalf("update site1: %v", err)
		}

		updated, err := st.Sites().GetByID(ctx, site1.ID)
		if err != nil {
			t.Fatalf("re-read site1: %v", err)
		}
		if updated.Name != "Main Site Updated" ||
			updated.Timezone != "America/New_York" ||
			updated.DefaultLocale != "de" ||
			len(updated.Locales) != 3 ||
			updated.Instruction != "Always cite primary sources." ||
			!updated.AgentWritesPaused ||
			updated.SchemaVersion != 2 ||
			updated.SchemaFingerprint != "sha256:def456" {
			t.Fatalf("unexpected updated site: %+v", updated)
		}

		// ListByOrg
		sites, err := st.Sites().ListByOrg(ctx, org1.ID)
		if err != nil {
			t.Fatalf("list sites by org: %v", err)
		}
		if len(sites) != 1 || sites[0].ID != site1.ID {
			t.Fatalf("expected 1 site for org1, got %+v", sites)
		}

		// Update missing site returns ErrNotFound
		missing := *site1
		missing.ID = uuid.NewString()
		if err := st.Sites().Update(ctx, &missing); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound updating missing site, got %v", err)
		}
	})

	t.Run("ComponentsCRUDAndConstraints", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		suffix := uuid.NewString()[:8]

		org := &domain.Organization{
			ID: uuid.NewString(), Slug: "comp-org-" + suffix, Name: "Comp Org",
			MFAPolicy: domain.MFAPolicyOptional, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		site := &domain.Site{
			ID: uuid.NewString(), OrganizationID: org.ID, Slug: "main", Name: "Main",
			Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
			SchemaVersion: 1, SchemaFingerprint: "sha256:init", CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}

		comp := &schema.Component{
			ID:          domain.NewID(),
			SiteID:      site.ID,
			Slug:        "callout",
			Label:       "Callout Box",
			Instruction: "Highlight key facts.",
			AIWritable:  schema.BoolPtr(true),
			Fields: []schema.FieldDefinition{
				{FieldID: domain.NewID(), Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			},
			SchemaVersion:     1,
			SchemaFingerprint: "sha256:comp1",
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		if err := st.Components().Create(ctx, comp); err != nil {
			t.Fatalf("create component: %v", err)
		}

		// Duplicate slug in same site returns ErrConflict.
		dup := *comp
		dup.ID = domain.NewID()
		if err := st.Components().Create(ctx, &dup); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict for duplicate component slug, got %v", err)
		}

		// Missing site FK returns ErrConflict.
		orphan := *comp
		orphan.ID = domain.NewID()
		orphan.SiteID = "missing-site"
		orphan.Slug = "orphan"
		if err := st.Components().Create(ctx, &orphan); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict for missing site FK, got %v", err)
		}

		got, err := st.Components().GetBySlug(ctx, site.ID, "callout")
		if err != nil {
			t.Fatalf("get component: %v", err)
		}
		if got.ID != comp.ID || got.Label != "Callout Box" || !got.IsAIWritable() || len(got.Fields) != 1 {
			t.Fatalf("unexpected component: %+v", got)
		}

		comp.Label = "Updated Callout"
		comp.AIWritable = schema.BoolPtr(false)
		comp.SchemaVersion = 2
		comp.SchemaFingerprint = "sha256:comp2"
		comp.UpdatedAt = now.Add(time.Minute)
		if err := st.Components().Update(ctx, comp); err != nil {
			t.Fatalf("update component: %v", err)
		}

		listed, err := st.Components().ListBySite(ctx, site.ID)
		if err != nil {
			t.Fatalf("list components: %v", err)
		}
		if len(listed) != 1 || listed[0].Label != "Updated Callout" || listed[0].IsAIWritable() {
			t.Fatalf("unexpected listed components: %+v", listed)
		}

		if err := st.Components().Delete(ctx, site.ID, "callout"); err != nil {
			t.Fatalf("delete component: %v", err)
		}
		if _, err := st.Components().GetBySlug(ctx, site.ID, "callout"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound after delete, got %v", err)
		}
		if err := st.Components().Delete(ctx, site.ID, "callout"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound deleting missing component, got %v", err)
		}
	})

	t.Run("PostTypesAndSchemaVersionsCRUD", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		suffix := uuid.NewString()[:8]

		org := &domain.Organization{
			ID: uuid.NewString(), Slug: "pt-org-" + suffix, Name: "PT Org",
			MFAPolicy: domain.MFAPolicyOptional, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		site := &domain.Site{
			ID: uuid.NewString(), OrganizationID: org.ID, Slug: "main", Name: "Main",
			Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
			SchemaVersion: 1, SchemaFingerprint: "sha256:site1", CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}

		// Site schema version storage & lookup.
		siteVer := &schema.SiteSchemaVersion{
			ID: domain.NewID(), SiteID: site.ID, Version: 1,
			SchemaFingerprint: "sha256:site1", Snapshot: json.RawMessage(`{"components":[],"postTypes":[]}`), CreatedAt: now,
		}
		if err := st.Sites().CreateSchemaVersion(ctx, siteVer); err != nil {
			t.Fatalf("create site schema version: %v", err)
		}
		gotSiteVer, err := st.Sites().GetSchemaVersionByFingerprint(ctx, site.ID, "sha256:site1")
		if err != nil || gotSiteVer.Version != 1 {
			t.Fatalf("get site schema version: got %+v, err %v", gotSiteVer, err)
		}

		pt := &schema.PostType{
			ID:              domain.NewID(),
			SiteID:          site.ID,
			Slug:            "article",
			SingularName:    "Article",
			PluralName:      "Articles",
			Kind:            schema.PostTypeKindCollection,
			Instruction:     "Write factual articles.",
			Capabilities:    schema.DefaultCapabilities(),
			URLTemplate:     "/articles/{slug}",
			DisplayField:    "title",
			SlugSourceField: "title",
			Fields: []schema.FieldDefinition{
				{FieldID: domain.NewID(), Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			},
			SchemaVersion:     1,
			SchemaFingerprint: "sha256:pt1",
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		if err := st.PostTypes().Create(ctx, pt); err != nil {
			t.Fatalf("create post type: %v", err)
		}

		// Duplicate slug returns ErrConflict.
		dupPT := *pt
		dupPT.ID = domain.NewID()
		if err := st.PostTypes().Create(ctx, &dupPT); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict for duplicate post type slug, got %v", err)
		}

		v1 := &schema.PostTypeSchemaVersion{
			ID: domain.NewID(), PostTypeID: pt.ID, SiteID: site.ID, Version: 1,
			SchemaFingerprint: "sha256:pt1", Snapshot: json.RawMessage(`{"slug":"article","schemaVersion":1}`), CreatedAt: now,
		}
		if err := st.PostTypes().CreateSchemaVersion(ctx, v1); err != nil {
			t.Fatalf("create schema version 1: %v", err)
		}

		// Update post type & add version 2.
		pt.PluralName = "News Articles"
		pt.SchemaVersion = 2
		pt.SchemaFingerprint = "sha256:pt2"
		pt.UpdatedAt = now.Add(time.Minute)
		if err := st.PostTypes().Update(ctx, pt); err != nil {
			t.Fatalf("update post type: %v", err)
		}
		v2 := &schema.PostTypeSchemaVersion{
			ID: domain.NewID(), PostTypeID: pt.ID, SiteID: site.ID, Version: 2,
			SchemaFingerprint: "sha256:pt2", Snapshot: json.RawMessage(`{"slug":"article","schemaVersion":2}`), CreatedAt: now.Add(time.Minute),
		}
		if err := st.PostTypes().CreateSchemaVersion(ctx, v2); err != nil {
			t.Fatalf("create schema version 2: %v", err)
		}

		gotPT, err := st.PostTypes().GetBySlug(ctx, site.ID, "article")
		if err != nil || gotPT.PluralName != "News Articles" || gotPT.SchemaVersion != 2 {
			t.Fatalf("get post type: got %+v, err %v", gotPT, err)
		}

		pts, err := st.PostTypes().ListBySite(ctx, site.ID)
		if err != nil || len(pts) != 1 {
			t.Fatalf("list post types: got %+v, err %v", pts, err)
		}

		versions, err := st.PostTypes().ListSchemaVersions(ctx, pt.ID)
		if err != nil || len(versions) != 2 || versions[0].Version != 2 || versions[1].Version != 1 {
			t.Fatalf("expected versions [2, 1], got %+v (err %v)", versions, err)
		}

		foundByFP, err := st.PostTypes().GetSchemaVersionByFingerprint(ctx, site.ID, "sha256:pt1")
		if err != nil || foundByFP.Version != 1 {
			t.Fatalf("expected version 1 by fingerprint, got %+v (err %v)", foundByFP, err)
		}

		if err := st.PostTypes().Delete(ctx, site.ID, "article"); err != nil {
			t.Fatalf("delete post type: %v", err)
		}
		if _, err := st.PostTypes().GetBySlug(ctx, site.ID, "article"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound after post type delete, got %v", err)
		}
	})

	t.Run("EntriesIndexesReferencesRedirectsOperationsAndPreviewTokens", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		suffix := uuid.NewString()[:8]

		org := &domain.Organization{
			ID: domain.NewID(), Slug: "entry-org-" + suffix, Name: "Entry Org",
			MFAPolicy: domain.MFAPolicyOptional, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		site := &domain.Site{
			ID: domain.NewID(), OrganizationID: org.ID, Slug: "main", Name: "Main",
			BaseURL: "https://example.com", Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
			SchemaVersion: 1, SchemaFingerprint: "sha256:init", CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}

		authorPT := &schema.PostType{
			ID: domain.NewID(), SiteID: site.ID, Slug: "author", SingularName: "Author", PluralName: "Authors",
			Kind: schema.PostTypeKindCollection, Capabilities: schema.DefaultCapabilities(),
			Fields:        []schema.FieldDefinition{{FieldID: domain.NewID(), Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true}},
			SchemaVersion: 1, SchemaFingerprint: "sha256:author", CreatedAt: now, UpdatedAt: now,
		}
		articlePT := &schema.PostType{
			ID: domain.NewID(), SiteID: site.ID, Slug: "article", SingularName: "Article", PluralName: "Articles",
			Kind: schema.PostTypeKindCollection, Capabilities: schema.DefaultCapabilities(), URLTemplate: "/articles/{slug}",
			Fields: []schema.FieldDefinition{
				{FieldID: domain.NewID(), Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Filterable: true, Sortable: true},
				{FieldID: domain.NewID(), Key: "score", Label: "Score", Type: schema.FieldTypeNumber, Filterable: true, Sortable: true},
				{FieldID: domain.NewID(), Key: "author", Label: "Author", Type: schema.FieldTypeReference, Filterable: true, Constraints: schema.FieldConstraints{Targets: []string{"author"}}},
			},
			SchemaVersion: 1, SchemaFingerprint: "sha256:article", CreatedAt: now, UpdatedAt: now,
		}
		if err := st.PostTypes().Create(ctx, authorPT); err != nil {
			t.Fatalf("create author pt: %v", err)
		}
		if err := st.PostTypes().Create(ctx, articlePT); err != nil {
			t.Fatalf("create article pt: %v", err)
		}

		actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Editor"}

		// Create an author entry ("Café Writer")
		authorEntry := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: authorPT.ID, PostTypeSlug: "author",
			Locale: "en", Status: domain.EntryStatusPublished, Slug: "cafe-writer", PublicURL: "https://example.com/authors/cafe-writer",
			Version: 1, ETag: "sha256:a1", SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"name": "Café Writer"}, PublishedData: map[string]any{"name": "Café Writer"},
			DisplayLabel: "Café Writer", LabelKey: "cafe writer", SearchKey: "cafe writer",
			PublishedAt: &now, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
			Entry: authorEntry,
			Version: &domain.EntryVersion{
				ID: domain.NewID(), EntryID: authorEntry.ID, SiteID: site.ID, Version: 1,
				Status: authorEntry.Status, DataSnapshot: authorEntry.DraftData, Actor: actor, CreatedAt: now,
			},
		}); err != nil {
			t.Fatalf("create author entry: %v", err)
		}

		// Create 3 articles with indexed score + reference to author.
		scores := []float64{10, 30, 20}
		slugs := []string{"art-1", "art-2", "art-3"}
		var artIDs []string
		for i := range scores {
			ts := now.Add(time.Duration(i+1) * time.Second)
			sc := scores[i]
			titleVal := "Article " + slugs[i]
			art := &domain.Entry{
				ID: domain.NewID(), SiteID: site.ID, PostTypeID: articlePT.ID, PostTypeSlug: "article",
				Locale: "en", Status: domain.EntryStatusPublished, Slug: slugs[i], PublicURL: "https://example.com/articles/" + slugs[i],
				Version: 1, ETag: "sha256:art" + slugs[i], SchemaVersionAtWrite: 1,
				DraftData:     map[string]any{"title": titleVal, "score": sc, "author": authorEntry.ID},
				PublishedData: map[string]any{"title": titleVal, "score": sc, "author": authorEntry.ID},
				DisplayLabel:  titleVal, LabelKey: "article " + slugs[i], SearchKey: "article " + slugs[i],
				PublishedAt: &ts, CreatedAt: ts, UpdatedAt: ts, CreatedBy: actor, UpdatedBy: actor,
			}
			artIDs = append(artIDs, art.ID)
			if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
				Entry: art,
				Version: &domain.EntryVersion{
					ID: domain.NewID(), EntryID: art.ID, SiteID: site.ID, Version: 1,
					Status: art.Status, DataSnapshot: art.DraftData, Actor: actor, CreatedAt: ts,
				},
				FieldIndex: []domain.EntryFieldIndexRow{
					{SiteID: site.ID, PostTypeID: articlePT.ID, EntryID: art.ID, FieldKey: "title", ValueText: &titleVal},
					{SiteID: site.ID, PostTypeID: articlePT.ID, EntryID: art.ID, FieldKey: "score", ValueNum: &sc},
				},
				References: []domain.EntryReferenceRow{
					{
						SiteID: site.ID, SourceEntryID: art.ID, SourcePostTypeSlug: "article",
						FieldKey: "author", TargetEntryID: authorEntry.ID, TargetPostTypeSlug: "author",
						Integrity: schema.IntegrityStrong,
					},
				},
			}); err != nil {
				t.Fatalf("create article %d: %v", i, err)
			}
		}

		// Duplicate slug must conflict.
		dupArt := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: articlePT.ID, PostTypeSlug: "article",
			Locale: "en", Status: domain.EntryStatusDraft, Slug: "art-1",
			Version: 1, ETag: "sha256:dup", SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"title": "Dup"}, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: dupArt}); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict for duplicate slug, got %v", err)
		}

		// Batched GetByIDs
		batched, err := st.Entries().GetByIDs(ctx, site.ID, artIDs)
		if err != nil || len(batched) != 3 {
			t.Fatalf("expected 3 entries from GetByIDs, got %d (err=%v)", len(batched), err)
		}

		t.Run("FailedImportRollsBackAllEntries", func(t *testing.T) {
			first, second := batched[0], batched[1]
			firstVersion, secondVersion := first.Version, second.Version
			first.Slug = "import-rollback-" + suffix
			first.Version++
			second.Version++
			err := st.Entries().ImportEntriesAtomic(ctx, []store.EntryWriteParams{
				{Entry: &first, ExpectedVersion: firstVersion},
				{Entry: &second, ExpectedVersion: secondVersion + 1},
			})
			if !errors.Is(err, store.ErrVersionConflict) {
				t.Fatalf("expected concurrent edit conflict, got %v", err)
			}
			for _, original := range batched[:2] {
				entry, err := st.Entries().GetBySlug(ctx, site.ID, articlePT.Slug, original.Locale, original.Slug)
				if err != nil || entry.ID != original.ID || entry.Version != original.Version {
					t.Fatalf("original slug %q after rollback: %+v, err=%v", original.Slug, entry, err)
				}
			}
		})

		// CountByPostType
		cnt, err := st.Entries().CountByPostType(ctx, site.ID, "article")
		if err != nil || cnt != 3 {
			t.Fatalf("expected count=3, got %d (err=%v)", cnt, err)
		}

		// Keyset cursor pagination sorted by indexed numeric field `score` DESC (30, 20, 10)
		page1, err := st.Entries().List(ctx, store.EntryListQuery{
			SiteID: site.ID, PostTypeID: articlePT.ID, Statuses: []string{domain.EntryStatusPublished},
			Sort:  store.EntrySort{Field: "score", Desc: true, ValueType: store.IndexValueNum},
			Limit: 2,
		})
		if err != nil || len(page1.Entries) != 2 || !page1.HasMore || page1.NextCursor == "" {
			t.Fatalf("unexpected page1: %+v (err=%v)", page1, err)
		}
		if page1.Entries[0].Slug != "art-2" || page1.Entries[1].Slug != "art-3" {
			t.Fatalf("expected art-2 (30), art-3 (20), got %s, %s", page1.Entries[0].Slug, page1.Entries[1].Slug)
		}

		cur, err := store.DecodeEntryCursor(page1.NextCursor)
		if err != nil {
			t.Fatalf("decode cursor: %v", err)
		}
		page2, err := st.Entries().List(ctx, store.EntryListQuery{
			SiteID: site.ID, PostTypeID: articlePT.ID, Statuses: []string{domain.EntryStatusPublished},
			Sort:   store.EntrySort{Field: "score", Desc: true, ValueType: store.IndexValueNum},
			Limit:  2,
			Cursor: cur,
		})
		if err != nil || len(page2.Entries) != 1 || page2.HasMore || page2.Entries[0].Slug != "art-1" {
			t.Fatalf("unexpected page2: %+v (err=%v)", page2, err)
		}

		// Filter by indexed score >= 20 AND reference author = authorEntry.ID
		filtered, err := st.Entries().List(ctx, store.EntryListQuery{
			SiteID: site.ID, PostTypeID: articlePT.ID,
			Filters: []store.EntryFilter{
				{Field: "score", Op: "gte", Values: []string{"20"}, ValueType: store.IndexValueNum},
				{Field: "author", Op: "eq", Values: []string{authorEntry.ID}, ValueType: store.IndexValueRef},
			},
			Limit: 10,
		})
		if err != nil || len(filtered.Entries) != 2 {
			t.Fatalf("expected 2 filtered entries, got %d (err=%v)", len(filtered.Entries), err)
		}

		// Incoming & outgoing references
		incoming, err := st.Entries().ListIncomingReferences(ctx, site.ID, authorEntry.ID)
		if err != nil || len(incoming) != 3 {
			t.Fatalf("expected 3 incoming refs, got %d (err=%v)", len(incoming), err)
		}
		outgoing, err := st.Entries().ListOutgoingReferences(ctx, site.ID, artIDs[0])
		if err != nil || len(outgoing) != 1 || outgoing[0].TargetEntryID != authorEntry.ID {
			t.Fatalf("unexpected outgoing refs: %+v (err=%v)", outgoing, err)
		}

		// SearchReferenceOptions (folded query "cafe" matches "Café Writer")
		refSearch, err := st.Entries().SearchReferenceOptions(ctx, store.ReferenceSearchQuery{
			SiteID: site.ID, TargetPostTypes: []string{"author"}, FoldedQuery: "cafe", Limit: 10,
		})
		if err != nil || len(refSearch.Items) != 1 || refSearch.Items[0].ID != authorEntry.ID || refSearch.TotalEligible != 1 {
			t.Fatalf("unexpected refSearch: %+v (err=%v)", refSearch, err)
		}

		// UpdateAtomic optimistic locking + redirect + versions
		art0, err := st.Entries().GetByID(ctx, site.ID, artIDs[0])
		if err != nil {
			t.Fatalf("get art0: %v", err)
		}
		art0Wrong := *art0
		art0Wrong.Version = 2
		if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry: &art0Wrong, ExpectedVersion: 99,
		}); !errors.Is(err, store.ErrVersionConflict) {
			t.Fatalf("expected ErrVersionConflict, got %v", err)
		}

		art0.Slug = "art-1-renamed"
		art0.PublicURL = "https://example.com/articles/art-1-renamed"
		art0.Version = 2
		art0.ETag = "sha256:art1v2"
		art0.UpdatedAt = now.Add(5 * time.Minute)
		if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry:           art0,
			ExpectedVersion: 1,
			Version: &domain.EntryVersion{
				ID: domain.NewID(), EntryID: art0.ID, SiteID: site.ID, Version: 2,
				Status: art0.Status, DataSnapshot: art0.DraftData, CommitMessage: "rename", Actor: actor, CreatedAt: art0.UpdatedAt,
			},
			Redirect: &domain.Redirect{
				ID: domain.NewID(), SiteID: site.ID, FromPath: "/articles/art-1", ToPath: "/articles/art-1-renamed",
				EntryID: art0.ID, StatusCode: 301, CreatedAt: art0.UpdatedAt,
			},
		}); err != nil {
			t.Fatalf("update atomic: %v", err)
		}

		vers, err := st.Entries().ListVersions(ctx, site.ID, art0.ID, 10)
		if err != nil || len(vers) != 2 || vers[0].Version != 2 {
			t.Fatalf("unexpected versions: %+v (err=%v)", vers, err)
		}
		v1, err := st.Entries().GetVersion(ctx, site.ID, art0.ID, 1)
		if err != nil || v1.Version != 1 {
			t.Fatalf("unexpected v1: %+v (err=%v)", v1, err)
		}
		redirects, err := st.Entries().ListRedirects(ctx, site.ID)
		if err != nil || len(redirects) != 1 || redirects[0].FromPath != "/articles/art-1" || redirects[0].StatusCode != 301 {
			t.Fatalf("unexpected redirects: %+v (err=%v)", redirects, err)
		}
		sitemap, err := st.Entries().ListPublishedSitemap(ctx, site.ID)
		if err != nil || len(sitemap) != 4 {
			t.Fatalf("expected 4 sitemap items, got %d (err=%v)", len(sitemap), err)
		}

		// Operations Claim / Complete / GetByKey / DeleteExpired
		op := &domain.Operation{
			ID: domain.NewID(), SiteID: site.ID, IdempotencyKey: "key-1", ActorID: "agent",
			Method: "POST", Path: "/agent/v1/collections/article/entries", RequestHash: "hash1",
			Status: domain.OperationStatusInProgress, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		}
		gotOp, claimed, err := st.Operations().Claim(ctx, op)
		if err != nil || !claimed || gotOp.ID != op.ID {
			t.Fatalf("expected first claim to succeed: gotOp=%+v claimed=%v err=%v", gotOp, claimed, err)
		}
		gotOp2, claimed2, err := st.Operations().Claim(ctx, &domain.Operation{
			ID: domain.NewID(), SiteID: site.ID, IdempotencyKey: "key-1", Method: "POST", Path: "/x",
			RequestHash: "hash2", Status: domain.OperationStatusInProgress, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		})
		if err != nil || claimed2 || gotOp2.RequestHash != "hash1" {
			t.Fatalf("expected second claim to return existing op: gotOp2=%+v claimed2=%v err=%v", gotOp2, claimed2, err)
		}
		if err := st.Operations().Complete(ctx, site.ID, "key-1", domain.OperationStatusCompleted, 201, json.RawMessage(`{"ok":true}`)); err != nil {
			t.Fatalf("complete operation: %v", err)
		}
		loadedOp, err := st.Operations().GetByKey(ctx, site.ID, "key-1")
		if err != nil || loadedOp.Status != domain.OperationStatusCompleted || loadedOp.ResponseStatus != 201 {
			t.Fatalf("unexpected loaded op: %+v (err=%v)", loadedOp, err)
		}
		deletedOps, err := st.Operations().DeleteExpired(ctx, now.Add(2*time.Hour))
		if err != nil || deletedOps != 1 {
			t.Fatalf("expected 1 expired operation deleted, got %d (err=%v)", deletedOps, err)
		}

		// PreviewTokens Create / GetByHash / DeleteExpired
		tok := &domain.PreviewToken{
			ID: domain.NewID(), SiteID: site.ID, EntryID: art0.ID, TokenHash: "tokhash-" + suffix,
			ExpiresAt: now.Add(30 * time.Minute), CreatedBy: actor, CreatedAt: now,
		}
		if err := st.PreviewTokens().Create(ctx, tok); err != nil {
			t.Fatalf("create preview token: %v", err)
		}
		gotTok, err := st.PreviewTokens().GetByHash(ctx, tok.TokenHash)
		if err != nil || gotTok.EntryID != art0.ID {
			t.Fatalf("unexpected preview token: %+v (err=%v)", gotTok, err)
		}
		deletedToks, err := st.PreviewTokens().DeleteExpired(ctx, now.Add(time.Hour))
		if err != nil || deletedToks != 1 {
			t.Fatalf("expected 1 expired preview token deleted, got %d (err=%v)", deletedToks, err)
		}

		// DeletePermanent
		if err := st.Entries().DeletePermanent(ctx, site.ID, artIDs[2]); err != nil {
			t.Fatalf("delete permanent: %v", err)
		}
		if _, err := st.Entries().GetByID(ctx, site.ID, artIDs[2]); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound after permanent delete, got %v", err)
		}
	})

	t.Run("media_assets_and_entry_media_refs", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		suffix := uuid.NewString()[:8]
		now := time.Now().UTC().Truncate(time.Microsecond)

		org := &domain.Organization{
			ID: domain.NewID(), Slug: "media-org-" + suffix, Name: "Media Org", MFAPolicy: domain.MFAPolicyOptional,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		site := &domain.Site{
			ID: domain.NewID(), OrganizationID: org.ID, Slug: "media-site-" + suffix, Name: "Media Site",
			Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
			SchemaVersion: 1, SchemaFingerprint: "sha256:m1",
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}
		pt := &schema.PostType{
			ID: domain.NewID(), SiteID: site.ID, Slug: "post", SingularName: "Post", PluralName: "Posts",
			Kind: schema.PostTypeKindCollection, Capabilities: schema.DefaultCapabilities(),
			SchemaVersion: 1, SchemaFingerprint: "sha256:mpt1", Fields: []schema.FieldDefinition{},
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.PostTypes().Create(ctx, pt); err != nil {
			t.Fatalf("create post type: %v", err)
		}

		actor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "agent-media", Name: "Agent"}
		expiredAt := now.Add(-1 * time.Hour)
		futureAt := now.Add(2 * time.Hour)

		a1 := &domain.MediaAsset{
			ID: domain.NewID(), SiteID: site.ID, SHA256: "sha256-a1-" + suffix,
			Kind: domain.MediaKindImage, MIMEType: "image/png", Extension: ".png", Filename: "hero.png",
			ByteSize: 1024, Width: 800, Height: 600,
			FocalPoint: &domain.FocalPoint{X: 0.5, Y: 0.4},
			StorageKey: site.ID + "/a1.png", URL: "/delivery/v1/media/a1",
			Status: domain.MediaStatusReady, DefaultAlt: "Hero banner",
			CreatedBy: actor, CreatedAt: now, UpdatedAt: now,
		}
		a2 := &domain.MediaAsset{
			ID: domain.NewID(), SiteID: site.ID, SHA256: "sha256-a2-" + suffix,
			Kind: domain.MediaKindImage, MIMEType: "image/jpeg", Extension: ".jpg", Filename: "thumb.jpg",
			ByteSize: 512, Width: 200, Height: 200,
			StorageKey: site.ID + "/a2.jpg", URL: "/delivery/v1/media/a2",
			Status: domain.MediaStatusReady, IsEphemeral: true, ExpiresAt: &expiredAt,
			CreatedBy: actor, CreatedAt: now.Add(time.Second), UpdatedAt: now.Add(time.Second),
		}
		a3 := &domain.MediaAsset{
			ID: domain.NewID(), SiteID: site.ID, SHA256: "",
			Kind: domain.MediaKindAudio, MIMEType: "audio/mpeg", Extension: ".mp3", Filename: "pod.mp3",
			ByteSize: 4096, StorageKey: site.ID + "/a3.mp3", URL: "/delivery/v1/media/a3",
			Status: domain.MediaStatusPendingUpload, IsEphemeral: true, ExpiresAt: &futureAt,
			CreatedBy: actor, CreatedAt: now.Add(2 * time.Second), UpdatedAt: now.Add(2 * time.Second),
		}

		for _, a := range []*domain.MediaAsset{a1, a2, a3} {
			if err := st.Media().Create(ctx, a); err != nil {
				t.Fatalf("create media %s: %v", a.Filename, err)
			}
		}

		// Partial unique index on (site_id, sha256) WHERE status = 'ready' AND sha256 != ''
		dup := *a1
		dup.ID = domain.NewID()
		dup.StorageKey = site.ID + "/dup.png"
		if err := st.Media().Create(ctx, &dup); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict for duplicate ready sha256, got %v", err)
		}

		// Multiple pending_upload with empty sha256 MUST be allowed!
		pending2 := *a3
		pending2.ID = domain.NewID()
		pending2.StorageKey = site.ID + "/a4.mp3"
		if err := st.Media().Create(ctx, &pending2); err != nil {
			t.Fatalf("expected second pending_upload with empty sha256 to succeed, got %v", err)
		}

		// GetByID & GetBySHA256 & GetByIDs
		got1, err := st.Media().GetByID(ctx, site.ID, a1.ID)
		if err != nil || got1.Filename != "hero.png" || got1.FocalPoint == nil || got1.FocalPoint.X != 0.5 {
			t.Fatalf("unexpected GetByID: %+v (err=%v)", got1, err)
		}
		gotByHash, err := st.Media().GetBySHA256(ctx, site.ID, a1.SHA256)
		if err != nil || gotByHash.ID != a1.ID {
			t.Fatalf("unexpected GetBySHA256: %+v (err=%v)", gotByHash, err)
		}
		gotBatch, err := st.Media().GetByIDs(ctx, site.ID, []string{a1.ID, a2.ID})
		if err != nil || len(gotBatch) != 2 {
			t.Fatalf("expected 2 assets from GetByIDs, got %d (err=%v)", len(gotBatch), err)
		}

		// Keyset cursor pagination on List (ordered created_at DESC, id DESC)
		page1, err := st.Media().List(ctx, store.MediaListQuery{SiteID: site.ID, Limit: 2})
		if err != nil || len(page1.Assets) != 2 || !page1.HasMore || page1.NextCursor == "" {
			t.Fatalf("unexpected media page1: %+v (err=%v)", page1, err)
		}
		cur, err := store.DecodeMediaCursor(page1.NextCursor)
		if err != nil {
			t.Fatalf("decode media cursor: %v", err)
		}
		page2, err := st.Media().List(ctx, store.MediaListQuery{SiteID: site.ID, Limit: 2, Cursor: cur})
		if err != nil || len(page2.Assets) != 2 || page2.HasMore {
			t.Fatalf("unexpected media page2: %+v (err=%v)", page2, err)
		}
		if page1.Assets[0].ID == page2.Assets[0].ID || page1.Assets[1].ID == page2.Assets[0].ID {
			t.Fatalf("duplicate items across cursor pages")
		}

		// Update metadata
		got1.DefaultAlt = "Updated Hero"
		got1.Credit = "Photo Studio"
		got1.UpdatedAt = now.Add(5 * time.Second)
		if err := st.Media().Update(ctx, got1); err != nil {
			t.Fatalf("update media: %v", err)
		}
		reloaded, err := st.Media().GetByID(ctx, site.ID, a1.ID)
		if err != nil || reloaded.DefaultAlt != "Updated Hero" || reloaded.Credit != "Photo Studio" {
			t.Fatalf("unexpected reloaded media: %+v (err=%v)", reloaded, err)
		}

		// Entry atomic persistence of entry_media_refs
		entry := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusDraft, Slug: "media-entry", Version: 1, ETag: "sha256:me1",
			SchemaVersionAtWrite: 1, DraftData: map[string]any{"hero": map[string]any{"assetId": a1.ID}},
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
			Entry: entry,
			MediaRefs: []domain.EntryMediaRefRow{
				{SiteID: site.ID, EntryID: entry.ID, FieldKey: "hero", MediaAssetID: a1.ID, Kind: "image"},
			},
		}); err != nil {
			t.Fatalf("create entry with media refs: %v", err)
		}

		refs, err := st.Media().ListReferencingEntries(ctx, site.ID, a1.ID)
		if err != nil || len(refs) != 1 || refs[0].EntryID != entry.ID || refs[0].FieldKey != "hero" {
			t.Fatalf("unexpected referencing entries: %+v (err=%v)", refs, err)
		}

		// UpdateAtomic replaces entry_media_refs atomically (clearing hero removes ref)
		entry.Version = 2
		entry.ETag = "sha256:me2"
		entry.DraftData = map[string]any{}
		if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry:           entry,
			ExpectedVersion: 1,
			MediaRefs:       nil,
		}); err != nil {
			t.Fatalf("update entry clearing media refs: %v", err)
		}
		refsAfter, err := st.Media().ListReferencingEntries(ctx, site.ID, a1.ID)
		if err != nil || len(refsAfter) != 0 {
			t.Fatalf("expected 0 media refs after clear, got %+v (err=%v)", refsAfter, err)
		}

		// ListExpiredEphemeral returns only a2 (expired) for this site, not a1 (not ephemeral) or a3 (future)
		expired, err := st.Media().ListExpiredEphemeral(ctx, now, 100)
		if err != nil {
			t.Fatalf("list expired ephemeral: %v", err)
		}
		var siteExpired []domain.MediaAsset
		for _, item := range expired {
			if item.SiteID == site.ID {
				siteExpired = append(siteExpired, item)
			}
		}
		if len(siteExpired) != 1 || siteExpired[0].ID != a2.ID {
			t.Fatalf("expected only a2 expired for site, got %+v", siteExpired)
		}
		if err := st.Media().Delete(ctx, site.ID, a2.ID); err != nil {
			t.Fatalf("delete expired media a2: %v", err)
		}

		// Delete media
		if err := st.Media().Delete(ctx, site.ID, a1.ID); err != nil {
			t.Fatalf("delete media a1: %v", err)
		}
		if _, err := st.Media().GetByID(ctx, site.ID, a1.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound after media delete, got %v", err)
		}
	})

	t.Run("AuthAPIKeysUsersAndAuditLogs", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		suffix := uuid.NewString()[:8]

		org := &domain.Organization{
			ID:        domain.NewID(),
			Slug:      "auth-org-" + suffix,
			Name:      "Auth Org",
			MFAPolicy: domain.MFAPolicyOptional,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		org.MFAPolicy = domain.MFAPolicyRequiredForPublishers
		org.UpdatedAt = now.Add(time.Second)
		if err := st.Organizations().Update(ctx, org); err != nil {
			t.Fatalf("update org mfa_policy: %v", err)
		}
		gotOrg, err := st.Organizations().GetByID(ctx, org.ID)
		if err != nil || gotOrg.MFAPolicy != domain.MFAPolicyRequiredForPublishers {
			t.Fatalf("expected updated mfa_policy, got %+v err=%v", gotOrg, err)
		}

		site := &domain.Site{
			ID:             domain.NewID(),
			OrganizationID: org.ID,
			Slug:           "auth-site-" + suffix,
			Name:           "Auth Site",
			Timezone:       "UTC",
			DefaultLocale:  "en",
			Locales:        []string{"en"},
			SchemaVersion:  1,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}

		// --- API Keys ---
		key := &domain.APIKey{
			ID:                 domain.NewID(),
			SiteID:             site.ID,
			Name:               "Drafter Key",
			KeyPrefix:          "ocms_live_" + suffix + "00000000",
			SecretHash:         "hash-" + suffix,
			Preset:             "agent_drafter",
			Scopes:             []string{"entries:read", "entries:write"},
			AllowedPostTypes:   map[string]string{"posts": "write"},
			AllowedIPs:         []string{"127.0.0.1/32"},
			RateLimitRPM:       60,
			DailyWriteCap:      100,
			DailyMediaBytesCap: 1024 * 1024,
			CreatedBy:          "owner-1",
			CreatedAt:          now,
		}
		if err := st.APIKeys().Create(ctx, key); err != nil {
			t.Fatalf("create api key: %v", err)
		}
		gotKey, err := st.APIKeys().GetByPrefix(ctx, key.KeyPrefix)
		if err != nil || gotKey.ID != key.ID || gotKey.AllowedPostTypes["posts"] != "write" {
			t.Fatalf("get api key by prefix: got %+v err=%v", gotKey, err)
		}
		if err := st.APIKeys().TouchLastUsed(ctx, key.ID, now.Add(time.Minute)); err != nil {
			t.Fatalf("touch last used: %v", err)
		}
		if err := st.APIKeys().Revoke(ctx, site.ID, key.ID, now.Add(2*time.Minute)); err != nil {
			t.Fatalf("revoke api key: %v", err)
		}
		revokedKey, err := st.APIKeys().GetByID(ctx, site.ID, key.ID)
		if err != nil || revokedKey.RevokedAt == nil || revokedKey.LastUsedAt == nil {
			t.Fatalf("expected revoked & touched key, got %+v err=%v", revokedKey, err)
		}

		// --- Users, Invitations, Sessions, MFA, WebAuthn ---
		usr := &domain.User{ //nolint:gosec // synthetic Argon2id fixture string in shared test suite
			ID:               domain.NewID(),
			OrganizationID:   org.ID,
			Email:            "owner-" + suffix + "@example.com",
			PasswordHash:     "$argon2id$v=19$m=19456,t=2,p=1$salt$hash",
			DisplayName:      "Owner",
			Role:             "owner",
			AllowedPostTypes: []string{},
			OIDCSubject:      "oidc-sub-" + suffix,
			Status:           domain.UserStatusActive,
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		if err := st.Users().Create(ctx, usr); err != nil {
			t.Fatalf("create user: %v", err)
		}
		if cnt, err := st.Users().CountActiveByRole(ctx, org.ID, "owner"); err != nil || cnt != 1 {
			t.Fatalf("expected 1 active owner, got %d err=%v", cnt, err)
		}
		gotOIDC, err := st.Users().GetByOIDCSubject(ctx, org.ID, usr.OIDCSubject)
		if err != nil || gotOIDC.ID != usr.ID {
			t.Fatalf("get by oidc subject: got %+v err=%v", gotOIDC, err)
		}

		inv := &domain.UserInvitation{
			ID:               domain.NewID(),
			OrganizationID:   org.ID,
			Email:            "writer-" + suffix + "@example.com",
			Role:             "writer",
			AllowedPostTypes: []string{"posts"},
			TokenHash:        "inv-hash-" + suffix,
			ExpiresAt:        now.Add(24 * time.Hour),
			CreatedBy:        usr.ID,
			CreatedAt:        now,
		}
		if err := st.Users().CreateInvitation(ctx, inv); err != nil {
			t.Fatalf("create invitation: %v", err)
		}
		if err := st.Users().MarkInvitationAccepted(ctx, inv.ID, now.Add(time.Minute)); err != nil {
			t.Fatalf("accept invitation: %v", err)
		}
		if err := st.Users().MarkInvitationAccepted(ctx, inv.ID, now.Add(2*time.Minute)); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected conflict on double accept, got %v", err)
		}

		famID := domain.NewID()
		s1 := &domain.UserSession{
			ID:               domain.NewID(),
			UserID:           usr.ID,
			FamilyID:         famID,
			RefreshTokenHash: "r1-" + suffix,
			ExpiresAt:        now.Add(24 * time.Hour),
			CreatedAt:        now,
		}
		if err := st.Users().CreateSession(ctx, s1); err != nil {
			t.Fatalf("create session: %v", err)
		}
		s2 := &domain.UserSession{
			ID:               domain.NewID(),
			UserID:           usr.ID,
			FamilyID:         famID,
			RefreshTokenHash: "r2-" + suffix,
			ExpiresAt:        now.Add(48 * time.Hour),
			CreatedAt:        now.Add(time.Minute),
		}
		if err := st.Users().RotateSession(ctx, s1.ID, now.Add(time.Minute), s2); err != nil {
			t.Fatalf("rotate session: %v", err)
		}
		if err := st.Users().RevokeSessionFamily(ctx, famID, now.Add(2*time.Minute)); err != nil {
			t.Fatalf("revoke family: %v", err)
		}
		gotS2, err := st.Users().GetSessionByID(ctx, s2.ID)
		if err != nil || gotS2.RevokedAt == nil {
			t.Fatalf("expected s2 revoked with family, got %+v err=%v", gotS2, err)
		}

		mfa := &domain.UserMFA{
			UserID:              usr.ID,
			TOTPSecretEncrypted: "enc-secret",
			TOTPEnabled:         true,
			TOTPLastUsedStep:    12345,
			RecoveryCodeHashes:  []string{"h1", "h2"},
			UpdatedAt:           now,
		}
		if err := st.Users().UpsertMFA(ctx, mfa); err != nil {
			t.Fatalf("upsert mfa: %v", err)
		}
		gotMFA, err := st.Users().GetMFA(ctx, usr.ID)
		if err != nil || !gotMFA.TOTPEnabled || gotMFA.TOTPLastUsedStep != 12345 || len(gotMFA.RecoveryCodeHashes) != 2 {
			t.Fatalf("unexpected mfa: %+v err=%v", gotMFA, err)
		}

		cred := &domain.WebAuthnCredential{
			ID:            domain.NewID(),
			UserID:        usr.ID,
			CredentialID:  "cred-" + suffix,
			Label:         "YubiKey",
			PublicKeySPKI: "spki-b64",
			SignCount:     1,
			CreatedAt:     now,
		}
		if err := st.Users().CreateWebAuthnCredential(ctx, cred); err != nil {
			t.Fatalf("create webauthn cred: %v", err)
		}
		if err := st.Users().UpdateWebAuthnSignCount(ctx, cred.ID, 2, now.Add(time.Minute)); err != nil {
			t.Fatalf("update sign count: %v", err)
		}
		gotCred, err := st.Users().GetWebAuthnCredentialByCredentialID(ctx, cred.CredentialID)
		if err != nil || gotCred.SignCount != 2 {
			t.Fatalf("unexpected webauthn cred: %+v err=%v", gotCred, err)
		}

		// --- Audit Logs (keyset pagination) ---
		for i := 0; i < 3; i++ {
			if err := st.AuditLogs().Create(ctx, &domain.AuditLog{
				ID:             domain.NewID(),
				OrganizationID: org.ID,
				SiteID:         site.ID,
				ActorKind:      domain.ActorKindUser,
				ActorID:        usr.ID,
				ActorName:      usr.DisplayName,
				Action:         "entry.created",
				ResourceType:   "entry",
				ResourceID:     "e-" + string(rune('a'+i)),
				DiffSummary:    json.RawMessage(`{"step":1}`),
				CreatedAt:      now.Add(time.Duration(i) * time.Second),
			}); err != nil {
				t.Fatalf("create audit log %d: %v", i, err)
			}
		}
		page1, err := st.AuditLogs().List(ctx, store.AuditLogListQuery{
			OrganizationID: org.ID,
			SiteID:         site.ID,
			Limit:          2,
		})
		if err != nil || len(page1.Logs) != 2 || !page1.HasMore || page1.NextCursor == "" {
			t.Fatalf("unexpected audit page1: %+v err=%v", page1, err)
		}
		cur, err := store.DecodeAuditCursor(page1.NextCursor)
		if err != nil {
			t.Fatalf("decode audit cursor: %v", err)
		}
		page2, err := st.AuditLogs().List(ctx, store.AuditLogListQuery{
			OrganizationID: org.ID,
			SiteID:         site.ID,
			Limit:          2,
			Cursor:         cur,
		})
		if err != nil || len(page2.Logs) != 1 || page2.HasMore {
			t.Fatalf("unexpected audit page2: %+v err=%v", page2, err)
		}
	})

	t.Run("OutboxWebhooksLeasesAndSchedulerQueries", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		suffix := uuid.NewString()[:8]

		org := &domain.Organization{
			ID:        domain.NewID(),
			Slug:      "b7-org-" + suffix,
			Name:      "Worker Org",
			MFAPolicy: domain.MFAPolicyOptional,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		site := &domain.Site{
			ID:             domain.NewID(),
			OrganizationID: org.ID,
			Slug:           "b7-site-" + suffix,
			Name:           "Worker Site",
			Timezone:       "UTC",
			DefaultLocale:  "en",
			Locales:        []string{"en"},
			SchemaVersion:  1,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}

		// --- Distributed Worker Leases ---
		leaseName := "scheduler-" + suffix
		ok, err := st.Leases().Acquire(ctx, leaseName, "worker-a", now, 30*time.Second)
		if err != nil || !ok {
			t.Fatalf("expected worker-a to acquire lease, ok=%v err=%v", ok, err)
		}
		// Another holder cannot steal before expiry.
		ok, err = st.Leases().Acquire(ctx, leaseName, "worker-b", now.Add(10*time.Second), 30*time.Second)
		if err != nil || ok {
			t.Fatalf("expected worker-b lease acquisition blocked, ok=%v err=%v", ok, err)
		}
		// Same holder can renew.
		ok, err = st.Leases().Acquire(ctx, leaseName, "worker-a", now.Add(10*time.Second), 30*time.Second)
		if err != nil || !ok {
			t.Fatalf("expected worker-a renewal to succeed, ok=%v err=%v", ok, err)
		}
		// After expiry, worker-b can take over.
		ok, err = st.Leases().Acquire(ctx, leaseName, "worker-b", now.Add(45*time.Second), 30*time.Second)
		if err != nil || !ok {
			t.Fatalf("expected worker-b takeover after expiry, ok=%v err=%v", ok, err)
		}
		if err := st.Leases().Release(ctx, leaseName, "worker-b"); err != nil {
			t.Fatalf("release lease: %v", err)
		}

		// --- Webhooks & Cursor-Paginated Deliveries ---
		wh := &domain.Webhook{
			ID:              domain.NewID(),
			SiteID:          site.ID,
			Name:            "Deploy Hook",
			URL:             "https://hooks.example.com/deploy",
			SecretEncrypted: "enc-secret-" + suffix,
			Events:          []string{domain.EventEntryPublished, domain.EventEntryUnpublished},
			Enabled:         true,
			CreatedBy:       "owner-1",
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		if err := st.Webhooks().Create(ctx, wh); err != nil {
			t.Fatalf("create webhook: %v", err)
		}
		gotWH, err := st.Webhooks().GetByID(ctx, site.ID, wh.ID)
		if err != nil || gotWH.Name != "Deploy Hook" || gotWH.SecretEncrypted != wh.SecretEncrypted || len(gotWH.Events) != 2 {
			t.Fatalf("get webhook: got %+v err=%v", gotWH, err)
		}
		wh.Enabled = false
		wh.UpdatedAt = now.Add(time.Second)
		if err := st.Webhooks().Update(ctx, wh); err != nil {
			t.Fatalf("update webhook: %v", err)
		}
		whList, err := st.Webhooks().ListBySite(ctx, site.ID)
		if err != nil || len(whList) != 1 || whList[0].Enabled {
			t.Fatalf("list webhooks: got %+v err=%v", whList, err)
		}

		// --- Outbox Events ---
		ev := &domain.OutboxEvent{
			ID:            domain.NewID(),
			SiteID:        site.ID,
			EventType:     domain.EventEntryPublished,
			ResourceType:  "entry",
			ResourceID:    "entry-1",
			Payload:       json.RawMessage(`{"slug":"hello"}`),
			SurrogateKeys: []string{"site:" + site.Slug, "type:posts", "entry:entry-1"},
			Status:        domain.OutboxStatusPending,
			NextAttemptAt: now.Add(-time.Second),
			CreatedAt:     now.Add(-time.Second),
		}
		if err := st.Outbox().Create(ctx, ev); err != nil {
			t.Fatalf("create outbox event: %v", err)
		}
		dueEvents, err := st.Outbox().ListDue(ctx, now, 100)
		if err != nil {
			t.Fatalf("list due outbox: %v", err)
		}
		foundEv := false
		for _, item := range dueEvents {
			if item.ID == ev.ID && len(item.SurrogateKeys) == 3 {
				foundEv = true
			}
		}
		if !foundEv {
			t.Fatalf("expected outbox event %s in due list, got %+v", ev.ID, dueEvents)
		}
		if err := st.Outbox().MarkProcessed(ctx, ev.ID, now); err != nil {
			t.Fatalf("mark outbox processed: %v", err)
		}

		// --- Webhook Deliveries & Keyset Cursor Pagination ---
		var delIDs []string
		for i := 0; i < 3; i++ {
			d := &domain.WebhookDelivery{
				ID:            domain.NewID(),
				WebhookID:     wh.ID,
				OutboxEventID: fmt.Sprintf("%s-%d", ev.ID, i),
				EventType:     domain.EventEntryPublished,
				RequestURL:    wh.URL,
				Payload:       json.RawMessage(`{"n":1}`),
				Status:        domain.WebhookDeliveryStatusPending,
				MaxAttempts:   5,
				NextAttemptAt: now.Add(time.Duration(i-1) * time.Second),
				CreatedAt:     now.Add(time.Duration(i) * time.Second),
			}
			if err := st.Webhooks().CreateDelivery(ctx, d); err != nil {
				t.Fatalf("create delivery %d: %v", i, err)
			}
			delIDs = append(delIDs, d.ID)
		}

		dPage1, err := st.Webhooks().ListDeliveries(ctx, store.WebhookDeliveryListQuery{
			WebhookID: wh.ID,
			Limit:     2,
		})
		if err != nil || len(dPage1.Deliveries) != 2 || !dPage1.HasMore || dPage1.NextCursor == "" {
			t.Fatalf("unexpected deliveries page1: %+v err=%v", dPage1, err)
		}
		dCur, err := store.DecodeWebhookDeliveryCursor(dPage1.NextCursor)
		if err != nil {
			t.Fatalf("decode delivery cursor: %v", err)
		}
		dPage2, err := st.Webhooks().ListDeliveries(ctx, store.WebhookDeliveryListQuery{
			WebhookID: wh.ID,
			Limit:     2,
			Cursor:    dCur,
		})
		if err != nil || len(dPage2.Deliveries) != 1 || dPage2.HasMore {
			t.Fatalf("unexpected deliveries page2: %+v err=%v", dPage2, err)
		}

		dueDels, err := st.Webhooks().ListDueDeliveries(ctx, now, 100)
		if err != nil {
			t.Fatalf("list due deliveries: %v", err)
		}
		var siteDueDels int
		for _, dd := range dueDels {
			if dd.WebhookID == wh.ID {
				siteDueDels++
			}
		}
		if siteDueDels != 2 {
			t.Fatalf("expected 2 due deliveries for webhook (t-1s and t+0s), got %d", siteDueDels)
		}

		gotD0, err := st.Webhooks().GetDeliveryByID(ctx, wh.ID, delIDs[0])
		if err != nil {
			t.Fatalf("get delivery: %v", err)
		}
		gotD0.Status = domain.WebhookDeliveryStatusDelivered
		gotD0.HTTPStatus = 200
		gotD0.Attempts = 1
		gotD0.DeliveredAt = &now
		if err := st.Webhooks().UpdateDelivery(ctx, gotD0); err != nil {
			t.Fatalf("update delivery: %v", err)
		}

		// --- Due Scheduled & Unpublish Entry Queries ---
		pt := &schema.PostType{
			ID:           domain.NewID(),
			SiteID:       site.ID,
			Slug:         "sched-posts",
			SingularName: "Post",
			PluralName:   "Posts",
			Kind:         schema.PostTypeKindCollection,
			Capabilities: schema.DefaultCapabilities(),
			Fields: []schema.FieldDefinition{
				{FieldID: domain.NewID(), Key: "title", Label: "Title", Type: schema.FieldTypeString},
			},
			SchemaVersion:     1,
			SchemaFingerprint: "sha256:b7pt",
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		if err := st.PostTypes().Create(ctx, pt); err != nil {
			t.Fatalf("create post type: %v", err)
		}
		actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Owner"}
		past := now.Add(-time.Minute)
		future := now.Add(time.Hour)

		dueSched := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusScheduled, Slug: "due-sched", Version: 1, ETag: "sha256:ds1",
			SchemaVersionAtWrite: 1, DraftData: map[string]any{"title": "Due Sched"},
			ScheduledAt: &past, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		futureSched := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusScheduled, Slug: "future-sched", Version: 1, ETag: "sha256:fs1",
			SchemaVersionAtWrite: 1, DraftData: map[string]any{"title": "Future Sched"},
			ScheduledAt: &future, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		dueUnpub := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusPublished, Slug: "due-unpub", Version: 1, ETag: "sha256:du1",
			SchemaVersionAtWrite: 1, DraftData: map[string]any{"title": "Due Unpub"}, PublishedData: map[string]any{"title": "Due Unpub"},
			PublishedAt: &past, UnpublishAt: &past, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		for _, entry := range []*domain.Entry{dueSched, futureSched, dueUnpub} {
			if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: entry}); err != nil {
				t.Fatalf("create entry %s: %v", entry.Slug, err)
			}
		}

		schedList, err := st.Entries().ListDueScheduled(ctx, now, 100)
		if err != nil {
			t.Fatalf("list due scheduled: %v", err)
		}
		var siteSchedIDs []string
		for _, e := range schedList {
			if e.SiteID == site.ID {
				siteSchedIDs = append(siteSchedIDs, e.ID)
			}
		}
		if len(siteSchedIDs) != 1 || siteSchedIDs[0] != dueSched.ID {
			t.Fatalf("expected only dueSched (%s), got %v", dueSched.ID, siteSchedIDs)
		}

		unpubList, err := st.Entries().ListDueUnpublish(ctx, now, 100)
		if err != nil {
			t.Fatalf("list due unpublish: %v", err)
		}
		var siteUnpubIDs []string
		for _, e := range unpubList {
			if e.SiteID == site.ID {
				siteUnpubIDs = append(siteUnpubIDs, e.ID)
			}
		}
		if len(siteUnpubIDs) != 1 || siteUnpubIDs[0] != dueUnpub.ID {
			t.Fatalf("expected only dueUnpub (%s), got %v", dueUnpub.ID, siteUnpubIDs)
		}

		// Cleanup webhook (cascades deliveries) so repeated runs stay clean.
		if err := st.Webhooks().Delete(ctx, site.ID, wh.ID); err != nil {
			t.Fatalf("delete webhook: %v", err)
		}
		for _, entry := range []*domain.Entry{dueSched, futureSched, dueUnpub} {
			_ = st.Entries().DeletePermanent(ctx, site.ID, entry.ID)
		}
	})

	t.Run("StoreContractInvariants", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		suffix := uuid.NewString()[:8]

		// --- 1. Sentinel Error Parity (ErrUniqueViolation & ErrForeignKeyViolation wrap ErrConflict) ---
		org := &domain.Organization{
			ID:        domain.NewID(),
			Slug:      "h1b-org-" + suffix,
			Name:      "Contract Org",
			MFAPolicy: domain.MFAPolicyOptional,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		dupOrg := *org
		dupOrg.ID = domain.NewID()
		if err := st.Organizations().Create(ctx, &dupOrg); !errors.Is(err, store.ErrUniqueViolation) || !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrUniqueViolation (wrapping ErrConflict) for duplicate org slug, got %v", err)
		}

		orphanSite := &domain.Site{
			ID: domain.NewID(), OrganizationID: "missing-org-" + suffix, Slug: "orphan", Name: "Orphan",
			Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
			SchemaVersion: 1, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Sites().Create(ctx, orphanSite); !errors.Is(err, store.ErrForeignKeyViolation) || !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrForeignKeyViolation (wrapping ErrConflict) for missing org FK, got %v", err)
		}

		site := &domain.Site{
			ID: domain.NewID(), OrganizationID: org.ID, Slug: "h1b-site-" + suffix, Name: "Contract Site",
			BaseURL: "https://example.com", Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en", "fr"},
			SchemaVersion: 1, SchemaFingerprint: "sha256:h1b", CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}

		// --- 2. CreateInitialOwner Concurrency & Conflict ---
		const racers = 8
		var wg sync.WaitGroup
		results := make(chan error, racers)
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				u := &domain.User{
					ID:             domain.NewID(),
					OrganizationID: org.ID,
					Email:          fmt.Sprintf("init-owner-%d-%s@example.com", idx, suffix),
					DisplayName:    fmt.Sprintf("Owner %d", idx),
					Role:           "owner",
					Status:         domain.UserStatusActive,
					CreatedAt:      now,
					UpdatedAt:      now,
				}
				results <- st.Users().CreateInitialOwner(ctx, org.ID, u)
			}(i)
		}
		wg.Wait()
		close(results)

		var succeeded, conflicted int
		for err := range results {
			switch {
			case err == nil:
				succeeded++
			case errors.Is(err, store.ErrConflict):
				conflicted++
			default:
				t.Fatalf("unexpected CreateInitialOwner error: %v", err)
			}
		}
		if succeeded != 1 || conflicted != racers-1 {
			t.Fatalf("expected 1 initial owner success and %d conflicts, got succeeded=%d conflicted=%d", racers-1, succeeded, conflicted)
		}

		users, err := st.Users().ListByOrg(ctx, org.ID)
		if err != nil || len(users) != 1 {
			t.Fatalf("expected exactly 1 user in org, got %d (err=%v)", len(users), err)
		}
		owner1 := users[0]

		// Partial unique index on users (organization_id, oidc_subject) WHERE oidc_subject != ''
		oidcUser1 := &domain.User{
			ID: domain.NewID(), OrganizationID: org.ID, Email: "oidc1-" + suffix + "@example.com",
			DisplayName: "OIDC 1", Role: "editor", OIDCSubject: "sub-shared-" + suffix,
			Status: domain.UserStatusActive, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Users().Create(ctx, oidcUser1); err != nil {
			t.Fatalf("create oidc user 1: %v", err)
		}
		oidcUserDup := &domain.User{
			ID: domain.NewID(), OrganizationID: org.ID, Email: "oidc2-" + suffix + "@example.com",
			DisplayName: "OIDC Dup", Role: "editor", OIDCSubject: "sub-shared-" + suffix,
			Status: domain.UserStatusActive, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Users().Create(ctx, oidcUserDup); !errors.Is(err, store.ErrUniqueViolation) {
			t.Fatalf("expected ErrUniqueViolation for duplicate oidc_subject, got %v", err)
		}
		// Empty oidc_subject must still allow multiple users.
		noOidcUser := &domain.User{
			ID: domain.NewID(), OrganizationID: org.ID, Email: "nooidc-" + suffix + "@example.com",
			DisplayName: "No OIDC", Role: "writer", OIDCSubject: "",
			Status: domain.UserStatusActive, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Users().Create(ctx, noOidcUser); err != nil {
			t.Fatalf("expected empty oidc_subject to allow multiple users, got %v", err)
		}

		// --- 3. UpdateRoleAtomic Last-Owner Protection ---
		demoteOwner1 := owner1
		demoteOwner1.Role = "admin"
		demoteOwner1.UpdatedAt = now.Add(time.Second)
		if err := st.Users().UpdateRoleAtomic(ctx, &demoteOwner1, true); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict demoting sole active owner, got %v", err)
		}
		disableOwner1 := owner1
		disableOwner1.Status = domain.UserStatusDisabled
		disableOwner1.UpdatedAt = now.Add(time.Second)
		if err := st.Users().UpdateRoleAtomic(ctx, &disableOwner1, true); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict disabling sole active owner, got %v", err)
		}
		// Updating non-role fields on sole owner while keeping active owner succeeds.
		renameOwner1 := owner1
		renameOwner1.DisplayName = "Primary Owner"
		renameOwner1.UpdatedAt = now.Add(2 * time.Second)
		if err := st.Users().UpdateRoleAtomic(ctx, &renameOwner1, true); err != nil {
			t.Fatalf("expected keeping sole active owner active to succeed, got %v", err)
		}
		// Add a second active owner and concurrently try to demote both: strictly 1 succeeds!
		owner2 := &domain.User{
			ID: domain.NewID(), OrganizationID: org.ID, Email: "owner2-" + suffix + "@example.com",
			DisplayName: "Owner 2", Role: "owner", Status: domain.UserStatusActive,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Users().Create(ctx, owner2); err != nil {
			t.Fatalf("create owner2: %v", err)
		}
		var demoteWG sync.WaitGroup
		demoteRes := make(chan error, 2)
		for _, target := range []domain.User{renameOwner1, *owner2} {
			demoteWG.Add(1)
			go func(u domain.User) {
				defer demoteWG.Done()
				u.Role = "admin"
				u.UpdatedAt = now.Add(3 * time.Second)
				demoteRes <- st.Users().UpdateRoleAtomic(ctx, &u, true)
			}(target)
		}
		demoteWG.Wait()
		close(demoteRes)
		var demoteOK, demoteConflict int
		for err := range demoteRes {
			switch {
			case err == nil:
				demoteOK++
			case errors.Is(err, store.ErrConflict):
				demoteConflict++
			default:
				t.Fatalf("unexpected concurrent demote error: %v", err)
			}
		}
		if demoteOK != 1 || demoteConflict != 1 {
			t.Fatalf("expected 1 demote success and 1 conflict, got ok=%d conflict=%d", demoteOK, demoteConflict)
		}
		if activeOwners, err := st.Users().CountActiveByRole(ctx, org.ID, "owner"); err != nil || activeOwners != 1 {
			t.Fatalf("expected strictly 1 remaining active owner, got %d (err=%v)", activeOwners, err)
		}

		// --- 4. AcceptInvitationAtomic Expiry & Single-Use Atomicity ---
		expiredInv := &domain.UserInvitation{
			ID: domain.NewID(), OrganizationID: org.ID, Email: "expired-inv-" + suffix + "@example.com",
			Role: "writer", TokenHash: "exp-tok-" + suffix, ExpiresAt: now.Add(-time.Minute),
			CreatedBy: owner1.ID, CreatedAt: now.Add(-time.Hour),
		}
		if err := st.Users().CreateInvitation(ctx, expiredInv); err != nil {
			t.Fatalf("create expired invitation: %v", err)
		}
		if err := st.Users().AcceptInvitationAtomic(ctx, expiredInv.ID, now, &domain.User{
			ID: domain.NewID(), OrganizationID: org.ID, Email: expiredInv.Email,
			Role: "writer", Status: domain.UserStatusActive, CreatedAt: now, UpdatedAt: now,
		}); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict accepting expired invitation, got %v", err)
		}
		if _, err := st.Users().GetByEmail(ctx, org.ID, expiredInv.Email); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected no user created for expired invitation, got err=%v", err)
		}

		validInv := &domain.UserInvitation{
			ID: domain.NewID(), OrganizationID: org.ID, Email: "valid-inv-" + suffix + "@example.com",
			Role: "writer", TokenHash: "val-tok-" + suffix, ExpiresAt: now.Add(time.Hour),
			CreatedBy: owner1.ID, CreatedAt: now,
		}
		if err := st.Users().CreateInvitation(ctx, validInv); err != nil {
			t.Fatalf("create valid invitation: %v", err)
		}
		// Colliding email rolls back invitation acceptance atomically!
		if err := st.Users().AcceptInvitationAtomic(ctx, validInv.ID, now, &domain.User{
			ID: domain.NewID(), OrganizationID: org.ID, Email: owner1.Email, // collision
			Role: "writer", Status: domain.UserStatusActive, CreatedAt: now, UpdatedAt: now,
		}); !errors.Is(err, store.ErrUniqueViolation) {
			t.Fatalf("expected ErrUniqueViolation on email collision during AcceptInvitationAtomic, got %v", err)
		}
		if invCheck, err := st.Users().GetInvitationByTokenHash(ctx, validInv.TokenHash); err != nil || invCheck.AcceptedAt != nil {
			t.Fatalf("expected invitation to remain unaccepted after rolled-back user insert, got %+v (err=%v)", invCheck, err)
		}
		// Valid acceptance succeeds once and rejects replay.
		invUser := &domain.User{
			ID: domain.NewID(), OrganizationID: org.ID, Email: validInv.Email,
			DisplayName: "Invited Writer", Role: "writer", Status: domain.UserStatusActive,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Users().AcceptInvitationAtomic(ctx, validInv.ID, now, invUser); err != nil {
			t.Fatalf("accept valid invitation: %v", err)
		}
		if err := st.Users().AcceptInvitationAtomic(ctx, validInv.ID, now.Add(time.Second), &domain.User{
			ID: domain.NewID(), OrganizationID: org.ID, Email: "replay-" + suffix + "@example.com",
			Role: "writer", Status: domain.UserStatusActive, CreatedAt: now, UpdatedAt: now,
		}); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict on invitation replay, got %v", err)
		}

		// --- 5. MFA Pending TOTP, AdvanceTOTPStep, ConsumeRecoveryCodeAtomic, UpdateWebAuthnSignCountAtomic ---
		mfaRec := &domain.UserMFA{
			UserID:                     owner1.ID,
			TOTPSecretEncrypted:        "active-secret-enc",
			PendingTOTPSecretEncrypted: "pending-secret-enc",
			TOTPEnabled:                true,
			TOTPLastUsedStep:           100,
			RecoveryCodeHashes:         []string{"rc-hash-1", "rc-hash-2"},
			UpdatedAt:                  now,
		}
		if err := st.Users().UpsertMFA(ctx, mfaRec); err != nil {
			t.Fatalf("upsert mfa: %v", err)
		}
		gotMFA, err := st.Users().GetMFA(ctx, owner1.ID)
		if err != nil || gotMFA.TOTPSecretEncrypted != "active-secret-enc" || gotMFA.PendingTOTPSecretEncrypted != "pending-secret-enc" {
			t.Fatalf("expected active & pending totp secrets persisted, got %+v (err=%v)", gotMFA, err)
		}
		// Replay of step 100 or older step 99 must fail with ErrConflict.
		if err := st.Users().AdvanceTOTPStep(ctx, owner1.ID, 100, now.Add(time.Second)); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict replaying TOTP step 100, got %v", err)
		}
		if err := st.Users().AdvanceTOTPStep(ctx, owner1.ID, 99, now.Add(time.Second)); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict on older TOTP step 99, got %v", err)
		}
		tStepAt := now.Add(2 * time.Second)
		if err := st.Users().AdvanceTOTPStep(ctx, owner1.ID, 101, tStepAt); err != nil {
			t.Fatalf("expected AdvanceTOTPStep to 101 to succeed, got %v", err)
		}
		// ConsumeRecoveryCodeAtomic CAS on updated_at.
		if err := st.Users().ConsumeRecoveryCodeAtomic(ctx, owner1.ID, now, []string{"rc-hash-2"}, now.Add(3*time.Second)); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict with stale updated_at in ConsumeRecoveryCodeAtomic, got %v", err)
		}
		gotMFA2, err := st.Users().GetMFA(ctx, owner1.ID)
		if err != nil {
			t.Fatalf("get mfa after step advance: %v", err)
		}
		if err := st.Users().ConsumeRecoveryCodeAtomic(ctx, owner1.ID, gotMFA2.UpdatedAt, []string{"rc-hash-2"}, now.Add(3*time.Second)); err != nil {
			t.Fatalf("expected ConsumeRecoveryCodeAtomic with exact updated_at to succeed, got %v", err)
		}
		if err := st.Users().ConsumeRecoveryCodeAtomic(ctx, owner1.ID, gotMFA2.UpdatedAt, []string{}, now.Add(4*time.Second)); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict on second consume with old updated_at, got %v", err)
		}

		// WebAuthn sign_count monotonicity (0->0 allowed, 0->1->2 allowed, 2->2 / 2->1 / 2->0 rejected).
		cred := &domain.WebAuthnCredential{
			ID: domain.NewID(), UserID: owner1.ID, CredentialID: "wa-h1b-" + suffix,
			Label: "Passkey", PublicKeySPKI: "spki", SignCount: 0, CreatedAt: now,
		}
		if err := st.Users().CreateWebAuthnCredential(ctx, cred); err != nil {
			t.Fatalf("create webauthn cred: %v", err)
		}
		if err := st.Users().UpdateWebAuthnSignCountAtomic(ctx, cred.ID, 0, 0, now.Add(time.Second)); err != nil {
			t.Fatalf("expected counterless 0->0 webauthn sign_count to succeed, got %v", err)
		}
		if err := st.Users().UpdateWebAuthnSignCountAtomic(ctx, cred.ID, 0, 2, now.Add(2*time.Second)); err != nil {
			t.Fatalf("expected 0->2 webauthn sign_count to succeed, got %v", err)
		}
		if err := st.Users().UpdateWebAuthnSignCountAtomic(ctx, cred.ID, 2, 2, now.Add(3*time.Second)); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict on replay sign_count 2->2, got %v", err)
		}
		if err := st.Users().UpdateWebAuthnSignCountAtomic(ctx, cred.ID, 2, 1, now.Add(3*time.Second)); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict on rollback sign_count 2->1, got %v", err)
		}
		if err := st.Users().UpdateWebAuthnSignCountAtomic(ctx, cred.ID, 2, 0, now.Add(3*time.Second)); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict on reset sign_count 2->0, got %v", err)
		}

		// --- 6. Dual-Snapshot entry_references Isolation, GetPublishedBySlug & DeletePermanentAtomic ---
		authorPT := &schema.PostType{
			ID: domain.NewID(), SiteID: site.ID, Slug: "h1b-author", SingularName: "Author", PluralName: "Authors",
			Kind: schema.PostTypeKindCollection, Capabilities: schema.DefaultCapabilities(),
			Fields:        []schema.FieldDefinition{{FieldID: domain.NewID(), Key: "name", Label: "Name", Type: schema.FieldTypeString}},
			SchemaVersion: 1, SchemaFingerprint: "sha256:h1b-a", CreatedAt: now, UpdatedAt: now,
		}
		articlePT := &schema.PostType{
			ID: domain.NewID(), SiteID: site.ID, Slug: "h1b-article", SingularName: "Article", PluralName: "Articles",
			Kind: schema.PostTypeKindCollection, Capabilities: schema.DefaultCapabilities(), URLTemplate: "/articles/{slug}",
			Fields: []schema.FieldDefinition{
				{FieldID: domain.NewID(), Key: "title", Label: "Title", Type: schema.FieldTypeString},
				{FieldID: domain.NewID(), Key: "author", Label: "Author", Type: schema.FieldTypeReference, Filterable: true},
			},
			SchemaVersion: 1, SchemaFingerprint: "sha256:h1b-art", CreatedAt: now, UpdatedAt: now,
		}
		if err := st.PostTypes().Create(ctx, authorPT); err != nil {
			t.Fatalf("create author pt: %v", err)
		}
		if err := st.PostTypes().Create(ctx, articlePT); err != nil {
			t.Fatalf("create article pt: %v", err)
		}
		actor := domain.Actor{Kind: domain.ActorKindUser, ID: owner1.ID, Name: "Owner"}

		authorPub := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: authorPT.ID, PostTypeSlug: authorPT.Slug,
			Locale: "en", Status: domain.EntryStatusPublished, Slug: "author-pub", PublicURL: "https://example.com/authors/author-pub",
			Version: 1, ETag: "etag-ap", SchemaVersionAtWrite: 1, DraftData: map[string]any{"name": "Published Author"},
			PublishedData: map[string]any{"name": "Published Author"}, PublishedAt: &now,
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		authorDraft := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: authorPT.ID, PostTypeSlug: authorPT.Slug,
			Locale: "en", Status: domain.EntryStatusPublished, Slug: "author-draft", PublicURL: "https://example.com/authors/author-draft",
			Version: 1, ETag: "etag-ad", SchemaVersionAtWrite: 1, DraftData: map[string]any{"name": "Draft Author"},
			PublishedData: map[string]any{"name": "Draft Author"}, PublishedAt: &now,
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		for _, a := range []*domain.Entry{authorPub, authorDraft} {
			if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: a}); err != nil {
				t.Fatalf("create author %s: %v", a.Slug, err)
			}
		}

		dualEntry := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: articlePT.ID, PostTypeSlug: articlePT.Slug,
			Locale: "en", Status: domain.EntryStatusPublished, Slug: "dual-snap", PublicURL: "https://example.com/articles/dual-snap",
			Version: 1, ETag: "etag-ds", SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"title": "Draft", "author": authorDraft.ID}, PublishedData: map[string]any{"title": "Pub", "author": authorPub.ID},
			PublishedAt: &now, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
			Entry: dualEntry,
			References: []domain.EntryReferenceRow{
				{SiteID: site.ID, SourceEntryID: dualEntry.ID, SourcePostTypeSlug: articlePT.Slug, FieldKey: "author", TargetEntryID: authorPub.ID, TargetPostTypeSlug: authorPT.Slug, Integrity: schema.IntegrityStrong, Snapshot: domain.SnapshotPublished},
				{SiteID: site.ID, SourceEntryID: dualEntry.ID, SourcePostTypeSlug: articlePT.Slug, FieldKey: "author", TargetEntryID: authorDraft.ID, TargetPostTypeSlug: authorPT.Slug, Integrity: schema.IntegrityStrong, Snapshot: domain.SnapshotDraft},
			},
		}); err != nil {
			t.Fatalf("create dual-snapshot entry: %v", err)
		}

		// PublishedOnly list must match authorPub and NOT authorDraft!
		pubMatch, err := st.Entries().List(ctx, store.EntryListQuery{
			SiteID: site.ID, PostTypeID: articlePT.ID, PublishedOnly: true,
			Filters: []store.EntryFilter{{Field: "author", Op: "eq", Values: []string{authorPub.ID}, ValueType: store.IndexValueRef}},
		})
		if err != nil || len(pubMatch.Entries) != 1 || pubMatch.Entries[0].ID != dualEntry.ID {
			t.Fatalf("expected PublishedOnly filter on published ref to match dualEntry, got %+v (err=%v)", pubMatch, err)
		}
		draftLeak, err := st.Entries().List(ctx, store.EntryListQuery{
			SiteID: site.ID, PostTypeID: articlePT.ID, PublishedOnly: true,
			Filters: []store.EntryFilter{{Field: "author", Op: "eq", Values: []string{authorDraft.ID}, ValueType: store.IndexValueRef}},
		})
		if err != nil || len(draftLeak.Entries) != 0 {
			t.Fatalf("expected PublishedOnly filter to ignore draft snapshot ref, got %+v (err=%v)", draftLeak, err)
		}
		// Statuses strictly ["published"] must also filter by published snapshot!
		draftLeakByStatus, err := st.Entries().List(ctx, store.EntryListQuery{
			SiteID: site.ID, PostTypeID: articlePT.ID, Statuses: []string{domain.EntryStatusPublished},
			Filters: []store.EntryFilter{{Field: "author", Op: "eq", Values: []string{authorDraft.ID}, ValueType: store.IndexValueRef}},
		})
		if err != nil || len(draftLeakByStatus.Entries) != 0 {
			t.Fatalf("expected Statuses=[published] filter to ignore draft snapshot ref, got %+v (err=%v)", draftLeakByStatus, err)
		}

		// Strong-ref checks & ListIncomingReferences check BOTH draft and published snapshots!
		if inPub, err := st.Entries().ListIncomingReferences(ctx, site.ID, authorPub.ID); err != nil || len(inPub) != 1 || inPub[0].Snapshot != domain.SnapshotPublished {
			t.Fatalf("expected 1 published incoming ref to authorPub, got %+v (err=%v)", inPub, err)
		}
		if inDraft, err := st.Entries().ListIncomingReferences(ctx, site.ID, authorDraft.ID); err != nil || len(inDraft) != 1 || inDraft[0].Snapshot != domain.SnapshotDraft {
			t.Fatalf("expected 1 draft incoming ref to authorDraft, got %+v (err=%v)", inDraft, err)
		}
		if err := st.Entries().DeletePermanentAtomic(ctx, site.ID, authorPub.ID, 1, true, nil); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected DeletePermanentAtomic to reject authorPub with strong published ref, got %v", err)
		}
		if err := st.Entries().DeletePermanentAtomic(ctx, site.ID, authorDraft.ID, 1, true, nil); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected DeletePermanentAtomic to reject authorDraft with strong draft ref, got %v", err)
		}
		// Wrong expectedVersion returns ErrConflict.
		if err := st.Entries().DeletePermanentAtomic(ctx, site.ID, dualEntry.ID, 99, false, nil); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected DeletePermanentAtomic with wrong version to return ErrConflict, got %v", err)
		}
		// Atomic delete + outbox emission succeeds.
		purgeOutbox := &domain.OutboxEvent{
			ID: domain.NewID(), SiteID: site.ID, EventType: domain.EventEntryPurged,
			ResourceType: "entry", ResourceID: dualEntry.ID, Payload: json.RawMessage(`{"purged":true}`),
			SurrogateKeys: []string{"entry:" + dualEntry.ID}, Status: domain.OutboxStatusPending,
			NextAttemptAt: now.Add(-time.Second), CreatedAt: now,
		}
		if err := st.Entries().DeletePermanentAtomic(ctx, site.ID, dualEntry.ID, 1, false, purgeOutbox); err != nil {
			t.Fatalf("expected DeletePermanentAtomic to succeed, got %v", err)
		}
		if _, err := st.Entries().GetByID(ctx, site.ID, dualEntry.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected dualEntry deleted, got err=%v", err)
		}
		if err := st.Outbox().MarkProcessed(ctx, purgeOutbox.ID, now); err != nil {
			t.Fatalf("expected purge outbox event to exist atomically, got %v", err)
		}

		// GetPublishedBySlug: draft in earlier locale must NEVER shadow published entry in another locale!
		frDraft := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: articlePT.ID, PostTypeSlug: articlePT.Slug,
			Locale: "fr", Status: domain.EntryStatusDraft, Slug: "shared-slug", Version: 1, ETag: "etag-frd",
			SchemaVersionAtWrite: 1, DraftData: map[string]any{"title": "FR Draft"},
			CreatedAt: now.Add(-10 * time.Second), UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		enPub := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: articlePT.ID, PostTypeSlug: articlePT.Slug,
			Locale: "en", Status: domain.EntryStatusPublished, Slug: "shared-slug", PublicURL: "https://example.com/articles/shared-slug",
			Version: 1, ETag: "etag-enp", SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"title": "EN Pub"}, PublishedData: map[string]any{"title": "EN Pub"},
			PublishedAt: &now, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: frDraft}); err != nil {
			t.Fatalf("create fr draft: %v", err)
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: enPub}); err != nil {
			t.Fatalf("create en pub: %v", err)
		}
		gotPubSlug, err := st.Entries().GetPublishedBySlug(ctx, site.ID, articlePT.ID, "shared-slug", "")
		if err != nil || gotPubSlug.ID != enPub.ID {
			t.Fatalf("expected GetPublishedBySlug to return enPub without shadowing by frDraft, got %+v (err=%v)", gotPubSlug, err)
		}
		if _, err := st.Entries().GetPublishedBySlug(ctx, site.ID, articlePT.ID, "shared-slug", "fr"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for draft-only locale 'fr', got %v", err)
		}

		// --- 7. Redirect Chain Collapse & Loop Prevention ---
		redEntry := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: articlePT.ID, PostTypeSlug: articlePT.Slug,
			Locale: "en", Status: domain.EntryStatusPublished, Slug: "path-a", PublicURL: "https://example.com/articles/path-a",
			Version: 1, ETag: "etag-ra1", SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"title": "A"}, PublishedData: map[string]any{"title": "A"},
			PublishedAt: &now, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: redEntry}); err != nil {
			t.Fatalf("create redEntry: %v", err)
		}
		// Move /articles/path-a -> /articles/path-b
		redEntry.Slug = "path-b"
		redEntry.PublicURL = "https://example.com/articles/path-b"
		redEntry.Version = 2
		redEntry.ETag = "etag-ra2"
		if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry: redEntry, ExpectedVersion: 1,
			Redirect: &domain.Redirect{
				ID: domain.NewID(), SiteID: site.ID, FromPath: "/articles/path-a", ToPath: "/articles/path-b",
				EntryID: redEntry.ID, StatusCode: 301, CreatedAt: now.Add(time.Second),
			},
		}); err != nil {
			t.Fatalf("rename a->b: %v", err)
		}
		// Move /articles/path-b -> /articles/path-c (chain a->b must collapse to a->c!)
		redEntry.Slug = "path-c"
		redEntry.PublicURL = "https://example.com/articles/path-c"
		redEntry.Version = 3
		redEntry.ETag = "etag-ra3"
		if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry: redEntry, ExpectedVersion: 2,
			Redirect: &domain.Redirect{
				ID: domain.NewID(), SiteID: site.ID, FromPath: "/articles/path-b", ToPath: "/articles/path-c",
				EntryID: redEntry.ID, StatusCode: 301, CreatedAt: now.Add(2 * time.Second),
			},
		}); err != nil {
			t.Fatalf("rename b->c: %v", err)
		}
		reds1, err := st.Entries().ListRedirects(ctx, site.ID)
		if err != nil {
			t.Fatalf("list redirects after b->c: %v", err)
		}
		redMap := make(map[string]string, len(reds1))
		for _, r := range reds1 {
			redMap[r.FromPath] = r.ToPath
		}
		if redMap["/articles/path-a"] != "/articles/path-c" || redMap["/articles/path-b"] != "/articles/path-c" {
			t.Fatalf("expected collapsed redirects a->c and b->c, got %+v", redMap)
		}
		// Move back /articles/path-c -> /articles/path-a (must delete a->c so NO a<->c loop and collapse b->a!)
		redEntry.Slug = "path-a"
		redEntry.PublicURL = "https://example.com/articles/path-a"
		redEntry.Version = 4
		redEntry.ETag = "etag-ra4"
		if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry: redEntry, ExpectedVersion: 3,
			Redirect: &domain.Redirect{
				ID: domain.NewID(), SiteID: site.ID, FromPath: "/articles/path-c", ToPath: "/articles/path-a",
				EntryID: redEntry.ID, StatusCode: 301, CreatedAt: now.Add(3 * time.Second),
			},
		}); err != nil {
			t.Fatalf("rename c->a: %v", err)
		}
		reds2, err := st.Entries().ListRedirects(ctx, site.ID)
		if err != nil {
			t.Fatalf("list redirects after c->a: %v", err)
		}
		redMap2 := make(map[string]string, len(reds2))
		for _, r := range reds2 {
			redMap2[r.FromPath] = r.ToPath
		}
		if _, loopExists := redMap2["/articles/path-a"]; loopExists {
			t.Fatalf("expected stale /articles/path-a redirect deleted to prevent loop, got %+v", redMap2)
		}
		if redMap2["/articles/path-b"] != "/articles/path-a" || redMap2["/articles/path-c"] != "/articles/path-a" {
			t.Fatalf("expected b->a and c->a after revert, got %+v", redMap2)
		}
		// Publishing a brand new entry at /articles/path-b must clear the stale /articles/path-b redirect!
		reclaimB := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: articlePT.ID, PostTypeSlug: articlePT.Slug,
			Locale: "en", Status: domain.EntryStatusPublished, Slug: "path-b", PublicURL: "https://example.com/articles/path-b",
			Version: 1, ETag: "etag-rb", SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"title": "New B"}, PublishedData: map[string]any{"title": "New B"},
			PublishedAt: &now, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: reclaimB}); err != nil {
			t.Fatalf("create entry reclaiming path-b: %v", err)
		}
		reds3, err := st.Entries().ListRedirects(ctx, site.ID)
		if err != nil {
			t.Fatalf("list redirects after reclaim: %v", err)
		}
		for _, r := range reds3 {
			if r.FromPath == "/articles/path-b" {
				t.Fatalf("expected stale redirect for /articles/path-b cleared on publish, still found %+v", r)
			}
		}

		// --- 8. Media Safety (ListExpiredEphemeral, ListStalePendingUploads, DeleteIfUnreferenced, GetByIDs chunking) ---
		expTime := now.Add(-time.Hour)
		ephRef := &domain.MediaAsset{
			ID: domain.NewID(), SiteID: site.ID, SHA256: "sha-ephref-" + suffix,
			Kind: domain.MediaKindImage, MIMEType: "image/png", Extension: ".png", Filename: "ref.png",
			ByteSize: 100, StorageKey: site.ID + "/ref.png", URL: "/m/ref.png",
			Status: domain.MediaStatusReady, IsEphemeral: true, ExpiresAt: &expTime,
			CreatedBy: actor, CreatedAt: now.Add(-2 * time.Hour), UpdatedAt: now,
		}
		ephFree := &domain.MediaAsset{
			ID: domain.NewID(), SiteID: site.ID, SHA256: "sha-ephfree-" + suffix,
			Kind: domain.MediaKindImage, MIMEType: "image/png", Extension: ".png", Filename: "free.png",
			ByteSize: 100, StorageKey: site.ID + "/free.png", URL: "/m/free.png",
			Status: domain.MediaStatusReady, IsEphemeral: true, ExpiresAt: &expTime,
			CreatedBy: actor, CreatedAt: now.Add(-2 * time.Hour), UpdatedAt: now,
		}
		stalePending := &domain.MediaAsset{
			ID: domain.NewID(), SiteID: site.ID, Kind: domain.MediaKindImage, MIMEType: "image/png",
			Filename: "stale.png", StorageKey: site.ID + "/stale.png", Status: domain.MediaStatusPendingUpload,
			CreatedBy: actor, CreatedAt: now.Add(-3 * time.Hour), UpdatedAt: now.Add(-3 * time.Hour),
		}
		freshPending := &domain.MediaAsset{
			ID: domain.NewID(), SiteID: site.ID, Kind: domain.MediaKindImage, MIMEType: "image/png",
			Filename: "fresh.png", StorageKey: site.ID + "/fresh.png", Status: domain.MediaStatusPendingUpload,
			CreatedBy: actor, CreatedAt: now, UpdatedAt: now,
		}
		for _, a := range []*domain.MediaAsset{ephRef, ephFree, stalePending, freshPending} {
			if err := st.Media().Create(ctx, a); err != nil {
				t.Fatalf("create media %s: %v", a.Filename, err)
			}
		}
		// Attach ephRef to reclaimB via published snapshot media ref.
		reclaimB.Version = 2
		reclaimB.ETag = "etag-rb2"
		if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry: reclaimB, ExpectedVersion: 1,
			MediaRefs: []domain.EntryMediaRefRow{
				{SiteID: site.ID, EntryID: reclaimB.ID, FieldKey: "hero", MediaAssetID: ephRef.ID, Kind: domain.MediaKindImage, Snapshot: domain.SnapshotPublished},
			},
		}); err != nil {
			t.Fatalf("attach media ref: %v", err)
		}
		expiredAssets, err := st.Media().ListExpiredEphemeral(ctx, now, 100)
		if err != nil {
			t.Fatalf("list expired ephemeral: %v", err)
		}
		var foundRef, foundFree bool
		for _, a := range expiredAssets {
			if a.ID == ephRef.ID {
				foundRef = true
			}
			if a.ID == ephFree.ID {
				foundFree = true
			}
		}
		if foundRef || !foundFree {
			t.Fatalf("expected ListExpiredEphemeral to exclude ephRef and include ephFree (foundRef=%v foundFree=%v)", foundRef, foundFree)
		}
		if err := st.Media().DeleteIfUnreferenced(ctx, site.ID, ephRef.ID); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict deleting referenced media, got %v", err)
		}
		if err := st.Media().DeleteIfUnreferenced(ctx, site.ID, ephFree.ID); err != nil {
			t.Fatalf("expected DeleteIfUnreferenced to delete unreferenced media, got %v", err)
		}
		staleList, err := st.Media().ListStalePendingUploads(ctx, now.Add(-time.Hour), 100)
		if err != nil {
			t.Fatalf("list stale pending uploads: %v", err)
		}
		var foundStale, foundFresh bool
		for _, a := range staleList {
			if a.ID == stalePending.ID {
				foundStale = true
			}
			if a.ID == freshPending.ID {
				foundFresh = true
			}
		}
		if !foundStale || foundFresh {
			t.Fatalf("expected ListStalePendingUploads to include stalePending and exclude freshPending (foundStale=%v foundFresh=%v)", foundStale, foundFresh)
		}
		// Clean up pending assets for repeatable runs.
		_ = st.Media().Delete(ctx, site.ID, stalePending.ID)
		_ = st.Media().Delete(ctx, site.ID, freshPending.ID)

		// Chunking >500 IDs on GetByIDs (ensures SQLite bind limit is never exceeded).
		manyIDs := make([]string, 600)
		for i := range manyIDs {
			manyIDs[i] = fmt.Sprintf("missing-%d-%s", i, suffix)
		}
		manyIDs[0] = authorPub.ID
		manyIDs[599] = authorDraft.ID
		gotManyEntries, err := st.Entries().GetByIDs(ctx, site.ID, manyIDs)
		if err != nil || len(gotManyEntries) != 2 {
			t.Fatalf("expected 2 entries from 600-ID chunked GetByIDs, got %d (err=%v)", len(gotManyEntries), err)
		}
		manyMediaIDs := make([]string, 600)
		for i := range manyMediaIDs {
			manyMediaIDs[i] = fmt.Sprintf("missing-m-%d-%s", i, suffix)
		}
		manyMediaIDs[550] = ephRef.ID
		gotManyMedia, err := st.Media().GetByIDs(ctx, site.ID, manyMediaIDs)
		if err != nil || len(gotManyMedia) != 1 {
			t.Fatalf("expected 1 media from 600-ID chunked GetByIDs, got %d (err=%v)", len(gotManyMedia), err)
		}

		// --- 9. OperationStore Expired Takeover, CompleteWithTTL & Delete ---
		opKey := "idem-" + suffix
		expiredOp := &domain.Operation{
			ID: domain.NewID(), SiteID: site.ID, IdempotencyKey: opKey,
			ActorID: "actor-1", ActorScope: "key:k1", Method: "POST", Path: "/entries",
			RequestHash: "h-old", Status: domain.OperationStatusInProgress,
			CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Minute),
		}
		if _, claimed, err := st.Operations().Claim(ctx, expiredOp); err != nil || !claimed {
			t.Fatalf("initial claim expired op: claimed=%v err=%v", claimed, err)
		}
		takeoverOp := &domain.Operation{
			ID: domain.NewID(), SiteID: site.ID, IdempotencyKey: opKey,
			ActorID: "actor-2", ActorScope: "key:k2", Method: "POST", Path: "/entries",
			RequestHash: "h-new", Status: domain.OperationStatusInProgress,
			CreatedAt: now, ExpiresAt: now.Add(time.Minute),
		}
		gotTakeover, claimed, err := st.Operations().Claim(ctx, takeoverOp)
		if err != nil || !claimed || gotTakeover.ID != takeoverOp.ID || gotTakeover.ActorScope != "key:k2" {
			t.Fatalf("expected expired operation takeover to succeed: got=%+v claimed=%v err=%v", gotTakeover, claimed, err)
		}
		extendedExp := now.Add(24 * time.Hour)
		if err := st.Operations().CompleteWithTTL(ctx, site.ID, opKey, domain.OperationStatusCompleted, 201, json.RawMessage(`{"id":"1"}`), extendedExp); err != nil {
			t.Fatalf("CompleteWithTTL: %v", err)
		}
		loadedOp, err := st.Operations().GetByKey(ctx, site.ID, opKey)
		if err != nil || loadedOp.ActorScope != "key:k2" || loadedOp.ResponseStatus != 201 || !loadedOp.ExpiresAt.Equal(extendedExp) {
			t.Fatalf("unexpected operation after CompleteWithTTL: %+v (err=%v)", loadedOp, err)
		}
		if err := st.Operations().Delete(ctx, site.ID, opKey); err != nil {
			t.Fatalf("delete operation: %v", err)
		}
		if _, err := st.Operations().GetByKey(ctx, site.ID, opKey); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound after OperationStore.Delete, got %v", err)
		}
		// Re-claiming after Delete succeeds immediately.
		if _, claimed, err := st.Operations().Claim(ctx, takeoverOp); err != nil || !claimed {
			t.Fatalf("expected claim after Delete to succeed: claimed=%v err=%v", claimed, err)
		}
		// Clean up operation so repeated -count=2 runs on shared Postgres stay clean.
		_ = st.Operations().Delete(ctx, site.ID, opKey)

		// --- 10. WebhookStore.CreateDelivery Duplicate (webhook_id, outbox_event_id) Idempotency ---
		wh := &domain.Webhook{
			ID: domain.NewID(), SiteID: site.ID, Name: "Idem Hook", URL: "https://hooks.example.com/idem",
			SecretEncrypted: "enc", Events: []string{"*"}, Enabled: true, CreatedBy: owner1.ID,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Webhooks().Create(ctx, wh); err != nil {
			t.Fatalf("create webhook: %v", err)
		}
		outboxID := domain.NewID()
		del1 := &domain.WebhookDelivery{
			ID: domain.NewID(), WebhookID: wh.ID, OutboxEventID: outboxID,
			EventType: domain.EventEntryPublished, RequestURL: wh.URL, Payload: json.RawMessage(`{"v":1}`),
			Status: domain.WebhookDeliveryStatusPending, MaxAttempts: 5,
			NextAttemptAt: now.Add(time.Hour), CreatedAt: now,
		}
		del2 := &domain.WebhookDelivery{
			ID: domain.NewID(), WebhookID: wh.ID, OutboxEventID: outboxID,
			EventType: domain.EventEntryPublished, RequestURL: wh.URL, Payload: json.RawMessage(`{"v":2}`),
			Status: domain.WebhookDeliveryStatusPending, MaxAttempts: 5,
			NextAttemptAt: now.Add(time.Hour), CreatedAt: now.Add(time.Second),
		}
		if err := st.Webhooks().CreateDelivery(ctx, del1); err != nil {
			t.Fatalf("first CreateDelivery: %v", err)
		}
		if err := st.Webhooks().CreateDelivery(ctx, del2); err != nil {
			t.Fatalf("duplicate CreateDelivery must be idempotent, got %v", err)
		}
		dels, err := st.Webhooks().ListDeliveries(ctx, store.WebhookDeliveryListQuery{WebhookID: wh.ID, Limit: 10})
		if err != nil || len(dels.Deliveries) != 1 || dels.Deliveries[0].ID != del1.ID {
			t.Fatalf("expected strictly 1 delivery after duplicate CreateDelivery, got %+v (err=%v)", dels, err)
		}
		_ = st.Webhooks().Delete(ctx, site.ID, wh.ID)

		// --- 11. Cursor Validation (ErrInvalidCursor on Malformed Timestamps/Numbers/Booleans) ---
		encodeRaw := func(s string) string {
			return base64.RawURLEncoding.EncodeToString([]byte(s))
		}
		if _, err := store.DecodeEntryCursor("!!!not-base64!!!"); !errors.Is(err, store.ErrInvalidCursor) {
			t.Fatalf("expected ErrInvalidCursor on bad base64 entry cursor, got %v", err)
		}
		if _, err := store.DecodeEntryCursor(encodeRaw(`{"f":"createdAt","ts":"not-a-time","id":"e1"}`)); !errors.Is(err, store.ErrInvalidCursor) {
			t.Fatalf("expected ErrInvalidCursor on malformed entry timestamp, got %v", err)
		}
		if _, err := store.DecodeEntryCursor(encodeRaw(`{"f":"createdAt","id":"e1"}`)); !errors.Is(err, store.ErrInvalidCursor) {
			t.Fatalf("expected ErrInvalidCursor on missing createdAt timestamp, got %v", err)
		}
		if _, err := store.DecodeEntryCursor(encodeRaw(`{"f":"score","v":"not-a-num","id":"e1"}`)); !errors.Is(err, store.ErrInvalidCursor) {
			t.Fatalf("expected ErrInvalidCursor on malformed entry number, got %v", err)
		}
		if _, err := store.DecodeEntryCursor(encodeRaw(`{"f":"featured","b":"not-a-bool","id":"e1"}`)); !errors.Is(err, store.ErrInvalidCursor) {
			t.Fatalf("expected ErrInvalidCursor on malformed entry bool, got %v", err)
		}
		if normEC, err := store.DecodeEntryCursor(encodeRaw(`{"f":"createdAt","ts":"2026-01-02T03:04:05Z","id":"e1"}`)); err != nil || normEC.SortTime != "2026-01-02T03:04:05.000000000Z" {
			t.Fatalf("expected normalized fixed-width timestamp on EntryCursor, got %+v (err=%v)", normEC, err)
		}
		if _, err := store.DecodeMediaCursor(encodeRaw(`{"ts":"bad-ts","id":"m1"}`)); !errors.Is(err, store.ErrInvalidCursor) {
			t.Fatalf("expected ErrInvalidCursor on malformed media cursor timestamp, got %v", err)
		}
		if _, err := store.DecodeAuditCursor(encodeRaw(`{"ts":"bad-ts","id":"a1"}`)); !errors.Is(err, store.ErrInvalidCursor) {
			t.Fatalf("expected ErrInvalidCursor on malformed audit cursor timestamp, got %v", err)
		}
		if _, err := store.DecodeWebhookDeliveryCursor(encodeRaw(`{"ts":"bad-ts","id":"d1"}`)); !errors.Is(err, store.ErrInvalidCursor) {
			t.Fatalf("expected ErrInvalidCursor on malformed webhook delivery cursor timestamp, got %v", err)
		}
		if _, err := store.DecodeReferenceCursor(encodeRaw(`{"l":"abc"}`)); !errors.Is(err, store.ErrInvalidCursor) {
			t.Fatalf("expected ErrInvalidCursor on reference cursor missing id, got %v", err)
		}
		// Non-9-digit RFC3339 cursor timestamps must work cleanly on SQLite & Postgres List queries.
		shortTS := "2026-01-02T03:04:05Z"
		if normMC, err := store.DecodeMediaCursor(encodeRaw(`{"ts":"` + shortTS + `","id":"m1"}`)); err != nil || normMC.CreatedAt != "2026-01-02T03:04:05.000000000Z" {
			t.Fatalf("expected normalized MediaCursor timestamp, got %+v (err=%v)", normMC, err)
		}
		if _, err := st.Media().List(ctx, store.MediaListQuery{SiteID: site.ID, Cursor: &store.MediaCursor{CreatedAt: shortTS, ID: "z"}}); err != nil {
			t.Fatalf("expected MediaStore.List to normalize non-9-digit cursor timestamp, got %v", err)
		}
		if _, err := st.AuditLogs().List(ctx, store.AuditLogListQuery{OrganizationID: org.ID, Cursor: &store.AuditCursor{CreatedAt: shortTS, ID: "z"}}); err != nil {
			t.Fatalf("expected AuditLogStore.List to normalize non-9-digit cursor timestamp, got %v", err)
		}
		if _, err := st.Webhooks().ListDeliveries(ctx, store.WebhookDeliveryListQuery{WebhookID: wh.ID, Cursor: &store.WebhookDeliveryCursor{CreatedAt: shortTS, ID: "z"}}); err != nil {
			t.Fatalf("expected WebhookStore.ListDeliveries to normalize non-9-digit cursor timestamp, got %v", err)
		}
	})

	t.Run("StoreStateMachineInvariants", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate failed: %v", err)
		}

		suffix := uuid.NewString()[:8]
		now := time.Now().UTC().Truncate(time.Microsecond)
		actor := domain.Actor{Kind: domain.ActorKindUser, ID: "usr-r2-" + suffix, Name: "State Tester"}

		org := &domain.Organization{
			ID: domain.NewID(), Slug: "org-r2-" + suffix, Name: "State Org",
			MFAPolicy: "optional", CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		site := &domain.Site{
			ID: domain.NewID(), OrganizationID: org.ID, Slug: "site-r2-" + suffix, Name: "State Site",
			BaseURL: "https://r2.example.com", Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en", "fr"},
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}
		pt := &schema.PostType{
			ID: domain.NewID(), SiteID: site.ID, Slug: "products-" + suffix,
			SingularName: "Product", PluralName: "Products",
			Kind: schema.PostTypeKindCollection, Capabilities: schema.DefaultCapabilities(),
			Fields: []schema.FieldDefinition{
				{FieldID: domain.NewID(), Key: "sku", Label: "SKU", Type: schema.FieldTypeString, Unique: true},
				{FieldID: domain.NewID(), Key: "featured", Label: "Featured", Type: schema.FieldTypeBoolean, Filterable: true},
			},
			SchemaVersion: 1, SchemaFingerprint: "sha256:r2pt-" + suffix,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.PostTypes().Create(ctx, pt); err != nil {
			t.Fatalf("create post type: %v", err)
		}

		// --- 1. entry_unique_values atomic conflict, self-dedupe, and clear ---
		e1 := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusPublished, Slug: "prod-1-" + suffix,
			PublicURL: "/products/prod-1-" + suffix, Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"sku": "SKU-1"}, PublishedData: map[string]any{"sku": "SKU-1"},
			DisplayLabel: "Prod 1", LabelKey: "prod 1", SearchKey: "prod 1",
			PublishedAt: &now, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		// Duplicate rows for same entry (e.g., identical draft & published values) must deduplicate cleanly.
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
			Entry: e1,
			UniqueValues: []domain.EntryUniqueValueRow{
				{SiteID: site.ID, PostTypeID: pt.ID, Locale: "en", FieldKey: "sku", ValueKey: "sku-1", EntryID: e1.ID},
				{SiteID: site.ID, PostTypeID: pt.ID, Locale: "en", FieldKey: "sku", ValueKey: "sku-1", EntryID: e1.ID},
			},
		}); err != nil {
			t.Fatalf("create e1 with deduplicated unique values: %v", err)
		}

		e2Conflict := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusDraft, Slug: "prod-2-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"sku": "SKU-1"}, DisplayLabel: "Prod 2", LabelKey: "prod 2", SearchKey: "prod 2",
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
			Entry: e2Conflict,
			UniqueValues: []domain.EntryUniqueValueRow{
				{SiteID: site.ID, PostTypeID: pt.ID, Locale: "en", FieldKey: "sku", ValueKey: "sku-1", EntryID: e2Conflict.ID},
			},
		})
		if !errors.Is(err, store.ErrUniqueFieldConflict) || !errors.Is(err, store.ErrUniqueViolation) {
			t.Fatalf("expected ErrUniqueFieldConflict (wrapping ErrUniqueViolation) on CreateAtomic, got %v", err)
		}

		// Same value in a different locale must succeed.
		eFR := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "fr", Status: domain.EntryStatusDraft, Slug: "prod-fr-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"sku": "SKU-1"}, DisplayLabel: "Prod FR", LabelKey: "prod fr", SearchKey: "prod fr",
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
			Entry: eFR,
			UniqueValues: []domain.EntryUniqueValueRow{
				{SiteID: site.ID, PostTypeID: pt.ID, Locale: "fr", FieldKey: "sku", ValueKey: "sku-1", EntryID: eFR.ID},
			},
		}); err != nil {
			t.Fatalf("expected unique value in different locale to succeed, got %v", err)
		}

		// Create e2 with non-conflicting SKU-2, then try updating it to SKU-1.
		e2 := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusDraft, Slug: "prod-2-ok-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"sku": "SKU-2"}, DisplayLabel: "Prod 2", LabelKey: "prod 2", SearchKey: "prod 2",
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
			Entry: e2,
			UniqueValues: []domain.EntryUniqueValueRow{
				{SiteID: site.ID, PostTypeID: pt.ID, Locale: "en", FieldKey: "sku", ValueKey: "sku-2", EntryID: e2.ID},
			},
		}); err != nil {
			t.Fatalf("create e2 with sku-2: %v", err)
		}
		e2Upd := *e2
		e2Upd.Version = 2
		e2Upd.ETag = `"v2"`
		e2Upd.UpdatedAt = now.Add(time.Second)
		err = st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry:               &e2Upd,
			ExpectedVersion:     1,
			ReplaceUniqueValues: true,
			UniqueValues: []domain.EntryUniqueValueRow{
				{SiteID: site.ID, PostTypeID: pt.ID, Locale: "en", FieldKey: "sku", ValueKey: "sku-1", EntryID: e2.ID},
			},
		})
		if !errors.Is(err, store.ErrUniqueFieldConflict) {
			t.Fatalf("expected ErrUniqueFieldConflict on UpdateAtomic, got %v", err)
		}
		// Clear e1's unique values via ReplaceUniqueValues: true with empty slice.
		e1Clear := *e1
		e1Clear.Version = 2
		e1Clear.ETag = `"v2"`
		e1Clear.Status = domain.EntryStatusTrashed
		e1Clear.UpdatedAt = now.Add(2 * time.Second)
		if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry:               &e1Clear,
			ExpectedVersion:     1,
			ReplaceUniqueValues: true,
			UniqueValues:        nil,
		}); err != nil {
			t.Fatalf("clear e1 unique values: %v", err)
		}
		// Now e2 can take sku-1!
		if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry:               &e2Upd,
			ExpectedVersion:     1,
			ReplaceUniqueValues: true,
			UniqueValues: []domain.EntryUniqueValueRow{
				{SiteID: site.ID, PostTypeID: pt.ID, Locale: "en", FieldKey: "sku", ValueKey: "sku-1", EntryID: e2.ID},
			},
		}); err != nil {
			t.Fatalf("expected e2 to claim sku-1 after e1 cleared unique values, got %v", err)
		}

		// --- 2. Media GetByIDs, UpdateIfStatus CAS & DeletePendingIfUnreferenced ---
		mPending := &domain.MediaAsset{
			ID: domain.NewID(), SiteID: site.ID, Kind: domain.MediaKindImage,
			MIMEType: "image/png", Extension: "png", Filename: "cas.png",
			StorageKey: site.ID + "/_staging/cas-" + suffix + ".png", URL: "/m/cas.png",
			Status: domain.MediaStatusPendingUpload, CreatedBy: actor, CreatedAt: now, UpdatedAt: now,
		}
		mExistingReady := &domain.MediaAsset{
			ID: domain.NewID(), SiteID: site.ID, SHA256: "sha-dup-" + suffix, Kind: domain.MediaKindImage,
			MIMEType: "image/png", Extension: "png", Filename: "ready.png",
			StorageKey: site.ID + "/ready-" + suffix + ".png", URL: "/m/ready.png",
			Status: domain.MediaStatusReady, CreatedBy: actor, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Media().Create(ctx, mPending); err != nil {
			t.Fatalf("create pending media: %v", err)
		}
		if err := st.Media().Create(ctx, mExistingReady); err != nil {
			t.Fatalf("create ready media: %v", err)
		}
		emptyMedia, err := st.Media().GetByIDs(ctx, site.ID, nil)
		if err != nil || len(emptyMedia) != 0 {
			t.Fatalf("expected empty GetByIDs result, got %d (err=%v)", len(emptyMedia), err)
		}
		foundMedia, err := st.Media().GetByIDs(ctx, site.ID, []string{mPending.ID, mExistingReady.ID, "missing-id"})
		if err != nil || len(foundMedia) != 2 {
			t.Fatalf("expected 2 assets from Media.GetByIDs, got %d (err=%v)", len(foundMedia), err)
		}

		// Concurrent CAS pending_upload -> processing: strictly 1 winner.
		type casResult struct {
			ok  bool
			err error
		}
		casCh := make(chan casResult, 2)
		var casWG sync.WaitGroup
		for i := 0; i < 2; i++ {
			casWG.Add(1)
			go func() {
				defer casWG.Done()
				cp := *mPending
				cp.Status = domain.MediaStatusProcessing
				cp.UpdatedAt = now.Add(time.Second)
				ok, err := st.Media().UpdateIfStatus(ctx, &cp, domain.MediaStatusPendingUpload)
				casCh <- casResult{ok: ok, err: err}
			}()
		}
		casWG.Wait()
		close(casCh)
		winners := 0
		for r := range casCh {
			if r.err != nil {
				t.Fatalf("unexpected error in concurrent UpdateIfStatus: %v", r.err)
			}
			if r.ok {
				winners++
			}
		}
		if winners != 1 {
			t.Fatalf("expected strictly 1 CAS winner for pending_upload->processing, got %d", winners)
		}

		// DeletePendingIfUnreferenced must NOT delete a processing asset.
		if deleted, err := st.Media().DeletePendingIfUnreferenced(ctx, site.ID, mPending.ID); err != nil || deleted {
			t.Fatalf("expected processing asset not deleted by DeletePendingIfUnreferenced, got deleted=%v err=%v", deleted, err)
		}

		// Transition processing -> ready with duplicate SHA256 must return ErrUniqueViolation.
		dupReady := *mPending
		dupReady.SHA256 = mExistingReady.SHA256
		dupReady.Status = domain.MediaStatusReady
		dupReady.UpdatedAt = now.Add(2 * time.Second)
		if ok, err := st.Media().UpdateIfStatus(ctx, &dupReady, domain.MediaStatusProcessing); ok || !errors.Is(err, store.ErrUniqueViolation) {
			t.Fatalf("expected ErrUniqueViolation on UpdateIfStatus SHA256 collision, got ok=%v err=%v", ok, err)
		}

		// Transition processing -> ready with unique SHA256 succeeds.
		okReady := *mPending
		okReady.SHA256 = "sha-ok-" + suffix
		okReady.Status = domain.MediaStatusReady
		okReady.UpdatedAt = now.Add(3 * time.Second)
		if ok, err := st.Media().UpdateIfStatus(ctx, &okReady, domain.MediaStatusProcessing); err != nil || !ok {
			t.Fatalf("expected processing->ready CAS to succeed, got ok=%v err=%v", ok, err)
		}
		// DeletePendingIfUnreferenced must NOT delete a ready asset.
		if deleted, err := st.Media().DeletePendingIfUnreferenced(ctx, site.ID, mPending.ID); err != nil || deleted {
			t.Fatalf("expected ready asset not deleted by DeletePendingIfUnreferenced, got deleted=%v err=%v", deleted, err)
		}

		// Referenced pending_upload asset must NOT be deleted.
		mPendingRef := &domain.MediaAsset{
			ID: domain.NewID(), SiteID: site.ID, Kind: domain.MediaKindImage,
			MIMEType: "image/png", Extension: "png", Filename: "pending-ref.png",
			StorageKey: site.ID + "/_staging/pref-" + suffix + ".png", URL: "/m/pref.png",
			Status: domain.MediaStatusPendingUpload, CreatedBy: actor, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Media().Create(ctx, mPendingRef); err != nil {
			t.Fatalf("create mPendingRef: %v", err)
		}
		e2WithRef := e2Upd
		e2WithRef.Version = 3
		e2WithRef.ETag = `"v3"`
		e2WithRef.UpdatedAt = now.Add(3 * time.Second)
		if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry:           &e2WithRef,
			ExpectedVersion: 2,
			MediaRefs: []domain.EntryMediaRefRow{
				{SiteID: site.ID, EntryID: e2.ID, FieldKey: "cover", MediaAssetID: mPendingRef.ID, Kind: domain.MediaKindImage, Snapshot: domain.SnapshotDraft},
			},
		}); err != nil {
			t.Fatalf("attach media ref to e2: %v", err)
		}
		if deleted, err := st.Media().DeletePendingIfUnreferenced(ctx, site.ID, mPendingRef.ID); err != nil || deleted {
			t.Fatalf("expected referenced pending asset not deleted, got deleted=%v err=%v", deleted, err)
		}

		// Unreferenced pending_upload asset IS deleted atomically.
		mPendingFree := &domain.MediaAsset{
			ID: domain.NewID(), SiteID: site.ID, Kind: domain.MediaKindImage,
			MIMEType: "image/png", Extension: "png", Filename: "pending-free.png",
			StorageKey: site.ID + "/_staging/pfree-" + suffix + ".png", URL: "/m/pfree.png",
			Status: domain.MediaStatusPendingUpload, CreatedBy: actor, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Media().Create(ctx, mPendingFree); err != nil {
			t.Fatalf("create mPendingFree: %v", err)
		}
		if deleted, err := st.Media().DeletePendingIfUnreferenced(ctx, site.ID, mPendingFree.ID); err != nil || !deleted {
			t.Fatalf("expected unreferenced pending asset deleted, got deleted=%v err=%v", deleted, err)
		}
		if deleted, err := st.Media().DeletePendingIfUnreferenced(ctx, site.ID, mPendingFree.ID); err != nil || deleted {
			t.Fatalf("expected missing asset delete to return (false, nil), got deleted=%v err=%v", deleted, err)
		}

		// --- 3. ConsumeRecoveryCodeAtomic frozen-clock / same-microsecond replay protection ---
		u1 := &domain.User{
			ID: domain.NewID(), OrganizationID: org.ID, Email: "owner-r2-" + suffix + "@example.com",
			PasswordHash: "h", DisplayName: "Primary Owner", Role: "owner", Status: domain.UserStatusActive,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Users().Create(ctx, u1); err != nil {
			t.Fatalf("create u1: %v", err)
		}
		if err := st.Users().UpsertMFA(ctx, &domain.UserMFA{
			UserID: u1.ID, TOTPSecretEncrypted: "sec", TOTPEnabled: true,
			RecoveryCodeHashes: []string{"rc-1", "rc-2", "rc-3"}, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("upsert mfa: %v", err)
		}
		mfaBefore, err := st.Users().GetMFA(ctx, u1.ID)
		if err != nil {
			t.Fatalf("get mfa: %v", err)
		}
		// Frozen clock: updatedAt == expectedUpdatedAt.
		if err := st.Users().ConsumeRecoveryCodeAtomic(ctx, u1.ID, mfaBefore.UpdatedAt, []string{"rc-2", "rc-3"}, mfaBefore.UpdatedAt); err != nil {
			t.Fatalf("first consume with frozen clock must succeed, got %v", err)
		}
		mfaAfter1, err := st.Users().GetMFA(ctx, u1.ID)
		if err != nil {
			t.Fatalf("get mfa after consume: %v", err)
		}
		if !mfaAfter1.UpdatedAt.After(mfaBefore.UpdatedAt) {
			t.Fatalf("expected monotonic updated_at advance on frozen clock: before=%v after=%v", mfaBefore.UpdatedAt, mfaAfter1.UpdatedAt)
		}
		// Replaying with exact same frozen clock arguments MUST fail with ErrConflict.
		if err := st.Users().ConsumeRecoveryCodeAtomic(ctx, u1.ID, mfaBefore.UpdatedAt, []string{"rc-2", "rc-3"}, mfaBefore.UpdatedAt); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict replaying recovery code on frozen clock, got %v", err)
		}
		// Passing current updated_at with non-strict subset (same list) MUST fail with ErrConflict.
		if err := st.Users().ConsumeRecoveryCodeAtomic(ctx, u1.ID, mfaAfter1.UpdatedAt, []string{"rc-2", "rc-3"}, mfaAfter1.UpdatedAt); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict when remainingHashes does not strictly shrink, got %v", err)
		}
		// Passing unknown hash MUST fail with ErrConflict.
		if err := st.Users().ConsumeRecoveryCodeAtomic(ctx, u1.ID, mfaAfter1.UpdatedAt, []string{"rc-unknown"}, mfaAfter1.UpdatedAt); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict when remainingHashes contains unknown hash, got %v", err)
		}
		// Concurrent frozen-clock race on remaining ["rc-2", "rc-3"]: strictly 1 winner.
		rcRes := make(chan error, 2)
		var rcWG sync.WaitGroup
		for _, rem := range [][]string{{"rc-3"}, {"rc-2"}} {
			rem := rem
			rcWG.Add(1)
			go func() {
				defer rcWG.Done()
				rcRes <- st.Users().ConsumeRecoveryCodeAtomic(ctx, u1.ID, mfaAfter1.UpdatedAt, rem, mfaAfter1.UpdatedAt)
			}()
		}
		rcWG.Wait()
		close(rcRes)
		rcOK, rcConflicts := 0, 0
		for rerr := range rcRes {
			switch {
			case rerr == nil:
				rcOK++
			case errors.Is(rerr, store.ErrConflict):
				rcConflicts++
			default:
				t.Fatalf("unexpected error in concurrent recovery code consume: %v", rerr)
			}
		}
		if rcOK != 1 || rcConflicts != 1 {
			t.Fatalf("expected 1 success and 1 conflict in concurrent frozen-clock consume, got ok=%d conflict=%d", rcOK, rcConflicts)
		}

		// --- 4. UpdateRoleAtomic unconditional last-owner invariant (even when ensureAtLeastOneOwner == false) ---
		demoteFalse := *u1
		demoteFalse.Role = "admin"
		demoteFalse.UpdatedAt = now.Add(time.Second)
		if err := st.Users().UpdateRoleAtomic(ctx, &demoteFalse, false); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict demoting sole owner even with ensureAtLeastOneOwner=false, got %v", err)
		}
		disableFalse := *u1
		disableFalse.Status = domain.UserStatusDisabled
		disableFalse.UpdatedAt = now.Add(2 * time.Second)
		if err := st.Users().UpdateRoleAtomic(ctx, &disableFalse, false); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict disabling sole owner even with ensureAtLeastOneOwner=false, got %v", err)
		}
		// Add a second active owner -> demoting u1 with false succeeds, then demoting u2 with false fails!
		u2 := &domain.User{
			ID: domain.NewID(), OrganizationID: org.ID, Email: "owner2-r2-" + suffix + "@example.com",
			PasswordHash: "h", DisplayName: "Secondary Owner", Role: "owner", Status: domain.UserStatusActive,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Users().Create(ctx, u2); err != nil {
			t.Fatalf("create u2: %v", err)
		}
		if err := st.Users().UpdateRoleAtomic(ctx, &demoteFalse, false); err != nil {
			t.Fatalf("expected demoting u1 with second active owner present to succeed, got %v", err)
		}
		demoteU2 := *u2
		demoteU2.Role = "editor"
		demoteU2.UpdatedAt = now.Add(3 * time.Second)
		if err := st.Users().UpdateRoleAtomic(ctx, &demoteU2, false); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict demoting remaining sole owner u2 with ensureAtLeastOneOwner=false, got %v", err)
		}

		// --- 5. ListDueScheduledAfter & ListDueUnpublishAfter keyset pagination with ties ---
		dueBase := now.Add(-10 * time.Minute)
		dueNext := dueBase.Add(time.Second)
		schedIDs := []string{
			"r2-sched-" + suffix + "-a",
			"r2-sched-" + suffix + "-b",
			"r2-sched-" + suffix + "-c",
			"r2-sched-" + suffix + "-d",
		}
		schedTimes := []time.Time{dueBase, dueBase, dueNext, dueNext}
		for i, id := range schedIDs {
			ts := schedTimes[i]
			se := &domain.Entry{
				ID: id, SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
				Locale: "en", Status: domain.EntryStatusScheduled, Slug: "sched-" + id,
				Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
				DraftData: map[string]any{}, DisplayLabel: id, LabelKey: id, SearchKey: id,
				ScheduledAt: &ts, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
			}
			if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: se}); err != nil {
				t.Fatalf("create scheduled entry %s: %v", id, err)
			}
			defer func(eid string) { _ = st.Entries().DeletePermanent(ctx, site.ID, eid) }(id)
		}
		var seenSched []string
		var afterSchedTS *time.Time
		afterSchedID := ""
		for page := 0; page < 10; page++ {
			batch, err := st.Entries().ListDueScheduledAfter(ctx, now, afterSchedTS, afterSchedID, 2)
			if err != nil {
				t.Fatalf("ListDueScheduledAfter page %d: %v", page, err)
			}
			if len(batch) == 0 {
				break
			}
			for _, item := range batch {
				if item.SiteID == site.ID {
					seenSched = append(seenSched, item.ID)
				}
			}
			last := batch[len(batch)-1]
			afterSchedTS = last.ScheduledAt
			afterSchedID = last.ID
		}
		if len(seenSched) != 4 || seenSched[0] != schedIDs[0] || seenSched[1] != schedIDs[1] || seenSched[2] != schedIDs[2] || seenSched[3] != schedIDs[3] {
			t.Fatalf("expected exact keyset order %v for ListDueScheduledAfter, got %v", schedIDs, seenSched)
		}

		unpubIDs := []string{
			"r2-unpub-" + suffix + "-a",
			"r2-unpub-" + suffix + "-b",
			"r2-unpub-" + suffix + "-c",
			"r2-unpub-" + suffix + "-d",
		}
		unpubTimes := []time.Time{dueBase, dueBase, dueNext, dueNext}
		for i, id := range unpubIDs {
			ts := unpubTimes[i]
			ue := &domain.Entry{
				ID: id, SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
				Locale: "en", Status: domain.EntryStatusPublished, Slug: "unpub-" + id,
				PublicURL: "/products/unpub-" + id, Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
				DraftData: map[string]any{}, PublishedData: map[string]any{},
				DisplayLabel: id, LabelKey: id, SearchKey: id,
				PublishedAt: &dueBase, UnpublishAt: &ts, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
			}
			if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: ue}); err != nil {
				t.Fatalf("create unpublish entry %s: %v", id, err)
			}
			defer func(eid string) { _ = st.Entries().DeletePermanent(ctx, site.ID, eid) }(id)
		}
		var seenUnpub []string
		var afterUnpubTS *time.Time
		afterUnpubID := ""
		for page := 0; page < 10; page++ {
			batch, err := st.Entries().ListDueUnpublishAfter(ctx, now, afterUnpubTS, afterUnpubID, 2)
			if err != nil {
				t.Fatalf("ListDueUnpublishAfter page %d: %v", page, err)
			}
			if len(batch) == 0 {
				break
			}
			for _, item := range batch {
				if item.SiteID == site.ID {
					seenUnpub = append(seenUnpub, item.ID)
				}
			}
			last := batch[len(batch)-1]
			afterUnpubTS = last.UnpublishAt
			afterUnpubID = last.ID
		}
		if len(seenUnpub) != 4 || seenUnpub[0] != unpubIDs[0] || seenUnpub[1] != unpubIDs[1] || seenUnpub[2] != unpubIDs[2] || seenUnpub[3] != unpubIDs[3] {
			t.Fatalf("expected exact keyset order %v for ListDueUnpublishAfter, got %v", unpubIDs, seenUnpub)
		}

		// --- 6. OperationStore.GetByAnyActorKey with \x1f actor scope & SQL LIKE metacharacters ---
		rawWildcardKey := "op_100%_test_" + suffix
		scopedOp := &domain.Operation{
			ID: domain.NewID(), SiteID: site.ID,
			IdempotencyKey: "key:agent1\x1f" + rawWildcardKey,
			ActorID:        "agent1", ActorScope: "key:agent1",
			Method: "POST", Path: "/entries", RequestHash: "rh1",
			Status: domain.OperationStatusCompleted, ResponseStatus: 201,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		}
		if _, claimed, err := st.Operations().Claim(ctx, scopedOp); err != nil || !claimed {
			t.Fatalf("claim scoped op: claimed=%v err=%v", claimed, err)
		}
		defer func() { _ = st.Operations().Delete(ctx, site.ID, scopedOp.IdempotencyKey) }()

		foundByAny, err := st.Operations().GetByAnyActorKey(ctx, site.ID, rawWildcardKey)
		if err != nil || foundByAny.ID != scopedOp.ID {
			t.Fatalf("expected GetByAnyActorKey to find scoped op, got %+v (err=%v)", foundByAny, err)
		}
		if _, err := st.Operations().GetByAnyActorKey(ctx, site.ID, "%"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for wildcard %% key, got %v", err)
		}
		if _, err := st.Operations().GetByAnyActorKey(ctx, site.ID, "opX100%_test_"+suffix); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected ErrNotFound when _ does not act as wildcard, got %v", err)
		}

		unscopedKey := "plain_50%_" + suffix
		unscopedOp := &domain.Operation{
			ID: domain.NewID(), SiteID: site.ID, IdempotencyKey: unscopedKey,
			ActorID: "usr1", ActorScope: "", Method: "POST", Path: "/entries", RequestHash: "rh2",
			Status: domain.OperationStatusCompleted, ResponseStatus: 200,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		}
		if _, claimed, err := st.Operations().Claim(ctx, unscopedOp); err != nil || !claimed {
			t.Fatalf("claim unscoped op: claimed=%v err=%v", claimed, err)
		}
		defer func() { _ = st.Operations().Delete(ctx, site.ID, unscopedOp.IdempotencyKey) }()
		foundPlain, err := st.Operations().GetByAnyActorKey(ctx, site.ID, unscopedKey)
		if err != nil || foundPlain.ID != unscopedOp.ID {
			t.Fatalf("expected GetByAnyActorKey to find unscoped op, got %+v (err=%v)", foundPlain, err)
		}

		// --- 7. Boolean filter[field][in] ---
		boolPT := &schema.PostType{
			ID: domain.NewID(), SiteID: site.ID, Slug: "flags-" + suffix,
			SingularName: "Flag", PluralName: "Flags",
			Kind: schema.PostTypeKindCollection, Capabilities: schema.DefaultCapabilities(),
			Fields:        []schema.FieldDefinition{{FieldID: domain.NewID(), Key: "featured", Label: "Featured", Type: schema.FieldTypeBoolean, Filterable: true}},
			SchemaVersion: 1, SchemaFingerprint: "sha256:r2bool-" + suffix,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.PostTypes().Create(ctx, boolPT); err != nil {
			t.Fatalf("create boolPT: %v", err)
		}
		bTrue, bFalse := true, false
		eTrue := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: boolPT.ID, PostTypeSlug: boolPT.Slug,
			Locale: "en", Status: domain.EntryStatusPublished, Slug: "flag-true-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"featured": true}, PublishedData: map[string]any{"featured": true},
			DisplayLabel: "True", LabelKey: "true", SearchKey: "true",
			PublishedAt: &now, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		eFalse := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: boolPT.ID, PostTypeSlug: boolPT.Slug,
			Locale: "en", Status: domain.EntryStatusPublished, Slug: "flag-false-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"featured": false}, PublishedData: map[string]any{"featured": false},
			DisplayLabel: "False", LabelKey: "false", SearchKey: "false",
			PublishedAt: &now, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		eNilBool := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: boolPT.ID, PostTypeSlug: boolPT.Slug,
			Locale: "en", Status: domain.EntryStatusPublished, Slug: "flag-nil-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{}, PublishedData: map[string]any{},
			DisplayLabel: "Nil", LabelKey: "nil", SearchKey: "nil",
			PublishedAt: &now, CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
			Entry: eTrue,
			FieldIndex: []domain.EntryFieldIndexRow{
				{SiteID: site.ID, PostTypeID: boolPT.ID, EntryID: eTrue.ID, FieldKey: "featured", ValueBool: &bTrue},
			},
		}); err != nil {
			t.Fatalf("create eTrue: %v", err)
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
			Entry: eFalse,
			FieldIndex: []domain.EntryFieldIndexRow{
				{SiteID: site.ID, PostTypeID: boolPT.ID, EntryID: eFalse.ID, FieldKey: "featured", ValueBool: &bFalse},
			},
		}); err != nil {
			t.Fatalf("create eFalse: %v", err)
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: eNilBool}); err != nil {
			t.Fatalf("create eNilBool: %v", err)
		}

		resTrue, err := st.Entries().List(ctx, store.EntryListQuery{
			SiteID: site.ID, PostTypeID: boolPT.ID,
			Filters: []store.EntryFilter{{Field: "featured", Op: "in", Values: []string{"true"}, ValueType: store.IndexValueBool}},
		})
		if err != nil || len(resTrue.Entries) != 1 || resTrue.Entries[0].ID != eTrue.ID {
			t.Fatalf("expected only eTrue for bool in [true], got %d (err=%v)", len(resTrue.Entries), err)
		}
		resFalse, err := st.Entries().List(ctx, store.EntryListQuery{
			SiteID: site.ID, PostTypeID: boolPT.ID,
			Filters: []store.EntryFilter{{Field: "featured", Op: "in", Values: []string{"false"}, ValueType: store.IndexValueBool}},
		})
		if err != nil || len(resFalse.Entries) != 1 || resFalse.Entries[0].ID != eFalse.ID {
			t.Fatalf("expected only eFalse for bool in [false], got %d (err=%v)", len(resFalse.Entries), err)
		}
		resBoth, err := st.Entries().List(ctx, store.EntryListQuery{
			SiteID: site.ID, PostTypeID: boolPT.ID,
			Filters: []store.EntryFilter{{Field: "featured", Op: "in", Values: []string{"true", "false"}, ValueType: store.IndexValueBool}},
		})
		if err != nil || len(resBoth.Entries) != 2 {
			t.Fatalf("expected 2 entries for bool in [true,false], got %d (err=%v)", len(resBoth.Entries), err)
		}
		if _, err := st.Entries().List(ctx, store.EntryListQuery{
			SiteID: site.ID, PostTypeID: boolPT.ID,
			Filters: []store.EntryFilter{{Field: "featured", Op: "in", Values: []string{"true", "notabool"}, ValueType: store.IndexValueBool}},
		}); err == nil {
			t.Fatal("expected error for invalid bool value in filter[featured][in]")
		}
		if _, err := st.Entries().List(ctx, store.EntryListQuery{
			SiteID: site.ID, PostTypeID: boolPT.ID,
			Filters: []store.EntryFilter{{Field: "featured", Op: "in", Values: nil, ValueType: store.IndexValueBool}},
		}); err == nil {
			t.Fatal("expected error for empty values in filter[featured][in]")
		}
	})

	t.Run("ExpiredLeasePoisonPillDeadLetter", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
		suffix := uuid.NewString()[:8]

		org := &domain.Organization{
			ID: domain.NewID(), Slug: "org-pp-" + suffix, Name: "Poison Pill Org",
			MFAPolicy: domain.MFAPolicyOptional, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		site := &domain.Site{
			ID: domain.NewID(), OrganizationID: org.ID, Slug: "site-pp-" + suffix, Name: "Poison Pill Site",
			Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
			SchemaVersion: 1, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}

		// 1. Outbox event poison pill: expires DefaultOutboxMaxAttempts times -> dead_letter and stops retrying.
		ev := &domain.OutboxEvent{
			ID:            domain.NewID(),
			SiteID:        site.ID,
			EventType:     domain.EventEntryPublished,
			ResourceType:  "entry",
			ResourceID:    "poison-entry-" + suffix,
			Payload:       json.RawMessage(`{"poison":true}`),
			SurrogateKeys: []string{"entry:poison"},
			Status:        domain.OutboxStatusPending,
			NextAttemptAt: now.Add(-10 * time.Minute),
			CreatedAt:     now.Add(-10 * time.Minute),
		}
		if err := st.Outbox().Create(ctx, ev); err != nil {
			t.Fatalf("create poison outbox event: %v", err)
		}

		findOutbox := func(events []domain.OutboxEvent, id string) (*domain.OutboxEvent, bool) {
			for i := range events {
				if events[i].ID == id {
					return &events[i], true
				}
			}
			return nil, false
		}

		ttl := 10 * time.Second
		cur := now
		var prevToken string
		for attempt := 0; attempt < store.DefaultOutboxMaxAttempts; attempt++ {
			claimed, err := st.Outbox().ClaimDue(ctx, fmt.Sprintf("worker-%d", attempt), cur, ttl, 500)
			if err != nil {
				t.Fatalf("outbox ClaimDue attempt %d: %v", attempt, err)
			}
			got, ok := findOutbox(claimed, ev.ID)
			if !ok {
				t.Fatalf("expected poison outbox event %s to be claimed on attempt %d", ev.ID, attempt)
			}
			if got.Attempts != attempt {
				t.Fatalf("expected outbox attempts=%d on claim %d, got %d", attempt, attempt, got.Attempts)
			}
			if got.LeaseToken == "" || got.LeaseToken == prevToken {
				t.Fatalf("expected fresh lease token on attempt %d, got %q (prev %q)", attempt, got.LeaseToken, prevToken)
			}
			prevToken = got.LeaseToken
			// Simulate worker crash: advance time past lease expiry without completing.
			cur = cur.Add(ttl + time.Second)
		}

		// Next claim after final lease expiry must transition the poison pill to dead_letter and NOT return it.
		afterMax, err := st.Outbox().ClaimDue(ctx, "worker-after-max", cur, ttl, 500)
		if err != nil {
			t.Fatalf("outbox ClaimDue after max attempts: %v", err)
		}
		if _, ok := findOutbox(afterMax, ev.ID); ok {
			t.Fatalf("expected poison outbox event %s to be dead-lettered and not returned after %d expired leases", ev.ID, store.DefaultOutboxMaxAttempts)
		}
		// Subsequent claims must also never reclaim it.
		again, err := st.Outbox().ClaimDue(ctx, "worker-again", cur.Add(time.Minute), ttl, 500)
		if err != nil {
			t.Fatalf("outbox ClaimDue subsequent: %v", err)
		}
		if _, ok := findOutbox(again, ev.ID); ok {
			t.Fatalf("expected dead-lettered outbox event %s never to be claimed again", ev.ID)
		}
		// Confirm terminal dead_letter state: MarkProcessed must reject with ErrConflict.
		if err := st.Outbox().MarkProcessed(ctx, ev.ID, cur.Add(time.Minute)); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("expected ErrConflict marking dead-lettered outbox event processed, got %v", err)
		}

		// 2. Webhook delivery poison pill: MaxAttempts=3 -> expires 3 times -> dead_letter and stops retrying.
		wh := &domain.Webhook{
			ID: domain.NewID(), SiteID: site.ID, Name: "Poison Hook", URL: "https://example.com/poison",
			SecretEncrypted: "enc", Events: []string{"*"}, Enabled: true, Version: 1,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Webhooks().Create(ctx, wh); err != nil {
			t.Fatalf("create webhook: %v", err)
		}
		defer func() { _ = st.Webhooks().Delete(ctx, site.ID, wh.ID) }()

		del := &domain.WebhookDelivery{
			ID: domain.NewID(), WebhookID: wh.ID, OutboxEventID: "ob-poison-" + suffix,
			EventType: domain.EventEntryPublished, RequestURL: wh.URL, Payload: json.RawMessage(`{"poison":true}`),
			Status: domain.WebhookDeliveryStatusPending, Attempts: 0, MaxAttempts: 3,
			NextAttemptAt: now.Add(-10 * time.Minute), CreatedAt: now.Add(-10 * time.Minute), UpdatedAt: now.Add(-10 * time.Minute),
		}
		if err := st.Webhooks().CreateDelivery(ctx, del); err != nil {
			t.Fatalf("create poison delivery: %v", err)
		}

		findDel := func(items []domain.WebhookDelivery, id string) (*domain.WebhookDelivery, bool) {
			for i := range items {
				if items[i].ID == id {
					return &items[i], true
				}
			}
			return nil, false
		}

		cur = now
		prevToken = ""
		for attempt := 0; attempt < 3; attempt++ {
			claimed, err := st.Webhooks().ClaimDueDeliveries(ctx, cur, ttl, 500)
			if err != nil {
				t.Fatalf("ClaimDueDeliveries attempt %d: %v", attempt, err)
			}
			got, ok := findDel(claimed, del.ID)
			if !ok {
				t.Fatalf("expected poison delivery %s to be claimed on attempt %d", del.ID, attempt)
			}
			if got.Attempts != attempt {
				t.Fatalf("expected delivery attempts=%d on claim %d, got %d", attempt, attempt, got.Attempts)
			}
			if got.LeaseToken == "" || got.LeaseToken == prevToken {
				t.Fatalf("expected fresh delivery lease token on attempt %d, got %q", attempt, got.LeaseToken)
			}
			prevToken = got.LeaseToken
			cur = cur.Add(ttl + time.Second)
		}

		// After 3rd lease expiry, ClaimDueDeliveries must mark it dead_letter and stop returning it.
		claimedAfter, err := st.Webhooks().ClaimDueDeliveries(ctx, cur, ttl, 500)
		if err != nil {
			t.Fatalf("ClaimDueDeliveries after max attempts: %v", err)
		}
		if _, ok := findDel(claimedAfter, del.ID); ok {
			t.Fatalf("expected poison delivery %s to be dead-lettered and not claimed", del.ID)
		}

		storedDel, err := st.Webhooks().GetDeliveryByID(ctx, wh.ID, del.ID)
		if err != nil {
			t.Fatalf("GetDeliveryByID after DLQ: %v", err)
		}
		if storedDel.Status != domain.WebhookDeliveryStatusDeadLetter || storedDel.Attempts != 3 || storedDel.LeaseToken != "" || storedDel.LeaseExpiresAt != nil {
			t.Fatalf("expected dead_letter delivery with attempts=3 and cleared lease, got %+v", storedDel)
		}

		// Subsequent claim must never return the dead-lettered delivery.
		claimedAgain, err := st.Webhooks().ClaimDueDeliveries(ctx, cur.Add(time.Minute), ttl, 500)
		if err != nil {
			t.Fatalf("ClaimDueDeliveries subsequent: %v", err)
		}
		if _, ok := findDel(claimedAgain, del.ID); ok {
			t.Fatalf("expected dead-lettered delivery %s never to be claimed again", del.ID)
		}
	})

	t.Run("ReferenceCycleDepthCapError", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		suffix := uuid.NewString()[:8]
		actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u-cycle-" + suffix, Name: "Cycle Tester"}

		org := &domain.Organization{
			ID: domain.NewID(), Slug: "org-cyc-" + suffix, Name: "Cycle Org",
			MFAPolicy: domain.MFAPolicyOptional, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		site := &domain.Site{
			ID: domain.NewID(), OrganizationID: org.ID, Slug: "site-cyc-" + suffix, Name: "Cycle Site",
			Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
			SchemaVersion: 1, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}
		pt := &schema.PostType{
			ID: domain.NewID(), SiteID: site.ID, Slug: "node-" + suffix,
			SingularName: "Node", PluralName: "Nodes",
			Kind: schema.PostTypeKindCollection, Capabilities: schema.DefaultCapabilities(),
			Fields:        []schema.FieldDefinition{{FieldID: domain.NewID(), Key: "next", Label: "Next", Type: schema.FieldTypeReference}},
			SchemaVersion: 1, SchemaFingerprint: "sha256:cyc-" + suffix,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.PostTypes().Create(ctx, pt); err != nil {
			t.Fatalf("create post type: %v", err)
		}

		// Create a chain of 257 nodes: n[0] -> n[1] -> ... -> n[256] via ImportEntriesAtomic.
		const chainLen = 257
		nodeIDs := make([]string, chainLen)
		for i := 0; i < chainLen; i++ {
			nodeIDs[i] = domain.NewID()
		}
		writes := make([]store.EntryWriteParams, chainLen)
		for i := 0; i < chainLen; i++ {
			ent := &domain.Entry{
				ID: nodeIDs[i], SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
				Locale: "en", Status: domain.EntryStatusDraft, Slug: fmt.Sprintf("node-%d-%s", i, suffix),
				Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
				DraftData: map[string]any{}, DisplayLabel: fmt.Sprintf("Node %d", i),
				LabelKey: fmt.Sprintf("node %d", i), SearchKey: fmt.Sprintf("node %d", i),
				CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
			}
			var refs []domain.EntryReferenceRow
			if i+1 < len(nodeIDs) {
				refs = []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: nodeIDs[i], SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: nodeIDs[i+1], TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}}
			}
			writes[i] = store.EntryWriteParams{Entry: ent, References: refs}
		}
		if err := st.Entries().ImportEntriesAtomic(ctx, writes); err != nil {
			t.Fatalf("import 257-node chain: %v", err)
		}

		// 1.  anti-griefing: a new entry with 0 incoming edges referencing the head of a
		// 257-node chain MUST succeed (bidirectional BFS proves acyclicity in O(1)).
		okEntry := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusDraft, Slug: "head-ok-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{}, DisplayLabel: "Head OK", LabelKey: "head ok", SearchKey: "head ok",
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
			Entry: okEntry,
			References: []domain.EntryReferenceRow{{
				SiteID: site.ID, SourceEntryID: okEntry.ID, SourcePostTypeSlug: pt.Slug,
				FieldKey: "next", TargetEntryID: nodeIDs[0], TargetPostTypeSlug: pt.Slug,
				Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
			}},
			VerifyReferenceTargets: true,
			VerifyReferenceCycles:  true,
		}); err != nil {
			t.Fatalf("expected 0-incoming-edge entry referencing 257-node chain to succeed, got %v", err)
		}

		// 2.  anti-griefing: a hub with 260 incoming references adding a reference to a leaf
		// MUST succeed (independent per-direction 256-node budgets), while linking back to one
		// of its incoming referrers MUST still fail with ErrReferenceCycle.
		hubEntry := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusDraft, Slug: "hub-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{}, DisplayLabel: "Hub", LabelKey: "hub", SearchKey: "hub",
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		leafEntry := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusDraft, Slug: "leaf-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{}, DisplayLabel: "Leaf", LabelKey: "leaf", SearchKey: "leaf",
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		fanInWrites := make([]store.EntryWriteParams, 0, 262)
		fanInWrites = append(fanInWrites,
			store.EntryWriteParams{Entry: hubEntry},
			store.EntryWriteParams{Entry: leafEntry},
		)
		var lastFanInID string
		for i := 0; i < 260; i++ {
			id := domain.NewID()
			lastFanInID = id
			ent := &domain.Entry{
				ID: id, SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
				Locale: "en", Status: domain.EntryStatusDraft,
				Slug:    fmt.Sprintf("fanin-%s-%03d", suffix, i),
				Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
				DraftData: map[string]any{}, DisplayLabel: fmt.Sprintf("FanIn %d", i),
				LabelKey: fmt.Sprintf("fanin %d", i), SearchKey: fmt.Sprintf("fanin %d", i),
				CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
			}
			fanInWrites = append(fanInWrites, store.EntryWriteParams{
				Entry: ent,
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: id, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: hubEntry.ID, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			})
		}
		if err := st.Entries().ImportEntriesAtomic(ctx, fanInWrites); err != nil {
			t.Fatalf("import 260 fan-in entries: %v", err)
		}
		hubCur, err := st.Entries().GetByID(ctx, site.ID, hubEntry.ID)
		if err != nil {
			t.Fatalf("load hub: %v", err)
		}
		hubCur.Version++
		hubCur.ETag = `"v2"`
		if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry:           hubCur,
			ExpectedVersion: 1,
			References: []domain.EntryReferenceRow{{
				SiteID: site.ID, SourceEntryID: hubCur.ID, SourcePostTypeSlug: pt.Slug,
				FieldKey: "next", TargetEntryID: leafEntry.ID, TargetPostTypeSlug: pt.Slug,
				Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
			}},
			VerifyReferenceTargets: true,
			VerifyReferenceCycles:  true,
		}); err != nil {
			t.Fatalf("hub with 260 incoming edges referencing leaf must succeed, got %v", err)
		}
		hubCur.Version++
		hubCur.ETag = `"v3"`
		err = st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry:           hubCur,
			ExpectedVersion: 2,
			References: []domain.EntryReferenceRow{{
				SiteID: site.ID, SourceEntryID: hubCur.ID, SourcePostTypeSlug: pt.Slug,
				FieldKey: "next", TargetEntryID: lastFanInID, TargetPostTypeSlug: pt.Slug,
				Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
			}},
			VerifyReferenceTargets: true,
			VerifyReferenceCycles:  true,
		})
		if !errors.Is(err, store.ErrReferenceCycle) {
			t.Fatalf("expected ErrReferenceCycle when hub links back to incoming referrer, got %v", err)
		}

		// 3. acyclic fan-out import (60 products x 8 distinct leaf variants = 540 entries)
		// MUST succeed in ImportEntriesAtomic without hitting a node cap.
		const numProducts = 60
		const variantsPerProduct = 8
		fanOutWrites := make([]store.EntryWriteParams, 0, numProducts*(variantsPerProduct+1))
		for p := 0; p < numProducts; p++ {
			prodID := domain.NewID()
			refs := make([]domain.EntryReferenceRow, 0, variantsPerProduct)
			for v := 0; v < variantsPerProduct; v++ {
				varID := domain.NewID()
				fanOutWrites = append(fanOutWrites, store.EntryWriteParams{
					Entry: &domain.Entry{
						ID: varID, SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
						Locale: "en", Status: domain.EntryStatusDraft,
						Slug:    fmt.Sprintf("var-%s-%02d-%02d", suffix, p, v),
						Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
						DraftData: map[string]any{}, DisplayLabel: "Variant", LabelKey: "variant", SearchKey: "variant",
						CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
					},
				})
				refs = append(refs, domain.EntryReferenceRow{
					SiteID: site.ID, SourceEntryID: prodID, SourcePostTypeSlug: pt.Slug,
					FieldKey: fmt.Sprintf("v_%d", v), TargetEntryID: varID, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				})
			}
			fanOutWrites = append(fanOutWrites, store.EntryWriteParams{
				Entry: &domain.Entry{
					ID: prodID, SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
					Locale: "en", Status: domain.EntryStatusDraft,
					Slug:    fmt.Sprintf("prod-%s-%02d", suffix, p),
					Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
					DraftData: map[string]any{}, DisplayLabel: "Product", LabelKey: "product", SearchKey: "product",
					CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
				},
				References: refs,
			})
		}
		if err := st.Entries().ImportEntriesAtomic(ctx, fanOutWrites); err != nil {
			t.Fatalf("60x8 acyclic fan-out import must succeed, got %v", err)
		}

		// 4. ListOutgoingReferences must exclude trashed sources.
		trashedSrc := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusTrashed, Slug: "trashed-src-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{}, DisplayLabel: "Trashed", LabelKey: "trashed", SearchKey: "trashed",
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().ImportEntriesAtomic(ctx, []store.EntryWriteParams{{
			Entry: trashedSrc,
			References: []domain.EntryReferenceRow{{
				SiteID: site.ID, SourceEntryID: trashedSrc.ID, SourcePostTypeSlug: pt.Slug,
				FieldKey: "next", TargetEntryID: leafEntry.ID, TargetPostTypeSlug: pt.Slug,
				Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
			}},
		}}); err != nil {
			t.Fatalf("seed trashed source with outgoing ref: %v", err)
		}
		outFromTrashed, err := st.Entries().ListOutgoingReferences(ctx, site.ID, trashedSrc.ID)
		if err != nil {
			t.Fatalf("ListOutgoingReferences on trashed source: %v", err)
		}
		if len(outFromTrashed) != 0 {
			t.Fatalf("expected ListOutgoingReferences to exclude trashed source, got %d rows", len(outFromTrashed))
		}

		// 5. Fail-closed depth cap: seed a 260-node incoming chain into inTail (in[0] -> ... -> in[259])
		// and point in[259] at nodeIDs[0] (257-node outgoing chain). Both directions exceed 256 nodes
		// -> MUST fail closed with ErrReferenceGraphTooLarge.
		const inLen = 260
		inIDs := make([]string, inLen)
		for i := 0; i < inLen; i++ {
			inIDs[i] = domain.NewID()
		}
		inWrites := make([]store.EntryWriteParams, inLen)
		for i := 0; i < inLen; i++ {
			ent := &domain.Entry{
				ID: inIDs[i], SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
				Locale: "en", Status: domain.EntryStatusDraft,
				Slug:    fmt.Sprintf("inc-%s-%03d", suffix, i),
				Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
				DraftData: map[string]any{}, DisplayLabel: fmt.Sprintf("In %d", i),
				LabelKey: fmt.Sprintf("in %d", i), SearchKey: fmt.Sprintf("in %d", i),
				CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
			}
			var refs []domain.EntryReferenceRow
			if i+1 < len(inIDs) {
				refs = []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: inIDs[i], SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: inIDs[i+1], TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}}
			}
			inWrites[i] = store.EntryWriteParams{Entry: ent, References: refs}
		}
		if err := st.Entries().ImportEntriesAtomic(ctx, inWrites); err != nil {
			t.Fatalf("import 260-node incoming chain: %v", err)
		}
		tailEntry, err := st.Entries().GetByID(ctx, site.ID, inIDs[inLen-1])
		if err != nil {
			t.Fatalf("load incoming chain tail: %v", err)
		}
		tailEntry.Version++
		tailEntry.ETag = `"v2"`
		err = st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry:           tailEntry,
			ExpectedVersion: 1,
			References: []domain.EntryReferenceRow{{
				SiteID: site.ID, SourceEntryID: tailEntry.ID, SourcePostTypeSlug: pt.Slug,
				FieldKey: "next", TargetEntryID: nodeIDs[0], TargetPostTypeSlug: pt.Slug,
				Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
			}},
			VerifyReferenceTargets: true,
			VerifyReferenceCycles:  true,
		})
		if !errors.Is(err, store.ErrReferenceGraphTooLarge) {
			t.Fatalf("expected ErrReferenceGraphTooLarge when both directions exceed 256-node cap, got %v", err)
		}

		// 6. importing two disconnected subgraphs in the SAME batch —
		// (a) re-importing hubEntry (270 external incoming referrers, 0 outgoing edges) alongside
		// (b) a new entry extLinker pointing into nodeIDs[0] (257 external descendants, 0 incoming referrers)
		// MUST succeed because neither weakly-connected component has both an incoming and outgoing
		// external boundary, so they cannot form a cycle or cross-contaminate each other's 256-node cap.
		hubReload, err := st.Entries().GetByID(ctx, site.ID, hubEntry.ID)
		if err != nil {
			t.Fatalf("reload hubEntry: %v", err)
		}
		hubPrevVer := hubReload.Version
		hubReload.Version++
		hubReload.ETag = fmt.Sprintf(`"v%d"`, hubReload.Version)
		extLinkerID := domain.NewID()
		extLinker := &domain.Entry{
			ID: extLinkerID, SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusDraft, Slug: "ext-linker-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{}, DisplayLabel: "Ext Linker", LabelKey: "ext linker", SearchKey: "ext linker",
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().ImportEntriesAtomic(ctx, []store.EntryWriteParams{
			{Entry: hubReload, ExpectedVersion: hubPrevVer},
			{
				Entry: extLinker,
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: extLinkerID, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: nodeIDs[0], TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
		}); err != nil {
			t.Fatalf("disconnected {hub with 270 referrers} + {linker -> 257 descendants} must succeed, got %v", err)
		}

		// And a genuine cycle across an external edge inside one WCC MUST still be caught.
		cycleBridgeID := domain.NewID()
		cycleBridge := &domain.Entry{
			ID: cycleBridgeID, SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusDraft, Slug: "cycle-bridge-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{}, DisplayLabel: "Cycle Bridge", LabelKey: "cycle bridge", SearchKey: "cycle bridge",
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		// nodeIDs[2] -> cycleBridge -> nodeIDs[0] closes a cycle through external edges nodeIDs[0]->nodeIDs[1]->nodeIDs[2].
		node2, err := st.Entries().GetByID(ctx, site.ID, nodeIDs[2])
		if err != nil {
			t.Fatalf("load nodeIDs[2]: %v", err)
		}
		node2PrevVer := node2.Version
		node2.Version++
		node2.ETag = fmt.Sprintf(`"v%d"`, node2.Version)
		err = st.Entries().ImportEntriesAtomic(ctx, []store.EntryWriteParams{
			{
				Entry:           node2,
				ExpectedVersion: node2PrevVer,
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: node2.ID, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: cycleBridgeID, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
			{
				Entry: cycleBridge,
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: cycleBridgeID, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: nodeIDs[0], TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
		})
		if !errors.Is(err, store.ErrReferenceCycle) {
			t.Fatalf("expected ErrReferenceCycle for external cycle through imported WCC, got %v", err)
		}

		// 7.  regression guard: cross-group cycles through external entries MUST be rejected!
		// Seed external edges X -> B_target (wait: seed external X and Y, then import {A->X, B->Y}
		// where external X->B and Y->A exist — A and B are in separate imported groups!).
		extXID, extYID := domain.NewID(), domain.NewID()
		impAID, impBID := domain.NewID(), domain.NewID()
		mkEnt := func(id, slug string) *domain.Entry {
			return &domain.Entry{
				ID: id, SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
				Locale: "en", Status: domain.EntryStatusDraft, Slug: slug + "-" + suffix,
				Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
				DraftData: map[string]any{}, DisplayLabel: slug, LabelKey: slug, SearchKey: slug,
				CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
			}
		}
		// Seed A, B (without outgoing refs), X -> B, Y -> A.
		if err := st.Entries().ImportEntriesAtomic(ctx, []store.EntryWriteParams{
			{Entry: mkEnt(impAID, "cw-a")},
			{Entry: mkEnt(impBID, "cw-b")},
			{
				Entry: mkEnt(extXID, "cw-x"),
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: extXID, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: impBID, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
			{
				Entry: mkEnt(extYID, "cw-y"),
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: extYID, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: impAID, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
		}); err != nil {
			t.Fatalf("seed cross-group cycle fixture: %v", err)
		}
		curA, err := st.Entries().GetByID(ctx, site.ID, impAID)
		if err != nil {
			t.Fatalf("load cw-a: %v", err)
		}
		curB, err := st.Entries().GetByID(ctx, site.ID, impBID)
		if err != nil {
			t.Fatalf("load cw-b: %v", err)
		}
		aPrev, bPrev := curA.Version, curB.Version
		curA.Version++
		curA.ETag = `"v2"`
		curB.Version++
		curB.ETag = `"v2"`
		// Import {A -> X, B -> Y}: closes A -> X -> B -> Y -> A across two separate imported groups!
		err = st.Entries().ImportEntriesAtomic(ctx, []store.EntryWriteParams{
			{
				Entry:           curA,
				ExpectedVersion: aPrev,
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: impAID, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: extXID, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
			{
				Entry:           curB,
				ExpectedVersion: bPrev,
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: impBID, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: extYID, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
		})
		if !errors.Is(err, store.ErrReferenceCycle) {
			t.Fatalf("cross-group cycle A->X->B->Y->A MUST fail with ErrReferenceCycle, got %v", err)
		}

		// Also verify 3-group multi-hop cycle: A2 -> X1 -> X2 -> B2 -> Y2 -> C2 -> Z2 -> A2.
		gAID, gBID, gCID := domain.NewID(), domain.NewID(), domain.NewID()
		gX1, gX2, gY2, gZ2 := domain.NewID(), domain.NewID(), domain.NewID(), domain.NewID()
		if err := st.Entries().ImportEntriesAtomic(ctx, []store.EntryWriteParams{
			{Entry: mkEnt(gAID, "g3-a")},
			{Entry: mkEnt(gBID, "g3-b")},
			{Entry: mkEnt(gCID, "g3-c")},
			{
				Entry: mkEnt(gX2, "g3-x2"),
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: gX2, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: gBID, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
			{
				Entry: mkEnt(gX1, "g3-x1"),
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: gX1, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: gX2, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
			{
				Entry: mkEnt(gY2, "g3-y2"),
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: gY2, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: gCID, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
			{
				Entry: mkEnt(gZ2, "g3-z2"),
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: gZ2, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: gAID, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
		}); err != nil {
			t.Fatalf("seed 3-group multi-hop cycle fixture: %v", err)
		}
		eA, _ := st.Entries().GetByID(ctx, site.ID, gAID)
		eB, _ := st.Entries().GetByID(ctx, site.ID, gBID)
		eC, _ := st.Entries().GetByID(ctx, site.ID, gCID)
		eA.Version++
		eA.ETag = `"v2"`
		eB.Version++
		eB.ETag = `"v2"`
		eC.Version++
		eC.ETag = `"v2"`
		err = st.Entries().ImportEntriesAtomic(ctx, []store.EntryWriteParams{
			{
				Entry: eA, ExpectedVersion: 1,
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: gAID, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: gX1, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
			{
				Entry: eB, ExpectedVersion: 1,
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: gBID, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: gY2, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
			{
				Entry: eC, ExpectedVersion: 1,
				References: []domain.EntryReferenceRow{{
					SiteID: site.ID, SourceEntryID: gCID, SourcePostTypeSlug: pt.Slug,
					FieldKey: "next", TargetEntryID: gZ2, TargetPostTypeSlug: pt.Slug,
					Integrity: schema.IntegrityWeak, Snapshot: domain.SnapshotDraft,
				}},
			},
		})
		if !errors.Is(err, store.ErrReferenceCycle) {
			t.Fatalf("3-group multi-hop cycle MUST fail with ErrReferenceCycle, got %v", err)
		}
	})

	t.Run("BatchedRetentionPruning", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		// Use a very old historical cutoff and pre-drain any leftover expired rows from prior runs
		// so exact batch assertions remain deterministic even on a shared non-empty database.
		cutoff := time.Date(2015, 6, 1, 0, 0, 0, 0, time.UTC)
		future := time.Date(2035, 6, 1, 0, 0, 0, 0, time.UTC)
		suffix := uuid.NewString()[:8]
		for {
			n, err := st.Users().PruneExpiredPasswordResetTokens(ctx, cutoff, 500)
			if err != nil {
				t.Fatalf("pre-drain reset tokens: %v", err)
			}
			if n == 0 {
				break
			}
		}
		for {
			n, err := st.Users().PruneExpiredInvitations(ctx, cutoff, 500)
			if err != nil {
				t.Fatalf("pre-drain invitations: %v", err)
			}
			if n == 0 {
				break
			}
		}
		for {
			n, err := st.Users().PruneExpiredSessionsBatch(ctx, cutoff, 500)
			if err != nil {
				t.Fatalf("pre-drain sessions: %v", err)
			}
			if n == 0 {
				break
			}
		}
		for {
			n, err := st.Operations().PruneExpiredOperationsBatch(ctx, cutoff, 500)
			if err != nil {
				t.Fatalf("pre-drain operations: %v", err)
			}
			if n == 0 {
				break
			}
		}

		org := &domain.Organization{
			ID: domain.NewID(), Slug: "org-prune-" + suffix, Name: "Prune Org",
			MFAPolicy: domain.MFAPolicyOptional, CreatedAt: cutoff, UpdatedAt: cutoff,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		site := &domain.Site{
			ID: domain.NewID(), OrganizationID: org.ID, Slug: "site-prune-" + suffix, Name: "Prune Site",
			Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
			SchemaVersion: 1, CreatedAt: cutoff, UpdatedAt: cutoff,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}
		user := &domain.User{
			ID: domain.NewID(), OrganizationID: org.ID, Email: "prune-" + suffix + "@example.com",
			PasswordHash: "hash", DisplayName: "Prune User", Role: "owner", Status: domain.UserStatusActive,
			CreatedAt: cutoff, UpdatedAt: cutoff,
		}
		if err := st.Users().Create(ctx, user); err != nil {
			t.Fatalf("create user: %v", err)
		}

		// 1. PruneExpiredPasswordResetTokens
		for i := 0; i < 3; i++ {
			u := &domain.User{
				ID: domain.NewID(), OrganizationID: org.ID, Email: fmt.Sprintf("pr-u-%d-%s@example.com", i, suffix),
				PasswordHash: "hash", DisplayName: "PR User", Role: "editor", Status: domain.UserStatusActive,
				CreatedAt: cutoff, UpdatedAt: cutoff,
			}
			if err := st.Users().Create(ctx, u); err != nil {
				t.Fatalf("create pr user %d: %v", i, err)
			}
			tok := &domain.PasswordResetToken{
				ID:        domain.NewID(),
				UserID:    u.ID,
				TokenHash: fmt.Sprintf("pr-exp-%d-%s", i, suffix),
				ExpiresAt: cutoff.Add(-time.Duration(i+1) * time.Hour),
				CreatedAt: cutoff.Add(-24 * time.Hour),
			}
			if err := st.Users().CreatePasswordResetToken(ctx, tok); err != nil {
				t.Fatalf("create expired reset token %d: %v", i, err)
			}
		}
		activeResetTok := &domain.PasswordResetToken{
			ID:        domain.NewID(),
			UserID:    user.ID,
			TokenHash: "pr-active-" + suffix,
			ExpiresAt: future,
			CreatedAt: cutoff,
		}
		if err := st.Users().CreatePasswordResetToken(ctx, activeResetTok); err != nil {
			t.Fatalf("create active reset token: %v", err)
		}
		pr1, err := st.Users().PruneExpiredPasswordResetTokens(ctx, cutoff, 2)
		if err != nil || pr1 != 2 {
			t.Fatalf("expected 2 pruned reset tokens in first batch, got %d err=%v", pr1, err)
		}
		pr2, err := st.Users().PruneExpiredPasswordResetTokens(ctx, cutoff, 2)
		if err != nil || pr2 != 1 {
			t.Fatalf("expected 1 pruned reset token in second batch, got %d err=%v", pr2, err)
		}
		pr3, err := st.Users().PruneExpiredPasswordResetTokens(ctx, cutoff, 2)
		if err != nil || pr3 != 0 {
			t.Fatalf("expected 0 pruned reset tokens in third batch, got %d err=%v", pr3, err)
		}
		if _, err := st.Users().ConsumePasswordResetTokenAndUpdatePasswordAtomic(ctx, activeResetTok.TokenHash, "new-hash", cutoff); err != nil {
			t.Fatalf("expected active reset token to remain consumable after pruning, got %v", err)
		}

		// 2. PruneExpiredInvitations
		for i := 0; i < 3; i++ {
			inv := &domain.UserInvitation{
				ID: domain.NewID(), OrganizationID: org.ID, Email: fmt.Sprintf("inv-exp-%d-%s@example.com", i, suffix),
				Role: "writer", TokenHash: fmt.Sprintf("inv-exp-tok-%d-%s", i, suffix),
				Status: domain.InvitationStatusPending, ExpiresAt: cutoff.Add(-time.Duration(i+1) * time.Hour),
				CreatedBy: user.ID, CreatedAt: cutoff.Add(-24 * time.Hour),
			}
			if err := st.Users().CreateInvitation(ctx, inv); err != nil {
				t.Fatalf("create expired invitation %d: %v", i, err)
			}
		}
		activeInv := &domain.UserInvitation{
			ID: domain.NewID(), OrganizationID: org.ID, Email: "inv-active-" + suffix + "@example.com",
			Role: "writer", TokenHash: "inv-active-tok-" + suffix,
			Status: domain.InvitationStatusPending, ExpiresAt: future,
			CreatedBy: user.ID, CreatedAt: cutoff,
		}
		if err := st.Users().CreateInvitation(ctx, activeInv); err != nil {
			t.Fatalf("create active invitation: %v", err)
		}
		pi1, err := st.Users().PruneExpiredInvitations(ctx, cutoff, 2)
		if err != nil || pi1 != 2 {
			t.Fatalf("expected 2 pruned invitations in first batch, got %d err=%v", pi1, err)
		}
		pi2, err := st.Users().PruneExpiredInvitations(ctx, cutoff, 2)
		if err != nil || pi2 != 1 {
			t.Fatalf("expected 1 pruned invitation in second batch, got %d err=%v", pi2, err)
		}
		if gotInv, err := st.Users().GetInvitationByTokenHash(ctx, activeInv.TokenHash); err != nil || gotInv.ID != activeInv.ID {
			t.Fatalf("expected active invitation to survive pruning, got %+v err=%v", gotInv, err)
		}

		// 3. PruneExpiredSessionsBatch
		for i := 0; i < 3; i++ {
			sess := &domain.UserSession{
				ID: domain.NewID(), UserID: user.ID, FamilyID: "fam-exp-" + suffix,
				RefreshTokenHash: fmt.Sprintf("sess-exp-%d-%s", i, suffix),
				State:            domain.SessionStateActive,
				ExpiresAt:        cutoff.Add(-time.Duration(i+1) * time.Hour),
				CreatedAt:        cutoff.Add(-24 * time.Hour),
			}
			if err := st.Users().CreateSession(ctx, sess); err != nil {
				t.Fatalf("create expired session %d: %v", i, err)
			}
		}
		activeSess := &domain.UserSession{
			ID: domain.NewID(), UserID: user.ID, FamilyID: "fam-act-" + suffix,
			RefreshTokenHash: "sess-act-" + suffix,
			State:            domain.SessionStateActive,
			ExpiresAt:        future,
			CreatedAt:        cutoff,
		}
		if err := st.Users().CreateSession(ctx, activeSess); err != nil {
			t.Fatalf("create active session: %v", err)
		}
		ps1, err := st.Users().PruneExpiredSessionsBatch(ctx, cutoff, 2)
		if err != nil || ps1 != 2 {
			t.Fatalf("expected 2 pruned sessions in first batch, got %d err=%v", ps1, err)
		}
		ps2, err := st.Users().PruneExpiredSessionsBatch(ctx, cutoff, 2)
		if err != nil || ps2 != 1 {
			t.Fatalf("expected 1 pruned session in second batch, got %d err=%v", ps2, err)
		}
		if gotSess, err := st.Users().GetSessionByID(ctx, activeSess.ID); err != nil || gotSess.ID != activeSess.ID {
			t.Fatalf("expected active session to survive pruning, got %+v err=%v", gotSess, err)
		}

		// 4. PruneExpiredOperationsBatch
		for i := 0; i < 3; i++ {
			op := &domain.Operation{
				ID: domain.NewID(), SiteID: site.ID,
				IdempotencyKey: fmt.Sprintf("op-exp-%d-%s", i, suffix),
				ActorID:        user.ID, Method: "POST", Path: "/entries", RequestHash: "h",
				Status: domain.OperationStatusCompleted, ResponseStatus: 200,
				CreatedAt: cutoff.Add(-24 * time.Hour), ExpiresAt: cutoff.Add(-time.Duration(i+1) * time.Hour),
			}
			if _, claimed, err := st.Operations().Claim(ctx, op); err != nil || !claimed {
				t.Fatalf("claim expired op %d: claimed=%v err=%v", i, claimed, err)
			}
		}
		activeOp := &domain.Operation{
			ID: domain.NewID(), SiteID: site.ID,
			IdempotencyKey: "op-act-" + suffix,
			ActorID:        user.ID, Method: "POST", Path: "/entries", RequestHash: "h",
			Status: domain.OperationStatusCompleted, ResponseStatus: 200,
			CreatedAt: cutoff, ExpiresAt: future,
		}
		if _, claimed, err := st.Operations().Claim(ctx, activeOp); err != nil || !claimed {
			t.Fatalf("claim active op: claimed=%v err=%v", claimed, err)
		}
		defer func() { _ = st.Operations().Delete(ctx, site.ID, activeOp.IdempotencyKey) }()
		po1, err := st.Operations().PruneExpiredOperationsBatch(ctx, cutoff, 2)
		if err != nil || po1 != 2 {
			t.Fatalf("expected 2 pruned operations in first batch, got %d err=%v", po1, err)
		}
		po2, err := st.Operations().PruneExpiredOperationsBatch(ctx, cutoff, 2)
		if err != nil || po2 != 1 {
			t.Fatalf("expected 1 pruned operation in second batch, got %d err=%v", po2, err)
		}
		if gotOp, err := st.Operations().GetByKey(ctx, site.ID, activeOp.IdempotencyKey); err != nil || gotOp.ID != activeOp.ID {
			t.Fatalf("expected active operation to survive pruning, got %+v err=%v", gotOp, err)
		}
	})

	t.Run("ZeroTimeDBClockLeasesAndClaims", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		suffix := uuid.NewString()[:8]
		leaseName := "worker:dbclock:" + suffix

		// 1. LeaseStore Acquire / Renew with time.Time{} (DB clock on Postgres, local UTC on SQLite).
		ok, err := st.Leases().Acquire(ctx, leaseName, "holder-a", time.Time{}, 2*time.Second)
		if err != nil || !ok {
			t.Fatalf("zero-time acquire holder-a: ok=%v err=%v", ok, err)
		}
		defer func() { _ = st.Leases().Release(ctx, leaseName, "holder-a") }()
		defer func() { _ = st.Leases().Release(ctx, leaseName, "holder-b") }()

		ok, err = st.Leases().Acquire(ctx, leaseName, "holder-b", time.Time{}, 2*time.Second)
		if err != nil || ok {
			t.Fatalf("expected zero-time holder-b blocked while lease active, ok=%v err=%v", ok, err)
		}
		ok, err = st.Leases().Renew(ctx, leaseName, "holder-a", time.Time{}, 2*time.Second)
		if err != nil || !ok {
			t.Fatalf("expected zero-time renew by holder-a to succeed, ok=%v err=%v", ok, err)
		}
		ok, err = st.Leases().Renew(ctx, leaseName, "holder-b", time.Time{}, 2*time.Second)
		if err != nil || ok {
			t.Fatalf("expected zero-time renew by holder-b to fail, ok=%v err=%v", ok, err)
		}

		// Short TTL expiry under zero-time DB clock.
		shortLease := "worker:dbclock-short:" + suffix
		ok, err = st.Leases().Acquire(ctx, shortLease, "holder-a", time.Time{}, 80*time.Millisecond)
		if err != nil || !ok {
			t.Fatalf("zero-time short acquire: ok=%v err=%v", ok, err)
		}
		defer func() { _ = st.Leases().Release(ctx, shortLease, "holder-a") }()
		defer func() { _ = st.Leases().Release(ctx, shortLease, "holder-b") }()

		time.Sleep(150 * time.Millisecond)

		ok, err = st.Leases().Renew(ctx, shortLease, "holder-a", time.Time{}, 2*time.Second)
		if err != nil || ok {
			t.Fatalf("expected expired zero-time renew to fail, ok=%v err=%v", ok, err)
		}
		ok, err = st.Leases().Acquire(ctx, shortLease, "holder-b", time.Time{}, 2*time.Second)
		if err != nil || !ok {
			t.Fatalf("expected holder-b zero-time takeover after expiry, ok=%v err=%v", ok, err)
		}

		// 2. Outbox & Webhook Delivery ClaimDue / ClaimDueDeliveries with time.Time{}.
		past := time.Now().UTC().Add(-10 * time.Second).Truncate(time.Microsecond)
		org := &domain.Organization{
			ID: domain.NewID(), Slug: "org-dbclk-" + suffix, Name: "DB Clock Org",
			MFAPolicy: domain.MFAPolicyOptional, CreatedAt: past, UpdatedAt: past,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		site := &domain.Site{
			ID: domain.NewID(), OrganizationID: org.ID, Slug: "site-dbclk-" + suffix, Name: "DB Clock Site",
			Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
			SchemaVersion: 1, CreatedAt: past, UpdatedAt: past,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}

		ev := &domain.OutboxEvent{
			ID: domain.NewID(), SiteID: site.ID, EventType: domain.EventEntryPublished,
			ResourceType: "entry", ResourceID: "e-dbclk-" + suffix,
			Payload: json.RawMessage(`{"dbclock":true}`), SurrogateKeys: []string{"entry:dbclk"},
			Status: domain.OutboxStatusPending, NextAttemptAt: past, CreatedAt: past,
		}
		if err := st.Outbox().Create(ctx, ev); err != nil {
			t.Fatalf("create dbclock outbox event: %v", err)
		}
		findEv := func(items []domain.OutboxEvent) (*domain.OutboxEvent, bool) {
			for i := range items {
				if items[i].ID == ev.ID {
					return &items[i], true
				}
			}
			return nil, false
		}

		c1, err := st.Outbox().ClaimDue(ctx, "worker-dbclk-1", time.Time{}, 80*time.Millisecond, 500)
		if err != nil {
			t.Fatalf("zero-time ClaimDue 1: %v", err)
		}
		ev1, ok := findEv(c1)
		if !ok || ev1.Attempts != 0 || ev1.LeaseToken == "" || ev1.LeaseExpiresAt == nil {
			t.Fatalf("expected dbclock outbox event claimed on first call, got ok=%v ev=%+v", ok, ev1)
		}
		// Immediately claiming again while lease is valid must not return ev.
		cBusy, err := st.Outbox().ClaimDue(ctx, "worker-dbclk-2", time.Time{}, 80*time.Millisecond, 500)
		if err != nil {
			t.Fatalf("zero-time ClaimDue busy: %v", err)
		}
		if _, busyOK := findEv(cBusy); busyOK {
			t.Fatal("expected dbclock outbox event not to be claimed while lease is active")
		}
		time.Sleep(150 * time.Millisecond)
		c2, err := st.Outbox().ClaimDue(ctx, "worker-dbclk-2", time.Time{}, 2*time.Second, 500)
		if err != nil {
			t.Fatalf("zero-time ClaimDue 2: %v", err)
		}
		ev2, ok := findEv(c2)
		if !ok || ev2.Attempts != 1 || ev2.LeaseToken == "" || ev2.LeaseToken == ev1.LeaseToken {
			t.Fatalf("expected dbclock outbox event reclaimed with attempts=1 and fresh token, got ok=%v ev=%+v", ok, ev2)
		}
		if marked, err := st.Outbox().MarkProcessedWithLease(ctx, ev.ID, ev2.LeaseToken, time.Now().UTC()); err != nil || !marked {
			t.Fatalf("cleanup dbclock outbox event: marked=%v err=%v", marked, err)
		}

		wh := &domain.Webhook{
			ID: domain.NewID(), SiteID: site.ID, Name: "DB Clock Hook", URL: "https://example.com/dbclk",
			SecretEncrypted: "enc", Events: []string{"*"}, Enabled: true, Version: 1,
			CreatedAt: past, UpdatedAt: past,
		}
		if err := st.Webhooks().Create(ctx, wh); err != nil {
			t.Fatalf("create dbclock webhook: %v", err)
		}
		defer func() { _ = st.Webhooks().Delete(ctx, site.ID, wh.ID) }()

		del := &domain.WebhookDelivery{
			ID: domain.NewID(), WebhookID: wh.ID, OutboxEventID: "ob-dbclk-" + suffix,
			EventType: domain.EventEntryPublished, RequestURL: wh.URL, Payload: json.RawMessage(`{"dbclock":true}`),
			Status: domain.WebhookDeliveryStatusPending, MaxAttempts: 3,
			NextAttemptAt: past, CreatedAt: past, UpdatedAt: past,
		}
		if err := st.Webhooks().CreateDelivery(ctx, del); err != nil {
			t.Fatalf("create dbclock delivery: %v", err)
		}
		findDel := func(items []domain.WebhookDelivery) (*domain.WebhookDelivery, bool) {
			for i := range items {
				if items[i].ID == del.ID {
					return &items[i], true
				}
			}
			return nil, false
		}

		d1, err := st.Webhooks().ClaimDueDeliveries(ctx, time.Time{}, 80*time.Millisecond, 500)
		if err != nil {
			t.Fatalf("zero-time ClaimDueDeliveries 1: %v", err)
		}
		gotD1, ok := findDel(d1)
		if !ok || gotD1.Attempts != 0 || gotD1.LeaseToken == "" || gotD1.LeaseExpiresAt == nil {
			t.Fatalf("expected dbclock delivery claimed on first call, got ok=%v d=%+v", ok, gotD1)
		}
		dBusy, err := st.Webhooks().ClaimDueDeliveries(ctx, time.Time{}, 80*time.Millisecond, 500)
		if err != nil {
			t.Fatalf("zero-time ClaimDueDeliveries busy: %v", err)
		}
		if _, busyOK := findDel(dBusy); busyOK {
			t.Fatal("expected dbclock delivery not to be claimed while lease is active")
		}
		time.Sleep(150 * time.Millisecond)
		d2, err := st.Webhooks().ClaimDueDeliveries(ctx, time.Time{}, 2*time.Second, 500)
		if err != nil {
			t.Fatalf("zero-time ClaimDueDeliveries 2: %v", err)
		}
		gotD2, ok := findDel(d2)
		if !ok || gotD2.Attempts != 1 || gotD2.LeaseToken == "" || gotD2.LeaseToken == gotD1.LeaseToken {
			t.Fatalf("expected dbclock delivery reclaimed with attempts=1 and fresh token, got ok=%v d=%+v", ok, gotD2)
		}
		doneNow := time.Now().UTC()
		gotD2.Status = domain.WebhookDeliveryStatusDelivered
		gotD2.HTTPStatus = 200
		gotD2.Attempts++
		gotD2.DeliveredAt = &doneNow
		gotD2.UpdatedAt = doneNow
		if completed, err := st.Webhooks().CompleteDeliveryWithLease(ctx, gotD2, gotD2.LeaseToken); err != nil || !completed {
			t.Fatalf("cleanup dbclock delivery: completed=%v err=%v", completed, err)
		}
	})

	t.Run("BatchSchemaReconciliationMultiChunk", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		suffix := uuid.NewString()[:8]
		actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u-batch-" + suffix, Name: "Batch Tester"}

		org := &domain.Organization{
			ID: domain.NewID(), Slug: "org-batch-" + suffix, Name: "Batch Org",
			MFAPolicy: domain.MFAPolicyOptional, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		site := &domain.Site{
			ID: domain.NewID(), OrganizationID: org.ID, Slug: "site-batch-" + suffix, Name: "Batch Site",
			Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
			SchemaVersion: 1, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}
		pt := &schema.PostType{
			ID: domain.NewID(), SiteID: site.ID, Slug: "items-" + suffix,
			SingularName: "Item", PluralName: "Items",
			Kind: schema.PostTypeKindCollection, Capabilities: schema.DefaultCapabilities(),
			Fields: []schema.FieldDefinition{
				{FieldID: domain.NewID(), Key: "code", Label: "Code", Type: schema.FieldTypeString, Unique: true, Filterable: true},
			},
			SchemaVersion: 1, SchemaFingerprint: "sha256:batch-" + suffix,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.PostTypes().Create(ctx, pt); err != nil {
			t.Fatalf("create post type: %v", err)
		}

		// Create 550 entries so schema reconciliation spans multiple 500-row pgx.Batch chunks.
		const totalEntries = 550
		writes := make([]store.EntryWriteParams, totalEntries)
		idxRows := make([]domain.EntryFieldIndexRow, totalEntries)
		uniqRows := make([]domain.EntryUniqueValueRow, totalEntries)
		for i := 0; i < totalEntries; i++ {
			id := domain.NewID()
			code := fmt.Sprintf("code-%04d-%s", i, suffix)
			codeCopy := code
			writes[i] = store.EntryWriteParams{
				Entry: &domain.Entry{
					ID: id, SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
					Locale: "en", Status: domain.EntryStatusDraft, Slug: code,
					Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
					DraftData: map[string]any{"code": code}, DisplayLabel: code, LabelKey: code, SearchKey: code,
					CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
				},
			}
			idxRows[i] = domain.EntryFieldIndexRow{
				SiteID: site.ID, PostTypeID: pt.ID, EntryID: id, FieldKey: "code", ValueText: &codeCopy,
			}
			uniqRows[i] = domain.EntryUniqueValueRow{
				SiteID: site.ID, PostTypeID: pt.ID, Locale: "en", FieldKey: "code", ValueKey: code, EntryID: id,
			}
		}
		if err := st.Entries().ImportEntriesAtomic(ctx, writes); err != nil {
			t.Fatalf("import %d entries: %v", totalEntries, err)
		}

		if err := st.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
			listed, err := tx.ListEntriesByPostType(txCtx, pt.ID)
			if err != nil {
				return err
			}
			if len(listed) != totalEntries {
				return fmt.Errorf("expected %d listed entries, got %d", totalEntries, len(listed))
			}
			if err := tx.ReplacePostTypeUniqueValues(txCtx, pt.ID, uniqRows); err != nil {
				return err
			}
			return tx.ReplacePostTypeFieldIndex(txCtx, pt.ID, idxRows)
		}); err != nil {
			t.Fatalf("RunSchemaMutationTx multi-chunk reconcile: %v", err)
		}

		// Verify a row from the second chunk (>500) is indexed and filterable.
		targetCode := fmt.Sprintf("code-%04d-%s", totalEntries-1, suffix)
		res, err := st.Entries().List(ctx, store.EntryListQuery{
			SiteID: site.ID, PostTypeID: pt.ID,
			Filters: []store.EntryFilter{{Field: "code", Op: "eq", Values: []string{targetCode}, ValueType: store.IndexValueText}},
		})
		if err != nil || len(res.Entries) != 1 || res.Entries[0].Slug != targetCode {
			t.Fatalf("expected last chunk entry %q to be filterable, got %d err=%v", targetCode, len(res.Entries), err)
		}
	})

	t.Run("ExpectedPostTypeSchemaVersionEnforcement", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		suffix := uuid.NewString()[:8]
		org := &domain.Organization{
			ID: domain.NewID(), Slug: "org-schver-" + suffix, Name: "SchemaVer Org",
			MFAPolicy: domain.MFAPolicyOptional, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		site := &domain.Site{
			ID: domain.NewID(), OrganizationID: org.ID, Slug: "site-schver-" + suffix, Name: "SchemaVer Site",
			Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
			SchemaVersion: 1, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}
		pt := &schema.PostType{
			ID: domain.NewID(), SiteID: site.ID, Slug: "articles-" + suffix, SingularName: "Article", PluralName: "Articles",
			Kind: schema.PostTypeKindCollection, Capabilities: schema.DefaultCapabilities(),
			SchemaVersion: 1, SchemaFingerprint: "sha256:schver-" + suffix, CreatedAt: now, UpdatedAt: now,
			Fields: []schema.FieldDefinition{{FieldID: domain.NewID(), Key: "title", Type: schema.FieldTypeString, Label: "Title"}},
		}
		if err := st.PostTypes().Create(ctx, pt); err != nil {
			t.Fatalf("create post type: %v", err)
		}
		actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1-" + suffix, Name: "Tester"}
		e1 := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusDraft, Slug: "v1-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"title": "One"}, DisplayLabel: "One", LabelKey: "one", SearchKey: "one",
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
			Entry:                         e1,
			ExpectedPostTypeSchemaVersion: 1,
		}); err != nil {
			t.Fatalf("create with matching ExpectedPostTypeSchemaVersion: %v", err)
		}

		// Bump post_types.schema_version to 2.
		pt.PluralName = "Stories"
		pt.SchemaVersion = 2
		pt.UpdatedAt = now.Add(time.Second)
		if err := st.PostTypes().Update(ctx, pt); err != nil {
			t.Fatalf("bump post type schema_version: %v", err)
		}

		// Create with stale ExpectedPostTypeSchemaVersion=1 MUST fail with store.ErrVersionConflict.
		staleCreate := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusDraft, Slug: "stale-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
			DraftData: map[string]any{"title": "Stale"}, DisplayLabel: "Stale", LabelKey: "stale", SearchKey: "stale",
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
			Entry:                         staleCreate,
			ExpectedPostTypeSchemaVersion: 1,
		}); !errors.Is(err, store.ErrVersionConflict) {
			t.Fatalf("expected ErrVersionConflict on stale CreateAtomic, got %v", err)
		}

		// Update with stale ExpectedPostTypeSchemaVersion=1 MUST fail with store.ErrVersionConflict.
		e1Stale := *e1
		e1Stale.Version = 2
		e1Stale.ETag = `"v2"`
		if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry:                         &e1Stale,
			ExpectedVersion:               1,
			ExpectedPostTypeSchemaVersion: 1,
		}); !errors.Is(err, store.ErrVersionConflict) {
			t.Fatalf("expected ErrVersionConflict on stale UpdateAtomic, got %v", err)
		}

		// Lifecycle-only update (ExpectedPostTypeSchemaVersion=0) MUST succeed even though e1.SchemaVersionAtWrite=1.
		e1Life := *e1
		e1Life.Version = 2
		e1Life.ETag = `"v2"`
		e1Life.Status = domain.EntryStatusArchived
		if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
			Entry:                         &e1Life,
			ExpectedVersion:               1,
			ExpectedPostTypeSchemaVersion: 0,
		}); err != nil {
			t.Fatalf("expected lifecycle UpdateAtomic (ExpectedPostTypeSchemaVersion=0) to succeed, got %v", err)
		}
	})

	t.Run("UpdateUserAccessAtomicRevalidatesActorInTx", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		suffix := uuid.NewString()[:8]
		org := &domain.Organization{
			ID: domain.NewID(), Slug: "org-actor-" + suffix, Name: "Actor Guard Org",
			MFAPolicy: domain.MFAPolicyOptional, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		makeUser := func(name, role string) *domain.User {
			u := &domain.User{
				ID: domain.NewID(), OrganizationID: org.ID,
				Email: name + "-" + suffix + "@example.com", DisplayName: name,
				Role: role, Status: domain.UserStatusActive,
				PasswordHash: "hash", CreatedAt: now, UpdatedAt: now,
			}
			if err := st.Users().Create(ctx, u); err != nil {
				t.Fatalf("create %s: %v", name, err)
			}
			return u
		}
		ownerA := makeUser("owner-a", "owner")
		ownerB := makeUser("owner-b", "owner")
		member := makeUser("member", "editor")

		// Owner A demotes Owner B to admin.
		if err := st.Users().UpdateUserAccessAtomic(ctx, store.UserAccessUpdateParams{
			UserID:      ownerB.ID,
			ActorUserID: ownerA.ID,
			ValidateActor: func(actor *domain.User, _, _ string) error {
				if actor.Role != "owner" || actor.Status != domain.UserStatusActive {
					return store.ErrForbidden
				}
				return nil
			},
			Role: "admin",
			Now:  now.Add(time.Second),
		}); err != nil {
			t.Fatalf("ownerA demote ownerB: %v", err)
		}

		// Now Owner B (whose pre-tx snapshot was "owner") attempts to promote member to "owner".
		// The in-tx ValidateActor MUST see Owner B's live role ("admin") and reject.
		err := st.Users().UpdateUserAccessAtomic(ctx, store.UserAccessUpdateParams{
			UserID:      member.ID,
			ActorUserID: ownerB.ID,
			ValidateActor: func(actor *domain.User, targetExistingRole, targetNextRole string) error {
				if actor.Role != "owner" && (targetExistingRole == "owner" || targetNextRole == "owner") {
					return store.ErrForbidden
				}
				return nil
			},
			Role: "owner",
			Now:  now.Add(2 * time.Second),
		})
		if !errors.Is(err, store.ErrForbidden) {
			t.Fatalf("expected ErrForbidden when demoted actor promotes to owner, got %v", err)
		}

		gotMember, err := st.Users().GetByID(ctx, member.ID)
		if err != nil {
			t.Fatalf("reload member: %v", err)
		}
		if gotMember.Role != "editor" {
			t.Fatalf("expected member role to remain editor, got %q", gotMember.Role)
		}
	})

	t.Run("FormStoreParity", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		suffix := domain.NewID()
		org := &domain.Organization{
			ID: domain.NewID(), Slug: "forms-org-" + suffix, Name: "Forms Org",
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Organizations().Create(ctx, org); err != nil {
			t.Fatalf("create org: %v", err)
		}
		site := &domain.Site{
			ID: domain.NewID(), OrganizationID: org.ID,
			Slug: "forms-site-" + suffix, Name: "Forms Site",
			DefaultLocale: "en", Locales: []string{"en"},
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Sites().Create(ctx, site); err != nil {
			t.Fatalf("create site: %v", err)
		}

		fm := &domain.Form{
			ID: domain.NewID(), SiteID: site.ID, Slug: "contact", Name: "Contact",
			Status: domain.FormStatusActive, CaptchaSecretEncrypted: "enc-old",
			Version: 1, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.Forms().CreateForm(ctx, fm); err != nil {
			t.Fatalf("CreateForm: %v", err)
		}

		// Optimistic locking conflict on stale version.
		fm.Version = 2
		if err := st.Forms().UpdateFormWithVersion(ctx, fm, 99); !errors.Is(err, store.ErrVersionConflict) {
			t.Fatalf("expected ErrVersionConflict, got %v", err)
		}

		// Compare-and-swap CAPTCHA secret rotation.
		ok, err := st.Forms().RotateCaptchaSecretEncrypted(ctx, fm.ID, "wrong", "enc-new", now)
		if err != nil || ok {
			t.Fatalf("expected CAS false on wrong old secret, ok=%v err=%v", ok, err)
		}
		ok, err = st.Forms().RotateCaptchaSecretEncrypted(ctx, fm.ID, "enc-old", "enc-new", now)
		if err != nil || !ok {
			t.Fatalf("expected CAS true on matching old secret, ok=%v err=%v", ok, err)
		}

		// Insert 3 submissions (including R&D, % wildcard, payloadHash/idempotencyKey, and same-timestamp tie-breaking) with maxSubmissions=3.
		subA := &domain.FormSubmission{
			ID: "01950000-0000-7000-8000-000000000001", SiteID: site.ID, FormID: fm.ID,
			Status: domain.FormSubmissionStatusNew, Data: map[string]any{"dept": "R&D", "old_col": "v1"},
			PayloadHash: "payload-hash-a", IdempotencyKey: "idem-a",
			CreatedAt: now, UpdatedAt: now,
		}
		subB := &domain.FormSubmission{
			ID: "01950000-0000-7000-8000-000000000002", SiteID: site.ID, FormID: fm.ID,
			Status: domain.FormSubmissionStatusNew, Data: map[string]any{"dept": "100% legit"},
			CreatedAt: now, UpdatedAt: now,
		}
		subC := &domain.FormSubmission{
			ID: "01950000-0000-7000-8000-000000000003", SiteID: site.ID, FormID: fm.ID,
			Status: domain.FormSubmissionStatusNew, Data: map[string]any{"dept": "Sales", "new_col": "v3"},
			CreatedAt: now.Add(time.Second), UpdatedAt: now.Add(time.Second),
		}
		for _, s := range []*domain.FormSubmission{subA, subB, subC} {
			if err := st.Forms().CreateSubmission(ctx, s, nil, 3); err != nil {
				t.Fatalf("CreateSubmission %s: %v", s.ID, err)
			}
		}

		// Verify PayloadHash round-trips through FindSubmissionByIdempotencyKey on both SQLite and Postgres.
		foundIdem, err := st.Forms().FindSubmissionByIdempotencyKey(ctx, fm.ID, "idem-a")
		if err != nil || foundIdem.ID != subA.ID || foundIdem.PayloadHash != "payload-hash-a" {
			t.Fatalf("FindSubmissionByIdempotencyKey mismatch: got %+v err=%v", foundIdem, err)
		}

		// 4th non-spam submission hits atomic maxSubmissions=3 cap.
		subOver := &domain.FormSubmission{
			ID: domain.NewID(), SiteID: site.ID, FormID: fm.ID,
			Status: domain.FormSubmissionStatusNew, Data: map[string]any{"dept": "Overflow"},
			CreatedAt: now.Add(2 * time.Second), UpdatedAt: now.Add(2 * time.Second),
		}
		if err := st.Forms().CreateSubmission(ctx, subOver, nil, 3); !errors.Is(err, store.ErrSubmissionLimitReached) {
			t.Fatalf("expected ErrSubmissionLimitReached, got %v", err)
		}

		// Search parity: R&D, literal '%', NUL byte safety.
		rdRes, err := st.Forms().ListSubmissions(ctx, store.FormSubmissionListQuery{SiteID: site.ID, FormID: fm.ID, Query: "R&D"})
		if err != nil || len(rdRes.Submissions) != 1 || rdRes.Submissions[0].ID != subA.ID {
			t.Fatalf("R&D search mismatch: len=%d err=%v", len(rdRes.Submissions), err)
		}
		pctRes, err := st.Forms().ListSubmissions(ctx, store.FormSubmissionListQuery{SiteID: site.ID, FormID: fm.ID, Query: "100%"})
		if err != nil || len(pctRes.Submissions) != 1 || pctRes.Submissions[0].ID != subB.ID {
			t.Fatalf("literal %% search mismatch: len=%d err=%v", len(pctRes.Submissions), err)
		}
		if _, err := st.Forms().ListSubmissions(ctx, store.FormSubmissionListQuery{SiteID: site.ID, FormID: fm.ID, Query: "bad\x00query"}); err != nil {
			t.Fatalf("NUL search query should not error: %v", err)
		}

		// Keyset cursor tie-breaking on identical timestamps.
		p1, err := st.Forms().ListSubmissions(ctx, store.FormSubmissionListQuery{SiteID: site.ID, FormID: fm.ID, Limit: 2})
		if err != nil || len(p1.Submissions) != 2 || !p1.HasMore {
			t.Fatalf("cursor page 1 failed: len=%d hasMore=%v err=%v", len(p1.Submissions), p1.HasMore, err)
		}
		cur, err := store.DecodeFormSubmissionCursor(p1.NextCursor)
		if err != nil {
			t.Fatalf("DecodeFormSubmissionCursor: %v", err)
		}
		p2, err := st.Forms().ListSubmissions(ctx, store.FormSubmissionListQuery{SiteID: site.ID, FormID: fm.ID, Limit: 2, Cursor: cur})
		if err != nil || len(p2.Submissions) != 1 || p2.Submissions[0].ID != subA.ID {
			t.Fatalf("cursor page 2 failed: len=%d err=%v", len(p2.Submissions), err)
		}

		// ListAllDiscoveredKeys finds both old_col and new_col.
		keys, err := st.Forms().ListAllDiscoveredKeys(ctx, store.FormSubmissionListQuery{SiteID: site.ID, FormID: fm.ID})
		if err != nil || len(keys) != 3 {
			t.Fatalf("ListAllDiscoveredKeys expected 3 keys, got %v err=%v", keys, err)
		}

		// Bulk archive + delete.
		n, err := st.Forms().BulkUpdateSubmissions(ctx, site.ID, fm.ID, []string{subA.ID, subB.ID}, store.FormBulkOpArchive, now)
		if err != nil || n != 2 {
			t.Fatalf("BulkUpdateSubmissions archive: n=%d err=%v", n, err)
		}
		n, err = st.Forms().BulkUpdateSubmissions(ctx, site.ID, fm.ID, []string{subA.ID}, store.FormBulkOpDelete, now)
		if err != nil || n != 1 {
			t.Fatalf("BulkUpdateSubmissions delete: n=%d err=%v", n, err)
		}
	})
}
