package core_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestBlocksFilterIndexingAndLifecycle(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}

	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Owner"}

	// Create three reusable block components, including prefix-overlapping slugs ("callout" vs "callout_v2").
	for _, slug := range []string{"callout", "callout_v2", "pricing_table"} {
		_, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
			Slug:  slug,
			Label: slug,
			Fields: []schema.FieldDefinition{
				{Key: "heading", Label: "Heading", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft},
			},
		})
		if err != nil {
			t.Fatalf("CreateComponent(%s): %v", slug, err)
		}
	}

	_, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft},
			{
				Key:   "body",
				Label: "Body",
				Type:  schema.FieldTypeRichHTML,
				Constraints: schema.FieldConstraints{
					AllowedComponents: []string{"callout", "callout_v2", "pricing_table"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}

	// Entry 1: published with "callout"
	e1Res, err := eng.CreateEntry(ctx, "default", "articles", actor, core.CreateEntryInput{
		Slug:   "uses-callout",
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title": `Doc about <cms-block type="pricing_table"></cms-block>`, // string field must NOT index pricing_table!
			"body":  `<p>Intro</p><cms-block type="callout" data-props='{"heading":"Tip"}'></cms-block>`,
		},
	})
	if err != nil {
		t.Fatalf("CreateEntry e1: %v", err)
	}
	e1 := e1Res.Entry

	// Entry 2: published with "callout_v2" (tests exact matching vs prefix false positives!)
	e2Res, err := eng.CreateEntry(ctx, "default", "articles", actor, core.CreateEntryInput{
		Slug:   "uses-callout-v2",
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title": "V2 Article",
			"body":  `<p>Intro</p><cms-block type="callout_v2" data-props='{"heading":"New"}'></cms-block>`,
		},
	})
	if err != nil {
		t.Fatalf("CreateEntry e2: %v", err)
	}

	// Entry 3: draft with "pricing_table"
	e3Res, err := eng.CreateEntry(ctx, "default", "articles", actor, core.CreateEntryInput{
		Slug: "draft-pricing",
		Data: map[string]any{
			"title": "Pricing Draft",
			"body":  `<cms-block type="pricing_table" data-props='{"heading":"Pro"}'></cms-block>`,
		},
	})
	if err != nil {
		t.Fatalf("CreateEntry e3: %v", err)
	}

	// 1. filter[_blocks][contains]=callout MUST match ONLY e1 (NOT e2 "callout_v2"!).
	listRes, err := eng.ListEntries(ctx, "default", "articles", core.ListEntriesInput{
		Filters: map[string]map[string]string{
			"_blocks": {"contains": "callout"},
		},
	})
	if err != nil {
		t.Fatalf("ListEntries contains callout: %v", err)
	}
	if len(listRes.Entries) != 1 || listRes.Entries[0].ID != e1.ID {
		t.Fatalf("expected only e1, got %d entries: %+v", len(listRes.Entries), listRes.Entries)
	}

	// 2. filter[_blocks][eq]=pricing_table matches ONLY e3 (NOT e1 whose plain string title mentions pricing_table!).
	listPricing, err := eng.ListEntries(ctx, "default", "articles", core.ListEntriesInput{
		Filters: map[string]map[string]string{
			"_blocks": {"eq": "pricing_table"},
		},
	})
	if err != nil {
		t.Fatalf("ListEntries eq pricing_table: %v", err)
	}
	if len(listPricing.Entries) != 1 || listPricing.Entries[0].ID != e3Res.Entry.ID {
		t.Fatalf("expected only e3, got %d entries", len(listPricing.Entries))
	}

	// 3. filter[_blocks][in]=callout,callout_v2 on Delivery Plane returns e1 and e2 (both published).
	delivRes, err := eng.ListDeliveryEntries(ctx, "default", "articles", core.DeliveryListInput{
		Filters: map[string]map[string]string{
			"_blocks": {"in": "callout,callout_v2"},
		},
	})
	if err != nil {
		t.Fatalf("ListDeliveryEntries in: %v", err)
	}
	if len(delivRes.Response.Items) != 2 {
		t.Fatalf("expected 2 delivery items, got %d", len(delivRes.Response.Items))
	}

	// 4. Draft edit on published e1 adding pricing_table MUST NOT leak into published _blocks index until republished.
	updRes, err := eng.UpdateEntry(ctx, "default", "articles", e1.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: e1.Version,
		Data: map[string]any{
			"body": `<cms-block type="pricing_table" data-props='{"heading":"Updated"}'></cms-block>`,
		},
	})
	if err != nil {
		t.Fatalf("UpdateEntry e1 draft: %v", err)
	}
	delivPricing, err := eng.ListDeliveryEntries(ctx, "default", "articles", core.DeliveryListInput{
		Filters: map[string]map[string]string{
			"_blocks": {"eq": "pricing_table"},
		},
	})
	if err != nil {
		t.Fatalf("ListDeliveryEntries pricing_table before publish: %v", err)
	}
	if len(delivPricing.Response.Items) != 0 {
		t.Fatalf("unpublished draft block leaked to delivery index: got %d items", len(delivPricing.Response.Items))
	}

	// 5. Republish e1: now Delivery finds e1 under pricing_table and no longer under callout!
	pubE1, err := eng.PublishEntry(ctx, "default", "articles", e1.ID, actor, core.PublishEntryInput{
		ExpectedVersion: updRes.Entry.Version,
	})
	if err != nil {
		t.Fatalf("PublishEntry e1: %v", err)
	}
	delivPricingAfter, err := eng.ListDeliveryEntries(ctx, "default", "articles", core.DeliveryListInput{
		Filters: map[string]map[string]string{
			"_blocks": {"eq": "pricing_table"},
		},
	})
	if err != nil {
		t.Fatalf("ListDeliveryEntries pricing_table after publish: %v", err)
	}
	if len(delivPricingAfter.Response.Items) != 1 || delivPricingAfter.Response.Items[0].ID != pubE1.ID {
		t.Fatalf("expected e1 under pricing_table after publish, got %d items", len(delivPricingAfter.Response.Items))
	}
	delivCalloutAfter, err := eng.ListDeliveryEntries(ctx, "default", "articles", core.DeliveryListInput{
		Filters: map[string]map[string]string{
			"_blocks": {"eq": "callout"},
		},
	})
	if err != nil {
		t.Fatalf("ListDeliveryEntries callout after publish: %v", err)
	}
	if len(delivCalloutAfter.Response.Items) != 0 {
		t.Fatalf("expected 0 items for removed callout block, got %d", len(delivCalloutAfter.Response.Items))
	}

	// 6. Export + import into a fresh engine preserves _blocks index cleanly!
	var buf bytes.Buffer
	if _, err := eng.ExportSiteNDJSON(ctx, "default", &buf); err != nil {
		t.Fatalf("ExportSiteNDJSON: %v", err)
	}
	eng2 := newTestEngine(t)
	if _, _, err := eng2.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite eng2: %v", err)
	}
	if _, err := eng2.ImportSiteNDJSON(ctx, "default", bytes.NewReader(buf.Bytes()), false); err != nil {
		t.Fatalf("ImportSiteNDJSON: %v", err)
	}
	impRes, err := eng2.ListDeliveryEntries(ctx, "default", "articles", core.DeliveryListInput{
		Filters: map[string]map[string]string{
			"_blocks": {"eq": "callout_v2"},
		},
	})
	if err != nil {
		t.Fatalf("ListDeliveryEntries imported: %v", err)
	}
	if len(impRes.Response.Items) != 1 || impRes.Response.Items[0].Slug != e2Res.Entry.Slug {
		t.Fatalf("expected callout_v2 entry in imported site, got %d items", len(impRes.Response.Items))
	}

	// 7. Invalid ops and sort rejection.
	if _, err := eng.ListEntries(ctx, "default", "articles", core.ListEntriesInput{
		Filters: map[string]map[string]string{"_blocks": {"gte": "a"}},
	}); err == nil {
		t.Fatal("expected error for _blocks[gte]")
	}
	if _, err := eng.ListEntries(ctx, "default", "articles", core.ListEntriesInput{
		Filters: map[string]map[string]string{"_blocks": {"eq": "   "}},
	}); err == nil {
		t.Fatal("expected error for empty _blocks value")
	}
	if _, err := eng.ListEntries(ctx, "default", "articles", core.ListEntriesInput{
		Sort: "_blocks",
	}); err == nil {
		t.Fatal("expected error sorting by _blocks")
	}

	// 8. Removing the rich_html field via UpdatePostType reconciles and clears stale _blocks index rows.
	ptCur, err := eng.GetPostType(ctx, "default", "articles")
	if err != nil {
		t.Fatalf("GetPostType: %v", err)
	}
	titleOnly := []schema.FieldDefinition{ptCur.Fields[0]}
	if _, _, err := eng.UpdatePostType(ctx, "default", "articles", core.UpdatePostTypeInput{
		Fields:                &titleOnly,
		ConfirmBreakingChange: true,
	}); err != nil {
		t.Fatalf("UpdatePostType removing body: %v", err)
	}
	afterDrop, err := eng.ListEntries(ctx, "default", "articles", core.ListEntriesInput{
		Filters: map[string]map[string]string{
			"_blocks": {"in": "callout,callout_v2,pricing_table"},
		},
	})
	if err != nil {
		t.Fatalf("ListEntries after dropping rich_html field: %v", err)
	}
	if len(afterDrop.Entries) != 0 {
		t.Fatalf("expected 0 stale _blocks matches after dropping rich_html field, got %d", len(afterDrop.Entries))
	}

	// 9. Updating a component that removes a nested rich_html field reconciles dependent post types' _blocks index.
	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:  "container_box",
		Label: "Container Box",
		Fields: []schema.FieldDefinition{
			{
				Key:   "content",
				Label: "Content",
				Type:  schema.FieldTypeRichHTML,
				Constraints: schema.FieldConstraints{
					AllowedComponents: []string{"callout"},
				},
			},
		},
	}); err != nil {
		t.Fatalf("CreateComponent container_box: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "pages",
		SingularName: "Page",
		PluralName:   "Pages",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft},
			{
				Key:   "box",
				Label: "Box",
				Type:  schema.FieldTypeObject,
				Constraints: schema.FieldConstraints{
					ComponentRef: "container_box",
				},
			},
		},
	}); err != nil {
		t.Fatalf("CreatePostType pages: %v", err)
	}
	if _, err := eng.CreateEntry(ctx, "default", "pages", actor, core.CreateEntryInput{
		Slug:   "nested-block-page",
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title": "Nested Page",
			"box": map[string]any{
				"content": `<cms-block type="callout" data-props='{"heading":"Nested"}'></cms-block>`,
			},
		},
	}); err != nil {
		t.Fatalf("CreateEntry nested page: %v", err)
	}
	beforeCompEdit, err := eng.ListDeliveryEntries(ctx, "default", "pages", core.DeliveryListInput{
		Filters: map[string]map[string]string{"_blocks": {"eq": "callout"}},
	})
	if err != nil || len(beforeCompEdit.Response.Items) != 1 {
		t.Fatalf("expected 1 nested _blocks match before component update, got %d (err=%v)", len(beforeCompEdit.Response.Items), err)
	}
	// Now update container_box to remove the rich_html field -> must reconcile pages' _blocks index!
	noRichFields := []schema.FieldDefinition{
		{Key: "note", Label: "Note", Type: schema.FieldTypeString},
	}
	if _, err := eng.UpdateComponent(ctx, "default", "container_box", core.UpdateComponentInput{
		Fields:                &noRichFields,
		ConfirmBreakingChange: true,
	}); err != nil {
		t.Fatalf("UpdateComponent removing nested rich_html: %v", err)
	}
	afterCompEdit, err := eng.ListDeliveryEntries(ctx, "default", "pages", core.DeliveryListInput{
		Filters: map[string]map[string]string{"_blocks": {"eq": "callout"}},
	})
	if err != nil {
		t.Fatalf("ListDeliveryEntries after component update: %v", err)
	}
	if len(afterCompEdit.Response.Items) != 0 {
		t.Fatalf("stale _blocks row remained after UpdateComponent removed nested rich_html: got %d items", len(afterCompEdit.Response.Items))
	}

	// 10. ReindexSiteEntries runs idempotently and succeeds.
	reindexSum, err := eng.ReindexSiteEntries(ctx, "default")
	if err != nil {
		t.Fatalf("ReindexSiteEntries: %v", err)
	}
	if reindexSum.PostTypes < 2 || reindexSum.Entries < 4 {
		t.Fatalf("unexpected ReindexSiteEntries summary: %+v", reindexSum)
	}
}
