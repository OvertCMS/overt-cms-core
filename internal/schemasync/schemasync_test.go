package schemasync_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/agent"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/schemasync"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func newSyncTestEngine(t *testing.T) *core.Engine {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	cfg := config.Default()
	cfg.SecretKey = "test-secret-key-for-schema-sync-32-bytes"
	cfg.AuthRequired = true
	eng, err := core.NewEngineWithError(st, cfg, nil)
	if err != nil {
		t.Fatalf("NewEngineWithError: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}
	return eng
}

func TestSchemaFileStrictParsingAndValidation(t *testing.T) {
	// Unknown JSON key rejected
	if _, err := schemasync.ParseSchemaFile([]byte(`{"format":"overtcms-schema","formatVersion":1,"unknownKey":true,"components":[],"postTypes":[]}`)); err == nil {
		t.Fatal("expected error for unknown JSON field")
	}
	// Unsupported format rejected
	if _, err := schemasync.ParseSchemaFile([]byte(`{"format":"wrong","formatVersion":1,"components":[],"postTypes":[]}`)); err == nil {
		t.Fatal("expected error for unsupported format")
	}
	// Duplicate slug rejected
	dup := `{"format":"overtcms-schema","formatVersion":1,"components":[{"slug":"a","label":"A","fields":[]},{"slug":"a","label":"A2","fields":[]}],"postTypes":[]}`
	if _, err := schemasync.ParseSchemaFile([]byte(dup)); err == nil {
		t.Fatal("expected error for duplicate component slug")
	}
	// Broken componentRef rejected locally
	badRef := `{"format":"overtcms-schema","formatVersion":1,"components":[],"postTypes":[{"slug":"articles","singularName":"Article","pluralName":"Articles","fields":[{"key":"seo","label":"SEO","type":"object","constraints":{"componentRef":"missing"}}]}]}`
	if _, err := schemasync.ParseSchemaFile([]byte(badRef)); err == nil {
		t.Fatal("expected local validation error for missing componentRef")
	}
	// Duplicate and case-variant JSON keys rejected
	dupKey := `{"format":"overtcms-schema","formatVersion":1,"components":[],"components":[],"postTypes":[]}`
	if _, err := schemasync.ParseSchemaFile([]byte(dupKey)); err == nil || !strings.Contains(err.Error(), "duplicate JSON key") {
		t.Fatalf("expected duplicate JSON key error, got %v", err)
	}
	caseKey := `{"format":"overtcms-schema","formatVersion":1,"components":[],"COMPONENTS":[],"postTypes":[]}`
	if _, err := schemasync.ParseSchemaFile([]byte(caseKey)); err == nil || !strings.Contains(err.Error(), "case-variant") {
		t.Fatalf("expected case-variant JSON key error, got %v", err)
	}
}

func TestSchemaSyncEngineLifecycleTopoOrderAndGuards(t *testing.T) {
	ctx := context.Background()
	eng := newSyncTestEngine(t)
	target := &schemasync.EngineTarget{Engine: eng, SiteSlug: "default"}

	// Desired schema with component dependency: outer_card -> inner_badge, and post type articles -> outer_card.
	// Intentionally supply outer_card BEFORE inner_badge to prove topological sort orders inner_badge first!
	desired := schemasync.SchemaFile{
		Format:        schemasync.FormatName,
		FormatVersion: schemasync.FormatVersion,
		Site: &schemasync.SiteSpec{
			Slug:          "default",
			Name:          "Editorial Hub",
			BaseURL:       schemasync.OptionalString{Set: true, Value: "https://docs.example.com"},
			Timezone:      "UTC",
			DefaultLocale: "en",
			Locales:       []string{"en", "fr"},
			Instruction:   schemasync.OptionalString{Set: true, Value: "Write concisely."},
		},
		Components: []schemasync.ComponentSpec{
			{
				Slug:  "outer_card",
				Label: "Outer Card",
				Fields: []schema.FieldDefinition{
					{Key: "heading", Label: "Heading", Type: schema.FieldTypeString, Required: true},
					{
						Key:   "badge",
						Label: "Badge",
						Type:  schema.FieldTypeObject,
						Constraints: schema.FieldConstraints{
							ComponentRef: "inner_badge",
						},
					},
				},
			},
			{
				Slug:  "inner_badge",
				Label: "Inner Badge",
				Fields: []schema.FieldDefinition{
					{Key: "label", Label: "Label", Type: schema.FieldTypeString, Required: true},
				},
			},
		},
		PostTypes: []schemasync.PostTypeSpec{
			{
				Slug:         "articles",
				SingularName: "Article",
				PluralName:   "Articles",
				Kind:         schema.PostTypeKindCollection,
				URLTemplate:  "/articles/{slug}",
				Fields: []schema.FieldDefinition{
					{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
					{Key: "subtitle", Label: "Subtitle", Type: schema.FieldTypeString},
					{
						Key:   "card",
						Label: "Card",
						Type:  schema.FieldTypeObject,
						Constraints: schema.FieldConstraints{
							ComponentRef: "outer_card",
						},
					},
				},
			},
		},
	}

	// 1. Dry-run executes zero mutations
	dryRes, err := schemasync.Apply(ctx, target, desired, schemasync.ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("DryRun apply: %v", err)
	}
	if !dryRes.DryRun || dryRes.Applied != 0 || !dryRes.Plan.HasChanges || dryRes.Plan.HasBreaking {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if pts, _ := eng.ListPostTypes(ctx, "default"); len(pts) != 0 {
		t.Fatalf("dry-run must not mutate DB; found %d post types", len(pts))
	}

	// 2. Real apply creates inner_badge -> outer_card -> articles cleanly
	res, err := schemasync.Apply(ctx, target, desired, schemasync.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply initial: %v", err)
	}
	if res.Applied != 4 || res.FinalFingerprint == res.InitialFingerprint {
		t.Fatalf("expected 4 applied ops and updated fingerprint, got %+v", res)
	}

	// 3. Pull -> Marshal -> Parse -> ComputePlan is 100% idempotent (0 changes!)
	contract, err := eng.GetSiteSchema(ctx, "default")
	if err != nil {
		t.Fatalf("GetSiteSchema: %v", err)
	}
	pulled := schemasync.FromContract(*contract)
	raw, err := schemasync.MarshalSchemaFile(pulled)
	if err != nil {
		t.Fatalf("MarshalSchemaFile: %v", err)
	}
	reparsed, err := schemasync.ParseSchemaFile(raw)
	if err != nil {
		t.Fatalf("ParseSchemaFile roundtrip: %v", err)
	}
	noopPlan, err := schemasync.ComputePlan(*contract, reparsed, schemasync.PlanOptions{Prune: true})
	if err != nil {
		t.Fatalf("ComputePlan roundtrip: %v", err)
	}
	if noopPlan.HasChanges {
		t.Fatalf("expected zero diff after roundtrip pull, got:\n%s", noopPlan.FormatText())
	}

	// 4. Fingerprint guard rejects stale expected fingerprint before mutating
	if _, err := schemasync.Apply(ctx, target, reparsed, schemasync.ApplyOptions{
		ExpectedFingerprint: "sha256:stale",
	}); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("expected fingerprint mismatch error, got %v", err)
	}

	// 5. Breaking change (dropping subtitle + card + pruning outer_card & inner_badge) blocked without AllowBreaking!
	pruned := reparsed
	pruned.Components = []schemasync.ComponentSpec{}
	pruned.PostTypes = []schemasync.PostTypeSpec{
		{
			Slug:         "articles",
			SingularName: "Article",
			PluralName:   "Articles",
			Kind:         schema.PostTypeKindCollection,
			URLTemplate:  "/articles/{slug}",
			Fields: []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			},
		},
	}
	if _, err := schemasync.Apply(ctx, target, pruned, schemasync.ApplyOptions{Prune: true}); err == nil || !strings.Contains(err.Error(), "--allow-breaking") {
		t.Fatalf("expected breaking guard rejection, got %v", err)
	}
	// Verify zero mutations occurred on blocked apply
	if comps, _ := eng.ListComponents(ctx, "default"); len(comps) != 2 {
		t.Fatalf("blocked breaking apply mutated components: got %d", len(comps))
	}

	// 6. With AllowBreaking: true + Prune: true, updates articles (dropping outer_card ref) then deletes outer_card BEFORE inner_badge!
	pruneRes, err := schemasync.Apply(ctx, target, pruned, schemasync.ApplyOptions{
		Prune:         true,
		AllowBreaking: true,
	})
	if err != nil {
		t.Fatalf("Apply with Prune + AllowBreaking: %v", err)
	}
	if pruneRes.Applied != 3 {
		t.Fatalf("expected 3 ops (update articles, delete outer_card, delete inner_badge), got %d", pruneRes.Applied)
	}
	if comps, _ := eng.ListComponents(ctx, "default"); len(comps) != 0 {
		t.Fatalf("expected 0 components after prune, got %d", len(comps))
	}

	// 7. Site metadata guards: wrong site slug refused; omitted baseUrl/instruction NOT cleared; explicit null clears!
	wrongSite := schemasync.SchemaFile{
		Format:        schemasync.FormatName,
		FormatVersion: schemasync.FormatVersion,
		Site:          &schemasync.SiteSpec{Slug: "wrong-site", Name: "Oops"},
	}
	if _, err := schemasync.Apply(ctx, target, wrongSite, schemasync.ApplyOptions{}); err == nil || !strings.Contains(err.Error(), "targets site") {
		t.Fatalf("expected wrong-site refusal, got %v", err)
	}
	omittedSite, err := schemasync.ParseSchemaFile([]byte(`{"format":"overtcms-schema","formatVersion":1,"site":{"slug":"default","name":"Renamed Hub"},"components":[],"postTypes":[]}`))
	if err != nil {
		t.Fatalf("ParseSchemaFile omittedSite: %v", err)
	}
	if _, err := schemasync.Apply(ctx, target, omittedSite, schemasync.ApplyOptions{}); err != nil {
		t.Fatalf("Apply omittedSite: %v", err)
	}
	siteAfterOmit, err := eng.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("GetSite: %v", err)
	}
	if siteAfterOmit.BaseURL != "https://docs.example.com" || siteAfterOmit.Instruction != "Write concisely." {
		t.Fatalf("omitted baseUrl/instruction were cleared! got baseUrl=%q instruction=%q", siteAfterOmit.BaseURL, siteAfterOmit.Instruction)
	}
	explicitNull, err := schemasync.ParseSchemaFile([]byte(`{"format":"overtcms-schema","formatVersion":1,"site":{"slug":"default","baseUrl":null,"instruction":null},"components":[],"postTypes":[]}`))
	if err != nil {
		t.Fatalf("ParseSchemaFile explicitNull: %v", err)
	}
	if _, err := schemasync.Apply(ctx, target, explicitNull, schemasync.ApplyOptions{}); err != nil {
		t.Fatalf("Apply explicitNull: %v", err)
	}
	siteAfterNull, err := eng.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("GetSite after null: %v", err)
	}
	if siteAfterNull.BaseURL != "" || siteAfterNull.Instruction != "" {
		t.Fatalf("expected explicit null to clear baseUrl/instruction, got baseUrl=%q instruction=%q", siteAfterNull.BaseURL, siteAfterNull.Instruction)
	}
}

func TestSchemaSyncHTTPTargetEndToEnd(t *testing.T) {
	ctx := context.Background()
	eng := newSyncTestEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Owner"}

	keyRes, err := eng.CreateAPIKey(ctx, "default", actor, core.CreateAPIKeyInput{
		Name:   "schema-ci",
		Preset: auth.PresetSchemaAdmin,
	})
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	srv := httptest.NewServer(agent.NewRouter(eng, nil))
	defer srv.Close()

	httpTarget, err := schemasync.NewHTTPTarget(srv.URL, keyRes.PlaintextKey, "default")
	if err != nil {
		t.Fatalf("NewHTTPTarget: %v", err)
	}

	desired := schemasync.SchemaFile{
		Format:        schemasync.FormatName,
		FormatVersion: schemasync.FormatVersion,
		Components: []schemasync.ComponentSpec{
			{
				Slug:  "callout",
				Label: "Callout",
				Fields: []schema.FieldDefinition{
					{Key: "text", Label: "Text", Type: schema.FieldTypeString, Required: true},
				},
			},
		},
		PostTypes: []schemasync.PostTypeSpec{
			{
				Slug:         "notes",
				SingularName: "Note",
				PluralName:   "Notes",
				Kind:         schema.PostTypeKindCollection,
				Fields: []schema.FieldDefinition{
					{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
				},
			},
		},
	}

	// Create over HTTP
	res1, err := schemasync.Apply(ctx, httpTarget, desired, schemasync.ApplyOptions{})
	if err != nil {
		t.Fatalf("HTTPTarget Apply create: %v", err)
	}
	if res1.Applied != 2 {
		t.Fatalf("expected 2 applied ops, got %d", res1.Applied)
	}

	// Prune over HTTP
	empty := schemasync.SchemaFile{
		Format:        schemasync.FormatName,
		FormatVersion: schemasync.FormatVersion,
		Components:    []schemasync.ComponentSpec{},
		PostTypes:     []schemasync.PostTypeSpec{},
	}
	res2, err := schemasync.Apply(ctx, httpTarget, empty, schemasync.ApplyOptions{Prune: true, AllowBreaking: true})
	if err != nil {
		t.Fatalf("HTTPTarget Apply prune: %v", err)
	}
	if res2.Applied != 2 {
		t.Fatalf("expected 2 pruned ops, got %d", res2.Applied)
	}

	// Revert (re-create exact same schema over HTTP!) — verifies fingerprint-scoped Idempotency-Key does NOT replay stale 201!
	res3, err := schemasync.Apply(ctx, httpTarget, desired, schemasync.ApplyOptions{})
	if err != nil {
		t.Fatalf("HTTPTarget Apply revert re-create: %v", err)
	}
	if res3.Applied != 2 {
		t.Fatalf("expected 2 re-created ops, got %d", res3.Applied)
	}
	pts, err := eng.ListPostTypes(ctx, "default")
	if err != nil || len(pts) != 1 || pts[0].Slug != "notes" {
		t.Fatalf("expected 'notes' post type recreated after revert, got %+v (err=%v)", pts, err)
	}

	// Site-only edit repeated after manual revert MUST NOT hit a stale 24h idempotency replay!
	siteEditA, _ := schemasync.ParseSchemaFile([]byte(`{"format":"overtcms-schema","formatVersion":1,"site":{"slug":"default","name":"Site A"},"components":[{"slug":"callout","label":"Callout","fields":[{"key":"text","label":"Text","type":"string","required":true}]}],"postTypes":[{"slug":"notes","singularName":"Note","pluralName":"Notes","kind":"collection","fields":[{"key":"title","label":"Title","type":"string","required":true}]}]}`))
	siteEditB, _ := schemasync.ParseSchemaFile([]byte(`{"format":"overtcms-schema","formatVersion":1,"site":{"slug":"default","name":"Site B"},"components":[{"slug":"callout","label":"Callout","fields":[{"key":"text","label":"Text","type":"string","required":true}]}],"postTypes":[{"slug":"notes","singularName":"Note","pluralName":"Notes","kind":"collection","fields":[{"key":"title","label":"Title","type":"string","required":true}]}]}`))
	if _, err := schemasync.Apply(ctx, httpTarget, siteEditA, schemasync.ApplyOptions{}); err != nil {
		t.Fatalf("Apply siteEditA (1st): %v", err)
	}
	if _, err := schemasync.Apply(ctx, httpTarget, siteEditB, schemasync.ApplyOptions{}); err != nil {
		t.Fatalf("Apply siteEditB: %v", err)
	}
	if _, err := schemasync.Apply(ctx, httpTarget, siteEditA, schemasync.ApplyOptions{}); err != nil {
		t.Fatalf("Apply siteEditA (2nd): %v", err)
	}
	if s, _ := eng.GetSite(ctx, "default"); s.Name != "Site A" {
		t.Fatalf("repeated site edit was replayed without applying; got name=%q", s.Name)
	}
}

func TestParseSchemaFileRejectsNullAndLocaleCasingConverges(t *testing.T) {
	for _, raw := range []string{"null", "[]", "   ", "123", `"str"`} {
		if _, err := schemasync.ParseSchemaFile([]byte(raw)); err == nil {
			t.Fatalf("expected ParseSchemaFile(%s) to fail", raw)
		}
	}

	current := core.SiteSchemaContract{
		Site: core.SiteSchemaInfo{
			Slug:          "default",
			Name:          "Site",
			DefaultLocale: "en-US",
			Locales:       []string{"en-US", "fr"},
		},
	}
	desired := schemasync.SchemaFile{
		Format:        schemasync.FormatName,
		FormatVersion: schemasync.FormatVersion,
		Site: &schemasync.SiteSpec{
			Slug:          "default",
			Name:          "Site",
			DefaultLocale: "EN-us",
			Locales:       []string{"en-US", "EN-us", "fr", "FR"},
		},
	}
	plan, err := schemasync.ComputePlan(current, desired, schemasync.PlanOptions{})
	if err != nil {
		t.Fatalf("ComputePlan: %v", err)
	}
	if len(plan.Operations) != 0 {
		t.Fatalf("expected case-insensitive locale dedup & defaultLocale convergence with 0 ops, got %+v", plan.Operations)
	}

	// When locales is omitted in desired file, defaultLocale still canonicalizes against current locales.
	desiredDefaultOnly := schemasync.SchemaFile{
		Format:        schemasync.FormatName,
		FormatVersion: schemasync.FormatVersion,
		Site: &schemasync.SiteSpec{
			Slug:          "default",
			Name:          "Site",
			DefaultLocale: "EN-us",
		},
	}
	plan2, err := schemasync.ComputePlan(current, desiredDefaultOnly, schemasync.PlanOptions{})
	if err != nil {
		t.Fatalf("ComputePlan default-only: %v", err)
	}
	if len(plan2.Operations) != 0 {
		t.Fatalf("expected defaultLocale-only casing convergence with 0 ops, got %+v", plan2.Operations)
	}
}
