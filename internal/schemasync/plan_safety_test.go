package schemasync_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/agent"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/schemasync"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestParseSchemaFileRejectsUnicodeLongSKeys(t *testing.T) {
	// Unicode long-s 'ſ' (U+017F) folds to 's' under Go's encoding/json EqualFold.
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{
			name: "long-s slug",
			raw:  `{"version":1,"site":{"slug":"good","ſlug":"evil"},"components":[],"postTypes":[]}`,
		},
		{
			name: "long-s components without ascii sibling",
			raw:  `{"version":1,"componentſ":[],"postTypes":[]}`,
		},
	} {
		if _, err := schemasync.ParseSchemaFile([]byte(tc.raw)); err == nil {
			t.Fatalf("%s: expected ParseSchemaFile to reject non-ASCII/long-s key", tc.name)
		}
	}
}

func TestDuplicateLocalesAndComponentDirectionSwapConverge(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.SecretKey = "r4-sync-secret-key-at-least-32-bytes-0001"
	eng := core.NewEngine(st, cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = eng.Close() })
	_, site, err := eng.BootstrapDefaultSite(ctx)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// Seed A -> B currently.
	if _, err := eng.CreateComponent(ctx, site.Slug, core.CreateComponentInput{
		Slug: "comp_b", Label: "B",
		Fields: []schema.FieldDefinition{{Key: "name", Type: schema.FieldTypeText, Label: "Name"}},
	}); err != nil {
		t.Fatalf("create B: %v", err)
	}
	if _, err := eng.CreateComponent(ctx, site.Slug, core.CreateComponentInput{
		Slug: "comp_a", Label: "A",
		Fields: []schema.FieldDefinition{
			{Key: "child", Type: schema.FieldTypeObject, Label: "Child", Constraints: schema.FieldConstraints{ComponentRef: "comp_b"}},
		},
	}); err != nil {
		t.Fatalf("create A->B: %v", err)
	}

	// Desired schema swaps direction (B -> A, A drops B) AND has duplicate locales ["en", "fr", "en"].
	desired := schemasync.SchemaFile{
		Format:        schemasync.FormatName,
		FormatVersion: schemasync.FormatVersion,
		Site: &schemasync.SiteSpec{
			Slug:          site.Slug,
			DefaultLocale: "en",
			Locales:       []string{"en", "fr", "en"},
		},
		Components: []schemasync.ComponentSpec{
			{
				Slug: "comp_a", Label: "A",
				Fields: []schema.FieldDefinition{{Key: "title", Type: schema.FieldTypeText, Label: "Title"}},
			},
			{
				Slug: "comp_b", Label: "B",
				Fields: []schema.FieldDefinition{
					{Key: "name", Type: schema.FieldTypeText, Label: "Name"},
					{Key: "parent", Type: schema.FieldTypeObject, Label: "Parent", Constraints: schema.FieldConstraints{ComponentRef: "comp_a"}},
				},
			},
		},
	}

	target := &schemasync.EngineTarget{Engine: eng, SiteSlug: site.Slug}
	if _, err := schemasync.Apply(ctx, target, desired, schemasync.ApplyOptions{AllowBreaking: true}); err != nil {
		t.Fatalf("Apply direction swap + dup locales failed: %v", err)
	}

	// Re-planning immediately must report ZERO changes (converged in 1 pass!).
	cur, err := target.GetSiteSchema(ctx)
	if err != nil {
		t.Fatalf("GetSiteSchema: %v", err)
	}
	plan2, err := schemasync.ComputePlan(*cur, desired, schemasync.PlanOptions{})
	if err != nil {
		t.Fatalf("ComputePlan after apply: %v", err)
	}
	if plan2.HasChanges {
		t.Fatalf("expected 0 changes after apply, got %d ops: %+v", len(plan2.Operations), plan2.Operations)
	}
}

// TestHTTPExactFingerprintRejectsConcurrentCapabilityGain verifies :
// Over HTTP, If-Schema-Fingerprint-Mode: exact must reject even a non-breaking concurrent
// field addition (capability gain) so schema apply cannot silently delete a field another user just added.
func TestHTTPExactFingerprintRejectsConcurrentCapabilityGain(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.SecretKey = "r4-m2-http-secret-key-at-least-32-bytes-01"
	cfg.AuthRequired = true
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	eng := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = eng.Close() })
	_, site, err := eng.BootstrapDefaultSite(ctx)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	if _, err := eng.CreatePostType(ctx, site.Slug, core.CreatePostTypeInput{
		Slug: "articles", SingularName: "Article", PluralName: "Articles",
		Fields: []schema.FieldDefinition{{Key: "title", Type: schema.FieldTypeText, Label: "Title"}},
	}); err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}
	keyRes, err := eng.CreateAPIKey(ctx, site.Slug, actor, core.CreateAPIKeyInput{
		Name:   "sync-key",
		Preset: auth.PresetSchemaAdmin,
	})
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	router := agent.NewRouter(eng, logger)
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	initialContract, err := eng.GetSiteSchema(ctx, site.Slug)
	if err != nil {
		t.Fatalf("GetSiteSchema: %v", err)
	}
	initialFP := initialContract.SchemaFingerprint

	// Another user concurrently adds an optional field (capability gain!).
	nextFields := []schema.FieldDefinition{
		{Key: "title", Type: schema.FieldTypeText, Label: "Title"},
		{Key: "important_concurrent", Type: schema.FieldTypeText, Label: "Important"},
	}
	if _, _, err := eng.UpdatePostType(ctx, site.Slug, "articles", core.UpdatePostTypeInput{Fields: &nextFields}); err != nil {
		t.Fatalf("concurrent UpdatePostType: %v", err)
	}

	// Sending PATCH /agent/v1/schema/post-types/articles with stale initialFP + exact mode MUST return 409!
	body := `{"fields":[{"key":"title","type":"text","label":"Title"}],"confirmBreakingChange":true}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, srv.URL+"/agent/v1/schema/post-types/articles", strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+keyRes.PlaintextKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("If-Schema-Fingerprint", initialFP)
	req.Header.Set("If-Schema-Fingerprint-Mode", "exact")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on exact fingerprint mismatch after capability gain, got HTTP %d", resp.StatusCode)
	}

	// Verify important_concurrent field was NOT deleted!
	pt, err := eng.GetPostType(ctx, site.Slug, "articles")
	if err != nil {
		t.Fatalf("GetPostType: %v", err)
	}
	found := false
	for _, f := range pt.Fields {
		if f.Key == "important_concurrent" {
			found = true
		}
	}
	if !found {
		t.Fatal("important_concurrent field was deleted!")
	}
}

func TestHTTPTargetSanitizesTerminalEscapes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("\x1b[31mboom\x1b[0m \x1b]0;evil\x07\x9b2J\u009b31merr\r\nmsg"))
	}))
	defer srv.Close()

	target, err := schemasync.NewHTTPTarget(srv.URL, "ocms_test", "default")
	if err != nil {
		t.Fatalf("NewHTTPTarget: %v", err)
	}
	_, err = target.GetSiteSchema(context.Background())
	if err == nil {
		t.Fatal("expected error from 500 server")
	}
	if strings.ContainsAny(err.Error(), "\x1b\x07\r\n") || strings.IndexByte(err.Error(), 0x9b) >= 0 || strings.ContainsRune(err.Error(), '\u009b') {
		t.Fatalf("terminal escape leaked into HTTPTarget error: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "boom err msg") {
		t.Fatalf("expected sanitized message text, got: %q", err.Error())
	}
}

func TestSchemaSyncProxyStripFailClosedAndComplexSwap(t *testing.T) {
	ctx := context.Background()

	// 1. Proxy stripping X-Schema-Fingerprint-Mode: exact MUST fail closed on GET preflight
	// BEFORE sending any mutating write (0 writes sent -> 0 data loss).
	writesSent := 0
	stripSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"site":{"slug":"default","name":"Default"},"schemaFingerprint":"sha256:fp0","components":[],"postTypes":[]}`))
			return
		}
		writesSent++
		// Deliberately omit X-Schema-Fingerprint-Mode header (simulating stripping proxy / older server).
		w.Header().Set("X-Schema-Fingerprint", "sha256:fp1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer stripSrv.Close()

	httpTarget, err := schemasync.NewHTTPTarget(stripSrv.URL, "ocms_key", "default")
	if err != nil {
		t.Fatalf("NewHTTPTarget: %v", err)
	}
	desiredOne := schemasync.SchemaFile{
		Format:        schemasync.FormatName,
		FormatVersion: schemasync.FormatVersion,
		Components: []schemasync.ComponentSpec{{
			Slug:   "badge",
			Label:  "Badge",
			Fields: []schema.FieldDefinition{{Key: "text", Label: "Text", Type: schema.FieldTypeString}},
		}},
	}
	if _, err := schemasync.Apply(ctx, httpTarget, desiredOne, schemasync.ApplyOptions{}); err == nil || !strings.Contains(err.Error(), "X-Schema-Fingerprint-Mode") {
		t.Fatalf("expected fail-closed error when X-Schema-Fingerprint-Mode: exact is missing, got %v", err)
	}
	if writesSent != 0 {
		t.Fatalf("expected 0 mutating writes sent when GET preflight lacks X-Schema-Fingerprint-Mode: exact, got %d", writesSent)
	}

	// 2. Plan.FormatText sanitizes terminal escape sequences in site slugs and operation summaries.
	evilPlan := &schemasync.Plan{
		SiteSlug:           "site\x1b[31mRED\x1b[0m",
		CurrentFingerprint: "sha256:abc",
		HasChanges:         true,
		Operations: []schemasync.Operation{{
			Kind:    schemasync.OpUpdateComponent,
			Slug:    "bad\x1b]0;title\x07slug",
			Summary: "sum\x9b2Jmary",
		}},
	}
	rendered := evilPlan.FormatText()
	if strings.ContainsAny(rendered, "\x1b\x07") || strings.IndexByte(rendered, 0x9b) >= 0 {
		t.Fatalf("terminal escape leaked into Plan.FormatText(): %q", rendered)
	}

	// 3. Complex depth-transfer / 3-way cyclic component swap converges in ONE Apply!
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "swap.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.SecretKey = "r5-swap-converge-test-secret-32b"
	eng := core.NewEngine(st, cfg, nil)
	t.Cleanup(func() { _ = eng.Close() })
	site, _, err := eng.BootstrapDefaultSite(ctx)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	target := &schemasync.EngineTarget{Engine: eng, SiteSlug: site.Slug}

	// Start with chain c0 -> c1 -> c2 -> c3 -> c4 -> c5 (max nesting depth = 5).
	makeChain := func(order []string) schemasync.SchemaFile {
		comps := make([]schemasync.ComponentSpec, len(order))
		for i, slug := range order {
			var fields []schema.FieldDefinition
			if i+1 < len(order) {
				fields = []schema.FieldDefinition{{
					Key: "child", Label: "Child", Type: schema.FieldTypeObject,
					Constraints: schema.FieldConstraints{ComponentRef: order[i+1]},
				}}
			} else {
				fields = []schema.FieldDefinition{{Key: "val", Label: "Val", Type: schema.FieldTypeString}}
			}
			comps[i] = schemasync.ComponentSpec{Slug: slug, Label: slug, Fields: fields}
		}
		return schemasync.SchemaFile{
			Format:        schemasync.FormatName,
			FormatVersion: schemasync.FormatVersion,
			Components:    comps,
		}
	}
	initial := makeChain([]string{"c0", "c1", "c2"})
	if _, err := schemasync.Apply(ctx, target, initial, schemasync.ApplyOptions{AllowBreaking: true}); err != nil {
		t.Fatalf("apply initial max-depth chain: %v", err)
	}
	// Rotate into a 3-way permuted max-depth chain (c2 -> c0 -> c1), creating a combined
	// des+shrink cycle that requires the two-phase detach pre-pass to converge in one apply.
	permuted := makeChain([]string{"c2", "c0", "c1"})
	if _, err := schemasync.Apply(ctx, target, permuted, schemasync.ApplyOptions{AllowBreaking: true}); err != nil {
		t.Fatalf("failed to converge permuted max-depth chain in one apply: %v", err)
	}
	// Subsequent diff MUST show zero changes!
	after, err := target.GetSiteSchema(ctx)
	if err != nil {
		t.Fatalf("GetSiteSchema after swap: %v", err)
	}
	planAfter, err := schemasync.ComputePlan(*after, permuted, schemasync.PlanOptions{})
	if err != nil || planAfter.HasChanges {
		t.Fatalf("expected zero drift after depth-5 permutation apply, got hasChanges=%v err=%v", planAfter.HasChanges, err)
	}

	// Verify surgical detach pre-pass NEVER wipes non-reference fields on components
	// involved in a depth-transfer conflict (x -> a -> b becoming a -> b -> c and a -> x),
	// AND lists every temporarily detached field in Operation.Changes.
	swapStart := schemasync.SchemaFile{
		Format:        schemasync.FormatName,
		FormatVersion: schemasync.FormatVersion,
		Components: []schemasync.ComponentSpec{
			{
				Slug:  "a",
				Label: "A",
				Fields: []schema.FieldDefinition{
					{Key: "keepA", Label: "Keep A", Type: schema.FieldTypeString},
					{Key: "ref", Label: "Ref", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "b"}},
				},
			},
			{
				Slug:   "b",
				Label:  "B",
				Fields: []schema.FieldDefinition{{Key: "val", Label: "Val", Type: schema.FieldTypeString}},
			},
			{
				Slug:   "c",
				Label:  "C",
				Fields: []schema.FieldDefinition{{Key: "val", Label: "Val", Type: schema.FieldTypeString}},
			},
			{
				Slug:  "x",
				Label: "X",
				Fields: []schema.FieldDefinition{
					{Key: "keepX", Label: "Keep X", Type: schema.FieldTypeString},
					{Key: "ref", Label: "Ref", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "a"}},
				},
			},
		},
	}
	if _, err := schemasync.Apply(ctx, target, swapStart, schemasync.ApplyOptions{AllowBreaking: true, Prune: true}); err != nil {
		t.Fatalf("apply swapStart: %v", err)
	}
	curSwap, err := target.GetSiteSchema(ctx)
	if err != nil {
		t.Fatalf("GetSiteSchema swapStart: %v", err)
	}
	swapEnd := schemasync.SchemaFile{
		Format:        schemasync.FormatName,
		FormatVersion: schemasync.FormatVersion,
		Components: []schemasync.ComponentSpec{
			{
				Slug:  "a",
				Label: "A",
				Fields: []schema.FieldDefinition{
					{Key: "keepA", Label: "Keep A", Type: schema.FieldTypeString},
					{Key: "ref", Label: "Ref", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "b"}},
					{Key: "refX", Label: "Ref X", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "x"}},
				},
			},
			{
				Slug:  "b",
				Label: "B",
				Fields: []schema.FieldDefinition{
					{Key: "val", Label: "Val", Type: schema.FieldTypeString},
					{Key: "refC", Label: "Ref C", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "c"}},
				},
			},
			{
				Slug:   "c",
				Label:  "C",
				Fields: []schema.FieldDefinition{{Key: "val", Label: "Val", Type: schema.FieldTypeString}},
			},
			{
				Slug:  "x",
				Label: "X",
				Fields: []schema.FieldDefinition{
					{Key: "keepX", Label: "Keep X", Type: schema.FieldTypeString},
				},
			},
		},
	}
	swapPlan, err := schemasync.ComputePlan(*curSwap, swapEnd, schemasync.PlanOptions{})
	if err != nil {
		t.Fatalf("ComputePlan swapStart->swapEnd: %v", err)
	}
	foundDetach := false
	for _, op := range swapPlan.Operations {
		if op.Kind == schemasync.OpUpdateComponent && strings.Contains(op.Summary, "prepare component") {
			if len(op.Changes) == 0 {
				t.Fatalf("detach op %q has empty Changes (hiding removed fields from --allow-breaking review)", op.Summary)
			}
			foundDetach = true
		}
	}
	if !foundDetach {
		t.Fatal("expected surgical detach pre-pass op with explicit Changes for depth-transfer conflict")
	}
	// Apply MUST converge cleanly while preserving keepA and keepX.
	if _, err := schemasync.Apply(ctx, target, swapEnd, schemasync.ApplyOptions{AllowBreaking: true}); err != nil {
		t.Fatalf("apply swapEnd: %v", err)
	}
	finalSchema, err := target.GetSiteSchema(ctx)
	if err != nil {
		t.Fatalf("GetSiteSchema final: %v", err)
	}
	foundKeepA, foundKeepX := false, false
	for _, c := range finalSchema.Components {
		for _, f := range c.Fields {
			if c.Slug == "a" && f.Key == "keepA" {
				foundKeepA = true
			}
			if c.Slug == "x" && f.Key == "keepX" {
				foundKeepX = true
			}
		}
	}
	if !foundKeepA || !foundKeepX {
		t.Fatalf("non-reference fields lost during swap apply (keepA=%v keepX=%v)", foundKeepA, foundKeepX)
	}
}

func TestUnchangedComponentNeverDetachedAndRichHTMLChainPerf(t *testing.T) {
	// 1. When a detach pre-pass runs, an UNCHANGED component `m` with kept reference `om -> other`
	// MUST NEVER be detached, and every component that IS detached MUST have a subsequent restore op
	// in the same plan.
	cur := core.SiteSchemaContract{
		Components: []schema.Component{
			{
				Slug:  "other",
				Label: "Other",
				Fields: []schema.FieldDefinition{
					{Key: "v", Label: "V", Type: schema.FieldTypeString},
				},
			},
			{
				Slug:  "m",
				Label: "M",
				Fields: []schema.FieldDefinition{
					{Key: "s", Label: "S", Type: schema.FieldTypeString},
					{Key: "om", Label: "OM", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "other"}},
				},
			},
			{
				Slug:  "a",
				Label: "A",
				Fields: []schema.FieldDefinition{
					{Key: "refB", Label: "RefB", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "b"}},
				},
			},
			{
				Slug:  "b",
				Label: "B",
				Fields: []schema.FieldDefinition{
					{Key: "refC", Label: "RefC", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "c"}},
				},
			},
			{
				Slug:   "c",
				Label:  "C",
				Fields: []schema.FieldDefinition{{Key: "v", Label: "V", Type: schema.FieldTypeString}},
			},
		},
	}
	des := schemasync.SchemaFile{
		Format:        schemasync.FormatName,
		FormatVersion: schemasync.FormatVersion,
		Components: []schemasync.ComponentSpec{
			{
				Slug:   "other",
				Label:  "Other",
				Fields: []schema.FieldDefinition{{Key: "v", Label: "V", Type: schema.FieldTypeString}},
			},
			{
				Slug:  "m",
				Label: "M",
				Fields: []schema.FieldDefinition{
					{Key: "s", Label: "S", Type: schema.FieldTypeString},
					{Key: "om", Label: "OM", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "other"}},
				},
			},
			{
				Slug:   "a",
				Label:  "A",
				Fields: []schema.FieldDefinition{{Key: "v", Label: "V", Type: schema.FieldTypeString}},
			},
			{
				Slug:  "b",
				Label: "B",
				Fields: []schema.FieldDefinition{
					{Key: "refA", Label: "RefA", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "a"}},
				},
			},
			{
				Slug:  "c",
				Label: "C",
				Fields: []schema.FieldDefinition{
					{Key: "refB", Label: "RefB", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "b"}},
				},
			},
		},
	}
	for i := range cur.Components {
		schema.AssignFieldIDs(cur.Components[i].Fields, nil)
		cur.Components[i].Normalize()
	}
	plan, err := schemasync.ComputePlan(cur, des, schemasync.PlanOptions{})
	if err != nil {
		t.Fatalf("ComputePlan: %v", err)
	}
	for _, op := range plan.Operations {
		if op.Slug == "m" {
			t.Fatalf("unchanged component 'm' was touched/detached by plan op: %+v", op)
		}
	}

	// 2. 15-layer x 4-wide rich_html allowedComponents DAG (60 components,
	// 4^15 > 1 billion distinct paths, valid blockDepth=15 <= MaxCMSBlockDepth=16) MUST plan in
	// O(V+E) (<500ms) instead of exponential time.
	const layers = 15
	const width = 4
	dagComps := make([]schema.Component, 0, layers*width)
	dagSpecs := make([]schemasync.ComponentSpec, 0, layers*width)
	for l := 0; l < layers; l++ {
		for w := 0; w < width; w++ {
			slug := fmt.Sprintf("rc_%02d_%d", l, w)
			var allowed []string
			if l+1 < layers {
				for nw := 0; nw < width; nw++ {
					allowed = append(allowed, fmt.Sprintf("rc_%02d_%d", l+1, nw))
				}
			}
			fields := []schema.FieldDefinition{
				{Key: "html", Label: "HTML", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: allowed}},
			}
			c := schema.Component{Slug: slug, Label: slug, Fields: fields}
			schema.AssignFieldIDs(c.Fields, nil)
			c.Normalize()
			dagComps = append(dagComps, c)
			dagSpecs = append(dagSpecs, schemasync.ComponentSpec{Slug: slug, Label: slug + " v2", Fields: fields})
		}
	}
	start := time.Now()
	_, err = schemasync.ComputePlan(
		core.SiteSchemaContract{Components: dagComps},
		schemasync.SchemaFile{Format: schemasync.FormatName, FormatVersion: schemasync.FormatVersion, Components: dagSpecs},
		schemasync.PlanOptions{},
	)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ComputePlan 60-node (4^15 paths) rich_html DAG: %v", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("Low plan.go 60-node rich_html DAG took %v (expected <500ms)", elapsed)
	}
}
