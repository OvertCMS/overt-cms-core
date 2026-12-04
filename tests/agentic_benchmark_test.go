package tests_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/agent"
	"github.com/OvertCMS/overt-cms-core/internal/plane/delivery"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/postgres"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

type benchFixture struct {
	engine   *core.Engine
	actor    domain.Actor
	siteSlug string
	apiKey   string
	backend  string
}

func newAgenticBenchFixture(b *testing.B) *benchFixture {
	b.Helper()
	ctx := context.Background()
	tmp := b.TempDir()

	var (
		st      store.Store
		backend string
		err     error
	)
	if pgDSN := strings.TrimSpace(os.Getenv("OVERTCMS_BENCH_POSTGRES_DSN")); pgDSN != "" {
		backend = "postgres"
		pgStore, openErr := postgres.Open(ctx, pgDSN)
		if openErr != nil {
			b.Fatalf("open postgres bench store: %v", openErr)
		}
		if migErr := pgStore.Migrate(ctx); migErr != nil {
			_ = pgStore.Close()
			b.Fatalf("migrate postgres bench store: %v", migErr)
		}
		// Clean tables between benchmarks on a dedicated throwaway bench DB.
		if _, truncErr := pgStore.Pool().Exec(ctx, `
			TRUNCATE TABLE
				audit_logs, outbox_events, entry_versions, entry_field_index,
				entry_references, entry_media_refs, entry_unique_values, redirects,
				preview_tokens, entries, post_type_schema_versions, post_types,
				components, site_schema_versions, api_keys, operations, sites, organizations
			CASCADE
		`); truncErr != nil {
			_ = pgStore.Close()
			b.Fatalf("truncate postgres bench tables: %v", truncErr)
		}
		st = pgStore
		b.Cleanup(func() { _ = pgStore.Close() })
	} else {
		backend = "sqlite"
		dbPath := filepath.Join(tmp, "bench.db")
		sqStore, openErr := sqlite.Open(ctx, dbPath)
		if openErr != nil {
			b.Fatalf("open sqlite bench store: %v", openErr)
		}
		if migErr := sqStore.Migrate(ctx); migErr != nil {
			_ = sqStore.Close()
			b.Fatalf("migrate sqlite bench store: %v", migErr)
		}
		st = sqStore
		b.Cleanup(func() { _ = sqStore.Close() })
	}

	cfg := config.Default()
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.AuthRequired = false
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	engine := core.NewEngine(st, cfg, logger)
	b.Cleanup(func() { _ = engine.Close() })

	_, site, err := engine.BootstrapDefaultSite(ctx)
	if err != nil {
		b.Fatalf("bootstrap default site: %v", err)
	}
	siteSlug := site.Slug

	actor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "bench_agent", Name: "Benchmark AI Agent"}

	// Create reusable components and realistic article schema.
	_, err = engine.CreateComponent(ctx, siteSlug, core.CreateComponentInput{
		Slug:  "callout",
		Label: "Callout",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "note", Label: "Note", Type: schema.FieldTypeText},
		},
	})
	if err != nil {
		b.Fatalf("create callout component: %v", err)
	}

	minWords := 5
	_, err = engine.CreatePostType(ctx, siteSlug, core.CreatePostTypeInput{
		Slug:            "articles",
		SingularName:    "Article",
		PluralName:      "Articles",
		Kind:            schema.PostTypeKindCollection,
		URLTemplate:     "/articles/{slug}",
		DisplayField:    "title",
		SlugSourceField: "title",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Filterable: true, Sortable: true, Constraints: schema.FieldConstraints{MinLength: schema.IntPtr(3), MaxLength: schema.IntPtr(200)}},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Filterable: true},
			{Key: "category", Label: "Category", Type: schema.FieldTypeSelect, Filterable: true, Constraints: schema.FieldConstraints{
				Options: []schema.SelectOption{{Value: "engineering"}, {Value: "ai"}, {Value: "product"}, {Value: "security"}},
			}},
			{Key: "summary", Label: "Summary", Type: schema.FieldTypeText, Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(600)}},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Required: true, Constraints: schema.FieldConstraints{
				MinWords:          &minWords,
				AllowedComponents: []string{"callout"},
			}},
			{Key: "readingMinutes", Label: "Reading Minutes", Type: schema.FieldTypeNumber, Filterable: true, Sortable: true, Constraints: schema.FieldConstraints{Integer: true}},
			{Key: "featured", Label: "Featured", Type: schema.FieldTypeBoolean, Filterable: true},
		},
	})
	if err != nil {
		b.Fatalf("create articles post type: %v", err)
	}

	keyRes, err := engine.CreateAPIKey(ctx, siteSlug, actor, core.CreateAPIKeyInput{
		Name:         "bench-full-agent",
		Preset:       auth.PresetSchemaAdmin,
		RateLimitRPM: 0,
	})
	if err != nil {
		b.Fatalf("create api key: %v", err)
	}

	return &benchFixture{
		engine:   engine,
		actor:    actor,
		siteSlug: siteSlug,
		apiKey:   keyRes.PlaintextKey,
		backend:  backend,
	}
}

func makeRealisticArticleData(i int, rev int) map[string]any {
	cats := []string{"engineering", "ai", "product", "security"}
	body := fmt.Sprintf(
		"<h2>Article %d Overview (Rev %d)</h2>"+
			"<p>OvertCMS validates every field, enforces HTML5 canonicalization, and tracks dual draft/published snapshots atomically for article %d.</p>"+
			"<ul><li>Deterministic schema contract</li><li>Optimistic concurrency control</li><li>Zero-N+1 delivery expansion</li></ul>"+
			`<cms-block type="callout" data-props='{"title":"Key Insight %d","note":"Benchmarked at revision %d."}'></cms-block>`+
			"<p>TARGET_CTA_PARAGRAPH: Upgrade your editorial pipeline today.</p>",
		i, rev, i, i, rev,
	)
	return map[string]any{
		"title":          fmt.Sprintf("Engineering Scale Article %04d Rev %d", i, rev),
		"slug":           fmt.Sprintf("article-%04d", i),
		"category":       cats[i%len(cats)],
		"summary":        fmt.Sprintf("Executive summary for article %04d at revision %d covering architecture and reliability.", i, rev),
		"body":           body,
		"readingMinutes": 4 + (i % 12),
		"featured":       i%5 == 0,
	}
}

func seedArticles(b *testing.B, fx *benchFixture, count int, publish bool) ([]string, []int) {
	b.Helper()
	ctx := context.Background()
	ids := make([]string, 0, count)
	versions := make([]int, 0, count)
	status := domain.EntryStatusDraft
	if publish {
		status = domain.EntryStatusPublished
	}
	for start := 0; start < count; start += core.MaxBatchItems {
		end := start + core.MaxBatchItems
		if end > count {
			end = count
		}
		items := make([]core.BatchEntryItem, 0, end-start)
		for i := start; i < end; i++ {
			items = append(items, core.BatchEntryItem{
				Op:     "create",
				Status: status,
				Data:   makeRealisticArticleData(i, 1),
			})
		}
		res, err := fx.engine.BatchEntries(ctx, fx.siteSlug, "articles", fx.actor, core.BatchEntriesInput{Items: items})
		if err != nil {
			b.Fatalf("seed BatchEntries(%d..%d): %v", start, end, err)
		}
		for _, r := range res.Results {
			if r.Error != nil {
				b.Fatalf("seed item %d error: %+v", r.Index, r.Error)
			}
			ids = append(ids, r.ID)
			versions = append(versions, r.Version)
		}
	}
	return ids, versions
}

// BenchmarkAgentic_1000Articles_Create measures creating 1,000 realistic articles
// via 20 agentic BatchEntries(50) calls with full HTML5 canonicalization, indexing,
// version history, outbox events, and audit logging.
func BenchmarkAgentic_1000Articles_Create(b *testing.B) {
	const totalArticles = 1000
	ctx := context.Background()

	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		fx := newAgenticBenchFixture(b)
		batches := make([][]core.BatchEntryItem, 0, totalArticles/core.MaxBatchItems)
		for start := 0; start < totalArticles; start += core.MaxBatchItems {
			items := make([]core.BatchEntryItem, 0, core.MaxBatchItems)
			for i := start; i < start+core.MaxBatchItems; i++ {
				items = append(items, core.BatchEntryItem{
					Op:     "create",
					Status: domain.EntryStatusDraft,
					Data:   makeRealisticArticleData(i, 1),
				})
			}
			batches = append(batches, items)
		}
		b.StartTimer()

		t0 := time.Now()
		for _, items := range batches {
			res, err := fx.engine.BatchEntries(ctx, fx.siteSlug, "articles", fx.actor, core.BatchEntriesInput{Items: items})
			if err != nil {
				b.Fatalf("BatchEntries create: %v", err)
			}
			for _, r := range res.Results {
				if r.Error != nil {
					b.Fatalf("item error: %+v", r.Error)
				}
			}
		}
		elapsed := time.Since(t0)
		b.ReportMetric(float64(totalArticles)/elapsed.Seconds(), "articles/sec")
		b.ReportMetric(float64(elapsed.Milliseconds()), "ms/1000_articles")
	}
}

// BenchmarkAgentic_1000Articles_Patch measures updating 1,000 existing published articles
// via 20 agentic BatchEntries(50) PATCH calls with optimistic version locking and dual-snapshot isolation.
func BenchmarkAgentic_1000Articles_Patch(b *testing.B) {
	const totalArticles = 1000
	ctx := context.Background()
	fx := newAgenticBenchFixture(b)
	ids, versions := seedArticles(b, fx, totalArticles, true)

	rev := 1
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		rev++
		t0 := time.Now()
		for start := 0; start < totalArticles; start += core.MaxBatchItems {
			items := make([]core.BatchEntryItem, 0, core.MaxBatchItems)
			for i := start; i < start+core.MaxBatchItems; i++ {
				items = append(items, core.BatchEntryItem{
					Op:              "update",
					ID:              ids[i],
					ExpectedVersion: versions[i],
					Data: map[string]any{
						"title":          fmt.Sprintf("Engineering Scale Article %04d Rev %d", i, rev),
						"summary":        fmt.Sprintf("Updated summary for article %04d at revision %d.", i, rev),
						"readingMinutes": 5 + ((i + rev) % 15),
					},
					CommitMessage: "agentic bulk metadata refresh",
				})
			}
			res, err := fx.engine.BatchEntries(ctx, fx.siteSlug, "articles", fx.actor, core.BatchEntriesInput{Items: items})
			if err != nil {
				b.Fatalf("BatchEntries patch: %v", err)
			}
			for j, r := range res.Results {
				if r.Error != nil {
					b.Fatalf("patch item %d error: %+v", start+j, r.Error)
				}
				versions[start+j] = r.Version
			}
		}
		elapsed := time.Since(t0)
		b.ReportMetric(float64(totalArticles)/elapsed.Seconds(), "articles/sec")
		b.ReportMetric(float64(elapsed.Milliseconds()), "ms/1000_articles")
	}
}

// BenchmarkAgentic_1000Articles_BodyPatches measures surgical HTML bodyPatches across
// 1,000 rich articles (preserving <cms-block> integrity and re-canonicalizing HTML5).
func BenchmarkAgentic_1000Articles_BodyPatches(b *testing.B) {
	const totalArticles = 1000
	ctx := context.Background()
	fx := newAgenticBenchFixture(b)
	ids, versions := seedArticles(b, fx, totalArticles, false)

	oldMarker := "TARGET_CTA_PARAGRAPH: Upgrade your editorial pipeline today."
	rev := 0
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		rev++
		newMarker := fmt.Sprintf("TARGET_CTA_PARAGRAPH: Rev %d agent-updated CTA.", rev)
		t0 := time.Now()
		for start := 0; start < totalArticles; start += core.MaxBatchItems {
			items := make([]core.BatchEntryItem, 0, core.MaxBatchItems)
			for i := start; i < start+core.MaxBatchItems; i++ {
				items = append(items, core.BatchEntryItem{
					Op:              "update",
					ID:              ids[i],
					ExpectedVersion: versions[i],
					BodyPatches: map[string][]validate.BodyPatch{
						"body": {
							{
								Op:      validate.PatchOpReplaceExact,
								OldHTML: oldMarker,
								NewHTML: newMarker,
							},
						},
					},
					CommitMessage: "agentic surgical bodyPatch",
				})
			}
			res, err := fx.engine.BatchEntries(ctx, fx.siteSlug, "articles", fx.actor, core.BatchEntriesInput{Items: items})
			if err != nil {
				b.Fatalf("BatchEntries bodyPatches: %v", err)
			}
			for j, r := range res.Results {
				if r.Error != nil {
					b.Fatalf("bodyPatch item %d error: %+v", start+j, r.Error)
				}
				versions[start+j] = r.Version
			}
		}
		oldMarker = newMarker
		elapsed := time.Since(t0)
		b.ReportMetric(float64(totalArticles)/elapsed.Seconds(), "articles/sec")
		b.ReportMetric(float64(elapsed.Milliseconds()), "ms/1000_articles")
	}
}

// BenchmarkAgentic_1000Articles_Publish measures publishing 1,000 draft articles
// with full publish-mode validation, dual-snapshot promotion, outbox fan-out, and cache invalidation.
func BenchmarkAgentic_1000Articles_Publish(b *testing.B) {
	const totalArticles = 1000
	ctx := context.Background()
	fx := newAgenticBenchFixture(b)
	ids, versions := seedArticles(b, fx, totalArticles, false)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		t0 := time.Now()
		for start := 0; start < totalArticles; start += core.MaxBatchItems {
			items := make([]core.BatchEntryItem, 0, core.MaxBatchItems)
			for i := start; i < start+core.MaxBatchItems; i++ {
				items = append(items, core.BatchEntryItem{
					Op:              "publish",
					ID:              ids[i],
					ExpectedVersion: versions[i],
				})
			}
			res, err := fx.engine.BatchEntries(ctx, fx.siteSlug, "articles", fx.actor, core.BatchEntriesInput{Items: items})
			if err != nil {
				b.Fatalf("BatchEntries publish: %v", err)
			}
			for j, r := range res.Results {
				if r.Error != nil {
					b.Fatalf("publish item %d error: %+v", start+j, r.Error)
				}
				versions[start+j] = r.Version
			}
		}
		elapsed := time.Since(t0)
		b.ReportMetric(float64(totalArticles)/elapsed.Seconds(), "articles/sec")
		b.ReportMetric(float64(elapsed.Milliseconds()), "ms/1000_articles")
	}
}

// BenchmarkAgentic_1000Articles_ParallelPatch_8Workers measures 8 concurrent AI agent workers
// updating 1,000 disjoint articles in parallel batches of 50.
func BenchmarkAgentic_1000Articles_ParallelPatch_8Workers(b *testing.B) {
	const (
		totalArticles = 1000
		numWorkers    = 8
	)
	ctx := context.Background()
	fx := newAgenticBenchFixture(b)
	ids, versions := seedArticles(b, fx, totalArticles, true)

	rev := 1
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		rev++
		batchStarts := make(chan int, totalArticles/core.MaxBatchItems)
		for start := 0; start < totalArticles; start += core.MaxBatchItems {
			batchStarts <- start
		}
		close(batchStarts)

		var firstErr atomic.Value
		var wg sync.WaitGroup
		t0 := time.Now()
		for w := 0; w < numWorkers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for start := range batchStarts {
					items := make([]core.BatchEntryItem, 0, core.MaxBatchItems)
					for i := start; i < start+core.MaxBatchItems; i++ {
						items = append(items, core.BatchEntryItem{
							Op:              "update",
							ID:              ids[i],
							ExpectedVersion: versions[i],
							Data: map[string]any{
								"title":   fmt.Sprintf("Parallel Agent Article %04d Rev %d", i, rev),
								"summary": fmt.Sprintf("Parallel summary %04d rev %d", i, rev),
							},
						})
					}
					res, err := fx.engine.BatchEntries(ctx, fx.siteSlug, "articles", fx.actor, core.BatchEntriesInput{Items: items})
					if err != nil {
						firstErr.CompareAndSwap(nil, err)
						return
					}
					for j, r := range res.Results {
						if r.Error != nil {
							firstErr.CompareAndSwap(nil, fmt.Errorf("item %d: %s", start+j, r.Error.Message))
							return
						}
						versions[start+j] = r.Version
					}
				}
			}()
		}
		wg.Wait()
		if v := firstErr.Load(); v != nil {
			b.Fatalf("parallel patch failed: %v", v)
		}
		elapsed := time.Since(t0)
		b.ReportMetric(float64(totalArticles)/elapsed.Seconds(), "articles/sec")
		b.ReportMetric(float64(elapsed.Milliseconds()), "ms/1000_articles")
	}
}

// BenchmarkDeliveryHTTP_CachedHit_Parallel measures full-stack Delivery HTTP router
// throughput on warm L2 cache hits across all CPU cores.
func BenchmarkDeliveryHTTP_CachedHit_Parallel(b *testing.B) {
	fx := newAgenticBenchFixture(b)
	seedArticles(b, fx, 50, true)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	router := delivery.NewRouter(fx.engine, logger)

	// Warm the cache with one request.
	warmReq := httptest.NewRequest(http.MethodGet, "/delivery/v1/articles/article-0000", nil)
	warmRec := httptest.NewRecorder()
	router.ServeHTTP(warmRec, warmReq)
	if warmRec.Code != http.StatusOK {
		b.Fatalf("warm delivery GET failed: %d %s", warmRec.Code, warmRec.Body.String())
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodGet, "/delivery/v1/articles/article-0000", nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Errorf("unexpected status %d", rec.Code)
				return
			}
		}
	})
}

// BenchmarkDeliveryHTTP_ETag304_Parallel measures conditional If-None-Match 304 throughput.
func BenchmarkDeliveryHTTP_ETag304_Parallel(b *testing.B) {
	fx := newAgenticBenchFixture(b)
	seedArticles(b, fx, 10, true)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	router := delivery.NewRouter(fx.engine, logger)

	warmReq := httptest.NewRequest(http.MethodGet, "/delivery/v1/articles/article-0000", nil)
	warmRec := httptest.NewRecorder()
	router.ServeHTTP(warmRec, warmReq)
	etag := warmRec.Header().Get("ETag")
	if warmRec.Code != http.StatusOK || etag == "" {
		b.Fatalf("warm delivery GET failed: %d etag=%q", warmRec.Code, etag)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodGet, "/delivery/v1/articles/article-0000", nil)
			req.Header.Set("If-None-Match", etag)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotModified {
				b.Errorf("expected 304, got %d", rec.Code)
				return
			}
		}
	})
}

// BenchmarkDeliveryHTTP_UncachedCollectionQuery measures uncached filtered/sorted Delivery
// collection queries hitting the underlying SQLite or PostgreSQL store directly.
func BenchmarkDeliveryHTTP_UncachedCollectionQuery(b *testing.B) {
	fx := newAgenticBenchFixture(b)
	seedArticles(b, fx, 200, true)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	router := delivery.NewRouter(fx.engine, logger)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = fx.engine.DeliveryCache().InvalidateTags(context.Background(), []string{"type:articles"})
		req := httptest.NewRequest(http.MethodGet, "/delivery/v1/articles?filter[category]=engineering&sort=-readingMinutes&limit=20", nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("uncached delivery collection GET failed: %d %s", rec.Code, rec.Body.String())
		}
	}
}

// BenchmarkAgentic_SchemaAndLLMsTxt measures authenticated AI agent schema discovery
// (GET /llms.txt + GET /agent/v1/schema).
func BenchmarkAgentic_SchemaAndLLMsTxt(b *testing.B) {
	fx := newAgenticBenchFixture(b)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	router := agent.NewRouter(fx.engine, logger)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		req1 := httptest.NewRequest(http.MethodGet, "/llms.txt", nil)
		req1.Header.Set("Authorization", "Bearer "+fx.apiKey)
		rec1 := httptest.NewRecorder()
		router.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusOK {
			b.Fatalf("/llms.txt failed: %d", rec1.Code)
		}

		req2 := httptest.NewRequest(http.MethodGet, "/agent/v1/schema", nil)
		req2.Header.Set("Authorization", "Bearer "+fx.apiKey)
		rec2 := httptest.NewRecorder()
		router.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusOK {
			b.Fatalf("/agent/v1/schema failed: %d", rec2.Code)
		}
	}
}
