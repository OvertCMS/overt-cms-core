package postgres

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/storetest"
)

func TestPostgresStoreContract(t *testing.T) {
	dsn := os.Getenv("OVERTCMS_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("OVERTCMS_TEST_POSTGRES_DSN not set; skipping PostgreSQL contract test suite")
	}

	storetest.Run(t, func(t *testing.T) store.Store {
		t.Helper()
		st, err := Open(context.Background(), dsn)
		if err != nil {
			t.Fatalf("open postgres: %v", err)
		}
		t.Cleanup(func() {
			_ = st.Close()
		})
		return st
	})
}

func TestApplyPoolOptionsDefaults(t *testing.T) {
	cfg := &pgxpool.Config{}
	applyPoolOptions(cfg, PoolOptions{})

	if cfg.MaxConns != 20 {
		t.Fatalf("expected default MaxConns=20, got %d", cfg.MaxConns)
	}
	if cfg.MinConns != 0 {
		t.Fatalf("expected default MinConns=0, got %d", cfg.MinConns)
	}
	if cfg.MaxConnLifetime != 30*time.Minute {
		t.Fatalf("expected default MaxConnLifetime=30m, got %v", cfg.MaxConnLifetime)
	}
	if cfg.MaxConnIdleTime != 5*time.Minute {
		t.Fatalf("expected default MaxConnIdleTime=5m, got %v", cfg.MaxConnIdleTime)
	}
	if cfg.HealthCheckPeriod != time.Minute {
		t.Fatalf("expected default HealthCheckPeriod=1m, got %v", cfg.HealthCheckPeriod)
	}
}

func TestApplyPoolOptionsExplicitOverrides(t *testing.T) {
	cfg, err := pgxpool.ParseConfig("postgres://user:pass@127.0.0.1:5432/overtcms?pool_max_conns=8&pool_min_conns=1&pool_max_conn_lifetime=15m&pool_max_conn_idle_time=2m")
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}

	opts := PoolOptions{
		MaxConns:        50,
		MinConns:        10,
		MaxConnLifetime: 45 * time.Minute,
		MaxConnIdleTime: 12 * time.Minute,
	}
	applyPoolOptions(cfg, opts)

	if cfg.MaxConns != 50 {
		t.Fatalf("expected MaxConns=50, got %d", cfg.MaxConns)
	}
	if cfg.MinConns != 10 {
		t.Fatalf("expected MinConns=10, got %d", cfg.MinConns)
	}
	if cfg.MaxConnLifetime != 45*time.Minute {
		t.Fatalf("expected MaxConnLifetime=45m, got %v", cfg.MaxConnLifetime)
	}
	if cfg.MaxConnIdleTime != 12*time.Minute {
		t.Fatalf("expected MaxConnIdleTime=12m, got %v", cfg.MaxConnIdleTime)
	}
	if cfg.HealthCheckPeriod != time.Minute {
		t.Fatalf("expected HealthCheckPeriod=1m, got %v", cfg.HealthCheckPeriod)
	}
}

func TestApplyPoolOptionsPreservesDSNWhenZeroOrNegative(t *testing.T) {
	cfg, err := pgxpool.ParseConfig("postgres://user:pass@127.0.0.1:5432/overtcms?pool_max_conns=32&pool_min_conns=4&pool_max_conn_lifetime=40m&pool_max_conn_idle_time=9m&pool_health_check_period=2m")
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}

	applyPoolOptions(cfg, PoolOptions{
		MaxConns:        -5,
		MinConns:        -1,
		MaxConnLifetime: -time.Minute,
		MaxConnIdleTime: 0,
	})

	if cfg.MaxConns != 32 {
		t.Fatalf("expected preserved MaxConns=32, got %d", cfg.MaxConns)
	}
	if cfg.MinConns != 4 {
		t.Fatalf("expected preserved MinConns=4, got %d", cfg.MinConns)
	}
	if cfg.MaxConnLifetime != 40*time.Minute {
		t.Fatalf("expected preserved MaxConnLifetime=40m, got %v", cfg.MaxConnLifetime)
	}
	if cfg.MaxConnIdleTime != 9*time.Minute {
		t.Fatalf("expected preserved MaxConnIdleTime=9m, got %v", cfg.MaxConnIdleTime)
	}
	if cfg.HealthCheckPeriod != 2*time.Minute {
		t.Fatalf("expected preserved HealthCheckPeriod=2m, got %v", cfg.HealthCheckPeriod)
	}

	// Nil config must not panic.
	applyPoolOptions(nil, PoolOptions{MaxConns: 10})
}

func TestPoolStatNilSafety(t *testing.T) {
	var nilStore *Store
	if got := nilStore.PoolStat(); got != nil {
		t.Fatalf("expected nil PoolStat for nil store, got %v", got)
	}
	emptyStore := &Store{}
	if got := emptyStore.PoolStat(); got != nil {
		t.Fatalf("expected nil PoolStat for store with nil pool, got %v", got)
	}
}

func TestOpenWithOptionsEmptyDSN(t *testing.T) {
	if _, err := OpenWithOptions(context.Background(), "   ", PoolOptions{MaxConns: 10}); err == nil {
		t.Fatal("expected error for empty DSN")
	}
}

type mockRollbackTx struct {
	pgx.Tx
	called      bool
	ctxErr      error
	hasDeadline bool
	deadline    time.Time
	seenValue   any
	valueKey    any
}

func (m *mockRollbackTx) Rollback(ctx context.Context) error {
	m.called = true
	if ctx != nil {
		m.ctxErr = ctx.Err()
		m.deadline, m.hasDeadline = ctx.Deadline()
		if m.valueKey != nil {
			m.seenValue = ctx.Value(m.valueKey)
		}
	}
	return nil
}

func TestRollbackTxDetachesCanceledAndExpiredContexts(t *testing.T) {
	type traceKey struct{}

	t.Run("nil tx is a no-op", func(t *testing.T) {
		rollbackTx(context.Background(), nil)
	})

	t.Run("active context is forwarded directly", func(t *testing.T) {
		activeCtx, cancel := context.WithTimeout(context.WithValue(context.Background(), traceKey{}, "trace-active"), 10*time.Second)
		defer cancel()

		tx := &mockRollbackTx{valueKey: traceKey{}}
		rollbackTx(activeCtx, tx)

		if !tx.called {
			t.Fatal("expected Rollback to be called")
		}
		if tx.ctxErr != nil {
			t.Fatalf("expected nil ctx.Err(), got %v", tx.ctxErr)
		}
		if !tx.hasDeadline {
			t.Fatal("expected deadline to be preserved")
		}
		if tx.seenValue != "trace-active" {
			t.Fatalf("expected trace value preserved, got %v", tx.seenValue)
		}
	})

	t.Run("canceled context detaches cancellation with bounded deadline and preserves values", func(t *testing.T) {
		canceledCtx, cancel := context.WithCancel(context.WithValue(context.Background(), traceKey{}, "trace-canceled"))
		cancel()

		before := time.Now()
		tx := &mockRollbackTx{valueKey: traceKey{}}
		rollbackTx(canceledCtx, tx)

		if !tx.called {
			t.Fatal("expected Rollback to be called")
		}
		if tx.ctxErr != nil {
			t.Fatalf("expected non-canceled rollback context, got ctx.Err()=%v", tx.ctxErr)
		}
		if !tx.hasDeadline {
			t.Fatal("expected rollback context to have a bounded deadline")
		}
		remaining := tx.deadline.Sub(before)
		if remaining <= 0 || remaining > rollbackTimeout+time.Second {
			t.Fatalf("expected deadline within ~%v, got %v", rollbackTimeout, remaining)
		}
		if tx.seenValue != "trace-canceled" {
			t.Fatalf("expected context value preserved via WithoutCancel, got %v", tx.seenValue)
		}
	})

	t.Run("expired context detaches deadline with fresh timeout", func(t *testing.T) {
		expiredCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()

		before := time.Now()
		tx := &mockRollbackTx{}
		rollbackTx(expiredCtx, tx)

		if !tx.called {
			t.Fatal("expected Rollback to be called")
		}
		if tx.ctxErr != nil {
			t.Fatalf("expected non-expired rollback context, got %v", tx.ctxErr)
		}
		if !tx.hasDeadline || tx.deadline.Before(before) {
			t.Fatalf("expected future deadline, got hasDeadline=%v deadline=%v", tx.hasDeadline, tx.deadline)
		}
	})

	t.Run("nil context uses bounded background context", func(t *testing.T) {
		var nilCtx context.Context
		tx := &mockRollbackTx{}
		rollbackTx(nilCtx, tx)

		if !tx.called {
			t.Fatal("expected Rollback to be called")
		}
		if tx.ctxErr != nil {
			t.Fatalf("expected nil ctx.Err(), got %v", tx.ctxErr)
		}
		if !tx.hasDeadline {
			t.Fatal("expected bounded deadline for nil parent context")
		}
	})
}

func TestResolveMigrationTimeout(t *testing.T) {
	if got := resolveMigrationTimeout(0); got != 5*time.Minute {
		t.Fatalf("expected default 5m for 0, got %v", got)
	}
	if got := resolveMigrationTimeout(-time.Second); got != 5*time.Minute {
		t.Fatalf("expected default 5m for negative duration, got %v", got)
	}
	if got := resolveMigrationTimeout(2 * time.Minute); got != 2*time.Minute {
		t.Fatalf("expected explicit 2m preserved, got %v", got)
	}
}

func TestPostgresSchemaWriteSerializationAndVersionConflict(t *testing.T) {
	dsn := os.Getenv("OVERTCMS_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("OVERTCMS_TEST_POSTGRES_DSN not set; skipping PostgreSQL schema serialization test")
	}

	ctx := context.Background()
	st, err := OpenWithOptions(ctx, dsn, PoolOptions{MigrationTimeout: 2 * time.Minute})
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	suffix := uuid.NewString()[:8]
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u-h7-" + suffix, Name: "Schema Tester"}

	org := &domain.Organization{
		ID: domain.NewID(), Slug: "org-h7-" + suffix, Name: "Schema Test Org",
		MFAPolicy: domain.MFAPolicyOptional, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.Organizations().Create(ctx, org); err != nil {
		t.Fatalf("create org: %v", err)
	}
	site := &domain.Site{
		ID: domain.NewID(), OrganizationID: org.ID, Slug: "site-h7-" + suffix, Name: "Schema Test Site",
		Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
		SchemaVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.Sites().Create(ctx, site); err != nil {
		t.Fatalf("create site: %v", err)
	}
	pt := &schema.PostType{
		ID: domain.NewID(), SiteID: site.ID, Slug: "posts-h7-" + suffix,
		SingularName: "Post", PluralName: "Posts",
		Kind: schema.PostTypeKindCollection, Capabilities: schema.DefaultCapabilities(),
		Fields:        []schema.FieldDefinition{{FieldID: domain.NewID(), Key: "title", Label: "Title", Type: schema.FieldTypeString}},
		SchemaVersion: 2, SchemaFingerprint: "sha256:h7-" + suffix,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := st.PostTypes().Create(ctx, pt); err != nil {
		t.Fatalf("create post type: %v", err)
	}

	// 1. Stale SchemaVersionAtWrite (1 != 2) on CreateAtomic must return store.ErrVersionConflict.
	staleCreate := &domain.Entry{
		ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
		Locale: "en", Status: domain.EntryStatusDraft, Slug: "stale-create-" + suffix,
		Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
		DraftData: map[string]any{"title": "Stale"}, DisplayLabel: "Stale", LabelKey: "stale", SearchKey: "stale",
		CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
	}
	if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: staleCreate, ExpectedPostTypeSchemaVersion: 1}); !errors.Is(err, store.ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict for stale CreateAtomic schema version, got %v", err)
	}

	// 2. ExpectedPostTypeSchemaVersion == 0 acquires FOR SHARE and succeeds even if stored SchemaVersionAtWrite is older.
	zeroCreate := *staleCreate
	zeroCreate.ID = domain.NewID()
	zeroCreate.Slug = "zero-create-" + suffix
	zeroCreate.SchemaVersionAtWrite = 1
	if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: &zeroCreate, ExpectedPostTypeSchemaVersion: 0}); err != nil {
		t.Fatalf("expected CreateAtomic with ExpectedPostTypeSchemaVersion=0 to succeed, got %v", err)
	}

	// 3. Stale ExpectedPostTypeSchemaVersion (1 != 2) on UpdateAtomic must return store.ErrVersionConflict.
	staleUpdate := zeroCreate
	staleUpdate.Version = 2
	staleUpdate.ETag = `"v2"`
	staleUpdate.SchemaVersionAtWrite = 1
	staleUpdate.UpdatedAt = now.Add(time.Second)
	if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{Entry: &staleUpdate, ExpectedVersion: 1, ExpectedPostTypeSchemaVersion: 1}); !errors.Is(err, store.ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict for stale UpdateAtomic schema version, got %v", err)
	}

	// 4. Stale ExpectedPostTypeSchemaVersion (1 != 2) on ImportEntriesAtomic must return store.ErrVersionConflict.
	staleImport := *staleCreate
	staleImport.ID = domain.NewID()
	staleImport.Slug = "stale-import-" + suffix
	staleImport.SchemaVersionAtWrite = 1
	if err := st.Entries().ImportEntriesAtomic(ctx, []store.EntryWriteParams{{Entry: &staleImport, ExpectedPostTypeSchemaVersion: 1}}); !errors.Is(err, store.ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict for stale ImportEntriesAtomic schema version, got %v", err)
	}

	// 5. Concurrent schema reconciliation FOR NO KEY UPDATE blocks concurrent entry write FOR SHARE until commit,
	//  after which the entry write observes the new schema_version (3 != 2) and returns ErrVersionConflict.
	lockedCh := make(chan struct{})
	releaseCh := make(chan struct{})
	schemaDoneCh := make(chan error, 1)

	go func() {
		schemaDoneCh <- st.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
			if _, err := tx.ListEntriesByPostType(txCtx, pt.ID); err != nil {
				return err
			}
			close(lockedCh)
			<-releaseCh
			nextPT := *pt
			nextPT.SchemaVersion = 3
			nextPT.SchemaFingerprint = "sha256:h7-v3-" + suffix
			nextPT.UpdatedAt = now.Add(2 * time.Second)
			return tx.UpdatePostTypeCAS(txCtx, &nextPT, 2)
		})
	}()

	<-lockedCh

	entryErrCh := make(chan error, 1)
	go func() {
		raceEntry := &domain.Entry{
			ID: domain.NewID(), SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
			Locale: "en", Status: domain.EntryStatusDraft, Slug: "race-entry-" + suffix,
			Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 2,
			DraftData: map[string]any{"title": "Race"}, DisplayLabel: "Race", LabelKey: "race", SearchKey: "race",
			CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
		}
		entryErrCh <- st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: raceEntry, ExpectedPostTypeSchemaVersion: 2})
	}()

	// Verify entry write is blocked while schema tx holds FOR UPDATE on post_types.
	select {
	case err := <-entryErrCh:
		t.Fatalf("expected concurrent entry write to block on post_types FOR SHARE while schema tx holds FOR UPDATE, but returned early: %v", err)
	case <-time.After(150 * time.Millisecond):
	}

	close(releaseCh)

	if err := <-schemaDoneCh; err != nil {
		t.Fatalf("schema mutation tx failed: %v", err)
	}
	if err := <-entryErrCh; !errors.Is(err, store.ErrVersionConflict) {
		t.Fatalf("expected concurrent entry write with stale schema version 2 to fail with ErrVersionConflict after schema bumped to 3, got %v", err)
	}
}
