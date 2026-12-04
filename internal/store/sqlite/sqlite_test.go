package sqlite_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
	"github.com/OvertCMS/overt-cms-core/internal/store/storetest"
)

func TestSQLiteStoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store {
		t.Helper()
		dbPath := filepath.Join(t.TempDir(), "nested", "overtcms.db")
		st, err := sqlite.Open(context.Background(), dbPath)
		if err != nil {
			t.Fatalf("open sqlite: %v", err)
		}
		t.Cleanup(func() {
			_ = st.Close()
		})
		return st
	})
}

func TestSQLitePragmasEnforced(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "pragmas.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()

	var journalMode string
	if err := st.DB().QueryRowContext(ctx, "PRAGMA journal_mode;").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if strings.ToLower(journalMode) != "wal" {
		t.Fatalf("expected journal_mode=wal, got %q", journalMode)
	}

	var foreignKeys int
	if err := st.DB().QueryRowContext(ctx, "PRAGMA foreign_keys;").Scan(&foreignKeys); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Fatalf("expected foreign_keys=1, got %d", foreignKeys)
	}

	var busyTimeout int
	if err := st.DB().QueryRowContext(ctx, "PRAGMA busy_timeout;").Scan(&busyTimeout); err != nil {
		t.Fatalf("query busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("expected busy_timeout=5000, got %d", busyTimeout)
	}

	var synchronous int
	if err := st.DB().QueryRowContext(ctx, "PRAGMA synchronous;").Scan(&synchronous); err != nil {
		t.Fatalf("query synchronous: %v", err)
	}
	// NORMAL == 1 in SQLite
	if synchronous != 1 {
		t.Fatalf("expected synchronous=1 (NORMAL), got %d", synchronous)
	}
}

func TestSQLiteSplitReadWritePools(t *testing.T) {
	ctx := context.Background()

	t.Run("file-backed opens distinct write and read pools", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "split.db")
		st, err := sqlite.Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("open file sqlite: %v", err)
		}
		defer func() { _ = st.Close() }()

		if st.WriteDB() == nil || st.ReadDB() == nil {
			t.Fatal("expected non-nil WriteDB and ReadDB")
		}
		if st.WriteDB() == st.ReadDB() {
			t.Fatal("expected distinct WriteDB and ReadDB pools for file-backed DB")
		}
		if st.DB() != st.WriteDB() {
			t.Fatal("expected DB() to return WriteDB()")
		}
		if got := st.WriteDB().Stats().MaxOpenConnections; got != 1 {
			t.Fatalf("expected WriteDB MaxOpenConnections == 1, got %d", got)
		}
		wantReadConns := max(4, runtime.NumCPU())
		if got := st.ReadDB().Stats().MaxOpenConnections; got < 4 || got != wantReadConns {
			t.Fatalf("expected ReadDB MaxOpenConnections == %d (>= 4), got %d", wantReadConns, got)
		}
	})

	t.Run("in-memory shares single connection pool", func(t *testing.T) {
		st, err := sqlite.Open(ctx, ":memory:")
		if err != nil {
			t.Fatalf("open memory sqlite: %v", err)
		}
		defer func() { _ = st.Close() }()

		if st.WriteDB() != st.ReadDB() {
			t.Fatal("expected :memory: DB to share one *sql.DB between writeDB and readDB")
		}
		if got := st.WriteDB().Stats().MaxOpenConnections; got != 1 {
			t.Fatalf("expected :memory: MaxOpenConnections == 1, got %d", got)
		}
	})
}

func TestSQLiteConcurrentReadersAndWritersNoBusy(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "concurrent.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	now := time.Now().UTC()
	org := &domain.Organization{
		ID:        "org_concurrent",
		Slug:      "org-concurrent",
		Name:      "Concurrent Org",
		MFAPolicy: domain.MFAPolicyOptional,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := st.Organizations().Create(ctx, org); err != nil {
		t.Fatalf("create org: %v", err)
	}

	const (
		numWriters = 4
		writesPerG = 25
		numReaders = 12
		readsPerG  = 60
	)

	start := make(chan struct{})
	errCh := make(chan error, numWriters*writesPerG+numReaders*readsPerG)
	var wg sync.WaitGroup

	for w := 0; w < numWriters; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < writesPerG; i++ {
				ts := time.Now().UTC()
				siteID := fmt.Sprintf("site_w%d_i%d", w, i)
				site := &domain.Site{
					ID:             siteID,
					OrganizationID: org.ID,
					Slug:           fmt.Sprintf("site-w%d-i%d", w, i),
					Name:           fmt.Sprintf("Site %d-%d", w, i),
					DefaultLocale:  "en",
					Locales:        []string{"en"},
					CreatedAt:      ts,
					UpdatedAt:      ts,
				}
				if err := st.Sites().Create(ctx, site); err != nil {
					errCh <- fmt.Errorf("writer %d/%d create: %w", w, i, err)
					return
				}
				site.Name = fmt.Sprintf("Site Updated %d-%d", w, i)
				site.UpdatedAt = time.Now().UTC()
				if err := st.Sites().UpdateMetadata(ctx, site); err != nil {
					errCh <- fmt.Errorf("writer %d/%d update: %w", w, i, err)
					return
				}
			}
		}()
	}

	for r := 0; r < numReaders; r++ {
		r := r
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < readsPerG; i++ {
				if err := st.Ping(ctx); err != nil {
					errCh <- fmt.Errorf("reader %d/%d ping: %w", r, i, err)
					return
				}
				if _, err := st.Organizations().GetByID(ctx, org.ID); err != nil {
					errCh <- fmt.Errorf("reader %d/%d get org: %w", r, i, err)
					return
				}
				if _, err := st.Sites().ListByOrg(ctx, org.ID); err != nil {
					errCh <- fmt.Errorf("reader %d/%d list sites: %w", r, i, err)
					return
				}
			}
		}()
	}

	close(start)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent reader/writer error (expected zero errors/SQLITE_BUSY): %v", err)
	}

	sites, err := st.Sites().ListByOrg(ctx, org.ID)
	if err != nil {
		t.Fatalf("final list sites: %v", err)
	}
	if len(sites) != numWriters*writesPerG {
		t.Fatalf("expected %d sites, got %d", numWriters*writesPerG, len(sites))
	}
}

func TestSQLiteWithTxReadsUncommittedWrites(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "withtx.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	now := time.Now().UTC()
	org := &domain.Organization{
		ID:        "org_tx_1",
		Slug:      "org-tx-1",
		Name:      "Tx Org",
		MFAPolicy: domain.MFAPolicyOptional,
		CreatedAt: now,
		UpdatedAt: now,
	}
	site := &domain.Site{
		ID:             "site_tx_1",
		OrganizationID: org.ID,
		Slug:           "site-tx-1",
		Name:           "Tx Site",
		DefaultLocale:  "en",
		Locales:        []string{"en"},
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	if err := st.WithTx(ctx, func(txCtx context.Context) error {
		if err := st.Organizations().Create(txCtx, org); err != nil {
			return fmt.Errorf("create org in tx: %w", err)
		}
		if err := st.Sites().Create(txCtx, site); err != nil {
			return fmt.Errorf("create site in tx: %w", err)
		}
		// Nested transactional store method should use a savepoint and not deadlock.
		if _, err := st.Sites().SetAgentWritesPausedAtomic(txCtx, site.ID, true, now); err != nil {
			return fmt.Errorf("nested atomic update in tx: %w", err)
		}

		// Reads inside WithTx MUST execute on the active *sql.Tx and see uncommitted writes.
		gotOrg, err := st.Organizations().GetByID(txCtx, org.ID)
		if err != nil {
			return fmt.Errorf("read uncommitted org in tx: %w", err)
		}
		if gotOrg.Name != org.Name {
			return fmt.Errorf("expected uncommitted org name %q, got %q", org.Name, gotOrg.Name)
		}
		gotSite, err := st.Sites().GetByID(txCtx, site.ID)
		if err != nil {
			return fmt.Errorf("read uncommitted site in tx: %w", err)
		}
		if !gotSite.AgentWritesPaused {
			return errors.New("expected uncommitted AgentWritesPaused=true inside tx")
		}

		// A read outside txCtx goes through readDB and must not see uncommitted data nor block.
		if _, err := st.Organizations().GetByID(ctx, org.ID); !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("expected ErrNotFound on readDB before commit, got %v", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithTx commit failed: %v", err)
	}

	// After commit, readDB sees the committed rows.
	gotOrg, err := st.Organizations().GetByID(ctx, org.ID)
	if err != nil {
		t.Fatalf("read org after commit: %v", err)
	}
	if gotOrg.ID != org.ID {
		t.Fatalf("expected org %q, got %q", org.ID, gotOrg.ID)
	}

	// Verify rollback discards uncommitted writes.
	sentinel := errors.New("force rollback")
	err = st.WithTx(ctx, func(txCtx context.Context) error {
		rbOrg := &domain.Organization{
			ID:        "org_tx_rollback",
			Slug:      "org-tx-rollback",
			Name:      "Rollback Org",
			MFAPolicy: domain.MFAPolicyOptional,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := st.Organizations().Create(txCtx, rbOrg); err != nil {
			return err
		}
		if _, err := st.Organizations().GetByID(txCtx, rbOrg.ID); err != nil {
			return fmt.Errorf("expected uncommitted rollback org visible in tx: %w", err)
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	if _, err := st.Organizations().GetByID(ctx, "org_tx_rollback"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after rollback, got %v", err)
	}
}

func TestSQLiteReadDBRejectsWritesQueryOnly(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "query_only.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	var queryOnly int
	if err := st.ReadDB().QueryRowContext(ctx, "PRAGMA query_only;").Scan(&queryOnly); err != nil {
		t.Fatalf("query PRAGMA query_only on ReadDB: %v", err)
	}
	if queryOnly != 1 {
		t.Fatalf("expected PRAGMA query_only=1 on ReadDB, got %d", queryOnly)
	}

	var writeQueryOnly int
	if err := st.WriteDB().QueryRowContext(ctx, "PRAGMA query_only;").Scan(&writeQueryOnly); err != nil {
		t.Fatalf("query PRAGMA query_only on WriteDB: %v", err)
	}
	if writeQueryOnly != 0 {
		t.Fatalf("expected PRAGMA query_only=0 on WriteDB, got %d", writeQueryOnly)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = st.ReadDB().ExecContext(ctx, `
		INSERT INTO organizations (id, slug, name, mfa_policy, notification_settings_json, created_at, updated_at)
		VALUES ('org_ro', 'org-ro', 'ReadOnly Fail', 'optional', '{}', ?, ?)
	`, now, now)
	if err == nil {
		t.Fatal("expected write against ReadDB to fail due to PRAGMA query_only = ON, but it succeeded")
	}
}
