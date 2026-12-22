package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sqliteDriver "modernc.org/sqlite"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

var (
	registerSQLiteFuncsOnce sync.Once
	registerSQLiteFuncsErr  error
)

func registerSQLiteFunctions() error {
	registerSQLiteFuncsOnce.Do(func() {
		err := sqliteDriver.RegisterDeterministicScalarFunction(
			"overt_lower",
			1,
			func(_ *sqliteDriver.FunctionContext, args []driver.Value) (driver.Value, error) {
				if len(args) != 1 || args[0] == nil {
					return nil, nil
				}
				switch v := args[0].(type) {
				case string:
					return strings.ToLower(v), nil
				case []byte:
					return strings.ToLower(string(v)), nil
				default:
					return strings.ToLower(fmt.Sprint(v)), nil
				}
			},
		)
		if err != nil && !strings.Contains(err.Error(), "already registered") {
			registerSQLiteFuncsErr = fmt.Errorf("sqlite: register overt_lower function: %w", err)
		}
	})
	return registerSQLiteFuncsErr
}

type txContextKey struct{}

var savepointSeq atomic.Uint64

type queryExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func txFromContext(ctx context.Context) *sql.Tx {
	if ctx == nil {
		return nil
	}
	tx, _ := ctx.Value(txContextKey{}).(*sql.Tx)
	return tx
}

func runInWriteTx(ctx context.Context, writeDB *sql.DB, fn func(ctx context.Context, tx *sql.Tx) error) error {
	if tx := txFromContext(ctx); tx != nil {
		sp := fmt.Sprintf("overt_sp_%d", savepointSeq.Add(1))
		if _, err := tx.ExecContext(ctx, "SAVEPOINT "+sp); err != nil {
			return fmt.Errorf("sqlite: savepoint %s: %w", sp, err)
		}
		committed := false
		defer func() {
			if !committed {
				rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancel()
				_, _ = tx.ExecContext(rbCtx, "ROLLBACK TO SAVEPOINT "+sp)
				_, _ = tx.ExecContext(rbCtx, "RELEASE SAVEPOINT "+sp)
			}
		}()
		if err := fn(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "RELEASE SAVEPOINT "+sp); err != nil {
			return fmt.Errorf("sqlite: release savepoint %s: %w", sp, err)
		}
		committed = true
		return nil
	}

	tx, err := writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	txCtx := context.WithValue(ctx, txContextKey{}, tx)
	if err := fn(txCtx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

type dbPools struct {
	writeDB *sql.DB
	readDB  *sql.DB
}

func (p dbPools) reader(ctx context.Context) queryExecutor {
	if tx := txFromContext(ctx); tx != nil {
		return tx
	}
	return p.readDB
}

func (p dbPools) writer(ctx context.Context) queryExecutor {
	if tx := txFromContext(ctx); tx != nil {
		return tx
	}
	return p.writeDB
}

func (p dbPools) withTx(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error {
	return runInWriteTx(ctx, p.writeDB, fn)
}

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store implements store.Store backed by pure-Go SQLite (modernc.org/sqlite).
type Store struct {
	writeDB       *sql.DB
	readDB        *sql.DB
	migrateMu     sync.Mutex
	orgs          *organizationStore
	sites         *siteStore
	components    *componentStore
	postTypes     *postTypeStore
	entries       *entryStore
	operations    *operationStore
	previewTokens *previewTokenStore
	media         *mediaStore
	apiKeys       *apiKeyStore
	users         *userStore
	auditLogs     *auditLogStore
	webhooks      *webhookStore
	outbox        *outboxStore
	leases        *leaseStore
	forms         *formStore
}

// Open opens a SQLite database at dsn, creating parent directories for file DBs
// and enforcing WAL, foreign keys, busy timeout, and NORMAL synchronous mode.
// For file-backed databases, Open configures separate single-writer and
// concurrent query-only reader pools; in-memory DSNs share a single connection.
func isURLSchemeToken(scheme string) bool {
	if scheme == "" {
		return false
	}
	for i := 0; i < len(scheme); i++ {
		c := scheme[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if i == 0 {
			if !isLetter {
				return false
			}
			continue
		}
		isValid := isLetter || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'
		if !isValid {
			return false
		}
	}
	return true
}

func Open(ctx context.Context, dsn string) (*Store, error) {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return nil, errors.New("sqlite: dsn must not be empty")
	}
	if idx := strings.Index(dsn, "://"); idx > 0 {
		scheme := strings.ToLower(dsn[:idx])
		if scheme != "file" && isURLSchemeToken(scheme) {
			return nil, fmt.Errorf("sqlite: dsn uses %q scheme which is not a SQLite path or file: URI", scheme+"://")
		}
	}

	memory := isMemoryDSN(dsn)
	if !memory && !strings.HasPrefix(dsn, "file:") {
		dir := filepath.Dir(dsn)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("sqlite: create parent dir %q: %w", dir, err)
			}
		}
	}

	if err := registerSQLiteFunctions(); err != nil {
		return nil, err
	}

	writeDSN := withPragmas(dsn)
	writeDB, err := sql.Open("sqlite", writeDSN)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open write pool: %w", err)
	}

	// SQLite allows one writer at a time; a single pooled write connection prevents
	// SQLITE_BUSY contention under concurrent writes, and preserves in-memory
	// databases across operations.
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)

	pingCtx, cancel := withDefaultTimeout(ctx, 5*time.Second)
	defer cancel()

	if err := writeDB.PingContext(pingCtx); err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("sqlite: ping write pool: %w", err)
	}

	if err := applyPragmas(pingCtx, writeDB); err != nil {
		_ = writeDB.Close()
		return nil, err
	}

	readDB := writeDB
	if !memory {
		readDSN := withReadPragmas(dsn)
		rdb, err := sql.Open("sqlite", readDSN)
		if err != nil {
			_ = writeDB.Close()
			return nil, fmt.Errorf("sqlite: open read pool: %w", err)
		}

		readConns := max(4, runtime.NumCPU())
		rdb.SetMaxOpenConns(readConns)
		rdb.SetMaxIdleConns(readConns)
		rdb.SetConnMaxLifetime(0)

		if err := rdb.PingContext(pingCtx); err != nil {
			_ = rdb.Close()
			_ = writeDB.Close()
			return nil, fmt.Errorf("sqlite: ping read pool: %w", err)
		}
		readDB = rdb
	}

	return newSQLiteStore(writeDB, readDB), nil
}

// OpenReadOnly opens an existing file-backed SQLite database in strict read-only mode
// (mode=ro, query_only=ON) without creating new files, writing headers into 0-byte files,
// or altering the journal mode of rollback-journal databases. In-memory DSNs fall back to Open.
func OpenReadOnly(ctx context.Context, dsn string) (*Store, error) {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return nil, errors.New("sqlite: dsn must not be empty")
	}
	if idx := strings.Index(dsn, "://"); idx > 0 {
		scheme := strings.ToLower(dsn[:idx])
		if scheme != "file" && isURLSchemeToken(scheme) {
			return nil, fmt.Errorf("sqlite: dsn uses %q scheme which is not a SQLite path or file: URI", scheme+"://")
		}
	}
	if isMemoryDSN(dsn) {
		return Open(ctx, dsn)
	}

	filePath := sqliteFilePathFromDSN(dsn)
	if filePath != "" {
		info, err := os.Stat(filePath)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, fmt.Errorf("sqlite: database file %q does not exist", filePath)
			}
			return nil, fmt.Errorf("sqlite: stat database file %q: %w", filePath, err)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("sqlite: database path %q is a directory", filePath)
		}
		if info.Size() == 0 {
			return nil, fmt.Errorf("sqlite: database file %q is empty", filePath)
		}
	}

	if err := registerSQLiteFunctions(); err != nil {
		return nil, err
	}

	roDSN := withReadOnlyURI(dsn)
	db, err := sql.Open("sqlite", roDSN)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open read-only pool: %w", err)
	}
	readConns := max(4, runtime.NumCPU())
	db.SetMaxOpenConns(readConns)
	db.SetMaxIdleConns(readConns)
	db.SetConnMaxLifetime(0)

	pingCtx, cancel := withDefaultTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: ping read-only pool: %w", err)
	}
	return newSQLiteStore(db, db), nil
}

func newSQLiteStore(writeDB, readDB *sql.DB) *Store {
	pools := dbPools{writeDB: writeDB, readDB: readDB}
	s := &Store{
		writeDB: writeDB,
		readDB:  readDB,
	}
	s.orgs = &organizationStore{dbPools: pools}
	s.sites = &siteStore{dbPools: pools}
	s.components = &componentStore{dbPools: pools}
	s.postTypes = &postTypeStore{dbPools: pools}
	s.entries = &entryStore{dbPools: pools}
	s.operations = &operationStore{dbPools: pools}
	s.previewTokens = &previewTokenStore{dbPools: pools}
	s.media = &mediaStore{dbPools: pools}
	s.apiKeys = &apiKeyStore{dbPools: pools}
	s.users = &userStore{dbPools: pools}
	s.auditLogs = &auditLogStore{dbPools: pools}
	s.webhooks = &webhookStore{dbPools: pools}
	s.outbox = &outboxStore{dbPools: pools}
	s.leases = &leaseStore{dbPools: pools}
	s.forms = &formStore{dbPools: pools}
	return s
}

func sqliteFilePathFromDSN(dsn string) string {
	filePath := strings.TrimSpace(dsn)
	if strings.HasPrefix(filePath, "file:") {
		filePath = strings.TrimPrefix(filePath, "file:")
		if qIdx := strings.IndexByte(filePath, '?'); qIdx >= 0 {
			filePath = filePath[:qIdx]
		}
	}
	if filePath == "" || filePath == ":memory:" {
		return ""
	}
	return filePath
}

func withReadOnlyURI(dsn string) string {
	base := dsn
	if !strings.HasPrefix(base, "file:") {
		base = "file:" + base
	}
	pragmas := make([]string, 0, 4)
	if !strings.Contains(base, "mode=") {
		pragmas = append(pragmas, "mode=ro")
	}
	pragmas = append(pragmas,
		"_pragma=query_only(ON)",
		"_pragma=foreign_keys(ON)",
		"_pragma=busy_timeout(5000)",
	)
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + strings.Join(pragmas, "&")
}

func isMemoryDSN(dsn string) bool {
	return dsn == ":memory:" || strings.HasPrefix(dsn, "file::memory:") || strings.Contains(dsn, "mode=memory")
}

func withPragmas(dsn string) string {
	pragmas := make([]string, 0, 5)
	if !strings.Contains(dsn, "_txlock=") {
		pragmas = append(pragmas, "_txlock=immediate")
	}
	pragmas = append(pragmas,
		"_pragma=journal_mode(WAL)",
		"_pragma=foreign_keys(ON)",
		"_pragma=busy_timeout(5000)",
		"_pragma=synchronous(NORMAL)",
	)
	base := dsn
	if base == ":memory:" {
		base = "file::memory:"
	}
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + strings.Join(pragmas, "&")
}

func withReadPragmas(dsn string) string {
	pragmas := []string{
		"_pragma=journal_mode(WAL)",
		"_pragma=query_only(ON)",
		"_pragma=foreign_keys(ON)",
		"_pragma=busy_timeout(5000)",
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + strings.Join(pragmas, "&")
}

func applyPragmas(ctx context.Context, db *sql.DB) error {
	stmts := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA synchronous=NORMAL;",
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("sqlite: exec %q: %w", stmt, err)
		}
	}
	return nil
}

func withDefaultTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func (s *Store) Driver() string {
	return "sqlite"
}

func (s *Store) DB() *sql.DB {
	return s.writeDB
}

func (s *Store) WriteDB() *sql.DB {
	return s.writeDB
}

func (s *Store) ReadDB() *sql.DB {
	return s.readDB
}

// WithTx executes fn inside an IMMEDIATE write transaction on writeDB.
// All store reads and writes using the callback's ctx execute on the active
// transaction so reads observe uncommitted writes and never deadlock.
func (s *Store) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	return runInWriteTx(ctx, s.writeDB, func(txCtx context.Context, _ *sql.Tx) error {
		return fn(txCtx)
	})
}

func (s *Store) Ping(ctx context.Context) error {
	pctx, cancel := withDefaultTimeout(ctx, 5*time.Second)
	defer cancel()
	return s.readDB.PingContext(pctx)
}

func (s *Store) Close() error {
	var readErr, writeErr error
	if s.readDB != nil && s.readDB != s.writeDB {
		readErr = s.readDB.Close()
	}
	if s.writeDB != nil {
		writeErr = s.writeDB.Close()
	}
	return errors.Join(readErr, writeErr)
}

func (s *Store) Organizations() store.OrganizationStore {
	return s.orgs
}

func (s *Store) Sites() store.SiteStore {
	return s.sites
}

func (s *Store) Components() store.ComponentStore {
	return s.components
}

func (s *Store) PostTypes() store.PostTypeStore {
	return s.postTypes
}

func (s *Store) Entries() store.EntryStore {
	return s.entries
}

func (s *Store) Operations() store.OperationStore {
	return s.operations
}

func (s *Store) PreviewTokens() store.PreviewTokenStore {
	return s.previewTokens
}

func (s *Store) Media() store.MediaStore {
	return s.media
}

func (s *Store) APIKeys() store.APIKeyStore {
	return s.apiKeys
}

func (s *Store) Users() store.UserStore {
	return s.users
}

func (s *Store) AuditLogs() store.AuditLogStore {
	return s.auditLogs
}

func (s *Store) Webhooks() store.WebhookStore {
	return s.webhooks
}

func (s *Store) Outbox() store.OutboxStore {
	return s.outbox
}

func (s *Store) Leases() store.LeaseStore {
	return s.leases
}

func (s *Store) Forms() store.FormStore {
	return s.forms
}

// Migrate idempotently applies all embedded SQLite migrations tracked in schema_migrations
// within a single atomic write transaction (matching PostgreSQL Migrate atomicity).
func (s *Store) Migrate(ctx context.Context) error {
	s.migrateMu.Lock()
	defer s.migrateMu.Unlock()

	mctx, cancel := withDefaultTimeout(ctx, 30*time.Second)
	defer cancel()

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("sqlite: read migrations dir: %w", err)
	}

	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		files = append(files, entry.Name())
	}
	sort.Strings(files)

	// Begin a single write transaction covering schema_migrations creation and all pending
	// migrations so partial migration failure rolls back cleanly and concurrent processes serialize.
	tx, err := s.writeDB.BeginTx(mctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin migration tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(mctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at TEXT NOT NULL
		);
	`); err != nil {
		return fmt.Errorf("sqlite: ensure schema_migrations: %w", err)
	}

	applied := make(map[string]struct{}, len(files))
	mRows, err := tx.QueryContext(mctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return fmt.Errorf("sqlite: list applied migrations: %w", err)
	}
	for mRows.Next() {
		var v string
		if err := mRows.Scan(&v); err != nil {
			_ = mRows.Close()
			return fmt.Errorf("sqlite: scan applied migration: %w", err)
		}
		applied[v] = struct{}{}
	}
	if err := mRows.Err(); err != nil {
		_ = mRows.Close()
		return fmt.Errorf("sqlite: iterate applied migrations: %w", err)
	}
	_ = mRows.Close()

	for _, name := range files {
		version := strings.TrimSuffix(name, ".sql")
		if _, ok := applied[version]; ok {
			continue
		}

		sqlBytes, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("sqlite: read migration %q: %w", name, err)
		}

		if _, err := tx.ExecContext(mctx, string(sqlBytes)); err != nil {
			return fmt.Errorf("sqlite: execute migration %q: %w", version, err)
		}

		now := formatSQLiteTime(time.Now().UTC())
		if _, err := tx.ExecContext(mctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, version, now); err != nil {
			return fmt.Errorf("sqlite: record migration %q: %w", version, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit migrations: %w", err)
	}
	return nil
}

type sqliteCodedError interface {
	Code() int
}

const (
	sqliteConstraint           = 19
	sqliteConstraintForeignKey = 787
	sqliteConstraintPrimaryKey = 1555
	sqliteConstraintUnique     = 2067
)

func mapSQLiteErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	var coded sqliteCodedError
	if errors.As(err, &coded) {
		switch coded.Code() {
		case sqliteConstraintUnique, sqliteConstraintPrimaryKey:
			return fmt.Errorf("%w: %v", store.ErrUniqueViolation, err)
		case sqliteConstraintForeignKey:
			return fmt.Errorf("%w: %v", store.ErrForeignKeyViolation, err)
		default:
			// SQLITE_CONSTRAINT is 19; all extended constraint error codes share low byte 19.
			if coded.Code()&0xff == sqliteConstraint {
				return fmt.Errorf("%w: %v", store.ErrConflict, err)
			}
		}
	}
	msg := err.Error()
	if strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "PRIMARY KEY constraint failed") {
		return fmt.Errorf("%w: %v", store.ErrUniqueViolation, err)
	}
	if strings.Contains(msg, "FOREIGN KEY constraint failed") {
		return fmt.Errorf("%w: %v", store.ErrForeignKeyViolation, err)
	}
	return err
}

func mapSQLiteUniqueValueErr(err error) error {
	if err == nil {
		return nil
	}
	mapped := mapSQLiteErr(err)
	if errors.Is(mapped, store.ErrUniqueViolation) {
		return fmt.Errorf("%w: %v", store.ErrUniqueFieldConflict, err)
	}
	return mapped
}

// --- OrganizationStore ---

type organizationStore struct {
	dbPools
}

func (o *organizationStore) Create(ctx context.Context, org *domain.Organization) error {
	if org == nil {
		return errors.New("sqlite: organization must not be nil")
	}
	notifJSON, err := json.Marshal(org.Notifications)
	if err != nil {
		return fmt.Errorf("sqlite: marshal organization notifications: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	createdAt := formatSQLiteTime(org.CreatedAt)
	updatedAt := formatSQLiteTime(org.UpdatedAt)

	_, err = o.writer(qctx).ExecContext(qctx, `
		INSERT INTO organizations (id, slug, name, mfa_policy, notification_settings_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, org.ID, org.Slug, org.Name, org.MFAPolicy, string(notifJSON), createdAt, updatedAt)
	return mapSQLiteErr(err)
}

func (o *organizationStore) GetByID(ctx context.Context, id string) (*domain.Organization, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	row := o.reader(qctx).QueryRowContext(qctx, `
		SELECT id, slug, name, mfa_policy, notification_settings_json, created_at, updated_at
		FROM organizations
		WHERE id = ?
	`, id)
	return scanOrganization(row)
}

func (o *organizationStore) GetBySlug(ctx context.Context, slug string) (*domain.Organization, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	row := o.reader(qctx).QueryRowContext(qctx, `
		SELECT id, slug, name, mfa_policy, notification_settings_json, created_at, updated_at
		FROM organizations
		WHERE slug = ?
	`, slug)
	return scanOrganization(row)
}

func (o *organizationStore) List(ctx context.Context) ([]domain.Organization, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	rows, err := o.reader(qctx).QueryContext(qctx, `
		SELECT id, slug, name, mfa_policy, notification_settings_json, created_at, updated_at
		FROM organizations
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.Organization, 0)
	for rows.Next() {
		org, err := scanOrganization(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *org)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (o *organizationStore) Update(ctx context.Context, org *domain.Organization) error {
	if org == nil {
		return errors.New("sqlite: organization must not be nil")
	}
	notifJSON, err := json.Marshal(org.Notifications)
	if err != nil {
		return fmt.Errorf("sqlite: marshal organization notifications: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := o.writer(qctx).ExecContext(qctx, `
		UPDATE organizations
		SET name = ?, mfa_policy = ?, notification_settings_json = ?, updated_at = ?
		WHERE id = ?
	`, org.Name, org.MFAPolicy, string(notifJSON), formatSQLiteTime(org.UpdatedAt), org.ID)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanOrganization(scanner rowScanner) (*domain.Organization, error) {
	var (
		org       domain.Organization
		notifJSON string
		createdAt string
		updatedAt string
	)
	if err := scanner.Scan(&org.ID, &org.Slug, &org.Name, &org.MFAPolicy, &notifJSON, &createdAt, &updatedAt); err != nil {
		return nil, mapSQLiteErr(err)
	}
	org.Notifications = domain.ParseNotificationSettings([]byte(notifJSON))
	var err error
	org.CreatedAt, err = parseSQLiteTime(createdAt)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse organization created_at: %w", err)
	}
	org.UpdatedAt, err = parseSQLiteTime(updatedAt)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse organization updated_at: %w", err)
	}
	return &org, nil
}

// --- SiteStore ---

type siteStore struct {
	dbPools
}

func (s *siteStore) Create(ctx context.Context, site *domain.Site) error {
	if site == nil {
		return errors.New("sqlite: site must not be nil")
	}
	site.Normalize()
	if site.MetadataVersion <= 0 {
		site.MetadataVersion = 1
	}

	localesJSON, err := json.Marshal(site.Locales)
	if err != nil {
		return fmt.Errorf("sqlite: marshal locales: %w", err)
	}
	visibilityJSON, err := json.Marshal(site.Visibility)
	if err != nil {
		return fmt.Errorf("sqlite: marshal visibility settings: %w", err)
	}
	paused := 0
	if site.AgentWritesPaused {
		paused = 1
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = s.writer(qctx).ExecContext(qctx, `
		INSERT INTO sites (
			id, organization_id, slug, name, base_url, timezone,
			default_locale, locales, instruction,
			visibility_settings_json,
			agent_writes_paused, metadata_version, schema_version, schema_fingerprint,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		site.ID,
		site.OrganizationID,
		site.Slug,
		site.Name,
		site.BaseURL,
		site.Timezone,
		site.DefaultLocale,
		string(localesJSON),
		site.Instruction,
		string(visibilityJSON),
		paused,
		site.MetadataVersion,
		site.SchemaVersion,
		site.SchemaFingerprint,
		formatSQLiteTime(site.CreatedAt),
		formatSQLiteTime(site.UpdatedAt),
	)
	return mapSQLiteErr(err)
}

func (s *siteStore) GetByID(ctx context.Context, id string) (*domain.Site, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	row := s.reader(qctx).QueryRowContext(qctx, `
		SELECT
			id, organization_id, slug, name, base_url, timezone,
			default_locale, locales, instruction,
			visibility_settings_json,
			agent_writes_paused, metadata_version, schema_version, schema_fingerprint,
			created_at, updated_at, deleted_at
		FROM sites
		WHERE id = ? AND deleted_at IS NULL
	`, id)
	return scanSite(row)
}

func (s *siteStore) GetBySlug(ctx context.Context, orgID, slug string) (*domain.Site, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	row := s.reader(qctx).QueryRowContext(qctx, `
		SELECT
			id, organization_id, slug, name, base_url, timezone,
			default_locale, locales, instruction,
			visibility_settings_json,
			agent_writes_paused, metadata_version, schema_version, schema_fingerprint,
			created_at, updated_at, deleted_at
		FROM sites
		WHERE organization_id = ? AND slug = ? AND deleted_at IS NULL
	`, orgID, slug)
	return scanSite(row)
}

func (s *siteStore) GetDeletedBySlug(ctx context.Context, orgID, slug string) (*domain.Site, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	row := s.reader(qctx).QueryRowContext(qctx, `
		SELECT
			id, organization_id, slug, name, base_url, timezone,
			default_locale, locales, instruction,
			visibility_settings_json,
			agent_writes_paused, metadata_version, schema_version, schema_fingerprint,
			created_at, updated_at, deleted_at
		FROM sites
		WHERE organization_id = ? AND slug = ? AND deleted_at IS NOT NULL
	`, orgID, slug)
	return scanSite(row)
}

func (s *siteStore) ListByOrg(ctx context.Context, orgID string) ([]domain.Site, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	rows, err := s.reader(qctx).QueryContext(qctx, `
		SELECT
			id, organization_id, slug, name, base_url, timezone,
			default_locale, locales, instruction,
			visibility_settings_json,
			agent_writes_paused, metadata_version, schema_version, schema_fingerprint,
			created_at, updated_at, deleted_at
		FROM sites
		WHERE organization_id = ? AND deleted_at IS NULL
		ORDER BY created_at ASC, id ASC
	`, orgID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.Site, 0)
	for rows.Next() {
		site, err := scanSite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *site)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (s *siteStore) ListDeletedByOrg(ctx context.Context, orgID string) ([]domain.Site, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	rows, err := s.reader(qctx).QueryContext(qctx, `
		SELECT
			id, organization_id, slug, name, base_url, timezone,
			default_locale, locales, instruction,
			visibility_settings_json,
			agent_writes_paused, metadata_version, schema_version, schema_fingerprint,
			created_at, updated_at, deleted_at
		FROM sites
		WHERE organization_id = ? AND deleted_at IS NOT NULL
		ORDER BY deleted_at DESC, id ASC
	`, orgID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.Site, 0)
	for rows.Next() {
		site, err := scanSite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *site)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (s *siteStore) SoftDelete(ctx context.Context, siteID string, deletedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	ts := formatSQLiteTime(deletedAt)
	res, err := s.writer(qctx).ExecContext(qctx, `
		UPDATE sites SET deleted_at = ?, updated_at = ?
		WHERE id = ? AND deleted_at IS NULL
	`, ts, ts, siteID)
	if err != nil {
		return mapSQLiteErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *siteStore) Restore(ctx context.Context, siteID string, updatedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := s.writer(qctx).ExecContext(qctx, `
		UPDATE sites SET deleted_at = NULL, updated_at = ?
		WHERE id = ? AND deleted_at IS NOT NULL
	`, formatSQLiteTime(updatedAt), siteID)
	if err != nil {
		return mapSQLiteErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *siteStore) HardDelete(ctx context.Context, siteID string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := s.writer(qctx).ExecContext(qctx, `
		DELETE FROM sites WHERE id = ? AND deleted_at IS NOT NULL
	`, siteID)
	if err != nil {
		return mapSQLiteErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *siteStore) Update(ctx context.Context, site *domain.Site) error {
	if site == nil {
		return errors.New("sqlite: site must not be nil")
	}
	site.Normalize()

	localesJSON, err := json.Marshal(site.Locales)
	if err != nil {
		return fmt.Errorf("sqlite: marshal locales: %w", err)
	}
	visibilityJSON, err := json.Marshal(site.Visibility)
	if err != nil {
		return fmt.Errorf("sqlite: marshal visibility settings: %w", err)
	}
	paused := 0
	if site.AgentWritesPaused {
		paused = 1
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := s.writer(qctx).ExecContext(qctx, `
		UPDATE sites
		SET
			name = ?,
			base_url = ?,
			timezone = ?,
			default_locale = ?,
			locales = ?,
			instruction = ?,
			visibility_settings_json = ?,
			agent_writes_paused = ?,
			metadata_version = metadata_version + 1,
			schema_version = ?,
			schema_fingerprint = ?,
			updated_at = ?
		WHERE id = ?
	`,
		site.Name,
		site.BaseURL,
		site.Timezone,
		site.DefaultLocale,
		string(localesJSON),
		site.Instruction,
		string(visibilityJSON),
		paused,
		site.SchemaVersion,
		site.SchemaFingerprint,
		formatSQLiteTime(site.UpdatedAt),
		site.ID,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *siteStore) UpdateMetadata(ctx context.Context, site *domain.Site) error {
	if site == nil {
		return errors.New("sqlite: site must not be nil")
	}
	site.Normalize()
	localesJSON, err := json.Marshal(site.Locales)
	if err != nil {
		return fmt.Errorf("sqlite: marshal locales: %w", err)
	}
	paused := 0
	if site.AgentWritesPaused {
		paused = 1
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := s.writer(qctx).ExecContext(qctx, `
		UPDATE sites
		SET name = ?, base_url = ?, timezone = ?, default_locale = ?, locales = ?,
		    instruction = ?, agent_writes_paused = ?, metadata_version = metadata_version + 1, updated_at = ?
		WHERE id = ?
	`,
		site.Name, site.BaseURL, site.Timezone, site.DefaultLocale, string(localesJSON),
		site.Instruction, paused, formatSQLiteTime(site.UpdatedAt), site.ID,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	return nil
}

// UpdateMetadataSafe updates site metadata fields WITHOUT touching agent_writes_paused,
// optionally enforcing optimistic concurrency on metadata_version when expectedMetadataVersion > 0.
func (s *siteStore) UpdateMetadataSafe(ctx context.Context, site *domain.Site, expectedMetadataVersion int64) error {
	if site == nil {
		return errors.New("sqlite: site must not be nil")
	}
	site.Normalize()
	localesJSON, err := json.Marshal(site.Locales)
	if err != nil {
		return fmt.Errorf("sqlite: marshal locales: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var (
		res sql.Result
	)
	if expectedMetadataVersion > 0 {
		res, err = s.writer(qctx).ExecContext(qctx, `
			UPDATE sites
			SET name = ?, base_url = ?, timezone = ?, default_locale = ?, locales = ?,
			    instruction = ?, metadata_version = metadata_version + 1, updated_at = ?
			WHERE id = ? AND metadata_version = ?
		`,
			site.Name, site.BaseURL, site.Timezone, site.DefaultLocale, string(localesJSON),
			site.Instruction, formatSQLiteTime(site.UpdatedAt), site.ID, expectedMetadataVersion,
		)
	} else {
		res, err = s.writer(qctx).ExecContext(qctx, `
			UPDATE sites
			SET name = ?, base_url = ?, timezone = ?, default_locale = ?, locales = ?,
			    instruction = ?, metadata_version = metadata_version + 1, updated_at = ?
			WHERE id = ?
		`,
			site.Name, site.BaseURL, site.Timezone, site.DefaultLocale, string(localesJSON),
			site.Instruction, formatSQLiteTime(site.UpdatedAt), site.ID,
		)
	}
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		if expectedMetadataVersion > 0 {
			var exists int
			checkErr := s.writer(qctx).QueryRowContext(qctx, `SELECT 1 FROM sites WHERE id = ?`, site.ID).Scan(&exists)
			if checkErr == nil {
				return store.ErrVersionConflict
			}
			if !errors.Is(checkErr, sql.ErrNoRows) {
				return mapSQLiteErr(checkErr)
			}
		}
		return store.ErrNotFound
	}
	if expectedMetadataVersion > 0 {
		site.MetadataVersion = expectedMetadataVersion + 1
	}
	return nil
}

func (s *siteStore) UpdateVisibility(ctx context.Context, siteID string, visibility domain.VisibilitySettings, updatedAt time.Time) error {
	visibility.Normalize()
	visibilityJSON, err := json.Marshal(visibility)
	if err != nil {
		return fmt.Errorf("sqlite: marshal visibility settings: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := s.writer(qctx).ExecContext(qctx, `
		UPDATE sites
		SET visibility_settings_json = ?, updated_at = ?
		WHERE id = ?
	`, string(visibilityJSON), formatSQLiteTime(updatedAt), siteID)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *siteStore) SetAgentWritesPaused(ctx context.Context, siteID string, paused bool, updatedAt time.Time) error {
	_, err := s.SetAgentWritesPausedAtomic(ctx, siteID, paused, updatedAt)
	return err
}

func (s *siteStore) SetAgentWritesPausedAtomic(ctx context.Context, siteID string, paused bool, updatedAt time.Time) (bool, error) {
	p := 0
	if paused {
		p = 1
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	var changed bool
	err := s.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var cur int
		if err := tx.QueryRowContext(txCtx, `SELECT agent_writes_paused FROM sites WHERE id = ?`, siteID).Scan(&cur); err != nil {
			return mapSQLiteErr(err)
		}
		if cur == p {
			return nil
		}
		if _, err := tx.ExecContext(txCtx, `
			UPDATE sites
			SET agent_writes_paused = ?, updated_at = ?
			WHERE id = ?
		`, p, formatSQLiteTime(updatedAt), siteID); err != nil {
			return mapSQLiteErr(err)
		}
		changed = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return changed, nil
}

func (s *siteStore) BumpSchemaVersionAtomic(
	ctx context.Context,
	siteID, fingerprint string,
	snapshot *schema.SiteSchemaVersion,
	outbox *domain.OutboxEvent,
	updatedAt time.Time,
) (int, error) {
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()
	var nextVersion int
	err := s.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var curVersion int
		if err := tx.QueryRowContext(txCtx, `SELECT schema_version FROM sites WHERE id = ?`, siteID).Scan(&curVersion); err != nil {
			return mapSQLiteErr(err)
		}
		nextVersion = curVersion + 1
		res, err := tx.ExecContext(txCtx, `
			UPDATE sites
			SET schema_version = ?, schema_fingerprint = ?, updated_at = ?
			WHERE id = ? AND schema_version = ?
		`, nextVersion, fingerprint, formatSQLiteTime(updatedAt), siteID, curVersion)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return store.ErrVersionConflict
		}

		if snapshot != nil {
			snapBytes := snapshot.Snapshot
			if len(snapBytes) == 0 {
				snapBytes = json.RawMessage("{}")
			}
			if _, err := tx.ExecContext(txCtx, `
				INSERT INTO site_schema_versions (id, site_id, version, schema_fingerprint, snapshot, created_at)
				VALUES (?, ?, ?, ?, ?, ?)
			`, snapshot.ID, siteID, nextVersion, fingerprint, string(snapBytes), formatSQLiteTime(snapshot.CreatedAt)); err != nil {
				return mapSQLiteErr(err)
			}
		}
		if outbox != nil {
			if err := insertOutboxEventTx(txCtx, tx, outbox); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return nextVersion, nil
}

func scanSite(scanner rowScanner) (*domain.Site, error) {
	var (
		site           domain.Site
		localesJSON    string
		visibilityJSON string
		paused         int
		createdAt      string
		updatedAt      string
		deletedAt      sql.NullString
	)
	if err := scanner.Scan(
		&site.ID,
		&site.OrganizationID,
		&site.Slug,
		&site.Name,
		&site.BaseURL,
		&site.Timezone,
		&site.DefaultLocale,
		&localesJSON,
		&site.Instruction,
		&visibilityJSON,
		&paused,
		&site.MetadataVersion,
		&site.SchemaVersion,
		&site.SchemaFingerprint,
		&createdAt,
		&updatedAt,
		&deletedAt,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}

	if err := json.Unmarshal([]byte(localesJSON), &site.Locales); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal site locales: %w", err)
	}
	site.Visibility = domain.ParseVisibilitySettings([]byte(visibilityJSON))
	site.AgentWritesPaused = paused != 0

	var err error
	site.CreatedAt, err = parseSQLiteTime(createdAt)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse site created_at: %w", err)
	}
	site.UpdatedAt, err = parseSQLiteTime(updatedAt)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse site updated_at: %w", err)
	}
	if deletedAt.Valid && strings.TrimSpace(deletedAt.String) != "" {
		if dt, dErr := parseSQLiteTime(deletedAt.String); dErr == nil {
			site.DeletedAt = &dt
		}
	}
	site.Normalize()
	return &site, nil
}
