package postgres

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

const (
	migrationAdvisoryLockKey int64 = 791844210982144511
	defaultMigrationTimeout        = 5 * time.Minute
)

func advisoryLockKey(namespace, id string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(namespace))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(id))
	return int64(h.Sum64()) //nolint:gosec // intentional bit-preserving cast of 64-bit FNV-1a hash for PostgreSQL bigint advisory lock key
}

// Store implements store.Store backed by PostgreSQL via pgxpool.
type Store struct {
	pool             *pgxpool.Pool
	migrationTimeout time.Duration
	orgs             *organizationStore
	sites            *siteStore
	components       *componentStore
	postTypes        *postTypeStore
	entries          *entryStore
	operations       *operationStore
	previewTokens    *previewTokenStore
	media            *mediaStore
	apiKeys          *apiKeyStore
	users            *userStore
	auditLogs        *auditLogStore
	webhooks         *webhookStore
	outbox           *outboxStore
	leases           *leaseStore
	forms            *formStore
}

// PoolOptions configures PostgreSQL connection pool sizing, lifetimes, and migration timeout.
// Non-positive values preserve DSN-provided settings or package defaults.
type PoolOptions struct {
	MaxConns         int32
	MinConns         int32
	MaxConnLifetime  time.Duration
	MaxConnIdleTime  time.Duration
	MigrationTimeout time.Duration
}

func resolveMigrationTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return defaultMigrationTimeout
	}
	return d
}

func applyPoolOptions(cfg *pgxpool.Config, opts PoolOptions) {
	if cfg == nil {
		return
	}
	if opts.MaxConns > 0 {
		cfg.MaxConns = opts.MaxConns
	} else if cfg.MaxConns == 0 {
		cfg.MaxConns = 20
	}
	if opts.MinConns > 0 {
		cfg.MinConns = opts.MinConns
	}
	if opts.MaxConnLifetime > 0 {
		cfg.MaxConnLifetime = opts.MaxConnLifetime
	} else if cfg.MaxConnLifetime == 0 {
		cfg.MaxConnLifetime = 30 * time.Minute
	}
	if opts.MaxConnIdleTime > 0 {
		cfg.MaxConnIdleTime = opts.MaxConnIdleTime
	} else if cfg.MaxConnIdleTime == 0 {
		cfg.MaxConnIdleTime = 5 * time.Minute
	}
	if cfg.HealthCheckPeriod == 0 {
		cfg.HealthCheckPeriod = time.Minute
	}
}

// Open initializes a pgxpool.Pool with default pool options and verifies connectivity.
func Open(ctx context.Context, dsn string) (*Store, error) {
	return OpenWithOptions(ctx, dsn, PoolOptions{})
}

// OpenWithOptions initializes a pgxpool.Pool using the provided PoolOptions and verifies connectivity.
func OpenWithOptions(ctx context.Context, dsn string, opts PoolOptions) (*Store, error) {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return nil, errors.New("postgres: dsn must not be empty")
	}

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres: parse dsn: %w", err)
	}
	applyPoolOptions(cfg, opts)

	openCtx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	pool, err := pgxpool.NewWithConfig(openCtx, cfg)
	if err != nil {
		return nil, fmt.Errorf("postgres: create pool: %w", err)
	}

	if err := pool.Ping(openCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres: ping: %w", err)
	}

	s := &Store{
		pool:             pool,
		migrationTimeout: resolveMigrationTimeout(opts.MigrationTimeout),
	}
	s.orgs = &organizationStore{pool: pool}
	s.sites = &siteStore{pool: pool}
	s.components = &componentStore{pool: pool}
	s.postTypes = &postTypeStore{pool: pool}
	s.entries = &entryStore{pool: pool}
	s.operations = &operationStore{pool: pool}
	s.previewTokens = &previewTokenStore{pool: pool}
	s.media = &mediaStore{pool: pool}
	s.apiKeys = &apiKeyStore{pool: pool}
	s.users = &userStore{pool: pool}
	s.auditLogs = &auditLogStore{pool: pool}
	s.webhooks = &webhookStore{pool: pool}
	s.outbox = &outboxStore{pool: pool}
	s.leases = &leaseStore{pool: pool}
	s.forms = &formStore{pool: pool}
	return s, nil
}

const rollbackTimeout = 3 * time.Second

func withDefaultTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

// rollbackTx safely rolls back tx even when ctx is already canceled or expired,
// detaching cancellation with a bounded timeout so PostgreSQL receives a clean
// ROLLBACK instead of forcing the pooled connection to be discarded.
func rollbackTx(ctx context.Context, tx pgx.Tx) {
	if tx == nil {
		return
	}
	if ctx == nil {
		rbCtx, cancel := context.WithTimeout(context.Background(), rollbackTimeout)
		defer cancel()
		_ = tx.Rollback(rbCtx) //nolint:contextcheck // fallback when caller passes a nil context
		return
	}
	if ctx.Err() != nil {
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()
		_ = tx.Rollback(rbCtx)
		return
	}
	_ = tx.Rollback(ctx)
}

func (s *Store) Driver() string {
	return "postgres"
}

func (s *Store) Pool() *pgxpool.Pool {
	return s.pool
}

func (s *Store) PoolStat() *pgxpool.Stat {
	if s == nil || s.pool == nil {
		return nil
	}
	return s.pool.Stat()
}

func (s *Store) Ping(ctx context.Context) error {
	pctx, cancel := withDefaultTimeout(ctx, 5*time.Second)
	defer cancel()
	return s.pool.Ping(pctx)
}

func (s *Store) Close() error {
	s.pool.Close()
	return nil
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

// Migrate idempotently applies all embedded PostgreSQL migrations serialized
// via a transaction-scoped advisory lock.
func (s *Store) Migrate(ctx context.Context) error {
	mctx, cancel := withDefaultTimeout(ctx, resolveMigrationTimeout(s.migrationTimeout))
	defer cancel()

	tx, err := s.pool.Begin(mctx)
	if err != nil {
		return fmt.Errorf("postgres: begin migration tx: %w", err)
	}
	defer rollbackTx(mctx, tx)

	if _, err := tx.Exec(mctx, `SELECT pg_advisory_xact_lock($1)`, migrationAdvisoryLockKey); err != nil {
		return fmt.Errorf("postgres: acquire migration lock: %w", err)
	}

	if _, err := tx.Exec(mctx, `SET LOCAL lock_timeout = '10s'`); err != nil {
		return fmt.Errorf("postgres: set migration lock_timeout: %w", err)
	}

	if _, err := tx.Exec(mctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
	`); err != nil {
		return fmt.Errorf("postgres: ensure schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("postgres: read migrations dir: %w", err)
	}

	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		files = append(files, entry.Name())
	}
	sort.Strings(files)

	applied := make(map[string]struct{}, len(files))
	mRows, err := tx.Query(mctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return fmt.Errorf("postgres: list applied migrations: %w", err)
	}
	for mRows.Next() {
		var v string
		if err := mRows.Scan(&v); err != nil {
			mRows.Close()
			return fmt.Errorf("postgres: scan applied migration: %w", err)
		}
		applied[v] = struct{}{}
	}
	if err := mRows.Err(); err != nil {
		mRows.Close()
		return fmt.Errorf("postgres: iterate applied migrations: %w", err)
	}
	mRows.Close()

	for _, name := range files {
		version := strings.TrimSuffix(name, ".sql")
		if _, ok := applied[version]; ok {
			continue
		}

		sqlBytes, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("postgres: read migration %q: %w", name, err)
		}

		if _, err := tx.Exec(mctx, string(sqlBytes)); err != nil {
			return fmt.Errorf("postgres: execute migration %q: %w", version, err)
		}

		if _, err := tx.Exec(mctx, `INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2)`, version, time.Now().UTC()); err != nil {
			return fmt.Errorf("postgres: record migration %q: %w", version, err)
		}
	}

	if err := tx.Commit(mctx); err != nil {
		return fmt.Errorf("postgres: commit migrations: %w", err)
	}
	return nil
}

func mapPGErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return fmt.Errorf("%w: %v", store.ErrUniqueViolation, err)
		case "23503":
			return fmt.Errorf("%w: %v", store.ErrForeignKeyViolation, err)
		case "23514", "23502":
			return fmt.Errorf("%w: %v", store.ErrConflict, err)
		case "40P01", "40001":
			return fmt.Errorf("%w: %v", store.ErrSerializationFailure, err)
		}
	}
	return err
}

func mapPGUniqueValueErr(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return fmt.Errorf("%w: %v", store.ErrUniqueFieldConflict, err)
	}
	return mapPGErr(err)
}

// --- OrganizationStore ---

type organizationStore struct {
	pool *pgxpool.Pool
}

func (o *organizationStore) Create(ctx context.Context, org *domain.Organization) error {
	if org == nil {
		return errors.New("postgres: organization must not be nil")
	}
	notifJSON, err := json.Marshal(org.Notifications)
	if err != nil {
		return fmt.Errorf("postgres: marshal organization notifications: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = o.pool.Exec(qctx, `
		INSERT INTO organizations (id, slug, name, mfa_policy, notification_settings_json, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, org.ID, org.Slug, org.Name, org.MFAPolicy, string(notifJSON), org.CreatedAt.UTC(), org.UpdatedAt.UTC())
	return mapPGErr(err)
}

func (o *organizationStore) GetByID(ctx context.Context, id string) (*domain.Organization, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := o.pool.QueryRow(qctx, `
		SELECT id, slug, name, mfa_policy, notification_settings_json, created_at, updated_at
		FROM organizations
		WHERE id = $1
	`, id)
	return scanOrganization(row)
}

func (o *organizationStore) GetBySlug(ctx context.Context, slug string) (*domain.Organization, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := o.pool.QueryRow(qctx, `
		SELECT id, slug, name, mfa_policy, notification_settings_json, created_at, updated_at
		FROM organizations
		WHERE slug = $1
	`, slug)
	return scanOrganization(row)
}

func (o *organizationStore) List(ctx context.Context) ([]domain.Organization, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := o.pool.Query(qctx, `
		SELECT id, slug, name, mfa_policy, notification_settings_json, created_at, updated_at
		FROM organizations
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, mapPGErr(err)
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
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (o *organizationStore) Update(ctx context.Context, org *domain.Organization) error {
	if org == nil {
		return errors.New("postgres: organization must not be nil")
	}
	notifJSON, err := json.Marshal(org.Notifications)
	if err != nil {
		return fmt.Errorf("postgres: marshal organization notifications: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := o.pool.Exec(qctx, `
		UPDATE organizations
		SET name = $1, mfa_policy = $2, notification_settings_json = $3, updated_at = $4
		WHERE id = $5
	`, org.Name, org.MFAPolicy, string(notifJSON), org.UpdatedAt.UTC(), org.ID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func scanOrganization(row pgx.Row) (*domain.Organization, error) {
	var (
		org       domain.Organization
		notifJSON string
	)
	if err := row.Scan(&org.ID, &org.Slug, &org.Name, &org.MFAPolicy, &notifJSON, &org.CreatedAt, &org.UpdatedAt); err != nil {
		return nil, mapPGErr(err)
	}
	org.Notifications = domain.ParseNotificationSettings([]byte(notifJSON))
	org.CreatedAt = org.CreatedAt.UTC()
	org.UpdatedAt = org.UpdatedAt.UTC()
	return &org, nil
}

// --- SiteStore ---

type siteStore struct {
	pool *pgxpool.Pool
}

func (s *siteStore) Create(ctx context.Context, site *domain.Site) error {
	if site == nil {
		return errors.New("postgres: site must not be nil")
	}
	site.Normalize()
	if site.MetadataVersion <= 0 {
		site.MetadataVersion = 1
	}

	localesJSON, err := json.Marshal(site.Locales)
	if err != nil {
		return fmt.Errorf("postgres: marshal locales: %w", err)
	}
	visibilityJSON, err := json.Marshal(site.Visibility)
	if err != nil {
		return fmt.Errorf("postgres: marshal visibility settings: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = s.pool.Exec(qctx, `
		INSERT INTO sites (
			id, organization_id, slug, name, base_url, timezone,
			default_locale, locales, instruction,
			visibility_settings_json,
			agent_writes_paused, metadata_version, schema_version, schema_fingerprint,
			created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10::jsonb, $11, $12, $13, $14, $15, $16)
	`,
		site.ID,
		site.OrganizationID,
		site.Slug,
		site.Name,
		site.BaseURL,
		site.Timezone,
		site.DefaultLocale,
		localesJSON,
		site.Instruction,
		visibilityJSON,
		site.AgentWritesPaused,
		site.MetadataVersion,
		site.SchemaVersion,
		site.SchemaFingerprint,
		site.CreatedAt.UTC(),
		site.UpdatedAt.UTC(),
	)
	return mapPGErr(err)
}

func (s *siteStore) GetByID(ctx context.Context, id string) (*domain.Site, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := s.pool.QueryRow(qctx, `
		SELECT
			id, organization_id, slug, name, base_url, timezone,
			default_locale, locales, instruction,
			visibility_settings_json,
			agent_writes_paused, metadata_version, schema_version, schema_fingerprint,
			created_at, updated_at, deleted_at
		FROM sites
		WHERE id = $1 AND deleted_at IS NULL
	`, id)
	return scanSite(row)
}

func (s *siteStore) GetBySlug(ctx context.Context, orgID, slug string) (*domain.Site, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := s.pool.QueryRow(qctx, `
		SELECT
			id, organization_id, slug, name, base_url, timezone,
			default_locale, locales, instruction,
			visibility_settings_json,
			agent_writes_paused, metadata_version, schema_version, schema_fingerprint,
			created_at, updated_at, deleted_at
		FROM sites
		WHERE organization_id = $1 AND slug = $2 AND deleted_at IS NULL
	`, orgID, slug)
	return scanSite(row)
}

func (s *siteStore) GetDeletedBySlug(ctx context.Context, orgID, slug string) (*domain.Site, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := s.pool.QueryRow(qctx, `
		SELECT
			id, organization_id, slug, name, base_url, timezone,
			default_locale, locales, instruction,
			visibility_settings_json,
			agent_writes_paused, metadata_version, schema_version, schema_fingerprint,
			created_at, updated_at, deleted_at
		FROM sites
		WHERE organization_id = $1 AND slug = $2 AND deleted_at IS NOT NULL
	`, orgID, slug)
	return scanSite(row)
}

func (s *siteStore) ListByOrg(ctx context.Context, orgID string) ([]domain.Site, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := s.pool.Query(qctx, `
		SELECT
			id, organization_id, slug, name, base_url, timezone,
			default_locale, locales, instruction,
			visibility_settings_json,
			agent_writes_paused, metadata_version, schema_version, schema_fingerprint,
			created_at, updated_at, deleted_at
		FROM sites
		WHERE organization_id = $1 AND deleted_at IS NULL
		ORDER BY created_at ASC, id ASC
	`, orgID)
	if err != nil {
		return nil, mapPGErr(err)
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
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (s *siteStore) ListDeletedByOrg(ctx context.Context, orgID string) ([]domain.Site, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := s.pool.Query(qctx, `
		SELECT
			id, organization_id, slug, name, base_url, timezone,
			default_locale, locales, instruction,
			visibility_settings_json,
			agent_writes_paused, metadata_version, schema_version, schema_fingerprint,
			created_at, updated_at, deleted_at
		FROM sites
		WHERE organization_id = $1 AND deleted_at IS NOT NULL
		ORDER BY deleted_at DESC, id ASC
	`, orgID)
	if err != nil {
		return nil, mapPGErr(err)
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
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (s *siteStore) SoftDelete(ctx context.Context, siteID string, deletedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	ts := deletedAt.UTC()
	tag, err := s.pool.Exec(qctx, `
		UPDATE sites SET deleted_at = $1, updated_at = $2
		WHERE id = $3 AND deleted_at IS NULL
	`, ts, ts, siteID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *siteStore) Restore(ctx context.Context, siteID string, updatedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	tag, err := s.pool.Exec(qctx, `
		UPDATE sites SET deleted_at = NULL, updated_at = $1
		WHERE id = $2 AND deleted_at IS NOT NULL
	`, updatedAt.UTC(), siteID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *siteStore) HardDelete(ctx context.Context, siteID string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	tag, err := s.pool.Exec(qctx, `
		DELETE FROM sites WHERE id = $1 AND deleted_at IS NOT NULL
	`, siteID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *siteStore) Update(ctx context.Context, site *domain.Site) error {
	if site == nil {
		return errors.New("postgres: site must not be nil")
	}
	site.Normalize()

	localesJSON, err := json.Marshal(site.Locales)
	if err != nil {
		return fmt.Errorf("postgres: marshal locales: %w", err)
	}
	visibilityJSON, err := json.Marshal(site.Visibility)
	if err != nil {
		return fmt.Errorf("postgres: marshal visibility settings: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := s.pool.Exec(qctx, `
		UPDATE sites
		SET
			name = $1,
			base_url = $2,
			timezone = $3,
			default_locale = $4,
			locales = $5::jsonb,
			instruction = $6,
			visibility_settings_json = $7::jsonb,
			agent_writes_paused = $8,
			metadata_version = metadata_version + 1,
			schema_version = $9,
			schema_fingerprint = $10,
			updated_at = $11
		WHERE id = $12
	`,
		site.Name,
		site.BaseURL,
		site.Timezone,
		site.DefaultLocale,
		localesJSON,
		site.Instruction,
		visibilityJSON,
		site.AgentWritesPaused,
		site.SchemaVersion,
		site.SchemaFingerprint,
		site.UpdatedAt.UTC(),
		site.ID,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *siteStore) UpdateMetadata(ctx context.Context, site *domain.Site) error {
	if site == nil {
		return errors.New("postgres: site must not be nil")
	}
	site.Normalize()
	localesJSON, err := json.Marshal(site.Locales)
	if err != nil {
		return fmt.Errorf("postgres: marshal locales: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := s.pool.Exec(qctx, `
		UPDATE sites
		SET name = $1, base_url = $2, timezone = $3, default_locale = $4, locales = $5::jsonb,
		    instruction = $6, agent_writes_paused = $7, metadata_version = metadata_version + 1, updated_at = $8
		WHERE id = $9
	`,
		site.Name, site.BaseURL, site.Timezone, site.DefaultLocale, localesJSON,
		site.Instruction, site.AgentWritesPaused, site.UpdatedAt.UTC(), site.ID,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// UpdateMetadataSafe updates site metadata fields WITHOUT touching agent_writes_paused,
// optionally enforcing optimistic concurrency on metadata_version when expectedMetadataVersion > 0.
func (s *siteStore) UpdateMetadataSafe(ctx context.Context, site *domain.Site, expectedMetadataVersion int64) error {
	if site == nil {
		return errors.New("postgres: site must not be nil")
	}
	site.Normalize()
	localesJSON, err := json.Marshal(site.Locales)
	if err != nil {
		return fmt.Errorf("postgres: marshal locales: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var tag pgconn.CommandTag
	if expectedMetadataVersion > 0 {
		tag, err = s.pool.Exec(qctx, `
			UPDATE sites
			SET name = $1, base_url = $2, timezone = $3, default_locale = $4, locales = $5::jsonb,
			    instruction = $6, metadata_version = metadata_version + 1, updated_at = $7
			WHERE id = $8 AND metadata_version = $9
		`,
			site.Name, site.BaseURL, site.Timezone, site.DefaultLocale, localesJSON,
			site.Instruction, site.UpdatedAt.UTC(), site.ID, expectedMetadataVersion,
		)
	} else {
		tag, err = s.pool.Exec(qctx, `
			UPDATE sites
			SET name = $1, base_url = $2, timezone = $3, default_locale = $4, locales = $5::jsonb,
			    instruction = $6, metadata_version = metadata_version + 1, updated_at = $7
			WHERE id = $8
		`,
			site.Name, site.BaseURL, site.Timezone, site.DefaultLocale, localesJSON,
			site.Instruction, site.UpdatedAt.UTC(), site.ID,
		)
	}
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		if expectedMetadataVersion > 0 {
			var exists int
			checkErr := s.pool.QueryRow(qctx, `SELECT 1 FROM sites WHERE id = $1`, site.ID).Scan(&exists)
			if checkErr == nil {
				return store.ErrVersionConflict
			}
			if !errors.Is(checkErr, pgx.ErrNoRows) {
				return mapPGErr(checkErr)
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
		return fmt.Errorf("postgres: marshal visibility settings: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := s.pool.Exec(qctx, `
		UPDATE sites
		SET visibility_settings_json = $1::jsonb, updated_at = $2
		WHERE id = $3
	`, visibilityJSON, updatedAt.UTC(), siteID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *siteStore) SetAgentWritesPaused(ctx context.Context, siteID string, paused bool, updatedAt time.Time) error {
	_, err := s.SetAgentWritesPausedAtomic(ctx, siteID, paused, updatedAt)
	return err
}

func (s *siteStore) SetAgentWritesPausedAtomic(ctx context.Context, siteID string, paused bool, updatedAt time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := s.pool.Begin(qctx)
	if err != nil {
		return false, fmt.Errorf("postgres: begin set agent_writes_paused tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var cur bool
	if err := tx.QueryRow(qctx, `SELECT agent_writes_paused FROM sites WHERE id = $1 FOR UPDATE`, siteID).Scan(&cur); err != nil {
		return false, mapPGErr(err)
	}
	if cur == paused {
		return false, nil
	}
	if _, err := tx.Exec(qctx, `
		UPDATE sites
		SET agent_writes_paused = $1, updated_at = $2
		WHERE id = $3
	`, paused, updatedAt.UTC(), siteID); err != nil {
		return false, mapPGErr(err)
	}
	if err := tx.Commit(qctx); err != nil {
		return false, fmt.Errorf("postgres: commit set agent_writes_paused tx: %w", err)
	}
	return true, nil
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

	tx, err := s.pool.Begin(qctx)
	if err != nil {
		return 0, fmt.Errorf("postgres: begin bump site schema tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var curVersion int
	if err := tx.QueryRow(qctx, `SELECT schema_version FROM sites WHERE id = $1 FOR UPDATE`, siteID).Scan(&curVersion); err != nil {
		return 0, mapPGErr(err)
	}
	nextVersion := curVersion + 1
	tag, err := tx.Exec(qctx, `
		UPDATE sites
		SET schema_version = $1, schema_fingerprint = $2, updated_at = $3
		WHERE id = $4 AND schema_version = $5
	`, nextVersion, fingerprint, updatedAt.UTC(), siteID, curVersion)
	if err != nil {
		return 0, mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return 0, store.ErrVersionConflict
	}

	if snapshot != nil {
		snapBytes := snapshot.Snapshot
		if len(snapBytes) == 0 {
			snapBytes = json.RawMessage("{}")
		}
		if _, err := tx.Exec(qctx, `
			INSERT INTO site_schema_versions (id, site_id, version, schema_fingerprint, snapshot, created_at)
			VALUES ($1, $2, $3, $4, $5::jsonb, $6)
		`, snapshot.ID, siteID, nextVersion, fingerprint, []byte(snapBytes), snapshot.CreatedAt.UTC()); err != nil {
			return 0, mapPGErr(err)
		}
	}
	if outbox != nil {
		if err := pgInsertOutboxEventTx(qctx, tx, outbox); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(qctx); err != nil {
		return 0, fmt.Errorf("postgres: commit bump site schema tx: %w", err)
	}
	return nextVersion, nil
}

func scanSite(row pgx.Row) (*domain.Site, error) {
	var (
		site           domain.Site
		localesJSON    []byte
		visibilityJSON []byte
		deletedAt      *time.Time
	)
	if err := row.Scan(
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
		&site.AgentWritesPaused,
		&site.MetadataVersion,
		&site.SchemaVersion,
		&site.SchemaFingerprint,
		&site.CreatedAt,
		&site.UpdatedAt,
		&deletedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}

	if err := json.Unmarshal(localesJSON, &site.Locales); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal site locales: %w", err)
	}
	site.Visibility = domain.ParseVisibilitySettings(visibilityJSON)
	site.CreatedAt = site.CreatedAt.UTC()
	site.UpdatedAt = site.UpdatedAt.UTC()
	if deletedAt != nil {
		utc := deletedAt.UTC()
		site.DeletedAt = &utc
	}
	site.Normalize()
	return &site, nil
}
