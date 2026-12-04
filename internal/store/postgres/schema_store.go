package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

// --- SiteSchemaVersion methods on siteStore ---

func (s *siteStore) CreateSchemaVersion(ctx context.Context, ver *schema.SiteSchemaVersion) error {
	if ver == nil {
		return errors.New("postgres: site schema version must not be nil")
	}
	snapshot := ver.Snapshot
	if len(snapshot) == 0 {
		snapshot = json.RawMessage("{}")
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := s.pool.Exec(qctx, `
		INSERT INTO site_schema_versions (id, site_id, version, schema_fingerprint, snapshot, created_at)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6)
	`,
		ver.ID,
		ver.SiteID,
		ver.Version,
		ver.SchemaFingerprint,
		[]byte(snapshot),
		ver.CreatedAt.UTC(),
	)
	return mapPGErr(err)
}

func (s *siteStore) GetSchemaVersionByFingerprint(ctx context.Context, siteID, fingerprint string) (*schema.SiteSchemaVersion, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := s.pool.QueryRow(qctx, `
		SELECT id, site_id, version, schema_fingerprint, snapshot, created_at
		FROM site_schema_versions
		WHERE site_id = $1 AND schema_fingerprint = $2
		ORDER BY version DESC
		LIMIT 1
	`, siteID, fingerprint)

	var (
		ver      schema.SiteSchemaVersion
		snapshot []byte
	)
	if err := row.Scan(&ver.ID, &ver.SiteID, &ver.Version, &ver.SchemaFingerprint, &snapshot, &ver.CreatedAt); err != nil {
		return nil, mapPGErr(err)
	}
	ver.Snapshot = json.RawMessage(snapshot)
	ver.CreatedAt = ver.CreatedAt.UTC()
	return &ver, nil
}

// --- ComponentStore ---

type componentStore struct {
	pool *pgxpool.Pool
}

func (c *componentStore) Create(ctx context.Context, comp *schema.Component) error {
	if comp == nil {
		return errors.New("postgres: component must not be nil")
	}
	comp.Normalize()

	fieldsJSON, err := json.Marshal(comp.Fields)
	if err != nil {
		return fmt.Errorf("postgres: marshal component fields: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = c.pool.Exec(qctx, `
		INSERT INTO components (
			id, site_id, slug, label, instruction, ai_writable,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11)
	`,
		comp.ID,
		comp.SiteID,
		comp.Slug,
		comp.Label,
		comp.Instruction,
		comp.IsAIWritable(),
		fieldsJSON,
		comp.SchemaVersion,
		comp.SchemaFingerprint,
		comp.CreatedAt.UTC(),
		comp.UpdatedAt.UTC(),
	)
	return mapPGErr(err)
}

func (c *componentStore) GetBySlug(ctx context.Context, siteID, slug string) (*schema.Component, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := c.pool.QueryRow(qctx, `
		SELECT
			id, site_id, slug, label, instruction, ai_writable,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM components
		WHERE site_id = $1 AND slug = $2
	`, siteID, slug)
	return scanComponent(row)
}

func (c *componentStore) ListBySite(ctx context.Context, siteID string) ([]schema.Component, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := c.pool.Query(qctx, `
		SELECT
			id, site_id, slug, label, instruction, ai_writable,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM components
		WHERE site_id = $1
		ORDER BY slug ASC
	`, siteID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]schema.Component, 0)
	for rows.Next() {
		comp, err := scanComponent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *comp)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (c *componentStore) Update(ctx context.Context, comp *schema.Component) error {
	if comp == nil {
		return errors.New("postgres: component must not be nil")
	}
	comp.Normalize()

	fieldsJSON, err := json.Marshal(comp.Fields)
	if err != nil {
		return fmt.Errorf("postgres: marshal component fields: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := c.pool.Exec(qctx, `
		UPDATE components
		SET
			label = $1,
			instruction = $2,
			ai_writable = $3,
			fields = $4::jsonb,
			schema_version = $5,
			schema_fingerprint = $6,
			updated_at = $7
		WHERE id = $8
	`,
		comp.Label,
		comp.Instruction,
		comp.IsAIWritable(),
		fieldsJSON,
		comp.SchemaVersion,
		comp.SchemaFingerprint,
		comp.UpdatedAt.UTC(),
		comp.ID,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (c *componentStore) Delete(ctx context.Context, siteID, slug string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := c.pool.Exec(qctx, `
		DELETE FROM components
		WHERE site_id = $1 AND slug = $2
	`, siteID, slug)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func scanComponent(row pgx.Row) (*schema.Component, error) {
	var (
		comp       schema.Component
		aiWritable bool
		fieldsJSON []byte
	)
	if err := row.Scan(
		&comp.ID,
		&comp.SiteID,
		&comp.Slug,
		&comp.Label,
		&comp.Instruction,
		&aiWritable,
		&fieldsJSON,
		&comp.SchemaVersion,
		&comp.SchemaFingerprint,
		&comp.CreatedAt,
		&comp.UpdatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}

	comp.AIWritable = schema.BoolPtr(aiWritable)
	if err := json.Unmarshal(fieldsJSON, &comp.Fields); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal component fields: %w", err)
	}
	comp.CreatedAt = comp.CreatedAt.UTC()
	comp.UpdatedAt = comp.UpdatedAt.UTC()
	comp.Normalize()
	return &comp, nil
}

// --- PostTypeStore ---

type postTypeStore struct {
	pool *pgxpool.Pool
}

func (p *postTypeStore) Create(ctx context.Context, pt *schema.PostType) error {
	if pt == nil {
		return errors.New("postgres: post type must not be nil")
	}
	pt.Normalize()

	capsJSON, err := json.Marshal(pt.Capabilities)
	if err != nil {
		return fmt.Errorf("postgres: marshal post type capabilities: %w", err)
	}
	fieldsJSON, err := json.Marshal(pt.Fields)
	if err != nil {
		return fmt.Errorf("postgres: marshal post type fields: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = p.pool.Exec(qctx, `
		INSERT INTO post_types (
			id, site_id, slug, singular_name, plural_name, kind, instruction,
			capabilities, url_template, display_field, slug_source_field,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11, $12::jsonb, $13, $14, $15, $16)
	`,
		pt.ID,
		pt.SiteID,
		pt.Slug,
		pt.SingularName,
		pt.PluralName,
		pt.Kind,
		pt.Instruction,
		capsJSON,
		pt.URLTemplate,
		pt.DisplayField,
		pt.SlugSourceField,
		fieldsJSON,
		pt.SchemaVersion,
		pt.SchemaFingerprint,
		pt.CreatedAt.UTC(),
		pt.UpdatedAt.UTC(),
	)
	return mapPGErr(err)
}

func (p *postTypeStore) GetBySlug(ctx context.Context, siteID, slug string) (*schema.PostType, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := p.pool.QueryRow(qctx, `
		SELECT
			id, site_id, slug, singular_name, plural_name, kind, instruction,
			capabilities, url_template, display_field, slug_source_field,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM post_types
		WHERE site_id = $1 AND slug = $2
	`, siteID, slug)
	return scanPostType(row)
}

func (p *postTypeStore) ListBySite(ctx context.Context, siteID string) ([]schema.PostType, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := p.pool.Query(qctx, `
		SELECT
			id, site_id, slug, singular_name, plural_name, kind, instruction,
			capabilities, url_template, display_field, slug_source_field,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM post_types
		WHERE site_id = $1
		ORDER BY slug ASC
	`, siteID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]schema.PostType, 0)
	for rows.Next() {
		pt, err := scanPostType(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *pt)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (p *postTypeStore) Update(ctx context.Context, pt *schema.PostType) error {
	if pt == nil {
		return errors.New("postgres: post type must not be nil")
	}
	pt.Normalize()

	capsJSON, err := json.Marshal(pt.Capabilities)
	if err != nil {
		return fmt.Errorf("postgres: marshal post type capabilities: %w", err)
	}
	fieldsJSON, err := json.Marshal(pt.Fields)
	if err != nil {
		return fmt.Errorf("postgres: marshal post type fields: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := p.pool.Exec(qctx, `
		UPDATE post_types
		SET
			singular_name = $1,
			plural_name = $2,
			kind = $3,
			instruction = $4,
			capabilities = $5::jsonb,
			url_template = $6,
			display_field = $7,
			slug_source_field = $8,
			fields = $9::jsonb,
			schema_version = $10,
			schema_fingerprint = $11,
			updated_at = $12
		WHERE id = $13
	`,
		pt.SingularName,
		pt.PluralName,
		pt.Kind,
		pt.Instruction,
		capsJSON,
		pt.URLTemplate,
		pt.DisplayField,
		pt.SlugSourceField,
		fieldsJSON,
		pt.SchemaVersion,
		pt.SchemaFingerprint,
		pt.UpdatedAt.UTC(),
		pt.ID,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (p *postTypeStore) Delete(ctx context.Context, siteID, slug string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := p.pool.Exec(qctx, `
		DELETE FROM post_types
		WHERE site_id = $1 AND slug = $2
	`, siteID, slug)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (p *postTypeStore) CreateSchemaVersion(ctx context.Context, ver *schema.PostTypeSchemaVersion) error {
	if ver == nil {
		return errors.New("postgres: post type schema version must not be nil")
	}
	snapshot := ver.Snapshot
	if len(snapshot) == 0 {
		snapshot = json.RawMessage("{}")
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := p.pool.Exec(qctx, `
		INSERT INTO post_type_schema_versions (
			id, post_type_id, site_id, version, schema_fingerprint, snapshot, created_at
		) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)
	`,
		ver.ID,
		ver.PostTypeID,
		ver.SiteID,
		ver.Version,
		ver.SchemaFingerprint,
		[]byte(snapshot),
		ver.CreatedAt.UTC(),
	)
	return mapPGErr(err)
}

func (p *postTypeStore) ListSchemaVersions(ctx context.Context, postTypeID string) ([]schema.PostTypeSchemaVersion, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := p.pool.Query(qctx, `
		SELECT id, post_type_id, site_id, version, schema_fingerprint, snapshot, created_at
		FROM post_type_schema_versions
		WHERE post_type_id = $1
		ORDER BY version DESC
	`, postTypeID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]schema.PostTypeSchemaVersion, 0)
	for rows.Next() {
		ver, err := scanPostTypeSchemaVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ver)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (p *postTypeStore) GetSchemaVersionByFingerprint(ctx context.Context, siteID, fingerprint string) (*schema.PostTypeSchemaVersion, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := p.pool.QueryRow(qctx, `
		SELECT id, post_type_id, site_id, version, schema_fingerprint, snapshot, created_at
		FROM post_type_schema_versions
		WHERE site_id = $1 AND schema_fingerprint = $2
		ORDER BY version DESC
		LIMIT 1
	`, siteID, fingerprint)
	return scanPostTypeSchemaVersion(row)
}

// RunSchemaMutationTx executes fn inside a single atomic PostgreSQL transaction holding
// a row-level FOR NO KEY UPDATE lock on the target site row to serialize concurrent schema
// mutations without conflicting with FOR KEY SHARE foreign-key checks from concurrent entry writes.
func (p *postTypeStore) RunSchemaMutationTx(ctx context.Context, siteID string, fn func(ctx context.Context, tx store.SchemaMutationTx) error) error {
	qctx, cancel := withDefaultTimeout(ctx, 30*time.Second)
	defer cancel()

	tx, err := p.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin schema mutation tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var curSiteVersion int
	if err := tx.QueryRow(qctx, `SELECT schema_version FROM sites WHERE id = $1 FOR NO KEY UPDATE`, siteID).Scan(&curSiteVersion); err != nil {
		return mapPGErr(err)
	}

	ptx := &pgSchemaMutationTx{tx: tx, siteID: siteID, lockedPostTypes: make(map[string]bool)}
	if err := fn(qctx, ptx); err != nil {
		return err
	}
	if err := tx.Commit(qctx); err != nil {
		return fmt.Errorf("postgres: commit schema mutation tx: %w", err)
	}
	return nil
}

func (p *postTypeStore) GetSchemaReindexJob(ctx context.Context, siteID, postTypeID string) (*store.SchemaReindexJob, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	var job store.SchemaReindexJob
	err := p.pool.QueryRow(qctx, `
		SELECT site_id, post_type_id, target_schema_version, last_entry_id, components_digest, attempts, next_attempt_at, last_error, updated_at
		FROM schema_reindex_jobs
		WHERE site_id = $1 AND post_type_id = $2
	`, siteID, postTypeID).Scan(&job.SiteID, &job.PostTypeID, &job.TargetSchemaVersion, &job.LastEntryID, &job.ComponentsDigest, &job.Attempts, &job.NextAttemptAt, &job.LastError, &job.UpdatedAt)
	if err != nil {
		return nil, mapPGErr(err)
	}
	job.NextAttemptAt = job.NextAttemptAt.UTC()
	job.UpdatedAt = job.UpdatedAt.UTC()
	return &job, nil
}

func (p *postTypeStore) ListPendingSchemaReindexJobs(ctx context.Context, now time.Time, limit int) ([]store.SchemaReindexJob, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	rows, err := p.pool.Query(qctx, `
		SELECT site_id, post_type_id, target_schema_version, last_entry_id, components_digest, attempts, next_attempt_at, last_error, updated_at
		FROM schema_reindex_jobs
		WHERE attempts < 10 AND next_attempt_at <= $1
		ORDER BY next_attempt_at ASC, updated_at ASC, site_id ASC, post_type_id ASC
		LIMIT $2
	`, now.UTC(), limit)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]store.SchemaReindexJob, 0)
	for rows.Next() {
		var job store.SchemaReindexJob
		if err := rows.Scan(&job.SiteID, &job.PostTypeID, &job.TargetSchemaVersion, &job.LastEntryID, &job.ComponentsDigest, &job.Attempts, &job.NextAttemptAt, &job.LastError, &job.UpdatedAt); err != nil {
			return nil, mapPGErr(err)
		}
		job.NextAttemptAt = job.NextAttemptAt.UTC()
		job.UpdatedAt = job.UpdatedAt.UTC()
		out = append(out, job)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (p *postTypeStore) AdvanceSchemaReindexJob(ctx context.Context, siteID, postTypeID string, targetSchemaVersion, expectedSiteSchemaVersion int, expectedDigest, lastEntryID, componentsDigest string, updatedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := p.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin advance schema reindex job: %w", err)
	}
	defer rollbackTx(qctx, tx)

	if expectedSiteSchemaVersion > 0 {
		var curSiteVer int
		if err := tx.QueryRow(qctx, `SELECT schema_version FROM sites WHERE id = $1 FOR SHARE`, siteID).Scan(&curSiteVer); err != nil {
			return mapPGErr(err)
		}
		if curSiteVer != expectedSiteSchemaVersion {
			return store.ErrSchemaVersionConflict
		}
	}
	tag, err := tx.Exec(qctx, `
		UPDATE schema_reindex_jobs
		SET last_entry_id = $1,
		    components_digest = $2,
		    attempts = CASE WHEN $1 <> '' THEN 0 ELSE attempts END,
		    next_attempt_at = CASE WHEN $1 <> '' THEN to_timestamp(0) ELSE next_attempt_at END,
		    last_error = CASE WHEN $1 <> '' THEN '' ELSE last_error END,
		    updated_at = $3
		WHERE site_id = $4 AND post_type_id = $5 AND target_schema_version = $6
		  AND ($7 = '' OR components_digest = '' OR components_digest = $7 OR components_digest = $2)
	`, lastEntryID, componentsDigest, updatedAt.UTC(), siteID, postTypeID, targetSchemaVersion, expectedDigest)
	if err != nil {
		return mapPGErr(err)
	}
	if (expectedSiteSchemaVersion > 0 || expectedDigest != "") && tag.RowsAffected() == 0 {
		return store.ErrSchemaVersionConflict
	}
	return tx.Commit(qctx)
}

func (p *postTypeStore) RecordSchemaReindexJobFailure(ctx context.Context, siteID, postTypeID string, targetSchemaVersion int, lastError string, nextAttemptAt, updatedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	if len(lastError) > 1024 {
		lastError = lastError[:1024]
	}
	_, err := p.pool.Exec(qctx, `
		UPDATE schema_reindex_jobs
		SET attempts = attempts + 1, last_error = $1, next_attempt_at = $2, updated_at = $3
		WHERE site_id = $4 AND post_type_id = $5 AND target_schema_version = $6
	`, lastError, nextAttemptAt.UTC(), updatedAt.UTC(), siteID, postTypeID, targetSchemaVersion)
	return mapPGErr(err)
}

func (p *postTypeStore) CompleteSchemaReindexJob(ctx context.Context, siteID, postTypeID string, targetSchemaVersion, expectedSiteSchemaVersion int, expectedDigest string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := p.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin complete schema reindex job: %w", err)
	}
	defer rollbackTx(qctx, tx)

	if expectedSiteSchemaVersion > 0 {
		var curSiteVer int
		if err := tx.QueryRow(qctx, `SELECT schema_version FROM sites WHERE id = $1 FOR SHARE`, siteID).Scan(&curSiteVer); err != nil {
			return mapPGErr(err)
		}
		if curSiteVer != expectedSiteSchemaVersion {
			return store.ErrSchemaVersionConflict
		}
	}
	tag, err := tx.Exec(qctx, `
		DELETE FROM schema_reindex_jobs
		WHERE site_id = $1 AND post_type_id = $2 AND target_schema_version = $3
		  AND ($4 = '' OR components_digest = '' OR components_digest = $4)
	`, siteID, postTypeID, targetSchemaVersion, expectedDigest)
	if err != nil {
		return mapPGErr(err)
	}
	if expectedDigest != "" && tag.RowsAffected() == 0 {
		var stillExists int
		if err := tx.QueryRow(qctx, `SELECT 1 FROM schema_reindex_jobs WHERE site_id = $1 AND post_type_id = $2`, siteID, postTypeID).Scan(&stillExists); err == nil {
			return store.ErrSchemaVersionConflict
		}
	}
	return tx.Commit(qctx)
}

type pgSchemaMutationTx struct {
	tx              pgx.Tx
	siteID          string
	lockedPostTypes map[string]bool
}

func (t *pgSchemaMutationTx) ListComponents(ctx context.Context) ([]schema.Component, error) {
	rows, err := t.tx.Query(ctx, `
		SELECT
			id, site_id, slug, label, instruction, ai_writable,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM components
		WHERE site_id = $1
		ORDER BY slug ASC
	`, t.siteID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]schema.Component, 0)
	for rows.Next() {
		comp, err := scanComponent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *comp)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (t *pgSchemaMutationTx) GetComponentBySlug(ctx context.Context, slug string) (*schema.Component, error) {
	row := t.tx.QueryRow(ctx, `
		SELECT
			id, site_id, slug, label, instruction, ai_writable,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM components
		WHERE site_id = $1 AND slug = $2
	`, t.siteID, slug)
	return scanComponent(row)
}

func (t *pgSchemaMutationTx) CreateComponent(ctx context.Context, comp *schema.Component) error {
	if comp == nil {
		return errors.New("postgres: component must not be nil")
	}
	comp.Normalize()
	fieldsJSON, err := json.Marshal(comp.Fields)
	if err != nil {
		return fmt.Errorf("postgres: marshal component fields: %w", err)
	}
	_, err = t.tx.Exec(ctx, `
		INSERT INTO components (
			id, site_id, slug, label, instruction, ai_writable,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11)
	`,
		comp.ID,
		comp.SiteID,
		comp.Slug,
		comp.Label,
		comp.Instruction,
		comp.IsAIWritable(),
		fieldsJSON,
		comp.SchemaVersion,
		comp.SchemaFingerprint,
		comp.CreatedAt.UTC(),
		comp.UpdatedAt.UTC(),
	)
	return mapPGErr(err)
}

func (t *pgSchemaMutationTx) UpdateComponentCAS(ctx context.Context, comp *schema.Component, expectedVersion int) error {
	if comp == nil {
		return errors.New("postgres: component must not be nil")
	}
	comp.Normalize()
	fieldsJSON, err := json.Marshal(comp.Fields)
	if err != nil {
		return fmt.Errorf("postgres: marshal component fields: %w", err)
	}
	tag, err := t.tx.Exec(ctx, `
		UPDATE components
		SET
			label = $1,
			instruction = $2,
			ai_writable = $3,
			fields = $4::jsonb,
			schema_version = $5,
			schema_fingerprint = $6,
			updated_at = $7
		WHERE id = $8 AND schema_version = $9
	`,
		comp.Label,
		comp.Instruction,
		comp.IsAIWritable(),
		fieldsJSON,
		comp.SchemaVersion,
		comp.SchemaFingerprint,
		comp.UpdatedAt.UTC(),
		comp.ID,
		expectedVersion,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrVersionConflict
	}
	return nil
}

func (t *pgSchemaMutationTx) DeleteComponent(ctx context.Context, slug string) error {
	tag, err := t.tx.Exec(ctx, `
		DELETE FROM components
		WHERE site_id = $1 AND slug = $2
	`, t.siteID, slug)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (t *pgSchemaMutationTx) ListPostTypes(ctx context.Context) ([]schema.PostType, error) {
	rows, err := t.tx.Query(ctx, `
		SELECT
			id, site_id, slug, singular_name, plural_name, kind, instruction,
			capabilities, url_template, display_field, slug_source_field,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM post_types
		WHERE site_id = $1
		ORDER BY slug ASC
	`, t.siteID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]schema.PostType, 0)
	for rows.Next() {
		pt, err := scanPostType(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *pt)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (t *pgSchemaMutationTx) GetPostTypeBySlug(ctx context.Context, slug string) (*schema.PostType, error) {
	row := t.tx.QueryRow(ctx, `
		SELECT
			id, site_id, slug, singular_name, plural_name, kind, instruction,
			capabilities, url_template, display_field, slug_source_field,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM post_types
		WHERE site_id = $1 AND slug = $2
	`, t.siteID, slug)
	return scanPostType(row)
}

func (t *pgSchemaMutationTx) CreatePostType(ctx context.Context, pt *schema.PostType) error {
	if pt == nil {
		return errors.New("postgres: post type must not be nil")
	}
	pt.Normalize()
	capsJSON, err := json.Marshal(pt.Capabilities)
	if err != nil {
		return fmt.Errorf("postgres: marshal post type capabilities: %w", err)
	}
	fieldsJSON, err := json.Marshal(pt.Fields)
	if err != nil {
		return fmt.Errorf("postgres: marshal post type fields: %w", err)
	}
	_, err = t.tx.Exec(ctx, `
		INSERT INTO post_types (
			id, site_id, slug, singular_name, plural_name, kind, instruction,
			capabilities, url_template, display_field, slug_source_field,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11, $12::jsonb, $13, $14, $15, $16)
	`,
		pt.ID,
		pt.SiteID,
		pt.Slug,
		pt.SingularName,
		pt.PluralName,
		pt.Kind,
		pt.Instruction,
		capsJSON,
		pt.URLTemplate,
		pt.DisplayField,
		pt.SlugSourceField,
		fieldsJSON,
		pt.SchemaVersion,
		pt.SchemaFingerprint,
		pt.CreatedAt.UTC(),
		pt.UpdatedAt.UTC(),
	)
	return mapPGErr(err)
}

func (t *pgSchemaMutationTx) UpdatePostTypeCAS(ctx context.Context, pt *schema.PostType, expectedVersion int) error {
	if pt == nil {
		return errors.New("postgres: post type must not be nil")
	}
	pt.Normalize()
	capsJSON, err := json.Marshal(pt.Capabilities)
	if err != nil {
		return fmt.Errorf("postgres: marshal post type capabilities: %w", err)
	}
	fieldsJSON, err := json.Marshal(pt.Fields)
	if err != nil {
		return fmt.Errorf("postgres: marshal post type fields: %w", err)
	}
	tag, err := t.tx.Exec(ctx, `
		UPDATE post_types
		SET
			singular_name = $1,
			plural_name = $2,
			kind = $3,
			instruction = $4,
			capabilities = $5::jsonb,
			url_template = $6,
			display_field = $7,
			slug_source_field = $8,
			fields = $9::jsonb,
			schema_version = $10,
			schema_fingerprint = $11,
			updated_at = $12
		WHERE id = $13 AND schema_version = $14
	`,
		pt.SingularName,
		pt.PluralName,
		pt.Kind,
		pt.Instruction,
		capsJSON,
		pt.URLTemplate,
		pt.DisplayField,
		pt.SlugSourceField,
		fieldsJSON,
		pt.SchemaVersion,
		pt.SchemaFingerprint,
		pt.UpdatedAt.UTC(),
		pt.ID,
		expectedVersion,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrVersionConflict
	}
	return nil
}

func (t *pgSchemaMutationTx) DeletePostType(ctx context.Context, slug string) error {
	tag, err := t.tx.Exec(ctx, `
		DELETE FROM post_types
		WHERE site_id = $1 AND slug = $2
	`, t.siteID, slug)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (t *pgSchemaMutationTx) CreatePostTypeSchemaVersion(ctx context.Context, ver *schema.PostTypeSchemaVersion) error {
	if ver == nil {
		return errors.New("postgres: post type schema version must not be nil")
	}
	snapshot := ver.Snapshot
	if len(snapshot) == 0 {
		snapshot = json.RawMessage("{}")
	}
	_, err := t.tx.Exec(ctx, `
		INSERT INTO post_type_schema_versions (
			id, post_type_id, site_id, version, schema_fingerprint, snapshot, created_at
		) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)
	`,
		ver.ID,
		ver.PostTypeID,
		ver.SiteID,
		ver.Version,
		ver.SchemaFingerprint,
		[]byte(snapshot),
		ver.CreatedAt.UTC(),
	)
	return mapPGErr(err)
}

func (t *pgSchemaMutationTx) CountEntriesByPostType(ctx context.Context, postTypeSlug string) (int64, error) {
	var count int64
	if err := t.tx.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM entries
		WHERE site_id = $1 AND post_type_slug = $2 AND status != 'trashed'
	`, t.siteID, postTypeSlug).Scan(&count); err != nil {
		return 0, mapPGErr(err)
	}
	return count, nil
}

func (t *pgSchemaMutationTx) lockPostTypeForUpdate(ctx context.Context, postTypeID string) error {
	if t.lockedPostTypes != nil && t.lockedPostTypes[postTypeID] {
		return nil
	}
	var lockedID string
	if err := t.tx.QueryRow(ctx, `SELECT id FROM post_types WHERE id = $1 FOR NO KEY UPDATE`, postTypeID).Scan(&lockedID); err != nil {
		return mapPGErr(err)
	}
	if t.lockedPostTypes != nil {
		t.lockedPostTypes[postTypeID] = true
	}
	return nil
}

func (t *pgSchemaMutationTx) HasDuplicateActiveLocaleEntries(ctx context.Context, postTypeID string) (string, bool, error) {
	if err := t.lockPostTypeForUpdate(ctx, postTypeID); err != nil {
		return "", false, err
	}
	var dupLocale string
	err := t.tx.QueryRow(ctx, `
		SELECT locale
		FROM entries
		WHERE site_id = $1 AND post_type_id = $2 AND status != 'trashed'
		GROUP BY locale
		HAVING COUNT(*) > 1
		LIMIT 1
	`, t.siteID, postTypeID).Scan(&dupLocale)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", false, nil
		}
		return "", false, mapPGErr(err)
	}
	return dupLocale, true, nil
}

func (t *pgSchemaMutationTx) ListEntryUniqueFieldValuesAfter(ctx context.Context, postTypeID string, fieldKeys []string, afterID string, limit int) ([]store.SchemaEntryRecord, error) {
	if err := t.lockPostTypeForUpdate(ctx, postTypeID); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 1000 {
		limit = 250
	}
	var (
		rows pgx.Rows
		err  error
	)
	if len(fieldKeys) == 0 {
		rows, err = t.tx.Query(ctx, `
			SELECT id, locale, status, NULL::jsonb, NULL::jsonb
			FROM entries
			WHERE site_id = $1 AND post_type_id = $2 AND status != 'trashed' AND id > $3
			ORDER BY id ASC
			LIMIT $4
		`, t.siteID, postTypeID, afterID, limit)
	} else {
		rows, err = t.tx.Query(ctx, `
			SELECT
				e.id,
				e.locale,
				e.status,
				CASE WHEN jsonb_typeof(e.draft_data) = 'object' THEN
					(SELECT jsonb_object_agg(k, e.draft_data -> k) FROM unnest($4::text[]) k WHERE e.draft_data ? k)
				END,
				CASE WHEN e.status = 'published' AND e.published_data IS NOT NULL AND jsonb_typeof(e.published_data) = 'object' THEN
					(SELECT jsonb_object_agg(k, e.published_data -> k) FROM unnest($4::text[]) k WHERE e.published_data ? k)
				END
			FROM entries e
			WHERE e.site_id = $1 AND e.post_type_id = $2 AND e.status != 'trashed' AND e.id > $3
			ORDER BY e.id ASC
			LIMIT $5
		`, t.siteID, postTypeID, afterID, fieldKeys, limit)
	}
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]store.SchemaEntryRecord, 0, limit)
	for rows.Next() {
		var (
			rec          store.SchemaEntryRecord
			draftJSON    []byte
			publishedRaw []byte
		)
		if err := rows.Scan(&rec.ID, &rec.Locale, &rec.Status, &draftJSON, &publishedRaw); err != nil {
			return nil, mapPGErr(err)
		}
		if len(draftJSON) > 0 {
			if err := json.Unmarshal(draftJSON, &rec.DraftData); err != nil {
				return nil, fmt.Errorf("postgres: unmarshal projected draft_data: %w", err)
			}
		}
		if len(publishedRaw) > 0 {
			if err := json.Unmarshal(publishedRaw, &rec.PublishedData); err != nil {
				return nil, fmt.Errorf("postgres: unmarshal projected published_data: %w", err)
			}
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (t *pgSchemaMutationTx) ListEntriesByPostType(ctx context.Context, postTypeID string) ([]store.SchemaEntryRecord, error) {
	if err := t.lockPostTypeForUpdate(ctx, postTypeID); err != nil {
		return nil, err
	}
	rows, err := t.tx.Query(ctx, `
		SELECT id, locale, status, draft_data, published_data
		FROM entries
		WHERE site_id = $1 AND post_type_id = $2
		ORDER BY created_at ASC, id ASC
	`, t.siteID, postTypeID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]store.SchemaEntryRecord, 0)
	for rows.Next() {
		var (
			rec          store.SchemaEntryRecord
			draftJSON    []byte
			publishedRaw []byte
		)
		if err := rows.Scan(&rec.ID, &rec.Locale, &rec.Status, &draftJSON, &publishedRaw); err != nil {
			return nil, mapPGErr(err)
		}
		if len(draftJSON) > 0 {
			if err := json.Unmarshal(draftJSON, &rec.DraftData); err != nil {
				return nil, fmt.Errorf("postgres: unmarshal entry draft_data: %w", err)
			}
		}
		if len(publishedRaw) > 0 {
			if err := json.Unmarshal(publishedRaw, &rec.PublishedData); err != nil {
				return nil, fmt.Errorf("postgres: unmarshal entry published_data: %w", err)
			}
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (t *pgSchemaMutationTx) ReplacePostTypeFieldIndex(ctx context.Context, postTypeID string, rows []domain.EntryFieldIndexRow) error {
	if err := t.lockPostTypeForUpdate(ctx, postTypeID); err != nil {
		return err
	}
	if _, err := t.tx.Exec(ctx, `
		DELETE FROM entry_field_index
		WHERE site_id = $1 AND post_type_id = $2
	`, t.siteID, postTypeID); err != nil {
		return mapPGErr(err)
	}
	return pgInsertFieldIndexTx(ctx, t.tx, rows)
}

func (t *pgSchemaMutationTx) ClearPostTypeUniqueValues(ctx context.Context, postTypeID string) error {
	if err := t.lockPostTypeForUpdate(ctx, postTypeID); err != nil {
		return err
	}
	if _, err := t.tx.Exec(ctx, `
		DELETE FROM entry_unique_values
		WHERE site_id = $1 AND post_type_id = $2
	`, t.siteID, postTypeID); err != nil {
		return mapPGErr(err)
	}
	return nil
}

func (t *pgSchemaMutationTx) InsertPostTypeUniqueValuesBatch(ctx context.Context, postTypeID string, rows []domain.EntryUniqueValueRow) error {
	if len(rows) == 0 {
		return nil
	}
	type entryUniqueDedupKey struct {
		siteID     string
		postTypeID string
		locale     string
		fieldKey   string
		valueKey   string
		entryID    string
	}
	seenPerEntry := make(map[entryUniqueDedupKey]struct{}, len(rows))
	deduped := make([]domain.EntryUniqueValueRow, 0, len(rows))
	for _, r := range rows {
		siteID := r.SiteID
		if siteID == "" {
			siteID = t.siteID
		}
		ptID := r.PostTypeID
		if ptID == "" {
			ptID = postTypeID
		}
		dk := entryUniqueDedupKey{
			siteID:     siteID,
			postTypeID: ptID,
			locale:     r.Locale,
			fieldKey:   r.FieldKey,
			valueKey:   r.ValueKey,
			entryID:    r.EntryID,
		}
		if _, dup := seenPerEntry[dk]; dup {
			continue
		}
		seenPerEntry[dk] = struct{}{}
		r.SiteID = siteID
		r.PostTypeID = ptID
		deduped = append(deduped, r)
	}
	return pgInsertUniqueValueBatchTx(ctx, t.tx, deduped)
}

func (t *pgSchemaMutationTx) ReplacePostTypeUniqueValues(ctx context.Context, postTypeID string, rows []domain.EntryUniqueValueRow) error {
	if err := t.ClearPostTypeUniqueValues(ctx, postTypeID); err != nil {
		return err
	}
	return t.InsertPostTypeUniqueValuesBatch(ctx, postTypeID, rows)
}

func (t *pgSchemaMutationTx) HasPostTypeBlockIndexValue(ctx context.Context, postTypeID, blockSlug string) (bool, error) {
	var one int
	err := t.tx.QueryRow(ctx, `
		SELECT 1
		FROM entry_field_index
		WHERE site_id = $1 AND post_type_id = $2 AND field_key = $3 AND value_text = $4
		LIMIT 1
	`, t.siteID, postTypeID, domain.SystemFieldBlocks, blockSlug).Scan(&one)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, mapPGErr(err)
	}
	return true, nil
}

func (t *pgSchemaMutationTx) EnqueueSchemaReindex(ctx context.Context, postTypeID string, targetSchemaVersion int, updatedAt time.Time) error {
	_, err := t.tx.Exec(ctx, `
		INSERT INTO schema_reindex_jobs (site_id, post_type_id, target_schema_version, last_entry_id, components_digest, attempts, next_attempt_at, last_error, updated_at)
		VALUES ($1, $2, $3, '', '', 0, to_timestamp(0), '', $4)
		ON CONFLICT (site_id, post_type_id) DO UPDATE SET
			target_schema_version = EXCLUDED.target_schema_version,
			last_entry_id = '',
			components_digest = '',
			attempts = 0,
			next_attempt_at = to_timestamp(0),
			last_error = '',
			updated_at = EXCLUDED.updated_at
	`, t.siteID, postTypeID, targetSchemaVersion, updatedAt.UTC())
	return mapPGErr(err)
}

func (t *pgSchemaMutationTx) BumpSchemaReindexTargetVersion(ctx context.Context, postTypeID string, newTargetSchemaVersion int, updatedAt time.Time) error {
	_, err := t.tx.Exec(ctx, `
		UPDATE schema_reindex_jobs
		SET target_schema_version = $1, updated_at = $2
		WHERE site_id = $3 AND post_type_id = $4
	`, newTargetSchemaVersion, updatedAt.UTC(), t.siteID, postTypeID)
	return mapPGErr(err)
}

func (t *pgSchemaMutationTx) HasPendingSchemaReindexJob(ctx context.Context, postTypeID string) (bool, error) {
	var one int
	err := t.tx.QueryRow(ctx, `
		SELECT 1
		FROM schema_reindex_jobs
		WHERE site_id = $1 AND post_type_id = $2
		LIMIT 1
	`, t.siteID, postTypeID).Scan(&one)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, mapPGErr(err)
	}
	return true, nil
}

func (t *pgSchemaMutationTx) UpdateSiteMetadataSafe(ctx context.Context, site *domain.Site, expectedMetadataVersion int64) error {
	if site == nil {
		return errors.New("postgres: site must not be nil")
	}
	localesJSON, err := json.Marshal(site.Locales)
	if err != nil {
		return fmt.Errorf("postgres: marshal site locales: %w", err)
	}
	var tag pgconn.CommandTag
	if expectedMetadataVersion > 0 {
		tag, err = t.tx.Exec(ctx, `
			UPDATE sites
			SET name = $1, base_url = $2, timezone = $3, default_locale = $4, locales = $5::jsonb,
			    instruction = $6, metadata_version = metadata_version + 1, updated_at = $7
			WHERE id = $8 AND metadata_version = $9
		`,
			site.Name, site.BaseURL, site.Timezone, site.DefaultLocale, localesJSON,
			site.Instruction, site.UpdatedAt.UTC(), t.siteID, expectedMetadataVersion,
		)
	} else {
		tag, err = t.tx.Exec(ctx, `
			UPDATE sites
			SET name = $1, base_url = $2, timezone = $3, default_locale = $4, locales = $5::jsonb,
			    instruction = $6, metadata_version = metadata_version + 1, updated_at = $7
			WHERE id = $8
		`,
			site.Name, site.BaseURL, site.Timezone, site.DefaultLocale, localesJSON,
			site.Instruction, site.UpdatedAt.UTC(), t.siteID,
		)
	}
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		if expectedMetadataVersion > 0 {
			return store.ErrVersionConflict
		}
		return store.ErrNotFound
	}
	site.MetadataVersion++
	return nil
}

func (t *pgSchemaMutationTx) GetSiteVisibility(ctx context.Context) (domain.VisibilitySettings, error) {
	var raw []byte
	if err := t.tx.QueryRow(ctx, `SELECT visibility_settings_json FROM sites WHERE id = $1`, t.siteID).Scan(&raw); err != nil {
		return domain.VisibilitySettings{}, mapPGErr(err)
	}
	var vis domain.VisibilitySettings
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &vis); err != nil {
			return domain.VisibilitySettings{}, fmt.Errorf("postgres: unmarshal site visibility: %w", err)
		}
	}
	vis.Normalize()
	return vis, nil
}

func (t *pgSchemaMutationTx) UpdateSiteVisibility(ctx context.Context, visibility domain.VisibilitySettings, updatedAt time.Time) error {
	visibility.Normalize()
	raw, err := json.Marshal(visibility)
	if err != nil {
		return fmt.Errorf("postgres: marshal site visibility: %w", err)
	}
	tag, err := t.tx.Exec(ctx, `
		UPDATE sites
		SET visibility_settings_json = $1::jsonb, updated_at = $2
		WHERE id = $3
	`, raw, updatedAt.UTC(), t.siteID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (t *pgSchemaMutationTx) BumpSiteSchemaVersion(
	ctx context.Context,
	fingerprint string,
	snapshot *schema.SiteSchemaVersion,
	outbox *domain.OutboxEvent,
	updatedAt time.Time,
) (int, error) {
	var curVersion int
	if err := t.tx.QueryRow(ctx, `SELECT schema_version FROM sites WHERE id = $1 FOR NO KEY UPDATE`, t.siteID).Scan(&curVersion); err != nil {
		return 0, mapPGErr(err)
	}
	nextVersion := curVersion + 1
	tag, err := t.tx.Exec(ctx, `
		UPDATE sites
		SET schema_version = $1, schema_fingerprint = $2, updated_at = $3
		WHERE id = $4 AND schema_version = $5
	`, nextVersion, fingerprint, updatedAt.UTC(), t.siteID, curVersion)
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
		if _, err := t.tx.Exec(ctx, `
			INSERT INTO site_schema_versions (id, site_id, version, schema_fingerprint, snapshot, created_at)
			VALUES ($1, $2, $3, $4, $5::jsonb, $6)
		`, snapshot.ID, t.siteID, nextVersion, fingerprint, []byte(snapBytes), snapshot.CreatedAt.UTC()); err != nil {
			return 0, mapPGErr(err)
		}
	}
	if outbox != nil {
		if err := pgInsertOutboxEventTx(ctx, t.tx, outbox); err != nil {
			return 0, err
		}
	}
	return nextVersion, nil
}

func scanPostType(row pgx.Row) (*schema.PostType, error) {
	var (
		pt         schema.PostType
		capsJSON   []byte
		fieldsJSON []byte
	)
	if err := row.Scan(
		&pt.ID,
		&pt.SiteID,
		&pt.Slug,
		&pt.SingularName,
		&pt.PluralName,
		&pt.Kind,
		&pt.Instruction,
		&capsJSON,
		&pt.URLTemplate,
		&pt.DisplayField,
		&pt.SlugSourceField,
		&fieldsJSON,
		&pt.SchemaVersion,
		&pt.SchemaFingerprint,
		&pt.CreatedAt,
		&pt.UpdatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}

	if err := json.Unmarshal(capsJSON, &pt.Capabilities); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal post type capabilities: %w", err)
	}
	if err := json.Unmarshal(fieldsJSON, &pt.Fields); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal post type fields: %w", err)
	}
	pt.CreatedAt = pt.CreatedAt.UTC()
	pt.UpdatedAt = pt.UpdatedAt.UTC()
	pt.Normalize()
	return &pt, nil
}

func scanPostTypeSchemaVersion(row pgx.Row) (*schema.PostTypeSchemaVersion, error) {
	var (
		ver      schema.PostTypeSchemaVersion
		snapshot []byte
	)
	if err := row.Scan(
		&ver.ID,
		&ver.PostTypeID,
		&ver.SiteID,
		&ver.Version,
		&ver.SchemaFingerprint,
		&snapshot,
		&ver.CreatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	ver.Snapshot = json.RawMessage(snapshot)
	ver.CreatedAt = ver.CreatedAt.UTC()
	return &ver, nil
}
