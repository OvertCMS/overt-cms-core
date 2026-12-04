package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

// --- SiteSchemaVersion methods on siteStore ---

func (s *siteStore) CreateSchemaVersion(ctx context.Context, ver *schema.SiteSchemaVersion) error {
	if ver == nil {
		return errors.New("sqlite: site schema version must not be nil")
	}
	snapshot := ver.Snapshot
	if len(snapshot) == 0 {
		snapshot = json.RawMessage("{}")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := s.writer(qctx).ExecContext(qctx, `
		INSERT INTO site_schema_versions (id, site_id, version, schema_fingerprint, snapshot, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`,
		ver.ID,
		ver.SiteID,
		ver.Version,
		ver.SchemaFingerprint,
		string(snapshot),
		formatSQLiteTime(ver.CreatedAt),
	)
	return mapSQLiteErr(err)
}

func (s *siteStore) GetSchemaVersionByFingerprint(ctx context.Context, siteID, fingerprint string) (*schema.SiteSchemaVersion, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := s.reader(qctx).QueryRowContext(qctx, `
		SELECT id, site_id, version, schema_fingerprint, snapshot, created_at
		FROM site_schema_versions
		WHERE site_id = ? AND schema_fingerprint = ?
		ORDER BY version DESC
		LIMIT 1
	`, siteID, fingerprint)

	var (
		ver       schema.SiteSchemaVersion
		snapshot  string
		createdAt string
	)
	if err := row.Scan(&ver.ID, &ver.SiteID, &ver.Version, &ver.SchemaFingerprint, &snapshot, &createdAt); err != nil {
		return nil, mapSQLiteErr(err)
	}
	ver.Snapshot = json.RawMessage(snapshot)
	var err error
	ver.CreatedAt, err = parseSQLiteTime(createdAt)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse site schema version created_at: %w", err)
	}
	return &ver, nil
}

// --- ComponentStore ---

type componentStore struct {
	dbPools
}

func (c *componentStore) Create(ctx context.Context, comp *schema.Component) error {
	if comp == nil {
		return errors.New("sqlite: component must not be nil")
	}
	comp.Normalize()

	fieldsJSON, err := json.Marshal(comp.Fields)
	if err != nil {
		return fmt.Errorf("sqlite: marshal component fields: %w", err)
	}
	aiWritable := 0
	if comp.IsAIWritable() {
		aiWritable = 1
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = c.writer(qctx).ExecContext(qctx, `
		INSERT INTO components (
			id, site_id, slug, label, instruction, ai_writable,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		comp.ID,
		comp.SiteID,
		comp.Slug,
		comp.Label,
		comp.Instruction,
		aiWritable,
		string(fieldsJSON),
		comp.SchemaVersion,
		comp.SchemaFingerprint,
		formatSQLiteTime(comp.CreatedAt),
		formatSQLiteTime(comp.UpdatedAt),
	)
	return mapSQLiteErr(err)
}

func (c *componentStore) GetBySlug(ctx context.Context, siteID, slug string) (*schema.Component, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := c.reader(qctx).QueryRowContext(qctx, `
		SELECT
			id, site_id, slug, label, instruction, ai_writable,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM components
		WHERE site_id = ? AND slug = ?
	`, siteID, slug)
	return scanComponent(row)
}

func (c *componentStore) ListBySite(ctx context.Context, siteID string) ([]schema.Component, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := c.reader(qctx).QueryContext(qctx, `
		SELECT
			id, site_id, slug, label, instruction, ai_writable,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM components
		WHERE site_id = ?
		ORDER BY slug ASC
	`, siteID)
	if err != nil {
		return nil, mapSQLiteErr(err)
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
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (c *componentStore) Update(ctx context.Context, comp *schema.Component) error {
	if comp == nil {
		return errors.New("sqlite: component must not be nil")
	}
	comp.Normalize()

	fieldsJSON, err := json.Marshal(comp.Fields)
	if err != nil {
		return fmt.Errorf("sqlite: marshal component fields: %w", err)
	}
	aiWritable := 0
	if comp.IsAIWritable() {
		aiWritable = 1
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := c.writer(qctx).ExecContext(qctx, `
		UPDATE components
		SET
			label = ?,
			instruction = ?,
			ai_writable = ?,
			fields = ?,
			schema_version = ?,
			schema_fingerprint = ?,
			updated_at = ?
		WHERE id = ?
	`,
		comp.Label,
		comp.Instruction,
		aiWritable,
		string(fieldsJSON),
		comp.SchemaVersion,
		comp.SchemaFingerprint,
		formatSQLiteTime(comp.UpdatedAt),
		comp.ID,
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

func (c *componentStore) Delete(ctx context.Context, siteID, slug string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := c.writer(qctx).ExecContext(qctx, `
		DELETE FROM components
		WHERE site_id = ? AND slug = ?
	`, siteID, slug)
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

func scanComponent(scanner rowScanner) (*schema.Component, error) {
	var (
		comp       schema.Component
		aiWritable int
		fieldsJSON string
		createdAt  string
		updatedAt  string
	)
	if err := scanner.Scan(
		&comp.ID,
		&comp.SiteID,
		&comp.Slug,
		&comp.Label,
		&comp.Instruction,
		&aiWritable,
		&fieldsJSON,
		&comp.SchemaVersion,
		&comp.SchemaFingerprint,
		&createdAt,
		&updatedAt,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}

	comp.AIWritable = schema.BoolPtr(aiWritable != 0)
	if err := json.Unmarshal([]byte(fieldsJSON), &comp.Fields); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal component fields: %w", err)
	}
	var err error
	comp.CreatedAt, err = parseSQLiteTime(createdAt)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse component created_at: %w", err)
	}
	comp.UpdatedAt, err = parseSQLiteTime(updatedAt)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse component updated_at: %w", err)
	}
	comp.Normalize()
	return &comp, nil
}

// --- PostTypeStore ---

type postTypeStore struct {
	dbPools
}

func (p *postTypeStore) Create(ctx context.Context, pt *schema.PostType) error {
	if pt == nil {
		return errors.New("sqlite: post type must not be nil")
	}
	pt.Normalize()

	capsJSON, err := json.Marshal(pt.Capabilities)
	if err != nil {
		return fmt.Errorf("sqlite: marshal post type capabilities: %w", err)
	}
	fieldsJSON, err := json.Marshal(pt.Fields)
	if err != nil {
		return fmt.Errorf("sqlite: marshal post type fields: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = p.writer(qctx).ExecContext(qctx, `
		INSERT INTO post_types (
			id, site_id, slug, singular_name, plural_name, kind, instruction,
			capabilities, url_template, display_field, slug_source_field,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		pt.ID,
		pt.SiteID,
		pt.Slug,
		pt.SingularName,
		pt.PluralName,
		pt.Kind,
		pt.Instruction,
		string(capsJSON),
		pt.URLTemplate,
		pt.DisplayField,
		pt.SlugSourceField,
		string(fieldsJSON),
		pt.SchemaVersion,
		pt.SchemaFingerprint,
		formatSQLiteTime(pt.CreatedAt),
		formatSQLiteTime(pt.UpdatedAt),
	)
	return mapSQLiteErr(err)
}

func (p *postTypeStore) GetBySlug(ctx context.Context, siteID, slug string) (*schema.PostType, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := p.reader(qctx).QueryRowContext(qctx, `
		SELECT
			id, site_id, slug, singular_name, plural_name, kind, instruction,
			capabilities, url_template, display_field, slug_source_field,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM post_types
		WHERE site_id = ? AND slug = ?
	`, siteID, slug)
	return scanPostType(row)
}

func (p *postTypeStore) ListBySite(ctx context.Context, siteID string) ([]schema.PostType, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := p.reader(qctx).QueryContext(qctx, `
		SELECT
			id, site_id, slug, singular_name, plural_name, kind, instruction,
			capabilities, url_template, display_field, slug_source_field,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM post_types
		WHERE site_id = ?
		ORDER BY slug ASC
	`, siteID)
	if err != nil {
		return nil, mapSQLiteErr(err)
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
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (p *postTypeStore) Update(ctx context.Context, pt *schema.PostType) error {
	if pt == nil {
		return errors.New("sqlite: post type must not be nil")
	}
	pt.Normalize()

	capsJSON, err := json.Marshal(pt.Capabilities)
	if err != nil {
		return fmt.Errorf("sqlite: marshal post type capabilities: %w", err)
	}
	fieldsJSON, err := json.Marshal(pt.Fields)
	if err != nil {
		return fmt.Errorf("sqlite: marshal post type fields: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := p.writer(qctx).ExecContext(qctx, `
		UPDATE post_types
		SET
			singular_name = ?,
			plural_name = ?,
			kind = ?,
			instruction = ?,
			capabilities = ?,
			url_template = ?,
			display_field = ?,
			slug_source_field = ?,
			fields = ?,
			schema_version = ?,
			schema_fingerprint = ?,
			updated_at = ?
		WHERE id = ?
	`,
		pt.SingularName,
		pt.PluralName,
		pt.Kind,
		pt.Instruction,
		string(capsJSON),
		pt.URLTemplate,
		pt.DisplayField,
		pt.SlugSourceField,
		string(fieldsJSON),
		pt.SchemaVersion,
		pt.SchemaFingerprint,
		formatSQLiteTime(pt.UpdatedAt),
		pt.ID,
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

func (p *postTypeStore) Delete(ctx context.Context, siteID, slug string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := p.writer(qctx).ExecContext(qctx, `
		DELETE FROM post_types
		WHERE site_id = ? AND slug = ?
	`, siteID, slug)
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

func (p *postTypeStore) CreateSchemaVersion(ctx context.Context, ver *schema.PostTypeSchemaVersion) error {
	if ver == nil {
		return errors.New("sqlite: post type schema version must not be nil")
	}
	snapshot := ver.Snapshot
	if len(snapshot) == 0 {
		snapshot = json.RawMessage("{}")
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := p.writer(qctx).ExecContext(qctx, `
		INSERT INTO post_type_schema_versions (
			id, post_type_id, site_id, version, schema_fingerprint, snapshot, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?)
	`,
		ver.ID,
		ver.PostTypeID,
		ver.SiteID,
		ver.Version,
		ver.SchemaFingerprint,
		string(snapshot),
		formatSQLiteTime(ver.CreatedAt),
	)
	return mapSQLiteErr(err)
}

func (p *postTypeStore) ListSchemaVersions(ctx context.Context, postTypeID string) ([]schema.PostTypeSchemaVersion, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := p.reader(qctx).QueryContext(qctx, `
		SELECT id, post_type_id, site_id, version, schema_fingerprint, snapshot, created_at
		FROM post_type_schema_versions
		WHERE post_type_id = ?
		ORDER BY version DESC
	`, postTypeID)
	if err != nil {
		return nil, mapSQLiteErr(err)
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
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (p *postTypeStore) GetSchemaVersionByFingerprint(ctx context.Context, siteID, fingerprint string) (*schema.PostTypeSchemaVersion, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := p.reader(qctx).QueryRowContext(qctx, `
		SELECT id, post_type_id, site_id, version, schema_fingerprint, snapshot, created_at
		FROM post_type_schema_versions
		WHERE site_id = ? AND schema_fingerprint = ?
		ORDER BY version DESC
		LIMIT 1
	`, siteID, fingerprint)
	return scanPostTypeSchemaVersion(row)
}

// RunSchemaMutationTx executes fn inside an atomic IMMEDIATE SQLite transaction anchored on siteID.
func (p *postTypeStore) RunSchemaMutationTx(ctx context.Context, siteID string, fn func(ctx context.Context, tx store.SchemaMutationTx) error) error {
	qctx, cancel := withDefaultTimeout(ctx, 30*time.Second)
	defer cancel()

	return p.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var curSiteVersion int
		if err := tx.QueryRowContext(txCtx, `SELECT schema_version FROM sites WHERE id = ?`, siteID).Scan(&curSiteVersion); err != nil {
			return mapSQLiteErr(err)
		}

		stx := &sqliteSchemaMutationTx{tx: tx, siteID: siteID}
		return fn(txCtx, stx)
	})
}

func (p *postTypeStore) GetSchemaReindexJob(ctx context.Context, siteID, postTypeID string) (*store.SchemaReindexJob, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	var (
		job           store.SchemaReindexJob
		nextAttemptAt string
		updatedAt     string
	)
	err := p.reader(qctx).QueryRowContext(qctx, `
		SELECT site_id, post_type_id, target_schema_version, last_entry_id, components_digest, attempts, next_attempt_at, last_error, updated_at
		FROM schema_reindex_jobs
		WHERE site_id = ? AND post_type_id = ?
	`, siteID, postTypeID).Scan(&job.SiteID, &job.PostTypeID, &job.TargetSchemaVersion, &job.LastEntryID, &job.ComponentsDigest, &job.Attempts, &nextAttemptAt, &job.LastError, &updatedAt)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	if nextAttemptAt != "" {
		if ts, pErr := parseSQLiteTime(nextAttemptAt); pErr == nil {
			job.NextAttemptAt = ts
		}
	}
	ts, err := parseSQLiteTime(updatedAt)
	if err != nil {
		return nil, err
	}
	job.UpdatedAt = ts
	return &job, nil
}

func (p *postTypeStore) ListPendingSchemaReindexJobs(ctx context.Context, now time.Time, limit int) ([]store.SchemaReindexJob, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	nowStr := formatSQLiteTime(now)
	rows, err := p.reader(qctx).QueryContext(qctx, `
		SELECT site_id, post_type_id, target_schema_version, last_entry_id, components_digest, attempts, next_attempt_at, last_error, updated_at
		FROM schema_reindex_jobs
		WHERE attempts < 10 AND (next_attempt_at = '' OR next_attempt_at <= ?)
		ORDER BY next_attempt_at ASC, updated_at ASC, site_id ASC, post_type_id ASC
		LIMIT ?
	`, nowStr, limit)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]store.SchemaReindexJob, 0)
	for rows.Next() {
		var (
			job           store.SchemaReindexJob
			nextAttemptAt string
			updatedAt     string
		)
		if err := rows.Scan(&job.SiteID, &job.PostTypeID, &job.TargetSchemaVersion, &job.LastEntryID, &job.ComponentsDigest, &job.Attempts, &nextAttemptAt, &job.LastError, &updatedAt); err != nil {
			return nil, mapSQLiteErr(err)
		}
		if nextAttemptAt != "" {
			if ts, pErr := parseSQLiteTime(nextAttemptAt); pErr == nil {
				job.NextAttemptAt = ts
			}
		}
		ts, err := parseSQLiteTime(updatedAt)
		if err != nil {
			return nil, err
		}
		job.UpdatedAt = ts
		out = append(out, job)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (p *postTypeStore) AdvanceSchemaReindexJob(ctx context.Context, siteID, postTypeID string, targetSchemaVersion, expectedSiteSchemaVersion int, expectedDigest, lastEntryID, componentsDigest string, updatedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	return p.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		if expectedSiteSchemaVersion > 0 {
			var curSiteVer int
			if err := tx.QueryRowContext(txCtx, `SELECT schema_version FROM sites WHERE id = ?`, siteID).Scan(&curSiteVer); err != nil {
				return mapSQLiteErr(err)
			}
			if curSiteVer != expectedSiteSchemaVersion {
				return store.ErrSchemaVersionConflict
			}
		}
		res, err := tx.ExecContext(txCtx, `
			UPDATE schema_reindex_jobs
			SET last_entry_id = ?,
			    components_digest = ?,
			    attempts = CASE WHEN ? <> '' THEN 0 ELSE attempts END,
			    next_attempt_at = CASE WHEN ? <> '' THEN '' ELSE next_attempt_at END,
			    last_error = CASE WHEN ? <> '' THEN '' ELSE last_error END,
			    updated_at = ?
			WHERE site_id = ? AND post_type_id = ? AND target_schema_version = ?
			  AND (? = '' OR components_digest = '' OR components_digest = ? OR components_digest = ?)
		`, lastEntryID, componentsDigest, lastEntryID, lastEntryID, lastEntryID, formatSQLiteTime(updatedAt), siteID, postTypeID, targetSchemaVersion, expectedDigest, expectedDigest, componentsDigest)
		if err != nil {
			return mapSQLiteErr(err)
		}
		if expectedSiteSchemaVersion > 0 || expectedDigest != "" {
			if n, rErr := res.RowsAffected(); rErr == nil && n == 0 {
				return store.ErrSchemaVersionConflict
			}
		}
		return nil
	})
}

func (p *postTypeStore) RecordSchemaReindexJobFailure(ctx context.Context, siteID, postTypeID string, targetSchemaVersion int, lastError string, nextAttemptAt, updatedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	if len(lastError) > 1024 {
		lastError = lastError[:1024]
	}
	_, err := p.writer(qctx).ExecContext(qctx, `
		UPDATE schema_reindex_jobs
		SET attempts = attempts + 1, last_error = ?, next_attempt_at = ?, updated_at = ?
		WHERE site_id = ? AND post_type_id = ? AND target_schema_version = ?
	`, lastError, formatSQLiteTime(nextAttemptAt), formatSQLiteTime(updatedAt), siteID, postTypeID, targetSchemaVersion)
	return mapSQLiteErr(err)
}

func (p *postTypeStore) CompleteSchemaReindexJob(ctx context.Context, siteID, postTypeID string, targetSchemaVersion, expectedSiteSchemaVersion int, expectedDigest string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	return p.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		if expectedSiteSchemaVersion > 0 {
			var curSiteVer int
			if err := tx.QueryRowContext(txCtx, `SELECT schema_version FROM sites WHERE id = ?`, siteID).Scan(&curSiteVer); err != nil {
				return mapSQLiteErr(err)
			}
			if curSiteVer != expectedSiteSchemaVersion {
				return store.ErrSchemaVersionConflict
			}
		}
		res, err := tx.ExecContext(txCtx, `
			DELETE FROM schema_reindex_jobs
			WHERE site_id = ? AND post_type_id = ? AND target_schema_version = ?
			  AND (? = '' OR components_digest = '' OR components_digest = ?)
		`, siteID, postTypeID, targetSchemaVersion, expectedDigest, expectedDigest)
		if err != nil {
			return mapSQLiteErr(err)
		}
		if expectedDigest != "" {
			if n, rErr := res.RowsAffected(); rErr == nil && n == 0 {
				// If a job row still exists for this post type, another digest/version superseded it.
				var stillExists int
				if err := tx.QueryRowContext(txCtx, `SELECT 1 FROM schema_reindex_jobs WHERE site_id = ? AND post_type_id = ?`, siteID, postTypeID).Scan(&stillExists); err == nil {
					return store.ErrSchemaVersionConflict
				}
			}
		}
		return nil
	})
}

type sqliteSchemaMutationTx struct {
	tx     *sql.Tx
	siteID string
}

func (t *sqliteSchemaMutationTx) ListComponents(ctx context.Context) ([]schema.Component, error) {
	rows, err := t.tx.QueryContext(ctx, `
		SELECT
			id, site_id, slug, label, instruction, ai_writable,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM components
		WHERE site_id = ?
		ORDER BY slug ASC
	`, t.siteID)
	if err != nil {
		return nil, mapSQLiteErr(err)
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
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (t *sqliteSchemaMutationTx) GetComponentBySlug(ctx context.Context, slug string) (*schema.Component, error) {
	row := t.tx.QueryRowContext(ctx, `
		SELECT
			id, site_id, slug, label, instruction, ai_writable,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM components
		WHERE site_id = ? AND slug = ?
	`, t.siteID, slug)
	return scanComponent(row)
}

func (t *sqliteSchemaMutationTx) CreateComponent(ctx context.Context, comp *schema.Component) error {
	if comp == nil {
		return errors.New("sqlite: component must not be nil")
	}
	comp.Normalize()
	fieldsJSON, err := json.Marshal(comp.Fields)
	if err != nil {
		return fmt.Errorf("sqlite: marshal component fields: %w", err)
	}
	aiWritable := 0
	if comp.IsAIWritable() {
		aiWritable = 1
	}
	_, err = t.tx.ExecContext(ctx, `
		INSERT INTO components (
			id, site_id, slug, label, instruction, ai_writable,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		comp.ID,
		comp.SiteID,
		comp.Slug,
		comp.Label,
		comp.Instruction,
		aiWritable,
		string(fieldsJSON),
		comp.SchemaVersion,
		comp.SchemaFingerprint,
		formatSQLiteTime(comp.CreatedAt),
		formatSQLiteTime(comp.UpdatedAt),
	)
	return mapSQLiteErr(err)
}

func (t *sqliteSchemaMutationTx) UpdateComponentCAS(ctx context.Context, comp *schema.Component, expectedVersion int) error {
	if comp == nil {
		return errors.New("sqlite: component must not be nil")
	}
	comp.Normalize()
	fieldsJSON, err := json.Marshal(comp.Fields)
	if err != nil {
		return fmt.Errorf("sqlite: marshal component fields: %w", err)
	}
	aiWritable := 0
	if comp.IsAIWritable() {
		aiWritable = 1
	}
	res, err := t.tx.ExecContext(ctx, `
		UPDATE components
		SET
			label = ?,
			instruction = ?,
			ai_writable = ?,
			fields = ?,
			schema_version = ?,
			schema_fingerprint = ?,
			updated_at = ?
		WHERE id = ? AND schema_version = ?
	`,
		comp.Label,
		comp.Instruction,
		aiWritable,
		string(fieldsJSON),
		comp.SchemaVersion,
		comp.SchemaFingerprint,
		formatSQLiteTime(comp.UpdatedAt),
		comp.ID,
		expectedVersion,
	)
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
	return nil
}

func (t *sqliteSchemaMutationTx) DeleteComponent(ctx context.Context, slug string) error {
	res, err := t.tx.ExecContext(ctx, `
		DELETE FROM components
		WHERE site_id = ? AND slug = ?
	`, t.siteID, slug)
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

func (t *sqliteSchemaMutationTx) ListPostTypes(ctx context.Context) ([]schema.PostType, error) {
	rows, err := t.tx.QueryContext(ctx, `
		SELECT
			id, site_id, slug, singular_name, plural_name, kind, instruction,
			capabilities, url_template, display_field, slug_source_field,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM post_types
		WHERE site_id = ?
		ORDER BY slug ASC
	`, t.siteID)
	if err != nil {
		return nil, mapSQLiteErr(err)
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
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (t *sqliteSchemaMutationTx) GetPostTypeBySlug(ctx context.Context, slug string) (*schema.PostType, error) {
	row := t.tx.QueryRowContext(ctx, `
		SELECT
			id, site_id, slug, singular_name, plural_name, kind, instruction,
			capabilities, url_template, display_field, slug_source_field,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		FROM post_types
		WHERE site_id = ? AND slug = ?
	`, t.siteID, slug)
	return scanPostType(row)
}

func (t *sqliteSchemaMutationTx) CreatePostType(ctx context.Context, pt *schema.PostType) error {
	if pt == nil {
		return errors.New("sqlite: post type must not be nil")
	}
	pt.Normalize()
	capsJSON, err := json.Marshal(pt.Capabilities)
	if err != nil {
		return fmt.Errorf("sqlite: marshal post type capabilities: %w", err)
	}
	fieldsJSON, err := json.Marshal(pt.Fields)
	if err != nil {
		return fmt.Errorf("sqlite: marshal post type fields: %w", err)
	}
	_, err = t.tx.ExecContext(ctx, `
		INSERT INTO post_types (
			id, site_id, slug, singular_name, plural_name, kind, instruction,
			capabilities, url_template, display_field, slug_source_field,
			fields, schema_version, schema_fingerprint, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		pt.ID,
		pt.SiteID,
		pt.Slug,
		pt.SingularName,
		pt.PluralName,
		pt.Kind,
		pt.Instruction,
		string(capsJSON),
		pt.URLTemplate,
		pt.DisplayField,
		pt.SlugSourceField,
		string(fieldsJSON),
		pt.SchemaVersion,
		pt.SchemaFingerprint,
		formatSQLiteTime(pt.CreatedAt),
		formatSQLiteTime(pt.UpdatedAt),
	)
	return mapSQLiteErr(err)
}

func (t *sqliteSchemaMutationTx) UpdatePostTypeCAS(ctx context.Context, pt *schema.PostType, expectedVersion int) error {
	if pt == nil {
		return errors.New("sqlite: post type must not be nil")
	}
	pt.Normalize()
	capsJSON, err := json.Marshal(pt.Capabilities)
	if err != nil {
		return fmt.Errorf("sqlite: marshal post type capabilities: %w", err)
	}
	fieldsJSON, err := json.Marshal(pt.Fields)
	if err != nil {
		return fmt.Errorf("sqlite: marshal post type fields: %w", err)
	}
	res, err := t.tx.ExecContext(ctx, `
		UPDATE post_types
		SET
			singular_name = ?,
			plural_name = ?,
			kind = ?,
			instruction = ?,
			capabilities = ?,
			url_template = ?,
			display_field = ?,
			slug_source_field = ?,
			fields = ?,
			schema_version = ?,
			schema_fingerprint = ?,
			updated_at = ?
		WHERE id = ? AND schema_version = ?
	`,
		pt.SingularName,
		pt.PluralName,
		pt.Kind,
		pt.Instruction,
		string(capsJSON),
		pt.URLTemplate,
		pt.DisplayField,
		pt.SlugSourceField,
		string(fieldsJSON),
		pt.SchemaVersion,
		pt.SchemaFingerprint,
		formatSQLiteTime(pt.UpdatedAt),
		pt.ID,
		expectedVersion,
	)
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
	return nil
}

func (t *sqliteSchemaMutationTx) DeletePostType(ctx context.Context, slug string) error {
	res, err := t.tx.ExecContext(ctx, `
		DELETE FROM post_types
		WHERE site_id = ? AND slug = ?
	`, t.siteID, slug)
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

func (t *sqliteSchemaMutationTx) CreatePostTypeSchemaVersion(ctx context.Context, ver *schema.PostTypeSchemaVersion) error {
	if ver == nil {
		return errors.New("sqlite: post type schema version must not be nil")
	}
	snapshot := ver.Snapshot
	if len(snapshot) == 0 {
		snapshot = json.RawMessage("{}")
	}
	_, err := t.tx.ExecContext(ctx, `
		INSERT INTO post_type_schema_versions (
			id, post_type_id, site_id, version, schema_fingerprint, snapshot, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?)
	`,
		ver.ID,
		ver.PostTypeID,
		ver.SiteID,
		ver.Version,
		ver.SchemaFingerprint,
		string(snapshot),
		formatSQLiteTime(ver.CreatedAt),
	)
	return mapSQLiteErr(err)
}

func (t *sqliteSchemaMutationTx) CountEntriesByPostType(ctx context.Context, postTypeSlug string) (int64, error) {
	var count int64
	if err := t.tx.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM entries
		WHERE site_id = ? AND post_type_slug = ? AND status != 'trashed'
	`, t.siteID, postTypeSlug).Scan(&count); err != nil {
		return 0, mapSQLiteErr(err)
	}
	return count, nil
}

func (t *sqliteSchemaMutationTx) HasDuplicateActiveLocaleEntries(ctx context.Context, postTypeID string) (string, bool, error) {
	var dupLocale string
	err := t.tx.QueryRowContext(ctx, `
		SELECT locale
		FROM entries
		WHERE site_id = ? AND post_type_id = ? AND status != 'trashed'
		GROUP BY locale
		HAVING COUNT(*) > 1
		LIMIT 1
	`, t.siteID, postTypeID).Scan(&dupLocale)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		return "", false, mapSQLiteErr(err)
	}
	return dupLocale, true, nil
}

func (t *sqliteSchemaMutationTx) HasPostTypeBlockIndexValue(ctx context.Context, postTypeID, blockSlug string) (bool, error) {
	var one int
	err := t.tx.QueryRowContext(ctx, `
		SELECT 1
		FROM entry_field_index
		WHERE site_id = ? AND post_type_id = ? AND field_key = ? AND value_text = ?
		LIMIT 1
	`, t.siteID, postTypeID, domain.SystemFieldBlocks, blockSlug).Scan(&one)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, mapSQLiteErr(err)
	}
	return true, nil
}

func decodeSQLiteProjectedArray(raw sql.NullString, fieldKeys []string) (map[string]any, error) {
	if !raw.Valid || raw.String == "" || len(fieldKeys) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw.String))
	dec.UseNumber()
	var vals []any
	if err := dec.Decode(&vals); err != nil {
		return nil, err
	}
	var out map[string]any
	for i, k := range fieldKeys {
		if i >= len(vals) || vals[i] == nil {
			continue
		}
		v := vals[i]
		if num, ok := v.(json.Number); ok {
			if f, fErr := num.Float64(); fErr == nil {
				v = f
			} else {
				continue
			}
		}
		if out == nil {
			out = make(map[string]any, len(fieldKeys))
		}
		out[k] = v
	}
	return out, nil
}

func (t *sqliteSchemaMutationTx) ListEntryUniqueFieldValuesAfter(ctx context.Context, postTypeID string, fieldKeys []string, afterID string, limit int) ([]store.SchemaEntryRecord, error) {
	if limit <= 0 || limit > 1000 {
		limit = 250
	}
	if len(fieldKeys) == 0 {
		rows, err := t.tx.QueryContext(ctx, `
			SELECT id, locale, status
			FROM entries
			WHERE site_id = ? AND post_type_id = ? AND status != 'trashed' AND id > ?
			ORDER BY id ASC
			LIMIT ?
		`, t.siteID, postTypeID, afterID, limit)
		if err != nil {
			return nil, mapSQLiteErr(err)
		}
		defer rows.Close()
		out := make([]store.SchemaEntryRecord, 0, limit)
		for rows.Next() {
			var rec store.SchemaEntryRecord
			if err := rows.Scan(&rec.ID, &rec.Locale, &rec.Status); err != nil {
				return nil, mapSQLiteErr(err)
			}
			out = append(out, rec)
		}
		if err := rows.Err(); err != nil {
			return nil, mapSQLiteErr(err)
		}
		return out, nil
	}

	// Use a single multi-path json_extract() per JSON column so SQLite parses each 24 KiB
	// document at most once per row instead of 2*len(fieldKeys) times. When len(fieldKeys)==1,
	// append a dummy path so json_extract always returns a JSON array preserving exact scalar types.
	pathArgs := make([]any, 0, len(fieldKeys)+1)
	pathPH := make([]string, 0, len(fieldKeys)+1)
	for _, k := range fieldKeys {
		pathArgs = append(pathArgs, "$."+k)
		pathPH = append(pathPH, "?")
	}
	if len(pathArgs) == 1 {
		pathArgs = append(pathArgs, "$.__overtcms_pad__")
		pathPH = append(pathPH, "?")
	}
	phList := strings.Join(pathPH, ",")
	args := make([]any, 0, len(pathArgs)*2+4)
	args = append(args, pathArgs...)
	args = append(args, pathArgs...)
	args = append(args, t.siteID, postTypeID, afterID, limit)

	//nolint:gosec // placeholders are strictly '?' literals bound via args
	rows, err := t.tx.QueryContext(ctx, `
		SELECT
			id,
			locale,
			status,
			CASE WHEN draft_data IS NOT NULL AND draft_data != '' THEN json_extract(draft_data, `+phList+`) END,
			CASE WHEN status = 'published' AND published_data IS NOT NULL AND published_data != '' THEN json_extract(published_data, `+phList+`) END
		FROM entries
		WHERE site_id = ? AND post_type_id = ? AND status != 'trashed' AND id > ?
		ORDER BY id ASC
		LIMIT ?
	`, args...)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]store.SchemaEntryRecord, 0, limit)
	for rows.Next() {
		var (
			rec        store.SchemaEntryRecord
			draftArr   sql.NullString
			publishArr sql.NullString
		)
		if err := rows.Scan(&rec.ID, &rec.Locale, &rec.Status, &draftArr, &publishArr); err != nil {
			return nil, mapSQLiteErr(err)
		}
		draftMap, dErr := decodeSQLiteProjectedArray(draftArr, fieldKeys)
		if dErr != nil {
			return nil, fmt.Errorf("sqlite: decode projected draft_data: %w", dErr)
		}
		rec.DraftData = draftMap
		pubMap, pErr := decodeSQLiteProjectedArray(publishArr, fieldKeys)
		if pErr != nil {
			return nil, fmt.Errorf("sqlite: decode projected published_data: %w", pErr)
		}
		rec.PublishedData = pubMap
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (t *sqliteSchemaMutationTx) ListEntriesByPostType(ctx context.Context, postTypeID string) ([]store.SchemaEntryRecord, error) {
	rows, err := t.tx.QueryContext(ctx, `
		SELECT id, locale, status, draft_data, published_data
		FROM entries
		WHERE site_id = ? AND post_type_id = ?
		ORDER BY created_at ASC, id ASC
	`, t.siteID, postTypeID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]store.SchemaEntryRecord, 0)
	for rows.Next() {
		var (
			rec          store.SchemaEntryRecord
			draftJSON    string
			publishedRaw sql.NullString
		)
		if err := rows.Scan(&rec.ID, &rec.Locale, &rec.Status, &draftJSON, &publishedRaw); err != nil {
			return nil, mapSQLiteErr(err)
		}
		if err := json.Unmarshal([]byte(draftJSON), &rec.DraftData); err != nil {
			return nil, fmt.Errorf("sqlite: unmarshal entry draft_data: %w", err)
		}
		if publishedRaw.Valid && strings.TrimSpace(publishedRaw.String) != "" {
			if err := json.Unmarshal([]byte(publishedRaw.String), &rec.PublishedData); err != nil {
				return nil, fmt.Errorf("sqlite: unmarshal entry published_data: %w", err)
			}
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (t *sqliteSchemaMutationTx) ReplacePostTypeFieldIndex(ctx context.Context, postTypeID string, rows []domain.EntryFieldIndexRow) error {
	if _, err := t.tx.ExecContext(ctx, `
		DELETE FROM entry_field_index
		WHERE site_id = ? AND post_type_id = ?
	`, t.siteID, postTypeID); err != nil {
		return mapSQLiteErr(err)
	}
	return insertFieldIndexTx(ctx, t.tx, rows)
}

func (t *sqliteSchemaMutationTx) ClearPostTypeUniqueValues(ctx context.Context, postTypeID string) error {
	if _, err := t.tx.ExecContext(ctx, `
		DELETE FROM entry_unique_values
		WHERE site_id = ? AND post_type_id = ?
	`, t.siteID, postTypeID); err != nil {
		return mapSQLiteErr(err)
	}
	return nil
}

func (t *sqliteSchemaMutationTx) InsertPostTypeUniqueValuesBatch(ctx context.Context, postTypeID string, rows []domain.EntryUniqueValueRow) error {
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
	// Multi-row INSERT in chunks of 150 rows (900 bind params, safely under SQLite's parameter cap).
	const chunkSize = 150
	for start := 0; start < len(deduped); start += chunkSize {
		end := min(start+chunkSize, len(deduped))
		chunk := deduped[start:end]
		var qb strings.Builder
		qb.WriteString(`INSERT INTO entry_unique_values (site_id, post_type_id, locale, field_key, value_key, entry_id) VALUES `)
		args := make([]any, 0, len(chunk)*6)
		for i, r := range chunk {
			if i > 0 {
				qb.WriteByte(',')
			}
			qb.WriteString("(?,?,?,?,?,?)")
			args = append(args, r.SiteID, r.PostTypeID, r.Locale, r.FieldKey, r.ValueKey, r.EntryID)
		}
		if _, err := t.tx.ExecContext(ctx, qb.String(), args...); err != nil {
			mapped := mapSQLiteErr(err)
			if errors.Is(mapped, store.ErrUniqueViolation) || strings.Contains(err.Error(), "entry_unique_values") {
				return fmt.Errorf("%w: %v", store.ErrUniqueFieldConflict, err)
			}
			return mapped
		}
	}
	return nil
}

func (t *sqliteSchemaMutationTx) ReplacePostTypeUniqueValues(ctx context.Context, postTypeID string, rows []domain.EntryUniqueValueRow) error {
	if err := t.ClearPostTypeUniqueValues(ctx, postTypeID); err != nil {
		return err
	}
	return t.InsertPostTypeUniqueValuesBatch(ctx, postTypeID, rows)
}

func (t *sqliteSchemaMutationTx) EnqueueSchemaReindex(ctx context.Context, postTypeID string, targetSchemaVersion int, updatedAt time.Time) error {
	_, err := t.tx.ExecContext(ctx, `
		INSERT INTO schema_reindex_jobs (site_id, post_type_id, target_schema_version, last_entry_id, components_digest, attempts, next_attempt_at, last_error, updated_at)
		VALUES (?, ?, ?, '', '', 0, '', '', ?)
		ON CONFLICT(site_id, post_type_id) DO UPDATE SET
			target_schema_version = excluded.target_schema_version,
			last_entry_id = '',
			components_digest = '',
			attempts = 0,
			next_attempt_at = '',
			last_error = '',
			updated_at = excluded.updated_at
	`, t.siteID, postTypeID, targetSchemaVersion, formatSQLiteTime(updatedAt))
	return mapSQLiteErr(err)
}

func (t *sqliteSchemaMutationTx) BumpSchemaReindexTargetVersion(ctx context.Context, postTypeID string, newTargetSchemaVersion int, updatedAt time.Time) error {
	_, err := t.tx.ExecContext(ctx, `
		UPDATE schema_reindex_jobs
		SET target_schema_version = ?, updated_at = ?
		WHERE site_id = ? AND post_type_id = ?
	`, newTargetSchemaVersion, formatSQLiteTime(updatedAt), t.siteID, postTypeID)
	return mapSQLiteErr(err)
}

func (t *sqliteSchemaMutationTx) HasPendingSchemaReindexJob(ctx context.Context, postTypeID string) (bool, error) {
	var one int
	err := t.tx.QueryRowContext(ctx, `
		SELECT 1
		FROM schema_reindex_jobs
		WHERE site_id = ? AND post_type_id = ?
		LIMIT 1
	`, t.siteID, postTypeID).Scan(&one)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, mapSQLiteErr(err)
	}
	return true, nil
}

func (t *sqliteSchemaMutationTx) UpdateSiteMetadataSafe(ctx context.Context, site *domain.Site, expectedMetadataVersion int64) error {
	if site == nil {
		return errors.New("sqlite: site must not be nil")
	}
	localesJSON, err := json.Marshal(site.Locales)
	if err != nil {
		return fmt.Errorf("sqlite: marshal site locales: %w", err)
	}
	var res sql.Result
	if expectedMetadataVersion > 0 {
		res, err = t.tx.ExecContext(ctx, `
			UPDATE sites
			SET name = ?, base_url = ?, timezone = ?, default_locale = ?, locales = ?,
			    instruction = ?, metadata_version = metadata_version + 1, updated_at = ?
			WHERE id = ? AND metadata_version = ?
		`,
			site.Name, site.BaseURL, site.Timezone, site.DefaultLocale, string(localesJSON),
			site.Instruction, formatSQLiteTime(site.UpdatedAt), t.siteID, expectedMetadataVersion,
		)
	} else {
		res, err = t.tx.ExecContext(ctx, `
			UPDATE sites
			SET name = ?, base_url = ?, timezone = ?, default_locale = ?, locales = ?,
			    instruction = ?, metadata_version = metadata_version + 1, updated_at = ?
			WHERE id = ?
		`,
			site.Name, site.BaseURL, site.Timezone, site.DefaultLocale, string(localesJSON),
			site.Instruction, formatSQLiteTime(site.UpdatedAt), t.siteID,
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
			return store.ErrVersionConflict
		}
		return store.ErrNotFound
	}
	site.MetadataVersion++
	return nil
}

func (t *sqliteSchemaMutationTx) GetSiteVisibility(ctx context.Context) (domain.VisibilitySettings, error) {
	var raw string
	if err := t.tx.QueryRowContext(ctx, `SELECT visibility_settings_json FROM sites WHERE id = ?`, t.siteID).Scan(&raw); err != nil {
		return domain.VisibilitySettings{}, mapSQLiteErr(err)
	}
	var vis domain.VisibilitySettings
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &vis); err != nil {
			return domain.VisibilitySettings{}, fmt.Errorf("sqlite: unmarshal site visibility: %w", err)
		}
	}
	vis.Normalize()
	return vis, nil
}

func (t *sqliteSchemaMutationTx) UpdateSiteVisibility(ctx context.Context, visibility domain.VisibilitySettings, updatedAt time.Time) error {
	visibility.Normalize()
	raw, err := json.Marshal(visibility)
	if err != nil {
		return fmt.Errorf("sqlite: marshal site visibility: %w", err)
	}
	res, err := t.tx.ExecContext(ctx, `
		UPDATE sites
		SET visibility_settings_json = ?, updated_at = ?
		WHERE id = ?
	`, string(raw), formatSQLiteTime(updatedAt), t.siteID)
	if err != nil {
		return mapSQLiteErr(err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (t *sqliteSchemaMutationTx) BumpSiteSchemaVersion(
	ctx context.Context,
	fingerprint string,
	snapshot *schema.SiteSchemaVersion,
	outbox *domain.OutboxEvent,
	updatedAt time.Time,
) (int, error) {
	var curVersion int
	if err := t.tx.QueryRowContext(ctx, `SELECT schema_version FROM sites WHERE id = ?`, t.siteID).Scan(&curVersion); err != nil {
		return 0, mapSQLiteErr(err)
	}
	nextVersion := curVersion + 1
	res, err := t.tx.ExecContext(ctx, `
		UPDATE sites
		SET schema_version = ?, schema_fingerprint = ?, updated_at = ?
		WHERE id = ? AND schema_version = ?
	`, nextVersion, fingerprint, formatSQLiteTime(updatedAt), t.siteID, curVersion)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if affected == 0 {
		return 0, store.ErrVersionConflict
	}
	if snapshot != nil {
		snapBytes := snapshot.Snapshot
		if len(snapBytes) == 0 {
			snapBytes = json.RawMessage("{}")
		}
		if _, err := t.tx.ExecContext(ctx, `
			INSERT INTO site_schema_versions (id, site_id, version, schema_fingerprint, snapshot, created_at)
			VALUES (?, ?, ?, ?, ?, ?)
		`, snapshot.ID, t.siteID, nextVersion, fingerprint, string(snapBytes), formatSQLiteTime(snapshot.CreatedAt)); err != nil {
			return 0, mapSQLiteErr(err)
		}
	}
	if outbox != nil {
		if err := insertOutboxEventTx(ctx, t.tx, outbox); err != nil {
			return 0, err
		}
	}
	return nextVersion, nil
}

func scanPostType(scanner rowScanner) (*schema.PostType, error) {
	var (
		pt         schema.PostType
		capsJSON   string
		fieldsJSON string
		createdAt  string
		updatedAt  string
	)
	if err := scanner.Scan(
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
		&createdAt,
		&updatedAt,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}

	if err := json.Unmarshal([]byte(capsJSON), &pt.Capabilities); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal post type capabilities: %w", err)
	}
	if err := json.Unmarshal([]byte(fieldsJSON), &pt.Fields); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal post type fields: %w", err)
	}
	var err error
	pt.CreatedAt, err = parseSQLiteTime(createdAt)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse post type created_at: %w", err)
	}
	pt.UpdatedAt, err = parseSQLiteTime(updatedAt)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse post type updated_at: %w", err)
	}
	pt.Normalize()
	return &pt, nil
}

func scanPostTypeSchemaVersion(scanner rowScanner) (*schema.PostTypeSchemaVersion, error) {
	var (
		ver       schema.PostTypeSchemaVersion
		snapshot  string
		createdAt string
	)
	if err := scanner.Scan(
		&ver.ID,
		&ver.PostTypeID,
		&ver.SiteID,
		&ver.Version,
		&ver.SchemaFingerprint,
		&snapshot,
		&createdAt,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}
	ver.Snapshot = json.RawMessage(snapshot)
	var err error
	ver.CreatedAt, err = parseSQLiteTime(createdAt)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse post type schema version created_at: %w", err)
	}
	return &ver, nil
}
