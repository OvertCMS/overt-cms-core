package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

type mediaStore struct {
	pool *pgxpool.Pool
}

const pgMediaSelectCols = `
	id, site_id, sha256, kind, mime_type, extension, filename,
	byte_size, width, height, duration_ms, focal_point,
	storage_key, quarantine_key, url, status, processing_started_at, version,
	default_alt, default_caption, default_title, credit,
	is_ephemeral, expires_at, created_by, created_at, updated_at
`

const pgCanonicalMediaCursorTimeFormat = "2006-01-02T15:04:05.000000000Z"

func pgMediaTime(t time.Time) time.Time {
	return t.UTC().Truncate(time.Microsecond)
}

func pgMediaTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC().Truncate(time.Microsecond)
	return &u
}

func (m *mediaStore) Create(ctx context.Context, asset *domain.MediaAsset) error {
	if asset == nil {
		return errors.New("postgres: media asset must not be nil")
	}
	var fpJSON []byte
	var err error
	if asset.FocalPoint != nil {
		fpJSON, err = json.Marshal(asset.FocalPoint)
		if err != nil {
			return fmt.Errorf("postgres: marshal focal_point: %w", err)
		}
	}
	createdByJSON, err := json.Marshal(asset.CreatedBy)
	if err != nil {
		return fmt.Errorf("postgres: marshal created_by: %w", err)
	}
	version := asset.Version
	if version <= 0 {
		version = 1
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = m.pool.Exec(qctx, `
		INSERT INTO media_assets (
			id, site_id, sha256, kind, mime_type, extension, filename,
			byte_size, width, height, duration_ms, focal_point,
			storage_key, quarantine_key, url, status, processing_started_at, version,
			default_alt, default_caption, default_title, credit,
			is_ephemeral, expires_at, created_by, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7,
			$8, $9, $10, $11, $12::jsonb,
			$13, $14, $15, $16, $17, $18,
			$19, $20, $21, $22,
			$23, $24, $25::jsonb, $26, $27
		)
	`,
		asset.ID, asset.SiteID, asset.SHA256, asset.Kind, asset.MIMEType, asset.Extension, asset.Filename,
		asset.ByteSize, asset.Width, asset.Height, asset.DurationMs, fpJSON,
		asset.StorageKey, asset.QuarantineKey, asset.URL, asset.Status, pgMediaTimePtr(asset.ProcessingStartedAt), version,
		asset.DefaultAlt, asset.DefaultCaption, asset.DefaultTitle, asset.Credit,
		asset.IsEphemeral, pgMediaTimePtr(asset.ExpiresAt), createdByJSON,
		pgMediaTime(asset.CreatedAt), pgMediaTime(asset.UpdatedAt),
	)
	if err == nil {
		asset.Version = version
	}
	return mapPGErr(err)
}

func (m *mediaStore) GetByID(ctx context.Context, siteID, id string) (*domain.MediaAsset, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := m.pool.QueryRow(qctx, `
		SELECT `+pgMediaSelectCols+`
		FROM media_assets
		WHERE site_id = $1 AND id = $2
	`, siteID, id)
	return pgScanMediaAsset(row)
}

func (m *mediaStore) GetByIDs(ctx context.Context, siteID string, ids []string) ([]domain.MediaAsset, error) {
	if len(ids) == 0 {
		return []domain.MediaAsset{}, nil
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := m.pool.Query(qctx, `
		SELECT `+pgMediaSelectCols+`
		FROM media_assets
		WHERE site_id = $1 AND id = ANY($2)
	`, siteID, ids)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.MediaAsset, 0, len(ids))
	for rows.Next() {
		a, err := pgScanMediaAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (m *mediaStore) GetBySHA256(ctx context.Context, siteID, sha256 string) (*domain.MediaAsset, error) {
	if sha256 == "" {
		return nil, store.ErrNotFound
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := m.pool.QueryRow(qctx, `
		SELECT `+pgMediaSelectCols+`
		FROM media_assets
		WHERE site_id = $1 AND sha256 = $2 AND status = 'ready'
		LIMIT 1
	`, siteID, sha256)
	return pgScanMediaAsset(row)
}

func (m *mediaStore) List(ctx context.Context, query store.MediaListQuery) (store.MediaListResult, error) {
	limit := query.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	b := &pgArgBuilder{}
	conds := []string{"site_id = " + b.add(query.SiteID)}

	if query.Kind != "" {
		conds = append(conds, "kind = "+b.add(query.Kind))
	}
	if query.Status != "" {
		conds = append(conds, "status = "+b.add(query.Status))
	}
	if q := strings.TrimSpace(query.Query); q != "" {
		like := "%" + escapeLike(strings.ToLower(q)) + "%"
		p := b.add(like)
		conds = append(conds, fmt.Sprintf(`(LOWER(filename) LIKE %s ESCAPE '\' OR LOWER(default_alt) LIKE %s ESCAPE '\' OR LOWER(default_title) LIKE %s ESCAPE '\')`, p, p, p))
	}
	if query.Cursor != nil {
		cursorTime, err := time.Parse(time.RFC3339Nano, query.Cursor.CreatedAt)
		if err != nil {
			return store.MediaListResult{}, fmt.Errorf("%w: invalid media cursor timestamp: %v", store.ErrInvalidCursor, err)
		}
		tsArg := b.add(pgMediaTime(cursorTime))
		idArg := b.add(query.Cursor.ID)
		conds = append(conds, fmt.Sprintf(`(created_at < %s OR (created_at = %s AND id < %s))`, tsArg, tsArg, idArg))
	}

	limitArg := b.add(limit + 1)

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := m.pool.Query(qctx, `
		SELECT `+pgMediaSelectCols+`
		FROM media_assets
		WHERE `+strings.Join(conds, " AND ")+`
		ORDER BY created_at DESC, id DESC
		LIMIT `+limitArg, b.args...)
	if err != nil {
		return store.MediaListResult{}, mapPGErr(err)
	}
	defer rows.Close()

	assets := make([]domain.MediaAsset, 0, limit)
	for rows.Next() {
		a, err := pgScanMediaAsset(rows)
		if err != nil {
			return store.MediaListResult{}, err
		}
		assets = append(assets, *a)
	}
	if err := rows.Err(); err != nil {
		return store.MediaListResult{}, mapPGErr(err)
	}

	hasMore := false
	nextCursor := ""
	if len(assets) > limit {
		hasMore = true
		assets = assets[:limit]
		last := assets[len(assets)-1]
		nextCursor = store.EncodeMediaCursor(store.MediaCursor{
			CreatedAt: pgMediaTime(last.CreatedAt).Format(pgCanonicalMediaCursorTimeFormat),
			ID:        last.ID,
		})
	}
	return store.MediaListResult{
		Assets:     assets,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}

func (m *mediaStore) Update(ctx context.Context, asset *domain.MediaAsset) error {
	if asset == nil {
		return errors.New("postgres: media asset must not be nil")
	}
	var fpJSON []byte
	var err error
	if asset.FocalPoint != nil {
		fpJSON, err = json.Marshal(asset.FocalPoint)
		if err != nil {
			return fmt.Errorf("postgres: marshal focal_point: %w", err)
		}
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := m.pool.Exec(qctx, `
		UPDATE media_assets
		SET
			sha256 = $1,
			kind = $2,
			mime_type = $3,
			extension = $4,
			filename = $5,
			byte_size = $6,
			width = $7,
			height = $8,
			duration_ms = $9,
			focal_point = $10::jsonb,
			storage_key = $11,
			quarantine_key = $12,
			url = $13,
			status = $14,
			processing_started_at = $15,
			version = version + 1,
			default_alt = $16,
			default_caption = $17,
			default_title = $18,
			credit = $19,
			is_ephemeral = $20,
			expires_at = $21,
			updated_at = $22
		WHERE site_id = $23 AND id = $24
	`,
		asset.SHA256, asset.Kind, asset.MIMEType, asset.Extension, asset.Filename,
		asset.ByteSize, asset.Width, asset.Height, asset.DurationMs, fpJSON,
		asset.StorageKey, asset.QuarantineKey, asset.URL, asset.Status, pgMediaTimePtr(asset.ProcessingStartedAt),
		asset.DefaultAlt, asset.DefaultCaption, asset.DefaultTitle, asset.Credit,
		asset.IsEphemeral, pgMediaTimePtr(asset.ExpiresAt), pgMediaTime(asset.UpdatedAt),
		asset.SiteID, asset.ID,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (m *mediaStore) UpdateMetadata(
	ctx context.Context,
	siteID, id, defaultAlt, defaultCaption, defaultTitle, credit string,
	focalPoint *domain.FocalPoint,
	updatedAt time.Time,
) (*domain.MediaAsset, error) {
	var fpJSON []byte
	var err error
	if focalPoint != nil {
		fpJSON, err = json.Marshal(focalPoint)
		if err != nil {
			return nil, fmt.Errorf("postgres: marshal focal_point: %w", err)
		}
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := m.pool.QueryRow(qctx, `
		UPDATE media_assets
		SET default_alt = $1, default_caption = $2, default_title = $3, credit = $4, focal_point = $5::jsonb, updated_at = $6, version = version + 1
		WHERE site_id = $7 AND id = $8
		RETURNING `+pgMediaSelectCols,
		defaultAlt, defaultCaption, defaultTitle, credit, fpJSON, pgMediaTime(updatedAt), siteID, id,
	)
	return pgScanMediaAsset(row)
}

func (m *mediaStore) UpdateMetadataAtomic(ctx context.Context, siteID, id string, patch store.MediaMetadataPatch) (*domain.MediaAsset, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := m.pool.Begin(qctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: begin update metadata tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var status string
	if err := tx.QueryRow(qctx, `
		SELECT status FROM media_assets
		WHERE site_id = $1 AND id = $2
		FOR UPDATE
	`, siteID, id).Scan(&status); err != nil {
		return nil, mapPGErr(err)
	}
	if status != domain.MediaStatusReady {
		return nil, fmt.Errorf("%w: cannot update metadata while media status is %q", store.ErrInvalidMediaState, status)
	}

	b := &pgArgBuilder{}
	setClauses := make([]string, 0, 7)
	if patch.SetDefaultAlt {
		setClauses = append(setClauses, "default_alt = "+b.add(patch.DefaultAlt))
	}
	if patch.SetDefaultCaption {
		setClauses = append(setClauses, "default_caption = "+b.add(patch.DefaultCaption))
	}
	if patch.SetDefaultTitle {
		setClauses = append(setClauses, "default_title = "+b.add(patch.DefaultTitle))
	}
	if patch.SetCredit {
		setClauses = append(setClauses, "credit = "+b.add(patch.Credit))
	}
	if patch.SetFocalPoint {
		var fpJSON []byte
		if patch.FocalPoint != nil {
			fpJSON, err = json.Marshal(patch.FocalPoint)
			if err != nil {
				return nil, fmt.Errorf("postgres: marshal focal_point: %w", err)
			}
		}
		setClauses = append(setClauses, "focal_point = "+b.add(fpJSON)+"::jsonb")
	}
	setClauses = append(setClauses, "updated_at = "+b.add(pgMediaTime(patch.UpdatedAt)), "version = version + 1")

	siteArg := b.add(siteID)
	idArg := b.add(id)

	row := tx.QueryRow(qctx, `
		UPDATE media_assets
		SET `+strings.Join(setClauses, ", ")+`
		WHERE site_id = `+siteArg+` AND id = `+idArg+` AND status = 'ready'
		RETURNING `+pgMediaSelectCols,
		b.args...,
	)
	updated, err := pgScanMediaAsset(row)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: media asset status changed concurrently", store.ErrInvalidMediaState)
		}
		return nil, err
	}
	if err := tx.Commit(qctx); err != nil {
		return nil, fmt.Errorf("postgres: commit update metadata tx: %w", err)
	}
	return updated, nil
}

func (m *mediaStore) UpdateIfStatus(ctx context.Context, asset *domain.MediaAsset, expectedStatus domain.MediaStatus) (bool, error) {
	if asset == nil {
		return false, errors.New("postgres: media asset must not be nil")
	}
	var fpJSON []byte
	var err error
	if asset.FocalPoint != nil {
		fpJSON, err = json.Marshal(asset.FocalPoint)
		if err != nil {
			return false, fmt.Errorf("postgres: marshal focal_point: %w", err)
		}
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := m.pool.Exec(qctx, `
		UPDATE media_assets
		SET
			sha256 = $1,
			kind = $2,
			mime_type = $3,
			extension = $4,
			filename = $5,
			byte_size = $6,
			width = $7,
			height = $8,
			duration_ms = $9,
			focal_point = $10::jsonb,
			storage_key = $11,
			quarantine_key = $12,
			url = $13,
			status = $14,
			processing_started_at = $15,
			version = version + 1,
			default_alt = $16,
			default_caption = $17,
			default_title = $18,
			credit = $19,
			is_ephemeral = $20,
			expires_at = $21,
			updated_at = $22
		WHERE site_id = $23 AND id = $24 AND status = $25
	`,
		asset.SHA256, asset.Kind, asset.MIMEType, asset.Extension, asset.Filename,
		asset.ByteSize, asset.Width, asset.Height, asset.DurationMs, fpJSON,
		asset.StorageKey, asset.QuarantineKey, asset.URL, asset.Status, pgMediaTimePtr(asset.ProcessingStartedAt),
		asset.DefaultAlt, asset.DefaultCaption, asset.DefaultTitle, asset.Credit,
		asset.IsEphemeral, pgMediaTimePtr(asset.ExpiresAt), pgMediaTime(asset.UpdatedAt),
		asset.SiteID, asset.ID, expectedStatus,
	)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() == 1, nil
}

func (m *mediaStore) MarkUploadedIfPending(ctx context.Context, siteID, id string, updatedAt time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := m.pool.Exec(qctx, `
		UPDATE media_assets
		SET status = $1, updated_at = $2, version = version + 1
		WHERE site_id = $3 AND id = $4 AND status = $5
	`, domain.MediaStatusUploaded, pgMediaTime(updatedAt), siteID, id, domain.MediaStatusPendingUpload)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() == 1, nil
}

func (m *mediaStore) ClaimProcessing(ctx context.Context, siteID, id, quarantineKey string, now time.Time) (*domain.MediaAsset, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := m.pool.Begin(qctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: begin claim processing tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var status string
	if err := tx.QueryRow(qctx, `
		SELECT status FROM media_assets
		WHERE site_id = $1 AND id = $2
		FOR UPDATE
	`, siteID, id).Scan(&status); err != nil {
		return nil, mapPGErr(err)
	}
	if !domain.CanTransitionMediaStatus(status, domain.MediaStatusProcessing) {
		return nil, fmt.Errorf("%w: cannot transition media %q from %q to %q", store.ErrInvalidMediaState, id, status, domain.MediaStatusProcessing)
	}

	ts := pgMediaTime(now)
	row := tx.QueryRow(qctx, `
		UPDATE media_assets
		SET status = $1, quarantine_key = $2, processing_started_at = $3, updated_at = $4, version = version + 1
		WHERE site_id = $5 AND id = $6 AND status = $7
		RETURNING `+pgMediaSelectCols,
		domain.MediaStatusProcessing, quarantineKey, ts, ts, siteID, id, status,
	)
	claimed, err := pgScanMediaAsset(row)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: media asset state changed concurrently", store.ErrInvalidMediaState)
		}
		return nil, err
	}
	if err := tx.Commit(qctx); err != nil {
		return nil, fmt.Errorf("postgres: commit claim processing tx: %w", err)
	}
	return claimed, nil
}

func (m *mediaStore) PromoteToReady(ctx context.Context, siteID, id string, params store.MediaPromoteParams) (*domain.MediaAsset, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := m.pool.QueryRow(qctx, `
		UPDATE media_assets
		SET
			status = $1,
			sha256 = $2,
			kind = $3,
			mime_type = $4,
			extension = $5,
			byte_size = $6,
			width = $7,
			height = $8,
			duration_ms = $9,
			storage_key = $10,
			quarantine_key = '',
			processing_started_at = NULL,
			url = $11,
			updated_at = $12,
			version = version + 1
		WHERE site_id = $13 AND id = $14 AND status = $15
		RETURNING `+pgMediaSelectCols,
		domain.MediaStatusReady,
		params.SHA256, params.Kind, params.MIMEType, params.Extension,
		params.ByteSize, params.Width, params.Height, params.DurationMs,
		params.StorageKey, params.URL, pgMediaTime(params.UpdatedAt),
		siteID, id, domain.MediaStatusProcessing,
	)
	promoted, err := pgScanMediaAsset(row)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: media asset %q is not in processing state", store.ErrInvalidMediaState, id)
		}
		return nil, err
	}
	return promoted, nil
}

func (m *mediaStore) MarkFailedFromProcessing(ctx context.Context, siteID, id string, updatedAt time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := m.pool.Exec(qctx, `
		UPDATE media_assets
		SET status = $1, quarantine_key = '', processing_started_at = NULL, updated_at = $2, version = version + 1
		WHERE site_id = $3 AND id = $4 AND status = $5
	`, domain.MediaStatusFailed, pgMediaTime(updatedAt), siteID, id, domain.MediaStatusProcessing)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() == 1, nil
}

func (m *mediaStore) PromoteEphemeralToPermanent(ctx context.Context, siteID, id string, updatedAt time.Time) (*domain.MediaAsset, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := m.pool.QueryRow(qctx, `
		UPDATE media_assets
		SET is_ephemeral = FALSE, expires_at = NULL, updated_at = $1, version = version + 1
		WHERE site_id = $2 AND id = $3 AND status = $4
		RETURNING `+pgMediaSelectCols,
		pgMediaTime(updatedAt), siteID, id, domain.MediaStatusReady,
	)
	return pgScanMediaAsset(row)
}

func (m *mediaStore) TotalSizeBytes(ctx context.Context) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var total int64
	err := m.pool.QueryRow(qctx, `
		SELECT COALESCE(SUM(byte_size), 0)
		FROM media_assets
		WHERE status != $1
	`, domain.MediaStatusFailed).Scan(&total)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return total, nil
}

func (m *mediaStore) Delete(ctx context.Context, siteID, id string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := m.pool.Exec(qctx, `DELETE FROM media_assets WHERE site_id = $1 AND id = $2`, siteID, id)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (m *mediaStore) DeleteIfUnreferenced(ctx context.Context, siteID, mediaID string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := m.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin delete media tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var locked int
	if err := tx.QueryRow(qctx, `
		SELECT 1 FROM media_assets
		WHERE site_id = $1 AND id = $2
		FOR UPDATE
	`, siteID, mediaID).Scan(&locked); err != nil {
		return mapPGErr(err)
	}

	var refExists int
	if err := tx.QueryRow(qctx, `
		SELECT 1 FROM entry_media_refs
		WHERE site_id = $1 AND media_asset_id = $2
		LIMIT 1
	`, siteID, mediaID).Scan(&refExists); err == nil {
		return store.ErrMediaReferenced
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return mapPGErr(err)
	}

	tag, err := tx.Exec(qctx, `DELETE FROM media_assets WHERE site_id = $1 AND id = $2`, siteID, mediaID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	if err := tx.Commit(qctx); err != nil {
		return fmt.Errorf("postgres: commit delete media tx: %w", err)
	}
	return nil
}

func (m *mediaStore) DeleteAtomicReturningKeys(
	ctx context.Context,
	siteID, id string,
	allowedStatuses []domain.MediaStatus,
	requireUnreferenced bool,
) (*store.MediaDeletedKeys, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := m.pool.Begin(qctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: begin atomic delete media tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var keys store.MediaDeletedKeys
	if err := tx.QueryRow(qctx, `
		SELECT storage_key, quarantine_key, filename, status
		FROM media_assets
		WHERE site_id = $1 AND id = $2
		FOR UPDATE
	`, siteID, id).Scan(&keys.StorageKey, &keys.QuarantineKey, &keys.Filename, &keys.Status); err != nil {
		return nil, mapPGErr(err)
	}

	if len(allowedStatuses) > 0 {
		allowed := false
		for _, s := range allowedStatuses {
			if keys.Status == s {
				allowed = true
				break
			}
		}
		if !allowed {
			if keys.Status == domain.MediaStatusProcessing {
				return nil, store.ErrMediaProcessing
			}
			return nil, fmt.Errorf("%w: cannot delete media in status %q", store.ErrInvalidMediaState, keys.Status)
		}
	} else if keys.Status == domain.MediaStatusProcessing {
		return nil, store.ErrMediaProcessing
	}

	if requireUnreferenced {
		var refExists int
		if err := tx.QueryRow(qctx, `
			SELECT 1 FROM entry_media_refs
			WHERE site_id = $1 AND media_asset_id = $2
			LIMIT 1
		`, siteID, id).Scan(&refExists); err == nil {
			return nil, store.ErrMediaReferenced
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return nil, mapPGErr(err)
		}
	}

	tag, err := tx.Exec(qctx, `
		DELETE FROM media_assets
		WHERE site_id = $1 AND id = $2 AND status = $3
	`, siteID, id, keys.Status)
	if err != nil {
		return nil, mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return nil, store.ErrNotFound
	}
	if err := tx.Commit(qctx); err != nil {
		return nil, fmt.Errorf("postgres: commit atomic delete media tx: %w", err)
	}
	return &keys, nil
}

func (m *mediaStore) DeleteExpiredEphemeralReturningKeys(
	ctx context.Context,
	siteID, id string,
	now time.Time,
) (*store.MediaDeletedKeys, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := m.pool.Begin(qctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: begin delete expired ephemeral media tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var (
		keys        store.MediaDeletedKeys
		isEphemeral bool
		expiresAt   *time.Time
	)
	if err := tx.QueryRow(qctx, `
		SELECT storage_key, quarantine_key, filename, status, is_ephemeral, expires_at
		FROM media_assets
		WHERE site_id = $1 AND id = $2
		FOR UPDATE
	`, siteID, id).Scan(&keys.StorageKey, &keys.QuarantineKey, &keys.Filename, &keys.Status, &isEphemeral, &expiresAt); err != nil {
		return nil, mapPGErr(err)
	}
	cutoff := pgMediaTime(now)
	if keys.Status != domain.MediaStatusReady || !isEphemeral || expiresAt == nil || pgMediaTime(*expiresAt).After(cutoff) {
		return nil, fmt.Errorf("%w: media asset is no longer an expired ephemeral asset", store.ErrInvalidMediaState)
	}

	var refExists int
	if err := tx.QueryRow(qctx, `
		SELECT 1 FROM entry_media_refs
		WHERE site_id = $1 AND media_asset_id = $2
		LIMIT 1
	`, siteID, id).Scan(&refExists); err == nil {
		return nil, store.ErrMediaReferenced
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, mapPGErr(err)
	}

	tag, err := tx.Exec(qctx, `
		DELETE FROM media_assets
		WHERE site_id = $1 AND id = $2
		  AND status = $3 AND is_ephemeral = TRUE
		  AND expires_at IS NOT NULL AND expires_at <= $4
	`, siteID, id, domain.MediaStatusReady, cutoff)
	if err != nil {
		return nil, mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return nil, fmt.Errorf("%w: media asset state changed concurrently", store.ErrInvalidMediaState)
	}
	if err := tx.Commit(qctx); err != nil {
		return nil, fmt.Errorf("postgres: commit delete expired ephemeral media tx: %w", err)
	}
	return &keys, nil
}

func (m *mediaStore) DeleteStaleUploadReturningKeys(
	ctx context.Context,
	siteID, id string,
	pendingCutoff, processingCutoff time.Time,
) (*store.MediaDeletedKeys, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := m.pool.Begin(qctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: begin delete stale upload media tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var (
		keys                store.MediaDeletedKeys
		updatedAt           time.Time
		processingStartedAt *time.Time
	)
	if err := tx.QueryRow(qctx, `
		SELECT storage_key, quarantine_key, filename, status, updated_at, processing_started_at
		FROM media_assets
		WHERE site_id = $1 AND id = $2
		FOR UPDATE
	`, siteID, id).Scan(&keys.StorageKey, &keys.QuarantineKey, &keys.Filename, &keys.Status, &updatedAt, &processingStartedAt); err != nil {
		return nil, mapPGErr(err)
	}

	pCut := pgMediaTime(pendingCutoff)
	procCut := pgMediaTime(processingCutoff)
	switch keys.Status {
	case domain.MediaStatusPendingUpload, domain.MediaStatusUploaded, domain.MediaStatusFailed:
		if pgMediaTime(updatedAt).After(pCut) {
			return nil, fmt.Errorf("%w: media upload is no longer stale", store.ErrInvalidMediaState)
		}
	case domain.MediaStatusProcessing:
		if processingStartedAt == nil || pgMediaTime(*processingStartedAt).After(procCut) {
			return nil, store.ErrMediaProcessing
		}
	default:
		return nil, fmt.Errorf("%w: cannot reap media in status %q", store.ErrInvalidMediaState, keys.Status)
	}

	var refExists int
	if err := tx.QueryRow(qctx, `
		SELECT 1 FROM entry_media_refs
		WHERE site_id = $1 AND media_asset_id = $2
		LIMIT 1
	`, siteID, id).Scan(&refExists); err == nil {
		return nil, store.ErrMediaReferenced
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, mapPGErr(err)
	}

	tag, err := tx.Exec(qctx, `
		DELETE FROM media_assets
		WHERE site_id = $1 AND id = $2
		  AND (
		      (status IN ($3, $4, $5) AND updated_at <= $6)
		      OR (status = $7 AND processing_started_at IS NOT NULL AND processing_started_at <= $8)
		  )
	`,
		siteID, id,
		domain.MediaStatusPendingUpload, domain.MediaStatusUploaded, domain.MediaStatusFailed, pCut,
		domain.MediaStatusProcessing, procCut,
	)
	if err != nil {
		return nil, mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return nil, fmt.Errorf("%w: media upload state changed concurrently", store.ErrInvalidMediaState)
	}
	if err := tx.Commit(qctx); err != nil {
		return nil, fmt.Errorf("postgres: commit delete stale upload media tx: %w", err)
	}
	return &keys, nil
}

func (m *mediaStore) DeletePendingIfUnreferenced(ctx context.Context, siteID, id string) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := m.pool.Begin(qctx)
	if err != nil {
		return false, fmt.Errorf("postgres: begin delete pending media tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var status string
	err = tx.QueryRow(qctx, `
		SELECT status FROM media_assets
		WHERE site_id = $1 AND id = $2
		FOR UPDATE
	`, siteID, id).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, mapPGErr(err)
	}
	if status != domain.MediaStatusPendingUpload && status != domain.MediaStatusUploaded && status != domain.MediaStatusFailed {
		return false, nil
	}

	var refExists int
	if err := tx.QueryRow(qctx, `
		SELECT 1 FROM entry_media_refs
		WHERE site_id = $1 AND media_asset_id = $2
		LIMIT 1
	`, siteID, id).Scan(&refExists); err == nil {
		return false, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return false, mapPGErr(err)
	}

	tag, err := tx.Exec(qctx, `
		DELETE FROM media_assets
		WHERE site_id = $1 AND id = $2 AND status = $3
	`, siteID, id, status)
	if err != nil {
		return false, mapPGErr(err)
	}
	if err := tx.Commit(qctx); err != nil {
		return false, fmt.Errorf("postgres: commit delete pending media tx: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

func (m *mediaStore) ListReferencingEntries(ctx context.Context, siteID, mediaAssetID string) ([]domain.EntryMediaRefRow, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := m.pool.Query(qctx, `
		SELECT site_id, entry_id, field_key, media_asset_id, kind, snapshot
		FROM entry_media_refs
		WHERE site_id = $1 AND media_asset_id = $2
		ORDER BY entry_id ASC, field_key ASC, snapshot ASC
	`, siteID, mediaAssetID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.EntryMediaRefRow, 0)
	for rows.Next() {
		var r domain.EntryMediaRefRow
		if err := rows.Scan(&r.SiteID, &r.EntryID, &r.FieldKey, &r.MediaAssetID, &r.Kind, &r.Snapshot); err != nil {
			return nil, mapPGErr(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (m *mediaStore) ListMediaRefsByEntry(ctx context.Context, siteID, entryID string) ([]domain.EntryMediaRefRow, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := m.pool.Query(qctx, `
		SELECT site_id, entry_id, field_key, media_asset_id, kind, snapshot
		FROM entry_media_refs
		WHERE site_id = $1 AND entry_id = $2
		ORDER BY field_key ASC, media_asset_id ASC, snapshot ASC
	`, siteID, entryID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.EntryMediaRefRow, 0)
	for rows.Next() {
		var r domain.EntryMediaRefRow
		if err := rows.Scan(&r.SiteID, &r.EntryID, &r.FieldKey, &r.MediaAssetID, &r.Kind, &r.Snapshot); err != nil {
			return nil, mapPGErr(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (m *mediaStore) ListExpiredEphemeral(ctx context.Context, now time.Time, limit int) ([]domain.MediaAsset, error) {
	if limit <= 0 {
		limit = 100
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := m.pool.Query(qctx, `
		SELECT `+pgMediaSelectCols+`
		FROM media_assets
		WHERE status = $1 AND is_ephemeral = TRUE AND expires_at IS NOT NULL AND expires_at <= $2
		  AND NOT EXISTS (
		      SELECT 1 FROM entry_media_refs r
		      WHERE r.site_id = media_assets.site_id AND r.media_asset_id = media_assets.id
		  )
		ORDER BY expires_at ASC, id ASC
		LIMIT $3
	`, domain.MediaStatusReady, pgMediaTime(now), limit)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.MediaAsset, 0)
	for rows.Next() {
		a, err := pgScanMediaAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (m *mediaStore) ListStalePendingUploads(ctx context.Context, olderThan time.Time, limit int) ([]domain.MediaAsset, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := m.pool.Query(qctx, `
		SELECT `+pgMediaSelectCols+`
		FROM media_assets
		WHERE status IN ($1, $2, $3) AND updated_at <= $4
		ORDER BY updated_at ASC, id ASC
		LIMIT $5
	`, domain.MediaStatusPendingUpload, domain.MediaStatusUploaded, domain.MediaStatusFailed, pgMediaTime(olderThan), limit)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.MediaAsset, 0)
	for rows.Next() {
		a, err := pgScanMediaAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (m *mediaStore) ListStaleUploads(ctx context.Context, pendingOlderThan, processingOlderThan time.Time, limit int) ([]domain.MediaAsset, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := m.pool.Query(qctx, `
		SELECT `+pgMediaSelectCols+`
		FROM media_assets
		WHERE (status IN ($1, $2, $3) AND updated_at <= $4)
		   OR (status = $5 AND processing_started_at IS NOT NULL AND processing_started_at <= $6)
		ORDER BY updated_at ASC, id ASC
		LIMIT $7
	`,
		domain.MediaStatusPendingUpload, domain.MediaStatusUploaded, domain.MediaStatusFailed,
		pgMediaTime(pendingOlderThan),
		domain.MediaStatusProcessing, pgMediaTime(processingOlderThan),
		limit,
	)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.MediaAsset, 0)
	for rows.Next() {
		a, err := pgScanMediaAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func pgScanMediaAsset(row pgx.Row) (*domain.MediaAsset, error) {
	var (
		a                   domain.MediaAsset
		focalPointB         []byte
		createdByB          []byte
		processingStartedAt *time.Time
		expiresAtTime       *time.Time
	)
	if err := row.Scan(
		&a.ID, &a.SiteID, &a.SHA256, &a.Kind, &a.MIMEType, &a.Extension, &a.Filename,
		&a.ByteSize, &a.Width, &a.Height, &a.DurationMs, &focalPointB,
		&a.StorageKey, &a.QuarantineKey, &a.URL, &a.Status, &processingStartedAt, &a.Version,
		&a.DefaultAlt, &a.DefaultCaption, &a.DefaultTitle, &a.Credit,
		&a.IsEphemeral, &expiresAtTime, &createdByB, &a.CreatedAt, &a.UpdatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}

	if len(focalPointB) > 0 && string(focalPointB) != "null" {
		var fp domain.FocalPoint
		if err := json.Unmarshal(focalPointB, &fp); err != nil {
			return nil, fmt.Errorf("postgres: unmarshal focal_point: %w", err)
		}
		a.FocalPoint = &fp
	}
	if len(createdByB) > 0 {
		if err := json.Unmarshal(createdByB, &a.CreatedBy); err != nil {
			return nil, fmt.Errorf("postgres: unmarshal media created_by: %w", err)
		}
	}
	if processingStartedAt != nil {
		u := processingStartedAt.UTC()
		a.ProcessingStartedAt = &u
	}
	if expiresAtTime != nil {
		u := expiresAtTime.UTC()
		a.ExpiresAt = &u
	}
	a.CreatedAt = a.CreatedAt.UTC()
	a.UpdatedAt = a.UpdatedAt.UTC()
	return &a, nil
}
