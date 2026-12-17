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
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

type mediaStore struct {
	dbPools
}

const mediaSelectCols = `
	id, site_id, sha256, kind, mime_type, extension, filename,
	byte_size, width, height, duration_ms, focal_point,
	storage_key, quarantine_key, url, status, processing_started_at, version,
	default_alt, default_caption, default_title, credit,
	is_ephemeral, expires_at, created_by, created_at, updated_at
`

// formatMediaSQLiteTime truncates timestamps to microsecond precision for exact SQLite/Postgres
// pagination and round-trip parity (PostgreSQL TIMESTAMPTZ stores microsecond precision).
func formatMediaSQLiteTime(t time.Time) string {
	return formatSQLiteTime(t.UTC().Truncate(time.Microsecond))
}

func formatMediaSQLiteTimePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return formatMediaSQLiteTime(*t)
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func (m *mediaStore) Create(ctx context.Context, asset *domain.MediaAsset) error {
	if asset == nil {
		return errors.New("sqlite: media asset must not be nil")
	}
	var fpJSON any
	if asset.FocalPoint != nil {
		b, err := json.Marshal(asset.FocalPoint)
		if err != nil {
			return fmt.Errorf("sqlite: marshal focal_point: %w", err)
		}
		fpJSON = string(b)
	}
	createdByJSON, err := json.Marshal(asset.CreatedBy)
	if err != nil {
		return fmt.Errorf("sqlite: marshal created_by: %w", err)
	}
	ephemeral := 0
	if asset.IsEphemeral {
		ephemeral = 1
	}
	version := asset.Version
	if version <= 0 {
		version = 1
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = m.writer(qctx).ExecContext(qctx, `
		INSERT INTO media_assets (
			id, site_id, sha256, kind, mime_type, extension, filename,
			byte_size, width, height, duration_ms, focal_point,
			storage_key, quarantine_key, url, status, processing_started_at, version,
			default_alt, default_caption, default_title, credit,
			is_ephemeral, expires_at, created_by, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		asset.ID, asset.SiteID, asset.SHA256, asset.Kind, asset.MIMEType, asset.Extension, asset.Filename,
		asset.ByteSize, asset.Width, asset.Height, asset.DurationMs, fpJSON,
		asset.StorageKey, asset.QuarantineKey, asset.URL, asset.Status, formatMediaSQLiteTimePtr(asset.ProcessingStartedAt), version,
		asset.DefaultAlt, asset.DefaultCaption, asset.DefaultTitle, asset.Credit,
		ephemeral, formatMediaSQLiteTimePtr(asset.ExpiresAt), string(createdByJSON),
		formatMediaSQLiteTime(asset.CreatedAt), formatMediaSQLiteTime(asset.UpdatedAt),
	)
	if err == nil {
		asset.Version = version
	}
	return mapSQLiteErr(err)
}

func (m *mediaStore) GetByID(ctx context.Context, siteID, id string) (*domain.MediaAsset, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := m.reader(qctx).QueryRowContext(qctx, `
		SELECT `+mediaSelectCols+`
		FROM media_assets
		WHERE site_id = ? AND id = ?
	`, siteID, id)
	return scanMediaAsset(row)
}

func (m *mediaStore) GetByIDs(ctx context.Context, siteID string, ids []string) ([]domain.MediaAsset, error) {
	if len(ids) == 0 {
		return []domain.MediaAsset{}, nil
	}
	// Deduplicate input IDs before chunking by sqliteInChunkSize so SQLite matches PostgreSQL ANY($2)
	// and never returns duplicate rows when an ID appears in multiple chunks.
	uniqueIDs := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		uniqueIDs = append(uniqueIDs, id)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	out := make([]domain.MediaAsset, 0, len(uniqueIDs))
	for start := 0; start < len(uniqueIDs); start += sqliteInChunkSize {
		end := start + sqliteInChunkSize
		if end > len(uniqueIDs) {
			end = len(uniqueIDs)
		}
		chunk := uniqueIDs[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, 0, len(chunk)+1)
		args = append(args, siteID)
		for i, id := range chunk {
			placeholders[i] = "?"
			args = append(args, id)
		}
		if err := func() error {
			rows, err := m.reader(qctx).QueryContext(qctx, `
				SELECT `+mediaSelectCols+`
				FROM media_assets
				WHERE site_id = ? AND id IN (`+strings.Join(placeholders, ",")+`)
			`, args...)
			if err != nil {
				return mapSQLiteErr(err)
			}
			defer rows.Close()

			for rows.Next() {
				a, err := scanMediaAsset(rows)
				if err != nil {
					return err
				}
				out = append(out, *a)
			}
			if err := rows.Err(); err != nil {
				return mapSQLiteErr(err)
			}
			return nil
		}(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (m *mediaStore) GetBySHA256(ctx context.Context, siteID, sha256 string) (*domain.MediaAsset, error) {
	if sha256 == "" {
		return nil, store.ErrNotFound
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := m.reader(qctx).QueryRowContext(qctx, `
		SELECT `+mediaSelectCols+`
		FROM media_assets
		WHERE site_id = ? AND sha256 = ? AND status = 'ready'
		LIMIT 1
	`, siteID, sha256)
	return scanMediaAsset(row)
}

func (m *mediaStore) List(ctx context.Context, query store.MediaListQuery) (store.MediaListResult, error) {
	limit := query.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	trimmedQuery := strings.TrimSpace(query.Query)
	if trimmedQuery != "" && !isASCIIString(trimmedQuery) {
		return m.listNonASCIISearch(qctx, query, limit, strings.ToLower(trimmedQuery))
	}

	conds := []string{"site_id = ?"}
	args := []any{query.SiteID}

	if query.Kind != "" {
		conds = append(conds, "kind = ?")
		args = append(args, query.Kind)
	}
	if query.Status != "" {
		conds = append(conds, "status = ?")
		args = append(args, query.Status)
	}
	if trimmedQuery != "" {
		like := "%" + escapeLike(strings.ToLower(trimmedQuery)) + "%"
		conds = append(conds, `(LOWER(filename) LIKE ? ESCAPE '\' OR LOWER(default_alt) LIKE ? ESCAPE '\' OR LOWER(default_title) LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like)
	}
	if query.Cursor != nil {
		ts, err := parseSQLiteTime(query.Cursor.CreatedAt)
		if err != nil {
			return store.MediaListResult{}, fmt.Errorf("%w: invalid media cursor timestamp: %v", store.ErrInvalidCursor, err)
		}
		tsStr := formatMediaSQLiteTime(ts)
		conds = append(conds, `(created_at < ? OR (created_at = ? AND id < ?))`)
		args = append(args, tsStr, tsStr, query.Cursor.ID)
	}

	args = append(args, limit+1)
	rows, err := m.reader(qctx).QueryContext(qctx, `
		SELECT `+mediaSelectCols+`
		FROM media_assets
		WHERE `+strings.Join(conds, " AND ")+`
		ORDER BY created_at DESC, id DESC
		LIMIT ?
	`, args...)
	if err != nil {
		return store.MediaListResult{}, mapSQLiteErr(err)
	}
	defer rows.Close()

	assets := make([]domain.MediaAsset, 0, limit)
	for rows.Next() {
		a, err := scanMediaAsset(rows)
		if err != nil {
			return store.MediaListResult{}, err
		}
		assets = append(assets, *a)
	}
	if err := rows.Err(); err != nil {
		return store.MediaListResult{}, mapSQLiteErr(err)
	}

	hasMore := false
	nextCursor := ""
	if len(assets) > limit {
		hasMore = true
		assets = assets[:limit]
		last := assets[len(assets)-1]
		nextCursor = store.EncodeMediaCursor(store.MediaCursor{
			CreatedAt: formatMediaSQLiteTime(last.CreatedAt),
			ID:        last.ID,
		})
	}
	return store.MediaListResult{
		Assets:     assets,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}

// listNonASCIISearch performs keyset-batched Unicode case-insensitive search so SQLite
// matches PostgreSQL LOWER() behavior on non-ASCII characters (SQLite built-in LOWER is ASCII-only).
func (m *mediaStore) listNonASCIISearch(ctx context.Context, query store.MediaListQuery, limit int, lowerQuery string) (store.MediaListResult, error) {
	batchSize := limit * 4
	if batchSize < 100 {
		batchSize = 100
	}

	var (
		hasCursor bool
		cursorTS  string
		cursorID  string
	)
	if query.Cursor != nil {
		ts, err := parseSQLiteTime(query.Cursor.CreatedAt)
		if err != nil {
			return store.MediaListResult{}, fmt.Errorf("%w: invalid media cursor timestamp: %v", store.ErrInvalidCursor, err)
		}
		hasCursor = true
		cursorTS = formatMediaSQLiteTime(ts)
		cursorID = query.Cursor.ID
	}

	matches := make([]domain.MediaAsset, 0, limit+1)
	for len(matches) <= limit {
		conds := []string{"site_id = ?"}
		args := []any{query.SiteID}
		if query.Kind != "" {
			conds = append(conds, "kind = ?")
			args = append(args, query.Kind)
		}
		if query.Status != "" {
			conds = append(conds, "status = ?")
			args = append(args, query.Status)
		}
		if hasCursor {
			conds = append(conds, `(created_at < ? OR (created_at = ? AND id < ?))`)
			args = append(args, cursorTS, cursorTS, cursorID)
		}
		args = append(args, batchSize)

		batchCount := 0
		var lastScanned domain.MediaAsset
		if err := func() error {
			rows, err := m.reader(ctx).QueryContext(ctx, `
				SELECT `+mediaSelectCols+`
				FROM media_assets
				WHERE `+strings.Join(conds, " AND ")+`
				ORDER BY created_at DESC, id DESC
				LIMIT ?
			`, args...)
			if err != nil {
				return mapSQLiteErr(err)
			}
			defer rows.Close()

			for rows.Next() {
				a, err := scanMediaAsset(rows)
				if err != nil {
					return err
				}
				batchCount++
				lastScanned = *a
				if strings.Contains(strings.ToLower(a.Filename), lowerQuery) ||
					strings.Contains(strings.ToLower(a.DefaultAlt), lowerQuery) ||
					strings.Contains(strings.ToLower(a.DefaultTitle), lowerQuery) {
					matches = append(matches, *a)
					if len(matches) > limit {
						break
					}
				}
			}
			return mapSQLiteErr(rows.Err())
		}(); err != nil {
			return store.MediaListResult{}, err
		}

		if len(matches) > limit || batchCount < batchSize {
			break
		}
		hasCursor = true
		cursorTS = formatMediaSQLiteTime(lastScanned.CreatedAt)
		cursorID = lastScanned.ID
	}

	hasMore := false
	nextCursor := ""
	if len(matches) > limit {
		hasMore = true
		matches = matches[:limit]
		last := matches[len(matches)-1]
		nextCursor = store.EncodeMediaCursor(store.MediaCursor{
			CreatedAt: formatMediaSQLiteTime(last.CreatedAt),
			ID:        last.ID,
		})
	}
	return store.MediaListResult{
		Assets:     matches,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}

func (m *mediaStore) Update(ctx context.Context, asset *domain.MediaAsset) error {
	if asset == nil {
		return errors.New("sqlite: media asset must not be nil")
	}
	var fpJSON any
	if asset.FocalPoint != nil {
		b, err := json.Marshal(asset.FocalPoint)
		if err != nil {
			return fmt.Errorf("sqlite: marshal focal_point: %w", err)
		}
		fpJSON = string(b)
	}
	ephemeral := 0
	if asset.IsEphemeral {
		ephemeral = 1
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := m.writer(qctx).ExecContext(qctx, `
		UPDATE media_assets
		SET
			sha256 = ?,
			kind = ?,
			mime_type = ?,
			extension = ?,
			filename = ?,
			byte_size = ?,
			width = ?,
			height = ?,
			duration_ms = ?,
			focal_point = ?,
			storage_key = ?,
			quarantine_key = ?,
			url = ?,
			status = ?,
			processing_started_at = ?,
			version = version + 1,
			default_alt = ?,
			default_caption = ?,
			default_title = ?,
			credit = ?,
			is_ephemeral = ?,
			expires_at = ?,
			updated_at = ?
		WHERE site_id = ? AND id = ?
	`,
		asset.SHA256, asset.Kind, asset.MIMEType, asset.Extension, asset.Filename,
		asset.ByteSize, asset.Width, asset.Height, asset.DurationMs, fpJSON,
		asset.StorageKey, asset.QuarantineKey, asset.URL, asset.Status, formatMediaSQLiteTimePtr(asset.ProcessingStartedAt),
		asset.DefaultAlt, asset.DefaultCaption, asset.DefaultTitle, asset.Credit,
		ephemeral, formatMediaSQLiteTimePtr(asset.ExpiresAt), formatMediaSQLiteTime(asset.UpdatedAt),
		asset.SiteID, asset.ID,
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

func (m *mediaStore) UpdateMetadata(
	ctx context.Context,
	siteID, id, defaultAlt, defaultCaption, defaultTitle, credit string,
	focalPoint *domain.FocalPoint,
	updatedAt time.Time,
) (*domain.MediaAsset, error) {
	var fpJSON any
	if focalPoint != nil {
		b, err := json.Marshal(focalPoint)
		if err != nil {
			return nil, fmt.Errorf("sqlite: marshal focal_point: %w", err)
		}
		fpJSON = string(b)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := m.writer(qctx).QueryRowContext(qctx, `
		UPDATE media_assets
		SET default_alt = ?, default_caption = ?, default_title = ?, credit = ?, focal_point = ?, updated_at = ?, version = version + 1
		WHERE site_id = ? AND id = ?
		RETURNING `+mediaSelectCols,
		defaultAlt, defaultCaption, defaultTitle, credit, fpJSON, formatMediaSQLiteTime(updatedAt), siteID, id,
	)
	return scanMediaAsset(row)
}

func (m *mediaStore) UpdateMetadataAtomic(ctx context.Context, siteID, id string, patch store.MediaMetadataPatch) (*domain.MediaAsset, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var updated *domain.MediaAsset
	err := m.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var status string
		if err := tx.QueryRowContext(txCtx, `
			SELECT status FROM media_assets
			WHERE site_id = ? AND id = ?
		`, siteID, id).Scan(&status); err != nil {
			return mapSQLiteErr(err)
		}
		if status != domain.MediaStatusReady {
			return fmt.Errorf("%w: cannot update metadata while media status is %q", store.ErrInvalidMediaState, status)
		}

		setClauses := make([]string, 0, 7)
		args := make([]any, 0, 9)
		if patch.SetDefaultAlt {
			setClauses = append(setClauses, "default_alt = ?")
			args = append(args, patch.DefaultAlt)
		}
		if patch.SetDefaultCaption {
			setClauses = append(setClauses, "default_caption = ?")
			args = append(args, patch.DefaultCaption)
		}
		if patch.SetDefaultTitle {
			setClauses = append(setClauses, "default_title = ?")
			args = append(args, patch.DefaultTitle)
		}
		if patch.SetCredit {
			setClauses = append(setClauses, "credit = ?")
			args = append(args, patch.Credit)
		}
		if patch.SetFocalPoint {
			var fpJSON any
			if patch.FocalPoint != nil {
				b, err := json.Marshal(patch.FocalPoint)
				if err != nil {
					return fmt.Errorf("sqlite: marshal focal_point: %w", err)
				}
				fpJSON = string(b)
			}
			setClauses = append(setClauses, "focal_point = ?")
			args = append(args, fpJSON)
		}
		setClauses = append(setClauses, "updated_at = ?", "version = version + 1")
		args = append(args, formatMediaSQLiteTime(patch.UpdatedAt), siteID, id)

		//nolint:gosec // setClauses and mediaSelectCols contain only hardcoded SQL fragments bound via args
		row := tx.QueryRowContext(txCtx, `
			UPDATE media_assets
			SET `+strings.Join(setClauses, ", ")+`
			WHERE site_id = ? AND id = ? AND status = 'ready'
			RETURNING `+mediaSelectCols,
			args...,
		)
		scanned, err := scanMediaAsset(row)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("%w: media asset status changed concurrently", store.ErrInvalidMediaState)
			}
			return err
		}
		updated = scanned
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

func (m *mediaStore) UpdateIfStatus(ctx context.Context, asset *domain.MediaAsset, expectedStatus domain.MediaStatus) (bool, error) {
	if asset == nil {
		return false, errors.New("sqlite: media asset must not be nil")
	}
	var fpJSON any
	if asset.FocalPoint != nil {
		b, err := json.Marshal(asset.FocalPoint)
		if err != nil {
			return false, fmt.Errorf("sqlite: marshal focal_point: %w", err)
		}
		fpJSON = string(b)
	}
	ephemeral := 0
	if asset.IsEphemeral {
		ephemeral = 1
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := m.writer(qctx).ExecContext(qctx, `
		UPDATE media_assets
		SET
			sha256 = ?,
			kind = ?,
			mime_type = ?,
			extension = ?,
			filename = ?,
			byte_size = ?,
			width = ?,
			height = ?,
			duration_ms = ?,
			focal_point = ?,
			storage_key = ?,
			quarantine_key = ?,
			url = ?,
			status = ?,
			processing_started_at = ?,
			version = version + 1,
			default_alt = ?,
			default_caption = ?,
			default_title = ?,
			credit = ?,
			is_ephemeral = ?,
			expires_at = ?,
			updated_at = ?
		WHERE site_id = ? AND id = ? AND status = ?
	`,
		asset.SHA256, asset.Kind, asset.MIMEType, asset.Extension, asset.Filename,
		asset.ByteSize, asset.Width, asset.Height, asset.DurationMs, fpJSON,
		asset.StorageKey, asset.QuarantineKey, asset.URL, asset.Status, formatMediaSQLiteTimePtr(asset.ProcessingStartedAt),
		asset.DefaultAlt, asset.DefaultCaption, asset.DefaultTitle, asset.Credit,
		ephemeral, formatMediaSQLiteTimePtr(asset.ExpiresAt), formatMediaSQLiteTime(asset.UpdatedAt),
		asset.SiteID, asset.ID, expectedStatus,
	)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

func (m *mediaStore) MarkUploadedIfPending(ctx context.Context, siteID, id string, updatedAt time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := m.writer(qctx).ExecContext(qctx, `
		UPDATE media_assets
		SET status = ?, updated_at = ?, version = version + 1
		WHERE site_id = ? AND id = ? AND status = ?
	`, domain.MediaStatusUploaded, formatMediaSQLiteTime(updatedAt), siteID, id, domain.MediaStatusPendingUpload)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

func (m *mediaStore) ClaimProcessing(ctx context.Context, siteID, id, quarantineKey string, now time.Time) (*domain.MediaAsset, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var claimed *domain.MediaAsset
	err := m.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var status string
		if err := tx.QueryRowContext(txCtx, `
			SELECT status FROM media_assets
			WHERE site_id = ? AND id = ?
		`, siteID, id).Scan(&status); err != nil {
			return mapSQLiteErr(err)
		}
		if !domain.CanTransitionMediaStatus(status, domain.MediaStatusProcessing) {
			return fmt.Errorf("%w: cannot transition media %q from %q to %q", store.ErrInvalidMediaState, id, status, domain.MediaStatusProcessing)
		}

		ts := formatMediaSQLiteTime(now)
		row := tx.QueryRowContext(txCtx, `
			UPDATE media_assets
			SET status = ?, quarantine_key = ?, processing_started_at = ?, updated_at = ?, version = version + 1
			WHERE site_id = ? AND id = ? AND status = ?
			RETURNING `+mediaSelectCols,
			domain.MediaStatusProcessing, quarantineKey, ts, ts, siteID, id, status,
		)
		scanned, err := scanMediaAsset(row)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("%w: media asset state changed concurrently", store.ErrInvalidMediaState)
			}
			return err
		}
		claimed = scanned
		return nil
	})
	if err != nil {
		return nil, err
	}
	return claimed, nil
}

func (m *mediaStore) PromoteToReady(ctx context.Context, siteID, id string, params store.MediaPromoteParams) (*domain.MediaAsset, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := m.writer(qctx).QueryRowContext(qctx, `
		UPDATE media_assets
		SET
			status = ?,
			sha256 = ?,
			kind = ?,
			mime_type = ?,
			extension = ?,
			byte_size = ?,
			width = ?,
			height = ?,
			duration_ms = ?,
			storage_key = ?,
			quarantine_key = '',
			processing_started_at = NULL,
			url = ?,
			updated_at = ?,
			version = version + 1
		WHERE site_id = ? AND id = ? AND status = ?
		RETURNING `+mediaSelectCols,
		domain.MediaStatusReady,
		params.SHA256, params.Kind, params.MIMEType, params.Extension,
		params.ByteSize, params.Width, params.Height, params.DurationMs,
		params.StorageKey, params.URL, formatMediaSQLiteTime(params.UpdatedAt),
		siteID, id, domain.MediaStatusProcessing,
	)
	promoted, err := scanMediaAsset(row)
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

	res, err := m.writer(qctx).ExecContext(qctx, `
		UPDATE media_assets
		SET status = ?, quarantine_key = '', processing_started_at = NULL, updated_at = ?, version = version + 1
		WHERE site_id = ? AND id = ? AND status = ?
	`, domain.MediaStatusFailed, formatMediaSQLiteTime(updatedAt), siteID, id, domain.MediaStatusProcessing)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

func (m *mediaStore) PromoteEphemeralToPermanent(ctx context.Context, siteID, id string, updatedAt time.Time) (*domain.MediaAsset, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := m.writer(qctx).QueryRowContext(qctx, `
		UPDATE media_assets
		SET is_ephemeral = 0, expires_at = NULL, updated_at = ?, version = version + 1
		WHERE site_id = ? AND id = ? AND status = ?
		RETURNING `+mediaSelectCols,
		formatMediaSQLiteTime(updatedAt), siteID, id, domain.MediaStatusReady,
	)
	return scanMediaAsset(row)
}

func (m *mediaStore) TotalSizeBytes(ctx context.Context) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var total int64
	err := m.reader(qctx).QueryRowContext(qctx, `
		SELECT COALESCE(SUM(byte_size), 0)
		FROM media_assets
		WHERE status != ?
	`, domain.MediaStatusFailed).Scan(&total)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return total, nil
}

func (m *mediaStore) Delete(ctx context.Context, siteID, id string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := m.writer(qctx).ExecContext(qctx, `DELETE FROM media_assets WHERE site_id = ? AND id = ?`, siteID, id)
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

func (m *mediaStore) DeleteIfUnreferenced(ctx context.Context, siteID, mediaID string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return m.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		// Check media_assets existence BEFORE entry_media_refs to match PostgreSQL FOR UPDATE error precedence.
		var present int
		if err := tx.QueryRowContext(txCtx, `
			SELECT 1 FROM media_assets
			WHERE site_id = ? AND id = ?
		`, siteID, mediaID).Scan(&present); err != nil {
			return mapSQLiteErr(err)
		}

		var exists int
		if err := tx.QueryRowContext(txCtx, `
			SELECT 1 FROM entry_media_refs
			WHERE site_id = ? AND media_asset_id = ?
			LIMIT 1
		`, siteID, mediaID).Scan(&exists); err == nil {
			return store.ErrMediaReferenced
		} else if !errors.Is(err, sql.ErrNoRows) {
			return mapSQLiteErr(err)
		}

		res, err := tx.ExecContext(txCtx, `DELETE FROM media_assets WHERE site_id = ? AND id = ?`, siteID, mediaID)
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
	})
}

func (m *mediaStore) DeleteAtomicReturningKeys(
	ctx context.Context,
	siteID, id string,
	allowedStatuses []domain.MediaStatus,
	requireUnreferenced bool,
) (*store.MediaDeletedKeys, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var keys store.MediaDeletedKeys
	err := m.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		if err := tx.QueryRowContext(txCtx, `
			SELECT storage_key, quarantine_key, filename, status
			FROM media_assets
			WHERE site_id = ? AND id = ?
		`, siteID, id).Scan(&keys.StorageKey, &keys.QuarantineKey, &keys.Filename, &keys.Status); err != nil {
			return mapSQLiteErr(err)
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
					return store.ErrMediaProcessing
				}
				return fmt.Errorf("%w: cannot delete media in status %q", store.ErrInvalidMediaState, keys.Status)
			}
		} else if keys.Status == domain.MediaStatusProcessing {
			return store.ErrMediaProcessing
		}

		if requireUnreferenced {
			var refExists int
			if err := tx.QueryRowContext(txCtx, `
				SELECT 1 FROM entry_media_refs
				WHERE site_id = ? AND media_asset_id = ?
				LIMIT 1
			`, siteID, id).Scan(&refExists); err == nil {
				return store.ErrMediaReferenced
			} else if !errors.Is(err, sql.ErrNoRows) {
				return mapSQLiteErr(err)
			}
		}

		res, err := tx.ExecContext(txCtx, `
			DELETE FROM media_assets
			WHERE site_id = ? AND id = ? AND status = ?
		`, siteID, id, keys.Status)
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
	})
	if err != nil {
		return nil, err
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

	var keys store.MediaDeletedKeys
	err := m.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var (
			isEphemeral int
			expiresAtNS sql.NullString
		)
		if err := tx.QueryRowContext(txCtx, `
			SELECT storage_key, quarantine_key, filename, status, is_ephemeral, expires_at
			FROM media_assets
			WHERE site_id = ? AND id = ?
		`, siteID, id).Scan(&keys.StorageKey, &keys.QuarantineKey, &keys.Filename, &keys.Status, &isEphemeral, &expiresAtNS); err != nil {
			return mapSQLiteErr(err)
		}
		expiresAt, err := parseSQLiteNullTime(expiresAtNS)
		if err != nil {
			return fmt.Errorf("sqlite: parse media expires_at: %w", err)
		}
		cutoff := now.UTC().Truncate(time.Microsecond)
		if keys.Status != domain.MediaStatusReady || isEphemeral == 0 || expiresAt == nil || expiresAt.UTC().Truncate(time.Microsecond).After(cutoff) {
			return fmt.Errorf("%w: media asset is no longer an expired ephemeral asset", store.ErrInvalidMediaState)
		}

		var refExists int
		if err := tx.QueryRowContext(txCtx, `
			SELECT 1 FROM entry_media_refs
			WHERE site_id = ? AND media_asset_id = ?
			LIMIT 1
		`, siteID, id).Scan(&refExists); err == nil {
			return store.ErrMediaReferenced
		} else if !errors.Is(err, sql.ErrNoRows) {
			return mapSQLiteErr(err)
		}

		res, err := tx.ExecContext(txCtx, `
			DELETE FROM media_assets
			WHERE site_id = ? AND id = ?
			  AND status = ? AND is_ephemeral = 1
			  AND expires_at IS NOT NULL AND expires_at <= ?
		`, siteID, id, domain.MediaStatusReady, formatMediaSQLiteTime(cutoff))
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return fmt.Errorf("%w: media asset state changed concurrently", store.ErrInvalidMediaState)
		}
		return nil
	})
	if err != nil {
		return nil, err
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

	var keys store.MediaDeletedKeys
	err := m.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var (
			updatedAtStr          string
			processingStartedAtNS sql.NullString
		)
		if err := tx.QueryRowContext(txCtx, `
			SELECT storage_key, quarantine_key, filename, status, updated_at, processing_started_at
			FROM media_assets
			WHERE site_id = ? AND id = ?
		`, siteID, id).Scan(&keys.StorageKey, &keys.QuarantineKey, &keys.Filename, &keys.Status, &updatedAtStr, &processingStartedAtNS); err != nil {
			return mapSQLiteErr(err)
		}
		updatedAt, err := parseSQLiteTime(updatedAtStr)
		if err != nil {
			return fmt.Errorf("sqlite: parse media updated_at: %w", err)
		}
		processingStartedAt, err := parseSQLiteNullTime(processingStartedAtNS)
		if err != nil {
			return fmt.Errorf("sqlite: parse media processing_started_at: %w", err)
		}

		pCut := pendingCutoff.UTC().Truncate(time.Microsecond)
		procCut := processingCutoff.UTC().Truncate(time.Microsecond)
		switch keys.Status {
		case domain.MediaStatusPendingUpload, domain.MediaStatusUploaded, domain.MediaStatusFailed:
			if updatedAt.UTC().Truncate(time.Microsecond).After(pCut) {
				return fmt.Errorf("%w: media upload is no longer stale", store.ErrInvalidMediaState)
			}
		case domain.MediaStatusProcessing:
			if processingStartedAt == nil || processingStartedAt.UTC().Truncate(time.Microsecond).After(procCut) {
				return store.ErrMediaProcessing
			}
		default:
			return fmt.Errorf("%w: cannot reap media in status %q", store.ErrInvalidMediaState, keys.Status)
		}

		var refExists int
		if err := tx.QueryRowContext(txCtx, `
			SELECT 1 FROM entry_media_refs
			WHERE site_id = ? AND media_asset_id = ?
			LIMIT 1
		`, siteID, id).Scan(&refExists); err == nil {
			return store.ErrMediaReferenced
		} else if !errors.Is(err, sql.ErrNoRows) {
			return mapSQLiteErr(err)
		}

		res, err := tx.ExecContext(txCtx, `
			DELETE FROM media_assets
			WHERE site_id = ? AND id = ?
			  AND (
			      (status IN (?, ?, ?) AND updated_at <= ?)
			      OR (status = ? AND processing_started_at IS NOT NULL AND processing_started_at <= ?)
			  )
		`,
			siteID, id,
			domain.MediaStatusPendingUpload, domain.MediaStatusUploaded, domain.MediaStatusFailed, formatMediaSQLiteTime(pCut),
			domain.MediaStatusProcessing, formatMediaSQLiteTime(procCut),
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return fmt.Errorf("%w: media upload state changed concurrently", store.ErrInvalidMediaState)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &keys, nil
}

func (m *mediaStore) DeletePendingIfUnreferenced(ctx context.Context, siteID, id string) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var deleted bool
	err := m.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var status string
		err := tx.QueryRowContext(txCtx, `
			SELECT status FROM media_assets
			WHERE site_id = ? AND id = ?
		`, siteID, id).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return mapSQLiteErr(err)
		}
		if status != domain.MediaStatusPendingUpload && status != domain.MediaStatusUploaded && status != domain.MediaStatusFailed {
			return nil
		}

		var exists int
		if err := tx.QueryRowContext(txCtx, `
			SELECT 1 FROM entry_media_refs
			WHERE site_id = ? AND media_asset_id = ?
			LIMIT 1
		`, siteID, id).Scan(&exists); err == nil {
			return nil
		} else if !errors.Is(err, sql.ErrNoRows) {
			return mapSQLiteErr(err)
		}

		res, err := tx.ExecContext(txCtx, `
			DELETE FROM media_assets
			WHERE site_id = ? AND id = ? AND status = ?
		`, siteID, id, status)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		deleted = affected == 1
		return nil
	})
	if err != nil {
		return false, err
	}
	return deleted, nil
}

func (m *mediaStore) ListReferencingEntries(ctx context.Context, siteID, mediaAssetID string) ([]domain.EntryMediaRefRow, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := m.reader(qctx).QueryContext(qctx, `
		SELECT r.site_id, r.entry_id, r.field_key, r.media_asset_id, r.kind, r.snapshot
		FROM entry_media_refs r
		WHERE r.site_id = ? AND r.media_asset_id = ?
		ORDER BY r.entry_id ASC, r.field_key ASC, r.snapshot ASC
	`, siteID, mediaAssetID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.EntryMediaRefRow, 0)
	for rows.Next() {
		var r domain.EntryMediaRefRow
		if err := rows.Scan(&r.SiteID, &r.EntryID, &r.FieldKey, &r.MediaAssetID, &r.Kind, &r.Snapshot); err != nil {
			return nil, mapSQLiteErr(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (m *mediaStore) ListMediaRefsByEntry(ctx context.Context, siteID, entryID string) ([]domain.EntryMediaRefRow, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := m.reader(qctx).QueryContext(qctx, `
		SELECT site_id, entry_id, field_key, media_asset_id, kind, snapshot
		FROM entry_media_refs
		WHERE site_id = ? AND entry_id = ?
		ORDER BY field_key ASC, media_asset_id ASC, snapshot ASC
	`, siteID, entryID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.EntryMediaRefRow, 0)
	for rows.Next() {
		var r domain.EntryMediaRefRow
		if err := rows.Scan(&r.SiteID, &r.EntryID, &r.FieldKey, &r.MediaAssetID, &r.Kind, &r.Snapshot); err != nil {
			return nil, mapSQLiteErr(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (m *mediaStore) ListExpiredEphemeral(ctx context.Context, now time.Time, limit int) ([]domain.MediaAsset, error) {
	if limit <= 0 {
		limit = 100
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := m.reader(qctx).QueryContext(qctx, `
		SELECT `+mediaSelectCols+`
		FROM media_assets
		WHERE status = ? AND is_ephemeral = 1 AND expires_at IS NOT NULL AND expires_at <= ?
		  AND NOT EXISTS (
		      SELECT 1 FROM entry_media_refs r
		      WHERE r.site_id = media_assets.site_id AND r.media_asset_id = media_assets.id
		  )
		ORDER BY expires_at ASC, id ASC
		LIMIT ?
	`, domain.MediaStatusReady, formatMediaSQLiteTime(now), limit)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.MediaAsset, 0)
	for rows.Next() {
		a, err := scanMediaAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (m *mediaStore) ListStalePendingUploads(ctx context.Context, olderThan time.Time, limit int) ([]domain.MediaAsset, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := m.reader(qctx).QueryContext(qctx, `
		SELECT `+mediaSelectCols+`
		FROM media_assets
		WHERE status IN (?, ?, ?) AND updated_at <= ?
		ORDER BY updated_at ASC, id ASC
		LIMIT ?
	`, domain.MediaStatusPendingUpload, domain.MediaStatusUploaded, domain.MediaStatusFailed, formatMediaSQLiteTime(olderThan), limit)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.MediaAsset, 0)
	for rows.Next() {
		a, err := scanMediaAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (m *mediaStore) ListStaleUploads(ctx context.Context, pendingOlderThan, processingOlderThan time.Time, limit int) ([]domain.MediaAsset, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := m.reader(qctx).QueryContext(qctx, `
		SELECT `+mediaSelectCols+`
		FROM media_assets
		WHERE (status IN (?, ?, ?) AND updated_at <= ?)
		   OR (status = ? AND processing_started_at IS NOT NULL AND processing_started_at <= ?)
		ORDER BY updated_at ASC, id ASC
		LIMIT ?
	`,
		domain.MediaStatusPendingUpload, domain.MediaStatusUploaded, domain.MediaStatusFailed,
		formatMediaSQLiteTime(pendingOlderThan),
		domain.MediaStatusProcessing, formatMediaSQLiteTime(processingOlderThan),
		limit,
	)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.MediaAsset, 0)
	for rows.Next() {
		a, err := scanMediaAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func scanMediaAsset(scanner rowScanner) (*domain.MediaAsset, error) {
	var (
		a                     domain.MediaAsset
		focalPointNS          sql.NullString
		processingStartedAtNS sql.NullString
		ephemeral             int
		expiresAtNS           sql.NullString
		createdByJSON         string
		createdAtStr          string
		updatedAtStr          string
	)
	if err := scanner.Scan(
		&a.ID, &a.SiteID, &a.SHA256, &a.Kind, &a.MIMEType, &a.Extension, &a.Filename,
		&a.ByteSize, &a.Width, &a.Height, &a.DurationMs, &focalPointNS,
		&a.StorageKey, &a.QuarantineKey, &a.URL, &a.Status, &processingStartedAtNS, &a.Version,
		&a.DefaultAlt, &a.DefaultCaption, &a.DefaultTitle, &a.Credit,
		&ephemeral, &expiresAtNS, &createdByJSON, &createdAtStr, &updatedAtStr,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}

	if focalPointNS.Valid && focalPointNS.String != "" && focalPointNS.String != "null" {
		var fp domain.FocalPoint
		if err := json.Unmarshal([]byte(focalPointNS.String), &fp); err != nil {
			return nil, fmt.Errorf("sqlite: unmarshal focal_point: %w", err)
		}
		a.FocalPoint = &fp
	}
	a.IsEphemeral = ephemeral != 0

	var err error
	a.ProcessingStartedAt, err = parseSQLiteNullTime(processingStartedAtNS)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse media processing_started_at: %w", err)
	}
	a.ExpiresAt, err = parseSQLiteNullTime(expiresAtNS)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse media expires_at: %w", err)
	}
	if createdByJSON != "" {
		if err := json.Unmarshal([]byte(createdByJSON), &a.CreatedBy); err != nil {
			return nil, fmt.Errorf("sqlite: unmarshal media created_by: %w", err)
		}
	}
	a.CreatedAt, err = parseSQLiteTime(createdAtStr)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse media created_at: %w", err)
	}
	a.UpdatedAt, err = parseSQLiteTime(updatedAtStr)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse media updated_at: %w", err)
	}
	return &a, nil
}

func insertMediaRefsTx(ctx context.Context, tx *sql.Tx, rows []domain.EntryMediaRefRow) error {
	if len(rows) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO entry_media_refs (site_id, entry_id, field_key, media_asset_id, kind, snapshot)
		VALUES (?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return mapSQLiteErr(err)
	}
	defer stmt.Close()

	for _, r := range rows {
		if _, err := stmt.ExecContext(ctx, r.SiteID, r.EntryID, r.FieldKey, r.MediaAssetID, r.Kind, normalizeSnapshot(r.Snapshot)); err != nil {
			return mapSQLiteErr(err)
		}
	}
	return nil
}
