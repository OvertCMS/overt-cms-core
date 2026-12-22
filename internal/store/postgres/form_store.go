package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

type formStore struct {
	pool *pgxpool.Pool
}

const pgFormSelectCols = `
	id, site_id, slug, name, description, status, fields_json, settings_json,
	captcha_secret_encrypted, version, created_by, created_at, updated_at
`

const pgFormSubmissionSelectCols = `
	id, site_id, form_id, status, starred, data_json, meta_json,
	ip_hash, raw_ip, dedupe_hash, payload_hash, idempotency_key, notes, created_at, updated_at
`

func marshalPGFormJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func decodePGFormDataSafe(raw []byte) map[string]any {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return map[string]any{"_corrupt": true}
	}
	return m
}

func escapePGLikePattern(s string) string {
	clean := strings.ReplaceAll(s, "\x00", "")
	clean = strings.ToLower(clean)
	clean = strings.ReplaceAll(clean, `\`, `\\`)
	clean = strings.ReplaceAll(clean, `%`, `\%`)
	clean = strings.ReplaceAll(clean, `_`, `\_`)
	return "%" + clean + "%"
}

func (f *formStore) CreateForm(ctx context.Context, form *domain.Form) error {
	if form == nil {
		return errors.New("postgres: form must not be nil")
	}
	form.Normalize()
	fieldsJSON, err := marshalPGFormJSONNoEscape(form.Fields)
	if err != nil {
		return fmt.Errorf("postgres: marshal form fields: %w", err)
	}
	settingsJSON, err := marshalPGFormJSONNoEscape(form.Settings)
	if err != nil {
		return fmt.Errorf("postgres: marshal form settings: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = f.pool.Exec(qctx, `
		INSERT INTO forms (
			id, site_id, slug, name, description, status, fields_json, settings_json,
			captcha_secret_encrypted, version, created_by, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb, $9, $10, $11, $12, $13)
	`,
		form.ID, form.SiteID, form.Slug, form.Name, form.Description, form.Status,
		fieldsJSON, settingsJSON, form.CaptchaSecretEncrypted,
		form.Version, form.CreatedBy, truncMicros(form.CreatedAt), truncMicros(form.UpdatedAt),
	)
	return mapPGErr(err)
}

// GetFormByID loads one form cleanly without running an expensive submission count scan.
func (f *formStore) GetFormByID(ctx context.Context, siteID, id string) (*domain.Form, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := f.pool.QueryRow(qctx, `
		SELECT `+pgFormSelectCols+`
		FROM forms
		WHERE site_id = $1 AND id = $2
	`, siteID, id)
	return scanPGForm(row)
}

// GetFormBySlug loads one form cleanly without running an expensive submission count scan.
func (f *formStore) GetFormBySlug(ctx context.Context, siteID, slug string) (*domain.Form, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := f.pool.QueryRow(qctx, `
		SELECT `+pgFormSelectCols+`
		FROM forms
		WHERE site_id = $1 AND slug = $2
	`, siteID, slug)
	return scanPGForm(row)
}

func (f *formStore) ListAllForms(ctx context.Context) ([]domain.Form, error) {
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	rows, err := f.pool.Query(qctx, `
		SELECT `+pgFormSelectCols+`
		FROM forms
		ORDER BY created_at DESC, id DESC
	`)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	forms := make([]domain.Form, 0)
	for rows.Next() {
		fm, err := scanPGForm(rows)
		if err != nil {
			return nil, err
		}
		forms = append(forms, *fm)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return forms, nil
}

func (f *formStore) RotateCaptchaSecretEncrypted(ctx context.Context, id, expectedOldEnc, newEnc string, now time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := f.pool.Exec(qctx, `
		UPDATE forms
		SET captcha_secret_encrypted = $1, updated_at = $2
		WHERE id = $3 AND captcha_secret_encrypted = $4
	`, newEnc, truncMicros(now), id, expectedOldEnc)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (f *formStore) ListFormsBySite(ctx context.Context, siteID string) ([]domain.Form, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := f.pool.Query(qctx, `
		SELECT `+pgFormSelectCols+`
		FROM forms
		WHERE site_id = $1
		ORDER BY created_at DESC, id DESC
	`, siteID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	forms := make([]domain.Form, 0)
	for rows.Next() {
		fm, err := scanPGForm(rows)
		if err != nil {
			return nil, err
		}
		forms = append(forms, *fm)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	if len(forms) == 0 {
		return forms, nil
	}

	statRows, err := f.pool.Query(qctx, `
		SELECT
			form_id,
			COUNT(*) AS total,
			COALESCE(SUM(CASE WHEN status = 'new' THEN 1 ELSE 0 END), 0) AS new_cnt,
			COALESCE(SUM(CASE WHEN status = 'read' THEN 1 ELSE 0 END), 0) AS read_cnt,
			COALESCE(SUM(CASE WHEN status = 'spam' THEN 1 ELSE 0 END), 0) AS spam_cnt,
			COALESCE(SUM(CASE WHEN status = 'archived' THEN 1 ELSE 0 END), 0) AS arch_cnt,
			COALESCE(SUM(CASE WHEN starred THEN 1 ELSE 0 END), 0) AS star_cnt,
			MAX(created_at) AS last_at
		FROM form_submissions
		WHERE site_id = $1
		GROUP BY form_id
	`, siteID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer statRows.Close()

	type statRec struct {
		counts domain.FormSubmissionCounts
		lastAt *time.Time
	}
	byForm := make(map[string]statRec, len(forms))
	for statRows.Next() {
		var formID string
		var counts domain.FormSubmissionCounts
		var lastAt *time.Time
		if err := statRows.Scan(&formID, &counts.Total, &counts.New, &counts.Read, &counts.Spam, &counts.Archived, &counts.Starred, &lastAt); err != nil {
			return nil, mapPGErr(err)
		}
		if lastAt != nil {
			u := lastAt.UTC()
			lastAt = &u
		}
		byForm[formID] = statRec{counts: counts, lastAt: lastAt}
	}
	if err := statRows.Err(); err != nil {
		return nil, mapPGErr(err)
	}

	for i := range forms {
		if st, ok := byForm[forms[i].ID]; ok {
			c := st.counts
			forms[i].SubmissionCounts = &c
			forms[i].LastSubmissionAt = st.lastAt
		} else {
			c := domain.FormSubmissionCounts{}
			forms[i].SubmissionCounts = &c
		}
	}
	return forms, nil
}

func (f *formStore) UpdateFormWithVersion(ctx context.Context, form *domain.Form, expectedVersion int64) error {
	if form == nil {
		return errors.New("postgres: form must not be nil")
	}
	form.Normalize()
	fieldsJSON, err := marshalPGFormJSONNoEscape(form.Fields)
	if err != nil {
		return fmt.Errorf("postgres: marshal form fields: %w", err)
	}
	settingsJSON, err := marshalPGFormJSONNoEscape(form.Settings)
	if err != nil {
		return fmt.Errorf("postgres: marshal form settings: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := f.pool.Exec(qctx, `
		UPDATE forms
		SET slug = $1, name = $2, description = $3, status = $4, fields_json = $5::jsonb, settings_json = $6::jsonb,
			captcha_secret_encrypted = $7, version = $8, updated_at = $9
		WHERE site_id = $10 AND id = $11 AND version = $12
	`,
		form.Slug, form.Name, form.Description, form.Status,
		fieldsJSON, settingsJSON, form.CaptchaSecretEncrypted,
		form.Version, truncMicros(form.UpdatedAt),
		form.SiteID, form.ID, expectedVersion,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		var exists int
		checkErr := f.pool.QueryRow(qctx, `SELECT 1 FROM forms WHERE site_id = $1 AND id = $2`, form.SiteID, form.ID).Scan(&exists)
		if errors.Is(checkErr, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		return store.ErrVersionConflict
	}
	return nil
}

func (f *formStore) DeleteForm(ctx context.Context, siteID, id string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := f.pool.Exec(qctx, `DELETE FROM forms WHERE site_id = $1 AND id = $2`, siteID, id)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (f *formStore) CreateSubmission(ctx context.Context, sub *domain.FormSubmission, outbox *domain.OutboxEvent, maxSubmissions int64) error {
	if sub == nil {
		return errors.New("postgres: form submission must not be nil")
	}
	sub.Normalize()
	dataJSON, err := marshalPGFormJSONNoEscape(sub.Data)
	if err != nil {
		return fmt.Errorf("postgres: marshal form submission data: %w", err)
	}
	metaJSON, err := marshalPGFormJSONNoEscape(sub.Meta)
	if err != nil {
		return fmt.Errorf("postgres: marshal form submission meta: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := f.pool.Begin(qctx)
	if err != nil {
		return mapPGErr(err)
	}
	defer rollbackTx(qctx, tx)

	// Serialize concurrent inserts against the form row when maxSubmissions is enabled.
	if maxSubmissions > 0 && sub.Status != domain.FormSubmissionStatusSpam {
		var lockedID string
		if err := tx.QueryRow(qctx, `SELECT id FROM forms WHERE id = $1 FOR UPDATE`, sub.FormID).Scan(&lockedID); err != nil {
			return mapPGErr(err)
		}
		var count int64
		if err := tx.QueryRow(qctx, `
			SELECT COUNT(*)
			FROM form_submissions
			WHERE form_id = $1 AND status <> 'spam'
		`, sub.FormID).Scan(&count); err != nil {
			return mapPGErr(err)
		}
		if count >= maxSubmissions {
			return store.ErrSubmissionLimitReached
		}
	}

	_, err = tx.Exec(qctx, `
		INSERT INTO form_submissions (
			id, site_id, form_id, status, starred, data_json, meta_json,
			ip_hash, raw_ip, dedupe_hash, payload_hash, idempotency_key, notes, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, $10, $11, $12, $13, $14, $15)
	`,
		sub.ID, sub.SiteID, sub.FormID, sub.Status, sub.Starred,
		dataJSON, metaJSON, sub.IPHash, sub.RawIP,
		sub.DedupeHash, sub.PayloadHash, sub.IdempotencyKey, sub.Notes,
		truncMicros(sub.CreatedAt), truncMicros(sub.UpdatedAt),
	)
	if err != nil {
		return mapPGErr(err)
	}
	if outbox != nil {
		keysJSON, err := json.Marshal(outbox.SurrogateKeys)
		if err != nil {
			return fmt.Errorf("postgres: marshal outbox surrogate keys: %w", err)
		}
		payload := outbox.Payload
		if len(strings.TrimSpace(string(payload))) == 0 {
			payload = []byte("{}")
		}
		status := outbox.Status
		if status == "" {
			status = domain.OutboxStatusPending
		}
		_, err = tx.Exec(qctx, `
			INSERT INTO outbox_events (
				id, site_id, event_type, resource_type, resource_id, payload, surrogate_keys,
				status, attempts, next_attempt_at, last_error, created_at, processed_at,
				lease_holder, lease_token, lease_expires_at
			) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, $10, $11, $12, $13, '', '', NULL)
		`,
			outbox.ID, outbox.SiteID, outbox.EventType, outbox.ResourceType, outbox.ResourceID, payload, keysJSON,
			status, outbox.Attempts, truncMicros(outbox.NextAttemptAt), outbox.LastError,
			truncMicros(outbox.CreatedAt), truncMicrosPtr(outbox.ProcessedAt),
		)
		if err != nil {
			return mapPGErr(err)
		}
	}
	return mapPGErr(tx.Commit(qctx))
}

func (f *formStore) FindRecentDuplicateSubmission(ctx context.Context, formID, dedupeHash string, since time.Time) (*domain.FormSubmission, error) {
	if strings.TrimSpace(dedupeHash) == "" {
		return nil, store.ErrNotFound
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := f.pool.QueryRow(qctx, `
		SELECT `+pgFormSubmissionSelectCols+`
		FROM form_submissions
		WHERE form_id = $1 AND dedupe_hash = $2 AND status <> 'spam' AND created_at >= $3
		ORDER BY created_at DESC, id DESC
		LIMIT 1
	`, formID, dedupeHash, truncMicros(since))
	return scanPGFormSubmission(row)
}

func (f *formStore) FindSubmissionByIdempotencyKey(ctx context.Context, formID, idempotencyKey string) (*domain.FormSubmission, error) {
	if strings.TrimSpace(idempotencyKey) == "" {
		return nil, store.ErrNotFound
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := f.pool.QueryRow(qctx, `
		SELECT `+pgFormSubmissionSelectCols+`
		FROM form_submissions
		WHERE form_id = $1 AND idempotency_key = $2
		LIMIT 1
	`, formID, idempotencyKey)
	return scanPGFormSubmission(row)
}

func (f *formStore) CountNonSpamSubmissions(ctx context.Context, formID string) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var count int64
	err := f.pool.QueryRow(qctx, `
		SELECT COUNT(*)
		FROM form_submissions
		WHERE form_id = $1 AND status <> 'spam'
	`, formID).Scan(&count)
	return count, mapPGErr(err)
}

func (f *formStore) GetSubmissionByID(ctx context.Context, siteID, formID, id string) (*domain.FormSubmission, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := f.pool.QueryRow(qctx, `
		SELECT `+pgFormSubmissionSelectCols+`
		FROM form_submissions
		WHERE site_id = $1 AND form_id = $2 AND id = $3
	`, siteID, formID, id)
	return scanPGFormSubmission(row)
}

func buildPGSubmissionWhere(query store.FormSubmissionListQuery) ([]string, []any, error) {
	var where []string
	var args []any
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}

	where = append(where, "site_id = "+addArg(query.SiteID), "form_id = "+addArg(query.FormID))
	if st := strings.TrimSpace(query.Status); st != "" {
		where = append(where, "status = "+addArg(st))
	}
	if query.Starred != nil {
		where = append(where, "starred = "+addArg(*query.Starred))
	}
	if q := strings.TrimSpace(strings.ReplaceAll(query.Query, "\x00", "")); q != "" {
		p := addArg(escapePGLikePattern(q))
		where = append(where, fmt.Sprintf("(LOWER(data_json::text) LIKE %s ESCAPE '\\' OR LOWER(notes) LIKE %s ESCAPE '\\')", p, p))
	}
	if query.From != nil {
		where = append(where, "created_at >= "+addArg(truncMicros(*query.From)))
	}
	if query.To != nil {
		where = append(where, "created_at <= "+addArg(truncMicros(*query.To)))
	}
	if query.Cursor != nil {
		ts, err := time.Parse(time.RFC3339Nano, query.Cursor.CreatedAt)
		if err != nil {
			return nil, nil, store.ErrInvalidCursor
		}
		pTS := addArg(truncMicros(ts))
		pID := addArg(query.Cursor.ID)
		where = append(where, fmt.Sprintf("(created_at < %s OR (created_at = %s AND id < %s))", pTS, pTS, pID))
	}
	return where, args, nil
}

func (f *formStore) ListSubmissions(ctx context.Context, query store.FormSubmissionListQuery) (store.FormSubmissionListResult, error) {
	limit := query.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	where, args, err := buildPGSubmissionWhere(query)
	if err != nil {
		return store.FormSubmissionListResult{}, err
	}
	args = append(args, limit+1)
	limitArg := fmt.Sprintf("$%d", len(args))

	sqlQuery := `
		SELECT ` + pgFormSubmissionSelectCols + `
		FROM form_submissions
		WHERE ` + strings.Join(where, " AND ") + `
		ORDER BY created_at DESC, id DESC
		LIMIT ` + limitArg

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := f.pool.Query(qctx, sqlQuery, args...)
	if err != nil {
		return store.FormSubmissionListResult{}, mapPGErr(err)
	}
	defer rows.Close()

	subs := make([]domain.FormSubmission, 0, limit)
	for rows.Next() {
		sub, err := scanPGFormSubmission(rows)
		if err != nil {
			return store.FormSubmissionListResult{}, err
		}
		subs = append(subs, *sub)
	}
	if err := rows.Err(); err != nil {
		return store.FormSubmissionListResult{}, mapPGErr(err)
	}

	hasMore := false
	nextCursor := ""
	if len(subs) > limit {
		hasMore = true
		subs = subs[:limit]
		last := subs[len(subs)-1]
		nextCursor = store.EncodeFormSubmissionCursor(last.CreatedAt, last.ID)
	}
	return store.FormSubmissionListResult{
		Submissions: subs,
		NextCursor:  nextCursor,
		HasMore:     hasMore,
	}, nil
}

func (f *formStore) UpdateSubmission(ctx context.Context, sub *domain.FormSubmission) error {
	if sub == nil {
		return errors.New("postgres: form submission must not be nil")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := f.pool.Exec(qctx, `
		UPDATE form_submissions
		SET status = $1, starred = $2, notes = $3, updated_at = $4
		WHERE site_id = $5 AND form_id = $6 AND id = $7
	`, sub.Status, sub.Starred, sub.Notes, truncMicros(sub.UpdatedAt), sub.SiteID, sub.FormID, sub.ID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (f *formStore) DeleteSubmission(ctx context.Context, siteID, formID, id string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := f.pool.Exec(qctx, `
		DELETE FROM form_submissions
		WHERE site_id = $1 AND form_id = $2 AND id = $3
	`, siteID, formID, id)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (f *formStore) BulkUpdateSubmissions(ctx context.Context, siteID, formID string, ids []string, op store.FormBulkOp, now time.Time) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var (
		sqlQuery string
		args     []any
	)
	nowT := truncMicros(now)
	switch op {
	case store.FormBulkOpMarkNew:
		sqlQuery = `UPDATE form_submissions SET status = 'new', updated_at = $1 WHERE site_id = $2 AND form_id = $3 AND id = ANY($4)`
		args = []any{nowT, siteID, formID, ids}
	case store.FormBulkOpMarkRead:
		sqlQuery = `UPDATE form_submissions SET status = 'read', updated_at = $1 WHERE site_id = $2 AND form_id = $3 AND id = ANY($4)`
		args = []any{nowT, siteID, formID, ids}
	case store.FormBulkOpMarkSpam:
		sqlQuery = `UPDATE form_submissions SET status = 'spam', updated_at = $1 WHERE site_id = $2 AND form_id = $3 AND id = ANY($4)`
		args = []any{nowT, siteID, formID, ids}
	case store.FormBulkOpArchive:
		sqlQuery = `UPDATE form_submissions SET status = 'archived', updated_at = $1 WHERE site_id = $2 AND form_id = $3 AND id = ANY($4)`
		args = []any{nowT, siteID, formID, ids}
	case store.FormBulkOpStar:
		sqlQuery = `UPDATE form_submissions SET starred = TRUE, updated_at = $1 WHERE site_id = $2 AND form_id = $3 AND id = ANY($4)`
		args = []any{nowT, siteID, formID, ids}
	case store.FormBulkOpUnstar:
		sqlQuery = `UPDATE form_submissions SET starred = FALSE, updated_at = $1 WHERE site_id = $2 AND form_id = $3 AND id = ANY($4)`
		args = []any{nowT, siteID, formID, ids}
	case store.FormBulkOpDelete:
		sqlQuery = `DELETE FROM form_submissions WHERE site_id = $1 AND form_id = $2 AND id = ANY($3)`
		args = []any{siteID, formID, ids}
	default:
		return 0, fmt.Errorf("postgres: unsupported form bulk op %q", op)
	}

	tag, err := f.pool.Exec(qctx, sqlQuery, args...)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return tag.RowsAffected(), nil
}

func (f *formStore) GetFormStats(ctx context.Context, siteID, formID string) (domain.FormSubmissionCounts, *time.Time, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var counts domain.FormSubmissionCounts
	var lastAt *time.Time
	err := f.pool.QueryRow(qctx, `
		SELECT
			COUNT(*) AS total,
			COALESCE(SUM(CASE WHEN status = 'new' THEN 1 ELSE 0 END), 0) AS new_cnt,
			COALESCE(SUM(CASE WHEN status = 'read' THEN 1 ELSE 0 END), 0) AS read_cnt,
			COALESCE(SUM(CASE WHEN status = 'spam' THEN 1 ELSE 0 END), 0) AS spam_cnt,
			COALESCE(SUM(CASE WHEN status = 'archived' THEN 1 ELSE 0 END), 0) AS arch_cnt,
			COALESCE(SUM(CASE WHEN starred THEN 1 ELSE 0 END), 0) AS star_cnt,
			MAX(created_at) AS last_at
		FROM form_submissions
		WHERE site_id = $1 AND form_id = $2
	`, siteID, formID).Scan(&counts.Total, &counts.New, &counts.Read, &counts.Spam, &counts.Archived, &counts.Starred, &lastAt)
	if err != nil {
		return domain.FormSubmissionCounts{}, nil, mapPGErr(err)
	}
	if lastAt != nil {
		u := lastAt.UTC()
		lastAt = &u
	}
	return counts, lastAt, nil
}

func (f *formStore) ListDiscoveredKeys(ctx context.Context, siteID, formID string, sampleLimit int) ([]string, error) {
	if sampleLimit <= 0 || sampleLimit > 1000 {
		sampleLimit = 250
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := f.pool.Query(qctx, `
		SELECT data_json
		FROM form_submissions
		WHERE site_id = $1 AND form_id = $2
		ORDER BY created_at DESC, id DESC
		LIMIT $3
	`, siteID, formID, sampleLimit)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	keySet := make(map[string]struct{})
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, mapPGErr(err)
		}
		for k := range decodePGFormDataSafe(raw) {
			if k != "_corrupt" {
				keySet[k] = struct{}{}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

// ListAllDiscoveredKeys scans all matching rows via keyset pagination so CSV exports never drop older columns.
func (f *formStore) ListAllDiscoveredKeys(ctx context.Context, query store.FormSubmissionListQuery) ([]string, error) {
	keySet := make(map[string]struct{})
	q := query
	q.Cursor = nil
	q.Limit = 200
	for {
		where, args, err := buildPGSubmissionWhere(q)
		if err != nil {
			return nil, err
		}
		args = append(args, q.Limit+1)
		limitArg := fmt.Sprintf("$%d", len(args))
		sqlQuery := `
			SELECT id, created_at, data_json
			FROM form_submissions
			WHERE ` + strings.Join(where, " AND ") + `
			ORDER BY created_at DESC, id DESC
			LIMIT ` + limitArg
		qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
		rows, err := f.pool.Query(qctx, sqlQuery, args...)
		if err != nil {
			cancel()
			return nil, mapPGErr(err)
		}
		var count int
		var lastID string
		var lastCreated time.Time
		for rows.Next() {
			var id string
			var createdAt time.Time
			var raw []byte
			if err := rows.Scan(&id, &createdAt, &raw); err != nil {
				rows.Close()
				cancel()
				return nil, mapPGErr(err)
			}
			count++
			if count <= q.Limit {
				lastID = id
				lastCreated = createdAt.UTC()
				for k := range decodePGFormDataSafe(raw) {
					if k != "_corrupt" {
						keySet[k] = struct{}{}
					}
				}
			}
		}
		rowErr := rows.Err()
		rows.Close()
		cancel()
		if rowErr != nil {
			return nil, mapPGErr(rowErr)
		}
		if count <= q.Limit {
			break
		}
		q.Cursor = &store.FormSubmissionCursor{
			CreatedAt: lastCreated.Format("2006-01-02T15:04:05.000000000Z"),
			ID:        lastID,
		}
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

func scanPGForm(s pgx.Row) (*domain.Form, error) {
	var fm domain.Form
	var fieldsRaw, settingsRaw []byte
	var createdAt, updatedAt time.Time
	if err := s.Scan(
		&fm.ID, &fm.SiteID, &fm.Slug, &fm.Name, &fm.Description, &fm.Status,
		&fieldsRaw, &settingsRaw, &fm.CaptchaSecretEncrypted, &fm.Version,
		&fm.CreatedBy, &createdAt, &updatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	if len(fieldsRaw) > 0 {
		if err := json.Unmarshal(fieldsRaw, &fm.Fields); err != nil {
			return nil, fmt.Errorf("postgres: unmarshal form fields: %w", err)
		}
	}
	if len(settingsRaw) > 0 {
		if err := json.Unmarshal(settingsRaw, &fm.Settings); err != nil {
			return nil, fmt.Errorf("postgres: unmarshal form settings: %w", err)
		}
	}
	fm.CreatedAt = createdAt.UTC()
	fm.UpdatedAt = updatedAt.UTC()
	fm.Normalize()
	return &fm, nil
}

func scanPGFormSubmission(s pgx.Row) (*domain.FormSubmission, error) {
	var sub domain.FormSubmission
	var dataRaw, metaRaw []byte
	var createdAt, updatedAt time.Time
	if err := s.Scan(
		&sub.ID, &sub.SiteID, &sub.FormID, &sub.Status, &sub.Starred,
		&dataRaw, &metaRaw, &sub.IPHash, &sub.RawIP, &sub.DedupeHash,
		&sub.PayloadHash, &sub.IdempotencyKey, &sub.Notes, &createdAt, &updatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	sub.Data = decodePGFormDataSafe(dataRaw)
	if len(metaRaw) > 0 {
		_ = json.Unmarshal(metaRaw, &sub.Meta)
	}
	sub.CreatedAt = createdAt.UTC()
	sub.UpdatedAt = updatedAt.UTC()
	sub.Normalize()
	return &sub, nil
}
