package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

const formDefaultQueryTimeout = 10 * time.Second

type formStore struct {
	dbPools
}

const formSelectCols = `
	id, site_id, slug, name, description, status, fields_json, settings_json,
	captcha_secret_encrypted, version, created_by, created_at, updated_at
`

const formSubmissionSelectCols = `
	id, site_id, form_id, status, starred, data_json, meta_json,
	ip_hash, raw_ip, dedupe_hash, payload_hash, idempotency_key, notes, created_at, updated_at
`

func marshalFormJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func decodeFormDataSafe(raw string) map[string]any {
	if strings.TrimSpace(raw) == "" {
		return map[string]any{}
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return map[string]any{"_corrupt": true}
	}
	return m
}

func escapeLikePattern(s string) string {
	clean := strings.ReplaceAll(s, "\x00", "")
	clean = strings.ToLower(clean)
	clean = strings.ReplaceAll(clean, `\`, `\\`)
	clean = strings.ReplaceAll(clean, `%`, `\%`)
	clean = strings.ReplaceAll(clean, `_`, `\_`)
	return "%" + clean + "%"
}

func (f *formStore) CreateForm(ctx context.Context, form *domain.Form) error {
	if form == nil {
		return errors.New("sqlite: form must not be nil")
	}
	form.Normalize()
	fieldsJSON, err := marshalFormJSONNoEscape(form.Fields)
	if err != nil {
		return fmt.Errorf("sqlite: marshal form fields: %w", err)
	}
	settingsJSON, err := marshalFormJSONNoEscape(form.Settings)
	if err != nil {
		return fmt.Errorf("sqlite: marshal form settings: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	_, err = f.writer(qctx).ExecContext(qctx, `
		INSERT INTO forms (
			id, site_id, slug, name, description, status, fields_json, settings_json,
			captcha_secret_encrypted, version, created_by, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		form.ID, form.SiteID, form.Slug, form.Name, form.Description, form.Status,
		string(fieldsJSON), string(settingsJSON), form.CaptchaSecretEncrypted,
		form.Version, form.CreatedBy, formatSQLiteTimeMicros(form.CreatedAt), formatSQLiteTimeMicros(form.UpdatedAt),
	)
	return mapSQLiteErr(err)
}

// GetFormByID loads one form cleanly without running an expensive submission count scan.
func (f *formStore) GetFormByID(ctx context.Context, siteID, id string) (*domain.Form, error) {
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	row := f.reader(qctx).QueryRowContext(qctx, `
		SELECT `+formSelectCols+`
		FROM forms
		WHERE site_id = ? AND id = ?
	`, siteID, id)
	return scanSQLiteForm(row)
}

// GetFormBySlug loads one form cleanly without running an expensive submission count scan.
func (f *formStore) GetFormBySlug(ctx context.Context, siteID, slug string) (*domain.Form, error) {
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	row := f.reader(qctx).QueryRowContext(qctx, `
		SELECT `+formSelectCols+`
		FROM forms
		WHERE site_id = ? AND slug = ?
	`, siteID, slug)
	return scanSQLiteForm(row)
}

func (f *formStore) ListAllForms(ctx context.Context) ([]domain.Form, error) {
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	rows, err := f.reader(qctx).QueryContext(qctx, `
		SELECT `+formSelectCols+`
		FROM forms
		ORDER BY created_at DESC, id DESC
	`)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	forms := make([]domain.Form, 0)
	for rows.Next() {
		fm, err := scanSQLiteForm(rows)
		if err != nil {
			return nil, err
		}
		forms = append(forms, *fm)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return forms, nil
}

func (f *formStore) RotateCaptchaSecretEncrypted(ctx context.Context, id, expectedOldEnc, newEnc string, now time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	res, err := f.writer(qctx).ExecContext(qctx, `
		UPDATE forms
		SET captcha_secret_encrypted = ?, updated_at = ?
		WHERE id = ? AND captcha_secret_encrypted = ?
	`, newEnc, formatSQLiteTimeMicros(now), id, expectedOldEnc)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	return n > 0, nil
}

func (f *formStore) ListFormsBySite(ctx context.Context, siteID string) ([]domain.Form, error) {
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	rows, err := f.reader(qctx).QueryContext(qctx, `
		SELECT `+formSelectCols+`
		FROM forms
		WHERE site_id = ?
		ORDER BY created_at DESC, id DESC
	`, siteID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	forms := make([]domain.Form, 0)
	for rows.Next() {
		fm, err := scanSQLiteForm(rows)
		if err != nil {
			return nil, err
		}
		forms = append(forms, *fm)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	if len(forms) == 0 {
		return forms, nil
	}

	statRows, err := f.reader(qctx).QueryContext(qctx, `
		SELECT
			form_id,
			COUNT(*) AS total,
			SUM(CASE WHEN status = 'new' THEN 1 ELSE 0 END) AS new_cnt,
			SUM(CASE WHEN status = 'read' THEN 1 ELSE 0 END) AS read_cnt,
			SUM(CASE WHEN status = 'spam' THEN 1 ELSE 0 END) AS spam_cnt,
			SUM(CASE WHEN status = 'archived' THEN 1 ELSE 0 END) AS arch_cnt,
			SUM(CASE WHEN starred != 0 THEN 1 ELSE 0 END) AS star_cnt,
			MAX(created_at) AS last_at
		FROM form_submissions
		WHERE site_id = ?
		GROUP BY form_id
	`, siteID)
	if err != nil {
		return nil, mapSQLiteErr(err)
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
		var lastAtRaw sql.NullString
		if err := statRows.Scan(&formID, &counts.Total, &counts.New, &counts.Read, &counts.Spam, &counts.Archived, &counts.Starred, &lastAtRaw); err != nil {
			return nil, mapSQLiteErr(err)
		}
		var lastAt *time.Time
		if lastAtRaw.Valid && strings.TrimSpace(lastAtRaw.String) != "" {
			if parsed, perr := parseSQLiteTime(lastAtRaw.String); perr == nil {
				lastAt = &parsed
			}
		}
		byForm[formID] = statRec{counts: counts, lastAt: lastAt}
	}
	if err := statRows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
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
		return errors.New("sqlite: form must not be nil")
	}
	form.Normalize()
	fieldsJSON, err := marshalFormJSONNoEscape(form.Fields)
	if err != nil {
		return fmt.Errorf("sqlite: marshal form fields: %w", err)
	}
	settingsJSON, err := marshalFormJSONNoEscape(form.Settings)
	if err != nil {
		return fmt.Errorf("sqlite: marshal form settings: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	res, err := f.writer(qctx).ExecContext(qctx, `
		UPDATE forms
		SET slug = ?, name = ?, description = ?, status = ?, fields_json = ?, settings_json = ?,
			captcha_secret_encrypted = ?, version = ?, updated_at = ?
		WHERE site_id = ? AND id = ? AND version = ?
	`,
		form.Slug, form.Name, form.Description, form.Status,
		string(fieldsJSON), string(settingsJSON), form.CaptchaSecretEncrypted,
		form.Version, formatSQLiteTimeMicros(form.UpdatedAt),
		form.SiteID, form.ID, expectedVersion,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return mapSQLiteErr(err)
	}
	if n == 0 {
		var exists int
		checkErr := f.reader(qctx).QueryRowContext(qctx, `SELECT 1 FROM forms WHERE site_id = ? AND id = ?`, form.SiteID, form.ID).Scan(&exists)
		if errors.Is(checkErr, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		return store.ErrVersionConflict
	}
	return nil
}

func (f *formStore) DeleteForm(ctx context.Context, siteID, id string) error {
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	res, err := f.writer(qctx).ExecContext(qctx, `DELETE FROM forms WHERE site_id = ? AND id = ?`, siteID, id)
	if err != nil {
		return mapSQLiteErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return mapSQLiteErr(err)
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (f *formStore) CreateSubmission(ctx context.Context, sub *domain.FormSubmission, outbox *domain.OutboxEvent, maxSubmissions int64) error {
	if sub == nil {
		return errors.New("sqlite: form submission must not be nil")
	}
	sub.Normalize()
	dataJSON, err := marshalFormJSONNoEscape(sub.Data)
	if err != nil {
		return fmt.Errorf("sqlite: marshal form submission data: %w", err)
	}
	metaJSON, err := marshalFormJSONNoEscape(sub.Meta)
	if err != nil {
		return fmt.Errorf("sqlite: marshal form submission meta: %w", err)
	}
	starred := 0
	if sub.Starred {
		starred = 1
	}

	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	return f.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		// Enforce maxSubmissions atomically inside the serialized IMMEDIATE write transaction.
		if maxSubmissions > 0 && sub.Status != domain.FormSubmissionStatusSpam {
			var count int64
			if err := tx.QueryRowContext(txCtx, `
				SELECT COUNT(*)
				FROM form_submissions
				WHERE form_id = ? AND status != 'spam'
			`, sub.FormID).Scan(&count); err != nil {
				return mapSQLiteErr(err)
			}
			if count >= maxSubmissions {
				return store.ErrSubmissionLimitReached
			}
		}

		_, err := tx.ExecContext(txCtx, `
			INSERT INTO form_submissions (
				id, site_id, form_id, status, starred, data_json, meta_json,
				ip_hash, raw_ip, dedupe_hash, payload_hash, idempotency_key, notes, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			sub.ID, sub.SiteID, sub.FormID, sub.Status, starred,
			string(dataJSON), string(metaJSON), sub.IPHash, sub.RawIP,
			sub.DedupeHash, sub.PayloadHash, sub.IdempotencyKey, sub.Notes,
			formatSQLiteTimeMicros(sub.CreatedAt), formatSQLiteTimeMicros(sub.UpdatedAt),
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		if outbox != nil {
			if err := insertSQLiteOutboxEventTx(txCtx, tx, outbox); err != nil {
				return err
			}
		}
		return nil
	})
}

func insertSQLiteOutboxEventTx(ctx context.Context, tx *sql.Tx, ev *domain.OutboxEvent) error {
	keysJSON, err := json.Marshal(ev.SurrogateKeys)
	if err != nil {
		return fmt.Errorf("sqlite: marshal outbox surrogate keys: %w", err)
	}
	payload := string(ev.Payload)
	if strings.TrimSpace(payload) == "" {
		payload = "{}"
	}
	status := ev.Status
	if status == "" {
		status = domain.OutboxStatusPending
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO outbox_events (
			id, site_id, event_type, resource_type, resource_id, payload, surrogate_keys,
			status, attempts, next_attempt_at, last_error, created_at, processed_at,
			lease_holder, lease_token, lease_expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', NULL)
	`,
		ev.ID, ev.SiteID, ev.EventType, ev.ResourceType, ev.ResourceID, payload, string(keysJSON),
		status, ev.Attempts, formatSQLiteTimeMicros(ev.NextAttemptAt), ev.LastError,
		formatSQLiteTimeMicros(ev.CreatedAt), formatSQLiteTimeMicrosPtr(ev.ProcessedAt),
	)
	return mapSQLiteErr(err)
}

func (f *formStore) FindRecentDuplicateSubmission(ctx context.Context, formID, dedupeHash string, since time.Time) (*domain.FormSubmission, error) {
	if strings.TrimSpace(dedupeHash) == "" {
		return nil, store.ErrNotFound
	}
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	row := f.reader(qctx).QueryRowContext(qctx, `
		SELECT `+formSubmissionSelectCols+`
		FROM form_submissions
		WHERE form_id = ? AND dedupe_hash = ? AND status != 'spam' AND created_at >= ?
		ORDER BY created_at DESC, id DESC
		LIMIT 1
	`, formID, dedupeHash, formatSQLiteTimeMicros(since))
	return scanSQLiteFormSubmission(row)
}

func (f *formStore) FindSubmissionByIdempotencyKey(ctx context.Context, formID, idempotencyKey string) (*domain.FormSubmission, error) {
	if strings.TrimSpace(idempotencyKey) == "" {
		return nil, store.ErrNotFound
	}
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	row := f.reader(qctx).QueryRowContext(qctx, `
		SELECT `+formSubmissionSelectCols+`
		FROM form_submissions
		WHERE form_id = ? AND idempotency_key = ?
		LIMIT 1
	`, formID, idempotencyKey)
	return scanSQLiteFormSubmission(row)
}

func (f *formStore) CountNonSpamSubmissions(ctx context.Context, formID string) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	var count int64
	err := f.reader(qctx).QueryRowContext(qctx, `
		SELECT COUNT(*)
		FROM form_submissions
		WHERE form_id = ? AND status != 'spam'
	`, formID).Scan(&count)
	return count, mapSQLiteErr(err)
}

func (f *formStore) GetSubmissionByID(ctx context.Context, siteID, formID, id string) (*domain.FormSubmission, error) {
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	row := f.reader(qctx).QueryRowContext(qctx, `
		SELECT `+formSubmissionSelectCols+`
		FROM form_submissions
		WHERE site_id = ? AND form_id = ? AND id = ?
	`, siteID, formID, id)
	return scanSQLiteFormSubmission(row)
}

func buildSQLiteSubmissionWhere(query store.FormSubmissionListQuery) ([]string, []any) {
	var where []string
	var args []any
	where = append(where, "site_id = ?", "form_id = ?")
	args = append(args, query.SiteID, query.FormID)

	if st := strings.TrimSpace(query.Status); st != "" {
		where = append(where, "status = ?")
		args = append(args, st)
	}
	if query.Starred != nil {
		if *query.Starred {
			where = append(where, "starred != 0")
		} else {
			where = append(where, "starred = 0")
		}
	}
	if q := strings.TrimSpace(strings.ReplaceAll(query.Query, "\x00", "")); q != "" {
		needle := escapeLikePattern(q)
		where = append(where, "(overt_lower(data_json) LIKE ? ESCAPE '\\' OR overt_lower(notes) LIKE ? ESCAPE '\\')")
		args = append(args, needle, needle)
	}
	if query.From != nil {
		where = append(where, "created_at >= ?")
		args = append(args, formatSQLiteTimeMicros(*query.From))
	}
	if query.To != nil {
		where = append(where, "created_at <= ?")
		args = append(args, formatSQLiteTimeMicros(*query.To))
	}
	if query.Cursor != nil {
		where = append(where, "(created_at < ? OR (created_at = ? AND id < ?))")
		args = append(args, query.Cursor.CreatedAt, query.Cursor.CreatedAt, query.Cursor.ID)
	}
	return where, args
}

func (f *formStore) ListSubmissions(ctx context.Context, query store.FormSubmissionListQuery) (store.FormSubmissionListResult, error) {
	limit := query.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	where, args := buildSQLiteSubmissionWhere(query)
	args = append(args, limit+1)
	sqlQuery := `
		SELECT ` + formSubmissionSelectCols + `
		FROM form_submissions
		WHERE ` + strings.Join(where, " AND ") + `
		ORDER BY created_at DESC, id DESC
		LIMIT ?
	`

	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	rows, err := f.reader(qctx).QueryContext(qctx, sqlQuery, args...)
	if err != nil {
		return store.FormSubmissionListResult{}, mapSQLiteErr(err)
	}
	defer rows.Close()

	subs := make([]domain.FormSubmission, 0, limit)
	for rows.Next() {
		sub, err := scanSQLiteFormSubmission(rows)
		if err != nil {
			return store.FormSubmissionListResult{}, err
		}
		subs = append(subs, *sub)
	}
	if err := rows.Err(); err != nil {
		return store.FormSubmissionListResult{}, mapSQLiteErr(err)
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
		return errors.New("sqlite: form submission must not be nil")
	}
	starred := 0
	if sub.Starred {
		starred = 1
	}
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	res, err := f.writer(qctx).ExecContext(qctx, `
		UPDATE form_submissions
		SET status = ?, starred = ?, notes = ?, updated_at = ?
		WHERE site_id = ? AND form_id = ? AND id = ?
	`, sub.Status, starred, sub.Notes, formatSQLiteTimeMicros(sub.UpdatedAt), sub.SiteID, sub.FormID, sub.ID)
	if err != nil {
		return mapSQLiteErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return mapSQLiteErr(err)
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (f *formStore) DeleteSubmission(ctx context.Context, siteID, formID, id string) error {
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	res, err := f.writer(qctx).ExecContext(qctx, `
		DELETE FROM form_submissions
		WHERE site_id = ? AND form_id = ? AND id = ?
	`, siteID, formID, id)
	if err != nil {
		return mapSQLiteErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return mapSQLiteErr(err)
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (f *formStore) BulkUpdateSubmissions(ctx context.Context, siteID, formID string, ids []string, op store.FormBulkOp, now time.Time) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, 0, len(ids)+4)
	var query string
	nowStr := formatSQLiteTimeMicros(now)

	switch op {
	case store.FormBulkOpMarkNew:
		query = "UPDATE form_submissions SET status = 'new', updated_at = ? WHERE site_id = ? AND form_id = ? AND id IN ("
		args = append(args, nowStr, siteID, formID)
	case store.FormBulkOpMarkRead:
		query = "UPDATE form_submissions SET status = 'read', updated_at = ? WHERE site_id = ? AND form_id = ? AND id IN ("
		args = append(args, nowStr, siteID, formID)
	case store.FormBulkOpMarkSpam:
		query = "UPDATE form_submissions SET status = 'spam', updated_at = ? WHERE site_id = ? AND form_id = ? AND id IN ("
		args = append(args, nowStr, siteID, formID)
	case store.FormBulkOpArchive:
		query = "UPDATE form_submissions SET status = 'archived', updated_at = ? WHERE site_id = ? AND form_id = ? AND id IN ("
		args = append(args, nowStr, siteID, formID)
	case store.FormBulkOpStar:
		query = "UPDATE form_submissions SET starred = 1, updated_at = ? WHERE site_id = ? AND form_id = ? AND id IN ("
		args = append(args, nowStr, siteID, formID)
	case store.FormBulkOpUnstar:
		query = "UPDATE form_submissions SET starred = 0, updated_at = ? WHERE site_id = ? AND form_id = ? AND id IN ("
		args = append(args, nowStr, siteID, formID)
	case store.FormBulkOpDelete:
		query = "DELETE FROM form_submissions WHERE site_id = ? AND form_id = ? AND id IN ("
		args = append(args, siteID, formID)
	default:
		return 0, fmt.Errorf("sqlite: unsupported form bulk op %q", op)
	}
	for i, id := range ids {
		placeholders[i] = "?"
		args = append(args, id)
	}
	query += strings.Join(placeholders, ",") + ")"

	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	var affected int64
	err := f.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(txCtx, query, args...)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err = res.RowsAffected()
		return mapSQLiteErr(err)
	})
	return affected, err
}

func (f *formStore) GetFormStats(ctx context.Context, siteID, formID string) (domain.FormSubmissionCounts, *time.Time, error) {
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	var counts domain.FormSubmissionCounts
	var lastAtRaw sql.NullString
	err := f.reader(qctx).QueryRowContext(qctx, `
		SELECT
			COUNT(*) AS total,
			COALESCE(SUM(CASE WHEN status = 'new' THEN 1 ELSE 0 END), 0) AS new_cnt,
			COALESCE(SUM(CASE WHEN status = 'read' THEN 1 ELSE 0 END), 0) AS read_cnt,
			COALESCE(SUM(CASE WHEN status = 'spam' THEN 1 ELSE 0 END), 0) AS spam_cnt,
			COALESCE(SUM(CASE WHEN status = 'archived' THEN 1 ELSE 0 END), 0) AS arch_cnt,
			COALESCE(SUM(CASE WHEN starred != 0 THEN 1 ELSE 0 END), 0) AS star_cnt,
			MAX(created_at) AS last_at
		FROM form_submissions
		WHERE site_id = ? AND form_id = ?
	`, siteID, formID).Scan(&counts.Total, &counts.New, &counts.Read, &counts.Spam, &counts.Archived, &counts.Starred, &lastAtRaw)
	if err != nil {
		return domain.FormSubmissionCounts{}, nil, mapSQLiteErr(err)
	}
	var lastAt *time.Time
	if lastAtRaw.Valid && strings.TrimSpace(lastAtRaw.String) != "" {
		if parsed, perr := parseSQLiteTime(lastAtRaw.String); perr == nil {
			lastAt = &parsed
		}
	}
	return counts, lastAt, nil
}

func (f *formStore) ListDiscoveredKeys(ctx context.Context, siteID, formID string, sampleLimit int) ([]string, error) {
	if sampleLimit <= 0 || sampleLimit > 1000 {
		sampleLimit = 250
	}
	qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
	defer cancel()

	rows, err := f.reader(qctx).QueryContext(qctx, `
		SELECT data_json
		FROM form_submissions
		WHERE site_id = ? AND form_id = ?
		ORDER BY created_at DESC, id DESC
		LIMIT ?
	`, siteID, formID, sampleLimit)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	keySet := make(map[string]struct{})
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, mapSQLiteErr(err)
		}
		for k := range decodeFormDataSafe(raw) {
			if k != "_corrupt" {
				keySet[k] = struct{}{}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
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
		where, args := buildSQLiteSubmissionWhere(q)
		args = append(args, q.Limit+1)
		sqlQuery := `
			SELECT id, created_at, data_json
			FROM form_submissions
			WHERE ` + strings.Join(where, " AND ") + `
			ORDER BY created_at DESC, id DESC
			LIMIT ?
		`
		qctx, cancel := withDefaultTimeout(ctx, formDefaultQueryTimeout)
		rows, err := f.reader(qctx).QueryContext(qctx, sqlQuery, args...)
		if err != nil {
			cancel()
			return nil, mapSQLiteErr(err)
		}
		var count int
		var lastID, lastCreated string
		for rows.Next() {
			var id, createdAtStr, raw string
			if err := rows.Scan(&id, &createdAtStr, &raw); err != nil {
				_ = rows.Close()
				cancel()
				return nil, mapSQLiteErr(err)
			}
			count++
			if count <= q.Limit {
				lastID = id
				lastCreated = createdAtStr
				for k := range decodeFormDataSafe(raw) {
					if k != "_corrupt" {
						keySet[k] = struct{}{}
					}
				}
			}
		}
		rowErr := rows.Err()
		_ = rows.Close()
		cancel()
		if rowErr != nil {
			return nil, mapSQLiteErr(rowErr)
		}
		if count <= q.Limit {
			break
		}
		ts, err := parseSQLiteTime(lastCreated)
		if err != nil {
			return nil, err
		}
		q.Cursor = &store.FormSubmissionCursor{
			CreatedAt: ts.UTC().Format("2006-01-02T15:04:05.000000000Z"),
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

func scanSQLiteForm(s rowScanner) (*domain.Form, error) {
	var fm domain.Form
	var fieldsRaw, settingsRaw, createdAtStr, updatedAtStr string
	if err := s.Scan(
		&fm.ID, &fm.SiteID, &fm.Slug, &fm.Name, &fm.Description, &fm.Status,
		&fieldsRaw, &settingsRaw, &fm.CaptchaSecretEncrypted, &fm.Version,
		&fm.CreatedBy, &createdAtStr, &updatedAtStr,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}
	if strings.TrimSpace(fieldsRaw) != "" {
		if err := json.Unmarshal([]byte(fieldsRaw), &fm.Fields); err != nil {
			return nil, fmt.Errorf("sqlite: unmarshal form fields: %w", err)
		}
	}
	if strings.TrimSpace(settingsRaw) != "" {
		if err := json.Unmarshal([]byte(settingsRaw), &fm.Settings); err != nil {
			return nil, fmt.Errorf("sqlite: unmarshal form settings: %w", err)
		}
	}
	createdAt, err := parseSQLiteTime(createdAtStr)
	if err != nil {
		return nil, err
	}
	updatedAt, err := parseSQLiteTime(updatedAtStr)
	if err != nil {
		return nil, err
	}
	fm.CreatedAt = createdAt
	fm.UpdatedAt = updatedAt
	fm.Normalize()
	return &fm, nil
}

func scanSQLiteFormSubmission(s rowScanner) (*domain.FormSubmission, error) {
	var sub domain.FormSubmission
	var starred int
	var dataRaw, metaRaw, createdAtStr, updatedAtStr string
	if err := s.Scan(
		&sub.ID, &sub.SiteID, &sub.FormID, &sub.Status, &starred,
		&dataRaw, &metaRaw, &sub.IPHash, &sub.RawIP, &sub.DedupeHash,
		&sub.PayloadHash, &sub.IdempotencyKey, &sub.Notes, &createdAtStr, &updatedAtStr,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}
	sub.Starred = starred != 0
	sub.Data = decodeFormDataSafe(dataRaw)
	if strings.TrimSpace(metaRaw) != "" {
		_ = json.Unmarshal([]byte(metaRaw), &sub.Meta)
	}
	createdAt, err := parseSQLiteTime(createdAtStr)
	if err != nil {
		return nil, err
	}
	updatedAt, err := parseSQLiteTime(updatedAtStr)
	if err != nil {
		return nil, err
	}
	sub.CreatedAt = createdAt
	sub.UpdatedAt = updatedAt
	sub.Normalize()
	return &sub, nil
}
