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

const outboxDefaultQueryTimeout = 10 * time.Second

func truncMicros(t time.Time) time.Time {
	return t.UTC().Truncate(time.Microsecond)
}

func truncMicrosPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC().Truncate(time.Microsecond)
	return &u
}

func formatSQLiteTimeMicros(t time.Time) string {
	return formatSQLiteTime(truncMicros(t))
}

func formatSQLiteTimeMicrosPtr(t *time.Time) any {
	return formatSQLiteTimePtr(truncMicrosPtr(t))
}

// --- WebhookStore ---

type webhookStore struct {
	dbPools
}

const webhookSelectCols = `
	id, site_id, name, url, secret_encrypted, headers_encrypted, header_keys, payload_template, events, enabled, version, created_by, created_at, updated_at
`

const webhookDeliverySelectCols = `
	id, webhook_id, outbox_event_id, event_type, request_url, payload,
	status, http_status, attempts, max_attempts, next_attempt_at, last_error, delivered_at, created_at,
	lease_token, lease_expires_at, updated_at
`

func (w *webhookStore) Create(ctx context.Context, wh *domain.Webhook) error {
	if wh == nil {
		return errors.New("sqlite: webhook must not be nil")
	}
	wh.Normalize()
	eventsJSON, err := json.Marshal(wh.Events)
	if err != nil {
		return fmt.Errorf("sqlite: marshal webhook events: %w", err)
	}
	headerKeysJSON, err := json.Marshal(wh.HeaderKeys)
	if err != nil {
		return fmt.Errorf("sqlite: marshal webhook header keys: %w", err)
	}
	enabled := 0
	if wh.Enabled {
		enabled = 1
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	_, err = w.writer(qctx).ExecContext(qctx, `
		INSERT INTO webhooks (
			id, site_id, name, url, secret_encrypted, headers_encrypted, header_keys, payload_template, events, enabled, version, created_by, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		wh.ID, wh.SiteID, wh.Name, wh.URL, wh.SecretEncrypted, wh.HeadersEncrypted, string(headerKeysJSON), wh.PayloadTemplate, string(eventsJSON),
		enabled, wh.Version, wh.CreatedBy, formatSQLiteTimeMicros(wh.CreatedAt), formatSQLiteTimeMicros(wh.UpdatedAt),
	)
	return mapSQLiteErr(err)
}

func (w *webhookStore) GetByID(ctx context.Context, siteID, id string) (*domain.Webhook, error) {
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	row := w.reader(qctx).QueryRowContext(qctx, `
		SELECT `+webhookSelectCols+`
		FROM webhooks
		WHERE site_id = ? AND id = ?
	`, siteID, id)
	return scanWebhook(row)
}

func (w *webhookStore) GetByIDAnySite(ctx context.Context, id string) (*domain.Webhook, error) {
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	row := w.reader(qctx).QueryRowContext(qctx, `
		SELECT `+webhookSelectCols+`
		FROM webhooks
		WHERE id = ?
	`, id)
	return scanWebhook(row)
}

func (w *webhookStore) ListBySite(ctx context.Context, siteID string) ([]domain.Webhook, error) {
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	rows, err := w.reader(qctx).QueryContext(qctx, `
		SELECT `+webhookSelectCols+`
		FROM webhooks
		WHERE site_id = ?
		ORDER BY created_at DESC, id DESC
	`, siteID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.Webhook, 0)
	for rows.Next() {
		wh, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *wh)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (w *webhookStore) ListAll(ctx context.Context) ([]domain.Webhook, error) {
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	rows, err := w.reader(qctx).QueryContext(qctx, `
		SELECT `+webhookSelectCols+`
		FROM webhooks
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.Webhook, 0)
	for rows.Next() {
		wh, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *wh)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (w *webhookStore) RotateSecretEncrypted(ctx context.Context, id, expectedOldEnc, newEnc string, now time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := w.writer(qctx).ExecContext(qctx, `
		UPDATE webhooks
		SET secret_encrypted = ?, updated_at = ?
		WHERE id = ? AND secret_encrypted = ?
	`, newEnc, formatSQLiteTime(now), id, expectedOldEnc)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (w *webhookStore) RotateHeadersEncrypted(ctx context.Context, id, expectedOldEnc, newEnc string, now time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := w.writer(qctx).ExecContext(qctx, `
		UPDATE webhooks
		SET headers_encrypted = ?, updated_at = ?
		WHERE id = ? AND headers_encrypted = ?
	`, newEnc, formatSQLiteTime(now), id, expectedOldEnc)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (w *webhookStore) Update(ctx context.Context, wh *domain.Webhook) error {
	if wh == nil {
		return errors.New("sqlite: webhook must not be nil")
	}
	wh.Normalize()
	eventsJSON, err := json.Marshal(wh.Events)
	if err != nil {
		return fmt.Errorf("sqlite: marshal webhook events: %w", err)
	}
	headerKeysJSON, err := json.Marshal(wh.HeaderKeys)
	if err != nil {
		return fmt.Errorf("sqlite: marshal webhook header keys: %w", err)
	}
	enabled := 0
	if wh.Enabled {
		enabled = 1
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := w.writer(qctx).ExecContext(qctx, `
		UPDATE webhooks
		SET name = ?, url = ?, secret_encrypted = ?, headers_encrypted = ?, header_keys = ?, payload_template = ?, events = ?, enabled = ?, version = version + 1, updated_at = ?
		WHERE site_id = ? AND id = ?
	`,
		wh.Name, wh.URL, wh.SecretEncrypted, wh.HeadersEncrypted, string(headerKeysJSON), wh.PayloadTemplate, string(eventsJSON), enabled,
		formatSQLiteTimeMicros(wh.UpdatedAt), wh.SiteID, wh.ID,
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
	wh.Version++
	return nil
}

func (w *webhookStore) UpdateWithVersion(ctx context.Context, wh *domain.Webhook, expectedVersion int64) error {
	if wh == nil {
		return errors.New("sqlite: webhook must not be nil")
	}
	if expectedVersion <= 0 {
		return store.ErrVersionConflict
	}
	wh.Normalize()
	eventsJSON, err := json.Marshal(wh.Events)
	if err != nil {
		return fmt.Errorf("sqlite: marshal webhook events: %w", err)
	}
	headerKeysJSON, err := json.Marshal(wh.HeaderKeys)
	if err != nil {
		return fmt.Errorf("sqlite: marshal webhook header keys: %w", err)
	}
	enabled := 0
	if wh.Enabled {
		enabled = 1
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	if err := w.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(txCtx, `
			UPDATE webhooks
			SET name = ?, url = ?, secret_encrypted = ?, headers_encrypted = ?, header_keys = ?, payload_template = ?, events = ?, enabled = ?, version = version + 1, updated_at = ?
			WHERE site_id = ? AND id = ? AND version = ?
		`,
			wh.Name, wh.URL, wh.SecretEncrypted, wh.HeadersEncrypted, string(headerKeysJSON), wh.PayloadTemplate, string(eventsJSON), enabled,
			formatSQLiteTimeMicros(wh.UpdatedAt), wh.SiteID, wh.ID, expectedVersion,
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			var exists int
			checkErr := tx.QueryRowContext(txCtx, `SELECT 1 FROM webhooks WHERE site_id = ? AND id = ?`, wh.SiteID, wh.ID).Scan(&exists)
			if checkErr == nil {
				return store.ErrVersionConflict
			}
			if errors.Is(checkErr, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return mapSQLiteErr(checkErr)
		}
		return nil
	}); err != nil {
		return err
	}
	wh.Version = expectedVersion + 1
	return nil
}

func (w *webhookStore) Delete(ctx context.Context, siteID, id string) error {
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := w.writer(qctx).ExecContext(qctx, `DELETE FROM webhooks WHERE site_id = ? AND id = ?`, siteID, id)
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

func scanWebhook(scanner rowScanner) (*domain.Webhook, error) {
	var (
		wh             domain.Webhook
		headerKeysJSON string
		eventsJSON     string
		enabled        int
		createdAt      string
		updatedAt      string
	)
	if err := scanner.Scan(
		&wh.ID, &wh.SiteID, &wh.Name, &wh.URL, &wh.SecretEncrypted,
		&wh.HeadersEncrypted, &headerKeysJSON, &wh.PayloadTemplate,
		&eventsJSON, &enabled, &wh.Version, &wh.CreatedBy, &createdAt, &updatedAt,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}
	if strings.TrimSpace(headerKeysJSON) != "" {
		if err := json.Unmarshal([]byte(headerKeysJSON), &wh.HeaderKeys); err != nil {
			return nil, fmt.Errorf("sqlite: unmarshal webhook header keys: %w", err)
		}
	}
	if err := json.Unmarshal([]byte(eventsJSON), &wh.Events); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal webhook events: %w", err)
	}
	wh.Enabled = enabled != 0
	var err error
	if wh.CreatedAt, err = parseSQLiteTime(createdAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse webhook created_at: %w", err)
	}
	if wh.UpdatedAt, err = parseSQLiteTime(updatedAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse webhook updated_at: %w", err)
	}
	wh.Normalize()
	return &wh, nil
}

func (w *webhookStore) CreateDelivery(ctx context.Context, d *domain.WebhookDelivery) error {
	_, err := w.CreateDeliveryIfNew(ctx, d)
	return err
}

func (w *webhookStore) CreateDeliveryIfNew(ctx context.Context, d *domain.WebhookDelivery) (bool, error) {
	if d == nil {
		return false, errors.New("sqlite: webhook delivery must not be nil")
	}
	d.Normalize()
	if !domain.IsValidWebhookDeliveryStatus(d.Status) {
		return false, fmt.Errorf("sqlite: invalid webhook delivery status %q", d.Status)
	}
	createdAt := d.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := d.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}
	nextAt := d.NextAttemptAt
	if nextAt.IsZero() {
		nextAt = createdAt
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := w.writer(qctx).ExecContext(qctx, `
		INSERT INTO webhook_deliveries (
			id, webhook_id, outbox_event_id, event_type, request_url, payload,
			status, http_status, attempts, max_attempts, next_attempt_at, last_error, delivered_at, created_at,
			lease_token, lease_expires_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (webhook_id, outbox_event_id) DO NOTHING
	`,
		d.ID, d.WebhookID, d.OutboxEventID, d.EventType, d.RequestURL, string(d.Payload),
		d.Status, d.HTTPStatus, d.Attempts, d.MaxAttempts, formatSQLiteTimeMicros(nextAt),
		d.LastError, formatSQLiteTimeMicrosPtr(d.DeliveredAt), formatSQLiteTimeMicros(createdAt),
		d.LeaseToken, formatSQLiteTimeMicrosPtr(d.LeaseExpiresAt), formatSQLiteTimeMicros(updatedAt),
	)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (w *webhookStore) GetDeliveryByID(ctx context.Context, webhookID, deliveryID string) (*domain.WebhookDelivery, error) {
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	row := w.reader(qctx).QueryRowContext(qctx, `
		SELECT `+webhookDeliverySelectCols+`
		FROM webhook_deliveries
		WHERE webhook_id = ? AND id = ?
	`, webhookID, deliveryID)
	return scanWebhookDelivery(row)
}

func (w *webhookStore) ListDeliveries(ctx context.Context, query store.WebhookDeliveryListQuery) (store.WebhookDeliveryListResult, error) {
	limit := query.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}

	conds := []string{"webhook_id = ?"}
	args := []any{query.WebhookID}
	if strings.TrimSpace(query.Status) != "" {
		conds = append(conds, "status = ?")
		args = append(args, strings.TrimSpace(query.Status))
	}
	if query.Cursor != nil {
		ts, err := parseSQLiteTime(query.Cursor.CreatedAt)
		if err != nil {
			return store.WebhookDeliveryListResult{}, fmt.Errorf("%w: invalid webhook delivery cursor timestamp: %v", store.ErrInvalidCursor, err)
		}
		tsStr := formatSQLiteTimeMicros(ts)
		conds = append(conds, "(created_at < ? OR (created_at = ? AND id < ?))")
		args = append(args, tsStr, tsStr, query.Cursor.ID)
	}
	args = append(args, limit+1)

	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	rows, err := w.reader(qctx).QueryContext(qctx, `
		SELECT `+webhookDeliverySelectCols+`
		FROM webhook_deliveries
		WHERE `+strings.Join(conds, " AND ")+`
		ORDER BY created_at DESC, id DESC
		LIMIT ?
	`, args...)
	if err != nil {
		return store.WebhookDeliveryListResult{}, mapSQLiteErr(err)
	}
	defer rows.Close()

	items := make([]domain.WebhookDelivery, 0, limit+1)
	for rows.Next() {
		d, err := scanWebhookDelivery(rows)
		if err != nil {
			return store.WebhookDeliveryListResult{}, err
		}
		items = append(items, *d)
	}
	if err := rows.Err(); err != nil {
		return store.WebhookDeliveryListResult{}, mapSQLiteErr(err)
	}

	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}
	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = store.EncodeWebhookDeliveryCursor(store.WebhookDeliveryCursor{
			CreatedAt: formatSQLiteTimeMicros(last.CreatedAt),
			ID:        last.ID,
		})
	}
	return store.WebhookDeliveryListResult{
		Deliveries: items,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}

func (w *webhookStore) ListDueDeliveries(ctx context.Context, now time.Time, limit int) ([]domain.WebhookDelivery, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	rows, err := w.reader(qctx).QueryContext(qctx, `
		SELECT `+webhookDeliverySelectCols+`
		FROM webhook_deliveries
		WHERE status IN (?, ?) AND next_attempt_at <= ?
		ORDER BY next_attempt_at ASC, id ASC
		LIMIT ?
	`, domain.WebhookDeliveryStatusPending, domain.WebhookDeliveryStatusFailed, formatSQLiteTimeMicros(now), limit)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.WebhookDelivery, 0)
	for rows.Next() {
		d, err := scanWebhookDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (w *webhookStore) ClaimDueDeliveries(ctx context.Context, now time.Time, leaseTTL time.Duration, limit int) ([]domain.WebhookDelivery, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := truncMicros(now)
	nowStr := formatSQLiteTime(nowUTC)
	expStr := formatSQLiteTime(truncMicros(nowUTC.Add(leaseTTL)))
	leaseToken := domain.NewID()

	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	out := []domain.WebhookDelivery{}
	err := w.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		type candidate struct {
			id          string
			status      string
			attempts    int
			maxAttempts int
		}
		rows, err := tx.QueryContext(txCtx, `
			SELECT id, status, attempts, max_attempts
			FROM webhook_deliveries
			WHERE (status IN (?, ?) AND next_attempt_at <= ?)
			   OR (status = ? AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
			ORDER BY next_attempt_at ASC, id ASC
			LIMIT ?
		`,
			domain.WebhookDeliveryStatusPending, domain.WebhookDeliveryStatusFailed, nowStr,
			domain.WebhookDeliveryStatusInFlight, nowStr,
			limit,
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		candidates := make([]candidate, 0, limit)
		for rows.Next() {
			var c candidate
			if err := rows.Scan(&c.id, &c.status, &c.attempts, &c.maxAttempts); err != nil {
				_ = rows.Close()
				return mapSQLiteErr(err)
			}
			candidates = append(candidates, c)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return mapSQLiteErr(err)
		}
		_ = rows.Close()

		if len(candidates) == 0 {
			return nil
		}

		claimedIDs := make([]string, 0, len(candidates))
		for _, c := range candidates {
			if c.status == domain.WebhookDeliveryStatusInFlight {
				effectiveMax := c.maxAttempts
				if effectiveMax <= 0 {
					effectiveMax = domain.DefaultWebhookMaxAttempts
				}
				if c.attempts+1 >= effectiveMax {
					if _, err := tx.ExecContext(txCtx, `
						UPDATE webhook_deliveries
						SET status = ?, attempts = attempts + 1, last_error = ?,
						    lease_token = '', lease_expires_at = NULL, updated_at = ?
						WHERE id = ? AND status = ? AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
					`,
						domain.WebhookDeliveryStatusDeadLetter, "delivery lease expired after max attempts", nowStr,
						c.id, domain.WebhookDeliveryStatusInFlight, nowStr,
					); err != nil {
						return mapSQLiteErr(err)
					}
					continue
				}
				res, err := tx.ExecContext(txCtx, `
					UPDATE webhook_deliveries
					SET status = ?, attempts = attempts + 1, lease_token = ?, lease_expires_at = ?, updated_at = ?
					WHERE id = ? AND status = ? AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
				`,
					domain.WebhookDeliveryStatusInFlight, leaseToken, expStr, nowStr,
					c.id, domain.WebhookDeliveryStatusInFlight, nowStr,
				)
				if err != nil {
					return mapSQLiteErr(err)
				}
				affected, err := res.RowsAffected()
				if err != nil {
					return err
				}
				if affected > 0 {
					claimedIDs = append(claimedIDs, c.id)
				}
				continue
			}

			res, err := tx.ExecContext(txCtx, `
				UPDATE webhook_deliveries
				SET status = ?, lease_token = ?, lease_expires_at = ?, updated_at = ?
				WHERE id = ? AND status IN (?, ?) AND next_attempt_at <= ?
			`,
				domain.WebhookDeliveryStatusInFlight, leaseToken, expStr, nowStr,
				c.id, domain.WebhookDeliveryStatusPending, domain.WebhookDeliveryStatusFailed, nowStr,
			)
			if err != nil {
				return mapSQLiteErr(err)
			}
			affected, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if affected > 0 {
				claimedIDs = append(claimedIDs, c.id)
			}
		}

		if len(claimedIDs) == 0 {
			return nil
		}

		placeholders := make([]string, len(claimedIDs))
		args := make([]any, len(claimedIDs))
		for i, id := range claimedIDs {
			placeholders[i] = "?"
			args[i] = id
		}
		//nolint:gosec // placeholders are strictly '?' literals and webhookDeliverySelectCols is a static constant
		selRows, err := tx.QueryContext(txCtx, `
			SELECT `+webhookDeliverySelectCols+`
			FROM webhook_deliveries
			WHERE id IN (`+strings.Join(placeholders, ",")+`)
			ORDER BY next_attempt_at ASC, id ASC
		`, args...)
		if err != nil {
			return mapSQLiteErr(err)
		}
		out = make([]domain.WebhookDelivery, 0, len(claimedIDs))
		for selRows.Next() {
			d, err := scanWebhookDelivery(selRows)
			if err != nil {
				_ = selRows.Close()
				return err
			}
			out = append(out, *d)
		}
		if err := selRows.Err(); err != nil {
			_ = selRows.Close()
			return mapSQLiteErr(err)
		}
		_ = selRows.Close()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (w *webhookStore) UpdateDelivery(ctx context.Context, d *domain.WebhookDelivery) error {
	if d == nil {
		return errors.New("sqlite: webhook delivery must not be nil")
	}
	d.Normalize()
	if !domain.IsValidWebhookDeliveryStatus(d.Status) {
		return fmt.Errorf("sqlite: invalid webhook delivery status %q", d.Status)
	}
	updatedAt := d.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	leaseToken := d.LeaseToken
	leaseExpiresAt := d.LeaseExpiresAt
	if d.Status != domain.WebhookDeliveryStatusInFlight {
		leaseToken = ""
		leaseExpiresAt = nil
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	return w.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(txCtx, `
			UPDATE webhook_deliveries
			SET status = ?, http_status = ?, attempts = ?, max_attempts = ?,
			    next_attempt_at = ?, last_error = ?, delivered_at = ?,
			    lease_token = ?, lease_expires_at = ?, updated_at = ?
			WHERE id = ? AND status != ?
		`,
			d.Status, d.HTTPStatus, d.Attempts, d.MaxAttempts,
			formatSQLiteTimeMicros(d.NextAttemptAt), d.LastError, formatSQLiteTimeMicrosPtr(d.DeliveredAt),
			leaseToken, formatSQLiteTimeMicrosPtr(leaseExpiresAt), formatSQLiteTimeMicros(updatedAt),
			d.ID, domain.WebhookDeliveryStatusDelivered,
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			var curStatus string
			checkErr := tx.QueryRowContext(txCtx, `SELECT status FROM webhook_deliveries WHERE id = ?`, d.ID).Scan(&curStatus)
			if checkErr == nil {
				return fmt.Errorf("%w: delivery status %q cannot transition to %q", store.ErrConflict, curStatus, d.Status)
			}
			if errors.Is(checkErr, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return mapSQLiteErr(checkErr)
		}
		return nil
	})
}

func (w *webhookStore) UpdateDeliveryIfMatch(ctx context.Context, d *domain.WebhookDelivery, expectedStatus string, expectedAttempts int) (bool, error) {
	if d == nil {
		return false, errors.New("sqlite: webhook delivery must not be nil")
	}
	d.Normalize()
	if !domain.IsValidWebhookDeliveryStatus(d.Status) {
		return false, fmt.Errorf("sqlite: invalid webhook delivery status %q", d.Status)
	}
	if expectedStatus == domain.WebhookDeliveryStatusDelivered {
		return false, nil
	}
	updatedAt := d.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	leaseToken := d.LeaseToken
	leaseExpiresAt := d.LeaseExpiresAt
	if d.Status != domain.WebhookDeliveryStatusInFlight {
		leaseToken = ""
		leaseExpiresAt = nil
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := w.writer(qctx).ExecContext(qctx, `
		UPDATE webhook_deliveries
		SET request_url = ?, status = ?, http_status = ?, attempts = ?, max_attempts = ?,
		    next_attempt_at = ?, last_error = ?, delivered_at = ?,
		    lease_token = ?, lease_expires_at = ?, updated_at = ?
		WHERE id = ? AND status = ? AND attempts = ?
	`,
		d.RequestURL, d.Status, d.HTTPStatus, d.Attempts, d.MaxAttempts,
		formatSQLiteTimeMicros(d.NextAttemptAt), d.LastError, formatSQLiteTimeMicrosPtr(d.DeliveredAt),
		leaseToken, formatSQLiteTimeMicrosPtr(leaseExpiresAt), formatSQLiteTimeMicros(updatedAt),
		d.ID, expectedStatus, expectedAttempts,
	)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (w *webhookStore) CompleteDeliveryWithLease(ctx context.Context, d *domain.WebhookDelivery, leaseToken string) (bool, error) {
	if d == nil {
		return false, errors.New("sqlite: webhook delivery must not be nil")
	}
	if leaseToken == "" {
		return false, errors.New("sqlite: leaseToken must not be empty")
	}
	d.Normalize()
	if d.Status == domain.WebhookDeliveryStatusInFlight || !domain.CanTransitionWebhookDeliveryStatus(domain.WebhookDeliveryStatusInFlight, d.Status) {
		return false, fmt.Errorf("sqlite: invalid completion transition in_flight -> %q", d.Status)
	}
	updatedAt := d.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := w.writer(qctx).ExecContext(qctx, `
		UPDATE webhook_deliveries
		SET request_url = ?, status = ?, http_status = ?, attempts = ?, max_attempts = ?,
		    next_attempt_at = ?, last_error = ?, delivered_at = ?,
		    lease_token = '', lease_expires_at = NULL, updated_at = ?
		WHERE id = ? AND status = ? AND lease_token = ?
	`,
		d.RequestURL, d.Status, d.HTTPStatus, d.Attempts, d.MaxAttempts,
		formatSQLiteTimeMicros(d.NextAttemptAt), d.LastError, formatSQLiteTimeMicrosPtr(d.DeliveredAt),
		formatSQLiteTimeMicros(updatedAt),
		d.ID, domain.WebhookDeliveryStatusInFlight, leaseToken,
	)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (w *webhookStore) ReleaseDeliveryLease(ctx context.Context, id, leaseToken, fallbackStatus string, nextAttemptAt, now time.Time) (bool, error) {
	if leaseToken == "" {
		return false, errors.New("sqlite: leaseToken must not be empty")
	}
	if fallbackStatus != domain.WebhookDeliveryStatusPending && fallbackStatus != domain.WebhookDeliveryStatusFailed {
		return false, fmt.Errorf("sqlite: invalid release fallback status %q", fallbackStatus)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if nextAttemptAt.IsZero() {
		nextAttemptAt = now
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := w.writer(qctx).ExecContext(qctx, `
		UPDATE webhook_deliveries
		SET status = ?, next_attempt_at = ?, lease_token = '', lease_expires_at = NULL, updated_at = ?
		WHERE id = ? AND status = ? AND lease_token = ?
	`,
		fallbackStatus, formatSQLiteTimeMicros(nextAttemptAt), formatSQLiteTimeMicros(now),
		id, domain.WebhookDeliveryStatusInFlight, leaseToken,
	)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (w *webhookStore) ReplayDeliveryAtomic(ctx context.Context, siteID, webhookID, deliveryID string, now time.Time) (*domain.WebhookDelivery, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatSQLiteTimeMicros(now)

	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	var replayed *domain.WebhookDelivery
	err := w.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var (
			webhookURL string
			enabledInt int
		)
		if err := tx.QueryRowContext(txCtx, `
			SELECT url, enabled
			FROM webhooks
			WHERE site_id = ? AND id = ?
		`, siteID, webhookID).Scan(&webhookURL, &enabledInt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrWebhookNotFound
			}
			return mapSQLiteErr(err)
		}
		if enabledInt == 0 {
			return store.ErrWebhookDisabled
		}

		res, err := tx.ExecContext(txCtx, `
			UPDATE webhook_deliveries
			SET request_url = ?,
			    status = ?,
			    http_status = 0,
			    attempts = 0,
			    last_error = '',
			    delivered_at = NULL,
			    lease_token = '',
			    lease_expires_at = NULL,
			    next_attempt_at = ?,
			    updated_at = ?
			WHERE id = ? AND webhook_id = ? AND status IN (?, ?)
		`,
			webhookURL, domain.WebhookDeliveryStatusPending, nowStr, nowStr,
			deliveryID, webhookID, domain.WebhookDeliveryStatusFailed, domain.WebhookDeliveryStatusDeadLetter,
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			var curStatus string
			checkErr := tx.QueryRowContext(txCtx, `
				SELECT status FROM webhook_deliveries WHERE id = ? AND webhook_id = ?
			`, deliveryID, webhookID).Scan(&curStatus)
			if checkErr == nil {
				return fmt.Errorf("%w: delivery status %q is not replayable", store.ErrConflict, curStatus)
			}
			if errors.Is(checkErr, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return mapSQLiteErr(checkErr)
		}

		scanned, err := scanWebhookDelivery(tx.QueryRowContext(txCtx, `
			SELECT `+webhookDeliverySelectCols+`
			FROM webhook_deliveries
			WHERE id = ? AND webhook_id = ?
		`, deliveryID, webhookID))
		if err != nil {
			return err
		}
		replayed = scanned
		return nil
	})
	if err != nil {
		return nil, err
	}
	return replayed, nil
}

func (w *webhookStore) PruneDeliveries(ctx context.Context, olderThan time.Time, limit int) (int64, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := w.writer(qctx).ExecContext(qctx, `
		DELETE FROM webhook_deliveries
		WHERE id IN (
			SELECT id
			FROM webhook_deliveries
			WHERE status IN (?, ?) AND updated_at <= ?
			ORDER BY updated_at ASC, id ASC
			LIMIT ?
		)
	`, domain.WebhookDeliveryStatusDelivered, domain.WebhookDeliveryStatusDeadLetter, formatSQLiteTimeMicros(olderThan), limit)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return res.RowsAffected()
}

func scanWebhookDelivery(scanner rowScanner) (*domain.WebhookDelivery, error) {
	var (
		d              domain.WebhookDelivery
		payload        string
		nextAttemptAt  string
		deliveredAt    sql.NullString
		createdAt      string
		leaseExpiresAt sql.NullString
		updatedAt      string
	)
	if err := scanner.Scan(
		&d.ID, &d.WebhookID, &d.OutboxEventID, &d.EventType, &d.RequestURL, &payload,
		&d.Status, &d.HTTPStatus, &d.Attempts, &d.MaxAttempts, &nextAttemptAt, &d.LastError,
		&deliveredAt, &createdAt,
		&d.LeaseToken, &leaseExpiresAt, &updatedAt,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}
	d.Payload = json.RawMessage(payload)
	var err error
	if d.NextAttemptAt, err = parseSQLiteTime(nextAttemptAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse webhook_delivery next_attempt_at: %w", err)
	}
	if d.DeliveredAt, err = parseSQLiteNullTime(deliveredAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse webhook_delivery delivered_at: %w", err)
	}
	if d.CreatedAt, err = parseSQLiteTime(createdAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse webhook_delivery created_at: %w", err)
	}
	if d.LeaseExpiresAt, err = parseSQLiteNullTime(leaseExpiresAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse webhook_delivery lease_expires_at: %w", err)
	}
	if updatedAt != "" {
		if d.UpdatedAt, err = parseSQLiteTime(updatedAt); err != nil {
			return nil, fmt.Errorf("sqlite: parse webhook_delivery updated_at: %w", err)
		}
	}
	d.Normalize()
	return &d, nil
}

// --- OutboxStore ---

type outboxStore struct {
	dbPools
}

const outboxSelectCols = `
	id, site_id, event_type, resource_type, resource_id, payload, surrogate_keys,
	status, attempts, next_attempt_at, last_error, created_at, processed_at,
	lease_holder, lease_token, lease_expires_at
`

func insertOutboxEventTx(ctx context.Context, tx *sql.Tx, ev *domain.OutboxEvent) error {
	if ev == nil {
		return nil
	}
	ev.Normalize()
	if !domain.IsValidOutboxStatus(ev.Status) {
		return fmt.Errorf("sqlite: invalid outbox status %q", ev.Status)
	}
	keysJSON, err := json.Marshal(ev.SurrogateKeys)
	if err != nil {
		return fmt.Errorf("sqlite: marshal outbox surrogate_keys: %w", err)
	}
	createdAt := ev.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	nextAt := ev.NextAttemptAt
	if nextAt.IsZero() {
		nextAt = createdAt
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO outbox_events (
			id, site_id, event_type, resource_type, resource_id, payload, surrogate_keys,
			status, attempts, next_attempt_at, last_error, created_at, processed_at,
			lease_holder, lease_token, lease_expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		ev.ID, ev.SiteID, ev.EventType, ev.ResourceType, ev.ResourceID, string(ev.Payload), string(keysJSON),
		ev.Status, ev.Attempts, formatSQLiteTimeMicros(nextAt), ev.LastError,
		formatSQLiteTimeMicros(createdAt), formatSQLiteTimeMicrosPtr(ev.ProcessedAt),
		ev.LeaseHolder, ev.LeaseToken, formatSQLiteTimeMicrosPtr(ev.LeaseExpiresAt),
	)
	return mapSQLiteErr(err)
}

func (o *outboxStore) Create(ctx context.Context, ev *domain.OutboxEvent) error {
	if ev == nil {
		return errors.New("sqlite: outbox event must not be nil")
	}
	ev.Normalize()
	if !domain.IsValidOutboxStatus(ev.Status) {
		return fmt.Errorf("sqlite: invalid outbox status %q", ev.Status)
	}
	keysJSON, err := json.Marshal(ev.SurrogateKeys)
	if err != nil {
		return fmt.Errorf("sqlite: marshal outbox surrogate_keys: %w", err)
	}
	createdAt := ev.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	nextAt := ev.NextAttemptAt
	if nextAt.IsZero() {
		nextAt = createdAt
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	_, err = o.writer(qctx).ExecContext(qctx, `
		INSERT INTO outbox_events (
			id, site_id, event_type, resource_type, resource_id, payload, surrogate_keys,
			status, attempts, next_attempt_at, last_error, created_at, processed_at,
			lease_holder, lease_token, lease_expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		ev.ID, ev.SiteID, ev.EventType, ev.ResourceType, ev.ResourceID, string(ev.Payload), string(keysJSON),
		ev.Status, ev.Attempts, formatSQLiteTimeMicros(nextAt), ev.LastError,
		formatSQLiteTimeMicros(createdAt), formatSQLiteTimeMicrosPtr(ev.ProcessedAt),
		ev.LeaseHolder, ev.LeaseToken, formatSQLiteTimeMicrosPtr(ev.LeaseExpiresAt),
	)
	return mapSQLiteErr(err)
}

func (o *outboxStore) ListDue(ctx context.Context, now time.Time, limit int) ([]domain.OutboxEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	rows, err := o.reader(qctx).QueryContext(qctx, `
		SELECT `+outboxSelectCols+`
		FROM outbox_events
		WHERE status IN (?, ?) AND next_attempt_at <= ?
		ORDER BY next_attempt_at ASC, id ASC
		LIMIT ?
	`, domain.OutboxStatusPending, domain.OutboxStatusFailed, formatSQLiteTimeMicros(now), limit)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.OutboxEvent, 0)
	for rows.Next() {
		ev, err := scanOutboxEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ev)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (o *outboxStore) ClaimDue(ctx context.Context, holderID string, now time.Time, leaseTTL time.Duration, limit int) ([]domain.OutboxEvent, error) {
	if holderID == "" {
		return nil, errors.New("sqlite: holderID must not be empty")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := truncMicros(now)
	nowStr := formatSQLiteTime(nowUTC)
	expStr := formatSQLiteTime(truncMicros(nowUTC.Add(leaseTTL)))
	leaseToken := domain.NewID()

	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	out := []domain.OutboxEvent{}
	err := o.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		type candidate struct {
			id       string
			status   string
			attempts int
		}
		rows, err := tx.QueryContext(txCtx, `
			SELECT id, status, attempts
			FROM outbox_events
			WHERE (status IN (?, ?) AND next_attempt_at <= ?)
			   OR (status = ? AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
			ORDER BY next_attempt_at ASC, id ASC
			LIMIT ?
		`,
			domain.OutboxStatusPending, domain.OutboxStatusFailed, nowStr,
			domain.OutboxStatusProcessing, nowStr,
			limit,
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		candidates := make([]candidate, 0, limit)
		for rows.Next() {
			var c candidate
			if err := rows.Scan(&c.id, &c.status, &c.attempts); err != nil {
				_ = rows.Close()
				return mapSQLiteErr(err)
			}
			candidates = append(candidates, c)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return mapSQLiteErr(err)
		}
		_ = rows.Close()

		if len(candidates) == 0 {
			return nil
		}

		claimedIDs := make([]string, 0, len(candidates))
		for _, c := range candidates {
			if c.status == domain.OutboxStatusProcessing {
				if c.attempts+1 >= store.DefaultOutboxMaxAttempts {
					if _, err := tx.ExecContext(txCtx, `
						UPDATE outbox_events
						SET status = ?, attempts = attempts + 1, last_error = ?, processed_at = ?,
						    lease_holder = '', lease_token = '', lease_expires_at = NULL
						WHERE id = ? AND status = ? AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
					`,
						domain.OutboxStatusDeadLetter, "outbox lease expired after max attempts", nowStr,
						c.id, domain.OutboxStatusProcessing, nowStr,
					); err != nil {
						return mapSQLiteErr(err)
					}
					continue
				}
				res, err := tx.ExecContext(txCtx, `
					UPDATE outbox_events
					SET status = ?, attempts = attempts + 1, lease_holder = ?, lease_token = ?, lease_expires_at = ?
					WHERE id = ? AND status = ? AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
				`,
					domain.OutboxStatusProcessing, holderID, leaseToken, expStr,
					c.id, domain.OutboxStatusProcessing, nowStr,
				)
				if err != nil {
					return mapSQLiteErr(err)
				}
				affected, err := res.RowsAffected()
				if err != nil {
					return err
				}
				if affected > 0 {
					claimedIDs = append(claimedIDs, c.id)
				}
				continue
			}

			res, err := tx.ExecContext(txCtx, `
				UPDATE outbox_events
				SET status = ?, lease_holder = ?, lease_token = ?, lease_expires_at = ?
				WHERE id = ? AND status IN (?, ?) AND next_attempt_at <= ?
			`,
				domain.OutboxStatusProcessing, holderID, leaseToken, expStr,
				c.id, domain.OutboxStatusPending, domain.OutboxStatusFailed, nowStr,
			)
			if err != nil {
				return mapSQLiteErr(err)
			}
			affected, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if affected > 0 {
				claimedIDs = append(claimedIDs, c.id)
			}
		}

		if len(claimedIDs) == 0 {
			return nil
		}

		placeholders := make([]string, len(claimedIDs))
		args := make([]any, len(claimedIDs))
		for i, id := range claimedIDs {
			placeholders[i] = "?"
			args[i] = id
		}
		//nolint:gosec // placeholders are strictly '?' literals and outboxSelectCols is a static constant
		selRows, err := tx.QueryContext(txCtx, `
			SELECT `+outboxSelectCols+`
			FROM outbox_events
			WHERE id IN (`+strings.Join(placeholders, ",")+`)
			ORDER BY next_attempt_at ASC, id ASC
		`, args...)
		if err != nil {
			return mapSQLiteErr(err)
		}
		out = make([]domain.OutboxEvent, 0, len(claimedIDs))
		for selRows.Next() {
			ev, err := scanOutboxEvent(selRows)
			if err != nil {
				_ = selRows.Close()
				return err
			}
			out = append(out, *ev)
		}
		if err := selRows.Err(); err != nil {
			_ = selRows.Close()
			return mapSQLiteErr(err)
		}
		_ = selRows.Close()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (o *outboxStore) MarkProcessed(ctx context.Context, id string, processedAt time.Time) error {
	if processedAt.IsZero() {
		processedAt = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	return o.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(txCtx, `
			UPDATE outbox_events
			SET status = ?, attempts = attempts + 1, last_error = '', processed_at = ?,
			    lease_holder = '', lease_token = '', lease_expires_at = NULL
			WHERE id = ? AND status IN (?, ?, ?)
		`,
			domain.OutboxStatusProcessed, formatSQLiteTimeMicros(processedAt),
			id, domain.OutboxStatusPending, domain.OutboxStatusProcessing, domain.OutboxStatusFailed,
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			var curStatus string
			checkErr := tx.QueryRowContext(txCtx, `SELECT status FROM outbox_events WHERE id = ?`, id).Scan(&curStatus)
			if checkErr == nil {
				return fmt.Errorf("%w: outbox event status %q cannot transition to processed", store.ErrConflict, curStatus)
			}
			if errors.Is(checkErr, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return mapSQLiteErr(checkErr)
		}
		return nil
	})
}

func (o *outboxStore) MarkProcessedWithLease(ctx context.Context, id, leaseToken string, processedAt time.Time) (bool, error) {
	if leaseToken == "" {
		return false, errors.New("sqlite: leaseToken must not be empty")
	}
	if processedAt.IsZero() {
		processedAt = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := o.writer(qctx).ExecContext(qctx, `
		UPDATE outbox_events
		SET status = ?, attempts = attempts + 1, last_error = '', processed_at = ?,
		    lease_holder = '', lease_token = '', lease_expires_at = NULL
		WHERE id = ? AND status = ? AND lease_token = ?
	`,
		domain.OutboxStatusProcessed, formatSQLiteTimeMicros(processedAt),
		id, domain.OutboxStatusProcessing, leaseToken,
	)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (o *outboxStore) MarkFailed(ctx context.Context, id string, attempts int, nextAttemptAt time.Time, lastError string, terminal bool) error {
	status := domain.OutboxStatusFailed
	var processedAt any
	if terminal {
		status = domain.OutboxStatusDeadLetter
		processedAt = formatSQLiteTimeMicros(time.Now().UTC())
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	return o.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(txCtx, `
			UPDATE outbox_events
			SET status = ?, attempts = ?, next_attempt_at = ?, last_error = ?, processed_at = ?,
			    lease_holder = '', lease_token = '', lease_expires_at = NULL
			WHERE id = ? AND status IN (?, ?, ?)
		`,
			status, attempts, formatSQLiteTimeMicros(nextAttemptAt), lastError, processedAt,
			id, domain.OutboxStatusPending, domain.OutboxStatusProcessing, domain.OutboxStatusFailed,
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			var curStatus string
			checkErr := tx.QueryRowContext(txCtx, `SELECT status FROM outbox_events WHERE id = ?`, id).Scan(&curStatus)
			if checkErr == nil {
				return fmt.Errorf("%w: outbox event status %q cannot transition to %q", store.ErrConflict, curStatus, status)
			}
			if errors.Is(checkErr, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return mapSQLiteErr(checkErr)
		}
		return nil
	})
}

func (o *outboxStore) MarkFailedWithLease(ctx context.Context, id, leaseToken string, attempts int, nextAttemptAt time.Time, lastError string, terminal bool, now time.Time) (bool, error) {
	if leaseToken == "" {
		return false, errors.New("sqlite: leaseToken must not be empty")
	}
	status := domain.OutboxStatusFailed
	var processedAt any
	if terminal {
		status = domain.OutboxStatusDeadLetter
		if now.IsZero() {
			now = time.Now().UTC()
		}
		processedAt = formatSQLiteTimeMicros(now)
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := o.writer(qctx).ExecContext(qctx, `
		UPDATE outbox_events
		SET status = ?, attempts = ?, next_attempt_at = ?, last_error = ?, processed_at = ?,
		    lease_holder = '', lease_token = '', lease_expires_at = NULL
		WHERE id = ? AND status = ? AND lease_token = ?
	`,
		status, attempts, formatSQLiteTimeMicros(nextAttemptAt), lastError, processedAt,
		id, domain.OutboxStatusProcessing, leaseToken,
	)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (o *outboxStore) ReleaseLease(ctx context.Context, id, leaseToken, fallbackStatus string, nextAttemptAt time.Time) (bool, error) {
	if leaseToken == "" {
		return false, errors.New("sqlite: leaseToken must not be empty")
	}
	if fallbackStatus != domain.OutboxStatusPending && fallbackStatus != domain.OutboxStatusFailed {
		return false, fmt.Errorf("sqlite: invalid release fallback status %q", fallbackStatus)
	}
	if nextAttemptAt.IsZero() {
		nextAttemptAt = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := o.writer(qctx).ExecContext(qctx, `
		UPDATE outbox_events
		SET status = ?, next_attempt_at = ?, lease_holder = '', lease_token = '', lease_expires_at = NULL
		WHERE id = ? AND status = ? AND lease_token = ?
	`,
		fallbackStatus, formatSQLiteTimeMicros(nextAttemptAt),
		id, domain.OutboxStatusProcessing, leaseToken,
	)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (o *outboxStore) PruneCompleted(ctx context.Context, olderThan time.Time, limit int) (int64, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := o.writer(qctx).ExecContext(qctx, `
		DELETE FROM outbox_events
		WHERE id IN (
			SELECT id
			FROM outbox_events
			WHERE status IN (?, ?) AND processed_at IS NOT NULL AND processed_at <= ?
			ORDER BY processed_at ASC, id ASC
			LIMIT ?
		)
	`, domain.OutboxStatusProcessed, domain.OutboxStatusDeadLetter, formatSQLiteTimeMicros(olderThan), limit)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return res.RowsAffected()
}

func scanOutboxEvent(scanner rowScanner) (*domain.OutboxEvent, error) {
	var (
		ev             domain.OutboxEvent
		payload        string
		keysJSON       string
		nextAttemptAt  string
		createdAt      string
		processedAt    sql.NullString
		leaseExpiresAt sql.NullString
	)
	if err := scanner.Scan(
		&ev.ID, &ev.SiteID, &ev.EventType, &ev.ResourceType, &ev.ResourceID,
		&payload, &keysJSON, &ev.Status, &ev.Attempts, &nextAttemptAt, &ev.LastError,
		&createdAt, &processedAt,
		&ev.LeaseHolder, &ev.LeaseToken, &leaseExpiresAt,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}
	ev.Payload = json.RawMessage(payload)
	if err := json.Unmarshal([]byte(keysJSON), &ev.SurrogateKeys); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal outbox surrogate_keys: %w", err)
	}
	var err error
	if ev.NextAttemptAt, err = parseSQLiteTime(nextAttemptAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse outbox next_attempt_at: %w", err)
	}
	if ev.CreatedAt, err = parseSQLiteTime(createdAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse outbox created_at: %w", err)
	}
	if ev.ProcessedAt, err = parseSQLiteNullTime(processedAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse outbox processed_at: %w", err)
	}
	if ev.LeaseExpiresAt, err = parseSQLiteNullTime(leaseExpiresAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse outbox lease_expires_at: %w", err)
	}
	ev.Normalize()
	return &ev, nil
}

// --- LeaseStore ---

type leaseStore struct {
	dbPools
}

func (l *leaseStore) Acquire(ctx context.Context, leaseName, holderID string, now time.Time, ttl time.Duration) (bool, error) {
	if leaseName == "" || holderID == "" {
		return false, errors.New("sqlite: leaseName and holderID must not be empty")
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := truncMicros(now)
	nowStr := formatSQLiteTime(nowUTC)
	expStr := formatSQLiteTime(truncMicros(nowUTC.Add(ttl)))

	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	var acquired bool
	err := l.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(txCtx, `
			INSERT INTO worker_leases (lease_name, holder_id, expires_at, updated_at)
			VALUES (?, ?, ?, ?)
			ON CONFLICT (lease_name) DO UPDATE
			SET holder_id = excluded.holder_id,
			    expires_at = excluded.expires_at,
			    updated_at = excluded.updated_at
			WHERE worker_leases.holder_id = excluded.holder_id
			   OR worker_leases.expires_at <= ?
		`, leaseName, holderID, expStr, nowStr, nowStr)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		acquired = affected > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	return acquired, nil
}

func (l *leaseStore) Renew(ctx context.Context, leaseName, holderID string, now time.Time, ttl time.Duration) (bool, error) {
	if leaseName == "" || holderID == "" {
		return false, errors.New("sqlite: leaseName and holderID must not be empty")
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := truncMicros(now)
	nowStr := formatSQLiteTime(nowUTC)
	expStr := formatSQLiteTime(truncMicros(nowUTC.Add(ttl)))

	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	res, err := l.writer(qctx).ExecContext(qctx, `
		UPDATE worker_leases
		SET expires_at = ?, updated_at = ?
		WHERE lease_name = ? AND holder_id = ? AND expires_at > ?
	`, expStr, nowStr, leaseName, holderID, nowStr)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (l *leaseStore) Release(ctx context.Context, leaseName, holderID string) error {
	qctx, cancel := withDefaultTimeout(ctx, outboxDefaultQueryTimeout)
	defer cancel()

	_, err := l.writer(qctx).ExecContext(qctx, `
		DELETE FROM worker_leases WHERE lease_name = ? AND holder_id = ?
	`, leaseName, holderID)
	return mapSQLiteErr(err)
}
