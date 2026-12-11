package postgres

import (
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

func durationMillis(d time.Duration) int64 {
	ms := d.Milliseconds()
	if ms <= 0 {
		return 1
	}
	return ms
}

// --- WebhookStore ---

type webhookStore struct {
	pool *pgxpool.Pool
}

const pgWebhookSelectCols = `
	id, site_id, name, url, secret_encrypted, headers_encrypted, header_keys, payload_template, events, enabled, version, created_by, created_at, updated_at
`

const pgWebhookDeliverySelectCols = `
	id, webhook_id, outbox_event_id, event_type, request_url, payload,
	status, http_status, attempts, max_attempts, next_attempt_at, last_error, delivered_at, created_at,
	lease_token, lease_expires_at, updated_at
`

func (w *webhookStore) Create(ctx context.Context, wh *domain.Webhook) error {
	if wh == nil {
		return errors.New("postgres: webhook must not be nil")
	}
	wh.Normalize()
	eventsJSON, err := json.Marshal(wh.Events)
	if err != nil {
		return fmt.Errorf("postgres: marshal webhook events: %w", err)
	}
	headerKeysJSON, err := json.Marshal(wh.HeaderKeys)
	if err != nil {
		return fmt.Errorf("postgres: marshal webhook header keys: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = w.pool.Exec(qctx, `
		INSERT INTO webhooks (
			id, site_id, name, url, secret_encrypted, headers_encrypted, header_keys, payload_template, events, enabled, version, created_by, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9::jsonb, $10, $11, $12, $13, $14)
	`,
		wh.ID, wh.SiteID, wh.Name, wh.URL, wh.SecretEncrypted, wh.HeadersEncrypted, headerKeysJSON, wh.PayloadTemplate, eventsJSON,
		wh.Enabled, wh.Version, wh.CreatedBy, truncMicros(wh.CreatedAt), truncMicros(wh.UpdatedAt),
	)
	return mapPGErr(err)
}

func (w *webhookStore) GetByID(ctx context.Context, siteID, id string) (*domain.Webhook, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := w.pool.QueryRow(qctx, `
		SELECT `+pgWebhookSelectCols+`
		FROM webhooks
		WHERE site_id = $1 AND id = $2
	`, siteID, id)
	return scanPGWebhook(row)
}

func (w *webhookStore) GetByIDAnySite(ctx context.Context, id string) (*domain.Webhook, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := w.pool.QueryRow(qctx, `
		SELECT `+pgWebhookSelectCols+`
		FROM webhooks
		WHERE id = $1
	`, id)
	return scanPGWebhook(row)
}

func (w *webhookStore) ListBySite(ctx context.Context, siteID string) ([]domain.Webhook, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := w.pool.Query(qctx, `
		SELECT `+pgWebhookSelectCols+`
		FROM webhooks
		WHERE site_id = $1
		ORDER BY created_at DESC, id DESC
	`, siteID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.Webhook, 0)
	for rows.Next() {
		wh, err := scanPGWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *wh)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (w *webhookStore) ListAll(ctx context.Context) ([]domain.Webhook, error) {
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	rows, err := w.pool.Query(qctx, `
		SELECT `+pgWebhookSelectCols+`
		FROM webhooks
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.Webhook, 0)
	for rows.Next() {
		wh, err := scanPGWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *wh)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (w *webhookStore) RotateSecretEncrypted(ctx context.Context, id, expectedOldEnc, newEnc string, now time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := w.pool.Exec(qctx, `
		UPDATE webhooks
		SET secret_encrypted = $1, updated_at = $2
		WHERE id = $3 AND secret_encrypted = $4
	`, newEnc, now.UTC(), id, expectedOldEnc)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (w *webhookStore) RotateHeadersEncrypted(ctx context.Context, id, expectedOldEnc, newEnc string, now time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := w.pool.Exec(qctx, `
		UPDATE webhooks
		SET headers_encrypted = $1, updated_at = $2
		WHERE id = $3 AND headers_encrypted = $4
	`, newEnc, now.UTC(), id, expectedOldEnc)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (w *webhookStore) Update(ctx context.Context, wh *domain.Webhook) error {
	if wh == nil {
		return errors.New("postgres: webhook must not be nil")
	}
	wh.Normalize()
	eventsJSON, err := json.Marshal(wh.Events)
	if err != nil {
		return fmt.Errorf("postgres: marshal webhook events: %w", err)
	}
	headerKeysJSON, err := json.Marshal(wh.HeaderKeys)
	if err != nil {
		return fmt.Errorf("postgres: marshal webhook header keys: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := w.pool.Exec(qctx, `
		UPDATE webhooks
		SET name = $1, url = $2, secret_encrypted = $3, headers_encrypted = $4, header_keys = $5::jsonb, payload_template = $6, events = $7::jsonb, enabled = $8, version = version + 1, updated_at = $9
		WHERE site_id = $10 AND id = $11
	`,
		wh.Name, wh.URL, wh.SecretEncrypted, wh.HeadersEncrypted, headerKeysJSON, wh.PayloadTemplate, eventsJSON, wh.Enabled,
		truncMicros(wh.UpdatedAt), wh.SiteID, wh.ID,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	wh.Version++
	return nil
}

func (w *webhookStore) UpdateWithVersion(ctx context.Context, wh *domain.Webhook, expectedVersion int64) error {
	if wh == nil {
		return errors.New("postgres: webhook must not be nil")
	}
	if expectedVersion <= 0 {
		return store.ErrVersionConflict
	}
	wh.Normalize()
	eventsJSON, err := json.Marshal(wh.Events)
	if err != nil {
		return fmt.Errorf("postgres: marshal webhook events: %w", err)
	}
	headerKeysJSON, err := json.Marshal(wh.HeaderKeys)
	if err != nil {
		return fmt.Errorf("postgres: marshal webhook header keys: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := w.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin update webhook tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	tag, err := tx.Exec(qctx, `
		UPDATE webhooks
		SET name = $1, url = $2, secret_encrypted = $3, headers_encrypted = $4, header_keys = $5::jsonb, payload_template = $6, events = $7::jsonb, enabled = $8, version = version + 1, updated_at = $9
		WHERE site_id = $10 AND id = $11 AND version = $12
	`,
		wh.Name, wh.URL, wh.SecretEncrypted, wh.HeadersEncrypted, headerKeysJSON, wh.PayloadTemplate, eventsJSON, wh.Enabled,
		truncMicros(wh.UpdatedAt), wh.SiteID, wh.ID, expectedVersion,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		var exists int
		checkErr := tx.QueryRow(qctx, `SELECT 1 FROM webhooks WHERE site_id = $1 AND id = $2`, wh.SiteID, wh.ID).Scan(&exists)
		if checkErr == nil {
			return store.ErrVersionConflict
		}
		if errors.Is(checkErr, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		return mapPGErr(checkErr)
	}
	if err := tx.Commit(qctx); err != nil {
		return fmt.Errorf("postgres: commit update webhook tx: %w", err)
	}
	wh.Version = expectedVersion + 1
	return nil
}

func (w *webhookStore) Delete(ctx context.Context, siteID, id string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := w.pool.Exec(qctx, `DELETE FROM webhooks WHERE site_id = $1 AND id = $2`, siteID, id)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func scanPGWebhook(row pgx.Row) (*domain.Webhook, error) {
	var (
		wh             domain.Webhook
		headerKeysJSON []byte
		eventsJSON     []byte
	)
	if err := row.Scan(
		&wh.ID, &wh.SiteID, &wh.Name, &wh.URL, &wh.SecretEncrypted,
		&wh.HeadersEncrypted, &headerKeysJSON, &wh.PayloadTemplate,
		&eventsJSON, &wh.Enabled, &wh.Version, &wh.CreatedBy, &wh.CreatedAt, &wh.UpdatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	if len(headerKeysJSON) > 0 {
		if err := json.Unmarshal(headerKeysJSON, &wh.HeaderKeys); err != nil {
			return nil, fmt.Errorf("postgres: unmarshal webhook header keys: %w", err)
		}
	}
	if err := json.Unmarshal(eventsJSON, &wh.Events); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal webhook events: %w", err)
	}
	wh.CreatedAt = truncMicros(wh.CreatedAt)
	wh.UpdatedAt = truncMicros(wh.UpdatedAt)
	wh.Normalize()
	return &wh, nil
}

func (w *webhookStore) CreateDelivery(ctx context.Context, d *domain.WebhookDelivery) error {
	_, err := w.CreateDeliveryIfNew(ctx, d)
	return err
}

func (w *webhookStore) CreateDeliveryIfNew(ctx context.Context, d *domain.WebhookDelivery) (bool, error) {
	if d == nil {
		return false, errors.New("postgres: webhook delivery must not be nil")
	}
	d.Normalize()
	if !domain.IsValidWebhookDeliveryStatus(d.Status) {
		return false, fmt.Errorf("postgres: invalid webhook delivery status %q", d.Status)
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
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := w.pool.Exec(qctx, `
		INSERT INTO webhook_deliveries (
			id, webhook_id, outbox_event_id, event_type, request_url, payload,
			status, http_status, attempts, max_attempts, next_attempt_at, last_error, delivered_at, created_at,
			lease_token, lease_expires_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
		ON CONFLICT (webhook_id, outbox_event_id) DO NOTHING
	`,
		d.ID, d.WebhookID, d.OutboxEventID, d.EventType, d.RequestURL, []byte(d.Payload),
		d.Status, d.HTTPStatus, d.Attempts, d.MaxAttempts, truncMicros(nextAt),
		d.LastError, truncMicrosPtr(d.DeliveredAt), truncMicros(createdAt),
		d.LeaseToken, truncMicrosPtr(d.LeaseExpiresAt), truncMicros(updatedAt),
	)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (w *webhookStore) GetDeliveryByID(ctx context.Context, webhookID, deliveryID string) (*domain.WebhookDelivery, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := w.pool.QueryRow(qctx, `
		SELECT `+pgWebhookDeliverySelectCols+`
		FROM webhook_deliveries
		WHERE webhook_id = $1 AND id = $2
	`, webhookID, deliveryID)
	return scanPGWebhookDelivery(row)
}

func (w *webhookStore) ListDeliveries(ctx context.Context, query store.WebhookDeliveryListQuery) (store.WebhookDeliveryListResult, error) {
	limit := query.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}

	var b pgArgBuilder
	conds := []string{"webhook_id = " + b.add(query.WebhookID)}
	if strings.TrimSpace(query.Status) != "" {
		conds = append(conds, "status = "+b.add(strings.TrimSpace(query.Status)))
	}
	if query.Cursor != nil {
		curTime, err := time.Parse(time.RFC3339Nano, query.Cursor.CreatedAt)
		if err != nil {
			return store.WebhookDeliveryListResult{}, fmt.Errorf("%w: invalid webhook delivery cursor timestamp: %v", store.ErrInvalidCursor, err)
		}
		pTS := b.add(truncMicros(curTime))
		pID := b.add(query.Cursor.ID)
		conds = append(conds, fmt.Sprintf("(created_at < %s OR (created_at = %s AND id < %s))", pTS, pTS, pID))
	}
	pLim := b.add(limit + 1)

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := w.pool.Query(qctx, `
		SELECT `+pgWebhookDeliverySelectCols+`
		FROM webhook_deliveries
		WHERE `+strings.Join(conds, " AND ")+`
		ORDER BY created_at DESC, id DESC
		LIMIT `+pLim, b.args...)
	if err != nil {
		return store.WebhookDeliveryListResult{}, mapPGErr(err)
	}
	defer rows.Close()

	items := make([]domain.WebhookDelivery, 0, limit+1)
	for rows.Next() {
		d, err := scanPGWebhookDelivery(rows)
		if err != nil {
			return store.WebhookDeliveryListResult{}, err
		}
		items = append(items, *d)
	}
	if err := rows.Err(); err != nil {
		return store.WebhookDeliveryListResult{}, mapPGErr(err)
	}

	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}
	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = store.EncodeWebhookDeliveryCursor(store.WebhookDeliveryCursor{
			CreatedAt: truncMicros(last.CreatedAt).Format(time.RFC3339Nano),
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
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := w.pool.Query(qctx, `
		SELECT `+pgWebhookDeliverySelectCols+`
		FROM webhook_deliveries
		WHERE status IN ($1, $2) AND next_attempt_at <= $3
		ORDER BY next_attempt_at ASC, id ASC
		LIMIT $4
	`, domain.WebhookDeliveryStatusPending, domain.WebhookDeliveryStatusFailed, truncMicros(now), limit)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.WebhookDelivery, 0)
	for rows.Next() {
		d, err := scanPGWebhookDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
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
	leaseToken := domain.NewID()

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var (
		rows pgx.Rows
		err  error
	)
	if now.IsZero() {
		rows, err = w.pool.Query(qctx, `
			WITH due AS (
				SELECT id, status, attempts, max_attempts
				FROM webhook_deliveries
				WHERE (status IN ($1, $2) AND next_attempt_at <= NOW())
				   OR (status = $3 AND lease_expires_at IS NOT NULL AND lease_expires_at <= NOW())
				ORDER BY next_attempt_at ASC, id ASC
				LIMIT $4
				FOR UPDATE SKIP LOCKED
			),
			updated AS (
				UPDATE webhook_deliveries d
				SET status = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= (CASE WHEN due.max_attempts > 0 THEN due.max_attempts ELSE $7 END) THEN $8
						ELSE $3
					END,
				    attempts = CASE
						WHEN due.status = $3 THEN d.attempts + 1
						ELSE d.attempts
					END,
				    last_error = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= (CASE WHEN due.max_attempts > 0 THEN due.max_attempts ELSE $7 END) THEN 'delivery lease expired after max attempts'
						ELSE d.last_error
					END,
				    lease_token = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= (CASE WHEN due.max_attempts > 0 THEN due.max_attempts ELSE $7 END) THEN ''
						ELSE $5
					END,
				    lease_expires_at = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= (CASE WHEN due.max_attempts > 0 THEN due.max_attempts ELSE $7 END) THEN NULL
						ELSE NOW() + ($6::bigint * INTERVAL '1 millisecond')
					END,
				    updated_at = NOW()
				FROM due
				WHERE d.id = due.id
				RETURNING d.id, d.webhook_id, d.outbox_event_id, d.event_type, d.request_url, d.payload,
				          d.status, d.http_status, d.attempts, d.max_attempts, d.next_attempt_at, d.last_error, d.delivered_at, d.created_at,
				          d.lease_token, d.lease_expires_at, d.updated_at
			)
			SELECT id, webhook_id, outbox_event_id, event_type, request_url, payload,
			       status, http_status, attempts, max_attempts, next_attempt_at, last_error, delivered_at, created_at,
			       lease_token, lease_expires_at, updated_at
			FROM updated
			WHERE status = $3
		`,
			domain.WebhookDeliveryStatusPending, domain.WebhookDeliveryStatusFailed,
			domain.WebhookDeliveryStatusInFlight, limit, leaseToken, durationMillis(leaseTTL),
			domain.DefaultWebhookMaxAttempts, domain.WebhookDeliveryStatusDeadLetter,
		)
	} else {
		nowUTC := truncMicros(now)
		expUTC := truncMicros(nowUTC.Add(leaseTTL))
		rows, err = w.pool.Query(qctx, `
			WITH due AS (
				SELECT id, status, attempts, max_attempts
				FROM webhook_deliveries
				WHERE (status IN ($1, $2) AND next_attempt_at <= $4)
				   OR (status = $3 AND lease_expires_at IS NOT NULL AND lease_expires_at <= $4)
				ORDER BY next_attempt_at ASC, id ASC
				LIMIT $5
				FOR UPDATE SKIP LOCKED
			),
			updated AS (
				UPDATE webhook_deliveries d
				SET status = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= (CASE WHEN due.max_attempts > 0 THEN due.max_attempts ELSE $8 END) THEN $9
						ELSE $3
					END,
				    attempts = CASE
						WHEN due.status = $3 THEN d.attempts + 1
						ELSE d.attempts
					END,
				    last_error = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= (CASE WHEN due.max_attempts > 0 THEN due.max_attempts ELSE $8 END) THEN 'delivery lease expired after max attempts'
						ELSE d.last_error
					END,
				    lease_token = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= (CASE WHEN due.max_attempts > 0 THEN due.max_attempts ELSE $8 END) THEN ''
						ELSE $6
					END,
				    lease_expires_at = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= (CASE WHEN due.max_attempts > 0 THEN due.max_attempts ELSE $8 END) THEN NULL
						ELSE $7::timestamptz
					END,
				    updated_at = $4::timestamptz
				FROM due
				WHERE d.id = due.id
				RETURNING d.id, d.webhook_id, d.outbox_event_id, d.event_type, d.request_url, d.payload,
				          d.status, d.http_status, d.attempts, d.max_attempts, d.next_attempt_at, d.last_error, d.delivered_at, d.created_at,
				          d.lease_token, d.lease_expires_at, d.updated_at
			)
			SELECT id, webhook_id, outbox_event_id, event_type, request_url, payload,
			       status, http_status, attempts, max_attempts, next_attempt_at, last_error, delivered_at, created_at,
			       lease_token, lease_expires_at, updated_at
			FROM updated
			WHERE status = $3
		`,
			domain.WebhookDeliveryStatusPending, domain.WebhookDeliveryStatusFailed,
			domain.WebhookDeliveryStatusInFlight, nowUTC, limit, leaseToken, expUTC,
			domain.DefaultWebhookMaxAttempts, domain.WebhookDeliveryStatusDeadLetter,
		)
	}
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.WebhookDelivery, 0)
	for rows.Next() {
		d, err := scanPGWebhookDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].NextAttemptAt.Equal(out[j].NextAttemptAt) {
			return out[i].NextAttemptAt.Before(out[j].NextAttemptAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (w *webhookStore) UpdateDelivery(ctx context.Context, d *domain.WebhookDelivery) error {
	if d == nil {
		return errors.New("postgres: webhook delivery must not be nil")
	}
	d.Normalize()
	if !domain.IsValidWebhookDeliveryStatus(d.Status) {
		return fmt.Errorf("postgres: invalid webhook delivery status %q", d.Status)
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
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := w.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin update delivery tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	tag, err := tx.Exec(qctx, `
		UPDATE webhook_deliveries
		SET status = $1, http_status = $2, attempts = $3, max_attempts = $4,
		    next_attempt_at = $5, last_error = $6, delivered_at = $7,
		    lease_token = $8, lease_expires_at = $9, updated_at = $10
		WHERE id = $11 AND status != $12
	`,
		d.Status, d.HTTPStatus, d.Attempts, d.MaxAttempts,
		truncMicros(d.NextAttemptAt), d.LastError, truncMicrosPtr(d.DeliveredAt),
		leaseToken, truncMicrosPtr(leaseExpiresAt), truncMicros(updatedAt),
		d.ID, domain.WebhookDeliveryStatusDelivered,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		var curStatus string
		checkErr := tx.QueryRow(qctx, `SELECT status FROM webhook_deliveries WHERE id = $1`, d.ID).Scan(&curStatus)
		if checkErr == nil {
			return fmt.Errorf("%w: delivery status %q cannot transition to %q", store.ErrConflict, curStatus, d.Status)
		}
		if errors.Is(checkErr, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		return mapPGErr(checkErr)
	}
	if err := tx.Commit(qctx); err != nil {
		return fmt.Errorf("postgres: commit update delivery tx: %w", err)
	}
	return nil
}

func (w *webhookStore) UpdateDeliveryIfMatch(ctx context.Context, d *domain.WebhookDelivery, expectedStatus string, expectedAttempts int) (bool, error) {
	if d == nil {
		return false, errors.New("postgres: webhook delivery must not be nil")
	}
	d.Normalize()
	if !domain.IsValidWebhookDeliveryStatus(d.Status) {
		return false, fmt.Errorf("postgres: invalid webhook delivery status %q", d.Status)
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
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := w.pool.Exec(qctx, `
		UPDATE webhook_deliveries
		SET request_url = $1, status = $2, http_status = $3, attempts = $4, max_attempts = $5,
		    next_attempt_at = $6, last_error = $7, delivered_at = $8,
		    lease_token = $9, lease_expires_at = $10, updated_at = $11
		WHERE id = $12 AND status = $13 AND attempts = $14
	`,
		d.RequestURL, d.Status, d.HTTPStatus, d.Attempts, d.MaxAttempts,
		truncMicros(d.NextAttemptAt), d.LastError, truncMicrosPtr(d.DeliveredAt),
		leaseToken, truncMicrosPtr(leaseExpiresAt), truncMicros(updatedAt),
		d.ID, expectedStatus, expectedAttempts,
	)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (w *webhookStore) CompleteDeliveryWithLease(ctx context.Context, d *domain.WebhookDelivery, leaseToken string) (bool, error) {
	if d == nil {
		return false, errors.New("postgres: webhook delivery must not be nil")
	}
	if leaseToken == "" {
		return false, errors.New("postgres: leaseToken must not be empty")
	}
	d.Normalize()
	if d.Status == domain.WebhookDeliveryStatusInFlight || !domain.CanTransitionWebhookDeliveryStatus(domain.WebhookDeliveryStatusInFlight, d.Status) {
		return false, fmt.Errorf("postgres: invalid completion transition in_flight -> %q", d.Status)
	}
	updatedAt := d.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := w.pool.Exec(qctx, `
		UPDATE webhook_deliveries
		SET request_url = $1, status = $2, http_status = $3, attempts = $4, max_attempts = $5,
		    next_attempt_at = $6, last_error = $7, delivered_at = $8,
		    lease_token = '', lease_expires_at = NULL, updated_at = $9
		WHERE id = $10 AND status = $11 AND lease_token = $12
	`,
		d.RequestURL, d.Status, d.HTTPStatus, d.Attempts, d.MaxAttempts,
		truncMicros(d.NextAttemptAt), d.LastError, truncMicrosPtr(d.DeliveredAt),
		truncMicros(updatedAt),
		d.ID, domain.WebhookDeliveryStatusInFlight, leaseToken,
	)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (w *webhookStore) ReleaseDeliveryLease(ctx context.Context, id, leaseToken, fallbackStatus string, nextAttemptAt, now time.Time) (bool, error) {
	if leaseToken == "" {
		return false, errors.New("postgres: leaseToken must not be empty")
	}
	if fallbackStatus != domain.WebhookDeliveryStatusPending && fallbackStatus != domain.WebhookDeliveryStatusFailed {
		return false, fmt.Errorf("postgres: invalid release fallback status %q", fallbackStatus)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if nextAttemptAt.IsZero() {
		nextAttemptAt = now
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := w.pool.Exec(qctx, `
		UPDATE webhook_deliveries
		SET status = $1, next_attempt_at = $2, lease_token = '', lease_expires_at = NULL, updated_at = $3
		WHERE id = $4 AND status = $5 AND lease_token = $6
	`,
		fallbackStatus, truncMicros(nextAttemptAt), truncMicros(now),
		id, domain.WebhookDeliveryStatusInFlight, leaseToken,
	)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (w *webhookStore) ReplayDeliveryAtomic(ctx context.Context, siteID, webhookID, deliveryID string, now time.Time) (*domain.WebhookDelivery, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := truncMicros(now)

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := w.pool.Begin(qctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: begin replay delivery tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var (
		webhookURL string
		enabled    bool
	)
	if err := tx.QueryRow(qctx, `
		SELECT url, enabled
		FROM webhooks
		WHERE site_id = $1 AND id = $2
		FOR SHARE
	`, siteID, webhookID).Scan(&webhookURL, &enabled); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrWebhookNotFound
		}
		return nil, mapPGErr(err)
	}
	if !enabled {
		return nil, store.ErrWebhookDisabled
	}

	replayed, err := scanPGWebhookDelivery(tx.QueryRow(qctx, `
		UPDATE webhook_deliveries
		SET request_url = $1,
		    status = $2,
		    http_status = 0,
		    attempts = 0,
		    last_error = '',
		    delivered_at = NULL,
		    lease_token = '',
		    lease_expires_at = NULL,
		    next_attempt_at = $3,
		    updated_at = $3
		WHERE id = $4 AND webhook_id = $5 AND status IN ($6, $7)
		RETURNING `+pgWebhookDeliverySelectCols+`
	`,
		webhookURL, domain.WebhookDeliveryStatusPending, nowUTC,
		deliveryID, webhookID, domain.WebhookDeliveryStatusFailed, domain.WebhookDeliveryStatusDeadLetter,
	))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			var curStatus string
			checkErr := tx.QueryRow(qctx, `
				SELECT status FROM webhook_deliveries WHERE id = $1 AND webhook_id = $2
			`, deliveryID, webhookID).Scan(&curStatus)
			if checkErr == nil {
				return nil, fmt.Errorf("%w: delivery status %q is not replayable", store.ErrConflict, curStatus)
			}
			if errors.Is(checkErr, pgx.ErrNoRows) {
				return nil, store.ErrNotFound
			}
			return nil, mapPGErr(checkErr)
		}
		return nil, err
	}

	if err := tx.Commit(qctx); err != nil {
		return nil, fmt.Errorf("postgres: commit replay delivery tx: %w", err)
	}
	return replayed, nil
}

func (w *webhookStore) PruneDeliveries(ctx context.Context, olderThan time.Time, limit int) (int64, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := w.pool.Exec(qctx, `
		DELETE FROM webhook_deliveries
		WHERE id IN (
			SELECT id
			FROM webhook_deliveries
			WHERE status IN ($1, $2) AND updated_at <= $3
			ORDER BY updated_at ASC, id ASC
			LIMIT $4
		)
	`, domain.WebhookDeliveryStatusDelivered, domain.WebhookDeliveryStatusDeadLetter, truncMicros(olderThan), limit)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return tag.RowsAffected(), nil
}

func scanPGWebhookDelivery(row pgx.Row) (*domain.WebhookDelivery, error) {
	var (
		d       domain.WebhookDelivery
		payload []byte
	)
	if err := row.Scan(
		&d.ID, &d.WebhookID, &d.OutboxEventID, &d.EventType, &d.RequestURL, &payload,
		&d.Status, &d.HTTPStatus, &d.Attempts, &d.MaxAttempts, &d.NextAttemptAt, &d.LastError,
		&d.DeliveredAt, &d.CreatedAt,
		&d.LeaseToken, &d.LeaseExpiresAt, &d.UpdatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	d.Payload = json.RawMessage(payload)
	d.NextAttemptAt = truncMicros(d.NextAttemptAt)
	d.DeliveredAt = truncMicrosPtr(d.DeliveredAt)
	d.CreatedAt = truncMicros(d.CreatedAt)
	d.LeaseExpiresAt = truncMicrosPtr(d.LeaseExpiresAt)
	d.UpdatedAt = truncMicros(d.UpdatedAt)
	d.Normalize()
	return &d, nil
}

// --- OutboxStore ---

type outboxStore struct {
	pool *pgxpool.Pool
}

const pgOutboxSelectCols = `
	id, site_id, event_type, resource_type, resource_id, payload, surrogate_keys,
	status, attempts, next_attempt_at, last_error, created_at, processed_at,
	lease_holder, lease_token, lease_expires_at
`

func pgInsertOutboxEventTx(ctx context.Context, tx pgx.Tx, ev *domain.OutboxEvent) error {
	if ev == nil {
		return nil
	}
	ev.Normalize()
	if !domain.IsValidOutboxStatus(ev.Status) {
		return fmt.Errorf("postgres: invalid outbox status %q", ev.Status)
	}
	keysJSON, err := json.Marshal(ev.SurrogateKeys)
	if err != nil {
		return fmt.Errorf("postgres: marshal outbox surrogate_keys: %w", err)
	}
	createdAt := ev.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	nextAt := ev.NextAttemptAt
	if nextAt.IsZero() {
		nextAt = createdAt
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO outbox_events (
			id, site_id, event_type, resource_type, resource_id, payload, surrogate_keys,
			status, attempts, next_attempt_at, last_error, created_at, processed_at,
			lease_holder, lease_token, lease_expires_at
		) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, $10, $11, $12, $13, $14, $15, $16)
	`,
		ev.ID, ev.SiteID, ev.EventType, ev.ResourceType, ev.ResourceID, []byte(ev.Payload), keysJSON,
		ev.Status, ev.Attempts, truncMicros(nextAt), ev.LastError,
		truncMicros(createdAt), truncMicrosPtr(ev.ProcessedAt),
		ev.LeaseHolder, ev.LeaseToken, truncMicrosPtr(ev.LeaseExpiresAt),
	)
	return mapPGErr(err)
}

func (o *outboxStore) Create(ctx context.Context, ev *domain.OutboxEvent) error {
	if ev == nil {
		return errors.New("postgres: outbox event must not be nil")
	}
	ev.Normalize()
	if !domain.IsValidOutboxStatus(ev.Status) {
		return fmt.Errorf("postgres: invalid outbox status %q", ev.Status)
	}
	keysJSON, err := json.Marshal(ev.SurrogateKeys)
	if err != nil {
		return fmt.Errorf("postgres: marshal outbox surrogate_keys: %w", err)
	}
	createdAt := ev.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	nextAt := ev.NextAttemptAt
	if nextAt.IsZero() {
		nextAt = createdAt
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = o.pool.Exec(qctx, `
		INSERT INTO outbox_events (
			id, site_id, event_type, resource_type, resource_id, payload, surrogate_keys,
			status, attempts, next_attempt_at, last_error, created_at, processed_at,
			lease_holder, lease_token, lease_expires_at
		) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, $10, $11, $12, $13, $14, $15, $16)
	`,
		ev.ID, ev.SiteID, ev.EventType, ev.ResourceType, ev.ResourceID, []byte(ev.Payload), keysJSON,
		ev.Status, ev.Attempts, truncMicros(nextAt), ev.LastError,
		truncMicros(createdAt), truncMicrosPtr(ev.ProcessedAt),
		ev.LeaseHolder, ev.LeaseToken, truncMicrosPtr(ev.LeaseExpiresAt),
	)
	return mapPGErr(err)
}

func (o *outboxStore) ListDue(ctx context.Context, now time.Time, limit int) ([]domain.OutboxEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := o.pool.Query(qctx, `
		SELECT `+pgOutboxSelectCols+`
		FROM outbox_events
		WHERE status IN ($1, $2) AND next_attempt_at <= $3
		ORDER BY next_attempt_at ASC, id ASC
		LIMIT $4
	`, domain.OutboxStatusPending, domain.OutboxStatusFailed, truncMicros(now), limit)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.OutboxEvent, 0)
	for rows.Next() {
		ev, err := scanPGOutboxEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ev)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (o *outboxStore) ClaimDue(ctx context.Context, holderID string, now time.Time, leaseTTL time.Duration, limit int) ([]domain.OutboxEvent, error) {
	if holderID == "" {
		return nil, errors.New("postgres: holderID must not be empty")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	leaseToken := domain.NewID()

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var (
		rows pgx.Rows
		err  error
	)
	if now.IsZero() {
		rows, err = o.pool.Query(qctx, `
			WITH due AS (
				SELECT id, status, attempts
				FROM outbox_events
				WHERE (status IN ($1, $2) AND next_attempt_at <= NOW())
				   OR (status = $3 AND lease_expires_at IS NOT NULL AND lease_expires_at <= NOW())
				ORDER BY next_attempt_at ASC, id ASC
				LIMIT $4
				FOR UPDATE SKIP LOCKED
			),
			updated AS (
				UPDATE outbox_events o
				SET status = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= $8 THEN $9
						ELSE $3
					END,
				    attempts = CASE
						WHEN due.status = $3 THEN o.attempts + 1
						ELSE o.attempts
					END,
				    last_error = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= $8 THEN 'outbox lease expired after max attempts'
						ELSE o.last_error
					END,
				    processed_at = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= $8 THEN NOW()
						ELSE o.processed_at
					END,
				    lease_holder = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= $8 THEN ''
						ELSE $5
					END,
				    lease_token = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= $8 THEN ''
						ELSE $6
					END,
				    lease_expires_at = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= $8 THEN NULL
						ELSE NOW() + ($7::bigint * INTERVAL '1 millisecond')
					END
				FROM due
				WHERE o.id = due.id
				RETURNING o.id, o.site_id, o.event_type, o.resource_type, o.resource_id, o.payload, o.surrogate_keys,
				          o.status, o.attempts, o.next_attempt_at, o.last_error, o.created_at, o.processed_at,
				          o.lease_holder, o.lease_token, o.lease_expires_at
			)
			SELECT id, site_id, event_type, resource_type, resource_id, payload, surrogate_keys,
			       status, attempts, next_attempt_at, last_error, created_at, processed_at,
			       lease_holder, lease_token, lease_expires_at
			FROM updated
			WHERE status = $3
		`,
			domain.OutboxStatusPending, domain.OutboxStatusFailed,
			domain.OutboxStatusProcessing, limit, holderID, leaseToken, durationMillis(leaseTTL),
			store.DefaultOutboxMaxAttempts, domain.OutboxStatusDeadLetter,
		)
	} else {
		nowUTC := truncMicros(now)
		expUTC := truncMicros(nowUTC.Add(leaseTTL))
		rows, err = o.pool.Query(qctx, `
			WITH due AS (
				SELECT id, status, attempts
				FROM outbox_events
				WHERE (status IN ($1, $2) AND next_attempt_at <= $4)
				   OR (status = $3 AND lease_expires_at IS NOT NULL AND lease_expires_at <= $4)
				ORDER BY next_attempt_at ASC, id ASC
				LIMIT $5
				FOR UPDATE SKIP LOCKED
			),
			updated AS (
				UPDATE outbox_events o
				SET status = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= $9 THEN $10
						ELSE $3
					END,
				    attempts = CASE
						WHEN due.status = $3 THEN o.attempts + 1
						ELSE o.attempts
					END,
				    last_error = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= $9 THEN 'outbox lease expired after max attempts'
						ELSE o.last_error
					END,
				    processed_at = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= $9 THEN $4::timestamptz
						ELSE o.processed_at
					END,
				    lease_holder = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= $9 THEN ''
						ELSE $6
					END,
				    lease_token = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= $9 THEN ''
						ELSE $7
					END,
				    lease_expires_at = CASE
						WHEN due.status = $3 AND due.attempts + 1 >= $9 THEN NULL
						ELSE $8::timestamptz
					END
				FROM due
				WHERE o.id = due.id
				RETURNING o.id, o.site_id, o.event_type, o.resource_type, o.resource_id, o.payload, o.surrogate_keys,
				          o.status, o.attempts, o.next_attempt_at, o.last_error, o.created_at, o.processed_at,
				          o.lease_holder, o.lease_token, o.lease_expires_at
			)
			SELECT id, site_id, event_type, resource_type, resource_id, payload, surrogate_keys,
			       status, attempts, next_attempt_at, last_error, created_at, processed_at,
			       lease_holder, lease_token, lease_expires_at
			FROM updated
			WHERE status = $3
		`,
			domain.OutboxStatusPending, domain.OutboxStatusFailed,
			domain.OutboxStatusProcessing, nowUTC, limit, holderID, leaseToken, expUTC,
			store.DefaultOutboxMaxAttempts, domain.OutboxStatusDeadLetter,
		)
	}
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.OutboxEvent, 0)
	for rows.Next() {
		ev, err := scanPGOutboxEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ev)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].NextAttemptAt.Equal(out[j].NextAttemptAt) {
			return out[i].NextAttemptAt.Before(out[j].NextAttemptAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (o *outboxStore) MarkProcessed(ctx context.Context, id string, processedAt time.Time) error {
	if processedAt.IsZero() {
		processedAt = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := o.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin mark outbox processed tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	tag, err := tx.Exec(qctx, `
		UPDATE outbox_events
		SET status = $1, attempts = attempts + 1, last_error = '', processed_at = $2,
		    lease_holder = '', lease_token = '', lease_expires_at = NULL
		WHERE id = $3 AND status IN ($4, $5, $6)
	`,
		domain.OutboxStatusProcessed, truncMicros(processedAt),
		id, domain.OutboxStatusPending, domain.OutboxStatusProcessing, domain.OutboxStatusFailed,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		var curStatus string
		checkErr := tx.QueryRow(qctx, `SELECT status FROM outbox_events WHERE id = $1`, id).Scan(&curStatus)
		if checkErr == nil {
			return fmt.Errorf("%w: outbox event status %q cannot transition to processed", store.ErrConflict, curStatus)
		}
		if errors.Is(checkErr, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		return mapPGErr(checkErr)
	}
	if err := tx.Commit(qctx); err != nil {
		return fmt.Errorf("postgres: commit mark outbox processed tx: %w", err)
	}
	return nil
}

func (o *outboxStore) MarkProcessedWithLease(ctx context.Context, id, leaseToken string, processedAt time.Time) (bool, error) {
	if leaseToken == "" {
		return false, errors.New("postgres: leaseToken must not be empty")
	}
	if processedAt.IsZero() {
		processedAt = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := o.pool.Exec(qctx, `
		UPDATE outbox_events
		SET status = $1, attempts = attempts + 1, last_error = '', processed_at = $2,
		    lease_holder = '', lease_token = '', lease_expires_at = NULL
		WHERE id = $3 AND status = $4 AND lease_token = $5
	`,
		domain.OutboxStatusProcessed, truncMicros(processedAt),
		id, domain.OutboxStatusProcessing, leaseToken,
	)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (o *outboxStore) MarkFailed(ctx context.Context, id string, attempts int, nextAttemptAt time.Time, lastError string, terminal bool) error {
	status := domain.OutboxStatusFailed
	var processedAt *time.Time
	if terminal {
		status = domain.OutboxStatusDeadLetter
		now := truncMicros(time.Now().UTC())
		processedAt = &now
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := o.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin mark outbox failed tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	tag, err := tx.Exec(qctx, `
		UPDATE outbox_events
		SET status = $1, attempts = $2, next_attempt_at = $3, last_error = $4, processed_at = $5,
		    lease_holder = '', lease_token = '', lease_expires_at = NULL
		WHERE id = $6 AND status IN ($7, $8, $9)
	`,
		status, attempts, truncMicros(nextAttemptAt), lastError, processedAt,
		id, domain.OutboxStatusPending, domain.OutboxStatusProcessing, domain.OutboxStatusFailed,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		var curStatus string
		checkErr := tx.QueryRow(qctx, `SELECT status FROM outbox_events WHERE id = $1`, id).Scan(&curStatus)
		if checkErr == nil {
			return fmt.Errorf("%w: outbox event status %q cannot transition to %q", store.ErrConflict, curStatus, status)
		}
		if errors.Is(checkErr, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		return mapPGErr(checkErr)
	}
	if err := tx.Commit(qctx); err != nil {
		return fmt.Errorf("postgres: commit mark outbox failed tx: %w", err)
	}
	return nil
}

func (o *outboxStore) MarkFailedWithLease(ctx context.Context, id, leaseToken string, attempts int, nextAttemptAt time.Time, lastError string, terminal bool, now time.Time) (bool, error) {
	if leaseToken == "" {
		return false, errors.New("postgres: leaseToken must not be empty")
	}
	status := domain.OutboxStatusFailed
	var processedAt *time.Time
	if terminal {
		status = domain.OutboxStatusDeadLetter
		if now.IsZero() {
			now = time.Now().UTC()
		}
		ts := truncMicros(now)
		processedAt = &ts
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := o.pool.Exec(qctx, `
		UPDATE outbox_events
		SET status = $1, attempts = $2, next_attempt_at = $3, last_error = $4, processed_at = $5,
		    lease_holder = '', lease_token = '', lease_expires_at = NULL
		WHERE id = $6 AND status = $7 AND lease_token = $8
	`,
		status, attempts, truncMicros(nextAttemptAt), lastError, processedAt,
		id, domain.OutboxStatusProcessing, leaseToken,
	)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (o *outboxStore) ReleaseLease(ctx context.Context, id, leaseToken, fallbackStatus string, nextAttemptAt time.Time) (bool, error) {
	if leaseToken == "" {
		return false, errors.New("postgres: leaseToken must not be empty")
	}
	if fallbackStatus != domain.OutboxStatusPending && fallbackStatus != domain.OutboxStatusFailed {
		return false, fmt.Errorf("postgres: invalid release fallback status %q", fallbackStatus)
	}
	if nextAttemptAt.IsZero() {
		nextAttemptAt = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := o.pool.Exec(qctx, `
		UPDATE outbox_events
		SET status = $1, next_attempt_at = $2, lease_holder = '', lease_token = '', lease_expires_at = NULL
		WHERE id = $3 AND status = $4 AND lease_token = $5
	`,
		fallbackStatus, truncMicros(nextAttemptAt),
		id, domain.OutboxStatusProcessing, leaseToken,
	)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (o *outboxStore) PruneCompleted(ctx context.Context, olderThan time.Time, limit int) (int64, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := o.pool.Exec(qctx, `
		DELETE FROM outbox_events
		WHERE id IN (
			SELECT id
			FROM outbox_events
			WHERE status IN ($1, $2) AND processed_at IS NOT NULL AND processed_at <= $3
			ORDER BY processed_at ASC, id ASC
			LIMIT $4
		)
	`, domain.OutboxStatusProcessed, domain.OutboxStatusDeadLetter, truncMicros(olderThan), limit)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return tag.RowsAffected(), nil
}

func scanPGOutboxEvent(row pgx.Row) (*domain.OutboxEvent, error) {
	var (
		ev       domain.OutboxEvent
		payload  []byte
		keysJSON []byte
	)
	if err := row.Scan(
		&ev.ID, &ev.SiteID, &ev.EventType, &ev.ResourceType, &ev.ResourceID,
		&payload, &keysJSON, &ev.Status, &ev.Attempts, &ev.NextAttemptAt, &ev.LastError,
		&ev.CreatedAt, &ev.ProcessedAt,
		&ev.LeaseHolder, &ev.LeaseToken, &ev.LeaseExpiresAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	ev.Payload = json.RawMessage(payload)
	if err := json.Unmarshal(keysJSON, &ev.SurrogateKeys); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal outbox surrogate_keys: %w", err)
	}
	ev.NextAttemptAt = truncMicros(ev.NextAttemptAt)
	ev.CreatedAt = truncMicros(ev.CreatedAt)
	ev.ProcessedAt = truncMicrosPtr(ev.ProcessedAt)
	ev.LeaseExpiresAt = truncMicrosPtr(ev.LeaseExpiresAt)
	ev.Normalize()
	return &ev, nil
}

// --- LeaseStore ---

type leaseStore struct {
	pool *pgxpool.Pool
}

func (l *leaseStore) Acquire(ctx context.Context, leaseName, holderID string, now time.Time, ttl time.Duration) (bool, error) {
	if leaseName == "" || holderID == "" {
		return false, errors.New("postgres: leaseName and holderID must not be empty")
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	if now.IsZero() {
		tag, err := l.pool.Exec(qctx, `
			INSERT INTO worker_leases (lease_name, holder_id, expires_at, updated_at)
			VALUES ($1, $2, NOW() + ($3::bigint * INTERVAL '1 millisecond'), NOW())
			ON CONFLICT (lease_name) DO UPDATE
			SET holder_id = EXCLUDED.holder_id,
			    expires_at = EXCLUDED.expires_at,
			    updated_at = EXCLUDED.updated_at
			WHERE worker_leases.holder_id = EXCLUDED.holder_id
			   OR worker_leases.expires_at <= NOW()
		`, leaseName, holderID, durationMillis(ttl))
		if err != nil {
			return false, mapPGErr(err)
		}
		return tag.RowsAffected() > 0, nil
	}

	nowUTC := truncMicros(now)
	expUTC := truncMicros(nowUTC.Add(ttl))

	tag, err := l.pool.Exec(qctx, `
		INSERT INTO worker_leases (lease_name, holder_id, expires_at, updated_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (lease_name) DO UPDATE
		SET holder_id = EXCLUDED.holder_id,
		    expires_at = EXCLUDED.expires_at,
		    updated_at = EXCLUDED.updated_at
		WHERE worker_leases.holder_id = EXCLUDED.holder_id
		   OR worker_leases.expires_at <= $5
	`, leaseName, holderID, expUTC, nowUTC, nowUTC)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (l *leaseStore) Renew(ctx context.Context, leaseName, holderID string, now time.Time, ttl time.Duration) (bool, error) {
	if leaseName == "" || holderID == "" {
		return false, errors.New("postgres: leaseName and holderID must not be empty")
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	if now.IsZero() {
		tag, err := l.pool.Exec(qctx, `
			UPDATE worker_leases
			SET expires_at = NOW() + ($3::bigint * INTERVAL '1 millisecond'),
			    updated_at = NOW()
			WHERE lease_name = $1 AND holder_id = $2 AND expires_at > NOW()
		`, leaseName, holderID, durationMillis(ttl))
		if err != nil {
			return false, mapPGErr(err)
		}
		return tag.RowsAffected() > 0, nil
	}

	nowUTC := truncMicros(now)
	expUTC := truncMicros(nowUTC.Add(ttl))

	tag, err := l.pool.Exec(qctx, `
		UPDATE worker_leases
		SET expires_at = $3, updated_at = $4
		WHERE lease_name = $1 AND holder_id = $2 AND expires_at > $4
	`, leaseName, holderID, expUTC, nowUTC)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (l *leaseStore) Release(ctx context.Context, leaseName, holderID string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := l.pool.Exec(qctx, `
		DELETE FROM worker_leases WHERE lease_name = $1 AND holder_id = $2
	`, leaseName, holderID)
	return mapPGErr(err)
}
