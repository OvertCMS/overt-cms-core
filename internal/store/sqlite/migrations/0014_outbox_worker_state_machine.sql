-- Outbox, webhook, and worker explicit state-machine migration (SQLite)

ALTER TABLE webhooks ADD COLUMN version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE outbox_events ADD COLUMN lease_holder TEXT NOT NULL DEFAULT '';
ALTER TABLE outbox_events ADD COLUMN lease_token TEXT NOT NULL DEFAULT '';
ALTER TABLE outbox_events ADD COLUMN lease_expires_at TEXT;

CREATE INDEX IF NOT EXISTS idx_outbox_status_attempt
    ON outbox_events (status, next_attempt_at ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_outbox_lease_expires
    ON outbox_events (status, lease_expires_at ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_outbox_processed_at
    ON outbox_events (status, processed_at ASC)
    WHERE processed_at IS NOT NULL;

ALTER TABLE webhook_deliveries ADD COLUMN lease_token TEXT NOT NULL DEFAULT '';
ALTER TABLE webhook_deliveries ADD COLUMN lease_expires_at TEXT;
ALTER TABLE webhook_deliveries ADD COLUMN updated_at TEXT NOT NULL DEFAULT '';

UPDATE webhook_deliveries
SET updated_at = COALESCE(delivered_at, created_at)
WHERE updated_at = '';

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_lease_expires
    ON webhook_deliveries (status, lease_expires_at ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_status_updated
    ON webhook_deliveries (status, updated_at ASC);
