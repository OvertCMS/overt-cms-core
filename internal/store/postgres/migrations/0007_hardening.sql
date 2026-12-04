-- Wave 1B hardening migration (PostgreSQL)

ALTER TABLE entry_references ADD COLUMN IF NOT EXISTS snapshot TEXT NOT NULL DEFAULT 'published';

CREATE INDEX IF NOT EXISTS idx_entry_references_snapshot
    ON entry_references (site_id, source_entry_id, snapshot);

CREATE INDEX IF NOT EXISTS idx_entry_references_target_integrity_snapshot
    ON entry_references (site_id, target_entry_id, integrity, snapshot);

ALTER TABLE entry_media_refs ADD COLUMN IF NOT EXISTS snapshot TEXT NOT NULL DEFAULT 'published';

CREATE INDEX IF NOT EXISTS idx_entry_media_refs_snapshot
    ON entry_media_refs (site_id, entry_id, snapshot);

DROP INDEX IF EXISTS idx_users_org_oidc;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_org_oidc_unique
    ON users (organization_id, oidc_subject)
    WHERE oidc_subject != '';

ALTER TABLE user_mfa ADD COLUMN IF NOT EXISTS pending_totp_secret_encrypted TEXT NOT NULL DEFAULT '';

CREATE UNIQUE INDEX IF NOT EXISTS idx_webhook_deliveries_unique_wh_ev
    ON webhook_deliveries (webhook_id, outbox_event_id);

CREATE INDEX IF NOT EXISTS idx_entries_due_scheduled
    ON entries (scheduled_at, id)
    WHERE status = 'scheduled' AND scheduled_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_entries_due_unpublish
    ON entries (unpublish_at, id)
    WHERE status = 'published' AND unpublish_at IS NOT NULL;

ALTER TABLE operations ADD COLUMN IF NOT EXISTS actor_scope TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_operations_site_actor_key
    ON operations (site_id, actor_scope, idempotency_key);
