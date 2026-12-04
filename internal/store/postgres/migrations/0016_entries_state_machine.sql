-- 0016: Explicit entry lifecycle columns, preview token revocation, site metadata CAS, and operation raw-key index.

ALTER TABLE entries ADD COLUMN IF NOT EXISTS last_published_slug TEXT NOT NULL DEFAULT '';
ALTER TABLE entries ADD COLUMN IF NOT EXISTS draft_slug TEXT NOT NULL DEFAULT '';
ALTER TABLE entries ADD COLUMN IF NOT EXISTS published_updated_at TIMESTAMPTZ;

UPDATE entries
SET last_published_slug = slug
WHERE last_published_slug = ''
  AND slug <> ''
  AND (status = 'published' OR published_data IS NOT NULL);

UPDATE entries
SET published_updated_at = updated_at
WHERE published_updated_at IS NULL
  AND status = 'published';

UPDATE entries
SET published_data = NULL
WHERE status <> 'published' AND published_data IS NOT NULL;

UPDATE entries
SET scheduled_at = NULL
WHERE status <> 'scheduled' AND scheduled_at IS NOT NULL;

UPDATE entries
SET unpublish_at = NULL
WHERE status NOT IN ('published', 'scheduled') AND unpublish_at IS NOT NULL;

ALTER TABLE entries DROP CONSTRAINT IF EXISTS chk_entries_status;
ALTER TABLE entries ADD CONSTRAINT chk_entries_status
    CHECK (status IN ('draft', 'scheduled', 'published', 'archived', 'trashed'));

ALTER TABLE preview_tokens ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_preview_tokens_site_entry_active
    ON preview_tokens(site_id, entry_id) WHERE revoked_at IS NULL;

ALTER TABLE sites ADD COLUMN IF NOT EXISTS metadata_version BIGINT NOT NULL DEFAULT 1;

ALTER TABLE operations ADD COLUMN IF NOT EXISTS raw_idempotency_key TEXT NOT NULL DEFAULT '';
UPDATE operations
SET raw_idempotency_key = CASE
    WHEN strpos(idempotency_key, chr(31)) > 0
        THEN substr(idempotency_key, strpos(idempotency_key, chr(31)) + 1)
    ELSE idempotency_key
END
WHERE raw_idempotency_key = '';

CREATE INDEX IF NOT EXISTS idx_operations_site_raw_key
    ON operations(site_id, raw_idempotency_key, created_at DESC, id DESC);

ALTER TABLE operations DROP CONSTRAINT IF EXISTS chk_operations_status;
ALTER TABLE operations ADD CONSTRAINT chk_operations_status
    CHECK (status IN ('in_progress', 'completed', 'failed'));
