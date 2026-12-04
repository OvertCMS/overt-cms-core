-- 0016: Explicit entry lifecycle columns, preview token revocation, site metadata CAS, and operation raw-key index.

ALTER TABLE entries ADD COLUMN last_published_slug TEXT NOT NULL DEFAULT '';
ALTER TABLE entries ADD COLUMN draft_slug TEXT NOT NULL DEFAULT '';
ALTER TABLE entries ADD COLUMN published_updated_at TEXT;

-- Backfill last_published_slug & published_updated_at for existing rows.
UPDATE entries
SET last_published_slug = slug
WHERE last_published_slug = ''
  AND slug <> ''
  AND (status = 'published' OR published_data IS NOT NULL);

UPDATE entries
SET published_updated_at = updated_at
WHERE published_updated_at IS NULL
  AND status = 'published';

-- Normalize stale snapshot/schedule columns on non-live rows.
UPDATE entries
SET published_data = NULL
WHERE status <> 'published' AND published_data IS NOT NULL;

UPDATE entries
SET scheduled_at = NULL
WHERE status <> 'scheduled' AND scheduled_at IS NOT NULL;

UPDATE entries
SET unpublish_at = NULL
WHERE status NOT IN ('published', 'scheduled') AND unpublish_at IS NOT NULL;

-- Preview token explicit revocation timestamp.
ALTER TABLE preview_tokens ADD COLUMN revoked_at TEXT;
CREATE INDEX IF NOT EXISTS idx_preview_tokens_site_entry_active
    ON preview_tokens(site_id, entry_id) WHERE revoked_at IS NULL;

-- Site metadata optimistic concurrency version.
ALTER TABLE sites ADD COLUMN metadata_version INTEGER NOT NULL DEFAULT 1;

-- Operation raw_idempotency_key column & index for O(log n) GetByAnyActorKey lookups.
ALTER TABLE operations ADD COLUMN raw_idempotency_key TEXT NOT NULL DEFAULT '';
UPDATE operations
SET raw_idempotency_key = CASE
    WHEN instr(idempotency_key, char(31)) > 0
        THEN substr(idempotency_key, instr(idempotency_key, char(31)) + 1)
    ELSE idempotency_key
END
WHERE raw_idempotency_key = '';

CREATE INDEX IF NOT EXISTS idx_operations_site_raw_key
    ON operations(site_id, raw_idempotency_key, created_at DESC, id DESC);

-- Enforce canonical entry status enum at the SQLite persistence layer.
CREATE TRIGGER IF NOT EXISTS trg_entries_status_insert
BEFORE INSERT ON entries
WHEN NEW.status NOT IN ('draft', 'scheduled', 'published', 'archived', 'trashed')
BEGIN
    SELECT RAISE(ABORT, 'invalid entry status');
END;

CREATE TRIGGER IF NOT EXISTS trg_entries_status_update
BEFORE UPDATE OF status ON entries
WHEN NEW.status NOT IN ('draft', 'scheduled', 'published', 'archived', 'trashed')
BEGIN
    SELECT RAISE(ABORT, 'invalid entry status');
END;

-- Enforce canonical operation status enum at the SQLite persistence layer.
CREATE TRIGGER IF NOT EXISTS trg_operations_status_insert
BEFORE INSERT ON operations
WHEN NEW.status NOT IN ('in_progress', 'completed', 'failed')
BEGIN
    SELECT RAISE(ABORT, 'invalid operation status');
END;

CREATE TRIGGER IF NOT EXISTS trg_operations_status_update
BEFORE UPDATE OF status ON operations
WHEN NEW.status NOT IN ('in_progress', 'completed', 'failed')
BEGIN
    SELECT RAISE(ABORT, 'invalid operation status');
END;
