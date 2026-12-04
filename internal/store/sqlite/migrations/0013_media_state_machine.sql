ALTER TABLE media_assets ADD COLUMN quarantine_key TEXT NOT NULL DEFAULT '';
ALTER TABLE media_assets ADD COLUMN processing_started_at TEXT;
ALTER TABLE media_assets ADD COLUMN version INTEGER NOT NULL DEFAULT 1;

CREATE INDEX IF NOT EXISTS idx_media_status_updated
    ON media_assets (status, updated_at, id);

CREATE INDEX IF NOT EXISTS idx_media_processing_started
    ON media_assets (processing_started_at, id)
    WHERE status = 'processing';
