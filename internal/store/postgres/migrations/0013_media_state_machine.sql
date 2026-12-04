ALTER TABLE media_assets ADD COLUMN IF NOT EXISTS quarantine_key TEXT NOT NULL DEFAULT '';
ALTER TABLE media_assets ADD COLUMN IF NOT EXISTS processing_started_at TIMESTAMPTZ;
ALTER TABLE media_assets ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;

CREATE INDEX IF NOT EXISTS idx_media_status_updated
    ON media_assets (status, updated_at, id);

CREATE INDEX IF NOT EXISTS idx_media_processing_started
    ON media_assets (processing_started_at, id)
    WHERE status = 'processing';
