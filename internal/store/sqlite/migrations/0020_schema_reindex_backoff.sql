-- Add retry/backoff tracking to durable schema_reindex_jobs so a permanently failing
-- (poison) job backs off instead of starving healthy jobs in the worker queue.
ALTER TABLE schema_reindex_jobs ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE schema_reindex_jobs ADD COLUMN next_attempt_at TEXT NOT NULL DEFAULT '';
ALTER TABLE schema_reindex_jobs ADD COLUMN last_error TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_schema_reindex_jobs_next_attempt
    ON schema_reindex_jobs(next_attempt_at ASC, updated_at ASC);
