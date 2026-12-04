-- Add retry/backoff tracking to durable schema_reindex_jobs so a permanently failing
-- (poison) job backs off instead of starving healthy jobs in the worker queue.
ALTER TABLE schema_reindex_jobs ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE schema_reindex_jobs ADD COLUMN IF NOT EXISTS next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT to_timestamp(0);
ALTER TABLE schema_reindex_jobs ADD COLUMN IF NOT EXISTS last_error TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_schema_reindex_jobs_next_attempt
    ON schema_reindex_jobs(next_attempt_at ASC, updated_at ASC);
