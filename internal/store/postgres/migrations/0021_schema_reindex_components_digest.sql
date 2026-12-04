-- Track the component snapshot digest used when checkpointing durable schema reindex jobs
-- so component creations/updates mid-drain trigger a clean restart on the drain side without
-- bumping post_types.schema_version on unrelated component writes.
ALTER TABLE schema_reindex_jobs ADD COLUMN IF NOT EXISTS components_digest TEXT NOT NULL DEFAULT '';
