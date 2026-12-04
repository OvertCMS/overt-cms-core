-- Fast keyset paging for schema reindex and unique-field reconciliation (avoids temp B-tree sort).
CREATE INDEX IF NOT EXISTS idx_entries_site_pt_id
    ON entries (site_id, post_type_id, id ASC);

-- Durable resumable schema reindex queue: written atomically inside the schema mutation
-- transaction and drained in version-fenced keyset-paged batches after commit.
CREATE TABLE IF NOT EXISTS schema_reindex_jobs (
    site_id               TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    post_type_id          TEXT NOT NULL REFERENCES post_types(id) ON DELETE CASCADE,
    target_schema_version INTEGER NOT NULL,
    last_entry_id         TEXT NOT NULL DEFAULT '',
    updated_at            TEXT NOT NULL,
    PRIMARY KEY (site_id, post_type_id)
);
