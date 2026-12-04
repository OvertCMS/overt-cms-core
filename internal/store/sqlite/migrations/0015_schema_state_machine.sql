-- Preserve post_type_schema_versions history when a post type is deleted so
-- schema drift checks can classify historical fingerprints as post_type_removed.
CREATE TABLE post_type_schema_versions_new (
    id TEXT PRIMARY KEY,
    post_type_id TEXT NOT NULL,
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    schema_fingerprint TEXT NOT NULL,
    snapshot TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (post_type_id, version)
);

INSERT INTO post_type_schema_versions_new (
    id, post_type_id, site_id, version, schema_fingerprint, snapshot, created_at
)
SELECT
    id, post_type_id, site_id, version, schema_fingerprint, snapshot, created_at
FROM post_type_schema_versions;

DROP TABLE post_type_schema_versions;

ALTER TABLE post_type_schema_versions_new RENAME TO post_type_schema_versions;

CREATE INDEX IF NOT EXISTS idx_post_type_schema_versions_post_type
    ON post_type_schema_versions (post_type_id, version DESC);

CREATE INDEX IF NOT EXISTS idx_post_type_schema_versions_site_fp
    ON post_type_schema_versions (site_id, schema_fingerprint);
