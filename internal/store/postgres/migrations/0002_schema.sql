CREATE TABLE IF NOT EXISTS components (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    slug TEXT NOT NULL,
    label TEXT NOT NULL,
    instruction TEXT NOT NULL DEFAULT '',
    ai_writable BOOLEAN NOT NULL DEFAULT TRUE,
    fields JSONB NOT NULL DEFAULT '[]'::jsonb,
    schema_version INTEGER NOT NULL DEFAULT 1,
    schema_fingerprint TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (site_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_components_site_id ON components (site_id);

CREATE TABLE IF NOT EXISTS post_types (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    slug TEXT NOT NULL,
    singular_name TEXT NOT NULL,
    plural_name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'collection',
    instruction TEXT NOT NULL DEFAULT '',
    capabilities JSONB NOT NULL DEFAULT '{}'::jsonb,
    url_template TEXT NOT NULL DEFAULT '',
    display_field TEXT NOT NULL DEFAULT '',
    slug_source_field TEXT NOT NULL DEFAULT '',
    fields JSONB NOT NULL DEFAULT '[]'::jsonb,
    schema_version INTEGER NOT NULL DEFAULT 1,
    schema_fingerprint TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (site_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_post_types_site_id ON post_types (site_id);

CREATE TABLE IF NOT EXISTS post_type_schema_versions (
    id TEXT PRIMARY KEY,
    post_type_id TEXT NOT NULL REFERENCES post_types(id) ON DELETE CASCADE,
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    schema_fingerprint TEXT NOT NULL,
    snapshot JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (post_type_id, version)
);

CREATE INDEX IF NOT EXISTS idx_post_type_schema_versions_post_type ON post_type_schema_versions (post_type_id, version DESC);
CREATE INDEX IF NOT EXISTS idx_post_type_schema_versions_site_fp ON post_type_schema_versions (site_id, schema_fingerprint);

CREATE TABLE IF NOT EXISTS site_schema_versions (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    schema_fingerprint TEXT NOT NULL,
    snapshot JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (site_id, version)
);

CREATE INDEX IF NOT EXISTS idx_site_schema_versions_site_fp ON site_schema_versions (site_id, schema_fingerprint);
