CREATE TABLE IF NOT EXISTS entries (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    post_type_id TEXT NOT NULL REFERENCES post_types(id) ON DELETE CASCADE,
    post_type_slug TEXT NOT NULL,
    locale TEXT NOT NULL DEFAULT 'en',
    translation_group_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'draft',
    slug TEXT NOT NULL DEFAULT '',
    public_url TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    etag TEXT NOT NULL,
    schema_version_at_write INTEGER NOT NULL DEFAULT 1,
    draft_data JSONB NOT NULL DEFAULT '{}'::jsonb,
    published_data JSONB,
    display_label TEXT NOT NULL DEFAULT '',
    label_key TEXT NOT NULL DEFAULT '',
    search_key TEXT NOT NULL DEFAULT '',
    published_at TIMESTAMPTZ,
    scheduled_at TIMESTAMPTZ,
    unpublish_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    trashed_at TIMESTAMPTZ,
    created_by JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_by JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_entries_slug
    ON entries (site_id, post_type_id, locale, slug)
    WHERE slug != '' AND status != 'trashed';

CREATE INDEX IF NOT EXISTS idx_entries_list
    ON entries (site_id, post_type_id, status, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_entries_published_at
    ON entries (site_id, post_type_id, status, published_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_entries_label_key
    ON entries (site_id, post_type_slug, label_key, id);

CREATE INDEX IF NOT EXISTS idx_entries_slug_lookup
    ON entries (site_id, post_type_slug, locale, slug);

CREATE TABLE IF NOT EXISTS entry_versions (
    id TEXT PRIMARY KEY,
    entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    status TEXT NOT NULL,
    data_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    diff_summary TEXT NOT NULL DEFAULT '',
    commit_message TEXT NOT NULL DEFAULT '',
    actor JSONB NOT NULL DEFAULT '{}'::jsonb,
    idempotency_key TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (entry_id, version)
);

CREATE INDEX IF NOT EXISTS idx_entry_versions_entry
    ON entry_versions (entry_id, version DESC);

CREATE TABLE IF NOT EXISTS entry_field_index (
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    post_type_id TEXT NOT NULL REFERENCES post_types(id) ON DELETE CASCADE,
    entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    field_key TEXT NOT NULL,
    value_text TEXT,
    value_num DOUBLE PRECISION,
    value_bool BOOLEAN,
    value_time TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_entry_field_index_entry
    ON entry_field_index (entry_id);

CREATE INDEX IF NOT EXISTS idx_entry_field_index_text
    ON entry_field_index (site_id, post_type_id, field_key, value_text);

CREATE INDEX IF NOT EXISTS idx_entry_field_index_num
    ON entry_field_index (site_id, post_type_id, field_key, value_num);

CREATE INDEX IF NOT EXISTS idx_entry_field_index_bool
    ON entry_field_index (site_id, post_type_id, field_key, value_bool);

CREATE INDEX IF NOT EXISTS idx_entry_field_index_time
    ON entry_field_index (site_id, post_type_id, field_key, value_time);

CREATE TABLE IF NOT EXISTS entry_references (
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    source_entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    source_post_type_slug TEXT NOT NULL,
    field_key TEXT NOT NULL,
    target_entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    target_post_type_slug TEXT NOT NULL,
    integrity TEXT NOT NULL DEFAULT 'strong'
);

CREATE INDEX IF NOT EXISTS idx_entry_references_target
    ON entry_references (site_id, target_entry_id);

CREATE INDEX IF NOT EXISTS idx_entry_references_source
    ON entry_references (site_id, source_entry_id, field_key);

CREATE TABLE IF NOT EXISTS redirects (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    from_path TEXT NOT NULL,
    to_path TEXT NOT NULL,
    entry_id TEXT REFERENCES entries(id) ON DELETE SET NULL,
    status_code INTEGER NOT NULL DEFAULT 301,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (site_id, from_path)
);

CREATE INDEX IF NOT EXISTS idx_redirects_site
    ON redirects (site_id, created_at DESC);

CREATE TABLE IF NOT EXISTS operations (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL,
    actor_id TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    response_status INTEGER NOT NULL DEFAULT 0,
    response_body JSONB,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    UNIQUE (site_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_operations_expires
    ON operations (expires_at);

CREATE TABLE IF NOT EXISTS preview_tokens (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_by JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_preview_tokens_expires
    ON preview_tokens (expires_at);

CREATE INDEX IF NOT EXISTS idx_preview_tokens_entry
    ON preview_tokens (entry_id);
