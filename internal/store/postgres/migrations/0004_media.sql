CREATE TABLE IF NOT EXISTS media_assets (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    sha256 TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    extension TEXT NOT NULL DEFAULT '',
    filename TEXT NOT NULL DEFAULT '',
    byte_size BIGINT NOT NULL DEFAULT 0,
    width INTEGER NOT NULL DEFAULT 0,
    height INTEGER NOT NULL DEFAULT 0,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    focal_point JSONB,
    storage_key TEXT NOT NULL,
    url TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ready',
    default_alt TEXT NOT NULL DEFAULT '',
    default_caption TEXT NOT NULL DEFAULT '',
    default_title TEXT NOT NULL DEFAULT '',
    credit TEXT NOT NULL DEFAULT '',
    is_ephemeral BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ,
    created_by JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_media_assets_site_sha256
    ON media_assets (site_id, sha256)
    WHERE status = 'ready' AND sha256 != '';

CREATE INDEX IF NOT EXISTS idx_media_assets_list
    ON media_assets (site_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_media_assets_ephemeral
    ON media_assets (is_ephemeral, expires_at);

CREATE TABLE IF NOT EXISTS entry_media_refs (
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    field_key TEXT NOT NULL,
    media_asset_id TEXT NOT NULL REFERENCES media_assets(id) ON DELETE CASCADE,
    kind TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_entry_media_refs_asset
    ON entry_media_refs (site_id, media_asset_id);

CREATE INDEX IF NOT EXISTS idx_entry_media_refs_entry
    ON entry_media_refs (entry_id);
