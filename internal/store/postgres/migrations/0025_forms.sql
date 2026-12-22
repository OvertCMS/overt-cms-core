CREATE TABLE IF NOT EXISTS forms (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'closed')),
    fields_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    settings_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    captcha_secret_encrypted TEXT NOT NULL DEFAULT '',
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (site_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_forms_site_created
    ON forms (site_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS form_submissions (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    form_id TEXT NOT NULL REFERENCES forms(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'read', 'spam', 'archived')),
    starred BOOLEAN NOT NULL DEFAULT FALSE,
    data_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    meta_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_hash TEXT NOT NULL DEFAULT '',
    raw_ip TEXT NOT NULL DEFAULT '',
    dedupe_hash TEXT NOT NULL DEFAULT '',
    payload_hash TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_form_submissions_form_created
    ON form_submissions (site_id, form_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_form_submissions_form_status_created
    ON form_submissions (site_id, form_id, status, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_form_submissions_form_starred_created
    ON form_submissions (site_id, form_id, starred, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_form_submissions_dedupe
    ON form_submissions (form_id, dedupe_hash, created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_form_submissions_idempotency
    ON form_submissions (form_id, idempotency_key)
    WHERE idempotency_key <> '';
