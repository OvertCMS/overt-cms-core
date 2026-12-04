-- Round 2 hardening migration (PostgreSQL)

CREATE TABLE IF NOT EXISTS entry_unique_values (
    site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    post_type_id TEXT NOT NULL REFERENCES post_types(id) ON DELETE CASCADE,
    locale TEXT NOT NULL,
    field_key TEXT NOT NULL,
    value_key TEXT NOT NULL,
    entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    PRIMARY KEY (site_id, post_type_id, locale, field_key, value_key)
);

CREATE INDEX IF NOT EXISTS idx_entry_unique_values_entry
    ON entry_unique_values (entry_id);
