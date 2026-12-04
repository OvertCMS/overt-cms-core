-- Site visibility (SEO & AEO) settings (PostgreSQL)

ALTER TABLE sites ADD COLUMN IF NOT EXISTS visibility_settings_json JSONB NOT NULL DEFAULT '{}'::jsonb;
