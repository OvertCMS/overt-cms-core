-- Site visibility (SEO & AEO) settings (SQLite)

ALTER TABLE sites ADD COLUMN visibility_settings_json TEXT NOT NULL DEFAULT '{}';
