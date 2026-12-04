-- Organization notification settings (SQLite)

ALTER TABLE organizations ADD COLUMN notification_settings_json TEXT NOT NULL DEFAULT '{}';
