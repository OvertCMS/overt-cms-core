-- Organization notification settings (PostgreSQL)

ALTER TABLE organizations ADD COLUMN IF NOT EXISTS notification_settings_json TEXT NOT NULL DEFAULT '{}';
