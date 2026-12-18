ALTER TABLE sites ADD COLUMN deleted_at TEXT;
CREATE INDEX IF NOT EXISTS idx_sites_org_deleted ON sites (organization_id, deleted_at);
