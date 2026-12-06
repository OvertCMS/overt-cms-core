ALTER TABLE webhooks ADD COLUMN headers_encrypted TEXT NOT NULL DEFAULT '';
ALTER TABLE webhooks ADD COLUMN header_keys TEXT NOT NULL DEFAULT '[]';
