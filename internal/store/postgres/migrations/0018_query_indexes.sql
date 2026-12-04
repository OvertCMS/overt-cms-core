-- Composite and partial indexes for entry listing, reference graphs,
-- media maintenance, outbox/webhook workers, and auth/audit lookups.

-- Entries: active/published listings, slug lookups, sitemap, and counts
CREATE INDEX IF NOT EXISTS idx_entries_active_created
    ON entries (site_id, post_type_id, created_at DESC, id DESC)
    WHERE status != 'trashed';

CREATE INDEX IF NOT EXISTS idx_entries_active_updated
    ON entries (site_id, post_type_id, updated_at DESC, id DESC)
    WHERE status != 'trashed';

CREATE INDEX IF NOT EXISTS idx_entries_published_created
    ON entries (site_id, post_type_id, created_at DESC, id DESC)
    WHERE status = 'published' AND published_data IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_entries_slug_active
    ON entries (site_id, post_type_slug, slug, created_at ASC, id ASC)
    WHERE status != 'trashed';

CREATE INDEX IF NOT EXISTS idx_entries_published_slug
    ON entries (site_id, post_type_id, slug, created_at ASC, id ASC)
    WHERE status = 'published' AND published_data IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_entries_published_sitemap
    ON entries (site_id, COALESCE(published_updated_at, updated_at) DESC, id DESC)
    WHERE status = 'published' AND published_data IS NOT NULL AND public_url != '';

CREATE INDEX IF NOT EXISTS idx_entries_active_post_type_slug
    ON entries (site_id, post_type_slug, label_key, id)
    WHERE status != 'trashed';

CREATE INDEX IF NOT EXISTS idx_entries_active_post_type_locale
    ON entries (site_id, post_type_id, locale)
    WHERE status != 'trashed';

CREATE INDEX IF NOT EXISTS idx_entries_active_site_locale
    ON entries (site_id, locale)
    WHERE status != 'trashed';

-- Entry references: cascade deletes, ordered traversals, and EXISTS filters
CREATE INDEX IF NOT EXISTS idx_entry_references_source_entry
    ON entry_references (source_entry_id);

CREATE INDEX IF NOT EXISTS idx_entry_references_target_entry
    ON entry_references (target_entry_id);

CREATE INDEX IF NOT EXISTS idx_entry_references_outgoing_cover
    ON entry_references (site_id, source_entry_id, field_key ASC, target_entry_id ASC, snapshot ASC);

CREATE INDEX IF NOT EXISTS idx_entry_references_incoming_cover
    ON entry_references (site_id, target_entry_id, source_entry_id ASC, field_key ASC, snapshot ASC);

CREATE INDEX IF NOT EXISTS idx_entry_references_filter_lookup
    ON entry_references (site_id, field_key, target_entry_id, snapshot, source_entry_id);

-- Entry field index: covering partial indexes for EXISTS filter probes
CREATE INDEX IF NOT EXISTS idx_entry_field_index_text_cover
    ON entry_field_index (site_id, post_type_id, field_key, value_text, entry_id)
    WHERE value_text IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_entry_field_index_num_cover
    ON entry_field_index (site_id, post_type_id, field_key, value_num, entry_id)
    WHERE value_num IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_entry_field_index_time_cover
    ON entry_field_index (site_id, post_type_id, field_key, value_time, entry_id)
    WHERE value_time IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_entry_field_index_bool_cover
    ON entry_field_index (site_id, post_type_id, field_key, value_bool, entry_id)
    WHERE value_bool IS NOT NULL;

-- Redirects: chain collapse, ordered listing, and entry delete FK cascade
CREATE INDEX IF NOT EXISTS idx_redirects_site_to_path
    ON redirects (site_id, to_path, from_path);

CREATE INDEX IF NOT EXISTS idx_redirects_site_created_id
    ON redirects (site_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_redirects_entry_id
    ON redirects (entry_id)
    WHERE entry_id IS NOT NULL;

-- Media assets & media references
CREATE INDEX IF NOT EXISTS idx_media_assets_site_status_created
    ON media_assets (site_id, status, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_media_assets_site_kind_created
    ON media_assets (site_id, kind, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_media_assets_ready_ephemeral
    ON media_assets (expires_at ASC, id ASC)
    WHERE status = 'ready' AND is_ephemeral = TRUE AND expires_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_media_assets_stale_pending
    ON media_assets (updated_at ASC, id ASC)
    WHERE status IN ('pending_upload', 'failed');

CREATE INDEX IF NOT EXISTS idx_media_assets_stale_processing
    ON media_assets (processing_started_at ASC, updated_at ASC, id ASC)
    WHERE status = 'processing' AND processing_started_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_entry_media_refs_asset_cover
    ON entry_media_refs (site_id, media_asset_id, entry_id ASC, field_key ASC, snapshot ASC);

CREATE INDEX IF NOT EXISTS idx_entry_media_refs_media_asset_id
    ON entry_media_refs (media_asset_id);

-- Outbox events & webhook deliveries: worker claim and pruning
CREATE INDEX IF NOT EXISTS idx_outbox_events_claim_due
    ON outbox_events (next_attempt_at ASC, id ASC)
    WHERE status IN ('pending', 'failed');

CREATE INDEX IF NOT EXISTS idx_outbox_events_claim_stale
    ON outbox_events (lease_expires_at ASC, next_attempt_at ASC, id ASC)
    WHERE status = 'processing' AND lease_expires_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_outbox_events_prune_done
    ON outbox_events (processed_at ASC, id ASC)
    WHERE status IN ('processed', 'dead_letter') AND processed_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_claim_due
    ON webhook_deliveries (next_attempt_at ASC, id ASC)
    WHERE status IN ('pending', 'failed');

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_claim_stale
    ON webhook_deliveries (lease_expires_at ASC, next_attempt_at ASC, id ASC)
    WHERE status = 'in_flight' AND lease_expires_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_webhook_status_created
    ON webhook_deliveries (webhook_id, status, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_prune_done
    ON webhook_deliveries (updated_at ASC, id ASC)
    WHERE status IN ('delivered', 'dead_letter');

-- Preview tokens, audit logs, users, sites, sessions, credentials
CREATE INDEX IF NOT EXISTS idx_preview_tokens_revoked_at
    ON preview_tokens (revoked_at)
    WHERE revoked_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_audit_logs_site_resource_created
    ON audit_logs (site_id, resource_type, resource_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_org_action_created
    ON audit_logs (organization_id, action, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_id
    ON audit_logs (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_users_org_created_id
    ON users (organization_id, created_at ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_users_org_role_status
    ON users (organization_id, role, status);

CREATE INDEX IF NOT EXISTS idx_sites_org_created_id
    ON sites (organization_id, created_at ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_user_invitations_org_created_id
    ON user_invitations (organization_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_user_sessions_active_user
    ON user_sessions (user_id)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_user_sessions_active_family
    ON user_sessions (family_id)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user_created
    ON webauthn_credentials (user_id, created_at ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_active_user
    ON password_reset_tokens (user_id)
    WHERE used_at IS NULL;
