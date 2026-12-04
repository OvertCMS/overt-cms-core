-- Explicit auth state machines, partial uniqueness guards, and lifecycle constraints (PostgreSQL)

-- 1. Organization bootstrap state machine: uninitialized -> initialized
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS bootstrap_state TEXT NOT NULL DEFAULT 'uninitialized';

DO $$
BEGIN
    ALTER TABLE organizations
        ADD CONSTRAINT chk_organizations_bootstrap_state
        CHECK (bootstrap_state IN ('uninitialized', 'initialized'));
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

UPDATE organizations
SET bootstrap_state = 'initialized'
WHERE EXISTS (
    SELECT 1 FROM users u WHERE u.organization_id = organizations.id
);

-- 2. User session lifecycle state machine: active -> rotated | revoked
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS state TEXT NOT NULL DEFAULT 'active';

DO $$
BEGIN
    ALTER TABLE user_sessions
        ADD CONSTRAINT chk_user_sessions_state
        CHECK (state IN ('active', 'rotated', 'revoked'));
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

UPDATE user_sessions
SET state = 'revoked'
WHERE revoked_at IS NOT NULL;

UPDATE user_sessions
SET state = 'rotated'
WHERE rotated_at IS NOT NULL AND revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at
    ON user_sessions (expires_at);

-- 3. TOTP MFA state machine: unconfigured -> pending_initial -> enabled -> pending_rotation
ALTER TABLE user_mfa ADD COLUMN IF NOT EXISTS totp_state TEXT NOT NULL DEFAULT 'unconfigured';
ALTER TABLE user_mfa ADD COLUMN IF NOT EXISTS pending_expires_at TIMESTAMPTZ;

DO $$
BEGIN
    ALTER TABLE user_mfa
        ADD CONSTRAINT chk_user_mfa_totp_state
        CHECK (totp_state IN ('unconfigured', 'pending_initial', 'enabled', 'pending_rotation'));
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

UPDATE user_mfa
SET totp_state = 'pending_rotation'
WHERE totp_enabled = TRUE AND pending_totp_secret_encrypted <> '';

UPDATE user_mfa
SET totp_state = 'enabled'
WHERE totp_enabled = TRUE AND pending_totp_secret_encrypted = '';

UPDATE user_mfa
SET totp_state = 'pending_initial'
WHERE totp_enabled = FALSE AND (pending_totp_secret_encrypted <> '' OR totp_secret_encrypted <> '');

-- 4. User invitation lifecycle state machine: pending -> accepted | revoked | superseded
ALTER TABLE user_invitations ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE user_invitations ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;

DO $$
BEGIN
    ALTER TABLE user_invitations
        ADD CONSTRAINT chk_user_invitations_status
        CHECK (status IN ('pending', 'accepted', 'revoked', 'superseded'));
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

UPDATE user_invitations
SET status = 'accepted'
WHERE accepted_at IS NOT NULL;

-- Supersede any older duplicate pending invitations before adding partial unique index.
UPDATE user_invitations
SET status = 'superseded'
WHERE status = 'pending'
  AND EXISTS (
      SELECT 1 FROM user_invitations newer
      WHERE newer.organization_id = user_invitations.organization_id
        AND newer.email = user_invitations.email
        AND newer.status = 'pending'
        AND (
            newer.created_at > user_invitations.created_at
            OR (newer.created_at = user_invitations.created_at AND newer.id > user_invitations.id)
        )
  );

CREATE UNIQUE INDEX IF NOT EXISTS idx_user_invitations_org_email_pending
    ON user_invitations (organization_id, email)
    WHERE status = 'pending';

-- 5. User account invariants: unique non-empty OIDC subject per org + status/role CHECK constraints
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_org_oidc_unique
    ON users (organization_id, oidc_subject)
    WHERE oidc_subject <> '';

DO $$
BEGIN
    ALTER TABLE users
        ADD CONSTRAINT chk_users_status
        CHECK (status IN ('active', 'disabled'));
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$
BEGIN
    ALTER TABLE users
        ADD CONSTRAINT chk_users_role
        CHECK (role IN ('owner', 'admin', 'editor', 'writer', 'viewer'));
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
