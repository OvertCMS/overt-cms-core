-- Explicit auth state machines, partial uniqueness guards, and lifecycle constraints (SQLite)

-- 1. Organization bootstrap state machine: uninitialized -> initialized
ALTER TABLE organizations ADD COLUMN bootstrap_state TEXT NOT NULL DEFAULT 'uninitialized'
    CHECK (bootstrap_state IN ('uninitialized', 'initialized'));

UPDATE organizations
SET bootstrap_state = 'initialized'
WHERE EXISTS (
    SELECT 1 FROM users u WHERE u.organization_id = organizations.id
);

-- 2. User session lifecycle state machine: active -> rotated | revoked
ALTER TABLE user_sessions ADD COLUMN state TEXT NOT NULL DEFAULT 'active'
    CHECK (state IN ('active', 'rotated', 'revoked'));

UPDATE user_sessions
SET state = 'revoked'
WHERE revoked_at IS NOT NULL;

UPDATE user_sessions
SET state = 'rotated'
WHERE rotated_at IS NOT NULL AND revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at
    ON user_sessions (expires_at);

-- 3. TOTP MFA state machine: unconfigured -> pending_initial -> enabled -> pending_rotation
ALTER TABLE user_mfa ADD COLUMN totp_state TEXT NOT NULL DEFAULT 'unconfigured'
    CHECK (totp_state IN ('unconfigured', 'pending_initial', 'enabled', 'pending_rotation'));

ALTER TABLE user_mfa ADD COLUMN pending_expires_at TEXT;

UPDATE user_mfa
SET totp_state = 'pending_rotation'
WHERE totp_enabled <> 0 AND pending_totp_secret_encrypted <> '';

UPDATE user_mfa
SET totp_state = 'enabled'
WHERE totp_enabled <> 0 AND pending_totp_secret_encrypted = '';

UPDATE user_mfa
SET totp_state = 'pending_initial'
WHERE totp_enabled = 0 AND (pending_totp_secret_encrypted <> '' OR totp_secret_encrypted <> '');

-- 4. User invitation lifecycle state machine: pending -> accepted | revoked | superseded
ALTER TABLE user_invitations ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'accepted', 'revoked', 'superseded'));

ALTER TABLE user_invitations ADD COLUMN revoked_at TEXT;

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

-- 5. User account invariants: unique non-empty OIDC subject per org + status/role guards
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_org_oidc_unique
    ON users (organization_id, oidc_subject)
    WHERE oidc_subject <> '';

CREATE TRIGGER IF NOT EXISTS trg_users_validate_insert
BEFORE INSERT ON users
BEGIN
    SELECT CASE
        WHEN NEW.status NOT IN ('active', 'disabled') THEN RAISE(ABORT, 'invalid user status')
        WHEN NEW.role NOT IN ('owner', 'admin', 'editor', 'writer', 'viewer') THEN RAISE(ABORT, 'invalid user role')
    END;
END;

CREATE TRIGGER IF NOT EXISTS trg_users_validate_update
BEFORE UPDATE ON users
BEGIN
    SELECT CASE
        WHEN NEW.status NOT IN ('active', 'disabled') THEN RAISE(ABORT, 'invalid user status')
        WHEN NEW.role NOT IN ('owner', 'admin', 'editor', 'writer', 'viewer') THEN RAISE(ABORT, 'invalid user role')
    END;
END;
