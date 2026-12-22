package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

// --- OrganizationStore bootstrap state extension ---

func (o *organizationStore) GetBootstrapState(ctx context.Context, orgID string) (string, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var state string
	if err := o.pool.QueryRow(qctx, `SELECT bootstrap_state FROM organizations WHERE id = $1`, orgID).Scan(&state); err != nil {
		return "", mapPGErr(err)
	}
	if state == "" {
		state = domain.OrgBootstrapUninitialized
	}
	return state, nil
}

// --- APIKeyStore ---

type apiKeyStore struct {
	pool *pgxpool.Pool
}

//nolint:gosec // SQL column list constant, not a credential
const pgAPIKeySelectCols = `
	id, site_id, name, key_prefix, secret_hash, preset,
	scopes, allowed_post_types, allowed_ips,
	rate_limit_rpm, daily_write_cap, daily_media_bytes_cap,
	expires_at, last_used_at, revoked_at, created_by, created_at
`

func (s *apiKeyStore) Create(ctx context.Context, key *domain.APIKey) error {
	if key == nil {
		return errors.New("postgres: api key must not be nil")
	}
	key.Normalize()
	scopesJSON, err := json.Marshal(key.Scopes)
	if err != nil {
		return fmt.Errorf("postgres: marshal api key scopes: %w", err)
	}
	allowedPTJSON, err := json.Marshal(key.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("postgres: marshal api key allowed_post_types: %w", err)
	}
	allowedIPsJSON, err := json.Marshal(key.AllowedIPs)
	if err != nil {
		return fmt.Errorf("postgres: marshal api key allowed_ips: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = s.pool.Exec(qctx, `
		INSERT INTO api_keys (
			id, site_id, name, key_prefix, secret_hash, preset,
			scopes, allowed_post_types, allowed_ips,
			rate_limit_rpm, daily_write_cap, daily_media_bytes_cap,
			expires_at, last_used_at, revoked_at, created_by, created_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7::jsonb, $8::jsonb, $9::jsonb,
			$10, $11, $12,
			$13, $14, $15, $16, $17
		)
	`,
		key.ID, key.SiteID, key.Name, key.KeyPrefix, key.SecretHash, key.Preset,
		scopesJSON, allowedPTJSON, allowedIPsJSON,
		key.RateLimitRPM, key.DailyWriteCap, key.DailyMediaBytesCap,
		utcPtr(key.ExpiresAt), utcPtr(key.LastUsedAt), utcPtr(key.RevokedAt),
		key.CreatedBy, key.CreatedAt.UTC(),
	)
	return mapPGErr(err)
}

func (s *apiKeyStore) GetByID(ctx context.Context, siteID, id string) (*domain.APIKey, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := s.pool.QueryRow(qctx, `
		SELECT `+pgAPIKeySelectCols+`
		FROM api_keys
		WHERE site_id = $1 AND id = $2
	`, siteID, id)
	return pgScanAPIKey(row)
}

func (s *apiKeyStore) GetByPrefix(ctx context.Context, keyPrefix string) (*domain.APIKey, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := s.pool.QueryRow(qctx, `
		SELECT `+pgAPIKeySelectCols+`
		FROM api_keys
		WHERE key_prefix = $1
	`, keyPrefix)
	return pgScanAPIKey(row)
}

func (s *apiKeyStore) ListBySite(ctx context.Context, siteID string) ([]domain.APIKey, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := s.pool.Query(qctx, `
		SELECT `+pgAPIKeySelectCols+`
		FROM api_keys
		WHERE site_id = $1
		ORDER BY created_at DESC, id DESC
	`, siteID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.APIKey, 0)
	for rows.Next() {
		k, err := pgScanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *k)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (s *apiKeyStore) Revoke(ctx context.Context, siteID, id string, revokedAt time.Time) error {
	_, err := s.RevokeAtomic(ctx, siteID, id, revokedAt)
	return err
}

func (s *apiKeyStore) RevokeAtomic(ctx context.Context, siteID, id string, revokedAt time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := s.pool.Exec(qctx, `
		UPDATE api_keys
		SET revoked_at = $1
		WHERE site_id = $2 AND id = $3 AND revoked_at IS NULL
	`, revokedAt.UTC(), siteID, id)
	if err != nil {
		return false, mapPGErr(err)
	}
	if tag.RowsAffected() > 0 {
		return true, nil
	}
	if _, err := s.GetByID(qctx, siteID, id); err != nil {
		return false, err
	}
	return false, nil
}

func (s *apiKeyStore) TouchLastUsed(ctx context.Context, id string, usedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 5*time.Second)
	defer cancel()

	_, err := s.pool.Exec(qctx, `
		UPDATE api_keys
		SET last_used_at = $1
		WHERE id = $2 AND revoked_at IS NULL
	`, usedAt.UTC(), id)
	return mapPGErr(err)
}

func (s *apiKeyStore) RotateSecretHash(ctx context.Context, id, expectedOldHash, newHash string) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 5*time.Second)
	defer cancel()

	tag, err := s.pool.Exec(qctx, `
		UPDATE api_keys
		SET secret_hash = $1
		WHERE id = $2 AND secret_hash = $3 AND revoked_at IS NULL
	`, newHash, id, expectedOldHash)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func pgScanAPIKey(row pgx.Row) (*domain.APIKey, error) {
	var (
		k               domain.APIKey
		scopesJSON      []byte
		allowedPTJSON   []byte
		allowedIPsJSON  []byte
		expiresAt, last *time.Time
		revokedAt       *time.Time
	)
	if err := row.Scan(
		&k.ID, &k.SiteID, &k.Name, &k.KeyPrefix, &k.SecretHash, &k.Preset,
		&scopesJSON, &allowedPTJSON, &allowedIPsJSON,
		&k.RateLimitRPM, &k.DailyWriteCap, &k.DailyMediaBytesCap,
		&expiresAt, &last, &revokedAt, &k.CreatedBy, &k.CreatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	if err := json.Unmarshal(scopesJSON, &k.Scopes); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal api key scopes: %w", err)
	}
	if err := json.Unmarshal(allowedPTJSON, &k.AllowedPostTypes); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal api key allowed_post_types: %w", err)
	}
	if err := json.Unmarshal(allowedIPsJSON, &k.AllowedIPs); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal api key allowed_ips: %w", err)
	}
	k.ExpiresAt = utcPtr(expiresAt)
	k.LastUsedAt = utcPtr(last)
	k.RevokedAt = utcPtr(revokedAt)
	k.CreatedAt = k.CreatedAt.UTC()
	k.Normalize()
	return &k, nil
}

// --- UserStore ---

type userStore struct {
	pool *pgxpool.Pool
}

const pgUserSelectCols = `
	id, organization_id, email, password_hash, display_name,
	avatar_asset_id, bio, title, timezone, locale,
	role, allowed_post_types, linked_author_entry_id, oidc_subject, status,
	password_change_recommended, created_at, updated_at
`

func pgCheckSeatLimitTx(ctx context.Context, tx pgx.Tx, orgID string, maxUsers int, now time.Time, includePending bool, excludeEmail string) error {
	if maxUsers <= 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, advisoryLockKey("org_seats", orgID)); err != nil {
		return fmt.Errorf("postgres: acquire org seats lock: %w", err)
	}
	var activeCount int
	if err := tx.QueryRow(ctx, `
		SELECT COUNT(*) FROM users WHERE organization_id = $1 AND status = $2
	`, orgID, domain.UserStatusActive).Scan(&activeCount); err != nil {
		return mapPGErr(err)
	}
	total := activeCount
	if includePending {
		var pendingCount int
		nowUTC := now.UTC()
		if excludeEmail != "" {
			if err := tx.QueryRow(ctx, `
				SELECT COUNT(*) FROM user_invitations
				WHERE organization_id = $1 AND status = $2 AND expires_at > $3 AND LOWER(email) <> LOWER($4)
			`, orgID, domain.InvitationStatusPending, nowUTC, excludeEmail).Scan(&pendingCount); err != nil {
				return mapPGErr(err)
			}
		} else {
			if err := tx.QueryRow(ctx, `
				SELECT COUNT(*) FROM user_invitations
				WHERE organization_id = $1 AND status = $2 AND expires_at > $3
			`, orgID, domain.InvitationStatusPending, nowUTC).Scan(&pendingCount); err != nil {
				return mapPGErr(err)
			}
		}
		total += pendingCount
	}
	if total >= maxUsers {
		return store.ErrSeatLimitExceeded
	}
	return nil
}

func (u *userStore) Create(ctx context.Context, user *domain.User) error {
	return u.CreateWithinSeatLimit(ctx, user, 0, time.Time{})
}

func (u *userStore) CreateWithinSeatLimit(ctx context.Context, user *domain.User, maxUsers int, now time.Time) error {
	if user == nil {
		return errors.New("postgres: user must not be nil")
	}
	user.Normalize()
	ptJSON, err := json.Marshal(user.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("postgres: marshal user allowed_post_types: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin create user tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	// Serialize multi-node concurrent signups against the parent organization row.
	var lockedOrgID string
	if err := tx.QueryRow(qctx, `SELECT id FROM organizations WHERE id = $1 FOR NO KEY UPDATE`, user.OrganizationID).Scan(&lockedOrgID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: organization not found", store.ErrForeignKeyViolation)
		}
		return mapPGErr(err)
	}
	if maxUsers > 0 {
		if err := pgCheckSeatLimitTx(qctx, tx, user.OrganizationID, maxUsers, now, true, user.Email); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(qctx, `
		INSERT INTO users (
			id, organization_id, email, password_hash, display_name,
			avatar_asset_id, bio, title, timezone, locale,
			role, allowed_post_types, linked_author_entry_id, oidc_subject, status,
			password_change_recommended, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5,
			$6, $7, $8, $9, $10,
			$11, $12::jsonb, $13, $14, $15,
			$16, $17, $18
		)
	`,
		user.ID, user.OrganizationID, user.Email, user.PasswordHash, user.DisplayName,
		user.AvatarAssetID, user.Bio, user.Title, user.Timezone, user.Locale,
		user.Role, ptJSON, user.LinkedAuthorEntryID, user.OIDCSubject, user.Status,
		user.PasswordChangeRecommended, user.CreatedAt.UTC(), user.UpdatedAt.UTC(),
	); err != nil {
		return mapPGErr(err)
	}
	return tx.Commit(qctx)
}

func (u *userStore) CreateInitialOwner(ctx context.Context, orgID string, user *domain.User) error {
	if user == nil {
		return errors.New("postgres: user must not be nil")
	}
	if orgID == "" {
		orgID = user.OrganizationID
	}
	if user.OrganizationID == "" {
		user.OrganizationID = orgID
	}
	user.Normalize()
	ptJSON, err := json.Marshal(user.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("postgres: marshal user allowed_post_types: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin create initial owner tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	if _, err := tx.Exec(qctx, `SELECT pg_advisory_xact_lock($1)`, advisoryLockKey("initial_owner", orgID)); err != nil {
		return fmt.Errorf("postgres: acquire initial owner lock: %w", err)
	}

	// Atomically transition organization bootstrap_state: uninitialized -> initialized.
	tag, err := tx.Exec(qctx, `
		UPDATE organizations
		SET bootstrap_state = $1
		WHERE id = $2 AND bootstrap_state = $3
	`, domain.OrgBootstrapInitialized, orgID, domain.OrgBootstrapUninitialized)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		var exists int
		if qErr := tx.QueryRow(qctx, `SELECT 1 FROM organizations WHERE id = $1`, orgID).Scan(&exists); qErr != nil {
			return mapPGErr(qErr)
		}
		return fmt.Errorf("%w: organization already initialized", store.ErrConflict)
	}

	var existingCount int64
	if err := tx.QueryRow(qctx, `SELECT COUNT(*) FROM users WHERE organization_id = $1`, orgID).Scan(&existingCount); err != nil {
		return mapPGErr(err)
	}
	if existingCount > 0 {
		return fmt.Errorf("%w: organization already has an initial owner", store.ErrConflict)
	}

	if _, err := tx.Exec(qctx, `
		INSERT INTO users (
			id, organization_id, email, password_hash, display_name,
			avatar_asset_id, bio, title, timezone, locale,
			role, allowed_post_types, linked_author_entry_id, oidc_subject, status,
			password_change_recommended, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5,
			$6, $7, $8, $9, $10,
			$11, $12::jsonb, $13, $14, $15,
			$16, $17, $18
		)
	`,
		user.ID, user.OrganizationID, user.Email, user.PasswordHash, user.DisplayName,
		user.AvatarAssetID, user.Bio, user.Title, user.Timezone, user.Locale,
		user.Role, ptJSON, user.LinkedAuthorEntryID, user.OIDCSubject, user.Status,
		user.PasswordChangeRecommended, user.CreatedAt.UTC(), user.UpdatedAt.UTC(),
	); err != nil {
		return mapPGErr(err)
	}

	return tx.Commit(qctx)
}

func (u *userStore) GetByID(ctx context.Context, id string) (*domain.User, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.pool.QueryRow(qctx, `SELECT `+pgUserSelectCols+` FROM users WHERE id = $1`, id)
	return pgScanUser(row)
}

func (u *userStore) GetByEmail(ctx context.Context, orgID, email string) (*domain.User, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.pool.QueryRow(qctx, `SELECT `+pgUserSelectCols+` FROM users WHERE organization_id = $1 AND email = $2`, orgID, email)
	return pgScanUser(row)
}

func (u *userStore) GetByOIDCSubject(ctx context.Context, orgID, subject string) (*domain.User, error) {
	if subject == "" {
		return nil, store.ErrNotFound
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.pool.QueryRow(qctx, `SELECT `+pgUserSelectCols+` FROM users WHERE organization_id = $1 AND oidc_subject = $2`, orgID, subject)
	return pgScanUser(row)
}

func (u *userStore) ListByOrg(ctx context.Context, orgID string) ([]domain.User, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := u.pool.Query(qctx, `
		SELECT `+pgUserSelectCols+`
		FROM users
		WHERE organization_id = $1
		ORDER BY created_at ASC, id ASC
	`, orgID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.User, 0)
	for rows.Next() {
		usr, err := pgScanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *usr)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (u *userStore) CountByOrg(ctx context.Context, orgID string) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var n int64
	if err := u.pool.QueryRow(qctx, `SELECT COUNT(*) FROM users WHERE organization_id = $1`, orgID).Scan(&n); err != nil {
		return 0, mapPGErr(err)
	}
	return n, nil
}

func (u *userStore) CountActiveByRole(ctx context.Context, orgID, role string) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var n int64
	if err := u.pool.QueryRow(qctx, `SELECT COUNT(*) FROM users WHERE organization_id = $1 AND role = $2 AND status = 'active'`, orgID, role).Scan(&n); err != nil {
		return 0, mapPGErr(err)
	}
	return n, nil
}

func (u *userStore) Update(ctx context.Context, user *domain.User) error {
	if user == nil {
		return errors.New("postgres: user must not be nil")
	}
	user.Normalize()
	ptJSON, err := json.Marshal(user.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("postgres: marshal user allowed_post_types: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := u.pool.Exec(qctx, `
		UPDATE users
		SET
			email = $1,
			password_hash = $2,
			display_name = $3,
			avatar_asset_id = $4,
			bio = $5,
			title = $6,
			timezone = $7,
			locale = $8,
			role = $9,
			allowed_post_types = $10::jsonb,
			linked_author_entry_id = $11,
			oidc_subject = $12,
			status = $13,
			password_change_recommended = $14,
			updated_at = $15
		WHERE id = $16
	`,
		user.Email, user.PasswordHash, user.DisplayName,
		user.AvatarAssetID, user.Bio, user.Title, user.Timezone, user.Locale,
		user.Role, ptJSON, user.LinkedAuthorEntryID, user.OIDCSubject, user.Status,
		user.PasswordChangeRecommended, user.UpdatedAt.UTC(), user.ID,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (u *userStore) UpdateProfile(ctx context.Context, user *domain.User) error {
	if user == nil {
		return errors.New("postgres: user must not be nil")
	}
	user.Normalize()

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := u.pool.Exec(qctx, `
		UPDATE users
		SET
			display_name = $1,
			avatar_asset_id = $2,
			bio = $3,
			title = $4,
			timezone = $5,
			locale = $6,
			linked_author_entry_id = $7,
			updated_at = $8
		WHERE id = $9
	`,
		user.DisplayName, user.AvatarAssetID, user.Bio, user.Title,
		user.Timezone, user.Locale, user.LinkedAuthorEntryID,
		user.UpdatedAt.UTC(), user.ID,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (u *userStore) DismissPasswordChangePrompt(ctx context.Context, userID string, updatedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := u.pool.Exec(qctx, `
		UPDATE users
		SET password_change_recommended = FALSE, updated_at = $1
		WHERE id = $2
	`, updatedAt.UTC(), userID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (u *userStore) UpdatePasswordAtomic(ctx context.Context, userID, expectedPasswordHash, newPasswordHash, keepSessionID string, now time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin update password tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var curStatus, curHash string
	if err := tx.QueryRow(qctx, `SELECT status, password_hash FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&curStatus, &curHash); err != nil {
		return mapPGErr(err)
	}
	if curStatus != domain.UserStatusActive {
		return store.ErrUserDisabled
	}
	if curHash != expectedPasswordHash {
		return fmt.Errorf("%w: password changed concurrently", store.ErrConflict)
	}

	nowUTC := now.UTC()
	tag, err := tx.Exec(qctx, `
		UPDATE users
		SET password_hash = $1, password_change_recommended = FALSE, updated_at = $2
		WHERE id = $3 AND status = 'active' AND password_hash = $4
	`, newPasswordHash, nowUTC, userID, expectedPasswordHash)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: password changed concurrently", store.ErrConflict)
	}

	if keepSessionID == "" {
		if _, err := tx.Exec(qctx, `
			UPDATE user_sessions
			SET state = $1, revoked_at = $2
			WHERE user_id = $3 AND revoked_at IS NULL
		`, domain.SessionStateRevoked, nowUTC, userID); err != nil {
			return mapPGErr(err)
		}
	} else {
		if _, err := tx.Exec(qctx, `
			UPDATE user_sessions
			SET state = $1, revoked_at = $2
			WHERE user_id = $3 AND id != $4 AND revoked_at IS NULL
		`, domain.SessionStateRevoked, nowUTC, userID, keepSessionID); err != nil {
			return mapPGErr(err)
		}
	}

	return tx.Commit(qctx)
}

func (u *userStore) UpdateRoleAtomic(ctx context.Context, user *domain.User, ensureAtLeastOneOwner bool) error {
	if user == nil {
		return errors.New("postgres: user must not be nil")
	}
	user.Normalize()
	ptJSON, err := json.Marshal(user.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("postgres: marshal user allowed_post_types: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin update role tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var existingOrgID, existingRole, existingStatus string
	if err := tx.QueryRow(qctx, `SELECT organization_id, role, status FROM users WHERE id = $1`, user.ID).Scan(&existingOrgID, &existingRole, &existingStatus); err != nil {
		return mapPGErr(err)
	}

	_ = ensureAtLeastOneOwner
	if _, err := tx.Exec(qctx, `SELECT pg_advisory_xact_lock($1)`, advisoryLockKey("org_owners", existingOrgID)); err != nil {
		return fmt.Errorf("postgres: acquire org owners lock: %w", err)
	}
	// Re-read current role and status under the lock and lock user row against concurrent session mutations.
	if err := tx.QueryRow(qctx, `SELECT role, status FROM users WHERE id = $1 FOR UPDATE`, user.ID).Scan(&existingRole, &existingStatus); err != nil {
		return mapPGErr(err)
	}
	if existingRole == "owner" && existingStatus == domain.UserStatusActive &&
		(user.Role != "owner" || user.Status != domain.UserStatusActive) {
		var activeOwners int64
		if err := tx.QueryRow(qctx, `
			SELECT COUNT(*) FROM users
			WHERE organization_id = $1 AND role = 'owner' AND status = 'active'
		`, existingOrgID).Scan(&activeOwners); err != nil {
			return mapPGErr(err)
		}
		if activeOwners <= 1 {
			return fmt.Errorf("%w: cannot demote or disable the last active owner", store.ErrConflict)
		}
	}

	updatedUTC := user.UpdatedAt.UTC()
	tag, err := tx.Exec(qctx, `
		UPDATE users
		SET
			email = $1,
			password_hash = $2,
			display_name = $3,
			avatar_asset_id = $4,
			bio = $5,
			title = $6,
			timezone = $7,
			locale = $8,
			role = $9,
			allowed_post_types = $10::jsonb,
			linked_author_entry_id = $11,
			oidc_subject = $12,
			status = $13,
			password_change_recommended = $14,
			updated_at = $15
		WHERE id = $16
	`,
		user.Email, user.PasswordHash, user.DisplayName,
		user.AvatarAssetID, user.Bio, user.Title, user.Timezone, user.Locale,
		user.Role, ptJSON, user.LinkedAuthorEntryID, user.OIDCSubject, user.Status,
		user.PasswordChangeRecommended, updatedUTC, user.ID,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	if user.Status == domain.UserStatusDisabled {
		if _, err := tx.Exec(qctx, `
			UPDATE user_sessions
			SET state = $1, revoked_at = $2
			WHERE user_id = $3 AND revoked_at IS NULL
		`, domain.SessionStateRevoked, updatedUTC, user.ID); err != nil {
			return mapPGErr(err)
		}
	}
	return tx.Commit(qctx)
}

func (u *userStore) UpdateRoleAndStatusAtomic(ctx context.Context, userID, role string, allowedPostTypes []string, status string, now time.Time) error {
	return u.UpdateRoleAndStatusAtomicWithinSeatLimit(ctx, userID, role, allowedPostTypes, status, 0, now)
}

func (u *userStore) UpdateRoleAndStatusAtomicWithinSeatLimit(ctx context.Context, userID, role string, allowedPostTypes []string, status string, maxUsers int, now time.Time) error {
	return u.UpdateUserAccessAtomic(ctx, store.UserAccessUpdateParams{
		UserID:              userID,
		Role:                role,
		AllowedPostTypes:    allowedPostTypes,
		SetAllowedPostTypes: true,
		Status:              status,
		MaxUsers:            maxUsers,
		Now:                 now,
	})
}

func (u *userStore) UpdateUserAccessAtomic(ctx context.Context, params store.UserAccessUpdateParams) error {
	var ptJSON []byte
	if params.SetAllowedPostTypes {
		pts := params.AllowedPostTypes
		if pts == nil {
			pts = []string{}
		}
		var err error
		ptJSON, err = json.Marshal(pts)
		if err != nil {
			return fmt.Errorf("postgres: marshal user allowed_post_types: %w", err)
		}
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin update role and status tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var existingOrgID, existingRole, existingStatus string
	if err := tx.QueryRow(qctx, `SELECT organization_id, role, status FROM users WHERE id = $1`, params.UserID).Scan(&existingOrgID, &existingRole, &existingStatus); err != nil {
		return mapPGErr(err)
	}

	if _, err := tx.Exec(qctx, `SELECT pg_advisory_xact_lock($1)`, advisoryLockKey("org_owners", existingOrgID)); err != nil {
		return fmt.Errorf("postgres: acquire org owners lock: %w", err)
	}

	var (
		existingPTJSON []byte
		actorOrgID     string
		actorRole      string
		actorStatus    string
		actorPTJSON    []byte
		hasActorRow    bool
	)
	lockTarget := func() error {
		return tx.QueryRow(qctx, `SELECT organization_id, role, status, allowed_post_types FROM users WHERE id = $1 FOR UPDATE`, params.UserID).
			Scan(&existingOrgID, &existingRole, &existingStatus, &existingPTJSON)
	}
	lockActor := func() error {
		err := tx.QueryRow(qctx, `SELECT organization_id, role, status, allowed_post_types FROM users WHERE id = $1 FOR UPDATE`, params.ActorUserID).
			Scan(&actorOrgID, &actorRole, &actorStatus, &actorPTJSON)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: actor user not found", store.ErrForbidden)
		}
		if err != nil {
			return mapPGErr(err)
		}
		hasActorRow = true
		return nil
	}

	// Acquire row-level FOR UPDATE locks in deterministic sorted ID order to prevent deadlocks
	// when concurrent requests touch overlapping actor/target user rows.
	if params.ActorUserID != "" && params.ValidateActor != nil && params.ActorUserID != params.UserID {
		if params.ActorUserID < params.UserID {
			if err := lockActor(); err != nil {
				return err
			}
			if err := lockTarget(); err != nil {
				return mapPGErr(err)
			}
		} else {
			if err := lockTarget(); err != nil {
				return mapPGErr(err)
			}
			if err := lockActor(); err != nil {
				return err
			}
		}
	} else {
		if err := lockTarget(); err != nil {
			return mapPGErr(err)
		}
		if params.ActorUserID != "" && params.ValidateActor != nil && params.ActorUserID == params.UserID {
			actorOrgID, actorRole, actorStatus, actorPTJSON = existingOrgID, existingRole, existingStatus, existingPTJSON
			hasActorRow = true
		}
	}

	role := params.Role
	if role == "" {
		role = existingRole
	}
	status := params.Status
	if status == "" {
		status = existingStatus
	}
	nextPTJSON := existingPTJSON
	if params.SetAllowedPostTypes {
		nextPTJSON = ptJSON
	}

	if hasActorRow && params.ValidateActor != nil {
		if actorOrgID != existingOrgID {
			return fmt.Errorf("%w: actor belongs to a different organization", store.ErrForbidden)
		}
		var actorPTs []string
		if len(actorPTJSON) > 0 {
			if err := json.Unmarshal(actorPTJSON, &actorPTs); err != nil {
				return fmt.Errorf("postgres: unmarshal actor allowed_post_types: %w", err)
			}
		}
		actorUser := &domain.User{
			ID:               params.ActorUserID,
			OrganizationID:   actorOrgID,
			Role:             actorRole,
			Status:           actorStatus,
			AllowedPostTypes: actorPTs,
		}
		if err := params.ValidateActor(actorUser, existingRole, role); err != nil {
			return err
		}
	}

	if params.RequireNonOwner && (existingRole == "owner" || role == "owner") {
		return fmt.Errorf("%w: only an organization owner can assign or modify the owner role", store.ErrForbidden)
	}
	if params.MaxUsers > 0 && existingStatus != domain.UserStatusActive && status == domain.UserStatusActive {
		if err := pgCheckSeatLimitTx(qctx, tx, existingOrgID, params.MaxUsers, params.Now, true, ""); err != nil {
			return err
		}
	}
	if existingRole == "owner" && existingStatus == domain.UserStatusActive &&
		(role != "owner" || status != domain.UserStatusActive) {
		var activeOwners int64
		if err := tx.QueryRow(qctx, `
			SELECT COUNT(*) FROM users
			WHERE organization_id = $1 AND role = 'owner' AND status = 'active'
		`, existingOrgID).Scan(&activeOwners); err != nil {
			return mapPGErr(err)
		}
		if activeOwners <= 1 {
			return fmt.Errorf("%w: cannot demote or disable the last active owner", store.ErrConflict)
		}
	}

	nowUTC := params.Now.UTC()
	tag, err := tx.Exec(qctx, `
		UPDATE users
		SET role = $1, allowed_post_types = $2::jsonb, status = $3, updated_at = $4
		WHERE id = $5
	`, role, nextPTJSON, status, nowUTC, params.UserID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}

	if status == domain.UserStatusDisabled {
		if _, err := tx.Exec(qctx, `
			UPDATE user_sessions
			SET state = $1, revoked_at = $2
			WHERE user_id = $3 AND revoked_at IS NULL
		`, domain.SessionStateRevoked, nowUTC, params.UserID); err != nil {
			return mapPGErr(err)
		}
	}
	return tx.Commit(qctx)
}

func (u *userStore) LinkOIDCSubjectAtomic(ctx context.Context, userID, oidcSubject string, updatedAt time.Time) error {
	if strings.TrimSpace(oidcSubject) == "" {
		return errors.New("postgres: oidc subject must not be empty")
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin link oidc tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var curStatus, curSubject string
	if err := tx.QueryRow(qctx, `SELECT status, oidc_subject FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&curStatus, &curSubject); err != nil {
		return mapPGErr(err)
	}
	if curStatus != domain.UserStatusActive {
		return store.ErrUserDisabled
	}
	if curSubject != "" && curSubject != oidcSubject {
		return fmt.Errorf("%w: account already linked to a different OIDC subject", store.ErrConflict)
	}

	tag, err := tx.Exec(qctx, `
		UPDATE users
		SET oidc_subject = $1, updated_at = $2
		WHERE id = $3 AND status = 'active' AND (oidc_subject = '' OR oidc_subject = $4)
	`, oidcSubject, updatedAt.UTC(), userID, oidcSubject)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: oidc link state changed concurrently", store.ErrConflict)
	}
	return tx.Commit(qctx)
}

func pgScanUser(row pgx.Row) (*domain.User, error) {
	var (
		usr    domain.User
		ptJSON []byte
	)
	if err := row.Scan(
		&usr.ID, &usr.OrganizationID, &usr.Email, &usr.PasswordHash, &usr.DisplayName,
		&usr.AvatarAssetID, &usr.Bio, &usr.Title, &usr.Timezone, &usr.Locale,
		&usr.Role, &ptJSON, &usr.LinkedAuthorEntryID, &usr.OIDCSubject, &usr.Status,
		&usr.PasswordChangeRecommended, &usr.CreatedAt, &usr.UpdatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	if err := json.Unmarshal(ptJSON, &usr.AllowedPostTypes); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal user allowed_post_types: %w", err)
	}
	usr.CreatedAt = usr.CreatedAt.UTC()
	usr.UpdatedAt = usr.UpdatedAt.UTC()
	usr.Normalize()
	return &usr, nil
}

// --- Invitations ---

const pgInvitationSelectCols = `
	id, organization_id, email, role, allowed_post_types,
	token_hash, status, expires_at, accepted_at, revoked_at, created_by, created_at
`

func (u *userStore) CreateInvitation(ctx context.Context, inv *domain.UserInvitation) error {
	if inv == nil {
		return errors.New("postgres: invitation must not be nil")
	}
	inv.Normalize()
	ptJSON, err := json.Marshal(inv.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("postgres: marshal invitation allowed_post_types: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = u.pool.Exec(qctx, `
		INSERT INTO user_invitations (
			id, organization_id, email, role, allowed_post_types,
			token_hash, status, expires_at, accepted_at, revoked_at, created_by, created_at
		) VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11, $12)
	`,
		inv.ID, inv.OrganizationID, inv.Email, inv.Role, ptJSON,
		inv.TokenHash, inv.Status, inv.ExpiresAt.UTC(), utcPtr(inv.AcceptedAt), utcPtr(inv.RevokedAt),
		inv.CreatedBy, inv.CreatedAt.UTC(),
	)
	return mapPGErr(err)
}

func (u *userStore) CreateInvitationSupersedingPending(ctx context.Context, inv *domain.UserInvitation, now time.Time) error {
	return u.CreateInvitationSupersedingPendingWithinSeatLimit(ctx, inv, 0, now)
}

func (u *userStore) CreateInvitationSupersedingPendingWithinSeatLimit(ctx context.Context, inv *domain.UserInvitation, maxUsers int, now time.Time) error {
	if inv == nil {
		return errors.New("postgres: invitation must not be nil")
	}
	inv.Status = domain.InvitationStatusPending
	inv.Normalize()
	ptJSON, err := json.Marshal(inv.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("postgres: marshal invitation allowed_post_types: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin create invitation tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var lockedOrgID string
	if err := tx.QueryRow(qctx, `SELECT id FROM organizations WHERE id = $1 FOR NO KEY UPDATE`, inv.OrganizationID).Scan(&lockedOrgID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: organization not found", store.ErrForeignKeyViolation)
		}
		return mapPGErr(err)
	}
	if maxUsers > 0 {
		if err := pgCheckSeatLimitTx(qctx, tx, inv.OrganizationID, maxUsers, now, true, inv.Email); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(qctx, `SELECT pg_advisory_xact_lock($1)`, advisoryLockKey("invite_email", inv.OrganizationID+":"+inv.Email)); err != nil {
		return fmt.Errorf("postgres: acquire invite lock: %w", err)
	}

	if _, err := tx.Exec(qctx, `
		UPDATE user_invitations
		SET status = $1, revoked_at = $2
		WHERE organization_id = $3 AND email = $4 AND status = $5
	`, domain.InvitationStatusSuperseded, now.UTC(), inv.OrganizationID, inv.Email, domain.InvitationStatusPending); err != nil {
		return mapPGErr(err)
	}

	if _, err := tx.Exec(qctx, `
		INSERT INTO user_invitations (
			id, organization_id, email, role, allowed_post_types,
			token_hash, status, expires_at, accepted_at, revoked_at, created_by, created_at
		) VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11, $12)
	`,
		inv.ID, inv.OrganizationID, inv.Email, inv.Role, ptJSON,
		inv.TokenHash, inv.Status, inv.ExpiresAt.UTC(), utcPtr(inv.AcceptedAt), utcPtr(inv.RevokedAt),
		inv.CreatedBy, inv.CreatedAt.UTC(),
	); err != nil {
		return mapPGErr(err)
	}

	return tx.Commit(qctx)
}

func (u *userStore) RevokeInvitation(ctx context.Context, orgID, id string, revokedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin revoke invitation tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var status string
	if err := tx.QueryRow(qctx, `
		SELECT status FROM user_invitations WHERE organization_id = $1 AND id = $2 FOR UPDATE
	`, orgID, id).Scan(&status); err != nil {
		return mapPGErr(err)
	}
	switch status {
	case domain.InvitationStatusAccepted:
		return store.ErrInvitationAlreadyAccepted
	case domain.InvitationStatusRevoked, domain.InvitationStatusSuperseded:
		return store.ErrInvitationRevoked
	}

	tag, err := tx.Exec(qctx, `
		UPDATE user_invitations
		SET status = $1, revoked_at = $2
		WHERE organization_id = $3 AND id = $4 AND status = $5
	`, domain.InvitationStatusRevoked, revokedAt.UTC(), orgID, id, domain.InvitationStatusPending)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrConflict
	}
	return tx.Commit(qctx)
}

func (u *userStore) GetInvitationByTokenHash(ctx context.Context, tokenHash string) (*domain.UserInvitation, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.pool.QueryRow(qctx, `
		SELECT `+pgInvitationSelectCols+`
		FROM user_invitations
		WHERE token_hash = $1
	`, tokenHash)
	return pgScanInvitation(row)
}

func (u *userStore) ListInvitationsByOrg(ctx context.Context, orgID string) ([]domain.UserInvitation, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := u.pool.Query(qctx, `
		SELECT `+pgInvitationSelectCols+`
		FROM user_invitations
		WHERE organization_id = $1
		ORDER BY created_at DESC, id DESC
	`, orgID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.UserInvitation, 0)
	for rows.Next() {
		inv, err := pgScanInvitation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inv)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (u *userStore) MarkInvitationAccepted(ctx context.Context, id string, acceptedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	accUTC := acceptedAt.UTC()
	tag, err := u.pool.Exec(qctx, `
		UPDATE user_invitations
		SET status = $1, accepted_at = $2
		WHERE id = $3 AND status = $4 AND accepted_at IS NULL AND expires_at > $5
	`, domain.InvitationStatusAccepted, accUTC, id, domain.InvitationStatusPending, accUTC)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrConflict
	}
	return nil
}

func (u *userStore) AcceptInvitationAtomic(ctx context.Context, invID string, now time.Time, user *domain.User) error {
	return u.AcceptInvitationAtomicWithinSeatLimit(ctx, invID, 0, now, user)
}

func (u *userStore) AcceptInvitationAtomicWithinSeatLimit(ctx context.Context, invID string, maxUsers int, now time.Time, user *domain.User) error {
	if user == nil {
		return errors.New("postgres: user must not be nil")
	}
	user.Normalize()
	ptJSON, err := json.Marshal(user.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("postgres: marshal user allowed_post_types: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin accept invitation tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	if user.OrganizationID != "" {
		var lockedOrgID string
		if err := tx.QueryRow(qctx, `SELECT id FROM organizations WHERE id = $1 FOR NO KEY UPDATE`, user.OrganizationID).Scan(&lockedOrgID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("%w: organization not found", store.ErrForeignKeyViolation)
			}
			return mapPGErr(err)
		}
		if maxUsers > 0 {
			if err := pgCheckSeatLimitTx(qctx, tx, user.OrganizationID, maxUsers, now, false, ""); err != nil {
				return err
			}
		}
	}

	var (
		status     string
		expiresAt  time.Time
		acceptedAt *time.Time
		revokedAt  *time.Time
	)
	if err := tx.QueryRow(qctx, `
		SELECT status, expires_at, accepted_at, revoked_at
		FROM user_invitations
		WHERE id = $1
		FOR UPDATE
	`, invID).Scan(&status, &expiresAt, &acceptedAt, &revokedAt); err != nil {
		return mapPGErr(err)
	}

	nowUTC := now.UTC()
	if status == domain.InvitationStatusAccepted || acceptedAt != nil {
		return store.ErrInvitationAlreadyAccepted
	}
	if status == domain.InvitationStatusRevoked || status == domain.InvitationStatusSuperseded || revokedAt != nil {
		return store.ErrInvitationRevoked
	}
	if !expiresAt.UTC().After(nowUTC) {
		return store.ErrInvitationExpired
	}

	tag, err := tx.Exec(qctx, `
		UPDATE user_invitations
		SET status = $1, accepted_at = $2
		WHERE id = $3 AND status = $4 AND accepted_at IS NULL AND expires_at > $5
	`, domain.InvitationStatusAccepted, nowUTC, invID, domain.InvitationStatusPending, nowUTC)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrInvitationAlreadyAccepted
	}

	if _, err := tx.Exec(qctx, `
		INSERT INTO users (
			id, organization_id, email, password_hash, display_name,
			avatar_asset_id, bio, title, timezone, locale,
			role, allowed_post_types, linked_author_entry_id, oidc_subject, status,
			password_change_recommended, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5,
			$6, $7, $8, $9, $10,
			$11, $12::jsonb, $13, $14, $15,
			$16, $17, $18
		)
	`,
		user.ID, user.OrganizationID, user.Email, user.PasswordHash, user.DisplayName,
		user.AvatarAssetID, user.Bio, user.Title, user.Timezone, user.Locale,
		user.Role, ptJSON, user.LinkedAuthorEntryID, user.OIDCSubject, user.Status,
		user.PasswordChangeRecommended, user.CreatedAt.UTC(), user.UpdatedAt.UTC(),
	); err != nil {
		return mapPGErr(err)
	}

	return tx.Commit(qctx)
}

func (u *userStore) PruneExpiredInvitations(ctx context.Context, before time.Time, limit int) (int64, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	if before.IsZero() {
		before = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	beforeUTC := before.UTC()
	tag, err := u.pool.Exec(qctx, `
		DELETE FROM user_invitations
		WHERE id IN (
			SELECT id
			FROM user_invitations
			WHERE expires_at <= $1
			   OR (accepted_at IS NOT NULL AND accepted_at <= $1)
			   OR (revoked_at IS NOT NULL AND revoked_at <= $1)
			ORDER BY expires_at ASC, id ASC
			LIMIT $2
		)
	`, beforeUTC, limit)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return tag.RowsAffected(), nil
}

func pgScanInvitation(row pgx.Row) (*domain.UserInvitation, error) {
	var (
		inv        domain.UserInvitation
		ptJSON     []byte
		acceptedAt *time.Time
		revokedAt  *time.Time
	)
	if err := row.Scan(
		&inv.ID, &inv.OrganizationID, &inv.Email, &inv.Role, &ptJSON,
		&inv.TokenHash, &inv.Status, &inv.ExpiresAt, &acceptedAt, &revokedAt, &inv.CreatedBy, &inv.CreatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	if err := json.Unmarshal(ptJSON, &inv.AllowedPostTypes); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal invitation allowed_post_types: %w", err)
	}
	inv.ExpiresAt = inv.ExpiresAt.UTC()
	inv.AcceptedAt = utcPtr(acceptedAt)
	inv.RevokedAt = utcPtr(revokedAt)
	inv.CreatedAt = inv.CreatedAt.UTC()
	inv.Normalize()
	return &inv, nil
}

// --- Sessions ---

const pgSessionSelectCols = `
	id, user_id, family_id, refresh_token_hash, state, mfa_verified_at,
	ip_address, user_agent, expires_at, rotated_at, revoked_at, created_at
`

func (u *userStore) CreateSession(ctx context.Context, sess *domain.UserSession) error {
	if sess == nil {
		return errors.New("postgres: session must not be nil")
	}
	sess.Normalize()

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin create session tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	// Lock user row FOR UPDATE so disabling a user serializes with concurrent login/session creation.
	var userStatus string
	if err := tx.QueryRow(qctx, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, sess.UserID).Scan(&userStatus); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: user not found for session", store.ErrForeignKeyViolation)
		}
		return mapPGErr(err)
	}
	if userStatus != domain.UserStatusActive {
		return store.ErrUserDisabled
	}

	if _, err := tx.Exec(qctx, `
		INSERT INTO user_sessions (
			id, user_id, family_id, refresh_token_hash, state, mfa_verified_at,
			ip_address, user_agent, expires_at, rotated_at, revoked_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`,
		sess.ID, sess.UserID, sess.FamilyID, sess.RefreshTokenHash, sess.State, utcPtr(sess.MFAVerifiedAt),
		sess.IPAddress, sess.UserAgent, sess.ExpiresAt.UTC(),
		utcPtr(sess.RotatedAt), utcPtr(sess.RevokedAt), sess.CreatedAt.UTC(),
	); err != nil {
		return mapPGErr(err)
	}
	return tx.Commit(qctx)
}

func (u *userStore) GetSessionByID(ctx context.Context, id string) (*domain.UserSession, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.pool.QueryRow(qctx, `SELECT `+pgSessionSelectCols+` FROM user_sessions WHERE id = $1`, id)
	return pgScanSession(row)
}

func (u *userStore) GetSessionByRefreshHash(ctx context.Context, refreshTokenHash string) (*domain.UserSession, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.pool.QueryRow(qctx, `SELECT `+pgSessionSelectCols+` FROM user_sessions WHERE refresh_token_hash = $1`, refreshTokenHash)
	return pgScanSession(row)
}

func (u *userStore) RotateSession(ctx context.Context, oldSessionID string, rotatedAt time.Time, newSession *domain.UserSession) error {
	if newSession == nil {
		return errors.New("postgres: new session must not be nil")
	}
	newSession.Normalize()

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return err
	}
	defer rollbackTx(qctx, tx)

	// Lock the user row FOR UPDATE to serialize rotation against concurrent Logout/LogoutAll/Disable
	// so newly inserted child sessions cannot escape MVCC revocation under READ COMMITTED.
	var userStatus string
	if err := tx.QueryRow(qctx, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, newSession.UserID).Scan(&userStatus); err != nil {
		return mapPGErr(err)
	}
	if userStatus != domain.UserStatusActive {
		return store.ErrUserDisabled
	}

	var (
		curState  string
		rotatedTS *time.Time
		revokedTS *time.Time
		expiresAt time.Time
	)
	if err := tx.QueryRow(qctx, `
		SELECT state, rotated_at, revoked_at, expires_at
		FROM user_sessions
		WHERE id = $1
		FOR UPDATE
	`, oldSessionID).Scan(&curState, &rotatedTS, &revokedTS, &expiresAt); err != nil {
		return mapPGErr(err)
	}

	rotUTC := rotatedAt.UTC()
	// Check revoked and expired BEFORE rotated so logged-out/expired sessions never trigger false compromise alarms.
	if curState == domain.SessionStateRevoked || revokedTS != nil {
		return store.ErrSessionRevoked
	}
	if !expiresAt.UTC().After(rotUTC) {
		return store.ErrSessionExpired
	}
	if curState == domain.SessionStateRotated || rotatedTS != nil {
		return store.ErrSessionReused
	}

	tag, err := tx.Exec(qctx, `
		UPDATE user_sessions
		SET state = $1, rotated_at = $2
		WHERE id = $3 AND state = $4 AND rotated_at IS NULL AND revoked_at IS NULL AND expires_at > $5
	`, domain.SessionStateRotated, rotUTC, oldSessionID, domain.SessionStateActive, rotUTC)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrSessionReused
	}

	if _, err := tx.Exec(qctx, `
		INSERT INTO user_sessions (
			id, user_id, family_id, refresh_token_hash, state, mfa_verified_at,
			ip_address, user_agent, expires_at, rotated_at, revoked_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`,
		newSession.ID, newSession.UserID, newSession.FamilyID, newSession.RefreshTokenHash, newSession.State,
		utcPtr(newSession.MFAVerifiedAt),
		newSession.IPAddress, newSession.UserAgent, newSession.ExpiresAt.UTC(),
		utcPtr(newSession.RotatedAt), utcPtr(newSession.RevokedAt), newSession.CreatedAt.UTC(),
	); err != nil {
		return mapPGErr(err)
	}

	return tx.Commit(qctx)
}

func (u *userStore) UpdateSessionMFAVerified(ctx context.Context, sessionID string, verifiedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	verUTC := verifiedAt.UTC()
	tag, err := u.pool.Exec(qctx, `
		UPDATE user_sessions
		SET mfa_verified_at = $1
		WHERE id = $2 AND state = $3 AND revoked_at IS NULL AND rotated_at IS NULL AND expires_at > $4
	`, verUTC, sessionID, domain.SessionStateActive, verUTC)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (u *userStore) RevokeSession(ctx context.Context, sessionID string, revokedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := u.pool.Exec(qctx, `
		UPDATE user_sessions
		SET state = $1, revoked_at = $2
		WHERE id = $3 AND revoked_at IS NULL
	`, domain.SessionStateRevoked, revokedAt.UTC(), sessionID)
	return mapPGErr(err)
}

func (u *userStore) RevokeSessionFamily(ctx context.Context, familyID string, revokedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return err
	}
	defer rollbackTx(qctx, tx)

	// Lock owning user(s) FOR UPDATE so any in-flight RotateSession commits before we revoke.
	if _, err := tx.Exec(qctx, `
		SELECT id FROM users
		WHERE id IN (SELECT DISTINCT user_id FROM user_sessions WHERE family_id = $1)
		FOR UPDATE
	`, familyID); err != nil {
		return mapPGErr(err)
	}

	if _, err := tx.Exec(qctx, `
		UPDATE user_sessions
		SET state = $1, revoked_at = $2
		WHERE family_id = $3 AND revoked_at IS NULL
	`, domain.SessionStateRevoked, revokedAt.UTC(), familyID); err != nil {
		return mapPGErr(err)
	}
	return tx.Commit(qctx)
}

func (u *userStore) RevokeSessionsByFamilyPrefix(ctx context.Context, familyPrefix string, revokedAt time.Time) (int64, error) {
	if familyPrefix == "" {
		return 0, nil
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return 0, err
	}
	defer rollbackTx(qctx, tx)

	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(familyPrefix) + "%"
	if _, err := tx.Exec(qctx, `
		SELECT id FROM users
		WHERE id IN (SELECT DISTINCT user_id FROM user_sessions WHERE family_id LIKE $1 ESCAPE '\')
		FOR UPDATE
	`, escaped); err != nil {
		return 0, mapPGErr(err)
	}

	tag, err := tx.Exec(qctx, `
		UPDATE user_sessions
		SET state = $1, revoked_at = $2
		WHERE family_id LIKE $3 ESCAPE '\' AND revoked_at IS NULL
	`, domain.SessionStateRevoked, revokedAt.UTC(), escaped)
	if err != nil {
		return 0, mapPGErr(err)
	}
	if err := tx.Commit(qctx); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (u *userStore) RevokeAllUserSessions(ctx context.Context, userID string, revokedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return err
	}
	defer rollbackTx(qctx, tx)

	// Lock the user row FOR UPDATE so any in-flight RotateSession commits before we revoke all sessions.
	if _, err := tx.Exec(qctx, `SELECT id FROM users WHERE id = $1 FOR UPDATE`, userID); err != nil {
		return mapPGErr(err)
	}

	if _, err := tx.Exec(qctx, `
		UPDATE user_sessions
		SET state = $1, revoked_at = $2
		WHERE user_id = $3 AND revoked_at IS NULL
	`, domain.SessionStateRevoked, revokedAt.UTC(), userID); err != nil {
		return mapPGErr(err)
	}
	return tx.Commit(qctx)
}

func (u *userStore) RevokeOtherUserSessions(ctx context.Context, userID, keepSessionID string, revokedAt time.Time) error {
	if keepSessionID == "" {
		return u.RevokeAllUserSessions(ctx, userID, revokedAt)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return err
	}
	defer rollbackTx(qctx, tx)

	if _, err := tx.Exec(qctx, `SELECT id FROM users WHERE id = $1 FOR UPDATE`, userID); err != nil {
		return mapPGErr(err)
	}

	if _, err := tx.Exec(qctx, `
		UPDATE user_sessions
		SET state = $1, revoked_at = $2
		WHERE user_id = $3 AND id != $4 AND revoked_at IS NULL
	`, domain.SessionStateRevoked, revokedAt.UTC(), userID, keepSessionID); err != nil {
		return mapPGErr(err)
	}
	return tx.Commit(qctx)
}

func (u *userStore) DeleteExpiredSessions(ctx context.Context, before time.Time) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := u.pool.Exec(qctx, `
		DELETE FROM user_sessions
		WHERE expires_at < $1
	`, before.UTC())
	if err != nil {
		return 0, mapPGErr(err)
	}
	return tag.RowsAffected(), nil
}

func (u *userStore) PruneExpiredSessionsBatch(ctx context.Context, before time.Time, limit int) (int64, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	if before.IsZero() {
		before = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := u.pool.Exec(qctx, `
		DELETE FROM user_sessions
		WHERE id IN (
			SELECT id
			FROM user_sessions
			WHERE expires_at < $1
			ORDER BY expires_at ASC, id ASC
			LIMIT $2
		)
	`, before.UTC(), limit)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return tag.RowsAffected(), nil
}

func pgScanSession(row pgx.Row) (*domain.UserSession, error) {
	var (
		s             domain.UserSession
		mfaVerifiedAt *time.Time
		rotatedAt     *time.Time
		revokedAt     *time.Time
	)
	if err := row.Scan(
		&s.ID, &s.UserID, &s.FamilyID, &s.RefreshTokenHash, &s.State, &mfaVerifiedAt,
		&s.IPAddress, &s.UserAgent, &s.ExpiresAt, &rotatedAt, &revokedAt, &s.CreatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	s.MFAVerifiedAt = utcPtr(mfaVerifiedAt)
	s.ExpiresAt = s.ExpiresAt.UTC()
	s.RotatedAt = utcPtr(rotatedAt)
	s.RevokedAt = utcPtr(revokedAt)
	s.CreatedAt = s.CreatedAt.UTC()
	s.Normalize()
	return &s, nil
}

// --- MFA ---

func (u *userStore) UpsertMFA(ctx context.Context, mfa *domain.UserMFA) error {
	if mfa == nil {
		return errors.New("postgres: mfa must not be nil")
	}
	mfa.Normalize()
	hashesJSON, err := json.Marshal(mfa.RecoveryCodeHashes)
	if err != nil {
		return fmt.Errorf("postgres: marshal recovery_code_hashes: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = u.pool.Exec(qctx, `
		INSERT INTO user_mfa (
			user_id, totp_secret_encrypted, pending_totp_secret_encrypted, pending_expires_at,
			totp_state, totp_enabled, totp_last_used_step, recovery_code_hashes, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9)
		ON CONFLICT (user_id) DO UPDATE SET
			totp_secret_encrypted = EXCLUDED.totp_secret_encrypted,
			pending_totp_secret_encrypted = EXCLUDED.pending_totp_secret_encrypted,
			pending_expires_at = EXCLUDED.pending_expires_at,
			totp_state = EXCLUDED.totp_state,
			totp_enabled = EXCLUDED.totp_enabled,
			totp_last_used_step = EXCLUDED.totp_last_used_step,
			recovery_code_hashes = EXCLUDED.recovery_code_hashes,
			updated_at = EXCLUDED.updated_at
	`,
		mfa.UserID, mfa.TOTPSecretEncrypted, mfa.PendingTOTPSecretEncrypted, utcPtr(mfa.PendingExpiresAt),
		mfa.TOTPState, mfa.TOTPEnabled, mfa.TOTPLastUsedStep,
		hashesJSON, mfa.UpdatedAt.UTC(),
	)
	return mapPGErr(err)
}

func (u *userStore) BeginTOTPEnrollmentAtomic(ctx context.Context, userID, pendingSecretEnc string, pendingExpiresAt, now time.Time) error {
	if strings.TrimSpace(pendingSecretEnc) == "" {
		return errors.New("postgres: pending totp secret must not be empty")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := u.pool.Exec(qctx, `
		INSERT INTO user_mfa (
			user_id, totp_secret_encrypted, pending_totp_secret_encrypted, pending_expires_at,
			totp_state, totp_enabled, totp_last_used_step, recovery_code_hashes, updated_at
		) VALUES ($1, '', $2, $3, $4, FALSE, 0, '[]'::jsonb, $5)
		ON CONFLICT (user_id) DO UPDATE SET
			pending_totp_secret_encrypted = EXCLUDED.pending_totp_secret_encrypted,
			pending_expires_at = EXCLUDED.pending_expires_at,
			totp_state = CASE
				WHEN user_mfa.totp_enabled = TRUE THEN $6
				ELSE $7
			END,
			updated_at = EXCLUDED.updated_at
	`,
		userID, pendingSecretEnc, pendingExpiresAt.UTC(), domain.TOTPStatePendingInitial, now.UTC(),
		domain.TOTPStatePendingRotation, domain.TOTPStatePendingInitial,
	)
	return mapPGErr(err)
}

func (u *userStore) ConfirmTOTPEnrollmentAtomic(ctx context.Context, userID, expectedPendingEnc string, matchedStep int64, recoveryCodeHashes []string, now time.Time) error {
	if strings.TrimSpace(expectedPendingEnc) == "" {
		return errors.New("postgres: expected pending totp secret must not be empty")
	}
	if recoveryCodeHashes == nil {
		recoveryCodeHashes = []string{}
	}
	hashesJSON, err := json.Marshal(recoveryCodeHashes)
	if err != nil {
		return fmt.Errorf("postgres: marshal recovery_code_hashes: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	nowUTC := now.UTC()
	tag, err := u.pool.Exec(qctx, `
		UPDATE user_mfa
		SET
			totp_secret_encrypted = $1,
			pending_totp_secret_encrypted = '',
			pending_expires_at = NULL,
			totp_state = $2,
			totp_enabled = TRUE,
			totp_last_used_step = $3,
			recovery_code_hashes = $4::jsonb,
			updated_at = $5
		WHERE user_id = $6
		  AND (
			(pending_totp_secret_encrypted = $7 AND pending_totp_secret_encrypted <> '' AND (pending_expires_at IS NULL OR pending_expires_at > $8))
			OR (totp_enabled = FALSE AND pending_totp_secret_encrypted = '' AND totp_secret_encrypted = $9 AND totp_secret_encrypted <> '')
		  )
	`,
		expectedPendingEnc, domain.TOTPStateEnabled, matchedStep, hashesJSON, nowUTC,
		userID, expectedPendingEnc, nowUTC, expectedPendingEnc,
	)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: pending TOTP enrollment expired or superseded", store.ErrConflict)
	}
	return nil
}

func (u *userStore) GetMFA(ctx context.Context, userID string) (*domain.UserMFA, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var (
		m              domain.UserMFA
		pendingExpires *time.Time
		hashesJSON     []byte
	)
	if err := u.pool.QueryRow(qctx, `
		SELECT user_id, totp_secret_encrypted, pending_totp_secret_encrypted, pending_expires_at,
		       totp_state, totp_enabled, totp_last_used_step, recovery_code_hashes, updated_at
		FROM user_mfa
		WHERE user_id = $1
	`, userID).Scan(
		&m.UserID, &m.TOTPSecretEncrypted, &m.PendingTOTPSecretEncrypted, &pendingExpires,
		&m.TOTPState, &m.TOTPEnabled, &m.TOTPLastUsedStep, &hashesJSON, &m.UpdatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	if err := json.Unmarshal(hashesJSON, &m.RecoveryCodeHashes); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal recovery_code_hashes: %w", err)
	}
	m.PendingExpiresAt = utcPtr(pendingExpires)
	m.UpdatedAt = m.UpdatedAt.UTC()
	m.Normalize()
	return &m, nil
}

func (u *userStore) ListAllMFA(ctx context.Context) ([]domain.UserMFA, error) {
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	rows, err := u.pool.Query(qctx, `
		SELECT user_id, totp_secret_encrypted, pending_totp_secret_encrypted, pending_expires_at,
		       totp_state, totp_enabled, totp_last_used_step, recovery_code_hashes, updated_at
		FROM user_mfa
		ORDER BY user_id ASC
	`)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.UserMFA, 0)
	for rows.Next() {
		var (
			m              domain.UserMFA
			pendingExpires *time.Time
			hashesJSON     []byte
		)
		if err := rows.Scan(
			&m.UserID, &m.TOTPSecretEncrypted, &m.PendingTOTPSecretEncrypted, &pendingExpires,
			&m.TOTPState, &m.TOTPEnabled, &m.TOTPLastUsedStep, &hashesJSON, &m.UpdatedAt,
		); err != nil {
			return nil, mapPGErr(err)
		}
		if err := json.Unmarshal(hashesJSON, &m.RecoveryCodeHashes); err != nil {
			return nil, fmt.Errorf("postgres: unmarshal recovery_code_hashes: %w", err)
		}
		m.PendingExpiresAt = utcPtr(pendingExpires)
		m.UpdatedAt = m.UpdatedAt.UTC()
		m.Normalize()
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (u *userStore) RotateTOTPSecretEncrypted(ctx context.Context, userID, expectedOldEnc, newEnc string, now time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := u.pool.Exec(qctx, `
		UPDATE user_mfa
		SET totp_secret_encrypted = $1, updated_at = $2
		WHERE user_id = $3 AND totp_secret_encrypted = $4
	`, newEnc, now.UTC(), userID, expectedOldEnc)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (u *userStore) RotatePendingTOTPSecretEncrypted(ctx context.Context, userID, expectedOldEnc, newEnc string, now time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := u.pool.Exec(qctx, `
		UPDATE user_mfa
		SET pending_totp_secret_encrypted = $1, updated_at = $2
		WHERE user_id = $3 AND pending_totp_secret_encrypted = $4
	`, newEnc, now.UTC(), userID, expectedOldEnc)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (u *userStore) AdvanceTOTPStep(ctx context.Context, userID string, newStep int64, updatedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := u.pool.Exec(qctx, `
		UPDATE user_mfa
		SET totp_last_used_step = $1, updated_at = $2
		WHERE user_id = $3 AND totp_enabled = TRUE AND totp_last_used_step < $4
	`, newStep, updatedAt.UTC(), userID, newStep)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: totp step already used or totp disabled", store.ErrConflict)
	}
	return nil
}

func (u *userStore) ConsumeRecoveryCodeAtomic(ctx context.Context, userID string, expectedUpdatedAt time.Time, remainingHashes []string, updatedAt time.Time) error {
	if remainingHashes == nil {
		remainingHashes = []string{}
	}
	hashesJSON, err := json.Marshal(remainingHashes)
	if err != nil {
		return fmt.Errorf("postgres: marshal recovery_code_hashes: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin consume recovery code tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var (
		curHashesJSON []byte
		curUpdatedAt  time.Time
	)
	err = tx.QueryRow(qctx, `
		SELECT recovery_code_hashes, updated_at
		FROM user_mfa
		WHERE user_id = $1
		FOR UPDATE
	`, userID).Scan(&curHashesJSON, &curUpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: recovery code state changed concurrently", store.ErrConflict)
	}
	if err != nil {
		return mapPGErr(err)
	}

	curMicro := curUpdatedAt.UTC().Truncate(time.Microsecond)
	expMicro := expectedUpdatedAt.UTC().Truncate(time.Microsecond)
	if !curMicro.Equal(expMicro) {
		return fmt.Errorf("%w: recovery code state changed concurrently", store.ErrConflict)
	}

	var curHashes []string
	if err := json.Unmarshal(curHashesJSON, &curHashes); err != nil {
		return fmt.Errorf("postgres: unmarshal recovery_code_hashes: %w", err)
	}
	if !pgIsStrictHashSubset(remainingHashes, curHashes) {
		return fmt.Errorf("%w: recovery code state changed concurrently", store.ErrConflict)
	}

	nextUpdatedAt := updatedAt.UTC().Truncate(time.Microsecond)
	if !nextUpdatedAt.After(curMicro) {
		nextUpdatedAt = curMicro.Add(time.Microsecond)
	}

	tag, err := tx.Exec(qctx, `
		UPDATE user_mfa
		SET recovery_code_hashes = $1::jsonb, updated_at = $2
		WHERE user_id = $3 AND recovery_code_hashes = $4::jsonb AND updated_at = $5
	`, hashesJSON, nextUpdatedAt, userID, curHashesJSON, curUpdatedAt.UTC())
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: recovery code state changed concurrently", store.ErrConflict)
	}
	return tx.Commit(qctx)
}

func pgIsStrictHashSubset(remaining, current []string) bool {
	if len(remaining) >= len(current) {
		return false
	}
	counts := make(map[string]int, len(current))
	for _, h := range current {
		counts[h]++
	}
	for _, h := range remaining {
		if counts[h] <= 0 {
			return false
		}
		counts[h]--
	}
	return true
}

// --- WebAuthn Credentials ---

func (u *userStore) CreateWebAuthnCredential(ctx context.Context, cred *domain.WebAuthnCredential) error {
	if cred == nil {
		return errors.New("postgres: webauthn credential must not be nil")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := u.pool.Exec(qctx, `
		INSERT INTO webauthn_credentials (
			id, user_id, credential_id, label, public_key_spki, sign_count, created_at, last_used_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`,
		cred.ID, cred.UserID, cred.CredentialID, cred.Label, cred.PublicKeySPKI,
		int64(cred.SignCount), cred.CreatedAt.UTC(), utcPtr(cred.LastUsedAt),
	)
	return mapPGErr(err)
}

func (u *userStore) GetWebAuthnCredentialByCredentialID(ctx context.Context, credentialID string) (*domain.WebAuthnCredential, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.pool.QueryRow(qctx, `
		SELECT id, user_id, credential_id, label, public_key_spki, sign_count, created_at, last_used_at
		FROM webauthn_credentials
		WHERE credential_id = $1
	`, credentialID)
	return pgScanWebAuthnCred(row)
}

func (u *userStore) ListWebAuthnCredentials(ctx context.Context, userID string) ([]domain.WebAuthnCredential, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := u.pool.Query(qctx, `
		SELECT id, user_id, credential_id, label, public_key_spki, sign_count, created_at, last_used_at
		FROM webauthn_credentials
		WHERE user_id = $1
		ORDER BY created_at ASC, id ASC
	`, userID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.WebAuthnCredential, 0)
	for rows.Next() {
		c, err := pgScanWebAuthnCred(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (u *userStore) UpdateWebAuthnSignCount(ctx context.Context, id string, signCount uint32, lastUsedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := u.pool.Exec(qctx, `
		UPDATE webauthn_credentials
		SET sign_count = $1, last_used_at = $2
		WHERE id = $3
	`, int64(signCount), lastUsedAt.UTC(), id)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (u *userStore) UpdateWebAuthnSignCountAtomic(ctx context.Context, credID string, prevSignCount, newSignCount uint32, usedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := u.pool.Exec(qctx, `
		UPDATE webauthn_credentials
		SET sign_count = $1, last_used_at = $2
		WHERE id = $3 AND sign_count = $4 AND ((sign_count = 0 AND $5 = 0) OR sign_count < $6)
	`, int64(newSignCount), usedAt.UTC(), credID, int64(prevSignCount), int64(newSignCount), int64(newSignCount))
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: webauthn sign_count did not advance", store.ErrConflict)
	}
	return nil
}

func (u *userStore) DeleteWebAuthnCredential(ctx context.Context, userID, id string) error {
	return u.DeleteWebAuthnCredentialAtomic(ctx, userID, id, false)
}

func (u *userStore) DeleteWebAuthnCredentialAtomic(ctx context.Context, userID, id string, requireMFA bool) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin delete webauthn credential tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	// Lock user row to serialize MFA factor deletion against concurrent deletions/enrollments.
	if _, err := tx.Exec(qctx, `SELECT id FROM users WHERE id = $1 FOR UPDATE`, userID); err != nil {
		return mapPGErr(err)
	}

	var exists int
	if err := tx.QueryRow(qctx, `SELECT 1 FROM webauthn_credentials WHERE user_id = $1 AND id = $2`, userID, id).Scan(&exists); err != nil {
		return mapPGErr(err)
	}

	if requireMFA {
		var totpEnabled bool
		err := tx.QueryRow(qctx, `SELECT totp_enabled FROM user_mfa WHERE user_id = $1`, userID).Scan(&totpEnabled)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return mapPGErr(err)
		}
		if !totpEnabled {
			var credCount int64
			if err := tx.QueryRow(qctx, `SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = $1`, userID).Scan(&credCount); err != nil {
				return mapPGErr(err)
			}
			if credCount <= 1 {
				return store.ErrLastMFAFactorProtected
			}
		}
	}

	tag, err := tx.Exec(qctx, `
		DELETE FROM webauthn_credentials
		WHERE user_id = $1 AND id = $2
	`, userID, id)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return tx.Commit(qctx)
}

func pgScanWebAuthnCred(row pgx.Row) (*domain.WebAuthnCredential, error) {
	var (
		c          domain.WebAuthnCredential
		signCount  int64
		lastUsedAt *time.Time
	)
	if err := row.Scan(
		&c.ID, &c.UserID, &c.CredentialID, &c.Label, &c.PublicKeySPKI,
		&signCount, &c.CreatedAt, &lastUsedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	if signCount < 0 || signCount > math.MaxUint32 {
		return nil, fmt.Errorf("postgres: invalid webauthn sign_count %d", signCount)
	}
	c.SignCount = uint32(signCount)
	c.CreatedAt = c.CreatedAt.UTC()
	c.LastUsedAt = utcPtr(lastUsedAt)
	return &c, nil
}

// --- AuditLogStore ---

type auditLogStore struct {
	pool *pgxpool.Pool
}

func (a *auditLogStore) Create(ctx context.Context, entry *domain.AuditLog) error {
	if entry == nil {
		return errors.New("postgres: audit log must not be nil")
	}
	entry.Normalize()
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := a.pool.Exec(qctx, `
		INSERT INTO audit_logs (
			id, organization_id, site_id, actor_kind, actor_id, actor_name,
			action, resource_type, resource_id, diff_summary,
			ip_address, user_agent, idempotency_key, created_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10::jsonb,
			$11, $12, $13, $14
		)
	`,
		entry.ID, entry.OrganizationID, entry.SiteID, string(entry.ActorKind), entry.ActorID, entry.ActorName,
		entry.Action, entry.ResourceType, entry.ResourceID, []byte(entry.DiffSummary),
		entry.IPAddress, entry.UserAgent, entry.IdempotencyKey, entry.CreatedAt.UTC(),
	)
	return mapPGErr(err)
}

func (a *auditLogStore) List(ctx context.Context, q store.AuditLogListQuery) (store.AuditLogListResult, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	var b pgArgBuilder
	conds := make([]string, 0, 8)
	if q.OrganizationID != "" {
		conds = append(conds, "organization_id = "+b.add(q.OrganizationID))
	}
	if q.SiteID != "" {
		conds = append(conds, "site_id = "+b.add(q.SiteID))
	}
	if q.Action != "" {
		conds = append(conds, "action = "+b.add(q.Action))
	}
	if q.ActorID != "" {
		conds = append(conds, "actor_id = "+b.add(q.ActorID))
	}
	if q.ResourceType != "" {
		conds = append(conds, "resource_type = "+b.add(q.ResourceType))
	}
	if q.ResourceID != "" {
		conds = append(conds, "resource_id = "+b.add(q.ResourceID))
	}
	if q.Cursor != nil {
		ts, err := time.Parse(time.RFC3339Nano, q.Cursor.CreatedAt)
		if err != nil {
			return store.AuditLogListResult{}, fmt.Errorf("%w: invalid audit cursor timestamp: %v", store.ErrInvalidCursor, err)
		}
		pTs := b.add(ts.UTC())
		pID := b.add(q.Cursor.ID)
		conds = append(conds, fmt.Sprintf("(created_at < %s OR (created_at = %s AND id < %s))", pTs, pTs, pID))
	}

	whereClause := ""
	if len(conds) > 0 {
		whereClause = "WHERE " + strings.Join(conds, " AND ")
	}
	limitPh := b.add(limit + 1)

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := a.pool.Query(qctx, `
		SELECT
			id, organization_id, site_id, actor_kind, actor_id, actor_name,
			action, resource_type, resource_id, diff_summary,
			ip_address, user_agent, idempotency_key, created_at
		FROM audit_logs
		`+whereClause+`
		ORDER BY created_at DESC, id DESC
		LIMIT `+limitPh, b.args...)
	if err != nil {
		return store.AuditLogListResult{}, mapPGErr(err)
	}
	defer rows.Close()

	items := make([]domain.AuditLog, 0, limit)
	for rows.Next() {
		var (
			rec          domain.AuditLog
			actorKindStr string
			diffJSON     []byte
		)
		if err := rows.Scan(
			&rec.ID, &rec.OrganizationID, &rec.SiteID, &actorKindStr, &rec.ActorID, &rec.ActorName,
			&rec.Action, &rec.ResourceType, &rec.ResourceID, &diffJSON,
			&rec.IPAddress, &rec.UserAgent, &rec.IdempotencyKey, &rec.CreatedAt,
		); err != nil {
			return store.AuditLogListResult{}, mapPGErr(err)
		}
		rec.ActorKind = domain.ActorKind(actorKindStr)
		rec.DiffSummary = json.RawMessage(diffJSON)
		rec.CreatedAt = rec.CreatedAt.UTC()
		rec.Normalize()
		items = append(items, rec)
	}
	if err := rows.Err(); err != nil {
		return store.AuditLogListResult{}, mapPGErr(err)
	}

	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}
	nextCursor := ""
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = store.EncodeAuditCursor(store.AuditCursor{
			CreatedAt: last.CreatedAt.UTC().Format(time.RFC3339Nano),
			ID:        last.ID,
		})
	}
	return store.AuditLogListResult{
		Logs:       items,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}

func (a *auditLogStore) PruneOlderThanBatch(ctx context.Context, before time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 500
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := a.pool.Exec(qctx, `
		DELETE FROM audit_logs
		WHERE id IN (
			SELECT id FROM audit_logs
			WHERE created_at < $1
			LIMIT $2
		)
	`, before.UTC(), limit)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return tag.RowsAffected(), nil
}
