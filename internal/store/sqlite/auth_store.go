package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

// --- OrganizationStore bootstrap state extension ---

func (o *organizationStore) GetBootstrapState(ctx context.Context, orgID string) (string, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var state string
	if err := o.reader(qctx).QueryRowContext(qctx, `SELECT bootstrap_state FROM organizations WHERE id = ?`, orgID).Scan(&state); err != nil {
		return "", mapSQLiteErr(err)
	}
	if state == "" {
		state = domain.OrgBootstrapUninitialized
	}
	return state, nil
}

// --- APIKeyStore ---

type apiKeyStore struct {
	dbPools
}

//nolint:gosec // SQL column list constant, not a credential
const apiKeySelectCols = `
	id, site_id, name, key_prefix, secret_hash, preset,
	scopes, allowed_post_types, allowed_ips,
	rate_limit_rpm, daily_write_cap, daily_media_bytes_cap,
	expires_at, last_used_at, revoked_at, created_by, created_at
`

func (s *apiKeyStore) Create(ctx context.Context, key *domain.APIKey) error {
	if key == nil {
		return errors.New("sqlite: api key must not be nil")
	}
	key.Normalize()
	scopesJSON, err := json.Marshal(key.Scopes)
	if err != nil {
		return fmt.Errorf("sqlite: marshal api key scopes: %w", err)
	}
	allowedPTJSON, err := json.Marshal(key.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("sqlite: marshal api key allowed_post_types: %w", err)
	}
	allowedIPsJSON, err := json.Marshal(key.AllowedIPs)
	if err != nil {
		return fmt.Errorf("sqlite: marshal api key allowed_ips: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = s.writer(qctx).ExecContext(qctx, `
		INSERT INTO api_keys (
			id, site_id, name, key_prefix, secret_hash, preset,
			scopes, allowed_post_types, allowed_ips,
			rate_limit_rpm, daily_write_cap, daily_media_bytes_cap,
			expires_at, last_used_at, revoked_at, created_by, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		key.ID, key.SiteID, key.Name, key.KeyPrefix, key.SecretHash, key.Preset,
		string(scopesJSON), string(allowedPTJSON), string(allowedIPsJSON),
		key.RateLimitRPM, key.DailyWriteCap, key.DailyMediaBytesCap,
		formatSQLiteTimePtr(key.ExpiresAt), formatSQLiteTimePtr(key.LastUsedAt), formatSQLiteTimePtr(key.RevokedAt),
		key.CreatedBy, formatSQLiteTime(key.CreatedAt),
	)
	return mapSQLiteErr(err)
}

func (s *apiKeyStore) GetByID(ctx context.Context, siteID, id string) (*domain.APIKey, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := s.reader(qctx).QueryRowContext(qctx, `
		SELECT `+apiKeySelectCols+`
		FROM api_keys
		WHERE site_id = ? AND id = ?
	`, siteID, id)
	return scanAPIKey(row)
}

func (s *apiKeyStore) GetByPrefix(ctx context.Context, keyPrefix string) (*domain.APIKey, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := s.reader(qctx).QueryRowContext(qctx, `
		SELECT `+apiKeySelectCols+`
		FROM api_keys
		WHERE key_prefix = ?
	`, keyPrefix)
	return scanAPIKey(row)
}

func (s *apiKeyStore) ListBySite(ctx context.Context, siteID string) ([]domain.APIKey, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := s.reader(qctx).QueryContext(qctx, `
		SELECT `+apiKeySelectCols+`
		FROM api_keys
		WHERE site_id = ?
		ORDER BY created_at DESC, id DESC
	`, siteID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.APIKey, 0)
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *k)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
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

	res, err := s.writer(qctx).ExecContext(qctx, `
		UPDATE api_keys
		SET revoked_at = ?
		WHERE site_id = ? AND id = ? AND revoked_at IS NULL
	`, formatSQLiteTime(revokedAt), siteID, id)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if affected > 0 {
		return true, nil
	}
	// Check if the key exists and is already revoked vs truly not found.
	if _, err := s.GetByID(qctx, siteID, id); err != nil {
		return false, err
	}
	return false, nil
}

func (s *apiKeyStore) TouchLastUsed(ctx context.Context, id string, usedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 5*time.Second)
	defer cancel()

	_, err := s.writer(qctx).ExecContext(qctx, `
		UPDATE api_keys
		SET last_used_at = ?
		WHERE id = ? AND revoked_at IS NULL
	`, formatSQLiteTime(usedAt), id)
	return mapSQLiteErr(err)
}

func (s *apiKeyStore) RotateSecretHash(ctx context.Context, id, expectedOldHash, newHash string) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 5*time.Second)
	defer cancel()

	res, err := s.writer(qctx).ExecContext(qctx, `
		UPDATE api_keys
		SET secret_hash = ?
		WHERE id = ? AND secret_hash = ? AND revoked_at IS NULL
	`, newHash, id, expectedOldHash)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func scanAPIKey(scanner rowScanner) (*domain.APIKey, error) {
	var (
		k              domain.APIKey
		scopesJSON     string
		allowedPTJSON  string
		allowedIPsJSON string
		expiresAtNS    sql.NullString
		lastUsedAtNS   sql.NullString
		revokedAtNS    sql.NullString
		createdAtStr   string
	)
	if err := scanner.Scan(
		&k.ID, &k.SiteID, &k.Name, &k.KeyPrefix, &k.SecretHash, &k.Preset,
		&scopesJSON, &allowedPTJSON, &allowedIPsJSON,
		&k.RateLimitRPM, &k.DailyWriteCap, &k.DailyMediaBytesCap,
		&expiresAtNS, &lastUsedAtNS, &revokedAtNS, &k.CreatedBy, &createdAtStr,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}

	if err := json.Unmarshal([]byte(scopesJSON), &k.Scopes); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal api key scopes: %w", err)
	}
	if err := json.Unmarshal([]byte(allowedPTJSON), &k.AllowedPostTypes); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal api key allowed_post_types: %w", err)
	}
	if err := json.Unmarshal([]byte(allowedIPsJSON), &k.AllowedIPs); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal api key allowed_ips: %w", err)
	}
	var err error
	if k.ExpiresAt, err = parseSQLiteNullTime(expiresAtNS); err != nil {
		return nil, fmt.Errorf("sqlite: parse api key expires_at: %w", err)
	}
	if k.LastUsedAt, err = parseSQLiteNullTime(lastUsedAtNS); err != nil {
		return nil, fmt.Errorf("sqlite: parse api key last_used_at: %w", err)
	}
	if k.RevokedAt, err = parseSQLiteNullTime(revokedAtNS); err != nil {
		return nil, fmt.Errorf("sqlite: parse api key revoked_at: %w", err)
	}
	if k.CreatedAt, err = parseSQLiteTime(createdAtStr); err != nil {
		return nil, fmt.Errorf("sqlite: parse api key created_at: %w", err)
	}
	k.Normalize()
	return &k, nil
}

// --- UserStore ---

type userStore struct {
	dbPools
}

const userSelectCols = `
	id, organization_id, email, password_hash, display_name,
	avatar_asset_id, bio, title, timezone, locale,
	role, allowed_post_types, linked_author_entry_id, oidc_subject, status,
	password_change_recommended, created_at, updated_at
`

func sqliteBoolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func sqliteCheckSeatLimitTx(ctx context.Context, tx *sql.Tx, orgID string, maxUsers int, now time.Time, includePending bool, excludeEmail string) error {
	if maxUsers <= 0 {
		return nil
	}
	var activeCount int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM users WHERE organization_id = ? AND status = ?
	`, orgID, domain.UserStatusActive).Scan(&activeCount); err != nil {
		return mapSQLiteErr(err)
	}
	total := activeCount
	if includePending {
		var pendingCount int
		nowStr := formatSQLiteTime(now)
		if excludeEmail != "" {
			if err := tx.QueryRowContext(ctx, `
				SELECT COUNT(*) FROM user_invitations
				WHERE organization_id = ? AND status = ? AND expires_at > ? AND LOWER(email) <> LOWER(?)
			`, orgID, domain.InvitationStatusPending, nowStr, excludeEmail).Scan(&pendingCount); err != nil {
				return mapSQLiteErr(err)
			}
		} else {
			if err := tx.QueryRowContext(ctx, `
				SELECT COUNT(*) FROM user_invitations
				WHERE organization_id = ? AND status = ? AND expires_at > ?
			`, orgID, domain.InvitationStatusPending, nowStr).Scan(&pendingCount); err != nil {
				return mapSQLiteErr(err)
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
		return errors.New("sqlite: user must not be nil")
	}
	user.Normalize()
	ptJSON, err := json.Marshal(user.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("sqlite: marshal user allowed_post_types: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	insertUser := func(execCtx context.Context, execer interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
	}) error {
		_, err := execer.ExecContext(execCtx, `
			INSERT INTO users (
				id, organization_id, email, password_hash, display_name,
				avatar_asset_id, bio, title, timezone, locale,
				role, allowed_post_types, linked_author_entry_id, oidc_subject, status,
				password_change_recommended, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			user.ID, user.OrganizationID, user.Email, user.PasswordHash, user.DisplayName,
			user.AvatarAssetID, user.Bio, user.Title, user.Timezone, user.Locale,
			user.Role, string(ptJSON), user.LinkedAuthorEntryID, user.OIDCSubject, user.Status,
			sqliteBoolInt(user.PasswordChangeRecommended), formatSQLiteTime(user.CreatedAt), formatSQLiteTime(user.UpdatedAt),
		)
		return mapSQLiteErr(err)
	}

	if maxUsers <= 0 {
		return insertUser(qctx, u.writer(qctx))
	}
	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		if err := sqliteCheckSeatLimitTx(txCtx, tx, user.OrganizationID, maxUsers, now, true, user.Email); err != nil {
			return err
		}
		return insertUser(txCtx, tx)
	})
}

func (u *userStore) CreateInitialOwner(ctx context.Context, orgID string, user *domain.User) error {
	if user == nil {
		return errors.New("sqlite: user must not be nil")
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
		return fmt.Errorf("sqlite: marshal user allowed_post_types: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		// Atomically transition organization bootstrap_state: uninitialized -> initialized.
		res, err := tx.ExecContext(txCtx, `
			UPDATE organizations
			SET bootstrap_state = ?
			WHERE id = ? AND bootstrap_state = ?
		`, domain.OrgBootstrapInitialized, orgID, domain.OrgBootstrapUninitialized)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			var exists int
			if qErr := tx.QueryRowContext(txCtx, `SELECT 1 FROM organizations WHERE id = ?`, orgID).Scan(&exists); qErr != nil {
				return mapSQLiteErr(qErr)
			}
			return fmt.Errorf("%w: organization already initialized", store.ErrConflict)
		}

		var existingCount int64
		if err := tx.QueryRowContext(txCtx, `SELECT COUNT(*) FROM users WHERE organization_id = ?`, orgID).Scan(&existingCount); err != nil {
			return mapSQLiteErr(err)
		}
		if existingCount > 0 {
			return fmt.Errorf("%w: organization already has an initial owner", store.ErrConflict)
		}

		if _, err := tx.ExecContext(txCtx, `
			INSERT INTO users (
				id, organization_id, email, password_hash, display_name,
				avatar_asset_id, bio, title, timezone, locale,
				role, allowed_post_types, linked_author_entry_id, oidc_subject, status,
				password_change_recommended, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			user.ID, user.OrganizationID, user.Email, user.PasswordHash, user.DisplayName,
			user.AvatarAssetID, user.Bio, user.Title, user.Timezone, user.Locale,
			user.Role, string(ptJSON), user.LinkedAuthorEntryID, user.OIDCSubject, user.Status,
			sqliteBoolInt(user.PasswordChangeRecommended), formatSQLiteTime(user.CreatedAt), formatSQLiteTime(user.UpdatedAt),
		); err != nil {
			return mapSQLiteErr(err)
		}
		return nil
	})
}

func (u *userStore) GetByID(ctx context.Context, id string) (*domain.User, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.reader(qctx).QueryRowContext(qctx, `SELECT `+userSelectCols+` FROM users WHERE id = ?`, id)
	return scanUser(row)
}

func (u *userStore) GetByEmail(ctx context.Context, orgID, email string) (*domain.User, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.reader(qctx).QueryRowContext(qctx, `SELECT `+userSelectCols+` FROM users WHERE organization_id = ? AND email = ?`, orgID, email)
	return scanUser(row)
}

func (u *userStore) GetByOIDCSubject(ctx context.Context, orgID, subject string) (*domain.User, error) {
	if subject == "" {
		return nil, store.ErrNotFound
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.reader(qctx).QueryRowContext(qctx, `SELECT `+userSelectCols+` FROM users WHERE organization_id = ? AND oidc_subject = ?`, orgID, subject)
	return scanUser(row)
}

func (u *userStore) ListByOrg(ctx context.Context, orgID string) ([]domain.User, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := u.reader(qctx).QueryContext(qctx, `
		SELECT `+userSelectCols+`
		FROM users
		WHERE organization_id = ?
		ORDER BY created_at ASC, id ASC
	`, orgID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.User, 0)
	for rows.Next() {
		usr, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *usr)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (u *userStore) CountByOrg(ctx context.Context, orgID string) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var n int64
	if err := u.reader(qctx).QueryRowContext(qctx, `SELECT COUNT(*) FROM users WHERE organization_id = ?`, orgID).Scan(&n); err != nil {
		return 0, mapSQLiteErr(err)
	}
	return n, nil
}

func (u *userStore) CountActiveByRole(ctx context.Context, orgID, role string) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var n int64
	if err := u.reader(qctx).QueryRowContext(qctx, `SELECT COUNT(*) FROM users WHERE organization_id = ? AND role = ? AND status = 'active'`, orgID, role).Scan(&n); err != nil {
		return 0, mapSQLiteErr(err)
	}
	return n, nil
}

func (u *userStore) Update(ctx context.Context, user *domain.User) error {
	if user == nil {
		return errors.New("sqlite: user must not be nil")
	}
	user.Normalize()
	ptJSON, err := json.Marshal(user.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("sqlite: marshal user allowed_post_types: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE users
		SET
			email = ?,
			password_hash = ?,
			display_name = ?,
			avatar_asset_id = ?,
			bio = ?,
			title = ?,
			timezone = ?,
			locale = ?,
			role = ?,
			allowed_post_types = ?,
			linked_author_entry_id = ?,
			oidc_subject = ?,
			status = ?,
			password_change_recommended = ?,
			updated_at = ?
		WHERE id = ?
	`,
		user.Email, user.PasswordHash, user.DisplayName,
		user.AvatarAssetID, user.Bio, user.Title, user.Timezone, user.Locale,
		user.Role, string(ptJSON), user.LinkedAuthorEntryID, user.OIDCSubject, user.Status,
		sqliteBoolInt(user.PasswordChangeRecommended), formatSQLiteTime(user.UpdatedAt), user.ID,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (u *userStore) UpdateProfile(ctx context.Context, user *domain.User) error {
	if user == nil {
		return errors.New("sqlite: user must not be nil")
	}
	user.Normalize()

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE users
		SET
			display_name = ?,
			avatar_asset_id = ?,
			bio = ?,
			title = ?,
			timezone = ?,
			locale = ?,
			linked_author_entry_id = ?,
			updated_at = ?
		WHERE id = ?
	`,
		user.DisplayName, user.AvatarAssetID, user.Bio, user.Title,
		user.Timezone, user.Locale, user.LinkedAuthorEntryID,
		formatSQLiteTime(user.UpdatedAt), user.ID,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (u *userStore) DismissPasswordChangePrompt(ctx context.Context, userID string, updatedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE users
		SET password_change_recommended = 0, updated_at = ?
		WHERE id = ?
	`, formatSQLiteTime(updatedAt), userID)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (u *userStore) UpdatePasswordAtomic(ctx context.Context, userID, expectedPasswordHash, newPasswordHash, keepSessionID string, now time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var curStatus, curHash string
		if err := tx.QueryRowContext(txCtx, `SELECT status, password_hash FROM users WHERE id = ?`, userID).Scan(&curStatus, &curHash); err != nil {
			return mapSQLiteErr(err)
		}
		if curStatus != domain.UserStatusActive {
			return store.ErrUserDisabled
		}
		if curHash != expectedPasswordHash {
			return fmt.Errorf("%w: password changed concurrently", store.ErrConflict)
		}

		nowStr := formatSQLiteTime(now)
		res, err := tx.ExecContext(txCtx, `
			UPDATE users
			SET password_hash = ?, password_change_recommended = 0, updated_at = ?
			WHERE id = ? AND status = 'active' AND password_hash = ?
		`, newPasswordHash, nowStr, userID, expectedPasswordHash)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return fmt.Errorf("%w: password changed concurrently", store.ErrConflict)
		}

		if keepSessionID == "" {
			if _, err := tx.ExecContext(txCtx, `
				UPDATE user_sessions
				SET state = ?, revoked_at = ?
				WHERE user_id = ? AND revoked_at IS NULL
			`, domain.SessionStateRevoked, nowStr, userID); err != nil {
				return mapSQLiteErr(err)
			}
		} else {
			if _, err := tx.ExecContext(txCtx, `
				UPDATE user_sessions
				SET state = ?, revoked_at = ?
				WHERE user_id = ? AND id != ? AND revoked_at IS NULL
			`, domain.SessionStateRevoked, nowStr, userID, keepSessionID); err != nil {
				return mapSQLiteErr(err)
			}
		}
		return nil
	})
}

func (u *userStore) UpdateRoleAtomic(ctx context.Context, user *domain.User, ensureAtLeastOneOwner bool) error {
	if user == nil {
		return errors.New("sqlite: user must not be nil")
	}
	user.Normalize()
	ptJSON, err := json.Marshal(user.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("sqlite: marshal user allowed_post_types: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var existingOrgID, existingRole, existingStatus string
		if err := tx.QueryRowContext(txCtx, `SELECT organization_id, role, status FROM users WHERE id = ?`, user.ID).Scan(&existingOrgID, &existingRole, &existingStatus); err != nil {
			return mapSQLiteErr(err)
		}

		_ = ensureAtLeastOneOwner
		if existingRole == "owner" && existingStatus == domain.UserStatusActive &&
			(user.Role != "owner" || user.Status != domain.UserStatusActive) {
			var activeOwners int64
			if err := tx.QueryRowContext(txCtx, `
				SELECT COUNT(*) FROM users
				WHERE organization_id = ? AND role = 'owner' AND status = 'active'
			`, existingOrgID).Scan(&activeOwners); err != nil {
				return mapSQLiteErr(err)
			}
			if activeOwners <= 1 {
				return fmt.Errorf("%w: cannot demote or disable the last active owner", store.ErrConflict)
			}
		}

		updatedStr := formatSQLiteTime(user.UpdatedAt)
		res, err := tx.ExecContext(txCtx, `
			UPDATE users
			SET
				email = ?,
				password_hash = ?,
				display_name = ?,
				avatar_asset_id = ?,
				bio = ?,
				title = ?,
				timezone = ?,
				locale = ?,
				role = ?,
				allowed_post_types = ?,
				linked_author_entry_id = ?,
				oidc_subject = ?,
				status = ?,
				password_change_recommended = ?,
				updated_at = ?
			WHERE id = ?
		`,
			user.Email, user.PasswordHash, user.DisplayName,
			user.AvatarAssetID, user.Bio, user.Title, user.Timezone, user.Locale,
			user.Role, string(ptJSON), user.LinkedAuthorEntryID, user.OIDCSubject, user.Status,
			sqliteBoolInt(user.PasswordChangeRecommended), updatedStr, user.ID,
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return store.ErrNotFound
		}
		if user.Status == domain.UserStatusDisabled {
			if _, err := tx.ExecContext(txCtx, `
				UPDATE user_sessions
				SET state = ?, revoked_at = ?
				WHERE user_id = ? AND revoked_at IS NULL
			`, domain.SessionStateRevoked, updatedStr, user.ID); err != nil {
				return mapSQLiteErr(err)
			}
		}
		return nil
	})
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
			return fmt.Errorf("sqlite: marshal user allowed_post_types: %w", err)
		}
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var existingOrgID, existingRole, existingStatus, existingPTJSON string
		if err := tx.QueryRowContext(txCtx, `SELECT organization_id, role, status, allowed_post_types FROM users WHERE id = ?`, params.UserID).Scan(&existingOrgID, &existingRole, &existingStatus, &existingPTJSON); err != nil {
			return mapSQLiteErr(err)
		}
		role := params.Role
		if role == "" {
			role = existingRole
		}
		status := params.Status
		if status == "" {
			status = existingStatus
		}
		nextPT := existingPTJSON
		if params.SetAllowedPostTypes {
			nextPT = string(ptJSON)
		}

		if params.ActorUserID != "" && params.ValidateActor != nil {
			var actorOrgID, actorRole, actorStatus, actorPTJSON string
			if params.ActorUserID == params.UserID {
				actorOrgID, actorRole, actorStatus, actorPTJSON = existingOrgID, existingRole, existingStatus, existingPTJSON
			} else if err := tx.QueryRowContext(txCtx, `SELECT organization_id, role, status, allowed_post_types FROM users WHERE id = ?`, params.ActorUserID).Scan(&actorOrgID, &actorRole, &actorStatus, &actorPTJSON); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return fmt.Errorf("%w: actor user not found", store.ErrForbidden)
				}
				return mapSQLiteErr(err)
			}
			if actorOrgID != existingOrgID {
				return fmt.Errorf("%w: actor belongs to a different organization", store.ErrForbidden)
			}
			var actorPTs []string
			if actorPTJSON != "" {
				if err := json.Unmarshal([]byte(actorPTJSON), &actorPTs); err != nil {
					return fmt.Errorf("sqlite: unmarshal actor allowed_post_types: %w", err)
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
			if err := sqliteCheckSeatLimitTx(txCtx, tx, existingOrgID, params.MaxUsers, params.Now, true, ""); err != nil {
				return err
			}
		}

		if existingRole == "owner" && existingStatus == domain.UserStatusActive &&
			(role != "owner" || status != domain.UserStatusActive) {
			var activeOwners int64
			if err := tx.QueryRowContext(txCtx, `
				SELECT COUNT(*) FROM users
				WHERE organization_id = ? AND role = 'owner' AND status = 'active'
			`, existingOrgID).Scan(&activeOwners); err != nil {
				return mapSQLiteErr(err)
			}
			if activeOwners <= 1 {
				return fmt.Errorf("%w: cannot demote or disable the last active owner", store.ErrConflict)
			}
		}

		nowStr := formatSQLiteTime(params.Now)
		res, err := tx.ExecContext(txCtx, `
			UPDATE users
			SET role = ?, allowed_post_types = ?, status = ?, updated_at = ?
			WHERE id = ?
		`, role, nextPT, status, nowStr, params.UserID)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return store.ErrNotFound
		}

		if status == domain.UserStatusDisabled {
			if _, err := tx.ExecContext(txCtx, `
				UPDATE user_sessions
				SET state = ?, revoked_at = ?
				WHERE user_id = ? AND revoked_at IS NULL
			`, domain.SessionStateRevoked, nowStr, params.UserID); err != nil {
				return mapSQLiteErr(err)
			}
		}
		return nil
	})
}

func (u *userStore) LinkOIDCSubjectAtomic(ctx context.Context, userID, oidcSubject string, updatedAt time.Time) error {
	if strings.TrimSpace(oidcSubject) == "" {
		return errors.New("sqlite: oidc subject must not be empty")
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var curStatus, curSubject string
		if err := tx.QueryRowContext(txCtx, `SELECT status, oidc_subject FROM users WHERE id = ?`, userID).Scan(&curStatus, &curSubject); err != nil {
			return mapSQLiteErr(err)
		}
		if curStatus != domain.UserStatusActive {
			return store.ErrUserDisabled
		}
		if curSubject != "" && curSubject != oidcSubject {
			return fmt.Errorf("%w: account already linked to a different OIDC subject", store.ErrConflict)
		}

		res, err := tx.ExecContext(txCtx, `
			UPDATE users
			SET oidc_subject = ?, updated_at = ?
			WHERE id = ? AND status = 'active' AND (oidc_subject = '' OR oidc_subject = ?)
		`, oidcSubject, formatSQLiteTime(updatedAt), userID, oidcSubject)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return fmt.Errorf("%w: oidc link state changed concurrently", store.ErrConflict)
		}
		return nil
	})
}

func scanUser(scanner rowScanner) (*domain.User, error) {
	var (
		usr            domain.User
		ptJSON         string
		pwChangeRecInt int
		createdAtStr   string
		updatedAtStr   string
	)
	if err := scanner.Scan(
		&usr.ID, &usr.OrganizationID, &usr.Email, &usr.PasswordHash, &usr.DisplayName,
		&usr.AvatarAssetID, &usr.Bio, &usr.Title, &usr.Timezone, &usr.Locale,
		&usr.Role, &ptJSON, &usr.LinkedAuthorEntryID, &usr.OIDCSubject, &usr.Status,
		&pwChangeRecInt, &createdAtStr, &updatedAtStr,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}
	usr.PasswordChangeRecommended = pwChangeRecInt != 0
	if err := json.Unmarshal([]byte(ptJSON), &usr.AllowedPostTypes); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal user allowed_post_types: %w", err)
	}
	var err error
	if usr.CreatedAt, err = parseSQLiteTime(createdAtStr); err != nil {
		return nil, fmt.Errorf("sqlite: parse user created_at: %w", err)
	}
	if usr.UpdatedAt, err = parseSQLiteTime(updatedAtStr); err != nil {
		return nil, fmt.Errorf("sqlite: parse user updated_at: %w", err)
	}
	usr.Normalize()
	return &usr, nil
}

// --- Invitations ---

const invitationSelectCols = `
	id, organization_id, email, role, allowed_post_types,
	token_hash, status, expires_at, accepted_at, revoked_at, created_by, created_at
`

func (u *userStore) CreateInvitation(ctx context.Context, inv *domain.UserInvitation) error {
	if inv == nil {
		return errors.New("sqlite: invitation must not be nil")
	}
	inv.Normalize()
	ptJSON, err := json.Marshal(inv.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("sqlite: marshal invitation allowed_post_types: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = u.writer(qctx).ExecContext(qctx, `
		INSERT INTO user_invitations (
			id, organization_id, email, role, allowed_post_types,
			token_hash, status, expires_at, accepted_at, revoked_at, created_by, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		inv.ID, inv.OrganizationID, inv.Email, inv.Role, string(ptJSON),
		inv.TokenHash, inv.Status, formatSQLiteTime(inv.ExpiresAt),
		formatSQLiteTimePtr(inv.AcceptedAt), formatSQLiteTimePtr(inv.RevokedAt),
		inv.CreatedBy, formatSQLiteTime(inv.CreatedAt),
	)
	return mapSQLiteErr(err)
}

func (u *userStore) CreateInvitationSupersedingPending(ctx context.Context, inv *domain.UserInvitation, now time.Time) error {
	return u.CreateInvitationSupersedingPendingWithinSeatLimit(ctx, inv, 0, now)
}

func (u *userStore) CreateInvitationSupersedingPendingWithinSeatLimit(ctx context.Context, inv *domain.UserInvitation, maxUsers int, now time.Time) error {
	if inv == nil {
		return errors.New("sqlite: invitation must not be nil")
	}
	inv.Status = domain.InvitationStatusPending
	inv.Normalize()
	ptJSON, err := json.Marshal(inv.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("sqlite: marshal invitation allowed_post_types: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		if maxUsers > 0 {
			if err := sqliteCheckSeatLimitTx(txCtx, tx, inv.OrganizationID, maxUsers, now, true, inv.Email); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(txCtx, `
			UPDATE user_invitations
			SET status = ?, revoked_at = ?
			WHERE organization_id = ? AND email = ? AND status = ?
		`, domain.InvitationStatusSuperseded, formatSQLiteTime(now), inv.OrganizationID, inv.Email, domain.InvitationStatusPending); err != nil {
			return mapSQLiteErr(err)
		}

		if _, err := tx.ExecContext(txCtx, `
			INSERT INTO user_invitations (
				id, organization_id, email, role, allowed_post_types,
				token_hash, status, expires_at, accepted_at, revoked_at, created_by, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			inv.ID, inv.OrganizationID, inv.Email, inv.Role, string(ptJSON),
			inv.TokenHash, inv.Status, formatSQLiteTime(inv.ExpiresAt),
			formatSQLiteTimePtr(inv.AcceptedAt), formatSQLiteTimePtr(inv.RevokedAt),
			inv.CreatedBy, formatSQLiteTime(inv.CreatedAt),
		); err != nil {
			return mapSQLiteErr(err)
		}
		return nil
	})
}

func (u *userStore) RevokeInvitation(ctx context.Context, orgID, id string, revokedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var status string
		if err := tx.QueryRowContext(txCtx, `
			SELECT status FROM user_invitations WHERE organization_id = ? AND id = ?
		`, orgID, id).Scan(&status); err != nil {
			return mapSQLiteErr(err)
		}
		switch status {
		case domain.InvitationStatusAccepted:
			return store.ErrInvitationAlreadyAccepted
		case domain.InvitationStatusRevoked, domain.InvitationStatusSuperseded:
			return store.ErrInvitationRevoked
		}

		res, err := tx.ExecContext(txCtx, `
			UPDATE user_invitations
			SET status = ?, revoked_at = ?
			WHERE organization_id = ? AND id = ? AND status = ?
		`, domain.InvitationStatusRevoked, formatSQLiteTime(revokedAt), orgID, id, domain.InvitationStatusPending)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return store.ErrConflict
		}
		return nil
	})
}

func (u *userStore) GetInvitationByTokenHash(ctx context.Context, tokenHash string) (*domain.UserInvitation, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.reader(qctx).QueryRowContext(qctx, `
		SELECT `+invitationSelectCols+`
		FROM user_invitations
		WHERE token_hash = ?
	`, tokenHash)
	return scanInvitation(row)
}

func (u *userStore) ListInvitationsByOrg(ctx context.Context, orgID string) ([]domain.UserInvitation, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := u.reader(qctx).QueryContext(qctx, `
		SELECT `+invitationSelectCols+`
		FROM user_invitations
		WHERE organization_id = ?
		ORDER BY created_at DESC, id DESC
	`, orgID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.UserInvitation, 0)
	for rows.Next() {
		inv, err := scanInvitation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inv)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (u *userStore) MarkInvitationAccepted(ctx context.Context, id string, acceptedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	nowStr := formatSQLiteTime(acceptedAt)
	res, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE user_invitations
		SET status = ?, accepted_at = ?
		WHERE id = ? AND status = ? AND accepted_at IS NULL AND expires_at > ?
	`, domain.InvitationStatusAccepted, nowStr, id, domain.InvitationStatusPending, nowStr)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrConflict
	}
	return nil
}

func (u *userStore) AcceptInvitationAtomic(ctx context.Context, invID string, now time.Time, user *domain.User) error {
	return u.AcceptInvitationAtomicWithinSeatLimit(ctx, invID, 0, now, user)
}

func (u *userStore) AcceptInvitationAtomicWithinSeatLimit(ctx context.Context, invID string, maxUsers int, now time.Time, user *domain.User) error {
	if user == nil {
		return errors.New("sqlite: user must not be nil")
	}
	user.Normalize()
	ptJSON, err := json.Marshal(user.AllowedPostTypes)
	if err != nil {
		return fmt.Errorf("sqlite: marshal user allowed_post_types: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		if maxUsers > 0 {
			if err := sqliteCheckSeatLimitTx(txCtx, tx, user.OrganizationID, maxUsers, now, false, ""); err != nil {
				return err
			}
		}
		var (
			status       string
			expiresAtStr string
			acceptedAtNS sql.NullString
			revokedAtNS  sql.NullString
		)
		if err := tx.QueryRowContext(txCtx, `
			SELECT status, expires_at, accepted_at, revoked_at
			FROM user_invitations
			WHERE id = ?
		`, invID).Scan(&status, &expiresAtStr, &acceptedAtNS, &revokedAtNS); err != nil {
			return mapSQLiteErr(err)
		}
		expiresAt, err := parseSQLiteTime(expiresAtStr)
		if err != nil {
			return fmt.Errorf("sqlite: parse invitation expires_at: %w", err)
		}
		if status == domain.InvitationStatusAccepted || acceptedAtNS.Valid {
			return store.ErrInvitationAlreadyAccepted
		}
		if status == domain.InvitationStatusRevoked || status == domain.InvitationStatusSuperseded || revokedAtNS.Valid {
			return store.ErrInvitationRevoked
		}
		if !expiresAt.After(now.UTC()) {
			return store.ErrInvitationExpired
		}

		nowStr := formatSQLiteTime(now)
		res, err := tx.ExecContext(txCtx, `
			UPDATE user_invitations
			SET status = ?, accepted_at = ?
			WHERE id = ? AND status = ? AND accepted_at IS NULL AND expires_at > ?
		`, domain.InvitationStatusAccepted, nowStr, invID, domain.InvitationStatusPending, nowStr)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return store.ErrInvitationAlreadyAccepted
		}

		if _, err := tx.ExecContext(txCtx, `
			INSERT INTO users (
				id, organization_id, email, password_hash, display_name,
				avatar_asset_id, bio, title, timezone, locale,
				role, allowed_post_types, linked_author_entry_id, oidc_subject, status,
				password_change_recommended, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			user.ID, user.OrganizationID, user.Email, user.PasswordHash, user.DisplayName,
			user.AvatarAssetID, user.Bio, user.Title, user.Timezone, user.Locale,
			user.Role, string(ptJSON), user.LinkedAuthorEntryID, user.OIDCSubject, user.Status,
			sqliteBoolInt(user.PasswordChangeRecommended), formatSQLiteTime(user.CreatedAt), formatSQLiteTime(user.UpdatedAt),
		); err != nil {
			return mapSQLiteErr(err)
		}
		return nil
	})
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

	beforeStr := formatSQLiteTime(before)
	res, err := u.writer(qctx).ExecContext(qctx, `
		DELETE FROM user_invitations
		WHERE id IN (
			SELECT id
			FROM user_invitations
			WHERE expires_at <= ?
			   OR (accepted_at IS NOT NULL AND accepted_at <= ?)
			   OR (revoked_at IS NOT NULL AND revoked_at <= ?)
			ORDER BY expires_at ASC, id ASC
			LIMIT ?
		)
	`, beforeStr, beforeStr, beforeStr, limit)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return res.RowsAffected()
}

func scanInvitation(scanner rowScanner) (*domain.UserInvitation, error) {
	var (
		inv          domain.UserInvitation
		ptJSON       string
		expiresAtStr string
		acceptedAtNS sql.NullString
		revokedAtNS  sql.NullString
		createdAtStr string
	)
	if err := scanner.Scan(
		&inv.ID, &inv.OrganizationID, &inv.Email, &inv.Role, &ptJSON,
		&inv.TokenHash, &inv.Status, &expiresAtStr, &acceptedAtNS, &revokedAtNS,
		&inv.CreatedBy, &createdAtStr,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}
	if err := json.Unmarshal([]byte(ptJSON), &inv.AllowedPostTypes); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal invitation allowed_post_types: %w", err)
	}
	var err error
	if inv.ExpiresAt, err = parseSQLiteTime(expiresAtStr); err != nil {
		return nil, fmt.Errorf("sqlite: parse invitation expires_at: %w", err)
	}
	if inv.AcceptedAt, err = parseSQLiteNullTime(acceptedAtNS); err != nil {
		return nil, fmt.Errorf("sqlite: parse invitation accepted_at: %w", err)
	}
	if inv.RevokedAt, err = parseSQLiteNullTime(revokedAtNS); err != nil {
		return nil, fmt.Errorf("sqlite: parse invitation revoked_at: %w", err)
	}
	if inv.CreatedAt, err = parseSQLiteTime(createdAtStr); err != nil {
		return nil, fmt.Errorf("sqlite: parse invitation created_at: %w", err)
	}
	inv.Normalize()
	return &inv, nil
}

// --- Sessions ---

const sessionSelectCols = `
	id, user_id, family_id, refresh_token_hash, state, mfa_verified_at,
	ip_address, user_agent, expires_at, rotated_at, revoked_at, created_at
`

func (u *userStore) CreateSession(ctx context.Context, sess *domain.UserSession) error {
	if sess == nil {
		return errors.New("sqlite: session must not be nil")
	}
	sess.Normalize()

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var userStatus string
		if err := tx.QueryRowContext(txCtx, `SELECT status FROM users WHERE id = ?`, sess.UserID).Scan(&userStatus); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: user not found for session", store.ErrForeignKeyViolation)
			}
			return mapSQLiteErr(err)
		}
		if userStatus != domain.UserStatusActive {
			return store.ErrUserDisabled
		}

		if _, err := tx.ExecContext(txCtx, `
			INSERT INTO user_sessions (
				id, user_id, family_id, refresh_token_hash, state, mfa_verified_at,
				ip_address, user_agent, expires_at, rotated_at, revoked_at, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			sess.ID, sess.UserID, sess.FamilyID, sess.RefreshTokenHash, sess.State, formatSQLiteTimePtr(sess.MFAVerifiedAt),
			sess.IPAddress, sess.UserAgent, formatSQLiteTime(sess.ExpiresAt),
			formatSQLiteTimePtr(sess.RotatedAt), formatSQLiteTimePtr(sess.RevokedAt), formatSQLiteTime(sess.CreatedAt),
		); err != nil {
			return mapSQLiteErr(err)
		}
		return nil
	})
}

func (u *userStore) GetSessionByID(ctx context.Context, id string) (*domain.UserSession, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.reader(qctx).QueryRowContext(qctx, `SELECT `+sessionSelectCols+` FROM user_sessions WHERE id = ?`, id)
	return scanSession(row)
}

func (u *userStore) GetSessionByRefreshHash(ctx context.Context, refreshTokenHash string) (*domain.UserSession, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.reader(qctx).QueryRowContext(qctx, `SELECT `+sessionSelectCols+` FROM user_sessions WHERE refresh_token_hash = ?`, refreshTokenHash)
	return scanSession(row)
}

func (u *userStore) RotateSession(ctx context.Context, oldSessionID string, rotatedAt time.Time, newSession *domain.UserSession) error {
	if newSession == nil {
		return errors.New("sqlite: new session must not be nil")
	}
	newSession.Normalize()

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var userStatus string
		if err := tx.QueryRowContext(txCtx, `SELECT status FROM users WHERE id = ?`, newSession.UserID).Scan(&userStatus); err != nil {
			return mapSQLiteErr(err)
		}
		if userStatus != domain.UserStatusActive {
			return store.ErrUserDisabled
		}

		var (
			curState     string
			rotatedAtNS  sql.NullString
			revokedAtNS  sql.NullString
			expiresAtStr string
		)
		if err := tx.QueryRowContext(txCtx, `
			SELECT state, rotated_at, revoked_at, expires_at
			FROM user_sessions
			WHERE id = ?
		`, oldSessionID).Scan(&curState, &rotatedAtNS, &revokedAtNS, &expiresAtStr); err != nil {
			return mapSQLiteErr(err)
		}
		expiresAt, err := parseSQLiteTime(expiresAtStr)
		if err != nil {
			return fmt.Errorf("sqlite: parse session expires_at: %w", err)
		}
		// Check revoked and expired BEFORE rotated so logged-out/expired sessions never trigger false compromise alarms.
		if curState == domain.SessionStateRevoked || revokedAtNS.Valid {
			return store.ErrSessionRevoked
		}
		if !expiresAt.After(rotatedAt.UTC()) {
			return store.ErrSessionExpired
		}
		if curState == domain.SessionStateRotated || rotatedAtNS.Valid {
			return store.ErrSessionReused
		}

		nowStr := formatSQLiteTime(rotatedAt)
		res, err := tx.ExecContext(txCtx, `
			UPDATE user_sessions
			SET state = ?, rotated_at = ?
			WHERE id = ? AND state = ? AND rotated_at IS NULL AND revoked_at IS NULL AND expires_at > ?
		`, domain.SessionStateRotated, nowStr, oldSessionID, domain.SessionStateActive, nowStr)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return store.ErrSessionReused
		}

		if _, err := tx.ExecContext(txCtx, `
			INSERT INTO user_sessions (
				id, user_id, family_id, refresh_token_hash, state, mfa_verified_at,
				ip_address, user_agent, expires_at, rotated_at, revoked_at, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			newSession.ID, newSession.UserID, newSession.FamilyID, newSession.RefreshTokenHash, newSession.State,
			formatSQLiteTimePtr(newSession.MFAVerifiedAt),
			newSession.IPAddress, newSession.UserAgent, formatSQLiteTime(newSession.ExpiresAt),
			formatSQLiteTimePtr(newSession.RotatedAt), formatSQLiteTimePtr(newSession.RevokedAt), formatSQLiteTime(newSession.CreatedAt),
		); err != nil {
			return mapSQLiteErr(err)
		}
		return nil
	})
}

func (u *userStore) UpdateSessionMFAVerified(ctx context.Context, sessionID string, verifiedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	nowStr := formatSQLiteTime(verifiedAt)
	res, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE user_sessions
		SET mfa_verified_at = ?
		WHERE id = ? AND state = ? AND revoked_at IS NULL AND rotated_at IS NULL AND expires_at > ?
	`, nowStr, sessionID, domain.SessionStateActive, nowStr)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (u *userStore) RevokeSession(ctx context.Context, sessionID string, revokedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE user_sessions
		SET state = ?, revoked_at = ?
		WHERE id = ? AND revoked_at IS NULL
	`, domain.SessionStateRevoked, formatSQLiteTime(revokedAt), sessionID)
	return mapSQLiteErr(err)
}

func (u *userStore) RevokeSessionFamily(ctx context.Context, familyID string, revokedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE user_sessions
		SET state = ?, revoked_at = ?
		WHERE family_id = ? AND revoked_at IS NULL
	`, domain.SessionStateRevoked, formatSQLiteTime(revokedAt), familyID)
	return mapSQLiteErr(err)
}

func (u *userStore) RevokeSessionsByFamilyPrefix(ctx context.Context, familyPrefix string, revokedAt time.Time) (int64, error) {
	if familyPrefix == "" {
		return 0, nil
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(familyPrefix) + "%"
	res, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE user_sessions
		SET state = ?, revoked_at = ?
		WHERE family_id LIKE ? ESCAPE '\' AND revoked_at IS NULL
	`, domain.SessionStateRevoked, formatSQLiteTime(revokedAt), escaped)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (u *userStore) RevokeAllUserSessions(ctx context.Context, userID string, revokedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE user_sessions
		SET state = ?, revoked_at = ?
		WHERE user_id = ? AND revoked_at IS NULL
	`, domain.SessionStateRevoked, formatSQLiteTime(revokedAt), userID)
	return mapSQLiteErr(err)
}

func (u *userStore) RevokeOtherUserSessions(ctx context.Context, userID, keepSessionID string, revokedAt time.Time) error {
	if keepSessionID == "" {
		return u.RevokeAllUserSessions(ctx, userID, revokedAt)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE user_sessions
		SET state = ?, revoked_at = ?
		WHERE user_id = ? AND id != ? AND revoked_at IS NULL
	`, domain.SessionStateRevoked, formatSQLiteTime(revokedAt), userID, keepSessionID)
	return mapSQLiteErr(err)
}

func (u *userStore) DeleteExpiredSessions(ctx context.Context, before time.Time) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := u.writer(qctx).ExecContext(qctx, `
		DELETE FROM user_sessions
		WHERE expires_at < ?
	`, formatSQLiteTime(before))
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return res.RowsAffected()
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

	res, err := u.writer(qctx).ExecContext(qctx, `
		DELETE FROM user_sessions
		WHERE id IN (
			SELECT id
			FROM user_sessions
			WHERE expires_at < ?
			ORDER BY expires_at ASC, id ASC
			LIMIT ?
		)
	`, formatSQLiteTime(before), limit)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return res.RowsAffected()
}

func scanSession(scanner rowScanner) (*domain.UserSession, error) {
	var (
		s             domain.UserSession
		mfaVerifiedNS sql.NullString
		expiresAtStr  string
		rotatedAtNS   sql.NullString
		revokedAtNS   sql.NullString
		createdAtStr  string
	)
	if err := scanner.Scan(
		&s.ID, &s.UserID, &s.FamilyID, &s.RefreshTokenHash, &s.State, &mfaVerifiedNS,
		&s.IPAddress, &s.UserAgent, &expiresAtStr, &rotatedAtNS, &revokedAtNS, &createdAtStr,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}
	var err error
	if s.MFAVerifiedAt, err = parseSQLiteNullTime(mfaVerifiedNS); err != nil {
		return nil, fmt.Errorf("sqlite: parse session mfa_verified_at: %w", err)
	}
	if s.ExpiresAt, err = parseSQLiteTime(expiresAtStr); err != nil {
		return nil, fmt.Errorf("sqlite: parse session expires_at: %w", err)
	}
	if s.RotatedAt, err = parseSQLiteNullTime(rotatedAtNS); err != nil {
		return nil, fmt.Errorf("sqlite: parse session rotated_at: %w", err)
	}
	if s.RevokedAt, err = parseSQLiteNullTime(revokedAtNS); err != nil {
		return nil, fmt.Errorf("sqlite: parse session revoked_at: %w", err)
	}
	if s.CreatedAt, err = parseSQLiteTime(createdAtStr); err != nil {
		return nil, fmt.Errorf("sqlite: parse session created_at: %w", err)
	}
	s.Normalize()
	return &s, nil
}

// --- MFA ---

func (u *userStore) UpsertMFA(ctx context.Context, mfa *domain.UserMFA) error {
	if mfa == nil {
		return errors.New("sqlite: mfa must not be nil")
	}
	mfa.Normalize()
	hashesJSON, err := json.Marshal(mfa.RecoveryCodeHashes)
	if err != nil {
		return fmt.Errorf("sqlite: marshal recovery_code_hashes: %w", err)
	}
	enabled := sqliteBoolInt(mfa.TOTPEnabled)

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = u.writer(qctx).ExecContext(qctx, `
		INSERT INTO user_mfa (
			user_id, totp_secret_encrypted, pending_totp_secret_encrypted, pending_expires_at,
			totp_state, totp_enabled, totp_last_used_step, recovery_code_hashes, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET
			totp_secret_encrypted = excluded.totp_secret_encrypted,
			pending_totp_secret_encrypted = excluded.pending_totp_secret_encrypted,
			pending_expires_at = excluded.pending_expires_at,
			totp_state = excluded.totp_state,
			totp_enabled = excluded.totp_enabled,
			totp_last_used_step = excluded.totp_last_used_step,
			recovery_code_hashes = excluded.recovery_code_hashes,
			updated_at = excluded.updated_at
	`,
		mfa.UserID, mfa.TOTPSecretEncrypted, mfa.PendingTOTPSecretEncrypted, formatSQLiteTimePtr(mfa.PendingExpiresAt),
		mfa.TOTPState, enabled, mfa.TOTPLastUsedStep,
		string(hashesJSON), formatSQLiteTime(mfa.UpdatedAt),
	)
	return mapSQLiteErr(err)
}

func (u *userStore) BeginTOTPEnrollmentAtomic(ctx context.Context, userID, pendingSecretEnc string, pendingExpiresAt, now time.Time) error {
	if strings.TrimSpace(pendingSecretEnc) == "" {
		return errors.New("sqlite: pending totp secret must not be empty")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := u.writer(qctx).ExecContext(qctx, `
		INSERT INTO user_mfa (
			user_id, totp_secret_encrypted, pending_totp_secret_encrypted, pending_expires_at,
			totp_state, totp_enabled, totp_last_used_step, recovery_code_hashes, updated_at
		) VALUES (?, '', ?, ?, ?, 0, 0, '[]', ?)
		ON CONFLICT(user_id) DO UPDATE SET
			pending_totp_secret_encrypted = excluded.pending_totp_secret_encrypted,
			pending_expires_at = excluded.pending_expires_at,
			totp_state = CASE
				WHEN user_mfa.totp_enabled <> 0 THEN ?
				ELSE ?
			END,
			updated_at = excluded.updated_at
	`,
		userID, pendingSecretEnc, formatSQLiteTime(pendingExpiresAt), domain.TOTPStatePendingInitial, formatSQLiteTime(now),
		domain.TOTPStatePendingRotation, domain.TOTPStatePendingInitial,
	)
	return mapSQLiteErr(err)
}

func (u *userStore) ConfirmTOTPEnrollmentAtomic(ctx context.Context, userID, expectedPendingEnc string, matchedStep int64, recoveryCodeHashes []string, now time.Time) error {
	if strings.TrimSpace(expectedPendingEnc) == "" {
		return errors.New("sqlite: expected pending totp secret must not be empty")
	}
	if recoveryCodeHashes == nil {
		recoveryCodeHashes = []string{}
	}
	hashesJSON, err := json.Marshal(recoveryCodeHashes)
	if err != nil {
		return fmt.Errorf("sqlite: marshal recovery_code_hashes: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	nowStr := formatSQLiteTime(now)
	res, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE user_mfa
		SET
			totp_secret_encrypted = ?,
			pending_totp_secret_encrypted = '',
			pending_expires_at = NULL,
			totp_state = ?,
			totp_enabled = 1,
			totp_last_used_step = ?,
			recovery_code_hashes = ?,
			updated_at = ?
		WHERE user_id = ?
		  AND (
			(pending_totp_secret_encrypted = ? AND pending_totp_secret_encrypted <> '' AND (pending_expires_at IS NULL OR pending_expires_at > ?))
			OR (totp_enabled = 0 AND pending_totp_secret_encrypted = '' AND totp_secret_encrypted = ? AND totp_secret_encrypted <> '')
		  )
	`,
		expectedPendingEnc, domain.TOTPStateEnabled, matchedStep, string(hashesJSON), nowStr,
		userID, expectedPendingEnc, nowStr, expectedPendingEnc,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("%w: pending TOTP enrollment expired or superseded", store.ErrConflict)
	}
	return nil
}

func (u *userStore) GetMFA(ctx context.Context, userID string) (*domain.UserMFA, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var (
		m                domain.UserMFA
		pendingExpiresNS sql.NullString
		enabled          int
		hashesJSON       string
		updatedAtStr     string
	)
	err := u.reader(qctx).QueryRowContext(qctx, `
		SELECT user_id, totp_secret_encrypted, pending_totp_secret_encrypted, pending_expires_at,
		       totp_state, totp_enabled, totp_last_used_step, recovery_code_hashes, updated_at
		FROM user_mfa
		WHERE user_id = ?
	`, userID).Scan(
		&m.UserID, &m.TOTPSecretEncrypted, &m.PendingTOTPSecretEncrypted, &pendingExpiresNS,
		&m.TOTPState, &enabled, &m.TOTPLastUsedStep, &hashesJSON, &updatedAtStr,
	)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	m.TOTPEnabled = enabled != 0
	if m.PendingExpiresAt, err = parseSQLiteNullTime(pendingExpiresNS); err != nil {
		return nil, fmt.Errorf("sqlite: parse user_mfa pending_expires_at: %w", err)
	}
	if err := json.Unmarshal([]byte(hashesJSON), &m.RecoveryCodeHashes); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal recovery_code_hashes: %w", err)
	}
	if m.UpdatedAt, err = parseSQLiteTime(updatedAtStr); err != nil {
		return nil, fmt.Errorf("sqlite: parse user_mfa updated_at: %w", err)
	}
	m.Normalize()
	return &m, nil
}

func (u *userStore) ListAllMFA(ctx context.Context) ([]domain.UserMFA, error) {
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	rows, err := u.reader(qctx).QueryContext(qctx, `
		SELECT user_id, totp_secret_encrypted, pending_totp_secret_encrypted, pending_expires_at,
		       totp_state, totp_enabled, totp_last_used_step, recovery_code_hashes, updated_at
		FROM user_mfa
		ORDER BY user_id ASC
	`)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.UserMFA, 0)
	for rows.Next() {
		var (
			m                domain.UserMFA
			pendingExpiresNS sql.NullString
			enabled          int
			hashesJSON       string
			updatedAtStr     string
		)
		if err := rows.Scan(
			&m.UserID, &m.TOTPSecretEncrypted, &m.PendingTOTPSecretEncrypted, &pendingExpiresNS,
			&m.TOTPState, &enabled, &m.TOTPLastUsedStep, &hashesJSON, &updatedAtStr,
		); err != nil {
			return nil, mapSQLiteErr(err)
		}
		m.TOTPEnabled = enabled != 0
		if m.PendingExpiresAt, err = parseSQLiteNullTime(pendingExpiresNS); err != nil {
			return nil, fmt.Errorf("sqlite: parse user_mfa pending_expires_at: %w", err)
		}
		if err := json.Unmarshal([]byte(hashesJSON), &m.RecoveryCodeHashes); err != nil {
			return nil, fmt.Errorf("sqlite: unmarshal recovery_code_hashes: %w", err)
		}
		if m.UpdatedAt, err = parseSQLiteTime(updatedAtStr); err != nil {
			return nil, fmt.Errorf("sqlite: parse user_mfa updated_at: %w", err)
		}
		m.Normalize()
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (u *userStore) RotateTOTPSecretEncrypted(ctx context.Context, userID, expectedOldEnc, newEnc string, now time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE user_mfa
		SET totp_secret_encrypted = ?, updated_at = ?
		WHERE user_id = ? AND totp_secret_encrypted = ?
	`, newEnc, formatSQLiteTime(now), userID, expectedOldEnc)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (u *userStore) RotatePendingTOTPSecretEncrypted(ctx context.Context, userID, expectedOldEnc, newEnc string, now time.Time) (bool, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE user_mfa
		SET pending_totp_secret_encrypted = ?, updated_at = ?
		WHERE user_id = ? AND pending_totp_secret_encrypted = ?
	`, newEnc, formatSQLiteTime(now), userID, expectedOldEnc)
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (u *userStore) AdvanceTOTPStep(ctx context.Context, userID string, newStep int64, updatedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE user_mfa
		SET totp_last_used_step = ?, updated_at = ?
		WHERE user_id = ? AND totp_enabled = 1 AND totp_last_used_step < ?
	`, newStep, formatSQLiteTime(updatedAt), userID, newStep)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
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
		return fmt.Errorf("sqlite: marshal recovery_code_hashes: %w", err)
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var (
			curHashesJSON string
			curUpdatedStr string
		)
		err := tx.QueryRowContext(txCtx, `
			SELECT recovery_code_hashes, updated_at
			FROM user_mfa
			WHERE user_id = ?
		`, userID).Scan(&curHashesJSON, &curUpdatedStr)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: recovery code state changed concurrently", store.ErrConflict)
		}
		if err != nil {
			return mapSQLiteErr(err)
		}

		curUpdatedAt, err := parseSQLiteTime(curUpdatedStr)
		if err != nil {
			return fmt.Errorf("sqlite: parse user_mfa updated_at: %w", err)
		}
		// Truncate to microsecond precision for full parity with PostgreSQL TIMESTAMPTZ.
		curMicro := curUpdatedAt.UTC().Truncate(time.Microsecond)
		expMicro := expectedUpdatedAt.UTC().Truncate(time.Microsecond)
		if !curMicro.Equal(expMicro) {
			return fmt.Errorf("%w: recovery code state changed concurrently", store.ErrConflict)
		}

		var curHashes []string
		if err := json.Unmarshal([]byte(curHashesJSON), &curHashes); err != nil {
			return fmt.Errorf("sqlite: unmarshal recovery_code_hashes: %w", err)
		}
		if !isStrictHashSubset(remainingHashes, curHashes) {
			return fmt.Errorf("%w: recovery code state changed concurrently", store.ErrConflict)
		}

		nextUpdatedAt := updatedAt.UTC().Truncate(time.Microsecond)
		if !nextUpdatedAt.After(curUpdatedAt.UTC()) {
			nextUpdatedAt = curMicro.Add(time.Microsecond)
		}

		res, err := tx.ExecContext(txCtx, `
			UPDATE user_mfa
			SET recovery_code_hashes = ?, updated_at = ?
			WHERE user_id = ? AND recovery_code_hashes = ? AND updated_at = ?
		`, string(hashesJSON), formatSQLiteTime(nextUpdatedAt), userID, curHashesJSON, curUpdatedStr)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return fmt.Errorf("%w: recovery code state changed concurrently", store.ErrConflict)
		}
		return nil
	})
}

// isStrictHashSubset reports whether remaining strictly removes at least one hash
// from current while keeping every remaining element present (respecting multiplicity).
func isStrictHashSubset(remaining, current []string) bool {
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
		return errors.New("sqlite: webauthn credential must not be nil")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := u.writer(qctx).ExecContext(qctx, `
		INSERT INTO webauthn_credentials (
			id, user_id, credential_id, label, public_key_spki, sign_count, created_at, last_used_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`,
		cred.ID, cred.UserID, cred.CredentialID, cred.Label, cred.PublicKeySPKI,
		int64(cred.SignCount), formatSQLiteTime(cred.CreatedAt), formatSQLiteTimePtr(cred.LastUsedAt),
	)
	return mapSQLiteErr(err)
}

func (u *userStore) GetWebAuthnCredentialByCredentialID(ctx context.Context, credentialID string) (*domain.WebAuthnCredential, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := u.reader(qctx).QueryRowContext(qctx, `
		SELECT id, user_id, credential_id, label, public_key_spki, sign_count, created_at, last_used_at
		FROM webauthn_credentials
		WHERE credential_id = ?
	`, credentialID)
	return scanWebAuthnCred(row)
}

func (u *userStore) ListWebAuthnCredentials(ctx context.Context, userID string) ([]domain.WebAuthnCredential, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := u.reader(qctx).QueryContext(qctx, `
		SELECT id, user_id, credential_id, label, public_key_spki, sign_count, created_at, last_used_at
		FROM webauthn_credentials
		WHERE user_id = ?
		ORDER BY created_at ASC, id ASC
	`, userID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.WebAuthnCredential, 0)
	for rows.Next() {
		c, err := scanWebAuthnCred(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (u *userStore) UpdateWebAuthnSignCount(ctx context.Context, id string, signCount uint32, lastUsedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE webauthn_credentials
		SET sign_count = ?, last_used_at = ?
		WHERE id = ?
	`, int64(signCount), formatSQLiteTime(lastUsedAt), id)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (u *userStore) UpdateWebAuthnSignCountAtomic(ctx context.Context, credID string, prevSignCount, newSignCount uint32, usedAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := u.writer(qctx).ExecContext(qctx, `
		UPDATE webauthn_credentials
		SET sign_count = ?, last_used_at = ?
		WHERE id = ? AND sign_count = ? AND ((sign_count = 0 AND ? = 0) OR sign_count < ?)
	`, int64(newSignCount), formatSQLiteTime(usedAt), credID, int64(prevSignCount), int64(newSignCount), int64(newSignCount))
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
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

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(txCtx, `SELECT 1 FROM webauthn_credentials WHERE user_id = ? AND id = ?`, userID, id).Scan(&exists); err != nil {
			return mapSQLiteErr(err)
		}

		if requireMFA {
			var totpEnabled int
			err := tx.QueryRowContext(txCtx, `SELECT totp_enabled FROM user_mfa WHERE user_id = ?`, userID).Scan(&totpEnabled)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return mapSQLiteErr(err)
			}
			if totpEnabled == 0 {
				var credCount int64
				if err := tx.QueryRowContext(txCtx, `SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?`, userID).Scan(&credCount); err != nil {
					return mapSQLiteErr(err)
				}
				if credCount <= 1 {
					return store.ErrLastMFAFactorProtected
				}
			}
		}

		res, err := tx.ExecContext(txCtx, `
			DELETE FROM webauthn_credentials
			WHERE user_id = ? AND id = ?
		`, userID, id)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return store.ErrNotFound
		}
		return nil
	})
}

func scanWebAuthnCred(scanner rowScanner) (*domain.WebAuthnCredential, error) {
	var (
		c            domain.WebAuthnCredential
		signCount    int64
		createdAtStr string
		lastUsedAtNS sql.NullString
	)
	if err := scanner.Scan(
		&c.ID, &c.UserID, &c.CredentialID, &c.Label, &c.PublicKeySPKI,
		&signCount, &createdAtStr, &lastUsedAtNS,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}
	if signCount < 0 || signCount > math.MaxUint32 {
		return nil, fmt.Errorf("sqlite: invalid webauthn sign_count %d", signCount)
	}
	c.SignCount = uint32(signCount)
	var err error
	if c.CreatedAt, err = parseSQLiteTime(createdAtStr); err != nil {
		return nil, fmt.Errorf("sqlite: parse webauthn created_at: %w", err)
	}
	if c.LastUsedAt, err = parseSQLiteNullTime(lastUsedAtNS); err != nil {
		return nil, fmt.Errorf("sqlite: parse webauthn last_used_at: %w", err)
	}
	return &c, nil
}

// --- AuditLogStore ---

type auditLogStore struct {
	dbPools
}

func (a *auditLogStore) Create(ctx context.Context, entry *domain.AuditLog) error {
	if entry == nil {
		return errors.New("sqlite: audit log must not be nil")
	}
	entry.Normalize()

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := a.writer(qctx).ExecContext(qctx, `
		INSERT INTO audit_logs (
			id, organization_id, site_id, actor_kind, actor_id, actor_name,
			action, resource_type, resource_id, diff_summary,
			ip_address, user_agent, idempotency_key, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		entry.ID, entry.OrganizationID, entry.SiteID, string(entry.ActorKind), entry.ActorID, entry.ActorName,
		entry.Action, entry.ResourceType, entry.ResourceID, string(entry.DiffSummary),
		entry.IPAddress, entry.UserAgent, entry.IdempotencyKey, formatSQLiteTime(entry.CreatedAt),
	)
	return mapSQLiteErr(err)
}

func (a *auditLogStore) List(ctx context.Context, q store.AuditLogListQuery) (store.AuditLogListResult, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	conds := make([]string, 0, 8)
	args := make([]any, 0, 8)
	if q.OrganizationID != "" {
		conds = append(conds, "organization_id = ?")
		args = append(args, q.OrganizationID)
	}
	if q.SiteID != "" {
		conds = append(conds, "site_id = ?")
		args = append(args, q.SiteID)
	}
	if q.Action != "" {
		conds = append(conds, "action = ?")
		args = append(args, q.Action)
	}
	if q.ActorID != "" {
		conds = append(conds, "actor_id = ?")
		args = append(args, q.ActorID)
	}
	if q.ResourceType != "" {
		conds = append(conds, "resource_type = ?")
		args = append(args, q.ResourceType)
	}
	if q.ResourceID != "" {
		conds = append(conds, "resource_id = ?")
		args = append(args, q.ResourceID)
	}
	if q.Cursor != nil {
		ts, err := parseSQLiteTime(q.Cursor.CreatedAt)
		if err != nil {
			return store.AuditLogListResult{}, fmt.Errorf("%w: invalid audit cursor timestamp: %v", store.ErrInvalidCursor, err)
		}
		tsStr := formatSQLiteTime(ts)
		conds = append(conds, "(created_at < ? OR (created_at = ? AND id < ?))")
		args = append(args, tsStr, tsStr, q.Cursor.ID)
	}

	whereClause := ""
	if len(conds) > 0 {
		whereClause = "WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit+1)

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := a.reader(qctx).QueryContext(qctx, `
		SELECT
			id, organization_id, site_id, actor_kind, actor_id, actor_name,
			action, resource_type, resource_id, diff_summary,
			ip_address, user_agent, idempotency_key, created_at
		FROM audit_logs
		`+whereClause+`
		ORDER BY created_at DESC, id DESC
		LIMIT ?
	`, args...)
	if err != nil {
		return store.AuditLogListResult{}, mapSQLiteErr(err)
	}
	defer rows.Close()

	items := make([]domain.AuditLog, 0, limit)
	for rows.Next() {
		var (
			rec          domain.AuditLog
			actorKindStr string
			diffJSON     string
			createdAtStr string
		)
		if err := rows.Scan(
			&rec.ID, &rec.OrganizationID, &rec.SiteID, &actorKindStr, &rec.ActorID, &rec.ActorName,
			&rec.Action, &rec.ResourceType, &rec.ResourceID, &diffJSON,
			&rec.IPAddress, &rec.UserAgent, &rec.IdempotencyKey, &createdAtStr,
		); err != nil {
			return store.AuditLogListResult{}, mapSQLiteErr(err)
		}
		rec.ActorKind = domain.ActorKind(actorKindStr)
		rec.DiffSummary = json.RawMessage(diffJSON)
		rec.CreatedAt, err = parseSQLiteTime(createdAtStr)
		if err != nil {
			return store.AuditLogListResult{}, fmt.Errorf("sqlite: parse audit created_at: %w", err)
		}
		rec.Normalize()
		items = append(items, rec)
	}
	if err := rows.Err(); err != nil {
		return store.AuditLogListResult{}, mapSQLiteErr(err)
	}

	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}
	nextCursor := ""
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = store.EncodeAuditCursor(store.AuditCursor{
			CreatedAt: formatSQLiteTime(last.CreatedAt),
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
	cutoff := formatSQLiteTime(before)
	res, err := a.writer(qctx).ExecContext(qctx, `
		DELETE FROM audit_logs
		WHERE id IN (
			SELECT id FROM audit_logs
			WHERE created_at < ?
			LIMIT ?
		)
	`, cutoff, limit)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return res.RowsAffected()
}
