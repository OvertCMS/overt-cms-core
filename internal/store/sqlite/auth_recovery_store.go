package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

func (u *userStore) CreatePasswordResetToken(ctx context.Context, tok *domain.PasswordResetToken) error {
	if tok == nil {
		return errors.New("sqlite: password reset token must not be nil")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		nowStr := formatSQLiteTime(tok.CreatedAt)
		// Invalidate any prior unused tokens for this user so only the newest link is valid.
		if _, err := tx.ExecContext(txCtx, `
			UPDATE password_reset_tokens
			SET used_at = ?
			WHERE user_id = ? AND used_at IS NULL
		`, nowStr, tok.UserID); err != nil {
			return mapSQLiteErr(err)
		}

		if _, err := tx.ExecContext(txCtx, `
			INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, used_at, created_at)
			VALUES (?, ?, ?, ?, NULL, ?)
		`, tok.ID, tok.UserID, tok.TokenHash, formatSQLiteTime(tok.ExpiresAt), nowStr); err != nil {
			return mapSQLiteErr(err)
		}
		return nil
	})
}

func (u *userStore) ConsumePasswordResetTokenAndUpdatePasswordAtomic(ctx context.Context, tokenHash, newPasswordHash string, now time.Time) (*domain.User, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var user *domain.User
	err := u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var (
			tokID        string
			userID       string
			expiresAtStr string
			usedAtNS     sql.NullString
		)
		if err := tx.QueryRowContext(txCtx, `
			SELECT id, user_id, expires_at, used_at
			FROM password_reset_tokens
			WHERE token_hash = ?
		`, tokenHash).Scan(&tokID, &userID, &expiresAtStr, &usedAtNS); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrPasswordResetInvalid
			}
			return mapSQLiteErr(err)
		}
		if usedAtNS.Valid {
			return store.ErrPasswordResetInvalid
		}
		expiresAt, err := parseSQLiteTime(expiresAtStr)
		if err != nil {
			return fmt.Errorf("sqlite: parse password reset expires_at: %w", err)
		}
		if !expiresAt.After(now.UTC()) {
			return store.ErrPasswordResetExpired
		}

		var status string
		if err := tx.QueryRowContext(txCtx, `SELECT status FROM users WHERE id = ?`, userID).Scan(&status); err != nil {
			return mapSQLiteErr(err)
		}
		if status != domain.UserStatusActive {
			return store.ErrUserDisabled
		}

		nowStr := formatSQLiteTime(now)
		res, err := tx.ExecContext(txCtx, `
			UPDATE password_reset_tokens
			SET used_at = ?
			WHERE id = ? AND used_at IS NULL
		`, nowStr, tokID)
		if err != nil {
			return mapSQLiteErr(err)
		}
		if affected, err := res.RowsAffected(); err != nil {
			return err
		} else if affected == 0 {
			return store.ErrPasswordResetInvalid
		}

		// Mark any other unused reset tokens for this user consumed as well.
		if _, err := tx.ExecContext(txCtx, `
			UPDATE password_reset_tokens
			SET used_at = ?
			WHERE user_id = ? AND used_at IS NULL
		`, nowStr, userID); err != nil {
			return mapSQLiteErr(err)
		}

		if _, err := tx.ExecContext(txCtx, `
			UPDATE users
			SET password_hash = ?, password_change_recommended = 0, updated_at = ?
			WHERE id = ? AND status = 'active'
		`, newPasswordHash, nowStr, userID); err != nil {
			return mapSQLiteErr(err)
		}

		if _, err := tx.ExecContext(txCtx, `
			UPDATE user_sessions
			SET state = ?, revoked_at = ?
			WHERE user_id = ? AND revoked_at IS NULL
		`, domain.SessionStateRevoked, nowStr, userID); err != nil {
			return mapSQLiteErr(err)
		}

		scanned, err := scanUser(tx.QueryRowContext(txCtx, `SELECT `+userSelectCols+` FROM users WHERE id = ?`, userID))
		if err != nil {
			return err
		}
		user = scanned
		return nil
	})
	if err != nil {
		return nil, err
	}
	return user, nil
}

func (u *userStore) PruneExpiredPasswordResetTokens(ctx context.Context, before time.Time, limit int) (int64, error) {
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
		DELETE FROM password_reset_tokens
		WHERE id IN (
			SELECT id
			FROM password_reset_tokens
			WHERE expires_at <= ?
			   OR (used_at IS NOT NULL AND used_at <= ?)
			ORDER BY expires_at ASC, id ASC
			LIMIT ?
		)
	`, beforeStr, beforeStr, limit)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return res.RowsAffected()
}

func (u *userStore) ForceResetPasswordAtomic(ctx context.Context, userID, newPasswordHash string, recommendChange, clearMFA bool, now time.Time) (*domain.User, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var user *domain.User
	err := u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var status string
		if err := tx.QueryRowContext(txCtx, `SELECT status FROM users WHERE id = ?`, userID).Scan(&status); err != nil {
			return mapSQLiteErr(err)
		}
		if status != domain.UserStatusActive {
			return store.ErrUserDisabled
		}

		recInt := 0
		if recommendChange {
			recInt = 1
		}
		nowStr := formatSQLiteTime(now)

		if _, err := tx.ExecContext(txCtx, `
			UPDATE users
			SET password_hash = ?, password_change_recommended = ?, updated_at = ?
			WHERE id = ?
		`, newPasswordHash, recInt, nowStr, userID); err != nil {
			return mapSQLiteErr(err)
		}

		if _, err := tx.ExecContext(txCtx, `
			UPDATE password_reset_tokens
			SET used_at = ?
			WHERE user_id = ? AND used_at IS NULL
		`, nowStr, userID); err != nil {
			return mapSQLiteErr(err)
		}

		if _, err := tx.ExecContext(txCtx, `
			UPDATE user_sessions
			SET state = ?, revoked_at = ?
			WHERE user_id = ? AND revoked_at IS NULL
		`, domain.SessionStateRevoked, nowStr, userID); err != nil {
			return mapSQLiteErr(err)
		}

		if clearMFA {
			if _, err := tx.ExecContext(txCtx, `DELETE FROM user_mfa WHERE user_id = ?`, userID); err != nil {
				return mapSQLiteErr(err)
			}
			if _, err := tx.ExecContext(txCtx, `DELETE FROM webauthn_credentials WHERE user_id = ?`, userID); err != nil {
				return mapSQLiteErr(err)
			}
		}

		scanned, err := scanUser(tx.QueryRowContext(txCtx, `SELECT `+userSelectCols+` FROM users WHERE id = ?`, userID))
		if err != nil {
			return err
		}
		user = scanned
		return nil
	})
	if err != nil {
		return nil, err
	}
	return user, nil
}

func (u *userStore) ClearUserMFAAtomic(ctx context.Context, userID string, now time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	return u.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		var exists string
		if err := tx.QueryRowContext(txCtx, `SELECT id FROM users WHERE id = ?`, userID).Scan(&exists); err != nil {
			return mapSQLiteErr(err)
		}
		if _, err := tx.ExecContext(txCtx, `DELETE FROM user_mfa WHERE user_id = ?`, userID); err != nil {
			return mapSQLiteErr(err)
		}
		if _, err := tx.ExecContext(txCtx, `DELETE FROM webauthn_credentials WHERE user_id = ?`, userID); err != nil {
			return mapSQLiteErr(err)
		}
		nowStr := formatSQLiteTime(now)
		if _, err := tx.ExecContext(txCtx, `
			UPDATE user_sessions
			SET state = ?, revoked_at = ?
			WHERE user_id = ? AND revoked_at IS NULL
		`, domain.SessionStateRevoked, nowStr, userID); err != nil {
			return mapSQLiteErr(err)
		}
		return nil
	})
}
