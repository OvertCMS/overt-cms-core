package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/jackc/pgx/v5"
)

func (u *userStore) CreatePasswordResetToken(ctx context.Context, tok *domain.PasswordResetToken) error {
	if tok == nil {
		return errors.New("postgres: password reset token must not be nil")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin create password reset token tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	nowUTC := tok.CreatedAt.UTC()
	if _, err := tx.Exec(qctx, `
		UPDATE password_reset_tokens
		SET used_at = $1
		WHERE user_id = $2 AND used_at IS NULL
	`, nowUTC, tok.UserID); err != nil {
		return mapPGErr(err)
	}

	if _, err := tx.Exec(qctx, `
		INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, used_at, created_at)
		VALUES ($1, $2, $3, $4, NULL, $5)
	`, tok.ID, tok.UserID, tok.TokenHash, tok.ExpiresAt.UTC(), nowUTC); err != nil {
		return mapPGErr(err)
	}
	return tx.Commit(qctx)
}

func (u *userStore) ConsumePasswordResetTokenAndUpdatePasswordAtomic(ctx context.Context, tokenHash, newPasswordHash string, now time.Time) (*domain.User, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: begin consume password reset tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var (
		tokID     string
		userID    string
		expiresAt time.Time
		usedAt    *time.Time
	)
	if err := tx.QueryRow(qctx, `
		SELECT id, user_id, expires_at, used_at
		FROM password_reset_tokens
		WHERE token_hash = $1
		FOR UPDATE
	`, tokenHash).Scan(&tokID, &userID, &expiresAt, &usedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrPasswordResetInvalid
		}
		return nil, mapPGErr(err)
	}
	if usedAt != nil {
		return nil, store.ErrPasswordResetInvalid
	}
	nowUTC := now.UTC()
	if !expiresAt.UTC().After(nowUTC) {
		return nil, store.ErrPasswordResetExpired
	}

	var status string
	if err := tx.QueryRow(qctx, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&status); err != nil {
		return nil, mapPGErr(err)
	}
	if status != domain.UserStatusActive {
		return nil, store.ErrUserDisabled
	}

	tag, err := tx.Exec(qctx, `
		UPDATE password_reset_tokens
		SET used_at = $1
		WHERE id = $2 AND used_at IS NULL
	`, nowUTC, tokID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return nil, store.ErrPasswordResetInvalid
	}

	if _, err := tx.Exec(qctx, `
		UPDATE password_reset_tokens
		SET used_at = $1
		WHERE user_id = $2 AND used_at IS NULL
	`, nowUTC, userID); err != nil {
		return nil, mapPGErr(err)
	}

	if _, err := tx.Exec(qctx, `
		UPDATE users
		SET password_hash = $1, password_change_recommended = FALSE, updated_at = $2
		WHERE id = $3 AND status = 'active'
	`, newPasswordHash, nowUTC, userID); err != nil {
		return nil, mapPGErr(err)
	}

	if _, err := tx.Exec(qctx, `
		UPDATE user_sessions
		SET state = $1, revoked_at = $2
		WHERE user_id = $3 AND revoked_at IS NULL
	`, domain.SessionStateRevoked, nowUTC, userID); err != nil {
		return nil, mapPGErr(err)
	}

	user, err := pgScanUser(tx.QueryRow(qctx, `SELECT `+pgUserSelectCols+` FROM users WHERE id = $1`, userID))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(qctx); err != nil {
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

	beforeUTC := before.UTC()
	tag, err := u.pool.Exec(qctx, `
		DELETE FROM password_reset_tokens
		WHERE id IN (
			SELECT id
			FROM password_reset_tokens
			WHERE expires_at <= $1
			   OR (used_at IS NOT NULL AND used_at <= $1)
			ORDER BY expires_at ASC, id ASC
			LIMIT $2
		)
	`, beforeUTC, limit)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return tag.RowsAffected(), nil
}

func (u *userStore) ForceResetPasswordAtomic(ctx context.Context, userID, newPasswordHash string, recommendChange, clearMFA bool, now time.Time) (*domain.User, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: begin force reset password tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var status string
	if err := tx.QueryRow(qctx, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&status); err != nil {
		return nil, mapPGErr(err)
	}
	if status != domain.UserStatusActive {
		return nil, store.ErrUserDisabled
	}

	nowUTC := now.UTC()
	if _, err := tx.Exec(qctx, `
		UPDATE users
		SET password_hash = $1, password_change_recommended = $2, updated_at = $3
		WHERE id = $4
	`, newPasswordHash, recommendChange, nowUTC, userID); err != nil {
		return nil, mapPGErr(err)
	}

	if _, err := tx.Exec(qctx, `
		UPDATE password_reset_tokens
		SET used_at = $1
		WHERE user_id = $2 AND used_at IS NULL
	`, nowUTC, userID); err != nil {
		return nil, mapPGErr(err)
	}

	if _, err := tx.Exec(qctx, `
		UPDATE user_sessions
		SET state = $1, revoked_at = $2
		WHERE user_id = $3 AND revoked_at IS NULL
	`, domain.SessionStateRevoked, nowUTC, userID); err != nil {
		return nil, mapPGErr(err)
	}

	if clearMFA {
		if _, err := tx.Exec(qctx, `DELETE FROM user_mfa WHERE user_id = $1`, userID); err != nil {
			return nil, mapPGErr(err)
		}
		if _, err := tx.Exec(qctx, `DELETE FROM webauthn_credentials WHERE user_id = $1`, userID); err != nil {
			return nil, mapPGErr(err)
		}
	}

	user, err := pgScanUser(tx.QueryRow(qctx, `SELECT `+pgUserSelectCols+` FROM users WHERE id = $1`, userID))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(qctx); err != nil {
		return nil, err
	}
	return user, nil
}

func (u *userStore) ClearUserMFAAtomic(ctx context.Context, userID string, now time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tx, err := u.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin clear user mfa tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	var exists string
	if err := tx.QueryRow(qctx, `SELECT id FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&exists); err != nil {
		return mapPGErr(err)
	}
	if _, err := tx.Exec(qctx, `DELETE FROM user_mfa WHERE user_id = $1`, userID); err != nil {
		return mapPGErr(err)
	}
	if _, err := tx.Exec(qctx, `DELETE FROM webauthn_credentials WHERE user_id = $1`, userID); err != nil {
		return mapPGErr(err)
	}
	nowUTC := now.UTC()
	if _, err := tx.Exec(qctx, `
		UPDATE user_sessions
		SET state = $1, revoked_at = $2
		WHERE user_id = $3 AND revoked_at IS NULL
	`, domain.SessionStateRevoked, nowUTC, userID); err != nil {
		return mapPGErr(err)
	}
	return tx.Commit(qctx)
}
