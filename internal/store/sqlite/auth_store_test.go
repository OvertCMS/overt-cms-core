package sqlite_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestSQLiteAuthStateMachinesAndMigration0012(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	now := time.Date(2026, 11, 25, 16, 0, 0, 123456789, time.UTC)
	org := &domain.Organization{
		ID:        domain.NewID(),
		Slug:      "org-auth-sm",
		Name:      "Auth SM Org",
		MFAPolicy: domain.MFAPolicyOptional,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := st.Organizations().Create(ctx, org); err != nil {
		t.Fatalf("create org: %v", err)
	}

	// 1. Bootstrap state starts uninitialized, transitions atomically on CreateInitialOwner.
	bs, err := st.Organizations().GetBootstrapState(ctx, org.ID)
	if err != nil || bs != domain.OrgBootstrapUninitialized {
		t.Fatalf("expected uninitialized bootstrap state, got %q err=%v", bs, err)
	}
	owner := &domain.User{
		ID:             domain.NewID(),
		OrganizationID: org.ID,
		Email:          "owner@example.com",
		PasswordHash:   "hash-1",
		DisplayName:    "Owner",
		Role:           "owner",
		Status:         domain.UserStatusActive,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := st.Users().CreateInitialOwner(ctx, org.ID, owner); err != nil {
		t.Fatalf("CreateInitialOwner: %v", err)
	}
	bs, err = st.Organizations().GetBootstrapState(ctx, org.ID)
	if err != nil || bs != domain.OrgBootstrapInitialized {
		t.Fatalf("expected initialized bootstrap state, got %q err=%v", bs, err)
	}

	// 2. DB trigger rejects invalid user status and invalid role.
	if err := st.Users().Create(ctx, &domain.User{
		ID: domain.NewID(), OrganizationID: org.ID, Email: "badstatus@example.com",
		Role: "editor", Status: "suspended", CreatedAt: now, UpdatedAt: now,
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict for invalid user status, got %v", err)
	}
	if err := st.Users().Create(ctx, &domain.User{
		ID: domain.NewID(), OrganizationID: org.ID, Email: "badrole@example.com",
		Role: "superadmin", Status: domain.UserStatusActive, CreatedAt: now, UpdatedAt: now,
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict for invalid user role, got %v", err)
	}

	// 3. Session state machine: typed RotateSession errors, UpdateSessionMFAVerified guard, DeleteExpiredSessions.
	s1 := &domain.UserSession{
		ID: domain.NewID(), UserID: owner.ID, FamilyID: domain.NewID(),
		RefreshTokenHash: "ref-h1", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := st.Users().CreateSession(ctx, s1); err != nil {
		t.Fatalf("CreateSession s1: %v", err)
	}
	s2 := &domain.UserSession{
		ID: domain.NewID(), UserID: owner.ID, FamilyID: s1.FamilyID,
		RefreshTokenHash: "ref-h2", ExpiresAt: now.Add(2 * time.Hour), CreatedAt: now.Add(time.Minute),
	}
	if err := st.Users().RotateSession(ctx, s1.ID, now.Add(time.Minute), s2); err != nil {
		t.Fatalf("RotateSession s1->s2: %v", err)
	}
	// Updating MFA on rotated s1 MUST fail with ErrNotFound.
	if err := st.Users().UpdateSessionMFAVerified(ctx, s1.ID, now.Add(2*time.Minute)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound updating MFA on rotated session, got %v", err)
	}
	// Rotating already-rotated s1 returns ErrSessionReused.
	s3 := &domain.UserSession{
		ID: domain.NewID(), UserID: owner.ID, FamilyID: s1.FamilyID,
		RefreshTokenHash: "ref-h3", ExpiresAt: now.Add(3 * time.Hour), CreatedAt: now.Add(2 * time.Minute),
	}
	if err := st.Users().RotateSession(ctx, s1.ID, now.Add(2*time.Minute), s3); !errors.Is(err, store.ErrSessionReused) {
		t.Fatalf("expected ErrSessionReused rotating rotated session, got %v", err)
	}
	// Revoking family makes s2 return ErrSessionRevoked.
	if err := st.Users().RevokeSessionFamily(ctx, s1.FamilyID, now.Add(3*time.Minute)); err != nil {
		t.Fatalf("RevokeSessionFamily: %v", err)
	}
	if err := st.Users().RotateSession(ctx, s2.ID, now.Add(4*time.Minute), s3); !errors.Is(err, store.ErrSessionRevoked) {
		t.Fatalf("expected ErrSessionRevoked rotating revoked session, got %v", err)
	}
	// DeleteExpiredSessions prunes expired rows.
	pruned, err := st.Users().DeleteExpiredSessions(ctx, now.Add(5*time.Hour))
	if err != nil || pruned != 2 {
		t.Fatalf("expected 2 expired sessions pruned, got %d err=%v", pruned, err)
	}

	// 4. TOTP atomic enrollment & AdvanceTOTPStep requires totp_enabled = 1.
	if err := st.Users().BeginTOTPEnrollmentAtomic(ctx, owner.ID, "pending-enc-1", now.Add(15*time.Minute), now); err != nil {
		t.Fatalf("BeginTOTPEnrollmentAtomic: %v", err)
	}
	if err := st.Users().AdvanceTOTPStep(ctx, owner.ID, 50, now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict advancing step while TOTP disabled, got %v", err)
	}
	// Expired confirmation fails.
	if err := st.Users().ConfirmTOTPEnrollmentAtomic(ctx, owner.ID, "pending-enc-1", 100, []string{"rc1", "rc2"}, now.Add(20*time.Minute)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict confirming expired TOTP enrollment, got %v", err)
	}
	// Valid confirmation succeeds and enables TOTP.
	if err := st.Users().ConfirmTOTPEnrollmentAtomic(ctx, owner.ID, "pending-enc-1", 100, []string{"rc1", "rc2"}, now.Add(time.Minute)); err != nil {
		t.Fatalf("ConfirmTOTPEnrollmentAtomic: %v", err)
	}
	// Microsecond truncation parity on ConsumeRecoveryCodeAtomic.
	mfaGot, err := st.Users().GetMFA(ctx, owner.ID)
	if err != nil || mfaGot.TOTPState != domain.TOTPStateEnabled {
		t.Fatalf("expected TOTPStateEnabled, got %+v err=%v", mfaGot, err)
	}
	if err := st.Users().ConsumeRecoveryCodeAtomic(ctx, owner.ID, mfaGot.UpdatedAt.Truncate(time.Microsecond), []string{"rc2"}, mfaGot.UpdatedAt); err != nil {
		t.Fatalf("expected microsecond-truncated ConsumeRecoveryCodeAtomic to succeed, got %v", err)
	}

	// 5. UpdatePasswordAtomic revokes other sessions and rejects disabled user.
	editor := &domain.User{
		ID: domain.NewID(), OrganizationID: org.ID, Email: "editor@example.com",
		PasswordHash: "old-hash", DisplayName: "Editor", Role: "editor",
		Status: domain.UserStatusActive, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.Users().Create(ctx, editor); err != nil {
		t.Fatalf("create editor: %v", err)
	}
	keepSess := &domain.UserSession{
		ID: domain.NewID(), UserID: editor.ID, FamilyID: domain.NewID(),
		RefreshTokenHash: "ed-keep", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	otherSess := &domain.UserSession{
		ID: domain.NewID(), UserID: editor.ID, FamilyID: domain.NewID(),
		RefreshTokenHash: "ed-other", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	_ = st.Users().CreateSession(ctx, keepSess)
	_ = st.Users().CreateSession(ctx, otherSess)
	if err := st.Users().UpdatePasswordAtomic(ctx, editor.ID, "old-hash", "new-hash", keepSess.ID, now.Add(time.Minute)); err != nil {
		t.Fatalf("UpdatePasswordAtomic: %v", err)
	}
	gotKeep, _ := st.Users().GetSessionByID(ctx, keepSess.ID)
	gotOther, _ := st.Users().GetSessionByID(ctx, otherSess.ID)
	if gotKeep.State != domain.SessionStateActive || gotOther.State != domain.SessionStateRevoked {
		t.Fatalf("expected keep active and other revoked, got keep=%s other=%s", gotKeep.State, gotOther.State)
	}

	// Disabling editor via UpdateRoleAndStatusAtomic revokes keepSess atomically and blocks new CreateSession.
	if err := st.Users().UpdateRoleAndStatusAtomic(ctx, editor.ID, "editor", []string{}, domain.UserStatusDisabled, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("UpdateRoleAndStatusAtomic disable: %v", err)
	}
	gotKeep2, _ := st.Users().GetSessionByID(ctx, keepSess.ID)
	if gotKeep2.State != domain.SessionStateRevoked {
		t.Fatalf("expected keepSess revoked on disable, got %s", gotKeep2.State)
	}
	if err := st.Users().CreateSession(ctx, &domain.UserSession{
		ID: domain.NewID(), UserID: editor.ID, FamilyID: domain.NewID(),
		RefreshTokenHash: "ed-blocked", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}); !errors.Is(err, store.ErrUserDisabled) {
		t.Fatalf("expected ErrUserDisabled creating session for disabled user, got %v", err)
	}
}
