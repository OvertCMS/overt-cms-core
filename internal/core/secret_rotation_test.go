package core_test

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

// TestZeroDowntimeSecretKeyRotationAPIKeysTOTPAndWebhooks verifies Finding #5:
//  1. With SecretKey=v2 and PreviousSecretKey=v1, existing API keys authenticate immediately
//     and lazily migrate their stored HMAC-SHA256 hash to v2.
//  2. Existing TOTP users authenticate immediately and lazily re-encrypt their TOTP secret to v2.
//  3. RotateEncryptedSecrets eagerly re-encrypts remaining TOTP + webhook secrets from v1 to v2.
//  4. After removing PreviousSecretKey (SecretKey=v2 only), API keys, TOTP users, and webhooks
//     all continue working with zero lockouts.
func TestZeroDowntimeSecretKeyRotationAPIKeysTOTPAndWebhooks(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "rotate.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	const (
		keyV1 = "v1-secret-key-at-least-32-bytes-long-00001"
		keyV2 = "v2-secret-key-at-least-32-bytes-long-00002"
	)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	makeEngine := func(cur, prev string) *core.Engine {
		cfg := config.Default()
		cfg.DBDSN = dbPath
		cfg.SecretKey = cur
		cfg.PreviousSecretKey = prev
		cfg.SetupToken = "setup-token-at-least-32-bytes-long-00000001"
		cfg.WebhookAllowPrivateIPs = true
		eng := core.NewEngine(st, cfg, logger)
		eng.SetClock(func() time.Time { return now })
		t.Cleanup(func() { _ = eng.Close() })
		return eng
	}

	// Phase 1: Provision under v1.
	engV1 := makeEngine(keyV1, "")
	if _, _, err := engV1.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	// Create API key under v1.
	createdKey, err := engV1.CreateAPIKey(ctx, "default", actor, core.CreateAPIKeyInput{
		Name:   "agent-key",
		Preset: auth.PresetAgentDrafter,
	})
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	// Create two users with TOTP enrolled under v1:
	// owner migrates lazily via PerformStepUpMFA; userB migrates eagerly via RotateEncryptedSecrets.
	ownerSetup, err := engV1.SetupInitialOwner(ctx, core.SetupOwnerInput{
		Email:       "owner@example.com",
		Password:    "StrongPass!12345",
		DisplayName: "Owner",
		SetupToken:  "setup-token-at-least-32-bytes-long-00000001",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	auOwner, err := engV1.AuthenticateAccessToken(ctx, ownerSetup.AccessToken)
	if err != nil {
		t.Fatalf("AuthenticateAccessToken owner: %v", err)
	}
	totpA, err := engV1.BeginTOTPEnrollment(ctx, auOwner)
	if err != nil {
		t.Fatalf("BeginTOTPEnrollment owner: %v", err)
	}
	codeA, err := auth.GenerateTOTPCode(totpA.SecretBase32, now.Unix()/30)
	if err != nil {
		t.Fatalf("GenerateTOTPCode A: %v", err)
	}
	if _, err := engV1.ConfirmTOTPEnrollment(ctx, auOwner, codeA); err != nil {
		t.Fatalf("ConfirmTOTPEnrollment owner: %v", err)
	}

	// Create second user directly with v1-encrypted TOTP secret.
	encB, err := auth.EncryptSecret("JBSWY3DPEHPK3PXP", []byte(keyV1))
	if err != nil {
		t.Fatalf("encrypt userB totp: %v", err)
	}
	userB := &domain.User{
		ID: domain.NewID(), OrganizationID: ownerSetup.User.OrganizationID,
		Email: "userb@example.com", PasswordHash: "unused", DisplayName: "User B",
		Role: auth.RoleEditor, Status: domain.UserStatusActive,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := st.Users().Create(ctx, userB); err != nil {
		t.Fatalf("create userB: %v", err)
	}
	if err := st.Users().UpsertMFA(ctx, &domain.UserMFA{
		UserID:              userB.ID,
		TOTPSecretEncrypted: encB,
		TOTPState:           domain.TOTPStateEnabled,
		TOTPEnabled:         true,
		UpdatedAt:           now,
	}); err != nil {
		t.Fatalf("upsert userB mfa: %v", err)
	}

	// Create webhook under v1.
	whRes, err := engV1.CreateWebhook(ctx, "default", actor, core.CreateWebhookInput{
		Name:   "hooks-v1",
		URL:    "https://example.com/hook",
		Events: []string{domain.EventEntryPublished},
	})
	if err != nil {
		t.Fatalf("CreateWebhook: %v", err)
	}

	// Phase 2: Dual-key rotation window (SecretKey=v2, PreviousSecretKey=v1).
	now = now.Add(time.Minute)
	engDual := makeEngine(keyV2, keyV1)

	// 2a. API key authenticates immediately and lazily rotates its HMAC hash to v2.
	if _, err := engDual.AuthenticateAPIKey(ctx, createdKey.PlaintextKey, "127.0.0.1"); err != nil {
		t.Fatalf("AuthenticateAPIKey under dual-key rotation failed: %v", err)
	}

	// 2b. Owner verifies TOTP via PerformStepUpMFA -> lazily re-encrypts TOTP secret to v2.
	codeA2, err := auth.GenerateTOTPCode(totpA.SecretBase32, now.Unix()/30)
	if err != nil {
		t.Fatalf("GenerateTOTPCode A2: %v", err)
	}
	if _, err := engDual.PerformStepUpMFA(ctx, auOwner, core.StepUpMFAInput{Method: "totp", TOTPCode: codeA2}); err != nil {
		t.Fatalf("PerformStepUpMFA under dual-key rotation failed: %v", err)
	}

	// 2c. Run RotateEncryptedSecrets (backs `overtcms rotate-secrets`) -> eagerly rotates userB TOTP & webhook.
	summary, err := engDual.RotateEncryptedSecrets(ctx)
	if err != nil {
		t.Fatalf("RotateEncryptedSecrets: %v", err)
	}
	if summary.TOTPSecretsRotated != 1 {
		t.Fatalf("expected 1 remaining TOTP secret rotated (userB), got %+v", summary)
	}
	if summary.WebhookSecretsRotated != 1 {
		t.Fatalf("expected 1 webhook secret rotated, got %+v", summary)
	}
	if summary.AlreadyCurrent != 1 {
		t.Fatalf("expected 1 already-current secret (lazily migrated owner TOTP), got %+v", summary)
	}

	// Phase 3: Remove PreviousSecretKey (SecretKey=v2 ONLY).
	now = now.Add(time.Minute)
	engV2Only := makeEngine(keyV2, "")

	// API key MUST still work with v2 only!
	if _, err := engV2Only.AuthenticateAPIKey(ctx, createdKey.PlaintextKey, "127.0.0.1"); err != nil {
		t.Fatalf("AuthenticateAPIKey after removing previous key failed: %v", err)
	}

	// Both owner's and userB's TOTP secrets MUST decrypt under v2 only!
	mfaOwner, err := st.Users().GetMFA(ctx, ownerSetup.User.ID)
	if err != nil {
		t.Fatalf("get owner mfa: %v", err)
	}
	if plain, err := auth.DecryptSecret(mfaOwner.TOTPSecretEncrypted, []byte(keyV2)); err != nil || plain != totpA.SecretBase32 {
		t.Fatalf("owner TOTP secret not encrypted under v2: plain=%q err=%v", plain, err)
	}
	mfaB, err := st.Users().GetMFA(ctx, userB.ID)
	if err != nil {
		t.Fatalf("get userB mfa: %v", err)
	}
	if plain, err := auth.DecryptSecret(mfaB.TOTPSecretEncrypted, []byte(keyV2)); err != nil || plain != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("userB TOTP secret not encrypted under v2: plain=%q err=%v", plain, err)
	}

	// Webhook secret MUST decrypt under v2 only!
	whGot, err := st.Webhooks().GetByIDAnySite(ctx, whRes.Webhook.ID)
	if err != nil {
		t.Fatalf("get webhook: %v", err)
	}
	if plain, err := auth.DecryptSecret(whGot.SecretEncrypted, []byte(keyV2)); err != nil || plain != whRes.SigningSecret {
		t.Fatalf("webhook secret not encrypted under v2: err=%v", err)
	}
}
