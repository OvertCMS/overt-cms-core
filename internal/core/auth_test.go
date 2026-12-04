package core_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func assertAuthAPIError(t *testing.T, err error, wantStatus int, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected APIError (%d %s), got nil", wantStatus, wantCode)
	}
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *domain.APIError, got %T: %v", err, err)
	}
	if apiErr.Status != wantStatus || apiErr.Code != wantCode {
		t.Fatalf("expected APIError (%d %s), got (%d %s: %s)", wantStatus, wantCode, apiErr.Status, apiErr.Code, apiErr.Message)
	}
}

func TestOwnerSetup2FATOTPReplayStepUpAndRefreshFamilyRevocation(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	now := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return now })

	// 1. Setup initial owner succeeds once; second attempt returns 409 setup_already_completed
	setupRes, err := engine.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  engine.Config().SetupToken,
		Email:       "owner@example.com",
		Password:    "StrongPassword#123",
		DisplayName: "Site Owner",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	if setupRes.User.Role != auth.RoleOwner || setupRes.AccessToken == "" || setupRes.RefreshToken == "" {
		t.Fatalf("unexpected setup result: %+v", setupRes)
	}
	_, err = engine.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken: engine.Config().SetupToken,
		Email:      "attacker@example.com",
		Password:   "StrongPassword#123",
	})
	assertAuthAPIError(t, err, http.StatusConflict, "setup_already_completed")

	au, err := engine.AuthenticateAccessToken(ctx, setupRes.AccessToken)
	if err != nil {
		t.Fatalf("AuthenticateAccessToken: %v", err)
	}

	// 2. Enroll & confirm TOTP 2FA -> returns 10 recovery codes once
	enroll, err := engine.BeginTOTPEnrollment(ctx, au)
	if err != nil {
		t.Fatalf("BeginTOTPEnrollment: %v", err)
	}
	step0 := now.Unix() / 30
	code0, err := auth.GenerateTOTPCode(enroll.SecretBase32, step0)
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	confirmRes, err := engine.ConfirmTOTPEnrollment(ctx, au, code0)
	if err != nil {
		t.Fatalf("ConfirmTOTPEnrollment: %v", err)
	}
	if !confirmRes.Enabled || len(confirmRes.RecoveryCodes) != 10 {
		t.Fatalf("expected enabled + 10 recovery codes, got %+v", confirmRes)
	}

	// 3. Login without TOTP code returns mfaRequired challenge (NO session issued!)
	loginChallenge, err := engine.Login(ctx, core.LoginInput{
		Email:    "owner@example.com",
		Password: "StrongPassword#123",
	})
	if err != nil {
		t.Fatalf("Login challenge: %v", err)
	}
	if !loginChallenge.MFARequired || loginChallenge.MFAChallengeToken == "" || loginChallenge.AccessToken != "" {
		t.Fatalf("expected mfaRequired challenge without tokens, got %+v", loginChallenge)
	}

	// 4. TOTP replay of code0 at same step MUST FAIL!
	_, err = engine.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: loginChallenge.MFAChallengeToken,
		Method:            "totp",
		TOTPCode:          code0,
	})
	assertAuthAPIError(t, err, http.StatusUnauthorized, "invalid_totp_code")

	// Advance clock by 30s -> next TOTP step succeeds
	now = now.Add(30 * time.Second)
	code1, _ := auth.GenerateTOTPCode(enroll.SecretBase32, now.Unix()/30)
	mfaRes, err := engine.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: loginChallenge.MFAChallengeToken,
		Method:            "totp",
		TOTPCode:          code1,
	})
	if err != nil {
		t.Fatalf("VerifyMFAChallenge: %v", err)
	}
	if mfaRes.AccessToken == "" || mfaRes.RefreshToken == "" {
		t.Fatal("expected session tokens after MFA verification")
	}

	// 5. Recovery code single-use consumption
	loginChallenge2, err := engine.Login(ctx, core.LoginInput{
		Email:    "owner@example.com",
		Password: "StrongPassword#123",
	})
	if err != nil {
		t.Fatalf("Login challenge 2: %v", err)
	}
	if _, err := engine.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: loginChallenge2.MFAChallengeToken,
		Method:            "recovery_code",
		RecoveryCode:      confirmRes.RecoveryCodes[0],
	}); err != nil {
		t.Fatalf("recovery code login failed: %v", err)
	}
	// Reusing the already-consumed MFA challenge token fails immediately with invalid_mfa_challenge!
	_, err = engine.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: loginChallenge2.MFAChallengeToken,
		Method:            "recovery_code",
		RecoveryCode:      confirmRes.RecoveryCodes[0],
	})
	assertAuthAPIError(t, err, http.StatusUnauthorized, "invalid_mfa_challenge")

	// Reusing the same recovery code on a fresh MFA challenge fails with invalid_recovery_code!
	loginChallenge3, err := engine.Login(ctx, core.LoginInput{
		Email:    "owner@example.com",
		Password: "StrongPassword#123",
	})
	if err != nil {
		t.Fatalf("Login challenge 3: %v", err)
	}
	_, err = engine.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: loginChallenge3.MFAChallengeToken,
		Method:            "recovery_code",
		RecoveryCode:      confirmRes.RecoveryCodes[0],
	})
	assertAuthAPIError(t, err, http.StatusUnauthorized, "invalid_recovery_code")

	// 6. Step-up MFA expires after StepUpMFATTL, then succeeds after PerformStepUpMFA
	auFresh, err := engine.AuthenticateAccessToken(ctx, mfaRes.AccessToken)
	if err != nil {
		t.Fatalf("auth fresh: %v", err)
	}
	if err := engine.VerifyStepUpMFA(ctx, auFresh); err != nil {
		t.Fatalf("expected fresh step-up MFA to pass, got %v", err)
	}

	// Rotate refresh token once, then advance clock past StepUpMFATTL (15m)
	rot1, err := engine.RefreshSession(ctx, mfaRes.RefreshToken, "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("RefreshSession 1: %v", err)
	}
	now = now.Add(16 * time.Minute)
	rot2, err := engine.RefreshSession(ctx, rot1.RefreshToken, "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("RefreshSession 2: %v", err)
	}
	auStale, err := engine.AuthenticateAccessToken(ctx, rot2.AccessToken)
	if err != nil {
		t.Fatalf("auth stale: %v", err)
	}
	assertAuthAPIError(t, engine.VerifyStepUpMFA(ctx, auStale), http.StatusForbidden, "step_up_mfa_required")
	// Stale session cannot overwrite/disable active TOTP enrollment without step-up MFA!
	_, err = engine.BeginTOTPEnrollment(ctx, auStale)
	assertAuthAPIError(t, err, http.StatusForbidden, "step_up_mfa_required")
	// Unknown/wildcard custom API key scope is strictly rejected!
	_, err = engine.CreateAPIKey(ctx, "default", auStale.Actor(), core.CreateAPIKeyInput{
		Name:   "Bad Scope Key",
		Preset: auth.PresetAgentDrafter,
		Scopes: []string{"*"},
	})
	assertAuthAPIError(t, err, http.StatusUnprocessableEntity, "validation_error")

	// Perform step-up MFA with new TOTP code -> passes again!
	codeStepUp, _ := auth.GenerateTOTPCode(enroll.SecretBase32, now.Unix()/30)
	stepUpRes, err := engine.PerformStepUpMFA(ctx, auStale, core.StepUpMFAInput{
		Method:   "totp",
		TOTPCode: codeStepUp,
	})
	if err != nil {
		t.Fatalf("PerformStepUpMFA: %v", err)
	}
	auStepped, err := engine.AuthenticateAccessToken(ctx, stepUpRes.AccessToken)
	if err != nil {
		t.Fatalf("auth stepped: %v", err)
	}
	if err := engine.VerifyStepUpMFA(ctx, auStepped); err != nil {
		t.Fatalf("expected step-up MFA to pass after re-verify, got %v", err)
	}

	// 7. Refresh token REUSE revokes ENTIRE session family!
	_, err = engine.RefreshSession(ctx, mfaRes.RefreshToken, "127.0.0.1", "attacker")
	assertAuthAPIError(t, err, http.StatusUnauthorized, "session_compromised")

	// The active latest session in that family MUST now also be revoked!
	_, err = engine.AuthenticateAccessToken(ctx, stepUpRes.AccessToken)
	assertAuthAPIError(t, err, http.StatusUnauthorized, "session_revoked")
	_, err = engine.RefreshSession(ctx, rot2.RefreshToken, "127.0.0.1", "victim")
	assertAuthAPIError(t, err, http.StatusUnauthorized, "session_revoked")
}

func TestWebAuthnOIDCInvitationsLastOwnerAndAuditNDJSON(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngineWithConfig(t, func(cfg *config.Config) {
		cfg.OIDCAutoProvision = true
	})
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	ownerRes, err := engine.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  engine.Config().SetupToken,
		Email:       "founder@example.com",
		Password:    "StrongPassword#123",
		DisplayName: "Founder",
	})
	if err != nil {
		t.Fatalf("setup owner: %v", err)
	}
	au, _ := engine.AuthenticateAccessToken(ctx, ownerRes.AccessToken)

	// Guard: cannot demote or disable the last active Owner!
	demoteRole := auth.RoleAdmin
	_, err = engine.UpdateUserRole(ctx, ownerRes.User.ID, au.Actor(), core.UpdateUserRoleInput{Role: &demoteRole})
	assertAuthAPIError(t, err, http.StatusConflict, "last_owner_protected")

	disableStatus := domain.UserStatusDisabled
	_, err = engine.UpdateUserRole(ctx, ownerRes.User.ID, au.Actor(), core.UpdateUserRoleInput{Status: &disableStatus})
	assertAuthAPIError(t, err, http.StatusConflict, "last_owner_protected")

	// Invite a writer, accept, and update profile with linkedAuthorEntryId
	invRes, err := engine.CreateInvitation(ctx, au.Actor(), core.CreateInvitationInput{
		Email:            "writer@example.com",
		Role:             auth.RoleWriter,
		AllowedPostTypes: []string{"posts"},
	})
	if err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}
	writerRes, err := engine.AcceptInvitation(ctx, core.AcceptInvitationInput{
		Token:       invRes.InviteToken,
		Password:    "WriterPassword#123",
		DisplayName: "Staff Writer",
	})
	if err != nil {
		t.Fatalf("AcceptInvitation: %v", err)
	}
	authorEntryID := domain.NewID()
	bio := "Investigative tech journalist"
	updatedWriter, err := engine.UpdateUserProfile(ctx, writerRes.User.ID, au.Actor(), core.UpdateUserProfileInput{
		Bio:                 &bio,
		LinkedAuthorEntryID: &authorEntryID,
	})
	if err != nil || updatedWriter.LinkedAuthorEntryID != authorEntryID {
		t.Fatalf("UpdateUserProfile failed: %+v err=%v", updatedWriter, err)
	}

	// WebAuthn registration + assertion + clone detection through Engine
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)

	regBeg, err := engine.BeginWebAuthnRegistration(ctx, au)
	if err != nil {
		t.Fatalf("BeginWebAuthnRegistration: %v", err)
	}
	rpHash := sha256.Sum256([]byte(regBeg.RPID))
	coseKey, err := auth.MarshalCOSEEC2P256PublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalCOSEEC2P256PublicKey: %v", err)
	}
	credIDBytes := []byte("passkey-001")
	regAD := make([]byte, 0, 37+16+2+len(credIDBytes)+len(coseKey))
	regAD = append(regAD, rpHash[:]...)
	regAD = append(regAD, 0x41) // UP | AT
	regAD = binary.BigEndian.AppendUint32(regAD, 1)
	regAD = append(regAD, make([]byte, 16)...)
	regAD = binary.BigEndian.AppendUint16(regAD, uint16(len(credIDBytes)))
	regAD = append(regAD, credIDBytes...)
	regAD = append(regAD, coseKey...)
	regCD, _ := json.Marshal(auth.WebAuthnClientData{
		Type:      "webauthn.create",
		Challenge: regBeg.Challenge,
		Origin:    regBeg.Origin,
	})
	if _, err := engine.FinishWebAuthnRegistration(ctx, au, core.FinishWebAuthnRegistrationInput{
		Label:             "MacBook TouchID",
		CredentialID:      "passkey-001",
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(regCD),
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(regAD),
		PublicKeySPKI:     base64.StdEncoding.EncodeToString(spki),
	}); err != nil {
		t.Fatalf("FinishWebAuthnRegistration: %v", err)
	}

	// Login triggers MFA challenge including webauthn
	ch, err := engine.Login(ctx, core.LoginInput{Email: "founder@example.com", Password: "StrongPassword#123"})
	if err != nil || !ch.MFARequired {
		t.Fatalf("expected MFA challenge, got %+v err=%v", ch, err)
	}
	assertBeg, err := engine.BeginWebAuthnAssertion(ctx, ch.MFAChallengeToken, nil)
	if err != nil {
		t.Fatalf("BeginWebAuthnAssertion: %v", err)
	}
	assertCD, _ := json.Marshal(auth.WebAuthnClientData{
		Type:      "webauthn.get",
		Challenge: assertBeg.Challenge,
		Origin:    assertBeg.Origin,
	})
	assertAD := make([]byte, 37)
	copy(assertAD[:32], rpHash[:])
	assertAD[32] = 0x01
	binary.BigEndian.PutUint32(assertAD[33:37], 2)
	cdHash := sha256.Sum256(assertCD)
	digest := sha256.Sum256(append(append([]byte{}, assertAD...), cdHash[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, priv, digest[:])

	if _, err := engine.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: ch.MFAChallengeToken,
		Method:            "webauthn",
		WebAuthn: &core.WebAuthnAssertionPayload{
			CredentialID:      "passkey-001",
			ClientDataJSON:    base64.RawURLEncoding.EncodeToString(assertCD),
			AuthenticatorData: base64.RawURLEncoding.EncodeToString(assertAD),
			Signature:         base64.RawURLEncoding.EncodeToString(sig),
		},
	}); err != nil {
		t.Fatalf("VerifyMFAChallenge webauthn: %v", err)
	}

	// OIDC SSO flow with mock httptest IdP
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	var idpURL string
	var capturedNonce string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 idpURL,
			"authorization_endpoint": idpURL + "/auth",
			"token_endpoint":         idpURL + "/token",
			"jwks_uri":               idpURL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		eBytes := big.NewInt(int64(rsaKey.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(eBytes),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		hb, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
		cb, _ := json.Marshal(map[string]any{
			"iss": idpURL, "sub": "oidc-sub-999", "aud": "overtcms-app",
			"exp": time.Now().UTC().Add(5 * time.Minute).Unix(), "nonce": capturedNonce,
			"email": "sso-new@example.com", "email_verified": true, "name": "SSO User",
		})
		in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
		d := sha256.Sum256([]byte(in))
		s, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, d[:])
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": in + "." + base64.RawURLEncoding.EncodeToString(s)})
	})
	idpSrv := httptest.NewServer(mux)
	defer idpSrv.Close()
	idpURL = idpSrv.URL

	oidcClient, err := auth.NewOIDCClient(auth.OIDCConfig{
		Issuer:      idpURL,
		ClientID:    "overtcms-app",
		RedirectURL: "http://localhost:8080/admin-api/v1/auth/oidc/callback",
		HTTPClient:  idpSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewOIDCClient: %v", err)
	}
	engine.SetOIDCClient(oidcClient)

	startOIDC, err := engine.StartOIDCLogin(ctx)
	if err != nil {
		t.Fatalf("StartOIDCLogin: %v", err)
	}
	parsedURL, _ := url.Parse(startOIDC.AuthURL)
	capturedNonce = parsedURL.Query().Get("nonce")

	oidcRes, err := engine.CompleteOIDCCallback(ctx, startOIDC.State, "demo-code", "127.0.0.1", "browser")
	if err != nil {
		t.Fatalf("CompleteOIDCCallback: %v", err)
	}
	if oidcRes.User.Email != "sso-new@example.com" || oidcRes.User.OIDCSubject != "oidc-sub-999" {
		t.Fatalf("unexpected OIDC user: %+v", oidcRes.User)
	}

	// Audit log NDJSON export produces valid JSON lines
	var ndjsonBuf bytes.Buffer
	if err := engine.ExportAuditLogsNDJSON(ctx, &ndjsonBuf, core.ListAuditLogsInput{}); err != nil {
		t.Fatalf("ExportAuditLogsNDJSON: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(ndjsonBuf.String()), "\n")
	if len(lines) < 5 {
		t.Fatalf("expected >=5 audit log NDJSON lines, got %d", len(lines))
	}
	for i, line := range lines {
		var rec domain.AuditLog
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid NDJSON on line %d: %v (%s)", i, err, line)
		}
		if rec.ID == "" || rec.Action == "" {
			t.Fatalf("incomplete audit log on line %d: %+v", i, rec)
		}
	}
}

func TestChangePasswordAndPromptDismissal(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.SetupToken = "test-only-owner-setup-token-0123456789"
	cfg.SecretKey = "test-secret-key-change-password-0123456789abcdef"
	cfg.ManagedMode = true
	cfg.ManagedPlan = "free"
	cfg.ManagedDashboardURL = "https://app.overtcms.com/orgs/o1/projects/p1"
	engine := core.NewEngine(st, cfg, nil)

	// Setup initial owner in managed mode -> PasswordChangeRecommended should be true.
	setupRes, err := engine.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  engine.Config().SetupToken,
		Email:       "owner@example.com",
		Password:    "ocms_initial_generated_pw",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	if !setupRes.User.PasswordChangeRecommended {
		t.Fatalf("expected PasswordChangeRecommended=true for managed initial owner")
	}

	// Verify ManagedInfo and AuthStatus expose managed metadata.
	status, err := engine.GetAuthStatus(ctx)
	if err != nil {
		t.Fatalf("GetAuthStatus: %v", err)
	}
	if status.Managed == nil || !status.Managed.Enabled || status.Managed.Plan != "free" {
		t.Fatalf("unexpected AuthStatus.Managed: %+v", status.Managed)
	}

	// Create a second active session so we can confirm ChangePassword revokes other sessions
	// while keeping the caller's session active.
	otherLogin, err := engine.Login(ctx, core.LoginInput{
		Email:    "owner@example.com",
		Password: "ocms_initial_generated_pw",
	})
	if err != nil {
		t.Fatalf("second Login: %v", err)
	}

	au, err := engine.AuthenticateAccessToken(ctx, setupRes.AccessToken)
	if err != nil {
		t.Fatalf("AuthenticateAccessToken: %v", err)
	}

	// Wrong current password must fail with validation error.
	if _, err := engine.ChangePassword(ctx, au, core.ChangePasswordInput{
		CurrentPassword: "wrong-password",
		NewPassword:     "MyMemorablePass123!",
	}); err == nil {
		t.Fatalf("expected error on wrong current password")
	}

	// Same password must fail.
	if _, err := engine.ChangePassword(ctx, au, core.ChangePasswordInput{
		CurrentPassword: "ocms_initial_generated_pw",
		NewPassword:     "ocms_initial_generated_pw",
	}); err == nil {
		t.Fatalf("expected error when newPassword equals currentPassword")
	}

	// Valid change succeeds, clears PasswordChangeRecommended, keeps current session, revokes other session.
	updatedUser, err := engine.ChangePassword(ctx, au, core.ChangePasswordInput{
		CurrentPassword: "ocms_initial_generated_pw",
		NewPassword:     "MyMemorablePass123!",
	})
	if err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if updatedUser.PasswordChangeRecommended {
		t.Fatalf("expected PasswordChangeRecommended=false after ChangePassword")
	}
	if _, err := engine.AuthenticateAccessToken(ctx, setupRes.AccessToken); err != nil {
		t.Fatalf("expected caller session to remain valid: %v", err)
	}
	if _, err := engine.AuthenticateAccessToken(ctx, otherLogin.AccessToken); err == nil {
		t.Fatalf("expected other session to be revoked after password change")
	}

	// Old password fails login, new password succeeds.
	if _, err := engine.Login(ctx, core.LoginInput{Email: "owner@example.com", Password: "ocms_initial_generated_pw"}); err == nil {
		t.Fatalf("expected old password login to fail")
	}
	if _, err := engine.Login(ctx, core.LoginInput{Email: "owner@example.com", Password: "MyMemorablePass123!"}); err != nil {
		t.Fatalf("expected new password login to succeed: %v", err)
	}

	// Test DismissPasswordChangePrompt on a separate fresh DB.
	st2, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite2: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	if err := st2.Migrate(ctx); err != nil {
		t.Fatalf("migrate2: %v", err)
	}
	engine2 := core.NewEngine(st2, cfg, nil)
	res2, err := engine2.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:              engine2.Config().SetupToken,
		Email:                   "dismiss@example.com",
		Password:                "ocms_initial_pw_2",
		RecommendPasswordChange: true,
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner 2: %v", err)
	}
	au2, err := engine2.AuthenticateAccessToken(ctx, res2.AccessToken)
	if err != nil {
		t.Fatalf("auth2: %v", err)
	}
	dismissed, err := engine2.DismissPasswordChangePrompt(ctx, au2)
	if err != nil {
		t.Fatalf("DismissPasswordChangePrompt: %v", err)
	}
	if dismissed.PasswordChangeRecommended {
		t.Fatalf("expected PasswordChangeRecommended=false after dismissal")
	}
}

func makeRegAuthDataForCoreTest(t *testing.T, rpID string, signCount uint32, credID string, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	coseKey, err := auth.MarshalCOSEEC2P256PublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalCOSEEC2P256PublicKey: %v", err)
	}
	cb := []byte(credID)
	ad := make([]byte, 0, 37+16+2+len(cb)+len(coseKey))
	ad = append(ad, rpHash[:]...)
	ad = append(ad, 0x41) // UP | AT
	ad = binary.BigEndian.AppendUint32(ad, signCount)
	ad = append(ad, make([]byte, 16)...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(cb)))
	ad = append(ad, cb...)
	ad = append(ad, coseKey...)
	return ad
}

func TestAuthStateMachines_BootstrapSessionsMFAChallengesInvitationsRBACAndAPIKeys(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	now := time.Date(2026, 11, 25, 14, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return now })

	// CreateInvitation MUST fail with 409 setup_required before initial owner setup
	_, err := engine.CreateInvitation(ctx, domain.Actor{Kind: domain.ActorKindSystem, ID: "sys", Name: "Sys"}, core.CreateInvitationInput{
		Email: "early@example.com",
		Role:  auth.RoleEditor,
	})
	assertAuthAPIError(t, err, http.StatusConflict, "setup_required")

	// Setup initial owner
	ownerRes, err := engine.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  engine.Config().SetupToken,
		Email:       "owner@example.com",
		Password:    "OwnerStrong#123",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	ownerAU, err := engine.AuthenticateAccessToken(ctx, ownerRes.AccessToken)
	if err != nil {
		t.Fatalf("auth owner: %v", err)
	}

	// CreateInvitation supersedes prior pending invitation; RevokeInvitation blocks acceptance
	inv1, err := engine.CreateInvitation(ctx, ownerAU.Actor(), core.CreateInvitationInput{
		Email: "editor@example.com",
		Role:  auth.RoleEditor,
	})
	if err != nil {
		t.Fatalf("CreateInvitation 1: %v", err)
	}
	inv2, err := engine.CreateInvitation(ctx, ownerAU.Actor(), core.CreateInvitationInput{
		Email: "editor@example.com",
		Role:  auth.RoleEditor,
	})
	if err != nil {
		t.Fatalf("CreateInvitation 2 (supersede): %v", err)
	}
	// Superseded invite 1 cannot be accepted
	_, err = engine.AcceptInvitation(ctx, core.AcceptInvitationInput{
		Token:    inv1.InviteToken,
		Password: "EditorStrong#123",
	})
	assertAuthAPIError(t, err, http.StatusConflict, "invitation_revoked")

	// Revoke invite 2 and verify acceptance is rejected
	if err := engine.RevokeInvitation(ctx, ownerAU.Actor(), inv2.Invitation.ID); err != nil {
		t.Fatalf("RevokeInvitation: %v", err)
	}
	_, err = engine.AcceptInvitation(ctx, core.AcceptInvitationInput{
		Token:    inv2.InviteToken,
		Password: "EditorStrong#123",
	})
	assertAuthAPIError(t, err, http.StatusConflict, "invitation_revoked")

	// Invite an admin with restricted allowedPostTypes=["posts"] and a writer
	invAdmin, err := engine.CreateInvitation(ctx, ownerAU.Actor(), core.CreateInvitationInput{
		Email:            "admin@example.com",
		Role:             auth.RoleAdmin,
		AllowedPostTypes: []string{"posts"},
	})
	if err != nil {
		t.Fatalf("invite admin: %v", err)
	}
	adminRes, err := engine.AcceptInvitation(ctx, core.AcceptInvitationInput{
		Token:       invAdmin.InviteToken,
		Password:    "AdminStrong#123",
		DisplayName: "Restricted Admin",
	})
	if err != nil {
		t.Fatalf("accept admin: %v", err)
	}
	adminAU, _ := engine.AuthenticateAccessToken(ctx, adminRes.AccessToken)

	invWriter, err := engine.CreateInvitation(ctx, ownerAU.Actor(), core.CreateInvitationInput{
		Email: "writer@example.com",
		Role:  auth.RoleWriter,
	})
	if err != nil {
		t.Fatalf("invite writer: %v", err)
	}
	writerRes, err := engine.AcceptInvitation(ctx, core.AcceptInvitationInput{
		Token:       invWriter.InviteToken,
		Password:    "WriterStrong#123",
		DisplayName: "Writer",
	})
	if err != nil {
		t.Fatalf("accept writer: %v", err)
	}
	writerAU, _ := engine.AuthenticateAccessToken(ctx, writerRes.AccessToken)

	// Core RBAC enforcement in UpdateUserRole & UpdateUserProfile
	ownerRole := auth.RoleOwner
	_, err = engine.UpdateUserRole(ctx, writerRes.User.ID, adminAU.Actor(), core.UpdateUserRoleInput{Role: &ownerRole})
	assertAuthAPIError(t, err, http.StatusForbidden, "insufficient_permissions")

	// Restricted admin cannot grant post types outside their own allowlist
	badPT := []string{"pages"}
	_, err = engine.UpdateUserRole(ctx, writerRes.User.ID, adminAU.Actor(), core.UpdateUserRoleInput{AllowedPostTypes: &badPT})
	assertAuthAPIError(t, err, http.StatusForbidden, "post_type_not_allowed")

	// Writer cannot edit another user's profile
	newBio := "hijacked"
	_, err = engine.UpdateUserProfile(ctx, ownerRes.User.ID, writerAU.Actor(), core.UpdateUserProfileInput{Bio: &newBio})
	assertAuthAPIError(t, err, http.StatusForbidden, "insufficient_permissions")

	// Logging out a rotated session family and then presenting an old rotated token
	// returns 401 session_revoked (NOT false session_compromised!).
	rot, err := engine.RefreshSession(ctx, writerRes.RefreshToken, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("RefreshSession: %v", err)
	}
	if err := engine.Logout(ctx, rot.Session.ID, writerAU.Actor()); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	_, err = engine.RefreshSession(ctx, writerRes.RefreshToken, "127.0.0.1", "ua")
	assertAuthAPIError(t, err, http.StatusUnauthorized, "session_revoked")

	// Multiple concurrent WebAuthn challenges per user + last-MFA-factor protection
	privA, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spkiA, _ := x509.MarshalPKIXPublicKey(&privA.PublicKey)
	ch1, err := engine.BeginWebAuthnRegistration(ctx, ownerAU)
	if err != nil {
		t.Fatalf("BeginWebAuthnRegistration 1: %v", err)
	}
	ch2, err := engine.BeginWebAuthnRegistration(ctx, ownerAU)
	if err != nil {
		t.Fatalf("BeginWebAuthnRegistration 2: %v", err)
	}
	// First challenge MUST STILL succeed even after second challenge was issued!
	cd1, _ := json.Marshal(auth.WebAuthnClientData{Type: "webauthn.create", Challenge: ch1.Challenge, Origin: ch1.Origin})
	cred1, err := engine.FinishWebAuthnRegistration(ctx, ownerAU, core.FinishWebAuthnRegistrationInput{
		Label:             "Key 1",
		CredentialID:      "key-concurrent-1",
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(cd1),
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(makeRegAuthDataForCoreTest(t, ch1.RPID, 1, "key-concurrent-1", &privA.PublicKey)),
		PublicKeySPKI:     base64.StdEncoding.EncodeToString(spkiA),
	})
	if err != nil {
		t.Fatalf("FinishWebAuthnRegistration ch1: %v", err)
	}
	_ = ch2

	// Enforce MFA policy for admins/owners -> deleting last WebAuthn factor MUST fail with 403 mfa_enrollment_required!
	policy := domain.MFAPolicyRequiredForPublishers
	if _, err := engine.UpdateOrganization(ctx, ownerAU.Actor(), core.UpdateOrganizationInput{MFAPolicy: &policy}); err != nil {
		t.Fatalf("UpdateOrganization policy: %v", err)
	}
	ownerAUWithMFA, err := engine.AuthenticateAccessToken(ctx, ownerRes.AccessToken)
	if err != nil {
		t.Fatalf("re-auth owner: %v", err)
	}
	err = engine.DeleteWebAuthnCredential(ctx, ownerAUWithMFA, cred1.ID)
	assertAuthAPIError(t, err, http.StatusForbidden, "mfa_enrollment_required")

	// [C] UpdateOrganization rejects CR/LF in org name
	crlfName := "Acme\r\nBcc: attacker@evil.test"
	_, err = engine.UpdateOrganization(ctx, ownerAU.Actor(), core.UpdateOrganizationInput{Name: &crlfName})
	assertAuthAPIError(t, err, http.StatusUnprocessableEntity, "validation_error")

	// API Key scope validation: reject blank-only scopes & out-of-preset scopes; single revoke audit
	_, err = engine.CreateAPIKey(ctx, "default", ownerAU.Actor(), core.CreateAPIKeyInput{
		Name:   "Blank Scope Key",
		Preset: auth.PresetSchemaAdmin,
		Scopes: []string{"", "   "},
	})
	assertAuthAPIError(t, err, http.StatusUnprocessableEntity, "validation_error")

	_, err = engine.CreateAPIKey(ctx, "default", ownerAU.Actor(), core.CreateAPIKeyInput{
		Name:   "Escalated Scope Key",
		Preset: auth.PresetPublicRead,
		Scopes: []string{auth.ScopeEntriesWrite},
	})
	assertAuthAPIError(t, err, http.StatusUnprocessableEntity, "validation_error")

	keyRes, err := engine.CreateAPIKey(ctx, "default", ownerAU.Actor(), core.CreateAPIKeyInput{
		Name:   "Scoped Key",
		Preset: auth.PresetAgentDrafter,
		Scopes: []string{auth.ScopeEntriesRead, auth.ScopeEntriesWrite},
	})
	if err != nil {
		t.Fatalf("CreateAPIKey valid: %v", err)
	}
	if err := engine.RevokeAPIKey(ctx, "default", keyRes.APIKey.ID, ownerAU.Actor()); err != nil {
		t.Fatalf("RevokeAPIKey 1: %v", err)
	}
	if err := engine.RevokeAPIKey(ctx, "default", keyRes.APIKey.ID, ownerAU.Actor()); err != nil {
		t.Fatalf("RevokeAPIKey 2 (idempotent): %v", err)
	}
	revokedLogs, err := engine.ListAuditLogs(ctx, core.ListAuditLogsInput{
		Action:     "api_key.revoked",
		ResourceID: keyRes.APIKey.ID,
	})
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	if len(revokedLogs.Logs) != 1 {
		t.Fatalf("expected exactly 1 api_key.revoked audit event on double revoke, got %d", len(revokedLogs.Logs))
	}
}

func TestSeatLimitEnforcement(t *testing.T) {
	ctx := context.Background()

	// 1. Default (MaxUsers == 0): self-hosted is unlimited and GetSeatUsage returns nil.
	unlimitedEng := newTestEngine(t)
	if _, _, err := unlimitedEng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap unlimited: %v", err)
	}
	ownerUnl, err := unlimitedEng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  unlimitedEng.Config().SetupToken,
		Email:       "owner@selfhost.dev",
		Password:    "StrongPass#1234",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("setup unlimited owner: %v", err)
	}
	if usage, err := unlimitedEng.GetSeatUsage(ctx); err != nil || usage != nil {
		t.Fatalf("expected nil seat usage when MaxUsers=0, got usage=%+v err=%v", usage, err)
	}
	for _, em := range []string{"u1@selfhost.dev", "u2@selfhost.dev", "u3@selfhost.dev", "u4@selfhost.dev"} {
		if _, err := unlimitedEng.CreateInvitation(ctx, domain.Actor{Kind: domain.ActorKindUser, ID: ownerUnl.User.ID, Name: "Owner"}, core.CreateInvitationInput{
			Email: em,
			Role:  auth.RoleEditor,
		}); err != nil {
			t.Fatalf("unlimited invite %s failed: %v", em, err)
		}
	}

	// 2. Managed seat cap (MaxUsers == 2): strictly enforces invites, supersede, accept, disable, and re-enable.
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.SetupToken = "test-only-owner-setup-token-0123456789"
	cfg.ManagedMode = true
	cfg.MaxUsers = 2
	eng := core.NewEngine(st, cfg, nil)
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap capped: %v", err)
	}
	ownerRes, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  eng.Config().SetupToken,
		Email:       "owner@managed.dev",
		Password:    "StrongPass#1234",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("setup capped owner: %v", err)
	}
	ownerActor := domain.Actor{Kind: domain.ActorKindUser, ID: ownerRes.User.ID, Name: "Owner"}

	usage, err := eng.GetSeatUsage(ctx)
	if err != nil || usage == nil || usage.MaxUsers != 2 || usage.ActiveUsers != 1 || usage.PendingInvites != 0 || usage.Remaining != 1 {
		t.Fatalf("unexpected initial seat usage: %+v err=%v", usage, err)
	}

	// Invite 2nd seat -> succeeds (1 active + 1 pending = 2/2).
	inv1, err := eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{
		Email: "editor@managed.dev",
		Role:  auth.RoleEditor,
	})
	if err != nil {
		t.Fatalf("invite editor: %v", err)
	}
	usage, _ = eng.GetSeatUsage(ctx)
	if usage.ActiveUsers != 1 || usage.PendingInvites != 1 || usage.Remaining != 0 {
		t.Fatalf("expected 1 active + 1 pending (0 remaining), got %+v", usage)
	}

	// Invite 3rd distinct person -> MUST fail with 403 seat_limit_reached!
	_, err = eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{
		Email: "writer@managed.dev",
		Role:  auth.RoleWriter,
	})
	assertAuthAPIError(t, err, http.StatusForbidden, "seat_limit_reached")

	// Re-inviting (superseding) the SAME pending email MUST still succeed!
	inv1Resend, err := eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{
		Email: "editor@managed.dev",
		Role:  auth.RoleEditor,
	})
	if err != nil {
		t.Fatalf("superseding existing pending invite must succeed: %v", err)
	}
	_ = inv1

	// Accepting inv1Resend succeeds (2 active, 0 pending).
	edAuth, err := eng.AcceptInvitation(ctx, core.AcceptInvitationInput{
		Token:       inv1Resend.InviteToken,
		Password:    "EditorPass#1234",
		DisplayName: "Editor",
	})
	if err != nil {
		t.Fatalf("accept editor invite: %v", err)
	}
	usage, _ = eng.GetSeatUsage(ctx)
	if usage.ActiveUsers != 2 || usage.PendingInvites != 0 || usage.Remaining != 0 {
		t.Fatalf("expected 2/2 active, got %+v", usage)
	}

	// Disable editor -> frees 1 seat, allowing writer to be invited and accept.
	disabled := domain.UserStatusDisabled
	if _, err := eng.UpdateUserRole(ctx, edAuth.User.ID, ownerActor, core.UpdateUserRoleInput{Status: &disabled}); err != nil {
		t.Fatalf("disable editor: %v", err)
	}
	inv2, err := eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{
		Email: "writer@managed.dev",
		Role:  auth.RoleWriter,
	})
	if err != nil {
		t.Fatalf("invite writer after disabling editor: %v", err)
	}
	if _, err := eng.AcceptInvitation(ctx, core.AcceptInvitationInput{
		Token:       inv2.InviteToken,
		Password:    "WriterPass#1234",
		DisplayName: "Writer",
	}); err != nil {
		t.Fatalf("accept writer invite: %v", err)
	}

	// Re-enabling disabled editor while at 2/2 MUST fail with 403 seat_limit_reached!
	active := domain.UserStatusActive
	_, err = eng.UpdateUserRole(ctx, edAuth.User.ID, ownerActor, core.UpdateUserRoleInput{Status: &active})
	assertAuthAPIError(t, err, http.StatusForbidden, "seat_limit_reached")

	// Config env parsing checks: positive succeeds, negative rejected.
	parsedCfg, err := config.Load(nil, func(k string) string {
		if k == "OVERTCMS_MAX_USERS" {
			return "5"
		}
		return ""
	})
	if err != nil || parsedCfg.MaxUsers != 5 {
		t.Fatalf("expected MaxUsers=5 from env, got %+v err=%v", parsedCfg.MaxUsers, err)
	}
	if _, err := config.Load(nil, func(k string) string {
		if k == "OVERTCMS_MAX_USERS" {
			return "-1"
		}
		return ""
	}); err == nil {
		t.Fatalf("expected error for negative OVERTCMS_MAX_USERS")
	}
}

func TestOIDCAutoProvisionAndAllowedDomains(t *testing.T) {
	ctx := context.Background()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	var (
		idpURL            string
		capturedNonce     string
		nextSub           string
		nextEmail         string
		nextEmailVerified bool
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 idpURL,
			"authorization_endpoint": idpURL + "/authorize",
			"token_endpoint":         idpURL + "/token",
			"jwks_uri":               idpURL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		eBytes := big.NewInt(int64(rsaKey.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(eBytes),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		hb, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
		cb, _ := json.Marshal(map[string]any{
			"iss": idpURL, "sub": nextSub, "aud": "overtcms-app",
			"exp": time.Now().UTC().Add(5 * time.Minute).Unix(), "nonce": capturedNonce,
			"email": nextEmail, "email_verified": nextEmailVerified, "name": "OIDC User",
		})
		in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
		d := sha256.Sum256([]byte(in))
		s, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, d[:])
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": in + "." + base64.RawURLEncoding.EncodeToString(s)})
	})
	idpSrv := httptest.NewServer(mux)
	defer idpSrv.Close()
	idpURL = idpSrv.URL

	attachOIDC := func(t *testing.T, eng *core.Engine) {
		t.Helper()
		client, err := auth.NewOIDCClient(auth.OIDCConfig{
			Issuer:      idpURL,
			ClientID:    "overtcms-app",
			RedirectURL: "http://localhost:8080/admin-api/v1/auth/oidc/callback",
			HTTPClient:  idpSrv.Client(),
		})
		if err != nil {
			t.Fatalf("NewOIDCClient: %v", err)
		}
		eng.SetOIDCClient(client)
	}
	doOIDC := func(t *testing.T, eng *core.Engine, sub, email string, verified bool) (*core.AuthResult, error) {
		t.Helper()
		nextSub = sub
		nextEmail = email
		nextEmailVerified = verified
		st, err := eng.StartOIDCLogin(ctx)
		if err != nil {
			t.Fatalf("StartOIDCLogin: %v", err)
		}
		u, _ := url.Parse(st.AuthURL)
		capturedNonce = u.Query().Get("nonce")
		return eng.CompleteOIDCCallback(ctx, st.State, "demo-code", "127.0.0.1", "browser")
	}

	t.Run("default OIDCAutoProvision=false blocks unknown users but allows pre-existing accounts", func(t *testing.T) {
		eng := newTestEngine(t)
		t.Cleanup(func() { _ = eng.Close() })
		if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
			t.Fatalf("bootstrap: %v", err)
		}
		if _, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
			SetupToken:  eng.Config().SetupToken,
			Email:       "owner@corp.example.com",
			Password:    "StrongPassword#123",
			DisplayName: "Owner",
		}); err != nil {
			t.Fatalf("SetupInitialOwner: %v", err)
		}
		attachOIDC(t, eng)

		// Unknown OIDC user -> 403 oidc_provisioning_disabled
		_, err := doOIDC(t, eng, "sub-unknown-1", "stranger@corp.example.com", true)
		assertAuthAPIError(t, err, http.StatusForbidden, "oidc_provisioning_disabled")

		// Existing owner with matching verified email -> links OIDC subject & logs in cleanly!
		res, err := doOIDC(t, eng, "sub-owner-1", "owner@corp.example.com", true)
		if err != nil {
			t.Fatalf("expected existing user OIDC login to succeed, got %v", err)
		}
		if res.User.Email != "owner@corp.example.com" || res.User.OIDCSubject != "sub-owner-1" {
			t.Fatalf("unexpected linked owner user: %+v", res.User)
		}
	})

	t.Run("OIDCAllowedDomains enforces verified email domain allowlist with auto-provisioning", func(t *testing.T) {
		eng := newTestEngineWithConfig(t, func(cfg *config.Config) {
			cfg.OIDCAutoProvision = true
			cfg.OIDCAllowedDomains = []string{"corp.example.com"}
		})
		t.Cleanup(func() { _ = eng.Close() })
		if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
			t.Fatalf("bootstrap: %v", err)
		}
		if _, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
			SetupToken:  eng.Config().SetupToken,
			Email:       "owner@other.example.org",
			Password:    "StrongPassword#123",
			DisplayName: "Owner",
		}); err != nil {
			t.Fatalf("SetupInitialOwner: %v", err)
		}
		attachOIDC(t, eng)

		// Disallowed domain -> 403 oidc_domain_not_allowed (even for new or existing email)
		_, err := doOIDC(t, eng, "sub-outsider", "outsider@evil.example.net", true)
		assertAuthAPIError(t, err, http.StatusForbidden, "oidc_domain_not_allowed")

		_, err = doOIDC(t, eng, "sub-owner-disallowed", "owner@other.example.org", true)
		assertAuthAPIError(t, err, http.StatusForbidden, "oidc_domain_not_allowed")

		// Unverified email claiming allowed domain -> 403 oidc_domain_not_allowed
		_, err = doOIDC(t, eng, "sub-unverified", "alice@corp.example.com", false)
		assertAuthAPIError(t, err, http.StatusForbidden, "oidc_domain_not_allowed")

		// Verified email in allowed domain -> auto-provisioned as Viewer!
		res, err := doOIDC(t, eng, "sub-alice", "alice@corp.example.com", true)
		if err != nil {
			t.Fatalf("expected verified allowed-domain OIDC user to succeed, got %v", err)
		}
		if res.User.Email != "alice@corp.example.com" || res.User.Role != auth.RoleViewer {
			t.Fatalf("unexpected provisioned user: %+v", res.User)
		}
	})
}
