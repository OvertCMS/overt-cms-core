package core_test

import (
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
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"go.uber.org/goleak"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/cache"
	"github.com/OvertCMS/overt-cms-core/internal/collab"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/ratelimit"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestMultiEngineHARedisEphemeralAuthRateLimitAndCache(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx := context.Background()
	mr := miniredis.RunT(t)
	defer mr.Close()

	dbPath := filepath.Join(t.TempDir(), "ha.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}

	sharedSecret := "0123456789abcdef0123456789abcdef"
	cfg := config.Default()
	cfg.SecretKey = sharedSecret
	cfg.SetupToken = "setup-token-0123456789abcdef0123456789"
	cfg.RedisURL = "redis://" + mr.Addr() + "/0"
	cfg.MediaLocalDir = t.TempDir()
	cfg.OIDCAutoProvision = true

	engineA := core.NewEngine(st, cfg, slog.Default())
	defer func() { _ = engineA.Close() }()
	engineB := core.NewEngine(st, cfg, slog.Default())
	defer func() { _ = engineB.Close() }()

	// Verify both engines automatically wired Redis-backed DeliveryCache, FallbackLimiter, and EphemeralStore.
	if _, ok := engineA.DeliveryCache().(*cache.RedisDeliveryCache); !ok {
		t.Fatalf("expected engineA DeliveryCache to be *cache.RedisDeliveryCache, got %T", engineA.DeliveryCache())
	}
	if _, ok := engineA.RateLimiter().(*ratelimit.FallbackLimiter); !ok {
		t.Fatalf("expected engineA RateLimiter to be *ratelimit.FallbackLimiter, got %T", engineA.RateLimiter())
	}
	if _, ok := engineA.EphemeralStore().(*cache.RedisEphemeralStore); !ok {
		t.Fatalf("expected engineA EphemeralStore to be *cache.RedisEphemeralStore, got %T", engineA.EphemeralStore())
	}
	if _, ok := engineB.EphemeralStore().(*cache.RedisEphemeralStore); !ok {
		t.Fatalf("expected engineB EphemeralStore to be *cache.RedisEphemeralStore, got %T", engineB.EphemeralStore())
	}

	if _, _, err := engineA.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	ownerRes, err := engineA.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  cfg.SetupToken,
		Email:       "ha-owner@example.com",
		Password:    "StrongPassword#123",
		DisplayName: "HA Owner",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	auA, err := engineA.AuthenticateAccessToken(ctx, ownerRes.AccessToken)
	if err != nil {
		t.Fatalf("AuthenticateAccessToken on engineA: %v", err)
	}
	auB, err := engineB.AuthenticateAccessToken(ctx, ownerRes.AccessToken)
	if err != nil {
		t.Fatalf("AuthenticateAccessToken on engineB: %v", err)
	}

	// 1. WebAuthn registration challenge created on Engine A is consumed on Engine B (and replay fails on Engine A).
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal spki: %v", err)
	}
	regBeg, err := engineA.BeginWebAuthnRegistration(ctx, auA)
	if err != nil {
		t.Fatalf("BeginWebAuthnRegistration on engineA: %v", err)
	}
	rpHash := sha256.Sum256([]byte(regBeg.RPID))
	coseKey, err := auth.MarshalCOSEEC2P256PublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalCOSEEC2P256PublicKey: %v", err)
	}
	credIDBytes := []byte("ha-passkey-001")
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
	finishInput := core.FinishWebAuthnRegistrationInput{
		Label:             "HA Passkey",
		CredentialID:      "ha-passkey-001",
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(regCD),
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(regAD),
		PublicKeySPKI:     base64.StdEncoding.EncodeToString(spki),
	}
	if _, err := engineB.FinishWebAuthnRegistration(ctx, auB, finishInput); err != nil {
		t.Fatalf("FinishWebAuthnRegistration on engineB failed: %v", err)
	}
	// Replay of the same registration challenge on Engine A MUST fail!
	if _, err := engineA.FinishWebAuthnRegistration(ctx, auA, finishInput); err == nil {
		t.Fatal("expected WebAuthn registration challenge replay on engineA to fail")
	}

	// 2. MFA challenge issued on Engine A -> WebAuthn assertion started on Engine A -> verified on Engine B ->
	// replaying the same MFA challenge JWT on Engine A MUST fail via shared Redis JTI replay guard!
	loginCh, err := engineA.Login(ctx, core.LoginInput{
		Email:    "ha-owner@example.com",
		Password: "StrongPassword#123",
	})
	if err != nil || !loginCh.MFARequired || loginCh.MFAChallengeToken == "" {
		t.Fatalf("expected MFA challenge from engineA, got %+v err=%v", loginCh, err)
	}
	assertBeg, err := engineA.BeginWebAuthnAssertion(ctx, loginCh.MFAChallengeToken, nil)
	if err != nil {
		t.Fatalf("BeginWebAuthnAssertion on engineA: %v", err)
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

	verifyInput := core.VerifyMFAChallengeInput{
		MFAChallengeToken: loginCh.MFAChallengeToken,
		Method:            "webauthn",
		WebAuthn: &core.WebAuthnAssertionPayload{
			CredentialID:      "ha-passkey-001",
			ClientDataJSON:    base64.RawURLEncoding.EncodeToString(assertCD),
			AuthenticatorData: base64.RawURLEncoding.EncodeToString(assertAD),
			Signature:         base64.RawURLEncoding.EncodeToString(sig),
		},
	}
	if _, err := engineB.VerifyMFAChallenge(ctx, verifyInput); err != nil {
		t.Fatalf("VerifyMFAChallenge on engineB failed: %v", err)
	}
	// Replay of the same MFA challenge JTI on Engine A MUST be rejected!
	_, err = engineA.VerifyMFAChallenge(ctx, verifyInput)
	assertAuthAPIError(t, err, http.StatusUnauthorized, "invalid_mfa_challenge")

	// 3. OIDC state created on Engine A is consumed on Engine B, and replay on Engine A fails.
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	var idpURL, capturedNonce string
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
			"iss": idpURL, "sub": "ha-oidc-sub-1", "aud": "overtcms-ha",
			"exp": time.Now().UTC().Add(5 * time.Minute).Unix(), "nonce": capturedNonce,
			"email": "oidc-ha@example.com", "email_verified": true, "name": "OIDC HA User",
		})
		in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
		d := sha256.Sum256([]byte(in))
		s, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, d[:])
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": in + "." + base64.RawURLEncoding.EncodeToString(s)})
	})
	idpSrv := httptest.NewServer(mux)
	defer func() {
		idpSrv.CloseClientConnections()
		idpSrv.Close()
	}()
	idpURL = idpSrv.URL

	oidcCfg := auth.OIDCConfig{
		Issuer:      idpURL,
		ClientID:    "overtcms-ha",
		RedirectURL: "http://localhost:8080/admin-api/v1/auth/oidc/callback",
		HTTPClient:  idpSrv.Client(),
	}
	oidcA, err := auth.NewOIDCClient(oidcCfg)
	if err != nil {
		t.Fatalf("NewOIDCClient A: %v", err)
	}
	oidcB, err := auth.NewOIDCClient(oidcCfg)
	if err != nil {
		t.Fatalf("NewOIDCClient B: %v", err)
	}
	engineA.SetOIDCClient(oidcA)
	engineB.SetOIDCClient(oidcB)

	oidcStart, err := engineA.StartOIDCLogin(ctx)
	if err != nil {
		t.Fatalf("StartOIDCLogin on engineA: %v", err)
	}
	u, _ := url.Parse(oidcStart.AuthURL)
	capturedNonce = u.Query().Get("nonce")

	oidcRes, err := engineB.CompleteOIDCCallback(ctx, oidcStart.State, "code-ha-1", "127.0.0.1", "ua")
	if err != nil || oidcRes.User == nil || oidcRes.User.Email != "oidc-ha@example.com" {
		t.Fatalf("CompleteOIDCCallback on engineB failed: res=%+v err=%v", oidcRes, err)
	}
	// Replaying the consumed OIDC state on Engine A MUST fail!
	if _, err := engineA.CompleteOIDCCallback(ctx, oidcStart.State, "code-ha-1", "127.0.0.1", "ua"); err == nil {
		t.Fatal("expected OIDC state replay on engineA to fail")
	}

	// 4. Shared distributed rate limit across Engine A -> Engine B.
	apiKey := &domain.APIKey{ID: "ha-key-1", RateLimitRPM: 2}
	if _, err := engineA.CheckAPIKeyRateLimit(ctx, apiKey); err != nil {
		t.Fatalf("req 1 on engineA: %v", err)
	}
	if _, err := engineA.CheckAPIKeyRateLimit(ctx, apiKey); err != nil {
		t.Fatalf("req 2 on engineA: %v", err)
	}
	if retry, err := engineB.CheckAPIKeyRateLimit(ctx, apiKey); err == nil || retry < 1 {
		t.Fatalf("expected 3rd req on engineB to be rate limited via shared Redis, got retry=%d err=%v", retry, err)
	}

	// 5. Shared DeliveryCache invalidation across Engine A -> Engine B.
	engineA.DeliveryCache().Set(ctx, "ha:page", cache.CachedResponse{
		Status:        200,
		ContentType:   "application/json",
		SurrogateKeys: []string{"site:default", "entry:ha-1"},
		Body:          []byte(`{"ok":true}`),
	}, time.Minute)
	if _, hit := engineB.DeliveryCache().Get(ctx, "ha:page"); !hit {
		t.Fatal("expected engineB to see response cached by engineA")
	}
	engineB.InvalidateDeliveryCache(ctx, "entry:ha-1")
	if _, hit := engineA.DeliveryCache().Get(ctx, "ha:page"); hit {
		t.Fatal("expected engineA cache miss after engineB invalidated entry:ha-1")
	}
}

func TestEngineSecretKeyRotationZeroDowntime(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "rotation.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}

	keyV1 := "v1-secret-key-0123456789abcdef0123456789"
	keyV2 := "v2-secret-key-fedcba9876543210fedcba9876"
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	makeCfg := func(primary, previous string) config.Config {
		c := config.Default()
		c.SecretKey = primary
		c.PreviousSecretKey = previous
		c.SetupToken = "setup-token-0123456789abcdef0123456789"
		c.MediaLocalDir = t.TempDir()
		return c
	}

	// Engine 1 running with keyV1 issues Access JWT and MFA Challenge JWT.
	engV1 := core.NewEngine(st, makeCfg(keyV1, ""), slog.Default())
	defer func() { _ = engV1.Close() }()
	engV1.SetClock(func() time.Time { return now })

	if _, _, err := engV1.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	setupRes, err := engV1.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  engV1.Config().SetupToken,
		Email:       "rotate@example.com",
		Password:    "StrongPassword#123",
		DisplayName: "Rotate Owner",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	auV1, err := engV1.AuthenticateAccessToken(ctx, setupRes.AccessToken)
	if err != nil {
		t.Fatalf("auth V1: %v", err)
	}
	enroll, err := engV1.BeginTOTPEnrollment(ctx, auV1)
	if err != nil {
		t.Fatalf("BeginTOTPEnrollment: %v", err)
	}
	code0, err := auth.GenerateTOTPCode(enroll.SecretBase32, now.Unix()/30)
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	if _, err := engV1.ConfirmTOTPEnrollment(ctx, auV1, code0); err != nil {
		t.Fatalf("ConfirmTOTPEnrollment: %v", err)
	}

	// Advance 30s so next TOTP step is fresh.
	now = now.Add(30 * time.Second)
	loginCh1, err := engV1.Login(ctx, core.LoginInput{
		Email:    "rotate@example.com",
		Password: "StrongPassword#123",
	})
	if err != nil || !loginCh1.MFARequired {
		t.Fatalf("expected MFA challenge from engV1, got %+v err=%v", loginCh1, err)
	}
	loginCh2, err := engV1.Login(ctx, core.LoginInput{
		Email:    "rotate@example.com",
		Password: "StrongPassword#123",
	})
	if err != nil || !loginCh2.MFARequired {
		t.Fatalf("expected second MFA challenge from engV1, got %+v err=%v", loginCh2, err)
	}

	// Engine 2 running with SecretKey=keyV2 + PreviousSecretKey=keyV1 accepts BOTH keyV1 tokens!
	engV2 := core.NewEngine(st, makeCfg(keyV2, keyV1), slog.Default())
	defer func() { _ = engV2.Close() }()
	engV2.SetClock(func() time.Time { return now })

	if au, err := engV2.AuthenticateAccessToken(ctx, setupRes.AccessToken); err != nil || au.User.Email != "rotate@example.com" {
		t.Fatalf("expected engV2 (with PreviousSecretKey) to accept keyV1 access token, got au=%+v err=%v", au, err)
	}
	code1, err := auth.GenerateTOTPCode(enroll.SecretBase32, now.Unix()/30)
	if err != nil {
		t.Fatalf("GenerateTOTPCode step1: %v", err)
	}
	mfaResV2, err := engV2.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: loginCh1.MFAChallengeToken,
		Method:            "totp",
		TOTPCode:          code1,
	})
	if err != nil || mfaResV2.AccessToken == "" {
		t.Fatalf("expected engV2 (with PreviousSecretKey) to verify keyV1 MFA challenge token, got res=%+v err=%v", mfaResV2, err)
	}

	// Engine 3 running with ONLY SecretKey=keyV2 (rotation complete, PreviousSecretKey removed):
	// - Accepts new access token signed by engV2 with keyV2
	// - Rejects old access token and old MFA challenge token signed by keyV1
	engV2Only := core.NewEngine(st, makeCfg(keyV2, ""), slog.Default())
	defer func() { _ = engV2Only.Close() }()
	engV2Only.SetClock(func() time.Time { return now })

	if au, err := engV2Only.AuthenticateAccessToken(ctx, mfaResV2.AccessToken); err != nil || au.User.Email != "rotate@example.com" {
		t.Fatalf("expected engV2Only to accept newly signed keyV2 access token, got au=%+v err=%v", au, err)
	}
	_, err = engV2Only.AuthenticateAccessToken(ctx, setupRes.AccessToken)
	assertAuthAPIError(t, err, http.StatusUnauthorized, "invalid_token")

	now = now.Add(30 * time.Second)
	code2, _ := auth.GenerateTOTPCode(enroll.SecretBase32, now.Unix()/30)
	_, err = engV2Only.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: loginCh2.MFAChallengeToken,
		Method:            "totp",
		TOTPCode:          code2,
	})
	assertAuthAPIError(t, err, http.StatusUnauthorized, "invalid_mfa_challenge")
}

func TestMultiEngineHACollabTicketsOverRedis(t *testing.T) {
	defer goleak.VerifyNone(t,
		goleak.IgnoreTopFunction("internal/poll.runtime_pollWait"),
	)

	ctx := context.Background()
	mr := miniredis.RunT(t)
	defer mr.Close()

	dbPath := filepath.Join(t.TempDir(), "ha-collab.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}

	cfg := config.Default()
	cfg.DBDriver = config.DriverSQLite
	cfg.DBDSN = dbPath
	cfg.MediaLocalDir = filepath.Join(t.TempDir(), "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.RedisURL = "redis://" + mr.Addr()

	engA, err := core.NewEngineWithError(st, cfg, slog.Default())
	if err != nil {
		t.Fatalf("NewEngineWithError A: %v", err)
	}
	defer func() { _ = engA.Close() }()

	engB, err := core.NewEngineWithError(st, cfg, slog.Default())
	if err != nil {
		t.Fatalf("NewEngineWithError B: %v", err)
	}
	defer func() { _ = engB.Close() }()

	// Mint single-use collaboration ticket on Engine A, peek & consume on Engine B.
	ticket, err := engA.MintCollabTicket("site-1", "entry-1", collab.PeerIdentity{
		UserID:    "user-1",
		SessionID: "sess-1",
		Name:      "Alice",
		Email:     "alice@example.com",
		Role:      auth.RoleEditor,
		CanEdit:   true,
	})
	if err != nil {
		t.Fatalf("MintCollabTicket on engA: %v", err)
	}
	if err := engB.PeekCollabTicket(ticket.Token); err != nil {
		t.Fatalf("PeekCollabTicket on engB failed: %v", err)
	}
	consumed, err := engB.ConsumeCollabTicket(ticket.Token, "site-1", "entry-1")
	if err != nil {
		t.Fatalf("ConsumeCollabTicket on engB failed: %v", err)
	}
	if consumed.Identity.UserID != "user-1" || !consumed.CanEdit {
		t.Fatalf("unexpected consumed ticket: %+v", consumed)
	}
	// Replay on either Engine A or Engine B MUST fail.
	if _, err := engA.ConsumeCollabTicket(ticket.Token, "site-1", "entry-1"); err == nil {
		t.Fatal("expected replayed collab ticket on engA to fail")
	}
	if _, err := engB.ConsumeCollabTicket(ticket.Token, "site-1", "entry-1"); err == nil {
		t.Fatal("expected replayed collab ticket on engB to fail")
	}
}

func TestRedisFailClosedStartupAndReadinessPing(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "redis-failclosed.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// 1. Unreachable Redis port -> NewEngineWithError MUST fail closed (and clean up resources).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	badCfg := config.Default()
	badCfg.DBDSN = dbPath
	badCfg.MediaLocalDir = t.TempDir()
	badCfg.SecretKey = "0123456789abcdef0123456789abcdef"
	badCfg.RedisURL = "redis://" + closedAddr + "/0"

	if eng, err := core.NewEngineWithError(st, badCfg, logger); err == nil || eng != nil {
		if eng != nil {
			_ = eng.Close()
		}
		t.Fatalf("expected NewEngineWithError to fail when RedisURL is unreachable, got eng=%v err=%v", eng, err)
	}

	// Backward-compatible NewEngine still falls back to in-memory while recording RedisInitError().
	fallbackEng := core.NewEngine(st, badCfg, logger)
	defer func() { _ = fallbackEng.Close() }()
	if fallbackEng.RedisInitError() == nil {
		t.Fatal("expected non-nil RedisInitError() on NewEngine with unreachable RedisURL")
	}

	// 2. Invalid Redis URL -> NewEngineWithError MUST fail closed.
	invalidCfg := badCfg
	invalidCfg.RedisURL = "not-a-valid-redis-url://[::1"
	if eng, err := core.NewEngineWithError(st, invalidCfg, logger); err == nil || eng != nil {
		if eng != nil {
			_ = eng.Close()
		}
		t.Fatalf("expected NewEngineWithError to fail on invalid RedisURL, got eng=%v err=%v", eng, err)
	}

	// 3. Connected miniredis -> Ready returns ok; once miniredis closes -> Ready returns 503 ("redis is not ready").
	mr := miniredis.RunT(t)
	goodCfg := badCfg
	goodCfg.RedisURL = "redis://" + mr.Addr() + "/0"

	eng, err := core.NewEngineWithError(st, goodCfg, logger)
	if err != nil {
		t.Fatalf("expected NewEngineWithError to succeed with live miniredis, got %v", err)
	}
	defer func() { _ = eng.Close() }()
	if eng.RedisInitError() != nil {
		t.Fatalf("expected nil RedisInitError(), got %v", eng.RedisInitError())
	}

	readyStatus, err := eng.Ready(ctx)
	if err != nil {
		t.Fatalf("expected Engine.Ready to succeed while miniredis is running, got %v", err)
	}
	if readyStatus.Status != "ready" || readyStatus.Redis != "ok" {
		t.Fatalf("unexpected ready status: %+v", readyStatus)
	}

	mr.Close()

	notReadyStatus, err := eng.Ready(ctx)
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable from Engine.Ready after miniredis closed, got status=%+v err=%v", notReadyStatus, err)
	}
	if notReadyStatus.Status != "not_ready" || notReadyStatus.Redis != "unavailable" {
		t.Fatalf("unexpected not_ready status: %+v", notReadyStatus)
	}
}
