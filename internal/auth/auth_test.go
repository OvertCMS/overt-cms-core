package auth_test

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
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
)

func TestArgon2idPasswordHashAndVerify(t *testing.T) {
	hash1, err := auth.HashPassword("Correct-Horse-Battery-Staple-99!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash1, "$argon2id$v=19$") {
		t.Fatalf("expected PHC argon2id prefix, got %q", hash1)
	}
	hash2, err := auth.HashPassword("Correct-Horse-Battery-Staple-99!")
	if err != nil {
		t.Fatalf("HashPassword 2: %v", err)
	}
	if hash1 == hash2 {
		t.Fatal("expected random salt to yield unique hashes")
	}

	ok, err := auth.VerifyPassword("Correct-Horse-Battery-Staple-99!", hash1)
	if err != nil || !ok {
		t.Fatalf("expected valid password verification, got ok=%v err=%v", ok, err)
	}
	ok, err = auth.VerifyPassword("Wrong-Password", hash1)
	if err != nil || ok {
		t.Fatalf("expected wrong password rejection, got ok=%v err=%v", ok, err)
	}
}

func TestAPIKeyGenerationParsingHMACAndCIDR(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	gen, err := auth.GenerateAPIKey(auth.APIKeyEnvLive, secret)
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	if !strings.HasPrefix(gen.Plaintext, "ocms_live_") {
		t.Fatalf("unexpected api key format: %q", gen.Plaintext)
	}
	if !strings.HasPrefix(gen.Plaintext, gen.KeyPrefix+"_") {
		t.Fatalf("expected plaintext to start with keyPrefix %q, got %q", gen.KeyPrefix, gen.Plaintext)
	}

	prefix, hash, ok := auth.ParseAndHashAPIKey(gen.Plaintext, secret)
	if !ok {
		t.Fatal("expected ParseAndHashAPIKey to accept valid key")
	}
	if prefix != gen.KeyPrefix {
		t.Fatalf("prefix mismatch: got %q want %q", prefix, gen.KeyPrefix)
	}
	if !auth.VerifyAPIKeyHash(hash, gen.SecretHash) {
		t.Fatal("expected constant-time hash verification to succeed")
	}

	// Wrong secret key produces different HMAC hash
	_, wrongHash, ok := auth.ParseAndHashAPIKey(gen.Plaintext, []byte("ffffffffffffffffffffffffffffffff"))
	if !ok {
		t.Fatal("expected format parse ok")
	}
	if auth.VerifyAPIKeyHash(wrongHash, gen.SecretHash) {
		t.Fatal("expected HMAC hash mismatch with different secret key")
	}

	// Malformed keys rejected
	for _, bad := range []string{
		"",
		"Bearer eyJhbGciOiJIUzI1NiJ9.foo.bar",
		"ocms_prod_0123456789abcdef_" + strings.Repeat("a", 64),
		"ocms_live_short_" + strings.Repeat("a", 64),
		"ocms_live_0123456789ABCDEF_" + strings.Repeat("a", 64), // uppercase rejected
		"ocms_live_0123456789abcdef_short",
	} {
		if _, _, ok := auth.ParseAndHashAPIKey(bad, secret); ok {
			t.Fatalf("expected malformed key %q to be rejected", bad)
		}
	}

	// CIDR / IP allowlist matching
	if !auth.MatchesAllowedIPs("203.0.113.5:54321", nil) {
		t.Fatal("empty allowlist should allow all IPs")
	}
	allowed := []string{"10.20.0.0/16", "192.168.1.42", "2001:db8::/32"}
	if !auth.MatchesAllowedIPs("10.20.99.1:1234", allowed) {
		t.Fatal("expected IP inside CIDR to match")
	}
	if !auth.MatchesAllowedIPs("192.168.1.42", allowed) {
		t.Fatal("expected exact IP to match")
	}
	if !auth.MatchesAllowedIPs("[2001:db8::1]:443", allowed) {
		t.Fatal("expected IPv6 inside CIDR to match")
	}
	if auth.MatchesAllowedIPs("10.21.0.1:443", allowed) {
		t.Fatal("expected IP outside CIDR to be rejected")
	}
}

func TestTOTPReplayProtectionEncryptionAndRecoveryCodes(t *testing.T) {
	masterKey := []byte("0123456789abcdef0123456789abcdef")
	enroll, err := auth.GenerateTOTPSecret("OvertCMS", "alice@example.com")
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	if !strings.HasPrefix(enroll.OTPAuthURL, "otpauth://totp/") {
		t.Fatalf("unexpected otpauth url: %q", enroll.OTPAuthURL)
	}

	// Encrypt & decrypt at rest
	enc, err := auth.EncryptSecret(enroll.SecretBase32, masterKey)
	if err != nil {
		t.Fatalf("EncryptSecret: %v", err)
	}
	if enc == enroll.SecretBase32 {
		t.Fatal("encrypted secret must not equal plaintext")
	}
	dec, err := auth.DecryptSecret(enc, masterKey)
	if err != nil || dec != enroll.SecretBase32 {
		t.Fatalf("DecryptSecret mismatch: got %q err=%v", dec, err)
	}
	if _, err := auth.DecryptSecret(enc, []byte("wrong-key-wrong-key-wrong-key-12")); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}

	// RFC 6238 verify + STRICT replay rejection
	nowUnix := int64(1764000000)
	step := nowUnix / 30
	code, err := auth.GenerateTOTPCode(enroll.SecretBase32, step)
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}

	matchedStep, ok := auth.VerifyTOTP(enroll.SecretBase32, code, nowUnix, 0)
	if !ok || matchedStep != step {
		t.Fatalf("expected valid TOTP at step %d, got matched=%d ok=%v", step, matchedStep, ok)
	}

	// REPLAY ATTACK: reusing the exact same code at the same step MUST BE REJECTED!
	if _, ok := auth.VerifyTOTP(enroll.SecretBase32, code, nowUnix, matchedStep); ok {
		t.Fatal("expected TOTP replay at matchedStep <= lastUsedStep to be STRICTLY REJECTED")
	}
	// Earlier step (-1 skew) also rejected once lastUsedStep == step
	prevCode, _ := auth.GenerateTOTPCode(enroll.SecretBase32, step-1)
	if _, ok := auth.VerifyTOTP(enroll.SecretBase32, prevCode, nowUnix, matchedStep); ok {
		t.Fatal("expected older TOTP step <= lastUsedStep to be rejected")
	}
	// Next step (+1 skew) succeeds
	nextCode, _ := auth.GenerateTOTPCode(enroll.SecretBase32, step+1)
	if nextMatched, ok := auth.VerifyTOTP(enroll.SecretBase32, nextCode, nowUnix, matchedStep); !ok || nextMatched != step+1 {
		t.Fatalf("expected next step %d to succeed, got %d ok=%v", step+1, nextMatched, ok)
	}

	// Single-use Argon2id recovery codes
	plain, hashes, err := auth.GenerateRecoveryCodes(4)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	if len(plain) != 4 || len(hashes) != 4 {
		t.Fatalf("expected 4 recovery codes, got %d/%d", len(plain), len(hashes))
	}
	remaining, ok := auth.ConsumeRecoveryCode(plain[1], hashes)
	if !ok || len(remaining) != 3 {
		t.Fatalf("expected recovery code consumed (3 remaining), got ok=%v len=%d", ok, len(remaining))
	}
	// Reusing the same recovery code fails!
	if _, ok := auth.ConsumeRecoveryCode(plain[1], remaining); ok {
		t.Fatal("expected consumed recovery code to be rejected on reuse")
	}
}

func makeTestAuthenticatorData(rpID string, flags byte, signCount uint32) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	ad := make([]byte, 37)
	copy(ad[:32], rpHash[:])
	ad[32] = flags
	binary.BigEndian.PutUint32(ad[33:37], signCount)
	return ad
}

func makeTestRegistrationAuthData(t *testing.T, rpID string, flags byte, signCount uint32, credID []byte, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	base := makeTestAuthenticatorData(rpID, flags, signCount)
	coseKey, err := auth.MarshalCOSEEC2P256PublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalCOSEEC2P256PublicKey: %v", err)
	}
	out := make([]byte, 0, len(base)+16+2+len(credID)+len(coseKey))
	out = append(out, base...)
	out = append(out, make([]byte, 16)...) // AAGUID
	lenBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(lenBuf, uint16(len(credID)))
	out = append(out, lenBuf...)
	out = append(out, credID...)
	out = append(out, coseKey...)
	return out
}

func TestWebAuthnES256RegistrationAssertionAndCloneDetection(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal SPKI: %v", err)
	}

	rpID := "localhost"
	origin := "http://localhost:8080"

	regChallenge, err := auth.GenerateChallenge()
	if err != nil {
		t.Fatalf("GenerateChallenge: %v", err)
	}
	regClientData, _ := json.Marshal(auth.WebAuthnClientData{
		Type:      "webauthn.create",
		Challenge: regChallenge,
		Origin:    origin,
	})
	regAuthData := makeTestRegistrationAuthData(t, rpID, 0x41, 5, []byte("cred-test-001"), &priv.PublicKey)

	cred, err := auth.VerifyWebAuthnRegistration(auth.WebAuthnRegistrationInput{
		ExpectedChallenge: regChallenge,
		ExpectedOrigin:    origin,
		ExpectedRPID:      rpID,
		CredentialID:      "cred-test-001",
		ClientDataJSON:    regClientData,
		AuthenticatorData: regAuthData,
		PublicKeySPKI:     spki,
	})
	if err != nil {
		t.Fatalf("VerifyWebAuthnRegistration: %v", err)
	}
	if cred.SignCount != 5 {
		t.Fatalf("expected signCount 5, got %d", cred.SignCount)
	}

	// Valid assertion with strictly increasing signCount = 6
	assertChallenge, _ := auth.GenerateChallenge()
	assertClientData, _ := json.Marshal(auth.WebAuthnClientData{
		Type:      "webauthn.get",
		Challenge: assertChallenge,
		Origin:    origin,
	})
	assertAuthData := makeTestAuthenticatorData(rpID, 0x01, 6)
	cdHash := sha256.Sum256(assertClientData)
	signed := append(append([]byte{}, assertAuthData...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}

	newCount, err := auth.VerifyWebAuthnAssertion(auth.WebAuthnAssertionInput{
		ExpectedChallenge:   assertChallenge,
		ExpectedOrigin:      origin,
		ExpectedRPID:        rpID,
		StoredPublicKeySPKI: cred.PublicKeySPKI,
		StoredSignCount:     cred.SignCount,
		ClientDataJSON:      assertClientData,
		AuthenticatorData:   assertAuthData,
		Signature:           sig,
	})
	if err != nil || newCount != 6 {
		t.Fatalf("expected valid assertion with count 6, got count=%d err=%v", newCount, err)
	}

	// CLONE DETECTION: signCount does not advance (6 <= 6) MUST FAIL!
	_, err = auth.VerifyWebAuthnAssertion(auth.WebAuthnAssertionInput{
		ExpectedChallenge:   assertChallenge,
		ExpectedOrigin:      origin,
		ExpectedRPID:        rpID,
		StoredPublicKeySPKI: cred.PublicKeySPKI,
		StoredSignCount:     newCount,
		ClientDataJSON:      assertClientData,
		AuthenticatorData:   assertAuthData, // still 6!
		Signature:           sig,
	})
	if !errors.Is(err, auth.ErrWebAuthnClonedCredential) {
		t.Fatalf("expected ErrWebAuthnClonedCredential on non-monotonic signCount, got %v", err)
	}
}

func TestOIDCPKCEAndMockJWKSIDTokenVerification(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}

	var (
		issuerURL        string
		expectedVerifier string
		issuedNonce      string
		useAlg           = "RS256"
	)

	signMockIDToken := func(alg string) string {
		var hdr map[string]string
		if alg == "RS256" {
			hdr = map[string]string{"alg": "RS256", "typ": "JWT", "kid": "rsa-1"}
		} else {
			hdr = map[string]string{"alg": "ES256", "typ": "JWT", "kid": "ec-1"}
		}
		claims := map[string]any{
			"iss":            issuerURL,
			"sub":            "oidc-user-42",
			"aud":            "overtcms-client",
			"exp":            time.Now().UTC().Add(5 * time.Minute).Unix(),
			"nonce":          issuedNonce,
			"email":          "sso@example.com",
			"email_verified": true,
			"name":           "SSO Alice",
		}
		hb, _ := json.Marshal(hdr)
		cb, _ := json.Marshal(claims)
		input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
		digest := sha256.Sum256([]byte(input))

		var sig []byte
		if alg == "RS256" {
			sig, _ = rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
		} else {
			r, s, _ := ecdsa.Sign(rand.Reader, ecKey, digest[:])
			sig = make([]byte, 64)
			r.FillBytes(sig[:32])
			s.FillBytes(sig[32:])
		}
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 issuerURL,
			"authorization_endpoint": issuerURL + "/authorize",
			"token_endpoint":         issuerURL + "/token",
			"jwks_uri":               issuerURL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		eBytes := big.NewInt(int64(rsaKey.E)).Bytes()
		rawEC, _ := ecKey.PublicKey.Bytes()
		xBytes := rawEC[1:33]
		yBytes := rawEC[33:65]
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"kid": "rsa-1",
					"use": "sig",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				},
				{
					"kty": "EC",
					"kid": "ec-1",
					"use": "sig",
					"alg": "ES256",
					"crv": "P-256",
					"x":   base64.RawURLEncoding.EncodeToString(xBytes),
					"y":   base64.RawURLEncoding.EncodeToString(yBytes),
				},
			},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.FormValue("code_verifier") != expectedVerifier {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id_token": signMockIDToken(useAlg),
		})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	issuerURL = srv.URL

	client, err := auth.NewOIDCClient(auth.OIDCConfig{
		Issuer:       issuerURL,
		ClientID:     "overtcms-client",
		ClientSecret: "secret",
		RedirectURL:  "http://localhost:8080/admin-api/v1/auth/oidc/callback",
		HTTPClient:   srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewOIDCClient: %v", err)
	}

	verifier, challenge, err := auth.GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	expectedVerifier = verifier
	issuedNonce = "nonce-xyz-123"

	authURL, err := client.BuildAuthURL(context.Background(), "state-1", issuedNonce, challenge)
	if err != nil {
		t.Fatalf("BuildAuthURL: %v", err)
	}
	if !strings.Contains(authURL, "code_challenge_method=S256") || !strings.Contains(authURL, "nonce=nonce-xyz-123") {
		t.Fatalf("unexpected auth URL: %q", authURL)
	}

	// Verify RS256 ID token
	useAlg = "RS256"
	ident, err := client.ExchangeAndVerify(context.Background(), "auth-code-1", verifier, issuedNonce)
	if err != nil {
		t.Fatalf("ExchangeAndVerify RS256: %v", err)
	}
	if ident.Subject != "oidc-user-42" || ident.Email != "sso@example.com" || ident.Name != "SSO Alice" {
		t.Fatalf("unexpected OIDC identity: %+v", ident)
	}

	// Verify ES256 ID token
	useAlg = "ES256"
	ident, err = client.ExchangeAndVerify(context.Background(), "auth-code-2", verifier, issuedNonce)
	if err != nil {
		t.Fatalf("ExchangeAndVerify ES256: %v", err)
	}
	if ident.Subject != "oidc-user-42" {
		t.Fatalf("unexpected ES256 OIDC identity: %+v", ident)
	}

	// Wrong nonce rejected
	if _, err := client.ExchangeAndVerify(context.Background(), "auth-code-3", verifier, "wrong-nonce"); err == nil {
		t.Fatal("expected nonce mismatch to fail")
	}
}

func TestJWTTokensAndRBACMatrix(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	now := time.Now().UTC()

	tok, err := auth.SignAccessToken(auth.AccessClaims{
		Sub:           "user-1",
		OrgID:         "org-1",
		Role:          auth.RoleEditor,
		SessionID:     "sess-1",
		MFAVerifiedAt: now.Unix(),
		IssuedAt:      now.Unix(),
		ExpiresAt:     now.Add(15 * time.Minute).Unix(),
	}, secret)
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}
	claims, err := auth.ParseAccessToken(tok, secret, now)
	if err != nil || claims.Sub != "user-1" || claims.Role != auth.RoleEditor {
		t.Fatalf("ParseAccessToken failed: claims=%+v err=%v", claims, err)
	}
	// Expired token rejected
	if _, err := auth.ParseAccessToken(tok, secret, now.Add(16*time.Minute)); err == nil {
		t.Fatal("expected expired access token to be rejected")
	}

	// RBAC invariants
	if auth.RoleHasCapability(auth.RoleWriter, auth.CapEntryPublish) {
		t.Fatal("writer must NOT have CapEntryPublish")
	}
	if !auth.CanUserEditEntry(auth.RoleWriter, "u1", "u1") {
		t.Fatal("writer must be able to edit own entry")
	}
	if auth.CanUserEditEntry(auth.RoleWriter, "u1", "u2") {
		t.Fatal("writer must NOT be able to edit another user's entry")
	}
	if !auth.CanUserEditEntry(auth.RoleEditor, "u1", "u2") {
		t.Fatal("editor must be able to edit any user's entry")
	}

	// API Key presets & per-post-type allowlists
	if auth.APIKeyHasScope(auth.PresetAgentDrafter, nil, auth.ScopeEntriesPublish) {
		t.Fatal("agent_drafter must NOT have entries:publish")
	}
	if !auth.APIKeyHasScope(auth.PresetAgentPublisher, nil, auth.ScopeEntriesPublish) {
		t.Fatal("agent_publisher must have entries:publish")
	}
	if !auth.APIKeyAllowsPostType(map[string]string{"posts": "write", "authors": "read"}, "authors", "read") {
		t.Fatal("expected read allowed on authors")
	}
	if auth.APIKeyAllowsPostType(map[string]string{"posts": "write", "authors": "read"}, "authors", "write") {
		t.Fatal("expected write denied on read-only authors")
	}
	if auth.APIKeyAllowsPostType(map[string]string{"posts": "write"}, "pages", "read") {
		t.Fatal("expected unlisted post type denied")
	}

	// APIKeyHasScope trims whitespace around scopes and requiredScope
	if !auth.APIKeyHasScope("", []string{"  entries:write  "}, " entries:write ") {
		t.Fatal("expected APIKeyHasScope to trim whitespace")
	}
}

func TestAuthSecurityEdgeCases(t *testing.T) {
	t.Run("WebAuthn rejects crossOrigin and enforces RequireUserVerification UV flag", func(t *testing.T) {
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		rpID := "localhost"
		origin := "http://localhost:8080"

		// crossOrigin: true rejected on registration
		ch, _ := auth.GenerateChallenge()
		crossCD, _ := json.Marshal(auth.WebAuthnClientData{
			Type: "webauthn.create", Challenge: ch, Origin: origin, CrossOrigin: true,
		})
		regAD := makeTestRegistrationAuthData(t, rpID, 0x41, 1, []byte("c1"), &priv.PublicKey)
		if _, err := auth.VerifyWebAuthnRegistration(auth.WebAuthnRegistrationInput{
			ExpectedChallenge: ch, ExpectedOrigin: origin, ExpectedRPID: rpID,
			CredentialID: "c1", ClientDataJSON: crossCD,
			AuthenticatorData: regAD, PublicKeySPKI: spki,
		}); err == nil {
			t.Fatal("expected crossOrigin=true registration rejected")
		}

		// Valid registration
		okCD, _ := json.Marshal(auth.WebAuthnClientData{
			Type: "webauthn.create", Challenge: ch, Origin: origin,
		})
		cred, err := auth.VerifyWebAuthnRegistration(auth.WebAuthnRegistrationInput{
			ExpectedChallenge: ch, ExpectedOrigin: origin, ExpectedRPID: rpID,
			CredentialID: "c1", ClientDataJSON: okCD,
			AuthenticatorData: regAD, PublicKeySPKI: spki,
		})
		if err != nil {
			t.Fatalf("registration: %v", err)
		}

		signAssert := func(flags byte, crossOrigin bool, count uint32) ([]byte, []byte, []byte) {
			cd, _ := json.Marshal(auth.WebAuthnClientData{
				Type: "webauthn.get", Challenge: ch, Origin: origin, CrossOrigin: crossOrigin,
			})
			ad := makeTestAuthenticatorData(rpID, flags, count)
			h := sha256.Sum256(cd)
			d := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
			sig, _ := ecdsa.SignASN1(rand.Reader, priv, d[:])
			return cd, ad, sig
		}

		// crossOrigin: true rejected on assertion
		cdCross, adCross, sigCross := signAssert(0x05, true, 2)
		if _, err := auth.VerifyWebAuthnAssertion(auth.WebAuthnAssertionInput{
			ExpectedChallenge: ch, ExpectedOrigin: origin, ExpectedRPID: rpID,
			StoredPublicKeySPKI: cred.PublicKeySPKI, StoredSignCount: 1,
			ClientDataJSON: cdCross, AuthenticatorData: adCross, Signature: sigCross,
		}); err == nil {
			t.Fatal("expected crossOrigin=true assertion rejected")
		}

		// RequireUserVerification: true rejects UP-only (0x01)
		cdNoUV, adNoUV, sigNoUV := signAssert(0x01, false, 2)
		if _, err := auth.VerifyWebAuthnAssertion(auth.WebAuthnAssertionInput{
			ExpectedChallenge: ch, ExpectedOrigin: origin, ExpectedRPID: rpID,
			StoredPublicKeySPKI: cred.PublicKeySPKI, StoredSignCount: 1,
			ClientDataJSON: cdNoUV, AuthenticatorData: adNoUV, Signature: sigNoUV,
			RequireUserVerification: true,
		}); err == nil {
			t.Fatal("expected RequireUserVerification=true to reject assertion without UV flag")
		}

		// RequireUserVerification: true accepts UP|UV (0x05)
		cdUV, adUV, sigUV := signAssert(0x05, false, 2)
		if _, err := auth.VerifyWebAuthnAssertion(auth.WebAuthnAssertionInput{
			ExpectedChallenge: ch, ExpectedOrigin: origin, ExpectedRPID: rpID,
			StoredPublicKeySPKI: cred.PublicKeySPKI, StoredSignCount: 1,
			ClientDataJSON: cdUV, AuthenticatorData: adUV, Signature: sigUV,
			RequireUserVerification: true,
		}); err != nil {
			t.Fatalf("expected UP|UV assertion to succeed, got %v", err)
		}
	})

	t.Run("OIDC validation: azp, nbf, strict kid/alg, weak RSA, off-curve EC, HTTPS endpoints, SSRF client, TTL cache", func(t *testing.T) {
		rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
		weakRSAKey, _ := rsa.GenerateKey(rand.Reader, 1024)
		ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

		now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
		var (
			issuerURL  string
			discHits   int
			jwksHits   int
			nextToken  string
			jwksKeysFn func() []map[string]any
		)

		makeJWT := func(hdr map[string]string, claims map[string]any, key any) string {
			hb, _ := json.Marshal(hdr)
			cb, _ := json.Marshal(claims)
			input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
			digest := sha256.Sum256([]byte(input))
			var sig []byte
			switch k := key.(type) {
			case *rsa.PrivateKey:
				sig, _ = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
			case *ecdsa.PrivateKey:
				r, s, _ := ecdsa.Sign(rand.Reader, k, digest[:])
				sig = make([]byte, 64)
				r.FillBytes(sig[:32])
				s.FillBytes(sig[32:])
			}
			return input + "." + base64.RawURLEncoding.EncodeToString(sig)
		}

		defaultKeys := func() []map[string]any {
			eBytes := big.NewInt(int64(rsaKey.E)).Bytes()
			rawEC, _ := ecKey.PublicKey.Bytes()
			xBytes := rawEC[1:33]
			yBytes := rawEC[33:65]
			return []map[string]any{
				{
					"kty": "RSA", "kid": "rsa-1", "use": "sig", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(eBytes),
				},
				{
					"kty": "RSA", "kid": "", "use": "sig", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(eBytes),
				},
				{
					"kty": "RSA", "kid": "weak-rsa", "use": "sig", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(weakRSAKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(weakRSAKey.E)).Bytes()),
				},
				{
					"kty": "EC", "kid": "offcurve-ec", "use": "sig", "alg": "ES256", "crv": "P-256",
					"x": base64.RawURLEncoding.EncodeToString(big.NewInt(1).Bytes()),
					"y": base64.RawURLEncoding.EncodeToString(big.NewInt(2).Bytes()),
				},
				{
					"kty": "EC", "kid": "wrong-alg", "use": "sig", "alg": "ES384", "crv": "P-256",
					"x": base64.RawURLEncoding.EncodeToString(xBytes),
					"y": base64.RawURLEncoding.EncodeToString(yBytes),
				},
			}
		}
		jwksKeysFn = defaultKeys

		mux := http.NewServeMux()
		mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
			discHits++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 issuerURL,
				"authorization_endpoint": issuerURL + "/authorize",
				"token_endpoint":         issuerURL + "/token",
				"jwks_uri":               issuerURL + "/jwks",
			})
		})
		mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
			jwksHits++
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": jwksKeysFn()})
		})
		mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"id_token": nextToken})
		})

		srv := httptest.NewServer(mux)
		defer srv.Close()
		issuerURL = srv.URL

		client, err := auth.NewOIDCClient(auth.OIDCConfig{
			Issuer:      issuerURL,
			ClientID:    "cid-1",
			RedirectURL: "http://localhost/cb",
			HTTPClient:  srv.Client(),
			Now:         func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}

		// 1. Multi-audience without matching azp rejected
		nextToken = makeJWT(map[string]string{"alg": "RS256", "kid": "rsa-1"}, map[string]any{
			"iss": issuerURL, "sub": "u1", "aud": []string{"cid-1", "other"}, "nonce": "n1", "exp": now.Add(5 * time.Minute).Unix(),
		}, rsaKey)
		if _, err := client.ExchangeAndVerify(context.Background(), "c", "v", "n1"); err == nil {
			t.Fatal("expected multi-audience token without azp to fail")
		}

		// 2. Multi-audience WITH matching azp accepted (and hits cached discovery & JWKS!)
		nextToken = makeJWT(map[string]string{"alg": "RS256", "kid": "rsa-1"}, map[string]any{
			"iss": issuerURL, "sub": "u1", "aud": []string{"cid-1", "other"}, "azp": "cid-1", "nonce": "n1", "exp": now.Add(5 * time.Minute).Unix(),
		}, rsaKey)
		if _, err := client.ExchangeAndVerify(context.Background(), "c", "v", "n1"); err != nil {
			t.Fatalf("expected multi-audience token with matching azp to pass, got %v", err)
		}
		if discHits != 1 || jwksHits != 1 {
			t.Fatalf("expected cached discovery/jwks (1 hit each), got disc=%d jwks=%d", discHits, jwksHits)
		}

		// 3. Future nbf rejected
		nextToken = makeJWT(map[string]string{"alg": "RS256", "kid": "rsa-1"}, map[string]any{
			"iss": issuerURL, "sub": "u1", "aud": "cid-1", "nonce": "n1", "nbf": now.Add(2 * time.Minute).Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}, rsaKey)
		if _, err := client.ExchangeAndVerify(context.Background(), "c", "v", "n1"); err == nil {
			t.Fatal("expected future nbf token rejected")
		}

		// 4. Strict kid mismatch (must not match keyless JWK when header.kid is set)
		nextToken = makeJWT(map[string]string{"alg": "RS256", "kid": "nonexistent-kid"}, map[string]any{
			"iss": issuerURL, "sub": "u1", "aud": "cid-1", "nonce": "n1", "exp": now.Add(5 * time.Minute).Unix(),
		}, rsaKey)
		if _, err := client.ExchangeAndVerify(context.Background(), "c", "v", "n1"); err == nil {
			t.Fatal("expected strict kid mismatch rejected")
		}

		// 5. Key alg mismatch rejected
		nextToken = makeJWT(map[string]string{"alg": "ES256", "kid": "wrong-alg"}, map[string]any{
			"iss": issuerURL, "sub": "u1", "aud": "cid-1", "nonce": "n1", "exp": now.Add(5 * time.Minute).Unix(),
		}, ecKey)
		if _, err := client.ExchangeAndVerify(context.Background(), "c", "v", "n1"); err == nil {
			t.Fatal("expected JWK alg mismatch rejected")
		}

		// 6. Weak 1024-bit RSA key rejected
		nextToken = makeJWT(map[string]string{"alg": "RS256", "kid": "weak-rsa"}, map[string]any{
			"iss": issuerURL, "sub": "u1", "aud": "cid-1", "nonce": "n1", "exp": now.Add(5 * time.Minute).Unix(),
		}, weakRSAKey)
		if _, err := client.ExchangeAndVerify(context.Background(), "c", "v", "n1"); err == nil {
			t.Fatal("expected <2048-bit RSA key rejected")
		}

		// 7. Off-curve EC key rejected
		nextToken = makeJWT(map[string]string{"alg": "ES256", "kid": "offcurve-ec"}, map[string]any{
			"iss": issuerURL, "sub": "u1", "aud": "cid-1", "nonce": "n1", "exp": now.Add(5 * time.Minute).Unix(),
		}, ecKey)
		if _, err := client.ExchangeAndVerify(context.Background(), "c", "v", "n1"); err == nil {
			t.Fatal("expected off-curve P-256 key rejected")
		}

		// 8. TTL expiry after 11 minutes re-fetches discovery and JWKS
		now = now.Add(11 * time.Minute)
		nextToken = makeJWT(map[string]string{"alg": "RS256", "kid": "rsa-1"}, map[string]any{
			"iss": issuerURL, "sub": "u1", "aud": "cid-1", "nonce": "n1", "exp": now.Add(5 * time.Minute).Unix(),
		}, rsaKey)
		if _, err := client.ExchangeAndVerify(context.Background(), "c", "v", "n1"); err != nil {
			t.Fatalf("expected post-TTL refresh to succeed, got %v", err)
		}
		if discHits != 2 || jwksHits != 2 {
			t.Fatalf("expected discovery and JWKS refreshed after 10m TTL (2 hits each), got disc=%d jwks=%d", discHits, jwksHits)
		}

		// 8b. Empty codeVerifier or empty expectedNonce MUST fail closed
		if _, err := client.ExchangeAndVerify(context.Background(), "c", "", "n1"); err == nil {
			t.Fatal("expected empty codeVerifier to fail closed")
		}
		if _, err := client.ExchangeAndVerify(context.Background(), "c", "v", ""); err == nil {
			t.Fatal("expected empty expectedNonce to fail closed")
		}

		// 9. Default SSRF-safe HTTP client blocks loopback issuer when HTTPClient == nil
		ssrfClient, err := auth.NewOIDCClient(auth.OIDCConfig{
			Issuer:      issuerURL, // 127.0.0.1 loopback!
			ClientID:    "cid-1",
			RedirectURL: "http://localhost/cb",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ssrfClient.Discover(context.Background()); err == nil {
			t.Fatal("expected default SSRF-safe OIDC HTTPClient to block loopback issuer")
		}

		// 10. HTTPS issuer rejects HTTP discovery endpoints
		httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 "https://" + r.Host,
				"authorization_endpoint": "http://" + r.Host + "/authorize",
				"token_endpoint":         "https://" + r.Host + "/token",
				"jwks_uri":               "https://" + r.Host + "/jwks",
			})
		}))
		defer httpsSrv.Close()
		httpsClient, err := auth.NewOIDCClient(auth.OIDCConfig{
			Issuer:      httpsSrv.URL,
			ClientID:    "cid-1",
			RedirectURL: "https://app.example.com/cb",
			HTTPClient:  httpsSrv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := httpsClient.Discover(context.Background()); err == nil {
			t.Fatal("expected https issuer to reject http:// discovery endpoint")
		}
	})
}

func TestWebAuthnCOSELimiterTokensPasswordAndScopes(t *testing.T) {
	t.Run("WebAuthn registration enforces AT flag, credentialId binding, and COSE P-256 key binding", func(t *testing.T) {
		priv1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		priv2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		spki1, _ := x509.MarshalPKIXPublicKey(&priv1.PublicKey)
		spki2, _ := x509.MarshalPKIXPublicKey(&priv2.PublicKey)

		rpID := "localhost"
		origin := "http://localhost:8080"
		ch, _ := auth.GenerateChallenge()
		cd, _ := json.Marshal(auth.WebAuthnClientData{Type: "webauthn.create", Challenge: ch, Origin: origin})

		// Missing AT flag (0x01) rejected
		if _, err := auth.VerifyWebAuthnRegistration(auth.WebAuthnRegistrationInput{
			ExpectedChallenge: ch, ExpectedOrigin: origin, ExpectedRPID: rpID,
			CredentialID: "cred-1", ClientDataJSON: cd,
			AuthenticatorData: makeTestAuthenticatorData(rpID, 0x01, 1), PublicKeySPKI: spki1,
		}); err == nil {
			t.Fatal("expected registration without AT flag to fail")
		}

		// CredentialID mismatch rejected
		ad := makeTestRegistrationAuthData(t, rpID, 0x41, 1, []byte("cred-1"), &priv1.PublicKey)
		if _, err := auth.VerifyWebAuthnRegistration(auth.WebAuthnRegistrationInput{
			ExpectedChallenge: ch, ExpectedOrigin: origin, ExpectedRPID: rpID,
			CredentialID: "cred-different", ClientDataJSON: cd,
			AuthenticatorData: ad, PublicKeySPKI: spki1,
		}); err == nil {
			t.Fatal("expected registration with mismatched credentialId to fail")
		}

		// PublicKeySPKI mismatch against attested COSE key rejected
		if _, err := auth.VerifyWebAuthnRegistration(auth.WebAuthnRegistrationInput{
			ExpectedChallenge: ch, ExpectedOrigin: origin, ExpectedRPID: rpID,
			CredentialID: "cred-1", ClientDataJSON: cd,
			AuthenticatorData: ad, PublicKeySPKI: spki2,
		}); err == nil {
			t.Fatal("expected registration with mismatched publicKeySpki to fail")
		}

		// Base64url-encoded credentialId matching raw attested credentialId bytes succeeds
		rawCredBytes := []byte{0x01, 0x02, 0x03, 0xaa, 0xbb, 0xcc}
		adRaw := makeTestRegistrationAuthData(t, rpID, 0x41, 2, rawCredBytes, &priv1.PublicKey)
		if _, err := auth.VerifyWebAuthnRegistration(auth.WebAuthnRegistrationInput{
			ExpectedChallenge: ch, ExpectedOrigin: origin, ExpectedRPID: rpID,
			CredentialID: base64.RawURLEncoding.EncodeToString(rawCredBytes), ClientDataJSON: cd,
			AuthenticatorData: adRaw, PublicKeySPKI: spki1,
		}); err != nil {
			t.Fatalf("expected matching base64url credentialId + COSE key to succeed, got %v", err)
		}
	})

	t.Run("JWT domain separation and MFAChallengeClaims JTI", func(t *testing.T) {
		secret := []byte("0123456789abcdef0123456789abcdef")
		now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

		mfaTok, err := auth.SignMFAChallengeToken(auth.MFAChallengeClaims{
			Sub:       "u1",
			OrgID:     "org1",
			Methods:   []string{"totp"},
			JTI:       "jti-abc-123",
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(5 * time.Minute).Unix(),
		}, secret)
		if err != nil {
			t.Fatalf("SignMFAChallengeToken: %v", err)
		}
		parsedMFA, err := auth.ParseMFAChallengeToken(mfaTok, secret, now)
		if err != nil || parsedMFA.JTI != "jti-abc-123" {
			t.Fatalf("unexpected parsed MFA claims: %+v err=%v", parsedMFA, err)
		}
		if _, err := auth.ParseAccessToken(mfaTok, secret, now); err == nil {
			t.Fatal("MFA challenge token must never validate as an access token")
		}
	})

	t.Run("Password max length and Argon2id PHC upper bounds", func(t *testing.T) {
		tooLong := strings.Repeat("A", auth.MaxPasswordBytes+1)
		if _, err := auth.HashPassword(tooLong); err == nil {
			t.Fatal("expected HashPassword to reject password exceeding MaxPasswordBytes")
		}
		validHash, err := auth.HashPassword("ValidPass#123")
		if err != nil {
			t.Fatalf("HashPassword: %v", err)
		}
		if ok, err := auth.VerifyPassword(tooLong, validHash); err != nil || ok {
			t.Fatalf("expected VerifyPassword to fail closed on oversized password, got ok=%v err=%v", ok, err)
		}
		// Excessive memory param (>256 MiB) rejected before calling argon2.IDKey
		badHash := "$argon2id$v=19$m=9999999,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		if ok, err := auth.VerifyPassword("ValidPass#123", badHash); err == nil || ok {
			t.Fatalf("expected excessive Argon2 memory param rejected, got ok=%v err=%v", ok, err)
		}
	})

	t.Run("APIKeyHasScope fails closed on blank-only scopes and PresetContainsScope", func(t *testing.T) {
		if auth.APIKeyHasScope(auth.PresetSchemaAdmin, []string{"", "   "}, auth.ScopeSchemaWrite) {
			t.Fatal("expected blank-only scopes slice to fail closed instead of falling back to preset")
		}
		if auth.PresetContainsScope(auth.PresetPublicRead, auth.ScopeEntriesWrite) {
			t.Fatal("public_read preset must not contain entries:write")
		}
		if !auth.PresetContainsScope(auth.PresetAgentDrafter, auth.ScopeEntriesWrite) {
			t.Fatal("agent_drafter preset must contain entries:write")
		}
	})
}

func TestWebAuthnCanonicalIDAndTrailingBytes(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal SPKI: %v", err)
	}

	rpID := "localhost"
	origin := "http://localhost:8080"
	ch, _ := auth.GenerateChallenge()
	cd, _ := json.Marshal(auth.WebAuthnClientData{Type: "webauthn.create", Challenge: ch, Origin: origin})

	rawCred := []byte{0x01, 0x02, 0x03, 0x04}
	wantCanonical := base64.RawURLEncoding.EncodeToString(rawCred)
	ad := makeTestRegistrationAuthData(t, rpID, 0x41, 1, rawCred, &priv.PublicKey)

	// Unpadded base64url, padded base64url, and padded standard base64 MUST all canonicalize identically.
	variants := []string{
		base64.RawURLEncoding.EncodeToString(rawCred),
		base64.URLEncoding.EncodeToString(rawCred),
		base64.StdEncoding.EncodeToString(rawCred),
	}
	for _, submitted := range variants {
		reg, err := auth.VerifyWebAuthnRegistration(auth.WebAuthnRegistrationInput{
			ExpectedChallenge: ch,
			ExpectedOrigin:    origin,
			ExpectedRPID:      rpID,
			CredentialID:      submitted,
			ClientDataJSON:    cd,
			AuthenticatorData: ad,
			PublicKeySPKI:     spki,
		})
		if err != nil {
			t.Fatalf("registration for variant %q failed: %v", submitted, err)
		}
		if reg.CredentialID != wantCanonical {
			t.Fatalf("variant %q produced non-canonical CredentialID %q, want %q", submitted, reg.CredentialID, wantCanonical)
		}
	}

	// Trailing bytes after COSE public key MUST be rejected when ED flag (0x80) is NOT set.
	adWithTrailing := append(append([]byte{}, ad...), 0xDE, 0xAD)
	if _, err := auth.VerifyWebAuthnRegistration(auth.WebAuthnRegistrationInput{
		ExpectedChallenge: ch,
		ExpectedOrigin:    origin,
		ExpectedRPID:      rpID,
		CredentialID:      wantCanonical,
		ClientDataJSON:    cd,
		AuthenticatorData: adWithTrailing,
		PublicKeySPKI:     spki,
	}); err == nil {
		t.Fatal("expected trailing bytes after COSE key without ED flag to be rejected")
	}

	// Trailing CBOR extension bytes ARE allowed when ED flag (0x80) IS set (0x41 | 0x80 = 0xC1).
	adWithED := makeTestRegistrationAuthData(t, rpID, 0xC1, 1, rawCred, &priv.PublicKey)
	adWithED = append(adWithED, 0xA0) // empty CBOR map extension data
	if _, err := auth.VerifyWebAuthnRegistration(auth.WebAuthnRegistrationInput{
		ExpectedChallenge: ch,
		ExpectedOrigin:    origin,
		ExpectedRPID:      rpID,
		CredentialID:      wantCanonical,
		ClientDataJSON:    cd,
		AuthenticatorData: adWithED,
		PublicKeySPKI:     spki,
	}); err != nil {
		t.Fatalf("expected extension bytes with ED flag to succeed, got %v", err)
	}
}
