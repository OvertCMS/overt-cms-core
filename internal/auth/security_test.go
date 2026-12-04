package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestMatchesAllowedIPs_IPv4MappedIPv6CIDR(t *testing.T) {
	// IPv4-mapped IPv6 CIDR (::ffff:10.0.0.0/104) MUST match both IPv4 "10.0.0.5" and "::ffff:10.0.0.5",
	// and MUST NOT match "192.168.1.5".
	if !MatchesAllowedIPs("10.0.0.5", []string{"::ffff:10.0.0.0/104"}) {
		t.Fatal("expected IPv4 10.0.0.5 to match ::ffff:10.0.0.0/104")
	}
	if !MatchesAllowedIPs("::ffff:10.0.0.5", []string{"::ffff:10.0.0.0/104"}) {
		t.Fatal("expected IPv4-mapped ::ffff:10.0.0.5 to match ::ffff:10.0.0.0/104")
	}
	if MatchesAllowedIPs("192.168.1.5", []string{"::ffff:10.0.0.0/104"}) {
		t.Fatal("expected 192.168.1.5 NOT to match ::ffff:10.0.0.0/104")
	}
	// Exact /128 IPv4-mapped prefix
	if !MatchesAllowedIPs("203.0.113.7", []string{"::ffff:203.0.113.7/128"}) {
		t.Fatal("expected 203.0.113.7 to match ::ffff:203.0.113.7/128")
	}
	if MatchesAllowedIPs("203.0.113.8", []string{"::ffff:203.0.113.7/128"}) {
		t.Fatal("expected 203.0.113.8 NOT to match ::ffff:203.0.113.7/128")
	}
}

func TestOIDCForcedJWKSRefreshOnKeyRotation(t *testing.T) {
	key1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key1: %v", err)
	}
	key2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key2: %v", err)
	}

	makeJWK := func(kid string, pub *rsa.PublicKey) map[string]any {
		return map[string]any{
			"kty": "RSA",
			"kid": kid,
			"alg": "RS256",
			"use": "sig",
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}
	}

	var rotated atomic.Bool
	var jwksHits atomic.Int32
	var nextNonce atomic.Value
	nextNonce.Store("nonce-1")

	var srv *httptest.Server
	signToken := func(priv *rsa.PrivateKey, nonce string) string {
		hdrB, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "shared-kid"})
		claimsB, _ := json.Marshal(map[string]any{
			"iss":   srv.URL,
			"aud":   "client-1",
			"sub":   "user-sub-1",
			"email": "alice@example.com",
			"nonce": nonce,
			"exp":   time.Now().Add(5 * time.Minute).Unix(),
			"iat":   time.Now().Unix(),
		})
		signingInput := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(claimsB)
		digest := sha256.Sum256([]byte(signingInput))
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatalf("sign token: %v", err)
		}
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	var useOldKeyForToken atomic.Bool
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 srv.URL,
				"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint":         srv.URL + "/token",
				"jwks_uri":               srv.URL + "/jwks",
			})
		case "/token":
			priv := key1
			if rotated.Load() && !useOldKeyForToken.Load() {
				priv = key2
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "at-1",
				"token_type":   "Bearer",
				"id_token":     signToken(priv, nextNonce.Load().(string)),
			})
		case "/jwks":
			jwksHits.Add(1)
			var keys []map[string]any
			if !rotated.Load() {
				keys = []map[string]any{makeJWK("shared-kid", &key1.PublicKey)}
			} else {
				keys = []map[string]any{makeJWK("shared-kid", &key2.PublicKey)}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	curNow := time.Now().UTC()
	provider, err := NewOIDCClient(OIDCConfig{
		Issuer:       srv.URL,
		ClientID:     "client-1",
		ClientSecret: "secret-1",
		RedirectURL:  "https://cms.example.com/callback",
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return curNow },
	})
	if err != nil {
		t.Fatalf("NewOIDCClient: %v", err)
	}

	ctx := context.Background()
	// Prime JWKS cache with key1 (kid = "shared-kid").
	nextNonce.Store("nonce-1")
	claims1, err := provider.ExchangeAndVerify(ctx, "code-1", "verifier-1", "nonce-1")
	if err != nil || claims1.Subject != "user-sub-1" {
		t.Fatalf("initial verify with key1 failed: claims=%+v err=%v", claims1, err)
	}
	if jwksHits.Load() != 1 {
		t.Fatalf("expected 1 JWKS fetch, got %d", jwksHits.Load())
	}

	// Advance clock by 35s (well inside 10m oidcCacheTTL, past 30s refresh cooldown).
	// IdP rotates key in-place under the SAME kid "shared-kid" -> ExchangeAndVerify MUST force-refresh JWKS and succeed!
	curNow = curNow.Add(35 * time.Second)
	rotated.Store(true)
	nextNonce.Store("nonce-2")
	claims2, err := provider.ExchangeAndVerify(ctx, "code-2", "verifier-2", "nonce-2")
	if err != nil || claims2.Subject != "user-sub-1" {
		t.Fatalf("expected forced JWKS refresh on key rotation under same kid to succeed, got claims=%+v err=%v", claims2, err)
	}
	if jwksHits.Load() != 2 {
		t.Fatalf("expected 2 JWKS fetches after rotation, got %d", jwksHits.Load())
	}

	// Cooldown prevents forged tokens (signed with old key1) from triggering repeated JWKS refresh storms.
	useOldKeyForToken.Store(true)
	nextNonce.Store("nonce-3")
	if _, err := provider.ExchangeAndVerify(ctx, "code-3", "verifier-3", "nonce-3"); err == nil {
		t.Fatal("expected forged token signed with old key1 to fail")
	}
	if jwksHits.Load() != 2 {
		t.Fatalf("expected JWKS refresh cooldown to prevent extra fetch, got %d fetches", jwksHits.Load())
	}
}
