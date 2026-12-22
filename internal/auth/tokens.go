package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// MinSecretKeyBytes enforces the RFC 7518 §3.2 minimum 256-bit (32-byte) key length for HS256.
	MinSecretKeyBytes = 32

	jwtIssuer                   = "overtcms"
	jwtAudienceAdmin            = "overtcms:admin"
	jwtAudienceMFA              = "overtcms:mfa"
	jwtAudienceManagedSSO       = "overtcms:managed_sso"
	jwtAudienceManagedSSORevoke = "overtcms:managed_sso_revoke"

	jwtTypAccess           = "at+jwt"
	jwtTypMFA              = "mfa+jwt"
	jwtTypManagedSSO       = "msso+jwt"
	jwtTypManagedSSORevoke = "mssorev+jwt"

	tokenUseAccess           = "access"
	tokenUseMFAChallenge     = "mfa_challenge"
	tokenUseManagedSSO       = "managed_sso"
	tokenUseManagedSSORevoke = "managed_sso_revoke" //nolint:gosec // JWT token-use claim discriminator, not a secret

	managedSSOMaxLifetime = 2 * time.Minute

	jwtClockSkewLeeway = 30 * time.Second
)

// AccessClaims are the signed JWT claims issued for authenticated human Admin sessions.
type AccessClaims struct {
	Sub           string `json:"sub"`
	OrgID         string `json:"orgId"`
	Role          string `json:"role"`
	SessionID     string `json:"sid"`
	MFAVerifiedAt int64  `json:"mfaVerifiedAt,omitempty"`
	IssuedAt      int64  `json:"iat"`
	NotBefore     int64  `json:"nbf,omitempty"`
	ExpiresAt     int64  `json:"exp"`
	TokenUse      string `json:"use"`
}

// MFAChallengeClaims are short-lived (5m) pre-auth claims returned when a user must complete 2FA.
type MFAChallengeClaims struct {
	Sub       string   `json:"sub"`
	OrgID     string   `json:"orgId"`
	Methods   []string `json:"methods"`
	JTI       string   `json:"jti,omitempty"`
	IssuedAt  int64    `json:"iat"`
	NotBefore int64    `json:"nbf,omitempty"`
	ExpiresAt int64    `json:"exp"`
	TokenUse  string   `json:"use"`
}

type accessJWTClaims struct {
	OrgID         string `json:"orgId"`
	Role          string `json:"role"`
	SessionID     string `json:"sid"`
	MFAVerifiedAt int64  `json:"mfaVerifiedAt,omitempty"`
	TokenUse      string `json:"use"`
	jwt.RegisteredClaims
}

// ManagedSSOClaims are short-lived, single-use handoff claims issued by an external control plane
// (signed with the instance's OVERTCMS_SECRET_KEY) to open the Admin UI without
// re-entering the initial admin password.
type ManagedSSOClaims struct {
	Email         string `json:"email"`
	FallbackEmail string `json:"fallbackEmail,omitempty"`
	CloudUserID   string `json:"cloudUserId,omitempty"`
	JTI           string `json:"jti"`
	IssuedAt      int64  `json:"iat"`
	NotBefore     int64  `json:"nbf,omitempty"`
	ExpiresAt     int64  `json:"exp"`
	TokenUse      string `json:"use"`
}

type managedSSOJWTClaims struct {
	Email         string `json:"email"`
	FallbackEmail string `json:"fallbackEmail,omitempty"`
	CloudUserID   string `json:"cloudUserId,omitempty"`
	TokenUse      string `json:"use"`
	jwt.RegisteredClaims
}

type mfaChallengeJWTClaims struct {
	OrgID    string   `json:"orgId"`
	Methods  []string `json:"methods"`
	TokenUse string   `json:"use"`
	jwt.RegisteredClaims
}

func deriveTokenSigningKey(secretKey []byte, purpose string) []byte {
	mac := hmac.New(sha256.New, secretKey)
	_, _ = mac.Write([]byte("overtcms-jwt-signing-key-v1:" + purpose))
	return mac.Sum(nil)
}

func deriveTokenKeyID(derivedKey []byte) string {
	sum := sha256.Sum256(derivedKey)
	return "v1-" + hex.EncodeToString(sum[:8])
}

func numericDateIfPositive(unixSec int64) *jwt.NumericDate {
	if unixSec <= 0 {
		return nil
	}
	return jwt.NewNumericDate(time.Unix(unixSec, 0).UTC())
}

func validateSigningKey(secretKey []byte) error {
	if len(secretKey) < MinSecretKeyBytes {
		return fmt.Errorf("auth: secret key must be at least %d bytes", MinSecretKeyBytes)
	}
	return nil
}

func signHS256JWTWithHeader(claims jwt.Claims, derivedKey []byte, typ string) (string, error) {
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tok.Header["typ"] = typ
	tok.Header["kid"] = deriveTokenKeyID(derivedKey)
	signed, err := tok.SignedString(derivedKey)
	if err != nil {
		return "", fmt.Errorf("auth: sign jwt: %w", err)
	}
	return signed, nil
}

func parseHS256JWTWithKeys(
	tokenString string,
	purpose string,
	expectedTyp string,
	expectedAud string,
	primaryKey []byte,
	previousKey []byte,
	now time.Time,
	dst jwt.Claims,
) error {
	if err := validateSigningKey(primaryKey); err != nil {
		return err
	}
	if len(previousKey) > 0 {
		if err := validateSigningKey(previousKey); err != nil {
			return fmt.Errorf("auth: previous key invalid: %w", err)
		}
	}

	primaryDerived := deriveTokenSigningKey(primaryKey, purpose)
	primaryKID := deriveTokenKeyID(primaryDerived)

	var previousDerived []byte
	var previousKID string
	if len(previousKey) > 0 {
		previousDerived = deriveTokenSigningKey(previousKey, purpose)
		previousKID = deriveTokenKeyID(previousDerived)
	}

	nowUTC := now.UTC()
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(jwtIssuer),
		jwt.WithAudience(expectedAud),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(jwtClockSkewLeeway),
		jwt.WithStrictDecoding(),
		jwt.WithTimeFunc(func() time.Time { return nowUTC }),
	)

	parsed, err := parser.ParseWithClaims(tokenString, dst, func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodHS256 {
			return nil, fmt.Errorf("auth: unexpected jwt alg %v", t.Header["alg"])
		}
		// RFC 7515 §4.1.11: reject any crit header since no critical extensions are supported.
		if _, hasCrit := t.Header["crit"]; hasCrit {
			return nil, errors.New("auth: unsupported jwt crit header")
		}
		// RFC 8725 §3.11: validate explicit typ header before trusting claims.
		typ, ok := t.Header["typ"].(string)
		if !ok || subtle.ConstantTimeCompare([]byte(typ), []byte(expectedTyp)) != 1 {
			return nil, fmt.Errorf("auth: unexpected jwt typ %q (want %q)", typ, expectedTyp)
		}
		kid, ok := t.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, errors.New("auth: jwt missing kid header")
		}
		if subtle.ConstantTimeCompare([]byte(kid), []byte(primaryKID)) == 1 {
			return primaryDerived, nil
		}
		if previousDerived != nil && subtle.ConstantTimeCompare([]byte(kid), []byte(previousKID)) == 1 {
			return previousDerived, nil
		}
		return nil, errors.New("auth: unknown jwt kid")
	})
	if err != nil {
		return fmt.Errorf("auth: invalid jwt: %w", err)
	}
	if !parsed.Valid {
		return errors.New("auth: jwt token is not valid")
	}
	return nil
}

// SignAccessToken signs an RFC 7519/8725 HMAC-SHA-256 JWT carrying AccessClaims using a domain-separated key.
func SignAccessToken(claims AccessClaims, secretKey []byte) (string, error) {
	if err := validateSigningKey(secretKey); err != nil {
		return "", err
	}
	nbf := claims.NotBefore
	if nbf <= 0 && claims.IssuedAt > 0 {
		nbf = claims.IssuedAt
	}
	wire := accessJWTClaims{
		OrgID:         claims.OrgID,
		Role:          claims.Role,
		SessionID:     claims.SessionID,
		MFAVerifiedAt: claims.MFAVerifiedAt,
		TokenUse:      tokenUseAccess,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Subject:   claims.Sub,
			Audience:  jwt.ClaimStrings{jwtAudienceAdmin},
			IssuedAt:  numericDateIfPositive(claims.IssuedAt),
			NotBefore: numericDateIfPositive(nbf),
			ExpiresAt: numericDateIfPositive(claims.ExpiresAt),
		},
	}
	return signHS256JWTWithHeader(wire, deriveTokenSigningKey(secretKey, tokenUseAccess), jwtTypAccess)
}

// ParseAccessToken verifies an HMAC-SHA-256 access JWT signature, RFC 7519/8725 headers/claims, and strict expiration.
func ParseAccessToken(token string, secretKey []byte, now time.Time) (*AccessClaims, error) {
	return ParseAccessTokenWithKeys(token, secretKey, nil, now)
}

// ParseAccessTokenWithKeys verifies an access JWT against primaryKey or previousKey (zero-downtime key rotation).
func ParseAccessTokenWithKeys(token string, primaryKey, previousKey []byte, now time.Time) (*AccessClaims, error) {
	var wire accessJWTClaims
	if err := parseHS256JWTWithKeys(token, tokenUseAccess, jwtTypAccess, jwtAudienceAdmin, primaryKey, previousKey, now, &wire); err != nil {
		return nil, err
	}
	if wire.TokenUse != tokenUseAccess {
		return nil, errors.New("auth: token is not an access token")
	}
	if wire.Subject == "" || wire.SessionID == "" {
		return nil, errors.New("auth: access token missing required claims")
	}
	if wire.ExpiresAt == nil || wire.ExpiresAt.Unix() <= now.UTC().Unix() {
		return nil, errors.New("auth: access token expired")
	}
	out := &AccessClaims{
		Sub:           wire.Subject,
		OrgID:         wire.OrgID,
		Role:          wire.Role,
		SessionID:     wire.SessionID,
		MFAVerifiedAt: wire.MFAVerifiedAt,
		ExpiresAt:     wire.ExpiresAt.Unix(),
		TokenUse:      wire.TokenUse,
	}
	if wire.IssuedAt != nil {
		out.IssuedAt = wire.IssuedAt.Unix()
	}
	if wire.NotBefore != nil {
		out.NotBefore = wire.NotBefore.Unix()
	}
	return out, nil
}

// SignMFAChallengeToken signs a short-lived pre-auth MFA challenge JWT using a domain-separated key.
func SignMFAChallengeToken(claims MFAChallengeClaims, secretKey []byte) (string, error) {
	if err := validateSigningKey(secretKey); err != nil {
		return "", err
	}
	nbf := claims.NotBefore
	if nbf <= 0 && claims.IssuedAt > 0 {
		nbf = claims.IssuedAt
	}
	wire := mfaChallengeJWTClaims{
		OrgID:    claims.OrgID,
		Methods:  claims.Methods,
		TokenUse: tokenUseMFAChallenge,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Subject:   claims.Sub,
			Audience:  jwt.ClaimStrings{jwtAudienceMFA},
			ID:        claims.JTI,
			IssuedAt:  numericDateIfPositive(claims.IssuedAt),
			NotBefore: numericDateIfPositive(nbf),
			ExpiresAt: numericDateIfPositive(claims.ExpiresAt),
		},
	}
	return signHS256JWTWithHeader(wire, deriveTokenSigningKey(secretKey, tokenUseMFAChallenge), jwtTypMFA)
}

// ParseMFAChallengeToken verifies an MFA challenge JWT.
func ParseMFAChallengeToken(token string, secretKey []byte, now time.Time) (*MFAChallengeClaims, error) {
	return ParseMFAChallengeTokenWithKeys(token, secretKey, nil, now)
}

// ParseMFAChallengeTokenWithKeys verifies an MFA challenge JWT against primaryKey or previousKey (zero-downtime key rotation).
func ParseMFAChallengeTokenWithKeys(token string, primaryKey, previousKey []byte, now time.Time) (*MFAChallengeClaims, error) {
	var wire mfaChallengeJWTClaims
	if err := parseHS256JWTWithKeys(token, tokenUseMFAChallenge, jwtTypMFA, jwtAudienceMFA, primaryKey, previousKey, now, &wire); err != nil {
		return nil, err
	}
	if wire.TokenUse != tokenUseMFAChallenge {
		return nil, errors.New("auth: token is not an mfa challenge token")
	}
	if wire.Subject == "" {
		return nil, errors.New("auth: mfa challenge token missing subject")
	}
	if wire.ExpiresAt == nil || wire.ExpiresAt.Unix() <= now.UTC().Unix() {
		return nil, errors.New("auth: mfa challenge token expired")
	}
	out := &MFAChallengeClaims{
		Sub:       wire.Subject,
		OrgID:     wire.OrgID,
		Methods:   wire.Methods,
		JTI:       wire.ID,
		ExpiresAt: wire.ExpiresAt.Unix(),
		TokenUse:  wire.TokenUse,
	}
	if wire.IssuedAt != nil {
		out.IssuedAt = wire.IssuedAt.Unix()
	}
	if wire.NotBefore != nil {
		out.NotBefore = wire.NotBefore.Unix()
	}
	return out, nil
}

// SignManagedSSOToken signs a short-lived single-use Managed Cloud SSO handoff JWT.
func SignManagedSSOToken(claims ManagedSSOClaims, secretKey []byte) (string, error) {
	if err := validateSigningKey(secretKey); err != nil {
		return "", err
	}
	if claims.Email == "" || claims.JTI == "" {
		return "", errors.New("auth: managed sso token requires email and jti")
	}
	nbf := claims.NotBefore
	if nbf <= 0 && claims.IssuedAt > 0 {
		nbf = claims.IssuedAt
	}
	wire := managedSSOJWTClaims{
		Email:         claims.Email,
		FallbackEmail: claims.FallbackEmail,
		CloudUserID:   claims.CloudUserID,
		TokenUse:      tokenUseManagedSSO,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Subject:   claims.Email,
			Audience:  jwt.ClaimStrings{jwtAudienceManagedSSO},
			ID:        claims.JTI,
			IssuedAt:  numericDateIfPositive(claims.IssuedAt),
			NotBefore: numericDateIfPositive(nbf),
			ExpiresAt: numericDateIfPositive(claims.ExpiresAt),
		},
	}
	return signHS256JWTWithHeader(wire, deriveTokenSigningKey(secretKey, tokenUseManagedSSO), jwtTypManagedSSO)
}

// ParseManagedSSOTokenWithKeys verifies a Managed Cloud SSO handoff JWT against primaryKey or previousKey.
func ParseManagedSSOTokenWithKeys(token string, primaryKey, previousKey []byte, now time.Time) (*ManagedSSOClaims, error) {
	var wire managedSSOJWTClaims
	if err := parseHS256JWTWithKeys(token, tokenUseManagedSSO, jwtTypManagedSSO, jwtAudienceManagedSSO, primaryKey, previousKey, now, &wire); err != nil {
		return nil, err
	}
	if wire.TokenUse != tokenUseManagedSSO {
		return nil, errors.New("auth: token is not a managed sso token")
	}
	if wire.Email == "" || wire.ID == "" {
		return nil, errors.New("auth: managed sso token missing required claims")
	}
	if wire.ExpiresAt == nil || wire.ExpiresAt.Unix() <= now.UTC().Unix() {
		return nil, errors.New("auth: managed sso token expired")
	}
	if wire.IssuedAt == nil {
		return nil, errors.New("auth: managed sso token missing iat")
	}
	lifetime := wire.ExpiresAt.Sub(wire.IssuedAt.Time)
	if lifetime <= 0 || lifetime > managedSSOMaxLifetime {
		return nil, errors.New("auth: managed sso token lifetime out of bounds")
	}
	out := &ManagedSSOClaims{
		Email:         wire.Email,
		FallbackEmail: wire.FallbackEmail,
		CloudUserID:   wire.CloudUserID,
		JTI:           wire.ID,
		IssuedAt:      wire.IssuedAt.Unix(),
		ExpiresAt:     wire.ExpiresAt.Unix(),
		TokenUse:      wire.TokenUse,
	}
	if wire.NotBefore != nil {
		out.NotBefore = wire.NotBefore.Unix()
	}
	return out, nil
}

// SignManagedSSORevokeToken signs a short-lived single-use HS256 JWT authorizing revocation
// of all managed-SSO sessions scoped to a specific external control-plane user.
func SignManagedSSORevokeToken(claims ManagedSSOClaims, secretKey []byte) (string, error) {
	if err := validateSigningKey(secretKey); err != nil {
		return "", err
	}
	if (strings.TrimSpace(claims.CloudUserID) == "" && strings.TrimSpace(claims.Email) == "") || claims.JTI == "" {
		return "", errors.New("auth: managed sso revoke token requires cloudUserId or email, and jti")
	}
	nbf := claims.NotBefore
	if nbf <= 0 && claims.IssuedAt > 0 {
		nbf = claims.IssuedAt
	}
	sub := claims.CloudUserID
	if sub == "" {
		sub = claims.Email
	}
	wire := managedSSOJWTClaims{
		Email:       claims.Email,
		CloudUserID: claims.CloudUserID,
		TokenUse:    tokenUseManagedSSORevoke,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Subject:   sub,
			Audience:  jwt.ClaimStrings{jwtAudienceManagedSSORevoke},
			ID:        claims.JTI,
			IssuedAt:  numericDateIfPositive(claims.IssuedAt),
			NotBefore: numericDateIfPositive(nbf),
			ExpiresAt: numericDateIfPositive(claims.ExpiresAt),
		},
	}
	return signHS256JWTWithHeader(wire, deriveTokenSigningKey(secretKey, tokenUseManagedSSORevoke), jwtTypManagedSSORevoke)
}

// ParseManagedSSORevokeTokenWithKeys validates a managed-SSO revocation JWT against primaryKey or previousKey.
func ParseManagedSSORevokeTokenWithKeys(token string, primaryKey, previousKey []byte, now time.Time) (*ManagedSSOClaims, error) {
	var wire managedSSOJWTClaims
	if err := parseHS256JWTWithKeys(token, tokenUseManagedSSORevoke, jwtTypManagedSSORevoke, jwtAudienceManagedSSORevoke, primaryKey, previousKey, now, &wire); err != nil {
		return nil, err
	}
	if wire.TokenUse != tokenUseManagedSSORevoke {
		return nil, errors.New("auth: token is not a managed sso revoke token")
	}
	if (strings.TrimSpace(wire.CloudUserID) == "" && strings.TrimSpace(wire.Email) == "") || wire.ID == "" {
		return nil, errors.New("auth: managed sso revoke token missing required claims")
	}
	if wire.ExpiresAt == nil || wire.ExpiresAt.Unix() <= now.UTC().Unix() {
		return nil, errors.New("auth: managed sso revoke token expired")
	}
	if wire.IssuedAt == nil {
		return nil, errors.New("auth: managed sso revoke token missing iat")
	}
	lifetime := wire.ExpiresAt.Sub(wire.IssuedAt.Time)
	if lifetime <= 0 || lifetime > managedSSOMaxLifetime {
		return nil, errors.New("auth: managed sso revoke token lifetime out of bounds")
	}
	out := &ManagedSSOClaims{
		Email:       wire.Email,
		CloudUserID: wire.CloudUserID,
		JTI:         wire.ID,
		IssuedAt:    wire.IssuedAt.Unix(),
		ExpiresAt:   wire.ExpiresAt.Unix(),
		TokenUse:    wire.TokenUse,
	}
	if wire.NotBefore != nil {
		out.NotBefore = wire.NotBefore.Unix()
	}
	return out, nil
}

// GenerateOpaqueToken creates a 32-byte cryptographically random URL-safe opaque token
// (used for refresh tokens and invitation tokens) along with its SHA-256 hex digest.
func GenerateOpaqueToken() (plaintext string, sha256Hex string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("auth: generate opaque token: %w", err)
	}
	plaintext = base64.RawURLEncoding.EncodeToString(b)
	return plaintext, HashOpaqueToken(plaintext), nil
}

// HashOpaqueToken computes the hex-encoded SHA-256 hash of an opaque token for storage.
func HashOpaqueToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// VerifyOpaqueTokenHash compares the SHA-256 hash of plaintext with storedHash in constant time.
func VerifyOpaqueTokenHash(plaintext, storedHash string) bool {
	if plaintext == "" || storedHash == "" {
		return false
	}
	computed := HashOpaqueToken(plaintext)
	return subtle.ConstantTimeCompare([]byte(computed), []byte(storedHash)) == 1
}
