package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	ManagedBridgeIssuer   = "overtcms-managed-bridge"
	ManagedBridgeMaxTTL   = 120 * time.Second
	SelfHostedMCPIssuer   = "overtcms-selfhosted-mcp"
	SelfHostedMCPPrefix   = "ovt_mcp_" //nolint:gosec // token prefix constant, not a credential
	bridgeClockSkewLeeway = 10 * time.Second
)

// ManagedBridgeClaims represents a short-lived (<=60s) delegated per-user JWT minted by
// an external OAuth gateway or managed control plane when forwarding an authenticated MCP tool call.
type ManagedBridgeClaims struct {
	Issuer   string   `json:"iss"`
	Audience string   `json:"aud"`
	Subject  string   `json:"sub"`
	Email    string   `json:"email"`
	Client   string   `json:"client"`
	Scopes   []string `json:"scopes"`
	IssuedAt int64    `json:"iat"`
	Expires  int64    `json:"exp"`
}

// SelfHostedMCPClaims represents an OAuth 2.1 access token minted by Core's opt-in self-hosted MCP OAuth server.
type SelfHostedMCPClaims struct {
	Issuer   string   `json:"iss"`
	Audience string   `json:"aud"`
	Subject  string   `json:"sub"`
	Email    string   `json:"email"`
	Client   string   `json:"client"`
	GrantID  string   `json:"jti"`
	Scopes   []string `json:"scopes"`
	IssuedAt int64    `json:"iat"`
	Expires  int64    `json:"exp"`
}

// SignManagedBridgeToken signs a short-lived HS256 delegated bridge JWT.
func SignManagedBridgeToken(claims ManagedBridgeClaims, secret []byte, now time.Time) (string, error) {
	if len(secret) < 16 {
		return "", errors.New("auth: bridge secret must be at least 16 bytes")
	}
	if claims.Issuer == "" {
		claims.Issuer = ManagedBridgeIssuer
	}
	if claims.IssuedAt == 0 {
		claims.IssuedAt = now.UTC().Unix()
	}
	if claims.Expires == 0 {
		claims.Expires = now.UTC().Add(60 * time.Second).Unix()
	}
	return signHS256JWT(claims, secret)
}

// VerifyManagedBridgeToken verifies an HS256 delegated bridge JWT and enforces issuer,
// optional project audience, expiry, and maximum 120-second token lifetime.
func VerifyManagedBridgeToken(token string, secret []byte, expectedProjectID string, now time.Time) (*ManagedBridgeClaims, error) {
	if len(secret) < 16 {
		return nil, errors.New("auth: bridge auth disabled")
	}
	var claims ManagedBridgeClaims
	if err := verifyHS256JWT(strings.TrimSpace(token), secret, &claims); err != nil {
		return nil, err
	}
	if claims.Issuer != ManagedBridgeIssuer {
		return nil, errors.New("auth: invalid bridge token issuer")
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return nil, errors.New("auth: missing bridge token subject")
	}
	if expectedProjectID != "" && claims.Audience != "project:"+expectedProjectID {
		return nil, errors.New("auth: bridge token audience mismatch")
	}
	nowUnix := now.UTC().Unix()
	leeway := int64(bridgeClockSkewLeeway.Seconds())
	if claims.Expires <= 0 || nowUnix > claims.Expires+leeway {
		return nil, errors.New("auth: bridge token expired")
	}
	if claims.IssuedAt > 0 && claims.IssuedAt > nowUnix+leeway {
		return nil, errors.New("auth: bridge token issued in the future")
	}
	if claims.IssuedAt > 0 && (claims.Expires-claims.IssuedAt) > int64(ManagedBridgeMaxTTL.Seconds()) {
		return nil, errors.New("auth: bridge token lifetime exceeds maximum allowed duration")
	}
	return &claims, nil
}

// IsSelfHostedMCPToken reports whether a bearer token has the self-hosted MCP OAuth prefix.
func IsSelfHostedMCPToken(token string) bool {
	return strings.HasPrefix(token, SelfHostedMCPPrefix)
}

// SignSelfHostedMCPToken mints an ovt_mcp_-prefixed HS256 OAuth access token.
func SignSelfHostedMCPToken(claims SelfHostedMCPClaims, secret []byte, now time.Time) (string, error) {
	if len(secret) < 16 {
		return "", errors.New("auth: secret key must be at least 16 bytes")
	}
	if claims.Issuer == "" {
		claims.Issuer = SelfHostedMCPIssuer
	}
	if claims.IssuedAt == 0 {
		claims.IssuedAt = now.UTC().Unix()
	}
	if claims.Expires == 0 {
		claims.Expires = now.UTC().Add(time.Hour).Unix()
	}
	jwtStr, err := signHS256JWT(claims, secret)
	if err != nil {
		return "", err
	}
	return SelfHostedMCPPrefix + jwtStr, nil
}

// VerifySelfHostedMCPToken validates an ovt_mcp_-prefixed OAuth access token.
func VerifySelfHostedMCPToken(token string, secret []byte, expectedResource string, now time.Time) (*SelfHostedMCPClaims, error) {
	if !IsSelfHostedMCPToken(token) {
		return nil, errors.New("auth: not a self-hosted MCP token")
	}
	raw := strings.TrimPrefix(token, SelfHostedMCPPrefix)
	var claims SelfHostedMCPClaims
	if err := verifyHS256JWT(raw, secret, &claims); err != nil {
		return nil, err
	}
	if claims.Issuer != SelfHostedMCPIssuer {
		return nil, errors.New("auth: invalid MCP token issuer")
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return nil, errors.New("auth: missing MCP token subject")
	}
	if expectedResource != "" && claims.Audience != "" {
		if strings.TrimRight(claims.Audience, "/") != strings.TrimRight(expectedResource, "/") {
			return nil, errors.New("auth: MCP token audience mismatch")
		}
	}
	nowUnix := now.UTC().Unix()
	leeway := int64(bridgeClockSkewLeeway.Seconds())
	if claims.Expires <= 0 || nowUnix > claims.Expires+leeway {
		return nil, errors.New("auth: MCP token expired")
	}
	return &claims, nil
}

func signHS256JWT(payload any, secret []byte) (string, error) {
	hdrJSON := `{"alg":"HS256","typ":"JWT"}`
	payJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	hEnc := base64.RawURLEncoding.EncodeToString([]byte(hdrJSON))
	pEnc := base64.RawURLEncoding.EncodeToString(payJSON)
	signingInput := hEnc + "." + pEnc
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

func verifyHS256JWT(token string, secret []byte, out any) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("auth: malformed JWT")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("auth: invalid JWT header encoding")
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "HS256" {
		return errors.New("auth: unsupported JWT algorithm")
	}
	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(signingInput))
	expectedSig := mac.Sum(nil)
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(gotSig, expectedSig) {
		return errors.New("auth: invalid JWT signature")
	}
	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("auth: invalid JWT payload encoding")
	}
	if err := json.Unmarshal(payBytes, out); err != nil {
		return errors.New("auth: invalid JWT payload JSON")
	}
	return nil
}
