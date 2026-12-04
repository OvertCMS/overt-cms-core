package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"

	"github.com/OvertCMS/overt-cms-core/internal/media"
)

const (
	oidcCacheTTL          = 10 * time.Minute
	oidcJWKSRefreshMinGap = 30 * time.Second
	oidcMaxResponseBytes  = 1 << 20
)

var oidcSupportedSigningAlgs = []string{
	oidc.RS256,
	oidc.RS384,
	oidc.RS512,
	oidc.ES256,
	oidc.ES384,
	oidc.ES512,
	oidc.PS256,
	oidc.PS384,
	oidc.PS512,
	oidc.EdDSA,
}

var oidcSupportedJoseAlgs = []jose.SignatureAlgorithm{
	jose.RS256,
	jose.RS384,
	jose.RS512,
	jose.ES256,
	jose.ES384,
	jose.ES512,
	jose.PS256,
	jose.PS384,
	jose.PS512,
	jose.EdDSA,
}

// OIDCConfig configures the pure-Go OIDC Relying Party client.
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	HTTPClient   *http.Client
	Now          func() time.Time
}

// OIDCDiscoveryDocument represents the subset of /.well-known/openid-configuration needed for Auth Code + PKCE.
type OIDCDiscoveryDocument struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// OIDCIdentity holds verified user claims extracted from an OIDC ID token.
type OIDCIdentity struct {
	Subject       string
	Email         string
	Name          string
	EmailVerified bool
}

// OIDCClient performs pure-Go OIDC Discovery, PKCE S256 authorization URL generation,
// authorization-code token exchange, and multi-algorithm JWKS ID token verification
// backed by github.com/coreos/go-oidc/v3 and golang.org/x/oauth2.
type OIDCClient struct {
	cfg           OIDCConfig
	issuerIsHTTPS bool
	httpClient    *http.Client
	now           func() time.Time

	mu                 sync.RWMutex
	provider           *oidc.Provider
	discovery          *OIDCDiscoveryDocument
	discoveryFetchedAt time.Time
	jwks               []jose.JSONWebKey
	jwksURI            string
	jwksFetchedAt      time.Time
}

// NewOIDCClient constructs a new OIDCClient.
func NewOIDCClient(cfg OIDCConfig) (*OIDCClient, error) {
	cfg.Issuer = strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/")
	if cfg.Issuer == "" || strings.TrimSpace(cfg.ClientID) == "" || strings.TrimSpace(cfg.RedirectURL) == "" {
		return nil, errors.New("auth: oidc issuer, clientId, and redirectUrl are required")
	}
	parsedIssuer, err := url.Parse(cfg.Issuer)
	if err != nil || parsedIssuer.Host == "" || (parsedIssuer.Scheme != "https" && parsedIssuer.Scheme != "http") {
		return nil, fmt.Errorf("auth: invalid oidc issuer %q", cfg.Issuer)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = newSSRFSafeOIDCHTTPClient()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &OIDCClient{
		cfg:           cfg,
		issuerIsHTTPS: strings.EqualFold(parsedIssuer.Scheme, "https"),
		httpClient:    client,
		now:           nowFn,
	}, nil
}

func newSSRFSafeOIDCHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("auth: invalid oidc dial address %q", addr)
			}
			if parsedAddr, err := netip.ParseAddr(host); err == nil {
				if parsedAddr.Zone() != "" || !media.IsPublicIP(parsedAddr.AsSlice()) {
					return nil, errors.New("auth: oidc target IP is not publicly routable")
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(parsedAddr.String(), port))
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("auth: oidc dns lookup failed: %w", err)
			}
			if len(ips) == 0 {
				return nil, errors.New("auth: oidc dns returned no addresses")
			}
			for _, ipAddr := range ips {
				if ipAddr.Zone != "" || !media.IsPublicIP(ipAddr.IP) {
					return nil, errors.New("auth: oidc host resolved to a disallowed IP address")
				}
			}
			var lastErr error
			for _, ipAddr := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// CloseIdleConnections closes any idle connections on the OIDC client's HTTP transport.
func (c *OIDCClient) CloseIdleConnections() {
	if c == nil || c.httpClient == nil {
		return
	}
	c.httpClient.CloseIdleConnections()
}

func (c *OIDCClient) validateEndpointURL(name, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("auth: oidc discovery missing %s", name)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("auth: oidc discovery invalid %s %q", name, raw)
	}
	if c.issuerIsHTTPS {
		if !strings.EqualFold(u.Scheme, "https") {
			return fmt.Errorf("auth: oidc %s must use https when issuer is https", name)
		}
		return nil
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("auth: oidc %s has unsupported scheme %q", name, u.Scheme)
	}
	return nil
}

// GeneratePKCE produces a random PKCE code_verifier and its S256 code_challenge.
func GeneratePKCE() (verifier, challenge string, err error) {
	verifier = oauth2.GenerateVerifier()
	challenge = oauth2.S256ChallengeFromVerifier(verifier)
	return verifier, challenge, nil
}

// GenerateState produces a 32-byte cryptographically random URL-safe OIDC CSRF state parameter.
func GenerateState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: generate oidc state: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Discover fetches and caches (10m TTL) the provider's /.well-known/openid-configuration document.
func (c *OIDCClient) Discover(ctx context.Context) (*OIDCDiscoveryDocument, error) {
	_, doc, err := c.discoverProvider(ctx)
	if err != nil {
		return nil, err
	}
	return doc, nil
}

func (c *OIDCClient) discoverProvider(ctx context.Context) (*oidc.Provider, *OIDCDiscoveryDocument, error) {
	now := c.now().UTC()
	c.mu.RLock()
	if c.provider != nil && c.discovery != nil && now.Sub(c.discoveryFetchedAt) < oidcCacheTTL {
		provider := c.provider
		doc := *c.discovery
		c.mu.RUnlock()
		return provider, &doc, nil
	}
	c.mu.RUnlock()

	oidcCtx := oidc.ClientContext(ctx, c.httpClient)
	provider, err := oidc.NewProvider(oidcCtx, c.cfg.Issuer)
	if err != nil {
		return nil, nil, fmt.Errorf("auth: oidc discovery failed: %w", err)
	}

	var doc OIDCDiscoveryDocument
	if err := provider.Claims(&doc); err != nil {
		return nil, nil, fmt.Errorf("auth: decode oidc discovery: %w", err)
	}
	doc.Issuer = strings.TrimRight(strings.TrimSpace(doc.Issuer), "/")
	if doc.Issuer != c.cfg.Issuer {
		return nil, nil, fmt.Errorf("auth: oidc discovery issuer mismatch %q (want %q)", doc.Issuer, c.cfg.Issuer)
	}
	if err := c.validateEndpointURL("authorization_endpoint", doc.AuthorizationEndpoint); err != nil {
		return nil, nil, err
	}
	if err := c.validateEndpointURL("token_endpoint", doc.TokenEndpoint); err != nil {
		return nil, nil, err
	}
	if err := c.validateEndpointURL("jwks_uri", doc.JWKSURI); err != nil {
		return nil, nil, err
	}

	c.mu.Lock()
	c.provider = provider
	c.discovery = &doc
	c.discoveryFetchedAt = c.now().UTC()
	c.mu.Unlock()

	docCopy := doc
	return provider, &docCopy, nil
}

func (c *OIDCClient) oauth2Config(provider *oidc.Provider) oauth2.Config {
	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInParams
	return oauth2.Config{
		ClientID:     c.cfg.ClientID,
		ClientSecret: c.cfg.ClientSecret,
		Endpoint:     endpoint,
		RedirectURL:  c.cfg.RedirectURL,
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}
}

// BuildAuthURL constructs the OIDC authorization redirect URL with PKCE S256, state, and nonce.
func (c *OIDCClient) BuildAuthURL(ctx context.Context, state, nonce, codeChallenge string) (string, error) {
	provider, _, err := c.discoverProvider(ctx)
	if err != nil {
		return "", err
	}
	oauthCfg := c.oauth2Config(provider)
	return oauthCfg.AuthCodeURL(
		state,
		oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	), nil
}

// AuthorizationURL is an alias for BuildAuthURL constructing the OIDC authorization redirect URL
// with PKCE S256, state, and nonce.
func (c *OIDCClient) AuthorizationURL(ctx context.Context, state, nonce, codeChallenge string) (string, error) {
	return c.BuildAuthURL(ctx, state, nonce, codeChallenge)
}

// ExchangeAndVerify exchanges an authorization code using PKCE codeVerifier, fetches the provider's
// JWKS (with 10m cache TTL and 30s anti-storm rotation refresh cooldown), verifies the ID token
// signature across RS256/RS384/RS512/ES256/ES384/ES512/PS256/PS384/PS512/EdDSA, and validates
// iss, aud, azp, exp, nbf, nonce, and sub claims.
func (c *OIDCClient) ExchangeAndVerify(ctx context.Context, code, codeVerifier, expectedNonce string) (*OIDCIdentity, error) {
	if strings.TrimSpace(code) == "" {
		return nil, errors.New("auth: oidc authorization code is required")
	}
	if strings.TrimSpace(codeVerifier) == "" {
		return nil, errors.New("auth: oidc pkce code_verifier is required")
	}
	if strings.TrimSpace(expectedNonce) == "" {
		return nil, errors.New("auth: oidc expected nonce is required")
	}

	provider, doc, err := c.discoverProvider(ctx)
	if err != nil {
		return nil, err
	}

	oauthCfg := c.oauth2Config(provider)
	exchangeCtx := oidc.ClientContext(ctx, c.tokenExchangeHTTPClient())
	tok, err := oauthCfg.Exchange(exchangeCtx, code, oauth2.VerifierOption(codeVerifier))
	if err != nil {
		return nil, fmt.Errorf("auth: oidc token exchange failed: %w", err)
	}

	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || strings.TrimSpace(rawIDToken) == "" {
		return nil, errors.New("auth: oidc token response missing id_token")
	}

	keySet := &oidcCachedKeySet{
		client:  c,
		jwksURI: doc.JWKSURI,
	}
	verifier := oidc.NewVerifier(c.cfg.Issuer, keySet, &oidc.Config{
		ClientID:             c.cfg.ClientID,
		SupportedSigningAlgs: oidcSupportedSigningAlgs,
		Now:                  func() time.Time { return c.now().UTC() },
	})

	idToken, err := verifier.Verify(oidc.ClientContext(ctx, c.httpClient), rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("auth: oidc id_token verification failed: %w", err)
	}

	nowUnix := c.now().UTC().Unix()
	if idToken.Expiry.UTC().Unix() <= nowUnix {
		return nil, errors.New("auth: oidc id_token is expired")
	}

	var claims struct {
		Azp           string `json:"azp"`
		Nbf           *int64 `json:"nbf"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("auth: parse id_token claims: %w", err)
	}

	// Enforce strict nbf without go-oidc's 5-minute default nbf leeway.
	if claims.Nbf != nil && *claims.Nbf > nowUnix {
		return nil, errors.New("auth: oidc id_token is not yet valid (nbf)")
	}

	// OIDC Core §3.1.3.7 rules 4 & 5: validate azp when multi-audience or explicitly present.
	if len(idToken.Audience) > 1 {
		if subtle.ConstantTimeCompare([]byte(claims.Azp), []byte(c.cfg.ClientID)) != 1 {
			return nil, errors.New("auth: oidc multi-audience id_token azp must match client_id")
		}
	} else if claims.Azp != "" {
		if subtle.ConstantTimeCompare([]byte(claims.Azp), []byte(c.cfg.ClientID)) != 1 {
			return nil, errors.New("auth: oidc id_token azp does not match client_id")
		}
	}

	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(expectedNonce)) != 1 {
		return nil, errors.New("auth: oidc id_token nonce mismatch")
	}
	if strings.TrimSpace(idToken.Subject) == "" {
		return nil, errors.New("auth: oidc id_token missing sub claim")
	}

	return &OIDCIdentity{
		Subject:       idToken.Subject,
		Email:         strings.ToLower(strings.TrimSpace(claims.Email)),
		Name:          strings.TrimSpace(claims.Name),
		EmailVerified: claims.EmailVerified,
	}, nil
}

// tokenExchangeHTTPClient returns an http.Client delegating to c.httpClient that caps response
// sizes and normalizes ID-token-only JSON responses for golang.org/x/oauth2.Config.Exchange.
func (c *OIDCClient) tokenExchangeHTTPClient() *http.Client {
	base := c.httpClient
	if base == nil {
		base = newSSRFSafeOIDCHTTPClient()
	}
	return &http.Client{
		Timeout:       base.Timeout,
		CheckRedirect: base.CheckRedirect,
		Jar:           base.Jar,
		Transport:     &oidcTokenNormalizingRoundTripper{base: base.Transport},
	}
}

type oidcTokenNormalizingRoundTripper struct {
	base http.RoundTripper
}

func (rt *oidcTokenNormalizingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || resp.Body == nil {
		return resp, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxResponseBytes))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}

	// Only normalize JSON objects containing id_token so oauth2.Config.Exchange handles
	// OIDC-only responses that omit access_token or Content-Type: application/json.
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var obj map[string]any
		if json.Unmarshal(trimmed, &obj) == nil {
			if idTok, ok := obj["id_token"].(string); ok && strings.TrimSpace(idTok) != "" {
				if at, _ := obj["access_token"].(string); strings.TrimSpace(at) == "" {
					obj["access_token"] = "oidc-id-token-only"
					if marshaled, mErr := json.Marshal(obj); mErr == nil {
						body = marshaled
					}
				}
				resp.Header = resp.Header.Clone()
				resp.Header.Set("Content-Type", "application/json")
			}
		}
	}

	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	return resp, nil
}

// oidcCachedKeySet implements oidc.KeySet with 10m cache TTL, 30s anti-storm rotation refresh
// cooldown, strict kid/alg/use filtering, and weak RSA / off-curve EC key rejection.
type oidcCachedKeySet struct {
	client  *OIDCClient
	jwksURI string
}

func (ks *oidcCachedKeySet) VerifySignature(ctx context.Context, rawJWT string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(rawJWT, oidcSupportedJoseAlgs)
	if err != nil {
		return nil, fmt.Errorf("auth: parse oidc id_token jws: %w", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, errors.New("auth: oidc id_token must contain exactly one signature")
	}

	keys, fromCache, err := ks.client.fetchJWKS(ctx, ks.jwksURI, false)
	if err != nil {
		return nil, err
	}
	if payload, ok := verifyJWSWithKeys(jws, keys); ok {
		return payload, nil
	}

	if fromCache {
		// Force a cooldown-throttled JWKS refresh once in case the IdP rotated signing keys under the same kid.
		refreshed, stillCached, rErr := ks.client.fetchJWKS(ctx, ks.jwksURI, true)
		if rErr == nil && !stillCached {
			if payload, ok := verifyJWSWithKeys(jws, refreshed); ok {
				return payload, nil
			}
		}
	}
	return nil, errOIDCSignatureFailed
}

var errOIDCSignatureFailed = errors.New("auth: oidc id_token signature verification failed")

func (c *OIDCClient) fetchJWKS(ctx context.Context, jwksURI string, forceRefresh bool) ([]jose.JSONWebKey, bool, error) {
	now := c.now().UTC()
	c.mu.RLock()
	if c.jwks != nil && c.jwksURI == jwksURI {
		age := now.Sub(c.jwksFetchedAt)
		if (!forceRefresh && age < oidcCacheTTL) || (forceRefresh && age < oidcJWKSRefreshMinGap) {
			keysCopy := make([]jose.JSONWebKey, len(c.jwks))
			copy(keysCopy, c.jwks)
			c.mu.RUnlock()
			return keysCopy, true, nil
		}
	}
	c.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, false, fmt.Errorf("auth: build jwks request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("auth: fetch jwks: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, false, fmt.Errorf("auth: jwks endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxResponseBytes))
	if err != nil {
		return nil, false, fmt.Errorf("auth: read jwks: %w", err)
	}

	// Unmarshal each JWK individually so one malformed or off-curve key in the set
	// cannot poison verification for other valid keys.
	var rawSet struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &rawSet); err != nil {
		return nil, false, fmt.Errorf("auth: decode jwks: %w", err)
	}
	parsedKeys := make([]jose.JSONWebKey, 0, len(rawSet.Keys))
	for _, rawKey := range rawSet.Keys {
		var k jose.JSONWebKey
		if err := json.Unmarshal(rawKey, &k); err != nil {
			continue
		}
		if !k.Valid() || !isStrongJWKPublicKey(k.Key) {
			continue
		}
		parsedKeys = append(parsedKeys, k)
	}

	c.mu.Lock()
	c.jwks = parsedKeys
	c.jwksURI = jwksURI
	c.jwksFetchedAt = c.now().UTC()
	c.mu.Unlock()

	out := make([]jose.JSONWebKey, len(parsedKeys))
	copy(out, parsedKeys)
	return out, false, nil
}

func verifyJWSWithKeys(jws *jose.JSONWebSignature, keys []jose.JSONWebKey) ([]byte, bool) {
	sig := jws.Signatures[0]
	headerKid := sig.Header.KeyID
	headerAlg := sig.Header.Algorithm

	for i := range keys {
		k := &keys[i]
		if headerKid != "" && k.KeyID != headerKid {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.Algorithm != "" && k.Algorithm != headerAlg {
			continue
		}
		if !isStrongJWKPublicKey(k.Key) {
			continue
		}
		payload, err := jws.Verify(k)
		if err == nil {
			return payload, true
		}
	}
	return nil, false
}

func isStrongJWKPublicKey(pub any) bool {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil || k.N.BitLen() < 2048 {
			return false
		}
		if k.E < 65537 || k.E > math.MaxInt32 || k.E%2 == 0 {
			return false
		}
		return true
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return false
		}
		_, err := k.Bytes()
		return err == nil
	case ed25519.PublicKey:
		return len(k) == ed25519.PublicKeySize
	default:
		return false
	}
}
