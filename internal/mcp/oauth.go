package mcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

const (
	maxSHClients    = 1024
	maxSHCodes      = 2048
	maxSHGrants     = 4096
	maxSHRefreshes  = 8192
	oauthCSRFCookie = "overtcms_oauth_csrf" //nolint:gosec // CSRF cookie name constant, not a credential
)

// SelfHostedOAuth provides opt-in single-instance OAuth 2.1 (PKCE S256, RFC 9728, RFC 8414,
// RFC 7591 DCR, CIMD, and RFC 7009 revocation) for self-hosted OvertCMS Core /mcp deployments.
type SelfHostedOAuth struct {
	engine     *core.Engine
	httpClient *http.Client

	mu        sync.Mutex
	clients   map[string]*shOAuthClient
	codes     map[string]*shAuthCode
	grants    map[string]*shGrant
	refreshes map[string]*shRefreshToken
}

type shOAuthClient struct {
	ClientID     string
	ClientName   string
	RedirectURIs []string
	SecretHash   string
	ExpiresAt    time.Time
}

type shAuthCode struct {
	ClientID      string
	ClientName    string
	UserID        string
	Email         string
	RedirectURI   string
	CodeChallenge string
	Resource      string
	Scopes        []string
	ExpiresAt     time.Time
	Used          bool
}

type shGrant struct {
	ID         string
	ClientID   string
	ClientName string
	UserID     string
	Email      string
	Resource   string
	Scopes     []string
	Revoked    bool
}

type shRefreshToken struct {
	GrantID   string
	ExpiresAt time.Time
	Used      bool
}

// NewSelfHostedOAuth constructs the opt-in self-hosted OAuth 2.1 provider bound to engine.
func NewSelfHostedOAuth(engine *core.Engine) *SelfHostedOAuth {
	return &SelfHostedOAuth{
		engine:     engine,
		clients:    map[string]*shOAuthClient{},
		codes:      map[string]*shAuthCode{},
		grants:     map[string]*shGrant{},
		refreshes:  map[string]*shRefreshToken{},
		httpClient: newSSRFSafeCIMDHTTPClient(),
	}
}

func newSSRFSafeCIMDHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid cimd dial address %q", addr)
			}
			if parsedAddr, err := netip.ParseAddr(host); err == nil {
				if parsedAddr.Zone() != "" || !media.IsPublicIP(parsedAddr.AsSlice()) {
					return nil, errors.New("cimd target ip is not publicly routable")
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(parsedAddr.String(), port))
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("cimd dns lookup failed: %w", err)
			}
			if len(ips) == 0 {
				return nil, errors.New("cimd dns returned no addresses")
			}
			for _, ipAddr := range ips {
				if ipAddr.Zone != "" || !media.IsPublicIP(ipAddr.IP) {
					return nil, errors.New("cimd host resolved to a disallowed ip address")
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
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (o *SelfHostedOAuth) pruneExpiredLocked(now time.Time) {
	for k, c := range o.clients {
		if !c.ExpiresAt.IsZero() && now.After(c.ExpiresAt) {
			delete(o.clients, k)
		}
	}
	for k, ac := range o.codes {
		if ac.Used || now.After(ac.ExpiresAt) {
			delete(o.codes, k)
		}
	}
	for k, rt := range o.refreshes {
		if rt.Used || now.After(rt.ExpiresAt) {
			delete(o.refreshes, k)
		}
	}
}

// IsGrantRevoked checks whether grantID has been revoked via /oauth/revoke.
func (o *SelfHostedOAuth) IsGrantRevoked(grantID string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	g, ok := o.grants[grantID]
	return ok && g.Revoked
}

// RegisterRoutes mounts the RFC 9728, RFC 8414, RFC 7591, OAuth 2.1 authorize/token/revoke routes.
func (o *SelfHostedOAuth) RegisterRoutes(r chi.Router) {
	r.Get("/.well-known/oauth-protected-resource", o.handleProtectedResourceMetadata)
	r.Get("/.well-known/oauth-protected-resource/mcp", o.handleProtectedResourceMetadata)
	r.Get("/.well-known/oauth-authorization-server", o.handleAuthorizationServerMetadata)
	r.Options("/.well-known/oauth-protected-resource", handleCORSOptions)
	r.Options("/.well-known/oauth-protected-resource/mcp", handleCORSOptions)
	r.Options("/.well-known/oauth-authorization-server", handleCORSOptions)

	r.Post("/oauth/register", o.handleRegister)
	r.Options("/oauth/register", handleCORSOptions)
	r.Get("/oauth/authorize", o.handleAuthorizeGet)
	r.Post("/oauth/authorize", o.handleAuthorizePost)
	r.Post("/oauth/token", o.handleToken)
	r.Options("/oauth/token", handleCORSOptions)
	r.Post("/oauth/revoke", o.handleRevoke)
	r.Options("/oauth/revoke", handleCORSOptions)
}

func handleCORSOptions(w http.ResponseWriter, _ *http.Request) {
	setMCPCORSHeaders(w)
	w.WriteHeader(http.StatusNoContent)
}

func (o *SelfHostedOAuth) issuerURL(r *http.Request) string {
	return httpx.ResolveMCPOAuthIssuer(r, o.engine.Config())
}

func (o *SelfHostedOAuth) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	setMCPCORSHeaders(w)
	issuer := o.issuerURL(r)
	writeJSONStatus(w, http.StatusOK, map[string]any{
		"resource":                 issuer + "/mcp",
		"authorization_servers":    []string{issuer},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported": []string{
			"cms:read", "cms:write", "cms:publish", "cms:media", "cms:schema", "cms:site",
		},
	})
}

func (o *SelfHostedOAuth) handleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	setMCPCORSHeaders(w)
	issuer := o.issuerURL(r)
	writeJSONStatus(w, http.StatusOK, map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/oauth/authorize",
		"token_endpoint":                        issuer + "/oauth/token",
		"registration_endpoint":                 issuer + "/oauth/register",
		"revocation_endpoint":                   issuer + "/oauth/revoke",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post", "client_secret_basic"},
		"scopes_supported":                      []string{"cms:read", "cms:write", "cms:publish", "cms:media", "cms:schema", "cms:site"},
		"client_id_metadata_document_supported": true,
	})
}

func (o *SelfHostedOAuth) handleRegister(w http.ResponseWriter, r *http.Request) {
	setMCPCORSHeaders(w)
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_client_metadata", "error_description": "invalid JSON body"})
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > 10 {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_redirect_uri", "error_description": "redirect_uris must contain 1-10 valid URIs"})
		return
	}
	for _, ru := range req.RedirectURIs {
		if !isValidMCPRedirectURI(ru) {
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_redirect_uri", "error_description": "unsupported or unsafe redirect_uri: " + ru})
			return
		}
	}
	name := strings.TrimSpace(req.ClientName)
	if name == "" {
		name = "MCP Client"
	}
	if len(name) > 120 {
		name = name[:120]
	}
	authMethod := strings.TrimSpace(req.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "none"
	}
	clientID := "ovt_sh_" + randHex(12)
	var clientSecret, secretHash string
	if authMethod == "client_secret_post" || authMethod == "client_secret_basic" {
		clientSecret = "ovt_sec_" + randHex(24)
		secretHash = sha256Hex(clientSecret)
	} else {
		authMethod = "none"
	}

	o.mu.Lock()
	o.pruneExpiredLocked(time.Now().UTC())
	if len(o.clients) >= maxSHClients {
		o.mu.Unlock()
		writeJSONStatus(w, http.StatusTooManyRequests, map[string]string{"error": "server_error", "error_description": "registered client limit reached"})
		return
	}
	o.clients[clientID] = &shOAuthClient{
		ClientID:     clientID,
		ClientName:   name,
		RedirectURIs: req.RedirectURIs,
		SecretHash:   secretHash,
	}
	o.mu.Unlock()

	resp := map[string]any{
		"client_id":                  clientID,
		"client_name":                name,
		"redirect_uris":              req.RedirectURIs,
		"token_endpoint_auth_method": authMethod,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"client_id_issued_at":        time.Now().UTC().Unix(),
	}
	if clientSecret != "" {
		resp["client_secret"] = clientSecret
		resp["client_secret_expires_at"] = 0
	}
	writeJSONStatus(w, http.StatusCreated, resp)
}

func (o *SelfHostedOAuth) resolveClient(ctx context.Context, clientID string) (*shOAuthClient, error) {
	o.mu.Lock()
	if c, ok := o.clients[clientID]; ok && (c.ExpiresAt.IsZero() || time.Now().UTC().Before(c.ExpiresAt)) {
		o.mu.Unlock()
		return c, nil
	}
	o.mu.Unlock()

	// Support Client ID Metadata Documents (CIMD): HTTPS URL client_id with path.
	u, err := url.Parse(clientID)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path == "" || u.Path == "/" {
		return nil, errors.New("unknown client_id")
	}
	if isPrivateOrLoopbackHost(u.Hostname()) {
		return nil, errors.New("cimd client_id host not allowed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil) //nolint:gosec // HTTPS-only CIMD fetch guarded by SSRF-safe DialContext
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := o.httpClient.Do(req) //nolint:gosec // SSRF-safe transport validates resolved IPs via media.IsPublicIP and disables redirects
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cimd fetch returned %d", resp.StatusCode)
	}
	var doc struct {
		ClientID     string   `json:"client_id"`
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&doc); err != nil {
		return nil, err
	}
	if doc.ClientID != clientID || len(doc.RedirectURIs) == 0 {
		return nil, errors.New("invalid cimd document")
	}
	for _, ru := range doc.RedirectURIs {
		if !isValidMCPRedirectURI(ru) {
			return nil, errors.New("invalid cimd redirect_uri")
		}
	}
	name := strings.TrimSpace(doc.ClientName)
	if name == "" {
		name = u.Hostname()
	}
	c := &shOAuthClient{
		ClientID:     clientID,
		ClientName:   name,
		RedirectURIs: doc.RedirectURIs,
		ExpiresAt:    time.Now().UTC().Add(15 * time.Minute),
	}
	o.mu.Lock()
	o.pruneExpiredLocked(time.Now().UTC())
	if len(o.clients) < maxSHClients {
		o.clients[clientID] = c
	}
	o.mu.Unlock()
	return c, nil
}

func (o *SelfHostedOAuth) authenticateAdminCookie(r *http.Request) *core.AuthenticatedUser {
	var raw string
	if c, err := r.Cookie(httpx.CookieOAuthAccessToken); err == nil && strings.TrimSpace(c.Value) != "" {
		raw = strings.TrimSpace(c.Value)
	} else if c, err := r.Cookie(httpx.CookieAccessToken); err == nil && strings.TrimSpace(c.Value) != "" {
		raw = strings.TrimSpace(c.Value)
	}
	if raw == "" {
		return nil
	}
	au, err := o.engine.AuthenticateAccessToken(r.Context(), raw)
	if err != nil || au == nil || au.User == nil {
		return nil
	}
	if !au.HasMFAEnabled {
		org, orgErr := o.engine.GetOrganization(r.Context())
		if orgErr != nil {
			return nil
		}
		if auth.RoleRequiresMFAUnderPolicy(org.MFAPolicy, au.User.Role) {
			return nil
		}
	}
	return au
}

func (o *SelfHostedOAuth) issueOAuthCSRFCookie(w http.ResponseWriter) string {
	tok := randHex(24)
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure follows CookieSecure config; HttpOnly and SameSite=Lax enforced
		Name:     oauthCSRFCookie,
		Value:    tok,
		Path:     "/oauth/authorize",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   o.engine.Config().CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
	return tok
}

func verifyOAuthCSRFCookie(r *http.Request, formToken string) bool {
	c, err := r.Cookie(oauthCSRFCookie)
	if err != nil || strings.TrimSpace(c.Value) == "" || strings.TrimSpace(formToken) == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(strings.TrimSpace(formToken))) == 1
}

func formatRedirectHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	if u.Host != "" {
		return u.Host
	}
	if u.Scheme != "" {
		return u.Scheme + "://"
	}
	return raw
}

func (o *SelfHostedOAuth) handleAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	responseType := strings.TrimSpace(q.Get("response_type"))
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	challengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))
	state := q.Get("state")
	resource := strings.TrimSpace(q.Get("resource"))
	switchAccount := strings.TrimSpace(q.Get("switch_account")) == "1"

	if responseType != "code" || codeChallenge == "" || challengeMethod != "S256" {
		http.Error(w, "Invalid OAuth 2.1 request: response_type=code and PKCE code_challenge_method=S256 are required.", http.StatusBadRequest)
		return
	}
	client, err := o.resolveClient(r.Context(), clientID)
	if err != nil || !containsString(client.RedirectURIs, redirectURI) {
		http.Error(w, "Unknown client_id or unregistered redirect_uri.", http.StatusBadRequest)
		return
	}
	if resource == "" {
		resource = o.issuerURL(r) + "/mcp"
	}

	data := consentPageData{
		ClientName:    client.ClientName,
		ClientID:      clientID,
		RedirectURI:   redirectURI,
		RedirectHost:  formatRedirectHost(redirectURI),
		CodeChallenge: codeChallenge,
		State:         state,
		Resource:      resource,
		Preset:        "full",
	}
	if !switchAccount {
		if au := o.authenticateAdminCookie(r); au != nil {
			data.SignedInEmail = au.User.Email
			data.SignedInRole = au.User.Role
			data.CSRFToken = o.issueOAuthCSRFCookie(w)
			sq := url.Values{}
			for k, vals := range q {
				for _, v := range vals {
					sq.Add(k, v)
				}
			}
			sq.Set("switch_account", "1")
			data.SwitchAccountURL = "/oauth/authorize?" + sq.Encode()
		}
	}
	renderSelfHostedConsentPage(w, data)
}

func (o *SelfHostedOAuth) handleAuthorizePost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form submission", http.StatusBadRequest)
		return
	}
	clientID := strings.TrimSpace(r.FormValue("client_id"))
	redirectURI := strings.TrimSpace(r.FormValue("redirect_uri"))
	codeChallenge := strings.TrimSpace(r.FormValue("code_challenge"))
	state := r.FormValue("state")
	resource := strings.TrimSpace(r.FormValue("resource"))
	preset := strings.TrimSpace(r.FormValue("preset"))
	if preset != "content" && preset != "read_only" {
		preset = "full"
	}
	decision := strings.TrimSpace(r.FormValue("decision"))
	useSession := strings.TrimSpace(r.FormValue("use_session")) == "1"
	csrfToken := strings.TrimSpace(r.FormValue("csrf_token"))
	mfaChallengeToken := strings.TrimSpace(r.FormValue("mfa_challenge_token"))
	mfaCode := strings.TrimSpace(r.FormValue("mfa_code"))
	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")

	client, err := o.resolveClient(r.Context(), clientID)
	if err != nil || !containsString(client.RedirectURIs, redirectURI) || codeChallenge == "" {
		http.Error(w, "Invalid OAuth client or redirect_uri.", http.StatusBadRequest)
		return
	}
	if decision == "deny" {
		redirectWithParams(w, r, redirectURI, map[string]string{"error": "access_denied", "state": state})
		return
	}

	basePage := consentPageData{
		ClientName:    client.ClientName,
		ClientID:      clientID,
		RedirectURI:   redirectURI,
		RedirectHost:  formatRedirectHost(redirectURI),
		CodeChallenge: codeChallenge,
		State:         state,
		Resource:      resource,
		Preset:        preset,
		Email:         email,
	}

	var authedUserID, authedEmail, authedRole string

	switch {
	case useSession:
		if !verifyOAuthCSRFCookie(r, csrfToken) {
			basePage.ErrorMessage = "Your authorization form expired. Please sign in or retry from your AI assistant."
			renderSelfHostedConsentPage(w, basePage)
			return
		}
		au := o.authenticateAdminCookie(r)
		if au == nil {
			basePage.ErrorMessage = "Your Admin session expired. Sign in below to authorize this AI assistant."
			renderSelfHostedConsentPage(w, basePage)
			return
		}
		authedUserID = au.User.ID
		authedEmail = au.User.Email
		authedRole = au.User.Role

	case mfaChallengeToken != "":
		cleanCode := strings.ReplaceAll(strings.ReplaceAll(mfaCode, " ", ""), "-", "")
		method := "recovery_code"
		in := core.VerifyMFAChallengeInput{
			MFAChallengeToken: mfaChallengeToken,
			IPAddress:         r.RemoteAddr,
			UserAgent:         r.UserAgent(),
		}
		if len(cleanCode) == 6 && isAllDigits(cleanCode) {
			method = "totp"
			in.TOTPCode = cleanCode
		} else {
			in.RecoveryCode = mfaCode
		}
		in.Method = method
		authRes, mfaErr := o.engine.VerifyMFAChallenge(r.Context(), in)
		if mfaErr != nil || authRes == nil || authRes.User == nil {
			basePage.MFAChallengeToken = mfaChallengeToken
			basePage.ErrorMessage = "Invalid or expired two-factor code. Enter the 6-digit code from your authenticator app or a recovery code."
			renderSelfHostedConsentPage(w, basePage)
			return
		}
		authedUserID = authRes.User.ID
		authedEmail = authRes.User.Email
		authedRole = authRes.User.Role

	default:
		authRes, loginErr := o.engine.Login(r.Context(), core.LoginInput{
			Email:     email,
			Password:  password,
			IPAddress: r.RemoteAddr,
			UserAgent: r.UserAgent(),
		})
		if loginErr == nil && authRes != nil && authRes.MFARequired && authRes.MFAChallengeToken != "" {
			basePage.MFAChallengeToken = authRes.MFAChallengeToken
			renderSelfHostedConsentPage(w, basePage)
			return
		}
		if loginErr != nil || authRes == nil || authRes.User == nil {
			basePage.ErrorMessage = "Invalid email or password. Sign in with your OvertCMS Admin account to authorize this AI assistant."
			renderSelfHostedConsentPage(w, basePage)
			return
		}
		authedUserID = authRes.User.ID
		authedEmail = authRes.User.Email
		authedRole = authRes.User.Role
	}

	scopes := mapPresetToCoreScopes(preset, authedRole)
	if resource == "" {
		resource = o.issuerURL(r) + "/mcp"
	}
	rawCode := "ovt_code_" + randHex(24)
	codeHash := sha256Hex(rawCode)

	o.mu.Lock()
	now := time.Now().UTC()
	o.pruneExpiredLocked(now)
	if len(o.codes) >= maxSHCodes {
		o.mu.Unlock()
		http.Error(w, "Authorization server busy; please try again shortly.", http.StatusServiceUnavailable)
		return
	}
	o.codes[codeHash] = &shAuthCode{
		ClientID:      client.ClientID,
		ClientName:    client.ClientName,
		UserID:        authedUserID,
		Email:         authedEmail,
		RedirectURI:   redirectURI,
		CodeChallenge: codeChallenge,
		Resource:      resource,
		Scopes:        scopes,
		ExpiresAt:     now.Add(5 * time.Minute),
	}
	o.mu.Unlock()

	redirectWithParams(w, r, redirectURI, map[string]string{"code": rawCode, "state": state})
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (o *SelfHostedOAuth) handleToken(w http.ResponseWriter, r *http.Request) {
	setMCPCORSHeaders(w)
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	grantType := strings.TrimSpace(r.FormValue("grant_type"))
	clientID := strings.TrimSpace(r.FormValue("client_id"))
	clientSecret := strings.TrimSpace(r.FormValue("client_secret"))
	if bid, bsec, ok := r.BasicAuth(); ok {
		if clientID == "" {
			clientID = bid
		}
		if clientSecret == "" {
			clientSecret = bsec
		}
	}

	switch grantType {
	case "authorization_code":
		rawCode := strings.TrimSpace(r.FormValue("code"))
		redirectURI := strings.TrimSpace(r.FormValue("redirect_uri"))
		codeVerifier := strings.TrimSpace(r.FormValue("code_verifier"))
		codeHash := sha256Hex(rawCode)

		o.mu.Lock()
		ac, ok := o.codes[codeHash]
		if !ok || ac.Used || time.Now().UTC().After(ac.ExpiresAt) || ac.ClientID != clientID || ac.RedirectURI != redirectURI {
			o.mu.Unlock()
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		if c := o.clients[clientID]; c != nil && c.SecretHash != "" {
			if subtle.ConstantTimeCompare([]byte(sha256Hex(clientSecret)), []byte(c.SecretHash)) != 1 {
				o.mu.Unlock()
				writeJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
				return
			}
		}
		if !verifyPKCES256(codeVerifier, ac.CodeChallenge) {
			o.mu.Unlock()
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "PKCE code_verifier mismatch"})
			return
		}
		ac.Used = true
		now := time.Now().UTC()
		o.pruneExpiredLocked(now)
		if len(o.grants) >= maxSHGrants || len(o.refreshes) >= maxSHRefreshes {
			o.mu.Unlock()
			writeJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable"})
			return
		}
		grantID := "shg_" + randHex(12)
		grant := &shGrant{
			ID:         grantID,
			ClientID:   ac.ClientID,
			ClientName: ac.ClientName,
			UserID:     ac.UserID,
			Email:      ac.Email,
			Resource:   ac.Resource,
			Scopes:     ac.Scopes,
		}
		o.grants[grantID] = grant
		refreshRaw := "ovt_rt_" + randHex(24)
		o.refreshes[sha256Hex(refreshRaw)] = &shRefreshToken{
			GrantID:   grantID,
			ExpiresAt: now.Add(30 * 24 * time.Hour),
		}
		o.mu.Unlock()

		accessTok, err := o.mintAccessToken(grant)
		if err != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		}
		writeJSONStatus(w, http.StatusOK, map[string]any{
			"access_token":  accessTok,
			"token_type":    "Bearer",
			"expires_in":    3600,
			"refresh_token": refreshRaw,
			"scope":         strings.Join(grant.Scopes, " "),
		})

	case "refresh_token":
		rawRT := strings.TrimSpace(r.FormValue("refresh_token"))
		rtHash := sha256Hex(rawRT)
		o.mu.Lock()
		rt, ok := o.refreshes[rtHash]
		if !ok || rt.Used || time.Now().UTC().After(rt.ExpiresAt) {
			if ok && rt.Used {
				if g := o.grants[rt.GrantID]; g != nil {
					g.Revoked = true
				}
			}
			o.mu.Unlock()
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		grant := o.grants[rt.GrantID]
		if grant == nil || grant.Revoked || (clientID != "" && grant.ClientID != clientID) {
			o.mu.Unlock()
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		if c := o.clients[grant.ClientID]; c != nil && c.SecretHash != "" {
			if clientID != grant.ClientID || subtle.ConstantTimeCompare([]byte(sha256Hex(clientSecret)), []byte(c.SecretHash)) != 1 {
				o.mu.Unlock()
				writeJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
				return
			}
		}
		rt.Used = true
		now := time.Now().UTC()
		o.pruneExpiredLocked(now)
		nextRT := "ovt_rt_" + randHex(24)
		o.refreshes[sha256Hex(nextRT)] = &shRefreshToken{
			GrantID:   grant.ID,
			ExpiresAt: now.Add(30 * 24 * time.Hour),
		}
		o.mu.Unlock()

		accessTok, err := o.mintAccessToken(grant)
		if err != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		}
		writeJSONStatus(w, http.StatusOK, map[string]any{
			"access_token":  accessTok,
			"token_type":    "Bearer",
			"expires_in":    3600,
			"refresh_token": nextRT,
			"scope":         strings.Join(grant.Scopes, " "),
		})

	default:
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
	}
}

func (o *SelfHostedOAuth) handleRevoke(w http.ResponseWriter, r *http.Request) {
	setMCPCORSHeaders(w)
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	_ = r.ParseForm()
	tok := strings.TrimSpace(r.FormValue("token"))
	if tok != "" {
		o.mu.Lock()
		if rt, ok := o.refreshes[sha256Hex(tok)]; ok {
			rt.Used = true
			if g := o.grants[rt.GrantID]; g != nil {
				g.Revoked = true
			}
		} else if auth.IsSelfHostedMCPToken(tok) {
			if claims, err := auth.VerifySelfHostedMCPToken(tok, []byte(o.engine.Config().SecretKey), "", time.Now().UTC()); err == nil {
				if g := o.grants[claims.GrantID]; g != nil {
					g.Revoked = true
				}
			}
		}
		o.mu.Unlock()
	}
	w.WriteHeader(http.StatusOK)
}

func (o *SelfHostedOAuth) mintAccessToken(g *shGrant) (string, error) {
	return auth.SignSelfHostedMCPToken(auth.SelfHostedMCPClaims{
		Audience: g.Resource,
		Subject:  "user:" + g.UserID,
		Email:    g.Email,
		Client:   g.ClientName,
		GrantID:  g.ID,
		Scopes:   g.Scopes,
	}, []byte(o.engine.Config().SecretKey), time.Now().UTC())
}

func mapPresetToCoreScopes(preset, role string) []string {
	// Intersect requested preset with the authenticated user's RBAC role.
	readOnly := []string{auth.ScopeDeliveryRead, auth.ScopeSchemaRead, auth.ScopeSiteRead, auth.ScopeEntriesRead, auth.ScopeMediaRead}
	if role == auth.RoleViewer || preset == "read_only" {
		return readOnly
	}
	contentOnly := append(append([]string{}, readOnly...), auth.ScopeEntriesWrite, auth.ScopeEntriesPublish, auth.ScopeEntriesDelete, auth.ScopeMediaWrite)
	if role == auth.RoleWriter {
		return append(append([]string{}, readOnly...), auth.ScopeEntriesWrite, auth.ScopeMediaWrite)
	}
	if role == auth.RoleEditor || preset == "content" {
		return contentOnly
	}
	// Owner / Admin full control
	return append(contentOnly, auth.ScopeSchemaWrite, auth.ScopeSiteWrite, auth.ScopeMediaDelete)
}

func isValidMCPRedirectURI(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || strings.Contains(raw, "*") {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u.Host != "" && !isPrivateOrLoopbackHost(u.Hostname())
	case "http":
		h := strings.ToLower(u.Hostname())
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	case "cursor", "vscode", "vscode-insiders", "windsurf", "claude", "goose",
		"chatgpt", "codex", "muse", "grok", "zed", "raycast", "openclaw",
		"manus", "antigravity", "kiro", "trae", "cline", "perplexity", "linear", "notion":
		return true
	default:
		return false
	}
}

func isPrivateOrLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
	}
	return false
}

func verifyPKCES256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || challenge == "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func redirectWithParams(w http.ResponseWriter, r *http.Request, base string, params map[string]string) {
	u, err := url.Parse(base)
	if err != nil {
		http.Error(w, "Invalid redirect_uri", http.StatusBadRequest)
		return
	}
	q := u.Query()
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound) //nolint:gosec // redirect_uri is strictly verified against the client's registered RedirectURIs before redirecting
}

func writeJSONStatus(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

type consentPageData struct {
	ClientName        string
	ClientID          string
	RedirectURI       string
	RedirectHost      string
	CodeChallenge     string
	State             string
	Resource          string
	Preset            string
	Email             string
	SignedInEmail     string
	SignedInRole      string
	CSRFToken         string
	SwitchAccountURL  string
	MFAChallengeToken string
	ErrorMessage      string
}

var selfHostedConsentTmpl = template.Must(template.New("consent").Funcs(template.FuncMap{"initial": consentInitial, "capital": consentCapital}).Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Connect {{.ClientName}} — OvertCMS</title>
  <script>
    (function(){try{var t=localStorage.getItem("overtcms_oauth_theme")||localStorage.getItem("studio:ui-theme");if(t==="light"||t==="dark"){document.documentElement.setAttribute("data-theme",t);}}catch(e){}})();
  </script>
  <style>
    :root{
      color-scheme:light;
      --bg:#ffffff;
      --ink:#1a1a1a;
      --ink-2:#666666;
      --ink-3:#707070;
      --input:rgba(0,0,0,0.04);
      --input-line:rgba(0,0,0,0.07);
      --input-line-hover:rgba(0,0,0,0.16);
      --focus:rgba(0,0,0,0.28);
      --ring:rgba(0,0,0,0.06);
      --btn:rgba(0,0,0,0.06);
      --btn-hover:rgba(0,0,0,0.09);
      --hover:rgba(0,0,0,0.04);
      --active:rgba(0,0,0,0.07);
      --blue:#237ee4;
      --danger:#c4382e;
      --danger-soft:rgba(196,56,46,0.08);
    }
    @media (prefers-color-scheme:dark){
      :root:not([data-theme="light"]){
        color-scheme:dark;
        --bg:#181818;
        --ink:#f0f0f0;
        --ink-2:#a0a0a0;
        --ink-3:#999999;
        --input:#2a2a2a;
        --input-line:transparent;
        --input-line-hover:rgba(255,255,255,0.08);
        --focus:rgba(255,255,255,0.26);
        --ring:rgba(255,255,255,0.06);
        --btn:#414141;
        --btn-hover:#4a4a4a;
        --hover:rgba(255,255,255,0.06);
        --active:rgba(255,255,255,0.1);
        --danger:#f07a72;
        --danger-soft:rgba(240,122,114,0.1);
      }
    }
    :root[data-theme="dark"]{
      color-scheme:dark;
      --bg:#181818;
      --ink:#f0f0f0;
      --ink-2:#a0a0a0;
      --ink-3:#999999;
      --input:#2a2a2a;
      --input-line:transparent;
      --input-line-hover:rgba(255,255,255,0.08);
      --focus:rgba(255,255,255,0.26);
      --ring:rgba(255,255,255,0.06);
      --btn:#414141;
      --btn-hover:#4a4a4a;
      --hover:rgba(255,255,255,0.06);
      --active:rgba(255,255,255,0.1);
      --danger:#f07a72;
      --danger-soft:rgba(240,122,114,0.1);
    }
    *{box-sizing:border-box;}
    html,body{height:100%;}
    body{margin:0;background:var(--bg);color:var(--ink);font:13px/1.45 -apple-system,BlinkMacSystemFont,system-ui,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased;}
    main{display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100%;padding:48px 24px;}
    .card{width:100%;max-width:340px;margin:0;}
    .theme-btn{position:fixed;top:12px;right:12px;display:inline-flex;align-items:center;justify-content:center;width:28px;height:26px;border:0;border-radius:6px;background:none;color:var(--ink-2);cursor:pointer;transition:background .15s,color .15s;}
    .theme-btn:hover{background:var(--hover);color:var(--ink);}
    .theme-btn:focus-visible,.switch-link:focus-visible,button.btn:focus-visible{outline:2px solid var(--focus);outline-offset:2px;}
    .theme-btn .moon,[data-dark] .theme-btn .sun{display:none;}
    [data-dark] .theme-btn .moon{display:block;}
    .mark{display:inline-flex;align-items:center;justify-content:center;width:44px;height:44px;margin-bottom:20px;border-radius:12px;background:var(--btn);color:var(--ink);font-size:17px;font-weight:600;}
    h1{margin:0;font-size:22px;font-weight:500;line-height:1.2;letter-spacing:-0.02em;}
    p.sub{margin:6px 0 20px;color:var(--ink-2);font-size:13.5px;}
    p.sub strong{color:var(--ink);font-weight:500;}
    .returns{display:flex;align-items:center;gap:8px;margin:0 0 16px;color:var(--ink-2);font-size:12px;}
    .returns svg{flex-shrink:0;color:var(--ink-3);}
    .mono{font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-size:11.5px;color:var(--ink);}
    .session{display:flex;align-items:center;gap:10px;margin:0 0 6px;padding:8px 10px;border-radius:8px;background:var(--input);}
    .avatar{display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;width:26px;height:26px;border-radius:50%;background:var(--btn);color:var(--ink);font-size:12px;font-weight:600;}
    .session-meta{flex:1;min-width:0;}
    .session-email{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--ink);}
    .session-role{color:var(--ink-2);font-size:12px;}
    .switch-link{flex-shrink:0;border-radius:6px;padding:3px 6px;color:var(--ink-2);font-size:12px;text-decoration:none;}
    .switch-link:hover{background:var(--hover);color:var(--ink);}
    .field{padding:6px 0;}
    label.field-label{display:block;margin:0 0 6px;color:var(--ink);font-size:12.5px;}
    input.txt{display:block;width:100%;height:32px;padding:4px 8px;border:1px solid var(--input-line);border-radius:8px;background:var(--input);color:var(--ink);font:inherit;font-size:13.5px;outline:none;transition:border-color .15s,box-shadow .15s;}
    input.txt:hover{border-color:var(--input-line-hover);}
    input.txt:focus{border-color:var(--focus);box-shadow:0 0 0 3px var(--ring);}
    input.txt::placeholder{color:var(--ink-3);}
    .section-title{margin:14px 0 6px;color:var(--ink-2);font-size:12px;}
    .presets{display:grid;gap:2px;}
    .preset-opt{position:relative;display:block;cursor:pointer;}
    .preset-opt input{position:absolute;opacity:0;pointer-events:none;}
    .preset-card{display:flex;align-items:flex-start;gap:10px;padding:8px 10px;border-radius:8px;transition:background .15s;}
    .preset-opt:hover .preset-card{background:var(--hover);}
    .preset-opt input:checked + .preset-card{background:var(--active);}
    .preset-opt input:focus-visible + .preset-card{outline:2px solid var(--focus);outline-offset:-2px;}
    .radio-dot{display:flex;align-items:center;justify-content:center;flex-shrink:0;width:14px;height:14px;margin-top:2px;border:1px solid var(--focus);border-radius:50%;}
    .preset-opt input:checked + .preset-card .radio-dot{border:0;background:var(--blue);}
    .preset-opt input:checked + .preset-card .radio-dot::after{content:"";width:6px;height:6px;border-radius:50%;background:#fff;}
    .preset-head{display:flex;align-items:center;gap:6px;color:var(--ink);font-size:13px;}
    .badge{padding:0 6px;border-radius:4px;background:var(--btn);color:var(--ink-2);font-size:11px;line-height:17px;}
    .preset-desc{display:block;margin-top:1px;color:var(--ink-2);font-size:12px;line-height:1.4;}
    .err{margin:0 0 12px;padding:7px 10px;border-radius:8px;background:var(--danger-soft);color:color-mix(in srgb,var(--danger) 80%,var(--ink));font-size:12px;}
    .actions{display:flex;gap:8px;margin-top:18px;}
    button.btn{flex:1;height:32px;padding:0 12px;border:0;border-radius:6px;font:inherit;font-size:13px;cursor:pointer;transition:background .15s,opacity .15s;}
    button.primary{background:var(--ink);color:var(--bg);font-weight:500;}
    button.primary:hover{opacity:.88;}
    button.secondary{background:var(--btn);color:var(--ink);}
    button.secondary:hover{background:var(--btn-hover);}
    .foot{margin:16px 0 0;color:var(--ink-3);font-size:12px;}
  </style>
</head>
<body>
  <button type="button" class="theme-btn" id="themeToggle" aria-label="Switch to dark mode">
    <svg class="sun" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>
    <svg class="moon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>
  </button>
  <main>
    <form class="card" method="POST" action="/oauth/authorize">
      <span class="mark" aria-hidden="true">{{initial .ClientName}}</span>
      {{if .MFAChallengeToken}}
        <h1>one more step</h1>
        <p class="sub">Enter the code from your authenticator app, or a recovery code, to finish connecting <strong>{{.ClientName}}</strong>.</p>
      {{else}}
        <h1>connect {{.ClientName}}</h1>
        <p class="sub">{{if .SignedInEmail}}Choose what <strong>{{.ClientName}}</strong> can do on this site.{{else}}Sign in to let <strong>{{.ClientName}}</strong> work on this site.{{end}}</p>
      {{end}}

      <p class="returns">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>
        <span>Returns to <span class="mono">{{.RedirectHost}}</span></span>
      </p>

      {{if .ErrorMessage}}<p class="err" role="alert">{{.ErrorMessage}}</p>{{end}}

      <input type="hidden" name="client_id" value="{{.ClientID}}">
      <input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
      <input type="hidden" name="code_challenge" value="{{.CodeChallenge}}">
      <input type="hidden" name="state" value="{{.State}}">
      <input type="hidden" name="resource" value="{{.Resource}}">

      {{if .MFAChallengeToken}}
        <input type="hidden" name="mfa_challenge_token" value="{{.MFAChallengeToken}}">
        <input type="hidden" name="email" value="{{.Email}}">
        <input type="hidden" name="preset" value="{{.Preset}}">
        <div class="field">
          <label class="field-label" for="mfa_code">Code</label>
          <input class="txt" id="mfa_code" name="mfa_code" type="text" inputmode="numeric" autocomplete="one-time-code" placeholder="123456" required autofocus>
        </div>
      {{else}}
        {{if .SignedInEmail}}
          <input type="hidden" name="use_session" value="1">
          <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
          <div class="session">
            <span class="avatar" aria-hidden="true">{{initial .SignedInEmail}}</span>
            <span class="session-meta">
              <span class="session-email">{{.SignedInEmail}}</span>
              <span class="session-role">Signed in · {{capital .SignedInRole}}</span>
            </span>
            <a class="switch-link" href="{{.SwitchAccountURL}}">Switch account</a>
          </div>
        {{else}}
          <div class="field">
            <label class="field-label" for="email">Email</label>
            <input class="txt" id="email" name="email" type="email" value="{{.Email}}" required autocomplete="email" autofocus>
          </div>
          <div class="field">
            <label class="field-label" for="password">Password</label>
            <input class="txt" id="password" name="password" type="password" required autocomplete="current-password">
          </div>
        {{end}}

        <p class="section-title" id="access">Access</p>
        <div class="presets" role="radiogroup" aria-labelledby="access">
          <label class="preset-opt">
            <input type="radio" name="preset" value="full"{{if eq .Preset "full"}} checked{{end}}>
            <span class="preset-card">
              <span class="radio-dot"></span>
              <span>
                <span class="preset-head">Full control <span class="badge">Recommended</span></span>
                <span class="preset-desc">Content, media, the content model, search files and site settings.</span>
              </span>
            </span>
          </label>
          <label class="preset-opt">
            <input type="radio" name="preset" value="content"{{if eq .Preset "content"}} checked{{end}}>
            <span class="preset-card">
              <span class="radio-dot"></span>
              <span>
                <span class="preset-head">Content only</span>
                <span class="preset-desc">Read, draft, edit and publish entries, and upload media. No model or site changes.</span>
              </span>
            </span>
          </label>
          <label class="preset-opt">
            <input type="radio" name="preset" value="read_only"{{if eq .Preset "read_only"}} checked{{end}}>
            <span class="preset-card">
              <span class="radio-dot"></span>
              <span>
                <span class="preset-head">Read only</span>
                <span class="preset-desc">Look at content, models and entries without changing anything.</span>
              </span>
            </span>
          </label>
        </div>
      {{end}}

      <div class="actions">
        <button type="submit" name="decision" value="deny" class="btn secondary" formnovalidate>Cancel</button>
        <button type="submit" name="decision" value="allow" class="btn primary">{{if .MFAChallengeToken}}Verify and allow{{else}}Allow access{{end}}</button>
      </div>
      <p class="foot">Access never goes beyond your own role, and you can revoke it at any time.</p>
    </form>
  </main>
  <script>
    (function(){
      var btn=document.getElementById("themeToggle"),root=document.documentElement;
      if(!btn)return;
      function isDark(){
        var a=root.getAttribute("data-theme");
        if(a==="dark")return true;
        if(a==="light")return false;
        return window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches;
      }
      function sync(){var d=isDark();if(d)root.setAttribute("data-dark","");else root.removeAttribute("data-dark");btn.setAttribute("aria-label",d?"Switch to light mode":"Switch to dark mode");btn.title=d?"Light mode":"Dark mode";}
      sync();
      if(window.matchMedia)window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change",sync);
      btn.addEventListener("click",function(){
        var next=isDark()?"light":"dark";
        root.setAttribute("data-theme",next);
        try{localStorage.setItem("overtcms_oauth_theme",next);}catch(e){}
        sync();
      });
    })();
  </script>
</body>
</html>`))

// consentCapital upper-cases the first letter of a role ("owner" → "Owner"), as Studio shows it.
func consentCapital(s string) string {
	for i, r := range s {
		return strings.ToUpper(string(r)) + s[i+len(string(r)):]
	}
	return s
}

// consentInitial is the first letter of a name or address, upper-cased, for the consent page's marks.
func consentInitial(s string) string {
	for _, r := range strings.TrimSpace(s) {
		return strings.ToUpper(string(r))
	}
	return "O"
}

func renderSelfHostedConsentPage(w http.ResponseWriter, data consentPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(http.StatusOK)
	_ = selfHostedConsentTmpl.Execute(w, data)
}
