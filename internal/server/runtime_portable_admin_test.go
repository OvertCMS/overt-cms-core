package server_test

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
)

func TestAdminRuntimeStatusAndPortableExportImport(t *testing.T) {
	srv, engine := setupTestServer(t, func(cfg *config.Config) {
		cfg.AuthRequired = true
		cfg.CookieSecure = false
		cfg.AccessTokenTTL = 1 * time.Hour
		cfg.SecretKey = "super-secret-hmac-key-0123456789abcdef"
		cfg.MediaDriver = config.MediaDriverLocal
		cfg.MediaCDNURLTemplate = "https://cdn.example.com/{key}"
		cfg.CDNPurgeWebhookURL = "https://purge.example.com/hook?token=secret-query-param"
		cfg.CDNPurgeSecret = "cdn-purge-signing-secret-xyz"
		cfg.OIDCIssuer = "https://idp.example.com"
		cfg.OIDCClientID = "overtcms-client"
		cfg.OIDCClientSecret = "oidc-super-secret-value"
		cfg.OIDCRedirectURL = "http://localhost:8080/admin-api/v1/auth/oidc/callback"
		cfg.SMTPHost = "smtp.example.com"
		cfg.SMTPPort = 587
		cfg.SMTPUsername = "overtcms-mailer"
		cfg.SMTPPassword = "smtp-super-secret-password-999"
		cfg.SMTPFrom = "OvertCMS <noreply@example.com>"
		cfg.SMTPTLSMode = config.SMTPTLSModeStartTLS
		cfg.AdminBaseURL = "https://admin.example.com"
		cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin, config.PlaneWorker}
		cfg.DeliveryBind = "127.0.0.1:0"
		cfg.AgentBind = "127.0.0.1:0"
		cfg.AdminBind = "127.0.0.1:0"
	})

	base := "http://" + srv.Addr("admin")
	now := time.Date(2026, 11, 25, 19, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return now })

	// 0. Before setup, /auth/status reports setupRequired=true
	resp, body := doAuthReq(t, http.MethodGet, base+"/admin-api/v1/auth/status", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("auth status pre-setup expected 200, got %d: %s", resp.StatusCode, body)
	}
	var preStatus core.AuthStatus
	if err := json.Unmarshal(body, &preStatus); err != nil {
		t.Fatalf("unmarshal pre auth status: %v", err)
	}
	if !preStatus.SetupRequired || !preStatus.OIDCEnabled {
		t.Fatalf("expected setupRequired=true, oidcEnabled=true before setup, got %+v", preStatus)
	}

	// 1. Setup owner
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@overtcms.test",
		"password":    "SuperSecret#1234",
		"displayName": "Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup owner expected 201, got %d: %s", resp.StatusCode, body)
	}

	// After setup, /auth/status reports setupRequired=false
	resp, postStatusBody := doAuthReq(t, http.MethodGet, base+"/admin-api/v1/auth/status", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("auth status post-setup expected 200, got %d: %s", resp.StatusCode, postStatusBody)
	}
	var postStatus core.AuthStatus
	if err := json.Unmarshal(postStatusBody, &postStatus); err != nil {
		t.Fatalf("unmarshal post auth status: %v", err)
	}
	if postStatus.SetupRequired || !postStatus.OIDCEnabled {
		t.Fatalf("expected setupRequired=false, oidcEnabled=true after setup, got %+v", postStatus)
	}
	var ownerAuth core.AuthResult
	if err := json.Unmarshal(body, &ownerAuth); err != nil {
		t.Fatalf("unmarshal owner auth: %v", err)
	}
	ownerHdr := map[string]string{"Authorization": "Bearer " + ownerAuth.AccessToken}

	// Invite an editor (should NOT be allowed to read runtime or export/import)
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations", map[string]any{
		"email": "editor@overtcms.test",
		"role":  "editor",
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite editor expected 201, got %d: %s", resp.StatusCode, body)
	}
	var invRes core.CreateInvitationResult
	if err := json.Unmarshal(body, &invRes); err != nil {
		t.Fatalf("unmarshal invite: %v", err)
	}
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations/accept", map[string]any{
		"token":    invRes.InviteToken,
		"password": "EditorPassword#1234",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("accept invite expected 201, got %d: %s", resp.StatusCode, body)
	}
	var editorAuth core.AuthResult
	if err := json.Unmarshal(body, &editorAuth); err != nil {
		t.Fatalf("unmarshal editor auth: %v", err)
	}
	editorHdr := map[string]string{"Authorization": "Bearer " + editorAuth.AccessToken}

	// 2. Editor is forbidden from runtime, export, and import
	resp, body = doAuthReq(t, http.MethodGet, base+"/admin-api/v1/system/runtime", nil, editorHdr)
	assertCanonicalError(t, resp, body, http.StatusForbidden)
	resp, body = doAuthReq(t, http.MethodGet, base+"/admin-api/v1/sites/default/export", nil, editorHdr)
	assertCanonicalError(t, resp, body, http.StatusForbidden)
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/sites/default/import?dryRun=true", nil, editorHdr)
	assertCanonicalError(t, resp, body, http.StatusForbidden)

	// 3. Owner reads /system/runtime and verifies ZERO secrets leak
	resp, body = doAuthReq(t, http.MethodGet, base+"/admin-api/v1/system/runtime", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("runtime expected 200, got %d: %s", resp.StatusCode, body)
	}
	rawRuntime := string(body)
	for _, secret := range []string{
		"super-secret-hmac-key",
		"cdn-purge-signing-secret-xyz",
		"secret-query-param",
		"oidc-super-secret-value",
		"smtp-super-secret-password-999",
	} {
		if strings.Contains(rawRuntime, secret) {
			t.Fatalf("runtime response leaked secret %q: %s", secret, rawRuntime)
		}
	}
	var rtResp struct {
		Runtime struct {
			Version  string   `json:"version"`
			Planes   []string `json:"planes"`
			Database struct {
				Driver string `json:"driver"`
			} `json:"database"`
			Media struct {
				Driver         string `json:"driver"`
				CDNURLTemplate string `json:"cdnUrlTemplate"`
			} `json:"media"`
			CDNPurge struct {
				Enabled     bool   `json:"enabled"`
				WebhookHost string `json:"webhookHost"`
				Signed      bool   `json:"signed"`
			} `json:"cdnPurge"`
			Auth struct {
				OIDCEnabled bool   `json:"oidcEnabled"`
				OIDCIssuer  string `json:"oidcIssuer"`
			} `json:"auth"`
			Collab struct {
				Enabled  bool   `json:"enabled"`
				Protocol string `json:"protocol"`
			} `json:"collab"`
			SMTP struct {
				Configured   bool   `json:"configured"`
				Verified     bool   `json:"verified"`
				Host         string `json:"host"`
				Port         int    `json:"port"`
				From         string `json:"from"`
				TLSMode      string `json:"tlsMode"`
				HasAuth      bool   `json:"hasAuth"`
				AdminBaseURL string `json:"adminBaseUrl"`
			} `json:"smtp"`
		} `json:"runtime"`
	}
	if err := json.Unmarshal(body, &rtResp); err != nil {
		t.Fatalf("unmarshal runtime: %v", err)
	}
	if rtResp.Runtime.Database.Driver != "sqlite" {
		t.Fatalf("expected sqlite driver, got %q", rtResp.Runtime.Database.Driver)
	}
	if rtResp.Runtime.Media.Driver != "local" || rtResp.Runtime.Media.CDNURLTemplate != "https://cdn.example.com/{key}" {
		t.Fatalf("unexpected media runtime: %+v", rtResp.Runtime.Media)
	}
	if !rtResp.Runtime.CDNPurge.Enabled || rtResp.Runtime.CDNPurge.WebhookHost != "purge.example.com" || !rtResp.Runtime.CDNPurge.Signed {
		t.Fatalf("unexpected cdnPurge runtime: %+v", rtResp.Runtime.CDNPurge)
	}
	if !rtResp.Runtime.Auth.OIDCEnabled || rtResp.Runtime.Auth.OIDCIssuer != "https://idp.example.com" {
		t.Fatalf("unexpected auth runtime: %+v", rtResp.Runtime.Auth)
	}
	if !rtResp.Runtime.Collab.Enabled || rtResp.Runtime.Collab.Protocol != "yjs-v1+presence" {
		t.Fatalf("unexpected collab runtime: %+v", rtResp.Runtime.Collab)
	}
	if !rtResp.Runtime.SMTP.Configured || rtResp.Runtime.SMTP.Verified ||
		rtResp.Runtime.SMTP.Host != "smtp.example.com" || rtResp.Runtime.SMTP.Port != 587 ||
		rtResp.Runtime.SMTP.From != "OvertCMS <noreply@example.com>" || rtResp.Runtime.SMTP.TLSMode != "starttls" ||
		!rtResp.Runtime.SMTP.HasAuth || rtResp.Runtime.SMTP.AdminBaseURL != "https://admin.example.com" {
		t.Fatalf("unexpected smtp runtime: %+v", rtResp.Runtime.SMTP)
	}

	// 4. Create a post type + entry, then export via HTTP
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "articles",
		"singularName": "Article",
		"pluralName":   "Articles",
		"fields": []map[string]any{
			{"key": "title", "type": "string", "label": "Title", "required": true},
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create post type expected 201, got %d: %s", resp.StatusCode, body)
	}
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/sites/default/collections/articles/entries", map[string]any{
		"slug": "hello-world",
		"data": map[string]any{"title": "Hello World"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create entry expected 201, got %d: %s", resp.StatusCode, body)
	}

	resp, exportedNDJSON := doAuthReq(t, http.MethodGet, base+"/admin-api/v1/sites/default/export", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("export expected 200, got %d: %s", resp.StatusCode, exportedNDJSON)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/x-ndjson") {
		t.Fatalf("expected ndjson content-type, got %q", ct)
	}
	if !strings.Contains(string(exportedNDJSON), `"type":"post_type"`) || !strings.Contains(string(exportedNDJSON), `"hello-world"`) {
		t.Fatalf("export missing expected records: %s", string(exportedNDJSON))
	}

	// 5. Dry-run import via multipart upload returns 200 valid=true without requiring Step-Up MFA
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	fw, err := mw.CreateFormFile("file", "default-export.ndjson")
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	_, _ = fw.Write(exportedNDJSON)
	_ = mw.Close()

	req, _ := http.NewRequest(http.MethodPost, base+"/admin-api/v1/sites/default/import?dryRun=true", &mpBuf)
	req.Header.Set("Authorization", "Bearer "+ownerAuth.AccessToken)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	mpResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("multipart dry-run: %v", err)
	}
	mpBody, _ := io.ReadAll(mpResp.Body)
	_ = mpResp.Body.Close()
	if mpResp.StatusCode != http.StatusOK {
		t.Fatalf("dry-run expected 200, got %d: %s", mpResp.StatusCode, mpBody)
	}
	var dryRes struct {
		Valid   bool               `json:"valid"`
		Summary core.ImportSummary `json:"summary"`
	}
	if err := json.Unmarshal(mpBody, &dryRes); err != nil {
		t.Fatalf("unmarshal dry-run: %v", err)
	}
	if !dryRes.Valid || dryRes.Summary.PostTypes != 1 || dryRes.Summary.Entries != 1 {
		t.Fatalf("unexpected dry-run summary: %+v", dryRes)
	}

	// 6. Invalid archive dry-run returns 200 valid=false with structured summary.errors
	badReq, _ := http.NewRequest(http.MethodPost, base+"/admin-api/v1/sites/default/import?dryRun=true", strings.NewReader("{not-json}\n"))
	badReq.Header.Set("Authorization", "Bearer "+ownerAuth.AccessToken)
	badReq.Header.Set("Content-Type", "application/x-ndjson")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("bad dry-run: %v", err)
	}
	badBody, _ := io.ReadAll(badResp.Body)
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusOK {
		t.Fatalf("bad dry-run expected 200 with valid=false, got %d: %s", badResp.StatusCode, badBody)
	}
	var badDryRes struct {
		Valid   bool               `json:"valid"`
		Summary core.ImportSummary `json:"summary"`
	}
	if err := json.Unmarshal(badBody, &badDryRes); err != nil {
		t.Fatalf("unmarshal bad dry-run: %v", err)
	}
	if badDryRes.Valid || len(badDryRes.Summary.Errors) == 0 {
		t.Fatalf("expected invalid dry-run with errors, got %+v", badDryRes)
	}

	// 7. Non-dry-run import requires fresh Step-Up MFA when MFA is enrolled
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/auth/mfa/totp/enroll", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll totp expected 200, got %d: %s", resp.StatusCode, body)
	}
	var enrollRes struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(body, &enrollRes)
	totpCode, _ := auth.GenerateTOTPCode(enrollRes.Secret, now.Unix()/30)
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/auth/mfa/totp/confirm", map[string]any{"code": totpCode}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("confirm totp expected 200, got %d: %s", resp.StatusCode, body)
	}

	// Advance clock past StepUpMFATTL (15m) so the token requires fresh Step-Up MFA
	now = now.Add(20 * time.Minute)
	// Without fresh step-up, non-dry-run import is rejected with 403 step_up_mfa_required
	liveReq, _ := http.NewRequest(http.MethodPost, base+"/admin-api/v1/sites/default/import", bytes.NewReader(exportedNDJSON))
	liveReq.Header.Set("Authorization", "Bearer "+ownerAuth.AccessToken)
	liveReq.Header.Set("Content-Type", "application/x-ndjson")
	liveResp, _ := http.DefaultClient.Do(liveReq)
	liveBody, _ := io.ReadAll(liveResp.Body)
	_ = liveResp.Body.Close()
	env := assertCanonicalError(t, liveResp, liveBody, http.StatusForbidden)
	if env.Error.Code != "step_up_mfa_required" {
		t.Fatalf("expected step_up_mfa_required, got %s", env.Error.Code)
	}

	// After step-up MFA, live import succeeds
	freshCode, _ := auth.GenerateTOTPCode(enrollRes.Secret, now.Unix()/30)
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/auth/mfa/step-up", map[string]any{
		"method":   "totp",
		"totpCode": freshCode,
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("step-up expected 200, got %d: %s", resp.StatusCode, body)
	}
	var stepRes core.StepUpMFAResult
	_ = json.Unmarshal(body, &stepRes)
	liveReq2, _ := http.NewRequest(http.MethodPost, base+"/admin-api/v1/sites/default/import", bytes.NewReader(exportedNDJSON))
	liveReq2.Header.Set("Authorization", "Bearer "+stepRes.AccessToken)
	liveReq2.Header.Set("Content-Type", "application/x-ndjson")
	liveResp2, err := http.DefaultClient.Do(liveReq2)
	if err != nil {
		t.Fatalf("live import: %v", err)
	}
	liveBody2, _ := io.ReadAll(liveResp2.Body)
	_ = liveResp2.Body.Close()
	if liveResp2.StatusCode != http.StatusOK {
		t.Fatalf("live import expected 200, got %d: %s", liveResp2.StatusCode, liveBody2)
	}
}
