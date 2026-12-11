package core_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestValidateAndRenderWebhookPayloadTemplate(t *testing.T) {
	envelope := json.RawMessage(`{
		"event": "entry.published",
		"siteId": "site_1",
		"resourceType": "entry",
		"resourceId": "ent_42",
		"timestamp": "2026-12-12T00:00:00Z",
		"data": {
			"slug": "hello-world",
			"title": "Quote \"safe\" & line\nbreak",
			"postType": "posts"
		}
	}`)

	t.Run("empty template preserves raw envelope", func(t *testing.T) {
		got := core.RenderWebhookPayload("", envelope)
		if string(got) != string(envelope) {
			t.Fatalf("expected raw envelope unchanged, got %s", string(got))
		}
	})

	t.Run("GitHub repository_dispatch static + raw data object", func(t *testing.T) {
		tpl := `{"event_type":"cms_publish","client_payload":{{data}}}`
		if _, issue := core.ValidateWebhookPayloadTemplate(tpl); issue != nil {
			t.Fatalf("expected valid template, got issue: %+v", issue)
		}
		got := core.RenderWebhookPayload(tpl, envelope)
		var out struct {
			EventType     string         `json:"event_type"`
			ClientPayload map[string]any `json:"client_payload"`
		}
		if err := json.Unmarshal(got, &out); err != nil {
			t.Fatalf("rendered JSON invalid: %v (%s)", err, string(got))
		}
		if out.EventType != "cms_publish" {
			t.Fatalf("unexpected event_type: %q", out.EventType)
		}
		if out.ClientPayload["slug"] != "hello-world" || out.ClientPayload["postType"] != "posts" {
			t.Fatalf("unexpected client_payload: %+v", out.ClientPayload)
		}
	})

	t.Run("GitHub workflow_dispatch with interpolated inputs", func(t *testing.T) {
		tpl := `{"ref":"main","inputs":{"event":"{{event}}","slug":"{{data.slug}}","title":"{{data.title}}"}}`
		if _, issue := core.ValidateWebhookPayloadTemplate(tpl); issue != nil {
			t.Fatalf("expected valid template, got issue: %+v", issue)
		}
		got := core.RenderWebhookPayload(tpl, envelope)
		var out struct {
			Ref    string            `json:"ref"`
			Inputs map[string]string `json:"inputs"`
		}
		if err := json.Unmarshal(got, &out); err != nil {
			t.Fatalf("rendered JSON invalid: %v (%s)", err, string(got))
		}
		if out.Ref != "main" || out.Inputs["event"] != "entry.published" || out.Inputs["slug"] != "hello-world" {
			t.Fatalf("unexpected workflow_dispatch body: %+v", out)
		}
		// Must safely JSON-escape quotes and newlines in title!
		if out.Inputs["title"] != "Quote \"safe\" & line\nbreak" {
			t.Fatalf("title not safely escaped/round-tripped: %q", out.Inputs["title"])
		}
	})

	t.Run("rejects invalid JSON or non-object root", func(t *testing.T) {
		for _, bad := range []string{`{bad json`, `"just a string"`, `123`, `{"a":1}{"b":2}`} {
			if _, issue := core.ValidateWebhookPayloadTemplate(bad); issue == nil {
				t.Fatalf("expected template %q to be rejected", bad)
			}
		}
	})
}

func TestWebhookPayloadTemplateTestEndpointAndErrorSnippet(t *testing.T) {
	ctx := context.Background()
	var (
		mu       sync.Mutex
		gotBody  []byte
		gotHdrs  http.Header
		respCode = http.StatusNoContent
		respBody = ""
	)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBody = b
		gotHdrs = r.Header.Clone()
		code := respCode
		body := respBody
		mu.Unlock()
		w.WriteHeader(code)
		if body != "" {
			_, _ = w.Write([]byte(body))
		}
	}))
	defer target.Close()

	st, err := sqlite.Open(ctx, t.TempDir()+"/test.db")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}

	cfg := config.Default()
	cfg.SecretKey = "1111111111111111111111111111111111111111111111111111111111111111"
	cfg.WebhookAllowPrivateIPs = true
	cfg.MediaLocalDir = t.TempDir()

	eng := core.NewEngine(st, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Owner"}

	// 1. Invalid payloadTemplate must be rejected with validation error.
	if _, err := eng.CreateWebhook(ctx, "default", actor, core.CreateWebhookInput{
		Name:            "Bad Template",
		URL:             target.URL,
		Events:          []string{"entry.published"},
		PayloadTemplate: `{"event_type":`,
	}); err == nil {
		t.Fatal("expected invalid payloadTemplate to be rejected")
	}

	// 2. Create GitHub repository_dispatch webhook (including Content-Type & Accept headers).
	created, err := eng.CreateWebhook(ctx, "default", actor, core.CreateWebhookInput{
		Name:   "GitHub Deploy",
		URL:    target.URL,
		Events: []string{"entry.published"},
		Headers: map[string]string{
			"Authorization":        "Bearer ghp_testtoken",
			"Accept":               "application/vnd.github+json",
			"X-GitHub-Api-Version": "2022-11-28",
			"Content-Type":         "application/json",
		},
		PayloadTemplate: `{"event_type":"cms_publish","client_payload":{"event":"{{event}}","site":"{{data.siteSlug}}"}}`,
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}
	if created.Webhook.PayloadTemplate == "" {
		t.Fatal("expected payloadTemplate persisted on webhook")
	}

	// 3. TestWebhook delivers synchronously and records HTTP 204 success.
	del, err := eng.TestWebhook(ctx, "default", created.Webhook.ID, actor)
	if err != nil {
		t.Fatalf("TestWebhook: %v", err)
	}
	if del.Status != domain.WebhookDeliveryStatusDelivered || del.HTTPStatus != http.StatusNoContent {
		t.Fatalf("expected delivered HTTP 204, got status=%s http=%d err=%q", del.Status, del.HTTPStatus, del.LastError)
	}
	mu.Lock()
	bodySnap := append([]byte(nil), gotBody...)
	hdrSnap := gotHdrs.Clone()
	mu.Unlock()

	var parsed struct {
		EventType     string            `json:"event_type"`
		ClientPayload map[string]string `json:"client_payload"`
	}
	if err := json.Unmarshal(bodySnap, &parsed); err != nil {
		t.Fatalf("unmarshal delivered body: %v (%s)", err, string(bodySnap))
	}
	if parsed.EventType != "cms_publish" || parsed.ClientPayload["event"] != "webhook.test" || parsed.ClientPayload["site"] != "default" {
		t.Fatalf("unexpected delivered payload: %+v", parsed)
	}
	if hdrSnap.Get("Accept") != "application/vnd.github+json" || hdrSnap.Get("Authorization") != "Bearer ghp_testtoken" {
		t.Fatalf("missing GitHub headers: %+v", hdrSnap)
	}

	// 4. Non-2xx response must include sanitized GitHub error body snippet in LastError.
	mu.Lock()
	respCode = http.StatusUnprocessableEntity
	respBody = "{\"message\":\"Invalid request.\\n\\n\\\"event_type\\\" wasn't supplied.\"}"
	mu.Unlock()

	failedDel, err := eng.TestWebhook(ctx, "default", created.Webhook.ID, actor)
	if err != nil {
		t.Fatalf("TestWebhook failure run: %v", err)
	}
	if failedDel.Status != domain.WebhookDeliveryStatusFailed || failedDel.HTTPStatus != http.StatusUnprocessableEntity {
		t.Fatalf("expected failed HTTP 422, got %+v", failedDel)
	}
	if !strings.Contains(failedDel.LastError, "HTTP 422") || !strings.Contains(failedDel.LastError, "event_type") {
		t.Fatalf("expected response body snippet in LastError, got %q", failedDel.LastError)
	}

	// 5. Clearing payloadTemplate via UpdateWebhook resets to default OvertCMS envelope.
	empty := ""
	upd, err := eng.UpdateWebhook(ctx, "default", created.Webhook.ID, actor, core.UpdateWebhookInput{
		PayloadTemplate: &empty,
	})
	if err != nil {
		t.Fatalf("clear payloadTemplate: %v", err)
	}
	if upd.Webhook.PayloadTemplate != "" {
		t.Fatalf("expected cleared payloadTemplate, got %q", upd.Webhook.PayloadTemplate)
	}
	mu.Lock()
	respCode = http.StatusOK
	respBody = ""
	mu.Unlock()
	if _, err := eng.TestWebhook(ctx, "default", created.Webhook.ID, actor); err != nil {
		t.Fatalf("TestWebhook default envelope: %v", err)
	}
	mu.Lock()
	defaultBody := string(gotBody)
	mu.Unlock()
	if !strings.Contains(defaultBody, `"resourceType":"webhook"`) {
		t.Fatalf("expected default OvertCMS envelope after clearing template, got %s", defaultBody)
	}
}
