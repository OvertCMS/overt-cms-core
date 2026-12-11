package worker_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
	"github.com/OvertCMS/overt-cms-core/internal/worker"
)

func TestWorkerRendersPayloadTemplateAndReRendersOnReplay(t *testing.T) {
	ctx := context.Background()

	var (
		mu       sync.Mutex
		bodies   [][]byte
		sigs     []string
		stamps   []string
		failNext = true
	)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, raw)
		sigs = append(sigs, r.Header.Get("X-OvertCMS-Signature"))
		stamps = append(stamps, r.Header.Get("X-OvertCMS-Timestamp"))
		shouldFail := failNext
		mu.Unlock()

		var check map[string]any
		_ = json.Unmarshal(raw, &check)
		if shouldFail && check["event_type"] == nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"message":"\"event_type\" wasn't supplied."}`))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	st, err := sqlite.Open(ctx, t.TempDir()+"/worker_tpl.db")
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
	_, site, err := eng.BootstrapDefaultSite(ctx)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Owner"}

	// 1. Create webhook initially WITHOUT payloadTemplate -> simulates GitHub rejecting raw envelope with 422.
	whRes, err := eng.CreateWebhook(ctx, site.Slug, actor, core.CreateWebhookInput{
		Name:   "GitHub Actions",
		URL:    target.URL,
		Events: []string{"entry.published"},
	})
	if err != nil {
		t.Fatalf("CreateWebhook: %v", err)
	}

	ev := &domain.OutboxEvent{
		ID:            domain.NewID(),
		SiteID:        site.ID,
		EventType:     "entry.published",
		ResourceType:  "entry",
		ResourceID:    "ent_99",
		Payload:       json.RawMessage(`{"event":"entry.published","siteId":"` + site.ID + `","resourceType":"entry","resourceId":"ent_99","timestamp":"2026-12-12T00:00:00Z","data":{"slug":"launch-post"}}`),
		Status:        domain.OutboxStatusPending,
		NextAttemptAt: eng.Now().Add(-time.Second),
		CreatedAt:     eng.Now(),
	}
	if err := st.Outbox().Create(ctx, ev); err != nil {
		t.Fatalf("create outbox event: %v", err)
	}

	wk := worker.New(eng, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	_ = wk.RunOnce(ctx)

	dels, err := eng.ListWebhookDeliveries(ctx, site.Slug, whRes.Webhook.ID, "", 10, "")
	if err != nil || len(dels.Deliveries) != 1 {
		t.Fatalf("expected 1 delivery, got err=%v len=%d", err, len(dels.Deliveries))
	}
	if dels.Deliveries[0].Status != domain.WebhookDeliveryStatusFailed || dels.Deliveries[0].HTTPStatus != http.StatusUnprocessableEntity {
		t.Fatalf("expected failed HTTP 422 delivery, got %+v", dels.Deliveries[0])
	}

	// 2. Fix webhook by adding GitHub repository_dispatch payloadTemplate, then Replay the failed delivery!
	tpl := `{"event_type":"cms_publish","client_payload":{"slug":"{{data.slug}}","event":"{{event}}"}}`
	if _, err := eng.UpdateWebhook(ctx, site.Slug, whRes.Webhook.ID, actor, core.UpdateWebhookInput{
		PayloadTemplate: &tpl,
	}); err != nil {
		t.Fatalf("UpdateWebhook: %v", err)
	}
	if _, err := eng.ReplayWebhookDelivery(ctx, site.Slug, whRes.Webhook.ID, dels.Deliveries[0].ID, actor); err != nil {
		t.Fatalf("ReplayWebhookDelivery: %v", err)
	}
	_ = wk.RunOnce(ctx)

	delsAfter, err := eng.ListWebhookDeliveries(ctx, site.Slug, whRes.Webhook.ID, "", 10, "")
	if err != nil || len(delsAfter.Deliveries) != 1 {
		t.Fatalf("list after replay: %v", err)
	}
	if delsAfter.Deliveries[0].Status != domain.WebhookDeliveryStatusDelivered || delsAfter.Deliveries[0].HTTPStatus != http.StatusNoContent {
		t.Fatalf("expected replayed delivery to succeed with HTTP 204, got %+v", delsAfter.Deliveries[0])
	}

	mu.Lock()
	lastBody := bodies[len(bodies)-1]
	lastSig := sigs[len(sigs)-1]
	lastTS := stamps[len(stamps)-1]
	mu.Unlock()

	if !worker.VerifyWebhookSignature(whRes.SigningSecret, lastTS, lastBody, lastSig) {
		t.Fatalf("HMAC signature did not verify over rendered payload: body=%s sig=%s", string(lastBody), lastSig)
	}
	var got struct {
		EventType     string            `json:"event_type"`
		ClientPayload map[string]string `json:"client_payload"`
	}
	if err := json.Unmarshal(lastBody, &got); err != nil {
		t.Fatalf("unmarshal rendered body: %v", err)
	}
	if got.EventType != "cms_publish" || got.ClientPayload["slug"] != "launch-post" || got.ClientPayload["event"] != "entry.published" {
		t.Fatalf("unexpected rendered payload: %+v", got)
	}
}
