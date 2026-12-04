package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/server"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func newBareTestServer(t *testing.T, modifyCfg func(*config.Config)) (*server.Server, *core.Engine) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "lifecycle.db")

	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.DBDSN = dbPath
	cfg.AuthRequired = false
	cfg.Bind = "127.0.0.1:0"
	if modifyCfg != nil {
		modifyCfg(&cfg)
	}

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	eng := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	srv, err := server.New(eng, cfg, logger)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return srv, eng
}

func TestServerLifecycleStateMachineTransitions(t *testing.T) {
	t.Run("Init -> Serving -> ErrAlreadyStarted -> Draining -> Stopped -> ErrServerClosed", func(t *testing.T) {
		srv, _ := newBareTestServer(t, nil)

		if err := srv.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		// Duplicate Start must return ErrAlreadyStarted.
		if err := srv.Start(context.Background()); !errors.Is(err, server.ErrAlreadyStarted) {
			t.Fatalf("expected ErrAlreadyStarted on second Start, got %v", err)
		}

		// Shutdown transitions Serving -> Draining -> Stopped.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		// Idempotent second Shutdown returns nil.
		if err := srv.Shutdown(ctx); err != nil {
			t.Fatalf("second Shutdown: %v", err)
		}
		// Restart after Shutdown MUST return ErrServerClosed (never reuse closed CollabHub/WaitGroup).
		if err := srv.Start(context.Background()); !errors.Is(err, server.ErrServerClosed) {
			t.Fatalf("expected ErrServerClosed on Start after Shutdown, got %v", err)
		}
	})

	t.Run("Shutdown before Start transitions Init -> Stopped", func(t *testing.T) {
		srv, _ := newBareTestServer(t, nil)
		if err := srv.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown from Init: %v", err)
		}
		if err := srv.Start(context.Background()); !errors.Is(err, server.ErrServerClosed) {
			t.Fatalf("expected ErrServerClosed after pre-start Shutdown, got %v", err)
		}
	})

	t.Run("Start failure rolls back Starting -> Init cleanly", func(t *testing.T) {
		// Occupy a local TCP port to force net.Listen failure.
		busyLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen busy port: %v", err)
		}
		busyAddr := busyLn.Addr().String()

		srv, _ := newBareTestServer(t, func(cfg *config.Config) {
			cfg.Bind = busyAddr
		})
		if err := srv.Start(context.Background()); err == nil {
			t.Fatal("expected Start to fail on occupied port")
		}
		// Free the port -> rolled-back server in Init state can now Start cleanly!
		_ = busyLn.Close()
		if err := srv.Start(context.Background()); err != nil {
			t.Fatalf("expected Start after rollback to succeed, got %v", err)
		}
		_ = srv.Shutdown(context.Background())
	})

	t.Run("Concurrent Start and Shutdown never panic on WaitGroup reuse", func(t *testing.T) {
		for i := 0; i < 15; i++ {
			srv, _ := newBareTestServer(t, func(cfg *config.Config) {
				cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin}
			})
			if err := srv.Start(context.Background()); err != nil {
				t.Fatalf("round %d Start: %v", i, err)
			}
			var wg sync.WaitGroup
			wg.Add(3)
			go func() {
				defer wg.Done()
				_ = srv.Shutdown(context.Background())
			}()
			go func() {
				defer wg.Done()
				_ = srv.Shutdown(context.Background())
			}()
			go func() {
				defer wg.Done()
				_ = srv.Start(context.Background())
			}()
			wg.Wait()
		}
	})

	t.Run("Canceling startup ctx does not silently kill Worker plane", func(t *testing.T) {
		srv, _ := newBareTestServer(t, func(cfg *config.Config) {
			cfg.Planes = []string{config.PlaneDelivery, config.PlaneWorker}
			cfg.WorkerPollInterval = 100 * time.Millisecond
		})
		startCtx, startCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := srv.Start(startCtx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		// Caller cancels startup ctx right after Start returns (standard Go pattern).
		startCancel()
		time.Sleep(50 * time.Millisecond)

		// Worker must still stop cleanly via Server.Shutdown without hanging or panicking.
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	})
}

func TestCollabSecurityFixes_OracleRevokedSessionAndSingletonLocale(t *testing.T) {
	srv, engine := setupTestServer(t, func(cfg *config.Config) {
		cfg.AuthRequired = true
		cfg.CookieSecure = false
		cfg.AccessTokenTTL = 1 * time.Hour
		cfg.SecretKey = "collab-sec-test-hmac-secret-0123456789"
		cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin}
		cfg.DeliveryBind = "127.0.0.1:0"
		cfg.AgentBind = "127.0.0.1:0"
		cfg.AdminBind = "127.0.0.1:0"
	})

	adminBase := "http://" + srv.Addr("admin")
	adminWSBase := "ws://" + srv.Addr("admin")
	wsOrigin := http.Header{"Origin": []string{adminBase}}

	// Setup owner & add "fr" locale to default site.
	resp, body := doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@sec.test",
		"password":    "OwnerSecret#1234",
		"displayName": "Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup owner: %d %s", resp.StatusCode, body)
	}
	var ownerAuth core.AuthResult
	_ = json.Unmarshal(body, &ownerAuth)
	ownerHdr := map[string]string{"Authorization": "Bearer " + ownerAuth.AccessToken}

	resp, body = doAuthReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default", map[string]any{
		"locales":       []string{"en", "fr"},
		"defaultLocale": "en",
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable fr locale: %d %s", resp.StatusCode, body)
	}

	// Create collection "posts" and singleton "home".
	for _, pt := range []map[string]any{
		{
			"slug": "posts", "singularName": "Post", "pluralName": "Posts",
			"fields": []map[string]any{{"key": "title", "type": "string", "label": "Title", "required": true}},
		},
		{
			"slug": "home", "kind": "singleton", "singularName": "Home", "pluralName": "Homes",
			"fields": []map[string]any{{"key": "headline", "type": "string", "label": "Headline", "required": true}},
		},
	} {
		resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", pt, ownerHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create post type %v: %d %s", pt["slug"], resp.StatusCode, body)
		}
	}

	// Create 1 post.
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries", map[string]any{
		"slug": "p1", "data": map[string]any{"title": "Post 1"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create post: %d %s", resp.StatusCode, body)
	}
	var p1 struct {
		Entry struct{ ID string } `json:"entry"`
	}
	_ = json.Unmarshal(body, &p1)

	// 1. A3: Non-existent entry probe with a valid ticket returns uniform 403 AND burns the ticket (no 404 oracle!).
	probeTok := mintCollabToken(t, fmt.Sprintf("%s/admin-api/v1/sites/default/collections/posts/entries/%s/collab-token", adminBase, p1.Entry.ID), ownerHdr)
	missingURL := fmt.Sprintf("%s/admin-api/v1/sites/default/collections/posts/entries/non-existent-id/collab?ticket=%s", adminWSBase, probeTok.Ticket)
	_, badResp, err := dialWS(t, missingURL, wsOrigin)
	if err == nil || badResp == nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected uniform 403 for missing-entry probe with valid ticket, got err=%v resp=%v", err, badResp)
	}
	_ = badResp.Body.Close()
	// Reusing that same ticket on the REAL entry MUST now fail 401 (burned!).
	realURL := fmt.Sprintf("%s/admin-api/v1/sites/default/collections/posts/entries/%s/collab?ticket=%s", adminWSBase, p1.Entry.ID, probeTok.Ticket)
	_, badResp, err = dialWS(t, realURL, wsOrigin)
	if err == nil || badResp == nil || badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected burned ticket to fail 401 on subsequent use, got err=%v resp=%v", err, badResp)
	}
	_ = badResp.Body.Close()

	// 2. Localized singleton (?locale=fr) propagates ?locale=fr into wsPath and connects cleanly!
	for _, loc := range []struct{ code, headline string }{{"en", "Hello"}, {"fr", "Bonjour"}} {
		resp, body = doAuthReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default/singletons/home?locale="+loc.code, map[string]any{
			"data": map[string]any{"headline": loc.headline},
		}, ownerHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("init singleton %s: %d %s", loc.code, resp.StatusCode, body)
		}
	}
	frTok := mintCollabToken(t, adminBase+"/admin-api/v1/sites/default/singletons/home/collab-token?locale=fr", ownerHdr)
	if frTok.WSPath != "/admin-api/v1/sites/default/singletons/home/collab?locale=fr" {
		t.Fatalf("expected wsPath to preserve ?locale=fr, got %q", frTok.WSPath)
	}
	frConn := mustDialWS(t, adminWSBase+frTok.WSPath+"&ticket="+frTok.Ticket, wsOrigin)
	frWelcome := readTextMsgUntil(t, frConn, func(m wsTextMsg) bool { return m.Type == "welcome" })
	if frWelcome.Self.UserID != ownerAuth.User.ID {
		t.Fatalf("unexpected fr singleton welcome: %+v", frWelcome)
	}
	_ = frConn.Close()

	// 3. A3: Ticket minted BEFORE Logout MUST be rejected 401 session_revoked after Logout!
	_, editorHdr, _ := inviteAndAcceptUser(t, adminBase, ownerHdr, "editor@sec.test", "editor", "Editor", nil)
	preLogoutTok := mintCollabToken(t, fmt.Sprintf("%s/admin-api/v1/sites/default/collections/posts/entries/%s/collab-token", adminBase, p1.Entry.ID), editorHdr)
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/logout", nil, editorHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout editor: %d %s", resp.StatusCode, body)
	}
	_, badResp, err = dialWS(t, adminWSBase+preLogoutTok.WSPath+"?ticket="+preLogoutTok.Ticket, wsOrigin)
	if err == nil || badResp == nil || badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected post-logout ticket redemption rejected 401, got err=%v resp=%v", err, badResp)
	}
	_ = badResp.Body.Close()

	// Suppress unused engine warning if needed.
	_ = engine
}
