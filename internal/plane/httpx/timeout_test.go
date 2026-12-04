package httpx_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"

	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

func TestRequestTimeoutDefaults(t *testing.T) {
	if httpx.DefaultDeliveryTimeout != 15*time.Second {
		t.Fatalf("unexpected DefaultDeliveryTimeout: %v", httpx.DefaultDeliveryTimeout)
	}
	if httpx.DefaultAPITimeout != 30*time.Second {
		t.Fatalf("unexpected DefaultAPITimeout: %v", httpx.DefaultAPITimeout)
	}
	if httpx.DefaultLongRunningTimeout != 5*time.Minute {
		t.Fatalf("unexpected DefaultLongRunningTimeout: %v", httpx.DefaultLongRunningTimeout)
	}
}

func TestRequestTimeoutContextDeadlineWithResponseRecorder(t *testing.T) {
	var (
		hasDeadline bool
		remaining   time.Duration
	)
	handler := httpx.RequestTimeout(2 * time.Second)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dl, ok := r.Context().Deadline()
		hasDeadline = ok
		remaining = time.Until(dl)
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if !hasDeadline {
		t.Fatal("expected request context to have a deadline")
	}
	if remaining <= 0 || remaining > 2*time.Second {
		t.Fatalf("expected remaining deadline in (0, 2s], got %v", remaining)
	}

	// Non-positive duration must be a no-op.
	noOpDeadline := false
	noOpHandler := httpx.RequestTimeout(0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, noOpDeadline = r.Context().Deadline()
		w.WriteHeader(http.StatusNoContent)
	}))
	rec2 := httptest.NewRecorder()
	noOpHandler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/noop", nil))
	if noOpDeadline {
		t.Fatal("expected non-positive RequestTimeout to leave context without deadline")
	}

	// ClearDeadlines must gracefully ignore httptest.ResponseRecorder (http.ErrNotSupported) and nil.
	httpx.ClearDeadlines(rec)
	httpx.ClearDeadlines(nil)
}

func TestRequestTimeoutRealHTTPServerAndSiblingRoutes(t *testing.T) {
	r := httpx.NewBaseRouter("agent", slog.New(slog.NewTextHandler(io.Discard, nil)))

	r.Group(func(std chi.Router) {
		std.Use(httpx.RequestTimeout(150 * time.Millisecond))
		std.Get("/fast", func(w http.ResponseWriter, req *http.Request) {
			dl, ok := req.Context().Deadline()
			if !ok {
				t.Error("expected context deadline on /fast")
			}
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"remainingMs": time.Until(dl).Milliseconds()})
		})
		std.Get("/slow", func(w http.ResponseWriter, req *http.Request) {
			select {
			case <-req.Context().Done():
				w.WriteHeader(http.StatusGatewayTimeout)
			case <-time.After(2 * time.Second):
				w.WriteHeader(http.StatusOK)
			}
		})
		std.Get("/media", func(w http.ResponseWriter, req *http.Request) {
			dl, ok := req.Context().Deadline()
			if !ok {
				t.Error("expected deadline on GET /media")
			}
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"remainingMs": time.Until(dl).Milliseconds()})
		})
	})

	// Sibling group on the same path with a longer timeout must NOT inherit the shorter group's deadline.
	r.Group(func(lr chi.Router) {
		lr.Use(httpx.RequestTimeout(5 * time.Second))
		lr.Post("/media", func(w http.ResponseWriter, req *http.Request) {
			dl, ok := req.Context().Deadline()
			if !ok {
				t.Error("expected deadline on POST /media")
			}
			rem := time.Until(dl)
			if rem < 2*time.Second {
				t.Errorf("expected POST /media to receive long-running deadline (~5s), got %v", rem)
			}
			httpx.WriteJSON(w, http.StatusCreated, map[string]any{"ok": true})
		})
	})

	srv := httptest.NewServer(r)
	defer srv.Close()

	client := srv.Client()

	// 1. Fast request succeeds and keep-alive connection remains reusable after deadline expires.
	resp, err := client.Get(srv.URL + "/fast")
	if err != nil {
		t.Fatalf("GET /fast: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /fast, got %d", resp.StatusCode)
	}

	// Wait past the first request's 150ms deadline and issue another request over the same client pool.
	time.Sleep(200 * time.Millisecond)
	resp2, err := client.Get(srv.URL + "/fast")
	if err != nil {
		t.Fatalf("second GET /fast on keep-alive client: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on second /fast, got %d", resp2.StatusCode)
	}

	// 2. Slow request cancels promptly when timeout elapses.
	start := time.Now()
	respSlow, err := client.Get(srv.URL + "/slow")
	elapsed := time.Since(start)
	if err == nil {
		_, _ = io.Copy(io.Discard, respSlow.Body)
		_ = respSlow.Body.Close()
	}
	if elapsed > 1*time.Second {
		t.Fatalf("expected /slow to abort near 150ms, took %v", elapsed)
	}

	// 3. Sibling GET /media and POST /media receive independent deadlines, and DELETE /media returns 405.
	respPost, err := client.Post(srv.URL+"/media", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /media: %v", err)
	}
	_, _ = io.Copy(io.Discard, respPost.Body)
	_ = respPost.Body.Close()
	if respPost.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on POST /media, got %d", respPost.StatusCode)
	}

	delReq, _ := http.NewRequestWithContext(context.Background(), http.MethodDelete, srv.URL+"/media", nil)
	respDel, err := client.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /media: %v", err)
	}
	_, _ = io.Copy(io.Discard, respDel.Body)
	_ = respDel.Body.Close()
	if respDel.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on DELETE /media, got %d", respDel.StatusCode)
	}
}

func TestClearDeadlinesPreservesWebSocketUpgradeThroughMiddleware(t *testing.T) {
	r := httpx.NewBaseRouter("admin", slog.New(slog.NewTextHandler(io.Discard, nil)))

	// Simulate an outer short deadline on the underlying connection, then clear it
	// immediately before WebSocket upgrade via httpx.ClearDeadlines(w).
	r.Get("/ws", func(w http.ResponseWriter, req *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
		_ = rc.SetWriteDeadline(time.Now().Add(40 * time.Millisecond))

		httpx.ClearDeadlines(w)

		upgrader := websocket.Upgrader{
			CheckOrigin: func(*http.Request) bool { return true },
		}
		conn, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		for {
			mt, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(mt, msg); err != nil {
				return
			}
		}
	})

	srv := httptest.NewServer(r)
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial websocket: %v (resp=%v)", err, resp)
	}
	defer conn.Close()

	// Sleep well past the 40ms deadline that was cleared before upgrade.
	time.Sleep(120 * time.Millisecond)

	if err := conn.WriteMessage(websocket.TextMessage, []byte("hello-ws")); err != nil {
		t.Fatalf("write websocket message after cleared deadline: %v", err)
	}
	_, got, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read websocket echo after cleared deadline: %v", err)
	}
	if string(got) != "hello-ws" {
		t.Fatalf("expected echo 'hello-ws', got %q", string(got))
	}
}
