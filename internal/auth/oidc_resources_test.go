package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestOIDCClientTransportTuningCloseIdleAndJWKSErrorDrain(t *testing.T) {
	defaultClient, err := NewOIDCClient(OIDCConfig{
		Issuer:      "https://idp.example.com",
		ClientID:    "client-1",
		RedirectURL: "https://cms.example.com/callback",
	})
	if err != nil {
		t.Fatalf("NewOIDCClient: %v", err)
	}
	defer defaultClient.CloseIdleConnections()

	tr, ok := defaultClient.httpClient.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("expected *http.Transport, got %T", defaultClient.httpClient.Transport)
	}
	if tr.MaxIdleConnsPerHost != 8 {
		t.Fatalf("expected OIDC transport MaxIdleConnsPerHost=8, got %d", tr.MaxIdleConnsPerHost)
	}

	// Nil receiver must be safe.
	var nilOIDC *OIDCClient
	nilOIDC.CloseIdleConnections()

	// Verify fetchJWKS drains non-200 error bodies so keep-alive connections are reused.
	var (
		mu          sync.Mutex
		remoteAddrs = make(map[string]struct{})
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		remoteAddrs[r.RemoteAddr] = struct{}{}
		mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"temporary_unavailable"}`))
	}))
	defer srv.Close()

	testClient, err := NewOIDCClient(OIDCConfig{
		Issuer:      srv.URL,
		ClientID:    "client-1",
		RedirectURL: "https://cms.example.com/callback",
		HTTPClient:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewOIDCClient test: %v", err)
	}
	defer testClient.CloseIdleConnections()

	for i := 0; i < 4; i++ {
		if _, _, err := testClient.fetchJWKS(context.Background(), srv.URL+"/jwks.json", true); err == nil {
			t.Fatalf("iteration %d: expected error on HTTP 500 JWKS response", i)
		}
	}

	mu.Lock()
	conns := len(remoteAddrs)
	mu.Unlock()
	if conns != 1 {
		t.Fatalf("expected HTTP/1.1 keep-alive connection reuse across JWKS error responses (1 TCP conn), got %d", conns)
	}
}
