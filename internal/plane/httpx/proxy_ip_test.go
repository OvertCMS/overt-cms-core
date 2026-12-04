package httpx_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

func TestTrustedProxyClientIPResolution(t *testing.T) {
	defaultPrefixes := httpx.ParseTrustedProxyPrefixes(nil)

	t.Run("disabled ignores proxy headers from private peer", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/admin-api/v1/auth/login", nil)
		req.RemoteAddr = "172.30.0.10:52341"
		req.Header.Set("X-Forwarded-For", "203.0.113.55")
		req.Header.Set("X-Real-IP", "203.0.113.99")

		if got := httpx.ResolveClientIP(req, false, defaultPrefixes); got != "172.30.0.10" {
			t.Fatalf("expected peer IP 172.30.0.10 when trustProxy=false, got %q", got)
		}
	})

	t.Run("enabled ignores proxy headers from untrusted public peer", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/agent/v1/schema", nil)
		req.RemoteAddr = "198.51.100.20:41234"
		req.Header.Set("X-Forwarded-For", "203.0.113.55")

		if got := httpx.ResolveClientIP(req, true, defaultPrefixes); got != "198.51.100.20" {
			t.Fatalf("expected direct peer IP 198.51.100.20 for untrusted peer, got %q", got)
		}
	})

	t.Run("enabled walks XFF right-to-left resisting left-side spoofing", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/agent/v1/schema", nil)
		req.RemoteAddr = "172.30.0.10:44123"
		req.Header.Add("X-Forwarded-For", "1.2.3.4, 203.0.113.42")
		req.Header.Add("X-Forwarded-For", "10.0.0.5")

		if got := httpx.ResolveClientIP(req, true, defaultPrefixes); got != "203.0.113.42" {
			t.Fatalf("expected rightmost untrusted IP 203.0.113.42, got %q", got)
		}
	})

	t.Run("enabled fails closed on malformed rightmost XFF entry", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/agent/v1/schema", nil)
		req.RemoteAddr = "172.30.0.10:44123"
		req.Header.Set("X-Forwarded-For", "203.0.113.42, not-an-ip")

		if got := httpx.ResolveClientIP(req, true, defaultPrefixes); got != "172.30.0.10" {
			t.Fatalf("expected fail-closed peer IP 172.30.0.10, got %q", got)
		}
	})

	t.Run("enabled falls back to X-Real-IP when XFF is absent", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/agent/v1/schema", nil)
		req.RemoteAddr = "172.30.0.10:44123"
		req.Header.Set("X-Real-IP", "203.0.113.77")

		if got := httpx.ResolveClientIP(req, true, defaultPrefixes); got != "203.0.113.77" {
			t.Fatalf("expected X-Real-IP 203.0.113.77, got %q", got)
		}
	})

	t.Run("NewBaseRouterWithConfig propagates resolved client IP into ClientIP and RequestMeta", func(t *testing.T) {
		cfg := config.Default()
		cfg.TrustProxyHeaders = true
		cfg.TrustedProxyCIDRs = []string{"172.30.0.0/24"}

		r := httpx.NewBaseRouterWithConfig("test", cfg, nil)
		var gotClientIP, gotMetaIP string
		r.Get("/probe", func(w http.ResponseWriter, r *http.Request) {
			gotClientIP = httpx.ClientIP(r)
			gotMetaIP = core.RequestMetaFromContext(r.Context()).IPAddress
			w.WriteHeader(http.StatusOK)
		})

		req := httptest.NewRequest(http.MethodGet, "/probe", nil)
		req.RemoteAddr = "172.30.0.10:50000"
		req.Header.Set("X-Forwarded-For", "198.51.100.7, 203.0.113.88")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if gotClientIP != "203.0.113.88" || gotMetaIP != "203.0.113.88" {
			t.Fatalf("expected resolved client IP 203.0.113.88, got clientIP=%q metaIP=%q", gotClientIP, gotMetaIP)
		}
	})

	t.Run("config env parsing and validation for trusted proxy cidrs", func(t *testing.T) {
		env := map[string]string{
			"OVERTCMS_TRUST_PROXY_HEADERS": "true",
			"OVERTCMS_TRUSTED_PROXY_CIDRS": "172.30.0.0/24, 10.0.0.5",
		}
		cfg, err := config.Load(nil, func(k string) string { return env[k] })
		if err != nil {
			t.Fatalf("config.Load failed: %v", err)
		}
		if !cfg.TrustProxyHeaders || len(cfg.TrustedProxyCIDRs) != 2 {
			t.Fatalf("unexpected proxy config: %+v", cfg)
		}

		badEnv := map[string]string{
			"OVERTCMS_TRUST_PROXY_HEADERS": "true",
			"OVERTCMS_TRUSTED_PROXY_CIDRS": "not-a-cidr",
		}
		if _, err := config.Load(nil, func(k string) string { return badEnv[k] }); err == nil {
			t.Fatal("expected error for invalid OVERTCMS_TRUSTED_PROXY_CIDRS")
		}
	})
}
