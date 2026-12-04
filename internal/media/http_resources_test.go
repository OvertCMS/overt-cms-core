package media

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestS3StorageDefaultTransportTuningAndCloseIdleConnections(t *testing.T) {
	s, err := NewS3Storage(S3Config{
		Endpoint:        "https://s3.example.com",
		Region:          "us-east-1",
		Bucket:          "media-bucket",
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "secret-key",
	})
	if err != nil {
		t.Fatalf("NewS3Storage: %v", err)
	}
	defer s.CloseIdleConnections()

	tr, ok := s.httpClient.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("expected *http.Transport, got %T", s.httpClient.Transport)
	}
	if tr == http.DefaultTransport {
		t.Fatal("S3Storage must not share global http.DefaultTransport")
	}
	if tr.MaxIdleConns != 64 {
		t.Fatalf("expected MaxIdleConns=64, got %d", tr.MaxIdleConns)
	}
	if tr.MaxIdleConnsPerHost != 32 {
		t.Fatalf("expected MaxIdleConnsPerHost=32, got %d", tr.MaxIdleConnsPerHost)
	}
	if tr.IdleConnTimeout != 90*time.Second {
		t.Fatalf("expected IdleConnTimeout=90s, got %v", tr.IdleConnTimeout)
	}
	if tr.TLSHandshakeTimeout != 10*time.Second {
		t.Fatalf("expected TLSHandshakeTimeout=10s, got %v", tr.TLSHandshakeTimeout)
	}
	if tr.ResponseHeaderTimeout != 30*time.Second {
		t.Fatalf("expected ResponseHeaderTimeout=30s, got %v", tr.ResponseHeaderTimeout)
	}
	if s.httpClient.Timeout != 0 {
		t.Fatalf("expected default S3 httpClient.Timeout == 0 for streaming downloads/uploads, got %v", s.httpClient.Timeout)
	}

	// Nil receiver must be safe.
	var nilS3 *S3Storage
	nilS3.CloseIdleConnections()
}

func TestS3StorageGetRangeForwardsHeaderAndHandles416(t *testing.T) {
	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	var gotRange string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRange = r.Header.Get("Range")
		if gotRange == "bytes=0-9" {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Range", "bytes 0-9/36")
			w.Header().Set("ETag", `"etag-range-1"`)
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[:10])
			return
		}
		if gotRange == "bytes=100-200" {
			w.Header().Set("Content-Range", "bytes */36")
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			_, _ = w.Write([]byte(`<Error><Code>InvalidRange</Code></Error>`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	s, err := NewS3Storage(S3Config{
		Endpoint:        srv.URL,
		Region:          "us-east-1",
		Bucket:          "range-bucket",
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "secret-key",
		ForcePathStyle:  true,
	})
	if err != nil {
		t.Fatalf("NewS3Storage: %v", err)
	}
	defer s.CloseIdleConnections()

	obj, err := s.GetRange(context.Background(), "site-1/video.bin", "bytes=0-9")
	if err != nil {
		t.Fatalf("GetRange 206: %v", err)
	}
	defer func() { _ = obj.Body.Close() }()
	body, err := io.ReadAll(obj.Body)
	if err != nil {
		t.Fatalf("read range body: %v", err)
	}
	if gotRange != "bytes=0-9" {
		t.Fatalf("expected S3 request Range=bytes=0-9, got %q", gotRange)
	}
	if obj.StatusCode != http.StatusPartialContent || obj.ContentRange != "bytes 0-9/36" || obj.ContentLength != 10 || obj.ETag != `"etag-range-1"` {
		t.Fatalf("unexpected RangeObject metadata: %+v", obj)
	}
	if string(body) != "0123456789" {
		t.Fatalf("unexpected range bytes: %q", string(body))
	}

	r416, err := s.GetRange(context.Background(), "site-1/video.bin", "bytes=100-200")
	if err != nil {
		t.Fatalf("GetRange 416: %v", err)
	}
	if r416.StatusCode != http.StatusRequestedRangeNotSatisfiable || r416.ContentRange != "bytes */36" || r416.Body != nil {
		t.Fatalf("unexpected 416 RangeObject: %+v", r416)
	}
}

func TestSafeFetcherRestrictsPortsAndSanitizesDialErrors(t *testing.T) {
	f := NewSafeFetcher()
	defer f.CloseIdleConnections()

	for _, blocked := range []string{
		"http://example.com:22/file.png",
		"http://example.com:6379/file.png",
		"http://example.com:8080/file.png",
		"http://example.com:443/file.png",
		"https://example.com:80/file.png",
		"https://example.com:8443/file.png",
	} {
		if _, err := f.Fetch(context.Background(), blocked, 1024); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked for non-default port %q, got %v", blocked, err)
		}
	}

	// Default ports (80 for http, 443 for https) pass URL validation.
	if _, err := f.validateURL("http://example.com:80/a.png"); err != nil {
		t.Fatalf("expected http:80 to pass validateURL, got %v", err)
	}
	if _, err := f.validateURL("https://example.com:443/a.png"); err != nil {
		t.Fatalf("expected https:443 to pass validateURL, got %v", err)
	}

	// Dial failure against closed port must return generic ErrMediaUnreachable without raw dial/socket details.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	fAllow := NewSafeFetcher()
	fAllow.AllowPrivateForTest = true
	defer fAllow.CloseIdleConnections()

	_, fetchErr := fAllow.Fetch(context.Background(), "http://"+closedAddr+"/img.png", 1024)
	if !errors.Is(fetchErr, ErrMediaUnreachable) {
		t.Fatalf("expected ErrMediaUnreachable on dial failure, got %v", fetchErr)
	}
	errStr := strings.ToLower(fetchErr.Error())
	for _, leaked := range []string{"connection refused", "dial tcp", "127.0.0.1", closedAddr} {
		if strings.Contains(errStr, strings.ToLower(leaked)) {
			t.Fatalf("sanitized ErrMediaUnreachable leaked raw dial/socket detail %q: %q", leaked, fetchErr.Error())
		}
	}
}

func TestS3StorageErrorPathsDrainBodyForKeepAliveReuse(t *testing.T) {
	var (
		mu          sync.Mutex
		remoteAddrs = make(map[string]struct{})
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		remoteAddrs[r.RemoteAddr] = struct{}{}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/xml")
		if strings.Contains(r.URL.Path, "missing") {
			w.WriteHeader(http.StatusNotFound)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`<Error><Code>NoSuchKey</Code></Error>`))
			}
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(`<Error><Code>InternalError</Code></Error>`))
		}
	}))
	defer srv.Close()

	s, err := NewS3Storage(S3Config{
		Endpoint:        srv.URL,
		Region:          "us-east-1",
		Bucket:          "test-bucket",
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "secret-key",
		ForcePathStyle:  true,
	})
	if err != nil {
		t.Fatalf("NewS3Storage: %v", err)
	}
	defer s.CloseIdleConnections()

	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := s.Get(ctx, "site-1/missing.png"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Get missing: expected ErrNotFound, got %v", err)
		}
		if _, err := s.Get(ctx, "site-1/boom.png"); err == nil {
			t.Fatal("Get 500: expected error")
		}
		if _, err := s.ReadHead(ctx, "site-1/missing.png", 64); !errors.Is(err, ErrNotFound) {
			t.Fatalf("ReadHead missing: expected ErrNotFound, got %v", err)
		}
		if _, err := s.ReadHead(ctx, "site-1/boom.png", 64); err == nil {
			t.Fatal("ReadHead 500: expected error")
		}
		if _, err := s.Stat(ctx, "site-1/missing.png"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Stat missing: expected ErrNotFound, got %v", err)
		}
		if _, err := s.Stat(ctx, "site-1/boom.png"); err == nil {
			t.Fatal("Stat 500: expected error")
		}
	}

	mu.Lock()
	conns := len(remoteAddrs)
	mu.Unlock()
	if conns != 1 {
		t.Fatalf("expected HTTP/1.1 keep-alive connection reuse across S3 error responses (1 TCP conn), got %d", conns)
	}
}

func TestSafeFetcherTransportTuningAndErrorBodyDrain(t *testing.T) {
	f := NewSafeFetcher()
	defer f.CloseIdleConnections()

	if f.defaultTransport == nil || f.defaultTransport.MaxIdleConnsPerHost != 8 {
		t.Fatalf("expected SafeFetcher defaultTransport MaxIdleConnsPerHost=8, got %+v", f.defaultTransport)
	}

	var (
		mu          sync.Mutex
		remoteAddrs = make(map[string]struct{})
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		remoteAddrs[r.RemoteAddr] = struct{}{}
		mu.Unlock()

		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found error body"))
	}))
	defer srv.Close()

	f.AllowPrivateForTest = true
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		if _, err := f.Fetch(ctx, srv.URL+"/missing.png", 1024); !errors.Is(err, ErrMediaUnreachable) {
			t.Fatalf("iteration %d: expected ErrMediaUnreachable, got %v", i, err)
		}
	}

	mu.Lock()
	conns := len(remoteAddrs)
	mu.Unlock()
	if conns != 1 {
		t.Fatalf("expected HTTP/1.1 keep-alive reuse across non-2xx Fetch responses (1 TCP conn), got %d", conns)
	}
}
