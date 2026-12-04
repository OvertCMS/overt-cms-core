package delivery

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMediaStreamPerIPLimiterAndMinThroughputEnforcement(t *testing.T) {
	lim := newMediaStreamLimiter(2)
	if !lim.acquire("203.0.113.1") {
		t.Fatal("expected 1st stream for IP to succeed")
	}
	if !lim.acquire("203.0.113.1") {
		t.Fatal("expected 2nd stream for IP to succeed")
	}
	if lim.acquire("203.0.113.1") {
		t.Fatal("expected 3rd concurrent stream for same IP to be rejected")
	}
	// Different IP is unaffected.
	if !lim.acquire("203.0.113.2") {
		t.Fatal("expected separate IP stream to succeed")
	}
	lim.release("203.0.113.1")
	lim.release("203.0.113.1")
	lim.release("203.0.113.2")
	if len(lim.active) != 0 {
		t.Fatalf("expected active map cleaned up on release, got %d entries", len(lim.active))
	}

	// Simulate a slow trickle client after grace period (100 bytes over 15s < 4096 B/s).
	rec := httptest.NewRecorder()
	cw := newChunkDeadlineWriter(rec, time.Second)
	cw.startedAt = time.Now().Add(-15 * time.Second)
	cw.written = 100
	if _, err := cw.Write([]byte("trickle")); err != errMediaStreamTooSlow {
		t.Fatalf("expected errMediaStreamTooSlow for trickling client, got %v", err)
	}

	// Healthy client above minimum throughput (100 KiB over 15s > 4 KiB/s) succeeds.
	recOK := httptest.NewRecorder()
	cwOK := newChunkDeadlineWriter(recOK, time.Second)
	cwOK.startedAt = time.Now().Add(-15 * time.Second)
	cwOK.written = 100 * 1024
	if _, err := cwOK.Write([]byte("healthy")); err != nil {
		t.Fatalf("expected healthy throughput write to succeed, got %v", err)
	}
}

var _ http.ResponseWriter = (*chunkDeadlineWriter)(nil)
