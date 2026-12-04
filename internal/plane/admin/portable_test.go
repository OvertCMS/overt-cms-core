package admin

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

func TestSiteExportDiscardsPartialDownload(t *testing.T) {
	w := httptest.NewRecorder()
	writeSiteExport(context.Background(), &sync.Mutex{}, w, "export.ndjson", func(_ context.Context, dst io.Writer) error {
		if _, err := io.WriteString(dst, "partial archive\n"); err != nil {
			t.Fatal(err)
		}
		return domain.ErrUnprocessable("export_too_large", "archive exceeds restore limit")
	})
	if w.Code != http.StatusUnprocessableEntity || w.Header().Get("Content-Disposition") != "" ||
		strings.Contains(w.Body.String(), "partial archive") || !strings.Contains(w.Body.String(), "export_too_large") {
		t.Fatalf("unexpected partial export response: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
}

func TestSiteExportPerRouterMutexIsolation(t *testing.T) {
	// Separate per-router mutexes must allow exports on independent routers to run concurrently.
	var muA, muB sync.Mutex
	enteredA := make(chan struct{})
	enteredB := make(chan struct{})
	release := make(chan struct{})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		w := httptest.NewRecorder()
		writeSiteExport(context.Background(), &muA, w, "a.ndjson", func(_ context.Context, dst io.Writer) error {
			close(enteredA)
			<-release
			_, err := io.WriteString(dst, "{\"site\":\"a\"}\n")
			return err
		})
	}()
	go func() {
		defer wg.Done()
		w := httptest.NewRecorder()
		writeSiteExport(context.Background(), &muB, w, "b.ndjson", func(_ context.Context, dst io.Writer) error {
			close(enteredB)
			<-release
			_, err := io.WriteString(dst, "{\"site\":\"b\"}\n")
			return err
		})
	}()

	select {
	case <-enteredA:
	case <-time.After(2 * time.Second):
		t.Fatal("export A did not enter")
	}
	select {
	case <-enteredB:
	case <-time.After(2 * time.Second):
		t.Fatal("export B was unexpectedly blocked by export A's mutex")
	}
	close(release)
	wg.Wait()

	// Sharing one router mutex must serialize concurrent exports strictly.
	var sharedMu sync.Mutex
	var active, maxActive atomic.Int32
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			writeSiteExport(context.Background(), &sharedMu, w, "shared.ndjson", func(_ context.Context, dst io.Writer) error {
				cur := active.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(15 * time.Millisecond)
				active.Add(-1)
				_, err := io.WriteString(dst, "{\"ok\":true}\n")
				return err
			})
		}()
	}
	wg.Wait()
	if got := maxActive.Load(); got != 1 {
		t.Fatalf("expected shared router mutex to serialize exports (maxActive=1), got %d", got)
	}
}
