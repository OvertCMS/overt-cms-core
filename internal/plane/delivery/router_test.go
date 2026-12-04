package delivery_test

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/plane/delivery"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func makeTestPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{R: uint8(x % 256), G: uint8(y % 256), B: 128, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func setupDeliveryEngine(t *testing.T) (*core.Engine, http.Handler) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "delivery.db")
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
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	eng := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = eng.Close() })

	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}

	return eng, delivery.NewRouter(eng, logger)
}

func TestDeliveryMediaRangeRequestsLocalStorage(t *testing.T) {
	eng, router := setupDeliveryEngine(t)
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	pngBytes := makeTestPNG(t, 16, 16)
	up, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
		Data:     pngBytes,
		Filename: "sample.png",
	})
	if err != nil {
		t.Fatalf("UploadMedia: %v", err)
	}

	// Range request on LocalStorage (*os.File -> io.ReadSeeker) MUST return 206 Partial Content!
	req := httptest.NewRequest(http.MethodGet, "/delivery/v1/media/"+up.Asset.ID, nil)
	req.Header.Set("Range", "bytes=0-15")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusPartialContent {
		t.Fatalf("expected 206 Partial Content on local media Range request, got %d body=%q", rec.Code, rec.Body.String())
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Range"), "bytes 0-15/") {
		t.Fatalf("expected Content-Range bytes 0-15/..., got %q", rec.Header().Get("Content-Range"))
	}
	if rec.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("expected Content-Type image/png, got %q", rec.Header().Get("Content-Type"))
	}
	if !bytes.Equal(rec.Body.Bytes(), pngBytes[:16]) {
		t.Fatalf("range response body mismatch: got %d bytes, want first 16 bytes", rec.Body.Len())
	}

	// Full GET still returns 200 OK with full payload and Accept-Ranges: bytes.
	fullReq := httptest.NewRequest(http.MethodGet, "/delivery/v1/media/"+up.Asset.ID, nil)
	fullRec := httptest.NewRecorder()
	router.ServeHTTP(fullRec, fullReq)
	if fullRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on full local media GET, got %d", fullRec.Code)
	}
	if !bytes.Equal(fullRec.Body.Bytes(), pngBytes) {
		t.Fatalf("full response body mismatch: got %d bytes, want %d", fullRec.Body.Len(), len(pngBytes))
	}
}

func TestDeliveryMediaRangeRequestsS3Storage(t *testing.T) {
	eng, router := setupDeliveryEngine(t)
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	pngBytes := makeTestPNG(t, 16, 16)
	var stored []byte

	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			stored = b
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			rng := r.Header.Get("Range")
			if rng == "bytes=4-11" {
				w.Header().Set("Content-Type", "image/png")
				w.Header().Set("Content-Range", "bytes 4-11/100")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(stored[4:12])
				return
			}
			if rng == "bytes=99999-100000" {
				w.Header().Set("Content-Range", "bytes */100")
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			w.Header().Set("Content-Type", "image/png")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(stored)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer s3Srv.Close()

	s3Driver, err := media.NewS3Storage(media.S3Config{
		Endpoint:        s3Srv.URL,
		Region:          "us-east-1",
		Bucket:          "delivery-range",
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "secret-key",
		ForcePathStyle:  true,
	})
	if err != nil {
		t.Fatalf("NewS3Storage: %v", err)
	}
	t.Cleanup(s3Driver.CloseIdleConnections)
	eng.SetMediaStorage(s3Driver)

	up, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
		Data:     pngBytes,
		Filename: "s3-sample.png",
	})
	if err != nil {
		t.Fatalf("UploadMedia to S3: %v", err)
	}

	// 206 Partial Content forwarded from S3.
	req206 := httptest.NewRequest(http.MethodGet, "/delivery/v1/media/"+up.Asset.ID, nil)
	req206.Header.Set("Range", "bytes=4-11")
	rec206 := httptest.NewRecorder()
	router.ServeHTTP(rec206, req206)

	if rec206.Code != http.StatusPartialContent {
		t.Fatalf("expected 206 Partial Content from S3 range forward, got %d body=%q", rec206.Code, rec206.Body.String())
	}
	if rec206.Header().Get("Content-Range") != "bytes 4-11/100" {
		t.Fatalf("expected forwarded Content-Range, got %q", rec206.Header().Get("Content-Range"))
	}
	if !bytes.Equal(rec206.Body.Bytes(), pngBytes[4:12]) {
		t.Fatalf("unexpected S3 206 body bytes")
	}

	// 416 Range Not Satisfiable forwarded from S3.
	req416 := httptest.NewRequest(http.MethodGet, "/delivery/v1/media/"+up.Asset.ID, nil)
	req416.Header.Set("Range", "bytes=99999-100000")
	rec416 := httptest.NewRecorder()
	router.ServeHTTP(rec416, req416)

	if rec416.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("expected 416 from S3 out-of-bounds range, got %d", rec416.Code)
	}
	if rec416.Header().Get("Content-Range") != "bytes */100" {
		t.Fatalf("expected Content-Range bytes */100 on 416, got %q", rec416.Header().Get("Content-Range"))
	}
}
