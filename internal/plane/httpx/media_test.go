package httpx_test

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func newHTTPXMediaEngine(t *testing.T) *core.Engine {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.MediaLocalDir = t.TempDir()
	eng := core.NewEngine(st, cfg, nil)
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	return eng
}

func makeSmallPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 12, 12))
	img.Set(0, 0, color.RGBA{R: 100, G: 150, B: 200, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestHandleMediaSecurity(t *testing.T) {
	eng := newHTTPXMediaEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}
	pngBytes := makeSmallPNG(t)

	// 1. Multipart upload accepts RFC3339Nano expiresAt.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "nano.png")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(pngBytes)
	_ = mw.WriteField("isEphemeral", "true")
	_ = mw.WriteField("expiresAt", time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano))
	_ = mw.WriteField("alt", "Initial Alt")
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/admin-api/v1/sites/default/media", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	httpx.HandleMediaUpload(rec, req, eng, "default", actor)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for RFC3339Nano expiresAt, got %d: %s", rec.Code, rec.Body.String())
	}
	var upResp struct {
		Asset domain.MediaAsset `json:"asset"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &upResp); err != nil {
		t.Fatal(err)
	}

	// 2. HandleMediaList rejects malformed/zero/negative limit with 400 invalid_query_param.
	for _, badLimit := range []string{"abc", "0", "-5"} {
		lReq := httptest.NewRequest(http.MethodGet, "/admin-api/v1/sites/default/media?limit="+badLimit, nil)
		lRec := httptest.NewRecorder()
		httpx.HandleMediaList(lRec, lReq, eng, "default")
		if lRec.Code != http.StatusBadRequest {
			t.Fatalf("limit=%s: expected 400, got %d: %s", badLimit, lRec.Code, lRec.Body.String())
		}
	}

	// 3. HandleMediaPatch ignores null by default, clears on X-Null-Semantics: clear.
	pReq1 := httptest.NewRequest(http.MethodPatch, "/admin-api/v1/sites/default/media/"+upResp.Asset.ID, strings.NewReader(`{"defaultAlt":null}`))
	pReq1.Header.Set("Content-Type", "application/json")
	pRec1 := httptest.NewRecorder()
	httpx.HandleMediaPatch(pRec1, pReq1, eng, "default", upResp.Asset.ID, actor)
	if pRec1.Code != http.StatusOK {
		t.Fatalf("patch default null: got %d %s", pRec1.Code, pRec1.Body.String())
	}
	var pResp1 struct {
		Asset domain.MediaAsset `json:"asset"`
	}
	_ = json.Unmarshal(pRec1.Body.Bytes(), &pResp1)
	if pResp1.Asset.DefaultAlt != "Initial Alt" {
		t.Fatalf("expected null without X-Null-Semantics: clear to preserve defaultAlt, got %q", pResp1.Asset.DefaultAlt)
	}

	pReq2 := httptest.NewRequest(http.MethodPatch, "/admin-api/v1/sites/default/media/"+upResp.Asset.ID, strings.NewReader(`{"defaultAlt":null}`))
	pReq2.Header.Set("Content-Type", "application/json")
	pReq2.Header.Set(httpx.HeaderNullSemantics, "clear")
	pRec2 := httptest.NewRecorder()
	httpx.HandleMediaPatch(pRec2, pReq2, eng, "default", upResp.Asset.ID, actor)
	if pRec2.Code != http.StatusOK {
		t.Fatalf("patch clear null: got %d %s", pRec2.Code, pRec2.Body.String())
	}
	var pResp2 struct {
		Asset domain.MediaAsset `json:"asset"`
	}
	_ = json.Unmarshal(pRec2.Body.Bytes(), &pResp2)
	if pResp2.Asset.DefaultAlt != "" {
		t.Fatalf("expected X-Null-Semantics: clear to clear defaultAlt, got %q", pResp2.Asset.DefaultAlt)
	}

	// 4. HandleMediaLocalUpload rejects admin token replayed on Agent plane path.
	intent, err := eng.CreateUploadIntent(context.Background(), "default", actor, core.UploadIntentInput{
		Filename:       "plane.png",
		ContentType:    "image/png",
		ByteSize:       int64(len(pngBytes)),
		UploadBasePath: "/admin-api/v1/sites/default/media",
	})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(intent.Upload.URL)
	tok := u.Query().Get("token")

	agentPut := httptest.NewRequest(http.MethodPut, "/agent/v1/media/"+intent.Asset.ID+"/upload?token="+tok, bytes.NewReader(pngBytes))
	agentRec := httptest.NewRecorder()
	httpx.HandleMediaLocalUpload(agentRec, agentPut, eng, "default", intent.Asset.ID)
	if agentRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for admin token on agent upload route, got %d: %s", agentRec.Code, agentRec.Body.String())
	}
}
