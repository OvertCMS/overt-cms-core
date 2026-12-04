package core_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func newTestMediaEngine(t *testing.T) (*core.Engine, string) {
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
	return eng, cfg.MediaLocalDir
}

func makeTestPNG(t *testing.T, w, h int, c color.RGBA) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func TestMediaDirectUploadDedupAndKillSwitch(t *testing.T) {
	ctx := context.Background()
	eng, _ := newTestMediaEngine(t)

	agentActor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "agent-1", Name: "Agent"}
	adminActor := domain.Actor{Kind: domain.ActorKindUser, ID: "admin-1", Name: "Admin"}
	pngBytes := makeTestPNG(t, 120, 80, color.RGBA{R: 20, G: 120, B: 220, A: 255})

	// 1. Direct upload extracts dimensions, sniffs MIME, writes storage.
	res1, err := eng.UploadMedia(ctx, "default", agentActor, core.UploadMediaInput{
		Data:                pngBytes,
		Filename:            "banner.png",
		DeclaredContentType: "image/png",
		DefaultAlt:          "Main banner",
	})
	if err != nil {
		t.Fatalf("upload 1: %v", err)
	}
	if res1.Deduplicated || res1.Asset.Width != 120 || res1.Asset.Height != 80 || res1.Asset.MIMEType != "image/png" || res1.Asset.Status != domain.MediaStatusReady {
		t.Fatalf("unexpected res1: %+v", res1)
	}

	// 2. Identical bytes upload deduplicates cleanly with zero duplicate storage!
	res2, err := eng.UploadMedia(ctx, "default", agentActor, core.UploadMediaInput{
		Data:     pngBytes,
		Filename: "banner-copy.png",
	})
	if err != nil {
		t.Fatalf("upload 2: %v", err)
	}
	if !res2.Deduplicated || res2.Asset.ID != res1.Asset.ID {
		t.Fatalf("expected deduplicated=true with same ID %s, got %+v", res1.Asset.ID, res2)
	}

	// 3. Spoofed Content-Type rejected with 422 media_content_mismatch!
	_, err = eng.UploadMedia(ctx, "default", agentActor, core.UploadMediaInput{
		Data:                pngBytes,
		Filename:            "fake.jpg",
		DeclaredContentType: "image/jpeg",
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity || apiErr.Code != "media_content_mismatch" {
		t.Fatalf("expected 422 media_content_mismatch, got %v", err)
	}

	// 4. Executable rejected with 422 media_unsupported_type!
	_, err = eng.UploadMedia(ctx, "default", agentActor, core.UploadMediaInput{
		Data:     []byte("MZ\x90\x00\x03\x00\x00\x00"),
		Filename: "evil.exe",
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity || apiErr.Code != "media_unsupported_type" {
		t.Fatalf("expected 422 media_unsupported_type, got %v", err)
	}

	// 5. Kill switch (agent_writes_paused) blocks Agent uploads but allows Admin uploads!
	paused := true
	if _, err := eng.UpdateSite(ctx, "default", core.UpdateSiteInput{AgentWritesPaused: &paused}); err != nil {
		t.Fatalf("pause agent writes: %v", err)
	}
	png2 := makeTestPNG(t, 10, 10, color.RGBA{R: 1, G: 2, B: 3, A: 255})
	_, err = eng.UploadMedia(ctx, "default", agentActor, core.UploadMediaInput{Data: png2, Filename: "blocked.png"})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "agent_writes_paused" {
		t.Fatalf("expected 503 agent_writes_paused, got %v", err)
	}
	if _, err := eng.UploadMedia(ctx, "default", adminActor, core.UploadMediaInput{Data: png2, Filename: "admin-ok.png"}); err != nil {
		t.Fatalf("expected admin upload to succeed while agent writes paused, got %v", err)
	}
}

func TestMediaPresignedIntentCompleteValidAndSpoofed(t *testing.T) {
	ctx := context.Background()
	eng, _ := newTestMediaEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "agent-1", Name: "Agent"}

	// 1. Valid audio presigned intent -> local signed upload -> complete!
	mp3Data := append([]byte("ID3\x03\x00\x00\x00\x00\x00\x00"), bytes.Repeat([]byte{0x55}, 512)...)
	intent, err := eng.CreateUploadIntent(ctx, "default", actor, core.UploadIntentInput{
		Filename:       "episode1.mp3",
		ContentType:    "audio/mpeg",
		ByteSize:       int64(len(mp3Data)),
		UploadBasePath: "/agent/v1/media",
	})
	if err != nil {
		t.Fatalf("create upload intent: %v", err)
	}
	if intent.Asset.Status != domain.MediaStatusPendingUpload || intent.Upload == nil || intent.Upload.Method != "PUT" {
		t.Fatalf("unexpected intent: %+v", intent)
	}

	parsed, err := url.Parse(intent.Upload.URL)
	if err != nil {
		t.Fatalf("parse local upload url: %v", err)
	}
	token := parsed.Query().Get("token")
	if token == "" {
		t.Fatalf("expected signed token in upload URL %q", intent.Upload.URL)
	}

	if err := eng.UploadLocalIntentBytes(ctx, "default", intent.Asset.ID, token, bytes.NewReader(mp3Data)); err != nil {
		t.Fatalf("upload local intent bytes: %v", err)
	}
	completed, err := eng.CompleteUploadIntent(ctx, "default", actor, intent.Asset.ID)
	if err != nil {
		t.Fatalf("complete upload intent: %v", err)
	}
	if completed.Asset.Status != domain.MediaStatusReady || completed.Asset.Kind != domain.MediaKindAudio || completed.Asset.MIMEType != "audio/mpeg" || completed.Asset.SHA256 == "" {
		t.Fatalf("unexpected completed asset: %+v", completed.Asset)
	}

	// 2. Spoofed bytes uploaded to image/png intent MUST fail on complete, mark failed, and delete storage!
	badIntent, err := eng.CreateUploadIntent(ctx, "default", actor, core.UploadIntentInput{
		Filename:    "trojan.png",
		ContentType: "image/png",
		ByteSize:    1024,
	})
	if err != nil {
		t.Fatalf("create bad intent: %v", err)
	}
	badURL, _ := url.Parse(badIntent.Upload.URL)
	badToken := badURL.Query().Get("token")
	if err := eng.UploadLocalIntentBytes(ctx, "default", badIntent.Asset.ID, badToken, bytes.NewReader([]byte("MZ\x90\x00malicious-pe"))); err != nil {
		t.Fatalf("upload spoofed bytes: %v", err)
	}
	_, err = eng.CompleteUploadIntent(ctx, "default", actor, badIntent.Asset.ID)
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity || apiErr.Code != "media_unsupported_type" {
		t.Fatalf("expected 422 media_unsupported_type on spoofed complete, got %v", err)
	}

	failedAsset, err := eng.GetMedia(ctx, "default", badIntent.Asset.ID)
	if err != nil || failedAsset.Status != domain.MediaStatusFailed {
		t.Fatalf("expected asset marked failed, got %+v (err=%v)", failedAsset, err)
	}
	if _, statErr := eng.MediaStorage().Stat(ctx, failedAsset.StorageKey); !errors.Is(statErr, media.ErrNotFound) {
		t.Fatalf("expected spoofed storage object to be deleted, stat err=%v", statErr)
	}
}

func TestInlineHTMLSideloadEntryMediaRefsAndClearFieldsRelease(t *testing.T) {
	ctx := context.Background()
	eng, _ := newTestMediaEngine(t)

	// Stand up a local image server and enable private test fetching for positive sideload test.
	imgBytes := makeTestPNG(t, 240, 135, color.RGBA{R: 15, G: 180, B: 90, A: 255})
	imgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hero.png" {
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(imgBytes)
			return
		}
		if r.URL.Path == "/evil.html" {
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write([]byte("<!DOCTYPE html><html><script>alert(1)</script></html>"))
			return
		}
		http.NotFound(w, r)
	}))
	defer imgSrv.Close()

	testFetcher := media.NewSafeFetcher()
	testFetcher.AllowPrivateForTest = true
	eng.SetMediaFetcher(testFetcher)

	// Create post type with rich_html (allowInlineMedia: true) + optional image field + audio field.
	allowInline := true
	_, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "article",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "hero", Label: "Hero", Type: schema.FieldTypeImage},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowInlineMedia: &allowInline}},
		},
	})
	if err != nil {
		t.Fatalf("create post type: %v", err)
	}

	agentActor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "agent-1", Name: "Agent"}

	// 1. Invalid inline image (HTML disguised as PNG) refuses CreateEntry BEFORE persisting with 422 inline_media_invalid!
	_, err = eng.CreateEntry(ctx, "default", "article", agentActor, core.CreateEntryInput{
		Data: map[string]any{
			"title": "Bad Inline",
			"body":  `<p>Look:</p><img src="` + imgSrv.URL + `/evil.html" alt="Evil">`,
		},
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity || apiErr.Code != "inline_media_invalid" {
		t.Fatalf("expected 422 inline_media_invalid, got %v", err)
	}
	listed, err := eng.ListEntries(ctx, "default", "article", core.ListEntriesInput{})
	if err != nil || len(listed.Entries) != 0 {
		t.Fatalf("expected 0 persisted entries after failed inline sideload, got %d", len(listed.Entries))
	}

	// 2. Valid inline <img src="http://..."> auto-sideloads, rewrites src/data-asset-id/width/height, populates entry_media_refs!
	created, err := eng.CreateEntry(ctx, "default", "article", agentActor, core.CreateEntryInput{
		Data: map[string]any{
			"title": "Good Inline",
			"body":  `<p>Intro</p><img src="` + imgSrv.URL + `/hero.png" alt="Hero pic">`,
		},
	})
	if err != nil {
		t.Fatalf("create entry with inline image: %v", err)
	}
	bodyHTML, _ := created.Entry.DraftData["body"].(string)
	if !strings.Contains(bodyHTML, `data-asset-id="`) ||
		!strings.Contains(bodyHTML, `src="/delivery/v1/media/`) ||
		!strings.Contains(bodyHTML, `width="240"`) ||
		!strings.Contains(bodyHTML, `height="135"`) {
		t.Fatalf("expected rewritten inline img attributes, got body=%s", bodyHTML)
	}

	// Find the sideloaded asset ID.
	mediaPage, err := eng.ListMedia(ctx, "default", core.ListMediaInput{Limit: 10})
	if err != nil || len(mediaPage.Assets) != 1 {
		t.Fatalf("expected 1 sideloaded media asset, got %+v (err=%v)", mediaPage, err)
	}
	sideloadedID := mediaPage.Assets[0].ID

	// 3. DeleteMedia MUST fail with 409 media_in_use listing referencedBy: [{entryId, field}]!
	err = eng.DeleteMedia(ctx, "default", agentActor, sideloadedID, false)
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "media_in_use" {
		t.Fatalf("expected 409 media_in_use, got %v", err)
	}
	refs, _ := apiErr.Details["referencedBy"].([]map[string]any)
	if len(refs) != 1 || refs[0]["entryId"] != created.Entry.ID || refs[0]["field"] != "body" {
		t.Fatalf("unexpected referencedBy details: %#v", apiErr.Details)
	}

	// 4. Media kind mismatch: uploading MP3 and assigning it to image field 'hero' fails with 422 media_kind_mismatch!
	mp3Res, err := eng.UploadMedia(ctx, "default", agentActor, core.UploadMediaInput{
		Data:     append([]byte("ID3\x03\x00\x00\x00\x00\x00\x00"), make([]byte, 32)...),
		Filename: "song.mp3",
	})
	if err != nil {
		t.Fatalf("upload mp3: %v", err)
	}
	_, err = eng.UpdateEntry(ctx, "default", "article", created.Entry.ID, agentActor, core.UpdateEntryInput{
		ExpectedVersion: created.Entry.Version,
		Data: map[string]any{
			"hero": map[string]any{"assetId": mp3Res.Asset.ID, "alt": "Not an image"},
		},
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity || apiErr.Code != "media_kind_mismatch" {
		t.Fatalf("expected 422 media_kind_mismatch, got %v", err)
	}

	// 5. Clearing 'body' via clearFields releases entry_media_refs so DeleteMedia succeeds!
	upd, err := eng.UpdateEntry(ctx, "default", "article", created.Entry.ID, agentActor, core.UpdateEntryInput{
		ExpectedVersion: created.Entry.Version,
		ClearFields:     []string{"body"},
	})
	if err != nil || !upd.Changed {
		t.Fatalf("clearFields body failed: upd=%+v err=%v", upd, err)
	}
	if err := eng.DeleteMedia(ctx, "default", agentActor, sideloadedID, false); err != nil {
		t.Fatalf("expected DeleteMedia to succeed after clearFields released ref, got %v", err)
	}
}

func TestEphemeralMediaExpiryCleanup(t *testing.T) {
	ctx := context.Background()
	eng, _ := newTestMediaEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "agent-1", Name: "Agent"}

	_, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "post",
		SingularName: "Post",
		PluralName:   "Posts",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "hero", Label: "Hero", Type: schema.FieldTypeImage},
		},
	})
	if err != nil {
		t.Fatalf("create post type: %v", err)
	}

	now := time.Now().UTC()
	past := now.Add(-1 * time.Hour)
	soon := now.Add(1 * time.Minute)
	future := now.Add(2 * time.Hour)

	// 0. Past expiresAt or expiresAt on non-ephemeral asset MUST be rejected with 422 invalid_expires_at.
	var apiErr *domain.APIError
	if _, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
		Data:        makeTestPNG(t, 8, 8, color.RGBA{R: 1, G: 1, B: 1, A: 255}),
		Filename:    "past.png",
		IsEphemeral: true,
		ExpiresAt:   &past,
	}); !errors.As(err, &apiErr) || apiErr.Code != "invalid_expires_at" {
		t.Fatalf("expected 422 invalid_expires_at for past expiresAt, got %v", err)
	}
	if _, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
		Data:        makeTestPNG(t, 8, 8, color.RGBA{R: 2, G: 2, B: 2, A: 255}),
		Filename:    "non-eph-exp.png",
		IsEphemeral: false,
		ExpiresAt:   &future,
	}); !errors.As(err, &apiErr) || apiErr.Code != "invalid_expires_at" {
		t.Fatalf("expected 422 invalid_expires_at for non-ephemeral expiresAt, got %v", err)
	}

	// 1. Expired & unreferenced -> should be cleaned up!
	expUnref, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
		Data:        makeTestPNG(t, 10, 10, color.RGBA{R: 10, G: 0, B: 0, A: 255}),
		Filename:    "exp-unref.png",
		IsEphemeral: true,
		ExpiresAt:   &soon,
	})
	if err != nil {
		t.Fatalf("upload expUnref: %v", err)
	}

	// 2. Expired & referenced by an entry -> MUST be kept!
	expRef, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
		Data:        makeTestPNG(t, 12, 12, color.RGBA{R: 0, G: 10, B: 0, A: 255}),
		Filename:    "exp-ref.png",
		IsEphemeral: true,
		ExpiresAt:   &soon,
	})
	if err != nil {
		t.Fatalf("upload expRef: %v", err)
	}
	if _, err := eng.CreateEntry(ctx, "default", "post", actor, core.CreateEntryInput{
		Data: map[string]any{
			"title": "Pinned",
			"hero":  map[string]any{"assetId": expRef.Asset.ID, "alt": "Pinned hero"},
		},
	}); err != nil {
		t.Fatalf("create entry referencing expRef: %v", err)
	}

	// 3. Unexpired ephemeral -> MUST be kept!
	unexpired, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
		Data:        makeTestPNG(t, 14, 14, color.RGBA{R: 0, G: 0, B: 10, A: 255}),
		Filename:    "unexpired.png",
		IsEphemeral: true,
		ExpiresAt:   &future,
	})
	if err != nil {
		t.Fatalf("upload unexpired: %v", err)
	}

	cleaned, err := eng.CleanupExpiredEphemeralMedia(ctx, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("cleanup ephemeral: %v", err)
	}
	if cleaned != 1 {
		t.Fatalf("expected exactly 1 expired unreferenced asset cleaned, got %d", cleaned)
	}

	// expUnref is gone; expRef and unexpired remain!
	if _, err := eng.GetMedia(ctx, "default", expUnref.Asset.ID); err == nil {
		t.Fatal("expected expUnref to be deleted")
	}
	if _, err := eng.GetMedia(ctx, "default", expRef.Asset.ID); err != nil {
		t.Fatalf("expected referenced expRef to be preserved, got %v", err)
	}
	if _, err := eng.GetMedia(ctx, "default", unexpired.Asset.ID); err != nil {
		t.Fatalf("expected unexpired asset to be preserved, got %v", err)
	}
}

func makeTestJPEGWithLargeEXIF(t *testing.T, w, h, padBytes int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	var raw bytes.Buffer
	if err := jpeg.Encode(&raw, img, &jpeg.Options{Quality: 80}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	b := raw.Bytes()
	var out bytes.Buffer
	out.Write(b[:2]) // SOI
	rem := padBytes
	for rem > 0 {
		n := rem
		if n > 60000 {
			n = 60000
		}
		out.Write([]byte{0xFF, 0xE1})
		_ = binary.Write(&out, binary.BigEndian, uint16(n+2))
		out.Write(bytes.Repeat([]byte("E"), n))
		rem -= n
	}
	out.Write(b[2:])
	return out.Bytes()
}

func TestMediaStateMachineTransitionsGuardsAndRaces(t *testing.T) {
	ctx := context.Background()
	eng, _ := newTestMediaEngine(t)
	agentActor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "agent-sm", Name: "Agent"}
	adminActor := domain.Actor{Kind: domain.ActorKindUser, ID: "admin-sm", Name: "Admin"}
	site, err := eng.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get site: %v", err)
	}

	t.Run("Canonical transition table", func(t *testing.T) {
		if !domain.CanTransitionMediaStatus(domain.MediaStatusPendingUpload, domain.MediaStatusUploaded) ||
			!domain.CanTransitionMediaStatus(domain.MediaStatusPendingUpload, domain.MediaStatusProcessing) ||
			!domain.CanTransitionMediaStatus(domain.MediaStatusUploaded, domain.MediaStatusProcessing) ||
			!domain.CanTransitionMediaStatus(domain.MediaStatusProcessing, domain.MediaStatusReady) ||
			!domain.CanTransitionMediaStatus(domain.MediaStatusProcessing, domain.MediaStatusFailed) ||
			!domain.CanTransitionMediaStatus(domain.MediaStatusReady, domain.MediaStatusReady) {
			t.Fatal("expected valid media transitions to be allowed")
		}
		for _, pair := range [][2]domain.MediaStatus{
			{domain.MediaStatusFailed, domain.MediaStatusReady},
			{domain.MediaStatusFailed, domain.MediaStatusProcessing},
			{domain.MediaStatusReady, domain.MediaStatusFailed},
			{domain.MediaStatusReady, domain.MediaStatusProcessing},
			{domain.MediaStatusUploaded, domain.MediaStatusReady},
			{domain.MediaStatusPendingUpload, domain.MediaStatusReady},
		} {
			if domain.CanTransitionMediaStatus(pair[0], pair[1]) {
				t.Errorf("transition %q -> %q must be forbidden", pair[0], pair[1])
			}
			if err := domain.ValidateMediaTransition(pair[0], pair[1]); err == nil {
				t.Errorf("ValidateMediaTransition(%q, %q) expected error", pair[0], pair[1])
			}
		}
	})

	t.Run("Intent -> Uploaded -> Complete preserves metadata, blocks cross-plane token, blocks retry clobber", func(t *testing.T) {
		pngData := makeTestPNG(t, 64, 64, color.RGBA{R: 50, G: 60, B: 70, A: 255})
		intent, err := eng.CreateUploadIntent(ctx, "default", adminActor, core.UploadIntentInput{
			Filename:       "hero.png",
			ContentType:    "image/png",
			ByteSize:       int64(len(pngData)),
			DefaultAlt:     "Initial Alt",
			UploadBasePath: "/admin-api/v1/sites/default/media",
		})
		if err != nil {
			t.Fatalf("create intent: %v", err)
		}
		parsed, _ := url.Parse(intent.Upload.URL)
		token := parsed.Query().Get("token")

		// Cross-plane replay (admin token on agent plane) MUST fail with 401.
		var apiErr *domain.APIError
		if err := eng.UploadLocalIntentBytesForPlane(ctx, "default", intent.Asset.ID, token, "agent", bytes.NewReader(pngData)); !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized {
			t.Fatalf("expected 401 on cross-plane replay, got %v", err)
		}

		// Valid plane transitions pending_upload -> uploaded.
		if err := eng.UploadLocalIntentBytesForPlane(ctx, "default", intent.Asset.ID, token, "admin", bytes.NewReader(pngData)); err != nil {
			t.Fatalf("upload local bytes: %v", err)
		}
		afterUpload, err := eng.GetMedia(ctx, "default", intent.Asset.ID)
		if err != nil || afterUpload.Status != domain.MediaStatusUploaded {
			t.Fatalf("expected status=uploaded, got %+v err=%v", afterUpload, err)
		}

		// Retry/empty PUT against already-uploaded asset MUST NOT clobber staged bytes.
		if err := eng.UploadLocalIntentBytesForPlane(ctx, "default", intent.Asset.ID, token, "admin", bytes.NewReader(nil)); !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict {
			t.Fatalf("expected 409 on second PUT after uploaded, got %v", err)
		}

		// PATCH on non-ready asset MUST fail with 409 invalid_media_status.
		altVal := "Premature"
		if _, err := eng.UpdateMediaMetadata(ctx, "default", adminActor, intent.Asset.ID, core.UpdateMediaMetadataInput{
			DefaultAlt: &altVal,
		}); !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "invalid_media_status" {
			t.Fatalf("expected 409 invalid_media_status on PATCH of uploaded asset, got %v", err)
		}

		// Complete transitions uploaded -> processing -> ready and preserves DefaultAlt.
		done, err := eng.CompleteUploadIntent(ctx, "default", adminActor, intent.Asset.ID)
		if err != nil {
			t.Fatalf("complete intent: %v", err)
		}
		if done.Asset.Status != domain.MediaStatusReady || done.Asset.DefaultAlt != "Initial Alt" || done.Asset.QuarantineKey != "" {
			t.Fatalf("unexpected completed asset: %+v", done.Asset)
		}
	})

	t.Run("DeleteMedia rejects processing and CleanupStalePendingUploads reaps crashed processing + quarantine", func(t *testing.T) {
		intent, err := eng.CreateUploadIntent(ctx, "default", agentActor, core.UploadIntentInput{
			Filename:    "stuck.png",
			ContentType: "image/png",
			ByteSize:    1024,
		})
		if err != nil {
			t.Fatalf("create intent: %v", err)
		}
		qKey := "quarantine/" + site.ID + "/" + domain.NewID()
		if err := eng.MediaStorage().Put(ctx, intent.Asset.StorageKey, []byte("staged"), "image/png"); err != nil {
			t.Fatal(err)
		}
		if err := eng.MediaStorage().Put(ctx, qKey, []byte("quarantined"), "application/octet-stream"); err != nil {
			t.Fatal(err)
		}
		claimed, err := eng.Store().Media().ClaimProcessing(ctx, site.ID, intent.Asset.ID, qKey, time.Now().UTC().Add(-20*time.Minute))
		if err != nil || claimed.Status != domain.MediaStatusProcessing {
			t.Fatalf("ClaimProcessing failed: %+v err=%v", claimed, err)
		}

		// DeleteMedia (even with force=true) MUST refuse actively processing asset with 409 media_processing.
		var apiErr *domain.APIError
		if err := eng.DeleteMedia(ctx, "default", adminActor, intent.Asset.ID, true); !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "media_processing" {
			t.Fatalf("expected 409 media_processing on delete, got %v", err)
		}

		// CleanupExpiredEphemeralMedia MUST NOT touch non-ready assets.
		if n, err := eng.CleanupExpiredEphemeralMedia(ctx, time.Now().UTC().Add(48*time.Hour)); err != nil || n != 0 {
			t.Fatalf("expected 0 ephemeral cleaned for processing asset, got %d err=%v", n, err)
		}

		// CleanupStalePendingUploads MUST reap crashed processing lease (>15m) and delete BOTH staging & quarantine keys!
		reaped, err := eng.CleanupStalePendingUploads(ctx, time.Now().UTC())
		if err != nil || reaped != 1 {
			t.Fatalf("expected 1 crashed processing job reaped, got %d err=%v", reaped, err)
		}
		if _, err := eng.MediaStorage().Stat(ctx, qKey); !errors.Is(err, media.ErrNotFound) {
			t.Fatalf("expected quarantine key deleted on reap, stat err=%v", err)
		}
		if _, err := eng.MediaStorage().Stat(ctx, intent.Asset.StorageKey); !errors.Is(err, media.ErrNotFound) {
			t.Fatalf("expected staging key deleted on reap, stat err=%v", err)
		}
	})

	t.Run("Ephemeral SHA-256 dedup promotes to permanent on non-ephemeral re-upload", func(t *testing.T) {
		now := time.Now().UTC()
		soon := now.Add(2 * time.Minute)
		pngData := makeTestPNG(t, 24, 24, color.RGBA{R: 99, G: 88, B: 77, A: 255})

		ephem, err := eng.UploadMedia(ctx, "default", agentActor, core.UploadMediaInput{
			Data:        pngData,
			Filename:    "temp.png",
			IsEphemeral: true,
			ExpiresAt:   &soon,
		})
		if err != nil || !ephem.Asset.IsEphemeral {
			t.Fatalf("ephemeral upload failed: %+v err=%v", ephem, err)
		}

		perm, err := eng.UploadMedia(ctx, "default", agentActor, core.UploadMediaInput{
			Data:        pngData,
			Filename:    "permanent.png",
			IsEphemeral: false,
		})
		if err != nil || !perm.Deduplicated || perm.Asset.ID != ephem.Asset.ID {
			t.Fatalf("expected dedup hit on same asset, got %+v err=%v", perm, err)
		}
		if perm.Asset.IsEphemeral || perm.Asset.ExpiresAt != nil {
			t.Fatalf("expected deduplicated asset promoted to permanent, got %+v", perm.Asset)
		}

		// Ephemeral sweeper after `soon` MUST preserve the promoted permanent asset!
		cleaned, err := eng.CleanupExpiredEphemeralMedia(ctx, now.Add(10*time.Minute))
		if err != nil || cleaned != 0 {
			t.Fatalf("expected 0 cleaned after promotion to permanent, got %d err=%v", cleaned, err)
		}
		if _, err := eng.GetMedia(ctx, "default", ephem.Asset.ID); err != nil {
			t.Fatalf("promoted permanent asset was unexpectedly deleted: %v", err)
		}
	})

	t.Run("CompleteUploadIntent rejects >64KiB text script and accepts >256KiB EXIF JPEG", func(t *testing.T) {
		badText := append(bytes.Repeat([]byte("safe text line\n"), 6000), []byte(`<script>alert(1)</script>`)...)
		txtIntent, err := eng.CreateUploadIntent(ctx, "default", agentActor, core.UploadIntentInput{
			Filename:    "notes.txt",
			ContentType: "text/plain",
			ByteSize:    int64(len(badText)),
		})
		if err != nil {
			t.Fatalf("create txt intent: %v", err)
		}
		u, _ := url.Parse(txtIntent.Upload.URL)
		if err := eng.UploadLocalIntentBytes(ctx, "default", txtIntent.Asset.ID, u.Query().Get("token"), bytes.NewReader(badText)); err != nil {
			t.Fatalf("upload txt bytes: %v", err)
		}
		if _, err := eng.CompleteUploadIntent(ctx, "default", agentActor, txtIntent.Asset.ID); err == nil {
			t.Fatal("expected >64KiB text file containing <script> at tail to be rejected")
		}

		bigExif := makeTestJPEGWithLargeEXIF(t, 200, 150, 300*1024)
		jpgIntent, err := eng.CreateUploadIntent(ctx, "default", agentActor, core.UploadIntentInput{
			Filename:    "camera.jpg",
			ContentType: "image/jpeg",
			ByteSize:    int64(len(bigExif)),
		})
		if err != nil {
			t.Fatalf("create jpg intent: %v", err)
		}
		ju, _ := url.Parse(jpgIntent.Upload.URL)
		if err := eng.UploadLocalIntentBytes(ctx, "default", jpgIntent.Asset.ID, ju.Query().Get("token"), bytes.NewReader(bigExif)); err != nil {
			t.Fatalf("upload jpg bytes: %v", err)
		}
		doneJPG, err := eng.CompleteUploadIntent(ctx, "default", agentActor, jpgIntent.Asset.ID)
		if err != nil || doneJPG.Asset.Width != 200 || doneJPG.Asset.Height != 150 {
			t.Fatalf("expected >256KiB EXIF JPEG to complete with 200x150, got %+v err=%v", doneJPG, err)
		}
	})

	t.Run("Concurrent metadata PATCHes do not clobber disjoint fields and validation guards apply", func(t *testing.T) {
		up, err := eng.UploadMedia(ctx, "default", adminActor, core.UploadMediaInput{
			Data:     makeTestPNG(t, 32, 32, color.RGBA{R: 11, G: 22, B: 33, A: 255}),
			Filename: "patchable.png",
		})
		if err != nil {
			t.Fatal(err)
		}

		// Simultaneous set + clear must fail 422.
		alt := "new alt"
		var apiErr *domain.APIError
		if _, err := eng.UpdateMediaMetadata(ctx, "default", adminActor, up.Asset.ID, core.UpdateMediaMetadataInput{
			DefaultAlt:  &alt,
			ClearFields: []string{"defaultAlt"},
		}); !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 on simultaneous set+clear, got %v", err)
		}

		// Rune limit > 1000 must fail 422.
		tooLong := strings.Repeat("a", 1001)
		if _, err := eng.UpdateMediaMetadata(ctx, "default", adminActor, up.Asset.ID, core.UpdateMediaMetadataInput{
			DefaultAlt: &tooLong,
		}); !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 on >1000 rune alt, got %v", err)
		}

		// Concurrent disjoint PATCHes (defaultAlt vs credit) must both persist!
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			v := "Concurrent Alt"
			if _, err := eng.UpdateMediaMetadata(ctx, "default", adminActor, up.Asset.ID, core.UpdateMediaMetadataInput{DefaultAlt: &v}); err != nil {
				t.Errorf("patch alt: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			v := "Concurrent Credit"
			if _, err := eng.UpdateMediaMetadata(ctx, "default", adminActor, up.Asset.ID, core.UpdateMediaMetadataInput{Credit: &v}); err != nil {
				t.Errorf("patch credit: %v", err)
			}
		}()
		wg.Wait()

		finalAsset, err := eng.GetMedia(ctx, "default", up.Asset.ID)
		if err != nil {
			t.Fatal(err)
		}
		if finalAsset.DefaultAlt != "Concurrent Alt" || finalAsset.Credit != "Concurrent Credit" {
			t.Fatalf("lost update on concurrent disjoint PATCHes: alt=%q credit=%q", finalAsset.DefaultAlt, finalAsset.Credit)
		}
	})

	t.Run("ListMedia enum validation and non-ASCII case-insensitive search", func(t *testing.T) {
		var apiErr *domain.APIError
		if _, err := eng.ListMedia(ctx, "default", core.ListMediaInput{Status: "bogus"}); !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid status filter, got %v", err)
		}
		if _, err := eng.ListMedia(ctx, "default", core.ListMediaInput{Kind: "bogus"}); !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid kind filter, got %v", err)
		}

		if _, err := eng.UploadMedia(ctx, "default", adminActor, core.UploadMediaInput{
			Data:     makeTestPNG(t, 16, 16, color.RGBA{R: 77, G: 11, B: 22, A: 255}),
			Filename: "CAFÉ-MENU.png",
		}); err != nil {
			t.Fatal(err)
		}
		res, err := eng.ListMedia(ctx, "default", core.ListMediaInput{Query: "café", Limit: 10})
		if err != nil || len(res.Assets) != 1 || res.Assets[0].Filename != "CAFÉ-MENU.png" {
			t.Fatalf("expected Unicode case-insensitive match for café, got %+v err=%v", res, err)
		}
	})

	t.Run("Quota enforced after dedup/validation and SideloadMediaFromURL blocks exhausted key before HTTP fetch", func(t *testing.T) {
		pngData := makeTestPNG(t, 20, 20, color.RGBA{R: 44, G: 55, B: 66, A: 255})
		key := &domain.APIKey{
			ID:                 domain.NewID(),
			SiteID:             site.ID,
			Name:               "Tight Quota Key",
			DailyMediaBytesCap: int64(len(pngData)),
		}
		keyCtx := core.WithAPIKey(ctx, key)

		// 1. Invalid payload must NOT burn quota.
		if _, err := eng.UploadMedia(keyCtx, "default", agentActor, core.UploadMediaInput{
			Data:               []byte("not-a-valid-media-file"),
			Filename:           "bad.bin",
			EnforceAPIKeyQuota: true,
		}); err == nil {
			t.Fatal("expected invalid payload rejected")
		}

		// 2. Valid upload consumes exact daily cap.
		if _, err := eng.UploadMedia(keyCtx, "default", agentActor, core.UploadMediaInput{
			Data:               pngData,
			Filename:           "exact.png",
			EnforceAPIKeyQuota: true,
		}); err != nil {
			t.Fatalf("valid upload within cap should succeed (invalid upload must not burn quota): %v", err)
		}

		// 3. Deduplicated re-upload must still succeed with 0 quota remaining!
		dedupRes, err := eng.UploadMedia(keyCtx, "default", agentActor, core.UploadMediaInput{
			Data:               pngData,
			Filename:           "exact-dup.png",
			EnforceAPIKeyQuota: true,
		})
		if err != nil || !dedupRes.Deduplicated {
			t.Fatalf("expected deduplicated upload to succeed without quota charge, got %+v err=%v", dedupRes, err)
		}

		// 4. SideloadMediaFromURL with exhausted key MUST fail 429 BEFORE issuing any remote HTTP request!
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(pngData)
		}))
		defer srv.Close()
		tf := media.NewSafeFetcher()
		tf.AllowPrivateForTest = true
		eng.SetMediaFetcher(tf)

		var apiErr *domain.APIError
		if _, err := eng.SideloadMediaFromURL(keyCtx, "default", agentActor, core.SideloadMediaInput{URL: srv.URL + "/a.png"}); !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on exhausted key sideload, got %v", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 outbound HTTP fetches for exhausted API key, got %d", hits.Load())
		}
	})

	t.Run("Concurrent CompleteUploadIntent vs DeleteMedia race never leaks final object", func(t *testing.T) {
		for iter := 0; iter < 5; iter++ {
			pngData := makeTestPNG(t, 16+iter, 16+iter, color.RGBA{R: uint8(iter * 40), G: 10, B: 20, A: 255})
			intent, err := eng.CreateUploadIntent(ctx, "default", adminActor, core.UploadIntentInput{
				Filename:    "race.png",
				ContentType: "image/png",
				ByteSize:    int64(len(pngData)),
			})
			if err != nil {
				t.Fatalf("iter %d create intent: %v", iter, err)
			}
			u, _ := url.Parse(intent.Upload.URL)
			if err := eng.UploadLocalIntentBytes(ctx, "default", intent.Asset.ID, u.Query().Get("token"), bytes.NewReader(pngData)); err != nil {
				t.Fatalf("iter %d upload bytes: %v", iter, err)
			}

			var wg sync.WaitGroup
			wg.Add(2)
			var completeRes *core.UploadMediaResult
			var completeErr, delErr error
			go func() {
				defer wg.Done()
				completeRes, completeErr = eng.CompleteUploadIntent(ctx, "default", adminActor, intent.Asset.ID)
			}()
			go func() {
				defer wg.Done()
				delErr = eng.DeleteMedia(ctx, "default", adminActor, intent.Asset.ID, false)
			}()
			wg.Wait()

			finalKey := site.ID + "/" + intent.Asset.ID + ".png"
			_, getErr := eng.GetMedia(ctx, "default", intent.Asset.ID)
			_, statFinalErr := eng.MediaStorage().Stat(ctx, finalKey)
			if getErr != nil {
				// Row was deleted -> final storage object MUST NOT be leaked!
				if !errors.Is(statFinalErr, media.ErrNotFound) {
					t.Fatalf("iter %d leaked final object %q after delete (completeErr=%v delErr=%v)", iter, finalKey, completeErr, delErr)
				}
			} else if completeErr == nil && completeRes != nil && !completeRes.Deduplicated {
				if statFinalErr != nil {
					t.Fatalf("iter %d ready row missing final object %q: %v", iter, finalKey, statFinalErr)
				}
			}
		}
	})
}
