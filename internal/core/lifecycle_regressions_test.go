package core_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

// toctouTamperStorage wraps a StorageDriver and overwrites stagingKey with malicious bytes
// the first time ReadHead is called (simulating a client racing presigned PUT during CompleteUploadIntent).
type toctouTamperStorage struct {
	base           media.StorageDriver
	mu             sync.Mutex
	stagingKey     string
	tampered       bool
	readStagingCnt int
}

func (s *toctouTamperStorage) Driver() string { return s.base.Driver() }
func (s *toctouTamperStorage) Put(ctx context.Context, key string, data []byte, contentType string) error {
	return s.base.Put(ctx, key, data, contentType)
}
func (s *toctouTamperStorage) PutStream(ctx context.Context, key string, r io.Reader, size int64, contentType string) error {
	return s.base.PutStream(ctx, key, r, size, contentType)
}
func (s *toctouTamperStorage) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	s.mu.Lock()
	if key == s.stagingKey && s.tampered {
		s.readStagingCnt++
	}
	s.mu.Unlock()
	return s.base.Get(ctx, key)
}
func (s *toctouTamperStorage) ReadHead(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	s.mu.Lock()
	if !s.tampered && s.stagingKey != "" {
		s.tampered = true
		sk := s.stagingKey
		s.mu.Unlock()
		// Client tries to tamper with stagingKey while verification is running!
		_ = s.base.Put(ctx, sk, []byte("MZ\x90\x00EVIL-PAYLOAD"), "application/octet-stream")
	} else {
		s.mu.Unlock()
	}
	return s.base.ReadHead(ctx, key, maxBytes)
}
func (s *toctouTamperStorage) Stat(ctx context.Context, key string) (int64, error) {
	return s.base.Stat(ctx, key)
}
func (s *toctouTamperStorage) Delete(ctx context.Context, key string) error {
	return s.base.Delete(ctx, key)
}
func (s *toctouTamperStorage) PresignPut(ctx context.Context, key string, contentType string, maxBytes int64, ttl time.Duration) (*media.PresignedUpload, error) {
	return s.base.PresignPut(ctx, key, contentType, maxBytes, ttl)
}
func (s *toctouTamperStorage) CopyObject(ctx context.Context, srcKey, dstKey string) error {
	if st, ok := s.base.(media.StagingStorage); ok {
		return st.CopyObject(ctx, srcKey, dstKey)
	}
	rc, err := s.base.Get(ctx, srcKey)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	return s.base.PutStream(ctx, dstKey, rc, -1, "")
}

func TestForceDeletedMediaDoesNotBrickPublishedEntryLifecycle(t *testing.T) {
	ctx := context.Background()
	eng, _ := newSecurityTestEngine(t)
	admin := domain.Actor{Kind: domain.ActorKindUser, ID: "admin-1", Name: "Admin"}

	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		URLTemplate:  "/articles/{slug}",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "hero", Label: "Hero", Type: schema.FieldTypeImage},
		},
	}); err != nil {
		t.Fatalf("create post type: %v", err)
	}

	m1, err := eng.UploadMedia(ctx, "default", admin, core.UploadMediaInput{
		Data:     makeSamplePNG(t, 20, 20),
		Filename: "hero1.png",
	})
	if err != nil {
		t.Fatalf("upload media 1: %v", err)
	}
	m2, err := eng.UploadMedia(ctx, "default", admin, core.UploadMediaInput{
		Data:     makeSamplePNG(t, 24, 24),
		Filename: "hero2.png",
	})
	if err != nil {
		t.Fatalf("upload media 2: %v", err)
	}

	// Publish entry referencing m1
	created, err := eng.CreateEntry(ctx, "default", "articles", admin, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title": "Live Post",
			"slug":  "live-post",
			"hero":  map[string]any{"assetId": m1.Asset.ID, "alt": "hero 1"},
		},
	})
	if err != nil {
		t.Fatalf("create published entry: %v", err)
	}

	// Admin force-deletes m1 while published entry still references it!
	if err := eng.DeleteMedia(ctx, "default", admin, m1.Asset.ID, true); err != nil {
		t.Fatalf("force delete media: %v", err)
	}

	// 1. UpdateEntry replacing hero in DraftData (PublishedData still holds force-deleted m1!) MUST succeed!
	upd, err := eng.UpdateEntry(ctx, "default", "articles", created.Entry.ID, admin, core.UpdateEntryInput{
		ExpectedVersion: created.Entry.Version,
		Data: map[string]any{
			"title": "Updated Draft",
			"hero":  map[string]any{"assetId": m2.Asset.ID, "alt": "hero 2"},
		},
	})
	if err != nil {
		t.Fatalf("UpdateEntry after force-deleted published media must succeed, got: %v", err)
	}

	// Create a second published entry with m2, then force-delete m2 so DraftData itself holds deleted m2!
	created2, err := eng.CreateEntry(ctx, "default", "articles", admin, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title": "Second Live Post",
			"slug":  "second-live-post",
			"hero":  map[string]any{"assetId": m2.Asset.ID, "alt": "hero 2"},
		},
	})
	if err != nil {
		t.Fatalf("create second published entry: %v", err)
	}
	if err := eng.DeleteMedia(ctx, "default", admin, m2.Asset.ID, true); err != nil {
		t.Fatalf("force delete media 2: %v", err)
	}

	// 2. UnpublishEntry when DraftData references force-deleted media MUST succeed!
	unpub, err := eng.UnpublishEntry(ctx, "default", "articles", created2.Entry.ID, admin, core.TakedownEntryInput{
		ExpectedVersion:  created2.Entry.Version,
		ConfirmUnpublish: true,
	})
	if err != nil {
		t.Fatalf("UnpublishEntry after force-deleted media must succeed, got: %v", err)
	}

	// 3. ArchiveEntry when DraftData references force-deleted media MUST succeed!
	arch, err := eng.ArchiveEntry(ctx, "default", "articles", unpub.ID, admin, core.TakedownEntryInput{
		ExpectedVersion: unpub.Version,
	})
	if err != nil {
		t.Fatalf("ArchiveEntry after force-deleted media must succeed, got: %v", err)
	}

	// 4. RestoreEntry when DraftData references force-deleted media MUST succeed!
	if _, err := eng.RestoreEntry(ctx, "default", "articles", arch.ID, admin, core.RestoreEntryInput{
		ExpectedVersion: arch.Version,
	}); err != nil {
		t.Fatalf("RestoreEntry after force-deleted media must succeed, got: %v", err)
	}

	// Also verify UnpublishEntry on the first entry (which still has m1 in PublishedData and m2 in DraftData) succeeds!
	if _, err := eng.UnpublishEntry(ctx, "default", "articles", upd.Entry.ID, admin, core.TakedownEntryInput{
		ExpectedVersion:  upd.Entry.Version,
		ConfirmUnpublish: true,
	}); err != nil {
		t.Fatalf("UnpublishEntry on first entry failed: %v", err)
	}
}

func TestCompleteUploadIntentQuarantineTOCTOUConcurrentCASAndCleanup(t *testing.T) {
	ctx := context.Background()
	eng, now := newSecurityTestEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "agent-1", Name: "Agent"}

	origStorage := eng.MediaStorage()
	tamper := &toctouTamperStorage{base: origStorage}
	eng.SetMediaStorage(tamper)

	validPNG := makeSamplePNG(t, 16, 16)
	intent, err := eng.CreateUploadIntent(ctx, "default", actor, core.UploadIntentInput{
		Filename:    "race.png",
		ContentType: "image/png",
		ByteSize:    int64(len(validPNG)),
	})
	if err != nil {
		t.Fatalf("create upload intent: %v", err)
	}
	tamper.stagingKey = intent.Asset.StorageKey

	u, _ := url.Parse(intent.Upload.URL)
	tok := u.Query().Get("token")
	if err := eng.UploadLocalIntentBytes(ctx, "default", intent.Asset.ID, tok, bytes.NewReader(validPNG)); err != nil {
		t.Fatalf("upload staged bytes: %v", err)
	}

	// Complete concurrently from 4 goroutines: exactly 1 succeeds, 3 get 409 upload_already_processing_or_completed!
	var (
		wg        sync.WaitGroup
		successes atomic.Int32
		conflicts atomic.Int32
		winnerRes *core.UploadMediaResult
		winMu     sync.Mutex
	)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := eng.CompleteUploadIntent(ctx, "default", actor, intent.Asset.ID)
			if err == nil {
				successes.Add(1)
				winMu.Lock()
				winnerRes = res
				winMu.Unlock()
				return
			}
			var apiErr *domain.APIError
			if errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict && apiErr.Code == "upload_already_processing_or_completed" {
				conflicts.Add(1)
			} else {
				t.Errorf("unexpected concurrent error: %v", err)
			}
		}()
	}
	wg.Wait()

	if successes.Load() != 1 || conflicts.Load() != 3 {
		t.Fatalf("expected 1 success and 3 conflicts, got successes=%d conflicts=%d", successes.Load(), conflicts.Load())
	}

	// Verify the promoted final object contains the ORIGINAL verified PNG bytes (NOT the tampered MZ bytes)!
	_, rc, err := eng.OpenMediaStream(ctx, "default", winnerRes.Asset.ID)
	if err != nil {
		t.Fatalf("open media stream: %v", err)
	}
	storedBytes, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(storedBytes, validPNG) {
		t.Fatalf("SECURITY VIOLATION: TOCTOU tamper altered final object bytes! got prefix=%q", string(storedBytes[:min(16, len(storedBytes))]))
	}
	if tamper.readStagingCnt > 0 {
		t.Fatalf("expected stagingKey never read again after quarantine copy, readStagingCnt=%d", tamper.readStagingCnt)
	}

	// Verify CleanupStalePendingUploads does NOT delete processing or ready assets!
	eng.SetMediaStorage(origStorage)
	staleIntent, err := eng.CreateUploadIntent(ctx, "default", actor, core.UploadIntentInput{
		Filename:    "in-flight.png",
		ContentType: "image/png",
		ByteSize:    128,
	})
	if err != nil {
		t.Fatalf("create second intent: %v", err)
	}
	// Transition to processing directly via UpdateIfStatus (simulating concurrent CompleteUploadIntent)
	procAsset := *staleIntent.Asset
	procAsset.Status = domain.MediaStatusProcessing
	if ok, err := eng.Store().Media().UpdateIfStatus(ctx, &procAsset, domain.MediaStatusPendingUpload); err != nil || !ok {
		t.Fatalf("mark processing: ok=%v err=%v", ok, err)
	}
	// Advance clock past 1h TTL -> cleanup must NOT delete either ready or processing assets!
	*now = now.Add(2 * time.Hour)
	cleaned, err := eng.CleanupStalePendingUploads(ctx, *now)
	if err != nil {
		t.Fatalf("cleanup stale: %v", err)
	}
	if cleaned != 0 {
		t.Fatalf("expected 0 deleted for ready/processing assets, got %d", cleaned)
	}
	if _, err := eng.GetMedia(ctx, "default", staleIntent.Asset.ID); err != nil {
		t.Fatalf("processing asset should still exist: %v", err)
	}
	if _, err := eng.GetMedia(ctx, "default", winnerRes.Asset.ID); err != nil {
		t.Fatalf("ready asset should still exist: %v", err)
	}
}

func TestSideloadInlineHTMLMediaRollbackOnQuotaAndNonImage(t *testing.T) {
	ctx := context.Background()
	eng, _ := newSecurityTestEngine(t)

	pngBytes := makeSamplePNG(t, 32, 32)
	mp3Bytes := append([]byte("ID3\x03\x00\x00\x00\x00\x00\x00"), bytes.Repeat([]byte{0x44}, 128)...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(pngBytes)
		case "/not-image.mp3":
			w.Header().Set("Content-Type", "audio/mpeg")
			_, _ = w.Write(mp3Bytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	fetcher := media.NewSafeFetcher()
	fetcher.AllowPrivateForTest = true
	eng.SetMediaFetcher(fetcher)

	allowInline := true
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "notes",
		SingularName: "Note",
		PluralName:   "Notes",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowInlineMedia: &allowInline}},
		},
	}); err != nil {
		t.Fatalf("create notes: %v", err)
	}

	actor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "key-1", Name: "Agent"}

	// 1. Quota exceeded rollback: dailyMediaBytesCap = 1 byte (< len(pngBytes))
	tightKey := &domain.APIKey{ID: "key-tight", Scopes: []string{auth.ScopeEntriesWrite, auth.ScopeMediaWrite}, DailyMediaBytesCap: 1}
	ctxQuota := core.WithAPIKey(ctx, tightKey)
	_, err := eng.CreateEntry(ctxQuota, "default", "notes", actor, core.CreateEntryInput{
		Data: map[string]any{
			"title": "Over Quota",
			"body":  `<img src="` + srv.URL + `/ok.png" alt="over">`,
		},
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate_limited on inline quota exceed, got %v", err)
	}
	mediaAfterQuota, err := eng.ListMedia(ctx, "default", core.ListMediaInput{Limit: 10})
	if err != nil || len(mediaAfterQuota.Assets) != 0 {
		t.Fatalf("expected sideloaded asset rolled back on quota error, got %d assets", len(mediaAfterQuota.Assets))
	}

	// 2. Non-image (audio/mpeg) rollback
	_, err = eng.CreateEntry(ctx, "default", "notes", actor, core.CreateEntryInput{
		Data: map[string]any{
			"title": "Audio As Image",
			"body":  `<img src="` + srv.URL + `/not-image.mp3" alt="audio">`,
		},
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity || apiErr.Code != "inline_media_invalid" {
		t.Fatalf("expected 422 inline_media_invalid for non-image inline media, got %v", err)
	}
	mediaAfterNonImg, err := eng.ListMedia(ctx, "default", core.ListMediaInput{Limit: 10})
	if err != nil || len(mediaAfterNonImg.Assets) != 0 {
		t.Fatalf("expected non-image sideloaded asset rolled back, got %d assets", len(mediaAfterNonImg.Assets))
	}
}

func TestScheduleEntryRejectsPublishedAndUnpublishAtSmuggling(t *testing.T) {
	ctx := context.Background()
	eng, now := newSecurityTestEngine(t)
	owner := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	agent := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "agent-drafter", Name: "Drafter"}

	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "posts",
		SingularName: "Post",
		PluralName:   "Posts",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
		},
	}); err != nil {
		t.Fatalf("create posts: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "homepage",
		SingularName: "Homepage",
		PluralName:   "Homepage",
		Kind:         schema.PostTypeKindSingleton,
		Fields: []schema.FieldDefinition{
			{Key: "headline", Label: "Headline", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("create homepage singleton: %v", err)
	}

	// 1. ScheduleEntry rejects already-published entry with 409 invalid_status_transition!
	pub, err := eng.CreateEntry(ctx, "default", "posts", owner, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Already Live", "slug": "already-live"},
	})
	if err != nil {
		t.Fatalf("create published: %v", err)
	}
	_, err = eng.ScheduleEntry(ctx, "default", "posts", pub.Entry.ID, owner, core.ScheduleEntryInput{
		ExpectedVersion: pub.Entry.Version,
		ScheduledAt:     now.Add(10 * time.Minute),
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "invalid_status_transition" {
		t.Fatalf("expected 409 invalid_status_transition scheduling published entry, got %v", err)
	}

	// 2. unpublishAt smuggling on draft creation blocked when DisallowPublishMutations=true!
	futureUnpub := now.Add(2 * time.Hour)
	_, err = eng.CreateEntry(ctx, "default", "posts", agent, core.CreateEntryInput{
		Status:                   domain.EntryStatusDraft,
		UnpublishAt:              &futureUnpub,
		DisallowPublishMutations: true,
		Data:                     map[string]any{"title": "Smuggled", "slug": "smuggled"},
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden || apiErr.Code != "publish_permission_required" {
		t.Fatalf("expected 403 publish_permission_required on CreateEntry unpublishAt smuggling, got %v", err)
	}

	// UpdateSingleton initial-create propagates DisallowPublishMutations
	_, err = eng.UpdateSingleton(ctx, "default", "homepage", "en", agent, core.UpdateEntryInput{
		UnpublishAt:              &futureUnpub,
		DisallowPublishMutations: true,
		Data:                     map[string]any{"headline": "Smuggled Home"},
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden || apiErr.Code != "publish_permission_required" {
		t.Fatalf("expected 403 publish_permission_required on UpdateSingleton unpublishAt smuggling, got %v", err)
	}

	// BatchEntries create propagates DisallowPublishMutations
	batchRes, err := eng.BatchEntries(ctx, "default", "posts", agent, core.BatchEntriesInput{
		DisallowPublishMutations: true,
		Items: []core.BatchEntryItem{{
			Op:          "create",
			Status:      domain.EntryStatusDraft,
			UnpublishAt: &futureUnpub,
			Data:        map[string]any{"title": "Batch Smuggled", "slug": "batch-smuggled"},
		}},
	})
	if err != nil {
		t.Fatalf("batch entries call error: %v", err)
	}
	if len(batchRes.Results) != 1 || batchRes.Results[0].Error == nil || batchRes.Results[0].Error.Status != http.StatusForbidden {
		t.Fatalf("expected 403 error on batch create unpublishAt smuggling, got %+v", batchRes.Results)
	}
}

func TestRestoreEntryVersionGuardsAndAudit(t *testing.T) {
	ctx := context.Background()
	eng, now := newSecurityTestEngine(t)
	owner := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	agent := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "agent-1", Name: "Agent"}
	aiWritableFalse := false

	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "editorialNote", Label: "Editorial Note", Type: schema.FieldTypeString, AIWritable: &aiWritableFalse},
			{Key: "systemFlag", Label: "System Flag", Type: schema.FieldTypeString, ReadOnly: true},
		},
	}); err != nil {
		t.Fatalf("create post type: %v", err)
	}

	// v1 created by human with editorialNote="v1-note", systemFlag="locked-v1"
	v1, err := eng.CreateEntry(ctx, "default", "articles", owner, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data: map[string]any{
			"title":         "Title V1",
			"slug":          "restore-guard-test",
			"editorialNote": "v1-note",
		},
	})
	if err != nil {
		t.Fatalf("create v1: %v", err)
	}
	// v2 human edits title and editorialNote
	v2, err := eng.UpdateEntry(ctx, "default", "articles", v1.Entry.ID, owner, core.UpdateEntryInput{
		ExpectedVersion: v1.Entry.Version,
		Data: map[string]any{
			"title":         "Title V2",
			"editorialNote": "v2-approved-note",
		},
	})
	if err != nil {
		t.Fatalf("update v2: %v", err)
	}

	// 1. Agent trying to restore v1 with EnforceWritePermissions=true MUST be blocked because editorialNote (aiWritable:false) differs!
	_, err = eng.RestoreEntryVersion(ctx, "default", "articles", v1.Entry.ID, 1, agent, core.RestoreEntryVersionInput{
		ExpectedVersion:         v2.Entry.Version,
		EnforceWritePermissions: true,
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 rejecting aiWritable:false tamper via RestoreEntryVersion, got %v", err)
	}

	// 2. Schedule entry -> RestoreEntryVersion with DisallowPublishMutations=true MUST be rejected with 403!
	sched, err := eng.ScheduleEntry(ctx, "default", "articles", v1.Entry.ID, owner, core.ScheduleEntryInput{
		ExpectedVersion: v2.Entry.Version,
		ScheduledAt:     now.Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatalf("schedule entry: %v", err)
	}
	_, err = eng.RestoreEntryVersion(ctx, "default", "articles", sched.ID, 1, agent, core.RestoreEntryVersionInput{
		ExpectedVersion:          sched.Version,
		DisallowPublishMutations: true,
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden || apiErr.Code != "publish_permission_required" {
		t.Fatalf("expected 403 publish_permission_required restoring scheduled entry, got %v", err)
	}

	// 3. Human restores v1 -> succeeds and writes entry.restore_version audit log!
	restored, err := eng.RestoreEntryVersion(ctx, "default", "articles", sched.ID, 1, owner, core.RestoreEntryVersionInput{
		ExpectedVersion: sched.Version,
	})
	if err != nil {
		t.Fatalf("owner restore version: %v", err)
	}
	logs, err := eng.ListAuditLogs(ctx, core.ListAuditLogsInput{
		Action:     "entry.restore_version",
		ResourceID: restored.ID,
		Limit:      10,
	})
	if err != nil || len(logs.Logs) != 1 {
		t.Fatalf("expected 1 entry.restore_version audit log, got %+v err=%v", logs, err)
	}
}

func TestUniqueFieldEnforcementAcrossLifecycleAndConcurrency(t *testing.T) {
	ctx := context.Background()
	eng, _ := newSecurityTestEngine(t)
	owner := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "products",
		SingularName: "Product",
		PluralName:   "Products",
		Fields: []schema.FieldDefinition{
			{Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "sku", Label: "SKU", Type: schema.FieldTypeString, Unique: true},
		},
	}); err != nil {
		t.Fatalf("create products: %v", err)
	}

	// 1. Published entry with sku="SKU-LIVE", then draft edited to sku="SKU-DRAFT-NEXT":
	//  BOTH values must be reserved in entry_unique_values!
	p1, err := eng.CreateEntry(ctx, "default", "products", owner, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"name": "Prod 1", "slug": "prod-1", "sku": "SKU-LIVE"},
	})
	if err != nil {
		t.Fatalf("create p1: %v", err)
	}
	p1Upd, err := eng.UpdateEntry(ctx, "default", "products", p1.Entry.ID, owner, core.UpdateEntryInput{
		ExpectedVersion: p1.Entry.Version,
		Data:            map[string]any{"sku": "SKU-DRAFT-NEXT"},
	})
	if err != nil {
		t.Fatalf("update p1 draft sku: %v", err)
	}
	// Another entry trying to claim p1's unpublished draft SKU "SKU-DRAFT-NEXT" MUST be rejected with 409 unique_field_conflict!
	_, err = eng.CreateEntry(ctx, "default", "products", owner, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"name": "Prod 2", "slug": "prod-2", "sku": "SKU-DRAFT-NEXT"},
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "unique_field_conflict" {
		t.Fatalf("expected 409 unique_field_conflict on published entry's draft unique value, got %v", err)
	}

	// 2. Trash p1 -> releases SKU-LIVE and SKU-DRAFT-NEXT; p3 takes SKU-DRAFT-NEXT -> RestoreEntry on p1 MUST fail!
	trashed, err := eng.TrashEntry(ctx, "default", "products", p1Upd.Entry.ID, owner, core.TrashEntryInput{
		ExpectedVersion:  p1Upd.Entry.Version,
		ConfirmUnpublish: true,
	})
	if err != nil {
		t.Fatalf("trash p1: %v", err)
	}
	p3, err := eng.CreateEntry(ctx, "default", "products", owner, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"name": "Prod 3", "slug": "prod-3", "sku": "SKU-DRAFT-NEXT"},
	})
	if err != nil {
		t.Fatalf("create p3 reusing trashed SKU: %v", err)
	}
	if _, err := eng.RestoreEntry(ctx, "default", "products", trashed.ID, owner, core.RestoreEntryInput{
		ExpectedVersion: trashed.Version,
	}); err == nil {
		t.Fatal("expected RestoreEntry blocked due to unique SKU now held by p3")
	}

	// 3. RestoreEntryVersion blocked when historical version's SKU is now taken by another entry!
	p4, err := eng.CreateEntry(ctx, "default", "products", owner, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"name": "Prod 4", "slug": "prod-4", "sku": "SKU-HIST"},
	})
	if err != nil {
		t.Fatalf("create p4: %v", err)
	}
	p4v2, err := eng.UpdateEntry(ctx, "default", "products", p4.Entry.ID, owner, core.UpdateEntryInput{
		ExpectedVersion: p4.Entry.Version,
		Data:            map[string]any{"sku": "SKU-NEW"},
	})
	if err != nil {
		t.Fatalf("update p4 v2: %v", err)
	}
	// p3 takes SKU-HIST
	if _, err := eng.UpdateEntry(ctx, "default", "products", p3.Entry.ID, owner, core.UpdateEntryInput{
		ExpectedVersion: p3.Entry.Version,
		Data:            map[string]any{"sku": "SKU-HIST"},
	}); err != nil {
		t.Fatalf("update p3 to SKU-HIST: %v", err)
	}
	// Restoring p4 to v1 (SKU-HIST) MUST fail!
	if _, err := eng.RestoreEntryVersion(ctx, "default", "products", p4.Entry.ID, 1, owner, core.RestoreEntryVersionInput{
		ExpectedVersion: p4v2.Entry.Version,
	}); err == nil {
		t.Fatal("expected RestoreEntryVersion blocked when historical unique value is taken")
	}

	// 4. Concurrent CreateEntry with same unique SKU: exactly 1 wins, others fail!
	var (
		wg      sync.WaitGroup
		created atomic.Int32
		failed  atomic.Int32
	)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		idx := i
		go func() {
			defer wg.Done()
			_, err := eng.CreateEntry(ctx, "default", "products", owner, core.CreateEntryInput{
				Status: domain.EntryStatusDraft,
				Data:   map[string]any{"name": fmt.Sprintf("Race %d", idx), "slug": fmt.Sprintf("race-%d", idx), "sku": "SKU-CONCURRENT"},
			})
			if err == nil {
				created.Add(1)
			} else {
				failed.Add(1)
			}
		}()
	}
	wg.Wait()
	if created.Load() != 1 || failed.Load() != 5 {
		t.Fatalf("expected exactly 1 concurrent winner and 5 failures, got created=%d failed=%d", created.Load(), failed.Load())
	}
}

func TestScheduledPublicationsDemotesBroken4xxAndPaginatesPastFailures(t *testing.T) {
	ctx := context.Background()
	eng, now := newSecurityTestEngine(t)
	owner := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "posts",
		SingularName: "Post",
		PluralName:   "Posts",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "hero", Label: "Hero", Type: schema.FieldTypeImage},
		},
	}); err != nil {
		t.Fatalf("create posts: %v", err)
	}

	m, err := eng.UploadMedia(ctx, "default", owner, core.UploadMediaInput{
		Data:     makeSamplePNG(t, 12, 12),
		Filename: "sched-hero.png",
	})
	if err != nil {
		t.Fatalf("upload media: %v", err)
	}

	// Create 1 broken scheduled entry (whose media will be force-deleted before scheduled_at)
	schedAt1 := now.Add(2 * time.Minute)
	broken, err := eng.CreateEntry(ctx, "default", "posts", owner, core.CreateEntryInput{
		Status:      domain.EntryStatusScheduled,
		ScheduledAt: &schedAt1,
		Data: map[string]any{
			"title": "Will Break",
			"slug":  "will-break",
			"hero":  map[string]any{"assetId": m.Asset.ID, "alt": "hero"},
		},
	})
	if err != nil {
		t.Fatalf("create broken scheduled: %v", err)
	}
	// Force-delete its media so publish fails deterministically with 422 media_asset_not_found!
	if err := eng.DeleteMedia(ctx, "default", owner, m.Asset.ID, true); err != nil {
		t.Fatalf("force delete media: %v", err)
	}

	// Create 105 valid scheduled entries (more than 1 page of 100!) scheduled slightly later.
	const validCount = 105
	for i := 0; i < validCount; i++ {
		st := now.Add(3 * time.Minute).Add(time.Duration(i) * time.Millisecond)
		if _, err := eng.CreateEntry(ctx, "default", "posts", owner, core.CreateEntryInput{
			Status:      domain.EntryStatusScheduled,
			ScheduledAt: &st,
			Data: map[string]any{
				"title": fmt.Sprintf("Valid %03d", i),
				"slug":  fmt.Sprintf("valid-%03d", i),
			},
		}); err != nil {
			t.Fatalf("create valid scheduled %d: %v", i, err)
		}
	}

	*now = now.Add(10 * time.Minute)
	pubCount, unpubCount, err := eng.RunScheduledPublications(ctx, *now)
	if err != nil {
		t.Fatalf("RunScheduledPublications: %v", err)
	}
	if pubCount != validCount || unpubCount != 0 {
		t.Fatalf("expected %d published and 0 unpublished across >1 page, got pub=%d unpub=%d", validCount, pubCount, unpubCount)
	}

	// Broken entry must be demoted to draft with ScheduledAt cleared and audited as entry.schedule_failed!
	reloadedBroken, err := eng.GetEntry(ctx, "default", "posts", broken.Entry.ID, "")
	if err != nil {
		t.Fatalf("get broken entry: %v", err)
	}
	if reloadedBroken.Status != domain.EntryStatusDraft || reloadedBroken.ScheduledAt != nil {
		t.Fatalf("expected broken entry demoted to draft with nil ScheduledAt, got status=%q scheduledAt=%v", reloadedBroken.Status, reloadedBroken.ScheduledAt)
	}
	logs, err := eng.ListAuditLogs(ctx, core.ListAuditLogsInput{
		Action:     "entry.schedule_failed",
		ResourceID: broken.Entry.ID,
		Limit:      5,
	})
	if err != nil || len(logs.Logs) != 1 {
		t.Fatalf("expected 1 entry.schedule_failed audit log, got %+v err=%v", logs, err)
	}
}

func TestImportSiteNDJSONCMSBlockDedupCDNURLAndPreflightConflicts(t *testing.T) {
	ctx := context.Background()
	srcEng, _ := newSecurityTestEngine(t)
	dstEng, _ := newSecurityTestEngine(t)
	owner := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	// Setup component & post type on source
	if _, err := srcEng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:  "callout",
		Label: "Callout",
		Fields: []schema.FieldDefinition{
			{Key: "image", Label: "Image", Type: schema.FieldTypeImage},
			{Key: "note", Label: "Note", Type: schema.FieldTypeRichHTML},
		},
	}); err != nil {
		t.Fatalf("create component: %v", err)
	}
	allowInline := true
	if _, err := srcEng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		URLTemplate:  "/articles/{slug}",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "code", Label: "Code", Type: schema.FieldTypeString, Unique: true},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{
				AllowInlineMedia:  &allowInline,
				AllowedComponents: []string{"callout"},
			}},
		},
	}); err != nil {
		t.Fatalf("create articles: %v", err)
	}

	pngBytes := makeSamplePNG(t, 16, 16)
	srcMedia, err := srcEng.UploadMedia(ctx, "default", owner, core.UploadMediaInput{
		Filename: "block-img.png",
		Data:     pngBytes,
	})
	if err != nil {
		t.Fatalf("upload src media: %v", err)
	}
	// Simulate custom CDN URL on source asset
	srcMedia.Asset.URL = "https://old-cdn.example.com/assets/" + srcMedia.Asset.ID + ".png"
	if err := srcEng.Store().Media().Update(ctx, srcMedia.Asset); err != nil {
		t.Fatalf("update src media custom url: %v", err)
	}

	propsJSON, _ := json.Marshal(map[string]any{
		"image": map[string]any{"assetId": srcMedia.Asset.ID, "alt": "block hero"},
		"note":  fmt.Sprintf(`<p>Nested</p><img data-asset-id="%s" src="%s" alt="nested">`, srcMedia.Asset.ID, srcMedia.Asset.URL),
	})
	// HTML-escaped data-props with &#34; entities!
	escapedProps := strings.ReplaceAll(string(propsJSON), `"`, `&#34;`)
	bodyHTML := fmt.Sprintf(`<p>Top</p><img data-asset-id="%s" src="%s" alt="top"><cms-block type="callout" data-props="%s"></cms-block>`, srcMedia.Asset.ID, srcMedia.Asset.URL, escapedProps)

	if _, err := srcEng.CreateEntry(ctx, "default", "articles", owner, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title": "Rich Block Post",
			"slug":  "rich-block-post",
			"code":  "UNIQ-100",
			"body":  bodyHTML,
		},
	}); err != nil {
		t.Fatalf("create src entry: %v", err)
	}

	var archive bytes.Buffer
	if _, err := srcEng.ExportSiteNDJSON(ctx, "default", &archive); err != nil {
		t.Fatalf("export archive: %v", err)
	}

	// Upload identical PNG bytes on destination with a DIFFERENT ID and custom CDN URL!
	dstMedia, err := dstEng.UploadMedia(ctx, "default", owner, core.UploadMediaInput{
		Filename: "dst-block-img.png",
		Data:     pngBytes,
	})
	if err != nil {
		t.Fatalf("upload dst media: %v", err)
	}
	dstMedia.Asset.URL = "https://new-cdn.example.net/media/" + dstMedia.Asset.ID + ".png"
	if err := dstEng.Store().Media().Update(ctx, dstMedia.Asset); err != nil {
		t.Fatalf("update dst media custom url: %v", err)
	}

	// Import archive into dstEng -> HTML-escaped <cms-block data-props> + custom CDN URLs MUST remap!
	if _, err := dstEng.ImportSiteNDJSON(ctx, "default", bytes.NewReader(archive.Bytes()), false); err != nil {
		t.Fatalf("import with cms-block dedup failed: %v", err)
	}
	imported, err := dstEng.GetEntry(ctx, "default", "articles", "rich-block-post", "")
	if err != nil {
		t.Fatalf("get imported entry: %v", err)
	}
	gotBody, _ := imported.PublishedData["body"].(string)
	if strings.Contains(gotBody, srcMedia.Asset.ID) || strings.Contains(gotBody, "old-cdn.example.com") {
		t.Fatalf("expected old media ID and old CDN URL completely remapped in body & cms-block, got: %s", gotBody)
	}
	if !strings.Contains(gotBody, dstMedia.Asset.ID) || !strings.Contains(gotBody, "https://new-cdn.example.net/media/"+dstMedia.Asset.ID+".png") {
		t.Fatalf("expected new media ID and new CDN URL present in remapped body, got: %s", gotBody)
	}

	// Pre-flight dry-run MUST reject DB slug conflict, DB unique conflict, and missing media asset!
	conflictArchive := strings.Join([]string{
		`{"type":"entry","data":{"id":"new-conflict-id","postTypeSlug":"articles","locale":"en","status":"draft","slug":"rich-block-post","draftData":{"title":"Dup","slug":"rich-block-post","code":"UNIQ-100","body":"<img data-asset-id=\"nonexistent-media\" src=\"/delivery/v1/media/nonexistent-media\" alt=\"x\">"}}}`,
	}, "\n") + "\n"
	drySummary, err := dstEng.ImportSiteNDJSON(ctx, "default", strings.NewReader(conflictArchive), true)
	if err == nil || drySummary == nil {
		t.Fatalf("expected dry-run pre-flight errors, got summary=%+v err=%v", drySummary, err)
	}
	joined := strings.Join(drySummary.Errors, " | ")
	if !strings.Contains(joined, "conflicts with existing entry") || !strings.Contains(joined, "unique field") || !strings.Contains(joined, "missing media asset") {
		t.Fatalf("expected slug conflict, unique conflict, and missing media errors in pre-flight, got: %s", joined)
	}
}

func TestAuthMFAChallengeJTICapSingleUseAndLoginThrottling(t *testing.T) {
	ctx := context.Background()
	eng, now := newSecurityTestEngine(t)

	ownerRes, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  eng.Config().SetupToken,
		Email:       "mfa-user@example.com",
		Password:    "StrongPassword#2026",
		DisplayName: "MFA Owner",
	})
	if err != nil {
		t.Fatalf("setup owner: %v", err)
	}
	au, _ := eng.AuthenticateAccessToken(ctx, ownerRes.AccessToken)
	enroll, err := eng.BeginTOTPEnrollment(ctx, au)
	if err != nil {
		t.Fatalf("begin totp: %v", err)
	}
	code0, _ := auth.GenerateTOTPCode(enroll.SecretBase32, now.Unix()/30)
	confirmRes, err := eng.ConfirmTOTPEnrollment(ctx, au, code0)
	if err != nil {
		t.Fatalf("confirm totp: %v", err)
	}

	// 1. Single-use MFA challenge consumption: reusing same challenge token even with a DIFFERENT valid recovery code fails with 401 invalid_mfa_challenge!
	ch1, err := eng.Login(ctx, core.LoginInput{
		Email:    "mfa-user@example.com",
		Password: "StrongPassword#2026",
	})
	if err != nil || !ch1.MFARequired {
		t.Fatalf("login 1: %+v err=%v", ch1, err)
	}
	if _, err := eng.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: ch1.MFAChallengeToken,
		Method:            "recovery_code",
		RecoveryCode:      confirmRes.RecoveryCodes[0],
	}); err != nil {
		t.Fatalf("first verify on ch1 failed: %v", err)
	}
	_, err = eng.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: ch1.MFAChallengeToken,
		Method:            "recovery_code",
		RecoveryCode:      confirmRes.RecoveryCodes[1],
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized || apiErr.Code != "invalid_mfa_challenge" {
		t.Fatalf("expected 401 invalid_mfa_challenge on replayed MFA challenge, got %v", err)
	}

	// 2. Per-challenge 5-attempt jti cap: 5 bad attempts -> 6th attempt returns 429 rate_limited!
	ch2, err := eng.Login(ctx, core.LoginInput{
		Email:    "mfa-user@example.com",
		Password: "StrongPassword#2026",
	})
	if err != nil || !ch2.MFARequired {
		t.Fatalf("login 2: %+v err=%v", ch2, err)
	}
	for i := 0; i < 5; i++ {
		_, err = eng.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
			MFAChallengeToken: ch2.MFAChallengeToken,
			Method:            "totp",
			TOTPCode:          "000000",
		})
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401 invalid_totp_code, got %v", i+1, err)
		}
	}
	_, err = eng.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: ch2.MFAChallengeToken,
		Method:            "totp",
		TOTPCode:          "000000",
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests || apiErr.Code != "rate_limited" {
		t.Fatalf("6th attempt on same jti expected 429 rate_limited, got %v", err)
	}

	// 3. Legacy challenge token without jti is rejected!
	noJTIToken, err := auth.SignMFAChallengeToken(auth.MFAChallengeClaims{
		Sub:       ownerRes.User.ID,
		OrgID:     ownerRes.User.OrganizationID,
		Methods:   []string{"totp"},
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(5 * time.Minute).Unix(),
	}, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("sign no-jti token: %v", err)
	}
	_, err = eng.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: noJTIToken,
		Method:            "totp",
		TOTPCode:          "000000",
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized || apiErr.Code != "invalid_mfa_challenge" {
		t.Fatalf("expected 401 invalid_mfa_challenge for token missing jti, got %v", err)
	}

	// 4. Per-account login throttling: 21st attempt within 5m returns 429!
	for i := 0; i < 20; i++ {
		_, err = eng.Login(ctx, core.LoginInput{
			Email:    "throttle-target@example.com",
			Password: "wrong-password",
		})
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized {
			t.Fatalf("login attempt %d expected 401, got %v", i+1, err)
		}
	}
	_, err = eng.Login(ctx, core.LoginInput{
		Email:    "throttle-target@example.com",
		Password: "wrong-password",
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests || apiErr.Code != "rate_limited" {
		t.Fatalf("21st login attempt expected 429 rate_limited, got %v", err)
	}
}

func TestIdempotencyControlChars429AndActorLookup(t *testing.T) {
	ctx := context.Background()
	eng, now := newSecurityTestEngine(t)

	actorA := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "key-a", Name: "Agent A"}
	admin := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	// 1. Control characters (including \x1f) rejected in ExecuteIdempotent & GetOperationForActor!
	_, err := eng.ExecuteIdempotent(ctx, "default", actorA, "bad\x1fkey", "POST", "/entries", []byte(`{}`), func(ctx context.Context) (int, any) {
		return http.StatusOK, map[string]any{"ok": true}
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest || apiErr.Code != "invalid_idempotency_key" {
		t.Fatalf("expected 400 invalid_idempotency_key on \\x1f in ExecuteIdempotent, got %v", err)
	}
	_, err = eng.GetOperationForActor(ctx, "default", "bad\x1fkey", actorA, false)
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest || apiErr.Code != "invalid_idempotency_key" {
		t.Fatalf("expected 400 invalid_idempotency_key on \\x1f in GetOperationForActor, got %v", err)
	}

	// 2. 429 Too Many Requests MUST NOT be cached!
	calls := 0
	res429, err := eng.ExecuteIdempotent(ctx, "default", actorA, "key-429", "POST", "/entries", []byte(`{"x":1}`), func(ctx context.Context) (int, any) {
		calls++
		return http.StatusTooManyRequests, map[string]any{"error": "rate_limited"}
	})
	if err != nil || res429.Status != http.StatusTooManyRequests {
		t.Fatalf("first 429 call: %+v err=%v", res429, err)
	}
	resRetry, err := eng.ExecuteIdempotent(ctx, "default", actorA, "key-429", "POST", "/entries", []byte(`{"x":1}`), func(ctx context.Context) (int, any) {
		calls++
		return http.StatusCreated, map[string]any{"ok": true}
	})
	if err != nil || calls != 2 || resRetry.Replayed || resRetry.Status != http.StatusCreated {
		t.Fatalf("expected 429 not cached and retry to succeed, calls=%d res=%+v err=%v", calls, resRetry, err)
	}

	// 3. allowAnyActor=true finds another actor's scoped operation receipt!
	opForAdmin, err := eng.GetOperationForActor(ctx, "default", "key-429", admin, true)
	if err != nil || opForAdmin.IdempotencyKey != "key-429" || opForAdmin.ActorID != actorA.ID {
		t.Fatalf("expected allowAnyActor=true to find actorA's receipt, got %+v err=%v", opForAdmin, err)
	}

	// 4. allowAnyActor=false MUST NOT fail open on legacy unscoped rows with empty actor_id!
	site, _ := eng.GetSite(ctx, "default")
	legacyOp := &domain.Operation{
		ID:             domain.NewID(),
		SiteID:         site.ID,
		IdempotencyKey: "legacy-empty-actor",
		ActorID:        "",
		ActorScope:     "",
		Method:         "POST",
		Path:           "/entries",
		RequestHash:    "abc",
		Status:         domain.OperationStatusCompleted,
		ResponseStatus: 201,
		ResponseBody:   json.RawMessage(`{"secret":"legacy"}`),
		CreatedAt:      *now,
		ExpiresAt:      now.Add(24 * time.Hour),
	}
	if _, _, err := eng.Store().Operations().Claim(ctx, legacyOp); err != nil {
		t.Fatalf("insert legacy op: %v", err)
	}
	_, err = eng.GetOperationForActor(ctx, "default", "legacy-empty-actor", actorA, false)
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
		t.Fatalf("expected 404 rejecting empty-actor legacy op when allowAnyActor=false, got %v", err)
	}
	// Owner with allowAnyActor=true CAN read the legacy op.
	if opLegacy, err := eng.GetOperationForActor(ctx, "default", "legacy-empty-actor", admin, true); err != nil || opLegacy.ID != legacyOp.ID {
		t.Fatalf("expected allowAnyActor=true to read legacy op, got %+v err=%v", opLegacy, err)
	}
}

func TestDeliveryAllowedPostTypesExpandSitemapAndStrictFilterParsing(t *testing.T) {
	ctx := context.Background()
	eng, _ := newSecurityTestEngine(t)
	owner := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "secrets",
		SingularName: "Secret",
		PluralName:   "Secrets",
		URLTemplate:  "/secrets/{slug}",
		Fields: []schema.FieldDefinition{
			{Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
		},
	}); err != nil {
		t.Fatalf("create secrets: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "authors",
		SingularName: "Author",
		PluralName:   "Authors",
		URLTemplate:  "/authors/{slug}",
		Fields: []schema.FieldDefinition{
			{Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "secret", Label: "Secret", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"secrets"}}},
		},
	}); err != nil {
		t.Fatalf("create authors: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "posts",
		SingularName: "Post",
		PluralName:   "Posts",
		URLTemplate:  "/posts/{slug}",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "author", Label: "Author", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"authors"}}},
			{Key: "related", Label: "Related", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"authors", "secrets"}, Multiple: true}},
		},
	}); err != nil {
		t.Fatalf("create posts: %v", err)
	}

	sec, _ := eng.CreateEntry(ctx, "default", "secrets", owner, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"name": "Top Secret", "slug": "top-secret"},
	})
	authEntry, _ := eng.CreateEntry(ctx, "default", "authors", owner, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"name": "Ada", "slug": "ada", "secret": sec.Entry.ID},
	})
	_, err := eng.CreateEntry(ctx, "default", "posts", owner, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title":   "Public Post",
			"slug":    "public-post",
			"author":  authEntry.Entry.ID,
			"related": []any{authEntry.Entry.ID, sec.Entry.ID},
		},
	})
	if err != nil {
		t.Fatalf("create post: %v", err)
	}

	// Only posts and authors are allowed; secrets is disallowed!
	allowFn := func(pt string) bool { return pt == "posts" || pt == "authors" }

	// 1. Expand depth=2: depth-1 multi-ref omits secret; depth-2 author.secret becomes nil!
	got, err := eng.GetDeliveryEntry(ctx, "default", "posts", "public-post", core.DeliveryGetInput{
		Expand:           []string{"author", "related"},
		Depth:            2,
		AllowedPostTypes: allowFn,
	})
	if err != nil {
		t.Fatalf("GetDeliveryEntry: %v", err)
	}
	related, _ := got.Entry.Data["related"].([]core.DeliveryEntry)
	if len(related) != 1 || related[0].PostType != "authors" {
		t.Fatalf("expected disallowed secret omitted from depth-1 multi-ref, got %+v", related)
	}
	expandedAuthor, ok := got.Entry.Data["author"].(core.DeliveryEntry)
	if !ok {
		t.Fatalf("expected expanded author, got %#v", got.Entry.Data["author"])
	}
	if expandedAuthor.Data["secret"] != nil {
		t.Fatalf("expected disallowed depth-2 target secret to be nil, got %#v", expandedAuthor.Data["secret"])
	}

	// 2. Sitemap with AllowedPostTypes omits secrets!
	sitemap, _, err := eng.GetDeliverySitemapWithInput(ctx, "default", core.GetDeliverySitemapInput{
		AllowedPostTypes: allowFn,
	})
	if err != nil {
		t.Fatalf("GetDeliverySitemapWithInput: %v", err)
	}
	for _, item := range sitemap {
		if item.PostType == "secrets" {
			t.Fatalf("disallowed post type 'secrets' leaked into sitemap: %+v", item)
		}
	}

	// 3. ParseFilterQueryParamsStrict rejects malformed filter syntax!
	badQueries := []url.Values{
		{"filter[]": {"1"}},
		{"filter[ ]": {"2"}},
		{"filter[][eq]": {"3"}},
		{"filter[title": {"4"}},
		{"filter[title][]": {"5"}},
		{"filter[a][b][c]": {"6"}},
	}
	for _, q := range badQueries {
		if _, err := core.ParseFilterQueryParamsStrict(q); err == nil {
			t.Fatalf("expected ParseFilterQueryParamsStrict to reject %v", q)
		}
	}
	good, err := core.ParseFilterQueryParamsStrict(url.Values{
		"filter[title][contains]": {"hello"},
		"filter[slug]":            {"abc"},
		"limit":                   {"10"},
	})
	if err != nil || good["title"]["contains"] != "hello" || good["slug"]["eq"] != "abc" {
		t.Fatalf("unexpected valid filter parse: %+v err=%v", good, err)
	}
}

func TestCanonicalizeInlineMediaInListConstraintsAndNestedLists(t *testing.T) {
	ctx := context.Background()
	eng, _ := newSecurityTestEngine(t)
	owner := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	allowInline := true

	// Component referenced via list of.Constraints.ComponentRef (leaving of.Fields/of.ComponentRef empty).
	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:  "card",
		Label: "Card",
		Fields: []schema.FieldDefinition{
			{Key: "html", Label: "HTML", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowInlineMedia: &allowInline}},
		},
	}); err != nil {
		t.Fatalf("create card component: %v", err)
	}

	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "layouts",
		SingularName: "Layout",
		PluralName:   "Layouts",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{
				Key:   "cards",
				Label: "Cards",
				Type:  schema.FieldTypeList,
				Constraints: schema.FieldConstraints{
					Of: &schema.ListItemSpec{
						Type: schema.FieldTypeObject,
						Constraints: &schema.FieldConstraints{
							ComponentRef: "card",
						},
					},
				},
			},
			{
				Key:   "matrix",
				Label: "Matrix",
				Type:  schema.FieldTypeList,
				Constraints: schema.FieldConstraints{
					Of: &schema.ListItemSpec{
						Type: schema.FieldTypeList,
						Constraints: &schema.FieldConstraints{
							Of: &schema.ListItemSpec{
								Type: schema.FieldTypeRichHTML,
								Constraints: &schema.FieldConstraints{
									AllowInlineMedia: &allowInline,
								},
							},
						},
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("create layouts post type: %v", err)
	}

	img, err := eng.UploadMedia(ctx, "default", owner, core.UploadMediaInput{
		Data:     makeSamplePNG(t, 16, 16),
		Filename: "nested.png",
	})
	if err != nil {
		t.Fatalf("upload nested png: %v", err)
	}

	spoofedHTML := fmt.Sprintf(`<img data-asset-id="%s" src="https://tracker.evil.invalid/spy.png" alt="nested">`, img.Asset.ID)
	created, err := eng.CreateEntry(ctx, "default", "layouts", owner, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title":  "Nested Media Layout",
			"slug":   "nested-media-layout",
			"cards":  []any{map[string]any{"html": spoofedHTML}},
			"matrix": []any{[]any{spoofedHTML}},
		},
	})
	if err != nil {
		t.Fatalf("create layouts entry: %v", err)
	}

	cards := created.Entry.DraftData["cards"].([]any)
	card0 := cards[0].(map[string]any)
	cardHTML, _ := card0["html"].(string)
	if strings.Contains(cardHTML, "tracker.evil.invalid") || !strings.Contains(cardHTML, img.Asset.URL) {
		t.Fatalf("expected of.Constraints.ComponentRef rich_html src canonicalized to %q, got %q", img.Asset.URL, cardHTML)
	}

	matrix := created.Entry.DraftData["matrix"].([]any)
	row0 := matrix[0].([]any)
	cellHTML, _ := row0[0].(string)
	if strings.Contains(cellHTML, "tracker.evil.invalid") || !strings.Contains(cellHTML, img.Asset.URL) {
		t.Fatalf("expected nested list rich_html src canonicalized to %q, got %q", img.Asset.URL, cellHTML)
	}
}
