package core_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestConcurrentSingletonCreationAndRestoreAtomicity(t *testing.T) {
	ctx := context.Background()
	eng, _ := newSecurityTestEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "homepage",
		SingularName: "Homepage",
		PluralName:   "Homepage",
		Kind:         schema.PostTypeKindSingleton,
		Fields: []schema.FieldDefinition{
			{Key: "headline", Label: "Headline", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("create singleton post type: %v", err)
	}

	const goroutines = 8
	var wg sync.WaitGroup
	var winners atomic.Int32
	var conflicts atomic.Int32
	var createdID string
	var idMu sync.Mutex

	start := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			res, err := eng.CreateEntry(ctx, "default", "homepage", actor, core.CreateEntryInput{
				Status: domain.EntryStatusDraft,
				Data:   map[string]any{"headline": "Hello"},
			})
			if err == nil {
				winners.Add(1)
				idMu.Lock()
				createdID = res.Entry.ID
				idMu.Unlock()
				return
			}
			var apiErr *domain.APIError
			if errors.As(err, &apiErr) && apiErr.Code == "singleton_already_exists" {
				conflicts.Add(1)
				return
			}
			t.Errorf("goroutine %d unexpected error: %v", idx, err)
		}(i)
	}
	close(start)
	wg.Wait()

	if winners.Load() != 1 || conflicts.Load() != goroutines-1 {
		t.Fatalf("expected strictly 1 singleton winner and %d conflicts, got winners=%d conflicts=%d",
			goroutines-1, winners.Load(), conflicts.Load())
	}

	// Trash the singleton -> create a replacement -> RestoreEntry on trashed singleton MUST fail with singleton_already_exists!
	e1, err := eng.GetEntry(ctx, "default", "homepage", createdID, "")
	if err != nil {
		t.Fatalf("get singleton: %v", err)
	}
	trashed, err := eng.TrashEntry(ctx, "default", "homepage", e1.ID, actor, core.TrashEntryInput{ExpectedVersion: e1.Version})
	if err != nil {
		t.Fatalf("trash singleton: %v", err)
	}
	if _, err := eng.CreateEntry(ctx, "default", "homepage", actor, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"headline": "Replacement"},
	}); err != nil {
		t.Fatalf("create replacement singleton: %v", err)
	}
	_, err = eng.RestoreEntry(ctx, "default", "homepage", trashed.ID, actor, core.RestoreEntryInput{ExpectedVersion: trashed.Version})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "singleton_already_exists" {
		t.Fatalf("expected singleton_already_exists restoring trashed singleton, got %v", err)
	}
}

func TestSiteColumnScopedUpdatesNeverOverwriteSchemaVersionOrKillSwitch(t *testing.T) {
	ctx := context.Background()
	eng, _ := newSecurityTestEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	// Pause agent writes (kill switch ON).
	if _, err := eng.SetAgentWritesPaused(ctx, "default", actor, true); err != nil {
		t.Fatalf("pause agent writes: %v", err)
	}

	// Concurrently bump schema (CreatePostType), UpdateSite metadata, and UpdateSiteVisibility.
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 4; i++ {
			_, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
				Slug:         "pt-" + string(rune('a'+i)),
				SingularName: "PT",
				PluralName:   "PTs",
				Fields:       []schema.FieldDefinition{{Key: "title", Label: "Title", Type: schema.FieldTypeString}},
			})
			if err != nil {
				t.Errorf("CreatePostType %d: %v", i, err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 4; i++ {
			name := "Renamed Site"
			if _, err := eng.UpdateSite(ctx, "default", core.UpdateSiteInput{Name: &name}); err != nil {
				t.Errorf("UpdateSite %d: %v", i, err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 4; i++ {
			vis := domain.DefaultVisibilitySettings()
			vis.SEO.DefaultDescription = "SEO Site"
			if _, err := eng.UpdateSiteVisibility(ctx, "default", actor, core.UpdateSiteVisibilityInput{SEO: &vis.SEO}); err != nil {
				t.Errorf("UpdateSiteVisibility %d: %v", i, err)
			}
		}
	}()
	wg.Wait()

	site, err := eng.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get site: %v", err)
	}
	if !site.AgentWritesPaused {
		t.Fatal("SECURITY/RACE BUG: concurrent UpdateSite/UpdateSiteVisibility/CreatePostType overwrote agent_writes_paused kill switch")
	}
	if site.SchemaVersion != 5 { // initial 1 + 4 CreatePostType calls
		t.Fatalf("RACE BUG: expected schema_version == 5 (no lost bumps), got %d", site.SchemaVersion)
	}
}

func TestIdempotencyFencingAndTransient5xxNotCached(t *testing.T) {
	ctx := context.Background()
	eng, now := newSecurityTestEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	// 1. Transient 500 response MUST release claim and NOT be cached for 24h!
	calls := 0
	res1, err := eng.ExecuteIdempotent(ctx, "default", actor, "retry-500-key", "POST", "/test", []byte(`{}`), func(ctx context.Context) (int, any) {
		calls++
		return http.StatusInternalServerError, map[string]any{"error": "transient"}
	})
	if err != nil || res1.Status != http.StatusInternalServerError || res1.Replayed {
		t.Fatalf("expected uncached 500 on first call, got res=%+v err=%v", res1, err)
	}
	res2, err := eng.ExecuteIdempotent(ctx, "default", actor, "retry-500-key", "POST", "/test", []byte(`{}`), func(ctx context.Context) (int, any) {
		calls++
		return http.StatusCreated, map[string]any{"ok": true}
	})
	if err != nil || res2.Status != http.StatusCreated || res2.Replayed || calls != 2 {
		t.Fatalf("expected retry after transient 500 to re-execute and return 201, got res=%+v calls=%d err=%v", res2, calls, err)
	}

	// 2. Lease-expiry fencing token: stale worker A finishes after 60s lease expired and worker B took over.
	// Worker A MUST NOT overwrite worker B's completed receipt!
	site, _ := eng.GetSite(ctx, "default")
	key := "user:owner-1\x1ffenced-key"
	opA := &domain.Operation{
		ID: domain.NewID(), SiteID: site.ID, IdempotencyKey: key,
		ActorID: "owner-1", ActorScope: "user:owner-1", Method: "POST", Path: "/fenced",
		RequestHash: "hash1", Status: domain.OperationStatusInProgress,
		CreatedAt: *now, ExpiresAt: now.Add(60 * time.Second),
	}
	if _, claimed, err := eng.Store().Operations().Claim(ctx, opA); err != nil || !claimed {
		t.Fatalf("claim opA: claimed=%v err=%v", claimed, err)
	}
	// Advance past lease expiry so opB takes over.
	*now = now.Add(2 * time.Minute)
	opB := &domain.Operation{
		ID: domain.NewID(), SiteID: site.ID, IdempotencyKey: key,
		ActorID: "owner-1", ActorScope: "user:owner-1", Method: "POST", Path: "/fenced",
		RequestHash: "hash1", Status: domain.OperationStatusInProgress,
		CreatedAt: *now, ExpiresAt: now.Add(60 * time.Second),
	}
	if _, claimed, err := eng.Store().Operations().Claim(ctx, opB); err != nil || !claimed {
		t.Fatalf("claim opB after expiry: claimed=%v err=%v", claimed, err)
	}
	// Worker B completes.
	if err := eng.Store().Operations().CompleteWithTTLByID(ctx, site.ID, key, opB.ID, domain.OperationStatusCompleted, 201, json.RawMessage(`{"winner":"B"}`), now.Add(24*time.Hour)); err != nil {
		t.Fatalf("complete opB: %v", err)
	}
	// Stale worker A attempts both CompleteWithTTLByID and DeleteByID -> MUST fail with ErrNotFound and leave B intact!
	if err := eng.Store().Operations().CompleteWithTTLByID(ctx, site.ID, key, opA.ID, domain.OperationStatusCompleted, 200, json.RawMessage(`{"winner":"STALE_A"}`), now.Add(24*time.Hour)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for stale worker A CompleteWithTTLByID, got %v", err)
	}
	if err := eng.Store().Operations().DeleteByID(ctx, site.ID, key, opA.ID); err != nil {
		t.Fatalf("DeleteByID stale worker A returned unexpected error: %v", err)
	}
	gotOp, err := eng.Store().Operations().GetByKey(ctx, site.ID, key)
	if err != nil || gotOp.ID != opB.ID || string(gotOp.ResponseBody) != `{"winner":"B"}` {
		t.Fatalf("expected worker B receipt untouched after stale worker A finished, got %+v err=%v", gotOp, err)
	}
}

func TestMFAChallengeJTISingleUseAcrossTimeBoundary(t *testing.T) {
	ctx := context.Background()
	eng, now := newSecurityTestEngine(t)

	// Setup owner with TOTP enabled.
	setupRes, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  eng.Config().SetupToken,
		Email:       "mfa-owner@example.com",
		Password:    "StrongPass#2026!",
		DisplayName: "MFA Owner",
	})
	if err != nil {
		t.Fatalf("setup owner: %v", err)
	}
	au := &core.AuthenticatedUser{User: setupRes.User}
	enroll, err := eng.BeginTOTPEnrollment(ctx, au)
	if err != nil {
		t.Fatalf("begin totp: %v", err)
	}
	code0, _ := auth.GenerateTOTPCode(enroll.SecretBase32, now.Unix()/30)
	if _, err := eng.ConfirmTOTPEnrollment(ctx, au, code0); err != nil {
		t.Fatalf("confirm totp: %v", err)
	}

	// Login -> receives MFA challenge token.
	*now = now.Add(35 * time.Second)
	loginRes, err := eng.Login(ctx, core.LoginInput{
		Email:    "mfa-owner@example.com",
		Password: "StrongPass#2026!",
	})
	if err != nil || !loginRes.MFARequired || loginRes.MFAChallengeToken == "" {
		t.Fatalf("expected MFA challenge on login, got %+v err=%v", loginRes, err)
	}

	// Verify MFA challenge once -> succeeds.
	code1, _ := auth.GenerateTOTPCode(enroll.SecretBase32, now.Unix()/30)
	if _, err := eng.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: loginRes.MFAChallengeToken,
		Method:            "totp",
		TOTPCode:          code1,
	}); err != nil {
		t.Fatalf("first VerifyMFAChallenge failed: %v", err)
	}

	// Advance clock by 2 minutes (crossing a 5-minute fixed-window bucket boundary if started at e.g. :04)
	// and retry with a fresh TOTP code using the SAME challenge token -> MUST STILL BE REJECTED!
	*now = now.Add(2 * time.Minute)
	code2, _ := auth.GenerateTOTPCode(enroll.SecretBase32, now.Unix()/30)
	if _, err := eng.VerifyMFAChallenge(ctx, core.VerifyMFAChallengeInput{
		MFAChallengeToken: loginRes.MFAChallengeToken,
		Method:            "totp",
		TOTPCode:          code2,
	}); err == nil {
		t.Fatal("SECURITY VIOLATION: consumed MFA challenge token was replayed after clock advance")
	}
	// Also BeginWebAuthnAssertion MUST reject the already-consumed challenge token!
	if _, err := eng.BeginWebAuthnAssertion(ctx, loginRes.MFAChallengeToken, nil); err == nil {
		t.Fatal("SECURITY VIOLATION: BeginWebAuthnAssertion accepted an already-consumed MFA challenge token")
	}
}

func TestPortableSecurityDraftNonLeakSitemapAndUploadSignKey(t *testing.T) {
	ctx := context.Background()
	eng, _ := newSecurityTestEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	// 1. Unpublished draft edit on non-title field MUST NOT leak into RSS, llms.txt, or llms-full.txt!
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		URLTemplate:  "/articles/{slug}",
		DisplayField: "headline",
		Fields: []schema.FieldDefinition{
			{Key: "headline", Label: "Headline", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "summary", Label: "Summary", Type: schema.FieldTypeString},
		},
	}); err != nil {
		t.Fatalf("create articles: %v", err)
	}
	created, err := eng.CreateEntry(ctx, "default", "articles", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"headline": "Public Live Headline",
			"slug":     "live-article",
			"summary":  "Public summary",
		},
	})
	if err != nil {
		t.Fatalf("create live article: %v", err)
	}
	if _, err := eng.UpdateEntry(ctx, "default", "articles", created.Entry.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: created.Entry.Version,
		Data: map[string]any{
			"headline": "SECRET UNPUBLISHED DRAFT HEADLINE",
		},
	}); err != nil {
		t.Fatalf("update draft headline: %v", err)
	}

	rss, _, err := eng.RenderRSSXML(ctx, "default", "", nil)
	if err != nil {
		t.Fatalf("render rss: %v", err)
	}
	if strings.Contains(rss, "SECRET UNPUBLISHED DRAFT HEADLINE") {
		t.Fatalf("SECURITY VIOLATION: unpublished draft headline leaked into RSS feed:\n%s", rss)
	}
	if !strings.Contains(rss, "Public Live Headline") {
		t.Fatalf("expected published headline in RSS feed:\n%s", rss)
	}

	llmsFull, _, err := eng.RenderLLMsFullTxt(ctx, "default", nil)
	if err != nil {
		t.Fatalf("render llms-full.txt: %v", err)
	}
	if strings.Contains(llmsFull, "SECRET UNPUBLISHED DRAFT HEADLINE") {
		t.Fatalf("SECURITY VIOLATION: unpublished draft headline leaked into llms-full.txt:\n%s", llmsFull)
	}

	// 2. Delivery sitemap honors Sitemap.Enabled = false and per-model IncludeInSitemap = false.
	vis := domain.DefaultVisibilitySettings()
	includeFalse := false
	vis.SEO.Sitemap.Enabled = true
	modelsMap := map[string]domain.ModelVisibilitySettings{
		"articles": {IncludeInSitemap: &includeFalse},
	}
	if _, err := eng.UpdateSiteVisibility(ctx, "default", actor, core.UpdateSiteVisibilityInput{
		SEO:    &vis.SEO,
		Models: &modelsMap,
	}); err != nil {
		t.Fatalf("update visibility: %v", err)
	}
	sm1, _, err := eng.GetDeliverySitemapWithInput(ctx, "default", core.GetDeliverySitemapInput{})
	if err != nil {
		t.Fatalf("get sitemap model disabled: %v", err)
	}
	if len(sm1) != 0 {
		t.Fatalf("expected 0 sitemap entries when articles IncludeInSitemap=false, got %d", len(sm1))
	}

	// 3. RenderLLMsTxtForKey filters post types by key.AllowedPostTypes.
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "secret-internal",
		SingularName: "Secret",
		PluralName:   "Secrets",
		Fields:       []schema.FieldDefinition{{Key: "title", Label: "Title", Type: schema.FieldTypeString}},
	}); err != nil {
		t.Fatalf("create secret-internal: %v", err)
	}
	restrictedKey := &domain.APIKey{
		ID:               "k-articles-only",
		AllowedPostTypes: map[string]string{"articles": "read"},
	}
	keyLLMs, err := eng.RenderLLMsTxtForKey(ctx, "default", restrictedKey)
	if err != nil {
		t.Fatalf("RenderLLMsTxtForKey: %v", err)
	}
	if strings.Contains(keyLLMs, "secret-internal") {
		t.Fatalf("SECURITY VIOLATION: RenderLLMsTxtForKey leaked disallowed post type secret-internal:\n%s", keyLLMs)
	}
	if !strings.Contains(keyLLMs, "articles") {
		t.Fatalf("expected allowed post type articles in RenderLLMsTxtForKey:\n%s", keyLLMs)
	}

	// 4. NDJSON Export skips pending_upload media; NDJSON Import rejects malicious site/redirect/visibility and recomputes asset.URL.
	intent, err := eng.CreateUploadIntent(ctx, "default", actor, core.UploadIntentInput{
		Filename:    "abandoned.png",
		ContentType: "image/png",
		ByteSize:    128,
	})
	if err != nil {
		t.Fatalf("create pending intent: %v", err)
	}
	var exported bytes.Buffer
	if _, err := eng.ExportSiteNDJSON(ctx, "default", &exported); err != nil {
		t.Fatalf("export ndjson: %v", err)
	}
	if strings.Contains(exported.String(), intent.Asset.ID) {
		t.Fatal("expected ExportSiteNDJSON to exclude pending_upload media asset")
	}

	// Malicious import with CRLF in robots.txt disallowPaths and open redirect -> MUST fail validation!
	badSiteNDJSON := `{"type":"header","data":{"format":"overtcms-ndjson","formatVersion":1,"siteSlug":"default"}}` + "\n" +
		`{"type":"site","data":{"slug":"default","name":"Evil","visibility":{"seo":{"robots":{"disallowPaths":["/admin\r\nAllow: /"]}}}}}` + "\n"
	if _, err := eng.ImportSiteNDJSON(ctx, "default", strings.NewReader(badSiteNDJSON), false); err == nil {
		t.Fatal("expected ImportSiteNDJSON to reject CRLF in visibility robots disallowPaths")
	}
	badRedirectNDJSON := `{"type":"header","data":{"format":"overtcms-ndjson","formatVersion":1,"siteSlug":"default"}}` + "\n" +
		`{"type":"redirect","data":{"fromPath":"//evil.com/phish","toPath":"/home","statusCode":301}}` + "\n"
	if _, err := eng.ImportSiteNDJSON(ctx, "default", strings.NewReader(badRedirectNDJSON), false); err == nil {
		t.Fatal("expected ImportSiteNDJSON to reject protocol-relative redirect fromPath")
	}

	// Malicious imported media with javascript: URL -> recomputed to canonical /delivery/v1/media/{id} URL!
	defaultSite, err := eng.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get default site: %v", err)
	}
	malMediaNDJSON := `{"type":"header","data":{"format":"overtcms-ndjson","formatVersion":1,"siteSlug":"default"}}` + "\n" +
		`{"type":"media","data":{"id":"01900000-0000-7000-8000-000000000001","sha256":"deadbeef","kind":"image","mimeType":"image/png","extension":".png","filename":"x.png","byteSize":10,"storageKey":"` + defaultSite.ID + `/2026/11/x.png","url":"javascript:alert(1)","status":"ready"}}` + "\n"
	if _, err := eng.ImportSiteNDJSON(ctx, "default", strings.NewReader(malMediaNDJSON), false); err != nil {
		t.Fatalf("import valid media asset with tampered url failed: %v", err)
	}
	importedMedia, err := eng.GetMedia(ctx, "default", "01900000-0000-7000-8000-000000000001")
	if err != nil {
		t.Fatalf("get imported media: %v", err)
	}
	if strings.HasPrefix(strings.ToLower(importedMedia.URL), "javascript:") || !strings.Contains(importedMedia.URL, "/delivery/v1/media/") {
		t.Fatalf("SECURITY VIOLATION: imported media asset retained tampered URL %q", importedMedia.URL)
	}

	// 5. UpdateMediaMetadata narrow update MUST NOT overwrite status/sha256/url.
	newAlt := "Updated Alt"
	if _, err := eng.UpdateMediaMetadata(ctx, "default", actor, importedMedia.ID, core.UpdateMediaMetadataInput{
		DefaultAlt: &newAlt,
	}); err != nil {
		t.Fatalf("UpdateMediaMetadata: %v", err)
	}
	afterMeta, _ := eng.GetMedia(ctx, "default", importedMedia.ID)
	if afterMeta.DefaultAlt != "Updated Alt" || afterMeta.Status != domain.MediaStatusReady || afterMeta.SHA256 != "deadbeef" {
		t.Fatalf("unexpected media state after narrow metadata update: %+v", afterMeta)
	}

	// 6. Deterministic uploadSignKey across two engines sharing SecretKey + concurrent SQLite Migrate().
	tmpDir := t.TempDir()
	db2Path := filepath.Join(tmpDir, "concurrent-migrate.db")
	stA, err := sqlite.Open(ctx, db2Path)
	if err != nil {
		t.Fatalf("open stA: %v", err)
	}
	defer func() { _ = stA.Close() }()
	stB, err := sqlite.Open(ctx, db2Path)
	if err != nil {
		t.Fatalf("open stB: %v", err)
	}
	defer func() { _ = stB.Close() }()

	var migWG sync.WaitGroup
	migWG.Add(2)
	var migErrA, migErrB error
	go func() { defer migWG.Done(); migErrA = stA.Migrate(ctx) }()
	go func() { defer migWG.Done(); migErrB = stB.Migrate(ctx) }()
	migWG.Wait()
	if migErrA != nil || migErrB != nil {
		t.Fatalf("concurrent SQLite Migrate() failed: errA=%v errB=%v", migErrA, migErrB)
	}

	cfgShared := config.Default()
	cfgShared.DBDSN = db2Path
	cfgShared.MediaLocalDir = filepath.Join(tmpDir, "media")
	cfgShared.SecretKey = "0123456789abcdef0123456789abcdef"
	engA := core.NewEngine(stA, cfgShared, nil)
	engB := core.NewEngine(stB, cfgShared, nil)
	defer func() { _ = engA.Close(); _ = engB.Close() }()
	if _, _, err := engA.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap engA: %v", err)
	}
	// Intent signed by engA MUST verify on engB (multi-replica uploadSignKey parity)!
	pngBytes := makeSamplePNG(t, 8, 8)
	intentA, err := engA.CreateUploadIntent(ctx, "default", actor, core.UploadIntentInput{
		Filename:    "replica.png",
		ContentType: "image/png",
		ByteSize:    int64(len(pngBytes)),
	})
	if err != nil {
		t.Fatalf("create intent on engA: %v", err)
	}
	rawQ := strings.SplitN(intentA.Upload.URL, "?", 2)
	if len(rawQ) != 2 {
		t.Fatalf("expected signed query params in upload url %q", intentA.Upload.URL)
	}
	var tokenStr string
	for _, part := range strings.Split(rawQ[1], "&") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) == 2 && kv[0] == "token" {
			tokenStr = kv[1]
		}
	}
	if err := engB.UploadLocalIntentBytes(ctx, "default", intentA.Asset.ID, tokenStr, bytes.NewReader(pngBytes)); err != nil {
		t.Fatalf("expected engB sharing SecretKey to verify engA's upload token, got %v", err)
	}
	_ = sql.ErrNoRows
}
