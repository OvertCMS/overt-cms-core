package core_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

type blockingReader struct {
	started  chan struct{}
	release  chan struct{}
	payload  *strings.Reader
	signaled bool
}

func (b *blockingReader) Read(p []byte) (int, error) {
	if !b.signaled {
		b.signaled = true
		close(b.started)
		<-b.release
	}
	return b.payload.Read(p)
}

func TestRedirectPathRejectsBackslashAndControlChars(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	admin := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	badPaths := []string{
		`/\evil.com`,
		`//evil.com`,
		"/ok\r\n",
		"/ok\nSet-Cookie: a=1",
		"/ok\x00path",
		"/ok\x7fpath",
		"/sub\\evil",
		"https://evil.com/path",
	}

	for _, bad := range badPaths {
		if _, err := engine.CreateRedirect(ctx, "default", admin, core.UpsertRedirectInput{
			FromPath:   "/valid-from",
			ToPath:     bad,
			StatusCode: 301,
		}); err == nil {
			t.Fatalf("expected CreateRedirect to reject malicious toPath %q", bad)
		}
		if _, err := engine.CreateRedirect(ctx, "default", admin, core.UpsertRedirectInput{
			FromPath:   bad,
			ToPath:     "/valid-to",
			StatusCode: 301,
		}); err == nil {
			t.Fatalf("expected CreateRedirect to reject malicious fromPath %q", bad)
		}

		// Portable import must also reject malicious redirect paths in pre-flight.
		archive := mustNDJSONLine(t, "redirect", domain.Redirect{
			FromPath:   "/old",
			ToPath:     bad,
			StatusCode: 301,
		})
		if _, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(archive), true); err == nil {
			t.Fatalf("expected ImportSiteNDJSON to reject malicious redirect toPath %q", bad)
		}
	}

	// Clean relative path succeeds.
	red, err := engine.CreateRedirect(ctx, "default", admin, core.UpsertRedirectInput{
		FromPath:   "/old-page/",
		ToPath:     "/new-page?ref=1#top",
		StatusCode: 301,
	})
	if err != nil {
		t.Fatalf("expected valid redirect to succeed, got: %v", err)
	}
	if red.FromPath != "/old-page" || red.ToPath != "/new-page?ref=1#top" {
		t.Fatalf("unexpected normalized redirect: %+v", red)
	}
}

func TestPortableImportSafeguardsConcurrencyRecordCapAndIndexReconcile(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	admin := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	t.Run("concurrent import on same site returns 409 Conflict and releases lock cleanly", func(t *testing.T) {
		br := &blockingReader{
			started: make(chan struct{}),
			release: make(chan struct{}),
			payload: strings.NewReader(""),
		}
		firstDone := make(chan error, 1)
		go func() {
			_, err := engine.ImportSiteNDJSON(ctx, "default", br, true)
			firstDone <- err
		}()

		<-br.started

		// Second concurrent import on the same site MUST fail with 409 import_in_progress.
		_, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(""), true)
		var apiErr *domain.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "import_in_progress" {
			close(br.release)
			<-firstDone
			t.Fatalf("expected 409 import_in_progress for concurrent import, got: %v", err)
		}

		close(br.release)
		if err := <-firstDone; err != nil {
			t.Fatalf("first import failed: %v", err)
		}

		// After the first import finishes, the lock is deleted and subsequent imports succeed.
		if _, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(""), true); err != nil {
			t.Fatalf("subsequent import after lock release failed: %v", err)
		}
	})

	t.Run("rejects single NDJSON record exceeding 4 MiB", func(t *testing.T) {
		oversized := `{"type":"entry","data":{"pad":"` + strings.Repeat("x", (4<<20)+1024) + `"}}` + "\n"
		_, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(oversized), true)
		var apiErr *domain.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest || apiErr.Code != "import_line_too_long" {
			t.Fatalf("expected 400 import_line_too_long for >4 MiB record, got: %v", err)
		}
	})

	t.Run("updating existing post type via import reconciles entry indexes", func(t *testing.T) {
		pt, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
			Slug:         "gadgets",
			SingularName: "Gadget",
			PluralName:   "Gadgets",
			Fields: []schema.FieldDefinition{
				{Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true},
				{Key: "brand", Label: "Brand", Type: schema.FieldTypeString, Filterable: false},
			},
		})
		if err != nil {
			t.Fatalf("create gadgets post type: %v", err)
		}

		if _, err := engine.CreateEntry(ctx, "default", "gadgets", admin, core.CreateEntryInput{
			Status: domain.EntryStatusPublished,
			Slug:   "phone-x",
			Data:   map[string]any{"name": "Phone X", "brand": "acme"},
		}); err != nil {
			t.Fatalf("create gadget entry: %v", err)
		}

		// Import updated post_type marking brand as filterable:true WITHOUT re-importing the entry.
		updatedPT := *pt
		updatedPT.Fields = []schema.FieldDefinition{
			{Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true},
			{Key: "brand", Label: "Brand", Type: schema.FieldTypeString, Filterable: true},
		}
		archive := mustNDJSONLine(t, "post_type", updatedPT)
		if _, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(archive), false); err != nil {
			t.Fatalf("import updated post_type failed: %v", err)
		}

		// Existing entry MUST immediately be queryable via the newly filterable field index!
		listRes, err := engine.ListEntries(ctx, "default", "gadgets", core.ListEntriesInput{
			Filters: map[string]map[string]string{"brand": {"eq": "acme"}},
		})
		if err != nil {
			t.Fatalf("list gadgets filtered by brand: %v", err)
		}
		if len(listRes.Entries) != 1 || listRes.Entries[0].Slug != "phone-x" {
			t.Fatalf("expected reconciled index to return phone-x, got %+v", listRes.Entries)
		}
	})
}

func TestReferenceCycleDepthLimitReturnsExplicitError(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	admin := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	// Seed a 257-node acyclic chain in a single atomic import: cat_0 <- cat_1 <- ... <- cat_256.
	var archive strings.Builder
	var prevID string
	for i := 0; i < 257; i++ {
		id := domain.NewID()
		data := map[string]any{
			"name": fmt.Sprintf("Cat %d", i),
			"slug": fmt.Sprintf("cat-%d", i),
		}
		if prevID != "" {
			data["parent"] = prevID
		}
		archive.WriteString(mustNDJSONLine(t, "entry", domain.Entry{
			ID:           id,
			PostTypeSlug: "category",
			Status:       domain.EntryStatusDraft,
			Slug:         fmt.Sprintf("cat-%d", i),
			DraftData:    data,
		}))
		prevID = id
	}
	if _, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(archive.String()), false); err != nil {
		t.Fatalf("seed 257-node category chain: %v", err)
	}

	// 1.  anti-griefing: an unrelated node with 0 incoming edges adding a reference into
	// a 257-node forward chain MUST succeed because bidirectional BFS proves acyclicity in O(1).
	extra, err := engine.CreateEntry(ctx, "default", "category", admin, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"name": "Cat Extra", "slug": "cat-extra"},
	})
	if err != nil {
		t.Fatalf("create cat-extra: %v", err)
	}
	if _, err := engine.UpdateEntry(ctx, "default", "category", extra.Entry.ID, admin, core.UpdateEntryInput{
		ExpectedVersion: extra.Entry.Version,
		Data:            map[string]any{"parent": prevID},
	}); err != nil {
		t.Fatalf("expected 0-incoming-edge node referencing 257-node chain to succeed, got: %v", err)
	}

	// 2.  anti-griefing: a popular hub with 260 incoming references adding an outgoing
	// reference to a leaf (0 outgoing refs) MUST succeed because each direction has an
	// independent 256-node budget.
	hub, err := engine.CreateEntry(ctx, "default", "category", admin, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"name": "Popular Hub", "slug": "popular-hub"},
	})
	if err != nil {
		t.Fatalf("create popular hub: %v", err)
	}
	leaf, err := engine.CreateEntry(ctx, "default", "category", admin, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"name": "Target Leaf", "slug": "target-leaf"},
	})
	if err != nil {
		t.Fatalf("create target leaf: %v", err)
	}
	var fanInArchive strings.Builder
	var lastFanInID string
	for i := 0; i < 260; i++ {
		id := domain.NewID()
		lastFanInID = id
		fanInArchive.WriteString(mustNDJSONLine(t, "entry", domain.Entry{
			ID:           id,
			PostTypeSlug: "category",
			Status:       domain.EntryStatusDraft,
			Slug:         fmt.Sprintf("fanin-%d", i),
			DraftData: map[string]any{
				"name":   fmt.Sprintf("FanIn %d", i),
				"slug":   fmt.Sprintf("fanin-%d", i),
				"parent": hub.Entry.ID,
			},
		}))
	}
	if _, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(fanInArchive.String()), false); err != nil {
		t.Fatalf("seed 260 fan-in entries: %v", err)
	}
	if _, err := engine.UpdateEntry(ctx, "default", "category", hub.Entry.ID, admin, core.UpdateEntryInput{
		ExpectedVersion: hub.Entry.Version,
		Data:            map[string]any{"parent": leaf.Entry.ID},
	}); err != nil {
		t.Fatalf("hub with 260 incoming refs should be able to reference a leaf, got: %v", err)
	}
	// Even though reverse BFS exhausts on the 260 incoming refs, a genuine cycle from the hub
	// back to one of its incoming referrers MUST still be rejected with reference_cycle_detected.
	hubCur, err := engine.GetEntry(ctx, "default", "category", hub.Entry.ID, "")
	if err != nil {
		t.Fatalf("reload hub: %v", err)
	}
	_, err = engine.UpdateEntry(ctx, "default", "category", hubCur.ID, admin, core.UpdateEntryInput{
		ExpectedVersion: hubCur.Version,
		Data:            map[string]any{"parent": lastFanInID},
	})
	var cycErr *domain.APIError
	if !errors.As(err, &cycErr) || cycErr.Code != "reference_cycle_detected" {
		t.Fatalf("expected reference_cycle_detected when hub links back to an incoming referrer, got: %v", err)
	}

	// 3. Fail-closed depth cap: when BOTH the incoming chain into source (260 nodes) AND the
	// outgoing chain from target (257 nodes) exceed the per-direction 256-node budget,
	// UpdateEntry MUST fail explicitly with reference_cycle_depth_exceeded.
	var inArchive strings.Builder
	var inPrevID string
	var inTailID string
	for i := 0; i < 260; i++ {
		id := domain.NewID()
		data := map[string]any{
			"name": fmt.Sprintf("InCat %d", i),
			"slug": fmt.Sprintf("incat-%d", i),
		}
		if inPrevID != "" {
			data["parent"] = inPrevID
		} else {
			inTailID = id
		}
		inArchive.WriteString(mustNDJSONLine(t, "entry", domain.Entry{
			ID:           id,
			PostTypeSlug: "category",
			Status:       domain.EntryStatusDraft,
			Slug:         fmt.Sprintf("incat-%d", i),
			DraftData:    data,
		}))
		inPrevID = id
	}
	if _, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(inArchive.String()), false); err != nil {
		t.Fatalf("seed 260-node incoming category chain: %v", err)
	}
	inTail, err := engine.GetEntry(ctx, "default", "category", inTailID, "")
	if err != nil {
		t.Fatalf("load incoming chain tail: %v", err)
	}
	_, err = engine.UpdateEntry(ctx, "default", "category", inTail.ID, admin, core.UpdateEntryInput{
		ExpectedVersion: inTail.Version,
		Data:            map[string]any{"parent": prevID},
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "reference_cycle_depth_exceeded" {
		t.Fatalf("expected reference_cycle_depth_exceeded when both directions exceed 256 nodes, got: %v", err)
	}
}

func TestCreateComponentEnforcesMaxComponentsPerSite(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)

	existing, err := engine.ListComponents(ctx, "default")
	if err != nil {
		t.Fatalf("list components: %v", err)
	}
	// Seed up to MaxComponentsPerSite-1 in one atomic import, then verify CreateComponent
	// allows the MaxComponentsPerSite-th component and rejects the (MaxComponentsPerSite+1)-th.
	toSeed := schema.MaxComponentsPerSite - len(existing) - 1
	var archive strings.Builder
	for i := 0; i < toSeed; i++ {
		archive.WriteString(mustNDJSONLine(t, "component", schema.Component{
			Slug:   fmt.Sprintf("cap_comp_%03d", i),
			Label:  fmt.Sprintf("Cap Comp %d", i),
			Fields: []schema.FieldDefinition{{Key: "v", Label: "V", Type: schema.FieldTypeString}},
		}))
	}
	if _, err := engine.ImportSiteNDJSON(ctx, "default", strings.NewReader(archive.String()), false); err != nil {
		t.Fatalf("seed %d components: %v", toSeed, err)
	}

	if _, err := engine.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:   "cap_comp_last_allowed",
		Label:  "Last Allowed",
		Fields: []schema.FieldDefinition{{Key: "v", Label: "V", Type: schema.FieldTypeString}},
	}); err != nil {
		t.Fatalf("expected %dth component to succeed, got: %v", schema.MaxComponentsPerSite, err)
	}

	_, err = engine.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:   "cap_comp_overflow",
		Label:  "Overflow",
		Fields: []schema.FieldDefinition{{Key: "v", Label: "V", Type: schema.FieldTypeString}},
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 validation error when exceeding MaxComponentsPerSite, got: %v", err)
	}
	found := false
	for _, iss := range apiErr.Issues {
		if iss.Code == "max_components_exceeded" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected max_components_exceeded issue, got %+v", apiErr.Issues)
	}
}

var _ io.Reader = (*blockingReader)(nil)
