package core_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"image"
	"image/color"
	"image/png"
	"math"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func makeTinyPNGBytes(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	for y := 0; y < 4; y++ {
		for x := 0; x < 4; x++ {
			img.Set(x, y, color.RGBA{R: 10, G: 20, B: 30, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

// TestBatchSQLiteDoesNotHoldWriteLockDuringEncodedBlockSideload verifies Finding #4:
// An HTML-entity-encoded &lt;img src="http://..."&gt; inside a <cms-block data-props>
// MUST exit the SQLite batch group transaction BEFORE performing HTTP I/O, so unrelated
// concurrent writes on the same SQLite store succeed without SQLITE_BUSY / lock contention.
func TestBatchSQLiteDoesNotHoldWriteLockDuringEncodedBlockSideload(t *testing.T) {
	eng, _ := newTestMediaEngine(t)
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "agent-batch", Name: "Batch Agent"}

	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:  "callout",
		Label: "Callout",
		Fields: []schema.FieldDefinition{
			{Key: "note", Label: "Note", Type: schema.FieldTypeRichHTML},
		},
	}); err != nil {
		t.Fatalf("CreateComponent: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{
				Key:   "body",
				Label: "Body",
				Type:  schema.FieldTypeRichHTML,
				Constraints: schema.FieldConstraints{
					AllowedComponents: []string{"callout"},
				},
			},
		},
	}); err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}

	pngBytes := makeTinyPNGBytes(t)
	var concurrentWriteErr atomic.Value
	var fetchCalls atomic.Int32

	imgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetchCalls.Add(1)
		// Perform a concurrent write to the SAME SQLite database while this sideload HTTP
		// request is in flight. If BatchEntries were still holding SQLite's write lock, this
		// would stall or fail with SQLITE_BUSY.
		writeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := eng.CreateEntry(writeCtx, "default", "articles", actor, core.CreateEntryInput{
			Status: domain.EntryStatusDraft,
			Slug:   "concurrent-during-sideload",
			Data:   map[string]any{"title": "Concurrent Write"},
		}); err != nil {
			concurrentWriteErr.Store(err)
		}
		w.Header().Set("Content-Type", "image/png")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(pngBytes)
	}))
	defer imgSrv.Close()

	fetcher := media.NewSafeFetcher()
	fetcher.AllowPrivateForTest = true
	eng.SetMediaFetcher(fetcher)

	// Encode <img ...> inside data-props so naive "<img" substring checks would miss it!
	propsJSON := fmt.Sprintf(`{"note":"<p><img src=\"%s/pic.png\" alt=\"pic\"/></p>"}`, imgSrv.URL)
	encodedProps := html.EscapeString(propsJSON)
	bodyHTML := fmt.Sprintf(`<p>Hello</p><cms-block type="callout" data-props="%s"></cms-block>`, encodedProps)

	res, err := eng.BatchEntries(ctx, "default", "articles", actor, core.BatchEntriesInput{
		Items: []core.BatchEntryItem{
			{Op: "create", Slug: "batch-item-0", Data: map[string]any{"title": "First", "body": "<p>Plain</p>"}},
			{Op: "create", Slug: "batch-item-1", Data: map[string]any{"title": "Second", "body": bodyHTML}},
			{Op: "create", Slug: "batch-item-2", Data: map[string]any{"title": "Third", "body": "<p>After</p>"}},
		},
	})
	if err != nil {
		t.Fatalf("BatchEntries: %v", err)
	}
	if len(res.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(res.Results))
	}
	for i, r := range res.Results {
		if r.Error != nil {
			t.Fatalf("batch item %d failed: %+v", i, r.Error)
		}
	}
	if fetchCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 sideload HTTP fetch, got %d", fetchCalls.Load())
	}
	if stored := concurrentWriteErr.Load(); stored != nil {
		t.Fatalf("concurrent SQLite write during batch sideload failed (write lock was held during HTTP I/O!): %v", stored)
	}
}

func TestCanonicalJSONEqualMatchesJSONMarshalEdgeCases(t *testing.T) {
	negZero := math.Copysign(0, -1)
	var nilMap map[string]any
	var nilSlice []any
	emptyMap := map[string]any{}
	emptySlice := []any{}

	pairs := [][2]any{
		{nil, nil},
		{nil, nilMap},
		{nilMap, nil},
		{nil, nilSlice},
		{nilMap, emptyMap},
		{nilSlice, emptySlice},
		{emptyMap, emptyMap},
		{emptySlice, emptySlice},
		{0.0, negZero},
		{negZero, negZero},
		{math.Inf(1), math.Inf(1)},
		{math.Inf(-1), math.Inf(-1)},
		{math.NaN(), math.NaN()},
		{map[string]any{"a": nilSlice}, map[string]any{"a": emptySlice}},
		{map[string]any{"a": nilSlice}, map[string]any{"a": nil}},
		{[]any{0.0}, []any{negZero}},
	}

	for i, p := range pairs {
		got := core.CanonicalJSONEqual(p[0], p[1])
		ab, errA := json.Marshal(p[0])
		bb, errB := json.Marshal(p[1])
		want := errA == nil && errB == nil && bytes.Equal(ab, bb)
		if got != want {
			t.Fatalf("case %d (%#v vs %#v): CanonicalJSONEqual=%v, json.Marshal parity=%v (errA=%v errB=%v ab=%q bb=%q)",
				i, p[0], p[1], got, want, errA, errB, string(ab), string(bb))
		}
	}
}
