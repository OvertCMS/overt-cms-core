package sqlite_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestSQLiteMediaStoreParityAndAtomicTransitions(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	org := &domain.Organization{
		ID: domain.NewID(), Slug: "m-org", Name: "Media Org",
		MFAPolicy: domain.MFAPolicyOptional, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.Organizations().Create(ctx, org); err != nil {
		t.Fatal(err)
	}
	site := &domain.Site{
		ID: domain.NewID(), OrganizationID: org.ID, Slug: "m-site", Name: "Media Site",
		Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
		SchemaVersion: 1, SchemaFingerprint: "sha256:m", CreatedAt: now, UpdatedAt: now,
	}
	if err := st.Sites().Create(ctx, site); err != nil {
		t.Fatal(err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	// 1. GetByIDs deduplicates IDs across 500-ID chunks (matching PostgreSQL ANY($2)).
	a1 := &domain.MediaAsset{
		ID: domain.NewID(), SiteID: site.ID, SHA256: "hash-a1",
		Kind: domain.MediaKindImage, MIMEType: "image/png", Extension: ".png", Filename: "CAFÉ-1.png",
		ByteSize: 100, StorageKey: site.ID + "/a1.png", URL: "/delivery/v1/media/a1",
		Status: domain.MediaStatusReady, DefaultAlt: "Initial Alt",
		CreatedBy: actor, CreatedAt: now.Add(123 * time.Nanosecond), UpdatedAt: now,
	}
	if err := st.Media().Create(ctx, a1); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, 520)
	ids = append(ids, a1.ID)
	for i := 0; i < 510; i++ {
		ids = append(ids, fmt.Sprintf("missing-%d", i))
	}
	ids = append(ids, a1.ID) // duplicate in second 500-ID chunk
	gotBatch, err := st.Media().GetByIDs(ctx, site.ID, ids)
	if err != nil {
		t.Fatalf("GetByIDs: %v", err)
	}
	if len(gotBatch) != 1 || gotBatch[0].ID != a1.ID {
		t.Fatalf("expected exactly 1 deduplicated asset across chunks, got %d", len(gotBatch))
	}

	// 2. Microsecond truncation parity on CreatedAt.
	if gotBatch[0].CreatedAt.Nanosecond()%1000 != 0 {
		t.Fatalf("expected microsecond-truncated CreatedAt for Postgres parity, got %v", gotBatch[0].CreatedAt)
	}

	// 3. Non-ASCII case-insensitive search parity ("café" matches "CAFÉ-1.png").
	listed, err := st.Media().List(ctx, store.MediaListQuery{SiteID: site.ID, Query: "café", Limit: 10})
	if err != nil || len(listed.Assets) != 1 || listed.Assets[0].ID != a1.ID {
		t.Fatalf("expected non-ASCII case-insensitive match, got %+v err=%v", listed, err)
	}

	// 4. DeleteAtomicReturningKeys error precedence: missing ID -> ErrNotFound.
	if _, err := st.Media().DeleteAtomicReturningKeys(ctx, site.ID, "nonexistent", nil, true); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing asset, got %v", err)
	}

	// 5. ClaimProcessing -> PromoteToReady preserves editorial metadata and clears quarantine_key.
	pending := &domain.MediaAsset{
		ID: domain.NewID(), SiteID: site.ID, Kind: domain.MediaKindImage, MIMEType: "image/png",
		Extension: ".png", Filename: "stage.png", ByteSize: 200,
		StorageKey: "_staging/" + site.ID + "/p1/n1.png",
		Status:     domain.MediaStatusPendingUpload, DefaultAlt: "Preserved Alt",
		CreatedBy: actor, CreatedAt: now.Add(time.Second), UpdatedAt: now.Add(time.Second),
	}
	if err := st.Media().Create(ctx, pending); err != nil {
		t.Fatal(err)
	}
	ok, err := st.Media().MarkUploadedIfPending(ctx, site.ID, pending.ID, now.Add(2*time.Second))
	if err != nil || !ok {
		t.Fatalf("MarkUploadedIfPending failed: ok=%v err=%v", ok, err)
	}
	qKey := "quarantine/" + site.ID + "/q1"
	claimed, err := st.Media().ClaimProcessing(ctx, site.ID, pending.ID, qKey, now.Add(3*time.Second))
	if err != nil || claimed.Status != domain.MediaStatusProcessing || claimed.QuarantineKey != qKey || claimed.ProcessingStartedAt == nil {
		t.Fatalf("ClaimProcessing unexpected: %+v err=%v", claimed, err)
	}
	// Delete while processing MUST return ErrMediaProcessing.
	if _, err := st.Media().DeleteAtomicReturningKeys(ctx, site.ID, pending.ID, nil, false); !errors.Is(err, store.ErrMediaProcessing) {
		t.Fatalf("expected ErrMediaProcessing deleting processing asset, got %v", err)
	}
	promoted, err := st.Media().PromoteToReady(ctx, site.ID, pending.ID, store.MediaPromoteParams{
		SHA256:     "hash-p1",
		Kind:       domain.MediaKindImage,
		MIMEType:   "image/png",
		Extension:  ".png",
		ByteSize:   180,
		Width:      100,
		Height:     50,
		StorageKey: site.ID + "/" + pending.ID + ".png",
		URL:        "/delivery/v1/media/" + pending.ID,
		UpdatedAt:  now.Add(4 * time.Second),
	})
	if err != nil {
		t.Fatalf("PromoteToReady: %v", err)
	}
	if promoted.Status != domain.MediaStatusReady || promoted.DefaultAlt != "Preserved Alt" || promoted.QuarantineKey != "" || promoted.ProcessingStartedAt != nil {
		t.Fatalf("unexpected promoted asset: %+v", promoted)
	}
}
