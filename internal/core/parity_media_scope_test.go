package core_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
)

func TestPortableImportStorageKeySiteScoping(t *testing.T) {
	ctx := context.Background()
	eng, _ := newSecurityTestEngine(t)
	site, err := eng.GetDefaultSite(ctx)
	if err != nil {
		t.Fatalf("get default site: %v", err)
	}
	owner := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	// Seed a foreign tenant/site object in the shared storage backend to prove isolation.
	foreignSiteID := "victim-site-id"
	foreignKey := foreignSiteID + "/secret.png"
	pngBytes := makeSamplePNG(t, 8, 8)
	if err := eng.MediaStorage().Put(ctx, foreignKey, pngBytes, "image/png"); err != nil {
		t.Fatalf("seed foreign storage object: %v", err)
	}

	// 1. ValidateSiteStorageKey unit checks.
	if err := media.ValidateSiteStorageKey(site.ID, site.ID+"/asset.png", false); err != nil {
		t.Fatalf("expected valid site storage key, got %v", err)
	}
	if err := media.ValidateSiteStorageKey(site.ID, "_staging/"+site.ID+"/a/n.png", false); err == nil {
		t.Fatal("expected staging key rejected when allowStaging=false")
	}
	if err := media.ValidateSiteStorageKey(site.ID, "_staging/"+site.ID+"/a/n.png", true); err != nil {
		t.Fatalf("expected staging key allowed when allowStaging=true, got %v", err)
	}
	if err := media.ValidateSiteStorageKey(site.ID, foreignKey, true); err == nil {
		t.Fatal("expected foreign site storage key rejected")
	}

	// 2. Import rejecting unscoped / foreign storageKey without matching source siteId.
	unscopedArchive := fmt.Sprintf(`{"type":"media","data":{"id":"m-foreign","storageKey":%q,"mimeType":"image/png","kind":"image","status":"ready"}}`+"\n", foreignKey)
	if _, err := eng.ImportSiteNDJSON(ctx, "default", strings.NewReader(unscopedArchive), true); err == nil {
		t.Fatal("expected dry-run rejection for foreign storageKey without matching source siteId")
	}
	if _, err := eng.ImportSiteNDJSON(ctx, "default", strings.NewReader(unscopedArchive), false); err == nil {
		t.Fatal("expected import rejection for foreign storageKey without matching source siteId")
	}

	// 3. Import rejecting _staging/ storageKey outright.
	stagingArchive := fmt.Sprintf(`{"type":"media","data":{"id":"m-stage","siteId":%q,"storageKey":%q,"mimeType":"image/png","kind":"image","status":"ready"}}`+"\n", site.ID, "_staging/"+site.ID+"/x/y.png")
	if _, err := eng.ImportSiteNDJSON(ctx, "default", strings.NewReader(stagingArchive), true); err == nil {
		t.Fatal("expected rejection for _staging/ storageKey on import")
	}

	// 4. Even if an archive carries source siteId matching the foreign prefix (cross-site migration),
	// ImportSiteNDJSON MUST re-scope StorageKey under target site.ID and NEVER reference foreignKey!
	crossSiteArchive := fmt.Sprintf(`{"type":"media","data":{"id":"m-cross","siteId":%q,"storageKey":%q,"mimeType":"image/png","kind":"image","filename":"secret.png","status":"ready"}}`+"\n", foreignSiteID, foreignKey)
	if _, err := eng.ImportSiteNDJSON(ctx, "default", strings.NewReader(crossSiteArchive), false); err != nil {
		t.Fatalf("expected cross-site export archive to import with re-scoped key, got %v", err)
	}
	imported, err := eng.GetMedia(ctx, "default", "m-cross")
	if err != nil {
		t.Fatalf("get imported media: %v", err)
	}
	wantKey := site.ID + "/secret.png"
	if imported.StorageKey != wantKey {
		t.Fatalf("expected re-scoped storageKey %q, got %q", wantKey, imported.StorageKey)
	}
	// Attempting to stream or delete m-cross MUST NOT read or delete victim-site-id/secret.png.
	if _, _, err := eng.OpenMediaStream(ctx, "default", "m-cross"); err == nil {
		t.Fatal("expected 404 streaming m-cross (must not read victim-site-id/secret.png)")
	}
	if err := eng.DeleteMedia(ctx, "default", owner, "m-cross", true); err != nil {
		t.Fatalf("delete m-cross: %v", err)
	}
	if _, statErr := eng.MediaStorage().Stat(ctx, foreignKey); statErr != nil {
		t.Fatalf("victim object %q must still exist after deleting re-scoped asset, got %v", foreignKey, statErr)
	}

	// 5. Defense-in-depth: even if a DB row directly holds a foreign StorageKey,
	// OpenMediaStream returns 404 and DeleteMedia refuses to delete the foreign object.
	tampered := &domain.MediaAsset{
		ID:         "m-tampered",
		SiteID:     site.ID,
		Kind:       domain.MediaKindImage,
		MIMEType:   "image/png",
		Extension:  ".png",
		Filename:   "tampered.png",
		ByteSize:   int64(len(pngBytes)),
		StorageKey: foreignKey,
		URL:        "/delivery/v1/media/m-tampered",
		Status:     domain.MediaStatusReady,
		CreatedBy:  owner,
	}
	if err := eng.Store().Media().Create(ctx, tampered); err != nil {
		t.Fatalf("seed tampered media row: %v", err)
	}
	if _, _, err := eng.OpenMediaStream(ctx, "default", "m-tampered"); err == nil {
		t.Fatal("expected OpenMediaStream to refuse reading foreign StorageKey")
	}
	if err := eng.DeleteMedia(ctx, "default", owner, "m-tampered", true); err != nil {
		t.Fatalf("delete tampered media row: %v", err)
	}
	if _, statErr := eng.MediaStorage().Stat(ctx, foreignKey); statErr != nil {
		t.Fatalf("victim object %q must NOT be deleted by tampered DB row, got %v", foreignKey, statErr)
	}
}
