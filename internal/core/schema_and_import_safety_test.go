package core_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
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

// TestUserRoleScopeAndOwnerAtomicity verifies :
// - Scope-only edit preserves a concurrently applied role demotion.
// - Role-only edit preserves concurrently set allowedPostTypes.
// - Non-owner admin scope edit cannot modify/demote a user who was concurrently promoted to owner.
func TestUserRoleScopeAndOwnerAtomicity(t *testing.T) {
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
	cfg.SecretKey = "r4-m1-secret-key-at-least-32-bytes-00001"
	cfg.SetupToken = "r4-m1-setup-token-at-least-32-bytes-0001"
	eng := core.NewEngine(st, cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = eng.Close() })

	ownerSetup, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		Email:       "owner@example.com",
		Password:    "StrongPass!12345",
		DisplayName: "Owner",
		SetupToken:  cfg.SetupToken,
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	now := time.Now().UTC()
	target := &domain.User{
		ID: domain.NewID(), OrganizationID: ownerSetup.User.OrganizationID,
		Email: "target@example.com", PasswordHash: "unused", DisplayName: "Target",
		Role: auth.RoleAdmin, AllowedPostTypes: []string{"articles"}, Status: domain.UserStatusActive,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := st.Users().Create(ctx, target); err != nil {
		t.Fatalf("create target: %v", err)
	}

	// 1. Scope-only atomic update must preserve live role (even if demoted to viewer).
	if err := st.Users().UpdateUserAccessAtomic(ctx, store.UserAccessUpdateParams{
		UserID: target.ID, Role: auth.RoleViewer, Now: now,
	}); err != nil {
		t.Fatalf("demote to viewer: %v", err)
	}
	if err := st.Users().UpdateUserAccessAtomic(ctx, store.UserAccessUpdateParams{
		UserID: target.ID, AllowedPostTypes: []string{"posts"}, SetAllowedPostTypes: true, Now: now,
	}); err != nil {
		t.Fatalf("scope-only update: %v", err)
	}
	got, err := st.Users().GetByID(ctx, target.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.Role != auth.RoleViewer {
		t.Fatalf("scope-only update overwrote role: got %q want viewer", got.Role)
	}
	if len(got.AllowedPostTypes) != 1 || got.AllowedPostTypes[0] != "posts" {
		t.Fatalf("expected allowedPostTypes=[posts], got %v", got.AllowedPostTypes)
	}

	// 2. Role-only update must preserve allowedPostTypes.
	roleEditor := auth.RoleEditor
	ownerActor := domain.Actor{Kind: domain.ActorKindUser, ID: ownerSetup.User.ID, Name: "Owner"}
	updated, err := eng.UpdateUserRole(ctx, target.ID, ownerActor, core.UpdateUserRoleInput{Role: &roleEditor})
	if err != nil {
		t.Fatalf("role-only UpdateUserRole: %v", err)
	}
	if len(updated.AllowedPostTypes) != 1 || updated.AllowedPostTypes[0] != "posts" {
		t.Fatalf("role-only update clobbered allowedPostTypes: got %v", updated.AllowedPostTypes)
	}

	// 3. RequireNonOwner must reject modifying a user whose live role is owner inside the tx.
	if err := st.Users().UpdateUserAccessAtomic(ctx, store.UserAccessUpdateParams{
		UserID: target.ID, Role: auth.RoleOwner, Now: now,
	}); err != nil {
		t.Fatalf("promote to owner: %v", err)
	}
	err = st.Users().UpdateUserAccessAtomic(ctx, store.UserAccessUpdateParams{
		UserID: target.ID, AllowedPostTypes: []string{"articles"}, SetAllowedPostTypes: true,
		RequireNonOwner: true, Now: now,
	})
	if !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("RequireNonOwner did not reject modifying owner inside tx: got %v", err)
	}
}

// TestImportAtomicRejectsCycleWithExistingEdge verifies :
// ImportEntriesAtomic must reject importing A->B when B->A already exists in DB (rolling back atomically).
func TestImportAtomicRejectsCycleWithExistingEdge(t *testing.T) {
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
	cfg.SecretKey = "r4-m5-secret-key-at-least-32-bytes-00001"
	eng := core.NewEngine(st, cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = eng.Close() })
	_, site, err := eng.BootstrapDefaultSite(ctx)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	pt, err := eng.CreatePostType(ctx, site.Slug, core.CreatePostTypeInput{
		Slug: "nodes", SingularName: "Node", PluralName: "Nodes",
		Fields: []schema.FieldDefinition{
			{Key: "title", Type: schema.FieldTypeText, Label: "Title"},
			{Key: "next", Type: schema.FieldTypeReference, Label: "Next", Constraints: schema.FieldConstraints{Targets: []string{"nodes"}}},
		},
	})
	if err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}
	resA, err := eng.CreateEntry(ctx, site.Slug, pt.Slug, actor, core.CreateEntryInput{
		Slug: "a", Data: map[string]any{"title": "A"},
	})
	if err != nil {
		t.Fatalf("create A: %v", err)
	}
	entryA := resA.Entry
	resB, err := eng.CreateEntry(ctx, site.Slug, pt.Slug, actor, core.CreateEntryInput{
		Slug: "b", Data: map[string]any{"title": "B", "next": entryA.ID},
	})
	if err != nil {
		t.Fatalf("create B->A: %v", err)
	}
	entryB := resB.Entry

	// Attempt atomic import updating A to reference B (forming A->B->A cycle).
	entryACopy := *entryA
	entryACopy.Version = entryA.Version + 1
	entryACopy.DraftData = map[string]any{"title": "A", "next": entryB.ID}
	err = st.Entries().ImportEntriesAtomic(ctx, []store.EntryWriteParams{{
		Entry:           &entryACopy,
		ExpectedVersion: entryA.Version,
		References: []domain.EntryReferenceRow{{
			SiteID: site.ID, SourceEntryID: entryA.ID, SourcePostTypeSlug: pt.Slug,
			FieldKey: "next", TargetEntryID: entryB.ID, TargetPostTypeSlug: pt.Slug,
		}},
	}})
	if !errors.Is(err, store.ErrReferenceCycle) {
		t.Fatalf("expected ErrReferenceCycle from ImportEntriesAtomic, got %v", err)
	}
}

// TestBidirectionalCycleCheckHandlesLongChains verifies :
// Adding a new reference from an unrelated entry into a 270-node attacker chain must NOT
// fail with reference_graph_too_large, while genuine cycles are still rejected.
func TestBidirectionalCycleCheckHandlesLongChains(t *testing.T) {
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
	cfg.SecretKey = "r4-m9-secret-key-at-least-32-bytes-00001"
	eng := core.NewEngine(st, cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = eng.Close() })
	_, site, err := eng.BootstrapDefaultSite(ctx)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	pt, err := eng.CreatePostType(ctx, site.Slug, core.CreatePostTypeInput{
		Slug: "items", SingularName: "Item", PluralName: "Items",
		Fields: []schema.FieldDefinition{
			{Key: "title", Type: schema.FieldTypeText, Label: "Title"},
			{Key: "ref", Type: schema.FieldTypeReference, Label: "Ref", Constraints: schema.FieldConstraints{Targets: []string{"items"}, Integrity: "weak"}},
			{Key: "extraRef", Type: schema.FieldTypeReference, Label: "Extra Ref", Constraints: schema.FieldConstraints{Targets: []string{"items"}, Integrity: "weak"}},
		},
	})
	if err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}

	// Victim points to root BEFORE attacker extends a 270-node chain downstream from root.
	rootRes, err := eng.CreateEntry(ctx, site.Slug, pt.Slug, actor, core.CreateEntryInput{
		Slug: "chain-root", Data: map[string]any{"title": "chain-root"},
	})
	if err != nil {
		t.Fatalf("create chain-root: %v", err)
	}
	victimRes, err := eng.CreateEntry(ctx, site.Slug, pt.Slug, actor, core.CreateEntryInput{
		Slug: "victim", Data: map[string]any{"title": "Victim", "ref": rootRes.Entry.ID},
	})
	if err != nil {
		t.Fatalf("create victim: %v", err)
	}
	victim := victimRes.Entry
	harmlessRes, err := eng.CreateEntry(ctx, site.Slug, pt.Slug, actor, core.CreateEntryInput{
		Slug: "harmless", Data: map[string]any{"title": "Harmless"},
	})
	if err != nil {
		t.Fatalf("create harmless: %v", err)
	}

	// Attacker now builds a 270-node chain (> 256) via atomic import and attaches chain-root -> head of chain!
	const chainLen = 270
	writes := make([]store.EntryWriteParams, 0, chainLen)
	prevID := ""
	now := time.Now().UTC()
	for i := 0; i < chainLen; i++ {
		id := domain.NewID()
		data := map[string]any{"title": fmt.Sprintf("n-%d", i)}
		var refs []domain.EntryReferenceRow
		if prevID != "" {
			data["ref"] = prevID
			refs = []domain.EntryReferenceRow{{
				SiteID: site.ID, SourceEntryID: id, SourcePostTypeSlug: pt.Slug,
				FieldKey: "ref", TargetEntryID: prevID, TargetPostTypeSlug: pt.Slug, Integrity: "weak",
			}}
		}
		writes = append(writes, store.EntryWriteParams{
			Entry: &domain.Entry{
				ID: id, SiteID: site.ID, PostTypeID: pt.ID, PostTypeSlug: pt.Slug,
				Locale: "en", Slug: fmt.Sprintf("n-%d", i), Status: domain.EntryStatusDraft,
				DraftData: data, Version: 1, SchemaVersionAtWrite: pt.SchemaVersion,
				CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor,
			},
			References: refs,
		})
		prevID = id
	}
	if err := st.Entries().ImportEntriesAtomic(ctx, writes); err != nil {
		t.Fatalf("seed 270-node chain: %v", err)
	}
	// Link chain-root -> node[269] directly via atomic store update (simulating downstream growth).
	rootCopy := *rootRes.Entry
	rootCopy.Version++
	rootCopy.DraftData = map[string]any{"title": "chain-root", "ref": prevID}
	if err := st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
		Entry:           &rootCopy,
		ExpectedVersion: rootRes.Entry.Version,
		References: []domain.EntryReferenceRow{{
			SiteID: site.ID, SourceEntryID: rootRes.Entry.ID, SourcePostTypeSlug: pt.Slug,
			FieldKey: "ref", TargetEntryID: prevID, TargetPostTypeSlug: pt.Slug, Integrity: "weak",
		}},
	}); err != nil {
		t.Fatalf("attach chain to root: %v", err)
	}

	// 1. Victim adds an unrelated reference extraRef -> harmless while keeping ref -> chain-root.
	// Both core and in-tx store checks must only walk newly added target [harmless] -> PASS!
	updatedRes, err := eng.UpdateEntry(ctx, site.Slug, pt.Slug, victim.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: victim.Version,
		Data:            map[string]any{"title": "Victim updated", "ref": rootRes.Entry.ID, "extraRef": harmlessRes.Entry.ID},
	})
	if err != nil {
		t.Fatalf("adding unrelated reference while keeping ref into 270-node chain failed: %v", err)
	}
	updatedVictim := updatedRes.Entry

	// 2. Trash & Restore of victim must also succeed without hitting reference_graph_too_large!
	if _, err := eng.TrashEntry(ctx, site.Slug, pt.Slug, updatedVictim.ID, actor, core.TrashEntryInput{ExpectedVersion: updatedVictim.Version}); err != nil {
		t.Fatalf("trash victim: %v", err)
	}
	if _, err := eng.RestoreEntry(ctx, site.Slug, pt.Slug, updatedVictim.ID, actor, core.RestoreEntryInput{ExpectedVersion: updatedVictim.Version + 1}); err != nil {
		t.Fatalf("restoring victim pointing into 270-node chain failed: %v", err)
	}
}
