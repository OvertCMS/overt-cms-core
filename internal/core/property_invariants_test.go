package core_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

// TestPropertyEntryLifecycleAndImportInvariants drives the real SQLite-backed
// Engine through randomized sequences of lifecycle transitions, scheduler ticks,
// atomic multi-entry slug swaps, and conflicting imports, asserting every
// EntryLifecycle.tla safety invariant after every single step.
func TestPropertyEntryLifecycleAndImportInvariants(t *testing.T) {
	ctx := context.Background()
	eng := setupEntryTestEngine(t)

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	eng.SetClock(func() time.Time { return now })

	_, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "prop-item",
		SingularName: "Prop Item",
		PluralName:   "Prop Items",
		URLTemplate:  "/items/{slug}",
		DisplayField: "title",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "code", Label: "Code", Type: schema.FieldTypeString, Required: true, Unique: true},
		},
	})
	if err != nil {
		t.Fatalf("create prop-item post type: %v", err)
	}

	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	slugPool := []string{"alpha", "beta", "gamma", "delta"}
	rng := rand.New(rand.NewSource(20261201))

	type tracked struct {
		id      string
		version int
	}
	known := make(map[string]*tracked)

	assertAllInvariants := func(step int, op string) {
		t.Helper()
		listRes, err := eng.ListEntries(ctx, "default", "prop-item", core.ListEntriesInput{
			IncludeTrashed: true,
			Limit:          100,
		})
		if err != nil {
			t.Fatalf("step %d (%s): ListEntries: %v", step, op, err)
		}
		delivRes, err := eng.ListDeliveryEntries(ctx, "default", "prop-item", core.DeliveryListInput{
			Limit: 100,
		})
		if err != nil {
			t.Fatalf("step %d (%s): ListDeliveryEntries: %v", step, op, err)
		}
		deliveredIDs := make(map[string]bool, len(delivRes.Response.Items))
		for _, de := range delivRes.Response.Items {
			deliveredIDs[de.ID] = true
		}

		activeSlugs := make(map[string]string)
		activeCodes := make(map[string]string)
		for i := range listRes.Entries {
			e := &listRes.Entries[i]
			// 1. State-timestamp-snapshot invariant (EntryLifecycle.StateFieldInvariants)
			if invErr := domain.ValidateEntryStateInvariants(e); invErr != nil {
				t.Fatalf("step %d (%s): entry %s (%s) violated state invariants: %v", step, op, e.ID, e.Status, invErr)
			}
			// 2. Monotonic version invariant
			if tr, ok := known[e.ID]; ok {
				if e.Version < tr.version {
					t.Fatalf("step %d (%s): entry %s version regressed %d -> %d", step, op, e.ID, tr.version, e.Version)
				}
				tr.version = e.Version
			} else {
				known[e.ID] = &tracked{id: e.ID, version: e.Version}
			}
			// 3. Delivery visibility matches published status exactly
			if e.Status == domain.EntryStatusPublished {
				if e.PublishedData == nil {
					t.Fatalf("step %d (%s): published entry %s has nil PublishedData", step, op, e.ID)
				}
				if !deliveredIDs[e.ID] {
					t.Fatalf("step %d (%s): published entry %s missing from Delivery", step, op, e.ID)
				}
			} else {
				if e.PublishedData != nil {
					t.Fatalf("step %d (%s): non-published entry %s (%s) leaked PublishedData", step, op, e.ID, e.Status)
				}
				if deliveredIDs[e.ID] {
					t.Fatalf("step %d (%s): non-published entry %s (%s) leaked into Delivery", step, op, e.ID, e.Status)
				}
			}
			// 4. Active slug & unique field uniqueness (EntryLifecycle.ActiveSlugUniqueness)
			if e.Status != domain.EntryStatusTrashed {
				if prevID, dup := activeSlugs[e.Slug]; dup {
					t.Fatalf("step %d (%s): duplicate active slug %q between %s and %s", step, op, e.Slug, prevID, e.ID)
				}
				activeSlugs[e.Slug] = e.ID
				if code, _ := e.DraftData["code"].(string); code != "" {
					if prevID, dup := activeCodes[code]; dup {
						t.Fatalf("step %d (%s): duplicate active unique code %q between %s and %s", step, op, code, prevID, e.ID)
					}
					activeCodes[code] = e.ID
				}
			}
		}
	}

	pickKnownID := func() (string, bool) {
		if len(known) == 0 {
			return "", false
		}
		ids := make([]string, 0, len(known))
		for id := range known {
			ids = append(ids, id)
		}
		return ids[rng.Intn(len(ids))], true
	}

	for step := 1; step <= 140; step++ {
		opName := ""
		switch rng.Intn(11) {
		case 0: // CreateDraft or CreatePublished
			opName = "create"
			slug := slugPool[rng.Intn(len(slugPool))]
			status := domain.EntryStatusDraft
			if rng.Intn(2) == 0 {
				status = domain.EntryStatusPublished
			}
			res, cErr := eng.CreateEntry(ctx, "default", "prop-item", actor, core.CreateEntryInput{
				Status: status,
				Data: map[string]any{
					"title": fmt.Sprintf("Item %d", step),
					"slug":  slug,
					"code":  fmt.Sprintf("code-%s-%d", slug, step),
				},
			})
			if cErr == nil && res != nil && res.Entry != nil {
				known[res.Entry.ID] = &tracked{id: res.Entry.ID, version: res.Entry.Version}
			}
		case 1: // UpdateEntry
			opName = "update"
			if id, ok := pickKnownID(); ok {
				if cur, gErr := eng.GetEntry(ctx, "default", "prop-item", id, ""); gErr == nil {
					_, _ = eng.UpdateEntry(ctx, "default", "prop-item", id, actor, core.UpdateEntryInput{
						ExpectedVersion: cur.Version,
						Data: map[string]any{
							"title": fmt.Sprintf("Updated %d", step),
						},
					})
				}
			}
		case 2: // PublishEntry
			opName = "publish"
			if id, ok := pickKnownID(); ok {
				if cur, gErr := eng.GetEntry(ctx, "default", "prop-item", id, ""); gErr == nil {
					var unpub *time.Time
					if rng.Intn(2) == 0 {
						tUnpub := now.Add(2 * time.Hour)
						unpub = &tUnpub
					}
					_, _ = eng.PublishEntry(ctx, "default", "prop-item", id, actor, core.PublishEntryInput{
						ExpectedVersion: cur.Version,
						UnpublishAt:     unpub,
					})
				}
			}
		case 3: // ScheduleEntry
			opName = "schedule"
			if id, ok := pickKnownID(); ok {
				if cur, gErr := eng.GetEntry(ctx, "default", "prop-item", id, ""); gErr == nil {
					schedAt := now.Add(1 * time.Hour)
					var unpub *time.Time
					if rng.Intn(2) == 0 {
						tUnpub := now.Add(3 * time.Hour)
						unpub = &tUnpub
					}
					_, _ = eng.ScheduleEntry(ctx, "default", "prop-item", id, actor, core.ScheduleEntryInput{
						ExpectedVersion: cur.Version,
						ScheduledAt:     schedAt,
						UnpublishAt:     unpub,
					})
				}
			}
		case 4: // Advance clock & run scheduled transitions
			opName = "scheduler_tick"
			now = now.Add(90 * time.Minute)
			if _, _, sErr := eng.RunScheduledPublications(ctx, now); sErr != nil {
				t.Fatalf("step %d: RunScheduledPublications: %v", step, sErr)
			}
			if _, uErr := eng.RunScheduledUnpublications(ctx, now); uErr != nil {
				t.Fatalf("step %d: RunScheduledUnpublications: %v", step, uErr)
			}
		case 5: // UnpublishEntry
			opName = "unpublish"
			if id, ok := pickKnownID(); ok {
				if cur, gErr := eng.GetEntry(ctx, "default", "prop-item", id, ""); gErr == nil {
					_, _ = eng.UnpublishEntry(ctx, "default", "prop-item", id, actor, core.TakedownEntryInput{
						ExpectedVersion: cur.Version,
					})
				}
			}
		case 6: // ArchiveEntry
			opName = "archive"
			if id, ok := pickKnownID(); ok {
				if cur, gErr := eng.GetEntry(ctx, "default", "prop-item", id, ""); gErr == nil {
					_, _ = eng.ArchiveEntry(ctx, "default", "prop-item", id, actor, core.TakedownEntryInput{
						ExpectedVersion: cur.Version,
					})
				}
			}
		case 7: // TrashEntry
			opName = "trash"
			if id, ok := pickKnownID(); ok {
				if cur, gErr := eng.GetEntry(ctx, "default", "prop-item", id, ""); gErr == nil {
					_, _ = eng.TrashEntry(ctx, "default", "prop-item", id, actor, core.TrashEntryInput{
						ExpectedVersion: cur.Version,
					})
				}
			}
		case 8: // RestoreEntry
			opName = "restore"
			if id, ok := pickKnownID(); ok {
				if cur, gErr := eng.GetEntry(ctx, "default", "prop-item", id, ""); gErr == nil {
					_, _ = eng.RestoreEntry(ctx, "default", "prop-item", id, actor, core.RestoreEntryInput{
						ExpectedVersion: cur.Version,
					})
				}
			}
		case 9: // Atomic two-entry slug + unique-code swap via ImportSiteNDJSON
			opName = "import_swap_atomic"
			listRes, lErr := eng.ListEntries(ctx, "default", "prop-item", core.ListEntriesInput{Limit: 100})
			if lErr == nil && len(listRes.Entries) >= 2 {
				e1 := listRes.Entries[0]
				e2 := listRes.Entries[1]
				slug1, slug2 := e1.Slug, e2.Slug
				code1, _ := e1.DraftData["code"].(string)
				code2, _ := e2.DraftData["code"].(string)

				swap1 := e1
				swap1.Slug = slug2
				swap1.DraftData = map[string]any{"title": e1.DraftData["title"], "slug": slug2, "code": code2}
				if swap1.Status == domain.EntryStatusPublished {
					swap1.LastPublishedSlug = slug2
					swap1.PublishedData = swap1.DraftData
				}
				swap2 := e2
				swap2.Slug = slug1
				swap2.DraftData = map[string]any{"title": e2.DraftData["title"], "slug": slug1, "code": code1}
				if swap2.Status == domain.EntryStatusPublished {
					swap2.LastPublishedSlug = slug1
					swap2.PublishedData = swap2.DraftData
				}

				archive := mustNDJSONLine(t, "entry", swap1) + mustNDJSONLine(t, "entry", swap2)
				if _, impErr := eng.ImportSiteNDJSON(ctx, "default", strings.NewReader(archive), false); impErr != nil {
					t.Fatalf("step %d: atomic slug/code swap failed: %v", step, impErr)
				}
			}
		case 10: // Conflicting import MUST roll back atomically with zero partial mutations
			opName = "import_conflict_rollback"
			listRes, lErr := eng.ListEntries(ctx, "default", "prop-item", core.ListEntriesInput{Limit: 100})
			if lErr == nil && len(listRes.Entries) >= 1 {
				existing := listRes.Entries[0]
				beforeVer := existing.Version
				beforeTitle := existing.DraftData["title"]

				validMod := existing
				validMod.DraftData = map[string]any{"title": "Should Never Commit", "slug": existing.Slug, "code": existing.DraftData["code"]}
				if validMod.Status == domain.EntryStatusPublished {
					validMod.PublishedData = validMod.DraftData
				}
				badDup := domain.Entry{
					ID:           domain.NewID(),
					PostTypeSlug: "prop-item",
					Status:       domain.EntryStatusDraft,
					Slug:         existing.Slug, // collides with validMod in same archive
					DraftData:    map[string]any{"title": "Dup", "slug": existing.Slug, "code": fmt.Sprintf("bad-%d", step)},
				}
				archive := mustNDJSONLine(t, "entry", validMod) + mustNDJSONLine(t, "entry", badDup)
				if _, impErr := eng.ImportSiteNDJSON(ctx, "default", strings.NewReader(archive), false); impErr == nil {
					t.Fatalf("step %d: expected conflicting import to fail", step)
				}
				after, gErr := eng.GetEntry(ctx, "default", "prop-item", existing.ID, "")
				if gErr != nil || after.Version != beforeVer || after.DraftData["title"] != beforeTitle {
					t.Fatalf("step %d: conflicting import partially mutated entry %s", step, existing.ID)
				}
			}
		}
		assertAllInvariants(step, opName)
	}
}

// TestPropertyAuthSeatsBootstrapAndSessionFamily verifies AuthSessionFamily.tla
// invariants on the real Engine: operator setupToken gate, seat reservation cap
// (active + pending <= MaxUsers, including the Disable->Invite->Enable path),
// last-owner protection, and refresh-token rotation family replay revocation.
func TestPropertyAuthSeatsBootstrapAndSessionFamily(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.DBDriver = config.DriverSQLite
	cfg.DBDSN = filepath.Join(t.TempDir(), "auth-prop.db")
	cfg.MediaLocalDir = filepath.Join(t.TempDir(), "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.SetupToken = "property-test-operator-token-0123456789"
	cfg.MaxUsers = 2

	st, err := sqlite.Open(ctx, cfg.DBDSN)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}

	eng := core.NewEngine(st, cfg, nil)
	t.Cleanup(func() { _ = eng.Close() })

	// 1. Setup MUST fail with wrong/empty setupToken before initialization.
	for _, bad := range []string{"", "wrong-token"} {
		if _, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
			SetupToken: bad,
			Email:      "owner@prop.test",
			Password:   "StrongPass#1234",
		}); err == nil {
			t.Fatalf("expected setup to reject invalid token %q", bad)
		}
	}

	// 2. Valid operator setup creates the first owner and session family.
	setupRes, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken: cfg.SetupToken,
		Email:      "owner@prop.test",
		Password:   "StrongPass#1234",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	ownerActor := domain.Actor{Kind: domain.ActorKindUser, ID: setupRes.User.ID, Name: "Owner"}

	// 3. Explicit regression for the TLC-discovered Disable -> Invite -> Re-enable counterexample:
	invA, err := eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{
		Email: "usera@prop.test",
		Role:  auth.RoleEditor,
	})
	if err != nil {
		t.Fatalf("invite userA: %v", err)
	}
	accA, err := eng.AcceptInvitation(ctx, core.AcceptInvitationInput{
		Token:    invA.InviteToken,
		Password: "StrongPass#1234",
	})
	if err != nil {
		t.Fatalf("accept userA: %v", err)
	}
	// Disable userA -> frees 1 seat -> invite userB reserves that seat -> re-enabling userA MUST be blocked!
	disabled := domain.UserStatusDisabled
	active := domain.UserStatusActive
	if _, err := eng.UpdateUserRole(ctx, accA.User.ID, ownerActor, core.UpdateUserRoleInput{Status: &disabled}); err != nil {
		t.Fatalf("disable userA: %v", err)
	}
	invB, err := eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{
		Email: "userb@prop.test",
		Role:  auth.RoleEditor,
	})
	if err != nil {
		t.Fatalf("invite userB: %v", err)
	}
	if _, err := eng.UpdateUserRole(ctx, accA.User.ID, ownerActor, core.UpdateUserRoleInput{Status: &active}); err == nil {
		t.Fatal("re-enabling disabled user while pending invite reserves last seat MUST fail seat_limit_reached")
	} else {
		assertAPIErrorCode(t, err, http.StatusForbidden, "seat_limit_reached")
	}

	// 4. Randomized state machine over users, invites, roles, and statuses.
	rng := rand.New(rand.NewSource(998877))
	pendingTokens := map[string]string{invB.Invitation.ID: invB.InviteToken}
	userEmails := []string{"userb@prop.test", "userc@prop.test", "userd@prop.test"}

	assertAuthInvariants := func(step int) {
		t.Helper()
		usage, err := eng.GetSeatUsage(ctx)
		if err != nil {
			t.Fatalf("step %d: GetSeatUsage: %v", step, err)
		}
		if usage.ActiveUsers > cfg.MaxUsers {
			t.Fatalf("step %d: ActiveUsers (%d) exceeded MaxUsers (%d)", step, usage.ActiveUsers, cfg.MaxUsers)
		}
		if usage.ActiveUsers+usage.PendingInvites > cfg.MaxUsers {
			t.Fatalf("step %d: SeatReservation invariant violated: active(%d) + pending(%d) > max(%d)",
				step, usage.ActiveUsers, usage.PendingInvites, cfg.MaxUsers)
		}
		users, err := eng.ListUsers(ctx)
		if err != nil {
			t.Fatalf("step %d: ListUsers: %v", step, err)
		}
		activeOwners := 0
		for _, u := range users {
			if u.Status == domain.UserStatusActive && u.Role == auth.RoleOwner {
				activeOwners++
			}
		}
		if activeOwners < 1 {
			t.Fatalf("step %d: AtLeastOneActiveOwner violated (activeOwners=%d)", step, activeOwners)
		}
	}

	for step := 1; step <= 60; step++ {
		users, _ := eng.ListUsers(ctx)
		switch rng.Intn(5) {
		case 0: // CreateInvitation
			email := userEmails[rng.Intn(len(userEmails))]
			role := auth.RoleEditor
			if rng.Intn(3) == 0 {
				role = auth.RoleOwner
			}
			if res, err := eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{Email: email, Role: role}); err == nil {
				pendingTokens[res.Invitation.ID] = res.InviteToken
			}
		case 1: // AcceptInvitation
			if len(pendingTokens) > 0 {
				ids := make([]string, 0, len(pendingTokens))
				for id := range pendingTokens {
					ids = append(ids, id)
				}
				sort.Strings(ids)
				id := ids[0]
				if _, err := eng.AcceptInvitation(ctx, core.AcceptInvitationInput{
					Token:    pendingTokens[id],
					Password: "StrongPass#1234",
				}); err == nil {
					delete(pendingTokens, id)
				}
			}
		case 2: // RevokeInvitation
			if len(pendingTokens) > 0 {
				ids := make([]string, 0, len(pendingTokens))
				for id := range pendingTokens {
					ids = append(ids, id)
				}
				sort.Strings(ids)
				id := ids[0]
				if err := eng.RevokeInvitation(ctx, ownerActor, id); err == nil {
					delete(pendingTokens, id)
				}
			}
		case 3: // Disable or enable random user
			if len(users) > 0 {
				target := users[rng.Intn(len(users))]
				nextStatus := domain.UserStatusDisabled
				if target.Status == domain.UserStatusDisabled {
					nextStatus = domain.UserStatusActive
				}
				_, _ = eng.UpdateUserRole(ctx, target.ID, ownerActor, core.UpdateUserRoleInput{Status: &nextStatus})
			}
		case 4: // Demote or promote random user
			if len(users) > 0 {
				target := users[rng.Intn(len(users))]
				nextRole := auth.RoleEditor
				if target.Role != auth.RoleOwner {
					nextRole = auth.RoleOwner
				}
				_, _ = eng.UpdateUserRole(ctx, target.ID, ownerActor, core.UpdateUserRoleInput{Role: &nextRole})
			}
		}
		assertAuthInvariants(step)
	}

	// 5. Refresh-token rotation family & replay revocation invariant:
	// Rotate N times on a fresh active-user session, then replay any historical token ->
	// MUST revoke entire family including latest token!
	finalUsers, err := eng.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers before refresh phase: %v", err)
	}
	var activeEmail string
	for _, u := range finalUsers {
		if u.Status == domain.UserStatusActive {
			activeEmail = u.Email
			break
		}
	}
	if activeEmail == "" {
		t.Fatal("expected at least one active user after state machine")
	}
	freshLogin, err := eng.Login(ctx, core.LoginInput{
		Email:     activeEmail,
		Password:  "StrongPass#1234",
		IPAddress: "127.0.0.1",
		UserAgent: "prop-test",
	})
	if err != nil {
		t.Fatalf("fresh login for refresh rotation phase: %v", err)
	}
	curRefresh := freshLogin.RefreshToken
	usedTokens := make([]string, 0, 5)
	for i := 0; i < 4; i++ {
		rot, err := eng.RefreshSession(ctx, curRefresh, "127.0.0.1", "prop-test")
		if err != nil {
			t.Fatalf("refresh rotation %d failed: %v", i, err)
		}
		usedTokens = append(usedTokens, curRefresh)
		curRefresh = rot.RefreshToken
	}
	replayed := usedTokens[rng.Intn(len(usedTokens))]
	if _, err := eng.RefreshSession(ctx, replayed, "127.0.0.1", "prop-test"); err == nil {
		t.Fatal("replayed refresh token MUST be rejected")
	}
	// Latest valid token in the compromised family MUST now also be rejected!
	if _, err := eng.RefreshSession(ctx, curRefresh, "127.0.0.1", "prop-test"); err == nil {
		t.Fatal("latest refresh token MUST be revoked after replay of an older token in the same family")
	}
}

// TestPropertyDefaultSiteSlugPreservation verifies that restarting with arbitrary
// OVERTCMS_DEFAULT_SITE_SLUG values never orphans an existing site or creates duplicates.
func TestPropertyDefaultSiteSlugPreservation(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "site-slug-prop.db")
	mediaDir := filepath.Join(t.TempDir(), "media")
	slugs := []string{"primary", "acme-blog", "prod-site", "default", "marketing-2026"}

	openWithSlug := func(slug string) (*core.Engine, func()) {
		cfg := config.Default()
		cfg.DBDriver = config.DriverSQLite
		cfg.DBDSN = dbPath
		cfg.MediaLocalDir = mediaDir
		cfg.DefaultSiteSlug = slug
		cfg.SecretKey = "0123456789abcdef0123456789abcdef"
		st, err := sqlite.Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("open sqlite (%s): %v", slug, err)
		}
		if err := st.Migrate(ctx); err != nil {
			_ = st.Close()
			t.Fatalf("migrate sqlite (%s): %v", slug, err)
		}
		eng := core.NewEngine(st, cfg, nil)
		return eng, func() {
			_ = eng.Close()
			_ = st.Close()
		}
	}

	eng0, close0 := openWithSlug("initial-brand")
	_, site0, err := eng0.BootstrapDefaultSite(ctx)
	if err != nil || site0 == nil || site0.Slug != "initial-brand" {
		close0()
		t.Fatalf("initial bootstrap failed: site=%+v err=%v", site0, err)
	}
	close0()

	for _, nextSlug := range slugs {
		eng, closeFn := openWithSlug(nextSlug)
		_, site, err := eng.BootstrapDefaultSite(ctx)
		if err != nil || site == nil {
			closeFn()
			t.Fatalf("restart with slug=%q failed: site=%+v err=%v", nextSlug, site, err)
		}
		if site.ID != site0.ID || site.Slug != site0.Slug || eng.DefaultSiteSlug() != site0.Slug {
			closeFn()
			t.Fatalf("restart with slug=%q drifted: got site=%q default=%q, want %q", nextSlug, site.Slug, eng.DefaultSiteSlug(), site0.Slug)
		}
		allSites, err := eng.ListSites(ctx)
		closeFn()
		if err != nil || len(allSites) != 1 {
			t.Fatalf("expected exactly 1 site after restart with %q, got %d (err=%v)", nextSlug, len(allSites), err)
		}
	}
}

// TestPropertyIdempotencyAtMostOnceAndTransientRelease verifies IdempotencyLease.tla
// invariants over randomized request sequences: at-most-once execution for deterministic
// outcomes, zero caching of transient 5xx/429/403 errors, hash conflict detection, and
// cross-actor isolation.
func TestPropertyIdempotencyAtMostOnceAndTransientRelease(t *testing.T) {
	ctx := context.Background()
	eng := setupEntryTestEngine(t)

	actors := []domain.Actor{
		{Kind: domain.ActorKindAPIKey, ID: "key-a", Name: "Agent A"},
		{Kind: domain.ActorKindAPIKey, ID: "key-b", Name: "Agent B"},
	}

	// 1. Transient errors (401/403/429/500/503) MUST NEVER be cached; a subsequent retry MUST execute and succeed once.
	for _, transientStatus := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		key := fmt.Sprintf("transient-%d", transientStatus)
		var calls atomic.Int32
		body := []byte(`{"title":"retry-me"}`)

		res1, err := eng.ExecuteIdempotent(ctx, "default", actors[0], key, http.MethodPost, "/agent/v1/entries", body, func(context.Context) (int, any) {
			calls.Add(1)
			return transientStatus, map[string]any{"transient": true}
		})
		if err != nil || res1.Status != transientStatus || res1.Replayed {
			t.Fatalf("transient %d first call unexpected: res=%+v err=%v", transientStatus, res1, err)
		}

		res2, err := eng.ExecuteIdempotent(ctx, "default", actors[0], key, http.MethodPost, "/agent/v1/entries", body, func(context.Context) (int, any) {
			calls.Add(1)
			return http.StatusCreated, map[string]any{"created": true}
		})
		if err != nil || res2.Status != http.StatusCreated || res2.Replayed {
			t.Fatalf("transient %d retry should execute fresh 201: res=%+v err=%v", transientStatus, res2, err)
		}

		res3, err := eng.ExecuteIdempotent(ctx, "default", actors[0], key, http.MethodPost, "/agent/v1/entries", body, func(context.Context) (int, any) {
			calls.Add(1)
			return http.StatusCreated, map[string]any{"created": "duplicate"}
		})
		if err != nil || res3.Status != http.StatusCreated || !res3.Replayed {
			t.Fatalf("completed %d replay failed: res=%+v err=%v", transientStatus, res3, err)
		}
		if calls.Load() != 2 {
			t.Fatalf("transient %d expected exactly 2 handler invocations (1 transient + 1 commit), got %d", transientStatus, calls.Load())
		}
	}

	// 2. Randomized keys across two actors verifying actor isolation, hash conflicts, and exact replay.
	rng := rand.New(rand.NewSource(424242))
	type keyExpect struct {
		actor  domain.Actor
		body   []byte
		status int
		calls  *atomic.Int32
	}
	seen := make(map[string]keyExpect)

	for i := 0; i < 40; i++ {
		actor := actors[rng.Intn(len(actors))]
		key := fmt.Sprintf("k-%d", rng.Intn(10))
		scopeKey := actor.ID + "::" + key
		payload := []byte(fmt.Sprintf(`{"n":%d}`, rng.Intn(3)))

		if exp, exists := seen[scopeKey]; exists {
			if string(payload) != string(exp.body) {
				_, err := eng.ExecuteIdempotent(ctx, "default", actor, key, http.MethodPost, "/agent/v1/entries", payload, func(context.Context) (int, any) {
					exp.calls.Add(1)
					return http.StatusCreated, map[string]any{"bad": true}
				})
				assertAPIErrorCode(t, err, http.StatusConflict, "idempotency_key_conflict")
				if exp.calls.Load() != 1 {
					t.Fatalf("conflicting payload executed handler for %s", scopeKey)
				}
				continue
			}
			res, err := eng.ExecuteIdempotent(ctx, "default", actor, key, http.MethodPost, "/agent/v1/entries", payload, func(context.Context) (int, any) {
				exp.calls.Add(1)
				return http.StatusCreated, map[string]any{"reexecuted": true}
			})
			if err != nil || !res.Replayed || res.Status != exp.status {
				t.Fatalf("replay mismatch for %s: res=%+v err=%v", scopeKey, res, err)
			}
			if exp.calls.Load() != 1 {
				t.Fatalf("at-most-once violated for %s: calls=%d", scopeKey, exp.calls.Load())
			}
			continue
		}

		var c atomic.Int32
		wantStatus := http.StatusCreated
		if rng.Intn(3) == 0 {
			wantStatus = http.StatusBadRequest
		}
		res, err := eng.ExecuteIdempotent(ctx, "default", actor, key, http.MethodPost, "/agent/v1/entries", payload, func(context.Context) (int, any) {
			c.Add(1)
			return wantStatus, map[string]any{"actor": actor.ID, "status": wantStatus}
		})
		if err != nil || res.Replayed || res.Status != wantStatus {
			t.Fatalf("initial execution failed for %s: res=%+v err=%v", scopeKey, res, err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(res.Body, &decoded); err != nil || decoded["actor"] != actor.ID {
			t.Fatalf("unexpected response body for %s: %s", scopeKey, string(res.Body))
		}
		seen[scopeKey] = keyExpect{actor: actor, body: payload, status: wantStatus, calls: &c}
	}
}
