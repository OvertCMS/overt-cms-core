package core_test

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestRoleOnlyUpdatePreservesDisabledStatusAndSeatLimit(t *testing.T) {
	// MaxUsers=2: user u2 is disabled, a second user u3 takes the 2nd seat,
	// and a role-only UpdateUserRole on u2 (input.Status == nil) MUST NOT re-enable u2!
	ctx := context.Background()
	eng := newTestEngineWithConfig(t, func(cfg *config.Config) {
		cfg.MaxUsers = 2
	})
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}
	ownerRes, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  eng.Config().SetupToken,
		Email:       "owner@example.com",
		Password:    "VeryStrongPassword123!",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	ownerActor := domain.Actor{Kind: domain.ActorKindUser, ID: ownerRes.User.ID, Name: ownerRes.User.DisplayName}

	inv1, err := eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{Email: "u2@example.com", Role: auth.RoleWriter})
	if err != nil {
		t.Fatalf("CreateInvitation u2: %v", err)
	}
	u2Res, err := eng.AcceptInvitation(ctx, core.AcceptInvitationInput{Token: inv1.InviteToken, Password: "VeryStrongPassword123!", DisplayName: "User Two"})
	if err != nil {
		t.Fatalf("AcceptInvitation u2: %v", err)
	}

	// Disable u2 -> frees seat 2
	disabled := domain.UserStatusDisabled
	if _, err := eng.UpdateUserRole(ctx, u2Res.User.ID, ownerActor, core.UpdateUserRoleInput{Status: &disabled}); err != nil {
		t.Fatalf("disable u2: %v", err)
	}

	// Fill seat 2 with u3
	inv2, err := eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{Email: "u3@example.com", Role: auth.RoleWriter})
	if err != nil {
		t.Fatalf("CreateInvitation u3: %v", err)
	}
	if _, err := eng.AcceptInvitation(ctx, core.AcceptInvitationInput{Token: inv2.InviteToken, Password: "VeryStrongPassword123!", DisplayName: "User Three"}); err != nil {
		t.Fatalf("AcceptInvitation u3: %v", err)
	}

	// Role-only edit on disabled u2 (Status: nil) MUST keep u2 disabled and NOT consume a 3rd seat!
	newRole := auth.RoleEditor
	updated, err := eng.UpdateUserRole(ctx, u2Res.User.ID, ownerActor, core.UpdateUserRoleInput{Role: &newRole})
	if err != nil {
		t.Fatalf("role-only UpdateUserRole on disabled user failed: %v", err)
	}
	if updated.Status != domain.UserStatusDisabled {
		t.Fatalf("role-only edit re-enabled disabled user (status=%q)", updated.Status)
	}
	// Explicitly trying to re-enable u2 MUST hit MaxUsers=2 seat limit!
	active := domain.UserStatusActive
	if _, err := eng.UpdateUserRole(ctx, u2Res.User.ID, ownerActor, core.UpdateUserRoleInput{Status: &active}); err == nil {
		t.Fatal("re-enabling disabled user bypassed MaxUsers=2 seat limit")
	}
}

func TestVersionDiffBoundsLocaleAndDuplicateBlocks(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Owner"}
	locs := []string{"en", "fr"}
	if _, err := eng.UpdateSite(ctx, "default", core.UpdateSiteInput{Locales: &locs}); err != nil {
		t.Fatalf("UpdateSite locales: %v", err)
	}
	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:  "callout",
		Label: "Callout",
		Fields: []schema.FieldDefinition{
			{Key: "text", Label: "Text", Type: schema.FieldTypeString},
		},
	}); err != nil {
		t.Fatalf("CreateComponent: %v", err)
	}
	caps := schema.DefaultCapabilities()
	caps.Localize = true
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Capabilities: &caps,
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft},
			{
				Key:  "body",
				Type: schema.FieldTypeRichHTML,
				Constraints: schema.FieldConstraints{
					AllowedComponents: []string{"callout"},
				},
			},
		},
	}); err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}

	// Create localized en + fr entries sharing the same slug "welcome".
	enEntry, err := eng.CreateEntry(ctx, "default", "articles", actor, core.CreateEntryInput{
		Slug:   "welcome",
		Locale: "en",
		Data:   map[string]any{"title": "EN v1", "body": `<cms-block type="callout" data-props='{"text":"1"}'></cms-block>`},
	})
	if err != nil {
		t.Fatalf("CreateEntry en: %v", err)
	}
	frEntry, err := eng.CreateEntry(ctx, "default", "articles", actor, core.CreateEntryInput{
		Slug:   "welcome",
		Locale: "fr",
		Data:   map[string]any{"title": "FR v1", "body": `<p>Bonjour</p>`},
	})
	if err != nil {
		t.Fatalf("CreateEntry fr: %v", err)
	}
	// Update EN to add a SECOND duplicate callout block!
	if _, err := eng.UpdateEntry(ctx, "default", "articles", enEntry.Entry.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: enEntry.Entry.Version,
		Data: map[string]any{
			"body": `<cms-block type="callout" data-props='{"text":"1"}'></cms-block><cms-block type="callout" data-props='{"text":"2"}'></cms-block>`,
		},
	}); err != nil {
		t.Fatalf("UpdateEntry en: %v", err)
	}
	if _, err := eng.UpdateEntry(ctx, "default", "articles", frEntry.Entry.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: frEntry.Entry.Version,
		Data:            map[string]any{"title": "FR v2"},
	}); err != nil {
		t.Fatalf("UpdateEntry fr: %v", err)
	}

	// 1. Multiset duplicate block addition is reported!
	enDiff, err := eng.DiffEntryVersions(ctx, "default", "articles", "welcome", core.DiffEntryVersionsInput{
		FromVersion: 1,
		ToVersion:   2,
		Locale:      "en",
	})
	if err != nil {
		t.Fatalf("DiffEntryVersions en: %v", err)
	}
	if len(enDiff.Fields) != 1 || enDiff.Fields[0].RichHTMLDiff == nil || !slices.Equal(enDiff.Fields[0].RichHTMLDiff.AddedBlocks, []string{"callout"}) {
		t.Fatalf("expected duplicate callout block addition reported, got %+v", enDiff.Fields)
	}

	// 2. Locale-aware diff by slug resolves the fr entry!
	frDiff, err := eng.DiffEntryVersions(ctx, "default", "articles", "welcome", core.DiffEntryVersionsInput{
		FromVersion: 1,
		ToVersion:   2,
		Locale:      "fr",
	})
	if err != nil {
		t.Fatalf("DiffEntryVersions fr: %v", err)
	}
	if frDiff.EntryID != frEntry.Entry.ID || len(frDiff.Fields) != 1 || frDiff.Fields[0].After != "FR v2" {
		t.Fatalf("expected fr entry diff, got %+v", frDiff)
	}

	// 3. Version > math.MaxInt32 returns 404 (not 500)!
	_, bigErr := eng.DiffEntryVersions(ctx, "default", "articles", enEntry.Entry.ID, core.DiffEntryVersionsInput{
		FromVersion: 1,
		ToVersion:   math.MaxInt32 + 10,
	})
	var apiErr *domain.APIError
	if !errors.As(bigErr, &apiErr) || apiErr.Status != domain.StatusNotFound {
		t.Fatalf("expected 404 for version > MaxInt32, got %v", bigErr)
	}
}
