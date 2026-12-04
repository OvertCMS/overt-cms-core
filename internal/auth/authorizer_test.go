package auth_test

import (
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
)

func TestAuthorizerUserRolesMatrix(t *testing.T) {
	authz := auth.NewAuthorizer()

	allActions := []auth.Action{
		auth.ActionEntryRead,
		auth.ActionEntryCreate,
		auth.ActionEntryEdit,
		auth.ActionEntryPublish,
		auth.ActionEntryDelete,
		auth.ActionMediaRead,
		auth.ActionMediaUpload,
		auth.ActionMediaDelete,
		auth.ActionSchemaRead,
		auth.ActionSchemaManage,
		auth.ActionAPIKeyManage,
		auth.ActionUserManage,
		auth.ActionAuditRead,
		auth.ActionSiteManage,
		auth.ActionOrgManage,
		auth.ActionDeliveryRead,
		auth.ActionSiteRead,
	}

	expected := map[string]map[auth.Action]bool{
		auth.RoleOwner: {
			auth.ActionEntryRead: true, auth.ActionEntryCreate: true, auth.ActionEntryEdit: true,
			auth.ActionEntryPublish: true, auth.ActionEntryDelete: true,
			auth.ActionMediaRead: true, auth.ActionMediaUpload: true, auth.ActionMediaDelete: true,
			auth.ActionSchemaRead: true, auth.ActionSchemaManage: true,
			auth.ActionAPIKeyManage: true, auth.ActionUserManage: true, auth.ActionAuditRead: true,
			auth.ActionSiteManage: true, auth.ActionOrgManage: true,
			auth.ActionDeliveryRead: true, auth.ActionSiteRead: true,
		},
		auth.RoleAdmin: {
			auth.ActionEntryRead: true, auth.ActionEntryCreate: true, auth.ActionEntryEdit: true,
			auth.ActionEntryPublish: true, auth.ActionEntryDelete: true,
			auth.ActionMediaRead: true, auth.ActionMediaUpload: true, auth.ActionMediaDelete: true,
			auth.ActionSchemaRead: true, auth.ActionSchemaManage: true,
			auth.ActionAPIKeyManage: true, auth.ActionUserManage: true, auth.ActionAuditRead: true,
			auth.ActionSiteManage: true, auth.ActionOrgManage: false,
			auth.ActionDeliveryRead: true, auth.ActionSiteRead: true,
		},
		auth.RoleEditor: {
			auth.ActionEntryRead: true, auth.ActionEntryCreate: true, auth.ActionEntryEdit: true,
			auth.ActionEntryPublish: true, auth.ActionEntryDelete: true,
			auth.ActionMediaRead: true, auth.ActionMediaUpload: true, auth.ActionMediaDelete: true,
			auth.ActionSchemaRead: true, auth.ActionSchemaManage: false,
			auth.ActionAPIKeyManage: false, auth.ActionUserManage: false, auth.ActionAuditRead: false,
			auth.ActionSiteManage: false, auth.ActionOrgManage: false,
			auth.ActionDeliveryRead: true, auth.ActionSiteRead: true,
		},
		auth.RoleWriter: {
			auth.ActionEntryRead: true, auth.ActionEntryCreate: true, auth.ActionEntryEdit: true, // own entry
			auth.ActionEntryPublish: false, auth.ActionEntryDelete: false,
			auth.ActionMediaRead: true, auth.ActionMediaUpload: true, auth.ActionMediaDelete: false,
			auth.ActionSchemaRead: true, auth.ActionSchemaManage: false,
			auth.ActionAPIKeyManage: false, auth.ActionUserManage: false, auth.ActionAuditRead: false,
			auth.ActionSiteManage: false, auth.ActionOrgManage: false,
			auth.ActionDeliveryRead: true, auth.ActionSiteRead: true,
		},
		auth.RoleViewer: {
			auth.ActionEntryRead: true, auth.ActionEntryCreate: false, auth.ActionEntryEdit: false,
			auth.ActionEntryPublish: false, auth.ActionEntryDelete: false,
			auth.ActionMediaRead: true, auth.ActionMediaUpload: false, auth.ActionMediaDelete: false,
			auth.ActionSchemaRead: true, auth.ActionSchemaManage: false,
			auth.ActionAPIKeyManage: false, auth.ActionUserManage: false, auth.ActionAuditRead: false,
			auth.ActionSiteManage: false, auth.ActionOrgManage: false,
			auth.ActionDeliveryRead: true, auth.ActionSiteRead: true,
		},
	}

	for role, roleExpect := range expected {
		for _, action := range allActions {
			sub := auth.Subject{
				Kind: auth.SubjectKindUser,
				ID:   "user-1",
				Role: role,
			}
			res := auth.Resource{
				PostType: "posts",
				OwnerID:  "user-1",
			}
			dec := authz.Authorize(sub, action, res)
			want := roleExpect[action]
			if dec.Allowed != want {
				t.Errorf("role=%s action=%s: got allowed=%v (reason=%q), want %v", role, action, dec.Allowed, dec.Reason, want)
			}
			if !dec.Allowed && dec.Reason == "" {
				t.Errorf("role=%s action=%s: denied decision must include non-empty reason", role, action)
			}
		}
	}
}

func TestAuthorizerOwnershipSingletonAndPostTypes(t *testing.T) {
	var authz auth.Authorizer

	cases := []struct {
		name    string
		sub     auth.Subject
		action  auth.Action
		res     auth.Resource
		allowed bool
	}{
		{
			name:    "writer edits own collection entry",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "w1", Role: auth.RoleWriter},
			action:  auth.ActionEntryEdit,
			res:     auth.Resource{PostType: "posts", OwnerID: "w1", IsSingleton: false},
			allowed: true,
		},
		{
			name:    "writer denied editing another users collection entry",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "w1", Role: auth.RoleWriter},
			action:  auth.ActionEntryEdit,
			res:     auth.Resource{PostType: "posts", OwnerID: "w2", IsSingleton: false},
			allowed: false,
		},
		{
			name:    "writer denied editing entry with empty owner",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "w1", Role: auth.RoleWriter},
			action:  auth.ActionEntryEdit,
			res:     auth.Resource{PostType: "posts", OwnerID: "", IsSingleton: false},
			allowed: false,
		},
		{
			name:    "writer with empty ID denied even when owner is empty",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "", Role: auth.RoleWriter},
			action:  auth.ActionEntryEdit,
			res:     auth.Resource{PostType: "posts", OwnerID: "", IsSingleton: false},
			allowed: false,
		},
		{
			name:    "writer denied editing singleton even when owner matches",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "w1", Role: auth.RoleWriter},
			action:  auth.ActionEntryEdit,
			res:     auth.Resource{PostType: "homepage", OwnerID: "w1", IsSingleton: true},
			allowed: false,
		},
		{
			name:    "editor allowed editing singleton owned by someone else",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "e1", Role: auth.RoleEditor},
			action:  auth.ActionEntryEdit,
			res:     auth.Resource{PostType: "homepage", OwnerID: "other", IsSingleton: true},
			allowed: true,
		},
		{
			name:    "editor allowed editing another users collection entry",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "e1", Role: auth.RoleEditor},
			action:  auth.ActionEntryEdit,
			res:     auth.Resource{PostType: "posts", OwnerID: "w1", IsSingleton: false},
			allowed: true,
		},
		{
			name:    "viewer denied editing own entry",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "v1", Role: auth.RoleViewer},
			action:  auth.ActionEntryEdit,
			res:     auth.Resource{PostType: "posts", OwnerID: "v1", IsSingleton: false},
			allowed: false,
		},
		{
			name:    "user post-type restriction allows listed post type",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "e1", Role: auth.RoleEditor, AllowedPostTypes: []string{"posts", "authors"}},
			action:  auth.ActionEntryPublish,
			res:     auth.Resource{PostType: "posts"},
			allowed: true,
		},
		{
			name:    "user post-type restriction denies unlisted post type on edit",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "e1", Role: auth.RoleEditor, AllowedPostTypes: []string{"posts"}},
			action:  auth.ActionEntryEdit,
			res:     auth.Resource{PostType: "pages", OwnerID: "e1"},
			allowed: false,
		},
		{
			name:    "user post-type restriction denies unlisted post type on read",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "v1", Role: auth.RoleViewer, AllowedPostTypes: []string{"posts"}},
			action:  auth.ActionEntryRead,
			res:     auth.Resource{PostType: "pages"},
			allowed: false,
		},
		{
			name:    "user wildcard post-type restriction allows any post type",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "e1", Role: auth.RoleEditor, AllowedPostTypes: []string{"*"}},
			action:  auth.ActionEntryDelete,
			res:     auth.Resource{PostType: "secret_docs"},
			allowed: true,
		},
		{
			name:    "unknown user role fails closed",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "u1", Role: "superadmin"},
			action:  auth.ActionEntryRead,
			res:     auth.Resource{PostType: "posts"},
			allowed: false,
		},
		{
			name:    "unknown subject kind fails closed",
			sub:     auth.Subject{Kind: "anonymous", ID: "u1", Role: auth.RoleOwner},
			action:  auth.ActionEntryRead,
			res:     auth.Resource{PostType: "posts"},
			allowed: false,
		},
		{
			name:    "unknown action fails closed for owner",
			sub:     auth.Subject{Kind: auth.SubjectKindUser, ID: "u1", Role: auth.RoleOwner},
			action:  auth.Action("custom:unknown"),
			res:     auth.Resource{PostType: "posts"},
			allowed: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := authz.Authorize(tc.sub, tc.action, tc.res)
			if dec.Allowed != tc.allowed {
				t.Fatalf("got allowed=%v (reason=%q), want %v", dec.Allowed, dec.Reason, tc.allowed)
			}
			if !dec.Allowed && dec.Reason == "" {
				t.Fatal("expected non-empty reason when denied")
			}
		})
	}
}

func TestAuthorizerAPIKeyPresetsScopesAndPostTypes(t *testing.T) {
	authz := auth.NewAuthorizer()

	cases := []struct {
		name    string
		sub     auth.Subject
		action  auth.Action
		res     auth.Resource
		allowed bool
	}{
		{
			name:    "public_read preset allows delivery read",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k1", APIKeyPreset: auth.PresetPublicRead},
			action:  auth.ActionDeliveryRead,
			res:     auth.Resource{PostType: "posts"},
			allowed: true,
		},
		{
			name:    "public_read preset denies entry create",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k1", APIKeyPreset: auth.PresetPublicRead},
			action:  auth.ActionEntryCreate,
			res:     auth.Resource{PostType: "posts"},
			allowed: false,
		},
		{
			name:    "agent_drafter allows entry create and singleton edit",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k2", APIKeyPreset: auth.PresetAgentDrafter},
			action:  auth.ActionEntryEdit,
			res:     auth.Resource{PostType: "homepage", OwnerID: "someone-else", IsSingleton: true},
			allowed: true,
		},
		{
			name:    "agent_drafter denies entry publish",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k2", APIKeyPreset: auth.PresetAgentDrafter},
			action:  auth.ActionEntryPublish,
			res:     auth.Resource{PostType: "posts"},
			allowed: false,
		},
		{
			name:    "agent_publisher allows publish and delete",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k3", APIKeyPreset: auth.PresetAgentPublisher},
			action:  auth.ActionEntryPublish,
			res:     auth.Resource{PostType: "posts"},
			allowed: true,
		},
		{
			name:    "agent_publisher denies schema manage",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k3", APIKeyPreset: auth.PresetAgentPublisher},
			action:  auth.ActionSchemaManage,
			res:     auth.Resource{},
			allowed: false,
		},
		{
			name:    "schema_admin allows schema manage and site manage",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k4", APIKeyPreset: auth.PresetSchemaAdmin},
			action:  auth.ActionSchemaManage,
			res:     auth.Resource{},
			allowed: true,
		},
		{
			name:    "schema_admin allows site manage",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k4", APIKeyPreset: auth.PresetSchemaAdmin},
			action:  auth.ActionSiteManage,
			res:     auth.Resource{},
			allowed: true,
		},
		{
			name:    "3-plane isolation: wildcard API key NEVER allowed user manage",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k5", APIKeyScopes: []string{"*"}},
			action:  auth.ActionUserManage,
			res:     auth.Resource{},
			allowed: false,
		},
		{
			name:    "3-plane isolation: wildcard API key NEVER allowed api_key manage",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k5", APIKeyScopes: []string{"*"}},
			action:  auth.ActionAPIKeyManage,
			res:     auth.Resource{},
			allowed: false,
		},
		{
			name:    "3-plane isolation: wildcard API key NEVER allowed audit read",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k5", APIKeyScopes: []string{"*"}},
			action:  auth.ActionAuditRead,
			res:     auth.Resource{},
			allowed: false,
		},
		{
			name:    "3-plane isolation: wildcard API key NEVER allowed org manage",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k5", APIKeyScopes: []string{"*"}},
			action:  auth.ActionOrgManage,
			res:     auth.Resource{},
			allowed: false,
		},
		{
			name:    "explicit scopes override preset and blank-only scopes fail closed",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k6", APIKeyPreset: auth.PresetSchemaAdmin, APIKeyScopes: []string{"", "  "}},
			action:  auth.ActionEntryRead,
			res:     auth.Resource{PostType: "posts"},
			allowed: false,
		},
		{
			name: "API key post-type map allows read on read-only post type",
			sub: auth.Subject{
				Kind:                   auth.SubjectKindAPIKey,
				ID:                     "k7",
				APIKeyPreset:           auth.PresetAgentPublisher,
				APIKeyAllowedPostTypes: map[string]string{"posts": "write", "authors": "read"},
			},
			action:  auth.ActionEntryRead,
			res:     auth.Resource{PostType: "authors"},
			allowed: true,
		},
		{
			name: "API key post-type map denies write on read-only post type",
			sub: auth.Subject{
				Kind:                   auth.SubjectKindAPIKey,
				ID:                     "k7",
				APIKeyPreset:           auth.PresetAgentPublisher,
				APIKeyAllowedPostTypes: map[string]string{"posts": "write", "authors": "read"},
			},
			action:  auth.ActionEntryEdit,
			res:     auth.Resource{PostType: "authors"},
			allowed: false,
		},
		{
			name: "API key post-type map allows publish on writable post type",
			sub: auth.Subject{
				Kind:                   auth.SubjectKindAPIKey,
				ID:                     "k7",
				APIKeyPreset:           auth.PresetAgentPublisher,
				APIKeyAllowedPostTypes: map[string]string{"posts": "write", "authors": "read"},
			},
			action:  auth.ActionEntryPublish,
			res:     auth.Resource{PostType: "posts"},
			allowed: true,
		},
		{
			name: "API key post-type map denies unlisted post type",
			sub: auth.Subject{
				Kind:                   auth.SubjectKindAPIKey,
				ID:                     "k7",
				APIKeyPreset:           auth.PresetAgentPublisher,
				APIKeyAllowedPostTypes: map[string]string{"posts": "write"},
			},
			action:  auth.ActionDeliveryRead,
			res:     auth.Resource{PostType: "pages"},
			allowed: false,
		},
		{
			name:    "unknown action fails closed for API key",
			sub:     auth.Subject{Kind: auth.SubjectKindAPIKey, ID: "k8", APIKeyScopes: []string{"*"}},
			action:  auth.Action("bogus:action"),
			res:     auth.Resource{},
			allowed: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := authz.Authorize(tc.sub, tc.action, tc.res)
			if dec.Allowed != tc.allowed {
				t.Fatalf("got allowed=%v (reason=%q), want %v", dec.Allowed, dec.Reason, tc.allowed)
			}
			if !dec.Allowed && dec.Reason == "" {
				t.Fatal("expected non-empty reason when denied")
			}
		})
	}
}
