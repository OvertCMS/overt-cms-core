package auth

import "fmt"

// SubjectKind constants identify whether an authorization Subject represents
// a human Admin Plane user or a scoped programmatic API key.
const (
	SubjectKindUser   = "user"
	SubjectKindAPIKey = "api_key"
)

// Action identifies a typed CMS authorization operation evaluated by Authorizer.
type Action string

const (
	ActionEntryRead    Action = "entry:read"
	ActionEntryCreate  Action = "entry:create"
	ActionEntryEdit    Action = "entry:edit"
	ActionEntryPublish Action = "entry:publish"
	ActionEntryDelete  Action = "entry:delete"

	ActionMediaRead   Action = "media:read"
	ActionMediaUpload Action = "media:upload"
	ActionMediaDelete Action = "media:delete"

	ActionSchemaRead   Action = "schema:read"
	ActionSchemaManage Action = "schema:manage"

	ActionAPIKeyManage Action = "api_key:manage"
	ActionUserManage   Action = "user:manage"
	ActionAuditRead    Action = "audit:read"
	ActionSiteManage   Action = "site:manage"
	ActionOrgManage    Action = "org:manage"

	ActionDeliveryRead Action = "delivery:read"
	ActionSiteRead     Action = "site:read"
)

// Subject represents the authenticated principal requesting an Action on a Resource.
type Subject struct {
	Kind                   string
	ID                     string
	Role                   string
	AllowedPostTypes       []string
	APIKeyPreset           string
	APIKeyScopes           []string
	APIKeyAllowedPostTypes map[string]string
}

// Resource carries ABAC attributes about the target CMS resource.
type Resource struct {
	PostType    string
	OwnerID     string
	IsSingleton bool
}

// Decision is the result of evaluating an authorization policy check.
type Decision struct {
	Allowed bool
	Reason  string
}

// Authorizer is the authoritative pure-Go RBAC + ABAC policy evaluator combining
// role/scope checks, writer entry-ownership ABAC, singleton edit protection, and
// per-post-type ABAC restrictions.
type Authorizer struct{}

// NewAuthorizer constructs an Authorizer.
func NewAuthorizer() *Authorizer {
	return &Authorizer{}
}

// Authorize evaluates whether sub is permitted to perform action on res.
// Unknown subject kinds, unknown roles, and unknown actions always fail closed.
func (Authorizer) Authorize(sub Subject, action Action, res Resource) Decision {
	switch sub.Kind {
	case SubjectKindUser:
		return authorizeUser(sub, action, res)
	case SubjectKindAPIKey:
		return authorizeAPIKey(sub, action, res)
	default:
		return Decision{
			Allowed: false,
			Reason:  fmt.Sprintf("unsupported subject kind %q", sub.Kind),
		}
	}
}

func authorizeUser(sub Subject, action Action, res Resource) Decision {
	if !IsValidRole(sub.Role) {
		return Decision{
			Allowed: false,
			Reason:  fmt.Sprintf("unknown or invalid user role %q", sub.Role),
		}
	}

	switch action {
	case ActionEntryRead:
		return authorizeUserCapAndPostType(sub, CapEntryRead, res.PostType)
	case ActionEntryCreate:
		return authorizeUserCapAndPostType(sub, CapEntryCreate, res.PostType)
	case ActionEntryEdit:
		hasEditAll := RoleHasCapability(sub.Role, CapEntryEditAll)
		hasEditOwn := RoleHasCapability(sub.Role, CapEntryEditOwn)
		if !hasEditAll && !hasEditOwn {
			return Decision{
				Allowed: false,
				Reason:  fmt.Sprintf("role %q lacks required capability to edit entries", sub.Role),
			}
		}
		if res.PostType != "" && !UserAllowedPostType(sub.AllowedPostTypes, res.PostType) {
			return Decision{
				Allowed: false,
				Reason:  fmt.Sprintf("user is not permitted to access post type %q", res.PostType),
			}
		}
		if res.IsSingleton {
			if !hasEditAll {
				return Decision{
					Allowed: false,
					Reason:  fmt.Sprintf("role %q lacks %q required to edit singleton entries", sub.Role, CapEntryEditAll),
				}
			}
			return Decision{Allowed: true}
		}
		if !CanUserEditEntry(sub.Role, sub.ID, res.OwnerID) {
			return Decision{
				Allowed: false,
				Reason:  "writers may only edit entries they created",
			}
		}
		return Decision{Allowed: true}
	case ActionEntryPublish:
		return authorizeUserCapAndPostType(sub, CapEntryPublish, res.PostType)
	case ActionEntryDelete:
		return authorizeUserCapAndPostType(sub, CapEntryDelete, res.PostType)

	case ActionMediaRead:
		return authorizeUserCap(sub, CapMediaRead)
	case ActionMediaUpload:
		return authorizeUserCap(sub, CapMediaUpload)
	case ActionMediaDelete:
		return authorizeUserCap(sub, CapMediaDelete)

	case ActionSchemaRead:
		return authorizeUserCapAndPostType(sub, CapSchemaRead, res.PostType)
	case ActionSchemaManage:
		return authorizeUserCap(sub, CapSchemaManage)

	case ActionAPIKeyManage:
		return authorizeUserCap(sub, CapAPIKeyManage)
	case ActionUserManage:
		return authorizeUserCap(sub, CapUserManage)
	case ActionAuditRead:
		return authorizeUserCap(sub, CapAuditRead)
	case ActionSiteManage:
		return authorizeUserCap(sub, CapSiteManage)
	case ActionOrgManage:
		return authorizeUserCap(sub, CapOrgManage)

	case ActionDeliveryRead:
		return authorizeUserCapAndPostType(sub, CapEntryRead, res.PostType)
	case ActionSiteRead:
		return authorizeUserCapAndPostType(sub, CapSchemaRead, res.PostType)

	default:
		return Decision{
			Allowed: false,
			Reason:  fmt.Sprintf("unknown action %q", action),
		}
	}
}

func authorizeUserCap(sub Subject, capability string) Decision {
	if !RoleHasCapability(sub.Role, capability) {
		return Decision{
			Allowed: false,
			Reason:  fmt.Sprintf("role %q lacks required capability %q", sub.Role, capability),
		}
	}
	return Decision{Allowed: true}
}

func authorizeUserCapAndPostType(sub Subject, capability, postType string) Decision {
	if d := authorizeUserCap(sub, capability); !d.Allowed {
		return d
	}
	if postType != "" && !UserAllowedPostType(sub.AllowedPostTypes, postType) {
		return Decision{
			Allowed: false,
			Reason:  fmt.Sprintf("user is not permitted to access post type %q", postType),
		}
	}
	return Decision{Allowed: true}
}

type apiKeyActionRule struct {
	scope          string
	postTypeAccess string
}

var apiKeyActionRules = map[Action]apiKeyActionRule{
	ActionEntryRead:    {scope: ScopeEntriesRead, postTypeAccess: "read"},
	ActionEntryCreate:  {scope: ScopeEntriesWrite, postTypeAccess: "write"},
	ActionEntryEdit:    {scope: ScopeEntriesWrite, postTypeAccess: "write"},
	ActionEntryPublish: {scope: ScopeEntriesPublish, postTypeAccess: "write"},
	ActionEntryDelete:  {scope: ScopeEntriesDelete, postTypeAccess: "write"},

	ActionMediaRead:   {scope: ScopeMediaRead},
	ActionMediaUpload: {scope: ScopeMediaWrite},
	ActionMediaDelete: {scope: ScopeMediaDelete},

	ActionSchemaRead:   {scope: ScopeSchemaRead, postTypeAccess: "read"},
	ActionSchemaManage: {scope: ScopeSchemaWrite},

	ActionSiteRead:     {scope: ScopeSiteRead, postTypeAccess: "read"},
	ActionSiteManage:   {scope: ScopeSiteWrite},
	ActionDeliveryRead: {scope: ScopeDeliveryRead, postTypeAccess: "read"},
}

func authorizeAPIKey(sub Subject, action Action, res Resource) Decision {
	// Strict 3-plane isolation: API keys can NEVER perform Admin Plane human/org/key/audit management.
	switch action {
	case ActionAPIKeyManage, ActionUserManage, ActionAuditRead, ActionOrgManage:
		return Decision{
			Allowed: false,
			Reason:  fmt.Sprintf("api keys are not permitted to perform admin action %q", action),
		}
	}

	rule, ok := apiKeyActionRules[action]
	if !ok {
		return Decision{
			Allowed: false,
			Reason:  fmt.Sprintf("unknown action %q", action),
		}
	}

	if !APIKeyHasScope(sub.APIKeyPreset, sub.APIKeyScopes, rule.scope) {
		return Decision{
			Allowed: false,
			Reason:  fmt.Sprintf("api key lacks required scope %q", rule.scope),
		}
	}
	if rule.postTypeAccess != "" && res.PostType != "" {
		if !APIKeyAllowsPostType(sub.APIKeyAllowedPostTypes, res.PostType, rule.postTypeAccess) {
			return Decision{
				Allowed: false,
				Reason:  fmt.Sprintf("api key is not permitted %q access to post type %q", rule.postTypeAccess, res.PostType),
			}
		}
	}
	return Decision{Allowed: true}
}
