package auth

import "strings"

// Built-in 5-Role RBAC role constants for human users on the Admin Plane.
const (
	RoleOwner  = "owner"
	RoleAdmin  = "admin"
	RoleEditor = "editor"
	RoleWriter = "writer"
	RoleViewer = "viewer"
)

// Explicit capability constants enforced across Admin Plane handlers and Core services.
const (
	CapEntryRead    = "entry:read"
	CapEntryCreate  = "entry:create"
	CapEntryEditOwn = "entry:edit_own"
	CapEntryEditAll = "entry:edit_all"
	CapEntryPublish = "entry:publish"
	CapEntryDelete  = "entry:delete"

	CapMediaRead   = "media:read"
	CapMediaUpload = "media:upload"
	CapMediaDelete = "media:delete"

	CapSchemaRead   = "schema:read"
	CapSchemaManage = "schema:manage"

	CapFormRead             = "form:read"
	CapFormManage           = "form:manage"
	CapFormSubmissionRead   = "form_submission:read"
	CapFormSubmissionManage = "form_submission:manage"

	CapAPIKeyManage = "api_key:manage"
	CapUserManage   = "user:manage"
	CapAuditRead    = "audit:read"
	CapSiteManage   = "site:manage"
	CapOrgManage    = "org:manage"
)

// API Key Preset constants for programmatic access on Agent and Delivery planes.
const (
	PresetPublicRead     = "public_read"
	PresetAgentDrafter   = "agent_drafter"
	PresetAgentPublisher = "agent_publisher"
	PresetSchemaAdmin    = "schema_admin"
)

// API Key Scope constants.
const (
	ScopeDeliveryRead        = "delivery:read"
	ScopeSchemaRead          = "schema:read"
	ScopeSchemaWrite         = "schema:write"
	ScopeSiteRead            = "site:read"
	ScopeSiteWrite           = "site:write"
	ScopeEntriesRead         = "entries:read"
	ScopeEntriesWrite        = "entries:write"
	ScopeEntriesPublish      = "entries:publish"
	ScopeEntriesDelete       = "entries:delete"
	ScopeMediaRead           = "media:read"
	ScopeMediaWrite          = "media:write"
	ScopeMediaDelete         = "media:delete"
	ScopeFormsRead           = "forms:read"
	ScopeFormsWrite          = "forms:write"
	ScopeFormsSubmit         = "forms:submit"
	ScopeFormSubmissionsRead = "form_submissions:read"
)

var roleCapabilities = map[string]map[string]bool{
	RoleOwner: {
		CapEntryRead:            true,
		CapEntryCreate:          true,
		CapEntryEditOwn:         true,
		CapEntryEditAll:         true,
		CapEntryPublish:         true,
		CapEntryDelete:          true,
		CapMediaRead:            true,
		CapMediaUpload:          true,
		CapMediaDelete:          true,
		CapSchemaRead:           true,
		CapSchemaManage:         true,
		CapFormRead:             true,
		CapFormManage:           true,
		CapFormSubmissionRead:   true,
		CapFormSubmissionManage: true,
		CapAPIKeyManage:         true,
		CapUserManage:           true,
		CapAuditRead:            true,
		CapSiteManage:           true,
		CapOrgManage:            true,
	},
	RoleAdmin: {
		CapEntryRead:            true,
		CapEntryCreate:          true,
		CapEntryEditOwn:         true,
		CapEntryEditAll:         true,
		CapEntryPublish:         true,
		CapEntryDelete:          true,
		CapMediaRead:            true,
		CapMediaUpload:          true,
		CapMediaDelete:          true,
		CapSchemaRead:           true,
		CapSchemaManage:         true,
		CapFormRead:             true,
		CapFormManage:           true,
		CapFormSubmissionRead:   true,
		CapFormSubmissionManage: true,
		CapAPIKeyManage:         true,
		CapUserManage:           true,
		CapAuditRead:            true,
		CapSiteManage:           true,
	},
	RoleEditor: {
		CapEntryRead:            true,
		CapEntryCreate:          true,
		CapEntryEditOwn:         true,
		CapEntryEditAll:         true,
		CapEntryPublish:         true,
		CapEntryDelete:          true,
		CapMediaRead:            true,
		CapMediaUpload:          true,
		CapMediaDelete:          true,
		CapSchemaRead:           true,
		CapFormRead:             true,
		CapFormSubmissionRead:   true,
		CapFormSubmissionManage: true,
	},
	RoleWriter: {
		CapEntryRead:          true,
		CapEntryCreate:        true,
		CapEntryEditOwn:       true,
		CapMediaRead:          true,
		CapMediaUpload:        true,
		CapSchemaRead:         true,
		CapFormRead:           true,
		CapFormSubmissionRead: true,
	},
	RoleViewer: {
		CapEntryRead:          true,
		CapMediaRead:          true,
		CapSchemaRead:         true,
		CapFormRead:           true,
		CapFormSubmissionRead: true,
	},
}

var presetScopeMap = map[string][]string{
	PresetPublicRead: {
		ScopeDeliveryRead,
		ScopeSchemaRead,
		ScopeSiteRead,
		ScopeEntriesRead,
		ScopeMediaRead,
	},
	PresetAgentDrafter: {
		ScopeDeliveryRead,
		ScopeSchemaRead,
		ScopeSiteRead,
		ScopeEntriesRead,
		ScopeEntriesWrite,
		ScopeMediaRead,
		ScopeMediaWrite,
		ScopeFormsRead,
		ScopeFormsSubmit,
	},
	PresetAgentPublisher: {
		ScopeDeliveryRead,
		ScopeSchemaRead,
		ScopeSiteRead,
		ScopeEntriesRead,
		ScopeEntriesWrite,
		ScopeEntriesPublish,
		ScopeEntriesDelete,
		ScopeMediaRead,
		ScopeMediaWrite,
		ScopeMediaDelete,
		ScopeFormsRead,
		ScopeFormsSubmit,
	},
	PresetSchemaAdmin: {
		ScopeDeliveryRead,
		ScopeSchemaRead,
		ScopeSchemaWrite,
		ScopeSiteRead,
		ScopeSiteWrite,
		ScopeEntriesRead,
		ScopeEntriesWrite,
		ScopeEntriesPublish,
		ScopeEntriesDelete,
		ScopeMediaRead,
		ScopeMediaWrite,
		ScopeMediaDelete,
		ScopeFormsRead,
		ScopeFormsWrite,
		ScopeFormsSubmit,
		ScopeFormSubmissionsRead,
	},
}

// IsValidRole reports whether role is one of the 5 built-in RBAC roles.
func IsValidRole(role string) bool {
	_, ok := roleCapabilities[role]
	return ok
}

// RoleHasCapability reports whether the given role grants capability.
func RoleHasCapability(role, capability string) bool {
	caps, ok := roleCapabilities[role]
	if !ok {
		return false
	}
	return caps[capability]
}

// RoleRequiresMFAUnderPolicy reports whether an organization's MFA policy requires
// MFA enrollment for the given user role.
func RoleRequiresMFAUnderPolicy(policy, role string) bool {
	switch policy {
	case "required_for_all":
		return true
	case "required_for_publishers_and_admins":
		return role == RoleOwner || role == RoleAdmin || role == RoleEditor
	default:
		return false
	}
}

// UserAllowedPostType checks whether a human user with allowedPostTypes may access postType.
// An empty allowedPostTypes slice or an explicit "*" grants access to all post types.
func UserAllowedPostType(allowedPostTypes []string, postType string) bool {
	if len(allowedPostTypes) == 0 {
		return true
	}
	for _, pt := range allowedPostTypes {
		if pt == "*" || pt == postType {
			return true
		}
	}
	return false
}

// CanUserEditEntry enforces writer ownership: roles with CapEntryEditAll may edit any
// entry, while writers (CapEntryEditOwn only) may edit only entries they created.
func CanUserEditEntry(role, userID, entryCreatedByID string) bool {
	if RoleHasCapability(role, CapEntryEditAll) {
		return true
	}
	if RoleHasCapability(role, CapEntryEditOwn) {
		return userID != "" && userID == entryCreatedByID
	}
	return false
}

// PresetScopes returns a copy of the canonical scope list for preset.
func PresetScopes(preset string) ([]string, bool) {
	list, ok := presetScopeMap[preset]
	if !ok {
		return nil, false
	}
	out := make([]string, len(list))
	copy(out, list)
	return out, true
}

// IsValidPreset reports whether preset is a recognized API key preset.
func IsValidPreset(preset string) bool {
	_, ok := presetScopeMap[preset]
	return ok
}

var validAPIKeyScopes = map[string]bool{
	ScopeDeliveryRead:        true,
	ScopeSchemaRead:          true,
	ScopeSchemaWrite:         true,
	ScopeSiteRead:            true,
	ScopeSiteWrite:           true,
	ScopeEntriesRead:         true,
	ScopeEntriesWrite:        true,
	ScopeEntriesPublish:      true,
	ScopeEntriesDelete:       true,
	ScopeMediaRead:           true,
	ScopeMediaWrite:          true,
	ScopeMediaDelete:         true,
	ScopeFormsRead:           true,
	ScopeFormsWrite:          true,
	ScopeFormsSubmit:         true,
	ScopeFormSubmissionsRead: true,
}

// IsValidAPIKeyScope reports whether scope is one of the canonical API key scopes.
func IsValidAPIKeyScope(scope string) bool {
	return validAPIKeyScopes[scope]
}

// PresetContainsScope reports whether preset grants scope.
func PresetContainsScope(preset, scope string) bool {
	req := strings.TrimSpace(scope)
	if req == "" {
		return false
	}
	presetScopes, ok := presetScopeMap[strings.TrimSpace(preset)]
	if !ok {
		return false
	}
	for _, s := range presetScopes {
		if strings.TrimSpace(s) == req {
			return true
		}
	}
	return false
}

// APIKeyHasScope reports whether an API key (via its explicit scopes or preset)
// possesses requiredScope. If scopes is non-empty, only explicit non-blank entries
// are honored (failing closed on blank-only slices rather than falling back to preset).
func APIKeyHasScope(preset string, scopes []string, requiredScope string) bool {
	req := strings.TrimSpace(requiredScope)
	if req == "" {
		return false
	}
	if len(scopes) > 0 {
		for _, s := range scopes {
			trimmed := strings.TrimSpace(s)
			if trimmed == "" {
				continue
			}
			if trimmed == req || trimmed == "*" {
				return true
			}
		}
		return false
	}
	return PresetContainsScope(preset, req)
}

// APIKeyAllowsPostType verifies per-post-type access ("read" or "write") against
// the key's allowedPostTypes map (e.g. {"posts": "write", "authors": "read"} or {"*": "write"}).
// An empty map allows all post types.
func APIKeyAllowsPostType(allowed map[string]string, postType, access string) bool {
	if len(allowed) == 0 {
		return true
	}
	level, ok := allowed[postType]
	if !ok {
		level, ok = allowed["*"]
	}
	if !ok {
		return false
	}
	switch access {
	case "read":
		return level == "read" || level == "write"
	case "write":
		return level == "write"
	default:
		return false
	}
}
