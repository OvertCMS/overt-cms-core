// Package entryapi implements the entry, lifecycle, version, reference-option, preview-token
// and singleton HTTP handlers shared by the Admin and Agent planes.
//
// Both planes expose the same entry operations over the same core.Engine; they differ only in
// how a caller is identified and authorized (human roles vs. scoped API keys) and in a few
// plane-specific options (e.g. Admin-only force/permanent deletes, Agent-only kill switch and
// daily write caps). Those differences are expressed through Policy, so each handler body is
// written exactly once and the planes stay thin protocol/security adapters.
package entryapi

import (
	"net/http"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

// Policy supplies the plane-specific identity and authorization decisions used by the shared
// entry handlers. Every Authorize* hook returns a domain error (written verbatim to the client)
// or nil. Hooks are invoked at fixed points in each handler's flow; see the handler docs.
type Policy interface {
	// SiteSlug resolves the target site for r.
	SiteSlug(r *http.Request) string
	// Actor resolves the audit actor for r.
	Actor(r *http.Request) domain.Actor
	// CanPublish reports whether the caller may perform publish-class mutations. When false,
	// handlers set DisallowPublishMutations so core rejects publish side effects.
	CanPublish(r *http.Request) bool

	// AuthorizeRead gates list/get/versions/reference-options/singleton reads of postType.
	AuthorizeRead(r *http.Request, postType string) error
	// ReferenceTargetFilter optionally restricts which target post types reference-option
	// search may return (nil means unrestricted).
	ReferenceTargetFilter(r *http.Request) func(postType string) bool

	// AuthorizePreviewToken gates minting a draft preview token for an entry of postType.
	AuthorizePreviewToken(r *http.Request, postType string) error

	// AuthorizeCreate runs before the create body is decoded.
	AuthorizeCreate(r *http.Request, postType string) error
	// AuthorizeCreateInput runs after decoding and dryRun parsing; it may adjust input.
	AuthorizeCreateInput(r *http.Request, input *core.CreateEntryInput) error

	// AuthorizeBatch runs before the batch body is decoded.
	AuthorizeBatch(r *http.Request, postType string) error
	// AuthorizeBatchInput runs after decoding; it may adjust input.
	AuthorizeBatchInput(r *http.Request, siteSlug, postType string, input *core.BatchEntriesInput) error

	// AuthorizeEdit runs first on update and restore. It may return the already-resolved target
	// entry (when authorization itself requires loading it); when it returns nil, the handler
	// resolves the entry itself.
	AuthorizeEdit(r *http.Request, siteSlug, postType, idOrSlug, locale string) (*domain.Entry, error)
	// AuthorizeUpdateInput runs after decoding an update against the resolved entry.
	AuthorizeUpdateInput(r *http.Request, existing *domain.Entry, input *core.UpdateEntryInput) error
	// AuthorizeRestore runs after the restore target is resolved and before the body is decoded.
	AuthorizeRestore(r *http.Request, existing *domain.Entry) error

	// AuthorizeTrash runs before the trash body is decoded.
	AuthorizeTrash(r *http.Request, postType string) error
	// AllowForceAndPurge reports whether ?force=true and ?permanent=true are honored on DELETE.
	AllowForceAndPurge() bool
	// AuthorizeTrashInput runs after all trash inputs are parsed; it may adjust input.
	AuthorizeTrashInput(r *http.Request, input *core.TrashEntryInput) error

	// AuthorizeTransition gates publish, schedule, unpublish and archive.
	AuthorizeTransition(r *http.Request, postType string) error

	// AuthorizeVersionRestore runs first on version restore. Like AuthorizeEdit it may return the
	// resolved entry; when nil, the raw path id is passed to core.
	AuthorizeVersionRestore(r *http.Request, siteSlug, postType, id, locale string) (*domain.Entry, error)
	// PrepareVersionRestoreInput runs after decoding a version-restore body.
	PrepareVersionRestoreInput(r *http.Request, input *core.RestoreEntryInput)

	// AuthorizeSingletonUpdate runs before the singleton update body is decoded.
	AuthorizeSingletonUpdate(r *http.Request, slug string) error
}
