package validate

import (
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

// ValidationMode controls draft vs publish validation strictness (e.g. requiredOn, image requireAlt).
type ValidationMode string

const (
	ModeDraft   ValidationMode = "draft"
	ModePublish ValidationMode = "publish"
)

// BodyPatch operation constants.
const (
	PatchOpReplaceExact  = "replace_exact"
	PatchOpAppendAfter   = "append_after"
	PatchOpPrependBefore = "prepend_before"
)

// DefaultAllowedEmbedHosts is the default HTTPS host allowlist for <iframe> embeds.
var DefaultAllowedEmbedHosts = []string{
	"youtube.com",
	"www.youtube.com",
	"youtu.be",
	"player.vimeo.com",
	"open.spotify.com",
	"www.loom.com",
	"codepen.io",
	"datawrapper.dwcdn.net",
}

// defaultAllowedEmbedHostSet is the read-only map projection of DefaultAllowedEmbedHosts
// shared across CanonicalizeHTML calls when AllowedEmbedHosts is nil.
var defaultAllowedEmbedHostSet = map[string]bool{
	"youtube.com":           true,
	"www.youtube.com":       true,
	"youtu.be":              true,
	"player.vimeo.com":      true,
	"open.spotify.com":      true,
	"www.loom.com":          true,
	"codepen.io":            true,
	"datawrapper.dwcdn.net": true,
}

// HTMLWarning records a non-fatal modification performed during HTML sanitization.
type HTMLWarning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Tag     string `json:"tag,omitempty"`
	Attr    string `json:"attr,omitempty"`
}

// ExtractedReference represents a reference target discovered during entry or component validation.
type ExtractedReference struct {
	FieldPath       string   `json:"fieldPath"`
	TargetPostTypes []string `json:"targetPostTypes"`
	TargetID        string   `json:"targetId"`
	Integrity       string   `json:"integrity"`
}

// ExtractedMediaRef represents a media asset reference discovered during validation.
type ExtractedMediaRef struct {
	FieldPath   string                   `json:"fieldPath"`
	AssetID     string                   `json:"assetId"`
	Kind        string                   `json:"kind"`
	Constraints *schema.FieldConstraints `json:"constraints,omitempty"`
}

// HTMLOptions configures CanonicalizeHTML and ApplyBodyPatches.
type HTMLOptions struct {
	FieldPath            string
	FieldLabel           string
	FieldInstruction     string
	PostTypeSlug         string
	Constraints          schema.FieldConstraints
	Components           map[string]schema.Component
	Mode                 ValidationMode
	ActorKind            domain.ActorKind
	AllowedEmbedHosts    []string
	SkipWritePermissions bool

	cmsBlockDepth            int
	preservedProtectedBlocks map[string]int
}

// HTMLResult is the output of CanonicalizeHTML and ApplyBodyPatches.
type HTMLResult struct {
	CanonicalHTML       string
	Warnings            []HTMLWarning
	ExtractedAssetIDs   []string
	ExternalImageURLs   []string
	ExtractedReferences []ExtractedReference
	ExtractedMediaRefs  []ExtractedMediaRef
}

// HeadingOutline describes a single heading in a derived HTML outline.
type HeadingOutline struct {
	Level int    `json:"level"`
	ID    string `json:"id"`
	Text  string `json:"text"`
}

// HTMLProjection holds derived read-only projections of canonical HTML.
type HTMLProjection struct {
	PlainText          string           `json:"plainText"`
	WordCount          int              `json:"wordCount"`
	ReadingTimeMinutes int              `json:"readingTimeMinutes"`
	Headings           []HeadingOutline `json:"headings"`
}

// BodyPatch describes one targeted edit against an existing rich_html field value.
type BodyPatch struct {
	Op         string `json:"op"`
	OldHTML    string `json:"oldHtml,omitempty"`
	NewHTML    string `json:"newHtml,omitempty"`
	AnchorHTML string `json:"anchorHtml,omitempty"`
	InsertHTML string `json:"insertHtml,omitempty"`
}

// EntryValidationOptions configures full entry validation.
type EntryValidationOptions struct {
	PostType             schema.PostType
	Components           map[string]schema.Component
	Mode                 ValidationMode
	ActorKind            domain.ActorKind
	AllowedEmbedHosts    []string
	SkipWritePermissions bool
}

// MergePatchOptions configures partial update merging and validation.
type MergePatchOptions struct {
	Existing          map[string]any
	Patch             map[string]any
	ClearFields       []string
	BodyPatches       map[string][]BodyPatch
	NullClears        bool
	PostType          schema.PostType
	Components        map[string]schema.Component
	Mode              ValidationMode
	ActorKind         domain.ActorKind
	AllowedEmbedHosts []string
}

// ValidationResult holds the normalized entry data and extracted indexes.
type ValidationResult struct {
	NormalizedData    map[string]any
	Warnings          []HTMLWarning
	References        []ExtractedReference
	MediaRefs         []ExtractedMediaRef
	ExternalImageURLs map[string][]string
}

func isAgentActor(kind domain.ActorKind) bool {
	return kind == domain.ActorKindAPIKey || kind == domain.ActorKindMCP
}

func effectiveMode(m ValidationMode) ValidationMode {
	if m == ModeDraft {
		return ModeDraft
	}
	return ModePublish
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}
