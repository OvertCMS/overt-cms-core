package schema

import (
	"encoding/json"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

// FieldType is the closed 19-member set of canonical OvertCMS field types.
type FieldType string

const (
	FieldTypeString    FieldType = "string"
	FieldTypeText      FieldType = "text"
	FieldTypeSlug      FieldType = "slug"
	FieldTypeRichHTML  FieldType = "rich_html"
	FieldTypeNumber    FieldType = "number"
	FieldTypeBoolean   FieldType = "boolean"
	FieldTypeDate      FieldType = "date"
	FieldTypeDateTime  FieldType = "datetime"
	FieldTypeTime      FieldType = "time"
	FieldTypeURL       FieldType = "url"
	FieldTypeSelect    FieldType = "select"
	FieldTypeReference FieldType = "reference"
	FieldTypeImage     FieldType = "image"
	FieldTypeAudio     FieldType = "audio"
	FieldTypeVideo     FieldType = "video"
	FieldTypeFile      FieldType = "file"
	FieldTypeObject    FieldType = "object"
	FieldTypeList      FieldType = "list"
	FieldTypeJSON      FieldType = "json"
)

const (
	RequiredOnDraft   = "draft"
	RequiredOnPublish = "publish"

	LengthUnitGraphemes = "graphemes"
	LengthUnitUTF16     = "utf16"

	StringFormatPlain = "plain"
	StringFormatEmail = "email"
	StringFormatColor = "color"

	StrictnessStrict   = "strict"
	StrictnessSanitize = "sanitize"

	IntegrityStrong = "strong"
	IntegrityWeak   = "weak"

	PostTypeKindCollection = "collection"
	PostTypeKindSingleton  = "singleton"

	MaxFieldInstructionRunes     = 2000
	MaxFieldDescriptionRunes     = 500
	MaxComponentInstructionRunes = 2000
	MaxPostTypeInstructionRunes  = 4000

	MaxPostTypeNestingDepth  = 4
	MaxComponentNestingDepth = 2
	MaxCMSBlockDepth         = 16
	MaxComponentsPerSite     = 256
	MaxFieldsPerDefinition   = 256
)

var allFieldTypes = []FieldType{
	FieldTypeString,
	FieldTypeText,
	FieldTypeSlug,
	FieldTypeRichHTML,
	FieldTypeNumber,
	FieldTypeBoolean,
	FieldTypeDate,
	FieldTypeDateTime,
	FieldTypeTime,
	FieldTypeURL,
	FieldTypeSelect,
	FieldTypeReference,
	FieldTypeImage,
	FieldTypeAudio,
	FieldTypeVideo,
	FieldTypeFile,
	FieldTypeObject,
	FieldTypeList,
	FieldTypeJSON,
}

var validFieldTypeSet = func() map[FieldType]struct{} {
	m := make(map[FieldType]struct{}, len(allFieldTypes))
	for _, ft := range allFieldTypes {
		m[ft] = struct{}{}
	}
	return m
}()

// AllFieldTypes returns a copy of all 19 canonical FieldType values.
func AllFieldTypes() []FieldType {
	out := make([]FieldType, len(allFieldTypes))
	copy(out, allFieldTypes)
	return out
}

// IsValidFieldType reports whether ft is one of the 19 closed FieldType values.
func IsValidFieldType(ft FieldType) bool {
	_, ok := validFieldTypeSet[ft]
	return ok
}

// BoolPtr returns a pointer to b.
func BoolPtr(b bool) *bool {
	return &b
}

// IntPtr returns a pointer to n.
func IntPtr(n int) *int {
	return &n
}

// Int64Ptr returns a pointer to n.
func Int64Ptr(n int64) *int64 {
	return &n
}

// Float64Ptr returns a pointer to f.
func Float64Ptr(f float64) *float64 {
	return &f
}

// FieldUI holds purely cosmetic authoring UI hints. Excluded from schema fingerprints.
type FieldUI struct {
	Group       string `json:"group,omitempty"`
	Order       int    `json:"order,omitempty"`
	Placeholder string `json:"placeholder,omitempty"`
	Width       string `json:"width,omitempty"`
}

// SelectOption defines one allowed value for a select field.
type SelectOption struct {
	Value       string `json:"value"`
	Label       string `json:"label"`
	Instruction string `json:"instruction,omitempty"`
}

// ListVariant defines a discriminated union branch in a list field.
type ListVariant struct {
	Type         string            `json:"type"`
	ComponentRef string            `json:"componentRef,omitempty"`
	Label        string            `json:"label,omitempty"`
	Instruction  string            `json:"instruction,omitempty"`
	Fields       []FieldDefinition `json:"fields,omitempty"`
}

// ListItemSpec describes the element schema of a list field.
type ListItemSpec struct {
	Type         FieldType         `json:"type,omitempty"`
	ComponentRef string            `json:"componentRef,omitempty"`
	Fields       []FieldDefinition `json:"fields,omitempty"`
	Constraints  *FieldConstraints `json:"constraints,omitempty"`
	Variants     []ListVariant     `json:"variants,omitempty"`
}

// FieldConstraints holds typed validation and structural constraints covering all 19 field types.
type FieldConstraints struct {
	// String / Text / Slug
	MinLength    *int   `json:"minLength,omitempty"`
	MaxLength    *int   `json:"maxLength,omitempty"`
	LengthUnit   string `json:"lengthUnit,omitempty"`
	Format       string `json:"format,omitempty"`
	Pattern      string `json:"pattern,omitempty"`
	Trim         bool   `json:"trim,omitempty"`
	MaxLines     *int   `json:"maxLines,omitempty"`
	DisallowHTML bool   `json:"disallowHtml,omitempty"`

	// RichHTML
	MinWords          *int     `json:"minWords,omitempty"`
	MaxWords          *int     `json:"maxWords,omitempty"`
	MaxBytes          *int64   `json:"maxBytes,omitempty"`
	AllowedBlocks     []string `json:"allowedBlocks,omitempty"`
	AllowedMarks      []string `json:"allowedMarks,omitempty"`
	AllowedComponents []string `json:"allowedComponents,omitempty"`
	DisallowH1        bool     `json:"disallowH1,omitempty"`
	AllowInlineMedia  *bool    `json:"allowInlineMedia,omitempty"`
	AllowEmbeds       *bool    `json:"allowEmbeds,omitempty"`
	AllowChecklists   *bool    `json:"allowChecklists,omitempty"`
	Strictness        string   `json:"strictness,omitempty"`

	// Number
	Integer   bool     `json:"integer,omitempty"`
	Min       *float64 `json:"min,omitempty"`
	Max       *float64 `json:"max,omitempty"`
	Step      *float64 `json:"step,omitempty"`
	Precision *int     `json:"precision,omitempty"`

	// Date / DateTime / Time
	MinDate     string `json:"minDate,omitempty"`
	MaxDate     string `json:"maxDate,omitempty"`
	MinDateTime string `json:"minDateTime,omitempty"`
	MaxDateTime string `json:"maxDateTime,omitempty"`
	MinTime     string `json:"minTime,omitempty"`
	MaxTime     string `json:"maxTime,omitempty"`

	// URL
	AllowedSchemes []string `json:"allowedSchemes,omitempty"`
	AllowedHosts   []string `json:"allowedHosts,omitempty"`
	AllowRelative  bool     `json:"allowRelative,omitempty"`

	// Select
	Multiple    bool           `json:"multiple,omitempty"`
	MinItems    *int           `json:"minItems,omitempty"`
	MaxItems    *int           `json:"maxItems,omitempty"`
	Options     []SelectOption `json:"options,omitempty"`
	AllowCustom bool           `json:"allowCustom,omitempty"`

	// Reference
	Targets   []string `json:"targets,omitempty"`
	Integrity string   `json:"integrity,omitempty"`

	// Media (image / audio / video / file)
	RequireAlt       *bool    `json:"requireAlt,omitempty"`
	AllowedMimeTypes []string `json:"allowedMimeTypes,omitempty"`
	MinWidth         *int     `json:"minWidth,omitempty"`
	MinHeight        *int     `json:"minHeight,omitempty"`
	AspectRatio      string   `json:"aspectRatio,omitempty"`
	MaxDurationMs    *int64   `json:"maxDurationMs,omitempty"`

	// Object
	ComponentRef string            `json:"componentRef,omitempty"`
	Fields       []FieldDefinition `json:"fields,omitempty"`

	// List
	UniqueItems bool          `json:"uniqueItems,omitempty"`
	Of          *ListItemSpec `json:"of,omitempty"`

	// JSON
	JSONSchema json.RawMessage `json:"jsonSchema,omitempty"`
}

// FieldDefinition defines one typed field inside a PostType, Component, Object, or List.
type FieldDefinition struct {
	FieldID        string           `json:"fieldId"`
	Key            string           `json:"key"`
	Label          string           `json:"label"`
	Type           FieldType        `json:"type"`
	Instruction    string           `json:"instruction,omitempty"`
	Description    string           `json:"description,omitempty"`
	Required       bool             `json:"required"`
	RequiredOn     string           `json:"requiredOn"`
	Writable       *bool            `json:"writable"`
	ReadOnly       bool             `json:"readOnly"`
	AIWritable     *bool            `json:"aiWritable"`
	Filterable     bool             `json:"filterable"`
	Sortable       bool             `json:"sortable"`
	Unique         bool             `json:"unique"`
	Localized      bool             `json:"localized"`
	Deprecated     bool             `json:"deprecated"`
	ReplacedBy     string           `json:"replacedBy,omitempty"`
	DefaultValue   any              `json:"defaultValue,omitempty"`
	Constraints    FieldConstraints `json:"constraints,omitempty"`
	UI             *FieldUI         `json:"ui,omitempty"`
	SearchEndpoint string           `json:"searchEndpoint,omitempty"`
}

// IsWritable returns the effective Writable flag (defaults to true when unset).
func (f FieldDefinition) IsWritable() bool {
	if f.Writable == nil {
		return true
	}
	return *f.Writable
}

// IsAIWritable returns the effective AIWritable flag (defaults to true when unset).
func (f FieldDefinition) IsAIWritable() bool {
	if f.AIWritable == nil {
		return true
	}
	return *f.AIWritable
}

// EffectiveRequiredOn returns RequiredOn defaulting to "publish".
func (f FieldDefinition) EffectiveRequiredOn() string {
	if f.RequiredOn == "" {
		return RequiredOnPublish
	}
	return f.RequiredOn
}

// EffectiveLengthUnit returns LengthUnit defaulting to "graphemes".
func (c FieldConstraints) EffectiveLengthUnit() string {
	if c.LengthUnit == "" {
		return LengthUnitGraphemes
	}
	return c.LengthUnit
}

// EffectiveStrictness returns Strictness defaulting to "strict".
func (c FieldConstraints) EffectiveStrictness() string {
	if c.Strictness == "" {
		return StrictnessStrict
	}
	return c.Strictness
}

// EffectiveIntegrity returns Integrity defaulting to "strong".
func (c FieldConstraints) EffectiveIntegrity() string {
	if c.Integrity == "" {
		return IntegrityStrong
	}
	return c.Integrity
}

// EffectiveRequireAlt returns RequireAlt defaulting to true for image fields.
func (c FieldConstraints) EffectiveRequireAlt(ft FieldType) bool {
	if c.RequireAlt != nil {
		return *c.RequireAlt
	}
	return ft == FieldTypeImage
}

// EffectiveFormat returns Format defaulting to "plain".
func (c FieldConstraints) EffectiveFormat() string {
	if c.Format == "" {
		return StringFormatPlain
	}
	return c.Format
}

// Normalize populates canonical defaults on the field and any nested fields.
func (f *FieldDefinition) Normalize() {
	if f.RequiredOn == "" {
		f.RequiredOn = RequiredOnPublish
	}
	if f.Writable == nil {
		f.Writable = BoolPtr(true)
	}
	if f.AIWritable == nil {
		f.AIWritable = BoolPtr(true)
	}
	normalizeConstraints(f.Type, &f.Constraints)
}

func normalizeConstraints(ft FieldType, c *FieldConstraints) {
	switch ft {
	case FieldTypeString, FieldTypeText, FieldTypeSlug:
		if c.LengthUnit == "" {
			c.LengthUnit = LengthUnitGraphemes
		}
	case FieldTypeRichHTML:
		if c.Strictness == "" {
			c.Strictness = StrictnessStrict
		}
	case FieldTypeReference:
		if c.Integrity == "" {
			c.Integrity = IntegrityStrong
		}
	case FieldTypeImage:
		if c.RequireAlt == nil {
			c.RequireAlt = BoolPtr(true)
		}
	case FieldTypeObject:
		for i := range c.Fields {
			c.Fields[i].Normalize()
		}
	case FieldTypeList:
		if c.Of != nil {
			normalizeListItemSpec(c.Of)
		}
	}
}

func normalizeListItemSpec(spec *ListItemSpec) {
	if spec == nil {
		return
	}
	for i := range spec.Fields {
		spec.Fields[i].Normalize()
	}
	for i := range spec.Variants {
		for j := range spec.Variants[i].Fields {
			spec.Variants[i].Fields[j].Normalize()
		}
	}
	if spec.Constraints != nil {
		effType := spec.Type
		if effType == "" {
			if spec.Constraints.ComponentRef != "" || len(spec.Constraints.Fields) > 0 {
				effType = FieldTypeObject
			} else if spec.Constraints.Of != nil {
				effType = FieldTypeList
			}
		}
		if effType != "" {
			normalizeConstraints(effType, spec.Constraints)
		}
	}
}

// Component is a reusable named field-group schema usable in objects, lists, and rich_html.
type Component struct {
	ID                string            `json:"id"`
	SiteID            string            `json:"siteId"`
	Slug              string            `json:"slug"`
	Label             string            `json:"label"`
	Instruction       string            `json:"instruction"`
	AIWritable        *bool             `json:"aiWritable"`
	Fields            []FieldDefinition `json:"fields"`
	SchemaVersion     int               `json:"schemaVersion"`
	SchemaFingerprint string            `json:"schemaFingerprint"`
	CreatedAt         time.Time         `json:"createdAt"`
	UpdatedAt         time.Time         `json:"updatedAt"`
}

// IsAIWritable returns the effective Component AIWritable flag (defaults to true).
func (c Component) IsAIWritable() bool {
	if c.AIWritable == nil {
		return true
	}
	return *c.AIWritable
}

// Normalize ensures non-nil slices and canonical defaults on a Component.
func (c *Component) Normalize() {
	if c.AIWritable == nil {
		c.AIWritable = BoolPtr(true)
	}
	if c.Fields == nil {
		c.Fields = []FieldDefinition{}
	}
	for i := range c.Fields {
		c.Fields[i].Normalize()
	}
}

// PostTypeCapabilities controls lifecycle and localization operations allowed on a PostType.
type PostTypeCapabilities struct {
	Draft    bool `json:"draft"`
	Publish  bool `json:"publish"`
	Schedule bool `json:"schedule"`
	Delete   bool `json:"delete"`
	Localize bool `json:"localize"`
}

// DefaultCapabilities returns the standard capabilities for a new PostType.
func DefaultCapabilities() PostTypeCapabilities {
	return PostTypeCapabilities{
		Draft:    true,
		Publish:  true,
		Schedule: true,
		Delete:   true,
		Localize: false,
	}
}

// PostType defines a collection or singleton content schema for a site.
type PostType struct {
	ID                string               `json:"id"`
	SiteID            string               `json:"siteId"`
	Slug              string               `json:"slug"`
	SingularName      string               `json:"singularName"`
	PluralName        string               `json:"pluralName"`
	Kind              string               `json:"kind"`
	Instruction       string               `json:"instruction"`
	Capabilities      PostTypeCapabilities `json:"capabilities"`
	URLTemplate       string               `json:"urlTemplate"`
	DisplayField      string               `json:"displayField"`
	SlugSourceField   string               `json:"slugSourceField"`
	Fields            []FieldDefinition    `json:"fields"`
	SchemaVersion     int                  `json:"schemaVersion"`
	SchemaFingerprint string               `json:"schemaFingerprint"`
	CreatedAt         time.Time            `json:"createdAt"`
	UpdatedAt         time.Time            `json:"updatedAt"`
}

// EffectiveKind returns Kind defaulting to "collection".
func (p PostType) EffectiveKind() string {
	if p.Kind == "" {
		return PostTypeKindCollection
	}
	return p.Kind
}

// Normalize ensures non-nil slices and canonical defaults on a PostType.
func (p *PostType) Normalize() {
	if p.Kind == "" {
		p.Kind = PostTypeKindCollection
	}
	if p.Fields == nil {
		p.Fields = []FieldDefinition{}
	}
	for i := range p.Fields {
		p.Fields[i].Normalize()
	}
}

// PostTypeSchemaVersion stores an immutable historical snapshot of a PostType schema.
type PostTypeSchemaVersion struct {
	ID                string          `json:"id"`
	PostTypeID        string          `json:"postTypeId"`
	SiteID            string          `json:"siteId"`
	Version           int             `json:"version"`
	SchemaFingerprint string          `json:"schemaFingerprint"`
	Snapshot          json.RawMessage `json:"snapshot"`
	CreatedAt         time.Time       `json:"createdAt"`
}

// SiteSchemaVersion stores an immutable historical snapshot of a site's entire schema contract.
type SiteSchemaVersion struct {
	ID                string          `json:"id"`
	SiteID            string          `json:"siteId"`
	Version           int             `json:"version"`
	SchemaFingerprint string          `json:"schemaFingerprint"`
	Snapshot          json.RawMessage `json:"snapshot"`
	CreatedAt         time.Time       `json:"createdAt"`
}

// AssignFieldIDs assigns immutable UUIDv7 FieldIDs to fields.
// Existing fields matched by FieldID (if present in existing) or by Key preserve their FieldID.
// Any newly added field without an existing FieldID receives a fresh domain.NewID().
func AssignFieldIDs(fields []FieldDefinition, existing []FieldDefinition) {
	byID := make(map[string]FieldDefinition, len(existing))
	byKey := make(map[string]FieldDefinition, len(existing))
	for _, ef := range existing {
		if ef.FieldID != "" {
			byID[ef.FieldID] = ef
		}
		if ef.Key != "" {
			byKey[ef.Key] = ef
		}
	}

	for i := range fields {
		f := &fields[i]
		var prev *FieldDefinition
		if f.FieldID != "" {
			if match, ok := byID[f.FieldID]; ok {
				prev = &match
			}
		}
		if prev == nil && f.Key != "" {
			if match, ok := byKey[f.Key]; ok {
				prev = &match
				f.FieldID = match.FieldID
			}
		}
		if f.FieldID == "" {
			f.FieldID = domain.NewID()
		}

		// Recurse into nested object fields.
		if len(f.Constraints.Fields) > 0 {
			var prevNested []FieldDefinition
			if prev != nil {
				prevNested = prev.Constraints.Fields
			}
			AssignFieldIDs(f.Constraints.Fields, prevNested)
		}

		// Recurse into nested list item fields, variants, and constraints.
		if f.Constraints.Of != nil {
			var prevOf *ListItemSpec
			if prev != nil {
				prevOf = prev.Constraints.Of
			}
			assignListItemFieldIDs(f.Constraints.Of, prevOf)
		}
	}
}

func assignListItemFieldIDs(spec, prev *ListItemSpec) {
	if spec == nil {
		return
	}
	if len(spec.Fields) > 0 {
		var prevFields []FieldDefinition
		if prev != nil {
			prevFields = prev.Fields
		}
		AssignFieldIDs(spec.Fields, prevFields)
	}
	if len(spec.Variants) > 0 {
		prevVariants := make(map[string]ListVariant)
		if prev != nil {
			for _, pv := range prev.Variants {
				prevVariants[pv.Type] = pv
			}
		}
		for vi := range spec.Variants {
			v := &spec.Variants[vi]
			if len(v.Fields) > 0 {
				var pvFields []FieldDefinition
				if pv, ok := prevVariants[v.Type]; ok {
					pvFields = pv.Fields
				}
				AssignFieldIDs(v.Fields, pvFields)
			}
		}
	}
	if spec.Constraints != nil {
		var prevConstraints *FieldConstraints
		if prev != nil {
			prevConstraints = prev.Constraints
		}
		if len(spec.Constraints.Fields) > 0 {
			var prevFields []FieldDefinition
			if prevConstraints != nil {
				prevFields = prevConstraints.Fields
			}
			AssignFieldIDs(spec.Constraints.Fields, prevFields)
		}
		if spec.Constraints.Of != nil {
			var prevOf *ListItemSpec
			if prevConstraints != nil {
				prevOf = prevConstraints.Of
			}
			assignListItemFieldIDs(spec.Constraints.Of, prevOf)
		}
	}
}
