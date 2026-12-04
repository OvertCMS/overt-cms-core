package schemasync

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

const (
	// FormatName identifies declarative OvertCMS schema files.
	FormatName = "overtcms-schema"
	// FormatVersion is the canonical version of the declarative schema file format.
	FormatVersion = 1
)

// SchemaFile is the Git-friendly declarative representation of a site's content model.
// Its top-level site/components/postTypes keys intentionally mirror core.SiteSchemaContract
// so `overtcms codegen --from-file schema.json` works directly on pulled schema files.
type SchemaFile struct {
	Format        string          `json:"format"`
	FormatVersion int             `json:"formatVersion"`
	Site          *SiteSpec       `json:"site,omitempty"`
	Components    []ComponentSpec `json:"components"`
	PostTypes     []PostTypeSpec  `json:"postTypes"`
}

// OptionalString distinguishes an omitted JSON field from an explicit null or string value.
type OptionalString struct {
	Set   bool
	Null  bool
	Value string
}

// UnmarshalJSON decodes a JSON string or null into OptionalString, marking Set=true.
func (o *OptionalString) UnmarshalJSON(data []byte) error {
	o.Set = true
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		o.Null = true
		o.Value = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	o.Null = false
	o.Value = s
	return nil
}

// MarshalJSON encodes an explicit null or string value.
func (o OptionalString) MarshalJSON() ([]byte, error) {
	if !o.Set || o.Null {
		return []byte("null"), nil
	}
	return json.Marshal(o.Value)
}

// IsZero reports whether the field was omitted (used by encoding/json omitempty).
func (o OptionalString) IsZero() bool {
	return !o.Set
}

// SiteSpec describes the declarative editorial metadata of a site.
// Omitting baseUrl or instruction leaves them unchanged on target; set them to null (or "")
// explicitly to clear them.
type SiteSpec struct {
	Slug          string         `json:"slug,omitempty"`
	Name          string         `json:"name,omitempty"`
	BaseURL       OptionalString `json:"baseUrl,omitzero"`
	Timezone      string         `json:"timezone,omitempty"`
	DefaultLocale string         `json:"defaultLocale,omitempty"`
	Locales       []string       `json:"locales,omitempty"`
	Instruction   OptionalString `json:"instruction,omitzero"`
}

// ComponentSpec describes a reusable Component without volatile DB metadata.
type ComponentSpec struct {
	Slug        string                   `json:"slug"`
	Label       string                   `json:"label"`
	Instruction string                   `json:"instruction,omitempty"`
	AIWritable  *bool                    `json:"aiWritable,omitempty"`
	Fields      []schema.FieldDefinition `json:"fields"`
}

// PostTypeSpec describes a PostType (collection or singleton) without volatile DB metadata.
type PostTypeSpec struct {
	Slug            string                       `json:"slug"`
	SingularName    string                       `json:"singularName"`
	PluralName      string                       `json:"pluralName"`
	Kind            string                       `json:"kind,omitempty"`
	Instruction     string                       `json:"instruction,omitempty"`
	Capabilities    *schema.PostTypeCapabilities `json:"capabilities,omitempty"`
	URLTemplate     string                       `json:"urlTemplate,omitempty"`
	DisplayField    string                       `json:"displayField,omitempty"`
	SlugSourceField string                       `json:"slugSourceField,omitempty"`
	Fields          []schema.FieldDefinition     `json:"fields"`
}

// FromContract converts a live SiteSchemaContract into a clean, deterministic,
// volatile-free SchemaFile suitable for committing to Git.
func FromContract(contract core.SiteSchemaContract) SchemaFile {
	locales := make([]string, len(contract.Site.Locales))
	copy(locales, contract.Site.Locales)

	comps := make([]ComponentSpec, 0, len(contract.Components))
	for _, c := range contract.Components {
		cCopy := c
		cCopy.Normalize()
		comps = append(comps, ComponentSpec{
			Slug:        cCopy.Slug,
			Label:       cCopy.Label,
			Instruction: cCopy.Instruction,
			AIWritable:  cloneBoolPtr(cCopy.AIWritable),
			Fields:      sanitizeFieldsForFile(cCopy.Fields),
		})
	}
	sort.Slice(comps, func(i, j int) bool { return comps[i].Slug < comps[j].Slug })

	pts := make([]PostTypeSpec, 0, len(contract.PostTypes))
	for _, pt := range contract.PostTypes {
		ptCopy := pt
		ptCopy.Normalize()
		caps := ptCopy.Capabilities
		pts = append(pts, PostTypeSpec{
			Slug:            ptCopy.Slug,
			SingularName:    ptCopy.SingularName,
			PluralName:      ptCopy.PluralName,
			Kind:            ptCopy.EffectiveKind(),
			Instruction:     ptCopy.Instruction,
			Capabilities:    &caps,
			URLTemplate:     ptCopy.URLTemplate,
			DisplayField:    ptCopy.DisplayField,
			SlugSourceField: ptCopy.SlugSourceField,
			Fields:          sanitizeFieldsForFile(ptCopy.Fields),
		})
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].Slug < pts[j].Slug })

	siteSpec := &SiteSpec{
		Slug:          contract.Site.Slug,
		Name:          contract.Site.Name,
		Timezone:      contract.Site.Timezone,
		DefaultLocale: contract.Site.DefaultLocale,
		Locales:       locales,
	}
	if contract.Site.BaseURL != "" {
		siteSpec.BaseURL = OptionalString{Set: true, Value: contract.Site.BaseURL}
	}
	if contract.Site.Instruction != "" {
		siteSpec.Instruction = OptionalString{Set: true, Value: contract.Site.Instruction}
	}

	return SchemaFile{
		Format:        FormatName,
		FormatVersion: FormatVersion,
		Site:          siteSpec,
		Components:    comps,
		PostTypes:     pts,
	}
}

// MarshalSchemaFile serializes sf as deterministic, pretty-printed JSON with a trailing newline.
func MarshalSchemaFile(sf SchemaFile) ([]byte, error) {
	if sf.Format == "" {
		sf.Format = FormatName
	}
	if sf.FormatVersion == 0 {
		sf.FormatVersion = FormatVersion
	}
	if sf.Components == nil {
		sf.Components = []ComponentSpec{}
	}
	if sf.PostTypes == nil {
		sf.PostTypes = []PostTypeSpec{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(sf); err != nil {
		return nil, fmt.Errorf("encode schema file: %w", err)
	}
	return buf.Bytes(), nil
}

// ParseSchemaFile strictly decodes and validates a declarative JSON schema file.
// Duplicate/case-variant JSON object keys, unknown fields, and trailing data are rejected
// so typos or ambiguous keys fail loudly before any apply.
func ParseSchemaFile(raw []byte) (SchemaFile, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return SchemaFile{}, errors.New("parse schema file: root value must be a JSON object")
	}
	if err := checkJSONDuplicateKeys(raw); err != nil {
		return SchemaFile{}, fmt.Errorf("parse schema file: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var sf SchemaFile
	if err := dec.Decode(&sf); err != nil {
		return SchemaFile{}, fmt.Errorf("parse schema file: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return SchemaFile{}, errors.New("parse schema file: unexpected trailing tokens after JSON object")
	}

	if sf.Format != "" && sf.Format != FormatName {
		return SchemaFile{}, fmt.Errorf("unsupported schema file format %q (expected %q)", sf.Format, FormatName)
	}
	if sf.FormatVersion != 0 && sf.FormatVersion != FormatVersion {
		return SchemaFile{}, fmt.Errorf("unsupported schema file formatVersion %d (expected %d)", sf.FormatVersion, FormatVersion)
	}
	sf.Format = FormatName
	sf.FormatVersion = FormatVersion
	if sf.Components == nil {
		sf.Components = []ComponentSpec{}
	}
	if sf.PostTypes == nil {
		sf.PostTypes = []PostTypeSpec{}
	}
	if err := ValidateSchemaFile(sf); err != nil {
		return SchemaFile{}, err
	}
	return sf, nil
}

const maxJSONNestingDepth = 64

func checkJSONDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := walkJSONValue(dec, 0, false); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing tokens after JSON value")
	}
	return nil
}

func walkJSONValue(dec *json.Decoder, depth int, opaqueMap bool) error {
	if depth > maxJSONNestingDepth {
		return fmt.Errorf("JSON nesting exceeds maximum depth %d", maxJSONNestingDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seenExact := make(map[string]struct{})
		seenFolded := make(map[string]string)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kTok.(string)
			if !ok {
				return errors.New("expected string object key")
			}
			if _, dup := seenExact[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seenExact[key] = struct{}{}
			if !opaqueMap {
				// Reject non-ASCII object keys (e.g. Unicode long-s 'ſ' U+017F or Kelvin 'K'
				// that Go's encoding/json folds via strings.EqualFold onto ASCII struct fields)
				// and detect ASCII case-variant collisions in O(1) via lowercase map lookup.
				for i := 0; i < len(key); i++ {
					if key[i] >= 0x80 {
						return fmt.Errorf("invalid non-ASCII schema JSON key %q", key)
					}
				}
				lower := strings.ToLower(key)
				if prev, dup := seenFolded[lower]; dup {
					return fmt.Errorf("conflicting case-variant JSON keys %q and %q", prev, key)
				}
				seenFolded[lower] = key
			}
			childOpaque := opaqueMap || key == "jsonSchema" || key == "defaultValue"
			if err := walkJSONValue(dec, depth+1, childOpaque); err != nil {
				return err
			}
		}
		_, err := dec.Token() // consume '}'
		return err
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec, depth+1, opaqueMap); err != nil {
				return err
			}
		}
		_, err := dec.Token() // consume ']'
		return err
	}
	return nil
}

// ValidateSchemaFile checks structural validity, duplicate slugs, and all schema rules
// locally before any remote or database mutation is attempted.
func ValidateSchemaFile(sf SchemaFile) error {
	compMap := make(map[string]schema.Component, len(sf.Components))
	for _, cs := range sf.Components {
		slug := strings.TrimSpace(cs.Slug)
		if slug == "" {
			return errors.New("component slug must not be empty")
		}
		if _, dup := compMap[slug]; dup {
			return fmt.Errorf("duplicate component slug %q in schema file", slug)
		}
		comp := cs.toComponent()
		comp.Normalize()
		compMap[slug] = comp
	}

	for _, cs := range sf.Components {
		comp := compMap[strings.TrimSpace(cs.Slug)]
		if issues := schema.ValidateComponent(comp, compMap); len(issues) > 0 {
			return fmt.Errorf("component %q validation failed: %s (%s)", comp.Slug, issues[0].Message, issues[0].Field)
		}
	}

	seenPT := make(map[string]struct{}, len(sf.PostTypes))
	for _, pts := range sf.PostTypes {
		slug := strings.TrimSpace(pts.Slug)
		if slug == "" {
			return errors.New("post type slug must not be empty")
		}
		if _, dup := seenPT[slug]; dup {
			return fmt.Errorf("duplicate post type slug %q in schema file", slug)
		}
		seenPT[slug] = struct{}{}

		pt := pts.toPostType()
		pt.Normalize()
		if issues := schema.ValidatePostType(pt, compMap); len(issues) > 0 {
			return fmt.Errorf("post type %q validation failed: %s (%s)", pt.Slug, issues[0].Message, issues[0].Field)
		}
	}

	return nil
}

func (c ComponentSpec) toComponent() schema.Component {
	comp := schema.Component{
		Slug:        strings.TrimSpace(c.Slug),
		Label:       strings.TrimSpace(c.Label),
		Instruction: c.Instruction,
		AIWritable:  cloneBoolPtr(c.AIWritable),
		Fields:      cloneFields(c.Fields),
	}
	comp.Normalize()
	return comp
}

func (p PostTypeSpec) toPostType() schema.PostType {
	caps := schema.DefaultCapabilities()
	if p.Capabilities != nil {
		caps = *p.Capabilities
	}
	pt := schema.PostType{
		Slug:            strings.TrimSpace(p.Slug),
		SingularName:    strings.TrimSpace(p.SingularName),
		PluralName:      strings.TrimSpace(p.PluralName),
		Kind:            strings.TrimSpace(p.Kind),
		Instruction:     p.Instruction,
		Capabilities:    caps,
		URLTemplate:     strings.TrimSpace(p.URLTemplate),
		DisplayField:    strings.TrimSpace(p.DisplayField),
		SlugSourceField: strings.TrimSpace(p.SlugSourceField),
		Fields:          cloneFields(p.Fields),
	}
	pt.Normalize()
	return pt
}

func cloneBoolPtr(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

func cloneFields(fields []schema.FieldDefinition) []schema.FieldDefinition {
	if len(fields) == 0 {
		return []schema.FieldDefinition{}
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		out := make([]schema.FieldDefinition, len(fields))
		copy(out, fields)
		return out
	}
	var out []schema.FieldDefinition
	if err := json.Unmarshal(raw, &out); err != nil {
		out = make([]schema.FieldDefinition, len(fields))
		copy(out, fields)
	}
	return out
}

func sanitizeFieldsForFile(fields []schema.FieldDefinition) []schema.FieldDefinition {
	cloned := cloneFields(fields)
	stripRuntimeFieldAttrs(cloned)
	return cloned
}

func stripRuntimeFieldAttrs(fields []schema.FieldDefinition) {
	for i := range fields {
		fields[i].SearchEndpoint = ""
		if len(fields[i].Constraints.Fields) > 0 {
			stripRuntimeFieldAttrs(fields[i].Constraints.Fields)
		}
		if fields[i].Constraints.Of != nil {
			stripRuntimeListSpec(fields[i].Constraints.Of)
		}
	}
}

func stripRuntimeListSpec(spec *schema.ListItemSpec) {
	if spec == nil {
		return
	}
	if len(spec.Fields) > 0 {
		stripRuntimeFieldAttrs(spec.Fields)
	}
	for i := range spec.Variants {
		stripRuntimeFieldAttrs(spec.Variants[i].Fields)
	}
	if spec.Constraints != nil {
		if len(spec.Constraints.Fields) > 0 {
			stripRuntimeFieldAttrs(spec.Constraints.Fields)
		}
		if spec.Constraints.Of != nil {
			stripRuntimeListSpec(spec.Constraints.Of)
		}
	}
}
