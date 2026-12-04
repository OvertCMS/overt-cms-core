package schema

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"regexp/syntax"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

const (
	// MaxRegexPatternLength caps custom regex pattern length to prevent compile-time RE2 DoS.
	MaxRegexPatternLength = 256
	// MaxRegexQuantifier caps bounded quantifier counts in custom regex patterns.
	MaxRegexQuantifier = 1000
)

var (
	slugRegex      = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	fieldKeyRegex  = regexp.MustCompile(`^[a-z][a-zA-Z0-9_]{0,63}$`)
	urlSchemeRegex = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*$`)
)

var forbiddenURLSchemes = map[string]struct{}{
	"javascript": {},
	"data":       {},
	"vbscript":   {},
}

var forbiddenDefaultKeys = map[string]struct{}{
	"__proto__":   {},
	"constructor": {},
	"prototype":   {},
}

var reservedPostTypeSlugs = map[string]struct{}{
	"site":       {},
	"redirects":  {},
	"media":      {},
	"singletons": {},
	"sitemap":    {},
	"components": {},
	"post-types": {},
	"visibility": {},
}

// IsReservedPostTypeSlug reports whether slug conflicts with reserved CMS route/system namespaces.
func IsReservedPostTypeSlug(slug string) bool {
	_, reserved := reservedPostTypeSlugs[slug]
	return reserved
}

// ValidateRegexPattern validates that pattern is a safe, bounded RE2 regex:
// length <= 256 bytes, no nested bounded quantifiers (e.g. a{100}{100}), and
// no quantifier count > 1000.
func ValidateRegexPattern(pattern string) error {
	if len(pattern) > MaxRegexPatternLength {
		return fmt.Errorf("pattern length %d exceeds maximum %d bytes", len(pattern), MaxRegexPatternLength)
	}
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return err
	}
	totalRepeats := 0
	var walk func(re *syntax.Regexp, inRepeat bool) error
	walk = func(re *syntax.Regexp, inRepeat bool) error {
		if re == nil {
			return nil
		}
		if re.Op == syntax.OpRepeat {
			if inRepeat {
				return fmt.Errorf("nested bounded quantifiers are not allowed")
			}
			bound := re.Max
			if re.Min > bound {
				bound = re.Min
			}
			if bound > MaxRegexQuantifier {
				return fmt.Errorf("quantifier %d exceeds maximum %d", bound, MaxRegexQuantifier)
			}
			totalRepeats += bound
			if totalRepeats > MaxRegexQuantifier {
				return fmt.Errorf("combined quantifier expansion %d exceeds maximum %d", totalRepeats, MaxRegexQuantifier)
			}
			for _, sub := range re.Sub {
				if err := walk(sub, true); err != nil {
					return err
				}
			}
			return nil
		}
		for _, sub := range re.Sub {
			if err := walk(sub, inRepeat); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(parsed, false); err != nil {
		return err
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return err
	}
	return nil
}

var reservedFieldKeys = map[string]struct{}{
	"__proto__":          {},
	"constructor":        {},
	"prototype":          {},
	"id":                 {},
	"status":             {},
	"_meta":              {},
	"version":            {},
	"etag":               {},
	"createdAt":          {},
	"updatedAt":          {},
	"publishedAt":        {},
	"scheduledAt":        {},
	"unpublishAt":        {},
	"locale":             {},
	"translationGroupId": {},
}

// IsValidSlug reports whether s matches ^[a-z][a-z0-9_-]{0,63}$.
func IsValidSlug(s string) bool {
	return slugRegex.MatchString(s)
}

// IsValidFieldKey reports whether k matches ^[a-z][a-zA-Z0-9_]{0,63}$.
func IsValidFieldKey(k string) bool {
	return fieldKeyRegex.MatchString(k)
}

// IsReservedFieldKey reports whether key is forbidden for fieldType.
// "slug" is allowed ONLY when fieldType == FieldTypeSlug.
func IsReservedFieldKey(key string, fieldType FieldType) bool {
	if key == "slug" {
		return fieldType != FieldTypeSlug
	}
	_, reserved := reservedFieldKeys[key]
	return reserved
}

// ValidateComponent strictly validates a Component definition against the site's
// component map (including max depth 2 and circular component reference checks).
func ValidateComponent(comp Component, siteComponents map[string]Component) []domain.ValidationIssue {
	var issues []domain.ValidationIssue

	if !IsValidSlug(comp.Slug) {
		issues = append(issues, domain.ValidationIssue{
			Field:   "slug",
			Label:   "Component Slug",
			Code:    "invalid_slug",
			Message: fmt.Sprintf("component slug %q must match ^[a-z][a-z0-9_-]{0,63}$", comp.Slug),
			Constraint: map[string]any{
				"pattern": slugRegex.String(),
			},
		})
	}
	if strings.TrimSpace(comp.Label) == "" {
		issues = append(issues, domain.ValidationIssue{
			Field:   "label",
			Label:   "Component Label",
			Code:    "required",
			Message: "component label must not be empty",
		})
	} else if strings.IndexByte(comp.Label, 0) >= 0 {
		issues = append(issues, domain.ValidationIssue{
			Field:   "label",
			Label:   "Component Label",
			Code:    "invalid_character",
			Message: "component label must not contain NUL bytes",
		})
	}
	if strings.IndexByte(comp.Instruction, 0) >= 0 {
		issues = append(issues, domain.ValidationIssue{
			Field:   "instruction",
			Label:   "Component Instruction",
			Code:    "invalid_character",
			Message: "component instruction must not contain NUL bytes",
		})
	}
	if n := utf8.RuneCountInString(comp.Instruction); n > MaxComponentInstructionRunes {
		issues = append(issues, domain.ValidationIssue{
			Field:   "instruction",
			Label:   "Component Instruction",
			Code:    "max_length",
			Message: fmt.Sprintf("component instruction must be at most %d characters (got %d)", MaxComponentInstructionRunes, n),
			Constraint: map[string]any{
				"maxLength":    MaxComponentInstructionRunes,
				"actualLength": n,
			},
		})
	}

	// Build effective map containing this component so self/mutual cycles are detected immediately.
	comps := make(map[string]Component, len(siteComponents)+1)
	for k, v := range siteComponents {
		comps[k] = v
	}
	if comp.Slug != "" {
		comps[comp.Slug] = comp
	}

	if len(comps) > MaxComponentsPerSite {
		issues = append(issues, domain.ValidationIssue{
			Field:   "components",
			Label:   "Components",
			Code:    "max_components_exceeded",
			Message: fmt.Sprintf("site cannot define more than %d components (got %d)", MaxComponentsPerSite, len(comps)),
			Constraint: map[string]any{
				"maxComponents":    MaxComponentsPerSite,
				"actualComponents": len(comps),
			},
		})
	}

	if fieldCount := countDefinitionFields(comp.Fields); fieldCount > MaxFieldsPerDefinition {
		issues = append(issues, domain.ValidationIssue{
			Field:   "fields",
			Label:   "Fields",
			Code:    "max_fields_exceeded",
			Message: fmt.Sprintf("component cannot define more than %d fields (got %d)", MaxFieldsPerDefinition, fieldCount),
			Constraint: map[string]any{
				"maxFields":    MaxFieldsPerDefinition,
				"actualFields": fieldCount,
			},
		})
		return issues
	}

	v := &schemaValidator{
		components: comps,
		maxDepth:   MaxComponentNestingDepth,
		color:      make(map[string]uint8, len(comps)),
		memo:       make(map[string]compAnalysis, len(comps)),
		issues:     &issues,
	}
	var stack []string
	if comp.Slug != "" {
		v.color[comp.Slug] = dfsVisiting
		stack = []string{comp.Slug}
	}
	v.validateFieldList("fields", comp.Fields, 0, stack)
	return issues
}

// ValidatePostType strictly validates a PostType definition against the site's
// component map (including max depth 4, circular component refs, and field invariants).
func ValidatePostType(pt PostType, siteComponents map[string]Component) []domain.ValidationIssue {
	var issues []domain.ValidationIssue

	if IsReservedPostTypeSlug(pt.Slug) {
		issues = append(issues, domain.ValidationIssue{
			Field:   "slug",
			Label:   "Post Type Slug",
			Code:    "reserved_post_type_slug",
			Message: fmt.Sprintf("post type slug %q is reserved and cannot be used", pt.Slug),
		})
	} else if !IsValidSlug(pt.Slug) {
		issues = append(issues, domain.ValidationIssue{
			Field:   "slug",
			Label:   "Post Type Slug",
			Code:    "invalid_slug",
			Message: fmt.Sprintf("post type slug %q must match ^[a-z][a-z0-9_-]{0,63}$", pt.Slug),
			Constraint: map[string]any{
				"pattern": slugRegex.String(),
			},
		})
	}
	if strings.TrimSpace(pt.SingularName) == "" {
		issues = append(issues, domain.ValidationIssue{
			Field:   "singularName",
			Label:   "Singular Name",
			Code:    "required",
			Message: "singularName must not be empty",
		})
	} else if strings.IndexByte(pt.SingularName, 0) >= 0 {
		issues = append(issues, domain.ValidationIssue{
			Field:   "singularName",
			Label:   "Singular Name",
			Code:    "invalid_character",
			Message: "singularName must not contain NUL bytes",
		})
	}
	if strings.TrimSpace(pt.PluralName) == "" {
		issues = append(issues, domain.ValidationIssue{
			Field:   "pluralName",
			Label:   "Plural Name",
			Code:    "required",
			Message: "pluralName must not be empty",
		})
	} else if strings.IndexByte(pt.PluralName, 0) >= 0 {
		issues = append(issues, domain.ValidationIssue{
			Field:   "pluralName",
			Label:   "Plural Name",
			Code:    "invalid_character",
			Message: "pluralName must not contain NUL bytes",
		})
	}
	if strings.IndexByte(pt.Instruction, 0) >= 0 {
		issues = append(issues, domain.ValidationIssue{
			Field:   "instruction",
			Label:   "Post Type Instruction",
			Code:    "invalid_character",
			Message: "post type instruction must not contain NUL bytes",
		})
	}
	if strings.IndexByte(pt.URLTemplate, 0) >= 0 {
		issues = append(issues, domain.ValidationIssue{
			Field:   "urlTemplate",
			Label:   "URL Template",
			Code:    "invalid_character",
			Message: "urlTemplate must not contain NUL bytes",
		})
	}
	if pt.Kind != "" && pt.Kind != PostTypeKindCollection && pt.Kind != PostTypeKindSingleton {
		issues = append(issues, domain.ValidationIssue{
			Field:   "kind",
			Label:   "Post Type Kind",
			Code:    "invalid_enum",
			Message: fmt.Sprintf("kind %q must be \"collection\" or \"singleton\"", pt.Kind),
			Constraint: map[string]any{
				"allowedValues": []string{PostTypeKindCollection, PostTypeKindSingleton},
			},
		})
	}
	if n := utf8.RuneCountInString(pt.Instruction); n > MaxPostTypeInstructionRunes {
		issues = append(issues, domain.ValidationIssue{
			Field:   "instruction",
			Label:   "Post Type Instruction",
			Code:    "max_length",
			Message: fmt.Sprintf("post type instruction must be at most %d characters (got %d)", MaxPostTypeInstructionRunes, n),
			Constraint: map[string]any{
				"maxLength":    MaxPostTypeInstructionRunes,
				"actualLength": n,
			},
		})
	}

	if fieldCount := countDefinitionFields(pt.Fields); fieldCount > MaxFieldsPerDefinition {
		issues = append(issues, domain.ValidationIssue{
			Field:   "fields",
			Label:   "Fields",
			Code:    "max_fields_exceeded",
			Message: fmt.Sprintf("post type cannot define more than %d fields (got %d)", MaxFieldsPerDefinition, fieldCount),
			Constraint: map[string]any{
				"maxFields":    MaxFieldsPerDefinition,
				"actualFields": fieldCount,
			},
		})
	} else {
		v := &schemaValidator{
			components: siteComponents,
			maxDepth:   MaxPostTypeNestingDepth,
			color:      make(map[string]uint8, len(siteComponents)),
			memo:       make(map[string]compAnalysis, len(siteComponents)),
			issues:     &issues,
		}
		v.validateFieldList("fields", pt.Fields, 0, nil)
	}

	topFields := make(map[string]FieldDefinition, len(pt.Fields))
	for _, f := range pt.Fields {
		if f.Key != "" {
			topFields[f.Key] = f
		}
	}
	if pt.DisplayField != "" {
		if _, ok := topFields[pt.DisplayField]; !ok {
			issues = append(issues, domain.ValidationIssue{
				Field:   "displayField",
				Label:   "Display Field",
				Code:    "unknown_field_reference",
				Message: fmt.Sprintf("displayField %q does not exist in post type fields", pt.DisplayField),
			})
		}
	}
	if pt.SlugSourceField != "" {
		if _, ok := topFields[pt.SlugSourceField]; !ok {
			issues = append(issues, domain.ValidationIssue{
				Field:   "slugSourceField",
				Label:   "Slug Source Field",
				Code:    "unknown_field_reference",
				Message: fmt.Sprintf("slugSourceField %q does not exist in post type fields", pt.SlugSourceField),
			})
		}
	}

	return issues
}

const (
	dfsUnvisited uint8 = 0
	dfsVisiting  uint8 = 1
	dfsDone      uint8 = 2
)

type compAnalysis struct {
	objDepth   int
	blockDepth int
	hasCycle   bool
	cyclePath  []string
}

type schemaValidator struct {
	components map[string]Component
	maxDepth   int
	color      map[string]uint8
	memo       map[string]compAnalysis
	issues     *[]domain.ValidationIssue
}

func countDefinitionFields(fields []FieldDefinition) int {
	total := len(fields)
	for _, f := range fields {
		if len(f.Constraints.Fields) > 0 {
			total += countDefinitionFields(f.Constraints.Fields)
		}
		if f.Constraints.Of != nil {
			total += countListItemSpecFields(f.Constraints.Of)
		}
	}
	return total
}

func countListItemSpecFields(spec *ListItemSpec) int {
	if spec == nil {
		return 0
	}
	total := 0
	if len(spec.Fields) > 0 {
		total += countDefinitionFields(spec.Fields)
	}
	for _, variant := range spec.Variants {
		if len(variant.Fields) > 0 {
			total += countDefinitionFields(variant.Fields)
		}
	}
	if spec.Constraints != nil {
		if len(spec.Constraints.Fields) > 0 {
			total += countDefinitionFields(spec.Constraints.Fields)
		}
		if spec.Constraints.Of != nil {
			total += countListItemSpecFields(spec.Constraints.Of)
		}
	}
	return total
}

func (v *schemaValidator) add(issue domain.ValidationIssue) {
	*v.issues = append(*v.issues, issue)
}

func (v *schemaValidator) validateFieldList(basePath string, fields []FieldDefinition, depth int, stack []string) {
	seenKeys := make(map[string]int, len(fields))
	byKey := make(map[string]FieldDefinition, len(fields))

	for i, f := range fields {
		fieldPath := fmt.Sprintf("%s[%d]", basePath, i)
		if f.Key != "" {
			fieldPath = basePath + "." + f.Key
		}

		// Key checks: reserved check first so reserved keys like "__proto__" get the specific code.
		switch {
		case IsReservedFieldKey(f.Key, f.Type):
			v.add(domain.ValidationIssue{
				Field:   fieldPath + ".key",
				Label:   f.Label,
				Code:    "reserved_field_key",
				Message: fmt.Sprintf("field key %q is reserved and cannot be used", f.Key),
			})
		case !IsValidFieldKey(f.Key):
			v.add(domain.ValidationIssue{
				Field:   fieldPath + ".key",
				Label:   f.Label,
				Code:    "invalid_field_key",
				Message: fmt.Sprintf("field key %q must match ^[a-z][a-zA-Z0-9_]{0,63}$", f.Key),
				Constraint: map[string]any{
					"pattern": fieldKeyRegex.String(),
				},
			})
		default:
			if _, dup := seenKeys[f.Key]; dup {
				v.add(domain.ValidationIssue{
					Field:   fieldPath + ".key",
					Label:   f.Label,
					Code:    "duplicate_field_key",
					Message: fmt.Sprintf("duplicate field key %q", f.Key),
				})
			} else {
				seenKeys[f.Key] = i
				byKey[f.Key] = f
			}
		}

		if !IsValidFieldType(f.Type) {
			v.add(domain.ValidationIssue{
				Field:   fieldPath + ".type",
				Label:   f.Label,
				Code:    "invalid_field_type",
				Message: fmt.Sprintf("unknown field type %q", f.Type),
				Constraint: map[string]any{
					"allowedValues": AllFieldTypes(),
				},
			})
		}

		if strings.IndexByte(f.Label, 0) >= 0 {
			v.add(domain.ValidationIssue{
				Field:   fieldPath + ".label",
				Label:   f.Label,
				Code:    "invalid_character",
				Message: "field label must not contain NUL bytes",
			})
		}
		if strings.IndexByte(f.Instruction, 0) >= 0 {
			v.add(domain.ValidationIssue{
				Field:   fieldPath + ".instruction",
				Label:   f.Label,
				Code:    "invalid_character",
				Message: "field instruction must not contain NUL bytes",
			})
		}
		if strings.IndexByte(f.Description, 0) >= 0 {
			v.add(domain.ValidationIssue{
				Field:   fieldPath + ".description",
				Label:   f.Label,
				Code:    "invalid_character",
				Message: "field description must not contain NUL bytes",
			})
		}
		if f.UI != nil {
			v.checkNoNULInAny(fieldPath+".ui", f.Label, f.UI)
		}

		if n := utf8.RuneCountInString(f.Instruction); n > MaxFieldInstructionRunes {
			v.add(domain.ValidationIssue{
				Field:   fieldPath + ".instruction",
				Label:   f.Label,
				Code:    "max_length",
				Message: fmt.Sprintf("field instruction must be at most %d characters (got %d)", MaxFieldInstructionRunes, n),
				Constraint: map[string]any{
					"maxLength":    MaxFieldInstructionRunes,
					"actualLength": n,
				},
			})
		}
		if n := utf8.RuneCountInString(f.Description); n > MaxFieldDescriptionRunes {
			v.add(domain.ValidationIssue{
				Field:   fieldPath + ".description",
				Label:   f.Label,
				Code:    "max_length",
				Message: fmt.Sprintf("field description must be at most %d characters (got %d)", MaxFieldDescriptionRunes, n),
				Constraint: map[string]any{
					"maxLength":    MaxFieldDescriptionRunes,
					"actualLength": n,
				},
			})
		}

		if f.RequiredOn != "" && f.RequiredOn != RequiredOnDraft && f.RequiredOn != RequiredOnPublish {
			v.add(domain.ValidationIssue{
				Field:   fieldPath + ".requiredOn",
				Label:   f.Label,
				Code:    "invalid_enum",
				Message: fmt.Sprintf("requiredOn %q must be \"draft\" or \"publish\"", f.RequiredOn),
				Constraint: map[string]any{
					"allowedValues": []string{RequiredOnDraft, RequiredOnPublish},
				},
			})
		}

		v.validateConstraints(fieldPath, f.Label, f.Type, f.Constraints, depth, stack)
		if f.DefaultValue != nil {
			v.validateDefaultValue(fieldPath+".defaultValue", f)
		}
	}

	// Second pass: validate deprecated + replacedBy references within the same field list.
	for i, f := range fields {
		fieldPath := fmt.Sprintf("%s[%d]", basePath, i)
		if f.Key != "" {
			fieldPath = basePath + "." + f.Key
		}
		if f.ReplacedBy == "" {
			continue
		}
		if !f.Deprecated {
			v.add(domain.ValidationIssue{
				Field:   fieldPath + ".replacedBy",
				Label:   f.Label,
				Code:    "replaced_by_requires_deprecated",
				Message: fmt.Sprintf("field %q sets replacedBy %q but deprecated is false", f.Key, f.ReplacedBy),
			})
		}
		if f.ReplacedBy == f.Key {
			v.add(domain.ValidationIssue{
				Field:   fieldPath + ".replacedBy",
				Label:   f.Label,
				Code:    "invalid_replaced_by",
				Message: fmt.Sprintf("field %q cannot replace itself", f.Key),
			})
			continue
		}
		target, exists := byKey[f.ReplacedBy]
		if !exists {
			v.add(domain.ValidationIssue{
				Field:   fieldPath + ".replacedBy",
				Label:   f.Label,
				Code:    "unknown_replaced_by",
				Message: fmt.Sprintf("replacedBy target %q does not exist", f.ReplacedBy),
			})
		} else if target.Deprecated {
			v.add(domain.ValidationIssue{
				Field:   fieldPath + ".replacedBy",
				Label:   f.Label,
				Code:    "deprecated_replaced_by",
				Message: fmt.Sprintf("replacedBy target %q is itself deprecated", f.ReplacedBy),
			})
		}
	}
}

func (v *schemaValidator) validateConstraints(fieldPath, label string, ft FieldType, c FieldConstraints, depth int, stack []string) {
	cp := fieldPath + ".constraints"

	// Shared enum/regex/bounds checks so invalid constraints are caught regardless of field type.
	if c.LengthUnit != "" && c.LengthUnit != LengthUnitGraphemes && c.LengthUnit != LengthUnitUTF16 {
		v.add(domain.ValidationIssue{
			Field:   cp + ".lengthUnit",
			Label:   label,
			Code:    "invalid_enum",
			Message: fmt.Sprintf("lengthUnit %q must be \"graphemes\" or \"utf16\"", c.LengthUnit),
			Constraint: map[string]any{
				"allowedValues": []string{LengthUnitGraphemes, LengthUnitUTF16},
			},
		})
	}
	if c.Format != "" && c.Format != StringFormatPlain && c.Format != StringFormatEmail && c.Format != StringFormatColor {
		v.add(domain.ValidationIssue{
			Field:   cp + ".format",
			Label:   label,
			Code:    "invalid_enum",
			Message: fmt.Sprintf("format %q must be \"plain\", \"email\", or \"color\"", c.Format),
			Constraint: map[string]any{
				"allowedValues": []string{StringFormatPlain, StringFormatEmail, StringFormatColor},
			},
		})
	}
	if c.Strictness != "" && c.Strictness != StrictnessStrict && c.Strictness != StrictnessSanitize {
		v.add(domain.ValidationIssue{
			Field:   cp + ".strictness",
			Label:   label,
			Code:    "invalid_enum",
			Message: fmt.Sprintf("strictness %q must be \"strict\" or \"sanitize\"", c.Strictness),
			Constraint: map[string]any{
				"allowedValues": []string{StrictnessStrict, StrictnessSanitize},
			},
		})
	}
	if c.Integrity != "" && c.Integrity != IntegrityStrong && c.Integrity != IntegrityWeak {
		v.add(domain.ValidationIssue{
			Field:   cp + ".integrity",
			Label:   label,
			Code:    "invalid_enum",
			Message: fmt.Sprintf("integrity %q must be \"strong\" or \"weak\"", c.Integrity),
			Constraint: map[string]any{
				"allowedValues": []string{IntegrityStrong, IntegrityWeak},
			},
		})
	}
	if c.Pattern != "" {
		if strings.IndexByte(c.Pattern, 0) >= 0 {
			v.add(domain.ValidationIssue{
				Field:   cp + ".pattern",
				Label:   label,
				Code:    "invalid_character",
				Message: "pattern must not contain NUL bytes",
			})
		} else if err := ValidateRegexPattern(c.Pattern); err != nil {
			v.add(domain.ValidationIssue{
				Field:   cp + ".pattern",
				Label:   label,
				Code:    "invalid_regex",
				Message: fmt.Sprintf("invalid RE2 regex pattern %q: %v", c.Pattern, err),
			})
		}
	}
	for i, scheme := range c.AllowedSchemes {
		lower := strings.ToLower(scheme)
		if !urlSchemeRegex.MatchString(scheme) {
			v.add(domain.ValidationIssue{
				Field:   fmt.Sprintf("%s.allowedSchemes[%d]", cp, i),
				Label:   label,
				Code:    "invalid_url_scheme",
				Message: fmt.Sprintf("allowedSchemes[%d] %q must be a valid RFC 3986 scheme", i, scheme),
			})
		} else if _, forbidden := forbiddenURLSchemes[lower]; forbidden {
			v.add(domain.ValidationIssue{
				Field:   fmt.Sprintf("%s.allowedSchemes[%d]", cp, i),
				Label:   label,
				Code:    "invalid_url_scheme",
				Message: fmt.Sprintf("allowedSchemes[%d] %q is a forbidden unsafe scheme", i, scheme),
			})
		}
	}
	for i, h := range c.AllowedHosts {
		if strings.IndexByte(h, 0) >= 0 {
			v.add(domain.ValidationIssue{
				Field:   fmt.Sprintf("%s.allowedHosts[%d]", cp, i),
				Label:   label,
				Code:    "invalid_character",
				Message: "allowedHosts entries must not contain NUL bytes",
			})
		}
	}
	for i, mt := range c.AllowedMimeTypes {
		if strings.IndexByte(mt, 0) >= 0 {
			v.add(domain.ValidationIssue{
				Field:   fmt.Sprintf("%s.allowedMimeTypes[%d]", cp, i),
				Label:   label,
				Code:    "invalid_character",
				Message: "allowedMimeTypes entries must not contain NUL bytes",
			})
		}
	}
	if strings.IndexByte(c.AspectRatio, 0) >= 0 {
		v.add(domain.ValidationIssue{
			Field:   cp + ".aspectRatio",
			Label:   label,
			Code:    "invalid_character",
			Message: "aspectRatio must not contain NUL bytes",
		})
	}

	// Int min/max bounds checks.
	v.checkIntRange(cp, label, "minLength", "maxLength", c.MinLength, c.MaxLength)
	v.checkIntRange(cp, label, "minWords", "maxWords", c.MinWords, c.MaxWords)
	v.checkIntRange(cp, label, "minItems", "maxItems", c.MinItems, c.MaxItems)

	if c.MaxLines != nil && *c.MaxLines < 1 {
		v.add(domain.ValidationIssue{
			Field:   cp + ".maxLines",
			Label:   label,
			Code:    "invalid_constraint",
			Message: "maxLines must be at least 1",
		})
	}
	if c.MaxBytes != nil && *c.MaxBytes < 1 {
		v.add(domain.ValidationIssue{
			Field:   cp + ".maxBytes",
			Label:   label,
			Code:    "invalid_constraint",
			Message: "maxBytes must be at least 1",
		})
	}
	if c.MinWidth != nil && *c.MinWidth < 0 {
		v.add(domain.ValidationIssue{
			Field:   cp + ".minWidth",
			Label:   label,
			Code:    "invalid_constraint",
			Message: "minWidth must be non-negative",
		})
	}
	if c.MinHeight != nil && *c.MinHeight < 0 {
		v.add(domain.ValidationIssue{
			Field:   cp + ".minHeight",
			Label:   label,
			Code:    "invalid_constraint",
			Message: "minHeight must be non-negative",
		})
	}
	if c.MaxDurationMs != nil && *c.MaxDurationMs < 1 {
		v.add(domain.ValidationIssue{
			Field:   cp + ".maxDurationMs",
			Label:   label,
			Code:    "invalid_constraint",
			Message: "maxDurationMs must be at least 1",
		})
	}

	// Number bounds.
	if c.Min != nil && (math.IsNaN(*c.Min) || math.IsInf(*c.Min, 0)) {
		v.add(domain.ValidationIssue{
			Field:   cp + ".min",
			Label:   label,
			Code:    "invalid_constraint",
			Message: "min must be a finite number",
		})
	}
	if c.Max != nil && (math.IsNaN(*c.Max) || math.IsInf(*c.Max, 0)) {
		v.add(domain.ValidationIssue{
			Field:   cp + ".max",
			Label:   label,
			Code:    "invalid_constraint",
			Message: "max must be a finite number",
		})
	}
	if c.Min != nil && c.Max != nil && !math.IsNaN(*c.Min) && !math.IsNaN(*c.Max) && *c.Min > *c.Max {
		v.add(domain.ValidationIssue{
			Field:   cp,
			Label:   label,
			Code:    "invalid_range",
			Message: fmt.Sprintf("min (%v) cannot exceed max (%v)", *c.Min, *c.Max),
		})
	}
	if c.Step != nil && (math.IsNaN(*c.Step) || math.IsInf(*c.Step, 0) || *c.Step <= 0) {
		v.add(domain.ValidationIssue{
			Field:   cp + ".step",
			Label:   label,
			Code:    "invalid_constraint",
			Message: "step must be a positive finite number",
		})
	}
	if c.Precision != nil && *c.Precision < 0 {
		v.add(domain.ValidationIssue{
			Field:   cp + ".precision",
			Label:   label,
			Code:    "invalid_constraint",
			Message: "precision must be non-negative",
		})
	}

	// Date / DateTime / Time bounds.
	v.checkDateRange(cp, label, c.MinDate, c.MaxDate)
	v.checkDateTimeRange(cp, label, c.MinDateTime, c.MaxDateTime)
	v.checkTimeRange(cp, label, c.MinTime, c.MaxTime)

	// Type-specific structural checks.
	switch ft {
	case FieldTypeRichHTML:
		for i, compSlug := range c.AllowedComponents {
			refPath := fmt.Sprintf("%s.allowedComponents[%d]", cp, i)
			v.checkComponentRef(refPath, label, compSlug, depth, stack, true)
		}

	case FieldTypeSelect:
		if !c.AllowCustom && len(c.Options) == 0 {
			v.add(domain.ValidationIssue{
				Field:   cp + ".options",
				Label:   label,
				Code:    "required",
				Message: "select field must define at least one option unless allowCustom is true",
			})
		}
		seen := make(map[string]struct{}, len(c.Options))
		for i, opt := range c.Options {
			if strings.IndexByte(opt.Value, 0) >= 0 || strings.IndexByte(opt.Label, 0) >= 0 || strings.IndexByte(opt.Instruction, 0) >= 0 {
				v.add(domain.ValidationIssue{
					Field:   fmt.Sprintf("%s.options[%d]", cp, i),
					Label:   label,
					Code:    "invalid_character",
					Message: "select option strings must not contain NUL bytes",
				})
			}
			if opt.Value == "" {
				v.add(domain.ValidationIssue{
					Field:   fmt.Sprintf("%s.options[%d].value", cp, i),
					Label:   label,
					Code:    "required",
					Message: "select option value must not be empty",
				})
				continue
			}
			if _, dup := seen[opt.Value]; dup {
				v.add(domain.ValidationIssue{
					Field:   fmt.Sprintf("%s.options[%d].value", cp, i),
					Label:   label,
					Code:    "duplicate_select_option",
					Message: fmt.Sprintf("duplicate select option value %q", opt.Value),
				})
			}
			seen[opt.Value] = struct{}{}
		}

	case FieldTypeReference:
		if len(c.Targets) == 0 {
			v.add(domain.ValidationIssue{
				Field:   cp + ".targets",
				Label:   label,
				Code:    "required",
				Message: "reference field must specify at least one target post type",
			})
		}
		seenTargets := make(map[string]struct{}, len(c.Targets))
		for i, target := range c.Targets {
			if !IsValidSlug(target) {
				v.add(domain.ValidationIssue{
					Field:   fmt.Sprintf("%s.targets[%d]", cp, i),
					Label:   label,
					Code:    "invalid_slug",
					Message: fmt.Sprintf("reference target %q must be a valid post type slug", target),
				})
				continue
			}
			if _, dup := seenTargets[target]; dup {
				v.add(domain.ValidationIssue{
					Field:   fmt.Sprintf("%s.targets[%d]", cp, i),
					Label:   label,
					Code:    "duplicate_reference_target",
					Message: fmt.Sprintf("duplicate reference target %q", target),
				})
			}
			seenTargets[target] = struct{}{}
		}

	case FieldTypeObject:
		nextDepth := depth + 1
		if nextDepth > v.maxDepth {
			v.add(domain.ValidationIssue{
				Field:   fieldPath,
				Label:   label,
				Code:    "max_nesting_depth_exceeded",
				Message: fmt.Sprintf("object nesting depth %d exceeds maximum allowed depth %d", nextDepth, v.maxDepth),
				Constraint: map[string]any{
					"maxDepth":    v.maxDepth,
					"actualDepth": nextDepth,
				},
			})
			return
		}
		hasRef := c.ComponentRef != ""
		hasFields := len(c.Fields) > 0
		if hasRef && hasFields {
			v.add(domain.ValidationIssue{
				Field:   cp,
				Label:   label,
				Code:    "ambiguous_object_schema",
				Message: "object field cannot specify both componentRef and inline fields",
			})
			return
		}
		if !hasRef && !hasFields {
			v.add(domain.ValidationIssue{
				Field:   cp,
				Label:   label,
				Code:    "empty_object_schema",
				Message: "object field must specify either componentRef or non-empty fields",
			})
			return
		}
		if hasRef {
			v.checkComponentRef(cp+".componentRef", label, c.ComponentRef, nextDepth, stack, false)
		} else {
			v.validateFieldList(cp+".fields", c.Fields, nextDepth, stack)
		}

	case FieldTypeList:
		nextDepth := depth + 1
		if nextDepth > v.maxDepth {
			v.add(domain.ValidationIssue{
				Field:   fieldPath,
				Label:   label,
				Code:    "max_nesting_depth_exceeded",
				Message: fmt.Sprintf("list nesting depth %d exceeds maximum allowed depth %d", nextDepth, v.maxDepth),
				Constraint: map[string]any{
					"maxDepth":    v.maxDepth,
					"actualDepth": nextDepth,
				},
			})
			return
		}
		if c.Of == nil {
			v.add(domain.ValidationIssue{
				Field:   cp + ".of",
				Label:   label,
				Code:    "required",
				Message: "list field must define constraints.of item specification",
			})
			return
		}
		v.validateListItemSpec(cp+".of", label, c.Of, nextDepth, stack)

	case FieldTypeJSON:
		if len(c.JSONSchema) > 0 {
			if !json.Valid(c.JSONSchema) {
				v.add(domain.ValidationIssue{
					Field:   cp + ".jsonSchema",
					Label:   label,
					Code:    "invalid_json_schema",
					Message: "jsonSchema must be valid JSON",
				})
			} else {
				var obj map[string]any
				if err := json.Unmarshal(c.JSONSchema, &obj); err != nil {
					v.add(domain.ValidationIssue{
						Field:   cp + ".jsonSchema",
						Label:   label,
						Code:    "invalid_json_schema",
						Message: "jsonSchema must be a JSON object",
					})
				} else {
					v.checkNoNULInAny(cp+".jsonSchema", label, obj)
				}
			}
		}
	}
}

func (v *schemaValidator) validateListItemSpec(ofPath, label string, spec *ListItemSpec, depth int, stack []string) {
	hasVariants := len(spec.Variants) > 0
	hasRef := spec.ComponentRef != ""
	hasFields := len(spec.Fields) > 0
	hasType := spec.Type != ""

	if hasVariants {
		if hasRef || hasFields || (hasType && spec.Type != FieldTypeObject) {
			v.add(domain.ValidationIssue{
				Field:   ofPath,
				Label:   label,
				Code:    "ambiguous_list_spec",
				Message: "list.of with variants cannot also specify componentRef, inline fields, or non-object type",
			})
		}
		seenVariants := make(map[string]struct{}, len(spec.Variants))
		for i, variant := range spec.Variants {
			vp := fmt.Sprintf("%s.variants[%d]", ofPath, i)
			if !IsValidSlug(variant.Type) {
				v.add(domain.ValidationIssue{
					Field:   vp + ".type",
					Label:   label,
					Code:    "invalid_variant_type",
					Message: fmt.Sprintf("list variant type %q must match ^[a-z][a-z0-9_-]{0,63}$", variant.Type),
					Constraint: map[string]any{
						"pattern": slugRegex.String(),
					},
				})
			} else {
				if _, dup := seenVariants[variant.Type]; dup {
					v.add(domain.ValidationIssue{
						Field:   vp + ".type",
						Label:   label,
						Code:    "duplicate_variant_type",
						Message: fmt.Sprintf("duplicate list variant type %q", variant.Type),
					})
				}
				seenVariants[variant.Type] = struct{}{}
			}
			if strings.IndexByte(variant.Label, 0) >= 0 || strings.IndexByte(variant.Instruction, 0) >= 0 {
				v.add(domain.ValidationIssue{
					Field:   vp,
					Label:   label,
					Code:    "invalid_character",
					Message: "variant label and instruction must not contain NUL bytes",
				})
			}
			if n := utf8.RuneCountInString(variant.Instruction); n > MaxFieldInstructionRunes {
				v.add(domain.ValidationIssue{
					Field:   vp + ".instruction",
					Label:   label,
					Code:    "max_length",
					Message: fmt.Sprintf("variant instruction must be at most %d characters (got %d)", MaxFieldInstructionRunes, n),
				})
			}
			vHasRef := variant.ComponentRef != ""
			vHasFields := len(variant.Fields) > 0
			switch {
			case vHasRef && vHasFields:
				v.add(domain.ValidationIssue{
					Field:   vp,
					Label:   label,
					Code:    "ambiguous_variant_schema",
					Message: "list variant cannot specify both componentRef and inline fields",
				})
			case !vHasRef && !vHasFields:
				v.add(domain.ValidationIssue{
					Field:   vp,
					Label:   label,
					Code:    "empty_variant_schema",
					Message: "list variant must specify either componentRef or non-empty fields",
				})
			case vHasRef:
				v.checkComponentRef(vp+".componentRef", label, variant.ComponentRef, depth, stack, false)
			default:
				v.validateFieldList(vp+".fields", variant.Fields, depth, stack)
			}
		}
		return
	}

	if hasRef {
		if hasFields || (hasType && spec.Type != FieldTypeObject) {
			v.add(domain.ValidationIssue{
				Field:   ofPath,
				Label:   label,
				Code:    "ambiguous_list_spec",
				Message: "list.of with componentRef cannot also specify inline fields or non-object type",
			})
			return
		}
		v.checkComponentRef(ofPath+".componentRef", label, spec.ComponentRef, depth, stack, false)
		return
	}

	if hasFields {
		if hasType && spec.Type != FieldTypeObject {
			v.add(domain.ValidationIssue{
				Field:   ofPath,
				Label:   label,
				Code:    "ambiguous_list_spec",
				Message: "list.of with inline fields can only have type \"object\" or omit type",
			})
			return
		}
		v.validateFieldList(ofPath+".fields", spec.Fields, depth, stack)
		return
	}

	if !hasType {
		v.add(domain.ValidationIssue{
			Field:   ofPath,
			Label:   label,
			Code:    "empty_list_spec",
			Message: "list.of must specify type, componentRef, fields, or variants",
		})
		return
	}

	if !IsValidFieldType(spec.Type) {
		v.add(domain.ValidationIssue{
			Field:   ofPath + ".type",
			Label:   label,
			Code:    "invalid_field_type",
			Message: fmt.Sprintf("unknown list item field type %q", spec.Type),
		})
		return
	}

	if spec.Type == FieldTypeObject {
		// Object item without ComponentRef or Fields is invalid unless provided in spec.Constraints.
		if spec.Constraints != nil && (spec.Constraints.ComponentRef != "" || len(spec.Constraints.Fields) > 0) {
			switch {
			case spec.Constraints.ComponentRef != "" && len(spec.Constraints.Fields) > 0:
				v.add(domain.ValidationIssue{
					Field:   ofPath + ".constraints",
					Label:   label,
					Code:    "ambiguous_object_schema",
					Message: "list object item cannot specify both componentRef and inline fields",
				})
			case spec.Constraints.ComponentRef != "":
				v.checkComponentRef(ofPath+".constraints.componentRef", label, spec.Constraints.ComponentRef, depth, stack, false)
			default:
				v.validateFieldList(ofPath+".constraints.fields", spec.Constraints.Fields, depth, stack)
			}
			return
		}
		v.add(domain.ValidationIssue{
			Field:   ofPath,
			Label:   label,
			Code:    "empty_object_schema",
			Message: "list of object items must specify componentRef or non-empty fields",
		})
		return
	}

	if spec.Constraints != nil {
		v.validateConstraints(ofPath, label, spec.Type, *spec.Constraints, depth, stack)
	} else if spec.Type == FieldTypeList || spec.Type == FieldTypeSelect || spec.Type == FieldTypeReference {
		// Validate required constraints for list/select/reference item types even when Constraints is nil.
		v.validateConstraints(ofPath, label, spec.Type, FieldConstraints{}, depth, stack)
	}
}

func (v *schemaValidator) checkComponentRef(refPath, label, compSlug string, depth int, stack []string, isRichHTML bool) {
	if !IsValidSlug(compSlug) {
		v.add(domain.ValidationIssue{
			Field:   refPath,
			Label:   label,
			Code:    "invalid_slug",
			Message: fmt.Sprintf("component reference %q must be a valid slug", compSlug),
		})
		return
	}
	if _, ok := v.components[compSlug]; !ok {
		v.add(domain.ValidationIssue{
			Field:   refPath,
			Label:   label,
			Code:    "unknown_component_ref",
			Message: fmt.Sprintf("referenced component %q does not exist", compSlug),
		})
		return
	}

	res := v.analyzeComponent(compSlug, stack)
	if res.hasCycle {
		cyclePath := res.cyclePath
		if len(cyclePath) == 0 {
			cyclePath = append(append([]string{}, stack...), compSlug)
		}
		v.add(domain.ValidationIssue{
			Field:   refPath,
			Label:   label,
			Code:    "circular_component_ref",
			Message: fmt.Sprintf("circular component reference detected: %s", strings.Join(cyclePath, " -> ")),
		})
		return
	}

	if isRichHTML {
		totalBlockDepth := 1 + res.blockDepth
		if totalBlockDepth > MaxCMSBlockDepth {
			v.add(domain.ValidationIssue{
				Field:   refPath,
				Label:   label,
				Code:    "max_nesting_depth_exceeded",
				Message: fmt.Sprintf("rich_html component nesting depth %d exceeds maximum allowed depth %d", totalBlockDepth, MaxCMSBlockDepth),
				Constraint: map[string]any{
					"maxDepth":    MaxCMSBlockDepth,
					"actualDepth": totalBlockDepth,
				},
			})
		}
		return
	}

	totalObjDepth := depth + res.objDepth
	if totalObjDepth > v.maxDepth {
		v.add(domain.ValidationIssue{
			Field:   refPath,
			Label:   label,
			Code:    "max_nesting_depth_exceeded",
			Message: fmt.Sprintf("referenced component nesting depth %d exceeds maximum allowed depth %d", totalObjDepth, v.maxDepth),
			Constraint: map[string]any{
				"maxDepth":    v.maxDepth,
				"actualDepth": totalObjDepth,
			},
		})
	}
	if res.blockDepth > MaxCMSBlockDepth {
		v.add(domain.ValidationIssue{
			Field:   refPath,
			Label:   label,
			Code:    "max_nesting_depth_exceeded",
			Message: fmt.Sprintf("rich_html component nesting depth %d exceeds maximum allowed depth %d", res.blockDepth, MaxCMSBlockDepth),
			Constraint: map[string]any{
				"maxDepth":    MaxCMSBlockDepth,
				"actualDepth": res.blockDepth,
			},
		})
	}
}

func (v *schemaValidator) analyzeComponent(slug string, stack []string) compAnalysis {
	if v.color[slug] == dfsDone {
		return v.memo[slug]
	}
	if v.color[slug] == dfsVisiting {
		cycle := append(append([]string{}, stack...), slug)
		return compAnalysis{hasCycle: true, cyclePath: cycle}
	}
	comp, ok := v.components[slug]
	if !ok {
		return compAnalysis{}
	}

	v.color[slug] = dfsVisiting
	nextStack := make([]string, len(stack)+1)
	copy(nextStack, stack)
	nextStack[len(stack)] = slug
	res := v.analyzeFields(comp.Fields, nextStack)
	v.color[slug] = dfsDone
	v.memo[slug] = res
	return res
}

func (v *schemaValidator) analyzeFields(fields []FieldDefinition, stack []string) compAnalysis {
	var out compAnalysis
	for _, f := range fields {
		switch f.Type {
		case FieldTypeObject:
			var child compAnalysis
			if f.Constraints.ComponentRef != "" {
				child = v.analyzeComponent(f.Constraints.ComponentRef, stack)
			} else if len(f.Constraints.Fields) > 0 {
				child = v.analyzeFields(f.Constraints.Fields, stack)
			}
			if child.hasCycle && !out.hasCycle {
				out.hasCycle = true
				out.cyclePath = child.cyclePath
			}
			if d := 1 + child.objDepth; d > out.objDepth {
				out.objDepth = d
			}
			if child.blockDepth > out.blockDepth {
				out.blockDepth = child.blockDepth
			}
		case FieldTypeList:
			var child compAnalysis
			if f.Constraints.Of != nil {
				child = v.analyzeListItemSpec(f.Constraints.Of, stack)
			}
			if child.hasCycle && !out.hasCycle {
				out.hasCycle = true
				out.cyclePath = child.cyclePath
			}
			if d := 1 + child.objDepth; d > out.objDepth {
				out.objDepth = d
			}
			if child.blockDepth > out.blockDepth {
				out.blockDepth = child.blockDepth
			}
		case FieldTypeRichHTML:
			for _, allowed := range f.Constraints.AllowedComponents {
				child := v.analyzeComponent(allowed, stack)
				if child.hasCycle && !out.hasCycle {
					out.hasCycle = true
					out.cyclePath = child.cyclePath
				}
				if bd := 1 + child.blockDepth; bd > out.blockDepth {
					out.blockDepth = bd
				}
			}
		}
	}
	return out
}

func (v *schemaValidator) analyzeListItemSpec(spec *ListItemSpec, stack []string) compAnalysis {
	if spec == nil {
		return compAnalysis{}
	}
	var out compAnalysis
	merge := func(child compAnalysis, objAdd int) {
		if child.hasCycle && !out.hasCycle {
			out.hasCycle = true
			out.cyclePath = child.cyclePath
		}
		if d := objAdd + child.objDepth; d > out.objDepth {
			out.objDepth = d
		}
		if child.blockDepth > out.blockDepth {
			out.blockDepth = child.blockDepth
		}
	}
	if spec.ComponentRef != "" {
		merge(v.analyzeComponent(spec.ComponentRef, stack), 0)
	}
	if len(spec.Fields) > 0 {
		merge(v.analyzeFields(spec.Fields, stack), 0)
	}
	for _, variant := range spec.Variants {
		if variant.ComponentRef != "" {
			merge(v.analyzeComponent(variant.ComponentRef, stack), 0)
		}
		if len(variant.Fields) > 0 {
			merge(v.analyzeFields(variant.Fields, stack), 0)
		}
	}
	if spec.Constraints != nil {
		if spec.Constraints.ComponentRef != "" {
			merge(v.analyzeComponent(spec.Constraints.ComponentRef, stack), 0)
		}
		if len(spec.Constraints.Fields) > 0 {
			merge(v.analyzeFields(spec.Constraints.Fields, stack), 0)
		}
		for _, allowed := range spec.Constraints.AllowedComponents {
			child := v.analyzeComponent(allowed, stack)
			if child.hasCycle && !out.hasCycle {
				out.hasCycle = true
				out.cyclePath = child.cyclePath
			}
			if bd := 1 + child.blockDepth; bd > out.blockDepth {
				out.blockDepth = bd
			}
		}
		if spec.Constraints.Of != nil {
			merge(v.analyzeListItemSpec(spec.Constraints.Of, stack), 1)
		}
	}
	return out
}

func (v *schemaValidator) checkIntRange(cp, label, minName, maxName string, minVal, maxVal *int) {
	if minVal != nil && *minVal < 0 {
		v.add(domain.ValidationIssue{
			Field:   cp + "." + minName,
			Label:   label,
			Code:    "invalid_constraint",
			Message: fmt.Sprintf("%s must be non-negative", minName),
		})
	}
	if maxVal != nil && *maxVal < 0 {
		v.add(domain.ValidationIssue{
			Field:   cp + "." + maxName,
			Label:   label,
			Code:    "invalid_constraint",
			Message: fmt.Sprintf("%s must be non-negative", maxName),
		})
	}
	if minVal != nil && maxVal != nil && *minVal > *maxVal {
		v.add(domain.ValidationIssue{
			Field:   cp,
			Label:   label,
			Code:    "invalid_range",
			Message: fmt.Sprintf("%s (%d) cannot exceed %s (%d)", minName, *minVal, maxName, *maxVal),
		})
	}
}

func (v *schemaValidator) checkDateRange(cp, label, minDate, maxDate string) {
	var parsedMin, parsedMax time.Time
	var minOK, maxOK bool
	if minDate != "" {
		t, err := time.Parse("2006-01-02", minDate)
		if err != nil {
			v.add(domain.ValidationIssue{
				Field:   cp + ".minDate",
				Label:   label,
				Code:    "invalid_date",
				Message: fmt.Sprintf("minDate %q must be formatted as YYYY-MM-DD", minDate),
			})
		} else {
			parsedMin, minOK = t, true
		}
	}
	if maxDate != "" {
		t, err := time.Parse("2006-01-02", maxDate)
		if err != nil {
			v.add(domain.ValidationIssue{
				Field:   cp + ".maxDate",
				Label:   label,
				Code:    "invalid_date",
				Message: fmt.Sprintf("maxDate %q must be formatted as YYYY-MM-DD", maxDate),
			})
		} else {
			parsedMax, maxOK = t, true
		}
	}
	if minOK && maxOK && parsedMin.After(parsedMax) {
		v.add(domain.ValidationIssue{
			Field:   cp,
			Label:   label,
			Code:    "invalid_range",
			Message: fmt.Sprintf("minDate (%s) cannot be after maxDate (%s)", minDate, maxDate),
		})
	}
}

func (v *schemaValidator) checkDateTimeRange(cp, label, minDT, maxDT string) {
	var parsedMin, parsedMax time.Time
	var minOK, maxOK bool
	if minDT != "" {
		t, err := time.Parse(time.RFC3339Nano, minDT)
		if err != nil {
			v.add(domain.ValidationIssue{
				Field:   cp + ".minDateTime",
				Label:   label,
				Code:    "invalid_datetime",
				Message: fmt.Sprintf("minDateTime %q must be valid RFC3339", minDT),
			})
		} else {
			parsedMin, minOK = t, true
		}
	}
	if maxDT != "" {
		t, err := time.Parse(time.RFC3339Nano, maxDT)
		if err != nil {
			v.add(domain.ValidationIssue{
				Field:   cp + ".maxDateTime",
				Label:   label,
				Code:    "invalid_datetime",
				Message: fmt.Sprintf("maxDateTime %q must be valid RFC3339", maxDT),
			})
		} else {
			parsedMax, maxOK = t, true
		}
	}
	if minOK && maxOK && parsedMin.After(parsedMax) {
		v.add(domain.ValidationIssue{
			Field:   cp,
			Label:   label,
			Code:    "invalid_range",
			Message: fmt.Sprintf("minDateTime (%s) cannot be after maxDateTime (%s)", minDT, maxDT),
		})
	}
}

func parseTimeOfDay(raw string) (int, bool) {
	if len(raw) == 8 {
		t, err := time.Parse("15:04:05", raw)
		if err != nil || t.Format("15:04:05") != raw {
			return 0, false
		}
		return t.Hour()*3600 + t.Minute()*60 + t.Second(), true
	}
	if len(raw) == 5 {
		t, err := time.Parse("15:04", raw)
		if err != nil || t.Format("15:04") != raw {
			return 0, false
		}
		return t.Hour()*3600 + t.Minute()*60, true
	}
	return 0, false
}

func (v *schemaValidator) checkTimeRange(cp, label, minTime, maxTime string) {
	var minSec, maxSec int
	var minOK, maxOK bool
	if minTime != "" {
		s, ok := parseTimeOfDay(minTime)
		if !ok {
			v.add(domain.ValidationIssue{
				Field:   cp + ".minTime",
				Label:   label,
				Code:    "invalid_time",
				Message: fmt.Sprintf("minTime %q must be formatted as HH:mm or HH:mm:ss", minTime),
			})
		} else {
			minSec, minOK = s, true
		}
	}
	if maxTime != "" {
		s, ok := parseTimeOfDay(maxTime)
		if !ok {
			v.add(domain.ValidationIssue{
				Field:   cp + ".maxTime",
				Label:   label,
				Code:    "invalid_time",
				Message: fmt.Sprintf("maxTime %q must be formatted as HH:mm or HH:mm:ss", maxTime),
			})
		} else {
			maxSec, maxOK = s, true
		}
	}
	if minOK && maxOK && minSec > maxSec {
		v.add(domain.ValidationIssue{
			Field:   cp,
			Label:   label,
			Code:    "invalid_range",
			Message: fmt.Sprintf("minTime (%s) cannot be after maxTime (%s)", minTime, maxTime),
		})
	}
}

func (v *schemaValidator) checkNoNULInAny(path, label string, raw any) {
	switch val := raw.(type) {
	case string:
		if strings.IndexByte(val, 0) >= 0 {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   label,
				Code:    "invalid_character",
				Message: fmt.Sprintf("%s must not contain NUL bytes", path),
			})
		}
	case map[string]any:
		for k, child := range val {
			if strings.IndexByte(k, 0) >= 0 {
				v.add(domain.ValidationIssue{
					Field:   path,
					Label:   label,
					Code:    "invalid_character",
					Message: fmt.Sprintf("%s contains a key with NUL bytes", path),
				})
			}
			v.checkNoNULInAny(path+"."+k, label, child)
		}
	case []any:
		for i, child := range val {
			v.checkNoNULInAny(fmt.Sprintf("%s[%d]", path, i), label, child)
		}
	case []string:
		for i, child := range val {
			if strings.IndexByte(child, 0) >= 0 {
				v.add(domain.ValidationIssue{
					Field:   fmt.Sprintf("%s[%d]", path, i),
					Label:   label,
					Code:    "invalid_character",
					Message: fmt.Sprintf("%s[%d] must not contain NUL bytes", path, i),
				})
			}
		}
	}
}

func (v *schemaValidator) scanForbiddenDefaultKeys(path, label string, raw any) bool {
	found := false
	switch val := raw.(type) {
	case map[string]any:
		for k, child := range val {
			subPath := path + "." + k
			if _, bad := forbiddenDefaultKeys[k]; bad {
				v.add(domain.ValidationIssue{
					Field:   subPath,
					Label:   label,
					Code:    "forbidden_key",
					Message: fmt.Sprintf("prototype-pollution key %q is forbidden in defaultValue", k),
				})
				found = true
				continue
			}
			if v.scanForbiddenDefaultKeys(subPath, label, child) {
				found = true
			}
		}
	case []any:
		for i, child := range val {
			if v.scanForbiddenDefaultKeys(fmt.Sprintf("%s[%d]", path, i), label, child) {
				found = true
			}
		}
	}
	return found
}

func (v *schemaValidator) validateDefaultValue(path string, f FieldDefinition) {
	raw := f.DefaultValue
	if raw == nil {
		return
	}
	v.checkNoNULInAny(path, f.Label, raw)
	if v.scanForbiddenDefaultKeys(path, f.Label, raw) {
		return
	}

	switch f.Type {
	case FieldTypeString, FieldTypeText, FieldTypeSlug, FieldTypeRichHTML, FieldTypeURL:
		if _, ok := raw.(string); !ok {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue for %s field %q must be a string", f.Type, f.Key),
			})
		}
	case FieldTypeDate:
		s, ok := raw.(string)
		if !ok {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue for date field %q must be a YYYY-MM-DD string", f.Key),
			})
			return
		}
		if s != "" {
			t, err := time.Parse("2006-01-02", s)
			if err != nil || len(s) != 10 || t.Format("2006-01-02") != s {
				v.add(domain.ValidationIssue{
					Field:   path,
					Label:   f.Label,
					Code:    "invalid_default_value",
					Message: fmt.Sprintf("defaultValue %q for date field %q must be formatted as YYYY-MM-DD", s, f.Key),
				})
			}
		}
	case FieldTypeDateTime:
		s, ok := raw.(string)
		if !ok {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue for datetime field %q must be an RFC3339 string", f.Key),
			})
			return
		}
		if s != "" {
			if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
				v.add(domain.ValidationIssue{
					Field:   path,
					Label:   f.Label,
					Code:    "invalid_default_value",
					Message: fmt.Sprintf("defaultValue %q for datetime field %q must be valid RFC3339", s, f.Key),
				})
			}
		}
	case FieldTypeTime:
		s, ok := raw.(string)
		if !ok {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue for time field %q must be an HH:mm or HH:mm:ss string", f.Key),
			})
			return
		}
		if s != "" {
			if _, valid := parseTimeOfDay(s); !valid {
				v.add(domain.ValidationIssue{
					Field:   path,
					Label:   f.Label,
					Code:    "invalid_default_value",
					Message: fmt.Sprintf("defaultValue %q for time field %q must be formatted as HH:mm or HH:mm:ss", s, f.Key),
				})
			}
		}
	case FieldTypeNumber:
		num, ok := defaultAsFloat64(raw)
		if !ok || math.IsNaN(num) || math.IsInf(num, 0) || (num == 0 && math.Signbit(num)) {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue for number field %q must be a valid finite number", f.Key),
			})
			return
		}
		if f.Constraints.Integer && math.Trunc(num) != num {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue for integer number field %q must be an integer", f.Key),
			})
		}
		if f.Constraints.Min != nil && num < *f.Constraints.Min {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue %v for field %q is less than min (%v)", num, f.Key, *f.Constraints.Min),
			})
		}
		if f.Constraints.Max != nil && num > *f.Constraints.Max {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue %v for field %q exceeds max (%v)", num, f.Key, *f.Constraints.Max),
			})
		}
	case FieldTypeBoolean:
		if _, ok := raw.(bool); !ok {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue for boolean field %q must be a boolean", f.Key),
			})
		}
	case FieldTypeSelect:
		allowed := make(map[string]struct{}, len(f.Constraints.Options))
		for _, opt := range f.Constraints.Options {
			allowed[opt.Value] = struct{}{}
		}
		if f.Constraints.Multiple {
			items, ok := defaultAsStringSlice(raw)
			if !ok {
				v.add(domain.ValidationIssue{
					Field:   path,
					Label:   f.Label,
					Code:    "invalid_default_value",
					Message: fmt.Sprintf("defaultValue for multi-select field %q must be an array of strings", f.Key),
				})
				return
			}
			for _, item := range items {
				if item == "" || (!f.Constraints.AllowCustom && !hasKey(allowed, item)) {
					v.add(domain.ValidationIssue{
						Field:   path,
						Label:   f.Label,
						Code:    "invalid_default_value",
						Message: fmt.Sprintf("defaultValue item %q is not an allowed select option for %q", item, f.Key),
					})
					return
				}
			}
		} else {
			s, ok := raw.(string)
			if !ok || s == "" || (!f.Constraints.AllowCustom && !hasKey(allowed, s)) {
				v.add(domain.ValidationIssue{
					Field:   path,
					Label:   f.Label,
					Code:    "invalid_default_value",
					Message: fmt.Sprintf("defaultValue for select field %q must be a valid option string", f.Key),
				})
			}
		}
	case FieldTypeReference:
		if f.Constraints.Multiple {
			items, ok := defaultAsStringSlice(raw)
			if !ok {
				v.add(domain.ValidationIssue{
					Field:   path,
					Label:   f.Label,
					Code:    "invalid_default_value",
					Message: fmt.Sprintf("defaultValue for multi-reference field %q must be an array of entry ID strings", f.Key),
				})
				return
			}
			for _, id := range items {
				if strings.TrimSpace(id) == "" {
					v.add(domain.ValidationIssue{
						Field:   path,
						Label:   f.Label,
						Code:    "invalid_default_value",
						Message: fmt.Sprintf("defaultValue for reference field %q must contain non-empty entry IDs", f.Key),
					})
					return
				}
			}
		} else {
			s, ok := raw.(string)
			if !ok || strings.TrimSpace(s) == "" {
				v.add(domain.ValidationIssue{
					Field:   path,
					Label:   f.Label,
					Code:    "invalid_default_value",
					Message: fmt.Sprintf("defaultValue for reference field %q must be a non-empty entry ID string", f.Key),
				})
			}
		}
	case FieldTypeImage, FieldTypeAudio, FieldTypeVideo, FieldTypeFile:
		obj, ok := raw.(map[string]any)
		if !ok {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue for %s field %q must be an object with assetId", f.Type, f.Key),
			})
			return
		}
		assetID, ok := obj["assetId"].(string)
		if !ok || strings.TrimSpace(assetID) == "" {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue for %s field %q must include a non-empty string assetId", f.Type, f.Key),
			})
		}
	case FieldTypeObject:
		if _, ok := raw.(map[string]any); !ok {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue for object field %q must be an object", f.Key),
			})
		}
	case FieldTypeList:
		if !isDefaultSlice(raw) {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue for list field %q must be an array", f.Key),
			})
		}
	case FieldTypeJSON:
		if _, err := json.Marshal(raw); err != nil {
			v.add(domain.ValidationIssue{
				Field:   path,
				Label:   f.Label,
				Code:    "invalid_default_value",
				Message: fmt.Sprintf("defaultValue for json field %q must be valid JSON: %v", f.Key, err),
			})
		}
	}
}

func defaultAsFloat64(raw any) (float64, bool) {
	switch n := raw.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func defaultAsStringSlice(raw any) ([]string, bool) {
	switch s := raw.(type) {
	case []string:
		return s, true
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			str, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, str)
		}
		return out, true
	default:
		return nil, false
	}
}

func isDefaultSlice(raw any) bool {
	switch raw.(type) {
	case []any, []string, []map[string]any, []float64, []int, []bool:
		return true
	default:
		return false
	}
}

func hasKey(m map[string]struct{}, k string) bool {
	_, ok := m[k]
	return ok
}

// CollectReferencedComponents returns the sorted unique list of component slugs
// directly referenced by fields (via object.componentRef, list.of.componentRef,
// list.of.variants[].componentRef, and rich_html.allowedComponents).
func CollectReferencedComponents(fields []FieldDefinition) []string {
	set := make(map[string]struct{})
	collectRefsFromFields(fields, set)
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sortStrings(out)
	return out
}

func collectRefsFromFields(fields []FieldDefinition, set map[string]struct{}) {
	for _, f := range fields {
		if f.Constraints.ComponentRef != "" {
			set[f.Constraints.ComponentRef] = struct{}{}
		}
		if len(f.Constraints.Fields) > 0 {
			collectRefsFromFields(f.Constraints.Fields, set)
		}
		for _, ac := range f.Constraints.AllowedComponents {
			if ac != "" {
				set[ac] = struct{}{}
			}
		}
		if f.Constraints.Of != nil {
			if f.Constraints.Of.ComponentRef != "" {
				set[f.Constraints.Of.ComponentRef] = struct{}{}
			}
			if len(f.Constraints.Of.Fields) > 0 {
				collectRefsFromFields(f.Constraints.Of.Fields, set)
			}
			for _, variant := range f.Constraints.Of.Variants {
				if variant.ComponentRef != "" {
					set[variant.ComponentRef] = struct{}{}
				}
				if len(variant.Fields) > 0 {
					collectRefsFromFields(variant.Fields, set)
				}
			}
			if f.Constraints.Of.Constraints != nil {
				collectRefsFromFields([]FieldDefinition{{
					Type:        f.Constraints.Of.Type,
					Constraints: *f.Constraints.Of.Constraints,
				}}, set)
			}
		}
	}
}

// CollectReferenceTargets returns the sorted unique list of post type slugs targeted
// by any reference field in fields (including nested objects, lists, variants, and resolved components).
func CollectReferenceTargets(fields []FieldDefinition, components map[string]Component) []string {
	set := make(map[string]struct{})
	collectTargetsFromFields(fields, components, map[string]bool{}, set)
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sortStrings(out)
	return out
}

func collectTargetsFromFields(fields []FieldDefinition, components map[string]Component, visited map[string]bool, set map[string]struct{}) {
	for _, f := range fields {
		if f.Type == FieldTypeReference {
			for _, t := range f.Constraints.Targets {
				if t != "" {
					set[t] = struct{}{}
				}
			}
		}
		if f.Constraints.ComponentRef != "" && !visited[f.Constraints.ComponentRef] {
			if comp, ok := components[f.Constraints.ComponentRef]; ok {
				visited[f.Constraints.ComponentRef] = true
				collectTargetsFromFields(comp.Fields, components, visited, set)
			}
		}
		if len(f.Constraints.Fields) > 0 {
			collectTargetsFromFields(f.Constraints.Fields, components, visited, set)
		}
		for _, allowed := range f.Constraints.AllowedComponents {
			if allowed != "" && !visited[allowed] {
				if comp, ok := components[allowed]; ok {
					visited[allowed] = true
					collectTargetsFromFields(comp.Fields, components, visited, set)
				}
			}
		}
		if f.Constraints.Of != nil {
			collectTargetsFromListItem(f.Constraints.Of, components, visited, set)
		}
	}
}

func collectTargetsFromListItem(spec *ListItemSpec, components map[string]Component, visited map[string]bool, set map[string]struct{}) {
	if spec == nil {
		return
	}
	if spec.ComponentRef != "" && !visited[spec.ComponentRef] {
		if comp, ok := components[spec.ComponentRef]; ok {
			visited[spec.ComponentRef] = true
			collectTargetsFromFields(comp.Fields, components, visited, set)
		}
	}
	if len(spec.Fields) > 0 {
		collectTargetsFromFields(spec.Fields, components, visited, set)
	}
	for _, variant := range spec.Variants {
		if variant.ComponentRef != "" && !visited[variant.ComponentRef] {
			if comp, ok := components[variant.ComponentRef]; ok {
				visited[variant.ComponentRef] = true
				collectTargetsFromFields(comp.Fields, components, visited, set)
			}
		}
		if len(variant.Fields) > 0 {
			collectTargetsFromFields(variant.Fields, components, visited, set)
		}
	}
	if spec.Constraints != nil {
		if spec.Type == FieldTypeReference || len(spec.Constraints.Targets) > 0 {
			for _, t := range spec.Constraints.Targets {
				if t != "" {
					set[t] = struct{}{}
				}
			}
		}
		if spec.Constraints.ComponentRef != "" && !visited[spec.Constraints.ComponentRef] {
			if comp, ok := components[spec.Constraints.ComponentRef]; ok {
				visited[spec.Constraints.ComponentRef] = true
				collectTargetsFromFields(comp.Fields, components, visited, set)
			}
		}
		if len(spec.Constraints.Fields) > 0 {
			collectTargetsFromFields(spec.Constraints.Fields, components, visited, set)
		}
		for _, allowed := range spec.Constraints.AllowedComponents {
			if allowed != "" && !visited[allowed] {
				if comp, ok := components[allowed]; ok {
					visited[allowed] = true
					collectTargetsFromFields(comp.Fields, components, visited, set)
				}
			}
		}
		if spec.Constraints.Of != nil {
			collectTargetsFromListItem(spec.Constraints.Of, components, visited, set)
		}
	}
}
