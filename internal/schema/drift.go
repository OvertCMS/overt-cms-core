package schema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"time"
)

// DriftChange describes one structural or cosmetic schema difference between two versions.
type DriftChange struct {
	Field    string `json:"field"`
	Kind     string `json:"kind"`
	Breaking bool   `json:"breaking"`
	Message  string `json:"message"`
	OldValue any    `json:"oldValue,omitempty"`
	NewValue any    `json:"newValue,omitempty"`
}

// DriftReport classifies all differences between an old and new schema into
// breaking changes and non-breaking capability gains / cosmetic edits.
type DriftReport struct {
	Breaking           bool          `json:"breaking"`
	BreakingChanges    []DriftChange `json:"breakingChanges"`
	NonBreakingChanges []DriftChange `json:"nonBreakingChanges"`
}

func (r *DriftReport) add(change DriftChange) {
	if change.Breaking {
		r.Breaking = true
		r.BreakingChanges = append(r.BreakingChanges, change)
	} else {
		r.NonBreakingChanges = append(r.NonBreakingChanges, change)
	}
}

func (r *DriftReport) merge(other DriftReport) {
	for _, c := range other.BreakingChanges {
		r.add(c)
	}
	for _, c := range other.NonBreakingChanges {
		r.add(c)
	}
}

func newDriftReport() DriftReport {
	return DriftReport{
		BreakingChanges:    []DriftChange{},
		NonBreakingChanges: []DriftChange{},
	}
}

// ClassifyPostTypeDrift compares oldPT against newPT (with their respective
// component maps) and returns a deterministic DriftReport.
func ClassifyPostTypeDrift(oldPT, newPT PostType, oldComps, newComps map[string]Component) DriftReport {
	return classifyPostTypeDriftWithVisited(oldPT, newPT, oldComps, newComps, map[string]bool{})
}

func classifyPostTypeDriftWithVisited(oldPT, newPT PostType, oldComps, newComps map[string]Component, visited map[string]bool) DriftReport {
	report := newDriftReport()

	if oldPT.EffectiveKind() != newPT.EffectiveKind() {
		report.add(DriftChange{
			Field:    "kind",
			Kind:     "post_type_kind_changed",
			Breaking: true,
			Message:  fmt.Sprintf("post type kind changed from %q to %q", oldPT.EffectiveKind(), newPT.EffectiveKind()),
			OldValue: oldPT.EffectiveKind(),
			NewValue: newPT.EffectiveKind(),
		})
	}

	compareCapability(&report, "capabilities.draft", oldPT.Capabilities.Draft, newPT.Capabilities.Draft)
	compareCapability(&report, "capabilities.publish", oldPT.Capabilities.Publish, newPT.Capabilities.Publish)
	compareCapability(&report, "capabilities.schedule", oldPT.Capabilities.Schedule, newPT.Capabilities.Schedule)
	compareCapability(&report, "capabilities.delete", oldPT.Capabilities.Delete, newPT.Capabilities.Delete)
	compareCapability(&report, "capabilities.localize", oldPT.Capabilities.Localize, newPT.Capabilities.Localize)

	if oldPT.Instruction != newPT.Instruction {
		report.add(DriftChange{
			Field:    "instruction",
			Kind:     "instruction_updated",
			Breaking: false,
			Message:  "post type instruction updated",
		})
	}
	if oldPT.SingularName != newPT.SingularName || oldPT.PluralName != newPT.PluralName {
		report.add(DriftChange{
			Field:    "label",
			Kind:     "label_updated",
			Breaking: false,
			Message:  "post type display names updated",
		})
	}
	if oldPT.URLTemplate != newPT.URLTemplate {
		report.add(DriftChange{
			Field:    "urlTemplate",
			Kind:     "url_template_updated",
			Breaking: false,
			Message:  fmt.Sprintf("urlTemplate changed from %q to %q", oldPT.URLTemplate, newPT.URLTemplate),
			OldValue: oldPT.URLTemplate,
			NewValue: newPT.URLTemplate,
		})
	}
	if oldPT.DisplayField != newPT.DisplayField {
		report.add(DriftChange{
			Field:    "displayField",
			Kind:     "display_field_updated",
			Breaking: false,
			Message:  fmt.Sprintf("displayField changed from %q to %q", oldPT.DisplayField, newPT.DisplayField),
			OldValue: oldPT.DisplayField,
			NewValue: newPT.DisplayField,
		})
	}
	if oldPT.SlugSourceField != newPT.SlugSourceField {
		report.add(DriftChange{
			Field:    "slugSourceField",
			Kind:     "slug_source_field_updated",
			Breaking: false,
			Message:  fmt.Sprintf("slugSourceField changed from %q to %q", oldPT.SlugSourceField, newPT.SlugSourceField),
			OldValue: oldPT.SlugSourceField,
			NewValue: newPT.SlugSourceField,
		})
	}

	compareFieldLists(&report, "", oldPT.Fields, newPT.Fields, oldComps, newComps, visited)
	return report
}

// ClassifyComponentDrift compares oldComp against newComp.
func ClassifyComponentDrift(oldComp, newComp Component, oldComps, newComps map[string]Component) DriftReport {
	return classifyComponentDriftWithVisited(oldComp, newComp, oldComps, newComps, map[string]bool{})
}

func classifyComponentDriftWithVisited(oldComp, newComp Component, oldComps, newComps map[string]Component, visited map[string]bool) DriftReport {
	report := newDriftReport()
	visitKey := oldComp.Slug + "\x00" + newComp.Slug
	if oldComp.Slug != "" && oldComp.Slug == newComp.Slug {
		if visited[visitKey] {
			return report
		}
		visited[visitKey] = true
	}
	prefix := "components." + oldComp.Slug
	if oldComp.IsAIWritable() && !newComp.IsAIWritable() {
		report.add(DriftChange{
			Field:    prefix + ".aiWritable",
			Kind:     "component_made_non_ai_writable",
			Breaking: true,
			Message:  fmt.Sprintf("component %q aiWritable changed from true to false", oldComp.Slug),
			OldValue: true,
			NewValue: false,
		})
	} else if !oldComp.IsAIWritable() && newComp.IsAIWritable() {
		report.add(DriftChange{
			Field:    prefix + ".aiWritable",
			Kind:     "component_made_ai_writable",
			Breaking: false,
			Message:  fmt.Sprintf("component %q aiWritable changed from false to true", oldComp.Slug),
			OldValue: false,
			NewValue: true,
		})
	}
	if oldComp.Instruction != newComp.Instruction {
		report.add(DriftChange{
			Field:    prefix + ".instruction",
			Kind:     "instruction_updated",
			Breaking: false,
			Message:  fmt.Sprintf("component %q instruction updated", oldComp.Slug),
		})
	}
	if oldComp.Label != newComp.Label {
		report.add(DriftChange{
			Field:    prefix + ".label",
			Kind:     "label_updated",
			Breaking: false,
			Message:  fmt.Sprintf("component %q label updated", oldComp.Slug),
		})
	}
	compareFieldLists(&report, prefix, oldComp.Fields, newComp.Fields, oldComps, newComps, visited)
	return report
}

// ClassifySiteDrift compares two full site schemas (components + post types).
func ClassifySiteDrift(oldComps, newComps []Component, oldPTs, newPTs []PostType) DriftReport {
	report := newDriftReport()

	oldCompMap := make(map[string]Component, len(oldComps))
	for _, c := range oldComps {
		oldCompMap[c.Slug] = c
	}
	newCompMap := make(map[string]Component, len(newComps))
	for _, c := range newComps {
		newCompMap[c.Slug] = c
	}

	// Compare components.
	// Share one visited map across the entire site drift walk so every (oldComp, newComp)
	// pair is walked at most once across all 256 components and all post types (O(V + E)).
	sharedVisited := make(map[string]bool, len(oldCompMap)+len(newCompMap))
	compSlugs := unionSortedKeys(oldCompMap, newCompMap)
	for _, slug := range compSlugs {
		oldC, hasOld := oldCompMap[slug]
		newC, hasNew := newCompMap[slug]
		switch {
		case hasOld && !hasNew:
			report.add(DriftChange{
				Field:    "components." + slug,
				Kind:     "component_removed",
				Breaking: true,
				Message:  fmt.Sprintf("component %q was removed", slug),
			})
		case !hasOld && hasNew:
			report.add(DriftChange{
				Field:    "components." + slug,
				Kind:     "component_added",
				Breaking: false,
				Message:  fmt.Sprintf("component %q was added", slug),
			})
		default:
			if oldC.SchemaFingerprint != "" && oldC.SchemaFingerprint == newC.SchemaFingerprint &&
				oldC.Label == newC.Label && oldC.Instruction == newC.Instruction && oldC.IsAIWritable() == newC.IsAIWritable() {
				sharedVisited[slug+"\x00"+slug] = true
				continue
			}
			report.merge(classifyComponentDriftWithVisited(oldC, newC, oldCompMap, newCompMap, sharedVisited))
		}
	}

	// Compare post types.
	oldPTMap := make(map[string]PostType, len(oldPTs))
	for _, pt := range oldPTs {
		oldPTMap[pt.Slug] = pt
	}
	newPTMap := make(map[string]PostType, len(newPTs))
	for _, pt := range newPTs {
		newPTMap[pt.Slug] = pt
	}

	ptSlugs := unionSortedKeys(oldPTMap, newPTMap)
	for _, slug := range ptSlugs {
		oldPT, hasOld := oldPTMap[slug]
		newPT, hasNew := newPTMap[slug]
		switch {
		case hasOld && !hasNew:
			report.add(DriftChange{
				Field:    "postTypes." + slug,
				Kind:     "post_type_removed",
				Breaking: true,
				Message:  fmt.Sprintf("post type %q was removed", slug),
			})
		case !hasOld && hasNew:
			report.add(DriftChange{
				Field:    "postTypes." + slug,
				Kind:     "post_type_added",
				Breaking: false,
				Message:  fmt.Sprintf("post type %q was added", slug),
			})
		default:
			if oldPT.SchemaFingerprint != "" && oldPT.SchemaFingerprint == newPT.SchemaFingerprint &&
				oldPT.SingularName == newPT.SingularName && oldPT.PluralName == newPT.PluralName &&
				oldPT.Instruction == newPT.Instruction && oldPT.URLTemplate == newPT.URLTemplate &&
				oldPT.DisplayField == newPT.DisplayField && oldPT.SlugSourceField == newPT.SlugSourceField {
				continue
			}
			ptReport := classifyPostTypeDriftWithVisited(oldPT, newPT, oldCompMap, newCompMap, sharedVisited)
			for _, c := range ptReport.BreakingChanges {
				c.Field = prefixPath("postTypes."+slug, c.Field)
				report.add(c)
			}
			for _, c := range ptReport.NonBreakingChanges {
				c.Field = prefixPath("postTypes."+slug, c.Field)
				report.add(c)
			}
		}
	}

	return report
}

func compareCapability(report *DriftReport, path string, oldVal, newVal bool) {
	if oldVal == newVal {
		return
	}
	if oldVal && !newVal {
		report.add(DriftChange{
			Field:    path,
			Kind:     "capability_removed",
			Breaking: true,
			Message:  fmt.Sprintf("%s disabled", path),
			OldValue: true,
			NewValue: false,
		})
	} else {
		report.add(DriftChange{
			Field:    path,
			Kind:     "capability_added",
			Breaking: false,
			Message:  fmt.Sprintf("%s enabled", path),
			OldValue: false,
			NewValue: true,
		})
	}
}

func compareFieldLists(report *DriftReport, prefix string, oldFields, newFields []FieldDefinition, oldComps, newComps map[string]Component, visited map[string]bool) {
	oldMap := make(map[string]FieldDefinition, len(oldFields))
	for _, f := range oldFields {
		oldMap[f.Key] = f
	}
	newMap := make(map[string]FieldDefinition, len(newFields))
	for _, f := range newFields {
		newMap[f.Key] = f
	}

	keys := unionSortedKeys(oldMap, newMap)
	for _, key := range keys {
		path := prefixPath(prefix, key)
		oldF, hasOld := oldMap[key]
		newF, hasNew := newMap[key]

		switch {
		case hasOld && !hasNew:
			report.add(DriftChange{
				Field:    path,
				Kind:     "field_removed",
				Breaking: true,
				Message:  fmt.Sprintf("field %q was removed", path),
			})
		case !hasOld && hasNew:
			switch {
			case newF.Required && newF.DefaultValue == nil:
				report.add(DriftChange{
					Field:    path,
					Kind:     "required_field_added_without_default",
					Breaking: true,
					Message:  fmt.Sprintf("new required field %q added without a defaultValue", path),
				})
			case newF.Required && newF.DefaultValue != nil:
				report.add(DriftChange{
					Field:    path,
					Kind:     "required_field_added_with_default",
					Breaking: false,
					Message:  fmt.Sprintf("new required field %q added with defaultValue", path),
				})
			default:
				report.add(DriftChange{
					Field:    path,
					Kind:     "optional_field_added",
					Breaking: false,
					Message:  fmt.Sprintf("new optional field %q added", path),
				})
			}
		default:
			compareField(report, path, oldF, newF, oldComps, newComps, visited)
		}
	}
}

func compareField(report *DriftReport, path string, oldF, newF FieldDefinition, oldComps, newComps map[string]Component, visited map[string]bool) {
	if oldF.Type != newF.Type {
		report.add(DriftChange{
			Field:    path,
			Kind:     "field_type_changed",
			Breaking: true,
			Message:  fmt.Sprintf("field %q type changed from %q to %q", path, oldF.Type, newF.Type),
			OldValue: oldF.Type,
			NewValue: newF.Type,
		})
		return
	}

	// Requiredness
	if !oldF.Required && newF.Required {
		report.add(DriftChange{
			Field:    path,
			Kind:     "field_made_required",
			Breaking: true,
			Message:  fmt.Sprintf("field %q changed from optional to required", path),
			OldValue: false,
			NewValue: true,
		})
	} else if oldF.Required && !newF.Required {
		report.add(DriftChange{
			Field:    path,
			Kind:     "field_made_optional",
			Breaking: false,
			Message:  fmt.Sprintf("field %q changed from required to optional", path),
			OldValue: true,
			NewValue: false,
		})
	}

	oldReqOn, newReqOn := oldF.EffectiveRequiredOn(), newF.EffectiveRequiredOn()
	if oldReqOn != newReqOn {
		if oldReqOn == RequiredOnPublish && newReqOn == RequiredOnDraft {
			if newF.Required {
				report.add(DriftChange{
					Field:    path,
					Kind:     "required_on_tightened",
					Breaking: true,
					Message:  fmt.Sprintf("field %q requiredOn tightened from %q to %q", path, oldReqOn, newReqOn),
					OldValue: oldReqOn,
					NewValue: newReqOn,
				})
			} else {
				report.add(DriftChange{
					Field:    path,
					Kind:     "required_on_updated",
					Breaking: false,
					Message:  fmt.Sprintf("optional field %q requiredOn updated from %q to %q", path, oldReqOn, newReqOn),
					OldValue: oldReqOn,
					NewValue: newReqOn,
				})
			}
		} else {
			report.add(DriftChange{
				Field:    path,
				Kind:     "required_on_relaxed",
				Breaking: false,
				Message:  fmt.Sprintf("field %q requiredOn relaxed from %q to %q", path, oldReqOn, newReqOn),
				OldValue: oldReqOn,
				NewValue: newReqOn,
			})
		}
	}

	// Writability / ReadOnly / AIWritable
	if oldF.IsWritable() && !newF.IsWritable() {
		report.add(DriftChange{
			Field:    path,
			Kind:     "field_made_non_writable",
			Breaking: true,
			Message:  fmt.Sprintf("field %q writable changed from true to false", path),
			OldValue: true,
			NewValue: false,
		})
	} else if !oldF.IsWritable() && newF.IsWritable() {
		report.add(DriftChange{
			Field:    path,
			Kind:     "field_made_writable",
			Breaking: false,
			Message:  fmt.Sprintf("field %q writable changed from false to true", path),
			OldValue: false,
			NewValue: true,
		})
	}

	if !oldF.ReadOnly && newF.ReadOnly {
		report.add(DriftChange{
			Field:    path,
			Kind:     "field_made_read_only",
			Breaking: true,
			Message:  fmt.Sprintf("field %q readOnly changed from false to true", path),
			OldValue: false,
			NewValue: true,
		})
	} else if oldF.ReadOnly && !newF.ReadOnly {
		report.add(DriftChange{
			Field:    path,
			Kind:     "field_made_editable",
			Breaking: false,
			Message:  fmt.Sprintf("field %q readOnly changed from true to false", path),
			OldValue: true,
			NewValue: false,
		})
	}

	if oldF.IsAIWritable() && !newF.IsAIWritable() {
		report.add(DriftChange{
			Field:    path,
			Kind:     "field_made_non_ai_writable",
			Breaking: true,
			Message:  fmt.Sprintf("field %q aiWritable changed from true to false", path),
			OldValue: true,
			NewValue: false,
		})
	} else if !oldF.IsAIWritable() && newF.IsAIWritable() {
		report.add(DriftChange{
			Field:    path,
			Kind:     "field_made_ai_writable",
			Breaking: false,
			Message:  fmt.Sprintf("field %q aiWritable changed from false to true", path),
			OldValue: false,
			NewValue: true,
		})
	}

	// Unique / Filterable / Sortable / Localized
	if !oldF.Unique && newF.Unique {
		report.add(DriftChange{
			Field:    path,
			Kind:     "unique_constraint_added",
			Breaking: true,
			Message:  fmt.Sprintf("field %q unique constraint enabled", path),
			OldValue: false,
			NewValue: true,
		})
	} else if oldF.Unique && !newF.Unique {
		report.add(DriftChange{
			Field:    path,
			Kind:     "unique_constraint_removed",
			Breaking: false,
			Message:  fmt.Sprintf("field %q unique constraint removed", path),
			OldValue: true,
			NewValue: false,
		})
	}

	if oldF.Filterable && !newF.Filterable {
		report.add(DriftChange{
			Field:    path,
			Kind:     "filterable_removed",
			Breaking: true,
			Message:  fmt.Sprintf("field %q is no longer filterable", path),
			OldValue: true,
			NewValue: false,
		})
	} else if !oldF.Filterable && newF.Filterable {
		report.add(DriftChange{
			Field:    path,
			Kind:     "filterable_added",
			Breaking: false,
			Message:  fmt.Sprintf("field %q is now filterable", path),
			OldValue: false,
			NewValue: true,
		})
	}

	if oldF.Sortable && !newF.Sortable {
		report.add(DriftChange{
			Field:    path,
			Kind:     "sortable_removed",
			Breaking: true,
			Message:  fmt.Sprintf("field %q is no longer sortable", path),
			OldValue: true,
			NewValue: false,
		})
	} else if !oldF.Sortable && newF.Sortable {
		report.add(DriftChange{
			Field:    path,
			Kind:     "sortable_added",
			Breaking: false,
			Message:  fmt.Sprintf("field %q is now sortable", path),
			OldValue: false,
			NewValue: true,
		})
	}

	if oldF.Localized != newF.Localized {
		report.add(DriftChange{
			Field:    path,
			Kind:     "localized_changed",
			Breaking: true,
			Message:  fmt.Sprintf("field %q localized changed from %v to %v", path, oldF.Localized, newF.Localized),
			OldValue: oldF.Localized,
			NewValue: newF.Localized,
		})
	}

	// Deprecation & ReplacedBy (always non-breaking).
	if !oldF.Deprecated && newF.Deprecated {
		report.add(DriftChange{
			Field:    path,
			Kind:     "field_deprecated",
			Breaking: false,
			Message:  fmt.Sprintf("field %q marked deprecated", path),
			OldValue: false,
			NewValue: true,
		})
	} else if oldF.Deprecated && !newF.Deprecated {
		report.add(DriftChange{
			Field:    path,
			Kind:     "field_undeprecated",
			Breaking: false,
			Message:  fmt.Sprintf("field %q unmarked deprecated", path),
			OldValue: true,
			NewValue: false,
		})
	}
	if oldF.ReplacedBy != newF.ReplacedBy {
		report.add(DriftChange{
			Field:    path,
			Kind:     "replaced_by_updated",
			Breaking: false,
			Message:  fmt.Sprintf("field %q replacedBy changed from %q to %q", path, oldF.ReplacedBy, newF.ReplacedBy),
			OldValue: oldF.ReplacedBy,
			NewValue: newF.ReplacedBy,
		})
	}

	// DefaultValue comparison (parity with fingerprint.go).
	oldDef := canonicalizeAny(oldF.DefaultValue)
	newDef := canonicalizeAny(newF.DefaultValue)
	if !reflect.DeepEqual(oldDef, newDef) {
		if newF.Required && oldF.DefaultValue != nil && newF.DefaultValue == nil {
			report.add(DriftChange{
				Field:    path,
				Kind:     "default_value_removed",
				Breaking: true,
				Message:  fmt.Sprintf("required field %q defaultValue removed", path),
				OldValue: oldF.DefaultValue,
			})
		} else {
			report.add(DriftChange{
				Field:    path,
				Kind:     "default_value_updated",
				Breaking: false,
				Message:  fmt.Sprintf("field %q defaultValue updated", path),
				OldValue: oldF.DefaultValue,
				NewValue: newF.DefaultValue,
			})
		}
	}

	// Constraints
	compareConstraints(report, path, oldF.Type, oldF.Constraints, newF.Constraints, oldComps, newComps, visited)

	// Cosmetic changes (always non-breaking).
	if oldF.Instruction != newF.Instruction {
		report.add(DriftChange{
			Field:    path,
			Kind:     "instruction_updated",
			Breaking: false,
			Message:  fmt.Sprintf("field %q instruction updated", path),
		})
	}
	if oldF.Description != newF.Description {
		report.add(DriftChange{
			Field:    path,
			Kind:     "description_updated",
			Breaking: false,
			Message:  fmt.Sprintf("field %q description updated", path),
		})
	}
	if oldF.Label != newF.Label {
		report.add(DriftChange{
			Field:    path,
			Kind:     "label_updated",
			Breaking: false,
			Message:  fmt.Sprintf("field %q label updated", path),
		})
	}
	if !reflect.DeepEqual(oldF.UI, newF.UI) {
		report.add(DriftChange{
			Field:    path,
			Kind:     "ui_updated",
			Breaking: false,
			Message:  fmt.Sprintf("field %q UI hints updated", path),
		})
	}
}

func compareConstraints(report *DriftReport, path string, ft FieldType, oldC, newC FieldConstraints, oldComps, newComps map[string]Component, visited map[string]bool) {
	switch ft {
	case FieldTypeString, FieldTypeText, FieldTypeSlug:
		compareIntLowerBound(report, path, "minLength", oldC.MinLength, newC.MinLength)
		compareIntUpperBound(report, path, "maxLength", oldC.MaxLength, newC.MaxLength)
		compareIntUpperBound(report, path, "maxLines", oldC.MaxLines, newC.MaxLines)
		if oldC.EffectiveLengthUnit() != newC.EffectiveLengthUnit() {
			breaking := oldC.EffectiveLengthUnit() == LengthUnitGraphemes && newC.EffectiveLengthUnit() == LengthUnitUTF16
			report.add(DriftChange{
				Field:    path,
				Kind:     "length_unit_changed",
				Breaking: breaking,
				Message:  fmt.Sprintf("field %q lengthUnit changed from %q to %q", path, oldC.EffectiveLengthUnit(), newC.EffectiveLengthUnit()),
				OldValue: oldC.EffectiveLengthUnit(),
				NewValue: newC.EffectiveLengthUnit(),
			})
		}
		if ft == FieldTypeString && oldC.EffectiveFormat() != newC.EffectiveFormat() {
			breaking := newC.EffectiveFormat() != StringFormatPlain
			report.add(DriftChange{
				Field:    path,
				Kind:     "format_changed",
				Breaking: breaking,
				Message:  fmt.Sprintf("field %q format changed from %q to %q", path, oldC.EffectiveFormat(), newC.EffectiveFormat()),
				OldValue: oldC.EffectiveFormat(),
				NewValue: newC.EffectiveFormat(),
			})
		}
		if oldC.Pattern != newC.Pattern {
			breaking := newC.Pattern != ""
			kind := "pattern_changed"
			if !breaking {
				kind = "pattern_removed"
			}
			report.add(DriftChange{
				Field:    path,
				Kind:     kind,
				Breaking: breaking,
				Message:  fmt.Sprintf("field %q pattern changed", path),
				OldValue: oldC.Pattern,
				NewValue: newC.Pattern,
			})
		}
		if !oldC.Trim && newC.Trim {
			report.add(DriftChange{
				Field:    path,
				Kind:     "trim_enabled",
				Breaking: true,
				Message:  fmt.Sprintf("field %q trim enabled", path),
				OldValue: false,
				NewValue: true,
			})
		} else if oldC.Trim && !newC.Trim {
			report.add(DriftChange{
				Field:    path,
				Kind:     "trim_disabled",
				Breaking: false,
				Message:  fmt.Sprintf("field %q trim disabled", path),
				OldValue: true,
				NewValue: false,
			})
		}
		if !oldC.DisallowHTML && newC.DisallowHTML {
			report.add(DriftChange{
				Field:    path,
				Kind:     "disallow_html_enabled",
				Breaking: true,
				Message:  fmt.Sprintf("field %q disallowHtml enabled", path),
			})
		} else if oldC.DisallowHTML && !newC.DisallowHTML {
			report.add(DriftChange{
				Field:    path,
				Kind:     "disallow_html_disabled",
				Breaking: false,
				Message:  fmt.Sprintf("field %q disallowHtml disabled", path),
			})
		}

	case FieldTypeRichHTML:
		compareIntLowerBound(report, path, "minWords", oldC.MinWords, newC.MinWords)
		compareIntUpperBound(report, path, "maxWords", oldC.MaxWords, newC.MaxWords)
		compareInt64UpperBound(report, path, "maxBytes", oldC.MaxBytes, newC.MaxBytes)
		compareAllowlist(report, path, "allowedBlocks", oldC.AllowedBlocks, newC.AllowedBlocks, true)
		compareAllowlist(report, path, "allowedMarks", oldC.AllowedMarks, newC.AllowedMarks, true)
		compareAllowlist(report, path, "allowedComponents", oldC.AllowedComponents, newC.AllowedComponents, false)
		// Also compare component definitions for components allowed in both versions.
		oldAllowed := stringSet(oldC.AllowedComponents)
		var commonAllowed []string
		for _, slug := range sortedUniqueStrings(newC.AllowedComponents) {
			if _, ok := oldAllowed[slug]; ok {
				commonAllowed = append(commonAllowed, slug)
			}
		}
		for _, slug := range commonAllowed {
			visitKey := slug + "\x00" + slug
			if visited[visitKey] {
				continue
			}
			oldComp, hasOld := oldComps[slug]
			newComp, hasNew := newComps[slug]
			if !hasOld || !hasNew {
				continue
			}
			visited[visitKey] = true
			compPath := "components." + slug
			compareComponentAIWritable(report, compPath, slug, slug, oldComps, newComps)
			compareFieldLists(report, compPath, oldComp.Fields, newComp.Fields, oldComps, newComps, visited)
		}
		if !oldC.DisallowH1 && newC.DisallowH1 {
			report.add(DriftChange{Field: path, Kind: "disallow_h1_enabled", Breaking: true, Message: fmt.Sprintf("field %q disallowH1 enabled", path)})
		} else if oldC.DisallowH1 && !newC.DisallowH1 {
			report.add(DriftChange{Field: path, Kind: "disallow_h1_disabled", Breaking: false, Message: fmt.Sprintf("field %q disallowH1 disabled", path)})
		}
		compareOptBoolFeature(report, path, "allowInlineMedia", oldC.AllowInlineMedia, newC.AllowInlineMedia, true)
		compareOptBoolFeature(report, path, "allowEmbeds", oldC.AllowEmbeds, newC.AllowEmbeds, false)
		compareOptBoolFeature(report, path, "allowChecklists", oldC.AllowChecklists, newC.AllowChecklists, false)
		if oldC.EffectiveStrictness() != newC.EffectiveStrictness() {
			breaking := newC.EffectiveStrictness() == StrictnessStrict
			report.add(DriftChange{
				Field:    path,
				Kind:     "strictness_changed",
				Breaking: breaking,
				Message:  fmt.Sprintf("field %q strictness changed from %q to %q", path, oldC.EffectiveStrictness(), newC.EffectiveStrictness()),
				OldValue: oldC.EffectiveStrictness(),
				NewValue: newC.EffectiveStrictness(),
			})
		}

	case FieldTypeNumber:
		if !oldC.Integer && newC.Integer {
			report.add(DriftChange{Field: path, Kind: "integer_constraint_added", Breaking: true, Message: fmt.Sprintf("field %q restricted to integers", path)})
		} else if oldC.Integer && !newC.Integer {
			report.add(DriftChange{Field: path, Kind: "integer_constraint_removed", Breaking: false, Message: fmt.Sprintf("field %q now allows floating-point numbers", path)})
		}
		compareFloatLowerBound(report, path, "min", oldC.Min, newC.Min)
		compareFloatUpperBound(report, path, "max", oldC.Max, newC.Max)
		if !floatPtrEqual(oldC.Step, newC.Step) {
			breaking := newC.Step != nil
			report.add(DriftChange{
				Field:    path,
				Kind:     "step_changed",
				Breaking: breaking,
				Message:  fmt.Sprintf("field %q step constraint changed", path),
			})
		}
		compareIntUpperBound(report, path, "precision", oldC.Precision, newC.Precision)

	case FieldTypeDate:
		compareStringLowerBound(report, path, "minDate", oldC.MinDate, newC.MinDate)
		compareStringUpperBound(report, path, "maxDate", oldC.MaxDate, newC.MaxDate)

	case FieldTypeDateTime:
		compareDateTimeLowerBound(report, path, "minDateTime", oldC.MinDateTime, newC.MinDateTime)
		compareDateTimeUpperBound(report, path, "maxDateTime", oldC.MaxDateTime, newC.MaxDateTime)

	case FieldTypeTime:
		compareTimeLowerBound(report, path, "minTime", oldC.MinTime, newC.MinTime)
		compareTimeUpperBound(report, path, "maxTime", oldC.MaxTime, newC.MaxTime)

	case FieldTypeURL:
		compareAllowlist(report, path, "allowedSchemes", oldC.AllowedSchemes, newC.AllowedSchemes, true)
		compareAllowlist(report, path, "allowedHosts", oldC.AllowedHosts, newC.AllowedHosts, true)
		if oldC.AllowRelative && !newC.AllowRelative {
			report.add(DriftChange{Field: path, Kind: "allow_relative_disabled", Breaking: true, Message: fmt.Sprintf("field %q allowRelative disabled", path)})
		} else if !oldC.AllowRelative && newC.AllowRelative {
			report.add(DriftChange{Field: path, Kind: "allow_relative_enabled", Breaking: false, Message: fmt.Sprintf("field %q allowRelative enabled", path)})
		}

	case FieldTypeSelect:
		if oldC.Multiple != newC.Multiple {
			report.add(DriftChange{
				Field:    path,
				Kind:     "select_multiple_changed",
				Breaking: true,
				Message:  fmt.Sprintf("field %q multiple changed from %v to %v", path, oldC.Multiple, newC.Multiple),
				OldValue: oldC.Multiple,
				NewValue: newC.Multiple,
			})
		}
		compareIntLowerBound(report, path, "minItems", oldC.MinItems, newC.MinItems)
		compareIntUpperBound(report, path, "maxItems", oldC.MaxItems, newC.MaxItems)
		if oldC.AllowCustom && !newC.AllowCustom {
			report.add(DriftChange{Field: path, Kind: "allow_custom_disabled", Breaking: true, Message: fmt.Sprintf("field %q allowCustom disabled", path)})
		} else if !oldC.AllowCustom && newC.AllowCustom {
			report.add(DriftChange{Field: path, Kind: "allow_custom_enabled", Breaking: false, Message: fmt.Sprintf("field %q allowCustom enabled", path)})
		}
		oldVals := make([]string, 0, len(oldC.Options))
		for _, o := range oldC.Options {
			oldVals = append(oldVals, o.Value)
		}
		newVals := make([]string, 0, len(newC.Options))
		for _, o := range newC.Options {
			newVals = append(newVals, o.Value)
		}
		compareSelectOptions(report, path, oldVals, newVals)

	case FieldTypeReference:
		if oldC.Multiple != newC.Multiple {
			report.add(DriftChange{
				Field:    path,
				Kind:     "reference_multiple_changed",
				Breaking: true,
				Message:  fmt.Sprintf("field %q reference.multiple changed from %v to %v", path, oldC.Multiple, newC.Multiple),
				OldValue: oldC.Multiple,
				NewValue: newC.Multiple,
			})
		}
		compareIntLowerBound(report, path, "minItems", oldC.MinItems, newC.MinItems)
		compareIntUpperBound(report, path, "maxItems", oldC.MaxItems, newC.MaxItems)
		compareReferenceTargets(report, path, oldC.Targets, newC.Targets)
		if oldC.EffectiveIntegrity() != newC.EffectiveIntegrity() {
			breaking := newC.EffectiveIntegrity() == IntegrityStrong
			report.add(DriftChange{
				Field:    path,
				Kind:     "reference_integrity_changed",
				Breaking: breaking,
				Message:  fmt.Sprintf("field %q integrity changed from %q to %q", path, oldC.EffectiveIntegrity(), newC.EffectiveIntegrity()),
				OldValue: oldC.EffectiveIntegrity(),
				NewValue: newC.EffectiveIntegrity(),
			})
		}

	case FieldTypeImage, FieldTypeAudio, FieldTypeVideo, FieldTypeFile:
		oldAlt, newAlt := oldC.EffectiveRequireAlt(ft), newC.EffectiveRequireAlt(ft)
		if !oldAlt && newAlt {
			report.add(DriftChange{Field: path, Kind: "require_alt_enabled", Breaking: true, Message: fmt.Sprintf("field %q requireAlt enabled", path)})
		} else if oldAlt && !newAlt {
			report.add(DriftChange{Field: path, Kind: "require_alt_disabled", Breaking: false, Message: fmt.Sprintf("field %q requireAlt disabled", path)})
		}
		compareAllowlist(report, path, "allowedMimeTypes", oldC.AllowedMimeTypes, newC.AllowedMimeTypes, true)
		compareInt64UpperBound(report, path, "maxBytes", oldC.MaxBytes, newC.MaxBytes)
		compareIntLowerBound(report, path, "minWidth", oldC.MinWidth, newC.MinWidth)
		compareIntLowerBound(report, path, "minHeight", oldC.MinHeight, newC.MinHeight)
		compareInt64UpperBound(report, path, "maxDurationMs", oldC.MaxDurationMs, newC.MaxDurationMs)
		if oldC.AspectRatio != newC.AspectRatio {
			breaking := newC.AspectRatio != ""
			report.add(DriftChange{
				Field:    path,
				Kind:     "aspect_ratio_changed",
				Breaking: breaking,
				Message:  fmt.Sprintf("field %q aspectRatio changed from %q to %q", path, oldC.AspectRatio, newC.AspectRatio),
				OldValue: oldC.AspectRatio,
				NewValue: newC.AspectRatio,
			})
		}

	case FieldTypeObject:
		compareResolvedObjectFields(report, path, oldC.ComponentRef, oldC.Fields, newC.ComponentRef, newC.Fields, oldComps, newComps, visited)

	case FieldTypeList:
		compareIntLowerBound(report, path, "minItems", oldC.MinItems, newC.MinItems)
		compareIntUpperBound(report, path, "maxItems", oldC.MaxItems, newC.MaxItems)
		if !oldC.UniqueItems && newC.UniqueItems {
			report.add(DriftChange{Field: path, Kind: "unique_items_enabled", Breaking: true, Message: fmt.Sprintf("field %q uniqueItems enabled", path)})
		} else if oldC.UniqueItems && !newC.UniqueItems {
			report.add(DriftChange{Field: path, Kind: "unique_items_disabled", Breaking: false, Message: fmt.Sprintf("field %q uniqueItems disabled", path)})
		}
		compareListItemSpec(report, path, oldC.Of, newC.Of, oldComps, newComps, visited)

	case FieldTypeJSON:
		compareInt64UpperBound(report, path, "maxBytes", oldC.MaxBytes, newC.MaxBytes)
		oldNorm := normalizeRawJSON(oldC.JSONSchema)
		newNorm := normalizeRawJSON(newC.JSONSchema)
		if !bytes.Equal(oldNorm, newNorm) {
			breaking := len(newNorm) > 0
			report.add(DriftChange{
				Field:    path,
				Kind:     "json_schema_changed",
				Breaking: breaking,
				Message:  fmt.Sprintf("field %q jsonSchema changed", path),
			})
		}
	}
}

func compareResolvedObjectFields(
	report *DriftReport,
	path string,
	oldRef string,
	oldInline []FieldDefinition,
	newRef string,
	newInline []FieldDefinition,
	oldComps, newComps map[string]Component,
	visited map[string]bool,
) {
	compareComponentAIWritable(report, path, oldRef, newRef, oldComps, newComps)
	if oldRef != "" && newRef != "" {
		visitKey := oldRef + "\x00" + newRef
		if visited[visitKey] {
			return
		}
		visited[visitKey] = true
		targetPath := path
		if oldRef == newRef {
			targetPath = "components." + oldRef
		}
		compareFieldLists(report, targetPath, oldComps[oldRef].Fields, newComps[newRef].Fields, oldComps, newComps, visited)
		return
	}
	// Mixed inline vs ComponentRef branch: resolve directly from comps[ref].Fields
	// without consulting or mutating the sibling component-to-component visited set
	// (prevents a sibling field that already compared ref vs ref from zeroing out
	// this field's comparison and missing breaking type changes).
	oldFields := resolveObjectFieldsDirect(oldRef, oldInline, oldComps)
	newFields := resolveObjectFieldsDirect(newRef, newInline, newComps)
	compareFieldLists(report, path, oldFields, newFields, oldComps, newComps, visited)
}

func resolveObjectFieldsDirect(compRef string, inline []FieldDefinition, comps map[string]Component) []FieldDefinition {
	if compRef != "" {
		if comp, ok := comps[compRef]; ok {
			return comp.Fields
		}
		return nil
	}
	return inline
}

func compareListItemSpec(report *DriftReport, path string, oldOf, newOf *ListItemSpec, oldComps, newComps map[string]Component, visited map[string]bool) {
	if oldOf == nil && newOf == nil {
		return
	}
	if oldOf == nil || newOf == nil {
		report.add(DriftChange{
			Field:    path,
			Kind:     "list_item_schema_changed",
			Breaking: true,
			Message:  fmt.Sprintf("field %q list item specification changed", path),
		})
		return
	}

	oldHasVariants := len(oldOf.Variants) > 0
	newHasVariants := len(newOf.Variants) > 0
	if oldHasVariants != newHasVariants {
		report.add(DriftChange{
			Field:    path,
			Kind:     "list_item_schema_changed",
			Breaking: true,
			Message:  fmt.Sprintf("field %q switched between typed variants and uniform list items", path),
		})
		return
	}

	if oldHasVariants && newHasVariants {
		oldVMap := make(map[string]ListVariant, len(oldOf.Variants))
		for _, v := range oldOf.Variants {
			oldVMap[v.Type] = v
		}
		newVMap := make(map[string]ListVariant, len(newOf.Variants))
		for _, v := range newOf.Variants {
			newVMap[v.Type] = v
		}
		types := unionSortedKeys(oldVMap, newVMap)
		for _, vt := range types {
			ov, hasOld := oldVMap[vt]
			nv, hasNew := newVMap[vt]
			vp := path + "[type=" + vt + "]"
			switch {
			case hasOld && !hasNew:
				report.add(DriftChange{
					Field:    vp,
					Kind:     "list_variant_removed",
					Breaking: true,
					Message:  fmt.Sprintf("list variant %q removed from %q", vt, path),
				})
			case !hasOld && hasNew:
				report.add(DriftChange{
					Field:    vp,
					Kind:     "list_variant_added",
					Breaking: false,
					Message:  fmt.Sprintf("list variant %q added to %q", vt, path),
				})
			default:
				compareResolvedObjectFields(report, vp, ov.ComponentRef, ov.Fields, nv.ComponentRef, nv.Fields, oldComps, newComps, visited)
			}
		}
		return
	}

	oldKind := effectiveListItemType(oldOf)
	newKind := effectiveListItemType(newOf)
	if oldKind != newKind {
		report.add(DriftChange{
			Field:    path,
			Kind:     "list_item_type_changed",
			Breaking: true,
			Message:  fmt.Sprintf("field %q list item type changed from %q to %q", path, oldKind, newKind),
			OldValue: oldKind,
			NewValue: newKind,
		})
		return
	}

	if oldKind == FieldTypeObject {
		oldRef, oldInline := resolveListItemObjectSource(oldOf)
		newRef, newInline := resolveListItemObjectSource(newOf)
		compareResolvedObjectFields(report, path+"[]", oldRef, oldInline, newRef, newInline, oldComps, newComps, visited)
		return
	}

	var oc, nc FieldConstraints
	if oldOf.Constraints != nil {
		oc = *oldOf.Constraints
	}
	if newOf.Constraints != nil {
		nc = *newOf.Constraints
	}
	compareConstraints(report, path+"[]", oldKind, oc, nc, oldComps, newComps, visited)
}

func resolveListItemObjectSource(spec *ListItemSpec) (string, []FieldDefinition) {
	if spec == nil {
		return "", nil
	}
	if spec.ComponentRef != "" || len(spec.Fields) > 0 {
		return spec.ComponentRef, spec.Fields
	}
	if spec.Constraints != nil {
		return spec.Constraints.ComponentRef, spec.Constraints.Fields
	}
	return "", nil
}

func effectiveListItemType(spec *ListItemSpec) FieldType {
	if spec == nil {
		return ""
	}
	if spec.ComponentRef != "" || len(spec.Fields) > 0 {
		return FieldTypeObject
	}
	if spec.Type != "" {
		return spec.Type
	}
	if spec.Constraints != nil {
		if spec.Constraints.ComponentRef != "" || len(spec.Constraints.Fields) > 0 {
			return FieldTypeObject
		}
		if spec.Constraints.Of != nil {
			return FieldTypeList
		}
		if len(spec.Constraints.AllowedComponents) > 0 {
			return FieldTypeRichHTML
		}
		if len(spec.Constraints.Targets) > 0 {
			return FieldTypeReference
		}
	}
	return ""
}

func compareComponentAIWritable(report *DriftReport, path, oldRef, newRef string, oldComps, newComps map[string]Component) {
	if oldRef == "" && newRef == "" {
		return
	}
	oldWritable := true
	if oldRef != "" {
		if comp, ok := oldComps[oldRef]; ok {
			oldWritable = comp.IsAIWritable()
		}
	}
	newWritable := true
	if newRef != "" {
		if comp, ok := newComps[newRef]; ok {
			newWritable = comp.IsAIWritable()
		}
	}
	if oldWritable && !newWritable {
		report.add(DriftChange{
			Field:    path,
			Kind:     "component_made_non_ai_writable",
			Breaking: true,
			Message:  fmt.Sprintf("field %q referenced component aiWritable changed from true to false", path),
			OldValue: true,
			NewValue: false,
		})
	} else if !oldWritable && newWritable {
		report.add(DriftChange{
			Field:    path,
			Kind:     "component_made_ai_writable",
			Breaking: false,
			Message:  fmt.Sprintf("field %q referenced component aiWritable changed from false to true", path),
			OldValue: false,
			NewValue: true,
		})
	}
}

func compareIntLowerBound(report *DriftReport, path, name string, oldVal, newVal *int) {
	oldN := 0
	if oldVal != nil {
		oldN = *oldVal
	}
	newN := 0
	if newVal != nil {
		newN = *newVal
	}
	if oldN == newN {
		return
	}
	if newN > oldN {
		report.add(DriftChange{
			Field:    path,
			Kind:     camelToSnake(name) + "_tightened",
			Breaking: true,
			Message:  fmt.Sprintf("field %q %s raised from %d to %d", path, name, oldN, newN),
			OldValue: oldN,
			NewValue: newN,
		})
	} else {
		report.add(DriftChange{
			Field:    path,
			Kind:     camelToSnake(name) + "_relaxed",
			Breaking: false,
			Message:  fmt.Sprintf("field %q %s lowered from %d to %d", path, name, oldN, newN),
			OldValue: oldN,
			NewValue: newN,
		})
	}
}

func compareIntUpperBound(report *DriftReport, path, name string, oldVal, newVal *int) {
	if oldVal == nil && newVal == nil {
		return
	}
	if oldVal == nil && newVal != nil {
		report.add(DriftChange{
			Field:    path,
			Kind:     camelToSnake(name) + "_tightened",
			Breaking: true,
			Message:  fmt.Sprintf("field %q %s cap added (%d)", path, name, *newVal),
			NewValue: *newVal,
		})
		return
	}
	if oldVal != nil && newVal == nil {
		report.add(DriftChange{
			Field:    path,
			Kind:     camelToSnake(name) + "_relaxed",
			Breaking: false,
			Message:  fmt.Sprintf("field %q %s cap removed (was %d)", path, name, *oldVal),
			OldValue: *oldVal,
		})
		return
	}
	if *oldVal == *newVal {
		return
	}
	if *newVal < *oldVal {
		report.add(DriftChange{
			Field:    path,
			Kind:     camelToSnake(name) + "_tightened",
			Breaking: true,
			Message:  fmt.Sprintf("field %q %s tightened from %d to %d", path, name, *oldVal, *newVal),
			OldValue: *oldVal,
			NewValue: *newVal,
		})
	} else {
		report.add(DriftChange{
			Field:    path,
			Kind:     camelToSnake(name) + "_relaxed",
			Breaking: false,
			Message:  fmt.Sprintf("field %q %s raised from %d to %d", path, name, *oldVal, *newVal),
			OldValue: *oldVal,
			NewValue: *newVal,
		})
	}
}

func compareInt64UpperBound(report *DriftReport, path, name string, oldVal, newVal *int64) {
	if oldVal == nil && newVal == nil {
		return
	}
	if oldVal == nil && newVal != nil {
		report.add(DriftChange{
			Field:    path,
			Kind:     camelToSnake(name) + "_tightened",
			Breaking: true,
			Message:  fmt.Sprintf("field %q %s cap added (%d)", path, name, *newVal),
			NewValue: *newVal,
		})
		return
	}
	if oldVal != nil && newVal == nil {
		report.add(DriftChange{
			Field:    path,
			Kind:     camelToSnake(name) + "_relaxed",
			Breaking: false,
			Message:  fmt.Sprintf("field %q %s cap removed (was %d)", path, name, *oldVal),
			OldValue: *oldVal,
		})
		return
	}
	if *oldVal == *newVal {
		return
	}
	if *newVal < *oldVal {
		report.add(DriftChange{
			Field:    path,
			Kind:     camelToSnake(name) + "_tightened",
			Breaking: true,
			Message:  fmt.Sprintf("field %q %s tightened from %d to %d", path, name, *oldVal, *newVal),
			OldValue: *oldVal,
			NewValue: *newVal,
		})
	} else {
		report.add(DriftChange{
			Field:    path,
			Kind:     camelToSnake(name) + "_relaxed",
			Breaking: false,
			Message:  fmt.Sprintf("field %q %s raised from %d to %d", path, name, *oldVal, *newVal),
			OldValue: *oldVal,
			NewValue: *newVal,
		})
	}
}

func compareFloatLowerBound(report *DriftReport, path, name string, oldVal, newVal *float64) {
	if oldVal == nil && newVal == nil {
		return
	}
	if oldVal == nil && newVal != nil {
		report.add(DriftChange{
			Field:    path,
			Kind:     name + "_tightened",
			Breaking: true,
			Message:  fmt.Sprintf("field %q %s lower bound added (%v)", path, name, *newVal),
			NewValue: *newVal,
		})
		return
	}
	if oldVal != nil && newVal == nil {
		report.add(DriftChange{
			Field:    path,
			Kind:     name + "_relaxed",
			Breaking: false,
			Message:  fmt.Sprintf("field %q %s lower bound removed (was %v)", path, name, *oldVal),
			OldValue: *oldVal,
		})
		return
	}
	if *oldVal == *newVal {
		return
	}
	if *newVal > *oldVal {
		report.add(DriftChange{
			Field:    path,
			Kind:     name + "_tightened",
			Breaking: true,
			Message:  fmt.Sprintf("field %q %s raised from %v to %v", path, name, *oldVal, *newVal),
			OldValue: *oldVal,
			NewValue: *newVal,
		})
	} else {
		report.add(DriftChange{
			Field:    path,
			Kind:     name + "_relaxed",
			Breaking: false,
			Message:  fmt.Sprintf("field %q %s lowered from %v to %v", path, name, *oldVal, *newVal),
			OldValue: *oldVal,
			NewValue: *newVal,
		})
	}
}

func compareFloatUpperBound(report *DriftReport, path, name string, oldVal, newVal *float64) {
	if oldVal == nil && newVal == nil {
		return
	}
	if oldVal == nil && newVal != nil {
		report.add(DriftChange{
			Field:    path,
			Kind:     name + "_tightened",
			Breaking: true,
			Message:  fmt.Sprintf("field %q %s upper bound added (%v)", path, name, *newVal),
			NewValue: *newVal,
		})
		return
	}
	if oldVal != nil && newVal == nil {
		report.add(DriftChange{
			Field:    path,
			Kind:     name + "_relaxed",
			Breaking: false,
			Message:  fmt.Sprintf("field %q %s upper bound removed (was %v)", path, name, *oldVal),
			OldValue: *oldVal,
		})
		return
	}
	if *oldVal == *newVal {
		return
	}
	if *newVal < *oldVal {
		report.add(DriftChange{
			Field:    path,
			Kind:     name + "_tightened",
			Breaking: true,
			Message:  fmt.Sprintf("field %q %s lowered from %v to %v", path, name, *oldVal, *newVal),
			OldValue: *oldVal,
			NewValue: *newVal,
		})
	} else {
		report.add(DriftChange{
			Field:    path,
			Kind:     name + "_relaxed",
			Breaking: false,
			Message:  fmt.Sprintf("field %q %s raised from %v to %v", path, name, *oldVal, *newVal),
			OldValue: *oldVal,
			NewValue: *newVal,
		})
	}
}

func compareStringLowerBound(report *DriftReport, path, name, oldVal, newVal string) {
	if oldVal == newVal {
		return
	}
	if oldVal == "" && newVal != "" {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_tightened", Breaking: true, Message: fmt.Sprintf("field %q %s added (%s)", path, name, newVal), NewValue: newVal})
		return
	}
	if oldVal != "" && newVal == "" {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_relaxed", Breaking: false, Message: fmt.Sprintf("field %q %s removed (was %s)", path, name, oldVal), OldValue: oldVal})
		return
	}
	if newVal > oldVal {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_tightened", Breaking: true, Message: fmt.Sprintf("field %q %s raised from %s to %s", path, name, oldVal, newVal), OldValue: oldVal, NewValue: newVal})
	} else {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_relaxed", Breaking: false, Message: fmt.Sprintf("field %q %s lowered from %s to %s", path, name, oldVal, newVal), OldValue: oldVal, NewValue: newVal})
	}
}

func compareStringUpperBound(report *DriftReport, path, name, oldVal, newVal string) {
	if oldVal == newVal {
		return
	}
	if oldVal == "" && newVal != "" {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_tightened", Breaking: true, Message: fmt.Sprintf("field %q %s added (%s)", path, name, newVal), NewValue: newVal})
		return
	}
	if oldVal != "" && newVal == "" {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_relaxed", Breaking: false, Message: fmt.Sprintf("field %q %s removed (was %s)", path, name, oldVal), OldValue: oldVal})
		return
	}
	if newVal < oldVal {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_tightened", Breaking: true, Message: fmt.Sprintf("field %q %s tightened from %s to %s", path, name, oldVal, newVal), OldValue: oldVal, NewValue: newVal})
	} else {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_relaxed", Breaking: false, Message: fmt.Sprintf("field %q %s raised from %s to %s", path, name, oldVal, newVal), OldValue: oldVal, NewValue: newVal})
	}
}

func compareDateTimeLowerBound(report *DriftReport, path, name, oldVal, newVal string) {
	if oldVal == newVal {
		return
	}
	if oldVal == "" && newVal != "" {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_tightened", Breaking: true, Message: fmt.Sprintf("field %q %s added (%s)", path, name, newVal), NewValue: newVal})
		return
	}
	if oldVal != "" && newVal == "" {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_relaxed", Breaking: false, Message: fmt.Sprintf("field %q %s removed (was %s)", path, name, oldVal), OldValue: oldVal})
		return
	}
	oldT, err1 := time.Parse(time.RFC3339Nano, oldVal)
	newT, err2 := time.Parse(time.RFC3339Nano, newVal)
	if err1 != nil || err2 != nil {
		compareStringLowerBound(report, path, name, oldVal, newVal)
		return
	}
	oldUTC, newUTC := oldT.UTC(), newT.UTC()
	if newUTC.Equal(oldUTC) {
		return
	}
	if newUTC.After(oldUTC) {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_tightened", Breaking: true, Message: fmt.Sprintf("field %q %s raised from %s to %s", path, name, oldVal, newVal), OldValue: oldVal, NewValue: newVal})
	} else {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_relaxed", Breaking: false, Message: fmt.Sprintf("field %q %s lowered from %s to %s", path, name, oldVal, newVal), OldValue: oldVal, NewValue: newVal})
	}
}

func compareDateTimeUpperBound(report *DriftReport, path, name, oldVal, newVal string) {
	if oldVal == newVal {
		return
	}
	if oldVal == "" && newVal != "" {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_tightened", Breaking: true, Message: fmt.Sprintf("field %q %s added (%s)", path, name, newVal), NewValue: newVal})
		return
	}
	if oldVal != "" && newVal == "" {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_relaxed", Breaking: false, Message: fmt.Sprintf("field %q %s removed (was %s)", path, name, oldVal), OldValue: oldVal})
		return
	}
	oldT, err1 := time.Parse(time.RFC3339Nano, oldVal)
	newT, err2 := time.Parse(time.RFC3339Nano, newVal)
	if err1 != nil || err2 != nil {
		compareStringUpperBound(report, path, name, oldVal, newVal)
		return
	}
	oldUTC, newUTC := oldT.UTC(), newT.UTC()
	if newUTC.Equal(oldUTC) {
		return
	}
	if newUTC.Before(oldUTC) {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_tightened", Breaking: true, Message: fmt.Sprintf("field %q %s tightened from %s to %s", path, name, oldVal, newVal), OldValue: oldVal, NewValue: newVal})
	} else {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_relaxed", Breaking: false, Message: fmt.Sprintf("field %q %s raised from %s to %s", path, name, oldVal, newVal), OldValue: oldVal, NewValue: newVal})
	}
}

func compareTimeLowerBound(report *DriftReport, path, name, oldVal, newVal string) {
	if oldVal == newVal {
		return
	}
	if oldVal == "" && newVal != "" {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_tightened", Breaking: true, Message: fmt.Sprintf("field %q %s added (%s)", path, name, newVal), NewValue: newVal})
		return
	}
	if oldVal != "" && newVal == "" {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_relaxed", Breaking: false, Message: fmt.Sprintf("field %q %s removed (was %s)", path, name, oldVal), OldValue: oldVal})
		return
	}
	oldSec, ok1 := parseTimeOfDay(oldVal)
	newSec, ok2 := parseTimeOfDay(newVal)
	if !ok1 || !ok2 {
		compareStringLowerBound(report, path, name, oldVal, newVal)
		return
	}
	if newSec == oldSec {
		return
	}
	if newSec > oldSec {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_tightened", Breaking: true, Message: fmt.Sprintf("field %q %s raised from %s to %s", path, name, oldVal, newVal), OldValue: oldVal, NewValue: newVal})
	} else {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_relaxed", Breaking: false, Message: fmt.Sprintf("field %q %s lowered from %s to %s", path, name, oldVal, newVal), OldValue: oldVal, NewValue: newVal})
	}
}

func compareTimeUpperBound(report *DriftReport, path, name, oldVal, newVal string) {
	if oldVal == newVal {
		return
	}
	if oldVal == "" && newVal != "" {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_tightened", Breaking: true, Message: fmt.Sprintf("field %q %s added (%s)", path, name, newVal), NewValue: newVal})
		return
	}
	if oldVal != "" && newVal == "" {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_relaxed", Breaking: false, Message: fmt.Sprintf("field %q %s removed (was %s)", path, name, oldVal), OldValue: oldVal})
		return
	}
	oldSec, ok1 := parseTimeOfDay(oldVal)
	newSec, ok2 := parseTimeOfDay(newVal)
	if !ok1 || !ok2 {
		compareStringUpperBound(report, path, name, oldVal, newVal)
		return
	}
	if newSec == oldSec {
		return
	}
	if newSec < oldSec {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_tightened", Breaking: true, Message: fmt.Sprintf("field %q %s tightened from %s to %s", path, name, oldVal, newVal), OldValue: oldVal, NewValue: newVal})
	} else {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_relaxed", Breaking: false, Message: fmt.Sprintf("field %q %s raised from %s to %s", path, name, oldVal, newVal), OldValue: oldVal, NewValue: newVal})
	}
}

func compareAllowlist(report *DriftReport, path, name string, oldList, newList []string, emptyMeansUnrestricted bool) {
	oldSet := stringSet(oldList)
	newSet := stringSet(newList)

	if emptyMeansUnrestricted {
		if len(oldSet) == 0 && len(newSet) > 0 {
			report.add(DriftChange{
				Field:    path,
				Kind:     camelToSnake(name) + "_restricted",
				Breaking: true,
				Message:  fmt.Sprintf("field %q %s restricted to %v", path, name, sortedUniqueStrings(newList)),
				NewValue: sortedUniqueStrings(newList),
			})
			return
		}
		if len(oldSet) > 0 && len(newSet) == 0 {
			report.add(DriftChange{
				Field:    path,
				Kind:     camelToSnake(name) + "_unrestricted",
				Breaking: false,
				Message:  fmt.Sprintf("field %q %s restriction removed", path, name),
				OldValue: sortedUniqueStrings(oldList),
			})
			return
		}
	}

	var removed, added []string
	for k := range oldSet {
		if _, ok := newSet[k]; !ok {
			removed = append(removed, k)
		}
	}
	for k := range newSet {
		if _, ok := oldSet[k]; !ok {
			added = append(added, k)
		}
	}
	sort.Strings(removed)
	sort.Strings(added)

	for _, item := range removed {
		report.add(DriftChange{
			Field:    path,
			Kind:     camelToSnake(name) + "_removed",
			Breaking: true,
			Message:  fmt.Sprintf("field %q removed %q from %s", path, item, name),
			OldValue: item,
		})
	}
	for _, item := range added {
		report.add(DriftChange{
			Field:    path,
			Kind:     camelToSnake(name) + "_added",
			Breaking: false,
			Message:  fmt.Sprintf("field %q added %q to %s", path, item, name),
			NewValue: item,
		})
	}
}

func compareSelectOptions(report *DriftReport, path string, oldVals, newVals []string) {
	oldSet := stringSet(oldVals)
	newSet := stringSet(newVals)
	var removed, added []string
	for k := range oldSet {
		if _, ok := newSet[k]; !ok {
			removed = append(removed, k)
		}
	}
	for k := range newSet {
		if _, ok := oldSet[k]; !ok {
			added = append(added, k)
		}
	}
	sort.Strings(removed)
	sort.Strings(added)
	for _, v := range removed {
		report.add(DriftChange{
			Field:    path,
			Kind:     "select_option_removed",
			Breaking: true,
			Message:  fmt.Sprintf("field %q removed select option %q", path, v),
			OldValue: v,
		})
	}
	for _, v := range added {
		report.add(DriftChange{
			Field:    path,
			Kind:     "select_option_added",
			Breaking: false,
			Message:  fmt.Sprintf("field %q added select option %q", path, v),
			NewValue: v,
		})
	}
}

func compareReferenceTargets(report *DriftReport, path string, oldTargets, newTargets []string) {
	oldSet := stringSet(oldTargets)
	newSet := stringSet(newTargets)
	var removed, added []string
	for k := range oldSet {
		if _, ok := newSet[k]; !ok {
			removed = append(removed, k)
		}
	}
	for k := range newSet {
		if _, ok := oldSet[k]; !ok {
			added = append(added, k)
		}
	}
	sort.Strings(removed)
	sort.Strings(added)
	for _, t := range removed {
		report.add(DriftChange{
			Field:    path,
			Kind:     "reference_target_removed",
			Breaking: true,
			Message:  fmt.Sprintf("field %q removed reference target %q", path, t),
			OldValue: t,
		})
	}
	for _, t := range added {
		report.add(DriftChange{
			Field:    path,
			Kind:     "reference_target_added",
			Breaking: false,
			Message:  fmt.Sprintf("field %q added reference target %q", path, t),
			NewValue: t,
		})
	}
}

func compareOptBoolFeature(report *DriftReport, path, name string, oldPtr, newPtr *bool, defaultVal bool) {
	oldV := defaultVal
	if oldPtr != nil {
		oldV = *oldPtr
	}
	newV := defaultVal
	if newPtr != nil {
		newV = *newPtr
	}
	if oldV == newV {
		return
	}
	if oldV && !newV {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_disabled", Breaking: true, Message: fmt.Sprintf("field %q %s disabled", path, name)})
	} else {
		report.add(DriftChange{Field: path, Kind: camelToSnake(name) + "_enabled", Breaking: false, Message: fmt.Sprintf("field %q %s enabled", path, name)})
	}
}

func floatPtrEqual(a, b *float64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func normalizeRawJSON(raw json.RawMessage) []byte {
	if len(raw) == 0 {
		return nil
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return bytes.TrimSpace(raw)
	}
	b, err := json.Marshal(parsed)
	if err != nil {
		return bytes.TrimSpace(raw)
	}
	return b
}

func stringSet(in []string) map[string]struct{} {
	m := make(map[string]struct{}, len(in))
	for _, s := range in {
		m[s] = struct{}{}
	}
	return m
}

func unionSortedKeys[V any](a, b map[string]V) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		set[k] = struct{}{}
	}
	for k := range b {
		set[k] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func prefixPath(prefix, elem string) string {
	if prefix == "" {
		return elem
	}
	if elem == "" {
		return prefix
	}
	return prefix + "." + elem
}

func camelToSnake(s string) string {
	var out []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if i > 0 {
				out = append(out, '_')
			}
			out = append(out, c+('a'-'A'))
		} else {
			out = append(out, c)
		}
	}
	return string(out)
}
