package validate

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

// --- Primitive 11: select ---

func (v *entryValidator) validateSelect(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
	allowedSet := make(map[string]bool, len(f.Constraints.Options))
	allowedVals := make([]string, 0, len(f.Constraints.Options))
	for _, opt := range f.Constraints.Options {
		allowedSet[opt.Value] = true
		allowedVals = append(allowedVals, opt.Value)
	}

	if f.Constraints.Multiple {
		items, ok := toAnySlice(raw)
		if !ok {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "invalid_type",
				Message:     fmt.Sprintf("%s must be an array of strings", displayLabel(f.Label, path)),
				Constraint:  map[string]any{"expectedType": "array"},
				Instruction: instr,
			})
			return nil, false
		}

		before := len(*v.issues)
		if len(items) == 0 && v.isRequiredNow(f) && f.Constraints.MinItems == nil {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "required",
				Message:     fmt.Sprintf("%s must select at least one option", displayLabel(f.Label, path)),
				Constraint:  map[string]any{"requiredOn": f.EffectiveRequiredOn()},
				Instruction: instr,
			})
		}
		v.checkItemBounds(path, f.Label, instr, len(items), f.Constraints, "")

		out := make([]string, 0, len(items))
		seen := make(map[string]bool, len(items))
		for i, item := range items {
			itemPath := fmt.Sprintf("%s[%d]", path, i)
			s, ok := item.(string)
			if !ok {
				v.addIssue(domain.ValidationIssue{
					Field:       itemPath,
					Label:       f.Label,
					Code:        "invalid_type",
					Message:     fmt.Sprintf("%s must be a string", itemPath),
					Constraint:  map[string]any{"expectedType": "string"},
					Instruction: instr,
				})
				continue
			}
			if s == "" {
				v.addIssue(domain.ValidationIssue{
					Field:       itemPath,
					Label:       f.Label,
					Code:        "invalid_option",
					Message:     fmt.Sprintf("%s must not be empty", itemPath),
					Constraint:  map[string]any{"allowedValues": allowedVals},
					Instruction: instr,
				})
				continue
			}
			if !f.Constraints.AllowCustom && !allowedSet[s] {
				v.addIssue(domain.ValidationIssue{
					Field:       itemPath,
					Label:       f.Label,
					Code:        "invalid_option",
					Message:     fmt.Sprintf("%q is not an allowed option for %s", s, displayLabel(f.Label, path)),
					Constraint:  map[string]any{"allowedValues": allowedVals},
					Instruction: instr,
				})
				continue
			}
			if seen[s] {
				v.addIssue(domain.ValidationIssue{
					Field:       itemPath,
					Label:       f.Label,
					Code:        "duplicate_select_value",
					Message:     fmt.Sprintf("duplicate select value %q in %s", s, displayLabel(f.Label, path)),
					Instruction: instr,
				})
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
		return out, len(*v.issues) == before
	}

	s, ok := raw.(string)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be a string", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "string"},
			Instruction: instr,
		})
		return nil, false
	}
	if s == "" {
		if v.isRequiredNow(f) {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "required",
				Message:     fmt.Sprintf("%s is required", displayLabel(f.Label, path)),
				Constraint:  map[string]any{"requiredOn": f.EffectiveRequiredOn()},
				Instruction: instr,
			})
			return nil, false
		}
		if v.mode == ModeDraft {
			return s, true
		}
		if f.Constraints.AllowCustom {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "invalid_option",
				Message:     fmt.Sprintf("%s must not be empty", displayLabel(f.Label, path)),
				Instruction: instr,
			})
			return nil, false
		}
	}
	if !f.Constraints.AllowCustom && !allowedSet[s] {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_option",
			Message:     fmt.Sprintf("%q is not an allowed option for %s", s, displayLabel(f.Label, path)),
			Constraint:  map[string]any{"allowedValues": allowedVals},
			Instruction: instr,
		})
		return nil, false
	}
	return s, true
}

// --- Primitive 12: reference ---

func (v *entryValidator) validateReference(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
	searchEndpoint := v.referenceSearchEndpoint(path, f)
	integrity := f.Constraints.EffectiveIntegrity()

	if f.Constraints.Multiple {
		items, ok := toAnySlice(raw)
		if !ok {
			v.addIssue(domain.ValidationIssue{
				Field:          path,
				Label:          f.Label,
				Code:           "invalid_type",
				Message:        fmt.Sprintf("%s must be an array of reference ID strings", displayLabel(f.Label, path)),
				Constraint:     map[string]any{"expectedType": "array"},
				Instruction:    instr,
				SearchEndpoint: searchEndpoint,
			})
			return nil, false
		}

		before := len(*v.issues)
		if len(items) == 0 && v.isRequiredNow(f) && f.Constraints.MinItems == nil {
			v.addIssue(domain.ValidationIssue{
				Field:          path,
				Label:          f.Label,
				Code:           "required",
				Message:        fmt.Sprintf("%s must reference at least one entry", displayLabel(f.Label, path)),
				Constraint:     map[string]any{"requiredOn": f.EffectiveRequiredOn()},
				Instruction:    instr,
				SearchEndpoint: searchEndpoint,
			})
		}
		v.checkItemBounds(path, f.Label, instr, len(items), f.Constraints, searchEndpoint)

		out := make([]string, 0, len(items))
		seen := make(map[string]bool, len(items))
		for i, item := range items {
			itemPath := fmt.Sprintf("%s[%d]", path, i)
			id, ok := item.(string)
			if !ok || strings.TrimSpace(id) == "" {
				v.addIssue(domain.ValidationIssue{
					Field:          itemPath,
					Label:          f.Label,
					Code:           "invalid_reference",
					Message:        fmt.Sprintf("%s must be a non-empty entry ID string", itemPath),
					Instruction:    instr,
					SearchEndpoint: searchEndpoint,
				})
				continue
			}
			id = strings.TrimSpace(id)
			if seen[id] {
				v.addIssue(domain.ValidationIssue{
					Field:          itemPath,
					Label:          f.Label,
					Code:           "duplicate_reference_value",
					Message:        fmt.Sprintf("duplicate reference ID %q in %s", id, displayLabel(f.Label, path)),
					Instruction:    instr,
					SearchEndpoint: searchEndpoint,
				})
				continue
			}
			seen[id] = true
			out = append(out, id)
			v.result.References = append(v.result.References, ExtractedReference{
				FieldPath:       path,
				TargetPostTypes: cloneStrings(f.Constraints.Targets),
				TargetID:        id,
				Integrity:       integrity,
			})
		}
		if f.Constraints.MinItems != nil && len(seen) < *f.Constraints.MinItems && len(items) >= *f.Constraints.MinItems {
			v.addIssue(domain.ValidationIssue{
				Field:          path,
				Label:          f.Label,
				Code:           "min_items",
				Message:        fmt.Sprintf("%s must contain at least %d unique references (got %d)", displayLabel(f.Label, path), *f.Constraints.MinItems, len(seen)),
				Constraint:     map[string]any{"minItems": *f.Constraints.MinItems, "actualItems": len(seen)},
				Instruction:    instr,
				SearchEndpoint: searchEndpoint,
			})
		}
		return out, len(*v.issues) == before
	}

	id, ok := raw.(string)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:          path,
			Label:          f.Label,
			Code:           "invalid_type",
			Message:        fmt.Sprintf("%s must be a reference ID string", displayLabel(f.Label, path)),
			Constraint:     map[string]any{"expectedType": "string"},
			Instruction:    instr,
			SearchEndpoint: searchEndpoint,
		})
		return nil, false
	}
	id = strings.TrimSpace(id)
	if id == "" {
		if v.mode == ModeDraft && !v.isRequiredNow(f) {
			return "", true
		}
		v.addIssue(domain.ValidationIssue{
			Field:          path,
			Label:          f.Label,
			Code:           "invalid_reference",
			Message:        fmt.Sprintf("%s must be a non-empty entry ID string", displayLabel(f.Label, path)),
			Instruction:    instr,
			SearchEndpoint: searchEndpoint,
		})
		return nil, false
	}

	v.result.References = append(v.result.References, ExtractedReference{
		FieldPath:       path,
		TargetPostTypes: cloneStrings(f.Constraints.Targets),
		TargetID:        id,
		Integrity:       integrity,
	})
	return id, true
}

// --- Primitive 17: object ---

func (v *entryValidator) validateObject(
	path string,
	f schema.FieldDefinition,
	instr string,
	raw any,
	existingVal any,
	checkWritePermissions bool,
) (any, bool) {
	obj, ok := raw.(map[string]any)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be an object", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "object"},
			Instruction: instr,
		})
		return nil, false
	}

	existingObj, _ := existingVal.(map[string]any)
	before := len(*v.issues)

	if f.Constraints.ComponentRef != "" {
		comp, exists := v.components[f.Constraints.ComponentRef]
		if !exists {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "unknown_component",
				Message:     fmt.Sprintf("referenced component %q does not exist", f.Constraints.ComponentRef),
				Instruction: instr,
			})
			return nil, false
		}
		compInstr := comp.Instruction
		if compInstr == "" {
			compInstr = instr
		}
		if checkWritePermissions && !v.skipWritePermissions && isAgentActor(v.actorKind) && !comp.IsAIWritable() {
			if existingObj == nil || !jsonValuesEqual(existingObj, obj) {
				v.addIssue(domain.ValidationIssue{
					Field:       path,
					Label:       f.Label,
					Code:        "component_not_ai_writable",
					Message:     fmt.Sprintf("component %q is not writable by AI agents", comp.Slug),
					Instruction: compInstr,
				})
				return nil, false
			}
		}
		norm := v.validateObjectFields(path, f.Label, compInstr, comp.Fields, obj, existingObj, checkWritePermissions)
		return norm, len(*v.issues) == before
	}

	norm := v.validateObjectFields(path, f.Label, instr, f.Constraints.Fields, obj, existingObj, checkWritePermissions)
	return norm, len(*v.issues) == before
}

// --- Primitive 18: list ---

func (v *entryValidator) validateList(
	path string,
	f schema.FieldDefinition,
	instr string,
	raw any,
	existingVal any,
	checkWritePermissions bool,
) (any, bool) {
	items, ok := toAnySlice(raw)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be an array", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "array"},
			Instruction: instr,
		})
		return nil, false
	}

	existingItems, _ := toAnySlice(existingVal)
	before := len(*v.issues)
	if len(items) == 0 && v.isRequiredNow(f) && f.Constraints.MinItems == nil {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "required",
			Message:     fmt.Sprintf("%s must contain at least one item", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"requiredOn": f.EffectiveRequiredOn()},
			Instruction: instr,
		})
	}
	v.checkItemBounds(path, f.Label, instr, len(items), f.Constraints, "")

	spec := f.Constraints.Of
	if spec == nil {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_schema",
			Message:     fmt.Sprintf("list field %q is missing constraints.of specification", path),
			Instruction: instr,
		})
		return nil, false
	}

	normalizedItems := make([]any, 0, len(items))
	seenUnique := make(map[string]bool)

	for i, item := range items {
		itemPath := fmt.Sprintf("%s[%d]", path, i)
		var existingItem any
		if i < len(existingItems) {
			existingItem = existingItems[i]
		}
		var normItem any
		var itemOK bool

		switch {
		case len(spec.Variants) > 0:
			normItem, itemOK = v.validateListVariantItem(itemPath, f.Label, instr, spec.Variants, item, existingItem, checkWritePermissions)
		case spec.ComponentRef != "":
			normItem, itemOK = v.validateComponentObjectItem(itemPath, f.Label, instr, spec.ComponentRef, item, existingItem, checkWritePermissions)
		case len(spec.Fields) > 0:
			obj, ok := item.(map[string]any)
			if !ok {
				v.addIssue(domain.ValidationIssue{
					Field:       itemPath,
					Label:       f.Label,
					Code:        "invalid_type",
					Message:     fmt.Sprintf("%s must be an object", itemPath),
					Constraint:  map[string]any{"expectedType": "object"},
					Instruction: instr,
				})
			} else {
				exObj, _ := existingItem.(map[string]any)
				itemBefore := len(*v.issues)
				normItem = v.validateObjectFields(itemPath, f.Label, instr, spec.Fields, obj, exObj, checkWritePermissions)
				itemOK = len(*v.issues) == itemBefore
			}
		case spec.Type != "":
			subField := schema.FieldDefinition{
				Key:         fmt.Sprintf("[%d]", i),
				Label:       f.Label,
				Type:        spec.Type,
				Instruction: instr,
			}
			if spec.Constraints != nil {
				subField.Constraints = *spec.Constraints
			}
			normItem, itemOK = v.validateField(itemPath, subField, item, existingItem, instr, checkWritePermissions)
		default:
			v.addIssue(domain.ValidationIssue{
				Field:       itemPath,
				Label:       f.Label,
				Code:        "invalid_schema",
				Message:     "list item spec must define type, componentRef, fields, or variants",
				Instruction: instr,
			})
		}

		if itemOK {
			if f.Constraints.UniqueItems {
				encoded, err := json.Marshal(normItem)
				if err == nil {
					key := string(encoded)
					if seenUnique[key] {
						v.addIssue(domain.ValidationIssue{
							Field:       itemPath,
							Label:       f.Label,
							Code:        "duplicate_list_item",
							Message:     fmt.Sprintf("duplicate item at %s is not allowed when uniqueItems is true", itemPath),
							Constraint:  map[string]any{"uniqueItems": true},
							Instruction: instr,
						})
					} else {
						seenUnique[key] = true
					}
				}
			}
			normalizedItems = append(normalizedItems, normItem)
		}
	}

	return normalizedItems, len(*v.issues) == before
}

func (v *entryValidator) validateComponentObjectItem(
	itemPath, label, instr, compSlug string,
	raw any,
	existingItem any,
	checkWritePermissions bool,
) (any, bool) {
	obj, ok := raw.(map[string]any)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       itemPath,
			Label:       label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be an object", itemPath),
			Constraint:  map[string]any{"expectedType": "object"},
			Instruction: instr,
		})
		return nil, false
	}
	comp, exists := v.components[compSlug]
	if !exists {
		v.addIssue(domain.ValidationIssue{
			Field:       itemPath,
			Label:       label,
			Code:        "unknown_component",
			Message:     fmt.Sprintf("referenced component %q does not exist", compSlug),
			Instruction: instr,
		})
		return nil, false
	}
	compInstr := comp.Instruction
	if compInstr == "" {
		compInstr = instr
	}
	exObj, _ := existingItem.(map[string]any)
	if checkWritePermissions && !v.skipWritePermissions && isAgentActor(v.actorKind) && !comp.IsAIWritable() {
		if exObj == nil || !jsonValuesEqual(exObj, obj) {
			v.addIssue(domain.ValidationIssue{
				Field:       itemPath,
				Label:       label,
				Code:        "component_not_ai_writable",
				Message:     fmt.Sprintf("component %q is not writable by AI agents", comp.Slug),
				Instruction: compInstr,
			})
			return nil, false
		}
	}
	before := len(*v.issues)
	norm := v.validateObjectFields(itemPath, label, compInstr, comp.Fields, obj, exObj, checkWritePermissions)
	return norm, len(*v.issues) == before
}

func (v *entryValidator) validateListVariantItem(
	itemPath, label, instr string,
	variants []schema.ListVariant,
	raw any,
	existingItem any,
	checkWritePermissions bool,
) (any, bool) {
	obj, ok := raw.(map[string]any)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       itemPath,
			Label:       label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be a variant object with a \"type\" discriminator", itemPath),
			Constraint:  map[string]any{"expectedType": "object"},
			Instruction: instr,
		})
		return nil, false
	}

	variantByType := make(map[string]schema.ListVariant, len(variants))
	allowedTypes := make([]string, 0, len(variants))
	for _, vr := range variants {
		variantByType[vr.Type] = vr
		allowedTypes = append(allowedTypes, vr.Type)
	}

	rawType, hasType := obj["type"]
	typeStr, isStr := rawType.(string)
	if !hasType || !isStr || strings.TrimSpace(typeStr) == "" {
		v.addIssue(domain.ValidationIssue{
			Field:       itemPath + ".type",
			Label:       label,
			Code:        "missing_variant_type",
			Message:     fmt.Sprintf("%s requires a \"type\" discriminator string", itemPath),
			Constraint:  map[string]any{"allowedValues": allowedTypes},
			Instruction: instr,
		})
		return nil, false
	}

	variant, exists := variantByType[typeStr]
	if !exists {
		v.addIssue(domain.ValidationIssue{
			Field:       itemPath + ".type",
			Label:       label,
			Code:        "invalid_variant_type",
			Message:     fmt.Sprintf("variant type %q is not declared", typeStr),
			Constraint:  map[string]any{"allowedValues": allowedTypes},
			Instruction: instr,
		})
		return nil, false
	}

	variantInstr := variant.Instruction
	if variantInstr == "" {
		variantInstr = instr
	}

	// Copy object without "type" discriminator so unknown_field check validates only declared fields.
	rest := make(map[string]any, len(obj))
	for k, val := range obj {
		if k == "type" {
			continue
		}
		rest[k] = val
	}

	var existingRest map[string]any
	var existingSameVariant bool
	if exObj, ok := existingItem.(map[string]any); ok {
		if exType, _ := exObj["type"].(string); exType == variant.Type {
			existingSameVariant = true
			existingRest = make(map[string]any, len(exObj))
			for k, val := range exObj {
				if k != "type" {
					existingRest[k] = val
				}
			}
		}
	}

	before := len(*v.issues)
	var fields []schema.FieldDefinition
	if variant.ComponentRef != "" {
		comp, ok := v.components[variant.ComponentRef]
		if !ok {
			v.addIssue(domain.ValidationIssue{
				Field:       itemPath,
				Label:       label,
				Code:        "unknown_component",
				Message:     fmt.Sprintf("variant %q references unknown component %q", variant.Type, variant.ComponentRef),
				Instruction: variantInstr,
			})
			return nil, false
		}
		if comp.Instruction != "" && variant.Instruction == "" {
			variantInstr = comp.Instruction
		}
		if checkWritePermissions && !v.skipWritePermissions && isAgentActor(v.actorKind) && !comp.IsAIWritable() {
			if !existingSameVariant || !jsonValuesEqual(existingRest, rest) {
				v.addIssue(domain.ValidationIssue{
					Field:       itemPath,
					Label:       label,
					Code:        "component_not_ai_writable",
					Message:     fmt.Sprintf("component %q is not writable by AI agents", comp.Slug),
					Instruction: variantInstr,
				})
				return nil, false
			}
		}
		fields = comp.Fields
	} else {
		fields = variant.Fields
	}

	norm := v.validateObjectFields(itemPath, label, variantInstr, fields, rest, existingRest, checkWritePermissions)
	norm["type"] = variant.Type
	return norm, len(*v.issues) == before
}

// --- Primitive 19: json ---

func hasJSONNULByte(v any) bool {
	switch x := v.(type) {
	case string:
		return strings.IndexByte(x, 0) >= 0
	case map[string]any:
		for k, val := range x {
			if strings.IndexByte(k, 0) >= 0 || hasJSONNULByte(val) {
				return true
			}
		}
	case []any:
		for _, item := range x {
			if hasJSONNULByte(item) {
				return true
			}
		}
	}
	return false
}

func (v *entryValidator) validateJSON(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
	if hasNonFiniteFloat(raw) {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_json",
			Message:     fmt.Sprintf("%s contains non-JSON numeric values (NaN or Infinity)", displayLabel(f.Label, path)),
			Instruction: instr,
		})
		return nil, false
	}
	if hasJSONNULByte(raw) {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_json",
			Message:     fmt.Sprintf("%s must not contain NUL bytes (\\u0000)", displayLabel(f.Label, path)),
			Instruction: instr,
		})
		return nil, false
	}

	encoded, err := json.Marshal(raw)
	if err != nil {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_json",
			Message:     fmt.Sprintf("%s must be valid JSON: %v", displayLabel(f.Label, path), err),
			Instruction: instr,
		})
		return nil, false
	}

	if f.Constraints.MaxBytes != nil && int64(len(encoded)) > *f.Constraints.MaxBytes {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "max_bytes",
			Message:     fmt.Sprintf("%s exceeds maximum size of %d bytes (got %d)", displayLabel(f.Label, path), *f.Constraints.MaxBytes, len(encoded)),
			Constraint:  map[string]any{"maxBytes": *f.Constraints.MaxBytes, "actualBytes": len(encoded)},
			Instruction: instr,
		})
		return nil, false
	}

	if len(f.Constraints.JSONSchema) > 0 {
		if !v.validateJSONSchema(path, f.Label, instr, f.Constraints.JSONSchema, raw) {
			return nil, false
		}
	}

	return deepCopyValue(raw), true
}

// --- Collection Helpers ---

func (v *entryValidator) checkItemBounds(path, label, instr string, count int, c schema.FieldConstraints, searchEndpoint string) {
	if c.MinItems != nil && count < *c.MinItems {
		v.addIssue(domain.ValidationIssue{
			Field:          path,
			Label:          label,
			Code:           "min_items",
			Message:        fmt.Sprintf("%s must contain at least %d items (got %d)", displayLabel(label, path), *c.MinItems, count),
			Constraint:     map[string]any{"minItems": *c.MinItems, "actualItems": count},
			Instruction:    instr,
			SearchEndpoint: searchEndpoint,
		})
	}
	if c.MaxItems != nil && count > *c.MaxItems {
		v.addIssue(domain.ValidationIssue{
			Field:          path,
			Label:          label,
			Code:           "max_items",
			Message:        fmt.Sprintf("%s must contain at most %d items (got %d)", displayLabel(label, path), *c.MaxItems, count),
			Constraint:     map[string]any{"maxItems": *c.MaxItems, "actualItems": count},
			Instruction:    instr,
			SearchEndpoint: searchEndpoint,
		})
	}
}
