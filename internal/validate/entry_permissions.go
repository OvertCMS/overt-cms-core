package validate

import (
	"fmt"
	"strings"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

// checkFieldWritable verifies that the caller actor is allowed to write to field f
// and records a read-only or AI-writable issue otherwise.
func (v *entryValidator) checkFieldWritable(path string, f schema.FieldDefinition) bool {
	if v.skipWritePermissions {
		return true
	}
	if f.ReadOnly || !f.IsWritable() {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "field_read_only",
			Message:     fmt.Sprintf("field %q is read-only and cannot be modified", path),
			Instruction: f.Instruction,
		})
		return false
	}
	if isAgentActor(v.actorKind) && !f.IsAIWritable() {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "field_not_ai_writable",
			Message:     fmt.Sprintf("field %q is not writable by AI agents", path),
			Instruction: f.Instruction,
		})
		return false
	}
	return true
}

func (v *entryValidator) isFieldProtected(f schema.FieldDefinition) bool {
	if v.skipWritePermissions {
		return false
	}
	return f.ReadOnly || !f.IsWritable() || (isAgentActor(v.actorKind) && !f.IsAIWritable())
}

// checkComponentAIWritable rejects AI-agent writes targeting components marked non-AI-writable.
func (v *entryValidator) checkComponentAIWritable(path, label, instr, compSlug string) bool {
	if v.skipWritePermissions || compSlug == "" || !isAgentActor(v.actorKind) {
		return true
	}
	comp, ok := v.components[compSlug]
	if !ok {
		return true
	}
	if !comp.IsAIWritable() {
		compInstr := comp.Instruction
		if compInstr == "" {
			compInstr = instr
		}
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       label,
			Code:        "component_not_ai_writable",
			Message:     fmt.Sprintf("component %q is not writable by AI agents", comp.Slug),
			Instruction: compInstr,
		})
		return false
	}
	return true
}

// checkSubtreeClearable verifies that clearing field f (and any existing nested values or
// protected <cms-block> embeds beneath it) does not violate write permissions.
func (v *entryValidator) checkSubtreeClearable(path string, f schema.FieldDefinition, existingVal any) bool {
	if v.skipWritePermissions {
		return true
	}
	if !v.checkFieldWritable(path, f) {
		return false
	}
	switch f.Type {
	case schema.FieldTypeRichHTML:
		if existingHTML, ok := existingVal.(string); ok && existingHTML != "" {
			if iss, blocked := findProtectedCMSBlockIssue(existingHTML, HTMLOptions{
				FieldPath:        path,
				FieldLabel:       f.Label,
				FieldInstruction: f.Instruction,
				PostTypeSlug:     v.postTypeSlug,
				Constraints:      f.Constraints,
				Components:       v.components,
				Mode:             v.mode,
				ActorKind:        v.actorKind,
			}); blocked {
				v.addIssue(iss)
				return false
			}
		}
	case schema.FieldTypeObject:
		if f.Constraints.ComponentRef != "" {
			if !v.checkComponentAIWritable(path, f.Label, f.Instruction, f.Constraints.ComponentRef) {
				return false
			}
			if comp, ok := v.components[f.Constraints.ComponentRef]; ok {
				if existingObj, ok := existingVal.(map[string]any); ok {
					return v.checkObjectFieldsClearable(path, comp.Fields, existingObj)
				}
			}
		} else if len(f.Constraints.Fields) > 0 {
			if existingObj, ok := existingVal.(map[string]any); ok {
				return v.checkObjectFieldsClearable(path, f.Constraints.Fields, existingObj)
			}
		}
	case schema.FieldTypeList:
		if f.Constraints.Of != nil {
			return v.checkListSpecClearable(path, f.Label, f.Instruction, f.Constraints.Of, existingVal)
		}
	}
	return true
}

func (v *entryValidator) checkObjectFieldsClearable(basePath string, fields []schema.FieldDefinition, existingObj map[string]any) bool {
	allowed := true
	for _, sf := range fields {
		oldVal, exists := existingObj[sf.Key]
		if !exists || oldVal == nil {
			continue
		}
		if !v.checkSubtreeClearable(basePath+"."+sf.Key, sf, oldVal) {
			allowed = false
		}
	}
	return allowed
}

func resolveListItemObjectMeta(spec *schema.ListItemSpec) (string, []schema.FieldDefinition) {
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

func (v *entryValidator) checkListSpecClearable(path, label, instr string, spec *schema.ListItemSpec, existingVal any) bool {
	if spec == nil {
		return true
	}
	compRef, _ := resolveListItemObjectMeta(spec)
	if compRef != "" && !v.checkComponentAIWritable(path, label, instr, compRef) {
		return false
	}
	items, ok := toAnySlice(existingVal)
	if !ok || len(items) == 0 {
		return true
	}
	allowed := true
	for i, item := range items {
		itemPath := fmt.Sprintf("%s[%d]", path, i)
		if !v.checkListItemClearable(itemPath, label, instr, spec, item) {
			allowed = false
		}
	}
	return allowed
}

func (v *entryValidator) checkListItemClearable(itemPath, label, instr string, spec *schema.ListItemSpec, existingItem any) bool {
	if spec == nil || existingItem == nil {
		return true
	}
	if len(spec.Variants) > 0 {
		obj, ok := existingItem.(map[string]any)
		if !ok {
			return true
		}
		typeStr, _ := obj["type"].(string)
		for _, vr := range spec.Variants {
			if vr.Type != typeStr {
				continue
			}
			vrInstr := vr.Instruction
			if vrInstr == "" {
				vrInstr = instr
			}
			if vr.ComponentRef != "" {
				if !v.checkComponentAIWritable(itemPath, label, vrInstr, vr.ComponentRef) {
					return false
				}
				if comp, ok := v.components[vr.ComponentRef]; ok {
					return v.checkObjectFieldsClearable(itemPath, comp.Fields, obj)
				}
				return true
			}
			return v.checkObjectFieldsClearable(itemPath, vr.Fields, obj)
		}
		return true
	}

	compRef, inlineFields := resolveListItemObjectMeta(spec)
	if compRef != "" {
		if !v.checkComponentAIWritable(itemPath, label, instr, compRef) {
			return false
		}
		if comp, ok := v.components[compRef]; ok {
			if obj, ok := existingItem.(map[string]any); ok {
				return v.checkObjectFieldsClearable(itemPath, comp.Fields, obj)
			}
		}
		return true
	}
	if len(inlineFields) > 0 {
		if obj, ok := existingItem.(map[string]any); ok {
			return v.checkObjectFieldsClearable(itemPath, inlineFields, obj)
		}
		return true
	}
	if spec.Constraints != nil && spec.Constraints.Of != nil {
		return v.checkListSpecClearable(itemPath, label, instr, spec.Constraints.Of, existingItem)
	}
	if spec.Type == schema.FieldTypeRichHTML {
		if existingHTML, ok := existingItem.(string); ok && existingHTML != "" {
			var constraints schema.FieldConstraints
			if spec.Constraints != nil {
				constraints = *spec.Constraints
			}
			if iss, blocked := findProtectedCMSBlockIssue(existingHTML, HTMLOptions{
				FieldPath:        itemPath,
				FieldLabel:       label,
				FieldInstruction: instr,
				PostTypeSlug:     v.postTypeSlug,
				Constraints:      constraints,
				Components:       v.components,
				Mode:             v.mode,
				ActorKind:        v.actorKind,
				cmsBlockDepth:    v.cmsBlockDepth,
			}); blocked {
				v.addIssue(iss)
				return false
			}
		}
		return true
	}
	return true
}

func (v *entryValidator) objectFieldsFor(f schema.FieldDefinition) []schema.FieldDefinition {
	if f.Constraints.ComponentRef != "" {
		if comp, ok := v.components[f.Constraints.ComponentRef]; ok {
			return comp.Fields
		}
		return nil
	}
	return f.Constraints.Fields
}

// mergeObjectPatch recursively merges a partial object update onto existingObj while preserving
// OvertCMS null semantics.
func (v *entryValidator) mergeObjectPatch(f schema.FieldDefinition, existingObj, patchObj map[string]any, nullClears bool) map[string]any {
	out := deepCopyValue(existingObj).(map[string]any)
	fields := v.objectFieldsFor(f)
	sfByKey := make(map[string]schema.FieldDefinition, len(fields))
	for _, sf := range fields {
		sfByKey[sf.Key] = sf
	}
	for _, k := range sortedMapKeys(patchObj) {
		pv := patchObj[k]
		if pv == nil {
			if nullClears {
				delete(out, k)
			}
			continue
		}
		if sf, ok := sfByKey[k]; ok && sf.Type == schema.FieldTypeObject {
			if exSub, okOld := out[k].(map[string]any); okOld {
				if pSub, okNew := pv.(map[string]any); okNew {
					out[k] = v.mergeObjectPatch(sf, exSub, pSub, nullClears)
					continue
				}
			}
		}
		out[k] = deepCopyValue(pv)
	}
	return out
}

// clearNestedObjectField handles dot-delimited clearFields paths targeting nested object properties.
func (v *entryValidator) clearNestedObjectField(
	dotPath string,
	fieldByKey map[string]schema.FieldDefinition,
	merged map[string]any,
	patch map[string]any,
	touchedSet map[string]bool,
	issues *[]domain.ValidationIssue,
) {
	parts := strings.Split(dotPath, ".")
	for _, part := range parts {
		if forbiddenPrototypeKeys[part] {
			*issues = append(*issues, domain.ValidationIssue{
				Field:   dotPath,
				Code:    "forbidden_key",
				Message: fmt.Sprintf("key %q is forbidden", part),
			})
			return
		}
	}
	topF, ok := fieldByKey[parts[0]]
	if !ok || topF.Type != schema.FieldTypeObject {
		*issues = append(*issues, domain.ValidationIssue{
			Field:   dotPath,
			Code:    "unknown_field",
			Message: fmt.Sprintf("cannot clear unknown field %q on post type %q", dotPath, v.postTypeSlug),
		})
		return
	}
	if !v.checkFieldWritable(parts[0], topF) {
		return
	}
	if topF.Constraints.ComponentRef != "" && !v.checkComponentAIWritable(parts[0], topF.Label, topF.Instruction, topF.Constraints.ComponentRef) {
		return
	}

	curFields := v.objectFieldsFor(topF)
	curMerged, _ := merged[parts[0]].(map[string]any)
	curPatch, _ := patch[parts[0]].(map[string]any)
	curPath := parts[0]

	for i := 1; i < len(parts); i++ {
		seg := parts[i]
		var nextF schema.FieldDefinition
		found := false
		for _, sf := range curFields {
			if sf.Key == seg {
				nextF = sf
				found = true
				break
			}
		}
		if !found {
			*issues = append(*issues, domain.ValidationIssue{
				Field:   dotPath,
				Code:    "unknown_field",
				Message: fmt.Sprintf("cannot clear unknown field %q on post type %q", dotPath, v.postTypeSlug),
			})
			return
		}
		curPath += "." + seg
		if i == len(parts)-1 {
			if curPatch != nil {
				if pv, inPatch := curPatch[seg]; inPatch && pv != nil {
					*issues = append(*issues, domain.ValidationIssue{
						Field:       dotPath,
						Label:       nextF.Label,
						Code:        "field_both_set_and_cleared",
						Message:     fmt.Sprintf("field %q cannot be both set and cleared in the same request", dotPath),
						Instruction: nextF.Instruction,
					})
					return
				}
			}
			var existingVal any
			if curMerged != nil {
				existingVal = curMerged[seg]
			}
			if !v.checkSubtreeClearable(dotPath, nextF, existingVal) {
				return
			}
			if curMerged != nil {
				delete(curMerged, seg)
			}
			touchedSet[parts[0]] = true
			return
		}
		if nextF.Type != schema.FieldTypeObject {
			*issues = append(*issues, domain.ValidationIssue{
				Field:   dotPath,
				Code:    "unknown_field",
				Message: fmt.Sprintf("cannot clear unknown field %q on post type %q", dotPath, v.postTypeSlug),
			})
			return
		}
		if !v.checkFieldWritable(curPath, nextF) {
			return
		}
		if nextF.Constraints.ComponentRef != "" && !v.checkComponentAIWritable(curPath, nextF.Label, nextF.Instruction, nextF.Constraints.ComponentRef) {
			return
		}
		curFields = v.objectFieldsFor(nextF)
		if curMerged != nil {
			curMerged, _ = curMerged[seg].(map[string]any)
		}
		if curPatch != nil {
			curPatch, _ = curPatch[seg].(map[string]any)
		}
	}
}

// checkNestedMutationAllowed verifies that replacing or patching existingVal with patchVal
// does not alter or delete any read-only, non-AI-writable, or protected <cms-block> subtrees.
func (v *entryValidator) checkNestedMutationAllowed(path string, f schema.FieldDefinition, existingVal, patchVal any, nullClears bool) bool {
	if v.skipWritePermissions {
		return true
	}
	switch f.Type {
	case schema.FieldTypeRichHTML:
		if existingHTML, ok := existingVal.(string); ok && existingHTML != "" {
			patchHTML, isStr := patchVal.(string)
			if !isStr || strings.TrimSpace(patchHTML) == "" {
				if iss, blocked := findProtectedCMSBlockIssue(existingHTML, HTMLOptions{
					FieldPath:        path,
					FieldLabel:       f.Label,
					FieldInstruction: f.Instruction,
					PostTypeSlug:     v.postTypeSlug,
					Constraints:      f.Constraints,
					Components:       v.components,
					Mode:             v.mode,
					ActorKind:        v.actorKind,
					cmsBlockDepth:    v.cmsBlockDepth,
				}); blocked {
					v.addIssue(iss)
					return false
				}
			}
		}
		return true

	case schema.FieldTypeObject:
		var fields []schema.FieldDefinition
		if f.Constraints.ComponentRef != "" {
			if !v.checkComponentAIWritable(path, f.Label, f.Instruction, f.Constraints.ComponentRef) {
				return false
			}
			if comp, ok := v.components[f.Constraints.ComponentRef]; ok {
				fields = comp.Fields
			}
		} else {
			fields = f.Constraints.Fields
		}
		existingObj, hasExisting := existingVal.(map[string]any)
		if !hasExisting || len(fields) == 0 {
			return true
		}
		patchObj, hasPatch := patchVal.(map[string]any)
		if !hasPatch {
			return v.checkObjectFieldsClearable(path, fields, existingObj)
		}
		return v.checkObjectFieldsMutationAllowed(path, fields, existingObj, patchObj, true, nullClears)

	case schema.FieldTypeList:
		if f.Constraints.Of != nil {
			return v.checkListSpecMutationAllowed(path, f.Label, f.Instruction, f.Constraints.Of, existingVal, patchVal, nullClears)
		}
	}
	return true
}

func (v *entryValidator) checkObjectFieldsMutationAllowed(basePath string, fields []schema.FieldDefinition, existingObj, patchObj map[string]any, isObjectMerge, nullClears bool) bool {
	allowed := true
	for _, sf := range fields {
		subPath := basePath + "." + sf.Key
		oldVal, hasOld := existingObj[sf.Key]
		newVal, hasNew := patchObj[sf.Key]

		if v.isFieldProtected(sf) {
			if !hasNew {
				if isObjectMerge {
					continue
				}
				if hasOld && oldVal != nil {
					v.checkFieldWritable(subPath, sf)
					allowed = false
				}
				continue
			}
			if newVal == nil {
				if (nullClears || !isObjectMerge) && hasOld && oldVal != nil {
					v.checkFieldWritable(subPath, sf)
					allowed = false
				}
				continue
			}
			if hasOld && oldVal != nil && jsonValuesEqual(oldVal, newVal) {
				continue
			}
			v.checkFieldWritable(subPath, sf)
			allowed = false
			continue
		}

		if hasOld && oldVal != nil {
			switch {
			case !hasNew:
				if isObjectMerge {
					continue
				}
				if !v.checkSubtreeClearable(subPath, sf, oldVal) {
					allowed = false
				}
			case newVal == nil:
				if nullClears || !isObjectMerge {
					if !v.checkSubtreeClearable(subPath, sf, oldVal) {
						allowed = false
					}
				}
			default:
				if !v.checkNestedMutationAllowed(subPath, sf, oldVal, newVal, nullClears) {
					allowed = false
				}
			}
		}
	}
	return allowed
}

func (v *entryValidator) checkListSpecMutationAllowed(path, label, instr string, spec *schema.ListItemSpec, existingVal, patchVal any, nullClears bool) bool {
	if spec == nil {
		return true
	}
	compRef, inlineFields := resolveListItemObjectMeta(spec)
	if compRef != "" && !v.checkComponentAIWritable(path, label, instr, compRef) {
		return false
	}
	existingItems, hasExisting := toAnySlice(existingVal)
	if !hasExisting || len(existingItems) == 0 {
		return true
	}
	patchItems, hasPatch := toAnySlice(patchVal)
	if !hasPatch {
		return v.checkListSpecClearable(path, label, instr, spec, existingVal)
	}

	allowed := true
	for i, oldItem := range existingItems {
		itemPath := fmt.Sprintf("%s[%d]", path, i)
		if i >= len(patchItems) {
			if !v.checkListItemClearable(itemPath, label, instr, spec, oldItem) {
				allowed = false
			}
			continue
		}
		newItem := patchItems[i]

		if len(spec.Variants) > 0 {
			oldObj, oldIsObj := oldItem.(map[string]any)
			newObj, newIsObj := newItem.(map[string]any)
			if !oldIsObj {
				continue
			}
			oldType, _ := oldObj["type"].(string)
			newType := ""
			if newIsObj {
				newType, _ = newObj["type"].(string)
			}
			if !newIsObj || oldType != newType {
				if !v.checkListItemClearable(itemPath, label, instr, spec, oldItem) {
					allowed = false
				}
				continue
			}
			for _, vr := range spec.Variants {
				if vr.Type != oldType {
					continue
				}
				vrInstr := vr.Instruction
				if vrInstr == "" {
					vrInstr = instr
				}
				var vrFields []schema.FieldDefinition
				if vr.ComponentRef != "" {
					if comp, ok := v.components[vr.ComponentRef]; ok {
						if isAgentActor(v.actorKind) && !comp.IsAIWritable() {
							if jsonValuesEqual(oldObj, newObj) {
								break
							}
							v.checkComponentAIWritable(itemPath, label, vrInstr, vr.ComponentRef)
							allowed = false
							break
						}
						vrFields = comp.Fields
					}
				} else {
					vrFields = vr.Fields
				}
				if !v.checkObjectFieldsMutationAllowed(itemPath, vrFields, oldObj, newObj, false, nullClears) {
					allowed = false
				}
				break
			}
			continue
		}

		if compRef != "" || len(inlineFields) > 0 {
			var itemFields []schema.FieldDefinition
			if compRef != "" {
				if comp, ok := v.components[compRef]; ok {
					itemFields = comp.Fields
				}
			} else {
				itemFields = inlineFields
			}
			oldObj, oldIsObj := oldItem.(map[string]any)
			if !oldIsObj {
				continue
			}
			newObj, newIsObj := newItem.(map[string]any)
			if !newIsObj {
				if !v.checkObjectFieldsClearable(itemPath, itemFields, oldObj) {
					allowed = false
				}
				continue
			}
			if !v.checkObjectFieldsMutationAllowed(itemPath, itemFields, oldObj, newObj, false, nullClears) {
				allowed = false
			}
			continue
		}

		if spec.Type == schema.FieldTypeRichHTML {
			if existingHTML, ok := oldItem.(string); ok && existingHTML != "" {
				newHTML, isStr := newItem.(string)
				if !isStr || strings.TrimSpace(newHTML) == "" {
					if !v.checkListItemClearable(itemPath, label, instr, spec, oldItem) {
						allowed = false
					}
				}
			}
			continue
		}

		if spec.Constraints != nil && spec.Constraints.Of != nil {
			if !v.checkListSpecMutationAllowed(itemPath, label, instr, spec.Constraints.Of, oldItem, newItem, nullClears) {
				allowed = false
			}
		}
	}
	return allowed
}
