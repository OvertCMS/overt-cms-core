package validate

import (
	"context"
	"fmt"
	"math"
	"strings"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

var forbiddenPrototypeKeys = map[string]bool{
	"__proto__":   true,
	"constructor": true,
	"prototype":   true,
}

// ValidateEntry validates a complete entry data map against opts.PostType and returns
// normalized data, HTML warnings, extracted references, media refs, external image URLs,
// and any validation issues.
func ValidateEntry(data map[string]any, opts EntryValidationOptions) (ValidationResult, []domain.ValidationIssue) {
	res := ValidationResult{
		NormalizedData:    map[string]any{},
		ExternalImageURLs: map[string][]string{},
	}
	var issues []domain.ValidationIssue

	if data == nil {
		data = map[string]any{}
	}

	ev := &entryValidator{
		postTypeSlug:         opts.PostType.Slug,
		components:           opts.Components,
		mode:                 effectiveMode(opts.Mode),
		actorKind:            opts.ActorKind,
		allowedEmbedHosts:    opts.AllowedEmbedHosts,
		skipWritePermissions: opts.SkipWritePermissions,
		result:               &res,
		issues:               &issues,
	}

	// Reject prototype-pollution keys at ANY nesting depth.
	ev.scanForbiddenKeys("", "", "", data)

	res.NormalizedData = ev.validateTopLevel(opts.PostType.Fields, data, nil, nil, nil, true, !opts.SkipWritePermissions)
	return res, issues
}

// MergePatchData merges a partial update (Patch + ClearFields + BodyPatches) onto Existing
// data while respecting OvertCMS null semantics, write permissions, and full schema validation.
func MergePatchData(opts MergePatchOptions) (ValidationResult, []domain.ValidationIssue) {
	return MergePatchDataContext(context.Background(), opts)
}

// MergePatchDataContext behaves like MergePatchData while propagating ctx cancellation
// into sequential bodyPatches execution.
func MergePatchDataContext(ctx context.Context, opts MergePatchOptions) (ValidationResult, []domain.ValidationIssue) {
	res := ValidationResult{
		NormalizedData:    map[string]any{},
		ExternalImageURLs: map[string][]string{},
	}
	var issues []domain.ValidationIssue

	ev := &entryValidator{
		postTypeSlug:      opts.PostType.Slug,
		components:        opts.Components,
		mode:              effectiveMode(opts.Mode),
		actorKind:         opts.ActorKind,
		allowedEmbedHosts: opts.AllowedEmbedHosts,
		result:            &res,
		issues:            &issues,
	}

	// Scan Patch for prototype-pollution keys at ANY nesting depth.
	if opts.Patch != nil {
		ev.scanForbiddenKeys("", "", "", opts.Patch)
	}

	fieldByKey := make(map[string]schema.FieldDefinition, len(opts.PostType.Fields))
	for _, f := range opts.PostType.Fields {
		fieldByKey[f.Key] = f
	}

	// Deep copy Existing so caller state is never mutated.
	merged := map[string]any{}
	for k, v := range opts.Existing {
		merged[k] = deepCopyValue(v)
	}

	// Track keys already flagged for conflict or invalid top-level access.
	clearedSet := map[string]bool{}
	conflictedSet := map[string]bool{}
	touchedSet := map[string]bool{}

	// 1. Validate unknown top-level keys in Patch.
	for _, k := range sortedMapKeys(opts.Patch) {
		if forbiddenPrototypeKeys[k] {
			continue // already reported by scanForbiddenKeys
		}
		if _, ok := fieldByKey[k]; !ok {
			issues = append(issues, domain.ValidationIssue{
				Field:   k,
				Code:    "unknown_field",
				Message: fmt.Sprintf("unknown field %q on post type %q", k, opts.PostType.Slug),
			})
		}
	}

	// 2. Process clearFields.
	seenClear := map[string]bool{}
	for _, k := range opts.ClearFields {
		if seenClear[k] {
			continue
		}
		seenClear[k] = true

		if forbiddenPrototypeKeys[k] {
			issues = append(issues, domain.ValidationIssue{
				Field:   k,
				Code:    "forbidden_key",
				Message: fmt.Sprintf("key %q is forbidden", k),
			})
			continue
		}
		f, ok := fieldByKey[k]
		if !ok {
			if strings.Contains(k, ".") {
				ev.clearNestedObjectField(k, fieldByKey, merged, opts.Patch, touchedSet, &issues)
				continue
			}
			issues = append(issues, domain.ValidationIssue{
				Field:   k,
				Code:    "unknown_field",
				Message: fmt.Sprintf("cannot clear unknown field %q on post type %q", k, opts.PostType.Slug),
			})
			continue
		}

		// Conflict check: same key set non-nil in Patch or present in BodyPatches.
		patchVal, inPatch := opts.Patch[k]
		bodyPatchList, inBodyPatches := opts.BodyPatches[k]
		if (inPatch && patchVal != nil) || (inBodyPatches && len(bodyPatchList) > 0) {
			conflictedSet[k] = true
			issues = append(issues, domain.ValidationIssue{
				Field:       k,
				Label:       f.Label,
				Code:        "field_both_set_and_cleared",
				Message:     fmt.Sprintf("field %q cannot be both set and cleared in the same request", k),
				Instruction: f.Instruction,
			})
			continue
		}

		if !ev.checkSubtreeClearable(k, f, merged[k]) {
			continue
		}

		delete(merged, k)
		clearedSet[k] = true
		touchedSet[k] = true
	}

	// 3. Process Patch values.
	for _, k := range sortedMapKeys(opts.Patch) {
		if forbiddenPrototypeKeys[k] || conflictedSet[k] {
			continue
		}
		f, ok := fieldByKey[k]
		if !ok {
			continue
		}
		v := opts.Patch[k]

		if v == nil {
			if !opts.NullClears {
				// Default OvertCMS semantics: explicit null leaves existing value untouched.
				continue
			}
			// X-Null-Semantics: clear -> treat null as explicit clear.
			if bps, inBP := opts.BodyPatches[k]; inBP && len(bps) > 0 {
				conflictedSet[k] = true
				issues = append(issues, domain.ValidationIssue{
					Field:       k,
					Label:       f.Label,
					Code:        "field_both_set_and_cleared",
					Message:     fmt.Sprintf("field %q cannot be both null-cleared and modified via bodyPatches", k),
					Instruction: f.Instruction,
				})
				continue
			}
			if !ev.checkSubtreeClearable(k, f, merged[k]) {
				continue
			}
			delete(merged, k)
			clearedSet[k] = true
			touchedSet[k] = true
			continue
		}

		// Non-nil value in Patch: check conflict with BodyPatches.
		if bps, inBP := opts.BodyPatches[k]; inBP && len(bps) > 0 {
			conflictedSet[k] = true
			issues = append(issues, domain.ValidationIssue{
				Field:       k,
				Label:       f.Label,
				Code:        "field_both_set_and_patched",
				Message:     fmt.Sprintf("field %q cannot be both set in data and modified via bodyPatches", k),
				Instruction: f.Instruction,
			})
			continue
		}

		if !ev.checkFieldWritable(k, f) {
			continue
		}
		if !ev.checkNestedMutationAllowed(k, f, merged[k], v, opts.NullClears) {
			continue
		}

		if f.Type == schema.FieldTypeObject {
			if existingObj, okOld := merged[k].(map[string]any); okOld {
				if patchObj, okNew := v.(map[string]any); okNew {
					merged[k] = ev.mergeObjectPatch(f, existingObj, patchObj, opts.NullClears)
					touchedSet[k] = true
					continue
				}
			}
		}

		merged[k] = deepCopyValue(v)
		touchedSet[k] = true
	}

	// 4. Process BodyPatches (single CanonicalizeHTML pass, cached for step 5).
	prevalidatedRichHTML := map[string]HTMLResult{}
	totalBodyPatches := 0
	for _, k := range sortedMapKeys(opts.BodyPatches) {
		totalBodyPatches += len(opts.BodyPatches[k])
	}
	if totalBodyPatches > MaxBodyPatchesPerRequest {
		issues = append(issues, domain.ValidationIssue{
			Field:      "bodyPatches",
			Label:      "Body Patches",
			Code:       "too_many_body_patches",
			Message:    fmt.Sprintf("total bodyPatches exceeds maximum of %d per request (got %d)", MaxBodyPatchesPerRequest, totalBodyPatches),
			Constraint: map[string]any{"maxPatches": MaxBodyPatchesPerRequest, "actualPatches": totalBodyPatches},
		})
	} else {
		for _, k := range sortedMapKeys(opts.BodyPatches) {
			patches := opts.BodyPatches[k]
			if len(patches) == 0 {
				continue
			}
			if forbiddenPrototypeKeys[k] {
				issues = append(issues, domain.ValidationIssue{
					Field:   k,
					Code:    "forbidden_key",
					Message: fmt.Sprintf("key %q is forbidden", k),
				})
				continue
			}
			if conflictedSet[k] {
				continue
			}
			f, ok := fieldByKey[k]
			if !ok {
				issues = append(issues, domain.ValidationIssue{
					Field:   k,
					Code:    "unknown_field",
					Message: fmt.Sprintf("cannot apply bodyPatches to unknown field %q on post type %q", k, opts.PostType.Slug),
				})
				continue
			}
			if f.Type != schema.FieldTypeRichHTML {
				issues = append(issues, domain.ValidationIssue{
					Field:       k,
					Label:       f.Label,
					Code:        "body_patch_invalid_field_type",
					Message:     fmt.Sprintf("bodyPatches can only target rich_html fields (field %q has type %q)", k, f.Type),
					Constraint:  map[string]any{"expectedType": string(schema.FieldTypeRichHTML), "actualType": string(f.Type)},
					Instruction: f.Instruction,
				})
				continue
			}
			if !ev.checkFieldWritable(k, f) {
				continue
			}
			if len(patches) > MaxBodyPatchesPerField {
				issues = append(issues, domain.ValidationIssue{
					Field:       k + ".bodyPatches",
					Label:       f.Label,
					Code:        "too_many_body_patches",
					Message:     fmt.Sprintf("bodyPatches exceeds maximum of %d patches per field (got %d)", MaxBodyPatchesPerField, len(patches)),
					Constraint:  map[string]any{"maxPatches": MaxBodyPatchesPerField, "actualPatches": len(patches)},
					Instruction: f.Instruction,
				})
				continue
			}

			currentHTML := ""
			if existingVal, exists := merged[k]; exists && existingVal != nil {
				if s, ok := existingVal.(string); ok {
					currentHTML = s
				}
			}

			htmlOpts := HTMLOptions{
				FieldPath:         k,
				FieldLabel:        f.Label,
				FieldInstruction:  f.Instruction,
				PostTypeSlug:      opts.PostType.Slug,
				Constraints:       f.Constraints,
				Components:        opts.Components,
				Mode:              effectiveMode(opts.Mode),
				ActorKind:         opts.ActorKind,
				AllowedEmbedHosts: opts.AllowedEmbedHosts,
			}
			htmlOpts.preservedProtectedBlocks = extractProtectedCMSBlocks(currentHTML, htmlOpts)

			htmlRes, patchIssues := ApplyBodyPatchesContext(ctx, currentHTML, patches, htmlOpts)
			if len(patchIssues) > 0 {
				issues = append(issues, patchIssues...)
				if ctx != nil && ctx.Err() != nil {
					return res, issues
				}
				continue
			}
			merged[k] = htmlRes.CanonicalHTML
			prevalidatedRichHTML[k] = htmlRes
			touchedSet[k] = true
		}
	}

	ev.prevalidatedRichHTML = prevalidatedRichHTML

	// 5. Validate the merged entry against the full PostType schema.
	// Top-level write permissions were already enforced on touched/cleared keys above,
	// and opts.Existing is passed through so untouched/unchanged nested protected subfields
	// and <cms-block>s are preserved while newly added/modified/deleted ones are rejected.
	res.NormalizedData = ev.validateTopLevel(opts.PostType.Fields, merged, opts.Existing, touchedSet, clearedSet, false, false)

	return res, issues
}

// entryValidator holds per-call validation state, accumulated issues, and extracted indexes.
type entryValidator struct {
	postTypeSlug         string
	components           map[string]schema.Component
	mode                 ValidationMode
	actorKind            domain.ActorKind
	allowedEmbedHosts    []string
	skipWritePermissions bool
	cmsBlockDepth        int
	prevalidatedRichHTML map[string]HTMLResult
	result               *ValidationResult
	issues               *[]domain.ValidationIssue
}

func (v *entryValidator) addIssue(issue domain.ValidationIssue) {
	*v.issues = append(*v.issues, issue)
}

// scanForbiddenKeys recursively scans val for prototype-pollution keys and records an issue for each match.
func (v *entryValidator) scanForbiddenKeys(basePath, label, instruction string, val any) bool {
	found := false
	switch typed := val.(type) {
	case map[string]any:
		for _, k := range sortedMapKeys(typed) {
			p := k
			if basePath != "" {
				p = basePath + "." + k
			}
			if forbiddenPrototypeKeys[k] {
				v.addIssue(domain.ValidationIssue{
					Field:       p,
					Label:       label,
					Code:        "forbidden_key",
					Message:     fmt.Sprintf("prototype-pollution key %q is forbidden", k),
					Instruction: instruction,
				})
				found = true
				continue
			}
			if v.scanForbiddenKeys(p, label, instruction, typed[k]) {
				found = true
			}
		}
	case []any:
		for i, item := range typed {
			p := fmt.Sprintf("%s[%d]", basePath, i)
			if v.scanForbiddenKeys(p, label, instruction, item) {
				found = true
			}
		}
	case []map[string]any:
		for i, item := range typed {
			p := fmt.Sprintf("%s[%d]", basePath, i)
			if v.scanForbiddenKeys(p, label, instruction, item) {
				found = true
			}
		}
	}
	return found
}

func (v *entryValidator) isRequiredNow(f schema.FieldDefinition) bool {
	if !f.Required {
		return false
	}
	if v.mode == ModePublish {
		return true
	}
	return f.EffectiveRequiredOn() == schema.RequiredOnDraft
}

func (v *entryValidator) referenceSearchEndpoint(path string, f schema.FieldDefinition) string {
	if f.SearchEndpoint != "" {
		return f.SearchEndpoint
	}
	if v.postTypeSlug != "" {
		return fmt.Sprintf("/agent/v1/collections/%s/fields/%s/options", v.postTypeSlug, path)
	}
	return ""
}

// validateTopLevel validates all declared top-level fields of an entry, applying defaults,
// required checks, and write-permission enforcement.
func (v *entryValidator) validateTopLevel(
	fields []schema.FieldDefinition,
	data map[string]any,
	existing map[string]any,
	touchedSet map[string]bool,
	clearedSet map[string]bool,
	checkUnknownFields bool,
	enforceTopLevelWritable bool,
) map[string]any {
	fieldByKey := make(map[string]schema.FieldDefinition, len(fields))
	for _, f := range fields {
		fieldByKey[f.Key] = f
	}

	if checkUnknownFields {
		for _, k := range sortedMapKeys(data) {
			if forbiddenPrototypeKeys[k] {
				continue
			}
			if _, ok := fieldByKey[k]; !ok {
				v.addIssue(domain.ValidationIssue{
					Field:   k,
					Code:    "unknown_field",
					Message: fmt.Sprintf("unknown field %q", k),
				})
			}
		}
	}

	normalized := make(map[string]any, len(fields))
	for _, f := range fields {
		rawVal, exists := data[f.Key]
		checkNestedWrite := !v.skipWritePermissions && (enforceTopLevelWritable || (touchedSet != nil && touchedSet[f.Key]))
		var existingVal any
		if existing != nil {
			existingVal = existing[f.Key]
		}

		// Enforce write permissions on direct full-entry writes when caller provides the key.
		if enforceTopLevelWritable && !v.skipWritePermissions && exists {
			if !v.checkFieldWritable(f.Key, f) {
				continue
			}
		}

		// Apply default value when absent or nil (unless explicitly cleared by PATCH).
		defaultApplied := false
		if (!exists || rawVal == nil) && f.DefaultValue != nil && !clearedSet[f.Key] {
			rawVal = deepCopyValue(f.DefaultValue)
			exists = true
			defaultApplied = true
			v.scanForbiddenKeys(f.Key, f.Label, f.Instruction, rawVal)
		}

		if !exists || rawVal == nil {
			if v.isRequiredNow(f) {
				issue := domain.ValidationIssue{
					Field:       f.Key,
					Label:       f.Label,
					Code:        "required",
					Message:     fmt.Sprintf("%s is required", displayLabel(f.Label, f.Key)),
					Constraint:  map[string]any{"requiredOn": f.EffectiveRequiredOn()},
					Instruction: f.Instruction,
				}
				if f.Type == schema.FieldTypeReference {
					issue.SearchEndpoint = v.referenceSearchEndpoint(f.Key, f)
				}
				v.addIssue(issue)
			}
			continue
		}

		if defaultApplied {
			checkNestedWrite = false
		}

		normVal, ok := v.validateField(f.Key, f, rawVal, existingVal, "", checkNestedWrite)
		if ok {
			normalized[f.Key] = normVal
		}
	}

	return normalized
}

// validateObjectFields validates every field declared on an inline object, component, or variant
// while rejecting unknown properties and enforcing nested write permissions.
func (v *entryValidator) validateObjectFields(
	basePath string,
	parentLabel string,
	parentInstruction string,
	fields []schema.FieldDefinition,
	obj map[string]any,
	existingObj map[string]any,
	checkWritePermissions bool,
) map[string]any {
	fieldByKey := make(map[string]schema.FieldDefinition, len(fields))
	for _, f := range fields {
		fieldByKey[f.Key] = f
	}

	for _, k := range sortedMapKeys(obj) {
		if forbiddenPrototypeKeys[k] {
			continue
		}
		if _, ok := fieldByKey[k]; !ok {
			v.addIssue(domain.ValidationIssue{
				Field:       basePath + "." + k,
				Label:       parentLabel,
				Code:        "unknown_field",
				Message:     fmt.Sprintf("unknown field %q", k),
				Instruction: parentInstruction,
			})
		}
	}

	normalized := make(map[string]any, len(fields))
	for _, f := range fields {
		subPath := basePath + "." + f.Key
		rawVal, exists := obj[f.Key]
		var oldVal any
		var hadOld bool
		if existingObj != nil {
			oldVal, hadOld = existingObj[f.Key]
		}
		effectiveInstr := f.Instruction
		if effectiveInstr == "" {
			effectiveInstr = parentInstruction
		}

		unchangedProtected := hadOld && oldVal != nil && exists && rawVal != nil && jsonValuesEqual(oldVal, rawVal)
		if checkWritePermissions && exists && !unchangedProtected {
			fWithInstr := f
			fWithInstr.Instruction = effectiveInstr
			if !v.checkFieldWritable(subPath, fWithInstr) {
				continue
			}
		}

		defaultApplied := false
		if (!exists || rawVal == nil) && f.DefaultValue != nil {
			rawVal = deepCopyValue(f.DefaultValue)
			exists = true
			defaultApplied = true
			v.scanForbiddenKeys(subPath, f.Label, effectiveInstr, rawVal)
		}

		if !exists || rawVal == nil {
			if v.isRequiredNow(f) {
				issue := domain.ValidationIssue{
					Field:       subPath,
					Label:       f.Label,
					Code:        "required",
					Message:     fmt.Sprintf("%s is required", displayLabel(f.Label, f.Key)),
					Constraint:  map[string]any{"requiredOn": f.EffectiveRequiredOn()},
					Instruction: effectiveInstr,
				}
				if f.Type == schema.FieldTypeReference {
					issue.SearchEndpoint = v.referenceSearchEndpoint(subPath, f)
				}
				v.addIssue(issue)
			}
			continue
		}

		subCheckWrite := checkWritePermissions && !defaultApplied && !unchangedProtected
		normVal, ok := v.validateField(subPath, f, rawVal, oldVal, parentInstruction, subCheckWrite)
		if ok {
			normalized[f.Key] = normVal
		}
	}

	return normalized
}

// validateField dispatches validation for a single field value to its primitive validator.
func (v *entryValidator) validateField(
	path string,
	f schema.FieldDefinition,
	raw any,
	existingVal any,
	fallbackInstruction string,
	checkWritePermissions bool,
) (any, bool) {
	instr := f.Instruction
	if instr == "" {
		instr = fallbackInstruction
	}

	switch f.Type {
	case schema.FieldTypeString:
		return v.validateString(path, f, instr, raw)
	case schema.FieldTypeText:
		return v.validateText(path, f, instr, raw)
	case schema.FieldTypeSlug:
		return v.validateSlug(path, f, instr, raw)
	case schema.FieldTypeRichHTML:
		return v.validateRichHTML(path, f, instr, raw, existingVal, checkWritePermissions)
	case schema.FieldTypeNumber:
		return v.validateNumber(path, f, instr, raw)
	case schema.FieldTypeBoolean:
		return v.validateBoolean(path, f, instr, raw)
	case schema.FieldTypeDate:
		return v.validateDate(path, f, instr, raw)
	case schema.FieldTypeDateTime:
		return v.validateDateTime(path, f, instr, raw)
	case schema.FieldTypeTime:
		return v.validateTime(path, f, instr, raw)
	case schema.FieldTypeURL:
		return v.validateURL(path, f, instr, raw)
	case schema.FieldTypeSelect:
		return v.validateSelect(path, f, instr, raw)
	case schema.FieldTypeReference:
		return v.validateReference(path, f, instr, raw)
	case schema.FieldTypeImage:
		return v.validateImage(path, f, instr, raw)
	case schema.FieldTypeAudio:
		return v.validateAudio(path, f, instr, raw)
	case schema.FieldTypeVideo:
		return v.validateVideo(path, f, instr, raw)
	case schema.FieldTypeFile:
		return v.validateFile(path, f, instr, raw)
	case schema.FieldTypeObject:
		return v.validateObject(path, f, instr, raw, existingVal, checkWritePermissions)
	case schema.FieldTypeList:
		return v.validateList(path, f, instr, raw, existingVal, checkWritePermissions)
	case schema.FieldTypeJSON:
		return v.validateJSON(path, f, instr, raw)
	default:
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_field_type",
			Message:     fmt.Sprintf("unsupported field type %q", f.Type),
			Instruction: instr,
		})
		return nil, false
	}
}

func displayLabel(label, fallback string) string {
	if strings.TrimSpace(label) != "" {
		return label
	}
	return fallback
}

func toAnySlice(raw any) ([]any, bool) {
	switch s := raw.(type) {
	case []any:
		return s, true
	case []string:
		out := make([]any, len(s))
		for i, v := range s {
			out[i] = v
		}
		return out, true
	case []map[string]any:
		out := make([]any, len(s))
		for i, v := range s {
			out[i] = v
		}
		return out, true
	case []float64:
		out := make([]any, len(s))
		for i, v := range s {
			out[i] = v
		}
		return out, true
	case []int:
		out := make([]any, len(s))
		for i, v := range s {
			out[i] = v
		}
		return out, true
	case []bool:
		out := make([]any, len(s))
		for i, v := range s {
			out[i] = v
		}
		return out, true
	default:
		return nil, false
	}
}

func hasNonFiniteFloat(raw any) bool {
	switch v := raw.(type) {
	case float64:
		return math.IsNaN(v) || math.IsInf(v, 0)
	case float32:
		f := float64(v)
		return math.IsNaN(f) || math.IsInf(f, 0)
	case map[string]any:
		for _, child := range v {
			if hasNonFiniteFloat(child) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if hasNonFiniteFloat(child) {
				return true
			}
		}
	}
	return false
}

func deepCopyValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		cp := make(map[string]any, len(typed))
		for k, val := range typed {
			cp[k] = deepCopyValue(val)
		}
		return cp
	case []any:
		cp := make([]any, len(typed))
		for i, val := range typed {
			cp[i] = deepCopyValue(val)
		}
		return cp
	case []string:
		return cloneStrings(typed)
	case []map[string]any:
		cp := make([]map[string]any, len(typed))
		for i, val := range typed {
			if m, ok := deepCopyValue(val).(map[string]any); ok {
				cp[i] = m
			}
		}
		return cp
	default:
		return v
	}
}
