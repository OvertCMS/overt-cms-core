package validate

import (
	"fmt"
	"math"
	"strings"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

var (
	imageAllowedKeys = map[string]bool{"assetId": true, "alt": true, "caption": true, "title": true, "focalPoint": true}
	audioAllowedKeys = map[string]bool{"assetId": true, "alt": true, "title": true, "caption": true, "transcript": true, "durationMs": true}
	videoAllowedKeys = map[string]bool{"assetId": true, "alt": true, "title": true, "caption": true, "posterAssetId": true, "durationMs": true}
	fileAllowedKeys  = map[string]bool{"assetId": true, "alt": true, "title": true, "description": true}
)

// --- Primitive 13: image ---

func (v *entryValidator) validateImage(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
	obj, ok := raw.(map[string]any)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be an image object", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "object"},
			Instruction: instr,
		})
		return nil, false
	}

	before := len(*v.issues)
	v.rejectUnknownMediaKeys(path, f.Label, instr, obj, imageAllowedKeys)

	norm := map[string]any{}
	if assetID, ok := v.requireMediaAssetID(path, f.Label, instr, obj); ok {
		norm["assetId"] = assetID
		v.result.MediaRefs = append(v.result.MediaRefs, ExtractedMediaRef{
			FieldPath:   path,
			AssetID:     assetID,
			Kind:        "image",
			Constraints: cloneMediaConstraints(f.Constraints),
		})
	}

	v.validateMediaAlt(path, f, instr, obj, norm)
	v.copyOptionalMediaString(path, f.Label, instr, obj, norm, "caption")
	v.copyOptionalMediaString(path, f.Label, instr, obj, norm, "title")

	if rawFP, exists := obj["focalPoint"]; exists && rawFP != nil {
		if fpNorm, ok := v.validateFocalPoint(path+".focalPoint", f.Label, instr, rawFP); ok {
			norm["focalPoint"] = fpNorm
		}
	}

	return norm, len(*v.issues) == before
}

func (v *entryValidator) validateFocalPoint(path, label, instr string, raw any) (map[string]any, bool) {
	fp, ok := raw.(map[string]any)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       label,
			Code:        "invalid_type",
			Message:     "focalPoint must be an object with x and y in [0, 1]",
			Constraint:  map[string]any{"expectedType": "object"},
			Instruction: instr,
		})
		return nil, false
	}

	before := len(*v.issues)
	for _, k := range sortedMapKeys(fp) {
		if k != "x" && k != "y" && !forbiddenPrototypeKeys[k] {
			v.addIssue(domain.ValidationIssue{
				Field:       path + "." + k,
				Label:       label,
				Code:        "unknown_field",
				Message:     fmt.Sprintf("unknown focalPoint property %q", k),
				Instruction: instr,
			})
		}
	}

	norm := map[string]any{}
	for _, axis := range []string{"x", "y"} {
		val, exists := fp[axis]
		if !exists || val == nil {
			v.addIssue(domain.ValidationIssue{
				Field:       path + "." + axis,
				Label:       label,
				Code:        "required",
				Message:     fmt.Sprintf("focalPoint.%s is required", axis),
				Constraint:  map[string]any{"min": 0.0, "max": 1.0},
				Instruction: instr,
			})
			continue
		}
		num, isNegZero, _, numOK := parseStrictNumber(val)
		if !numOK || math.IsNaN(num) || math.IsInf(num, 0) || isNegZero || num < 0 || num > 1 {
			v.addIssue(domain.ValidationIssue{
				Field:       path + "." + axis,
				Label:       label,
				Code:        "invalid_focal_point",
				Message:     fmt.Sprintf("focalPoint.%s must be a finite number between 0 and 1", axis),
				Constraint:  map[string]any{"min": 0.0, "max": 1.0},
				Instruction: instr,
			})
			continue
		}
		norm[axis] = num
	}

	return norm, len(*v.issues) == before
}

// --- Primitive 14: audio ---

func (v *entryValidator) validateAudio(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
	obj, ok := raw.(map[string]any)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be an audio object", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "object"},
			Instruction: instr,
		})
		return nil, false
	}

	before := len(*v.issues)
	v.rejectUnknownMediaKeys(path, f.Label, instr, obj, audioAllowedKeys)

	norm := map[string]any{}
	if assetID, ok := v.requireMediaAssetID(path, f.Label, instr, obj); ok {
		norm["assetId"] = assetID
		v.result.MediaRefs = append(v.result.MediaRefs, ExtractedMediaRef{
			FieldPath:   path,
			AssetID:     assetID,
			Kind:        "audio",
			Constraints: cloneMediaConstraints(f.Constraints),
		})
	}
	v.validateMediaAlt(path, f, instr, obj, norm)
	v.copyOptionalMediaString(path, f.Label, instr, obj, norm, "title")
	v.copyOptionalMediaString(path, f.Label, instr, obj, norm, "caption")
	v.copyOptionalMediaString(path, f.Label, instr, obj, norm, "transcript")
	v.validateOptionalDurationMs(path, f, instr, obj, norm)

	return norm, len(*v.issues) == before
}

// --- Primitive 15: video ---

func (v *entryValidator) validateVideo(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
	obj, ok := raw.(map[string]any)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be a video object", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "object"},
			Instruction: instr,
		})
		return nil, false
	}

	before := len(*v.issues)
	v.rejectUnknownMediaKeys(path, f.Label, instr, obj, videoAllowedKeys)

	norm := map[string]any{}
	if assetID, ok := v.requireMediaAssetID(path, f.Label, instr, obj); ok {
		norm["assetId"] = assetID
		v.result.MediaRefs = append(v.result.MediaRefs, ExtractedMediaRef{
			FieldPath:   path,
			AssetID:     assetID,
			Kind:        "video",
			Constraints: cloneMediaConstraints(f.Constraints),
		})
	}
	v.validateMediaAlt(path, f, instr, obj, norm)
	v.copyOptionalMediaString(path, f.Label, instr, obj, norm, "title")
	v.copyOptionalMediaString(path, f.Label, instr, obj, norm, "caption")

	if rawPoster, exists := obj["posterAssetId"]; exists && rawPoster != nil {
		posterID, ok := rawPoster.(string)
		if !ok || strings.TrimSpace(posterID) == "" {
			v.addIssue(domain.ValidationIssue{
				Field:       path + ".posterAssetId",
				Label:       f.Label,
				Code:        "invalid_media_asset",
				Message:     "posterAssetId must be a non-empty string",
				Instruction: instr,
			})
		} else {
			posterID = strings.TrimSpace(posterID)
			norm["posterAssetId"] = posterID
			v.result.MediaRefs = append(v.result.MediaRefs, ExtractedMediaRef{
				FieldPath: path + ".posterAssetId",
				AssetID:   posterID,
				Kind:      "image",
			})
		}
	}

	v.validateOptionalDurationMs(path, f, instr, obj, norm)
	return norm, len(*v.issues) == before
}

// --- Primitive 16: file ---

func (v *entryValidator) validateFile(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
	obj, ok := raw.(map[string]any)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be a file object", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "object"},
			Instruction: instr,
		})
		return nil, false
	}

	before := len(*v.issues)
	v.rejectUnknownMediaKeys(path, f.Label, instr, obj, fileAllowedKeys)

	norm := map[string]any{}
	if assetID, ok := v.requireMediaAssetID(path, f.Label, instr, obj); ok {
		norm["assetId"] = assetID
		v.result.MediaRefs = append(v.result.MediaRefs, ExtractedMediaRef{
			FieldPath:   path,
			AssetID:     assetID,
			Kind:        "file",
			Constraints: cloneMediaConstraints(f.Constraints),
		})
	}
	v.validateMediaAlt(path, f, instr, obj, norm)
	v.copyOptionalMediaString(path, f.Label, instr, obj, norm, "title")
	v.copyOptionalMediaString(path, f.Label, instr, obj, norm, "description")

	return norm, len(*v.issues) == before
}

// --- Media Helpers ---

func (v *entryValidator) validateMediaAlt(path string, f schema.FieldDefinition, instr string, obj, norm map[string]any) {
	altStr := ""
	if rawAlt, exists := obj["alt"]; exists && rawAlt != nil {
		s, ok := rawAlt.(string)
		if !ok {
			v.addIssue(domain.ValidationIssue{
				Field:       path + ".alt",
				Label:       displayLabel(f.Label, path) + " (Alt text)",
				Code:        "invalid_type",
				Message:     "alt must be a string",
				Constraint:  map[string]any{"expectedType": "string"},
				Instruction: instr,
			})
		} else {
			altStr = strings.TrimSpace(stripControlChars(s, false))
			norm["alt"] = altStr
		}
	}
	if v.mode == ModePublish && f.Constraints.EffectiveRequireAlt(f.Type) && altStr == "" {
		code := "media_alt_required"
		if f.Type == schema.FieldTypeImage {
			code = "image_alt_required"
		}
		v.addIssue(domain.ValidationIssue{
			Field:       path + ".alt",
			Label:       displayLabel(f.Label, path) + " (Alt text)",
			Code:        code,
			Message:     fmt.Sprintf("%s requires non-empty alt text before publishing", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"requireAlt": true},
			Instruction: instr,
		})
	}
}

func cloneMediaConstraints(c schema.FieldConstraints) *schema.FieldConstraints {
	cp := c
	cp.AllowedMimeTypes = cloneStrings(c.AllowedMimeTypes)
	return &cp
}

func (v *entryValidator) rejectUnknownMediaKeys(path, label, instr string, obj map[string]any, allowed map[string]bool) {
	for _, k := range sortedMapKeys(obj) {
		if forbiddenPrototypeKeys[k] || allowed[k] {
			continue
		}
		v.addIssue(domain.ValidationIssue{
			Field:       path + "." + k,
			Label:       label,
			Code:        "unknown_field",
			Message:     fmt.Sprintf("unknown property %q on %s", k, displayLabel(label, path)),
			Instruction: instr,
		})
	}
}

func (v *entryValidator) requireMediaAssetID(path, label, instr string, obj map[string]any) (string, bool) {
	rawID, exists := obj["assetId"]
	if !exists || rawID == nil {
		v.addIssue(domain.ValidationIssue{
			Field:       path + ".assetId",
			Label:       label,
			Code:        "required",
			Message:     fmt.Sprintf("%s.assetId is required", path),
			Instruction: instr,
		})
		return "", false
	}
	id, ok := rawID.(string)
	if !ok || strings.TrimSpace(id) == "" {
		v.addIssue(domain.ValidationIssue{
			Field:       path + ".assetId",
			Label:       label,
			Code:        "invalid_media_asset",
			Message:     fmt.Sprintf("%s.assetId must be a non-empty string", path),
			Instruction: instr,
		})
		return "", false
	}
	return strings.TrimSpace(id), true
}

func (v *entryValidator) copyOptionalMediaString(path, label, instr string, obj, norm map[string]any, key string) {
	raw, exists := obj[key]
	if !exists || raw == nil {
		return
	}
	s, ok := raw.(string)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path + "." + key,
			Label:       label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be a string", key),
			Constraint:  map[string]any{"expectedType": "string"},
			Instruction: instr,
		})
		return
	}
	norm[key] = strings.TrimSpace(stripControlChars(s, key == "transcript" || key == "description"))
}

func (v *entryValidator) validateOptionalDurationMs(path string, f schema.FieldDefinition, instr string, obj, norm map[string]any) {
	rawDur, exists := obj["durationMs"]
	if !exists || rawDur == nil {
		return
	}
	num, isNegZero, outOfSafe, ok := parseStrictNumber(rawDur)
	if !ok || math.IsNaN(num) || math.IsInf(num, 0) || isNegZero || outOfSafe || num < 0 || math.Trunc(num) != num {
		v.addIssue(domain.ValidationIssue{
			Field:       path + ".durationMs",
			Label:       f.Label,
			Code:        "invalid_duration",
			Message:     "durationMs must be a non-negative integer",
			Instruction: instr,
		})
		return
	}
	if f.Constraints.MaxDurationMs != nil && int64(num) > *f.Constraints.MaxDurationMs {
		v.addIssue(domain.ValidationIssue{
			Field:       path + ".durationMs",
			Label:       f.Label,
			Code:        "max_duration",
			Message:     fmt.Sprintf("durationMs must be at most %d (got %d)", *f.Constraints.MaxDurationMs, int64(num)),
			Constraint:  map[string]any{"maxDurationMs": *f.Constraints.MaxDurationMs, "actualDurationMs": int64(num)},
			Instruction: instr,
		})
		return
	}
	norm["durationMs"] = int64(num)
}
