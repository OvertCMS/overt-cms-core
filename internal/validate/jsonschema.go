package validate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

const maxJSONSchemaDepth = 32

func (v *entryValidator) validateJSONSchema(path, label, instr string, rawSchema json.RawMessage, val any) bool {
	if len(bytes.TrimSpace(rawSchema)) == 0 {
		return true
	}
	var root any
	dec := json.NewDecoder(bytes.NewReader(rawSchema))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       label,
			Code:        "invalid_json_schema",
			Message:     fmt.Sprintf("%s has an invalid jsonSchema: %v", displayLabel(label, path), err),
			Instruction: instr,
		})
		return false
	}

	before := len(*v.issues)
	var localIssues []domain.ValidationIssue
	validateJSONSchemaNode(path, label, instr, root, val, 0, &localIssues)
	*v.issues = append(*v.issues, localIssues...)
	return len(*v.issues) == before
}

func validateJSONSchemaNode(path, label, instr string, schemaNode any, val any, depth int, issues *[]domain.ValidationIssue) {
	if depth > maxJSONSchemaDepth {
		*issues = append(*issues, domain.ValidationIssue{
			Field:       path,
			Label:       label,
			Code:        "json_schema_violation",
			Message:     fmt.Sprintf("%s exceeded maximum JSON Schema recursion depth", displayLabel(label, path)),
			Constraint:  map[string]any{"keyword": "maxDepth", "maxDepth": maxJSONSchemaDepth},
			Instruction: instr,
		})
		return
	}

	if b, isBool := schemaNode.(bool); isBool {
		if !b {
			*issues = append(*issues, domain.ValidationIssue{
				Field:       path,
				Label:       label,
				Code:        "json_schema_violation",
				Message:     fmt.Sprintf("%s is disallowed by schema", displayLabel(label, path)),
				Constraint:  map[string]any{"keyword": "schema", "allowed": false},
				Instruction: instr,
			})
		}
		return
	}

	schemaObj, ok := schemaNode.(map[string]any)
	if !ok {
		return
	}

	// 1. type
	if rawType, hasType := schemaObj["type"]; hasType {
		if !matchesJSONSchemaType(rawType, val) {
			*issues = append(*issues, domain.ValidationIssue{
				Field:       path,
				Label:       label,
				Code:        "json_schema_violation",
				Message:     fmt.Sprintf("%s does not match required JSON Schema type %v", displayLabel(label, path), rawType),
				Constraint:  map[string]any{"keyword": "type", "expectedType": rawType},
				Instruction: instr,
			})
			return
		}
	}

	// 2. const
	if constVal, hasConst := schemaObj["const"]; hasConst {
		if !jsonValuesEqual(val, constVal) {
			*issues = append(*issues, domain.ValidationIssue{
				Field:       path,
				Label:       label,
				Code:        "json_schema_violation",
				Message:     fmt.Sprintf("%s must equal constant value %v", displayLabel(label, path), constVal),
				Constraint:  map[string]any{"keyword": "const", "const": constVal},
				Instruction: instr,
			})
		}
	}

	// 3. enum
	if rawEnum, hasEnum := schemaObj["enum"]; hasEnum {
		if enumSlice, ok := toAnySlice(rawEnum); ok {
			matched := false
			for _, candidate := range enumSlice {
				if jsonValuesEqual(val, candidate) {
					matched = true
					break
				}
			}
			if !matched {
				*issues = append(*issues, domain.ValidationIssue{
					Field:       path,
					Label:       label,
					Code:        "json_schema_violation",
					Message:     fmt.Sprintf("%s must be one of the allowed enum values", displayLabel(label, path)),
					Constraint:  map[string]any{"keyword": "enum", "allowedValues": enumSlice},
					Instruction: instr,
				})
			}
		}
	}

	// 4. String keywords
	if s, isStr := val.(string); isStr {
		runeLen := utf8.RuneCountInString(s)
		if minLen, ok := schemaInt(schemaObj["minLength"]); ok && runeLen < minLen {
			*issues = append(*issues, domain.ValidationIssue{
				Field:       path,
				Label:       label,
				Code:        "json_schema_violation",
				Message:     fmt.Sprintf("%s must be at least %d characters (got %d)", displayLabel(label, path), minLen, runeLen),
				Constraint:  map[string]any{"keyword": "minLength", "minLength": minLen, "actualLength": runeLen},
				Instruction: instr,
			})
		}
		if maxLen, ok := schemaInt(schemaObj["maxLength"]); ok && runeLen > maxLen {
			*issues = append(*issues, domain.ValidationIssue{
				Field:       path,
				Label:       label,
				Code:        "json_schema_violation",
				Message:     fmt.Sprintf("%s must be at most %d characters (got %d)", displayLabel(label, path), maxLen, runeLen),
				Constraint:  map[string]any{"keyword": "maxLength", "maxLength": maxLen, "actualLength": runeLen},
				Instruction: instr,
			})
		}
		if pat, ok := schemaObj["pattern"].(string); ok && pat != "" {
			re, err := defaultRegexCache.getOrCompile(pat)
			if err != nil {
				*issues = append(*issues, domain.ValidationIssue{
					Field:       path,
					Label:       label,
					Code:        "invalid_regex",
					Message:     fmt.Sprintf("invalid jsonSchema regex pattern %q: %v", pat, err),
					Constraint:  map[string]any{"keyword": "pattern", "pattern": pat},
					Instruction: instr,
				})
			} else if !re.MatchString(s) {
				*issues = append(*issues, domain.ValidationIssue{
					Field:       path,
					Label:       label,
					Code:        "json_schema_violation",
					Message:     fmt.Sprintf("%s does not match pattern %s", displayLabel(label, path), pat),
					Constraint:  map[string]any{"keyword": "pattern", "pattern": pat},
					Instruction: instr,
				})
			}
		}
		if format, ok := schemaObj["format"].(string); ok && format != "" {
			if !matchesJSONSchemaFormat(format, s) {
				*issues = append(*issues, domain.ValidationIssue{
					Field:       path,
					Label:       label,
					Code:        "json_schema_violation",
					Message:     fmt.Sprintf("%s does not match format %q", displayLabel(label, path), format),
					Constraint:  map[string]any{"keyword": "format", "format": format},
					Instruction: instr,
				})
			}
		}
	}

	// 5. Numeric keywords
	if num, rat, isNum, unrepresentable := parseJSONSchemaNumber(val); isNum {
		if unrepresentable {
			hasNumericConstraint := false
			for _, kw := range []string{"minimum", "exclusiveMinimum", "maximum", "exclusiveMaximum", "multipleOf"} {
				if _, exists := schemaObj[kw]; exists {
					hasNumericConstraint = true
					break
				}
			}
			if hasNumericConstraint {
				*issues = append(*issues, domain.ValidationIssue{
					Field:       path,
					Label:       label,
					Code:        "json_schema_violation",
					Message:     fmt.Sprintf("%s contains a non-finite or out-of-range JSON number", displayLabel(label, path)),
					Constraint:  map[string]any{"keyword": "number", "reason": "unsafe_number"},
					Instruction: instr,
				})
			}
		} else {
			if minVal, minRat, ok := schemaRat(schemaObj["minimum"]); ok {
				exclusive, _ := schemaObj["exclusiveMinimum"].(bool)
				cmp := compareRats(rat, minRat, num, minVal)
				if (exclusive && cmp <= 0) || (!exclusive && cmp < 0) {
					*issues = append(*issues, domain.ValidationIssue{
						Field:       path,
						Label:       label,
						Code:        "json_schema_violation",
						Message:     fmt.Sprintf("%s must satisfy minimum %v (got %v)", displayLabel(label, path), minVal, num),
						Constraint:  map[string]any{"keyword": "minimum", "minimum": minVal, "actual": num},
						Instruction: instr,
					})
				}
			}
			if exMinVal, exMinRat, ok := schemaRat(schemaObj["exclusiveMinimum"]); ok {
				if compareRats(rat, exMinRat, num, exMinVal) <= 0 {
					*issues = append(*issues, domain.ValidationIssue{
						Field:       path,
						Label:       label,
						Code:        "json_schema_violation",
						Message:     fmt.Sprintf("%s must be strictly greater than %v (got %v)", displayLabel(label, path), exMinVal, num),
						Constraint:  map[string]any{"keyword": "exclusiveMinimum", "exclusiveMinimum": exMinVal, "actual": num},
						Instruction: instr,
					})
				}
			}
			if maxVal, maxRat, ok := schemaRat(schemaObj["maximum"]); ok {
				exclusive, _ := schemaObj["exclusiveMaximum"].(bool)
				cmp := compareRats(rat, maxRat, num, maxVal)
				if (exclusive && cmp >= 0) || (!exclusive && cmp > 0) {
					*issues = append(*issues, domain.ValidationIssue{
						Field:       path,
						Label:       label,
						Code:        "json_schema_violation",
						Message:     fmt.Sprintf("%s must satisfy maximum %v (got %v)", displayLabel(label, path), maxVal, num),
						Constraint:  map[string]any{"keyword": "maximum", "maximum": maxVal, "actual": num},
						Instruction: instr,
					})
				}
			}
			if exMaxVal, exMaxRat, ok := schemaRat(schemaObj["exclusiveMaximum"]); ok {
				if compareRats(rat, exMaxRat, num, exMaxVal) >= 0 {
					*issues = append(*issues, domain.ValidationIssue{
						Field:       path,
						Label:       label,
						Code:        "json_schema_violation",
						Message:     fmt.Sprintf("%s must be strictly less than %v (got %v)", displayLabel(label, path), exMaxVal, num),
						Constraint:  map[string]any{"keyword": "exclusiveMaximum", "exclusiveMaximum": exMaxVal, "actual": num},
						Instruction: instr,
					})
				}
			}
			if multVal, multRat, ok := schemaRat(schemaObj["multipleOf"]); ok && multRat != nil && multRat.Sign() > 0 && rat != nil {
				ratio := new(big.Rat).Quo(rat, multRat)
				if !ratio.IsInt() {
					*issues = append(*issues, domain.ValidationIssue{
						Field:       path,
						Label:       label,
						Code:        "json_schema_violation",
						Message:     fmt.Sprintf("%s must be a multiple of %v (got %v)", displayLabel(label, path), multVal, num),
						Constraint:  map[string]any{"keyword": "multipleOf", "multipleOf": multVal, "actual": num},
						Instruction: instr,
					})
				}
			}
		}
	}

	// 6. Array keywords
	if items, isArr := toAnySlice(val); isArr {
		if minItems, ok := schemaInt(schemaObj["minItems"]); ok && len(items) < minItems {
			*issues = append(*issues, domain.ValidationIssue{
				Field:       path,
				Label:       label,
				Code:        "json_schema_violation",
				Message:     fmt.Sprintf("%s must contain at least %d items (got %d)", displayLabel(label, path), minItems, len(items)),
				Constraint:  map[string]any{"keyword": "minItems", "minItems": minItems, "actualItems": len(items)},
				Instruction: instr,
			})
		}
		if maxItems, ok := schemaInt(schemaObj["maxItems"]); ok && len(items) > maxItems {
			*issues = append(*issues, domain.ValidationIssue{
				Field:       path,
				Label:       label,
				Code:        "json_schema_violation",
				Message:     fmt.Sprintf("%s must contain at most %d items (got %d)", displayLabel(label, path), maxItems, len(items)),
				Constraint:  map[string]any{"keyword": "maxItems", "maxItems": maxItems, "actualItems": len(items)},
				Instruction: instr,
			})
		}
		if unique, ok := schemaObj["uniqueItems"].(bool); ok && unique {
			seen := make(map[string]bool, len(items))
			for i, item := range items {
				key := canonicalJSONKey(item)
				if seen[key] {
					*issues = append(*issues, domain.ValidationIssue{
						Field:       fmt.Sprintf("%s[%d]", path, i),
						Label:       label,
						Code:        "json_schema_violation",
						Message:     fmt.Sprintf("duplicate item at %s[%d] violates uniqueItems", path, i),
						Constraint:  map[string]any{"keyword": "uniqueItems", "uniqueItems": true},
						Instruction: instr,
					})
				} else {
					seen[key] = true
				}
			}
		}
		if itemSchema, hasItems := schemaObj["items"]; hasItems {
			if tupleSchemas, isTuple := toAnySlice(itemSchema); isTuple {
				for i, item := range items {
					if i < len(tupleSchemas) {
						validateJSONSchemaNode(fmt.Sprintf("%s[%d]", path, i), label, instr, tupleSchemas[i], item, depth+1, issues)
					}
				}
			} else {
				for i, item := range items {
					validateJSONSchemaNode(fmt.Sprintf("%s[%d]", path, i), label, instr, itemSchema, item, depth+1, issues)
				}
			}
		}
	}

	// 7. Object keywords
	if obj, isObj := val.(map[string]any); isObj {
		if minProps, ok := schemaInt(schemaObj["minProperties"]); ok && len(obj) < minProps {
			*issues = append(*issues, domain.ValidationIssue{
				Field:       path,
				Label:       label,
				Code:        "json_schema_violation",
				Message:     fmt.Sprintf("%s must have at least %d properties (got %d)", displayLabel(label, path), minProps, len(obj)),
				Constraint:  map[string]any{"keyword": "minProperties", "minProperties": minProps},
				Instruction: instr,
			})
		}
		if maxProps, ok := schemaInt(schemaObj["maxProperties"]); ok && len(obj) > maxProps {
			*issues = append(*issues, domain.ValidationIssue{
				Field:       path,
				Label:       label,
				Code:        "json_schema_violation",
				Message:     fmt.Sprintf("%s must have at most %d properties (got %d)", displayLabel(label, path), maxProps, len(obj)),
				Constraint:  map[string]any{"keyword": "maxProperties", "maxProperties": maxProps},
				Instruction: instr,
			})
		}
		if rawReq, hasReq := schemaObj["required"]; hasReq {
			if reqSlice, ok := toAnySlice(rawReq); ok {
				for _, rk := range reqSlice {
					reqKey, ok := rk.(string)
					if !ok {
						continue
					}
					if _, exists := obj[reqKey]; !exists {
						*issues = append(*issues, domain.ValidationIssue{
							Field:       path + "." + reqKey,
							Label:       label,
							Code:        "json_schema_violation",
							Message:     fmt.Sprintf("required property %q is missing on %s", reqKey, displayLabel(label, path)),
							Constraint:  map[string]any{"keyword": "required", "missingProperty": reqKey},
							Instruction: instr,
						})
					}
				}
			}
		}

		propsMap, _ := schemaObj["properties"].(map[string]any)
		addProps, hasAddProps := schemaObj["additionalProperties"]
		for _, k := range sortedMapKeys(obj) {
			subPath := path + "." + k
			if propsMap != nil {
				if propSchema, declared := propsMap[k]; declared {
					validateJSONSchemaNode(subPath, label, instr, propSchema, obj[k], depth+1, issues)
					continue
				}
			}
			if hasAddProps {
				if allowedBool, isBool := addProps.(bool); isBool {
					if !allowedBool {
						*issues = append(*issues, domain.ValidationIssue{
							Field:       subPath,
							Label:       label,
							Code:        "json_schema_violation",
							Message:     fmt.Sprintf("additional property %q is not allowed on %s", k, displayLabel(label, path)),
							Constraint:  map[string]any{"keyword": "additionalProperties", "property": k},
							Instruction: instr,
						})
					}
				} else {
					validateJSONSchemaNode(subPath, label, instr, addProps, obj[k], depth+1, issues)
				}
			}
		}
	}

	// 8. Combinators: allOf, anyOf, oneOf, not
	if rawAll, hasAll := schemaObj["allOf"]; hasAll {
		if subs, ok := toAnySlice(rawAll); ok {
			for _, sub := range subs {
				validateJSONSchemaNode(path, label, instr, sub, val, depth+1, issues)
			}
		}
	}
	if rawAny, hasAny := schemaObj["anyOf"]; hasAny {
		if subs, ok := toAnySlice(rawAny); ok && len(subs) > 0 {
			matched := false
			for _, sub := range subs {
				var branchIssues []domain.ValidationIssue
				validateJSONSchemaNode(path, label, instr, sub, val, depth+1, &branchIssues)
				if len(branchIssues) == 0 {
					matched = true
					break
				}
			}
			if !matched {
				*issues = append(*issues, domain.ValidationIssue{
					Field:       path,
					Label:       label,
					Code:        "json_schema_violation",
					Message:     fmt.Sprintf("%s did not satisfy any schema in anyOf", displayLabel(label, path)),
					Constraint:  map[string]any{"keyword": "anyOf"},
					Instruction: instr,
				})
			}
		}
	}
	if rawOne, hasOne := schemaObj["oneOf"]; hasOne {
		if subs, ok := toAnySlice(rawOne); ok && len(subs) > 0 {
			matchCount := 0
			for _, sub := range subs {
				var branchIssues []domain.ValidationIssue
				validateJSONSchemaNode(path, label, instr, sub, val, depth+1, &branchIssues)
				if len(branchIssues) == 0 {
					matchCount++
				}
			}
			if matchCount != 1 {
				*issues = append(*issues, domain.ValidationIssue{
					Field:       path,
					Label:       label,
					Code:        "json_schema_violation",
					Message:     fmt.Sprintf("%s must match exactly one schema in oneOf (matched %d)", displayLabel(label, path), matchCount),
					Constraint:  map[string]any{"keyword": "oneOf", "matched": matchCount},
					Instruction: instr,
				})
			}
		}
	}
	if notSchema, hasNot := schemaObj["not"]; hasNot {
		var branchIssues []domain.ValidationIssue
		validateJSONSchemaNode(path, label, instr, notSchema, val, depth+1, &branchIssues)
		if len(branchIssues) == 0 {
			*issues = append(*issues, domain.ValidationIssue{
				Field:       path,
				Label:       label,
				Code:        "json_schema_violation",
				Message:     fmt.Sprintf("%s must not match the schema in not", displayLabel(label, path)),
				Constraint:  map[string]any{"keyword": "not"},
				Instruction: instr,
			})
		}
	}
}

func matchesJSONSchemaType(rawType any, val any) bool {
	if s, ok := rawType.(string); ok {
		return matchesSingleJSONSchemaType(s, val)
	}
	if arr, ok := toAnySlice(rawType); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok && matchesSingleJSONSchemaType(s, val) {
				return true
			}
		}
		return false
	}
	return true
}

func matchesSingleJSONSchemaType(expected string, val any) bool {
	switch expected {
	case "null":
		return val == nil
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "string":
		_, ok := val.(string)
		return ok
	case "object":
		_, ok := val.(map[string]any)
		return ok
	case "array":
		_, ok := toAnySlice(val)
		return ok
	case "number":
		_, rat, isNum, unrepresentable := parseJSONSchemaNumber(val)
		return isNum && !unrepresentable && rat != nil
	case "integer":
		_, rat, isNum, unrepresentable := parseJSONSchemaNumber(val)
		if !isNum || unrepresentable || rat == nil {
			return false
		}
		return rat.IsInt()
	default:
		return true
	}
}

// parseJSONSchemaNumber parses a JSON numeric value into a finite float64 and exact *big.Rat.
// When raw is a syntactically valid JSON number that is non-finite, overflows/underflows safe
// rational bounds (e.g., 1e400, -1e400, 0.5e-351, or >128-char non-zero decimal literals),
// it returns isNum=true and unrepresentable=true with rat=nil (never silently falling back to 0).
func parseJSONSchemaNumber(raw any) (val float64, rat *big.Rat, isNum bool, unrepresentable bool) {
	f, r, _, _, ok := parseExactNumber(raw)
	if !ok {
		return 0, nil, false, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return f, nil, true, true
	}
	if r != nil {
		return f, r, true, false
	}
	// Handle very long all-zero JSON number literals (e.g., 0.000...0) as exact 0.
	if n, okNum := raw.(json.Number); okNum {
		s := strings.TrimSpace(string(n))
		mantissa := s
		if idx := strings.IndexAny(s, "eE"); idx >= 0 {
			mantissa = s[:idx]
		}
		if isAllZeroMantissa(mantissa) {
			return 0, big.NewRat(0, 1), true, false
		}
	}
	return 0, nil, true, true
}

func matchesJSONSchemaFormat(format, s string) bool {
	switch format {
	case "email":
		return isValidEmail(s)
	case "date":
		t, err := time.Parse("2006-01-02", s)
		return err == nil && len(s) == 10 && t.Format("2006-01-02") == s
	case "date-time":
		_, err := time.Parse(time.RFC3339Nano, s)
		return err == nil
	case "time":
		_, ok := parseStrictTimeOfDay(s)
		return ok
	case "uri", "url":
		if strings.ContainsAny(s, " \t\r\n") {
			return false
		}
		u, err := url.Parse(s)
		return err == nil && u.Scheme != ""
	case "color":
		return isValidColor(s)
	default:
		return true
	}
}

func schemaInt(raw any) (int, bool) {
	if raw == nil {
		return 0, false
	}
	_, rat, isNum, unrepresentable := parseJSONSchemaNumber(raw)
	if !isNum || unrepresentable || rat == nil || !rat.IsInt() {
		return 0, false
	}
	num := rat.Num()
	if !num.IsInt64() {
		return 0, false
	}
	v := num.Int64()
	if v < 0 || v > math.MaxInt32 {
		return 0, false
	}
	return int(v), true
}

func schemaRat(raw any) (float64, *big.Rat, bool) {
	if raw == nil {
		return 0, nil, false
	}
	f, rat, isNum, unrepresentable := parseJSONSchemaNumber(raw)
	if !isNum || unrepresentable || rat == nil {
		return 0, nil, false
	}
	return f, rat, true
}

func compareRats(a, b *big.Rat, af, bf float64) int {
	if a != nil && b != nil {
		return a.Cmp(b)
	}
	if af < bf {
		return -1
	}
	if af > bf {
		return 1
	}
	return 0
}

// canonicalJSONNumber wraps canonicalized numeric values so JSON numbers never collide
// with JSON strings (e.g., 42 vs "42", 0.5 vs "1/2") during equality or uniqueItems checks.
type canonicalJSONNumber string

func canonicalJSONKey(v any) string {
	norm := normalizeJSONForEquality(v)
	var buf bytes.Buffer
	writeCanonicalJSON(&buf, norm)
	return buf.String()
}

func writeCanonicalJSON(buf *bytes.Buffer, v any) {
	switch typed := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if typed {
			buf.WriteString("b:true")
		} else {
			buf.WriteString("b:false")
		}
	case string:
		buf.WriteString("s:")
		b, err := json.Marshal(typed)
		if err != nil {
			fmt.Fprintf(buf, "%q", typed)
		} else {
			buf.Write(b)
		}
	case canonicalJSONNumber:
		buf.WriteString("n:")
		buf.WriteString(string(typed))
	case map[string]any:
		buf.WriteByte('{')
		keys := sortedMapKeys(typed)
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				fmt.Fprintf(buf, "%q", k)
			} else {
				buf.Write(kb)
			}
			buf.WriteByte(':')
			writeCanonicalJSON(buf, typed[k])
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, child := range typed {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalJSON(buf, child)
		}
		buf.WriteByte(']')
	default:
		fmt.Fprintf(buf, "t:%T:", typed)
		b, err := json.Marshal(typed)
		if err != nil {
			fmt.Fprintf(buf, "%#v", typed)
		} else {
			buf.Write(b)
		}
	}
}

func jsonValuesEqual(a, b any) bool {
	return canonicalJSONKey(a) == canonicalJSONKey(b)
}

func normalizeJSONForEquality(v any) any {
	switch typed := v.(type) {
	case nil, bool, string:
		return typed
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, child := range typed {
			out[k] = normalizeJSONForEquality(child)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = normalizeJSONForEquality(child)
		}
		return out
	case []string:
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = child
		}
		return out
	default:
		if f, rat, isNum, unrepresentable := parseJSONSchemaNumber(v); isNum {
			if !unrepresentable && rat != nil {
				return canonicalJSONNumber(rat.RatString())
			}
			if n, ok := v.(json.Number); ok {
				return canonicalJSONNumber("raw:" + strings.TrimSpace(string(n)))
			}
			return canonicalJSONNumber(fmt.Sprintf("nonfinite:%v", f))
		}
		return typed
	}
}
