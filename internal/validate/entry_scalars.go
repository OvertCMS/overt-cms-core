package validate

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

const maxSafeInteger = 9007199254740991 // 2^53 - 1

var maxSafeIntegerRat = new(big.Rat).SetInt64(maxSafeInteger)

// --- Primitive 5: number ---

func (v *entryValidator) validateNumber(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
	num, rat, isNegZero, outOfSafe, ok := parseExactNumber(raw)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be a number", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "number"},
			Instruction: instr,
		})
		return nil, false
	}

	if math.IsNaN(num) || math.IsInf(num, 0) {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_number",
			Message:     fmt.Sprintf("%s must be a finite number", displayLabel(f.Label, path)),
			Instruction: instr,
		})
		return nil, false
	}

	if isNegZero {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "negative_zero_not_allowed",
			Message:     fmt.Sprintf("%s must not be negative zero (-0)", displayLabel(f.Label, path)),
			Instruction: instr,
		})
		return nil, false
	}

	if outOfSafe || (rat != nil && new(big.Rat).Abs(rat).Cmp(maxSafeIntegerRat) > 0) || math.Abs(num) > maxSafeInteger {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "unsafe_number",
			Message:     fmt.Sprintf("%s exceeds JavaScript safe integer range (+/- %d)", displayLabel(f.Label, path), maxSafeInteger),
			Constraint:  map[string]any{"maxSafeInteger": maxSafeInteger},
			Instruction: instr,
		})
		return nil, false
	}

	if rat == nil {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_number",
			Message:     fmt.Sprintf("%s must be a valid finite number", displayLabel(f.Label, path)),
			Instruction: instr,
		})
		return nil, false
	}

	before := len(*v.issues)
	c := f.Constraints

	if c.Integer && !rat.IsInt() {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "integer_required",
			Message:     fmt.Sprintf("%s must be an integer", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"integer": true},
			Instruction: instr,
		})
	}

	if c.Min != nil {
		minRat := floatToDecimalRat(*c.Min)
		if minRat != nil && rat.Cmp(minRat) < 0 {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "min_value",
				Message:     fmt.Sprintf("%s must be at least %v (got %v)", displayLabel(f.Label, path), *c.Min, num),
				Constraint:  map[string]any{"min": *c.Min, "actual": num},
				Instruction: instr,
			})
		}
	}

	if c.Max != nil {
		maxRat := floatToDecimalRat(*c.Max)
		if maxRat != nil && rat.Cmp(maxRat) > 0 {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "max_value",
				Message:     fmt.Sprintf("%s must be at most %v (got %v)", displayLabel(f.Label, path), *c.Max, num),
				Constraint:  map[string]any{"max": *c.Max, "actual": num},
				Instruction: instr,
			})
		}
	}

	if c.Step != nil && *c.Step > 0 {
		stepRat := floatToDecimalRat(*c.Step)
		baseRat := new(big.Rat)
		if c.Min != nil {
			if br := floatToDecimalRat(*c.Min); br != nil {
				baseRat = br
			}
		}
		if stepRat == nil || stepRat.Sign() <= 0 {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "invalid_step",
				Message:     fmt.Sprintf("%s must align with step %v", displayLabel(f.Label, path), *c.Step),
				Constraint:  map[string]any{"step": *c.Step, "actual": num},
				Instruction: instr,
			})
		} else {
			diff := new(big.Rat).Sub(rat, baseRat)
			ratio := new(big.Rat).Quo(diff, stepRat)
			if !ratio.IsInt() {
				v.addIssue(domain.ValidationIssue{
					Field:       path,
					Label:       f.Label,
					Code:        "invalid_step",
					Message:     fmt.Sprintf("%s must align with step %v", displayLabel(f.Label, path), *c.Step),
					Constraint:  map[string]any{"step": *c.Step, "actual": num},
					Instruction: instr,
				})
			}
		}
	}

	if c.Precision != nil {
		dec := decimalPlacesRat(rat)
		if dec > *c.Precision {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "max_precision",
				Message:     fmt.Sprintf("%s must have at most %d decimal places (got %d)", displayLabel(f.Label, path), *c.Precision, dec),
				Constraint:  map[string]any{"precision": *c.Precision, "actualPrecision": dec},
				Instruction: instr,
			})
		}
	}

	return num, len(*v.issues) == before
}

// --- Primitive 6: boolean ---

func (v *entryValidator) validateBoolean(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
	b, ok := raw.(bool)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be a boolean", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "boolean"},
			Instruction: instr,
		})
		return nil, false
	}
	return b, true
}

// --- Primitive 7: date ---

func (v *entryValidator) validateDate(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
	s, ok := raw.(string)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be a YYYY-MM-DD date string", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "string", "format": "YYYY-MM-DD"},
			Instruction: instr,
		})
		return nil, false
	}

	if s == "" && v.mode == ModeDraft && !v.isRequiredNow(f) {
		return "", true
	}

	t, err := time.Parse("2006-01-02", s)
	if err != nil || len(s) != 10 || t.Format("2006-01-02") != s {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_date",
			Message:     fmt.Sprintf("%s must be a valid YYYY-MM-DD date (got %q)", displayLabel(f.Label, path), s),
			Constraint:  map[string]any{"format": "YYYY-MM-DD"},
			Instruction: instr,
		})
		return nil, false
	}

	before := len(*v.issues)
	if f.Constraints.MinDate != "" {
		if minT, err := time.Parse("2006-01-02", f.Constraints.MinDate); err == nil && t.Before(minT) {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "min_date",
				Message:     fmt.Sprintf("%s must be on or after %s", displayLabel(f.Label, path), f.Constraints.MinDate),
				Constraint:  map[string]any{"minDate": f.Constraints.MinDate, "actual": s},
				Instruction: instr,
			})
		}
	}
	if f.Constraints.MaxDate != "" {
		if maxT, err := time.Parse("2006-01-02", f.Constraints.MaxDate); err == nil && t.After(maxT) {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "max_date",
				Message:     fmt.Sprintf("%s must be on or before %s", displayLabel(f.Label, path), f.Constraints.MaxDate),
				Constraint:  map[string]any{"maxDate": f.Constraints.MaxDate, "actual": s},
				Instruction: instr,
			})
		}
	}

	return s, len(*v.issues) == before
}

// --- Primitive 8: datetime ---

func (v *entryValidator) validateDateTime(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
	s, ok := raw.(string)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be an ISO 8601 datetime string with timezone offset or Z", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "string", "format": "RFC3339"},
			Instruction: instr,
		})
		return nil, false
	}

	if s == "" && v.mode == ModeDraft && !v.isRequiredNow(f) {
		return "", true
	}

	// Strict ISO 8601 / RFC3339 with explicit offset or Z (bare datetimes without offset fail time.Parse).
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_datetime",
			Message:     fmt.Sprintf("%s must be a valid ISO 8601 datetime with explicit timezone offset or Z (got %q)", displayLabel(f.Label, path), s),
			Constraint:  map[string]any{"format": "RFC3339"},
			Instruction: instr,
		})
		return nil, false
	}

	before := len(*v.issues)
	if f.Constraints.MinDateTime != "" {
		if minT, err := time.Parse(time.RFC3339Nano, f.Constraints.MinDateTime); err == nil && t.Before(minT) {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "min_datetime",
				Message:     fmt.Sprintf("%s must be at or after %s", displayLabel(f.Label, path), f.Constraints.MinDateTime),
				Constraint:  map[string]any{"minDateTime": f.Constraints.MinDateTime, "actual": s},
				Instruction: instr,
			})
		}
	}
	if f.Constraints.MaxDateTime != "" {
		if maxT, err := time.Parse(time.RFC3339Nano, f.Constraints.MaxDateTime); err == nil && t.After(maxT) {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "max_datetime",
				Message:     fmt.Sprintf("%s must be at or before %s", displayLabel(f.Label, path), f.Constraints.MaxDateTime),
				Constraint:  map[string]any{"maxDateTime": f.Constraints.MaxDateTime, "actual": s},
				Instruction: instr,
			})
		}
	}

	utc := t.UTC()
	var normStr string
	if utc.Nanosecond() == 0 {
		normStr = utc.Format(time.RFC3339)
	} else {
		normStr = utc.Format(time.RFC3339Nano)
	}
	return normStr, len(*v.issues) == before
}

// --- Primitive 9: time ---

func (v *entryValidator) validateTime(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
	s, ok := raw.(string)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be a HH:mm or HH:mm:ss time string", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "string", "format": "HH:mm or HH:mm:ss"},
			Instruction: instr,
		})
		return nil, false
	}

	if s == "" && v.mode == ModeDraft && !v.isRequiredNow(f) {
		return "", true
	}

	secs, valid := parseStrictTimeOfDay(s)
	if !valid {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_time",
			Message:     fmt.Sprintf("%s must be formatted as HH:mm or HH:mm:ss (got %q)", displayLabel(f.Label, path), s),
			Constraint:  map[string]any{"format": "HH:mm or HH:mm:ss"},
			Instruction: instr,
		})
		return nil, false
	}

	before := len(*v.issues)
	if f.Constraints.MinTime != "" {
		if minSec, ok := parseStrictTimeOfDay(f.Constraints.MinTime); ok && secs < minSec {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "min_time",
				Message:     fmt.Sprintf("%s must be at or after %s", displayLabel(f.Label, path), f.Constraints.MinTime),
				Constraint:  map[string]any{"minTime": f.Constraints.MinTime, "actual": s},
				Instruction: instr,
			})
		}
	}
	if f.Constraints.MaxTime != "" {
		if maxSec, ok := parseStrictTimeOfDay(f.Constraints.MaxTime); ok && secs > maxSec {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "max_time",
				Message:     fmt.Sprintf("%s must be at or before %s", displayLabel(f.Label, path), f.Constraints.MaxTime),
				Constraint:  map[string]any{"maxTime": f.Constraints.MaxTime, "actual": s},
				Instruction: instr,
			})
		}
	}

	return s, len(*v.issues) == before
}

// --- Exact Number & Time Helpers ---

func floatToDecimalRat(f float64) *big.Rat {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil
	}
	s := strconv.FormatFloat(f, 'g', -1, 64)
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil
	}
	return r
}

// parseExactNumber parses Go numeric types and json.Number into a float64 and exact *big.Rat,
// flagging negative zero and values outside JavaScript's safe integer bounds.
func parseExactNumber(raw any) (val float64, rat *big.Rat, isNegZero bool, outOfSafe bool, ok bool) {
	switch n := raw.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return n, nil, false, false, true
		}
		r := floatToDecimalRat(n)
		return n, r, n == 0 && math.Signbit(n), r != nil && new(big.Rat).Abs(r).Cmp(maxSafeIntegerRat) > 0, true
	case float32:
		f := float64(n)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return f, nil, false, false, true
		}
		s := strconv.FormatFloat(f, 'g', -1, 32)
		r, _ := new(big.Rat).SetString(s)
		return f, r, f == 0 && math.Signbit(f), r != nil && new(big.Rat).Abs(r).Cmp(maxSafeIntegerRat) > 0, true
	case int:
		i64 := int64(n)
		r := new(big.Rat).SetInt64(i64)
		return float64(i64), r, false, i64 > maxSafeInteger || i64 < -maxSafeInteger, true
	case int64:
		r := new(big.Rat).SetInt64(n)
		return float64(n), r, false, n > maxSafeInteger || n < -maxSafeInteger, true
	case int32:
		return float64(n), new(big.Rat).SetInt64(int64(n)), false, false, true
	case int16:
		return float64(n), new(big.Rat).SetInt64(int64(n)), false, false, true
	case int8:
		return float64(n), new(big.Rat).SetInt64(int64(n)), false, false, true
	case uint:
		u64 := uint64(n)
		r := new(big.Rat).SetInt(new(big.Int).SetUint64(u64))
		return float64(u64), r, false, u64 > maxSafeInteger, true
	case uint64:
		r := new(big.Rat).SetInt(new(big.Int).SetUint64(n))
		return float64(n), r, false, n > maxSafeInteger, true
	case uint32:
		return float64(n), new(big.Rat).SetInt64(int64(n)), false, false, true
	case uint16:
		return float64(n), new(big.Rat).SetInt64(int64(n)), false, false, true
	case uint8:
		return float64(n), new(big.Rat).SetInt64(int64(n)), false, false, true
	case json.Number:
		s := strings.TrimSpace(string(n))
		if s == "" || strings.ContainsRune(s, '/') {
			return 0, nil, false, false, false
		}
		if len(s) > 128 {
			// Still treat valid huge JSON number literals as invalid_number / unsafe_number rather than invalid_type.
			if isJSONNumberSyntax(s) {
				return 0, nil, false, false, true
			}
			return 0, nil, false, false, false
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			if errorsNumRange(err) {
				if math.IsInf(f, 0) {
					return 0, nil, false, true, true
				}
				return 0, nil, false, false, true
			}
			return 0, nil, false, false, false
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return f, nil, false, false, true
		}
		negZero := f == 0 && (math.Signbit(f) || strings.HasPrefix(s, "-"))
		mantissa := s
		exp := 0
		if idx := strings.IndexAny(s, "eE"); idx >= 0 {
			mantissa = s[:idx]
			parsedExp, expErr := strconv.Atoi(s[idx+1:])
			if expErr != nil {
				return 0, nil, false, false, false
			}
			exp = parsedExp
		}
		if isAllZeroMantissa(mantissa) && f == 0 {
			return f, big.NewRat(0, 1), negZero, false, true
		}
		if exp > 350 {
			return 0, nil, false, true, true
		}
		if exp < -350 {
			return 0, nil, false, false, true
		}
		fracDigits := 0
		if dot := strings.IndexByte(mantissa, '.'); dot >= 0 {
			fracDigits = len(mantissa) - dot - 1
		}
		absExp := exp
		if absExp < 0 {
			absExp = -absExp
		}
		if fracDigits+absExp > 350 {
			return 0, nil, false, false, true
		}
		r, ratOK := new(big.Rat).SetString(s)
		if !ratOK {
			return 0, nil, false, false, false
		}
		safeFail := new(big.Rat).Abs(r).Cmp(maxSafeIntegerRat) > 0
		return f, r, negZero, safeFail, true
	default:
		return 0, nil, false, false, false
	}
}

func isJSONNumberSyntax(s string) bool {
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	if i >= len(s) || s[i] < '0' || s[i] > '9' {
		return false
	}
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i < len(s) && s[i] == '.' {
		i++
		if i >= len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if i >= len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	return i == len(s)
}

func isAllZeroMantissa(m string) bool {
	hasZero := false
	for i := 0; i < len(m); i++ {
		switch m[i] {
		case '0':
			hasZero = true
		case '.', '+', '-':
		default:
			return false
		}
	}
	return hasZero
}

func errorsNumRange(err error) bool {
	if ne, ok := err.(*strconv.NumError); ok {
		return ne.Err == strconv.ErrRange
	}
	return false
}

func decimalPlacesRat(r *big.Rat) int {
	if r == nil || r.Sign() == 0 || r.IsInt() {
		return 0
	}
	denom := new(big.Int).Set(r.Denom())
	two := big.NewInt(2)
	five := big.NewInt(5)
	rem := new(big.Int)
	pow2 := 0
	for {
		q, m := new(big.Int).QuoRem(denom, two, rem)
		if m.Sign() != 0 {
			break
		}
		denom = q
		pow2++
	}
	pow5 := 0
	for {
		q, m := new(big.Int).QuoRem(denom, five, rem)
		if m.Sign() != 0 {
			break
		}
		denom = q
		pow5++
	}
	if pow2 > pow5 {
		return pow2
	}
	return pow5
}

func parseStrictNumber(raw any) (val float64, isNegZero bool, outOfSafe bool, ok bool) {
	f, rat, negZero, safeFail, parsedOK := parseExactNumber(raw)
	if !parsedOK {
		return 0, false, false, false
	}
	if rat == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && !safeFail {
		return 0, false, false, false
	}
	return f, negZero, safeFail, true
}

func parseStrictTimeOfDay(raw string) (int, bool) {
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
