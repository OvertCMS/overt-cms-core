package validate

import (
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/rivo/uniseg"
	"golang.org/x/net/html"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

const maxRegexpCacheLen = 512

var (
	defaultRegexCache = newRegexpCache(maxRegexpCacheLen)

	defaultSlugRe = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	hexColorRe    = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$`)
	rgbColorRe    = regexp.MustCompile(`^rgba?\(\s*([0-9]+(?:\.[0-9]+)?%?)\s*,\s*([0-9]+(?:\.[0-9]+)?%?)\s*,\s*([0-9]+(?:\.[0-9]+)?%?)(?:\s*,\s*([0-9]+(?:\.[0-9]+)?%?))?\s*\)$`)
	hslColorRe    = regexp.MustCompile(`^hsla?\(\s*([0-9]+(?:\.[0-9]+)?(?:deg)?)\s*,\s*([0-9]+(?:\.[0-9]+)?)%\s*,\s*([0-9]+(?:\.[0-9]+)?)%(?:\s*,\s*([0-9]+(?:\.[0-9]+)?%?))?\s*\)$`)
)

// regexpCache is a bounded FIFO cache of validated compiled regular expressions.
// It uses a fixed-capacity ring buffer to avoid slice backing-array leaks on eviction.
type regexpCache struct {
	mu      sync.RWMutex
	entries map[string]*regexp.Regexp
	ring    []string
	head    int
	count   int
	max     int
}

func newRegexpCache(maxEntries int) *regexpCache {
	if maxEntries <= 0 {
		maxEntries = maxRegexpCacheLen
	}
	return &regexpCache{
		entries: make(map[string]*regexp.Regexp),
		ring:    make([]string, maxEntries),
		max:     maxEntries,
	}
}

func (c *regexpCache) getOrCompile(pattern string) (*regexp.Regexp, error) {
	c.mu.RLock()
	if re, ok := c.entries[pattern]; ok {
		c.mu.RUnlock()
		return re, nil
	}
	c.mu.RUnlock()

	if err := schema.ValidateRegexPattern(pattern); err != nil {
		return nil, err
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.max <= 0 {
		c.max = maxRegexpCacheLen
	}
	if c.entries == nil {
		c.entries = make(map[string]*regexp.Regexp)
	}
	if len(c.ring) != c.max {
		c.ring = make([]string, c.max)
		c.head = 0
		c.count = 0
	}
	if existing, ok := c.entries[pattern]; ok {
		return existing, nil
	}
	if c.count >= c.max {
		oldest := c.ring[c.head]
		delete(c.entries, oldest)
		c.ring[c.head] = pattern
		c.head = (c.head + 1) % c.max
	} else {
		tail := (c.head + c.count) % c.max
		c.ring[tail] = pattern
		c.count++
	}
	c.entries[pattern] = re
	return re, nil
}

// --- Primitive 1: string ---

func (v *entryValidator) validateString(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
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

	s = stripControlChars(s, false)
	if f.Constraints.Trim {
		s = strings.TrimSpace(s)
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
	}

	before := len(*v.issues)
	v.checkStringLength(path, f.Label, instr, s, f.Constraints)

	switch f.Constraints.EffectiveFormat() {
	case schema.StringFormatEmail:
		if !isValidEmail(s) {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "invalid_email",
				Message:     fmt.Sprintf("%s must be a valid email address", displayLabel(f.Label, path)),
				Constraint:  map[string]any{"format": schema.StringFormatEmail},
				Instruction: instr,
			})
		}
	case schema.StringFormatColor:
		if !isValidColor(s) {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "invalid_color",
				Message:     fmt.Sprintf("%s must be a valid CSS hex, rgb(), or hsl() color", displayLabel(f.Label, path)),
				Constraint:  map[string]any{"format": schema.StringFormatColor},
				Instruction: instr,
			})
		}
	}

	v.checkPattern(path, f.Label, instr, s, f.Constraints.Pattern)
	return s, len(*v.issues) == before
}

// --- Primitive 2: text ---

func (v *entryValidator) validateText(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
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

	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = stripControlChars(s, true)
	if f.Constraints.Trim {
		s = strings.TrimSpace(s)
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
	}

	before := len(*v.issues)
	v.checkStringLength(path, f.Label, instr, s, f.Constraints)

	if f.Constraints.MaxLines != nil {
		lines := 0
		if s != "" {
			lines = strings.Count(s, "\n") + 1
		}
		if lines > *f.Constraints.MaxLines {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "max_lines",
				Message:     fmt.Sprintf("%s must have at most %d lines (got %d)", displayLabel(f.Label, path), *f.Constraints.MaxLines, lines),
				Constraint:  map[string]any{"maxLines": *f.Constraints.MaxLines, "actualLines": lines},
				Instruction: instr,
			})
		}
	}

	if f.Constraints.DisallowHTML && containsHTMLTags(s) {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "html_not_allowed",
			Message:     fmt.Sprintf("%s must not contain HTML tags", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"disallowHtml": true},
			Instruction: instr,
		})
	}

	v.checkPattern(path, f.Label, instr, s, f.Constraints.Pattern)
	return s, len(*v.issues) == before
}

// --- Primitive 3: slug ---

func (v *entryValidator) validateSlug(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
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
	if f.Constraints.Trim {
		s = strings.TrimSpace(s)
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
	}

	before := len(*v.issues)
	v.checkStringLength(path, f.Label, instr, s, f.Constraints)

	if f.Constraints.Pattern != "" {
		v.checkPattern(path, f.Label, instr, s, f.Constraints.Pattern)
	} else if !defaultSlugRe.MatchString(s) {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_slug",
			Message:     fmt.Sprintf("%s must be a lowercase kebab-case slug matching %s", displayLabel(f.Label, path), defaultSlugRe.String()),
			Constraint:  map[string]any{"pattern": defaultSlugRe.String()},
			Instruction: instr,
		})
	}

	return s, len(*v.issues) == before
}

// --- Primitive 4: rich_html ---

func (v *entryValidator) validateRichHTML(path string, f schema.FieldDefinition, instr string, raw any, existingVal any, checkWritePermissions bool) (any, bool) {
	s, ok := raw.(string)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be an HTML string", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "string"},
			Instruction: instr,
		})
		return nil, false
	}

	if cached, isCached := v.prevalidatedRichHTML[path]; isCached {
		if strings.TrimSpace(cached.CanonicalHTML) == "" && v.isRequiredNow(f) {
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
		v.result.Warnings = append(v.result.Warnings, cached.Warnings...)
		v.result.References = append(v.result.References, cached.ExtractedReferences...)
		v.result.MediaRefs = append(v.result.MediaRefs, cached.ExtractedMediaRefs...)
		if len(cached.ExternalImageURLs) > 0 {
			v.result.ExternalImageURLs[path] = append(v.result.ExternalImageURLs[path], cached.ExternalImageURLs...)
		}
		return cached.CanonicalHTML, true
	}

	if strings.TrimSpace(s) == "" {
		if !v.skipWritePermissions && checkWritePermissions {
			if existingHTML, ok := existingVal.(string); ok && existingHTML != "" {
				if iss, blocked := findProtectedCMSBlockIssue(existingHTML, HTMLOptions{
					FieldPath:        path,
					FieldLabel:       f.Label,
					FieldInstruction: instr,
					PostTypeSlug:     v.postTypeSlug,
					Constraints:      f.Constraints,
					Components:       v.components,
					Mode:             v.mode,
					ActorKind:        v.actorKind,
					cmsBlockDepth:    v.cmsBlockDepth,
				}); blocked {
					v.addIssue(iss)
					return nil, false
				}
			}
		}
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
			return "", true
		}
	}

	htmlOpts := HTMLOptions{
		FieldPath:            path,
		FieldLabel:           f.Label,
		FieldInstruction:     instr,
		PostTypeSlug:         v.postTypeSlug,
		Constraints:          f.Constraints,
		Components:           v.components,
		Mode:                 v.mode,
		ActorKind:            v.actorKind,
		AllowedEmbedHosts:    v.allowedEmbedHosts,
		SkipWritePermissions: v.skipWritePermissions || !checkWritePermissions,
		cmsBlockDepth:        v.cmsBlockDepth,
	}
	if !htmlOpts.SkipWritePermissions {
		if existingHTML, ok := existingVal.(string); ok && existingHTML != "" {
			htmlOpts.preservedProtectedBlocks = extractProtectedCMSBlocks(existingHTML, htmlOpts)
		}
	}

	htmlRes, htmlIssues := CanonicalizeHTML(s, htmlOpts)

	v.result.Warnings = append(v.result.Warnings, htmlRes.Warnings...)
	v.result.References = append(v.result.References, htmlRes.ExtractedReferences...)
	v.result.MediaRefs = append(v.result.MediaRefs, htmlRes.ExtractedMediaRefs...)
	if len(htmlRes.ExternalImageURLs) > 0 {
		v.result.ExternalImageURLs[path] = append(v.result.ExternalImageURLs[path], htmlRes.ExternalImageURLs...)
	}

	if len(htmlIssues) > 0 {
		*v.issues = append(*v.issues, htmlIssues...)
		return nil, false
	}

	return htmlRes.CanonicalHTML, true
}

// --- Primitive 10: url ---

func (v *entryValidator) validateURL(path string, f schema.FieldDefinition, instr string, raw any) (any, bool) {
	s, ok := raw.(string)
	if !ok {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_type",
			Message:     fmt.Sprintf("%s must be a URL string", displayLabel(f.Label, path)),
			Constraint:  map[string]any{"expectedType": "string"},
			Instruction: instr,
		})
		return nil, false
	}

	if s == "" && v.mode == ModeDraft && !v.isRequiredNow(f) {
		return s, true
	}

	// Reject whitespace, backslashes, control chars, braces.
	if strings.ContainsAny(s, " \t\r\n{}\\") {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_url",
			Message:     fmt.Sprintf("%s must not contain whitespace, backslashes, or braces", displayLabel(f.Label, path)),
			Instruction: instr,
		})
		return nil, false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "invalid_url",
				Message:     fmt.Sprintf("%s must not contain control characters", displayLabel(f.Label, path)),
				Instruction: instr,
			})
			return nil, false
		}
	}

	if bad, forbidden := hasForbiddenURLScheme(s); forbidden {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "unsafe_url",
			Message:     fmt.Sprintf("%s uses forbidden scheme %q", displayLabel(f.Label, path), bad),
			Constraint:  map[string]any{"forbiddenScheme": bad},
			Instruction: instr,
		})
		return nil, false
	}

	if isPlaceholderLink(s) {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "placeholder_link_detected",
			Message:     fmt.Sprintf("%s appears to be a placeholder URL (%q)", displayLabel(f.Label, path), s),
			Instruction: instr,
		})
		return nil, false
	}

	// Relative path check.
	if strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") {
		if !f.Constraints.AllowRelative {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "invalid_url",
				Message:     fmt.Sprintf("%s does not allow relative URLs", displayLabel(f.Label, path)),
				Constraint:  map[string]any{"allowRelative": false},
				Instruction: instr,
			})
			return nil, false
		}
		if _, err := url.Parse(s); err != nil {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "invalid_url",
				Message:     fmt.Sprintf("%s is not a valid relative URL", displayLabel(f.Label, path)),
				Instruction: instr,
			})
			return nil, false
		}
		return s, true
	}

	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_url",
			Message:     fmt.Sprintf("%s must be a valid URL", displayLabel(f.Label, path)),
			Instruction: instr,
		})
		return nil, false
	}
	if u.User != nil {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_url",
			Message:     fmt.Sprintf("%s must not contain userinfo credentials", displayLabel(f.Label, path)),
			Instruction: instr,
		})
		return nil, false
	}

	allowedSchemes := f.Constraints.AllowedSchemes
	if len(allowedSchemes) == 0 {
		allowedSchemes = []string{"http", "https"}
	}
	scheme := strings.ToLower(u.Scheme)
	schemeOK := false
	for _, allowed := range allowedSchemes {
		if strings.ToLower(allowed) == scheme {
			schemeOK = true
			break
		}
	}
	if !schemeOK {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "disallowed_url_scheme",
			Message:     fmt.Sprintf("%s scheme %q is not allowed", displayLabel(f.Label, path), u.Scheme),
			Constraint:  map[string]any{"allowedSchemes": cloneStrings(allowedSchemes)},
			Instruction: instr,
		})
		return nil, false
	}

	if (scheme == "http" || scheme == "https") && u.Hostname() == "" {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       f.Label,
			Code:        "invalid_url",
			Message:     fmt.Sprintf("%s must include a valid host", displayLabel(f.Label, path)),
			Instruction: instr,
		})
		return nil, false
	}

	if len(f.Constraints.AllowedHosts) > 0 {
		host := strings.ToLower(u.Hostname())
		hostOK := false
		for _, allowed := range f.Constraints.AllowedHosts {
			if strings.ToLower(strings.TrimSpace(allowed)) == host {
				hostOK = true
				break
			}
		}
		if !hostOK {
			v.addIssue(domain.ValidationIssue{
				Field:       path,
				Label:       f.Label,
				Code:        "disallowed_url_host",
				Message:     fmt.Sprintf("%s host %q is not in allowedHosts", displayLabel(f.Label, path), host),
				Constraint:  map[string]any{"allowedHosts": cloneStrings(f.Constraints.AllowedHosts)},
				Instruction: instr,
			})
			return nil, false
		}
	}

	return s, true
}

// --- String & Format Helpers ---

func (v *entryValidator) checkStringLength(path, label, instr, s string, c schema.FieldConstraints) {
	if c.MinLength == nil && c.MaxLength == nil {
		return
	}
	unit := c.EffectiveLengthUnit()
	var n int
	if unit == schema.LengthUnitUTF16 {
		n = len(utf16.Encode([]rune(s)))
	} else {
		n = uniseg.GraphemeClusterCount(s)
	}
	if c.MinLength != nil && n < *c.MinLength {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       label,
			Code:        "min_length",
			Message:     fmt.Sprintf("%s must be at least %d %s (got %d)", displayLabel(label, path), *c.MinLength, unit, n),
			Constraint:  map[string]any{"minLength": *c.MinLength, "actualLength": n, "lengthUnit": unit},
			Instruction: instr,
		})
	}
	if c.MaxLength != nil && n > *c.MaxLength {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       label,
			Code:        "max_length",
			Message:     fmt.Sprintf("%s must be at most %d %s (got %d)", displayLabel(label, path), *c.MaxLength, unit, n),
			Constraint:  map[string]any{"maxLength": *c.MaxLength, "actualLength": n, "lengthUnit": unit},
			Instruction: instr,
		})
	}
}

func (v *entryValidator) checkPattern(path, label, instr, s, pattern string) {
	if pattern == "" {
		return
	}
	re, err := defaultRegexCache.getOrCompile(pattern)
	if err != nil {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       label,
			Code:        "invalid_regex",
			Message:     fmt.Sprintf("invalid regex pattern %q: %v", pattern, err),
			Instruction: instr,
		})
		return
	}
	if !re.MatchString(s) {
		v.addIssue(domain.ValidationIssue{
			Field:       path,
			Label:       label,
			Code:        "pattern_mismatch",
			Message:     fmt.Sprintf("%s does not match required pattern %s", displayLabel(label, path), pattern),
			Constraint:  map[string]any{"pattern": pattern},
			Instruction: instr,
		})
	}
}

func stripControlChars(s string, keepNewlinesAndTabs bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if keepNewlinesAndTabs && (r == '\n' || r == '\t') {
			b.WriteRune(r)
			continue
		}
		if (r >= 0 && r < 0x20) || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func containsHTMLTags(s string) bool {
	z := html.NewTokenizer(strings.NewReader(s))
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			return false
		case html.StartTagToken, html.EndTagToken, html.SelfClosingTagToken, html.CommentToken:
			return true
		}
	}
}

func isValidEmail(s string) bool {
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s {
		return false
	}
	parts := strings.Split(s, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return false
	}
	domainPart := parts[1]
	if !strings.Contains(domainPart, ".") || strings.HasPrefix(domainPart, ".") || strings.HasSuffix(domainPart, ".") || strings.Contains(domainPart, "..") {
		return false
	}
	labels := strings.Split(domainPart, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || strings.HasPrefix(lbl, "-") || strings.HasSuffix(lbl, "-") {
			return false
		}
	}
	return len(labels[len(labels)-1]) >= 2
}

func isValidColor(s string) bool {
	if hexColorRe.MatchString(s) {
		return true
	}
	lower := strings.ToLower(s)
	if m := rgbColorRe.FindStringSubmatch(lower); m != nil {
		pct1 := strings.HasSuffix(m[1], "%")
		pct2 := strings.HasSuffix(m[2], "%")
		pct3 := strings.HasSuffix(m[3], "%")
		if pct1 != pct2 || pct2 != pct3 {
			return false
		}
		for i := 1; i <= 3; i++ {
			if !validRGBChannel(m[i]) {
				return false
			}
		}
		if m[4] != "" && !validAlphaChannel(m[4]) {
			return false
		}
		return true
	}
	if m := hslColorRe.FindStringSubmatch(lower); m != nil {
		hueStr := strings.TrimSuffix(m[1], "deg")
		h, err1 := strconv.ParseFloat(hueStr, 64)
		sat, err2 := strconv.ParseFloat(m[2], 64)
		lit, err3 := strconv.ParseFloat(m[3], 64)
		if err1 != nil || err2 != nil || err3 != nil || h < 0 || h > 360 || sat < 0 || sat > 100 || lit < 0 || lit > 100 {
			return false
		}
		if m[4] != "" && !validAlphaChannel(m[4]) {
			return false
		}
		return true
	}
	return false
}

func validRGBChannel(tok string) bool {
	if strings.HasSuffix(tok, "%") {
		v, err := strconv.ParseFloat(strings.TrimSuffix(tok, "%"), 64)
		return err == nil && v >= 0 && v <= 100
	}
	v, err := strconv.ParseFloat(tok, 64)
	return err == nil && v >= 0 && v <= 255
}

func validAlphaChannel(tok string) bool {
	if strings.HasSuffix(tok, "%") {
		v, err := strconv.ParseFloat(strings.TrimSuffix(tok, "%"), 64)
		return err == nil && v >= 0 && v <= 100
	}
	v, err := strconv.ParseFloat(tok, 64)
	return err == nil && v >= 0 && v <= 1
}
