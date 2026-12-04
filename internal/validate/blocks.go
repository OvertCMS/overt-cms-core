package validate

import (
	"encoding/json"
	"sort"
	"strings"

	"golang.org/x/net/html"

	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

const maxBlockSchemaWalkDepth = 16

// ExtractCMSBlockSlugs walks data according to pt's schema (and components) and
// returns the deduplicated, sorted list of component slugs embedded via
// <cms-block type="..."> inside any rich_html field (including rich_html fields
// nested inside objects, lists, list variants, and nested <cms-block> data-props).
// Plain string/text fields are never scanned, preventing false positives from
// prose that mentions "<cms-block>" literally.
func ExtractCMSBlockSlugs(pt schema.PostType, components map[string]schema.Component, data map[string]any) []string {
	if len(data) == 0 || len(pt.Fields) == 0 {
		return nil
	}
	counts := make(map[string]int)
	extractBlocksFromObject(pt.Fields, components, data, 0, 0, counts)
	return sortedCountKeys(counts)
}

// ExtractCMSBlockSlugsFromHTML parses rawHTML with the WHATWG HTML5 tokenizer
// and returns the deduplicated, sorted list of valid component slugs embedded
// via <cms-block type="...">, including nested <cms-block> elements inside
// data-props rich_html fields up to maxCMSBlockDepth.
func ExtractCMSBlockSlugsFromHTML(rawHTML string, components map[string]schema.Component) []string {
	counts := ExtractCMSBlockSlugCountsFromHTML(rawHTML, components)
	return sortedCountKeys(counts)
}

// ExtractCMSBlockSlugCountsFromHTML returns the multiset occurrence counts of valid
// <cms-block type="..."> slugs in rawHTML (including nested blocks in data-props).
func ExtractCMSBlockSlugCountsFromHTML(rawHTML string, components map[string]schema.Component) map[string]int {
	if rawHTML == "" {
		return nil
	}
	counts := make(map[string]int)
	extractBlockCountsFromHTML(rawHTML, components, 0, counts)
	if len(counts) == 0 {
		return nil
	}
	return counts
}

func sortedCountKeys(counts map[string]int) []string {
	if len(counts) == 0 {
		return nil
	}
	out := make([]string, 0, len(counts))
	for slug := range counts {
		out = append(out, slug)
	}
	sort.Strings(out)
	return out
}

func extractBlocksFromObject(
	fields []schema.FieldDefinition,
	components map[string]schema.Component,
	data map[string]any,
	blockDepth int,
	schemaDepth int,
	counts map[string]int,
) {
	if blockDepth > maxCMSBlockDepth || schemaDepth > maxBlockSchemaWalkDepth || len(data) == 0 || len(fields) == 0 {
		return
	}
	for _, f := range fields {
		raw, ok := data[f.Key]
		if !ok || raw == nil {
			continue
		}
		switch f.Type {
		case schema.FieldTypeRichHTML:
			if s, ok := raw.(string); ok {
				extractBlockCountsFromHTML(s, components, blockDepth, counts)
			}
		case schema.FieldTypeObject:
			if obj, ok := raw.(map[string]any); ok && len(obj) > 0 {
				childFields := resolveObjectFields(f.Constraints.Fields, f.Constraints.ComponentRef, components)
				extractBlocksFromObject(childFields, components, obj, blockDepth, schemaDepth+1, counts)
			}
		case schema.FieldTypeList:
			if f.Constraints.Of != nil {
				extractBlocksFromList(f.Constraints.Of, components, raw, blockDepth, schemaDepth+1, counts)
			}
		}
	}
}

func extractBlocksFromList(
	spec *schema.ListItemSpec,
	components map[string]schema.Component,
	raw any,
	blockDepth int,
	schemaDepth int,
	counts map[string]int,
) {
	if spec == nil || blockDepth > maxCMSBlockDepth || schemaDepth > maxBlockSchemaWalkDepth || raw == nil {
		return
	}
	items, ok := toAnySlice(raw)
	if !ok || len(items) == 0 {
		return
	}

	if len(spec.Variants) > 0 {
		byType := make(map[string]schema.ListVariant, len(spec.Variants))
		for _, v := range spec.Variants {
			byType[v.Type] = v
		}
		for _, item := range items {
			obj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			vType, _ := obj["type"].(string)
			v, exists := byType[vType]
			if !exists {
				continue
			}
			vFields := resolveObjectFields(v.Fields, v.ComponentRef, components)
			extractBlocksFromObject(vFields, components, obj, blockDepth, schemaDepth+1, counts)
		}
		return
	}

	effType := spec.Type
	if effType == "" {
		switch {
		case spec.ComponentRef != "" || len(spec.Fields) > 0:
			effType = schema.FieldTypeObject
		case spec.Constraints != nil && (spec.Constraints.ComponentRef != "" || len(spec.Constraints.Fields) > 0):
			effType = schema.FieldTypeObject
		case spec.Constraints != nil && spec.Constraints.Of != nil:
			effType = schema.FieldTypeList
		}
	}

	switch effType {
	case schema.FieldTypeRichHTML:
		for _, item := range items {
			if s, ok := item.(string); ok {
				extractBlockCountsFromHTML(s, components, blockDepth, counts)
			}
		}
	case schema.FieldTypeObject:
		fields := spec.Fields
		compRef := spec.ComponentRef
		if len(fields) == 0 && compRef == "" && spec.Constraints != nil {
			fields = spec.Constraints.Fields
			compRef = spec.Constraints.ComponentRef
		}
		childFields := resolveObjectFields(fields, compRef, components)
		if len(childFields) == 0 {
			return
		}
		for _, item := range items {
			if obj, ok := item.(map[string]any); ok {
				extractBlocksFromObject(childFields, components, obj, blockDepth, schemaDepth+1, counts)
			}
		}
	case schema.FieldTypeList:
		if spec.Constraints != nil && spec.Constraints.Of != nil {
			for _, item := range items {
				extractBlocksFromList(spec.Constraints.Of, components, item, blockDepth, schemaDepth+1, counts)
			}
		}
	}
}

func resolveObjectFields(inline []schema.FieldDefinition, compRef string, components map[string]schema.Component) []schema.FieldDefinition {
	if len(inline) > 0 {
		return inline
	}
	if compRef != "" && components != nil {
		if comp, ok := components[compRef]; ok {
			return comp.Fields
		}
	}
	return nil
}

// containsASCIIFold reports whether s contains needle (an ASCII lowercase string)
// using case-insensitive ASCII matching with zero heap allocations.
func containsASCIIFold(s, needle string) bool {
	nLen := len(needle)
	if nLen == 0 {
		return true
	}
	if len(s) < nLen {
		return false
	}
	limit := len(s) - nLen
	first := needle[0]
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != first {
			continue
		}
		matched := true
		for j := 1; j < nLen; j++ {
			cj := s[i+j]
			if cj >= 'A' && cj <= 'Z' {
				cj += 'a' - 'A'
			}
			if cj != needle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func extractBlocksFromArbitraryProps(val any, components map[string]schema.Component, blockDepth, depth int, counts map[string]int) {
	if blockDepth > maxCMSBlockDepth || depth > maxBlockSchemaWalkDepth || val == nil {
		return
	}
	switch v := val.(type) {
	case string:
		extractBlockCountsFromHTML(v, components, blockDepth, counts)
	case map[string]any:
		for _, item := range v {
			extractBlocksFromArbitraryProps(item, components, blockDepth, depth+1, counts)
		}
	case []any:
		for _, item := range v {
			extractBlocksFromArbitraryProps(item, components, blockDepth, depth+1, counts)
		}
	}
}

func extractBlockCountsFromHTML(rawHTML string, components map[string]schema.Component, blockDepth int, counts map[string]int) {
	if blockDepth > maxCMSBlockDepth || rawHTML == "" || !containsASCIIFold(rawHTML, "cms-block") {
		return
	}
	z := html.NewTokenizer(strings.NewReader(rawHTML))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		name, hasAttr := z.TagName()
		if !strings.EqualFold(string(name), "cms-block") || !hasAttr {
			continue
		}
		var compType, rawProps string
		for hasAttr {
			var k, v []byte
			k, v, hasAttr = z.TagAttr()
			switch strings.ToLower(string(k)) {
			case "type":
				compType = strings.TrimSpace(string(v))
			case "data-props":
				rawProps = strings.TrimSpace(string(v))
			}
		}
		if compType == "" || !schema.IsValidSlug(compType) {
			continue
		}
		counts[compType]++

		if rawProps == "" || blockDepth >= maxCMSBlockDepth {
			continue
		}
		var props map[string]any
		if err := json.Unmarshal([]byte(rawProps), &props); err != nil || len(props) == 0 {
			continue
		}
		if components != nil {
			if comp, ok := components[compType]; ok && len(comp.Fields) > 0 {
				extractBlocksFromObject(comp.Fields, components, props, blockDepth+1, 0, counts)
				continue
			}
		}
		// Fallback for orphaned/deleted block components: scan any embedded <cms-block>
		// markup inside rawProps so nested blocks stay accurately indexed.
		extractBlocksFromArbitraryProps(props, components, blockDepth+1, 0, counts)
	}
}
