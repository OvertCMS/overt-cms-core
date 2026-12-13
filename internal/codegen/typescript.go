package codegen

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

const maxTypeWalkDepth = 16

// Options configures TypeScript type generation from an OvertCMS schema contract.
type Options struct {
	// IncludeInstructions appends field/component/post-type editorial instructions to JSDoc comments.
	IncludeInstructions bool
}

// GenerateTypeScript emits a deterministic, self-contained TypeScript declaration/module
// describing every Component, PostType, and Delivery envelope in contract.
func GenerateTypeScript(contract core.SiteSchemaContract, opts Options) ([]byte, error) {
	comps := make([]schema.Component, len(contract.Components))
	copy(comps, contract.Components)
	sort.Slice(comps, func(i, j int) bool { return comps[i].Slug < comps[j].Slug })

	pts := make([]schema.PostType, len(contract.PostTypes))
	copy(pts, contract.PostTypes)
	sort.Slice(pts, func(i, j int) bool { return pts[i].Slug < pts[j].Slug })

	g := newTSGenerator(opts, comps, pts)
	return g.emit(contract), nil
}

type tsGenerator struct {
	opts      Options
	compByKey map[string]schema.Component
	compNames map[string]string // component slug -> TS interface name
	ptData    map[string]string // postType slug -> TS data interface name
	ptEntry   map[string]string // postType slug -> TS entry alias name
	usedNames map[string]struct{}
	comps     []schema.Component
	pts       []schema.PostType
}

var reservedTSIdentifiers = map[string]struct{}{
	// Built-in JS/TS globals & keywords
	"Array": {}, "Boolean": {}, "Date": {}, "Error": {}, "Function": {},
	"Map": {}, "Number": {}, "Object": {}, "Promise": {}, "Record": {},
	"RegExp": {}, "Set": {}, "String": {}, "Symbol": {},
	"Partial": {}, "Required": {}, "Readonly": {}, "Pick": {}, "Omit": {},
	"Exclude": {}, "Extract": {}, "NonNullable": {}, "ReturnType": {},
	"any": {}, "unknown": {}, "never": {}, "void": {}, "null": {}, "undefined": {},
	"string": {}, "number": {}, "boolean": {}, "symbol": {}, "bigint": {}, "object": {},
	"class": {}, "interface": {}, "type": {}, "enum": {}, "namespace": {},
	"default": {}, "export": {}, "import": {}, "const": {}, "let": {}, "var": {},
	// OvertCMS runtime helper names emitted in the header
	"OvertFocalPoint": {}, "OvertImageValue": {}, "OvertAudioValue": {},
	"OvertVideoValue": {}, "OvertFileValue": {}, "OvertRef": {},
	"OvertHTMLHeading": {}, "OvertHTMLProjection": {}, "OvertEntry": {},
	"OvertCollectionResponse": {}, "OvertSingleResponse": {},
	"OvertComponents": {}, "OvertCollections": {}, "OvertSingletons": {}, "OvertPostTypes": {},
	"OvertSchema": {},
}

func newTSGenerator(opts Options, comps []schema.Component, pts []schema.PostType) *tsGenerator {
	g := &tsGenerator{
		opts:      opts,
		compByKey: make(map[string]schema.Component, len(comps)),
		compNames: make(map[string]string, len(comps)),
		ptData:    make(map[string]string, len(pts)),
		ptEntry:   make(map[string]string, len(pts)),
		usedNames: make(map[string]struct{}, len(reservedTSIdentifiers)+len(comps)+len(pts)*2),
		comps:     comps,
		pts:       pts,
	}
	for k := range reservedTSIdentifiers {
		g.usedNames[k] = struct{}{}
	}
	// Keep the first (lexicographically canonical) slug for each PascalCase base name on
	// its clean unsuffixed identifier so adding a colliding sibling later does not rename
	// the existing canonical type; hash-suffix only additional colliding slugs so their
	// names also stay stable if a third colliding slug is added.
	seenCompBase := make(map[string]bool, len(comps))
	for _, c := range comps {
		g.compByKey[c.Slug] = c
		base := pascalCase(c.Slug)
		if seenCompBase[base] {
			base += "_" + slugHashSuffix(c.Slug)
		} else {
			seenCompBase[base] = true
		}
		g.compNames[c.Slug] = g.allocName(base+"Component", c.Slug)
	}
	seenPTBase := make(map[string]bool, len(pts))
	for _, pt := range pts {
		base := pascalCase(pt.Slug)
		if seenPTBase[base] {
			base += "_" + slugHashSuffix(pt.Slug)
		} else {
			seenPTBase[base] = true
		}
		g.ptData[pt.Slug] = g.allocName(base+"Data", pt.Slug)
		g.ptEntry[pt.Slug] = g.allocName(base+"Entry", pt.Slug)
	}
	return g
}

func slugHashSuffix(slug string) string {
	sum := sha256.Sum256([]byte(slug))
	return strings.ToUpper(hex.EncodeToString(sum[:8]))
}

func (g *tsGenerator) allocName(candidate, slug string) string {
	if candidate == "" {
		candidate = "GeneratedType"
	}
	if _, taken := g.usedNames[candidate]; !taken {
		g.usedNames[candidate] = struct{}{}
		return candidate
	}
	if slug != "" {
		hashed := candidate + "_" + slugHashSuffix(slug)
		if _, taken := g.usedNames[hashed]; !taken {
			g.usedNames[hashed] = struct{}{}
			return hashed
		}
	}
	for i := 2; ; i++ {
		alt := fmt.Sprintf("%s%d", candidate, i)
		if _, taken := g.usedNames[alt]; !taken {
			g.usedNames[alt] = struct{}{}
			return alt
		}
	}
}

func (g *tsGenerator) emit(contract core.SiteSchemaContract) []byte {
	var b bytes.Buffer

	b.WriteString("// Code generated by overtcms codegen. DO NOT EDIT.\n")
	if contract.Site.Slug != "" {
		fmt.Fprintf(&b, "// Site: %s\n", sanitizeSingleLineComment(contract.Site.Slug))
	}
	fmt.Fprintf(&b, "// Schema Version: %d\n", contract.SchemaVersion)
	if contract.SchemaFingerprint != "" {
		fmt.Fprintf(&b, "// Schema Fingerprint: %s\n", sanitizeSingleLineComment(contract.SchemaFingerprint))
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "export const OVERTCMS_SCHEMA_VERSION = %d as const;\n", contract.SchemaVersion)
	fmt.Fprintf(&b, "export const OVERTCMS_SCHEMA_FINGERPRINT = %s as const;\n\n", tsStringLiteral(contract.SchemaFingerprint))

	// Built-in canonical OvertCMS runtime shapes matching internal/validate/entry_media.go and internal/core/delivery.go.
	b.WriteString(`export interface OvertFocalPoint {
  x: number;
  y: number;
}

export interface OvertImageValue {
  assetId: string;
  alt?: string;
  caption?: string;
  title?: string;
  focalPoint?: OvertFocalPoint;
}

export interface OvertAudioValue {
  assetId: string;
  alt?: string;
  title?: string;
  caption?: string;
  transcript?: string;
  durationMs?: number;
}

export interface OvertVideoValue {
  assetId: string;
  alt?: string;
  title?: string;
  caption?: string;
  posterAssetId?: string;
  durationMs?: number;
}

export interface OvertFileValue {
  assetId: string;
  alt?: string;
  title?: string;
  description?: string;
}

/** Reference value: entry ID string by default, expanded target entry when ?expand= is requested, or null when an expanded target is unpublished/unavailable. */
export type OvertRef<T = OvertEntry<Record<string, unknown>>> = string | T | null;

export interface OvertHTMLHeading {
  level: number;
  id: string;
  text: string;
}

export interface OvertHTMLProjection {
  plainText?: string;
  wordCount?: number;
  readingTime?: number;
  headings?: OvertHTMLHeading[];
}

export interface OvertEntry<TData = Record<string, unknown>> {
  id: string;
  postType: string;
  locale: string;
  slug: string;
  publicUrl: string;
  publishedAt?: string;
  updatedAt: string;
  data: TData;
  projections?: Record<string, OvertHTMLProjection>;
  children?: Array<OvertEntry<TData>>;
}

export interface OvertCollectionResponse<TData = Record<string, unknown>> {
  items: Array<OvertEntry<TData>>;
  nextCursor?: string;
  hasMore: boolean;
}

export interface OvertSingleResponse<TData = Record<string, unknown>> {
  entry: OvertEntry<TData>;
  preview?: boolean;
}
`)

	// Components
	if len(g.comps) > 0 {
		b.WriteString("\n// --- Reusable Components ---\n")
		for _, comp := range g.comps {
			b.WriteString("\n")
			g.writeJSDoc(&b, "", comp.Label, "", comp.Instruction, false, "")
			fmt.Fprintf(&b, "export interface %s {\n", g.compNames[comp.Slug])
			g.writeFieldList(&b, comp.Fields, "  ", 0)
			b.WriteString("}\n")
		}
	}

	// Post Types (Collections & Singletons)
	if len(g.pts) > 0 {
		b.WriteString("\n// --- Post Types ---\n")
		for _, pt := range g.pts {
			b.WriteString("\n")
			title := pt.SingularName
			if title == "" {
				title = pt.Slug
			}
			g.writeJSDoc(&b, "", title, fmt.Sprintf("Kind: %s", pt.EffectiveKind()), pt.Instruction, false, "")
			fmt.Fprintf(&b, "export interface %s {\n", g.ptData[pt.Slug])
			g.writeFieldList(&b, pt.Fields, "  ", 0)
			b.WriteString("}\n\n")
			fmt.Fprintf(&b, "export type %s = OvertEntry<%s>;\n", g.ptEntry[pt.Slug], g.ptData[pt.Slug])
		}
	}

	// Registry maps for ergonomic generic client typing
	b.WriteString("\n// --- Schema Maps ---\n\n")
	b.WriteString("export interface OvertComponents {\n")
	for _, comp := range g.comps {
		fmt.Fprintf(&b, "  %s: %s;\n", formatPropertyKey(comp.Slug), g.compNames[comp.Slug])
	}
	b.WriteString("}\n\n")

	b.WriteString("export interface OvertCollections {\n")
	for _, pt := range g.pts {
		if pt.EffectiveKind() == schema.PostTypeKindCollection {
			fmt.Fprintf(&b, "  %s: %s;\n", formatPropertyKey(pt.Slug), g.ptData[pt.Slug])
		}
	}
	b.WriteString("}\n\n")

	b.WriteString("export interface OvertSingletons {\n")
	for _, pt := range g.pts {
		if pt.EffectiveKind() == schema.PostTypeKindSingleton {
			fmt.Fprintf(&b, "  %s: %s;\n", formatPropertyKey(pt.Slug), g.ptData[pt.Slug])
		}
	}
	b.WriteString("}\n\n")

	b.WriteString("export interface OvertPostTypes {\n")
	for _, pt := range g.pts {
		fmt.Fprintf(&b, "  %s: %s;\n", formatPropertyKey(pt.Slug), g.ptData[pt.Slug])
	}
	b.WriteString("}\n\n")

	b.WriteString("export interface OvertSchema {\n")
	b.WriteString("  collections: OvertCollections;\n")
	b.WriteString("  singletons: OvertSingletons;\n")
	b.WriteString("  components: OvertComponents;\n")
	b.WriteString("}\n")

	return b.Bytes()
}

func (g *tsGenerator) writeFieldList(b *bytes.Buffer, fields []schema.FieldDefinition, indent string, depth int) {
	for _, f := range fields {
		g.writeJSDoc(b, indent, f.Label, f.Description, f.Instruction, f.Deprecated, f.ReplacedBy)
		// Only mark a field non-optional when the server enforces it on BOTH draft and publish
		// (and it can actually be populated via writes or a default value). Publish-only required
		// fields may be omitted in draft preview responses (?preview=), so keeping them optional
		// prevents unsound non-null assumptions in generated client types.
		opt := "?"
		if f.Required && f.EffectiveRequiredOn() == schema.RequiredOnDraft && ((f.IsWritable() && !f.ReadOnly) || f.DefaultValue != nil) {
			opt = ""
		}
		tsType := g.fieldTypeExpr(f.Type, f.Constraints, indent, depth+1)
		fmt.Fprintf(b, "%s%s%s: %s;\n", indent, formatPropertyKey(f.Key), opt, tsType)
	}
}

func (g *tsGenerator) fieldTypeExpr(ft schema.FieldType, c schema.FieldConstraints, indent string, depth int) string {
	if depth > maxTypeWalkDepth {
		return "unknown"
	}
	switch ft {
	case schema.FieldTypeString,
		schema.FieldTypeText,
		schema.FieldTypeSlug,
		schema.FieldTypeRichHTML,
		schema.FieldTypeDate,
		schema.FieldTypeDateTime,
		schema.FieldTypeTime,
		schema.FieldTypeURL:
		return "string"
	case schema.FieldTypeNumber:
		return "number"
	case schema.FieldTypeBoolean:
		return "boolean"
	case schema.FieldTypeSelect:
		return g.selectTypeExpr(c)
	case schema.FieldTypeReference:
		return g.referenceTypeExpr(c)
	case schema.FieldTypeImage:
		return "OvertImageValue"
	case schema.FieldTypeAudio:
		return "OvertAudioValue"
	case schema.FieldTypeVideo:
		return "OvertVideoValue"
	case schema.FieldTypeFile:
		return "OvertFileValue"
	case schema.FieldTypeObject:
		return g.objectTypeExpr(c.ComponentRef, c.Fields, indent, depth)
	case schema.FieldTypeList:
		return g.listTypeExpr(c.Of, indent, depth)
	case schema.FieldTypeJSON:
		return jsonFieldTypeExpr(c.JSONSchema)
	default:
		return "unknown"
	}
}

func (g *tsGenerator) selectTypeExpr(c schema.FieldConstraints) string {
	var elem string
	if len(c.Options) == 0 {
		elem = "string"
	} else {
		vals := make([]string, 0, len(c.Options))
		seen := make(map[string]struct{}, len(c.Options))
		for _, opt := range c.Options {
			q := tsStringLiteral(opt.Value)
			if _, dup := seen[q]; dup {
				continue
			}
			seen[q] = struct{}{}
			vals = append(vals, q)
		}
		if c.AllowCustom {
			vals = append(vals, "(string & {})")
		}
		elem = strings.Join(vals, " | ")
	}
	if c.Multiple {
		return fmt.Sprintf("Array<%s>", elem)
	}
	return elem
}

func (g *tsGenerator) referenceTypeExpr(c schema.FieldConstraints) string {
	var single string
	if len(c.Targets) == 0 {
		single = "OvertRef"
	} else {
		targets := make([]string, 0, len(c.Targets))
		seen := make(map[string]struct{}, len(c.Targets))
		for _, slug := range c.Targets {
			entryName, ok := g.ptEntry[slug]
			if !ok {
				entryName = "OvertEntry<Record<string, unknown>>"
			}
			if _, dup := seen[entryName]; dup {
				continue
			}
			seen[entryName] = struct{}{}
			targets = append(targets, entryName)
		}
		sort.Strings(targets)
		single = fmt.Sprintf("OvertRef<%s>", strings.Join(targets, " | "))
	}
	if c.Multiple {
		return fmt.Sprintf("Array<%s>", single)
	}
	return single
}

func (g *tsGenerator) objectTypeExpr(compRef string, inlineFields []schema.FieldDefinition, indent string, depth int) string {
	if compRef != "" {
		if name, ok := g.compNames[compRef]; ok {
			return name
		}
	}
	if len(inlineFields) == 0 {
		return "Record<string, unknown>"
	}
	var b bytes.Buffer
	b.WriteString("{\n")
	g.writeFieldList(&b, inlineFields, indent+"  ", depth)
	b.WriteString(indent)
	b.WriteString("}")
	return b.String()
}

func (g *tsGenerator) listTypeExpr(spec *schema.ListItemSpec, indent string, depth int) string {
	if spec == nil || depth > maxTypeWalkDepth {
		return "unknown[]"
	}

	if len(spec.Variants) > 0 {
		parts := make([]string, 0, len(spec.Variants))
		for _, v := range spec.Variants {
			parts = append(parts, g.variantTypeExpr(v, indent, depth+1))
		}
		return fmt.Sprintf("Array<%s>", strings.Join(parts, " | "))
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

	if effType == schema.FieldTypeObject {
		compRef := spec.ComponentRef
		fields := spec.Fields
		if compRef == "" && len(fields) == 0 && spec.Constraints != nil {
			compRef = spec.Constraints.ComponentRef
			fields = spec.Constraints.Fields
		}
		return fmt.Sprintf("Array<%s>", g.objectTypeExpr(compRef, fields, indent, depth+1))
	}

	if effType == "" {
		return "unknown[]"
	}
	var childConstraints schema.FieldConstraints
	if spec.Constraints != nil {
		childConstraints = *spec.Constraints
	}
	elem := g.fieldTypeExpr(effType, childConstraints, indent, depth+1)
	return fmt.Sprintf("Array<%s>", elem)
}

func (g *tsGenerator) variantTypeExpr(v schema.ListVariant, indent string, depth int) string {
	tag := tsStringLiteral(v.Type)
	if v.ComponentRef != "" {
		if compName, ok := g.compNames[v.ComponentRef]; ok {
			if comp, exists := g.compByKey[v.ComponentRef]; exists && fieldsHaveKey(comp.Fields, "type") {
				return fmt.Sprintf("({ type: %s } & Omit<%s, \"type\">)", tag, compName)
			}
			return fmt.Sprintf("({ type: %s } & %s)", tag, compName)
		}
	}
	// The variant discriminator "type" always owns the "type" key in runtime JSON
	// (entry_composite.go strips "type" before validating declared variant fields),
	// so omit any declared field keyed "type" to avoid TS2300 duplicate identifier errors.
	nonTypeFields := make([]schema.FieldDefinition, 0, len(v.Fields))
	for _, f := range v.Fields {
		if f.Key == "type" {
			continue
		}
		nonTypeFields = append(nonTypeFields, f)
	}
	if len(nonTypeFields) == 0 {
		return fmt.Sprintf("{ type: %s }", tag)
	}
	var b bytes.Buffer
	b.WriteString("{\n")
	fmt.Fprintf(&b, "%s  type: %s;\n", indent, tag)
	g.writeFieldList(&b, nonTypeFields, indent+"  ", depth)
	b.WriteString(indent)
	b.WriteString("}")
	return b.String()
}

func fieldsHaveKey(fields []schema.FieldDefinition, key string) bool {
	for _, f := range fields {
		if f.Key == key {
			return true
		}
	}
	return false
}

func jsonFieldTypeExpr(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "unknown"
	}
	var js struct {
		Type any `json:"type"`
	}
	if err := json.Unmarshal(raw, &js); err != nil {
		return "unknown"
	}
	if s, ok := js.Type.(string); ok {
		switch s {
		case "object":
			return "Record<string, unknown>"
		case "array":
			return "unknown[]"
		case "string":
			return "string"
		case "number", "integer":
			return "number"
		case "boolean":
			return "boolean"
		case "null":
			return "null"
		}
	}
	return "unknown"
}

func (g *tsGenerator) writeJSDoc(b *bytes.Buffer, indent, label, description, instruction string, deprecated bool, replacedBy string) {
	var lines []string
	if s := cleanDocLine(label); s != "" {
		lines = append(lines, s)
	}
	if s := cleanDocLine(description); s != "" && s != cleanDocLine(label) {
		lines = append(lines, s)
	}
	if g.opts.IncludeInstructions {
		if s := cleanDocLine(instruction); s != "" {
			lines = append(lines, "Instruction: "+s)
		}
	}
	if deprecated {
		if rb := cleanDocLine(replacedBy); rb != "" {
			lines = append(lines, "@deprecated Replaced by "+rb)
		} else {
			lines = append(lines, "@deprecated")
		}
	}
	if len(lines) == 0 {
		return
	}
	if len(lines) == 1 {
		fmt.Fprintf(b, "%s/** %s */\n", indent, lines[0])
		return
	}
	fmt.Fprintf(b, "%s/**\n", indent)
	for _, line := range lines {
		fmt.Fprintf(b, "%s * %s\n", indent, line)
	}
	fmt.Fprintf(b, "%s */\n", indent)
}

func cleanDocLine(s string) string {
	if s == "" {
		return ""
	}
	// Strip control and Unicode format (Cf) characters and normalize whitespace FIRST
	// so sequences like "*\x01/" cannot coalesce into "*/" after escaping.
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return ""
	}
	// Escape any JSDoc comment-closing sequence after all character stripping is complete.
	for strings.Contains(s, "*/") {
		s = strings.ReplaceAll(s, "*/", `*\/`)
	}
	return s
}

func sanitizeSingleLineComment(s string) string {
	return cleanDocLine(s)
}

func isASCIIAlpha(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func isASCIIDigit(r rune) bool {
	return r >= '0' && r <= '9'
}

func pascalCase(s string) string {
	var out strings.Builder
	upperNext := true
	for _, r := range s {
		if isASCIIAlpha(r) || isASCIIDigit(r) {
			if upperNext {
				out.WriteRune(unicode.ToUpper(r))
				upperNext = false
			} else {
				out.WriteRune(r)
			}
		} else {
			upperNext = true
		}
	}
	res := out.String()
	if res == "" {
		return "Type"
	}
	first := rune(res[0])
	if isASCIIDigit(first) {
		return "T" + res
	}
	return res
}

func formatPropertyKey(key string) string {
	if isValidJSIdentifier(key) {
		return key
	}
	return tsStringLiteral(key)
}

// tsStringLiteral encodes s as a valid double-quoted ECMAScript / TypeScript string
// literal. Unlike strconv.Quote, JSON encoding never produces Go-only escape sequences
// (\a, \v, \U...), and U+2028/U+2029, all Unicode Cf format characters (including
// Trojan Source BiDi overrides such as U+202E), and remaining control characters are
// escaped as \uXXXX (or UTF-16 surrogate pairs for non-BMP runes).
func tsStringLiteral(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return `""`
	}
	raw := strings.TrimSuffix(buf.String(), "\n")
	var out strings.Builder
	out.Grow(len(raw))
	for _, r := range raw {
		if r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Cf, r) || unicode.IsControl(r) {
			if r <= 0xFFFF {
				fmt.Fprintf(&out, `\u%04x`, r)
			} else {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(&out, `\u%04x\u%04x`, r1, r2)
			}
			continue
		}
		out.WriteRune(r)
	}
	return out.String()
}

func isValidJSIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 {
			if !isASCIIAlpha(r) && r != '_' && r != '$' {
				return false
			}
		} else {
			if !isASCIIAlpha(r) && !isASCIIDigit(r) && r != '_' && r != '$' {
				return false
			}
		}
	}
	return true
}
