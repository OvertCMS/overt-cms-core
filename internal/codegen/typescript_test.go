package codegen_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/codegen"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestGenerateTypeScriptAllFieldTypesAndDeterminism(t *testing.T) {
	contract := core.SiteSchemaContract{
		Site: core.SiteSchemaInfo{
			Slug: "marketing",
			Name: "Marketing",
		},
		SchemaVersion:     7,
		SchemaFingerprint: "sha256:abcdef0123456789",
		Components: []schema.Component{
			{
				Slug:        "seo_meta",
				Label:       "SEO Meta",
				Instruction: "Include concise metadata */ safe",
				Fields: []schema.FieldDefinition{
					{Key: "metaTitle", Label: "Meta Title", Type: schema.FieldTypeString, Required: true},
					{Key: "noIndex", Label: "No Index", Type: schema.FieldTypeBoolean},
				},
			},
			{
				Slug:  "cta_banner",
				Label: "CTA Banner",
				Fields: []schema.FieldDefinition{
					{Key: "label", Label: "Label", Type: schema.FieldTypeString, Required: true},
					{Key: "href", Label: "Href", Type: schema.FieldTypeURL, Required: true},
				},
			},
		},
		PostTypes: []schema.PostType{
			{
				Slug:         "authors",
				SingularName: "Author",
				PluralName:   "Authors",
				Kind:         schema.PostTypeKindCollection,
				Fields: []schema.FieldDefinition{
					{Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true},
				},
			},
			{
				Slug:         "homepage",
				SingularName: "Homepage",
				PluralName:   "Homepage",
				Kind:         schema.PostTypeKindSingleton,
				Fields: []schema.FieldDefinition{
					{Key: "headline", Label: "Headline", Type: schema.FieldTypeString, Required: true},
				},
			},
			{
				Slug:         "articles",
				SingularName: "Article",
				PluralName:   "Articles",
				Kind:         schema.PostTypeKindCollection,
				Fields: []schema.FieldDefinition{
					{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
					{Key: "summary", Label: "Summary", Type: schema.FieldTypeText},
					{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true},
					{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Required: true},
					{Key: "views", Label: "Views", Type: schema.FieldTypeNumber},
					{Key: "featured", Label: "Featured", Type: schema.FieldTypeBoolean},
					{Key: "publishDate", Label: "Publish Date", Type: schema.FieldTypeDate},
					{Key: "publishedTime", Label: "Published Time", Type: schema.FieldTypeDateTime},
					{Key: "readTime", Label: "Read Time", Type: schema.FieldTypeTime},
					{Key: "canonical", Label: "Canonical URL", Type: schema.FieldTypeURL},
					{
						Key:        "category",
						Label:      "Category",
						Type:       schema.FieldTypeSelect,
						Required:   true,
						RequiredOn: schema.RequiredOnDraft,
						Constraints: schema.FieldConstraints{
							Options: []schema.SelectOption{
								{Value: "news", Label: "News"},
								{Value: `guides"; alert(1)//`, Label: "Adversarial"},
							},
						},
					},
					{
						Key:        "publishOnlyNote",
						Label:      "Publish Only Note",
						Type:       schema.FieldTypeString,
						Required:   true,
						RequiredOn: schema.RequiredOnPublish,
					},
					{
						Key:        "readOnlyReq",
						Label:      "Read Only Required",
						Type:       schema.FieldTypeString,
						Required:   true,
						RequiredOn: schema.RequiredOnDraft,
						ReadOnly:   true,
					},
					{
						Key:   "tags",
						Label: "Tags",
						Type:  schema.FieldTypeSelect,
						Constraints: schema.FieldConstraints{
							Multiple:    true,
							AllowCustom: true,
							Options: []schema.SelectOption{
								{Value: "go", Label: "Go"},
								{Value: "cms", Label: "CMS"},
							},
						},
					},
					{
						Key:   "author",
						Label: "Author",
						Type:  schema.FieldTypeReference,
						Constraints: schema.FieldConstraints{
							Targets: []string{"authors"},
						},
					},
					{Key: "cover", Label: "Cover", Type: schema.FieldTypeImage},
					{Key: "podcast", Label: "Podcast", Type: schema.FieldTypeAudio},
					{Key: "trailer", Label: "Trailer", Type: schema.FieldTypeVideo},
					{Key: "whitepaper", Label: "Whitepaper", Type: schema.FieldTypeFile},
					{
						Key:   "seo",
						Label: "SEO",
						Type:  schema.FieldTypeObject,
						Constraints: schema.FieldConstraints{
							ComponentRef: "seo_meta",
						},
					},
					{
						Key:   "blocks",
						Label: "Blocks",
						Type:  schema.FieldTypeList,
						Constraints: schema.FieldConstraints{
							Of: &schema.ListItemSpec{
								Variants: []schema.ListVariant{
									{Type: "cta", ComponentRef: "cta_banner"},
									{
										Type: "quote",
										Fields: []schema.FieldDefinition{
											{Key: "text", Label: "Text", Type: schema.FieldTypeString, Required: true},
											{Key: "cite", Label: "Cite", Type: schema.FieldTypeString},
										},
									},
								},
							},
						},
					},
					{
						Key:        "legacyCode",
						Label:      "Legacy Code",
						Type:       schema.FieldTypeString,
						Deprecated: true,
						ReplacedBy: "slug",
					},
					{
						Key:   "metadata",
						Label: "Metadata",
						Type:  schema.FieldTypeJSON,
						Constraints: schema.FieldConstraints{
							JSONSchema: json.RawMessage(`{"type":"object"}`),
						},
					},
				},
			},
		},
	}

	out1, err := codegen.GenerateTypeScript(contract, codegen.Options{IncludeInstructions: true})
	if err != nil {
		t.Fatalf("GenerateTypeScript: %v", err)
	}
	// Shuffle input slices and verify byte-for-byte identical output.
	shuffled := contract
	shuffled.Components = []schema.Component{contract.Components[1], contract.Components[0]}
	shuffled.PostTypes = []schema.PostType{contract.PostTypes[2], contract.PostTypes[0], contract.PostTypes[1]}
	out2, err := codegen.GenerateTypeScript(shuffled, codegen.Options{IncludeInstructions: true})
	if err != nil {
		t.Fatalf("GenerateTypeScript shuffled: %v", err)
	}
	if !bytes.Equal(out1, out2) {
		t.Fatalf("expected deterministic output regardless of input slice order")
	}

	src := string(out1)
	mustContain := []string{
		`export const OVERTCMS_SCHEMA_VERSION = 7 as const;`,
		`export const OVERTCMS_SCHEMA_FINGERPRINT = "sha256:abcdef0123456789" as const;`,
		`export interface SeoMetaComponent {`,
		`export interface ArticlesData {`,
		`export type ArticlesEntry = OvertEntry<ArticlesData>;`,
		`category: "news" | "guides\"; alert(1)//";`,
		`publishOnlyNote?: string;`,
		`readOnlyReq?: string;`,
		`tags?: Array<"go" | "cms" | (string & {})>;`,
		`author?: OvertRef<AuthorsEntry>;`,
		`cover?: OvertImageValue;`,
		`podcast?: OvertAudioValue;`,
		`trailer?: OvertVideoValue;`,
		`whitepaper?: OvertFileValue;`,
		`seo?: SeoMetaComponent;`,
		`({ type: "cta" } & CtaBannerComponent)`,
		`@deprecated Replaced by slug`,
		`metadata?: Record<string, unknown>;`,
		`Instruction: Include concise metadata *\/ safe`,
		`seo_meta: SeoMetaComponent;`,
		`articles: ArticlesData;`,
		`homepage: HomepageData;`,
	}
	for _, needle := range mustContain {
		if !strings.Contains(src, needle) {
			t.Errorf("generated TypeScript missing expected snippet:\n  want: %s\n\ngenerated:\n%s", needle, src)
		}
	}
	// Ensure unescaped comment closer is never emitted inside JSDoc.
	if strings.Contains(src, "metadata */ safe") {
		t.Fatalf("unescaped */ found inside JSDoc comment")
	}
}

func TestGenerateTypeScriptHandlesSlugCollisions(t *testing.T) {
	// 1. Single canonical slug gets clean unsuffixed identifier.
	baseContract := core.SiteSchemaContract{
		Components: []schema.Component{
			{Slug: "foo-bar", Label: "Dash"},
		},
		PostTypes: []schema.PostType{
			{Slug: "blog-post", SingularName: "Blog Post"},
		},
	}
	out1, err := codegen.GenerateTypeScript(baseContract, codegen.Options{})
	if err != nil {
		t.Fatalf("GenerateTypeScript single: %v", err)
	}
	if !strings.Contains(string(out1), "export interface FooBarComponent {") ||
		!strings.Contains(string(out1), "export interface BlogPostData {") {
		t.Fatalf("expected clean base names for single slugs:\n%s", string(out1))
	}

	// 2. Adding a colliding slug MUST NOT rename the existing canonical FooBarComponent / BlogPostData!
	contract := core.SiteSchemaContract{
		Components: []schema.Component{
			{Slug: "foo-bar", Label: "Dash"},
			{Slug: "foo_bar", Label: "Underscore"},
		},
		PostTypes: []schema.PostType{
			{Slug: "blog-post", SingularName: "Blog Post"},
			{Slug: "blog_post", SingularName: "Blog Post Alt"},
		},
	}
	out, err := codegen.GenerateTypeScript(contract, codegen.Options{})
	if err != nil {
		t.Fatalf("GenerateTypeScript: %v", err)
	}
	src := string(out)
	if !strings.Contains(src, "export interface FooBarComponent {") {
		t.Fatalf("adding colliding slug renamed canonical FooBarComponent:\n%s", src)
	}
	if !strings.Contains(src, "export interface BlogPostData {") {
		t.Fatalf("adding colliding slug renamed canonical BlogPostData:\n%s", src)
	}
	if strings.Count(src, "export interface FooBar_") != 1 {
		t.Fatalf("expected 1 hash-disambiguated colliding component name, got:\n%s", src)
	}
	if strings.Count(src, "export interface BlogPost_") != 1 {
		t.Fatalf("expected 1 hash-disambiguated colliding post-type name, got:\n%s", src)
	}

	// 3. Adding a third colliding slug MUST NOT shift either the canonical OR the existing hash-disambiguated name!
	contract3 := contract
	contract3.Components = append(contract3.Components, schema.Component{Slug: "foo__bar", Label: "DoubleUnderscore"})
	out3, err := codegen.GenerateTypeScript(contract3, codegen.Options{})
	if err != nil {
		t.Fatalf("GenerateTypeScript 3-way: %v", err)
	}
	src3 := string(out3)
	if !strings.Contains(src3, "export interface FooBarComponent {") {
		t.Fatalf("canonical FooBarComponent shifted when 3rd slug added:\n%s", src3)
	}
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(line, "export interface FooBar_") {
			if !strings.Contains(src3, line) {
				t.Fatalf("existing colliding component name shifted when new slug added: missing %q in:\n%s", line, src3)
			}
		}
	}
}

func TestGenerateTypeScriptBlocksControlCharJSDocInjectionAndMatchesRuntimeShapes(t *testing.T) {
	// control char & Unicode Cf char splitting "*/" must NOT escape JSDoc!
	contract := core.SiteSchemaContract{
		PostTypes: []schema.PostType{
			{
				Slug:         "articles",
				SingularName: "Article *\x01/ console.log('PWNED'); /*",
				PluralName:   "Articles",
				Fields: []schema.FieldDefinition{
					{
						Key:         "title",
						Label:       "Title *\u200B/ alert(1); /*",
						Description: "Desc *\x00/ evil() /*",
						Type:        schema.FieldTypeString,
						Required:    true,
					},
					{
						Key:  "related",
						Type: schema.FieldTypeReference,
						Constraints: schema.FieldConstraints{
							Targets:  []string{"articles"},
							Multiple: true,
						},
					},
				},
			},
		},
	}
	out, err := codegen.GenerateTypeScript(contract, codegen.Options{IncludeInstructions: true})
	if err != nil {
		t.Fatalf("GenerateTypeScript: %v", err)
	}
	src := string(out)
	// Strip legitimate JSDoc closers (" */") and ensure no injected code breaks out of comments.
	if strings.Contains(src, "Article */") || strings.Contains(src, "Title */") || strings.Contains(src, "Desc */") {
		t.Fatalf("unescaped */ broke out of JSDoc comment:\n%s", src)
	}
	//  / M10 checks: OvertRef includes null, multi-reference is Array<OvertRef<...>>,
	// OvertHTMLProjection uses readingTime (matching delivery.go), OvertSingleResponse uses entry (matching delivery/router.go).
	mustContain := []string{
		`export type OvertRef<T = OvertEntry<Record<string, unknown>>> = string | T | null;`,
		`related?: Array<OvertRef<ArticlesEntry>>;`,
		`plainText?: string;`,
		`wordCount?: number;`,
		`readingTime?: number;`,
		`headings?: OvertHTMLHeading[];`,
		`export interface OvertSingleResponse<TData = Record<string, unknown>> {` + "\n" + `  entry: OvertEntry<TData>;`,
	}
	for _, want := range mustContain {
		if !strings.Contains(src, want) {
			t.Errorf("/invariant check: missing %q in generated TS", want)
		}
	}
	if strings.Contains(src, "readingTimeMinutes") {
		t.Fatalf("generated TS still references readingTimeMinutes instead of readingTime")
	}
	if strings.Contains(src, "item: OvertEntry<TData>") {
		t.Fatalf("OvertSingleResponse still declares item instead of entry")
	}
}

func TestGenerateTypeScriptEmitsValidJSStringLiterals(t *testing.T) {
	// Go's strconv.Quote produces Go-only escapes like \a, \v, and \U000e0001 which are
	// invalid or semantically wrong in ECMAScript/TypeScript. Verify JSON/JS-valid quoting
	// and verify Trojan Source BiDi override controls (U+202E, U+2066) are never emitted raw.
	contract := core.SiteSchemaContract{
		SchemaFingerprint: "sha256:abc\x07\x0b\u2028\u2029\u202e",
		PostTypes: []schema.PostType{
			{
				Slug: "items",
				Fields: []schema.FieldDefinition{
					{
						Key:  "weird-key",
						Type: schema.FieldTypeSelect,
						Constraints: schema.FieldConstraints{
							Options: []schema.SelectOption{
								{Value: "bell\x07vtab\x0bsep\u2028para\u2029bidi\u202e\u2066tag\U000E0001"},
							},
						},
					},
				},
			},
		},
	}
	out, err := codegen.GenerateTypeScript(contract, codegen.Options{})
	if err != nil {
		t.Fatalf("GenerateTypeScript: %v", err)
	}
	src := string(out)
	for _, forbidden := range []string{`\a`, `\v`, `\U000`, "\u2028", "\u2029", "\u202e", "\u2066", "\U000E0001"} {
		if strings.Contains(src, forbidden) {
			t.Fatalf("generated TS contains invalid JS escape or raw control/BiDi char %q:\n%s", forbidden, src)
		}
	}
	for _, want := range []string{`\u0007`, `\u000b`, `\u2028`, `\u2029`, `\u202e`, `\u2066`, `\udb40\udc01`} {
		if !strings.Contains(src, want) {
			t.Fatalf("expected JS unicode escape %q in generated TS:\n%s", want, src)
		}
	}
}

func TestGenerateTypeScriptQuotesNonASCIIIdentifiers(t *testing.T) {
	// Non-ASCII letters/digits that Go's unicode.IsLetter / unicode.IsDigit accept
	// (e.g., Hangul Filler U+3164, Arabic-Indic digit U+0660, Greek numeral U+2E2F)
	// are NOT valid ECMAScript ASCII identifiers and MUST be quoted as property names
	// and stripped/hashed into safe ASCII PascalCase type identifiers.
	contract := core.SiteSchemaContract{
		PostTypes: []schema.PostType{
			{
				Slug: "\u3164\u2e2f\u0660",
				Fields: []schema.FieldDefinition{
					{Key: "a\u3164b", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft},
					{Key: "count\u0660", Type: schema.FieldTypeNumber},
					{Key: "vert\u2e2f", Type: schema.FieldTypeBoolean},
				},
			},
		},
	}
	out, err := codegen.GenerateTypeScript(contract, codegen.Options{})
	if err != nil {
		t.Fatalf("GenerateTypeScript: %v", err)
	}
	src := string(out)
	// Property names with non-ASCII characters MUST be quoted.
	for _, want := range []string{
		`"a` + "\u3164" + `b": string;`,
		`"count` + "\u0660" + `"?: number;`,
		`"vert` + "\u2e2f" + `"?: boolean;`,
		`export interface TypeData {`,
		`"` + "\u3164\u2e2f\u0660" + `": TypeData;`,
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("expected %q in generated TS, got:\n%s", want, src)
		}
	}
	// Must never emit unquoted U+3164, U+0660, or U+2E2F as a TypeScript type name.
	for _, forbidden := range []string{
		"export interface \u3164",
		"export interface \u2e2f",
		"export interface \u0660",
	} {
		if strings.Contains(src, forbidden) {
			t.Fatalf("emitted non-ASCII TS interface identifier %q:\n%s", forbidden, src)
		}
	}
}

func TestGenerateTypeScriptVariantFieldKeyedTypeDoesNotCollide(t *testing.T) {
	// A list variant whose inline fields OR referenced component includes a field
	// keyed "type" MUST NOT emit duplicate `type:` identifiers or intersect `{ type: "x" } & { type: "a" | "b" }` into never.
	contract := core.SiteSchemaContract{
		Components: []schema.Component{
			{
				Slug:  "alert_box",
				Label: "Alert Box",
				Fields: []schema.FieldDefinition{
					{
						Key:        "type",
						Label:      "Alert Severity",
						Type:       schema.FieldTypeSelect,
						Required:   true,
						RequiredOn: schema.RequiredOnDraft,
						Constraints: schema.FieldConstraints{
							Options: []schema.SelectOption{{Value: "info"}, {Value: "warn"}},
						},
					},
					{Key: "message", Label: "Message", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft},
				},
			},
		},
		PostTypes: []schema.PostType{
			{
				Slug:         "pages",
				SingularName: "Page",
				PluralName:   "Pages",
				Fields: []schema.FieldDefinition{
					{
						Key:  "sections",
						Type: schema.FieldTypeList,
						Constraints: schema.FieldConstraints{
							Of: &schema.ListItemSpec{
								Variants: []schema.ListVariant{
									{Type: "alert", ComponentRef: "alert_box"},
									{
										Type: "inline_card",
										Fields: []schema.FieldDefinition{
											{Key: "type", Label: "Card Kind", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft},
											{Key: "heading", Label: "Heading", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft},
										},
									},
									{
										Type: "only_type_field",
										Fields: []schema.FieldDefinition{
											{Key: "type", Label: "Kind", Type: schema.FieldTypeString},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	out, err := codegen.GenerateTypeScript(contract, codegen.Options{})
	if err != nil {
		t.Fatalf("GenerateTypeScript: %v", err)
	}
	src := string(out)
	mustContain := []string{
		`({ type: "alert" } & Omit<AlertBoxComponent, "type">)`,
		`type: "inline_card";`,
		`heading: string;`,
		`{ type: "only_type_field" }`,
	}
	for _, want := range mustContain {
		if !strings.Contains(src, want) {
			t.Fatalf("missing %q in generated TS:\n%s", want, src)
		}
	}
	// Inline variant block MUST NOT emit a duplicate `type: string;` alongside `type: "inline_card";`.
	if strings.Contains(src, "type: \"inline_card\";\n      type:") {
		t.Fatalf("duplicate 'type' identifier emitted in inline variant:\n%s", src)
	}
	// ComponentRef variant MUST NOT intersect directly without Omit<..., "type">.
	if strings.Contains(src, `({ type: "alert" } & AlertBoxComponent)`) {
		t.Fatalf("component variant with 'type' field emitted un-omitted intersection:\n%s", src)
	}
}
