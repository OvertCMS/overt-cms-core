package validate

import (
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func BenchmarkCanonicalizeHTML_TypicalArticle(b *testing.B) {
	section := `<h2>Section Heading</h2><p>This is a realistic <strong>CMS article</strong> paragraph with a <a href="https://example.com/guide">link</a> and <em>inline formatting</em>.</p><ul><li>First item</li><li>Second item</li><li>Third item</li></ul><blockquote><p>Notable quote here.</p></blockquote>`
	raw := strings.Repeat(section, 16) + `<cms-block type="callout" data-props='{"title":"Pro Tip","body":"Always measure first."}'></cms-block>`
	opts := HTMLOptions{
		FieldPath: "body",
		Constraints: schema.FieldConstraints{
			Strictness:        schema.StrictnessSanitize,
			AllowedComponents: []string{"callout"},
		},
		Components: map[string]schema.Component{
			"callout": {
				Slug:  "callout",
				Label: "Callout",
				Fields: []schema.FieldDefinition{
					{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
					{Key: "body", Label: "Body", Type: schema.FieldTypeText},
				},
			},
		},
		Mode: ModePublish,
	}

	b.ReportAllocs()
	var res HTMLResult
	for b.Loop() {
		res, _ = CanonicalizeHTML(raw, opts)
	}
	_ = res
}

func BenchmarkValidateEntry_Article(b *testing.B) {
	minReading, maxReading := 1.0, 120.0
	pt := schema.PostType{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Constraints: schema.FieldConstraints{MinLength: schema.IntPtr(3), MaxLength: schema.IntPtr(160)}},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true},
			{Key: "summary", Label: "Summary", Type: schema.FieldTypeText, Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(500)}},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Required: true},
			{Key: "tags", Label: "Tags", Type: schema.FieldTypeSelect, Constraints: schema.FieldConstraints{Multiple: true, Options: []schema.SelectOption{{Value: "go"}, {Value: "cms"}, {Value: "perf"}}}},
			{Key: "featured", Label: "Featured", Type: schema.FieldTypeBoolean},
			{Key: "readingMinutes", Label: "Reading Minutes", Type: schema.FieldTypeNumber, Constraints: schema.FieldConstraints{Integer: true, Min: &minReading, Max: &maxReading}},
		},
	}
	data := map[string]any{
		"title":          "Engineering Zero-Allocation Hot Paths in Go",
		"slug":           "zero-allocation-hot-paths-go",
		"summary":        "A practical guide to profiling, benchmarking, and optimizing production Go services.",
		"body":           "<p>Measure before optimizing.</p><h2>Benchmarks</h2><p>Use benchstat with count=6.</p>",
		"tags":           []any{"go", "perf"},
		"featured":       true,
		"readingMinutes": 8,
	}
	opts := EntryValidationOptions{
		PostType: pt,
		Mode:     ModePublish,
	}

	b.ReportAllocs()
	var res ValidationResult
	for b.Loop() {
		res, _ = ValidateEntry(data, opts)
	}
	_ = res
}
