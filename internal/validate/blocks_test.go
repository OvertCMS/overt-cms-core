package validate

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestExtractCMSBlockSlugsFromHTML(t *testing.T) {
	components := map[string]schema.Component{
		"callout": {
			Slug: "callout",
			Fields: []schema.FieldDefinition{
				{Key: "title", Type: schema.FieldTypeString},
				{Key: "body", Type: schema.FieldTypeRichHTML},
			},
		},
		"badge": {
			Slug: "badge",
			Fields: []schema.FieldDefinition{
				{Key: "label", Type: schema.FieldTypeString},
			},
		},
		"loop": {
			Slug: "loop",
			Fields: []schema.FieldDefinition{
				{Key: "inner", Type: schema.FieldTypeRichHTML},
			},
		},
	}

	t.Run("empty and plain html", func(t *testing.T) {
		if got := ExtractCMSBlockSlugsFromHTML("", components); len(got) != 0 {
			t.Fatalf("expected nil/empty, got %v", got)
		}
		if got := ExtractCMSBlockSlugsFromHTML("<p>Hello world</p>", components); len(got) != 0 {
			t.Fatalf("expected nil/empty, got %v", got)
		}
	})

	t.Run("deduplicated sorted top-level and nested blocks", func(t *testing.T) {
		htmlStr := `<p>Intro</p><cms-block type="pricing_banner" data-props="{}"></cms-block>` +
			`<CMS-BLOCK TYPE="callout" data-props='{"title":"Note","body":"<cms-block type=\"badge\" data-props=\"{}\"></cms-block>"}'></CMS-BLOCK>` +
			`<cms-block type="callout" data-props='{"title":"Dup"}'></cms-block>`
		got := ExtractCMSBlockSlugsFromHTML(htmlStr, components)
		want := []string{"badge", "callout", "pricing_banner"}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("ignores invalid slugs and handles malformed data-props safely", func(t *testing.T) {
		htmlStr := `<cms-block type="../bad" data-props="{}"></cms-block>` +
			`<cms-block type="" data-props="{}"></cms-block>` +
			`<cms-block type="callout" data-props="{not-json"></cms-block>`
		got := ExtractCMSBlockSlugsFromHTML(htmlStr, components)
		want := []string{"callout"}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("self-referential nested blocks terminate cleanly at maxCMSBlockDepth", func(t *testing.T) {
		// Depth 5 nested loop component must terminate without stack overflow.
		inner := `<cms-block type="badge" data-props="{}"></cms-block>`
		for range 8 {
			inner = `<cms-block type="loop" data-props='{"inner":` + quoteJSON(inner) + `}'></cms-block>`
		}
		got := ExtractCMSBlockSlugsFromHTML(inner, components)
		if !slices.Contains(got, "loop") {
			t.Fatalf("expected loop in %v", got)
		}
	})
}

func quoteJSON(s string) string {
	// Minimal JSON string escape for test fixture construction.
	out := `"`
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			out += `\\`
		case '"':
			out += `\"`
		default:
			out += string(s[i])
		}
	}
	return out + `"`
}

func TestExtractCMSBlockSlugsFromData(t *testing.T) {
	components := map[string]schema.Component{
		"hero_section": {
			Slug: "hero_section",
			Fields: []schema.FieldDefinition{
				{Key: "copy", Type: schema.FieldTypeRichHTML},
			},
		},
		"callout": {
			Slug: "callout",
			Fields: []schema.FieldDefinition{
				{Key: "body", Type: schema.FieldTypeRichHTML},
			},
		},
		"cta": {
			Slug: "cta",
			Fields: []schema.FieldDefinition{
				{Key: "label", Type: schema.FieldTypeString},
			},
		},
	}

	pt := schema.PostType{
		Slug: "articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Type: schema.FieldTypeString},
			{Key: "notes", Type: schema.FieldTypeText},
			{Key: "body", Type: schema.FieldTypeRichHTML},
			{
				Key:  "hero",
				Type: schema.FieldTypeObject,
				Constraints: schema.FieldConstraints{
					ComponentRef: "hero_section",
				},
			},
			{
				Key:  "sections",
				Type: schema.FieldTypeList,
				Constraints: schema.FieldConstraints{
					Of: &schema.ListItemSpec{
						Variants: []schema.ListVariant{
							{
								Type: "rich_section",
								Fields: []schema.FieldDefinition{
									{Key: "content", Type: schema.FieldTypeRichHTML},
								},
							},
						},
					},
				},
			},
		},
	}

	data := map[string]any{
		// Plain string/text mentioning <cms-block> MUST NOT be indexed!
		"title": `How to use <cms-block type="fake_title_block"></cms-block>`,
		"notes": `<cms-block type="fake_notes_block"></cms-block>`,
		"body":  `<p>Hello</p><cms-block type="callout" data-props='{"body":"<cms-block type=\"cta\" data-props=\"{}\"></cms-block>"}'></cms-block>`,
		"hero": map[string]any{
			"copy": `<cms-block type="hero_banner" data-props="{}"></cms-block>`,
		},
		"sections": []any{
			map[string]any{
				"type":    "rich_section",
				"content": `<cms-block type="faq_box" data-props="{}"></cms-block>`,
			},
		},
	}

	got := ExtractCMSBlockSlugs(pt, components, data)
	want := []string{"callout", "cta", "faq_box", "hero_banner"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestProtectedCMSBlockCheckMemoizedAcrossThousandsOfBlocks(t *testing.T) {
	// Ensure 2,000 <cms-block> tags must not re-traverse component trees on every block.
	components := map[string]schema.Component{
		"badge": {
			Slug:       "badge",
			Label:      "Badge",
			AIWritable: schema.BoolPtr(true),
			Fields: []schema.FieldDefinition{
				{Key: "label", Label: "Label", Type: schema.FieldTypeString},
			},
		},
	}
	var sb strings.Builder
	for range 2000 {
		sb.WriteString(`<cms-block type="badge" data-props='{"label":"ok"}'></cms-block>`)
	}
	bigHTML := sb.String()
	opts := HTMLOptions{
		FieldPath:  "body",
		FieldLabel: "Body",
		Components: components,
		ActorKind:  domain.ActorKindAPIKey,
		Constraints: schema.FieldConstraints{
			AllowedComponents: []string{"badge"},
		},
	}

	start := time.Now()
	if prot := extractProtectedCMSBlocks(bigHTML, opts); len(prot) != 0 {
		t.Fatalf("expected 0 protected blocks, got %d", len(prot))
	}
	if _, has := findProtectedCMSBlockIssue(bigHTML, opts); has {
		t.Fatal("expected no protected block issue")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("protected block check on 2,000 blocks took %v", elapsed)
	}
}
