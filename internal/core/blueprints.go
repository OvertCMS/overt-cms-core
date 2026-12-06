package core

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

// StarterBlueprint defines a canonical built-in starter schema that can be applied
// on fresh site bootstrap (via OVERTCMS_DEFAULT_BLUEPRINT) or programmatically.
type StarterBlueprint struct {
	ID         string
	Name       string
	Components []CreateComponentInput
	PostTypes  []CreatePostTypeInput
}

// StarterBlueprintByID returns the built-in starter blueprint matching id, or (zero, false).
func StarterBlueprintByID(id string) (StarterBlueprint, bool) {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "editorial-blog":
		return editorialBlogBlueprint(), true
	case "docs-hub":
		return docsHubBlueprint(), true
	case "company-marketing":
		return companyMarketingBlueprint(), true
	default:
		return StarterBlueprint{}, false
	}
}

// ApplyStarterBlueprint idempotently installs all components and post types for the named
// starter blueprint onto siteSlug, skipping any slug that already exists.
func (e *Engine) ApplyStarterBlueprint(ctx context.Context, siteSlug, blueprintID string) error {
	cleanID := strings.ToLower(strings.TrimSpace(blueprintID))
	if cleanID == "" || cleanID == "blank" {
		return nil
	}
	bp, ok := StarterBlueprintByID(cleanID)
	if !ok {
		return domain.ErrBadRequest("unknown_blueprint", fmt.Sprintf("unknown starter blueprint %q", blueprintID))
	}

	for _, comp := range bp.Components {
		if _, err := e.CreateComponent(ctx, siteSlug, comp); err != nil {
			var apiErr *domain.APIError
			if errors.As(err, &apiErr) && apiErr.Status == 409 {
				continue
			}
			return fmt.Errorf("blueprint %s component %s: %w", bp.ID, comp.Slug, err)
		}
	}
	for _, pt := range bp.PostTypes {
		if _, err := e.CreatePostType(ctx, siteSlug, pt); err != nil {
			var apiErr *domain.APIError
			if errors.As(err, &apiErr) && apiErr.Status == 409 {
				continue
			}
			return fmt.Errorf("blueprint %s post type %s: %w", bp.ID, pt.Slug, err)
		}
	}
	return nil
}

func bpField(f schema.FieldDefinition) schema.FieldDefinition {
	if f.RequiredOn == "" {
		f.RequiredOn = schema.RequiredOnPublish
	}
	if f.Writable == nil {
		f.Writable = schema.BoolPtr(true)
	}
	if f.AIWritable == nil {
		f.AIWritable = schema.BoolPtr(true)
	}
	return f
}

func editorialBlogBlueprint() StarterBlueprint {
	return StarterBlueprint{
		ID:   "editorial-blog",
		Name: "Editorial Blog",
		Components: []CreateComponentInput{
			{
				Slug:        "callout",
				Label:       "Callout Box",
				Instruction: "Highlight key takeaways, tips, or warnings inline inside editorial articles.",
				AIWritable:  schema.BoolPtr(true),
				Fields: []schema.FieldDefinition{
					bpField(schema.FieldDefinition{
						Key:         "tone",
						Label:       "Tone",
						Type:        schema.FieldTypeSelect,
						Required:    true,
						Instruction: "Select the semantic severity or intent of the callout.",
						Constraints: schema.FieldConstraints{
							Options: []schema.SelectOption{
								{Value: "info", Label: "Info", Instruction: "Neutral background context or helpful clarification."},
								{Value: "tip", Label: "Tip", Instruction: "Best practice or actionable recommendation."},
								{Value: "warning", Label: "Warning", Instruction: "Important caveat or potential pitfall."},
							},
						},
					}),
					bpField(schema.FieldDefinition{
						Key:         "title",
						Label:       "Title",
						Type:        schema.FieldTypeString,
						Instruction: "Short heading summarizing the callout in 3–8 words.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, Format: schema.StringFormatPlain, MaxLength: schema.IntPtr(100)},
					}),
					bpField(schema.FieldDefinition{
						Key:         "body",
						Label:       "Body",
						Type:        schema.FieldTypeText,
						Required:    true,
						Instruction: "Concise 1–3 sentence callout body text.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, MaxLength: schema.IntPtr(600), DisallowHTML: true},
					}),
				},
			},
		},
		PostTypes: []CreatePostTypeInput{
			{
				Slug:            "authors",
				SingularName:    "Author",
				PluralName:      "Authors",
				Kind:            schema.PostTypeKindCollection,
				Instruction:     "Editorial contributors and staff writers referenced by blog posts.",
				URLTemplate:     "/authors/{slug}",
				DisplayField:    "name",
				SlugSourceField: "name",
				Fields: []schema.FieldDefinition{
					bpField(schema.FieldDefinition{
						Key:         "name",
						Label:       "Full Name",
						Type:        schema.FieldTypeString,
						Required:    true,
						RequiredOn:  schema.RequiredOnDraft,
						Filterable:  true,
						Sortable:    true,
						Instruction: "The author's public byline name.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, Format: schema.StringFormatPlain, MinLength: schema.IntPtr(2), MaxLength: schema.IntPtr(120), Trim: true},
					}),
					bpField(schema.FieldDefinition{
						Key:         "slug",
						Label:       "Slug",
						Type:        schema.FieldTypeSlug,
						Required:    true,
						Unique:      true,
						Instruction: "URL-safe author identifier derived from their name.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes},
					}),
					bpField(schema.FieldDefinition{
						Key:         "bio",
						Label:       "Biography",
						Type:        schema.FieldTypeText,
						Instruction: "Short 2–3 sentence biography in third person.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, MaxLength: schema.IntPtr(500), DisallowHTML: true},
					}),
					bpField(schema.FieldDefinition{
						Key:         "avatar",
						Label:       "Avatar",
						Type:        schema.FieldTypeImage,
						Instruction: "Square author portrait photo with descriptive alt text.",
						Constraints: schema.FieldConstraints{RequireAlt: schema.BoolPtr(true), AspectRatio: "1:1"},
					}),
				},
			},
			{
				Slug:            "posts",
				SingularName:    "Post",
				PluralName:      "Posts",
				Kind:            schema.PostTypeKindCollection,
				Instruction:     "Published editorial blog articles with structured rich HTML and author attribution.",
				URLTemplate:     "/blog/{slug}",
				DisplayField:    "title",
				SlugSourceField: "title",
				Fields: []schema.FieldDefinition{
					bpField(schema.FieldDefinition{
						Key:         "title",
						Label:       "Title",
						Type:        schema.FieldTypeString,
						Required:    true,
						RequiredOn:  schema.RequiredOnDraft,
						Filterable:  true,
						Sortable:    true,
						Instruction: "Clear, compelling article headline under 80 characters.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, Format: schema.StringFormatPlain, MinLength: schema.IntPtr(5), MaxLength: schema.IntPtr(140), Trim: true},
					}),
					bpField(schema.FieldDefinition{
						Key:         "slug",
						Label:       "Slug",
						Type:        schema.FieldTypeSlug,
						Required:    true,
						Unique:      true,
						Instruction: "Lowercase hyphenated URL slug matching the headline.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes},
					}),
					bpField(schema.FieldDefinition{
						Key:         "excerpt",
						Label:       "Excerpt",
						Type:        schema.FieldTypeText,
						Required:    true,
						Instruction: "1–2 sentence summary for cards and SEO meta description.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, MaxLength: schema.IntPtr(280), DisallowHTML: true},
					}),
					bpField(schema.FieldDefinition{
						Key:         "author",
						Label:       "Author",
						Type:        schema.FieldTypeReference,
						Required:    true,
						Filterable:  true,
						Instruction: "Select the primary author entry from the authors collection.",
						Constraints: schema.FieldConstraints{Targets: []string{"authors"}, Integrity: schema.IntegrityStrong},
					}),
					bpField(schema.FieldDefinition{
						Key:         "coverImage",
						Label:       "Cover Image",
						Type:        schema.FieldTypeImage,
						Instruction: "16:9 hero banner image with descriptive alt text.",
						Constraints: schema.FieldConstraints{RequireAlt: schema.BoolPtr(true), AspectRatio: "16:9"},
					}),
					bpField(schema.FieldDefinition{
						Key:         "body",
						Label:       "Body",
						Type:        schema.FieldTypeRichHTML,
						Required:    true,
						Instruction: "Full article body using H2/H3 sections, concise paragraphs, and callout blocks where helpful.",
						Constraints: schema.FieldConstraints{
							Strictness:        schema.StrictnessStrict,
							DisallowH1:        true,
							AllowInlineMedia:  schema.BoolPtr(true),
							AllowEmbeds:       schema.BoolPtr(false),
							AllowChecklists:   schema.BoolPtr(false),
							AllowedComponents: []string{"callout"},
						},
					}),
				},
			},
			{
				Slug:         "site-settings",
				SingularName: "Site Settings",
				PluralName:   "Site Settings",
				Kind:         schema.PostTypeKindSingleton,
				Instruction:  "Global editorial site configuration such as site title, tagline, and social metadata.",
				DisplayField: "siteTitle",
				Fields: []schema.FieldDefinition{
					bpField(schema.FieldDefinition{
						Key:         "siteTitle",
						Label:       "Site Title",
						Type:        schema.FieldTypeString,
						Required:    true,
						Instruction: "Brand or publication name displayed in header and metadata.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, Format: schema.StringFormatPlain, MaxLength: schema.IntPtr(100)},
					}),
					bpField(schema.FieldDefinition{
						Key:         "tagline",
						Label:       "Tagline",
						Type:        schema.FieldTypeText,
						Instruction: "One-line editorial mission statement.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, MaxLength: schema.IntPtr(240), DisallowHTML: true},
					}),
				},
			},
		},
	}
}

func docsHubBlueprint() StarterBlueprint {
	return StarterBlueprint{
		ID:   "docs-hub",
		Name: "Documentation Hub",
		Components: []CreateComponentInput{
			{
				Slug:        "note",
				Label:       "Documentation Note",
				Instruction: "Embedded technical note or caution block inside documentation pages.",
				AIWritable:  schema.BoolPtr(true),
				Fields: []schema.FieldDefinition{
					bpField(schema.FieldDefinition{
						Key:         "variant",
						Label:       "Variant",
						Type:        schema.FieldTypeSelect,
						Required:    true,
						Instruction: "Choose note for extra info, caution for breaking behavior, or tip for shortcuts.",
						Constraints: schema.FieldConstraints{
							Options: []schema.SelectOption{
								{Value: "note", Label: "Note", Instruction: "Supplemental technical detail."},
								{Value: "tip", Label: "Tip", Instruction: "Productivity or configuration shortcut."},
								{Value: "caution", Label: "Caution", Instruction: "Destructive or irreversible action warning."},
							},
						},
					}),
					bpField(schema.FieldDefinition{
						Key:         "content",
						Label:       "Content",
						Type:        schema.FieldTypeText,
						Required:    true,
						Instruction: "Clear, terse technical guidance.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, MaxLength: schema.IntPtr(800), DisallowHTML: true},
					}),
				},
			},
		},
		PostTypes: []CreatePostTypeInput{
			{
				Slug:            "docs_pages",
				SingularName:    "Doc Page",
				PluralName:      "Docs Pages",
				Kind:            schema.PostTypeKindCollection,
				Instruction:     "Hierarchical product documentation pages organized into a tree via the parent reference.",
				URLTemplate:     "/docs/{slug}",
				DisplayField:    "title",
				SlugSourceField: "title",
				Fields: []schema.FieldDefinition{
					bpField(schema.FieldDefinition{
						Key:         "title",
						Label:       "Title",
						Type:        schema.FieldTypeString,
						Required:    true,
						RequiredOn:  schema.RequiredOnDraft,
						Filterable:  true,
						Sortable:    true,
						Instruction: "Concise documentation topic title.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, Format: schema.StringFormatPlain, MaxLength: schema.IntPtr(120), Trim: true},
					}),
					bpField(schema.FieldDefinition{
						Key:         "slug",
						Label:       "Slug",
						Type:        schema.FieldTypeSlug,
						Required:    true,
						Unique:      true,
						Instruction: "Stable documentation URL slug.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes},
					}),
					bpField(schema.FieldDefinition{
						Key:         "parent",
						Label:       "Parent Page",
						Type:        schema.FieldTypeReference,
						Filterable:  true,
						Instruction: "Optional parent doc page to form a nested documentation hierarchy.",
						Constraints: schema.FieldConstraints{Targets: []string{"docs_pages"}, Integrity: schema.IntegrityWeak},
					}),
					bpField(schema.FieldDefinition{
						Key:         "navOrder",
						Label:       "Navigation Order",
						Type:        schema.FieldTypeNumber,
						Sortable:    true,
						Instruction: "Integer sort weight within the same parent section (lower appears first).",
						Constraints: schema.FieldConstraints{Integer: true, Min: schema.Float64Ptr(0)},
					}),
					bpField(schema.FieldDefinition{
						Key:         "body",
						Label:       "Documentation Body",
						Type:        schema.FieldTypeRichHTML,
						Required:    true,
						Instruction: "Structured technical documentation with code blocks, headings (H2+), and note components.",
						Constraints: schema.FieldConstraints{
							Strictness:        schema.StrictnessStrict,
							DisallowH1:        true,
							AllowInlineMedia:  schema.BoolPtr(true),
							AllowEmbeds:       schema.BoolPtr(false),
							AllowChecklists:   schema.BoolPtr(false),
							AllowedComponents: []string{"note"},
						},
					}),
				},
			},
			{
				Slug:         "docs-config",
				SingularName: "Docs Config",
				PluralName:   "Docs Config",
				Kind:         schema.PostTypeKindSingleton,
				Instruction:  "Global documentation portal configuration including product name and support link.",
				DisplayField: "productName",
				Fields: []schema.FieldDefinition{
					bpField(schema.FieldDefinition{
						Key:         "productName",
						Label:       "Product Name",
						Type:        schema.FieldTypeString,
						Required:    true,
						Instruction: "Product name shown in the docs navbar.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, Format: schema.StringFormatPlain, MaxLength: schema.IntPtr(80)},
					}),
					bpField(schema.FieldDefinition{
						Key:         "supportUrl",
						Label:       "Support URL",
						Type:        schema.FieldTypeURL,
						Instruction: "External link to community forum or support desk.",
						Constraints: schema.FieldConstraints{AllowedSchemes: []string{"https"}},
					}),
				},
			},
		},
	}
}

func companyMarketingBlueprint() StarterBlueprint {
	return StarterBlueprint{
		ID:   "company-marketing",
		Name: "Company Marketing Site",
		Components: []CreateComponentInput{
			{
				Slug:        "cta_banner",
				Label:       "CTA Banner",
				Instruction: "High-contrast call-to-action strip encouraging signups or demos.",
				AIWritable:  schema.BoolPtr(true),
				Fields: []schema.FieldDefinition{
					bpField(schema.FieldDefinition{
						Key:         "headline",
						Label:       "Headline",
						Type:        schema.FieldTypeString,
						Required:    true,
						Instruction: "Action-oriented headline under 70 characters.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, Format: schema.StringFormatPlain, MaxLength: schema.IntPtr(100)},
					}),
					bpField(schema.FieldDefinition{
						Key:         "buttonLabel",
						Label:       "Button Label",
						Type:        schema.FieldTypeString,
						Required:    true,
						Instruction: "Short 2–4 word button CTA label.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, Format: schema.StringFormatPlain, MaxLength: schema.IntPtr(40)},
					}),
					bpField(schema.FieldDefinition{
						Key:         "buttonUrl",
						Label:       "Button URL",
						Type:        schema.FieldTypeURL,
						Required:    true,
						Instruction: "Destination URL (internal path or HTTPS URL).",
						Constraints: schema.FieldConstraints{AllowRelative: true, AllowedSchemes: []string{"https"}},
					}),
				},
			},
		},
		PostTypes: []CreatePostTypeInput{
			{
				Slug:            "pages",
				SingularName:    "Page",
				PluralName:      "Pages",
				Kind:            schema.PostTypeKindCollection,
				Instruction:     "Marketing and landing pages composed of ordered typed page blocks.",
				URLTemplate:     "/{slug}",
				DisplayField:    "title",
				SlugSourceField: "title",
				Fields: []schema.FieldDefinition{
					bpField(schema.FieldDefinition{
						Key:         "title",
						Label:       "Page Title",
						Type:        schema.FieldTypeString,
						Required:    true,
						RequiredOn:  schema.RequiredOnDraft,
						Filterable:  true,
						Sortable:    true,
						Instruction: "Page title used in navigation and SEO.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, Format: schema.StringFormatPlain, MaxLength: schema.IntPtr(120), Trim: true},
					}),
					bpField(schema.FieldDefinition{
						Key:         "slug",
						Label:       "Slug",
						Type:        schema.FieldTypeSlug,
						Required:    true,
						Unique:      true,
						Instruction: "Top-level URL path slug for this landing page.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes},
					}),
					bpField(schema.FieldDefinition{
						Key:         "blocks",
						Label:       "Page Blocks",
						Type:        schema.FieldTypeList,
						Required:    true,
						Instruction: "Ordered vertical sections composing the landing page layout.",
						Constraints: schema.FieldConstraints{
							MinItems: schema.IntPtr(1),
							Of: &schema.ListItemSpec{
								Variants: []schema.ListVariant{
									{
										Type:        "hero",
										Label:       "Hero Section",
										Instruction: "Primary above-the-fold opening banner with headline and subheadline.",
										Fields: []schema.FieldDefinition{
											bpField(schema.FieldDefinition{
												Key:         "heading",
												Label:       "Heading",
												Type:        schema.FieldTypeString,
												Required:    true,
												Instruction: "Primary hero H1 headline.",
												Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, Format: schema.StringFormatPlain, MaxLength: schema.IntPtr(120)},
											}),
											bpField(schema.FieldDefinition{
												Key:         "subheading",
												Label:       "Subheading",
												Type:        schema.FieldTypeText,
												Instruction: "Supporting 1–2 sentence value proposition.",
												Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, MaxLength: schema.IntPtr(300), DisallowHTML: true},
											}),
										},
									},
									{
										Type:        "rich_section",
										Label:       "Rich Content Section",
										Instruction: "Long-form narrative or feature breakdown section.",
										Fields: []schema.FieldDefinition{
											bpField(schema.FieldDefinition{
												Key:         "content",
												Label:       "Content",
												Type:        schema.FieldTypeRichHTML,
												Required:    true,
												Instruction: "Formatted copy using H2/H3 headings and bullet lists.",
												Constraints: schema.FieldConstraints{Strictness: schema.StrictnessStrict, DisallowH1: true, AllowInlineMedia: schema.BoolPtr(true), AllowEmbeds: schema.BoolPtr(false), AllowChecklists: schema.BoolPtr(false)},
											}),
										},
									},
									{
										Type:         "cta",
										Label:        "CTA Banner",
										Instruction:  "Reusable conversion call-to-action banner.",
										ComponentRef: "cta_banner",
									},
								},
							},
						},
					}),
				},
			},
			{
				Slug:         "navigation",
				SingularName: "Navigation",
				PluralName:   "Navigation",
				Kind:         schema.PostTypeKindSingleton,
				Instruction:  "Primary header navigation links shared across the marketing site.",
				DisplayField: "brandLabel",
				Fields: []schema.FieldDefinition{
					bpField(schema.FieldDefinition{
						Key:         "brandLabel",
						Label:       "Brand Label",
						Type:        schema.FieldTypeString,
						Required:    true,
						Instruction: "Brand text displayed alongside the navbar logo.",
						Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, Format: schema.StringFormatPlain, MaxLength: schema.IntPtr(60)},
					}),
					bpField(schema.FieldDefinition{
						Key:         "links",
						Label:       "Navigation Links",
						Type:        schema.FieldTypeList,
						Instruction: "Top-level header navigation items in display order.",
						Constraints: schema.FieldConstraints{
							Of: &schema.ListItemSpec{
								Type: schema.FieldTypeObject,
								Fields: []schema.FieldDefinition{
									bpField(schema.FieldDefinition{
										Key:         "label",
										Label:       "Link Label",
										Type:        schema.FieldTypeString,
										Required:    true,
										Instruction: "Short 1–2 word navigation label.",
										Constraints: schema.FieldConstraints{LengthUnit: schema.LengthUnitGraphemes, Format: schema.StringFormatPlain, MaxLength: schema.IntPtr(40)},
									}),
									bpField(schema.FieldDefinition{
										Key:         "href",
										Label:       "URL",
										Type:        schema.FieldTypeURL,
										Required:    true,
										Instruction: "Relative path or external HTTPS URL.",
										Constraints: schema.FieldConstraints{AllowRelative: true, AllowedSchemes: []string{"https"}},
									}),
								},
							},
						},
					}),
				},
			},
		},
	}
}
