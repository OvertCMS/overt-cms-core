package schema_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func hasIssueCode(issues []domain.ValidationIssue, code string) bool {
	for _, iss := range issues {
		if iss.Code == code {
			return true
		}
	}
	return false
}

func TestValidateAll19FieldTypes(t *testing.T) {
	if got := len(schema.AllFieldTypes()); got != 19 {
		t.Fatalf("expected exactly 19 field types, got %d", got)
	}

	callout := schema.Component{
		Slug:  "callout",
		Label: "Callout",
		Fields: []schema.FieldDefinition{
			{Key: "body", Label: "Body", Type: schema.FieldTypeText, Required: true},
		},
	}
	comps := map[string]schema.Component{"callout": callout}

	pt := schema.PostType{
		Slug:            "kitchen_sink",
		SingularName:    "Kitchen Sink",
		PluralName:      "Kitchen Sinks",
		Kind:            schema.PostTypeKindCollection,
		Instruction:     "Exercises all 19 canonical field types.",
		DisplayField:    "title",
		SlugSourceField: "title",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Constraints: schema.FieldConstraints{MinLength: schema.IntPtr(1), MaxLength: schema.IntPtr(120), LengthUnit: schema.LengthUnitGraphemes, Format: schema.StringFormatPlain, Pattern: `^[\w\s-]+$`}},
			{Key: "summary", Label: "Summary", Type: schema.FieldTypeText, Constraints: schema.FieldConstraints{MinLength: schema.IntPtr(10), MaxLength: schema.IntPtr(500), MaxLines: schema.IntPtr(5), DisallowHTML: true}},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true, Constraints: schema.FieldConstraints{MinLength: schema.IntPtr(1), MaxLength: schema.IntPtr(80)}},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{MinWords: schema.IntPtr(10), MaxWords: schema.IntPtr(5000), MaxBytes: schema.Int64Ptr(100000), AllowedBlocks: []string{"p", "h2"}, AllowedMarks: []string{"strong", "em"}, AllowedComponents: []string{"callout"}, DisallowH1: true, AllowInlineMedia: schema.BoolPtr(true), Strictness: schema.StrictnessStrict}},
			{Key: "score", Label: "Score", Type: schema.FieldTypeNumber, Constraints: schema.FieldConstraints{Integer: false, Min: schema.Float64Ptr(0), Max: schema.Float64Ptr(100), Step: schema.Float64Ptr(0.5), Precision: schema.IntPtr(2)}},
			{Key: "featured", Label: "Featured", Type: schema.FieldTypeBoolean},
			{Key: "releaseDate", Label: "Release Date", Type: schema.FieldTypeDate, Constraints: schema.FieldConstraints{MinDate: "2020-01-01", MaxDate: "2030-12-31"}},
			{Key: "embargoAt", Label: "Embargo At", Type: schema.FieldTypeDateTime, Constraints: schema.FieldConstraints{MinDateTime: "2020-01-01T00:00:00Z", MaxDateTime: "2030-12-31T23:59:59Z"}},
			{Key: "publishWindow", Label: "Publish Window", Type: schema.FieldTypeTime, Constraints: schema.FieldConstraints{MinTime: "08:00", MaxTime: "18:30:00"}},
			{Key: "canonicalUrl", Label: "Canonical URL", Type: schema.FieldTypeURL, Constraints: schema.FieldConstraints{AllowedSchemes: []string{"https"}, AllowedHosts: []string{"example.com"}}},
			{Key: "category", Label: "Category", Type: schema.FieldTypeSelect, Constraints: schema.FieldConstraints{Options: []schema.SelectOption{{Value: "news", Label: "News"}, {Value: "tech", Label: "Tech"}}}},
			{Key: "parentItem", Label: "Parent Item", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"kitchen_sink"}, Integrity: schema.IntegrityStrong}},
			{Key: "heroImage", Label: "Hero Image", Type: schema.FieldTypeImage, Constraints: schema.FieldConstraints{RequireAlt: schema.BoolPtr(true), AllowedMimeTypes: []string{"image/png", "image/webp"}, MaxBytes: schema.Int64Ptr(5_000_000), MinWidth: schema.IntPtr(800), MinHeight: schema.IntPtr(450), AspectRatio: "16:9"}},
			{Key: "podcast", Label: "Podcast", Type: schema.FieldTypeAudio, Constraints: schema.FieldConstraints{AllowedMimeTypes: []string{"audio/mpeg"}, MaxDurationMs: schema.Int64Ptr(3600_000)}},
			{Key: "trailer", Label: "Trailer", Type: schema.FieldTypeVideo, Constraints: schema.FieldConstraints{AllowedMimeTypes: []string{"video/mp4"}, MaxDurationMs: schema.Int64Ptr(600_000)}},
			{Key: "attachment", Label: "Attachment", Type: schema.FieldTypeFile, Constraints: schema.FieldConstraints{AllowedMimeTypes: []string{"application/pdf"}, MaxBytes: schema.Int64Ptr(10_000_000)}},
			{Key: "calloutObj", Label: "Callout Object", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "callout"}},
			{Key: "sections", Label: "Sections", Type: schema.FieldTypeList, Constraints: schema.FieldConstraints{
				MinItems:    schema.IntPtr(0),
				MaxItems:    schema.IntPtr(20),
				UniqueItems: false,
				Of: &schema.ListItemSpec{
					Variants: []schema.ListVariant{
						{Type: "callout_block", ComponentRef: "callout", Label: "Callout Block"},
						{Type: "quote_block", Label: "Quote Block", Fields: []schema.FieldDefinition{{Key: "quote", Label: "Quote", Type: schema.FieldTypeText, Required: true}}},
					},
				},
			}},
			{Key: "extra", Label: "Extra JSON", Type: schema.FieldTypeJSON, Constraints: schema.FieldConstraints{JSONSchema: json.RawMessage(`{"type":"object"}`), MaxBytes: schema.Int64Ptr(4096)}},
		},
	}

	issues := schema.ValidatePostType(pt, comps)
	if len(issues) != 0 {
		t.Fatalf("expected 0 validation issues for valid 19-type post type, got %+v", issues)
	}

	// Verify unknown field type rejected.
	badPT := pt
	badPT.Fields = []schema.FieldDefinition{{Key: "weird", Label: "Weird", Type: schema.FieldType("markdown")}}
	badIssues := schema.ValidatePostType(badPT, comps)
	if !hasIssueCode(badIssues, "invalid_field_type") {
		t.Fatalf("expected invalid_field_type, got %+v", badIssues)
	}
}

func TestReservedFieldKeysAndSlugRule(t *testing.T) {
	forbidden := []string{
		"__proto__", "constructor", "prototype", "id", "status", "_meta",
		"version", "etag", "createdAt", "updatedAt", "publishedAt",
		"scheduledAt", "unpublishAt", "locale", "translationGroupId",
	}
	for _, key := range forbidden {
		pt := schema.PostType{
			Slug: "articles", SingularName: "Article", PluralName: "Articles",
			Fields: []schema.FieldDefinition{{Key: key, Label: key, Type: schema.FieldTypeString}},
		}
		issues := schema.ValidatePostType(pt, nil)
		if !hasIssueCode(issues, "reserved_field_key") {
			t.Fatalf("expected reserved_field_key for %q, got %+v", key, issues)
		}
	}

	// "slug" is allowed when type is "slug", rejected otherwise.
	slugOK := schema.PostType{
		Slug: "articles", SingularName: "Article", PluralName: "Articles",
		Fields: []schema.FieldDefinition{{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug}},
	}
	if issues := schema.ValidatePostType(slugOK, nil); len(issues) != 0 {
		t.Fatalf("expected slug key with type slug to be valid, got %+v", issues)
	}

	slugBad := schema.PostType{
		Slug: "articles", SingularName: "Article", PluralName: "Articles",
		Fields: []schema.FieldDefinition{{Key: "slug", Label: "Slug", Type: schema.FieldTypeString}},
	}
	if issues := schema.ValidatePostType(slugBad, nil); !hasIssueCode(issues, "reserved_field_key") {
		t.Fatalf("expected slug key with type string to be rejected as reserved, got %+v", issues)
	}
}

func TestValidationErrorsMatrix(t *testing.T) {
	pt := schema.PostType{
		Slug:            "InvalidSlug",
		SingularName:    "",
		PluralName:      "",
		Kind:            "invalid_kind",
		Instruction:     strings.Repeat("a", schema.MaxPostTypeInstructionRunes+1),
		DisplayField:    "nonexistent",
		SlugSourceField: "missing",
		Fields: []schema.FieldDefinition{
			{Key: "dup", Label: "Dup 1", Type: schema.FieldTypeString, RequiredOn: "never", Instruction: strings.Repeat("i", schema.MaxFieldInstructionRunes+1), Description: strings.Repeat("d", schema.MaxFieldDescriptionRunes+1), Constraints: schema.FieldConstraints{MinLength: schema.IntPtr(10), MaxLength: schema.IntPtr(5), LengthUnit: "bytes", Format: "phone", Pattern: "[unclosed"}},
			{Key: "dup", Label: "Dup 2", Type: schema.FieldTypeSelect, Constraints: schema.FieldConstraints{Options: []schema.SelectOption{{Value: "a", Label: "A"}, {Value: "a", Label: "A2"}}}},
			{Key: "num", Label: "Num", Type: schema.FieldTypeNumber, Constraints: schema.FieldConstraints{Min: schema.Float64Ptr(10), Max: schema.Float64Ptr(1)}},
			{Key: "rich", Label: "Rich", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{Strictness: "loose", AllowedComponents: []string{"missing_comp"}}},
			{Key: "ref", Label: "Ref", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Integrity: "medium"}},
			{Key: "oldField", Label: "Old", Type: schema.FieldTypeString, Deprecated: true, ReplacedBy: "missingTarget"},
			{Key: "notDep", Label: "NotDep", Type: schema.FieldTypeString, Deprecated: false, ReplacedBy: "num"},
			{Key: "depTarget", Label: "DepTarget", Type: schema.FieldTypeString, Deprecated: true},
			{Key: "pointsToDep", Label: "PointsToDep", Type: schema.FieldTypeString, Deprecated: true, ReplacedBy: "depTarget"},
			{Key: "badList", Label: "BadList", Type: schema.FieldTypeList, Constraints: schema.FieldConstraints{Of: &schema.ListItemSpec{Variants: []schema.ListVariant{
				{Type: "hero", Fields: []schema.FieldDefinition{{Key: "h", Label: "H", Type: schema.FieldTypeString}}},
				{Type: "hero", Fields: []schema.FieldDefinition{{Key: "h2", Label: "H2", Type: schema.FieldTypeString}}},
				{Type: "Bad Variant", Fields: []schema.FieldDefinition{{Key: "h3", Label: "H3", Type: schema.FieldTypeString}}},
			}}}},
		},
	}

	issues := schema.ValidatePostType(pt, nil)
	wantCodes := []string{
		"invalid_slug", "required", "invalid_enum", "max_length", "unknown_field_reference",
		"duplicate_field_key", "invalid_regex", "invalid_range", "duplicate_select_option",
		"unknown_component_ref", "unknown_replaced_by", "replaced_by_requires_deprecated",
		"deprecated_replaced_by", "duplicate_variant_type", "invalid_variant_type",
	}
	for _, code := range wantCodes {
		if !hasIssueCode(issues, code) {
			t.Errorf("expected validation issue code %q, got issues: %+v", code, issues)
		}
	}
}

func TestNestingDepthCaps(t *testing.T) {
	makeNestedObj := func(levels int) schema.FieldDefinition {
		leaf := schema.FieldDefinition{Key: "leaf", Label: "Leaf", Type: schema.FieldTypeString}
		cur := leaf
		for i := levels; i >= 1; i-- {
			cur = schema.FieldDefinition{
				Key:   "lvl",
				Label: "Level",
				Type:  schema.FieldTypeObject,
				Constraints: schema.FieldConstraints{
					Fields: []schema.FieldDefinition{cur},
				},
			}
		}
		return cur
	}

	// PostType max depth 4: depth 4 allowed, depth 5 rejected.
	pt4 := schema.PostType{Slug: "d4", SingularName: "D4", PluralName: "D4s", Fields: []schema.FieldDefinition{makeNestedObj(4)}}
	if issues := schema.ValidatePostType(pt4, nil); len(issues) != 0 {
		t.Fatalf("expected post type depth 4 to pass, got %+v", issues)
	}
	pt5 := schema.PostType{Slug: "d5", SingularName: "D5", PluralName: "D5s", Fields: []schema.FieldDefinition{makeNestedObj(5)}}
	if issues := schema.ValidatePostType(pt5, nil); !hasIssueCode(issues, "max_nesting_depth_exceeded") {
		t.Fatalf("expected post type depth 5 to fail max_nesting_depth_exceeded, got %+v", issues)
	}

	// Component max depth 2: depth 2 allowed, depth 3 rejected.
	c2 := schema.Component{Slug: "c2", Label: "C2", Fields: []schema.FieldDefinition{makeNestedObj(2)}}
	if issues := schema.ValidateComponent(c2, nil); len(issues) != 0 {
		t.Fatalf("expected component depth 2 to pass, got %+v", issues)
	}
	c3 := schema.Component{Slug: "c3", Label: "C3", Fields: []schema.FieldDefinition{makeNestedObj(3)}}
	if issues := schema.ValidateComponent(c3, nil); !hasIssueCode(issues, "max_nesting_depth_exceeded") {
		t.Fatalf("expected component depth 3 to fail max_nesting_depth_exceeded, got %+v", issues)
	}

	// PostType at depth 3 referencing a depth-2 component = total depth 5 -> rejected!
	ptRefDeep := schema.PostType{
		Slug: "ref_deep", SingularName: "RefDeep", PluralName: "RefDeeps",
		Fields: []schema.FieldDefinition{
			{Key: "a", Label: "A", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{
				Fields: []schema.FieldDefinition{
					{Key: "b", Label: "B", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{
						Fields: []schema.FieldDefinition{
							{Key: "c", Label: "C", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "c2"}},
						},
					}},
				},
			}},
		},
	}
	if issues := schema.ValidatePostType(ptRefDeep, map[string]schema.Component{"c2": c2}); !hasIssueCode(issues, "max_nesting_depth_exceeded") {
		t.Fatalf("expected post type + component total depth 5 to fail, got %+v", issues)
	}
}

func TestCircularComponentReferenceDetection(t *testing.T) {
	// Self-reference A -> A
	compA := schema.Component{
		Slug:  "comp_a",
		Label: "Comp A",
		Fields: []schema.FieldDefinition{
			{Key: "self", Label: "Self", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "comp_a"}},
		},
	}
	if issues := schema.ValidateComponent(compA, nil); !hasIssueCode(issues, "circular_component_ref") {
		t.Fatalf("expected circular_component_ref for A -> A, got %+v", issues)
	}

	// Mutual cycle A -> B -> A
	compB := schema.Component{
		Slug:  "comp_b",
		Label: "Comp B",
		Fields: []schema.FieldDefinition{
			{Key: "backToA", Label: "Back", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "comp_a"}},
		},
	}
	compAToB := schema.Component{
		Slug:  "comp_a",
		Label: "Comp A",
		Fields: []schema.FieldDefinition{
			{Key: "toB", Label: "ToB", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "comp_b"}},
		},
	}
	if issues := schema.ValidateComponent(compAToB, map[string]schema.Component{"comp_b": compB}); !hasIssueCode(issues, "circular_component_ref") {
		t.Fatalf("expected circular_component_ref for A -> B -> A, got %+v", issues)
	}

	// Cycle through rich_html.allowedComponents (A -> B -> A)
	compRichA := schema.Component{
		Slug: "rich_a", Label: "Rich A",
		Fields: []schema.FieldDefinition{{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"rich_b"}}}},
	}
	compRichB := schema.Component{
		Slug: "rich_b", Label: "Rich B",
		Fields: []schema.FieldDefinition{{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"rich_a"}}}},
	}
	if issues := schema.ValidateComponent(compRichA, map[string]schema.Component{"rich_b": compRichB}); !hasIssueCode(issues, "circular_component_ref") {
		t.Fatalf("expected circular_component_ref via rich_html.allowedComponents, got %+v", issues)
	}

	// Diamond non-circular reuse (A -> B, A -> C, B -> D, C -> D) must succeed!
	compD := schema.Component{Slug: "comp_d", Label: "D", Fields: []schema.FieldDefinition{{Key: "text", Label: "Text", Type: schema.FieldTypeString}}}
	compB2 := schema.Component{Slug: "comp_b", Label: "B", Fields: []schema.FieldDefinition{{Key: "d", Label: "D", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "comp_d"}}}}
	compC2 := schema.Component{Slug: "comp_c", Label: "C", Fields: []schema.FieldDefinition{{Key: "d", Label: "D", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "comp_d"}}}}
	ptDiamond := schema.PostType{
		Slug: "diamond", SingularName: "Diamond", PluralName: "Diamonds",
		Fields: []schema.FieldDefinition{
			{Key: "left", Label: "Left", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "comp_b"}},
			{Key: "right", Label: "Right", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "comp_c"}},
		},
	}
	if issues := schema.ValidatePostType(ptDiamond, map[string]schema.Component{"comp_b": compB2, "comp_c": compC2, "comp_d": compD}); len(issues) != 0 {
		t.Fatalf("expected diamond component reuse to succeed, got %+v", issues)
	}
}

func TestFingerprintStabilityAndStructuralSensitivity(t *testing.T) {
	callout := schema.Component{
		ID:            "comp-id-1",
		SiteID:        "site-1",
		Slug:          "callout",
		Label:         "Callout",
		Instruction:   "Use for key takeaways.",
		SchemaVersion: 1,
		CreatedAt:     time.Now().UTC(),
		Fields: []schema.FieldDefinition{
			{FieldID: "f-1", Key: "body", Label: "Body", Type: schema.FieldTypeText, Required: true},
		},
	}

	pt1 := schema.PostType{
		ID:            "pt-id-1",
		SiteID:        "site-1",
		Slug:          "article",
		SingularName:  "Article",
		PluralName:    "Articles",
		Kind:          schema.PostTypeKindCollection,
		Instruction:   "Write crisp news articles.",
		Capabilities:  schema.DefaultCapabilities(),
		SchemaVersion: 1,
		CreatedAt:     time.Now().UTC(),
		Fields: []schema.FieldDefinition{
			{
				FieldID: "f-a", Key: "title", Label: "Title", Type: schema.FieldTypeString,
				Instruction: "Max 80 chars", Description: "Article headline", Required: true,
				Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(80)},
				UI:          &schema.FieldUI{Group: "main", Order: 1, Placeholder: "Enter title", Width: "full"},
			},
			{
				FieldID: "f-b", Key: "category", Label: "Category", Type: schema.FieldTypeSelect,
				Constraints: schema.FieldConstraints{Options: []schema.SelectOption{
					{Value: "news", Label: "News", Instruction: "Breaking news"},
					{Value: "opinion", Label: "Opinion", Instruction: "Op-eds"},
				}},
				UI: &schema.FieldUI{Group: "meta", Order: 2},
			},
			{
				FieldID: "f-c", Key: "highlight", Label: "Highlight", Type: schema.FieldTypeObject,
				Constraints: schema.FieldConstraints{ComponentRef: "callout"},
			},
		},
	}

	comps1 := map[string]schema.Component{"callout": callout}
	fp1 := schema.ComputePostTypeFingerprint(pt1, comps1)
	if !strings.HasPrefix(fp1, "sha256:") || len(fp1) != len("sha256:")+64 {
		t.Fatalf("unexpected fingerprint format: %q", fp1)
	}

	// Cosmetic-only changes: different IDs, timestamps, schemaVersion, singular/plural names,
	// instructions, descriptions, labels, UI order/group/width, reordered fields array,
	// reordered select options with changed labels/instructions.
	calloutCosmetic := callout
	calloutCosmetic.ID = "comp-id-999"
	calloutCosmetic.Label = "Renamed Callout"
	calloutCosmetic.Instruction = "Updated component guidance."
	calloutCosmetic.SchemaVersion = 7

	ptCosmetic := pt1
	ptCosmetic.ID = "pt-id-999"
	ptCosmetic.SiteID = "site-other"
	ptCosmetic.SingularName = "News Story"
	ptCosmetic.PluralName = "News Stories"
	ptCosmetic.Instruction = "Completely rewritten prompt instructions!"
	ptCosmetic.SchemaVersion = 42
	ptCosmetic.CreatedAt = time.Now().UTC().Add(time.Hour)
	ptCosmetic.Fields = []schema.FieldDefinition{
		{
			FieldID: "different-c", Key: "highlight", Label: "Featured Box", Type: schema.FieldTypeObject,
			Constraints: schema.FieldConstraints{ComponentRef: "callout"},
			UI:          &schema.FieldUI{Group: "sidebar", Order: 99, Width: "half"},
		},
		{
			FieldID: "different-b", Key: "category", Label: "Section", Type: schema.FieldTypeSelect,
			Constraints: schema.FieldConstraints{Options: []schema.SelectOption{
				{Value: "opinion", Label: "Commentary", Instruction: "New guidance"},
				{Value: "news", Label: "Hard News", Instruction: "Different guidance"},
			}},
		},
		{
			FieldID: "different-a", Key: "title", Label: "Headline", Type: schema.FieldTypeString,
			Instruction: "Updated field instruction", Description: "New description", Required: true,
			Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(80)},
			UI:          &schema.FieldUI{Group: "header", Order: 5, Placeholder: "Headline...", Width: "half"},
		},
	}

	fpCosmetic := schema.ComputePostTypeFingerprint(ptCosmetic, map[string]schema.Component{"callout": calloutCosmetic})
	if fp1 != fpCosmetic {
		t.Fatalf("cosmetic edits MUST NOT change structural fingerprint: got %s vs %s", fp1, fpCosmetic)
	}

	// Site fingerprint must also remain identical under cosmetic edits.
	siteFP1 := schema.ComputeSiteSchemaFingerprint([]schema.Component{callout}, []schema.PostType{pt1})
	siteFPCosmetic := schema.ComputeSiteSchemaFingerprint([]schema.Component{calloutCosmetic}, []schema.PostType{ptCosmetic})
	if siteFP1 != siteFPCosmetic {
		t.Fatalf("site fingerprint changed on cosmetic edits: %s vs %s", siteFP1, siteFPCosmetic)
	}

	// Structural change on post type MUST change fingerprint.
	ptStructural := pt1
	ptStructural.Fields = append([]schema.FieldDefinition{}, pt1.Fields...)
	ptStructural.Fields[0].Constraints.MaxLength = schema.IntPtr(100)
	fpStructural := schema.ComputePostTypeFingerprint(ptStructural, comps1)
	if fpStructural == fp1 {
		t.Fatal("expected MaxLength change to change post type fingerprint")
	}

	// Structural change inside referenced component MUST change post type fingerprint!
	calloutStructural := callout
	calloutStructural.Fields = append([]schema.FieldDefinition{}, callout.Fields...)
	calloutStructural.Fields = append(calloutStructural.Fields, schema.FieldDefinition{Key: "tone", Label: "Tone", Type: schema.FieldTypeString})
	fpCompChange := schema.ComputePostTypeFingerprint(pt1, map[string]schema.Component{"callout": calloutStructural})
	if fpCompChange == fp1 {
		t.Fatal("expected referenced component structural change to change post type fingerprint")
	}
}

func TestDriftClassificationMatrix(t *testing.T) {
	basePT := func() schema.PostType {
		return schema.PostType{
			Slug: "article", SingularName: "Article", PluralName: "Articles",
			Kind:         schema.PostTypeKindCollection,
			Capabilities: schema.DefaultCapabilities(),
			Fields: []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnPublish, Constraints: schema.FieldConstraints{MinLength: schema.IntPtr(5), MaxLength: schema.IntPtr(100)}},
				{Key: "subtitle", Label: "Subtitle", Type: schema.FieldTypeString, Required: false},
				{Key: "rating", Label: "Rating", Type: schema.FieldTypeNumber, Constraints: schema.FieldConstraints{Min: schema.Float64Ptr(1), Max: schema.Float64Ptr(5)}},
				{Key: "statusTag", Label: "Tag", Type: schema.FieldTypeSelect, Constraints: schema.FieldConstraints{Options: []schema.SelectOption{{Value: "a", Label: "A"}, {Value: "b", Label: "B"}}}},
				{Key: "author", Label: "Author", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"author", "guest"}, Multiple: false}},
				{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"callout", "quote"}}},
				{Key: "tags", Label: "Tags", Type: schema.FieldTypeList, Constraints: schema.FieldConstraints{MinItems: schema.IntPtr(1), MaxItems: schema.IntPtr(5), Of: &schema.ListItemSpec{Type: schema.FieldTypeString}}},
			},
		}
	}

	breakingCases := []struct {
		name   string
		mutate func(*schema.PostType)
	}{
		{"removed_field", func(pt *schema.PostType) { pt.Fields = pt.Fields[1:] }},
		{"changed_field_type", func(pt *schema.PostType) { pt.Fields[1].Type = schema.FieldTypeNumber }},
		{"new_required_without_default", func(pt *schema.PostType) {
			pt.Fields = append(pt.Fields, schema.FieldDefinition{Key: "kicker", Label: "Kicker", Type: schema.FieldTypeString, Required: true})
		}},
		{"required_false_to_true", func(pt *schema.PostType) { pt.Fields[1].Required = true }},
		{"required_on_publish_to_draft", func(pt *schema.PostType) { pt.Fields[0].RequiredOn = schema.RequiredOnDraft }},
		{"removed_select_option", func(pt *schema.PostType) { pt.Fields[3].Constraints.Options = pt.Fields[3].Constraints.Options[:1] }},
		{"tightened_max_length", func(pt *schema.PostType) { pt.Fields[0].Constraints.MaxLength = schema.IntPtr(50) }},
		{"raised_min_length", func(pt *schema.PostType) { pt.Fields[0].Constraints.MinLength = schema.IntPtr(10) }},
		{"tightened_number_max", func(pt *schema.PostType) { pt.Fields[2].Constraints.Max = schema.Float64Ptr(4) }},
		{"raised_number_min", func(pt *schema.PostType) { pt.Fields[2].Constraints.Min = schema.Float64Ptr(2) }},
		{"tightened_max_items", func(pt *schema.PostType) { pt.Fields[6].Constraints.MaxItems = schema.IntPtr(3) }},
		{"raised_min_items", func(pt *schema.PostType) { pt.Fields[6].Constraints.MinItems = schema.IntPtr(2) }},
		{"writable_true_to_false", func(pt *schema.PostType) { pt.Fields[1].Writable = schema.BoolPtr(false) }},
		{"read_only_false_to_true", func(pt *schema.PostType) { pt.Fields[1].ReadOnly = true }},
		{"ai_writable_true_to_false", func(pt *schema.PostType) { pt.Fields[1].AIWritable = schema.BoolPtr(false) }},
		{"removed_reference_target", func(pt *schema.PostType) { pt.Fields[4].Constraints.Targets = []string{"author"} }},
		{"changed_reference_multiple", func(pt *schema.PostType) { pt.Fields[4].Constraints.Multiple = true }},
		{"removed_allowed_component", func(pt *schema.PostType) { pt.Fields[5].Constraints.AllowedComponents = []string{"callout"} }},
	}

	for _, tc := range breakingCases {
		t.Run("breaking_"+tc.name, func(t *testing.T) {
			oldPT := basePT()
			newPT := basePT()
			tc.mutate(&newPT)
			report := schema.ClassifyPostTypeDrift(oldPT, newPT, nil, nil)
			if !report.Breaking || len(report.BreakingChanges) == 0 {
				t.Fatalf("expected breaking drift for %s, got %+v", tc.name, report)
			}
		})
	}

	nonBreakingCases := []struct {
		name   string
		mutate func(*schema.PostType)
	}{
		{"new_optional_field", func(pt *schema.PostType) {
			pt.Fields = append(pt.Fields, schema.FieldDefinition{Key: "deck", Label: "Deck", Type: schema.FieldTypeText, Required: false})
		}},
		{"new_required_with_default", func(pt *schema.PostType) {
			pt.Fields = append(pt.Fields, schema.FieldDefinition{Key: "edition", Label: "Edition", Type: schema.FieldTypeString, Required: true, DefaultValue: "global"})
		}},
		{"new_select_option", func(pt *schema.PostType) {
			pt.Fields[3].Constraints.Options = append(pt.Fields[3].Constraints.Options, schema.SelectOption{Value: "c", Label: "C"})
		}},
		{"raised_max_length", func(pt *schema.PostType) { pt.Fields[0].Constraints.MaxLength = schema.IntPtr(200) }},
		{"lowered_min_length", func(pt *schema.PostType) { pt.Fields[0].Constraints.MinLength = schema.IntPtr(1) }},
		{"raised_max_number", func(pt *schema.PostType) { pt.Fields[2].Constraints.Max = schema.Float64Ptr(10) }},
		{"lowered_min_number", func(pt *schema.PostType) { pt.Fields[2].Constraints.Min = schema.Float64Ptr(0) }},
		{"raised_max_items", func(pt *schema.PostType) { pt.Fields[6].Constraints.MaxItems = schema.IntPtr(10) }},
		{"lowered_min_items", func(pt *schema.PostType) { pt.Fields[6].Constraints.MinItems = schema.IntPtr(0) }},
		{"relaxed_required_true_to_false", func(pt *schema.PostType) { pt.Fields[0].Required = false }},
		{"deprecated_true", func(pt *schema.PostType) { pt.Fields[1].Deprecated = true }},
		{"added_allowed_component", func(pt *schema.PostType) {
			pt.Fields[5].Constraints.AllowedComponents = append(pt.Fields[5].Constraints.AllowedComponents, "chart")
		}},
		{"updated_instruction_description_ui", func(pt *schema.PostType) {
			pt.Instruction = "New guidance"
			pt.Fields[0].Instruction = "Write punchy titles"
			pt.Fields[0].Description = "Main headline"
			pt.Fields[0].UI = &schema.FieldUI{Group: "top", Order: 1}
		}},
	}

	for _, tc := range nonBreakingCases {
		t.Run("non_breaking_"+tc.name, func(t *testing.T) {
			oldPT := basePT()
			newPT := basePT()
			tc.mutate(&newPT)
			report := schema.ClassifyPostTypeDrift(oldPT, newPT, nil, nil)
			if report.Breaking {
				t.Fatalf("expected non-breaking drift for %s, got breaking changes: %+v", tc.name, report.BreakingChanges)
			}
			if len(report.NonBreakingChanges) == 0 {
				t.Fatalf("expected at least one non-breaking change recorded for %s", tc.name)
			}
		})
	}
}

func TestInstructionCoverage(t *testing.T) {
	site := domain.Site{Slug: "default", Instruction: "Follow AP style."}
	comps := []schema.Component{
		{
			Slug:        "callout",
			Label:       "Callout",
			Instruction: "Highlight key facts.",
			Fields: []schema.FieldDefinition{
				{Key: "heading", Label: "Heading", Type: schema.FieldTypeString, Instruction: "Short heading"},
				{Key: "body", Label: "Body", Type: schema.FieldTypeText, Instruction: ""}, // missing
			},
		},
	}
	pts := []schema.PostType{
		{
			Slug:        "article",
			Instruction: "", // missing
			Fields: []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: schema.FieldTypeString, Instruction: "Max 70 chars"},
				{Key: "subtitle", Label: "Subtitle", Type: schema.FieldTypeString, Instruction: ""}, // missing
			},
		},
	}

	cov := schema.ComputeInstructionCoverage(site, comps, pts)
	// Total: site (1) + comp (1) + comp.fields (2) + pt (1) + pt.fields (2) = 7
	// Documented: site, callout, callout.fields.heading, article.fields.title = 4
	// Undocumented: callout.fields.body, postTypes.article, postTypes.article.fields.subtitle = 3
	if cov.TotalItems != 7 || cov.DocumentedItems != 4 || cov.UndocumentedItems != 3 {
		t.Fatalf("unexpected coverage counts: %+v", cov)
	}
	wantMissing := []string{
		"components.callout.fields.body",
		"postTypes.article",
		"postTypes.article.fields.subtitle",
	}
	if len(cov.MissingPaths) != len(wantMissing) {
		t.Fatalf("missing paths mismatch: got %v want %v", cov.MissingPaths, wantMissing)
	}
	for i := range wantMissing {
		if cov.MissingPaths[i] != wantMissing[i] {
			t.Fatalf("missing path[%d]: got %q want %q", i, cov.MissingPaths[i], wantMissing[i])
		}
	}
}

func TestSchemaValidationEdgeCases(t *testing.T) {
	t.Run("reject reserved post type slugs", func(t *testing.T) {
		reserved := []string{"site", "redirects", "media", "singletons", "sitemap", "components", "post-types"}
		for _, slug := range reserved {
			pt := schema.PostType{
				Slug:         slug,
				SingularName: "Item",
				PluralName:   "Items",
				Fields:       []schema.FieldDefinition{{Key: "title", Label: "Title", Type: schema.FieldTypeString}},
			}
			issues := schema.ValidatePostType(pt, nil)
			if !hasIssueCode(issues, "reserved_post_type_slug") {
				t.Fatalf("expected reserved_post_type_slug for %q, got %+v", slug, issues)
			}
		}
	})

	t.Run("spec.Constraints cycles, depth, targets, AssignFieldIDs, drift", func(t *testing.T) {
		// Cycle via list.of.constraints.componentRef
		compLoop := schema.Component{
			Slug:  "loop_list",
			Label: "Loop List",
			Fields: []schema.FieldDefinition{
				{
					Key: "items", Label: "Items", Type: schema.FieldTypeList,
					Constraints: schema.FieldConstraints{
						Of: &schema.ListItemSpec{
							Type: schema.FieldTypeObject,
							Constraints: &schema.FieldConstraints{
								ComponentRef: "loop_list",
							},
						},
					},
				},
			},
		}
		if issues := schema.ValidateComponent(compLoop, nil); !hasIssueCode(issues, "circular_component_ref") {
			t.Fatalf("expected circular_component_ref via list.of.constraints.componentRef, got %+v", issues)
		}

		// Cycle via rich_html -> comp -> list.of.constraints.allowedComponents -> rich_html
		compRichA := schema.Component{
			Slug:  "rich_list_a",
			Label: "Rich List A",
			Fields: []schema.FieldDefinition{
				{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"rich_list_b"}}},
			},
		}
		compRichB := schema.Component{
			Slug:  "rich_list_b",
			Label: "Rich List B",
			Fields: []schema.FieldDefinition{
				{
					Key: "snippets", Label: "Snippets", Type: schema.FieldTypeList,
					Constraints: schema.FieldConstraints{
						Of: &schema.ListItemSpec{
							Type: schema.FieldTypeRichHTML,
							Constraints: &schema.FieldConstraints{
								AllowedComponents: []string{"rich_list_a"},
							},
						},
					},
				},
			},
		}
		if issues := schema.ValidateComponent(compRichA, map[string]schema.Component{"rich_list_b": compRichB}); !hasIssueCode(issues, "circular_component_ref") {
			t.Fatalf("expected circular_component_ref via list.of.constraints.allowedComponents, got %+v", issues)
		}

		// Depth via list.of.constraints.componentRef inside referenced component
		leafComp := schema.Component{
			Slug:  "leaf_obj",
			Label: "Leaf Obj",
			Fields: []schema.FieldDefinition{
				{Key: "inner", Label: "Inner", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{
					Fields: []schema.FieldDefinition{
						{Key: "deep", Label: "Deep", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{
							Fields: []schema.FieldDefinition{{Key: "v", Label: "V", Type: schema.FieldTypeString}},
						}},
					},
				}},
			},
		}
		midComp := schema.Component{
			Slug:  "mid_list",
			Label: "Mid List",
			Fields: []schema.FieldDefinition{
				{
					Key: "rows", Label: "Rows", Type: schema.FieldTypeList,
					Constraints: schema.FieldConstraints{
						Of: &schema.ListItemSpec{
							Type:        schema.FieldTypeObject,
							Constraints: &schema.FieldConstraints{ComponentRef: "leaf_obj"},
						},
					},
				},
			},
		}
		// PostType depth: outer(1) -> list(2) -> mid_list.rows(3) -> leaf_obj.inner(4) -> leaf_obj.deep(5) > 4
		deepPT := schema.PostType{
			Slug: "deep_spec", SingularName: "Deep", PluralName: "Deeps",
			Fields: []schema.FieldDefinition{
				{Key: "outer", Label: "Outer", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{
					Fields: []schema.FieldDefinition{
						{Key: "wrap", Label: "Wrap", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "mid_list"}},
					},
				}},
			},
		}
		if issues := schema.ValidatePostType(deepPT, map[string]schema.Component{"mid_list": midComp, "leaf_obj": leafComp}); !hasIssueCode(issues, "max_nesting_depth_exceeded") {
			t.Fatalf("expected max_nesting_depth_exceeded via list.of.constraints.componentRef, got %+v", issues)
		}

		// CollectReferenceTargets through list.of.constraints (nested list, object fields, rich_html component)
		refComp := schema.Component{
			Slug:  "ref_card",
			Label: "Ref Card",
			Fields: []schema.FieldDefinition{
				{Key: "author", Label: "Author", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"authors"}}},
			},
		}
		fields := []schema.FieldDefinition{
			{
				Key: "matrix", Label: "Matrix", Type: schema.FieldTypeList,
				Constraints: schema.FieldConstraints{
					Of: &schema.ListItemSpec{
						Type: schema.FieldTypeList,
						Constraints: &schema.FieldConstraints{
							Of: &schema.ListItemSpec{
								Type:        schema.FieldTypeReference,
								Constraints: &schema.FieldConstraints{Targets: []string{"topics"}},
							},
						},
					},
				},
			},
			{
				Key: "cards", Label: "Cards", Type: schema.FieldTypeList,
				Constraints: schema.FieldConstraints{
					Of: &schema.ListItemSpec{
						Type:        schema.FieldTypeObject,
						Constraints: &schema.FieldConstraints{ComponentRef: "ref_card"},
					},
				},
			},
			{
				Key: "inlineObjs", Label: "Inline", Type: schema.FieldTypeList,
				Constraints: schema.FieldConstraints{
					Of: &schema.ListItemSpec{
						Type: schema.FieldTypeObject,
						Constraints: &schema.FieldConstraints{
							Fields: []schema.FieldDefinition{
								{Key: "tag", Label: "Tag", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"tags"}}},
							},
						},
					},
				},
			},
		}
		targets := schema.CollectReferenceTargets(fields, map[string]schema.Component{"ref_card": refComp})
		wantTargets := []string{"authors", "tags", "topics"}
		if len(targets) != len(wantTargets) || targets[0] != "authors" || targets[1] != "tags" || targets[2] != "topics" {
			t.Fatalf("CollectReferenceTargets = %v, want %v", targets, wantTargets)
		}

		// AssignFieldIDs through list.of.constraints.fields
		schema.AssignFieldIDs(fields, nil)
		assignedID := fields[2].Constraints.Of.Constraints.Fields[0].FieldID
		if assignedID == "" {
			t.Fatal("expected AssignFieldIDs to assign FieldID inside list.of.constraints.fields")
		}
		fields2 := []schema.FieldDefinition{
			{
				Key: "inlineObjs", Label: "Inline", Type: schema.FieldTypeList,
				Constraints: schema.FieldConstraints{
					Of: &schema.ListItemSpec{
						Type: schema.FieldTypeObject,
						Constraints: &schema.FieldConstraints{
							Fields: []schema.FieldDefinition{
								{Key: "tag", Label: "Tag", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"tags"}}},
							},
						},
					},
				},
			},
		}
		schema.AssignFieldIDs(fields2, fields)
		if gotID := fields2[0].Constraints.Of.Constraints.Fields[0].FieldID; gotID != assignedID {
			t.Fatalf("expected AssignFieldIDs to preserve FieldID %q, got %q", assignedID, gotID)
		}

		// compareListItemSpec detects breaking change inside list.of.constraints.fields
		oldPT := schema.PostType{Slug: "p", Fields: fields[2:3]}
		newFields := []schema.FieldDefinition{
			{
				Key: "inlineObjs", Label: "Inline", Type: schema.FieldTypeList,
				Constraints: schema.FieldConstraints{
					Of: &schema.ListItemSpec{
						Type: schema.FieldTypeObject,
						Constraints: &schema.FieldConstraints{
							Fields: []schema.FieldDefinition{
								{Key: "tag", Label: "Tag", Type: schema.FieldTypeReference, Required: true, Constraints: schema.FieldConstraints{Targets: []string{"tags"}}},
							},
						},
					},
				},
			},
		}
		newPT := schema.PostType{Slug: "p", Fields: newFields}
		drift := schema.ClassifyPostTypeDrift(oldPT, newPT, nil, nil)
		if !drift.Breaking {
			t.Fatalf("expected breaking drift for required change inside list.of.constraints.fields, got %+v", drift)
		}
	})

	t.Run("parseTimeOfDay rejects fractional seconds", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "hours", SingularName: "Hour", PluralName: "Hours",
			Fields: []schema.FieldDefinition{
				{Key: "open", Label: "Open", Type: schema.FieldTypeTime, Constraints: schema.FieldConstraints{MinTime: "09:00:00.5"}},
			},
		}
		if issues := schema.ValidatePostType(pt, nil); !hasIssueCode(issues, "invalid_time") {
			t.Fatalf("expected invalid_time for fractional seconds 09:00:00.5, got %+v", issues)
		}
	})

	t.Run("drift compares UTC datetime, seconds time, component AIWritable, and rich_html allowedComponents", func(t *testing.T) {
		// Equal instants in different offsets -> zero drift
		ptOldDT := schema.PostType{
			Slug: "ev",
			Fields: []schema.FieldDefinition{
				{Key: "at", Type: schema.FieldTypeDateTime, Constraints: schema.FieldConstraints{MinDateTime: "2026-06-01T12:00:00+02:00"}},
				{Key: "open", Type: schema.FieldTypeTime, Constraints: schema.FieldConstraints{MinTime: "09:00"}},
			},
		}
		ptEqDT := schema.PostType{
			Slug: "ev",
			Fields: []schema.FieldDefinition{
				{Key: "at", Type: schema.FieldTypeDateTime, Constraints: schema.FieldConstraints{MinDateTime: "2026-06-01T10:00:00Z"}},
				{Key: "open", Type: schema.FieldTypeTime, Constraints: schema.FieldConstraints{MinTime: "09:00:00"}},
			},
		}
		if r := schema.ClassifyPostTypeDrift(ptOldDT, ptEqDT, nil, nil); r.Breaking || len(r.NonBreakingChanges) != 0 {
			t.Fatalf("expected no drift for equal UTC instant and equal HH:mm/HH:mm:ss, got %+v", r)
		}

		// Tightened minDateTime despite lexicographically smaller string: 12:00+02:00 (10:00Z) -> 11:00Z (breaking!)
		ptTightDT := schema.PostType{
			Slug: "ev",
			Fields: []schema.FieldDefinition{
				{Key: "at", Type: schema.FieldTypeDateTime, Constraints: schema.FieldConstraints{MinDateTime: "2026-06-01T11:00:00Z"}},
				{Key: "open", Type: schema.FieldTypeTime, Constraints: schema.FieldConstraints{MinTime: "09:00:00"}},
			},
		}
		if r := schema.ClassifyPostTypeDrift(ptOldDT, ptTightDT, nil, nil); !r.Breaking {
			t.Fatalf("expected breaking drift when minDateTime moved later in UTC, got %+v", r)
		}

		// Component AIWritable true -> false is breaking on object and rich_html.allowedComponents
		oldComp := schema.Component{
			Slug: "callout", Label: "Callout", AIWritable: schema.BoolPtr(true),
			Fields: []schema.FieldDefinition{{Key: "text", Type: schema.FieldTypeString}},
		}
		newCompLocked := schema.Component{
			Slug: "callout", Label: "Callout", AIWritable: schema.BoolPtr(false),
			Fields: []schema.FieldDefinition{{Key: "text", Type: schema.FieldTypeString}},
		}
		newCompBreakingField := schema.Component{
			Slug: "callout", Label: "Callout", AIWritable: schema.BoolPtr(true),
			Fields: []schema.FieldDefinition{{Key: "text", Type: schema.FieldTypeString, Required: true}},
		}
		ptWithObj := schema.PostType{
			Slug: "doc",
			Fields: []schema.FieldDefinition{
				{Key: "box", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "callout"}},
			},
		}
		if r := schema.ClassifyPostTypeDrift(ptWithObj, ptWithObj, map[string]schema.Component{"callout": oldComp}, map[string]schema.Component{"callout": newCompLocked}); !r.Breaking {
			t.Fatalf("expected breaking drift when object component aiWritable true -> false, got %+v", r)
		}

		ptWithRich := schema.PostType{
			Slug: "doc",
			Fields: []schema.FieldDefinition{
				{Key: "body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"callout"}}},
			},
		}
		if r := schema.ClassifyPostTypeDrift(ptWithRich, ptWithRich, map[string]schema.Component{"callout": oldComp}, map[string]schema.Component{"callout": newCompLocked}); !r.Breaking {
			t.Fatalf("expected breaking drift when rich_html allowedComponent aiWritable true -> false, got %+v", r)
		}
		if r := schema.ClassifyPostTypeDrift(ptWithRich, ptWithRich, map[string]schema.Component{"callout": oldComp}, map[string]schema.Component{"callout": newCompBreakingField}); !r.Breaking {
			t.Fatalf("expected breaking drift when rich_html allowedComponent makes field required, got %+v", r)
		}
	})

	t.Run("fingerprint normalizes default bool pointers", func(t *testing.T) {
		ptNil := schema.PostType{
			Slug: "article",
			Fields: []schema.FieldDefinition{
				{Key: "body", Type: schema.FieldTypeRichHTML},
				{Key: "hero", Type: schema.FieldTypeImage},
				{Key: "doc", Type: schema.FieldTypeFile},
			},
		}
		ptExplicit := schema.PostType{
			Slug: "article",
			Fields: []schema.FieldDefinition{
				{
					Key: "body", Type: schema.FieldTypeRichHTML,
					Constraints: schema.FieldConstraints{
						AllowInlineMedia: schema.BoolPtr(true),
						AllowEmbeds:      schema.BoolPtr(false),
						AllowChecklists:  schema.BoolPtr(false),
					},
				},
				{
					Key: "hero", Type: schema.FieldTypeImage,
					Constraints: schema.FieldConstraints{RequireAlt: schema.BoolPtr(true)},
				},
				{
					Key: "doc", Type: schema.FieldTypeFile,
					Constraints: schema.FieldConstraints{RequireAlt: schema.BoolPtr(false)},
				},
			},
		}
		fpNil := schema.ComputePostTypeFingerprint(ptNil, nil)
		fpExplicit := schema.ComputePostTypeFingerprint(ptExplicit, nil)
		if fpNil != fpExplicit {
			t.Fatalf("expected identical fingerprint for nil vs explicit defaults: %s vs %s", fpNil, fpExplicit)
		}
	})

	t.Run("regex length cap and nested/large quantifier rejection", func(t *testing.T) {
		badPatterns := []string{
			strings.Repeat("a", schema.MaxRegexPatternLength+1),
			`a{100}{100}`,
			`(a{10}){10}`,
			`a{1001}`,
			`a{600}b{600}`,
		}
		for _, pat := range badPatterns {
			pt := schema.PostType{
				Slug: "rx", SingularName: "Rx", PluralName: "Rxs",
				Fields: []schema.FieldDefinition{
					{Key: "code", Label: "Code", Type: schema.FieldTypeString, Constraints: schema.FieldConstraints{Pattern: pat}},
				},
			}
			if issues := schema.ValidatePostType(pt, nil); !hasIssueCode(issues, "invalid_regex") {
				t.Fatalf("expected invalid_regex for pattern %q, got %+v", pat, issues)
			}
		}
	})
}

func TestSchemaValidationAndDriftParity(t *testing.T) {
	t.Run("visibility is a reserved post type slug", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "visibility", SingularName: "Visibility", PluralName: "Visibilities",
			Fields: []schema.FieldDefinition{{Key: "title", Label: "Title", Type: schema.FieldTypeString}},
		}
		if issues := schema.ValidatePostType(pt, nil); !hasIssueCode(issues, "reserved_post_type_slug") {
			t.Fatalf("expected reserved_post_type_slug for visibility, got %+v", issues)
		}
	})

	t.Run("NUL bytes rejected in post types, components, defaults, and jsonSchema", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "nul_test", SingularName: "Nul\x00Name", PluralName: "Nuls",
			Instruction: "Bad\x00instr",
			Fields: []schema.FieldDefinition{
				{
					Key: "title", Label: "Title\x00", Type: schema.FieldTypeString,
					DefaultValue: "bad\x00default",
				},
				{
					Key: "meta", Label: "Meta", Type: schema.FieldTypeJSON,
					Constraints: schema.FieldConstraints{JSONSchema: json.RawMessage(`{"type":"object","title":"bad\u0000title"}`)},
				},
			},
		}
		issues := schema.ValidatePostType(pt, nil)
		if !hasIssueCode(issues, "invalid_character") {
			t.Fatalf("expected invalid_character for NUL bytes in post type, got %+v", issues)
		}

		comp := schema.Component{
			Slug: "nul_comp", Label: "Comp\x00",
			Fields: []schema.FieldDefinition{{Key: "name", Label: "Name", Type: schema.FieldTypeString}},
		}
		if compIssues := schema.ValidateComponent(comp, nil); !hasIssueCode(compIssues, "invalid_character") {
			t.Fatalf("expected invalid_character for NUL bytes in component, got %+v", compIssues)
		}
	})

	t.Run("allowedSchemes rejects invalid and dangerous schemes", func(t *testing.T) {
		for _, bad := range []string{"javascript", "data", "vbscript", "123bad", "http://", ""} {
			pt := schema.PostType{
				Slug: "links", SingularName: "Link", PluralName: "Links",
				Fields: []schema.FieldDefinition{
					{Key: "href", Label: "Href", Type: schema.FieldTypeURL, Constraints: schema.FieldConstraints{AllowedSchemes: []string{bad}}},
				},
			}
			if issues := schema.ValidatePostType(pt, nil); !hasIssueCode(issues, "invalid_url_scheme") {
				t.Fatalf("scheme %q: expected invalid_url_scheme, got %+v", bad, issues)
			}
		}
		ptOK := schema.PostType{
			Slug: "links", SingularName: "Link", PluralName: "Links",
			Fields: []schema.FieldDefinition{
				{Key: "href", Label: "Href", Type: schema.FieldTypeURL, Constraints: schema.FieldConstraints{AllowedSchemes: []string{"https", "mailto", "custom+app"}}},
			},
		}
		if issues := schema.ValidatePostType(ptOK, nil); len(issues) != 0 {
			t.Fatalf("expected valid allowedSchemes to pass, got %+v", issues)
		}
	})

	t.Run("defaultValue validated for type, constraints, and prototype pollution", func(t *testing.T) {
		ptBad := schema.PostType{
			Slug: "defs", SingularName: "Def", PluralName: "Defs",
			Fields: []schema.FieldDefinition{
				{Key: "count", Label: "Count", Type: schema.FieldTypeNumber, DefaultValue: "not-a-num"},
				{Key: "status", Label: "Status", Type: schema.FieldTypeSelect, DefaultValue: "unknown", Constraints: schema.FieldConstraints{Options: []schema.SelectOption{{Value: "open", Label: "Open"}}}},
				{Key: "extra", Label: "Extra", Type: schema.FieldTypeJSON, DefaultValue: map[string]any{"nested": map[string]any{"__proto__": true}}},
			},
		}
		issues := schema.ValidatePostType(ptBad, nil)
		if !hasIssueCode(issues, "invalid_default_value") || !hasIssueCode(issues, "forbidden_key") {
			t.Fatalf("expected invalid_default_value and forbidden_key, got %+v", issues)
		}
	})

	t.Run("drift classifies trim, replacedBy, defaultValue, and optional requiredOn accurately", func(t *testing.T) {
		oldPT := schema.PostType{
			Slug: "articles",
			Fields: []schema.FieldDefinition{
				{Key: "title", Type: schema.FieldTypeString, Required: true, DefaultValue: "Untitled", Constraints: schema.FieldConstraints{Trim: false}},
				{Key: "opt", Type: schema.FieldTypeString, Required: false, RequiredOn: schema.RequiredOnPublish},
				{Key: "legacy", Type: schema.FieldTypeString, Deprecated: true},
				{Key: "modern", Type: schema.FieldTypeString},
			},
		}
		// Optional field changing requiredOn publish -> draft must NOT be breaking.
		optReqOnPT := schema.PostType{
			Slug: "articles",
			Fields: []schema.FieldDefinition{
				{Key: "title", Type: schema.FieldTypeString, Required: true, DefaultValue: "Untitled", Constraints: schema.FieldConstraints{Trim: false}},
				{Key: "opt", Type: schema.FieldTypeString, Required: false, RequiredOn: schema.RequiredOnDraft},
				{Key: "legacy", Type: schema.FieldTypeString, Deprecated: true, ReplacedBy: "modern"},
				{Key: "modern", Type: schema.FieldTypeString},
			},
		}
		r1 := schema.ClassifyPostTypeDrift(oldPT, optReqOnPT, nil, nil)
		if r1.Breaking {
			t.Fatalf("expected non-breaking drift for optional requiredOn & replacedBy, got %+v", r1)
		}
		if len(r1.NonBreakingChanges) < 2 {
			t.Fatalf("expected non-breaking changes for requiredOn & replacedBy, got %+v", r1)
		}

		// Enabling trim and removing defaultValue on required field MUST be breaking.
		breakingPT := schema.PostType{
			Slug: "articles",
			Fields: []schema.FieldDefinition{
				{Key: "title", Type: schema.FieldTypeString, Required: true, DefaultValue: nil, Constraints: schema.FieldConstraints{Trim: true}},
				{Key: "opt", Type: schema.FieldTypeString, Required: false, RequiredOn: schema.RequiredOnPublish},
				{Key: "legacy", Type: schema.FieldTypeString, Deprecated: true},
				{Key: "modern", Type: schema.FieldTypeString},
			},
		}
		r2 := schema.ClassifyPostTypeDrift(oldPT, breakingPT, nil, nil)
		if !r2.Breaking {
			t.Fatalf("expected breaking drift when trim enabled and required defaultValue removed, got %+v", r2)
		}
		hasTrim, hasDefaultRemoved := false, false
		for _, bc := range r2.BreakingChanges {
			if bc.Kind == "trim_enabled" {
				hasTrim = true
			}
			if bc.Kind == "default_value_removed" {
				hasDefaultRemoved = true
			}
		}
		if !hasTrim || !hasDefaultRemoved {
			t.Fatalf("expected trim_enabled and default_value_removed breaking changes, got %+v", r2.BreakingChanges)
		}
	})
}
