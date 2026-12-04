package validate

import (
	"math"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestGolden_HTML5AndCMSBlockEdgeCases(t *testing.T) {
	placeholderCases := []struct {
		name string
		html string
	}{
		{"empty_href", `<p><a href="">Empty</a></p>`},
		{"bare_hash", `<p><a href="#">Hash</a></p>`},
		{"literal_URL", `<p><a href="URL">URL</a></p>`},
		{"literal_TBD", `<p><a href="TBD">TBD</a></p>`},
		{"literal_TODO", `<p><a href="TODO">TODO</a></p>`},
		{"bracket_insert_link", `<p><a href="[insert link]">Insert</a></p>`},
		{"bracket_link", `<p><a href="[link]">Link</a></p>`},
		{"https_example_com", `<p><a href="https://example.com/a">ExCom</a></p>`},
		{"http_example_com", `<p><a href="http://example.com">HttpExCom</a></p>`},
		{"https_example_org", `<p><a href="https://example.org/b">ExOrg</a></p>`},
		{"https_placeholder_host", `<p><a href="https://placeholder.example.net/x">Placeholder</a></p>`},
		{"template_braces_href", `<p><a href="https://overtcms.dev/{{slug}}">Template</a></p>`},
	}
	for _, tc := range placeholderCases {
		t.Run("placeholder/"+tc.name, func(t *testing.T) {
			_, issues := CanonicalizeHTML(tc.html, HTMLOptions{FieldPath: "body", FieldLabel: "Body"})
			if !hasIssueCode(issues, "placeholder_link_detected") {
				t.Fatalf("expected placeholder_link_detected for %s, got %+v", tc.html, issues)
			}
		})
	}

	t.Run("html_comment_strict_rejected_and_sanitize_stripped", func(t *testing.T) {
		raw := `<p>Hi</p><!-- secret comment -->`
		_, strictIss := CanonicalizeHTML(raw, HTMLOptions{FieldPath: "body", Constraints: schema.FieldConstraints{Strictness: schema.StrictnessStrict}})
		if !hasIssueCode(strictIss, "disallowed_html_comment") {
			t.Fatalf("expected disallowed_html_comment, got %+v", strictIss)
		}
		res, sanIss := CanonicalizeHTML(raw, HTMLOptions{FieldPath: "body", Constraints: schema.FieldConstraints{Strictness: schema.StrictnessSanitize}})
		if len(sanIss) != 0 || strings.Contains(res.CanonicalHTML, "secret") || len(res.Warnings) == 0 {
			t.Fatalf("expected comment stripped with warning, got res=%+v iss=%+v", res, sanIss)
		}
	})

	t.Run("sanitize_unwraps_div_and_span_preserving_text", func(t *testing.T) {
		res, iss := CanonicalizeHTML(`<div><span>Hello <strong>world</strong></span></div>`, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{Strictness: schema.StrictnessSanitize},
		})
		if len(iss) != 0 {
			t.Fatalf("expected no issues, got %+v", iss)
		}
		if res.CanonicalHTML != `Hello <strong>world</strong>` {
			t.Fatalf("got %q, want %q", res.CanonicalHTML, `Hello <strong>world</strong>`)
		}
		if len(res.Warnings) < 2 {
			t.Fatalf("expected warnings for stripped div and span, got %+v", res.Warnings)
		}
	})

	t.Run("source_outside_media_rejected", func(t *testing.T) {
		_, iss := CanonicalizeHTML(`<source src="/a.mp3" type="audio/mpeg">`, HTMLOptions{FieldPath: "body"})
		if !hasIssueCode(iss, "disallowed_html_tag") {
			t.Fatalf("expected disallowed_html_tag, got %+v", iss)
		}
	})

	t.Run("invalid_table_and_list_and_img_attributes", func(t *testing.T) {
		cases := []struct {
			name string
			html string
			opts HTMLOptions
		}{
			{"th_colspan_zero", `<table><tr><th colspan="0">H</th></tr></table>`, HTMLOptions{FieldPath: "body"}},
			{"th_bad_scope", `<table><tr><th scope="invalid">H</th></tr></table>`, HTMLOptions{FieldPath: "body"}},
			{"td_rowspan_alpha", `<table><tr><td rowspan="abc">D</td></tr></table>`, HTMLOptions{FieldPath: "body"}},
			{"ol_start_alpha", `<ol start="two"><li>A</li></ol>`, HTMLOptions{FieldPath: "body"}},
			{"img_width_negative", `<img src="/a.png" width="-10">`, HTMLOptions{FieldPath: "body"}},
			{"li_data_checked_invalid", `<ul data-checklist="true"><li data-checked="yes">A</li></ul>`, HTMLOptions{
				FieldPath: "body", Constraints: schema.FieldConstraints{AllowChecklists: schema.BoolPtr(true)},
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, iss := CanonicalizeHTML(tc.html, tc.opts)
				if !hasIssueCode(iss, "disallowed_html_attribute") {
					t.Fatalf("expected disallowed_html_attribute, got %+v", iss)
				}
			})
		}
	})

	t.Run("cms_block_edge_cases", func(t *testing.T) {
		optComp := schema.Component{
			Slug:       "note",
			Label:      "Note",
			AIWritable: schema.BoolPtr(true),
			Fields: []schema.FieldDefinition{
				{Key: "text", Label: "Text", Type: schema.FieldTypeString, DefaultValue: "Default note"},
				{Key: "clip", Label: "Clip", Type: schema.FieldTypeVideo},
			},
		}
		comps := map[string]schema.Component{"note": optComp}
		opts := HTMLOptions{
			FieldPath:   "body",
			FieldLabel:  "Body",
			Constraints: schema.FieldConstraints{AllowedComponents: []string{"note"}},
			Components:  comps,
		}

		t.Run("missing_type", func(t *testing.T) {
			_, iss := CanonicalizeHTML(`<cms-block data-props='{}'></cms-block>`, opts)
			if !hasIssueCode(iss, "cms_block_missing_type") {
				t.Fatalf("expected cms_block_missing_type, got %+v", iss)
			}
		})

		t.Run("malformed_json_props", func(t *testing.T) {
			_, iss := CanonicalizeHTML(`<cms-block type="note" data-props='{bad'></cms-block>`, opts)
			if !hasIssueCode(iss, "cms_block_invalid_props") {
				t.Fatalf("expected cms_block_invalid_props, got %+v", iss)
			}
		})

		t.Run("array_json_props_rejected", func(t *testing.T) {
			_, iss := CanonicalizeHTML(`<cms-block type="note" data-props='[1,2]'></cms-block>`, opts)
			if !hasIssueCode(iss, "cms_block_invalid_props") {
				t.Fatalf("expected cms_block_invalid_props for JSON array, got %+v", iss)
			}
		})

		t.Run("omitted_props_applies_defaults", func(t *testing.T) {
			res, iss := CanonicalizeHTML(`<cms-block type="note"></cms-block>`, opts)
			if len(iss) != 0 {
				t.Fatalf("expected omitted data-props valid, got %+v", iss)
			}
			if !strings.Contains(res.CanonicalHTML, "Default note") {
				t.Fatalf("expected default applied in canonical data-props: %s", res.CanonicalHTML)
			}
		})

		t.Run("prototype_pollution_in_cms_block_props", func(t *testing.T) {
			_, iss := CanonicalizeHTML(`<cms-block type="note" data-props='{"__proto__":{"x":1}}'></cms-block>`, opts)
			if !hasIssueCode(iss, "forbidden_key") {
				t.Fatalf("expected forbidden_key inside cms-block data-props, got %+v", iss)
			}
		})

		t.Run("extra_event_attr_on_cms_block_rejected", func(t *testing.T) {
			_, iss := CanonicalizeHTML(`<cms-block type="note" onclick="alert(1)" data-props='{}'></cms-block>`, opts)
			if !hasIssueCode(iss, "disallowed_html_attribute") {
				t.Fatalf("expected disallowed_html_attribute, got %+v", iss)
			}
		})

		t.Run("multiple_cms_blocks_indexed_and_video_poster_extracted", func(t *testing.T) {
			raw := `<cms-block type="note" data-props='{"text":"First","clip":{"assetId":"vid-1","posterAssetId":"img-p1"}}'></cms-block>` +
				`<cms-block type="note" data-props='{"text":123}'></cms-block>`
			res, iss := CanonicalizeHTML(raw, opts)
			inv := findIssueByCode(iss, "invalid_type")
			if inv == nil || inv.Field != "body.cmsBlock[1].note.text" {
				t.Fatalf("expected second block indexed path body.cmsBlock[1].note.text, got %+v", iss)
			}
			if len(res.ExtractedAssetIDs) != 2 || res.ExtractedAssetIDs[0] != "vid-1" || res.ExtractedAssetIDs[1] != "img-p1" {
				t.Errorf("expected vid-1 and img-p1 extracted, got %v", res.ExtractedAssetIDs)
			}
		})
	})
}

func TestGolden_FieldPrimitiveEdgeCases(t *testing.T) {
	t.Run("string_combining_accent_grapheme_vs_utf16", func(t *testing.T) {
		decomposed := "e\u0301" // 1 grapheme, 2 UTF-16 code units
		ptG := singleFieldPostType(schema.FieldDefinition{
			Key: "s", Label: "S", Type: schema.FieldTypeString,
			Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(1), LengthUnit: schema.LengthUnitGraphemes},
		})
		if _, iss := ValidateEntry(map[string]any{"s": decomposed}, EntryValidationOptions{PostType: ptG}); len(iss) != 0 {
			t.Fatalf("expected 1 grapheme valid, got %+v", iss)
		}
		ptU := singleFieldPostType(schema.FieldDefinition{
			Key: "s", Label: "S", Type: schema.FieldTypeString,
			Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(1), LengthUnit: schema.LengthUnitUTF16},
		})
		if _, iss := ValidateEntry(map[string]any{"s": decomposed}, EntryValidationOptions{PostType: ptU}); !hasIssueCode(iss, "max_length") {
			t.Fatalf("expected max_length in utf16, got %+v", iss)
		}
	})

	invalidEmails := []string{"user@localhost", "user@.com", "user@foo..bar", "user@-a.com", "a@b.c", " user@overtcms.dev"}
	for _, em := range invalidEmails {
		t.Run("invalid_email/"+em, func(t *testing.T) {
			pt := singleFieldPostType(schema.FieldDefinition{
				Key: "email", Label: "Email", Type: schema.FieldTypeString,
				Constraints: schema.FieldConstraints{Format: schema.StringFormatEmail},
			})
			if _, iss := ValidateEntry(map[string]any{"email": em}, EntryValidationOptions{PostType: pt}); !hasIssueCode(iss, "invalid_email") {
				t.Fatalf("expected invalid_email for %q, got %+v", em, iss)
			}
		})
	}

	validColors := []string{"#fff", "#ffff", "#1a2b3c", "#1a2b3c80", "rgba(255, 0, 128, 0.5)", "hsla(120, 100%, 50%, 50%)"}
	for _, col := range validColors {
		t.Run("valid_color/"+col, func(t *testing.T) {
			pt := singleFieldPostType(schema.FieldDefinition{
				Key: "color", Label: "Color", Type: schema.FieldTypeString,
				Constraints: schema.FieldConstraints{Format: schema.StringFormatColor},
			})
			if _, iss := ValidateEntry(map[string]any{"color": col}, EntryValidationOptions{PostType: pt}); len(iss) != 0 {
				t.Fatalf("expected valid color %q, got %+v", col, iss)
			}
		})
	}

	invalidColors := []string{"red", "#12345", "rgb(256,0,0)", "rgba(0,0,0,1.5)", "hsl(100,150%,50%)"}
	for _, col := range invalidColors {
		t.Run("invalid_color/"+col, func(t *testing.T) {
			pt := singleFieldPostType(schema.FieldDefinition{
				Key: "color", Label: "Color", Type: schema.FieldTypeString,
				Constraints: schema.FieldConstraints{Format: schema.StringFormatColor},
			})
			if _, iss := ValidateEntry(map[string]any{"color": col}, EntryValidationOptions{PostType: pt}); !hasIssueCode(iss, "invalid_color") {
				t.Fatalf("expected invalid_color for %q, got %+v", col, iss)
			}
		})
	}

	t.Run("text_crlf_normalization_and_comment_blocked", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "bio", Label: "Bio", Type: schema.FieldTypeText,
			Constraints: schema.FieldConstraints{MaxLines: schema.IntPtr(2), DisallowHTML: true},
		})
		res, iss := ValidateEntry(map[string]any{"bio": "Line1\r\nLine2"}, EntryValidationOptions{PostType: pt})
		if len(iss) != 0 || res.NormalizedData["bio"] != "Line1\nLine2" {
			t.Fatalf("expected CRLF normalized, got res=%+v iss=%+v", res, iss)
		}
		if _, bad := ValidateEntry(map[string]any{"bio": "ok <!-- comment -->"}, EntryValidationOptions{PostType: pt}); !hasIssueCode(bad, "html_not_allowed") {
			t.Fatalf("expected html_not_allowed for HTML comment, got %+v", bad)
		}
	})

	t.Run("slug_edge_cases", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug})
		for _, bad := range []string{"-leading", "trailing-", "double--dash", "UpperCase"} {
			if _, iss := ValidateEntry(map[string]any{"slug": bad}, EntryValidationOptions{PostType: pt}); !hasIssueCode(iss, "invalid_slug") {
				t.Errorf("expected invalid_slug for %q, got %+v", bad, iss)
			}
		}
		ptCustom := singleFieldPostType(schema.FieldDefinition{
			Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug,
			Constraints: schema.FieldConstraints{Pattern: `^v[0-9]+_[a-z]+$`},
		})
		if _, iss := ValidateEntry(map[string]any{"slug": "v2_beta"}, EntryValidationOptions{PostType: ptCustom}); len(iss) != 0 {
			t.Fatalf("expected custom slug pattern accepted, got %+v", iss)
		}
	})

	t.Run("number_step_relative_to_min_and_zero_valid", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "qty", Label: "Qty", Type: schema.FieldTypeNumber,
			Constraints: schema.FieldConstraints{Min: schema.Float64Ptr(1), Step: schema.Float64Ptr(2), Precision: schema.IntPtr(0)},
		})
		if _, iss := ValidateEntry(map[string]any{"qty": 5}, EntryValidationOptions{PostType: pt}); len(iss) != 0 {
			t.Fatalf("expected 5 valid for min=1, step=2, got %+v", iss)
		}
		if _, iss := ValidateEntry(map[string]any{"qty": 4}, EntryValidationOptions{PostType: pt}); !hasIssueCode(iss, "invalid_step") {
			t.Fatalf("expected invalid_step for 4 with min=1, step=2, got %+v", iss)
		}
		ptZero := singleFieldPostType(schema.FieldDefinition{Key: "n", Label: "N", Type: schema.FieldTypeNumber, Required: true})
		if _, iss := ValidateEntry(map[string]any{"n": 0}, EntryValidationOptions{PostType: ptZero}); len(iss) != 0 {
			t.Fatalf("expected positive 0 valid, got %+v", iss)
		}
	})

	t.Run("date_leap_year_and_datetime_offset_comparison", func(t *testing.T) {
		ptDate := singleFieldPostType(schema.FieldDefinition{Key: "d", Label: "D", Type: schema.FieldTypeDate})
		if _, iss := ValidateEntry(map[string]any{"d": "2024-02-29"}, EntryValidationOptions{PostType: ptDate}); len(iss) != 0 {
			t.Fatalf("expected 2024-02-29 valid, got %+v", iss)
		}
		if _, iss := ValidateEntry(map[string]any{"d": "2025-02-29"}, EntryValidationOptions{PostType: ptDate}); !hasIssueCode(iss, "invalid_date") {
			t.Fatalf("expected 2025-02-29 invalid, got %+v", iss)
		}

		ptDT := singleFieldPostType(schema.FieldDefinition{
			Key: "dt", Label: "DT", Type: schema.FieldTypeDateTime,
			Constraints: schema.FieldConstraints{MinDateTime: "2026-06-15T12:00:00Z"},
		})
		// 13:00+02:00 == 11:00Z which is BEFORE 12:00Z!
		if _, iss := ValidateEntry(map[string]any{"dt": "2026-06-15T13:00:00+02:00"}, EntryValidationOptions{PostType: ptDT}); !hasIssueCode(iss, "min_datetime") {
			t.Fatalf("expected min_datetime across timezone offset, got %+v", iss)
		}
		res, iss := ValidateEntry(map[string]any{"dt": "2026-06-15T08:00:00.250-05:00"}, EntryValidationOptions{PostType: ptDT})
		if len(iss) != 0 || res.NormalizedData["dt"] != "2026-06-15T13:00:00.25Z" {
			t.Fatalf("expected fractional UTC normalization, got res=%+v iss=%+v", res, iss)
		}
	})

	t.Run("time_maxTime_and_url_allowRelative_false", func(t *testing.T) {
		ptTime := singleFieldPostType(schema.FieldDefinition{
			Key: "t", Label: "T", Type: schema.FieldTypeTime,
			Constraints: schema.FieldConstraints{MaxTime: "17:00"},
		})
		if _, iss := ValidateEntry(map[string]any{"t": "17:00:01"}, EntryValidationOptions{PostType: ptTime}); !hasIssueCode(iss, "max_time") {
			t.Fatalf("expected max_time, got %+v", iss)
		}

		ptURL := singleFieldPostType(schema.FieldDefinition{
			Key: "u", Label: "U", Type: schema.FieldTypeURL,
			Constraints: schema.FieldConstraints{AllowRelative: false},
		})
		if _, iss := ValidateEntry(map[string]any{"u": "/relative"}, EntryValidationOptions{PostType: ptURL}); !hasIssueCode(iss, "invalid_url") {
			t.Fatalf("expected invalid_url when allowRelative=false, got %+v", iss)
		}
	})

	t.Run("select_allowCustom_and_reference_custom_searchEndpoint", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "items",
			Fields: []schema.FieldDefinition{
				{Key: "tag", Label: "Tag", Type: schema.FieldTypeSelect, Constraints: schema.FieldConstraints{AllowCustom: true}},
				{
					Key: "owner", Label: "Owner", Type: schema.FieldTypeReference,
					SearchEndpoint: "/custom/owners/search",
					Constraints:    schema.FieldConstraints{Targets: []string{"users"}, Multiple: true, MaxItems: schema.IntPtr(1)},
				},
			},
		}
		if _, iss := ValidateEntry(map[string]any{"tag": "any-custom", "owner": []any{"u1"}}, EntryValidationOptions{PostType: pt}); len(iss) != 0 {
			t.Fatalf("expected valid custom select and ref, got %+v", iss)
		}
		_, iss := ValidateEntry(map[string]any{"owner": []any{"u1", ""}}, EntryValidationOptions{PostType: pt})
		maxIss := findIssueByCode(iss, "max_items")
		invIss := findIssueByCode(iss, "invalid_reference")
		if maxIss == nil || maxIss.SearchEndpoint != "/custom/owners/search" || invIss == nil || invIss.SearchEndpoint != "/custom/owners/search" {
			t.Fatalf("expected custom SearchEndpoint echoed on all ref issues, got %+v", iss)
		}
	})

	t.Run("image_requireAlt_false_and_media_unknown_keys", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "assets",
			Fields: []schema.FieldDefinition{
				{Key: "decorative", Label: "Decorative", Type: schema.FieldTypeImage, Constraints: schema.FieldConstraints{RequireAlt: schema.BoolPtr(false)}},
				{Key: "audio", Label: "Audio", Type: schema.FieldTypeAudio},
				{Key: "video", Label: "Video", Type: schema.FieldTypeVideo},
				{Key: "doc", Label: "Doc", Type: schema.FieldTypeFile},
			},
		}
		if _, iss := ValidateEntry(map[string]any{"decorative": map[string]any{"assetId": "a1"}}, EntryValidationOptions{PostType: pt, Mode: ModePublish}); len(iss) != 0 {
			t.Fatalf("expected requireAlt=false to allow empty alt on publish, got %+v", iss)
		}
		_, bad := ValidateEntry(map[string]any{
			"audio": map[string]any{"durationMs": -5, "extra": true},
			"video": map[string]any{"assetId": "v1", "posterAssetId": ""},
			"doc":   map[string]any{"title": "No Asset"},
		}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(bad, "required") || !hasIssueCode(bad, "invalid_duration") || !hasIssueCode(bad, "unknown_field") || !hasIssueCode(bad, "invalid_media_asset") {
			t.Fatalf("expected media validation issues, got %+v", bad)
		}
	})

	t.Run("list_object_uniqueItems_and_nested_list_and_componentRef", func(t *testing.T) {
		cardComp := schema.Component{
			Slug:       "card",
			Label:      "Card",
			AIWritable: schema.BoolPtr(false),
			Fields: []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			},
		}
		pt := schema.PostType{
			Slug: "grids",
			Fields: []schema.FieldDefinition{
				{
					Key: "pairs", Label: "Pairs", Type: schema.FieldTypeList,
					Constraints: schema.FieldConstraints{
						UniqueItems: true,
						MinItems:    schema.IntPtr(1),
						MaxItems:    schema.IntPtr(3),
						Of: &schema.ListItemSpec{
							Fields: []schema.FieldDefinition{
								{Key: "a", Label: "A", Type: schema.FieldTypeString},
								{Key: "b", Label: "B", Type: schema.FieldTypeNumber},
							},
						},
					},
				},
				{
					Key: "cards", Label: "Cards", Type: schema.FieldTypeList,
					Constraints: schema.FieldConstraints{Of: &schema.ListItemSpec{ComponentRef: "card"}},
				},
				{
					Key: "matrix", Label: "Matrix", Type: schema.FieldTypeList,
					Constraints: schema.FieldConstraints{
						Of: &schema.ListItemSpec{
							Type: schema.FieldTypeList,
							Constraints: &schema.FieldConstraints{
								Of: &schema.ListItemSpec{Type: schema.FieldTypeNumber, Constraints: &schema.FieldConstraints{Integer: true}},
							},
						},
					},
				},
			},
		}
		_, iss := ValidateEntry(map[string]any{
			"pairs":  []any{map[string]any{"a": "x", "b": 1}, map[string]any{"b": 1, "a": "x"}},
			"cards":  []any{map[string]any{"title": "T"}},
			"matrix": []any{[]any{1, 2.5}},
		}, EntryValidationOptions{PostType: pt, Components: map[string]schema.Component{"card": cardComp}, ActorKind: domain.ActorKindAPIKey})
		if !hasIssueCode(iss, "duplicate_list_item") || !hasIssueCode(iss, "component_not_ai_writable") || !hasIssueCode(iss, "integer_required") {
			t.Fatalf("expected duplicate_list_item, component_not_ai_writable, integer_required, got %+v", iss)
		}
	})

	t.Run("json_rejects_nan_and_accepts_array", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{Key: "cfg", Label: "Cfg", Type: schema.FieldTypeJSON})
		if _, iss := ValidateEntry(map[string]any{"cfg": []any{1, "two", true}}, EntryValidationOptions{PostType: pt}); len(iss) != 0 {
			t.Fatalf("expected JSON array valid, got %+v", iss)
		}
		if _, iss := ValidateEntry(map[string]any{"cfg": map[string]any{"bad": math.NaN()}}, EntryValidationOptions{PostType: pt}); !hasIssueCode(iss, "invalid_json") {
			t.Fatalf("expected invalid_json for NaN, got %+v", iss)
		}
	})

	t.Run("merge_patch_immutability_defaults_writable_false_and_sanitize_warnings", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "docs",
			Fields: []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
				{Key: "badge", Label: "Badge", Type: schema.FieldTypeString, DefaultValue: "beta"},
				{Key: "nonWritable", Label: "Non Writable", Type: schema.FieldTypeString, Writable: schema.BoolPtr(false)},
				{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{Strictness: schema.StrictnessSanitize}},
			},
		}
		orig := map[string]any{
			"title":       "Doc",
			"badge":       "beta",
			"nonWritable": "sys",
			"body":        "<p>Start</p>",
		}

		// Clearing a field with a default value keeps it cleared (does not re-fill default).
		res, iss := MergePatchData(MergePatchOptions{
			Existing:    orig,
			ClearFields: []string{"badge"},
			BodyPatches: map[string][]BodyPatch{
				"body": {{Op: PatchOpAppendAfter, AnchorHTML: "<p>Start</p>", InsertHTML: `<script>bad()</script><p>End</p>`}},
			},
			PostType:  pt,
			Mode:      ModePublish,
			ActorKind: domain.ActorKindUser,
		})
		if len(iss) != 0 {
			t.Fatalf("expected clean merge, got %+v", iss)
		}
		if _, exists := res.NormalizedData["badge"]; exists {
			t.Errorf("cleared field with defaultValue was unexpectedly restored: %+v", res.NormalizedData)
		}
		if orig["badge"] != "beta" || orig["body"] != "<p>Start</p>" {
			t.Errorf("caller Existing map was mutated: %+v", orig)
		}
		if len(res.Warnings) == 0 {
			t.Errorf("expected bodyPatch sanitize warnings preserved in ValidationResult.Warnings")
		}

		// writable=false blocks PATCH even when ReadOnly is false.
		_, wIss := MergePatchData(MergePatchOptions{
			Existing:  orig,
			Patch:     map[string]any{"nonWritable": "override"},
			PostType:  pt,
			ActorKind: domain.ActorKindUser,
		})
		if !hasIssueCode(wIss, "field_read_only") {
			t.Fatalf("expected field_read_only for writable=false, got %+v", wIss)
		}

		// Prototype pollution inside PATCH rejected.
		_, pIss := MergePatchData(MergePatchOptions{
			Existing:    orig,
			Patch:       map[string]any{"__proto__": map[string]any{"x": 1}},
			ClearFields: []string{"constructor"},
			PostType:    pt,
		})
		if !hasIssueCode(pIss, "forbidden_key") {
			t.Fatalf("expected forbidden_key, got %+v", pIss)
		}
	})
}
