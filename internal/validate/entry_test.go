package validate

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func singleFieldPostType(f schema.FieldDefinition) schema.PostType {
	return schema.PostType{
		Slug:   "articles",
		Fields: []schema.FieldDefinition{f},
	}
}

func TestValidateEntry_All19Primitives(t *testing.T) {
	// 1. string: trim, control chars, grapheme vs utf16, email, color, pattern
	t.Run("string/graphemes_vs_utf16_emoji", func(t *testing.T) {
		// Family emoji with ZWJ: 1 grapheme cluster, 11 UTF-16 code units.
		familyEmoji := "👨‍👩‍👧‍👦"

		ptGrapheme := singleFieldPostType(schema.FieldDefinition{
			Key: "icon", Label: "Icon", Type: schema.FieldTypeString,
			Instruction: "Single emoji only",
			Constraints: schema.FieldConstraints{
				MinLength:  schema.IntPtr(1),
				MaxLength:  schema.IntPtr(1),
				LengthUnit: schema.LengthUnitGraphemes,
			},
		})
		res, issues := ValidateEntry(map[string]any{"icon": familyEmoji}, EntryValidationOptions{PostType: ptGrapheme})
		if len(issues) != 0 {
			t.Fatalf("expected 1 grapheme to pass maxLength=1, got %+v", issues)
		}
		if res.NormalizedData["icon"] != familyEmoji {
			t.Fatalf("unexpected icon value: %v", res.NormalizedData["icon"])
		}

		ptUTF16 := singleFieldPostType(schema.FieldDefinition{
			Key: "icon", Label: "Icon", Type: schema.FieldTypeString,
			Instruction: "Max 10 UTF-16 units",
			Constraints: schema.FieldConstraints{
				MaxLength:  schema.IntPtr(10),
				LengthUnit: schema.LengthUnitUTF16,
			},
		})
		_, issues = ValidateEntry(map[string]any{"icon": familyEmoji}, EntryValidationOptions{PostType: ptUTF16})
		iss := findIssueByCode(issues, "max_length")
		if iss == nil {
			t.Fatalf("expected max_length for 11 UTF-16 units > 10, got %+v", issues)
		}
		if got, _ := iss.Constraint["actualLength"].(int); got != 11 {
			t.Errorf("expected actualLength=11 UTF-16 units, got %v", iss.Constraint["actualLength"])
		}
		if iss.Instruction != "Max 10 UTF-16 units" || iss.Label != "Icon" {
			t.Errorf("expected instruction/label echoed, got %+v", iss)
		}
	})

	t.Run("string/trim_and_control_char_stripping", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "title", Label: "Title", Type: schema.FieldTypeString,
			Constraints: schema.FieldConstraints{Trim: true, MinLength: schema.IntPtr(3)},
		})
		res, issues := ValidateEntry(map[string]any{"title": "  He\x00llo\x07  "}, EntryValidationOptions{PostType: pt})
		if len(issues) != 0 {
			t.Fatalf("expected valid trimmed string, got %+v", issues)
		}
		if res.NormalizedData["title"] != "Hello" {
			t.Fatalf("got %q, want Hello", res.NormalizedData["title"])
		}
	})

	t.Run("string/email_and_color_and_pattern", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "contacts",
			Fields: []schema.FieldDefinition{
				{Key: "email", Label: "Email", Type: schema.FieldTypeString, Constraints: schema.FieldConstraints{Format: schema.StringFormatEmail}},
				{Key: "hex3", Label: "Hex3", Type: schema.FieldTypeString, Constraints: schema.FieldConstraints{Format: schema.StringFormatColor}},
				{Key: "hex6", Label: "Hex6", Type: schema.FieldTypeString, Constraints: schema.FieldConstraints{Format: schema.StringFormatColor}},
				{Key: "hex8", Label: "Hex8", Type: schema.FieldTypeString, Constraints: schema.FieldConstraints{Format: schema.StringFormatColor}},
				{Key: "rgb", Label: "RGB", Type: schema.FieldTypeString, Constraints: schema.FieldConstraints{Format: schema.StringFormatColor}},
				{Key: "hsl", Label: "HSL", Type: schema.FieldTypeString, Constraints: schema.FieldConstraints{Format: schema.StringFormatColor}},
				{Key: "code", Label: "Code", Type: schema.FieldTypeString, Constraints: schema.FieldConstraints{Pattern: `^[A-Z]{2}-[0-9]{3}$`}},
			},
		}
		_, issues := ValidateEntry(map[string]any{
			"email": "editor@overtcms.dev",
			"hex3":  "#f0a",
			"hex6":  "#112233",
			"hex8":  "#112233cc",
			"rgb":   "rgb(255, 128, 0)",
			"hsl":   "hsl(210, 50%, 40%)",
			"code":  "US-042",
		}, EntryValidationOptions{PostType: pt})
		if len(issues) != 0 {
			t.Fatalf("expected all valid string formats, got %+v", issues)
		}

		_, badIssues := ValidateEntry(map[string]any{
			"email": "Bob <bob@overtcms.dev>",
			"hex3":  "#12",
			"rgb":   "rgb(300, 0, 0)",
			"hsl":   "hsl(400, 50%, 50%)",
			"code":  "bad",
		}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(badIssues, "invalid_email") || !hasIssueCode(badIssues, "invalid_color") || !hasIssueCode(badIssues, "pattern_mismatch") {
			t.Fatalf("expected invalid_email, invalid_color, pattern_mismatch, got %+v", badIssues)
		}
	})

	// 2. text: maxLines, disallowHtml
	t.Run("text/maxLines_and_disallowHtml", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "summary", Label: "Summary", Type: schema.FieldTypeText,
			Constraints: schema.FieldConstraints{MaxLines: schema.IntPtr(2), DisallowHTML: true},
		})
		_, issues := ValidateEntry(map[string]any{"summary": "Line 1 (a < b && c > d)\nLine 2"}, EntryValidationOptions{PostType: pt})
		if len(issues) != 0 {
			t.Fatalf("expected valid 2-line text with math comparisons, got %+v", issues)
		}
		_, badIssues := ValidateEntry(map[string]any{"summary": "Line 1\n<b>Bold</b>\nLine 3"}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(badIssues, "max_lines") || !hasIssueCode(badIssues, "html_not_allowed") {
			t.Fatalf("expected max_lines and html_not_allowed, got %+v", badIssues)
		}
	})

	// 3. slug
	t.Run("slug/valid_and_invalid", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug,
			Constraints: schema.FieldConstraints{MinLength: schema.IntPtr(3), MaxLength: schema.IntPtr(32)},
		})
		_, issues := ValidateEntry(map[string]any{"slug": "hello-world-2026"}, EntryValidationOptions{PostType: pt})
		if len(issues) != 0 {
			t.Fatalf("expected valid slug, got %+v", issues)
		}
		_, bad := ValidateEntry(map[string]any{"slug": "Bad_Slug!"}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(bad, "invalid_slug") {
			t.Fatalf("expected invalid_slug, got %+v", bad)
		}
	})

	// 4. rich_html (integration with entry validator)
	t.Run("rich_html/extracts_media_and_external_urls", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML,
		})
		res, issues := ValidateEntry(map[string]any{
			"body": `<p>Hello</p><img src="/media/1.png" data-asset-id="asset-1" alt="one"><img src="https://cdn.acme.dev/2.png" alt="two">`,
		}, EntryValidationOptions{PostType: pt})
		if len(issues) != 0 {
			t.Fatalf("expected valid rich_html, got %+v", issues)
		}
		if len(res.MediaRefs) != 1 || res.MediaRefs[0].AssetID != "asset-1" {
			t.Errorf("expected MediaRefs asset-1, got %+v", res.MediaRefs)
		}
		if len(res.ExternalImageURLs["body"]) != 1 || res.ExternalImageURLs["body"][0] != "https://cdn.acme.dev/2.png" {
			t.Errorf("expected ExternalImageURLs for body, got %+v", res.ExternalImageURLs)
		}
	})

	// 5. number: strict type, NaN, Inf, -0, unsafe ints, integer, min/max/step/precision
	t.Run("number/strict_and_edge_cases", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "price", Label: "Price", Type: schema.FieldTypeNumber,
			Constraints: schema.FieldConstraints{
				Min:       schema.Float64Ptr(0),
				Max:       schema.Float64Ptr(1000),
				Step:      schema.Float64Ptr(0.25),
				Precision: schema.IntPtr(2),
			},
		})
		_, issues := ValidateEntry(map[string]any{"price": 19.75}, EntryValidationOptions{PostType: pt})
		if len(issues) != 0 {
			t.Fatalf("expected valid number 19.75, got %+v", issues)
		}

		// Reject string and bool
		for _, bad := range []any{"19.75", true} {
			_, iss := ValidateEntry(map[string]any{"price": bad}, EntryValidationOptions{PostType: pt})
			if !hasIssueCode(iss, "invalid_type") {
				t.Errorf("expected invalid_type for %T, got %+v", bad, iss)
			}
		}

		// Reject NaN and Inf
		for _, bad := range []any{math.NaN(), math.Inf(1), math.Inf(-1)} {
			_, iss := ValidateEntry(map[string]any{"price": bad}, EntryValidationOptions{PostType: pt})
			if !hasIssueCode(iss, "invalid_number") {
				t.Errorf("expected invalid_number for %v, got %+v", bad, iss)
			}
		}

		// Reject -0 (both Go float64 -0.0, json.Unmarshal -0, and json.Number "-0")
		var decodedNegZero map[string]any
		if err := json.Unmarshal([]byte(`{"price": -0}`), &decodedNegZero); err != nil {
			t.Fatal(err)
		}
		for _, negZeroCase := range []map[string]any{
			{"price": math.Copysign(0, -1)},
			decodedNegZero,
			{"price": json.Number("-0")},
		} {
			_, iss := ValidateEntry(negZeroCase, EntryValidationOptions{PostType: pt})
			if !hasIssueCode(iss, "negative_zero_not_allowed") {
				t.Errorf("expected negative_zero_not_allowed for %+v, got %+v", negZeroCase, iss)
			}
		}

		// Reject unsafe integer |v| > 9007199254740991
		ptBig := singleFieldPostType(schema.FieldDefinition{
			Key: "n", Label: "N", Type: schema.FieldTypeNumber,
			Constraints: schema.FieldConstraints{Integer: true},
		})
		for _, unsafe := range []any{int64(9007199254740992), int64(-9007199254740993), float64(9007199254740992), json.Number("9007199254740993")} {
			_, iss := ValidateEntry(map[string]any{"n": unsafe}, EntryValidationOptions{PostType: ptBig})
			if !hasIssueCode(iss, "unsafe_number") {
				t.Errorf("expected unsafe_number for %v, got %+v", unsafe, iss)
			}
		}
		// Reject float when integer: true
		_, issInt := ValidateEntry(map[string]any{"n": 3.5}, EntryValidationOptions{PostType: ptBig})
		if !hasIssueCode(issInt, "integer_required") {
			t.Errorf("expected integer_required, got %+v", issInt)
		}
		// Reject precision & step & min/max violations
		_, issPrec := ValidateEntry(map[string]any{"price": 10.125}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(issPrec, "max_precision") || !hasIssueCode(issPrec, "invalid_step") {
			t.Errorf("expected max_precision and invalid_step, got %+v", issPrec)
		}
	})

	// 6. boolean
	t.Run("boolean/strict", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{Key: "featured", Label: "Featured", Type: schema.FieldTypeBoolean, Required: true})
		res, issues := ValidateEntry(map[string]any{"featured": false}, EntryValidationOptions{PostType: pt})
		if len(issues) != 0 || res.NormalizedData["featured"] != false {
			t.Fatalf("expected false boolean valid, got issues=%+v data=%+v", issues, res.NormalizedData)
		}
		_, bad := ValidateEntry(map[string]any{"featured": "true"}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(bad, "invalid_type") {
			t.Fatalf("expected invalid_type for string boolean, got %+v", bad)
		}
	})

	// 7. date
	t.Run("date/strict_and_bounds", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "eventDate", Label: "Event Date", Type: schema.FieldTypeDate,
			Constraints: schema.FieldConstraints{MinDate: "2026-01-01", MaxDate: "2026-12-31"},
		})
		_, issues := ValidateEntry(map[string]any{"eventDate": "2026-06-15"}, EntryValidationOptions{PostType: pt})
		if len(issues) != 0 {
			t.Fatalf("expected valid date, got %+v", issues)
		}
		for _, bad := range []string{"2026-2-5", "2026-02-30", "06/15/2026"} {
			_, iss := ValidateEntry(map[string]any{"eventDate": bad}, EntryValidationOptions{PostType: pt})
			if !hasIssueCode(iss, "invalid_date") {
				t.Errorf("expected invalid_date for %q, got %+v", bad, iss)
			}
		}
		_, issMin := ValidateEntry(map[string]any{"eventDate": "2025-12-31"}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(issMin, "min_date") {
			t.Errorf("expected min_date, got %+v", issMin)
		}
		_, issMax := ValidateEntry(map[string]any{"eventDate": "2027-01-01"}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(issMax, "max_date") {
			t.Errorf("expected max_date, got %+v", issMax)
		}
	})

	// 8. datetime: explicit timezone required, UTC normalized
	t.Run("datetime/timezone_required_and_utc_normalized", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "startsAt", Label: "Starts At", Type: schema.FieldTypeDateTime,
			Constraints: schema.FieldConstraints{MinDateTime: "2026-01-01T00:00:00Z", MaxDateTime: "2026-12-31T23:59:59Z"},
		})
		res, issues := ValidateEntry(map[string]any{"startsAt": "2026-06-15T14:30:00+02:00"}, EntryValidationOptions{PostType: pt})
		if len(issues) != 0 {
			t.Fatalf("expected valid datetime, got %+v", issues)
		}
		if res.NormalizedData["startsAt"] != "2026-06-15T12:30:00Z" {
			t.Fatalf("expected UTC normalization 2026-06-15T12:30:00Z, got %v", res.NormalizedData["startsAt"])
		}
		// Bare datetime without timezone MUST be rejected!
		_, bareIss := ValidateEntry(map[string]any{"startsAt": "2026-06-15T14:30:00"}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(bareIss, "invalid_datetime") {
			t.Fatalf("expected invalid_datetime for bare datetime without offset, got %+v", bareIss)
		}
	})

	// 9. time
	t.Run("time/strict_and_bounds", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "openAt", Label: "Opens At", Type: schema.FieldTypeTime,
			Constraints: schema.FieldConstraints{MinTime: "09:00", MaxTime: "18:00:00"},
		})
		for _, okVal := range []string{"09:00", "14:30:15"} {
			_, iss := ValidateEntry(map[string]any{"openAt": okVal}, EntryValidationOptions{PostType: pt})
			if len(iss) != 0 {
				t.Errorf("expected valid time %q, got %+v", okVal, iss)
			}
		}
		for _, badVal := range []string{"9:00", "24:00", "12:60", "12:30:99"} {
			_, iss := ValidateEntry(map[string]any{"openAt": badVal}, EntryValidationOptions{PostType: pt})
			if !hasIssueCode(iss, "invalid_time") {
				t.Errorf("expected invalid_time for %q, got %+v", badVal, iss)
			}
		}
		_, issMin := ValidateEntry(map[string]any{"openAt": "08:59"}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(issMin, "min_time") {
			t.Errorf("expected min_time, got %+v", issMin)
		}
	})

	// 10. url
	t.Run("url/schemes_hosts_relative_and_placeholders", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "homepage", Label: "Homepage", Type: schema.FieldTypeURL,
			Constraints: schema.FieldConstraints{AllowedHosts: []string{"overtcms.dev"}, AllowRelative: true},
		})
		for _, good := range []string{"https://overtcms.dev/docs", "/pricing"} {
			_, iss := ValidateEntry(map[string]any{"homepage": good}, EntryValidationOptions{PostType: pt})
			if len(iss) != 0 {
				t.Errorf("expected valid url %q, got %+v", good, iss)
			}
		}
		badCases := map[string]string{
			"javascript:alert(1)":          "unsafe_url",
			"data:text/html,hi":            "unsafe_url",
			"https://overtcms.dev/{slug}":  "invalid_url",
			"https://overtcms.dev/has sp":  "invalid_url",
			"https://example.com":          "placeholder_link_detected",
			"https://other.dev/page":       "disallowed_url_host",
			"ftp://overtcms.dev/file":      "disallowed_url_scheme",
			"//protocol-relative.dev/path": "invalid_url",
		}
		for rawURL, wantCode := range badCases {
			_, iss := ValidateEntry(map[string]any{"homepage": rawURL}, EntryValidationOptions{PostType: pt})
			if !hasIssueCode(iss, wantCode) {
				t.Errorf("url %q: expected %s, got %+v", rawURL, wantCode, iss)
			}
		}
	})

	// 11. select: case-sensitive single & multiple & allowCustom
	t.Run("select/case_sensitive_and_multiple", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "posts",
			Fields: []schema.FieldDefinition{
				{
					Key: "category", Label: "Category", Type: schema.FieldTypeSelect,
					Constraints: schema.FieldConstraints{Options: []schema.SelectOption{{Value: "Engineering", Label: "Engineering"}}},
				},
				{
					Key: "tags", Label: "Tags", Type: schema.FieldTypeSelect,
					Constraints: schema.FieldConstraints{
						Multiple: true, MinItems: schema.IntPtr(1), MaxItems: schema.IntPtr(2),
						Options: []schema.SelectOption{{Value: "go", Label: "Go"}, {Value: "cms", Label: "CMS"}},
					},
				},
			},
		}
		_, okIss := ValidateEntry(map[string]any{"category": "Engineering", "tags": []any{"go", "cms"}}, EntryValidationOptions{PostType: pt})
		if len(okIss) != 0 {
			t.Fatalf("expected valid select, got %+v", okIss)
		}
		_, caseIss := ValidateEntry(map[string]any{"category": "engineering", "tags": []any{"go", "cms", "extra"}}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(caseIss, "invalid_option") || !hasIssueCode(caseIss, "max_items") {
			t.Fatalf("expected case-sensitive invalid_option and max_items, got %+v", caseIss)
		}
	})

	// 12. reference: single & multiple, searchEndpoint on issues, References extraction
	t.Run("reference/extracts_and_emits_searchEndpoint", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "articles",
			Fields: []schema.FieldDefinition{
				{
					Key: "author", Label: "Author", Type: schema.FieldTypeReference, Required: true,
					Instruction: "Pick an author entry ID",
					Constraints: schema.FieldConstraints{Targets: []string{"authors"}, Integrity: schema.IntegrityStrong},
				},
				{
					Key: "related", Label: "Related", Type: schema.FieldTypeReference,
					Constraints: schema.FieldConstraints{Targets: []string{"articles"}, Multiple: true, MinItems: schema.IntPtr(1), Integrity: schema.IntegrityWeak},
				},
			},
		}
		res, okIss := ValidateEntry(map[string]any{"author": "auth-1", "related": []any{"art-2", "art-3"}}, EntryValidationOptions{PostType: pt})
		if len(okIss) != 0 {
			t.Fatalf("expected valid references, got %+v", okIss)
		}
		if len(res.References) != 3 {
			t.Fatalf("expected 3 extracted references, got %+v", res.References)
		}

		_, errIss := ValidateEntry(map[string]any{"related": []any{}}, EntryValidationOptions{PostType: pt, Mode: ModePublish})
		reqAuthor := findIssueByCode(errIss, "required")
		if reqAuthor == nil || reqAuthor.SearchEndpoint != "/agent/v1/collections/articles/fields/author/options" {
			t.Fatalf("expected author required issue with searchEndpoint, got %+v", errIss)
		}
		minRel := findIssueByCode(errIss, "min_items")
		if minRel == nil || minRel.SearchEndpoint != "/agent/v1/collections/articles/fields/related/options" {
			t.Fatalf("expected related min_items issue with searchEndpoint, got %+v", errIss)
		}
	})

	// 13-16. image, audio, video, file
	t.Run("media_fields/image_audio_video_file", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "media_post",
			Fields: []schema.FieldDefinition{
				{Key: "hero", Label: "Hero Image", Type: schema.FieldTypeImage, Instruction: "Descriptive alt text"},
				{Key: "podcast", Label: "Podcast", Type: schema.FieldTypeAudio, Constraints: schema.FieldConstraints{MaxDurationMs: schema.Int64Ptr(60000)}},
				{Key: "clip", Label: "Video Clip", Type: schema.FieldTypeVideo},
				{Key: "brochure", Label: "Brochure", Type: schema.FieldTypeFile},
			},
		}

		res, issues := ValidateEntry(map[string]any{
			"hero":     map[string]any{"assetId": "img-1", "alt": "Sunset", "focalPoint": map[string]any{"x": 0.5, "y": 0.25}},
			"podcast":  map[string]any{"assetId": "aud-1", "title": "Ep 1", "durationMs": 45000},
			"clip":     map[string]any{"assetId": "vid-1", "posterAssetId": "img-poster", "durationMs": 12000},
			"brochure": map[string]any{"assetId": "doc-1", "title": "Spec PDF"},
		}, EntryValidationOptions{PostType: pt, Mode: ModePublish})
		if len(issues) != 0 {
			t.Fatalf("expected valid media fields, got %+v", issues)
		}
		if len(res.MediaRefs) != 5 { // img-1, aud-1, vid-1, img-poster, doc-1
			t.Fatalf("expected 5 MediaRefs (including video posterAssetId), got %+v", res.MediaRefs)
		}

		// Image requireAlt: allowed empty in draft, enforced on publish with exact field/label/code!
		_, draftIss := ValidateEntry(map[string]any{"hero": map[string]any{"assetId": "img-1"}}, EntryValidationOptions{PostType: pt, Mode: ModeDraft})
		if len(draftIss) != 0 {
			t.Fatalf("expected missing alt allowed in draft mode, got %+v", draftIss)
		}
		_, pubIss := ValidateEntry(map[string]any{"hero": map[string]any{"assetId": "img-1"}}, EntryValidationOptions{PostType: pt, Mode: ModePublish})
		altIss := findIssueByCode(pubIss, "image_alt_required")
		if altIss == nil || altIss.Field != "hero.alt" || altIss.Label != "Hero Image (Alt text)" || altIss.Instruction != "Descriptive alt text" {
			t.Fatalf("unexpected image_alt_required issue: %+v", pubIss)
		}

		// Out-of-range focalPoint & maxDurationMs
		_, badMedia := ValidateEntry(map[string]any{
			"hero":    map[string]any{"assetId": "img-1", "alt": "ok", "focalPoint": map[string]any{"x": 1.5, "y": -0.1}},
			"podcast": map[string]any{"assetId": "aud-1", "durationMs": 90000},
		}, EntryValidationOptions{PostType: pt, Mode: ModePublish})
		if !hasIssueCode(badMedia, "invalid_focal_point") || !hasIssueCode(badMedia, "max_duration") {
			t.Fatalf("expected invalid_focal_point and max_duration, got %+v", badMedia)
		}
	})

	// 17. object (inline + componentRef)
	t.Run("object/inline_and_componentRef", func(t *testing.T) {
		seoComp := schema.Component{
			Slug:       "seo",
			Label:      "SEO",
			AIWritable: schema.BoolPtr(false),
			Fields: []schema.FieldDefinition{
				{Key: "metaTitle", Label: "Meta Title", Type: schema.FieldTypeString, Required: true},
			},
		}
		pt := schema.PostType{
			Slug: "pages",
			Fields: []schema.FieldDefinition{
				{
					Key: "meta", Label: "Meta", Type: schema.FieldTypeObject,
					Constraints: schema.FieldConstraints{
						Fields: []schema.FieldDefinition{
							{Key: "kicker", Label: "Kicker", Type: schema.FieldTypeString, Required: true},
						},
					},
				},
				{
					Key: "seo", Label: "SEO", Type: schema.FieldTypeObject,
					Constraints: schema.FieldConstraints{ComponentRef: "seo"},
				},
			},
		}
		_, userIss := ValidateEntry(map[string]any{
			"meta": map[string]any{"kicker": "News"},
			"seo":  map[string]any{"metaTitle": "Title"},
		}, EntryValidationOptions{PostType: pt, Components: map[string]schema.Component{"seo": seoComp}, ActorKind: domain.ActorKindUser})
		if len(userIss) != 0 {
			t.Fatalf("expected user object valid, got %+v", userIss)
		}

		// Agent blocked on non-aiWritable componentRef
		_, agentIss := ValidateEntry(map[string]any{
			"meta": map[string]any{"kicker": "News"},
			"seo":  map[string]any{"metaTitle": "Title"},
		}, EntryValidationOptions{PostType: pt, Components: map[string]schema.Component{"seo": seoComp}, ActorKind: domain.ActorKindMCP})
		if !hasIssueCode(agentIss, "component_not_ai_writable") {
			t.Fatalf("expected component_not_ai_writable for MCP, got %+v", agentIss)
		}
	})

	// 18. list: primitives, uniqueItems, typed union variants
	t.Run("list/uniqueItems_and_typed_union_variants", func(t *testing.T) {
		heroComp := schema.Component{
			Slug:       "hero_section",
			Label:      "Hero Section",
			AIWritable: schema.BoolPtr(true),
			Fields: []schema.FieldDefinition{
				{Key: "headline", Label: "Headline", Type: schema.FieldTypeString, Required: true},
			},
		}
		lockedVariantComp := schema.Component{
			Slug:       "billing_widget",
			Label:      "Billing Widget",
			AIWritable: schema.BoolPtr(false),
			Fields: []schema.FieldDefinition{
				{Key: "planId", Label: "Plan ID", Type: schema.FieldTypeString, Required: true},
			},
		}
		pt := schema.PostType{
			Slug: "landing",
			Fields: []schema.FieldDefinition{
				{
					Key: "keywords", Label: "Keywords", Type: schema.FieldTypeList,
					Constraints: schema.FieldConstraints{
						UniqueItems: true,
						Of:          &schema.ListItemSpec{Type: schema.FieldTypeString},
					},
				},
				{
					Key: "sections", Label: "Sections", Type: schema.FieldTypeList,
					Constraints: schema.FieldConstraints{
						Of: &schema.ListItemSpec{
							Variants: []schema.ListVariant{
								{Type: "hero", ComponentRef: "hero_section"},
								{Type: "billing", ComponentRef: "billing_widget"},
								{Type: "text_block", Fields: []schema.FieldDefinition{
									{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
								}},
							},
						},
					},
				},
			},
		}
		comps := map[string]schema.Component{"hero_section": heroComp, "billing_widget": lockedVariantComp}

		res, okIss := ValidateEntry(map[string]any{
			"keywords": []any{"go", "cms"},
			"sections": []any{
				map[string]any{"type": "hero", "headline": "Welcome"},
				map[string]any{"type": "text_block", "title": "Details"},
			},
		}, EntryValidationOptions{PostType: pt, Components: comps, ActorKind: domain.ActorKindAPIKey})
		if len(okIss) != 0 {
			t.Fatalf("expected valid list & variants, got %+v", okIss)
		}
		secs := res.NormalizedData["sections"].([]any)
		if secs[0].(map[string]any)["type"] != "hero" {
			t.Fatalf("expected discriminator preserved, got %+v", secs[0])
		}

		// Invalid variant, duplicate item, missing subfield, and non-aiWritable variant
		_, badIss := ValidateEntry(map[string]any{
			"keywords": []any{"go", "go"},
			"sections": []any{
				map[string]any{"type": "unknown_block"},
				map[string]any{"type": "text_block"},
				map[string]any{"type": "billing", "planId": "pro"},
			},
		}, EntryValidationOptions{PostType: pt, Components: comps, ActorKind: domain.ActorKindAPIKey})
		if !hasIssueCode(badIss, "duplicate_list_item") {
			t.Errorf("expected duplicate_list_item, got %+v", badIss)
		}
		if !hasIssueCode(badIss, "invalid_variant_type") {
			t.Errorf("expected invalid_variant_type, got %+v", badIss)
		}
		if !hasIssueCode(badIss, "component_not_ai_writable") {
			t.Errorf("expected component_not_ai_writable on billing variant, got %+v", badIss)
		}
		reqTitle := findIssueByCode(badIss, "required")
		if reqTitle == nil || reqTitle.Field != "sections[1].title" {
			t.Errorf("expected indexed path sections[1].title, got %+v", badIss)
		}
	})

	// 19. json: maxBytes & prototype pollution
	t.Run("json/maxBytes_and_prototype_pollution_depth_3", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "extra", Label: "Extra JSON", Type: schema.FieldTypeJSON,
			Constraints: schema.FieldConstraints{MaxBytes: schema.Int64Ptr(32)},
		})
		_, okIss := ValidateEntry(map[string]any{"extra": map[string]any{"a": 1}}, EntryValidationOptions{PostType: pt})
		if len(okIss) != 0 {
			t.Fatalf("expected small json valid, got %+v", okIss)
		}
		_, bigIss := ValidateEntry(map[string]any{"extra": map[string]any{"long": strings.Repeat("x", 50)}}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(bigIss, "max_bytes") {
			t.Fatalf("expected max_bytes, got %+v", bigIss)
		}
		// Depth-3 prototype pollution keys (__proto__, constructor, prototype)
		for _, badKey := range []string{"__proto__", "constructor", "prototype"} {
			_, protoIss := ValidateEntry(map[string]any{
				"extra": map[string]any{
					"lvl1": map[string]any{
						"lvl2": map[string]any{
							badKey: map[string]any{"polluted": true},
						},
					},
				},
			}, EntryValidationOptions{PostType: pt})
			iss := findIssueByCode(protoIss, "forbidden_key")
			if iss == nil || iss.Field != "extra.lvl1.lvl2."+badKey {
				t.Errorf("key %s: expected forbidden_key at depth 3, got %+v", badKey, protoIss)
			}
		}
	})
}

func TestValidateEntry_RequiredOnAndPermissions(t *testing.T) {
	pt := schema.PostType{
		Slug: "articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft},
			{Key: "summary", Label: "Summary", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnPublish},
			{Key: "internalNote", Label: "Internal Note", Type: schema.FieldTypeString, AIWritable: schema.BoolPtr(false), Instruction: "Humans only"},
			{Key: "computedScore", Label: "Score", Type: schema.FieldTypeNumber, ReadOnly: true},
			{Key: "statusLabel", Label: "Status Label", Type: schema.FieldTypeString, DefaultValue: "new"},
		},
	}

	t.Run("requiredOn publish allowed empty in draft, enforced on publish", func(t *testing.T) {
		res, draftIss := ValidateEntry(map[string]any{"title": "Draft Title"}, EntryValidationOptions{
			PostType: pt, Mode: ModeDraft, ActorKind: domain.ActorKindAPIKey,
		})
		if len(draftIss) != 0 {
			t.Fatalf("expected draft valid without publish-only field, got %+v", draftIss)
		}
		if res.NormalizedData["statusLabel"] != "new" {
			t.Errorf("expected default value applied, got %+v", res.NormalizedData)
		}

		_, pubIss := ValidateEntry(map[string]any{"title": "Draft Title"}, EntryValidationOptions{
			PostType: pt, Mode: ModePublish, ActorKind: domain.ActorKindAPIKey,
		})
		if !hasIssueCode(pubIss, "required") {
			t.Fatalf("expected required issue for summary on publish, got %+v", pubIss)
		}
	})

	t.Run("aiWritable false blocked for api_key and mcp, allowed for user", func(t *testing.T) {
		for _, actor := range []domain.ActorKind{domain.ActorKindAPIKey, domain.ActorKindMCP} {
			_, iss := ValidateEntry(map[string]any{"title": "T", "internalNote": "secret"}, EntryValidationOptions{
				PostType: pt, Mode: ModeDraft, ActorKind: actor,
			})
			found := findIssueByCode(iss, "field_not_ai_writable")
			if found == nil || found.Instruction != "Humans only" {
				t.Fatalf("actor %s: expected field_not_ai_writable, got %+v", actor, iss)
			}
		}
		_, userIss := ValidateEntry(map[string]any{"title": "T", "internalNote": "secret"}, EntryValidationOptions{
			PostType: pt, Mode: ModeDraft, ActorKind: domain.ActorKindUser,
		})
		if len(userIss) != 0 {
			t.Fatalf("expected user allowed on aiWritable=false field, got %+v", userIss)
		}
	})

	t.Run("readOnly blocked and unknown_field rejected", func(t *testing.T) {
		_, iss := ValidateEntry(map[string]any{"title": "T", "computedScore": 99, "surprise": 1}, EntryValidationOptions{
			PostType: pt, Mode: ModeDraft, ActorKind: domain.ActorKindUser,
		})
		if !hasIssueCode(iss, "field_read_only") || !hasIssueCode(iss, "unknown_field") {
			t.Fatalf("expected field_read_only and unknown_field, got %+v", iss)
		}
	})
}

func TestMergePatchData_PartialUpdateSemantics(t *testing.T) {
	pt := schema.PostType{
		Slug: "articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft},
			{Key: "subtitle", Label: "Subtitle", Type: schema.FieldTypeString},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML},
			{Key: "humanOnly", Label: "Human Only", Type: schema.FieldTypeString, AIWritable: schema.BoolPtr(false)},
			{Key: "locked", Label: "Locked", Type: schema.FieldTypeString, ReadOnly: true},
		},
	}

	existing := map[string]any{
		"title":     "Original Title",
		"subtitle":  "Original Subtitle",
		"body":      "<p>Intro paragraph.</p>",
		"humanOnly": "Editorial note",
		"locked":    "immutable-v1",
	}

	t.Run("omitted keys and explicit null keep existing values by default", func(t *testing.T) {
		res, issues := MergePatchData(MergePatchOptions{
			Existing:   existing,
			Patch:      map[string]any{"title": "Updated Title", "subtitle": nil},
			NullClears: false,
			PostType:   pt,
			Mode:       ModePublish,
			ActorKind:  domain.ActorKindAPIKey,
		})
		if len(issues) != 0 {
			t.Fatalf("expected no issues, got %+v", issues)
		}
		if res.NormalizedData["title"] != "Updated Title" {
			t.Errorf("title not updated: %v", res.NormalizedData["title"])
		}
		if res.NormalizedData["subtitle"] != "Original Subtitle" {
			t.Errorf("null wiped subtitle when NullClears=false: %v", res.NormalizedData["subtitle"])
		}
		// Untouched readOnly and !aiWritable fields are preserved cleanly!
		if res.NormalizedData["humanOnly"] != "Editorial note" || res.NormalizedData["locked"] != "immutable-v1" {
			t.Errorf("untouched protected fields altered: %+v", res.NormalizedData)
		}
	})

	t.Run("clearFields deletes optional field", func(t *testing.T) {
		res, issues := MergePatchData(MergePatchOptions{
			Existing:    existing,
			ClearFields: []string{"subtitle"},
			PostType:    pt,
			Mode:        ModePublish,
			ActorKind:   domain.ActorKindAPIKey,
		})
		if len(issues) != 0 {
			t.Fatalf("expected no issues, got %+v", issues)
		}
		if _, stillThere := res.NormalizedData["subtitle"]; stillThere {
			t.Fatalf("expected subtitle cleared, still present: %+v", res.NormalizedData)
		}
	})

	t.Run("X-Null-Semantics clear deletes optional field on explicit null", func(t *testing.T) {
		res, issues := MergePatchData(MergePatchOptions{
			Existing:   existing,
			Patch:      map[string]any{"subtitle": nil},
			NullClears: true,
			PostType:   pt,
			Mode:       ModePublish,
			ActorKind:  domain.ActorKindAPIKey,
		})
		if len(issues) != 0 {
			t.Fatalf("expected no issues, got %+v", issues)
		}
		if _, stillThere := res.NormalizedData["subtitle"]; stillThere {
			t.Fatalf("expected subtitle cleared with NullClears=true")
		}
	})

	t.Run("field_both_set_and_cleared refused for Patch and BodyPatches", func(t *testing.T) {
		_, iss1 := MergePatchData(MergePatchOptions{
			Existing:    existing,
			Patch:       map[string]any{"subtitle": "New"},
			ClearFields: []string{"subtitle"},
			PostType:    pt,
		})
		if !hasIssueCode(iss1, "field_both_set_and_cleared") {
			t.Fatalf("expected field_both_set_and_cleared, got %+v", iss1)
		}

		_, iss2 := MergePatchData(MergePatchOptions{
			Existing:    existing,
			ClearFields: []string{"body"},
			BodyPatches: map[string][]BodyPatch{"body": {{Op: PatchOpAppendAfter, AnchorHTML: "<p>Intro paragraph.</p>", InsertHTML: "<p>More</p>"}}},
			PostType:    pt,
		})
		if !hasIssueCode(iss2, "field_both_set_and_cleared") {
			t.Fatalf("expected field_both_set_and_cleared for clearFields+bodyPatches, got %+v", iss2)
		}
	})

	t.Run("bodyPatches applied cleanly and conflict with Patch refused", func(t *testing.T) {
		res, issues := MergePatchData(MergePatchOptions{
			Existing: existing,
			BodyPatches: map[string][]BodyPatch{
				"body": {{Op: PatchOpAppendAfter, AnchorHTML: "<p>Intro paragraph.</p>", InsertHTML: "<p>Second.</p>"}},
			},
			PostType:  pt,
			Mode:      ModePublish,
			ActorKind: domain.ActorKindAPIKey,
		})
		if len(issues) != 0 {
			t.Fatalf("expected valid bodyPatches merge, got %+v", issues)
		}
		if res.NormalizedData["body"] != "<p>Intro paragraph.</p><p>Second.</p>" {
			t.Fatalf("unexpected patched body: %v", res.NormalizedData["body"])
		}

		// Both Patch and BodyPatches on same field refused
		_, conflictIss := MergePatchData(MergePatchOptions{
			Existing: existing,
			Patch:    map[string]any{"body": "<p>Full replace</p>"},
			BodyPatches: map[string][]BodyPatch{
				"body": {{Op: PatchOpReplaceExact, OldHTML: "Intro", NewHTML: "Lead"}},
			},
			PostType: pt,
		})
		if !hasIssueCode(conflictIss, "field_both_set_and_patched") {
			t.Fatalf("expected field_both_set_and_patched, got %+v", conflictIss)
		}

		// BodyPatches on non-rich_html field refused
		_, badTypeIss := MergePatchData(MergePatchOptions{
			Existing: existing,
			BodyPatches: map[string][]BodyPatch{
				"subtitle": {{Op: PatchOpReplaceExact, OldHTML: "Original", NewHTML: "New"}},
			},
			PostType: pt,
		})
		if !hasIssueCode(badTypeIss, "body_patch_invalid_field_type") {
			t.Fatalf("expected body_patch_invalid_field_type, got %+v", badTypeIss)
		}
	})

	t.Run("refuse clearing readOnly, non-aiWritable, required, and unknown fields", func(t *testing.T) {
		_, iss := MergePatchData(MergePatchOptions{
			Existing:    existing,
			ClearFields: []string{"locked", "humanOnly", "title", "ghost"},
			PostType:    pt,
			Mode:        ModePublish,
			ActorKind:   domain.ActorKindAPIKey,
		})
		if !hasIssueCode(iss, "field_read_only") ||
			!hasIssueCode(iss, "field_not_ai_writable") ||
			!hasIssueCode(iss, "required") ||
			!hasIssueCode(iss, "unknown_field") {
			t.Fatalf("expected read_only, not_ai_writable, required, unknown_field, got %+v", iss)
		}
	})
}

func TestValidateEntryAndMergePatchEdgeCases(t *testing.T) {
	t.Run("SkipWritePermissions allows publishing protected fields and components while still checking schema", func(t *testing.T) {
		lockedComp := schema.Component{
			Slug:       "legal",
			Label:      "Legal",
			AIWritable: schema.BoolPtr(false),
			Fields: []schema.FieldDefinition{
				{Key: "notice", Label: "Notice", Type: schema.FieldTypeString, Required: true, ReadOnly: true},
			},
		}
		pt := schema.PostType{
			Slug: "articles",
			Fields: []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
				{Key: "ro", Label: "RO", Type: schema.FieldTypeString, ReadOnly: true},
				{Key: "nonWritable", Label: "NW", Type: schema.FieldTypeString, Writable: schema.BoolPtr(false)},
				{Key: "humanOnly", Label: "Human", Type: schema.FieldTypeString, AIWritable: schema.BoolPtr(false)},
				{Key: "legalObj", Label: "Legal Obj", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "legal"}},
				{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"legal"}}},
			},
		}
		data := map[string]any{
			"title":       "Published",
			"ro":          "immutable",
			"nonWritable": "sys",
			"humanOnly":   "editorial",
			"legalObj":    map[string]any{"notice": "Copyright"},
			"body":        `<p>Hi</p><cms-block type="legal" data-props='{"notice":"Terms"}'></cms-block>`,
		}
		comps := map[string]schema.Component{"legal": lockedComp}

		// Default (SkipWritePermissions: false) blocks agent writes.
		_, blocked := ValidateEntry(data, EntryValidationOptions{
			PostType:   pt,
			Components: comps,
			Mode:       ModePublish,
			ActorKind:  domain.ActorKindAPIKey,
		})
		if !hasIssueCode(blocked, "field_read_only") || !hasIssueCode(blocked, "field_not_ai_writable") || !hasIssueCode(blocked, "component_not_ai_writable") {
			t.Fatalf("expected write permission errors when SkipWritePermissions=false, got %+v", blocked)
		}

		// SkipWritePermissions: true succeeds cleanly for publish/restore/import!
		_, okIss := ValidateEntry(data, EntryValidationOptions{
			PostType:             pt,
			Components:           comps,
			Mode:                 ModePublish,
			ActorKind:            domain.ActorKindAPIKey,
			SkipWritePermissions: true,
		})
		if len(okIss) != 0 {
			t.Fatalf("expected 0 issues with SkipWritePermissions=true, got %+v", okIss)
		}

		// Unknown fields are STILL rejected when SkipWritePermissions=true.
		dataWithUnknown := map[string]any{"title": "Published", "bogus": 1}
		_, unkIss := ValidateEntry(dataWithUnknown, EntryValidationOptions{
			PostType:             pt,
			Components:           comps,
			Mode:                 ModePublish,
			ActorKind:            domain.ActorKindAPIKey,
			SkipWritePermissions: true,
		})
		if !hasIssueCode(unkIss, "unknown_field") {
			t.Fatalf("expected unknown_field even with SkipWritePermissions=true, got %+v", unkIss)
		}
	})

	t.Run("MergePatchData blocks wiping or omitting nested protected fields and non-aiWritable components", func(t *testing.T) {
		lockedComp := schema.Component{
			Slug:       "billing",
			Label:      "Billing",
			AIWritable: schema.BoolPtr(false),
			Fields: []schema.FieldDefinition{
				{Key: "planId", Label: "Plan ID", Type: schema.FieldTypeString, Required: true},
			},
		}
		openComp := schema.Component{
			Slug:  "hero",
			Label: "Hero",
			Fields: []schema.FieldDefinition{
				{Key: "headline", Label: "Headline", Type: schema.FieldTypeString, Required: true},
				{Key: "secretTag", Label: "Secret Tag", Type: schema.FieldTypeString, AIWritable: schema.BoolPtr(false)},
			},
		}
		pt := schema.PostType{
			Slug: "pages",
			Fields: []schema.FieldDefinition{
				{Key: "billingObj", Label: "Billing Obj", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "billing"}},
				{
					Key: "meta", Label: "Meta", Type: schema.FieldTypeObject,
					Constraints: schema.FieldConstraints{
						Fields: []schema.FieldDefinition{
							{Key: "publicTitle", Label: "Public Title", Type: schema.FieldTypeString},
							{Key: "internalId", Label: "Internal ID", Type: schema.FieldTypeString, ReadOnly: true},
						},
					},
				},
				{
					Key: "sections", Label: "Sections", Type: schema.FieldTypeList,
					Constraints: schema.FieldConstraints{
						Of: &schema.ListItemSpec{
							Variants: []schema.ListVariant{
								{Type: "hero", ComponentRef: "hero"},
								{Type: "billing", ComponentRef: "billing"},
							},
						},
					},
				},
			},
		}
		comps := map[string]schema.Component{"billing": lockedComp, "hero": openComp}
		existing := map[string]any{
			"billingObj": map[string]any{"planId": "enterprise"},
			"meta":       map[string]any{"publicTitle": "Old", "internalId": "sys-42"},
			"sections": []any{
				map[string]any{"type": "hero", "headline": "Welcome", "secretTag": "keep-me"},
				map[string]any{"type": "billing", "planId": "pro"},
			},
		}

		// 1. clearFields on non-aiWritable object component blocked for agent
		_, iss1 := MergePatchData(MergePatchOptions{
			Existing:    existing,
			ClearFields: []string{"billingObj"},
			PostType:    pt,
			Components:  comps,
			ActorKind:   domain.ActorKindAPIKey,
		})
		if !hasIssueCode(iss1, "component_not_ai_writable") {
			t.Fatalf("expected component_not_ai_writable on clearFields billingObj, got %+v", iss1)
		}

		// 2. NullClears on object containing readOnly nested field blocked
		_, iss2 := MergePatchData(MergePatchOptions{
			Existing:   existing,
			Patch:      map[string]any{"meta": nil},
			NullClears: true,
			PostType:   pt,
			Components: comps,
			ActorKind:  domain.ActorKindUser,
		})
		if !hasIssueCode(iss2, "field_read_only") {
			t.Fatalf("expected field_read_only on NullClears meta, got %+v", iss2)
		}

		// 3. Patch on sibling subfield inside object deep-merges and preserves readOnly meta.internalId,
		// while explicitly modifying or null-clearing meta.internalId is blocked.
		res3, iss3 := MergePatchData(MergePatchOptions{
			Existing:   existing,
			Patch:      map[string]any{"meta": map[string]any{"publicTitle": "New"}},
			PostType:   pt,
			Components: comps,
			ActorKind:  domain.ActorKindUser,
		})
		if len(iss3) != 0 {
			t.Fatalf("expected deep-merge patch of meta.publicTitle to preserve meta.internalId cleanly, got %+v", iss3)
		}
		metaOut, _ := res3.NormalizedData["meta"].(map[string]any)
		if metaOut["publicTitle"] != "New" || metaOut["internalId"] != "sys-42" {
			t.Fatalf("expected meta deep-merged preserving internalId, got %+v", metaOut)
		}
		_, iss3Mod := MergePatchData(MergePatchOptions{
			Existing:   existing,
			Patch:      map[string]any{"meta": map[string]any{"internalId": "tampered"}},
			PostType:   pt,
			Components: comps,
			ActorKind:  domain.ActorKindUser,
		})
		if !hasIssueCode(iss3Mod, "field_read_only") {
			t.Fatalf("expected field_read_only when modifying meta.internalId, got %+v", iss3Mod)
		}
		_, iss3Clear := MergePatchData(MergePatchOptions{
			Existing:   existing,
			Patch:      map[string]any{"meta": map[string]any{"internalId": nil}},
			NullClears: true,
			PostType:   pt,
			Components: comps,
			ActorKind:  domain.ActorKindUser,
		})
		if !hasIssueCode(iss3Clear, "field_read_only") {
			t.Fatalf("expected field_read_only when null-clearing meta.internalId, got %+v", iss3Clear)
		}

		// 4. Patch dropping list item with non-aiWritable component or omitting nested !aiWritable field blocked
		_, iss4 := MergePatchData(MergePatchOptions{
			Existing:   existing,
			Patch:      map[string]any{"sections": []any{map[string]any{"type": "hero", "headline": "Changed"}}},
			PostType:   pt,
			Components: comps,
			ActorKind:  domain.ActorKindMCP,
		})
		if !hasIssueCode(iss4, "field_not_ai_writable") || !hasIssueCode(iss4, "component_not_ai_writable") {
			t.Fatalf("expected field_not_ai_writable and component_not_ai_writable on list mutation, got %+v", iss4)
		}
	})

	t.Run("exact math/big.Rat number validation", func(t *testing.T) {
		ptDecimal := singleFieldPostType(schema.FieldDefinition{
			Key: "n", Label: "N", Type: schema.FieldTypeNumber,
			Constraints: schema.FieldConstraints{Step: schema.Float64Ptr(0.1)},
		})
		if _, iss := ValidateEntry(map[string]any{"n": 10000000.3}, EntryValidationOptions{PostType: ptDecimal}); len(iss) != 0 {
			t.Fatalf("expected 10000000.3 with step 0.1 to pass exact big.Rat check, got %+v", iss)
		}

		ptHugeStep := singleFieldPostType(schema.FieldDefinition{
			Key: "n", Label: "N", Type: schema.FieldTypeNumber,
			Constraints: schema.FieldConstraints{Step: schema.Float64Ptr(1e12)},
		})
		if _, iss := ValidateEntry(map[string]any{"n": 100}, EntryValidationOptions{PostType: ptHugeStep}); !hasIssueCode(iss, "invalid_step") {
			t.Fatalf("expected 100 with step 1e12 to fail invalid_step, got %+v", iss)
		}
		if _, iss := ValidateEntry(map[string]any{"n": json.Number("9007199254740991.5")}, EntryValidationOptions{PostType: ptDecimal}); !hasIssueCode(iss, "unsafe_number") {
			t.Fatalf("expected 9007199254740991.5 to fail unsafe_number, got %+v", iss)
		}
	})

	t.Run("select rejects empty strings on required/allowCustom and duplicates in multi-select", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "sel",
			Fields: []schema.FieldDefinition{
				{Key: "reqCustom", Label: "Req Custom", Type: schema.FieldTypeSelect, Required: true, RequiredOn: schema.RequiredOnDraft, Constraints: schema.FieldConstraints{AllowCustom: true}},
				{Key: "optCustom", Label: "Opt Custom", Type: schema.FieldTypeSelect, Constraints: schema.FieldConstraints{AllowCustom: true}},
				{Key: "multi", Label: "Multi", Type: schema.FieldTypeSelect, Constraints: schema.FieldConstraints{Multiple: true, AllowCustom: true}},
			},
		}
		_, iss := ValidateEntry(map[string]any{
			"reqCustom": "",
			"optCustom": "",
			"multi":     []any{"go", "go", ""},
		}, EntryValidationOptions{PostType: pt, Mode: ModePublish})
		if !hasIssueCode(iss, "required") || !hasIssueCode(iss, "invalid_option") || !hasIssueCode(iss, "duplicate_select_value") {
			t.Fatalf("expected required, invalid_option, duplicate_select_value, got %+v", iss)
		}
	})

	t.Run("color rejects mixed percent/numeric RGB and untrimmed spaces when trim=false", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "colors",
			Fields: []schema.FieldDefinition{
				{Key: "c1", Label: "C1", Type: schema.FieldTypeString, Constraints: schema.FieldConstraints{Format: schema.StringFormatColor, Trim: false}},
				{Key: "c2", Label: "C2", Type: schema.FieldTypeString, Constraints: schema.FieldConstraints{Format: schema.StringFormatColor, Trim: false}},
				{Key: "c3", Label: "C3", Type: schema.FieldTypeString, Constraints: schema.FieldConstraints{Format: schema.StringFormatColor, Trim: true}},
			},
		}
		_, iss := ValidateEntry(map[string]any{
			"c1": "rgb(255, 50%, 0)",
			"c2": " rgb(255, 0, 0) ",
			"c3": " rgb(100%, 50%, 0%) ",
		}, EntryValidationOptions{PostType: pt})
		if len(iss) != 2 {
			t.Fatalf("expected exactly 2 invalid_color issues (c1 mixed, c2 untrimmed; c3 trimmed valid), got %+v", iss)
		}
	})

	t.Run("URL rejects backslash open-redirect and control chars", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "link", Label: "Link", Type: schema.FieldTypeURL,
			Constraints: schema.FieldConstraints{AllowRelative: true},
		})
		for _, bad := range []string{`/\evil.com`, `https://overtcms.dev\path`, "/ok\x00bad", "/ok\x7fbad"} {
			_, iss := ValidateEntry(map[string]any{"link": bad}, EntryValidationOptions{PostType: pt})
			if !hasIssueCode(iss, "invalid_url") {
				t.Fatalf("expected invalid_url for %q, got %+v", bad, iss)
			}
		}
	})

	t.Run("ExtractedMediaRef carries media constraints", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "hero", Label: "Hero", Type: schema.FieldTypeImage,
			Constraints: schema.FieldConstraints{
				AllowedMimeTypes: []string{"image/webp"},
				MaxBytes:         schema.Int64Ptr(2_000_000),
				MinWidth:         schema.IntPtr(1200),
				MinHeight:        schema.IntPtr(630),
				AspectRatio:      "16:9",
			},
		})
		res, iss := ValidateEntry(map[string]any{
			"hero": map[string]any{"assetId": "img-99", "alt": "Banner"},
		}, EntryValidationOptions{PostType: pt, Mode: ModePublish})
		if len(iss) != 0 || len(res.MediaRefs) != 1 {
			t.Fatalf("unexpected result: iss=%+v refs=%+v", iss, res.MediaRefs)
		}
		mc := res.MediaRefs[0].Constraints
		if mc == nil || len(mc.AllowedMimeTypes) != 1 || mc.AllowedMimeTypes[0] != "image/webp" ||
			mc.MaxBytes == nil || *mc.MaxBytes != 2_000_000 ||
			mc.MinWidth == nil || *mc.MinWidth != 1200 ||
			mc.MinHeight == nil || *mc.MinHeight != 630 ||
			mc.AspectRatio != "16:9" {
			t.Fatalf("unexpected ExtractedMediaRef.Constraints: %+v", mc)
		}
	})

	t.Run("regex cache caches safely and rejects nested quantifiers", func(t *testing.T) {
		ptGood := singleFieldPostType(schema.FieldDefinition{
			Key: "code", Label: "Code", Type: schema.FieldTypeString,
			Constraints: schema.FieldConstraints{Pattern: `^[A-Z]{2}-[0-9]{3}$`},
		})
		for i := 0; i < 5; i++ {
			if _, iss := ValidateEntry(map[string]any{"code": "AB-123"}, EntryValidationOptions{PostType: ptGood}); len(iss) != 0 {
				t.Fatalf("expected valid cached regex match, got %+v", iss)
			}
		}
		ptBad := singleFieldPostType(schema.FieldDefinition{
			Key: "code", Label: "Code", Type: schema.FieldTypeString,
			Constraints: schema.FieldConstraints{Pattern: `a{100}{100}`},
		})
		if _, iss := ValidateEntry(map[string]any{"code": "aaa"}, EntryValidationOptions{PostType: ptBad}); !hasIssueCode(iss, "invalid_regex") {
			t.Fatalf("expected invalid_regex for nested quantifier, got %+v", iss)
		}
	})
}

func TestValidateNumbersAndUntouchedRichHTML(t *testing.T) {
	t.Run("rejects 500k-digit decimal literal instantaneously without big.Rat DoS", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "n", Label: "N", Type: schema.FieldTypeNumber,
			Constraints: schema.FieldConstraints{Precision: schema.IntPtr(2)},
		})
		huge := json.Number("1." + strings.Repeat("0", 500000) + "1")
		start := time.Now()
		_, iss := ValidateEntry(map[string]any{"n": huge}, EntryValidationOptions{PostType: pt})
		elapsed := time.Since(start)
		if len(iss) == 0 {
			t.Fatal("expected validation failure for 500,000-digit number literal")
		}
		if elapsed > 250*time.Millisecond {
			t.Fatalf("500k-digit number validation took too long (%v); possible DoS", elapsed)
		}
	})

	t.Run("scientific notation cannot bypass constraints.precision or trigger huge denominators", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "price", Label: "Price", Type: schema.FieldTypeNumber,
			Constraints: schema.FieldConstraints{Precision: schema.IntPtr(2)},
		})

		// Bypass payload: 123456789 + 343 zeros + e-351 == 1.23456789 (8 decimal places > precision 2).
		bypass := json.Number("123456789" + strings.Repeat("0", 343) + "e-351")
		if _, iss := ValidateEntry(map[string]any{"price": bypass}, EntryValidationOptions{PostType: pt}); len(iss) == 0 {
			t.Fatal("expected precision bypass payload to be rejected")
		}

		// Short huge-exponent non-zero literals must also be rejected (never rat==nil, ok==true).
		for _, bad := range []json.Number{
			json.Number("1.23456789e-351"),
			json.Number("1e-351"),
			json.Number("1e400"),
			json.Number("0." + strings.Repeat("0", 100) + "1e-300"),
		} {
			if _, iss := ValidateEntry(map[string]any{"price": bad}, EntryValidationOptions{PostType: pt}); len(iss) == 0 {
				t.Errorf("expected %q to be rejected", bad)
			}
		}

		// Exact zero with huge exponent is still allowed as 0; -0e-400 is still negative zero.
		if res, iss := ValidateEntry(map[string]any{"price": json.Number("0e-400")}, EntryValidationOptions{PostType: pt}); len(iss) != 0 || res.NormalizedData["price"] != float64(0) {
			t.Fatalf("expected 0e-400 to pass as 0, got res=%+v iss=%+v", res.NormalizedData, iss)
		}
		if _, iss := ValidateEntry(map[string]any{"price": json.Number("-0e-400")}, EntryValidationOptions{PostType: pt}); !hasIssueCode(iss, "negative_zero_not_allowed") {
			t.Fatalf("expected -0e-400 to fail negative_zero_not_allowed, got %+v", iss)
		}
	})

	t.Run("MergePatchData allows patching unrelated field when untouched rich_html has non-aiWritable cms-block", func(t *testing.T) {
		lockedBlock := schema.Component{
			Slug:       "admin_banner",
			Label:      "Admin Banner",
			AIWritable: schema.BoolPtr(false),
			Fields: []schema.FieldDefinition{
				{Key: "text", Label: "Text", Type: schema.FieldTypeString, Required: true},
				{Key: "internalCode", Label: "Internal Code", Type: schema.FieldTypeString, ReadOnly: true},
			},
		}
		pt := schema.PostType{
			Slug: "articles",
			Fields: []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
				{
					Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML,
					Constraints: schema.FieldConstraints{
						AllowedComponents: []string{"admin_banner"},
					},
				},
			},
		}
		comps := map[string]schema.Component{"admin_banner": lockedBlock}
		existingBody := `<p>Intro</p><cms-block type="admin_banner" data-props='{"internalCode":"SYS-1","text":"Official Notice"}'></cms-block>`
		existing := map[string]any{
			"title": "Old Title",
			"body":  existingBody,
		}

		// 1. Patching unrelated field "title" as AI agent MUST SUCCEED and preserve untouched body.
		res, iss := MergePatchData(MergePatchOptions{
			Existing:   existing,
			Patch:      map[string]any{"title": "New Title"},
			PostType:   pt,
			Components: comps,
			Mode:       ModePublish,
			ActorKind:  domain.ActorKindAPIKey,
		})
		if len(iss) != 0 {
			t.Fatalf("expected patching unrelated title to succeed with untouched non-aiWritable cms-block, got %+v", iss)
		}
		if res.NormalizedData["title"] != "New Title" {
			t.Fatalf("expected title updated to New Title, got %v", res.NormalizedData["title"])
		}

		// 2. Directly modifying "body" via Patch to include/edit the non-aiWritable cms-block MUST STILL BE REJECTED.
		_, issPatchBody := MergePatchData(MergePatchOptions{
			Existing:   existing,
			Patch:      map[string]any{"body": `<p>Changed</p><cms-block type="admin_banner" data-props='{"text":"Hacked"}'></cms-block>`},
			PostType:   pt,
			Components: comps,
			Mode:       ModePublish,
			ActorKind:  domain.ActorKindAPIKey,
		})
		if !hasIssueCode(issPatchBody, "component_not_ai_writable") {
			t.Fatalf("expected component_not_ai_writable when AI agent patches body with admin_banner, got %+v", issPatchBody)
		}

		// 3. Modifying an unrelated paragraph via BodyPatches MUST SUCCEED while preserving untouched admin_banner,
		// whereas modifying or deleting admin_banner via BodyPatches or ClearFields MUST BE REJECTED.
		bpRes, issBodyPatch := MergePatchData(MergePatchOptions{
			Existing: existing,
			BodyPatches: map[string][]BodyPatch{
				"body": {{Op: PatchOpReplaceExact, OldHTML: `<p>Intro</p>`, NewHTML: `<p>Updated Intro</p>`}},
			},
			PostType:   pt,
			Components: comps,
			Mode:       ModePublish,
			ActorKind:  domain.ActorKindMCP,
		})
		if len(issBodyPatch) != 0 {
			t.Fatalf("expected bodyPatches on unrelated paragraph to succeed with untouched admin_banner, got %+v", issBodyPatch)
		}
		if bodyStr, _ := bpRes.NormalizedData["body"].(string); !strings.Contains(bodyStr, `<p>Updated Intro</p>`) || !strings.Contains(bodyStr, `type="admin_banner"`) {
			t.Fatalf("expected patched body to keep admin_banner intact, got %q", bodyStr)
		}

		// Removing admin_banner via BodyPatches MUST be rejected.
		_, issRemoveBlock := MergePatchData(MergePatchOptions{
			Existing: existing,
			BodyPatches: map[string][]BodyPatch{
				"body": {{Op: PatchOpReplaceExact, OldHTML: `<cms-block type="admin_banner" data-props='{"internalCode":"SYS-1","text":"Official Notice"}'></cms-block>`, NewHTML: ""}},
			},
			PostType:   pt,
			Components: comps,
			Mode:       ModePublish,
			ActorKind:  domain.ActorKindMCP,
		})
		if !hasIssueCode(issRemoveBlock, "component_not_ai_writable") {
			t.Fatalf("expected component_not_ai_writable when AI agent removes admin_banner via bodyPatches, got %+v", issRemoveBlock)
		}

		// Clearing body via clearFields MUST be rejected when admin_banner is present.
		_, issClearBody := MergePatchData(MergePatchOptions{
			Existing:    existing,
			ClearFields: []string{"body"},
			PostType:    pt,
			Components:  comps,
			Mode:        ModePublish,
			ActorKind:   domain.ActorKindAPIKey,
		})
		if !hasIssueCode(issClearBody, "component_not_ai_writable") {
			t.Fatalf("expected component_not_ai_writable when AI agent clears body containing admin_banner, got %+v", issClearBody)
		}
	})
}

func TestValidationSecurityRegressions(t *testing.T) {
	t.Run("json field enforces JSONSchema keywords", func(t *testing.T) {
		schemaRaw := json.RawMessage(`{
			"type": "object",
			"required": ["name", "count"],
			"additionalProperties": false,
			"properties": {
				"name": {"type": "string", "minLength": 2, "maxLength": 10, "pattern": "^[a-z]+$"},
				"count": {"type": "integer", "minimum": 1, "exclusiveMaximum": 10},
				"tags": {"type": "array", "minItems": 1, "uniqueItems": true, "items": {"type": "string", "enum": ["a", "b", "c"]}},
				"email": {"type": "string", "format": "email"},
				"choice": {"oneOf": [{"type": "string"}, {"type": "integer"}]}
			}
		}`)
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "cfg", Label: "Config", Type: schema.FieldTypeJSON,
			Constraints: schema.FieldConstraints{JSONSchema: schemaRaw},
		})
		_, okIss := ValidateEntry(map[string]any{
			"cfg": map[string]any{
				"name":   "alpha",
				"count":  5,
				"tags":   []any{"a", "b"},
				"email":  "ops@overtcms.dev",
				"choice": "yes",
			},
		}, EntryValidationOptions{PostType: pt})
		if len(okIss) != 0 {
			t.Fatalf("expected valid json matching jsonSchema, got %+v", okIss)
		}

		_, badIss := ValidateEntry(map[string]any{
			"cfg": map[string]any{
				"name":   "A",
				"count":  10,
				"tags":   []any{"a", "a", "z"},
				"email":  "not-an-email",
				"choice": true,
				"extra":  1,
			},
		}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(badIss, "json_schema_violation") {
			t.Fatalf("expected json_schema_violation issues, got %+v", badIss)
		}
		if len(badIss) < 6 {
			t.Fatalf("expected multiple json_schema_violation issues, got %d: %+v", len(badIss), badIss)
		}
	})

	t.Run("nested object PATCH echoes unchanged protected field and supports dot-path clearFields", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "meta", Label: "Meta", Type: schema.FieldTypeObject,
			Constraints: schema.FieldConstraints{
				Fields: []schema.FieldDefinition{
					{Key: "title", Label: "Title", Type: schema.FieldTypeString},
					{Key: "note", Label: "Note", Type: schema.FieldTypeString},
					{Key: "internal", Label: "Internal", Type: schema.FieldTypeString, AIWritable: schema.BoolPtr(false)},
				},
			},
		})
		existing := map[string]any{
			"meta": map[string]any{"title": "Old", "note": "Keep", "internal": "human-secret"},
		}
		// Echoing unchanged aiWritable=false subfield + explicit null (NullClears:false) preserves values.
		res, iss := MergePatchData(MergePatchOptions{
			Existing:   existing,
			Patch:      map[string]any{"meta": map[string]any{"title": "New", "note": nil, "internal": "human-secret"}},
			NullClears: false,
			PostType:   pt,
			ActorKind:  domain.ActorKindAPIKey,
		})
		if len(iss) != 0 {
			t.Fatalf("expected echoing unchanged protected subfield to succeed, got %+v", iss)
		}
		m := res.NormalizedData["meta"].(map[string]any)
		if m["title"] != "New" || m["note"] != "Keep" || m["internal"] != "human-secret" {
			t.Fatalf("unexpected merged object: %+v", m)
		}

		// Dot-path clearFields clears optional subfield while rejecting protected subfield.
		res2, iss2 := MergePatchData(MergePatchOptions{
			Existing:    existing,
			ClearFields: []string{"meta.note"},
			PostType:    pt,
			ActorKind:   domain.ActorKindAPIKey,
		})
		if len(iss2) != 0 {
			t.Fatalf("expected dot-path clearFields meta.note to succeed, got %+v", iss2)
		}
		if _, exists := res2.NormalizedData["meta"].(map[string]any)["note"]; exists {
			t.Fatalf("expected meta.note cleared, got %+v", res2.NormalizedData["meta"])
		}
		_, iss3 := MergePatchData(MergePatchOptions{
			Existing:    existing,
			ClearFields: []string{"meta.internal"},
			PostType:    pt,
			ActorKind:   domain.ActorKindAPIKey,
		})
		if !hasIssueCode(iss3, "field_not_ai_writable") {
			t.Fatalf("expected field_not_ai_writable clearing meta.internal, got %+v", iss3)
		}
	})

	t.Run("reference rejects duplicate IDs and counts unique IDs against minItems", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "related", Label: "Related", Type: schema.FieldTypeReference,
			Constraints: schema.FieldConstraints{Targets: []string{"articles"}, Multiple: true, MinItems: schema.IntPtr(2)},
		})
		_, iss := ValidateEntry(map[string]any{"related": []any{"art-1", "art-1"}}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(iss, "duplicate_reference_value") || !hasIssueCode(iss, "min_items") {
			t.Fatalf("expected duplicate_reference_value and min_items, got %+v", iss)
		}
	})

	t.Run("ModeDraft allows empty strings consistently on optional and publish-only fields", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "draft_empty",
			Fields: []schema.FieldDefinition{
				{Key: "d", Label: "D", Type: schema.FieldTypeDate},
				{Key: "dt", Label: "DT", Type: schema.FieldTypeDateTime, Required: true, RequiredOn: schema.RequiredOnPublish},
				{Key: "tm", Label: "TM", Type: schema.FieldTypeTime},
				{Key: "u", Label: "U", Type: schema.FieldTypeURL},
				{Key: "s", Label: "S", Type: schema.FieldTypeSelect, Constraints: schema.FieldConstraints{Options: []schema.SelectOption{{Value: "a"}}}},
				{Key: "r", Label: "R", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"posts"}}},
			},
		}
		_, iss := ValidateEntry(map[string]any{
			"d": "", "dt": "", "tm": "", "u": "", "s": "", "r": "",
		}, EntryValidationOptions{PostType: pt, Mode: ModeDraft})
		if len(iss) != 0 {
			t.Fatalf("expected empty strings allowed in ModeDraft on optional/publish-only fields, got %+v", iss)
		}
	})

	t.Run("huge exponents emit unsafe_number/invalid_number instead of invalid_type", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{Key: "n", Label: "N", Type: schema.FieldTypeNumber})
		_, issBig := ValidateEntry(map[string]any{"n": json.Number("1e400")}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(issBig, "unsafe_number") {
			t.Fatalf("expected unsafe_number for 1e400, got %+v", issBig)
		}
		_, issTiny := ValidateEntry(map[string]any{"n": json.Number("1e-351")}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(issTiny, "invalid_number") {
			t.Fatalf("expected invalid_number for 1e-351, got %+v", issTiny)
		}
	})

	t.Run("audio video file allow alt and enforce requireAlt on publish", func(t *testing.T) {
		pt := schema.PostType{
			Slug: "media_alt",
			Fields: []schema.FieldDefinition{
				{Key: "aud", Label: "Aud", Type: schema.FieldTypeAudio, Constraints: schema.FieldConstraints{RequireAlt: schema.BoolPtr(true)}},
				{Key: "vid", Label: "Vid", Type: schema.FieldTypeVideo, Constraints: schema.FieldConstraints{RequireAlt: schema.BoolPtr(true)}},
				{Key: "doc", Label: "Doc", Type: schema.FieldTypeFile, Constraints: schema.FieldConstraints{RequireAlt: schema.BoolPtr(true)}},
			},
		}
		_, okIss := ValidateEntry(map[string]any{
			"aud": map[string]any{"assetId": "a1", "alt": "Audio desc"},
			"vid": map[string]any{"assetId": "v1", "alt": "Video desc"},
			"doc": map[string]any{"assetId": "f1", "alt": "File desc"},
		}, EntryValidationOptions{PostType: pt, Mode: ModePublish})
		if len(okIss) != 0 {
			t.Fatalf("expected audio/video/file with alt to pass, got %+v", okIss)
		}
		_, missIss := ValidateEntry(map[string]any{
			"aud": map[string]any{"assetId": "a1"},
			"vid": map[string]any{"assetId": "v1"},
			"doc": map[string]any{"assetId": "f1"},
		}, EntryValidationOptions{PostType: pt, Mode: ModePublish})
		if len(missIss) != 3 || !hasIssueCode(missIss, "media_alt_required") {
			t.Fatalf("expected 3 media_alt_required issues, got %+v", missIss)
		}
	})

	t.Run("URL rejects userinfo credentials", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{Key: "u", Label: "U", Type: schema.FieldTypeURL})
		_, iss := ValidateEntry(map[string]any{"u": "https://user:pass@overtcms.dev/page"}, EntryValidationOptions{PostType: pt})
		if !hasIssueCode(iss, "invalid_url") {
			t.Fatalf("expected invalid_url for URL with userinfo, got %+v", iss)
		}
	})
}

func TestValidationAndProtectedBlocksSecurity(t *testing.T) {
	t.Run("empty or whitespace rich_html overwrite cannot wipe protected cms-block in ModeDraft", func(t *testing.T) {
		lockedComp := schema.Component{
			Slug:       "admin_notice",
			Label:      "Admin Notice",
			AIWritable: schema.BoolPtr(false),
			Fields: []schema.FieldDefinition{
				{Key: "text", Label: "Text", Type: schema.FieldTypeString, Required: true},
			},
		}
		roComp := schema.Component{
			Slug:  "legal_block",
			Label: "Legal Block",
			Fields: []schema.FieldDefinition{
				{Key: "clauseId", Label: "Clause ID", Type: schema.FieldTypeString, ReadOnly: true},
			},
		}
		pt := schema.PostType{
			Slug: "articles",
			Fields: []schema.FieldDefinition{
				{
					Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML,
					Required: true, RequiredOn: schema.RequiredOnPublish,
					Constraints: schema.FieldConstraints{AllowedComponents: []string{"admin_notice", "legal_block"}},
				},
				{
					Key: "card", Label: "Card", Type: schema.FieldTypeObject,
					Constraints: schema.FieldConstraints{
						Fields: []schema.FieldDefinition{
							{
								Key: "copy", Label: "Copy", Type: schema.FieldTypeRichHTML,
								Constraints: schema.FieldConstraints{AllowedComponents: []string{"admin_notice"}},
							},
						},
					},
				},
			},
		}
		comps := map[string]schema.Component{"admin_notice": lockedComp, "legal_block": roComp}
		existing := map[string]any{
			"body": `<p>Hello</p><cms-block type="admin_notice" data-props='{"text":"Locked"}'></cms-block>`,
			"card": map[string]any{
				"copy": `<cms-block type="admin_notice" data-props='{"text":"Nested Locked"}'></cms-block>`,
			},
		}

		for _, emptyVal := range []string{"", "   \n\t "} {
			_, iss := MergePatchData(MergePatchOptions{
				Existing:   existing,
				Patch:      map[string]any{"body": emptyVal},
				PostType:   pt,
				Components: comps,
				Mode:       ModeDraft,
				ActorKind:  domain.ActorKindAPIKey,
			})
			if !hasIssueCode(iss, "component_not_ai_writable") {
				t.Fatalf("expected component_not_ai_writable for empty/whitespace body %q in ModeDraft, got %+v", emptyVal, iss)
			}

			_, nestedIss := MergePatchData(MergePatchOptions{
				Existing:   existing,
				Patch:      map[string]any{"card": map[string]any{"copy": emptyVal}},
				PostType:   pt,
				Components: comps,
				Mode:       ModeDraft,
				ActorKind:  domain.ActorKindAPIKey,
			})
			if !hasIssueCode(nestedIss, "component_not_ai_writable") {
				t.Fatalf("expected component_not_ai_writable for nested empty rich_html %q in ModeDraft, got %+v", emptyVal, nestedIss)
			}
		}

		// Human editor attempting to wipe a readOnly cms-block with "" in ModeDraft MUST also fail.
		_, roIss := MergePatchData(MergePatchOptions{
			Existing:   map[string]any{"body": `<cms-block type="legal_block" data-props='{"clauseId":"C-1"}'></cms-block>`},
			Patch:      map[string]any{"body": ""},
			PostType:   pt,
			Components: comps,
			Mode:       ModeDraft,
			ActorKind:  domain.ActorKindUser,
		})
		if !hasIssueCode(roIss, "field_read_only") {
			t.Fatalf("expected field_read_only when wiping readOnly cms-block with empty string, got %+v", roIss)
		}
	})

	t.Run("normalizeJSONForEquality separates JSON numbers from strings in protected PATCH and JSONSchema", func(t *testing.T) {
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "meta", Label: "Meta", Type: schema.FieldTypeObject,
			Constraints: schema.FieldConstraints{
				Fields: []schema.FieldDefinition{
					{Key: "title", Label: "Title", Type: schema.FieldTypeString},
					{Key: "score", Label: "Score", Type: schema.FieldTypeJSON, AIWritable: schema.BoolPtr(false)},
					{Key: "ratio", Label: "Ratio", Type: schema.FieldTypeJSON, ReadOnly: true},
				},
			},
		})
		existing := map[string]any{
			"meta": map[string]any{
				"title": "Old",
				"score": json.Number("42"),
				"ratio": map[string]any{"v": 0.5},
			},
		}

		// Attack: overwrite protected numeric JSON value 42 with string "42" -> MUST fail!
		_, issStr := MergePatchData(MergePatchOptions{
			Existing:  existing,
			Patch:     map[string]any{"meta": map[string]any{"score": "42"}},
			PostType:  pt,
			ActorKind: domain.ActorKindAPIKey,
		})
		if !hasIssueCode(issStr, "field_not_ai_writable") {
			t.Fatalf("expected field_not_ai_writable when mutating 42 to \"42\", got %+v", issStr)
		}

		// Attack: overwrite protected 0.5 with rational string "1/2" -> MUST fail!
		_, issRat := MergePatchData(MergePatchOptions{
			Existing:  existing,
			Patch:     map[string]any{"meta": map[string]any{"ratio": map[string]any{"v": "1/2"}}},
			PostType:  pt,
			ActorKind: domain.ActorKindUser,
		})
		if !hasIssueCode(issRat, "field_read_only") {
			t.Fatalf("expected field_read_only when mutating 0.5 to \"1/2\", got %+v", issRat)
		}

		// Echoing equivalent numeric representation (42.0, 5e-1) MUST still succeed.
		_, issOK := MergePatchData(MergePatchOptions{
			Existing: existing,
			Patch: map[string]any{
				"meta": map[string]any{
					"title": "New",
					"score": json.Number("42.0"),
					"ratio": map[string]any{"v": json.Number("5e-1")},
				},
			},
			PostType:  pt,
			ActorKind: domain.ActorKindAPIKey,
		})
		if len(issOK) != 0 {
			t.Fatalf("expected echoing numerically equal protected json fields to pass, got %+v", issOK)
		}

		// JSONSchema const, enum, and uniqueItems must distinguish numbers from strings.
		schemaPT := singleFieldPostType(schema.FieldDefinition{
			Key: "cfg", Label: "Config", Type: schema.FieldTypeJSON,
			Constraints: schema.FieldConstraints{
				JSONSchema: json.RawMessage(`{
					"type": "object",
					"properties": {
						"c": {"const": 42},
						"e": {"enum": [1, 2]},
						"u": {"type": "array", "uniqueItems": true}
					}
				}`),
			},
		})
		_, issSchemaBad := ValidateEntry(map[string]any{
			"cfg": map[string]any{"c": "42", "e": "1", "u": []any{1, json.Number("1.0")}},
		}, EntryValidationOptions{PostType: schemaPT})
		if len(issSchemaBad) < 3 {
			t.Fatalf("expected const, enum, and uniqueItems numeric-duplicate violations, got %+v", issSchemaBad)
		}
		_, issSchemaOK := ValidateEntry(map[string]any{
			"cfg": map[string]any{"c": json.Number("42.0"), "e": 1, "u": []any{1, "1", 0.5, "1/2"}},
		}, EntryValidationOptions{PostType: schemaPT})
		if len(issSchemaOK) != 0 {
			t.Fatalf("expected [1, \"1\", 0.5, \"1/2\"] uniqueItems + numeric const/enum to pass, got %+v", issSchemaOK)
		}
	})

	t.Run("JSONSchema rejects extreme and oversized json.Number literals and hardens schemaInt", func(t *testing.T) {
		longFrac := json.Number("1" + strings.Repeat("0", 127) + ".5")
		extremes := []json.Number{
			json.Number("1e400"),
			json.Number("-1e400"),
			json.Number("0.5e-351"),
			longFrac,
		}

		// 1. With type: integer + numeric constraints.
		intPT := singleFieldPostType(schema.FieldDefinition{
			Key: "cfg", Label: "Config", Type: schema.FieldTypeJSON,
			Constraints: schema.FieldConstraints{
				JSONSchema: json.RawMessage(`{"type":"integer","minimum":0,"maximum":10,"multipleOf":7}`),
			},
		})
		for _, n := range extremes {
			_, iss := ValidateEntry(map[string]any{"cfg": n}, EntryValidationOptions{PostType: intPT})
			if !hasIssueCode(iss, "json_schema_violation") {
				t.Errorf("integer schema accepted extreme json.Number %q: %+v", n, iss)
			}
		}

		// 2. Without type keyword (numeric keywords only).
		boundsOnlyPT := singleFieldPostType(schema.FieldDefinition{
			Key: "cfg", Label: "Config", Type: schema.FieldTypeJSON,
			Constraints: schema.FieldConstraints{
				JSONSchema: json.RawMessage(`{"minimum":0,"maximum":10,"multipleOf":7}`),
			},
		})
		for _, n := range extremes {
			_, iss := ValidateEntry(map[string]any{"cfg": n}, EntryValidationOptions{PostType: boundsOnlyPT})
			if !hasIssueCode(iss, "json_schema_violation") {
				t.Errorf("bounds-only schema accepted extreme json.Number %q: %+v", n, iss)
			}
		}

		// 3. schemaInt must not turn maxLength: 1e400 into 0 or overflow minLength: 1e20.
		strPT := singleFieldPostType(schema.FieldDefinition{
			Key: "cfg", Label: "Config", Type: schema.FieldTypeJSON,
			Constraints: schema.FieldConstraints{
				JSONSchema: json.RawMessage(`{"type":"string","maxLength":1e400}`),
			},
		})
		if _, iss := ValidateEntry(map[string]any{"cfg": "hello"}, EntryValidationOptions{PostType: strPT}); len(iss) != 0 {
			t.Fatalf("expected extreme maxLength 1e400 not to collapse to 0, got %+v", iss)
		}
		if _, ok := schemaInt(json.Number("1e20")); ok {
			t.Fatal("expected schemaInt(1e20) to return false instead of overflowing int")
		}
		if _, ok := schemaInt(json.Number("1e400")); ok {
			t.Fatal("expected schemaInt(1e400) to return false")
		}
	})

	t.Run("list of rich_html preserves protected cms-blocks across clear, truncate, and empty overwrite", func(t *testing.T) {
		lockedComp := schema.Component{
			Slug:       "admin_banner",
			Label:      "Admin Banner",
			AIWritable: schema.BoolPtr(false),
			Fields: []schema.FieldDefinition{
				{Key: "text", Label: "Text", Type: schema.FieldTypeString, Required: true},
			},
		}
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "sections", Label: "Sections", Type: schema.FieldTypeList,
			Constraints: schema.FieldConstraints{
				Of: &schema.ListItemSpec{
					Type: schema.FieldTypeRichHTML,
					Constraints: &schema.FieldConstraints{
						AllowedComponents: []string{"admin_banner"},
					},
				},
			},
		})
		comps := map[string]schema.Component{"admin_banner": lockedComp}
		protectedHTML := `<p>Intro</p><cms-block type="admin_banner" data-props='{"text":"Keep"}'></cms-block>`
		existing := map[string]any{"sections": []any{protectedHTML}}

		// clearFields -> rejected
		_, issClear := MergePatchData(MergePatchOptions{
			Existing: existing, ClearFields: []string{"sections"},
			PostType: pt, Components: comps, Mode: ModeDraft, ActorKind: domain.ActorKindAPIKey,
		})
		if !hasIssueCode(issClear, "component_not_ai_writable") {
			t.Fatalf("expected component_not_ai_writable clearing list of rich_html, got %+v", issClear)
		}

		// Truncating to [] -> rejected
		_, issTrunc := MergePatchData(MergePatchOptions{
			Existing: existing, Patch: map[string]any{"sections": []any{}},
			PostType: pt, Components: comps, Mode: ModeDraft, ActorKind: domain.ActorKindAPIKey,
		})
		if !hasIssueCode(issTrunc, "component_not_ai_writable") {
			t.Fatalf("expected component_not_ai_writable truncating list of rich_html, got %+v", issTrunc)
		}

		// Overwriting item with "" -> rejected
		_, issEmpty := MergePatchData(MergePatchOptions{
			Existing: existing, Patch: map[string]any{"sections": []any{""}},
			PostType: pt, Components: comps, Mode: ModeDraft, ActorKind: domain.ActorKindAPIKey,
		})
		if !hasIssueCode(issEmpty, "component_not_ai_writable") {
			t.Fatalf("expected component_not_ai_writable wiping rich_html list item with empty string, got %+v", issEmpty)
		}

		// Preserving the protected cms-block while editing surrounding text -> succeeds!
		editedHTML := `<p>Updated Intro</p><cms-block type="admin_banner" data-props='{"text":"Keep"}'></cms-block>`
		_, issKeep := MergePatchData(MergePatchOptions{
			Existing: existing, Patch: map[string]any{"sections": []any{editedHTML}},
			PostType: pt, Components: comps, Mode: ModeDraft, ActorKind: domain.ActorKindAPIKey,
		})
		if len(issKeep) != 0 {
			t.Fatalf("expected preserving protected cms-block in rich_html list to succeed, got %+v", issKeep)
		}
	})

	t.Run("component with list-nested protected subfields is protected inside cms-block", func(t *testing.T) {
		lockedInner := schema.Component{
			Slug:       "locked_step",
			Label:      "Locked Step",
			AIWritable: schema.BoolPtr(false),
			Fields: []schema.FieldDefinition{
				{Key: "label", Label: "Label", Type: schema.FieldTypeString, Required: true},
			},
		}
		timelineComp := schema.Component{
			Slug:  "timeline",
			Label: "Timeline",
			Fields: []schema.FieldDefinition{
				{
					Key: "items", Label: "Items", Type: schema.FieldTypeList,
					Constraints: schema.FieldConstraints{
						Of: &schema.ListItemSpec{
							Fields: []schema.FieldDefinition{
								{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
								{Key: "auditTag", Label: "Audit Tag", Type: schema.FieldTypeString, AIWritable: schema.BoolPtr(false)},
							},
						},
					},
				},
			},
		}
		refListComp := schema.Component{
			Slug:  "workflow",
			Label: "Workflow",
			Fields: []schema.FieldDefinition{
				{
					Key: "steps", Label: "Steps", Type: schema.FieldTypeList,
					Constraints: schema.FieldConstraints{
						Of: &schema.ListItemSpec{ComponentRef: "locked_step"},
					},
				},
			},
		}
		pt := singleFieldPostType(schema.FieldDefinition{
			Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML,
			Constraints: schema.FieldConstraints{AllowedComponents: []string{"timeline", "workflow"}},
		})
		comps := map[string]schema.Component{
			"locked_step": lockedInner,
			"timeline":    timelineComp,
			"workflow":    refListComp,
		}
		timelineHTML := `<p>Intro</p><cms-block type="timeline" data-props='{"items":[{"auditTag":"SYS","title":"Launch"}]}'></cms-block>`
		workflowHTML := `<p>Intro</p><cms-block type="workflow" data-props='{"steps":[{"label":"Approve"}]}'></cms-block>`

		// Deleting timeline <cms-block> via HTML overwrite MUST be rejected.
		_, issDelTimeline := MergePatchData(MergePatchOptions{
			Existing:   map[string]any{"body": timelineHTML},
			Patch:      map[string]any{"body": `<p>Replaced</p>`},
			PostType:   pt,
			Components: comps,
			Mode:       ModeDraft,
			ActorKind:  domain.ActorKindAPIKey,
		})
		if !hasIssueCode(issDelTimeline, "field_not_ai_writable") {
			t.Fatalf("expected field_not_ai_writable deleting timeline cms-block with list-nested aiWritable:false field, got %+v", issDelTimeline)
		}

		// Clearing body containing workflow <cms-block> (list of non-AI-writable componentRef) MUST be rejected.
		_, issClearWorkflow := MergePatchData(MergePatchOptions{
			Existing:    map[string]any{"body": workflowHTML},
			ClearFields: []string{"body"},
			PostType:    pt,
			Components:  comps,
			Mode:        ModeDraft,
			ActorKind:   domain.ActorKindAPIKey,
		})
		if !hasIssueCode(issClearWorkflow, "field_not_ai_writable") {
			t.Fatalf("expected field_not_ai_writable clearing workflow cms-block with non-AI-writable list componentRef, got %+v", issClearWorkflow)
		}

		// Editing surrounding paragraph via bodyPatches while leaving timeline <cms-block> untouched MUST succeed!
		_, issKeepTimeline := MergePatchData(MergePatchOptions{
			Existing: map[string]any{"body": timelineHTML},
			BodyPatches: map[string][]BodyPatch{
				"body": {{Op: PatchOpReplaceExact, OldHTML: `<p>Intro</p>`, NewHTML: `<p>Updated</p>`}},
			},
			PostType:   pt,
			Components: comps,
			Mode:       ModeDraft,
			ActorKind:  domain.ActorKindAPIKey,
		})
		if len(issKeepTimeline) != 0 {
			t.Fatalf("expected bodyPatches preserving list-nested protected cms-block to succeed, got %+v", issKeepTimeline)
		}
	})
}

func TestValidateJSONRejectsNULByte(t *testing.T) {
	pt := schema.PostType{
		Slug: "configs",
		Fields: []schema.FieldDefinition{
			{Key: "meta", Label: "Meta", Type: schema.FieldTypeJSON},
		},
	}
	for _, tc := range []struct {
		name string
		val  any
	}{
		{"nul_in_string_value", map[string]any{"note": "hello\x00world"}},
		{"nul_in_nested_key", map[string]any{"bad\x00key": "ok"}},
		{"nul_in_array_element", []any{"ok", "bad\x00item"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, issues := ValidateEntry(map[string]any{"meta": tc.val}, EntryValidationOptions{
				PostType: pt,
				Mode:     ModeDraft,
			})
			if !hasIssueCode(issues, "invalid_json") {
				t.Fatalf("expected invalid_json for %s, got %+v", tc.name, issues)
			}
		})
	}
	if _, issues := ValidateEntry(map[string]any{"meta": map[string]any{"ok": "clean"}}, EntryValidationOptions{
		PostType: pt,
		Mode:     ModeDraft,
	}); len(issues) != 0 {
		t.Fatalf("expected valid json without NUL bytes to pass, got %+v", issues)
	}
}
