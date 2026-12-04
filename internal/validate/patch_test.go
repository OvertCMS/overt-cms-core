package validate

import (
	"context"
	"fmt"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestApplyBodyPatches(t *testing.T) {
	baseOpts := HTMLOptions{
		FieldPath:        "body",
		FieldLabel:       "Body",
		FieldInstruction: "Use clean semantic paragraphs",
	}

	t.Run("replace_exact single match succeeds", func(t *testing.T) {
		res, issues := ApplyBodyPatches(`<p>Hello old world</p>`, []BodyPatch{
			{Op: PatchOpReplaceExact, OldHTML: "old world", NewHTML: "<strong>new world</strong>"},
		}, baseOpts)
		if len(issues) != 0 {
			t.Fatalf("expected no issues, got %+v", issues)
		}
		if res.CanonicalHTML != `<p>Hello <strong>new world</strong></p>` {
			t.Fatalf("unexpected canonical HTML: %s", res.CanonicalHTML)
		}
	})

	t.Run("append_after single match succeeds", func(t *testing.T) {
		res, issues := ApplyBodyPatches(`<h2>Intro</h2><p>First</p>`, []BodyPatch{
			{Op: PatchOpAppendAfter, AnchorHTML: "<p>First</p>", InsertHTML: "<p>Second</p>"},
		}, baseOpts)
		if len(issues) != 0 {
			t.Fatalf("expected no issues, got %+v", issues)
		}
		if res.CanonicalHTML != `<h2>Intro</h2><p>First</p><p>Second</p>` {
			t.Fatalf("unexpected canonical HTML: %s", res.CanonicalHTML)
		}
	})

	t.Run("prepend_before single match succeeds", func(t *testing.T) {
		res, issues := ApplyBodyPatches(`<h2>Intro</h2><p>Body</p>`, []BodyPatch{
			{Op: PatchOpPrependBefore, AnchorHTML: "<h2>Intro</h2>", InsertHTML: "<p>Lead</p>"},
		}, baseOpts)
		if len(issues) != 0 {
			t.Fatalf("expected no issues, got %+v", issues)
		}
		if res.CanonicalHTML != `<p>Lead</p><h2>Intro</h2><p>Body</p>` {
			t.Fatalf("unexpected canonical HTML: %s", res.CanonicalHTML)
		}
	})

	t.Run("sequential patches compose cleanly", func(t *testing.T) {
		res, issues := ApplyBodyPatches(`<p>A</p><p>B</p>`, []BodyPatch{
			{Op: PatchOpReplaceExact, OldHTML: "<p>A</p>", NewHTML: "<p>Alpha</p>"},
			{Op: PatchOpAppendAfter, AnchorHTML: "<p>Alpha</p>", InsertHTML: "<p>Middle</p>"},
			{Op: PatchOpPrependBefore, AnchorHTML: "<p>B</p>", InsertHTML: "<hr>"},
		}, baseOpts)
		if len(issues) != 0 {
			t.Fatalf("expected no issues, got %+v", issues)
		}
		if res.CanonicalHTML != `<p>Alpha</p><p>Middle</p><hr/><p>B</p>` {
			t.Fatalf("unexpected canonical HTML: %s", res.CanonicalHTML)
		}
	})

	t.Run("0-match returns patch_target_not_found", func(t *testing.T) {
		for _, p := range []BodyPatch{
			{Op: PatchOpReplaceExact, OldHTML: "<p>Missing</p>", NewHTML: "<p>X</p>"},
			{Op: PatchOpAppendAfter, AnchorHTML: "<p>Missing</p>", InsertHTML: "<p>X</p>"},
			{Op: PatchOpPrependBefore, AnchorHTML: "<p>Missing</p>", InsertHTML: "<p>X</p>"},
		} {
			_, issues := ApplyBodyPatches(`<p>Present</p>`, []BodyPatch{p}, baseOpts)
			iss := findIssueByCode(issues, "patch_target_not_found")
			if iss == nil {
				t.Fatalf("op %s: expected patch_target_not_found, got %+v", p.Op, issues)
			}
			if iss.Label != "Body" || iss.Instruction != "Use clean semantic paragraphs" {
				t.Errorf("op %s: missing label/instruction echo: %+v", p.Op, iss)
			}
		}
	})

	t.Run(">1-match returns patch_target_ambiguous with matchCount", func(t *testing.T) {
		for _, p := range []BodyPatch{
			{Op: PatchOpReplaceExact, OldHTML: "<p>Dup</p>", NewHTML: "<p>New</p>"},
			{Op: PatchOpAppendAfter, AnchorHTML: "<p>Dup</p>", InsertHTML: "<p>New</p>"},
			{Op: PatchOpPrependBefore, AnchorHTML: "<p>Dup</p>", InsertHTML: "<p>New</p>"},
		} {
			_, issues := ApplyBodyPatches(`<p>Dup</p><p>Dup</p><p>Dup</p>`, []BodyPatch{p}, baseOpts)
			iss := findIssueByCode(issues, "patch_target_ambiguous")
			if iss == nil {
				t.Fatalf("op %s: expected patch_target_ambiguous, got %+v", p.Op, issues)
			}
			if got, ok := iss.Constraint["matchCount"].(int); !ok || got != 3 {
				t.Errorf("op %s: expected matchCount=3 in constraint, got %+v", p.Op, iss.Constraint)
			}
		}
	})

	t.Run("empty target returns patch_target_required", func(t *testing.T) {
		_, issues := ApplyBodyPatches(`<p>Hi</p>`, []BodyPatch{
			{Op: PatchOpReplaceExact, OldHTML: "", NewHTML: "<p>X</p>"},
		}, baseOpts)
		if !hasIssueCode(issues, "patch_target_required") {
			t.Fatalf("expected patch_target_required, got %+v", issues)
		}
	})

	t.Run("invalid op returns invalid_patch_op", func(t *testing.T) {
		_, issues := ApplyBodyPatches(`<p>Hi</p>`, []BodyPatch{
			{Op: "delete_all"},
		}, baseOpts)
		if !hasIssueCode(issues, "invalid_patch_op") {
			t.Fatalf("expected invalid_patch_op, got %+v", issues)
		}
	})

	t.Run("XSS injection via patch is rejected in strict mode", func(t *testing.T) {
		_, issues := ApplyBodyPatches(`<p>Safe</p>`, []BodyPatch{
			{Op: PatchOpAppendAfter, AnchorHTML: "<p>Safe</p>", InsertHTML: `<script>alert("xss")</script>`},
		}, baseOpts)
		if !hasIssueCode(issues, "disallowed_html_tag") {
			t.Fatalf("expected disallowed_html_tag for script injection via patch, got %+v", issues)
		}
	})

	t.Run("XSS injection via patch is sanitized with warnings in sanitize mode", func(t *testing.T) {
		opts := baseOpts
		opts.Constraints = schema.FieldConstraints{Strictness: schema.StrictnessSanitize}
		res, issues := ApplyBodyPatches(`<p>Safe</p>`, []BodyPatch{
			{Op: PatchOpAppendAfter, AnchorHTML: "<p>Safe</p>", InsertHTML: `<script>evil()</script><p>After</p>`},
		}, opts)
		if len(issues) != 0 {
			t.Fatalf("expected no issues in sanitize mode, got %+v", issues)
		}
		if res.CanonicalHTML != `<p>Safe</p><p>After</p>` {
			t.Fatalf("unexpected sanitized patch HTML: %s", res.CanonicalHTML)
		}
		if len(res.Warnings) == 0 {
			t.Fatalf("expected warnings when sanitize strips script in patch")
		}
	})

	t.Run("bodyPatches refuses matching inside cms-block data-props attribute", func(t *testing.T) {
		doc := `<p>Intro</p><cms-block type="cta" data-props='{"label":"SecretInsideProps"}'></cms-block>`
		_, issues := ApplyBodyPatches(doc, []BodyPatch{
			{Op: PatchOpReplaceExact, OldHTML: "SecretInsideProps", NewHTML: "Corrupted"},
		}, baseOpts)
		if !hasIssueCode(issues, "patch_target_inside_cms_block") {
			t.Fatalf("expected patch_target_inside_cms_block, got %+v", issues)
		}
	})

	t.Run("rejects more than MaxBodyPatchesPerField patches on a single field", func(t *testing.T) {
		patches := make([]BodyPatch, MaxBodyPatchesPerField+1)
		for i := range patches {
			patches[i] = BodyPatch{Op: PatchOpAppendAfter, AnchorHTML: "<p>A</p>", InsertHTML: "<p>B</p>"}
		}
		_, issues := ApplyBodyPatches(`<p>A</p>`, patches, baseOpts)
		if !hasIssueCode(issues, "too_many_body_patches") {
			t.Fatalf("expected too_many_body_patches for %d patches, got %+v", len(patches), issues)
		}
	})

	t.Run("ApplyBodyPatchesContext respects context cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, issues := ApplyBodyPatchesContext(ctx, `<p>Hello</p>`, []BodyPatch{
			{Op: PatchOpReplaceExact, OldHTML: "Hello", NewHTML: "World"},
		}, baseOpts)
		if !hasIssueCode(issues, "request_canceled") {
			t.Fatalf("expected request_canceled for canceled context, got %+v", issues)
		}
	})

	t.Run("MergePatchData rejects >MaxBodyPatchesPerField and >MaxBodyPatchesPerRequest", func(t *testing.T) {
		// 5 rich_html fields, each with 60 patches = 300 > MaxBodyPatchesPerRequest (256).
		pt := schema.PostType{
			Slug:         "articles",
			SingularName: "Article",
			PluralName:   "Articles",
		}
		existing := map[string]any{}
		bodyPatches := map[string][]BodyPatch{}
		for i := 0; i < 5; i++ {
			key := fmt.Sprintf("body_%d", i)
			pt.Fields = append(pt.Fields, schema.FieldDefinition{
				Key:   key,
				Label: key,
				Type:  schema.FieldTypeRichHTML,
			})
			existing[key] = "<p>Initial</p>"
			list := make([]BodyPatch, 60)
			for j := range list {
				list[j] = BodyPatch{Op: PatchOpAppendAfter, AnchorHTML: "<p>Initial</p>", InsertHTML: "<p>More</p>"}
			}
			bodyPatches[key] = list
		}

		_, totalIssues := MergePatchData(MergePatchOptions{
			PostType:    pt,
			Existing:    existing,
			BodyPatches: bodyPatches,
		})
		if !hasIssueCode(totalIssues, "too_many_body_patches") {
			t.Fatalf("expected too_many_body_patches for 300 total patches across fields, got %+v", totalIssues)
		}

		// Single field with MaxBodyPatchesPerField+1 (65) patches -> rejected cleanly.
		perFieldPatches := make([]BodyPatch, MaxBodyPatchesPerField+1)
		for i := range perFieldPatches {
			perFieldPatches[i] = BodyPatch{Op: PatchOpAppendAfter, AnchorHTML: "<p>Initial</p>", InsertHTML: "<p>More</p>"}
		}
		_, fieldIssues := MergePatchData(MergePatchOptions{
			PostType:    pt,
			Existing:    existing,
			BodyPatches: map[string][]BodyPatch{"body_0": perFieldPatches},
		})
		if !hasIssueCode(fieldIssues, "too_many_body_patches") {
			t.Fatalf("expected too_many_body_patches for %d patches on one field, got %+v", len(perFieldPatches), fieldIssues)
		}
	})

	t.Run("MergePatchDataContext aborts bodyPatches when ctx is canceled", func(t *testing.T) {
		pt := schema.PostType{
			Slug:         "articles",
			SingularName: "Article",
			PluralName:   "Articles",
			Fields: []schema.FieldDefinition{
				{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML},
			},
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, issues := MergePatchDataContext(ctx, MergePatchOptions{
			PostType: pt,
			Existing: map[string]any{"body": "<p>Hello</p>"},
			BodyPatches: map[string][]BodyPatch{
				"body": {
					{Op: PatchOpReplaceExact, OldHTML: "<p>Hello</p>", NewHTML: "<p>World</p>"},
				},
			},
		})
		if !hasIssueCode(issues, "request_canceled") {
			t.Fatalf("expected request_canceled from MergePatchDataContext with canceled ctx, got %+v", issues)
		}
	})
}
