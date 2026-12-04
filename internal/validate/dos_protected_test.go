package validate_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

func TestProtectedBlockCheckLinearOn16x3ComponentLadder(t *testing.T) {
	const levels = 16
	comps := make(map[string]schema.Component, levels)
	for i := levels - 1; i >= 0; i-- {
		slug := fmt.Sprintf("blk_%02d", i)
		var fields []schema.FieldDefinition
		if i == levels-1 {
			fields = []schema.FieldDefinition{
				{Key: "leaf", Label: "Leaf", Type: schema.FieldTypeString},
			}
		} else {
			nextSlug := fmt.Sprintf("blk_%02d", i+1)
			fields = []schema.FieldDefinition{
				{Key: "a", Label: "A", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: nextSlug}},
				{Key: "b", Label: "B", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: nextSlug}},
				{Key: "c", Label: "C", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{nextSlug}}},
			}
		}
		comps[slug] = schema.Component{Slug: slug, Label: slug, Fields: fields}
	}

	pt := schema.PostType{
		Slug: "articles", SingularName: "Article", PluralName: "Articles",
		Fields: []schema.FieldDefinition{
			{
				Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML,
				Constraints: schema.FieldConstraints{AllowedComponents: []string{"blk_00"}},
			},
		},
	}

	existing := map[string]any{
		"body": `<p>Intro</p><cms-block type="blk_00" data-props='{}'></cms-block>`,
	}
	incoming := map[string]any{
		"body": `<p>Updated</p>`,
	}

	start := time.Now()
	_, issues := validate.MergePatchData(validate.MergePatchOptions{
		Existing:   existing,
		Patch:      incoming,
		PostType:   pt,
		Components: comps,
		Mode:       validate.ModeDraft,
		ActorKind:  domain.ActorKindAPIKey,
	})
	elapsed := time.Since(start)
	if elapsed >= 50*time.Millisecond {
		t.Fatalf("protected-block validation on 16x3 ladder took %v (>= 50ms)", elapsed)
	}
	if len(issues) != 0 {
		t.Fatalf("expected clean 16x3 ladder block removal to succeed, got issues: %+v", issues)
	}

	// Mark deepest leaf read-only; removing the block MUST still be rejected in <50ms!
	leafComp := comps["blk_15"]
	leafComp.Fields[0].ReadOnly = true
	comps["blk_15"] = leafComp

	startRO := time.Now()
	_, issuesRO := validate.MergePatchData(validate.MergePatchOptions{
		Existing:   existing,
		Patch:      incoming,
		PostType:   pt,
		Components: comps,
		Mode:       validate.ModeDraft,
		ActorKind:  domain.ActorKindAPIKey,
	})
	if time.Since(startRO) >= 50*time.Millisecond {
		t.Fatalf("protected-block read-only check on 16x3 ladder took %v (>= 50ms)", time.Since(startRO))
	}
	if len(issuesRO) == 0 {
		t.Fatal("expected removing block with read-only deepest leaf to be rejected")
	}
}
