package validate_test

import (
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

func TestExtractCMSBlockSlugCountsNestedMultisetAndOrphanFallback(t *testing.T) {
	comps := map[string]schema.Component{
		"callout": {
			Slug: "callout",
			Fields: []schema.FieldDefinition{
				{Key: "body", Type: schema.FieldTypeRichHTML, Label: "Body"},
			},
		},
		"badge": {
			Slug: "badge",
			Fields: []schema.FieldDefinition{
				{Key: "text", Type: schema.FieldTypeText, Label: "Text"},
			},
		},
	}

	// 1. Nested blocks inside a callout must be counted as a TRUE multiset (2 badges, not 1!).
	raw := `<p>hi</p><cms-block type="callout" data-props='{"body":"<cms-block type=\"badge\" data-props=\"{}\"></cms-block><cms-block type=\"badge\" data-props=\"{}\"></cms-block>"}'></cms-block>`
	counts := validate.ExtractCMSBlockSlugCountsFromHTML(raw, comps)
	if counts["callout"] != 1 || counts["badge"] != 2 {
		t.Fatalf("expected multiset counts callout=1 badge=2, got %+v", counts)
	}

	// 2. Orphan/deleted container component must STILL extract nested <cms-block> tags via fallback.
	orphanRaw := `<cms-block type="deleted_container" data-props='{"body":"<cms-block type=\"badge\" data-props=\"{}\"></cms-block>"}'></cms-block>`
	orphanCounts := validate.ExtractCMSBlockSlugCountsFromHTML(orphanRaw, comps)
	if orphanCounts["deleted_container"] != 1 || orphanCounts["badge"] != 1 {
		t.Fatalf("expected orphan fallback counts deleted_container=1 badge=1, got %+v", orphanCounts)
	}
}
