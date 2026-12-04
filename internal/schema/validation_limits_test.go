package schema_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestDriftDetectsBreakingTypeChangeInMixedInlineRefAfterSiblingVisit(t *testing.T) {
	// Sibling field 'a' visits component 'shared' first; sibling field 'b'
	// switches from ComponentRef:'shared' to inline fields with a breaking string->number
	// type change on field 'val'. Drift MUST classify this as Breaking!
	shared := schema.Component{
		Slug:  "shared",
		Label: "Shared",
		Fields: []schema.FieldDefinition{
			{Key: "val", Label: "Val", Type: schema.FieldTypeString},
		},
	}
	comps := map[string]schema.Component{"shared": shared}

	oldPT := schema.PostType{
		Slug: "docs",
		Fields: []schema.FieldDefinition{
			{Key: "a", Label: "A", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "shared"}},
			{Key: "b", Label: "B", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "shared"}},
		},
	}
	newPT := schema.PostType{
		Slug: "docs",
		Fields: []schema.FieldDefinition{
			{Key: "a", Label: "A", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "shared"}},
			{
				Key:   "b",
				Label: "B",
				Type:  schema.FieldTypeObject,
				Constraints: schema.FieldConstraints{
					Fields: []schema.FieldDefinition{
						{Key: "val", Label: "Val", Type: schema.FieldTypeNumber},
					},
				},
			},
		},
	}

	report := schema.ClassifyPostTypeDrift(oldPT, newPT, comps, comps)
	if !report.Breaking {
		t.Fatalf("expected breaking drift for string->number change after sibling shared visit, got %+v", report)
	}
}

func TestLarge256ComponentSchemaFingerprintsAndSiteDriftStayFast(t *testing.T) {
	// 256 valid components referencing leaf components.
	comps := make([]schema.Component, 0, 256)
	compMap := make(map[string]schema.Component, 256)
	for i := 0; i < 64; i++ {
		c := schema.Component{
			Slug:  fmt.Sprintf("leaf_%03d", i),
			Label: fmt.Sprintf("Leaf %d", i),
			Fields: []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: schema.FieldTypeString},
			},
		}
		comps = append(comps, c)
		compMap[c.Slug] = c
	}
	for i := 0; i < 192; i++ {
		var fields []schema.FieldDefinition
		for j := 0; j < 8; j++ {
			fields = append(fields, schema.FieldDefinition{
				Key:   fmt.Sprintf("ref_%d", j),
				Label: fmt.Sprintf("Ref %d", j),
				Type:  schema.FieldTypeObject,
				Constraints: schema.FieldConstraints{
					ComponentRef: fmt.Sprintf("leaf_%03d", (i+j)%64),
				},
			})
		}
		c := schema.Component{
			Slug:   fmt.Sprintf("parent_%03d", i),
			Label:  fmt.Sprintf("Parent %d", i),
			Fields: fields,
		}
		comps = append(comps, c)
		compMap[c.Slug] = c
	}

	pt := schema.PostType{
		Slug: "pages",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString},
			{Key: "p0", Label: "P0", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "parent_000"}},
		},
	}

	start := time.Now()
	compFPs, ptFPs := schema.ComputeAllFingerprints(compMap, []schema.PostType{pt})
	if len(compFPs) != 256 || ptFPs["pages"] == "" {
		t.Fatalf("unexpected fingerprint counts: comps=%d pts=%d", len(compFPs), len(ptFPs))
	}
	for i := range comps {
		comps[i].SchemaFingerprint = compFPs[comps[i].Slug]
	}
	pt.SchemaFingerprint = ptFPs["pages"]

	// Clone with one leaf label change and classify full site drift.
	newComps := make([]schema.Component, len(comps))
	copy(newComps, comps)
	newComps[0].Label = "Leaf 0 Updated"

	drift := schema.ClassifySiteDrift(comps, newComps, []schema.PostType{pt}, []schema.PostType{pt})
	elapsed := time.Since(start)
	if drift.Breaking {
		t.Fatalf("expected non-breaking label change, got breaking: %+v", drift.BreakingChanges)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("256-component fingerprint+site-drift took %v (expected well under 2s)", elapsed)
	}
}
