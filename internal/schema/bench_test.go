package schema

import (
	"fmt"
	"testing"
)

func BenchmarkComputeSiteSchemaFingerprint_TypicalSite(b *testing.B) {
	components := make([]Component, 0, 12)
	for i := 0; i < 12; i++ {
		components = append(components, Component{
			Slug:  fmt.Sprintf("comp_%02d", i),
			Label: fmt.Sprintf("Component %d", i),
			Fields: []FieldDefinition{
				{Key: "heading", Label: "Heading", Type: FieldTypeString, Required: true},
				{Key: "copy", Label: "Copy", Type: FieldTypeText},
				{Key: "ctaUrl", Label: "CTA URL", Type: FieldTypeURL},
			},
		})
	}
	postTypes := make([]PostType, 0, 8)
	for i := 0; i < 8; i++ {
		postTypes = append(postTypes, PostType{
			Slug:         fmt.Sprintf("type_%02d", i),
			SingularName: fmt.Sprintf("Type %d", i),
			PluralName:   fmt.Sprintf("Types %d", i),
			Kind:         PostTypeKindCollection,
			Fields: []FieldDefinition{
				{Key: "title", Label: "Title", Type: FieldTypeString, Required: true},
				{Key: "slug", Label: "Slug", Type: FieldTypeSlug, Required: true},
				{Key: "body", Label: "Body", Type: FieldTypeRichHTML, Constraints: FieldConstraints{AllowedComponents: []string{"comp_00", "comp_01", "comp_02"}}},
				{Key: "hero", Label: "Hero", Type: FieldTypeObject, Constraints: FieldConstraints{ComponentRef: fmt.Sprintf("comp_%02d", i%12)}},
			},
		})
	}

	b.ReportAllocs()
	var fp string
	for b.Loop() {
		fp = ComputeSiteSchemaFingerprint(components, postTypes)
	}
	_ = fp
}
