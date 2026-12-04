package schema_test

import (
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestComputePostTypeIndexSignatureIgnoresNonIndexEdits(t *testing.T) {
	max100 := 100
	max200 := 200
	base := schema.PostType{
		Slug: "articles",
		Kind: schema.PostTypeKindCollection,
		Fields: []schema.FieldDefinition{
			{Key: "title", Type: schema.FieldTypeText, Label: "Title", Filterable: true, Constraints: schema.FieldConstraints{MaxLength: &max100}},
			{Key: "summary", Type: schema.FieldTypeText, Label: "Summary"},
		},
	}
	baseSig := schema.ComputePostTypeIndexSignature(base, nil)

	// Non-index edits (changing maxLength, label, adding optional unindexed field) MUST keep the exact same IndexSignature.
	nonIndexEdited := schema.PostType{
		Slug: "articles",
		Kind: schema.PostTypeKindCollection,
		Fields: []schema.FieldDefinition{
			{Key: "title", Type: schema.FieldTypeText, Label: "Article Title", Filterable: true, Constraints: schema.FieldConstraints{MaxLength: &max200}},
			{Key: "summary", Type: schema.FieldTypeText, Label: "Summary", Required: true},
			{Key: "subtitle", Type: schema.FieldTypeText, Label: "Subtitle"},
		},
	}
	if got := schema.ComputePostTypeIndexSignature(nonIndexEdited, nil); got != baseSig {
		t.Fatalf("non-index schema edit changed IndexSignature: %s != %s", got, baseSig)
	}

	// Index-relevant edit (making subtitle filterable, or adding rich_html) MUST change IndexSignature.
	indexEdited := schema.PostType{
		Slug: "articles",
		Kind: schema.PostTypeKindCollection,
		Fields: []schema.FieldDefinition{
			{Key: "title", Type: schema.FieldTypeText, Label: "Title", Filterable: true, Constraints: schema.FieldConstraints{MaxLength: &max100}},
			{Key: "summary", Type: schema.FieldTypeText, Label: "Summary", Filterable: true},
		},
	}
	if got := schema.ComputePostTypeIndexSignature(indexEdited, nil); got == baseSig {
		t.Fatal("expected filterable flag change to change IndexSignature")
	}
}
