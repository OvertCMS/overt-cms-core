package schema_test

import (
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func buildRichHTMLComponentLadder(levels int) ([]schema.Component, map[string]schema.Component) {
	comps := make([]schema.Component, levels)
	compMap := make(map[string]schema.Component, levels)
	for i := levels - 1; i >= 0; i-- {
		slug := fmt.Sprintf("ladder_%02d", i)
		var fields []schema.FieldDefinition
		if i == levels-1 {
			fields = []schema.FieldDefinition{
				{Key: "leaf", Label: "Leaf", Type: schema.FieldTypeString, Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(100)}},
			}
		} else {
			nextSlug := fmt.Sprintf("ladder_%02d", i+1)
			fields = []schema.FieldDefinition{
				{Key: "rich_a", Label: "Rich A", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{nextSlug}}},
				{Key: "rich_b", Label: "Rich B", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{nextSlug}}},
			}
		}
		c := schema.Component{
			Slug:   slug,
			Label:  fmt.Sprintf("Ladder %02d", i),
			Fields: fields,
		}
		comps[i] = c
		compMap[slug] = c
	}
	return comps, compMap
}

func TestSchemaFingerprintAndValidationDoSProtection(t *testing.T) {
	t.Run("20-level component ladder fingerprints in <50ms with bounded memory and transitive sensitivity", func(t *testing.T) {
		comps, compMap := buildRichHTMLComponentLadder(20)
		pt := schema.PostType{
			Slug:         "articles",
			SingularName: "Article",
			PluralName:   "Articles",
			Fields: []schema.FieldDefinition{
				{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"ladder_00"}}},
			},
		}

		runtime.GC()
		var mBefore, mAfter runtime.MemStats
		runtime.ReadMemStats(&mBefore)

		start := time.Now()
		fp1 := schema.ComputeSiteSchemaFingerprint(comps, []schema.PostType{pt})
		elapsed := time.Since(start)

		runtime.ReadMemStats(&mAfter)
		if elapsed >= 50*time.Millisecond {
			t.Fatalf("ComputeSiteSchemaFingerprint took %v (>= 50ms) on 20-level component DAG", elapsed)
		}
		// Total allocated bytes for a 20-component DAG must stay tiny (< 8 MiB, vs gigabytes for 4^N blowup).
		if delta := mAfter.TotalAlloc - mBefore.TotalAlloc; delta > 8<<20 {
			t.Fatalf("ComputeSiteSchemaFingerprint allocated %d bytes (> 8 MiB) on 20-level component DAG", delta)
		}

		// Deterministic across repeated calls.
		fp2 := schema.ComputeSiteSchemaFingerprint(comps, []schema.PostType{pt})
		if fp1 != fp2 {
			t.Fatalf("fingerprint not deterministic: %s vs %s", fp1, fp2)
		}
		ptFP1 := schema.ComputePostTypeFingerprint(pt, compMap)

		// Cosmetic change on deepest leaf must NOT change site or post-type fingerprint.
		compsCosmetic, compMapCosmetic := buildRichHTMLComponentLadder(20)
		compsCosmetic[19].Label = "Renamed Leaf"
		compsCosmetic[19].Instruction = "Cosmetic guidance update"
		compMapCosmetic["ladder_19"] = compsCosmetic[19]
		if got := schema.ComputeSiteSchemaFingerprint(compsCosmetic, []schema.PostType{pt}); got != fp1 {
			t.Fatalf("cosmetic leaf change altered site fingerprint: %s vs %s", got, fp1)
		}
		if got := schema.ComputePostTypeFingerprint(pt, compMapCosmetic); got != ptFP1 {
			t.Fatalf("cosmetic leaf change altered post type fingerprint: %s vs %s", got, ptFP1)
		}

		// Structural change on deepest leaf (20 levels down!) MUST propagate to both site and post-type fingerprints.
		compsMut, compMapMut := buildRichHTMLComponentLadder(20)
		compsMut[19].Fields[0].Constraints.MaxLength = schema.IntPtr(250)
		compMapMut["ladder_19"] = compsMut[19]
		if got := schema.ComputeSiteSchemaFingerprint(compsMut, []schema.PostType{pt}); got == fp1 {
			t.Fatal("structural change on deepest transitive component did not alter site fingerprint")
		}
		if got := schema.ComputePostTypeFingerprint(pt, compMapMut); got == ptFP1 {
			t.Fatal("structural change on deepest transitive component did not alter post type fingerprint")
		}
	})

	t.Run("20-level rich_html component ladder rejected in <50ms for exceeding MaxCMSBlockDepth", func(t *testing.T) {
		comps, compMap := buildRichHTMLComponentLadder(20)

		start := time.Now()
		issues := schema.ValidateComponent(comps[0], compMap)
		elapsed := time.Since(start)

		if elapsed >= 50*time.Millisecond {
			t.Fatalf("ValidateComponent took %v (>= 50ms) on 20-level component DAG", elapsed)
		}
		if !hasIssueCode(issues, "max_nesting_depth_exceeded") {
			t.Fatalf("expected max_nesting_depth_exceeded on 20-level ladder (MaxCMSBlockDepth=%d), got %+v", schema.MaxCMSBlockDepth, issues)
		}

		// A chain right at MaxCMSBlockDepth (16 hops = 17 components: ladder_00 -> ... -> ladder_16) is allowed on ValidateComponent.
		okComps, okMap := buildRichHTMLComponentLadder(schema.MaxCMSBlockDepth + 1)
		if okIssues := schema.ValidateComponent(okComps[0], okMap); len(okIssues) != 0 {
			t.Fatalf("expected %d-hop rich_html chain to pass ValidateComponent, got %+v", schema.MaxCMSBlockDepth, okIssues)
		}

		// 17 hops (18 components) exceeds MaxCMSBlockDepth and is rejected.
		tooDeepComps, tooDeepMap := buildRichHTMLComponentLadder(schema.MaxCMSBlockDepth + 2)
		if deepIssues := schema.ValidateComponent(tooDeepComps[0], tooDeepMap); !hasIssueCode(deepIssues, "max_nesting_depth_exceeded") {
			t.Fatalf("expected %d-hop rich_html chain to fail ValidateComponent, got %+v", schema.MaxCMSBlockDepth+1, deepIssues)
		}
	})

	t.Run("MaxComponentsPerSite and MaxFieldsPerDefinition are enforced", func(t *testing.T) {
		// 256 existing components + 1 new component = 257 > MaxComponentsPerSite (256)
		existing := make(map[string]schema.Component, schema.MaxComponentsPerSite)
		for i := 0; i < schema.MaxComponentsPerSite; i++ {
			slug := fmt.Sprintf("comp_%03d", i)
			existing[slug] = schema.Component{
				Slug:   slug,
				Label:  slug,
				Fields: []schema.FieldDefinition{{Key: "v", Label: "V", Type: schema.FieldTypeString}},
			}
		}
		extra := schema.Component{
			Slug:   "comp_overflow",
			Label:  "Overflow",
			Fields: []schema.FieldDefinition{{Key: "v", Label: "V", Type: schema.FieldTypeString}},
		}
		if issues := schema.ValidateComponent(extra, existing); !hasIssueCode(issues, "max_components_exceeded") {
			t.Fatalf("expected max_components_exceeded for %d components, got %+v", schema.MaxComponentsPerSite+1, issues)
		}

		// 257 fields > MaxFieldsPerDefinition (256)
		tooManyFields := make([]schema.FieldDefinition, schema.MaxFieldsPerDefinition+1)
		for i := range tooManyFields {
			tooManyFields[i] = schema.FieldDefinition{
				Key:   fmt.Sprintf("f_%03d", i),
				Label: fmt.Sprintf("Field %d", i),
				Type:  schema.FieldTypeString,
			}
		}
		bigComp := schema.Component{Slug: "big_comp", Label: "Big Comp", Fields: tooManyFields}
		if issues := schema.ValidateComponent(bigComp, nil); !hasIssueCode(issues, "max_fields_exceeded") {
			t.Fatalf("expected max_fields_exceeded on component, got %+v", issues)
		}
		bigPT := schema.PostType{Slug: "big_pt", SingularName: "Big", PluralName: "Bigs", Fields: tooManyFields}
		if issues := schema.ValidatePostType(bigPT, nil); !hasIssueCode(issues, "max_fields_exceeded") {
			t.Fatalf("expected max_fields_exceeded on post type, got %+v", issues)
		}
	})

	t.Run("16x3 component ladder drift classification and cyclic fingerprint stay linear (<50ms, <8MiB)", func(t *testing.T) {
		build3BranchLadder := func(levels int) ([]schema.Component, map[string]schema.Component) {
			comps := make([]schema.Component, levels)
			compMap := make(map[string]schema.Component, levels)
			for i := levels - 1; i >= 0; i-- {
				slug := fmt.Sprintf("tri_%02d", i)
				var fields []schema.FieldDefinition
				if i == levels-1 {
					fields = []schema.FieldDefinition{
						{Key: "leaf", Label: "Leaf", Type: schema.FieldTypeString, Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(100)}},
					}
				} else {
					nextSlug := fmt.Sprintf("tri_%02d", i+1)
					fields = []schema.FieldDefinition{
						{Key: "a", Label: "A", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: nextSlug}},
						{Key: "b", Label: "B", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: nextSlug}},
						{Key: "c", Label: "C", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{nextSlug}}},
					}
				}
				c := schema.Component{Slug: slug, Label: slug, Fields: fields}
				comps[i] = c
				compMap[slug] = c
			}
			return comps, compMap
		}

		oldComps, oldMap := build3BranchLadder(16)
		newComps, newMap := build3BranchLadder(16)
		// Label-only edit on root + breaking edit on deepest leaf.
		newComps[0].Label = "Renamed Root"
		newMap["tri_00"] = newComps[0]
		newComps[15].Fields[0].Constraints.MaxLength = schema.IntPtr(50)
		newMap["tri_15"] = newComps[15]

		pt := schema.PostType{
			Slug: "articles", SingularName: "Article", PluralName: "Articles",
			Fields: []schema.FieldDefinition{
				{Key: "root", Label: "Root", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "tri_00"}},
			},
		}

		runtime.GC()
		var mBefore, mAfter runtime.MemStats
		runtime.ReadMemStats(&mBefore)
		start := time.Now()
		compDrift := schema.ClassifyComponentDrift(oldComps[0], newComps[0], oldMap, newMap)
		ptDrift := schema.ClassifyPostTypeDrift(pt, pt, oldMap, newMap)
		siteDrift := schema.ClassifySiteDrift(oldComps, newComps, []schema.PostType{pt}, []schema.PostType{pt})
		elapsed := time.Since(start)
		runtime.ReadMemStats(&mAfter)

		if elapsed >= 50*time.Millisecond {
			t.Fatalf("16x3 ladder drift classification took %v (>= 50ms)", elapsed)
		}
		if delta := mAfter.TotalAlloc - mBefore.TotalAlloc; delta > 8<<20 {
			t.Fatalf("16x3 ladder drift classification allocated %d bytes (> 8 MiB)", delta)
		}
		if !compDrift.Breaking || !ptDrift.Breaking || !siteDrift.Breaking {
			t.Fatalf("expected breaking leaf change to be detected across component/postType/site drift: %v/%v/%v", compDrift.Breaking, ptDrift.Breaking, siteDrift.Breaking)
		}

		// Legacy cyclic 16x3 ladder: leaf points back to root. Fingerprint MUST remain linear & deterministic.
		cyclicComps, _ := build3BranchLadder(16)
		cyclicComps[15].Fields = append(cyclicComps[15].Fields, schema.FieldDefinition{
			Key: "back", Label: "Back", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "tri_00"},
		})
		startCycle := time.Now()
		fp1 := schema.ComputeSiteSchemaFingerprint(cyclicComps, []schema.PostType{pt})
		fp2 := schema.ComputeSiteSchemaFingerprint(cyclicComps, []schema.PostType{pt})
		if time.Since(startCycle) >= 50*time.Millisecond {
			t.Fatalf("legacy cyclic 16x3 fingerprint took %v (>= 50ms)", time.Since(startCycle))
		}
		if fp1 == "" || fp1 != fp2 {
			t.Fatalf("legacy cyclic fingerprint non-deterministic: %q vs %q", fp1, fp2)
		}
	})
}
