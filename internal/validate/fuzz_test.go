package validate

import (
	"context"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func assertSafeCanonicalHTML(t *testing.T, canonical string) {
	t.Helper()
	if canonical == "" {
		return
	}
	z := html.NewTokenizer(strings.NewReader(canonical))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		nameBytes, hasAttr := z.TagName()
		tag := strings.ToLower(string(nameBytes))
		switch tag {
		case "script", "object", "embed", "form", "style", "meta", "base", "link":
			t.Fatalf("forbidden tag <%s> survived canonicalization in %q", tag, canonical)
		}
		for hasAttr {
			var k, v []byte
			k, v, hasAttr = z.TagAttr()
			attr := strings.ToLower(string(k))
			val := strings.TrimSpace(strings.ToLower(string(v)))
			if strings.HasPrefix(attr, "on") {
				t.Fatalf("event handler attribute %q survived canonicalization in %q", attr, canonical)
			}
			if (attr == "href" || attr == "src") && (strings.HasPrefix(val, "javascript:") || strings.HasPrefix(val, "vbscript:")) {
				t.Fatalf("unsafe URI %q=%q survived canonicalization in %q", attr, val, canonical)
			}
		}
	}
}

func FuzzApplyBodyPatches(f *testing.F) {
	f.Add(`<p>Hello world</p>`, uint8(0), `Hello`, `Updated`, ``)
	f.Add(`<p>A</p><cms-block type="callout" data-props='{"title":"X"}'></cms-block><p>B</p>`, uint8(1), ``, `<p>Inserted</p>`, `<p>A</p>`)
	f.Add(`<p>A</p><p>B</p>`, uint8(2), ``, `<p>Before</p>`, `<p>B</p>`)
	f.Add(`<p>Remove me</p><p>Keep</p>`, uint8(0), `<p>Remove me</p>`, ``, ``)

	ops := []string{PatchOpReplaceExact, PatchOpAppendAfter, PatchOpPrependBefore}
	comps := map[string]schema.Component{
		"callout": {
			Slug:  "callout",
			Label: "Callout",
			Fields: []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: schema.FieldTypeString},
			},
		},
	}

	f.Fuzz(func(t *testing.T, doc string, opIdx uint8, oldHTML, newHTML, anchor string) {
		if len(doc)+len(oldHTML)+len(newHTML)+len(anchor) > 64<<10 {
			return
		}
		op := ops[int(opIdx)%len(ops)]
		patch := BodyPatch{
			Op:         op,
			OldHTML:    oldHTML,
			NewHTML:    newHTML,
			AnchorHTML: anchor,
			InsertHTML: newHTML,
		}
		res, issues := ApplyBodyPatchesContext(context.Background(), doc, []BodyPatch{patch}, HTMLOptions{
			FieldPath: "body",
			Constraints: schema.FieldConstraints{
				AllowedComponents: []string{"callout"},
			},
			Components: comps,
			Mode:       ModeDraft,
		})
		if len(issues) == 0 {
			assertSafeCanonicalHTML(t, res.CanonicalHTML)
		}
	})
}
