package validate

import (
	"encoding/json"
	stdhtml "html"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func hasIssueCode(issues []domain.ValidationIssue, code string) bool {
	for _, iss := range issues {
		if iss.Code == code {
			return true
		}
	}
	return false
}

func findIssueByCode(issues []domain.ValidationIssue, code string) *domain.ValidationIssue {
	for i := range issues {
		if issues[i].Code == code {
			return &issues[i]
		}
	}
	return nil
}

func TestCanonicalizeHTML_XSSAttackVectors_StrictAndSanitize(t *testing.T) {
	vectors := []struct {
		name              string
		input             string
		strictCode        string
		mustNotContain    []string
		expectSanitizedOK bool
	}{
		{
			name:              "script tag with alert",
			input:             `<p>Hello</p><script>alert(1)</script><p>World</p>`,
			strictCode:        "disallowed_html_tag",
			mustNotContain:    []string{"<script", "alert(1)"},
			expectSanitizedOK: true,
		},
		{
			name:              "style tag dropped completely with CSS body",
			input:             `<p>Visible</p><style>body{display:none}</style>`,
			strictCode:        "disallowed_html_tag",
			mustNotContain:    []string{"<style", "display:none"},
			expectSanitizedOK: true,
		},
		{
			name:              "img onerror event handler",
			input:             `<img onerror="alert(1)" src="https://cdn.overtcms.dev/a.png" alt="ok">`,
			strictCode:        "disallowed_html_attribute",
			mustNotContain:    []string{"onerror", "alert(1)"},
			expectSanitizedOK: true,
		},
		{
			name:              "img onerror with relative invalid src",
			input:             `<img onerror=alert(1) src=x>`,
			strictCode:        "disallowed_html_attribute",
			mustNotContain:    []string{"onerror", "alert(1)", `src="x"`},
			expectSanitizedOK: true,
		},
		{
			name:              "anchor javascript href",
			input:             `<a href="javascript:alert(1)">Click</a>`,
			strictCode:        "unsafe_url",
			mustNotContain:    []string{"javascript:", "alert(1)"},
			expectSanitizedOK: true,
		},
		{
			name:              "anchor obfuscated tab javascript href",
			input:             `<a href="java&#x09;script:alert(1)">Click</a>`,
			strictCode:        "unsafe_url",
			mustNotContain:    []string{"javascript:", "alert(1)"},
			expectSanitizedOK: true,
		},
		{
			name:              "anchor data text/html href",
			input:             `<a href="data:text/html,<script>alert(1)</script>">Click</a>`,
			strictCode:        "unsafe_url",
			mustNotContain:    []string{"data:text/html"},
			expectSanitizedOK: true,
		},
		{
			name:              "anchor vbscript href",
			input:             `<a href="vbscript:msgbox(1)">Click</a>`,
			strictCode:        "unsafe_url",
			mustNotContain:    []string{"vbscript:"},
			expectSanitizedOK: true,
		},
		{
			name:              "svg onload attack",
			input:             `<svg onload="alert(1)"><circle r="10"/></svg><p>Safe</p>`,
			strictCode:        "disallowed_html_tag",
			mustNotContain:    []string{"<svg", "onload", "alert(1)"},
			expectSanitizedOK: true,
		},
		{
			name:              "mathml attack",
			input:             `<math><mtext><script>alert(1)</script></mtext></math>`,
			strictCode:        "disallowed_html_tag",
			mustNotContain:    []string{"<math", "alert(1)"},
			expectSanitizedOK: true,
		},
		{
			name:              "form input textarea button forbidden",
			input:             `<form><input type="text"><textarea>x</textarea><button>Go</button></form>`,
			strictCode:        "disallowed_html_tag",
			mustNotContain:    []string{"<form", "<input", "<textarea", "<button"},
			expectSanitizedOK: true,
		},
		{
			name:              "object and embed forbidden",
			input:             `<object data="https://evil.dev/x.swf"></object><embed src="https://evil.dev/y.swf">`,
			strictCode:        "disallowed_html_tag",
			mustNotContain:    []string{"<object", "<embed"},
			expectSanitizedOK: true,
		},
		{
			name:              "inline style expression",
			input:             `<p style="width:expression(alert(1))">Styled</p>`,
			strictCode:        "disallowed_html_attribute",
			mustNotContain:    []string{"style=", "expression"},
			expectSanitizedOK: true,
		},
		{
			name:              "arbitrary class on paragraph",
			input:             `<p class="bg-red-500">Classy</p>`,
			strictCode:        "disallowed_html_attribute",
			mustNotContain:    []string{"class="},
			expectSanitizedOK: true,
		},
		{
			name:              "iframe disallowed when allowEmbeds false",
			input:             `<iframe src="https://www.youtube.com/embed/abc"></iframe>`,
			strictCode:        "embeds_not_allowed",
			mustNotContain:    []string{"<iframe"},
			expectSanitizedOK: true,
		},
		{
			name:              "video poster data url",
			input:             `<video controls poster="data:image/svg+xml,<svg onload=alert(1)>"></video>`,
			strictCode:        "unsafe_url",
			mustNotContain:    []string{"poster=", "data:image"},
			expectSanitizedOK: true,
		},
	}

	for _, tc := range vectors {
		t.Run("strict/"+tc.name, func(t *testing.T) {
			_, issues := CanonicalizeHTML(tc.input, HTMLOptions{
				FieldPath:        "body",
				FieldLabel:       "Article Body",
				FieldInstruction: "Write clean semantic HTML",
				Constraints:      schema.FieldConstraints{Strictness: schema.StrictnessStrict},
			})
			if !hasIssueCode(issues, tc.strictCode) {
				t.Fatalf("expected issue code %q, got: %+v", tc.strictCode, issues)
			}
			for _, iss := range issues {
				if iss.Label != "Article Body" || iss.Instruction != "Write clean semantic HTML" {
					t.Errorf("issue missing label/instruction echo: %+v", iss)
				}
			}
		})

		t.Run("sanitize/"+tc.name, func(t *testing.T) {
			res, issues := CanonicalizeHTML(tc.input, HTMLOptions{
				FieldPath:   "body",
				FieldLabel:  "Article Body",
				Constraints: schema.FieldConstraints{Strictness: schema.StrictnessSanitize},
			})
			if tc.expectSanitizedOK && len(issues) != 0 {
				t.Fatalf("expected 0 issues in sanitize mode, got: %+v", issues)
			}
			if len(res.Warnings) == 0 {
				t.Fatalf("expected non-empty Warnings in sanitize mode for %q", tc.name)
			}
			for _, bad := range tc.mustNotContain {
				if strings.Contains(strings.ToLower(res.CanonicalHTML), strings.ToLower(bad)) {
					t.Errorf("sanitized HTML still contains %q: %s", bad, res.CanonicalHTML)
				}
			}
		})
	}
}

func TestCanonicalizeHTML_EmbedsAllowlistAndHTTPS(t *testing.T) {
	t.Run("allowed youtube https embed", func(t *testing.T) {
		res, issues := CanonicalizeHTML(`<iframe src="https://www.youtube.com/embed/dQw4w9WgXcQ" title="Demo" width="560" height="315" allowfullscreen=""></iframe>`, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{AllowEmbeds: schema.BoolPtr(true)},
		})
		if len(issues) != 0 {
			t.Fatalf("expected no issues, got %+v", issues)
		}
		if !strings.Contains(res.CanonicalHTML, `src="https://www.youtube.com/embed/dQw4w9WgXcQ"`) {
			t.Fatalf("unexpected canonical HTML: %s", res.CanonicalHTML)
		}
	})

	t.Run("evil iframe host rejected", func(t *testing.T) {
		_, issues := CanonicalizeHTML(`<iframe src="https://evil.com/embed/1"></iframe>`, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{AllowEmbeds: schema.BoolPtr(true)},
		})
		if !hasIssueCode(issues, "disallowed_embed_host") {
			t.Fatalf("expected disallowed_embed_host, got %+v", issues)
		}
	})

	t.Run("http non-https youtube embed rejected", func(t *testing.T) {
		_, issues := CanonicalizeHTML(`<iframe src="http://www.youtube.com/embed/1"></iframe>`, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{AllowEmbeds: schema.BoolPtr(true)},
		})
		if !hasIssueCode(issues, "disallowed_embed_host") {
			t.Fatalf("expected disallowed_embed_host for http iframe, got %+v", issues)
		}
	})

	t.Run("custom embed host allowlist", func(t *testing.T) {
		_, issues := CanonicalizeHTML(`<iframe src="https://embeds.acme.dev/chart/1" title="Chart"></iframe>`, HTMLOptions{
			FieldPath:         "body",
			Constraints:       schema.FieldConstraints{AllowEmbeds: schema.BoolPtr(true)},
			AllowedEmbedHosts: []string{"embeds.acme.dev"},
		})
		if len(issues) != 0 {
			t.Fatalf("expected custom embed host allowed, got %+v", issues)
		}
	})
}

func TestCanonicalizeHTML_PlaceholderLinkGuard(t *testing.T) {
	placeholders := []string{
		`<p><a href="">Empty</a></p>`,
		`<p><a href="#">Hash</a></p>`,
		`<p><a href="URL">URL</a></p>`,
		`<p><a href="TBD">TBD</a></p>`,
		`<p><a href="TODO">TODO</a></p>`,
		`<p><a href="[insert link]">Insert</a></p>`,
		`<p><a href="[link]">Link</a></p>`,
		`<p><a href="https://example.com">Example Com</a></p>`,
		`<p><a href="http://example.com/blog">HTTP Example</a></p>`,
		`<p><a href="https://example.org/docs">Example Org</a></p>`,
		`<p><a href="https://placeholder.dev/page">Placeholder Host</a></p>`,
	}

	for _, raw := range placeholders {
		_, issues := CanonicalizeHTML(raw, HTMLOptions{
			FieldPath:  "body",
			FieldLabel: "Body",
		})
		if !hasIssueCode(issues, "placeholder_link_detected") {
			t.Errorf("expected placeholder_link_detected for %s, got %+v", raw, issues)
		}
	}

	t.Run("code sample inside pre code is ACCEPTED", func(t *testing.T) {
		raw := `<pre><code class="language-markdown">[link](https://example.com) and https://example.org and &lt;a href="#"&gt;x&lt;/a&gt;</code></pre>`
		res, issues := CanonicalizeHTML(raw, HTMLOptions{
			FieldPath:  "body",
			FieldLabel: "Body",
		})
		if len(issues) != 0 {
			t.Fatalf("expected code sample in <pre><code> to be accepted, got %+v", issues)
		}
		if !strings.Contains(res.CanonicalHTML, "https://example.com") {
			t.Fatalf("expected code sample preserved, got %s", res.CanonicalHTML)
		}
	})

	t.Run("valid links accepted", func(t *testing.T) {
		raw := `<p><a href="https://overtcms.dev/docs" rel="noopener">Docs</a> <a href="#overview">Overview</a> <a href="/guides/start">Start</a> <a href="mailto:team@overtcms.dev">Email</a></p>`
		_, issues := CanonicalizeHTML(raw, HTMLOptions{FieldPath: "body"})
		if len(issues) != 0 {
			t.Fatalf("expected valid links accepted, got %+v", issues)
		}
	})
}

func TestCanonicalizeHTML_SemanticCatalogAndConstraints(t *testing.T) {
	t.Run("full semantic catalog valid", func(t *testing.T) {
		raw := `<h2>Heading</h2>
<p>Text with <strong>bold</strong>, <em>italic</em>, <u>u</u>, <s>s</s>, <mark>m</mark>, <sup>1</sup>, <sub>2</sub>, <code>inline</code>, <time datetime="2026-01-01">Jan 1</time><br>line 2.</p>
<blockquote><p>Quoted</p><footer>Author</footer></blockquote>
<hr>
<pre><code class="language-go">fmt.Println("hi")</code></pre>
<ol start="3"><li>Third</li></ol>
<ul data-checklist="true"><li data-checked="true">Done</li><li data-checked="false">Todo</li></ul>
<table><caption>Data</caption><thead><tr><th scope="col" colspan="2">H</th></tr></thead><tbody><tr><td rowspan="1">A</td><td>B</td></tr></tbody><tfoot><tr><td colspan="2">End</td></tr></tfoot></table>
<figure><img src="/media/hero.png" alt="Hero" width="800" height="400" data-asset-id="asset-hero"><figcaption>Cap</figcaption></figure>
<p><img src="https://cdn.acme.dev/ext.png" alt="External"></p>
<audio controls=""><source src="/media/a.mp3" type="audio/mpeg"></audio>
<video controls="" poster="/media/p.jpg"><source src="/media/v.mp4" type="video/mp4"></video>`

		res, issues := CanonicalizeHTML(raw, HTMLOptions{
			FieldPath: "body",
			Constraints: schema.FieldConstraints{
				DisallowH1:      true,
				AllowChecklists: schema.BoolPtr(true),
			},
		})
		if len(issues) != 0 {
			t.Fatalf("expected full semantic HTML valid, got %+v", issues)
		}
		if len(res.ExtractedAssetIDs) != 1 || res.ExtractedAssetIDs[0] != "asset-hero" {
			t.Errorf("expected ExtractedAssetIDs [asset-hero], got %v", res.ExtractedAssetIDs)
		}
		if len(res.ExternalImageURLs) != 1 || res.ExternalImageURLs[0] != "https://cdn.acme.dev/ext.png" {
			t.Errorf("expected ExternalImageURLs [https://cdn.acme.dev/ext.png], got %v", res.ExternalImageURLs)
		}
	})

	t.Run("disallowH1 rejects h1", func(t *testing.T) {
		_, issues := CanonicalizeHTML(`<h1>Title</h1><p>Hi</p>`, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{DisallowH1: true},
		})
		if !hasIssueCode(issues, "disallowed_h1") {
			t.Fatalf("expected disallowed_h1, got %+v", issues)
		}
	})

	t.Run("footer outside blockquote rejected", func(t *testing.T) {
		_, issues := CanonicalizeHTML(`<footer>Nope</footer>`, HTMLOptions{FieldPath: "body"})
		if !hasIssueCode(issues, "disallowed_html_tag") {
			t.Fatalf("expected disallowed_html_tag for standalone footer, got %+v", issues)
		}
	})

	t.Run("checklist attributes rejected when AllowChecklists false", func(t *testing.T) {
		_, issues := CanonicalizeHTML(`<ul data-checklist="true"><li data-checked="true">Item</li></ul>`, HTMLOptions{
			FieldPath: "body",
		})
		if !hasIssueCode(issues, "disallowed_html_attribute") {
			t.Fatalf("expected disallowed_html_attribute for checklist without AllowChecklists, got %+v", issues)
		}
	})

	t.Run("inline media blocked when AllowInlineMedia false", func(t *testing.T) {
		_, issues := CanonicalizeHTML(`<p><img src="/a.png" alt="a"></p>`, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{AllowInlineMedia: schema.BoolPtr(false)},
		})
		if !hasIssueCode(issues, "inline_media_not_allowed") {
			t.Fatalf("expected inline_media_not_allowed, got %+v", issues)
		}
	})

	t.Run("allowedBlocks and allowedMarks enforced", func(t *testing.T) {
		_, issues := CanonicalizeHTML(`<p><strong>ok</strong> <em>nope</em></p><h2>nope</h2>`, HTMLOptions{
			FieldPath: "body",
			Constraints: schema.FieldConstraints{
				AllowedBlocks: []string{"p"},
				AllowedMarks:  []string{"strong"},
			},
		})
		if !hasIssueCode(issues, "disallowed_html_mark") || !hasIssueCode(issues, "disallowed_html_block") {
			t.Fatalf("expected disallowed_html_mark and disallowed_html_block, got %+v", issues)
		}
	})

	t.Run("code class only valid inside pre with language-*", func(t *testing.T) {
		_, issues := CanonicalizeHTML(`<p><code class="language-go">x</code></p>`, HTMLOptions{FieldPath: "body"})
		if !hasIssueCode(issues, "disallowed_html_attribute") {
			t.Fatalf("expected inline code class rejected, got %+v", issues)
		}
		_, issues2 := CanonicalizeHTML(`<pre><code class="not-a-lang">x</code></pre>`, HTMLOptions{FieldPath: "body"})
		if !hasIssueCode(issues2, "disallowed_html_attribute") {
			t.Fatalf("expected non language-* class rejected, got %+v", issues2)
		}
	})

	t.Run("maxBytes minWords maxWords enforced", func(t *testing.T) {
		_, issues := CanonicalizeHTML(`<p>one two</p>`, HTMLOptions{
			FieldPath: "body",
			Constraints: schema.FieldConstraints{
				MinWords: schema.IntPtr(5),
				MaxBytes: schema.Int64Ptr(5),
			},
		})
		if !hasIssueCode(issues, "min_words") || !hasIssueCode(issues, "max_bytes") {
			t.Fatalf("expected min_words and max_bytes, got %+v", issues)
		}
		_, issues2 := CanonicalizeHTML(`<p>one two three four</p>`, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{MaxWords: schema.IntPtr(2)},
		})
		if !hasIssueCode(issues2, "max_words") {
			t.Fatalf("expected max_words, got %+v", issues2)
		}
	})
}

func TestCanonicalizeHTML_CMSBlock(t *testing.T) {
	ctaComp := schema.Component{
		Slug:        "cta_button",
		Label:       "CTA Button",
		Instruction: "Keep CTA concise and action-oriented",
		AIWritable:  schema.BoolPtr(true),
		Fields: []schema.FieldDefinition{
			{Key: "label", Label: "Button Label", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft, Instruction: "Max 4 words"},
			{Key: "url", Label: "Target URL", Type: schema.FieldTypeURL, Required: true, RequiredOn: schema.RequiredOnDraft, Instruction: "Must be a real HTTPS destination"},
			{Key: "icon", Label: "Icon Image", Type: schema.FieldTypeImage},
			{Key: "targetDoc", Label: "Linked Doc", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"docs"}}},
		},
	}
	lockedComp := schema.Component{
		Slug:        "legal_banner",
		Label:       "Legal Banner",
		Instruction: "Managed by legal team only",
		AIWritable:  schema.BoolPtr(false),
		Fields: []schema.FieldDefinition{
			{Key: "notice", Label: "Notice", Type: schema.FieldTypeString, Required: true},
		},
	}
	components := map[string]schema.Component{
		"cta_button":   ctaComp,
		"legal_banner": lockedComp,
	}

	t.Run("valid cms-block extracts media and references and canonicalizes props", func(t *testing.T) {
		raw := `<p>Intro</p><cms-block type="cta_button" data-props='{"url":"https://overtcms.dev/start","label":"Get Started","icon":{"assetId":"asset-icon-1","alt":"Rocket"},"targetDoc":"doc-42"}'></cms-block>`
		res, issues := CanonicalizeHTML(raw, HTMLOptions{
			FieldPath:    "body",
			FieldLabel:   "Body",
			PostTypeSlug: "articles",
			Constraints:  schema.FieldConstraints{AllowedComponents: []string{"cta_button"}},
			Components:   components,
			Mode:         ModePublish,
			ActorKind:    domain.ActorKindAPIKey,
		})
		if len(issues) != 0 {
			t.Fatalf("expected valid cms-block, got %+v", issues)
		}
		if len(res.ExtractedAssetIDs) != 1 || res.ExtractedAssetIDs[0] != "asset-icon-1" {
			t.Errorf("expected asset-icon-1 extracted, got %v", res.ExtractedAssetIDs)
		}
		if len(res.ExtractedReferences) != 1 || res.ExtractedReferences[0].TargetID != "doc-42" {
			t.Errorf("expected doc-42 reference extracted, got %+v", res.ExtractedReferences)
		}
		if !strings.Contains(res.CanonicalHTML, `<cms-block type="cta_button" data-props=`) {
			t.Errorf("expected canonicalized cms-block, got %s", res.CanonicalHTML)
		}
	})

	t.Run("invalid cms-block prop returns dotted path and echoes instruction", func(t *testing.T) {
		raw := `<cms-block type="cta_button" data-props='{"label":"Go","url":"https://example.com"}'></cms-block>`
		_, issues := CanonicalizeHTML(raw, HTMLOptions{
			FieldPath:   "body",
			FieldLabel:  "Body",
			Constraints: schema.FieldConstraints{AllowedComponents: []string{"cta_button"}},
			Components:  components,
			Mode:        ModePublish,
		})
		iss := findIssueByCode(issues, "placeholder_link_detected")
		if iss == nil {
			t.Fatalf("expected placeholder_link_detected, got %+v", issues)
		}
		if iss.Field != "body.cmsBlock[0].cta_button.url" {
			t.Errorf("expected field path body.cmsBlock[0].cta_button.url, got %q", iss.Field)
		}
		if iss.Instruction != "Must be a real HTTPS destination" {
			t.Errorf("expected field instruction echoed, got %q", iss.Instruction)
		}
		if iss.Label != "Target URL" {
			t.Errorf("expected label echoed, got %q", iss.Label)
		}
	})

	t.Run("disallowed component rejected", func(t *testing.T) {
		raw := `<cms-block type="legal_banner" data-props='{"notice":"hi"}'></cms-block>`
		_, issues := CanonicalizeHTML(raw, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{AllowedComponents: []string{"cta_button"}},
			Components:  components,
		})
		if !hasIssueCode(issues, "cms_block_not_allowed") {
			t.Fatalf("expected cms_block_not_allowed, got %+v", issues)
		}
	})

	t.Run("unknown component rejected", func(t *testing.T) {
		raw := `<cms-block type="ghost" data-props='{}'></cms-block>`
		_, issues := CanonicalizeHTML(raw, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{AllowedComponents: []string{"ghost"}},
			Components:  components,
		})
		if !hasIssueCode(issues, "cms_block_unknown_component") {
			t.Fatalf("expected cms_block_unknown_component, got %+v", issues)
		}
	})

	t.Run("non-aiWritable component blocked for api_key and mcp, allowed for user", func(t *testing.T) {
		raw := `<cms-block type="legal_banner" data-props='{"notice":"Terms apply"}'></cms-block>`
		for _, actor := range []domain.ActorKind{domain.ActorKindAPIKey, domain.ActorKindMCP} {
			_, issues := CanonicalizeHTML(raw, HTMLOptions{
				FieldPath:   "body",
				Constraints: schema.FieldConstraints{AllowedComponents: []string{"legal_banner"}},
				Components:  components,
				ActorKind:   actor,
			})
			iss := findIssueByCode(issues, "component_not_ai_writable")
			if iss == nil {
				t.Fatalf("actor %s: expected component_not_ai_writable, got %+v", actor, issues)
			}
			if iss.Instruction != "Managed by legal team only" {
				t.Errorf("expected component instruction echoed, got %q", iss.Instruction)
			}
		}

		_, userIssues := CanonicalizeHTML(raw, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{AllowedComponents: []string{"legal_banner"}},
			Components:  components,
			ActorKind:   domain.ActorKindUser,
		})
		if len(userIssues) != 0 {
			t.Fatalf("expected user allowed to write non-aiWritable component, got %+v", userIssues)
		}
	})

	t.Run("cms-block with inner content rejected", func(t *testing.T) {
		raw := `<cms-block type="cta_button" data-props='{"label":"Go","url":"https://overtcms.dev"}'><p>Nope</p></cms-block>`
		_, issues := CanonicalizeHTML(raw, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{AllowedComponents: []string{"cta_button"}},
			Components:  components,
		})
		if !hasIssueCode(issues, "cms_block_non_empty_body") {
			t.Fatalf("expected cms_block_non_empty_body, got %+v", issues)
		}
	})

	t.Run("cms-block comment node rejected in strict mode", func(t *testing.T) {
		raw := `<cms-block type="cta_button" data-props='{"label":"Go","url":"https://overtcms.dev"}'><!-- sneaky --></cms-block>`
		_, issues := CanonicalizeHTML(raw, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{AllowedComponents: []string{"cta_button"}, Strictness: schema.StrictnessStrict},
			Components:  components,
		})
		if !hasIssueCode(issues, "disallowed_html_comment") {
			t.Fatalf("expected disallowed_html_comment inside <cms-block> in strict mode, got %+v", issues)
		}
	})

	t.Run("nested cms-block recursion depth capped", func(t *testing.T) {
		// Construct a self-referential component map directly (bypassing schema validation)
		// to prove CanonicalizeHTML cannot stack overflow.
		recursiveComp := schema.Component{
			Slug:  "nest",
			Label: "Nest",
			Fields: []schema.FieldDefinition{
				{Key: "inner", Label: "Inner", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"nest"}}},
			},
		}
		// Build 5 nested <cms-block> layers (> max depth 4).
		htmlStr := `<p>leaf</p>`
		for i := 0; i < 5; i++ {
			propsJSON, _ := json.Marshal(map[string]any{"inner": htmlStr})
			htmlStr = `<cms-block type="nest" data-props="` + stdhtml.EscapeString(string(propsJSON)) + `"></cms-block>`
		}
		_, issues := CanonicalizeHTML(htmlStr, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{AllowedComponents: []string{"nest"}},
			Components:  map[string]schema.Component{"nest": recursiveComp},
		})
		if !hasIssueCode(issues, "max_nesting_depth_exceeded") {
			t.Fatalf("expected max_nesting_depth_exceeded for 5-deep <cms-block>, got %+v", issues)
		}
	})
}

func TestHTMLSanitizerAndURLSecurity(t *testing.T) {
	t.Run("iframe children rejected in strict mode and dropped in sanitize mode", func(t *testing.T) {
		raw := `<iframe src="https://www.youtube.com/embed/abc"><script>alert(1)</script>fallback</iframe>`
		_, strictIss := CanonicalizeHTML(raw, HTMLOptions{
			FieldPath: "body",
			Constraints: schema.FieldConstraints{
				AllowEmbeds: schema.BoolPtr(true),
				Strictness:  schema.StrictnessStrict,
			},
		})
		if !hasIssueCode(strictIss, "iframe_non_empty_body") {
			t.Fatalf("expected iframe_non_empty_body in strict mode, got %+v", strictIss)
		}

		res, sanIss := CanonicalizeHTML(raw, HTMLOptions{
			FieldPath: "body",
			Constraints: schema.FieldConstraints{
				AllowEmbeds: schema.BoolPtr(true),
				Strictness:  schema.StrictnessSanitize,
			},
		})
		if len(sanIss) != 0 {
			t.Fatalf("expected 0 issues in sanitize mode, got %+v", sanIss)
		}
		if strings.Contains(res.CanonicalHTML, "alert(1)") || strings.Contains(res.CanonicalHTML, "fallback") {
			t.Fatalf("expected iframe children stripped in sanitize mode, got %s", res.CanonicalHTML)
		}
	})

	t.Run("expanded dropSubtreeTags drop entire subtrees in sanitize mode", func(t *testing.T) {
		tags := []string{"title", "xmp", "noembed", "noframes", "applet", "dialog", "fencedframe", "portal"}
		for _, tag := range tags {
			raw := `<p>Safe</p><` + tag + `>SECRET_PAYLOAD</` + tag + `>`
			res, iss := CanonicalizeHTML(raw, HTMLOptions{
				FieldPath:   "body",
				Constraints: schema.FieldConstraints{Strictness: schema.StrictnessSanitize},
			})
			if len(iss) != 0 {
				t.Fatalf("tag %s: unexpected issues %+v", tag, iss)
			}
			if strings.Contains(res.CanonicalHTML, "SECRET_PAYLOAD") {
				t.Errorf("tag %s: expected subtree dropped, got %s", tag, res.CanonicalHTML)
			}
		}
		// plaintext consumes the rest of the fragment in HTML5
		resPT, _ := CanonicalizeHTML(`<p>Safe</p><plaintext>PLAIN_SECRET`, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{Strictness: schema.StrictnessSanitize},
		})
		if strings.Contains(resPT.CanonicalHTML, "PLAIN_SECRET") {
			t.Errorf("plaintext: expected subtree dropped, got %s", resPT.CanonicalHTML)
		}
	})

	t.Run("URL backslash, control chars, embed userinfo, and trailing-dot placeholder", func(t *testing.T) {
		_, iss1 := CanonicalizeHTML(`<p><a href="/\evil.com">x</a></p>`, HTMLOptions{FieldPath: "body"})
		if !hasIssueCode(iss1, "unsafe_url") {
			t.Fatalf("expected unsafe_url for /\\evil.com href, got %+v", iss1)
		}
		_, iss2 := CanonicalizeHTML(`<p><img src="/\evil.com/a.png" alt="a"></p>`, HTMLOptions{FieldPath: "body"})
		if !hasIssueCode(iss2, "unsafe_url") {
			t.Fatalf("expected unsafe_url for /\\evil.com img src, got %+v", iss2)
		}
		_, iss3 := CanonicalizeHTML(`<iframe src="https://user:pass@www.youtube.com/embed/1"></iframe>`, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{AllowEmbeds: schema.BoolPtr(true)},
		})
		if !hasIssueCode(iss3, "disallowed_embed_host") {
			t.Fatalf("expected disallowed_embed_host for embed URL with userinfo, got %+v", iss3)
		}
		_, iss4 := CanonicalizeHTML(`<p><a href="https://example.com./docs">Dot</a></p>`, HTMLOptions{FieldPath: "body"})
		if !hasIssueCode(iss4, "placeholder_link_detected") {
			t.Fatalf("expected placeholder_link_detected for trailing-dot example.com., got %+v", iss4)
		}
		_, iss5 := CanonicalizeHTML("<p><a href=\"/ok\x01bad\">ctrl</a></p>", HTMLOptions{FieldPath: "body"})
		if !hasIssueCode(iss5, "unsafe_url") {
			t.Fatalf("expected unsafe_url for control char in href, got %+v", iss5)
		}
	})

	t.Run("cms-block data-props preserves exact json.Number via UseNumber", func(t *testing.T) {
		numComp := schema.Component{
			Slug:  "metric",
			Label: "Metric",
			Fields: []schema.FieldDefinition{
				{Key: "value", Label: "Value", Type: schema.FieldTypeNumber, Required: true},
			},
		}
		opts := HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{AllowedComponents: []string{"metric"}},
			Components:  map[string]schema.Component{"metric": numComp},
		}

		// 9007199254740993 (2^53+1) would silently round to 9007199254740992 under json.Unmarshal without UseNumber().
		_, issUnsafe := CanonicalizeHTML(`<cms-block type="metric" data-props='{"value":9007199254740993}'></cms-block>`, opts)
		if !hasIssueCode(issUnsafe, "unsafe_number") {
			t.Fatalf("expected unsafe_number for 2^53+1 in cms-block data-props, got %+v", issUnsafe)
		}

		// -0 preserved as json.Number("-0") and rejected.
		_, issNegZero := CanonicalizeHTML(`<cms-block type="metric" data-props='{"value":-0}'></cms-block>`, opts)
		if !hasIssueCode(issNegZero, "negative_zero_not_allowed") {
			t.Fatalf("expected negative_zero_not_allowed for -0 in cms-block data-props, got %+v", issNegZero)
		}

		// Trailing tokens after JSON object rejected.
		_, issTrailing := CanonicalizeHTML(`<cms-block type="metric" data-props='{"value":42} trailing'></cms-block>`, opts)
		if !hasIssueCode(issTrailing, "cms_block_invalid_props") {
			t.Fatalf("expected cms_block_invalid_props for trailing garbage in data-props, got %+v", issTrailing)
		}

		// Valid safe number succeeds.
		res, issOK := CanonicalizeHTML(`<cms-block type="metric" data-props='{"value":42.5}'></cms-block>`, opts)
		if len(issOK) != 0 {
			t.Fatalf("expected valid cms-block numeric prop to pass, got %+v", issOK)
		}
		if !strings.Contains(res.CanonicalHTML, `42.5`) {
			t.Fatalf("expected canonical HTML to contain 42.5, got %s", res.CanonicalHTML)
		}
	})

	t.Run("inline media and embeds work with allowedBlocks; orphan li and figcaption rejected in strict mode", func(t *testing.T) {
		res, iss := CanonicalizeHTML(`<p>Hi <img src="/a.png" alt="a"></p><iframe src="https://www.youtube.com/embed/1" title="v"></iframe>`, HTMLOptions{
			FieldPath: "body",
			Constraints: schema.FieldConstraints{
				AllowedBlocks:    []string{"p"},
				AllowInlineMedia: schema.BoolPtr(true),
				AllowEmbeds:      schema.BoolPtr(true),
			},
		})
		if len(iss) != 0 || !strings.Contains(res.CanonicalHTML, `<img`) || !strings.Contains(res.CanonicalHTML, `<iframe`) {
			t.Fatalf("expected img and iframe allowed with allowedBlocks=[p], got iss=%+v html=%s", iss, res.CanonicalHTML)
		}

		_, liIss := CanonicalizeHTML(`<li>orphan</li>`, HTMLOptions{FieldPath: "body"})
		if !hasIssueCode(liIss, "disallowed_html_tag") {
			t.Fatalf("expected disallowed_html_tag for orphan <li>, got %+v", liIss)
		}
		_, fcIss := CanonicalizeHTML(`<figcaption>orphan</figcaption>`, HTMLOptions{FieldPath: "body"})
		if !hasIssueCode(fcIss, "disallowed_html_tag") {
			t.Fatalf("expected disallowed_html_tag for orphan <figcaption>, got %+v", fcIss)
		}
	})

	t.Run("cms-block sanitize mode strips invalid blocks with warning instead of hard error", func(t *testing.T) {
		res, iss := CanonicalizeHTML(`<p>Keep</p><cms-block type="unknown_comp" data-props='{}'></cms-block><cms-block type="missing_props" data-props="not-json"></cms-block>`, HTMLOptions{
			FieldPath: "body",
			Constraints: schema.FieldConstraints{
				Strictness:        schema.StrictnessSanitize,
				AllowedComponents: []string{"missing_props"},
			},
			Components: map[string]schema.Component{
				"missing_props": {Slug: "missing_props", Label: "MP", Fields: []schema.FieldDefinition{{Key: "x", Type: schema.FieldTypeString, Required: true}}},
			},
		})
		if len(iss) != 0 {
			t.Fatalf("expected 0 issues in sanitize mode for invalid cms-blocks, got %+v", iss)
		}
		if res.CanonicalHTML != `<p>Keep</p>` || len(res.Warnings) < 2 {
			t.Fatalf("expected invalid cms-blocks stripped with warnings, got html=%q warnings=%+v", res.CanonicalHTML, res.Warnings)
		}
	})
}

func FuzzCanonicalizeHTML(f *testing.F) {
	f.Add(`<p>Hello <b>world</b></p>`)
	f.Add(`<script>alert(1)</script><p>ok</p>`)
	f.Add(`<a href="java&#x09;script:alert(1)">click</a>`)
	f.Add(`<svg onload="alert(1)"><math><mtext><script>x</script></mtext></math></svg>`)
	f.Add(`<cms-block type="callout" data-props='{"text":"hi"}'></cms-block>`)
	f.Add(`<img src="https://cdn.example.com/a.png" onerror="alert(1)">`)
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = CanonicalizeHTML(raw, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{Strictness: schema.StrictnessStrict},
		})
		res, _ := CanonicalizeHTML(raw, HTMLOptions{
			FieldPath:   "body",
			Constraints: schema.FieldConstraints{Strictness: schema.StrictnessSanitize},
		})
		doc, err := html.Parse(strings.NewReader("<body>" + res.CanonicalHTML + "</body>"))
		if err != nil {
			t.Fatalf("sanitized HTML failed html.Parse: %v (html=%q)", err, res.CanonicalHTML)
		}
		var walk func(*html.Node)
		walk = func(n *html.Node) {
			if n.Type == html.ElementNode {
				tag := strings.ToLower(n.Data)
				switch tag {
				case "script", "style", "svg", "math", "iframe", "object", "embed", "form", "input", "button", "textarea":
					t.Fatalf("sanitized DOM contains forbidden element <%s> for input %q -> %q", tag, raw, res.CanonicalHTML)
				}
				for _, a := range n.Attr {
					k := strings.ToLower(strings.TrimSpace(a.Key))
					v := strings.ToLower(strings.TrimSpace(a.Val))
					if strings.HasPrefix(k, "on") {
						t.Fatalf("sanitized DOM contains event handler %q on <%s> for input %q -> %q", k, tag, raw, res.CanonicalHTML)
					}
					if k == "href" || k == "src" {
						if strings.HasPrefix(v, "javascript:") || strings.HasPrefix(v, "vbscript:") || strings.HasPrefix(v, "data:text/html") {
							t.Fatalf("sanitized DOM contains unsafe URL %q=%q on <%s> for input %q -> %q", k, v, tag, raw, res.CanonicalHTML)
						}
					}
				}
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
		}
		walk(doc)
	})
}
