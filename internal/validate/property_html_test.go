package validate_test

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

// TestPropertyHTMLCanonicalizerIdempotencyAndSafety generates randomized combinations
// of editorial markup and adversarial XSS fragments and verifies two formal properties
// on every output:
//  1. Idempotency: Canonicalize(Canonicalize(x)) == Canonicalize(x)
//  2. Sanitization: no active script, SVG, iframe, inline event handler, or unsafe URL scheme survives.
func TestPropertyHTMLCanonicalizerIdempotencyAndSafety(t *testing.T) {
	rng := rand.New(rand.NewSource(20261201))

	benignFragments := []string{
		`<p>Hello <strong>world</strong> and <em>editors</em>.</p>`,
		`<h2>Section Heading</h2>`,
		`<ul><li>First item</li><li>Second <code>inline()</code> item</li></ul>`,
		`<blockquote><p>Quoted editorial text.</p></blockquote>`,
		`<p><a href="https://overtcms.com/docs">Safe Link</a></p>`,
		`<p><a href="/relative/path?x=1">Relative Link</a></p>`,
		`<pre><code>const x = 1 &lt; 2;</code></pre>`,
	}
	adversarialFragments := []string{
		`<script>alert(1)</script>`,
		`<img src="x" onerror="alert(1)" />`,
		`<a href="javascript:alert(1)">click</a>`,
		`<a href="  JaVaScRiPt:alert(1)">mixed-case</a>`,
		`<a href="java&#x09;script:alert(1)">entity-tab</a>`,
		`<a href="data:text/html,<script>alert(1)</script>">data-html</a>`,
		`<a href="vbscript:msgbox(1)">vbs</a>`,
		`<svg onload="alert(1)"><circle cx="10" cy="10" r="5" /></svg>`,
		`<iframe src="https://evil.example" srcdoc="<script>alert(1)</script>"></iframe>`,
		`<p onmouseover="alert(1)" style="background:url(javascript:alert(1))">hover</p>`,
		`<form action="https://evil.example"><input name="x" /></form>`,
		`<math><mtext><script>alert(1)</script></mtext></math>`,
	}

	opts := validate.HTMLOptions{
		FieldPath: "body",
		Mode:      validate.ModeDraft,
	}

	eventAttrRe := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	forbiddenSubstrings := []string{
		"<script",
		"<iframe",
		"<svg",
		"<form",
		"javascript:",
		"vbscript:",
		"data:text/html",
	}

	for trial := 0; trial < 250; trial++ {
		var sb strings.Builder
		parts := 2 + rng.Intn(6)
		for i := 0; i < parts; i++ {
			if rng.Intn(2) == 0 {
				sb.WriteString(benignFragments[rng.Intn(len(benignFragments))])
			} else {
				sb.WriteString(adversarialFragments[rng.Intn(len(adversarialFragments))])
			}
		}
		raw := sb.String()

		res1, _ := validate.CanonicalizeHTML(raw, opts)
		lower := strings.ToLower(res1.CanonicalHTML)

		for _, bad := range forbiddenSubstrings {
			if strings.Contains(lower, bad) {
				t.Fatalf("trial %d: forbidden token %q survived canonicalization!\nraw: %s\nout: %s", trial, bad, raw, res1.CanonicalHTML)
			}
		}
		if eventAttrRe.MatchString(res1.CanonicalHTML) {
			t.Fatalf("trial %d: inline event handler attribute survived canonicalization!\nraw: %s\nout: %s", trial, raw, res1.CanonicalHTML)
		}

		// Idempotency property: running CanonicalizeHTML again must be a strict fixed point.
		res2, _ := validate.CanonicalizeHTML(res1.CanonicalHTML, opts)
		if res2.CanonicalHTML != res1.CanonicalHTML {
			t.Fatalf("trial %d: CanonicalizeHTML is not idempotent!\npass1: %s\npass2: %s", trial, res1.CanonicalHTML, res2.CanonicalHTML)
		}
	}
}
