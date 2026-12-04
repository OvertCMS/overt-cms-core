package validate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

const maxCMSBlockDepth = 4

var (
	codeLanguageClassRe = regexp.MustCompile(`^language-[a-zA-Z0-9_+-]+$`)

	// Tags whose entire subtree (including text) MUST be dropped in sanitize mode.
	dropSubtreeTags = map[string]bool{
		"script":      true,
		"style":       true,
		"svg":         true,
		"math":        true,
		"object":      true,
		"embed":       true,
		"noscript":    true,
		"template":    true,
		"input":       true,
		"textarea":    true,
		"button":      true,
		"form":        true,
		"select":      true,
		"option":      true,
		"title":       true,
		"xmp":         true,
		"noembed":     true,
		"noframes":    true,
		"plaintext":   true,
		"applet":      true,
		"dialog":      true,
		"fencedframe": true,
		"portal":      true,
	}

	// Strictly forbidden security-sensitive HTML tags.
	explicitlyForbiddenTags = map[string]bool{
		"script":   true,
		"style":    true,
		"form":     true,
		"input":    true,
		"textarea": true,
		"button":   true,
		"object":   true,
		"embed":    true,
		"svg":      true,
		"math":     true,
	}

	// Base allowlist of semantic HTML5 elements (excluding cms-block handled separately).
	allowedHTMLTags = map[string]bool{
		// Blocks
		"p":          true,
		"h1":         true,
		"h2":         true,
		"h3":         true,
		"h4":         true,
		"h5":         true,
		"h6":         true,
		"blockquote": true,
		"footer":     true, // only inside blockquote
		"hr":         true,
		"pre":        true,
		"ul":         true,
		"ol":         true,
		"li":         true,
		"table":      true,
		"caption":    true,
		"thead":      true,
		"tbody":      true,
		"tfoot":      true,
		"tr":         true,
		"th":         true,
		"td":         true,
		"figure":     true,
		"img":        true,
		"figcaption": true,
		"audio":      true,
		"video":      true,
		"source":     true,
		"iframe":     true,
		// Inline
		"strong": true,
		"em":     true,
		"u":      true,
		"s":      true,
		"mark":   true,
		"sup":    true,
		"sub":    true,
		"code":   true,
		"a":      true,
		"br":     true,
		"time":   true,
	}

	// Inline mark tags gated by Constraints.AllowedMarks when non-empty.
	inlineMarkTags = map[string]bool{
		"strong": true,
		"em":     true,
		"u":      true,
		"s":      true,
		"mark":   true,
		"sup":    true,
		"sub":    true,
		"code":   true,
		"a":      true,
		"time":   true,
	}

	// Structural child tags permitted whenever their parent block is permitted.
	structuralParentByTag = map[string][]string{
		"li":         {"ul", "ol"},
		"caption":    {"table"},
		"thead":      {"table"},
		"tbody":      {"table"},
		"tfoot":      {"table"},
		"tr":         {"table"},
		"th":         {"table"},
		"td":         {"table"},
		"footer":     {"blockquote"},
		"figcaption": {"figure"},
		"source":     {"audio", "video"},
	}

	// Per-tag attribute allowlist.
	allowedAttrsByTag = map[string]map[string]bool{
		"code":   {"class": true}, // only inside <pre> with language-*
		"ul":     {"data-checklist": true},
		"ol":     {"start": true},
		"li":     {"data-checked": true},
		"th":     {"colspan": true, "rowspan": true, "scope": true},
		"td":     {"colspan": true, "rowspan": true},
		"img":    {"src": true, "alt": true, "title": true, "width": true, "height": true, "data-asset-id": true},
		"audio":  {"controls": true},
		"video":  {"controls": true, "poster": true},
		"source": {"src": true, "type": true},
		"iframe": {"src": true, "title": true, "width": true, "height": true, "allowfullscreen": true},
		"a":      {"href": true, "title": true, "rel": true},
		"time":   {"datetime": true},
	}

	validTHScopes = map[string]bool{
		"row":      true,
		"col":      true,
		"rowgroup": true,
		"colgroup": true,
	}
)

// CanonicalizeHTML parses rawHTML with golang.org/x/net/html (WHATWG HTML5 parser),
// enforces the semantic allowlist, XSS defenses, placeholder link guard, <cms-block>
// validation, and byte/word limits, returning canonical HTML5 and any validation issues.
func CanonicalizeHTML(rawHTML string, opts HTMLOptions) (HTMLResult, []domain.ValidationIssue) {
	result := HTMLResult{}
	var issues []domain.ValidationIssue

	bodyCtx := &html.Node{
		Type:     html.ElementNode,
		DataAtom: atom.Body,
		Data:     "body",
	}
	nodes, err := html.ParseFragment(strings.NewReader(rawHTML), bodyCtx)
	if err != nil {
		issues = append(issues, domain.ValidationIssue{
			Field:       opts.FieldPath,
			Label:       opts.FieldLabel,
			Code:        "invalid_html",
			Message:     fmt.Sprintf("failed to parse HTML5: %v", err),
			Instruction: opts.FieldInstruction,
		})
		return result, issues
	}

	strict := opts.Constraints.EffectiveStrictness() != schema.StrictnessSanitize
	allowInlineMedia := true
	if opts.Constraints.AllowInlineMedia != nil {
		allowInlineMedia = *opts.Constraints.AllowInlineMedia
	}
	allowEmbeds := opts.Constraints.AllowEmbeds != nil && *opts.Constraints.AllowEmbeds
	allowChecklists := opts.Constraints.AllowChecklists != nil && *opts.Constraints.AllowChecklists

	var embedHosts map[string]bool
	if opts.AllowedEmbedHosts == nil {
		embedHosts = defaultAllowedEmbedHostSet
	} else if len(opts.AllowedEmbedHosts) > 0 {
		embedHosts = make(map[string]bool, len(opts.AllowedEmbedHosts))
		for _, h := range opts.AllowedEmbedHosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if h != "" {
				embedHosts[h] = true
			}
		}
	}

	allowedBlocks := buildAllowedBlockSet(opts.Constraints.AllowedBlocks)
	allowedMarks := buildAllowedMarkSet(opts.Constraints.AllowedMarks)
	var allowedComponents map[string]bool
	if len(opts.Constraints.AllowedComponents) > 0 {
		allowedComponents = make(map[string]bool, len(opts.Constraints.AllowedComponents))
		for _, slug := range opts.Constraints.AllowedComponents {
			allowedComponents[slug] = true
		}
	}

	var preservedProtected map[string]int
	if len(opts.preservedProtectedBlocks) > 0 {
		preservedProtected = make(map[string]int, len(opts.preservedProtectedBlocks))
		for k, cnt := range opts.preservedProtectedBlocks {
			if cnt > 0 {
				preservedProtected[k] = cnt
			}
		}
	}

	c := &htmlCanonicalizer{
		opts:                     opts,
		strict:                   strict,
		allowInlineMedia:         allowInlineMedia,
		allowEmbeds:              allowEmbeds,
		allowChecklists:          allowChecklists,
		embedHosts:               embedHosts,
		allowedBlocks:            allowedBlocks,
		allowedMarks:             allowedMarks,
		allowedComponents:        allowedComponents,
		preservedProtectedBlocks: preservedProtected,
		result:                   &result,
		issues:                   &issues,
	}

	cleanRoot := &html.Node{Type: html.DocumentNode}
	ctx := walkContext{}
	for _, n := range nodes {
		c.processNodeInto(n, ctx, cleanRoot)
	}

	// Reject removal/deletion of any existing protected <cms-block>.
	if !opts.SkipWritePermissions && len(c.preservedProtectedBlocks) > 0 {
		for _, key := range sortedMapKeys(c.preservedProtectedBlocks) {
			if c.preservedProtectedBlocks[key] <= 0 {
				continue
			}
			compType := key
			if idx := strings.IndexByte(key, 0); idx >= 0 {
				compType = key[:idx]
			}
			comp := opts.Components[compType]
			compInstr := comp.Instruction
			if compInstr == "" {
				compInstr = opts.FieldInstruction
			}
			label := comp.Label
			if label == "" {
				label = opts.FieldLabel
			}
			if isAgentActor(opts.ActorKind) && !comp.IsAIWritable() {
				issues = append(issues, domain.ValidationIssue{
					Field:       opts.FieldPath,
					Label:       label,
					Code:        "component_not_ai_writable",
					Message:     fmt.Sprintf("existing <cms-block type=%q> cannot be removed or modified by AI agents", compType),
					Instruction: compInstr,
				})
			} else {
				code := "field_read_only"
				msg := fmt.Sprintf("existing <cms-block type=%q> contains protected read-only fields and cannot be removed or modified", compType)
				if isAgentActor(opts.ActorKind) && componentHasNonAIWritableField(comp, opts.Components) && !componentHasReadOnlyField(comp, opts.Components) {
					code = "field_not_ai_writable"
					msg = fmt.Sprintf("existing <cms-block type=%q> contains non-AI-writable fields and cannot be removed or modified", compType)
				}
				issues = append(issues, domain.ValidationIssue{
					Field:       opts.FieldPath,
					Label:       label,
					Code:        code,
					Message:     msg,
					Instruction: compInstr,
				})
			}
		}
	}

	var buf bytes.Buffer
	buf.Grow(len(rawHTML))
	for child := cleanRoot.FirstChild; child != nil; child = child.NextSibling {
		if err := html.Render(&buf, child); err != nil {
			issues = append(issues, domain.ValidationIssue{
				Field:       opts.FieldPath,
				Label:       opts.FieldLabel,
				Code:        "invalid_html",
				Message:     fmt.Sprintf("failed to serialize canonical HTML5: %v", err),
				Instruction: opts.FieldInstruction,
			})
			return result, issues
		}
	}
	result.CanonicalHTML = buf.String()

	// Enforce MaxBytes on canonical UTF-8 byte length.
	if opts.Constraints.MaxBytes != nil {
		actualBytes := int64(len(result.CanonicalHTML))
		if actualBytes > *opts.Constraints.MaxBytes {
			issues = append(issues, domain.ValidationIssue{
				Field:       opts.FieldPath,
				Label:       opts.FieldLabel,
				Code:        "max_bytes",
				Message:     fmt.Sprintf("HTML exceeds maximum size of %d bytes (got %d)", *opts.Constraints.MaxBytes, actualBytes),
				Constraint:  map[string]any{"maxBytes": *opts.Constraints.MaxBytes, "actualBytes": actualBytes},
				Instruction: opts.FieldInstruction,
			})
		}
	}

	// Enforce MinWords / MaxWords using derived HTML projection.
	if opts.Constraints.MinWords != nil || opts.Constraints.MaxWords != nil {
		proj := ProjectHTML(result.CanonicalHTML)
		if opts.Constraints.MinWords != nil && proj.WordCount < *opts.Constraints.MinWords {
			issues = append(issues, domain.ValidationIssue{
				Field:       opts.FieldPath,
				Label:       opts.FieldLabel,
				Code:        "min_words",
				Message:     fmt.Sprintf("HTML must contain at least %d words (got %d)", *opts.Constraints.MinWords, proj.WordCount),
				Constraint:  map[string]any{"minWords": *opts.Constraints.MinWords, "actualWords": proj.WordCount},
				Instruction: opts.FieldInstruction,
			})
		}
		if opts.Constraints.MaxWords != nil && proj.WordCount > *opts.Constraints.MaxWords {
			issues = append(issues, domain.ValidationIssue{
				Field:       opts.FieldPath,
				Label:       opts.FieldLabel,
				Code:        "max_words",
				Message:     fmt.Sprintf("HTML must contain at most %d words (got %d)", *opts.Constraints.MaxWords, proj.WordCount),
				Constraint:  map[string]any{"maxWords": *opts.Constraints.MaxWords, "actualWords": proj.WordCount},
				Instruction: opts.FieldInstruction,
			})
		}
	}

	return result, issues
}

type walkContext struct {
	inBlockquote bool
	inPre        bool
	inPreCode    bool
	inMedia      bool
	inList       bool
	inFigure     bool
}

type htmlCanonicalizer struct {
	opts                     HTMLOptions
	strict                   bool
	allowInlineMedia         bool
	allowEmbeds              bool
	allowChecklists          bool
	embedHosts               map[string]bool
	allowedBlocks            map[string]bool
	allowedMarks             map[string]bool
	allowedComponents        map[string]bool
	preservedProtectedBlocks map[string]int
	protectedCompCache       map[string]bool
	cmsBlockCount            int
	seenAssetIDs             map[string]bool
	seenExternalURLs         map[string]bool
	result                   *HTMLResult
	issues                   *[]domain.ValidationIssue
}

func (c *htmlCanonicalizer) addIssue(code, message string, constraint map[string]any) {
	*c.issues = append(*c.issues, domain.ValidationIssue{
		Field:       c.opts.FieldPath,
		Label:       c.opts.FieldLabel,
		Code:        code,
		Message:     message,
		Constraint:  constraint,
		Instruction: c.opts.FieldInstruction,
	})
}

func (c *htmlCanonicalizer) addWarning(code, message, tag, attr string) {
	c.result.Warnings = append(c.result.Warnings, HTMLWarning{
		Code:    code,
		Message: message,
		Tag:     tag,
		Attr:    attr,
	})
}

func (c *htmlCanonicalizer) recordAssetID(fieldPath, assetID, kind string) {
	c.recordMediaRef(ExtractedMediaRef{
		FieldPath: fieldPath,
		AssetID:   assetID,
		Kind:      kind,
	})
}

func (c *htmlCanonicalizer) recordMediaRef(mr ExtractedMediaRef) {
	if mr.AssetID == "" {
		return
	}
	if c.seenAssetIDs == nil {
		c.seenAssetIDs = make(map[string]bool)
	}
	if !c.seenAssetIDs[mr.AssetID] {
		c.seenAssetIDs[mr.AssetID] = true
		c.result.ExtractedAssetIDs = append(c.result.ExtractedAssetIDs, mr.AssetID)
	}
	c.result.ExtractedMediaRefs = append(c.result.ExtractedMediaRefs, mr)
}

func (c *htmlCanonicalizer) recordExternalImageURL(raw string) {
	if raw == "" {
		return
	}
	if c.seenExternalURLs == nil {
		c.seenExternalURLs = make(map[string]bool)
	}
	if c.seenExternalURLs[raw] {
		return
	}
	c.seenExternalURLs[raw] = true
	c.result.ExternalImageURLs = append(c.result.ExternalImageURLs, raw)
}

func (c *htmlCanonicalizer) processNodeInto(n *html.Node, ctx walkContext, dst *html.Node) {
	switch n.Type {
	case html.TextNode:
		if dst != nil {
			dst.AppendChild(&html.Node{Type: html.TextNode, Data: n.Data})
		}

	case html.CommentNode:
		if c.strict {
			c.addIssue("disallowed_html_comment", "HTML comments are not allowed", nil)
			return
		}
		c.addWarning("comment_stripped", "stripped HTML comment", "", "")

	case html.ElementNode:
		tag := n.Data
		if n.DataAtom == 0 {
			tag = strings.ToLower(tag)
		}

		// Reject foreign namespaces (SVG, MathML) unconditionally.
		if n.Namespace != "" {
			if c.strict {
				c.addIssue("disallowed_html_tag", fmt.Sprintf("HTML tag <%s> is not allowed", tag), map[string]any{"tag": tag})
				return
			}
			c.addWarning("disallowed_tag_stripped", fmt.Sprintf("dropped disallowed <%s> element", tag), tag, "")
			return
		}

		if tag == "cms-block" {
			for _, cb := range c.processCMSBlock(n) {
				if dst != nil {
					dst.AppendChild(cb)
				}
			}
			return
		}

		// Explicitly forbidden security-sensitive tags.
		if explicitlyForbiddenTags[tag] {
			if c.strict {
				c.addIssue("disallowed_html_tag", fmt.Sprintf("HTML tag <%s> is forbidden", tag), map[string]any{"tag": tag})
				return
			}
			c.addWarning("disallowed_tag_stripped", fmt.Sprintf("dropped forbidden <%s> element and its contents", tag), tag, "")
			return
		}

		// Tag allowlist & constraint checks.
		if reasonCode, reasonMsg, blocked := c.checkTagAllowed(tag, ctx); blocked {
			if c.strict {
				c.addIssue(reasonCode, reasonMsg, map[string]any{"tag": tag})
				// Still inspect children for additional strict diagnostics unless it's a dropped subtree tag.
				if !dropSubtreeTags[tag] {
					for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
						c.processNodeInto(ch, ctx, nil)
					}
				}
				return
			}
			c.addWarning("disallowed_tag_stripped", reasonMsg, tag, "")
			if dropSubtreeTags[tag] || tag == "iframe" {
				return
			}
			for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
				c.processNodeInto(ch, ctx, dst)
			}
			return
		}

		// Validate & clean attributes.
		cleanedAttrs, dropElement := c.processAttributes(tag, n.Attr, ctx)
		if dropElement {
			return
		}

		da := n.DataAtom
		if da == 0 {
			da = atom.Lookup([]byte(tag))
		}
		var el *html.Node
		if dst != nil {
			el = &html.Node{
				Type:     html.ElementNode,
				DataAtom: da,
				Data:     tag,
				Attr:     cleanedAttrs,
			}
		}

		// Always drop all children of <iframe> (reject non-empty children in strict mode).
		if tag == "iframe" {
			hasNonEmptyChild := false
			for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
				if ch.Type == html.ElementNode || ch.Type == html.CommentNode ||
					(ch.Type == html.TextNode && strings.TrimSpace(ch.Data) != "") {
					hasNonEmptyChild = true
					break
				}
			}
			if hasNonEmptyChild {
				if c.strict {
					c.addIssue("iframe_non_empty_body", "<iframe> must not contain fallback content or child nodes", map[string]any{"tag": "iframe"})
				} else {
					c.addWarning("iframe_children_stripped", "dropped fallback content inside <iframe>", "iframe", "")
				}
			}
			if dst != nil {
				dst.AppendChild(el)
			}
			return
		}

		childCtx := ctx
		if tag == "blockquote" {
			childCtx.inBlockquote = true
		}
		if tag == "pre" {
			childCtx.inPre = true
		}
		if tag == "code" && ctx.inPre {
			childCtx.inPreCode = true
		}
		if tag == "audio" || tag == "video" {
			childCtx.inMedia = true
		}
		if tag == "ul" || tag == "ol" {
			childCtx.inList = true
		}
		if tag == "figure" {
			childCtx.inFigure = true
		}

		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			c.processNodeInto(ch, childCtx, el)
		}

		if dst != nil {
			dst.AppendChild(el)
		}
	}
}

func (c *htmlCanonicalizer) checkTagAllowed(tag string, ctx walkContext) (string, string, bool) {
	if !allowedHTMLTags[tag] {
		return "disallowed_html_tag", fmt.Sprintf("HTML tag <%s> is not allowed", tag), true
	}

	if tag == "h1" && c.opts.Constraints.DisallowH1 {
		return "disallowed_h1", "heading <h1> is not allowed in this field", true
	}

	if tag == "footer" && !ctx.inBlockquote {
		return "disallowed_html_tag", "<footer> is only allowed inside <blockquote>", true
	}

	if tag == "li" && !ctx.inList {
		return "disallowed_html_tag", "<li> is only allowed inside <ul> or <ol>", true
	}

	if tag == "figcaption" && !ctx.inFigure {
		return "disallowed_html_tag", "<figcaption> is only allowed inside <figure>", true
	}

	if tag == "source" && !ctx.inMedia {
		return "disallowed_html_tag", "<source> is only allowed inside <audio> or <video>", true
	}

	if (tag == "img" || tag == "audio" || tag == "video" || tag == "source") && !c.allowInlineMedia {
		return "inline_media_not_allowed", fmt.Sprintf("inline media tag <%s> is not allowed in this field", tag), true
	}

	if tag == "iframe" && !c.allowEmbeds {
		return "embeds_not_allowed", "<iframe> embeds are not allowed in this field", true
	}

	// Enforce Constraints.AllowedMarks when non-empty.
	if len(c.allowedMarks) > 0 && inlineMarkTags[tag] {
		// <code> inside <pre> is part of a code block, not an inline mark.
		if tag != "code" || !ctx.inPre {
			if !c.allowedMarks[tag] {
				return "disallowed_html_mark", fmt.Sprintf("inline mark <%s> is not in allowedMarks", tag), true
			}
		}
	}

	// Enforce Constraints.AllowedBlocks when non-empty.
	// Inline media and embed tags are gated by allowInlineMedia / allowEmbeds above.
	isMediaOrEmbed := tag == "img" || tag == "audio" || tag == "video" || tag == "source" || tag == "iframe"
	if len(c.allowedBlocks) > 0 && !inlineMarkTags[tag] && tag != "br" && !isMediaOrEmbed {
		if !c.allowedBlocks[tag] {
			return "disallowed_html_block", fmt.Sprintf("block tag <%s> is not in allowedBlocks", tag), true
		}
	}

	return "", "", false
}

func (c *htmlCanonicalizer) processAttributes(tag string, attrs []html.Attribute, ctx walkContext) ([]html.Attribute, bool) {
	tagAllowed := allowedAttrsByTag[tag]
	var cleaned []html.Attribute

	var imgSrc string
	var imgAssetID string
	var iframeHasValidSrc bool

	for _, attr := range attrs {
		name := strings.ToLower(strings.TrimSpace(attr.Key))
		val := attr.Val

		// Reject foreign attribute namespaces.
		if attr.Namespace != "" {
			c.handleDisallowedAttr(tag, name, fmt.Sprintf("namespaced attribute %q on <%s> is not allowed", name, tag))
			continue
		}

		// Strictly forbid event handlers (on*) and inline style.
		if strings.HasPrefix(name, "on") {
			c.handleDisallowedAttr(tag, name, fmt.Sprintf("event handler attribute %q on <%s> is forbidden", name, tag))
			continue
		}
		if name == "style" {
			c.handleDisallowedAttr(tag, name, fmt.Sprintf("inline style attribute on <%s> is forbidden", tag))
			continue
		}

		if tagAllowed == nil || !tagAllowed[name] {
			c.handleDisallowedAttr(tag, name, fmt.Sprintf("attribute %q is not allowed on <%s>", name, tag))
			continue
		}

		// Tag/attribute-specific validations.
		switch {
		case tag == "code" && name == "class":
			if !ctx.inPre {
				c.handleDisallowedAttr(tag, name, "class attribute on <code> is only allowed inside <pre>")
				continue
			}
			trimmedClass := strings.TrimSpace(val)
			if !codeLanguageClassRe.MatchString(trimmedClass) {
				c.handleDisallowedAttr(tag, name, fmt.Sprintf("class %q on <pre><code> must match language-*", val))
				continue
			}
			val = trimmedClass

		case tag == "ul" && name == "data-checklist":
			if !c.allowChecklists {
				c.handleDisallowedAttr(tag, name, "checklists (data-checklist) are not allowed in this field")
				continue
			}
			if val != "" && val != "true" && val != "false" {
				c.handleDisallowedAttr(tag, name, fmt.Sprintf("invalid data-checklist value %q on <ul>", val))
				continue
			}

		case tag == "li" && name == "data-checked":
			if !c.allowChecklists {
				c.handleDisallowedAttr(tag, name, "checklists (data-checked) are not allowed in this field")
				continue
			}
			if val != "true" && val != "false" {
				c.handleDisallowedAttr(tag, name, fmt.Sprintf("data-checked on <li> must be \"true\" or \"false\" (got %q)", val))
				continue
			}

		case tag == "ol" && name == "start":
			if _, err := strconv.Atoi(strings.TrimSpace(val)); err != nil {
				c.handleDisallowedAttr(tag, name, fmt.Sprintf("start attribute on <ol> must be an integer (got %q)", val))
				continue
			}
			val = strings.TrimSpace(val)

		case (tag == "th" || tag == "td") && (name == "colspan" || name == "rowspan"):
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil || n < 1 {
				c.handleDisallowedAttr(tag, name, fmt.Sprintf("%s on <%s> must be a positive integer (got %q)", name, tag, val))
				continue
			}
			val = strconv.Itoa(n)

		case tag == "th" && name == "scope":
			sv := strings.ToLower(strings.TrimSpace(val))
			if !validTHScopes[sv] {
				c.handleDisallowedAttr(tag, name, fmt.Sprintf("scope on <th> must be row, col, rowgroup, or colgroup (got %q)", val))
				continue
			}
			val = sv

		case (tag == "img" || tag == "iframe") && (name == "width" || name == "height"):
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil || n < 1 {
				c.handleDisallowedAttr(tag, name, fmt.Sprintf("%s on <%s> must be a positive integer (got %q)", name, tag, val))
				continue
			}
			val = strconv.Itoa(n)

		case tag == "a" && name == "href":
			if !ctx.inPreCode && isPlaceholderLink(val) {
				c.addIssue("placeholder_link_detected",
					fmt.Sprintf("placeholder link %q is not allowed on <a href>", val),
					map[string]any{"tag": "a", "attr": "href", "value": val},
				)
				continue
			}
			if ok, reason := validateLinkHref(val); !ok {
				if c.strict {
					c.addIssue("unsafe_url", fmt.Sprintf("unsafe URL %q on <a href>: %s", val, reason), map[string]any{"tag": "a", "attr": "href"})
				} else {
					c.addWarning("unsafe_url_stripped", fmt.Sprintf("stripped unsafe href %q from <a>: %s", val, reason), "a", "href")
				}
				continue
			}
			val = strings.TrimSpace(val)

		case (tag == "img" || tag == "source") && name == "src":
			if ok, reason := validateMediaURL(val); !ok {
				if c.strict {
					c.addIssue("unsafe_url", fmt.Sprintf("unsafe URL %q on <%s src>: %s", val, tag, reason), map[string]any{"tag": tag, "attr": "src"})
				} else {
					c.addWarning("unsafe_url_stripped", fmt.Sprintf("stripped unsafe src %q from <%s>: %s", val, tag, reason), tag, "src")
				}
				continue
			}
			val = strings.TrimSpace(val)
			if tag == "img" {
				imgSrc = val
			}

		case tag == "img" && name == "data-asset-id":
			val = strings.TrimSpace(val)
			imgAssetID = val

		case tag == "video" && name == "poster":
			if ok, reason := validateMediaURL(val); !ok {
				if c.strict {
					c.addIssue("unsafe_url", fmt.Sprintf("unsafe URL %q on <video poster>: %s", val, reason), map[string]any{"tag": "video", "attr": "poster"})
				} else {
					c.addWarning("unsafe_url_stripped", fmt.Sprintf("stripped unsafe poster %q from <video>: %s", val, reason), "video", "poster")
				}
				continue
			}
			val = strings.TrimSpace(val)

		case tag == "iframe" && name == "src":
			if ok, reason := validateEmbedURL(val, c.embedHosts); !ok {
				if c.strict {
					c.addIssue("disallowed_embed_host", fmt.Sprintf("iframe src %q is not allowed: %s", val, reason), map[string]any{"tag": "iframe", "attr": "src"})
				} else {
					c.addWarning("disallowed_embed_stripped", fmt.Sprintf("dropped iframe with disallowed src %q: %s", val, reason), "iframe", "src")
				}
				return nil, !c.strict
			}
			val = strings.TrimSpace(val)
			iframeHasValidSrc = true
		}

		cleaned = append(cleaned, html.Attribute{Key: name, Val: val})
	}

	if tag == "iframe" && !iframeHasValidSrc {
		if c.strict {
			c.addIssue("missing_iframe_src", "<iframe> requires a valid allowlisted HTTPS src attribute", map[string]any{"tag": "iframe"})
		} else {
			c.addWarning("disallowed_embed_stripped", "dropped <iframe> without valid src attribute", "iframe", "src")
			return nil, true
		}
	}

	if tag == "img" {
		if imgAssetID != "" {
			c.recordAssetID(c.opts.FieldPath, imgAssetID, "image")
		} else if isHTTPURL(imgSrc) {
			c.recordExternalImageURL(imgSrc)
		}
	}

	return cleaned, false
}

func (c *htmlCanonicalizer) handleDisallowedAttr(tag, attr, msg string) {
	if c.strict {
		c.addIssue("disallowed_html_attribute", msg, map[string]any{"tag": tag, "attr": attr})
	} else {
		c.addWarning("disallowed_attribute_stripped", msg, tag, attr)
	}
}

func (c *htmlCanonicalizer) processCMSBlock(n *html.Node) []*html.Node {
	blockIdx := c.cmsBlockCount
	c.cmsBlockCount++

	blockPrefix := fmt.Sprintf("cmsBlock[%d]", blockIdx)
	if c.opts.FieldPath != "" {
		blockPrefix = fmt.Sprintf("%s.cmsBlock[%d]", c.opts.FieldPath, blockIdx)
	}

	var compType string
	var rawProps string
	hasProps := false

	for _, attr := range n.Attr {
		key := strings.ToLower(strings.TrimSpace(attr.Key))
		if attr.Namespace != "" {
			c.handleDisallowedAttr("cms-block", key, fmt.Sprintf("namespaced attribute %q on <cms-block> is not allowed", key))
			continue
		}
		switch key {
		case "type":
			compType = strings.TrimSpace(attr.Val)
		case "data-props":
			rawProps = attr.Val
			hasProps = true
		default:
			c.handleDisallowedAttr("cms-block", key, fmt.Sprintf("attribute %q is not allowed on <cms-block>", key))
		}
	}

	// Must have no child elements, non-whitespace text, or comments inside <cms-block>.
	nonEmptyReported := false
	for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
		if ch.Type == html.CommentNode {
			if c.strict {
				*c.issues = append(*c.issues, domain.ValidationIssue{
					Field:       blockPrefix,
					Label:       c.opts.FieldLabel,
					Code:        "disallowed_html_comment",
					Message:     "HTML comments are not allowed inside <cms-block>",
					Constraint:  map[string]any{"tag": "cms-block"},
					Instruction: c.opts.FieldInstruction,
				})
			} else {
				c.addWarning("comment_stripped", "stripped HTML comment inside <cms-block>", "cms-block", "")
			}
			continue
		}
		if !nonEmptyReported && (ch.Type == html.ElementNode || (ch.Type == html.TextNode && strings.TrimSpace(ch.Data) != "")) {
			nonEmptyReported = true
			if c.strict {
				*c.issues = append(*c.issues, domain.ValidationIssue{
					Field:       blockPrefix,
					Label:       c.opts.FieldLabel,
					Code:        "cms_block_non_empty_body",
					Message:     "<cms-block> must not contain child elements or non-whitespace text",
					Constraint:  map[string]any{"tag": "cms-block"},
					Instruction: c.opts.FieldInstruction,
				})
			} else {
				c.addWarning("cms_block_children_stripped", "stripped child content inside <cms-block>", "cms-block", "")
			}
		}
	}

	if compType == "" {
		if c.strict {
			*c.issues = append(*c.issues, domain.ValidationIssue{
				Field:       blockPrefix,
				Label:       c.opts.FieldLabel,
				Code:        "cms_block_missing_type",
				Message:     "<cms-block> requires a non-empty type attribute",
				Instruction: c.opts.FieldInstruction,
			})
		} else {
			c.addWarning("cms_block_stripped", "dropped <cms-block> missing type attribute", "cms-block", "type")
		}
		return nil
	}

	compPath := blockPrefix + "." + compType

	if c.opts.cmsBlockDepth >= maxCMSBlockDepth {
		if c.strict {
			*c.issues = append(*c.issues, domain.ValidationIssue{
				Field:       compPath,
				Label:       c.opts.FieldLabel,
				Code:        "max_nesting_depth_exceeded",
				Message:     fmt.Sprintf("<cms-block> nesting depth exceeds maximum allowed depth %d", maxCMSBlockDepth),
				Constraint:  map[string]any{"maxDepth": maxCMSBlockDepth},
				Instruction: c.opts.FieldInstruction,
			})
		} else {
			c.addWarning("cms_block_stripped", fmt.Sprintf("dropped <cms-block type=%q> exceeding maximum nesting depth %d", compType, maxCMSBlockDepth), "cms-block", "")
		}
		return nil
	}

	if !c.allowedComponents[compType] {
		if c.strict {
			*c.issues = append(*c.issues, domain.ValidationIssue{
				Field:       compPath,
				Label:       c.opts.FieldLabel,
				Code:        "cms_block_not_allowed",
				Message:     fmt.Sprintf("component %q is not allowed in this rich_html field", compType),
				Constraint:  map[string]any{"allowedComponents": cloneStrings(c.opts.Constraints.AllowedComponents)},
				Instruction: c.opts.FieldInstruction,
			})
		} else {
			c.addWarning("cms_block_stripped", fmt.Sprintf("dropped disallowed <cms-block type=%q>", compType), "cms-block", "type")
		}
		return nil
	}

	comp, exists := c.opts.Components[compType]
	if !exists {
		if c.strict {
			*c.issues = append(*c.issues, domain.ValidationIssue{
				Field:       compPath,
				Label:       c.opts.FieldLabel,
				Code:        "cms_block_unknown_component",
				Message:     fmt.Sprintf("component %q does not exist", compType),
				Instruction: c.opts.FieldInstruction,
			})
		} else {
			c.addWarning("cms_block_stripped", fmt.Sprintf("dropped unknown <cms-block type=%q>", compType), "cms-block", "type")
		}
		return nil
	}

	compInstruction := comp.Instruction
	if compInstruction == "" {
		compInstruction = c.opts.FieldInstruction
	}

	propsMap := map[string]any{}
	if hasProps && strings.TrimSpace(rawProps) != "" {
		var decoded any
		dec := json.NewDecoder(strings.NewReader(rawProps))
		dec.UseNumber()
		if err := dec.Decode(&decoded); err != nil {
			if c.strict {
				*c.issues = append(*c.issues, domain.ValidationIssue{
					Field:       compPath,
					Label:       comp.Label,
					Code:        "cms_block_invalid_props",
					Message:     fmt.Sprintf("<cms-block type=%q> data-props must be valid JSON: %v", compType, err),
					Instruction: compInstruction,
				})
			} else {
				c.addWarning("cms_block_stripped", fmt.Sprintf("dropped <cms-block type=%q> with invalid data-props JSON", compType), "cms-block", "data-props")
			}
			return nil
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			if c.strict {
				*c.issues = append(*c.issues, domain.ValidationIssue{
					Field:       compPath,
					Label:       comp.Label,
					Code:        "cms_block_invalid_props",
					Message:     fmt.Sprintf("<cms-block type=%q> data-props must contain a single JSON object", compType),
					Instruction: compInstruction,
				})
			} else {
				c.addWarning("cms_block_stripped", fmt.Sprintf("dropped <cms-block type=%q> with trailing tokens in data-props", compType), "cms-block", "data-props")
			}
			return nil
		}
		obj, ok := decoded.(map[string]any)
		if !ok || obj == nil {
			if c.strict {
				*c.issues = append(*c.issues, domain.ValidationIssue{
					Field:       compPath,
					Label:       comp.Label,
					Code:        "cms_block_invalid_props",
					Message:     fmt.Sprintf("<cms-block type=%q> data-props must be a JSON object", compType),
					Instruction: compInstruction,
				})
			} else {
				c.addWarning("cms_block_stripped", fmt.Sprintf("dropped <cms-block type=%q> with non-object data-props", compType), "cms-block", "data-props")
			}
			return nil
		}
		propsMap = obj
	}

	// If this <cms-block> is protected (non-AI-writable component or has protected fields)
	// and matches an untouched block already present in the existing HTML, preserve it.
	if !c.opts.SkipWritePermissions && len(c.preservedProtectedBlocks) > 0 && c.isCompProtectedCached(compType, comp) {
		dryEV := &entryValidator{
			postTypeSlug:         c.opts.PostTypeSlug,
			components:           c.opts.Components,
			mode:                 effectiveMode(c.opts.Mode),
			actorKind:            c.opts.ActorKind,
			allowedEmbedHosts:    c.opts.AllowedEmbedHosts,
			skipWritePermissions: true,
			cmsBlockDepth:        c.opts.cmsBlockDepth + 1,
			result: &ValidationResult{
				NormalizedData:    map[string]any{},
				ExternalImageURLs: map[string][]string{},
			},
			issues: &[]domain.ValidationIssue{},
		}
		if !dryEV.scanForbiddenKeys(compPath, comp.Label, compInstruction, propsMap) {
			dryNorm := dryEV.validateObjectFields(compPath, comp.Label, compInstruction, comp.Fields, propsMap, nil, false)
			if len(*dryEV.issues) == 0 {
				if dryJSON, err := json.Marshal(dryNorm); err == nil {
					key := cmsBlockSignature(compType, string(dryJSON))
					if c.preservedProtectedBlocks[key] > 0 {
						c.preservedProtectedBlocks[key]--
						c.result.Warnings = append(c.result.Warnings, dryEV.result.Warnings...)
						c.result.ExtractedReferences = append(c.result.ExtractedReferences, dryEV.result.References...)
						for _, mr := range dryEV.result.MediaRefs {
							c.recordMediaRef(mr)
						}
						for _, urls := range dryEV.result.ExternalImageURLs {
							for _, u := range urls {
								c.recordExternalImageURL(u)
							}
						}
						return []*html.Node{{
							Type: html.ElementNode,
							Data: "cms-block",
							Attr: []html.Attribute{
								{Key: "type", Val: compType},
								{Key: "data-props", Val: string(dryJSON)},
							},
						}}
					}
				}
			}
		}
	}

	if !c.opts.SkipWritePermissions && isAgentActor(c.opts.ActorKind) && !comp.IsAIWritable() {
		*c.issues = append(*c.issues, domain.ValidationIssue{
			Field:       compPath,
			Label:       comp.Label,
			Code:        "component_not_ai_writable",
			Message:     fmt.Sprintf("component %q is not writable by AI agents", compType),
			Instruction: compInstruction,
		})
		return nil
	}

	// Validate component props strictly using the shared field validator.
	ev := &entryValidator{
		postTypeSlug:         c.opts.PostTypeSlug,
		components:           c.opts.Components,
		mode:                 effectiveMode(c.opts.Mode),
		actorKind:            c.opts.ActorKind,
		allowedEmbedHosts:    c.opts.AllowedEmbedHosts,
		skipWritePermissions: c.opts.SkipWritePermissions,
		cmsBlockDepth:        c.opts.cmsBlockDepth + 1,
		result: &ValidationResult{
			NormalizedData:    map[string]any{},
			ExternalImageURLs: map[string][]string{},
		},
		issues: &[]domain.ValidationIssue{},
	}

	// Scan for prototype-pollution keys in data-props.
	if ev.scanForbiddenKeys(compPath, comp.Label, compInstruction, propsMap) {
		*c.issues = append(*c.issues, *ev.issues...)
		return nil
	}

	normalizedProps := ev.validateObjectFields(compPath, comp.Label, compInstruction, comp.Fields, propsMap, nil, !c.opts.SkipWritePermissions)
	if len(*ev.issues) > 0 {
		hasHardSecurityErr := false
		for _, iss := range *ev.issues {
			switch iss.Code {
			case "field_read_only", "field_not_ai_writable", "component_not_ai_writable", "forbidden_key":
				hasHardSecurityErr = true
			}
		}
		if c.strict || hasHardSecurityErr {
			*c.issues = append(*c.issues, *ev.issues...)
		} else {
			c.addWarning("cms_block_stripped", fmt.Sprintf("dropped <cms-block type=%q> with invalid props in sanitize mode", compType), "cms-block", "data-props")
			return nil
		}
	}

	// Collect references, media refs, warnings, and external image URLs from component props.
	c.result.Warnings = append(c.result.Warnings, ev.result.Warnings...)
	c.result.ExtractedReferences = append(c.result.ExtractedReferences, ev.result.References...)
	for _, mr := range ev.result.MediaRefs {
		c.recordMediaRef(mr)
	}
	for _, urls := range ev.result.ExternalImageURLs {
		for _, u := range urls {
			c.recordExternalImageURL(u)
		}
	}

	canonicalJSON, err := json.Marshal(normalizedProps)
	if err != nil {
		if c.strict {
			*c.issues = append(*c.issues, domain.ValidationIssue{
				Field:       compPath,
				Label:       comp.Label,
				Code:        "cms_block_invalid_props",
				Message:     fmt.Sprintf("failed to canonicalize <cms-block type=%q> props: %v", compType, err),
				Instruction: compInstruction,
			})
		} else {
			c.addWarning("cms_block_stripped", fmt.Sprintf("dropped <cms-block type=%q> with non-serializable props", compType), "cms-block", "data-props")
		}
		return nil
	}

	el := &html.Node{
		Type: html.ElementNode,
		Data: "cms-block",
		Attr: []html.Attribute{
			{Key: "type", Val: compType},
			{Key: "data-props", Val: string(canonicalJSON)},
		},
	}
	return []*html.Node{el}
}

func cmsBlockSignature(compType, canonicalPropsJSON string) string {
	return compType + "\x00" + canonicalPropsJSON
}

func componentHasReadOnlyField(comp schema.Component, comps map[string]schema.Component) bool {
	return fieldsHaveProtectedKind(comp.Fields, comps, map[string]bool{comp.Slug: true}, true, false)
}

func componentHasNonAIWritableField(comp schema.Component, comps map[string]schema.Component) bool {
	return fieldsHaveProtectedKind(comp.Fields, comps, map[string]bool{comp.Slug: true}, false, true)
}

func fieldsHaveProtectedKind(fields []schema.FieldDefinition, comps map[string]schema.Component, visited map[string]bool, checkRO, checkNonAI bool) bool {
	for _, f := range fields {
		if checkRO && (f.ReadOnly || !f.IsWritable()) {
			return true
		}
		if checkNonAI && !f.IsAIWritable() {
			return true
		}
		if f.Constraints.ComponentRef != "" && componentRefHasProtectedKind(f.Constraints.ComponentRef, comps, visited, checkRO, checkNonAI) {
			return true
		}
		if len(f.Constraints.Fields) > 0 && fieldsHaveProtectedKind(f.Constraints.Fields, comps, visited, checkRO, checkNonAI) {
			return true
		}
		if f.Constraints.Of != nil && listSpecHasProtectedKind(f.Constraints.Of, comps, visited, checkRO, checkNonAI) {
			return true
		}
		for _, allowedSlug := range f.Constraints.AllowedComponents {
			if componentRefHasProtectedKind(allowedSlug, comps, visited, checkRO, checkNonAI) {
				return true
			}
		}
	}
	return false
}

func componentRefHasProtectedKind(slug string, comps map[string]schema.Component, visited map[string]bool, checkRO, checkNonAI bool) bool {
	if slug == "" || visited[slug] {
		return false
	}
	sub, ok := comps[slug]
	if !ok {
		return false
	}
	if checkNonAI && !sub.IsAIWritable() {
		return true
	}
	// Mark visited permanently for this walk: if fieldsHaveProtectedKind returns true we
	// unwind immediately, and if it returns false the component's entire reachable subgraph
	// is clean so re-walking it via another DAG path cannot change the result.
	visited[sub.Slug] = true
	return fieldsHaveProtectedKind(sub.Fields, comps, visited, checkRO, checkNonAI)
}

func listSpecHasProtectedKind(spec *schema.ListItemSpec, comps map[string]schema.Component, visited map[string]bool, checkRO, checkNonAI bool) bool {
	if spec == nil {
		return false
	}
	if spec.ComponentRef != "" && componentRefHasProtectedKind(spec.ComponentRef, comps, visited, checkRO, checkNonAI) {
		return true
	}
	if len(spec.Fields) > 0 && fieldsHaveProtectedKind(spec.Fields, comps, visited, checkRO, checkNonAI) {
		return true
	}
	for _, vr := range spec.Variants {
		if vr.ComponentRef != "" && componentRefHasProtectedKind(vr.ComponentRef, comps, visited, checkRO, checkNonAI) {
			return true
		}
		if len(vr.Fields) > 0 && fieldsHaveProtectedKind(vr.Fields, comps, visited, checkRO, checkNonAI) {
			return true
		}
	}
	if spec.Constraints != nil {
		if spec.Constraints.ComponentRef != "" && componentRefHasProtectedKind(spec.Constraints.ComponentRef, comps, visited, checkRO, checkNonAI) {
			return true
		}
		if len(spec.Constraints.Fields) > 0 && fieldsHaveProtectedKind(spec.Constraints.Fields, comps, visited, checkRO, checkNonAI) {
			return true
		}
		if spec.Constraints.Of != nil && listSpecHasProtectedKind(spec.Constraints.Of, comps, visited, checkRO, checkNonAI) {
			return true
		}
		for _, allowedSlug := range spec.Constraints.AllowedComponents {
			if componentRefHasProtectedKind(allowedSlug, comps, visited, checkRO, checkNonAI) {
				return true
			}
		}
	}
	return false
}

func isCMSBlockProtectedForActor(comp schema.Component, comps map[string]schema.Component, actor domain.ActorKind) bool {
	if isAgentActor(actor) && !comp.IsAIWritable() {
		return true
	}
	if componentHasReadOnlyField(comp, comps) {
		return true
	}
	if isAgentActor(actor) && componentHasNonAIWritableField(comp, comps) {
		return true
	}
	return false
}

func (c *htmlCanonicalizer) isCompProtectedCached(compType string, comp schema.Component) bool {
	if c.protectedCompCache == nil {
		c.protectedCompCache = make(map[string]bool, len(c.opts.Components))
	}
	if cached, ok := c.protectedCompCache[compType]; ok {
		return cached
	}
	res := isCMSBlockProtectedForActor(comp, c.opts.Components, c.opts.ActorKind)
	c.protectedCompCache[compType] = res
	return res
}

// extractProtectedCMSBlocks parses rawHTML using golang.org/x/net/html and returns
// a multiset of canonical signatures for every <cms-block> that is protected for opts.ActorKind.
func extractProtectedCMSBlocks(rawHTML string, opts HTMLOptions) map[string]int {
	if strings.TrimSpace(rawHTML) == "" || opts.SkipWritePermissions {
		return nil
	}
	bodyCtx := &html.Node{
		Type:     html.ElementNode,
		DataAtom: atom.Body,
		Data:     "body",
	}
	nodes, err := html.ParseFragment(strings.NewReader(rawHTML), bodyCtx)
	if err != nil {
		return nil
	}
	protectedCache := make(map[string]bool, len(opts.Components))
	var out map[string]int
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Namespace == "" && strings.EqualFold(n.Data, "cms-block") {
			var compType, rawProps string
			for _, attr := range n.Attr {
				if attr.Namespace != "" {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(attr.Key)) {
				case "type":
					compType = strings.TrimSpace(attr.Val)
				case "data-props":
					rawProps = attr.Val
				}
			}
			comp, ok := opts.Components[compType]
			if !ok {
				return
			}
			isProt, cached := protectedCache[compType]
			if !cached {
				isProt = isCMSBlockProtectedForActor(comp, opts.Components, opts.ActorKind)
				protectedCache[compType] = isProt
			}
			if !isProt {
				return
			}
			propsMap := map[string]any{}
			if strings.TrimSpace(rawProps) != "" {
				var decoded any
				dec := json.NewDecoder(strings.NewReader(rawProps))
				dec.UseNumber()
				if err := dec.Decode(&decoded); err != nil {
					return
				}
				obj, ok := decoded.(map[string]any)
				if !ok || obj == nil {
					return
				}
				propsMap = obj
			}
			ev := &entryValidator{
				postTypeSlug:         opts.PostTypeSlug,
				components:           opts.Components,
				mode:                 effectiveMode(opts.Mode),
				actorKind:            opts.ActorKind,
				allowedEmbedHosts:    opts.AllowedEmbedHosts,
				skipWritePermissions: true,
				cmsBlockDepth:        opts.cmsBlockDepth + 1,
				result: &ValidationResult{
					NormalizedData:    map[string]any{},
					ExternalImageURLs: map[string][]string{},
				},
				issues: &[]domain.ValidationIssue{},
			}
			norm := ev.validateObjectFields(opts.FieldPath, comp.Label, comp.Instruction, comp.Fields, propsMap, nil, false)
			if b, err := json.Marshal(norm); err == nil {
				if out == nil {
					out = map[string]int{}
				}
				out[cmsBlockSignature(compType, string(b))]++
			}
			return
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch)
		}
	}
	for _, n := range nodes {
		walk(n)
	}
	return out
}

// findProtectedCMSBlockIssue inspects rawHTML for any protected <cms-block> that blocks clearing the field.
func findProtectedCMSBlockIssue(rawHTML string, opts HTMLOptions) (domain.ValidationIssue, bool) {
	if strings.TrimSpace(rawHTML) == "" || opts.SkipWritePermissions {
		return domain.ValidationIssue{}, false
	}
	bodyCtx := &html.Node{
		Type:     html.ElementNode,
		DataAtom: atom.Body,
		Data:     "body",
	}
	nodes, err := html.ParseFragment(strings.NewReader(rawHTML), bodyCtx)
	if err != nil {
		return domain.ValidationIssue{}, false
	}
	var found domain.ValidationIssue
	var hasIssue bool
	checkedSafe := make(map[string]bool, len(opts.Components))
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if hasIssue {
			return
		}
		if n.Type == html.ElementNode && n.Namespace == "" && strings.EqualFold(n.Data, "cms-block") {
			var compType string
			for _, attr := range n.Attr {
				if attr.Namespace == "" && strings.EqualFold(strings.TrimSpace(attr.Key), "type") {
					compType = strings.TrimSpace(attr.Val)
				}
			}
			if checkedSafe[compType] {
				return
			}
			comp, ok := opts.Components[compType]
			if !ok {
				checkedSafe[compType] = true
				return
			}
			compInstr := comp.Instruction
			if compInstr == "" {
				compInstr = opts.FieldInstruction
			}
			label := comp.Label
			if label == "" {
				label = opts.FieldLabel
			}
			if isAgentActor(opts.ActorKind) && !comp.IsAIWritable() {
				found = domain.ValidationIssue{
					Field:       opts.FieldPath,
					Label:       label,
					Code:        "component_not_ai_writable",
					Message:     fmt.Sprintf("cannot clear %s containing non-AI-writable <cms-block type=%q>", opts.FieldPath, compType),
					Instruction: compInstr,
				}
				hasIssue = true
				return
			}
			if componentHasReadOnlyField(comp, opts.Components) {
				found = domain.ValidationIssue{
					Field:       opts.FieldPath,
					Label:       label,
					Code:        "field_read_only",
					Message:     fmt.Sprintf("cannot clear %s containing <cms-block type=%q> with read-only fields", opts.FieldPath, compType),
					Instruction: compInstr,
				}
				hasIssue = true
				return
			}
			if isAgentActor(opts.ActorKind) && componentHasNonAIWritableField(comp, opts.Components) {
				found = domain.ValidationIssue{
					Field:       opts.FieldPath,
					Label:       label,
					Code:        "field_not_ai_writable",
					Message:     fmt.Sprintf("cannot clear %s containing <cms-block type=%q> with non-AI-writable fields", opts.FieldPath, compType),
					Instruction: compInstr,
				}
				hasIssue = true
				return
			}
			checkedSafe[compType] = true
			return
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch)
		}
	}
	for _, n := range nodes {
		walk(n)
	}
	return found, hasIssue
}

func buildAllowedBlockSet(allowed []string) map[string]bool {
	if len(allowed) == 0 {
		return nil
	}
	set := make(map[string]bool, len(allowed))
	for _, raw := range allowed {
		b := strings.ToLower(strings.TrimSpace(raw))
		if b == "" {
			continue
		}
		switch b {
		case "heading", "headings":
			for _, h := range []string{"h1", "h2", "h3", "h4", "h5", "h6"} {
				set[h] = true
			}
		case "list", "lists":
			set["ul"] = true
			set["ol"] = true
			set["li"] = true
		case "code_block", "codeblock":
			set["pre"] = true
		default:
			set[b] = true
		}
	}
	// Automatically enable structural child tags for permitted parents.
	for child, parents := range structuralParentByTag {
		for _, p := range parents {
			if set[p] {
				set[child] = true
				break
			}
		}
	}
	return set
}

func buildAllowedMarkSet(allowed []string) map[string]bool {
	if len(allowed) == 0 {
		return nil
	}
	set := make(map[string]bool, len(allowed))
	for _, raw := range allowed {
		m := strings.ToLower(strings.TrimSpace(raw))
		if m != "" {
			set[m] = true
		}
	}
	return set
}

// stripURLControlChars removes ASCII whitespace and control characters that browsers ignore
// when sniffing URL schemes (defending against obfuscated "java\tscript:" payloads).
func stripURLControlChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch <= 0x20 || ch == 0x7f {
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func hasForbiddenURLScheme(raw string) (string, bool) {
	cleaned := strings.ToLower(stripURLControlChars(raw))
	for _, bad := range []string{"javascript:", "data:", "vbscript:"} {
		if strings.HasPrefix(cleaned, bad) {
			return strings.TrimSuffix(bad, ":"), true
		}
	}
	return "", false
}

func hasURLControlOrBackslash(raw string) (string, bool) {
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch < 0x20 || ch == 0x7f {
			return "URL must not contain control characters", true
		}
		if ch == '\\' {
			return "URL must not contain backslashes", true
		}
	}
	return "", false
}

func validateLinkHref(raw string) (bool, string) {
	if bad, forbidden := hasForbiddenURLScheme(raw); forbidden {
		return false, fmt.Sprintf("scheme %q is forbidden", bad)
	}
	if reason, bad := hasURLControlOrBackslash(raw); bad {
		return false, reason
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, "href must not be empty"
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return false, "URL must not contain whitespace"
	}
	if strings.HasPrefix(trimmed, "#") {
		return len(trimmed) > 1, "fragment link must not be bare '#'"
	}
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		return true, ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false, "malformed URL"
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https":
		if u.Hostname() == "" {
			return false, "absolute URL must include a host"
		}
		return true, ""
	case "mailto", "tel":
		if u.Opaque == "" && u.Path == "" {
			return false, fmt.Sprintf("%s URL must include a target", scheme)
		}
		return true, ""
	default:
		return false, fmt.Sprintf("scheme %q is not allowed", u.Scheme)
	}
}

func validateMediaURL(raw string) (bool, string) {
	if bad, forbidden := hasForbiddenURLScheme(raw); forbidden {
		return false, fmt.Sprintf("scheme %q is forbidden", bad)
	}
	if reason, bad := hasURLControlOrBackslash(raw); bad {
		return false, reason
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, "media URL must not be empty"
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return false, "media URL must not contain whitespace"
	}
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		return true, ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false, "malformed URL"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false, fmt.Sprintf("media URL scheme %q is not allowed (must be http, https, or root-relative path)", u.Scheme)
	}
	if u.Hostname() == "" {
		return false, "media URL must include a host"
	}
	return true, ""
}

func validateEmbedURL(raw string, allowedHosts map[string]bool) (bool, string) {
	if bad, forbidden := hasForbiddenURLScheme(raw); forbidden {
		return false, fmt.Sprintf("scheme %q is forbidden", bad)
	}
	if reason, bad := hasURLControlOrBackslash(raw); bad {
		return false, reason
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, "embed URL must not be empty"
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return false, "embed URL must not contain whitespace"
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false, "malformed embed URL"
	}
	if u.User != nil {
		return false, "embed URL must not contain userinfo"
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return false, "embed iframe src must use https"
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || !allowedHosts[host] {
		return false, fmt.Sprintf("host %q is not in allowedEmbedHosts", host)
	}
	return true, ""
}

func isHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	s := strings.ToLower(u.Scheme)
	return (s == "http" || s == "https") && u.Hostname() != ""
}

// isPlaceholderLink detects obvious LLM-generated placeholder URLs and href values.
func isPlaceholderLink(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "#" {
		return true
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "url", "tbd", "todo", "link", "placeholder", "#todo", "#tbd", "#placeholder",
		"[insert link]", "[link]", "[url]", "[insert url]", "insert link", "your-url",
		"http://...", "https://...":
		return true
	}
	if strings.HasPrefix(lower, "[") && strings.HasSuffix(lower, "]") {
		return true
	}
	if strings.Contains(lower, "{{") || strings.Contains(lower, "}}") {
		return true
	}

	u, err := url.Parse(trimmed)
	if err == nil && u.Hostname() != "" {
		host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
		if host == "example.com" || host == "www.example.com" || strings.HasSuffix(host, ".example.com") ||
			host == "example.org" || host == "www.example.org" || strings.HasSuffix(host, ".example.org") ||
			host == "example.net" || host == "www.example.net" || strings.HasSuffix(host, ".example.net") ||
			host == "example" || strings.HasSuffix(host, ".example") ||
			host == "placeholder" || strings.HasPrefix(host, "placeholder.") || strings.Contains(host, "placeholder") {
			return true
		}
	}
	return false
}

// sortedMapKeys returns the keys of m in sorted order for deterministic processing.
func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
