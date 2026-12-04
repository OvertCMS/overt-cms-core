package validate

import (
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
	"golang.org/x/text/unicode/norm"
)

var projectionBlockTags = map[string]bool{
	"p":          true,
	"h1":         true,
	"h2":         true,
	"h3":         true,
	"h4":         true,
	"h5":         true,
	"h6":         true,
	"blockquote": true,
	"footer":     true,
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
	"figure":     true,
	"figcaption": true,
	"div":        true,
	"section":    true,
	"article":    true,
}

var headingLevelByTag = map[string]int{
	"h1": 1,
	"h2": 2,
	"h3": 3,
	"h4": 4,
	"h5": 5,
	"h6": 6,
}

// ProjectHTML derives plain text, Unicode-aware word count, reading time, and
// deduplicated heading outline from canonical HTML5 using golang.org/x/net/html.
func ProjectHTML(canonicalHTML string) HTMLProjection {
	proj := HTMLProjection{
		Headings: []HeadingOutline{},
	}
	if strings.TrimSpace(canonicalHTML) == "" {
		return proj
	}

	bodyCtx := &html.Node{
		Type:     html.ElementNode,
		DataAtom: atom.Body,
		Data:     "body",
	}
	nodes, err := html.ParseFragment(strings.NewReader(canonicalHTML), bodyCtx)
	if err != nil {
		return proj
	}

	type textSegment struct {
		text string
		pre  bool
	}
	var segments []textSegment
	var proseBuf strings.Builder
	var preBuf strings.Builder
	flushProse := func() {
		if proseBuf.Len() == 0 {
			return
		}
		if norm := normalizePlainText(proseBuf.String()); norm != "" {
			segments = append(segments, textSegment{text: norm, pre: false})
		}
		proseBuf.Reset()
	}
	flushPre := func() {
		if preBuf.Len() == 0 {
			return
		}
		raw := strings.ReplaceAll(preBuf.String(), "\r\n", "\n")
		raw = strings.ReplaceAll(raw, "\r", "\n")
		raw = strings.Trim(raw, "\n")
		if strings.TrimSpace(raw) != "" {
			segments = append(segments, textSegment{text: raw, pre: true})
		}
		preBuf.Reset()
	}

	usedHeadingIDs := make(map[string]bool)

	var walk func(n *html.Node, inPre bool)
	walk = func(n *html.Node, inPre bool) {
		switch n.Type {
		case html.TextNode:
			if inPre {
				preBuf.WriteString(n.Data)
			} else {
				writeCollapsedInlineText(&proseBuf, n.Data)
			}
		case html.ElementNode:
			tag := strings.ToLower(n.Data)
			// Omit custom components and non-prose executable/embed/media fallback containers from prose projections.
			if tag == "cms-block" || tag == "script" || tag == "style" || tag == "iframe" || tag == "audio" || tag == "video" {
				return
			}
			if tag == "br" {
				if inPre {
					preBuf.WriteByte('\n')
				} else {
					proseBuf.WriteByte('\n')
				}
				return
			}
			if level, isHeading := headingLevelByTag[tag]; isHeading {
				headingText := extractNodePlainText(n)
				if headingText != "" {
					id := uniqueHeadingID(slugifyHeading(headingText), usedHeadingIDs)
					proj.Headings = append(proj.Headings, HeadingOutline{
						Level: level,
						ID:    id,
						Text:  headingText,
					})
				}
			}

			if tag == "pre" && !inPre {
				flushProse()
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					walk(c, true)
				}
				flushPre()
				return
			}

			isBlock := projectionBlockTags[tag]
			isCell := tag == "td" || tag == "th"
			if !inPre {
				if isBlock {
					ensureNewline(&proseBuf)
				} else if isCell {
					ensureSpace(&proseBuf)
				}
			}

			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c, inPre)
			}

			if !inPre {
				if isBlock {
					ensureNewline(&proseBuf)
				} else if isCell {
					ensureSpace(&proseBuf)
				}
			}
		}
	}

	for _, n := range nodes {
		walk(n, false)
	}
	flushProse()
	flushPre()

	parts := make([]string, 0, len(segments))
	for _, seg := range segments {
		parts = append(parts, seg.text)
	}
	proj.PlainText = strings.Join(parts, "\n")
	proj.WordCount = countUnicodeWords(proj.PlainText)
	if proj.WordCount > 0 {
		proj.ReadingTimeMinutes = (proj.WordCount + 224) / 225
	}
	return proj
}

func extractNodePlainText(root *html.Node) string {
	var b strings.Builder
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		switch n.Type {
		case html.TextNode:
			b.WriteString(n.Data)
		case html.ElementNode:
			tag := strings.ToLower(n.Data)
			if tag == "cms-block" || tag == "script" || tag == "style" || tag == "iframe" || tag == "audio" || tag == "video" {
				return
			}
			if tag == "br" {
				b.WriteByte(' ')
				return
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
		}
	}
	for c := root.FirstChild; c != nil; c = c.NextSibling {
		walk(c)
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func writeCollapsedInlineText(b *strings.Builder, s string) {
	prevSpace := false
	if b.Len() > 0 {
		cur := b.String()
		last := cur[len(cur)-1]
		prevSpace = last == ' ' || last == '\n' || last == '\t'
	}
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
}

func ensureNewline(b *strings.Builder) {
	if b.Len() == 0 {
		return
	}
	cur := b.String()
	if cur[len(cur)-1] != '\n' {
		b.WriteByte('\n')
	}
}

func ensureSpace(b *strings.Builder) {
	if b.Len() == 0 {
		return
	}
	cur := b.String()
	last := cur[len(cur)-1]
	if last != ' ' && last != '\n' && last != '\t' {
		b.WriteByte(' ')
	}
}

func normalizePlainText(raw string) string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	lines := strings.Split(raw, "\n")
	cleaned := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		cleaned = append(cleaned, trimmed)
	}
	return strings.Join(cleaned, "\n")
}

// countUnicodeWords counts words across Latin/script languages AND CJK text.
// Each CJK ideograph or Hiragana/Katakana character counts as one word;
// contiguous runs of non-CJK letters/digits (allowing internal apostrophes/hyphens)
// count as one word.
func countUnicodeWords(text string) int {
	runes := []rune(text)
	count := 0
	inWord := false

	for i, r := range runes {
		if isCJKWordChar(r) {
			if inWord {
				inWord = false
			}
			count++
			continue
		}

		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if !inWord {
				count++
				inWord = true
			}
			continue
		}

		// Keep internal apostrophes/hyphens inside a word (e.g. "don't", "well-known").
		if inWord && (r == '\'' || r == '’' || r == '-') {
			if i+1 < len(runes) && !isCJKWordChar(runes[i+1]) && (unicode.IsLetter(runes[i+1]) || unicode.IsDigit(runes[i+1])) {
				continue
			}
		}

		inWord = false
	}
	return count
}

func isCJKWordChar(r rune) bool {
	return unicode.Is(unicode.Han, r) ||
		unicode.Is(unicode.Hiragana, r) ||
		unicode.Is(unicode.Katakana, r)
}

func slugifyHeading(text string) string {
	decomposed := norm.NFD.String(strings.ToLower(text))
	var b strings.Builder
	prevDash := false

	for _, r := range decomposed {
		if unicode.Is(unicode.Mn, r) {
			// Strip combining diacritical marks (e.g. "café" -> "cafe").
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}

	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		return "heading"
	}
	return slug
}

func uniqueHeadingID(base string, used map[string]bool) string {
	if !used[base] {
		used[base] = true
		return base
	}
	for n := 2; ; n++ {
		candidate := fmt.Sprintf("%s-%d", base, n)
		if !used[candidate] {
			used[candidate] = true
			return candidate
		}
	}
}
