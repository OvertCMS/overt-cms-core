package validate

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/net/html"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

const (
	// MaxBodyPatchesPerField caps the number of sequential bodyPatches allowed on a single rich_html field.
	MaxBodyPatchesPerField = 64
	// MaxBodyPatchesPerRequest caps the total number of bodyPatches allowed across all fields in one request.
	MaxBodyPatchesPerRequest = 256
)

type byteSpan struct {
	start int
	end   int
}

// findCMSBlockSpans uses the WHATWG HTML5 tokenizer to locate the exact raw byte
// spans of every <cms-block ...>...</cms-block> element in doc so bodyPatches
// cannot match or mutate inside a <cms-block>'s markup or data-props JSON.
func findCMSBlockSpans(doc string) []byteSpan {
	z := html.NewTokenizer(strings.NewReader(doc))
	var spans []byteSpan
	offset := 0
	depth := 0
	blockStart := -1

	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if depth > 0 && blockStart >= 0 {
				spans = append(spans, byteSpan{start: blockStart, end: len(doc)})
			}
			break
		}
		raw := z.Raw()
		tokStart := offset
		tokEnd := offset + len(raw)
		offset = tokEnd

		switch tt {
		case html.StartTagToken:
			name, _ := z.TagName()
			if strings.EqualFold(string(name), "cms-block") {
				if depth == 0 {
					blockStart = tokStart
				}
				depth++
			}
		case html.SelfClosingTagToken:
			name, _ := z.TagName()
			if strings.EqualFold(string(name), "cms-block") && depth == 0 {
				spans = append(spans, byteSpan{start: tokStart, end: tokEnd})
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if strings.EqualFold(string(name), "cms-block") && depth > 0 {
				depth--
				if depth == 0 && blockStart >= 0 {
					spans = append(spans, byteSpan{start: blockStart, end: tokEnd})
					blockStart = -1
				}
			}
		}
	}
	return spans
}

// findPatchMatches finds all non-overlapping occurrences of target in doc,
// separating safe matches (outside <cms-block> or covering a whole <cms-block>)
// from matches that cross into a <cms-block>'s tag/attributes/data-props internals.
func findPatchMatches(doc, target string) (safeStarts []int, insideCMSBlock bool) {
	spans := findCMSBlockSpans(doc)
	searchFrom := 0
	for {
		idx := strings.Index(doc[searchFrom:], target)
		if idx < 0 {
			break
		}
		start := searchFrom + idx
		end := start + len(target)
		searchFrom = end

		violates := false
		for _, sp := range spans {
			if end <= sp.start || start >= sp.end {
				continue // disjoint
			}
			// Allowed ONLY if the match encompasses the entire <cms-block> element cleanly.
			if start <= sp.start && end >= sp.end {
				continue
			}
			violates = true
			break
		}
		if violates {
			insideCMSBlock = true
			continue
		}
		safeStarts = append(safeStarts, start)
	}
	return safeStarts, insideCMSBlock
}

// ApplyBodyPatches applies targeted HTML patches sequentially against currentHTML,
// enforcing exact single-match guards (0-match and >1-match errors) and preventing
// raw substring corruption of <cms-block> data-props internals, then runs
// CanonicalizeHTML on the resulting HTML so patched content is always canonical and XSS-safe.
func ApplyBodyPatches(currentHTML string, patches []BodyPatch, opts HTMLOptions) (HTMLResult, []domain.ValidationIssue) {
	return applyBodyPatchesWithErrCheck(nil, currentHTML, patches, opts)
}

// ApplyBodyPatchesContext behaves like ApplyBodyPatches while respecting ctx cancellation
// between sequential patch operations and enforcing MaxBodyPatchesPerField.
func ApplyBodyPatchesContext(ctx context.Context, currentHTML string, patches []BodyPatch, opts HTMLOptions) (HTMLResult, []domain.ValidationIssue) {
	if ctx == nil {
		return applyBodyPatchesWithErrCheck(nil, currentHTML, patches, opts)
	}
	return applyBodyPatchesWithErrCheck(ctx.Err, currentHTML, patches, opts)
}

func applyBodyPatchesWithErrCheck(ctxErr func() error, currentHTML string, patches []BodyPatch, opts HTMLOptions) (HTMLResult, []domain.ValidationIssue) {
	if len(patches) > MaxBodyPatchesPerField {
		patchPath := "bodyPatches"
		if opts.FieldPath != "" {
			patchPath = opts.FieldPath + ".bodyPatches"
		}
		return HTMLResult{}, []domain.ValidationIssue{{
			Field:       patchPath,
			Label:       opts.FieldLabel,
			Code:        "too_many_body_patches",
			Message:     fmt.Sprintf("bodyPatches exceeds maximum of %d patches per field (got %d)", MaxBodyPatchesPerField, len(patches)),
			Constraint:  map[string]any{"maxPatches": MaxBodyPatchesPerField, "actualPatches": len(patches)},
			Instruction: opts.FieldInstruction,
		}}
	}

	updated := currentHTML
	var patchIssues []domain.ValidationIssue

	for i, p := range patches {
		patchPath := fmt.Sprintf("bodyPatches[%d]", i)
		if opts.FieldPath != "" {
			patchPath = fmt.Sprintf("%s.bodyPatches[%d]", opts.FieldPath, i)
		}
		if ctxErr != nil {
			if err := ctxErr(); err != nil {
				patchIssues = append(patchIssues, domain.ValidationIssue{
					Field:       patchPath,
					Label:       opts.FieldLabel,
					Code:        "request_canceled",
					Message:     fmt.Sprintf("bodyPatches aborted: %v", err),
					Instruction: opts.FieldInstruction,
				})
				return HTMLResult{}, patchIssues
			}
		}

		switch p.Op {
		case PatchOpReplaceExact:
			if p.OldHTML == "" {
				patchIssues = append(patchIssues, domain.ValidationIssue{
					Field:       patchPath,
					Label:       opts.FieldLabel,
					Code:        "patch_target_required",
					Message:     "oldHtml must not be empty for replace_exact patch",
					Constraint:  map[string]any{"op": p.Op},
					Instruction: opts.FieldInstruction,
				})
				return HTMLResult{}, patchIssues
			}
			matches, insideBlock := findPatchMatches(updated, p.OldHTML)
			if len(matches) == 0 {
				if insideBlock {
					patchIssues = append(patchIssues, domain.ValidationIssue{
						Field:       patchPath,
						Label:       opts.FieldLabel,
						Code:        "patch_target_inside_cms_block",
						Message:     "replace_exact target oldHtml matches inside a <cms-block> tag or data-props attribute; match the complete <cms-block> element or surrounding HTML instead",
						Constraint:  map[string]any{"op": p.Op},
						Instruction: opts.FieldInstruction,
					})
					return HTMLResult{}, patchIssues
				}
				patchIssues = append(patchIssues, domain.ValidationIssue{
					Field:       patchPath,
					Label:       opts.FieldLabel,
					Code:        "patch_target_not_found",
					Message:     "replace_exact target oldHtml was not found in current HTML",
					Constraint:  map[string]any{"op": p.Op, "matchCount": 0},
					Instruction: opts.FieldInstruction,
				})
				return HTMLResult{}, patchIssues
			}
			if len(matches) > 1 {
				patchIssues = append(patchIssues, domain.ValidationIssue{
					Field:       patchPath,
					Label:       opts.FieldLabel,
					Code:        "patch_target_ambiguous",
					Message:     fmt.Sprintf("replace_exact target oldHtml matched %d times; provide a more specific snippet", len(matches)),
					Constraint:  map[string]any{"op": p.Op, "matchCount": len(matches)},
					Instruction: opts.FieldInstruction,
				})
				return HTMLResult{}, patchIssues
			}
			start := matches[0]
			updated = updated[:start] + p.NewHTML + updated[start+len(p.OldHTML):]

		case PatchOpAppendAfter:
			if p.AnchorHTML == "" {
				patchIssues = append(patchIssues, domain.ValidationIssue{
					Field:       patchPath,
					Label:       opts.FieldLabel,
					Code:        "patch_target_required",
					Message:     "anchorHtml must not be empty for append_after patch",
					Constraint:  map[string]any{"op": p.Op},
					Instruction: opts.FieldInstruction,
				})
				return HTMLResult{}, patchIssues
			}
			matches, insideBlock := findPatchMatches(updated, p.AnchorHTML)
			if len(matches) == 0 {
				if insideBlock {
					patchIssues = append(patchIssues, domain.ValidationIssue{
						Field:       patchPath,
						Label:       opts.FieldLabel,
						Code:        "patch_target_inside_cms_block",
						Message:     "append_after anchorHtml matches inside a <cms-block> tag or data-props attribute; anchor on the complete <cms-block> element or surrounding HTML instead",
						Constraint:  map[string]any{"op": p.Op},
						Instruction: opts.FieldInstruction,
					})
					return HTMLResult{}, patchIssues
				}
				patchIssues = append(patchIssues, domain.ValidationIssue{
					Field:       patchPath,
					Label:       opts.FieldLabel,
					Code:        "patch_target_not_found",
					Message:     "append_after anchorHtml was not found in current HTML",
					Constraint:  map[string]any{"op": p.Op, "matchCount": 0},
					Instruction: opts.FieldInstruction,
				})
				return HTMLResult{}, patchIssues
			}
			if len(matches) > 1 {
				patchIssues = append(patchIssues, domain.ValidationIssue{
					Field:       patchPath,
					Label:       opts.FieldLabel,
					Code:        "patch_target_ambiguous",
					Message:     fmt.Sprintf("append_after anchorHtml matched %d times; provide a more specific anchor", len(matches)),
					Constraint:  map[string]any{"op": p.Op, "matchCount": len(matches)},
					Instruction: opts.FieldInstruction,
				})
				return HTMLResult{}, patchIssues
			}
			start := matches[0]
			end := start + len(p.AnchorHTML)
			updated = updated[:end] + p.InsertHTML + updated[end:]

		case PatchOpPrependBefore:
			if p.AnchorHTML == "" {
				patchIssues = append(patchIssues, domain.ValidationIssue{
					Field:       patchPath,
					Label:       opts.FieldLabel,
					Code:        "patch_target_required",
					Message:     "anchorHtml must not be empty for prepend_before patch",
					Constraint:  map[string]any{"op": p.Op},
					Instruction: opts.FieldInstruction,
				})
				return HTMLResult{}, patchIssues
			}
			matches, insideBlock := findPatchMatches(updated, p.AnchorHTML)
			if len(matches) == 0 {
				if insideBlock {
					patchIssues = append(patchIssues, domain.ValidationIssue{
						Field:       patchPath,
						Label:       opts.FieldLabel,
						Code:        "patch_target_inside_cms_block",
						Message:     "prepend_before anchorHtml matches inside a <cms-block> tag or data-props attribute; anchor on the complete <cms-block> element or surrounding HTML instead",
						Constraint:  map[string]any{"op": p.Op},
						Instruction: opts.FieldInstruction,
					})
					return HTMLResult{}, patchIssues
				}
				patchIssues = append(patchIssues, domain.ValidationIssue{
					Field:       patchPath,
					Label:       opts.FieldLabel,
					Code:        "patch_target_not_found",
					Message:     "prepend_before anchorHtml was not found in current HTML",
					Constraint:  map[string]any{"op": p.Op, "matchCount": 0},
					Instruction: opts.FieldInstruction,
				})
				return HTMLResult{}, patchIssues
			}
			if len(matches) > 1 {
				patchIssues = append(patchIssues, domain.ValidationIssue{
					Field:       patchPath,
					Label:       opts.FieldLabel,
					Code:        "patch_target_ambiguous",
					Message:     fmt.Sprintf("prepend_before anchorHtml matched %d times; provide a more specific anchor", len(matches)),
					Constraint:  map[string]any{"op": p.Op, "matchCount": len(matches)},
					Instruction: opts.FieldInstruction,
				})
				return HTMLResult{}, patchIssues
			}
			start := matches[0]
			updated = updated[:start] + p.InsertHTML + updated[start:]

		default:
			patchIssues = append(patchIssues, domain.ValidationIssue{
				Field:       patchPath,
				Label:       opts.FieldLabel,
				Code:        "invalid_patch_op",
				Message:     fmt.Sprintf("unsupported bodyPatch op %q", p.Op),
				Constraint:  map[string]any{"allowedValues": []string{PatchOpReplaceExact, PatchOpAppendAfter, PatchOpPrependBefore}},
				Instruction: opts.FieldInstruction,
			})
			return HTMLResult{}, patchIssues
		}
	}

	if ctxErr != nil {
		if err := ctxErr(); err != nil {
			patchPath := "bodyPatches"
			if opts.FieldPath != "" {
				patchPath = opts.FieldPath + ".bodyPatches"
			}
			patchIssues = append(patchIssues, domain.ValidationIssue{
				Field:       patchPath,
				Label:       opts.FieldLabel,
				Code:        "request_canceled",
				Message:     fmt.Sprintf("bodyPatches aborted: %v", err),
				Instruction: opts.FieldInstruction,
			})
			return HTMLResult{}, patchIssues
		}
	}

	return CanonicalizeHTML(updated, opts)
}
