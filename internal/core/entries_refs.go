package core

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

// ListRedirects returns all redirects recorded for a site.
func (e *Engine) ListRedirects(ctx context.Context, siteSlug string) ([]domain.Redirect, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	redirects, err := e.store.Entries().ListRedirects(ctx, site.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list redirects", err)
	}
	return redirects, nil
}

func validateRedirectPath(field, label, raw string) (string, *domain.ValidationIssue) {
	if raw == "" {
		return "", &domain.ValidationIssue{
			Field:   field,
			Label:   label,
			Code:    "required",
			Message: field + " is required",
		}
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f || raw[i] == '\\' {
			return "", &domain.ValidationIssue{
				Field:   field,
				Label:   label,
				Code:    "invalid_path",
				Message: field + " must be a clean relative URL path starting with a single '/' and containing no backslashes, whitespace, or control characters",
			}
		}
	}
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", &domain.ValidationIssue{
			Field:   field,
			Label:   label,
			Code:    "required",
			Message: field + " is required",
		}
	}
	if len(p) > 1024 {
		return "", &domain.ValidationIssue{
			Field:   field,
			Label:   label,
			Code:    "max_length",
			Message: field + " must be at most 1024 characters",
		}
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, " \t\\") {
		return "", &domain.ValidationIssue{
			Field:   field,
			Label:   label,
			Code:    "invalid_path",
			Message: field + " must be a clean relative URL path starting with a single '/' and containing no backslashes, whitespace, or control characters",
		}
	}
	parsed, err := url.Parse(p)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" {
		return "", &domain.ValidationIssue{
			Field:   field,
			Label:   label,
			Code:    "invalid_path",
			Message: field + " must be a relative URL path without a scheme or host",
		}
	}
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimRight(p, "/")
		if p == "" {
			p = "/"
		}
	}
	return p, nil
}

// CreateRedirect validates and upserts a redirect rule for a site.
func (e *Engine) CreateRedirect(ctx context.Context, siteSlug string, actor domain.Actor, input UpsertRedirectInput) (*domain.Redirect, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}

	issues := make([]domain.ValidationIssue, 0)
	fromPath, issue := validateRedirectPath("fromPath", "From Path", input.FromPath)
	if issue != nil {
		issues = append(issues, *issue)
	}
	toPath, issue := validateRedirectPath("toPath", "To Path", input.ToPath)
	if issue != nil {
		issues = append(issues, *issue)
	}
	if fromPath != "" && toPath != "" && fromPath == toPath {
		issues = append(issues, domain.ValidationIssue{
			Field:   "toPath",
			Label:   "To Path",
			Code:    "self_redirect",
			Message: "toPath must be different from fromPath",
		})
	}
	code := input.StatusCode
	if code == 0 {
		code = 301
	}
	switch code {
	case 301, 302, 307, 308:
	default:
		issues = append(issues, domain.ValidationIssue{
			Field:   "statusCode",
			Label:   "Status Code",
			Code:    "invalid_enum",
			Message: "statusCode must be one of 301, 302, 307, or 308",
			Constraint: map[string]any{
				"allowedValues": []int{301, 302, 307, 308},
			},
		})
	}
	if len(issues) > 0 {
		return nil, domain.ErrValidation("redirect validation failed", issues...)
	}

	red := &domain.Redirect{
		ID:         domain.NewID(),
		SiteID:     site.ID,
		FromPath:   fromPath,
		ToPath:     toPath,
		StatusCode: code,
		CreatedAt:  e.now(),
	}
	if err := e.store.Entries().UpsertRedirect(ctx, red); err != nil {
		return nil, domain.ErrInternal("failed to save redirect", err)
	}

	e.InvalidateDeliveryCache(ctx, "site:"+site.Slug, "redirects")
	e.emitOutboxEvent(ctx, newOutboxEvent(site.ID, domain.EventRedirectUpdated, "redirect", red.ID, map[string]any{
		"siteSlug":   site.Slug,
		"fromPath":   red.FromPath,
		"toPath":     red.ToPath,
		"statusCode": red.StatusCode,
	}, []string{"site:" + site.Slug, "redirects"}, red.CreatedAt))
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "site.redirect.upserted",
		ResourceType:   "redirect",
		ResourceID:     red.ID,
		DiffSummary: map[string]any{
			"fromPath":   red.FromPath,
			"toPath":     red.ToPath,
			"statusCode": red.StatusCode,
		},
	})
	return red, nil
}

// DeleteRedirect deletes a redirect rule by ID for a site.
func (e *Engine) DeleteRedirect(ctx context.Context, siteSlug, redirectID string, actor domain.Actor) error {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return err
	}
	id := strings.TrimSpace(redirectID)
	if id == "" {
		return domain.ErrBadRequest("missing_redirect_id", "redirect id is required")
	}
	if err := e.store.Entries().DeleteRedirect(ctx, site.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("redirect_not_found", fmt.Sprintf("redirect %q not found", id))
		}
		return domain.ErrInternal("failed to delete redirect", err)
	}
	e.InvalidateDeliveryCache(ctx, "site:"+site.Slug, "redirects")
	e.emitOutboxEvent(ctx, newOutboxEvent(site.ID, domain.EventRedirectDeleted, "redirect", id, map[string]any{
		"siteSlug": site.Slug,
		"id":       id,
	}, []string{"site:" + site.Slug, "redirects"}, e.now()))
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "site.redirect.deleted",
		ResourceType:   "redirect",
		ResourceID:     id,
	})
	return nil
}

func (e *Engine) verifyReferences(ctx context.Context, siteID string, pt schema.PostType, compMap map[string]schema.Component, refs []validate.ExtractedReference) (map[string]string, error) {
	if len(refs) == 0 {
		return map[string]string{}, nil
	}

	uniqueIDs := make([]string, 0, len(refs))
	seen := make(map[string]struct{}, len(refs))
	for _, r := range refs {
		if _, ok := seen[r.TargetID]; !ok {
			seen[r.TargetID] = struct{}{}
			uniqueIDs = append(uniqueIDs, r.TargetID)
		}
	}

	targets, err := e.store.Entries().GetByIDs(ctx, siteID, uniqueIDs)
	if err != nil {
		return nil, domain.ErrInternal("failed to load reference targets", err)
	}
	byID := make(map[string]domain.Entry, len(targets))
	targetTypes := make(map[string]string, len(targets))
	for _, t := range targets {
		byID[t.ID] = t
		targetTypes[t.ID] = t.PostTypeSlug
	}

	var (
		issues    []domain.ValidationIssue
		firstCode string
	)
	for _, ref := range refs {
		fieldDef := findFieldDefByPath(pt.Fields, compMap, ref.FieldPath)
		label := ref.FieldPath
		instr := ""
		searchEndpoint := fmt.Sprintf("/agent/v1/collections/%s/fields/%s/options", pt.Slug, stripArrayIndices(ref.FieldPath))
		if fieldDef != nil {
			if fieldDef.Label != "" {
				label = fieldDef.Label
			}
			instr = fieldDef.Instruction
			if fieldDef.SearchEndpoint != "" {
				searchEndpoint = fieldDef.SearchEndpoint
			}
		}

		target, exists := byID[ref.TargetID]
		if !exists {
			code := "reference_target_not_found"
			if firstCode == "" {
				firstCode = code
			}
			issues = append(issues, domain.ValidationIssue{
				Field:          ref.FieldPath,
				Label:          label,
				Code:           code,
				Message:        fmt.Sprintf("referenced entry %q does not exist", ref.TargetID),
				Constraint:     map[string]any{"targets": ref.TargetPostTypes, "targetId": ref.TargetID},
				Instruction:    instr,
				SearchEndpoint: searchEndpoint,
			})
			continue
		}

		if target.Status == domain.EntryStatusTrashed {
			code := "reference_target_trashed"
			if firstCode == "" {
				firstCode = code
			}
			issues = append(issues, domain.ValidationIssue{
				Field:          ref.FieldPath,
				Label:          label,
				Code:           code,
				Message:        fmt.Sprintf("referenced entry %q is trashed", ref.TargetID),
				Constraint:     map[string]any{"targetId": ref.TargetID, "targetStatus": target.Status},
				Instruction:    instr,
				SearchEndpoint: searchEndpoint,
			})
			continue
		}

		if len(ref.TargetPostTypes) > 0 && !containsString(ref.TargetPostTypes, target.PostTypeSlug) {
			code := "reference_target_type_mismatch"
			if firstCode == "" {
				firstCode = code
			}
			issues = append(issues, domain.ValidationIssue{
				Field:          ref.FieldPath,
				Label:          label,
				Code:           code,
				Message:        fmt.Sprintf("referenced entry %q has post type %q, expected one of %v", ref.TargetID, target.PostTypeSlug, ref.TargetPostTypes),
				Constraint:     map[string]any{"allowedTargets": ref.TargetPostTypes, "actualTarget": target.PostTypeSlug},
				Instruction:    instr,
				SearchEndpoint: searchEndpoint,
			})
			continue
		}
	}

	if len(issues) > 0 {
		return nil, domain.ErrUnprocessable(firstCode, issues[0].Message, issues...)
	}
	return targetTypes, nil
}

// filterNewlyAddedReferenceTargets returns only references whose TargetID is not
// already present among sourceEntryID's existing outgoing references. Keeping
// unchanged outgoing edges cannot introduce a new cycle and must not be blocked
// if a downstream entry later grows a deep reference chain.
func (e *Engine) filterNewlyAddedReferenceTargets(ctx context.Context, siteID, sourceEntryID string, refs []validate.ExtractedReference) ([]validate.ExtractedReference, error) {
	if len(refs) == 0 || sourceEntryID == "" {
		return refs, nil
	}
	existing, err := e.store.Entries().ListOutgoingReferences(ctx, siteID, sourceEntryID)
	if err != nil {
		return nil, domain.ErrInternal("failed to inspect existing outgoing references", err)
	}
	existingTargets := make(map[string]struct{}, len(existing))
	for _, edge := range existing {
		existingTargets[edge.TargetEntryID] = struct{}{}
	}
	added := make([]validate.ExtractedReference, 0, len(refs))
	for _, r := range refs {
		if r.TargetID == "" {
			continue
		}
		if r.TargetID == sourceEntryID {
			added = append(added, r)
			continue
		}
		if _, already := existingTargets[r.TargetID]; !already {
			added = append(added, r)
		}
	}
	return added, nil
}

func (e *Engine) checkReferenceCycles(ctx context.Context, siteID, sourceEntryID, _ string, refs []validate.ExtractedReference) error {
	if len(refs) == 0 || sourceEntryID == "" {
		return nil
	}
	for _, r := range refs {
		if r.TargetID == sourceEntryID {
			return domain.ErrUnprocessable(
				"reference_cycle_detected",
				fmt.Sprintf("entry %q cannot reference itself on field %q", sourceEntryID, r.FieldPath),
				domain.ValidationIssue{
					Field:   r.FieldPath,
					Code:    "reference_cycle_detected",
					Message: fmt.Sprintf("self-reference cycle detected: %s -> %s", sourceEntryID, sourceEntryID),
				},
			)
		}
	}

	// Bidirectional BFS with independent per-direction budgets: expand forward from each
	// candidate target and backward from sourceEntryID. Each direction has its own cap of
	// maxCycleWalkNodes so a popular hub with >256 incoming edges (exhausting reverse BFS)
	// can still add a reference to an acyclic target whose forward closure fits within the
	// budget, and vice versa. If either non-exhausted frontier empties, acyclicity is
	// proven. Fail closed with reference_cycle_depth_exceeded only when BOTH directions
	// exhaust their budgets without meeting.
	outgoingCache := make(map[string][]domain.EntryReferenceRow)
	incomingCache := make(map[string][]domain.EntryReferenceRow)
	for _, startRef := range refs {
		if startRef.TargetID == "" {
			continue
		}
		fwdVisited := map[string]bool{startRef.TargetID: true}
		fwdFrontier := []string{startRef.TargetID}
		fwdExhausted := false

		revVisited := map[string]bool{sourceEntryID: true}
		revFrontier := []string{sourceEntryID}
		revExhausted := false

		for step := 0; (!fwdExhausted && len(fwdFrontier) > 0) || (!revExhausted && len(revFrontier) > 0); step++ {
			if (!fwdExhausted && len(fwdFrontier) == 0) || (!revExhausted && len(revFrontier) == 0) {
				break
			}
			var expandRev bool
			switch {
			case fwdExhausted:
				expandRev = true
			case revExhausted:
				expandRev = false
			default:
				// Prefer forward expansion on ties (step 0): hubs commonly have tens of
				// thousands of incoming references while targets have bounded outgoing refs.
				expandRev = len(revFrontier) < len(fwdFrontier) || (len(revFrontier) == len(fwdFrontier) && step%2 == 1)
			}

			if expandRev {
				nextRev := make([]string, 0)
				for _, curr := range revFrontier {
					incoming, cached := incomingCache[curr]
					if !cached {
						var err error
						incoming, err = e.store.Entries().ListIncomingReferences(ctx, siteID, curr)
						if err != nil {
							return domain.ErrInternal("failed to inspect reference graph for cycles", err)
						}
						incomingCache[curr] = incoming
					}
					for _, edge := range incoming {
						if fwdVisited[edge.SourceEntryID] {
							return domain.ErrUnprocessable(
								"reference_cycle_detected",
								fmt.Sprintf("reference on field %q creates a cycle back to entry %q", startRef.FieldPath, sourceEntryID),
								domain.ValidationIssue{
									Field:   startRef.FieldPath,
									Code:    "reference_cycle_detected",
									Message: fmt.Sprintf("reference cycle detected involving entry %q", sourceEntryID),
								},
							)
						}
						if !revVisited[edge.SourceEntryID] {
							if len(revVisited) >= maxCycleWalkNodes {
								revExhausted = true
								break
							}
							revVisited[edge.SourceEntryID] = true
							nextRev = append(nextRev, edge.SourceEntryID)
						}
					}
					if revExhausted {
						break
					}
				}
				if revExhausted {
					revFrontier = nil
				} else {
					revFrontier = nextRev
				}
				continue
			}

			nextFwd := make([]string, 0)
			for _, curr := range fwdFrontier {
				outgoing, cached := outgoingCache[curr]
				if !cached {
					var err error
					outgoing, err = e.store.Entries().ListOutgoingReferences(ctx, siteID, curr)
					if err != nil {
						return domain.ErrInternal("failed to inspect reference graph for cycles", err)
					}
					outgoingCache[curr] = outgoing
				}
				for _, edge := range outgoing {
					if revVisited[edge.TargetEntryID] {
						return domain.ErrUnprocessable(
							"reference_cycle_detected",
							fmt.Sprintf("reference on field %q creates a cycle back to entry %q", startRef.FieldPath, sourceEntryID),
							domain.ValidationIssue{
								Field:   startRef.FieldPath,
								Code:    "reference_cycle_detected",
								Message: fmt.Sprintf("reference cycle detected involving entry %q", sourceEntryID),
							},
						)
					}
					if !fwdVisited[edge.TargetEntryID] {
						if len(fwdVisited) >= maxCycleWalkNodes {
							fwdExhausted = true
							break
						}
						fwdVisited[edge.TargetEntryID] = true
						nextFwd = append(nextFwd, edge.TargetEntryID)
					}
				}
				if fwdExhausted {
					break
				}
			}
			if fwdExhausted {
				fwdFrontier = nil
			} else {
				fwdFrontier = nextFwd
			}
		}

		if fwdExhausted && revExhausted {
			return domain.ErrUnprocessable(
				"reference_cycle_depth_exceeded",
				fmt.Sprintf("reference graph walk on field %q exceeded maximum limit of %d nodes in both directions", startRef.FieldPath, maxCycleWalkNodes),
				domain.ValidationIssue{
					Field:   startRef.FieldPath,
					Code:    "reference_cycle_depth_exceeded",
					Message: fmt.Sprintf("reference graph traversal exceeded %d nodes per direction while checking for cycles", maxCycleWalkNodes),
				},
			)
		}
	}
	return nil
}

func (e *Engine) checkIncomingStrongReferences(ctx context.Context, siteID, targetEntryID string) error {
	incoming, err := e.store.Entries().ListIncomingReferences(ctx, siteID, targetEntryID)
	if err != nil {
		return domain.ErrInternal("failed to check incoming references", err)
	}
	seen := make(map[string]struct{}, len(incoming))
	referencedBy := make([]map[string]any, 0)
	for _, r := range incoming {
		if r.Integrity == schema.IntegrityStrong && r.SourceEntryID != targetEntryID {
			k := r.SourceEntryID + "\x00" + r.FieldKey
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			referencedBy = append(referencedBy, map[string]any{
				"id":       r.SourceEntryID,
				"postType": r.SourcePostTypeSlug,
				"field":    r.FieldKey,
			})
		}
	}
	if len(referencedBy) > 0 {
		return domain.ErrConflictWithDetails(
			"reference_in_use",
			fmt.Sprintf("entry %q is strongly referenced by %d active entries and cannot be deleted", targetEntryID, len(referencedBy)),
			map[string]any{
				"entryId":      targetEntryID,
				"referencedBy": referencedBy,
			},
		)
	}
	return nil
}

func (e *Engine) extractDraftGraphRows(ctx context.Context, siteID string, pt schema.PostType, compMap map[string]schema.Component, entryID string, draftData map[string]any) ([]domain.EntryReferenceRow, []domain.EntryMediaRefRow, []validate.ExtractedReference, error) {
	valRes, _ := validate.ValidateEntry(draftData, validate.EntryValidationOptions{
		PostType:             pt,
		Components:           compMap,
		Mode:                 validate.ModeDraft,
		ActorKind:            domain.ActorKindSystem,
		SkipWritePermissions: true,
	})
	var refRows []domain.EntryReferenceRow
	if len(valRes.References) > 0 {
		targetTypes, err := e.loadReferenceTargetTypes(ctx, siteID, valRes.References)
		if err != nil {
			return nil, nil, nil, err
		}
		refRows = buildReferenceRowsWithSnapshot(siteID, entryID, pt.Slug, domain.SnapshotDraft, valRes.References, targetTypes)
	}
	filteredMediaRefs, err := e.filterExistingMediaRefs(ctx, siteID, valRes.MediaRefs)
	if err != nil {
		return nil, nil, nil, err
	}
	mediaRows := buildMediaRefRowsWithSnapshot(siteID, entryID, domain.SnapshotDraft, filteredMediaRefs)
	return refRows, mediaRows, valRes.References, nil
}

func (e *Engine) loadReferenceTargetTypes(ctx context.Context, siteID string, refs []validate.ExtractedReference) (map[string]string, error) {
	if len(refs) == 0 {
		return map[string]string{}, nil
	}
	seen := make(map[string]struct{}, len(refs))
	ids := make([]string, 0, len(refs))
	for _, r := range refs {
		if r.TargetID == "" {
			continue
		}
		if _, dup := seen[r.TargetID]; !dup {
			seen[r.TargetID] = struct{}{}
			ids = append(ids, r.TargetID)
		}
	}
	if len(ids) == 0 {
		return map[string]string{}, nil
	}
	targets, err := e.store.Entries().GetByIDs(ctx, siteID, ids)
	if err != nil {
		return nil, domain.ErrInternal("failed to reload reference targets", err)
	}
	targetTypes := make(map[string]string, len(targets))
	for _, t := range targets {
		targetTypes[t.ID] = t.PostTypeSlug
	}
	return targetTypes, nil
}

func (e *Engine) buildDualSnapshotRefs(
	ctx context.Context,
	siteID string,
	pt schema.PostType,
	compMap map[string]schema.Component,
	entryID string,
	draftRefs []validate.ExtractedReference,
	draftTargetTypes map[string]string,
	status string,
	publishedData map[string]any,
	publishedMatchesDraft bool,
) ([]domain.EntryReferenceRow, error) {
	rows := buildReferenceRowsWithSnapshot(siteID, entryID, pt.Slug, domain.SnapshotDraft, draftRefs, draftTargetTypes)
	if status == domain.EntryStatusPublished && publishedData != nil {
		if publishedMatchesDraft {
			rows = append(rows, buildReferenceRowsWithSnapshot(siteID, entryID, pt.Slug, domain.SnapshotPublished, draftRefs, draftTargetTypes)...)
		} else {
			pubVal, _ := validate.ValidateEntry(publishedData, validate.EntryValidationOptions{
				PostType:             pt,
				Components:           compMap,
				Mode:                 validate.ModeDraft,
				ActorKind:            domain.ActorKindSystem,
				SkipWritePermissions: true,
			})
			if len(pubVal.References) > 0 {
				pubTargetTypes := make(map[string]string, len(draftTargetTypes))
				for k, v := range draftTargetTypes {
					pubTargetTypes[k] = v
				}
				var missing []validate.ExtractedReference
				for _, r := range pubVal.References {
					if _, ok := pubTargetTypes[r.TargetID]; !ok {
						missing = append(missing, r)
					}
				}
				if len(missing) > 0 {
					loaded, err := e.loadReferenceTargetTypes(ctx, siteID, missing)
					if err != nil {
						return nil, err
					}
					for k, v := range loaded {
						pubTargetTypes[k] = v
					}
				}
				rows = append(rows, buildReferenceRowsWithSnapshot(siteID, entryID, pt.Slug, domain.SnapshotPublished, pubVal.References, pubTargetTypes)...)
			}
		}
	}
	return rows, nil
}

func validateInputSlugConflictAndFormat(trimmedInputSlug, slugFieldKey string, data map[string]any) error {
	if trimmedInputSlug == "" {
		return nil
	}
	if slugFieldKey != "" && data != nil {
		if rawFieldSlug, exists := data[slugFieldKey]; exists && rawFieldSlug != nil {
			if fieldSlugStr, ok := rawFieldSlug.(string); ok {
				trimmedField := strings.TrimSpace(fieldSlugStr)
				if trimmedField != "" && trimmedField != trimmedInputSlug {
					return domain.ErrValidation("conflicting slug values", domain.ValidationIssue{
						Field:   "slug",
						Label:   "Slug",
						Code:    "slug_mismatch",
						Message: fmt.Sprintf("top-level slug %q conflicts with data.%s %q", trimmedInputSlug, slugFieldKey, trimmedField),
					})
				}
			}
		}
	}
	if slugFieldKey == "" {
		if len(trimmedInputSlug) > maxSlugLength || !defaultEntrySlugRe.MatchString(trimmedInputSlug) {
			return domain.ErrValidation("invalid slug format", domain.ValidationIssue{
				Field:   "slug",
				Label:   "Slug",
				Code:    "invalid_slug",
				Message: fmt.Sprintf("slug %q must match ^[a-z0-9]+(?:-[a-z0-9]+)*$ and be at most %d characters", trimmedInputSlug, maxSlugLength),
			})
		}
	}
	return nil
}

func canonicalUniqueFieldValue(f schema.FieldDefinition, raw any) (string, bool) {
	if raw == nil {
		return "", false
	}
	switch f.Type {
	case schema.FieldTypeString, schema.FieldTypeText, schema.FieldTypeURL, schema.FieldTypeDate, schema.FieldTypeTime, schema.FieldTypeSelect, schema.FieldTypeReference:
		if s, ok := raw.(string); ok && s != "" {
			return s, true
		}
	case schema.FieldTypeNumber:
		if n, ok := toFloat64(raw); ok && !math.IsNaN(n) && !math.IsInf(n, 0) {
			return strconv.FormatFloat(n, 'g', -1, 64), true
		}
	case schema.FieldTypeBoolean:
		if b, ok := raw.(bool); ok {
			return strconv.FormatBool(b), true
		}
	case schema.FieldTypeDateTime:
		if s, ok := raw.(string); ok && s != "" {
			if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
				return t.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano), true
			}
			return s, true
		}
	}
	return "", false
}

const singletonUniqueFieldKey = "__singleton__"

func extractEntryUniqueValues(
	pt *schema.PostType,
	siteID, entryID, locale string,
	status string,
	draftData, publishedData map[string]any,
) []domain.EntryUniqueValueRow {
	if pt == nil || status == domain.EntryStatusTrashed {
		return nil
	}
	type pair struct {
		fieldKey string
		valueKey string
	}
	seen := make(map[pair]struct{})
	var rows []domain.EntryUniqueValueRow
	// Enforce atomic DB-level singleton cardinality (at most one active entry per site/post_type/locale)
	// via entry_unique_values PK (site_id, post_type_id, locale, field_key, value_key) on both SQLite & Postgres.
	if pt.EffectiveKind() == schema.PostTypeKindSingleton {
		rows = append(rows, domain.EntryUniqueValueRow{
			SiteID:     siteID,
			PostTypeID: pt.ID,
			Locale:     locale,
			FieldKey:   singletonUniqueFieldKey,
			ValueKey:   "1",
			EntryID:    entryID,
		})
	}
	addFrom := func(data map[string]any) {
		if len(data) == 0 {
			return
		}
		for _, f := range pt.Fields {
			if !f.Unique || f.Key == "slug" || f.Type == schema.FieldTypeSlug {
				continue
			}
			valKey, ok := canonicalUniqueFieldValue(f, data[f.Key])
			if !ok {
				continue
			}
			p := pair{fieldKey: f.Key, valueKey: valKey}
			if _, dup := seen[p]; dup {
				continue
			}
			seen[p] = struct{}{}
			rows = append(rows, domain.EntryUniqueValueRow{
				SiteID:     siteID,
				PostTypeID: pt.ID,
				Locale:     locale,
				FieldKey:   f.Key,
				ValueKey:   valKey,
				EntryID:    entryID,
			})
		}
	}
	addFrom(draftData)
	if status == domain.EntryStatusPublished && len(publishedData) > 0 {
		addFrom(publishedData)
	}
	return rows
}

func (e *Engine) checkUniqueFields(ctx context.Context, siteID string, pt schema.PostType, locale, excludeEntryID string, data map[string]any) error {
	if data == nil {
		return nil
	}
	var issues []domain.ValidationIssue
	for _, f := range pt.Fields {
		if !f.Unique || f.Type == schema.FieldTypeSlug {
			continue
		}
		raw, ok := data[f.Key]
		if !ok || raw == nil {
			continue
		}
		var (
			valStr    string
			valueType string
			checkable bool
		)
		switch f.Type {
		case schema.FieldTypeString, schema.FieldTypeText, schema.FieldTypeURL, schema.FieldTypeDate, schema.FieldTypeTime, schema.FieldTypeSelect:
			if s, ok := raw.(string); ok && s != "" {
				valStr = s
				valueType = store.IndexValueText
				checkable = true
			}
		case schema.FieldTypeNumber:
			if n, ok := toFloat64(raw); ok && !math.IsNaN(n) && !math.IsInf(n, 0) {
				valStr = strconv.FormatFloat(n, 'g', -1, 64)
				valueType = store.IndexValueNum
				checkable = true
			}
		case schema.FieldTypeBoolean:
			if b, ok := raw.(bool); ok {
				valStr = strconv.FormatBool(b)
				valueType = store.IndexValueBool
				checkable = true
			}
		case schema.FieldTypeDateTime:
			if s, ok := raw.(string); ok && s != "" {
				if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
					valStr = t.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
				} else {
					valStr = s
				}
				valueType = store.IndexValueTime
				checkable = true
			}
		case schema.FieldTypeReference:
			if s, ok := raw.(string); ok && s != "" {
				valStr = s
				valueType = store.IndexValueRef
				checkable = true
			}
		}
		if !checkable {
			continue
		}
		res, err := e.store.Entries().List(ctx, store.EntryListQuery{
			SiteID:     siteID,
			PostTypeID: pt.ID,
			Locale:     locale,
			Filters: []store.EntryFilter{{
				Field:     f.Key,
				Op:        "eq",
				Values:    []string{valStr},
				ValueType: valueType,
			}},
			Limit: 2,
		})
		if err != nil {
			return domain.ErrInternal("failed to check unique field constraint", err)
		}
		for _, other := range res.Entries {
			if other.ID != excludeEntryID {
				label := f.Label
				if label == "" {
					label = f.Key
				}
				issues = append(issues, domain.ValidationIssue{
					Field:       f.Key,
					Label:       label,
					Code:        "unique_violation",
					Message:     fmt.Sprintf("field %q must be unique within %s (%s)", f.Key, pt.Slug, locale),
					Constraint:  map[string]any{"unique": true},
					Instruction: f.Instruction,
				})
				break
			}
		}
	}
	if len(issues) > 0 {
		return domain.ErrUnprocessable("unique_violation", issues[0].Message, issues...)
	}
	return nil
}

func buildReferenceRowsWithSnapshot(siteID, sourceEntryID, sourcePostTypeSlug, snapshot string, extracted []validate.ExtractedReference, targetPostTypesByID map[string]string) []domain.EntryReferenceRow {
	if len(extracted) == 0 {
		return nil
	}
	type edgeKey struct {
		snapshot string
		fieldKey string
		targetID string
	}
	seen := make(map[edgeKey]struct{}, len(extracted))
	rows := make([]domain.EntryReferenceRow, 0, len(extracted))
	for _, r := range extracted {
		targetSlug, ok := targetPostTypesByID[r.TargetID]
		if !ok {
			continue
		}
		fk := stripArrayIndices(r.FieldPath)
		ek := edgeKey{snapshot: snapshot, fieldKey: fk, targetID: r.TargetID}
		if _, dup := seen[ek]; dup {
			continue
		}
		seen[ek] = struct{}{}
		integrity := r.Integrity
		if integrity == "" {
			integrity = schema.IntegrityStrong
		}
		rows = append(rows, domain.EntryReferenceRow{
			SiteID:             siteID,
			SourceEntryID:      sourceEntryID,
			SourcePostTypeSlug: sourcePostTypeSlug,
			FieldKey:           fk,
			TargetEntryID:      r.TargetID,
			TargetPostTypeSlug: targetSlug,
			Integrity:          integrity,
			Snapshot:           snapshot,
		})
	}
	return rows
}
