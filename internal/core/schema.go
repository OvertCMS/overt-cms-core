package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

// CreateComponentInput defines input fields for creating a reusable Component.
type CreateComponentInput struct {
	Slug        string                   `json:"slug"`
	Label       string                   `json:"label"`
	Instruction string                   `json:"instruction"`
	AIWritable  *bool                    `json:"aiWritable"`
	Fields      []schema.FieldDefinition `json:"fields"`
}

// UpdateComponentInput defines partial PATCH fields for updating a reusable Component.
type UpdateComponentInput struct {
	Label                 *string                   `json:"label"`
	Instruction           *string                   `json:"instruction"`
	AIWritable            *bool                     `json:"aiWritable"`
	Fields                *[]schema.FieldDefinition `json:"fields"`
	ClearFields           []string                  `json:"clearFields"`
	ConfirmBreakingChange bool                      `json:"confirmBreakingChange"`
}

// CreatePostTypeInput defines input fields for creating a PostType.
type CreatePostTypeInput struct {
	Slug            string                       `json:"slug"`
	SingularName    string                       `json:"singularName"`
	PluralName      string                       `json:"pluralName"`
	Kind            string                       `json:"kind"`
	Instruction     string                       `json:"instruction"`
	Capabilities    *schema.PostTypeCapabilities `json:"capabilities"`
	URLTemplate     string                       `json:"urlTemplate"`
	DisplayField    string                       `json:"displayField"`
	SlugSourceField string                       `json:"slugSourceField"`
	Fields          []schema.FieldDefinition     `json:"fields"`
}

// UpdatePostTypeInput defines partial PATCH fields for updating a PostType.
type UpdatePostTypeInput struct {
	SingularName          *string                      `json:"singularName"`
	PluralName            *string                      `json:"pluralName"`
	Kind                  *string                      `json:"kind"`
	Instruction           *string                      `json:"instruction"`
	Capabilities          *schema.PostTypeCapabilities `json:"capabilities"`
	URLTemplate           *string                      `json:"urlTemplate"`
	DisplayField          *string                      `json:"displayField"`
	SlugSourceField       *string                      `json:"slugSourceField"`
	Fields                *[]schema.FieldDefinition    `json:"fields"`
	ClearFields           []string                     `json:"clearFields"`
	ConfirmBreakingChange bool                         `json:"confirmBreakingChange"`
}

// DeletePostTypeInput defines confirmation options when deleting a PostType.
type DeletePostTypeInput struct {
	ConfirmBreakingChange bool `json:"confirmBreakingChange"`
}

// SiteSchemaInfo is the site metadata included in schema contracts.
type SiteSchemaInfo struct {
	Slug          string   `json:"slug"`
	Name          string   `json:"name"`
	BaseURL       string   `json:"baseUrl"`
	Timezone      string   `json:"timezone"`
	DefaultLocale string   `json:"defaultLocale"`
	Locales       []string `json:"locales"`
	Instruction   string   `json:"instruction"`
}

// SiteSchemaContract is the full canonical schema contract returned by GetSiteSchema.
type SiteSchemaContract struct {
	Site                SiteSchemaInfo             `json:"site"`
	Components          []schema.Component         `json:"components"`
	PostTypes           []schema.PostType          `json:"postTypes"`
	InstructionCoverage schema.InstructionCoverage `json:"instructionCoverage"`
	SchemaVersion       int                        `json:"schemaVersion"`
	SchemaFingerprint   string                     `json:"schemaFingerprint"`
}

// PostTypeSchemaContract is the single-post-type schema view returned on GET /agent/v1/schema/{postTypeSlug}.
type PostTypeSchemaContract struct {
	Site              SiteSchemaInfo     `json:"site"`
	PostType          schema.PostType    `json:"postType"`
	Components        []schema.Component `json:"components"`
	SchemaVersion     int                `json:"schemaVersion"`
	SchemaFingerprint string             `json:"schemaFingerprint"`
}

// SchemaWarning represents a non-breaking schema drift notice returned when a caller's
// If-Schema-Fingerprint trails the current schema by capability gains only.
type SchemaWarning struct {
	Code                string               `json:"code"`
	Message             string               `json:"message"`
	ExpectedFingerprint string               `json:"expectedFingerprint"`
	CurrentFingerprint  string               `json:"currentFingerprint"`
	Changes             []schema.DriftChange `json:"changes,omitempty"`
}

type siteSchemaSnapshot struct {
	Components []schema.Component `json:"components"`
	PostTypes  []schema.PostType  `json:"postTypes"`
}

type postTypeSchemaSnapshot struct {
	PostType   schema.PostType    `json:"postType"`
	Components []schema.Component `json:"components,omitempty"`
}

func decodePostTypeSchemaSnapshot(raw json.RawMessage) (schema.PostType, map[string]schema.Component, bool, error) {
	var env struct {
		PostType   *schema.PostType   `json:"postType"`
		Components []schema.Component `json:"components"`
	}
	if err := json.Unmarshal(raw, &env); err == nil && env.PostType != nil && env.PostType.Slug != "" {
		return *env.PostType, componentSliceToMap(env.Components), true, nil
	}
	var legacy schema.PostType
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return schema.PostType{}, nil, false, err
	}
	return legacy, nil, false, nil
}

// --- Component Service ---

type exactSchemaFingerprintCtxKey struct{}
type schemaFingerprintOutCtxKey struct{}

// WithExactSchemaFingerprint attaches a strict site schema fingerprint precondition to ctx.
// Schema mutations enforce exact equality inside RunSchemaMutationTx under the site lock,
// rejecting any drift (including non-breaking capability gains) with 409 schema_fingerprint_mismatch.
func WithExactSchemaFingerprint(ctx context.Context, expectedFP string) context.Context {
	expectedFP = strings.TrimSpace(expectedFP)
	if expectedFP == "" {
		return ctx
	}
	return context.WithValue(ctx, exactSchemaFingerprintCtxKey{}, expectedFP)
}

// ExactSchemaFingerprintFromContext returns the exact-match schema fingerprint precondition if set.
func ExactSchemaFingerprintFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(exactSchemaFingerprintCtxKey{}).(string)
	return v
}

// WithSchemaFingerprintOut attaches a pointer that schema and site mutations populate with
// the authoritative committed site schemaFingerprint before returning.
func WithSchemaFingerprintOut(ctx context.Context, out *string) context.Context {
	if out == nil {
		return ctx
	}
	return context.WithValue(ctx, schemaFingerprintOutCtxKey{}, out)
}

func recordSchemaFingerprintOut(ctx context.Context, fp string) {
	if ctx == nil || fp == "" {
		return
	}
	if out, ok := ctx.Value(schemaFingerprintOutCtxKey{}).(*string); ok && out != nil {
		*out = fp
	}
}

func checkExactSchemaFingerprintTx(txCtx context.Context, tx store.SchemaMutationTx) error {
	expected := ExactSchemaFingerprintFromContext(txCtx)
	if expected == "" {
		return nil
	}
	comps, err := tx.ListComponents(txCtx)
	if err != nil {
		return domain.ErrInternal("failed to load components for exact schema fingerprint check", err)
	}
	pts, err := tx.ListPostTypes(txCtx)
	if err != nil {
		return domain.ErrInternal("failed to load post types for exact schema fingerprint check", err)
	}
	liveFP := schema.ComputeSiteSchemaFingerprint(comps, pts)
	if liveFP != expected {
		return domain.ErrConflictWithDetails(
			"schema_fingerprint_mismatch",
			"site schema was concurrently modified; exact If-Schema-Fingerprint precondition failed",
			map[string]any{
				"expectedFingerprint": expected,
				"currentFingerprint":  liveFP,
			},
		)
	}
	return nil
}

// CreateComponent validates, fingerprints, and persists a new Component atomically inside a site-locked tx.
func (e *Engine) CreateComponent(ctx context.Context, siteSlug string, input CreateComponentInput) (*schema.Component, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, ActorFromContext(ctx)); err != nil {
		return nil, err
	}

	var created schema.Component
	var surrogateKeys []string
	var ptsToReindex []schema.PostType

	err = e.store.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
		if err := checkExactSchemaFingerprintTx(txCtx, tx); err != nil {
			return err
		}
		existingComps, err := tx.ListComponents(txCtx)
		if err != nil {
			return domain.ErrInternal("failed to load site components", err)
		}
		compMap := componentSliceToMap(existingComps)

		slug := strings.TrimSpace(input.Slug)
		if _, exists := compMap[slug]; !exists && len(existingComps) >= schema.MaxComponentsPerSite {
			return domain.ErrValidation("component validation failed", domain.ValidationIssue{
				Field:   "components",
				Label:   "Components",
				Code:    "max_components_exceeded",
				Message: fmt.Sprintf("site cannot define more than %d components (got %d)", schema.MaxComponentsPerSite, len(existingComps)+1),
				Constraint: map[string]any{
					"maxComponents":    schema.MaxComponentsPerSite,
					"actualComponents": len(existingComps) + 1,
				},
			})
		}

		now := e.now()
		comp := schema.Component{
			ID:            domain.NewID(),
			SiteID:        site.ID,
			Slug:          slug,
			Label:         strings.TrimSpace(input.Label),
			Instruction:   input.Instruction,
			AIWritable:    input.AIWritable,
			Fields:        cloneFields(input.Fields),
			SchemaVersion: 1,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if comp.AIWritable == nil {
			comp.AIWritable = schema.BoolPtr(true)
		}
		schema.AssignFieldIDs(comp.Fields, nil)

		if issues := schema.ValidateComponent(comp, compMap); len(issues) > 0 {
			return domain.ErrValidation("component validation failed", issues...)
		}

		comp.Normalize()
		compMap[comp.Slug] = comp
		comp.SchemaFingerprint = schema.ComputeComponentFingerprintWithRefs(comp, compMap)

		if err := tx.CreateComponent(txCtx, &comp); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return domain.ErrConflict("component_already_exists", fmt.Sprintf("component %q already exists in site %q", comp.Slug, site.Slug))
			}
			return domain.ErrInternal("failed to create component", err)
		}

		// Re-creating a component that previously had orphan blocks in rich_html entries
		// changes how nested blocks are extracted: probe the _blocks B-tree index in O(log N)
		// and bump schema_version + enqueue durable reindex ONLY for post types that actually
		// contain an entry referencing this component slug.
		allPTs, err := tx.ListPostTypes(txCtx)
		if err != nil {
			return domain.ErrInternal("failed to list post types after component create", err)
		}
		for _, pt := range allPTs {
			if !schema.HasReachableRichHTML(pt.Fields, compMap) {
				continue
			}
			// Probe the _blocks B-tree index in O(log N) for this newly created component slug.
			// In-flight reindex drains detect component additions independently via components_digest
			// so creating unused components never bumps pt.SchemaVersion or churns pending jobs.
			hasBlock, hErr := tx.HasPostTypeBlockIndexValue(txCtx, pt.ID, comp.Slug)
			if hErr != nil {
				return domain.ErrInternal("failed to check block index usage after component create", hErr)
			}
			if !hasBlock {
				continue
			}
			prevPTVer := pt.SchemaVersion
			pt.SchemaVersion = prevPTVer + 1
			pt.UpdatedAt = now
			if err := tx.UpdatePostTypeCAS(txCtx, &pt, prevPTVer); err != nil {
				if errors.Is(err, store.ErrVersionConflict) {
					return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("post type %q was concurrently modified", pt.Slug))
				}
				return domain.ErrInternal("failed to bump post type schema version after component create", err)
			}
			if err := recordPostTypeSchemaVersionTx(txCtx, tx, pt, compMap, now); err != nil {
				return err
			}
			if err := tx.EnqueueSchemaReindex(txCtx, pt.ID, pt.SchemaVersion, now); err != nil {
				return domain.ErrInternal("failed to enqueue schema reindex job", err)
			}
			ptsToReindex = append(ptsToReindex, pt)
		}

		keys, err := e.bumpSiteSchemaTx(txCtx, tx, site, now)
		if err != nil {
			return err
		}
		surrogateKeys = keys
		created = comp
		return nil
	})
	if err != nil {
		return nil, err
	}

	postCtx := context.WithoutCancel(ctx)
	e.InvalidateDeliveryCache(postCtx, surrogateKeys...)
	e.RecordAudit(postCtx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Action:         "component.created",
		ResourceType:   "component",
		ResourceID:     created.ID,
		DiffSummary:    map[string]any{"slug": created.Slug},
	})
	e.drainPostCommitSchemaReindex(ctx, site.ID, ptsToReindex)
	return &created, nil
}

// GetComponent fetches a single Component by slug within a site.
func (e *Engine) GetComponent(ctx context.Context, siteSlug, componentSlug string) (*schema.Component, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	comp, err := e.store.Components().GetBySlug(ctx, site.ID, componentSlug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("component_not_found", fmt.Sprintf("component %q not found", componentSlug))
		}
		return nil, domain.ErrInternal("failed to load component", err)
	}
	return comp, nil
}

// ListComponents lists all Components belonging to a site.
func (e *Engine) ListComponents(ctx context.Context, siteSlug string) ([]schema.Component, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	comps, err := e.store.Components().ListBySite(ctx, site.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list components", err)
	}
	return comps, nil
}

// UpdateComponent validates and applies partial updates to a Component atomically inside a site-locked tx.
func (e *Engine) UpdateComponent(ctx context.Context, siteSlug, componentSlug string, input UpdateComponentInput) (*schema.Component, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, ActorFromContext(ctx)); err != nil {
		return nil, err
	}

	var updated schema.Component
	var surrogateKeys []string
	var ptsToReindex []schema.PostType
	var finalCompMap map[string]schema.Component

	err = e.store.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
		if err := checkExactSchemaFingerprintTx(txCtx, tx); err != nil {
			return err
		}
		existing, err := tx.GetComponentBySlug(txCtx, componentSlug)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return domain.ErrNotFound("component_not_found", fmt.Sprintf("component %q not found", componentSlug))
			}
			return domain.ErrInternal("failed to load component", err)
		}

		allComps, err := tx.ListComponents(txCtx)
		if err != nil {
			return domain.ErrInternal("failed to list components", err)
		}
		allPTs, err := tx.ListPostTypes(txCtx)
		if err != nil {
			return domain.ErrInternal("failed to list post types", err)
		}

		next := *existing
		next.Fields = cloneFields(existing.Fields)

		var clearIssues []domain.ValidationIssue
		for _, f := range input.ClearFields {
			switch f {
			case "instruction":
				if input.Instruction != nil {
					clearIssues = append(clearIssues, domain.ValidationIssue{
						Field:   "instruction",
						Label:   "Component Instruction",
						Code:    "field_both_set_and_cleared",
						Message: "field \"instruction\" cannot be both set and included in clearFields",
					})
					continue
				}
				next.Instruction = ""
			default:
				clearIssues = append(clearIssues, domain.ValidationIssue{
					Field:   "clearFields",
					Label:   "Clear Fields",
					Code:    "invalid_clear_field",
					Message: fmt.Sprintf("field %q cannot be cleared", f),
					Constraint: map[string]any{
						"allowedValues": []string{"instruction"},
					},
				})
			}
		}
		if len(clearIssues) > 0 {
			return domain.ErrValidation("component update validation failed", clearIssues...)
		}

		if input.Label != nil {
			next.Label = strings.TrimSpace(*input.Label)
		}
		if input.Instruction != nil {
			next.Instruction = *input.Instruction
		}
		if input.AIWritable != nil {
			next.AIWritable = schema.BoolPtr(*input.AIWritable)
		}
		if input.Fields != nil {
			nextFields := cloneFields(*input.Fields)
			schema.AssignFieldIDs(nextFields, existing.Fields)
			next.Fields = nextFields
		}

		oldCompMap := componentSliceToMap(allComps)
		newCompMap := componentSliceToMap(allComps)
		newCompMap[next.Slug] = next

		if issues := schema.ValidateComponent(next, newCompMap); len(issues) > 0 {
			return domain.ErrValidation("component validation failed", issues...)
		}

		// Ensure no other component or post type breaks structural validity (e.g. nesting depth or cycles).
		for _, other := range allComps {
			if other.Slug == next.Slug {
				continue
			}
			if issues := schema.ValidateComponent(other, newCompMap); len(issues) > 0 {
				return domain.ErrValidation(fmt.Sprintf("component update invalidates dependent component %q", other.Slug), issues...)
			}
		}
		for _, pt := range allPTs {
			if issues := schema.ValidatePostType(pt, newCompMap); len(issues) > 0 {
				return domain.ErrValidation(fmt.Sprintf("component update invalidates dependent post type %q", pt.Slug), issues...)
			}
		}

		next.Normalize()

		// Check breaking drift on the component itself and any referencing post types.
		drift := schema.ClassifyComponentDrift(*existing, next, oldCompMap, newCompMap)
		var affectedTotal int64
		for _, pt := range allPTs {
			ptDrift := schema.ClassifyPostTypeDrift(pt, pt, oldCompMap, newCompMap)
			if ptDrift.Breaking {
				drift.Breaking = true
				for _, bc := range ptDrift.BreakingChanges {
					bc.Field = "postTypes." + pt.Slug + "." + bc.Field
					drift.BreakingChanges = append(drift.BreakingChanges, bc)
				}
				cnt, cntErr := e.countAffectedEntriesTx(txCtx, tx, site.ID, pt.Slug)
				if cntErr != nil {
					return domain.ErrInternal("failed to count affected entries", cntErr)
				}
				affectedTotal += cnt
			}
		}

		if drift.Breaking && !input.ConfirmBreakingChange {
			return domain.ErrConflictWithDetails(
				"breaking_schema_change_confirmation_required",
				fmt.Sprintf("updating component %q introduces breaking schema changes; pass \"confirmBreakingChange\": true in the JSON body or ?confirmBreakingChange=true in the URL to apply", next.Slug),
				map[string]any{
					"breaking":             true,
					"breakingChanges":      drift.BreakingChanges,
					"nonBreakingChanges":   drift.NonBreakingChanges,
					"affectedEntriesCount": affectedTotal,
					"confirmField":         "confirmBreakingChange",
					"confirmLocations":     []string{"body", "query"},
				},
			)
		}

		now := e.now()
		prevVersion := existing.SchemaVersion
		next.SchemaVersion = prevVersion + 1
		newCompMap[next.Slug] = next
		next.SchemaFingerprint = schema.ComputeComponentFingerprintWithRefs(next, newCompMap)
		next.UpdatedAt = now

		if err := tx.UpdateComponentCAS(txCtx, &next, prevVersion); err != nil {
			if errors.Is(err, store.ErrVersionConflict) {
				return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("component %q was concurrently modified", componentSlug))
			}
			return domain.ErrInternal("failed to update component", err)
		}

		// Compute resolved fingerprints for all components and post types in one O(V + E) pass.
		newCompMap[next.Slug] = next
		compFPs, ptFPs := schema.ComputeAllFingerprints(newCompMap, allPTs)
		for _, other := range allComps {
			if other.Slug == next.Slug {
				continue
			}
			nextFP := compFPs[other.Slug]
			if nextFP != other.SchemaFingerprint {
				c := other
				prevCompVer := c.SchemaVersion
				c.SchemaVersion = prevCompVer + 1
				c.SchemaFingerprint = nextFP
				c.UpdatedAt = now
				if err := tx.UpdateComponentCAS(txCtx, &c, prevCompVer); err != nil {
					if errors.Is(err, store.ErrVersionConflict) {
						return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("dependent component %q was concurrently modified", c.Slug))
					}
					return domain.ErrInternal("failed to update dependent component fingerprint", err)
				}
				newCompMap[c.Slug] = c
			}
		}

		oldCompBlockSigs, oldPTIdxSigs := schema.ComputeAllIndexSignatures(oldCompMap, allPTs)
		newCompBlockSigs, newPTIdxSigs := schema.ComputeAllIndexSignatures(newCompMap, allPTs)
		// Collect every component whose block-index signature changed (including outer
		// wrapper components reaching next.Slug via nested componentRef), not just next.Slug.
		changedBlockSlugs := make([]string, 0, 1)
		for slug, newSig := range newCompBlockSigs {
			if oldCompBlockSigs[slug] != newSig {
				changedBlockSlugs = append(changedBlockSlugs, slug)
			}
		}
		sort.Strings(changedBlockSlugs)

		// Update fingerprints and record new schema versions for any post types whose resolved
		// fingerprint changed. Enqueue durable post-commit field-index rebuilds inside the tx
		// ONLY for post types whose index-relevant signature actually changed (or whose entries
		// embed any affected component in _blocks, or already have an in-flight reindex job),
		// always bumping schema_version atomically so the reindex fence distinguishes every
		// generation and preserves pending jobs on non-index edits.
		for _, pt := range allPTs {
			newFP := ptFPs[pt.Slug]
			idxChanged := oldPTIdxSigs[pt.Slug] != newPTIdxSigs[pt.Slug]
			needsReindex := idxChanged
			if !needsReindex && len(changedBlockSlugs) > 0 && schema.HasReachableRichHTML(pt.Fields, newCompMap) {
				for _, slug := range changedBlockSlugs {
					hasBlock, hErr := tx.HasPostTypeBlockIndexValue(txCtx, pt.ID, slug)
					if hErr != nil {
						return domain.ErrInternal("failed to check block index usage after component update", hErr)
					}
					if hasBlock {
						needsReindex = true
						break
					}
				}
			}
			bumped := false
			if newFP != pt.SchemaFingerprint || needsReindex {
				prevPTVer := pt.SchemaVersion
				pt.SchemaVersion = prevPTVer + 1
				if newFP != "" {
					pt.SchemaFingerprint = newFP
				}
				pt.UpdatedAt = now
				if err := tx.UpdatePostTypeCAS(txCtx, &pt, prevPTVer); err != nil {
					if errors.Is(err, store.ErrVersionConflict) {
						return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("dependent post type %q was concurrently modified", pt.Slug))
					}
					return domain.ErrInternal("failed to update dependent post type fingerprint", err)
				}
				if err := recordPostTypeSchemaVersionTx(txCtx, tx, pt, newCompMap, now); err != nil {
					return err
				}
				bumped = true
			}
			if needsReindex {
				if err := tx.EnqueueSchemaReindex(txCtx, pt.ID, pt.SchemaVersion, now); err != nil {
					return domain.ErrInternal("failed to enqueue schema reindex job", err)
				}
				ptsToReindex = append(ptsToReindex, pt)
			} else if bumped {
				if err := tx.BumpSchemaReindexTargetVersion(txCtx, pt.ID, pt.SchemaVersion, now); err != nil {
					return domain.ErrInternal("failed to advance pending schema reindex job", err)
				}
			}
		}

		keys, err := e.bumpSiteSchemaTx(txCtx, tx, site, now)
		if err != nil {
			return err
		}
		surrogateKeys = keys
		_ = finalCompMap
		updated = next
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Schema mutation has committed: always invalidate cache and write the audit log first
	// using a detached context, then drain durable reindex jobs without ever returning an
	// error for already-committed schema changes.
	postCtx := context.WithoutCancel(ctx)
	e.InvalidateDeliveryCache(postCtx, surrogateKeys...)
	e.RecordAudit(postCtx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Action:         "component.updated",
		ResourceType:   "component",
		ResourceID:     updated.ID,
		DiffSummary:    map[string]any{"slug": updated.Slug},
	})
	e.drainPostCommitSchemaReindex(ctx, site.ID, ptsToReindex)
	return &updated, nil
}

// DeleteComponent deletes a Component atomically if it is not referenced by any post type or other component.
func (e *Engine) DeleteComponent(ctx context.Context, siteSlug, componentSlug string) error {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return err
	}
	if err := checkAgentWriteAllowed(site, ActorFromContext(ctx)); err != nil {
		return err
	}

	var surrogateKeys []string
	var ptsToReindex []schema.PostType

	err = e.store.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
		if err := checkExactSchemaFingerprintTx(txCtx, tx); err != nil {
			return err
		}
		if _, err := tx.GetComponentBySlug(txCtx, componentSlug); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return domain.ErrNotFound("component_not_found", fmt.Sprintf("component %q not found", componentSlug))
			}
			return domain.ErrInternal("failed to load component", err)
		}

		allComps, err := tx.ListComponents(txCtx)
		if err != nil {
			return domain.ErrInternal("failed to list components", err)
		}
		allPTs, err := tx.ListPostTypes(txCtx)
		if err != nil {
			return domain.ErrInternal("failed to list post types", err)
		}

		var referencedBy []string
		for _, other := range allComps {
			if other.Slug == componentSlug {
				continue
			}
			if containsString(schema.CollectReferencedComponents(other.Fields), componentSlug) {
				referencedBy = append(referencedBy, "component:"+other.Slug)
			}
		}
		for _, pt := range allPTs {
			if containsString(schema.CollectReferencedComponents(pt.Fields), componentSlug) {
				referencedBy = append(referencedBy, "postType:"+pt.Slug)
			}
		}
		sort.Strings(referencedBy)

		if len(referencedBy) > 0 {
			return domain.ErrConflictWithDetails(
				"component_in_use",
				fmt.Sprintf("component %q is referenced by %s and cannot be deleted", componentSlug, strings.Join(referencedBy, ", ")),
				map[string]any{
					"component":    componentSlug,
					"referencedBy": referencedBy,
				},
			)
		}

		if err := tx.DeleteComponent(txCtx, componentSlug); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return domain.ErrNotFound("component_not_found", fmt.Sprintf("component %q not found", componentSlug))
			}
			return domain.ErrInternal("failed to delete component", err)
		}

		// Deleting a component may turn embedded blocks in rich_html entries into orphan blocks
		// whose nested blocks are extracted differently: probe the _blocks B-tree index in O(log N)
		// and bump schema_version + enqueue durable reindex ONLY for post types with matching entries.
		now := e.now()
		compMap := componentSliceToMap(allComps)
		delete(compMap, componentSlug)
		for _, pt := range allPTs {
			if !schema.HasReachableRichHTML(pt.Fields, compMap) {
				continue
			}
			hasBlock, hErr := tx.HasPostTypeBlockIndexValue(txCtx, pt.ID, componentSlug)
			if hErr != nil {
				return domain.ErrInternal("failed to check block index usage after component delete", hErr)
			}
			if !hasBlock {
				continue
			}
			prevPTVer := pt.SchemaVersion
			pt.SchemaVersion = prevPTVer + 1
			pt.UpdatedAt = now
			if err := tx.UpdatePostTypeCAS(txCtx, &pt, prevPTVer); err != nil {
				if errors.Is(err, store.ErrVersionConflict) {
					return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("post type %q was concurrently modified", pt.Slug))
				}
				return domain.ErrInternal("failed to bump post type schema version after component delete", err)
			}
			if err := recordPostTypeSchemaVersionTx(txCtx, tx, pt, compMap, now); err != nil {
				return err
			}
			if err := tx.EnqueueSchemaReindex(txCtx, pt.ID, pt.SchemaVersion, now); err != nil {
				return domain.ErrInternal("failed to enqueue schema reindex job", err)
			}
			ptsToReindex = append(ptsToReindex, pt)
		}

		keys, err := e.bumpSiteSchemaTx(txCtx, tx, site, now)
		if err != nil {
			return err
		}
		surrogateKeys = keys
		return nil
	})
	if err != nil {
		return err
	}

	postCtx := context.WithoutCancel(ctx)
	e.InvalidateDeliveryCache(postCtx, surrogateKeys...)
	e.RecordAudit(postCtx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Action:         "component.deleted",
		ResourceType:   "component",
		ResourceID:     componentSlug,
		DiffSummary:    map[string]any{"slug": componentSlug},
	})
	e.drainPostCommitSchemaReindex(ctx, site.ID, ptsToReindex)
	return nil
}

// --- PostType Service ---

// CreatePostType validates, fingerprints, persists a PostType + v1 snapshot, and updates site schema atomically.
func (e *Engine) CreatePostType(ctx context.Context, siteSlug string, input CreatePostTypeInput) (*schema.PostType, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, ActorFromContext(ctx)); err != nil {
		return nil, err
	}

	var created schema.PostType
	var surrogateKeys []string

	err = e.store.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
		if err := checkExactSchemaFingerprintTx(txCtx, tx); err != nil {
			return err
		}
		comps, err := tx.ListComponents(txCtx)
		if err != nil {
			return domain.ErrInternal("failed to load site components", err)
		}
		compMap := componentSliceToMap(comps)

		caps := schema.DefaultCapabilities()
		if input.Capabilities != nil {
			caps = *input.Capabilities
		}

		now := e.now()
		pt := schema.PostType{
			ID:              domain.NewID(),
			SiteID:          site.ID,
			Slug:            strings.TrimSpace(input.Slug),
			SingularName:    strings.TrimSpace(input.SingularName),
			PluralName:      strings.TrimSpace(input.PluralName),
			Kind:            strings.TrimSpace(input.Kind),
			Instruction:     input.Instruction,
			Capabilities:    caps,
			URLTemplate:     strings.TrimSpace(input.URLTemplate),
			DisplayField:    strings.TrimSpace(input.DisplayField),
			SlugSourceField: strings.TrimSpace(input.SlugSourceField),
			Fields:          cloneFields(input.Fields),
			SchemaVersion:   1,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		schema.AssignFieldIDs(pt.Fields, nil)

		if issues := schema.ValidatePostType(pt, compMap); len(issues) > 0 {
			return domain.ErrValidation("post type validation failed", issues...)
		}

		pt.Normalize()
		pt.SchemaFingerprint = schema.ComputePostTypeFingerprint(pt, compMap)

		if err := tx.CreatePostType(txCtx, &pt); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return domain.ErrConflict("post_type_already_exists", fmt.Sprintf("post type %q already exists in site %q", pt.Slug, site.Slug))
			}
			return domain.ErrInternal("failed to create post type", err)
		}

		if err := recordPostTypeSchemaVersionTx(txCtx, tx, pt, compMap, now); err != nil {
			return err
		}
		keys, err := e.bumpSiteSchemaTx(txCtx, tx, site, now)
		if err != nil {
			return err
		}
		surrogateKeys = keys
		created = pt
		return nil
	})
	if err != nil {
		return nil, err
	}

	e.InvalidateDeliveryCache(ctx, surrogateKeys...)
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Action:         "post_type.created",
		ResourceType:   "post_type",
		ResourceID:     created.ID,
		DiffSummary:    map[string]any{"slug": created.Slug},
	})
	return &created, nil
}

// GetPostType fetches a PostType by slug within a site.
func (e *Engine) GetPostType(ctx context.Context, siteSlug, postTypeSlug string) (*schema.PostType, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	pt, err := e.store.PostTypes().GetBySlug(ctx, site.ID, postTypeSlug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("post_type_not_found", fmt.Sprintf("post type %q not found", postTypeSlug))
		}
		return nil, domain.ErrInternal("failed to load post type", err)
	}
	return pt, nil
}

// ListPostTypes lists all PostTypes belonging to a site.
func (e *Engine) ListPostTypes(ctx context.Context, siteSlug string) ([]schema.PostType, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	pts, err := e.store.PostTypes().ListBySite(ctx, site.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list post types", err)
	}
	return pts, nil
}

// UpdatePostType validates, classifies drift, enforces breaking-change confirmation,
// preserves immutable field IDs, reconciles entry invariants (singleton cardinality,
// unique values, field index), bumps schema version, stores snapshot, and updates site schema atomically.
func (e *Engine) UpdatePostType(ctx context.Context, siteSlug, postTypeSlug string, input UpdatePostTypeInput) (*schema.PostType, schema.DriftReport, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, schema.DriftReport{}, err
	}
	if err := checkAgentWriteAllowed(site, ActorFromContext(ctx)); err != nil {
		return nil, schema.DriftReport{}, err
	}

	var (
		updated        schema.PostType
		drift          schema.DriftReport
		surrogateKeys  []string
		needsIdxReb    bool
		finalCompMapPT map[string]schema.Component
	)

	err = e.store.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
		if err := checkExactSchemaFingerprintTx(txCtx, tx); err != nil {
			return err
		}
		existing, err := tx.GetPostTypeBySlug(txCtx, postTypeSlug)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return domain.ErrNotFound("post_type_not_found", fmt.Sprintf("post type %q not found", postTypeSlug))
			}
			return domain.ErrInternal("failed to load post type", err)
		}

		comps, err := tx.ListComponents(txCtx)
		if err != nil {
			return domain.ErrInternal("failed to list components", err)
		}
		compMap := componentSliceToMap(comps)

		next := *existing
		next.Fields = cloneFields(existing.Fields)

		var clearIssues []domain.ValidationIssue
		for _, f := range input.ClearFields {
			switch f {
			case "instruction":
				if input.Instruction != nil {
					clearIssues = append(clearIssues, domain.ValidationIssue{
						Field:   "instruction",
						Label:   "Post Type Instruction",
						Code:    "field_both_set_and_cleared",
						Message: "field \"instruction\" cannot be both set and included in clearFields",
					})
					continue
				}
				next.Instruction = ""
			case "urlTemplate":
				if input.URLTemplate != nil {
					clearIssues = append(clearIssues, domain.ValidationIssue{
						Field:   "urlTemplate",
						Label:   "URL Template",
						Code:    "field_both_set_and_cleared",
						Message: "field \"urlTemplate\" cannot be both set and included in clearFields",
					})
					continue
				}
				next.URLTemplate = ""
			case "displayField":
				if input.DisplayField != nil {
					clearIssues = append(clearIssues, domain.ValidationIssue{
						Field:   "displayField",
						Label:   "Display Field",
						Code:    "field_both_set_and_cleared",
						Message: "field \"displayField\" cannot be both set and included in clearFields",
					})
					continue
				}
				next.DisplayField = ""
			case "slugSourceField":
				if input.SlugSourceField != nil {
					clearIssues = append(clearIssues, domain.ValidationIssue{
						Field:   "slugSourceField",
						Label:   "Slug Source Field",
						Code:    "field_both_set_and_cleared",
						Message: "field \"slugSourceField\" cannot be both set and included in clearFields",
					})
					continue
				}
				next.SlugSourceField = ""
			default:
				clearIssues = append(clearIssues, domain.ValidationIssue{
					Field:   "clearFields",
					Label:   "Clear Fields",
					Code:    "invalid_clear_field",
					Message: fmt.Sprintf("field %q cannot be cleared", f),
					Constraint: map[string]any{
						"allowedValues": []string{"instruction", "urlTemplate", "displayField", "slugSourceField"},
					},
				})
			}
		}
		if len(clearIssues) > 0 {
			return domain.ErrValidation("post type update validation failed", clearIssues...)
		}

		if input.SingularName != nil {
			next.SingularName = strings.TrimSpace(*input.SingularName)
		}
		if input.PluralName != nil {
			next.PluralName = strings.TrimSpace(*input.PluralName)
		}
		if input.Kind != nil {
			next.Kind = strings.TrimSpace(*input.Kind)
		}
		if input.Instruction != nil {
			next.Instruction = *input.Instruction
		}
		if input.Capabilities != nil {
			next.Capabilities = *input.Capabilities
		}
		if input.URLTemplate != nil {
			next.URLTemplate = strings.TrimSpace(*input.URLTemplate)
		}
		if input.DisplayField != nil {
			next.DisplayField = strings.TrimSpace(*input.DisplayField)
		}
		if input.SlugSourceField != nil {
			next.SlugSourceField = strings.TrimSpace(*input.SlugSourceField)
		}
		if input.Fields != nil {
			nextFields := cloneFields(*input.Fields)
			schema.AssignFieldIDs(nextFields, existing.Fields)
			next.Fields = nextFields
		}

		if issues := schema.ValidatePostType(next, compMap); len(issues) > 0 {
			return domain.ErrValidation("post type validation failed", issues...)
		}

		next.Normalize()

		drift = schema.ClassifyPostTypeDrift(*existing, next, compMap, compMap)
		if drift.Breaking && !input.ConfirmBreakingChange {
			affectedCount, cntErr := e.countAffectedEntriesTx(txCtx, tx, site.ID, existing.Slug)
			if cntErr != nil {
				return domain.ErrInternal("failed to count affected entries", cntErr)
			}
			return domain.ErrConflictWithDetails(
				"breaking_schema_change_confirmation_required",
				fmt.Sprintf("updating post type %q introduces breaking schema changes; pass \"confirmBreakingChange\": true in the JSON body or ?confirmBreakingChange=true in the URL to apply", existing.Slug),
				map[string]any{
					"breaking":             true,
					"breakingChanges":      drift.BreakingChanges,
					"nonBreakingChanges":   drift.NonBreakingChanges,
					"affectedEntriesCount": affectedCount,
					"confirmField":         "confirmBreakingChange",
					"confirmLocations":     []string{"body", "query"},
				},
			)
		}

		now := e.now()
		prevVersion := existing.SchemaVersion
		next.SchemaVersion = prevVersion + 1
		next.SchemaFingerprint = schema.ComputePostTypeFingerprint(next, compMap)
		next.UpdatedAt = now

		// Enforce singleton cardinality and unique-field invariants atomically inside the
		// schema transaction ONLY when kind or unique fields changed. Field-index rebuilds
		// run in keyset-paged batches outside the schema tx only when the index signature changed.
		if postTypeNeedsUniqueOrSingletonReconcile(*existing, next) {
			if err := reconcilePostTypeUniqueAndSingletonTx(txCtx, tx, site.ID, *existing, next); err != nil {
				return err
			}
		}
		needsIdxReb = schema.ComputePostTypeIndexSignature(*existing, compMap) !=
			schema.ComputePostTypeIndexSignature(next, compMap)

		if err := tx.UpdatePostTypeCAS(txCtx, &next, prevVersion); err != nil {
			if errors.Is(err, store.ErrVersionConflict) {
				return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("post type %q was concurrently modified", postTypeSlug))
			}
			return domain.ErrInternal("failed to update post type", err)
		}

		if err := recordPostTypeSchemaVersionTx(txCtx, tx, next, compMap, now); err != nil {
			return err
		}
		if needsIdxReb {
			if err := tx.EnqueueSchemaReindex(txCtx, next.ID, next.SchemaVersion, now); err != nil {
				return domain.ErrInternal("failed to enqueue schema reindex job", err)
			}
		} else {
			// Advance any in-flight or pending reindex job's target_schema_version so a
			// cosmetic/non-index edit never causes the worker fence to drop an unfinished rebuild.
			if err := tx.BumpSchemaReindexTargetVersion(txCtx, next.ID, next.SchemaVersion, now); err != nil {
				return domain.ErrInternal("failed to advance pending schema reindex job", err)
			}
		}
		keys, err := e.bumpSiteSchemaTx(txCtx, tx, site, now)
		if err != nil {
			return err
		}
		surrogateKeys = keys
		_ = finalCompMapPT
		updated = next
		return nil
	})
	if err != nil {
		return nil, drift, err
	}

	// Schema mutation has committed: always invalidate cache and write the audit log first
	// using a detached context, then drain the durable reindex job without ever returning
	// an error for an already-committed schema change.
	postCtx := context.WithoutCancel(ctx)
	e.InvalidateDeliveryCache(postCtx, surrogateKeys...)
	e.RecordAudit(postCtx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Action:         "post_type.updated",
		ResourceType:   "post_type",
		ResourceID:     updated.ID,
		DiffSummary:    map[string]any{"slug": updated.Slug, "schemaVersion": updated.SchemaVersion},
	})
	if needsIdxReb {
		e.drainPostCommitSchemaReindex(ctx, site.ID, []schema.PostType{updated})
	}
	return &updated, drift, nil
}

// DeletePostType deletes a PostType atomically if no other post type or component targets it
// and confirmBreakingChange is true. Historical post_type_schema_versions are preserved for drift checks.
func (e *Engine) DeletePostType(ctx context.Context, siteSlug, postTypeSlug string, confirmBreakingChange bool) error {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return err
	}
	if err := checkAgentWriteAllowed(site, ActorFromContext(ctx)); err != nil {
		return err
	}

	var surrogateKeys []string

	err = e.store.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
		if err := checkExactSchemaFingerprintTx(txCtx, tx); err != nil {
			return err
		}
		if _, err := tx.GetPostTypeBySlug(txCtx, postTypeSlug); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return domain.ErrNotFound("post_type_not_found", fmt.Sprintf("post type %q not found", postTypeSlug))
			}
			return domain.ErrInternal("failed to load post type", err)
		}

		allComps, err := tx.ListComponents(txCtx)
		if err != nil {
			return domain.ErrInternal("failed to list components", err)
		}
		compMap := componentSliceToMap(allComps)

		allPTs, err := tx.ListPostTypes(txCtx)
		if err != nil {
			return domain.ErrInternal("failed to list post types", err)
		}

		var referencedBy []string
		for _, other := range allPTs {
			if other.Slug == postTypeSlug {
				continue
			}
			if containsString(schema.CollectReferenceTargets(other.Fields, compMap), postTypeSlug) {
				referencedBy = append(referencedBy, other.Slug)
			}
		}
		for _, comp := range allComps {
			if containsString(schema.CollectReferenceTargets(comp.Fields, compMap), postTypeSlug) {
				referencedBy = append(referencedBy, "component:"+comp.Slug)
			}
		}
		sort.Strings(referencedBy)
		if len(referencedBy) > 0 {
			return domain.ErrConflictWithDetails(
				"post_type_in_use",
				fmt.Sprintf("post type %q is targeted by reference fields in %s and cannot be deleted", postTypeSlug, strings.Join(referencedBy, ", ")),
				map[string]any{
					"postType":     postTypeSlug,
					"referencedBy": referencedBy,
				},
			)
		}

		if !confirmBreakingChange {
			affectedCount, cntErr := e.countAffectedEntriesTx(txCtx, tx, site.ID, postTypeSlug)
			if cntErr != nil {
				return domain.ErrInternal("failed to count affected entries", cntErr)
			}
			return domain.ErrConflictWithDetails(
				"breaking_schema_change_confirmation_required",
				fmt.Sprintf("deleting post type %q is a breaking change; pass ?confirmBreakingChange=true in the URL or \"confirmBreakingChange\": true in the JSON body to confirm", postTypeSlug),
				map[string]any{
					"breaking":             true,
					"affectedEntriesCount": affectedCount,
					"confirmField":         "confirmBreakingChange",
					"confirmLocations":     []string{"query", "body"},
				},
			)
		}

		if err := tx.DeletePostType(txCtx, postTypeSlug); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return domain.ErrNotFound("post_type_not_found", fmt.Sprintf("post type %q not found", postTypeSlug))
			}
			return domain.ErrInternal("failed to delete post type", err)
		}

		keys, err := e.bumpSiteSchemaTx(txCtx, tx, site, e.now())
		if err != nil {
			return err
		}
		surrogateKeys = keys
		return nil
	})
	if err != nil {
		return err
	}

	e.InvalidateDeliveryCache(ctx, surrogateKeys...)
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Action:         "post_type.deleted",
		ResourceType:   "post_type",
		ResourceID:     postTypeSlug,
		DiffSummary:    map[string]any{"slug": postTypeSlug},
	})
	return nil
}

// ListPostTypeSchemaVersions returns the immutable schema version history for a PostType.
func (e *Engine) ListPostTypeSchemaVersions(ctx context.Context, siteSlug, postTypeSlug string) ([]schema.PostTypeSchemaVersion, error) {
	pt, err := e.GetPostType(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}
	versions, err := e.store.PostTypes().ListSchemaVersions(ctx, pt.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list post type schema versions", err)
	}
	return versions, nil
}

// --- Site & Agent Schema Contract ---

// GetSiteSchema returns the full site schema contract with searchEndpoint populated
// on every reference field and live instruction coverage metrics.
// To prevent torn reads (pairing old site version/fingerprint with newly committed components
// or post types under concurrent schema writes), it validates that the site's schema_version
// and schema_fingerprint are unchanged across the read window before caching or returning.
func (e *Engine) GetSiteSchema(ctx context.Context, siteSlug string) (*SiteSchemaContract, error) {
	var (
		site       *domain.Site
		comps      []schema.Component
		pts        []schema.PostType
		consistent bool
	)
	const maxReadAttempts = 4
	for attempt := 0; attempt < maxReadAttempts; attempt++ {
		s1, err := e.GetSite(ctx, siteSlug)
		if err != nil {
			return nil, err
		}
		cList, err := e.store.Components().ListBySite(ctx, s1.ID)
		if err != nil {
			return nil, domain.ErrInternal("failed to load site components", err)
		}
		pList, err := e.store.PostTypes().ListBySite(ctx, s1.ID)
		if err != nil {
			return nil, domain.ErrInternal("failed to load site post types", err)
		}
		s2, err := e.GetSite(ctx, siteSlug)
		if err != nil {
			return nil, err
		}
		site, comps, pts = s2, cList, pList
		if s1.ID == s2.ID &&
			s1.SchemaVersion == s2.SchemaVersion &&
			s1.SchemaFingerprint == s2.SchemaFingerprint &&
			s1.UpdatedAt.Equal(s2.UpdatedAt) {
			consistent = true
			break
		}
	}

	for i := range pts {
		populateReferenceSearchEndpoints(pts[i].Slug, "", pts[i].Fields)
	}

	locales := make([]string, len(site.Locales))
	copy(locales, site.Locales)

	var fp string
	if consistent {
		fp = e.cachedSiteSchemaFingerprint(site, comps, pts)
	} else {
		// Under sustained concurrent schema churn, never read from or poison siteFPCache.
		fp = schema.ComputeSiteSchemaFingerprint(comps, pts)
	}

	return &SiteSchemaContract{
		Site: SiteSchemaInfo{
			Slug:          site.Slug,
			Name:          site.Name,
			BaseURL:       site.BaseURL,
			Timezone:      site.Timezone,
			DefaultLocale: site.DefaultLocale,
			Locales:       locales,
			Instruction:   site.Instruction,
		},
		Components:          comps,
		PostTypes:           pts,
		InstructionCoverage: schema.ComputeInstructionCoverage(*site, comps, pts),
		SchemaVersion:       site.SchemaVersion,
		SchemaFingerprint:   fp,
	}, nil
}

func (e *Engine) cachedSiteSchemaFingerprint(site *domain.Site, comps []schema.Component, pts []schema.PostType) string {
	key := siteFPCacheKey{
		siteID:            site.ID,
		schemaVersion:     site.SchemaVersion,
		storedFingerprint: site.SchemaFingerprint,
	}
	e.siteFPCacheMu.RLock()
	if fp, ok := e.siteFPCache[key]; ok {
		e.siteFPCacheMu.RUnlock()
		return fp
	}
	e.siteFPCacheMu.RUnlock()

	liveFP := schema.ComputeSiteSchemaFingerprint(comps, pts)
	e.siteFPCacheMu.Lock()
	if e.siteFPCache == nil || len(e.siteFPCache) >= 256 {
		e.siteFPCache = make(map[siteFPCacheKey]string, 16)
	}
	e.siteFPCache[key] = liveFP
	e.siteFPCacheMu.Unlock()
	return liveFP
}

// GetPostTypeSchema returns a single PostType's schema contract along with the
// transitive closure of components it references and populated reference searchEndpoints.
func (e *Engine) GetPostTypeSchema(ctx context.Context, siteSlug, postTypeSlug string) (*PostTypeSchemaContract, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	pt, err := e.store.PostTypes().GetBySlug(ctx, site.ID, postTypeSlug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("post_type_not_found", fmt.Sprintf("post type %q not found", postTypeSlug))
		}
		return nil, domain.ErrInternal("failed to load post type", err)
	}

	allComps, err := e.store.Components().ListBySite(ctx, site.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to load site components", err)
	}
	compMap := componentSliceToMap(allComps)

	// Collect transitive closure of components referenced by this post type.
	referenced := collectTransitiveComponents(pt.Fields, compMap)
	populateReferenceSearchEndpoints(pt.Slug, "", pt.Fields)

	locales := make([]string, len(site.Locales))
	copy(locales, site.Locales)

	return &PostTypeSchemaContract{
		Site: SiteSchemaInfo{
			Slug:          site.Slug,
			Name:          site.Name,
			BaseURL:       site.BaseURL,
			Timezone:      site.Timezone,
			DefaultLocale: site.DefaultLocale,
			Locales:       locales,
			Instruction:   site.Instruction,
		},
		PostType:          *pt,
		Components:        referenced,
		SchemaVersion:     site.SchemaVersion,
		SchemaFingerprint: site.SchemaFingerprint,
	}, nil
}

// CheckSchemaFingerprint evaluates an If-Schema-Fingerprint precondition against a site.
// - Empty expectedFingerprint: returns nil, nil.
// - Matches current site schemaFingerprint (or current postType fingerprint): returns nil, nil.
// - Historical fingerprint with only non-breaking changes (capability gains): returns warnings, nil.
// - Historical fingerprint with breaking changes or unknown fingerprint: returns 409 schema_drift_detected.
func (e *Engine) CheckSchemaFingerprint(ctx context.Context, siteSlug, expectedFingerprint string) ([]SchemaWarning, error) {
	return e.CheckSchemaFingerprintForPostType(ctx, siteSlug, "", expectedFingerprint)
}

// CheckSchemaFingerprintForPostType evaluates an If-Schema-Fingerprint precondition scoped to
// postTypeSlug when non-empty, preventing a fingerprint from an unrelated post type from bypassing drift detection.
func (e *Engine) CheckSchemaFingerprintForPostType(ctx context.Context, siteSlug, postTypeSlug, expectedFingerprint string) ([]SchemaWarning, error) {
	expectedFingerprint = strings.TrimSpace(expectedFingerprint)
	postTypeSlug = strings.TrimSpace(postTypeSlug)
	if expectedFingerprint == "" {
		return nil, nil
	}

	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	if expectedFingerprint == site.SchemaFingerprint {
		return nil, nil
	}

	siteCacheKey := site.ID + "\x00\x00" + expectedFingerprint + "\x00" + site.SchemaFingerprint
	if cached, ok := e.getSchemaDriftCache(siteCacheKey); ok {
		return cached.warnings, cached.err
	}
	scopeKey := postTypeSlug
	if scopeKey == "" {
		scopeKey = "__unscoped__"
	}
	scopedCacheKey := site.ID + "\x00" + scopeKey + "\x00" + expectedFingerprint + "\x00" + site.SchemaFingerprint
	if cached, ok := e.getSchemaDriftCache(scopedCacheKey); ok {
		return cached.warnings, cached.err
	}

	warnings, siteWide, cacheable, checkErr := e.checkSchemaFingerprintUncached(ctx, site, postTypeSlug, expectedFingerprint)
	// Cache ONLY known historical/current fingerprint outcomes verified against a consistent
	// live snapshot; never cache unknown fingerprints (prevents random-header cache flushing),
	// and store under siteCacheKey ONLY when the result is genuinely site-wide (never let an
	// unscoped request carrying a post-type fingerprint poison siteCacheKey).
	if cacheable {
		targetKey := scopedCacheKey
		if siteWide {
			targetKey = siteCacheKey
		}
		if checkErr == nil {
			e.putSchemaDriftCache(targetKey, schemaDriftCacheEntry{warnings: warnings})
		} else {
			var apiErr *domain.APIError
			if errors.As(checkErr, &apiErr) && apiErr.Status == domain.StatusConflict {
				e.putSchemaDriftCache(targetKey, schemaDriftCacheEntry{err: checkErr})
			}
		}
	}
	return warnings, checkErr
}

const maxSchemaDriftCacheEntries = 256

func (e *Engine) getSchemaDriftCache(key string) (schemaDriftCacheEntry, bool) {
	e.driftCacheMu.RLock()
	defer e.driftCacheMu.RUnlock()
	if e.driftCache == nil {
		return schemaDriftCacheEntry{}, false
	}
	entry, ok := e.driftCache[key]
	return entry, ok
}

func (e *Engine) putSchemaDriftCache(key string, entry schemaDriftCacheEntry) {
	e.driftCacheMu.Lock()
	defer e.driftCacheMu.Unlock()
	if e.driftCache == nil {
		e.driftCache = make(map[string]schemaDriftCacheEntry, 32)
	}
	if _, exists := e.driftCache[key]; !exists {
		if len(e.driftCacheOrder) >= maxSchemaDriftCacheEntries {
			evict := e.driftCacheOrder[0]
			e.driftCacheOrder = e.driftCacheOrder[1:]
			delete(e.driftCache, evict)
		}
		e.driftCacheOrder = append(e.driftCacheOrder, key)
	}
	e.driftCache[key] = entry
}

func (e *Engine) checkSchemaFingerprintUncached(ctx context.Context, site *domain.Site, postTypeSlug, expectedFingerprint string) ([]SchemaWarning, bool, bool, error) {

	curComps, err := e.store.Components().ListBySite(ctx, site.ID)
	if err != nil {
		return nil, false, false, domain.ErrInternal("failed to list components", err)
	}
	curPTs, err := e.store.PostTypes().ListBySite(ctx, site.ID)
	if err != nil {
		return nil, false, false, domain.ErrInternal("failed to list post types", err)
	}
	// Guard against TOCTOU cache poisoning if a schema mutation committed between GetSite
	// and ListBySite: only allow caching when the loaded schema matches site.SchemaFingerprint.
	liveFP := schema.ComputeSiteSchemaFingerprint(curComps, curPTs)
	consistent := liveFP == site.SchemaFingerprint
	effectiveSiteFP := liveFP
	if effectiveSiteFP == "" {
		effectiveSiteFP = site.SchemaFingerprint
	}
	if expectedFingerprint == effectiveSiteFP {
		return nil, true, consistent, nil
	}

	// 1. Check site-level historical snapshots.
	if siteVer, err := e.store.Sites().GetSchemaVersionByFingerprint(ctx, site.ID, expectedFingerprint); err == nil {
		var oldSnap siteSchemaSnapshot
		if unmarshalErr := json.Unmarshal(siteVer.Snapshot, &oldSnap); unmarshalErr != nil {
			return nil, true, false, domain.ErrInternal("failed to decode historical site schema snapshot", unmarshalErr)
		}
		drift := schema.ClassifySiteDrift(oldSnap.Components, curComps, oldSnap.PostTypes, curPTs)
		if !drift.Breaking {
			return []SchemaWarning{{
				Code:                "schema_capability_gain",
				Message:             "site schema has non-breaking capability gains since expected fingerprint",
				ExpectedFingerprint: expectedFingerprint,
				CurrentFingerprint:  effectiveSiteFP,
				Changes:             drift.NonBreakingChanges,
			}}, true, consistent, nil
		}
		return nil, true, consistent, domain.ErrConflictWithDetails(
			"schema_drift_detected",
			"site schema has breaking changes since expected fingerprint; re-fetch /agent/v1/schema before retrying",
			map[string]any{
				"expectedFingerprint": expectedFingerprint,
				"currentFingerprint":  effectiveSiteFP,
				"breakingChanges":     drift.BreakingChanges,
				"nonBreakingChanges":  drift.NonBreakingChanges,
			},
		)
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, false, false, domain.ErrInternal("failed to check site schema history", err)
	}

	// 2. Check exact match against current post type fingerprint (scoped to postTypeSlug when set).
	var targetPT *schema.PostType
	for i := range curPTs {
		if postTypeSlug != "" && curPTs[i].Slug == postTypeSlug {
			targetPT = &curPTs[i]
		}
		if curPTs[i].SchemaFingerprint == expectedFingerprint {
			if postTypeSlug == "" || curPTs[i].Slug == postTypeSlug {
				return nil, false, consistent, nil
			}
			currentFP := effectiveSiteFP
			if targetPT != nil {
				currentFP = targetPT.SchemaFingerprint
			} else {
				for j := range curPTs {
					if curPTs[j].Slug == postTypeSlug {
						currentFP = curPTs[j].SchemaFingerprint
						break
					}
				}
			}
			return nil, false, consistent, domain.ErrConflictWithDetails(
				"schema_drift_detected",
				fmt.Sprintf("expected schema fingerprint belongs to post type %q, not %q", curPTs[i].Slug, postTypeSlug),
				map[string]any{
					"expectedFingerprint": expectedFingerprint,
					"currentFingerprint":  currentFP,
					"siteFingerprint":     effectiveSiteFP,
					"reason":              "post_type_fingerprint_mismatch",
				},
			)
		}
	}

	// 3. Check post-type-level historical snapshots.
	if ptVer, err := e.store.PostTypes().GetSchemaVersionByFingerprint(ctx, site.ID, expectedFingerprint); err == nil {
		oldPT, oldCompMap, hasOldComps, unmarshalErr := decodePostTypeSchemaSnapshot(ptVer.Snapshot)
		if unmarshalErr != nil {
			return nil, false, false, domain.ErrInternal("failed to decode historical post type snapshot", unmarshalErr)
		}
		if postTypeSlug != "" && oldPT.Slug != postTypeSlug {
			currentFP := effectiveSiteFP
			if targetPT != nil {
				currentFP = targetPT.SchemaFingerprint
			}
			return nil, false, consistent, domain.ErrConflictWithDetails(
				"schema_drift_detected",
				fmt.Sprintf("expected schema fingerprint belongs to post type %q, not %q", oldPT.Slug, postTypeSlug),
				map[string]any{
					"expectedFingerprint": expectedFingerprint,
					"currentFingerprint":  currentFP,
					"siteFingerprint":     effectiveSiteFP,
					"reason":              "post_type_fingerprint_mismatch",
				},
			)
		}
		var curPT *schema.PostType
		for i := range curPTs {
			if curPTs[i].ID == oldPT.ID || curPTs[i].Slug == oldPT.Slug {
				curPT = &curPTs[i]
				break
			}
		}
		if curPT == nil {
			return nil, false, consistent, domain.ErrConflictWithDetails(
				"schema_drift_detected",
				fmt.Sprintf("post type %q was deleted since expected fingerprint", oldPT.Slug),
				map[string]any{
					"expectedFingerprint": expectedFingerprint,
					"currentFingerprint":  effectiveSiteFP,
					"breakingChanges": []schema.DriftChange{{
						Field:    "postTypes." + oldPT.Slug,
						Kind:     "post_type_removed",
						Breaking: true,
						Message:  fmt.Sprintf("post type %q was removed", oldPT.Slug),
					}},
				},
			)
		}
		curCompMap := componentSliceToMap(curComps)
		if !hasOldComps {
			oldCompMap = curCompMap
		}
		drift := schema.ClassifyPostTypeDrift(oldPT, *curPT, oldCompMap, curCompMap)
		if !drift.Breaking {
			return []SchemaWarning{{
				Code:                "schema_capability_gain",
				Message:             fmt.Sprintf("post type %q has non-breaking capability gains since expected fingerprint", curPT.Slug),
				ExpectedFingerprint: expectedFingerprint,
				CurrentFingerprint:  curPT.SchemaFingerprint,
				Changes:             drift.NonBreakingChanges,
			}}, false, consistent, nil
		}
		return nil, false, consistent, domain.ErrConflictWithDetails(
			"schema_drift_detected",
			fmt.Sprintf("post type %q has breaking schema changes since expected fingerprint", curPT.Slug),
			map[string]any{
				"expectedFingerprint": expectedFingerprint,
				"currentFingerprint":  curPT.SchemaFingerprint,
				"siteFingerprint":     effectiveSiteFP,
				"breakingChanges":     drift.BreakingChanges,
				"nonBreakingChanges":  drift.NonBreakingChanges,
			},
		)
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, false, false, domain.ErrInternal("failed to check post type schema history", err)
	}

	// 4. Unknown fingerprint (never cached so random-header probing cannot flush the cache).
	return nil, false, false, domain.ErrConflictWithDetails(
		"schema_drift_detected",
		"expected schema fingerprint does not match current or known historical schema",
		map[string]any{
			"expectedFingerprint": expectedFingerprint,
			"currentFingerprint":  effectiveSiteFP,
			"reason":              "unknown_schema_fingerprint",
		},
	)
}

// --- Internal helpers ---

func (e *Engine) countAffectedEntriesTx(ctx context.Context, tx store.SchemaMutationTx, siteID, postTypeSlug string) (int64, error) {
	if e.entryCounter != nil && e.entryCounter != e.store.Entries() {
		return e.entryCounter.CountByPostType(ctx, siteID, postTypeSlug)
	}
	return tx.CountEntriesByPostType(ctx, postTypeSlug)
}

func (e *Engine) bumpSiteSchemaTx(ctx context.Context, tx store.SchemaMutationTx, site *domain.Site, now time.Time) ([]string, error) {
	comps, err := tx.ListComponents(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to reload components for site fingerprint", err)
	}
	pts, err := tx.ListPostTypes(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to reload post types for site fingerprint", err)
	}

	fingerprint := schema.ComputeSiteSchemaFingerprint(comps, pts)
	if comps == nil {
		comps = []schema.Component{}
	}
	if pts == nil {
		pts = []schema.PostType{}
	}
	snapBytes, err := json.Marshal(siteSchemaSnapshot{
		Components: comps,
		PostTypes:  pts,
	})
	if err != nil {
		return nil, domain.ErrInternal("failed to marshal site schema snapshot", err)
	}
	snapRec := &schema.SiteSchemaVersion{
		ID:                domain.NewID(),
		SiteID:            site.ID,
		SchemaFingerprint: fingerprint,
		Snapshot:          snapBytes,
		CreatedAt:         now,
	}
	surrogateKeys := []string{"site:" + site.Slug}
	outboxEv := newOutboxEvent(site.ID, domain.EventSchemaUpdated, "site", site.ID, map[string]any{
		"siteSlug":          site.Slug,
		"schemaFingerprint": fingerprint,
	}, surrogateKeys, now)

	nextVersion, err := tx.BumpSiteSchemaVersion(ctx, fingerprint, snapRec, outboxEv, now)
	if err != nil {
		if errors.Is(err, store.ErrVersionConflict) {
			return nil, domain.ErrConflict("schema_version_conflict", "site schema was concurrently modified")
		}
		return nil, domain.ErrInternal("failed to bump site schema version atomically", err)
	}
	site.SchemaVersion = nextVersion
	site.SchemaFingerprint = fingerprint
	site.UpdatedAt = now
	recordSchemaFingerprintOut(ctx, fingerprint)
	return surrogateKeys, nil
}

func recordPostTypeSchemaVersionTx(ctx context.Context, tx store.SchemaMutationTx, pt schema.PostType, compMap map[string]schema.Component, now time.Time) error {
	referenced := collectTransitiveComponents(pt.Fields, compMap)
	raw, err := json.Marshal(postTypeSchemaSnapshot{
		PostType:   pt,
		Components: referenced,
	})
	if err != nil {
		return domain.ErrInternal("failed to marshal post type snapshot", err)
	}
	ver := &schema.PostTypeSchemaVersion{
		ID:                domain.NewID(),
		PostTypeID:        pt.ID,
		SiteID:            pt.SiteID,
		Version:           pt.SchemaVersion,
		SchemaFingerprint: pt.SchemaFingerprint,
		Snapshot:          raw,
		CreatedAt:         now,
	}
	if err := tx.CreatePostTypeSchemaVersion(ctx, ver); err != nil {
		return domain.ErrInternal("failed to store post type schema version", err)
	}
	return nil
}

const (
	schemaReindexBatchSize         = 250
	schemaUniqueReconcileBatchSize = 1000
)

func postTypeNeedsUniqueOrSingletonReconcile(oldPT, newPT schema.PostType) bool {
	if oldPT.EffectiveKind() != newPT.EffectiveKind() {
		return true
	}
	oldUnique := make(map[string]schema.FieldType)
	for _, f := range oldPT.Fields {
		if f.Unique {
			oldUnique[f.Key] = f.Type
		}
	}
	newUnique := make(map[string]schema.FieldType)
	for _, f := range newPT.Fields {
		if f.Unique {
			newUnique[f.Key] = f.Type
		}
	}
	if len(oldUnique) != len(newUnique) {
		return true
	}
	for k, ot := range oldUnique {
		if nt, ok := newUnique[k]; !ok || nt != ot {
			return true
		}
	}
	return false
}

// ReindexSiteSummary reports counts rebuilt by ReindexSiteEntries.
type ReindexSiteSummary struct {
	SiteSlug  string `json:"siteSlug"`
	PostTypes int    `json:"postTypes"`
	Entries   int    `json:"entries"`
}

// ReindexSiteEntries rebuilds entry_field_index (including embedded _blocks) and
// entry_unique_values for every post type in a site using keyset-paged batches so
// large sites never hit the 15s schema transaction timeout or load all entries into RAM.
func (e *Engine) ReindexSiteEntries(ctx context.Context, siteSlug string) (ReindexSiteSummary, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return ReindexSiteSummary{}, err
	}
	var (
		siteVer  int
		allComps []schema.Component
		allPTs   []schema.PostType
	)
	for attempt := 0; attempt < 4; attempt++ {
		before, bErr := e.store.Sites().GetByID(ctx, site.ID)
		if bErr != nil {
			return ReindexSiteSummary{}, domain.ErrInternal("failed to read site for reindex", bErr)
		}
		allComps, err = e.store.Components().ListBySite(ctx, site.ID)
		if err != nil {
			return ReindexSiteSummary{}, domain.ErrInternal("failed to list components for reindex", err)
		}
		allPTs, err = e.store.PostTypes().ListBySite(ctx, site.ID)
		if err != nil {
			return ReindexSiteSummary{}, domain.ErrInternal("failed to list post types for reindex", err)
		}
		after, aErr := e.store.Sites().GetByID(ctx, site.ID)
		if aErr != nil {
			return ReindexSiteSummary{}, domain.ErrInternal("failed to confirm site schema version for reindex", aErr)
		}
		if before.SchemaVersion == after.SchemaVersion {
			siteVer = before.SchemaVersion
			break
		}
	}
	if siteVer == 0 {
		return ReindexSiteSummary{}, domain.ErrConflict("schema_version_conflict", "site schema changed concurrently during reindex")
	}
	compMap := componentSliceToMap(allComps)
	summary := ReindexSiteSummary{SiteSlug: site.Slug}
	for _, pt := range allPTs {
		count, rErr := e.reindexPostTypeFieldIndexBatched(ctx, site.ID, siteVer, pt, compMap, true, "", 0, nil)
		if rErr != nil {
			return summary, rErr
		}
		_ = e.store.PostTypes().CompleteSchemaReindexJob(ctx, site.ID, pt.ID, pt.SchemaVersion, siteVer, "")
		summary.PostTypes++
		summary.Entries += count
	}
	return summary, nil
}

const (
	schemaReindexInlineMaxBudget   = 500 * time.Millisecond
	schemaReindexInlineMinHeadroom = 500 * time.Millisecond
	schemaReindexUnboundedTimeout  = 15 * time.Second
	schemaReindexBaseBackoff       = 5 * time.Second
	schemaReindexMaxBackoff        = 15 * time.Minute
)

func schemaReindexFailureBackoff(attempts int) time.Duration {
	if attempts <= 1 {
		return schemaReindexBaseBackoff
	}
	shift := min(attempts-1, 10)
	d := schemaReindexBaseBackoff << shift
	if d > schemaReindexMaxBackoff || d <= 0 {
		return schemaReindexMaxBackoff
	}
	return d
}

// drainPostCommitSchemaReindex runs a bounded opportunistic pass of durable post-commit
// field-index rebuilds using a detached context so client disconnects cannot abort indexing
// and slow rebuilds cannot blow past an HTTP request write deadline (leaving remaining pages
// cleanly checkpointed in schema_reindex_jobs for ProcessPendingSchemaReindexJobs).
func (e *Engine) drainPostCommitSchemaReindex(ctx context.Context, siteID string, pts []schema.PostType) {
	if len(pts) == 0 || e.store == nil || e.store.PostTypes() == nil {
		return
	}
	timeout := schemaReindexUnboundedTimeout
	if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
		rem := time.Until(deadline)
		if rem < schemaReindexInlineMinHeadroom {
			return
		}
		timeout = min(schemaReindexInlineMaxBudget, rem/4)
	}
	bgCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	for _, pt := range pts {
		if bgCtx.Err() != nil {
			return
		}
		if _, err := e.drainSchemaReindexJob(bgCtx, siteID, pt.ID, pt.SchemaVersion, 0); err != nil {
			if errors.Is(err, store.ErrSchemaVersionConflict) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				continue
			}
			e.logger.Warn("post-commit schema reindex interrupted; durable job remains queued for worker resume",
				slog.String("site_id", siteID),
				slog.String("post_type_id", pt.ID),
				slog.Int("target_schema_version", pt.SchemaVersion),
				slog.Any("error", err),
			)
		}
	}
}

// ProcessPendingSchemaReindexJobs resumes durable post-commit schema_reindex_jobs in
// version-fenced keyset-paged batches (called periodically by the worker plane). Failing
// jobs back off exponentially so a permanently unindexable (poison) job never starves
// healthy jobs behind it in the queue.
func (e *Engine) ProcessPendingSchemaReindexJobs(ctx context.Context, maxBatchesPerJob int) (int, error) {
	if e.store == nil || e.store.PostTypes() == nil {
		return 0, nil
	}
	now := e.now()
	jobs, err := e.store.PostTypes().ListPendingSchemaReindexJobs(ctx, now, 20)
	if err != nil {
		return 0, err
	}
	totalEntries := 0
	for _, job := range jobs {
		if cErr := ctx.Err(); cErr != nil {
			return totalEntries, cErr
		}
		n, jErr := e.drainSchemaReindexJob(ctx, job.SiteID, job.PostTypeID, job.TargetSchemaVersion, maxBatchesPerJob)
		totalEntries += n
		if jErr != nil && !errors.Is(jErr, store.ErrSchemaVersionConflict) {
			if cErr := ctx.Err(); cErr != nil {
				return totalEntries, cErr
			}
			backoff := schemaReindexFailureBackoff(job.Attempts + 1)
			failNow := e.now()
			_ = e.store.PostTypes().RecordSchemaReindexJobFailure(
				context.WithoutCancel(ctx),
				job.SiteID,
				job.PostTypeID,
				job.TargetSchemaVersion,
				jErr.Error(),
				failNow.Add(backoff),
				failNow,
			)
			e.logger.Warn("schema reindex worker batch failed; backing off job",
				slog.String("site_id", job.SiteID),
				slog.String("post_type_id", job.PostTypeID),
				slog.Int("target_schema_version", job.TargetSchemaVersion),
				slog.Int("attempts", job.Attempts+1),
				slog.Duration("backoff", backoff),
				slog.Any("error", jErr),
			)
		}
	}
	return totalEntries, nil
}

func computeComponentsSnapshotDigest(comps []schema.Component) string {
	if len(comps) == 0 {
		return "empty"
	}
	sorted := make([]schema.Component, len(comps))
	copy(sorted, comps)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Slug < sorted[j].Slug })
	h := sha256.New()
	for _, c := range sorted {
		_, _ = h.Write([]byte(c.Slug))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(c.SchemaFingerprint))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func (e *Engine) drainSchemaReindexJob(ctx context.Context, siteID, postTypeID string, targetSchemaVersion int, maxBatches int) (int, error) {
	totalCount := 0
	const maxComponentRestartPasses = 4
	for pass := 0; pass < maxComponentRestartPasses; pass++ {
		job, err := e.store.PostTypes().GetSchemaReindexJob(ctx, siteID, postTypeID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return totalCount, nil
			}
			return totalCount, err
		}
		if targetSchemaVersion > 0 && job.TargetSchemaVersion != targetSchemaVersion {
			return totalCount, store.ErrSchemaVersionConflict
		}
		targetVer := job.TargetSchemaVersion

		// Take a consistent snapshot of (sites.schema_version, post_types, components) by
		// bracketing the reads with sites.schema_version checks. Because every schema,
		// component, and import schema mutation monotonically bumps sites.schema_version
		// inside RunSchemaMutationTx, before == after guarantees pt and components belong
		// to the exact same siteSchemaVersion fence.
		siteBefore, err := e.store.Sites().GetByID(ctx, siteID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return totalCount, nil
			}
			return totalCount, err
		}

		allPTs, err := e.store.PostTypes().ListBySite(ctx, siteID)
		if err != nil {
			return totalCount, err
		}
		var targetPT *schema.PostType
		for i := range allPTs {
			if allPTs[i].ID == postTypeID {
				targetPT = &allPTs[i]
				break
			}
		}
		if targetPT == nil {
			_ = e.store.PostTypes().CompleteSchemaReindexJob(ctx, siteID, postTypeID, targetVer, siteBefore.SchemaVersion, job.ComponentsDigest)
			return totalCount, nil
		}
		if targetPT.SchemaVersion != targetVer {
			// Leave the job row intact: the superseding schema transaction either bumped
			// target_schema_version or enqueued a fresh job at the newer version.
			return totalCount, store.ErrSchemaVersionConflict
		}

		allComps, err := e.store.Components().ListBySite(ctx, siteID)
		if err != nil {
			return totalCount, err
		}

		siteAfter, err := e.store.Sites().GetByID(ctx, siteID)
		if err != nil {
			return totalCount, err
		}
		if siteAfter.SchemaVersion != siteBefore.SchemaVersion {
			if maxBatches == 0 && ctx.Err() == nil && pass+1 < maxComponentRestartPasses {
				continue
			}
			return totalCount, store.ErrSchemaVersionConflict
		}
		siteVer := siteBefore.SchemaVersion

		compMap := componentSliceToMap(allComps)
		compDigest := computeComponentsSnapshotDigest(allComps)

		// If components changed since an earlier batch checkpointed this job, restart from ""
		// so every entry in the post type is indexed under the same consistent component map.
		startAfterID := job.LastEntryID
		expectedDigest := job.ComponentsDigest
		if startAfterID != "" && expectedDigest != "" && expectedDigest != compDigest {
			startAfterID = ""
		}

		completed := false
		count, err := e.reindexPostTypeFieldIndexBatched(ctx, siteID, siteVer, *targetPT, compMap, false, startAfterID, maxBatches, func(lastID string, done bool) error {
			if done {
				completed = true
				return e.store.PostTypes().CompleteSchemaReindexJob(ctx, siteID, postTypeID, targetVer, siteVer, expectedDigest)
			}
			if advErr := e.store.PostTypes().AdvanceSchemaReindexJob(ctx, siteID, postTypeID, targetVer, siteVer, expectedDigest, lastID, compDigest, e.now()); advErr != nil {
				return advErr
			}
			expectedDigest = compDigest
			return nil
		})
		totalCount += count
		if err != nil {
			if errors.Is(err, store.ErrSchemaVersionConflict) && maxBatches == 0 && ctx.Err() == nil && pass+1 < maxComponentRestartPasses {
				continue
			}
			return totalCount, err
		}
		if !completed && maxBatches == 0 {
			if cErr := e.store.PostTypes().CompleteSchemaReindexJob(ctx, siteID, postTypeID, targetVer, siteVer, expectedDigest); cErr != nil {
				if errors.Is(cErr, store.ErrSchemaVersionConflict) && ctx.Err() == nil && pass+1 < maxComponentRestartPasses {
					continue
				}
				return totalCount, cErr
			}
		}
		return totalCount, nil
	}
	return totalCount, store.ErrSchemaVersionConflict
}

func (e *Engine) reindexPostTypeFieldIndexBatched(
	ctx context.Context,
	siteID string,
	expectedSiteSchemaVersion int,
	pt schema.PostType,
	compMap map[string]schema.Component,
	alsoUnique bool,
	startAfterID string,
	maxBatches int,
	onBatchDone func(lastID string, done bool) error,
) (int, error) {
	total := 0
	batches := 0
	afterID := startAfterID
	for {
		if maxBatches > 0 && batches >= maxBatches {
			return total, nil
		}
		batch, err := e.store.Entries().ListSchemaRecordsAfter(ctx, siteID, pt.ID, afterID, schemaReindexBatchSize)
		if err != nil {
			return total, domain.ErrInternal("failed to page entries for index rebuild", err)
		}
		if len(batch) == 0 {
			if onBatchDone != nil {
				if cbErr := onBatchDone(afterID, true); cbErr != nil {
					return total, cbErr
				}
			}
			break
		}
		expectedVersions := make(map[string]int, len(batch))
		var indexRows []domain.EntryFieldIndexRow
		var uniqueRows []domain.EntryUniqueValueRow
		for _, ent := range batch {
			expectedVersions[ent.ID] = ent.Version
			if alsoUnique {
				uniqueRows = append(uniqueRows, extractEntryUniqueValues(&pt, siteID, ent.ID, ent.Locale, ent.Status, ent.DraftData, ent.PublishedData)...)
			}
			if ent.Status != domain.EntryStatusTrashed {
				indexData := ent.DraftData
				if ent.Status == domain.EntryStatusPublished && ent.PublishedData != nil {
					indexData = ent.PublishedData
				}
				indexRows = append(indexRows, buildFieldIndexRows(siteID, pt.ID, ent.ID, pt, compMap, indexData)...)
			}
		}
		if alsoUnique {
			if err := e.store.Entries().ReplaceEntriesUniqueValuesBatch(ctx, siteID, pt.ID, pt.SchemaVersion, expectedVersions, uniqueRows); err != nil {
				if errors.Is(err, store.ErrSchemaVersionConflict) {
					return total, err
				}
				if errors.Is(err, store.ErrUniqueFieldConflict) {
					return total, domain.ErrConflict("unique_field_conflict", fmt.Sprintf("cannot reindex post type %q: existing entries violate unique field constraints", pt.Slug))
				}
				return total, domain.ErrInternal("failed to rebuild post type unique values batch", err)
			}
		}
		if err := e.store.Entries().ReplaceEntriesFieldIndexBatch(ctx, siteID, pt.ID, pt.SchemaVersion, expectedSiteSchemaVersion, expectedVersions, indexRows); err != nil {
			if errors.Is(err, store.ErrSchemaVersionConflict) {
				return total, err
			}
			return total, domain.ErrInternal("failed to rebuild post type field index batch", err)
		}
		total += len(batch)
		batches++
		afterID = batch[len(batch)-1].ID
		done := len(batch) < schemaReindexBatchSize
		if onBatchDone != nil {
			if cbErr := onBatchDone(afterID, done); cbErr != nil {
				return total, cbErr
			}
		}
		if done {
			break
		}
	}
	return total, nil
}

func reconcilePostTypeUniqueAndSingletonTx(ctx context.Context, tx store.SchemaMutationTx, siteID string, oldPT, newPT schema.PostType) error {
	// 1. Enforce singleton cardinality (<= 1 non-trashed entry per locale) via a fast
	// SQL GROUP BY probe instead of loading all entry JSON payloads into memory.
	if oldPT.EffectiveKind() != schema.PostTypeKindSingleton && newPT.EffectiveKind() == schema.PostTypeKindSingleton {
		dupLocale, hasDup, err := tx.HasDuplicateActiveLocaleEntries(ctx, newPT.ID)
		if err != nil {
			return domain.ErrInternal("failed to check singleton cardinality", err)
		}
		if hasDup {
			return domain.ErrConflictWithDetails(
				"singleton_cardinality_violation",
				fmt.Sprintf("cannot convert post type %q to singleton: locale %q has multiple active entries (at most 1 allowed)", newPT.Slug, dupLocale),
				map[string]any{
					"postType": newPT.Slug,
					"locale":   dupLocale,
				},
			)
		}
	}

	if err := tx.ClearPostTypeUniqueValues(ctx, newPT.ID); err != nil {
		return domain.ErrInternal("failed to clear post type unique values", err)
	}

	uniqueKeys := make([]string, 0)
	for _, f := range newPT.Fields {
		if f.Unique && f.Key != "slug" && f.Type != schema.FieldTypeSlug {
			uniqueKeys = append(uniqueKeys, f.Key)
		}
	}
	if newPT.EffectiveKind() != schema.PostTypeKindSingleton && len(uniqueKeys) == 0 {
		return nil
	}

	// 2. Stream ONLY the projected top-level unique scalar keys in keyset-paged batches
	// of 1000 entries so even 30k x 24KiB sites reconcile rapidly in O(1) RAM without loading rich_html bodies.
	afterID := ""
	for {
		batch, err := tx.ListEntryUniqueFieldValuesAfter(ctx, newPT.ID, uniqueKeys, afterID, schemaUniqueReconcileBatchSize)
		if err != nil {
			return domain.ErrInternal("failed to page unique field values for schema reconciliation", err)
		}
		if len(batch) == 0 {
			break
		}
		batchRows := make([]domain.EntryUniqueValueRow, 0, len(batch)*(len(uniqueKeys)+1))
		for _, ent := range batch {
			batchRows = append(batchRows, extractEntryUniqueValues(&newPT, siteID, ent.ID, ent.Locale, ent.Status, ent.DraftData, ent.PublishedData)...)
		}
		if err := tx.InsertPostTypeUniqueValuesBatch(ctx, newPT.ID, batchRows); err != nil {
			if errors.Is(err, store.ErrUniqueFieldConflict) {
				return domain.ErrConflict("unique_field_conflict", fmt.Sprintf("cannot update post type %q: existing entries violate unique field or singleton constraints", newPT.Slug))
			}
			return domain.ErrInternal("failed to reconcile post type unique values", err)
		}
		afterID = batch[len(batch)-1].ID
		if len(batch) < schemaUniqueReconcileBatchSize {
			break
		}
	}
	return nil
}

func (e *Engine) recordSiteSchemaVersion(ctx context.Context, siteID string, version int, fingerprint string, comps []schema.Component, pts []schema.PostType, now time.Time) error {
	if comps == nil {
		comps = []schema.Component{}
	}
	if pts == nil {
		pts = []schema.PostType{}
	}
	raw, err := json.Marshal(siteSchemaSnapshot{
		Components: comps,
		PostTypes:  pts,
	})
	if err != nil {
		return fmt.Errorf("marshal site schema snapshot: %w", err)
	}
	return e.store.Sites().CreateSchemaVersion(ctx, &schema.SiteSchemaVersion{
		ID:                domain.NewID(),
		SiteID:            siteID,
		Version:           version,
		SchemaFingerprint: fingerprint,
		Snapshot:          raw,
		CreatedAt:         now,
	})
}

func componentSliceToMap(comps []schema.Component) map[string]schema.Component {
	m := make(map[string]schema.Component, len(comps))
	for _, c := range comps {
		m[c.Slug] = c
	}
	return m
}

func cloneFields(in []schema.FieldDefinition) []schema.FieldDefinition {
	if len(in) == 0 {
		return []schema.FieldDefinition{}
	}
	raw, err := json.Marshal(in)
	if err != nil {
		cp := make([]schema.FieldDefinition, len(in))
		copy(cp, in)
		return cp
	}
	var out []schema.FieldDefinition
	if err := json.Unmarshal(raw, &out); err != nil {
		cp := make([]schema.FieldDefinition, len(in))
		copy(cp, in)
		return cp
	}
	return out
}

func populateReferenceSearchEndpoints(postTypeSlug, prefix string, fields []schema.FieldDefinition) {
	for i := range fields {
		f := &fields[i]
		path := f.Key
		if prefix != "" {
			path = prefix + "." + f.Key
		}
		if f.Type == schema.FieldTypeReference {
			f.SearchEndpoint = fmt.Sprintf("/agent/v1/collections/%s/fields/%s/options", postTypeSlug, path)
		}
		if len(f.Constraints.Fields) > 0 {
			populateReferenceSearchEndpoints(postTypeSlug, path, f.Constraints.Fields)
		}
		if f.Constraints.Of != nil {
			populateListItemSearchEndpoints(postTypeSlug, path, f, f.Constraints.Of)
		}
	}
}

func populateListItemSearchEndpoints(postTypeSlug, path string, parent *schema.FieldDefinition, spec *schema.ListItemSpec) {
	if spec == nil {
		return
	}
	if spec.Type == schema.FieldTypeReference && parent != nil && parent.SearchEndpoint == "" {
		parent.SearchEndpoint = fmt.Sprintf("/agent/v1/collections/%s/fields/%s/options", postTypeSlug, path)
	}
	if len(spec.Fields) > 0 {
		populateReferenceSearchEndpoints(postTypeSlug, path, spec.Fields)
	}
	for vi := range spec.Variants {
		v := &spec.Variants[vi]
		if len(v.Fields) > 0 {
			populateReferenceSearchEndpoints(postTypeSlug, path+"."+v.Type, v.Fields)
		}
	}
	if spec.Constraints != nil {
		if len(spec.Constraints.Fields) > 0 {
			populateReferenceSearchEndpoints(postTypeSlug, path, spec.Constraints.Fields)
		}
		if spec.Constraints.Of != nil {
			populateListItemSearchEndpoints(postTypeSlug, path, parent, spec.Constraints.Of)
		}
	}
}

func collectTransitiveComponents(fields []schema.FieldDefinition, compMap map[string]schema.Component) []schema.Component {
	queue := schema.CollectReferencedComponents(fields)
	seen := make(map[string]struct{}, len(queue))
	out := make([]schema.Component, 0, len(queue))
	for len(queue) > 0 {
		slug := queue[0]
		queue = queue[1:]
		if _, ok := seen[slug]; ok {
			continue
		}
		seen[slug] = struct{}{}
		comp, ok := compMap[slug]
		if !ok {
			continue
		}
		out = append(out, comp)
		for _, nested := range schema.CollectReferencedComponents(comp.Fields) {
			if _, ok := seen[nested]; !ok {
				queue = append(queue, nested)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Slug < out[j].Slug
	})
	return out
}
