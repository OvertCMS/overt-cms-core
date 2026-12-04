package schemasync

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

// OperationKind enumerates the ordered schema synchronization actions.
type OperationKind string

const (
	OpUpdateSite      OperationKind = "update_site"
	OpCreateComponent OperationKind = "create_component"
	OpUpdateComponent OperationKind = "update_component"
	OpDeleteComponent OperationKind = "delete_component"
	OpCreatePostType  OperationKind = "create_post_type"
	OpUpdatePostType  OperationKind = "update_post_type"
	OpDeletePostType  OperationKind = "delete_post_type"
)

// PlanOptions controls diff/plan computation.
type PlanOptions struct {
	// Prune enables deletion of remote post types and components absent from the desired schema file.
	Prune bool
}

// Operation describes one deterministic change in a schema synchronization plan.
type Operation struct {
	Kind     OperationKind        `json:"kind"`
	Slug     string               `json:"slug"`
	Breaking bool                 `json:"breaking"`
	Summary  string               `json:"summary"`
	Changes  []schema.DriftChange `json:"changes,omitempty"`

	site      *SiteSpec
	component *ComponentSpec
	postType  *PostTypeSpec
}

// Plan is the ordered, dependency-safe set of schema mutations needed to converge current -> desired.
type Plan struct {
	SiteSlug           string      `json:"siteSlug"`
	CurrentFingerprint string      `json:"currentFingerprint"`
	HasChanges         bool        `json:"hasChanges"`
	HasBreaking        bool        `json:"hasBreaking"`
	Operations         []Operation `json:"operations"`
}

// FormatText returns a concise, human- and CI-readable plan summary.
func (p *Plan) FormatText() string {
	var b strings.Builder
	if !p.HasChanges {
		fmt.Fprintf(&b, "No schema changes detected (site=%s, fingerprint=%s).\n",
			sanitizeTerminalText(p.SiteSlug), sanitizeTerminalText(p.CurrentFingerprint))
		return b.String()
	}
	fmt.Fprintf(&b, "Schema plan for site %q (%d operation(s), breaking=%v):\n",
		sanitizeTerminalText(p.SiteSlug), len(p.Operations), p.HasBreaking)
	for _, op := range p.Operations {
		prefix := "~"
		switch op.Kind {
		case OpCreateComponent, OpCreatePostType:
			prefix = "+"
		case OpDeleteComponent, OpDeletePostType:
			prefix = "-"
		}
		tag := ""
		if op.Breaking {
			tag = " [BREAKING]"
		}
		fmt.Fprintf(&b, "  %s %-18s %s%s — %s\n", prefix, op.Kind, sanitizeTerminalText(op.Slug), tag, sanitizeTerminalText(op.Summary))
		for _, ch := range op.Changes {
			chTag := "non-breaking"
			if ch.Breaking {
				chTag = "BREAKING"
			}
			fmt.Fprintf(&b, "      [%s] %s: %s\n", chTag, sanitizeTerminalText(ch.Field), sanitizeTerminalText(ch.Message))
		}
	}
	return b.String()
}

// ComputePlan validates desired locally and computes the exact dependency-ordered
// operations required to converge current to desired.
func ComputePlan(current core.SiteSchemaContract, desired SchemaFile, opts PlanOptions) (*Plan, error) {
	if err := ValidateSchemaFile(desired); err != nil {
		return nil, err
	}

	curComps := make(map[string]schema.Component, len(current.Components))
	for _, c := range current.Components {
		cCopy := c
		cCopy.Normalize()
		curComps[cCopy.Slug] = cCopy
	}
	desComps := make(map[string]schema.Component, len(desired.Components))
	desCompSpecs := make(map[string]ComponentSpec, len(desired.Components))
	for _, cs := range desired.Components {
		comp := cs.toComponent()
		desComps[comp.Slug] = comp
		desCompSpecs[comp.Slug] = cs
	}

	curPTs := make(map[string]schema.PostType, len(current.PostTypes))
	for _, pt := range current.PostTypes {
		ptCopy := pt
		ptCopy.Normalize()
		curPTs[ptCopy.Slug] = ptCopy
	}
	desPTs := make(map[string]schema.PostType, len(desired.PostTypes))
	desPTSpecs := make(map[string]PostTypeSpec, len(desired.PostTypes))
	for _, pts := range desired.PostTypes {
		pt := pts.toPostType()
		desPTs[pt.Slug] = pt
		desPTSpecs[pt.Slug] = pts
	}

	// Guard against accidentally applying a schema file meant for a different site.
	if desired.Site != nil {
		if wantSlug := strings.TrimSpace(desired.Site.Slug); wantSlug != "" && wantSlug != current.Site.Slug {
			return nil, fmt.Errorf("schema file targets site %q, but target site is %q", wantSlug, current.Site.Slug)
		}
	}

	plan := &Plan{
		SiteSlug:           current.Site.Slug,
		CurrentFingerprint: current.SchemaFingerprint,
		Operations:         make([]Operation, 0),
	}

	// Phase 1: Site editorial metadata updates (when desired.Site is provided).
	if desired.Site != nil {
		if changes := diffSiteInfo(current.Site, *desired.Site); len(changes) > 0 {
			specCopy := *desired.Site
			plan.Operations = append(plan.Operations, Operation{
				Kind:    OpUpdateSite,
				Slug:    current.Site.Slug,
				Summary: fmt.Sprintf("update site metadata (%d field(s))", len(changes)),
				Changes: changes,
				site:    &specCopy,
			})
		}
	}

	// Compute unified topological dependency order for desired components (leaf dependencies first,
	// and components dropping references to other changing components ordered before those targets).
	// Simulate step-by-step reference graph validity in O(V + E) (checking cycles, component &
	// post-type object nesting depth, and rich_html block nesting depth). If the primary ordering
	// hits a temporary violation:
	//   1. Try a shrink-before-grow ordering (0 detaches — preserves every component cleanly).
	//   2. Try detaching ONLY edges being removed in desired (`curRefs \ desRefs`).
	//   3. Only as a last resort, detach conflicting kept-ref edges strictly on components that are
	//      actually changing (NEVER touching unchanged components), and ALWAYS build finalOps by
	//      diffing the post-detach state against desired so every detached field is restored and
	//      reruns converge deterministically.
	orderedDesComps := topoSortComponentsForApply(curComps, desComps)
	compOps := buildComponentApplyOps(curComps, desComps, desCompSpecs, orderedDesComps)
	if !simulateComponentOpsValid(curComps, curPTs, compOps) {
		var resolved []Operation
		// 1. Try shrink-before-grow ordering with 0 detaches (handles inline-depth swaps like
		//    a(depth 1)->b(depth 0) becoming a(depth 0)->b(depth 1) without detaching anything).
		shrinkOrder := topoSortComponentsShrinkFirst(curComps, desComps)
		shrinkOps := buildComponentApplyOps(curComps, desComps, desCompSpecs, shrinkOrder)
		if simulateComponentOpsValid(curComps, curPTs, shrinkOps) {
			resolved = shrinkOps
		}
		if len(resolved) == 0 {
			finalOrder := topoSortComponents(desComps)
			// 2. Try detaching ONLY edges being removed in desired (`curRefs \ desRefs`).
			//    After removing dropped edges, try both standard topo order and shrink-first
			//    order so kept references are NEVER unnecessarily detached.
			if dropOps := buildComponentDetachPrePassOps(curComps, desComps, nil); len(dropOps) > 0 {
				postDropComps := applyComponentOpsToMap(curComps, dropOps)
				for _, ord := range [][]string{finalOrder, topoSortComponentsShrinkFirst(postDropComps, desComps)} {
					finalOps := buildComponentApplyOps(postDropComps, desComps, desCompSpecs, ord)
					cand := make([]Operation, 0, len(dropOps)+len(finalOps))
					cand = append(cand, dropOps...)
					cand = append(cand, finalOps...)
					if simulateComponentOpsValid(curComps, curPTs, cand) {
						resolved = cand
						break
					}
				}
			}
		}
		if len(resolved) == 0 {
			// 3. Last resort: iteratively detach only the specific kept reference(s) on
			//    components that actually fail step-by-step validation — never blindly stripping
			//    kept references from unrelated components. Always diff finalOps against the
			//    post-detach state so every detached reference is restored and reruns converge.
			finalOrder := topoSortComponents(desComps)
			workComps := applyComponentOpsToMap(curComps, nil)
			var accumDetach []Operation
			if dropOps := buildComponentDetachPrePassOps(workComps, desComps, nil); len(dropOps) > 0 {
				accumDetach = append(accumDetach, dropOps...)
				workComps = applyComponentOpsToMap(workComps, dropOps)
			}
			conflictTargets := make(map[string]struct{})
			for iter := 0; iter < len(desComps)+1; iter++ {
				finalOps := buildComponentApplyOps(workComps, desComps, desCompSpecs, finalOrder)
				cand := make([]Operation, 0, len(accumDetach)+len(finalOps))
				cand = append(cand, accumDetach...)
				cand = append(cand, finalOps...)
				failSlug, ok := simulateComponentOpsValidWithFailure(curComps, curPTs, cand)
				if ok {
					resolved = cand
					break
				}
				if failSlug == "" {
					break
				}
				if _, already := conflictTargets[failSlug]; already {
					break
				}
				conflictTargets[failSlug] = struct{}{}
				stepDetach := buildComponentDetachPrePassOps(workComps, desComps, conflictTargets)
				if len(stepDetach) == 0 {
					break
				}
				accumDetach = append(accumDetach, stepDetach...)
				workComps = applyComponentOpsToMap(workComps, stepDetach)
			}
		}
		if len(resolved) == 0 {
			return nil, errors.New("cannot construct a valid step-by-step component migration plan without violating component nesting depth or cycle constraints")
		}
		compOps = resolved
	}
	plan.Operations = append(plan.Operations, compOps...)

	// Sort desired post types deterministically by slug.
	desPTSlugs := make([]string, 0, len(desPTs))
	for slug := range desPTs {
		desPTSlugs = append(desPTSlugs, slug)
	}
	sort.Strings(desPTSlugs)

	// Phase 4: Create new post types in topological reference order (targets before referrers).
	newPTs := make(map[string]schema.PostType)
	for _, slug := range desPTSlugs {
		if _, exists := curPTs[slug]; !exists {
			newPTs[slug] = desPTs[slug]
		}
	}
	for _, slug := range topoSortPostTypes(newPTs) {
		spec := desPTSpecs[slug]
		plan.Operations = append(plan.Operations, Operation{
			Kind:     OpCreatePostType,
			Slug:     slug,
			Summary:  fmt.Sprintf("create %s post type %q (%d field(s))", desPTs[slug].EffectiveKind(), slug, len(spec.Fields)),
			postType: &spec,
		})
	}

	// Phase 5: Update existing post types (clears references to soon-to-be-pruned components).
	for _, slug := range desPTSlugs {
		cur, exists := curPTs[slug]
		if !exists {
			continue
		}
		des := desPTs[slug]
		schema.AssignFieldIDs(des.Fields, cur.Fields)
		drift := schema.ClassifyPostTypeDrift(cur, des, curComps, desComps)
		if !postTypeEqualForSync(cur, des) || len(drift.BreakingChanges) > 0 || len(drift.NonBreakingChanges) > 0 {
			allChanges := mergeDriftChanges(drift)
			spec := desPTSpecs[slug]
			spec.Fields = cloneFields(des.Fields)
			summary := fmt.Sprintf("update post type %q (%d change(s))", slug, len(allChanges))
			if len(allChanges) == 0 {
				summary = fmt.Sprintf("update post type %q metadata/order", slug)
			}
			plan.Operations = append(plan.Operations, Operation{
				Kind:     OpUpdatePostType,
				Slug:     slug,
				Breaking: drift.Breaking,
				Summary:  summary,
				Changes:  allChanges,
				postType: &spec,
			})
		}
	}

	if opts.Prune {
		// Phase 6: Delete removed post types first so they release component references.
		var delPTs []string
		for slug := range curPTs {
			if _, keep := desPTs[slug]; !keep {
				delPTs = append(delPTs, slug)
			}
		}
		sort.Strings(delPTs)
		for _, slug := range delPTs {
			plan.Operations = append(plan.Operations, Operation{
				Kind:     OpDeletePostType,
				Slug:     slug,
				Breaking: true,
				Summary:  fmt.Sprintf("delete post type %q (absent from schema file)", slug),
			})
		}

		// Phase 7: Delete removed components in reverse topological order (parents before leaves).
		orderedCurComps := topoSortComponents(curComps)
		for i := len(orderedCurComps) - 1; i >= 0; i-- {
			slug := orderedCurComps[i]
			if _, keep := desComps[slug]; keep {
				continue
			}
			plan.Operations = append(plan.Operations, Operation{
				Kind:     OpDeleteComponent,
				Slug:     slug,
				Breaking: true,
				Summary:  fmt.Sprintf("delete component %q (absent from schema file)", slug),
			})
		}
	}

	plan.HasChanges = len(plan.Operations) > 0
	for _, op := range plan.Operations {
		if op.Breaking {
			plan.HasBreaking = true
			break
		}
	}
	return plan, nil
}

func mergeDriftChanges(drift schema.DriftReport) []schema.DriftChange {
	out := make([]schema.DriftChange, 0, len(drift.BreakingChanges)+len(drift.NonBreakingChanges))
	out = append(out, drift.BreakingChanges...)
	out = append(out, drift.NonBreakingChanges...)
	return out
}

func diffSiteInfo(cur core.SiteSchemaInfo, des SiteSpec) []schema.DriftChange {
	var changes []schema.DriftChange
	if des.Name != "" && strings.TrimSpace(des.Name) != cur.Name {
		changes = append(changes, schema.DriftChange{
			Field: "site.name", Kind: "site_updated", Breaking: false,
			Message:  fmt.Sprintf("site name changed from %q to %q", cur.Name, strings.TrimSpace(des.Name)),
			OldValue: cur.Name, NewValue: strings.TrimSpace(des.Name),
		})
	}
	if des.BaseURL.Set {
		wantBase := ""
		if !des.BaseURL.Null {
			wantBase = strings.TrimSpace(des.BaseURL.Value)
		}
		if wantBase != cur.BaseURL {
			changes = append(changes, schema.DriftChange{
				Field: "site.baseUrl", Kind: "site_updated", Breaking: false,
				Message:  fmt.Sprintf("site baseUrl changed from %q to %q", cur.BaseURL, wantBase),
				OldValue: cur.BaseURL, NewValue: wantBase,
			})
		}
	}
	if des.Timezone != "" && strings.TrimSpace(des.Timezone) != cur.Timezone {
		changes = append(changes, schema.DriftChange{
			Field: "site.timezone", Kind: "site_updated", Breaking: false,
			Message:  fmt.Sprintf("site timezone changed from %q to %q", cur.Timezone, strings.TrimSpace(des.Timezone)),
			OldValue: cur.Timezone, NewValue: strings.TrimSpace(des.Timezone),
		})
	}
	desLocs := normalizeLocales(des.Locales)
	curLocs := normalizeLocales(cur.Locales)
	if des.DefaultLocale != "" {
		wantDefault := strings.TrimSpace(des.DefaultLocale)
		effectiveLocs := desLocs
		if len(effectiveLocs) == 0 {
			effectiveLocs = curLocs
		}
		for _, loc := range effectiveLocs {
			if strings.EqualFold(loc, wantDefault) {
				wantDefault = loc
				break
			}
		}
		if wantDefault != cur.DefaultLocale {
			changes = append(changes, schema.DriftChange{
				Field: "site.defaultLocale", Kind: "site_updated", Breaking: false,
				Message:  fmt.Sprintf("site defaultLocale changed from %q to %q", cur.DefaultLocale, wantDefault),
				OldValue: cur.DefaultLocale, NewValue: wantDefault,
			})
		}
	}
	if len(desLocs) > 0 {
		if !slices.Equal(desLocs, curLocs) {
			changes = append(changes, schema.DriftChange{
				Field: "site.locales", Kind: "site_updated", Breaking: false,
				Message:  fmt.Sprintf("site locales changed from %v to %v", curLocs, desLocs),
				OldValue: curLocs, NewValue: desLocs,
			})
		}
	}
	if des.Instruction.Set {
		wantInstr := ""
		if !des.Instruction.Null {
			wantInstr = des.Instruction.Value
		}
		if wantInstr != cur.Instruction {
			changes = append(changes, schema.DriftChange{
				Field: "site.instruction", Kind: "site_updated", Breaking: false,
				Message: "site instruction updated",
			})
		}
	}
	return changes
}

func componentEqualForSync(a, b schema.Component) bool {
	aNorm := ComponentSpec{
		Slug:        a.Slug,
		Label:       a.Label,
		Instruction: a.Instruction,
		AIWritable:  schema.BoolPtr(a.IsAIWritable()),
		Fields:      sanitizeFieldsForFile(a.Fields),
	}
	bNorm := ComponentSpec{
		Slug:        b.Slug,
		Label:       b.Label,
		Instruction: b.Instruction,
		AIWritable:  schema.BoolPtr(b.IsAIWritable()),
		Fields:      sanitizeFieldsForFile(b.Fields),
	}
	return core.CanonicalJSONEqual(aNorm, bNorm)
}

func postTypeEqualForSync(a, b schema.PostType) bool {
	aCaps := a.Capabilities
	bCaps := b.Capabilities
	aNorm := PostTypeSpec{
		Slug:            a.Slug,
		SingularName:    a.SingularName,
		PluralName:      a.PluralName,
		Kind:            a.EffectiveKind(),
		Instruction:     a.Instruction,
		Capabilities:    &aCaps,
		URLTemplate:     a.URLTemplate,
		DisplayField:    a.DisplayField,
		SlugSourceField: a.SlugSourceField,
		Fields:          sanitizeFieldsForFile(a.Fields),
	}
	bNorm := PostTypeSpec{
		Slug:            b.Slug,
		SingularName:    b.SingularName,
		PluralName:      b.PluralName,
		Kind:            b.EffectiveKind(),
		Instruction:     b.Instruction,
		Capabilities:    &bCaps,
		URLTemplate:     b.URLTemplate,
		DisplayField:    b.DisplayField,
		SlugSourceField: b.SlugSourceField,
		Fields:          sanitizeFieldsForFile(b.Fields),
	}
	return core.CanonicalJSONEqual(aNorm, bNorm)
}

// topoSortComponents returns component slugs ordered so that if component B
// references component A (via ComponentRef or AllowedComponents), A appears before B.
// Ties are broken lexicographically for 100% deterministic output.
func topoSortComponents(comps map[string]schema.Component) []string {
	if len(comps) == 0 {
		return nil
	}
	deps := make(map[string]map[string]struct{}, len(comps))
	dependents := make(map[string][]string, len(comps))
	inDegree := make(map[string]int, len(comps))

	for slug := range comps {
		deps[slug] = make(map[string]struct{})
		inDegree[slug] = 0
	}
	for slug, comp := range comps {
		refs := make(map[string]struct{})
		collectComponentRefs(comp.Fields, refs)
		for ref := range refs {
			if ref == slug {
				continue
			}
			if _, exists := comps[ref]; !exists {
				continue
			}
			if _, dup := deps[slug][ref]; !dup {
				deps[slug][ref] = struct{}{}
				dependents[ref] = append(dependents[ref], slug)
				inDegree[slug]++
			}
		}
	}

	var ready []string
	for slug, deg := range inDegree {
		if deg == 0 {
			ready = append(ready, slug)
		}
	}
	sort.Strings(ready)

	order := make([]string, 0, len(comps))
	for len(ready) > 0 {
		curr := ready[0]
		ready = ready[1:]
		order = append(order, curr)

		nexts := dependents[curr]
		sort.Strings(nexts)
		for _, dep := range nexts {
			inDegree[dep]--
			if inDegree[dep] == 0 {
				ready = append(ready, dep)
				sort.Strings(ready)
			}
		}
	}

	// Deterministic fallback if a cyclic input ever bypassed validation.
	if len(order) < len(comps) {
		seen := make(map[string]struct{}, len(order))
		for _, s := range order {
			seen[s] = struct{}{}
		}
		var rest []string
		for slug := range comps {
			if _, ok := seen[slug]; !ok {
				rest = append(rest, slug)
			}
		}
		sort.Strings(rest)
		order = append(order, rest...)
	}
	return order
}

func normalizeLocales(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, loc := range in {
		loc = strings.TrimSpace(loc)
		if loc == "" {
			continue
		}
		lower := strings.ToLower(loc)
		if _, dup := seen[lower]; dup {
			continue
		}
		seen[lower] = struct{}{}
		out = append(out, loc)
	}
	return out
}

// topoSortComponentsForApply extends topoSortComponents with shrink/drop ordering edges:
// if an existing component A currently references B, drops that reference in desComps,
// and B is also present in desComps, A is ordered before B (when no desired-dependency
// edge conflicts) so depth transfers and direction swaps converge cleanly in a single pass.
func topoSortComponentsForApply(curComps, desComps map[string]schema.Component) []string {
	if len(desComps) == 0 {
		return nil
	}
	inDegree := make(map[string]int, len(desComps))
	dependents := make(map[string][]string, len(desComps))
	edgeExists := make(map[[2]string]struct{})
	addEdge := func(before, after string) {
		if before == after {
			return
		}
		k := [2]string{before, after}
		if _, dup := edgeExists[k]; dup {
			return
		}
		edgeExists[k] = struct{}{}
		dependents[before] = append(dependents[before], after)
		inDegree[after]++
	}
	for slug := range desComps {
		inDegree[slug] = 0
	}
	// 1. Mandatory desired dependency edges: dep -> referrer.
	desRefsBySlug := make(map[string]map[string]struct{}, len(desComps))
	for slug, comp := range desComps {
		refs := make(map[string]struct{})
		collectComponentRefs(comp.Fields, refs)
		desRefsBySlug[slug] = refs
		for dep := range refs {
			if _, exists := desComps[dep]; exists {
				addEdge(dep, slug)
			}
		}
	}
	// 2. Shrink/drop edges: if existing A dropped ref to B (so A does not depend on B in des),
	// update A before B so B can grow deeper or reverse direction to reference A safely.
	for slug, curComp := range curComps {
		if _, inDes := desComps[slug]; !inDes {
			continue
		}
		curRefs := make(map[string]struct{})
		collectComponentRefs(curComp.Fields, curRefs)
		for oldDep := range curRefs {
			if oldDep == slug {
				continue
			}
			if _, depInDes := desComps[oldDep]; !depInDes {
				continue
			}
			if _, stillRef := desRefsBySlug[slug][oldDep]; !stillRef {
				// Only add slug -> oldDep if oldDep doesn't already reach slug via des edges.
				if _, rev := edgeExists[[2]string{oldDep, slug}]; !rev {
					addEdge(slug, oldDep)
				}
			}
		}
	}

	var ready []string
	for slug, deg := range inDegree {
		if deg == 0 {
			ready = append(ready, slug)
		}
	}
	sort.Strings(ready)

	order := make([]string, 0, len(desComps))
	for len(ready) > 0 {
		curr := ready[0]
		ready = ready[1:]
		order = append(order, curr)
		nexts := dependents[curr]
		sort.Strings(nexts)
		for _, dep := range nexts {
			inDegree[dep]--
			if inDegree[dep] == 0 {
				ready = append(ready, dep)
				sort.Strings(ready)
			}
		}
	}
	if len(order) < len(desComps) {
		return topoSortComponents(desComps)
	}
	return order
}

func buildComponentApplyOps(
	curComps, desComps map[string]schema.Component,
	desCompSpecs map[string]ComponentSpec,
	order []string,
) []Operation {
	ops := make([]Operation, 0, len(order))
	for _, slug := range order {
		cur, exists := curComps[slug]
		if !exists {
			spec := desCompSpecs[slug]
			ops = append(ops, Operation{
				Kind:      OpCreateComponent,
				Slug:      slug,
				Summary:   fmt.Sprintf("create component %q (%d field(s))", slug, len(spec.Fields)),
				component: &spec,
			})
			continue
		}
		des := desComps[slug]
		schema.AssignFieldIDs(des.Fields, cur.Fields)
		drift := schema.ClassifyComponentDrift(cur, des, curComps, desComps)
		if !componentEqualForSync(cur, des) || len(drift.BreakingChanges) > 0 || len(drift.NonBreakingChanges) > 0 {
			allChanges := mergeDriftChanges(drift)
			spec := desCompSpecs[slug]
			spec.Fields = cloneFields(des.Fields)
			summary := fmt.Sprintf("update component %q (%d change(s))", slug, len(allChanges))
			if len(allChanges) == 0 {
				summary = fmt.Sprintf("update component %q metadata/order", slug)
			}
			ops = append(ops, Operation{
				Kind:      OpUpdateComponent,
				Slug:      slug,
				Breaking:  drift.Breaking,
				Summary:   summary,
				Changes:   allChanges,
				component: &spec,
			})
		}
	}
	return ops
}

type refEdgeWeight struct {
	objDepth   int
	blockDepth int
}

// collectComponentRefDepths computes a component or post type's maximum inline nesting depth
// and the maximum (objDepth, blockDepth) weight to each referenced component slug in O(|fields|).
// Mirrors internal/schema/validate.go across objects, lists (of.Fields, of.Constraints, variants),
// and rich_html allowedComponents.
func collectComponentRefDepths(fields []schema.FieldDefinition, baseDepth int, refDepths map[string]refEdgeWeight) int {
	maxLocal := baseDepth
	addRef := func(slug string, objD, blockD int) {
		if slug == "" {
			return
		}
		prev, ok := refDepths[slug]
		if !ok {
			refDepths[slug] = refEdgeWeight{objDepth: objD, blockDepth: blockD}
			return
		}
		if objD > prev.objDepth {
			prev.objDepth = objD
		}
		if blockD > prev.blockDepth {
			prev.blockDepth = blockD
		}
		refDepths[slug] = prev
	}
	var walkList func(spec *schema.ListItemSpec, depth int) int
	walkList = func(spec *schema.ListItemSpec, depth int) int {
		if spec == nil {
			return depth
		}
		local := depth
		if len(spec.Variants) > 0 {
			for _, v := range spec.Variants {
				if v.ComponentRef != "" {
					addRef(v.ComponentRef, depth, 0)
				}
				if len(v.Fields) > 0 {
					if sub := collectComponentRefDepths(v.Fields, depth, refDepths); sub > local {
						local = sub
					}
				}
			}
			return local
		}
		if spec.Type == schema.FieldTypeRichHTML && spec.Constraints != nil {
			for _, slug := range spec.Constraints.AllowedComponents {
				addRef(slug, 0, 1)
			}
			return local
		}
		compRef := spec.ComponentRef
		subFields := spec.Fields
		if spec.Constraints != nil {
			if compRef == "" {
				compRef = spec.Constraints.ComponentRef
			}
			if len(subFields) == 0 {
				subFields = spec.Constraints.Fields
			}
		}
		if compRef != "" {
			addRef(compRef, depth, 0)
		}
		if len(subFields) > 0 {
			if sub := collectComponentRefDepths(subFields, depth, refDepths); sub > local {
				local = sub
			}
		}
		if spec.Constraints != nil && spec.Constraints.Of != nil {
			nextD := depth + 1
			if nextD > local {
				local = nextD
			}
			if sub := walkList(spec.Constraints.Of, nextD); sub > local {
				local = sub
			}
		}
		return local
	}

	for _, f := range fields {
		switch f.Type {
		case schema.FieldTypeRichHTML:
			// rich_html allowedComponents add +1 to blockDepth (and 0 to object nesting depth).
			for _, slug := range f.Constraints.AllowedComponents {
				addRef(slug, 0, 1)
			}
		case schema.FieldTypeObject:
			nextD := baseDepth + 1
			if nextD > maxLocal {
				maxLocal = nextD
			}
			if f.Constraints.ComponentRef != "" {
				addRef(f.Constraints.ComponentRef, nextD, 0)
			}
			if len(f.Constraints.Fields) > 0 {
				if sub := collectComponentRefDepths(f.Constraints.Fields, nextD, refDepths); sub > maxLocal {
					maxLocal = sub
				}
			}
		case schema.FieldTypeList:
			if f.Constraints.Of != nil {
				nextD := baseDepth + 1
				if nextD > maxLocal {
					maxLocal = nextD
				}
				if sub := walkList(f.Constraints.Of, nextD); sub > maxLocal {
					maxLocal = sub
				}
			}
		}
	}
	return maxLocal
}

func applyComponentOpsToMap(curComps map[string]schema.Component, ops []Operation) map[string]schema.Component {
	out := make(map[string]schema.Component, len(curComps)+len(ops))
	for k, v := range curComps {
		c := v
		c.Fields = cloneFields(v.Fields)
		out[k] = c
	}
	for _, op := range ops {
		if op.component == nil {
			continue
		}
		switch op.Kind {
		case OpCreateComponent, OpUpdateComponent:
			base := out[op.Slug]
			base.Slug = op.Slug
			base.Label = op.component.Label
			base.Instruction = op.component.Instruction
			if op.component.AIWritable != nil {
				base.AIWritable = schema.BoolPtr(*op.component.AIWritable)
			}
			base.Fields = cloneFields(op.component.Fields)
			out[op.Slug] = base
		case OpDeleteComponent:
			delete(out, op.Slug)
		}
	}
	return out
}

// topoSortComponentsShrinkFirst orders existing components whose reference weights or inline
// nesting depth shrink ahead of components they reference (while always creating new components
// before their referrers). This resolves pure depth-transfer swaps without emitting detach ops.
func topoSortComponentsShrinkFirst(curComps, desComps map[string]schema.Component) []string {
	if len(desComps) == 0 {
		return nil
	}
	inDegree := make(map[string]int, len(desComps))
	dependents := make(map[string][]string, len(desComps))
	edgeExists := make(map[[2]string]struct{})
	addEdge := func(before, after string) {
		if before == after {
			return
		}
		k := [2]string{before, after}
		if _, dup := edgeExists[k]; dup {
			return
		}
		edgeExists[k] = struct{}{}
		dependents[before] = append(dependents[before], after)
		inDegree[after]++
	}
	for slug := range desComps {
		inDegree[slug] = 0
	}
	for slug, desComp := range desComps {
		desRefs := make(map[string]refEdgeWeight)
		desInline := collectComponentRefDepths(desComp.Fields, 0, desRefs)
		curComp, existed := curComps[slug]
		if !existed {
			// New components must still come after any new dependencies they reference.
			for dep := range desRefs {
				if _, depInDes := desComps[dep]; depInDes {
					addEdge(dep, slug)
				}
			}
			continue
		}
		curRefs := make(map[string]refEdgeWeight)
		curInline := collectComponentRefDepths(curComp.Fields, 0, curRefs)
		for dep, dw := range desRefs {
			if _, depInDes := desComps[dep]; !depInDes {
				continue
			}
			if _, depExisted := curComps[dep]; !depExisted {
				// Must create new dependency before updating slug to reference it.
				addEdge(dep, slug)
				continue
			}
			cw, hadCur := curRefs[dep]
			if hadCur && (dw.objDepth < cw.objDepth || dw.blockDepth < cw.blockDepth || desInline < curInline) {
				// slug shrinks its nesting toward existing dep: update slug BEFORE dep grows!
				addEdge(slug, dep)
			} else {
				addEdge(dep, slug)
			}
		}
		for oldDep := range curRefs {
			if _, still := desRefs[oldDep]; !still {
				if _, depInDes := desComps[oldDep]; depInDes {
					addEdge(slug, oldDep)
				}
			}
		}
	}

	var ready []string
	for slug, deg := range inDegree {
		if deg == 0 {
			ready = append(ready, slug)
		}
	}
	sort.Strings(ready)
	order := make([]string, 0, len(desComps))
	for len(ready) > 0 {
		curr := ready[0]
		ready = ready[1:]
		order = append(order, curr)
		nexts := dependents[curr]
		sort.Strings(nexts)
		for _, dep := range nexts {
			inDegree[dep]--
			if inDegree[dep] == 0 {
				ready = append(ready, dep)
				sort.Strings(ready)
			}
		}
	}
	if len(order) < len(desComps) {
		return topoSortComponents(desComps)
	}
	return order
}

// simulateComponentOpsValid verifies in O(V + E) per step (memoized 3-color DAG walk) that every
// intermediate step in ops references only existing components, contains no cycles, and respects
// MaxComponentNestingDepth, MaxPostTypeNestingDepth (for curPTs), and MaxCMSBlockDepth.
func simulateComponentOpsValid(curComps map[string]schema.Component, curPTs map[string]schema.PostType, ops []Operation) bool {
	_, ok := simulateComponentOpsValidWithFailure(curComps, curPTs, ops)
	return ok
}

func simulateComponentOpsValidWithFailure(curComps map[string]schema.Component, curPTs map[string]schema.PostType, ops []Operation) (string, bool) {
	fwd := make(map[string]map[string]refEdgeWeight, len(curComps)+len(ops))
	rev := make(map[string]map[string]refEdgeWeight, len(curComps)+len(ops))
	inlineDepth := make(map[string]int, len(curComps)+len(ops))
	setNode := func(slug string, fields []schema.FieldDefinition) map[string]refEdgeWeight {
		if oldTargets, ok := fwd[slug]; ok {
			for t := range oldTargets {
				if rset := rev[t]; rset != nil {
					delete(rset, slug)
				}
			}
		}
		refDepths := make(map[string]refEdgeWeight)
		inlineDepth[slug] = collectComponentRefDepths(fields, 0, refDepths)
		fwd[slug] = refDepths
		for t, w := range refDepths {
			if rev[t] == nil {
				rev[t] = make(map[string]refEdgeWeight)
			}
			rev[t][slug] = w
		}
		return refDepths
	}
	for slug, c := range curComps {
		setNode(slug, c.Fields)
	}

	// Precompute maximum depth at which any existing PostType directly embeds each component.
	ptMaxRef := make(map[string]refEdgeWeight)
	for _, pt := range curPTs {
		ptRefs := make(map[string]refEdgeWeight)
		_ = collectComponentRefDepths(pt.Fields, 0, ptRefs)
		for slug, w := range ptRefs {
			prev := ptMaxRef[slug]
			if w.objDepth > prev.objDepth {
				prev.objDepth = w.objDepth
			}
			if w.blockDepth > prev.blockDepth {
				prev.blockDepth = w.blockDepth
			}
			ptMaxRef[slug] = prev
		}
	}

	const (
		maxCompDepth = schema.MaxComponentNestingDepth
		maxPTDepth   = schema.MaxPostTypeNestingDepth
		maxBlock     = schema.MaxCMSBlockDepth
	)

	// Memoized 3-color forward analysis: O(V + E) even on dense rich_html chains.
	analyzeFwd := func(start string) (refEdgeWeight, bool) {
		color := make(map[string]uint8)
		memo := make(map[string]refEdgeWeight)
		var walk func(node string) (refEdgeWeight, bool)
		walk = func(node string) (refEdgeWeight, bool) {
			switch color[node] {
			case 1:
				return refEdgeWeight{}, false // cycle
			case 2:
				return memo[node], true
			}
			color[node] = 1
			best := refEdgeWeight{objDepth: inlineDepth[node], blockDepth: 0}
			if best.objDepth > maxCompDepth {
				return best, false
			}
			for target, w := range fwd[node] {
				sub, ok := walk(target)
				if !ok {
					return refEdgeWeight{}, false
				}
				if w.objDepth > 0 {
					od := w.objDepth + sub.objDepth
					if od > best.objDepth {
						best.objDepth = od
					}
					if sub.blockDepth > best.blockDepth {
						best.blockDepth = sub.blockDepth
					}
				}
				if w.blockDepth > 0 {
					bd := w.blockDepth + sub.blockDepth
					if bd > best.blockDepth {
						best.blockDepth = bd
					}
				}
				if best.objDepth > maxCompDepth || best.blockDepth > maxBlock {
					return best, false
				}
			}
			color[node] = 2
			memo[node] = best
			return best, true
		}
		return walk(start)
	}

	// Memoized 3-color reverse analysis: computes max ancestor objDepth/blockDepth (both
	// from ancestor components AND from existing curPTs referencing any ancestor).
	analyzeRev := func(start string) (compAnc refEdgeWeight, ptAnc refEdgeWeight, ok bool) {
		color := make(map[string]uint8)
		compMemo := make(map[string]refEdgeWeight)
		ptMemo := make(map[string]refEdgeWeight)
		var walk func(node string) (refEdgeWeight, refEdgeWeight, bool)
		walk = func(node string) (refEdgeWeight, refEdgeWeight, bool) {
			switch color[node] {
			case 1:
				return refEdgeWeight{}, refEdgeWeight{}, false // cycle
			case 2:
				return compMemo[node], ptMemo[node], true
			}
			color[node] = 1
			bestComp := refEdgeWeight{}
			bestPT := ptMaxRef[node]
			for parent, w := range rev[node] {
				pc, pp, pok := walk(parent)
				if !pok {
					return refEdgeWeight{}, refEdgeWeight{}, false
				}
				if w.objDepth > 0 {
					if od := w.objDepth + pc.objDepth; od > bestComp.objDepth {
						bestComp.objDepth = od
					}
					if pc.blockDepth > bestComp.blockDepth {
						bestComp.blockDepth = pc.blockDepth
					}
					if pp.objDepth > 0 {
						if pod := w.objDepth + pp.objDepth; pod > bestPT.objDepth {
							bestPT.objDepth = pod
						}
					}
					if pp.blockDepth > bestPT.blockDepth {
						bestPT.blockDepth = pp.blockDepth
					}
				}
				if w.blockDepth > 0 {
					if bd := w.blockDepth + pc.blockDepth; bd > bestComp.blockDepth {
						bestComp.blockDepth = bd
					}
					if pbd := w.blockDepth + pp.blockDepth; pbd > bestPT.blockDepth {
						bestPT.blockDepth = pbd
					}
				}
				if bestComp.objDepth > maxCompDepth || bestComp.blockDepth > maxBlock || bestPT.blockDepth > maxBlock {
					return bestComp, bestPT, false
				}
			}
			color[node] = 2
			compMemo[node] = bestComp
			ptMemo[node] = bestPT
			return bestComp, bestPT, true
		}
		return walk(start)
	}

	for _, op := range ops {
		if op.component == nil {
			continue
		}
		nextTargets := make(map[string]refEdgeWeight)
		_ = collectComponentRefDepths(op.component.Fields, 0, nextTargets)
		for target := range nextTargets {
			if target == op.Slug {
				return op.Slug, false
			}
			if _, exists := fwd[target]; !exists {
				return op.Slug, false
			}
		}
		if op.Kind == OpCreateComponent {
			setNode(op.Slug, op.component.Fields)
			if _, ok := analyzeFwd(op.Slug); !ok {
				return op.Slug, false
			}
			continue
		}
		if op.Kind == OpUpdateComponent {
			setNode(op.Slug, op.component.Fields)
			fd, ok := analyzeFwd(op.Slug)
			if !ok {
				return op.Slug, false
			}
			rc, rp, ok := analyzeRev(op.Slug)
			if !ok {
				return op.Slug, false
			}
			if fd.objDepth+rc.objDepth > maxCompDepth || fd.blockDepth+rc.blockDepth > maxBlock {
				return op.Slug, false
			}
			if rp.objDepth > 0 && fd.objDepth+rp.objDepth > maxPTDepth {
				return op.Slug, false
			}
			if rp.blockDepth > 0 && fd.blockDepth+rp.blockDepth > maxBlock {
				return op.Slug, false
			}
		}
	}
	return "", true
}

func stripComponentRefsFromFields(fields []schema.FieldDefinition, targetsToStrip map[string]struct{}, prefix string) ([]schema.FieldDefinition, []schema.DriftChange) {
	kept := make([]schema.FieldDefinition, 0, len(fields))
	var changes []schema.DriftChange
	for _, f := range fields {
		path := f.Key
		if prefix != "" {
			path = prefix + "." + f.Key
		}
		switch f.Type {
		case schema.FieldTypeRichHTML:
			if len(f.Constraints.AllowedComponents) > 0 {
				var rem []string
				var removed []string
				for _, slug := range f.Constraints.AllowedComponents {
					if _, strip := targetsToStrip[slug]; strip {
						removed = append(removed, slug)
					} else {
						rem = append(rem, slug)
					}
				}
				if len(removed) > 0 {
					fCopy := f
					fCopy.Constraints.AllowedComponents = rem
					kept = append(kept, fCopy)
					changes = append(changes, schema.DriftChange{
						Field:    path,
						Kind:     "component_ref_temporarily_detached",
						Breaking: true,
						Message:  fmt.Sprintf("temporarily detach allowedComponents [%s] on %q", strings.Join(removed, ", "), path),
					})
					continue
				}
			}
			kept = append(kept, f)
		case schema.FieldTypeObject:
			if f.Constraints.ComponentRef != "" {
				if _, strip := targetsToStrip[f.Constraints.ComponentRef]; strip {
					changes = append(changes, schema.DriftChange{
						Field:    path,
						Kind:     "field_temporarily_detached",
						Breaking: true,
						Message:  fmt.Sprintf("temporarily detach field %q (componentRef %q)", path, f.Constraints.ComponentRef),
					})
					continue
				}
			}
			if len(f.Constraints.Fields) > 0 {
				sub, subChanges := stripComponentRefsFromFields(f.Constraints.Fields, targetsToStrip, path)
				if len(subChanges) > 0 {
					changes = append(changes, subChanges...)
					if len(sub) == 0 {
						changes = append(changes, schema.DriftChange{
							Field:    path,
							Kind:     "field_temporarily_detached",
							Breaking: true,
							Message:  fmt.Sprintf("temporarily detach object field %q (all child fields detached)", path),
						})
						continue
					}
					fCopy := f
					fCopy.Constraints.Fields = sub
					kept = append(kept, fCopy)
					continue
				}
			}
			kept = append(kept, f)
		case schema.FieldTypeList:
			if f.Constraints.Of != nil {
				of := *f.Constraints.Of
				if len(of.Variants) > 0 {
					var keptVars []schema.ListVariant
					var varChanges []schema.DriftChange
					for _, v := range of.Variants {
						if v.ComponentRef != "" {
							if _, strip := targetsToStrip[v.ComponentRef]; strip {
								varChanges = append(varChanges, schema.DriftChange{
									Field:    path + "." + v.Type,
									Kind:     "variant_temporarily_detached",
									Breaking: true,
									Message:  fmt.Sprintf("temporarily detach variant %q on %q (componentRef %q)", v.Type, path, v.ComponentRef),
								})
								continue
							}
						}
						if len(v.Fields) > 0 {
							sub, subChanges := stripComponentRefsFromFields(v.Fields, targetsToStrip, path+"."+v.Type)
							if len(subChanges) > 0 {
								varChanges = append(varChanges, subChanges...)
								if len(sub) == 0 {
									varChanges = append(varChanges, schema.DriftChange{
										Field:    path + "." + v.Type,
										Kind:     "variant_temporarily_detached",
										Breaking: true,
										Message:  fmt.Sprintf("temporarily detach variant %q on %q (all child fields detached)", v.Type, path),
									})
									continue
								}
								vCopy := v
								vCopy.Fields = sub
								keptVars = append(keptVars, vCopy)
								continue
							}
						}
						keptVars = append(keptVars, v)
					}
					if len(varChanges) > 0 {
						changes = append(changes, varChanges...)
						if len(keptVars) == 0 {
							changes = append(changes, schema.DriftChange{
								Field:    path,
								Kind:     "field_temporarily_detached",
								Breaking: true,
								Message:  fmt.Sprintf("temporarily detach list field %q (all variants detached)", path),
							})
							continue
						}
						of.Variants = keptVars
						fCopy := f
						fCopy.Constraints.Of = &of
						kept = append(kept, fCopy)
						continue
					}
				} else {
					compRef := of.ComponentRef
					if compRef == "" && of.Constraints != nil {
						compRef = of.Constraints.ComponentRef
					}
					if compRef != "" {
						if _, strip := targetsToStrip[compRef]; strip {
							changes = append(changes, schema.DriftChange{
								Field:    path,
								Kind:     "field_temporarily_detached",
								Breaking: true,
								Message:  fmt.Sprintf("temporarily detach list field %q (componentRef %q)", path, compRef),
							})
							continue
						}
					}
					if len(of.Fields) > 0 {
						sub, subChanges := stripComponentRefsFromFields(of.Fields, targetsToStrip, path)
						if len(subChanges) > 0 {
							changes = append(changes, subChanges...)
							if len(sub) == 0 {
								changes = append(changes, schema.DriftChange{
									Field:    path,
									Kind:     "field_temporarily_detached",
									Breaking: true,
									Message:  fmt.Sprintf("temporarily detach list field %q (all item fields detached)", path),
								})
								continue
							}
							of.Fields = sub
							fCopy := f
							fCopy.Constraints.Of = &of
							kept = append(kept, fCopy)
							continue
						}
					} else if of.Constraints != nil && len(of.Constraints.Fields) > 0 {
						sub, subChanges := stripComponentRefsFromFields(of.Constraints.Fields, targetsToStrip, path)
						if len(subChanges) > 0 {
							changes = append(changes, subChanges...)
							if len(sub) == 0 {
								changes = append(changes, schema.DriftChange{
									Field:    path,
									Kind:     "field_temporarily_detached",
									Breaking: true,
									Message:  fmt.Sprintf("temporarily detach list field %q (all item fields detached)", path),
								})
								continue
							}
							cCopy := *of.Constraints
							cCopy.Fields = sub
							of.Constraints = &cCopy
							fCopy := f
							fCopy.Constraints.Of = &of
							kept = append(kept, fCopy)
							continue
						}
					}
				}
			}
			kept = append(kept, f)
		default:
			kept = append(kept, f)
		}
	}
	return kept, changes
}

func buildComponentDetachPrePassOps(curComps, desComps map[string]schema.Component, conflictTargets map[string]struct{}) []Operation {
	slugs := make([]string, 0, len(curComps))
	for slug := range curComps {
		if _, inDes := desComps[slug]; inDes {
			slugs = append(slugs, slug)
		}
	}
	sort.Strings(slugs)
	var detach []Operation
	for _, slug := range slugs {
		cur := curComps[slug]
		des := desComps[slug]
		curRefs := make(map[string]struct{})
		collectComponentRefs(cur.Fields, curRefs)
		if len(curRefs) == 0 {
			continue
		}
		desRefs := make(map[string]struct{})
		collectComponentRefs(des.Fields, desRefs)
		toStrip := make(map[string]struct{})
		for ref := range curRefs {
			if _, still := desRefs[ref]; !still {
				toStrip[ref] = struct{}{}
			} else if len(conflictTargets) > 0 {
				// Only strip a kept reference if either this slug or the referenced target
				// is explicitly identified as a failing node in simulation — never strip
				// unrelated components' kept references.
				_, selfConflict := conflictTargets[slug]
				_, refConflict := conflictTargets[ref]
				if selfConflict || refConflict {
					toStrip[ref] = struct{}{}
				}
			}
		}
		if len(toStrip) == 0 {
			continue
		}
		detachedFields, changes := stripComponentRefsFromFields(cur.Fields, toStrip, "")
		if len(changes) == 0 {
			continue
		}
		aiW := cur.IsAIWritable()
		detachSpec := ComponentSpec{
			Slug:        cur.Slug,
			Label:       cur.Label,
			Instruction: cur.Instruction,
			AIWritable:  &aiW,
			Fields:      detachedFields,
		}
		detach = append(detach, Operation{
			Kind:      OpUpdateComponent,
			Slug:      slug,
			Breaking:  true,
			Summary:   fmt.Sprintf("prepare component %q for reference graph reorder (%d field detach(es))", slug, len(changes)),
			Changes:   changes,
			component: &detachSpec,
		})
	}
	return detach
}

func topoSortPostTypes(pts map[string]schema.PostType) []string {
	if len(pts) == 0 {
		return nil
	}
	inDegree := make(map[string]int, len(pts))
	dependents := make(map[string][]string, len(pts))
	for slug := range pts {
		inDegree[slug] = 0
	}
	for slug, pt := range pts {
		refs := make(map[string]struct{})
		collectPostTypeRefTargets(pt.Fields, refs)
		for target := range refs {
			if target == slug {
				continue
			}
			if _, exists := pts[target]; exists {
				dependents[target] = append(dependents[target], slug)
				inDegree[slug]++
			}
		}
	}
	var ready []string
	for slug, deg := range inDegree {
		if deg == 0 {
			ready = append(ready, slug)
		}
	}
	sort.Strings(ready)
	order := make([]string, 0, len(pts))
	for len(ready) > 0 {
		curr := ready[0]
		ready = ready[1:]
		order = append(order, curr)
		nexts := dependents[curr]
		sort.Strings(nexts)
		for _, dep := range nexts {
			inDegree[dep]--
			if inDegree[dep] == 0 {
				ready = append(ready, dep)
				sort.Strings(ready)
			}
		}
	}
	if len(order) < len(pts) {
		seen := make(map[string]struct{}, len(order))
		for _, s := range order {
			seen[s] = struct{}{}
		}
		var rest []string
		for slug := range pts {
			if _, ok := seen[slug]; !ok {
				rest = append(rest, slug)
			}
		}
		sort.Strings(rest)
		order = append(order, rest...)
	}
	return order
}

func collectPostTypeRefTargets(fields []schema.FieldDefinition, out map[string]struct{}) {
	for _, f := range fields {
		for _, tgt := range f.Constraints.Targets {
			if tgt != "" {
				out[tgt] = struct{}{}
			}
		}
		if len(f.Constraints.Fields) > 0 {
			collectPostTypeRefTargets(f.Constraints.Fields, out)
		}
		if f.Constraints.Of != nil {
			collectListPostTypeRefTargets(f.Constraints.Of, out)
		}
	}
}

func collectListPostTypeRefTargets(spec *schema.ListItemSpec, out map[string]struct{}) {
	if spec == nil {
		return
	}
	if len(spec.Fields) > 0 {
		collectPostTypeRefTargets(spec.Fields, out)
	}
	for _, v := range spec.Variants {
		if len(v.Fields) > 0 {
			collectPostTypeRefTargets(v.Fields, out)
		}
	}
	if spec.Constraints != nil {
		for _, tgt := range spec.Constraints.Targets {
			if tgt != "" {
				out[tgt] = struct{}{}
			}
		}
		if len(spec.Constraints.Fields) > 0 {
			collectPostTypeRefTargets(spec.Constraints.Fields, out)
		}
		if spec.Constraints.Of != nil {
			collectListPostTypeRefTargets(spec.Constraints.Of, out)
		}
	}
}

func collectComponentRefs(fields []schema.FieldDefinition, out map[string]struct{}) {
	for _, f := range fields {
		if f.Constraints.ComponentRef != "" {
			out[f.Constraints.ComponentRef] = struct{}{}
		}
		for _, ac := range f.Constraints.AllowedComponents {
			if ac != "" {
				out[ac] = struct{}{}
			}
		}
		if len(f.Constraints.Fields) > 0 {
			collectComponentRefs(f.Constraints.Fields, out)
		}
		if f.Constraints.Of != nil {
			collectListComponentRefs(f.Constraints.Of, out)
		}
	}
}

func collectListComponentRefs(spec *schema.ListItemSpec, out map[string]struct{}) {
	if spec == nil {
		return
	}
	if spec.ComponentRef != "" {
		out[spec.ComponentRef] = struct{}{}
	}
	if len(spec.Fields) > 0 {
		collectComponentRefs(spec.Fields, out)
	}
	for _, v := range spec.Variants {
		if v.ComponentRef != "" {
			out[v.ComponentRef] = struct{}{}
		}
		if len(v.Fields) > 0 {
			collectComponentRefs(v.Fields, out)
		}
	}
	if spec.Constraints != nil {
		if spec.Constraints.ComponentRef != "" {
			out[spec.Constraints.ComponentRef] = struct{}{}
		}
		for _, ac := range spec.Constraints.AllowedComponents {
			if ac != "" {
				out[ac] = struct{}{}
			}
		}
		if len(spec.Constraints.Fields) > 0 {
			collectComponentRefs(spec.Constraints.Fields, out)
		}
		if spec.Constraints.Of != nil {
			collectListComponentRefs(spec.Constraints.Of, out)
		}
	}
}
