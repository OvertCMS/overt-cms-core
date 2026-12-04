package schema

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
)

// Canonical structural representations for deterministic SHA-256 fingerprinting.
// Purely cosmetic metadata (UI, label, description, instruction, singularName,
// pluralName, timestamps, IDs, schemaVersion, select option labels/instructions,
// variant labels/instructions) is deliberately excluded.

// canonicalComponentRef is a compact, memoized reference to a resolved component's
// canonical structural hash, keeping schema fingerprinting strictly O(V + E) in time
// and memory on arbitrary component DAGs.
type canonicalComponentRef struct {
	Slug string `json:"slug"`
	Hash string `json:"hash"`
}

type canonicalComponent struct {
	Slug       string           `json:"slug"`
	AIWritable bool             `json:"aiWritable"`
	Fields     []canonicalField `json:"fields"`
}

type canonicalPostType struct {
	Slug            string               `json:"slug"`
	Kind            string               `json:"kind"`
	Capabilities    PostTypeCapabilities `json:"capabilities"`
	URLTemplate     string               `json:"urlTemplate,omitempty"`
	DisplayField    string               `json:"displayField,omitempty"`
	SlugSourceField string               `json:"slugSourceField,omitempty"`
	Fields          []canonicalField     `json:"fields"`
}

type canonicalSiteSchema struct {
	Components []canonicalComponent `json:"components"`
	PostTypes  []canonicalPostType  `json:"postTypes"`
}

type canonicalField struct {
	Key          string               `json:"key"`
	Type         FieldType            `json:"type"`
	Required     bool                 `json:"required"`
	RequiredOn   string               `json:"requiredOn"`
	Writable     bool                 `json:"writable"`
	ReadOnly     bool                 `json:"readOnly"`
	AIWritable   bool                 `json:"aiWritable"`
	Filterable   bool                 `json:"filterable"`
	Sortable     bool                 `json:"sortable"`
	Unique       bool                 `json:"unique"`
	Localized    bool                 `json:"localized"`
	Deprecated   bool                 `json:"deprecated"`
	ReplacedBy   string               `json:"replacedBy,omitempty"`
	DefaultValue any                  `json:"defaultValue,omitempty"`
	Constraints  canonicalConstraints `json:"constraints"`
}

type canonicalListVariant struct {
	Type              string                 `json:"type"`
	ComponentRef      string                 `json:"componentRef,omitempty"`
	ResolvedComponent *canonicalComponentRef `json:"resolvedComponent,omitempty"`
	Fields            []canonicalField       `json:"fields,omitempty"`
}

type canonicalListItemSpec struct {
	Type              FieldType              `json:"type,omitempty"`
	ComponentRef      string                 `json:"componentRef,omitempty"`
	ResolvedComponent *canonicalComponentRef `json:"resolvedComponent,omitempty"`
	Fields            []canonicalField       `json:"fields,omitempty"`
	Constraints       *canonicalConstraints  `json:"constraints,omitempty"`
	Variants          []canonicalListVariant `json:"variants,omitempty"`
}

type canonicalConstraints struct {
	// String / Text / Slug
	MinLength    *int   `json:"minLength,omitempty"`
	MaxLength    *int   `json:"maxLength,omitempty"`
	LengthUnit   string `json:"lengthUnit,omitempty"`
	Format       string `json:"format,omitempty"`
	Pattern      string `json:"pattern,omitempty"`
	Trim         bool   `json:"trim,omitempty"`
	MaxLines     *int   `json:"maxLines,omitempty"`
	DisallowHTML bool   `json:"disallowHtml,omitempty"`

	// RichHTML
	MinWords                  *int                    `json:"minWords,omitempty"`
	MaxWords                  *int                    `json:"maxWords,omitempty"`
	MaxBytes                  *int64                  `json:"maxBytes,omitempty"`
	AllowedBlocks             []string                `json:"allowedBlocks,omitempty"`
	AllowedMarks              []string                `json:"allowedMarks,omitempty"`
	AllowedComponents         []string                `json:"allowedComponents,omitempty"`
	ResolvedAllowedComponents []canonicalComponentRef `json:"resolvedAllowedComponents,omitempty"`
	DisallowH1                bool                    `json:"disallowH1,omitempty"`
	AllowInlineMedia          *bool                   `json:"allowInlineMedia,omitempty"`
	AllowEmbeds               *bool                   `json:"allowEmbeds,omitempty"`
	AllowChecklists           *bool                   `json:"allowChecklists,omitempty"`
	Strictness                string                  `json:"strictness,omitempty"`

	// Number
	Integer   bool     `json:"integer,omitempty"`
	Min       *float64 `json:"min,omitempty"`
	Max       *float64 `json:"max,omitempty"`
	Step      *float64 `json:"step,omitempty"`
	Precision *int     `json:"precision,omitempty"`

	// Date / DateTime / Time
	MinDate     string `json:"minDate,omitempty"`
	MaxDate     string `json:"maxDate,omitempty"`
	MinDateTime string `json:"minDateTime,omitempty"`
	MaxDateTime string `json:"maxDateTime,omitempty"`
	MinTime     string `json:"minTime,omitempty"`
	MaxTime     string `json:"maxTime,omitempty"`

	// URL
	AllowedSchemes []string `json:"allowedSchemes,omitempty"`
	AllowedHosts   []string `json:"allowedHosts,omitempty"`
	AllowRelative  bool     `json:"allowRelative,omitempty"`

	// Select
	Multiple    bool     `json:"multiple,omitempty"`
	MinItems    *int     `json:"minItems,omitempty"`
	MaxItems    *int     `json:"maxItems,omitempty"`
	Options     []string `json:"options,omitempty"`
	AllowCustom bool     `json:"allowCustom,omitempty"`

	// Reference
	Targets   []string `json:"targets,omitempty"`
	Integrity string   `json:"integrity,omitempty"`

	// Media
	RequireAlt       *bool    `json:"requireAlt,omitempty"`
	AllowedMimeTypes []string `json:"allowedMimeTypes,omitempty"`
	MinWidth         *int     `json:"minWidth,omitempty"`
	MinHeight        *int     `json:"minHeight,omitempty"`
	AspectRatio      string   `json:"aspectRatio,omitempty"`
	MaxDurationMs    *int64   `json:"maxDurationMs,omitempty"`

	// Object
	ComponentRef      string                 `json:"componentRef,omitempty"`
	ResolvedComponent *canonicalComponentRef `json:"resolvedComponent,omitempty"`
	Fields            []canonicalField       `json:"fields,omitempty"`

	// List
	UniqueItems bool                   `json:"uniqueItems,omitempty"`
	Of          *canonicalListItemSpec `json:"of,omitempty"`

	// JSON
	JSONSchema any `json:"jsonSchema,omitempty"`
}

type fingerprintHasher struct {
	components   map[string]Component
	compHashMemo map[string]string
	inStack      map[string]bool
}

func newFingerprintHasher(components map[string]Component) *fingerprintHasher {
	return &fingerprintHasher{
		components:   components,
		compHashMemo: make(map[string]string, len(components)),
		inStack:      make(map[string]bool),
	}
}

// ComputeComponentFingerprint computes the deterministic SHA-256 fingerprint
// ("sha256:<hex>") of a Component's structural contract.
func ComputeComponentFingerprint(c Component) string {
	h := newFingerprintHasher(nil)
	cc, _ := h.canonicalizeComponent(c)
	return hashCanonical(cc)
}

// ComputeComponentFingerprintWithRefs computes a Component fingerprint resolving
// nested component references when components are supplied.
func ComputeComponentFingerprintWithRefs(c Component, components map[string]Component) string {
	h := newFingerprintHasher(components)
	cc, _ := h.canonicalizeComponent(c)
	return hashCanonical(cc)
}

// ComputePostTypeFingerprint computes the deterministic SHA-256 fingerprint
// ("sha256:<hex>") of a PostType's structural contract, including resolved
// hashes of any referenced components.
func ComputePostTypeFingerprint(pt PostType, components map[string]Component) string {
	h := newFingerprintHasher(components)
	return hashCanonical(h.canonicalizePostType(pt))
}

// ComputeAllFingerprints computes resolved structural fingerprints for every
// Component in components and every PostType in postTypes in a single O(V + E)
// pass sharing one memoized component hash table.
func ComputeAllFingerprints(components map[string]Component, postTypes []PostType) (compFPs map[string]string, ptFPs map[string]string) {
	h := newFingerprintHasher(components)
	compFPs = make(map[string]string, len(components))
	compSlugs := make([]string, 0, len(components))
	for slug := range components {
		compSlugs = append(compSlugs, slug)
	}
	sort.Strings(compSlugs)
	for _, slug := range compSlugs {
		c := components[slug]
		if fp, ok := h.compHashMemo[slug]; ok {
			compFPs[slug] = fp
			continue
		}
		cc, touchedCycle := h.canonicalizeComponent(c)
		fp := hashCanonical(cc)
		if slug != "" && !touchedCycle {
			h.compHashMemo[slug] = fp
		}
		compFPs[slug] = fp
	}
	ptFPs = make(map[string]string, len(postTypes))
	for _, pt := range postTypes {
		ptFPs[pt.Slug] = hashCanonical(h.canonicalizePostType(pt))
	}
	return compFPs, ptFPs
}

// ComputeSiteSchemaFingerprint computes the deterministic SHA-256 fingerprint
// ("sha256:<hex>") of a site's entire schema contract across all components and post types.
func ComputeSiteSchemaFingerprint(components []Component, postTypes []PostType) string {
	compMap := make(map[string]Component, len(components))
	for _, c := range components {
		compMap[c.Slug] = c
	}
	h := newFingerprintHasher(compMap)

	compOrder := make([]int, len(components))
	for i := range compOrder {
		compOrder[i] = i
	}
	slices.SortFunc(compOrder, func(a, b int) int {
		return cmp.Compare(components[a].Slug, components[b].Slug)
	})

	canonComps := make([]canonicalComponent, 0, len(components))
	for _, idx := range compOrder {
		c := components[idx]
		cc, touchedCycle := h.canonicalizeComponent(c)
		if c.Slug != "" && !touchedCycle {
			if _, ok := h.compHashMemo[c.Slug]; !ok {
				h.compHashMemo[c.Slug] = hashCanonical(cc)
			}
		}
		canonComps = append(canonComps, cc)
	}

	ptOrder := make([]int, len(postTypes))
	for i := range ptOrder {
		ptOrder[i] = i
	}
	slices.SortFunc(ptOrder, func(a, b int) int {
		return cmp.Compare(postTypes[a].Slug, postTypes[b].Slug)
	})

	canonPTs := make([]canonicalPostType, 0, len(postTypes))
	for _, idx := range ptOrder {
		canonPTs = append(canonPTs, h.canonicalizePostType(postTypes[idx]))
	}

	return hashCanonical(canonicalSiteSchema{
		Components: canonComps,
		PostTypes:  canonPTs,
	})
}

func hashCanonical(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		// All canonical structs are strictly JSON-serializable.
		panic("schema: failed to marshal canonical fingerprint payload: " + err.Error())
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (h *fingerprintHasher) resolveComponentRef(slug string) (*canonicalComponentRef, bool) {
	if slug == "" || len(h.components) == 0 {
		return nil, false
	}
	if h.inStack[slug] {
		return nil, true
	}
	if cached, ok := h.compHashMemo[slug]; ok {
		return &canonicalComponentRef{Slug: slug, Hash: cached}, false
	}
	comp, ok := h.components[slug]
	if !ok {
		return nil, false
	}
	cc, touchedCycle := h.canonicalizeComponent(comp)
	digest := hashCanonical(cc)
	// Always memoize after completing a component's expansion so even legacy cyclic
	// schemas stay strictly O(V + E) instead of re-expanding shared subgraphs.
	// Traversal order is deterministic (sorted), and acyclic schemas never hit inStack.
	h.compHashMemo[slug] = digest
	return &canonicalComponentRef{Slug: slug, Hash: digest}, touchedCycle
}

func (h *fingerprintHasher) canonicalizeComponent(c Component) (canonicalComponent, bool) {
	if c.Slug != "" {
		h.inStack[c.Slug] = true
		defer delete(h.inStack, c.Slug)
	}
	fields, touchedCycle := h.canonicalizeFields(c.Fields)
	return canonicalComponent{
		Slug:       c.Slug,
		AIWritable: c.IsAIWritable(),
		Fields:     fields,
	}, touchedCycle
}

func (h *fingerprintHasher) canonicalizePostType(pt PostType) canonicalPostType {
	fields, _ := h.canonicalizeFields(pt.Fields)
	return canonicalPostType{
		Slug:            pt.Slug,
		Kind:            pt.EffectiveKind(),
		Capabilities:    pt.Capabilities,
		URLTemplate:     pt.URLTemplate,
		DisplayField:    pt.DisplayField,
		SlugSourceField: pt.SlugSourceField,
		Fields:          fields,
	}
}

func (h *fingerprintHasher) canonicalizeFields(fields []FieldDefinition) ([]canonicalField, bool) {
	if len(fields) == 0 {
		return []canonicalField{}, false
	}
	// Sort index order rather than copying and swapping ~1 KiB FieldDefinition structs.
	order := make([]int, len(fields))
	for i := range order {
		order[i] = i
	}
	if len(order) > 1 {
		slices.SortFunc(order, func(a, b int) int {
			return cmp.Compare(fields[a].Key, fields[b].Key)
		})
	}

	touchedCycle := false
	out := make([]canonicalField, len(order))
	for outIdx, srcIdx := range order {
		f := &fields[srcIdx]
		cc, cyc := h.canonicalizeConstraints(f.Type, f.Constraints)
		if cyc {
			touchedCycle = true
		}
		out[outIdx] = canonicalField{
			Key:          f.Key,
			Type:         f.Type,
			Required:     f.Required,
			RequiredOn:   f.EffectiveRequiredOn(),
			Writable:     f.IsWritable(),
			ReadOnly:     f.ReadOnly,
			AIWritable:   f.IsAIWritable(),
			Filterable:   f.Filterable,
			Sortable:     f.Sortable,
			Unique:       f.Unique,
			Localized:    f.Localized,
			Deprecated:   f.Deprecated,
			ReplacedBy:   f.ReplacedBy,
			DefaultValue: canonicalizeAny(f.DefaultValue),
			Constraints:  cc,
		}
	}
	return out, touchedCycle
}

func (h *fingerprintHasher) canonicalizeConstraints(ft FieldType, c FieldConstraints) (canonicalConstraints, bool) {
	touchedCycle := false
	out := canonicalConstraints{
		MinLength:        c.MinLength,
		MaxLength:        c.MaxLength,
		Pattern:          c.Pattern,
		Trim:             c.Trim,
		MaxLines:         c.MaxLines,
		DisallowHTML:     c.DisallowHTML,
		MinWords:         c.MinWords,
		MaxWords:         c.MaxWords,
		MaxBytes:         c.MaxBytes,
		AllowedBlocks:    sortedUniqueStrings(c.AllowedBlocks),
		AllowedMarks:     sortedUniqueStrings(c.AllowedMarks),
		DisallowH1:       c.DisallowH1,
		Integer:          c.Integer,
		Min:              c.Min,
		Max:              c.Max,
		Step:             c.Step,
		Precision:        c.Precision,
		MinDate:          c.MinDate,
		MaxDate:          c.MaxDate,
		MinDateTime:      c.MinDateTime,
		MaxDateTime:      c.MaxDateTime,
		MinTime:          c.MinTime,
		MaxTime:          c.MaxTime,
		AllowedSchemes:   sortedUniqueStrings(c.AllowedSchemes),
		AllowedHosts:     sortedUniqueStrings(c.AllowedHosts),
		AllowRelative:    c.AllowRelative,
		Multiple:         c.Multiple,
		MinItems:         c.MinItems,
		MaxItems:         c.MaxItems,
		AllowCustom:      c.AllowCustom,
		Targets:          sortedUniqueStrings(c.Targets),
		AllowedMimeTypes: sortedUniqueStrings(c.AllowedMimeTypes),
		MinWidth:         c.MinWidth,
		MinHeight:        c.MinHeight,
		AspectRatio:      c.AspectRatio,
		MaxDurationMs:    c.MaxDurationMs,
		UniqueItems:      c.UniqueItems,
	}

	switch ft {
	case FieldTypeString, FieldTypeText, FieldTypeSlug:
		out.LengthUnit = c.EffectiveLengthUnit()
		if ft == FieldTypeString {
			out.Format = c.EffectiveFormat()
		}
	case FieldTypeRichHTML:
		out.Strictness = c.EffectiveStrictness()
		allowInlineMedia := true
		if c.AllowInlineMedia != nil {
			allowInlineMedia = *c.AllowInlineMedia
		}
		allowEmbeds := c.AllowEmbeds != nil && *c.AllowEmbeds
		allowChecklists := c.AllowChecklists != nil && *c.AllowChecklists
		out.AllowInlineMedia = &allowInlineMedia
		out.AllowEmbeds = &allowEmbeds
		out.AllowChecklists = &allowChecklists
		allowed := sortedUniqueStrings(c.AllowedComponents)
		out.AllowedComponents = allowed
		if len(allowed) > 0 && len(h.components) > 0 {
			resolved := make([]canonicalComponentRef, 0, len(allowed))
			for _, slug := range allowed {
				ref, cyc := h.resolveComponentRef(slug)
				if cyc {
					touchedCycle = true
				}
				if ref != nil {
					resolved = append(resolved, *ref)
				}
			}
			if len(resolved) > 0 {
				out.ResolvedAllowedComponents = resolved
			}
		}
	case FieldTypeSelect:
		if len(c.Options) > 0 {
			vals := make([]string, 0, len(c.Options))
			for _, opt := range c.Options {
				vals = append(vals, opt.Value)
			}
			out.Options = sortedUniqueStrings(vals)
		}
	case FieldTypeReference:
		out.Integrity = c.EffectiveIntegrity()
	case FieldTypeImage, FieldTypeAudio, FieldTypeVideo, FieldTypeFile:
		reqAlt := c.EffectiveRequireAlt(ft)
		out.RequireAlt = &reqAlt
	case FieldTypeObject:
		out.ComponentRef = c.ComponentRef
		if c.ComponentRef != "" {
			ref, cyc := h.resolveComponentRef(c.ComponentRef)
			if cyc {
				touchedCycle = true
			}
			out.ResolvedComponent = ref
		} else if len(c.Fields) > 0 {
			fields, cyc := h.canonicalizeFields(c.Fields)
			if cyc {
				touchedCycle = true
			}
			out.Fields = fields
		}
	case FieldTypeList:
		if c.Of != nil {
			of, cyc := h.canonicalizeListItemSpec(c.Of)
			if cyc {
				touchedCycle = true
			}
			out.Of = of
		}
	case FieldTypeJSON:
		if len(c.JSONSchema) > 0 {
			var parsed any
			if err := json.Unmarshal(c.JSONSchema, &parsed); err == nil {
				out.JSONSchema = parsed
			}
		}
	}

	return out, touchedCycle
}

func (h *fingerprintHasher) canonicalizeListItemSpec(spec *ListItemSpec) (*canonicalListItemSpec, bool) {
	touchedCycle := false
	out := &canonicalListItemSpec{
		Type:         spec.Type,
		ComponentRef: spec.ComponentRef,
	}
	if spec.ComponentRef != "" {
		ref, cyc := h.resolveComponentRef(spec.ComponentRef)
		if cyc {
			touchedCycle = true
		}
		out.ResolvedComponent = ref
	}
	if len(spec.Fields) > 0 {
		fields, cyc := h.canonicalizeFields(spec.Fields)
		if cyc {
			touchedCycle = true
		}
		out.Fields = fields
	}
	if spec.Constraints != nil {
		effType := spec.Type
		if effType == "" {
			switch {
			case spec.Constraints.ComponentRef != "" || len(spec.Constraints.Fields) > 0:
				effType = FieldTypeObject
			case spec.Constraints.Of != nil:
				effType = FieldTypeList
			case len(spec.Constraints.AllowedComponents) > 0:
				effType = FieldTypeRichHTML
			case len(spec.Constraints.Targets) > 0:
				effType = FieldTypeReference
			}
		}
		if effType != "" {
			cc, cyc := h.canonicalizeConstraints(effType, *spec.Constraints)
			if cyc {
				touchedCycle = true
			}
			out.Constraints = &cc
		}
	}
	if len(spec.Variants) > 0 {
		sorted := make([]ListVariant, len(spec.Variants))
		copy(sorted, spec.Variants)
		sort.Slice(sorted, func(i, j int) bool {
			return sorted[i].Type < sorted[j].Type
		})
		variants := make([]canonicalListVariant, 0, len(sorted))
		for _, v := range sorted {
			cv := canonicalListVariant{
				Type:         v.Type,
				ComponentRef: v.ComponentRef,
			}
			if v.ComponentRef != "" {
				ref, cyc := h.resolveComponentRef(v.ComponentRef)
				if cyc {
					touchedCycle = true
				}
				cv.ResolvedComponent = ref
			}
			if len(v.Fields) > 0 {
				fields, cyc := h.canonicalizeFields(v.Fields)
				if cyc {
					touchedCycle = true
				}
				cv.Fields = fields
			}
			variants = append(variants, cv)
		}
		out.Variants = variants
	}
	return out, touchedCycle
}

func canonicalizeAny(v any) any {
	if v == nil {
		return nil
	}
	// Round-trip through JSON so Go maps/structs become deterministic map[string]any
	// which encoding/json marshals with lexicographically sorted keys.
	raw, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return v
	}
	return out
}

func sortedUniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	cp := make([]string, len(in))
	copy(cp, in)
	sort.Strings(cp)
	out := cp[:0]
	for _, s := range cp {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}

func sortStrings(in []string) {
	sort.Strings(in)
}

// canonicalIndexField captures ONLY schema properties that affect entry_unique_values,
// entry_field_index, or embedded _blocks extraction so cosmetic/validation edits
// (e.g. maxLength, required, labels, optional non-indexed fields) never trigger expensive
// full-table entry reconciliation.
type canonicalIndexField struct {
	Key               string                  `json:"k"`
	Type              FieldType               `json:"t"`
	Filterable        bool                    `json:"f,omitempty"`
	Sortable          bool                    `json:"s,omitempty"`
	Unique            bool                    `json:"u,omitempty"`
	ComponentRef      string                  `json:"c,omitempty"`
	ResolvedComponent string                  `json:"rc,omitempty"`
	AllowedComponents []canonicalComponentRef `json:"ac,omitempty"`
	Fields            []canonicalIndexField   `json:"fs,omitempty"`
	Of                *canonicalIndexList     `json:"of,omitempty"`
}

type canonicalIndexList struct {
	Type              FieldType               `json:"t,omitempty"`
	ComponentRef      string                  `json:"c,omitempty"`
	ResolvedComponent string                  `json:"rc,omitempty"`
	Fields            []canonicalIndexField   `json:"fs,omitempty"`
	Of                *canonicalIndexList     `json:"of,omitempty"`
	Variants          []canonicalIndexVariant `json:"vs,omitempty"`
}

type canonicalIndexVariant struct {
	Type              string                `json:"t"`
	ComponentRef      string                `json:"c,omitempty"`
	ResolvedComponent string                `json:"rc,omitempty"`
	Fields            []canonicalIndexField `json:"fs,omitempty"`
}

type indexSigHasher struct {
	components map[string]Component
	compMemo   map[string]string
	activeSCC  map[string]bool
}

func newIndexSigHasher(compMap map[string]Component) *indexSigHasher {
	h := &indexSigHasher{
		components: compMap,
		compMemo:   make(map[string]string, len(compMap)),
	}
	if len(compMap) == 0 {
		return h
	}

	// Precompute canonical index signatures for EVERY component in O(V + E) using Tarjan's
	// strongly-connected components in reverse topological order:
	//   - Acyclic schemas of ANY depth (including deep rich_html allowedComponents chains)
	//     are hashed with ZERO depth truncation.
	//   - Cyclic schemas are hashed canonically per SCC, strictly order-independent and O(V + E).
	slugs := make([]string, 0, len(compMap))
	for slug := range compMap {
		slugs = append(slugs, slug)
	}
	sort.Strings(slugs)

	adj := make(map[string][]string, len(compMap))
	for _, slug := range slugs {
		refs := CollectReferencedComponents(compMap[slug].Fields)
		if len(refs) > 0 {
			adj[slug] = refs
		}
	}

	index := 0
	indices := make(map[string]int, len(compMap))
	lowlink := make(map[string]int, len(compMap))
	onStack := make(map[string]bool, len(compMap))
	stack := make([]string, 0, len(compMap))

	var strongConnect func(v string)
	strongConnect = func(v string) {
		index++
		indices[v] = index
		lowlink[v] = index
		stack = append(stack, v)
		onStack[v] = true

		for _, w := range adj[v] {
			if _, exists := compMap[w]; !exists {
				continue
			}
			if indices[w] == 0 {
				strongConnect(w)
				if lowlink[w] < lowlink[v] {
					lowlink[v] = lowlink[w]
				}
			} else if onStack[w] {
				if indices[w] < lowlink[v] {
					lowlink[v] = indices[w]
				}
			}
		}

		if lowlink[v] == indices[v] {
			var scc []string
			for {
				n := len(stack) - 1
				w := stack[n]
				stack = stack[:n]
				onStack[w] = false
				scc = append(scc, w)
				if w == v {
					break
				}
			}
			h.computeSCC(scc, adj)
		}
	}

	for _, slug := range slugs {
		if indices[slug] == 0 {
			strongConnect(slug)
		}
	}
	return h
}

func (h *indexSigHasher) computeSCC(scc []string, adj map[string][]string) {
	if len(scc) == 1 {
		slug := scc[0]
		selfLoop := false
		for _, nxt := range adj[slug] {
			if nxt == slug {
				selfLoop = true
				break
			}
		}
		if !selfLoop {
			comp := h.components[slug]
			fields := h.extractFields(comp.Fields, false)
			payload := struct {
				HasFields bool                  `json:"hf"`
				Fields    []canonicalIndexField `json:"f,omitempty"`
			}{
				HasFields: len(comp.Fields) > 0,
				Fields:    fields,
			}
			raw, _ := json.Marshal(payload)
			sum := sha256.Sum256(raw)
			h.compMemo[slug] = hex.EncodeToString(sum[:])
			return
		}
	}

	// Cyclic SCC (|SCC| > 1 or self-loop): sort slugs canonically, resolve intra-SCC refs as
	// "scc:<slug>" and external refs via already-computed h.compMemo, hash the whole SCC once,
	// and assign every member an order-independent digest incorporating both its slug and SCC.
	sort.Strings(scc)
	sccSet := make(map[string]bool, len(scc))
	for _, s := range scc {
		sccSet[s] = true
	}
	h.activeSCC = sccSet
	type sccMember struct {
		Slug      string                `json:"s"`
		HasFields bool                  `json:"hf"`
		Fields    []canonicalIndexField `json:"f,omitempty"`
	}
	members := make([]sccMember, 0, len(scc))
	for _, s := range scc {
		comp := h.components[s]
		members = append(members, sccMember{
			Slug:      s,
			HasFields: len(comp.Fields) > 0,
			Fields:    h.extractFields(comp.Fields, false),
		})
	}
	h.activeSCC = nil

	rawSCC, _ := json.Marshal(members)
	sccSum := sha256.Sum256(rawSCC)
	sccDigest := hex.EncodeToString(sccSum[:])
	for _, s := range scc {
		memberSum := sha256.Sum256([]byte("scc:" + s + ":" + sccDigest))
		h.compMemo[s] = hex.EncodeToString(memberSum[:])
	}
}

func (h *indexSigHasher) componentSig(slug string) string {
	if slug == "" || h.components == nil {
		return ""
	}
	if h.activeSCC != nil && h.activeSCC[slug] {
		return "scc:" + slug
	}
	return h.compMemo[slug]
}

func (h *indexSigHasher) extractFields(fields []FieldDefinition, topLevel bool) []canonicalIndexField {
	if len(fields) == 0 {
		return nil
	}
	sorted := make([]FieldDefinition, len(fields))
	copy(sorted, fields)
	slices.SortFunc(sorted, func(a, b FieldDefinition) int { return cmp.Compare(a.Key, b.Key) })

	var out []canonicalIndexField
	for _, f := range sorted {
		isIndexedTop := topLevel && (f.Filterable || f.Sortable || f.Unique)
		switch f.Type {
		case FieldTypeRichHTML:
			cf := canonicalIndexField{
				Key:        f.Key,
				Type:       f.Type,
				Filterable: topLevel && f.Filterable,
				Sortable:   topLevel && f.Sortable,
				Unique:     topLevel && f.Unique,
			}
			if len(f.Constraints.AllowedComponents) > 0 {
				allowed := sortedUniqueStrings(f.Constraints.AllowedComponents)
				for _, slug := range allowed {
					cf.AllowedComponents = append(cf.AllowedComponents, canonicalComponentRef{Slug: slug, Hash: h.componentSig(slug)})
				}
			}
			out = append(out, cf)
		case FieldTypeObject:
			var (
				subFields []canonicalIndexField
				compSig   string
			)
			if len(f.Constraints.Fields) > 0 {
				subFields = h.extractFields(f.Constraints.Fields, false)
			} else if f.Constraints.ComponentRef != "" {
				compSig = h.componentSig(f.Constraints.ComponentRef)
			}
			if isIndexedTop || len(subFields) > 0 || compSig != "" {
				out = append(out, canonicalIndexField{
					Key:               f.Key,
					Type:              f.Type,
					Filterable:        topLevel && f.Filterable,
					Sortable:          topLevel && f.Sortable,
					Unique:            topLevel && f.Unique,
					ComponentRef:      f.Constraints.ComponentRef,
					ResolvedComponent: compSig,
					Fields:            subFields,
				})
			}
		case FieldTypeList:
			of := h.extractList(f.Constraints.Of)
			if isIndexedTop || of != nil {
				out = append(out, canonicalIndexField{
					Key:        f.Key,
					Type:       f.Type,
					Filterable: topLevel && f.Filterable,
					Sortable:   topLevel && f.Sortable,
					Unique:     topLevel && f.Unique,
					Of:         of,
				})
			}
		default:
			if isIndexedTop {
				out = append(out, canonicalIndexField{
					Key:        f.Key,
					Type:       f.Type,
					Filterable: f.Filterable,
					Sortable:   f.Sortable,
					Unique:     f.Unique,
				})
			}
		}
	}
	return out
}

func (h *indexSigHasher) extractList(spec *ListItemSpec) *canonicalIndexList {
	if spec == nil {
		return nil
	}
	if len(spec.Variants) > 0 {
		sorted := make([]ListVariant, len(spec.Variants))
		copy(sorted, spec.Variants)
		slices.SortFunc(sorted, func(a, b ListVariant) int { return cmp.Compare(a.Type, b.Type) })
		var variants []canonicalIndexVariant
		for _, v := range sorted {
			var (
				subFields []canonicalIndexField
				compSig   string
			)
			if len(v.Fields) > 0 {
				subFields = h.extractFields(v.Fields, false)
			} else if v.ComponentRef != "" {
				compSig = h.componentSig(v.ComponentRef)
			}
			if len(subFields) > 0 || compSig != "" {
				variants = append(variants, canonicalIndexVariant{
					Type:              v.Type,
					ComponentRef:      v.ComponentRef,
					ResolvedComponent: compSig,
					Fields:            subFields,
				})
			}
		}
		if len(variants) == 0 {
			return nil
		}
		return &canonicalIndexList{Variants: variants}
	}

	effType := spec.Type
	if effType == "" {
		switch {
		case spec.ComponentRef != "" || len(spec.Fields) > 0:
			effType = FieldTypeObject
		case spec.Constraints != nil && (spec.Constraints.ComponentRef != "" || len(spec.Constraints.Fields) > 0):
			effType = FieldTypeObject
		case spec.Constraints != nil && spec.Constraints.Of != nil:
			effType = FieldTypeList
		}
	}

	switch effType {
	case FieldTypeRichHTML:
		cl := &canonicalIndexList{Type: FieldTypeRichHTML}
		if spec.Constraints != nil && len(spec.Constraints.AllowedComponents) > 0 {
			allowed := sortedUniqueStrings(spec.Constraints.AllowedComponents)
			allowedRefs := make([]canonicalComponentRef, 0, len(allowed))
			for _, slug := range allowed {
				allowedRefs = append(allowedRefs, canonicalComponentRef{Slug: slug, Hash: h.componentSig(slug)})
			}
			cl.Fields = []canonicalIndexField{{Key: "_item", Type: FieldTypeRichHTML, AllowedComponents: allowedRefs}}
		}
		return cl
	case FieldTypeObject:
		fields := spec.Fields
		compRef := spec.ComponentRef
		if len(fields) == 0 && compRef == "" && spec.Constraints != nil {
			fields = spec.Constraints.Fields
			compRef = spec.Constraints.ComponentRef
		}
		var (
			subFields []canonicalIndexField
			compSig   string
		)
		if len(fields) > 0 {
			subFields = h.extractFields(fields, false)
		} else if compRef != "" {
			compSig = h.componentSig(compRef)
		}
		if len(subFields) == 0 && compSig == "" {
			return nil
		}
		return &canonicalIndexList{
			Type:              FieldTypeObject,
			ComponentRef:      compRef,
			ResolvedComponent: compSig,
			Fields:            subFields,
		}
	case FieldTypeList:
		if spec.Constraints != nil && spec.Constraints.Of != nil {
			nested := h.extractList(spec.Constraints.Of)
			if nested != nil {
				return &canonicalIndexList{Type: FieldTypeList, Of: nested}
			}
		}
	}
	return nil
}

// ComputePostTypeIndexSignature returns a deterministic SHA-256 signature over ONLY
// the index-relevant schema properties of pt (kind, top-level indexed/unique fields,
// and reachable rich_html/block extraction paths).
func ComputePostTypeIndexSignature(pt PostType, compMap map[string]Component) string {
	h := newIndexSigHasher(compMap)
	fields := h.extractFields(pt.Fields, true)
	payload := struct {
		Kind   string                `json:"k"`
		Fields []canonicalIndexField `json:"f,omitempty"`
	}{
		Kind:   pt.EffectiveKind(),
		Fields: fields,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ComputeComponentBlockIndexSignature returns a deterministic SHA-256 signature over ONLY
// the rich_html/nested-block extraction paths of comp (including whether comp defines any
// fields, since empty-field components fall back to arbitrary-props block extraction).
func ComputeComponentBlockIndexSignature(comp Component, compMap map[string]Component) string {
	h := newIndexSigHasher(compMap)
	if sig, ok := h.compMemo[comp.Slug]; ok && comp.Slug != "" {
		// Ensure we hash the supplied comp struct directly if it differs from compMap[comp.Slug].
		if existing, exists := compMap[comp.Slug]; exists && existing.SchemaFingerprint == comp.SchemaFingerprint {
			return sig
		}
	}
	fields := h.extractFields(comp.Fields, false)
	payload := struct {
		HasFields bool                  `json:"hf"`
		Fields    []canonicalIndexField `json:"f,omitempty"`
	}{
		HasFields: len(comp.Fields) > 0,
		Fields:    fields,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ComputeAllIndexSignatures computes block-index signatures for all components and
// full index signatures for all postTypes in a single O(V + E) pass sharing one memo table.
func ComputeAllIndexSignatures(compMap map[string]Component, postTypes []PostType) (compBlockSigs map[string]string, ptIndexSigs map[string]string) {
	h := newIndexSigHasher(compMap)
	compBlockSigs = make(map[string]string, len(compMap))
	for slug, sig := range h.compMemo {
		compBlockSigs[slug] = sig
	}
	ptIndexSigs = make(map[string]string, len(postTypes))
	for _, pt := range postTypes {
		fields := h.extractFields(pt.Fields, true)
		payload := struct {
			Kind   string                `json:"k"`
			Fields []canonicalIndexField `json:"f,omitempty"`
		}{
			Kind:   pt.EffectiveKind(),
			Fields: fields,
		}
		raw, _ := json.Marshal(payload)
		sum := sha256.Sum256(raw)
		ptIndexSigs[pt.Slug] = hex.EncodeToString(sum[:])
	}
	return compBlockSigs, ptIndexSigs
}

// HasReachableRichHTML reports whether fields contain any rich_html field directly or
// nested inside objects, lists, list variants, or referenced components.
func HasReachableRichHTML(fields []FieldDefinition, compMap map[string]Component) bool {
	visited := make(map[string]bool)
	var walkFields func([]FieldDefinition) bool
	var walkList func(*ListItemSpec) bool
	walkList = func(spec *ListItemSpec) bool {
		if spec == nil {
			return false
		}
		if len(spec.Variants) > 0 {
			for _, v := range spec.Variants {
				if len(v.Fields) > 0 {
					if walkFields(v.Fields) {
						return true
					}
				} else if v.ComponentRef != "" && !visited[v.ComponentRef] {
					visited[v.ComponentRef] = true
					if c, ok := compMap[v.ComponentRef]; ok && walkFields(c.Fields) {
						return true
					}
				}
			}
			return false
		}
		if spec.Type == FieldTypeRichHTML {
			return true
		}
		if len(spec.Fields) > 0 && walkFields(spec.Fields) {
			return true
		}
		if spec.ComponentRef != "" && !visited[spec.ComponentRef] {
			visited[spec.ComponentRef] = true
			if c, ok := compMap[spec.ComponentRef]; ok && walkFields(c.Fields) {
				return true
			}
		}
		if spec.Constraints != nil {
			if len(spec.Constraints.Fields) > 0 && walkFields(spec.Constraints.Fields) {
				return true
			}
			if spec.Constraints.ComponentRef != "" && !visited[spec.Constraints.ComponentRef] {
				visited[spec.Constraints.ComponentRef] = true
				if c, ok := compMap[spec.Constraints.ComponentRef]; ok && walkFields(c.Fields) {
					return true
				}
			}
			if spec.Constraints.Of != nil && walkList(spec.Constraints.Of) {
				return true
			}
		}
		return false
	}
	walkFields = func(fs []FieldDefinition) bool {
		for _, f := range fs {
			switch f.Type {
			case FieldTypeRichHTML:
				return true
			case FieldTypeObject:
				if len(f.Constraints.Fields) > 0 {
					if walkFields(f.Constraints.Fields) {
						return true
					}
				} else if f.Constraints.ComponentRef != "" && !visited[f.Constraints.ComponentRef] {
					visited[f.Constraints.ComponentRef] = true
					if c, ok := compMap[f.Constraints.ComponentRef]; ok && walkFields(c.Fields) {
						return true
					}
				}
			case FieldTypeList:
				if walkList(f.Constraints.Of) {
					return true
				}
			}
		}
		return false
	}
	return walkFields(fields)
}
