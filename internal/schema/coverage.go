package schema

import (
	"math"
	"sort"
	"strings"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

// InstructionCoverage reports how thoroughly a site's schema is documented with
// first-class AI instructions across the site, components, post types, and fields.
type InstructionCoverage struct {
	TotalItems        int      `json:"totalItems"`
	DocumentedItems   int      `json:"documentedItems"`
	UndocumentedItems int      `json:"undocumentedItems"`
	CoveragePercent   float64  `json:"coveragePercent"`
	MissingPaths      []string `json:"missingPaths"`
}

// ComputeInstructionCoverage audits instruction coverage across a site, all its
// components, all its post types, and all nested field/variant definitions.
func ComputeInstructionCoverage(site domain.Site, components []Component, postTypes []PostType) InstructionCoverage {
	cov := InstructionCoverage{
		MissingPaths: []string{},
	}

	record := func(path, instruction string) {
		cov.TotalItems++
		if strings.TrimSpace(instruction) != "" {
			cov.DocumentedItems++
		} else {
			cov.UndocumentedItems++
			cov.MissingPaths = append(cov.MissingPaths, path)
		}
	}

	record("site", site.Instruction)

	sortedComps := make([]Component, len(components))
	copy(sortedComps, components)
	sort.Slice(sortedComps, func(i, j int) bool {
		return sortedComps[i].Slug < sortedComps[j].Slug
	})
	for _, c := range sortedComps {
		base := "components." + c.Slug
		record(base, c.Instruction)
		recordFieldsCoverage(base+".fields", c.Fields, record)
	}

	sortedPTs := make([]PostType, len(postTypes))
	copy(sortedPTs, postTypes)
	sort.Slice(sortedPTs, func(i, j int) bool {
		return sortedPTs[i].Slug < sortedPTs[j].Slug
	})
	for _, pt := range sortedPTs {
		base := "postTypes." + pt.Slug
		record(base, pt.Instruction)
		recordFieldsCoverage(base+".fields", pt.Fields, record)
	}

	if cov.TotalItems == 0 {
		cov.CoveragePercent = 100
	} else {
		cov.CoveragePercent = math.Round(float64(cov.DocumentedItems)/float64(cov.TotalItems)*10000) / 100
	}
	return cov
}

func recordFieldsCoverage(base string, fields []FieldDefinition, record func(path, instruction string)) {
	for _, f := range fields {
		fp := base + "." + f.Key
		record(fp, f.Instruction)
		if len(f.Constraints.Fields) > 0 {
			recordFieldsCoverage(fp+".fields", f.Constraints.Fields, record)
		}
		if f.Constraints.Of != nil {
			recordListItemCoverage(fp, f.Constraints.Of, record)
		}
	}
}

func recordListItemCoverage(base string, spec *ListItemSpec, record func(path, instruction string)) {
	if spec == nil {
		return
	}
	if len(spec.Fields) > 0 {
		recordFieldsCoverage(base+".of.fields", spec.Fields, record)
	}
	for _, v := range spec.Variants {
		vp := base + ".variants." + v.Type
		record(vp, v.Instruction)
		if len(v.Fields) > 0 {
			recordFieldsCoverage(vp+".fields", v.Fields, record)
		}
	}
	if spec.Constraints != nil {
		if len(spec.Constraints.Fields) > 0 {
			recordFieldsCoverage(base+".of.constraints.fields", spec.Constraints.Fields, record)
		}
		if spec.Constraints.Of != nil {
			recordListItemCoverage(base+".of.constraints", spec.Constraints.Of, record)
		}
	}
}
