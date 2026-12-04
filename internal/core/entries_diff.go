package core

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

// DiffEntryVersionsInput configures a structured diff between two stored entry versions.
type DiffEntryVersionsInput struct {
	FromVersion   int
	ToVersion     int
	Locale        string
	IncludeValues *bool // Defaults to true when nil.
}

// EntryVersionDiffSummary counts field-level changes between two entry versions.
type EntryVersionDiffSummary struct {
	Added     int `json:"added"`
	Removed   int `json:"removed"`
	Modified  int `json:"modified"`
	Unchanged int `json:"unchanged"`
}

// RichHTMLDiffSummary summarizes prose and embedded <cms-block> changes on a rich_html field.
type RichHTMLDiffSummary struct {
	BeforeWordCount int      `json:"beforeWordCount"`
	AfterWordCount  int      `json:"afterWordCount"`
	WordDelta       int      `json:"wordDelta"`
	BeforeByteLen   int      `json:"beforeByteLen"`
	AfterByteLen    int      `json:"afterByteLen"`
	AddedBlocks     []string `json:"addedBlocks,omitempty"`
	RemovedBlocks   []string `json:"removedBlocks,omitempty"`
}

// EntryFieldDiff describes one added, removed, or modified field between two entry versions.
type EntryFieldDiff struct {
	Field        string               `json:"field"`
	Label        string               `json:"label,omitempty"`
	FieldType    string               `json:"fieldType,omitempty"`
	Change       string               `json:"change"` // "added" | "removed" | "modified"
	Before       any                  `json:"before,omitempty"`
	After        any                  `json:"after,omitempty"`
	RichHTMLDiff *RichHTMLDiffSummary `json:"richHtmlDiff,omitempty"`
}

// EntryVersionDiff is the structured field-level comparison between two historical entry versions.
type EntryVersionDiff struct {
	EntryID       string                  `json:"entryId"`
	PostType      string                  `json:"postType"`
	FromVersion   int                     `json:"fromVersion"`
	ToVersion     int                     `json:"toVersion"`
	FromStatus    string                  `json:"fromStatus"`
	ToStatus      string                  `json:"toStatus"`
	StatusChanged bool                    `json:"statusChanged"`
	FromCreatedAt time.Time               `json:"fromCreatedAt"`
	ToCreatedAt   time.Time               `json:"toCreatedAt"`
	FromActor     domain.Actor            `json:"fromActor"`
	ToActor       domain.Actor            `json:"toActor"`
	Changed       bool                    `json:"changed"`
	Summary       EntryVersionDiffSummary `json:"summary"`
	Fields        []EntryFieldDiff        `json:"fields"`
}

// DiffEntryVersions computes a deterministic, field-level diff between two stored versions of an entry.
// Works in either direction (e.g. fromVersion > toVersion previews a rollback).
func (e *Engine) DiffEntryVersions(ctx context.Context, siteSlug, postTypeSlug, idOrSlug string, input DiffEntryVersionsInput) (*EntryVersionDiff, error) {
	if input.FromVersion <= 0 || input.ToVersion <= 0 {
		return nil, domain.ErrBadRequest("invalid_version", "from and to version numbers must be positive integers")
	}
	if input.FromVersion > math.MaxInt32 || input.ToVersion > math.MaxInt32 {
		return nil, domain.ErrNotFound("version_not_found", "requested version number does not exist")
	}

	site, pt, compMap, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}
	entry, err := e.resolveEntry(ctx, site.ID, pt.Slug, idOrSlug, input.Locale)
	if err != nil {
		return nil, err
	}

	fromVer, err := e.store.Entries().GetVersion(ctx, site.ID, entry.ID, input.FromVersion)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("version_not_found", fmt.Sprintf("version %d not found for entry %q", input.FromVersion, entry.ID))
		}
		return nil, domain.ErrInternal("failed to load source version", err)
	}

	var toVer *domain.EntryVersion
	if input.ToVersion == input.FromVersion {
		toVer = fromVer
	} else {
		toVer, err = e.store.Entries().GetVersion(ctx, site.ID, entry.ID, input.ToVersion)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, domain.ErrNotFound("version_not_found", fmt.Sprintf("version %d not found for entry %q", input.ToVersion, entry.ID))
			}
			return nil, domain.ErrInternal("failed to load target version", err)
		}
	}

	includeValues := true
	if input.IncludeValues != nil {
		includeValues = *input.IncludeValues
	}

	return computeEntryVersionDiff(entry.ID, *pt, compMap, fromVer, toVer, includeValues), nil
}

func computeEntryVersionDiff(
	entryID string,
	pt schema.PostType,
	compMap map[string]schema.Component,
	fromVer *domain.EntryVersion,
	toVer *domain.EntryVersion,
	includeValues bool,
) *EntryVersionDiff {
	fieldByKey := make(map[string]schema.FieldDefinition, len(pt.Fields))
	orderedKeys := make([]string, 0, len(pt.Fields))
	seenKeys := make(map[string]struct{}, len(pt.Fields))

	for _, f := range pt.Fields {
		fieldByKey[f.Key] = f
		orderedKeys = append(orderedKeys, f.Key)
		seenKeys[f.Key] = struct{}{}
	}

	var extraKeys []string
	for k := range fromVer.DataSnapshot {
		if _, ok := seenKeys[k]; !ok {
			seenKeys[k] = struct{}{}
			extraKeys = append(extraKeys, k)
		}
	}
	for k := range toVer.DataSnapshot {
		if _, ok := seenKeys[k]; !ok {
			seenKeys[k] = struct{}{}
			extraKeys = append(extraKeys, k)
		}
	}
	sort.Strings(extraKeys)
	orderedKeys = append(orderedKeys, extraKeys...)

	var summary EntryVersionDiffSummary
	diffs := make([]EntryFieldDiff, 0)

	for _, key := range orderedKeys {
		fromVal, fromExists := fromVer.DataSnapshot[key]
		if fromExists && fromVal == nil {
			fromExists = false
		}
		toVal, toExists := toVer.DataSnapshot[key]
		if toExists && toVal == nil {
			toExists = false
		}

		if !fromExists && !toExists {
			continue
		}
		if fromExists && toExists && CanonicalJSONEqual(fromVal, toVal) {
			summary.Unchanged++
			continue
		}

		var change string
		switch {
		case !fromExists && toExists:
			change = "added"
			summary.Added++
		case fromExists && !toExists:
			change = "removed"
			summary.Removed++
		default:
			change = "modified"
			summary.Modified++
		}

		fd := EntryFieldDiff{
			Field:  key,
			Change: change,
		}
		if fDef, ok := fieldByKey[key]; ok {
			fd.Label = fDef.Label
			fd.FieldType = string(fDef.Type)
			if fDef.Type == schema.FieldTypeRichHTML {
				fromHTML, _ := fromVal.(string)
				toHTML, _ := toVal.(string)
				fd.RichHTMLDiff = computeRichHTMLDiffSummary(fromHTML, toHTML, compMap)
			}
		}
		if includeValues {
			if fromExists {
				fd.Before = fromVal
			}
			if toExists {
				fd.After = toVal
			}
		}
		diffs = append(diffs, fd)
	}

	statusChanged := fromVer.Status != toVer.Status
	return &EntryVersionDiff{
		EntryID:       entryID,
		PostType:      pt.Slug,
		FromVersion:   fromVer.Version,
		ToVersion:     toVer.Version,
		FromStatus:    fromVer.Status,
		ToStatus:      toVer.Status,
		StatusChanged: statusChanged,
		FromCreatedAt: fromVer.CreatedAt,
		ToCreatedAt:   toVer.CreatedAt,
		FromActor:     fromVer.Actor,
		ToActor:       toVer.Actor,
		Changed:       statusChanged || len(diffs) > 0,
		Summary:       summary,
		Fields:        diffs,
	}
}

func computeRichHTMLDiffSummary(beforeHTML, afterHTML string, compMap map[string]schema.Component) *RichHTMLDiffSummary {
	beforeProj := validate.ProjectHTML(beforeHTML)
	afterProj := validate.ProjectHTML(afterHTML)

	beforeCounts := validate.ExtractCMSBlockSlugCountsFromHTML(beforeHTML, compMap)
	afterCounts := validate.ExtractCMSBlockSlugCountsFromHTML(afterHTML, compMap)

	allSlugs := make(map[string]struct{}, len(beforeCounts)+len(afterCounts))
	for s := range beforeCounts {
		allSlugs[s] = struct{}{}
	}
	for s := range afterCounts {
		allSlugs[s] = struct{}{}
	}
	orderedSlugs := make([]string, 0, len(allSlugs))
	for s := range allSlugs {
		orderedSlugs = append(orderedSlugs, s)
	}
	sort.Strings(orderedSlugs)

	var added, removed []string
	for _, s := range orderedSlugs {
		bc := beforeCounts[s]
		ac := afterCounts[s]
		for i := bc; i < ac; i++ {
			added = append(added, s)
		}
		for i := ac; i < bc; i++ {
			removed = append(removed, s)
		}
	}

	return &RichHTMLDiffSummary{
		BeforeWordCount: beforeProj.WordCount,
		AfterWordCount:  afterProj.WordCount,
		WordDelta:       afterProj.WordCount - beforeProj.WordCount,
		BeforeByteLen:   len(beforeHTML),
		AfterByteLen:    len(afterHTML),
		AddedBlocks:     added,
		RemovedBlocks:   removed,
	}
}
