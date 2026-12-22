package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

const (
	PortableFormatName    = "overtcms-ndjson"
	PortableFormatVersion = 1

	maxPortableRecordBytes  = 4 << 20  // 4 MiB per NDJSON record
	MaxPortableArchiveBytes = 64 << 20 // 64 MiB cumulative NDJSON stream cap
	maxPortableRecords      = 100_000  // maximum total records per archive
)

type siteImportLockKey struct {
	engine *Engine
	siteID string
}

var activeSiteImports sync.Map

// ExportRecord is one NDJSON line in a portable OvertCMS site archive.
type ExportRecord struct {
	Type string          `json:"type"` // header | site | component | post_type | media | entry | redirect
	Data json.RawMessage `json:"data"`
}

// ExportHeader is the first NDJSON record describing format metadata.
type ExportHeader struct {
	Format        string    `json:"format"`
	FormatVersion int       `json:"formatVersion"`
	CMSVersion    string    `json:"cmsVersion"`
	SiteSlug      string    `json:"siteSlug"`
	ExportedAt    time.Time `json:"exportedAt"`
}

// PortableSite is the secret-free site configuration exported to NDJSON.
type PortableSite struct {
	Slug              string                     `json:"slug"`
	Name              string                     `json:"name"`
	BaseURL           string                     `json:"baseUrl"`
	Timezone          string                     `json:"timezone"`
	DefaultLocale     string                     `json:"defaultLocale"`
	Locales           []string                   `json:"locales"`
	Instruction       string                     `json:"instruction"`
	Visibility        *domain.VisibilitySettings `json:"visibility,omitempty"`
	AgentWritesPaused bool                       `json:"agentWritesPaused"`
}

// ExportSummary reports counts of exported records.
type ExportSummary struct {
	SiteSlug   string `json:"siteSlug"`
	Components int    `json:"components"`
	PostTypes  int    `json:"postTypes"`
	Media      int    `json:"media"`
	Entries    int    `json:"entries"`
	Redirects  int    `json:"redirects"`
	Forms      int    `json:"forms,omitempty"`
}

// ImportSummary reports validation and application results for ImportSiteNDJSON.
type ImportSummary struct {
	DryRun      bool     `json:"dryRun"`
	SiteSlug    string   `json:"siteSlug"`
	SiteUpdated bool     `json:"siteUpdated"`
	Components  int      `json:"components"`
	PostTypes   int      `json:"postTypes"`
	Media       int      `json:"media"`
	Entries     int      `json:"entries"`
	Redirects   int      `json:"redirects"`
	Forms       int      `json:"forms,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
	Errors      []string `json:"errors,omitempty"`
}

// scopeImportedStorageKey validates that an imported media StorageKey is not a staging key
// and strictly belongs to the target site (or, for legitimate cross-site NDJSON exports
// carrying the source siteId prefix, re-scopes the key under targetSiteID + "/").
func scopeImportedStorageKey(targetSiteID, sourceSiteID, storageKey string) (string, error) {
	if err := media.ValidateStorageKey(storageKey); err != nil {
		return "", err
	}
	if strings.HasPrefix(storageKey, "_staging/") {
		return "", fmt.Errorf("%w: staging keys cannot be imported", media.ErrInvalidKey)
	}
	if strings.HasPrefix(storageKey, targetSiteID+"/") {
		return storageKey, nil
	}
	srcID := strings.TrimSpace(sourceSiteID)
	if srcID != "" && srcID != targetSiteID && strings.HasPrefix(storageKey, srcID+"/") {
		rel := strings.TrimPrefix(storageKey, srcID+"/")
		if rel != "" && !strings.HasPrefix(rel, "_staging/") {
			rescoped := targetSiteID + "/" + rel
			if err := media.ValidateSiteStorageKey(targetSiteID, rescoped, false); err == nil {
				return rescoped, nil
			}
		}
	}
	return "", fmt.Errorf("%w: storageKey must be scoped to site %q", media.ErrInvalidKey, targetSiteID)
}

type portableArchiveWriter struct {
	dst            io.Writer
	bytesWritten   int
	recordsWritten int
}

func (w *portableArchiveWriter) writeRecord(recType string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", recType, err)
	}
	line, err := json.Marshal(ExportRecord{
		Type: recType,
		Data: raw,
	})
	if err != nil {
		return fmt.Errorf("marshal envelope %s: %w", recType, err)
	}
	line = append(line, '\n')
	if len(line) > maxPortableRecordBytes {
		return domain.ErrUnprocessable("export_too_large", fmt.Sprintf("record exceeds the portable record limit of %d bytes", maxPortableRecordBytes))
	}
	if len(line) > MaxPortableArchiveBytes-w.bytesWritten {
		return domain.ErrUnprocessable("export_too_large", fmt.Sprintf("site exceeds the portable archive limit of %d bytes", MaxPortableArchiveBytes))
	}
	if w.recordsWritten >= maxPortableRecords {
		return domain.ErrUnprocessable("export_limit_exceeded", fmt.Sprintf("site exceeds the portable archive limit of %d records", maxPortableRecords))
	}
	n, err := w.dst.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("write %s: %w", recType, err)
	}
	w.recordsWritten++
	w.bytesWritten += n
	return nil
}

// ExportSiteNDJSON streams a portable, secret-free NDJSON backup of a site's schema,
// media metadata, entries, and redirects using cursor pagination (zero OFFSET).
// API keys, passwords, user sessions, MFA secrets, and webhook signing secrets are NEVER exported.
func (e *Engine) ExportSiteNDJSON(ctx context.Context, siteSlug string, w io.Writer) (*ExportSummary, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}

	archive := portableArchiveWriter{dst: w}

	summary := &ExportSummary{SiteSlug: site.Slug}

	if err := archive.writeRecord("header", ExportHeader{
		Format:        PortableFormatName,
		FormatVersion: PortableFormatVersion,
		CMSVersion:    e.version,
		SiteSlug:      site.Slug,
		ExportedAt:    e.now(),
	}); err != nil {
		return nil, err
	}

	visCopy := site.Visibility
	if err := archive.writeRecord("site", PortableSite{
		Slug:              site.Slug,
		Name:              site.Name,
		BaseURL:           site.BaseURL,
		Timezone:          site.Timezone,
		DefaultLocale:     site.DefaultLocale,
		Locales:           site.Locales,
		Instruction:       site.Instruction,
		Visibility:        &visCopy,
		AgentWritesPaused: site.AgentWritesPaused,
	}); err != nil {
		return nil, err
	}

	comps, err := e.store.Components().ListBySite(ctx, site.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list components for export", err)
	}
	sort.Slice(comps, func(i, j int) bool { return comps[i].Slug < comps[j].Slug })
	for _, c := range comps {
		if err := archive.writeRecord("component", c); err != nil {
			return nil, err
		}
		summary.Components++
	}

	pts, err := e.store.PostTypes().ListBySite(ctx, site.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list post types for export", err)
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].Slug < pts[j].Slug })
	for _, pt := range pts {
		if err := archive.writeRecord("post_type", pt); err != nil {
			return nil, err
		}
		summary.PostTypes++
	}

	// Export media metadata via keyset cursor pagination (never OFFSET).
	var mediaCursor *store.MediaCursor
	for {
		page, err := e.store.Media().List(ctx, store.MediaListQuery{
			SiteID: site.ID,
			Status: domain.MediaStatusReady,
			Limit:  100,
			Cursor: mediaCursor,
		})
		if err != nil {
			return nil, domain.ErrInternal("failed to list media for export", err)
		}
		for _, m := range page.Assets {
			if err := archive.writeRecord("media", m); err != nil {
				return nil, err
			}
			summary.Media++
		}
		if !page.HasMore {
			break
		}
		nextCur, err := store.DecodeMediaCursor(page.NextCursor)
		if err != nil {
			return nil, domain.ErrInternal("failed to decode media export cursor", err)
		}
		mediaCursor = nextCur
	}

	// Export entries across all post types via keyset cursor pagination (never OFFSET).
	for _, pt := range pts {
		var entryCursor *store.EntryCursor
		for {
			page, err := e.store.Entries().List(ctx, store.EntryListQuery{
				SiteID:         site.ID,
				PostTypeID:     pt.ID,
				PostTypeSlug:   pt.Slug,
				IncludeTrashed: true,
				Sort: store.EntrySort{
					Field:     "createdAt",
					Desc:      false,
					ValueType: store.IndexValueSystemTime,
				},
				Limit:  100,
				Cursor: entryCursor,
			})
			if err != nil {
				return nil, domain.ErrInternal("failed to list entries for export", err)
			}
			for _, entry := range page.Entries {
				if err := archive.writeRecord("entry", entry); err != nil {
					return nil, err
				}
				summary.Entries++
			}
			if !page.HasMore {
				break
			}
			nextCur, err := store.DecodeEntryCursor(page.NextCursor)
			if err != nil {
				return nil, domain.ErrInternal("failed to decode entry export cursor", err)
			}
			entryCursor = nextCur
		}
	}

	redirects, err := e.store.Entries().ListRedirects(ctx, site.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list redirects for export", err)
	}
	for _, red := range redirects {
		if err := archive.writeRecord("redirect", red); err != nil {
			return nil, err
		}
		summary.Redirects++
	}

	forms, err := e.store.Forms().ListFormsBySite(ctx, site.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list forms for export", err)
	}
	sort.Slice(forms, func(i, j int) bool { return forms[i].Slug < forms[j].Slug })
	for _, fm := range forms {
		fm.CaptchaSecretEncrypted = ""
		fm.HasCaptchaSecret = false
		fm.SubmissionCounts = nil
		fm.LastSubmissionAt = nil
		if err := archive.writeRecord("form", fm); err != nil {
			return nil, err
		}
		summary.Forms++
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          ActorFromContext(ctx),
		Action:         "site.exported",
		ResourceType:   "site",
		ResourceID:     site.ID,
		DiffSummary: map[string]any{
			"siteSlug":   site.Slug,
			"components": summary.Components,
			"postTypes":  summary.PostTypes,
			"media":      summary.Media,
			"entries":    summary.Entries,
			"redirects":  summary.Redirects,
			"forms":      summary.Forms,
		},
	})

	return summary, nil
}

// ExportAllSitesNDJSON exports every site in the default organization sequentially as concatenated
// standard portable NDJSON sections (default site first, then remaining sites sorted by slug).
// Single-site instances emit byte-for-byte identical output to ExportSiteNDJSON.
func (e *Engine) ExportAllSitesNDJSON(ctx context.Context, w io.Writer) ([]*ExportSummary, error) {
	sites, err := e.ListSites(ctx)
	if err != nil {
		return nil, err
	}
	defaultSlug := e.DefaultSiteSlug()
	sort.Slice(sites, func(i, j int) bool {
		if sites[i].Slug == defaultSlug {
			return true
		}
		if sites[j].Slug == defaultSlug {
			return false
		}
		return sites[i].Slug < sites[j].Slug
	})
	summaries := make([]*ExportSummary, 0, len(sites))
	for _, s := range sites {
		sum, err := e.ExportSiteNDJSON(ctx, s.Slug, w)
		if err != nil {
			return summaries, err
		}
		summaries = append(summaries, sum)
	}
	return summaries, nil
}

// ImportAllSitesNDJSON imports a single-site or multi-site NDJSON archive created by
// ExportSiteNDJSON / ExportAllSitesNDJSON. Each "header" record starts a site section; when
// targetSiteSlug is empty or multiple sections are present, each section restores into its own
// header siteSlug (creating the site automatically if missing when dryRun is false).
func (e *Engine) ImportAllSitesNDJSON(ctx context.Context, fallbackSiteSlug string, r io.Reader, dryRun bool) ([]*ImportSummary, error) {
	type siteSection struct {
		slug  string
		lines [][]byte
	}
	br := bufio.NewReaderSize(r, 64*1024)
	var sections []siteSection
	totalRead := 0
	for {
		rawLine, eof, readErr := readBoundedNDJSONLine(br, maxPortableRecordBytes)
		if readErr != nil {
			return nil, domain.ErrBadRequest("import_read_error", fmt.Sprintf("failed reading NDJSON stream: %v", readErr))
		}
		totalRead += len(rawLine)
		if totalRead > MaxPortableArchiveBytes {
			return nil, domain.ErrBadRequest("import_too_large", fmt.Sprintf("NDJSON archive exceeds maximum total size of %d bytes", MaxPortableArchiveBytes))
		}
		trimmed := bytes.TrimSpace(rawLine)
		if len(trimmed) > 0 {
			var probe struct {
				Type string          `json:"type"`
				Data json.RawMessage `json:"data"`
			}
			if json.Unmarshal(trimmed, &probe) == nil && probe.Type == "header" {
				var hdr ExportHeader
				_ = json.Unmarshal(probe.Data, &hdr)
				sections = append(sections, siteSection{slug: strings.TrimSpace(hdr.SiteSlug)})
			}
			if len(sections) == 0 {
				sections = append(sections, siteSection{slug: fallbackSiteSlug})
			}
			lineCopy := make([]byte, len(trimmed)+1)
			copy(lineCopy, trimmed)
			lineCopy[len(trimmed)] = '\n'
			sections[len(sections)-1].lines = append(sections[len(sections)-1].lines, lineCopy)
		}
		if eof {
			break
		}
	}
	if len(sections) == 0 {
		sum, err := e.ImportSiteNDJSON(ctx, fallbackSiteSlug, bytes.NewReader(nil), dryRun)
		return []*ImportSummary{sum}, err
	}
	// Single-site archive targeting an explicit site slug honors fallbackSiteSlug directly.
	if len(sections) == 1 && fallbackSiteSlug != "" {
		var buf bytes.Buffer
		for _, l := range sections[0].lines {
			buf.Write(l)
		}
		sum, err := e.ImportSiteNDJSON(ctx, fallbackSiteSlug, &buf, dryRun)
		return []*ImportSummary{sum}, err
	}

	summaries := make([]*ImportSummary, 0, len(sections))
	for _, sec := range sections {
		slug := sec.slug
		if slug == "" {
			slug = fallbackSiteSlug
		}
		if slug == "" {
			slug = e.DefaultSiteSlug()
		}
		if _, err := e.GetSite(ctx, slug); err != nil {
			if !dryRun {
				if _, cErr := e.CreateSite(ctx, CreateSiteInput{Name: slug, Slug: slug}); cErr != nil {
					return summaries, cErr
				}
			}
		}
		var buf bytes.Buffer
		for _, l := range sec.lines {
			buf.Write(l)
		}
		sum, err := e.ImportSiteNDJSON(ctx, slug, &buf, dryRun)
		if sum != nil {
			summaries = append(summaries, sum)
		}
		if err != nil {
			return summaries, err
		}
	}
	return summaries, nil
}

// ImportSiteNDJSON parses and validates a portable NDJSON archive.
// When dryRun is true, ZERO writes are made to the database and a full ImportSummary is returned.
// When dryRun is false, records are imported idempotently into the target site.
func (e *Engine) ImportSiteNDJSON(ctx context.Context, siteSlug string, r io.Reader, dryRun bool) (*ImportSummary, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}

	lockKey := siteImportLockKey{engine: e, siteID: site.ID}
	if _, alreadyRunning := activeSiteImports.LoadOrStore(lockKey, struct{}{}); alreadyRunning {
		return nil, domain.ErrConflict("import_in_progress", fmt.Sprintf("an import is already in progress for site %q", site.Slug))
	}
	defer activeSiteImports.Delete(lockKey)

	summary := &ImportSummary{
		DryRun:   dryRun,
		SiteSlug: site.Slug,
	}

	var (
		hasHeader   bool
		siteRec     *PortableSite
		components  []schema.Component
		postTypes   []schema.PostType
		mediaAssets []domain.MediaAsset
		entries     []domain.Entry
		redirects   []domain.Redirect
		forms       []domain.Form
	)

	br := bufio.NewReaderSize(r, 64*1024)
	lineNum := 0
	recordCount := 0
	totalReadBytes := 0
	for {
		rawLine, eof, readErr := readBoundedNDJSONLine(br, maxPortableRecordBytes)
		if readErr != nil {
			if errors.Is(readErr, errImportLineTooLong) {
				return summary, domain.ErrBadRequest("import_line_too_long", fmt.Sprintf("line %d exceeds maximum size of %d bytes", lineNum+1, maxPortableRecordBytes))
			}
			return summary, domain.ErrBadRequest("import_read_error", fmt.Sprintf("failed reading NDJSON stream: %v", readErr))
		}
		totalReadBytes += len(rawLine)
		if totalReadBytes > MaxPortableArchiveBytes {
			return summary, domain.ErrBadRequest("import_too_large", fmt.Sprintf("NDJSON archive exceeds maximum total size of %d bytes", MaxPortableArchiveBytes))
		}
		if len(rawLine) == 0 && eof {
			break
		}
		lineNum++
		line := strings.TrimSpace(string(rawLine))
		if line == "" {
			if eof {
				break
			}
			continue
		}
		recordCount++
		if recordCount > maxPortableRecords {
			return summary, domain.ErrBadRequest("import_limit_exceeded", fmt.Sprintf("NDJSON archive exceeds maximum %d records", maxPortableRecords))
		}
		var rec ExportRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: invalid JSON record: %v", lineNum, err))
			if eof {
				break
			}
			continue
		}

		switch rec.Type {
		case "header":
			var hdr ExportHeader
			if err := json.Unmarshal(rec.Data, &hdr); err != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: invalid header: %v", lineNum, err))
				break
			}
			if hdr.Format != PortableFormatName || hdr.FormatVersion != PortableFormatVersion {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: unsupported format %q v%d", lineNum, hdr.Format, hdr.FormatVersion))
				break
			}
			hasHeader = true

		case "site":
			var ps PortableSite
			if err := json.Unmarshal(rec.Data, &ps); err != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: invalid site record: %v", lineNum, err))
				break
			}
			siteRec = &ps
			summary.SiteUpdated = true

		case "component":
			var comp schema.Component
			if err := json.Unmarshal(rec.Data, &comp); err != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: invalid component record: %v", lineNum, err))
				break
			}
			if strings.TrimSpace(comp.Slug) == "" {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: component missing slug", lineNum))
				break
			}
			components = append(components, comp)
			summary.Components++

		case "post_type":
			var pt schema.PostType
			if err := json.Unmarshal(rec.Data, &pt); err != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: invalid post_type record: %v", lineNum, err))
				break
			}
			if strings.TrimSpace(pt.Slug) == "" {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: post_type missing slug", lineNum))
				break
			}
			postTypes = append(postTypes, pt)
			summary.PostTypes++

		case "media":
			var asset domain.MediaAsset
			if err := json.Unmarshal(rec.Data, &asset); err != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: invalid media record: %v", lineNum, err))
				break
			}
			if strings.TrimSpace(asset.ID) == "" || strings.TrimSpace(asset.MIMEType) == "" {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: media missing id or mimeType", lineNum))
				break
			}
			mediaAssets = append(mediaAssets, asset)
			summary.Media++

		case "entry":
			var entry domain.Entry
			if err := json.Unmarshal(rec.Data, &entry); err != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: invalid entry record: %v", lineNum, err))
				break
			}
			if strings.TrimSpace(entry.PostTypeSlug) == "" {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: entry missing postTypeSlug", lineNum))
				break
			}
			if !domain.IsValidEntryStatus(entry.Status) {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: entry %q has invalid status %q", lineNum, entry.ID, entry.Status))
				break
			}
			entries = append(entries, entry)
			summary.Entries++

		case "redirect":
			var red domain.Redirect
			if err := json.Unmarshal(rec.Data, &red); err != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: invalid redirect record: %v", lineNum, err))
				break
			}
			if strings.TrimSpace(red.FromPath) == "" || strings.TrimSpace(red.ToPath) == "" {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: redirect missing fromPath or toPath", lineNum))
				break
			}
			redirects = append(redirects, red)
			summary.Redirects++

		case "form":
			var fm domain.Form
			if err := json.Unmarshal(rec.Data, &fm); err != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: invalid form record: %v", lineNum, err))
				break
			}
			fm.Slug = strings.TrimSpace(strings.ToLower(fm.Slug))
			if !formSlugRe.MatchString(fm.Slug) {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: invalid form slug %q", lineNum, fm.Slug))
				break
			}
			if fm.Status == "" {
				fm.Status = domain.FormStatusActive
			}
			if !domain.IsValidFormStatus(fm.Status) {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: form %q has invalid status %q", lineNum, fm.Slug, fm.Status))
				break
			}
			if utf8.RuneCountInString(strings.TrimSpace(fm.Name)) > maxFormNameRunes {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: form %q name exceeds %d characters", lineNum, fm.Slug, maxFormNameRunes))
				break
			}
			if utf8.RuneCountInString(strings.TrimSpace(fm.Description)) > maxFormDescriptionRunes {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: form %q description exceeds %d characters", lineNum, fm.Slug, maxFormDescriptionRunes))
				break
			}
			cleanFields, err := validateFormFields(fm.Fields)
			if err != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: form %q invalid fields: %v", lineNum, fm.Slug, err))
				break
			}
			if _, err := validateFormSettings(fm.Settings, cleanFields); err != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("line %d: form %q invalid settings: %v", lineNum, fm.Slug, err))
				break
			}
			if fm.Settings.CaptchaProvider != "" {
				summary.Warnings = append(summary.Warnings, fmt.Sprintf("form %q uses %s CAPTCHA; its secret is excluded from portable archives and must be re-configured on this instance before accepting submissions", fm.Slug, fm.Settings.CaptchaProvider))
			}
			forms = append(forms, fm)
			summary.Forms++

		default:
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("line %d: ignored unknown record type %q", lineNum, rec.Type))
		}
		if eof {
			break
		}
	}

	if !hasHeader {
		summary.Warnings = append(summary.Warnings, "archive has no header record")
	}

	// Compute effective site locales & defaultLocale (accounting for siteRec overlay).
	effectiveDefaultLocale := site.DefaultLocale
	effectiveLocales := append([]string(nil), site.Locales...)
	if siteRec != nil {
		if len(siteRec.Locales) > 0 {
			seenLocs := make(map[string]struct{}, len(siteRec.Locales))
			deduped := make([]string, 0, len(siteRec.Locales))
			for _, loc := range siteRec.Locales {
				trimmed := strings.TrimSpace(loc)
				if trimmed == "" {
					continue
				}
				lower := strings.ToLower(trimmed)
				if _, dup := seenLocs[lower]; dup {
					continue
				}
				seenLocs[lower] = struct{}{}
				deduped = append(deduped, trimmed)
			}
			effectiveLocales = deduped
		}
		if strings.TrimSpace(siteRec.DefaultLocale) != "" {
			effectiveDefaultLocale = strings.TrimSpace(siteRec.DefaultLocale)
		}
	}
	if effectiveDefaultLocale == "" {
		effectiveDefaultLocale = "en"
	}
	localeSet := make(map[string]bool, len(effectiveLocales)+1)
	localeCanonical := make(map[string]string, len(effectiveLocales)+1)
	for _, loc := range effectiveLocales {
		loc = strings.TrimSpace(loc)
		if loc != "" {
			localeSet[loc] = true
			localeCanonical[strings.ToLower(loc)] = loc
		}
	}
	if canon, ok := localeCanonical[strings.ToLower(effectiveDefaultLocale)]; ok {
		effectiveDefaultLocale = canon
	}
	if len(localeSet) == 0 {
		localeSet[effectiveDefaultLocale] = true
		localeCanonical[strings.ToLower(effectiveDefaultLocale)] = effectiveDefaultLocale
	}

	// Pre-flight guard: importing site settings into an existing site MUST NOT drop or re-case
	// any existing locale that still has non-trashed entries (otherwise those entries become orphaned).
	if siteRec != nil && len(siteRec.Locales) > 0 && e.store != nil && e.store.Entries() != nil {
		archiveEntryLocale := make(map[string]struct {
			locale string
			status string
		}, len(entries))
		for _, ent := range entries {
			if strings.TrimSpace(ent.ID) != "" {
				archiveEntryLocale[strings.TrimSpace(ent.ID)] = struct {
					locale string
					status string
				}{
					locale: strings.TrimSpace(ent.Locale),
					status: ent.Status,
				}
			}
		}
		for _, oldLoc := range site.Locales {
			oldLoc = strings.TrimSpace(oldLoc)
			if oldLoc == "" || localeSet[oldLoc] {
				continue
			}
			orphaned := false
			var locCursor *store.EntryCursor
			for pageNum := 0; pageNum < 1000; pageNum++ {
				listed, listErr := e.store.Entries().List(ctx, store.EntryListQuery{
					SiteID:         site.ID,
					Locale:         oldLoc,
					IncludeTrashed: false,
					Limit:          100,
					Cursor:         locCursor,
				})
				if listErr != nil {
					return summary, domain.ErrInternal("failed to check existing entries for removed/re-cased locale during import", listErr)
				}
				for _, existing := range listed.Entries {
					ov, replaced := archiveEntryLocale[existing.ID]
					if !replaced {
						orphaned = true
						break
					}
					if ov.status != domain.EntryStatusTrashed && (ov.locale == "" || ov.locale == oldLoc) {
						orphaned = true
						break
					}
				}
				if orphaned || !listed.HasMore || listed.NextCursor == "" {
					break
				}
				nextCur, decErr := store.DecodeEntryCursor(listed.NextCursor)
				if decErr != nil {
					return summary, domain.ErrInternal("failed to decode locale check cursor during import", decErr)
				}
				locCursor = nextCur
			}
			if orphaned {
				summary.Errors = append(summary.Errors, fmt.Sprintf("site: cannot remove or re-case locale %q while non-trashed entries still use it", oldLoc))
			}
		}
	}

	// Load existing site media assets for pre-flight dedup/collision computation and media ref verification.
	existingMediaByID := make(map[string]domain.MediaAsset)
	existingMediaBySHA := make(map[string]domain.MediaAsset)
	const maxPreflightPages = 10000
	var preflightMediaCur *store.MediaCursor
	for pageNum := 0; pageNum < maxPreflightPages; pageNum++ {
		page, listErr := e.store.Media().List(ctx, store.MediaListQuery{
			SiteID: site.ID,
			Limit:  100,
			Cursor: preflightMediaCur,
		})
		if listErr != nil {
			return summary, domain.ErrInternal("failed to list existing media for import pre-flight", listErr)
		}
		for _, m := range page.Assets {
			existingMediaByID[m.ID] = m
			if m.SHA256 != "" && m.Status == domain.MediaStatusReady {
				existingMediaBySHA[m.SHA256] = m
			}
		}
		if !page.HasMore || page.NextCursor == "" {
			break
		}
		nextCur, decErr := store.DecodeMediaCursor(page.NextCursor)
		if decErr != nil {
			return summary, domain.ErrInternal("failed to decode media pre-flight cursor", decErr)
		}
		preflightMediaCur = nextCur
	}

	// Pre-flight validate media metadata (storage key safety, MIME allow-list, SHA-256 dedup & collisions).
	mediaIDRemap := make(map[string]string)
	mediaURLRemap := make(map[string]string)
	mediaOldURLToNewURL := make(map[string]string)
	availableMediaIDs := make(map[string]bool, len(existingMediaByID)+len(mediaAssets))
	for id, m := range existingMediaByID {
		if m.Status == domain.MediaStatusReady {
			availableMediaIDs[id] = true
		}
	}
	archiveMediaBySHA := make(map[string]domain.MediaAsset, len(mediaAssets))
	for _, asset := range mediaAssets {
		if err := media.ValidateStorageKey(asset.StorageKey); err != nil {
			summary.Errors = append(summary.Errors, fmt.Sprintf("media %q invalid storageKey %q: %v", asset.ID, asset.StorageKey, err))
		} else if _, scopeErr := scopeImportedStorageKey(site.ID, asset.SiteID, asset.StorageKey); scopeErr != nil {
			summary.Errors = append(summary.Errors, fmt.Sprintf("media %q invalid storageKey %q: %v", asset.ID, asset.StorageKey, scopeErr))
		}
		if _, _, _, ok := media.LookupAllowedMIME(asset.MIMEType); !ok {
			summary.Errors = append(summary.Errors, fmt.Sprintf("media %q has disallowed mimeType %q", asset.ID, asset.MIMEType))
		}
		if asset.Status != "" && asset.Status != domain.MediaStatusReady {
			summary.Errors = append(summary.Errors, fmt.Sprintf("media %q has invalid status %q (only \"ready\" assets can be imported)", asset.ID, asset.Status))
		}
		if existing, existsByID := existingMediaByID[asset.ID]; existsByID {
			if existing.Status != domain.MediaStatusReady || strings.HasPrefix(existing.StorageKey, "_staging/") {
				summary.Errors = append(summary.Errors, fmt.Sprintf("media %q collides with existing non-ready media asset (status %q)", asset.ID, existing.Status))
				continue
			}
			if asset.SHA256 != "" {
				if dup, hasSHA := existingMediaBySHA[asset.SHA256]; hasSHA && dup.ID != asset.ID {
					summary.Errors = append(summary.Errors, fmt.Sprintf("media %q sha256 collides with existing media %q", asset.ID, dup.ID))
				}
				if prev, hasArchiveSHA := archiveMediaBySHA[asset.SHA256]; hasArchiveSHA && prev.ID != asset.ID {
					summary.Errors = append(summary.Errors, fmt.Sprintf("media %q sha256 collides with archive media %q", asset.ID, prev.ID))
				}
				archiveMediaBySHA[asset.SHA256] = asset
			}
			availableMediaIDs[asset.ID] = true
			continue
		}
		if asset.SHA256 != "" {
			if dup, hasSHA := existingMediaBySHA[asset.SHA256]; hasSHA {
				if dup.ID != asset.ID {
					mediaIDRemap[asset.ID] = dup.ID
					if dup.URL != "" {
						mediaURLRemap[asset.ID] = dup.URL
						if asset.URL != "" && asset.URL != dup.URL {
							mediaOldURLToNewURL[asset.URL] = dup.URL
						}
					}
				}
				availableMediaIDs[dup.ID] = true
				continue
			}
			if prev, hasArchiveSHA := archiveMediaBySHA[asset.SHA256]; hasArchiveSHA && prev.ID != asset.ID {
				mediaIDRemap[asset.ID] = prev.ID
				if prev.URL != "" {
					mediaURLRemap[asset.ID] = prev.URL
					if asset.URL != "" && asset.URL != prev.URL {
						mediaOldURLToNewURL[asset.URL] = prev.URL
					}
				}
				availableMediaIDs[prev.ID] = true
				continue
			}
			archiveMediaBySHA[asset.SHA256] = asset
		}
		availableMediaIDs[asset.ID] = true
	}

	// Validate component and post type schemas in-memory before applying anything.
	existingComps, err := e.store.Components().ListBySite(ctx, site.ID)
	if err != nil {
		return summary, domain.ErrInternal("failed to list existing components", err)
	}
	existingCompMap := componentSliceToMap(existingComps)
	compMap := componentSliceToMap(existingComps)
	for _, c := range components {
		c.SiteID = site.ID
		c.Normalize()
		compMap[c.Slug] = c
	}
	for _, c := range components {
		c.SiteID = site.ID
		c.Normalize()
		if issues := schema.ValidateComponent(c, compMap); len(issues) > 0 {
			summary.Errors = append(summary.Errors, fmt.Sprintf("component %q invalid: %s", c.Slug, issues[0].Message))
		}
	}

	existingPTs, err := e.store.PostTypes().ListBySite(ctx, site.ID)
	if err != nil {
		return summary, domain.ErrInternal("failed to list existing post types", err)
	}
	existingPTMap := make(map[string]schema.PostType, len(existingPTs))
	ptMap := make(map[string]schema.PostType, len(existingPTs)+len(postTypes))
	for _, pt := range existingPTs {
		existingPTMap[pt.Slug] = pt
		ptMap[pt.Slug] = pt
	}
	for _, pt := range postTypes {
		pt.SiteID = site.ID
		pt.Normalize()
		if issues := schema.ValidatePostType(pt, compMap); len(issues) > 0 {
			summary.Errors = append(summary.Errors, fmt.Sprintf("post_type %q invalid: %s", pt.Slug, issues[0].Message))
		}
		ptMap[pt.Slug] = pt
	}

	// Pre-flight validate all entries (locale, slug uniqueness vs archive+DB, singleton cardinality,
	// non-slug unique fields vs archive+DB, draft & published schemas, and media ref existence).
	type slugTuple struct {
		postType string
		locale   string
		slug     string
	}
	type singletonTuple struct {
		postType string
		locale   string
	}
	type uniqueTuple struct {
		postType string
		locale   string
		fieldKey string
		valueKey string
	}

	archiveEntryByID := make(map[string]domain.Entry, len(entries))
	existingEntryByID := make(map[string]*domain.Entry, len(entries))
	for _, entry := range entries {
		if entry.ID != "" {
			if _, dup := archiveEntryByID[entry.ID]; dup {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q appears multiple times in archive", entry.ID))
			} else {
				archiveEntryByID[entry.ID] = entry
			}
		}
	}
	if len(archiveEntryByID) > 0 {
		archiveIDs := make([]string, 0, len(archiveEntryByID))
		for id := range archiveEntryByID {
			archiveIDs = append(archiveIDs, id)
		}
		existingEntries, batchErr := e.store.Entries().GetByIDs(ctx, site.ID, archiveIDs)
		if batchErr != nil {
			return summary, domain.ErrInternal("failed to check existing entry id collision", batchErr)
		}
		for i := range existingEntries {
			ex := existingEntries[i]
			existingEntryByID[ex.ID] = &ex
			if entry, ok := archiveEntryByID[ex.ID]; ok && ex.PostTypeSlug != entry.PostTypeSlug {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q belongs to existing post_type %q, cannot import into %q", ex.ID, ex.PostTypeSlug, entry.PostTypeSlug))
			}
		}
	}

	// Load existing DB non-slug unique values for existing post types that declare unique fields.
	existingDBUnique := make(map[uniqueTuple]string)
	for slug, pt := range ptMap {
		hasUnique := false
		for _, f := range pt.Fields {
			if f.Unique && f.Key != "slug" && f.Type != schema.FieldTypeSlug {
				hasUnique = true
				break
			}
		}
		if !hasUnique {
			continue
		}
		existingPT, hasExistingPT := existingPTMap[slug]
		if !hasExistingPT {
			continue
		}
		var entryCur *store.EntryCursor
		for pageNum := 0; pageNum < maxPreflightPages; pageNum++ {
			page, listErr := e.store.Entries().List(ctx, store.EntryListQuery{
				SiteID:       site.ID,
				PostTypeID:   existingPT.ID,
				PostTypeSlug: existingPT.Slug,
				Sort: store.EntrySort{
					Field:     "createdAt",
					Desc:      false,
					ValueType: store.IndexValueSystemTime,
				},
				Limit:  100,
				Cursor: entryCur,
			})
			if listErr != nil {
				return summary, domain.ErrInternal("failed to list existing entries for unique pre-flight check", listErr)
			}
			for _, ex := range page.Entries {
				if _, overwritten := archiveEntryByID[ex.ID]; overwritten {
					continue
				}
				for _, u := range extractEntryUniqueValues(&pt, site.ID, ex.ID, ex.Locale, ex.Status, ex.DraftData, ex.PublishedData) {
					uk := uniqueTuple{postType: pt.Slug, locale: ex.Locale, fieldKey: u.FieldKey, valueKey: u.ValueKey}
					existingDBUnique[uk] = ex.ID
				}
			}
			if !page.HasMore || page.NextCursor == "" {
				break
			}
			nextCur, decErr := store.DecodeEntryCursor(page.NextCursor)
			if decErr != nil {
				return summary, domain.ErrInternal("failed to decode entry pre-flight cursor", decErr)
			}
			entryCur = nextCur
		}
	}

	seenSlugs := make(map[slugTuple]string, len(entries))
	seenSingletons := make(map[singletonTuple]string, len(entries))
	seenUnique := make(map[uniqueTuple]string, len(entries))
	normalizedDrafts := make([]map[string]any, len(entries))
	normalizedPublished := make([]map[string]any, len(entries))
	archiveOutgoingRefs := make(map[string][]string, len(entries))
	dbTargetCache := make(map[string]*domain.Entry)

	resolveRefTarget := func(targetID string) (postTypeSlug string, status string, exists bool, err error) {
		if arch, ok := archiveEntryByID[targetID]; ok {
			return arch.PostTypeSlug, arch.Status, true, nil
		}
		if cached, ok := dbTargetCache[targetID]; ok {
			if cached == nil {
				return "", "", false, nil
			}
			return cached.PostTypeSlug, cached.Status, true, nil
		}
		ex, gErr := e.store.Entries().GetByID(ctx, site.ID, targetID)
		if gErr != nil {
			if errors.Is(gErr, store.ErrNotFound) {
				dbTargetCache[targetID] = nil
				return "", "", false, nil
			}
			return "", "", false, gErr
		}
		dbTargetCache[targetID] = ex
		return ex.PostTypeSlug, ex.Status, true, nil
	}

	for i, entry := range entries {
		entryLabel := entry.ID
		if entryLabel == "" {
			entryLabel = fmt.Sprintf("entry[%d]", i)
		}
		pt, ok := ptMap[entry.PostTypeSlug]
		if !ok {
			summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q references unknown post_type %q", entryLabel, entry.PostTypeSlug))
			continue
		}

		// Validate status-timestamp-snapshot state machine invariants.
		switch entry.Status {
		case domain.EntryStatusDraft:
			if entry.ScheduledAt != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status draft cannot have scheduledAt", entryLabel))
			}
			if entry.UnpublishAt != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status draft cannot have unpublishAt", entryLabel))
			}
			if entry.TrashedAt != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status draft cannot have trashedAt", entryLabel))
			}
			if entry.PublishedData != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status draft cannot have publishedData", entryLabel))
			}
		case domain.EntryStatusScheduled:
			if entry.ScheduledAt == nil || entry.ScheduledAt.IsZero() {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status scheduled must have scheduledAt", entryLabel))
			}
			if entry.TrashedAt != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status scheduled cannot have trashedAt", entryLabel))
			}
			if entry.PublishedData != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status scheduled cannot have publishedData", entryLabel))
			}
		case domain.EntryStatusPublished:
			if entry.ScheduledAt != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status published cannot have scheduledAt", entryLabel))
			}
			if entry.TrashedAt != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status published cannot have trashedAt", entryLabel))
			}
		case domain.EntryStatusArchived:
			if entry.ScheduledAt != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status archived cannot have scheduledAt", entryLabel))
			}
			if entry.UnpublishAt != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status archived cannot have unpublishAt", entryLabel))
			}
			if entry.TrashedAt != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status archived cannot have trashedAt", entryLabel))
			}
			if entry.PublishedData != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status archived cannot have publishedData", entryLabel))
			}
		case domain.EntryStatusTrashed:
			if entry.TrashedAt == nil || entry.TrashedAt.IsZero() {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status trashed must have trashedAt", entryLabel))
			}
			if entry.ScheduledAt != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status trashed cannot have scheduledAt", entryLabel))
			}
			if entry.UnpublishAt != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status trashed cannot have unpublishAt", entryLabel))
			}
			if entry.PublishedData != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q with status trashed cannot have publishedData", entryLabel))
			}
		}

		loc := strings.TrimSpace(entry.Locale)
		if loc == "" {
			loc = effectiveDefaultLocale
		}
		if !localeSet[loc] {
			summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q has unsupported locale %q", entryLabel, loc))
		}

		if entry.Status != domain.EntryStatusTrashed {
			if strings.TrimSpace(entry.Slug) != "" {
				sk := slugTuple{postType: pt.Slug, locale: loc, slug: entry.Slug}
				if prev, dup := seenSlugs[sk]; dup {
					summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q duplicates slug %q in post_type %q locale %q (first seen on %q)", entryLabel, entry.Slug, pt.Slug, loc, prev))
				} else {
					seenSlugs[sk] = entryLabel
					if existingPT, hasExistingPT := existingPTMap[pt.Slug]; hasExistingPT {
						if exBySlug, slugErr := e.store.Entries().GetBySlug(ctx, site.ID, existingPT.Slug, loc, entry.Slug); slugErr == nil && exBySlug != nil {
							if exBySlug.ID != entry.ID && exBySlug.Status != domain.EntryStatusTrashed {
								override, willUpdate := archiveEntryByID[exBySlug.ID]
								if !willUpdate || (override.Status != domain.EntryStatusTrashed && override.Slug == entry.Slug) {
									summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q slug %q conflicts with existing entry %q in post_type %q locale %q", entryLabel, entry.Slug, exBySlug.ID, pt.Slug, loc))
								}
							}
						} else if slugErr != nil && !errors.Is(slugErr, store.ErrNotFound) {
							return summary, domain.ErrInternal("failed to check existing slug conflict", slugErr)
						}
					}
				}
			}
			if pt.EffectiveKind() == schema.PostTypeKindSingleton {
				st := singletonTuple{postType: pt.Slug, locale: loc}
				if prev, dup := seenSingletons[st]; dup {
					summary.Errors = append(summary.Errors, fmt.Sprintf("singleton post_type %q locale %q has multiple active entries (%q and %q)", pt.Slug, loc, prev, entryLabel))
				} else {
					seenSingletons[st] = entryLabel
					if existingPT, hasExistingPT := existingPTMap[pt.Slug]; hasExistingPT {
						if existingList, listErr := e.store.Entries().List(ctx, store.EntryListQuery{
							SiteID:       site.ID,
							PostTypeID:   existingPT.ID,
							PostTypeSlug: existingPT.Slug,
							Locale:       loc,
							Limit:        2,
						}); listErr == nil {
							for _, ex := range existingList.Entries {
								if ex.ID != entry.ID {
									summary.Errors = append(summary.Errors, fmt.Sprintf("singleton post_type %q locale %q already has existing entry %q", pt.Slug, loc, ex.ID))
									break
								}
							}
						}
					}
				}
			}
		}

		draftVal, draftIssues := validate.ValidateEntry(entry.DraftData, validate.EntryValidationOptions{
			PostType:             pt,
			Components:           compMap,
			Mode:                 validate.ModeDraft,
			ActorKind:            domain.ActorKindSystem,
			SkipWritePermissions: true,
		})
		for _, iss := range draftIssues {
			summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q draftData invalid (%s): %s", entryLabel, iss.Field, iss.Message))
		}
		if len(draftIssues) == 0 && draftVal.NormalizedData != nil {
			normalizedDrafts[i] = draftVal.NormalizedData
		}
		for _, ref := range draftVal.MediaRefs {
			targetID := ref.AssetID
			if remapped, ok := mediaIDRemap[targetID]; ok {
				targetID = remapped
			}
			if !availableMediaIDs[targetID] {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q draftData references missing media asset %q (field %s)", entryLabel, ref.AssetID, ref.FieldPath))
			}
		}

		var allExtractedRefs []validate.ExtractedReference
		allExtractedRefs = append(allExtractedRefs, draftVal.References...)

		if entry.Status == domain.EntryStatusPublished {
			if entry.PublishedData == nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q has status published but missing publishedData", entryLabel))
			} else {
				pubVal, pubIssues := validate.ValidateEntry(entry.PublishedData, validate.EntryValidationOptions{
					PostType:             pt,
					Components:           compMap,
					Mode:                 validate.ModePublish,
					ActorKind:            domain.ActorKindSystem,
					SkipWritePermissions: true,
				})
				for _, iss := range pubIssues {
					summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q publishedData invalid (%s): %s", entryLabel, iss.Field, iss.Message))
				}
				if len(pubIssues) == 0 && pubVal.NormalizedData != nil {
					normalizedPublished[i] = pubVal.NormalizedData
				}
				for _, ref := range pubVal.MediaRefs {
					targetID := ref.AssetID
					if remapped, ok := mediaIDRemap[targetID]; ok {
						targetID = remapped
					}
					if !availableMediaIDs[targetID] {
						summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q publishedData references missing media asset %q (field %s)", entryLabel, ref.AssetID, ref.FieldPath))
					}
				}
				allExtractedRefs = append(allExtractedRefs, pubVal.References...)
			}
		}

		// Pre-flight validate entry references (target existence, non-trashed status, allowed post type)
		// and collect outgoing edges for cycle detection.
		if entry.Status != domain.EntryStatusTrashed && len(allExtractedRefs) > 0 {
			seenEdge := make(map[string]struct{}, len(allExtractedRefs))
			for _, ref := range allExtractedRefs {
				if ref.TargetID == "" {
					continue
				}
				if entry.ID != "" && ref.TargetID == entry.ID {
					summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q cannot reference itself (field %s)", entryLabel, ref.FieldPath))
					continue
				}
				targetPT, targetStatus, exists, rErr := resolveRefTarget(ref.TargetID)
				if rErr != nil {
					return summary, domain.ErrInternal("failed to verify reference target during import pre-flight", rErr)
				}
				if !exists || targetStatus == domain.EntryStatusTrashed {
					summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q references missing or trashed entry %q (field %s)", entryLabel, ref.TargetID, ref.FieldPath))
					continue
				}
				if fDef := findFieldDefByPath(pt.Fields, compMap, ref.FieldPath); fDef != nil && len(fDef.Constraints.Targets) > 0 && !containsString(fDef.Constraints.Targets, targetPT) {
					summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q references entry %q of disallowed post_type %q (field %s)", entryLabel, ref.TargetID, targetPT, ref.FieldPath))
				}
				if entry.ID != "" {
					if _, dup := seenEdge[ref.TargetID]; !dup {
						seenEdge[ref.TargetID] = struct{}{}
						archiveOutgoingRefs[entry.ID] = append(archiveOutgoingRefs[entry.ID], ref.TargetID)
					}
				}
			}
		}

		// Pre-flight check non-slug unique field constraints across archive + existing DB entries.
		if entry.Status != domain.EntryStatusTrashed {
			draftForUnique := entry.DraftData
			if normalizedDrafts[i] != nil {
				draftForUnique = normalizedDrafts[i]
			}
			pubForUnique := entry.PublishedData
			if normalizedPublished[i] != nil {
				pubForUnique = normalizedPublished[i]
			}
			for _, u := range extractEntryUniqueValues(&pt, site.ID, entry.ID, loc, entry.Status, draftForUnique, pubForUnique) {
				uk := uniqueTuple{postType: pt.Slug, locale: loc, fieldKey: u.FieldKey, valueKey: u.ValueKey}
				if prev, dup := seenUnique[uk]; dup {
					summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q duplicates unique field %q value %q in post_type %q locale %q (first seen on %q)", entryLabel, u.FieldKey, u.ValueKey, pt.Slug, loc, prev))
				} else {
					seenUnique[uk] = entryLabel
					if existingID, dbDup := existingDBUnique[uk]; dbDup && existingID != entry.ID {
						summary.Errors = append(summary.Errors, fmt.Sprintf("entry %q unique field %q value %q conflicts with existing entry %q in post_type %q locale %q", entryLabel, u.FieldKey, u.ValueKey, existingID, pt.Slug, loc))
					}
				}
			}
		}
	}

	// Pre-flight reference cycle detection across archive + existing DB graph.
	if len(archiveOutgoingRefs) > 0 {
		dbOutgoingCache := make(map[string][]string)
		getOutgoing := func(nodeID string) ([]string, error) {
			if edges, inArchive := archiveOutgoingRefs[nodeID]; inArchive {
				return edges, nil
			}
			if _, ok := archiveEntryByID[nodeID]; ok {
				return nil, nil
			}
			if cached, ok := dbOutgoingCache[nodeID]; ok {
				return cached, nil
			}
			rows, rErr := e.store.Entries().ListOutgoingReferences(ctx, site.ID, nodeID)
			if rErr != nil {
				return nil, rErr
			}
			seen := make(map[string]struct{}, len(rows))
			out := make([]string, 0, len(rows))
			for _, row := range rows {
				if _, dup := seen[row.TargetEntryID]; !dup {
					seen[row.TargetEntryID] = struct{}{}
					out = append(out, row.TargetEntryID)
				}
			}
			dbOutgoingCache[nodeID] = out
			return out, nil
		}
		color := make(map[string]uint8, len(archiveOutgoingRefs))
		archiveNodeIDs := make([]string, 0, len(archiveOutgoingRefs))
		for id := range archiveOutgoingRefs {
			archiveNodeIDs = append(archiveNodeIDs, id)
		}
		sort.Strings(archiveNodeIDs)
		var dfs func(nodeID string) (bool, error)
		dfs = func(nodeID string) (bool, error) {
			color[nodeID] = 1
			edges, gErr := getOutgoing(nodeID)
			if gErr != nil {
				return false, gErr
			}
			for _, next := range edges {
				if color[next] == 1 {
					return true, nil
				}
				if color[next] == 0 {
					cyc, cErr := dfs(next)
					if cErr != nil {
						return false, cErr
					}
					if cyc {
						return true, nil
					}
				}
			}
			color[nodeID] = 2
			return false, nil
		}
		for _, id := range archiveNodeIDs {
			if color[id] != 0 {
				continue
			}
			hasCycle, cErr := dfs(id)
			if cErr != nil {
				return summary, domain.ErrInternal("failed to check reference cycles during import pre-flight", cErr)
			}
			if hasCycle {
				summary.Errors = append(summary.Errors, fmt.Sprintf("reference cycle detected involving entry %q", id))
				break
			}
		}
	}

	// Pre-flight validate imported site metadata & visibility settings.
	if siteRec != nil {
		if siteRec.Name != "" && utf8.RuneCountInString(strings.TrimSpace(siteRec.Name)) > MaxSiteNameRunes {
			summary.Errors = append(summary.Errors, fmt.Sprintf("site name exceeds %d characters", MaxSiteNameRunes))
		}
		if strings.TrimSpace(siteRec.BaseURL) != "" {
			if err := config.ValidateBaseURL(strings.TrimSpace(siteRec.BaseURL)); err != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("site invalid baseUrl: %v", err))
			}
		}
		if strings.TrimSpace(siteRec.Timezone) != "" {
			if _, err := time.LoadLocation(strings.TrimSpace(siteRec.Timezone)); err != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("site invalid timezone %q", siteRec.Timezone))
			}
		}
		if utf8.RuneCountInString(siteRec.Instruction) > MaxSiteInstructionRunes {
			summary.Errors = append(summary.Errors, fmt.Sprintf("site instruction exceeds %d characters", MaxSiteInstructionRunes))
		}
		if len(siteRec.Locales) > 0 {
			seenLocs := make(map[string]struct{}, len(siteRec.Locales))
			cleanedLocs := make([]string, 0, len(siteRec.Locales))
			for _, loc := range siteRec.Locales {
				trimmed := strings.TrimSpace(loc)
				if !isValidLocaleCode(trimmed) {
					summary.Errors = append(summary.Errors, fmt.Sprintf("site locales contains invalid BCP-47 locale code %q", loc))
					break
				}
				lower := strings.ToLower(trimmed)
				if _, dup := seenLocs[lower]; dup {
					continue
				}
				seenLocs[lower] = struct{}{}
				cleanedLocs = append(cleanedLocs, trimmed)
			}
			if len(cleanedLocs) > 0 {
				siteRec.Locales = cleanedLocs
			}
		}
		if strings.TrimSpace(siteRec.DefaultLocale) != "" {
			dl := strings.TrimSpace(siteRec.DefaultLocale)
			if !isValidLocaleCode(dl) {
				summary.Errors = append(summary.Errors, fmt.Sprintf("site defaultLocale %q is not a valid BCP-47 locale code", siteRec.DefaultLocale))
			} else if canon, ok := localeCanonical[strings.ToLower(dl)]; ok {
				siteRec.DefaultLocale = canon
			}
		}
		if !localeSet[effectiveDefaultLocale] {
			summary.Errors = append(summary.Errors, fmt.Sprintf("site defaultLocale %q must be present in locales", effectiveDefaultLocale))
		}
		if siteRec.Visibility != nil {
			vis := *siteRec.Visibility
			vis.Normalize()
			if remapped, ok := mediaIDRemap[strings.TrimSpace(vis.SEO.DefaultOGImageAssetID)]; ok {
				vis.SEO.DefaultOGImageAssetID = remapped
			}
			if remapped, ok := mediaIDRemap[strings.TrimSpace(vis.AEO.Entity.LogoAssetID)]; ok {
				vis.AEO.Entity.LogoAssetID = remapped
			}
			if err := e.validateVisibilitySettingsWithMedia(ctx, site.ID, &vis, ptMap, availableMediaIDs); err != nil {
				summary.Errors = append(summary.Errors, fmt.Sprintf("site invalid visibility settings: %v", err))
			}
		}
	}

	// Pre-flight validate imported redirects (strict relative paths, no protocol-relative/backslash/control/self-loops).
	for _, red := range redirects {
		fromPath, fromIssue := validateRedirectPath("fromPath", "From Path", red.FromPath)
		if fromIssue != nil {
			summary.Errors = append(summary.Errors, fmt.Sprintf("redirect invalid fromPath %q: %s", red.FromPath, fromIssue.Message))
		}
		toPath, toIssue := validateRedirectPath("toPath", "To Path", red.ToPath)
		if toIssue != nil {
			summary.Errors = append(summary.Errors, fmt.Sprintf("redirect invalid toPath %q: %s", red.ToPath, toIssue.Message))
		}
		if fromPath != "" && fromPath == toPath {
			summary.Errors = append(summary.Errors, fmt.Sprintf("redirect self-loop %q -> %q is not allowed", fromPath, toPath))
		}
		if red.StatusCode != 0 && red.StatusCode != 301 && red.StatusCode != 302 && red.StatusCode != 307 && red.StatusCode != 308 {
			summary.Errors = append(summary.Errors, fmt.Sprintf("redirect %q has invalid statusCode %d", fromPath, red.StatusCode))
		}
	}

	// Report validation errors BEFORE checking dryRun so --dry-run exits non-zero on invalid archives.
	if len(summary.Errors) > 0 {
		return summary, domain.ErrValidation("import validation failed: " + strings.Join(summary.Errors, "; "))
	}
	if dryRun {
		return summary, nil
	}

	// Always invalidate delivery caches on exit once mutations begin, even if a later step fails.
	defer e.InvalidateDeliveryCache(ctx, "site:"+site.Slug, "sitemap", "redirects", "visibility", "robots", "rss", "llms")

	importer := ActorFromContext(ctx)
	now := e.now()

	// 1. Update site metadata via optimistic-CAS column-scoped updates (never clobbering schema_version
	// or racing with concurrent kill-switch toggles). Visibility is persisted after media upsert so
	// SHA-256 deduplicated media IDs are remapped cleanly.
	if siteRec != nil {
		if strings.TrimSpace(siteRec.Name) != "" {
			site.Name = strings.TrimSpace(siteRec.Name)
		}
		if strings.TrimSpace(siteRec.BaseURL) != "" {
			site.BaseURL = strings.TrimSpace(siteRec.BaseURL)
		}
		if strings.TrimSpace(siteRec.Timezone) != "" {
			site.Timezone = strings.TrimSpace(siteRec.Timezone)
		}
		if len(siteRec.Locales) > 0 {
			site.Locales = effectiveLocales
		}
		if strings.TrimSpace(siteRec.DefaultLocale) != "" {
			site.DefaultLocale = effectiveDefaultLocale
		}
		site.Instruction = siteRec.Instruction
		site.UpdatedAt = now
		if err := e.store.Sites().UpdateMetadataSafe(ctx, site, site.MetadataVersion); err != nil {
			if errors.Is(err, store.ErrVersionConflict) {
				return summary, domain.ErrConflict("version_conflict", "site metadata was modified concurrently during import")
			}
			return summary, domain.ErrInternal("failed to import site settings", err)
		}
		if siteRec.AgentWritesPaused != site.AgentWritesPaused {
			if _, err := e.store.Sites().SetAgentWritesPausedAtomic(ctx, site.ID, siteRec.AgentWritesPaused, now); err != nil {
				return summary, domain.ErrInternal("failed to import site agentWritesPaused state", err)
			}
			site.AgentWritesPaused = siteRec.AgentWritesPaused
		}
	}

	// 2 & 3. Upsert components and post types atomically with schema version CAS checks,
	// field ID preservation, entry index/unique reconciliation, and site schema bump.
	if len(components) > 0 || len(postTypes) > 0 {
		for i := range components {
			c := components[i]
			c.SiteID = site.ID
			c.Normalize()
			if existing, ok := existingCompMap[c.Slug]; ok {
				schema.AssignFieldIDs(c.Fields, existing.Fields)
			} else {
				schema.AssignFieldIDs(c.Fields, nil)
			}
			compMap[c.Slug] = c
			components[i] = c
		}

		expectedCompVer := make(map[string]int, len(existingCompMap))
		for slug, c := range existingCompMap {
			expectedCompVer[slug] = c.SchemaVersion
		}
		expectedPTVer := make(map[string]int, len(existingPTMap))
		for slug, pt := range existingPTMap {
			expectedPTVer[slug] = pt.SchemaVersion
		}

		var ptsToReindexAfterImport []schema.PostType
		if err := e.store.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
			// Pre-compute ALL component and post-type fingerprints in one O(V+E) pass
			// (replacing per-component O(N^2) recomputation during large imports).
			mergedPTs := make([]schema.PostType, 0, len(existingPTMap)+len(postTypes))
			importedPTSlugs := make(map[string]struct{}, len(postTypes))
			for _, pt := range postTypes {
				pt.SiteID = site.ID
				pt.Normalize()
				if existing, ok := existingPTMap[pt.Slug]; ok {
					schema.AssignFieldIDs(pt.Fields, existing.Fields)
				} else {
					schema.AssignFieldIDs(pt.Fields, nil)
				}
				mergedPTs = append(mergedPTs, pt)
				importedPTSlugs[pt.Slug] = struct{}{}
			}
			for slug, existingPT := range existingPTMap {
				if _, imported := importedPTSlugs[slug]; !imported {
					mergedPTs = append(mergedPTs, existingPT)
				}
			}
			compFPs, ptFPs := schema.ComputeAllFingerprints(compMap, mergedPTs)

			importedCompSlugs := make(map[string]struct{}, len(components))
			for _, c := range components {
				importedCompSlugs[c.Slug] = struct{}{}
				if c.ID == "" {
					c.ID = domain.NewID()
				}
				if c.CreatedAt.IsZero() {
					c.CreatedAt = now
				}
				c.UpdatedAt = now
				c.SchemaFingerprint = compFPs[c.Slug]

				existing, err := tx.GetComponentBySlug(txCtx, c.Slug)
				switch {
				case err == nil && existing != nil:
					prevVer, existed := expectedCompVer[c.Slug]
					if !existed || existing.SchemaVersion != prevVer {
						return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("component %q was concurrently modified during import", c.Slug))
					}
					c.ID = existing.ID
					schema.AssignFieldIDs(c.Fields, existing.Fields)
					c.SchemaVersion = prevVer + 1
					if err := tx.UpdateComponentCAS(txCtx, &c, prevVer); err != nil {
						if errors.Is(err, store.ErrVersionConflict) {
							return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("component %q was concurrently modified during import", c.Slug))
						}
						return domain.ErrInternal(fmt.Sprintf("failed to update component %q", c.Slug), err)
					}
					expectedCompVer[c.Slug] = c.SchemaVersion
				case errors.Is(err, store.ErrNotFound):
					if _, existed := expectedCompVer[c.Slug]; existed {
						return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("component %q was concurrently deleted during import", c.Slug))
					}
					if c.SchemaVersion <= 0 {
						c.SchemaVersion = 1
					}
					if err := tx.CreateComponent(txCtx, &c); err != nil {
						if errors.Is(err, store.ErrConflict) {
							return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("component %q already exists", c.Slug))
						}
						return domain.ErrInternal(fmt.Sprintf("failed to create component %q", c.Slug), err)
					}
					expectedCompVer[c.Slug] = c.SchemaVersion
				default:
					return domain.ErrInternal(fmt.Sprintf("failed to check component %q", c.Slug), err)
				}
				compMap[c.Slug] = c
			}

			// Cascade updated fingerprints to any untouched existing dependent components
			// (e.g. partial component import modifying a nested child component).
			if len(components) > 0 {
				for slug, existingComp := range existingCompMap {
					if _, imported := importedCompSlugs[slug]; imported {
						continue
					}
					nextFP := compFPs[slug]
					if nextFP != "" && nextFP != existingComp.SchemaFingerprint {
						prevVer := existingComp.SchemaVersion
						existingComp.SchemaVersion = prevVer + 1
						existingComp.SchemaFingerprint = nextFP
						existingComp.UpdatedAt = now
						if err := tx.UpdateComponentCAS(txCtx, &existingComp, prevVer); err != nil {
							if errors.Is(err, store.ErrVersionConflict) {
								return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("dependent component %q was concurrently modified during import", slug))
							}
							return domain.ErrInternal(fmt.Sprintf("failed to update dependent component %q during import", slug), err)
						}
						compMap[slug] = existingComp
					}
				}
			}

			// Pre-compute old and new index signatures in two O(V + E) passes instead of per-component/post-type walks.
			existingPTList := make([]schema.PostType, 0, len(existingPTMap))
			for _, curPT := range existingPTMap {
				existingPTList = append(existingPTList, curPT)
			}
			oldCompBlockSigs, oldPTIdxSigs := schema.ComputeAllIndexSignatures(existingCompMap, existingPTList)
			combinedPTList := make([]schema.PostType, 0, len(existingPTMap)+len(postTypes))
			for slug, curPT := range existingPTMap {
				if _, imported := importedPTSlugs[slug]; !imported {
					combinedPTList = append(combinedPTList, curPT)
				}
			}
			combinedPTList = append(combinedPTList, postTypes...)
			newCompBlockSigs, newPTIdxSigs := schema.ComputeAllIndexSignatures(compMap, combinedPTList)

			// Collect every component slug whose block-index signature was added or changed
			// (including outer wrapper components reaching an edited nested componentRef) so both
			// imported existing post types and untouched existing post types probe _blocks accurately.
			changedCompBlockSlugs := make([]string, 0)
			if len(components) > 0 {
				for slug, newSig := range newCompBlockSigs {
					if _, existed := existingCompMap[slug]; !existed || oldCompBlockSigs[slug] != newSig {
						changedCompBlockSlugs = append(changedCompBlockSlugs, slug)
					}
				}
				sort.Strings(changedCompBlockSlugs)
			}

			for _, pt := range postTypes {
				pt.SiteID = site.ID
				pt.Normalize()
				if pt.ID == "" {
					pt.ID = domain.NewID()
				}
				if pt.CreatedAt.IsZero() {
					pt.CreatedAt = now
				}
				pt.UpdatedAt = now

				existing, err := tx.GetPostTypeBySlug(txCtx, pt.Slug)
				switch {
				case err == nil && existing != nil:
					prevVer, existed := expectedPTVer[pt.Slug]
					if !existed || existing.SchemaVersion != prevVer {
						return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("post type %q was concurrently modified during import", pt.Slug))
					}
					pt.ID = existing.ID
					schema.AssignFieldIDs(pt.Fields, existing.Fields)
					pt.SchemaVersion = prevVer + 1
					pt.SchemaFingerprint = ptFPs[pt.Slug]

					if postTypeNeedsUniqueOrSingletonReconcile(*existing, pt) {
						if err := reconcilePostTypeUniqueAndSingletonTx(txCtx, tx, site.ID, *existing, pt); err != nil {
							return err
						}
					}
					needsReindex := oldPTIdxSigs[pt.Slug] != newPTIdxSigs[pt.Slug]
					if !needsReindex && len(changedCompBlockSlugs) > 0 && schema.HasReachableRichHTML(pt.Fields, compMap) {
						for _, cSlug := range changedCompBlockSlugs {
							hasBlock, hErr := tx.HasPostTypeBlockIndexValue(txCtx, pt.ID, cSlug)
							if hErr != nil {
								return domain.ErrInternal("failed to check block index usage during import", hErr)
							}
							if hasBlock {
								needsReindex = true
								break
							}
						}
					}
					if needsReindex {
						if err := tx.EnqueueSchemaReindex(txCtx, pt.ID, pt.SchemaVersion, now); err != nil {
							return domain.ErrInternal("failed to enqueue schema reindex job during import", err)
						}
						ptsToReindexAfterImport = append(ptsToReindexAfterImport, pt)
					} else {
						if err := tx.BumpSchemaReindexTargetVersion(txCtx, pt.ID, pt.SchemaVersion, now); err != nil {
							return domain.ErrInternal("failed to advance pending schema reindex job during import", err)
						}
					}
					if err := tx.UpdatePostTypeCAS(txCtx, &pt, prevVer); err != nil {
						if errors.Is(err, store.ErrVersionConflict) {
							return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("post type %q was concurrently modified during import", pt.Slug))
						}
						return domain.ErrInternal(fmt.Sprintf("failed to update post type %q", pt.Slug), err)
					}
					if err := recordPostTypeSchemaVersionTx(txCtx, tx, pt, compMap, now); err != nil {
						return err
					}
					expectedPTVer[pt.Slug] = pt.SchemaVersion
				case errors.Is(err, store.ErrNotFound):
					if _, existed := expectedPTVer[pt.Slug]; existed {
						return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("post type %q was concurrently deleted during import", pt.Slug))
					}
					schema.AssignFieldIDs(pt.Fields, nil)
					if pt.SchemaVersion <= 0 {
						pt.SchemaVersion = 1
					}
					pt.SchemaFingerprint = ptFPs[pt.Slug]
					if err := tx.CreatePostType(txCtx, &pt); err != nil {
						if errors.Is(err, store.ErrConflict) {
							return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("post type %q already exists", pt.Slug))
						}
						return domain.ErrInternal(fmt.Sprintf("failed to create post type %q", pt.Slug), err)
					}
					if err := recordPostTypeSchemaVersionTx(txCtx, tx, pt, compMap, now); err != nil {
						return err
					}
					expectedPTVer[pt.Slug] = pt.SchemaVersion
				default:
					return domain.ErrInternal(fmt.Sprintf("failed to check post type %q", pt.Slug), err)
				}
				ptMap[pt.Slug] = pt
			}

			// If any components were imported/updated, update fingerprints and enqueue durable
			// post-commit reindexing for untouched existing post types whose index signature changed.
			if len(components) > 0 {
				anyCompBlockChanged := false
				for _, c := range components {
					if _, existed := existingCompMap[c.Slug]; existed {
						if oldCompBlockSigs[c.Slug] != newCompBlockSigs[c.Slug] {
							anyCompBlockChanged = true
							break
						}
					} else {
						anyCompBlockChanged = true
						break
					}
				}
				for slug, curPT := range existingPTMap {
					if _, imported := importedPTSlugs[slug]; imported {
						continue
					}
					newFP := ptFPs[curPT.Slug]
					idxChanged := oldPTIdxSigs[curPT.Slug] != newPTIdxSigs[curPT.Slug]
					needsReindex := idxChanged || (anyCompBlockChanged && schema.HasReachableRichHTML(curPT.Fields, compMap))
					bumped := false
					if (newFP != "" && newFP != curPT.SchemaFingerprint) || needsReindex {
						prevPTVer := curPT.SchemaVersion
						curPT.SchemaVersion = prevPTVer + 1
						if newFP != "" {
							curPT.SchemaFingerprint = newFP
						}
						curPT.UpdatedAt = now
						if err := tx.UpdatePostTypeCAS(txCtx, &curPT, prevPTVer); err != nil {
							if errors.Is(err, store.ErrVersionConflict) {
								return domain.ErrConflict("schema_version_conflict", fmt.Sprintf("post type %q was concurrently modified during import", curPT.Slug))
							}
							return domain.ErrInternal(fmt.Sprintf("failed to update dependent post type %q during import", curPT.Slug), err)
						}
						if err := recordPostTypeSchemaVersionTx(txCtx, tx, curPT, compMap, now); err != nil {
							return err
						}
						ptMap[curPT.Slug] = curPT
						bumped = true
					}
					if needsReindex {
						if err := tx.EnqueueSchemaReindex(txCtx, curPT.ID, curPT.SchemaVersion, now); err != nil {
							return domain.ErrInternal("failed to enqueue schema reindex job during import", err)
						}
						ptsToReindexAfterImport = append(ptsToReindexAfterImport, curPT)
					} else if bumped {
						if err := tx.BumpSchemaReindexTargetVersion(txCtx, curPT.ID, curPT.SchemaVersion, now); err != nil {
							return domain.ErrInternal("failed to advance pending schema reindex job during import", err)
						}
					}
				}
			}

			if _, err := e.bumpSiteSchemaTx(txCtx, tx, site, now); err != nil {
				return err
			}
			return nil
		}); err != nil {
			return summary, err
		}
		e.drainPostCommitSchemaReindex(ctx, site.ID, ptsToReindexAfterImport)
	}

	// Track all ready media asset IDs after step 4 so entry media ref filtering runs in O(1) without per-entry queries.
	readyMediaIDs := make(map[string]struct{}, len(availableMediaIDs)+len(mediaAssets))
	for id := range availableMediaIDs {
		readyMediaIDs[id] = struct{}{}
	}

	// 4. Upsert media metadata, tracking SHA-256 deduplication ID & URL remaps for entry data.
	for _, asset := range mediaAssets {
		scopedKey, scopeErr := scopeImportedStorageKey(site.ID, asset.SiteID, asset.StorageKey)
		if scopeErr != nil {
			return summary, domain.ErrValidation(fmt.Sprintf("media %q invalid storageKey: %v", asset.ID, scopeErr))
		}
		kind, canonicalMIME, ext, ok := media.LookupAllowedMIME(asset.MIMEType)
		if !ok {
			return summary, domain.ErrValidation(fmt.Sprintf("media %q has disallowed mimeType %q", asset.ID, asset.MIMEType))
		}
		origURL := asset.URL
		asset.SiteID = site.ID
		asset.StorageKey = scopedKey
		asset.Kind = kind
		asset.MIMEType = canonicalMIME
		asset.Extension = ext
		asset.Status = domain.MediaStatusReady
		if asset.CreatedAt.IsZero() {
			asset.CreatedAt = now
		}
		if asset.UpdatedAt.IsZero() {
			asset.UpdatedAt = now
		}
		if existing, err := e.store.Media().GetByID(ctx, site.ID, asset.ID); err == nil && existing != nil {
			if existing.Status != domain.MediaStatusReady || strings.HasPrefix(existing.StorageKey, "_staging/") {
				return summary, domain.ErrConflict("media_conflict", fmt.Sprintf("media %q collides with existing non-ready media asset", asset.ID))
			}
			// Preserve existing authoritative storageKey and always recompute authoritative URL
			// (never trust imported asset.URL).
			asset.StorageKey = existing.StorageKey
			newURL := e.buildMediaURL(&asset)
			asset.URL = newURL
			if origURL != "" && origURL != newURL {
				mediaOldURLToNewURL[origURL] = newURL
			}
			if err := e.store.Media().Update(ctx, &asset); err != nil {
				return summary, domain.ErrInternal(fmt.Sprintf("failed to update media %q", asset.ID), err)
			}
			readyMediaIDs[asset.ID] = struct{}{}
		} else if errors.Is(err, store.ErrNotFound) {
			if asset.SHA256 != "" {
				if dup, dupErr := e.store.Media().GetBySHA256(ctx, site.ID, asset.SHA256); dupErr == nil && dup != nil {
					if dup.ID != asset.ID {
						mediaIDRemap[asset.ID] = dup.ID
						if dup.URL != "" {
							mediaURLRemap[asset.ID] = dup.URL
							if origURL != "" && origURL != dup.URL {
								mediaOldURLToNewURL[origURL] = dup.URL
							}
						}
					}
					if dup.Status == domain.MediaStatusReady {
						readyMediaIDs[dup.ID] = struct{}{}
					}
					continue
				}
			}
			// Always recompute canonical asset.URL unconditionally so crafted imports cannot
			// smuggle arbitrary external or javascript:/data: URLs into media_assets.url.
			newURL := e.buildMediaURL(&asset)
			if origURL != "" && origURL != newURL {
				mediaOldURLToNewURL[origURL] = newURL
			}
			asset.URL = newURL
			if err := e.store.Media().Create(ctx, &asset); err != nil {
				return summary, domain.ErrInternal(fmt.Sprintf("failed to create media %q", asset.ID), err)
			}
			readyMediaIDs[asset.ID] = struct{}{}
		} else {
			return summary, domain.ErrInternal(fmt.Sprintf("failed to check media %q", asset.ID), err)
		}
	}

	// 4b. Persist site visibility after media upsert so any deduplicated media IDs are remapped.
	if siteRec != nil && siteRec.Visibility != nil {
		vis := *siteRec.Visibility
		vis.Normalize()
		if remapped, ok := mediaIDRemap[strings.TrimSpace(vis.SEO.DefaultOGImageAssetID)]; ok {
			vis.SEO.DefaultOGImageAssetID = remapped
		}
		if remapped, ok := mediaIDRemap[strings.TrimSpace(vis.AEO.Entity.LogoAssetID)]; ok {
			vis.AEO.Entity.LogoAssetID = remapped
		}
		site.Visibility = vis
		if err := e.store.Sites().UpdateVisibility(ctx, site.ID, site.Visibility, now); err != nil {
			return summary, domain.ErrInternal("failed to import site visibility settings", err)
		}
	}

	// Prepare all entries before changing any live slugs, snapshots, or references.
	writes := make([]store.EntryWriteParams, 0, len(entries))
	for i, entry := range entries {
		pt := ptMap[entry.PostTypeSlug]
		entry.SiteID = site.ID
		entry.PostTypeID = pt.ID
		entry.PostTypeSlug = pt.Slug
		if normalizedDrafts[i] != nil {
			entry.DraftData = normalizedDrafts[i]
		}
		if normalizedPublished[i] != nil {
			entry.PublishedData = normalizedPublished[i]
		}
		if len(mediaIDRemap) > 0 || len(mediaOldURLToNewURL) > 0 {
			entry.DraftData = remapMediaIDsInMap(entry.DraftData, mediaIDRemap, mediaURLRemap, mediaOldURLToNewURL)
			if entry.PublishedData != nil {
				entry.PublishedData = remapMediaIDsInMap(entry.PublishedData, mediaIDRemap, mediaURLRemap, mediaOldURLToNewURL)
			}
		}
		entry.Normalize()
		if entry.ID == "" {
			entry.ID = domain.NewID()
		}
		if entry.Locale == "" {
			entry.Locale = site.DefaultLocale
		}
		if entry.Version <= 0 {
			entry.Version = 1
		}
		if entry.CreatedAt.IsZero() {
			entry.CreatedAt = now
		}
		if entry.UpdatedAt.IsZero() {
			entry.UpdatedAt = now
		}
		// Normalize state-machine columns cleanly before persistence.
		switch entry.Status {
		case domain.EntryStatusPublished:
			if entry.PublishedAt == nil || entry.PublishedAt.IsZero() {
				t := now
				entry.PublishedAt = &t
			}
			if entry.PublishedUpdatedAt == nil || entry.PublishedUpdatedAt.IsZero() {
				t := *entry.PublishedAt
				entry.PublishedUpdatedAt = &t
			}
			if entry.LastPublishedSlug == "" {
				entry.LastPublishedSlug = entry.Slug
			}
			entry.ScheduledAt = nil
			entry.TrashedAt = nil
		case domain.EntryStatusScheduled:
			entry.PublishedData = nil
			entry.TrashedAt = nil
		case domain.EntryStatusTrashed:
			entry.PublishedData = nil
			entry.ScheduledAt = nil
			entry.UnpublishAt = nil
			if entry.TrashedAt == nil || entry.TrashedAt.IsZero() {
				t := now
				entry.TrashedAt = &t
			}
		default:
			entry.PublishedData = nil
			entry.ScheduledAt = nil
			entry.UnpublishAt = nil
			entry.TrashedAt = nil
		}
		if invErr := domain.ValidateEntryStateInvariants(&entry); invErr != nil {
			return summary, domain.ErrValidation(fmt.Sprintf("entry %q violates state invariants: %v", entry.ID, invErr))
		}

		// Recompute DisplayLabel, LabelKey, SearchKey, PublicURL, and ETag unconditionally.
		entry.DisplayLabel, entry.LabelKey, entry.SearchKey = extractDisplayLabelAndSearchKey(pt, entry.Slug, entry.DraftData)
		entry.PublicURL, _ = computePublicURL(site.BaseURL, pt.URLTemplate, entry.Slug, entry.Locale)

		indexSource := entry.DraftData
		if entry.Status == domain.EntryStatusPublished && entry.PublishedData != nil {
			indexSource = entry.PublishedData
		}
		fieldIdx := buildFieldIndexRows(site.ID, pt.ID, entry.ID, pt, compMap, indexSource)
		uniqueVals := extractEntryUniqueValues(&pt, site.ID, entry.ID, entry.Locale, entry.Status, entry.DraftData, entry.PublishedData)

		expectedVersion := 0
		if existing := existingEntryByID[entry.ID]; existing != nil {
			expectedVersion = existing.Version
			entry.Version = expectedVersion + 1
		} else {
			entry.Version = 1
		}
		// Stamp UpdatedBy and Version.Actor with the authenticated importing actor so an
		// archive can never forge editorial attribution.
		entry.UpdatedBy = importer
		if entry.CreatedBy.ID == "" {
			entry.CreatedBy = importer
		}
		entry.ETag = ComputeEntryETagForEntry(&entry)
		write := store.EntryWriteParams{
			Entry:                         &entry,
			FieldIndex:                    fieldIdx,
			UniqueValues:                  uniqueVals,
			ReplaceUniqueValues:           true,
			ExpectedVersion:               expectedVersion,
			ExpectedPostTypeSchemaVersion: pt.SchemaVersion,
			Version: &domain.EntryVersion{
				ID:            domain.NewID(),
				EntryID:       entry.ID,
				SiteID:        site.ID,
				Version:       entry.Version,
				Status:        entry.Status,
				DataSnapshot:  CloneDataMap(entry.DraftData),
				DiffSummary:   "imported",
				CommitMessage: "Imported from NDJSON archive",
				Actor:         importer,
				CreatedAt:     now,
			},
		}
		for _, snapshot := range []string{domain.SnapshotDraft, domain.SnapshotPublished} {
			data := entry.DraftData
			if snapshot == domain.SnapshotPublished {
				if entry.Status != domain.EntryStatusPublished || entry.PublishedData == nil {
					continue
				}
				data = entry.PublishedData
			}
			val, _ := validate.ValidateEntry(data, validate.EntryValidationOptions{
				PostType: pt, Components: compMap, Mode: validate.ModeDraft,
				ActorKind: domain.ActorKindSystem, SkipWritePermissions: true,
			})
			targetTypes := make(map[string]string, len(val.References))
			for _, ref := range val.References {
				target, _, exists, err := resolveRefTarget(ref.TargetID)
				if err != nil {
					return summary, err
				}
				if exists {
					targetTypes[ref.TargetID] = target
				}
			}
			refs := buildReferenceRowsWithSnapshot(site.ID, entry.ID, pt.Slug, snapshot, val.References, targetTypes)
			write.References = append(write.References, refs...)
			mediaRefs := make([]validate.ExtractedMediaRef, 0, len(val.MediaRefs))
			for _, mr := range val.MediaRefs {
				if _, ok := readyMediaIDs[mr.AssetID]; ok {
					mediaRefs = append(mediaRefs, mr)
				}
			}
			write.MediaRefs = append(write.MediaRefs, buildMediaRefRowsWithSnapshot(site.ID, entry.ID, snapshot, mediaRefs)...)
		}
		writes = append(writes, write)
	}
	if err := e.store.Entries().ImportEntriesAtomic(ctx, writes); err != nil {
		if errors.Is(err, store.ErrUniqueFieldConflict) {
			return summary, domain.ErrConflict("unique_field_conflict", "an active entry already uses this unique field value")
		}
		if errors.Is(err, store.ErrReferenceGraphTooLarge) {
			return summary, domain.ErrUnprocessable("reference_graph_too_large", "reference graph exceeded maximum traversal depth")
		}
		if errors.Is(err, store.ErrReferenceCycle) {
			return summary, domain.ErrUnprocessable("reference_cycle_detected", "reference creates a cycle in the entry graph")
		}
		if errors.Is(err, store.ErrReferenceTargetNotFound) {
			return summary, domain.ErrUnprocessable("reference_target_not_found", "one or more referenced entries no longer exist or were trashed")
		}
		if errors.Is(err, store.ErrSchemaVersionConflict) {
			return summary, domain.ErrConflict("schema_version_conflict", "post type schema was modified concurrently during import")
		}
		if errors.Is(err, store.ErrUniqueViolation) || errors.Is(err, store.ErrConflict) {
			return summary, domain.ErrConflict("slug_conflict", "an active entry already uses this slug or singleton slot")
		}
		if errors.Is(err, store.ErrVersionConflict) {
			return summary, domain.ErrConflict("version_conflict", "an entry changed during import")
		}
		if errors.Is(err, store.ErrSerializationFailure) {
			return summary, domain.ErrServiceUnavailableCode("transient_db_conflict", "concurrent write conflict during import; retry the request")
		}
		return summary, domain.ErrInternal("failed to import entries", err)
	}

	// 6. Upsert redirects.
	for _, red := range redirects {
		red.SiteID = site.ID
		if cleanFrom, issue := validateRedirectPath("fromPath", "From Path", red.FromPath); issue == nil {
			red.FromPath = cleanFrom
		}
		if cleanTo, issue := validateRedirectPath("toPath", "To Path", red.ToPath); issue == nil {
			red.ToPath = cleanTo
		}
		if red.ID == "" {
			red.ID = domain.NewID()
		}
		if red.StatusCode == 0 {
			red.StatusCode = 301
		}
		if red.CreatedAt.IsZero() {
			red.CreatedAt = now
		}
		if err := e.store.Entries().UpsertRedirect(ctx, &red); err != nil {
			return summary, domain.ErrInternal(fmt.Sprintf("failed to import redirect %q", red.FromPath), err)
		}
	}

	// 7. Upsert form definitions (secret-free; live submissions on target Core are never touched).
	for _, fm := range forms {
		fields, _ := validateFormFields(fm.Fields)
		settings, _ := validateFormSettings(fm.Settings, fields)
		name := strings.TrimSpace(fm.Name)
		if name == "" {
			name = fm.Slug
		}
		existing, err := e.store.Forms().GetFormBySlug(ctx, site.ID, fm.Slug)
		if err == nil && existing != nil {
			expectedVer := existing.Version
			existing.Name = name
			existing.Description = strings.TrimSpace(fm.Description)
			existing.Status = fm.Status
			existing.Fields = fields
			existing.Settings = settings
			existing.Version = expectedVer + 1
			existing.UpdatedAt = now
			existing.Normalize()
			if err := e.store.Forms().UpdateFormWithVersion(ctx, existing, expectedVer); err != nil {
				return summary, domain.ErrInternal(fmt.Sprintf("failed to update imported form %q", fm.Slug), err)
			}
			continue
		}
		newForm := &domain.Form{
			ID:          domain.NewID(),
			SiteID:      site.ID,
			Slug:        fm.Slug,
			Name:        name,
			Description: strings.TrimSpace(fm.Description),
			Status:      fm.Status,
			Fields:      fields,
			Settings:    settings,
			Version:     1,
			CreatedBy:   importer.ID,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		newForm.Normalize()
		if err := e.store.Forms().CreateForm(ctx, newForm); err != nil {
			return summary, domain.ErrInternal(fmt.Sprintf("failed to create imported form %q", fm.Slug), err)
		}
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          importer,
		Action:         "site.imported",
		ResourceType:   "site",
		ResourceID:     site.ID,
		DiffSummary: map[string]any{
			"siteSlug":    site.Slug,
			"siteUpdated": summary.SiteUpdated,
			"components":  summary.Components,
			"postTypes":   summary.PostTypes,
			"media":       summary.Media,
			"entries":     summary.Entries,
			"redirects":   summary.Redirects,
			"forms":       summary.Forms,
		},
	})

	return summary, nil
}

var errImportLineTooLong = errors.New("import line exceeds maximum length")

func readBoundedNDJSONLine(br *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf bytes.Buffer
	for {
		frag, err := br.ReadSlice('\n')
		if buf.Len()+len(frag) > maxBytes {
			return nil, false, errImportLineTooLong
		}
		buf.Write(frag)
		if err == nil {
			return buf.Bytes(), false, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return buf.Bytes(), true, nil
		}
		return nil, false, err
	}
}

func remapMediaIDsInMap(data map[string]any, idMap, urlMap, oldURLToNewURL map[string]string) map[string]any {
	if data == nil || (len(idMap) == 0 && len(oldURLToNewURL) == 0) {
		return data
	}
	out := make(map[string]any, len(data))
	for k, v := range data {
		if (k == "assetId" || k == "posterAssetId") && v != nil {
			if s, ok := v.(string); ok {
				if newID, remapped := idMap[s]; remapped {
					out[k] = newID
					continue
				}
			}
		}
		if k == "url" && v != nil {
			if s, ok := v.(string); ok {
				if newURL, remapped := oldURLToNewURL[s]; remapped {
					out[k] = newURL
					continue
				}
			}
		}
		out[k] = remapMediaIDsInValue(v, idMap, urlMap, oldURLToNewURL)
	}
	return out
}

func remapMediaIDsInValue(v any, idMap, urlMap, oldURLToNewURL map[string]string) any {
	switch tv := v.(type) {
	case map[string]any:
		return remapMediaIDsInMap(tv, idMap, urlMap, oldURLToNewURL)
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = remapMediaIDsInValue(item, idMap, urlMap, oldURLToNewURL)
		}
		return out
	case string:
		if newURL, ok := oldURLToNewURL[tv]; ok {
			return newURL
		}
		res := tv
		if strings.Contains(res, "<") {
			res = remapMediaIDsInHTML(res, idMap, urlMap, oldURLToNewURL)
		} else {
			for oldID, newID := range idMap {
				if strings.Contains(res, "/delivery/v1/media/"+oldID) {
					replacement := "/delivery/v1/media/" + newID
					if newURL := urlMap[oldID]; newURL != "" {
						replacement = newURL
					}
					res = strings.ReplaceAll(res, "/delivery/v1/media/"+oldID, replacement)
				}
			}
		}
		return res
	default:
		return v
	}
}

func remapMediaIDsInHTML(rawHTML string, idMap, urlMap, oldURLToNewURL map[string]string) string {
	bodyCtx := &html.Node{
		Type:     html.ElementNode,
		DataAtom: atom.Body,
		Data:     "body",
	}
	nodes, err := html.ParseFragment(strings.NewReader(rawHTML), bodyCtx)
	if err != nil {
		return rawHTML
	}

	changed := false
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && strings.EqualFold(n.Data, "img") {
			var srcVal, assetIDVal string
			for _, attr := range n.Attr {
				switch strings.ToLower(strings.TrimSpace(attr.Key)) {
				case "src":
					srcVal = strings.TrimSpace(attr.Val)
				case "data-asset-id":
					assetIDVal = strings.TrimSpace(attr.Val)
				}
			}
			if assetIDVal != "" {
				if newID, remapped := idMap[assetIDVal]; remapped {
					setHTMLAttr(n, "data-asset-id", newID)
					changed = true
					if newURL := urlMap[assetIDVal]; newURL != "" && isSafeMediaAssetURL(newURL) {
						setHTMLAttr(n, "src", newURL)
					} else if srcVal != "" {
						if newURL, ok := oldURLToNewURL[srcVal]; ok && isSafeMediaAssetURL(newURL) {
							setHTMLAttr(n, "src", newURL)
						} else if strings.Contains(srcVal, "/delivery/v1/media/"+assetIDVal) {
							setHTMLAttr(n, "src", strings.ReplaceAll(srcVal, "/delivery/v1/media/"+assetIDVal, "/delivery/v1/media/"+newID))
						}
					}
				} else if srcVal != "" {
					if newURL, ok := oldURLToNewURL[srcVal]; ok && isSafeMediaAssetURL(newURL) {
						setHTMLAttr(n, "src", newURL)
						changed = true
					}
				}
			} else if srcVal != "" {
				if newURL, ok := oldURLToNewURL[srcVal]; ok && isSafeMediaAssetURL(newURL) {
					setHTMLAttr(n, "src", newURL)
					changed = true
				} else if strings.HasPrefix(srcVal, "/delivery/v1/media/") {
					oldID := strings.TrimPrefix(srcVal, "/delivery/v1/media/")
					if newID, remapped := idMap[oldID]; remapped {
						if newURL := urlMap[oldID]; newURL != "" && isSafeMediaAssetURL(newURL) {
							setHTMLAttr(n, "src", newURL)
						} else {
							setHTMLAttr(n, "src", "/delivery/v1/media/"+newID)
						}
						changed = true
					}
				}
			}
		} else if n.Type == html.ElementNode && strings.EqualFold(n.Data, "cms-block") {
			var rawProps string
			for _, attr := range n.Attr {
				if strings.EqualFold(strings.TrimSpace(attr.Key), "data-props") {
					rawProps = attr.Val
					break
				}
			}
			if strings.TrimSpace(rawProps) != "" {
				var props map[string]any
				dec := json.NewDecoder(strings.NewReader(rawProps))
				dec.UseNumber()
				if err := dec.Decode(&props); err == nil && props != nil {
					remapped := remapMediaIDsInMap(props, idMap, urlMap, oldURLToNewURL)
					if updatedJSON, mErr := json.Marshal(remapped); mErr == nil {
						if string(updatedJSON) != rawProps {
							setHTMLAttr(n, "data-props", string(updatedJSON))
							changed = true
						}
					}
				}
			}
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch)
		}
	}

	for _, n := range nodes {
		walk(n)
	}
	if !changed {
		return rawHTML
	}
	var buf bytes.Buffer
	for _, n := range nodes {
		if err := html.Render(&buf, n); err != nil {
			return rawHTML
		}
	}
	return buf.String()
}
