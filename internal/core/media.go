package core

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

const (
	defaultPresignTTL           = 15 * time.Minute
	defaultEphemeralTTL         = 24 * time.Hour
	stalePendingUploadTTL       = 1 * time.Hour
	staleProcessingUploadTTL    = 15 * time.Minute
	mediaSniffReadHeadBytes     = 256 * 1024      // 256 KiB covers most EXIF/ICC JPEGs, PNGs, GIFs, WebP, ISO-BMFF/AVIF ispe
	maxJPEGHeaderScanBytes      = 4 * 1024 * 1024 // 4 MiB streaming fallback cap for multi-hundred-KiB EXIF/ICC JPEGs
	maxMediaTextFieldRunes      = 1000
	defaultMediaCleanupBatch    = 100
	maxInlineHTMLImagesPerEntry = 20
)

type mediaQuotaRemainingChecker interface {
	RemainingDailyMediaBytes(keyID string, dailyCap int64) int64
}

const maxMediaQuotaTrackEntries = 10000

type mediaQuotaDayEntry struct {
	day   string
	bytes int64
}

func (e *Engine) recordMediaQuotaUsed(keyID string, charged int64, now time.Time) {
	if e == nil || keyID == "" || charged <= 0 {
		return
	}
	day := now.UTC().Format("2006-01-02")

	e.mediaQuotaMu.Lock()
	defer e.mediaQuotaMu.Unlock()

	if e.mediaQuotaTrack == nil {
		e.mediaQuotaTrack = make(map[string]mediaQuotaDayEntry)
	}
	if (e.mediaQuotaDay != "" && e.mediaQuotaDay != day) || len(e.mediaQuotaTrack) >= maxMediaQuotaTrackEntries {
		for tk, entry := range e.mediaQuotaTrack {
			if entry.day != day {
				delete(e.mediaQuotaTrack, tk)
			}
		}
		e.mediaQuotaTrack = compactMapIfSparse(e.mediaQuotaTrack, &e.mediaQuotaPeak)
	}
	e.mediaQuotaDay = day

	if _, exists := e.mediaQuotaTrack[keyID]; !exists && len(e.mediaQuotaTrack) >= maxMediaQuotaTrackEntries {
		return
	}
	cur := e.mediaQuotaTrack[keyID]
	if cur.day != day {
		cur = mediaQuotaDayEntry{day: day, bytes: 0}
	}
	cur.bytes += charged
	e.mediaQuotaTrack[keyID] = cur
	if len(e.mediaQuotaTrack) > e.mediaQuotaPeak {
		e.mediaQuotaPeak = len(e.mediaQuotaTrack)
	}
}

func (e *Engine) remainingDailyMediaBytes(key *domain.APIKey) int64 {
	if key == nil || key.DailyMediaBytesCap <= 0 {
		return -1
	}
	if rc, ok := e.rateLimiter.(mediaQuotaRemainingChecker); ok {
		rem := rc.RemainingDailyMediaBytes(key.ID, key.DailyMediaBytesCap)
		if rem < 0 {
			return 0
		}
		return rem
	}
	day := e.now().UTC().Format("2006-01-02")
	e.mediaQuotaMu.Lock()
	entry := e.mediaQuotaTrack[key.ID]
	e.mediaQuotaMu.Unlock()
	used := int64(0)
	if entry.day == day {
		used = entry.bytes
	}
	rem := key.DailyMediaBytesCap - used
	if rem < 0 {
		return 0
	}
	return rem
}

func (e *Engine) chargeAPIKeyMediaBytes(ctx context.Context, key *domain.APIKey, bytes int64) error {
	if key == nil || key.DailyMediaBytesCap <= 0 || bytes <= 0 {
		return nil
	}
	if err := e.CheckAPIKeyDailyMediaBytes(ctx, key, bytes); err != nil {
		return err
	}
	e.recordMediaQuotaUsed(key.ID, bytes, e.now())
	return nil
}

// --- Media Input / Output DTOs ---

// UploadMediaInput carries bytes and metadata for direct media uploads.
type UploadMediaInput struct {
	Data                []byte
	Filename            string
	DeclaredContentType string
	DefaultAlt          string
	DefaultCaption      string
	DefaultTitle        string
	Credit              string
	FocalPoint          *domain.FocalPoint
	IsEphemeral         bool
	ExpiresAt           *time.Time
	EnforceAPIKeyQuota  bool   `json:"-"`
	RequiredKind        string `json:"-"`
}

// UploadMediaResult returns the stored (or deduplicated) MediaAsset.
type UploadMediaResult struct {
	Asset        *domain.MediaAsset `json:"asset"`
	Deduplicated bool               `json:"deduplicated"`
}

// SideloadMediaInput defines JSON parameters for SSRF-safe URL sideloading.
type SideloadMediaInput struct {
	URL            string             `json:"url"`
	Filename       string             `json:"filename,omitempty"`
	DefaultAlt     string             `json:"alt,omitempty"`
	DefaultCaption string             `json:"caption,omitempty"`
	DefaultTitle   string             `json:"title,omitempty"`
	Credit         string             `json:"credit,omitempty"`
	FocalPoint     *domain.FocalPoint `json:"focalPoint,omitempty"`
	IsEphemeral    bool               `json:"isEphemeral,omitempty"`
	ExpiresAt      *time.Time         `json:"expiresAt,omitempty"`
	RequiredKind   string             `json:"-"`
}

// UploadIntentInput configures a presigned upload intent for large assets.
type UploadIntentInput struct {
	Filename       string             `json:"filename"`
	ContentType    string             `json:"contentType"`
	ByteSize       int64              `json:"byteSize"`
	DefaultAlt     string             `json:"alt,omitempty"`
	DefaultCaption string             `json:"caption,omitempty"`
	DefaultTitle   string             `json:"title,omitempty"`
	Credit         string             `json:"credit,omitempty"`
	FocalPoint     *domain.FocalPoint `json:"focalPoint,omitempty"`
	IsEphemeral    bool               `json:"isEphemeral,omitempty"`
	ExpiresAt      *time.Time         `json:"expiresAt,omitempty"`
	UploadBasePath string             `json:"-"` // e.g. "/agent/v1/media" or "/admin-api/v1/sites/{slug}/media"
}

// UploadIntentResult returns the pending asset record and its time-limited upload target.
type UploadIntentResult struct {
	Asset  *domain.MediaAsset     `json:"asset"`
	Upload *media.PresignedUpload `json:"upload"`
}

// ListMediaInput configures keyset-paginated media queries.
type ListMediaInput struct {
	Kind   string
	Status string
	Query  string
	Limit  int
	Cursor string
}

// ListMediaResult returns one keyset-paginated page of media assets.
type ListMediaResult struct {
	Assets     []domain.MediaAsset `json:"assets"`
	NextCursor string              `json:"nextCursor,omitempty"`
	HasMore    bool                `json:"hasMore"`
}

// UpdateMediaMetadataInput defines partial PATCH updates for a MediaAsset's editorial metadata.
type UpdateMediaMetadataInput struct {
	DefaultAlt         *string            `json:"defaultAlt"`
	DefaultCaption     *string            `json:"defaultCaption"`
	DefaultTitle       *string            `json:"defaultTitle"`
	Credit             *string            `json:"credit"`
	FocalPoint         *domain.FocalPoint `json:"focalPoint"`
	ClearFields        []string           `json:"clearFields,omitempty"`
	NullClears         bool               `json:"-"`
	ExplicitNullFields []string           `json:"-"`
}

// --- Core Media Service Methods ---

func (e *Engine) maxDirectBytes() int64 {
	if e.cfg.MediaMaxDirectBytes > 0 {
		return e.cfg.MediaMaxDirectBytes
	}
	return config.DefaultMediaMaxDirectBytes
}

func (e *Engine) maxPresignedBytes() int64 {
	if e.cfg.MediaMaxPresignedBytes > 0 {
		return e.cfg.MediaMaxPresignedBytes
	}
	return config.DefaultMediaMaxPresignedBytes
}

func (e *Engine) checkTotalStorageQuota(ctx context.Context, incomingBytes int64) error {
	if e.cfg.MediaMaxTotalBytes <= 0 {
		return nil
	}
	used, err := e.store.Media().TotalSizeBytes(ctx)
	if err != nil {
		return domain.ErrInternal("failed to check total media storage quota", err)
	}
	if used+incomingBytes > e.cfg.MediaMaxTotalBytes {
		return domain.ErrUnprocessable(
			"storage_limit_reached",
			fmt.Sprintf("media storage limit reached (%d of %d bytes used); delete unused media or upgrade your plan", used, e.cfg.MediaMaxTotalBytes),
		)
	}
	return nil
}

func (e *Engine) buildMediaURL(asset *domain.MediaAsset) string {
	tmpl := strings.TrimSpace(e.cfg.MediaCDNURLTemplate)
	if tmpl == "" {
		return "/delivery/v1/media/" + asset.ID
	}
	r := strings.NewReplacer(
		"{key}", asset.StorageKey,
		"{id}", asset.ID,
		"{siteId}", asset.SiteID,
		"{ext}", asset.Extension,
	)
	return r.Replace(tmpl)
}

func (e *Engine) ensureMediaStorage() error {
	if e.mediaStorage == nil {
		return domain.ErrServiceUnavailable("media storage driver is not configured")
	}
	return nil
}

// UploadMedia validates size, sniffs magic bytes & dimensions, deduplicates by per-site SHA-256,
// stores object bytes in StorageDriver, and persists the ready media_assets record.
func (e *Engine) UploadMedia(ctx context.Context, siteSlug string, actor domain.Actor, input UploadMediaInput) (*UploadMediaResult, error) {
	if err := e.ensureMediaStorage(); err != nil {
		return nil, err
	}
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}

	if len(input.Data) == 0 {
		return nil, domain.ErrUnprocessable("media_empty", "media upload payload must not be empty")
	}
	maxBytes := e.maxDirectBytes()
	if int64(len(input.Data)) > maxBytes {
		return nil, domain.ErrUnprocessable("media_too_large",
			fmt.Sprintf("media payload size %d exceeds direct upload limit of %d bytes", len(input.Data), maxBytes))
	}

	if err := validateFocalPoint(input.FocalPoint); err != nil {
		return nil, err
	}
	defaultAlt, err := validateMediaTextField("alt", "Default Alt", input.DefaultAlt)
	if err != nil {
		return nil, err
	}
	defaultCaption, err := validateMediaTextField("caption", "Default Caption", input.DefaultCaption)
	if err != nil {
		return nil, err
	}
	defaultTitle, err := validateMediaTextField("title", "Default Title", input.DefaultTitle)
	if err != nil {
		return nil, err
	}
	credit, err := validateMediaTextField("credit", "Credit", input.Credit)
	if err != nil {
		return nil, err
	}

	now := e.now()
	expiresAt, err := validateMediaExpiresAt(input.IsEphemeral, input.ExpiresAt, now)
	if err != nil {
		return nil, err
	}

	sniff, err := media.Sniff(input.Data, input.DeclaredContentType)
	if err != nil {
		return nil, mapSniffError(err)
	}
	if sniff.MIMEType == "text/plain" || sniff.MIMEType == "text/csv" {
		if err := media.ValidateSafeUTF8TextStream(bytes.NewReader(input.Data)); err != nil {
			return nil, mapSniffError(err)
		}
	}

	if input.RequiredKind != "" && sniff.Kind != input.RequiredKind {
		return nil, domain.ErrUnprocessable("media_kind_mismatch",
			fmt.Sprintf("uploaded media resolved to %q (%s), expected %q", sniff.Kind, sniff.MIMEType, input.RequiredKind))
	}

	sum := sha256.Sum256(input.Data)
	hash := hex.EncodeToString(sum[:])

	// Per-site SHA-256 deduplication (zero duplicate storage and zero duplicate quota charge!).
	if existing, err := e.store.Media().GetBySHA256(ctx, site.ID, hash); err == nil && existing != nil {
		if existing.IsEphemeral && !input.IsEphemeral {
			if promoted, pErr := e.store.Media().PromoteEphemeralToPermanent(ctx, site.ID, existing.ID, now); pErr == nil && promoted != nil {
				existing = promoted
			}
		}
		return &UploadMediaResult{
			Asset:        existing,
			Deduplicated: true,
		}, nil
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, domain.ErrInternal("failed to check media deduplication", err)
	}

	// Enforce instance-wide media storage cap BEFORE writing to storage or DB.
	if err := e.checkTotalStorageQuota(ctx, int64(len(input.Data))); err != nil {
		return nil, err
	}

	// Enforce per-API-key daily media byte cap BEFORE writing to storage, DB, outbox, or audit log.
	if input.EnforceAPIKeyQuota {
		if callerAPIKey := APIKeyFromContext(ctx); callerAPIKey != nil {
			if err := e.chargeAPIKeyMediaBytes(ctx, callerAPIKey, int64(len(input.Data))); err != nil {
				return nil, err
			}
		}
	}

	assetID := domain.NewID()
	storageKey := fmt.Sprintf("%s/%s%s", site.ID, assetID, sniff.Extension)
	filename := normalizeFilename(input.Filename, assetID+sniff.Extension)

	asset := &domain.MediaAsset{
		ID:             assetID,
		SiteID:         site.ID,
		SHA256:         hash,
		Kind:           sniff.Kind,
		MIMEType:       sniff.MIMEType,
		Extension:      sniff.Extension,
		Filename:       filename,
		ByteSize:       int64(len(input.Data)),
		Width:          sniff.Width,
		Height:         sniff.Height,
		FocalPoint:     cloneFocalPoint(input.FocalPoint),
		StorageKey:     storageKey,
		Status:         domain.MediaStatusReady,
		Version:        1,
		DefaultAlt:     defaultAlt,
		DefaultCaption: defaultCaption,
		DefaultTitle:   defaultTitle,
		Credit:         credit,
		IsEphemeral:    input.IsEphemeral,
		ExpiresAt:      expiresAt,
		CreatedBy:      actor,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	asset.URL = e.buildMediaURL(asset)

	if err := e.mediaStorage.Put(ctx, asset.StorageKey, input.Data, asset.MIMEType); err != nil {
		return nil, domain.ErrInternal("failed to write media object to storage", err)
	}

	if err := e.store.Media().Create(ctx, asset); err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_ = e.mediaStorage.Delete(cleanupCtx, asset.StorageKey)
		cancel()
		if errors.Is(err, store.ErrConflict) {
			// Concurrent upload of identical bytes won the unique (site_id, sha256) index.
			if existing, getErr := e.store.Media().GetBySHA256(ctx, site.ID, hash); getErr == nil && existing != nil {
				if existing.IsEphemeral && !input.IsEphemeral {
					if promoted, pErr := e.store.Media().PromoteEphemeralToPermanent(ctx, site.ID, existing.ID, e.now()); pErr == nil && promoted != nil {
						existing = promoted
					}
				}
				return &UploadMediaResult{
					Asset:        existing,
					Deduplicated: true,
				}, nil
			}
		}
		return nil, domain.ErrInternal("failed to persist media metadata", err)
	}

	e.emitOutboxEvent(ctx, newOutboxEvent(site.ID, domain.EventMediaCreated, "media_asset", asset.ID, map[string]any{
		"filename": asset.Filename,
		"mimeType": asset.MIMEType,
		"kind":     asset.Kind,
		"url":      asset.URL,
	}, []string{"site:" + site.Slug, "media:" + asset.ID}, now))

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "media.uploaded",
		ResourceType:   "media_asset",
		ResourceID:     asset.ID,
		DiffSummary:    map[string]any{"filename": asset.Filename, "mimeType": asset.MIMEType, "byteSize": asset.ByteSize},
	})

	return &UploadMediaResult{
		Asset:        asset,
		Deduplicated: false,
	}, nil
}

// SideloadMediaFromURL fetches a remote URL via the SSRF-hardened SafeFetcher and runs
// the exact same magic-byte sniffing, SHA-256 deduplication, and storage pipeline.
func (e *Engine) SideloadMediaFromURL(ctx context.Context, siteSlug string, actor domain.Actor, input SideloadMediaInput) (*UploadMediaResult, error) {
	if err := e.ensureMediaStorage(); err != nil {
		return nil, err
	}
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}

	rawURL := strings.TrimSpace(input.URL)
	if rawURL == "" {
		return nil, domain.ErrUnprocessable("invalid_url", "url must not be empty", domain.ValidationIssue{
			Field:   "url",
			Label:   "URL",
			Code:    "required",
			Message: "url must not be empty",
		})
	}

	maxFetchBytes := e.maxDirectBytes()
	clampedByQuota := false
	var quotaCap int64
	if callerAPIKey := APIKeyFromContext(ctx); callerAPIKey != nil && callerAPIKey.DailyMediaBytesCap > 0 {
		remaining := e.remainingDailyMediaBytes(callerAPIKey)
		if remaining <= 0 {
			return nil, domain.ErrRateLimited(fmt.Sprintf("API key daily media quota (%d bytes) exceeded", callerAPIKey.DailyMediaBytesCap))
		}
		if remaining < maxFetchBytes {
			maxFetchBytes = remaining
			clampedByQuota = true
			quotaCap = callerAPIKey.DailyMediaBytesCap
		}
	}
	fetched, err := e.mediaFetcher.Fetch(ctx, rawURL, maxFetchBytes)
	if err != nil {
		if clampedByQuota && errors.Is(err, media.ErrMediaTooLarge) {
			return nil, domain.ErrRateLimited(fmt.Sprintf("API key daily media byte quota (%d bytes) exceeded", quotaCap))
		}
		return nil, mapFetchError(err)
	}

	filename := strings.TrimSpace(input.Filename)
	if filename == "" {
		filename = fetched.Filename
	}

	return e.UploadMedia(ctx, siteSlug, actor, UploadMediaInput{
		Data:                fetched.Data,
		Filename:            filename,
		DeclaredContentType: fetched.ContentType,
		DefaultAlt:          input.DefaultAlt,
		DefaultCaption:      input.DefaultCaption,
		DefaultTitle:        input.DefaultTitle,
		Credit:              input.Credit,
		FocalPoint:          input.FocalPoint,
		IsEphemeral:         input.IsEphemeral,
		ExpiresAt:           input.ExpiresAt,
		EnforceAPIKeyQuota:  true,
		RequiredKind:        input.RequiredKind,
	})
}

// CreateUploadIntent creates a pending_upload media asset record and returns a presigned
// upload URL (S3 SigV4 query URL for s3 driver, or HMAC-signed local PUT URL for local driver).
func (e *Engine) CreateUploadIntent(ctx context.Context, siteSlug string, actor domain.Actor, input UploadIntentInput) (*UploadIntentResult, error) {
	if err := e.ensureMediaStorage(); err != nil {
		return nil, err
	}
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}

	maxPresigned := e.maxPresignedBytes()
	if input.ByteSize <= 0 {
		return nil, domain.ErrUnprocessable("invalid_byte_size", "byteSize must be a positive integer", domain.ValidationIssue{
			Field:   "byteSize",
			Label:   "Byte Size",
			Code:    "min",
			Message: "byteSize must be greater than 0",
		})
	}
	if input.ByteSize > maxPresigned {
		return nil, domain.ErrUnprocessable("media_too_large",
			fmt.Sprintf("byteSize %d exceeds presigned upload limit of %d bytes", input.ByteSize, maxPresigned))
	}

	kind, canonicalMIME, ext, ok := media.LookupAllowedMIME(input.ContentType)
	if !ok {
		return nil, domain.ErrUnprocessable("media_unsupported_type",
			fmt.Sprintf("contentType %q is not an allowed media type", input.ContentType))
	}

	if err := validateFocalPoint(input.FocalPoint); err != nil {
		return nil, err
	}
	defaultAlt, err := validateMediaTextField("alt", "Default Alt", input.DefaultAlt)
	if err != nil {
		return nil, err
	}
	defaultCaption, err := validateMediaTextField("caption", "Default Caption", input.DefaultCaption)
	if err != nil {
		return nil, err
	}
	defaultTitle, err := validateMediaTextField("title", "Default Title", input.DefaultTitle)
	if err != nil {
		return nil, err
	}
	credit, err := validateMediaTextField("credit", "Credit", input.Credit)
	if err != nil {
		return nil, err
	}

	now := e.now()
	expiresAt, err := validateMediaExpiresAt(input.IsEphemeral, input.ExpiresAt, now)
	if err != nil {
		return nil, err
	}

	// Enforce instance-wide media storage cap BEFORE allocating a presigned upload intent.
	if err := e.checkTotalStorageQuota(ctx, input.ByteSize); err != nil {
		return nil, err
	}

	// Enforce per-API-key daily media byte cap authoritatively in core AFTER all validation.
	if callerAPIKey := APIKeyFromContext(ctx); callerAPIKey != nil {
		if err := e.chargeAPIKeyMediaBytes(ctx, callerAPIKey, input.ByteSize); err != nil {
			return nil, err
		}
	}

	assetID := domain.NewID()
	nonce := domain.NewID()
	stagingKey := fmt.Sprintf("_staging/%s/%s/%s%s", site.ID, assetID, nonce, ext)
	filename := normalizeFilename(input.Filename, assetID+ext)

	asset := &domain.MediaAsset{
		ID:             assetID,
		SiteID:         site.ID,
		SHA256:         "",
		Kind:           kind,
		MIMEType:       canonicalMIME,
		Extension:      ext,
		Filename:       filename,
		ByteSize:       input.ByteSize,
		FocalPoint:     cloneFocalPoint(input.FocalPoint),
		StorageKey:     stagingKey,
		URL:            "",
		Status:         domain.MediaStatusPendingUpload,
		Version:        1,
		DefaultAlt:     defaultAlt,
		DefaultCaption: defaultCaption,
		DefaultTitle:   defaultTitle,
		Credit:         credit,
		IsEphemeral:    input.IsEphemeral,
		ExpiresAt:      expiresAt,
		CreatedBy:      actor,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	var presigned *media.PresignedUpload
	if e.mediaStorage.Driver() == config.MediaDriverLocal {
		uploadExpires := now.Add(defaultPresignTTL)
		basePath := strings.TrimRight(strings.TrimSpace(input.UploadBasePath), "/")
		if basePath == "" {
			basePath = "/agent/v1/media"
		}
		plane := planeFromUploadPath(basePath)
		token := e.signLocalUploadToken(site.ID, asset.ID, input.ByteSize, actor.Kind, plane, uploadExpires)
		presigned = &media.PresignedUpload{
			Method: "PUT",
			URL:    fmt.Sprintf("%s/%s/upload?token=%s", basePath, asset.ID, token),
			Headers: map[string]string{
				"Content-Type": canonicalMIME,
			},
			Expires: uploadExpires,
		}
	} else {
		presigned, err = e.mediaStorage.PresignPut(ctx, stagingKey, canonicalMIME, input.ByteSize, defaultPresignTTL)
		if err != nil {
			return nil, domain.ErrInternal("failed to generate presigned upload URL", err)
		}
	}

	if err := e.store.Media().Create(ctx, asset); err != nil {
		return nil, domain.ErrInternal("failed to create pending upload intent", err)
	}

	return &UploadIntentResult{
		Asset:  asset,
		Upload: presigned,
	}, nil
}

// UploadLocalIntentBytes validates the signed upload token and streams bytes into local staging storage
// for a pending_upload asset, atomically transitioning pending_upload -> uploaded.
func (e *Engine) UploadLocalIntentBytes(ctx context.Context, siteSlug, assetID, token string, r io.Reader) error {
	return e.UploadLocalIntentBytesForPlane(ctx, siteSlug, assetID, token, "", r)
}

// UploadLocalIntentBytesForPlane validates the plane-bound signed upload token, verifies the storage key,
// streams bytes into local staging storage, and atomically transitions pending_upload -> uploaded.
func (e *Engine) UploadLocalIntentBytesForPlane(ctx context.Context, siteSlug, assetID, token, expectedPlane string, r io.Reader) error {
	if err := e.ensureMediaStorage(); err != nil {
		return err
	}
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return err
	}

	maxAllowed, actorKind, err := e.verifyLocalUploadToken(site.ID, assetID, token, expectedPlane, e.now())
	if err != nil {
		return err
	}
	if err := checkAgentWriteAllowed(site, domain.Actor{Kind: actorKind}); err != nil {
		return err
	}

	asset, err := e.store.Media().GetByID(ctx, site.ID, assetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("media_not_found", fmt.Sprintf("media asset %q not found", assetID))
		}
		return domain.ErrInternal("failed to load media asset", err)
	}
	if asset.Status != domain.MediaStatusPendingUpload {
		return domain.ErrConflict("invalid_media_status", fmt.Sprintf("media asset %q is not awaiting upload (status: %q)", assetID, asset.Status))
	}
	if err := media.ValidateSiteStorageKey(asset.SiteID, asset.StorageKey, true); err != nil {
		return domain.ErrUnprocessable("invalid_storage_key", fmt.Sprintf("invalid staging storage key for media asset %q", assetID))
	}

	capLimit := e.maxPresignedBytes()
	if maxAllowed > 0 && maxAllowed < capLimit {
		capLimit = maxAllowed
	}
	if asset.ByteSize > 0 && asset.ByteSize < capLimit {
		capLimit = asset.ByteSize
	}

	cleanupStaging := func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_ = e.mediaStorage.Delete(cleanupCtx, asset.StorageKey)
		cancel()
	}

	// Stream through a counting reader capped at capLimit+1 to prevent unbounded writes.
	cr := &limitCheckReader{r: io.LimitReader(r, capLimit+1), limit: capLimit}
	if err := e.mediaStorage.PutStream(ctx, asset.StorageKey, cr, -1, asset.MIMEType); err != nil {
		if errors.Is(err, media.ErrMediaTooLarge) {
			return domain.ErrUnprocessable("media_too_large", fmt.Sprintf("uploaded payload exceeds allowed limit of %d bytes", capLimit))
		}
		return domain.ErrInternal("failed to stream upload to storage", err)
	}
	if cr.n == 0 {
		cleanupStaging()
		return domain.ErrUnprocessable("media_empty", "upload body must not be empty")
	}

	// Atomically transition pending_upload -> uploaded; if the row was deleted, swept, or concurrently
	// transitioned while streaming, remove the staged file to prevent post-delete storage resurrection.
	marked, err := e.store.Media().MarkUploadedIfPending(ctx, site.ID, asset.ID, e.now())
	if err != nil {
		cleanupStaging()
		return domain.ErrInternal("failed to mark upload as uploaded", err)
	}
	if !marked {
		cleanupStaging()
		return domain.ErrConflict("invalid_media_status", fmt.Sprintf("media asset %q state changed concurrently during upload", assetID))
	}
	return nil
}

type limitCheckReader struct {
	r     io.Reader
	limit int64
	n     int64
}

func (c *limitCheckReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.limit {
		return n, media.ErrMediaTooLarge
	}
	return n, err
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	cw.n += int64(n)
	return n, err
}

// CompleteUploadIntent atomically claims a pending_upload or uploaded asset into processing
// (durably persisting its quarantine_key and processing_started_at lease), copies staged bytes
// to server-private quarantine, verifies magic bytes/dimensions/full text safety and streaming SHA-256,
// deduplicates against existing ready assets (promoting ephemeral -> permanent when appropriate),
// promotes verified quarantined bytes with replaced safe metadata to the final immutable storage key,
// and atomically transitions processing -> ready without overwriting editorial metadata.
func (e *Engine) CompleteUploadIntent(ctx context.Context, siteSlug string, actor domain.Actor, assetID string) (*UploadMediaResult, error) {
	if err := e.ensureMediaStorage(); err != nil {
		return nil, err
	}
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}

	// Atomically claim pending_upload | uploaded -> processing and durably persist quarantineKey
	// and processing_started_at BEFORE touching storage so crashes are always recoverable by cleanup.
	quarantineKey := fmt.Sprintf("quarantine/%s/%s", site.ID, domain.NewID())
	claimedAsset, err := e.store.Media().ClaimProcessing(ctx, site.ID, assetID, quarantineKey, e.now())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("media_not_found", fmt.Sprintf("media asset %q not found", assetID))
		}
		if errors.Is(err, store.ErrInvalidMediaState) {
			return nil, domain.ErrConflict("upload_already_processing_or_completed", fmt.Sprintf("media asset %q is already processing or cannot be completed", assetID))
		}
		return nil, domain.ErrInternal("failed to claim pending upload", err)
	}

	stagingKey := claimedAsset.StorageKey
	declaredMaxBytes := claimedAsset.ByteSize

	deleteStorageDetached := func(keys ...string) {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		for _, k := range keys {
			if k == "" {
				continue
			}
			_ = e.mediaStorage.Delete(cleanupCtx, k)
		}
	}

	failProcessing := func(apiErr *domain.APIError) (*UploadMediaResult, error) {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = e.mediaStorage.Delete(cleanupCtx, quarantineKey)
		if stagingKey != "" && media.ValidateSiteStorageKey(site.ID, stagingKey, true) == nil {
			_ = e.mediaStorage.Delete(cleanupCtx, stagingKey)
		}
		_, _ = e.store.Media().MarkFailedFromProcessing(cleanupCtx, site.ID, claimedAsset.ID, e.now())
		return nil, apiErr
	}

	if err := media.ValidateSiteStorageKey(site.ID, stagingKey, true); err != nil {
		return failProcessing(domain.ErrUnprocessable("invalid_storage_key", fmt.Sprintf("invalid staging storage key for media asset %q", claimedAsset.ID)))
	}

	copyObject := func(srcKey, dstKey, contentType, contentDisposition string, size int64) error {
		if metaStager, ok := e.mediaStorage.(media.MetadataStagingStorage); ok {
			return metaStager.CopyObjectWithMetadata(ctx, srcKey, dstKey, contentType, contentDisposition)
		}
		if stager, ok := e.mediaStorage.(media.StagingStorage); ok {
			return stager.CopyObject(ctx, srcKey, dstKey)
		}
		srcRC, getErr := e.mediaStorage.Get(ctx, srcKey)
		if getErr != nil {
			return getErr
		}
		putErr := e.mediaStorage.PutStream(ctx, dstKey, srcRC, size, contentType)
		_ = srcRC.Close()
		return putErr
	}

	if err := copyObject(stagingKey, quarantineKey, "application/octet-stream", "attachment", -1); err != nil {
		if errors.Is(err, media.ErrNotFound) {
			return failProcessing(domain.ErrUnprocessable("media_upload_missing", "uploaded object not found in storage"))
		}
		return failProcessing(domain.ErrInternal("failed to quarantine staged media object", err))
	}

	// Perform ALL verification strictly against the immutable server-private quarantineKey.
	actualSize, err := e.mediaStorage.Stat(ctx, quarantineKey)
	if err != nil {
		if errors.Is(err, media.ErrNotFound) {
			return failProcessing(domain.ErrUnprocessable("media_upload_missing", "uploaded object not found in storage"))
		}
		return failProcessing(domain.ErrInternal("failed to stat quarantined object", err))
	}

	if actualSize <= 0 {
		return failProcessing(domain.ErrUnprocessable("media_empty", "uploaded object is empty"))
	}
	maxPresigned := e.maxPresignedBytes()
	if actualSize > maxPresigned {
		return failProcessing(domain.ErrUnprocessable("media_too_large",
			fmt.Sprintf("uploaded object size %d exceeds maximum presigned limit %d", actualSize, maxPresigned)))
	}
	if declaredMaxBytes > 0 && actualSize > declaredMaxBytes {
		return failProcessing(domain.ErrUnprocessable("media_too_large",
			fmt.Sprintf("uploaded object size %d exceeds declared byteSize %d", actualSize, declaredMaxBytes)))
	}

	head, err := e.mediaStorage.ReadHead(ctx, quarantineKey, mediaSniffReadHeadBytes)
	if err != nil {
		return failProcessing(domain.ErrInternal("failed to read quarantined object header", err))
	}

	sniff, err := media.Sniff(head, claimedAsset.MIMEType)
	if err != nil {
		// Streaming JPEG fallback for camera JPEGs whose EXIF/ICC/gain-map exceeds mediaSniffReadHeadBytes.
		if len(head) >= 3 && head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF && int64(len(head)) < actualSize {
			if jrc, getErr := e.mediaStorage.Get(ctx, quarantineKey); getErr == nil {
				scanCap := maxJPEGHeaderScanBytes
				if actualSize < int64(scanCap) {
					scanCap = int(actualSize)
				}
				jSniff, jErr := media.SniffJPEGStream(io.LimitReader(jrc, int64(scanCap)), claimedAsset.MIMEType)
				_ = jrc.Close()
				if jErr == nil {
					sniff = jSniff
					err = nil
				} else {
					err = jErr
				}
			}
		}
		if err != nil {
			return failProcessing(mapSniffError(err))
		}
	}

	// Stream full quarantined object through SHA-256 (and full-body UTF-8/XSS scan for text/plain & text/csv)
	// without buffering large media files in RAM.
	capLimit := maxPresigned
	if declaredMaxBytes > 0 && declaredMaxBytes < capLimit {
		capLimit = declaredMaxBytes
	}
	rc, err := e.mediaStorage.Get(ctx, quarantineKey)
	if err != nil {
		return failProcessing(domain.ErrInternal("failed to open quarantined object for hashing", err))
	}
	hasher := sha256.New()
	var hashedBytes int64
	var streamErr error
	if sniff.MIMEType == "text/plain" || sniff.MIMEType == "text/csv" {
		cw := &countingWriter{w: hasher}
		tr := io.TeeReader(io.LimitReader(rc, capLimit+1), cw)
		streamErr = media.ValidateSafeUTF8TextStream(tr)
		hashedBytes = cw.n
	} else {
		hashedBytes, streamErr = io.Copy(hasher, io.LimitReader(rc, capLimit+1))
	}
	_ = rc.Close()
	if streamErr != nil {
		if errors.Is(streamErr, media.ErrUnsupportedMediaType) || errors.Is(streamErr, media.ErrContentMismatch) {
			return failProcessing(mapSniffError(streamErr))
		}
		return failProcessing(domain.ErrInternal("failed to hash quarantined object", streamErr))
	}
	if hashedBytes > capLimit {
		return failProcessing(domain.ErrUnprocessable("media_too_large",
			fmt.Sprintf("uploaded object exceeds allowed limit of %d bytes", capLimit)))
	}
	hash := hex.EncodeToString(hasher.Sum(nil))

	cleanupPlaceholder := func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, delErr := e.store.Media().DeleteAtomicReturningKeys(cleanupCtx, site.ID, claimedAsset.ID, []domain.MediaStatus{domain.MediaStatusProcessing}, false); delErr != nil {
			_, _ = e.store.Media().MarkFailedFromProcessing(cleanupCtx, site.ID, claimedAsset.ID, e.now())
		}
	}

	// Check SHA-256 deduplication against existing ready assets.
	if existing, err := e.store.Media().GetBySHA256(ctx, site.ID, hash); err == nil && existing != nil && existing.ID != claimedAsset.ID && existing.Status == domain.MediaStatusReady {
		if existing.IsEphemeral && !claimedAsset.IsEphemeral {
			if promoted, pErr := e.store.Media().PromoteEphemeralToPermanent(ctx, site.ID, existing.ID, e.now()); pErr == nil && promoted != nil {
				existing = promoted
			}
		}
		deleteStorageDetached(quarantineKey, stagingKey)
		cleanupPlaceholder()
		return &UploadMediaResult{
			Asset:        existing,
			Deduplicated: true,
		}, nil
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return failProcessing(domain.ErrInternal("failed to check media deduplication", err))
	}

	// Promote verified quarantined object to final immutable serving key with safe replaced metadata.
	finalKey := fmt.Sprintf("%s/%s%s", site.ID, claimedAsset.ID, sniff.Extension)
	if err := copyObject(quarantineKey, finalKey, sniff.MIMEType, safeContentDisposition(sniff.MIMEType), hashedBytes); err != nil {
		return failProcessing(domain.ErrInternal("failed to promote quarantined media object", err))
	}

	now := e.now()
	urlAsset := *claimedAsset
	urlAsset.StorageKey = finalKey
	urlAsset.Extension = sniff.Extension
	finalURL := e.buildMediaURL(&urlAsset)

	// Column-scoped atomic transition processing -> ready (NEVER overwrites editorial metadata).
	readyAsset, err := e.store.Media().PromoteToReady(ctx, site.ID, claimedAsset.ID, store.MediaPromoteParams{
		SHA256:     hash,
		Kind:       sniff.Kind,
		MIMEType:   sniff.MIMEType,
		Extension:  sniff.Extension,
		ByteSize:   hashedBytes,
		Width:      sniff.Width,
		Height:     sniff.Height,
		DurationMs: claimedAsset.DurationMs,
		StorageKey: finalKey,
		URL:        finalURL,
		UpdatedAt:  now,
	})
	if err != nil {
		deleteStorageDetached(finalKey)
		if errors.Is(err, store.ErrUniqueViolation) {
			// Concurrent completion of identical content won the unique (site_id, sha256) index.
			if existing, getErr := e.store.Media().GetBySHA256(ctx, site.ID, hash); getErr == nil && existing != nil && existing.ID != claimedAsset.ID {
				if existing.IsEphemeral && !claimedAsset.IsEphemeral {
					if promoted, pErr := e.store.Media().PromoteEphemeralToPermanent(ctx, site.ID, existing.ID, e.now()); pErr == nil && promoted != nil {
						existing = promoted
					}
				}
				deleteStorageDetached(quarantineKey, stagingKey)
				cleanupPlaceholder()
				return &UploadMediaResult{Asset: existing, Deduplicated: true}, nil
			}
		}
		if errors.Is(err, store.ErrInvalidMediaState) {
			deleteStorageDetached(quarantineKey, stagingKey)
			return nil, domain.ErrConflict("upload_already_processing_or_completed", fmt.Sprintf("media asset %q state changed concurrently", claimedAsset.ID))
		}
		deleteStorageDetached(quarantineKey, stagingKey)
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_, _ = e.store.Media().MarkFailedFromProcessing(cleanupCtx, site.ID, claimedAsset.ID, e.now())
		cancel()
		return nil, domain.ErrInternal("failed to finalize media asset", err)
	}

	// Remove quarantine & staging objects ONLY after the ready state is durably committed.
	if stagingKey != "" && stagingKey != finalKey {
		deleteStorageDetached(quarantineKey, stagingKey)
	} else {
		deleteStorageDetached(quarantineKey)
	}

	e.emitOutboxEvent(ctx, newOutboxEvent(site.ID, domain.EventMediaCreated, "media_asset", readyAsset.ID, map[string]any{
		"filename": readyAsset.Filename,
		"mimeType": readyAsset.MIMEType,
		"kind":     readyAsset.Kind,
		"url":      readyAsset.URL,
	}, []string{"site:" + site.Slug, "media:" + readyAsset.ID}, now))

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "media.uploaded",
		ResourceType:   "media_asset",
		ResourceID:     readyAsset.ID,
		DiffSummary:    map[string]any{"filename": readyAsset.Filename, "mimeType": readyAsset.MIMEType, "byteSize": readyAsset.ByteSize},
	})

	return &UploadMediaResult{
		Asset:        readyAsset,
		Deduplicated: false,
	}, nil
}

// GetMedia retrieves a single media asset's metadata for a site.
func (e *Engine) GetMedia(ctx context.Context, siteSlug, assetID string) (*domain.MediaAsset, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	asset, err := e.store.Media().GetByID(ctx, site.ID, assetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("media_not_found", fmt.Sprintf("media asset %q not found", assetID))
		}
		return nil, domain.ErrInternal("failed to load media asset", err)
	}
	return asset, nil
}

// OpenMediaStream returns a ready media asset and an open ReadCloser to its storage bytes
// for public Delivery Plane streaming. Non-ready assets return 404.
func (e *Engine) OpenMediaStream(ctx context.Context, siteSlug, assetID string) (*domain.MediaAsset, io.ReadCloser, error) {
	if err := e.ensureMediaStorage(); err != nil {
		return nil, nil, err
	}
	asset, err := e.GetMedia(ctx, siteSlug, assetID)
	if err != nil {
		return nil, nil, err
	}
	if asset.Status != domain.MediaStatusReady {
		return nil, nil, domain.ErrNotFound("media_not_found", fmt.Sprintf("media asset %q not found", assetID))
	}
	if err := media.ValidateSiteStorageKey(asset.SiteID, asset.StorageKey, false); err != nil {
		return nil, nil, domain.ErrNotFound("media_not_found", fmt.Sprintf("media asset %q not found", assetID))
	}
	rc, err := e.mediaStorage.Get(ctx, asset.StorageKey)
	if err != nil {
		if errors.Is(err, media.ErrNotFound) {
			return nil, nil, domain.ErrNotFound("media_not_found", fmt.Sprintf("media asset %q not found", assetID))
		}
		return nil, nil, domain.ErrInternal("failed to open media stream", err)
	}
	return asset, rc, nil
}

// OpenMediaRange forwards an HTTP Range request to a storage driver implementing media.RangeStorage.
// It returns (asset, rangeObj, true, nil) when RangeStorage is supported, or (nil, nil, false, nil)
// when the active storage driver does not implement media.RangeStorage.
func (e *Engine) OpenMediaRange(ctx context.Context, siteSlug, assetID, rangeHeader string) (*domain.MediaAsset, *media.RangeObject, bool, error) {
	if err := e.ensureMediaStorage(); err != nil {
		return nil, nil, false, err
	}
	rs, ok := e.mediaStorage.(media.RangeStorage)
	if !ok {
		return nil, nil, false, nil
	}
	asset, err := e.GetMedia(ctx, siteSlug, assetID)
	if err != nil {
		return nil, nil, true, err
	}
	if asset.Status != domain.MediaStatusReady {
		return nil, nil, true, domain.ErrNotFound("media_not_found", fmt.Sprintf("media asset %q not found", assetID))
	}
	if err := media.ValidateSiteStorageKey(asset.SiteID, asset.StorageKey, false); err != nil {
		return nil, nil, true, domain.ErrNotFound("media_not_found", fmt.Sprintf("media asset %q not found", assetID))
	}
	obj, err := rs.GetRange(ctx, asset.StorageKey, rangeHeader)
	if err != nil {
		if errors.Is(err, media.ErrNotFound) {
			return nil, nil, true, domain.ErrNotFound("media_not_found", fmt.Sprintf("media asset %q not found", assetID))
		}
		return nil, nil, true, domain.ErrInternal("failed to open media range stream", err)
	}
	return asset, obj, true, nil
}

// ListMedia returns a keyset-paginated list of media assets for a site.
func (e *Engine) ListMedia(ctx context.Context, siteSlug string, input ListMediaInput) (*ListMediaResult, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}

	kind := strings.TrimSpace(input.Kind)
	if kind != "" && !domain.IsValidMediaKind(kind) {
		return nil, domain.ErrBadRequest("invalid_query_param", fmt.Sprintf("invalid media kind %q", kind))
	}
	status := strings.TrimSpace(input.Status)
	if status != "" && !domain.IsValidMediaStatus(status) {
		return nil, domain.ErrBadRequest("invalid_query_param", fmt.Sprintf("invalid media status %q", status))
	}

	var cursor *store.MediaCursor
	if strings.TrimSpace(input.Cursor) != "" {
		c, err := store.DecodeMediaCursor(strings.TrimSpace(input.Cursor))
		if err != nil {
			return nil, domain.ErrBadRequest("invalid_cursor", fmt.Sprintf("invalid cursor: %v", err))
		}
		cursor = c
	}

	res, err := e.store.Media().List(ctx, store.MediaListQuery{
		SiteID: site.ID,
		Kind:   kind,
		Status: status,
		Query:  input.Query,
		Limit:  input.Limit,
		Cursor: cursor,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalidCursor) {
			return nil, domain.ErrBadRequest("invalid_cursor", err.Error())
		}
		return nil, domain.ErrInternal("failed to list media assets", err)
	}
	return &ListMediaResult{
		Assets:     res.Assets,
		NextCursor: res.NextCursor,
		HasMore:    res.HasMore,
	}, nil
}

// UpdateMediaMetadata applies atomic column-scoped partial updates to a ready media asset's
// default editorial metadata, honoring ClearFields, X-Null-Semantics: clear, and rune limits.
func (e *Engine) UpdateMediaMetadata(ctx context.Context, siteSlug string, actor domain.Actor, assetID string, input UpdateMediaMetadataInput) (*domain.MediaAsset, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}

	clearSet := make(map[string]struct{}, len(input.ClearFields)+len(input.ExplicitNullFields))
	for _, f := range input.ClearFields {
		switch f {
		case "defaultAlt", "defaultCaption", "defaultTitle", "credit", "focalPoint":
			clearSet[f] = struct{}{}
		default:
			return nil, domain.ErrValidation("invalid clearFields entry", domain.ValidationIssue{
				Field:   "clearFields",
				Code:    "invalid_clear_field",
				Message: fmt.Sprintf("field %q cannot be cleared on media asset", f),
			})
		}
	}
	if input.NullClears {
		for _, f := range input.ExplicitNullFields {
			switch f {
			case "defaultAlt", "defaultCaption", "defaultTitle", "credit", "focalPoint":
				clearSet[f] = struct{}{}
			}
		}
	}

	var issues []domain.ValidationIssue
	checkConflict := func(field string, isSet bool) {
		if isSet {
			if _, cleared := clearSet[field]; cleared {
				issues = append(issues, domain.ValidationIssue{
					Field:   field,
					Code:    "conflicting_clear_field",
					Message: fmt.Sprintf("field %q cannot be simultaneously set and cleared", field),
				})
			}
		}
	}
	checkConflict("defaultAlt", input.DefaultAlt != nil)
	checkConflict("defaultCaption", input.DefaultCaption != nil)
	checkConflict("defaultTitle", input.DefaultTitle != nil)
	checkConflict("credit", input.Credit != nil)
	checkConflict("focalPoint", input.FocalPoint != nil)
	if len(issues) > 0 {
		return nil, domain.ErrValidation("conflicting metadata update and clearFields", issues...)
	}

	now := e.now()
	patch := store.MediaMetadataPatch{UpdatedAt: now}
	changedFields := make([]string, 0, 5)

	if _, cleared := clearSet["defaultAlt"]; cleared {
		patch.SetDefaultAlt = true
		patch.DefaultAlt = ""
		changedFields = append(changedFields, "defaultAlt")
	} else if input.DefaultAlt != nil {
		val, err := validateMediaTextField("defaultAlt", "Default Alt", *input.DefaultAlt)
		if err != nil {
			return nil, err
		}
		patch.SetDefaultAlt = true
		patch.DefaultAlt = val
		changedFields = append(changedFields, "defaultAlt")
	}

	if _, cleared := clearSet["defaultCaption"]; cleared {
		patch.SetDefaultCaption = true
		patch.DefaultCaption = ""
		changedFields = append(changedFields, "defaultCaption")
	} else if input.DefaultCaption != nil {
		val, err := validateMediaTextField("defaultCaption", "Default Caption", *input.DefaultCaption)
		if err != nil {
			return nil, err
		}
		patch.SetDefaultCaption = true
		patch.DefaultCaption = val
		changedFields = append(changedFields, "defaultCaption")
	}

	if _, cleared := clearSet["defaultTitle"]; cleared {
		patch.SetDefaultTitle = true
		patch.DefaultTitle = ""
		changedFields = append(changedFields, "defaultTitle")
	} else if input.DefaultTitle != nil {
		val, err := validateMediaTextField("defaultTitle", "Default Title", *input.DefaultTitle)
		if err != nil {
			return nil, err
		}
		patch.SetDefaultTitle = true
		patch.DefaultTitle = val
		changedFields = append(changedFields, "defaultTitle")
	}

	if _, cleared := clearSet["credit"]; cleared {
		patch.SetCredit = true
		patch.Credit = ""
		changedFields = append(changedFields, "credit")
	} else if input.Credit != nil {
		val, err := validateMediaTextField("credit", "Credit", *input.Credit)
		if err != nil {
			return nil, err
		}
		patch.SetCredit = true
		patch.Credit = val
		changedFields = append(changedFields, "credit")
	}

	if _, cleared := clearSet["focalPoint"]; cleared {
		patch.SetFocalPoint = true
		patch.FocalPoint = nil
		changedFields = append(changedFields, "focalPoint")
	} else if input.FocalPoint != nil {
		if err := validateFocalPoint(input.FocalPoint); err != nil {
			return nil, err
		}
		patch.SetFocalPoint = true
		patch.FocalPoint = cloneFocalPoint(input.FocalPoint)
		changedFields = append(changedFields, "focalPoint")
	}

	updated, err := e.store.Media().UpdateMetadataAtomic(ctx, site.ID, assetID, patch)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("media_not_found", fmt.Sprintf("media asset %q not found", assetID))
		}
		if errors.Is(err, store.ErrInvalidMediaState) {
			return nil, domain.ErrConflict("invalid_media_status", fmt.Sprintf("media asset %q metadata can only be updated when status is %q", assetID, domain.MediaStatusReady))
		}
		return nil, domain.ErrInternal("failed to update media metadata", err)
	}

	e.emitOutboxEvent(ctx, newOutboxEvent(site.ID, "media.updated", "media_asset", updated.ID, map[string]any{
		"filename": updated.Filename,
		"fields":   changedFields,
	}, []string{"site:" + site.Slug, "media:" + updated.ID}, now))
	e.InvalidateDeliveryCache(ctx, "site:"+site.Slug, "media:"+updated.ID)

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "media.metadata_updated",
		ResourceType:   "media_asset",
		ResourceID:     updated.ID,
		DiffSummary:    map[string]any{"fields": changedFields, "version": updated.Version},
	})
	return updated, nil
}

// DeleteMedia atomically deletes a media asset after verifying it is not actively processing
// and (unless force=true by an Admin user) has zero references in entry_media_refs, then removes
// the exact authoritative storage and quarantine keys committed at delete time.
func (e *Engine) DeleteMedia(ctx context.Context, siteSlug string, actor domain.Actor, assetID string, force bool) error {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return err
	}

	allowForce := force && actor.Kind == domain.ActorKindUser
	deletedKeys, err := e.store.Media().DeleteAtomicReturningKeys(ctx, site.ID, assetID, nil, !allowForce)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("media_not_found", fmt.Sprintf("media asset %q not found", assetID))
		}
		if errors.Is(err, store.ErrMediaProcessing) {
			return domain.ErrConflict("media_processing", fmt.Sprintf("media asset %q is currently processing and cannot be deleted", assetID))
		}
		if errors.Is(err, store.ErrMediaReferenced) || errors.Is(err, store.ErrConflict) {
			refs, refErr := e.store.Media().ListReferencingEntries(ctx, site.ID, assetID)
			if refErr != nil {
				return domain.ErrConflict("media_in_use", fmt.Sprintf("media asset %q is referenced by active entries", assetID))
			}
			seenRef := make(map[string]struct{}, len(refs))
			referencedBy := make([]map[string]any, 0, len(refs))
			for _, r := range refs {
				k := r.EntryID + "\x00" + r.FieldKey
				if _, dup := seenRef[k]; dup {
					continue
				}
				seenRef[k] = struct{}{}
				referencedBy = append(referencedBy, map[string]any{
					"entryId": r.EntryID,
					"field":   r.FieldKey,
				})
			}
			return domain.ErrConflictWithDetails(
				"media_in_use",
				fmt.Sprintf("media asset %q is referenced by %d entry field(s)", assetID, len(referencedBy)),
				map[string]any{
					"assetId":      assetID,
					"referencedBy": referencedBy,
				},
			)
		}
		return domain.ErrInternal("failed to delete media asset", err)
	}

	if e.mediaStorage != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		if deletedKeys.StorageKey != "" && media.ValidateSiteStorageKey(site.ID, deletedKeys.StorageKey, true) == nil {
			_ = e.mediaStorage.Delete(cleanupCtx, deletedKeys.StorageKey)
		}
		if deletedKeys.QuarantineKey != "" && media.ValidateSiteQuarantineKey(site.ID, deletedKeys.QuarantineKey) == nil {
			_ = e.mediaStorage.Delete(cleanupCtx, deletedKeys.QuarantineKey)
		}
		cancel()
	}

	e.emitOutboxEvent(ctx, newOutboxEvent(site.ID, domain.EventMediaDeleted, "media_asset", assetID, map[string]any{
		"filename": deletedKeys.Filename,
	}, []string{"site:" + site.Slug, "media:" + assetID}, e.now()))
	e.InvalidateDeliveryCache(ctx, "site:"+site.Slug, "media:"+assetID)

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          actor,
		Action:         "media.deleted",
		ResourceType:   "media_asset",
		ResourceID:     assetID,
		DiffSummary:    map[string]any{"filename": deletedKeys.Filename, "force": allowForce},
	})
	return nil
}

// CleanupExpiredEphemeralMedia removes expired ready ephemeral assets that are NOT referenced by any entry,
// using atomic key-returning deletion and emitting outbox, cache invalidation, and audit events.
func (e *Engine) CleanupExpiredEphemeralMedia(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = e.now()
	}
	expired, err := e.store.Media().ListExpiredEphemeral(ctx, now.UTC(), defaultMediaCleanupBatch)
	if err != nil {
		return 0, domain.ErrInternal("failed to list expired ephemeral media", err)
	}
	siteCache := make(map[string]*domain.Site)
	systemActor := domain.Actor{Kind: domain.ActorKindSystem, ID: "worker", Name: "Ephemeral Media Cleanup"}
	deleted := 0
	for _, asset := range expired {
		deletedKeys, err := e.store.Media().DeleteExpiredEphemeralReturningKeys(ctx, asset.SiteID, asset.ID, now.UTC())
		if err != nil {
			if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrConflict) {
				continue
			}
			return deleted, domain.ErrInternal("failed to delete expired ephemeral media", err)
		}
		if e.mediaStorage != nil {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			if deletedKeys.StorageKey != "" && media.ValidateSiteStorageKey(asset.SiteID, deletedKeys.StorageKey, true) == nil {
				_ = e.mediaStorage.Delete(cleanupCtx, deletedKeys.StorageKey)
			}
			if deletedKeys.QuarantineKey != "" && media.ValidateSiteQuarantineKey(asset.SiteID, deletedKeys.QuarantineKey) == nil {
				_ = e.mediaStorage.Delete(cleanupCtx, deletedKeys.QuarantineKey)
			}
			cancel()
		}

		site, ok := siteCache[asset.SiteID]
		if !ok {
			if loaded, sErr := e.store.Sites().GetByID(ctx, asset.SiteID); sErr == nil {
				site = loaded
			}
			siteCache[asset.SiteID] = site
		}
		surrogateKeys := []string{"media:" + asset.ID}
		orgID := ""
		if site != nil {
			surrogateKeys = append([]string{"site:" + site.Slug}, surrogateKeys...)
			orgID = site.OrganizationID
		}
		e.emitOutboxEvent(ctx, newOutboxEvent(asset.SiteID, domain.EventMediaDeleted, "media_asset", asset.ID, map[string]any{
			"filename": deletedKeys.Filename,
			"reason":   "ephemeral_expired",
		}, surrogateKeys, now.UTC()))
		e.InvalidateDeliveryCache(ctx, surrogateKeys...)
		e.RecordAudit(ctx, AuditEvent{
			OrganizationID: orgID,
			SiteID:         asset.SiteID,
			Actor:          systemActor,
			Action:         "media.expired_deleted",
			ResourceType:   "media_asset",
			ResourceID:     asset.ID,
			DiffSummary:    map[string]any{"filename": deletedKeys.Filename},
		})
		deleted++
	}
	return deleted, nil
}

// CleanupStalePendingUploads removes orphaned pending_upload, uploaded, and failed media records
// older than stalePendingUploadTTL (1 hour) AND reaps crashed processing jobs whose lease expired
// past staleProcessingUploadTTL (15 minutes), cleaning both staging and quarantine storage objects.
func (e *Engine) CleanupStalePendingUploads(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = e.now()
	}
	pendingOlderThan := now.UTC().Add(-stalePendingUploadTTL)
	processingOlderThan := now.UTC().Add(-staleProcessingUploadTTL)
	stale, err := e.store.Media().ListStaleUploads(ctx, pendingOlderThan, processingOlderThan, defaultMediaCleanupBatch)
	if err != nil {
		return 0, domain.ErrInternal("failed to list stale uploads", err)
	}
	deleted := 0
	for _, asset := range stale {
		deletedKeys, err := e.store.Media().DeleteStaleUploadReturningKeys(ctx, asset.SiteID, asset.ID, pendingOlderThan, processingOlderThan)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrConflict) {
				continue
			}
			return deleted, domain.ErrInternal("failed to delete stale upload", err)
		}
		if e.mediaStorage != nil {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			if deletedKeys.StorageKey != "" && media.ValidateSiteStorageKey(asset.SiteID, deletedKeys.StorageKey, true) == nil {
				_ = e.mediaStorage.Delete(cleanupCtx, deletedKeys.StorageKey)
			}
			if deletedKeys.QuarantineKey != "" && media.ValidateSiteQuarantineKey(asset.SiteID, deletedKeys.QuarantineKey) == nil {
				_ = e.mediaStorage.Delete(cleanupCtx, deletedKeys.QuarantineKey)
			}
			cancel()
		}
		deleted++
	}
	return deleted, nil
}

// --- Entry Media Integration Helpers ---

// sideloadInlineHTMLMedia fetches each unique external <img src="https://..."> discovered in
// rich_html fields (up to maxInlineHTMLImagesPerEntry=20), rewrites the HTML (including nested
// <cms-block data-props> rich_html props) with canonical src, data-asset-id, width, and height,
// enforces caller API key daily media byte quota, and appends the resulting refs to valRes.MediaRefs.
// When dryRun is true, remote HTTP downloads are NOT performed; only URL format/SSRF rules are checked.
func (e *Engine) sideloadInlineHTMLMedia(
	ctx context.Context,
	site *domain.Site,
	actor domain.Actor,
	compMap map[string]schema.Component,
	valRes *validate.ValidationResult,
	dryRun bool,
) error {
	if valRes == nil || len(valRes.ExternalImageURLs) == 0 {
		return nil
	}

	fieldPaths := make([]string, 0, len(valRes.ExternalImageURLs))
	uniqueURLs := make(map[string]struct{})
	for fp, urls := range valRes.ExternalImageURLs {
		if len(urls) > 0 {
			fieldPaths = append(fieldPaths, fp)
			for _, u := range urls {
				uniqueURLs[u] = struct{}{}
			}
		}
	}
	if len(fieldPaths) == 0 {
		return nil
	}
	if len(uniqueURLs) > maxInlineHTMLImagesPerEntry {
		return domain.ErrUnprocessable(
			"too_many_inline_images",
			fmt.Sprintf("entry contains %d unique external inline images (maximum %d)", len(uniqueURLs), maxInlineHTMLImagesPerEntry),
			domain.ValidationIssue{
				Field:      fieldPaths[0],
				Code:       "too_many_inline_images",
				Message:    fmt.Sprintf("entry contains %d unique external inline images (maximum %d)", len(uniqueURLs), maxInlineHTMLImagesPerEntry),
				Constraint: map[string]any{"maxItems": maxInlineHTMLImagesPerEntry, "actualItems": len(uniqueURLs)},
			},
		)
	}
	sort.Strings(fieldPaths)

	allowPrivate := e.mediaFetcher != nil && e.mediaFetcher.AllowPrivateForTest
	callerAPIKey := APIKeyFromContext(ctx)
	if callerAPIKey != nil && !auth.APIKeyHasScope(callerAPIKey.Preset, callerAPIKey.Scopes, auth.ScopeMediaWrite) {
		return domain.ErrForbidden("insufficient_scope", "API key requires scope \"media:write\" to sideload external inline images")
	}
	resolvedByURL := make(map[string]*domain.MediaAsset, len(uniqueURLs))
	createdAssets := make([]*domain.MediaAsset, 0, len(uniqueURLs))
	rollbackAll := func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		for _, a := range createdAssets {
			if a == nil {
				continue
			}
			if delErr := e.store.Media().DeleteIfUnreferenced(cleanupCtx, site.ID, a.ID); delErr == nil {
				if e.mediaStorage != nil && a.StorageKey != "" {
					_ = e.mediaStorage.Delete(cleanupCtx, a.StorageKey)
				}
			}
		}
	}

	for _, fieldPath := range fieldPaths {
		urls := valRes.ExternalImageURLs[fieldPath]
		fieldResolved := make(map[string]*domain.MediaAsset, len(urls))

		for _, rawURL := range urls {
			if cached, ok := resolvedByURL[rawURL]; ok {
				fieldResolved[rawURL] = cached
				if !dryRun && cached != nil {
					valRes.MediaRefs = append(valRes.MediaRefs, validate.ExtractedMediaRef{
						FieldPath: fieldPath,
						AssetID:   cached.ID,
						Kind:      domain.MediaKindImage,
					})
				}
				continue
			}

			if dryRun {
				if err := validateInlineImageURLFormat(rawURL, allowPrivate); err != nil {
					return inlineMediaInvalidErr(fieldPath, rawURL, "invalid_url", err.Error())
				}
				resolvedByURL[rawURL] = nil
				continue
			}

			upRes, err := e.SideloadMediaFromURL(ctx, site.Slug, actor, SideloadMediaInput{
				URL:          rawURL,
				RequiredKind: domain.MediaKindImage,
			})
			if err != nil {
				rollbackAll()
				var apiErr *domain.APIError
				if errors.As(err, &apiErr) && apiErr != nil {
					if apiErr.Status == 429 || apiErr.Status == 403 || apiErr.Status == 503 {
						return apiErr
					}
					return inlineMediaInvalidErr(fieldPath, rawURL, apiErr.Code, apiErr.Message)
				}
				return inlineMediaInvalidErr(fieldPath, rawURL, "media_sideload_failed", err.Error())
			}
			if !upRes.Deduplicated && upRes.Asset != nil {
				createdAssets = append(createdAssets, upRes.Asset)
			}

			resolvedByURL[rawURL] = upRes.Asset
			fieldResolved[rawURL] = upRes.Asset
			valRes.MediaRefs = append(valRes.MediaRefs, validate.ExtractedMediaRef{
				FieldPath: fieldPath,
				AssetID:   upRes.Asset.ID,
				Kind:      domain.MediaKindImage,
			})
		}

		if !dryRun && len(fieldResolved) > 0 {
			if err := updateNestedStringField(valRes.NormalizedData, fieldPath, func(rawHTML string) (string, error) {
				return rewriteHTMLImages(rawHTML, fieldResolved, nil, compMap)
			}); err != nil {
				rollbackAll()
				return domain.ErrInternal(fmt.Sprintf("failed to rewrite inline media HTML in field %q", fieldPath), err)
			}
		}
	}

	return nil
}

func isSafeMediaAssetURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	if strings.HasPrefix(s, "/") {
		return !strings.HasPrefix(s, "//")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return scheme == "http" || scheme == "https"
}

func validateInlineImageURLFormat(rawURL string, allowPrivate bool) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return errors.New("empty image URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("malformed URL: %v", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("scheme %q is not allowed (only http and https)", u.Scheme)
	}
	if u.User != nil {
		return errors.New("URL userinfo credentials are not allowed")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return errors.New("URL host is empty")
	}
	if !allowPrivate {
		if port := u.Port(); port != "" {
			if (scheme == "http" && port != "80") || (scheme == "https" && port != "443") {
				return fmt.Errorf("port %q is not allowed for scheme %q", port, scheme)
			}
		}
		lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
		if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
			return fmt.Errorf("host %q is not allowed", host)
		}
		if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
			if addr.Zone() != "" || !media.IsPublicIP(addr.AsSlice()) {
				return errors.New("host resolved to a disallowed IP address")
			}
		}
	}
	return nil
}

func inlineMediaInvalidErr(fieldPath, rawURL, reasonCode, reasonMsg string) *domain.APIError {
	msg := fmt.Sprintf("inline media %q in field %q is invalid: %s", rawURL, fieldPath, reasonMsg)
	return domain.ErrUnprocessable("inline_media_invalid", msg, domain.ValidationIssue{
		Field:   fieldPath,
		Code:    "inline_media_invalid",
		Message: msg,
		Constraint: map[string]any{
			"url":    rawURL,
			"reason": reasonCode,
		},
	})
}

// verifyMediaRefs validates that every referenced MediaAsset exists for this site with
// status == "ready", matches the field's expected media kind, and satisfies any field-level
// media constraints (allowedMimeTypes, maxBytes, minWidth, minHeight, aspectRatio, maxDurationMs).
func (e *Engine) verifyMediaRefs(ctx context.Context, siteID string, refs []validate.ExtractedMediaRef) (map[string]domain.MediaAsset, error) {
	if len(refs) == 0 {
		return map[string]domain.MediaAsset{}, nil
	}

	uniqueIDs := make([]string, 0, len(refs))
	seen := make(map[string]struct{}, len(refs))
	for _, r := range refs {
		if r.AssetID == "" {
			continue
		}
		if _, dup := seen[r.AssetID]; !dup {
			seen[r.AssetID] = struct{}{}
			uniqueIDs = append(uniqueIDs, r.AssetID)
		}
	}

	assets, err := e.store.Media().GetByIDs(ctx, siteID, uniqueIDs)
	if err != nil {
		return nil, domain.ErrInternal("failed to verify media references", err)
	}
	byID := make(map[string]domain.MediaAsset, len(assets))
	for _, a := range assets {
		byID[a.ID] = a
	}

	var issues []domain.ValidationIssue
	for _, r := range refs {
		asset, ok := byID[r.AssetID]
		if !ok || asset.Status != domain.MediaStatusReady {
			issues = append(issues, domain.ValidationIssue{
				Field:   r.FieldPath,
				Code:    "media_asset_not_found",
				Message: fmt.Sprintf("media asset %q was not found or is not ready", r.AssetID),
				Constraint: map[string]any{
					"assetId": r.AssetID,
				},
			})
			continue
		}
		if !mediaKindMatches(r.Kind, asset.Kind) {
			issues = append(issues, domain.ValidationIssue{
				Field:   r.FieldPath,
				Code:    "media_kind_mismatch",
				Message: fmt.Sprintf("media asset %q has kind %q, which does not match expected field kind %q", r.AssetID, asset.Kind, r.Kind),
				Constraint: map[string]any{
					"assetId":      r.AssetID,
					"expectedKind": r.Kind,
					"actualKind":   asset.Kind,
				},
			})
			continue
		}
		if r.Constraints != nil {
			issues = append(issues, checkMediaAssetConstraints(r.FieldPath, asset, *r.Constraints)...)
		}
	}

	if len(issues) > 0 {
		return nil, domain.ErrUnprocessable(issues[0].Code, issues[0].Message, issues...)
	}
	return byID, nil
}

func checkMediaAssetConstraints(fieldPath string, asset domain.MediaAsset, c schema.FieldConstraints) []domain.ValidationIssue {
	var issues []domain.ValidationIssue
	if len(c.AllowedMimeTypes) > 0 && !mimeMatchesAllowedList(asset.MIMEType, c.AllowedMimeTypes) {
		issues = append(issues, domain.ValidationIssue{
			Field:   fieldPath,
			Code:    "media_mime_not_allowed",
			Message: fmt.Sprintf("media asset %q has MIME type %q which is not in allowedMimeTypes", asset.ID, asset.MIMEType),
			Constraint: map[string]any{
				"assetId":          asset.ID,
				"actualMimeType":   asset.MIMEType,
				"allowedMimeTypes": c.AllowedMimeTypes,
			},
		})
	}
	if c.MaxBytes != nil && *c.MaxBytes > 0 && asset.ByteSize > *c.MaxBytes {
		issues = append(issues, domain.ValidationIssue{
			Field:   fieldPath,
			Code:    "media_max_bytes",
			Message: fmt.Sprintf("media asset %q size %d bytes exceeds field maxBytes %d", asset.ID, asset.ByteSize, *c.MaxBytes),
			Constraint: map[string]any{
				"assetId":     asset.ID,
				"maxBytes":    *c.MaxBytes,
				"actualBytes": asset.ByteSize,
			},
		})
	}
	if c.MinWidth != nil && *c.MinWidth > 0 && asset.Width < *c.MinWidth {
		issues = append(issues, domain.ValidationIssue{
			Field:   fieldPath,
			Code:    "media_min_width",
			Message: fmt.Sprintf("media asset %q width %dpx is below minimum %dpx", asset.ID, asset.Width, *c.MinWidth),
			Constraint: map[string]any{
				"assetId":     asset.ID,
				"minWidth":    *c.MinWidth,
				"actualWidth": asset.Width,
			},
		})
	}
	if c.MinHeight != nil && *c.MinHeight > 0 && asset.Height < *c.MinHeight {
		issues = append(issues, domain.ValidationIssue{
			Field:   fieldPath,
			Code:    "media_min_height",
			Message: fmt.Sprintf("media asset %q height %dpx is below minimum %dpx", asset.ID, asset.Height, *c.MinHeight),
			Constraint: map[string]any{
				"assetId":      asset.ID,
				"minHeight":    *c.MinHeight,
				"actualHeight": asset.Height,
			},
		})
	}
	if ar := strings.TrimSpace(c.AspectRatio); ar != "" {
		if wantRatio, ok := parseAspectRatio(ar); ok {
			if asset.Width <= 0 || asset.Height <= 0 {
				issues = append(issues, domain.ValidationIssue{
					Field:   fieldPath,
					Code:    "media_aspect_ratio",
					Message: fmt.Sprintf("media asset %q is missing dimensions required for aspectRatio %q", asset.ID, ar),
					Constraint: map[string]any{
						"assetId":     asset.ID,
						"aspectRatio": ar,
					},
				})
			} else {
				actualRatio := float64(asset.Width) / float64(asset.Height)
				if math.Abs(actualRatio-wantRatio) > 0.02*wantRatio {
					issues = append(issues, domain.ValidationIssue{
						Field:   fieldPath,
						Code:    "media_aspect_ratio",
						Message: fmt.Sprintf("media asset %q (%dx%d) does not match required aspectRatio %q", asset.ID, asset.Width, asset.Height, ar),
						Constraint: map[string]any{
							"assetId":      asset.ID,
							"aspectRatio":  ar,
							"actualWidth":  asset.Width,
							"actualHeight": asset.Height,
						},
					})
				}
			}
		}
	}
	if c.MaxDurationMs != nil && *c.MaxDurationMs > 0 && asset.DurationMs > *c.MaxDurationMs {
		issues = append(issues, domain.ValidationIssue{
			Field:   fieldPath,
			Code:    "media_max_duration",
			Message: fmt.Sprintf("media asset %q duration %dms exceeds maxDurationMs %d", asset.ID, asset.DurationMs, *c.MaxDurationMs),
			Constraint: map[string]any{
				"assetId":          asset.ID,
				"maxDurationMs":    *c.MaxDurationMs,
				"actualDurationMs": asset.DurationMs,
			},
		})
	}
	return issues
}

func mimeMatchesAllowedList(actualMIME string, allowed []string) bool {
	normActual := media.NormalizeMIME(actualMIME)
	for _, a := range allowed {
		raw := strings.ToLower(strings.TrimSpace(a))
		if raw == "" {
			continue
		}
		if strings.HasSuffix(raw, "/*") {
			prefix := strings.TrimSuffix(raw, "*")
			if strings.HasPrefix(normActual, prefix) {
				return true
			}
			continue
		}
		if media.NormalizeMIME(raw) == normActual {
			return true
		}
	}
	return false
}

func parseAspectRatio(raw string) (float64, bool) {
	parts := strings.Split(raw, ":")
	if len(parts) != 2 {
		return 0, false
	}
	w, errW := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
	h, errH := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
	if errW != nil || errH != nil || w <= 0 || h <= 0 || math.IsNaN(w) || math.IsNaN(h) || math.IsInf(w, 0) || math.IsInf(h, 0) {
		return 0, false
	}
	return w / h, true
}

// canonicalizeInlineMediaSrcs rewrites every <img data-asset-id="..."> across all rich_html fields
// (including nested objects, lists, and <cms-block data-props> rich_html props) so its src attribute
// unconditionally points to the verified MediaAsset.URL (preventing external tracker URL bypasses).
func (e *Engine) canonicalizeInlineMediaSrcs(pt schema.PostType, compMap map[string]schema.Component, data map[string]any, assetsByID map[string]domain.MediaAsset) error {
	if data == nil || len(assetsByID) == 0 {
		return nil
	}
	return canonicalizeObjectMediaSrcs(pt.Fields, compMap, data, assetsByID)
}

func canonicalizeObjectMediaSrcs(fields []schema.FieldDefinition, compMap map[string]schema.Component, obj map[string]any, assetsByID map[string]domain.MediaAsset) error {
	return rewriteComponentPropsHTML(fields, compMap, obj, nil, assetsByID)
}

func mediaKindMatches(expectedFieldKind, actualAssetKind string) bool {
	switch expectedFieldKind {
	case "image":
		return actualAssetKind == domain.MediaKindImage
	case "audio":
		return actualAssetKind == domain.MediaKindAudio
	case "video":
		return actualAssetKind == domain.MediaKindVideo
	case "file", "document":
		return actualAssetKind == domain.MediaKindDocument
	default:
		return actualAssetKind == expectedFieldKind
	}
}

func buildMediaRefRowsWithSnapshot(siteID, entryID, snapshot string, refs []validate.ExtractedMediaRef) []domain.EntryMediaRefRow {
	if len(refs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(refs))
	out := make([]domain.EntryMediaRefRow, 0, len(refs))
	for _, r := range refs {
		if r.AssetID == "" {
			continue
		}
		dedupKey := snapshot + "\x00" + r.FieldPath + "\x00" + r.AssetID
		if _, ok := seen[dedupKey]; ok {
			continue
		}
		seen[dedupKey] = struct{}{}
		out = append(out, domain.EntryMediaRefRow{
			SiteID:       siteID,
			EntryID:      entryID,
			FieldKey:     r.FieldPath,
			MediaAssetID: r.AssetID,
			Kind:         r.Kind,
			Snapshot:     snapshot,
		})
	}
	return out
}

func (e *Engine) filterExistingMediaRefs(ctx context.Context, siteID string, refs []validate.ExtractedMediaRef) ([]validate.ExtractedMediaRef, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(refs))
	ids := make([]string, 0, len(refs))
	for _, r := range refs {
		if r.AssetID == "" {
			continue
		}
		if _, dup := seen[r.AssetID]; !dup {
			seen[r.AssetID] = struct{}{}
			ids = append(ids, r.AssetID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	existing, err := e.store.Media().GetByIDs(ctx, siteID, ids)
	if err != nil {
		return nil, domain.ErrInternal("failed to verify existing media references", err)
	}
	existsSet := make(map[string]struct{}, len(existing))
	for _, a := range existing {
		if a.Status == domain.MediaStatusReady {
			existsSet[a.ID] = struct{}{}
		}
	}
	filtered := make([]validate.ExtractedMediaRef, 0, len(refs))
	for _, r := range refs {
		if _, ok := existsSet[r.AssetID]; ok {
			filtered = append(filtered, r)
		}
	}
	return filtered, nil
}

func (e *Engine) buildDualSnapshotMediaRefs(
	ctx context.Context,
	siteID, entryID string,
	pt schema.PostType,
	compMap map[string]schema.Component,
	draftRefs []validate.ExtractedMediaRef,
	status string,
	publishedData map[string]any,
	publishedMatchesDraft bool,
) ([]domain.EntryMediaRefRow, error) {
	rows := buildMediaRefRowsWithSnapshot(siteID, entryID, domain.SnapshotDraft, draftRefs)
	if status == domain.EntryStatusPublished && publishedData != nil {
		if publishedMatchesDraft {
			rows = append(rows, buildMediaRefRowsWithSnapshot(siteID, entryID, domain.SnapshotPublished, draftRefs)...)
		} else {
			pubVal, _ := validate.ValidateEntry(publishedData, validate.EntryValidationOptions{
				PostType:             pt,
				Components:           compMap,
				Mode:                 validate.ModeDraft,
				ActorKind:            domain.ActorKindSystem,
				SkipWritePermissions: true,
			})
			filteredPubRefs, err := e.filterExistingMediaRefs(ctx, siteID, pubVal.MediaRefs)
			if err != nil {
				return nil, err
			}
			rows = append(rows, buildMediaRefRowsWithSnapshot(siteID, entryID, domain.SnapshotPublished, filteredPubRefs)...)
		}
	}
	return rows, nil
}

// rewriteHTMLImages parses rawHTML using golang.org/x/net/html (WHATWG HTML5 parser)
// and rewrites:
//   - external <img> whose src appears in resolved -> canonical src, data-asset-id, width/height;
//   - any <img data-asset-id="..."> whose ID appears in assetsByID -> canonical asset.URL src & width/height;
//   - rich_html fields nested inside <cms-block type="..." data-props="..."> JSON props.
func rewriteHTMLImages(rawHTML string, resolved map[string]*domain.MediaAsset, assetsByID map[string]domain.MediaAsset, compMap map[string]schema.Component) (string, error) {
	bodyCtx := &html.Node{
		Type:     html.ElementNode,
		DataAtom: atom.Body,
		Data:     "body",
	}
	nodes, err := html.ParseFragment(strings.NewReader(rawHTML), bodyCtx)
	if err != nil {
		return "", err
	}

	var walkErr error
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if walkErr != nil {
			return
		}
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
				if asset, ok := assetsByID[assetIDVal]; ok && isSafeMediaAssetURL(asset.URL) {
					setHTMLAttr(n, "src", asset.URL)
					setHTMLAttr(n, "data-asset-id", asset.ID)
					if asset.Width > 0 {
						setHTMLAttr(n, "width", strconv.Itoa(asset.Width))
					}
					if asset.Height > 0 {
						setHTMLAttr(n, "height", strconv.Itoa(asset.Height))
					}
				}
			} else if srcVal != "" && len(resolved) > 0 {
				if asset, ok := resolved[srcVal]; ok && asset != nil && isSafeMediaAssetURL(asset.URL) {
					setHTMLAttr(n, "src", asset.URL)
					setHTMLAttr(n, "data-asset-id", asset.ID)
					if asset.Width > 0 {
						setHTMLAttr(n, "width", strconv.Itoa(asset.Width))
					}
					if asset.Height > 0 {
						setHTMLAttr(n, "height", strconv.Itoa(asset.Height))
					}
				}
			}
		} else if n.Type == html.ElementNode && strings.EqualFold(n.Data, "cms-block") {
			var compType, rawProps string
			for _, attr := range n.Attr {
				switch strings.ToLower(strings.TrimSpace(attr.Key)) {
				case "type":
					compType = strings.TrimSpace(attr.Val)
				case "data-props":
					rawProps = attr.Val
				}
			}
			if compType != "" && strings.TrimSpace(rawProps) != "" {
				if comp, ok := compMap[compType]; ok {
					var props map[string]any
					dec := json.NewDecoder(strings.NewReader(rawProps))
					dec.UseNumber()
					if uErr := dec.Decode(&props); uErr == nil && props != nil {
						if rErr := rewriteComponentPropsHTML(comp.Fields, compMap, props, resolved, assetsByID); rErr != nil {
							walkErr = rErr
							return
						}
						if updatedJSON, mErr := json.Marshal(props); mErr == nil {
							setHTMLAttr(n, "data-props", string(updatedJSON))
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
	if walkErr != nil {
		return "", walkErr
	}

	var buf bytes.Buffer
	for _, n := range nodes {
		if err := html.Render(&buf, n); err != nil {
			return "", err
		}
	}
	return buf.String(), nil
}

func rewriteComponentPropsHTML(fields []schema.FieldDefinition, compMap map[string]schema.Component, obj map[string]any, resolved map[string]*domain.MediaAsset, assetsByID map[string]domain.MediaAsset) error {
	if obj == nil {
		return nil
	}
	for _, f := range fields {
		raw, exists := obj[f.Key]
		if !exists || raw == nil {
			continue
		}
		switch f.Type {
		case schema.FieldTypeRichHTML:
			if s, ok := raw.(string); ok && strings.Contains(strings.ToLower(s), "<") {
				next, err := rewriteHTMLImages(s, resolved, assetsByID, compMap)
				if err != nil {
					return err
				}
				obj[f.Key] = next
			}
		case schema.FieldTypeObject:
			if sub, ok := raw.(map[string]any); ok {
				subFields := f.Constraints.Fields
				if len(subFields) == 0 && f.Constraints.ComponentRef != "" {
					if c, ok := compMap[f.Constraints.ComponentRef]; ok {
						subFields = c.Fields
					}
				}
				if err := rewriteComponentPropsHTML(subFields, compMap, sub, resolved, assetsByID); err != nil {
					return err
				}
			}
		case schema.FieldTypeList:
			if items, ok := raw.([]any); ok && f.Constraints.Of != nil {
				if err := rewriteListMediaHTML(f.Constraints.Of, compMap, items, resolved, assetsByID); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func rewriteListMediaHTML(of *schema.ListItemSpec, compMap map[string]schema.Component, items []any, resolved map[string]*domain.MediaAsset, assetsByID map[string]domain.MediaAsset) error {
	if of == nil || len(items) == 0 {
		return nil
	}
	for idx, item := range items {
		if item == nil {
			continue
		}
		switch {
		case of.Type == schema.FieldTypeRichHTML:
			if s, ok := item.(string); ok && strings.Contains(strings.ToLower(s), "<") {
				next, err := rewriteHTMLImages(s, resolved, assetsByID, compMap)
				if err != nil {
					return err
				}
				items[idx] = next
			}
		case (of.Type == schema.FieldTypeList || of.Type == "") && of.Constraints != nil && of.Constraints.Of != nil:
			if nested, ok := item.([]any); ok {
				if err := rewriteListMediaHTML(of.Constraints.Of, compMap, nested, resolved, assetsByID); err != nil {
					return err
				}
			}
		case len(of.Variants) > 0:
			if sub, ok := item.(map[string]any); ok {
				vt, _ := sub["type"].(string)
				for _, v := range of.Variants {
					if v.Type != vt {
						continue
					}
					vFields := v.Fields
					if len(vFields) == 0 && v.ComponentRef != "" {
						if c, ok := compMap[v.ComponentRef]; ok {
							vFields = c.Fields
						}
					}
					if err := rewriteComponentPropsHTML(vFields, compMap, sub, resolved, assetsByID); err != nil {
						return err
					}
					break
				}
			}
		default:
			if sub, ok := item.(map[string]any); ok {
				subFields := of.Fields
				if len(subFields) == 0 && of.Constraints != nil && len(of.Constraints.Fields) > 0 {
					subFields = of.Constraints.Fields
				}
				compRef := of.ComponentRef
				if compRef == "" && of.Constraints != nil {
					compRef = of.Constraints.ComponentRef
				}
				if len(subFields) == 0 && compRef != "" {
					if c, ok := compMap[compRef]; ok {
						subFields = c.Fields
					}
				}
				if len(subFields) > 0 {
					if err := rewriteComponentPropsHTML(subFields, compMap, sub, resolved, assetsByID); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func setHTMLAttr(n *html.Node, key, val string) {
	for i := range n.Attr {
		if strings.EqualFold(n.Attr[i].Key, key) {
			n.Attr[i].Val = val
			return
		}
	}
	n.Attr = append(n.Attr, html.Attribute{Key: key, Val: val})
}

// updateNestedStringField locates a string value inside normalized entry data by its dotted/indexed
// field path (e.g. "body", "meta.bio", "sections[0].body") and transforms it in place.
func updateNestedStringField(data map[string]any, fieldPath string, fn func(string) (string, error)) error {
	if data == nil || fieldPath == "" {
		return nil
	}
	if raw, ok := data[fieldPath]; ok {
		if s, ok := raw.(string); ok {
			next, err := fn(s)
			if err != nil {
				return err
			}
			data[fieldPath] = next
			return nil
		}
	}

	segments := parseFieldPathSegments(fieldPath)
	if len(segments) == 0 {
		return nil
	}

	var cur any = data
	for i := 0; i < len(segments)-1; i++ {
		seg := segments[i]
		switch node := cur.(type) {
		case map[string]any:
			next, exists := node[seg.key]
			if !exists {
				return nil
			}
			cur = next
		case []any:
			if !seg.isIndex || seg.index < 0 || seg.index >= len(node) {
				return nil
			}
			cur = node[seg.index]
		default:
			return nil
		}
	}

	last := segments[len(segments)-1]
	switch node := cur.(type) {
	case map[string]any:
		if s, ok := node[last.key].(string); ok {
			next, err := fn(s)
			if err != nil {
				return err
			}
			node[last.key] = next
		}
	case []any:
		if last.isIndex && last.index >= 0 && last.index < len(node) {
			if s, ok := node[last.index].(string); ok {
				next, err := fn(s)
				if err != nil {
					return err
				}
				node[last.index] = next
			}
		}
	}
	return nil
}

type pathSegment struct {
	key     string
	index   int
	isIndex bool
}

func parseFieldPathSegments(p string) []pathSegment {
	var out []pathSegment
	parts := strings.Split(p, ".")
	for _, part := range parts {
		for len(part) > 0 {
			if idx := strings.IndexByte(part, '['); idx >= 0 {
				if idx > 0 {
					out = append(out, pathSegment{key: part[:idx]})
				}
				end := strings.IndexByte(part[idx:], ']')
				if end < 0 {
					out = append(out, pathSegment{key: part[idx:]})
					break
				}
				numStr := part[idx+1 : idx+end]
				if n, err := strconv.Atoi(numStr); err == nil {
					out = append(out, pathSegment{index: n, isIndex: true})
				}
				part = part[idx+end+1:]
			} else {
				out = append(out, pathSegment{key: part})
				break
			}
		}
	}
	return out
}

// --- Local Presigned Upload Token Helpers (HMAC-SHA256) ---

func planeFromUploadPath(basePath string) string {
	if strings.HasPrefix(strings.TrimSpace(basePath), "/admin-api/") {
		return "admin"
	}
	return "agent"
}

func (e *Engine) signLocalUploadToken(siteID, assetID string, maxBytes int64, actorKind domain.ActorKind, plane string, expires time.Time) string {
	if plane == "" {
		plane = "agent"
	}
	payload := fmt.Sprintf("%s|%s|%d|%d|%s|%s", siteID, assetID, maxBytes, expires.UTC().Unix(), string(actorKind), plane)
	mac := hmac.New(sha256.New, e.uploadSignKey)
	mac.Write([]byte(payload))
	sig := mac.Sum(nil)
	raw := payload + "|" + hex.EncodeToString(sig)
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func (e *Engine) verifyLocalUploadToken(siteID, assetID, token, expectedPlane string, now time.Time) (int64, domain.ActorKind, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return 0, "", domain.ErrUnauthorizedCode("invalid_upload_token", "missing upload token")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return 0, "", domain.ErrUnauthorizedCode("invalid_upload_token", "malformed upload token")
	}
	parts := strings.Split(string(decoded), "|")
	if len(parts) != 7 {
		return 0, "", domain.ErrUnauthorizedCode("invalid_upload_token", "malformed upload token")
	}
	tokSiteID, tokAssetID, maxBytesStr, expStr, actorKindStr, tokPlane, sigHex := parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
	if tokSiteID != siteID || tokAssetID != assetID {
		return 0, "", domain.ErrUnauthorizedCode("invalid_upload_token", "upload token does not match target asset")
	}
	if expectedPlane != "" && tokPlane != expectedPlane {
		return 0, "", domain.ErrUnauthorizedCode("invalid_upload_token", "upload token is not valid for this plane")
	}
	payload := fmt.Sprintf("%s|%s|%s|%s|%s|%s", tokSiteID, tokAssetID, maxBytesStr, expStr, actorKindStr, tokPlane)
	gotSig, err := hex.DecodeString(sigHex)
	if err != nil {
		return 0, "", domain.ErrUnauthorizedCode("invalid_upload_token", "invalid upload token signature")
	}
	mac := hmac.New(sha256.New, e.uploadSignKey)
	mac.Write([]byte(payload))
	sigValid := hmac.Equal(mac.Sum(nil), gotSig)
	if !sigValid && len(e.previousUploadSignKey) > 0 {
		prevMAC := hmac.New(sha256.New, e.previousUploadSignKey)
		prevMAC.Write([]byte(payload))
		sigValid = hmac.Equal(prevMAC.Sum(nil), gotSig)
	}
	if !sigValid {
		return 0, "", domain.ErrUnauthorizedCode("invalid_upload_token", "invalid upload token signature")
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || now.UTC().Unix() > expUnix {
		return 0, "", domain.ErrUnauthorizedCode("invalid_upload_token", "upload token has expired")
	}
	maxBytes, err := strconv.ParseInt(maxBytesStr, 10, 64)
	if err != nil || maxBytes <= 0 {
		return 0, "", domain.ErrUnauthorizedCode("invalid_upload_token", "invalid upload token byte limit")
	}
	return maxBytes, domain.ActorKind(actorKindStr), nil
}

// --- Validation & Error Mapping Helpers ---

func safeContentDisposition(mimeType string) string {
	norm := media.NormalizeMIME(mimeType)
	if strings.HasPrefix(norm, "image/") || strings.HasPrefix(norm, "audio/") || strings.HasPrefix(norm, "video/") {
		return "inline"
	}
	return "attachment"
}

func validateMediaExpiresAt(isEphemeral bool, expiresAt *time.Time, now time.Time) (*time.Time, error) {
	if isEphemeral {
		if expiresAt != nil {
			u := expiresAt.UTC().Truncate(time.Microsecond)
			if !u.After(now.UTC()) {
				return nil, domain.ErrUnprocessable("invalid_expires_at", "expiresAt must be in the future", domain.ValidationIssue{
					Field:   "expiresAt",
					Label:   "Expires At",
					Code:    "invalid_time",
					Message: "expiresAt must be strictly in the future",
				})
			}
			return &u, nil
		}
		u := now.UTC().Add(defaultEphemeralTTL).Truncate(time.Microsecond)
		return &u, nil
	}
	if expiresAt != nil {
		return nil, domain.ErrUnprocessable("invalid_expires_at", "expiresAt is only allowed when isEphemeral is true", domain.ValidationIssue{
			Field:   "expiresAt",
			Label:   "Expires At",
			Code:    "invalid_field",
			Message: "expiresAt cannot be set on non-ephemeral media assets",
		})
	}
	return nil, nil
}

func validateMediaTextField(field, label, raw string) (string, error) {
	if strings.ContainsRune(raw, '\x00') || !utf8.ValidString(raw) {
		return "", domain.ErrValidation(fmt.Sprintf("invalid %s", field), domain.ValidationIssue{
			Field:   field,
			Label:   label,
			Code:    "invalid_utf8",
			Message: fmt.Sprintf("%s must be valid UTF-8 without NUL bytes", field),
		})
	}
	trimmed := strings.TrimSpace(raw)
	if utf8.RuneCountInString(trimmed) > maxMediaTextFieldRunes {
		return "", domain.ErrValidation(fmt.Sprintf("%s exceeds maximum length", field), domain.ValidationIssue{
			Field:      field,
			Label:      label,
			Code:       "max_length",
			Message:    fmt.Sprintf("%s must be at most %d characters", field, maxMediaTextFieldRunes),
			Constraint: map[string]any{"maxLength": maxMediaTextFieldRunes},
		})
	}
	return trimmed, nil
}

func validateFocalPoint(fp *domain.FocalPoint) error {
	if fp == nil {
		return nil
	}
	if math.IsNaN(fp.X) || math.IsInf(fp.X, 0) || fp.X < 0 || fp.X > 1 ||
		math.IsNaN(fp.Y) || math.IsInf(fp.Y, 0) || fp.Y < 0 || fp.Y > 1 {
		return domain.ErrValidation("invalid focalPoint", domain.ValidationIssue{
			Field:      "focalPoint",
			Label:      "Focal Point",
			Code:       "invalid_focal_point",
			Message:    "focalPoint x and y must be finite numbers in [0, 1]",
			Constraint: map[string]any{"min": 0.0, "max": 1.0},
		})
	}
	return nil
}

func cloneFocalPoint(fp *domain.FocalPoint) *domain.FocalPoint {
	if fp == nil {
		return nil
	}
	cp := *fp
	return &cp
}

func normalizeFilename(raw, fallback string) string {
	raw = strings.ToValidUTF8(raw, "")
	var clean strings.Builder
	clean.Grow(len(raw))
	for _, r := range raw {
		if r == 0 || r < 0x20 || r == 0x7F {
			continue
		}
		if r == '\\' {
			clean.WriteByte('/')
			continue
		}
		clean.WriteRune(r)
	}
	base := path.Base(strings.TrimSpace(clean.String()))
	base = strings.TrimSpace(base)
	if base == "" || base == "." || base == "/" || base == ".." {
		return fallback
	}
	out := media.TruncateUTF8Bytes(base, 255)
	if out == "" {
		return fallback
	}
	return out
}

func mapSniffError(err error) *domain.APIError {
	if errors.Is(err, media.ErrContentMismatch) {
		return domain.ErrUnprocessable("media_content_mismatch", err.Error())
	}
	return domain.ErrUnprocessable("media_unsupported_type", err.Error())
}

func mapFetchError(err error) *domain.APIError {
	switch {
	case errors.Is(err, media.ErrSSRFBlocked), errors.Is(err, media.ErrTooManyRedirects):
		return domain.ErrUnprocessable("media_ssrf_blocked", err.Error())
	case errors.Is(err, media.ErrMediaTooLarge):
		return domain.ErrUnprocessable("media_too_large", err.Error())
	default:
		if errors.Is(err, media.ErrMediaUnreachable) {
			return domain.ErrUnprocessable("media_unreachable", err.Error())
		}
		return domain.ErrUnprocessable("media_unreachable", media.ErrMediaUnreachable.Error())
	}
}
