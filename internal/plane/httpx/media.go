package httpx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

// HandleMediaUpload handles POST .../media supporting BOTH multipart/form-data direct uploads
// and application/json URL sideloading.
func HandleMediaUpload(w http.ResponseWriter, r *http.Request, engine *core.Engine, siteSlug string, actor domain.Actor) {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "multipart/form-data") {
		maxDirect := engine.Config().MediaMaxDirectBytes
		if maxDirect <= 0 {
			maxDirect = config.DefaultMediaMaxDirectBytes
		}
		// Allow small overhead for multipart headers/boundaries; engine.UploadMedia enforces exact maxDirect.
		r.Body = http.MaxBytesReader(w, r.Body, maxDirect+(2<<20))
		if err := r.ParseMultipartForm(8 << 20); err != nil { //nolint:gosec // request body is strictly bounded by http.MaxBytesReader above
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				WriteError(w, domain.ErrUnprocessable("media_too_large",
					fmt.Sprintf("multipart upload exceeds direct limit of %d bytes", maxDirect)))
				return
			}
			WriteError(w, domain.ErrBadRequest("invalid_multipart", fmt.Sprintf("failed to parse multipart form: %v", err)))
			return
		}
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}

		file, header, err := r.FormFile("file")
		if err != nil {
			WriteError(w, domain.ErrBadRequest("missing_file", "multipart form requires a 'file' part"))
			return
		}
		defer func() { _ = file.Close() }()

		data, err := io.ReadAll(io.LimitReader(file, maxDirect+1))
		if err != nil {
			WriteError(w, domain.ErrBadRequest("invalid_file", fmt.Sprintf("failed reading uploaded file: %v", err)))
			return
		}
		if int64(len(data)) > maxDirect {
			WriteError(w, domain.ErrUnprocessable("media_too_large",
				fmt.Sprintf("uploaded file exceeds direct upload limit of %d bytes", maxDirect)))
			return
		}

		var isEphemeral bool
		if raw := strings.TrimSpace(r.FormValue("isEphemeral")); raw != "" {
			parsed, err := strconv.ParseBool(raw)
			if err != nil {
				WriteError(w, domain.ErrBadRequest("invalid_field", "isEphemeral must be a boolean"))
				return
			}
			isEphemeral = parsed
		}

		var expiresAt *time.Time
		if raw := strings.TrimSpace(r.FormValue("expiresAt")); raw != "" {
			t, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				WriteError(w, domain.ErrBadRequest("invalid_field", "expiresAt must be a valid RFC3339 timestamp"))
				return
			}
			expiresAt = &t
		}

		var focalPoint *domain.FocalPoint
		if raw := strings.TrimSpace(r.FormValue("focalPoint")); raw != "" {
			var fp domain.FocalPoint
			if err := json.Unmarshal([]byte(raw), &fp); err != nil {
				WriteError(w, domain.ErrBadRequest("invalid_field", "focalPoint must be valid JSON object {x, y}"))
				return
			}
			focalPoint = &fp
		}

		declaredCT := ""
		if header != nil && header.Header != nil {
			declaredCT = header.Header.Get("Content-Type")
		}
		filename := ""
		if header != nil {
			filename = header.Filename
		}

		// Quota enforcement happens authoritatively inside engine.UploadMedia AFTER kill-switch,
		// validation, sniffing, and SHA-256 deduplication.
		res, err := engine.UploadMedia(r.Context(), siteSlug, actor, core.UploadMediaInput{
			Data:                data,
			Filename:            filename,
			DeclaredContentType: declaredCT,
			DefaultAlt:          r.FormValue("alt"),
			DefaultCaption:      r.FormValue("caption"),
			DefaultTitle:        r.FormValue("title"),
			Credit:              r.FormValue("credit"),
			FocalPoint:          focalPoint,
			IsEphemeral:         isEphemeral,
			ExpiresAt:           expiresAt,
			EnforceAPIKeyQuota:  true,
		})
		if err != nil {
			WriteError(w, err)
			return
		}
		status := http.StatusCreated
		if res.Deduplicated {
			status = http.StatusOK
		}
		WriteJSON(w, status, res)
		return
	}

	// JSON URL sideload path.
	var input core.SideloadMediaInput
	if err := DecodeJSON(w, r, &input); err != nil {
		WriteError(w, err)
		return
	}
	res, err := engine.SideloadMediaFromURL(r.Context(), siteSlug, actor, input)
	if err != nil {
		WriteError(w, err)
		return
	}
	status := http.StatusCreated
	if res.Deduplicated {
		status = http.StatusOK
	}
	WriteJSON(w, status, res)
}

// HandleMediaUploadIntent handles POST .../media/upload-intent.
func HandleMediaUploadIntent(w http.ResponseWriter, r *http.Request, engine *core.Engine, siteSlug, uploadBasePath string, actor domain.Actor) {
	var input core.UploadIntentInput
	if err := DecodeJSON(w, r, &input); err != nil {
		WriteError(w, err)
		return
	}
	input.UploadBasePath = uploadBasePath

	res, err := engine.CreateUploadIntent(r.Context(), siteSlug, actor, input)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, res)
}

// HandleMediaLocalUpload handles PUT .../media/{id}/upload?token=... for local-storage presigned intents.
func HandleMediaLocalUpload(w http.ResponseWriter, r *http.Request, engine *core.Engine, siteSlug, assetID string) {
	token := r.URL.Query().Get("token")
	plane := "agent"
	if strings.HasPrefix(r.URL.Path, "/admin-api/") {
		plane = "admin"
	}
	if err := engine.UploadLocalIntentBytesForPlane(r.Context(), siteSlug, assetID, token, plane, r.Body); err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"uploaded": true,
		"id":       assetID,
	})
}

// HandleMediaComplete handles POST .../media/{id}/complete.
func HandleMediaComplete(w http.ResponseWriter, r *http.Request, engine *core.Engine, siteSlug, assetID string, actor domain.Actor) {
	res, err := engine.CompleteUploadIntent(r.Context(), siteSlug, actor, assetID)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, res)
}

// HandleMediaList handles GET .../media with keyset cursor pagination.
func HandleMediaList(w http.ResponseWriter, r *http.Request, engine *core.Engine, siteSlug string) {
	q := r.URL.Query()
	limit, _, err := ParseOptionalPositiveIntQuery(r, "limit")
	if err != nil {
		WriteError(w, err)
		return
	}
	res, err := engine.ListMedia(r.Context(), siteSlug, core.ListMediaInput{
		Kind:   q.Get("kind"),
		Status: q.Get("status"),
		Query:  q.Get("q"),
		Limit:  limit,
		Cursor: q.Get("cursor"),
	})
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, res)
}

// HandleMediaGet handles GET .../media/{id}.
func HandleMediaGet(w http.ResponseWriter, r *http.Request, engine *core.Engine, siteSlug, assetID string) {
	asset, err := engine.GetMedia(r.Context(), siteSlug, assetID)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"asset": asset})
}

func decodeMediaPatchJSON(w http.ResponseWriter, r *http.Request, input *core.UpdateMediaMetadataInput) error {
	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || (!strings.EqualFold(mediaType, "application/json") && !strings.HasSuffix(strings.ToLower(mediaType), "+json")) {
			return &domain.APIError{
				Status:  http.StatusUnsupportedMediaType,
				Code:    "unsupported_media_type",
				Message: "Content-Type must be application/json",
				Applied: false,
			}
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBodyBytes)
	rawBytes, err := io.ReadAll(r.Body)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return domain.ErrBadRequest("body_too_large", "request body exceeds maximum allowed size")
		}
		return domain.ErrBadRequest("invalid_json", fmt.Sprintf("failed reading request body: %v", err))
	}
	if len(bytes.TrimSpace(rawBytes)) == 0 {
		return domain.ErrBadRequest("empty_body", "request body must not be empty")
	}

	dec := json.NewDecoder(bytes.NewReader(rawBytes))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(input); err != nil {
		return domain.ErrBadRequest("invalid_json", fmt.Sprintf("invalid JSON body: %v", err))
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return domain.ErrBadRequest("invalid_json", "request body must contain a single JSON object")
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(rawBytes, &rawMap); err == nil {
		for k, v := range rawMap {
			if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				input.ExplicitNullFields = append(input.ExplicitNullFields, k)
			}
		}
	}
	return nil
}

// HandleMediaPatch handles PATCH .../media/{id}.
func HandleMediaPatch(w http.ResponseWriter, r *http.Request, engine *core.Engine, siteSlug, assetID string, actor domain.Actor) {
	var input core.UpdateMediaMetadataInput
	if err := decodeMediaPatchJSON(w, r, &input); err != nil {
		WriteError(w, err)
		return
	}
	input.NullClears = strings.EqualFold(strings.TrimSpace(r.Header.Get(HeaderNullSemantics)), "clear")
	asset, err := engine.UpdateMediaMetadata(r.Context(), siteSlug, actor, assetID, input)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"asset": asset})
}

// HandleMediaDelete handles DELETE .../media/{id}. allowForce must be false on the Agent Plane.
func HandleMediaDelete(w http.ResponseWriter, r *http.Request, engine *core.Engine, siteSlug, assetID string, actor domain.Actor, allowForce bool) {
	force := false
	if allowForce {
		parsed, _, err := ParseOptionalBoolQuery(r, "force")
		if err != nil {
			WriteError(w, err)
			return
		}
		force = parsed
	}
	if err := engine.DeleteMedia(r.Context(), siteSlug, actor, assetID, force); err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"deleted": true,
		"id":      assetID,
	})
}
