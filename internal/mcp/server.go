package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

const (
	// ProtocolVersion is the default MCP Streamable HTTP protocol version advertised on initialize.
	ProtocolVersion = "2025-03-26"
	// MaxMCPDefaultBodyBytes bounds all standard JSON-RPC MCP requests (1 MiB).
	MaxMCPDefaultBodyBytes int64 = 1 << 20 // 1 MiB
	// MaxMCPRequestBodyBytes bounds base64 direct media upload payloads for cms_upload_media ONLY.
	MaxMCPRequestBodyBytes int64 = 36 << 20 // 36 MiB
)

var supportedProtocolVersions = map[string]bool{
	"2025-03-26": true,
	"2025-06-18": true,
	"2025-11-25": true,
	"2026-07-28": true,
}

func negotiateProtocolVersion(requested string) string {
	v := strings.TrimSpace(requested)
	if supportedProtocolVersions[v] {
		return v
	}
	return ProtocolVersion
}

// CallerExtractor extracts the authenticated Agent API key from r. It may return nil only when
// auth is disabled (OVERTCMS_AUTH_REQUIRED=false); otherwise ServeHTTP rejects the request.
type CallerExtractor func(r *http.Request) *domain.APIKey

// Server implements OvertCMS Core's native 11-tool Streamable HTTP JSON-RPC 2.0 MCP server.
type Server struct {
	engine          *core.Engine
	extractAPIKey   CallerExtractor
	siteSlugDefault string
}

// NewServer creates a new MCP Server bound to engine.
func NewServer(engine *core.Engine, extractAPIKey CallerExtractor) *Server {
	return &Server{
		engine:        engine,
		extractAPIKey: extractAPIKey,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type toolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    bool   `json:"readOnlyHint"`
	DestructiveHint bool   `json:"destructiveHint"`
	IdempotentHint  bool   `json:"idempotentHint"`
	OpenWorldHint   bool   `json:"openWorldHint"`
}

type toolDefinition struct {
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description"`
	InputSchema map[string]any   `json:"inputSchema"`
	Annotations *toolAnnotations `json:"annotations,omitempty"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolCallResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError"`
}

// ServeHTTP handles Streamable HTTP JSON-RPC 2.0 MCP requests on /mcp.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setMCPCORSHeaders(w)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == http.MethodDelete {
		// Stateless Streamable HTTP: acknowledge session termination cleanly.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		httpx.WriteError(w, domain.ErrMethodNotAllowed("MCP endpoint requires POST"))
		return
	}
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		httpx.WriteError(w, &domain.APIError{
			Status:    http.StatusUnsupportedMediaType,
			Code:      "unsupported_media_type",
			Message:   "MCP endpoint requires Content-Type: application/json",
			Retryable: false,
			Applied:   false,
		})
		return
	}

	var apiKey *domain.APIKey
	if s.extractAPIKey != nil {
		apiKey = s.extractAPIKey(r)
	}
	// Fail closed BEFORE reading any request body: unauthenticated requests and keys without
	// media:write must never allocate >1 MiB buffers.
	if apiKey == nil && s.engine != nil && s.engine.Config().AuthRequired {
		httpx.WriteError(w, domain.ErrUnauthorizedCode("invalid_api_key", "Authorization: Bearer ocms_... API key required"))
		return
	}

	canUploadLarge := apiKey == nil || auth.APIKeyHasScope(apiKey.Preset, apiKey.Scopes, auth.ScopeMediaWrite)
	maxAllowedBody := int64(MaxMCPDefaultBodyBytes)
	if canUploadLarge {
		maxAllowedBody = MaxMCPRequestBodyBytes
	}

	// Enforce 1 MiB limit by default; only allow up to 36 MiB when caller holds media:write
	// and is invoking cms_upload_media.
	r.Body = http.MaxBytesReader(w, r.Body, maxAllowedBody)
	head, err := io.ReadAll(io.LimitReader(r.Body, MaxMCPDefaultBodyBytes+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			if !canUploadLarge {
				writeRPCError(w, nil, -32600, "request payload exceeds 1 MiB limit (media:write scope required for large cms_upload_media uploads)", nil)
				return
			}
			writeRPCError(w, nil, -32600, "request payload exceeds maximum allowed size", nil)
			return
		}
		writeRPCError(w, nil, -32700, "failed to read request body", nil)
		return
	}
	raw := head
	exceededDefault := int64(len(head)) > MaxMCPDefaultBodyBytes
	if exceededDefault {
		if !canUploadLarge {
			writeRPCError(w, nil, -32600, "request payload exceeds 1 MiB limit (media:write scope required for large cms_upload_media uploads)", nil)
			return
		}
		if !bytes.Contains(head, []byte(`"cms_upload_media"`)) {
			writeRPCError(w, nil, -32600, "request payload exceeds 1 MiB limit (only cms_upload_media permits larger uploads)", nil)
			return
		}
		rest, rErr := io.ReadAll(r.Body)
		if rErr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(rErr, &maxErr) {
				writeRPCError(w, nil, -32600, "request payload exceeds maximum allowed size", nil)
				return
			}
			writeRPCError(w, nil, -32700, "failed to read request body", nil)
			return
		}
		head = append(head, rest...)
		raw = head
	}

	// Decode the JSON-RPC envelope in a single pass (preserving exact case-sensitive "id" check).
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawObj); err != nil {
		writeRPCError(w, nil, -32700, fmt.Sprintf("parse error: %v", err), nil)
		return
	}
	if rawObj == nil {
		writeRPCError(w, nil, -32600, "invalid JSON-RPC 2.0 request", nil)
		return
	}
	rawID, hasID := rawObj["id"]
	if hasID && !isValidRPCID(rawID) {
		writeRPCError(w, nil, -32600, "invalid JSON-RPC 2.0 id (must be string, number, or null)", nil)
		return
	}

	var req rpcRequest
	if hasID {
		req.ID = rawID
	}
	if rawVer, ok := rawObj["jsonrpc"]; ok {
		if err := json.Unmarshal(rawVer, &req.JSONRPC); err != nil {
			writeRPCError(w, req.ID, -32600, "invalid JSON-RPC 2.0 request", nil)
			return
		}
	}
	if rawMethod, ok := rawObj["method"]; ok {
		if err := json.Unmarshal(rawMethod, &req.Method); err != nil {
			writeRPCError(w, req.ID, -32600, "invalid JSON-RPC 2.0 request", nil)
			return
		}
	}
	if rawParams, ok := rawObj["params"]; ok {
		req.Params = rawParams
	}
	rawObj = nil
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		writeRPCError(w, req.ID, -32600, "invalid JSON-RPC 2.0 request", nil)
		return
	}

	var parsedToolCall toolCallParams
	parsedToolCallReady := false
	if exceededDefault {
		if req.Method != "tools/call" || json.Unmarshal(req.Params, &parsedToolCall) != nil || parsedToolCall.Name != "cms_upload_media" {
			writeRPCError(w, req.ID, -32600, "request payload exceeds 1 MiB limit (only cms_upload_media permits larger uploads)", nil)
			return
		}
		parsedToolCallReady = true
		req.Params = nil
	}

	// Absence of "id" indicates a JSON-RPC 2.0 notification -> 202 Accepted with empty body.
	if !hasID {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	reqSiteSlug := strings.TrimSpace(r.Header.Get("X-OvertCMS-Site"))
	if reqSiteSlug == "" {
		reqSiteSlug = strings.TrimSpace(r.URL.Query().Get("site"))
	}
	if reqSiteSlug != "" {
		r = r.WithContext(context.WithValue(r.Context(), mcpSiteSlugCtxKey{}, reqSiteSlug))
	}

	switch req.Method {
	case "initialize":
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(req.Params) > 0 {
			_ = json.Unmarshal(req.Params, &initParams)
		}
		negotiated := negotiateProtocolVersion(initParams.ProtocolVersion)
		if hdrVer := strings.TrimSpace(r.Header.Get("Mcp-Protocol-Version")); initParams.ProtocolVersion == "" && hdrVer != "" {
			negotiated = negotiateProtocolVersion(hdrVer)
		}
		w.Header().Set("Mcp-Protocol-Version", negotiated)
		writeRPCResult(w, req.ID, map[string]any{
			"protocolVersion": negotiated,
			"capabilities": map[string]any{
				"tools": map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    "overt-cms-core",
				"version": s.engine.Version(),
			},
			"instructions": "OvertCMS Core MCP server. Always call cms_get_context first to inspect existing post types, schemas, field writing instructions, and site settings before creating or editing entries. Use cms_manage_schema for content models, cms_create_entry / cms_batch_entries for content, cms_upload_media for images/files, and cms_manage_visibility for robots.txt, sitemap.xml, and llms.txt. Keep frontend sites connected to the OvertCMS Delivery API (/delivery/v1).",
		})
	case "ping", "notifications/initialized":
		writeRPCResult(w, req.ID, map[string]any{})
	case "tools/list":
		writeRPCResult(w, req.ID, map[string]any{
			"tools": buildToolCatalog(apiKey),
		})
	case "tools/call":
		params := parsedToolCall
		if !parsedToolCallReady && len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &params); err != nil {
				writeRPCError(w, req.ID, -32602, fmt.Sprintf("invalid tools/call params: %v", err), nil)
				return
			}
			req.Params = nil
		}
		if strings.TrimSpace(params.Name) == "" {
			writeRPCError(w, req.ID, -32602, "tools/call requires non-empty tool name", nil)
			return
		}
		res, rpcErr := s.callTool(r.Context(), apiKey, params.Name, params.Arguments)
		if rpcErr != nil {
			writeRPCError(w, req.ID, rpcErr.Code, rpcErr.Message, rpcErr.Data)
			return
		}
		writeRPCResult(w, req.ID, res)
	default:
		writeRPCError(w, req.ID, -32601, fmt.Sprintf("method %q not found", req.Method), nil)
	}
}

func isJSONContentType(header string) bool {
	ct := strings.TrimSpace(header)
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func isValidRPCID(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch tok.(type) {
	case string, json.Number:
	default:
		return false
	}
	if _, trailingErr := dec.Token(); !errors.Is(trailingErr, io.EOF) {
		return false
	}
	return true
}

func normalizeRPCID(id json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(id)) == 0 {
		return json.RawMessage("null")
	}
	return id
}

func writeRPCResult(w http.ResponseWriter, id json.RawMessage, result any) {
	httpx.WriteJSON(w, http.StatusOK, rpcResponse{
		JSONRPC: "2.0",
		ID:      normalizeRPCID(id),
		Result:  result,
	})
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, message string, data any) {
	httpx.WriteJSON(w, http.StatusOK, rpcResponse{
		JSONRPC: "2.0",
		ID:      normalizeRPCID(id),
		Error: &rpcError{
			Code:    code,
			Message: message,
			Data:    data,
		},
	})
}

func decodeStrictArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return domain.ErrBadRequest("invalid_arguments", err.Error())
	}
	if allowed := exactStructJSONKeys(dst); allowed != nil {
		for k := range obj {
			if _, ok := allowed[k]; !ok {
				return domain.ErrBadRequest("invalid_arguments", fmt.Sprintf("unknown field %q", k))
			}
		}
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return domain.ErrBadRequest("invalid_arguments", err.Error())
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return domain.ErrBadRequest("invalid_arguments", "arguments must be a single JSON object")
	}
	return nil
}

func exactStructJSONKeys(dst any) map[string]struct{} {
	t := reflect.TypeOf(dst)
	if t == nil {
		return nil
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil
	}
	keys := make(map[string]struct{}, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name := f.Name
		if tag != "" {
			if parts := strings.Split(tag, ","); parts[0] != "" {
				name = parts[0]
			}
		}
		keys[name] = struct{}{}
	}
	return keys
}

func toolErrorEnvelope(err error) (int, domain.ErrorEnvelope) {
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr == nil {
		if errors.Is(err, store.ErrSerializationFailure) {
			apiErr = domain.ErrServiceUnavailableCode("serialization_conflict", "database serialization or deadlock conflict; retry request")
		} else {
			apiErr = domain.ErrInternal("internal server error", err)
		}
	} else if apiErr.Status == http.StatusInternalServerError && errors.Is(err, store.ErrSerializationFailure) {
		apiErr = domain.ErrServiceUnavailableCode("serialization_conflict", "database serialization or deadlock conflict; retry request")
	}
	cp := *apiErr
	if cp.Status >= 400 && cp.Status < 500 {
		cp.Applied = false
	}
	status := cp.Status
	if status <= 0 {
		status = http.StatusInternalServerError
	}
	return status, domain.ErrorEnvelope{Error: &cp}
}

func toolSuccess(payload any) *toolCallResult {
	b, err := json.Marshal(payload)
	if err != nil {
		return toolDomainError(domain.ErrInternal("failed to serialize tool result", err))
	}
	return &toolCallResult{
		Content: []toolContent{{Type: "text", Text: string(b)}},
		IsError: false,
	}
}

func toolDomainError(err error) *toolCallResult {
	_, env := toolErrorEnvelope(err)
	b, _ := json.Marshal(env)
	return &toolCallResult{
		Content: []toolContent{{Type: "text", Text: string(b)}},
		IsError: true,
	}
}

func (s *Server) runIdempotentTool(
	ctx context.Context,
	siteSlug string,
	actor domain.Actor,
	idempotencyKey string,
	toolName string,
	rawArgs json.RawMessage,
	dryRun bool,
	fn func(ctx context.Context) (int, any),
) *toolCallResult {
	if dryRun || strings.TrimSpace(idempotencyKey) == "" {
		status, payload := fn(ctx)
		b, err := json.Marshal(payload)
		if err != nil {
			return toolDomainError(domain.ErrInternal("failed to serialize tool result", err))
		}
		return &toolCallResult{
			Content: []toolContent{{Type: "text", Text: string(b)}},
			IsError: status >= 400,
		}
	}
	res, err := s.engine.ExecuteIdempotent(ctx, siteSlug, actor, idempotencyKey, "MCP", toolName, rawArgs, fn)
	if err != nil {
		return toolDomainError(err)
	}
	return &toolCallResult{
		Content: []toolContent{{Type: "text", Text: string(res.Body)}},
		IsError: res.Status >= 400,
	}
}

type mcpSiteSlugCtxKey struct{}

func (s *Server) siteSlugFromContext(ctx context.Context) string {
	if ctx != nil {
		if slug, ok := ctx.Value(mcpSiteSlugCtxKey{}).(string); ok && strings.TrimSpace(slug) != "" {
			return strings.TrimSpace(slug)
		}
	}
	if s.siteSlugDefault != "" {
		return s.siteSlugDefault
	}
	return s.engine.DefaultSiteSlug()
}

func actorForKey(key *domain.APIKey) domain.Actor {
	if key != nil {
		return domain.Actor{
			Kind: domain.ActorKindMCP,
			ID:   key.ID,
			Name: key.Name,
		}
	}
	return domain.Actor{
		Kind: domain.ActorKindMCP,
		ID:   "mcp-agent",
		Name: "MCP Agent",
	}
}

func checkScope(key *domain.APIKey, required string) error {
	if key == nil {
		return nil
	}
	if !auth.APIKeyHasScope(key.Preset, key.Scopes, required) {
		return domain.ErrForbidden("insufficient_scope", fmt.Sprintf("API key preset %q lacks required scope %q", key.Preset, required))
	}
	return nil
}

func checkPostType(key *domain.APIKey, postType, access string) error {
	if key == nil {
		return nil
	}
	if !auth.APIKeyAllowsPostType(key.AllowedPostTypes, postType, access) {
		return domain.ErrForbidden("post_type_not_allowed", fmt.Sprintf("API key is not permitted %s access to post type %q", access, postType))
	}
	return nil
}

func (s *Server) checkWriteAllowed(ctx context.Context, key *domain.APIKey, countDailyWrite bool) error {
	site, err := s.engine.GetSite(ctx, s.siteSlugFromContext(ctx))
	if err != nil {
		return err
	}
	if site.AgentWritesPaused {
		return domain.ErrServiceUnavailableCode("agent_writes_paused", fmt.Sprintf("agent writes are currently paused for site %q", site.Slug))
	}
	if countDailyWrite && key != nil {
		if err := s.engine.CheckAPIKeyDailyWrite(ctx, key); err != nil {
			return err
		}
	}
	return nil
}

func hasSchemaWrite(key *domain.APIKey) bool {
	if key == nil {
		return true
	}
	return auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeSchemaWrite)
}

func hasSiteWrite(key *domain.APIKey) bool {
	if key == nil {
		return true
	}
	return auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeSiteWrite)
}

func checkUnrestrictedSiteWriteKey(key *domain.APIKey) error {
	if key != nil && len(key.AllowedPostTypes) > 0 {
		if key.AllowedPostTypes["*"] != "write" {
			return domain.ErrForbidden("post_type_not_allowed", "API key with restricted allowedPostTypes cannot mutate site-wide settings, visibility, or redirects")
		}
	}
	return nil
}

func (s *Server) callTool(ctx context.Context, key *domain.APIKey, name string, rawArgs json.RawMessage) (*toolCallResult, *rpcError) {
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage("{}")
	}
	actor := actorForKey(key)
	ctx = core.WithActor(ctx, actor)
	ctx = core.WithAPIKey(ctx, key)
	siteSlug := s.siteSlugFromContext(ctx)

	switch name {
	case "cms_get_context":
		var args struct{}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		if err := checkScope(key, auth.ScopeSchemaRead); err != nil {
			return toolDomainError(err), nil
		}
		contract, err := s.engine.GetSiteSchema(ctx, siteSlug)
		if err != nil {
			return toolDomainError(err), nil
		}
		site, err := s.engine.GetSite(ctx, siteSlug)
		if err != nil {
			return toolDomainError(err), nil
		}
		ptSummaries := make([]map[string]any, 0, len(contract.PostTypes))
		accessiblePTs := make([]schema.PostType, 0, len(contract.PostTypes))
		for _, pt := range contract.PostTypes {
			if key != nil && !auth.APIKeyAllowsPostType(key.AllowedPostTypes, pt.Slug, "read") {
				continue
			}
			accessiblePTs = append(accessiblePTs, pt)
			ptSummaries = append(ptSummaries, map[string]any{
				"slug":         pt.Slug,
				"singularName": pt.SingularName,
				"pluralName":   pt.PluralName,
				"kind":         pt.EffectiveKind(),
				"instruction":  pt.Instruction,
				"capabilities": pt.Capabilities,
				"urlTemplate":  pt.URLTemplate,
				"fieldCount":   len(pt.Fields),
			})
		}
		visibleComps := core.FilterComponentsForAccessiblePostTypes(contract.Components, accessiblePTs, key)
		compSummaries := make([]map[string]any, 0, len(visibleComps))
		for _, c := range visibleComps {
			compSummaries = append(compSummaries, map[string]any{
				"slug":        c.Slug,
				"label":       c.Label,
				"instruction": c.Instruction,
				"aiWritable":  c.AIWritable,
				"fields":      c.Fields,
			})
		}
		return toolSuccess(map[string]any{
			"site":              contract.Site,
			"agentWritesPaused": site.AgentWritesPaused,
			"schemaVersion":     contract.SchemaVersion,
			"schemaFingerprint": contract.SchemaFingerprint,
			"postTypes":         ptSummaries,
			"components":        compSummaries,
		}), nil

	case "cms_get_post_type_schema":
		var args struct {
			PostType string `json:"postType"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		if strings.TrimSpace(args.PostType) == "" {
			return toolDomainError(domain.ErrBadRequest("missing_post_type", "postType is required")), nil
		}
		if err := checkScope(key, auth.ScopeSchemaRead); err != nil {
			return toolDomainError(err), nil
		}
		if err := checkPostType(key, args.PostType, "read"); err != nil {
			return toolDomainError(err), nil
		}
		contract, err := s.engine.GetPostTypeSchema(ctx, siteSlug, args.PostType)
		if err != nil {
			return toolDomainError(err), nil
		}
		return toolSuccess(contract), nil

	case "cms_search_reference_options":
		var args struct {
			PostType string `json:"postType"`
			FieldKey string `json:"fieldKey"`
			Query    string `json:"query"`
			Target   string `json:"target"`
			Limit    int    `json:"limit"`
			Cursor   string `json:"cursor"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		if strings.TrimSpace(args.PostType) == "" || strings.TrimSpace(args.FieldKey) == "" {
			return toolDomainError(domain.ErrBadRequest("missing_arguments", "postType and fieldKey are required")), nil
		}
		if err := checkScope(key, auth.ScopeEntriesRead); err != nil {
			return toolDomainError(err), nil
		}
		if err := checkPostType(key, args.PostType, "read"); err != nil {
			return toolDomainError(err), nil
		}
		var allowedPTFn func(string) bool
		if key != nil && len(key.AllowedPostTypes) > 0 {
			allowed := key.AllowedPostTypes
			allowedPTFn = func(pt string) bool {
				return auth.APIKeyAllowsPostType(allowed, pt, "read")
			}
		}
		res, err := s.engine.SearchReferenceOptions(ctx, siteSlug, args.PostType, args.FieldKey, core.SearchReferenceOptionsInput{
			Query:            args.Query,
			Target:           args.Target,
			Limit:            args.Limit,
			Cursor:           args.Cursor,
			AllowedPostTypes: allowedPTFn,
		})
		if err != nil {
			return toolDomainError(err), nil
		}
		return toolSuccess(res), nil

	case "cms_query_entries":
		var args struct {
			PostType       string                       `json:"postType"`
			Statuses       []string                     `json:"statuses"`
			IncludeTrashed bool                         `json:"includeTrashed"`
			Locale         string                       `json:"locale"`
			Query          string                       `json:"query"`
			Filters        map[string]map[string]string `json:"filters"`
			Sort           string                       `json:"sort"`
			Limit          int                          `json:"limit"`
			Cursor         string                       `json:"cursor"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		if strings.TrimSpace(args.PostType) == "" {
			return toolDomainError(domain.ErrBadRequest("missing_post_type", "postType is required")), nil
		}
		if err := checkScope(key, auth.ScopeEntriesRead); err != nil {
			return toolDomainError(err), nil
		}
		if err := checkPostType(key, args.PostType, "read"); err != nil {
			return toolDomainError(err), nil
		}
		res, err := s.engine.ListEntries(ctx, siteSlug, args.PostType, core.ListEntriesInput{
			Statuses:       args.Statuses,
			IncludeTrashed: args.IncludeTrashed,
			Locale:         args.Locale,
			Query:          args.Query,
			Filters:        args.Filters,
			Sort:           args.Sort,
			Limit:          args.Limit,
			Cursor:         args.Cursor,
		})
		if err != nil {
			return toolDomainError(err), nil
		}
		return toolSuccess(res), nil

	case "cms_get_entry":
		var args struct {
			PostType        string `json:"postType"`
			IDOrSlug        string `json:"idOrSlug"`
			Locale          string `json:"locale"`
			DiffFromVersion int    `json:"diffFromVersion"`
			DiffToVersion   int    `json:"diffToVersion"`
			IncludeValues   *bool  `json:"includeValues"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		if strings.TrimSpace(args.PostType) == "" || strings.TrimSpace(args.IDOrSlug) == "" {
			return toolDomainError(domain.ErrBadRequest("missing_arguments", "postType and idOrSlug are required")), nil
		}
		if err := checkScope(key, auth.ScopeEntriesRead); err != nil {
			return toolDomainError(err), nil
		}
		if err := checkPostType(key, args.PostType, "read"); err != nil {
			return toolDomainError(err), nil
		}
		if args.DiffFromVersion != 0 || args.DiffToVersion != 0 {
			diff, err := s.engine.DiffEntryVersions(ctx, siteSlug, args.PostType, args.IDOrSlug, core.DiffEntryVersionsInput{
				FromVersion:   args.DiffFromVersion,
				ToVersion:     args.DiffToVersion,
				Locale:        args.Locale,
				IncludeValues: args.IncludeValues,
			})
			if err != nil {
				return toolDomainError(err), nil
			}
			return toolSuccess(map[string]any{"diff": diff}), nil
		}
		entry, err := s.engine.GetEntry(ctx, siteSlug, args.PostType, args.IDOrSlug, args.Locale)
		if err != nil {
			return toolDomainError(err), nil
		}
		return toolSuccess(map[string]any{"entry": entry}), nil

	case "cms_create_entry":
		var args struct {
			PostType            string         `json:"postType"`
			Locale              string         `json:"locale"`
			TranslationGroupID  string         `json:"translationGroupId"`
			Status              string         `json:"status"`
			Slug                string         `json:"slug"`
			Data                map[string]any `json:"data"`
			ScheduledAt         *time.Time     `json:"scheduledAt"`
			UnpublishAt         *time.Time     `json:"unpublishAt"`
			CommitMessage       string         `json:"commitMessage"`
			DryRun              bool           `json:"dryRun"`
			IdempotencyKey      string         `json:"idempotencyKey"`
			IfSchemaFingerprint string         `json:"ifSchemaFingerprint"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		if strings.TrimSpace(args.PostType) == "" {
			return toolDomainError(domain.ErrBadRequest("missing_post_type", "postType is required")), nil
		}
		if err := checkScope(key, auth.ScopeEntriesWrite); err != nil {
			return toolDomainError(err), nil
		}
		if err := checkPostType(key, args.PostType, "write"); err != nil {
			return toolDomainError(err), nil
		}
		if st := strings.TrimSpace(args.Status); st != "" && st != domain.EntryStatusDraft {
			if err := checkScope(key, auth.ScopeEntriesPublish); err != nil {
				return toolDomainError(err), nil
			}
		} else if args.ScheduledAt != nil || args.UnpublishAt != nil {
			if err := checkScope(key, auth.ScopeEntriesPublish); err != nil {
				return toolDomainError(domain.ErrForbidden("publish_permission_required", "creating published/scheduled entries or setting scheduledAt/unpublishAt requires publish permission")), nil
			}
		}
		disallowPublish := checkScope(key, auth.ScopeEntriesPublish) != nil
		return s.runIdempotentTool(ctx, siteSlug, actor, args.IdempotencyKey, name, rawArgs, args.DryRun, func(execCtx context.Context) (int, any) {
			var schemaWarnings []core.SchemaWarning
			if args.IfSchemaFingerprint != "" {
				w, err := s.engine.CheckSchemaFingerprintForPostType(execCtx, siteSlug, args.PostType, args.IfSchemaFingerprint)
				if err != nil {
					return toolErrorEnvelope(err)
				}
				schemaWarnings = w
			}
			if !args.DryRun {
				if err := s.checkWriteAllowed(execCtx, key, true); err != nil {
					return toolErrorEnvelope(err)
				}
			}
			res, err := s.engine.CreateEntry(execCtx, siteSlug, args.PostType, actor, core.CreateEntryInput{
				Locale:                   args.Locale,
				TranslationGroupID:       args.TranslationGroupID,
				Status:                   args.Status,
				Slug:                     args.Slug,
				Data:                     args.Data,
				ScheduledAt:              args.ScheduledAt,
				UnpublishAt:              args.UnpublishAt,
				DisallowPublishMutations: disallowPublish,
				CommitMessage:            args.CommitMessage,
				IdempotencyKey:           args.IdempotencyKey,
				DryRun:                   args.DryRun,
			})
			if err != nil {
				return toolErrorEnvelope(err)
			}
			if len(schemaWarnings) > 0 {
				res.SchemaWarnings = schemaWarnings
			}
			if res.DryRun {
				return http.StatusOK, res
			}
			return http.StatusCreated, res
		}), nil

	case "cms_update_entry":
		var args struct {
			PostType            string                          `json:"postType"`
			IDOrSlug            string                          `json:"idOrSlug"`
			Locale              string                          `json:"locale"`
			ExpectedVersion     int                             `json:"expectedVersion"`
			ExpectedETag        string                          `json:"expectedEtag"`
			Slug                string                          `json:"slug"`
			Data                map[string]any                  `json:"data"`
			ClearFields         []string                        `json:"clearFields"`
			BodyPatches         map[string][]validate.BodyPatch `json:"bodyPatches"`
			NullClears          bool                            `json:"nullClears"`
			UnpublishAt         *time.Time                      `json:"unpublishAt"`
			ClearUnpublishAt    bool                            `json:"clearUnpublishAt"`
			CommitMessage       string                          `json:"commitMessage"`
			IdempotencyKey      string                          `json:"idempotencyKey"`
			IfSchemaFingerprint string                          `json:"ifSchemaFingerprint"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		if strings.TrimSpace(args.PostType) == "" || strings.TrimSpace(args.IDOrSlug) == "" {
			return toolDomainError(domain.ErrBadRequest("missing_arguments", "postType and idOrSlug are required")), nil
		}
		if err := checkScope(key, auth.ScopeEntriesWrite); err != nil {
			return toolDomainError(err), nil
		}
		if err := checkPostType(key, args.PostType, "write"); err != nil {
			return toolDomainError(err), nil
		}
		disallowPublish := checkScope(key, auth.ScopeEntriesPublish) != nil
		return s.runIdempotentTool(ctx, siteSlug, actor, args.IdempotencyKey, name, rawArgs, false, func(execCtx context.Context) (int, any) {
			var schemaWarnings []core.SchemaWarning
			if args.IfSchemaFingerprint != "" {
				w, err := s.engine.CheckSchemaFingerprintForPostType(execCtx, siteSlug, args.PostType, args.IfSchemaFingerprint)
				if err != nil {
					return toolErrorEnvelope(err)
				}
				schemaWarnings = w
			}
			existing, getErr := s.engine.GetEntry(execCtx, siteSlug, args.PostType, args.IDOrSlug, args.Locale)
			if getErr != nil {
				return toolErrorEnvelope(getErr)
			}
			if existing.Status == domain.EntryStatusScheduled ||
				((args.UnpublishAt != nil || args.ClearUnpublishAt) && core.IsEntryScheduledOrPublished(existing.Status)) {
				if err := checkScope(key, auth.ScopeEntriesPublish); err != nil {
					return toolErrorEnvelope(err)
				}
			}
			if err := s.checkWriteAllowed(execCtx, key, true); err != nil {
				return toolErrorEnvelope(err)
			}
			res, err := s.engine.UpdateEntry(execCtx, siteSlug, args.PostType, existing.ID, actor, core.UpdateEntryInput{
				ExpectedVersion:          args.ExpectedVersion,
				ExpectedETag:             args.ExpectedETag,
				Slug:                     args.Slug,
				Data:                     args.Data,
				ClearFields:              args.ClearFields,
				BodyPatches:              args.BodyPatches,
				NullClears:               args.NullClears,
				UnpublishAt:              args.UnpublishAt,
				ClearUnpublishAt:         args.ClearUnpublishAt,
				DisallowPublishMutations: disallowPublish,
				CommitMessage:            args.CommitMessage,
				IdempotencyKey:           args.IdempotencyKey,
			})
			if err != nil {
				return toolErrorEnvelope(err)
			}
			if len(schemaWarnings) > 0 {
				res.SchemaWarnings = schemaWarnings
			}
			return http.StatusOK, res
		}), nil

	case "cms_batch_entries":
		var args struct {
			PostType            string                `json:"postType"`
			Items               []core.BatchEntryItem `json:"items"`
			IdempotencyKey      string                `json:"idempotencyKey"`
			IfSchemaFingerprint string                `json:"ifSchemaFingerprint"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		if strings.TrimSpace(args.PostType) == "" {
			return toolDomainError(domain.ErrBadRequest("missing_post_type", "postType is required")), nil
		}
		if len(args.Items) == 0 || len(args.Items) > core.MaxBatchItems {
			return toolDomainError(domain.ErrUnprocessable(
				"batch_size_exceeded",
				fmt.Sprintf("batch must contain between 1 and %d items (got %d)", core.MaxBatchItems, len(args.Items)),
				domain.ValidationIssue{
					Field:      "items",
					Label:      "Batch Items",
					Code:       "batch_size_exceeded",
					Message:    fmt.Sprintf("batch must contain between 1 and %d items", core.MaxBatchItems),
					Constraint: map[string]any{"minItems": 1, "maxItems": core.MaxBatchItems, "actualItems": len(args.Items)},
				},
			)), nil
		}
		if err := checkScope(key, auth.ScopeEntriesWrite); err != nil {
			return toolDomainError(err), nil
		}
		if err := checkPostType(key, args.PostType, "write"); err != nil {
			return toolDomainError(err), nil
		}
		for _, item := range args.Items {
			switch strings.ToLower(strings.TrimSpace(item.Op)) {
			case "publish", "schedule", "unpublish", "archive":
				if err := checkScope(key, auth.ScopeEntriesPublish); err != nil {
					return toolDomainError(err), nil
				}
			case "trash":
				if err := checkScope(key, auth.ScopeEntriesDelete); err != nil {
					return toolDomainError(err), nil
				}
			case "create":
				if st := strings.TrimSpace(item.Status); (st != "" && st != domain.EntryStatusDraft) || item.ScheduledAt != nil || item.UnpublishAt != nil {
					if err := checkScope(key, auth.ScopeEntriesPublish); err != nil {
						return toolDomainError(err), nil
					}
				}
			case "update":
				if item.UnpublishAt != nil || item.ClearUnpublishAt {
					if err := checkScope(key, auth.ScopeEntriesPublish); err != nil {
						return toolDomainError(err), nil
					}
				}
			}
		}
		disallowPublish := checkScope(key, auth.ScopeEntriesPublish) != nil
		return s.runIdempotentTool(ctx, siteSlug, actor, args.IdempotencyKey, name, rawArgs, false, func(execCtx context.Context) (int, any) {
			var schemaWarnings []core.SchemaWarning
			if args.IfSchemaFingerprint != "" {
				w, err := s.engine.CheckSchemaFingerprintForPostType(execCtx, siteSlug, args.PostType, args.IfSchemaFingerprint)
				if err != nil {
					return toolErrorEnvelope(err)
				}
				schemaWarnings = w
			}
			if err := s.checkWriteAllowed(execCtx, key, false); err != nil {
				return toolErrorEnvelope(err)
			}
			if key != nil {
				if err := s.engine.CheckAPIKeyDailyWriteN(execCtx, key, len(args.Items)); err != nil {
					return toolErrorEnvelope(err)
				}
			}
			res, err := s.engine.BatchEntries(execCtx, siteSlug, args.PostType, actor, core.BatchEntriesInput{
				Items:                    args.Items,
				DisallowPublishMutations: disallowPublish,
				IdempotencyKey:           args.IdempotencyKey,
			})
			if err != nil {
				return toolErrorEnvelope(err)
			}
			if len(schemaWarnings) > 0 {
				return http.StatusOK, map[string]any{
					"results":        res.Results,
					"schemaWarnings": schemaWarnings,
				}
			}
			return http.StatusOK, res
		}), nil

	case "cms_transition_entry":
		var args struct {
			PostType            string     `json:"postType"`
			IDOrSlug            string     `json:"idOrSlug"`
			Locale              string     `json:"locale"`
			Action              string     `json:"action"` // publish|schedule|unpublish|archive|trash|restore
			ExpectedVersion     int        `json:"expectedVersion"`
			ExpectedETag        string     `json:"expectedEtag"`
			ScheduledAt         *time.Time `json:"scheduledAt"`
			UnpublishAt         *time.Time `json:"unpublishAt"`
			ConfirmUnpublish    bool       `json:"confirmUnpublish"`
			CommitMessage       string     `json:"commitMessage"`
			IdempotencyKey      string     `json:"idempotencyKey"`
			IfSchemaFingerprint string     `json:"ifSchemaFingerprint"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		if strings.TrimSpace(args.PostType) == "" || strings.TrimSpace(args.IDOrSlug) == "" {
			return toolDomainError(domain.ErrBadRequest("missing_arguments", "postType and idOrSlug are required")), nil
		}
		if err := checkPostType(key, args.PostType, "write"); err != nil {
			return toolDomainError(err), nil
		}
		action := strings.ToLower(strings.TrimSpace(args.Action))
		switch action {
		case "publish", "schedule", "unpublish", "archive":
			if err := checkScope(key, auth.ScopeEntriesPublish); err != nil {
				return toolDomainError(err), nil
			}
		case "trash":
			if err := checkScope(key, auth.ScopeEntriesDelete); err != nil {
				return toolDomainError(err), nil
			}
		case "restore":
			if err := checkScope(key, auth.ScopeEntriesWrite); err != nil {
				return toolDomainError(err), nil
			}
		default:
			return toolDomainError(domain.ErrBadRequest("invalid_action", fmt.Sprintf("unsupported transition action %q (allowed: publish, schedule, unpublish, archive, trash, restore)", args.Action))), nil
		}
		return s.runIdempotentTool(ctx, siteSlug, actor, args.IdempotencyKey, name, rawArgs, false, func(execCtx context.Context) (int, any) {
			var schemaWarnings []core.SchemaWarning
			if args.IfSchemaFingerprint != "" {
				w, err := s.engine.CheckSchemaFingerprintForPostType(execCtx, siteSlug, args.PostType, args.IfSchemaFingerprint)
				if err != nil {
					return toolErrorEnvelope(err)
				}
				schemaWarnings = w
			}
			targetID := args.IDOrSlug
			if action == "restore" || strings.TrimSpace(args.Locale) != "" {
				existing, getErr := s.engine.GetEntry(execCtx, siteSlug, args.PostType, args.IDOrSlug, args.Locale)
				if getErr != nil {
					return toolErrorEnvelope(getErr)
				}
				if action == "restore" {
					switch existing.Status {
					case domain.EntryStatusTrashed:
						if err := checkScope(key, auth.ScopeEntriesDelete); err != nil {
							return toolErrorEnvelope(err)
						}
					case domain.EntryStatusArchived:
						if err := checkScope(key, auth.ScopeEntriesPublish); err != nil {
							return toolErrorEnvelope(err)
						}
					}
				}
				targetID = existing.ID
			}
			if err := s.checkWriteAllowed(execCtx, key, true); err != nil {
				return toolErrorEnvelope(err)
			}

			var (
				entry *domain.Entry
				err   error
			)
			switch action {
			case "publish":
				entry, err = s.engine.PublishEntry(execCtx, siteSlug, args.PostType, targetID, actor, core.PublishEntryInput{
					ExpectedVersion: args.ExpectedVersion,
					ExpectedETag:    args.ExpectedETag,
					UnpublishAt:     args.UnpublishAt,
					CommitMessage:   args.CommitMessage,
					IdempotencyKey:  args.IdempotencyKey,
				})
			case "schedule":
				if args.ScheduledAt == nil {
					return toolErrorEnvelope(domain.ErrUnprocessable("missing_scheduled_at", "scheduledAt is required for schedule action"))
				}
				entry, err = s.engine.ScheduleEntry(execCtx, siteSlug, args.PostType, targetID, actor, core.ScheduleEntryInput{
					ExpectedVersion: args.ExpectedVersion,
					ExpectedETag:    args.ExpectedETag,
					ScheduledAt:     *args.ScheduledAt,
					UnpublishAt:     args.UnpublishAt,
					CommitMessage:   args.CommitMessage,
					IdempotencyKey:  args.IdempotencyKey,
				})
			case "unpublish":
				entry, err = s.engine.UnpublishEntry(execCtx, siteSlug, args.PostType, targetID, actor, core.TakedownEntryInput{
					ExpectedVersion:  args.ExpectedVersion,
					ExpectedETag:     args.ExpectedETag,
					ConfirmUnpublish: args.ConfirmUnpublish,
					CommitMessage:    args.CommitMessage,
					IdempotencyKey:   args.IdempotencyKey,
				})
			case "archive":
				entry, err = s.engine.ArchiveEntry(execCtx, siteSlug, args.PostType, targetID, actor, core.TakedownEntryInput{
					ExpectedVersion:  args.ExpectedVersion,
					ExpectedETag:     args.ExpectedETag,
					ConfirmUnpublish: args.ConfirmUnpublish,
					CommitMessage:    args.CommitMessage,
					IdempotencyKey:   args.IdempotencyKey,
				})
			case "trash":
				entry, err = s.engine.TrashEntry(execCtx, siteSlug, args.PostType, targetID, actor, core.TrashEntryInput{
					ExpectedVersion:  args.ExpectedVersion,
					ExpectedETag:     args.ExpectedETag,
					ConfirmUnpublish: args.ConfirmUnpublish,
					Force:            false,
					CommitMessage:    args.CommitMessage,
					IdempotencyKey:   args.IdempotencyKey,
				})
			case "restore":
				entry, err = s.engine.RestoreEntry(execCtx, siteSlug, args.PostType, targetID, actor, core.RestoreEntryInput{
					ExpectedVersion: args.ExpectedVersion,
					ExpectedETag:    args.ExpectedETag,
					CommitMessage:   args.CommitMessage,
					IdempotencyKey:  args.IdempotencyKey,
				})
			}
			if err != nil {
				return toolErrorEnvelope(err)
			}
			out := map[string]any{"entry": entry}
			if len(schemaWarnings) > 0 {
				out["schemaWarnings"] = schemaWarnings
			}
			return http.StatusOK, out
		}), nil

	case "cms_upload_media":
		var args struct {
			URL            string             `json:"url"`
			DataBase64     string             `json:"dataBase64"`
			Filename       string             `json:"filename"`
			ContentType    string             `json:"contentType"`
			Alt            string             `json:"alt"`
			Caption        string             `json:"caption"`
			Title          string             `json:"title"`
			Credit         string             `json:"credit"`
			FocalPoint     *domain.FocalPoint `json:"focalPoint"`
			IsEphemeral    bool               `json:"isEphemeral"`
			ExpiresAt      *time.Time         `json:"expiresAt"`
			IdempotencyKey string             `json:"idempotencyKey"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		if err := checkScope(key, auth.ScopeMediaWrite); err != nil {
			return toolDomainError(err), nil
		}
		hasURL := strings.TrimSpace(args.URL) != ""
		hasBase64 := strings.TrimSpace(args.DataBase64) != ""
		if hasURL == hasBase64 {
			return toolDomainError(domain.ErrBadRequest("invalid_arguments", "provide exactly one of url or dataBase64")), nil
		}
		return s.runIdempotentTool(ctx, siteSlug, actor, args.IdempotencyKey, name, rawArgs, false, func(execCtx context.Context) (int, any) {
			if err := s.checkWriteAllowed(execCtx, key, true); err != nil {
				return toolErrorEnvelope(err)
			}

			if hasBase64 {
				rawBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(args.DataBase64))
				if err != nil {
					return toolErrorEnvelope(domain.ErrBadRequest("invalid_base64", fmt.Sprintf("invalid base64 payload: %v", err)))
				}
				res, err := s.engine.UploadMedia(execCtx, siteSlug, actor, core.UploadMediaInput{
					Data:                rawBytes,
					Filename:            args.Filename,
					DeclaredContentType: args.ContentType,
					DefaultAlt:          args.Alt,
					DefaultCaption:      args.Caption,
					DefaultTitle:        args.Title,
					Credit:              args.Credit,
					FocalPoint:          args.FocalPoint,
					IsEphemeral:         args.IsEphemeral,
					ExpiresAt:           args.ExpiresAt,
					EnforceAPIKeyQuota:  key != nil,
				})
				if err != nil {
					return toolErrorEnvelope(err)
				}
				status := http.StatusCreated
				if res.Deduplicated {
					status = http.StatusOK
				}
				return status, res
			}

			// URL sideload path (SSRF-protected and quota-enforced before persistence by engine.SideloadMediaFromURL).
			res, err := s.engine.SideloadMediaFromURL(execCtx, siteSlug, actor, core.SideloadMediaInput{
				URL:            args.URL,
				Filename:       args.Filename,
				DefaultAlt:     args.Alt,
				DefaultCaption: args.Caption,
				DefaultTitle:   args.Title,
				Credit:         args.Credit,
				FocalPoint:     args.FocalPoint,
				IsEphemeral:    args.IsEphemeral,
				ExpiresAt:      args.ExpiresAt,
			})
			if err != nil {
				return toolErrorEnvelope(err)
			}
			status := http.StatusCreated
			if res.Deduplicated {
				status = http.StatusOK
			}
			return status, res
		}), nil

	case "cms_manage_schema":
		// CRITICAL SECURITY BOUNDARY: Strictly require schema:write scope!
		if !hasSchemaWrite(key) {
			return toolDomainError(domain.ErrForbidden("insufficient_scope", "cms_manage_schema requires schema:write scope (schema_admin preset)")), nil
		}
		var args struct {
			Action                 string                       `json:"action"`
			Slug                   string                       `json:"slug"`
			Label                  *string                      `json:"label"`
			SingularName           *string                      `json:"singularName"`
			PluralName             *string                      `json:"pluralName"`
			Kind                   *string                      `json:"kind"`
			Instruction            *string                      `json:"instruction"`
			AIWritable             *bool                        `json:"aiWritable"`
			Capabilities           *schema.PostTypeCapabilities `json:"capabilities"`
			URLTemplate            *string                      `json:"urlTemplate"`
			DisplayField           *string                      `json:"displayField"`
			SlugSourceField        *string                      `json:"slugSourceField"`
			Fields                 *[]schema.FieldDefinition    `json:"fields"`
			ClearFields            []string                     `json:"clearFields"`
			ConfirmBreakingChange  bool                         `json:"confirmBreakingChange"`
			IdempotencyKey         string                       `json:"idempotencyKey"`
			IfSchemaFingerprint    string                       `json:"ifSchemaFingerprint"`
			ExactSchemaFingerprint *bool                        `json:"exactSchemaFingerprint"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		action := strings.ToLower(strings.TrimSpace(args.Action))
		switch action {
		case "create_post_type", "update_post_type", "delete_post_type":
			if err := checkPostType(key, strings.TrimSpace(args.Slug), "write"); err != nil {
				return toolDomainError(err), nil
			}
		case "create_component", "update_component", "delete_component":
			if key != nil && len(key.AllowedPostTypes) > 0 {
				if key.AllowedPostTypes["*"] != "write" {
					return toolDomainError(domain.ErrForbidden("post_type_not_allowed", "API key with restricted allowedPostTypes cannot mutate shared components")), nil
				}
			}
		default:
			return toolDomainError(domain.ErrBadRequest("invalid_action", fmt.Sprintf("unsupported schema action %q", args.Action))), nil
		}

		return s.runIdempotentTool(ctx, siteSlug, actor, args.IdempotencyKey, name, rawArgs, false, func(execCtx context.Context) (int, any) {
			var schemaWarnings []core.SchemaWarning
			fp := strings.TrimSpace(args.IfSchemaFingerprint)
			if fp == "" && args.ExactSchemaFingerprint != nil && *args.ExactSchemaFingerprint {
				return toolErrorEnvelope(domain.ErrBadRequest("missing_schema_fingerprint", "ifSchemaFingerprint is required when exactSchemaFingerprint is true"))
			}
			if fp != "" {
				// Default to strict in-transaction exact schema fingerprint enforcement on
				// cms_manage_schema so concurrent schema additions (capability gains) cannot
				// be silently overwritten; callers may explicitly pass exactSchemaFingerprint=false
				// to opt into permissive drift checks.
				exactMode := args.ExactSchemaFingerprint == nil || *args.ExactSchemaFingerprint
				if exactMode {
					execCtx = core.WithExactSchemaFingerprint(execCtx, fp)
				} else {
					var targetPT string
					if action == "update_post_type" || action == "delete_post_type" {
						targetPT = strings.TrimSpace(args.Slug)
					}
					w, err := s.engine.CheckSchemaFingerprintForPostType(execCtx, siteSlug, targetPT, fp)
					if err != nil {
						return toolErrorEnvelope(err)
					}
					schemaWarnings = w
				}
			}
			if err := s.checkWriteAllowed(execCtx, key, true); err != nil {
				return toolErrorEnvelope(err)
			}
			withWarnings := func(status int, out map[string]any) (int, any) {
				if len(schemaWarnings) > 0 {
					out["schemaWarnings"] = schemaWarnings
				}
				return status, out
			}
			switch action {
			case "create_component":
				var fields []schema.FieldDefinition
				if args.Fields != nil {
					fields = *args.Fields
				}
				label, instr := "", ""
				if args.Label != nil {
					label = *args.Label
				}
				if args.Instruction != nil {
					instr = *args.Instruction
				}
				comp, err := s.engine.CreateComponent(execCtx, siteSlug, core.CreateComponentInput{
					Slug:        args.Slug,
					Label:       label,
					Instruction: instr,
					AIWritable:  args.AIWritable,
					Fields:      fields,
				})
				if err != nil {
					return toolErrorEnvelope(err)
				}
				return withWarnings(http.StatusCreated, map[string]any{"component": comp})

			case "update_component":
				comp, err := s.engine.UpdateComponent(execCtx, siteSlug, args.Slug, core.UpdateComponentInput{
					Label:                 args.Label,
					Instruction:           args.Instruction,
					AIWritable:            args.AIWritable,
					Fields:                args.Fields,
					ClearFields:           args.ClearFields,
					ConfirmBreakingChange: args.ConfirmBreakingChange,
				})
				if err != nil {
					return toolErrorEnvelope(err)
				}
				return withWarnings(http.StatusOK, map[string]any{"component": comp})

			case "delete_component":
				if err := s.engine.DeleteComponent(execCtx, siteSlug, args.Slug); err != nil {
					return toolErrorEnvelope(err)
				}
				return withWarnings(http.StatusOK, map[string]any{"deleted": true, "slug": args.Slug})

			case "create_post_type":
				var fields []schema.FieldDefinition
				if args.Fields != nil {
					fields = *args.Fields
				}
				singular, plural, kind, instr, urlTmpl, dispField, slugSrc := "", "", "", "", "", "", ""
				if args.SingularName != nil {
					singular = *args.SingularName
				}
				if args.PluralName != nil {
					plural = *args.PluralName
				}
				if args.Kind != nil {
					kind = *args.Kind
				}
				if args.Instruction != nil {
					instr = *args.Instruction
				}
				if args.URLTemplate != nil {
					urlTmpl = *args.URLTemplate
				}
				if args.DisplayField != nil {
					dispField = *args.DisplayField
				}
				if args.SlugSourceField != nil {
					slugSrc = *args.SlugSourceField
				}
				pt, err := s.engine.CreatePostType(execCtx, siteSlug, core.CreatePostTypeInput{
					Slug:            args.Slug,
					SingularName:    singular,
					PluralName:      plural,
					Kind:            kind,
					Instruction:     instr,
					Capabilities:    args.Capabilities,
					URLTemplate:     urlTmpl,
					DisplayField:    dispField,
					SlugSourceField: slugSrc,
					Fields:          fields,
				})
				if err != nil {
					return toolErrorEnvelope(err)
				}
				return withWarnings(http.StatusCreated, map[string]any{"postType": pt})

			case "update_post_type":
				pt, drift, err := s.engine.UpdatePostType(execCtx, siteSlug, args.Slug, core.UpdatePostTypeInput{
					SingularName:          args.SingularName,
					PluralName:            args.PluralName,
					Kind:                  args.Kind,
					Instruction:           args.Instruction,
					Capabilities:          args.Capabilities,
					URLTemplate:           args.URLTemplate,
					DisplayField:          args.DisplayField,
					SlugSourceField:       args.SlugSourceField,
					Fields:                args.Fields,
					ClearFields:           args.ClearFields,
					ConfirmBreakingChange: args.ConfirmBreakingChange,
				})
				if err != nil {
					return toolErrorEnvelope(err)
				}
				return withWarnings(http.StatusOK, map[string]any{"postType": pt, "drift": drift})

			case "delete_post_type":
				if err := s.engine.DeletePostType(execCtx, siteSlug, args.Slug, args.ConfirmBreakingChange); err != nil {
					return toolErrorEnvelope(err)
				}
				return withWarnings(http.StatusOK, map[string]any{"deleted": true, "slug": args.Slug})

			default:
				return toolErrorEnvelope(domain.ErrBadRequest("invalid_action", fmt.Sprintf("unsupported schema action %q", args.Action)))
			}
		}), nil

	case "cms_manage_site":
		if !hasSiteWrite(key) {
			return toolDomainError(domain.ErrForbidden("insufficient_scope", "cms_manage_site requires site:write scope (schema_admin preset)")), nil
		}
		var args struct {
			Action                 string    `json:"action"` // get | update
			Name                   *string   `json:"name"`
			BaseURL                *string   `json:"baseUrl"`
			Timezone               *string   `json:"timezone"`
			DefaultLocale          *string   `json:"defaultLocale"`
			Locales                *[]string `json:"locales"`
			Instruction            *string   `json:"instruction"`
			ClearFields            []string  `json:"clearFields"`
			IdempotencyKey         string    `json:"idempotencyKey"`
			IfSchemaFingerprint    string    `json:"ifSchemaFingerprint"`
			ExactSchemaFingerprint *bool     `json:"exactSchemaFingerprint"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		action := strings.ToLower(strings.TrimSpace(args.Action))
		if action == "" {
			action = "get"
		}
		switch action {
		case "get":
			site, err := s.engine.GetSite(ctx, siteSlug)
			if err != nil {
				return toolDomainError(err), nil
			}
			return toolSuccess(map[string]any{"site": site}), nil
		case "update":
			if err := checkUnrestrictedSiteWriteKey(key); err != nil {
				return toolDomainError(err), nil
			}
			return s.runIdempotentTool(ctx, siteSlug, actor, args.IdempotencyKey, name, rawArgs, false, func(execCtx context.Context) (int, any) {
				var schemaWarnings []core.SchemaWarning
				fp := strings.TrimSpace(args.IfSchemaFingerprint)
				if fp == "" && args.ExactSchemaFingerprint != nil && *args.ExactSchemaFingerprint {
					return toolErrorEnvelope(domain.ErrBadRequest("missing_schema_fingerprint", "ifSchemaFingerprint is required when exactSchemaFingerprint is true"))
				}
				if fp != "" {
					if args.ExactSchemaFingerprint == nil || *args.ExactSchemaFingerprint {
						execCtx = core.WithExactSchemaFingerprint(execCtx, fp)
					} else {
						w, err := s.engine.CheckSchemaFingerprintForPostType(execCtx, siteSlug, "", fp)
						if err != nil {
							return toolErrorEnvelope(err)
						}
						schemaWarnings = w
					}
				}
				if err := s.checkWriteAllowed(execCtx, key, true); err != nil {
					return toolErrorEnvelope(err)
				}
				site, err := s.engine.UpdateSite(execCtx, siteSlug, core.UpdateSiteInput{
					Name:          args.Name,
					BaseURL:       args.BaseURL,
					Timezone:      args.Timezone,
					DefaultLocale: args.DefaultLocale,
					Locales:       args.Locales,
					Instruction:   args.Instruction,
					ClearFields:   args.ClearFields,
				})
				if err != nil {
					return toolErrorEnvelope(err)
				}
				out := map[string]any{"site": site}
				if len(schemaWarnings) > 0 {
					out["schemaWarnings"] = schemaWarnings
				}
				return http.StatusOK, out
			}), nil
		default:
			return toolDomainError(domain.ErrBadRequest("invalid_action", fmt.Sprintf("unsupported site action %q (allowed: get, update)", args.Action))), nil
		}

	case "cms_manage_visibility":
		if !hasSiteWrite(key) {
			return toolDomainError(domain.ErrForbidden("insufficient_scope", "cms_manage_visibility requires site:write scope (schema_admin preset)")), nil
		}
		var args struct {
			Action                 string                                     `json:"action"` // get | update | preview
			SEO                    *domain.SEOVisibilitySettings              `json:"seo"`
			AEO                    *domain.AEOVisibilitySettings              `json:"aeo"`
			Models                 *map[string]domain.ModelVisibilitySettings `json:"models"`
			Artifact               string                                     `json:"artifact"`
			IdempotencyKey         string                                     `json:"idempotencyKey"`
			IfSchemaFingerprint    string                                     `json:"ifSchemaFingerprint"`
			ExactSchemaFingerprint *bool                                      `json:"exactSchemaFingerprint"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		action := strings.ToLower(strings.TrimSpace(args.Action))
		if action == "" {
			action = "get"
		}
		switch action {
		case "get":
			view, err := s.engine.GetSiteVisibility(ctx, siteSlug)
			if err != nil {
				return toolDomainError(err), nil
			}
			return toolSuccess(view), nil
		case "preview":
			if strings.TrimSpace(args.Artifact) == "" {
				return toolDomainError(domain.ErrBadRequest("missing_artifact", "artifact is required for preview (robots.txt, sitemap.xml, rss.xml, llms.txt, llms-full.txt)")), nil
			}
			if err := checkUnrestrictedSiteWriteKey(key); err != nil {
				return toolDomainError(err), nil
			}
			res, err := s.engine.PreviewVisibilityArtifact(ctx, siteSlug, args.Artifact)
			if err != nil {
				return toolDomainError(err), nil
			}
			return toolSuccess(res), nil
		case "update":
			if err := checkUnrestrictedSiteWriteKey(key); err != nil {
				return toolDomainError(err), nil
			}
			return s.runIdempotentTool(ctx, siteSlug, actor, args.IdempotencyKey, name, rawArgs, false, func(execCtx context.Context) (int, any) {
				var schemaWarnings []core.SchemaWarning
				fp := strings.TrimSpace(args.IfSchemaFingerprint)
				if fp == "" && args.ExactSchemaFingerprint != nil && *args.ExactSchemaFingerprint {
					return toolErrorEnvelope(domain.ErrBadRequest("missing_schema_fingerprint", "ifSchemaFingerprint is required when exactSchemaFingerprint is true"))
				}
				if fp != "" {
					if args.ExactSchemaFingerprint == nil || *args.ExactSchemaFingerprint {
						execCtx = core.WithExactSchemaFingerprint(execCtx, fp)
					} else {
						w, err := s.engine.CheckSchemaFingerprintForPostType(execCtx, siteSlug, "", fp)
						if err != nil {
							return toolErrorEnvelope(err)
						}
						schemaWarnings = w
					}
				}
				if err := s.checkWriteAllowed(execCtx, key, true); err != nil {
					return toolErrorEnvelope(err)
				}
				view, err := s.engine.UpdateSiteVisibility(execCtx, siteSlug, actor, core.UpdateSiteVisibilityInput{
					SEO:    args.SEO,
					AEO:    args.AEO,
					Models: args.Models,
				})
				if err != nil {
					return toolErrorEnvelope(err)
				}
				if len(schemaWarnings) > 0 {
					return http.StatusOK, map[string]any{
						"visibility":     view,
						"schemaWarnings": schemaWarnings,
					}
				}
				return http.StatusOK, view
			}), nil
		default:
			return toolDomainError(domain.ErrBadRequest("invalid_action", fmt.Sprintf("unsupported visibility action %q (allowed: get, update, preview)", args.Action))), nil
		}

	case "cms_manage_redirects":
		if !hasSiteWrite(key) {
			return toolDomainError(domain.ErrForbidden("insufficient_scope", "cms_manage_redirects requires site:write scope (schema_admin preset)")), nil
		}
		var args struct {
			Action         string `json:"action"` // list | create | delete
			ID             string `json:"id"`
			FromPath       string `json:"fromPath"`
			ToPath         string `json:"toPath"`
			StatusCode     int    `json:"statusCode"`
			IdempotencyKey string `json:"idempotencyKey"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		action := strings.ToLower(strings.TrimSpace(args.Action))
		if action == "" {
			action = "list"
		}
		if err := checkUnrestrictedSiteWriteKey(key); err != nil {
			return toolDomainError(err), nil
		}
		switch action {
		case "list":
			redirects, err := s.engine.ListRedirects(ctx, siteSlug)
			if err != nil {
				return toolDomainError(err), nil
			}
			return toolSuccess(map[string]any{"redirects": redirects}), nil
		case "create":
			return s.runIdempotentTool(ctx, siteSlug, actor, args.IdempotencyKey, name, rawArgs, false, func(execCtx context.Context) (int, any) {
				if err := s.checkWriteAllowed(execCtx, key, true); err != nil {
					return toolErrorEnvelope(err)
				}
				red, err := s.engine.CreateRedirect(execCtx, siteSlug, actor, core.UpsertRedirectInput{
					FromPath:   args.FromPath,
					ToPath:     args.ToPath,
					StatusCode: args.StatusCode,
				})
				if err != nil {
					return toolErrorEnvelope(err)
				}
				return http.StatusCreated, map[string]any{"redirect": red}
			}), nil
		case "delete":
			return s.runIdempotentTool(ctx, siteSlug, actor, args.IdempotencyKey, name, rawArgs, false, func(execCtx context.Context) (int, any) {
				if err := s.checkWriteAllowed(execCtx, key, true); err != nil {
					return toolErrorEnvelope(err)
				}
				if err := s.engine.DeleteRedirect(execCtx, siteSlug, args.ID, actor); err != nil {
					return toolErrorEnvelope(err)
				}
				return http.StatusOK, map[string]any{"deleted": true, "id": args.ID}
			}), nil
		default:
			return toolDomainError(domain.ErrBadRequest("invalid_action", fmt.Sprintf("unsupported redirects action %q (allowed: list, create, delete)", args.Action))), nil
		}

	case "cms_manage_forms":
		if !hasFormsWrite(key) {
			return toolDomainError(domain.ErrForbidden("insufficient_scope", "cms_manage_forms requires forms:write scope (schema_admin preset)")), nil
		}
		var args struct {
			Action             string                    `json:"action"` // list | get | create | update | delete | list_submissions
			Slug               string                    `json:"slug"`
			NewSlug            string                    `json:"newSlug"`
			ID                 string                    `json:"id"`
			Name               string                    `json:"name"`
			Description        *string                   `json:"description"`
			Status             string                    `json:"status"`
			Fields             *[]domain.FormField       `json:"fields"`
			Settings           *domain.FormSettingsPatch `json:"settings"`
			CaptchaSecret      *string                   `json:"captchaSecret"`
			ClearCaptchaSecret bool                      `json:"clearCaptchaSecret"`
			ExpectedVersion    *int64                    `json:"expectedVersion"`
			Query              string                    `json:"query"`
			Limit              int                       `json:"limit"`
			Cursor             string                    `json:"cursor"`
			IdempotencyKey     string                    `json:"idempotencyKey"`
		}
		if err := decodeStrictArgs(rawArgs, &args); err != nil {
			return toolDomainError(err), nil
		}
		if err := checkUnrestrictedSiteWriteKey(key); err != nil {
			return toolDomainError(err), nil
		}
		action := strings.ToLower(strings.TrimSpace(args.Action))
		if action == "" {
			action = "list"
		}
		target := strings.TrimSpace(args.ID)
		if target == "" {
			target = strings.TrimSpace(args.Slug)
		}
		switch action {
		case "list":
			forms, err := s.engine.ListForms(ctx, siteSlug)
			if err != nil {
				return toolDomainError(err), nil
			}
			return toolSuccess(map[string]any{"forms": forms}), nil
		case "get":
			form, err := s.engine.GetForm(ctx, siteSlug, target)
			if err != nil {
				return toolDomainError(err), nil
			}
			return toolSuccess(map[string]any{"form": form}), nil
		case "create":
			return s.runIdempotentTool(ctx, siteSlug, actor, args.IdempotencyKey, name, rawArgs, false, func(execCtx context.Context) (int, any) {
				if err := s.checkWriteAllowed(execCtx, key, true); err != nil {
					return toolErrorEnvelope(err)
				}
				in := core.CreateFormInput{
					Slug:   args.Slug,
					Name:   args.Name,
					Status: args.Status,
				}
				if args.Description != nil {
					in.Description = *args.Description
				}
				if args.Fields != nil {
					in.Fields = *args.Fields
				}
				if args.Settings != nil {
					in.Settings = args.Settings.ApplyTo(domain.FormSettings{})
				}
				if args.CaptchaSecret != nil {
					in.CaptchaSecret = *args.CaptchaSecret
				}
				form, err := s.engine.CreateForm(execCtx, siteSlug, actor, in)
				if err != nil {
					return toolErrorEnvelope(err)
				}
				return http.StatusCreated, map[string]any{"form": form}
			}), nil
		case "update":
			return s.runIdempotentTool(ctx, siteSlug, actor, args.IdempotencyKey, name, rawArgs, false, func(execCtx context.Context) (int, any) {
				if err := s.checkWriteAllowed(execCtx, key, true); err != nil {
					return toolErrorEnvelope(err)
				}
				in := core.UpdateFormInput{
					Description:        args.Description,
					Fields:             args.Fields,
					Settings:           args.Settings,
					CaptchaSecret:      args.CaptchaSecret,
					ClearCaptchaSecret: args.ClearCaptchaSecret,
					ExpectedVersion:    args.ExpectedVersion,
				}
				if strings.TrimSpace(args.NewSlug) != "" {
					v := args.NewSlug
					in.Slug = &v
				}
				if strings.TrimSpace(args.Name) != "" {
					v := args.Name
					in.Name = &v
				}
				if strings.TrimSpace(args.Status) != "" {
					v := args.Status
					in.Status = &v
				}
				form, err := s.engine.UpdateForm(execCtx, siteSlug, target, actor, in)
				if err != nil {
					return toolErrorEnvelope(err)
				}
				return http.StatusOK, map[string]any{"form": form}
			}), nil
		case "delete":
			return s.runIdempotentTool(ctx, siteSlug, actor, args.IdempotencyKey, name, rawArgs, false, func(execCtx context.Context) (int, any) {
				if err := s.checkWriteAllowed(execCtx, key, true); err != nil {
					return toolErrorEnvelope(err)
				}
				if err := s.engine.DeleteForm(execCtx, siteSlug, target, actor); err != nil {
					return toolErrorEnvelope(err)
				}
				return http.StatusOK, map[string]any{"deleted": true, "id": target}
			}), nil
		case "list_submissions":
			if key != nil && !auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeFormSubmissionsRead) {
				return toolDomainError(domain.ErrForbidden("insufficient_scope", "list_submissions requires form_submissions:read scope")), nil
			}
			res, err := s.engine.ListFormSubmissions(ctx, siteSlug, target, core.FormSubmissionsFilter{
				Status: args.Status,
				Query:  args.Query,
				Limit:  args.Limit,
				Cursor: args.Cursor,
			})
			if err != nil {
				return toolDomainError(err), nil
			}
			return toolSuccess(res), nil
		default:
			return toolDomainError(domain.ErrBadRequest("invalid_action", fmt.Sprintf("unsupported forms action %q (allowed: list, get, create, update, delete, list_submissions)", args.Action))), nil
		}

	default:
		return nil, &rpcError{
			Code:    -32601,
			Message: fmt.Sprintf("unknown tool %q", name),
		}
	}
}

func setMCPCORSHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Mcp-Protocol-Version, Mcp-Session-Id, X-OvertCMS-Site, X-OvertCMS-Bridge-Token")
	w.Header().Set("Access-Control-Expose-Headers", "WWW-Authenticate, Mcp-Protocol-Version, Mcp-Session-Id")
}

func buildToolCatalog(key *domain.APIKey) []toolDefinition {
	roAnn := func(title string) *toolAnnotations {
		return &toolAnnotations{Title: title, ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false}
	}
	rwAnn := func(title string, destructive, idempotent, openWorld bool) *toolAnnotations {
		return &toolAnnotations{Title: title, ReadOnlyHint: false, DestructiveHint: destructive, IdempotentHint: idempotent, OpenWorldHint: openWorld}
	}

	tools := []toolDefinition{
		{
			Name:        "cms_get_context",
			Title:       "Get CMS Site Context & Schema Overview",
			Description: "Return site metadata, editorial instruction, active schemaVersion/schemaFingerprint, accessible post types, and reusable components.",
			Annotations: roAnn("Get CMS Site Context & Schema Overview"),
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:        "cms_get_post_type_schema",
			Title:       "Get Collection Schema & Field Rules",
			Description: "Return the full field schema, instructions, constraints, reference search endpoints, and referenced components for one post type.",
			Annotations: roAnn("Get Collection Schema & Field Rules"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"postType": map[string]any{"type": "string", "description": "Post type slug"},
				},
				"required": []string{"postType"},
			},
		},
		{
			Name:        "cms_search_reference_options",
			Title:       "Search Relation Field Options",
			Description: "Search eligible target entries for a reference field with accent/case-folded matching and cursor pagination.",
			Annotations: roAnn("Search Relation Field Options"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"postType": map[string]any{"type": "string"},
					"fieldKey": map[string]any{"type": "string"},
					"query":    map[string]any{"type": "string"},
					"target":   map[string]any{"type": "string"},
					"limit":    map[string]any{"type": "integer"},
					"cursor":   map[string]any{"type": "string"},
				},
				"required": []string{"postType", "fieldKey"},
			},
		},
		{
			Name:        "cms_query_entries",
			Title:       "Query & Filter Content Entries",
			Description: "List and filter entries for a post type using cursor pagination.",
			Annotations: roAnn("Query & Filter Content Entries"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"postType":       map[string]any{"type": "string"},
					"statuses":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"includeTrashed": map[string]any{"type": "boolean"},
					"locale":         map[string]any{"type": "string"},
					"query":          map[string]any{"type": "string"},
					"filters":        map[string]any{"type": "object"},
					"sort":           map[string]any{"type": "string"},
					"limit":          map[string]any{"type": "integer"},
					"cursor":         map[string]any{"type": "string"},
				},
				"required": []string{"postType"},
			},
		},
		{
			Name:        "cms_get_entry",
			Title:       "Get Entry or Version Diff",
			Description: "Fetch a single entry by ID or slug, or diff two historical versions when diffFromVersion and diffToVersion are provided.",
			Annotations: roAnn("Get Entry or Version Diff"),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"postType":        map[string]any{"type": "string"},
					"idOrSlug":        map[string]any{"type": "string"},
					"locale":          map[string]any{"type": "string"},
					"diffFromVersion": map[string]any{"type": "integer", "minimum": 1},
					"diffToVersion":   map[string]any{"type": "integer", "minimum": 1},
					"includeValues":   map[string]any{"type": "boolean"},
				},
				"required": []string{"postType", "idOrSlug"},
			},
		},
		{
			Name:        "cms_create_entry",
			Title:       "Create Draft, Published, or Scheduled Entry",
			Description: "Create a new entry (draft, published, or scheduled) or validate with dryRun=true.",
			Annotations: rwAnn("Create Draft, Published, or Scheduled Entry", false, false, true),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"postType":            map[string]any{"type": "string"},
					"locale":              map[string]any{"type": "string"},
					"translationGroupId":  map[string]any{"type": "string"},
					"status":              map[string]any{"type": "string", "enum": []string{"draft", "published", "scheduled"}},
					"slug":                map[string]any{"type": "string"},
					"data":                map[string]any{"type": "object"},
					"scheduledAt":         map[string]any{"type": "string", "format": "date-time"},
					"unpublishAt":         map[string]any{"type": "string", "format": "date-time"},
					"commitMessage":       map[string]any{"type": "string"},
					"dryRun":              map[string]any{"type": "boolean"},
					"idempotencyKey":      map[string]any{"type": "string"},
					"ifSchemaFingerprint": map[string]any{"type": "string"},
				},
				"required": []string{"postType", "data"},
			},
		},
		{
			Name:        "cms_update_entry",
			Title:       "Update Entry Fields or Rich HTML Patches",
			Description: "Partially update an entry with optimistic locking (expectedVersion), clearFields, and surgical rich_html bodyPatches.",
			Annotations: rwAnn("Update Entry Fields or Rich HTML Patches", true, true, true),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"postType":            map[string]any{"type": "string"},
					"idOrSlug":            map[string]any{"type": "string"},
					"locale":              map[string]any{"type": "string"},
					"expectedVersion":     map[string]any{"type": "integer"},
					"expectedEtag":        map[string]any{"type": "string"},
					"slug":                map[string]any{"type": "string"},
					"data":                map[string]any{"type": "object"},
					"clearFields":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"bodyPatches":         map[string]any{"type": "object"},
					"nullClears":          map[string]any{"type": "boolean"},
					"unpublishAt":         map[string]any{"type": "string", "format": "date-time"},
					"clearUnpublishAt":    map[string]any{"type": "boolean"},
					"commitMessage":       map[string]any{"type": "string"},
					"idempotencyKey":      map[string]any{"type": "string"},
					"ifSchemaFingerprint": map[string]any{"type": "string"},
				},
				"required": []string{"postType", "idOrSlug"},
			},
		},
		{
			Name:        "cms_batch_entries",
			Title:       "Batch Create, Update, or Transition Entries",
			Description: "Execute up to 50 create/update/publish/schedule/unpublish/archive/trash operations on one post type.",
			Annotations: rwAnn("Batch Create, Update, or Transition Entries", true, false, true),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"postType":            map[string]any{"type": "string"},
					"items":               map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"idempotencyKey":      map[string]any{"type": "string"},
					"ifSchemaFingerprint": map[string]any{"type": "string"},
				},
				"required": []string{"postType", "items"},
			},
		},
		{
			Name:        "cms_transition_entry",
			Title:       "Publish, Schedule, Unpublish, Archive, or Trash Entry",
			Description: "Transition an entry lifecycle state: publish, schedule, unpublish, archive, trash, or restore.",
			Annotations: rwAnn("Publish, Schedule, Unpublish, Archive, or Trash Entry", true, false, true),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"postType":            map[string]any{"type": "string"},
					"idOrSlug":            map[string]any{"type": "string"},
					"locale":              map[string]any{"type": "string"},
					"action":              map[string]any{"type": "string", "enum": []string{"publish", "schedule", "unpublish", "archive", "trash", "restore"}},
					"expectedVersion":     map[string]any{"type": "integer"},
					"expectedEtag":        map[string]any{"type": "string"},
					"scheduledAt":         map[string]any{"type": "string", "format": "date-time"},
					"unpublishAt":         map[string]any{"type": "string", "format": "date-time"},
					"confirmUnpublish":    map[string]any{"type": "boolean"},
					"commitMessage":       map[string]any{"type": "string"},
					"idempotencyKey":      map[string]any{"type": "string"},
					"ifSchemaFingerprint": map[string]any{"type": "string"},
				},
				"required": []string{"postType", "idOrSlug", "action"},
			},
		},
		{
			Name:        "cms_upload_media",
			Title:       "Upload Media Asset",
			Description: "Upload a media asset by SSRF-safe URL sideload (url) or direct base64 bytes (dataBase64).",
			Annotations: rwAnn("Upload Media Asset", false, false, true),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"url":            map[string]any{"type": "string"},
					"dataBase64":     map[string]any{"type": "string"},
					"filename":       map[string]any{"type": "string"},
					"contentType":    map[string]any{"type": "string"},
					"alt":            map[string]any{"type": "string"},
					"caption":        map[string]any{"type": "string"},
					"title":          map[string]any{"type": "string"},
					"credit":         map[string]any{"type": "string"},
					"focalPoint":     map[string]any{"type": "object", "properties": map[string]any{"x": map[string]any{"type": "number"}, "y": map[string]any{"type": "number"}}},
					"isEphemeral":    map[string]any{"type": "boolean"},
					"expiresAt":      map[string]any{"type": "string", "format": "date-time"},
					"idempotencyKey": map[string]any{"type": "string"},
				},
			},
		},
	}

	// CRITICAL SECURITY REQUIREMENT: Hide cms_manage_schema unless caller has schema:write!
	if hasSchemaWrite(key) {
		tools = append(tools, toolDefinition{
			Name:        "cms_manage_schema",
			Title:       "Create, Update, or Delete Collections & Components",
			Description: "Create, update, or delete reusable components and post types (requires schema:write scope).",
			Annotations: rwAnn("Create, Update, or Delete Collections & Components", true, false, true),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{
						"type": "string",
						"enum": []string{
							"create_component", "update_component", "delete_component",
							"create_post_type", "update_post_type", "delete_post_type",
						},
					},
					"slug":                  map[string]any{"type": "string"},
					"label":                 map[string]any{"type": "string"},
					"singularName":          map[string]any{"type": "string"},
					"pluralName":            map[string]any{"type": "string"},
					"kind":                  map[string]any{"type": "string", "enum": []string{"collection", "singleton"}},
					"instruction":           map[string]any{"type": "string"},
					"aiWritable":            map[string]any{"type": "boolean"},
					"capabilities":          map[string]any{"type": "object"},
					"urlTemplate":           map[string]any{"type": "string"},
					"displayField":          map[string]any{"type": "string"},
					"slugSourceField":       map[string]any{"type": "string"},
					"fields":                map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"clearFields":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"confirmBreakingChange": map[string]any{"type": "boolean"},
					"idempotencyKey":        map[string]any{"type": "string"},
					"ifSchemaFingerprint":   map[string]any{"type": "string"},
				},
				"required": []string{"action", "slug"},
			},
		})
	}

	// CRITICAL SECURITY REQUIREMENT: Hide site/visibility/redirect management tools unless caller has site:write!
	if hasSiteWrite(key) {
		tools = append(tools,
			toolDefinition{
				Name:        "cms_manage_site",
				Title:       "Read or Update Site Settings & Locales",
				Description: "Read or update site settings including name, baseUrl, timezone, locales, defaultLocale, and editorial AI instruction (requires site:write scope; security control-plane fields are excluded).",
				Annotations: rwAnn("Read or Update Site Settings & Locales", true, true, true),
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"action":              map[string]any{"type": "string", "enum": []string{"get", "update"}},
						"name":                map[string]any{"type": "string"},
						"baseUrl":             map[string]any{"type": "string"},
						"timezone":            map[string]any{"type": "string"},
						"defaultLocale":       map[string]any{"type": "string"},
						"locales":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"instruction":         map[string]any{"type": "string"},
						"clearFields":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"idempotencyKey":      map[string]any{"type": "string"},
						"ifSchemaFingerprint": map[string]any{"type": "string"},
					},
					"required": []string{"action"},
				},
			},
			toolDefinition{
				Name:        "cms_manage_visibility",
				Title:       "Manage SEO & AEO Visibility",
				Description: "Read, update, or preview site technical SEO & AEO visibility settings (robots.txt, sitemap.xml, RSS, llms.txt, llms-full.txt, AI crawlers, OG/logo media asset IDs, JSON-LD identity, and per-model rules; requires site:write scope).",
				Annotations: rwAnn("Manage SEO & AEO Visibility", true, true, true),
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"action":              map[string]any{"type": "string", "enum": []string{"get", "update", "preview"}},
						"seo":                 map[string]any{"type": "object"},
						"aeo":                 map[string]any{"type": "object"},
						"models":              map[string]any{"type": "object"},
						"artifact":            map[string]any{"type": "string", "enum": []string{"robots.txt", "sitemap.xml", "rss.xml", "llms.txt", "llms-full.txt"}},
						"idempotencyKey":      map[string]any{"type": "string"},
						"ifSchemaFingerprint": map[string]any{"type": "string"},
					},
					"required": []string{"action"},
				},
			},
			toolDefinition{
				Name:        "cms_manage_redirects",
				Title:       "Manage HTTP Redirect Rules",
				Description: "List, create/upsert, or delete site HTTP redirect rules (301, 302, 307, 308; requires site:write scope).",
				Annotations: rwAnn("Manage HTTP Redirect Rules", true, true, true),
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"action":         map[string]any{"type": "string", "enum": []string{"list", "create", "delete"}},
						"id":             map[string]any{"type": "string"},
						"fromPath":       map[string]any{"type": "string"},
						"toPath":         map[string]any{"type": "string"},
						"statusCode":     map[string]any{"type": "integer", "enum": []int{301, 302, 307, 308}},
						"idempotencyKey": map[string]any{"type": "string"},
					},
					"required": []string{"action"},
				},
			},
		)
	}

	if hasFormsWrite(key) {
		tools = append(tools,
			toolDefinition{
				Name:        "cms_manage_forms",
				Title:       "Manage Headless Forms",
				Description: "List, inspect, create, update, or delete headless form endpoints (POST /delivery/v1/forms/{slug}/submissions) and read stored submissions (requires forms:write scope).",
				Annotations: rwAnn("Manage Headless Forms", true, true, true),
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"action":             map[string]any{"type": "string", "enum": []string{"list", "get", "create", "update", "delete", "list_submissions"}},
						"slug":               map[string]any{"type": "string", "description": "Form ID slug (e.g. contact, waitlist, rsvp)."},
						"newSlug":            map[string]any{"type": "string", "description": "Optional new slug when renaming a form on update."},
						"id":                 map[string]any{"type": "string"},
						"name":               map[string]any{"type": "string"},
						"description":        map[string]any{"type": "string"},
						"status":             map[string]any{"type": "string", "enum": []string{"active", "paused", "closed", "new", "read", "spam", "archived"}},
						"fields":             map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"settings":           map[string]any{"type": "object", "description": "Partial settings patch on update; unspecified settings are preserved."},
						"captchaSecret":      map[string]any{"type": "string"},
						"clearCaptchaSecret": map[string]any{"type": "boolean"},
						"expectedVersion":    map[string]any{"type": "integer"},
						"query":              map[string]any{"type": "string"},
						"limit":              map[string]any{"type": "integer"},
						"cursor":             map[string]any{"type": "string"},
						"idempotencyKey":     map[string]any{"type": "string"},
					},
					"required": []string{"action"},
				},
			},
		)
	}

	return tools
}

func hasFormsWrite(key *domain.APIKey) bool {
	if key == nil {
		return true
	}
	return auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeFormsWrite)
}
