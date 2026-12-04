package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

type coreCtxKey string

const (
	requestMetaCtxKey coreCtxKey = "request_meta"
	actorCtxKey       coreCtxKey = "actor"
	apiKeyCtxKey      coreCtxKey = "api_key"
)

// RequestMeta holds request-scoped audit metadata propagated from HTTP middleware.
type RequestMeta struct {
	IPAddress      string
	UserAgent      string
	IdempotencyKey string
}

// WithRequestMeta attaches request metadata (IP, User-Agent, Idempotency-Key) to ctx for audit logging.
func WithRequestMeta(ctx context.Context, meta RequestMeta) context.Context {
	return context.WithValue(ctx, requestMetaCtxKey, meta)
}

// RequestMetaFromContext extracts RequestMeta from ctx if present.
func RequestMetaFromContext(ctx context.Context) RequestMeta {
	if m, ok := ctx.Value(requestMetaCtxKey).(RequestMeta); ok {
		return m
	}
	return RequestMeta{}
}

// WithActor attaches the authenticated Actor to ctx so schema/site services can record accurate audit entries.
func WithActor(ctx context.Context, actor domain.Actor) context.Context {
	return context.WithValue(ctx, actorCtxKey, actor)
}

// ActorFromContext extracts an Actor from ctx, defaulting to a system actor when unset.
func ActorFromContext(ctx context.Context) domain.Actor {
	if a, ok := ctx.Value(actorCtxKey).(domain.Actor); ok && a.ID != "" {
		return a
	}
	return domain.Actor{
		Kind: domain.ActorKindSystem,
		ID:   "system",
		Name: "System",
	}
}

func actorFromContextExplicit(ctx context.Context) (domain.Actor, bool) {
	if a, ok := ctx.Value(actorCtxKey).(domain.Actor); ok && a.ID != "" {
		return a, true
	}
	return domain.Actor{}, false
}

// WithAPIKey attaches the authenticated APIKey to ctx so core services (such as inline media sideloading)
// can enforce per-key quotas.
func WithAPIKey(ctx context.Context, key *domain.APIKey) context.Context {
	if key == nil {
		return ctx
	}
	return context.WithValue(ctx, apiKeyCtxKey, key)
}

// APIKeyFromContext extracts the authenticated APIKey from ctx, or nil if absent.
func APIKeyFromContext(ctx context.Context) *domain.APIKey {
	if k, ok := ctx.Value(apiKeyCtxKey).(*domain.APIKey); ok {
		return k
	}
	return nil
}

// AuditEvent is the input struct for Engine.RecordAudit.
type AuditEvent struct {
	OrganizationID string
	SiteID         string
	Actor          domain.Actor
	Action         string
	ResourceType   string
	ResourceID     string
	DiffSummary    any
	IPAddress      string
	UserAgent      string
	IdempotencyKey string
}

// buildAuditLog constructs an immutable domain.AuditLog ready for atomic persistence
// inside a store transaction. Returns nil only when ev.OrganizationID is empty.
func (e *Engine) buildAuditLog(ctx context.Context, ev AuditEvent) *domain.AuditLog {
	orgID := strings.TrimSpace(ev.OrganizationID)
	if orgID == "" {
		return nil
	}
	actor := ev.Actor
	if actor.ID == "" {
		actor = ActorFromContext(ctx)
	}
	if actor.Kind == "" {
		actor.Kind = domain.ActorKindSystem
	}

	meta := RequestMetaFromContext(ctx)
	ip := ev.IPAddress
	if ip == "" {
		ip = meta.IPAddress
	}
	ua := ev.UserAgent
	if ua == "" {
		ua = meta.UserAgent
	}
	idem := ev.IdempotencyKey
	if idem == "" {
		idem = meta.IdempotencyKey
	}

	diffRaw := json.RawMessage("{}")
	if ev.DiffSummary != nil {
		if raw, ok := ev.DiffSummary.(json.RawMessage); ok && len(raw) > 0 {
			diffRaw = raw
		} else if b, err := json.Marshal(ev.DiffSummary); err == nil {
			diffRaw = b
		}
	}

	return &domain.AuditLog{
		ID:             domain.NewID(),
		OrganizationID: orgID,
		SiteID:         ev.SiteID,
		ActorKind:      actor.Kind,
		ActorID:        actor.ID,
		ActorName:      actor.Name,
		Action:         ev.Action,
		ResourceType:   ev.ResourceType,
		ResourceID:     ev.ResourceID,
		DiffSummary:    diffRaw,
		IPAddress:      ip,
		UserAgent:      ua,
		IdempotencyKey: idem,
		CreatedAt:      e.now(),
	}
}

// RecordAudit writes an immutable row to audit_logs.
// Persistence errors are logged rather than aborting an already-committed operation,
// while still persisting synchronously so audit queries immediately observe the event.
func (e *Engine) RecordAudit(ctx context.Context, ev AuditEvent) {
	if e.store == nil || e.store.AuditLogs() == nil {
		return
	}

	// Detach from client request cancellation so committed mutations never lose audit records
	// if a client disconnects immediately after commit.
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()

	orgID := strings.TrimSpace(ev.OrganizationID)
	if orgID == "" {
		if org, err := e.store.Organizations().GetBySlug(auditCtx, DefaultOrgSlug); err == nil && org != nil {
			orgID = org.ID
		} else if org, err := e.ensureDefaultOrg(auditCtx); err == nil && org != nil {
			orgID = org.ID
		}
	}
	if orgID == "" {
		e.logger.Error("skipping audit log write: unable to resolve organization_id",
			slog.String("action", ev.Action),
			slog.String("resourceType", ev.ResourceType),
			slog.String("resourceId", ev.ResourceID),
		)
		return
	}
	ev.OrganizationID = orgID
	rec := e.buildAuditLog(ctx, ev)
	if rec == nil {
		return
	}

	if err := e.store.AuditLogs().Create(auditCtx, rec); err != nil {
		e.logger.Warn("failed to record audit log",
			slog.String("action", ev.Action),
			slog.Any("error", err),
		)
	}
}

// ListAuditLogsInput configures cursor-paginated audit log queries.
type ListAuditLogsInput struct {
	SiteID       string
	Action       string
	ActorID      string
	ResourceType string
	ResourceID   string
	Limit        int
	Cursor       string
}

// ListAuditLogsResult returns a page of immutable audit log entries.
type ListAuditLogsResult struct {
	Logs       []domain.AuditLog `json:"logs"`
	NextCursor string            `json:"nextCursor,omitempty"`
	HasMore    bool              `json:"hasMore"`
}

// ListAuditLogs returns cursor-paginated immutable audit logs for the default organization.
func (e *Engine) ListAuditLogs(ctx context.Context, input ListAuditLogsInput) (*ListAuditLogsResult, error) {
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, domain.ErrInternal("failed to load organization", err)
	}

	var cur *store.AuditCursor
	if strings.TrimSpace(input.Cursor) != "" {
		parsed, err := store.DecodeAuditCursor(strings.TrimSpace(input.Cursor))
		if err != nil {
			return nil, domain.ErrBadRequest("invalid_cursor", fmt.Sprintf("invalid audit cursor: %v", err))
		}
		cur = parsed
	}

	limit := input.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	res, err := e.store.AuditLogs().List(ctx, store.AuditLogListQuery{
		OrganizationID: org.ID,
		SiteID:         strings.TrimSpace(input.SiteID),
		Action:         strings.TrimSpace(input.Action),
		ActorID:        strings.TrimSpace(input.ActorID),
		ResourceType:   strings.TrimSpace(input.ResourceType),
		ResourceID:     strings.TrimSpace(input.ResourceID),
		Limit:          limit,
		Cursor:         cur,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalidCursor) {
			return nil, domain.ErrBadRequest("invalid_cursor", err.Error())
		}
		return nil, domain.ErrInternal("failed to list audit logs", err)
	}
	return &ListAuditLogsResult{
		Logs:       res.Logs,
		NextCursor: res.NextCursor,
		HasMore:    res.HasMore,
	}, nil
}

// ExportAuditLogsNDJSON streams matching audit log entries as newline-delimited JSON (NDJSON).
func (e *Engine) ExportAuditLogsNDJSON(ctx context.Context, w io.Writer, input ListAuditLogsInput) error {
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return domain.ErrInternal("failed to load organization", err)
	}

	var cursor *store.AuditCursor
	const pageSize = 200
	const maxPages = 500 // explicit stopping condition (100,000 events cap per stream)

	truncated := false
	for page := 0; page < maxPages; page++ {
		res, err := e.store.AuditLogs().List(ctx, store.AuditLogListQuery{
			OrganizationID: org.ID,
			SiteID:         strings.TrimSpace(input.SiteID),
			Action:         strings.TrimSpace(input.Action),
			ActorID:        strings.TrimSpace(input.ActorID),
			ResourceType:   strings.TrimSpace(input.ResourceType),
			ResourceID:     strings.TrimSpace(input.ResourceID),
			Limit:          pageSize,
			Cursor:         cursor,
		})
		if err != nil {
			return domain.ErrInternal("failed to export audit logs", err)
		}
		for _, rec := range res.Logs {
			line, err := json.Marshal(rec)
			if err != nil {
				return domain.ErrInternal("failed to marshal audit log", err)
			}
			if _, err := w.Write(append(line, '\n')); err != nil {
				return err
			}
		}
		if !res.HasMore || res.NextCursor == "" {
			return nil
		}
		if page == maxPages-1 {
			truncated = true
			break
		}
		nextCur, err := store.DecodeAuditCursor(res.NextCursor)
		if err != nil {
			return domain.ErrInternal("failed to decode next audit cursor", err)
		}
		cursor = nextCur
	}
	if truncated {
		return domain.ErrInternal("audit log export truncated at maximum page limit", nil)
	}
	return nil
}
