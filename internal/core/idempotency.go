package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

const (
	// MaxIdempotencyKeyLen is the maximum allowed length of an Idempotency-Key header.
	MaxIdempotencyKeyLen = 128
	// InProgressOperationLeaseTTL bounds how long an in_progress claim stays locked if the process crashes.
	InProgressOperationLeaseTTL = 60 * time.Second
	// DefaultOperationTTL is how long completed idempotency receipts are retained.
	DefaultOperationTTL = 24 * time.Hour
	// MaxOperationResponseBodyBytes caps the cached response body stored in operations (1 MiB).
	MaxOperationResponseBodyBytes = 1 << 20
	// operationPersistTimeout bounds post-handler persistence/cleanup of operation receipts.
	operationPersistTimeout = 5 * time.Second
	// minOperationRenewInterval prevents degenerate ticker panics in tests.
	minOperationRenewInterval = 10 * time.Millisecond

	idempotencyScopeSeparator = "\x1f"
)

var operationPreviewTokenRedactRe = regexp.MustCompile(`pv_[A-Za-z0-9_-]{8,}`)

// IdempotentPayload optionally wraps a response body alongside critical HTTP response
// headers (e.g., ETag, Cache-Control, Location, Content-Type) and empty-body semantics
// so ExecuteIdempotent persists and replays them faithfully without losing metadata.
type IdempotentPayload struct {
	Headers   map[string]string
	Body      any
	RawBody   []byte
	EmptyBody bool
}

type storedOperationEnvelope struct {
	OvertCMSOpMeta bool              `json:"__overtcms_op_meta__"`
	Headers        map[string]string `json:"headers,omitempty"`
	EmptyBody      bool              `json:"emptyBody,omitempty"`
	Body           json.RawMessage   `json:"body,omitempty"`
	RawText        string            `json:"rawText,omitempty"`
}

func cloneHeaderMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if strings.TrimSpace(k) == "" || v == "" {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func hasHeaderKeyFold(headers map[string]string, target string) bool {
	for k, v := range headers {
		if strings.EqualFold(k, target) && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

func encodeIdempotentPayload(payload any) (liveBody []byte, storedBody []byte, headers map[string]string, emptyBody bool, err error) {
	var (
		metaPayload IdempotentPayload
		isMeta      bool
	)
	switch p := payload.(type) {
	case IdempotentPayload:
		metaPayload = p
		isMeta = true
	case *IdempotentPayload:
		if p != nil {
			metaPayload = *p
			isMeta = true
		}
	}

	if !isMeta {
		raw, mErr := json.Marshal(payload)
		if mErr != nil {
			return nil, nil, nil, false, mErr
		}
		forStore := raw
		if len(forStore) > MaxOperationResponseBodyBytes {
			forStore = []byte(`{"truncated":true,"message":"idempotent response body exceeded 1 MiB cache limit"}`)
		}
		if strings.Contains(string(forStore), "pv_") {
			forStore = operationPreviewTokenRedactRe.ReplaceAll(forStore, []byte("[REDACTED_PREVIEW_TOKEN]"))
		}
		return raw, forStore, nil, false, nil
	}

	headers = cloneHeaderMap(metaPayload.Headers)
	emptyBody = metaPayload.EmptyBody
	if !emptyBody {
		switch {
		case len(metaPayload.RawBody) > 0:
			if trimmed := bytes.TrimSpace(metaPayload.RawBody); json.Valid(trimmed) {
				liveBody = append([]byte(nil), trimmed...)
			} else {
				liveBody = append([]byte(nil), metaPayload.RawBody...)
			}
		case metaPayload.Body != nil:
			raw, mErr := json.Marshal(metaPayload.Body)
			if mErr != nil {
				return nil, nil, nil, false, mErr
			}
			liveBody = raw
		default:
			emptyBody = true
		}
	}

	bodyForStore := liveBody
	redacted := false
	if !emptyBody && len(bodyForStore) > 0 && strings.Contains(string(bodyForStore), "pv_") {
		bodyForStore = operationPreviewTokenRedactRe.ReplaceAll(bodyForStore, []byte("[REDACTED_PREVIEW_TOKEN]"))
		redacted = true
	}

	storedHeaders := cloneHeaderMap(headers)
	if redacted {
		if storedHeaders == nil {
			storedHeaders = make(map[string]string, 2)
		}
		if !hasHeaderKeyFold(storedHeaders, "Cache-Control") {
			storedHeaders["Cache-Control"] = "no-store"
		}
		if !hasHeaderKeyFold(storedHeaders, "Pragma") {
			storedHeaders["Pragma"] = "no-cache"
		}
	}

	env := storedOperationEnvelope{
		OvertCMSOpMeta: true,
		Headers:        storedHeaders,
		EmptyBody:      emptyBody,
	}
	if !emptyBody && len(bodyForStore) > 0 {
		switch {
		case len(bodyForStore) > MaxOperationResponseBodyBytes:
			env.Body = json.RawMessage(`{"truncated":true,"message":"idempotent response body exceeded 1 MiB cache limit"}`)
		case json.Valid(bodyForStore):
			env.Body = json.RawMessage(bodyForStore)
		default:
			env.RawText = string(bodyForStore)
		}
	}

	envBytes, mErr := json.Marshal(env)
	if mErr != nil {
		return nil, nil, nil, false, mErr
	}
	return liveBody, envBytes, headers, emptyBody, nil
}

func decodeStoredOperationBody(raw json.RawMessage) (body []byte, headers map[string]string, emptyBody bool) {
	if len(raw) == 0 {
		return nil, nil, false
	}
	if bytes.Contains(raw, []byte(`"__overtcms_op_meta__"`)) {
		var env storedOperationEnvelope
		if err := json.Unmarshal(raw, &env); err == nil && env.OvertCMSOpMeta {
			if env.EmptyBody {
				return nil, cloneHeaderMap(env.Headers), true
			}
			if len(env.Body) > 0 {
				return []byte(env.Body), cloneHeaderMap(env.Headers), false
			}
			if env.RawText != "" {
				return []byte(env.RawText), cloneHeaderMap(env.Headers), false
			}
			return nil, cloneHeaderMap(env.Headers), false
		}
	}
	return []byte(raw), nil, false
}

func unwrapAndRedactOperation(op *domain.Operation) *domain.Operation {
	if op == nil {
		return nil
	}
	cp := *op
	if len(cp.ResponseBody) > 0 && bytes.Contains(cp.ResponseBody, []byte(`"__overtcms_op_meta__"`)) {
		var env storedOperationEnvelope
		if err := json.Unmarshal(cp.ResponseBody, &env); err == nil && env.OvertCMSOpMeta {
			switch {
			case env.EmptyBody:
				cp.ResponseBody = nil
			case len(env.Body) > 0:
				cp.ResponseBody = env.Body
			case env.RawText != "":
				if b, mErr := json.Marshal(env.RawText); mErr == nil {
					cp.ResponseBody = b
				} else {
					cp.ResponseBody = nil
				}
			default:
				cp.ResponseBody = nil
			}
		}
	}
	return redactOperationSecrets(&cp)
}

func redactOperationSecrets(op *domain.Operation) *domain.Operation {
	if op == nil || len(op.ResponseBody) == 0 || !strings.Contains(string(op.ResponseBody), "pv_") {
		return op
	}
	cp := *op
	cp.ResponseBody = json.RawMessage(operationPreviewTokenRedactRe.ReplaceAll(op.ResponseBody, []byte("[REDACTED_PREVIEW_TOKEN]")))
	return &cp
}

func operationActorScope(actor domain.Actor) string {
	kind := strings.TrimSpace(string(actor.Kind))
	if kind == "" {
		kind = string(domain.ActorKindSystem)
	}
	// Unify REST Agent and MCP API-key scopes so an API key can inspect its own MCP operations
	// via GET /agent/v1/operations/{idempotencyKey} while keeping distinct ActorKind in audit_logs.
	if kind == string(domain.ActorKindMCP) {
		kind = string(domain.ActorKindAPIKey)
	}
	id := strings.TrimSpace(actor.ID)
	if id == "" {
		id = "anonymous"
	}
	return kind + ":" + id
}

func scopedIdempotencyKey(actorScope, key string) string {
	return actorScope + idempotencyScopeSeparator + key
}

func normalizePublicOperationKey(op *domain.Operation) {
	if op == nil {
		return
	}
	if idx := strings.Index(op.IdempotencyKey, idempotencyScopeSeparator); idx >= 0 {
		op.IdempotencyKey = op.IdempotencyKey[idx+len(idempotencyScopeSeparator):]
	}
}

const idempotencyHeaderSaltCtxKey coreCtxKey = "idempotency_header_salt"

// WithIdempotencyHeaderSalt attaches canonical request header context (such as X-Null-Semantics
// and If-Match) into ctx so ExecuteIdempotent binds those headers into RequestHash without
// mutating the stored Operation.Path.
func WithIdempotencyHeaderSalt(ctx context.Context, salt string) context.Context {
	if salt == "" {
		return ctx
	}
	return context.WithValue(ctx, idempotencyHeaderSaltCtxKey, salt)
}

func idempotencyHeaderSaltFromContext(ctx context.Context) string {
	if s, ok := ctx.Value(idempotencyHeaderSaltCtxKey).(string); ok {
		return s
	}
	return ""
}

// ComputeRequestHash computes a deterministic SHA-256 hash binding method, path, and body.
func ComputeRequestHash(method, path string, body []byte) string {
	h := sha256.New()
	h.Write([]byte(strings.ToUpper(strings.TrimSpace(method))))
	h.Write([]byte("|"))
	h.Write([]byte(path))
	h.Write([]byte("|"))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// IdempotentResult holds the outcome of ExecuteIdempotent.
type IdempotentResult struct {
	Status     int
	Headers    map[string]string
	Body       []byte
	EmptyBody  bool
	Replayed   bool
	RetryAfter int
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func (e *Engine) operationLeaseTTL() time.Duration {
	if e != nil && e.opLeaseTTL > 0 {
		return e.opLeaseTTL
	}
	return InProgressOperationLeaseTTL
}

func (e *Engine) operationLeaseRenewInterval(leaseTTL time.Duration) time.Duration {
	if e != nil && e.opLeaseRenewInterval > 0 {
		return e.opLeaseRenewInterval
	}
	interval := leaseTTL / 3
	if interval < minOperationRenewInterval {
		interval = minOperationRenewInterval
	}
	return interval
}

// operationStoreNow returns time.Time{} (signaling DB-authoritative NOW() on Postgres and
// wall clock on SQLite) when the engine uses the system wall clock, or e.now() when a
// synthetic test clock is active. This prevents cross-node clock skew in multi-node
// Postgres deployments while preserving deterministic injected-clock tests on both drivers.
func (e *Engine) operationStoreNow() time.Time {
	now := e.now()
	diff := now.Sub(time.Now().UTC())
	if diff < 0 {
		diff = -diff
	}
	if diff <= time.Second {
		return time.Time{}
	}
	return now
}

// ExecuteIdempotent wraps a mutating operation with atomic actor-scoped
// (site_id, actor_scope, idempotency_key) deduplication, in-flight lease renewal,
// and request-hash binding.
//
//   - Newly claimed key: invokes fn with lease-renewal heartbeat, records status/headers/body, returns Replayed=false.
//   - Replayed completed key with identical hash: returns stored status/headers/body + Replayed=true.
//   - In-progress key with identical hash: returns 409 operation_in_progress + RetryAfter=1.
//   - Same key with different hash: returns 409 idempotency_key_conflict.
//   - Transient authz/rate-limit/kill-switch/5xx rejections (401/403/429/5xx) release the claim instead of caching.
func (e *Engine) ExecuteIdempotent(
	ctx context.Context,
	siteSlug string,
	actor domain.Actor,
	idempotencyKey string,
	method string,
	path string,
	body []byte,
	fn func(ctx context.Context) (int, any),
) (IdempotentResult, error) {
	if idempotencyKey != "" && hasControlChars(idempotencyKey) {
		return IdempotentResult{}, domain.ErrBadRequest("invalid_idempotency_key", "idempotency key must not contain control characters")
	}
	key := strings.TrimSpace(idempotencyKey)
	if key == "" {
		status, payload := fn(ctx)
		liveBody, _, headers, emptyBody, err := encodeIdempotentPayload(payload)
		if err != nil {
			return IdempotentResult{}, domain.ErrInternal("failed to encode response", err)
		}
		return IdempotentResult{
			Status:    status,
			Headers:   headers,
			Body:      liveBody,
			EmptyBody: emptyBody,
			Replayed:  false,
		}, nil
	}
	if len(key) > MaxIdempotencyKeyLen {
		return IdempotentResult{}, domain.ErrBadRequest("invalid_idempotency_key", fmt.Sprintf("Idempotency-Key must be at most %d characters", MaxIdempotencyKeyLen))
	}

	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return IdempotentResult{}, err
	}

	leaseTTL := e.operationLeaseTTL()
	storeNow := e.operationStoreNow()
	claimExpiresAt := time.Now().UTC().Truncate(time.Microsecond).Add(leaseTTL)
	if !storeNow.IsZero() {
		claimExpiresAt = storeNow.Add(leaseTTL)
	}
	hashPath := path
	if salt := idempotencyHeaderSaltFromContext(ctx); salt != "" {
		hashPath = path + "\x1f" + salt
	}
	reqHash := ComputeRequestHash(method, hashPath, body)
	actorScope := operationActorScope(actor)
	storedKey := scopedIdempotencyKey(actorScope, key)

	candidate := &domain.Operation{
		ID:             domain.NewID(),
		SiteID:         site.ID,
		IdempotencyKey: storedKey,
		ActorID:        actor.ID,
		ActorScope:     actorScope,
		Method:         strings.ToUpper(strings.TrimSpace(method)),
		Path:           path,
		RequestHash:    reqHash,
		Status:         domain.OperationStatusInProgress,
		ResponseStatus: 0,
		CreatedAt:      storeNow,
		ExpiresAt:      claimExpiresAt,
	}

	elapsedNow := func() time.Time {
		if e.nowFn != nil {
			return e.nowFn()
		}
		return time.Now()
	}
	claimStartedAt := elapsedNow()
	existing, claimed, err := e.store.Operations().Claim(ctx, candidate)
	if err != nil {
		return IdempotentResult{}, domain.ErrInternal("failed to claim idempotency key", err)
	}

	if !claimed {
		if existing.ActorScope != "" && existing.ActorScope != actorScope {
			return IdempotentResult{}, domain.ErrForbidden("idempotency_key_forbidden", "Idempotency-Key belongs to a different actor")
		}
		if existing.RequestHash != reqHash {
			return IdempotentResult{}, domain.ErrConflictWithDetails(
				"idempotency_key_conflict",
				"Idempotency-Key was already used with a different request method, path, or payload",
				map[string]any{
					"idempotencyKey": key,
				},
			)
		}
		if existing.Status == domain.OperationStatusInProgress {
			return IdempotentResult{RetryAfter: 1}, domain.ErrConflictWithDetails(
				"operation_in_progress",
				"an operation with this Idempotency-Key is currently in progress; retry shortly",
				map[string]any{
					"idempotencyKey": key,
					"retryAfter":     1,
				},
			)
		}
		replayBody, replayHeaders, replayEmpty := decodeStoredOperationBody(existing.ResponseBody)
		return IdempotentResult{
			Status:    existing.ResponseStatus,
			Headers:   replayHeaders,
			Body:      replayBody,
			EmptyBody: replayEmpty,
			Replayed:  true,
		}, nil
	}

	// Start an in-flight lease-renewal heartbeat so slow operations (e.g. batches or media sideloads)
	// retain exclusive ownership past InProgressOperationLeaseTTL and abort immediately if the lease is lost.
	// Anchor both lastRenewedAt and the monotonic watchdog to claimStartedAt (before Claim executed)
	// so even a slow Claim RPC cannot let execution outlive the DB lease and double-execute.
	renewInterval := e.operationLeaseRenewInterval(leaseTTL)
	safetyMargin := min(renewInterval/2, leaseTTL/4)
	if safetyMargin < 10*time.Millisecond && leaseTTL >= 40*time.Millisecond {
		safetyMargin = 10 * time.Millisecond
	}
	initialRemaining := leaseTTL - safetyMargin - elapsedNow().Sub(claimStartedAt)
	if initialRemaining <= 0 {
		return IdempotentResult{}, domain.ErrServiceUnavailable("idempotency lease expired while claiming operation; retry safely")
	}

	execCtx, execCancel := context.WithCancel(ctx)
	renewDone := make(chan struct{})
	var leaseLost atomic.Bool
	go func() {
		defer close(renewDone)
		defer func() {
			if rec := recover(); rec != nil {
				leaseLost.Store(true)
				e.logger.Error("panic recovered in idempotency lease renewal",
					"site_id", site.ID,
					"idempotency_key", key,
					"panic", rec,
					"stack", string(debug.Stack()),
				)
				execCancel()
			}
		}()
		ticker := time.NewTicker(renewInterval)
		defer ticker.Stop()
		// Arm an independent monotonic watchdog strictly before claimStartedAt + leaseTTL - safetyMargin
		// so even a slow Claim or hanging RenewLeaseByIDAt RPC cannot allow double execution.
		lastRenewedAt := claimStartedAt
		watchdogDur := max(leaseTTL-safetyMargin-elapsedNow().Sub(claimStartedAt), time.Millisecond)
		watchdog := time.AfterFunc(watchdogDur, func() {
			leaseLost.Store(true)
			e.logger.Warn("idempotency operation lease watchdog fired before expiry; canceling in-flight execution",
				"site_id", site.ID,
				"idempotency_key", key,
			)
			execCancel()
		})
		defer watchdog.Stop()

		for {
			select {
			case <-execCtx.Done():
				return
			case <-ticker.C:
				attemptStartedAt := elapsedNow()
				storeNow := e.operationStoreNow()
				remainingBeforeExpiry := leaseTTL - safetyMargin - attemptStartedAt.Sub(lastRenewedAt)
				if remainingBeforeExpiry <= 0 {
					leaseLost.Store(true)
					execCancel()
					return
				}
				rpcTimeout := min(operationPersistTimeout, max(remainingBeforeExpiry, 50*time.Millisecond))
				rCtx, rCancel := context.WithTimeout(context.WithoutCancel(ctx), rpcTimeout)
				renewed, rErr := e.store.Operations().RenewLeaseByIDAt(rCtx, site.ID, storedKey, candidate.ID, storeNow, leaseTTL)
				rCancel()
				afterNow := elapsedNow()
				if rErr != nil {
					// Cancel strictly BEFORE the lease can expire: if the next renewal tick
					// would fire at or after lastRenewedAt + leaseTTL - safetyMargin, abort immediately.
					if afterNow.Sub(lastRenewedAt)+renewInterval >= leaseTTL-safetyMargin {
						leaseLost.Store(true)
						e.logger.Warn("idempotency operation lease renewal errors approaching lease TTL; canceling in-flight execution",
							"site_id", site.ID,
							"idempotency_key", key,
							"error", rErr,
						)
						execCancel()
						return
					}
					// Transient DB/network failure with time remaining for another renewal attempt
					// strictly inside the valid lease window: retry on the next tick.
					e.logger.Warn("idempotency operation lease renewal error; will retry on next tick",
						"site_id", site.ID,
						"idempotency_key", key,
						"error", rErr,
					)
					continue
				}
				if !renewed {
					leaseLost.Store(true)
					e.logger.Warn("idempotency operation lease renewal lost; canceling in-flight execution",
						"site_id", site.ID,
						"idempotency_key", key,
					)
					execCancel()
					return
				}
				// Anchor lastRenewedAt at attemptStartedAt (conservative lower bound on when DB
				// computed lease_expires_at = storeNow + leaseTTL) so a slow successful renewal
				// never overestimates remaining lease lifetime.
				lastRenewedAt = attemptStartedAt
				nextWatchdog := leaseTTL - safetyMargin - afterNow.Sub(lastRenewedAt)
				if nextWatchdog <= 0 {
					leaseLost.Store(true)
					execCancel()
					return
				}
				watchdog.Reset(nextWatchdog)
			}
		}
	}()

	// Execute the mutation and record its outcome. Protect against panics so an
	// operation row is never stranded in_progress (release claim fenced by candidate.ID).
	completed := false
	defer func() {
		execCancel()
		<-renewDone
		if !completed {
			if rec := recover(); rec != nil {
				persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), operationPersistTimeout)
				defer cancel()
				_ = e.store.Operations().DeleteByID(persistCtx, site.ID, storedKey, candidate.ID)
				panic(rec)
			}
		}
	}()

	respStatus, respPayload := fn(execCtx)
	execCancel()
	<-renewDone

	liveBody, storedBody, respHeaders, emptyBody, marshalErr := encodeIdempotentPayload(respPayload)
	if marshalErr != nil {
		fallback := domain.ErrorEnvelope{Error: domain.ErrInternal("failed to encode response", marshalErr)}
		liveBody, _ = json.Marshal(fallback)
		storedBody = liveBody
		respHeaders = nil
		emptyBody = false
		respStatus = http.StatusInternalServerError
	}

	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), operationPersistTimeout)
	defer cancel()

	// Do NOT cache authz, rate-limit, kill-switch, or transient 5xx failures for 24h.
	// If leaseLost was observed, NEVER delete the receipt after fn has executed; return 409 instead.
	if respStatus == http.StatusUnauthorized || respStatus == http.StatusForbidden || respStatus == http.StatusTooManyRequests || respStatus >= http.StatusInternalServerError {
		if leaseLost.Load() {
			e.logger.Error("idempotency_lease_lost",
				"site_id", site.ID,
				"idempotency_key", key,
				"response_status", respStatus,
			)
			completed = true
			return IdempotentResult{}, domain.ErrConflictWithDetails(
				"idempotency_lease_lost",
				"idempotency operation lease was lost before completion; verify outcome before retrying",
				map[string]any{
					"idempotencyKey": key,
				},
			)
		}
		if delErr := e.store.Operations().DeleteByID(persistCtx, site.ID, storedKey, candidate.ID); delErr != nil {
			e.logger.Error("failed to release rejected idempotency operation",
				"site_id", site.ID,
				"idempotency_key", key,
				"status", respStatus,
				"error", delErr,
			)
		}
		completed = true
		return IdempotentResult{
			Status:    respStatus,
			Headers:   respHeaders,
			Body:      liveBody,
			EmptyBody: emptyBody,
			Replayed:  false,
		}, nil
	}

	opStatus := domain.OperationStatusCompleted
	completeNow := e.operationStoreNow()

	// Retry brief transient DB errors when persisting completion; if persistence still fails,
	// release the in_progress claim fenced by candidate.ID rather than leaving a stranded lock.
	var completeErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(time.Duration(attempt*50) * time.Millisecond):
			case <-persistCtx.Done():
			}
		}
		completeErr = e.store.Operations().CompleteWithDurationByID(persistCtx, site.ID, storedKey, candidate.ID, opStatus, respStatus, json.RawMessage(storedBody), completeNow, DefaultOperationTTL)
		if completeErr == nil || errors.Is(completeErr, store.ErrNotFound) {
			break
		}
	}
	if errors.Is(completeErr, store.ErrNotFound) {
		e.logger.Error("idempotency_lease_lost",
			"site_id", site.ID,
			"idempotency_key", key,
			"response_status", respStatus,
			"error", completeErr,
		)
		completed = true
		return IdempotentResult{}, domain.ErrConflictWithDetails(
			"idempotency_lease_lost",
			"idempotency operation lease was lost before completion; verify outcome before retrying",
			map[string]any{
				"idempotencyKey": key,
			},
		)
	}
	if completeErr != nil {
		e.logger.Error("failed to persist completed idempotency operation after retries; releasing in_progress claim",
			"site_id", site.ID,
			"idempotency_key", key,
			"error", completeErr,
		)
		relCtx, relCancel := context.WithTimeout(context.WithoutCancel(ctx), operationPersistTimeout)
		if delErr := e.store.Operations().DeleteByID(relCtx, site.ID, storedKey, candidate.ID); delErr != nil {
			e.logger.Error("failed to release stranded idempotency operation claim",
				"site_id", site.ID,
				"idempotency_key", key,
				"error", delErr,
			)
		}
		relCancel()
	}
	completed = true

	return IdempotentResult{
		Status:    respStatus,
		Headers:   respHeaders,
		Body:      liveBody,
		EmptyBody: emptyBody,
		Replayed:  false,
	}, nil
}

// GetOperationForActor retrieves an active (unexpired) idempotent operation receipt scoped
// to actor (or any actor when allowAnyActor is true).
func (e *Engine) GetOperationForActor(ctx context.Context, siteSlug, idempotencyKey string, actor domain.Actor, allowAnyActor bool) (*domain.Operation, error) {
	if idempotencyKey != "" && hasControlChars(idempotencyKey) {
		return nil, domain.ErrBadRequest("invalid_idempotency_key", "idempotency key must not contain control characters")
	}
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	key := strings.TrimSpace(idempotencyKey)
	if key == "" {
		return nil, domain.ErrNotFound("operation_not_found", "operation key is required")
	}

	now := e.operationStoreNow()
	actorScope := operationActorScope(actor)
	if op, err := e.store.Operations().GetActiveByKey(ctx, site.ID, scopedIdempotencyKey(actorScope, key), now); err == nil && op != nil {
		normalizePublicOperationKey(op)
		return unwrapAndRedactOperation(op), nil
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, domain.ErrInternal("failed to load operation", err)
	}

	if allowAnyActor {
		op, err := e.store.Operations().GetActiveByAnyActorKey(ctx, site.ID, key, now)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, domain.ErrNotFound("operation_not_found", fmt.Sprintf("operation %q not found", key))
			}
			return nil, domain.ErrInternal("failed to load operation", err)
		}
		normalizePublicOperationKey(op)
		return unwrapAndRedactOperation(op), nil
	}

	// Fallback to legacy unscoped key ONLY when explicitly owned by actor (never fail open on empty actor_id).
	op, err := e.store.Operations().GetActiveByKey(ctx, site.ID, key, now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("operation_not_found", fmt.Sprintf("operation %q not found", key))
		}
		return nil, domain.ErrInternal("failed to load operation", err)
	}
	if op.ActorScope != "" {
		if op.ActorScope != actorScope {
			return nil, domain.ErrNotFound("operation_not_found", fmt.Sprintf("operation %q not found", key))
		}
	} else {
		if op.ActorID == "" || actor.ID == "" || op.ActorID != actor.ID {
			return nil, domain.ErrNotFound("operation_not_found", fmt.Sprintf("operation %q not found", key))
		}
	}
	normalizePublicOperationKey(op)
	return unwrapAndRedactOperation(op), nil
}

// GetOperation retrieves an active (unexpired) idempotent operation receipt by its Idempotency-Key.
// When an explicit actor is attached to ctx, lookup is scoped to that actor.
func (e *Engine) GetOperation(ctx context.Context, siteSlug, idempotencyKey string) (*domain.Operation, error) {
	if actor, ok := actorFromContextExplicit(ctx); ok {
		return e.GetOperationForActor(ctx, siteSlug, idempotencyKey, actor, false)
	}
	return e.GetOperationForActor(ctx, siteSlug, idempotencyKey, ActorFromContext(ctx), true)
}
