package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

// MaxBatchItems is the hard upper bound on items per Agent batch request.
const MaxBatchItems = 50

// BatchEntryItem describes one operation inside a bounded batch request.
type BatchEntryItem struct {
	Op               string                          `json:"op"`
	ID               string                          `json:"id,omitempty"`
	Slug             string                          `json:"slug,omitempty"`
	Locale           string                          `json:"locale,omitempty"`
	ExpectedVersion  int                             `json:"expectedVersion,omitempty"`
	ExpectedETag     string                          `json:"expectedEtag,omitempty"`
	Data             map[string]any                  `json:"data,omitempty"`
	ClearFields      []string                        `json:"clearFields,omitempty"`
	BodyPatches      map[string][]validate.BodyPatch `json:"bodyPatches,omitempty"`
	NullClears       bool                            `json:"nullClears,omitempty"`
	Status           string                          `json:"status,omitempty"`
	ScheduledAt      *time.Time                      `json:"scheduledAt,omitempty"`
	UnpublishAt      *time.Time                      `json:"unpublishAt,omitempty"`
	ClearUnpublishAt bool                            `json:"clearUnpublishAt,omitempty"`
	ConfirmUnpublish bool                            `json:"confirmUnpublish,omitempty"`
	CommitMessage    string                          `json:"commitMessage,omitempty"`
}

// BatchEntriesInput is the request payload for POST /agent/v1/collections/{postType}/batch.
type BatchEntriesInput struct {
	Items                    []BatchEntryItem `json:"items"`
	DisallowPublishMutations bool             `json:"-"`
	IdempotencyKey           string           `json:"-"`
}

// BatchItemResult records the outcome of one item in a batch execution.
type BatchItemResult struct {
	Index   int              `json:"index"`
	Op      string           `json:"op"`
	ID      string           `json:"id,omitempty"`
	Status  string           `json:"status,omitempty"`
	Version int              `json:"version,omitempty"`
	Changed *bool            `json:"changed,omitempty"`
	Error   *domain.APIError `json:"error,omitempty"`
}

// BatchEntriesResult is the response payload for BatchEntries.
type BatchEntriesResult struct {
	Results []BatchItemResult `json:"results"`
}

func deriveBatchItemIdempotencyKey(outerKey string, idx int) string {
	outerKey = strings.TrimSpace(outerKey)
	if outerKey == "" {
		return ""
	}
	suffix := ":item:" + strconv.Itoa(idx)
	candidate := outerKey + suffix
	if len(candidate) <= MaxIdempotencyKeyLen {
		return candidate
	}
	sum := sha256.Sum256([]byte(candidate))
	return "batch:" + hex.EncodeToString(sum[:24]) + suffix
}

// BatchEntries executes up to MaxBatchItems (50) entry operations sequentially through
// the authoritative Core entry methods, returning per-item receipts.
// When IdempotencyKey is provided, each item is also deduplicated under a deterministic
// per-item key so retries after partial failures never duplicate earlier items.
func (e *Engine) BatchEntries(ctx context.Context, siteSlug, postTypeSlug string, actor domain.Actor, input BatchEntriesInput) (*BatchEntriesResult, error) {
	if len(input.Items) == 0 || len(input.Items) > MaxBatchItems {
		return nil, domain.ErrUnprocessable(
			"batch_size_exceeded",
			fmt.Sprintf("batch must contain between 1 and %d items (got %d)", MaxBatchItems, len(input.Items)),
			domain.ValidationIssue{
				Field:      "items",
				Label:      "Batch Items",
				Code:       "batch_size_exceeded",
				Message:    fmt.Sprintf("batch must contain between 1 and %d items", MaxBatchItems),
				Constraint: map[string]any{"minItems": 1, "maxItems": MaxBatchItems, "actualItems": len(input.Items)},
			},
		)
	}

	// Upfront authorization pre-check across all items so a forbidden publish/schedule mutation
	// late in the batch cannot leave earlier items half-committed. Preserves the canonical
	// per-item receipt contract (zero items executed; offending items receive 403 insufficient_scope).
	if input.DisallowPublishMutations {
		preErrors := make([]*domain.APIError, len(input.Items))
		hasForbidden := false
		for i, item := range input.Items {
			op := strings.ToLower(strings.TrimSpace(item.Op))
			switch op {
			case "publish", "schedule", "unpublish", "archive":
				preErrors[i] = domain.ErrForbidden("insufficient_scope", fmt.Sprintf("batch item %d (%q) requires entries:publish scope", i, op))
				hasForbidden = true
			case "create":
				st := strings.TrimSpace(item.Status)
				if (st != "" && st != domain.EntryStatusDraft) || item.ScheduledAt != nil || item.UnpublishAt != nil {
					preErrors[i] = domain.ErrForbidden("insufficient_scope", fmt.Sprintf("batch item %d (create with publish/schedule fields) requires entries:publish scope", i))
					hasForbidden = true
				}
			case "update":
				if item.UnpublishAt != nil || item.ClearUnpublishAt {
					preErrors[i] = domain.ErrForbidden("insufficient_scope", fmt.Sprintf("batch item %d (update with unpublishAt mutation) requires entries:publish scope", i))
					hasForbidden = true
				}
			}
		}
		if hasForbidden {
			results := make([]BatchItemResult, len(input.Items))
			for i, item := range input.Items {
				itemErr := preErrors[i]
				if itemErr == nil {
					itemErr = domain.ErrForbidden("batch_aborted_insufficient_scope", "batch aborted before execution because another item requires entries:publish scope")
				}
				results[i] = BatchItemResult{
					Index: i,
					Op:    item.Op,
					ID:    item.ID,
					Error: toAPIError(itemErr),
				}
			}
			return &BatchEntriesResult{Results: results}, nil
		}
	}

	site, pt, compMap, err := e.loadEntryContext(ctx, siteSlug, postTypeSlug)
	if err != nil {
		return nil, err
	}
	if err := checkAgentWriteAllowed(site, actor); err != nil {
		return nil, err
	}
	// Reuse the loaded (site, postType, components) across all items in this batch to eliminate
	// 3*N redundant metadata queries per batch; PostgreSQL/SQLite still validate schema_version
	// inside each write transaction.
	ctx = withPreloadedEntryContext(ctx, siteSlug, postTypeSlug, site, pt, compMap)

	outerKey := strings.TrimSpace(input.IdempotencyKey)
	results := make([]BatchItemResult, len(input.Items))

	// On embedded single-writer stores (SQLite) that support savepoint-isolated group commits,
	// execute non-idempotent batches inside one outer transaction so each item runs in its own
	// SAVEPOINT (preserving exact per-item rollback isolation) while collapsing N WAL fsyncs into 1
	// and deferring cache invalidations and collab broadcasts strictly until after commit.
	// If any item requires external image sideloading (detected from valRes.ExternalImageURLs
	// before any HTTP I/O), exit the group transaction cleanly so SQLite's write lock is never
	// held across network I/O, flush committed side effects, and finish remaining items out of tx.
	if btx, ok := e.store.(store.BatchTxStore); ok && len(input.Items) > 1 && outerKey == "" {
		txCtx, effects := withDeferredBatchEffects(ctx)
		fallbackFrom := -1
		txErr := btx.WithTx(txCtx, func(innerCtx context.Context) error {
			batchCtx := withBatchGroupTx(innerCtx)
			for i, item := range input.Items {
				res, needsOutOfTx := e.executeBatchItem(batchCtx, siteSlug, postTypeSlug, actor, input.DisallowPublishMutations, i, item, "")
				if needsOutOfTx {
					fallbackFrom = i
					return nil
				}
				results[i] = res
			}
			return nil
		})
		if txErr != nil {
			return nil, domain.ErrInternal("failed to commit batch transaction", txErr)
		}
		e.flushDeferredBatchEffects(ctx, effects)
		if fallbackFrom < 0 {
			return &BatchEntriesResult{Results: results}, nil
		}
		for i := fallbackFrom; i < len(input.Items); i++ {
			res, _ := e.executeBatchItem(ctx, siteSlug, postTypeSlug, actor, input.DisallowPublishMutations, i, input.Items[i], "")
			results[i] = res
		}
		return &BatchEntriesResult{Results: results}, nil
	}

	for i, item := range input.Items {
		itemKey := deriveBatchItemIdempotencyKey(outerKey, i)
		execItem := func(execCtx context.Context) BatchItemResult {
			res, _ := e.executeBatchItem(execCtx, siteSlug, postTypeSlug, actor, input.DisallowPublishMutations, i, item, itemKey)
			return res
		}

		if itemKey == "" {
			results[i] = execItem(ctx)
			continue
		}

		itemBody, _ := json.Marshal(item)
		idemRes, idemErr := e.ExecuteIdempotent(
			ctx,
			siteSlug,
			actor,
			itemKey,
			"BATCH",
			fmt.Sprintf("/batch/%s/%d", postTypeSlug, i),
			itemBody,
			func(execCtx context.Context) (int, any) {
				r := execItem(execCtx)
				if r.Error != nil {
					st := r.Error.Status
					if st <= 0 {
						st = http.StatusInternalServerError
					}
					return st, r
				}
				return http.StatusOK, r
			},
		)
		if idemErr != nil {
			results[i] = BatchItemResult{
				Index: i,
				Op:    item.Op,
				ID:    item.ID,
				Error: toAPIError(idemErr),
			}
			continue
		}
		var decoded BatchItemResult
		if err := json.Unmarshal(idemRes.Body, &decoded); err != nil {
			results[i] = BatchItemResult{
				Index: i,
				Op:    item.Op,
				ID:    item.ID,
				Error: domain.ErrInternal("failed to decode batch item receipt", err),
			}
			continue
		}
		results[i] = decoded
	}

	return &BatchEntriesResult{Results: results}, nil
}

func (e *Engine) executeBatchItem(
	ctx context.Context,
	siteSlug, postTypeSlug string,
	actor domain.Actor,
	disallowPublish bool,
	idx int,
	item BatchEntryItem,
	itemKey string,
) (BatchItemResult, bool) {
	res := BatchItemResult{
		Index: idx,
		Op:    item.Op,
		ID:    item.ID,
	}
	// Re-check live AgentWritesPaused before every item so flipping the kill switch
	// mid-batch immediately halts remaining agent writes instead of using a stale
	// preloaded site snapshot.
	if actor.Kind == domain.ActorKindAPIKey || actor.Kind == domain.ActorKindMCP {
		if pre, ok := ctx.Value(preloadedEntryContextKey{}).(preloadedEntryContext); ok && pre.site != nil {
			if liveSite, sErr := e.store.Sites().GetByID(ctx, pre.site.ID); sErr == nil && liveSite != nil {
				if err := checkAgentWriteAllowed(liveSite, actor); err != nil {
					res.Error = toAPIError(err)
					return res, false
				}
			}
		}
	}

	resolveTargetID := func() (string, error) {
		if strings.TrimSpace(item.ID) == "" {
			return "", domain.ErrBadRequest("missing_entry_id", fmt.Sprintf("%s operation requires id", strings.TrimSpace(item.Op)))
		}
		if strings.TrimSpace(item.Locale) == "" {
			return item.ID, nil
		}
		existing, err := e.GetEntry(ctx, siteSlug, postTypeSlug, item.ID, item.Locale)
		if err != nil {
			return "", err
		}
		return existing.ID, nil
	}

	var (
		entry   *domain.Entry
		changed *bool
		opErr   error
	)

	switch strings.ToLower(strings.TrimSpace(item.Op)) {
	case "create":
		created, err := e.CreateEntry(ctx, siteSlug, postTypeSlug, actor, CreateEntryInput{
			Locale:                   item.Locale,
			Status:                   item.Status,
			Slug:                     item.Slug,
			Data:                     item.Data,
			ScheduledAt:              item.ScheduledAt,
			UnpublishAt:              item.UnpublishAt,
			DisallowPublishMutations: disallowPublish,
			CommitMessage:            item.CommitMessage,
			IdempotencyKey:           itemKey,
		})
		opErr = err
		if created != nil {
			entry = created.Entry
		}

	case "update":
		targetID, err := resolveTargetID()
		if err != nil {
			opErr = err
		} else {
			updated, err := e.UpdateEntry(ctx, siteSlug, postTypeSlug, targetID, actor, UpdateEntryInput{
				ExpectedVersion:          item.ExpectedVersion,
				ExpectedETag:             item.ExpectedETag,
				Slug:                     item.Slug,
				Data:                     item.Data,
				ClearFields:              item.ClearFields,
				BodyPatches:              item.BodyPatches,
				NullClears:               item.NullClears,
				UnpublishAt:              item.UnpublishAt,
				ClearUnpublishAt:         item.ClearUnpublishAt,
				DisallowPublishMutations: disallowPublish,
				CommitMessage:            item.CommitMessage,
				IdempotencyKey:           itemKey,
			})
			opErr = err
			if updated != nil {
				entry = updated.Entry
				c := updated.Changed
				changed = &c
			}
		}

	case "publish":
		targetID, err := resolveTargetID()
		if err != nil {
			opErr = err
		} else {
			entry, opErr = e.PublishEntry(ctx, siteSlug, postTypeSlug, targetID, actor, PublishEntryInput{
				ExpectedVersion: item.ExpectedVersion,
				ExpectedETag:    item.ExpectedETag,
				UnpublishAt:     item.UnpublishAt,
				CommitMessage:   item.CommitMessage,
				IdempotencyKey:  itemKey,
			})
		}

	case "schedule":
		switch {
		case item.ID == "":
			opErr = domain.ErrBadRequest("missing_entry_id", "schedule operation requires id")
		case item.ScheduledAt == nil:
			opErr = domain.ErrUnprocessable("missing_scheduled_at", "scheduledAt is required for schedule operation")
		default:
			targetID, err := resolveTargetID()
			if err != nil {
				opErr = err
			} else {
				entry, opErr = e.ScheduleEntry(ctx, siteSlug, postTypeSlug, targetID, actor, ScheduleEntryInput{
					ExpectedVersion: item.ExpectedVersion,
					ExpectedETag:    item.ExpectedETag,
					ScheduledAt:     *item.ScheduledAt,
					UnpublishAt:     item.UnpublishAt,
					CommitMessage:   item.CommitMessage,
					IdempotencyKey:  itemKey,
				})
			}
		}

	case "unpublish":
		targetID, err := resolveTargetID()
		if err != nil {
			opErr = err
		} else {
			entry, opErr = e.UnpublishEntry(ctx, siteSlug, postTypeSlug, targetID, actor, TakedownEntryInput{
				ExpectedVersion:  item.ExpectedVersion,
				ExpectedETag:     item.ExpectedETag,
				ConfirmUnpublish: item.ConfirmUnpublish,
				CommitMessage:    item.CommitMessage,
				IdempotencyKey:   itemKey,
			})
		}

	case "archive":
		targetID, err := resolveTargetID()
		if err != nil {
			opErr = err
		} else {
			entry, opErr = e.ArchiveEntry(ctx, siteSlug, postTypeSlug, targetID, actor, TakedownEntryInput{
				ExpectedVersion:  item.ExpectedVersion,
				ExpectedETag:     item.ExpectedETag,
				ConfirmUnpublish: item.ConfirmUnpublish,
				CommitMessage:    item.CommitMessage,
				IdempotencyKey:   itemKey,
			})
		}

	case "trash":
		targetID, err := resolveTargetID()
		if err != nil {
			opErr = err
		} else {
			entry, opErr = e.TrashEntry(ctx, siteSlug, postTypeSlug, targetID, actor, TrashEntryInput{
				ExpectedVersion:  item.ExpectedVersion,
				ExpectedETag:     item.ExpectedETag,
				ConfirmUnpublish: item.ConfirmUnpublish,
				CommitMessage:    item.CommitMessage,
				IdempotencyKey:   itemKey,
			})
		}

	default:
		opErr = domain.ErrBadRequest("invalid_batch_op", fmt.Sprintf("unsupported batch op %q", item.Op))
	}

	if errors.Is(opErr, errBatchRequiresOutOfTxSideload) {
		return res, true
	}
	if opErr != nil {
		res.Error = toAPIError(opErr)
	} else if entry != nil {
		res.ID = entry.ID
		res.Status = entry.Status
		res.Version = entry.Version
		res.Changed = changed
	}
	return res, false
}

func toAPIError(err error) *domain.APIError {
	var apiErr *domain.APIError
	if errors.As(err, &apiErr) && apiErr != nil {
		cp := *apiErr
		cp.Applied = false
		return &cp
	}
	return domain.ErrInternal("operation failed", err)
}
