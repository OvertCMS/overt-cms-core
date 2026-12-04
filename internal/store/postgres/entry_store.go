package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

const (
	pgMaxCycleWalk   = 256
	pgBatchChunkSize = 500
	sitemapMaxURLs   = 50000
)

func unmarshalPGJSONMap(raw []byte, dst *map[string]any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(dst)
}

func extractPGRawIdempotencyKey(key string) string {
	if idx := strings.IndexByte(key, '\x1f'); idx >= 0 {
		return key[idx+1:]
	}
	return key
}

func normalizeSnapshot(s string) string {
	if s == domain.SnapshotDraft || s == domain.SnapshotPublished {
		return s
	}
	return domain.SnapshotPublished
}

func extractRedirectPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "/") {
		return raw
	}
	if u, err := url.Parse(raw); err == nil && u.Path != "" {
		return u.Path
	}
	return raw
}

func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// pgArgBuilder builds sequential $1, $2, ... placeholders cleanly for dynamic queries.
type pgArgBuilder struct {
	args []any
}

func (b *pgArgBuilder) add(v any) string {
	b.args = append(b.args, v)
	return fmt.Sprintf("$%d", len(b.args))
}

// --- EntryStore ---

type entryStore struct {
	pool *pgxpool.Pool
}

const pgEntrySelectCols = `
	e.id, e.site_id, e.post_type_id, e.post_type_slug, e.locale, e.translation_group_id,
	e.status, e.slug, e.last_published_slug, e.draft_slug, e.public_url, e.version, e.etag, e.schema_version_at_write,
	e.draft_data, e.published_data, e.display_label, e.label_key, e.search_key,
	e.published_at, e.published_updated_at, e.scheduled_at, e.unpublish_at, e.created_at, e.updated_at, e.trashed_at,
	e.created_by, e.updated_by
`

func verifyPGReferencesTx(ctx context.Context, tx pgx.Tx, siteID, sourceEntryID string, refs []domain.EntryReferenceRow, checkTargets, checkCycles bool) error {
	if (!checkTargets && !checkCycles) || len(refs) == 0 {
		return nil
	}
	uniqueMap := make(map[string]struct{}, len(refs))
	for _, r := range refs {
		if r.TargetEntryID == "" {
			continue
		}
		if checkCycles && r.TargetEntryID == sourceEntryID {
			return fmt.Errorf("%w: entry %q cannot reference itself", store.ErrReferenceCycle, sourceEntryID)
		}
		uniqueMap[r.TargetEntryID] = struct{}{}
	}
	if len(uniqueMap) == 0 {
		return nil
	}
	targetIDs := make([]string, 0, len(uniqueMap))
	for id := range uniqueMap {
		targetIDs = append(targetIDs, id)
	}
	sort.Strings(targetIDs)

	// Serialize reference graph mutations per site before locking target rows so concurrent
	// A->B and B->A updates cannot deadlock or form cycles across transactions.
	if checkCycles {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, advisoryLockKey("entry_refs", siteID)); err != nil {
			return mapPGErr(err)
		}
	}

	if checkTargets {
		// Lock target entry rows FOR SHARE in deterministic sorted order to serialize against
		// TrashEntry/DeletePermanentAtomic's FOR UPDATE lock on the target entry.
		rows, err := tx.Query(ctx, `
			SELECT id
			FROM entries
			WHERE site_id = $1 AND id = ANY($2) AND status != 'trashed'
			ORDER BY id ASC
			FOR SHARE
		`, siteID, targetIDs)
		if err != nil {
			return mapPGErr(err)
		}
		found := 0
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return mapPGErr(err)
			}
			found++
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return mapPGErr(err)
		}
		rows.Close()
		if found != len(targetIDs) {
			return fmt.Errorf("%w: one or more referenced entries do not exist or are trashed", store.ErrReferenceTargetNotFound)
		}
	}

	if checkCycles {
		cycleSeeds := targetIDs
		if sourceEntryID != "" {
			var curStatus string
			if statusErr := tx.QueryRow(ctx, `SELECT status FROM entries WHERE site_id = $1 AND id = $2`, siteID, sourceEntryID).Scan(&curStatus); statusErr == nil && curStatus != domain.EntryStatusTrashed {
				existingRows, eErr := tx.Query(ctx, `SELECT DISTINCT target_entry_id FROM entry_references WHERE site_id = $1 AND source_entry_id = $2`, siteID, sourceEntryID)
				if eErr != nil {
					return mapPGErr(eErr)
				}
				existingTargets := make(map[string]struct{})
				for existingRows.Next() {
					var existingTarget string
					if sErr := existingRows.Scan(&existingTarget); sErr != nil {
						existingRows.Close()
						return mapPGErr(sErr)
					}
					existingTargets[existingTarget] = struct{}{}
				}
				if rErr := existingRows.Err(); rErr != nil {
					existingRows.Close()
					return mapPGErr(rErr)
				}
				existingRows.Close()
				filtered := make([]string, 0, len(targetIDs))
				for _, id := range targetIDs {
					if _, already := existingTargets[id]; !already {
						filtered = append(filtered, id)
					}
				}
				cycleSeeds = filtered
			}
		}
		if err := pgCheckCycleBidirectionalTx(ctx, tx, siteID, sourceEntryID, cycleSeeds); err != nil {
			return err
		}
	}
	return nil
}

func pgCheckCycleBidirectionalTx(ctx context.Context, tx pgx.Tx, siteID, sourceEntryID string, seedTargets []string) error {
	if len(seedTargets) == 0 || sourceEntryID == "" {
		return nil
	}
	fwdVisited := make(map[string]struct{}, len(seedTargets))
	fwdFrontier := make([]string, 0, len(seedTargets))
	for _, id := range seedTargets {
		if id == "" {
			continue
		}
		if id == sourceEntryID {
			return fmt.Errorf("%w: entry %q cannot reference itself", store.ErrReferenceCycle, sourceEntryID)
		}
		if _, seen := fwdVisited[id]; !seen {
			fwdVisited[id] = struct{}{}
			fwdFrontier = append(fwdFrontier, id)
		}
	}
	if len(fwdFrontier) == 0 {
		return nil
	}
	fwdExhausted := false
	if len(fwdVisited) > pgMaxCycleWalk {
		fwdExhausted = true
		fwdFrontier = nil
	}
	revVisited := map[string]struct{}{sourceEntryID: {}}
	revFrontier := []string{sourceEntryID}
	revExhausted := false
	rowLimit := pgMaxCycleWalk + 1

	for step := 0; (!fwdExhausted && len(fwdFrontier) > 0) || (!revExhausted && len(revFrontier) > 0); step++ {
		if (!fwdExhausted && len(fwdFrontier) == 0) || (!revExhausted && len(revFrontier) == 0) {
			return nil
		}
		var expandRev bool
		switch {
		case fwdExhausted:
			expandRev = true
		case revExhausted:
			expandRev = false
		default:
			expandRev = len(revFrontier) < len(fwdFrontier) || (len(revFrontier) == len(fwdFrontier) && step%2 == 0)
		}

		if expandRev {
			rows, err := tx.Query(ctx, `
				SELECT DISTINCT r.source_entry_id
				FROM entry_references r
				INNER JOIN entries src ON src.id = r.source_entry_id
				WHERE r.site_id = $1 AND r.target_entry_id = ANY($2) AND src.status != 'trashed'
				LIMIT $3
			`, siteID, revFrontier, rowLimit)
			if err != nil {
				return mapPGErr(err)
			}
			nextRev := make([]string, 0)
			scanned := 0
			for rows.Next() {
				scanned++
				var srcID string
				if err := rows.Scan(&srcID); err != nil {
					rows.Close()
					return mapPGErr(err)
				}
				if _, hit := fwdVisited[srcID]; hit {
					rows.Close()
					return fmt.Errorf("%w: circular reference path back to %q", store.ErrReferenceCycle, sourceEntryID)
				}
				if _, seen := revVisited[srcID]; !seen {
					if len(revVisited) >= pgMaxCycleWalk {
						revExhausted = true
						break
					}
					revVisited[srcID] = struct{}{}
					nextRev = append(nextRev, srcID)
				}
			}
			if !revExhausted {
				if err := rows.Err(); err != nil {
					rows.Close()
					return mapPGErr(err)
				}
				if scanned >= rowLimit {
					revExhausted = true
				}
			}
			rows.Close()
			if revExhausted {
				revFrontier = nil
			} else {
				revFrontier = nextRev
			}
			continue
		}

		rows, err := tx.Query(ctx, `
			SELECT DISTINCT r.target_entry_id
			FROM entry_references r
			INNER JOIN entries src ON src.id = r.source_entry_id
			WHERE r.site_id = $1 AND r.source_entry_id = ANY($2) AND src.status != 'trashed'
			LIMIT $3
		`, siteID, fwdFrontier, rowLimit)
		if err != nil {
			return mapPGErr(err)
		}
		nextFwd := make([]string, 0)
		scanned := 0
		for rows.Next() {
			scanned++
			var target string
			if err := rows.Scan(&target); err != nil {
				rows.Close()
				return mapPGErr(err)
			}
			if _, hit := revVisited[target]; hit {
				rows.Close()
				return fmt.Errorf("%w: circular reference path back to %q", store.ErrReferenceCycle, sourceEntryID)
			}
			if _, seen := fwdVisited[target]; !seen {
				if len(fwdVisited) >= pgMaxCycleWalk {
					fwdExhausted = true
					break
				}
				fwdVisited[target] = struct{}{}
				nextFwd = append(nextFwd, target)
			}
		}
		if !fwdExhausted {
			if err := rows.Err(); err != nil {
				rows.Close()
				return mapPGErr(err)
			}
			if scanned >= rowLimit {
				fwdExhausted = true
			}
		}
		rows.Close()
		if fwdExhausted {
			fwdFrontier = nil
		} else {
			fwdFrontier = nextFwd
		}
	}

	if fwdExhausted && revExhausted {
		return fmt.Errorf("%w: reference graph exceeded maximum traversal limit of %d nodes in both directions", store.ErrReferenceGraphTooLarge, pgMaxCycleWalk)
	}
	return nil
}

func pgLockPostTypeForEntryWriteTx(ctx context.Context, tx pgx.Tx, e *domain.Entry, expectedSchemaVersion int) error {
	var (
		lockedSchemaVersion int
		err                 error
	)
	if e.PostTypeSlug != "" {
		err = tx.QueryRow(ctx, `
			SELECT schema_version
			FROM post_types
			WHERE site_id = $1 AND slug = $2
			FOR SHARE
		`, e.SiteID, e.PostTypeSlug).Scan(&lockedSchemaVersion)
	} else {
		err = tx.QueryRow(ctx, `
			SELECT schema_version
			FROM post_types
			WHERE id = $1 AND site_id = $2
			FOR SHARE
		`, e.PostTypeID, e.SiteID).Scan(&lockedSchemaVersion)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: post type not found", store.ErrForeignKeyViolation)
		}
		return mapPGErr(err)
	}
	if expectedSchemaVersion > 0 && lockedSchemaVersion != expectedSchemaVersion {
		return fmt.Errorf("%w: post type schema version %d does not match expected schema version %d", store.ErrSchemaVersionConflict, lockedSchemaVersion, expectedSchemaVersion)
	}
	return nil
}

func (s *entryStore) ImportEntriesAtomic(ctx context.Context, writes []store.EntryWriteParams) error {
	if len(writes) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackTx(ctx, tx)

	// Acquire FOR SHARE locks on all referenced post_types in deterministic sorted order
	// before modifying any entry rows so concurrent schema reconciliation serializes cleanly
	// without deadlocking.
	type postTypeLockKey struct {
		siteID string
		slug   string
		id     string
	}
	lockKeysMap := make(map[postTypeLockKey]struct{}, len(writes))
	for _, write := range writes {
		if write.Entry == nil {
			return errors.New("postgres: import entry must not be nil")
		}
		k := postTypeLockKey{siteID: write.Entry.SiteID, slug: write.Entry.PostTypeSlug}
		if k.slug == "" {
			k.id = write.Entry.PostTypeID
		}
		lockKeysMap[k] = struct{}{}
	}
	lockKeys := make([]postTypeLockKey, 0, len(lockKeysMap))
	for k := range lockKeysMap {
		lockKeys = append(lockKeys, k)
	}
	sort.Slice(lockKeys, func(i, j int) bool {
		if lockKeys[i].siteID != lockKeys[j].siteID {
			return lockKeys[i].siteID < lockKeys[j].siteID
		}
		if lockKeys[i].slug != lockKeys[j].slug {
			return lockKeys[i].slug < lockKeys[j].slug
		}
		return lockKeys[i].id < lockKeys[j].id
	})
	lockedVersions := make(map[postTypeLockKey]int, len(lockKeys))
	for _, k := range lockKeys {
		var sv int
		var lockErr error
		if k.slug != "" {
			lockErr = tx.QueryRow(ctx, `
				SELECT schema_version
				FROM post_types
				WHERE site_id = $1 AND slug = $2
				FOR SHARE
			`, k.siteID, k.slug).Scan(&sv)
		} else {
			lockErr = tx.QueryRow(ctx, `
				SELECT schema_version
				FROM post_types
				WHERE id = $1 AND site_id = $2
				FOR SHARE
			`, k.id, k.siteID).Scan(&sv)
		}
		if lockErr != nil {
			if errors.Is(lockErr, pgx.ErrNoRows) {
				return fmt.Errorf("%w: post type not found", store.ErrForeignKeyViolation)
			}
			return mapPGErr(lockErr)
		}
		lockedVersions[k] = sv
	}
	for _, write := range writes {
		k := postTypeLockKey{siteID: write.Entry.SiteID, slug: write.Entry.PostTypeSlug}
		if k.slug == "" {
			k.id = write.Entry.PostTypeID
		}
		if write.ExpectedPostTypeSchemaVersion > 0 && lockedVersions[k] != write.ExpectedPostTypeSchemaVersion {
			return fmt.Errorf("import entry %q: %w: post type schema version %d does not match expected schema version %d",
				write.Entry.ID, store.ErrSchemaVersionConflict, lockedVersions[k], write.ExpectedPostTypeSchemaVersion)
		}
	}

	// Serialize reference graph mutations per site before modifying entries/references so
	// concurrent entry writes (e.g. B->A) and imports (e.g. A->B) cannot form cycles.
	refSitesMap := make(map[string]struct{})
	for _, write := range writes {
		if len(write.References) > 0 && write.Entry.Status != domain.EntryStatusTrashed {
			refSitesMap[write.Entry.SiteID] = struct{}{}
		}
	}
	if len(refSitesMap) > 0 {
		refSites := make([]string, 0, len(refSitesMap))
		for sid := range refSitesMap {
			refSites = append(refSites, sid)
		}
		sort.Strings(refSites)
		for _, sid := range refSites {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, advisoryLockKey("entry_refs", sid)); err != nil {
				return mapPGErr(err)
			}
		}
	}

	// Pre-lock all existing entries being updated in deterministic sorted id ASC order
	// (matching ReplaceEntriesFieldIndexBatch's ORDER BY id ASC FOR UPDATE) to prevent
	// deadlocks when concurrent imports overlap with post-commit reindex batches.
	existingIDsBySite := make(map[string][]string)
	for _, write := range writes {
		if write.ExpectedVersion > 0 {
			existingIDsBySite[write.Entry.SiteID] = append(existingIDsBySite[write.Entry.SiteID], write.Entry.ID)
		}
	}
	if len(existingIDsBySite) > 0 {
		lockSites := make([]string, 0, len(existingIDsBySite))
		for sid := range existingIDsBySite {
			lockSites = append(lockSites, sid)
		}
		sort.Strings(lockSites)
		for _, sid := range lockSites {
			ids := existingIDsBySite[sid]
			sort.Strings(ids)
			lockRows, lErr := tx.Query(ctx, `
				SELECT id
				FROM entries
				WHERE site_id = $1 AND id = ANY($2)
				ORDER BY id ASC
				FOR UPDATE
			`, sid, ids)
			if lErr != nil {
				return mapPGErr(lErr)
			}
			for lockRows.Next() {
			}
			if rErr := lockRows.Err(); rErr != nil {
				lockRows.Close()
				return mapPGErr(rErr)
			}
			lockRows.Close()
		}
	}

	// Release old slugs and unique reservations before assigning any final values.
	// The version check in updateEntryTx rolls back the batch on a concurrent edit.
	for _, write := range writes {
		if write.ExpectedVersion == 0 {
			continue
		}
		entry := write.Entry
		if _, err := tx.Exec(ctx, `UPDATE entries SET slug = $1 WHERE site_id = $2 AND id = $3 AND version = $4`,
			"__import_swap__"+entry.ID, entry.SiteID, entry.ID, write.ExpectedVersion); err != nil {
			return mapPGErr(err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM entry_unique_values WHERE site_id = $1 AND entry_id = $2`, entry.SiteID, entry.ID); err != nil {
			return mapPGErr(err)
		}
	}

	for _, write := range writes {
		// Insert entry-to-entry references after all forward targets exist.
		write.References = nil
		if write.ExpectedVersion == 0 {
			err = createEntryTx(ctx, tx, write)
		} else {
			err = updateEntryTx(ctx, tx, write)
		}
		if err != nil {
			return fmt.Errorf("import entry %q: %w", write.Entry.ID, err)
		}
	}
	for _, write := range writes {
		if err := pgInsertReferencesTx(ctx, tx, write.References); err != nil {
			return err
		}
	}
	// Atomically verify reference targets and detect cycles via 3-color DFS under the
	// entry_refs advisory lock after all imported entries and edges are visible in the tx.
	siteImportedAll := make(map[string]map[string]struct{})
	siteImportedOutgoing := make(map[string]map[string][]string)
	for _, write := range writes {
		sid := write.Entry.SiteID
		if siteImportedAll[sid] == nil {
			siteImportedAll[sid] = make(map[string]struct{})
		}
		siteImportedAll[sid][write.Entry.ID] = struct{}{}
		if len(write.References) == 0 || write.Entry.Status == domain.EntryStatusTrashed {
			continue
		}
		if err := verifyPGReferencesTx(ctx, tx, sid, write.Entry.ID, write.References, true, false); err != nil {
			return fmt.Errorf("import entry %q: %w", write.Entry.ID, err)
		}
		if siteImportedOutgoing[sid] == nil {
			siteImportedOutgoing[sid] = make(map[string][]string)
		}
		seenTargets := make(map[string]struct{}, len(write.References))
		edges := make([]string, 0, len(write.References))
		for _, ref := range write.References {
			if ref.TargetEntryID == "" {
				continue
			}
			if _, dup := seenTargets[ref.TargetEntryID]; !dup {
				seenTargets[ref.TargetEntryID] = struct{}{}
				edges = append(edges, ref.TargetEntryID)
			}
		}
		siteImportedOutgoing[sid][write.Entry.ID] = edges
	}
	for sid, importedOutgoing := range siteImportedOutgoing {
		if err := pgCheckImportCyclesDFSTx(ctx, tx, sid, siteImportedAll[sid], importedOutgoing); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func pgCheckImportCyclesDFSTx(ctx context.Context, tx pgx.Tx, siteID string, importedSet map[string]struct{}, importedOutgoing map[string][]string) error {
	if len(importedOutgoing) == 0 {
		return nil
	}

	// Step 1: Pure in-memory 3-color DFS over edges strictly inside importedSet (0 SQL).
	internalColor := make(map[string]uint8, len(importedOutgoing))
	var internalDFS func(nodeID string) error
	internalDFS = func(nodeID string) error {
		internalColor[nodeID] = 1
		for _, next := range importedOutgoing[nodeID] {
			if _, inImp := importedSet[next]; !inImp {
				continue
			}
			if internalColor[next] == 1 {
				return fmt.Errorf("%w: circular reference path involving %q", store.ErrReferenceCycle, next)
			}
			if internalColor[next] == 0 {
				if err := internalDFS(next); err != nil {
					return err
				}
			}
		}
		internalColor[nodeID] = 2
		return nil
	}
	roots := make([]string, 0, len(importedOutgoing))
	for id := range importedOutgoing {
		roots = append(roots, id)
	}
	sort.Strings(roots)
	for _, id := range roots {
		if internalColor[id] == 0 {
			if err := internalDFS(id); err != nil {
				return err
			}
		}
	}

	// Step 2: Restrict mixed-cycle analysis strictly to imported nodes that can reach an
	// external outgoing edge.
	internalRev := make(map[string][]string)
	hasExternalExit := make(map[string]bool)
	var exitQueue []string
	for _, u := range roots {
		for _, v := range importedOutgoing[u] {
			if _, inImp := importedSet[v]; inImp {
				internalRev[v] = append(internalRev[v], u)
			} else if !hasExternalExit[u] {
				hasExternalExit[u] = true
				exitQueue = append(exitQueue, u)
			}
		}
	}
	for len(exitQueue) > 0 {
		curr := exitQueue[0]
		exitQueue = exitQueue[1:]
		for _, prev := range internalRev[curr] {
			if !hasExternalExit[prev] {
				hasExternalExit[prev] = true
				exitQueue = append(exitQueue, prev)
			}
		}
	}
	if len(hasExternalExit) == 0 {
		return nil
	}

	exitNodes := make([]string, 0, len(hasExternalExit))
	for u := range hasExternalExit {
		exitNodes = append(exitNodes, u)
	}
	sort.Strings(exitNodes)

	importedSlice := make([]string, 0, len(importedSet))
	for id := range importedSet {
		importedSlice = append(importedSlice, id)
	}
	sort.Strings(importedSlice)

	// Step 3: ONE batched single-hop check for direct external incoming edges into hasExternalExit.
	// Any imported node unreachable from a direct external entry point cannot lie on a mixed cycle;
	// keeping ONE combined reverse BFS + DFS across all active imported nodes catches every
	// cross-group and multi-hop cycle in O(1) queries on typical acyclic imports.
	directEntrySet := make(map[string]bool)
	canReachActive := make(map[string]struct{})
	revExhausted := false
	nextRev := make([]string, 0)
	{
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT r.source_entry_id, r.target_entry_id
			FROM entry_references r
			INNER JOIN entries src ON src.id = r.source_entry_id
			WHERE r.site_id = $1
			  AND r.target_entry_id = ANY($2)
			  AND NOT (r.source_entry_id = ANY($3))
			  AND src.status != 'trashed'
		`, siteID, exitNodes, importedSlice)
		if err != nil {
			return mapPGErr(err)
		}
		for rows.Next() {
			var srcID, tgtID string
			if err := rows.Scan(&srcID, &tgtID); err != nil {
				rows.Close()
				return mapPGErr(err)
			}
			directEntrySet[tgtID] = true
			if !revExhausted {
				if _, seen := canReachActive[srcID]; !seen {
					if len(canReachActive) >= pgMaxCycleWalk {
						revExhausted = true
					} else {
						canReachActive[srcID] = struct{}{}
						nextRev = append(nextRev, srcID)
					}
				}
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return mapPGErr(err)
		}
		rows.Close()
	}
	if len(directEntrySet) == 0 {
		return nil
	}

	activeSet := make(map[string]bool, len(directEntrySet))
	activeQueue := make([]string, 0, len(directEntrySet))
	for id := range directEntrySet {
		activeSet[id] = true
		activeQueue = append(activeQueue, id)
	}
	for len(activeQueue) > 0 {
		curr := activeQueue[0]
		activeQueue = activeQueue[1:]
		for _, nxt := range importedOutgoing[curr] {
			if hasExternalExit[nxt] && !activeSet[nxt] {
				activeSet[nxt] = true
				activeQueue = append(activeQueue, nxt)
			}
		}
	}
	activeNodes := make([]string, 0, len(activeSet))
	for id := range activeSet {
		activeNodes = append(activeNodes, id)
	}
	sort.Strings(activeNodes)

	// Step 4: Finish ONE combined reverse BFS over external edges so every external vertex that
	// can reach ANY entry point in directEntrySet is recorded in canReachActive.
	rowLimit := pgMaxCycleWalk + 1
	revFrontier := nextRev
	for len(revFrontier) > 0 && !revExhausted {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT r.source_entry_id
			FROM entry_references r
			INNER JOIN entries src ON src.id = r.source_entry_id
			WHERE r.site_id = $1
			  AND r.target_entry_id = ANY($2)
			  AND NOT (r.source_entry_id = ANY($3))
			  AND src.status != 'trashed'
			LIMIT $4
		`, siteID, revFrontier, importedSlice, rowLimit)
		if err != nil {
			return mapPGErr(err)
		}
		nextHop := make([]string, 0)
		scanned := 0
		for rows.Next() {
			scanned++
			var srcID string
			if err := rows.Scan(&srcID); err != nil {
				rows.Close()
				return mapPGErr(err)
			}
			if _, seen := canReachActive[srcID]; !seen {
				if len(canReachActive) >= pgMaxCycleWalk {
					revExhausted = true
					break
				}
				canReachActive[srcID] = struct{}{}
				nextHop = append(nextHop, srcID)
			}
		}
		if !revExhausted {
			if err := rows.Err(); err != nil {
				rows.Close()
				return mapPGErr(err)
			}
			if scanned >= rowLimit {
				revExhausted = true
			}
		}
		rows.Close()
		revFrontier = nextHop
	}

	extOutgoingCache := make(map[string][]string)
	getExternalOutgoing := func(nodeID string) ([]string, error) {
		if edges, ok := extOutgoingCache[nodeID]; ok {
			return edges, nil
		}
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT r.target_entry_id
			FROM entry_references r
			INNER JOIN entries src ON src.id = r.source_entry_id
			WHERE r.site_id = $1 AND r.source_entry_id = $2 AND src.status != 'trashed'
		`, siteID, nodeID)
		if err != nil {
			return nil, mapPGErr(err)
		}
		var out []string
		for rows.Next() {
			var tgt string
			if err := rows.Scan(&tgt); err != nil {
				rows.Close()
				return nil, mapPGErr(err)
			}
			out = append(out, tgt)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, mapPGErr(err)
		}
		rows.Close()
		extOutgoingCache[nodeID] = out
		return out, nil
	}

	// Step 5: ONE combined 3-color DFS over activeNodes + reachable external subgraph.
	color := make(map[string]uint8, len(activeNodes))
	extVisitedCount := 0
	var dfs func(nodeID string) error
	dfs = func(nodeID string) error {
		_, isImported := importedSet[nodeID]
		if isImported {
			if !activeSet[nodeID] {
				color[nodeID] = 2
				return nil
			}
		} else {
			if !revExhausted {
				if _, canReturn := canReachActive[nodeID]; !canReturn {
					color[nodeID] = 2
					return nil
				}
			} else {
				extVisitedCount++
				if extVisitedCount > pgMaxCycleWalk {
					return fmt.Errorf("%w: import reference graph exceeded maximum external traversal limit of %d nodes", store.ErrReferenceGraphTooLarge, pgMaxCycleWalk)
				}
			}
		}

		color[nodeID] = 1
		var edges []string
		if isImported {
			edges = importedOutgoing[nodeID]
		} else {
			var err error
			edges, err = getExternalOutgoing(nodeID)
			if err != nil {
				return err
			}
		}
		for _, next := range edges {
			if color[next] == 1 {
				return fmt.Errorf("%w: circular reference path involving %q", store.ErrReferenceCycle, next)
			}
			if color[next] == 0 {
				if err := dfs(next); err != nil {
					return err
				}
			}
		}
		color[nodeID] = 2
		return nil
	}

	for _, id := range activeNodes {
		if color[id] == 0 {
			if err := dfs(id); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *entryStore) CreateAtomic(ctx context.Context, params store.EntryWriteParams) error {
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	tx, err := s.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin create entry tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	if err := createEntryTx(qctx, tx, params); err != nil {
		return err
	}
	if err := tx.Commit(qctx); err != nil {
		return fmt.Errorf("postgres: commit create entry tx: %w", err)
	}
	return nil
}

func createEntryTx(qctx context.Context, tx pgx.Tx, params store.EntryWriteParams) error {
	if params.Entry == nil {
		return errors.New("postgres: entry must not be nil")
	}
	e := params.Entry
	e.Normalize()

	draftJSON, err := json.Marshal(e.DraftData)
	if err != nil {
		return fmt.Errorf("postgres: marshal draft_data: %w", err)
	}
	var pubJSON []byte
	if e.PublishedData != nil {
		pubJSON, err = json.Marshal(e.PublishedData)
		if err != nil {
			return fmt.Errorf("postgres: marshal published_data: %w", err)
		}
	}
	createdByJSON, err := json.Marshal(e.CreatedBy)
	if err != nil {
		return fmt.Errorf("postgres: marshal created_by: %w", err)
	}
	updatedByJSON, err := json.Marshal(e.UpdatedBy)
	if err != nil {
		return fmt.Errorf("postgres: marshal updated_by: %w", err)
	}

	if err := pgLockPostTypeForEntryWriteTx(qctx, tx, e, params.ExpectedPostTypeSchemaVersion); err != nil {
		return err
	}

	if err := verifyPGReferencesTx(qctx, tx, e.SiteID, e.ID, params.References, params.VerifyReferenceTargets, params.VerifyReferenceCycles); err != nil {
		return err
	}

	_, err = tx.Exec(qctx, `
		INSERT INTO entries (
			id, site_id, post_type_id, post_type_slug, locale, translation_group_id,
			status, slug, last_published_slug, draft_slug, public_url, version, etag, schema_version_at_write,
			draft_data, published_data, display_label, label_key, search_key,
			published_at, published_updated_at, scheduled_at, unpublish_at, created_at, updated_at, trashed_at,
			created_by, updated_by
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10, $11, $12, $13, $14,
			$15::jsonb, $16::jsonb, $17, $18, $19,
			$20, $21, $22, $23, $24, $25, $26,
			$27::jsonb, $28::jsonb
		)
	`,
		e.ID, e.SiteID, e.PostTypeID, e.PostTypeSlug, e.Locale, e.TranslationGroupID,
		e.Status, e.Slug, e.LastPublishedSlug, e.DraftSlug, e.PublicURL, e.Version, e.ETag, e.SchemaVersionAtWrite,
		draftJSON, pubJSON, e.DisplayLabel, e.LabelKey, e.SearchKey,
		utcPtr(e.PublishedAt), utcPtr(e.PublishedUpdatedAt), utcPtr(e.ScheduledAt), utcPtr(e.UnpublishAt),
		e.CreatedAt.UTC(), e.UpdatedAt.UTC(), utcPtr(e.TrashedAt),
		createdByJSON, updatedByJSON,
	)
	if err != nil {
		return mapPGErr(err)
	}

	if err := pgApplyEntrySecondaryWritesBatchTx(qctx, tx, e, params, false); err != nil {
		return err
	}
	if params.Redirect != nil || (params.CollapseRedirectFrom != "" && params.CollapseRedirectTo != "") {
		if err := pgApplyEntryRedirectsTx(qctx, tx, params); err != nil {
			return err
		}
	}

	return nil
}

func (s *entryStore) UpdateAtomic(ctx context.Context, params store.EntryWriteParams) error {
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	tx, err := s.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin update entry tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	if err := updateEntryTx(qctx, tx, params); err != nil {
		return err
	}
	if err := tx.Commit(qctx); err != nil {
		return fmt.Errorf("postgres: commit update entry tx: %w", err)
	}
	return nil
}

func updateEntryTx(qctx context.Context, tx pgx.Tx, params store.EntryWriteParams) error {
	if params.Entry == nil {
		return errors.New("postgres: entry must not be nil")
	}
	e := params.Entry
	e.Normalize()

	draftJSON, err := json.Marshal(e.DraftData)
	if err != nil {
		return fmt.Errorf("postgres: marshal draft_data: %w", err)
	}
	var pubJSON []byte
	if e.PublishedData != nil {
		pubJSON, err = json.Marshal(e.PublishedData)
		if err != nil {
			return fmt.Errorf("postgres: marshal published_data: %w", err)
		}
	}
	updatedByJSON, err := json.Marshal(e.UpdatedBy)
	if err != nil {
		return fmt.Errorf("postgres: marshal updated_by: %w", err)
	}

	if err := pgLockPostTypeForEntryWriteTx(qctx, tx, e, params.ExpectedPostTypeSchemaVersion); err != nil {
		return err
	}

	if !params.PreserveExistingRefs {
		if err := verifyPGReferencesTx(qctx, tx, e.SiteID, e.ID, params.References, params.VerifyReferenceTargets, params.VerifyReferenceCycles); err != nil {
			return err
		}
	}

	if params.CheckIncomingStrongRefs {
		var locked int
		if err := tx.QueryRow(qctx, `SELECT 1 FROM entries WHERE id = $1 AND site_id = $2 FOR UPDATE`, e.ID, e.SiteID).Scan(&locked); err != nil {
			return mapPGErr(err)
		}
		var refExists int
		err := tx.QueryRow(qctx, `
			SELECT 1
			FROM entry_references r
			INNER JOIN entries src ON src.id = r.source_entry_id AND src.site_id = r.site_id
			WHERE r.site_id = $1
			  AND r.target_entry_id = $2
			  AND r.source_entry_id != $3
			  AND r.integrity = 'strong'
			  AND src.status != 'trashed'
			LIMIT 1
		`, e.SiteID, e.ID, e.ID).Scan(&refExists)
		if err == nil {
			return fmt.Errorf("%w: entry has incoming strong references", store.ErrConflict)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return mapPGErr(err)
		}
	}

	ab := &pgArgBuilder{}
	setClause := fmt.Sprintf(`
			locale = %s,
			translation_group_id = %s,
			status = %s,
			slug = %s,
			last_published_slug = %s,
			draft_slug = %s,
			public_url = %s,
			version = %s,
			etag = %s,
			schema_version_at_write = %s,
			draft_data = %s::jsonb,
			published_data = %s::jsonb,
			display_label = %s,
			label_key = %s,
			search_key = %s,
			published_at = %s,
			published_updated_at = %s,
			scheduled_at = %s,
			unpublish_at = %s,
			updated_at = %s,
			trashed_at = %s,
			updated_by = %s::jsonb
	`,
		ab.add(e.Locale), ab.add(e.TranslationGroupID), ab.add(e.Status),
		ab.add(e.Slug), ab.add(e.LastPublishedSlug), ab.add(e.DraftSlug), ab.add(e.PublicURL),
		ab.add(e.Version), ab.add(e.ETag), ab.add(e.SchemaVersionAtWrite),
		ab.add(draftJSON), ab.add(pubJSON), ab.add(e.DisplayLabel), ab.add(e.LabelKey), ab.add(e.SearchKey),
		ab.add(utcPtr(e.PublishedAt)), ab.add(utcPtr(e.PublishedUpdatedAt)),
		ab.add(utcPtr(e.ScheduledAt)), ab.add(utcPtr(e.UnpublishAt)),
		ab.add(e.UpdatedAt.UTC()), ab.add(utcPtr(e.TrashedAt)), ab.add(updatedByJSON),
	)
	whereClause := fmt.Sprintf("WHERE id = %s AND site_id = %s", ab.add(e.ID), ab.add(e.SiteID))
	if params.ExpectedVersion > 0 {
		whereClause += " AND version = " + ab.add(params.ExpectedVersion)
	}
	if len(params.ExpectedStatuses) > 0 {
		whereClause += " AND status = ANY(" + ab.add(params.ExpectedStatuses) + ")"
	}

	tag, err := tx.Exec(qctx, `UPDATE entries SET `+setClause+whereClause, ab.args...)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		var curVersion int
		var curStatus string
		checkErr := tx.QueryRow(qctx, `SELECT version, status FROM entries WHERE id = $1 AND site_id = $2`, e.ID, e.SiteID).Scan(&curVersion, &curStatus)
		if checkErr == nil {
			if params.ExpectedVersion > 0 && curVersion != params.ExpectedVersion {
				return store.ErrVersionConflict
			}
			if len(params.ExpectedStatuses) > 0 {
				allowed := false
				for _, st := range params.ExpectedStatuses {
					if curStatus == st {
						allowed = true
						break
					}
				}
				if !allowed {
					return fmt.Errorf("%w: entry status %q does not allow transition to %q", store.ErrInvalidStateTransition, curStatus, e.Status)
				}
			}
			return store.ErrVersionConflict
		}
		if errors.Is(checkErr, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		return mapPGErr(checkErr)
	}

	if err := pgApplyEntrySecondaryWritesBatchTx(qctx, tx, e, params, true); err != nil {
		return err
	}
	if params.Redirect != nil || (params.CollapseRedirectFrom != "" && params.CollapseRedirectTo != "") {
		if err := pgApplyEntryRedirectsTx(qctx, tx, params); err != nil {
			return err
		}
	}

	return nil
}

// pgApplyEntrySecondaryWritesBatchTx pipelines all secondary-table mutations for a single
// entry create/update (version snapshot, field index, references, media refs, unique values,
// preview token revocation, redirect clears, outbox event, and audit log) into one pgx.Batch
// network round-trip inside the active transaction while preserving exact error mapping.
func pgApplyEntrySecondaryWritesBatchTx(ctx context.Context, tx pgx.Tx, e *domain.Entry, params store.EntryWriteParams, isUpdate bool) error {
	batch := &pgx.Batch{}
	var uniqueValOpIdx []bool
	queue := func(isUniqueVal bool, sql string, args ...any) {
		batch.Queue(sql, args...)
		uniqueValOpIdx = append(uniqueValOpIdx, isUniqueVal)
	}

	if params.Version != nil {
		v := params.Version
		snap := v.DataSnapshot
		if snap == nil {
			snap = map[string]any{}
		}
		snapJSON, err := json.Marshal(snap)
		if err != nil {
			return fmt.Errorf("postgres: marshal version data_snapshot: %w", err)
		}
		actorJSON, err := json.Marshal(v.Actor)
		if err != nil {
			return fmt.Errorf("postgres: marshal version actor: %w", err)
		}
		queue(false, `
			INSERT INTO entry_versions (
				id, entry_id, site_id, version, status, data_snapshot,
				diff_summary, commit_message, actor, idempotency_key, created_at
			) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9::jsonb, $10, $11)
		`,
			v.ID, v.EntryID, v.SiteID, v.Version, v.Status, snapJSON,
			v.DiffSummary, v.CommitMessage, actorJSON, v.IdempotencyKey, v.CreatedAt.UTC(),
		)
	}

	if isUpdate {
		queue(false, `DELETE FROM entry_field_index WHERE entry_id = $1`, e.ID)
	}
	for _, r := range params.FieldIndex {
		queue(false, `
			INSERT INTO entry_field_index (
				site_id, post_type_id, entry_id, field_key,
				value_text, value_num, value_bool, value_time
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`, r.SiteID, r.PostTypeID, r.EntryID, r.FieldKey, r.ValueText, r.ValueNum, r.ValueBool, utcPtr(r.ValueTime))
	}

	if !isUpdate || !params.PreserveExistingRefs {
		if isUpdate {
			queue(false, `DELETE FROM entry_references WHERE site_id = $1 AND source_entry_id = $2`, e.SiteID, e.ID)
		}
		for _, r := range params.References {
			queue(false, `
				INSERT INTO entry_references (
					site_id, source_entry_id, source_post_type_slug, field_key,
					target_entry_id, target_post_type_slug, integrity, snapshot
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			`, r.SiteID, r.SourceEntryID, r.SourcePostTypeSlug, r.FieldKey, r.TargetEntryID, r.TargetPostTypeSlug, r.Integrity, normalizeSnapshot(r.Snapshot))
		}
		if isUpdate {
			queue(false, `DELETE FROM entry_media_refs WHERE entry_id = $1`, e.ID)
		}
		for _, r := range params.MediaRefs {
			queue(false, `
				INSERT INTO entry_media_refs (site_id, entry_id, field_key, media_asset_id, kind, snapshot)
				VALUES ($1, $2, $3, $4, $5, $6)
			`, r.SiteID, r.EntryID, r.FieldKey, r.MediaAssetID, r.Kind, normalizeSnapshot(r.Snapshot))
		}
	}

	if !isUpdate || params.ReplaceUniqueValues || len(params.UniqueValues) > 0 {
		if isUpdate {
			queue(false, `DELETE FROM entry_unique_values WHERE entry_id = $1`, e.ID)
		}
		if len(params.UniqueValues) > 0 {
			seen := make(map[pgUniqueValueKey]struct{}, len(params.UniqueValues))
			for _, r := range params.UniqueValues {
				siteID := r.SiteID
				if siteID == "" {
					siteID = e.SiteID
				}
				postTypeID := r.PostTypeID
				if postTypeID == "" {
					postTypeID = e.PostTypeID
				}
				locale := r.Locale
				if locale == "" {
					locale = e.Locale
				}
				entryID := r.EntryID
				if entryID == "" {
					entryID = e.ID
				}
				k := pgUniqueValueKey{
					siteID:     siteID,
					postTypeID: postTypeID,
					locale:     locale,
					fieldKey:   r.FieldKey,
					valueKey:   r.ValueKey,
				}
				if _, dup := seen[k]; dup {
					continue
				}
				seen[k] = struct{}{}
				queue(true, `
					INSERT INTO entry_unique_values (
						site_id, post_type_id, locale, field_key, value_key, entry_id
					) VALUES ($1, $2, $3, $4, $5, $6)
				`, siteID, postTypeID, locale, r.FieldKey, r.ValueKey, entryID)
			}
		}
	}

	if isUpdate && params.RevokePreviewTokens {
		revAt := params.RevokePreviewTokensAt
		if revAt.IsZero() {
			revAt = e.UpdatedAt
		}
		if revAt.IsZero() {
			revAt = time.Now().UTC()
		}
		queue(false, `
			UPDATE preview_tokens
			SET revoked_at = $1
			WHERE site_id = $2 AND entry_id = $3 AND revoked_at IS NULL
		`, revAt.UTC(), e.SiteID, e.ID)
	}

	// Queue simple redirect clears directly in the batch when no redirect upsert/collapse is needed.
	if params.Redirect == nil && (params.CollapseRedirectFrom == "" || params.CollapseRedirectTo == "") {
		clearPaths := make([]string, 0, 3)
		addClear := func(p string) {
			p = strings.TrimSpace(p)
			if p == "" {
				return
			}
			for _, existing := range clearPaths {
				if existing == p {
					return
				}
			}
			clearPaths = append(clearPaths, p)
		}
		if params.ClearRedirectFromPath != "" {
			addClear(params.ClearRedirectFromPath)
		}
		if e.Status == domain.EntryStatusPublished && e.PublicURL != "" {
			addClear(extractRedirectPath(e.PublicURL))
			addClear(e.PublicURL)
		}
		for _, p := range clearPaths {
			queue(false, `DELETE FROM redirects WHERE site_id = $1 AND from_path = $2`, e.SiteID, p)
		}
	}

	if params.Outbox != nil {
		ev := params.Outbox
		ev.Normalize()
		if !domain.IsValidOutboxStatus(ev.Status) {
			return fmt.Errorf("postgres: invalid outbox status %q", ev.Status)
		}
		keysJSON, err := json.Marshal(ev.SurrogateKeys)
		if err != nil {
			return fmt.Errorf("postgres: marshal outbox surrogate_keys: %w", err)
		}
		createdAt := ev.CreatedAt
		if createdAt.IsZero() {
			createdAt = time.Now().UTC()
		}
		nextAt := ev.NextAttemptAt
		if nextAt.IsZero() {
			nextAt = createdAt
		}
		queue(false, `
			INSERT INTO outbox_events (
				id, site_id, event_type, resource_type, resource_id, payload, surrogate_keys,
				status, attempts, next_attempt_at, last_error, created_at, processed_at,
				lease_holder, lease_token, lease_expires_at
			) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, $10, $11, $12, $13, $14, $15, $16)
		`,
			ev.ID, ev.SiteID, ev.EventType, ev.ResourceType, ev.ResourceID, []byte(ev.Payload), keysJSON,
			ev.Status, ev.Attempts, truncMicros(nextAt), ev.LastError,
			truncMicros(createdAt), truncMicrosPtr(ev.ProcessedAt),
			ev.LeaseHolder, ev.LeaseToken, truncMicrosPtr(ev.LeaseExpiresAt),
		)
	}

	if params.AuditLog != nil {
		al := params.AuditLog
		al.Normalize()
		queue(false, `
			INSERT INTO audit_logs (
				id, organization_id, site_id, actor_kind, actor_id, actor_name,
				action, resource_type, resource_id, diff_summary,
				ip_address, user_agent, idempotency_key, created_at
			) VALUES (
				$1, $2, $3, $4, $5, $6,
				$7, $8, $9, $10::jsonb,
				$11, $12, $13, $14
			)
		`,
			al.ID, al.OrganizationID, al.SiteID, string(al.ActorKind), al.ActorID, al.ActorName,
			al.Action, al.ResourceType, al.ResourceID, []byte(al.DiffSummary),
			al.IPAddress, al.UserAgent, al.IdempotencyKey, al.CreatedAt.UTC(),
		)
	}

	if batch.Len() == 0 {
		return nil
	}
	br := tx.SendBatch(ctx, batch)
	for i := 0; i < batch.Len(); i++ {
		if _, err := br.Exec(); err != nil {
			_ = br.Close()
			if uniqueValOpIdx[i] {
				return mapPGUniqueValueErr(err)
			}
			return mapPGErr(err)
		}
	}
	return mapPGErr(br.Close())
}

func pgInsertFieldIndexTx(ctx context.Context, tx pgx.Tx, rows []domain.EntryFieldIndexRow) error {
	if len(rows) == 0 {
		return nil
	}
	for start := 0; start < len(rows); start += pgBatchChunkSize {
		end := start + pgBatchChunkSize
		if end > len(rows) {
			end = len(rows)
		}
		batch := &pgx.Batch{}
		for _, r := range rows[start:end] {
			batch.Queue(`
				INSERT INTO entry_field_index (
					site_id, post_type_id, entry_id, field_key,
					value_text, value_num, value_bool, value_time
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			`, r.SiteID, r.PostTypeID, r.EntryID, r.FieldKey, r.ValueText, r.ValueNum, r.ValueBool, utcPtr(r.ValueTime))
		}
		br := tx.SendBatch(ctx, batch)
		for i := 0; i < batch.Len(); i++ {
			if _, err := br.Exec(); err != nil {
				_ = br.Close()
				return mapPGErr(err)
			}
		}
		if err := br.Close(); err != nil {
			return mapPGErr(err)
		}
	}
	return nil
}

func pgInsertUniqueValueBatchTx(ctx context.Context, tx pgx.Tx, rows []domain.EntryUniqueValueRow) error {
	if len(rows) == 0 {
		return nil
	}
	const chunkSize = 2000
	for start := 0; start < len(rows); start += chunkSize {
		end := min(start+chunkSize, len(rows))
		chunk := rows[start:end]
		siteIDs := make([]string, len(chunk))
		ptIDs := make([]string, len(chunk))
		locales := make([]string, len(chunk))
		fieldKeys := make([]string, len(chunk))
		valueKeys := make([]string, len(chunk))
		entryIDs := make([]string, len(chunk))
		for i, r := range chunk {
			siteIDs[i] = r.SiteID
			ptIDs[i] = r.PostTypeID
			locales[i] = r.Locale
			fieldKeys[i] = r.FieldKey
			valueKeys[i] = r.ValueKey
			entryIDs[i] = r.EntryID
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO entry_unique_values (
				site_id, post_type_id, locale, field_key, value_key, entry_id
			)
			SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[])
		`, siteIDs, ptIDs, locales, fieldKeys, valueKeys, entryIDs); err != nil {
			return mapPGUniqueValueErr(err)
		}
	}
	return nil
}

func pgInsertReferencesTx(ctx context.Context, tx pgx.Tx, rows []domain.EntryReferenceRow) error {
	for _, r := range rows {
		_, err := tx.Exec(ctx, `
			INSERT INTO entry_references (
				site_id, source_entry_id, source_post_type_slug, field_key,
				target_entry_id, target_post_type_slug, integrity, snapshot
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`, r.SiteID, r.SourceEntryID, r.SourcePostTypeSlug, r.FieldKey, r.TargetEntryID, r.TargetPostTypeSlug, r.Integrity, normalizeSnapshot(r.Snapshot))
		if err != nil {
			return mapPGErr(err)
		}
	}
	return nil
}

type pgUniqueValueKey struct {
	siteID     string
	postTypeID string
	locale     string
	fieldKey   string
	valueKey   string
}

func pgApplyEntryRedirectsTx(ctx context.Context, tx pgx.Tx, params store.EntryWriteParams) error {
	siteID := params.Entry.SiteID
	clearPaths := make([]string, 0, 3)
	addClear := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		for _, existing := range clearPaths {
			if existing == p {
				return
			}
		}
		clearPaths = append(clearPaths, p)
	}
	if params.ClearRedirectFromPath != "" {
		addClear(params.ClearRedirectFromPath)
	}
	if params.Entry.Status == domain.EntryStatusPublished && params.Entry.PublicURL != "" {
		addClear(extractRedirectPath(params.Entry.PublicURL))
		addClear(params.Entry.PublicURL)
	}
	if params.Redirect != nil && params.Redirect.ToPath != "" {
		addClear(params.Redirect.ToPath)
	}
	for _, p := range clearPaths {
		if _, err := tx.Exec(ctx, `DELETE FROM redirects WHERE site_id = $1 AND from_path = $2`, siteID, p); err != nil {
			return mapPGErr(err)
		}
	}

	collapsedFrom := ""
	collapsedTo := ""
	if params.CollapseRedirectFrom != "" && params.CollapseRedirectTo != "" && params.CollapseRedirectFrom != params.CollapseRedirectTo {
		if _, err := tx.Exec(ctx, `
			UPDATE redirects
			SET to_path = $1
			WHERE site_id = $2 AND to_path = $3 AND from_path != $4
		`, params.CollapseRedirectTo, siteID, params.CollapseRedirectFrom, params.CollapseRedirectTo); err != nil {
			return mapPGErr(err)
		}
		collapsedFrom = params.CollapseRedirectFrom
		collapsedTo = params.CollapseRedirectTo
	}

	if params.Redirect != nil {
		rSiteID := params.Redirect.SiteID
		if rSiteID == "" {
			rSiteID = siteID
		}
		if params.Redirect.FromPath != "" && params.Redirect.ToPath != "" && params.Redirect.FromPath != params.Redirect.ToPath {
			if params.Redirect.FromPath != collapsedFrom || params.Redirect.ToPath != collapsedTo {
				if _, err := tx.Exec(ctx, `
					UPDATE redirects
					SET to_path = $1
					WHERE site_id = $2 AND to_path = $3 AND from_path != $4
				`, params.Redirect.ToPath, rSiteID, params.Redirect.FromPath, params.Redirect.ToPath); err != nil {
					return mapPGErr(err)
				}
			}
			if err := pgUpsertRedirectTx(ctx, tx, params.Redirect); err != nil {
				return err
			}
		}
	}
	return nil
}

func pgUpsertRedirectTx(ctx context.Context, tx pgx.Tx, red *domain.Redirect) error {
	var entryID *string
	if red.EntryID != "" {
		entryID = &red.EntryID
	}
	code := red.StatusCode
	if code == 0 {
		code = 301
	}
	var storedID string
	err := tx.QueryRow(ctx, `
		INSERT INTO redirects (id, site_id, from_path, to_path, entry_id, status_code, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (site_id, from_path) DO UPDATE SET
			to_path = EXCLUDED.to_path,
			entry_id = EXCLUDED.entry_id,
			status_code = EXCLUDED.status_code,
			created_at = EXCLUDED.created_at
		RETURNING id
	`, red.ID, red.SiteID, red.FromPath, red.ToPath, entryID, code, red.CreatedAt.UTC()).Scan(&storedID)
	if err != nil {
		return mapPGErr(err)
	}
	red.ID = storedID
	red.StatusCode = code
	return nil
}

func (s *entryStore) GetByID(ctx context.Context, siteID, id string) (*domain.Entry, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := s.pool.QueryRow(qctx, `
		SELECT `+pgEntrySelectCols+`
		FROM entries e
		WHERE e.site_id = $1 AND e.id = $2
	`, siteID, id)
	return scanPGEntry(row)
}

func (s *entryStore) GetBySlug(ctx context.Context, siteID, postTypeSlug, locale, slug string) (*domain.Entry, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	ab := &pgArgBuilder{}
	q := `SELECT ` + pgEntrySelectCols + ` FROM entries e WHERE e.site_id = ` + ab.add(siteID) +
		` AND e.post_type_slug = ` + ab.add(postTypeSlug) +
		` AND e.slug = ` + ab.add(slug) +
		` AND e.status != 'trashed'`
	if locale != "" {
		q += ` AND e.locale = ` + ab.add(locale)
	}
	q += ` ORDER BY e.created_at ASC, e.id ASC LIMIT 1`
	return scanPGEntry(s.pool.QueryRow(qctx, q, ab.args...))
}

func (s *entryStore) GetPublishedBySlug(ctx context.Context, siteID, postTypeID, slug, locale string) (*domain.Entry, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	ab := &pgArgBuilder{}
	q := `SELECT ` + pgEntrySelectCols + ` FROM entries e WHERE e.site_id = ` + ab.add(siteID) +
		` AND e.post_type_id = ` + ab.add(postTypeID) +
		` AND e.slug = ` + ab.add(slug) +
		` AND e.status = 'published' AND e.published_data IS NOT NULL`
	if locale != "" {
		q += ` AND e.locale = ` + ab.add(locale)
	}
	q += ` ORDER BY e.created_at ASC, e.id ASC LIMIT 1`
	return scanPGEntry(s.pool.QueryRow(qctx, q, ab.args...))
}

func (s *entryStore) GetByIDs(ctx context.Context, siteID string, ids []string) ([]domain.Entry, error) {
	if len(ids) == 0 {
		return []domain.Entry{}, nil
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := s.pool.Query(qctx, `
		SELECT `+pgEntrySelectCols+`
		FROM entries e
		WHERE e.site_id = $1 AND e.id = ANY($2)
	`, siteID, ids)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.Entry, 0, len(ids))
	for rows.Next() {
		e, err := scanPGEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (s *entryStore) List(ctx context.Context, query store.EntryListQuery) (store.EntryListResult, error) {
	limit := query.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	sortSpec := query.Sort
	if sortSpec.Field == "" {
		sortSpec = store.EntrySort{
			Field:     "createdAt",
			Desc:      true,
			ValueType: store.IndexValueSystemTime,
		}
	}

	ab := &pgArgBuilder{}
	var (
		joinClause string
		sortExpr   string
		customSort bool
	)

	switch sortSpec.Field {
	case "createdAt":
		sortExpr = "e.created_at"
	case "updatedAt":
		sortExpr = "e.updated_at"
	case "publishedAt":
		sortExpr = "e.published_at"
	case "slug":
		sortExpr = "e.slug"
	case "displayLabel":
		sortExpr = "e.label_key"
	default:
		customSort = true
		aggFn := "MIN"
		if sortSpec.Desc {
			aggFn = "MAX"
		}
		col := "value_text"
		switch sortSpec.ValueType {
		case store.IndexValueNum:
			col = "value_num"
		case store.IndexValueBool:
			// PostgreSQL has bool_or/bool_and instead of MIN/MAX on boolean
			if sortSpec.Desc {
				aggFn = "BOOL_OR"
			} else {
				aggFn = "BOOL_AND"
			}
			col = "value_bool"
		case store.IndexValueTime:
			col = "value_time"
		}
		joinClause = fmt.Sprintf(`
			LEFT JOIN (
				SELECT entry_id, %s(%s) AS sort_val
				FROM entry_field_index
				WHERE site_id = %s AND post_type_id = %s AND field_key = %s
				GROUP BY entry_id
			) sf ON sf.entry_id = e.id
		`, aggFn, col, ab.add(query.SiteID), ab.add(query.PostTypeID), ab.add(sortSpec.Field))
		sortExpr = "sf.sort_val"
	}

	whereParts := []string{"e.site_id = " + ab.add(query.SiteID)}

	if query.PostTypeID != "" {
		whereParts = append(whereParts, "e.post_type_id = "+ab.add(query.PostTypeID))
	} else if query.PostTypeSlug != "" {
		whereParts = append(whereParts, "e.post_type_slug = "+ab.add(query.PostTypeSlug))
	}

	switch {
	case query.PublishedOnly:
		whereParts = append(whereParts, "e.status = 'published' AND e.published_data IS NOT NULL")
	case len(query.Statuses) > 0:
		whereParts = append(whereParts, "e.status = ANY("+ab.add(query.Statuses)+")")
	case !query.IncludeTrashed:
		whereParts = append(whereParts, "e.status != 'trashed'")
	}

	publishedOnly := query.PublishedOnly || (len(query.Statuses) == 1 && query.Statuses[0] == domain.EntryStatusPublished)

	if query.Locale != "" {
		whereParts = append(whereParts, "e.locale = "+ab.add(query.Locale))
	}

	if query.SearchFolded != "" {
		p := ab.add("%" + escapeLike(query.SearchFolded) + "%")
		whereParts = append(whereParts, fmt.Sprintf(`(e.label_key LIKE %s ESCAPE '\' OR e.search_key LIKE %s ESCAPE '\' OR LOWER(e.slug) LIKE %s ESCAPE '\')`, p, p, p))
	}

	for _, f := range query.Filters {
		clause, err := buildPGFilterClause(ab, f, publishedOnly)
		if err != nil {
			return store.EntryListResult{}, err
		}
		if clause != "" {
			whereParts = append(whereParts, clause)
		}
	}

	sortNotNull := !customSort && sortSpec.Field != "publishedAt"
	cmpOp := ">"
	dirSQL := "ASC"
	if sortSpec.Desc {
		cmpOp = "<"
		dirSQL = "DESC"
	}
	if query.Cursor != nil {
		if query.Cursor.SortNull {
			whereParts = append(whereParts, fmt.Sprintf("(%s IS NULL AND e.id %s %s)", sortExpr, cmpOp, ab.add(query.Cursor.ID)))
		} else {
			cv, err := pgCursorVal(sortSpec, query.Cursor)
			if err != nil {
				return store.EntryListResult{}, err
			}
			pVal := ab.add(cv)
			pID := ab.add(query.Cursor.ID)
			if sortNotNull {
				whereParts = append(whereParts, fmt.Sprintf("((%s, e.id) %s (%s, %s))", sortExpr, cmpOp, pVal, pID))
			} else {
				whereParts = append(whereParts, fmt.Sprintf("((%s %s %s) OR (%s = %s AND e.id %s %s) OR (%s IS NULL))", sortExpr, cmpOp, pVal, sortExpr, pVal, cmpOp, pID, sortExpr))
			}
		}
	}

	selectExtra := ""
	if customSort {
		selectExtra = ", sf.sort_val"
	}

	orderByClause := fmt.Sprintf("CASE WHEN %s IS NULL THEN 1 ELSE 0 END ASC, %s %s, e.id %s", sortExpr, sortExpr, dirSQL, dirSQL)
	if sortNotNull {
		orderByClause = fmt.Sprintf("%s %s, e.id %s", sortExpr, dirSQL, dirSQL)
	}

	limitPlaceholder := ab.add(limit + 1)
	sqlQuery := fmt.Sprintf(`
		SELECT %s%s
		FROM entries e
		%s
		WHERE %s
		ORDER BY %s
		LIMIT %s
	`, pgEntrySelectCols, selectExtra, joinClause, strings.Join(whereParts, " AND "), orderByClause, limitPlaceholder)

	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	rows, err := s.pool.Query(qctx, sqlQuery, ab.args...)
	if err != nil {
		return store.EntryListResult{}, mapPGErr(err)
	}
	defer rows.Close()

	entries := make([]domain.Entry, 0, limit)
	sortVals := make([]any, 0, limit)

	for rows.Next() {
		if customSort {
			e, sv, err := scanPGEntryWithSortVal(rows, sortSpec.ValueType)
			if err != nil {
				return store.EntryListResult{}, err
			}
			entries = append(entries, *e)
			sortVals = append(sortVals, sv)
		} else {
			e, err := scanPGEntry(rows)
			if err != nil {
				return store.EntryListResult{}, err
			}
			entries = append(entries, *e)
		}
	}
	if err := rows.Err(); err != nil {
		return store.EntryListResult{}, mapPGErr(err)
	}

	res := store.EntryListResult{}
	if len(entries) > limit {
		res.HasMore = true
		entries = entries[:limit]
		if customSort {
			sortVals = sortVals[:limit]
		}
		last := entries[len(entries)-1]
		var lastSV any
		if customSort {
			lastSV = sortVals[len(sortVals)-1]
		}
		res.NextCursor = store.EncodeEntryCursor(buildPGEntryCursor(sortSpec, last, customSort, lastSV))
	}
	res.Entries = entries
	return res, nil
}

func buildPGFilterClause(ab *pgArgBuilder, f store.EntryFilter, publishedOnly bool) (string, error) {
	switch f.ValueType {
	case store.IndexValueSystemText:
		col := ""
		switch f.Field {
		case "locale":
			col = "e.locale"
		case "slug":
			col = "e.slug"
		case "status":
			col = "e.status"
		default:
			return "", fmt.Errorf("unsupported system text filter %q", f.Field)
		}
		return buildPGTextOp(ab, col, f.Op, f.Values)

	case store.IndexValueSystemTime:
		col := ""
		switch f.Field {
		case "publishedAt":
			col = "e.published_at"
		case "createdAt":
			col = "e.created_at"
		case "updatedAt":
			col = "e.updated_at"
		default:
			return "", fmt.Errorf("unsupported system time filter %q", f.Field)
		}
		return buildPGTimeOp(ab, col, f.Op, f.Values)

	case store.IndexValueRef:
		snapshotCond := ""
		if publishedOnly {
			snapshotCond = " AND r.snapshot = 'published'"
		}
		pField := ab.add(f.Field)
		if f.Op == "is_null" {
			return fmt.Sprintf(`NOT EXISTS (SELECT 1 FROM entry_references r WHERE r.site_id = e.site_id AND r.source_entry_id = e.id AND r.field_key = %s%s)`, pField, snapshotCond), nil
		}
		if f.Op == "eq" && len(f.Values) > 0 {
			return fmt.Sprintf(`EXISTS (SELECT 1 FROM entry_references r WHERE r.site_id = e.site_id AND r.source_entry_id = e.id AND r.field_key = %s AND r.target_entry_id = %s%s)`, pField, ab.add(f.Values[0]), snapshotCond), nil
		}
		if f.Op == "in" && len(f.Values) > 0 {
			return fmt.Sprintf(`EXISTS (SELECT 1 FROM entry_references r WHERE r.site_id = e.site_id AND r.source_entry_id = e.id AND r.field_key = %s AND r.target_entry_id = ANY(%s)%s)`, pField, ab.add(f.Values), snapshotCond), nil
		}
		return "", fmt.Errorf("unsupported reference filter op %q", f.Op)

	case store.IndexValueText:
		pField := ab.add(f.Field)
		cond, err := buildPGTextOp(ab, "fi.value_text", f.Op, f.Values)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf(`EXISTS (SELECT 1 FROM entry_field_index fi WHERE fi.entry_id = e.id AND fi.site_id = e.site_id AND fi.post_type_id = e.post_type_id AND fi.field_key = %s AND %s)`, pField, cond), nil

	case store.IndexValueNum:
		pField := ab.add(f.Field)
		cond, err := buildPGNumOp(ab, "fi.value_num", f.Op, f.Values)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf(`EXISTS (SELECT 1 FROM entry_field_index fi WHERE fi.entry_id = e.id AND fi.site_id = e.site_id AND fi.post_type_id = e.post_type_id AND fi.field_key = %s AND %s)`, pField, cond), nil

	case store.IndexValueBool:
		pField := ab.add(f.Field)
		cond, err := buildPGBoolOp(ab, "fi.value_bool", f.Op, f.Values)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf(`EXISTS (SELECT 1 FROM entry_field_index fi WHERE fi.entry_id = e.id AND fi.site_id = e.site_id AND fi.post_type_id = e.post_type_id AND fi.field_key = %s AND %s)`, pField, cond), nil

	case store.IndexValueTime:
		pField := ab.add(f.Field)
		cond, err := buildPGTimeOp(ab, "fi.value_time", f.Op, f.Values)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf(`EXISTS (SELECT 1 FROM entry_field_index fi WHERE fi.entry_id = e.id AND fi.site_id = e.site_id AND fi.post_type_id = e.post_type_id AND fi.field_key = %s AND %s)`, pField, cond), nil
	}
	return "", fmt.Errorf("unsupported filter value type %q", f.ValueType)
}

func buildPGTextOp(ab *pgArgBuilder, col, op string, vals []string) (string, error) {
	if len(vals) == 0 {
		return "", errors.New("filter value required")
	}
	switch op {
	case "eq":
		return col + " = " + ab.add(vals[0]), nil
	case "in":
		return col + " = ANY(" + ab.add(vals) + ")", nil
	case "contains":
		return fmt.Sprintf(`LOWER(%s) LIKE %s ESCAPE '\'`, col, ab.add("%"+escapeLike(strings.ToLower(vals[0]))+"%")), nil
	case "gte":
		return col + " >= " + ab.add(vals[0]), nil
	case "lte":
		return col + " <= " + ab.add(vals[0]), nil
	default:
		return "", fmt.Errorf("unsupported text filter op %q", op)
	}
}

func buildPGNumOp(ab *pgArgBuilder, col, op string, vals []string) (string, error) {
	if len(vals) == 0 {
		return "", errors.New("filter value required")
	}
	parseOne := func(s string) (float64, error) {
		return strconv.ParseFloat(strings.TrimSpace(s), 64)
	}
	switch op {
	case "eq":
		n, err := parseOne(vals[0])
		if err != nil {
			return "", err
		}
		return col + " = " + ab.add(n), nil
	case "gte":
		n, err := parseOne(vals[0])
		if err != nil {
			return "", err
		}
		return col + " >= " + ab.add(n), nil
	case "lte":
		n, err := parseOne(vals[0])
		if err != nil {
			return "", err
		}
		return col + " <= " + ab.add(n), nil
	case "in":
		nums := make([]float64, len(vals))
		for i, v := range vals {
			n, err := parseOne(v)
			if err != nil {
				return "", err
			}
			nums[i] = n
		}
		return col + " = ANY(" + ab.add(nums) + ")", nil
	default:
		return "", fmt.Errorf("unsupported number filter op %q", op)
	}
}

func buildPGBoolOp(ab *pgArgBuilder, col, op string, vals []string) (string, error) {
	if len(vals) == 0 {
		return "", errors.New("filter value required")
	}
	parseOne := func(s string) (bool, error) {
		b, err := strconv.ParseBool(strings.TrimSpace(s))
		if err != nil {
			return false, fmt.Errorf("invalid boolean filter value %q", s)
		}
		return b, nil
	}
	switch op {
	case "eq":
		b, err := parseOne(vals[0])
		if err != nil {
			return "", err
		}
		return col + " = " + ab.add(b), nil
	case "in":
		bools := make([]bool, len(vals))
		for i, raw := range vals {
			b, err := parseOne(raw)
			if err != nil {
				return "", err
			}
			bools[i] = b
		}
		return col + " = ANY(" + ab.add(bools) + ")", nil
	default:
		return "", fmt.Errorf("unsupported boolean filter op %q", op)
	}
}

func buildPGTimeOp(ab *pgArgBuilder, col, op string, vals []string) (string, error) {
	if len(vals) == 0 {
		return "", errors.New("filter value required")
	}
	parseOne := func(s string) (time.Time, error) {
		t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
		if err != nil {
			t, err = time.Parse("2006-01-02", strings.TrimSpace(s))
			if err != nil {
				return time.Time{}, err
			}
		}
		return t.UTC(), nil
	}
	switch op {
	case "eq":
		ts, err := parseOne(vals[0])
		if err != nil {
			return "", err
		}
		return col + " = " + ab.add(ts), nil
	case "gte":
		ts, err := parseOne(vals[0])
		if err != nil {
			return "", err
		}
		return col + " >= " + ab.add(ts), nil
	case "lte":
		ts, err := parseOne(vals[0])
		if err != nil {
			return "", err
		}
		return col + " <= " + ab.add(ts), nil
	case "in":
		times := make([]time.Time, len(vals))
		for i, v := range vals {
			ts, err := parseOne(v)
			if err != nil {
				return "", err
			}
			times[i] = ts
		}
		return col + " = ANY(" + ab.add(times) + ")", nil
	default:
		return "", fmt.Errorf("unsupported time filter op %q", op)
	}
}

func pgCursorVal(sortSpec store.EntrySort, c *store.EntryCursor) (any, error) {
	switch sortSpec.Field {
	case "createdAt", "updatedAt", "publishedAt":
		t, err := time.Parse(time.RFC3339Nano, c.SortTime)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid sort timestamp: %v", store.ErrInvalidCursor, err)
		}
		return t.UTC(), nil
	case "slug", "displayLabel":
		return c.SortText, nil
	default:
		switch sortSpec.ValueType {
		case store.IndexValueNum:
			if c.SortNum == nil {
				return nil, fmt.Errorf("%w: cursor missing numeric sort value", store.ErrInvalidCursor)
			}
			return *c.SortNum, nil
		case store.IndexValueBool:
			if c.SortBool == nil {
				return nil, fmt.Errorf("%w: cursor missing boolean sort value", store.ErrInvalidCursor)
			}
			return *c.SortBool, nil
		case store.IndexValueTime:
			t, err := time.Parse(time.RFC3339Nano, c.SortTime)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid sort timestamp: %v", store.ErrInvalidCursor, err)
			}
			return t.UTC(), nil
		default:
			return c.SortText, nil
		}
	}
}

func buildPGEntryCursor(sortSpec store.EntrySort, e domain.Entry, customSort bool, customVal any) store.EntryCursor {
	c := store.EntryCursor{
		SortField: sortSpec.Field,
		Desc:      sortSpec.Desc,
		ID:        e.ID,
	}
	if !customSort {
		switch sortSpec.Field {
		case "createdAt":
			c.SortTime = e.CreatedAt.UTC().Format(time.RFC3339Nano)
		case "updatedAt":
			c.SortTime = e.UpdatedAt.UTC().Format(time.RFC3339Nano)
		case "publishedAt":
			if e.PublishedAt == nil {
				c.SortNull = true
			} else {
				c.SortTime = e.PublishedAt.UTC().Format(time.RFC3339Nano)
			}
		case "slug":
			c.SortText = e.Slug
		case "displayLabel":
			c.SortText = e.LabelKey
		}
		return c
	}

	if customVal == nil {
		c.SortNull = true
		return c
	}
	switch v := customVal.(type) {
	case string:
		c.SortText = v
	case float64:
		c.SortNum = &v
	case bool:
		c.SortBool = &v
	case time.Time:
		c.SortTime = v.UTC().Format(time.RFC3339Nano)
	default:
		c.SortNull = true
	}
	return c
}

func (s *entryStore) CountByPostType(ctx context.Context, siteID, postTypeSlug string) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var count int64
	err := s.pool.QueryRow(qctx, `
		SELECT COUNT(*)
		FROM entries
		WHERE site_id = $1 AND post_type_slug = $2 AND status != 'trashed'
	`, siteID, postTypeSlug).Scan(&count)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return count, nil
}

func (s *entryStore) CountNonTrashedByPostTypeLocale(ctx context.Context, siteID, postTypeID, locale string) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var count int64
	err := s.pool.QueryRow(qctx, `
		SELECT COUNT(*)
		FROM entries
		WHERE site_id = $1 AND post_type_id = $2 AND locale = $3 AND status != 'trashed'
	`, siteID, postTypeID, locale).Scan(&count)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return count, nil
}

func (s *entryStore) SearchReferenceOptions(ctx context.Context, query store.ReferenceSearchQuery) (store.ReferenceSearchResult, error) {
	if len(query.TargetPostTypes) == 0 {
		return store.ReferenceSearchResult{Items: []store.ReferenceOption{}}, nil
	}
	limit := query.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var totalEligible int64
	if err := s.pool.QueryRow(qctx, `
		SELECT COUNT(*)
		FROM entries
		WHERE site_id = $1 AND post_type_slug = ANY($2) AND status != 'trashed'
	`, query.SiteID, query.TargetPostTypes).Scan(&totalEligible); err != nil {
		return store.ReferenceSearchResult{}, mapPGErr(err)
	}

	ab := &pgArgBuilder{}
	whereParts := []string{
		"site_id = " + ab.add(query.SiteID),
		"post_type_slug = ANY(" + ab.add(query.TargetPostTypes) + ")",
		"status != 'trashed'",
	}
	if query.FoldedQuery != "" {
		p := ab.add("%" + escapeLike(query.FoldedQuery) + "%")
		whereParts = append(whereParts, fmt.Sprintf(`(label_key LIKE %s ESCAPE '\' OR search_key LIKE %s ESCAPE '\' OR LOWER(slug) LIKE %s ESCAPE '\')`, p, p, p))
	}
	if query.Cursor != nil {
		pLabel := ab.add(query.Cursor.LabelKey)
		pID := ab.add(query.Cursor.ID)
		whereParts = append(whereParts, fmt.Sprintf(`(label_key > %s OR (label_key = %s AND id > %s))`, pLabel, pLabel, pID))
	}
	pLimit := ab.add(limit + 1)

	rows, err := s.pool.Query(qctx, `
		SELECT id, post_type_slug, slug, display_label, status, label_key
		FROM entries
		WHERE `+strings.Join(whereParts, " AND ")+`
		ORDER BY label_key ASC, id ASC
		LIMIT `+pLimit, ab.args...)
	if err != nil {
		return store.ReferenceSearchResult{}, mapPGErr(err)
	}
	defer rows.Close()

	items := make([]store.ReferenceOption, 0, limit)
	for rows.Next() {
		var opt store.ReferenceOption
		if err := rows.Scan(&opt.ID, &opt.PostType, &opt.Slug, &opt.DisplayLabel, &opt.Status, &opt.LabelKey); err != nil {
			return store.ReferenceSearchResult{}, mapPGErr(err)
		}
		items = append(items, opt)
	}
	if err := rows.Err(); err != nil {
		return store.ReferenceSearchResult{}, mapPGErr(err)
	}

	res := store.ReferenceSearchResult{
		TotalEligible: totalEligible,
	}
	if len(items) > limit {
		res.HasMore = true
		items = items[:limit]
		last := items[len(items)-1]
		res.NextCursor = store.EncodeReferenceCursor(store.ReferenceCursor{
			LabelKey: last.LabelKey,
			ID:       last.ID,
		})
	}
	res.Items = items
	return res, nil
}

func (s *entryStore) ListIncomingReferences(ctx context.Context, siteID, targetEntryID string) ([]domain.EntryReferenceRow, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := s.pool.Query(qctx, `
		SELECT r.site_id, r.source_entry_id, r.source_post_type_slug, r.field_key,
		       r.target_entry_id, r.target_post_type_slug, r.integrity, r.snapshot
		FROM entry_references r
		JOIN entries src ON src.id = r.source_entry_id
		WHERE r.site_id = $1 AND r.target_entry_id = $2 AND src.status != 'trashed'
		ORDER BY r.source_entry_id ASC, r.field_key ASC, r.snapshot ASC
	`, siteID, targetEntryID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.EntryReferenceRow, 0)
	for rows.Next() {
		var r domain.EntryReferenceRow
		if err := rows.Scan(&r.SiteID, &r.SourceEntryID, &r.SourcePostTypeSlug, &r.FieldKey, &r.TargetEntryID, &r.TargetPostTypeSlug, &r.Integrity, &r.Snapshot); err != nil {
			return nil, mapPGErr(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (s *entryStore) ListOutgoingReferences(ctx context.Context, siteID, sourceEntryID string) ([]domain.EntryReferenceRow, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := s.pool.Query(qctx, `
		SELECT r.site_id, r.source_entry_id, r.source_post_type_slug, r.field_key,
		       r.target_entry_id, r.target_post_type_slug, r.integrity, r.snapshot
		FROM entry_references r
		JOIN entries src ON src.id = r.source_entry_id
		WHERE r.site_id = $1 AND r.source_entry_id = $2 AND src.status != 'trashed'
		ORDER BY r.field_key ASC, r.target_entry_id ASC, r.snapshot ASC
	`, siteID, sourceEntryID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.EntryReferenceRow, 0)
	for rows.Next() {
		var r domain.EntryReferenceRow
		if err := rows.Scan(&r.SiteID, &r.SourceEntryID, &r.SourcePostTypeSlug, &r.FieldKey, &r.TargetEntryID, &r.TargetPostTypeSlug, &r.Integrity, &r.Snapshot); err != nil {
			return nil, mapPGErr(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (s *entryStore) ListVersions(ctx context.Context, siteID, entryID string, limit int) ([]domain.EntryVersion, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := s.pool.Query(qctx, `
		SELECT id, entry_id, site_id, version, status, data_snapshot,
		       diff_summary, commit_message, actor, idempotency_key, created_at
		FROM entry_versions
		WHERE site_id = $1 AND entry_id = $2
		ORDER BY version DESC
		LIMIT $3
	`, siteID, entryID, limit)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.EntryVersion, 0)
	for rows.Next() {
		v, err := scanPGEntryVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (s *entryStore) GetVersion(ctx context.Context, siteID, entryID string, version int) (*domain.EntryVersion, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := s.pool.QueryRow(qctx, `
		SELECT id, entry_id, site_id, version, status, data_snapshot,
		       diff_summary, commit_message, actor, idempotency_key, created_at
		FROM entry_versions
		WHERE site_id = $1 AND entry_id = $2 AND version = $3
	`, siteID, entryID, version)
	return scanPGEntryVersion(row)
}

func (s *entryStore) DeletePermanent(ctx context.Context, siteID, entryID string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := s.pool.Exec(qctx, `DELETE FROM entries WHERE site_id = $1 AND id = $2`, siteID, entryID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *entryStore) DeletePermanentAtomic(ctx context.Context, siteID, entryID string, expectedVersion int, checkStrongRefs bool, outbox *domain.OutboxEvent) error {
	return s.DeletePermanentAtomicWithStatuses(ctx, siteID, entryID, expectedVersion, nil, checkStrongRefs, outbox)
}

func (s *entryStore) DeletePermanentAtomicWithStatuses(ctx context.Context, siteID, entryID string, expectedVersion int, expectedStatuses []string, checkStrongRefs bool, outbox *domain.OutboxEvent) error {
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	tx, err := s.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin delete permanent atomic tx: %w", err)
	}
	defer rollbackTx(qctx, tx)

	// Lock the target entry row first to serialize concurrent reference writes / updates.
	var currentVersion int
	var currentStatus string
	if err := tx.QueryRow(qctx, `SELECT version, status FROM entries WHERE site_id = $1 AND id = $2 FOR UPDATE`, siteID, entryID).Scan(&currentVersion, &currentStatus); err != nil {
		return mapPGErr(err)
	}

	if checkStrongRefs {
		var hasStrong int
		err := tx.QueryRow(qctx, `
			SELECT 1
			FROM entry_references r
			JOIN entries src ON src.id = r.source_entry_id
			WHERE r.site_id = $1 AND r.target_entry_id = $2 AND r.integrity = 'strong'
			  AND r.source_entry_id != $3 AND src.status != 'trashed'
			LIMIT 1
		`, siteID, entryID, entryID).Scan(&hasStrong)
		if err == nil {
			return fmt.Errorf("%w: entry has incoming strong references", store.ErrConflict)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return mapPGErr(err)
		}
	}

	if expectedVersion > 0 && currentVersion != expectedVersion {
		return fmt.Errorf("%w: %w", store.ErrVersionConflict, store.ErrConflict)
	}
	if len(expectedStatuses) > 0 {
		allowed := false
		for _, st := range expectedStatuses {
			if currentStatus == st {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("%w: entry status %q cannot be purged", store.ErrInvalidStateTransition, currentStatus)
		}
	}

	ab := &pgArgBuilder{}
	whereClause := fmt.Sprintf("WHERE site_id = %s AND id = %s", ab.add(siteID), ab.add(entryID))
	if expectedVersion > 0 {
		whereClause += " AND version = " + ab.add(expectedVersion)
	}
	if len(expectedStatuses) > 0 {
		whereClause += " AND status = ANY(" + ab.add(expectedStatuses) + ")"
	}
	tag, err := tx.Exec(qctx, `DELETE FROM entries `+whereClause, ab.args...)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		if expectedVersion > 0 {
			return fmt.Errorf("%w: %w", store.ErrVersionConflict, store.ErrConflict)
		}
		return store.ErrNotFound
	}

	if outbox != nil {
		if err := pgInsertOutboxEventTx(qctx, tx, outbox); err != nil {
			return err
		}
	}

	if err := tx.Commit(qctx); err != nil {
		return fmt.Errorf("postgres: commit delete permanent atomic tx: %w", err)
	}
	return nil
}

func (s *entryStore) ListPublishedSitemap(ctx context.Context, siteID string) ([]domain.SitemapItem, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := s.pool.Query(qctx, `
		SELECT public_url, post_type_slug, slug, COALESCE(published_updated_at, updated_at)
		FROM entries
		WHERE site_id = $1 AND status = 'published' AND published_data IS NOT NULL AND public_url != ''
		ORDER BY COALESCE(published_updated_at, updated_at) DESC, id DESC
		LIMIT $2
	`, siteID, sitemapMaxURLs)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.SitemapItem, 0)
	for rows.Next() {
		var item domain.SitemapItem
		if err := rows.Scan(&item.URL, &item.PostType, &item.Slug, &item.UpdatedAt); err != nil {
			return nil, mapPGErr(err)
		}
		item.UpdatedAt = item.UpdatedAt.UTC()
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (s *entryStore) ListRedirects(ctx context.Context, siteID string) ([]domain.Redirect, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	rows, err := s.pool.Query(qctx, `
		SELECT id, site_id, from_path, to_path, entry_id, status_code, created_at
		FROM redirects
		WHERE site_id = $1
		ORDER BY created_at DESC, id DESC
	`, siteID)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.Redirect, 0)
	for rows.Next() {
		var (
			r       domain.Redirect
			entryID *string
		)
		if err := rows.Scan(&r.ID, &r.SiteID, &r.FromPath, &r.ToPath, &entryID, &r.StatusCode, &r.CreatedAt); err != nil {
			return nil, mapPGErr(err)
		}
		if entryID != nil {
			r.EntryID = *entryID
		}
		r.CreatedAt = r.CreatedAt.UTC()
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func scanPGEntry(row pgx.Row) (*domain.Entry, error) {
	var (
		e             domain.Entry
		draftJSON     []byte
		pubJSON       []byte
		createdByJSON []byte
		updatedByJSON []byte
	)
	if err := row.Scan(
		&e.ID, &e.SiteID, &e.PostTypeID, &e.PostTypeSlug, &e.Locale, &e.TranslationGroupID,
		&e.Status, &e.Slug, &e.LastPublishedSlug, &e.DraftSlug, &e.PublicURL, &e.Version, &e.ETag, &e.SchemaVersionAtWrite,
		&draftJSON, &pubJSON, &e.DisplayLabel, &e.LabelKey, &e.SearchKey,
		&e.PublishedAt, &e.PublishedUpdatedAt, &e.ScheduledAt, &e.UnpublishAt, &e.CreatedAt, &e.UpdatedAt, &e.TrashedAt,
		&createdByJSON, &updatedByJSON,
	); err != nil {
		return nil, mapPGErr(err)
	}
	return hydratePGEntry(&e, draftJSON, pubJSON, createdByJSON, updatedByJSON)
}

func scanPGEntryWithSortVal(row pgx.Row, valueType string) (*domain.Entry, any, error) {
	var (
		e             domain.Entry
		draftJSON     []byte
		pubJSON       []byte
		createdByJSON []byte
		updatedByJSON []byte
		sortText      *string
		sortNum       *float64
		sortBool      *bool
		sortTime      *time.Time
	)

	var sortDest any
	switch valueType {
	case store.IndexValueNum:
		sortDest = &sortNum
	case store.IndexValueBool:
		sortDest = &sortBool
	case store.IndexValueTime:
		sortDest = &sortTime
	default:
		sortDest = &sortText
	}

	if err := row.Scan(
		&e.ID, &e.SiteID, &e.PostTypeID, &e.PostTypeSlug, &e.Locale, &e.TranslationGroupID,
		&e.Status, &e.Slug, &e.LastPublishedSlug, &e.DraftSlug, &e.PublicURL, &e.Version, &e.ETag, &e.SchemaVersionAtWrite,
		&draftJSON, &pubJSON, &e.DisplayLabel, &e.LabelKey, &e.SearchKey,
		&e.PublishedAt, &e.PublishedUpdatedAt, &e.ScheduledAt, &e.UnpublishAt, &e.CreatedAt, &e.UpdatedAt, &e.TrashedAt,
		&createdByJSON, &updatedByJSON,
		sortDest,
	); err != nil {
		return nil, nil, mapPGErr(err)
	}

	hydrated, err := hydratePGEntry(&e, draftJSON, pubJSON, createdByJSON, updatedByJSON)
	if err != nil {
		return nil, nil, err
	}

	var sv any
	switch valueType {
	case store.IndexValueNum:
		if sortNum != nil {
			sv = *sortNum
		}
	case store.IndexValueBool:
		if sortBool != nil {
			sv = *sortBool
		}
	case store.IndexValueTime:
		if sortTime != nil {
			sv = sortTime.UTC()
		}
	default:
		if sortText != nil {
			sv = *sortText
		}
	}
	return hydrated, sv, nil
}

func hydratePGEntry(e *domain.Entry, draftJSON, pubJSON, createdByJSON, updatedByJSON []byte) (*domain.Entry, error) {
	if err := unmarshalPGJSONMap(draftJSON, &e.DraftData); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal draft_data: %w", err)
	}
	if len(pubJSON) > 0 {
		if err := unmarshalPGJSONMap(pubJSON, &e.PublishedData); err != nil {
			return nil, fmt.Errorf("postgres: unmarshal published_data: %w", err)
		}
	}
	if err := json.Unmarshal(createdByJSON, &e.CreatedBy); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal created_by: %w", err)
	}
	if err := json.Unmarshal(updatedByJSON, &e.UpdatedBy); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal updated_by: %w", err)
	}
	e.CreatedAt = e.CreatedAt.UTC()
	e.UpdatedAt = e.UpdatedAt.UTC()
	e.PublishedAt = utcPtr(e.PublishedAt)
	e.PublishedUpdatedAt = utcPtr(e.PublishedUpdatedAt)
	e.ScheduledAt = utcPtr(e.ScheduledAt)
	e.UnpublishAt = utcPtr(e.UnpublishAt)
	e.TrashedAt = utcPtr(e.TrashedAt)
	e.Normalize()
	return e, nil
}

func scanPGEntryVersion(row pgx.Row) (*domain.EntryVersion, error) {
	var (
		v         domain.EntryVersion
		snapJSON  []byte
		actorJSON []byte
	)
	if err := row.Scan(
		&v.ID, &v.EntryID, &v.SiteID, &v.Version, &v.Status, &snapJSON,
		&v.DiffSummary, &v.CommitMessage, &actorJSON, &v.IdempotencyKey, &v.CreatedAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	if err := unmarshalPGJSONMap(snapJSON, &v.DataSnapshot); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal version data_snapshot: %w", err)
	}
	if err := json.Unmarshal(actorJSON, &v.Actor); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal version actor: %w", err)
	}
	v.CreatedAt = v.CreatedAt.UTC()
	return &v, nil
}

func (s *entryStore) UpsertRedirect(ctx context.Context, red *domain.Redirect) error {
	if red == nil {
		return errors.New("postgres: redirect must not be nil")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin upsert redirect tx: %w", err)
	}
	defer rollbackTx(qctx, tx)
	if err := pgUpsertRedirectTx(qctx, tx, red); err != nil {
		return err
	}
	return tx.Commit(qctx)
}

func (s *entryStore) DeleteRedirect(ctx context.Context, siteID, id string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	tag, err := s.pool.Exec(qctx, `DELETE FROM redirects WHERE site_id = $1 AND id = $2`, siteID, id)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *entryStore) ListDueScheduled(ctx context.Context, now time.Time, limit int) ([]domain.Entry, error) {
	return s.ListDueScheduledAfter(ctx, now, nil, "", limit)
}

func (s *entryStore) ListDueScheduledAfter(ctx context.Context, now time.Time, afterTS *time.Time, afterID string, limit int) ([]domain.Entry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	ab := &pgArgBuilder{}
	conds := []string{
		"e.status = " + ab.add(domain.EntryStatusScheduled),
		"e.scheduled_at IS NOT NULL",
		"e.scheduled_at <= " + ab.add(now.UTC()),
	}
	if afterTS != nil {
		pTS := ab.add(afterTS.UTC())
		pID := ab.add(afterID)
		conds = append(conds, fmt.Sprintf("(e.scheduled_at > %s OR (e.scheduled_at = %s AND e.id > %s))", pTS, pTS, pID))
	}
	pLimit := ab.add(limit)

	rows, err := s.pool.Query(qctx, `
		SELECT `+pgEntrySelectCols+`
		FROM entries e
		WHERE `+strings.Join(conds, " AND ")+`
		ORDER BY e.scheduled_at ASC, e.id ASC
		LIMIT `+pLimit, ab.args...)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.Entry, 0)
	for rows.Next() {
		entry, err := scanPGEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *entry)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (s *entryStore) ListDueUnpublish(ctx context.Context, now time.Time, limit int) ([]domain.Entry, error) {
	return s.ListDueUnpublishAfter(ctx, now, nil, "", limit)
}

func (s *entryStore) ListDueUnpublishAfter(ctx context.Context, now time.Time, afterTS *time.Time, afterID string, limit int) ([]domain.Entry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	ab := &pgArgBuilder{}
	conds := []string{
		"e.status = " + ab.add(domain.EntryStatusPublished),
		"e.unpublish_at IS NOT NULL",
		"e.unpublish_at <= " + ab.add(now.UTC()),
	}
	if afterTS != nil {
		pTS := ab.add(afterTS.UTC())
		pID := ab.add(afterID)
		conds = append(conds, fmt.Sprintf("(e.unpublish_at > %s OR (e.unpublish_at = %s AND e.id > %s))", pTS, pTS, pID))
	}
	pLimit := ab.add(limit)

	rows, err := s.pool.Query(qctx, `
		SELECT `+pgEntrySelectCols+`
		FROM entries e
		WHERE `+strings.Join(conds, " AND ")+`
		ORDER BY e.unpublish_at ASC, e.id ASC
		LIMIT `+pLimit, ab.args...)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]domain.Entry, 0)
	for rows.Next() {
		entry, err := scanPGEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *entry)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func (s *entryStore) ListSchemaRecordsAfter(ctx context.Context, siteID, postTypeID, afterID string, limit int) ([]store.SchemaEntryRecord, error) {
	if limit <= 0 || limit > 1000 {
		limit = 250
	}
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	rows, err := s.pool.Query(qctx, `
		SELECT id, version, locale, status, draft_data, published_data
		FROM entries
		WHERE site_id = $1 AND post_type_id = $2 AND id > $3
		ORDER BY id ASC
		LIMIT $4
	`, siteID, postTypeID, afterID, limit)
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()

	out := make([]store.SchemaEntryRecord, 0, limit)
	for rows.Next() {
		var (
			rec          store.SchemaEntryRecord
			draftJSON    []byte
			publishedRaw []byte
		)
		if err := rows.Scan(&rec.ID, &rec.Version, &rec.Locale, &rec.Status, &draftJSON, &publishedRaw); err != nil {
			return nil, mapPGErr(err)
		}
		if len(draftJSON) > 0 {
			if err := json.Unmarshal(draftJSON, &rec.DraftData); err != nil {
				var typeErr *json.UnmarshalTypeError
				if errors.As(err, &typeErr) {
					rec.DraftData = map[string]any{}
				} else {
					return nil, fmt.Errorf("postgres: unmarshal entry draft_data: %w", err)
				}
			}
		}
		if len(publishedRaw) > 0 {
			if err := json.Unmarshal(publishedRaw, &rec.PublishedData); err != nil {
				var typeErr *json.UnmarshalTypeError
				if errors.As(err, &typeErr) {
					rec.PublishedData = map[string]any{}
				} else {
					return nil, fmt.Errorf("postgres: unmarshal entry published_data: %w", err)
				}
			}
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGErr(err)
	}
	return out, nil
}

func pgFilterUnchangedEntryVersionsTx(ctx context.Context, tx pgx.Tx, siteID, postTypeID string, expectedSchemaVersion int, expectedVersions map[string]int) ([]string, map[string]struct{}, error) {
	if expectedSchemaVersion > 0 {
		var curSchemaVer int
		if err := tx.QueryRow(ctx, `SELECT schema_version FROM post_types WHERE site_id = $1 AND id = $2 FOR SHARE`, siteID, postTypeID).Scan(&curSchemaVer); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, nil, store.ErrSchemaVersionConflict
			}
			return nil, nil, mapPGErr(err)
		}
		if curSchemaVer != expectedSchemaVersion {
			return nil, nil, store.ErrSchemaVersionConflict
		}
	}
	allIDs := make([]string, 0, len(expectedVersions))
	for id := range expectedVersions {
		allIDs = append(allIDs, id)
	}
	sort.Strings(allIDs)
	rows, err := tx.Query(ctx, `
		SELECT id, version
		FROM entries
		WHERE site_id = $1 AND post_type_id = $2 AND id = ANY($3)
		ORDER BY id ASC
		FOR UPDATE
	`, siteID, postTypeID, allIDs)
	if err != nil {
		return nil, nil, mapPGErr(err)
	}
	defer rows.Close()

	unchangedSet := make(map[string]struct{}, len(allIDs))
	unchangedIDs := make([]string, 0, len(allIDs))
	for rows.Next() {
		var (
			id  string
			ver int
		)
		if err := rows.Scan(&id, &ver); err != nil {
			return nil, nil, mapPGErr(err)
		}
		if wantVer, ok := expectedVersions[id]; ok && (wantVer <= 0 || ver == wantVer) {
			unchangedSet[id] = struct{}{}
			unchangedIDs = append(unchangedIDs, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, mapPGErr(err)
	}
	return unchangedIDs, unchangedSet, nil
}

func (s *entryStore) ReplaceEntriesFieldIndexBatch(ctx context.Context, siteID, postTypeID string, expectedSchemaVersion, expectedSiteSchemaVersion int, expectedVersions map[string]int, rows []domain.EntryFieldIndexRow) error {
	if len(expectedVersions) == 0 {
		return nil
	}
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	tx, err := s.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin batch field index replace: %w", err)
	}
	defer rollbackTx(qctx, tx)

	// Fence page writes against concurrent schema/component/import mutations via a FOR SHARE
	// lock on sites. RunSchemaMutationTx holds FOR UPDATE on sites and bumps schema_version,
	// so any stale drain page or concurrent _blocks probe is strictly serialized.
	if expectedSiteSchemaVersion > 0 {
		var curSiteVer int
		if err := tx.QueryRow(qctx, `SELECT schema_version FROM sites WHERE id = $1 FOR SHARE`, siteID).Scan(&curSiteVer); err != nil {
			return mapPGErr(err)
		}
		if curSiteVer != expectedSiteSchemaVersion {
			return store.ErrSchemaVersionConflict
		}
	}

	unchangedIDs, unchangedSet, err := pgFilterUnchangedEntryVersionsTx(qctx, tx, siteID, postTypeID, expectedSchemaVersion, expectedVersions)
	if err != nil {
		return err
	}
	if len(unchangedIDs) == 0 {
		return tx.Commit(qctx)
	}
	if _, err := tx.Exec(qctx, `
		DELETE FROM entry_field_index
		WHERE site_id = $1 AND post_type_id = $2 AND entry_id = ANY($3)
	`, siteID, postTypeID, unchangedIDs); err != nil {
		return mapPGErr(err)
	}
	filteredRows := make([]domain.EntryFieldIndexRow, 0, len(rows))
	for _, r := range rows {
		if _, ok := unchangedSet[r.EntryID]; ok {
			filteredRows = append(filteredRows, r)
		}
	}
	if err := pgInsertFieldIndexTx(qctx, tx, filteredRows); err != nil {
		return err
	}
	return tx.Commit(qctx)
}

func (s *entryStore) ReplaceEntriesUniqueValuesBatch(ctx context.Context, siteID, postTypeID string, expectedSchemaVersion int, expectedVersions map[string]int, rows []domain.EntryUniqueValueRow) error {
	if len(expectedVersions) == 0 {
		return nil
	}
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	tx, err := s.pool.Begin(qctx)
	if err != nil {
		return fmt.Errorf("postgres: begin batch unique values replace: %w", err)
	}
	defer rollbackTx(qctx, tx)

	unchangedIDs, unchangedSet, err := pgFilterUnchangedEntryVersionsTx(qctx, tx, siteID, postTypeID, expectedSchemaVersion, expectedVersions)
	if err != nil {
		return err
	}
	if len(unchangedIDs) == 0 {
		return tx.Commit(qctx)
	}
	if _, err := tx.Exec(qctx, `
		DELETE FROM entry_unique_values
		WHERE site_id = $1 AND post_type_id = $2 AND entry_id = ANY($3)
	`, siteID, postTypeID, unchangedIDs); err != nil {
		return mapPGErr(err)
	}
	if len(rows) > 0 {
		type entryUniqueDedupKey struct {
			siteID, postTypeID, locale, fieldKey, valueKey, entryID string
		}
		seen := make(map[entryUniqueDedupKey]struct{}, len(rows))
		for _, r := range rows {
			if _, ok := unchangedSet[r.EntryID]; !ok {
				continue
			}
			k := entryUniqueDedupKey{r.SiteID, r.PostTypeID, r.Locale, r.FieldKey, r.ValueKey, r.EntryID}
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			if _, err := tx.Exec(qctx, `
				INSERT INTO entry_unique_values (
					site_id, post_type_id, locale, field_key, value_key, entry_id
				) VALUES ($1, $2, $3, $4, $5, $6)
			`, r.SiteID, r.PostTypeID, r.Locale, r.FieldKey, r.ValueKey, r.EntryID); err != nil {
				mapped := mapPGErr(err)
				if errors.Is(mapped, store.ErrUniqueViolation) {
					return fmt.Errorf("%w: %v", store.ErrUniqueFieldConflict, err)
				}
				return mapped
			}
		}
	}
	return tx.Commit(qctx)
}

// --- OperationStore ---

type operationStore struct {
	pool *pgxpool.Pool
}

func (o *operationStore) Claim(ctx context.Context, op *domain.Operation) (*domain.Operation, bool, error) {
	if op == nil {
		return nil, false, errors.New("postgres: operation must not be nil")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var respBody []byte
	if len(op.ResponseBody) > 0 {
		respBody = []byte(op.ResponseBody)
	}
	rawKey := extractPGRawIdempotencyKey(op.IdempotencyKey)

	for attempt := 0; attempt < 5; attempt++ {
		tx, err := o.pool.Begin(qctx)
		if err != nil {
			return nil, false, fmt.Errorf("postgres: begin claim operation tx: %w", err)
		}

		var dbCreatedAt, dbExpiresAt time.Time
		if op.CreatedAt.IsZero() {
			var leaseTTL time.Duration
			if !op.ExpiresAt.IsZero() {
				leaseTTL = op.ExpiresAt.UTC().Sub(time.Now().UTC())
			}
			if leaseTTL <= 0 {
				leaseTTL = 60 * time.Second
			}
			ttlMicros := leaseTTL.Microseconds()
			err = tx.QueryRow(qctx, `
				INSERT INTO operations (
					id, site_id, idempotency_key, raw_idempotency_key, actor_id, actor_scope, method, path,
					request_hash, status, response_status, response_body, created_at, expires_at
				) VALUES (
					$1, $2, $3, $4, $5, $6, $7, $8,
					$9, $10, $11, $12::jsonb, NOW(), NOW() + ($13::bigint * INTERVAL '1 microsecond')
				)
				ON CONFLICT (site_id, idempotency_key) DO UPDATE SET
					id = EXCLUDED.id,
					raw_idempotency_key = EXCLUDED.raw_idempotency_key,
					actor_id = EXCLUDED.actor_id,
					actor_scope = EXCLUDED.actor_scope,
					method = EXCLUDED.method,
					path = EXCLUDED.path,
					request_hash = EXCLUDED.request_hash,
					status = EXCLUDED.status,
					response_status = EXCLUDED.response_status,
					response_body = EXCLUDED.response_body,
					created_at = EXCLUDED.created_at,
					expires_at = EXCLUDED.expires_at
				WHERE operations.expires_at <= NOW()
				RETURNING created_at, expires_at
			`,
				op.ID, op.SiteID, op.IdempotencyKey, rawKey, op.ActorID, op.ActorScope, op.Method, op.Path,
				op.RequestHash, op.Status, op.ResponseStatus, respBody, ttlMicros,
			).Scan(&dbCreatedAt, &dbExpiresAt)
		} else {
			claimNow := op.CreatedAt.UTC().Truncate(time.Microsecond)
			claimExp := op.ExpiresAt.UTC().Truncate(time.Microsecond)
			if op.ExpiresAt.IsZero() {
				claimExp = claimNow.Add(60 * time.Second)
			}
			err = tx.QueryRow(qctx, `
				INSERT INTO operations (
					id, site_id, idempotency_key, raw_idempotency_key, actor_id, actor_scope, method, path,
					request_hash, status, response_status, response_body, created_at, expires_at
				) VALUES (
					$1, $2, $3, $4, $5, $6, $7, $8,
					$9, $10, $11, $12::jsonb, $13, $14
				)
				ON CONFLICT (site_id, idempotency_key) DO UPDATE SET
					id = EXCLUDED.id,
					raw_idempotency_key = EXCLUDED.raw_idempotency_key,
					actor_id = EXCLUDED.actor_id,
					actor_scope = EXCLUDED.actor_scope,
					method = EXCLUDED.method,
					path = EXCLUDED.path,
					request_hash = EXCLUDED.request_hash,
					status = EXCLUDED.status,
					response_status = EXCLUDED.response_status,
					response_body = EXCLUDED.response_body,
					created_at = EXCLUDED.created_at,
					expires_at = EXCLUDED.expires_at
				WHERE operations.expires_at <= $15
				RETURNING created_at, expires_at
			`,
				op.ID, op.SiteID, op.IdempotencyKey, rawKey, op.ActorID, op.ActorScope, op.Method, op.Path,
				op.RequestHash, op.Status, op.ResponseStatus, respBody, claimNow, claimExp, claimNow,
			).Scan(&dbCreatedAt, &dbExpiresAt)
		}
		if err == nil {
			if err := tx.Commit(qctx); err != nil {
				return nil, false, fmt.Errorf("postgres: commit claim operation tx: %w", err)
			}
			cp := *op
			cp.CreatedAt = dbCreatedAt.UTC()
			cp.ExpiresAt = dbExpiresAt.UTC()
			return &cp, true, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			rollbackTx(qctx, tx)
			return nil, false, mapPGErr(err)
		}

		existing, err := scanPGOperation(tx.QueryRow(qctx, `
			SELECT id, site_id, idempotency_key, actor_id, actor_scope, method, path,
			       request_hash, status, response_status, response_body, created_at, expires_at
			FROM operations
			WHERE site_id = $1 AND idempotency_key = $2
		`, op.SiteID, op.IdempotencyKey))
		if err != nil {
			rollbackTx(qctx, tx)
			if errors.Is(err, store.ErrNotFound) && attempt < 4 {
				continue
			}
			return nil, false, err
		}
		if err := tx.Commit(qctx); err != nil {
			return nil, false, fmt.Errorf("postgres: commit claim lookup tx: %w", err)
		}
		return existing, false, nil
	}
	return nil, false, store.ErrConflict
}

func (o *operationStore) Complete(ctx context.Context, siteID, idempotencyKey, status string, responseStatus int, responseBody json.RawMessage) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var body []byte
	if len(responseBody) > 0 {
		body = []byte(responseBody)
	}
	tag, err := o.pool.Exec(qctx, `
		UPDATE operations
		SET status = $1, response_status = $2, response_body = $3::jsonb
		WHERE site_id = $4 AND idempotency_key = $5
	`, status, responseStatus, body, siteID, idempotencyKey)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (o *operationStore) CompleteWithTTL(ctx context.Context, siteID, idempotencyKey, status string, statusCode int, responseBody json.RawMessage, expiresAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var body []byte
	if len(responseBody) > 0 {
		body = []byte(responseBody)
	}
	tag, err := o.pool.Exec(qctx, `
		UPDATE operations
		SET status = $1, response_status = $2, response_body = $3::jsonb, expires_at = $4
		WHERE site_id = $5 AND idempotency_key = $6
	`, status, statusCode, body, expiresAt.UTC(), siteID, idempotencyKey)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (o *operationStore) CompleteWithTTLByID(ctx context.Context, siteID, idempotencyKey, claimID, status string, statusCode int, responseBody json.RawMessage, expiresAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var body []byte
	if len(responseBody) > 0 {
		body = []byte(responseBody)
	}
	tag, err := o.pool.Exec(qctx, `
		UPDATE operations
		SET status = $1, response_status = $2, response_body = $3::jsonb, expires_at = $4
		WHERE site_id = $5 AND idempotency_key = $6 AND id = $7 AND status = 'in_progress'
	`, status, statusCode, body, expiresAt.UTC(), siteID, idempotencyKey, claimID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (o *operationStore) CompleteWithDurationByID(ctx context.Context, siteID, idempotencyKey, claimID, status string, statusCode int, responseBody json.RawMessage, now time.Time, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if !now.IsZero() {
		return o.CompleteWithTTLByID(ctx, siteID, idempotencyKey, claimID, status, statusCode, responseBody, now.UTC().Truncate(time.Microsecond).Add(ttl))
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var body []byte
	if len(responseBody) > 0 {
		body = []byte(responseBody)
	}
	tag, err := o.pool.Exec(qctx, `
		UPDATE operations
		SET status = $1, response_status = $2, response_body = $3::jsonb,
		    expires_at = NOW() + ($4::bigint * INTERVAL '1 microsecond')
		WHERE site_id = $5 AND idempotency_key = $6 AND id = $7 AND status = 'in_progress'
	`, status, statusCode, body, ttl.Microseconds(), siteID, idempotencyKey, claimID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (o *operationStore) Delete(ctx context.Context, siteID, idempotencyKey string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := o.pool.Exec(qctx, `DELETE FROM operations WHERE site_id = $1 AND idempotency_key = $2`, siteID, idempotencyKey)
	return mapPGErr(err)
}

func (o *operationStore) DeleteByID(ctx context.Context, siteID, idempotencyKey, claimID string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := o.pool.Exec(qctx, `DELETE FROM operations WHERE site_id = $1 AND idempotency_key = $2 AND id = $3 AND status = 'in_progress'`, siteID, idempotencyKey, claimID)
	return mapPGErr(err)
}

func (o *operationStore) RenewLeaseByID(ctx context.Context, siteID, idempotencyKey, claimID string, ttl time.Duration) (bool, error) {
	return o.RenewLeaseByIDAt(ctx, siteID, idempotencyKey, claimID, time.Time{}, ttl)
}

func (o *operationStore) RenewLeaseByIDAt(ctx context.Context, siteID, idempotencyKey, claimID string, now time.Time, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		return false, errors.New("postgres: operation lease ttl must be positive")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	if now.IsZero() {
		tag, err := o.pool.Exec(qctx, `
			UPDATE operations
			SET expires_at = NOW() + ($4::bigint * INTERVAL '1 microsecond')
			WHERE site_id = $1 AND idempotency_key = $2 AND id = $3 AND status = 'in_progress' AND expires_at > NOW()
		`, siteID, idempotencyKey, claimID, ttl.Microseconds())
		if err != nil {
			return false, mapPGErr(err)
		}
		return tag.RowsAffected() > 0, nil
	}

	nowUTC := now.UTC().Truncate(time.Microsecond)
	tag, err := o.pool.Exec(qctx, `
		UPDATE operations
		SET expires_at = $4
		WHERE site_id = $1 AND idempotency_key = $2 AND id = $3 AND status = 'in_progress' AND expires_at > $5
	`, siteID, idempotencyKey, claimID, nowUTC.Add(ttl), nowUTC)
	if err != nil {
		return false, mapPGErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (o *operationStore) GetByKey(ctx context.Context, siteID, idempotencyKey string) (*domain.Operation, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := o.pool.QueryRow(qctx, `
		SELECT id, site_id, idempotency_key, actor_id, actor_scope, method, path,
		       request_hash, status, response_status, response_body, created_at, expires_at
		FROM operations
		WHERE site_id = $1 AND idempotency_key = $2
	`, siteID, idempotencyKey)
	return scanPGOperation(row)
}

func (o *operationStore) GetActiveByKey(ctx context.Context, siteID, idempotencyKey string, now time.Time) (*domain.Operation, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	if now.IsZero() {
		row := o.pool.QueryRow(qctx, `
			SELECT id, site_id, idempotency_key, actor_id, actor_scope, method, path,
			       request_hash, status, response_status, response_body, created_at, expires_at
			FROM operations
			WHERE site_id = $1 AND idempotency_key = $2 AND expires_at > NOW()
		`, siteID, idempotencyKey)
		return scanPGOperation(row)
	}
	row := o.pool.QueryRow(qctx, `
		SELECT id, site_id, idempotency_key, actor_id, actor_scope, method, path,
		       request_hash, status, response_status, response_body, created_at, expires_at
		FROM operations
		WHERE site_id = $1 AND idempotency_key = $2 AND expires_at > $3
	`, siteID, idempotencyKey, now.UTC())
	return scanPGOperation(row)
}

func (o *operationStore) GetByAnyActorKey(ctx context.Context, siteID, rawKey string) (*domain.Operation, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := o.pool.QueryRow(qctx, `
		SELECT id, site_id, idempotency_key, actor_id, actor_scope, method, path,
		       request_hash, status, response_status, response_body, created_at, expires_at
		FROM operations
		WHERE site_id = $1
		  AND raw_idempotency_key = $2
		ORDER BY created_at DESC, id DESC
		LIMIT 1
	`, siteID, rawKey)
	return scanPGOperation(row)
}

func (o *operationStore) GetActiveByAnyActorKey(ctx context.Context, siteID, rawKey string, now time.Time) (*domain.Operation, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	if now.IsZero() {
		row := o.pool.QueryRow(qctx, `
			SELECT id, site_id, idempotency_key, actor_id, actor_scope, method, path,
			       request_hash, status, response_status, response_body, created_at, expires_at
			FROM operations
			WHERE site_id = $1
			  AND raw_idempotency_key = $2
			  AND expires_at > NOW()
			ORDER BY created_at DESC, id DESC
			LIMIT 1
		`, siteID, rawKey)
		return scanPGOperation(row)
	}
	row := o.pool.QueryRow(qctx, `
		SELECT id, site_id, idempotency_key, actor_id, actor_scope, method, path,
		       request_hash, status, response_status, response_body, created_at, expires_at
		FROM operations
		WHERE site_id = $1
		  AND raw_idempotency_key = $2
		  AND expires_at > $3
		ORDER BY created_at DESC, id DESC
		LIMIT 1
	`, siteID, rawKey, now.UTC())
	return scanPGOperation(row)
}

func (o *operationStore) DeleteExpired(ctx context.Context, before time.Time) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := o.pool.Exec(qctx, `DELETE FROM operations WHERE expires_at <= $1`, before.UTC())
	if err != nil {
		return 0, mapPGErr(err)
	}
	return tag.RowsAffected(), nil
}

func (o *operationStore) PruneExpiredOperationsBatch(ctx context.Context, before time.Time, limit int) (int64, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	if before.IsZero() {
		before = time.Now().UTC()
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	tag, err := o.pool.Exec(qctx, `
		DELETE FROM operations
		WHERE id IN (
			SELECT id
			FROM operations
			WHERE expires_at <= $1
			ORDER BY expires_at ASC, id ASC
			LIMIT $2
		)
	`, before.UTC(), limit)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return tag.RowsAffected(), nil
}

func scanPGOperation(row pgx.Row) (*domain.Operation, error) {
	var (
		op       domain.Operation
		respBody []byte
	)
	if err := row.Scan(
		&op.ID, &op.SiteID, &op.IdempotencyKey, &op.ActorID, &op.ActorScope, &op.Method, &op.Path,
		&op.RequestHash, &op.Status, &op.ResponseStatus, &respBody, &op.CreatedAt, &op.ExpiresAt,
	); err != nil {
		return nil, mapPGErr(err)
	}
	if len(respBody) > 0 {
		op.ResponseBody = json.RawMessage(respBody)
	}
	op.CreatedAt = op.CreatedAt.UTC()
	op.ExpiresAt = op.ExpiresAt.UTC()
	return &op, nil
}

// --- PreviewTokenStore ---

type previewTokenStore struct {
	pool *pgxpool.Pool
}

func (p *previewTokenStore) Create(ctx context.Context, tok *domain.PreviewToken) error {
	if tok == nil {
		return errors.New("postgres: preview token must not be nil")
	}
	actorJSON, err := json.Marshal(tok.CreatedBy)
	if err != nil {
		return fmt.Errorf("postgres: marshal preview token actor: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err = p.pool.Exec(qctx, `
		INSERT INTO preview_tokens (id, site_id, entry_id, token_hash, expires_at, revoked_at, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)
	`, tok.ID, tok.SiteID, tok.EntryID, tok.TokenHash, tok.ExpiresAt.UTC(), utcPtr(tok.RevokedAt), actorJSON, tok.CreatedAt.UTC())
	return mapPGErr(err)
}

func (p *previewTokenStore) GetByHash(ctx context.Context, tokenHash string) (*domain.PreviewToken, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	row := p.pool.QueryRow(qctx, `
		SELECT id, site_id, entry_id, token_hash, expires_at, revoked_at, created_by, created_at
		FROM preview_tokens
		WHERE token_hash = $1 AND revoked_at IS NULL
	`, tokenHash)
	var (
		tok       domain.PreviewToken
		actorJSON []byte
	)
	if err := row.Scan(&tok.ID, &tok.SiteID, &tok.EntryID, &tok.TokenHash, &tok.ExpiresAt, &tok.RevokedAt, &actorJSON, &tok.CreatedAt); err != nil {
		return nil, mapPGErr(err)
	}
	if err := json.Unmarshal(actorJSON, &tok.CreatedBy); err != nil {
		return nil, fmt.Errorf("postgres: unmarshal preview token actor: %w", err)
	}
	tok.ExpiresAt = tok.ExpiresAt.UTC()
	tok.RevokedAt = utcPtr(tok.RevokedAt)
	tok.CreatedAt = tok.CreatedAt.UTC()
	return &tok, nil
}

func (p *previewTokenStore) RevokeByEntry(ctx context.Context, siteID, entryID string, revokedAt time.Time) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	if revokedAt.IsZero() {
		revokedAt = time.Now().UTC()
	}
	tag, err := p.pool.Exec(qctx, `
		UPDATE preview_tokens
		SET revoked_at = $1
		WHERE site_id = $2 AND entry_id = $3 AND revoked_at IS NULL
	`, revokedAt.UTC(), siteID, entryID)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return tag.RowsAffected(), nil
}

func (p *previewTokenStore) DeleteExpired(ctx context.Context, before time.Time) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	cutoff := before.UTC()
	tag, err := p.pool.Exec(qctx, `DELETE FROM preview_tokens WHERE expires_at <= $1 OR (revoked_at IS NOT NULL AND revoked_at <= $1)`, cutoff)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return tag.RowsAffected(), nil
}

func (p *previewTokenStore) PruneExpiredBatch(ctx context.Context, before time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 500
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	cutoff := before.UTC()
	tag, err := p.pool.Exec(qctx, `
		DELETE FROM preview_tokens
		WHERE id IN (
			SELECT id FROM preview_tokens
			WHERE expires_at <= $1 OR (revoked_at IS NOT NULL AND revoked_at <= $1)
			LIMIT $2
		)
	`, cutoff, limit)
	if err != nil {
		return 0, mapPGErr(err)
	}
	return tag.RowsAffected(), nil
}
