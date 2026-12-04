package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

const (
	sqliteInChunkSize  = 500
	sqliteMaxCycleWalk = 256
	sitemapMaxURLs     = 50000
)

func unmarshalJSONMap(raw []byte, dst *map[string]any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(dst)
}

func extractRawIdempotencyKey(key string) string {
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

// Fixed-width UTC nanosecond timestamp format so lexicographical ordering in SQLite
// matches exact chronological ordering down to the nanosecond.
const sqliteTimeFormat = "2006-01-02T15:04:05.000000000Z"

func formatSQLiteTime(t time.Time) string {
	return t.UTC().Format(sqliteTimeFormat)
}

func formatSQLiteTimePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return formatSQLiteTime(*t)
}

func parseSQLiteTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func parseSQLiteNullTime(ns sql.NullString) (*time.Time, error) {
	if !ns.Valid || ns.String == "" {
		return nil, nil
	}
	t, err := parseSQLiteTime(ns.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

// --- EntryStore ---

type entryStore struct {
	dbPools
}

const entrySelectCols = `
	e.id, e.site_id, e.post_type_id, e.post_type_slug, e.locale, e.translation_group_id,
	e.status, e.slug, e.last_published_slug, e.draft_slug, e.public_url, e.version, e.etag, e.schema_version_at_write,
	e.draft_data, e.published_data, e.display_label, e.label_key, e.search_key,
	e.published_at, e.published_updated_at, e.scheduled_at, e.unpublish_at, e.created_at, e.updated_at, e.trashed_at,
	e.created_by, e.updated_by
`

func verifySQLiteReferencesTx(ctx context.Context, tx *sql.Tx, siteID, sourceEntryID string, refs []domain.EntryReferenceRow, checkTargets, checkCycles bool) error {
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

	if checkTargets {
		found := 0
		for start := 0; start < len(targetIDs); start += sqliteInChunkSize {
			end := start + sqliteInChunkSize
			if end > len(targetIDs) {
				end = len(targetIDs)
			}
			chunk := targetIDs[start:end]
			ph := make([]string, len(chunk))
			args := make([]any, 0, len(chunk)+1)
			args = append(args, siteID)
			for i, id := range chunk {
				ph[i] = "?"
				args = append(args, id)
			}
			var cnt int
			if err := tx.QueryRowContext(ctx, `
				SELECT COUNT(*)
				FROM entries
				WHERE site_id = ? AND id IN (`+strings.Join(ph, ",")+`) AND status != 'trashed'
			`, args...).Scan(&cnt); err != nil {
				return mapSQLiteErr(err)
			}
			found += cnt
		}
		if found != len(targetIDs) {
			return fmt.Errorf("%w: one or more referenced entries do not exist or are trashed", store.ErrReferenceTargetNotFound)
		}
	}

	if checkCycles {
		cycleSeeds := targetIDs
		if sourceEntryID != "" {
			var curStatus string
			if statusErr := tx.QueryRowContext(ctx, `SELECT status FROM entries WHERE site_id = ? AND id = ?`, siteID, sourceEntryID).Scan(&curStatus); statusErr == nil && curStatus != domain.EntryStatusTrashed {
				existingRows, eErr := tx.QueryContext(ctx, `SELECT DISTINCT target_entry_id FROM entry_references WHERE site_id = ? AND source_entry_id = ?`, siteID, sourceEntryID)
				if eErr != nil {
					return mapSQLiteErr(eErr)
				}
				existingTargets := make(map[string]struct{})
				for existingRows.Next() {
					var existingTarget string
					if sErr := existingRows.Scan(&existingTarget); sErr != nil {
						_ = existingRows.Close()
						return mapSQLiteErr(sErr)
					}
					existingTargets[existingTarget] = struct{}{}
				}
				if rErr := existingRows.Err(); rErr != nil {
					_ = existingRows.Close()
					return mapSQLiteErr(rErr)
				}
				_ = existingRows.Close()
				filtered := make([]string, 0, len(targetIDs))
				for _, id := range targetIDs {
					if _, already := existingTargets[id]; !already {
						filtered = append(filtered, id)
					}
				}
				cycleSeeds = filtered
			}
		}
		if err := sqliteCheckCycleBidirectionalTx(ctx, tx, siteID, sourceEntryID, cycleSeeds); err != nil {
			return err
		}
	}
	return nil
}

func sqliteCheckCycleBidirectionalTx(ctx context.Context, tx *sql.Tx, siteID, sourceEntryID string, seedTargets []string) error {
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
	if len(fwdVisited) > sqliteMaxCycleWalk {
		fwdExhausted = true
		fwdFrontier = nil
	}
	revVisited := map[string]struct{}{sourceEntryID: {}}
	revFrontier := []string{sourceEntryID}
	revExhausted := false
	rowLimit := sqliteMaxCycleWalk + 1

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
			nextRev := make([]string, 0)
			for start := 0; start < len(revFrontier) && !revExhausted; start += sqliteInChunkSize {
				end := start + sqliteInChunkSize
				if end > len(revFrontier) {
					end = len(revFrontier)
				}
				chunk := revFrontier[start:end]
				ph := make([]string, len(chunk))
				args := make([]any, 0, len(chunk)+2)
				args = append(args, siteID)
				for i, id := range chunk {
					ph[i] = "?"
					args = append(args, id)
				}
				args = append(args, rowLimit)
				//nolint:gosec // placeholders are strictly '?' literals bound via args
				rows, err := tx.QueryContext(ctx, `
					SELECT DISTINCT r.source_entry_id
					FROM entry_references r
					INNER JOIN entries src ON src.id = r.source_entry_id AND src.site_id = r.site_id
					WHERE r.site_id = ? AND r.target_entry_id IN (`+strings.Join(ph, ",")+`) AND src.status != 'trashed'
					LIMIT ?
				`, args...)
				if err != nil {
					return mapSQLiteErr(err)
				}
				scanned := 0
				for rows.Next() {
					scanned++
					var srcID string
					if err := rows.Scan(&srcID); err != nil {
						_ = rows.Close()
						return mapSQLiteErr(err)
					}
					if _, hit := fwdVisited[srcID]; hit {
						_ = rows.Close()
						return fmt.Errorf("%w: circular reference path back to %q", store.ErrReferenceCycle, sourceEntryID)
					}
					if _, seen := revVisited[srcID]; !seen {
						if len(revVisited) >= sqliteMaxCycleWalk {
							revExhausted = true
							break
						}
						revVisited[srcID] = struct{}{}
						nextRev = append(nextRev, srcID)
					}
				}
				if !revExhausted {
					if err := rows.Err(); err != nil {
						_ = rows.Close()
						return mapSQLiteErr(err)
					}
					if scanned >= rowLimit {
						revExhausted = true
					}
				}
				_ = rows.Close()
			}
			if revExhausted {
				revFrontier = nil
			} else {
				revFrontier = nextRev
			}
			continue
		}

		nextFwd := make([]string, 0)
		for start := 0; start < len(fwdFrontier) && !fwdExhausted; start += sqliteInChunkSize {
			end := start + sqliteInChunkSize
			if end > len(fwdFrontier) {
				end = len(fwdFrontier)
			}
			chunk := fwdFrontier[start:end]
			ph := make([]string, len(chunk))
			args := make([]any, 0, len(chunk)+2)
			args = append(args, siteID)
			for i, id := range chunk {
				ph[i] = "?"
				args = append(args, id)
			}
			args = append(args, rowLimit)
			//nolint:gosec // placeholders are strictly '?' literals bound via args
			rows, err := tx.QueryContext(ctx, `
				SELECT DISTINCT r.target_entry_id
				FROM entry_references r
				INNER JOIN entries src ON src.id = r.source_entry_id AND src.site_id = r.site_id
				WHERE r.site_id = ? AND r.source_entry_id IN (`+strings.Join(ph, ",")+`) AND src.status != 'trashed'
				LIMIT ?
			`, args...)
			if err != nil {
				return mapSQLiteErr(err)
			}
			scanned := 0
			for rows.Next() {
				scanned++
				var target string
				if err := rows.Scan(&target); err != nil {
					_ = rows.Close()
					return mapSQLiteErr(err)
				}
				if _, hit := revVisited[target]; hit {
					_ = rows.Close()
					return fmt.Errorf("%w: circular reference path back to %q", store.ErrReferenceCycle, sourceEntryID)
				}
				if _, seen := fwdVisited[target]; !seen {
					if len(fwdVisited) >= sqliteMaxCycleWalk {
						fwdExhausted = true
						break
					}
					fwdVisited[target] = struct{}{}
					nextFwd = append(nextFwd, target)
				}
			}
			if !fwdExhausted {
				if err := rows.Err(); err != nil {
					_ = rows.Close()
					return mapSQLiteErr(err)
				}
				if scanned >= rowLimit {
					fwdExhausted = true
				}
			}
			_ = rows.Close()
		}
		if fwdExhausted {
			fwdFrontier = nil
		} else {
			fwdFrontier = nextFwd
		}
	}

	if fwdExhausted && revExhausted {
		return fmt.Errorf("%w: reference graph exceeded maximum traversal limit of %d nodes in both directions", store.ErrReferenceGraphTooLarge, sqliteMaxCycleWalk)
	}
	return nil
}

func (s *entryStore) ImportEntriesAtomic(ctx context.Context, writes []store.EntryWriteParams) error {
	if len(writes) == 0 {
		return nil
	}
	return s.withTx(ctx, func(txCtx context.Context, tx *sql.Tx) error {
		// Release old slugs and unique reservations before assigning any final values.
		// The version check in updateEntryTx rolls back the batch on a concurrent edit.
		for _, write := range writes {
			if write.Entry == nil {
				return errors.New("sqlite: import entry must not be nil")
			}
			if write.ExpectedVersion == 0 {
				continue
			}
			entry := write.Entry
			if _, err := tx.ExecContext(txCtx, `UPDATE entries SET slug = ? WHERE site_id = ? AND id = ? AND version = ?`,
				"__import_swap__"+entry.ID, entry.SiteID, entry.ID, write.ExpectedVersion); err != nil {
				return mapSQLiteErr(err)
			}
			if _, err := tx.ExecContext(txCtx, `DELETE FROM entry_unique_values WHERE site_id = ? AND entry_id = ?`, entry.SiteID, entry.ID); err != nil {
				return mapSQLiteErr(err)
			}
		}

		for _, write := range writes {
			// Insert entry-to-entry references after all forward targets exist.
			write.References = nil
			var err error
			if write.ExpectedVersion == 0 {
				err = createEntryTx(txCtx, tx, write)
			} else {
				err = updateEntryTx(txCtx, tx, write)
			}
			if err != nil {
				return fmt.Errorf("import entry %q: %w", write.Entry.ID, err)
			}
		}
		for _, write := range writes {
			if err := insertReferencesTx(txCtx, tx, write.References); err != nil {
				return err
			}
		}
		// Atomically verify reference targets and detect cycles via 3-color DFS inside the
		// import transaction so concurrent writes (e.g. B->A) cannot form cycles while valid
		// large acyclic imports (e.g. >256-node chains or high fan-out trees) succeed cleanly.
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
			if err := verifySQLiteReferencesTx(txCtx, tx, sid, write.Entry.ID, write.References, true, false); err != nil {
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
			if err := sqliteCheckImportCyclesDFSTx(txCtx, tx, sid, siteImportedAll[sid], importedOutgoing); err != nil {
				return err
			}
		}
		return nil
	})
}

func sqliteCheckImportCyclesDFSTx(ctx context.Context, tx *sql.Tx, siteID string, importedSet map[string]struct{}, importedOutgoing map[string][]string) error {
	if len(importedOutgoing) == 0 {
		return nil
	}

	// Step 1: Pure in-memory 3-color DFS over edges strictly inside importedSet (0 SQL).
	// Detects any purely internal import cycle in O(V + E).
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

	// Step 2: Identify imported nodes that can reach at least one external outgoing edge.
	// Any imported node that cannot reach an external edge (e.g., an unrelated 0-outgoing leaf
	// with 300 external referrers) can never participate in a mixed cycle.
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

	// Step 3: One batched single-hop check to find which nodes in hasExternalExit have at least
	// one direct incoming edge from an external (non-imported, non-trashed) entry.
	// Theorem: every mixed cycle containing external vertices MUST both leave importedSet via
	// hasExternalExit and re-enter importedSet at some b ∈ hasExternalExit with a direct external
	// incoming edge, and every imported vertex on that cycle is reachable from such a b inside
	// importedSet. Thus nodes outside `active` cannot participate in any mixed cycle, while
	// keeping ONE combined reverse BFS + DFS catches every cross-group and multi-hop cycle.
	directEntrySet := make(map[string]bool)
	canReachActive := make(map[string]struct{})
	revExhausted := false
	nextRev := make([]string, 0)
	for start := 0; start < len(exitNodes); start += sqliteInChunkSize {
		end := min(start+sqliteInChunkSize, len(exitNodes))
		chunk := exitNodes[start:end]
		ph := make([]string, len(chunk))
		args := make([]any, 0, len(chunk)+1)
		args = append(args, siteID)
		for i, id := range chunk {
			ph[i] = "?"
			args = append(args, id)
		}
		//nolint:gosec // placeholders are strictly '?' literals bound via args
		rows, err := tx.QueryContext(ctx, `
			SELECT DISTINCT r.source_entry_id, r.target_entry_id
			FROM entry_references r
			INNER JOIN entries src ON src.id = r.source_entry_id AND src.site_id = r.site_id
			WHERE r.site_id = ? AND r.target_entry_id IN (`+strings.Join(ph, ",")+`) AND src.status != 'trashed'
		`, args...)
		if err != nil {
			return mapSQLiteErr(err)
		}
		for rows.Next() {
			var srcID, tgtID string
			if err := rows.Scan(&srcID, &tgtID); err != nil {
				_ = rows.Close()
				return mapSQLiteErr(err)
			}
			if _, isImported := importedSet[srcID]; isImported {
				continue
			}
			directEntrySet[tgtID] = true
			if !revExhausted {
				if _, seen := canReachActive[srcID]; !seen {
					if len(canReachActive) >= sqliteMaxCycleWalk {
						revExhausted = true
					} else {
						canReachActive[srcID] = struct{}{}
						nextRev = append(nextRev, srcID)
					}
				}
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return mapSQLiteErr(err)
		}
		_ = rows.Close()
	}
	if len(directEntrySet) == 0 {
		return nil
	}

	// Compute `active` = imported nodes in hasExternalExit reachable from directEntrySet via importedOutgoing.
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

	// Step 4: Finish ONE combined reverse BFS over external edges from nextRev so every external
	// vertex that can reach ANY entry point in directEntrySet (including across multiple imported
	// groups like A->X->B->Y->A) is present in canReachActive.
	revFrontier := nextRev
	for len(revFrontier) > 0 && !revExhausted {
		nextHop := make([]string, 0)
		for start := 0; start < len(revFrontier) && !revExhausted; start += sqliteInChunkSize {
			end := min(start+sqliteInChunkSize, len(revFrontier))
			chunk := revFrontier[start:end]
			ph := make([]string, len(chunk))
			args := make([]any, 0, len(chunk)+1)
			args = append(args, siteID)
			for i, id := range chunk {
				ph[i] = "?"
				args = append(args, id)
			}
			//nolint:gosec // placeholders are strictly '?' literals bound via args
			rows, err := tx.QueryContext(ctx, `
				SELECT DISTINCT r.source_entry_id
				FROM entry_references r
				INNER JOIN entries src ON src.id = r.source_entry_id AND src.site_id = r.site_id
				WHERE r.site_id = ? AND r.target_entry_id IN (`+strings.Join(ph, ",")+`) AND src.status != 'trashed'
			`, args...)
			if err != nil {
				return mapSQLiteErr(err)
			}
			for rows.Next() {
				var srcID string
				if err := rows.Scan(&srcID); err != nil {
					_ = rows.Close()
					return mapSQLiteErr(err)
				}
				if _, isImported := importedSet[srcID]; isImported {
					continue
				}
				if _, seen := canReachActive[srcID]; !seen {
					if len(canReachActive) >= sqliteMaxCycleWalk {
						revExhausted = true
						break
					}
					canReachActive[srcID] = struct{}{}
					nextHop = append(nextHop, srcID)
				}
			}
			if !revExhausted {
				if err := rows.Err(); err != nil {
					_ = rows.Close()
					return mapSQLiteErr(err)
				}
			}
			_ = rows.Close()
		}
		revFrontier = nextHop
	}

	extOutgoingCache := make(map[string][]string)
	getExternalOutgoing := func(nodeID string) ([]string, error) {
		if edges, ok := extOutgoingCache[nodeID]; ok {
			return edges, nil
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT DISTINCT r.target_entry_id
			FROM entry_references r
			INNER JOIN entries src ON src.id = r.source_entry_id AND src.site_id = r.site_id
			WHERE r.site_id = ? AND r.source_entry_id = ? AND src.status != 'trashed'
		`, siteID, nodeID)
		if err != nil {
			return nil, mapSQLiteErr(err)
		}
		var out []string
		for rows.Next() {
			var tgt string
			if err := rows.Scan(&tgt); err != nil {
				_ = rows.Close()
				return nil, mapSQLiteErr(err)
			}
			out = append(out, tgt)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, mapSQLiteErr(err)
		}
		_ = rows.Close()
		extOutgoingCache[nodeID] = out
		return out, nil
	}

	// Step 5: Run ONE combined 3-color DFS over activeNodes + reachable external subgraph.
	// Because activeNodes includes EVERY imported node that can both be entered from and exit to
	// external vertices, any cross-group cycle (e.g. A->X->B->Y->A) is detected deterministically.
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
				if extVisitedCount > sqliteMaxCycleWalk {
					return fmt.Errorf("%w: import reference graph exceeded maximum external traversal limit of %d nodes", store.ErrReferenceGraphTooLarge, sqliteMaxCycleWalk)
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

	return s.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		return createEntryTx(txCtx, tx, params)
	})
}

func sqliteCheckPostTypeSchemaVersionTx(ctx context.Context, tx *sql.Tx, e *domain.Entry, expectedSchemaVersion int) error {
	if expectedSchemaVersion <= 0 {
		return nil
	}
	var curSchemaVersion int
	var err error
	if e.PostTypeID != "" {
		err = tx.QueryRowContext(ctx, `SELECT schema_version FROM post_types WHERE id = ? AND site_id = ?`, e.PostTypeID, e.SiteID).Scan(&curSchemaVersion)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT schema_version FROM post_types WHERE site_id = ? AND slug = ?`, e.SiteID, e.PostTypeSlug).Scan(&curSchemaVersion)
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: post type not found", store.ErrForeignKeyViolation)
		}
		return mapSQLiteErr(err)
	}
	if curSchemaVersion != expectedSchemaVersion {
		return fmt.Errorf("%w: post type schema version %d does not match expected schema version %d", store.ErrSchemaVersionConflict, curSchemaVersion, expectedSchemaVersion)
	}
	return nil
}

func createEntryTx(qctx context.Context, tx *sql.Tx, params store.EntryWriteParams) error {
	if params.Entry == nil {
		return errors.New("sqlite: entry must not be nil")
	}
	e := params.Entry
	e.Normalize()
	if err := sqliteCheckPostTypeSchemaVersionTx(qctx, tx, e, params.ExpectedPostTypeSchemaVersion); err != nil {
		return err
	}

	draftJSON, err := json.Marshal(e.DraftData)
	if err != nil {
		return fmt.Errorf("sqlite: marshal draft_data: %w", err)
	}
	var pubJSON any
	if e.PublishedData != nil {
		b, err := json.Marshal(e.PublishedData)
		if err != nil {
			return fmt.Errorf("sqlite: marshal published_data: %w", err)
		}
		pubJSON = string(b)
	}
	createdByJSON, err := json.Marshal(e.CreatedBy)
	if err != nil {
		return fmt.Errorf("sqlite: marshal created_by: %w", err)
	}
	updatedByJSON, err := json.Marshal(e.UpdatedBy)
	if err != nil {
		return fmt.Errorf("sqlite: marshal updated_by: %w", err)
	}

	if err := verifySQLiteReferencesTx(qctx, tx, e.SiteID, e.ID, params.References, params.VerifyReferenceTargets, params.VerifyReferenceCycles); err != nil {
		return err
	}

	_, err = tx.ExecContext(qctx, `
		INSERT INTO entries (
			id, site_id, post_type_id, post_type_slug, locale, translation_group_id,
			status, slug, last_published_slug, draft_slug, public_url, version, etag, schema_version_at_write,
			draft_data, published_data, display_label, label_key, search_key,
			published_at, published_updated_at, scheduled_at, unpublish_at, created_at, updated_at, trashed_at,
			created_by, updated_by
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		e.ID, e.SiteID, e.PostTypeID, e.PostTypeSlug, e.Locale, e.TranslationGroupID,
		e.Status, e.Slug, e.LastPublishedSlug, e.DraftSlug, e.PublicURL, e.Version, e.ETag, e.SchemaVersionAtWrite,
		string(draftJSON), pubJSON, e.DisplayLabel, e.LabelKey, e.SearchKey,
		formatSQLiteTimePtr(e.PublishedAt), formatSQLiteTimePtr(e.PublishedUpdatedAt),
		formatSQLiteTimePtr(e.ScheduledAt), formatSQLiteTimePtr(e.UnpublishAt),
		formatSQLiteTime(e.CreatedAt), formatSQLiteTime(e.UpdatedAt), formatSQLiteTimePtr(e.TrashedAt),
		string(createdByJSON), string(updatedByJSON),
	)
	if err != nil {
		return mapSQLiteErr(err)
	}

	if params.Version != nil {
		if err := insertEntryVersionTx(qctx, tx, params.Version); err != nil {
			return err
		}
	}
	if err := insertFieldIndexTx(qctx, tx, params.FieldIndex); err != nil {
		return err
	}
	if err := insertReferencesTx(qctx, tx, params.References); err != nil {
		return err
	}
	if err := insertMediaRefsTx(qctx, tx, params.MediaRefs); err != nil {
		return err
	}
	if err := insertUniqueValuesTx(qctx, tx, e, params.UniqueValues); err != nil {
		return err
	}
	if err := applyEntryRedirectsTx(qctx, tx, params); err != nil {
		return err
	}
	if params.Outbox != nil {
		if err := insertOutboxEventTx(qctx, tx, params.Outbox); err != nil {
			return err
		}
	}
	if params.AuditLog != nil {
		if err := insertAuditLogTx(qctx, tx, params.AuditLog); err != nil {
			return err
		}
	}

	return nil
}

func (s *entryStore) UpdateAtomic(ctx context.Context, params store.EntryWriteParams) error {
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	return s.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		return updateEntryTx(txCtx, tx, params)
	})
}

func updateEntryTx(qctx context.Context, tx *sql.Tx, params store.EntryWriteParams) error {
	if params.Entry == nil {
		return errors.New("sqlite: entry must not be nil")
	}
	e := params.Entry
	e.Normalize()
	if err := sqliteCheckPostTypeSchemaVersionTx(qctx, tx, e, params.ExpectedPostTypeSchemaVersion); err != nil {
		return err
	}

	draftJSON, err := json.Marshal(e.DraftData)
	if err != nil {
		return fmt.Errorf("sqlite: marshal draft_data: %w", err)
	}
	var pubJSON any
	if e.PublishedData != nil {
		b, err := json.Marshal(e.PublishedData)
		if err != nil {
			return fmt.Errorf("sqlite: marshal published_data: %w", err)
		}
		pubJSON = string(b)
	}
	updatedByJSON, err := json.Marshal(e.UpdatedBy)
	if err != nil {
		return fmt.Errorf("sqlite: marshal updated_by: %w", err)
	}

	if !params.PreserveExistingRefs {
		if err := verifySQLiteReferencesTx(qctx, tx, e.SiteID, e.ID, params.References, params.VerifyReferenceTargets, params.VerifyReferenceCycles); err != nil {
			return err
		}
	}

	if params.CheckIncomingStrongRefs {
		var refExists int
		err := tx.QueryRowContext(qctx, `
			SELECT 1
			FROM entry_references r
			INNER JOIN entries src ON src.id = r.source_entry_id AND src.site_id = r.site_id
			WHERE r.site_id = ?
			  AND r.target_entry_id = ?
			  AND r.source_entry_id != ?
			  AND r.integrity = 'strong'
			  AND src.status != 'trashed'
			LIMIT 1
		`, e.SiteID, e.ID, e.ID).Scan(&refExists)
		if err == nil {
			return fmt.Errorf("%w: entry has incoming strong references", store.ErrConflict)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return mapSQLiteErr(err)
		}
	}

	args := []any{
		e.Locale, e.TranslationGroupID, e.Status, e.Slug, e.LastPublishedSlug, e.DraftSlug, e.PublicURL,
		e.Version, e.ETag, e.SchemaVersionAtWrite,
		string(draftJSON), pubJSON, e.DisplayLabel, e.LabelKey, e.SearchKey,
		formatSQLiteTimePtr(e.PublishedAt), formatSQLiteTimePtr(e.PublishedUpdatedAt),
		formatSQLiteTimePtr(e.ScheduledAt), formatSQLiteTimePtr(e.UnpublishAt),
		formatSQLiteTime(e.UpdatedAt), formatSQLiteTimePtr(e.TrashedAt), string(updatedByJSON),
		e.ID, e.SiteID,
	}
	whereClause := "WHERE id = ? AND site_id = ?"
	if params.ExpectedVersion > 0 {
		whereClause += " AND version = ?"
		args = append(args, params.ExpectedVersion)
	}
	if len(params.ExpectedStatuses) > 0 {
		ph := make([]string, len(params.ExpectedStatuses))
		for i, st := range params.ExpectedStatuses {
			ph[i] = "?"
			args = append(args, st)
		}
		whereClause += " AND status IN (" + strings.Join(ph, ",") + ")"
	}

	res, err := tx.ExecContext(qctx, `
		UPDATE entries
		SET
			locale = ?,
			translation_group_id = ?,
			status = ?,
			slug = ?,
			last_published_slug = ?,
			draft_slug = ?,
			public_url = ?,
			version = ?,
			etag = ?,
			schema_version_at_write = ?,
			draft_data = ?,
			published_data = ?,
			display_label = ?,
			label_key = ?,
			search_key = ?,
			published_at = ?,
			published_updated_at = ?,
			scheduled_at = ?,
			unpublish_at = ?,
			updated_at = ?,
			trashed_at = ?,
			updated_by = ?
		`+whereClause, args...)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		var curVersion int
		var curStatus string
		checkErr := tx.QueryRowContext(qctx, `SELECT version, status FROM entries WHERE id = ? AND site_id = ?`, e.ID, e.SiteID).Scan(&curVersion, &curStatus)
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
		if errors.Is(checkErr, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		return mapSQLiteErr(checkErr)
	}

	if params.Version != nil {
		if err := insertEntryVersionTx(qctx, tx, params.Version); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(qctx, `DELETE FROM entry_field_index WHERE entry_id = ?`, e.ID); err != nil {
		return mapSQLiteErr(err)
	}
	if err := insertFieldIndexTx(qctx, tx, params.FieldIndex); err != nil {
		return err
	}

	if !params.PreserveExistingRefs {
		if _, err := tx.ExecContext(qctx, `DELETE FROM entry_references WHERE site_id = ? AND source_entry_id = ?`, e.SiteID, e.ID); err != nil {
			return mapSQLiteErr(err)
		}
		if err := insertReferencesTx(qctx, tx, params.References); err != nil {
			return err
		}

		if _, err := tx.ExecContext(qctx, `DELETE FROM entry_media_refs WHERE entry_id = ?`, e.ID); err != nil {
			return mapSQLiteErr(err)
		}
		if err := insertMediaRefsTx(qctx, tx, params.MediaRefs); err != nil {
			return err
		}
	}

	if params.ReplaceUniqueValues || len(params.UniqueValues) > 0 {
		if _, err := tx.ExecContext(qctx, `DELETE FROM entry_unique_values WHERE entry_id = ?`, e.ID); err != nil {
			return mapSQLiteErr(err)
		}
		if err := insertUniqueValuesTx(qctx, tx, e, params.UniqueValues); err != nil {
			return err
		}
	}

	if params.RevokePreviewTokens {
		revAt := params.RevokePreviewTokensAt
		if revAt.IsZero() {
			revAt = e.UpdatedAt
		}
		if revAt.IsZero() {
			revAt = time.Now().UTC()
		}
		if _, err := tx.ExecContext(qctx, `
			UPDATE preview_tokens
			SET revoked_at = ?
			WHERE site_id = ? AND entry_id = ? AND revoked_at IS NULL
		`, formatSQLiteTime(revAt), e.SiteID, e.ID); err != nil {
			return mapSQLiteErr(err)
		}
	}

	if err := applyEntryRedirectsTx(qctx, tx, params); err != nil {
		return err
	}
	if params.Outbox != nil {
		if err := insertOutboxEventTx(qctx, tx, params.Outbox); err != nil {
			return err
		}
	}
	if params.AuditLog != nil {
		if err := insertAuditLogTx(qctx, tx, params.AuditLog); err != nil {
			return err
		}
	}

	return nil
}

func insertEntryVersionTx(ctx context.Context, tx *sql.Tx, v *domain.EntryVersion) error {
	snap := v.DataSnapshot
	if snap == nil {
		snap = map[string]any{}
	}
	snapJSON, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("sqlite: marshal version data_snapshot: %w", err)
	}
	actorJSON, err := json.Marshal(v.Actor)
	if err != nil {
		return fmt.Errorf("sqlite: marshal version actor: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO entry_versions (
			id, entry_id, site_id, version, status, data_snapshot,
			diff_summary, commit_message, actor, idempotency_key, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		v.ID, v.EntryID, v.SiteID, v.Version, v.Status, string(snapJSON),
		v.DiffSummary, v.CommitMessage, string(actorJSON), v.IdempotencyKey,
		formatSQLiteTime(v.CreatedAt),
	)
	return mapSQLiteErr(err)
}

func insertAuditLogTx(ctx context.Context, tx *sql.Tx, entry *domain.AuditLog) error {
	if entry == nil {
		return nil
	}
	entry.Normalize()
	_, err := tx.ExecContext(ctx, `
		INSERT INTO audit_logs (
			id, organization_id, site_id, actor_kind, actor_id, actor_name,
			action, resource_type, resource_id, diff_summary,
			ip_address, user_agent, idempotency_key, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		entry.ID, entry.OrganizationID, entry.SiteID, string(entry.ActorKind), entry.ActorID, entry.ActorName,
		entry.Action, entry.ResourceType, entry.ResourceID, string(entry.DiffSummary),
		entry.IPAddress, entry.UserAgent, entry.IdempotencyKey, formatSQLiteTime(entry.CreatedAt),
	)
	return mapSQLiteErr(err)
}

func insertFieldIndexTx(ctx context.Context, tx *sql.Tx, rows []domain.EntryFieldIndexRow) error {
	if len(rows) == 0 {
		return nil
	}
	// Batch multi-row INSERTs (up to 100 rows = 800 bind params, well below SQLite's limit)
	// to minimize VDBE statement overhead per entry write.
	const maxRowsPerStmt = 100
	for start := 0; start < len(rows); start += maxRowsPerStmt {
		end := start + maxRowsPerStmt
		if end > len(rows) {
			end = len(rows)
		}
		chunk := rows[start:end]
		var sb strings.Builder
		sb.Grow(128 + len(chunk)*28)
		sb.WriteString(`INSERT INTO entry_field_index (site_id, post_type_id, entry_id, field_key, value_text, value_num, value_bool, value_time) VALUES `)
		args := make([]any, 0, len(chunk)*8)
		for i, r := range chunk {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`(?,?,?,?,?,?,?,?)`)
			var vt, vn, vb, vtm any
			if r.ValueText != nil {
				vt = *r.ValueText
			}
			if r.ValueNum != nil {
				vn = *r.ValueNum
			}
			if r.ValueBool != nil {
				if *r.ValueBool {
					vb = 1
				} else {
					vb = 0
				}
			}
			if r.ValueTime != nil {
				vtm = formatSQLiteTime(*r.ValueTime)
			}
			args = append(args, r.SiteID, r.PostTypeID, r.EntryID, r.FieldKey, vt, vn, vb, vtm)
		}
		if _, err := tx.ExecContext(ctx, sb.String(), args...); err != nil {
			return mapSQLiteErr(err)
		}
	}
	return nil
}

func insertReferencesTx(ctx context.Context, tx *sql.Tx, rows []domain.EntryReferenceRow) error {
	if len(rows) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO entry_references (
			site_id, source_entry_id, source_post_type_slug, field_key,
			target_entry_id, target_post_type_slug, integrity, snapshot
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return mapSQLiteErr(err)
	}
	defer stmt.Close()

	for _, r := range rows {
		if _, err := stmt.ExecContext(ctx, r.SiteID, r.SourceEntryID, r.SourcePostTypeSlug, r.FieldKey, r.TargetEntryID, r.TargetPostTypeSlug, r.Integrity, normalizeSnapshot(r.Snapshot)); err != nil {
			return mapSQLiteErr(err)
		}
	}
	return nil
}

type uniqueValueKey struct {
	siteID     string
	postTypeID string
	locale     string
	fieldKey   string
	valueKey   string
}

func insertUniqueValuesTx(ctx context.Context, tx *sql.Tx, entry *domain.Entry, rows []domain.EntryUniqueValueRow) error {
	if len(rows) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO entry_unique_values (
			site_id, post_type_id, locale, field_key, value_key, entry_id
		) VALUES (?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return mapSQLiteErr(err)
	}
	defer stmt.Close()

	seen := make(map[uniqueValueKey]struct{}, len(rows))
	for _, r := range rows {
		siteID := r.SiteID
		if siteID == "" && entry != nil {
			siteID = entry.SiteID
		}
		postTypeID := r.PostTypeID
		if postTypeID == "" && entry != nil {
			postTypeID = entry.PostTypeID
		}
		locale := r.Locale
		if locale == "" && entry != nil {
			locale = entry.Locale
		}
		entryID := r.EntryID
		if entryID == "" && entry != nil {
			entryID = entry.ID
		}
		k := uniqueValueKey{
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
		if _, err := stmt.ExecContext(ctx, siteID, postTypeID, locale, r.FieldKey, r.ValueKey, entryID); err != nil {
			return mapSQLiteUniqueValueErr(err)
		}
	}
	return nil
}

func applyEntryRedirectsTx(ctx context.Context, tx *sql.Tx, params store.EntryWriteParams) error {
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
		if _, err := tx.ExecContext(ctx, `DELETE FROM redirects WHERE site_id = ? AND from_path = ?`, siteID, p); err != nil {
			return mapSQLiteErr(err)
		}
	}

	collapsedFrom := ""
	collapsedTo := ""
	if params.CollapseRedirectFrom != "" && params.CollapseRedirectTo != "" && params.CollapseRedirectFrom != params.CollapseRedirectTo {
		if _, err := tx.ExecContext(ctx, `
			UPDATE redirects
			SET to_path = ?
			WHERE site_id = ? AND to_path = ? AND from_path != ?
		`, params.CollapseRedirectTo, siteID, params.CollapseRedirectFrom, params.CollapseRedirectTo); err != nil {
			return mapSQLiteErr(err)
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
				if _, err := tx.ExecContext(ctx, `
					UPDATE redirects
					SET to_path = ?
					WHERE site_id = ? AND to_path = ? AND from_path != ?
				`, params.Redirect.ToPath, rSiteID, params.Redirect.FromPath, params.Redirect.ToPath); err != nil {
					return mapSQLiteErr(err)
				}
			}
			if err := upsertRedirectTx(ctx, tx, params.Redirect); err != nil {
				return err
			}
		}
	}
	return nil
}

func upsertRedirectTx(ctx context.Context, tx *sql.Tx, red *domain.Redirect) error {
	var entryID any
	if red.EntryID != "" {
		entryID = red.EntryID
	}
	code := red.StatusCode
	if code == 0 {
		code = 301
	}
	var storedID string
	err := tx.QueryRowContext(ctx, `
		INSERT INTO redirects (id, site_id, from_path, to_path, entry_id, status_code, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (site_id, from_path) DO UPDATE SET
			to_path = excluded.to_path,
			entry_id = excluded.entry_id,
			status_code = excluded.status_code,
			created_at = excluded.created_at
		RETURNING id
	`, red.ID, red.SiteID, red.FromPath, red.ToPath, entryID, code, formatSQLiteTime(red.CreatedAt)).Scan(&storedID)
	if err != nil {
		return mapSQLiteErr(err)
	}
	red.ID = storedID
	red.StatusCode = code
	return nil
}

func (s *entryStore) GetByID(ctx context.Context, siteID, id string) (*domain.Entry, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	row := s.reader(qctx).QueryRowContext(qctx, `
		SELECT `+entrySelectCols+`
		FROM entries e
		WHERE e.site_id = ? AND e.id = ?
	`, siteID, id)
	return scanEntry(row)
}

func (s *entryStore) GetBySlug(ctx context.Context, siteID, postTypeSlug, locale, slug string) (*domain.Entry, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	args := []any{siteID, postTypeSlug, slug}
	q := `SELECT ` + entrySelectCols + ` FROM entries e WHERE e.site_id = ? AND e.post_type_slug = ? AND e.slug = ? AND e.status != 'trashed'`
	if locale != "" {
		q += ` AND e.locale = ?`
		args = append(args, locale)
	}
	q += ` ORDER BY e.created_at ASC, e.id ASC LIMIT 1`
	return scanEntry(s.reader(qctx).QueryRowContext(qctx, q, args...))
}

func (s *entryStore) GetPublishedBySlug(ctx context.Context, siteID, postTypeID, slug, locale string) (*domain.Entry, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	args := []any{siteID, postTypeID, slug}
	q := `SELECT ` + entrySelectCols + ` FROM entries e WHERE e.site_id = ? AND e.post_type_id = ? AND e.slug = ? AND e.status = 'published' AND e.published_data IS NOT NULL`
	if locale != "" {
		q += ` AND e.locale = ?`
		args = append(args, locale)
	}
	q += ` ORDER BY e.created_at ASC, e.id ASC LIMIT 1`
	return scanEntry(s.reader(qctx).QueryRowContext(qctx, q, args...))
}

func (s *entryStore) GetByIDs(ctx context.Context, siteID string, ids []string) ([]domain.Entry, error) {
	if len(ids) == 0 {
		return []domain.Entry{}, nil
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	out := make([]domain.Entry, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	dedupIDs := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		dedupIDs = append(dedupIDs, id)
	}
	for start := 0; start < len(dedupIDs); start += sqliteInChunkSize {
		end := start + sqliteInChunkSize
		if end > len(dedupIDs) {
			end = len(dedupIDs)
		}
		chunk := dedupIDs[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, 0, len(chunk)+1)
		args = append(args, siteID)
		for i, id := range chunk {
			placeholders[i] = "?"
			args = append(args, id)
		}
		if err := func() error {
			rows, err := s.reader(qctx).QueryContext(qctx, `
				SELECT `+entrySelectCols+`
				FROM entries e
				WHERE e.site_id = ? AND e.id IN (`+strings.Join(placeholders, ",")+`)
			`, args...)
			if err != nil {
				return mapSQLiteErr(err)
			}
			defer rows.Close()

			for rows.Next() {
				e, err := scanEntry(rows)
				if err != nil {
					return err
				}
				out = append(out, *e)
			}
			if err := rows.Err(); err != nil {
				return mapSQLiteErr(err)
			}
			return nil
		}(); err != nil {
			return nil, err
		}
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

	var (
		joinClause string
		joinArgs   []any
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
			col = "value_bool"
		case store.IndexValueTime:
			col = "value_time"
		}
		joinClause = fmt.Sprintf(`
			LEFT JOIN (
				SELECT entry_id, %s(%s) AS sort_val
				FROM entry_field_index
				WHERE site_id = ? AND post_type_id = ? AND field_key = ?
				GROUP BY entry_id
			) sf ON sf.entry_id = e.id
		`, aggFn, col)
		joinArgs = append(joinArgs, query.SiteID, query.PostTypeID, sortSpec.Field)
		sortExpr = "sf.sort_val"
	}

	whereParts := []string{"e.site_id = ?"}
	whereArgs := []any{query.SiteID}

	if query.PostTypeID != "" {
		whereParts = append(whereParts, "e.post_type_id = ?")
		whereArgs = append(whereArgs, query.PostTypeID)
	} else if query.PostTypeSlug != "" {
		whereParts = append(whereParts, "e.post_type_slug = ?")
		whereArgs = append(whereArgs, query.PostTypeSlug)
	}

	switch {
	case query.PublishedOnly:
		whereParts = append(whereParts, "e.status = 'published' AND e.published_data IS NOT NULL")
	case len(query.Statuses) > 0:
		ph := make([]string, len(query.Statuses))
		for i, st := range query.Statuses {
			ph[i] = "?"
			whereArgs = append(whereArgs, st)
		}
		whereParts = append(whereParts, "e.status IN ("+strings.Join(ph, ",")+")")
	case !query.IncludeTrashed:
		whereParts = append(whereParts, "e.status != 'trashed'")
	}

	publishedOnly := query.PublishedOnly || (len(query.Statuses) == 1 && query.Statuses[0] == domain.EntryStatusPublished)

	if query.Locale != "" {
		whereParts = append(whereParts, "e.locale = ?")
		whereArgs = append(whereArgs, query.Locale)
	}

	if query.SearchFolded != "" {
		pat := "%" + escapeLike(query.SearchFolded) + "%"
		whereParts = append(whereParts, `(e.label_key LIKE ? ESCAPE '\' OR e.search_key LIKE ? ESCAPE '\' OR overt_lower(e.slug) LIKE ? ESCAPE '\')`)
		whereArgs = append(whereArgs, pat, pat, pat)
	}

	// Filters
	for _, f := range query.Filters {
		clause, fArgs, err := buildSQLiteFilterClause(f, publishedOnly)
		if err != nil {
			return store.EntryListResult{}, err
		}
		if clause != "" {
			whereParts = append(whereParts, clause)
			whereArgs = append(whereArgs, fArgs...)
		}
	}

	// Keyset cursor predicate (ZERO OFFSET).
	// System sort columns other than publishedAt are NOT NULL, so omitting the
	// NULLS-LAST CASE wrapper lets SQLite satisfy ORDER BY and keyset seek via B-tree indexes.
	sortNotNull := !customSort && sortSpec.Field != "publishedAt"
	cmpOp := ">"
	dirSQL := "ASC"
	if sortSpec.Desc {
		cmpOp = "<"
		dirSQL = "DESC"
	}
	if query.Cursor != nil {
		if query.Cursor.SortNull {
			whereParts = append(whereParts, fmt.Sprintf("(%s IS NULL AND e.id %s ?)", sortExpr, cmpOp))
			whereArgs = append(whereArgs, query.Cursor.ID)
		} else {
			cv, err := sqliteCursorVal(sortSpec, query.Cursor)
			if err != nil {
				return store.EntryListResult{}, err
			}
			if sortNotNull {
				whereParts = append(whereParts, fmt.Sprintf("((%s, e.id) %s (?, ?))", sortExpr, cmpOp))
				whereArgs = append(whereArgs, cv, query.Cursor.ID)
			} else {
				whereParts = append(whereParts, fmt.Sprintf("((%s %s ?) OR (%s = ? AND e.id %s ?) OR (%s IS NULL))", sortExpr, cmpOp, sortExpr, cmpOp, sortExpr))
				whereArgs = append(whereArgs, cv, cv, query.Cursor.ID)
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

	sqlQuery := fmt.Sprintf(`
		SELECT %s%s
		FROM entries e
		%s
		WHERE %s
		ORDER BY %s
		LIMIT ?
	`, entrySelectCols, selectExtra, joinClause, strings.Join(whereParts, " AND "), orderByClause)

	allArgs := make([]any, 0, len(joinArgs)+len(whereArgs)+1)
	allArgs = append(allArgs, joinArgs...)
	allArgs = append(allArgs, whereArgs...)
	allArgs = append(allArgs, limit+1)

	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	rows, err := s.reader(qctx).QueryContext(qctx, sqlQuery, allArgs...)
	if err != nil {
		return store.EntryListResult{}, mapSQLiteErr(err)
	}
	defer rows.Close()

	entries := make([]domain.Entry, 0, limit)
	sortVals := make([]any, 0, limit)

	for rows.Next() {
		if customSort {
			e, sv, err := scanEntryWithSortVal(rows, sortSpec.ValueType)
			if err != nil {
				return store.EntryListResult{}, err
			}
			entries = append(entries, *e)
			sortVals = append(sortVals, sv)
		} else {
			e, err := scanEntry(rows)
			if err != nil {
				return store.EntryListResult{}, err
			}
			entries = append(entries, *e)
		}
	}
	if err := rows.Err(); err != nil {
		return store.EntryListResult{}, mapSQLiteErr(err)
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
		res.NextCursor = store.EncodeEntryCursor(buildEntryCursor(sortSpec, last, customSort, lastSV))
	}
	res.Entries = entries
	return res, nil
}

func buildSQLiteFilterClause(f store.EntryFilter, publishedOnly bool) (string, []any, error) {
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
			return "", nil, fmt.Errorf("unsupported system text filter %q", f.Field)
		}
		return buildSQLiteTextOp(col, f.Op, f.Values)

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
			return "", nil, fmt.Errorf("unsupported system time filter %q", f.Field)
		}
		return buildSQLiteTimeOp(col, f.Op, f.Values)

	case store.IndexValueRef:
		snapshotCond := ""
		if publishedOnly {
			snapshotCond = " AND r.snapshot = 'published'"
		}
		if f.Op == "is_null" {
			return `NOT EXISTS (SELECT 1 FROM entry_references r WHERE r.site_id = e.site_id AND r.source_entry_id = e.id AND r.field_key = ?` + snapshotCond + `)`,
				[]any{f.Field}, nil
		}
		if f.Op == "eq" && len(f.Values) > 0 {
			return `EXISTS (SELECT 1 FROM entry_references r WHERE r.site_id = e.site_id AND r.source_entry_id = e.id AND r.field_key = ? AND r.target_entry_id = ?` + snapshotCond + `)`,
				[]any{f.Field, f.Values[0]}, nil
		}
		if f.Op == "in" && len(f.Values) > 0 {
			ph := make([]string, len(f.Values))
			args := make([]any, 0, len(f.Values)+1)
			args = append(args, f.Field)
			for i, v := range f.Values {
				ph[i] = "?"
				args = append(args, v)
			}
			return `EXISTS (SELECT 1 FROM entry_references r WHERE r.site_id = e.site_id AND r.source_entry_id = e.id AND r.field_key = ? AND r.target_entry_id IN (` + strings.Join(ph, ",") + `)` + snapshotCond + `)`,
				args, nil
		}
		return "", nil, fmt.Errorf("unsupported reference filter op %q", f.Op)

	case store.IndexValueText:
		cond, cArgs, err := buildSQLiteTextOp("fi.value_text", f.Op, f.Values)
		if err != nil {
			return "", nil, err
		}
		args := append([]any{f.Field}, cArgs...)
		return `EXISTS (SELECT 1 FROM entry_field_index fi WHERE fi.entry_id = e.id AND fi.site_id = e.site_id AND fi.post_type_id = e.post_type_id AND fi.field_key = ? AND ` + cond + `)`, args, nil

	case store.IndexValueNum:
		cond, cArgs, err := buildSQLiteNumOp("fi.value_num", f.Op, f.Values)
		if err != nil {
			return "", nil, err
		}
		args := append([]any{f.Field}, cArgs...)
		return `EXISTS (SELECT 1 FROM entry_field_index fi WHERE fi.entry_id = e.id AND fi.site_id = e.site_id AND fi.post_type_id = e.post_type_id AND fi.field_key = ? AND ` + cond + `)`, args, nil

	case store.IndexValueBool:
		cond, cArgs, err := buildSQLiteBoolOp("fi.value_bool", f.Op, f.Values)
		if err != nil {
			return "", nil, err
		}
		args := append([]any{f.Field}, cArgs...)
		return `EXISTS (SELECT 1 FROM entry_field_index fi WHERE fi.entry_id = e.id AND fi.site_id = e.site_id AND fi.post_type_id = e.post_type_id AND fi.field_key = ? AND ` + cond + `)`, args, nil

	case store.IndexValueTime:
		cond, cArgs, err := buildSQLiteTimeOp("fi.value_time", f.Op, f.Values)
		if err != nil {
			return "", nil, err
		}
		args := append([]any{f.Field}, cArgs...)
		return `EXISTS (SELECT 1 FROM entry_field_index fi WHERE fi.entry_id = e.id AND fi.site_id = e.site_id AND fi.post_type_id = e.post_type_id AND fi.field_key = ? AND ` + cond + `)`, args, nil
	}
	return "", nil, fmt.Errorf("unsupported filter value type %q", f.ValueType)
}

func buildSQLiteTextOp(col, op string, vals []string) (string, []any, error) {
	if len(vals) == 0 {
		return "", nil, errors.New("filter value required")
	}
	switch op {
	case "eq":
		return col + " = ?", []any{vals[0]}, nil
	case "in":
		ph := make([]string, len(vals))
		args := make([]any, len(vals))
		for i, v := range vals {
			ph[i] = "?"
			args[i] = v
		}
		return col + " IN (" + strings.Join(ph, ",") + ")", args, nil
	case "contains":
		return fmt.Sprintf(`overt_lower(%s) LIKE ? ESCAPE '\'`, col), []any{"%" + escapeLike(strings.ToLower(vals[0])) + "%"}, nil
	case "gte":
		return col + " >= ?", []any{vals[0]}, nil
	case "lte":
		return col + " <= ?", []any{vals[0]}, nil
	default:
		return "", nil, fmt.Errorf("unsupported text filter op %q", op)
	}
}

func buildSQLiteNumOp(col, op string, vals []string) (string, []any, error) {
	if len(vals) == 0 {
		return "", nil, errors.New("filter value required")
	}
	parseOne := func(s string) (float64, error) {
		return strconv.ParseFloat(strings.TrimSpace(s), 64)
	}
	switch op {
	case "eq":
		n, err := parseOne(vals[0])
		if err != nil {
			return "", nil, err
		}
		return col + " = ?", []any{n}, nil
	case "gte":
		n, err := parseOne(vals[0])
		if err != nil {
			return "", nil, err
		}
		return col + " >= ?", []any{n}, nil
	case "lte":
		n, err := parseOne(vals[0])
		if err != nil {
			return "", nil, err
		}
		return col + " <= ?", []any{n}, nil
	case "in":
		ph := make([]string, len(vals))
		args := make([]any, len(vals))
		for i, v := range vals {
			n, err := parseOne(v)
			if err != nil {
				return "", nil, err
			}
			ph[i] = "?"
			args[i] = n
		}
		return col + " IN (" + strings.Join(ph, ",") + ")", args, nil
	default:
		return "", nil, fmt.Errorf("unsupported number filter op %q", op)
	}
}

func buildSQLiteBoolOp(col, op string, vals []string) (string, []any, error) {
	if len(vals) == 0 {
		return "", nil, errors.New("filter value required")
	}
	parseOne := func(s string) (int, error) {
		b, err := strconv.ParseBool(strings.TrimSpace(s))
		if err != nil {
			return 0, fmt.Errorf("invalid boolean filter value %q", s)
		}
		if b {
			return 1, nil
		}
		return 0, nil
	}
	switch op {
	case "eq":
		v, err := parseOne(vals[0])
		if err != nil {
			return "", nil, err
		}
		return col + " = ?", []any{v}, nil
	case "in":
		ph := make([]string, len(vals))
		args := make([]any, len(vals))
		for i, raw := range vals {
			v, err := parseOne(raw)
			if err != nil {
				return "", nil, err
			}
			ph[i] = "?"
			args[i] = v
		}
		return col + " IN (" + strings.Join(ph, ",") + ")", args, nil
	default:
		return "", nil, fmt.Errorf("unsupported boolean filter op %q", op)
	}
}

func buildSQLiteTimeOp(col, op string, vals []string) (string, []any, error) {
	if len(vals) == 0 {
		return "", nil, errors.New("filter value required")
	}
	parseOne := func(s string) (string, error) {
		t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
		if err != nil {
			t, err = time.Parse("2006-01-02", strings.TrimSpace(s))
			if err != nil {
				return "", err
			}
		}
		return formatSQLiteTime(t), nil
	}
	switch op {
	case "eq":
		ts, err := parseOne(vals[0])
		if err != nil {
			return "", nil, err
		}
		return col + " = ?", []any{ts}, nil
	case "gte":
		ts, err := parseOne(vals[0])
		if err != nil {
			return "", nil, err
		}
		return col + " >= ?", []any{ts}, nil
	case "lte":
		ts, err := parseOne(vals[0])
		if err != nil {
			return "", nil, err
		}
		return col + " <= ?", []any{ts}, nil
	case "in":
		ph := make([]string, len(vals))
		args := make([]any, len(vals))
		for i, v := range vals {
			ts, err := parseOne(v)
			if err != nil {
				return "", nil, err
			}
			ph[i] = "?"
			args[i] = ts
		}
		return col + " IN (" + strings.Join(ph, ",") + ")", args, nil
	default:
		return "", nil, fmt.Errorf("unsupported time filter op %q", op)
	}
}

func sqliteCursorVal(sortSpec store.EntrySort, c *store.EntryCursor) (any, error) {
	switch sortSpec.Field {
	case "createdAt", "updatedAt", "publishedAt":
		t, err := parseSQLiteTime(c.SortTime)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid sort timestamp: %v", store.ErrInvalidCursor, err)
		}
		return formatSQLiteTime(t), nil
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
			if *c.SortBool {
				return 1, nil
			}
			return 0, nil
		case store.IndexValueTime:
			t, err := parseSQLiteTime(c.SortTime)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid sort timestamp: %v", store.ErrInvalidCursor, err)
			}
			return formatSQLiteTime(t), nil
		default:
			return c.SortText, nil
		}
	}
}

func buildEntryCursor(sortSpec store.EntrySort, e domain.Entry, customSort bool, customVal any) store.EntryCursor {
	c := store.EntryCursor{
		SortField: sortSpec.Field,
		Desc:      sortSpec.Desc,
		ID:        e.ID,
	}
	if !customSort {
		switch sortSpec.Field {
		case "createdAt":
			c.SortTime = formatSQLiteTime(e.CreatedAt)
		case "updatedAt":
			c.SortTime = formatSQLiteTime(e.UpdatedAt)
		case "publishedAt":
			if e.PublishedAt == nil {
				c.SortNull = true
			} else {
				c.SortTime = formatSQLiteTime(*e.PublishedAt)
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
		if sortSpec.ValueType == store.IndexValueTime {
			c.SortTime = v
		} else {
			c.SortText = v
		}
	case float64:
		c.SortNum = &v
	case bool:
		c.SortBool = &v
	case time.Time:
		c.SortTime = formatSQLiteTime(v)
	default:
		c.SortNull = true
	}
	return c
}

func (s *entryStore) CountByPostType(ctx context.Context, siteID, postTypeSlug string) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	var count int64
	err := s.reader(qctx).QueryRowContext(qctx, `
		SELECT COUNT(*)
		FROM entries
		WHERE site_id = ? AND post_type_slug = ? AND status != 'trashed'
	`, siteID, postTypeSlug).Scan(&count)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return count, nil
}

func (s *entryStore) CountNonTrashedByPostTypeLocale(ctx context.Context, siteID, postTypeID, locale string) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	var count int64
	err := s.reader(qctx).QueryRowContext(qctx, `
		SELECT COUNT(*)
		FROM entries
		WHERE site_id = ? AND post_type_id = ? AND locale = ? AND status != 'trashed'
	`, siteID, postTypeID, locale).Scan(&count)
	if err != nil {
		return 0, mapSQLiteErr(err)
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

	ph := make([]string, len(query.TargetPostTypes))
	baseArgs := make([]any, 0, len(query.TargetPostTypes)+1)
	baseArgs = append(baseArgs, query.SiteID)
	for i, slug := range query.TargetPostTypes {
		ph[i] = "?"
		baseArgs = append(baseArgs, slug)
	}
	inClause := strings.Join(ph, ",")

	var totalEligible int64
	if err := s.reader(qctx).QueryRowContext(qctx, `
		SELECT COUNT(*)
		FROM entries
		WHERE site_id = ? AND post_type_slug IN (`+inClause+`) AND status != 'trashed'
	`, baseArgs...).Scan(&totalEligible); err != nil {
		return store.ReferenceSearchResult{}, mapSQLiteErr(err)
	}

	whereParts := []string{
		"site_id = ?",
		"post_type_slug IN (" + inClause + ")",
		"status != 'trashed'",
	}
	args := append([]any{}, baseArgs...)

	if query.FoldedQuery != "" {
		pat := "%" + escapeLike(query.FoldedQuery) + "%"
		whereParts = append(whereParts, `(label_key LIKE ? ESCAPE '\' OR search_key LIKE ? ESCAPE '\' OR overt_lower(slug) LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat)
	}
	if query.Cursor != nil {
		whereParts = append(whereParts, `(label_key > ? OR (label_key = ? AND id > ?))`)
		args = append(args, query.Cursor.LabelKey, query.Cursor.LabelKey, query.Cursor.ID)
	}
	args = append(args, limit+1)

	rows, err := s.reader(qctx).QueryContext(qctx, `
		SELECT id, post_type_slug, slug, display_label, status, label_key
		FROM entries
		WHERE `+strings.Join(whereParts, " AND ")+`
		ORDER BY label_key ASC, id ASC
		LIMIT ?
	`, args...)
	if err != nil {
		return store.ReferenceSearchResult{}, mapSQLiteErr(err)
	}
	defer rows.Close()

	items := make([]store.ReferenceOption, 0, limit)
	for rows.Next() {
		var opt store.ReferenceOption
		if err := rows.Scan(&opt.ID, &opt.PostType, &opt.Slug, &opt.DisplayLabel, &opt.Status, &opt.LabelKey); err != nil {
			return store.ReferenceSearchResult{}, mapSQLiteErr(err)
		}
		items = append(items, opt)
	}
	if err := rows.Err(); err != nil {
		return store.ReferenceSearchResult{}, mapSQLiteErr(err)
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
	rows, err := s.reader(qctx).QueryContext(qctx, `
		SELECT r.site_id, r.source_entry_id, r.source_post_type_slug, r.field_key,
		       r.target_entry_id, r.target_post_type_slug, r.integrity, r.snapshot
		FROM entry_references r
		JOIN entries src ON src.id = r.source_entry_id AND src.site_id = r.site_id
		WHERE r.site_id = ? AND r.target_entry_id = ? AND src.status != 'trashed'
		ORDER BY r.source_entry_id ASC, r.field_key ASC, r.snapshot ASC
	`, siteID, targetEntryID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.EntryReferenceRow, 0)
	for rows.Next() {
		var r domain.EntryReferenceRow
		if err := rows.Scan(&r.SiteID, &r.SourceEntryID, &r.SourcePostTypeSlug, &r.FieldKey, &r.TargetEntryID, &r.TargetPostTypeSlug, &r.Integrity, &r.Snapshot); err != nil {
			return nil, mapSQLiteErr(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (s *entryStore) ListOutgoingReferences(ctx context.Context, siteID, sourceEntryID string) ([]domain.EntryReferenceRow, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	rows, err := s.reader(qctx).QueryContext(qctx, `
		SELECT r.site_id, r.source_entry_id, r.source_post_type_slug, r.field_key,
		       r.target_entry_id, r.target_post_type_slug, r.integrity, r.snapshot
		FROM entry_references r
		JOIN entries src ON src.id = r.source_entry_id AND src.site_id = r.site_id
		WHERE r.site_id = ? AND r.source_entry_id = ? AND src.status != 'trashed'
		ORDER BY r.field_key ASC, r.target_entry_id ASC, r.snapshot ASC
	`, siteID, sourceEntryID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.EntryReferenceRow, 0)
	for rows.Next() {
		var r domain.EntryReferenceRow
		if err := rows.Scan(&r.SiteID, &r.SourceEntryID, &r.SourcePostTypeSlug, &r.FieldKey, &r.TargetEntryID, &r.TargetPostTypeSlug, &r.Integrity, &r.Snapshot); err != nil {
			return nil, mapSQLiteErr(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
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
	rows, err := s.reader(qctx).QueryContext(qctx, `
		SELECT id, entry_id, site_id, version, status, data_snapshot,
		       diff_summary, commit_message, actor, idempotency_key, created_at
		FROM entry_versions
		WHERE site_id = ? AND entry_id = ?
		ORDER BY version DESC
		LIMIT ?
	`, siteID, entryID, limit)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.EntryVersion, 0)
	for rows.Next() {
		v, err := scanEntryVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (s *entryStore) GetVersion(ctx context.Context, siteID, entryID string, version int) (*domain.EntryVersion, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	row := s.reader(qctx).QueryRowContext(qctx, `
		SELECT id, entry_id, site_id, version, status, data_snapshot,
		       diff_summary, commit_message, actor, idempotency_key, created_at
		FROM entry_versions
		WHERE site_id = ? AND entry_id = ? AND version = ?
	`, siteID, entryID, version)
	return scanEntryVersion(row)
}

func (s *entryStore) DeletePermanent(ctx context.Context, siteID, entryID string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := s.writer(qctx).ExecContext(qctx, `DELETE FROM entries WHERE site_id = ? AND id = ?`, siteID, entryID)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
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

	return s.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		if checkStrongRefs {
			var hasStrong int
			err := tx.QueryRowContext(txCtx, `
				SELECT 1
				FROM entry_references r
				JOIN entries src ON src.id = r.source_entry_id
				WHERE r.site_id = ? AND r.target_entry_id = ? AND r.integrity = 'strong'
				  AND r.source_entry_id != ? AND src.status != 'trashed'
				LIMIT 1
			`, siteID, entryID, entryID).Scan(&hasStrong)
			if err == nil {
				return fmt.Errorf("%w: entry has incoming strong references", store.ErrConflict)
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return mapSQLiteErr(err)
			}
		}

		delArgs := []any{siteID, entryID}
		whereClause := "WHERE site_id = ? AND id = ?"
		if expectedVersion > 0 {
			whereClause += " AND version = ?"
			delArgs = append(delArgs, expectedVersion)
		}
		if len(expectedStatuses) > 0 {
			ph := make([]string, len(expectedStatuses))
			for i, st := range expectedStatuses {
				ph[i] = "?"
				delArgs = append(delArgs, st)
			}
			whereClause += " AND status IN (" + strings.Join(ph, ",") + ")"
		}

		res, err := tx.ExecContext(txCtx, `DELETE FROM entries `+whereClause, delArgs...)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			if expectedVersion > 0 || len(expectedStatuses) > 0 {
				var curVersion int
				var curStatus string
				checkErr := tx.QueryRowContext(txCtx, `SELECT version, status FROM entries WHERE site_id = ? AND id = ?`, siteID, entryID).Scan(&curVersion, &curStatus)
				if checkErr == nil {
					if expectedVersion > 0 && curVersion != expectedVersion {
						return fmt.Errorf("%w: %w", store.ErrVersionConflict, store.ErrConflict)
					}
					if len(expectedStatuses) > 0 {
						return fmt.Errorf("%w: entry status %q cannot be purged", store.ErrInvalidStateTransition, curStatus)
					}
					return fmt.Errorf("%w: %w", store.ErrVersionConflict, store.ErrConflict)
				}
				if !errors.Is(checkErr, sql.ErrNoRows) {
					return mapSQLiteErr(checkErr)
				}
			}
			return store.ErrNotFound
		}

		if outbox != nil {
			if err := insertOutboxEventTx(txCtx, tx, outbox); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *entryStore) ListPublishedSitemap(ctx context.Context, siteID string) ([]domain.SitemapItem, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	rows, err := s.reader(qctx).QueryContext(qctx, `
		SELECT public_url, post_type_slug, slug, COALESCE(published_updated_at, updated_at)
		FROM entries
		WHERE site_id = ? AND status = 'published' AND published_data IS NOT NULL AND public_url != ''
		ORDER BY COALESCE(published_updated_at, updated_at) DESC, id DESC
		LIMIT ?
	`, siteID, sitemapMaxURLs)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.SitemapItem, 0)
	for rows.Next() {
		var (
			item      domain.SitemapItem
			updatedAt string
		)
		if err := rows.Scan(&item.URL, &item.PostType, &item.Slug, &updatedAt); err != nil {
			return nil, mapSQLiteErr(err)
		}
		t, err := parseSQLiteTime(updatedAt)
		if err != nil {
			return nil, fmt.Errorf("sqlite: parse sitemap updated_at: %w", err)
		}
		item.UpdatedAt = t
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (s *entryStore) ListRedirects(ctx context.Context, siteID string) ([]domain.Redirect, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	rows, err := s.reader(qctx).QueryContext(qctx, `
		SELECT id, site_id, from_path, to_path, entry_id, status_code, created_at
		FROM redirects
		WHERE site_id = ?
		ORDER BY created_at DESC, id DESC
	`, siteID)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.Redirect, 0)
	for rows.Next() {
		var (
			r         domain.Redirect
			entryID   sql.NullString
			createdAt string
		)
		if err := rows.Scan(&r.ID, &r.SiteID, &r.FromPath, &r.ToPath, &entryID, &r.StatusCode, &createdAt); err != nil {
			return nil, mapSQLiteErr(err)
		}
		if entryID.Valid {
			r.EntryID = entryID.String
		}
		t, err := parseSQLiteTime(createdAt)
		if err != nil {
			return nil, fmt.Errorf("sqlite: parse redirect created_at: %w", err)
		}
		r.CreatedAt = t
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func scanEntry(scanner rowScanner) (*domain.Entry, error) {
	var (
		e                  domain.Entry
		draftJSON          string
		pubJSON            sql.NullString
		publishedAt        sql.NullString
		publishedUpdatedAt sql.NullString
		scheduledAt        sql.NullString
		unpublishAt        sql.NullString
		createdAt          string
		updatedAt          string
		trashedAt          sql.NullString
		createdByJSON      string
		updatedByJSON      string
	)
	if err := scanner.Scan(
		&e.ID, &e.SiteID, &e.PostTypeID, &e.PostTypeSlug, &e.Locale, &e.TranslationGroupID,
		&e.Status, &e.Slug, &e.LastPublishedSlug, &e.DraftSlug, &e.PublicURL, &e.Version, &e.ETag, &e.SchemaVersionAtWrite,
		&draftJSON, &pubJSON, &e.DisplayLabel, &e.LabelKey, &e.SearchKey,
		&publishedAt, &publishedUpdatedAt, &scheduledAt, &unpublishAt, &createdAt, &updatedAt, &trashedAt,
		&createdByJSON, &updatedByJSON,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return hydrateSQLiteEntry(&e, draftJSON, pubJSON, publishedAt, publishedUpdatedAt, scheduledAt, unpublishAt, createdAt, updatedAt, trashedAt, createdByJSON, updatedByJSON)
}

func scanEntryWithSortVal(scanner rowScanner, valueType string) (*domain.Entry, any, error) {
	var (
		e                  domain.Entry
		draftJSON          string
		pubJSON            sql.NullString
		publishedAt        sql.NullString
		publishedUpdatedAt sql.NullString
		scheduledAt        sql.NullString
		unpublishAt        sql.NullString
		createdAt          string
		updatedAt          string
		trashedAt          sql.NullString
		createdByJSON      string
		updatedByJSON      string
		sortText           sql.NullString
		sortNum            sql.NullFloat64
		sortBool           sql.NullInt64
	)

	var sortDest any
	switch valueType {
	case store.IndexValueNum:
		sortDest = &sortNum
	case store.IndexValueBool:
		sortDest = &sortBool
	default:
		sortDest = &sortText
	}

	if err := scanner.Scan(
		&e.ID, &e.SiteID, &e.PostTypeID, &e.PostTypeSlug, &e.Locale, &e.TranslationGroupID,
		&e.Status, &e.Slug, &e.LastPublishedSlug, &e.DraftSlug, &e.PublicURL, &e.Version, &e.ETag, &e.SchemaVersionAtWrite,
		&draftJSON, &pubJSON, &e.DisplayLabel, &e.LabelKey, &e.SearchKey,
		&publishedAt, &publishedUpdatedAt, &scheduledAt, &unpublishAt, &createdAt, &updatedAt, &trashedAt,
		&createdByJSON, &updatedByJSON,
		sortDest,
	); err != nil {
		return nil, nil, mapSQLiteErr(err)
	}

	hydrated, err := hydrateSQLiteEntry(&e, draftJSON, pubJSON, publishedAt, publishedUpdatedAt, scheduledAt, unpublishAt, createdAt, updatedAt, trashedAt, createdByJSON, updatedByJSON)
	if err != nil {
		return nil, nil, err
	}

	var sv any
	switch valueType {
	case store.IndexValueNum:
		if sortNum.Valid {
			sv = sortNum.Float64
		}
	case store.IndexValueBool:
		if sortBool.Valid {
			sv = sortBool.Int64 != 0
		}
	default:
		if sortText.Valid {
			sv = sortText.String
		}
	}
	return hydrated, sv, nil
}

func hydrateSQLiteEntry(
	e *domain.Entry,
	draftJSON string,
	pubJSON, publishedAt, publishedUpdatedAt, scheduledAt, unpublishAt sql.NullString,
	createdAt, updatedAt string,
	trashedAt sql.NullString,
	createdByJSON, updatedByJSON string,
) (*domain.Entry, error) {
	if err := unmarshalJSONMap([]byte(draftJSON), &e.DraftData); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal draft_data: %w", err)
	}
	if pubJSON.Valid && pubJSON.String != "" {
		if err := unmarshalJSONMap([]byte(pubJSON.String), &e.PublishedData); err != nil {
			return nil, fmt.Errorf("sqlite: unmarshal published_data: %w", err)
		}
	}
	if err := json.Unmarshal([]byte(createdByJSON), &e.CreatedBy); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal created_by: %w", err)
	}
	if err := json.Unmarshal([]byte(updatedByJSON), &e.UpdatedBy); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal updated_by: %w", err)
	}

	var err error
	if e.PublishedAt, err = parseSQLiteNullTime(publishedAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse published_at: %w", err)
	}
	if e.PublishedUpdatedAt, err = parseSQLiteNullTime(publishedUpdatedAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse published_updated_at: %w", err)
	}
	if e.ScheduledAt, err = parseSQLiteNullTime(scheduledAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse scheduled_at: %w", err)
	}
	if e.UnpublishAt, err = parseSQLiteNullTime(unpublishAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse unpublish_at: %w", err)
	}
	if e.CreatedAt, err = parseSQLiteTime(createdAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse created_at: %w", err)
	}
	if e.UpdatedAt, err = parseSQLiteTime(updatedAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse updated_at: %w", err)
	}
	if e.TrashedAt, err = parseSQLiteNullTime(trashedAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse trashed_at: %w", err)
	}
	e.Normalize()
	return e, nil
}

func scanEntryVersion(scanner rowScanner) (*domain.EntryVersion, error) {
	var (
		v         domain.EntryVersion
		snapJSON  string
		actorJSON string
		createdAt string
	)
	if err := scanner.Scan(
		&v.ID, &v.EntryID, &v.SiteID, &v.Version, &v.Status, &snapJSON,
		&v.DiffSummary, &v.CommitMessage, &actorJSON, &v.IdempotencyKey, &createdAt,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}
	if err := unmarshalJSONMap([]byte(snapJSON), &v.DataSnapshot); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal version data_snapshot: %w", err)
	}
	if err := json.Unmarshal([]byte(actorJSON), &v.Actor); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal version actor: %w", err)
	}
	t, err := parseSQLiteTime(createdAt)
	if err != nil {
		return nil, fmt.Errorf("sqlite: parse version created_at: %w", err)
	}
	v.CreatedAt = t
	return &v, nil
}

func (s *entryStore) UpsertRedirect(ctx context.Context, red *domain.Redirect) error {
	if red == nil {
		return errors.New("sqlite: redirect must not be nil")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	return s.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		return upsertRedirectTx(txCtx, tx, red)
	})
}

func (s *entryStore) DeleteRedirect(ctx context.Context, siteID, id string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := s.writer(qctx).ExecContext(qctx, `DELETE FROM redirects WHERE site_id = ? AND id = ?`, siteID, id)
	if err != nil {
		return mapSQLiteErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return mapSQLiteErr(err)
	}
	if n == 0 {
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
	conds := []string{
		"e.status = ?",
		"e.scheduled_at IS NOT NULL",
		"e.scheduled_at <= ?",
	}
	args := []any{domain.EntryStatusScheduled, formatSQLiteTime(now)}
	if afterTS != nil {
		ts := formatSQLiteTime(*afterTS)
		conds = append(conds, "(e.scheduled_at > ? OR (e.scheduled_at = ? AND e.id > ?))")
		args = append(args, ts, ts, afterID)
	}
	args = append(args, limit)

	rows, err := s.reader(qctx).QueryContext(qctx, `
		SELECT `+entrySelectCols+`
		FROM entries e
		WHERE `+strings.Join(conds, " AND ")+`
		ORDER BY e.scheduled_at ASC, e.id ASC
		LIMIT ?
	`, args...)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.Entry, 0)
	for rows.Next() {
		entry, err := scanEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *entry)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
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
	conds := []string{
		"e.status = ?",
		"e.unpublish_at IS NOT NULL",
		"e.unpublish_at <= ?",
	}
	args := []any{domain.EntryStatusPublished, formatSQLiteTime(now)}
	if afterTS != nil {
		ts := formatSQLiteTime(*afterTS)
		conds = append(conds, "(e.unpublish_at > ? OR (e.unpublish_at = ? AND e.id > ?))")
		args = append(args, ts, ts, afterID)
	}
	args = append(args, limit)

	rows, err := s.reader(qctx).QueryContext(qctx, `
		SELECT `+entrySelectCols+`
		FROM entries e
		WHERE `+strings.Join(conds, " AND ")+`
		ORDER BY e.unpublish_at ASC, e.id ASC
		LIMIT ?
	`, args...)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]domain.Entry, 0)
	for rows.Next() {
		entry, err := scanEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *entry)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func (s *entryStore) ListSchemaRecordsAfter(ctx context.Context, siteID, postTypeID, afterID string, limit int) ([]store.SchemaEntryRecord, error) {
	if limit <= 0 || limit > 1000 {
		limit = 250
	}
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	rows, err := s.reader(qctx).QueryContext(qctx, `
		SELECT id, version, locale, status, draft_data, published_data
		FROM entries
		WHERE site_id = ? AND post_type_id = ? AND id > ?
		ORDER BY id ASC
		LIMIT ?
	`, siteID, postTypeID, afterID, limit)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	out := make([]store.SchemaEntryRecord, 0, limit)
	for rows.Next() {
		var (
			rec          store.SchemaEntryRecord
			draftJSON    string
			publishedRaw sql.NullString
		)
		if err := rows.Scan(&rec.ID, &rec.Version, &rec.Locale, &rec.Status, &draftJSON, &publishedRaw); err != nil {
			return nil, mapSQLiteErr(err)
		}
		if err := json.Unmarshal([]byte(draftJSON), &rec.DraftData); err != nil {
			var typeErr *json.UnmarshalTypeError
			if errors.As(err, &typeErr) {
				rec.DraftData = map[string]any{}
			} else {
				return nil, fmt.Errorf("sqlite: unmarshal entry draft_data: %w", err)
			}
		}
		if publishedRaw.Valid && strings.TrimSpace(publishedRaw.String) != "" {
			if err := json.Unmarshal([]byte(publishedRaw.String), &rec.PublishedData); err != nil {
				var typeErr *json.UnmarshalTypeError
				if errors.As(err, &typeErr) {
					rec.PublishedData = map[string]any{}
				} else {
					return nil, fmt.Errorf("sqlite: unmarshal entry published_data: %w", err)
				}
			}
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func sqliteFilterUnchangedEntryVersionsTx(ctx context.Context, tx *sql.Tx, siteID, postTypeID string, expectedSchemaVersion int, expectedVersions map[string]int) ([]string, map[string]struct{}, error) {
	if expectedSchemaVersion > 0 {
		var curSchemaVer int
		if err := tx.QueryRowContext(ctx, `SELECT schema_version FROM post_types WHERE site_id = ? AND id = ?`, siteID, postTypeID).Scan(&curSchemaVer); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil, store.ErrSchemaVersionConflict
			}
			return nil, nil, mapSQLiteErr(err)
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
	unchangedSet := make(map[string]struct{}, len(allIDs))
	unchangedIDs := make([]string, 0, len(allIDs))
	for start := 0; start < len(allIDs); start += sqliteInChunkSize {
		end := start + sqliteInChunkSize
		if end > len(allIDs) {
			end = len(allIDs)
		}
		chunk := allIDs[start:end]
		ph := make([]string, len(chunk))
		args := make([]any, 0, len(chunk)+2)
		args = append(args, siteID, postTypeID)
		for i, id := range chunk {
			ph[i] = "?"
			args = append(args, id)
		}
		//nolint:gosec // placeholders are strictly '?' literals bound via args
		rows, err := tx.QueryContext(ctx, `
			SELECT id, version
			FROM entries
			WHERE site_id = ? AND post_type_id = ? AND id IN (`+strings.Join(ph, ",")+`)
		`, args...)
		if err != nil {
			return nil, nil, mapSQLiteErr(err)
		}
		for rows.Next() {
			var (
				id  string
				ver int
			)
			if err := rows.Scan(&id, &ver); err != nil {
				_ = rows.Close()
				return nil, nil, mapSQLiteErr(err)
			}
			if wantVer, ok := expectedVersions[id]; ok && (wantVer <= 0 || ver == wantVer) {
				unchangedSet[id] = struct{}{}
				unchangedIDs = append(unchangedIDs, id)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, nil, mapSQLiteErr(err)
		}
		_ = rows.Close()
	}
	return unchangedIDs, unchangedSet, nil
}

func (s *entryStore) ReplaceEntriesFieldIndexBatch(ctx context.Context, siteID, postTypeID string, expectedSchemaVersion, expectedSiteSchemaVersion int, expectedVersions map[string]int, rows []domain.EntryFieldIndexRow) error {
	if len(expectedVersions) == 0 {
		return nil
	}
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	return s.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		if expectedSiteSchemaVersion > 0 {
			var curSiteVer int
			if err := tx.QueryRowContext(txCtx, `SELECT schema_version FROM sites WHERE id = ?`, siteID).Scan(&curSiteVer); err != nil {
				return mapSQLiteErr(err)
			}
			if curSiteVer != expectedSiteSchemaVersion {
				return store.ErrSchemaVersionConflict
			}
		}
		unchangedIDs, unchangedSet, err := sqliteFilterUnchangedEntryVersionsTx(txCtx, tx, siteID, postTypeID, expectedSchemaVersion, expectedVersions)
		if err != nil {
			return err
		}
		if len(unchangedIDs) == 0 {
			return nil
		}
		for start := 0; start < len(unchangedIDs); start += sqliteInChunkSize {
			end := start + sqliteInChunkSize
			if end > len(unchangedIDs) {
				end = len(unchangedIDs)
			}
			chunk := unchangedIDs[start:end]
			ph := make([]string, len(chunk))
			args := make([]any, 0, len(chunk)+2)
			args = append(args, siteID, postTypeID)
			for i, id := range chunk {
				ph[i] = "?"
				args = append(args, id)
			}
			//nolint:gosec // placeholders are strictly '?' literals bound via args
			if _, err := tx.ExecContext(txCtx, `
				DELETE FROM entry_field_index
				WHERE site_id = ? AND post_type_id = ? AND entry_id IN (`+strings.Join(ph, ",")+`)
			`, args...); err != nil {
				return mapSQLiteErr(err)
			}
		}
		filteredRows := make([]domain.EntryFieldIndexRow, 0, len(rows))
		for _, r := range rows {
			if _, ok := unchangedSet[r.EntryID]; ok {
				filteredRows = append(filteredRows, r)
			}
		}
		return insertFieldIndexTx(txCtx, tx, filteredRows)
	})
}

func (s *entryStore) ReplaceEntriesUniqueValuesBatch(ctx context.Context, siteID, postTypeID string, expectedSchemaVersion int, expectedVersions map[string]int, rows []domain.EntryUniqueValueRow) error {
	if len(expectedVersions) == 0 {
		return nil
	}
	qctx, cancel := withDefaultTimeout(ctx, 15*time.Second)
	defer cancel()

	return s.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		unchangedIDs, unchangedSet, err := sqliteFilterUnchangedEntryVersionsTx(txCtx, tx, siteID, postTypeID, expectedSchemaVersion, expectedVersions)
		if err != nil {
			return err
		}
		if len(unchangedIDs) == 0 {
			return nil
		}
		for start := 0; start < len(unchangedIDs); start += sqliteInChunkSize {
			end := start + sqliteInChunkSize
			if end > len(unchangedIDs) {
				end = len(unchangedIDs)
			}
			chunk := unchangedIDs[start:end]
			ph := make([]string, len(chunk))
			args := make([]any, 0, len(chunk)+2)
			args = append(args, siteID, postTypeID)
			for i, id := range chunk {
				ph[i] = "?"
				args = append(args, id)
			}
			//nolint:gosec // placeholders are strictly '?' literals bound via args
			if _, err := tx.ExecContext(txCtx, `
				DELETE FROM entry_unique_values
				WHERE site_id = ? AND post_type_id = ? AND entry_id IN (`+strings.Join(ph, ",")+`)
			`, args...); err != nil {
				return mapSQLiteErr(err)
			}
		}
		if len(rows) == 0 {
			return nil
		}
		stmt, err := tx.PrepareContext(txCtx, `
			INSERT INTO entry_unique_values (
				site_id, post_type_id, locale, field_key, value_key, entry_id
			) VALUES (?, ?, ?, ?, ?, ?)
		`)
		if err != nil {
			return mapSQLiteErr(err)
		}
		defer stmt.Close()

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
			if _, err := stmt.ExecContext(txCtx, r.SiteID, r.PostTypeID, r.Locale, r.FieldKey, r.ValueKey, r.EntryID); err != nil {
				mapped := mapSQLiteErr(err)
				if errors.Is(mapped, store.ErrUniqueViolation) {
					return fmt.Errorf("%w: %v", store.ErrUniqueFieldConflict, err)
				}
				return mapped
			}
		}
		return nil
	})
}

// --- OperationStore ---

type operationStore struct {
	dbPools
}

func (o *operationStore) Claim(ctx context.Context, op *domain.Operation) (*domain.Operation, bool, error) {
	if op == nil {
		return nil, false, errors.New("sqlite: operation must not be nil")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()

	var (
		result  *domain.Operation
		claimed bool
	)
	err := o.withTx(qctx, func(txCtx context.Context, tx *sql.Tx) error {
		claimNow := op.CreatedAt.UTC().Truncate(time.Microsecond)
		if op.CreatedAt.IsZero() {
			claimNow = time.Now().UTC().Truncate(time.Microsecond)
		}
		claimExp := op.ExpiresAt.UTC().Truncate(time.Microsecond)
		if op.ExpiresAt.IsZero() {
			claimExp = claimNow.Add(60 * time.Second)
		}
		nowStr := formatSQLiteTime(claimNow)
		rawKey := extractRawIdempotencyKey(op.IdempotencyKey)
		var respBody any
		if len(op.ResponseBody) > 0 {
			respBody = string(op.ResponseBody)
		}
		res, err := tx.ExecContext(txCtx, `
			INSERT INTO operations (
				id, site_id, idempotency_key, raw_idempotency_key, actor_id, actor_scope, method, path,
				request_hash, status, response_status, response_body, created_at, expires_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (site_id, idempotency_key) DO UPDATE SET
				id = excluded.id,
				raw_idempotency_key = excluded.raw_idempotency_key,
				actor_id = excluded.actor_id,
				actor_scope = excluded.actor_scope,
				method = excluded.method,
				path = excluded.path,
				request_hash = excluded.request_hash,
				status = excluded.status,
				response_status = excluded.response_status,
				response_body = excluded.response_body,
				created_at = excluded.created_at,
				expires_at = excluded.expires_at
			WHERE operations.expires_at <= ?
		`,
			op.ID, op.SiteID, op.IdempotencyKey, rawKey, op.ActorID, op.ActorScope, op.Method, op.Path,
			op.RequestHash, op.Status, op.ResponseStatus, respBody,
			nowStr, formatSQLiteTime(claimExp),
			nowStr,
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 1 {
			cp := *op
			cp.CreatedAt = claimNow
			cp.ExpiresAt = claimExp
			result = &cp
			claimed = true
			return nil
		}

		existing, err := scanOperation(tx.QueryRowContext(txCtx, `
			SELECT id, site_id, idempotency_key, actor_id, actor_scope, method, path,
			       request_hash, status, response_status, response_body, created_at, expires_at
			FROM operations
			WHERE site_id = ? AND idempotency_key = ?
		`, op.SiteID, op.IdempotencyKey))
		if err != nil {
			return err
		}
		result = existing
		claimed = false
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return result, claimed, nil
}

func (o *operationStore) Complete(ctx context.Context, siteID, idempotencyKey, status string, responseStatus int, responseBody json.RawMessage) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	var body any
	if len(responseBody) > 0 {
		body = string(responseBody)
	}
	res, err := o.writer(qctx).ExecContext(qctx, `
		UPDATE operations
		SET status = ?, response_status = ?, response_body = ?
		WHERE site_id = ? AND idempotency_key = ?
	`, status, responseStatus, body, siteID, idempotencyKey)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (o *operationStore) CompleteWithTTL(ctx context.Context, siteID, idempotencyKey, status string, statusCode int, responseBody json.RawMessage, expiresAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	var body any
	if len(responseBody) > 0 {
		body = string(responseBody)
	}
	res, err := o.writer(qctx).ExecContext(qctx, `
		UPDATE operations
		SET status = ?, response_status = ?, response_body = ?, expires_at = ?
		WHERE site_id = ? AND idempotency_key = ?
	`, status, statusCode, body, formatSQLiteTime(expiresAt), siteID, idempotencyKey)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (o *operationStore) CompleteWithTTLByID(ctx context.Context, siteID, idempotencyKey, claimID, status string, statusCode int, responseBody json.RawMessage, expiresAt time.Time) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	var body any
	if len(responseBody) > 0 {
		body = string(responseBody)
	}
	res, err := o.writer(qctx).ExecContext(qctx, `
		UPDATE operations
		SET status = ?, response_status = ?, response_body = ?, expires_at = ?
		WHERE site_id = ? AND idempotency_key = ? AND id = ? AND status = 'in_progress'
	`, status, statusCode, body, formatSQLiteTime(expiresAt), siteID, idempotencyKey, claimID)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (o *operationStore) CompleteWithDurationByID(ctx context.Context, siteID, idempotencyKey, claimID, status string, statusCode int, responseBody json.RawMessage, now time.Time, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	baseNow := now.UTC().Truncate(time.Microsecond)
	if now.IsZero() {
		baseNow = time.Now().UTC().Truncate(time.Microsecond)
	}
	return o.CompleteWithTTLByID(ctx, siteID, idempotencyKey, claimID, status, statusCode, responseBody, baseNow.Add(ttl))
}

func (o *operationStore) Delete(ctx context.Context, siteID, idempotencyKey string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := o.writer(qctx).ExecContext(qctx, `DELETE FROM operations WHERE site_id = ? AND idempotency_key = ?`, siteID, idempotencyKey)
	return mapSQLiteErr(err)
}

func (o *operationStore) DeleteByID(ctx context.Context, siteID, idempotencyKey, claimID string) error {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := o.writer(qctx).ExecContext(qctx, `DELETE FROM operations WHERE site_id = ? AND idempotency_key = ? AND id = ? AND status = 'in_progress'`, siteID, idempotencyKey, claimID)
	return mapSQLiteErr(err)
}

func (o *operationStore) RenewLeaseByID(ctx context.Context, siteID, idempotencyKey, claimID string, ttl time.Duration) (bool, error) {
	return o.RenewLeaseByIDAt(ctx, siteID, idempotencyKey, claimID, time.Time{}, ttl)
}

func (o *operationStore) RenewLeaseByIDAt(ctx context.Context, siteID, idempotencyKey, claimID string, now time.Time, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		return false, errors.New("sqlite: operation lease ttl must be positive")
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	baseNow := now.UTC().Truncate(time.Microsecond)
	if now.IsZero() {
		baseNow = time.Now().UTC().Truncate(time.Microsecond)
	}
	res, err := o.writer(qctx).ExecContext(qctx, `
		UPDATE operations
		SET expires_at = ?
		WHERE site_id = ? AND idempotency_key = ? AND id = ? AND status = 'in_progress' AND expires_at > ?
	`, formatSQLiteTime(baseNow.Add(ttl)), siteID, idempotencyKey, claimID, formatSQLiteTime(baseNow))
	if err != nil {
		return false, mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (o *operationStore) GetByKey(ctx context.Context, siteID, idempotencyKey string) (*domain.Operation, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	row := o.reader(qctx).QueryRowContext(qctx, `
		SELECT id, site_id, idempotency_key, actor_id, actor_scope, method, path,
		       request_hash, status, response_status, response_body, created_at, expires_at
		FROM operations
		WHERE site_id = ? AND idempotency_key = ?
	`, siteID, idempotencyKey)
	return scanOperation(row)
}

func (o *operationStore) GetActiveByKey(ctx context.Context, siteID, idempotencyKey string, now time.Time) (*domain.Operation, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	row := o.reader(qctx).QueryRowContext(qctx, `
		SELECT id, site_id, idempotency_key, actor_id, actor_scope, method, path,
		       request_hash, status, response_status, response_body, created_at, expires_at
		FROM operations
		WHERE site_id = ? AND idempotency_key = ? AND expires_at > ?
	`, siteID, idempotencyKey, formatSQLiteTime(now))
	return scanOperation(row)
}

func (o *operationStore) GetByAnyActorKey(ctx context.Context, siteID, rawKey string) (*domain.Operation, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	row := o.reader(qctx).QueryRowContext(qctx, `
		SELECT id, site_id, idempotency_key, actor_id, actor_scope, method, path,
		       request_hash, status, response_status, response_body, created_at, expires_at
		FROM operations
		WHERE site_id = ?
		  AND raw_idempotency_key = ?
		ORDER BY created_at DESC, id DESC
		LIMIT 1
	`, siteID, rawKey)
	return scanOperation(row)
}

func (o *operationStore) GetActiveByAnyActorKey(ctx context.Context, siteID, rawKey string, now time.Time) (*domain.Operation, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	row := o.reader(qctx).QueryRowContext(qctx, `
		SELECT id, site_id, idempotency_key, actor_id, actor_scope, method, path,
		       request_hash, status, response_status, response_body, created_at, expires_at
		FROM operations
		WHERE site_id = ?
		  AND raw_idempotency_key = ?
		  AND expires_at > ?
		ORDER BY created_at DESC, id DESC
		LIMIT 1
	`, siteID, rawKey, formatSQLiteTime(now))
	return scanOperation(row)
}

func (o *operationStore) DeleteExpired(ctx context.Context, before time.Time) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := o.writer(qctx).ExecContext(qctx, `DELETE FROM operations WHERE expires_at <= ?`, formatSQLiteTime(before))
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return res.RowsAffected()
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
	res, err := o.writer(qctx).ExecContext(qctx, `
		DELETE FROM operations
		WHERE id IN (
			SELECT id
			FROM operations
			WHERE expires_at <= ?
			ORDER BY expires_at ASC, id ASC
			LIMIT ?
		)
	`, formatSQLiteTime(before), limit)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return res.RowsAffected()
}

func scanOperation(scanner rowScanner) (*domain.Operation, error) {
	var (
		op        domain.Operation
		respBody  sql.NullString
		createdAt string
		expiresAt string
	)
	if err := scanner.Scan(
		&op.ID, &op.SiteID, &op.IdempotencyKey, &op.ActorID, &op.ActorScope, &op.Method, &op.Path,
		&op.RequestHash, &op.Status, &op.ResponseStatus, &respBody, &createdAt, &expiresAt,
	); err != nil {
		return nil, mapSQLiteErr(err)
	}
	if respBody.Valid && respBody.String != "" {
		op.ResponseBody = json.RawMessage(respBody.String)
	}
	var err error
	if op.CreatedAt, err = parseSQLiteTime(createdAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse operation created_at: %w", err)
	}
	if op.ExpiresAt, err = parseSQLiteTime(expiresAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse operation expires_at: %w", err)
	}
	return &op, nil
}

// --- PreviewTokenStore ---

type previewTokenStore struct {
	dbPools
}

func (p *previewTokenStore) Create(ctx context.Context, tok *domain.PreviewToken) error {
	if tok == nil {
		return errors.New("sqlite: preview token must not be nil")
	}
	actorJSON, err := json.Marshal(tok.CreatedBy)
	if err != nil {
		return fmt.Errorf("sqlite: marshal preview token actor: %w", err)
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = p.writer(qctx).ExecContext(qctx, `
		INSERT INTO preview_tokens (id, site_id, entry_id, token_hash, expires_at, revoked_at, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, tok.ID, tok.SiteID, tok.EntryID, tok.TokenHash, formatSQLiteTime(tok.ExpiresAt), formatSQLiteTimePtr(tok.RevokedAt), string(actorJSON), formatSQLiteTime(tok.CreatedAt))
	return mapSQLiteErr(err)
}

func (p *previewTokenStore) GetByHash(ctx context.Context, tokenHash string) (*domain.PreviewToken, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	row := p.reader(qctx).QueryRowContext(qctx, `
		SELECT id, site_id, entry_id, token_hash, expires_at, revoked_at, created_by, created_at
		FROM preview_tokens
		WHERE token_hash = ? AND revoked_at IS NULL
	`, tokenHash)
	var (
		tok       domain.PreviewToken
		expiresAt string
		revokedAt sql.NullString
		actorJSON string
		createdAt string
	)
	if err := row.Scan(&tok.ID, &tok.SiteID, &tok.EntryID, &tok.TokenHash, &expiresAt, &revokedAt, &actorJSON, &createdAt); err != nil {
		return nil, mapSQLiteErr(err)
	}
	if err := json.Unmarshal([]byte(actorJSON), &tok.CreatedBy); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal preview token actor: %w", err)
	}
	var err error
	if tok.ExpiresAt, err = parseSQLiteTime(expiresAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse preview token expires_at: %w", err)
	}
	if tok.RevokedAt, err = parseSQLiteNullTime(revokedAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse preview token revoked_at: %w", err)
	}
	if tok.CreatedAt, err = parseSQLiteTime(createdAt); err != nil {
		return nil, fmt.Errorf("sqlite: parse preview token created_at: %w", err)
	}
	return &tok, nil
}

func (p *previewTokenStore) RevokeByEntry(ctx context.Context, siteID, entryID string, revokedAt time.Time) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	if revokedAt.IsZero() {
		revokedAt = time.Now().UTC()
	}
	res, err := p.writer(qctx).ExecContext(qctx, `
		UPDATE preview_tokens
		SET revoked_at = ?
		WHERE site_id = ? AND entry_id = ? AND revoked_at IS NULL
	`, formatSQLiteTime(revokedAt), siteID, entryID)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return res.RowsAffected()
}

func (p *previewTokenStore) DeleteExpired(ctx context.Context, before time.Time) (int64, error) {
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	cutoff := formatSQLiteTime(before)
	res, err := p.writer(qctx).ExecContext(qctx, `DELETE FROM preview_tokens WHERE expires_at <= ? OR (revoked_at IS NOT NULL AND revoked_at <= ?)`, cutoff, cutoff)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return res.RowsAffected()
}

func (p *previewTokenStore) PruneExpiredBatch(ctx context.Context, before time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 500
	}
	qctx, cancel := withDefaultTimeout(ctx, 10*time.Second)
	defer cancel()
	cutoff := formatSQLiteTime(before)
	res, err := p.writer(qctx).ExecContext(qctx, `
		DELETE FROM preview_tokens
		WHERE id IN (
			SELECT id FROM preview_tokens
			WHERE expires_at <= ? OR (revoked_at IS NOT NULL AND revoked_at <= ?)
			LIMIT ?
		)
	`, cutoff, cutoff, limit)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return res.RowsAffected()
}
