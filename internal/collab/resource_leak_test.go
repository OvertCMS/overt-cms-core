package collab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"runtime/pprof"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"go.uber.org/goleak"

	"github.com/OvertCMS/overt-cms-core/internal/cache"
)

func TestRoomUpdatesSliceCapacityBounded(t *testing.T) {
	rm := newRoom("site-1:entry-1")

	const totalUpdates = 5000
	for i := 0; i < totalUpdates; i++ {
		frame := WriteVarUint(WriteVarUint(nil, MessageSync), SyncUpdate)
		frame = WriteVarUint8Array(frame, []byte(fmt.Sprintf("upd-%04d", i)))
		rm.appendUpdateLocked(frame)
		if len(rm.updates) > MaxBufferedUpdates {
			t.Fatalf("step %d: len(rm.updates)=%d exceeded MaxBufferedUpdates=%d", i, len(rm.updates), MaxBufferedUpdates)
		}
		if cap(rm.updates) > 2*MaxBufferedUpdates {
			t.Fatalf("step %d: cap(rm.updates)=%d exceeded 2*MaxBufferedUpdates=%d", i, cap(rm.updates), 2*MaxBufferedUpdates)
		}
	}

	if len(rm.updates) != MaxBufferedUpdates {
		t.Fatalf("expected len(rm.updates)=%d, got %d", MaxBufferedUpdates, len(rm.updates))
	}
	if cap(rm.updates) > 2*MaxBufferedUpdates {
		t.Fatalf("expected cap(rm.updates)<=%d, got %d", 2*MaxBufferedUpdates, cap(rm.updates))
	}
	wantFirst := fmt.Sprintf("upd-%04d", totalUpdates-MaxBufferedUpdates)
	wantLast := fmt.Sprintf("upd-%04d", totalUpdates-1)
	if !bytes.Contains(rm.updates[0], []byte(wantFirst)) {
		t.Fatalf("expected oldest buffered frame to contain %q, got %q", wantFirst, string(rm.updates[0]))
	}
	if !bytes.Contains(rm.updates[len(rm.updates)-1], []byte(wantLast)) {
		t.Fatalf("expected newest buffered frame to contain %q, got %q", wantLast, string(rm.updates[len(rm.updates)-1]))
	}

	// Verify oversized backing array is reallocated back within 2*MaxBufferedUpdates.
	oversized := make([][]byte, 0, 4*MaxBufferedUpdates)
	oversized = append(oversized, rm.updates...)
	rm.updates = oversized
	rm.appendUpdateLocked([]byte{0x00, 0x02, 0x01, 0xaa})
	if cap(rm.updates) > 2*MaxBufferedUpdates {
		t.Fatalf("expected oversized backing array to compact to <=%d, got cap=%d", 2*MaxBufferedUpdates, cap(rm.updates))
	}
}

func TestTicketStoreMapCompactionAfterExpiryBurst(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	store := NewTicketStoreWithClock(func() time.Time { return now })

	// Case 1: peakTickets >= 256 && len(s.tickets) == 0 triggers compaction to empty map.
	for i := 0; i < 300; i++ {
		if _, err := store.Mint("site-1", "entry-1", PeerIdentity{
			UserID: fmt.Sprintf("u-%d", i),
		}, 30*time.Second); err != nil {
			t.Fatalf("Mint %d: %v", i, err)
		}
	}
	if got := store.Count(); got != 300 {
		t.Fatalf("expected 300 tickets before expiry, got %d", got)
	}
	if store.peakTickets != 300 {
		t.Fatalf("expected peakTickets=300, got %d", store.peakTickets)
	}

	now = now.Add(31 * time.Second)
	if got := store.Count(); got != 0 {
		t.Fatalf("expected 0 tickets after expiry, got %d", got)
	}
	if store.peakTickets != 0 {
		t.Fatalf("expected peakTickets compacted to 0, got %d", store.peakTickets)
	}

	// Case 2: peakTickets >= 1024 && len(s.tickets) <= peakTickets/4 compacts while preserving live tickets.
	expiredTokens := make([]string, 0, 1200)
	for i := 0; i < 1200; i++ {
		tk, err := store.Mint("site-1", "entry-1", PeerIdentity{
			UserID: fmt.Sprintf("short-%d", i),
		}, 10*time.Second)
		if err != nil {
			t.Fatalf("Mint short %d: %v", i, err)
		}
		expiredTokens = append(expiredTokens, tk.Token)
	}
	liveTokens := make([]Ticket, 0, 50)
	for i := 0; i < 50; i++ {
		tk, err := store.Mint("site-1", "entry-1", PeerIdentity{
			UserID:  fmt.Sprintf("live-%d", i),
			CanEdit: true,
		}, 120*time.Second)
		if err != nil {
			t.Fatalf("Mint live %d: %v", i, err)
		}
		liveTokens = append(liveTokens, tk)
	}
	if store.peakTickets != 1250 {
		t.Fatalf("expected peakTickets=1250, got %d", store.peakTickets)
	}

	now = now.Add(20 * time.Second)
	if got := store.Count(); got != 50 {
		t.Fatalf("expected 50 live tickets after burst expiry, got %d", got)
	}
	if store.peakTickets != 50 {
		t.Fatalf("expected peakTickets compacted to 50, got %d", store.peakTickets)
	}

	// Expired tickets remain rejected.
	if err := store.PeekValid(expiredTokens[0]); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected ErrTicketInvalid for expired token, got %v", err)
	}

	// Every live ticket survived map compaction intact and is consumable once.
	for i, tk := range liveTokens {
		if err := store.PeekValid(tk.Token); err != nil {
			t.Fatalf("live ticket %d failed PeekValid after compaction: %v", i, err)
		}
		consumed, err := store.Consume(tk.Token, "site-1", "entry-1")
		if err != nil {
			t.Fatalf("live ticket %d failed Consume after compaction: %v", i, err)
		}
		if consumed.Identity.UserID != fmt.Sprintf("live-%d", i) || !consumed.CanEdit {
			t.Fatalf("live ticket %d identity mismatch: %+v", i, consumed.Identity)
		}
	}
}

func TestHubPeerCount(t *testing.T) {
	var nilHub *Hub
	if got := nilHub.PeerCount(); got != 0 {
		t.Fatalf("expected nil Hub PeerCount() == 0, got %d", got)
	}

	hub := NewHub()
	if got := hub.PeerCount(); got != 0 {
		t.Fatalf("expected empty Hub PeerCount() == 0, got %d", got)
	}

	meta1 := RoomMeta{SiteID: "site-1", EntryID: "entry-1", EntryVersion: 1}
	meta2 := RoomMeta{SiteID: "site-1", EntryID: "entry-2", EntryVersion: 1}

	r1p1, err := hub.join(meta1, PeerIdentity{UserID: "u1", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join r1p1: %v", err)
	}
	r1p2, err := hub.join(meta1, PeerIdentity{UserID: "u2", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join r1p2: %v", err)
	}
	r1p3, err := hub.join(meta1, PeerIdentity{UserID: "u1", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join r1p3: %v", err)
	}
	r2p1, err := hub.join(meta2, PeerIdentity{UserID: "u3", CanEdit: false}, nil)
	if err != nil {
		t.Fatalf("join r2p1: %v", err)
	}
	r2p2, err := hub.join(meta2, PeerIdentity{UserID: "u4", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join r2p2: %v", err)
	}

	if got := hub.PeerCount(); got != 5 {
		t.Fatalf("expected PeerCount() == 5, got %d", got)
	}
	if got := hub.RoomCount(); got != 2 {
		t.Fatalf("expected RoomCount() == 2, got %d", got)
	}

	hub.leave(r1p2.peer)
	if got := hub.PeerCount(); got != 4 {
		t.Fatalf("expected PeerCount() == 4 after 1 leave, got %d", got)
	}

	hub.leave(r2p1.peer)
	hub.leave(r2p2.peer)
	if got := hub.PeerCount(); got != 2 {
		t.Fatalf("expected PeerCount() == 2 after room 2 emptied, got %d", got)
	}
	if got := hub.RoomCount(); got != 1 {
		t.Fatalf("expected RoomCount() == 1 after room 2 emptied, got %d", got)
	}

	// Remaining peers are cleared on Close.
	_ = r1p1
	_ = r1p3
	hub.Close()
	if got := hub.PeerCount(); got != 0 {
		t.Fatalf("expected PeerCount() == 0 after hub.Close(), got %d", got)
	}
	if got := hub.RoomCount(); got != 0 {
		t.Fatalf("expected RoomCount() == 0 after hub.Close(), got %d", got)
	}
}

func TestHubAndRedisBroadcasterZeroGoroutineLeaks(t *testing.T) {
	defer goleak.VerifyNone(t)

	func() {
		mr := miniredis.RunT(t)
		defer mr.Close()

		client, err := cache.NewRedisClient("redis://" + mr.Addr() + "/0")
		if err != nil {
			t.Fatalf("NewRedisClient: %v", err)
		}
		defer func() { _ = client.Close() }()

		b := NewRedisBroadcasterWithID(client.Universal(), "node-leak-check")
		hub := NewHubWithBroadcaster(nil, b)

		// Exercise opCtx registration and cleanup across many broadcasts.
		meta := RoomMeta{SiteID: "site-1", EntryID: "entry-1", EntryVersion: 1}
		res, err := hub.join(meta, PeerIdentity{UserID: "u1", CanEdit: true}, nil)
		if err != nil {
			t.Fatalf("hub.join: %v", err)
		}
		for i := 0; i < 64; i++ {
			hub.BroadcastEntrySaved("site-1", "entry-1", EntrySavedEvent{
				EntryID:  "entry-1",
				PostType: "articles",
				Version:  i + 1,
				ETag:     fmt.Sprintf("etag-%d", i+1),
				Status:   "draft",
			})
		}

		hub.opMu.Lock()
		hubActiveOps := len(hub.opCancels)
		hub.opMu.Unlock()
		if hubActiveOps != 0 {
			t.Fatalf("expected 0 active hub opCancels after broadcasts, got %d", hubActiveOps)
		}

		b.opMu.Lock()
		bActiveOps := len(b.opCancels)
		b.opMu.Unlock()
		if bActiveOps != 0 {
			t.Fatalf("expected 0 active broadcaster opCancels after publishes, got %d", bActiveOps)
		}

		// Verify Hub.CloseWithContext cancels in-flight opCtx immediately.
		inFlightHubCtx, hubCancel := hub.opCtx(context.Background(), 30*time.Second)
		defer hubCancel()
		if inFlightHubCtx.Err() != nil {
			t.Fatalf("expected active hub opCtx before Close, got %v", inFlightHubCtx.Err())
		}

		// Verify RedisBroadcaster.Close cancels in-flight opCtx immediately.
		inFlightBroadcasterCtx, bCancel := b.opCtx(context.Background())
		defer bCancel()
		if inFlightBroadcasterCtx.Err() != nil {
			t.Fatalf("expected active broadcaster opCtx before Close, got %v", inFlightBroadcasterCtx.Err())
		}

		hub.leave(res.peer)
		if err := hub.CloseWithContext(context.Background()); err != nil {
			t.Fatalf("hub.CloseWithContext: %v", err)
		}
		if !errors.Is(inFlightHubCtx.Err(), context.Canceled) {
			t.Fatalf("expected in-flight hub opCtx canceled on Close, got %v", inFlightHubCtx.Err())
		}
		afterCloseHubCtx, afterCloseHubCancel := hub.opCtx(context.Background(), 30*time.Second)
		defer afterCloseHubCancel()
		if !errors.Is(afterCloseHubCtx.Err(), context.Canceled) {
			t.Fatalf("expected post-close hub opCtx canceled immediately, got %v", afterCloseHubCtx.Err())
		}

		if err := b.Close(); err != nil {
			t.Fatalf("b.Close: %v", err)
		}
		if !errors.Is(inFlightBroadcasterCtx.Err(), context.Canceled) {
			t.Fatalf("expected in-flight broadcaster opCtx canceled on Close, got %v", inFlightBroadcasterCtx.Err())
		}
		afterCloseBCtx, afterCloseBCancel := b.opCtx(context.Background())
		defer afterCloseBCancel()
		if !errors.Is(afterCloseBCtx.Err(), context.Canceled) {
			t.Fatalf("expected post-close broadcaster opCtx canceled immediately, got %v", afterCloseBCtx.Err())
		}
	}()

	// Verify Go 1.27 runtime goroutineleak profile reports zero leaked goroutines.
	runtime.GC()
	prof := pprof.Lookup("goroutineleak")
	if prof == nil {
		t.Fatal("expected Go 1.27 runtime goroutineleak profile to be available")
	}
	var buf bytes.Buffer
	if err := prof.WriteTo(&buf, 2); err != nil {
		t.Fatalf("goroutineleak profile WriteTo failed: %v", err)
	}
	if count := prof.Count(); count != 0 {
		t.Fatalf("expected 0 leaked goroutines in goroutineleak profile, got %d:\n%s", count, buf.String())
	}
}
