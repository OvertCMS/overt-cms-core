package collab

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestLib0VarUintAndStringRoundTrip(t *testing.T) {
	values := []uint64{
		0, 1, 2, 127, 128, 255, 16383, 16384,
		1<<21 - 1, 1 << 21, math.MaxUint32, 1<<53 - 1, math.MaxUint64,
	}
	var buf []byte
	for _, v := range values {
		buf = WriteVarUint(buf, v)
	}
	off := 0
	for i, want := range values {
		got, next, err := ReadVarUint(buf, off)
		if err != nil {
			t.Fatalf("case %d (%d): unexpected error: %v", i, want, err)
		}
		if got != want {
			t.Fatalf("case %d: got %d, want %d", i, got, want)
		}
		off = next
	}
	if off != len(buf) {
		t.Fatalf("expected full consumption (%d), stopped at %d", len(buf), off)
	}

	// Truncated varUint
	if _, _, err := ReadVarUint([]byte{0x80}, 0); !errors.Is(err, ErrTruncatedFrame) {
		t.Fatalf("expected ErrTruncatedFrame, got %v", err)
	}
	// Overflow varUint (10th byte > 1)
	overflow := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02}
	if _, _, err := ReadVarUint(overflow, 0); !errors.Is(err, ErrVarUintOverflow) {
		t.Fatalf("expected ErrVarUintOverflow, got %v", err)
	}
	// VarString round-trip & bounds check against huge length prefix
	sBuf := WriteVarString(nil, "hello 🌍 yjs")
	sGot, sNext, err := ReadVarString(sBuf, 0)
	if err != nil || sGot != "hello 🌍 yjs" || sNext != len(sBuf) {
		t.Fatalf("varString round-trip failed: got=%q next=%d err=%v", sGot, sNext, err)
	}
	hugeLen := WriteVarUint(nil, math.MaxUint64)
	if _, _, err := ReadVarUint8Array(hugeLen, 0); !errors.Is(err, ErrTruncatedFrame) {
		t.Fatalf("expected ErrTruncatedFrame on huge length prefix, got %v", err)
	}
}

func TestClassifyBinaryFrame(t *testing.T) {
	syncStep1 := append(WriteVarUint(WriteVarUint(nil, MessageSync), SyncStep1), 0x01, 0x00)
	mt, st, err := ClassifyBinaryFrame(syncStep1)
	if err != nil || mt != MessageSync || st != SyncStep1 {
		t.Fatalf("SyncStep1: got (%d, %d, %v)", mt, st, err)
	}

	syncStep2 := append(WriteVarUint(WriteVarUint(nil, MessageSync), SyncStep2), 0x02, 0xaa, 0xbb)
	mt, st, err = ClassifyBinaryFrame(syncStep2)
	if err != nil || mt != MessageSync || st != SyncStep2 {
		t.Fatalf("SyncStep2: got (%d, %d, %v)", mt, st, err)
	}

	syncUpdate := append(WriteVarUint(WriteVarUint(nil, MessageSync), SyncUpdate), 0x02, 0x01, 0x02)
	mt, st, err = ClassifyBinaryFrame(syncUpdate)
	if err != nil || mt != MessageSync || st != SyncUpdate {
		t.Fatalf("SyncUpdate: got (%d, %d, %v)", mt, st, err)
	}

	queryAw := WriteVarUint(nil, MessageQueryAwareness)
	mt, st, err = ClassifyBinaryFrame(queryAw)
	if err != nil || mt != MessageQueryAwareness || st != 0 {
		t.Fatalf("MessageQueryAwareness: got (%d, %d, %v)", mt, st, err)
	}

	// Truncated MessageSync (missing syncType)
	if _, _, err := ClassifyBinaryFrame(WriteVarUint(nil, MessageSync)); !errors.Is(err, ErrTruncatedFrame) {
		t.Fatalf("expected ErrTruncatedFrame for truncated MessageSync, got %v", err)
	}
}

func TestAwarenessParseAndRemovalSynthesis(t *testing.T) {
	entries := []AwarenessEntry{
		{ClientID: 2981234567, Clock: 12, StateJSON: `{"user":{"name":"Alice","color":"#2563EB"}}`},
		{ClientID: 42, Clock: 3, StateJSON: `{"cursor":{"index":10}}`},
	}
	frame := EncodeAwarenessFrame(entries)
	parsed, err := ParseAwarenessFrame(frame)
	if err != nil {
		t.Fatalf("ParseAwarenessFrame failed: %v", err)
	}
	if len(parsed) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(parsed))
	}
	if parsed[0].ClientID != 2981234567 || parsed[0].Clock != 12 || parsed[0].IsRemoval {
		t.Fatalf("unexpected entry 0: %+v", parsed[0])
	}
	if parsed[1].ClientID != 42 || parsed[1].Clock != 3 || parsed[1].IsRemoval {
		t.Fatalf("unexpected entry 1: %+v", parsed[1])
	}

	// Unwrapped fallback format MUST be rejected to prevent polyglot anti-spoofing bypasses.
	unwrapped := WriteVarUint(nil, MessageAwareness)
	unwrapped = WriteVarUint(unwrapped, 1)
	unwrapped = WriteVarUint(unwrapped, 99)
	unwrapped = WriteVarUint(unwrapped, 5)
	unwrapped = WriteVarString(unwrapped, `{"cursor":null}`)
	if _, err := ParseAwarenessFrame(unwrapped); !errors.Is(err, ErrInvalidAwarenessFrame) {
		t.Fatalf("expected ErrInvalidAwarenessFrame for unwrapped awareness payload, got %v", err)
	}

	// Polyglot frame (valid varUint8Array prefix + trailing bytes mimicking direct entries) MUST be rejected.
	polyglot := []byte{0x01, 0x06, 0x01, 0x2A, 0x05, 0x02, '{', '}', 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00}
	if _, err := ParseAwarenessFrame(polyglot); !errors.Is(err, ErrInvalidAwarenessFrame) {
		t.Fatalf("expected ErrInvalidAwarenessFrame for polyglot awareness frame, got %v", err)
	}

	// math.MaxUint64 awareness clock MUST be rejected on parse, and removal synthesis saturates safely.
	maxClockFrame := EncodeAwarenessFrame([]AwarenessEntry{
		{ClientID: 77, Clock: math.MaxUint64, StateJSON: `{"cursor":1}`},
	})
	if _, err := ParseAwarenessFrame(maxClockFrame); !errors.Is(err, ErrAwarenessClockOverflow) {
		t.Fatalf("expected ErrAwarenessClockOverflow for math.MaxUint64 clock, got %v", err)
	}
	satRemoval := EncodeAwarenessRemovalFrame([]AwarenessClientClock{{ClientID: 77, Clock: math.MaxUint64}})
	// Manually inspect clock inside satRemoval: must equal math.MaxUint64 (NOT wrapped to 0).
	_, off1, _ := ReadVarUint(satRemoval, 0)
	satPayload, _, _ := ReadVarUint8Array(satRemoval, off1)
	_, pos, _ := ReadVarUint(satPayload, 0)
	_, pos, _ = ReadVarUint(satPayload, pos)
	satClock, _, _ := ReadVarUint(satPayload, pos)
	if satClock != math.MaxUint64 {
		t.Fatalf("expected saturated removal clock math.MaxUint64, got %d", satClock)
	}

	// Synthesize disconnect removal frame
	removalFrame := EncodeAwarenessRemovalFrame([]AwarenessClientClock{
		{ClientID: 2981234567, Clock: 12},
		{ClientID: 42, Clock: 3},
	})
	removed, err := ParseAwarenessFrame(removalFrame)
	if err != nil {
		t.Fatalf("ParseAwarenessFrame(removal) failed: %v", err)
	}
	if len(removed) != 2 {
		t.Fatalf("expected 2 removal entries, got %d", len(removed))
	}
	// Sorted by ClientID ascending, clock incremented by 1, stateJSON == "null"
	if removed[0].ClientID != 42 || removed[0].Clock != 4 || removed[0].StateJSON != "null" || !removed[0].IsRemoval {
		t.Fatalf("unexpected removal 0: %+v", removed[0])
	}
	if removed[1].ClientID != 2981234567 || removed[1].Clock != 13 || removed[1].StateJSON != "null" || !removed[1].IsRemoval {
		t.Fatalf("unexpected removal 1: %+v", removed[1])
	}
}

func TestColorForUserAndSanitizeActiveField(t *testing.T) {
	c1 := ColorForUser("user-abc")
	c2 := ColorForUser("user-abc")
	if c1 != c2 || !strings.HasPrefix(c1, "#") || len(c1) != 7 {
		t.Fatalf("invalid deterministic color: c1=%q c2=%q", c1, c2)
	}

	raw := "  body\x00\n\t" + strings.Repeat("é", 150)
	sanitized := SanitizeActiveField(raw)
	if strings.ContainsAny(sanitized, "\x00\n\t") {
		t.Fatalf("sanitized field still contains control chars: %q", sanitized)
	}
	if utf8.RuneCountInString(sanitized) != MaxActiveFieldRunes {
		t.Fatalf("expected %d runes, got %d", MaxActiveFieldRunes, utf8.RuneCountInString(sanitized))
	}
}

func TestTicketStoreSingleUseExpiryAndScope(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	store := NewTicketStoreWithClock(func() time.Time { return now })

	tk, err := store.Mint("site-1", "entry-1", PeerIdentity{
		UserID:  "user-1",
		Name:    "Alice",
		Email:   "alice@example.com",
		Role:    "editor",
		CanEdit: true,
	}, DefaultTicketTTL)
	if err != nil {
		t.Fatalf("Mint failed: %v", err)
	}
	if !strings.HasPrefix(tk.Token, TicketPrefix) {
		t.Fatalf("expected prefix %q, got %q", TicketPrefix, tk.Token)
	}
	if err := store.PeekValid(tk.Token); err != nil {
		t.Fatalf("PeekValid failed: %v", err)
	}

	// Wrong entry -> ErrTicketScopeMismatch AND ticket is atomically burned (prevents probing oracle)
	if _, err := store.Consume(tk.Token, "site-1", "entry-2"); !errors.Is(err, ErrTicketScopeMismatch) {
		t.Fatalf("expected ErrTicketScopeMismatch, got %v", err)
	}
	if err := store.PeekValid(tk.Token); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected ticket burned after scope mismatch, PeekValid got %v", err)
	}
	if _, err := store.Consume(tk.Token, "site-1", "entry-1"); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected burned ticket to fail subsequent Consume with ErrTicketInvalid, got %v", err)
	}

	// Wrong site -> ErrTicketScopeMismatch AND burned
	tkWrongSite, err := store.Mint("site-1", "entry-1", PeerIdentity{UserID: "user-1", CanEdit: true}, DefaultTicketTTL)
	if err != nil {
		t.Fatalf("Mint tkWrongSite failed: %v", err)
	}
	if _, err := store.Consume(tkWrongSite.Token, "site-2", "entry-1"); !errors.Is(err, ErrTicketScopeMismatch) {
		t.Fatalf("expected ErrTicketScopeMismatch for wrong site, got %v", err)
	}
	if _, err := store.Consume(tkWrongSite.Token, "site-1", "entry-1"); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected burned wrong-site ticket to return ErrTicketInvalid, got %v", err)
	}

	// Valid consume succeeds once
	tkValid, err := store.Mint("site-1", "entry-1", PeerIdentity{
		UserID:    "user-1",
		SessionID: "sess-1",
		Name:      "Alice",
		Email:     "alice@example.com",
		Role:      "editor",
		CanEdit:   true,
	}, DefaultTicketTTL)
	if err != nil {
		t.Fatalf("Mint tkValid failed: %v", err)
	}
	consumed, err := store.Consume(tkValid.Token, "site-1", "entry-1")
	if err != nil {
		t.Fatalf("valid Consume failed: %v", err)
	}
	if !consumed.CanEdit || consumed.Identity.UserID != "user-1" {
		t.Fatalf("unexpected consumed ticket: %+v", consumed)
	}

	// Second consume fails (single-use)
	if _, err := store.Consume(tkValid.Token, "site-1", "entry-1"); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected ErrTicketInvalid on reuse, got %v", err)
	}

	// RevokeBySession and RevokeByUser transitions Issued -> Revoked
	tkSess, _ := store.Mint("site-1", "entry-1", PeerIdentity{UserID: "u-rev", SessionID: "sess-rev-1"}, DefaultTicketTTL)
	tkUser, _ := store.Mint("site-1", "entry-1", PeerIdentity{UserID: "u-rev", SessionID: "sess-rev-2"}, DefaultTicketTTL)
	if n := store.RevokeBySession("sess-rev-1"); n != 1 {
		t.Fatalf("expected 1 ticket revoked by session, got %d", n)
	}
	if err := store.PeekValid(tkSess.Token); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected revoked session ticket invalid, got %v", err)
	}
	if err := store.PeekValid(tkUser.Token); err != nil {
		t.Fatalf("expected sibling session ticket still valid before user revoke, got %v", err)
	}
	if n := store.RevokeByUser("u-rev"); n != 1 {
		t.Fatalf("expected 1 ticket revoked by user, got %d", n)
	}
	if err := store.PeekValid(tkUser.Token); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected user-revoked ticket invalid, got %v", err)
	}

	// Expiry enforcement
	tk2, err := store.Mint("site-1", "entry-1", PeerIdentity{UserID: "user-2", CanEdit: false}, 60*time.Second)
	if err != nil {
		t.Fatalf("Mint tk2 failed: %v", err)
	}
	now = now.Add(61 * time.Second)
	if err := store.PeekValid(tk2.Token); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected ErrTicketInvalid after expiry on PeekValid, got %v", err)
	}
	if _, err := store.Consume(tk2.Token, "site-1", "entry-1"); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected ErrTicketInvalid after expiry on Consume, got %v", err)
	}
}

func TestHubUpdateBufferEvictionRoomCapacityAndCleanup(t *testing.T) {
	hub := NewHub()
	defer hub.Close()

	meta := RoomMeta{SiteID: "site-1", EntryID: "entry-1", EntryVersion: 1, EntryETag: "etag-1", EntryStatus: "draft"}

	// Fill up to maxPeersPerRoom (64)
	peers := make([]*Peer, 0, DefaultMaxPeersPerRoom)
	for i := 0; i < DefaultMaxPeersPerRoom; i++ {
		res, err := hub.join(meta, PeerIdentity{
			UserID:  fmt.Sprintf("user-%d", i),
			Name:    fmt.Sprintf("User %d", i),
			CanEdit: true,
		}, nil)
		if err != nil {
			t.Fatalf("join %d failed: %v", i, err)
		}
		peers = append(peers, res.peer)
	}

	// 65th peer is rejected with ErrRoomFull
	if _, err := hub.join(meta, PeerIdentity{UserID: "overflow", CanEdit: true}, nil); !errors.Is(err, ErrRoomFull) {
		t.Fatalf("expected ErrRoomFull on 65th peer, got %v", err)
	}

	// Push 600 updates through peer[0] (drain other peers so send buffers don't fill)
	rm := hub.rooms[RoomKey("site-1", "entry-1")]
	for i := 0; i < MaxBufferedUpdates+50; i++ {
		frame := WriteVarUint(WriteVarUint(nil, MessageSync), SyncUpdate)
		frame = WriteVarUint8Array(frame, []byte(fmt.Sprintf("upd-%04d", i)))
		rm.mu.Lock()
		rm.appendUpdateLocked(frame)
		rm.mu.Unlock()
	}
	rm.mu.Lock()
	if len(rm.updates) != MaxBufferedUpdates {
		t.Fatalf("expected %d buffered updates, got %d", MaxBufferedUpdates, len(rm.updates))
	}
	if !bytes.Contains(rm.updates[0], []byte("upd-0050")) {
		t.Fatalf("expected oldest remaining update to be upd-0050, got %q", string(rm.updates[0]))
	}
	// Byte cap check (4 MiB)
	bigPayload := make([]byte, 1<<20) // 1 MiB
	for i := 0; i < 6; i++ {
		rm.appendUpdateLocked(bigPayload)
	}
	if rm.updatesBytes > MaxBufferedUpdateBytes {
		t.Fatalf("buffered bytes %d exceeded cap %d", rm.updatesBytes, MaxBufferedUpdateBytes)
	}
	rm.mu.Unlock()

	// Leave all peers -> room evicted cleanly
	for _, p := range peers {
		hub.leave(p)
	}
	if hub.RoomCount() != 0 {
		t.Fatalf("expected 0 rooms after all peers left, got %d", hub.RoomCount())
	}
}

func TestHubConcurrentMultiPeerStress(t *testing.T) {
	hub := NewHub()
	meta := RoomMeta{SiteID: "site-stress", EntryID: "entry-stress", EntryVersion: 1, EntryETag: "e1", EntryStatus: "draft"}

	const workers = 20
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			id := PeerIdentity{
				UserID:  fmt.Sprintf("user-%d", idx%5),
				Name:    fmt.Sprintf("User %d", idx%5),
				Role:    "editor",
				CanEdit: idx%3 != 0,
			}
			res, err := hub.join(meta, id, nil)
			if err != nil {
				return
			}
			peer := res.peer
			defer hub.leave(peer)

			// Drain outbound channel concurrently
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					select {
					case <-peer.send:
					case <-peer.closed:
						return
					}
				}
			}()

			aw := EncodeAwarenessFrame([]AwarenessEntry{
				{ClientID: uint64(1000 + idx), Clock: 1, StateJSON: `{"cursor":1}`},
			})
			upd := WriteVarUint8Array(WriteVarUint(WriteVarUint(nil, MessageSync), SyncUpdate), []byte{1, 2, 3})
			textUpd, _ := json.Marshal(map[string]string{"type": "presence.update", "activeField": "body"})

			for step := 0; step < 15; step++ {
				hub.handleBinary(peer, aw)
				hub.handleBinary(peer, upd)
				hub.handleText(peer, textUpd)
				_ = hub.Presence("site-stress", "entry-stress")
				hub.BroadcastEntrySaved("site-stress", "entry-stress", EntrySavedEvent{
					EntryID:  "entry-stress",
					PostType: "articles",
					Version:  step + 1,
					ETag:     fmt.Sprintf("etag-%d", step),
					Status:   "draft",
					Actor:    EventActor{Kind: "api_key", ID: "k1", Name: "Agent"},
				})
			}
			peer.Close()
			<-done
		}(i)
	}
	wg.Wait()
	hub.Close()

	if hub.RoomCount() != 0 {
		t.Fatalf("expected 0 rooms after stress test, got %d", hub.RoomCount())
	}
}

func TestHubGlobalCapsMaxRoomsPeersPerUserAndBufferedBytes(t *testing.T) {
	if DefaultMaxRooms != 1024 || DefaultMaxPeersPerUser != 16 || DefaultMaxTotalBufferedBytes != 64<<20 {
		t.Fatalf("unexpected default global cap constants: rooms=%d userPeers=%d bytes=%d",
			DefaultMaxRooms, DefaultMaxPeersPerUser, DefaultMaxTotalBufferedBytes)
	}

	// 1. MaxRooms cap enforced on new room creation & freed when room empties.
	hubRooms := NewHub()
	defer hubRooms.Close()
	hubRooms.maxRooms = 3

	var roomPeers []*Peer
	for i := 0; i < 3; i++ {
		res, err := hubRooms.join(RoomMeta{SiteID: "s1", EntryID: fmt.Sprintf("e-%d", i)}, PeerIdentity{
			UserID:  fmt.Sprintf("user-%d", i),
			CanEdit: true,
		}, nil)
		if err != nil {
			t.Fatalf("join room %d: %v", i, err)
		}
		roomPeers = append(roomPeers, res.peer)
	}
	if _, err := hubRooms.join(RoomMeta{SiteID: "s1", EntryID: "e-overflow"}, PeerIdentity{
		UserID:  "user-overflow",
		CanEdit: true,
	}, nil); !errors.Is(err, ErrMaxRoomsReached) {
		t.Fatalf("expected ErrMaxRoomsReached on 4th room, got %v", err)
	}
	// Existing room can still accept additional peers while at maxRooms.
	resExisting, err := hubRooms.join(RoomMeta{SiteID: "s1", EntryID: "e-0"}, PeerIdentity{
		UserID:  "user-extra",
		CanEdit: true,
	}, nil)
	if err != nil {
		t.Fatalf("expected join to existing room to succeed at maxRooms, got %v", err)
	}
	hubRooms.leave(resExisting.peer)
	// Leaving room 2 frees a room slot.
	hubRooms.leave(roomPeers[2])
	resNew, err := hubRooms.join(RoomMeta{SiteID: "s1", EntryID: "e-after-evict"}, PeerIdentity{
		UserID:  "user-new",
		CanEdit: true,
	}, nil)
	if err != nil {
		t.Fatalf("expected new room after eviction to succeed, got %v", err)
	}
	hubRooms.leave(resNew.peer)
	hubRooms.leave(roomPeers[0])
	hubRooms.leave(roomPeers[1])

	// 2. MaxPeersPerUser cap enforced across all rooms on the Hub without leaking slots or orphan rooms.
	hubUsers := NewHub()
	defer hubUsers.Close()
	hubUsers.maxPeersPerUser = 3

	var alicePeers []*Peer
	for i := 0; i < 3; i++ {
		res, err := hubUsers.join(RoomMeta{SiteID: "s1", EntryID: fmt.Sprintf("u-room-%d", i)}, PeerIdentity{
			UserID:  "alice",
			CanEdit: true,
		}, nil)
		if err != nil {
			t.Fatalf("alice join %d: %v", i, err)
		}
		alicePeers = append(alicePeers, res.peer)
	}
	if _, err := hubUsers.join(RoomMeta{SiteID: "s1", EntryID: "u-room-orphan"}, PeerIdentity{
		UserID:  "alice",
		CanEdit: true,
	}, nil); !errors.Is(err, ErrUserPeerLimitReached) {
		t.Fatalf("expected ErrUserPeerLimitReached on 4th peer for alice, got %v", err)
	}
	if hubUsers.RoomCount() != 3 {
		t.Fatalf("expected failed user-limit join not to leave orphan room, got RoomCount=%d", hubUsers.RoomCount())
	}
	// A different user can still join freely.
	bobRes, err := hubUsers.join(RoomMeta{SiteID: "s1", EntryID: "u-room-bob"}, PeerIdentity{
		UserID:  "bob",
		CanEdit: true,
	}, nil)
	if err != nil {
		t.Fatalf("expected bob join to succeed while alice at cap, got %v", err)
	}
	hubUsers.leave(bobRes.peer)
	// Leaving one of alice's peers frees her slot.
	hubUsers.leave(alicePeers[0])
	alice4, err := hubUsers.join(RoomMeta{SiteID: "s1", EntryID: "u-room-3"}, PeerIdentity{
		UserID:  "alice",
		CanEdit: true,
	}, nil)
	if err != nil {
		t.Fatalf("expected alice join after leave to succeed, got %v", err)
	}
	hubUsers.leave(alice4.peer)
	hubUsers.leave(alicePeers[1])
	hubUsers.leave(alicePeers[2])

	// 3. Global buffered update bytes cap enforced across rooms and released on save/eviction.
	hubBuf := NewHub()
	defer hubBuf.Close()
	hubBuf.maxTotalBufferedBytes = 2048

	rA, err := hubBuf.join(RoomMeta{SiteID: "s1", EntryID: "buf-a", EntryVersion: 1}, PeerIdentity{UserID: "uA", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join rA: %v", err)
	}
	rB, err := hubBuf.join(RoomMeta{SiteID: "s1", EntryID: "buf-b", EntryVersion: 1}, PeerIdentity{UserID: "uB", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join rB: %v", err)
	}
	rC, err := hubBuf.join(RoomMeta{SiteID: "s1", EntryID: "buf-c", EntryVersion: 1}, PeerIdentity{UserID: "uC", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join rC: %v", err)
	}

	makeUpdate := func(size int, tag byte) []byte {
		body := bytes.Repeat([]byte{tag}, size)
		return WriteVarUint8Array(WriteVarUint(WriteVarUint(nil, MessageSync), SyncUpdate), body)
	}

	// Fill ~1000 bytes in room A and ~1000 bytes in room B -> total ~2000 <= 2048.
	hubBuf.handleBinary(rA.peer, makeUpdate(990, 'a'))
	hubBuf.handleBinary(rB.peer, makeUpdate(990, 'b'))
	if got := hubBuf.TotalBufferedBytes(); got <= 1900 || got > hubBuf.maxTotalBufferedBytes {
		t.Fatalf("expected TotalBufferedBytes in (1900, 2048], got %d", got)
	}

	// Room C attempts to buffer 500 bytes when global cap is reached -> skipped cleanly, budget not exceeded.
	beforeC := hubBuf.TotalBufferedBytes()
	hubBuf.handleBinary(rC.peer, makeUpdate(500, 'c'))
	if got := hubBuf.TotalBufferedBytes(); got != beforeC || got > hubBuf.maxTotalBufferedBytes {
		t.Fatalf("expected room C update skipped at global cap: before=%d after=%d cap=%d", beforeC, got, hubBuf.maxTotalBufferedBytes)
	}

	// Room A can still buffer a new 990-byte update by evicting its own oldest buffered frame.
	hubBuf.handleBinary(rA.peer, makeUpdate(990, 'd'))
	if got := hubBuf.TotalBufferedBytes(); got > hubBuf.maxTotalBufferedBytes {
		t.Fatalf("expected global cap respected after room A self-eviction, got %d > %d", got, hubBuf.maxTotalBufferedBytes)
	}

	// BroadcastEntrySaved advancing version on room A releases room A's buffered bytes -> room C can buffer now.
	hubBuf.BroadcastEntrySaved("s1", "buf-a", EntrySavedEvent{EntryID: "buf-a", Version: 2, ETag: "v2", Status: "draft"})
	hubBuf.handleBinary(rC.peer, makeUpdate(500, 'c'))
	rmC := hubBuf.rooms[RoomKey("s1", "buf-c")]
	rmC.mu.Lock()
	cBuffered := len(rmC.updates)
	rmC.mu.Unlock()
	if cBuffered != 1 {
		t.Fatalf("expected room C to buffer 1 update after room A freed global budget, got %d", cBuffered)
	}

	// Leaving all rooms releases TotalBufferedBytes back to 0.
	hubBuf.leave(rA.peer)
	hubBuf.leave(rB.peer)
	hubBuf.leave(rC.peer)
	if got := hubBuf.TotalBufferedBytes(); got != 0 {
		t.Fatalf("expected TotalBufferedBytes == 0 after all rooms closed, got %d", got)
	}
}
