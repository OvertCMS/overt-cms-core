package collab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestHubMultiClientAwarenessMapAndQueryAwareness64Peers(t *testing.T) {
	hub := NewHub()
	defer hub.Close()

	meta := RoomMeta{SiteID: "s1", EntryID: "e1", EntryVersion: 1, EntryETag: "etag-1", EntryStatus: "draft"}

	// Fill room to full DefaultMaxPeersPerRoom (64 peers).
	peers := make([]*Peer, DefaultMaxPeersPerRoom)
	for i := 0; i < DefaultMaxPeersPerRoom; i++ {
		res, err := hub.join(meta, PeerIdentity{
			UserID:  fmt.Sprintf("user-%d", i),
			Name:    fmt.Sprintf("User %d", i),
			CanEdit: true,
		}, nil)
		if err != nil {
			t.Fatalf("join peer %d failed: %v", i, err)
		}
		peers[i] = res.peer
		// Drain initial presence broadcasts from earlier joins so channels stay clear.
		for j := 0; j < i; j++ {
			for len(peers[j].send) > 0 {
				<-peers[j].send
			}
		}
	}

	// Peer 0 registers TWO distinct awareness clientIDs in separate incremental frames.
	aw100 := EncodeAwarenessFrame([]AwarenessEntry{
		{ClientID: 100, Clock: 1, StateJSON: `{"cursor":"a"}`},
	})
	aw101 := EncodeAwarenessFrame([]AwarenessEntry{
		{ClientID: 101, Clock: 2, StateJSON: `{"cursor":"b"}`},
	})
	hub.handleBinary(peers[0], aw100)
	hub.handleBinary(peers[0], aw101)

	// Every other peer registers 1 awareness clientID.
	for i := 1; i < DefaultMaxPeersPerRoom; i++ {
		frame := EncodeAwarenessFrame([]AwarenessEntry{
			{ClientID: uint64(1000 + i), Clock: 1, StateJSON: fmt.Sprintf(`{"peer":%d}`, i)},
		})
		hub.handleBinary(peers[i], frame)
	}

	// Drain peer[0]'s send channel before QueryAwareness.
	for len(peers[0].send) > 0 {
		<-peers[0].send
	}

	// Peer 0 sends MessageQueryAwareness in a 64-peer room (B2):
	// MUST coalesce all 63 other peers into 1 binary frame and MUST NOT disconnect peer[0].
	hub.handleBinary(peers[0], WriteVarUint(nil, MessageQueryAwareness))
	if peers[0].isClosing() {
		t.Fatal("peer[0] was unexpectedly disconnected on MessageQueryAwareness in 64-peer room")
	}
	if got := len(peers[0].send); got != 1 {
		t.Fatalf("expected 1 coalesced awareness frame for 63 other peers, got %d", got)
	}
	coalescedMsg := <-peers[0].send
	entries, err := ParseAwarenessFrame(coalescedMsg.data)
	if err != nil {
		t.Fatalf("ParseAwarenessFrame(coalesced): %v", err)
	}
	if len(entries) != DefaultMaxPeersPerRoom-1 {
		t.Fatalf("expected %d awareness entries in coalesced frame, got %d", DefaultMaxPeersPerRoom-1, len(entries))
	}

	// Peer 1 sends QueryAwareness: MUST see BOTH clientID 100 and clientID 101 from Peer 0.
	for len(peers[1].send) > 0 {
		<-peers[1].send
	}
	hub.handleBinary(peers[1], WriteVarUint(nil, MessageQueryAwareness))
	msg1 := <-peers[1].send
	entries1, err := ParseAwarenessFrame(msg1.data)
	if err != nil {
		t.Fatalf("ParseAwarenessFrame(peer1): %v", err)
	}
	seen100, seen101 := false, false
	for _, e := range entries1 {
		if e.ClientID == 100 && e.StateJSON == `{"cursor":"a"}` {
			seen100 = true
		}
		if e.ClientID == 101 && e.StateJSON == `{"cursor":"b"}` {
			seen101 = true
		}
	}
	if !seen100 || !seen101 {
		t.Fatalf("expected both clientID 100 and 101 preserved for peer 0, got seen100=%v seen101=%v", seen100, seen101)
	}

	// Peer 0 removes clientID 101 -> clientID 100 MUST remain intact!
	rem101 := EncodeAwarenessFrame([]AwarenessEntry{
		{ClientID: 101, Clock: 3, StateJSON: "null", IsRemoval: true},
	})
	hub.handleBinary(peers[0], rem101)
	for len(peers[1].send) > 0 {
		<-peers[1].send
	}
	hub.handleBinary(peers[1], WriteVarUint(nil, MessageQueryAwareness))
	msg2 := <-peers[1].send
	entries2, _ := ParseAwarenessFrame(msg2.data)
	seen100, seen101 = false, false
	for _, e := range entries2 {
		if e.ClientID == 100 {
			seen100 = true
		}
		if e.ClientID == 101 {
			seen101 = true
		}
	}
	if !seen100 || seen101 {
		t.Fatalf("expected clientID 100 kept and 101 removed, got seen100=%v seen101=%v", seen100, seen101)
	}

	for _, p := range peers {
		hub.leave(p)
	}
}

func TestHubBroadcastEntrySavedClearsStaleBufferedUpdates(t *testing.T) {
	hub := NewHub()
	defer hub.Close()

	metaV1 := RoomMeta{SiteID: "s1", EntryID: "e1", EntryVersion: 1, EntryETag: "etag-1", EntryStatus: "draft"}
	res1, err := hub.join(metaV1, PeerIdentity{UserID: "u1", Name: "Alice", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join1: %v", err)
	}
	defer hub.leave(res1.peer)

	updV1 := WriteVarUint8Array(WriteVarUint(WriteVarUint(nil, MessageSync), SyncUpdate), []byte("pre-save-delta"))
	hub.handleBinary(res1.peer, updV1)

	// External authoritative save advances entry version from 1 -> 2.
	hub.BroadcastEntrySaved("s1", "e1", EntrySavedEvent{
		EntryID:  "e1",
		PostType: "articles",
		Version:  2,
		ETag:     "etag-2",
		Status:   "published",
		Actor:    EventActor{Kind: "api_key", ID: "k1", Name: "Agent"},
	})

	// Joining peer at version 2 MUST NOT receive stale pre-save Yjs update from version 1.
	metaV2 := RoomMeta{SiteID: "s1", EntryID: "e1", EntryVersion: 2, EntryETag: "etag-2", EntryStatus: "published"}
	res2, err := hub.join(metaV2, PeerIdentity{UserID: "u2", Name: "Bob", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join2: %v", err)
	}
	defer hub.leave(res2.peer)

	for _, msg := range res2.initialMessages {
		if msg.msgType == websocket.BinaryMessage && bytes.Equal(msg.data, updV1) {
			t.Fatal("stale pre-save Yjs update was replayed after BroadcastEntrySaved advanced version")
		}
	}
}

func TestHubSyncStep2EmptyViewerIgnoredAndEditorNotBuffered(t *testing.T) {
	hub := NewHub()
	defer hub.Close()

	meta := RoomMeta{SiteID: "s1", EntryID: "e1", EntryVersion: 1}
	edRes, err := hub.join(meta, PeerIdentity{UserID: "u1", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join editor: %v", err)
	}
	defer hub.leave(edRes.peer)

	vwRes, err := hub.join(meta, PeerIdentity{UserID: "u2", CanEdit: false}, nil)
	if err != nil {
		t.Fatalf("join viewer: %v", err)
	}
	defer hub.leave(vwRes.peer)

	// Drain join presence messages.
	for len(edRes.peer.send) > 0 {
		<-edRes.peer.send
	}
	for len(vwRes.peer.send) > 0 {
		<-vwRes.peer.send
	}

	// Editor sends SyncStep1 -> MUST NOT be relayed to read-only viewer (prevents automatic SyncStep2 error).
	step1 := WriteVarUint8Array(WriteVarUint(WriteVarUint(nil, MessageSync), SyncStep1), []byte{0x00})
	hub.handleBinary(edRes.peer, step1)
	if len(vwRes.peer.send) != 0 {
		t.Fatalf("expected SyncStep1 not relayed to read-only viewer, got %d messages", len(vwRes.peer.send))
	}

	// Viewer sends canonical empty SyncStep2 ([0x00, 0x00]) -> silently ignored (no spurious read_only error).
	emptyStep2 := WriteVarUint8Array(WriteVarUint(WriteVarUint(nil, MessageSync), SyncStep2), []byte{0x00, 0x00})
	hub.handleBinary(vwRes.peer, emptyStep2)
	if len(vwRes.peer.send) != 0 {
		t.Fatalf("expected no error for empty viewer SyncStep2, got %d messages", len(vwRes.peer.send))
	}
	if len(edRes.peer.send) != 0 {
		t.Fatalf("expected empty viewer SyncStep2 not relayed to editor, got %d messages", len(edRes.peer.send))
	}

	// Viewer sends non-empty SyncStep2 -> rejected with read_only error.
	nonEmptyStep2 := WriteVarUint8Array(WriteVarUint(WriteVarUint(nil, MessageSync), SyncStep2), []byte("mutate"))
	hub.handleBinary(vwRes.peer, nonEmptyStep2)
	if len(vwRes.peer.send) != 1 {
		t.Fatalf("expected 1 read_only error for non-empty viewer SyncStep2, got %d", len(vwRes.peer.send))
	}
	errMsg := <-vwRes.peer.send
	if !strings.Contains(string(errMsg.data), `"read_only"`) {
		t.Fatalf("expected read_only error payload, got %s", string(errMsg.data))
	}

	// Editor sends SyncStep2 -> relayed to viewer, but NOT stored in rm.updates ring buffer.
	editorStep2 := WriteVarUint8Array(WriteVarUint(WriteVarUint(nil, MessageSync), SyncStep2), []byte("full-state-snapshot"))
	hub.handleBinary(edRes.peer, editorStep2)
	if len(vwRes.peer.send) != 1 {
		t.Fatalf("expected editor SyncStep2 relayed to viewer, got %d", len(vwRes.peer.send))
	}
	rm := hub.rooms[RoomKey("s1", "e1")]
	rm.mu.Lock()
	bufLen := len(rm.updates)
	rm.mu.Unlock()
	if bufLen != 0 {
		t.Fatalf("expected SyncStep2 not buffered into rm.updates, got len=%d", bufLen)
	}
}

func TestHubPeerHydrationDoesNotEvictUnderConcurrentBroadcasts(t *testing.T) {
	hub := NewHub()
	defer hub.Close()

	meta := RoomMeta{SiteID: "s-hyd", EntryID: "e-hyd", EntryVersion: 1}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

	// Start real WebSocket test server backed by hub.ServeConn.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		uid := r.URL.Query().Get("uid")
		_ = hub.ServeConn(conn, meta, PeerIdentity{
			UserID:  uid,
			Name:    uid,
			Role:    "editor",
			CanEdit: true,
		})
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	// Peer A joins and pushes 200 updates into rm.updates.
	connA, _, err := websocket.DefaultDialer.Dial(wsURL+"?uid=alice", nil)
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = connA.Close() }()
	// Read alice's welcome.
	if _, _, err := connA.ReadMessage(); err != nil {
		t.Fatalf("alice welcome: %v", err)
	}
	for i := 0; i < 200; i++ {
		upd := WriteVarUint8Array(WriteVarUint(WriteVarUint(nil, MessageSync), SyncUpdate), []byte(fmt.Sprintf("init-%03d", i)))
		if err := connA.WriteMessage(websocket.BinaryMessage, upd); err != nil {
			t.Fatalf("alice write %d: %v", i, err)
		}
	}

	// Wait until room has buffered all 200 updates.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		hub.mu.RLock()
		rm := hub.rooms[RoomKey("s-hyd", "e-hyd")]
		hub.mu.RUnlock()
		if rm != nil {
			rm.mu.Lock()
			n := len(rm.updates)
			rm.mu.Unlock()
			if n >= 200 {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Peer B joins while Alice concurrently streams 120 live updates (> SendBufferSize=64).
	var sendWG sync.WaitGroup
	sendWG.Add(1)
	go func() {
		defer sendWG.Done()
		for i := 0; i < 120; i++ {
			upd := WriteVarUint8Array(WriteVarUint(WriteVarUint(nil, MessageSync), SyncUpdate), []byte(fmt.Sprintf("live-%03d", i)))
			_ = connA.WriteMessage(websocket.BinaryMessage, upd)
		}
	}()

	connB, _, err := websocket.DefaultDialer.Dial(wsURL+"?uid=bob", nil)
	if err != nil {
		t.Fatalf("dial bob: %v", err)
	}
	defer func() { _ = connB.Close() }()

	// Bob must remain connected and receive the final live-119 frame without eviction!
	gotFinal := false
	readDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(readDeadline) {
		_ = connB.SetReadDeadline(readDeadline)
		mt, data, err := connB.ReadMessage()
		if err != nil {
			t.Fatalf("bob disconnected unexpectedly during hydration/live burst: %v", err)
		}
		if mt == websocket.BinaryMessage && bytes.Contains(data, []byte("live-119")) {
			gotFinal = true
			break
		}
	}
	sendWG.Wait()
	if !gotFinal {
		t.Fatal("bob did not receive final live-119 update")
	}
}

func TestHubCausalPresenceOrderAndDisconnectRace(t *testing.T) {
	hub := NewHub()
	defer hub.Close()

	meta := RoomMeta{SiteID: "s-causal", EntryID: "e-causal", EntryVersion: 1}
	obsRes, err := hub.join(meta, PeerIdentity{UserID: "observer", Name: "Observer", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join observer: %v", err)
	}
	defer hub.leave(obsRes.peer)

	// Drain observer channel and record final presence.state snapshot.
	var (
		lastMu    sync.Mutex
		lastState presenceStateMessage
		stopDrain = make(chan struct{})
		drainDone = make(chan struct{})
	)
	go func() {
		defer close(drainDone)
		for {
			select {
			case msg := <-obsRes.peer.send:
				if msg.msgType == websocket.TextMessage {
					var ps presenceStateMessage
					if json.Unmarshal(msg.data, &ps) == nil && ps.Type == "presence.state" {
						lastMu.Lock()
						lastState = ps
						lastMu.Unlock()
					}
				}
			case <-stopDrain:
				for len(obsRes.peer.send) > 0 {
					msg := <-obsRes.peer.send
					if msg.msgType == websocket.TextMessage {
						var ps presenceStateMessage
						if json.Unmarshal(msg.data, &ps) == nil && ps.Type == "presence.state" {
							lastMu.Lock()
							lastState = ps
							lastMu.Unlock()
						}
					}
				}
				return
			}
		}
	}()

	// Repeatedly race presence.update against DisconnectUser -> final presence.state must NEVER retain disconnected user.
	for round := 0; round < 30; round++ {
		uid := fmt.Sprintf("victim-%d", round)
		vRes, err := hub.join(meta, PeerIdentity{UserID: uid, SessionID: "sess-" + uid, CanEdit: true}, nil)
		if err != nil {
			t.Fatalf("join victim %d: %v", round, err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				hub.handleText(vRes.peer, []byte(fmt.Sprintf(`{"type":"presence.update","activeField":"f%d"}`, j)))
			}
		}()
		go func() {
			defer wg.Done()
			hub.DisconnectUser(uid)
		}()
		wg.Wait()
	}

	close(stopDrain)
	<-drainDone

	lastMu.Lock()
	finalEditors := lastState.Editors
	lastMu.Unlock()
	if len(finalEditors) != 1 || finalEditors[0].UserID != "observer" {
		t.Fatalf("expected only observer in final presence.state (zero ghost collaborators), got %+v", finalEditors)
	}
}

func TestHubCloseWithContextRespectsDeadline(t *testing.T) {
	hub := NewHub()
	// Simulate an active connection stuck in connWG.
	hub.mu.RLock()
	hub.connWG.Add(1)
	hub.mu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	if err := hub.CloseWithContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded while connWG blocked, got %v", err)
	}
	// Hub must reject new joins while closing.
	if _, err := hub.join(RoomMeta{SiteID: "s", EntryID: "e"}, PeerIdentity{UserID: "u1"}, nil); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("expected ErrHubClosed while closing, got %v", err)
	}

	// Release stuck connection -> subsequent CloseWithContext returns nil and state reaches hubClosed.
	hub.connWG.Done()
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if err := hub.CloseWithContext(ctx2); err != nil {
		t.Fatalf("expected nil after connWG drained, got %v", err)
	}
}

func TestPeerOutboundOverflowFIFOAndSlowConsumerEviction(t *testing.T) {
	if SendBufferSize != 256 || MaxOutboundBytes != 4<<20 {
		t.Fatalf("unexpected outbound buffer constants: SendBufferSize=%d MaxOutboundBytes=%d", SendBufferSize, MaxOutboundBytes)
	}

	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	peer := newPeer("s:e", PeerIdentity{UserID: "u1", CanEdit: true}, now, nil)
	peer.setState(peerActive)

	// Burst 300 messages (> SendBufferSize=256, < MaxOutboundMessages=1024): peer MUST NOT be disconnected.
	const burstCount = 300
	for i := 0; i < burstCount; i++ {
		if !peer.enqueue(outboundMsg{msgType: websocket.BinaryMessage, data: []byte(fmt.Sprintf("msg-%03d", i))}) {
			t.Fatalf("enqueue %d unexpectedly failed/closed peer", i)
		}
	}
	if peer.isClosing() {
		t.Fatal("healthy peer should not be closed after 300-frame burst within overflow budget")
	}

	// Drain via p.send + p.onSendDequeued (mirroring writePump) and verify strict FIFO ordering 0..299.
	for i := 0; i < burstCount; i++ {
		select {
		case msg := <-peer.send:
			peer.onSendDequeued(len(msg.data))
			want := fmt.Sprintf("msg-%03d", i)
			if string(msg.data) != want {
				t.Fatalf("FIFO violation at index %d: got %q, want %q", i, string(msg.data), want)
			}
		default:
			t.Fatalf("missing message at index %d", i)
		}
	}
	peer.Close()

	// Stalled slow consumer exceeding MaxOutboundBytes (4 MiB) MUST be disconnected cleanly.
	slowPeer := newPeer("s:e", PeerIdentity{UserID: "u-slow", CanEdit: true}, now, nil)
	slowPeer.setState(peerActive)
	bigChunk := make([]byte, 1<<20) // 1 MiB
	for i := 0; i < 4; i++ {
		if !slowPeer.enqueue(outboundMsg{msgType: websocket.BinaryMessage, data: bigChunk}) {
			t.Fatalf("chunk %d (<= 4 MiB) should fit in outbound byte budget", i)
		}
	}
	if slowPeer.isClosing() {
		t.Fatal("slowPeer should still be open at exact 4 MiB cap")
	}
	// 5th MiB exceeds MaxOutboundBytes -> disconnects slow consumer.
	if slowPeer.enqueue(outboundMsg{msgType: websocket.BinaryMessage, data: bigChunk}) {
		t.Fatal("expected enqueue exceeding MaxOutboundBytes to reject and close slow consumer")
	}
	if !slowPeer.isClosing() {
		t.Fatal("expected slowPeer to be marked closing after exceeding MaxOutboundBytes")
	}
}

func TestHubInboundTokenBucketRateLimitsSyncStep1AndPresenceUpdate(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	hub := NewHubWithClock(func() time.Time { return now })
	defer hub.Close()

	meta := RoomMeta{SiteID: "s-rl", EntryID: "e-rl", EntryVersion: 1}
	edRes, err := hub.join(meta, PeerIdentity{UserID: "editor", Name: "Editor", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join editor: %v", err)
	}
	defer hub.leave(edRes.peer)

	vwRes, err := hub.join(meta, PeerIdentity{UserID: "viewer", Name: "Viewer", CanEdit: false}, nil)
	if err != nil {
		t.Fatalf("join viewer: %v", err)
	}
	defer hub.leave(vwRes.peer)

	drainCount := func(p *Peer) int {
		n := 0
		for {
			select {
			case <-p.send:
				n++
			default:
				return n
			}
		}
	}
	drainCount(edRes.peer)
	drainCount(vwRes.peer)

	// 1. SyncStep1 rate limit: burst 5, 1/sec.
	step1 := WriteVarUint8Array(WriteVarUint(WriteVarUint(nil, MessageSync), SyncStep1), []byte{0x00})
	for i := 0; i < 10; i++ {
		hub.handleBinary(vwRes.peer, step1)
	}
	if got := drainCount(edRes.peer); got != int(SyncStep1Burst) {
		t.Fatalf("expected exactly %d SyncStep1 frames relayed during initial burst, got %d", int(SyncStep1Burst), got)
	}
	// Advance clock by 1 second -> exactly 1 more SyncStep1 allowed.
	now = now.Add(time.Second)
	hub.handleBinary(vwRes.peer, step1)
	hub.handleBinary(vwRes.peer, step1)
	if got := drainCount(edRes.peer); got != 1 {
		t.Fatalf("expected 1 SyncStep1 frame after 1s refill, got %d", got)
	}

	// 2. presence.update rate limit: burst 15, 5/sec.
	for i := 0; i < 25; i++ {
		hub.handleText(vwRes.peer, []byte(fmt.Sprintf(`{"type":"presence.update","activeField":"f%d"}`, i)))
	}
	if got := drainCount(edRes.peer); got != int(PresenceUpdateBurst) {
		t.Fatalf("expected exactly %d presence.update broadcasts during initial burst, got %d", int(PresenceUpdateBurst), got)
	}
	drainCount(vwRes.peer)

	// Advance clock by 1 second -> 5 more presence.update frames allowed.
	now = now.Add(time.Second)
	for i := 0; i < 10; i++ {
		hub.handleText(vwRes.peer, []byte(fmt.Sprintf(`{"type":"presence.update","activeField":"r%d"}`, i)))
	}
	if got := drainCount(edRes.peer); got != int(PresenceUpdateRatePerSec) {
		t.Fatalf("expected %d presence.update broadcasts after 1s refill, got %d", int(PresenceUpdateRatePerSec), got)
	}
}
