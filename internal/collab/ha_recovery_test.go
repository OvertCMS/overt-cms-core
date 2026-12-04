package collab

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"go.uber.org/goleak"
)

type safeLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestRedisBroadcasterOutageZeroChannelsNoSpin verifies:
// When Redis goes down while zero room channels are subscribed, reconnectPubSub
// must probe liveness and engage exponential backoff instead of tight-looping and
// flooding logs. Closing the underlying Redis client must also stop readLoop cleanly.
func TestRedisBroadcasterOutageZeroChannelsNoSpin(t *testing.T) {
	defer goleak.VerifyNone(t)

	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{
		Addr:         mr.Addr(),
		DialTimeout:  200 * time.Millisecond,
		ReadTimeout:  200 * time.Millisecond,
		WriteTimeout: 200 * time.Millisecond,
	})
	defer func() { _ = client.Close() }()

	var logBuf safeLogBuf
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	b := NewRedisBroadcasterWithID(client, "node-h2")
	b.SetHealthCheckInterval(50 * time.Millisecond)
	defer func() { _ = b.Close() }()

	ctx := context.Background()
	unsub, err := b.Subscribe(ctx, "site1:entry-h2", func(BroadcastMessage) {})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	// Drop channel count to zero while readLoop remains alive.
	unsub()

	// Kill Redis so the idle Pub/Sub connection fails.
	mr.Close()
	time.Sleep(600 * time.Millisecond)

	logs := logBuf.String()
	reconnectingCount := strings.Count(logs, "collab redis pubsub receive failed; reconnecting")
	if reconnectingCount > 10 {
		t.Fatalf("tight reconnect/log spin with 0 channels (%d warnings in 600ms):\n%s", reconnectingCount, logs)
	}

	// Closing the underlying Redis client must also terminate readLoop cleanly.
	_ = client.Close()
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestRedisBroadcasterTransparentResubEmitsResync verifies:
// The first subscribe confirmation resolves readiness without emitting a spurious resync,
// while a subsequent subscribe confirmation (from go-redis transparent reconnect after a
// Redis restart) returns true so room handlers trigger resync.
func TestRedisBroadcasterTransparentResubEmitsResync(t *testing.T) {
	b := NewRedisBroadcasterWithID(nil, "node-resub")
	ch := redisCollabChannelPrefix + "site1:entry1"

	b.mu.Lock()
	b.channelSubs[ch] = map[uint64]func(BroadcastMessage){1: func(BroadcastMessage) {}}
	b.channelReady[ch] = &subReadiness{done: make(chan struct{})}
	b.mu.Unlock()

	if b.markChannelReadyAndCheckResub(ch) {
		t.Fatal("initial subscribe confirmation must not be treated as a reconnect")
	}
	if !b.markChannelReadyAndCheckResub(ch) {
		t.Fatal("subsequent subscribe confirmation must be detected as a reconnect for resync")
	}
}

type recordingFlakyBroadcaster struct {
	id        string
	failPub   atomic.Bool
	mu        sync.Mutex
	published []BroadcastMessage
}

func (f *recordingFlakyBroadcaster) InstanceID() string { return f.id }
func (f *recordingFlakyBroadcaster) Publish(_ context.Context, _ string, msg BroadcastMessage) error {
	if f.failPub.Load() {
		return errors.New("simulated redis publish outage")
	}
	f.mu.Lock()
	f.published = append(f.published, msg)
	f.mu.Unlock()
	return nil
}
func (f *recordingFlakyBroadcaster) Subscribe(_ context.Context, _ string, _ func(BroadcastMessage)) (func(), error) {
	return func() {}, nil
}
func (f *recordingFlakyBroadcaster) Close() error { return nil }

func (f *recordingFlakyBroadcaster) countKind(kind BroadcastKind) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, m := range f.published {
		if m.Kind == kind {
			n++
		}
	}
	return n
}

// TestHubResyncCooldownRemoteResyncAndCrashedPresenceTTL verifies Hub resync guarantees:
//  1. Rapid publish failures emit at most one {"type":"resync"} per room per cooldown window.
//  2. Once publishing recovers after a Yjs/save publish failure, the Hub broadcasts a
//     BroadcastKindResync so remote replicas also reconcile missed updates.
//  3. Remote presence from a crashed node expires after remotePresenceTTL without a leave frame.
func TestHubResyncCooldownRemoteResyncAndCrashedPresenceTTL(t *testing.T) {
	defer goleak.VerifyNone(t)

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	b := &recordingFlakyBroadcaster{id: "node-a"}
	h := NewHubWithBroadcaster(clock, b)
	defer h.Close()

	roomID := RoomKey("site1", "entry-m4")
	rm := newRoomForHub(roomID, h)
	peer := newPeer(roomID, PeerIdentity{UserID: "u1", Name: "Alice", CanEdit: true}, clock(), nil)
	peer.mu.Lock()
	peer.state = peerActive
	peer.mu.Unlock()
	rm.peers[peer.id] = peer

	h.mu.Lock()
	h.rooms[roomID] = rm
	h.mu.Unlock()

	ctx := context.Background()

	// 1. Trigger 20 consecutive failed Yjs publishes -> cooldown must cap local resync frames to 1.
	b.failPub.Store(true)
	for i := 0; i < 20; i++ {
		h.publishBroadcastCtx(ctx, roomID, BroadcastKindYjsUpdate, []byte{1, 2, 3})
	}
	if got := len(peer.send); got != 1 {
		t.Fatalf("expected 1 rate-limited resync frame during outage storm, got %d", got)
	}
	msg := <-peer.send
	if string(msg.data) != `{"type":"resync"}` {
		t.Fatalf("expected resync frame, got %q", string(msg.data))
	}

	// Advancing past resyncCooldown allows another resync.
	advance(defaultResyncCooldown + time.Second)
	h.publishBroadcastCtx(ctx, roomID, BroadcastKindYjsUpdate, []byte{1, 2, 3})
	if got := len(peer.send); got != 1 {
		t.Fatalf("expected 1 resync frame after cooldown elapsed, got %d", got)
	}
	<-peer.send

	// 2. Recover Redis publish -> next successful publish must also emit BroadcastKindResync for remote peers.
	b.failPub.Store(false)
	h.publishBroadcastCtx(ctx, roomID, BroadcastKindYjsUpdate, []byte{4, 5, 6})
	if got := b.countKind(BroadcastKindResync); got != 1 {
		t.Fatalf("expected 1 remote BroadcastKindResync after publish recovery, got %d", got)
	}

	// 3. Remote presence from a crashed replica must expire after remotePresenceTTL.
	h.applyRemotePresenceLocal(ctx, roomID, "node-crashed", []byte(`[{"userId":"u-ghost","name":"Ghost","tabs":1,"canEdit":true}]`))
	editors := h.Presence("site1", "entry-m4")
	if len(editors) != 2 {
		t.Fatalf("expected 2 editors (local + remote) before TTL expiry, got %d", len(editors))
	}

	advance(defaultRemotePresenceTTL + time.Second)
	editors = h.Presence("site1", "entry-m4")
	if len(editors) != 1 || editors[0].UserID != "u1" {
		t.Fatalf("crashed node remote presence was not pruned after TTL: %+v", editors)
	}

	// 4. Remote recovery resync arriving immediately after a local reconnect resync
	// must NOT be merged into or dropped by the local reconnect cooldown!
	for len(peer.send) > 0 {
		<-peer.send
	}
	h.handleRemoteBroadcastCtx(ctx, roomID, BroadcastMessage{Kind: BroadcastKindResync})
	h.handleRemoteBroadcastCtx(ctx, roomID, BroadcastMessage{OriginInstanceID: "node-remote", Kind: BroadcastKindResync})
	if got := len(peer.send); got != 2 {
		t.Fatalf("remote recovery resync was suppressed by local reconnect cooldown (got %d frames, want 2)", got)
	}
	<-peer.send
	<-peer.send

	// 5. A second resync within the SAME reason's cooldown must schedule a trailing resync
	// rather than permanently dropping it.
	h2 := NewHubWithBroadcaster(nil, b)
	h2.resyncCooldown = 60 * time.Millisecond
	defer h2.Close()
	rm2 := newRoomForHub(roomID, h2)
	peer2 := newPeer(roomID, PeerIdentity{UserID: "u2", Name: "Bob", CanEdit: true}, time.Now().UTC(), nil)
	peer2.mu.Lock()
	peer2.state = peerActive
	peer2.mu.Unlock()
	rm2.peers[peer2.id] = peer2
	h2.mu.Lock()
	h2.rooms[roomID] = rm2
	h2.mu.Unlock()

	h2.handleRemoteBroadcastCtx(ctx, roomID, BroadcastMessage{OriginInstanceID: "node-remote", Kind: BroadcastKindResync})
	h2.handleRemoteBroadcastCtx(ctx, roomID, BroadcastMessage{OriginInstanceID: "node-remote", Kind: BroadcastKindResync})
	if got := len(peer2.send); got != 1 {
		t.Fatalf("expected 1 immediate resync frame, got %d", got)
	}
	<-peer2.send
	select {
	case trailing := <-peer2.send:
		if string(trailing.data) != `{"type":"resync"}` {
			t.Fatalf("expected trailing resync frame, got %q", string(trailing.data))
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("suppressed resync was dropped instead of firing trailing resync after cooldown")
	}
}
