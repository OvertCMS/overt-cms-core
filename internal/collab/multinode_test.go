package collab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"
	"go.uber.org/goleak"

	"github.com/OvertCMS/overt-cms-core/internal/cache"
)

func TestDistributedTicketStoreMultiNode(t *testing.T) {
	defer goleak.VerifyNone(t)

	mr := miniredis.RunT(t)
	defer mr.Close()

	clientA, err := cache.NewRedisClient("redis://" + mr.Addr() + "/0")
	if err != nil {
		t.Fatalf("NewRedisClient A: %v", err)
	}
	defer func() { _ = clientA.Close() }()

	clientB, err := cache.NewRedisClient("redis://" + mr.Addr() + "/0")
	if err != nil {
		t.Fatalf("NewRedisClient B: %v", err)
	}
	defer func() { _ = clientB.Close() }()

	ephemA := cache.NewRedisEphemeralStore(clientA.Universal())
	defer func() { _ = ephemA.Close() }()
	ephemB := cache.NewRedisEphemeralStore(clientB.Universal())
	defer func() { _ = ephemB.Close() }()

	storeA := NewTicketStoreWithStore(ephemA, nil)
	storeB := NewTicketStoreWithStore(ephemB, nil)

	// 1. Mint on A, peek & consume on B -> succeeds once; second consume on A or B -> ErrTicketInvalid.
	tk, err := storeA.Mint("site-1", "entry-1", PeerIdentity{
		UserID:    "user-1",
		SessionID: "sess-1",
		Name:      "Alice",
		Email:     "alice@example.com",
		Role:      "editor",
		CanEdit:   true,
	}, DefaultTicketTTL)
	if err != nil {
		t.Fatalf("storeA.Mint: %v", err)
	}
	if !strings.HasPrefix(tk.Token, TicketPrefix) {
		t.Fatalf("expected ticket prefix %q, got %q", TicketPrefix, tk.Token)
	}
	if err := storeB.PeekValid(tk.Token); err != nil {
		t.Fatalf("storeB.PeekValid: %v", err)
	}
	consumed, err := storeB.Consume(tk.Token, "site-1", "entry-1")
	if err != nil {
		t.Fatalf("storeB.Consume: %v", err)
	}
	if consumed.SiteID != "site-1" || consumed.EntryID != "entry-1" || !consumed.CanEdit || consumed.Identity.UserID != "user-1" {
		t.Fatalf("unexpected consumed ticket: %+v", consumed)
	}
	if _, err := storeA.Consume(tk.Token, "site-1", "entry-1"); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected ErrTicketInvalid on second consume on A, got %v", err)
	}
	if _, err := storeB.Consume(tk.Token, "site-1", "entry-1"); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected ErrTicketInvalid on second consume on B, got %v", err)
	}
	if err := storeA.PeekValid(tk.Token); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected ErrTicketInvalid on PeekValid after consume, got %v", err)
	}

	// 2. Scope mismatch on B atomically burns the ticket across BOTH nodes.
	tkScope, err := storeA.Mint("site-1", "entry-1", PeerIdentity{UserID: "user-2", SessionID: "sess-2", CanEdit: true}, DefaultTicketTTL)
	if err != nil {
		t.Fatalf("storeA.Mint scope: %v", err)
	}
	if _, err := storeB.Consume(tkScope.Token, "site-1", "entry-WRONG"); !errors.Is(err, ErrTicketScopeMismatch) {
		t.Fatalf("expected ErrTicketScopeMismatch on B, got %v", err)
	}
	if err := storeA.PeekValid(tkScope.Token); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected ticket burned on A after scope mismatch on B, PeekValid got %v", err)
	}
	if _, err := storeA.Consume(tkScope.Token, "site-1", "entry-1"); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected burned ticket to fail Consume on A, got %v", err)
	}
	if _, err := storeB.Consume(tkScope.Token, "site-1", "entry-1"); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected burned ticket to fail Consume on B, got %v", err)
	}

	// 3. RevokeBySession on A invalidates that session's ticket on B while keeping sibling sessions valid;
	//  RevokeByUser on A then invalidates the remaining sibling session ticket on B.
	tkSess1, err := storeA.Mint("site-1", "entry-1", PeerIdentity{UserID: "user-rev", SessionID: "sess-rev-1", CanEdit: true}, DefaultTicketTTL)
	if err != nil {
		t.Fatalf("Mint tkSess1: %v", err)
	}
	tkSess2, err := storeA.Mint("site-1", "entry-1", PeerIdentity{UserID: "user-rev", SessionID: "sess-rev-2", CanEdit: true}, DefaultTicketTTL)
	if err != nil {
		t.Fatalf("Mint tkSess2: %v", err)
	}

	if n := storeA.RevokeBySession("sess-rev-1"); n == 0 {
		t.Fatalf("expected RevokeBySession to report revocation, got %d", n)
	}
	if err := storeB.PeekValid(tkSess1.Token); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected session-revoked ticket invalid on B (PeekValid), got %v", err)
	}
	if _, err := storeB.Consume(tkSess1.Token, "site-1", "entry-1"); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected session-revoked ticket invalid on B (Consume), got %v", err)
	}
	if err := storeB.PeekValid(tkSess2.Token); err != nil {
		t.Fatalf("expected sibling session ticket still valid on B before user revoke, got %v", err)
	}

	if n := storeA.RevokeByUser("user-rev"); n == 0 {
		t.Fatalf("expected RevokeByUser to report revocation, got %d", n)
	}
	if err := storeB.PeekValid(tkSess2.Token); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected user-revoked ticket invalid on B (PeekValid), got %v", err)
	}
	if _, err := storeB.Consume(tkSess2.Token, "site-1", "entry-1"); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected user-revoked ticket invalid on B (Consume), got %v", err)
	}

	// 4. TTL expiration in Redis invalidates ticket across nodes.
	tkExp, err := storeA.Mint("site-1", "entry-1", PeerIdentity{UserID: "user-exp", SessionID: "sess-exp", CanEdit: false}, 5*time.Second)
	if err != nil {
		t.Fatalf("Mint tkExp: %v", err)
	}
	mr.FastForward(6 * time.Second)
	if err := storeB.PeekValid(tkExp.Token); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected expired ticket invalid on B (PeekValid), got %v", err)
	}
	if _, err := storeB.Consume(tkExp.Token, "site-1", "entry-1"); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("expected expired ticket invalid on B (Consume), got %v", err)
	}

	// 5. Concurrent single-use contention across A and B -> exactly 1 winner.
	tkRace, err := storeA.Mint("site-1", "entry-1", PeerIdentity{UserID: "user-race", SessionID: "sess-race", CanEdit: true}, DefaultTicketTTL)
	if err != nil {
		t.Fatalf("Mint tkRace: %v", err)
	}
	var (
		wg      sync.WaitGroup
		winners atomic.Int32
	)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		st := storeA
		if i%2 == 1 {
			st = storeB
		}
		go func(ts *TicketStore) {
			defer wg.Done()
			if _, cErr := ts.Consume(tkRace.Token, "site-1", "entry-1"); cErr == nil {
				winners.Add(1)
			}
		}(st)
	}
	wg.Wait()
	if got := winners.Load(); got != 1 {
		t.Fatalf("expected exactly 1 Consume winner across nodes A and B, got %d", got)
	}
}

func TestMultiNodeHubWebSocketYjsAndEntrySavedFanOut(t *testing.T) {
	defer goleak.VerifyNone(t)

	mr := miniredis.RunT(t)
	defer mr.Close()

	clientA, err := cache.NewRedisClient("redis://" + mr.Addr() + "/0")
	if err != nil {
		t.Fatalf("NewRedisClient A: %v", err)
	}
	defer func() { _ = clientA.Close() }()

	clientB, err := cache.NewRedisClient("redis://" + mr.Addr() + "/0")
	if err != nil {
		t.Fatalf("NewRedisClient B: %v", err)
	}
	defer func() { _ = clientB.Close() }()

	bA := NewRedisBroadcasterWithID(clientA.Universal(), "node-a")
	defer func() { _ = bA.Close() }()

	bB := NewRedisBroadcasterWithID(clientB.Universal(), "node-b")
	defer func() { _ = bB.Close() }()

	hubA := NewHubWithBroadcaster(nil, bA)
	defer hubA.Close()

	hubB := NewHubWithBroadcaster(nil, bB)
	defer hubB.Close()

	meta := RoomMeta{
		SiteID:       "site-1",
		EntryID:      "entry-1",
		EntryVersion: 1,
		EntryETag:    "etag-1",
		EntryStatus:  "draft",
	}

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	newServer := func(h *Hub) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, uErr := upgrader.Upgrade(w, r, nil)
			if uErr != nil {
				return
			}
			uid := r.URL.Query().Get("uid")
			_ = h.ServeConn(conn, meta, PeerIdentity{
				UserID:    uid,
				SessionID: "sess-" + uid,
				Name:      uid,
				Email:     uid + "@example.com",
				Role:      "editor",
				CanEdit:   true,
			})
		}))
	}

	srvA := newServer(hubA)
	defer srvA.Close()
	srvB := newServer(hubB)
	defer srvB.Close()

	wsURLA := "ws" + strings.TrimPrefix(srvA.URL, "http")
	wsURLB := "ws" + strings.TrimPrefix(srvB.URL, "http")

	readInitialHandshake := func(conn *websocket.Conn, label string) {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		// Expect welcome + initial presence.state
		seenWelcome := false
		seenPresence := false
		for !seenWelcome || !seenPresence {
			mt, data, rErr := conn.ReadMessage()
			if rErr != nil {
				t.Fatalf("%s handshake read failed: %v", label, rErr)
			}
			if mt != websocket.TextMessage {
				continue
			}
			var env struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(data, &env) == nil {
				switch env.Type {
				case "welcome":
					seenWelcome = true
				case "presence.state":
					seenPresence = true
				}
			}
		}
	}

	// Connect client 1 to Hub A and client 2 to Hub B.
	conn1, _, err := websocket.DefaultDialer.Dial(wsURLA+"?uid=alice", nil)
	if err != nil {
		t.Fatalf("dial client 1 (Hub A): %v", err)
	}
	defer func() { _ = conn1.Close() }()
	readInitialHandshake(conn1, "client1")

	// Start a dedicated reader on conn1 so we can check non-blocking echo suppression
	// without poisoning gorilla/websocket's internal readErr via a read deadline timeout.
	type wsFrame struct {
		msgType int
		data    []byte
	}
	conn1Frames := make(chan wsFrame, 16)
	conn1Done := make(chan struct{})
	go func() {
		defer close(conn1Done)
		for {
			_ = conn1.SetReadDeadline(time.Time{})
			mt, data, rErr := conn1.ReadMessage()
			if rErr != nil {
				return
			}
			conn1Frames <- wsFrame{msgType: mt, data: data}
		}
	}()
	defer func() {
		_ = conn1.Close()
		<-conn1Done
	}()

	conn2, _, err := websocket.DefaultDialer.Dial(wsURLB+"?uid=bob", nil)
	if err != nil {
		t.Fatalf("dial client 2 (Hub B): %v", err)
	}
	defer func() { _ = conn2.Close() }()
	readInitialHandshake(conn2, "client2")

	// 1. Client 1 sends a Yjs SyncUpdate -> must arrive at Client 2 on Hub B and NOT echo back to Client 1!
	yjsUpdate := WriteVarUint8Array(WriteVarUint(WriteVarUint(nil, MessageSync), SyncUpdate), []byte("cross-node-yjs-delta-1"))
	if err := conn1.WriteMessage(websocket.BinaryMessage, yjsUpdate); err != nil {
		t.Fatalf("client1 write Yjs update: %v", err)
	}

	// Verify Client 2 receives exact Yjs binary frame (skipping multi-node presence.state text frames).
	_ = conn2.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		mt, gotBinary, err := conn2.ReadMessage()
		if err != nil {
			t.Fatalf("client2 read Yjs update: %v", err)
		}
		if mt == websocket.TextMessage && strings.Contains(string(gotBinary), `"presence.state"`) {
			continue
		}
		if mt != websocket.BinaryMessage || !bytes.Equal(gotBinary, yjsUpdate) {
			t.Fatalf("client2 got unexpected frame: type=%d payload=%x want=%x", mt, gotBinary, yjsUpdate)
		}
		break
	}

	// Verify strict echo suppression: Client 1 MUST NOT receive its own binary Yjs update back from Redis.
	echoDeadline := time.After(150 * time.Millisecond)
echoCheck:
	for {
		select {
		case echoed := <-conn1Frames:
			if echoed.msgType == websocket.TextMessage && strings.Contains(string(echoed.data), `"presence.state"`) {
				continue
			}
			t.Fatalf("ECHO VIOLATION: client1 received unexpected frame back: type=%d data=%x", echoed.msgType, echoed.data)
		case <-echoDeadline:
			break echoCheck
		}
	}

	// 2. Verify Hub B buffered the remote Yjs update in its room ring so a new joiner on Hub B hydrates it!
	conn3, _, err := websocket.DefaultDialer.Dial(wsURLB+"?uid=charlie", nil)
	if err != nil {
		t.Fatalf("dial client 3 (Hub B): %v", err)
	}
	defer func() { _ = conn3.Close() }()

	gotBufferedOnJoin := false
	_ = conn3.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		c3Type, c3Data, c3Err := conn3.ReadMessage()
		if c3Err != nil {
			t.Fatalf("client3 hydration read failed: %v", c3Err)
		}
		if c3Type == websocket.BinaryMessage && bytes.Equal(c3Data, yjsUpdate) {
			gotBufferedOnJoin = true
		}
		if c3Type == websocket.TextMessage && strings.Contains(string(c3Data), `"presence.state"`) {
			break
		}
	}
	if !gotBufferedOnJoin {
		t.Fatal("expected client3 joining Hub B to receive buffered remote Yjs update during hydration")
	}
	// Drain the presence.state sent to client2 when client3 joined.
	_ = conn2.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := conn2.ReadMessage(); err != nil {
		t.Fatalf("drain client2 presence after client3 join: %v", err)
	}

	// 3. Hub A calls BroadcastEntrySaved -> must arrive at Client 2 on Hub B (and Client 1 on Hub A).
	hubA.BroadcastEntrySaved("site-1", "entry-1", EntrySavedEvent{
		EntryID:  "entry-1",
		PostType: "articles",
		Version:  2,
		ETag:     "etag-2",
		Status:   "published",
		Actor:    EventActor{Kind: "api_key", ID: "k1", Name: "Agent"},
	})

	readEntrySaved := func(conn *websocket.Conn, label string) EntrySavedEvent {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			mType, raw, rErr := conn.ReadMessage()
			if rErr != nil {
				t.Fatalf("%s read entry.saved failed: %v", label, rErr)
			}
			if mType != websocket.TextMessage {
				continue
			}
			var evt EntrySavedEvent
			if json.Unmarshal(raw, &evt) == nil && evt.Type == "entry.saved" {
				return evt
			}
		}
	}

	evtOnB := readEntrySaved(conn2, "client2")
	if evtOnB.Version != 2 || evtOnB.ETag != "etag-2" || evtOnB.Status != "published" || evtOnB.Actor.Name != "Agent" {
		t.Fatalf("unexpected entry.saved on Hub B: %+v", evtOnB)
	}
	var evtOnA EntrySavedEvent
	savedDeadline := time.After(3 * time.Second)
	for {
		select {
		case frame := <-conn1Frames:
			if frame.msgType != websocket.TextMessage {
				t.Fatalf("expected text frame on client1, got type=%d", frame.msgType)
			}
			if strings.Contains(string(frame.data), `"presence.state"`) {
				continue
			}
			if err := json.Unmarshal(frame.data, &evtOnA); err != nil {
				t.Fatalf("unmarshal client1 entry.saved: %v", err)
			}
		case <-savedDeadline:
			t.Fatal("timed out waiting for entry.saved on client1")
		}
		break
	}
	if evtOnA.Type != "entry.saved" || evtOnA.Version != 2 || evtOnA.ETag != "etag-2" {
		t.Fatalf("unexpected entry.saved on Hub A: %+v", evtOnA)
	}

	// 4. Disconnect Client 1 from Hub A -> Hub A room becomes empty & unsubscribes.
	//  Calling Hub A.BroadcastEntrySaved with 0 local peers MUST STILL deliver to Client 2 on Hub B!
	_ = conn1.Close()
	<-conn1Done
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && hubA.RoomCount() > 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if hubA.RoomCount() != 0 {
		t.Fatalf("expected Hub A RoomCount == 0 after client1 disconnect, got %d", hubA.RoomCount())
	}

	hubA.BroadcastEntrySaved("site-1", "entry-1", EntrySavedEvent{
		EntryID:  "entry-1",
		PostType: "articles",
		Version:  3,
		ETag:     "etag-3",
		Status:   "published",
		Actor:    EventActor{Kind: "user", ID: "u-admin", Name: "Admin"},
	})
	evtOnB3 := readEntrySaved(conn2, "client2-v3")
	if evtOnB3.Version != 3 || evtOnB3.ETag != "etag-3" || evtOnB3.Actor.Name != "Admin" {
		t.Fatalf("unexpected entry.saved v3 on Hub B when Hub A had 0 local peers: %+v", evtOnB3)
	}

	// Cleanly close remaining client connections and servers before deferred Hub/Broadcaster/Redis closes.
	_ = conn2.Close()
	_ = conn3.Close()
}

func TestRedisBroadcasterUnsubscribeAndCloseZeroLeaks(t *testing.T) {
	defer goleak.VerifyNone(t)

	mr := miniredis.RunT(t)
	defer mr.Close()

	client, err := cache.NewRedisClient("redis://" + mr.Addr() + "/0")
	if err != nil {
		t.Fatalf("NewRedisClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	b := NewRedisBroadcaster(client.Universal())
	if b.InstanceID() == "" {
		t.Fatal("expected non-empty auto-generated InstanceID")
	}

	ctx := context.Background()
	room1Ch := make(chan BroadcastMessage, 4)
	unsub1, err := b.Subscribe(ctx, "site-1:room-1", func(msg BroadcastMessage) {
		room1Ch <- msg
	})
	if err != nil {
		t.Fatalf("Subscribe room-1: %v", err)
	}

	room2Ch := make(chan BroadcastMessage, 4)
	_, err = b.Subscribe(ctx, "site-1:room-2", func(msg BroadcastMessage) {
		room2Ch <- msg
	})
	if err != nil {
		t.Fatalf("Subscribe room-2: %v", err)
	}

	// Publish immediately after Subscribe returns (verifies readiness wait).
	for i := 0; i < 3; i++ {
		if err := b.Publish(ctx, "site-1:room-1", BroadcastMessage{
			OriginInstanceID: "remote-node",
			Kind:             BroadcastKindYjsUpdate,
			Payload:          []byte(fmt.Sprintf("msg-%d", i)),
		}); err != nil {
			t.Fatalf("Publish %d: %v", i, err)
		}
	}

	for i := 0; i < 3; i++ {
		select {
		case got := <-room1Ch:
			want := fmt.Sprintf("msg-%d", i)
			if string(got.Payload) != want || got.OriginInstanceID != "remote-node" || got.Kind != BroadcastKindYjsUpdate {
				t.Fatalf("msg %d mismatch: got=%+v", i, got)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for msg-%d", i)
		}
	}

	// Unsubscribe room-1 (idempotent) -> goroutine exits cleanly and stops receiving.
	unsub1()
	unsub1()

	if err := b.Publish(ctx, "site-1:room-1", BroadcastMessage{
		OriginInstanceID: "remote-node",
		Kind:             BroadcastKindYjsUpdate,
		Payload:          []byte("after-unsub"),
	}); err != nil {
		t.Fatalf("Publish after unsub: %v", err)
	}
	select {
	case got := <-room1Ch:
		t.Fatalf("received unexpected message after unsubscribe: %+v", got)
	case <-time.After(100 * time.Millisecond):
	}

	// room-2 is still active until Close().
	if err := b.Publish(ctx, "site-1:room-2", BroadcastMessage{
		OriginInstanceID: "remote-node",
		Kind:             BroadcastKindEntrySaved,
		Payload:          []byte(`{"type":"entry.saved"}`),
	}); err != nil {
		t.Fatalf("Publish room-2: %v", err)
	}
	select {
	case got := <-room2Ch:
		if got.Kind != BroadcastKindEntrySaved {
			t.Fatalf("unexpected kind on room-2: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for room-2 message")
	}

	// Close drains remaining room-2 subscription cleanly and is idempotent.
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	if err := b.Publish(ctx, "site-1:room-2", BroadcastMessage{Kind: BroadcastKindYjsUpdate, Payload: []byte("x")}); !errors.Is(err, ErrBroadcasterClosed) {
		t.Fatalf("expected ErrBroadcasterClosed on Publish after Close, got %v", err)
	}
	if _, err := b.Subscribe(ctx, "site-1:room-3", func(BroadcastMessage) {}); !errors.Is(err, ErrBroadcasterClosed) {
		t.Fatalf("expected ErrBroadcasterClosed on Subscribe after Close, got %v", err)
	}
}

func TestRedisBroadcasterMultiplexed200RoomsSingleConnection(t *testing.T) {
	defer goleak.VerifyNone(t)

	func() {
		mr := miniredis.RunT(t)
		defer mr.Close()

		rdb := redis.NewClient(&redis.Options{
			Addr:     mr.Addr(),
			PoolSize: 4,
		})
		defer func() { _ = rdb.Close() }()

		b := NewRedisBroadcasterWithID(rdb, "node-mux")
		defer func() { _ = b.Close() }()

		const roomCount = 200
		ctx := context.Background()

		received := make([]chan BroadcastMessage, roomCount)
		unsubs := make([]func(), roomCount)
		for i := 0; i < roomCount; i++ {
			ch := make(chan BroadcastMessage, 4)
			received[i] = ch
			roomID := fmt.Sprintf("site-1:room-%03d", i)
			unsub, err := b.Subscribe(ctx, roomID, func(msg BroadcastMessage) {
				ch <- msg
			})
			if err != nil {
				t.Fatalf("Subscribe room %d: %v", i, err)
			}
			unsubs[i] = unsub
		}

		// Before any Publish calls, ONLY ONE shared PubSub connection must be open across all 200 rooms!
		if conns := mr.CurrentConnectionCount(); conns != 1 {
			t.Fatalf("expected exactly 1 multiplexed PubSub connection for %d rooms, got %d", roomCount, conns)
		}
		if channels := mr.PubSubChannels(redisCollabChannelPrefix + "*"); len(channels) != roomCount {
			t.Fatalf("expected %d subscribed Redis channels, got %d", roomCount, len(channels))
		}

		// Publish across rooms and verify accurate, isolated delivery.
		sampleRooms := []int{0, 1, 42, 99, 150, 199}
		for _, idx := range sampleRooms {
			roomID := fmt.Sprintf("site-1:room-%03d", idx)
			payload := fmt.Sprintf("payload-room-%03d", idx)
			if err := b.Publish(ctx, roomID, BroadcastMessage{
				OriginInstanceID: "remote-node",
				Kind:             BroadcastKindYjsUpdate,
				Payload:          []byte(payload),
			}); err != nil {
				t.Fatalf("Publish room %d: %v", idx, err)
			}
		}

		for _, idx := range sampleRooms {
			want := fmt.Sprintf("payload-room-%03d", idx)
			select {
			case got := <-received[idx]:
				if string(got.Payload) != want || got.OriginInstanceID != "remote-node" {
					t.Fatalf("room %d payload mismatch: got=%q origin=%q want=%q", idx, string(got.Payload), got.OriginInstanceID, want)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out waiting for broadcast on room %d", idx)
			}
		}

		// Even after publishes, total Redis connections stay bounded by 1 PubSub + PoolSize (4) << 200.
		if conns := mr.CurrentConnectionCount(); conns > 5 {
			t.Fatalf("expected <=5 total Redis connections (1 PubSub + PoolSize 4), got %d", conns)
		}

		// Unsubscribe all 200 rooms -> all channels unsubscribed cleanly.
		for _, unsub := range unsubs {
			unsub()
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && len(mr.PubSubChannels(redisCollabChannelPrefix+"*")) > 0 {
			time.Sleep(10 * time.Millisecond)
		}
		if rem := len(mr.PubSubChannels(redisCollabChannelPrefix + "*")); rem != 0 {
			t.Fatalf("expected 0 subscribed Redis channels after unsubscribing all rooms, got %d", rem)
		}

		if err := b.Close(); err != nil {
			t.Fatalf("b.Close: %v", err)
		}
	}()

	runtime.GC()
	if prof := pprof.Lookup("goroutineleak"); prof != nil {
		var buf bytes.Buffer
		_ = prof.WriteTo(&buf, 2)
		if count := prof.Count(); count != 0 {
			t.Fatalf("expected 0 leaked goroutines in goroutineleak profile, got %d:\n%s", count, buf.String())
		}
	}
}

func TestRedisBroadcasterReconnectResubscribesActiveChannels(t *testing.T) {
	defer goleak.VerifyNone(t)

	mr := miniredis.RunT(t)
	defer mr.Close()

	rdb := redis.NewClient(&redis.Options{
		Addr:     mr.Addr(),
		PoolSize: 4,
	})
	defer func() { _ = rdb.Close() }()

	b := NewRedisBroadcasterWithID(rdb, "node-reconnect")
	defer func() { _ = b.Close() }()

	ctx := context.Background()
	ch1 := make(chan BroadcastMessage, 4)
	ch2 := make(chan BroadcastMessage, 4)
	resync1 := make(chan struct{}, 4)
	resync2 := make(chan struct{}, 4)

	if _, err := b.Subscribe(ctx, "site-1:rec-1", func(m BroadcastMessage) {
		if m.Kind == BroadcastKindResync {
			select {
			case resync1 <- struct{}{}:
			default:
			}
			return
		}
		ch1 <- m
	}); err != nil {
		t.Fatalf("Subscribe rec-1: %v", err)
	}
	if _, err := b.Subscribe(ctx, "site-1:rec-2", func(m BroadcastMessage) {
		if m.Kind == BroadcastKindResync {
			select {
			case resync2 <- struct{}{}:
			default:
			}
			return
		}
		ch2 <- m
	}); err != nil {
		t.Fatalf("Subscribe rec-2: %v", err)
	}

	// Simulate abrupt Redis outage + restart dropping the shared PubSub connection.
	mr.Close()
	time.Sleep(50 * time.Millisecond)
	if err := mr.Restart(); err != nil {
		t.Fatalf("mr.Restart: %v", err)
	}

	// Wait until the shared reader loop reconnects and re-subscribes both active channels.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(mr.PubSubChannels(redisCollabChannelPrefix+"*")) == 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := len(mr.PubSubChannels(redisCollabChannelPrefix + "*")); got != 2 {
		t.Fatalf("expected 2 re-subscribed channels after Redis restart, got %d", got)
	}

	select {
	case <-resync1:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for BroadcastKindResync on rec-1 after Redis restart")
	}
	select {
	case <-resync2:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for BroadcastKindResync on rec-2 after Redis restart")
	}

	if err := b.Publish(ctx, "site-1:rec-1", BroadcastMessage{OriginInstanceID: "remote", Kind: BroadcastKindYjsUpdate, Payload: []byte("after-restart-1")}); err != nil {
		t.Fatalf("Publish rec-1: %v", err)
	}
	if err := b.Publish(ctx, "site-1:rec-2", BroadcastMessage{OriginInstanceID: "remote", Kind: BroadcastKindYjsUpdate, Payload: []byte("after-restart-2")}); err != nil {
		t.Fatalf("Publish rec-2: %v", err)
	}

	select {
	case m := <-ch1:
		if string(m.Payload) != "after-restart-1" {
			t.Fatalf("rec-1 unexpected payload: %q", string(m.Payload))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for rec-1 after reconnect")
	}
	select {
	case m := <-ch2:
		if string(m.Payload) != "after-restart-2" {
			t.Fatalf("rec-2 unexpected payload: %q", string(m.Payload))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for rec-2 after reconnect")
	}
}

func TestMultiNodeAwarenessLeaveBroadcastsRemovalOnDisconnect(t *testing.T) {
	defer goleak.VerifyNone(t)

	mr := miniredis.RunT(t)
	defer mr.Close()

	clientA, err := cache.NewRedisClient("redis://" + mr.Addr() + "/0")
	if err != nil {
		t.Fatalf("NewRedisClient A: %v", err)
	}
	defer func() { _ = clientA.Close() }()

	clientB, err := cache.NewRedisClient("redis://" + mr.Addr() + "/0")
	if err != nil {
		t.Fatalf("NewRedisClient B: %v", err)
	}
	defer func() { _ = clientB.Close() }()

	bA := NewRedisBroadcasterWithID(clientA.Universal(), "node-a")
	defer func() { _ = bA.Close() }()
	bB := NewRedisBroadcasterWithID(clientB.Universal(), "node-b")
	defer func() { _ = bB.Close() }()

	hubA := NewHubWithBroadcaster(nil, bA)
	defer hubA.Close()
	hubB := NewHubWithBroadcaster(nil, bB)
	defer hubB.Close()

	meta := RoomMeta{SiteID: "site-1", EntryID: "entry-aw-leave", EntryVersion: 1, EntryStatus: "draft"}

	peerA, err := hubA.join(meta, PeerIdentity{UserID: "alice", Name: "Alice", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join peerA: %v", err)
	}
	peerB, err := hubB.join(meta, PeerIdentity{UserID: "bob", Name: "Bob", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join peerB: %v", err)
	}
	defer hubB.leave(peerB.peer)

	// Peer A advertises awareness ClientID 4242 at clock 7 -> relayed to Peer B on Hub B.
	awFrame := EncodeAwarenessFrame([]AwarenessEntry{
		{ClientID: 4242, Clock: 7, StateJSON: `{"user":{"name":"Alice"},"cursor":{"index":12}}`},
	})
	hubA.handleBinary(peerA.peer, awFrame)

	readPeerBBinary := func(label string) outboundMsg {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case msg := <-peerB.peer.send:
				if msg.msgType == websocket.TextMessage && strings.Contains(string(msg.data), `"presence.state"`) {
					continue
				}
				return msg
			case <-deadline:
				t.Fatalf("timed out waiting for %s on Hub B", label)
			}
		}
	}

	msg := readPeerBBinary("initial awareness frame")
	entries, pErr := ParseAwarenessFrame(msg.data)
	if pErr != nil || len(entries) != 1 || entries[0].ClientID != 4242 || entries[0].IsRemoval {
		t.Fatalf("expected initial awareness frame on Hub B, got entries=%+v err=%v", entries, pErr)
	}

	// Peer A (the ONLY local peer on Hub A) disconnects -> Hub A evicts room AND publishes
	// BroadcastKindAwarenessLeave so Hub B clears Alice's cursor (ClientID 4242, clock 8, null).
	hubA.leave(peerA.peer)

	msg = readPeerBBinary("BroadcastKindAwarenessLeave removal frame")
	entries, pErr = ParseAwarenessFrame(msg.data)
	if pErr != nil || len(entries) != 1 {
		t.Fatalf("expected synthesized awareness removal frame on Hub B, got entries=%+v err=%v", entries, pErr)
	}
	if entries[0].ClientID != 4242 || entries[0].Clock != 8 || !entries[0].IsRemoval || entries[0].StateJSON != "null" {
		t.Fatalf("unexpected awareness removal entry on Hub B: %+v", entries[0])
	}
}

type flakyBroadcaster struct {
	instanceID  string
	mu          sync.Mutex
	failCount   int
	subAttempts int
	handlers    map[string]func(BroadcastMessage)
}

func (f *flakyBroadcaster) InstanceID() string { return f.instanceID }

func (f *flakyBroadcaster) Publish(_ context.Context, _ string, _ BroadcastMessage) error {
	return errors.New("simulated transient publish error")
}

func (f *flakyBroadcaster) Subscribe(_ context.Context, roomID string, handler func(BroadcastMessage)) (func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subAttempts++
	if f.subAttempts <= f.failCount {
		return nil, fmt.Errorf("simulated transient subscribe error #%d", f.subAttempts)
	}
	if f.handlers == nil {
		f.handlers = make(map[string]func(BroadcastMessage))
	}
	f.handlers[roomID] = handler
	return func() {
		f.mu.Lock()
		delete(f.handlers, roomID)
		f.mu.Unlock()
	}, nil
}

func (f *flakyBroadcaster) Close() error { return nil }

func (f *flakyBroadcaster) deliver(roomID string, msg BroadcastMessage) bool {
	f.mu.Lock()
	h := f.handlers[roomID]
	f.mu.Unlock()
	if h == nil {
		return false
	}
	h(msg)
	return true
}

func TestHubSubscribeRetryRecoversAfterTransientErrorAndCancelsCleanly(t *testing.T) {
	defer goleak.VerifyNone(t)

	// Part 1: transient Subscribe failure (2 failures) recovers automatically on retry #3.
	fb := &flakyBroadcaster{instanceID: "node-flaky", failCount: 2}
	hub := NewHubWithBroadcaster(nil, fb)
	hub.subRetryInitialBackoff = 10 * time.Millisecond
	hub.subRetryMaxBackoff = 40 * time.Millisecond

	meta := RoomMeta{SiteID: "s-retry", EntryID: "e-retry", EntryVersion: 1}
	res, err := hub.join(meta, PeerIdentity{UserID: "u1", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	roomID := RoomKey("s-retry", "e-retry")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if fb.deliver(roomID, BroadcastMessage{
			OriginInstanceID: "remote-node",
			Kind:             BroadcastKindYjsUpdate,
			Payload:          WriteVarUint8Array(WriteVarUint(WriteVarUint(nil, MessageSync), SyncUpdate), []byte("recovered")),
		}) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Expect {"type":"resync"} emitted upon subscribe retry recovery, followed by the recovered Yjs payload!
	gotResync := false
	gotRecovered := false
	retryDeadline := time.After(2 * time.Second)
	for !gotRecovered || !gotResync {
		select {
		case msg := <-res.peer.send:
			if msg.msgType == websocket.TextMessage && strings.Contains(string(msg.data), `"resync"`) {
				gotResync = true
				continue
			}
			if bytes.Contains(msg.data, []byte("recovered")) {
				gotRecovered = true
				continue
			}
			t.Fatalf("expected resync or recovered Yjs payload, got %q", string(msg.data))
		case <-retryDeadline:
			t.Fatal("timed out waiting for broadcast after subscribe retry recovery")
		}
	}
	if !gotResync {
		t.Fatal("expected resync control frame upon subscribe retry recovery")
	}

	hub.leave(res.peer)
	hub.Close()

	// Part 2: persistent Subscribe failure cancels cleanly on room leave and Hub.Close with zero leaked goroutines.
	fbFail := &flakyBroadcaster{instanceID: "node-fail", failCount: 100000}
	hub2 := NewHubWithBroadcaster(nil, fbFail)
	hub2.subRetryInitialBackoff = 15 * time.Millisecond
	hub2.subRetryMaxBackoff = 30 * time.Millisecond

	res2, err := hub2.join(meta, PeerIdentity{UserID: "u2", CanEdit: true}, nil)
	if err != nil {
		t.Fatalf("join hub2: %v", err)
	}
	// Let retry loop run at least once.
	time.Sleep(35 * time.Millisecond)
	hub2.leave(res2.peer)

	// Also test cancellation directly via hub.Close() while another room is retrying.
	if _, err := hub2.join(RoomMeta{SiteID: "s-retry", EntryID: "e-close"}, PeerIdentity{UserID: "u3", CanEdit: true}, nil); err != nil {
		t.Fatalf("join hub2 second room: %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	hub2.Close()
}
