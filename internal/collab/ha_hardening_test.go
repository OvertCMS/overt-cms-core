package collab

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"
)

// blackholeProxy simulates a NAT/LB idle drop: once blackholeExistingConnections is called,
// existing TCP sockets silently discard all traffic without sending FIN or RST (a true
// half-open TCP connection), while newly dialed connections work normally.
type blackholeProxy struct {
	ln     net.Listener
	target string
	mu     sync.Mutex
	conns  []*proxyLink
	wg     sync.WaitGroup
}

type proxyLink struct {
	client    net.Conn
	server    net.Conn
	blackhole atomic.Bool
	stopCh    chan struct{}
	once      sync.Once
}

func (l *proxyLink) close() {
	l.once.Do(func() {
		close(l.stopCh)
		_ = l.client.Close()
		_ = l.server.Close()
	})
}

func newBlackholeProxy(t *testing.T, target string) *blackholeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	p := &blackholeProxy{ln: ln, target: target}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			link := &proxyLink{client: c, server: s, stopCh: make(chan struct{})}
			p.mu.Lock()
			p.conns = append(p.conns, link)
			p.mu.Unlock()
			p.wg.Add(2)
			go p.pipe(link, c, s)
			go p.pipe(link, s, c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		p.mu.Lock()
		for _, l := range p.conns {
			l.close()
		}
		p.mu.Unlock()
		p.wg.Wait()
	})
	return p
}

func (p *blackholeProxy) pipe(link *proxyLink, src, dst net.Conn) {
	defer p.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if link.blackhole.Load() {
				continue
			}
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				link.close()
				return
			}
		}
		if err != nil {
			if link.blackhole.Load() {
				<-link.stopCh
				return
			}
			link.close()
			return
		}
	}
}

func (p *blackholeProxy) blackholeExistingConnections() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, l := range p.conns {
		l.blackhole.Store(true)
	}
}

// TestRedisBroadcasterRecoversFromHalfOpenTCPConnection verifies Finding #9:
// When a NAT/LB silently drops the shared Pub/Sub TCP connection (half-open, no FIN/RST),
// PING health checks detect the dead socket, force a Pub/Sub reconnect, emit BroadcastKindResync,
// resume message delivery, and allow new room subscriptions to succeed.
func TestRedisBroadcasterRecoversFromHalfOpenTCPConnection(t *testing.T) {
	mr := miniredis.RunT(t)
	proxy := newBlackholeProxy(t, mr.Addr())

	subClient := redis.NewClient(&redis.Options{
		Addr:         proxy.ln.Addr().String(),
		DialTimeout:  2 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	defer func() { _ = subClient.Close() }()

	pubClient := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = pubClient.Close() }()

	subB := NewRedisBroadcasterWithID(subClient, "node-sub")
	subB.SetHealthCheckInterval(120 * time.Millisecond)
	defer func() { _ = subB.Close() }()

	pubB := NewRedisBroadcasterWithID(pubClient, "node-pub")
	defer func() { _ = pubB.Close() }()

	ctx := context.Background()
	resyncCh := make(chan struct{}, 8)
	msgCh := make(chan string, 8)
	unsub, err := subB.Subscribe(ctx, "site1:entry1", func(bm BroadcastMessage) {
		switch bm.Kind {
		case BroadcastKindResync:
			select {
			case resyncCh <- struct{}{}:
			default:
			}
		case BroadcastKindYjsUpdate:
			select {
			case msgCh <- string(bm.Payload):
			default:
			}
		}
	})
	if err != nil {
		t.Fatalf("initial subscribe: %v", err)
	}
	defer unsub()

	if err := pubB.Publish(ctx, "site1:entry1", BroadcastMessage{
		Kind:    BroadcastKindYjsUpdate,
		Payload: []byte("before-drop"),
	}); err != nil {
		t.Fatalf("publish before drop: %v", err)
	}
	select {
	case got := <-msgCh:
		if got != "before-drop" {
			t.Fatalf("expected before-drop, got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for baseline message")
	}

	// Simulate NAT/LB silent half-open TCP drop on the existing Pub/Sub socket!
	proxy.blackholeExistingConnections()

	select {
	case <-resyncCh:
	case <-time.After(5 * time.Second):
		t.Fatal("RedisBroadcaster did not detect half-open Pub/Sub socket and emit resync")
	}

	deadline := time.Now().Add(3 * time.Second)
	delivered := false
	for time.Now().Before(deadline) && !delivered {
		_ = pubB.Publish(ctx, "site1:entry1", BroadcastMessage{
			Kind:    BroadcastKindYjsUpdate,
			Payload: []byte("after-recovery"),
		})
		select {
		case got := <-msgCh:
			if got == "after-recovery" {
				delivered = true
			}
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !delivered {
		t.Fatal("original room did not receive messages after half-open Pub/Sub recovery")
	}

	subCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	unsub2, err := subB.Subscribe(subCtx, "site1:entry2", func(BroadcastMessage) {})
	if err != nil {
		t.Fatalf("new room Subscribe failed after half-open recovery: %v", err)
	}
	unsub2()
}

type haFlakyBroadcaster struct {
	id         string
	failPub    atomic.Bool
	failSubCnt atomic.Int32
	mu         sync.Mutex
	handlers   map[string]func(BroadcastMessage)
}

func (f *haFlakyBroadcaster) InstanceID() string { return f.id }
func (f *haFlakyBroadcaster) Publish(_ context.Context, _ string, _ BroadcastMessage) error {
	if f.failPub.Load() {
		return errors.New("simulated publish outage")
	}
	return nil
}
func (f *haFlakyBroadcaster) Subscribe(_ context.Context, roomID string, h func(BroadcastMessage)) (func(), error) {
	if f.failSubCnt.Add(-1) >= 0 {
		return nil, errors.New("simulated subscribe outage")
	}
	f.mu.Lock()
	if f.handlers == nil {
		f.handlers = make(map[string]func(BroadcastMessage))
	}
	f.handlers[roomID] = h
	f.mu.Unlock()
	return func() {}, nil
}
func (f *haFlakyBroadcaster) Close() error { return nil }

func makeTestWSServer(t *testing.T, h *Hub) *httptest.Server {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	meta := RoomMeta{SiteID: "s1", EntryID: "e1", EntryVersion: 1, EntryETag: "v1", EntryStatus: "draft"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		uid := r.URL.Query().Get("uid")
		canEdit := r.URL.Query().Get("edit") != "0"
		_ = h.ServeConn(conn, meta, PeerIdentity{
			UserID: uid, SessionID: "sess-" + uid, Name: uid, Email: uid + "@example.com", Role: "editor", CanEdit: canEdit,
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func dialTestWS(t *testing.T, srv *httptest.Server, rawQuery string) *websocket.Conn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "?" + rawQuery
	c, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws (%s): %v", rawQuery, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func drainWelcomeAndPresence(t *testing.T, c *websocket.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i := 0; i < 2; i++ {
		if _, _, err := c.ReadMessage(); err != nil {
			t.Fatalf("drain initial msg %d: %v", i, err)
		}
	}
	_ = c.SetReadDeadline(time.Time{})
}

// TestCollabMultiNodePresenceAndResyncOnFailures verifies Finding #10:
//  1. Two Hub instances connected via Redis share live Presence() across nodes.
//  2. Failed Publish or delayed Subscribe retry sends {"type":"resync"} to local peers.
func TestCollabMultiNodePresenceAndResyncOnFailures(t *testing.T) {
	mr := miniredis.RunT(t)
	rc1 := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rc1.Close() }()
	rc2 := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rc2.Close() }()

	b1 := NewRedisBroadcasterWithID(rc1, "node-1")
	defer func() { _ = b1.Close() }()
	b2 := NewRedisBroadcasterWithID(rc2, "node-2")
	defer func() { _ = b2.Close() }()

	hub1 := NewHubWithBroadcaster(nil, b1)
	defer hub1.Close()
	hub2 := NewHubWithBroadcaster(nil, b2)
	defer hub2.Close()

	srv1 := makeTestWSServer(t, hub1)
	srv2 := makeTestWSServer(t, hub2)

	c1 := dialTestWS(t, srv1, "uid=alice&edit=1")
	drainWelcomeAndPresence(t, c1)
	c2 := dialTestWS(t, srv2, "uid=bob&edit=1")
	drainWelcomeAndPresence(t, c2)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		p1 := hub1.Presence("s1", "e1")
		p2 := hub2.Presence("s1", "e1")
		if len(p1) == 2 && len(p2) == 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := hub1.Presence("s1", "e1"); len(got) != 2 {
		t.Fatalf("expected hub1 Presence to have 2 multi-node editors, got %+v", got)
	}
	if got := hub2.Presence("s1", "e1"); len(got) != 2 {
		t.Fatalf("expected hub2 Presence to have 2 multi-node editors, got %+v", got)
	}

	// Part 2: Resync emitted on initial subscribe retry recovery AND on failed Publish.
	flaky := &haFlakyBroadcaster{id: "node-flaky"}
	flaky.failSubCnt.Store(1)
	hubFlaky := NewHubWithBroadcaster(nil, flaky)
	hubFlaky.subRetryInitialBackoff = 30 * time.Millisecond
	hubFlaky.subRetryMaxBackoff = 100 * time.Millisecond
	defer hubFlaky.Close()
	srvFlaky := makeTestWSServer(t, hubFlaky)
	cf := dialTestWS(t, srvFlaky, "uid=carol&edit=1")
	drainWelcomeAndPresence(t, cf)

	expectResync := func(label string) {
		t.Helper()
		_ = cf.SetReadDeadline(time.Now().Add(2 * time.Second))
		defer func() { _ = cf.SetReadDeadline(time.Time{}) }()
		for {
			mt, data, err := cf.ReadMessage()
			if err != nil {
				t.Fatalf("%s: expected resync frame, read err: %v", label, err)
			}
			if mt != websocket.TextMessage {
				continue
			}
			var m struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(data, &m) == nil && m.Type == "resync" {
				return
			}
		}
	}
	expectResync("subscribe-retry-recovery")

	flaky.failPub.Store(true)
	syncUpdate := []byte{0x00, 0x02, 0x01, 0xaa}
	if err := cf.WriteMessage(websocket.BinaryMessage, syncUpdate); err != nil {
		t.Fatalf("write sync update: %v", err)
	}
	expectResync("failed-publish")
}

// TestCollabViewerSyncStep1DoesNotEvictSettledPeers verifies Finding #11:
// A read-only viewer spamming SyncStep1 across multiple tabs is capped per UserID,
// and editors' SyncStep2 replies are relayed ONLY to peers awaiting SyncStep2 —
// evicting 0 of 7 settled editor peers.
func TestCollabViewerSyncStep1DoesNotEvictSettledPeers(t *testing.T) {
	var clockMu sync.Mutex
	curNow := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	hub := NewHubWithClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	})
	defer hub.Close()

	srv := makeTestWSServer(t, hub)

	const numEditors = 7
	editors := make([]*websocket.Conn, numEditors)
	for i := 0; i < numEditors; i++ {
		c := dialTestWS(t, srv, "uid=editor-"+string(rune('a'+i))+"&edit=1")
		drainWelcomeAndPresence(t, c)
		editors[i] = c
	}

	// Advance clock past initial syncStep2AwaitWindow (15s) so all 7 editors are settled!
	clockMu.Lock()
	curNow = curNow.Add(30 * time.Second)
	clockMu.Unlock()

	viewerTabs := make([]*websocket.Conn, 3)
	for i := 0; i < 3; i++ {
		c := dialTestWS(t, srv, "uid=viewer-spam&edit=0")
		drainWelcomeAndPresence(t, c)
		viewerTabs[i] = c
	}

	syncStep1 := []byte{0x00, 0x00, 0x01, 0x00}
	for i := 0; i < 20; i++ {
		_ = viewerTabs[i%len(viewerTabs)].WriteMessage(websocket.BinaryMessage, syncStep1)
	}

	// Count SyncStep1 frames delivered to editor 0 by sending a ping sentinel after the burst:
	// FIFO order guarantees every relayed SyncStep1 arrives before the pong (without tripping
	// gorilla/websocket's permanent read-timeout error state).
	time.Sleep(80 * time.Millisecond)
	if err := editors[0].WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatalf("editor 0 ping: %v", err)
	}
	step1Seen := 0
	_ = editors[0].SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		mt, data, err := editors[0].ReadMessage()
		if err != nil {
			t.Fatalf("editor 0 read before pong: %v", err)
		}
		if mt == websocket.BinaryMessage && len(data) >= 2 && data[0] == 0x00 && data[1] == 0x00 {
			step1Seen++
			continue
		}
		if mt == websocket.TextMessage && strings.Contains(string(data), `"pong"`) {
			break
		}
	}
	_ = editors[0].SetReadDeadline(time.Time{})
	if step1Seen == 0 || step1Seen > int(SyncStep1Burst) {
		t.Fatalf("expected per-UserID SyncStep1 cap in [1..%d], editor 0 saw %d", int(SyncStep1Burst), step1Seen)
	}

	bigStep2 := make([]byte, 64*1024)
	bigStep2[0] = 0x00
	bigStep2[1] = 0x01
	bigStep2[2] = 0x05
	for _, ed := range editors {
		for k := 0; k < 10; k++ {
			if err := ed.WriteMessage(websocket.BinaryMessage, bigStep2); err != nil {
				t.Fatalf("editor write SyncStep2: %v", err)
			}
		}
	}

	time.Sleep(150 * time.Millisecond)
	for i, ed := range editors {
		if err := ed.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
			t.Fatalf("settled editor %d write ping failed (evicted!): %v", i, err)
		}
		_ = ed.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			mt, data, err := ed.ReadMessage()
			if err != nil {
				if errors.Is(err, io.EOF) || websocket.IsUnexpectedCloseError(err) {
					t.Fatalf("settled editor %d was EVICTED by SyncStep2 amplification: %v", i, err)
				}
				t.Fatalf("settled editor %d did not receive pong: %v", i, err)
			}
			if mt == websocket.BinaryMessage && len(data) >= 2 && data[0] == 0x00 && data[1] == 0x01 {
				t.Fatalf("settled editor %d received unsolicited SyncStep2 frame!", i)
			}
			if mt == websocket.TextMessage && strings.Contains(string(data), `"pong"`) {
				break
			}
		}
		_ = ed.SetReadDeadline(time.Time{})
	}
}
