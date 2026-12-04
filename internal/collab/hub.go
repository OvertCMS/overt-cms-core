package collab

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

const (
	// DefaultMaxPeersPerRoom caps concurrent WebSocket peers per entry room.
	DefaultMaxPeersPerRoom = 64
	// DefaultMaxRooms caps concurrent active collaboration rooms per Hub instance.
	DefaultMaxRooms = 1024
	// DefaultMaxPeersPerUser caps concurrent WebSocket peers per user across all rooms on a Hub.
	DefaultMaxPeersPerUser = 16
	// DefaultMaxTotalBufferedBytes caps total cached Yjs update bytes across all rooms on a Hub (64 MiB).
	DefaultMaxTotalBufferedBytes = 64 << 20
	// MaxBufferedUpdates caps the number of in-memory Yjs update frames cached per room.
	MaxBufferedUpdates = 512
	// MaxBufferedUpdateBytes caps total cached Yjs update bytes per room (4 MiB).
	MaxBufferedUpdateBytes = 4 << 20
	// SendBufferSize is the non-blocking per-peer outbound channel depth once active.
	SendBufferSize = 256
	// MaxOutboundMessages caps total queued outbound frames (send channel + overflow) per peer.
	MaxOutboundMessages = 1024
	// MaxOutboundBytes caps total queued outbound bytes per peer (4 MiB).
	MaxOutboundBytes = 4 << 20
	// MaxHydrationBacklog caps live frames queued for a peer while writePump drains initial catch-up.
	MaxHydrationBacklog = 1024
	// MaxAwarenessClientsPerPeer caps distinct Yjs awareness client IDs tracked per peer connection.
	MaxAwarenessClientsPerPeer = 16

	// SyncStep1RatePerSec caps sustained inbound Yjs SyncStep1 frames per user/peer.
	SyncStep1RatePerSec = 1.0
	// SyncStep1Burst caps burst inbound Yjs SyncStep1 frames per user/peer.
	SyncStep1Burst = 5.0
	// syncStep2AwaitWindow bounds how long a peer receives targeted SyncStep2 replies
	// after joining or issuing a SyncStep1 request.
	syncStep2AwaitWindow = 15 * time.Second
	// PresenceUpdateRatePerSec caps sustained inbound presence.update frames per peer.
	PresenceUpdateRatePerSec = 5.0
	// PresenceUpdateBurst caps burst inbound presence.update frames per peer.
	PresenceUpdateBurst = 15.0

	defaultSubRetryInitialBackoff        = 100 * time.Millisecond
	defaultSubRetryMaxBackoff            = 5 * time.Second
	defaultResyncCooldown                = 2 * time.Second
	defaultRemotePresenceTTL             = 150 * time.Second
	defaultRemotePresenceRefreshInterval = 30 * time.Second
)

var (
	// ErrRoomFull is returned when a room already has DefaultMaxPeersPerRoom connected peers.
	ErrRoomFull = errors.New("collab: room peer capacity reached")
	// ErrMaxRoomsReached is returned when a Hub already has DefaultMaxRooms active rooms.
	ErrMaxRoomsReached = errors.New("collab: hub room capacity reached")
	// ErrUserPeerLimitReached is returned when a user already has DefaultMaxPeersPerUser active peers on a Hub.
	ErrUserPeerLimitReached = errors.New("collab: user peer capacity reached")
	// ErrHubClosed is returned when attempting to join a closing or closed Hub.
	ErrHubClosed = errors.New("collab: hub is closed")
)

type hubState uint8

const (
	hubActive hubState = iota
	hubClosing
	hubClosed
)

type roomState uint8

const (
	roomActive roomState = iota
	roomClosed
)

type peerState uint8

const (
	peerJoining peerState = iota
	peerHydrating
	peerActive
	peerClosing
	peerClosed
)

type outboundMsg struct {
	msgType int // websocket.TextMessage or websocket.BinaryMessage
	data    []byte
}

type tokenBucket struct {
	tokens   float64
	capacity float64
	rate     float64 // tokens per second
	last     time.Time
}

func newTokenBucket(rate, capacity float64, now time.Time) tokenBucket {
	return tokenBucket{
		tokens:   capacity,
		capacity: capacity,
		rate:     rate,
		last:     now,
	}
}

func (tb *tokenBucket) allow(now time.Time) bool {
	if tb.capacity <= 0 {
		return true
	}
	elapsed := now.Sub(tb.last)
	if elapsed < 0 {
		// Re-anchor on backward clock steps (e.g. non-monotonic test clocks) so the bucket never wedges.
		tb.last = now
	} else if elapsed > 0 {
		tb.tokens += elapsed.Seconds() * tb.rate
		if tb.tokens > tb.capacity {
			tb.tokens = tb.capacity
		}
		tb.last = now
	}
	if tb.tokens < 1.0 {
		return false
	}
	tb.tokens -= 1.0
	return true
}

// Peer represents a single WebSocket tab connected to a collaboration room.
// Explicit lifecycle under Peer.mu: peerJoining -> peerHydrating -> peerActive -> peerClosing -> peerClosed.
// Lock hierarchy: Hub.mu -> room.mu -> Peer.mu.
type Peer struct {
	id                     string
	roomID                 string
	identity               PeerIdentity
	color                  string
	connectedAt            time.Time
	lastSeenAt             time.Time
	activeField            string
	fieldSeq               uint64
	awaitingSyncStep2Until time.Time
	awarenessStates        map[uint64]AwarenessEntry // awarenessClientID -> latest canonical AwarenessEntry

	conn             *websocket.Conn
	send             chan outboundMsg
	notify           chan struct{}
	mu               sync.Mutex
	state            peerState
	hydrateBuf       []outboundMsg
	hydrateBytes     int
	overflow         []outboundMsg
	overflowBytes    int
	sendBytes        int
	syncStep1Limiter tokenBucket
	presenceLimiter  tokenBucket
	closeOnce        sync.Once
	closed           chan struct{}
}

func newPeer(roomID string, identity PeerIdentity, now time.Time, conn *websocket.Conn) *Peer {
	utcNow := now.UTC()
	return &Peer{
		id:                     uuid.NewString(),
		roomID:                 roomID,
		identity:               identity,
		color:                  ColorForUser(identity.UserID),
		connectedAt:            utcNow,
		lastSeenAt:             utcNow,
		awaitingSyncStep2Until: now.Add(syncStep2AwaitWindow),
		awarenessStates:        make(map[uint64]AwarenessEntry),
		conn:                   conn,
		send:                   make(chan outboundMsg, SendBufferSize),
		notify:                 make(chan struct{}, 1),
		state:                  peerJoining,
		syncStep1Limiter:       newTokenBucket(SyncStep1RatePerSec, SyncStep1Burst, now),
		presenceLimiter:        newTokenBucket(PresenceUpdateRatePerSec, PresenceUpdateBurst, now),
		closed:                 make(chan struct{}),
	}
}

// ID returns the unique connection identifier for this peer tab.
func (p *Peer) ID() string { return p.id }

// RoomID returns the room key this peer belongs to.
func (p *Peer) RoomID() string { return p.roomID }

// Identity returns the verified PeerIdentity of this peer.
func (p *Peer) Identity() PeerIdentity { return p.identity }

func (p *Peer) allowSyncStep1(now time.Time) bool {
	p.mu.Lock()
	allowed := p.syncStep1Limiter.allow(now)
	p.mu.Unlock()
	return allowed
}

func (p *Peer) allowPresenceUpdate(now time.Time) bool {
	p.mu.Lock()
	allowed := p.presenceLimiter.allow(now)
	p.mu.Unlock()
	return allowed
}

func (p *Peer) isClosing() bool {
	p.mu.Lock()
	closing := p.state >= peerClosing
	p.mu.Unlock()
	return closing
}

func (p *Peer) setState(next peerState) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state >= peerClosing && next < peerClosing {
		return false
	}
	p.state = next
	return true
}

// markClosing transitions the peer into peerClosing without performing blocking socket I/O.
func (p *Peer) markClosing() {
	p.mu.Lock()
	if p.state < peerClosing {
		p.state = peerClosing
		p.hydrateBuf = nil
		p.hydrateBytes = 0
		p.overflow = nil
		p.overflowBytes = 0
		p.sendBytes = 0
	}
	p.mu.Unlock()
	p.closeOnce.Do(func() {
		close(p.closed)
	})
}

// Close terminates the peer's outbound loop and underlying WebSocket connection idempotently.
func (p *Peer) Close() {
	p.markClosing()
	if p.conn != nil {
		_ = p.conn.Close()
	}
	p.mu.Lock()
	p.state = peerClosed
	p.mu.Unlock()
}

// popHydrationBatch pops all queued live messages accumulated during peerHydrating.
// When the backlog is empty, it atomically transitions peerHydrating -> peerActive
// so subsequent enqueues route directly to p.send in strict FIFO order.
func (p *Peer) popHydrationBatch() ([]outboundMsg, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state >= peerClosing {
		return nil, false
	}
	if len(p.hydrateBuf) == 0 {
		if p.state == peerHydrating || p.state == peerJoining {
			p.state = peerActive
		}
		return nil, true
	}
	batch := p.hydrateBuf
	p.hydrateBuf = nil
	p.hydrateBytes = 0
	return batch, true
}

func (p *Peer) refillSendFromOverflowLocked() {
	if p.state >= peerClosing || len(p.overflow) == 0 {
		return
	}
	moved := 0
	for moved < len(p.overflow) {
		msg := p.overflow[moved]
		select {
		case p.send <- msg:
			p.sendBytes += len(msg.data)
			p.overflowBytes -= len(msg.data)
			moved++
		default:
			goto done
		}
	}
done:
	if moved > 0 {
		remaining := copy(p.overflow, p.overflow[moved:])
		clear(p.overflow[remaining:])
		p.overflow = p.overflow[:remaining]
		if len(p.overflow) == 0 && cap(p.overflow) > SendBufferSize {
			p.overflow = nil
		}
	}
}

func (p *Peer) onSendDequeued(n int) {
	p.mu.Lock()
	p.sendBytes -= n
	if p.sendBytes < 0 {
		p.sendBytes = 0
	}
	p.refillSendFromOverflowLocked()
	p.mu.Unlock()
}

func (p *Peer) refillSendFromOverflow() {
	p.mu.Lock()
	p.refillSendFromOverflowLocked()
	p.mu.Unlock()
}

// enqueue delivers a message without blocking the caller.
// While peerHydrating, live frames buffer into p.hydrateBuf (bounded by MaxHydrationBacklog and MaxOutboundBytes)
// so newly joining peers are not prematurely evicted while writePump drains initial catch-up.
// Once peerActive, bursts spill from p.send into a strict-FIFO bounded overflow queue drained by writePump,
// disconnecting only genuinely stalled slow consumers that exceed MaxOutboundMessages or MaxOutboundBytes.
func (p *Peer) enqueue(msg outboundMsg) bool {
	p.mu.Lock()
	if p.state >= peerClosing {
		p.mu.Unlock()
		return false
	}
	msgBytes := len(msg.data)
	if p.state == peerHydrating {
		if len(p.hydrateBuf) >= MaxHydrationBacklog || p.hydrateBytes+msgBytes > MaxOutboundBytes {
			p.mu.Unlock()
			p.Close()
			return false
		}
		p.hydrateBuf = append(p.hydrateBuf, msg)
		p.hydrateBytes += msgBytes
		p.mu.Unlock()
		return true
	}
	if len(p.send) == 0 && p.sendBytes > 0 {
		p.sendBytes = 0
	}
	if len(p.send)+len(p.overflow) >= MaxOutboundMessages || p.sendBytes+p.overflowBytes+msgBytes > MaxOutboundBytes {
		p.mu.Unlock()
		p.Close()
		return false
	}
	if len(p.overflow) == 0 {
		select {
		case p.send <- msg:
			p.sendBytes += msgBytes
			p.mu.Unlock()
			return true
		case <-p.closed:
			p.mu.Unlock()
			return false
		default:
			// p.send is full; spill into bounded overflow queue preserving strict FIFO.
		}
	}
	p.overflow = append(p.overflow, msg)
	p.overflowBytes += msgBytes
	select {
	case p.notify <- struct{}{}:
	default:
	}
	p.mu.Unlock()
	return true
}

type remotePresenceEntry struct {
	editors   []EditorPresence
	updatedAt time.Time
}

type room struct {
	id                         string
	hub                        *Hub
	mu                         sync.Mutex
	state                      roomState
	entryVersion               int
	peers                      map[string]*Peer
	awarenessOwner             map[uint64]string // awarenessClientID -> peer.id
	userSyncStep1Limiters      map[string]*tokenBucket
	remotePresence             map[string]remotePresenceEntry // originInstanceID -> remote node's local presence snapshot + freshness
	lastPresenceBroadcastAt    time.Time
	lastPublishFailResyncAt    time.Time
	lastReconnectResyncAt      time.Time
	lastRemoteRecoveryResyncAt time.Time
	resyncTimers               [3]*time.Timer
	resyncTimerGen             [3]uint64
	needsRemoteResync          bool
	resyncInFlight             bool
	resyncPending              bool
	updates                    [][]byte
	updatesBytes               int
	fieldSeq                   uint64

	// subMu serializes Broadcaster subscribe/unsubscribe and retry loop for this room.
	// Lock hierarchy: room.subMu -> Hub.mu -> room.mu -> Peer.mu.
	subMu       sync.Mutex
	subscribed  bool
	unsubscribe func()
	retryCancel context.CancelFunc
	retryDone   chan struct{}
}

func newRoom(id string) *room {
	return newRoomForHub(id, nil)
}

func newRoomForHub(id string, h *Hub) *room {
	return &room{
		id:                    id,
		hub:                   h,
		state:                 roomActive,
		peers:                 make(map[string]*Peer),
		awarenessOwner:        make(map[uint64]string),
		userSyncStep1Limiters: make(map[string]*tokenBucket),
		remotePresence:        make(map[string]remotePresenceEntry),
	}
}

func (rm *room) allowUserSyncStep1Locked(userID string, now time.Time) bool {
	if userID == "" {
		return true
	}
	if rm.userSyncStep1Limiters == nil {
		rm.userSyncStep1Limiters = make(map[string]*tokenBucket)
	}
	tb, ok := rm.userSyncStep1Limiters[userID]
	if !ok {
		b := newTokenBucket(SyncStep1RatePerSec, SyncStep1Burst, now)
		tb = &b
		rm.userSyncStep1Limiters[userID] = tb
	}
	return tb.allow(now)
}

func (rm *room) cleanupUserSyncStep1LimiterLocked(userID string) {
	if userID == "" || len(rm.userSyncStep1Limiters) == 0 {
		return
	}
	for _, p := range rm.peers {
		if p.identity.UserID == userID {
			return
		}
	}
	delete(rm.userSyncStep1Limiters, userID)
}

func (rm *room) clearUpdatesLocked() {
	if rm.updatesBytes > 0 && rm.hub != nil {
		rm.hub.releaseBufferedBytes(int64(rm.updatesBytes))
	}
	rm.updates = nil
	rm.updatesBytes = 0
}

func (rm *room) dropOldestUpdatesLocked(drop int) {
	if drop <= 0 {
		return
	}
	if drop > len(rm.updates) {
		drop = len(rm.updates)
	}
	freed := 0
	for i := 0; i < drop; i++ {
		freed += len(rm.updates[i])
	}
	rm.updatesBytes -= freed
	if rm.updatesBytes < 0 {
		rm.updatesBytes = 0
	}
	if freed > 0 && rm.hub != nil {
		rm.hub.releaseBufferedBytes(int64(freed))
	}
	n := copy(rm.updates, rm.updates[drop:])
	clear(rm.updates[n:])
	rm.updates = rm.updates[:n]
}

func (rm *room) appendUpdateLocked(frame []byte) {
	frameLen := len(frame)
	if frameLen == 0 || frameLen > MaxBufferedUpdateBytes {
		return
	}
	if rm.hub != nil && rm.hub.maxTotalBufferedBytes > 0 && int64(frameLen) > rm.hub.maxTotalBufferedBytes {
		return
	}

	// Pre-evict oldest frames to satisfy per-room count and byte caps before reserving global budget.
	drop := 0
	simBytes := rm.updatesBytes
	for drop < len(rm.updates) && (len(rm.updates)-drop >= MaxBufferedUpdates || simBytes+frameLen > MaxBufferedUpdateBytes) {
		simBytes -= len(rm.updates[drop])
		drop++
	}
	if drop > 0 {
		rm.dropOldestUpdatesLocked(drop)
	}

	if rm.hub != nil && rm.hub.maxTotalBufferedBytes > 0 {
		if !rm.hub.tryReserveBufferedBytes(int64(frameLen)) {
			needed := rm.hub.totalBufferedBytes.Load() + int64(frameLen) - rm.hub.maxTotalBufferedBytes
			if needed > 0 && int64(rm.updatesBytes) >= needed {
				evictDrop := 0
				var freed int64
				for evictDrop < len(rm.updates) && freed < needed {
					freed += int64(len(rm.updates[evictDrop]))
					evictDrop++
				}
				if evictDrop > 0 {
					rm.dropOldestUpdatesLocked(evictDrop)
				}
			}
			if !rm.hub.tryReserveBufferedBytes(int64(frameLen)) {
				// Global buffered update budget exhausted across rooms; skip buffering this frame.
				return
			}
		}
	}

	cp := make([]byte, frameLen)
	copy(cp, frame)
	rm.updates = append(rm.updates, cp)
	rm.updatesBytes += frameLen

	if cap(rm.updates) > 2*MaxBufferedUpdates {
		compacted := make([][]byte, len(rm.updates))
		copy(compacted, rm.updates)
		rm.updates = compacted
	}
}

func (rm *room) otherPeersLocked(excludeID string) []*Peer {
	out := make([]*Peer, 0, len(rm.peers))
	for id, p := range rm.peers {
		if id == excludeID {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (rm *room) otherEditablePeersLocked(excludeID string) []*Peer {
	out := make([]*Peer, 0, len(rm.peers))
	for id, p := range rm.peers {
		if id == excludeID || !p.identity.CanEdit {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (rm *room) allPeersLocked() []*Peer {
	out := make([]*Peer, 0, len(rm.peers))
	for _, p := range rm.peers {
		out = append(out, p)
	}
	return out
}

// collectAwarenessFramesLocked coalesces all active awareness entries across peers
// (excluding excludeID) into minimal canonical y-websocket MessageAwareness frames
// (at most maxAwarenessEntries per frame).
func (rm *room) collectAwarenessFramesLocked(excludeID string) [][]byte {
	var all []AwarenessEntry
	for id, p := range rm.peers {
		if id == excludeID || len(p.awarenessStates) == 0 {
			continue
		}
		for _, entry := range p.awarenessStates {
			all = append(all, entry)
		}
	}
	if len(all) == 0 {
		return nil
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].ClientID < all[j].ClientID
	})
	var frames [][]byte
	for start := 0; start < len(all); start += maxAwarenessEntries {
		end := start + maxAwarenessEntries
		if end > len(all) {
			end = len(all)
		}
		frames = append(frames, EncodeAwarenessFrame(all[start:end]))
	}
	return frames
}

func (rm *room) localPresenceLocked() []EditorPresence {
	type agg struct {
		presence EditorPresence
		fieldSeq uint64
	}
	byUser := make(map[string]*agg, len(rm.peers))
	for _, p := range rm.peers {
		a, ok := byUser[p.identity.UserID]
		if !ok {
			byUser[p.identity.UserID] = &agg{
				presence: EditorPresence{
					UserID:        p.identity.UserID,
					Name:          p.identity.Name,
					Email:         p.identity.Email,
					Role:          p.identity.Role,
					AvatarAssetID: p.identity.AvatarAssetID,
					Color:         p.color,
					CanEdit:       p.identity.CanEdit,
					ActiveField:   p.activeField,
					Tabs:          1,
					ConnectedAt:   p.connectedAt,
					LastSeenAt:    p.lastSeenAt,
				},
				fieldSeq: p.fieldSeq,
			}
			continue
		}
		a.presence.Tabs++
		if p.identity.CanEdit {
			a.presence.CanEdit = true
		}
		if p.connectedAt.Before(a.presence.ConnectedAt) {
			a.presence.ConnectedAt = p.connectedAt
		}
		if p.lastSeenAt.After(a.presence.LastSeenAt) {
			a.presence.LastSeenAt = p.lastSeenAt
		}
		if p.fieldSeq > a.fieldSeq {
			a.presence.ActiveField = p.activeField
			a.fieldSeq = p.fieldSeq
		}
	}

	editors := make([]EditorPresence, 0, len(byUser))
	for _, a := range byUser {
		editors = append(editors, a.presence)
	}
	sort.Slice(editors, func(i, j int) bool {
		if !editors[i].ConnectedAt.Equal(editors[j].ConnectedAt) {
			return editors[i].ConnectedAt.Before(editors[j].ConnectedAt)
		}
		return editors[i].UserID < editors[j].UserID
	})
	return editors
}

func (rm *room) stopResyncTimersLocked() {
	for i, t := range rm.resyncTimers {
		rm.resyncTimerGen[i]++
		if t != nil {
			t.Stop()
			rm.resyncTimers[i] = nil
		}
	}
}

func (rm *room) pruneExpiredRemotePresenceLocked(now time.Time) bool {
	if len(rm.remotePresence) == 0 {
		return false
	}
	ttl := defaultRemotePresenceTTL
	if rm.hub != nil && rm.hub.remotePresenceTTL > 0 {
		ttl = rm.hub.remotePresenceTTL
	}
	pruned := false
	for originID, entry := range rm.remotePresence {
		if !entry.updatedAt.IsZero() && now.Sub(entry.updatedAt) > ttl {
			delete(rm.remotePresence, originID)
			pruned = true
		}
	}
	return pruned
}

func (rm *room) presenceLocked() []EditorPresence {
	now := time.Now()
	if rm.hub != nil {
		now = rm.hub.monotonicNow()
	}
	rm.pruneExpiredRemotePresenceLocked(now)

	local := rm.localPresenceLocked()
	if len(rm.remotePresence) == 0 {
		return local
	}
	byUser := make(map[string]EditorPresence, len(local))
	for _, ed := range local {
		byUser[ed.UserID] = ed
	}
	for _, entry := range rm.remotePresence {
		for _, r := range entry.editors {
			cur, exists := byUser[r.UserID]
			if !exists {
				byUser[r.UserID] = r
				continue
			}
			cur.Tabs += r.Tabs
			if r.CanEdit {
				cur.CanEdit = true
			}
			if !r.ConnectedAt.IsZero() && (cur.ConnectedAt.IsZero() || r.ConnectedAt.Before(cur.ConnectedAt)) {
				cur.ConnectedAt = r.ConnectedAt
			}
			if r.LastSeenAt.After(cur.LastSeenAt) {
				cur.LastSeenAt = r.LastSeenAt
				if r.ActiveField != "" {
					cur.ActiveField = r.ActiveField
				}
			}
			byUser[r.UserID] = cur
		}
	}
	editors := make([]EditorPresence, 0, len(byUser))
	for _, ed := range byUser {
		editors = append(editors, ed)
	}
	sort.Slice(editors, func(i, j int) bool {
		if !editors[i].ConnectedAt.Equal(editors[j].ConnectedAt) {
			return editors[i].ConnectedAt.Before(editors[j].ConnectedAt)
		}
		return editors[i].UserID < editors[j].UserID
	})
	return editors
}

// Hub manages all active entry collaboration rooms, Yjs relay state, and live presence.
// Explicit lifecycle under Hub.mu: hubActive -> hubClosing -> hubClosed.
// Lock discipline: always acquire room.subMu before Hub.mu before room.mu before Peer.mu; never invert.
// userMu and opMu are leaf locks that never acquire any other lock.
type Hub struct {
	mu                            sync.RWMutex
	rooms                         map[string]*room
	state                         hubState
	closeDone                     chan struct{}
	nowFn                         func() time.Time
	maxPeersPerRoom               int
	maxRooms                      int
	maxPeersPerUser               int
	maxTotalBufferedBytes         int64
	totalBufferedBytes            atomic.Int64
	userMu                        sync.Mutex
	userPeerCounts                map[string]int
	broadcaster                   Broadcaster
	subRetryInitialBackoff        time.Duration
	subRetryMaxBackoff            time.Duration
	resyncCooldown                time.Duration
	remotePresenceTTL             time.Duration
	remotePresenceRefreshInterval time.Duration
	subRetryWG                    sync.WaitGroup
	opMu                          sync.Mutex
	nextOpID                      uint64
	opCancels                     map[uint64]context.CancelFunc
	opClosed                      bool
	connWG                        sync.WaitGroup
}

// NewHub creates a new collaboration Hub using the system UTC clock.
func NewHub() *Hub {
	return NewHubWithClock(nil)
}

// NewHubWithClock creates a new collaboration Hub with an optional custom clock function.
func NewHubWithClock(nowFn func() time.Time) *Hub {
	return NewHubWithBroadcaster(nowFn, nil)
}

// NewHubWithBroadcaster creates a new collaboration Hub with an optional custom clock function
// and an optional multi-node Broadcaster. Passing nil broadcaster incurs zero single-node overhead.
func NewHubWithBroadcaster(nowFn func() time.Time, b Broadcaster) *Hub {
	return &Hub{
		rooms:                         make(map[string]*room),
		state:                         hubActive,
		nowFn:                         nowFn,
		maxPeersPerRoom:               DefaultMaxPeersPerRoom,
		maxRooms:                      DefaultMaxRooms,
		maxPeersPerUser:               DefaultMaxPeersPerUser,
		maxTotalBufferedBytes:         DefaultMaxTotalBufferedBytes,
		userPeerCounts:                make(map[string]int),
		broadcaster:                   b,
		subRetryInitialBackoff:        defaultSubRetryInitialBackoff,
		subRetryMaxBackoff:            defaultSubRetryMaxBackoff,
		resyncCooldown:                defaultResyncCooldown,
		remotePresenceTTL:             defaultRemotePresenceTTL,
		remotePresenceRefreshInterval: defaultRemotePresenceRefreshInterval,
		opCancels:                     make(map[uint64]context.CancelFunc),
	}
}

// TotalBufferedBytes returns the current total cached Yjs update bytes across all active rooms.
func (h *Hub) TotalBufferedBytes() int64 {
	if h == nil {
		return 0
	}
	return h.totalBufferedBytes.Load()
}

func (h *Hub) tryReserveBufferedBytes(n int64) bool {
	if h == nil || h.maxTotalBufferedBytes <= 0 || n <= 0 {
		return true
	}
	for {
		cur := h.totalBufferedBytes.Load()
		if cur+n > h.maxTotalBufferedBytes {
			return false
		}
		if h.totalBufferedBytes.CompareAndSwap(cur, cur+n) {
			return true
		}
	}
}

func (h *Hub) releaseBufferedBytes(n int64) {
	if h == nil || n <= 0 {
		return
	}
	for {
		cur := h.totalBufferedBytes.Load()
		next := cur - n
		if next < 0 {
			next = 0
		}
		if h.totalBufferedBytes.CompareAndSwap(cur, next) {
			return
		}
	}
}

func (h *Hub) reserveUserPeer(userID string) error {
	if h == nil || userID == "" || h.maxPeersPerUser <= 0 {
		return nil
	}
	h.userMu.Lock()
	defer h.userMu.Unlock()
	if h.userPeerCounts == nil {
		h.userPeerCounts = make(map[string]int)
	}
	if h.userPeerCounts[userID] >= h.maxPeersPerUser {
		return ErrUserPeerLimitReached
	}
	h.userPeerCounts[userID]++
	return nil
}

func (h *Hub) releaseUserPeer(userID string) {
	if h == nil || userID == "" {
		return
	}
	h.userMu.Lock()
	defer h.userMu.Unlock()
	if h.userPeerCounts == nil {
		return
	}
	cur := h.userPeerCounts[userID]
	if cur <= 1 {
		delete(h.userPeerCounts, userID)
		return
	}
	h.userPeerCounts[userID] = cur - 1
}

func (h *Hub) resetUserPeers() {
	h.userMu.Lock()
	h.userPeerCounts = make(map[string]int)
	h.userMu.Unlock()
}

// RoomKey returns the canonical room identifier for a site and entry.
func RoomKey(siteID, entryID string) string {
	return siteID + ":" + entryID
}

func (h *Hub) now() time.Time {
	if h.nowFn != nil {
		return h.nowFn().UTC()
	}
	return time.Now().UTC()
}

// monotonicNow preserves Go's monotonic clock reading whenever using the real
// system clock (or a custom clock that preserves it) so wall-clock NTP step-backs
// never freeze cooldowns or presence TTL expiration.
func (h *Hub) monotonicNow() time.Time {
	if h != nil && h.nowFn != nil {
		return h.nowFn()
	}
	return time.Now()
}

// RoomCount returns the number of currently active non-empty rooms.
func (h *Hub) RoomCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.rooms)
}

// PeerCount returns the total number of active connected peers across all rooms.
func (h *Hub) PeerCount() int {
	if h == nil {
		return 0
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	total := 0
	for _, rm := range h.rooms {
		rm.mu.Lock()
		if rm.state == roomActive {
			total += len(rm.peers)
		}
		rm.mu.Unlock()
	}
	return total
}

// Presence returns the deduplicated list of active collaborators in a room.
func (h *Hub) Presence(siteID, entryID string) []EditorPresence {
	h.mu.RLock()
	rm := h.rooms[RoomKey(siteID, entryID)]
	h.mu.RUnlock()
	if rm == nil {
		return []EditorPresence{}
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if rm.state != roomActive {
		return []EditorPresence{}
	}
	return rm.presenceLocked()
}

// BroadcastEntrySaved sends an authoritative entry.saved JSON event to every peer in the room
// (both local and across remote nodes when a Broadcaster is configured).
// When evt.Version advances beyond the room's tracked entry version, stale pre-save Yjs update
// frames are cleared so subsequent joiners do not replay updates from a superseded version.
func (h *Hub) BroadcastEntrySaved(siteID, entryID string, evt EntrySavedEvent) {
	h.BroadcastEntrySavedContext(context.Background(), siteID, entryID, evt)
}

// BroadcastEntrySavedContext sends an authoritative entry.saved JSON event to every peer in the room,
// propagating ctx to any configured multi-node Broadcaster.
func (h *Hub) BroadcastEntrySavedContext(ctx context.Context, siteID, entryID string, evt EntrySavedEvent) {
	evt.Type = "entry.saved"
	raw, err := json.Marshal(evt)
	if err != nil {
		return
	}

	roomID := RoomKey(siteID, entryID)
	h.applyEntrySavedLocal(roomID, evt.Version, raw)
	h.publishBroadcastCtx(ctx, roomID, BroadcastKindEntrySaved, raw)
}

func (h *Hub) applyEntrySavedLocal(roomID string, version int, raw []byte) {
	h.mu.RLock()
	rm := h.rooms[roomID]
	h.mu.RUnlock()
	if rm == nil {
		return
	}

	msg := outboundMsg{msgType: websocket.TextMessage, data: cloneBytes(raw)}
	rm.mu.Lock()
	if rm.state != roomActive {
		rm.mu.Unlock()
		return
	}
	if version > rm.entryVersion {
		rm.entryVersion = version
		rm.clearUpdatesLocked()
	}
	for _, p := range rm.peers {
		p.enqueue(msg)
	}
	rm.mu.Unlock()
}

// Close shuts down the Hub, closes all connected peers, evicts all rooms, and waits
// for all active ServeConn goroutines to exit cleanly.
func (h *Hub) Close() {
	_ = h.CloseWithContext(context.Background())
}

// CloseWithContext shuts down the Hub and waits for all active ServeConn goroutines
// to exit cleanly, returning ctx.Err() if ctx expires before connections finish draining.
func (h *Hub) CloseWithContext(ctx context.Context) error {
	h.mu.Lock()
	switch h.state {
	case hubClosed:
		h.mu.Unlock()
		return nil
	case hubClosing:
		done := h.closeDone
		h.mu.Unlock()
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	h.state = hubClosing
	done := make(chan struct{})
	h.closeDone = done

	var (
		peersToClose []*Peer
		roomsToUnsub []*room
	)
	for _, rm := range h.rooms {
		rm.mu.Lock()
		rm.state = roomClosed
		rm.stopResyncTimersLocked()
		for _, p := range rm.peers {
			p.markClosing()
			peersToClose = append(peersToClose, p)
		}
		rm.peers = make(map[string]*Peer)
		rm.awarenessOwner = nil
		rm.clearUpdatesLocked()
		rm.mu.Unlock()
		if h.broadcaster != nil {
			roomsToUnsub = append(roomsToUnsub, rm)
		}
	}
	h.rooms = make(map[string]*room)
	h.resetUserPeers()
	h.mu.Unlock()

	h.cancelAllOps()
	for _, p := range peersToClose {
		p.Close()
	}
	for _, rm := range roomsToUnsub {
		h.unsubscribeRoom(rm)
	}

	go func() {
		h.connWG.Wait()
		h.subRetryWG.Wait()
		h.mu.Lock()
		h.state = hubClosed
		h.mu.Unlock()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type joinResult struct {
	peer            *Peer
	initialMessages []outboundMsg
}

func (h *Hub) join(meta RoomMeta, identity PeerIdentity, conn *websocket.Conn) (*joinResult, error) {
	return h.joinInternal(meta, identity, conn, false)
}

func (h *Hub) acquireActiveRoomForJoin(roomID string) (*room, error) {
	for {
		// Fast path: room already exists -> hold h.mu.RLock only long enough to acquire rm.mu.
		h.mu.RLock()
		if h.state != hubActive {
			h.mu.RUnlock()
			return nil, ErrHubClosed
		}
		rm := h.rooms[roomID]
		if rm != nil {
			rm.mu.Lock()
			h.mu.RUnlock()
			if rm.state == roomActive {
				return rm, nil
			}
			// Room was just closed by a concurrent last-peer leave; retry to create a fresh room.
			rm.mu.Unlock()
			continue
		}
		h.mu.RUnlock()

		// Slow path: create room under h.mu.Lock, then immediately release h.mu after acquiring rm.mu.
		h.mu.Lock()
		if h.state != hubActive {
			h.mu.Unlock()
			return nil, ErrHubClosed
		}
		rm = h.rooms[roomID]
		if rm == nil {
			if h.maxRooms > 0 && len(h.rooms) >= h.maxRooms {
				h.mu.Unlock()
				return nil, ErrMaxRoomsReached
			}
			rm = newRoomForHub(roomID, h)
			h.rooms[roomID] = rm
		} else if rm.state != roomActive {
			rm = newRoomForHub(roomID, h)
			h.rooms[roomID] = rm
		}
		rm.mu.Lock()
		h.mu.Unlock()
		if rm.state == roomActive {
			return rm, nil
		}
		rm.mu.Unlock()
	}
}

func (h *Hub) joinInternal(meta RoomMeta, identity PeerIdentity, conn *websocket.Conn, startHydrating bool) (*joinResult, error) {
	return h.joinInternalCtx(context.Background(), meta, identity, conn, startHydrating)
}

func (h *Hub) joinInternalCtx(ctx context.Context, meta RoomMeta, identity PeerIdentity, conn *websocket.Conn, startHydrating bool) (*joinResult, error) {
	h.mu.RLock()
	active := h.state == hubActive
	h.mu.RUnlock()
	if !active {
		return nil, ErrHubClosed
	}

	if err := h.reserveUserPeer(identity.UserID); err != nil {
		return nil, err
	}

	roomID := RoomKey(meta.SiteID, meta.EntryID)
	wallNow := h.now().UTC()
	monoNow := h.monotonicNow()
	peer := newPeer(roomID, identity, monoNow, conn)
	if startHydrating {
		peer.setState(peerHydrating)
	} else {
		peer.setState(peerActive)
	}

	rm, err := h.acquireActiveRoomForJoin(roomID)
	if err != nil {
		h.releaseUserPeer(identity.UserID)
		return nil, err
	}

	// Only rm.mu is held here (NOT Hub.mu), avoiding global contention across unrelated rooms
	// during buffered update deep-copies and JSON marshaling.
	if len(rm.peers) >= h.maxPeersPerRoom {
		rm.mu.Unlock()
		h.releaseUserPeer(identity.UserID)
		return nil, ErrRoomFull
	}
	if meta.EntryVersion > rm.entryVersion {
		rm.entryVersion = meta.EntryVersion
	}
	rm.peers[peer.id] = peer

	editors := rm.presenceLocked()
	selfPresence := EditorPresence{
		UserID:        identity.UserID,
		Name:          identity.Name,
		Email:         identity.Email,
		Role:          identity.Role,
		AvatarAssetID: identity.AvatarAssetID,
		Color:         peer.color,
		CanEdit:       identity.CanEdit,
		Tabs:          1,
		ConnectedAt:   wallNow,
		LastSeenAt:    wallNow,
	}
	for _, ed := range editors {
		if ed.UserID == identity.UserID {
			selfPresence = ed
			break
		}
	}

	// Copy buffered Yjs updates and coalesce other peers' active awareness entries.
	bufferedUpdates := make([][]byte, len(rm.updates))
	for i, u := range rm.updates {
		cp := make([]byte, len(u))
		copy(cp, u)
		bufferedUpdates[i] = cp
	}
	bufferedAwareness := rm.collectAwarenessFramesLocked(peer.id)
	presenceRaw, _ := json.Marshal(presenceStateMessage{
		Type:    "presence.state",
		Editors: editors,
	})
	// Enqueue presence.state to existing peers while holding rm.mu to preserve causal ordering.
	if len(presenceRaw) > 0 {
		out := outboundMsg{msgType: websocket.TextMessage, data: presenceRaw}
		for id, p := range rm.peers {
			if id != peer.id {
				p.enqueue(out)
			}
		}
	}
	localPresenceRaw, _ := json.Marshal(rm.localPresenceLocked())
	if h.broadcaster != nil && len(localPresenceRaw) > 0 {
		rm.lastPresenceBroadcastAt = h.monotonicNow()
	}
	rm.mu.Unlock()

	if h.broadcaster != nil {
		h.ensureRoomSubscribed(ctx, rm)
		if len(localPresenceRaw) > 0 {
			h.publishBroadcastCtx(ctx, roomID, BroadcastKindPresence, localPresenceRaw)
		}
	}

	welcomeRaw, _ := json.Marshal(welcomeMessage{
		Type:         "welcome",
		RoomID:       roomID,
		Self:         selfPresence,
		Editors:      editors,
		EntryVersion: meta.EntryVersion,
		EntryETag:    meta.EntryETag,
		EntryStatus:  meta.EntryStatus,
	})

	initial := make([]outboundMsg, 0, 2+len(bufferedUpdates)+len(bufferedAwareness))
	initial = append(initial, outboundMsg{msgType: websocket.TextMessage, data: welcomeRaw})
	for _, u := range bufferedUpdates {
		initial = append(initial, outboundMsg{msgType: websocket.BinaryMessage, data: u})
	}
	for _, aw := range bufferedAwareness {
		initial = append(initial, outboundMsg{msgType: websocket.BinaryMessage, data: aw})
	}
	initial = append(initial, outboundMsg{msgType: websocket.TextMessage, data: presenceRaw})

	return &joinResult{
		peer:            peer,
		initialMessages: initial,
	}, nil
}

func (h *Hub) leave(peer *Peer) {
	h.leaveCtx(context.Background(), peer)
}

func (h *Hub) leaveCtx(ctx context.Context, peer *Peer) {
	if peer == nil {
		return
	}
	// Mark peer closing before removing from room so no concurrent handler can emit stale state.
	peer.markClosing()

	h.mu.RLock()
	rm := h.rooms[peer.roomID]
	if rm == nil {
		h.mu.RUnlock()
		return
	}
	rm.mu.Lock()
	h.mu.RUnlock()

	if rm.state != roomActive {
		rm.mu.Unlock()
		return
	}
	existing, present := rm.peers[peer.id]
	if !present || existing != peer {
		rm.mu.Unlock()
		return
	}
	delete(rm.peers, peer.id)
	rm.cleanupUserSyncStep1LimiterLocked(peer.identity.UserID)
	h.releaseUserPeer(peer.identity.UserID)

	var removedClients []AwarenessClientClock
	for clientID, entry := range peer.awarenessStates {
		if rm.awarenessOwner[clientID] == peer.id {
			delete(rm.awarenessOwner, clientID)
		}
		removedClients = append(removedClients, AwarenessClientClock{
			ClientID: clientID,
			Clock:    entry.Clock,
		})
	}
	peer.awarenessStates = make(map[uint64]AwarenessEntry)
	removalFrame := EncodeAwarenessRemovalFrame(removedClients)

	if len(rm.peers) > 0 {
		h.broadcastLeaveLocked(rm, removalFrame)
		localPresenceRaw, _ := json.Marshal(rm.localPresenceLocked())
		rm.mu.Unlock()
		if len(removalFrame) > 0 {
			h.publishBroadcastCtx(ctx, peer.roomID, BroadcastKindAwarenessLeave, removalFrame)
		}
		if len(localPresenceRaw) > 0 {
			h.publishBroadcastCtx(ctx, peer.roomID, BroadcastKindPresence, localPresenceRaw)
		}
		return
	}
	rm.mu.Unlock()

	// Last peer left: acquire h.mu.Lock -> rm.mu.Lock (preserving lock order) to evict empty room.
	h.mu.Lock()
	cur := h.rooms[peer.roomID]
	if cur != rm {
		h.mu.Unlock()
		if len(removalFrame) > 0 {
			h.publishBroadcastCtx(ctx, peer.roomID, BroadcastKindAwarenessLeave, removalFrame)
		}
		return
	}
	rm.mu.Lock()
	if rm.state == roomActive && len(rm.peers) == 0 {
		rm.state = roomClosed
		rm.stopResyncTimersLocked()
		rm.clearUpdatesLocked()
		rm.awarenessOwner = nil
		delete(h.rooms, peer.roomID)
		rm.mu.Unlock()
		h.mu.Unlock()
		if len(removalFrame) > 0 {
			h.publishBroadcastCtx(ctx, peer.roomID, BroadcastKindAwarenessLeave, removalFrame)
		}
		h.publishBroadcastCtx(ctx, peer.roomID, BroadcastKindPresence, []byte("[]"))
		if h.broadcaster != nil {
			h.unsubscribeRoom(rm)
		}
		return
	}
	// Another peer joined in the brief window before eviction; notify them cleanly.
	var localPresenceRaw []byte
	if rm.state == roomActive && len(rm.peers) > 0 {
		h.broadcastLeaveLocked(rm, removalFrame)
		localPresenceRaw, _ = json.Marshal(rm.localPresenceLocked())
	}
	rm.mu.Unlock()
	h.mu.Unlock()
	if len(removalFrame) > 0 {
		h.publishBroadcastCtx(ctx, peer.roomID, BroadcastKindAwarenessLeave, removalFrame)
	}
	if len(localPresenceRaw) > 0 {
		h.publishBroadcastCtx(ctx, peer.roomID, BroadcastKindPresence, localPresenceRaw)
	}
}

func (h *Hub) broadcastLeaveLocked(rm *room, removalFrame []byte) {
	editors := rm.presenceLocked()
	remaining := rm.allPeersLocked()
	if len(removalFrame) > 0 {
		msg := outboundMsg{msgType: websocket.BinaryMessage, data: removalFrame}
		for _, p := range remaining {
			p.enqueue(msg)
		}
	}
	if presenceRaw, err := json.Marshal(presenceStateMessage{
		Type:    "presence.state",
		Editors: editors,
	}); err == nil {
		msg := outboundMsg{msgType: websocket.TextMessage, data: presenceRaw}
		for _, p := range remaining {
			p.enqueue(msg)
		}
	}
}

// DisconnectUser immediately closes all active WebSocket peers belonging to userID.
func (h *Hub) DisconnectUser(userID string) {
	h.DisconnectUserContext(context.Background(), userID)
}

// DisconnectUserContext immediately closes all active WebSocket peers authenticated under userID,
// propagating ctx to any multi-node leave broadcast.
func (h *Hub) DisconnectUserContext(ctx context.Context, userID string) {
	if h == nil || userID == "" {
		return
	}
	var toClose []*Peer
	h.mu.RLock()
	for _, rm := range h.rooms {
		rm.mu.Lock()
		for _, p := range rm.peers {
			if p.identity.UserID == userID {
				p.markClosing()
				toClose = append(toClose, p)
			}
		}
		rm.mu.Unlock()
	}
	h.mu.RUnlock()
	for _, p := range toClose {
		p.Close()
		h.leaveCtx(ctx, p)
	}
}

// DisconnectSession immediately closes all active WebSocket peers authenticated under sessionID.
func (h *Hub) DisconnectSession(sessionID string) {
	h.DisconnectSessionContext(context.Background(), sessionID)
}

// DisconnectSessionContext immediately closes all active WebSocket peers authenticated under sessionID,
// propagating ctx to any multi-node leave broadcast.
func (h *Hub) DisconnectSessionContext(ctx context.Context, sessionID string) {
	if h == nil || sessionID == "" {
		return
	}
	var toClose []*Peer
	h.mu.RLock()
	for _, rm := range h.rooms {
		rm.mu.Lock()
		for _, p := range rm.peers {
			if p.identity.SessionID == sessionID {
				p.markClosing()
				toClose = append(toClose, p)
			}
		}
		rm.mu.Unlock()
	}
	h.mu.RUnlock()
	for _, p := range toClose {
		p.Close()
		h.leaveCtx(ctx, p)
	}
}

func (h *Hub) touchPeer(peer *Peer) {
	if peer == nil || peer.isClosing() {
		return
	}
	h.mu.RLock()
	rm := h.rooms[peer.roomID]
	h.mu.RUnlock()
	if rm == nil {
		return
	}
	rm.mu.Lock()
	if rm.state == roomActive {
		if existing, ok := rm.peers[peer.id]; ok && existing == peer && !peer.isClosing() {
			peer.lastSeenAt = h.now()
		}
	}
	rm.mu.Unlock()
}

func (h *Hub) handleBinary(peer *Peer, payload []byte) {
	h.handleBinaryCtx(context.Background(), peer, payload)
}

func (h *Hub) handleBinaryCtx(ctx context.Context, peer *Peer, payload []byte) {
	if peer == nil || len(payload) == 0 || peer.isClosing() {
		return
	}
	msgType, syncType, err := ClassifyBinaryFrame(payload)
	if err != nil {
		return
	}

	h.mu.RLock()
	rm := h.rooms[peer.roomID]
	h.mu.RUnlock()
	if rm == nil {
		return
	}

	switch msgType {
	case MessageSync:
		switch syncType {
		case SyncStep1:
			// Allowed for ALL peers (including read-only viewers) so they can catch up.
			// Rate-limit per peer AND per user ID (across all tabs) using monotonic clock
			// so wall-clock NTP steps never wedge SyncStep1 delivery.
			monoNow := h.monotonicNow()
			if !peer.allowSyncStep1(monoNow) {
				return
			}
			// Relay only to editable peers so read-only viewers are not prompted to emit SyncStep2.
			cp := cloneBytes(payload)
			msg := outboundMsg{msgType: websocket.BinaryMessage, data: cp}
			rm.mu.Lock()
			if rm.state != roomActive {
				rm.mu.Unlock()
				return
			}
			if existing, ok := rm.peers[peer.id]; !ok || existing != peer || peer.isClosing() {
				rm.mu.Unlock()
				return
			}
			if !rm.allowUserSyncStep1Locked(peer.identity.UserID, monoNow) {
				rm.mu.Unlock()
				return
			}
			wallNow := h.now().UTC()
			peer.lastSeenAt = wallNow
			peer.awaitingSyncStep2Until = monoNow.Add(syncStep2AwaitWindow)
			for _, other := range rm.otherEditablePeersLocked(peer.id) {
				other.enqueue(msg)
			}
			rm.mu.Unlock()
			h.publishBroadcastCtx(ctx, peer.roomID, BroadcastKindYjsUpdate, cp)

		case SyncStep2:
			if !peer.identity.CanEdit {
				// Ignore automatic empty SyncStep2 responses from read-only Yjs clients;
				// reject any non-empty state mutation attempt with read_only.
				if IsEmptyYjsSyncStep2(payload) {
					return
				}
				sendJSONError(peer, "read_only", "read-only collaborators cannot modify document state")
				return
			}
			cp := cloneBytes(payload)
			msg := outboundMsg{msgType: websocket.BinaryMessage, data: cp}
			wallNow := h.now().UTC()
			monoNow := h.monotonicNow()
			rm.mu.Lock()
			if rm.state != roomActive {
				rm.mu.Unlock()
				return
			}
			if existing, ok := rm.peers[peer.id]; !ok || existing != peer || peer.isClosing() {
				rm.mu.Unlock()
				return
			}
			peer.lastSeenAt = wallNow
			// Relay SyncStep2 ONLY to peers with an outstanding SyncStep1 / initial join window,
			// preventing a single viewer from flooding and evicting settled peers in the room.
			for _, other := range rm.otherPeersLocked(peer.id) {
				if monoNow.Before(other.awaitingSyncStep2Until) {
					other.enqueue(msg)
				}
			}
			rm.mu.Unlock()
			h.publishBroadcastCtx(ctx, peer.roomID, BroadcastKindYjsUpdate, cp)

		case SyncUpdate:
			// Strictly enforce server-verified edit capability.
			if !peer.identity.CanEdit {
				sendJSONError(peer, "read_only", "read-only collaborators cannot modify document state")
				return
			}
			cp := cloneBytes(payload)
			msg := outboundMsg{msgType: websocket.BinaryMessage, data: cp}
			rm.mu.Lock()
			if rm.state != roomActive {
				rm.mu.Unlock()
				return
			}
			if existing, ok := rm.peers[peer.id]; !ok || existing != peer || peer.isClosing() {
				rm.mu.Unlock()
				return
			}
			peer.lastSeenAt = h.now()
			rm.appendUpdateLocked(cp)
			for _, other := range rm.otherPeersLocked(peer.id) {
				other.enqueue(msg)
			}
			rm.mu.Unlock()
			h.publishBroadcastCtx(ctx, peer.roomID, BroadcastKindYjsUpdate, cp)
		}

	case MessageAwareness:
		entries, parseErr := ParseAwarenessFrame(payload)
		if parseErr != nil {
			// Reject malformed, unwrapped, overflow, or polyglot awareness frames.
			return
		}
		// Always re-encode validated entries into canonical y-websocket wire framing
		// so downstream clients parse the exact same entries the server authorized.
		canonical := EncodeAwarenessFrame(entries)
		msg := outboundMsg{msgType: websocket.BinaryMessage, data: canonical}

		rm.mu.Lock()
		if rm.state != roomActive {
			rm.mu.Unlock()
			return
		}
		if existing, ok := rm.peers[peer.id]; !ok || existing != peer || peer.isClosing() {
			rm.mu.Unlock()
			return
		}
		peer.lastSeenAt = h.now()
		// Enforce per-peer awareness client ID ownership and deduplicated cardinality cap.
		newClients := make(map[uint64]struct{})
		for _, e := range entries {
			if ownerID, owned := rm.awarenessOwner[e.ClientID]; owned && ownerID != peer.id {
				rm.mu.Unlock()
				return
			}
			if !e.IsRemoval {
				if _, exists := peer.awarenessStates[e.ClientID]; !exists {
					newClients[e.ClientID] = struct{}{}
				}
			}
		}
		if len(peer.awarenessStates)+len(newClients) > MaxAwarenessClientsPerPeer {
			rm.mu.Unlock()
			return
		}
		for _, e := range entries {
			if e.IsRemoval {
				delete(peer.awarenessStates, e.ClientID)
				if rm.awarenessOwner[e.ClientID] == peer.id {
					delete(rm.awarenessOwner, e.ClientID)
				}
			} else {
				rm.awarenessOwner[e.ClientID] = peer.id
				if prev, ok := peer.awarenessStates[e.ClientID]; !ok || e.Clock >= prev.Clock {
					peer.awarenessStates[e.ClientID] = e
				}
			}
		}
		for _, other := range rm.otherPeersLocked(peer.id) {
			other.enqueue(msg)
		}
		rm.mu.Unlock()
		h.publishBroadcastCtx(ctx, peer.roomID, BroadcastKindYjsUpdate, canonical)

	case MessageQueryAwareness:
		// Answer directly from the room's authoritative per-peer awareness map using
		// coalesced canonical frames (avoids N-way reply storms & SendBufferSize overflow).
		rm.mu.Lock()
		if rm.state != roomActive {
			rm.mu.Unlock()
			return
		}
		if existing, ok := rm.peers[peer.id]; !ok || existing != peer || peer.isClosing() {
			rm.mu.Unlock()
			return
		}
		peer.lastSeenAt = h.now()
		coalesced := rm.collectAwarenessFramesLocked(peer.id)
		for _, aw := range coalesced {
			peer.enqueue(outboundMsg{msgType: websocket.BinaryMessage, data: aw})
		}
		rm.mu.Unlock()
	}
}

func (h *Hub) handleText(peer *Peer, payload []byte) {
	h.handleTextCtx(context.Background(), peer, payload)
}

func (h *Hub) handleTextCtx(ctx context.Context, peer *Peer, payload []byte) {
	if peer == nil || len(payload) == 0 || peer.isClosing() {
		return
	}
	var msg clientTextMessage
	if err := json.Unmarshal(payload, &msg); err != nil {
		sendJSONError(peer, "invalid_message", "invalid JSON control message")
		return
	}

	h.mu.RLock()
	rm := h.rooms[peer.roomID]
	h.mu.RUnlock()
	if rm == nil {
		return
	}

	switch msg.Type {
	case "presence.update":
		// Rate-limit per peer using monotonic clock to prevent quadratic presence.state fan-out
		// amplification without wedging on wall-clock NTP step-backs.
		if !peer.allowPresenceUpdate(h.monotonicNow()) {
			return
		}
		now := h.now()
		field := SanitizeActiveField(msg.ActiveField)
		rm.mu.Lock()
		if rm.state != roomActive {
			rm.mu.Unlock()
			return
		}
		if existing, ok := rm.peers[peer.id]; !ok || existing != peer || peer.isClosing() {
			rm.mu.Unlock()
			return
		}
		peer.activeField = field
		peer.lastSeenAt = now
		rm.fieldSeq++
		peer.fieldSeq = rm.fieldSeq
		editors := rm.presenceLocked()
		// Marshal and enqueue presence.state WHILE holding rm.mu to preserve strict causal ordering
		// against concurrent joins, leaves, and DisconnectUser/DisconnectSession evictions.
		if presenceRaw, err := json.Marshal(presenceStateMessage{
			Type:    "presence.state",
			Editors: editors,
		}); err == nil {
			out := outboundMsg{msgType: websocket.TextMessage, data: presenceRaw}
			for _, p := range rm.peers {
				p.enqueue(out)
			}
		}
		localPresenceRaw, _ := json.Marshal(rm.localPresenceLocked())
		if h.broadcaster != nil && len(localPresenceRaw) > 0 {
			rm.lastPresenceBroadcastAt = h.monotonicNow()
		}
		rm.mu.Unlock()
		if len(localPresenceRaw) > 0 {
			h.publishBroadcastCtx(ctx, peer.roomID, BroadcastKindPresence, localPresenceRaw)
		}

	case "ping":
		h.touchPeer(peer)
		h.onPeerKeepaliveTick(ctx, peer)
		peer.enqueue(outboundMsg{msgType: websocket.TextMessage, data: []byte(`{"type":"pong"}`)})

	default:
		sendJSONError(peer, "unknown_message_type", "unsupported control message type")
	}
}

func (h *Hub) isRoomClosed(rm *room) bool {
	h.mu.RLock()
	hubDown := h.state != hubActive
	h.mu.RUnlock()
	if hubDown {
		return true
	}
	rm.mu.Lock()
	closed := rm.state != roomActive
	rm.mu.Unlock()
	return closed
}

func (h *Hub) ensureRoomSubscribed(parent context.Context, rm *room) {
	if h == nil || h.broadcaster == nil || rm == nil {
		return
	}
	rm.subMu.Lock()
	if rm.subscribed || rm.retryCancel != nil || h.isRoomClosed(rm) {
		rm.subMu.Unlock()
		return
	}
	detachedParent := context.WithoutCancel(parent)
	ctx, cancel := h.opCtx(detachedParent, defaultBroadcastOpTimeout)
	unsub, err := h.broadcaster.Subscribe(ctx, rm.id, func(msg BroadcastMessage) {
		h.handleRemoteBroadcastCtx(detachedParent, rm.id, msg)
	})
	cancel()
	if err == nil {
		if h.isRoomClosed(rm) {
			rm.subMu.Unlock()
			unsub()
			return
		}
		rm.unsubscribe = unsub
		rm.subscribed = true
		rm.subMu.Unlock()
		return
	}
	if !errors.Is(err, ErrBroadcasterClosed) && !h.isRoomClosed(rm) {
		slog.Warn("collab broadcaster subscribe failed; scheduling retry",
			"room_id", rm.id,
			"error", err,
		)
	}
	if h.isRoomClosed(rm) || errors.Is(err, ErrBroadcasterClosed) {
		rm.subMu.Unlock()
		return
	}

	retryCtx, retryCancel := context.WithCancel(context.WithoutCancel(parent))
	retryDone := make(chan struct{})
	rm.retryCancel = retryCancel
	rm.retryDone = retryDone
	h.subRetryWG.Add(1)
	rm.subMu.Unlock()

	go h.retryRoomSubscribeLoop(retryCtx, rm, retryDone)
}

func (h *Hub) retryRoomSubscribeLoop(retryCtx context.Context, rm *room, done chan struct{}) {
	defer h.subRetryWG.Done()
	defer close(done)

	backoff := h.subRetryInitialBackoff
	if backoff <= 0 {
		backoff = defaultSubRetryInitialBackoff
	}
	maxBackoff := h.subRetryMaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultSubRetryMaxBackoff
	}

	for {
		timer := time.NewTimer(backoff)
		select {
		case <-retryCtx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		if retryCtx.Err() != nil || h.isRoomClosed(rm) {
			return
		}

		detachedRetry := context.WithoutCancel(retryCtx)
		ctx, cancel := h.opCtx(retryCtx, defaultBroadcastOpTimeout)
		unsub, err := h.broadcaster.Subscribe(ctx, rm.id, func(msg BroadcastMessage) {
			h.handleRemoteBroadcastCtx(detachedRetry, rm.id, msg)
		})
		cancel()

		if err != nil {
			if retryCtx.Err() != nil || h.isRoomClosed(rm) || errors.Is(err, ErrBroadcasterClosed) {
				return
			}
			slog.Warn("collab broadcaster subscribe retry failed",
				"room_id", rm.id,
				"backoff", backoff,
				"error", err,
			)
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		rm.subMu.Lock()
		if retryCtx.Err() != nil || h.isRoomClosed(rm) || rm.subscribed {
			rm.retryCancel = nil
			rm.retryDone = nil
			rm.subMu.Unlock()
			unsub()
			return
		}
		rm.unsubscribe = unsub
		rm.subscribed = true
		rm.retryCancel = nil
		rm.retryDone = nil
		rm.subMu.Unlock()
		h.notifyRoomResync(rm.id)
		h.publishRemoteRecoveryResync(detachedRetry, rm.id)
		return
	}
}

func (h *Hub) unsubscribeRoom(rm *room) {
	if rm == nil {
		return
	}
	rm.subMu.Lock()
	retryCancel := rm.retryCancel
	retryDone := rm.retryDone
	rm.retryCancel = nil
	rm.retryDone = nil
	unsub := rm.unsubscribe
	rm.unsubscribe = nil
	rm.subscribed = false
	rm.subMu.Unlock()

	if retryCancel != nil {
		retryCancel()
	}
	if retryDone != nil {
		<-retryDone
	}
	if unsub != nil {
		unsub()
	}
}

func (h *Hub) isOpClosed() bool {
	h.opMu.Lock()
	closed := h.opClosed
	h.opMu.Unlock()
	return closed
}

func (h *Hub) publishBroadcastCtx(parent context.Context, roomID string, kind BroadcastKind, payload []byte) {
	if h == nil || h.broadcaster == nil || (len(payload) == 0 && kind != BroadcastKindResync) {
		return
	}
	h.mu.RLock()
	active := h.state == hubActive
	rm := h.rooms[roomID]
	h.mu.RUnlock()
	if !active {
		return
	}
	ctx, cancel := h.opCtx(context.WithoutCancel(parent), defaultBroadcastOpTimeout)
	defer cancel()
	if err := h.broadcaster.Publish(ctx, roomID, BroadcastMessage{
		OriginInstanceID: h.broadcaster.InstanceID(),
		Kind:             kind,
		Payload:          payload,
	}); err != nil && !errors.Is(err, ErrBroadcasterClosed) {
		if ctx.Err() == nil || !h.isOpClosed() {
			slog.Warn("collab broadcaster publish failed",
				"room_id", roomID,
				"kind", kind,
				"error", err,
			)
			if kind == BroadcastKindYjsUpdate || kind == BroadcastKindEntrySaved || kind == BroadcastKindResync {
				if rm != nil {
					rm.mu.Lock()
					if rm.state == roomActive {
						rm.needsRemoteResync = true
					}
					rm.mu.Unlock()
				}
				if kind != BroadcastKindResync {
					h.notifyRoomResyncWithReason(roomID, resyncReasonPublishFailure)
				}
			}
		}
		return
	}

	// If a previous Yjs/save publish failed during a Redis outage, broadcast a remote
	// resync once publishing recovers so remote replicas also reconcile missed updates.
	if kind != BroadcastKindResync && rm != nil {
		needResync := false
		rm.mu.Lock()
		if rm.state == roomActive && rm.needsRemoteResync {
			rm.needsRemoteResync = false
			needResync = true
		}
		rm.mu.Unlock()
		if needResync {
			resyncCtx, resyncCancel := h.opCtx(context.WithoutCancel(parent), defaultBroadcastOpTimeout)
			resyncErr := h.broadcaster.Publish(resyncCtx, roomID, BroadcastMessage{
				OriginInstanceID: h.broadcaster.InstanceID(),
				Kind:             BroadcastKindResync,
			})
			resyncCancel()
			if resyncErr != nil && !errors.Is(resyncErr, ErrBroadcasterClosed) {
				rm.mu.Lock()
				if rm.state == roomActive {
					rm.needsRemoteResync = true
				}
				rm.mu.Unlock()
			}
		}
	}
}

type resyncReason uint8

const (
	resyncReasonReconnect resyncReason = iota
	resyncReasonPublishFailure
	resyncReasonRemoteRecovery
)

func (rm *room) resyncLastPtrLocked(reason resyncReason) *time.Time {
	switch reason {
	case resyncReasonPublishFailure:
		return &rm.lastPublishFailResyncAt
	case resyncReasonRemoteRecovery:
		return &rm.lastRemoteRecoveryResyncAt
	default:
		return &rm.lastReconnectResyncAt
	}
}

func (h *Hub) notifyRoomResync(roomID string) {
	h.notifyRoomResyncWithReason(roomID, resyncReasonReconnect)
}

func (h *Hub) notifyRoomResyncWithReason(roomID string, reason resyncReason) {
	if h == nil || roomID == "" {
		return
	}
	h.mu.RLock()
	rm := h.rooms[roomID]
	h.mu.RUnlock()
	if rm == nil {
		return
	}
	cooldown := h.resyncCooldown
	if cooldown <= 0 {
		cooldown = defaultResyncCooldown
	}
	out := outboundMsg{msgType: websocket.TextMessage, data: []byte(`{"type":"resync"}`)}
	monoNow := h.monotonicNow()
	rm.mu.Lock()
	if rm.state == roomActive {
		last := rm.resyncLastPtrLocked(reason)
		if !last.IsZero() && monoNow.Sub(*last) < cooldown {
			// Never drop a needed resync: schedule a single trailing resync when the cooldown
			// expires so updates emitted during the cooldown window still converge across nodes.
			if int(reason) < len(rm.resyncTimers) && rm.resyncTimers[reason] == nil {
				delay := cooldown - monoNow.Sub(*last)
				if delay < time.Millisecond {
					delay = time.Millisecond
				}
				rm.resyncTimerGen[reason]++
				gen := rm.resyncTimerGen[reason]
				rm.resyncTimers[reason] = time.AfterFunc(delay, func() {
					h.fireTrailingResync(rm, reason, gen)
				})
			}
			rm.mu.Unlock()
			return
		}
		if int(reason) < len(rm.resyncTimers) {
			rm.resyncTimerGen[reason]++
			if rm.resyncTimers[reason] != nil {
				rm.resyncTimers[reason].Stop()
				rm.resyncTimers[reason] = nil
			}
		}
		*last = monoNow
		for _, p := range rm.peers {
			p.awaitingSyncStep2Until = monoNow.Add(syncStep2AwaitWindow)
			p.enqueue(out)
		}
	}
	rm.mu.Unlock()
}

func (h *Hub) fireTrailingResync(rm *room, reason resyncReason, gen uint64) {
	if h == nil || rm == nil {
		return
	}
	out := outboundMsg{msgType: websocket.TextMessage, data: []byte(`{"type":"resync"}`)}
	monoNow := h.monotonicNow()
	rm.mu.Lock()
	if int(reason) >= len(rm.resyncTimers) || rm.resyncTimerGen[reason] != gen {
		rm.mu.Unlock()
		return
	}
	rm.resyncTimers[reason] = nil
	if rm.state == roomActive {
		last := rm.resyncLastPtrLocked(reason)
		*last = monoNow
		for _, p := range rm.peers {
			p.awaitingSyncStep2Until = monoNow.Add(syncStep2AwaitWindow)
			p.enqueue(out)
		}
	}
	rm.mu.Unlock()
}

// publishRemoteRecoveryResync broadcasts a BroadcastKindResync after this node's own
// subscription is confirmed active so remote replicas re-send SyncStep1 while this node
// can actually hear their replies (even if an earlier publish succeeded before subscribe
// reconnected and prematurely cleared needsRemoteResync).
func (h *Hub) publishRemoteRecoveryResync(parent context.Context, roomID string) {
	if h == nil || h.broadcaster == nil || roomID == "" {
		return
	}
	h.mu.RLock()
	active := h.state == hubActive
	rm := h.rooms[roomID]
	h.mu.RUnlock()
	if !active || rm == nil {
		return
	}
	rm.mu.Lock()
	hasPeers := rm.state == roomActive && len(rm.peers) > 0
	rm.mu.Unlock()
	if !hasPeers {
		return
	}

	// Retry transient recovery-resync publish failures with bounded backoff while the room
	// stays active, clearing needsRemoteResync ONLY after BroadcastKindResync succeeds.
	backoffs := []time.Duration{0, 100 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond, time.Second}
	for _, wait := range backoffs {
		if wait > 0 {
			sleepCtx, sleepCancel := h.opCtx(context.WithoutCancel(parent), wait)
			<-sleepCtx.Done()
			sleepCancel()
		}
		if h.isOpClosed() {
			return
		}
		rm.mu.Lock()
		stillActive := rm.state == roomActive && len(rm.peers) > 0
		rm.mu.Unlock()
		if !stillActive {
			return
		}
		ctx, cancel := h.opCtx(context.WithoutCancel(parent), defaultBroadcastOpTimeout)
		err := h.broadcaster.Publish(ctx, roomID, BroadcastMessage{
			OriginInstanceID: h.broadcaster.InstanceID(),
			Kind:             BroadcastKindResync,
		})
		cancel()
		if err == nil {
			rm.mu.Lock()
			if rm.state == roomActive {
				rm.needsRemoteResync = false
			}
			rm.mu.Unlock()
			return
		}
		if errors.Is(err, ErrBroadcasterClosed) {
			return
		}
		rm.mu.Lock()
		if rm.state == roomActive {
			rm.needsRemoteResync = true
		}
		rm.mu.Unlock()
		slog.Warn("collab recovery resync publish failed; will retry",
			"room_id", roomID,
			"error", err,
		)
	}
}

func (h *Hub) scheduleRemoteRecoveryResync(parent context.Context, roomID string) {
	if h == nil || h.broadcaster == nil || roomID == "" {
		return
	}
	h.mu.RLock()
	active := h.state == hubActive
	rm := h.rooms[roomID]
	h.mu.RUnlock()
	if !active || rm == nil {
		return
	}
	// Single-flight coalescing per room: even under rapid Redis flapping, at most one
	// recovery-resync retry goroutine runs per active room.
	rm.mu.Lock()
	if rm.state != roomActive || len(rm.peers) == 0 {
		rm.mu.Unlock()
		return
	}
	if rm.resyncInFlight {
		rm.resyncPending = true
		rm.mu.Unlock()
		return
	}
	rm.resyncInFlight = true
	rm.resyncPending = false
	rm.mu.Unlock()

	h.opMu.Lock()
	if h.opClosed {
		h.opMu.Unlock()
		rm.mu.Lock()
		rm.resyncInFlight = false
		rm.resyncPending = false
		rm.mu.Unlock()
		return
	}
	h.subRetryWG.Add(1)
	h.opMu.Unlock()
	go func() {
		defer h.subRetryWG.Done()
		for {
			h.publishRemoteRecoveryResync(parent, roomID)
			rm.mu.Lock()
			if rm.resyncPending && rm.state == roomActive && len(rm.peers) > 0 && !h.isOpClosed() {
				rm.resyncPending = false
				rm.mu.Unlock()
				continue
			}
			rm.resyncInFlight = false
			rm.resyncPending = false
			rm.mu.Unlock()
			return
		}
	}()
}

func (h *Hub) onPeerKeepaliveTick(ctx context.Context, peer *Peer) {
	if h == nil || peer == nil || h.broadcaster == nil {
		return
	}
	h.mu.RLock()
	rm := h.rooms[peer.roomID]
	h.mu.RUnlock()
	if rm == nil {
		return
	}
	now := h.monotonicNow()
	refreshInterval := h.remotePresenceRefreshInterval
	if refreshInterval <= 0 {
		refreshInterval = defaultRemotePresenceRefreshInterval
	}

	var localPresenceRaw []byte
	rm.mu.Lock()
	if rm.state != roomActive {
		rm.mu.Unlock()
		return
	}
	if rm.pruneExpiredRemotePresenceLocked(now) {
		editors := rm.presenceLocked()
		if presenceRaw, err := json.Marshal(presenceStateMessage{
			Type:    "presence.state",
			Editors: editors,
		}); err == nil {
			out := outboundMsg{msgType: websocket.TextMessage, data: presenceRaw}
			for _, p := range rm.peers {
				p.enqueue(out)
			}
		}
	}
	if len(rm.peers) > 0 && (rm.lastPresenceBroadcastAt.IsZero() || now.Sub(rm.lastPresenceBroadcastAt) >= refreshInterval) {
		rm.lastPresenceBroadcastAt = now
		localPresenceRaw, _ = json.Marshal(rm.localPresenceLocked())
	}
	rm.mu.Unlock()

	if len(localPresenceRaw) > 0 {
		h.publishBroadcastCtx(ctx, peer.roomID, BroadcastKindPresence, localPresenceRaw)
	}
}

func (h *Hub) cancelAllOps() {
	h.opMu.Lock()
	h.opClosed = true
	cancels := h.opCancels
	h.opCancels = nil
	h.opMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func (h *Hub) opCtx(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	if h == nil {
		return ctx, cancel
	}
	h.opMu.Lock()
	if h.opClosed {
		h.opMu.Unlock()
		cancel()
		return ctx, cancel
	}
	if h.opCancels == nil {
		h.opCancels = make(map[uint64]context.CancelFunc)
	}
	h.nextOpID++
	id := h.nextOpID
	h.opCancels[id] = cancel
	h.opMu.Unlock()

	var cleanupOnce sync.Once
	return ctx, func() {
		cleanupOnce.Do(func() {
			h.opMu.Lock()
			delete(h.opCancels, id)
			h.opMu.Unlock()
			cancel()
		})
	}
}

func (h *Hub) handleRemoteBroadcastCtx(ctx context.Context, roomID string, msg BroadcastMessage) {
	if h == nil || h.broadcaster == nil {
		return
	}
	// Strict echo suppression: never re-apply or re-broadcast messages from this Hub instance.
	if msg.OriginInstanceID != "" && msg.OriginInstanceID == h.broadcaster.InstanceID() {
		return
	}

	switch msg.Kind {
	case BroadcastKindEntrySaved:
		if len(msg.Payload) == 0 {
			return
		}
		var evt EntrySavedEvent
		if err := json.Unmarshal(msg.Payload, &evt); err != nil {
			return
		}
		h.applyEntrySavedLocal(roomID, evt.Version, msg.Payload)

	case BroadcastKindYjsUpdate:
		if len(msg.Payload) == 0 {
			return
		}
		h.applyRemoteYjsUpdateLocal(roomID, msg.Payload)

	case BroadcastKindAwarenessLeave:
		if len(msg.Payload) == 0 {
			return
		}
		h.applyRemoteAwarenessLeaveLocal(roomID, msg.Payload)

	case BroadcastKindPresence:
		if msg.OriginInstanceID == "" {
			return
		}
		h.applyRemotePresenceLocal(ctx, roomID, msg.OriginInstanceID, msg.Payload)

	case BroadcastKindResync:
		if msg.OriginInstanceID != "" {
			h.notifyRoomResyncWithReason(roomID, resyncReasonRemoteRecovery)
		} else {
			h.notifyRoomResyncWithReason(roomID, resyncReasonReconnect)
			h.scheduleRemoteRecoveryResync(ctx, roomID)
		}
	}
}

func (h *Hub) applyRemotePresenceLocal(ctx context.Context, roomID, originInstanceID string, payload []byte) {
	var remoteEditors []EditorPresence
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &remoteEditors); err != nil {
			return
		}
	}
	h.mu.RLock()
	rm := h.rooms[roomID]
	h.mu.RUnlock()
	if rm == nil {
		return
	}

	var replySnapshot []byte
	now := h.monotonicNow()
	rm.mu.Lock()
	if rm.state != roomActive {
		rm.mu.Unlock()
		return
	}
	if rm.remotePresence == nil {
		rm.remotePresence = make(map[string]remotePresenceEntry)
	}
	_, alreadyKnown := rm.remotePresence[originInstanceID]
	if len(remoteEditors) == 0 {
		delete(rm.remotePresence, originInstanceID)
	} else {
		rm.remotePresence[originInstanceID] = remotePresenceEntry{
			editors:   remoteEditors,
			updatedAt: now,
		}
		if !alreadyKnown && len(rm.peers) > 0 {
			rm.lastPresenceBroadcastAt = now
			replySnapshot, _ = json.Marshal(rm.localPresenceLocked())
		}
	}
	editors := rm.presenceLocked()
	if presenceRaw, err := json.Marshal(presenceStateMessage{
		Type:    "presence.state",
		Editors: editors,
	}); err == nil {
		out := outboundMsg{msgType: websocket.TextMessage, data: presenceRaw}
		for _, p := range rm.peers {
			p.enqueue(out)
		}
	}
	rm.mu.Unlock()

	if len(replySnapshot) > 0 {
		h.publishBroadcastCtx(ctx, roomID, BroadcastKindPresence, replySnapshot)
	}
}

func (h *Hub) applyRemoteAwarenessLeaveLocal(roomID string, payload []byte) {
	h.mu.RLock()
	rm := h.rooms[roomID]
	h.mu.RUnlock()
	if rm == nil {
		return
	}

	cp := cloneBytes(payload)
	msgType, _, err := ClassifyBinaryFrame(cp)
	if err != nil || msgType != MessageAwareness {
		return
	}
	out := outboundMsg{msgType: websocket.BinaryMessage, data: cp}

	rm.mu.Lock()
	if rm.state != roomActive {
		rm.mu.Unlock()
		return
	}
	for _, p := range rm.peers {
		p.enqueue(out)
	}
	rm.mu.Unlock()
}

func (h *Hub) applyRemoteYjsUpdateLocal(roomID string, payload []byte) {
	h.mu.RLock()
	rm := h.rooms[roomID]
	h.mu.RUnlock()
	if rm == nil {
		return
	}

	cp := cloneBytes(payload)
	out := outboundMsg{msgType: websocket.BinaryMessage, data: cp}
	msgType, syncType, classifyErr := ClassifyBinaryFrame(cp)

	rm.mu.Lock()
	if rm.state != roomActive {
		rm.mu.Unlock()
		return
	}
	switch {
	case classifyErr == nil && msgType == MessageSync && syncType == SyncStep1:
		for _, p := range rm.otherEditablePeersLocked("") {
			p.enqueue(out)
		}
	case classifyErr == nil && msgType == MessageSync && syncType == SyncStep2:
		monoNow := h.monotonicNow()
		for _, p := range rm.peers {
			if monoNow.Before(p.awaitingSyncStep2Until) {
				p.enqueue(out)
			}
		}
	case classifyErr == nil && msgType == MessageAwareness:
		for _, p := range rm.peers {
			p.enqueue(out)
		}
	default:
		// SyncUpdate (or raw Yjs update payload): buffer into room ring and fan out to all local peers.
		rm.appendUpdateLocked(cp)
		for _, p := range rm.peers {
			p.enqueue(out)
		}
	}
	rm.mu.Unlock()
}

func sendJSONError(peer *Peer, code, message string) {
	raw, err := json.Marshal(errorMessage{
		Type:    "error",
		Code:    code,
		Message: message,
	})
	if err != nil {
		return
	}
	peer.enqueue(outboundMsg{msgType: websocket.TextMessage, data: raw})
}

func cloneBytes(in []byte) []byte {
	cp := make([]byte, len(in))
	copy(cp, in)
	return cp
}
