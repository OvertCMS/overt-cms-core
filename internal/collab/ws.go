package collab

import (
	"context"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	// MaxMessageBytes caps inbound WebSocket frame sizes (2 MiB).
	MaxMessageBytes = 2 << 20
	// PingInterval is the cadence of server WebSocket ping keepalives.
	PingInterval = 25 * time.Second
	// PongWait is the maximum wait for a pong or inbound frame before dropping a dead peer.
	PongWait = 60 * time.Second
	// WriteWait is the deadline for each outbound WebSocket frame write.
	WriteWait = 10 * time.Second
)

type welcomeMessage struct {
	Type         string           `json:"type"`
	RoomID       string           `json:"roomId"`
	Self         EditorPresence   `json:"self"`
	Editors      []EditorPresence `json:"editors"`
	EntryVersion int              `json:"entryVersion"`
	EntryETag    string           `json:"entryEtag"`
	EntryStatus  string           `json:"entryStatus"`
}

type presenceStateMessage struct {
	Type    string           `json:"type"`
	Editors []EditorPresence `json:"editors"`
}

type errorMessage struct {
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type clientTextMessage struct {
	Type        string `json:"type"`
	ActiveField string `json:"activeField"`
}

// ServeConn binds an upgraded WebSocket connection to the entry room, runs its
// read/write pumps with keepalives, and blocks until the peer disconnects or the Hub closes.
func (h *Hub) ServeConn(conn *websocket.Conn, meta RoomMeta, identity PeerIdentity) error {
	return h.ServeConnWithVerifier(conn, meta, identity, nil)
}

// ServeConnWithVerifier binds an upgraded WebSocket connection to the entry room and,
// if verify is non-nil, invokes verify immediately after room registration so concurrent
// user/session revocations during WebSocket upgrade cannot leave a zombie connection open.
func (h *Hub) ServeConnWithVerifier(conn *websocket.Conn, meta RoomMeta, identity PeerIdentity, verify func() error) error {
	return h.ServeConnWithVerifierContext(context.Background(), conn, meta, identity, verify)
}

// ServeConnWithVerifierContext is like ServeConnWithVerifier but propagates ctx when subscribing
// the room on a configured multi-node Broadcaster.
func (h *Hub) ServeConnWithVerifierContext(ctx context.Context, conn *websocket.Conn, meta RoomMeta, identity PeerIdentity, verify func() error) error {
	h.mu.RLock()
	if h.state != hubActive {
		h.mu.RUnlock()
		_ = conn.Close()
		return ErrHubClosed
	}
	h.connWG.Add(1)
	h.mu.RUnlock()
	defer h.connWG.Done()

	res, err := h.joinInternalCtx(ctx, meta, identity, conn, true)
	if err != nil {
		_ = conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseTryAgainLater, err.Error()),
			time.Now().Add(time.Second),
		)
		_ = conn.Close()
		return err
	}

	peer := res.peer

	if verify != nil {
		if vErr := verify(); vErr != nil {
			_ = conn.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "session or permissions revoked"),
				time.Now().Add(time.Second),
			)
			peer.Close()
			h.leaveCtx(ctx, peer)
			return vErr
		}
	}

	var writeWG sync.WaitGroup
	writeWG.Add(1)
	go func() {
		defer writeWG.Done()
		peer.writePump(res.initialMessages)
	}()

	defer func() {
		peer.Close()
		writeWG.Wait()
		h.leaveCtx(ctx, peer)
	}()

	conn.SetReadLimit(MaxMessageBytes)
	_ = conn.SetReadDeadline(time.Now().Add(PongWait))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(PongWait))
		h.touchPeer(peer)
		h.onPeerKeepaliveTick(ctx, peer)
		return nil
	})

	for {
		msgType, payload, readErr := conn.ReadMessage()
		if readErr != nil {
			return nil
		}
		_ = conn.SetReadDeadline(time.Now().Add(PongWait))
		switch msgType {
		case websocket.BinaryMessage:
			h.handleBinaryCtx(ctx, peer, payload)
		case websocket.TextMessage:
			h.handleTextCtx(ctx, peer, payload)
		}
	}
}

func (p *Peer) writePump(initial []outboundMsg) {
	defer p.Close()

	// Phase 1 (peerHydrating): drain initial catch-up messages.
	for _, msg := range initial {
		select {
		case <-p.closed:
			return
		default:
		}
		_ = p.conn.SetWriteDeadline(time.Now().Add(WriteWait))
		if err := p.conn.WriteMessage(msg.msgType, msg.data); err != nil {
			return
		}
	}

	// Phase 2 (peerHydrating -> peerActive): drain any live messages buffered during
	// initial catch-up in strict FIFO order, then atomically switch to p.send.
	for {
		batch, ok := p.popHydrationBatch()
		if !ok {
			return
		}
		if len(batch) == 0 {
			break
		}
		for _, msg := range batch {
			select {
			case <-p.closed:
				return
			default:
			}
			_ = p.conn.SetWriteDeadline(time.Now().Add(WriteWait))
			if err := p.conn.WriteMessage(msg.msgType, msg.data); err != nil {
				return
			}
		}
	}

	// Phase 3 (peerActive): serve steady-state outbound messages (draining any
	// bounded overflow queue in strict FIFO order) and keepalive pings.
	ticker := time.NewTicker(PingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.closed:
			return
		case msg := <-p.send:
			p.onSendDequeued(len(msg.data))
			_ = p.conn.SetWriteDeadline(time.Now().Add(WriteWait))
			if err := p.conn.WriteMessage(msg.msgType, msg.data); err != nil {
				return
			}
		case <-p.notify:
			p.refillSendFromOverflow()
		case <-ticker.C:
			_ = p.conn.SetWriteDeadline(time.Now().Add(WriteWait))
			if err := p.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}
