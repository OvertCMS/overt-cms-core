package collab

import (
	"testing"
)

func TestAwarenessCapSpoofProtectionAndSessionDisconnect(t *testing.T) {
	hub := NewHub()
	defer hub.Close()

	meta := RoomMeta{
		SiteID:       "site-1",
		EntryID:      "entry-1",
		EntryVersion: 1,
		EntryStatus:  "draft",
	}

	resA, err := hub.join(meta, PeerIdentity{
		UserID:    "user-a",
		SessionID: "sess-a1",
		Name:      "Alice",
		Email:     "alice@example.com",
		Role:      "editor",
		CanEdit:   true,
	}, nil)
	if err != nil {
		t.Fatalf("join peerA: %v", err)
	}
	resB, err := hub.join(meta, PeerIdentity{
		UserID:    "user-b",
		SessionID: "sess-b1",
		Name:      "Bob",
		Email:     "bob@example.com",
		Role:      "editor",
		CanEdit:   true,
	}, nil)
	if err != nil {
		t.Fatalf("join peerB: %v", err)
	}

	drain := func(p *Peer) int {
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
	drain(resA.peer)
	drain(resB.peer)

	// 1. Peer A claims ClientID 1001 -> relayed to Peer B.
	frameA := EncodeAwarenessFrame([]AwarenessEntry{
		{ClientID: 1001, Clock: 1, StateJSON: `{"user":{"name":"Alice"}}`},
	})
	hub.handleBinary(resA.peer, frameA)
	if got := drain(resB.peer); got == 0 {
		t.Fatal("expected peerA valid awareness frame relayed to peerB")
	}

	// 2. Peer B attempts to spoof/hijack Peer A's ClientID 1001 -> MUST be dropped (NOT relayed to Peer A)!
	spoofFrame := EncodeAwarenessFrame([]AwarenessEntry{
		{ClientID: 1001, Clock: 2, StateJSON: `{"user":{"name":"EvilBob"}}`},
	})
	hub.handleBinary(resB.peer, spoofFrame)
	if got := drain(resA.peer); got != 0 {
		t.Fatalf("SECURITY VIOLATION: spoofed awareness ClientID from peerB was relayed to peerA (%d frames)", got)
	}

	// 3. Malformed awareness frame MUST be dropped (not relayed).
	badFrame := append(WriteVarUint(nil, MessageAwareness), 0xff, 0xff)
	hub.handleBinary(resB.peer, badFrame)
	if got := drain(resA.peer); got != 0 {
		t.Fatalf("expected malformed awareness frame dropped, got %d relayed frames", got)
	}

	// 4. Per-peer ClientID cap (MaxAwarenessClientsPerPeer = 16) enforced.
	entries := make([]AwarenessEntry, 0, MaxAwarenessClientsPerPeer+1)
	for i := 0; i < MaxAwarenessClientsPerPeer+1; i++ {
		entries = append(entries, AwarenessEntry{
			ClientID:  uint64(2000 + i),
			Clock:     1,
			StateJSON: `{"cursor":1}`,
		})
	}
	hub.handleBinary(resB.peer, EncodeAwarenessFrame(entries))
	if got := drain(resA.peer); got != 0 {
		t.Fatalf("expected awareness frame exceeding MaxAwarenessClientsPerPeer dropped, got %d relayed frames", got)
	}

	// 5. DisconnectSession disconnects only matching session, leaving peerB intact.
	hub.DisconnectSession("sess-a1")
	if editors := hub.Presence("site-1", "entry-1"); len(editors) != 1 || editors[0].UserID != "user-b" {
		t.Fatalf("expected only user-b remaining after DisconnectSession(sess-a1), got %+v", editors)
	}

	// 6. DisconnectUser disconnects remaining user-b cleanly.
	hub.DisconnectUser("user-b")
	if editors := hub.Presence("site-1", "entry-1"); len(editors) != 0 {
		t.Fatalf("expected 0 editors after DisconnectUser(user-b), got %+v", editors)
	}
}
