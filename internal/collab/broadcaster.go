package collab

import (
	"context"
	"errors"
)

// ErrBroadcasterClosed is returned when Publish or Subscribe is called on a closed Broadcaster.
var ErrBroadcasterClosed = errors.New("collab: broadcaster is closed")

// BroadcastKind identifies the type of cross-node collaboration message.
type BroadcastKind string

const (
	// BroadcastKindYjsUpdate carries a binary Yjs sync/update frame across Hub instances.
	BroadcastKindYjsUpdate BroadcastKind = "yjs_update"
	// BroadcastKindEntrySaved carries a marshaled EntrySavedEvent JSON payload across Hub instances.
	BroadcastKindEntrySaved BroadcastKind = "entry_saved"
	// BroadcastKindAwarenessLeave carries a synthesized binary Yjs MessageAwareness removal
	// frame across Hub instances when a peer disconnects so remote nodes clear stale cursors.
	BroadcastKindAwarenessLeave BroadcastKind = "awareness_leave"
	// BroadcastKindPresence carries a node's room presence snapshot across Hub instances so
	// Presence() and presence.state reflect active collaborators on every replica.
	BroadcastKindPresence BroadcastKind = "presence"
	// BroadcastKindResync signals local room handlers after a Pub/Sub reconnect so connected
	// clients receive {"type":"resync"} and re-send SyncStep1 to reconcile missed updates.
	BroadcastKindResync BroadcastKind = "resync"
)

// BroadcastMessage is the wire envelope published between collaboration Hub instances.
type BroadcastMessage struct {
	OriginInstanceID string        `json:"originInstanceId"`
	Kind             BroadcastKind `json:"kind"`
	Payload          []byte        `json:"payload"`
}

// Broadcaster abstracts multi-node Pub/Sub fan-out for real-time collaboration rooms.
type Broadcaster interface {
	InstanceID() string
	Publish(ctx context.Context, roomID string, msg BroadcastMessage) error
	Subscribe(ctx context.Context, roomID string, handler func(BroadcastMessage)) (unsubscribe func(), err error)
	Close() error
}
