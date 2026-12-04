package collab

import (
	"errors"
	"math"
	"sort"
	"strings"
)

// Yjs y-websocket top-level binary message types (lib0 varUint).
const (
	MessageSync           uint64 = 0
	MessageAwareness      uint64 = 1
	MessageAuth           uint64 = 2
	MessageQueryAwareness uint64 = 3
)

// Yjs y-protocols/sync message subtypes (lib0 varUint following MessageSync).
const (
	SyncStep1  uint64 = 0
	SyncStep2  uint64 = 1
	SyncUpdate uint64 = 2
)

const maxAwarenessEntries = 1024

var (
	// ErrTruncatedFrame indicates a lib0/Yjs binary frame ended unexpectedly.
	ErrTruncatedFrame = errors.New("collab: truncated binary frame")
	// ErrVarUintOverflow indicates a lib0 varUint exceeded 64 bits.
	ErrVarUintOverflow = errors.New("collab: varUint overflow")
	// ErrInvalidAwarenessFrame indicates a malformed Yjs awareness payload.
	ErrInvalidAwarenessFrame = errors.New("collab: invalid awareness frame")
	// ErrAwarenessClockOverflow indicates an awareness clock of math.MaxUint64 that cannot be incremented safely.
	ErrAwarenessClockOverflow = errors.New("collab: awareness clock overflow")
)

// ReadVarUint decodes a lib0 unsigned variable-length integer starting at offset.
func ReadVarUint(data []byte, offset int) (uint64, int, error) {
	if offset < 0 || offset >= len(data) {
		return 0, offset, ErrTruncatedFrame
	}
	var num uint64
	var shift uint
	for i := 0; i < 10; i++ {
		if offset >= len(data) {
			return 0, offset, ErrTruncatedFrame
		}
		b := data[offset]
		offset++
		if i == 9 && b > 1 {
			return 0, offset, ErrVarUintOverflow
		}
		num |= uint64(b&0x7f) << shift
		if b < 0x80 {
			return num, offset, nil
		}
		shift += 7
	}
	return 0, offset, ErrVarUintOverflow
}

// WriteVarUint appends a lib0 unsigned variable-length integer to buf.
func WriteVarUint(buf []byte, v uint64) []byte {
	for v > 0x7f {
		buf = append(buf, byte(0x80|(v&0x7f))) //nolint:gosec // bit-masked to 7-bit payload + continuation bit (0x80..0xff)
		v >>= 7
	}
	return append(buf, byte(v&0x7f))
}

// ReadVarUint8Array decodes a length-prefixed byte slice from data starting at offset.
func ReadVarUint8Array(data []byte, offset int) ([]byte, int, error) {
	length, next, err := ReadVarUint(data, offset)
	if err != nil {
		return nil, offset, err
	}
	if next < 0 || next > len(data) {
		return nil, offset, ErrTruncatedFrame
	}
	rem := len(data) - next
	remaining := uint64(rem) //nolint:gosec // rem >= 0 guaranteed by next <= len(data) check above
	if length > remaining {
		return nil, offset, ErrTruncatedFrame
	}
	end := next + int(length) //nolint:gosec // length <= remaining <= len(data) fits in int
	return data[next:end], end, nil
}

// WriteVarUint8Array appends a length-prefixed byte slice to buf.
func WriteVarUint8Array(buf []byte, payload []byte) []byte {
	buf = WriteVarUint(buf, uint64(len(payload)))
	return append(buf, payload...)
}

// ReadVarString decodes a lib0 varString (UTF-8 byte length + bytes) starting at offset.
func ReadVarString(data []byte, offset int) (string, int, error) {
	raw, next, err := ReadVarUint8Array(data, offset)
	if err != nil {
		return "", offset, err
	}
	return string(raw), next, nil
}

// WriteVarString appends a lib0 varString to buf.
func WriteVarString(buf []byte, s string) []byte {
	buf = WriteVarUint(buf, uint64(len(s)))
	return append(buf, s...)
}

// ClassifyBinaryFrame inspects the lib0 header of a Yjs binary frame.
// For MessageSync frames, syncType is decoded; for other message types, syncType is 0.
func ClassifyBinaryFrame(frame []byte) (msgType uint64, syncType uint64, err error) {
	msgType, off, err := ReadVarUint(frame, 0)
	if err != nil {
		return 0, 0, err
	}
	if msgType == MessageSync {
		syncType, _, err = ReadVarUint(frame, off)
		if err != nil {
			return msgType, 0, err
		}
	}
	return msgType, syncType, nil
}

// IsEmptyYjsSyncStep2 reports whether frame is a canonical Yjs SyncStep2 frame carrying
// an empty update payload (0 bytes or canonical 2-byte empty Yjs update [0x00, 0x00]).
func IsEmptyYjsSyncStep2(frame []byte) bool {
	msgType, off, err := ReadVarUint(frame, 0)
	if err != nil || msgType != MessageSync {
		return false
	}
	syncType, off, err := ReadVarUint(frame, off)
	if err != nil || syncType != SyncStep2 {
		return false
	}
	payload, endOff, err := ReadVarUint8Array(frame, off)
	if err != nil || endOff != len(frame) {
		return false
	}
	return len(payload) == 0 || (len(payload) == 2 && payload[0] == 0 && payload[1] == 0)
}

// AwarenessEntry represents a single client update inside a Yjs MessageAwareness frame.
type AwarenessEntry struct {
	ClientID  uint64
	Clock     uint64
	StateJSON string
	IsRemoval bool
}

// AwarenessClientClock pairs a Yjs awareness clientID with its last observed clock.
type AwarenessClientClock struct {
	ClientID uint64
	Clock    uint64
}

// ParseAwarenessFrame strictly decodes all client entries from a canonical y-websocket
// MessageAwareness binary frame: varUint(1) + varUint8Array(awarenessUpdate) with no trailing bytes.
// Ambiguous unwrapped framing and trailing-byte polyglots are rejected unconditionally.
func ParseAwarenessFrame(frame []byte) ([]AwarenessEntry, error) {
	msgType, off, err := ReadVarUint(frame, 0)
	if err != nil {
		return nil, err
	}
	if msgType != MessageAwareness {
		return nil, ErrInvalidAwarenessFrame
	}
	payload, endOff, err := ReadVarUint8Array(frame, off)
	if err != nil {
		return nil, ErrInvalidAwarenessFrame
	}
	if endOff != len(frame) {
		return nil, ErrInvalidAwarenessFrame
	}
	return parseAwarenessPayload(payload)
}

func parseAwarenessPayload(payload []byte) ([]AwarenessEntry, error) {
	count, pos, err := ReadVarUint(payload, 0)
	if err != nil {
		return nil, err
	}
	if count > maxAwarenessEntries {
		return nil, ErrInvalidAwarenessFrame
	}
	entries := make([]AwarenessEntry, 0, int(count))
	for i := uint64(0); i < count; i++ {
		var (
			clientID  uint64
			clock     uint64
			stateJSON string
		)
		clientID, pos, err = ReadVarUint(payload, pos)
		if err != nil {
			return nil, err
		}
		clock, pos, err = ReadVarUint(payload, pos)
		if err != nil {
			return nil, err
		}
		if clock == math.MaxUint64 {
			return nil, ErrAwarenessClockOverflow
		}
		stateJSON, pos, err = ReadVarString(payload, pos)
		if err != nil {
			return nil, err
		}
		entries = append(entries, AwarenessEntry{
			ClientID:  clientID,
			Clock:     clock,
			StateJSON: stateJSON,
			IsRemoval: strings.TrimSpace(stateJSON) == "null",
		})
	}
	if pos != len(payload) {
		return nil, ErrInvalidAwarenessFrame
	}
	return entries, nil
}

// EncodeAwarenessFrame encodes entries into a standard y-websocket MessageAwareness binary frame.
func EncodeAwarenessFrame(entries []AwarenessEntry) []byte {
	// Pre-size payload and frame buffers to avoid repeated slice reallocations on hot cursor broadcasts.
	payloadCap := 10
	for _, e := range entries {
		payloadCap += 16 + len(e.StateJSON)
	}
	payload := make([]byte, 0, payloadCap)
	payload = WriteVarUint(payload, uint64(len(entries)))
	for _, e := range entries {
		payload = WriteVarUint(payload, e.ClientID)
		payload = WriteVarUint(payload, e.Clock)
		payload = WriteVarString(payload, e.StateJSON)
	}
	frame := make([]byte, 0, 11+len(payload))
	frame = WriteVarUint(frame, MessageAwareness)
	return WriteVarUint8Array(frame, payload)
}

// EncodeAwarenessRemovalFrame synthesizes a valid Yjs MessageAwareness removal frame
// (stateJSON = "null", clock = saturating(lastClock + 1)) for every disconnected awareness clientID.
func EncodeAwarenessRemovalFrame(clients []AwarenessClientClock) []byte {
	if len(clients) == 0 {
		return nil
	}
	sorted := make([]AwarenessClientClock, len(clients))
	copy(sorted, clients)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ClientID < sorted[j].ClientID
	})
	entries := make([]AwarenessEntry, len(sorted))
	for i, c := range sorted {
		nextClock := c.Clock + 1
		if c.Clock == math.MaxUint64 {
			nextClock = math.MaxUint64
		}
		entries[i] = AwarenessEntry{
			ClientID:  c.ClientID,
			Clock:     nextClock,
			StateJSON: "null",
			IsRemoval: true,
		}
	}
	return EncodeAwarenessFrame(entries)
}
