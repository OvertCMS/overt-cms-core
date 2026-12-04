package collab

import (
	"testing"
)

func FuzzParseYjsAndAwarenessFrames(f *testing.F) {
	validAwareness := EncodeAwarenessFrame([]AwarenessEntry{
		{ClientID: 42, Clock: 7, StateJSON: `{"user":{"name":"Ada"}}`},
		{ClientID: 99, Clock: 1, StateJSON: `null`, IsRemoval: true},
	})
	f.Add(validAwareness)
	f.Add([]byte{0x00, 0x00, 0x00})
	f.Add([]byte{0x00, 0x01, 0x02, 0x00, 0x00})
	f.Add([]byte{0x01, 0x01, 0x00})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, frame []byte) {
		if len(frame) > 64<<10 {
			return
		}
		_, _, _ = ReadVarUint(frame, 0)
		_, _, _ = ReadVarUint8Array(frame, 0)
		_, _, _ = ReadVarString(frame, 0)
		_, _, _ = ClassifyBinaryFrame(frame)
		_ = IsEmptyYjsSyncStep2(frame)

		entries, err := ParseAwarenessFrame(frame)
		if err != nil {
			return
		}
		// Any frame accepted by ParseAwarenessFrame MUST round-trip identically through EncodeAwarenessFrame.
		reencoded := EncodeAwarenessFrame(entries)
		reparsed, err := ParseAwarenessFrame(reencoded)
		if err != nil {
			t.Fatalf("round-trip ParseAwarenessFrame failed: %v (entries=%+v)", err, entries)
		}
		if len(reparsed) != len(entries) {
			t.Fatalf("round-trip entry count mismatch: got %d want %d", len(reparsed), len(entries))
		}
		for i := range entries {
			if reparsed[i] != entries[i] {
				t.Fatalf("round-trip entry[%d] mismatch: got %+v want %+v", i, reparsed[i], entries[i])
			}
		}
	})
}
