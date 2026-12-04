package collab

import "testing"

func BenchmarkParseAwarenessFrame(b *testing.B) {
	frame := EncodeAwarenessFrame([]AwarenessEntry{
		{ClientID: 1001, Clock: 42, StateJSON: `{"user":{"name":"Ada","color":"#ff5500"},"cursor":{"anchor":12,"head":28}}`},
		{ClientID: 1002, Clock: 17, StateJSON: `{"user":{"name":"Grace","color":"#00aaff"},"cursor":{"anchor":5,"head":5}}`},
		{ClientID: 1003, Clock: 9, StateJSON: `null`, IsRemoval: true},
	})

	b.ReportAllocs()
	var entries []AwarenessEntry
	for b.Loop() {
		var err error
		entries, err = ParseAwarenessFrame(frame)
		if err != nil {
			b.Fatalf("ParseAwarenessFrame: %v", err)
		}
	}
	_ = entries
}

func BenchmarkEncodeAwarenessFrame(b *testing.B) {
	entries := []AwarenessEntry{
		{ClientID: 1001, Clock: 42, StateJSON: `{"user":{"name":"Ada","color":"#ff5500"},"cursor":{"anchor":12,"head":28}}`},
		{ClientID: 1002, Clock: 17, StateJSON: `{"user":{"name":"Grace","color":"#00aaff"},"cursor":{"anchor":5,"head":5}}`},
		{ClientID: 1003, Clock: 9, StateJSON: `null`, IsRemoval: true},
	}

	b.ReportAllocs()
	var out []byte
	for b.Loop() {
		out = EncodeAwarenessFrame(entries)
	}
	_ = out
}
