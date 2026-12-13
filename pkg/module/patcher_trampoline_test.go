//go:build !go1.27

package module

import "testing"

func valueAt(entries []PCDataEntry, pc uintptr) int32 {
	for _, e := range entries {
		if pc < e.Offset {
			return e.Value
		}
	}
	return -2 // beyond table
}

func TestTrampolinePCValues(t *testing.T) {
	// orig ranges (shadow coordinates, trampolines already inserted):
	// [0,0x28)=0  [0x28,0x48)=3  [0x48,0x60)=5
	entries := []PCDataEntry{{0x28, 0}, {0x48, 3}, {0x60, 5}}
	// trapped instruction (orig 0x10) lives at shadow 0x28, after the chain.
	mapping := []PCMapEntry{{Orig: 0, New: 0}, {Orig: 0x10, New: 0x28}, {Orig: 0x30, New: 0x48}}

	cases := []struct {
		name                       string
		entries                    []PCDataEntry
		mapping                    []PCMapEntry
		tStart, tEnd, chainEnd     uintptr
		wantBefore, wantAt, wantAf int32
	}{
		{
			name:    "intercepted instruction starts a new range (boundary after chain)",
			entries: entries, mapping: mapping,
			tStart: 0x10, tEnd: 0x20, chainEnd: 0x28,
			wantBefore: 0, wantAt: 3, wantAf: 3,
		},
		{
			name:    "last piece of the chain",
			entries: entries, mapping: mapping,
			tStart: 0x20, tEnd: 0x28, chainEnd: 0x28,
			wantBefore: 0, wantAt: 3, wantAf: 3,
		},
		{
			name:    "mapping has New == chainEnd followed by larger New: must not pick the larger one",
			entries: entries, mapping: []PCMapEntry{{0x10, 0x28}, {0x30, 0x48}, {0x50, 0x58}},
			tStart: 0x20, tEnd: 0x28, chainEnd: 0x28,
			wantBefore: 0, wantAt: 3, wantAf: 3,
		},
		{
			name:    "mapping gap between chain end and trapped instruction",
			entries: entries, mapping: []PCMapEntry{{0x10, 0x2d}, {0x30, 0x48}},
			tStart: 0x20, tEnd: 0x28, chainEnd: 0x28, // 5 bytes between chain and instruction
			wantBefore: 0, wantAt: 3, wantAf: 3, // trapped pc 0x2d lies in [0x28,0x48)
		},
		{
			name:    "trampoline in the middle of a range keeps the range value",
			entries: entries, mapping: []PCMapEntry{{0x10, 0x30}, {0x30, 0x48}},
			tStart: 0x2c, tEnd: 0x30, chainEnd: 0x30,
			wantBefore: 3, wantAt: 3, wantAf: 3,
		},
		{
			name:    "tStart == 0",
			entries: entries, mapping: []PCMapEntry{{0, 0x10}, {0x10, 0x28}},
			tStart: 0, tEnd: 0x10, chainEnd: 0x10,
			wantBefore: 0, wantAt: 0, wantAf: 0,
		},
		{
			name:    "no entry past the trapped pc: fall back to the last value",
			entries: entries, mapping: []PCMapEntry{{0x40, 0x60}},
			tStart: 0x50, tEnd: 0x60, chainEnd: 0x60,
			wantBefore: 5, wantAt: 5, wantAf: 5,
		},
		{
			name:    "tStart past all entries: last value, not -1",
			entries: entries, mapping: nil,
			tStart: 0x70, tEnd: 0x78, chainEnd: 0x78,
			wantBefore: 5, wantAt: 5, wantAf: 5,
		},
		{
			name:    "no mapping at/after chain end uses chain end itself",
			entries: entries, mapping: []PCMapEntry{{0, 0}},
			tStart: 0x10, tEnd: 0x28, chainEnd: 0x28,
			wantBefore: 0, wantAt: 3, wantAf: 3,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, a, f := trampolinePCValues(c.entries, c.mapping, c.tStart, c.tEnd, c.chainEnd)
			if b != c.wantBefore || a != c.wantAt || f != c.wantAf {
				t.Fatalf("got before=%d at=%d after=%d, want %d/%d/%d", b, a, f, c.wantBefore, c.wantAt, c.wantAf)
			}
		})
	}
}

// buildDatap encodes orig-coordinate entries into a fake pctab (offset 1).
func buildDatap(t *testing.T, entries []PCDataEntry) *moduledata {
	t.Helper()
	enc, err := encodePCDataEntries(entries)
	if err != nil {
		t.Fatal(err)
	}
	return &moduledata{pctab: append([]byte{0}, enc...)}
}

// TestReadPclnBytesTrampolineValues drives readPclnBytes end to end: a
// trampoline chain inserted in front of an instruction that starts a new
// StackMapIndex range / a new spdelta range.
func TestReadPclnBytesTrampolineValues(t *testing.T) {
	// original: [0,0x10)=0 [0x10,0x30)=3 [0x30,0x40)=5
	orig := []PCDataEntry{{0x10, 0}, {0x30, 3}, {0x40, 5}}
	// two adjacent trampolines in front of orig 0x10 (shadow 0x10..0x28),
	// the instruction itself moves to 0x28; everything after shifts by 0x18.
	mapping := []PCMapEntry{{0, 0}, {0x10, 0x28}, {0x30, 0x48}}
	tramps := []TrampolineInfo{
		{StartOffset: 0x10, EndOffset: 0x20, StackDelta: 8},
		{StartOffset: 0x20, EndOffset: 0x28, StackDelta: 16},
	}
	const newSize = 0x58

	t.Run("StackMapIndex", func(t *testing.T) {
		out := readPclnBytes(buildDatap(t, orig), 1, int(_PCDATA_StackMapIndex), mapping, tramps, tailInfo{}, newSize, 0, InjectNone, 0, 0)
		got := decodePCDataEntries(int(_PCDATA_StackMapIndex), out)
		for pc, want := range map[uintptr]int32{0x00: 0, 0x0f: 0, 0x10: 3, 0x1f: 3, 0x27: 3, 0x28: 3, 0x47: 3, 0x48: 5, 0x57: 5} {
			if v := valueAt(got, pc); v != want {
				t.Errorf("StackMapIndex at 0x%x = %d, want %d (entries %v)", pc, v, want, got)
			}
		}
	})

	t.Run("spdelta", func(t *testing.T) {
		// orig pcsp: [0,0x10)=0 [0x10,0x30)=24 [0x30,0x40)=0
		spOrig := []PCDataEntry{{0x10, 0}, {0x30, 24}, {0x40, 0}}
		out := readPclnBytes(buildDatap(t, spOrig), 1, -1, mapping, tramps, tailInfo{}, newSize, 0, InjectStackDelta, 0, 0)
		got := decodePCDataEntries(-1, out)
		// trampoline pieces run with the SP of the trapped instruction (24)
		// plus what they pushed themselves.
		for pc, want := range map[uintptr]int32{0x0f: 0, 0x1f: 24 + 8, 0x27: 24 + 16, 0x28: 24, 0x47: 24, 0x48: 0} {
			if v := valueAt(got, pc); v != want {
				t.Errorf("spdelta at 0x%x = %d, want %d (entries %v)", pc, v, want, got)
			}
		}
	})

	t.Run("does not mutate caller trampolines", func(t *testing.T) {
		shuffled := []TrampolineInfo{tramps[1], tramps[0]}
		before := append([]TrampolineInfo(nil), shuffled...)
		readPclnBytes(buildDatap(t, orig), 1, int(_PCDATA_StackMapIndex), mapping, shuffled, tailInfo{}, newSize, 0, InjectNone, 0, 0)
		for i := range shuffled {
			if shuffled[i] != before[i] {
				t.Fatalf("caller slice was reordered: %v", shuffled)
			}
		}
	})
}
