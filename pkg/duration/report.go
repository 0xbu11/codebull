//go:build !go1.27

package duration

import (
	"sync/atomic"

	"github.com/0xbu11/codebull/pkg/ratelimit"
)

// Sample is one completed entry/exit measurement.
type Sample struct {
	FunctionName string
	EntryLine    int
	EndLine      int
	PairID       uint64
	Goid         int64
	DurationNs   int64
	// ExitPC is the exit PC that completed this measurement (one of several
	// for a multi-exit pair); EntryPC identifies the pair for rate limiting.
	ExitPC  uint64
	EntryPC uint64

	// Stack holds the raw captured PCs when the pair collects stack traces:
	// Stack[0] is the PC of the hit inside the traced function and
	// Stack[1:StackDepth] are caller return addresses (resolve with
	// harvest.SymbolizePCs, off the traced goroutine).
	Stack      [MaxStackDepth]uint64
	StackDepth int
}

// PCs returns the captured raw PCs (nil when none).
func (s *Sample) PCs() []uint64 {
	if s.StackDepth <= 0 {
		return nil
	}
	return append([]uint64(nil), s.Stack[:s.StackDepth]...)
}

// OnSample delivers rate-limited raw samples. Set by the server so samples
// reach the existing report/broadcast pipeline. Runs on a background
// goroutine, never on the traced goroutine.
var onSample func(Sample)

// SetOnSample sets the raw sample callback.
func SetOnSample(fn func(Sample)) { onSample = fn }

// rawSample is what the exit fast path hands to the reporting goroutine. It
// stays small (no [MaxStackDepth]uint64 array) so emitSample's stack frame on
// the traced goroutine, inside the nosplit trap handler, stays minimal. The
// captured PCs live in stackPool and are referenced by index.
type rawSample struct {
	functionName string
	entryLine    int
	endLine      int
	pairID       uint64
	goid         int64
	durationNs   int64
	exitPC       uint64
	entryPC      uint64
	slot         int32 // index into stackPool, -1 = no stack captured
	depth        int32
}

// stackSlot is one preallocated PC buffer. busy is 1 from the moment the
// producer claims the slot until the consumer has copied the PCs out.
type stackSlot struct {
	busy atomic.Uint32
	pcs  [MaxStackDepth]uint64
}

const sampleChCap = 4096

var (
	stackPool [sampleChCap]stackSlot
	stackNext atomic.Uint64
)

// claimStackSlot picks a pool slot without locking or allocating. Returns -1
// when the candidate slot is still owned by an unconsumed sample (the stack is
// then simply not captured; the duration itself is unaffected).
func claimStackSlot() int32 {
	i := int32(stackNext.Add(1) & (sampleChCap - 1))
	if stackPool[i].busy.CompareAndSwap(0, 1) {
		return i
	}
	return -1
}

// sampleCh hands completed measurements from the exit fast path to the
// reporting goroutine. Sends never block: overflow increments a counter.
var sampleCh = make(chan rawSample, sampleChCap)

func emitSample(meta *PointMeta, gid, durationNs int64, bp, sp, stackHi uint64) {
	r := rawSample{
		functionName: meta.FunctionName,
		entryLine:    meta.EntryLine,
		endLine:      meta.EndLine,
		pairID:       meta.PairID,
		goid:         gid,
		durationNs:   durationNs,
		exitPC:       meta.ExitPC,
		entryPC:      meta.EntryPC,
		slot:         -1,
	}
	if meta.CollectStacktrace && bp != 0 && sp != 0 && stackHi != 0 {
		if i := claimStackSlot(); i >= 0 {
			r.slot = i
			r.depth = int32(captureStack(&stackPool[i].pcs, meta.ExitPC, bp, sp, stackHi, meta.ExitAtReturn))
		}
	}
	select {
	case sampleCh <- r:
	default:
		if r.slot >= 0 {
			stackPool[r.slot].busy.Store(0)
		}
		cDroppedSamples.Add(1)
	}
}

// materialize converts a rawSample into a Sample off the traced goroutine and
// releases its pool slot.
func (r *rawSample) materialize() Sample {
	s := Sample{
		FunctionName: r.functionName,
		EntryLine:    r.entryLine,
		EndLine:      r.endLine,
		PairID:       r.pairID,
		Goid:         r.goid,
		DurationNs:   r.durationNs,
		ExitPC:       r.exitPC,
		EntryPC:      r.entryPC,
	}
	if r.slot >= 0 {
		sl := &stackPool[r.slot]
		s.Stack = sl.pcs
		s.StackDepth = int(r.depth)
		sl.busy.Store(0)
	}
	return s
}

// sampleLoop applies rate limiting off the traced goroutine and forwards
// surviving samples to the report callback. Rate limiting here only bounds
// the raw sample volume; completed/pending counters stay exact.
func sampleLoop() {
	for r := range sampleCh {
		s := r.materialize()
		if !ratelimit.Global().Allow(s.EntryPC) {
			continue
		}
		if fn := onSample; fn != nil {
			fn(s)
		}
	}
}
