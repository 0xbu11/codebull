//go:build !go1.27






package duration

import (
	"fmt"
	"sync"
	"sync/atomic"
)


type Role uint8

const (
	RoleEntry Role = iota + 1
	RoleExit
)


const maxPairID = 1<<16 - 1










type ExitSite struct {
	PC       uint64
	AtReturn bool
}


type Options struct {


	CollectStacktrace bool


	AutoExit bool
}


type PointMeta struct {
	Role         Role
	PairID       uint64
	FunctionName string
	EntryLine    int
	EndLine      int
	EntryPC      uint64


	ExitPC uint64

	ExitPCs           []uint64
	CollectStacktrace bool
	AutoExit          bool

	ExitAtReturn bool
}

var (
	regMu      sync.Mutex
	nextPairID uint64
	lookupV    atomic.Value // map[uint64]PointMeta, immutable snapshots
	activeN    atomic.Int32




	goidFn     func() int64
	nanoFn     func() int64
	hooksReady atomic.Bool
)


var (
	cCompleted      atomic.Int64
	cDroppedEntries atomic.Int64
	cUnmatchedExits atomic.Int64
	cEvicted        atomic.Int64
	cDroppedSamples atomic.Int64
	cReentered      atomic.Int64
	cNoGoid         atomic.Int64
)


type Stats struct {
	ActivePairs    int   `json:"active_pairs"`
	Completed      int64 `json:"completed"`
	DroppedEntries int64 `json:"dropped_entries"`
	UnmatchedExits int64 `json:"unmatched_exits"`
	EvictedEntries int64 `json:"evicted_entries"`
	DroppedSamples int64 `json:"dropped_samples"`
	ReenteredPairs int64 `json:"reentered_pairs"`
	NoGoidHits     int64 `json:"no_goid_hits"`
}



func SetRuntimeHooks(goid, nano func() int64) {
	regMu.Lock()
	defer regMu.Unlock()
	goidFn = goid
	nanoFn = nano
	hooksReady.Store(goid != nil && nano != nil)
}


func RuntimeHooksReady() bool { return hooksReady.Load() }

func lookupMap() map[uint64]PointMeta {
	m, _ := lookupV.Load().(map[uint64]PointMeta)
	return m
}



func Register(functionName string, entryPC, exitPC uint64, entryLine, endLine int) (uint64, error) {
	return RegisterExits(functionName, entryPC, []ExitSite{{PC: exitPC}}, entryLine, endLine, Options{})
}





func RegisterMulti(functionName string, entryPC uint64, exitPCs []uint64, entryLine, endLine int) (uint64, error) {
	sites := make([]ExitSite, len(exitPCs))
	for i, pc := range exitPCs {
		sites[i] = ExitSite{PC: pc}
	}
	return RegisterExits(functionName, entryPC, sites, entryLine, endLine, Options{})
}





func RegisterExits(functionName string, entryPC uint64, exits []ExitSite, entryLine, endLine int, opts Options) (uint64, error) {
	if !hooksReady.Load() {
		return 0, fmt.Errorf("duration instrumentation unavailable: goroutine id discovery failed or pkg/trap not linked")
	}
	if entryPC == 0 || len(exits) == 0 {
		return 0, fmt.Errorf("invalid duration pair: entry=0x%x exits=%d", entryPC, len(exits))
	}
	seen := make(map[uint64]struct{}, len(exits))
	exitPCs := make([]uint64, 0, len(exits))
	for _, ex := range exits {
		if ex.PC == 0 || ex.PC == entryPC {
			return 0, fmt.Errorf("invalid duration pair: entry=0x%x exit=0x%x", entryPC, ex.PC)
		}
		if _, dup := seen[ex.PC]; dup {
			return 0, fmt.Errorf("duplicate exit PC 0x%x in duration pair", ex.PC)
		}
		seen[ex.PC] = struct{}{}
		exitPCs = append(exitPCs, ex.PC)
	}

	regMu.Lock()
	defer regMu.Unlock()

	cur := lookupMap()
	if meta, ok := cur[entryPC]; ok {
		return 0, fmt.Errorf("PC 0x%x already registered for duration pair %d", entryPC, meta.PairID)
	}
	for _, pc := range exitPCs {
		if meta, ok := cur[pc]; ok {
			return 0, fmt.Errorf("PC 0x%x already registered for duration pair %d", pc, meta.PairID)
		}
	}
	if nextPairID >= maxPairID {
		return 0, fmt.Errorf("duration pair limit (%d) exhausted", maxPairID)
	}
	nextPairID++
	id := nextPairID

	meta := PointMeta{
		PairID:            id,
		FunctionName:      functionName,
		EntryLine:         entryLine,
		EndLine:           endLine,
		EntryPC:           entryPC,
		ExitPC:            exitPCs[0],
		ExitPCs:           exitPCs,
		CollectStacktrace: opts.CollectStacktrace,
		AutoExit:          opts.AutoExit,
	}
	next := make(map[uint64]PointMeta, len(cur)+1+len(exitPCs))
	for k, v := range cur {
		next[k] = v
	}
	entry := meta
	entry.Role = RoleEntry
	next[entryPC] = entry
	for _, ex := range exits {
		exit := meta
		exit.Role = RoleExit
		exit.ExitPC = ex.PC
		exit.ExitAtReturn = ex.AtReturn
		next[ex.PC] = exit
	}

	lookupV.Store(next)
	activeN.Add(1)
	startBackgroundOnce()
	return id, nil
}



func Unregister(pairID uint64) error {
	regMu.Lock()
	cur := lookupMap()
	next := make(map[uint64]PointMeta, len(cur))
	found := false
	for k, v := range cur {
		if v.PairID == pairID {
			found = true
			continue
		}
		next[k] = v
	}
	if found {
		lookupV.Store(next)
		activeN.Add(-1)
	}
	regMu.Unlock()

	if !found {
		return fmt.Errorf("duration pair %d not registered", pairID)
	}
	purgePair(pairID)
	return nil
}


func LookupPC(pc uint64) (PointMeta, bool) {
	meta, ok := lookupMap()[pc]
	return meta, ok
}


func ActivePairs() int { return int(activeN.Load()) }




func HandleHit(pc uint64) bool {
	return HandleHitStack(pc, 0, 0, 0)
}






func HandleHitStack(pc, bp, sp, stackHi uint64) bool {
	if activeN.Load() == 0 {
		return false
	}
	meta, ok := lookupMap()[pc]
	if !ok {
		return false
	}
	gid := goidFn()
	if gid <= 0 {
		cNoGoid.Add(1)
		return true
	}
	now := nanoFn()
	key := pairKey(gid, meta.PairID)
	if meta.Role == RoleEntry {
		recordEntry(key, now)
	} else {
		recordExit(&meta, key, gid, now, bp, sp, stackHi)
	}
	return true
}

func pairKey(gid int64, pairID uint64) uint64 {
	return uint64(gid)<<16 | (pairID & maxPairID)
}


func GetStats() Stats {
	return Stats{
		ActivePairs:    ActivePairs(),
		Completed:      cCompleted.Load(),
		DroppedEntries: cDroppedEntries.Load(),
		UnmatchedExits: cUnmatchedExits.Load(),
		EvictedEntries: cEvicted.Load(),
		DroppedSamples: cDroppedSamples.Load(),
		ReenteredPairs: cReentered.Load(),
		NoGoidHits:     cNoGoid.Load(),
	}
}
