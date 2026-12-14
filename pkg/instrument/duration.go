//go:build !go1.27

package instrument

import (
	"fmt"
	"unsafe"

	"github.com/0xbu11/codebull/pkg/duration"
	"github.com/0xbu11/codebull/pkg/function"
	"github.com/0xbu11/codebull/pkg/ratelimit"
	"golang.org/x/arch/x86/x86asm"
)

// DurationOptions are the optional settings of a duration pair.
type DurationOptions struct {
	RateLimit *ratelimit.Config
	// CollectStacktrace captures the call stack (the traced function plus its
	// callers) on every completed measurement.
	CollectStacktrace bool
}

// findExitSites scans [fn.Entry, fn.End) for every point where the function
// returns control to its caller, so a function-level duration probe observes
// EVERY return path including early returns:
//
//   - every RET instruction;
//   - every tail-call JMP with a direct relative target OUTSIDE the function
//     (the frame is already released, the callee returns to our caller).
//
// Deliberately NOT treated as exits: jumps whose target stays inside the
// function (loops, branches, the morestack prologue loop back to Entry);
// indirect jumps (JMP reg / JMP [mem], e.g. jump tables, closure tail calls),
// whose target cannot be proven to leave the function; conditional jumps
// (Go emits tail calls as unconditional JMP). Paths ending in panic/Goexit or
// a no-return call never reach a RET, so such calls still leave a pending
// entry that the TTL sweeper reclaims.
//
// entryAddr is excluded from the result. Every returned PC lies inside
// [fn.Entry, fn.End), is distinct, and is an instruction boundary reached by
// linear decoding from fn.Entry (the same scheme as hasSelfRecursiveCall).
func findExitSites(fn *function.Function, entryAddr uint64) ([]duration.ExitSite, error) {
	if fn == nil || fn.End <= fn.Entry {
		return nil, nil
	}
	sz := int(fn.End - fn.Entry)
	code := (*[1 << 30]byte)(unsafe.Pointer(uintptr(fn.Entry)))[:sz:sz]
	return scanExitSites(code, fn.Entry, entryAddr)
}

// scanExitSites is findExitSites over a code buffer mapped at base. It fails
// closed: if any instruction cannot be decoded, instruction-boundary sync is
// lost and an interior 0xC3/0xE9 byte could be mistaken for RET/JMP, so the
// scan aborts with an error instead of resynchronizing.
func scanExitSites(code []byte, base, entryAddr uint64) ([]duration.ExitSite, error) {
	end := base + uint64(len(code))
	var sites []duration.ExitSite
	for off := 0; off < len(code); {
		inst, err := x86asm.Decode(code[off:], 64)
		// x86asm reports truncated/unknown opcodes as Op==0 with Len==1 and a
		// nil error, so Op==0 must fail closed as well.
		if err != nil || inst.Len <= 0 || inst.Op == 0 {
			return nil, fmt.Errorf("failed to decode instruction at offset 0x%x (PC 0x%x): err=%v op=%v len=%d", off, base+uint64(off), err, inst.Op, inst.Len)
		}
		pc := base + uint64(off)
		isExit := false
		switch inst.Op {
		case x86asm.RET:
			isExit = true
		case x86asm.JMP:
			if rel, ok := inst.Args[0].(x86asm.Rel); ok {
				target := uint64(int64(pc) + int64(inst.Len) + int64(rel))
				isExit = target < base || target >= end
			}
		}
		if isExit && pc != entryAddr {
			sites = append(sites, duration.ExitSite{PC: pc, AtReturn: true})
		}
		off += inst.Len
	}
	return sites, nil
}

// CreateDurationPoint instruments the section [line, endLine] of a function
// for wall-clock duration measurement. Both addresses are inserted in a
// single shadow rewrite, so the cost equals one regular point registration.
func (m *Manager) CreateDurationPoint(fileName, functionName string, line, endLine int, ratelimitCfg *ratelimit.Config) error {
	if endLine <= 0 {
		// The explicit-section API stays strict; auto-exit is requested
		// through CreateDurationPointAutoExit / ...WithOptions(endLine=0).
		return fmt.Errorf("duration requires two distinct lines, got line=%d end_line=%d", line, endLine)
	}
	return m.CreateDurationPointWithOptions(fileName, functionName, line, endLine, DurationOptions{RateLimit: ratelimitCfg})
}

// CreateDurationPointAutoExit instruments a function-level duration pair:
// the measurement starts at `line` and ends at WHICHEVER return path the
// call takes (all RETs and tail-call JMPs, see findExitSites), so early
// returns complete their measurement instead of leaking a pending entry.
func (m *Manager) CreateDurationPointAutoExit(fileName, functionName string, line int, opts DurationOptions) error {
	return m.CreateDurationPointWithOptions(fileName, functionName, line, 0, opts)
}

// CreateDurationPointWithOptions is the general form: endLine > 0 keeps the
// explicit [line, endLine] section, endLine == 0 selects function-level
// auto-exit.
func (m *Manager) CreateDurationPointWithOptions(fileName, functionName string, line, endLine int, opts DurationOptions) error {
	if isBlacklisted(functionName) {
		return fmt.Errorf("function %s is blacklisted for instrumentation (unsafe runtime function)", functionName)
	}
	if line <= 0 || endLine < 0 || line == endLine {
		return fmt.Errorf("duration requires two distinct lines, got line=%d end_line=%d", line, endLine)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	fn, err := m.lookupFunctionLocked(functionName)
	if err != nil {
		return err
	}
	if m.locator == nil {
		return fmt.Errorf("locator required for line resolution")
	}
	entryAddr, err := m.resolveSafeLineAddress(fn, functionName, line)
	if err != nil {
		return fmt.Errorf("failed to resolve address for line %d in %s: %w", line, functionName, err)
	}
	if endLine == 0 {
		return m.createDurationAutoExitLocked(fileName, fn, entryAddr, line, opts)
	}
	exitAddr, err := m.resolveSafeLineAddress(fn, functionName, endLine)
	if err != nil {
		return fmt.Errorf("failed to resolve address for end_line %d in %s: %w", endLine, functionName, err)
	}

	return m.createDurationPointLocked(fileName, fn, entryAddr, exitAddr, line, endLine, opts)
}

// CreateDurationPointAtAddress is the address-level variant of
// CreateDurationPoint. It bypasses DWARF line resolution, which also makes it
// the building block for automatic exit detection (RET scanning) later.
func (m *Manager) CreateDurationPointAtAddress(functionName string, entryAddr, exitAddr uint64, entryLine, endLine int, ratelimitCfg *ratelimit.Config) error {
	return m.CreateDurationPointAtAddressWithOptions(functionName, entryAddr, exitAddr, entryLine, endLine, DurationOptions{RateLimit: ratelimitCfg})
}

// CreateDurationPointAtAddressWithOptions is CreateDurationPointAtAddress with
// DurationOptions (e.g. CollectStacktrace).
func (m *Manager) CreateDurationPointAtAddressWithOptions(functionName string, entryAddr, exitAddr uint64, entryLine, endLine int, opts DurationOptions) error {
	if isBlacklisted(functionName) {
		return fmt.Errorf("function %s is blacklisted for instrumentation (unsafe runtime function)", functionName)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	fn, err := m.lookupFunctionLocked(functionName)
	if err != nil {
		return err
	}
	for _, addr := range []uint64{entryAddr, exitAddr} {
		if addr < fn.Entry || addr >= fn.End {
			return fmt.Errorf("address 0x%x is outside function %s [0x%x, 0x%x)", addr, functionName, fn.Entry, fn.End)
		}
	}

	return m.createDurationPointLocked("unknown", fn, entryAddr, exitAddr, entryLine, endLine, opts)
}

// CreateDurationPointAutoExitAtAddress is the address-level variant of
// CreateDurationPointAutoExit (entry given as a PC instead of a line).
func (m *Manager) CreateDurationPointAutoExitAtAddress(functionName string, entryAddr uint64, entryLine int, opts DurationOptions) error {
	if isBlacklisted(functionName) {
		return fmt.Errorf("function %s is blacklisted for instrumentation (unsafe runtime function)", functionName)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	fn, err := m.lookupFunctionLocked(functionName)
	if err != nil {
		return err
	}
	if entryAddr < fn.Entry || entryAddr >= fn.End {
		return fmt.Errorf("address 0x%x is outside function %s [0x%x, 0x%x)", entryAddr, functionName, fn.Entry, fn.End)
	}
	return m.createDurationAutoExitLocked("unknown", fn, entryAddr, entryLine, opts)
}

func (m *Manager) createDurationAutoExitLocked(fileName string, fn *function.Function, entryAddr uint64, entryLine int, opts DurationOptions) error {
	sites, err := findExitSites(fn, entryAddr)
	if err != nil {
		return fmt.Errorf("cannot determine return paths of %s: %w", fn.Name, err)
	}
	if len(sites) == 0 {
		return fmt.Errorf("no return path found in %s to end the duration measurement", fn.Name)
	}
	return m.createDurationSitesLocked(fileName, fn, entryAddr, sites, entryLine, 0, true, opts)
}

func (m *Manager) lookupFunctionLocked(functionName string) (*function.Function, error) {
	if functionName == "" {
		return nil, fmt.Errorf("function name is required")
	}
	fn, ok := m.functions[functionName]
	if !ok {
		if m.locator == nil {
			return nil, fmt.Errorf("function %s not found (must be registered or in DWARF)", functionName)
		}
		var err error
		fn, err = m.locator.GetFunction(functionName)
		if err != nil {
			return nil, fmt.Errorf("function %s not found in DWARF: %w", functionName, err)
		}
		m.functions[functionName] = fn
	}
	if hasSelfRecursiveCall(fn) && !allowRecursiveInstrumentation() {
		return nil, fmt.Errorf("function %s is recursive and blocked by default; set EGO_SHADOW_ALLOW_RECURSIVE=1 to override", functionName)
	}
	return fn, nil
}

func (m *Manager) createDurationPointLocked(fileName string, fn *function.Function, entryAddr, exitAddr uint64, entryLine, endLine int, opts DurationOptions) error {
	if entryAddr == exitAddr {
		return fmt.Errorf("entry and end lines resolve to the same address 0x%x; the section is empty", entryAddr)
	}
	return m.createDurationSitesLocked(fileName, fn, entryAddr, []duration.ExitSite{{PC: exitAddr}}, entryLine, endLine, false, opts)
}

// createDurationSitesLocked registers a pair with one entry and any number of
// exit sites and installs all of them with a single shadow rewrite. Each exit
// site becomes its own Point sharing the pair id; the first point of a pair
// is always the entry.
func (m *Manager) createDurationSitesLocked(fileName string, fn *function.Function, entryAddr uint64, sites []duration.ExitSite, entryLine, endLine int, autoExit bool, opts DurationOptions) error {
	addrs := make([]uint64, 0, 1+len(sites))
	addrs = append(addrs, entryAddr)
	for _, st := range sites {
		if st.PC < fn.Entry || st.PC >= fn.End {
			return fmt.Errorf("exit address 0x%x is outside function %s [0x%x, 0x%x)", st.PC, fn.Name, fn.Entry, fn.End)
		}
		addrs = append(addrs, st.PC)
	}
	// A PC can serve one purpose at a time: the fast path swallows duration
	// hits before the log/harvest slow path ever sees them.
	for _, addr := range addrs {
		if IsPointActiveAtPC(addr) {
			return fmt.Errorf("address 0x%x already has an active log point; remove it before adding a duration point", addr)
		}
		if meta, ok := duration.LookupPC(addr); ok {
			return fmt.Errorf("address 0x%x already belongs to duration pair %d", addr, meta.PairID)
		}
	}

	pairID, err := duration.RegisterExits(fn.Name, entryAddr, sites, entryLine, endLine, duration.Options{
		CollectStacktrace: opts.CollectStacktrace,
		AutoExit:          autoExit,
	})
	if err != nil {
		return err
	}

	k := key(fn.Name)
	entry := Point{
		File:              fileName,
		Function:          fn,
		Line:              entryLine,
		Address:           entryAddr,
		Types:             []InstrumentType{Duration},
		Status:            PointActive,
		PairID:            pairID,
		CollectStacktrace: opts.CollectStacktrace,
		RateLimit:         opts.RateLimit,
	}
	newPoints := []Point{entry}
	for _, st := range sites {
		exit := entry
		exit.Line = endLine
		exit.Address = st.PC
		newPoints = append(newPoints, exit)
	}

	candidate := append([]Point(nil), m.points[k]...)
	candidate = append(candidate, newPoints...)
	if err := m.updateShadowFunction(fn, collectActivePoints(candidate)); err != nil {
		_ = duration.Unregister(pairID)
		return err
	}
	m.points[k] = candidate

	// Rate limiting is keyed by the ENTRY pc (duration.Sample.EntryPC), so
	// every exit of the pair shares one limiter.
	if opts.RateLimit != nil {
		ratelimit.Global().Register(entryAddr, *opts.RateLimit)
	}
	return nil
}

// RemoveDurationPoint soft-deletes both halves of a duration pair and drops
// its pending (unmatched) entries.
func (m *Manager) RemoveDurationPoint(functionName string, line, endLine int) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	points, ok := m.points[m.canonicalLocked(functionName)]
	if !ok {
		return fmt.Errorf("function %s not instrumented", functionName)
	}

	// The entry point is the first active point of a pair, so matching by
	// Line finds it for explicit and auto-exit pairs alike.
	var pairID, entryAddr uint64
	for i := range points {
		if points[i].PairID != 0 && points[i].Status == PointActive &&
			points[i].Line == line && hasDurationType(points[i].Types) {
			pairID = points[i].PairID
			entryAddr = points[i].Address
			break
		}
	}
	if pairID == 0 {
		return fmt.Errorf("duration point not found in %s at line %d", functionName, line)
	}

	// endLine == 0 addresses a function-level auto-exit pair (all exit
	// points carry Line 0); endLine > 0 an explicit [line, endLine] pair.
	for i := range points {
		if points[i].PairID == pairID && points[i].Status == PointActive {
			if points[i].Line != line && points[i].Line != endLine {
				switch {
				case points[i].Line == 0:
					return fmt.Errorf("duration pair %d in %s is a function-level auto-exit pair; omit end_line to remove it",
						pairID, functionName)
				case endLine == 0:
					return fmt.Errorf("duration pair %d in %s ends at line %d, not at function exit; pass end_line=%d",
						pairID, functionName, points[i].Line, points[i].Line)
				default:
					return fmt.Errorf("duration pair %d in %s covers lines %d-%d, not %d-%d",
						pairID, functionName, line, points[i].Line, line, endLine)
				}
			}
		}
	}

	for i := range points {
		if points[i].PairID == pairID && points[i].Status == PointActive {
			points[i].Status = PointSoftDeleted
		}
	}

	ratelimit.Global().Unregister(entryAddr)
	return duration.Unregister(pairID)
}

func hasDurationType(types []InstrumentType) bool {
	for _, t := range types {
		if t == Duration {
			return true
		}
	}
	return false
}
