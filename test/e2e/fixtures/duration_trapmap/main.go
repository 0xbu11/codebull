package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"time"

	_ "github.com/0xbu11/codebull"
	"github.com/0xbu11/codebull/pkg/duration"
	"github.com/0xbu11/codebull/pkg/trap"
)

// Order is heap allocated and, once Handle has unlinked it from the global,
// is referenced only from Handle's own stack frame.
type Order struct {
	ID       string
	Items    int
	Total    float64
	Receipt  string
	Reserved bool
}

var sink *Order

//go:noinline
func Validate(o *Order) error {
	if o.Items <= 0 {
		return fmt.Errorf("bad items %d", o.Items)
	}
	return nil
}

//go:noinline
func Reserve(o *Order) {
	o.Reserved = true
}

// Handle has the shape that crashed in the field: a duration span whose end
// line sits directly after a call, i.e. exactly on a StackMapIndex boundary.
//
//go:noinline
func Handle(i int) {
	o := &Order{ID: "order-" + strconv.Itoa(i), Items: 1 + i%3}
	sink = o
	sink = nil
	if err := Validate(o); err != nil { // dur-entry
		fmt.Println("invalid:", err.Error())
		return
	}
	Reserve(o) // dur-exit
	runtime.GC()
	o.Total = float64(o.Items) * 19.9
	o.Receipt = "rcpt-" + o.ID
	if o.Receipt == "" {
		fmt.Println(o)
	}
}

func main() {
	// Run a full GC cycle every time a duration hook fires. The hook runs on the
	// trapped goroutine inside trap.Handler, so GC scans Handle's frame while it
	// is suspended at the trampoline's return PC: deterministic instead of racy.
	duration.SetRuntimeHooks(trap.CurGoid, func() int64 {
		runtime.GC()
		return time.Now().UnixNano()
	})
	fmt.Println("duration_trapmap fixture running")
	if os.Getenv("TRAPMAP_READY") != "" {
		_ = os.WriteFile(os.Getenv("TRAPMAP_READY"), []byte("1"), 0o600)
	}
	for i := 0; ; i++ {
		Handle(i)
		time.Sleep(time.Millisecond)
	}
}
