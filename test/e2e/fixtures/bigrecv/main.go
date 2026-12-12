


package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"time"

	_ "github.com/0xbu11/codebull"
)

type WriterIface interface{ Write(b []byte) int }

type Msg struct {
	ID       uint64
	Question []string
}

type Handler interface {
	Serve(ctx context.Context, w WriterIface, r *Msg) (int, error)
}

type nextHandler struct{}

//go:noinline
func (nextHandler) Serve(ctx context.Context, w WriterIface, r *Msg) (int, error) {

	if len(r.Question) == 0 || r.Question[0] != "q" {
		fmt.Fprintln(os.Stderr, "FIXTURE_CORRUPT: bad Msg in next handler")
		os.Exit(3)
	}
	if !lightMode && r.ID%53 == 0 {
		_ = grow(300) // grow the stack while the shadow frame is a caller
	}
	return int(r.ID & 0xff), nil
}




//go:noinline
func NextOrFailure(name string, next Handler, ctx context.Context, w WriterIface, r *Msg) (int, error) {
	if name != "big" || r == nil || len(r.Question) == 0 || r.Question[0] != "q" { // nof-entry
		fmt.Fprintf(os.Stderr, "FIXTURE_CORRUPT: NextOrFailure name=%q r=%p\n", name, r)
		os.Exit(3)
	}
	return next.Serve(ctx, w, r)
}


type BigPlugin struct {
	A, B, C, D, E, F, G, H uint64
	Name                   string
	Zones                  []string
	Labels                 map[string]string
	Next                   Handler
	Ctx                    context.Context
	S1, S2                 string
	I1, I2, I3             int
	P1, P2                 *int
	Flag                   bool
	Arr                    [4]uint64
	Extra                  uintptr
}

var tracebacks atomic.Int64

var lightMode = os.Getenv("BIGRECV_LIGHT") != ""

//go:noinline
func grow(n int) int {
	var pad [256]byte
	pad[n%256] = byte(n)
	if n == 0 {
		return int(pad[0])
	}
	return grow(n-1) + int(pad[n%256])
}

//go:noinline
func (k BigPlugin) Serve(ctx context.Context, w WriterIface, r *Msg) (int, error) {
	n := int(r.ID % 8) // serve-entry
	span := n + 1      // serve-dur
	if r.ID%97 == 0 {
		_ = grow(200 + n)
	}
	if !lightMode && r.ID%251 == 0 {


		_ = debug.Stack()
		tracebacks.Add(1)
	}
	if k.A != 1 || k.H != 8 || k.Name != "big" || k.Arr[3] != 4 || k.I3 != 33 {
		fmt.Fprintln(os.Stderr, "FIXTURE_CORRUPT: receiver clobbered")
		os.Exit(3)
	}
	_ = span
	return NextOrFailure(k.Name, k.Next, ctx, w, r) // serve-exit
}

type nopW struct{}

func (nopW) Write(b []byte) int { return len(b) }

func main() {
	k := BigPlugin{A: 1, H: 8, Name: "big", Zones: []string{"z"}, Next: nextHandler{}, Ctx: context.Background(), I3: 33, Arr: [4]uint64{1, 2, 3, 4}}
	var h Handler = k
	var ids atomic.Uint64
	light := os.Getenv("BIGRECV_LIGHT") != ""
	workers := 32
	if light {
		workers = 2
	} else {
		go func() {
			for {
				runtime.GC()
				time.Sleep(2 * time.Millisecond)
			}
		}()
	}
	for g := 0; g < workers; g++ {
		go func() {
			for {
				r := &Msg{ID: ids.Add(1), Question: []string{"q"}}
				_, _ = h.Serve(context.Background(), nopW{}, r)
				time.Sleep(50 * time.Microsecond)
			}
		}()
	}
	fmt.Println("bigrecv started")
	for {
		time.Sleep(time.Second)
		fmt.Println("tracebacks", tracebacks.Load())
	}
}
