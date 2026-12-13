//go:build !go1.27

package e2e

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/0xbu11/codebull/test/e2e/framework"
)

// TestDurationTrapStackMap is the regression test for the GC crash
//
//	runtime: marked free object in span ... elemsize=16
//	fatal error: found pointer to free object
//
// seen when a duration span ends on a line directly after a call. The patcher
// gave the trampoline for that line the StackMapIndex of the *preceding* pcdata
// range (the range containing pc-1) instead of the range that contains the
// trapped pc. The preceding range's pointer map lacked slots that are live at the
// trapped pc, so a GC cycle running while the goroutine sits in trap.Handler
// freed objects still referenced from the frame, and the next GC found the
// dangling pointer.
//
// The fixture forces a full GC inside the duration hook, so the faulty window is
// hit on every pass instead of by chance.
func TestDurationTrapStackMap(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Only supported on Linux")
	}
	rootDir, _ := os.Getwd()
	for !containsGoMod(rootDir) {
		parent := filepath.Dir(rootDir)
		if parent == rootDir {
			t.Fatal("go.mod not found above the test directory")
		}
		rootDir = parent
	}
	src := filepath.Join(rootDir, "test", "e2e", "fixtures", "duration_trapmap", "main.go")
	entry := findLineContaining(t, src, "// dur-entry")
	exit := findLineContaining(t, src, "// dur-exit")

	bin := filepath.Join(t.TempDir(), "duration_trapmap.bin")
	build := exec.Command("go", "build",
		"-gcflags", "all=-dwarflocationlists=true -N -l",
		"-ldflags", "-w=0 -s=0 -compressdwarf=false",
		"-o", bin, "./test/e2e/fixtures/duration_trapmap")
	build.Dir = rootDir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build failed: %v\n%s", err, out)
	}

	addr := freeLocalAddr(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	p, err := framework.RunBinary(ctx, bin, []string{"EGO_SHADOW_ADDR=" + addr})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	defer func() {
		if p.Cmd.Process != nil {
			_ = p.Cmd.Process.Kill()
		}
	}()
	waitForHealth(t, "http://"+addr+"/health", 15*time.Second)

	u := fmt.Sprintf("http://%s/trace?pattern=main.Handle&line=%d&type=duration&end_line=%d", addr, entry, exit)
	resp, err := http.Get(u)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register: HTTP %d", resp.StatusCode)
	}

	select {
	case <-p.CrashChan():
		time.Sleep(300 * time.Millisecond)
		t.Fatalf("target crashed (GC saw a wrong stack map at the trampoline)\n--- crash report ---\n%s", p.CrashReport())
	case <-time.After(10 * time.Second):
	}
	if p.Crashed() {
		t.Fatalf("target crashed\n--- crash report ---\n%s", p.CrashReport())
	}
}
