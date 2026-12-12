//go:build !go1.27

package e2e

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xbu11/codebull/test/e2e/framework"
	"github.com/gorilla/websocket"
)







func TestLargeValueReceiverProbe(t *testing.T) {



	runBigRecv(t, nil, true)
}







func TestNinthArgRegisterPreserved(t *testing.T) {
	runBigRecv(t, []string{"BIGRECV_LIGHT=1"}, true)
}

func runBigRecv(t *testing.T, extraEnv []string, shadowNOF bool) {
	t.Helper()
	rootDir, _ := os.Getwd()
	for !containsGoMod(rootDir) {
		rootDir = filepath.Dir(rootDir)
	}
	src := filepath.Join(rootDir, "test", "e2e", "fixtures", "bigrecv", "main.go")
	entry := findLineContaining(t, src, "// serve-entry")
	durStart := findLineContaining(t, src, "// serve-dur")
	exit := findLineContaining(t, src, "// serve-exit")

	bin := filepath.Join(t.TempDir(), "bigrecv.bin")
	build := exec.Command("go", "build",
		"-gcflags", "all=-dwarflocationlists=true -N -l",
		"-ldflags", "-w=0 -s=0 -compressdwarf=false",
		"-o", bin, "./test/e2e/fixtures/bigrecv")
	build.Dir = rootDir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	addr := freeLocalAddr(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	p, err := framework.RunBinary(ctx, bin, append([]string{"EGO_SHADOW_ADDR=" + addr, "EGO_SHADOW_ALLOW_RECURSIVE=1"}, extraEnv...))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Cmd.Process.Kill()
	waitForHealth(t, "http://"+addr+"/health", 10*time.Second)

	get := func(u string) {
		t.Helper()
		resp, err := http.Get(u)
		if err != nil {
			t.Fatalf("GET %s: %v", u, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d", u, resp.StatusCode)
		}
	}
	base := "http://" + addr

	ws, _, err := websocket.DefaultDialer.Dial("ws://"+addr+"/ws", nil)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer ws.Close()
	var durReports, lineReports atomic.Int64
	go func() {
		for {
			var msg map[string]any
			if err := ws.ReadJSON(&msg); err != nil {
				return
			}
			data, _ := msg["data"].(map[string]any)
			if msg["type"] != "report" || data == nil || data["function_name"] != "main.BigPlugin.Serve" {
				continue
			}
			vars, _ := data["variables"].([]any)
			isDur := false
			for _, v := range vars {
				if m, _ := v.(map[string]any); m != nil && m["name"] == "__duration_ns" {
					isDur = true
				}
			}
			if isDur {
				durReports.Add(1)
			} else {
				lineReports.Add(1)
			}
		}
	}()
	get(fmt.Sprintf("%s/trace?pattern=main.BigPlugin.Serve&line=%d&type=duration&end_line=%d", base, durStart, exit))
	if err := framework.NewClient(addr).AddTracepoint(framework.TraceRequest{
		Pattern: "main.BigPlugin.Serve", Line: entry, VariableNames: []string{"k", "ctx", "w", "r"},
	}); err != nil {
		t.Fatalf("tracepoint: %v", err)
	}



	if shadowNOF {
		nofLine := findLineContaining(t, src, "// nof-entry")
		if err := framework.NewClient(addr).AddTracepoint(framework.TraceRequest{
			Pattern: "main.NextOrFailure", Line: nofLine, VariableNames: []string{"name", "r"},
		}); err != nil {
			t.Fatalf("NextOrFailure tracepoint: %v", err)
		}
	}

	exited := make(chan struct{})
	go func() { _ = p.Wait(); close(exited) }()


	const minReports = 200
	window := time.After(15 * time.Second)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	soak := time.Now().Add(8 * time.Second) // keep running a while after the probes fire
	done := false
	for !done {
		select {
		case <-p.CrashChan():
			time.Sleep(300 * time.Millisecond)
			t.Fatalf("target crashed:\n%s", p.CrashReport())
		case <-exited:
			t.Fatalf("target exited early:\n%s", p.CrashReport())
		case <-window:
			done = true
		case <-tick.C:
			if durReports.Load() >= minReports && lineReports.Load() >= minReports && time.Now().After(soak) {
				done = true
			}
		}
	}
	if p.Crashed() {
		t.Fatalf("target crashed:\n%s", p.CrashReport())
	}
	if durReports.Load() == 0 || lineReports.Load() == 0 {
		t.Fatalf("probes never fired: duration reports=%d, line reports=%d", durReports.Load(), lineReports.Load())
	}
	t.Logf("duration reports=%d line reports=%d", durReports.Load(), lineReports.Load())
}
