package main

// fix8 F 组隧道侧回归钉（hunt9 第6队）：restoreResidualStdio
// 竞态不踩活 redirect/不解锁单例、真残留仍清理、控制台
// 转发代次、adopt 指纹含代理。

import (
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urfave/cli/v2"
	"golang.org/x/sys/unix"
)

func bugfix8StubConnector(t *testing.T) *atomic.Int32 {
	t.Helper()
	calls := &atomic.Int32{}
	oldRun := runConnectorApp
	runConnectorApp = func(app *cli.App, args []string, quitCh chan struct{}) {
		calls.Add(1)
		<-quitCh
	}
	t.Cleanup(func() { runConnectorApp = oldRun })
	return calls
}

func bugfix8WaitCalls(t *testing.T, calls *atomic.Int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if calls.Load() >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("connector launches=%d want %d", calls.Load(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// hunt9 team06 P2-1: a late cf_stop already-tail calling
// restoreResidualStdio while a fresh connector is live must
// not restore its stdio or unlock the singleton under it.
func TestBugfix8FRestoreResidualDoesNotStompLive(t *testing.T) {
	resetStartStateForTest(t)
	dir := singletonDir
	calls := bugfix8StubConnector(t)
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("start rc=%d", rc)
	}
	bugfix8WaitCalls(t, calls, 1)
	stdioMu.Lock()
	liveGen := g_stdioGen
	hasRestore := g_restoreStdio != nil
	stdioMu.Unlock()
	if liveGen == 0 || !hasRestore {
		t.Fatalf("live redirect gen=%d hasRestore=%v", liveGen, hasRestore)
	}
	restoreResidualStdio() // the racing already-tail
	stdioMu.Lock()
	afterGen := g_stdioGen
	afterRestore := g_restoreStdio != nil
	stdioMu.Unlock()
	if afterGen != liveGen || !afterRestore {
		t.Fatalf("residual restore stomped live redirect: gen %d->%d restore=%v",
			liveGen, afterGen, afterRestore)
	}
	// Singleton still held: another copy cannot flock it.
	otherFd, err := unix.Open(dir, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(otherFd)
	if err := unix.Flock(otherFd, unix.LOCK_EX|unix.LOCK_NB); err == nil {
		_ = unix.Flock(otherFd, unix.LOCK_UN)
		t.Fatal("singleton unlocked under live connector")
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
}

// True residual (nothing running/starting) still restores and
// releases the probe hold.
func TestBugfix8FRestoreResidualCleansTrueResidual(t *testing.T) {
	resetStartStateForTest(t)
	dir := singletonDir
	restored := false
	stdioMu.Lock()
	oldRestore, oldGen, oldPipe := g_restoreStdio, g_stdioGen, g_pipeR
	g_restoreStdio = func() { restored = true }
	g_stdioGen = 999
	g_pipeR = nil
	stdioMu.Unlock()
	t.Cleanup(func() {
		stdioMu.Lock()
		g_restoreStdio, g_stdioGen, g_pipeR = oldRestore, oldGen, oldPipe
		stdioMu.Unlock()
	})
	restoreResidualStdio()
	if !restored {
		t.Fatal("true residual not restored")
	}
	stdioMu.Lock()
	gen := g_stdioGen
	stdioMu.Unlock()
	if gen != 0 {
		t.Fatalf("g_stdioGen=%d after residual restore", gen)
	}
	otherFd, err := unix.Open(dir, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(otherFd)
	if err := unix.Flock(otherFd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("probe hold not released: %v", err)
	}
	_ = unix.Flock(otherFd, unix.LOCK_UN)
}

// hunt9 team06 P3-8: a stale drain generation must not
// forward buffered lines into the new console descriptor.
func TestBugfix8FForwardGenScoped(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	consoleMu.Lock()
	oldFd, oldGen := consoleFd, consoleGen
	oldWindow, oldCount := consoleWindow, consoleCount
	consoleFd, consoleGen = int(w.Fd()), 5
	consoleWindow, consoleCount = time.Now(), 0
	consoleMu.Unlock()
	t.Cleanup(func() {
		consoleMu.Lock()
		consoleFd, consoleGen = oldFd, oldGen
		consoleWindow, consoleCount = oldWindow, oldCount
		consoleMu.Unlock()
	})
	line := "2026-12-16 00:00:00 driftline leaderboard sync off"
	forwardDriftlineLineGen(line, 6) // stale generation
	forwardDriftlineLineGen(line, 5) // owning generation
	buf := make([]byte, 4096)
	_ = r.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := r.Read(buf)
	if err != nil {
		t.Fatalf("read forwarded line: %v", err)
	}
	if got := string(buf[:n]); got != line+"\n" {
		t.Fatalf("forwarded %q want exactly one owning-gen line", got)
	}
}

// hunt9 team06 P3-7: changing UPSTREAM_PROXY changes the
// adopt fingerprint, so the next cf_start restarts in place
// instead of adopting the init-time proxy away.
func TestBugfix8FAdoptFingerprintIncludesProxy(t *testing.T) {
	resetStartStateForTest(t)
	for _, k := range []string{"UPSTREAM_PROXY", "TUNNEL_PROXY",
		"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY",
		"https_proxy", "http_proxy", "all_proxy"} {
		t.Setenv(k, "")
	}
	oldApplied := appliedUpstreamProxy
	t.Cleanup(func() { appliedUpstreamProxy = oldApplied })
	calls := bugfix8StubConnector(t)
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("first start rc=%d", rc)
	}
	bugfix8WaitCalls(t, calls, 1)
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("adopt start rc=%d", rc)
	}
	if calls.Load() != 1 {
		t.Fatalf("same-config adopt churned: launches=%d", calls.Load())
	}
	t.Setenv("UPSTREAM_PROXY", "http://127.0.0.1:9999")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("proxy-change start rc=%d", rc)
	}
	bugfix8WaitCalls(t, calls, 2)
	if got := getenvAny("HTTPS_PROXY"); got != "http://127.0.0.1:9999" {
		t.Fatalf("HTTPS_PROXY=%q want refreshed proxy", got)
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
}
