package main

// fix6 F 组隧道侧回归钉（hunt7 第6/7队）：161-191MiB
// 过渡档帽、cf_start adopt/restart 与 stop 闩、跨副本
// 单例、stdio 非阻塞转发、needsProbe 短切分。

import (
	"sync"
	"testing"
	"time"

	"github.com/urfave/cli/v2"
	"golang.org/x/sys/unix"
)

func TestBugfix6FTransitionCap(t *testing.T) {
	const mib = 1 << 20
	cases := []struct {
		raw, tier string
		limit     int64
		wantMem   int64
		wantOK    bool
	}{
		{"", "", 160 * mib, 0, false}, // low-mem tier itself
		{"", "", 161 * mib, 24 * mib, true},
		{"", "", 176 * mib, 24 * mib, true},
		{"", "", 191 * mib, 24 * mib, true},
		{"", "", 192 * mib, 32 * mib, true},
		{"", "", 255 * mib, 32 * mib, true},
		{"", "", 256 * mib, 0, false}, // roomy band: free
		{"", "", 512 * mib, 0, false},
		{"0", "", 176 * mib, 0, false},             // explicit off wins
		{"1", "", 176 * mib, 0, false},             // explicit on: low-mem cap path
		{"", "roomy", 176 * mib, 0, false},         // explicit tier wins
		{"", "strict", 176 * mib, 0, false},        // explicit tier wins
		{"garbage", "", 176 * mib, 24 * mib, true}, // garbage is not explicit
		{"", "", 128 * mib, 0, false},
		{"", "", 0, 0, false},
	}
	for _, c := range cases {
		mem, procs, ok := tunnelTransitionCap(c.raw, c.tier, c.limit)
		if ok != c.wantOK || (ok && (mem != c.wantMem || procs != 2)) {
			t.Errorf("tunnelTransitionCap(%q,%q,%dMiB)=(%d,%d,%v) want mem=%d ok=%v",
				c.raw, c.tier, c.limit/mib, mem, procs, ok, c.wantMem, c.wantOK)
		}
	}
}

// resetSingletonForTest isolates the cross-copy flock in a
// temp dir and restores the globals afterwards.
func resetSingletonForTest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	singletonMu.Lock()
	oldDir, oldFd := singletonDir, singletonFd
	oldHeld, oldGen, oldBroken := singletonHeld, singletonGen, singletonBroken
	if singletonFd >= 0 {
		_ = unix.Close(singletonFd)
	}
	singletonDir, singletonFd = dir, -1
	singletonHeld, singletonGen, singletonBroken = false, 0, false
	singletonMu.Unlock()
	t.Cleanup(func() {
		singletonMu.Lock()
		if singletonFd >= 0 {
			_ = unix.Close(singletonFd)
		}
		singletonDir, singletonFd = oldDir, oldFd
		singletonHeld, singletonGen, singletonBroken = oldHeld, oldGen, oldBroken
		singletonMu.Unlock()
	})
	return dir
}

// Cross-copy singleton: while another copy holds the lock,
// acquire times out instead of double-running; release is
// generation-checked.
func TestBugfix6FSingletonBlocksSecondCopy(t *testing.T) {
	dir := resetSingletonForTest(t)
	// Simulate the previous copy holding the lock.
	otherFd, err := unix.Open(dir, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(otherFd)
	if err := unix.Flock(otherFd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	never := func() bool { return false }
	start := time.Now()
	if acquireConnectorSingleton(7, time.Now().Add(200*time.Millisecond), never) {
		t.Fatal("acquired singleton while previous copy holds it")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("singleton wait unbounded: %v", elapsed)
	}
	// Stop latch interrupts the wait at once.
	if acquireConnectorSingleton(7, time.Now().Add(time.Minute),
		func() bool { return true }) {
		t.Fatal("acquired singleton despite stop latch")
	}
	// Previous copy leaves: acquire succeeds.
	_ = unix.Flock(otherFd, unix.LOCK_UN)
	if !acquireConnectorSingleton(7, time.Now().Add(2*time.Second), never) {
		t.Fatal("acquire failed after previous copy released")
	}
	// Wrong-gen release must not drop the hold.
	releaseConnectorSingleton(8)
	if err := unix.Flock(otherFd, unix.LOCK_EX|unix.LOCK_NB); err == nil {
		_ = unix.Flock(otherFd, unix.LOCK_UN)
		t.Fatal("wrong-gen release dropped the singleton")
	}
	releaseConnectorSingleton(7)
	if err := unix.Flock(otherFd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("singleton not released by owning gen: %v", err)
	}
	_ = unix.Flock(otherFd, unix.LOCK_UN)
}

// cf_stop during start's prev-exit wait latches the start:
// it aborts instead of resurrecting behind the stop.
func TestBugfix6FStopLatchAbortsStart(t *testing.T) {
	resetSingletonForTest(t)
	mu.Lock()
	oldGen, oldRunning, oldStarted := gen, running, started
	oldQuit, oldDone := quit, done
	oldInFlight, oldLatch := startInFlight, stopLatchSeq
	gen, running, started = 41, false, false
	quit = nil
	done = make(chan struct{}) // previous connector never exits
	prevDone := done
	startInFlight, stopLatchSeq = 0, 0
	mu.Unlock()
	t.Cleanup(func() {
		close(prevDone)
		mu.Lock()
		gen, running, started = oldGen, oldRunning, oldStarted
		quit, done = oldQuit, oldDone
		startInFlight, stopLatchSeq = oldInFlight, oldLatch
		mu.Unlock()
	})
	for _, k := range []string{"TUNNEL_TOKEN", "TUNNEL_SECRET", "ARGO_AUTH",
		"PUBLIC_HOST", "ARGO_DOMAIN", "TUNNEL_MODE"} {
		t.Setenv(k, "")
	}
	rc := make(chan int, 1)
	go func() { rc <- start("http://127.0.0.1:3000") }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		inFlight := startInFlight
		mu.Unlock()
		if inFlight > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("start never entered in-flight state")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if s := state(); s == "stopping" {
		t.Fatal("state stopping before any stop")
	}
	if stopRc := cf_stop(); stopRc != 0 {
		t.Fatalf("cf_stop during start wait rc=%d want 0 (accepted)", stopRc)
	}
	select {
	case got := <-rc:
		if got != 1 {
			t.Fatalf("latched start rc=%d want 1 (aborted)", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("latched start did not abort")
	}
	mu.Lock()
	stillRunning := running
	mu.Unlock()
	if stillRunning {
		t.Fatal("connector running after latched stop")
	}
}

// cf_start while running: identical configuration adopts
// (thin out-of-order work), changed configuration restarts
// in place instead of refusing.
func TestBugfix6FStartAdoptAndRestart(t *testing.T) {
	dir := resetSingletonForTest(t)
	for _, k := range []string{"TUNNEL_TOKEN", "TUNNEL_SECRET", "ARGO_AUTH",
		"PUBLIC_HOST", "ARGO_DOMAIN", "CDN_PROTOCOL", "ARGO_PROTOCOL",
		"TUNNEL_MODE"} {
		t.Setenv(k, "")
	}
	var stubMu sync.Mutex
	calls := 0
	oldRun := runConnectorApp
	runConnectorApp = func(app *cli.App, args []string, quitCh chan struct{}) {
		stubMu.Lock()
		calls++
		stubMu.Unlock()
		<-quitCh
	}
	t.Cleanup(func() { runConnectorApp = oldRun })
	mu.Lock()
	oldGen, oldRunning, oldStarted := gen, running, started
	oldQuit, oldDone := quit, done
	oldFP, oldBegan := startFingerprint, startBeganAt
	gen, running, started = 41, false, false
	quit, done = nil, nil
	startFingerprint, startBeganAt = "", time.Time{}
	mu.Unlock()
	t.Cleanup(func() {
		_ = cf_stop()
		mu.Lock()
		gen, running, started = oldGen, oldRunning, oldStarted
		quit, done = oldQuit, oldDone
		startFingerprint, startBeganAt = oldFP, oldBegan
		mu.Unlock()
	})
	callCount := func() int {
		stubMu.Lock()
		defer stubMu.Unlock()
		return calls
	}
	waitCalls := func(want int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for callCount() < want {
			if time.Now().After(deadline) {
				t.Fatalf("connector launches=%d want %d", callCount(), want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("first start rc=%d", rc)
	}
	waitCalls(1)
	genAfterFirst := currentGen()
	// Out-of-order newer work, same config: adopt, no churn.
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("adopt start rc=%d want 0", rc)
	}
	if callCount() != 1 || currentGen() != genAfterFirst {
		t.Fatalf("adopt churned connector: calls=%d gen %d->%d",
			callCount(), genAfterFirst, currentGen())
	}
	// Changed configuration (complete pair appears; a lone
	// hostname is a half pair = same quick config): restart.
	t.Setenv("TUNNEL_SECRET", "pair-dummy")
	t.Setenv("PUBLIC_HOST", "other.example.test")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("restart-in-place rc=%d want 0", rc)
	}
	waitCalls(2)
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d want 0", rc)
	}
	// Singleton released with the stop: another copy could
	// start now.
	otherFd, err := unix.Open(dir, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(otherFd)
	if err := unix.Flock(otherFd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("singleton still held after cf_stop: %v", err)
	}
	_ = unix.Flock(otherFd, unix.LOCK_UN)
}

// Console forwarding never blocks on a full pipe: the line
// drops, drain and cf_stop restore stay live.
func TestBugfix6FConsoleWriteNonBlocking(t *testing.T) {
	// Raw pipe fds, not os.Pipe: os.File.Fd() flips the fd
	// back to blocking mode, which wedged the fill loop.
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	r, w := fds[0], fds[1]
	defer unix.Close(r)
	defer unix.Close(w)
	// Fill the pipe (nonblocking fill, then back to the
	// blocking shape the real console fd has).
	if err := unix.SetNonblock(w, true); err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 4096)
	for {
		if _, err := unix.Write(w, chunk); err != nil {
			break
		}
	}
	if err := unix.SetNonblock(w, false); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() { done <- writeConsoleLine(w, []byte("game line\n")) }()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("write to full pipe reported success")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("writeConsoleLine blocked on full pipe")
	}
	// Drain and confirm a writable pipe forwards.
	_ = unix.SetNonblock(r, true)
	buf := make([]byte, 65536)
	for {
		if _, err := unix.Read(r, buf); err != nil {
			break
		}
	}
	if !writeConsoleLine(w, []byte("game line\n")) {
		t.Fatal("write to drained pipe dropped")
	}
	n, err := unix.Read(r, buf)
	if err != nil || string(buf[:n]) != "game line\n" {
		t.Fatalf("forwarded %q err=%v", buf[:n], err)
	}
}

// Marker split leaving 1-3 bytes in the tail still probes.
func TestBugfix6FNeedsProbeShortSplit(t *testing.T) {
	marker := "Registered tunnel connection"
	for split := 1; split <= 3; split++ {
		tail := []byte("INF " + marker[:split])
		data := []byte(marker[split:] + " connIndex=0\n")
		// connIndex= in data would probe anyway; use a
		// disconnect line without fields for the pure case.
		marker2 := "Connection terminated"
		tail = []byte("ERR " + marker2[:split])
		data = []byte(marker2[split:] + "\n")
		if !needsProbe(tail, data) {
			t.Errorf("split=%d: needsProbe false, event would be lost", split)
		}
	}
	if needsProbe([]byte("ordinary game line"), []byte(" more\n")) {
		t.Error("needsProbe true for ordinary output")
	}
}
