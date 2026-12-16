package main

// fix7 F 组隧道侧回归钉（hunt8 第6/7队）：旋钮来源
// 判定、restart 超时孤儿、adopt 指纹临时域名、单例
// 超时状态、控制台配额只计送达。

import (
	"sync"
	"testing"
	"time"

	"github.com/urfave/cli/v2"
	"golang.org/x/sys/unix"
)

// hunt8 team07 P2-2/P3-5: header (libc-only) knobs apply,
// exec knobs are left to the runtime, garbage/below-floor
// falls back to the tier instead of skipping the cap.
func TestBugfix7FDecideKnob(t *testing.T) {
	cases := []struct {
		name       string
		live, exec string
		readable   bool
		parse      func(string) (int64, bool, bool)
		wantAction int
		wantValue  int64
	}{
		{"header mem applies", "30MiB", "", true, parseTunnelMemLimit, knobApply, 30 << 20},
		{"panel mem left", "30MiB", "30MiB", true, parseTunnelMemLimit, knobLeave, 30 << 20},
		{"header mem below floor tiers", "512KiB", "", true, parseTunnelMemLimit, knobTier, 0},
		{"panel mem below floor tiers", "512KiB", "512KiB", true, parseTunnelMemLimit, knobTier, 0},
		{"header mem garbage tiers", "30MBx", "", true, parseTunnelMemLimit, knobTier, 0},
		{"header mem MB applies", "30MB", "", true, parseTunnelMemLimit, knobApply, 30 << 20},
		{"mem NaN tiers", "NaN", "", true, parseTunnelMemLimit, knobTier, 0},
		{"mem empty tiers", "", "", true, parseTunnelMemLimit, knobTier, 0},
		{"header gc applies", "50", "", true, parseTunnelGCPercent, knobApply, 50},
		{"panel gc garbage tiers", "abc", "abc", true, parseTunnelGCPercent, knobTier, 0},
		{"header gc zero tiers", "0", "", true, parseTunnelGCPercent, knobTier, 0},
		{"header gc off applies", "off", "", true, parseTunnelGCPercent, knobApply, -1},
		{"header procs applies", "2", "", true, parseTunnelMaxProcs, knobApply, 2},
		{"panel procs huge capped", "999999", "999999", true, parseTunnelMaxProcs, knobApply, 1024},
		{"panel procs left", "4", "4", true, parseTunnelMaxProcs, knobLeave, 4},
		{"unreadable exec applies", "30MiB", "", false, parseTunnelMemLimit, knobApply, 30 << 20},
	}
	for _, c := range cases {
		action, v := decideKnob(c.live, c.exec, c.readable, c.parse)
		if action != c.wantAction || (action == knobApply && v != c.wantValue) {
			t.Errorf("%s: decideKnob(%q,%q)=(%d,%d) want action=%d value=%d",
				c.name, c.live, c.exec, action, v, c.wantAction, c.wantValue)
		}
	}
}

// resetStartStateForTest isolates start() globals.
func resetStartStateForTest(t *testing.T) {
	t.Helper()
	resetSingletonForTest(t)
	for _, k := range []string{"TUNNEL_TOKEN", "TUNNEL_SECRET", "ARGO_AUTH",
		"PUBLIC_HOST", "ARGO_DOMAIN", "CDN_PROTOCOL", "ARGO_PROTOCOL",
		"TUNNEL_MODE"} {
		t.Setenv(k, "")
	}
	mu.Lock()
	oldGen, oldRunning, oldStarted := gen, running, started
	oldQuit, oldDone := quit, done
	oldFP, oldBegan := startFingerprint, startBeganAt
	oldInFlight, oldLatch := startInFlight, stopLatchSeq
	oldRefuse := refuseReason
	gen, running, started = 41, false, false
	quit, done = nil, nil
	startFingerprint, startBeganAt = "", time.Time{}
	startInFlight, stopLatchSeq = 0, 0
	refuseReason = ""
	mu.Unlock()
	errMu.Lock()
	oldLastErr := lastErr
	lastErr = ""
	errMu.Unlock()
	stdioMu.Lock()
	oldStdioGen := g_stdioGen
	stdioMu.Unlock()
	t.Cleanup(func() {
		_ = cf_stop()
		mu.Lock()
		gen, running, started = oldGen, oldRunning, oldStarted
		quit, done = oldQuit, oldDone
		startFingerprint, startBeganAt = oldFP, oldBegan
		startInFlight, stopLatchSeq = oldInFlight, oldLatch
		refuseReason = oldRefuse
		mu.Unlock()
		errMu.Lock()
		lastErr = oldLastErr
		errMu.Unlock()
		stdioMu.Lock()
		g_stdioGen = oldStdioGen
		stdioMu.Unlock()
	})
}

// hunt8 team06 P2-1: restart-in-place waiting out a slow
// old exit times out; when the old connector finally
// leaves, stdio and the singleton are restored, not
// orphaned.
func TestBugfix7FRestartTimeoutOrphan(t *testing.T) {
	resetStartStateForTest(t)
	dir := singletonDir
	release := make(chan struct{})
	var stubMu sync.Mutex
	calls := 0
	oldRun := runConnectorApp
	runConnectorApp = func(app *cli.App, args []string, quitCh chan struct{}) {
		stubMu.Lock()
		calls++
		stubMu.Unlock()
		<-release // ignore quit: slow exit
	}
	t.Cleanup(func() { runConnectorApp = oldRun })
	oldWait := startPrevWait
	startPrevWait = 300 * time.Millisecond
	t.Cleanup(func() { startPrevWait = oldWait })

	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("first start rc=%d", rc)
	}
	// Wait for the stub to be running.
	deadline := time.Now().Add(2 * time.Second)
	for {
		stubMu.Lock()
		n := calls
		stubMu.Unlock()
		if n >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("connector stub never ran")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Changed config (complete pair; lone host = half pair =
	// same quick config): restart in place, old exit > wait.
	t.Setenv("TUNNEL_SECRET", "pair-dummy")
	t.Setenv("PUBLIC_HOST", "other.example.test")
	if rc := start("http://127.0.0.1:3000"); rc != 1 {
		t.Fatalf("restart timeout rc=%d want 1", rc)
	}
	if s := state(); s != "stopping" {
		t.Fatalf("state after restart timeout=%q want stopping (old still exiting, not idle)", s)
	}
	// Old connector finally exits: orphan must clear.
	close(release)
	deadline = time.Now().Add(2 * time.Second)
	for {
		stdioMu.Lock()
		stdioGen := g_stdioGen
		stdioMu.Unlock()
		if stdioGen == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stdio redirect orphaned: g_stdioGen=%d", stdioGen)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Singleton free for another copy.
	otherFd, err := unix.Open(dir, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(otherFd)
	if err := unix.Flock(otherFd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("singleton orphaned after old exit: %v", err)
	}
	_ = unix.Flock(otherFd, unix.LOCK_UN)
	if s := state(); s != "stopped" {
		t.Fatalf("state after old exit=%q want stopped (not idle)", s)
	}
	// And a fresh start works again.
	runConnectorApp = func(app *cli.App, args []string, quitCh chan struct{}) {
		<-quitCh
	}
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("start after orphan cleanup rc=%d", rc)
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
}

// hunt8 team06 P3-1: a published quick hostname in
// PUBLIC_HOST must not break adopt.
func TestBugfix7FAdoptTempDomainFingerprint(t *testing.T) {
	resetStartStateForTest(t)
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

	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("first start rc=%d", rc)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		stubMu.Lock()
		n := calls
		stubMu.Unlock()
		if n >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("connector stub never ran")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// watchHost publishes the quick hostname.
	t.Setenv("PUBLIC_HOST", "abc-def.trycloudflare.com")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("adopt start rc=%d", rc)
	}
	stubMu.Lock()
	n := calls
	stubMu.Unlock()
	if n != 1 {
		t.Fatalf("adopt churned connector: launches=%d want 1", n)
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
}

// hunt8 team06 P3-4: singleton timeout rollback reports
// stopped, not idle.
func TestBugfix7FSingletonTimeoutStateStopped(t *testing.T) {
	resetStartStateForTest(t)
	dir := singletonDir
	otherFd, err := unix.Open(dir, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(otherFd)
	if err := unix.Flock(otherFd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	oldWait := startPrevWait
	startPrevWait = 300 * time.Millisecond
	t.Cleanup(func() { startPrevWait = oldWait })
	if rc := start("http://127.0.0.1:3000"); rc != 1 {
		t.Fatalf("singleton-blocked start rc=%d want 1", rc)
	}
	if s := state(); s != "stopped" {
		t.Fatalf("state after singleton timeout=%q want stopped", s)
	}
	_ = unix.Flock(otherFd, unix.LOCK_UN)
}

// hunt8 team06 P3-5: dropped console lines do not burn
// the per-minute forwarding quota.
func TestBugfix7FConsoleQuotaCountsDeliveredOnly(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	r, w := fds[0], fds[1]
	defer unix.Close(r)
	defer unix.Close(w)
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
	consoleMu.Lock()
	oldFd, oldWindow, oldCount := consoleFd, consoleWindow, consoleCount
	consoleFd, consoleWindow, consoleCount = w, time.Now(), 0
	consoleMu.Unlock()
	t.Cleanup(func() {
		consoleMu.Lock()
		consoleFd, consoleWindow, consoleCount = oldFd, oldWindow, oldCount
		consoleMu.Unlock()
	})
	line := "2026-12-11 20:05:00 driftline status players_online=3 capacity=32 uptime_s=300 scores=1"
	forwardDriftlineLine(line)
	consoleMu.Lock()
	count := consoleCount
	consoleMu.Unlock()
	if count != 0 {
		t.Fatalf("dropped line burned quota: consoleCount=%d want 0", count)
	}
}
