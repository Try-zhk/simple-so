package main

// fix5 F 组隧道侧回归钉：堆帽同档封顶、垃圾值口径与核心
// 一致、cf_stop 超时诚实（rc 2 + state stopping）且 begin
// 非阻塞/wait 可超时中断。

import (
	"testing"
	"time"
)

func TestBugfix5FTunnelMemLimitSameTierCap(t *testing.T) {
	const mib = 1 << 20
	cases := []struct{ limit, want int64 }{
		{0, 20 * mib}, // explicit profile, unreadable limit
		{48 * mib, 12 * mib},
		{64 * mib, 12 * mib},
		{71 * mib, 12 * mib},
		{96*mib - 1, 12 * mib},
		{96 * mib, 16 * mib},
		{128*mib - 1, 16 * mib},
		{128 * mib, 20 * mib},
		{160 * mib, 20 * mib},
		{192 * mib, 20 * mib}, // explicit on big panel: same tier cap
		{512 * mib, 20 * mib},
		{2048 * mib, 20 * mib},
	}
	for _, c := range cases {
		if got := tunnelMemLimit(c.limit); got != c.want {
			t.Errorf("tunnelMemLimit(%dMiB)=%d want %d", c.limit/mib, got, c.want)
		}
	}
}

// 垃圾 LOW_MEM 口径与核心一致：挡 tier、退 cgroup；显式
// 0/1 压 tier；只有 tier 时 tier 说了算。
func TestBugfix5FGarbageSpellingParity(t *testing.T) {
	const mib = 1 << 20
	cases := []struct {
		raw, tier string
		limit     int64
		want      bool
	}{
		{"garbage", "strict", 512 * mib, false},
		{"garbage", "strict", 128 * mib, true}, // cgroup decides
		{"garbage", "roomy", 128 * mib, true},
		{"-1", "strict", 512 * mib, false},
		{"0", "strict", 128 * mib, false},
		{"off", "strict", 128 * mib, false},
		{"1", "roomy", 512 * mib, true},
		{"true", "roomy", 512 * mib, true},
		{"", "strict", 512 * mib, true},
		{"", "roomy", 128 * mib, false},
		{"", "garbage", 128 * mib, true},
		{"", "garbage", 512 * mib, false},
	}
	for _, c := range cases {
		if got := lowMemDecisionTier(c.raw, c.tier, c.limit); got != c.want {
			t.Errorf("lowMemDecisionTier(%q,%q,%dMiB)=%v want %v",
				c.raw, c.tier, c.limit/mib, got, c.want)
		}
	}
}

// cf_stop 超时诚实：内联上限 1s、超时 rc=2、state=stopping
// 直到连接器真退出；begin 非阻塞、wait 可用 0 超时轮询。
func TestBugfix5FStopTimeoutHonest(t *testing.T) {
	if cfStopWait > time.Second {
		t.Fatalf("cfStopWait=%v, want <=1s inline bound", cfStopWait)
	}
	resetConnectorState(t)
	oldWait := cfStopWait
	cfStopWait = 20 * time.Millisecond
	t.Cleanup(func() { cfStopWait = oldWait })
	t.Cleanup(func() {
		mu.Lock()
		stopPendingDone, stopRestoreArmedGen = nil, 0
		mu.Unlock()
	})

	restored := make(chan struct{}, 2)
	stdioMu.Lock()
	oldRestore, oldStdioGen := g_restoreStdio, g_stdioGen
	g_restoreStdio = func() { restored <- struct{}{} }
	g_stdioGen = 41
	stdioMu.Unlock()
	t.Cleanup(func() {
		stdioMu.Lock()
		g_restoreStdio, g_stdioGen = oldRestore, oldStdioGen
		stdioMu.Unlock()
	})

	mu.Lock()
	gen, running, started = 41, true, true
	quit = make(chan struct{})
	done = make(chan struct{})
	doneCh := done
	mu.Unlock()

	beginStart := time.Now()
	gotDone, oldGen, wasRunning, already := cfStopBegin()
	if elapsed := time.Since(beginStart); elapsed > 100*time.Millisecond {
		t.Fatalf("cfStopBegin blocked %v, must be non-blocking", elapsed)
	}
	if already || !wasRunning || gotDone != doneCh || oldGen != 41 {
		t.Fatalf("begin = (%v,%d,%v,%v)", gotDone != nil, oldGen, wasRunning, already)
	}
	if rc := cfStopWaitFor(gotDone, oldGen, 0); rc != 2 {
		t.Fatalf("poll wait rc=%d, want 2 (still pending)", rc)
	}
	if s := state(); s != "stopping" {
		t.Fatalf("state=%q while exit pending, want stopping", s)
	}
	select {
	case <-restored:
		t.Fatal("stdio restored before connector exited")
	default:
	}
	// Repeat stop while pending: already, state stays stopping.
	if rc := cf_stop(); rc != 1 {
		t.Fatalf("repeat cf_stop rc=%d, want 1", rc)
	}
	if s := state(); s != "stopping" {
		t.Fatalf("state=%q after repeat stop, want stopping", s)
	}

	close(doneCh)
	select {
	case <-restored:
	case <-time.After(2 * time.Second):
		t.Fatal("stdio not restored after connector exit")
	}
	if rc := cfStopWaitFor(gotDone, oldGen, time.Second); rc != 0 {
		t.Fatalf("wait after exit rc=%d, want 0", rc)
	}
	if s := state(); s == "stopping" {
		t.Fatal("state still stopping after exit")
	}
}

// cf_stop 全程超时路径同样 rc=2，不再假报 0。
func TestBugfix5FCfStopTimeoutRc2(t *testing.T) {
	resetConnectorState(t)
	oldWait := cfStopWait
	cfStopWait = 20 * time.Millisecond
	t.Cleanup(func() { cfStopWait = oldWait })
	t.Cleanup(func() {
		mu.Lock()
		stopPendingDone, stopRestoreArmedGen = nil, 0
		mu.Unlock()
	})
	mu.Lock()
	gen, running, started = 41, true, true
	quit = make(chan struct{})
	done = make(chan struct{})
	doneCh := done
	mu.Unlock()
	start := time.Now()
	if rc := cf_stop(); rc != 2 {
		t.Fatalf("cf_stop hanging rc=%d, want 2", rc)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cf_stop blocked %v past its bound", elapsed)
	}
	if s := state(); s != "stopping" {
		t.Fatalf("state=%q, want stopping", s)
	}
	close(doneCh)
	// Let the armed restore goroutine clear the pending record.
	deadline := time.Now().Add(2 * time.Second)
	for state() == "stopping" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s := state(); s == "stopping" {
		t.Fatal("state stuck stopping after exit")
	}
}
