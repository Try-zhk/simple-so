//go:build linux

package main

// fix7 F 组回归钉（hunt8 第6/7/19队，core/lowmem 面）：
// 旋钮解析 NaN、boot claim 代次、stopped 闩锁调度、
// rt0 尾段 TG 代次。tunnelwrap 面的钉在
// tunnelwrap/bugfix7_f_test.go。

import (
	"testing"
	"time"
)

// hunt8 team07 P2-1 附带：NaN/Inf 不得读成 off 或有效值。
func TestBugfix7FParseGoMemLimitNaNInf(t *testing.T) {
	for _, raw := range []string{"NaN", "nan", "+Inf", "Inf", "-Inf", "NaNMiB", "InfMiB"} {
		if v, ok := parseGoMemLimit(raw); ok {
			t.Errorf("parseGoMemLimit(%q)=(%d,true) want invalid", raw, v)
		}
	}
	// Header grammar unchanged: MB/off still valid for the
	// libc-only path the core applies by hand.
	if v, ok := parseGoMemLimit("30MB"); !ok || v != 30<<20 {
		t.Errorf("parseGoMemLimit(30MB)=(%d,%v)", v, ok)
	}
	if v, ok := parseGoMemLimit("OFF"); !ok || v != -1 {
		t.Errorf("parseGoMemLimit(OFF)=(%d,%v)", v, ok)
	}
}

// hunt8 team19 P2-4: a caller arriving after rt1 landed
// mid-boot retries the claim instead of inheriting the
// stopped failure; finishBoot is generation-scoped.
func TestBugfix7FClaimBootRetryAfterStop(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{}}
	gen1, wait, already := s.claimBoot()
	if wait != nil || already {
		t.Fatalf("first claim wait=%v already=%v", wait != nil, already)
	}
	// Caller before rt1: no retry, the stop wins.
	_, waitBefore, _, retryBefore := s.claimBootRetry()
	if waitBefore == nil || retryBefore {
		t.Fatalf("pre-rt1 waiter retry=%v want false", retryBefore)
	}
	// rt1 lands mid-boot.
	s.mu.Lock()
	s.running = false
	s.runGen++
	close(s.stopCh)
	s.stopCh = nil
	s.mu.Unlock()
	// Caller after rt1: waits out the old boot, then retries.
	_, waitAfter, _, retryAfter := s.claimBootRetry()
	if waitAfter == nil || !retryAfter {
		t.Fatalf("post-rt1 waiter retry=%v want true", retryAfter)
	}
	// Foreign finishBoot must not release the latch.
	s.finishBoot(999999, "foreign")
	select {
	case <-waitAfter.done:
		t.Fatal("foreign finishBoot released the boot latch")
	case <-time.After(50 * time.Millisecond):
	}
	s.finishBoot(gen1, "runtime stopped during boot")
	select {
	case <-waitAfter.done:
	case <-time.After(2 * time.Second):
		t.Fatal("boot wait never released")
	}
	// The retry claim now wins a fresh boot.
	gen2, wait2, already2, _ := s.claimBootRetry()
	if wait2 != nil || already2 || gen2 == gen1 {
		t.Fatalf("retry claim gen=%d wait=%v already=%v", gen2, wait2 != nil, already2)
	}
	s.finishBoot(gen2, "")
	if _, _, already3 := s.claimBoot(); !already3 {
		t.Fatal("claim while serving not alreadyRunning")
	}
	s.abortStartGen(gen2)
}

// hunt8 team19 P2-1: stopped latch is set/cleared
// synchronously by generation, and a delayed previous
// connectorLoop wrapper never enters over the new
// generation.
func TestBugfix7FStoppedLatchGeneration(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{"NOTIFY_ON": "0"}}
	gen1, _, _ := s.claimBoot()
	stop1 := s.stopChan()
	s.clearReachStopped(gen1)
	if s.reachStopped() {
		t.Fatal("latch set after tail clear")
	}
	// rt1: synchronous latch, scoped to the bumped gen.
	s.mu.Lock()
	s.running = false
	s.runGen++
	latchGen := s.runGen
	close(s.stopCh)
	s.stopCh = nil
	s.mu.Unlock()
	s.latchReachStopped(latchGen)
	if !s.reachStopped() {
		t.Fatal("rt1 latch not set synchronously")
	}
	s.finishBoot(gen1, "runtime stopped during boot")
	// rt0 again: tail clear before applyForm.
	gen2, _, _ := s.claimBoot()
	stop2 := s.stopChan()
	s.clearReachStopped(gen2)
	if s.reachStopped() {
		t.Fatal("boot applyForm would be swallowed by previous latch")
	}
	// Delayed old loop wrapper: must not enter, must not
	// latch stopped over gen2.
	s.runConnectorLoop(gen1, stop1)
	if s.reachStopped() {
		t.Fatal("delayed old connectorLoop latched stopped over new generation")
	}
	// Delayed old rt1 latch likewise refused.
	s.latchReachStopped(latchGen)
	if s.reachStopped() {
		t.Fatal("delayed rt1 latch landed over new generation")
	}
	// New loop enters and exits on its stop channel.
	done := make(chan struct{})
	go func() {
		s.runConnectorLoop(gen2, stop2)
		close(done)
	}()
	// Give the loop a moment to enter, then stop it.
	time.Sleep(100 * time.Millisecond)
	s.mu.Lock()
	s.running = false
	s.runGen++
	latchGen2 := s.runGen
	close(s.stopCh)
	s.stopCh = nil
	s.mu.Unlock()
	s.latchReachStopped(latchGen2)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("connectorLoop did not exit on stop")
	}
	if !s.reachStopped() {
		t.Fatal("latch cleared by loop exit after rt1")
	}
	s.finishBoot(gen2, "")
}

// hunt8 team19 P2-3: no immortal TG watcher on a nil or
// stale stop channel.
func TestBugfix7FTGWatcherNilAndStaleStop(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{"NOTIFY_ON": "0"}}
	// Never started: stopCh nil, must not launch.
	s.startTelegramNotify()
	s.mu.RLock()
	running := s.tgWatcherRunning
	s.mu.RUnlock()
	if running {
		t.Fatal("TG watcher launched with nil stop channel")
	}
	gen, _, _ := s.claimBoot()
	stopCh := s.stopChan()
	// Stale generation tail launch refused.
	s.startTelegramNotifyGen(gen+99, stopCh)
	s.mu.RLock()
	running = s.tgWatcherRunning
	s.mu.RUnlock()
	if running {
		t.Fatal("TG watcher launched for stale generation")
	}
	// Current generation launches exactly one watcher.
	s.startTelegramNotifyGen(gen, stopCh)
	s.mu.RLock()
	running = s.tgWatcherRunning
	watcherStop := s.tgWatcherStop
	s.mu.RUnlock()
	if !running || watcherStop != stopCh {
		t.Fatalf("TG watcher running=%v stop-match=%v", running, watcherStop == stopCh)
	}
	// rt1: watcher exits and clears its record; a tail
	// launch after the stop is refused (no nil watcher).
	s.mu.Lock()
	s.running = false
	s.runGen++
	close(s.stopCh)
	s.stopCh = nil
	s.mu.Unlock()
	s.startTelegramNotify()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.RLock()
		running = s.tgWatcherRunning
		s.mu.RUnlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("TG watcher did not exit after rt1")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.finishBoot(gen, "")
}

// hunt8 team19 P2-1 (form half): boot invalidates the
// previous generation's cached form.
func TestBugfix7FInvalidateReachFormCache(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{}}
	r := s.reach()
	r.mu.Lock()
	r.formInit = true
	r.mu.Unlock()
	s.invalidateReachFormCache()
	r.mu.Lock()
	init := r.formInit
	r.mu.Unlock()
	if init {
		t.Fatal("cached form not invalidated at boot")
	}
}
