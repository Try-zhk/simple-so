//go:build linux

package main

// fix6 F 组回归钉（hunt7 第6/7/19队，core/lowmem 面）：
// classic 文件头四旋钮核心漏读、Node V8 帽自动档警告、
// rt0 后段代次、rt0 booting/running 不分。tunnelwrap 面
// 的钉在 tunnelwrap/bugfix6_f_test.go。

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"
	"time"
)

func TestBugfix6FParseGoKnobs(t *testing.T) {
	memCases := []struct {
		raw  string
		want int64
		ok   bool
	}{
		{"30MiB", 30 << 20, true},
		{"30MB", 30 << 20, true},
		{"31457280", 31457280, true},
		{"1GiB", 1 << 30, true},
		{"512KiB", 0, false}, // below the 1MiB floor
		{"1", 0, false},
		{"0", 0, false},
		{"-5MiB", 0, false},
		{"garbage", 0, false},
		{"", 0, false},
		{"off", -1, true},
		{"OFF", -1, true},
	}
	for _, c := range memCases {
		got, ok := parseGoMemLimit(c.raw)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("parseGoMemLimit(%q)=(%d,%v) want (%d,%v)",
				c.raw, got, ok, c.want, c.ok)
		}
	}
	if v, ok := parseGoGCPercent("30"); !ok || v != 30 {
		t.Errorf("parseGoGCPercent(30)=(%d,%v)", v, ok)
	}
	if v, ok := parseGoGCPercent("off"); !ok || v != -1 {
		t.Errorf("parseGoGCPercent(off)=(%d,%v)", v, ok)
	}
	if _, ok := parseGoGCPercent("0"); ok {
		t.Error("parseGoGCPercent(0) accepted, want invalid")
	}
	if _, ok := parseGoGCPercent("x"); ok {
		t.Error("parseGoGCPercent(x) accepted")
	}
	if v, ok := parseGoMaxProcs("3"); !ok || v != 3 {
		t.Errorf("parseGoMaxProcs(3)=(%d,%v)", v, ok)
	}
	if v, ok := parseGoMaxProcs("99999"); !ok || v != 1024 {
		t.Errorf("parseGoMaxProcs(99999)=(%d,%v) want cap 1024", v, ok)
	}
	if _, ok := parseGoMaxProcs("0"); ok {
		t.Error("parseGoMaxProcs(0) accepted")
	}
}

// Node V8 帽：cgroup 自动档也要警告（核心定档口径），
// 4096 冒充帽、子串注释都不算戴帽，python 宿主不警告。
func TestBugfix6FNodeV8CapWarning(t *testing.T) {
	cases := []struct {
		lowMem  bool
		exe     string
		options string
		cmdline string
		want    bool
	}{
		{true, "node", "", "node index.js", true},                                                  // cgroup auto, no cap
		{true, "node", "--max-old-space-size=32", "node index.js", false},                          // capped
		{true, "node", "--max-old-space-size=4096", "node index.js", true},                         // fake cap
		{true, "node", "--max-old-space-size=0", "node index.js", true},                            // zero cap
		{true, "node", "# max-old-space-size", "node index.js", true},                              // substring only
		{true, "node", "", "node --max-old-space-size=32 index.js", false},                         // execArgv cap
		{true, "node", "--max-old-space-size=32", "node --max-old-space-size=4096 index.js", true}, // cmdline wins
		{true, "python3", "", "python3 app.py", false},
		{false, "node", "", "node index.js", false}, // roomy: no warning
		{true, "node", "--max_old_space_size 48", "node index.js", false},
	}
	for _, c := range cases {
		if got := nodeV8CapWarningNeeded(c.lowMem, c.exe, c.options, c.cmdline); got != c.want {
			t.Errorf("nodeV8CapWarningNeeded(%v,%q,%q,%q)=%v want %v",
				c.lowMem, c.exe, c.options, c.cmdline, got, c.want)
		}
	}
}

// classic 文件头四旋钮只在 libc environ 里（dlopen 前
// setenv），os.Getenv 看不见：tuneRuntime 必须经
// bootEnvRaw 读到并自己落地，而不是被档位覆盖。
func TestBugfix6FFileHeaderKnobsApplied(t *testing.T) {
	defer func(prev bool) { lowMemMode = prev }(lowMemMode)
	defer func(prev [6]int64) {
		tunedCgroupLimit, tunedEffectiveLimit, tunedMemLimit = prev[0], prev[1], prev[2]
		tunedGOGC, tunedGOMAXPROCS, tunedConnLimit = int(prev[3]), int(prev[4]), int(prev[5])
	}([6]int64{tunedCgroupLimit, tunedEffectiveLimit, tunedMemLimit,
		int64(tunedGOGC), int64(tunedGOMAXPROCS), int64(tunedConnLimit)})
	dir := tempDirRetry(t)
	prevRoot, prevProc := cgroupRoot, procSelfCgroup
	cgroupRoot, procSelfCgroup = dir, filepath.Join(dir, "no-such-proc-file")
	defer func() { cgroupRoot, procSelfCgroup = prevRoot, prevProc }()
	prevHead, prevDrain, prevRelay := maxRequestHead, maxBodyDrain, relayHeadLimit
	defer func() {
		maxRequestHead, maxBodyDrain, relayHeadLimit = prevHead, prevDrain, prevRelay
	}()
	prevMem := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(prevMem)
	prevGOGC := debug.SetGCPercent(100)
	defer debug.SetGCPercent(prevGOGC)
	prevProcs := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(prevProcs)

	t.Setenv("LOW_MEM", "1")
	// Go snapshot empty, libc carries the header values:
	// exactly the classic dlopen shape.
	for k, v := range map[string]string{
		"GOMEMLIMIT": "30MiB", "GOGC": "30",
		"GOMAXPROCS": "3", "CONN_LIMIT": "7",
	} {
		t.Setenv(k, "")
		setenvLibcOnly(k, v)
		if os.Getenv(k) != "" {
			t.Fatalf("%s visible to os.Getenv; test shape broken", k)
		}
		t.Cleanup(func() { _ = envUnset(k) })
	}

	tuneRuntime()

	if tunedMemLimit != 30<<20 || debug.SetMemoryLimit(-1) != 30<<20 {
		t.Fatalf("GOMEMLIMIT header ignored: tuned=%d runtime=%d want %d",
			tunedMemLimit, debug.SetMemoryLimit(-1), 30<<20)
	}
	if tunedGOGC != 30 {
		t.Fatalf("GOGC header ignored: tuned=%d want 30", tunedGOGC)
	}
	if tunedGOMAXPROCS != 3 || runtime.GOMAXPROCS(0) != 3 {
		t.Fatalf("GOMAXPROCS header ignored: tuned=%d runtime=%d want 3",
			tunedGOMAXPROCS, runtime.GOMAXPROCS(0))
	}
	if tunedConnLimit != 7 {
		t.Fatalf("CONN_LIMIT header ignored: tuned=%d want 7", tunedConnLimit)
	}
	// The header value stays in environ un-republished: it
	// must not be recorded as our self-publish.
	if v, ok := envFromLibc("CONN_LIMIT"); !ok || v != "7" {
		t.Fatalf("CONN_LIMIT environ=%q,%v want 7", v, ok)
	}
}

// rt0 booting/running: a second claim during boot waits
// and gets the first boot's real result, never instant
// success (hunt7 team19 P2-3).
func TestBugfix6FBootClaimWaitResult(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{}}
	gen, wait, already := s.claimBoot()
	if wait != nil || already || gen == 0 {
		t.Fatalf("first claim gen=%d wait=%v already=%v", gen, wait != nil, already)
	}
	_, wait2, already2 := s.claimBoot()
	if wait2 == nil || already2 {
		t.Fatal("second claim during boot did not wait")
	}
	select {
	case <-wait2.done:
		t.Fatal("boot wait released before finishBoot")
	case <-time.After(50 * time.Millisecond):
	}
	// Boot fails: abort + finish with the error.
	s.abortStartGen(gen)
	s.finishBoot(gen, "engine exploded")
	select {
	case <-wait2.done:
	case <-time.After(2 * time.Second):
		t.Fatal("boot wait never released")
	}
	if got := s.bootWaitResult(wait2); got != "engine exploded" {
		t.Fatalf("bootWaitResult=%q want the boot error", got)
	}
	// Retry after failure can claim again, succeed, and a
	// later claim is already-running.
	gen2, wait3, _ := s.claimBoot()
	if wait3 != nil || gen2 == gen {
		t.Fatalf("retry claim gen=%d wait=%v", gen2, wait3 != nil)
	}
	_, wait4, _ := s.claimBoot()
	s.finishBoot(gen2, "")
	if got := s.bootWaitResult(wait4); got != "" {
		t.Fatalf("bootWaitResult after success=%q want empty", got)
	}
	if _, _, already3 := s.claimBoot(); !already3 {
		t.Fatal("claim while serving not alreadyRunning")
	}
	// rt1 after a successful boot: a waiter waking late
	// must not read success.
	s.mu.Lock()
	s.running = false
	s.runGen++
	s.mu.Unlock()
	if got := s.bootWaitResult(wait4); got == "" {
		t.Fatal("bootWaitResult success after stop, want stopped error")
	}
	// A successor claim must not fail a late waiter of the
	// previous successful boot.
	if _, _, already4 := s.claimBoot(); already4 {
		t.Fatal("claim after stop reported alreadyRunning")
	}
	if got := s.bootWaitResult(wait4); got != "" {
		t.Fatalf("late waiter failed by successor claim: %q", got)
	}
}

// abortStartGen: a stale boot's abort must not tear down
// the new generation (hunt7 team19 P2-1).
func TestBugfix6FAbortStartGenStale(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{}}
	gen1, _, _ := s.claimBoot()
	s.finishBoot(gen1, "")
	// rt1, then a fresh claim.
	s.mu.Lock()
	s.running = false
	s.runGen++
	close(s.stopCh)
	s.stopCh = nil
	s.mu.Unlock()
	gen2, _, _ := s.claimBoot()
	stop2 := s.stopChan()
	if s.abortStartGen(gen1) {
		t.Fatal("stale abort reported teardown")
	}
	s.mu.RLock()
	running, genNow := s.running, s.runGen
	s.mu.RUnlock()
	if !running || genNow != gen2 {
		t.Fatalf("stale abort clobbered new gen: running=%v gen=%d want %d",
			running, genNow, gen2)
	}
	select {
	case <-stop2:
		t.Fatal("stale abort closed the new stopCh")
	default:
	}
	if !s.abortStartGen(gen2) {
		t.Fatal("current-gen abort refused")
	}
	select {
	case <-stop2:
	default:
		t.Fatal("current-gen abort did not close stopCh")
	}
	s.finishBoot(gen2, "aborted")
}

// Listener install gate + tail gate: a stale generation
// installs nothing and launches nothing.
func TestBugfix6FInstallListenerStaleGen(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{}}
	gen, _, _ := s.claimBoot()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// rt1 lands before install.
	s.mu.Lock()
	s.running = false
	s.runGen++
	close(s.stopCh)
	s.stopCh = nil
	s.mu.Unlock()
	if _, ok := s.installListenerGen(gen, ln); ok {
		t.Fatal("stale gen installed a listener")
	}
	if s.tcpLn != nil {
		t.Fatal("stale listener recorded in tcpLn")
	}
	if _, err := ln.Accept(); err == nil {
		t.Fatal("stale listener not closed")
	}
	if _, ok := s.genCurrent(gen); ok {
		t.Fatal("genCurrent true after rt1")
	}
	s.finishBoot(gen, "stopped")

	// Current gen installs and the tail gate passes.
	gen2, _, _ := s.claimBoot()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stopCh, ok := s.installListenerGen(gen2, ln2)
	if !ok || stopCh == nil || s.tcpLn != ln2 {
		t.Fatalf("current gen install ok=%v stopCh=%v tcpLn set=%v",
			ok, stopCh != nil, s.tcpLn == ln2)
	}
	if _, ok := s.genCurrent(gen2); !ok {
		t.Fatal("genCurrent false for live gen")
	}
	_ = ln2.Close()
	s.abortStartGen(gen2)
	s.finishBoot(gen2, "done")
}

// Thin owed stop (hunt7 team06 P1-2): restart A in flight,
// restart B queued, then off. A lands superseded and only
// records stopOwed; B's superseded-before-begin work must
// discharge it -- the connector must not keep running
// under final intent=off. Real cf_start semantics in the
// fake: start while running is refused unless stopped.
func TestBugfix6FOwedStopDischarged(t *testing.T) {
	clearTunnelIntentEnv(t)
	t.Setenv("LINK_FAIL", "")
	t.Setenv("PUBLIC_HOST", "")
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	fake := &bugfix5Plugin{}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on") // connector up
	workA := m.beginApply("restart")
	workB := m.beginApply("restart")
	offWork := m.beginApply("off")
	if workA == nil || workB == nil || offWork == nil {
		t.Fatal("expected work closures for restart/restart/off")
	}
	offWork() // detach saw nothing to stop yet
	workA()   // lands superseded: records owed stop
	workB()   // superseded before begin: must discharge
	_, stopped := fake.counts()
	m.applyMu.Lock()
	owed, running := m.stopOwed, m.running
	m.applyMu.Unlock()
	if stopped == 0 || owed || running {
		t.Fatalf("owed stop not discharged: stopped=%d owed=%v running=%v",
			stopped, owed, running)
	}
}

// Watcher promptness (hunt7 team19 P2-2): beginApply(off)
// returns work instead of blocking on startMu while a
// start holds it; the stop still lands when work runs,
// and a late off work cannot kill a newer restart.
func TestBugfix6FOffBeginPromptAndSeqGuard(t *testing.T) {
	clearTunnelIntentEnv(t)
	t.Setenv("LINK_FAIL", "")
	t.Setenv("PUBLIC_HOST", "")
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	fake := &bugfix5Plugin{}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on")
	m.startMu.Lock() // simulate in-flight download/cf_start
	done := make(chan func(), 1)
	go func() { done <- m.beginApply("off") }()
	var offWork func()
	select {
	case offWork = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("beginApply(off) blocked on startMu")
	}
	m.startMu.Unlock()
	if offWork == nil {
		t.Fatal("off returned no work")
	}
	// Newer restart begins and lands before the off work
	// runs: the stale off must not kill its connector.
	restartWork := m.beginApply("restart")
	restartWork()
	offWork()
	_, stopped := fake.counts()
	m.applyMu.Lock()
	running, owed := m.running, m.stopOwed
	m.applyMu.Unlock()
	if !running {
		t.Fatal("stale off work killed newer restart connector")
	}
	// Owed flag from the skipped stop is cleared by the
	// successful landing / next off discharges exactly.
	m.apply("off")
	if _, stopped2 := fake.counts(); stopped2 <= stopped {
		t.Fatalf("final off did not stop: stopped %d->%d owed=%v",
			stopped, stopped2, owed)
	}
}
