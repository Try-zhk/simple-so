//go:build linux

package main

// Bug-fix5 group B regressions: tunnel/connector/reach/rt1/core.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type bugfix5Plugin struct {
	mu      sync.Mutex
	started int
	stopped int
	hostVal string
	startFn func(call int) int
	stopFn  func(call int) int
}

func (f *bugfix5Plugin) start(string) int {
	f.mu.Lock()
	f.started++
	call := f.started
	fn := f.startFn
	f.mu.Unlock()
	if fn != nil {
		return fn(call)
	}
	return 0
}
func (f *bugfix5Plugin) stop() int {
	f.mu.Lock()
	f.stopped++
	call := f.stopped
	fn := f.stopFn
	f.mu.Unlock()
	if fn != nil {
		return fn(call)
	}
	return 0
}
func (f *bugfix5Plugin) host() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hostVal
}
func (f *bugfix5Plugin) state() string {
	if f.host() != "" {
		return "up"
	}
	return "noanswer"
}
func (f *bugfix5Plugin) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.started, f.stopped
}

// Classic launcher clears LINK_FAIL by deleting it from the
// environ (libc absent) after a fixed hostname registers. The
// boot snapshot still says warming; that snapshot must not
// suppress the fixed node forever.
func TestBugfix5BLinkFailAbsentClearsSnapshot(t *testing.T) {
	t.Setenv("LINK_FAIL", "warming")
	s := &runtimeState{envOverrides: map[string]string{"LINK_FAIL": "warming"}}
	noteEnvironSnapshotKeys(s, map[string]bool{"LINK_FAIL": true})
	if got := s.linkFailure(); got != "warming" {
		t.Fatalf("before clear linkFailure=%q want warming", got)
	}
	setenvLibcOnly("LINK_FAIL", "")
	if got := s.linkFailure(); got != "" {
		t.Fatalf("present-empty LINK_FAIL: linkFailure=%q want cleared", got)
	}
	if err := envUnset("LINK_FAIL"); err != nil {
		t.Fatal(err)
	}
	if got := s.linkFailure(); got != "" {
		t.Fatalf("libc-absent LINK_FAIL: linkFailure=%q want cleared", got)
	}
	if linkSuppressesRelay(s.linkFailure(), "node.example.test") {
		t.Fatal("cleared LINK_FAIL still suppresses fixed hostname")
	}
}

// Homepage forged distinct session cookies: page still 200,
// but new sessions obey the presence capacity-reserve口径 and a
// per-IP distinct-creation rate, so relay keeps its slots.
func TestBugfix5BHomepageForgedSessionsLeaveRelayReserve(t *testing.T) {
	s := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t),
		envOverrides: map[string]string{}}
	for i := 0; i < 40; i++ {
		cookie := fmt.Sprintf("driftline_session=%032x", i+1)
		resp := driftRespond(t, s, "GET", "/", "203.0.113.9:40000",
			map[string]string{"Cookie": cookie}, "")
		if !strings.Contains(statusLine(resp), " 200 ") {
			t.Fatalf("homepage %d = %q, want 200 even when not admitted", i, statusLine(resp))
		}
	}
	if got := s.driftState().playersOnline(); got > 8 {
		t.Fatalf("one IP forged %d homepage sessions, want per-IP distinct cap <=8", got)
	}
	relay := 0
	for s.driftState().relayReserve() {
		relay++
		if relay > driftlineCapacity {
			t.Fatal("relay over capacity")
		}
	}
	if relay < relayReserveSlots {
		t.Fatalf("relay reserve only %d after homepage flood", relay)
	}
}

func TestBugfix5BHomepageSessionsCapacityReserveAcrossIPs(t *testing.T) {
	s := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t),
		envOverrides: map[string]string{}}
	for i := 0; i < 40; i++ {
		cookie := fmt.Sprintf("driftline_session=%032x", i+101)
		remote := fmt.Sprintf("203.0.113.%d:40000", i+1)
		resp := driftRespond(t, s, "GET", "/", remote,
			map[string]string{"Cookie": cookie}, "")
		if !strings.Contains(statusLine(resp), " 200 ") {
			t.Fatalf("homepage %d = %q", i, statusLine(resp))
		}
	}
	if got, want := s.driftState().playersOnline(), driftlineCapacity-relayReserveSlots; got != want {
		t.Fatalf("homepage sessions=%d want capacity-reserve %d", got, want)
	}
}

// Thin watcher work can run out of order: the newer restart's
// work lands first and starts the connector; the superseded
// older work must not stop the new connector.
func TestBugfix5BThinOutOfOrderWorkDoesNotKillNew(t *testing.T) {
	clearTunnelIntentEnv(t)
	t.Setenv("LINK_FAIL", "")
	t.Setenv("PUBLIC_HOST", "")
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	fake := &bugfix5Plugin{}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on")
	work1 := m.beginApply("restart")
	work2 := m.beginApply("restart")
	if work1 == nil || work2 == nil {
		t.Fatal("restart work nil")
	}
	work2() // newer first: starts the new connector
	work1() // superseded: must not kill it
	started, stopped := fake.counts()
	m.applyMu.Lock()
	running := m.running
	m.applyMu.Unlock()
	if !running || stopped != 0 {
		t.Fatalf("out-of-order work killed new connector: started=%d stopped=%d running=%v",
			started, stopped, running)
	}
	m.apply("off")
	if _, stopped := fake.counts(); stopped != 1 {
		t.Fatalf("off stopped=%d want exactly 1 (owed stop discharged once)", stopped)
	}
}

// A second start failure while the first retry loop is alive
// must be relayed, not dropped by the retrying latch.
func TestBugfix5BRetryPendingRelay(t *testing.T) {
	clearTunnelIntentEnv(t)
	t.Setenv("LINK_FAIL", "")
	oldDelay := netStartRetryDelay
	netStartRetryDelay = 40 * time.Millisecond
	t.Cleanup(func() { netStartRetryDelay = oldDelay })
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	fake := &bugfix5Plugin{startFn: func(int) int { return 1 }}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on")      // fail 1: retry loop A scheduled
	m.apply("restart") // fail 2 while A alive: must relay
	waitFor(t, "relayed retry attempt", func() bool {
		started, _ := fake.counts()
		return started >= 3
	})
	m.apply("off")
	waitFor(t, "retry loop exit", func() bool {
		m.applyMu.Lock()
		defer m.applyMu.Unlock()
		return !m.retrying
	})
}

// off's cf_stop runs outside applyMu: a slow stop must not
// block state transitions for its whole duration.
func TestBugfix5BOffStopOutsideApplyMu(t *testing.T) {
	clearTunnelIntentEnv(t)
	t.Setenv("LINK_FAIL", "")
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	fake := &bugfix5Plugin{stopFn: func(int) int {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return 0
	}}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on")
	done := make(chan struct{})
	go func() { m.apply("off"); close(done) }()
	<-entered
	locked := make(chan struct{})
	go func() {
		m.applyMu.Lock()
		m.applyMu.Unlock()
		close(locked)
	}()
	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		close(release)
		<-done
		t.Fatal("applyMu held across cf_stop")
	}
	close(release)
	<-done
}

// Classic wedged connector: LINK_FAIL=stopped while the
// connector process still runs. The watchdog must ask for a
// restart, not an "on" the classic launcher no-ops.
func TestBugfix5BWatchdogStoppedWritesRestart(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	var actions []string
	r.connectorActionFn = func(a string) { actions = append(actions, a) }
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.connectorNextTry = time.Now().Add(-time.Minute)
	r.mu.Unlock()
	t.Setenv("LINK_FAIL", "stopped")
	s.connectorWatchdog()
	if len(actions) != 1 || actions[0] != "restart" {
		t.Fatalf("watchdog actions=%v want [restart]", actions)
	}
}

// applyForm decisions are serialised and builds never run
// concurrently: a second apply during a rebuild records its
// decision and its rebuild is coalesced behind the claim,
// then runs -- it neither interleaves the decision nor
// deadlocks behind the build it supersedes.
func TestBugfix5BApplyFormSerialised(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	_ = s.currentForm()
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	var mu sync.Mutex
	concurrent, maxConcurrent, builds := 0, 0, 0
	r.mu.Lock()
	r.engineBuilt = true
	r.engineFingerprint = "stale"
	r.rebuildRetryDelay = 10 * time.Millisecond
	r.engineBuildFn = func() error {
		mu.Lock()
		concurrent++
		builds++
		if concurrent > maxConcurrent {
			maxConcurrent = concurrent
		}
		mu.Unlock()
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		mu.Lock()
		concurrent--
		mu.Unlock()
		return nil
	}
	r.mu.Unlock()
	first := make(chan struct{})
	go func() { s.applyForm(true); close(first) }()
	<-entered
	second := make(chan struct{})
	go func() { s.applyForm(true); close(second) }()
	select {
	case <-second:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("second applyForm decision deadlocked behind rebuild")
	}
	close(release)
	<-first
	waitFor(t, "coalesced second rebuild", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return builds >= 2
	})
	mu.Lock()
	defer mu.Unlock()
	if maxConcurrent != 1 {
		t.Fatalf("max concurrent builds=%d want 1", maxConcurrent)
	}
}

// Heartbeat heal cap re-arms after a day instead of staying
// dead for the life of the process.
func TestBugfix5BHealCapDailyRearm(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	now := time.Unix(1700000000, 0)
	r.nowFn = func() time.Time { return now }
	r.mu.Lock()
	r.heartbeatHealAttempts = heartbeatHealMaxAttempts
	r.heartbeatHealAt = now.Add(-25 * time.Hour)
	r.mu.Unlock()
	s.queueHeartbeatHeal()
	r.mu.Lock()
	attempts := r.heartbeatHealAttempts
	r.mu.Unlock()
	if attempts != 1 {
		t.Fatalf("heal attempts after daily re-arm=%d want 1", attempts)
	}
}

// Disk identity is shape-validated and self-heals; a malformed
// REALITY kv does not become the node identity.
func TestBugfix5BDiskIdentityValidated(t *testing.T) {
	clearTunnelIntentEnv(t)
	for _, k := range []string{"UUID", "UID", "TUUID", "PASSWORD", "PROXY_PASSWORD"} {
		t.Setenv(k, "")
	}
	dir := tempDirRetry(t)
	s := &runtimeState{baseDir: dir, runtimeDir: dir,
		envOverrides: map[string]string{}}
	if err := writeSealedState(filepath.Join(dir, ".c4"), []byte("not-a-uuid\n")); err != nil {
		t.Fatal(err)
	}
	got := s.resolveStableUUID()
	if !isValidUUIDv4(got) {
		t.Fatalf("disk invalid UUID accepted: %q", got)
	}
	s2 := &runtimeState{baseDir: dir, runtimeDir: dir,
		envOverrides: map[string]string{}}
	if got2 := s2.resolveStableUUID(); got2 != got {
		t.Fatalf("self-healed UUID not stable: %q -> %q", got, got2)
	}

	blob, _ := json.Marshal(map[string]string{
		"k": "garbage", "v": "also-garbage", "s": "zz", "x": "x",
	})
	enc := "# state v1\n" + base64.StdEncoding.EncodeToString(blob) + "\n"
	if err := writeSealedState(filepath.Join(dir, ".c5"), []byte(enc)); err != nil {
		t.Fatal(err)
	}
	s3 := &runtimeState{baseDir: dir, runtimeDir: dir,
		envOverrides: map[string]string{}}
	if err := s3.ensureRealityKeypair(); err != nil {
		t.Fatal(err)
	}
	priv, err1 := base64.RawURLEncoding.DecodeString(s3.privateKey)
	pub, err2 := base64.RawURLEncoding.DecodeString(s3.publicKey)
	if err1 != nil || err2 != nil || len(priv) != 32 || len(pub) != 32 {
		t.Fatalf("malformed REALITY kv accepted: k=%q v=%q", s3.privateKey, s3.publicKey)
	}
	if s3.shortID != "" || s3.spx != "" {
		t.Fatalf("malformed sid/spx kept: sid=%q spx=%q", s3.shortID, s3.spx)
	}
}

// API_PATH from the environment gets the same validation the
// console applies; a colliding/malformed value falls back
// instead of shadowing a cover/admin/ws route.
func TestBugfix5BAPIPathEnvValidated(t *testing.T) {
	for _, bad := range []string{"api/evil", "../evil", "has space", "ws",
		"secret-door-xyz", strings.Repeat("a", 129)} {
		dir := tempDirRetry(t)
		t.Setenv("API_PATH", bad)
		t.Setenv("ADMIN_PATH", "/secret-door-xyz")
		t.Setenv("SERVER_PORT", "10385")
		t.Setenv("EXPORT_FILE", "0")
		s := &runtimeState{baseDir: dir, envOverrides: map[string]string{}}
		if err := s.initConfig(); err != nil {
			t.Fatalf("API_PATH=%q initConfig: %v", bad, err)
		}
		if s.subPath == strings.TrimLeft(bad, "/") {
			t.Fatalf("invalid API_PATH %q accepted as subPath", bad)
		}
		if s.subPath == "" {
			t.Fatalf("API_PATH=%q fallback left empty subPath", bad)
		}
	}
	dir := tempDirRetry(t)
	t.Setenv("API_PATH", "my-sub_1")
	t.Setenv("ADMIN_PATH", "")
	s := &runtimeState{baseDir: dir, envOverrides: map[string]string{}}
	if err := s.initConfig(); err != nil {
		t.Fatal(err)
	}
	if s.subPath != "my-sub_1" {
		t.Fatalf("valid API_PATH rejected: subPath=%q", s.subPath)
	}
	_ = os.Getenv
}

// TG permanent verdicts retry at a reduced rate, not every
// few minutes forever.
func TestBugfix5BTGPermanentReducedRate(t *testing.T) {
	s := bugfix2FTGState(t)
	setReachEnv(s, "NOTIFY_ON", "1")
	w := &tgWatcherState{}
	delay := s.tgNotifyStep(w, time.Now(), func(string) error {
		return &tgSendError{msg: "telegram HTTP 400", permanent: true}
	})
	if delay < 30*time.Minute {
		t.Fatalf("permanent TG delay=%v want >=30m", delay)
	}
}

// Gate hot-save reach-side兜底: a UDP_GAME change that no save
// path applied still rebuilds via periodic reconcile because
// the engine fingerprint went stale. (Immediate save-time
// trigger needs admin reachKeys -- A-group handoff.)
func TestBugfix5BGateStaleReconcileRebuilds(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	_ = s.currentForm()
	builds := 0
	r.mu.Lock()
	r.engineBuilt = true
	r.engineFingerprint = s.engineSettingsFingerprint()
	r.nextRebuildRetry = time.Time{}
	r.engineBuildFn = func() error { builds++; return nil }
	r.mu.Unlock()
	setReachEnv(s, "UDP_GAME", "0")
	if !s.engineSettingsStale() {
		t.Fatal("UDP_GAME change did not stale the engine fingerprint")
	}
	s.reconcileReach()
	if builds != 1 {
		t.Fatalf("reconcile builds=%d want 1", builds)
	}
}
