package main

// Bug-hunt4 group B regressions: reach/net/tunnelwrap/heartbeat.

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type bugfix3Plugin struct {
	mu       sync.Mutex
	started  int
	stopped  int
	hostVal  string
	stateVal string
	startFn  func(call int) int
}

func (f *bugfix3Plugin) start(string) int {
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
func (f *bugfix3Plugin) stop() int {
	f.mu.Lock()
	f.stopped++
	f.mu.Unlock()
	return 0
}
func (f *bugfix3Plugin) host() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hostVal
}
func (f *bugfix3Plugin) state() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stateVal != "" {
		return f.stateVal
	}
	if f.hostVal != "" {
		return "up"
	}
	return "noanswer"
}
func (f *bugfix3Plugin) setHost(h string) {
	f.mu.Lock()
	f.hostVal = h
	f.mu.Unlock()
}
func (f *bugfix3Plugin) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.started, f.stopped
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// Thin watchHost: disconnect past grace unpublishes the dead
// node; the same hostname reconnecting republishes it.
func TestBugfix3BWatchHostDisconnectGraceSameName(t *testing.T) {
	clearTunnelIntentEnv(t)
	oldFast, oldSlow, oldGrace := watchPollFast, watchPollSlow, watchDisconnectGrace
	watchPollFast, watchPollSlow, watchDisconnectGrace = 5*time.Millisecond, 5*time.Millisecond, 40*time.Millisecond
	t.Cleanup(func() { watchPollFast, watchPollSlow, watchDisconnectGrace = oldFast, oldSlow, oldGrace })
	t.Setenv("LINK_FAIL", "")
	t.Setenv("PUBLIC_HOST", "")
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	fake := &bugfix3Plugin{hostVal: "sim-aaa.trycloudflare.com"}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on")
	waitFor(t, "initial publish", func() bool {
		return os.Getenv("PUBLIC_HOST") == "sim-aaa.trycloudflare.com" &&
			os.Getenv("LINK_FAIL") == ""
	})
	// Edge disconnect: host vanishes, connector still running.
	fake.setHost("")
	waitFor(t, "grace unpublish", func() bool {
		return os.Getenv("LINK_FAIL") == "stopped"
	})
	waitFor(t, "tunnelUp down after disconnect unpublish", func() bool {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return !s.tunnelUp
	})
	// Same name reconnects: must republish despite equality.
	fake.setHost("sim-aaa.trycloudflare.com")
	waitFor(t, "same-name republish", func() bool {
		return os.Getenv("LINK_FAIL") == "" &&
			os.Getenv("PUBLIC_HOST") == "sim-aaa.trycloudflare.com"
	})
	m.applyMu.Lock()
	watchDone := m.watchDone
	m.applyMu.Unlock()
	m.apply("off")
	// Watch goroutine must exit before cleanup restores
	// the poll vars it reads.
	<-watchDone
}

// Off during a blocked module download wins and returns
// promptly; the stale on does not resurrect the connector.
func TestBugfix3BOffWinsDuringLoad(t *testing.T) {
	clearTunnelIntentEnv(t)
	t.Setenv("LINK_FAIL", "")
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	fake := &bugfix3Plugin{}
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	m := &netManager{s: s, load: func() (netPlugin, string) {
		entered <- struct{}{}
		<-release
		return fake, ""
	}}
	done := make(chan struct{})
	go func() { m.apply("on"); close(done) }()
	<-entered
	offDone := make(chan struct{})
	go func() { m.apply("off"); close(offDone) }()
	select {
	case <-offDone:
	case <-time.After(2 * time.Second):
		t.Fatal("off blocked behind module download")
	}
	close(release)
	<-done
	m.applyMu.Lock()
	running := m.running
	m.applyMu.Unlock()
	if running {
		t.Fatal("stale on resurrected connector after off")
	}
	if got := os.Getenv("LINK_FAIL"); got != "off" {
		t.Fatalf("LINK_FAIL=%q want off", got)
	}
	// The stale start is now refused before cf_start, so
	// either it never started or it was stopped after.
	if started, stopped := fake.counts(); started > 0 && stopped == 0 {
		t.Fatal("stale start was not stopped")
	}
}

// Slow-exit start failure retries boundedly and recovers.
func TestBugfix3BStartRetryAfterSlowExit(t *testing.T) {
	clearTunnelIntentEnv(t)
	t.Setenv("LINK_FAIL", "")
	oldDelay := netStartRetryDelay
	netStartRetryDelay = 10 * time.Millisecond
	t.Cleanup(func() { netStartRetryDelay = oldDelay })
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	fake := &bugfix3Plugin{startFn: func(call int) int {
		if call == 1 {
			return 1 // previous connector still exiting
		}
		return 0
	}}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on")
	waitFor(t, "retry recovery", func() bool {
		m.applyMu.Lock()
		defer m.applyMu.Unlock()
		return m.running
	})
	m.apply("off")
	waitFor(t, "retry loop exit", func() bool {
		m.applyMu.Lock()
		defer m.applyMu.Unlock()
		return !m.retrying
	})
}

// Manager shutdown (rt1) refuses later on.
func TestBugfix3BManagerShutdownRefusesOn(t *testing.T) {
	clearTunnelIntentEnv(t)
	// shutdown publishes LINK_FAIL=stopped into the process
	// environment; restore it or later tests (sim matrix)
	// see a suppressed relay and lose the tunnel node.
	prevLinkFail, hadLinkFail := os.LookupEnv("LINK_FAIL")
	t.Cleanup(func() {
		if hadLinkFail {
			_ = os.Setenv("LINK_FAIL", prevLinkFail)
		} else {
			_ = os.Unsetenv("LINK_FAIL")
		}
	})
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	fake := &bugfix3Plugin{}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on")
	m.shutdown()
	m.apply("on")
	if started, _ := fake.counts(); started != 1 {
		t.Fatalf("started=%d after shutdown on", started)
	}
}

// Heartbeat heal cooldown follows the backoff ladder.
func TestBugfix3BHeartbeatHealBackoff(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	now := time.Now()
	r.mu.Lock()
	r.nowFn = func() time.Time { return now }
	r.engineBuildFn = func() error { return nil }
	r.mu.Unlock()
	s.queueHeartbeatHeal()
	waitFor(t, "first heal queued", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.heartbeatHealAttempts == 1 && !r.heartbeatHealQueue
	})
	// 30s later (old fixed cooldown) must NOT heal again:
	// ladder rung for attempt 1 is 2 minutes.
	now = now.Add(30 * time.Second)
	s.queueHeartbeatHeal()
	r.mu.Lock()
	attempts := r.heartbeatHealAttempts
	r.mu.Unlock()
	if attempts != 1 {
		t.Fatalf("heal flapped after 30s, attempts=%d", attempts)
	}
	now = now.Add(2 * time.Minute)
	s.queueHeartbeatHeal()
	waitFor(t, "second heal after ladder cooldown", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.heartbeatHealAttempts == 2
	})
	// HY2 recovery resets the ladder.
	s.noteEngineBuilt(reachForm{runUDP: true}, true, true, false)
	r.mu.Lock()
	attempts = r.heartbeatHealAttempts
	r.mu.Unlock()
	if attempts != 0 {
		t.Fatalf("attempts=%d after HY2 recovery", attempts)
	}
}

// rt1 latch: pending rebuild and heartbeat refuse to run.
func TestBugfix3BReachStoppedGates(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	builds := 0
	r.mu.Lock()
	r.engineBuildFn = func() error { builds++; return nil }
	r.stopped = true
	r.mu.Unlock()
	s.rebuildEngineDesired(reachForm{}, 0, s.currentFormInput())
	if builds != 0 {
		t.Fatal("engine built behind stopped latch")
	}
	s.syncUDPHeartbeat()
	if s.heartbeatListening() {
		t.Fatal("heartbeat bound behind stopped latch")
	}
	s.queueHeartbeatHeal()
	r.mu.Lock()
	attempts := r.heartbeatHealAttempts
	r.mu.Unlock()
	if attempts != 0 {
		t.Fatal("heal queued behind stopped latch")
	}
}

// First-sample race: boot seed makes a later clear visible
// as a transition that restarts onto the quick tunnel.
func TestBugfix3BPairSeedFirstSample(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_SECRET", "tok-value")
	s.seedPairSample()
	setReachEnv(s, "TUNNEL_SECRET", "")
	var actions []string
	r := s.reach()
	r.mu.Lock()
	r.connectorActionFn = func(a string) { actions = append(actions, a) }
	r.mu.Unlock()
	s.applyForm(true)
	found := false
	for _, a := range actions {
		if a == "restart" {
			found = true
		}
	}
	if !found {
		t.Fatalf("clear after seed wrote no restart, actions=%v", actions)
	}
}

// Verified-manifest counter persistence: rollback and
// equal-counter replay refused, cached digest available,
// exact-bytes expiry fallback only.
func TestBugfix3BManifestCounterPersistence(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{}}
	s.runtimeDir = t.TempDir()
	digest := strings.Repeat("a", 64)
	body := []byte(fmt.Sprintf(
		`{"version":1,"rollback_counter":5,"expires_at":%d}`,
		time.Now().Add(time.Hour).Unix()))
	if !s.checkVerifiedManifest(body, 5, "net-x86.so", digest) {
		t.Fatal("first verified manifest refused")
	}
	if s.checkVerifiedManifest(body, 4, "net-x86.so", digest) {
		t.Fatal("rollback counter accepted")
	}
	other := []byte(fmt.Sprintf(
		`{"version":1,"rollback_counter":5,"expires_at":%d,"x":1}`,
		time.Now().Add(time.Hour).Unix()))
	if s.checkVerifiedManifest(other, 5, "net-x86.so", digest) {
		t.Fatal("equal-counter replay with different bytes accepted")
	}
	if !s.checkVerifiedManifest(body, 5, "net-x86.so", digest) {
		t.Fatal("same verified manifest refused")
	}
	if got, ok := s.cachedManifestDigest("net-x86.so"); !ok || got != digest {
		t.Fatalf("cached digest %q ok=%v", got, ok)
	}
	if _, ok := s.cachedManifestDigest("net-arm.so"); ok {
		t.Fatal("cached digest for wrong asset")
	}
	// Expired exact bytes: record them while valid-shaped,
	// then the same bytes past expiry fall back; different
	// expired bytes do not.
	expired := []byte(fmt.Sprintf(
		`{"version":1,"rollback_counter":6,"expires_at":%d}`,
		time.Now().Add(-time.Hour).Unix()))
	if !s.checkVerifiedManifest(expired, 6, "net-x86.so", digest) {
		t.Fatal("record expired-shape manifest refused")
	}
	if got, ok := s.expiredVerifiedManifest(expired, "net-x86.so"); !ok || got != digest {
		t.Fatalf("expired exact-bytes fallback %q ok=%v", got, ok)
	}
	tampered := []byte(fmt.Sprintf(
		`{"version":1,"rollback_counter":6,"expires_at":%d,"x":2}`,
		time.Now().Add(-time.Hour).Unix()))
	if _, ok := s.expiredVerifiedManifest(tampered, "net-x86.so"); ok {
		t.Fatal("expired tampered manifest fell back")
	}
}

// Manifest fetch cap is 1 MiB, not 64 MiB.
func TestBugfix3BManifestFetchCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, manifestFetchCap+1))
	}))
	defer srv.Close()
	if _, err := fetchBytes(srv.URL, 5*time.Second); err == nil {
		t.Fatal("oversized manifest accepted")
	}
}

// Settings UDP_MASK silences the shared-socket responder;
// global rate cap bounds a many-source flood.
func TestBugfix3BUDPGameGateAndGlobalCap(t *testing.T) {
	s := reachTestState(t)
	pkt := buildUDPGameRequest(udpGamePing, 1, []byte("12345678"), 64)
	addr := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 40000}
	setReachEnv(s, "UDP_MASK", "1")
	if reply := s.handleUDPGamePacket(pkt, addr); reply != nil {
		t.Fatal("DLG1 answered under settings UDP_MASK=1")
	}
	lim := &udpGameRateLimiter{counts: make(map[string]int)}
	now := time.Now()
	for i := 0; i < udpGameRateGlobal; i++ {
		// Distinct source IPs: the per-source cap is per IP
		// (port rotation no longer multiplies the budget,
		// bug-hunt6 team4/11), so one IP would hit its own
		// 60/window cap long before the global cap.
		a := &net.UDPAddr{IP: net.IPv4(198, 51, byte(i/250), byte(i%250+1)),
			Port: 20000 + i}
		if !lim.allow(a, now) {
			t.Fatalf("allow %d refused under global cap", i)
		}
	}
	a := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 30000}
	if lim.allow(a, now) {
		t.Fatal("global cap exceeded")
	}
	if len(lim.counts) > udpGameRateGlobal {
		t.Fatalf("rate table grew to %d past global cap", len(lim.counts))
	}
}

// Heartbeat status line is rendered in the console.
func TestBugfix3BHeartbeatStatusInConsole(t *testing.T) {
	s := reachTestState(t)
	_, _, status := s.reachConsoleParts("/x", "csrf")
	if !strings.Contains(status, "UDP 游戏心跳") {
		t.Fatal("heartbeat status line missing from console status card")
	}
}
