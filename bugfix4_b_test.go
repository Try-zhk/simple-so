package main

// Bug-fix4 group B regressions: tunnel/connector/heartbeat/presence.

import (
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// Duplicate "on" while the first start is still in flight must
// not kill it (intentSeq bump by a no-op), and off->on during
// the in-flight start must adopt that start instead of dying.
func TestBugfix4BDuplicateOnAndOffOnAdopt(t *testing.T) {
	for _, seq := range [][]string{{"on"}, {"off", "on"}, {"bogus"}} {
		clearTunnelIntentEnv(t)
		t.Setenv("LINK_FAIL", "")
		t.Setenv("PUBLIC_HOST", "")
		s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
		fake := &bugfix3Plugin{}
		release := make(chan struct{})
		entered := make(chan struct{}, 1)
		m := &netManager{s: s, load: func() (netPlugin, string) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
			return fake, ""
		}}
		done := make(chan struct{})
		go func() { m.apply("on"); close(done) }()
		<-entered
		for _, a := range seq {
			m.apply(a)
		}
		close(release)
		<-done
		m.applyMu.Lock()
		running := m.running
		m.applyMu.Unlock()
		if !running {
			t.Fatalf("sequence %v: in-flight start killed, not running", seq)
		}
		m.apply("off")
	}
}

// Retry loop must not adopt an off's sequence and resurrect.
func TestBugfix4BRetryDoesNotAdoptOff(t *testing.T) {
	clearTunnelIntentEnv(t)
	t.Setenv("LINK_FAIL", "")
	oldDelay := netStartRetryDelay
	netStartRetryDelay = 30 * time.Millisecond
	t.Cleanup(func() { netStartRetryDelay = oldDelay })
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	// First start fails (slow exit), retry start succeeds but
	// the operator turns off while that retry is in flight:
	// simulate by failing second start too, off lands before
	// the retry loop adopts the sequence, third must not run.
	release := make(chan struct{})
	entered2 := make(chan struct{}, 1)
	fake := &bugfix3Plugin{startFn: func(call int) int {
		if call == 2 {
			entered2 <- struct{}{}
			<-release
			return 1
		}
		if call == 1 {
			return 1
		}
		return 0
	}}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on") // fails, retry scheduled
	<-entered2
	m.apply("off")
	close(release)
	time.Sleep(150 * time.Millisecond)
	started, _ := fake.counts()
	if started > 2 {
		t.Fatalf("retry resurrected after off: started=%d", started)
	}
	m.applyMu.Lock()
	running := m.running
	m.applyMu.Unlock()
	if running {
		t.Fatal("running after off")
	}
}

// Wedged connector (disconnect unpublished, still running):
// watchdog's "on" must restart it, not no-op.
func TestBugfix4BWedgedOnRestarts(t *testing.T) {
	clearTunnelIntentEnv(t)
	oldFast, oldSlow, oldGrace := watchPollFast, watchPollSlow, watchDisconnectGrace
	watchPollFast, watchPollSlow, watchDisconnectGrace = 5*time.Millisecond, 5*time.Millisecond, 30*time.Millisecond
	t.Cleanup(func() { watchPollFast, watchPollSlow, watchDisconnectGrace = oldFast, oldSlow, oldGrace })
	t.Setenv("LINK_FAIL", "")
	t.Setenv("PUBLIC_HOST", "")
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	fake := &bugfix3Plugin{hostVal: "sim-wed.trycloudflare.com"}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on")
	waitFor(t, "publish", func() bool { return os.Getenv("LINK_FAIL") == "" })
	fake.setHost("")
	waitFor(t, "wedged unpublish", func() bool {
		return os.Getenv("LINK_FAIL") == "stopped"
	})
	fake.setHost("sim-wed2.trycloudflare.com")
	m.apply("on") // self-heal
	started, _ := fake.counts()
	if started < 2 {
		t.Fatalf("wedged on was no-op: started=%d", started)
	}
	m.apply("off")
}

// Temporary hostname residue in the environ (previous run /
// previous connector) is cleared on off and on warming start;
// a configured fixed hostname is kept.
func TestBugfix4BTempHostResidueCleared(t *testing.T) {
	clearTunnelIntentEnv(t)
	t.Setenv("LINK_FAIL", "")
	t.Setenv("PUBLIC_HOST", "old-temp.trycloudflare.com")
	s := &runtimeState{port: 18080, envOverrides: map[string]string{},
		argoDomain: "old-temp.trycloudflare.com", tunnelUp: true}
	fake := &bugfix3Plugin{}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("off")
	if got := os.Getenv("PUBLIC_HOST"); got != "" {
		t.Fatalf("temp residue kept after off: %q", got)
	}
	// Fixed configured host survives off.
	t.Setenv("PUBLIC_HOST", "node.example.test")
	m2 := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m2.lastPublishedHost = "node.example.test"
	m2.apply("off")
	if got := os.Getenv("PUBLIC_HOST"); got != "node.example.test" {
		t.Fatalf("fixed host cleared on off: %q", got)
	}
}

// Warming forever escalates to a restart after the timeout.
func TestBugfix4BWarmingTimeoutEscalates(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	t0 := time.Unix(1700000000, 0)
	now := t0
	r.nowFn = func() time.Time { return now }
	var actions []string
	r.connectorActionFn = func(a string) { actions = append(actions, a) }
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.connectorNextTry = t0.Add(-time.Minute)
	r.mu.Unlock()
	t.Setenv("LINK_FAIL", "warming")
	s.connectorWatchdog()
	if len(actions) != 0 {
		t.Fatalf("warming escalated immediately: %v", actions)
	}
	now = t0.Add(11 * time.Minute)
	s.connectorWatchdog()
	if len(actions) != 1 || actions[0] != "restart" {
		t.Fatalf("warming timeout actions=%v want [restart]", actions)
	}
}

// Presence fake sessions must leave relay reserve slots.
func TestBugfix4BPresenceLeavesRelayReserve(t *testing.T) {
	st := &driftlineState{sessions: map[string]time.Time{}}
	admitted := 0
	for i := 0; i < driftlineCapacity+8; i++ {
		key := fmt.Sprintf("c:fake%d", i)
		if st.presenceReserveKey(key, fmt.Sprintf("10.0.0.%d", i)) {
			admitted++
			st.touchSession(key, true)
		}
	}
	if admitted >= driftlineCapacity {
		t.Fatalf("presence admitted %d, fills whole room", admitted)
	}
	relay := 0
	for st.relayReserve() {
		relay++
		if relay > driftlineCapacity {
			t.Fatal("relay over capacity")
		}
	}
	if relay < 4 {
		t.Fatalf("relay reserve only %d slots after presence flood", relay)
	}
}

// UDP join keys by IP, not IP:port (port rotation = one pilot).
func TestBugfix4BUDPJoinByIP(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t), envOverrides: map[string]string{}}
	for i := 0; i < 40; i++ {
		addr := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 1000 + i}
		if reply := s.handleUDPGamePacket(
			buildUDPGameRequest(udpGameJoin, uint32(i), []byte("12345678"), 64),
			addr); reply == nil {
			t.Fatalf("join %d no reply", i)
		}
	}
	st := s.driftState()
	st.mu.Lock()
	n := len(st.udpSessions)
	st.mu.Unlock()
	if n != 1 {
		t.Fatalf("udpSessions=%d for one IP with rotating ports", n)
	}
}

// Heartbeat heal terminates after a bounded number of attempts.
func TestBugfix4BHeartbeatHealTerminates(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	now := time.Now()
	r.mu.Lock()
	r.nowFn = func() time.Time { return now }
	r.engineBuildFn = func() error { return nil }
	r.mu.Unlock()
	for i := 0; i < 20; i++ {
		s.queueHeartbeatHeal()
		waitFor(t, "heal queue drain", func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			return !r.heartbeatHealQueue
		})
		now = now.Add(2 * time.Hour)
	}
	r.mu.Lock()
	attempts := r.heartbeatHealAttempts
	r.mu.Unlock()
	if attempts > 8 {
		t.Fatalf("heartbeat heal attempts=%d, unbounded", attempts)
	}
}

// Deciding the UDP plan must not defeat a panel lock (it
// writes no environ), and the gate keys are part of the engine
// fingerprint (hot toggle rebuilds so the overlay wrap
// decision re-runs).
func TestBugfix4BGatePublishKeepsPanelLock(t *testing.T) {
	t.Setenv("UDP_MASK", "1")
	t.Setenv("HY2_OBFS", "")
	t.Setenv("UDP_GAME", "")
	s := &runtimeState{envOverrides: map[string]string{}}
	if got := s.buildUDPPlan(true, true); got.divert {
		t.Fatal("panel UDP_MASK=1 did not close diversion")
	}
	if !s.envManaged("UDP_MASK") {
		t.Fatal("plan decision defeated panel lock on UDP_MASK")
	}
	// Hot gate change changes the engine fingerprint.
	t.Setenv("UDP_MASK", "")
	t.Setenv("HY2_OBFS", "")
	s2 := reachTestState(t)
	s2.mu.Lock()
	s2.envOverrides["UDP_MASK"] = "0"
	s2.mu.Unlock()
	before := s2.engineSettingsFingerprint()
	s2.mu.Lock()
	s2.envOverrides["UDP_MASK"] = "1"
	s2.mu.Unlock()
	if s2.engineSettingsFingerprint() == before {
		t.Fatal("UDP_MASK not in engine fingerprint; hot toggle never rebuilds")
	}
	if !strings.Contains(s2.engineSettingsFingerprint(), "UDP_MASK") {
		t.Fatal("fingerprint missing UDP_MASK key")
	}
}

// rt1 gate: channel rebuild / panel restart build paths refuse
// behind a stopped runtime and never leak the rebuild claim.
// (The tunnel-driven rebuild chain is deleted: the VMess inbound
// is resident, so there is no rebuildArgoInbound left to gate.)
func TestBugfix4BRt1GatesBuildPaths(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	r.mu.Lock()
	r.stopped = true
	r.form = reachForm{role: roleNodePanel, runWS: true, wantConnector: true}
	r.formInit = true
	r.mu.Unlock()
	if !s.claimEngineRebuild() {
		t.Fatal("claim should be free")
	}
	channelRebuildFn(s)
	s.mu.RLock()
	live := s.argoInboundLive
	busy := s.engineRebuildBusy
	built := s.boxInst != nil
	s.mu.RUnlock()
	if live {
		t.Fatal("channel rebuild marked inbound live behind rt1")
	}
	if built {
		t.Fatal("engine built behind rt1")
	}
	if busy {
		t.Fatal("channel rebuild leaked claim behind rt1")
	}
}

// Manifest reason word suppresses relay publication.
func TestBugfix4BManifestReasonSuppresses(t *testing.T) {
	if !linkSuppressesRelay("manifest", "node.example.test") {
		t.Fatal("manifest reason does not suppress dead relay node")
	}
	if hardConnectorFailure("manifest") {
		t.Fatal("manifest reason must be watchdog-retryable")
	}
}
