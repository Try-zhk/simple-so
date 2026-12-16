package main

// Regression pins for the connector-heal batch:
//  1. tunnel-origin /save signals relay.want only after the
//     response flushes; a disruptive signal answers a 200
//     intermediate page, never a 303 to the old domain.
//  2. LINK_FAIL=off with a form that wants the connector
//     self-heals (watchdog ladder + manual apply), instead
//     of sitting at 等连接器连通 forever.
//  3. Hot-releasing OFFLINE_MODE / TUNNEL_MODE=off emits a
//     relay "on" signal.
//  4. A failed engine rebuild answers honestly, not saved=1;
//     a queued rebuild answers queued.
//  5. Flipping NODE_WS while the tunnel is down does not
//     rebuild the engine (effective inbound set unchanged).

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func healRelayWant(t *testing.T, s *runtimeState) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if err != nil {
		return ""
	}
	return string(raw)
}

func healPollWant(t *testing.T, s *runtimeState, prefix string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if strings.HasPrefix(healRelayWant(t, s), prefix) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("relay.want = %q, want prefix %q", healRelayWant(t, s), prefix)
}

func healSecretSession(t *testing.T, s *runtimeState) (string, string) {
	t.Helper()
	adminState.dropAllSessions()
	id, sess := adminState.newSession("secret")
	if id == "" || sess == nil {
		t.Fatal("no secret session")
	}
	t.Cleanup(adminState.dropAllSessions)
	return "driftline_admin=" + id, sess.csrf
}

// 1a. Tunnel-origin toggle-off: persist first, 200
// intermediate page, relay.want off only after the flush.
func TestConnectorHealTunnelSaveDefersOffSignal(t *testing.T) {
	oldDelay := adminSaveConnectorDelay
	adminSaveConnectorDelay = 30 * time.Millisecond
	t.Cleanup(func() { adminSaveConnectorDelay = oldDelay })

	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	s.mu.Lock()
	s.tunnelUp = true
	s.argoDomain = "old-tunnel.example.com"
	s.mu.Unlock()
	cookie, csrf := healSecretSession(t, s)
	secret := s.adminSecretPath()

	resp := driftRespond(t, s, "POST", secret+"/save", "127.0.0.1:1",
		map[string]string{
			"Cookie":           cookie,
			"CF-Ray":           "test-ray",
			"CF-Connecting-IP": "198.51.100.9",
		},
		"csrf="+csrf+"&TUNNEL_ENABLE=0")
	if !strings.Contains(statusLine(resp), " 200 ") {
		t.Fatalf("tunnel toggle-off save = %q, want 200 intermediate\n%s",
			statusLine(resp), respBody(resp))
	}
	if strings.Contains(resp, "Location:") || strings.Contains(resp, "saved=1") {
		t.Fatalf("disruptive tunnel save redirected to old domain:\n%s", resp)
	}
	if !strings.Contains(respBody(resp), "连接器正在按新设置停止/重启") {
		t.Fatalf("intermediate page wording missing:\n%s", respBody(resp))
	}
	// Persisted synchronously, signal not yet written.
	if got := s.getEnv("TUNNEL_ENABLE", ""); got != "0" {
		t.Fatalf("TUNNEL_ENABLE = %q, want persisted 0", got)
	}
	if want := healRelayWant(t, s); strings.HasPrefix(want, "off") {
		t.Fatalf("relay.want off written before response flush: %q", want)
	}
	healPollWant(t, s, "off")
}

// 1b. Tunnel-origin credential change: restart is deferred
// the same way (old domain must not receive the 303).
func TestConnectorHealTunnelSaveDefersRestartSignal(t *testing.T) {
	oldDelay := adminSaveConnectorDelay
	adminSaveConnectorDelay = 30 * time.Millisecond
	t.Cleanup(func() { adminSaveConnectorDelay = oldDelay })

	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	s.mu.Lock()
	s.tunnelUp = true
	s.argoDomain = "old-tunnel.example.com"
	s.mu.Unlock()
	cookie, csrf := healSecretSession(t, s)
	secret := s.adminSecretPath()

	resp := driftRespond(t, s, "POST", secret+"/save", "127.0.0.1:1",
		map[string]string{
			"Cookie":           cookie,
			"CF-Ray":           "test-ray",
			"CF-Connecting-IP": "198.51.100.9",
		},
		"csrf="+csrf+"&TUNNEL_ENABLE=1"+
			"&TUNNEL_SECRET="+url.QueryEscape("fixed-new-token")+
			"&PUBLIC_HOST=relay.example.com")
	if !strings.Contains(statusLine(resp), " 200 ") ||
		strings.Contains(resp, "Location:") {
		t.Fatalf("tunnel credential save = %q, want 200 intermediate\n%s",
			statusLine(resp), respBody(resp))
	}
	if want := healRelayWant(t, s); strings.HasPrefix(want, "restart") {
		t.Fatalf("relay.want restart written before response flush: %q", want)
	}
	healPollWant(t, s, "restart")
}

// 1c. Direct-origin save keeps the synchronous signal and
// the ordinary 303 (its response never travels the tunnel).
func TestConnectorHealDirectSaveStaysSynchronous(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	cookie, csrf := healSecretSession(t, s)
	secret := s.adminSecretPath()

	resp := driftRespond(t, s, "POST", secret+"/save", "192.0.2.40:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&TUNNEL_ENABLE=0")
	if !strings.Contains(statusLine(resp), " 303 ") ||
		!strings.Contains(resp, "saved=1") {
		t.Fatalf("direct toggle-off save = %q, want 303 saved=1\n%s",
			statusLine(resp), respBody(resp))
	}
	if want := healRelayWant(t, s); !strings.HasPrefix(want, "off") {
		t.Fatalf("direct save relay.want = %q, want immediate off", want)
	}
}

// 1d. A superseded deferred timer must not fire; the
// inheriting generation executes, revalidated against
// current settings (explicit off now wins over a recorded
// restart).
func TestConnectorHealDeferredSupersedeAndRevalidate(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "0")
	gen1 := s.beginDeferredConnectorDrive()
	if !s.recordDeferredConnectorDrive("restart") {
		t.Fatal("record inside deferral window refused")
	}
	gen2 := s.beginDeferredConnectorDrive() // inherits restart
	s.executeDeferredConnectorDrive(gen1)
	if want := healRelayWant(t, s); want != "" {
		t.Fatalf("superseded timer wrote relay.want %q", want)
	}
	s.executeDeferredConnectorDrive(gen2)
	if want := healRelayWant(t, s); !strings.HasPrefix(want, "off") {
		t.Fatalf("revalidated deferred drive = %q, want off (explicit off wins)", want)
	}
}

// 2a. Watchdog: LINK_FAIL=off + form wants connector +
// no hard off => ladder re-asserts "on", debounced.
func TestConnectorHealWatchdogOffLadder(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	t.Setenv("LINK_FAIL", "off")
	r := s.reach()
	var actions []string
	now := time.Now()
	r.mu.Lock()
	r.connectorActionFn = func(a string) { actions = append(actions, a) }
	r.nowFn = func() time.Time { return now }
	r.mu.Unlock()

	s.connectorWatchdog()
	if len(actions) != 1 || actions[0] != "on" {
		t.Fatalf("watchdog off heal actions = %v, want [on]", actions)
	}
	// Debounce: same instant, still off, no duplicate signal.
	s.connectorWatchdog()
	if len(actions) != 1 {
		t.Fatalf("watchdog off heal not debounced: %v", actions)
	}
	// Past the ladder rung it retries.
	now = now.Add(3 * time.Minute)
	s.connectorWatchdog()
	if len(actions) != 2 || actions[1] != "on" {
		t.Fatalf("watchdog off heal ladder retry = %v, want second on", actions)
	}
}

// 2b. Watchdog never heals against explicit/hard off.
func TestConnectorHealWatchdogRespectsHardOff(t *testing.T) {
	for name, setup := range map[string]func(*runtimeState){
		"explicit-off": func(s *runtimeState) {
			setReachEnv(s, "TUNNEL_ENABLE", "0")
			setReachEnv(s, "NODE_WS", "on")
		},
		"offline": func(s *runtimeState) {
			setReachEnv(s, "OFFLINE_MODE", "1")
			setReachEnv(s, "NODE_WS", "on")
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := reachTestState(t)
			setup(s)
			t.Setenv("LINK_FAIL", "off")
			r := s.reach()
			var actions []string
			r.mu.Lock()
			r.connectorActionFn = func(a string) { actions = append(actions, a) }
			r.mu.Unlock()
			s.connectorWatchdog()
			s.applyForm(true)
			for _, a := range actions {
				if a == "on" || a == "restart" {
					t.Fatalf("healed against hard/explicit off: %v", actions)
				}
			}
			if want := healRelayWant(t, s); strings.HasPrefix(want, "on") {
				t.Fatalf("relay.want on against hard/explicit off: %q", want)
			}
		})
	}
}

// 2b2. Simple logic: stock TUNNEL_MODE=off is NOT a hard
// off -- watchdog heals a requested tunnel under it.
func TestConnectorHealWatchdogIgnoresStockModeOff(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_MODE", "off")
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	t.Setenv("LINK_FAIL", "off")
	r := s.reach()
	var actions []string
	r.mu.Lock()
	r.connectorActionFn = func(a string) { actions = append(actions, a) }
	r.mu.Unlock()
	s.connectorWatchdog()
	s.applyForm(true)
	found := false
	for _, a := range actions {
		if a == "on" || a == "restart" {
			found = true
		}
	}
	if !found {
		t.Fatalf("watchdog did not heal under stock mode=off: %v", actions)
	}
}

// 2c. Manual apply heals LINK_FAIL=off immediately, both
// for a requested tunnel (launcher-owned early return) and
// for NODE_WS=on with a stale started flag.
func TestConnectorHealManualApplyOff(t *testing.T) {
	// Requested tunnel.
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	t.Setenv("LINK_FAIL", "off")
	r := s.reach()
	var actions []string
	r.mu.Lock()
	r.connectorActionFn = func(a string) { actions = append(actions, a) }
	r.connectorAttempt = 3
	r.connectorNextTry = time.Now().Add(time.Hour) // ladder parked
	r.mu.Unlock()
	s.applyForm(true)
	if len(actions) != 1 || actions[0] != "on" {
		t.Fatalf("manual apply heal (requested) = %v, want [on]", actions)
	}

	// NODE_WS=on, already started once, verdict fell to off.
	s2 := reachTestState(t)
	setReachEnv(s2, "NODE_WS", "on")
	t.Setenv("LINK_FAIL", "off")
	r2 := s2.reach()
	var actions2 []string
	r2.mu.Lock()
	r2.connectorActionFn = func(a string) { actions2 = append(actions2, a) }
	r2.started = true
	r2.connectorNextTry = time.Now().Add(time.Hour)
	r2.mu.Unlock()
	s2.applyForm(true)
	if len(actions2) != 1 || actions2[0] != "on" {
		t.Fatalf("manual apply heal (NODE_WS started) = %v, want [on]", actions2)
	}
}

// 3. Hot-releasing a hard off emits relay "on"; releasing
// into an explicit TUNNEL_ENABLE=0 does not.
func TestConnectorHealHardOffReleaseSignals(t *testing.T) {
	// OFFLINE_MODE 1 -> 0 with the tunnel switch on.
	s := reachTestState(t)
	setReachEnv(s, "OFFLINE_MODE", "1")
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	if _, err := s.adminSave("secret", url.Values{
		"OFFLINE_MODE": {"0"},
	}); err != nil {
		t.Fatal(err)
	}
	if want := healRelayWant(t, s); !strings.HasPrefix(want, "on") {
		t.Fatalf("offline release relay.want = %q, want on", want)
	}

	// Simple logic: stock TUNNEL_MODE=off never closed the
	// tunnel, so clearing it is no transition -- requested
	// before and after, and no "off" signal is written.
	s2 := reachTestState(t)
	setReachEnv(s2, "TUNNEL_MODE", "off")
	setReachEnv(s2, "TUNNEL_ENABLE", "1")
	if !s2.tunnelIntent().requested {
		t.Fatal("stock mode=off suppressed requested tunnel")
	}
	if _, err := s2.adminSave("secret", url.Values{
		"TUNNEL_MODE": {""},
	}); err != nil {
		t.Fatal(err)
	}
	if !s2.tunnelIntent().requested {
		t.Fatal("clearing stock mode=off turned tunnel off")
	}
	if want := healRelayWant(t, s2); strings.HasPrefix(want, "off") {
		t.Fatalf("mode clear wrote off signal: %q", want)
	}

	// Release into explicit off: no "on" resurrection.
	s3 := reachTestState(t)
	setReachEnv(s3, "OFFLINE_MODE", "1")
	setReachEnv(s3, "TUNNEL_ENABLE", "0")
	if _, err := s3.adminSave("secret", url.Values{
		"OFFLINE_MODE": {"0"},
	}); err != nil {
		t.Fatal(err)
	}
	if want := healRelayWant(t, s3); strings.HasPrefix(want, "on") {
		t.Fatalf("offline release into explicit off wrote on: %q", want)
	}
}

// 4a. Engine rebuild failure: adminSave and the HTTP
// response both say so; never saved=1.
func TestConnectorHealBuildFailureHonest(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "0")
	r := s.reach()
	r.mu.Lock()
	r.connectorFn = func(bool) {}
	r.engineBuildFn = func() error {
		f := s.currentForm()
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, false)
		return nil
	}
	r.mu.Unlock()
	s.applyForm(true) // initial build
	r.mu.Lock()
	r.engineBuildFn = func() error { return errors.New("build boom") }
	r.mu.Unlock()

	if _, err := s.adminSave("secret", url.Values{
		"NODE_TCP": {"off"},
	}); err == nil || !strings.Contains(err.Error(), "引擎重建失败") ||
		!strings.Contains(err.Error(), "设置已保存") {
		t.Fatalf("adminSave build failure err = %v, want honest persisted+rebuild-failed", err)
	}

	// HTTP shape on a fresh state: 500, no saved=1 redirect.
	s2 := reachTestState(t)
	setReachEnv(s2, "TUNNEL_ENABLE", "0")
	r2 := s2.reach()
	r2.mu.Lock()
	r2.connectorFn = func(bool) {}
	r2.engineBuildFn = func() error {
		f := s2.currentForm()
		s2.noteEngineBuilt(f, f.runTCP, f.runUDP, false)
		return nil
	}
	r2.mu.Unlock()
	s2.applyForm(true)
	r2.mu.Lock()
	r2.engineBuildFn = func() error { return errors.New("build boom") }
	r2.mu.Unlock()
	cookie, csrf := healSecretSession(t, s2)
	resp := driftRespond(t, s2, "POST", s2.adminSecretPath()+"/save",
		"192.0.2.40:1", map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&NODE_TCP=off")
	if !strings.Contains(statusLine(resp), " 500 ") ||
		!strings.Contains(respBody(resp), "引擎重建失败") ||
		strings.Contains(resp, "saved=1") {
		t.Fatalf("HTTP build failure = %q, want honest 500\n%s",
			statusLine(resp), respBody(resp))
	}
}

// 4b. Rebuild claim busy: save answers queued, not saved=1,
// and does not wait for the build.
func TestConnectorHealRebuildQueuedHonest(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "0")
	r := s.reach()
	r.mu.Lock()
	r.connectorFn = func(bool) {}
	r.engineBuildFn = func() error { return nil }
	r.rebuildRetryDelay = 10 * time.Second // queued retry outlives the test
	r.mu.Unlock()
	s.applyForm(true)
	s.mu.Lock()
	s.engineRebuildBusy = true
	s.mu.Unlock()
	result, err := s.adminSaveHTTP("secret", url.Values{
		"NODE_TCP": {"off"},
	}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !result.queued {
		t.Fatal("busy-claim rebuild save did not report queued")
	}
}

// 5. Resident in-ws (mux.go): the inbound is built whenever
// the form runs WS, tunnel registration or not, so a
// NODE_WS flip rebuilds even while the tunnel is down
// (drop/add the resident inbound) and the tunnel coming up
// rebuilds nothing -- publication follows the tunnel, the
// inbound does not. (Pre-refactor this pinned the opposite
// effective-inbound rule; that rebuild chain is deleted.)
func TestConnectorHealNodeWSFlipTunnelDownNoRebuild(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	r := s.reach()
	builds := 0
	r.mu.Lock()
	r.connectorFn = func(bool) {}
	r.engineBuildFn = func() error {
		builds++
		f := s.currentForm()
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, s.effectiveWSInbound(f))
		return nil
	}
	r.mu.Unlock()

	s.applyForm(true) // initial build, tunnel down
	if builds != 1 {
		t.Fatalf("initial builds = %d, want 1", builds)
	}
	setReachEnv(s, "NODE_WS", "off")
	if f := s.applyForm(true); f.runWS || builds != 2 {
		t.Fatalf("NODE_WS off while tunnel down must drop resident in-ws: form=%+v builds=%d", f, builds)
	}
	setReachEnv(s, "NODE_WS", "auto")
	if f := s.applyForm(true); !f.runWS || builds != 3 {
		t.Fatalf("NODE_WS on while tunnel down must build resident in-ws: form=%+v builds=%d", f, builds)
	}
	// Tunnel connects: in-ws is already resident, no rebuild.
	s.mu.Lock()
	s.tunnelUp = true
	s.mu.Unlock()
	s.applyForm(true)
	if builds != 3 {
		t.Fatalf("tunnel-up rebuilt resident in-ws: builds = %d, want 3", builds)
	}
	// Flip off while up: in-ws must be dropped, rebuild.
	setReachEnv(s, "NODE_WS", "off")
	s.applyForm(true)
	if builds != 4 {
		t.Fatalf("NODE_WS off while tunnel up builds = %d, want 4", builds)
	}
}
