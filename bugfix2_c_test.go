package main

// Bug-hunt3 group C regressions: heartbeat收口 on every rebuild
// path, clearing the credential pair notifying the connector,
// connector self-death stop-before-restart (stdio套娃) and
// published-host residue, hot-rebuild fork self-heal.

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// bugfix2RestoreLinkFail: net-manager applies write LINK_FAIL
// into the libc environ; leaving "stopped" behind poisons
// later tests that read it libc-first (adoptRelayHost).
func bugfix2RestoreLinkFail(t *testing.T) {
	t.Helper()
	prev, had := os.LookupEnv("LINK_FAIL")
	t.Cleanup(func() {
		if had && prev != "" {
			_ = envSet("LINK_FAIL", prev)
		} else {
			_ = envUnset("LINK_FAIL")
			_ = os.Unsetenv("LINK_FAIL")
		}
	})
}

func bugfix2Poll(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// Clearing the pair that was the tunnel's only reason must
// notify the connector off even though it was launcher-owned
// (started=false), and must drop the dead domain.
func TestBugfix2ClearPairNotifiesOff(t *testing.T) {
	bugfix2RestoreLinkFail(t)
	s := reachTestState(t)
	r := s.reach()
	var actions []string
	r.connectorActionFn = func(a string) { actions = append(actions, a) }
	r.engineBuildFn = func() error { return nil }
	s.mu.Lock()
	s.envOverrides["RELAY_CONSOLE"] = "1"
	s.envOverrides["TUNNEL_SECRET"] = "dummy-token"
	s.envOverrides["PUBLIC_HOST"] = "fixed.example.test"
	s.argoDomain = "fixed.example.test"
	s.tunnelHost = "fixed.example.test"
	s.tunnelUp = true
	s.mu.Unlock()
	if f := s.applyForm(true); !f.wantConnector {
		t.Fatalf("pair-only form should want connector: %+v", f)
	}
	// Console clear: explicit empty tombstones.
	s.mu.Lock()
	s.envOverrides["TUNNEL_SECRET"] = ""
	s.envOverrides["PUBLIC_HOST"] = ""
	s.mu.Unlock()
	f := s.applyForm(true)
	if f.role != roleOff || f.wantConnector {
		t.Fatalf("cleared form = %+v, want roleOff", f)
	}
	if len(actions) != 1 || actions[0] != "off" {
		t.Fatalf("connector actions = %v, want [off]", actions)
	}
	s.mu.RLock()
	disabled, up, domain := s.disableArgo, s.tunnelUp, s.argoDomain
	s.mu.RUnlock()
	if !disabled || up || domain != "" {
		t.Fatalf("stale link state disabled=%v up=%v domain=%q", disabled, up, domain)
	}
	if !s.relayPairCleared() {
		t.Fatal("pair-cleared sticky gate not set")
	}
	// A staggered/stale thin-manager "on" must not resurrect it.
	clearTunnelIntentEnv(t)
	fake := &fakeNetPlugin{}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on")
	if fake.started != 0 {
		t.Fatalf("cleared tunnel resurrected, started=%d", fake.started)
	}
}

// A refresh already inside adoptRelayHost when the pair is
// cleared holds a pre-clear host snapshot; its write-back must
// not resurrect the dead domain / up flag over the synchronous
// clear (the aarch64 CI flake: disabled=true up=true
// domain=fixed.example.test). Deterministic: the snapshot hook
// parks the in-flight refresh until the clear has landed.
func TestBugfix2ClearPairStaleAdoptDoesNotResurrect(t *testing.T) {
	bugfix2RestoreLinkFail(t)
	s := reachTestState(t)
	r := s.reach()
	var actions []string
	r.connectorActionFn = func(a string) { actions = append(actions, a) }
	r.engineBuildFn = func() error { return nil }
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	s.mu.Lock()
	s.envOverrides["RELAY_CONSOLE"] = "1"
	s.envOverrides["TUNNEL_SECRET"] = "dummy-token"
	s.envOverrides["PUBLIC_HOST"] = "fixed.example.test"
	s.argoDomain = "fixed.example.test"
	s.tunnelHost = "fixed.example.test"
	s.tunnelUp = true
	s.adoptHook = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	s.mu.Unlock()
	if f := s.applyForm(true); !f.wantConnector {
		t.Fatalf("pair-only form should want connector: %+v", f)
	}
	// The refresh applyForm spawned is now parked inside
	// adoptRelayHost with the pre-clear host snapshot.
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("refresh never entered adoptRelayHost")
	}
	s.mu.Lock()
	s.envOverrides["TUNNEL_SECRET"] = ""
	s.envOverrides["PUBLIC_HOST"] = ""
	s.mu.Unlock()
	f := s.applyForm(true)
	if f.role != roleOff || f.wantConnector {
		t.Fatalf("cleared form = %+v, want roleOff", f)
	}
	if len(actions) != 1 || actions[0] != "off" {
		t.Fatalf("connector actions = %v, want [off]", actions)
	}
	close(release)
	// Flush: a synchronous refresh queues behind the parked one
	// (and the one the clear spawned) on subRefreshMu.
	s.refreshSubscription()
	s.mu.RLock()
	disabled, up, domain := s.disableArgo, s.tunnelUp, s.argoDomain
	s.mu.RUnlock()
	if !disabled || up || domain != "" {
		t.Fatalf("stale adopt resurrected link state disabled=%v up=%v domain=%q",
			disabled, up, domain)
	}
}

// Clearing the pair while NODE_WS=on keeps the form but must
// restart the connector off the fixed credential (quick tunnel).
func TestBugfix2ClearPairNodeWSRestarts(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	var actions []string
	r.connectorActionFn = func(a string) { actions = append(actions, a) }
	r.engineBuildFn = func() error { return nil }
	setReachEnv(s, "NODE_WS", "on")
	s.mu.Lock()
	s.envOverrides["RELAY_CONSOLE"] = "1"
	s.envOverrides["TUNNEL_SECRET"] = "dummy-token"
	s.envOverrides["PUBLIC_HOST"] = "fixed.example.test"
	s.argoDomain = "fixed.example.test"
	s.tunnelUp = true
	s.mu.Unlock()
	s.applyForm(true)
	s.mu.Lock()
	s.envOverrides["TUNNEL_SECRET"] = ""
	s.envOverrides["PUBLIC_HOST"] = ""
	s.mu.Unlock()
	f := s.applyForm(true)
	if !f.wantConnector {
		t.Fatalf("NODE_WS=on form should still want connector: %+v", f)
	}
	if len(actions) != 1 || actions[0] != "restart" {
		t.Fatalf("connector actions = %v, want [restart]", actions)
	}
	s.mu.RLock()
	domain := s.argoDomain
	s.mu.RUnlock()
	if domain != "" {
		t.Fatalf("stale fixed domain kept: %q", domain)
	}
}

// Every rebuildClaimed build releases the heartbeat socket
// before binding HY2, and rebinds it afterwards only when HY2
// is still degraded.
func TestBugfix2RebuildStopsHeartbeatBeforeBuild(t *testing.T) {
	s := reachTestState(t)
	s.hy2Port = freeUDPPort(t)
	defer s.stopUDPHeartbeat()
	t.Setenv("TUNNEL_ENABLE", "0")
	r := s.reach()
	r.connectorFn = func(bool) {}
	degraded := true
	listeningAtBuild := true
	r.engineBuildFn = func() error {
		listeningAtBuild = s.heartbeatListening()
		f := s.currentForm()
		s.noteEngineBuilt(f, f.runTCP, f.runUDP && !degraded, f.runWS)
		return nil
	}
	// UDP off: standalone heartbeat owns the port.
	setReachEnv(s, "NODE_UDP", "off")
	s.applyForm(true)
	if !s.heartbeatListening() {
		t.Fatal("heartbeat should own port while UDP off")
	}
	// UDP back on but HY2 degraded: build must not see the
	// heartbeat on the port, and afterwards it rebinds as the
	// intended fallback.
	setReachEnv(s, "NODE_UDP", "on")
	s.applyForm(true)
	if listeningAtBuild {
		t.Fatal("heartbeat still bound during HY2 rebuild (port steal)")
	}
	if !s.heartbeatListening() {
		t.Fatal("heartbeat should rebind while HY2 degraded")
	}
	// Console-style rescue rebuild with HY2 now able to bind:
	// heartbeat released before build, gone afterwards.
	degraded = false
	s.rebuildEngineDesired(s.currentForm(), r.formGen, s.currentFormInput())
	if listeningAtBuild {
		t.Fatal("heartbeat still bound during rescue rebuild")
	}
	if s.heartbeatListening() {
		t.Fatal("heartbeat should stay off once HY2 live")
	}
}

// Console UDP restart is the operator self-rescue: it must
// release the heartbeat port before rebuilding.
func TestBugfix2ConsoleUDPRestartReleasesHeartbeat(t *testing.T) {
	s := reachTestState(t)
	s.hy2Port = freeUDPPort(t)
	defer s.stopUDPHeartbeat()
	t.Setenv("TUNNEL_ENABLE", "0")
	r := s.reach()
	r.connectorFn = func(bool) {}
	degraded := true
	listeningAtBuild := true
	r.engineBuildFn = func() error {
		listeningAtBuild = s.heartbeatListening()
		f := s.currentForm()
		s.noteEngineBuilt(f, f.runTCP, f.runUDP && !degraded, f.runWS)
		return nil
	}
	s.applyForm(true) // HY2 degraded, heartbeat fallback binds
	if !s.heartbeatListening() {
		t.Fatal("precondition: heartbeat should be bound while degraded")
	}
	secret := s.adminSecretPath()
	cookie := loginAndChange(t, s, secret)
	resp := driftRespond(t, s, "GET", secret, "192.0.2.60:1",
		map[string]string{"Cookie": cookie}, "")
	csrf := adminCSRF(t, resp)
	degraded = false
	resp = driftRespond(t, s, "POST", secret+"/reach", "192.0.2.60:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=restart&proto=udp")
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("udp restart = %q", statusLine(resp))
	}
	if listeningAtBuild {
		t.Fatal("console UDP restart built while heartbeat held the port")
	}
	if s.heartbeatListening() {
		t.Fatal("heartbeat should stay off after HY2 rescue")
	}
}

// A build path outside rebuildClaimed (tunnel-inbound rebuild,
// rt1->rt0) that degraded HY2 because the heartbeat held the
// port self-heals: port released, one rebuild queued.
func TestBugfix2NoteEngineBuiltHeartbeatHeal(t *testing.T) {
	s := reachTestState(t)
	s.hy2Port = freeUDPPort(t)
	defer s.stopUDPHeartbeat()
	t.Setenv("TUNNEL_ENABLE", "0")
	r := s.reach()
	r.connectorFn = func(bool) {}
	// HY2 desired but degraded: heartbeat fallback owns port,
	// stored form wants UDP (the rt1->rt0 / tunnel-rebuild
	// shape).
	r.engineBuildFn = func() error {
		f := s.currentForm()
		s.noteEngineBuilt(f, f.runTCP, false, f.runWS)
		return nil
	}
	s.applyForm(true)
	if !s.heartbeatListening() {
		t.Fatal("precondition: heartbeat bound")
	}
	builds := 0
	listeningAtBuild := true
	r.mu.Lock()
	r.engineBuildFn = func() error {
		builds++
		listeningAtBuild = s.heartbeatListening()
		s.noteEngineBuilt(reachForm{runTCP: true, runUDP: true}, true, true, false)
		return nil
	}
	r.mu.Unlock()
	s.mu.Lock()
	s.certPin = "pin"
	s.mu.Unlock()
	// Core-side build degraded HY2 while heartbeat held port.
	s.noteEngineBuilt(reachForm{runTCP: true, runUDP: true}, true, false, false)
	bugfix2Poll(t, "heal rebuild", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return builds == 1
	})
	if listeningAtBuild {
		t.Fatal("heal build ran while heartbeat held the port")
	}
	if s.heartbeatListening() {
		t.Fatal("heartbeat should stay off after heal")
	}
}

// Connector self-death: watchHost stops the module at once
// (stdio restore), clears the published hostname residue, and
// the next start does not stop a second time.
func TestBugfix2NetManagerSelfDeathStopsAndClears(t *testing.T) {
	bugfix2RestoreLinkFail(t)
	clearTunnelIntentEnv(t)
	t.Setenv("PUBLIC_HOST", "")
	prevFast, prevSlow := watchPollFast, watchPollSlow
	watchPollFast, watchPollSlow = 5*time.Millisecond, 5*time.Millisecond
	defer func() { watchPollFast, watchPollSlow = prevFast, prevSlow }()
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	fake := &fakeNetPlugin{}
	fake.setHost("abc.trycloudflare.com")
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on")
	bugfix2Poll(t, "host published", func() bool {
		return os.Getenv("PUBLIC_HOST") == "abc.trycloudflare.com"
	})
	fake.mu.Lock()
	fake.stateVal = "stopped"
	fake.mu.Unlock()
	bugfix2Poll(t, "self-death processed", func() bool {
		m.applyMu.Lock()
		defer m.applyMu.Unlock()
		return !m.running && !m.needsStop && fake.stopped == 1
	})
	if got := os.Getenv("PUBLIC_HOST"); got != "" {
		t.Fatalf("published host residue in environ: %q", got)
	}
	if got := os.Getenv("LINK_FAIL"); got != "stopped" {
		t.Fatalf("LINK_FAIL = %q, want stopped", got)
	}
	s.mu.RLock()
	domain, up := s.argoDomain, s.tunnelUp
	s.mu.RUnlock()
	if domain != "" || up {
		t.Fatalf("stale core link domain=%q up=%v", domain, up)
	}
	// Restart after death: already stopped by the watcher, so
	// exactly one stop total before the second start.
	fake.mu.Lock()
	fake.stateVal = ""
	fake.mu.Unlock()
	m.apply("restart")
	m.applyMu.Lock()
	started, stopped := fake.started, fake.stopped
	m.applyMu.Unlock()
	if started != 2 || stopped != 1 {
		t.Fatalf("after restart started=%d stopped=%d, want 2/1", started, stopped)
	}
	m.apply("off")
}

// Restart/on/off after a self-death the watcher has not
// processed (running already false, needsStop still true)
// must stop before starting / on off -- the stdio套娃 guard.
func TestBugfix2NetManagerStopBeforeStartAfterDeath(t *testing.T) {
	bugfix2RestoreLinkFail(t)
	clearTunnelIntentEnv(t)
	for _, action := range []string{"restart", "on", "off"} {
		s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
		fake := &fakeNetPlugin{}
		m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
		m.apply("on")
		// Simulate death observed by state but not yet by
		// watchHost's stop: manager no longer running, module
		// stdio still redirected.
		m.applyMu.Lock()
		m.running = false
		m.applyMu.Unlock()
		m.apply(action)
		m.applyMu.Lock()
		started, stopped := fake.started, fake.stopped
		m.applyMu.Unlock()
		wantStarted := 2
		if action == "off" {
			wantStarted = 1
		}
		if stopped != 1 || started != wantStarted {
			t.Fatalf("%s after death: started=%d stopped=%d, want %d/1",
				action, started, stopped, wantStarted)
		}
		m.apply("off")
	}
}

// Failed rebuild fork (desired rolled back, settings still ask
// for the new form) self-heals on the reconcile backoff ladder
// without a re-save.
func TestBugfix2RebuildForkReconcile(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	r := s.reach()
	r.connectorFn = func(bool) {}
	failCut := true
	builds := 0
	r.engineBuildFn = func() error {
		builds++
		r.mu.Lock()
		f := r.form
		r.mu.Unlock()
		if failCut && !f.runTCP {
			return errTestBuild
		}
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	s.applyForm(true)
	setReachEnv(s, "NODE_TCP", "off")
	s.applyForm(true)
	if got := s.currentForm(); !got.runTCP {
		t.Fatalf("precondition rollback form = %+v", got)
	}
	if _, _, _, _, code := s.engineActual(); code != "rebuild-failed" {
		t.Fatalf("engineErr = %q", code)
	}
	before := builds
	s.reconcileReach() // backoff not yet due: no flap
	if builds != before {
		t.Fatalf("reconcile rebuilt inside backoff: %d -> %d", before, builds)
	}
	failCut = false
	r.mu.Lock()
	r.nowFn = func() time.Time { return time.Now().Add(2 * time.Minute) }
	r.mu.Unlock()
	s.reconcileReach()
	if got := s.currentForm(); got.runTCP {
		t.Fatalf("fork not healed, form = %+v", got)
	}
	if _, _, _, _, code := s.engineActual(); code != "" {
		t.Fatalf("engineErr after heal = %q", code)
	}
	r.mu.Lock()
	failures := r.rebuildFailures
	r.mu.Unlock()
	if failures != 0 {
		t.Fatalf("rebuildFailures = %d after heal", failures)
	}
}

// Engine-affecting settings whose rebuild was dropped behind a
// busy claim (heying CHANNEL_*/DIRECT_ENABLE) are rebuilt by
// reconcile, exactly once.
func TestBugfix2EngineSettingsStaleReconcile(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	t.Setenv("CHANNEL_MODE", "single")
	r := s.reach()
	r.connectorFn = func(bool) {}
	builds := 0
	r.engineBuildFn = func() error {
		builds++
		f := s.currentForm()
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	s.applyForm(true)
	if builds != 1 {
		t.Fatalf("initial builds = %d", builds)
	}
	// Save landed, rebuild dropped: settings move, form doesn't.
	t.Setenv("CHANNEL_MODE", "compat")
	s.reconcileReach()
	if builds != 2 {
		t.Fatalf("stale settings not rebuilt: builds = %d", builds)
	}
	s.reconcileReach()
	if builds != 2 {
		t.Fatalf("reconcile rebuilt again without change: builds = %d", builds)
	}
}

// Relay hostname label syntax: wildcards/empty labels/
// underscores/hyphen edges are not publishable names.
func TestBugfix2NormalizeRelayHostLabels(t *testing.T) {
	for _, bad := range []string{
		"*.example.com", "a..example.com", "-bad.example.com",
		"bad-.example.com", "bad_host.example.com",
		"example.com:443", "例子.example.com",
	} {
		if got := normalizeRelayHost(bad); got != "" {
			t.Errorf("normalizeRelayHost(%q) = %q, want rejected", bad, got)
		}
	}
	if got := normalizeRelayHost("a-b.example.com"); got != "a-b.example.com" {
		t.Errorf("valid host rejected: %q", got)
	}
}

// Net module supply fail-closed: no manifest, or a manifest
// that does not vouch for this asset, means no module download
// and no dlopen -- in the unsigned era too.
func TestBugfix2NetPluginManifestFailClosed(t *testing.T) {
	digest := strings.Repeat("a", 64)
	cases := []struct {
		name       string
		manifest   string
		manifestOK bool
		keys       bool
		wantReason string
	}{
		{"no manifest", "", false, false, "download"},
		{"manifest without asset", `{"assets":[]}`, true, false, "refused"},
		{"manifest bad digest", `{"assets":[{"name":"net-x86.so","sha256":"zz"},{"name":"net-arm.so","sha256":"zz"}]}`, true, false, "refused"},
		{"keys but no signature", fmt.Sprintf(`{"assets":[{"name":"net-x86.so","sha256":%q},{"name":"net-arm.so","sha256":%q}]}`, digest, digest), true, true, "refused"},
		{"manifest with digest", fmt.Sprintf(`{"assets":[{"name":"net-x86.so","sha256":%q},{"name":"net-arm.so","sha256":%q}]}`, digest, digest), true, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			moduleHits := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch {
				case strings.HasSuffix(req.URL.Path, "/assets.json"):
					if !tc.manifestOK {
						http.NotFound(w, req)
						return
					}
					_, _ = w.Write([]byte(tc.manifest))
				case strings.HasSuffix(req.URL.Path, ".so"):
					moduleHits++
					_, _ = w.Write([]byte("not an elf"))
				default:
					http.NotFound(w, req)
				}
			}))
			defer srv.Close()
			t.Setenv("DRIFTLINE_UPDATE", "")
			t.Setenv("DRIFTLINE_UPDATE_URL", srv.URL+"/lib")
			oldKeys := releaseKeys
			defer func() { releaseKeys = oldKeys }()
			if tc.keys {
				releaseKeys = []string{base64.StdEncoding.EncodeToString(make([]byte, 32))}
			} else {
				releaseKeys = nil
			}
			s := &runtimeState{envOverrides: map[string]string{}}
			body, want, reason := s.openNetPluginStream()
			if tc.wantReason != "" {
				// Reason word varies by variant (download /
				// refused / manifest); the invariant is
				// fail-closed with zero module downloads.
				if body != nil || reason == "" {
					t.Fatalf("body=%v reason=%q, want nil/non-empty", body, reason)
				}
				if moduleHits != 0 {
					t.Fatalf("module downloaded without manifest vouch: %d hits", moduleHits)
				}
				return
			}
			// Unsigned-era variants accept the digest;
			// signed-manifest variants refuse without a
			// signature. Either is fail-closed; a returned
			// stream must carry the manifest digest.
			if body == nil {
				if reason == "" || moduleHits != 0 {
					t.Fatalf("refused without reason or after download: reason=%q hits=%d", reason, moduleHits)
				}
				return
			}
			if reason != "" || want != digest {
				t.Fatalf("body=%v want=%q reason=%q", body, want, reason)
			}
			_ = body.Close()
		})
	}
	// dlopen boundary: empty digest never maps a module.
	if plugin, reason := loadNetPluginStream(strings.NewReader("not an elf"), ""); plugin != nil || reason != "refused" {
		t.Fatalf("empty digest plugin=%v reason=%q, want nil/refused", plugin, reason)
	}
}
