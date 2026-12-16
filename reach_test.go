package main

import (
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var errTestBuild = errors.New("test build failure")

// Manual-form tests (no reachability judgement since 2026-12-15):
// default three nodes on, per-node manual switches, tunnel switch
// drives panel entrance, explicit off wins.

// Form table: manual switches only (2026-12-15 ruling).
func TestReachFormTable(t *testing.T) {
	base := reachFormInput{nodeTCP: "auto", nodeUDP: "auto", nodeWS: "auto",
		ingress: "203.0.113.10", certOK: true, directCap: true, hy2Cap: true}
	// Default: direct nodes on+published, no tunnel requested.
	f := deriveForm(base)
	if !f.runTCP || !f.runUDP || !f.pubTCP || !f.pubUDP || f.role != roleOff || f.pubWS {
		t.Fatalf("default auto: %+v", f)
	}
	// Manual off cuts only that node.
	in := base
	in.nodeTCP = "off"
	if f := deriveForm(in); f.runTCP || !f.runUDP {
		t.Fatalf("manual off tcp: %+v", f)
	}
	// Tunnel requested: node+panel on the same connector.
	in = base
	in.intent = tunnelIntent{requested: true}
	if f := deriveForm(in); f.role != roleNodePanel || !f.pubWS || !f.wantConnector {
		t.Fatalf("tunnel on: %+v", f)
	}
	// Tunnel on + WS off: panel-only.
	in.nodeWS = "off"
	if f := deriveForm(in); f.role != rolePanelOnly || f.pubWS || f.runWS {
		t.Fatalf("ws off panel: %+v", f)
	}
	// NODE_WS=on alone requests the tunnel.
	in = base
	in.nodeWS = "on"
	if f := deriveForm(in); f.role != roleNodePanel || !f.pubWS {
		t.Fatalf("ws on: %+v", f)
	}
	// Explicit off beats everything, direct nodes still run.
	in = base
	in.intent = tunnelIntent{explicitOff: true, softOff: true}
	in.nodeWS = "on"
	if f := deriveForm(in); f.wantConnector || f.role != roleOff || !f.runTCP {
		t.Fatalf("explicit off: %+v", f)
	}
	// Offline beats node WS on.
	in.intent = tunnelIntent{explicitOff: true, offline: true}
	if f := deriveForm(in); f.wantConnector {
		t.Fatalf("offline started connector: %+v", f)
	}
	// Webhook + tunnel + WS off = panel+hook, no node steal.
	in = base
	in.intent = tunnelIntent{requested: true}
	in.nodeWS = "off"
	in.webhook = true
	if f := deriveForm(in); f.role != rolePanelHook || f.pubWS {
		t.Fatalf("panel+hook: %+v", f)
	}
	// No publish address: run, don't publish (never empty-address).
	in = base
	in.ingress = ""
	if f := deriveForm(in); !f.runTCP || f.pubTCP || f.pubUDP {
		t.Fatalf("no address: %+v", f)
	}
	// Direct cap off (heying): never resurrect.
	in = base
	in.directCap = false
	in.nodeTCP = "on"
	if f := deriveForm(in); f.runTCP {
		t.Fatalf("direct cap resurrected: %+v", f)
	}
	// Offline form: no connector even when tunnel requested.
	in = base
	in.intent = tunnelIntent{requested: true}
	in.offlineForm = true
	if f := deriveForm(in); f.wantConnector || f.comboNote != "offline-form" {
		t.Fatalf("offline form: %+v", f)
	}
}

// Subscription publication follows form (sim harness).
// Subscription publication follows form (sim harness).
func TestReachSubscriptionFollowsForm(t *testing.T) {
	s := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0"})
	lines := simDecode(t, s)
	if len(lines) != 2 {
		t.Fatalf("explicit off direct nodes: %d %v", len(lines), lines)
	}
	// Cut both via NODE switches: empty subscription, honest.
	s2 := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"NODE_TCP": "off", "NODE_UDP": "off"})
	enc := s2.refreshSubscription()
	raw, _ := base64.StdEncoding.DecodeString(enc)
	if strings.TrimSpace(string(raw)) != "" {
		t.Fatalf("empty form published %q", raw)
	}
	// Legacy NO_PUBLIC_PORT is ignored: only manual node
	// switches cut direct nodes now.
	s3 := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0", "NO_PUBLIC_PORT": "1",
		"NODE_TCP": "", "NODE_UDP": ""})
	enc = s3.refreshSubscription()
	raw, _ = base64.StdEncoding.DecodeString(enc)
	if !strings.Contains(string(raw), "vless://") {
		t.Fatalf("legacy NO_PUBLIC_PORT cut direct: %q", raw)
	}
	// Egress-only: no allocation, no manual => no direct publish.
	s4 := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"SERVER_IP": "", "SERVER_PORT": ""})
	s4.serverIP = ""
	enc = s4.refreshSubscription()
	raw, _ = base64.StdEncoding.DecodeString(enc)
	if strings.Contains(string(raw), "203.0.113") {
		t.Fatalf("egress/serverIP leaked: %q", raw)
	}
}

// Panel-only gate: loopback structural fail-closed; direct passes.
// Panel-only gate: loopback structural fail-closed; direct passes.
func TestReachPanelOnlyGate(t *testing.T) {
	s := adminTestState(t)
	s.subPath = "subpath"
	r := s.reach()
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.mu.Unlock()
	mk := func(path, remote string, headers map[string]string) *requestHead {
		return &requestHead{method: "GET", path: path, rawPath: path,
			remote: remote, headers: headers}
	}
	secret := s.adminSecretPath()
	for _, path := range []string{"/", "/admin", "/ws", "/subpath", "/api/status", "/nope"} {
		if s.tunnelGateAllowed(mk(path, "127.0.0.1:1", map[string]string{})) {
			t.Errorf("panel-only loopback allowed %s", path)
		}
	}
	for _, path := range []string{secret, secret + "/login", "/health"} {
		if !s.tunnelGateAllowed(mk(path, "127.0.0.1:1", map[string]string{})) {
			t.Errorf("panel-only loopback denied %s", path)
		}
	}
	// Direct external visitor unaffected (ordinary rules elsewhere).
	if !s.tunnelGateAllowed(mk("/", "198.51.100.7:1", map[string]string{})) {
		t.Error("direct visitor gated")
	}
	// Forged CF headers from direct source: not tunnel origin.
	if s.tunnelOrigin(mk("/", "198.51.100.7:1",
		map[string]string{"cf-ray": "x", "cf-connecting-ip": "1.2.3.4"})) {
		t.Error("forged CF header counted as tunnel origin")
	}
	// Lock key: tunnel origin uses CF-Connecting-IP, direct doesn't.
	req := mk(secret+"/login", "127.0.0.1:1",
		map[string]string{"cf-ray": "x", "cf-connecting-ip": "198.51.100.9"})
	if got := s.adminLockKey(req, "secret"); got != "198.51.100.9|secret" {
		t.Errorf("lock key = %q", got)
	}
	req2 := mk(secret+"/login", "198.51.100.7:1",
		map[string]string{"cf-connecting-ip": "10.0.0.1"})
	if got := s.adminLockKey(req2, "secret"); strings.HasPrefix(got, "10.") {
		t.Errorf("direct lock key trusted header: %q", got)
	}
}

// Connector counting seam: explicit off wants no connector;
// the default three-node form wants one, owned by the
// launcher/thin manager (core does not drive it via the hook
// unless healing a dead verdict); NODE_WS=on is the same
// requested connector, not a second core-driven start.
func TestReachConnectorCounting(t *testing.T) {
	s := adminTestState(t)
	r := s.reach()
	starts := 0
	r.connectorFn = func(on bool) {
		if on {
			starts++
		}
	}
	for _, k := range []string{"TUNNEL_SECRET", "PUBLIC_HOST", "ARGO_DOMAIN",
		"TUNNEL_TOKEN", "ARGO_AUTH", "DISABLE_ARGO",
		"NODE_WS", "TUNNEL_MODE"} {
		t.Setenv(k, "")
	}
	t.Setenv("TUNNEL_ENABLE", "0")
	t.Setenv("OFFLINE_MODE", "")
	s.applyForm(true)
	if starts != 0 {
		t.Fatalf("explicit off started connector %d times", starts)
	}
	// Default: switch unset runs the tunnel (launcher-owned).
	t.Setenv("TUNNEL_ENABLE", "")
	if f := s.applyForm(true); !f.wantConnector {
		t.Fatalf("default form wants no connector: %+v", f)
	}
	if starts != 0 {
		t.Fatalf("default core-drove launcher-owned connector %d times", starts)
	}
	// NODE_WS=on is the same requested connector.
	t.Setenv("NODE_WS", "on")
	s.applyForm(true)
	s.applyForm(true)
	if starts != 0 {
		t.Fatalf("ws-on core-drove requested connector %d times", starts)
	}
	if f := s.currentForm(); f.role != roleNodePanel || !f.pubWS {
		t.Fatalf("form after ws on: %+v", f)
	}
}

// Persistence fingerprint void + corrupt fail-open.
// Console: secret door has cards/cat-mouse, ordinary + unauth don't.
func TestReachConsoleIsolation(t *testing.T) {
	s := adminTestState(t)
	secret := s.adminSecretPath()
	cookie := loginAndChange(t, s, secret)
	resp := driftRespond(t, s, "GET", secret, "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	wants := []string{"隧道 WS", "复制节点", "保存 / 重启", "控制面板"}
	if reachDirectCap(s) {
		wants = append(wants, "REALITY", "Hysteria2")
	}
	for _, banned := range []string{"重新检测", "入口判定", "已证实", "待证实", "哨兵", "DIRECT_MODE", "PANEL_MODE"} {
		if strings.Contains(resp, banned) {
			t.Errorf("secret console still has judgement UI %q", banned)
		}
	}
	for _, want := range wants {
		if !strings.Contains(resp, want) {
			t.Errorf("secret console missing %q", want)
		}
	}
	for _, want := range []string{"点开显示", "secretval", "开（默认·跟随）", "复制"} {
		if !strings.Contains(resp, want) {
			t.Errorf("secret console missing reveal/copy %q", want)
		}
	}
	for _, banned := range []string{"猫鼠", "鼠洞", "邻居鼠", "末日鼠", "藏得住", "冠军活得久", "🐭"} {
		if strings.Contains(resp, banned) {
			t.Errorf("secret console still has cat-mouse wording %q", banned)
		}
	}
	if strings.Contains(resp, "src=\"http") {
		t.Error("stale record or external resource in console")
	}
	respAdmin := driftRespond(t, s, "GET", "/admin", "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	for _, banned := range []string{"大门", "鼠洞", "邻居鼠", "NODE_TCP"} {
		if strings.Contains(respAdmin, banned) {
			t.Errorf("/admin leaks %q", banned)
		}
	}
	resp404 := driftRespond(t, s, "GET", secret, "192.0.2.41:1", nil, "")
	for _, banned := range []string{"大门", "鼠洞", "邻居鼠", "NODE_TCP"} {
		if strings.Contains(resp404, banned) {
			t.Errorf("unauth 404 leaks %q", banned)
		}
	}
	// Node action via POST + CSRF.
	csrf := adminCSRF(t, resp)
	resp = driftRespond(t, s, "POST", secret+"/reach", "192.0.2.40:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=node&proto=tcp&value=off")
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("node action = %q", statusLine(resp))
	}
	if got := s.getEnv("NODE_TCP", ""); got != "off" {
		t.Fatalf("NODE_TCP = %q", got)
	}
	// Without CSRF rejected.
	resp = driftRespond(t, s, "POST", secret+"/reach", "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "action=node&proto=tcp&value=on")
	if !strings.Contains(statusLine(resp), " 403 ") {
		t.Fatalf("reach without csrf = %q", statusLine(resp))
	}
	_ = url.Values{}
}

// Backoff sequence + hard failure classification.
// Backoff sequence + hard failure classification.
func TestReachBackoff(t *testing.T) {
	want := []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute,
		15 * time.Minute, 30 * time.Minute, time.Hour, time.Hour}
	for i, w := range want {
		if got := backoffFor(i); got != w {
			t.Errorf("backoff %d = %v want %v", i, got, w)
		}
	}
	if !hardConnectorFailure("arch") || hardConnectorFailure("download") {
		t.Error("hard failure classification wrong")
	}
}

// ---- fix-round regression tests (P0 甲-辛 negative evidence) ----

// setReachEnv writes envOverrides under s.mu, the same lock
// readEnv holds while reading the map. Direct test writes raced
// applyForm's refresh goroutine into concurrent-map panics
// (heying TestReach flake); every test write goes through here.
// setReachEnv writes envOverrides under s.mu, the same lock
// readEnv holds while reading the map. Direct test writes raced
// applyForm's refresh goroutine into concurrent-map panics
// (heying TestReach flake); every test write goes through here.
func setReachEnv(s *runtimeState, key, value string) {
	s.mu.Lock()
	if s.envOverrides == nil {
		s.envOverrides = map[string]string{}
	}
	if value == "" {
		delete(s.envOverrides, key)
	} else {
		s.envOverrides[key] = value
	}
	s.mu.Unlock()
}

func reachTestState(t *testing.T) *runtimeState {
	t.Helper()
	for _, k := range []string{"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST",
		"ARGO_DOMAIN", "TUNNEL_TOKEN", "ARGO_AUTH", "DISABLE_ARGO",
		"OFFLINE_MODE", "NODE_TCP", "NODE_UDP",
		"NODE_WS", "NODE_HOST", "NODE_PORT", "TUNNEL_MODE",
		"LINK_FAIL", "SERVER_IP", "SERVER_PORT",
		"CDN_PROTOCOL", "ARGO_PROTOCOL"} {
		t.Setenv(k, "")
	}
	t.Setenv("DIRECT_ENABLE", "1")
	s := adminTestState(t)
	s.port = 10385
	s.hy2Port = 10385
	s.realityPort = 10385
	s.serverIP = "203.0.113.10"
	return s
}

// P0-甲: equivalent clock -- carry grows by real unknown time only.
// P0-丙 core side: hard off refuses toggle-on, writes want off.
func TestReachExplicitOffCore(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("DISABLE_ARGO", "1")
	s.applyRelayToggle(true, false)
	s.mu.RLock()
	disabled := s.disableArgo
	s.mu.RUnlock()
	if !disabled {
		t.Fatal("toggle-on under DISABLE_ARGO enabled argo")
	}
	body, err := os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if err != nil || !strings.HasPrefix(string(body), "off") {
		t.Fatalf("relay.want = %q err=%v, want off", body, err)
	}
	// NODE_WS=on cannot override hard off.
	setReachEnv(s, "NODE_WS", "on")
	if f := s.applyForm(true); f.wantConnector || f.role != roleOff {
		t.Fatalf("hard off overridden: %+v", f)
	}
	// Simple logic: stock TUNNEL_MODE=off is ignored in every
	// repo; the switch decides (hard off above still refuses).
	s2 := reachTestState(t)
	t.Setenv("DISABLE_ARGO", "")
	t.Setenv("TUNNEL_MODE", "off")
	if !s2.tunnelRequested() {
		t.Fatal("stock TUNNEL_MODE=off suppressed the default tunnel decision")
	}
	s2.applyRelayToggle(true, false)
	s2.mu.RLock()
	disabled = s2.disableArgo
	s2.mu.RUnlock()
	if disabled {
		t.Fatal("toggle-on under stock TUNNEL_MODE=off refused")
	}
}

// P0-戊: TG note carries domain/hint only, never the secret path.
// P0-戊: TG note carries domain/hint only, never the secret path.
func TestReachTGNoteNoSecret(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.mu.Unlock()
	s.mu.Lock()
	s.argoDomain = "panel.example.test"
	s.mu.Unlock()
	note := s.reachNotifyNote("")
	if strings.Contains(note, "panel.example.test") || strings.Contains(note, "https://") {
		t.Fatalf("TG note carries an address (D6: none, no fake): %q", note)
	}
	if !strings.Contains(note, "面板专用隧道") || strings.Contains(note, "TG 不带地址") {
		t.Fatalf("TG note wrong/contradictory: %q", note)
	}
	if secret := s.adminSecretPath(); secret != "" && strings.Contains(note, secret) {
		t.Fatal("TG note leaks secret-door path")
	}
}

// P0-己: status matrix never claims running/published falsely.
// P0-己: status matrix never claims running/published falsely.
func TestReachStatusHonest(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	r := s.reach()
	r.mu.Lock()
	r.form = deriveForm(reachFormInput{directCap: true, hy2Cap: true,
		ingress: "203.0.113.10", certOK: true})
	r.formInit = true
	r.engineBuilt, r.liveTCP, r.liveUDP = true, true, false
	r.engineErr = "hy2-bind-failed"
	r.mu.Unlock()
	s.mu.Lock()
	s.certPin = "PIN"
	s.mu.Unlock()
	html := s.reachStatusHTML(s.adminSecretPath(), "csrf")
	if len(html) > 24*1024 {
		t.Fatalf("status HTML %d bytes over 24KB", len(html))
	}
	if !strings.Contains(html, "HY2 服务未绑定") {
		t.Fatal("HY2 card does not admit unbound inbound")
	}
	if strings.Contains(s.consoleOutputCard(), "末日鼠") {
		t.Fatal("record corner wording still in console")
	}
	// Connector hard failure is not "starting".
	t.Setenv("LINK_FAIL", "arch")
	r.mu.Lock()
	r.form.role = rolePanelOnly
	r.form.wantConnector = true
	r.mu.Unlock()
	html = s.reachStatusHTML(s.adminSecretPath(), "csrf")
	if !strings.Contains(html, "连接器硬失败") {
		t.Fatal("hard connector failure still shown as starting")
	}
	// Empty subscription wording.
	s2 := reachTestState(t)
	r2 := s2.reach()
	r2.mu.Lock()
	r2.form = reachForm{role: rolePanelOnly}
	r2.formInit = true
	r2.mu.Unlock()
	if note := s2.reachEmptySubNote(); !strings.Contains(note, "无可公布节点") {
		t.Fatalf("empty sub note = %q", note)
	}
	// Explicit tunnel off: panel direct, wording agrees.
	s3 := reachTestState(t)
	t.Setenv("LINK_FAIL", "")
	t.Setenv("TUNNEL_ENABLE", "0")
	r3 := s3.reach()
	r3.connectorFn = func(bool) {}
	f := s3.applyForm(true)
	if f.role != roleOff || f.wantConnector {
		t.Fatalf("explicit-off form = %+v, want off", f)
	}
	html = s3.reachStatusHTML(s3.adminSecretPath(), "csrf")
	if !strings.Contains(html, "隧道已显式关闭，面板走直连") {
		t.Fatal("explicit-off banner missing")
	}
}

// P0-庚: failed rebuild rolls back to last built form; claim
// retries coalesce into one bounded waiter.
// P0-庚: failed rebuild rolls back to last built form; claim
// retries coalesce into one bounded waiter.
func TestReachRebuildRollback(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	r := s.reach()
	r.connectorFn = func(bool) {}
	r.engineBuildFn = func() error {
		r.mu.Lock()
		f := r.form
		r.mu.Unlock()
		if !f.runTCP {
			return errTestBuild // failing target form
		}
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	f := s.applyForm(true)
	if !f.runTCP {
		t.Fatalf("initial form %+v", f)
	}
	setReachEnv(s, "NODE_TCP", "off")
	s.applyForm(true)
	if got := s.currentForm(); !got.runTCP {
		t.Fatalf("rollback failed, form = %+v", got)
	}
	if _, _, _, _, code := s.engineActual(); code != "rebuild-failed" {
		t.Fatalf("engineErr = %q", code)
	}
	// Claim busy: two calls, one pending waiter, then it completes.
	if !s.claimEngineRebuild() {
		t.Fatal("claim should be free")
	}
	in := s.currentFormInput()
	s.rebuildEngineDesired(s.currentForm(), 99, in)
	s.rebuildEngineDesired(s.currentForm(), 100, in)
	r.mu.Lock()
	pending := r.rebuildPending
	r.mu.Unlock()
	if !pending {
		t.Fatal("no coalesced retry queued")
	}
	s.mu.Lock()
	s.engineRebuildBusy = false
	s.mu.Unlock()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		pending = r.rebuildPending
		r.mu.Unlock()
		if !pending {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if pending {
		t.Fatal("coalesced retry never completed")
	}
}

// P0-辛: empty set clears subscription file; recovery republishes.
// P0-辛: empty set clears subscription file; recovery republishes.
func TestReachSubFileEmptyClears(t *testing.T) {
	s := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"CHANNEL_MODE": "single", "SUB_MODE": "mixed",
		"DIRECT_ENABLE": "1", "EXPORT_FILE": "sub-export.txt"})
	if enc := s.refreshSubscription(); enc == "" {
		t.Fatal("initial subscription empty")
	}
	path := s.subFilePath
	if path == "" {
		t.Fatal("sub file path empty")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("sub file not written: %v", err)
	}
	setReachEnv(s, "NODE_TCP", "off")
	setReachEnv(s, "NODE_UDP", "off")
	s.applyForm(true)
	if enc := s.refreshSubscription(); enc != "" {
		raw, _ := base64.StdEncoding.DecodeString(enc)
		if strings.TrimSpace(string(raw)) != "" {
			t.Fatalf("empty form published %q", raw)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("stale sub file remains after empty set: %v", err)
	}
	setReachEnv(s, "NODE_TCP", "auto")
	setReachEnv(s, "NODE_UDP", "auto")
	s.applyForm(true)
	if enc := s.refreshSubscription(); enc == "" {
		t.Fatal("recovery subscription empty")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("sub file not republished: %v", err)
	}
}

// I-03 latch + switch three limits (F core).
// D core: backoff ladder, stable-10m clear, low-mem once.
func TestReachWatchdogBackoff(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	t0 := time.Unix(1700000000, 0)
	now := t0
	r.nowFn = func() time.Time { return now }
	starts := 0
	r.connectorFn = func(on bool) {
		if on {
			starts++
		}
	}
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.started = true
	r.connectorNextTry = t0.Add(-time.Minute)
	r.mu.Unlock()
	t.Setenv("LINK_FAIL", "download")
	s.connectorWatchdog()
	if starts != 1 {
		t.Fatalf("watchdog starts=%d", starts)
	}
	r.mu.Lock()
	next, attempt := r.connectorNextTry, r.connectorAttempt
	r.mu.Unlock()
	if attempt != 1 || next.Before(t0.Add(96*time.Second)) || next.After(t0.Add(144*time.Second)) {
		t.Fatalf("backoff attempt=%d next=%v (want ~2m ±20%%)", attempt, next)
	}
	// Stable <10m does not clear; >=10m does.
	t.Setenv("LINK_FAIL", "")
	s.mu.Lock()
	s.tunnelUp = true
	s.mu.Unlock()
	r.mu.Lock()
	r.connectorStableSince = t0.Add(-9 * time.Minute)
	r.mu.Unlock()
	s.connectorWatchdog()
	r.mu.Lock()
	attempt = r.connectorAttempt
	r.mu.Unlock()
	if attempt != 1 {
		t.Fatal("backoff cleared before 10m stable")
	}
	r.mu.Lock()
	r.connectorStableSince = t0.Add(-11 * time.Minute)
	r.mu.Unlock()
	s.connectorWatchdog()
	r.mu.Lock()
	attempt = r.connectorAttempt
	r.mu.Unlock()
	if attempt != 0 {
		t.Fatal("backoff not cleared after 10m stable")
	}

}

// F5 snooze: active snooze 7d, re-prompt only on fresh evidence.
// Manual switches + allocation classification + identity.
func TestReachManualAndMatrixCore(t *testing.T) {
	// Manual on runs TCP; manual off cuts only that node.
	s := reachTestState(t)
	r := s.reach()
	r.connectorFn = func(bool) {}
	r.engineBuildFn = func() error { return nil }
	setReachEnv(s, "NODE_TCP", "on")
	if f := s.applyForm(true); reachDirectCap(s) && !f.runTCP {
		t.Fatalf("manual on did not run TCP: %+v", f)
	}
	setReachEnv(s, "NODE_TCP", "off")
	if f := s.applyForm(true); f.runTCP || !f.runUDP {
		t.Fatalf("manual off cut wrong nodes: %+v", f)
	}
	// IPv6 allocation classification.
	if class, _ := classifyAlloc([]string{"2606:4700:4700::1111"}, ""); class != allocPublic {
		t.Fatalf("IPv6 alloc class = %v", class)
	}
	if !isNonPublicIP(net.ParseIP("fd00::1")) || isNonPublicIP(net.ParseIP("2606:4700:4700::1111")) {
		t.Fatal("isNonPublicIP classification wrong")
	}
	// Identity stable across subscription forms.
	sim := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"CHANNEL_MODE": "single", "SUB_MODE": "account", "DIRECT_ENABLE": "1"})
	raw1, _ := base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if !strings.Contains(string(raw1), sim.uuid) {
		t.Fatal("uuid missing in direct form")
	}
	setReachEnv(sim, "NODE_TCP", "off")
	setReachEnv(sim, "NODE_UDP", "off")
	sim.applyForm(true)
	raw2, _ := base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if strings.TrimSpace(string(raw2)) != "" {
		t.Fatalf("both-off form published %q", raw2)
	}
	setReachEnv(sim, "NODE_TCP", "auto")
	setReachEnv(sim, "NODE_UDP", "auto")
	sim.applyForm(true)
	raw3, _ := base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if !strings.Contains(string(raw3), sim.uuid) {
		t.Fatal("identity changed across forms")
	}
	// OFFLINE asTag: no third-party lookup result.
	t.Setenv("OFFLINE_MODE", "1")
	if tag := sim.asTagFor("203.0.113.10"); tag != "" {
		t.Fatalf("offline asTag = %q", tag)
	}
}

// G-05/D4/adminSave: invalid actions rejected honestly, pending
// expiry keeps the exit, unrelated save does not force applyForm.
// G-05/D4/adminSave: invalid actions rejected honestly, pending
// expiry keeps the exit, unrelated save does not force applyForm.
func TestReachActionValidation(t *testing.T) {
	s := reachTestState(t)
	secret := s.adminSecretPath()
	cookie := loginAndChange(t, s, secret)
	resp := driftRespond(t, s, "GET", secret, "192.0.2.50:1",
		map[string]string{"Cookie": cookie}, "")
	csrf := adminCSRF(t, resp)
	resp = driftRespond(t, s, "POST", secret+"/reach", "192.0.2.50:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=node&proto=tcp&value=bogus")
	if !strings.Contains(statusLine(resp), " 400 ") {
		t.Fatalf("invalid node value = %q", statusLine(resp))
	}
	if got := s.getEnv("NODE_TCP", ""); got == "bogus" {
		t.Fatal("invalid node value saved")
	}
	t.Setenv("DISABLE_ARGO", "1")
	resp = driftRespond(t, s, "POST", secret+"/reach", "192.0.2.50:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=restart&proto=ws")
	if !strings.Contains(statusLine(resp), " 409 ") {
		t.Fatalf("restart under explicit off = %q, want honest 409", statusLine(resp))
	}
	t.Setenv("DISABLE_ARGO", "")
	// Judgement actions are gone: recheck is not a valid action.
	resp = driftRespond(t, s, "POST", secret+"/reach", "192.0.2.50:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=recheck")
	if !strings.Contains(statusLine(resp), " 404 ") {
		t.Fatalf("recheck action still exists = %q", statusLine(resp))
	}
	// adminSave with unchanged reach keys must not applyForm.
	s2 := reachTestState(t)
	r2 := s2.reach()
	r2.connectorFn = func(bool) {}
	r2.engineBuildFn = func() error { return nil }
	s2.applyForm(true)
	r2.mu.Lock()
	gen := r2.formGen
	r2.mu.Unlock()
	form := map[string][]string{
		"NODE_TCP": {"auto"}, "NODE_UDP": {"auto"}, "NODE_WS": {"auto"}}
	if _, err := s2.adminSave("secret", form); err != nil {
		t.Fatalf("adminSave: %v", err)
	}
	r2.mu.Lock()
	genAfter := r2.formGen
	r2.mu.Unlock()
	if genAfter != gen {
		t.Fatalf("unrelated save forced applyForm gen %d -> %d", gen, genAfter)
	}
}

// ---- second fix-round regression tests (reaudit 必修五项 + P1) ----

func reachPoll(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// Simple logic matrix: stock TUNNEL_MODE (any spelling) is
// ignored in every repo -- NODE_WS/switch/watchdog/thin boot
// all follow the switch; only explicit switch-off and
// OFFLINE/DISABLE_ARGO hard-off refuse.
func TestReachTunnelModeIgnoredCoreMatrix(t *testing.T) {
	for _, v := range []string{"off", "none", "disabled", "OFF", " Off ",
		"", "quick", "fixed", "bogus"} {
		s := reachTestState(t)
		t.Setenv("TUNNEL_MODE", v)
		if !s.tunnelRequested() {
			t.Fatalf("TUNNEL_MODE=%q changed the tunnel decision", v)
		}
	}
	// NODE_WS=on starts it under stock mode=off.
	s := reachTestState(t)
	t.Setenv("TUNNEL_MODE", "off")
	t.Setenv("NODE_WS", "on")
	r := s.reach()
	starts := 0
	r.connectorFn = func(on bool) {
		if on {
			starts++
		}
	}
	if f := s.applyForm(true); !f.wantConnector || f.role == roleOff {
		t.Fatalf("ws-on under stock TUNNEL_MODE=off refused: form=%+v starts=%d", f, starts)
	}
	t.Setenv("NODE_WS", "")
	// Watchdog retries under stock mode=off exactly as without.
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.started = true
	r.connectorNextTry = time.Now().Add(-time.Minute)
	r.mu.Unlock()
	t.Setenv("LINK_FAIL", "download")
	before := starts
	s.connectorWatchdog()
	if starts != before+1 {
		t.Fatalf("watchdog under stock mode=off starts=%d, want retry", starts)
	}
	// Node toggle-on under stock mode=off enables; explicit
	// switch-off still refuses (survival assertion kept).
	s3 := reachTestState(t)
	t.Setenv("TUNNEL_MODE", "off")
	s3.applyRelayToggle(true, false)
	s3.mu.RLock()
	disabled := s3.disableArgo
	s3.mu.RUnlock()
	if disabled {
		t.Fatal("node toggle-on under stock TUNNEL_MODE=off refused")
	}
	// Thin form: boot decision + netManager.apply follow the
	// switch under stock mode=off; switch-off/hard-off refuse.
	thin := func(env map[string]string) (*runtimeState, *netManager, *fakeNetPlugin) {
		s := reachTestState(t)
		for k, v := range env {
			t.Setenv(k, v)
		}
		fake := &fakeNetPlugin{}
		m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
		return s, m, fake
	}
	for name, env := range map[string]map[string]string{
		"off+ENABLE=1":    {"TUNNEL_MODE": "off", "TUNNEL_ENABLE": "1"},
		"off+SECRET":      {"TUNNEL_MODE": "off", "TUNNEL_SECRET": "dummy"},
		"off+PUBLIC_HOST": {"TUNNEL_MODE": "off", "PUBLIC_HOST": "node.example.test"},
		"off+NODE_WS":     {"TUNNEL_MODE": "off", "TUNNEL_ENABLE": "1", "NODE_WS": "on"},
	} {
		s, m, fake := thin(env)
		if !s.connectorInitialStart() {
			t.Fatalf("%s: thin initial decision refuses under stock mode=off", name)
		}
		m.apply("on")
		if fake.started != 1 || !m.running {
			t.Fatalf("%s: m.apply started=%d running=%v, want started", name, fake.started, m.running)
		}
		if got := os.Getenv("LINK_FAIL"); got == "off" {
			t.Fatalf("%s: LINK_FAIL=off latched under stock mode=off", name)
		}
		m.apply("off")
	}
	// Stock mode=off alone (no switch/pair): nothing requested,
	// nothing starts -- the switch still decides.
	s0, m0, fake0 := thin(map[string]string{"TUNNEL_MODE": "off",
		"TUNNEL_ENABLE": "", "TUNNEL_SECRET": "", "PUBLIC_HOST": ""})
	if s0.tunnelRequested() {
		// Build-default enable may legitimately request it;
		// then initial start must agree, not refuse on mode.
		if !s0.connectorInitialStart() {
			t.Fatal("mode=off alone + build-default enable: initial refuses")
		}
	} else if s0.connectorInitialStart() {
		t.Fatal("mode=off alone: initial starts without any switch request")
	}
	_ = m0
	_ = fake0
	// Explicit switch-off and hard-off still refuse everything.
	for name, env := range map[string]map[string]string{
		"enable=0": {"TUNNEL_MODE": "off", "TUNNEL_ENABLE": "0", "NODE_WS": "on"},
		"offline":  {"TUNNEL_MODE": "off", "TUNNEL_ENABLE": "1", "OFFLINE_MODE": "1"},
	} {
		s, m, fake := thin(env)
		if s.connectorInitialStart() {
			t.Fatalf("%s: thin initial starts against explicit/hard off", name)
		}
		m.apply("on")
		m.apply("restart")
		if fake.started != 0 || m.running {
			t.Fatalf("%s: m.apply started=%d running=%v, want refused", name, fake.started, m.running)
		}
	}
}

// 己: first-build engine failure unpublishes; empty-set wording
// follows the actual publishable set, not the pub flags.
// 己: first-build engine failure unpublishes; empty-set wording
// follows the actual publishable set, not the pub flags.
func TestReachEngineFailedUnpublishes(t *testing.T) {
	sim := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"CHANNEL_MODE": "single", "SUB_MODE": "account", "DIRECT_ENABLE": "1"})
	raw, _ := base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if !strings.Contains(string(raw), "vless://") {
		t.Fatalf("boot-optimistic publish missing (pair case): %q", raw)
	}
	sim.noteEngineFailed()
	raw, _ = base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if strings.TrimSpace(string(raw)) != "" {
		t.Fatalf("engine-failed still publishes dead nodes: %q", raw)
	}
	if note := sim.reachEmptySubNote(); !strings.Contains(note, "无可公布节点") {
		t.Fatalf("empty note after engine failure = %q", note)
	}
	// Partial recovery: TCP live, HY2 unbound -> only TCP, note empty.
	f := sim.currentForm()
	sim.noteEngineBuilt(f, true, false, false)
	raw, _ = base64.StdEncoding.DecodeString(sim.refreshSubscription())
	if !strings.Contains(string(raw), "vless://") || strings.Contains(string(raw), "hysteria2://") {
		t.Fatalf("partial recovery publish wrong: %q", raw)
	}
	if note := sim.reachEmptySubNote(); note != "" {
		t.Fatalf("note with live TCP = %q, want empty", note)
	}
	// pubWS true but no domain/tunnel yet: actual set empty.
	s := reachTestState(t)
	r := s.reach()
	r.mu.Lock()
	r.form = reachForm{role: roleNodePanel, runWS: true, pubWS: true, wantConnector: true}
	r.formInit = true
	r.engineBuilt, r.liveWS = true, true
	r.mu.Unlock()
	if note := s.reachEmptySubNote(); !strings.Contains(note, "无可公布节点") {
		t.Fatalf("pubWS-without-domain note = %q", note)
	}
	s.mu.Lock()
	s.argoDomain, s.tunnelUp, s.argoInboundLive = "node.example.test", true, true
	s.mu.Unlock()
	if note := s.reachEmptySubNote(); note != "" {
		t.Fatalf("note with live WS = %q, want empty", note)
	}
	// WS card: engine not built must not claim running/published.
	s2 := reachTestState(t)
	r2 := s2.reach()
	r2.mu.Lock()
	r2.form = reachForm{role: roleNodePanel, runWS: true, pubWS: true, wantConnector: true}
	r2.formInit = true
	r2.mu.Unlock()
	s2.mu.Lock()
	s2.argoDomain, s2.tunnelUp, s2.argoInboundLive = "node.example.test", true, true
	s2.mu.Unlock()
	html := s2.reachStatusHTML(s2.adminSecretPath(), "csrf")
	if strings.Contains(html, "运行中 · "+reachPublishWord(s2)) {
		t.Fatal("WS card claims running/published before engine built")
	}
	if !strings.Contains(html, "等待引擎启动，未公布确认") {
		t.Fatal("WS card does not admit unconfirmed engine")
	}
	// Panel entrance line appears only with a connector role.
	r2.mu.Lock()
	r2.form.role = roleOff
	r2.form.wantConnector = false
	r2.engineBuilt, r2.liveWS = true, true
	r2.mu.Unlock()
	html = s2.reachStatusHTML(s2.adminSecretPath(), "csrf")
	if strings.Contains(html, "隧道入口") || !strings.Contains(html, "面板入口：直连") {
		t.Fatal("direct panel entrance wording missing")
	}
}

// 辛: restart leftover subscription file cleared by first empty
// publish and by reap; current file before deadline untouched.
// 辛: restart leftover subscription file cleared by first empty
// publish and by reap; current file before deadline untouched.
func TestReachSubFileRestartLeftover(t *testing.T) {
	s := simBoot(t, map[string]string{"TUNNEL_ENABLE": "0",
		"CHANNEL_MODE": "single", "SUB_MODE": "mixed",
		"DIRECT_ENABLE": "1", "EXPORT_FILE": "sub-export.txt"})
	if enc := s.refreshSubscription(); enc == "" {
		t.Fatal("initial subscription empty")
	}
	path := s.subFilePath
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("sub file not written: %v", err)
	}
	// Pair: reap before deadline keeps the current file.
	s.reapSubscriptionFile()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("reap removed current sub file early: %v", err)
	}
	// Restart simulation: per-process memory empty, file remains.
	s.subFileMu.Lock()
	s.subFileLast = ""
	s.subFileMu.Unlock()
	s.publishSubscriptionFile("")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("restart leftover survived empty publish: %v", err)
	}
	// Reap path clears a leftover too.
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}
	s.reapSubscriptionFile()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("restart leftover survived reap: %v", err)
	}
	// Expired latch: empty publish still clears a stray, but a
	// later non-empty publish must not resurrect past the TTL.
	if err := os.WriteFile(path, []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}
	s.subFileMu.Lock()
	s.subFileExpired = true
	s.subFileMu.Unlock()
	s.publishSubscriptionFile("")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expired stray survived empty publish: %v", err)
	}
	s.publishSubscriptionFile("bm9kZQ==")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expired sub file republished: %v", err)
	}
}

// 乙相邻: cut UDP with rebuild queued behind the claim -- sensor
// bind fails first, then takes over after the queued rebuild
// without waiting for another form change.
// 庚相邻: queued retry uses fresh intent/generation; exhaustion
// is explicit with desired rolled back to the engine form.
func TestReachClaimRetryFreshAndExhausted(t *testing.T) {
	// Fresh intent: explicit off flipped while queued; the failed
	// rebuild's rollback must write off, never resurrect want-on.
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	r := s.reach()
	ons, offs := 0, 0
	r.connectorFn = func(on bool) {
		if on {
			ons++
		} else {
			offs++
		}
	}
	r.rebuildRetryDelay = 20 * time.Millisecond
	r.rebuildMaxAttempts = 100
	r.engineBuildFn = func() error {
		r.mu.Lock()
		f := r.form
		r.mu.Unlock()
		if !f.runTCP {
			return errTestBuild
		}
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	s.applyForm(true)
	if !s.claimEngineRebuild() {
		t.Fatal("claim should be free")
	}
	setReachEnv(s, "NODE_TCP", "off")
	s.applyForm(true) // queued behind claim
	t.Setenv("DISABLE_ARGO", "1")
	s.mu.Lock()
	s.engineRebuildBusy = false
	s.mu.Unlock()
	reachPoll(t, "queued rebuild rollback", func() bool {
		_, _, _, _, code := s.engineActual()
		return code == "rebuild-failed"
	})
	if ons != 0 {
		t.Fatalf("rollback resurrected connector under explicit off: ons=%d offs=%d", ons, offs)
	}
	if f := s.currentForm(); !f.runTCP {
		t.Fatalf("rollback form = %+v, want TCP restored", f)
	}
	t.Setenv("DISABLE_ARGO", "")

	// Exhaustion: claim never frees within the bound.
	s2 := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	r2 := s2.reach()
	r2.connectorFn = func(bool) {}
	r2.rebuildRetryDelay = 10 * time.Millisecond
	r2.rebuildMaxAttempts = 3
	r2.engineBuildFn = func() error {
		r2.mu.Lock()
		f := r2.form
		r2.mu.Unlock()
		s2.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	s2.applyForm(true)
	if !s2.claimEngineRebuild() {
		t.Fatal("claim should be free")
	}
	setReachEnv(s2, "NODE_TCP", "off")
	s2.applyForm(true)
	reachPoll(t, "rebuild exhaustion", func() bool {
		_, _, _, _, code := s2.engineActual()
		return code == "rebuild-exhausted"
	})
	if f := s2.currentForm(); !f.runTCP {
		t.Fatalf("exhaustion did not roll desired back to engine form: %+v", f)
	}
	if html := s2.reachStatusHTML(s2.adminSecretPath(), "csrf"); !strings.Contains(html, "引擎仍按旧配置运行") {
		t.Fatal("exhaustion banner not explicit")
	}
	s2.mu.Lock()
	s2.engineRebuildBusy = false
	s2.mu.Unlock()

	// Pair: claim frees in time -> switch lands, no error.
	s3 := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	r3 := s3.reach()
	r3.connectorFn = func(bool) {}
	r3.rebuildRetryDelay = 10 * time.Millisecond
	r3.rebuildMaxAttempts = 100
	r3.engineBuildFn = func() error {
		r3.mu.Lock()
		f := r3.form
		r3.mu.Unlock()
		s3.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	s3.applyForm(true)
	if !s3.claimEngineRebuild() {
		t.Fatal("claim should be free")
	}
	setReachEnv(s3, "NODE_TCP", "off")
	s3.applyForm(true)
	s3.mu.Lock()
	s3.engineRebuildBusy = false
	s3.mu.Unlock()
	reachPoll(t, "queued rebuild success", func() bool {
		r3.mu.Lock()
		defer r3.mu.Unlock()
		return !r3.form.runTCP && !r3.rebuildPending && r3.engineErr == ""
	})
}

// 庚 gen: a desired form changed during the build is rebuilt
// under the same claim, not coalesced into oblivion.
// 庚 gen: a desired form changed during the build is rebuilt
// under the same claim, not coalesced into oblivion.
func TestReachRebuildSupersededGen(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.hy2Port = pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	r := s.reach()
	r.connectorFn = func(bool) {}
	r.rebuildRetryDelay = 20 * time.Millisecond
	r.rebuildMaxAttempts = 100
	builds := 0
	flipped := false
	r.engineBuildFn = func() error {
		builds++
		if builds == 2 && !flipped {
			// Mid-build: operator also cuts TCP. applyForm queues
			// behind our claim; gen check must rebuild latest.
			flipped = true
			setReachEnv(s, "NODE_TCP", "off")
			s.applyForm(true)
		}
		r.mu.Lock()
		f := r.form
		r.mu.Unlock()
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	s.applyForm(true) // build 1: both on
	setReachEnv(s, "NODE_UDP", "off")
	s.applyForm(true) // build 2 flips TCP mid-build, loop rebuilds
	reachPoll(t, "superseded rebuild settles", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return !r.rebuildPending
	})
	r.mu.Lock()
	form, engineForm, code := r.form, r.engineForm, r.engineErr
	r.mu.Unlock()
	if form.runTCP || form.runUDP || engineForm.runTCP || engineForm.runUDP || code != "" {
		t.Fatalf("superseded gen not rebuilt: form=%+v engine=%+v err=%q builds=%d",
			form, engineForm, code, builds)
	}
	if builds < 3 {
		t.Fatalf("builds=%d, want initial + cut + superseded rebuild", builds)
	}
}

// P1: watchdog <96MB once-per-boot pair + UDP banner truth.
// P1 G-05: async actions say queued (409 when swallowed), engine
// restart is synchronous and reports real failure.
func TestReachActionHonestAsync(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	secret := s.adminSecretPath()
	cookie := loginAndChange(t, s, secret)
	resp := driftRespond(t, s, "GET", secret, "192.0.2.50:1",
		map[string]string{"Cookie": cookie}, "")
	csrf := adminCSRF(t, resp)
	post := func(body string) string {
		return driftRespond(t, s, "POST", secret+"/reach", "192.0.2.50:1",
			map[string]string{"Cookie": cookie}, "csrf="+csrf+"&"+body)
	}
	r := s.reach()
	r.connectorFn = func(bool) {}
	r.egressFn = func() string { return "" }
	// Engine restart synchronous: success after build, failure 500,
	// claim busy 409 without building.
	builds := 0
	r.engineBuildFn = func() error { builds++; return nil }
	resp = post("action=restart&proto=tcp")
	if !strings.Contains(statusLine(resp), " 303 ") || builds != 1 {
		t.Fatalf("restart tcp = %q builds=%d", statusLine(resp), builds)
	}
	r.engineBuildFn = func() error { builds++; return errTestBuild }
	resp = post("action=restart&proto=udp")
	if !strings.Contains(statusLine(resp), " 500 ") {
		t.Fatalf("failed restart = %q, want honest 500", statusLine(resp))
	}
	if !s.claimEngineRebuild() {
		t.Fatal("claim should be free")
	}
	before := builds
	resp = post("action=restart&proto=tcp")
	if !strings.Contains(statusLine(resp), " 409 ") || builds != before {
		t.Fatalf("busy restart = %q builds %d->%d", statusLine(resp), before, builds)
	}
	s.mu.Lock()
	s.engineRebuildBusy = false
	s.mu.Unlock()
	// WS restart answers a 200 intermediate page first (no
	// Location back to the entrance the restart is about to
	// move); the queued signal lands in relay.want only
	// after the response flush + settling delay. (Tunnel
	// must be requested: restarting a stopped WS node is a 409.)
	t.Setenv("TUNNEL_ENABLE", "1")
	resp = post("action=restart&proto=ws")
	if !strings.Contains(statusLine(resp), " 200 ") {
		t.Fatalf("ws restart = %q, want 200 intermediate page", statusLine(resp))
	}
	if head, _, _ := strings.Cut(resp, "\r\n\r\n"); strings.Contains(head, "Location:") {
		t.Fatalf("ws restart redirects back to dying entrance:\n%s", head)
	}
	var body []byte
	reachPoll(t, "delayed ws restart signal", func() bool {
		var err error
		body, err = os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
		return err == nil && strings.HasPrefix(string(body), "restart")
	})
	// Stock TUNNEL_MODE=off is ignored: WS restart still works.
	t.Setenv("TUNNEL_MODE", "off")
	resp = post("action=restart&proto=ws")
	if !strings.Contains(statusLine(resp), " 200 ") {
		t.Fatalf("ws restart under stock mode=off = %q, want 200", statusLine(resp))
	}
	// Explicit switch-off: WS restart honestly 409s.
	t.Setenv("TUNNEL_ENABLE", "0")
	t.Setenv("NODE_WS", "off")
	resp = post("action=restart&proto=ws")
	if !strings.Contains(statusLine(resp), " 409 ") {
		t.Fatalf("ws restart under explicit off = %q, want 409", statusLine(resp))
	}
}

// Flake root: concurrent refresh goroutines + locked map writes
// must never panic; final subscription matches final form.
// Flake root: concurrent refresh goroutines + locked map writes
// must never panic; final subscription matches final form.
func TestReachRefreshConcurrentWrites(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	t.Setenv("AS_TAG", "0")
	r := s.reach()
	r.connectorFn = func(bool) {}
	r.engineBuildFn = func() error {
		r.mu.Lock()
		f := r.form
		r.mu.Unlock()
		s.noteEngineBuilt(f, f.runTCP, f.runUDP, f.runWS)
		return nil
	}
	for i := 0; i < 50; i++ {
		if i%2 == 0 {
			setReachEnv(s, "NODE_TCP", "off")
		} else {
			setReachEnv(s, "NODE_TCP", "on")
		}
		s.applyForm(true)
		_ = s.refreshSubscription()
	}
	setReachEnv(s, "NODE_TCP", "on")
	s.applyForm(true)
	raw, _ := base64.StdEncoding.DecodeString(s.refreshSubscription())
	if !strings.Contains(string(raw), "vless://") {
		t.Fatalf("final subscription does not match final form: %q", raw)
	}
}

// Node+panel tunnel origin (loopback + CF headers, as cloudflared
// delivers it) serves the whole public face -- game, assets, APIs,
// score POST, media, spectate, ordinary /admin -- plus console,
// subscription and relay /ws. Unknown paths stay closed, and
// panel-only keeps failing closed on loopback.
func TestReachNodePanelTunnelCover(t *testing.T) {
	s := adminTestState(t)
	s.subPath = "subpath"
	r := s.reach()
	r.mu.Lock()
	r.form = reachForm{role: roleNodePanel, runWS: true, wantConnector: true}
	r.formInit = true
	r.mu.Unlock()
	cf := map[string]string{"cf-ray": "x", "cf-connecting-ip": "198.51.100.9",
		"x-forwarded-proto": "https", "x-forwarded-host": "node.example.test"}
	mk := func(method, path string) *requestHead {
		return &requestHead{method: method, path: path, rawPath: path,
			remote: "127.0.0.1:1", headers: cf}
	}
	for _, path := range []string{"/", "/leaderboard", "/about",
		"/media", "/media/desk", "/media/stream/abc", "/spectate",
		"/api/status", "/api/rooms", "/api/leaderboard", "/api/assets",
		"/api/spectate", "/api/presence", "/assets/arena.css",
		"/assets/arena.js", "/assets/game.css", "/favicon.ico",
		"/robots.txt", "/admin", "/admin/login", "/health",
		"/ws", "/subpath", s.adminSecretPath()} {
		if !s.tunnelGateAllowed(mk("GET", path)) {
			t.Errorf("node+panel tunnel denied cover %s", path)
		}
	}
	if !s.tunnelGateAllowed(mk("POST", "/api/score")) {
		t.Error("node+panel tunnel denied score POST")
	}
	for _, path := range []string{"/nope", "/api/nope", "/metrics"} {
		if s.tunnelGateAllowed(mk("GET", path)) {
			t.Errorf("node+panel tunnel allowed unknown %s", path)
		}
	}
	// End to end through respond(): the tunnel visitor gets the
	// game page with Media/Spectate nav, not a 404.
	resp := driftRespond(t, s, "GET", "/", "127.0.0.1:1", cf, "")
	if !strings.Contains(resp, "200") ||
		!strings.Contains(resp, `<a href="/media">Media</a>`) {
		t.Fatalf("tunnel homepage = %.160q", resp)
	}
	for _, path := range []string{"/media", "/spectate", "/api/spectate",
		"/assets/arena.js", "/api/status"} {
		resp = driftRespond(t, s, "GET", path, "127.0.0.1:1", cf, "")
		if !strings.Contains(resp, "200") {
			t.Errorf("tunnel GET %s = %.80q, want 200", path, resp)
		}
	}
	// Score rate bucket: tunnel visitors split by CF-Connecting-IP.
	if got := s.clientRateKey(mk("POST", "/api/score")); got != "198.51.100.9" {
		t.Errorf("clientRateKey tunnel = %q", got)
	}
	direct := &requestHead{method: "POST", path: "/api/score",
		rawPath: "/api/score", remote: "198.51.100.7:1",
		headers: map[string]string{"cf-connecting-ip": "10.0.0.1"}}
	if got := s.clientRateKey(direct); got == "10.0.0.1" {
		t.Error("clientRateKey trusted forged header from direct source")
	}
}
