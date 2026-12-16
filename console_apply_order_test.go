package main

// Console apply-order pins: a connector stop/restart signal
// must never land before the console response is flushed, and
// the response must never redirect back to the entrance that
// signal is about to move. Plus the row/header honesty fixes
// that share the same rendering pass.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func consoleLoginCSRF(t *testing.T, s *runtimeState) (string, string, string) {
	t.Helper()
	secret := s.adminSecretPath()
	cookie := loginAndChange(t, s, secret)
	resp := driftRespond(t, s, "GET", secret, "192.0.2.70:1",
		map[string]string{"Cookie": cookie}, "")
	return secret, cookie, adminCSRF(t, resp)
}

func relayWantSentinel(t *testing.T, s *runtimeState) string {
	t.Helper()
	if err := os.MkdirAll(s.runtimeDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.runtimeDir, relayWantName)
	if err := os.WriteFile(path, []byte("on sentinel\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func relayWantBody(path string) string {
	raw, _ := os.ReadFile(path)
	return string(raw)
}

// WS restart: 200 intermediate page first (no Location back to
// the old temporary domain), relay.want only lands after.
func TestConsoleWSRestartResponseBeforeSignal(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "1")
	s.mu.Lock()
	s.tunnelUp = true
	s.argoDomain = "old-temp.example.test"
	s.mu.Unlock()
	path := relayWantSentinel(t, s)
	secret, cookie, csrf := consoleLoginCSRF(t, s)
	resp := driftRespond(t, s, "POST", secret+"/reach", "192.0.2.70:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=restart&proto=ws")
	if !strings.Contains(statusLine(resp), " 200 ") {
		t.Fatalf("ws restart = %q, want 200 intermediate page", statusLine(resp))
	}
	head, _, _ := strings.Cut(resp, "\r\n\r\n")
	if strings.Contains(head, "Location:") {
		t.Fatalf("ws restart redirects back to dying entrance:\n%s", head)
	}
	if strings.Contains(resp, "old-temp.example.test") {
		t.Fatalf("ws restart page carries old domain: %q", respBody(resp))
	}
	if !strings.Contains(resp, "入口可能") || !strings.Contains(resp, "稍后刷新") {
		t.Fatalf("intermediate page does not explain entrance may move: %q", respBody(resp))
	}
	if got := relayWantBody(path); got != "on sentinel\n" {
		t.Fatalf("relay.want landed before/with response flush: %q", got)
	}
	reachPoll(t, "delayed restart signal", func() bool {
		return strings.HasPrefix(relayWantBody(path), "restart")
	})
}

// Applying "on" to a WS node that should run but is not
// connected drives one real connector restart (it used to be
// a fake button), again response-first.
func TestConsoleWSApplyOnDrivesRestart(t *testing.T) {
	s := reachTestState(t)
	defer s.stopUDPHeartbeat()
	t.Setenv("TUNNEL_ENABLE", "1")
	setReachEnv(s, "NODE_WS", "on")
	r := s.reach()
	r.egressFn = func() string { return "" }
	path := relayWantSentinel(t, s)
	secret, cookie, csrf := consoleLoginCSRF(t, s)
	resp := driftRespond(t, s, "POST", secret+"/reach", "192.0.2.70:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=node&proto=ws&value=on")
	if !strings.Contains(statusLine(resp), " 200 ") {
		t.Fatalf("ws apply on (not connected) = %q, want 200 intermediate", statusLine(resp))
	}
	if got := relayWantBody(path); got != "on sentinel\n" {
		t.Fatalf("relay.want landed before response flush: %q", got)
	}
	reachPoll(t, "apply-on restart signal", func() bool {
		return strings.HasPrefix(relayWantBody(path), "restart")
	})
}

// A node switch that stops the connector answers 200 first;
// the off signal follows after the delay.
func TestConsoleNodeStopConnectorResponseFirst(t *testing.T) {
	s := reachTestState(t)
	defer s.stopUDPHeartbeat()
	setReachEnv(s, "NODE_WS", "on")
	r := s.reach()
	r.egressFn = func() string { return "" }
	r.mu.Lock()
	r.connectorMayRun = true
	r.mu.Unlock()
	s.mu.Lock()
	s.tunnelUp = true
	s.argoDomain = "old-temp.example.test"
	s.mu.Unlock()
	path := relayWantSentinel(t, s)
	secret, cookie, csrf := consoleLoginCSRF(t, s)
	resp := driftRespond(t, s, "POST", secret+"/reach", "192.0.2.70:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=node&proto=ws&value=off")
	if !strings.Contains(statusLine(resp), " 200 ") {
		t.Fatalf("ws off stopping connector = %q, want 200 intermediate", statusLine(resp))
	}
	head, _, _ := strings.Cut(resp, "\r\n\r\n")
	if strings.Contains(head, "Location:") {
		t.Fatalf("connector-stop redirects to dying entrance:\n%s", head)
	}
	if got := relayWantBody(path); got != "on sentinel\n" {
		t.Fatalf("off signal landed before response flush: %q", got)
	}
	reachPoll(t, "delayed off signal", func() bool {
		return strings.HasPrefix(relayWantBody(path), "off")
	})
}

// Ordinary node switch keeps the 303 and still applies.
func TestConsoleOrdinaryNodeSwitchStill303(t *testing.T) {
	s := reachTestState(t)
	defer s.stopUDPHeartbeat()
	t.Setenv("TUNNEL_ENABLE", "0")
	r := s.reach()
	r.connectorFn = func(bool) {}
	r.egressFn = func() string { return "" }
	secret, cookie, csrf := consoleLoginCSRF(t, s)
	resp := driftRespond(t, s, "POST", secret+"/reach", "192.0.2.70:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=node&proto=tcp&value=off")
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("ordinary tcp off = %q, want 303", statusLine(resp))
	}
	if s.currentForm().runTCP {
		t.Fatal("ordinary tcp off did not apply")
	}
}

// Button three states agree with the badge: not-live rows
// never wear 停止.
func TestConsoleNodeButtonThreeStates(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	_, nodes, _ := s.reachConsoleParts("/x", "csrf")
	if strings.Contains(nodes, ">停止</button>") {
		t.Fatalf("not-running rows wear 停止: %s", nodes)
	}
	if !strings.Contains(nodes, ">停用</button>") {
		t.Fatalf("run-but-not-live rows missing 停用 button: %s", nodes)
	}
	if !strings.Contains(nodes, ">启动</button>") {
		t.Fatalf("stopped row missing 启动 button: %s", nodes)
	}
	// Actually serving rows do get 停止.
	s.noteEngineBuilt(s.currentForm(), true, true, false)
	_, nodes, _ = s.reachConsoleParts("/x", "csrf")
	if !strings.Contains(nodes, ">停止</button>") {
		t.Fatalf("live rows missing 停止 button: %s", nodes)
	}
}

// Hard connector failure: detail and badge share one verdict;
// no 订阅公布 wording off stale tunnel facts.
func TestConsoleWSHardFailureDetailHonest(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "1")
	t.Setenv("LINK_FAIL", "arch")
	r := s.reach()
	r.mu.Lock()
	r.form = reachForm{runTCP: true, runUDP: true, runWS: true,
		role: roleNodePanel, wantConnector: true}
	r.formInit = true
	r.engineBuilt, r.liveTCP, r.liveUDP, r.liveWS = true, true, true, true
	r.mu.Unlock()
	s.mu.Lock()
	s.certPin = "PIN"
	s.tunnelUp = true
	s.argoDomain = "old-temp.example.test"
	s.argoInboundLive = true
	s.mu.Unlock()
	_, nodes, _ := s.reachConsoleParts("/x", "csrf")
	if strings.Contains(nodes, "订阅公布") {
		t.Fatalf("hard-failure WS detail claims publish: %s", nodes)
	}
	if !strings.Contains(nodes, "连接器硬失败（arch）") {
		t.Fatalf("hard-failure WS detail missing: %s", nodes)
	}
	if !strings.Contains(nodes, "未运行 · 未公布") {
		t.Fatalf("hard-failure WS badge missing: %s", nodes)
	}
}

// Hard-closed tunnel: the WS detail must not advise opening
// what cannot be opened.
func TestConsoleWSHardClosedNoFakeGuidance(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("DISABLE_ARGO", "1")
	_, nodes, _ := s.reachConsoleParts("/x", "csrf")
	if strings.Contains(nodes, "开隧道接入或把本节点设为开") {
		t.Fatalf("hard-closed WS detail advises opening: %s", nodes)
	}
	if !strings.Contains(nodes, "硬关闭") {
		t.Fatalf("hard-closed WS detail missing reason: %s", nodes)
	}
}

// Header count: denominator is run rows only, manual-off is
// listed separately, stale live on a stopped row never
// counts, and 节点通 waits for the engine build.
func TestConsoleHeaderCountRunRowsOnly(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "1")
	setReachEnv(s, "NODE_TCP", "off")
	r := s.reach()
	r.mu.Lock()
	r.form = reachForm{runUDP: true, runWS: true,
		role: roleNodePanel, wantConnector: true}
	r.formInit = true
	r.engineBuilt = true
	r.liveTCP, r.liveUDP, r.liveWS = true, true, true // liveTCP stale
	r.mu.Unlock()
	s.mu.Lock()
	s.certPin = "PIN"
	s.tunnelUp = true
	s.argoDomain = "temp.example.test"
	s.argoInboundLive = true
	s.mu.Unlock()
	badges, _, _ := s.reachConsoleParts("/x", "csrf")
	if !strings.Contains(badges, ">运行中</span>") {
		t.Fatalf("header should count 2/2 run rows running: %s", badges)
	}
	if !strings.Contains(badges, "手动停用 1") {
		t.Fatalf("manual-off not listed separately: %s", badges)
	}
	if !strings.Contains(badges, ">节点通</span>") {
		t.Fatalf("built+published header missing 节点通: %s", badges)
	}
	// Engine not built: publish flags alone must not claim
	// 节点通, and the UDP row leaves the running numerator.
	r.mu.Lock()
	r.engineBuilt = false
	r.mu.Unlock()
	badges, _, _ = s.reachConsoleParts("/x", "csrf")
	if strings.Contains(badges, ">节点通</span>") {
		t.Fatalf("unbuilt engine claims 节点通: %s", badges)
	}
	if !strings.Contains(badges, "节点暂未公布") {
		t.Fatalf("unbuilt engine header missing 未公布: %s", badges)
	}
	if !strings.Contains(badges, "1/2 运行中") {
		t.Fatalf("header count wrong without engine: %s", badges)
	}
}

// UDP without a certificate is diagnosed as no-cert, not as
// a bind failure.
func TestConsoleUDPNoCertNotBindFailure(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0")
	r := s.reach()
	r.mu.Lock()
	r.form = reachForm{runTCP: true, runUDP: true}
	r.formInit = true
	r.engineBuilt, r.liveTCP, r.liveUDP = true, true, false
	r.mu.Unlock()
	_, nodes, _ := s.reachConsoleParts("/x", "csrf")
	if !strings.Contains(nodes, "证书不可用") {
		t.Fatalf("no-cert UDP detail missing: %s", nodes)
	}
	if strings.Contains(nodes, "HY2 服务未绑定") {
		t.Fatalf("no-cert UDP misdiagnosed as bind failure: %s", nodes)
	}
}
