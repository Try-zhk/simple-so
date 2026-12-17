package main

// H3 pins (100-seat round):
//  1. /reach disruptive classification follows the pending
//     deferred signal: a manual apply's heal-restart recorded
//     by an unrelated node switch / confirm-egress answers
//     the 200 intermediate page, never a 303 the restart then
//     502s; a wedged "on" records as the restart it performs,
//     so /save's off/restart classification covers it too.
//  2. Status card / WS row gate on tunnelLiveNow, not bare
//     tunnelUp&&domain: hard failure, warming-fixed and
//     half-pair refusals print no dead entrance.
//  3. LINK_FAIL=off while the form wants the connector reads
//     as enabled/reconnecting, not closed.
//  4. Simple logic: fixed mode with an incomplete pair
//     degrades to quick -- 启动 enabled, ws-on accepted.

import (
	"strings"
	"testing"
	"time"
)

func h3ShortSignalDelay(t *testing.T) {
	t.Helper()
	old := consoleSignalDelay
	consoleSignalDelay = 30 * time.Millisecond
	t.Cleanup(func() { consoleSignalDelay = old })
}

// 1a. Heal-restart behind an unrelated node switch.
func TestReachH3HealRestartNodeSwitchResponseFirst(t *testing.T) {
	h3ShortSignalDelay(t)
	for _, tc := range []struct{ proto, value string }{
		{"tcp", "auto"}, {"udp", "off"}, {"tcp", "off"},
	} {
		s := reachTestState(t)
		defer s.stopUDPHeartbeat()
		setReachEnv(s, "TUNNEL_ENABLE", "1")
		t.Setenv("LINK_FAIL", "stopped")
		r := s.reach()
		r.egressFn = func() string { return "" }
		s.mu.Lock()
		s.tunnelUp = true
		s.argoDomain = "fixed.example.test"
		s.mu.Unlock()
		path := relayWantSentinel(t, s)
		secret, cookie, csrf := consoleLoginCSRF(t, s)
		resp := driftRespond(t, s, "POST", secret+"/reach",
			"192.0.2.71:1", map[string]string{"Cookie": cookie},
			"csrf="+csrf+"&action=node&proto="+tc.proto+
				"&value="+tc.value)
		if !strings.Contains(statusLine(resp), " 200 ") {
			t.Fatalf("%s=%s heal-restart = %q, want 200 intermediate\n%s",
				tc.proto, tc.value, statusLine(resp), respBody(resp))
		}
		head, _, _ := strings.Cut(resp, "\r\n\r\n")
		if strings.Contains(head, "Location:") {
			t.Fatalf("%s=%s heal-restart redirects to dying entrance:\n%s",
				tc.proto, tc.value, head)
		}
		if got := relayWantBody(path); got != "on sentinel\n" {
			t.Fatalf("%s=%s relay.want landed before flush: %q",
				tc.proto, tc.value, got)
		}
		reachPoll(t, "heal-restart signal", func() bool {
			return strings.HasPrefix(relayWantBody(path), "restart")
		})
	}
}

// 1b. Heal-restart behind confirm-egress.
func TestReachH3HealRestartConfirmEgressResponseFirst(t *testing.T) {
	h3ShortSignalDelay(t)
	s := reachTestState(t)
	defer s.stopUDPHeartbeat()
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	t.Setenv("LINK_FAIL", "warming")
	r := s.reach()
	r.egressFn = func() string { return "" }
	r.mu.Lock()
	r.egress = "203.0.113.9"
	r.mu.Unlock()
	s.mu.Lock()
	s.tunnelUp = true
	s.argoDomain = "fixed.example.test"
	s.mu.Unlock()
	path := relayWantSentinel(t, s)
	secret, cookie, csrf := consoleLoginCSRF(t, s)
	resp := driftRespond(t, s, "POST", secret+"/reach",
		"192.0.2.71:1", map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=confirm-egress")
	if !strings.Contains(statusLine(resp), " 200 ") ||
		strings.Contains(resp, "Location:") {
		t.Fatalf("confirm-egress heal-restart = %q, want 200 intermediate\n%s",
			statusLine(resp), respBody(resp))
	}
	if got := relayWantBody(path); got != "on sentinel\n" {
		t.Fatalf("relay.want landed before flush: %q", got)
	}
	reachPoll(t, "confirm-egress heal-restart signal", func() bool {
		return strings.HasPrefix(relayWantBody(path), "restart")
	})
}

// 1c. Wedged on records as restart (disruptive for /save and
// /reach alike); a fresh on stays on.
func TestReachH3WedgedOnRecordsRestart(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("LINK_FAIL", "warming")
	s.mu.Lock()
	s.tunnelUp = true
	s.argoDomain = "fixed.example.test"
	s.mu.Unlock()
	s.beginDeferredConnectorDrive()
	if !s.recordDeferredConnectorDrive("on") {
		t.Fatal("record inside window refused")
	}
	if got := s.pendingDeferredConnectorDrive(); got != "restart" {
		t.Fatalf("wedged on pending = %q, want restart", got)
	}
	if !s.pendingDeferredConnectorDisrupt() {
		t.Fatal("wedged on not classified disruptive")
	}
	s.cancelDeferredConnectorDrive()

	s2 := reachTestState(t)
	t.Setenv("LINK_FAIL", "off")
	s2.mu.Lock()
	s2.tunnelUp = false
	s2.argoDomain = "fixed.example.test" // residue only
	s2.mu.Unlock()
	s2.beginDeferredConnectorDrive()
	s2.recordDeferredConnectorDrive("on")
	if got := s2.pendingDeferredConnectorDrive(); got != "on" {
		t.Fatalf("fresh on pending = %q, want on", got)
	}
	if s2.pendingDeferredConnectorDisrupt() {
		t.Fatal("fresh on classified disruptive")
	}
	s2.cancelDeferredConnectorDrive()
}

func h3LiveFormState(t *testing.T) *runtimeState {
	t.Helper()
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	r := s.reach()
	r.mu.Lock()
	r.form = reachForm{runTCP: true, runUDP: true, runWS: true,
		pubTCP: true, pubUDP: true, pubWS: true,
		role: roleNodePanel, wantConnector: true}
	r.formInit = true
	r.engineBuilt, r.liveTCP, r.liveUDP, r.liveWS = true, true, true, true
	r.mu.Unlock()
	s.mu.Lock()
	s.certPin = "PIN"
	s.tunnelUp = true
	s.argoDomain = "fixed.example.test"
	s.argoInboundLive = true
	s.mu.Unlock()
	return s
}

// 2+3. Dead verdicts print no entrance and no publish claim;
// off+wanted reads reconnecting, not closed.
func TestReachH3StatusCardLiveGate(t *testing.T) {
	for _, tc := range []struct {
		reason string
		want   string
	}{
		{"arch", "连接器硬失败（arch）"},
		{"warming", "等固定域名注册确认"},
		{"nodomain", "nodomain"},
		{"off", "正在重新连通"},
	} {
		s := h3LiveFormState(t)
		t.Setenv("LINK_FAIL", tc.reason)
		_, nodes, status := s.reachConsoleParts("/x", "csrf")
		if strings.Contains(status, "fixed.example.test") {
			t.Fatalf("LINK_FAIL=%s status prints dead entrance:\n%s",
				tc.reason, status)
		}
		if !strings.Contains(status, tc.want) {
			t.Fatalf("LINK_FAIL=%s status missing %q:\n%s",
				tc.reason, tc.want, status)
		}
		if strings.Contains(nodes, "订阅公布") {
			t.Fatalf("LINK_FAIL=%s WS row claims publish:\n%s",
				tc.reason, nodes)
		}
		if tc.reason == "off" &&
			(strings.Contains(status, "连接器已关闭") ||
				!strings.Contains(nodes, "等连接器重新连通")) {
			t.Fatalf("off+wanted still reads closed:\n%s\n%s",
				nodes, status)
		}
	}
}

// 4. Simple logic: fixed half-pair degrades to quick --
// 启动 enabled, ws-on accepted and signalled, no refusal word.
func TestReachH3HalfPairDegradesNotBlocked(t *testing.T) {
	h3ShortSignalDelay(t)
	for _, tc := range []struct {
		name  string
		setup func(*runtimeState)
		word  string
	}{
		{"token-only", func(s *runtimeState) {
			setReachEnv(s, "TUNNEL_SECRET", "test-token")
		}, "nodomain"},
		{"host-only", func(s *runtimeState) {
			setReachEnv(s, "PUBLIC_HOST", "fixed.example.test")
		}, "notoken"},
		{"neither", func(s *runtimeState) {}, "nopair"},
	} {
		s := reachTestState(t)
		setReachEnv(s, "TUNNEL_MODE", "fixed")
		setReachEnv(s, "NODE_WS", "off")
		tc.setup(s)
		if blocked := s.nodeBlockedReason("ws"); blocked != "" {
			t.Fatalf("%s blocked reason = %q, want none", tc.name, blocked)
		}
		_, nodes, status := s.reachConsoleParts("/x", "csrf")
		if strings.Contains(nodes, "disabled>启动</button>") {
			t.Fatalf("%s 启动 disabled:\n%s", tc.name, nodes)
		}
		if strings.Contains(nodes+status, tc.word) {
			t.Fatalf("%s console still names refusal %s:\n%s\n%s",
				tc.name, tc.word, nodes, status)
		}
		secret, cookie, csrf := consoleLoginCSRF(t, s)
		resp := driftRespond(t, s, "POST", secret+"/reach",
			"192.0.2.71:1", map[string]string{"Cookie": cookie},
			"csrf="+csrf+"&action=node&proto=ws&value=on")
		if strings.Contains(statusLine(resp), " 409 ") {
			t.Fatalf("%s ws-on refused 409:\n%s", tc.name, respBody(resp))
		}
		if f := s.currentForm(); !f.wantConnector || !f.runWS {
			t.Fatalf("%s ws-on form does not want connector: %+v", tc.name, f)
		}
	}
	// Complete pair: not blocked either.
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_MODE", "fixed")
	setReachEnv(s, "TUNNEL_SECRET", "test-token")
	setReachEnv(s, "PUBLIC_HOST", "fixed.example.test")
	if blocked := s.nodeBlockedReason("ws"); blocked != "" {
		t.Fatalf("complete pair blocked: %q", blocked)
	}
}

// I4: the output card gates on tunnelLiveNow like the status
// card -- a stale tunnelUp over a config refusal (notoken
// carries the fixed hostname in config) or any hard verdict
// must read 未连通, never 固定域名，重启不变. A clean live
// link still reads connected.
func TestReachI4OutputCardLiveGate(t *testing.T) {
	for _, reason := range []string{
		"notoken", "nodomain", "nopair", "arch", "off", "warming",
	} {
		s := h3LiveFormState(t)
		t.Setenv("LINK_FAIL", reason)
		out := s.consoleOutputCard()
		if strings.Contains(out, "重启不变") ||
			!strings.Contains(out, "隧道未连通") {
			t.Fatalf("LINK_FAIL=%s output card claims live:\n%s", reason, out)
		}
	}
	s := h3LiveFormState(t)
	t.Setenv("LINK_FAIL", "")
	if out := s.consoleOutputCard(); !strings.Contains(out,
		"fixed.example.test（固定域名，重启不变）") {
		t.Fatalf("clean live output card not connected:\n%s", out)
	}
}

// Panel honesty: a config-dead verdict only earns the
// 配置已补齐 wording when the pair really is complete now;
// with the pair still incomplete the card must say 未成对.
func TestReachConfigDeadWordingMatchesPair(t *testing.T) {
	s := h3LiveFormState(t)
	t.Setenv("LINK_FAIL", "notoken")
	_, nodes, status := s.reachConsoleParts("/x", "csrf")
	if strings.Contains(nodes+status, "配置已补齐") ||
		!strings.Contains(nodes+status, "未成对") {
		t.Fatalf("incomplete pair claimed complete:\n%s\n%s", nodes, status)
	}
	setReachEnv(s, "TUNNEL_SECRET", "test-token")
	setReachEnv(s, "PUBLIC_HOST", "fixed.example.test")
	_, nodes, status = s.reachConsoleParts("/x", "csrf")
	if !strings.Contains(nodes+status, "配置已补齐") {
		t.Fatalf("complete pair not named complete:\n%s\n%s", nodes, status)
	}
}
