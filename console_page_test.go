package main

import (
	"strings"
	"testing"
)

// 换装覆盖：秘密门全部变量一个不丢（样机是子集），标签带英文名
// 与热/重启，节点三行三档控件齐，订阅/节点不显示明文只复制，
// 输出卡只有隧道域名+最近日志+说明。
func TestConsoleReskinCoverage(t *testing.T) {
	// Log ring is process-global: earlier tests' lines
	// (ADMIN_PASSWORD, DIRECT_MODE warnings) must not read
	// as this console's own fake/judgement UI.
	consoleLogMu.Lock()
	consoleLogLines = nil
	consoleLogMu.Unlock()
	s := adminTestState(t)
	form := s.adminSettingsForm("secret", "/x", "csrf")
	for _, f := range adminFields("secret") {
		if !strings.Contains(form, `name="`+f.key+`"`) {
			t.Errorf("console missing variable %s", f.key)
		}
		effect := "热生效"
		if f.restart {
			effect = "重启生效"
		}
		if !strings.Contains(form, f.key+" · "+effect) {
			t.Errorf("console label missing %s · %s", f.key, effect)
		}
	}
	// 普通门变量不进秘密门，秘密门变量不进普通门。
	ordinary := s.adminSettingsForm("game", "/admin", "csrf")
	for _, f := range adminFields("game") {
		if !strings.Contains(ordinary, `name="`+f.key+`"`) {
			t.Errorf("ordinary door missing %s", f.key)
		}
		if strings.Contains(ordinary, f.key+" · ") {
			t.Errorf("ordinary door leaks secret-style label %s", f.key)
		}
	}
	for _, banned := range []string{"TUNNEL_ENABLE", "复制节点", "大门", "鼠洞", "猫鼠队"} {
		if strings.Contains(ordinary, banned) {
			t.Errorf("ordinary door leaks %q", banned)
		}
	}
	// 节点行：三行（合影直连关时按卡片计划隐藏直连行）、徽章、
	// 快捷启停、三档 select、重启。
	_, nodes, _ := s.reachConsoleParts("/x", "csrf")
	showTCP, showUDP, _ := reachCardPlan(s)
	rows := 1
	if showTCP {
		rows++
	}
	if showUDP {
		rows++
	}
	if got := strings.Count(nodes, `class="node-row"`); got != rows {
		t.Errorf("node rows = %d, want %d", got, rows)
	}
	for _, want := range []string{"badge", "开（默认·跟随）", "停用", "重启"} {
		if !strings.Contains(nodes, want) {
			t.Errorf("node rows missing %q", want)
		}
	}
	if !strings.Contains(nodes, "停止") && !strings.Contains(nodes, "启动") {
		t.Error("node rows missing quick stop/start")
	}
	// 复制行在配置卡之前，输出卡在配置卡之后。
	copyAt := strings.Index(form, "复制节点")
	configAt := strings.Index(form, `name="TUNNEL_ENABLE"`)
	outAt := strings.Index(form, "隧道域名")
	logAt := strings.Index(form, "最近日志")
	if !(0 <= copyAt && copyAt < configAt && configAt < outAt && outAt < logAt) {
		t.Errorf("layout order copy=%d config=%d out=%d log=%d", copyAt, configAt, outAt, logAt)
	}
	// 不显示明文：没有可见订阅文本框/地址输入框。
	for _, banned := range []string{"节点订阅（base64）", "<textarea", "订阅地址</label>"} {
		if strings.Contains(form, banned) {
			t.Errorf("console still shows plaintext surface %q", banned)
		}
	}
	// 假开关不做。
	for _, banned := range []string{"ENGINE_UPDATE", "PANEL_ENTRY", "ADMIN_PASS", "CF_IP"} {
		if strings.Contains(form, banned) {
			t.Errorf("console has fake variable %s", banned)
		}
	}
}

// 默认三节点：只有出口地址也公布直连（候选），手动关尊重选择，
// TG 文案提示型不说未公布，判定 UI 不存在。
func TestDefaultThreeNodes(t *testing.T) {
	// Log ring is process-global: earlier tests' lines
	// (ADMIN_PASSWORD, DIRECT_MODE warnings) must not read
	// as this console's own fake/judgement UI.
	consoleLogMu.Lock()
	consoleLogLines = nil
	consoleLogMu.Unlock()
	s := adminTestState(t)
	r := s.reach()
	r.mu.Lock()
	r.egress = "198.51.100.99"
	r.mu.Unlock()
	if got := s.ingressCandidate(); got != "198.51.100.99" {
		t.Fatalf("egress candidate = %q", got)
	}
	setReachEnv(s, "NODE_HOST", "203.0.113.5")
	if got := s.ingressCandidate(); got != "203.0.113.5" {
		t.Fatalf("manual host must win: %q", got)
	}
	s.mu.Lock()
	delete(s.envOverrides, "NODE_HOST")
	s.mu.Unlock()
	f := deriveForm(reachFormInput{ingress: "198.51.100.99", certOK: true,
		directCap: true, hy2Cap: true, nodeTCP: "auto", nodeUDP: "off", nodeWS: "auto"})
	if !f.runTCP || !f.pubTCP || f.runUDP {
		t.Fatalf("default-three form: %+v", f)
	}
	note := s.reachNotifyNote("x")
	if !strings.Contains(note, "出口地址作候选") || strings.Contains(note, "未公布") ||
		strings.Contains(note, "NODE_HOST") {
		t.Fatalf("notify note = %q", note)
	}
	form := s.adminSettingsForm("secret", "/x", "csrf")
	for _, banned := range []string{"重新检测", "入口判定", "已证实", "待证实", "哨兵", "DIRECT_MODE", "PANEL_MODE"} {
		if strings.Contains(form, banned) {
			t.Errorf("console still has judgement UI %q", banned)
		}
	}
}

// 最近日志环：脱敏、限长、不带秘密。
func TestConsoleLogRing(t *testing.T) {
	s := adminTestState(t)
	_ = s
	t.Setenv("TUNNEL_SECRET", "super-secret-token-value")
	consoleLogMu.Lock()
	consoleLogLines = nil
	consoleLogMu.Unlock()
	consoleLogPush("[warn] token super-secret-token-value at https://example.com/x from 203.0.113.9")
	lines := consoleLogSnapshot()
	if len(lines) != 1 {
		t.Fatalf("ring lines = %v", lines)
	}
	for _, banned := range []string{"super-secret-token-value", "example.com", "203.0.113.9"} {
		if strings.Contains(lines[0], banned) {
			t.Fatalf("ring leaked %q: %q", banned, lines[0])
		}
	}
	for i := 0; i < consoleLogCap+10; i++ {
		consoleLogPush("[info] filler")
	}
	if got := len(consoleLogSnapshot()); got != consoleLogCap {
		t.Fatalf("ring cap = %d", got)
	}
	consoleLogMu.Lock()
	consoleLogLines = nil
	consoleLogMu.Unlock()
}

func TestTelegramCardBothEntrances(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "NODE_HOST", "203.0.113.9")
	setReachEnv(s, "ACCESS_TOKEN", "tok123")
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	s.subPath = "sub123"
	s.port = 25565
	s.mu.Lock()
	s.argoDomain = "abc.trycloudflare.com"
	s.tunnelUp = true
	s.argoInboundLive = true
	s.mu.Unlock()
	s.noteEngineBuilt(s.currentForm(), true, true, true)
	card := s.renderTelegramCard("BASE64NODES")
	wants := []string{
		"直连入口: <code>203.0.113.9:25565</code>",
		"面板（直连）:\n<pre>http://203.0.113.9:25565/",
		"隧道入口: <code>abc.trycloudflare.com</code>",
		"面板（隧道）:\n<pre>https://abc.trycloudflare.com/",
		"节点:\n<pre>BASE64NODES</pre>",
	}
	if reachSubEndpoint(s) && reachDirectCap(s) {
		wants = append(wants,
			"订阅（直连）:\n<pre>http://203.0.113.9:25565/",
			"token=tok123</pre>")
	}
	if reachSubEndpoint(s) {
		wants = append(wants, "订阅（隧道）:\n<pre>https://abc.trycloudflare.com/")
	} else if strings.Contains(card, "订阅（") {
		t.Fatalf("account mode must not list subscription entrances:\n%s", card)
	}
	for _, want := range wants {
		if !strings.Contains(card, want) {
			t.Fatalf("TG card missing %q:\n%s", want, card)
		}
	}
	for _, bad := range []string{"未公布", "请填 NODE_HOST", "请填NODE_HOST"} {
		if strings.Contains(card, bad) {
			t.Fatalf("TG card must not say %q", bad)
		}
	}
	s2 := reachTestState(t)
	setReachEnv(s2, "NODE_WS", "off")
	setReachEnv(s2, "TUNNEL_ENABLE", "1")
	s2.mu.Lock()
	s2.argoDomain = "abc.trycloudflare.com"
	s2.tunnelUp = true
	s2.mu.Unlock()
	card2 := s2.renderTelegramCard("X")
	if strings.Contains(card2, "订阅（隧道）") || !strings.Contains(card2, "面板（隧道）") {
		t.Fatalf("panel-only card wrong:\n%s", card2)
	}
	s3 := reachTestState(t)
	setReachEnv(s3, "TUNNEL_ENABLE", "0")
	s3.mu.Lock()
	s3.argoDomain = "abc.trycloudflare.com"
	s3.mu.Unlock()
	if strings.Contains(s3.renderTelegramCard("X"), "隧道入口") {
		t.Fatal("explicit-off must not list tunnel entrance")
	}
}
