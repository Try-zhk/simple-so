package main

// 明镜审计打回批回归钉死（P0-1/2/3 + P1）：变化集保存、别名
// 接管、中继所有权、TG 入口真实性、徽章真实态、假启动拒绝。

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// browserForm mimics what the rendered form submits untouched:
// every field at its current effective value.
func browserForm(s *runtimeState, scope string) url.Values {
	form := url.Values{}
	for _, f := range adminFields(scope) {
		form[f.key] = []string{s.adminFieldCurrent(f)}
	}
	return form
}

// P0-1: an untouched whole-form save persists nothing, pins no
// default, takes no relay ownership, and does not claim restart.
func TestAuditUnchangedSavePinsNothing(t *testing.T) {
	s := reachTestState(t)
	restart, err := s.adminSave("secret", browserForm(s, "secret"))
	if err != nil {
		t.Fatal(err)
	}
	if restart {
		t.Fatal("unchanged save claimed restart-required")
	}
	if len(s.envOverrides) != 0 {
		t.Fatalf("unchanged save pinned settings: %v", s.envOverrides)
	}
	// One hot change: only that key lands, still no restart claim.
	form := browserForm(s, "secret")
	form["NOTIFY_NAME"] = []string{"mouse-1"}
	restart, err = s.adminSave("secret", form)
	if err != nil {
		t.Fatal(err)
	}
	if restart {
		t.Fatal("hot-only change claimed restart-required (P1-1)")
	}
	// NOTIFY_NAME is a notification-family change: it takes
	// console ownership (NOTIFY_CONSOLE marker) by design, and
	// nothing else lands.
	if len(s.envOverrides) != 2 || s.envOverrides["NOTIFY_NAME"] != "mouse-1" ||
		s.envOverrides["NOTIFY_CONSOLE"] != "1" {
		t.Fatalf("change-set wrong: %v", s.envOverrides)
	}
	// One restart-class change does claim restart.
	form = browserForm(s, "secret")
	form["NODE_PREFIX"] = []string{"np"}
	restart, err = s.adminSave("secret", form)
	if err != nil {
		t.Fatal(err)
	}
	if !restart {
		t.Fatal("restart-class change did not claim restart")
	}
}

// P0-1 (notify contract): alias-deployed notification secret
// is never panel-locked (console can take ownership), never
// copied into settings by an unrelated save, and alias
// rotation keeps winning until the console saves the family.
func TestAuditAliasManagedNotCopied(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TG_BOT_TOKEN", "alias-token-1")
	if s.envManaged("NOTIFY_TOKEN") {
		t.Fatal("notify family must not be panel-locked")
	}
	if !s.envManagedViaAlias("NOTIFY_TOKEN") {
		t.Fatal("alias spelling not recognised")
	}
	formHTML := s.adminSettingsForm("secret", "/x", "csrf")
	if !strings.Contains(formHTML, "面板环境变量也有此项") {
		t.Fatal("alias panel-value note missing")
	}
	form := browserForm(s, "secret")
	form["NOTIFY_NAME"] = []string{"x"}
	if _, err := s.adminSave("secret", form); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.envOverrides["NOTIFY_TOKEN"]; ok {
		t.Fatalf("alias secret copied into settings: %v", s.envOverrides)
	}
	t.Setenv("TG_BOT_TOKEN", "alias-token-2")
	if got := s.getEnv("NOTIFY_TOKEN", ""); got != "alias-token-2" {
		t.Fatalf("alias rotation shadowed: %q", got)
	}
}

// P0-1: unrelated save while tunnel on must not steal relay
// ownership or mirror the credential into settings.
func TestAuditRelayOwnershipNotStolen(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "1")
	t.Setenv("TUNNEL_SECRET", "env-secret")
	form := browserForm(s, "secret")
	form["NODE_PREFIX"] = []string{"np"}
	if _, err := s.adminSave("secret", form); err != nil {
		t.Fatal(err)
	}
	if s.relayConsoleOwned() {
		t.Fatal("unrelated save took relay ownership")
	}
	if _, ok := s.envOverrides["TUNNEL_SECRET"]; ok {
		t.Fatal("relay credential mirrored into settings")
	}
	if _, err := os.Stat(filepath.Join(s.runtimeDir, relayWantName)); !os.IsNotExist(err) {
		t.Fatal("unrelated save wrote relay.want")
	}
}

// P0-1: toggle display carries the code default (big-mouse
// UDP_BRUTAL default-on) and saving it back unchanged pins nothing.
func TestAuditToggleShowsCodeDefault(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("UDP_BRUTAL", "")
	formHTML := s.adminSettingsForm("secret", "/x", "csrf")
	re := regexp.MustCompile(`(?s)name="UDP_BRUTAL".*?<option value="(1|0)" selected>`)
	m := re.FindStringSubmatch(formHTML)
	if m == nil {
		t.Fatal("UDP_BRUTAL toggle has no selected option")
	}
	want := "0"
	if adminToggleDefaultOn("UDP_BRUTAL") {
		want = "1"
	}
	if m[1] != want {
		t.Fatalf("UDP_BRUTAL display = %s, code default = %s", m[1], want)
	}
	form := browserForm(s, "secret")
	form["NOTIFY_NAME"] = []string{"x"}
	if _, err := s.adminSave("secret", form); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.envOverrides["UDP_BRUTAL"]; ok {
		t.Fatal("unchanged Brutal toggle pinned into settings")
	}
}

// P1-2: illegal changed values reject the whole save honestly.
func TestAuditInvalidValuesRejected(t *testing.T) {
	for name, form := range map[string]url.Values{
		"select":  {"CDN_PROTOCOL": {"bogus"}},
		"toggle":  {"NOTIFY_ON": {"maybe"}},
		"node":    {"NODE_TCP": {"bogus"}},
		"long":    {"NODE_PREFIX": {strings.Repeat("x", 600)}},
		"newline": {"NODE_PREFIX": {"a\nb"}},
	} {
		s := reachTestState(t)
		if _, err := s.adminSave("secret", form); err == nil {
			t.Fatalf("%s: illegal value accepted", name)
		}
		if len(s.envOverrides) != 0 {
			t.Fatalf("%s: partial save persisted %v", name, s.envOverrides)
		}
	}
}

// P1-3: failed persist leaves memory untouched.
func TestAuditPersistFailureRollsBack(t *testing.T) {
	s := reachTestState(t)
	blocker := filepath.Join(tempDirRetry(t), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	s.baseDir = blocker // settings path under a file: write must fail
	if err := s.persistAdminSettings(map[string]string{"NODE_PREFIX": "np"}); err == nil {
		t.Fatal("persist under a file succeeded")
	}
	if _, ok := s.envOverrides["NODE_PREFIX"]; ok {
		t.Fatal("memory committed despite failed write")
	}
}

// P1-7: legacy sentinel keys are noticed and stripped on persist.
func TestAuditLegacyKeysMigrated(t *testing.T) {
	s := reachTestState(t)
	s.mu.Lock()
	s.envOverrides["DIRECT_MODE"] = "relay"
	s.mu.Unlock()
	_, _, status := s.reachConsoleParts("/x", "csrf")
	if !strings.Contains(status, "旧设置") || !strings.Contains(status, "已废弃") {
		t.Fatalf("legacy notice missing: %s", status)
	}
	if err := s.persistAdminSettings(map[string]string{"NOTIFY_NAME": "x"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.envOverrides["DIRECT_MODE"]; ok {
		t.Fatal("legacy key survived persist")
	}
}

// P0-2: TG entrances follow publishable facts.
func TestAuditTelegramEntranceTruth(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "NODE_HOST", "203.0.113.9")
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	s.subPath = "sub123"
	s.mu.Lock()
	s.argoDomain = "abc.trycloudflare.com"
	s.tunnelUp = false // dead connector, residual domain
	s.mu.Unlock()
	e := s.telegramEntries()
	if e.tunnelEntry != "" || e.tunnelPanel != "" || e.tunnelSub != "" {
		t.Fatalf("dead tunnel entrance listed: %+v", e)
	}
	if e.directPanel == "" {
		t.Fatal("direct panel entrance missing")
	}
	if reachSubEndpoint(s) && reachDirectCap(s) && e.directSub == "" {
		t.Fatal("direct subscription entrance missing while publishable")
	}
	if !reachSubEndpoint(s) && e.directSub != "" {
		t.Fatal("account mode listed a subscription entrance that does not exist")
	}
	// Tunnel live + WS publishable: tunnel panel listed; tunnel
	// subscription only where an endpoint is served.
	s.mu.Lock()
	s.tunnelUp = true
	s.argoInboundLive = true
	s.mu.Unlock()
	s.noteEngineBuilt(s.currentForm(), true, true, true)
	e = s.telegramEntries()
	if e.tunnelPanel == "" {
		t.Fatal("live tunnel panel entrance missing")
	}
	if reachSubEndpoint(s) && e.tunnelSub == "" {
		t.Fatal("live tunnel subscription missing")
	}
	if !reachSubEndpoint(s) && e.tunnelSub != "" {
		t.Fatal("account mode listed tunnel subscription")
	}
	// Panel-only: panel entrance yes, tunnel subscription never,
	// and the note must not contradict the card.
	setReachEnv(s, "NODE_WS", "off")
	s.applyForm(true)
	e = s.telegramEntries()
	if e.tunnelPanel == "" || e.tunnelSub != "" {
		t.Fatalf("panel-only entrances wrong: %+v", e)
	}
	if note := s.reachNotifyNote("x"); strings.Contains(note, "TG 不带地址") {
		t.Fatalf("panel-only note contradicts card: %q", note)
	}
	// Direct nodes all off: no direct subscription entrance.
	setReachEnv(s, "NODE_TCP", "off")
	setReachEnv(s, "NODE_UDP", "off")
	s.applyForm(true)
	if e = s.telegramEntries(); e.directSub != "" {
		t.Fatalf("direct subscription listed with direct nodes off: %+v", e)
	}
}

// P0-2: address priority manual > allocation > candidate; a stale
// cached serverIP never outranks allocation.
func TestAuditAddressPriority(t *testing.T) {
	s := reachTestState(t)
	s.serverIP = "198.51.100.1" // stale cache
	t.Setenv("SERVER_IP", "203.0.113.50")
	if got := s.ingressCandidate(); got != "203.0.113.50" {
		t.Fatalf("allocation must beat stale cache: %q", got)
	}
	setReachEnv(s, "NODE_HOST", "203.0.113.9")
	if got := s.ingressCandidate(); got != "203.0.113.9" {
		t.Fatalf("manual must beat allocation: %q", got)
	}
	if e := s.telegramEntries(); !strings.HasPrefix(e.directEntry, "203.0.113.9:") {
		t.Fatalf("TG direct entry wrong host: %+v", e)
	}
}

// P0-3: badge follows engine actuals; header count too.
func TestAuditBadgeActualState(t *testing.T) {
	s := reachTestState(t)
	// Engine built but TCP inbound never bound.
	s.noteEngineBuilt(s.currentForm(), false, false, false)
	badges, nodes, _ := s.reachConsoleParts("/x", "csrf")
	if reachDirectCap(s) {
		if !strings.Contains(nodes, "未运行 · 未公布") {
			t.Fatalf("unbound inbound not badged unrunning: %s", nodes)
		}
		if strings.Contains(badges, "运行中</span>") && !strings.Contains(badges, "/") {
			t.Fatalf("header claims all running: %s", badges)
		}
	}
}

// P0-3: fake start/restart are disabled in UI and rejected by API.
func TestAuditFakeStartRestartRejected(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "0") // explicit off: WS cannot start
	_, nodes, _ := s.reachConsoleParts("/x", "csrf")
	if !strings.Contains(nodes, "隧道已显式关闭") {
		t.Fatalf("blocked reason missing in WS row: %s", nodes)
	}
	secret := s.adminSecretPath()
	cookie := loginAndChange(t, s, secret)
	resp := driftRespond(t, s, "GET", secret, "192.0.2.60:1",
		map[string]string{"Cookie": cookie}, "")
	csrf := adminCSRF(t, resp)
	resp = driftRespond(t, s, "POST", secret+"/reach", "192.0.2.60:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=node&proto=ws&value=on")
	if !strings.Contains(statusLine(resp), " 409 ") {
		t.Fatalf("fake WS start = %q, want 409", statusLine(resp))
	}
	// Restart of a stopped node is rejected, not fake-reported.
	setReachEnv(s, "NODE_TCP", "off")
	s.applyForm(true)
	resp = driftRespond(t, s, "POST", secret+"/reach", "192.0.2.60:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&action=restart&proto=tcp")
	if !strings.Contains(statusLine(resp), " 409 ") {
		t.Fatalf("stopped-node restart = %q, want 409", statusLine(resp))
	}
}

// P1-4: status card publish port honours NODE_PORT.
func TestAuditStatusCardPort(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "NODE_HOST", "203.0.113.9")
	setReachEnv(s, "NODE_PORT", "23456")
	_, _, status := s.reachConsoleParts("/x", "csrf")
	if !strings.Contains(status, "203.0.113.9:23456") {
		t.Fatalf("status card port ignores NODE_PORT: %s", status)
	}
}

// P1-12: over-long TG card splits under the 4096 limit.
func TestAuditTelegramCardSplit(t *testing.T) {
	s := reachTestState(t)
	parts := s.telegramCardParts(strings.Repeat("A", 9000))
	if len(parts) < 3 {
		t.Fatalf("parts = %d", len(parts))
	}
	for _, part := range parts {
		if len([]rune(part)) > 4096 {
			t.Fatalf("part too long: %d runes", len([]rune(part)))
		}
	}
}

// P1-9: log ring scrubs derived UUID + bare tunnel domain and
// truncates on a rune boundary.
func TestAuditLogScrubBoundaries(t *testing.T) {
	oldUUID, oldDomain := app.uuid, app.argoDomain
	app.mu.Lock()
	app.uuid = "11111111-2222-4333-8444-555555555555"
	app.argoDomain = "bare-name.example.com"
	app.mu.Unlock()
	defer func() {
		app.mu.Lock()
		app.uuid, app.argoDomain = oldUUID, oldDomain
		app.mu.Unlock()
	}()
	out := consoleLogScrub("uuid 11111111-2222-4333-8444-555555555555 host bare-name.example.com")
	if strings.Contains(out, "11111111") || strings.Contains(out, "bare-name") {
		t.Fatalf("scrub leaked: %q", out)
	}
	long := consoleLogScrub(strings.Repeat("界", 200))
	if !strings.HasSuffix(long, "…") || strings.ContainsRune(long, '�') {
		t.Fatalf("utf8 truncation broken: %q", long[len(long)-12:])
	}
}

// P1-5/P1-6 (heying): OFFLINE hard-off beats the switch;
// simple logic: stock TUNNEL_MODE is ignored, fixed half-pair
// degrades to quick and blocks no save.
func TestAuditHeyingOfflineAndValidateTouched(t *testing.T) {
	// TUNNEL_MODE 三仓都有，合影专属字段是 DISGUISE。
	hasDisguise := false
	for _, f := range adminFields("secret") {
		if f.key == "DISGUISE" {
			hasDisguise = true
		}
	}
	if !hasDisguise {
		t.Skip("not heying")
	}
	s := reachTestState(t)
	t.Setenv("TUNNEL_MODE", "quick")
	t.Setenv("TUNNEL_ENABLE", "1")
	t.Setenv("OFFLINE_MODE", "1")
	if s.tunnelRequested() {
		t.Fatal("OFFLINE must beat the tunnel switch")
	}
	// The saved switch stays visible under OFFLINE (hard-off
	// wins now, switch applies when offline lifts).
	for _, f := range adminFields("secret") {
		if f.key == "TUNNEL_ENABLE" && s.adminFieldCurrent(f) != "1" {
			t.Fatal("saved relay switch hidden under OFFLINE")
		}
	}
	t.Setenv("OFFLINE_MODE", "")
	t.Setenv("TUNNEL_MODE", "fixed") // half pair: degrades to quick
	form := browserForm(s, "secret")
	form["NOTIFY_NAME"] = []string{"x"}
	if _, err := s.adminSave("secret", form); err != nil {
		t.Fatalf("unrelated save blocked by stock mode: %v", err)
	}
	form = browserForm(s, "secret")
	form["DISGUISE"] = []string{"webhook"}
	if _, err := s.adminSave("secret", form); err != nil {
		t.Fatalf("touching save blocked by stock fixed half-pair: %v", err)
	}
}
