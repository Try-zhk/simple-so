package main

// 修复组 D 回归钉（bug-hunt3）：控制台 LOW_MEM 在 thin 形态
// 双向生效、RESOURCE_TIER 隧道侧同档、TUNNEL_MODE 墓碑回放、
// 令牌/域名成对拒绝。定档决策在 lowmem.go（tuneRuntime 时机
// 直读密封 settings 并回放 environ），这里逐项钉住。

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// bootSettingsFixture 把 app.baseDir 指向临时目录并写入密封
// settings（body 为明文键值），同时清掉会影响决策的环境变量。
func bootSettingsFixture(t *testing.T, body string) string {
	t.Helper()
	dir := tempDirRetry(t)
	prevBase := app.baseDir
	app.baseDir = dir
	t.Cleanup(func() { app.baseDir = prevBase })
	for _, key := range []string{
		"LOW_MEM", "RESOURCE_TIER", "TUNNEL_MODE", "TUNNEL_ENABLE",
		"TUNNEL_SECRET", "ARGO_AUTH", "TUNNEL_TOKEN",
		"PUBLIC_HOST", "ARGO_DOMAIN", "APP_BASE_DIR",
		"OFFLINE_MODE", "DISABLE_ARGO",
	} {
		t.Setenv(key, "")
		_ = os.Unsetenv(key)
	}
	if body != "" {
		sealed, err := sealEnv([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(
			filepath.Join(dir, "driftline-settings.dat"), sealed, 0o600,
		); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// 控制台 LOW_MEM=1 在大机器（cgroup 超过自动档上界）必须开
// 低内存档，且写回 environ 让隧道模块同档——thin 启动器不读
// 密封 settings，旧实现这一向完全不生效。
func TestBugfixDConsoleLowMemOnBigBox(t *testing.T) {
	bootSettingsFixture(t, "LOW_MEM=1\n")
	if !lowMemWanted(512 << 20) {
		t.Fatal("console LOW_MEM=1 ignored on a big box (thin form)")
	}
	if got := os.Getenv("LOW_MEM"); got != "1" {
		t.Fatalf("LOW_MEM not published to environ for tunnel side: %q", got)
	}
}

// 控制台 LOW_MEM=0 在小机器必须关掉 cgroup 自动档——旧实现
// 这一向也不生效（classic 只写 =1，thin 什么都不写）。
func TestBugfixDConsoleLowMemOffSmallBox(t *testing.T) {
	bootSettingsFixture(t, "LOW_MEM=0\n")
	if lowMemWanted(128 << 20) {
		t.Fatal("console LOW_MEM=0 ignored on a small box (thin form)")
	}
	if got := os.Getenv("LOW_MEM"); got != "0" {
		t.Fatalf("LOW_MEM=0 not published to environ for tunnel side: %q", got)
	}
}

// 面板环境变量仍然最高优先，双向压过控制台值。
func TestBugfixDEnvLowMemBeatsConsole(t *testing.T) {
	bootSettingsFixture(t, "LOW_MEM=1\n")
	t.Setenv("LOW_MEM", "0")
	if lowMemWanted(128 << 20) {
		t.Fatal("env LOW_MEM=0 must beat console LOW_MEM=1")
	}
	bootSettingsFixture(t, "LOW_MEM=0\n")
	t.Setenv("LOW_MEM", "1")
	if !lowMemWanted(512 << 20) {
		t.Fatal("env LOW_MEM=1 must beat console LOW_MEM=0")
	}
}

// RESOURCE_TIER（合影控制台/环境）strict/roomy 双向定档，
// 且决定写回 environ LOW_MEM，隧道侧才认（它只读 LOW_MEM）。
func TestBugfixDResourceTierBothWays(t *testing.T) {
	bootSettingsFixture(t, "RESOURCE_TIER=strict\n")
	if !lowMemWanted(512 << 20) {
		t.Fatal("console RESOURCE_TIER=strict ignored")
	}
	if got := os.Getenv("LOW_MEM"); got != "1" {
		t.Fatalf("strict not published as LOW_MEM=1 for tunnel side: %q", got)
	}

	bootSettingsFixture(t, "RESOURCE_TIER=roomy\n")
	if lowMemWanted(128 << 20) {
		t.Fatal("console RESOURCE_TIER=roomy ignored")
	}
	if got := os.Getenv("LOW_MEM"); got != "0" {
		t.Fatalf("roomy not published as LOW_MEM=0 for tunnel side: %q", got)
	}

	bootSettingsFixture(t, "")
	t.Setenv("RESOURCE_TIER", "strict")
	if !lowMemWanted(512<<20) || os.Getenv("LOW_MEM") != "1" {
		t.Fatal("env RESOURCE_TIER=strict must engage and publish LOW_MEM=1")
	}

	bootSettingsFixture(t, "RESOURCE_TIER=auto\n")
	if lowMemWanted(512 << 20) {
		t.Fatal("RESOURCE_TIER=auto must stay automatic on a big box")
	}
	if !lowMemWanted(128 << 20) {
		t.Fatal("RESOURCE_TIER=auto must stay automatic on a small box")
	}
	if got := os.Getenv("LOW_MEM"); got != "" {
		t.Fatalf("automatic tier must not publish explicit LOW_MEM, got %q", got)
	}
}

// TUNNEL_MODE 回放日落：settings 里的存量模式（含空墓碑）
// 不再回放 environ，environ 里的存量模式原样留着也只是
// 惰性值（DecideTunnel 不读）；relay 开关回放不受影响。
func TestBugfixDTunnelModeTombstoneReplay(t *testing.T) {
	bootSettingsFixture(t, "RELAY_CONSOLE=1\nTUNNEL_ENABLE=1\nTUNNEL_MODE=\n")
	t.Setenv("TUNNEL_MODE", "off")
	_ = lowMemWanted(512 << 20)
	if got := os.Getenv("TUNNEL_MODE"); got != "off" {
		t.Fatalf("retired TUNNEL_MODE replayed/cleared, got %q want untouched off", got)
	}
	if got := os.Getenv("TUNNEL_ENABLE"); got != "1" {
		t.Fatalf("relay TUNNEL_ENABLE not replayed, got %q", got)
	}
}

// 无所有权标记的存量 TUNNEL_MODE=off 同样不回放、不压
// 面板值：它在任何一层都不再是决定。
func TestBugfixDTunnelModeOnlySaveReplay(t *testing.T) {
	bootSettingsFixture(t, "TUNNEL_MODE=off\n")
	t.Setenv("TUNNEL_MODE", "quick")
	_ = lowMemWanted(512 << 20)
	if got := os.Getenv("TUNNEL_MODE"); got != "quick" {
		t.Fatalf("retired TUNNEL_MODE replayed over panel value: %q", got)
	}
	// Stock mode=off must not park the lone-host downgrade:
	// the switch (unset = on) is the only off.
	bootSettingsFixture(t, "")
	t.Setenv("TUNNEL_MODE", "off")
	t.Setenv("PUBLIC_HOST", "lone.example.test")
	_ = lowMemWanted(512 << 20)
	if os.Getenv("PUBLIC_HOST") != "" || os.Getenv("TUNNEL_ENABLE") != "1" {
		t.Fatalf("mode=off parked lone-host fallback: PUBLIC_HOST=%q TUNNEL_ENABLE=%q",
			os.Getenv("PUBLIC_HOST"), os.Getenv("TUNNEL_ENABLE"))
	}
}

// relay 所有权回放与别名清理（TUNNEL_MODE 不回放）：控制台保存的
// 固定隧道凭据/域名压过面板旧值，旧拼写不许带回。
func TestBugfixDRelayReplayClearsAliases(t *testing.T) {
	bootSettingsFixture(t, "RELAY_CONSOLE=1\nTUNNEL_MODE=fixed\n"+
		"TUNNEL_SECRET=console-token\nPUBLIC_HOST=relay.example.test\n")
	t.Setenv("TUNNEL_MODE", "quick")
	t.Setenv("ARGO_AUTH", "stale-token")
	t.Setenv("ARGO_DOMAIN", "stale.example.test")
	_ = lowMemWanted(512 << 20)
	if os.Getenv("TUNNEL_MODE") != "quick" ||
		os.Getenv("TUNNEL_SECRET") != "console-token" ||
		os.Getenv("PUBLIC_HOST") != "relay.example.test" {
		t.Fatalf("relay replay wrong: mode=%q secret set=%v host=%q",
			os.Getenv("TUNNEL_MODE"), os.Getenv("TUNNEL_SECRET") != "",
			os.Getenv("PUBLIC_HOST"))
	}
	if os.Getenv("ARGO_AUTH") != "" || os.Getenv("ARGO_DOMAIN") != "" {
		t.Fatal("stale ARGO_* aliases survived relay replay")
	}
}

// 令牌/域名不成对（environ 侧）与隧道模块同口径：固定域名
// 落单降级临时隧道（清域名、保留请求），临时域名落单是
// quick 已上线形态原样保留，令牌落单不清（连接器拒绝、
// 核心报 nodomain）；成对原样保留；显式关时落单值惰性不清。
func TestBugfixDUnpairedTunnelValueRejected(t *testing.T) {
	// Lone token: kept, so the connector refusal / nodomain
	// diagnosis stays honest instead of silently going quick.
	bootSettingsFixture(t, "")
	t.Setenv("TUNNEL_SECRET", "lone-token")
	_ = lowMemWanted(512 << 20)
	if os.Getenv("TUNNEL_SECRET") == "" {
		t.Fatal("lone tunnel token must be kept for nodomain refusal")
	}

	// Lone fixed hostname: cleared so it is never published as
	// live, but the tunnel request it carried survives as an
	// explicit enable, or the quick fallback never starts.
	bootSettingsFixture(t, "")
	t.Setenv("PUBLIC_HOST", "lone.example.test")
	_ = lowMemWanted(512 << 20)
	if os.Getenv("PUBLIC_HOST") != "" {
		t.Fatal("lone fixed hostname not rejected from environ")
	}
	if os.Getenv("TUNNEL_ENABLE") != "1" {
		t.Fatalf("quick fallback request lost: TUNNEL_ENABLE=%q",
			os.Getenv("TUNNEL_ENABLE"))
	}

	// Lone temporary hostname (the selftest injection shape):
	// a registered quick tunnel's published name, kept verbatim
	// and no enable synthesised on top of it.
	bootSettingsFixture(t, "")
	t.Setenv("ARGO_DOMAIN", "selftest-quick.trycloudflare.com")
	_ = lowMemWanted(512 << 20)
	if os.Getenv("ARGO_DOMAIN") != "selftest-quick.trycloudflare.com" {
		t.Fatal("lone temporary hostname must be kept (quick is up)")
	}
	if os.Getenv("TUNNEL_ENABLE") != "" {
		t.Fatalf("temporary hostname must not synthesise TUNNEL_ENABLE=%q",
			os.Getenv("TUNNEL_ENABLE"))
	}

	// Fixed + temporary, no token: only the fixed half is
	// dropped; the live temporary name stays publishable.
	bootSettingsFixture(t, "")
	t.Setenv("PUBLIC_HOST", "lone.example.test")
	t.Setenv("ARGO_DOMAIN", "selftest-quick.trycloudflare.com")
	_ = lowMemWanted(512 << 20)
	if os.Getenv("PUBLIC_HOST") != "" ||
		os.Getenv("ARGO_DOMAIN") != "selftest-quick.trycloudflare.com" {
		t.Fatalf("fixed+temporary mishandled: PUBLIC_HOST=%q ARGO_DOMAIN=%q",
			os.Getenv("PUBLIC_HOST"), os.Getenv("ARGO_DOMAIN"))
	}

	bootSettingsFixture(t, "")
	t.Setenv("TUNNEL_SECRET", "paired-token")
	t.Setenv("PUBLIC_HOST", "relay.example.test")
	_ = lowMemWanted(512 << 20)
	if os.Getenv("TUNNEL_SECRET") == "" ||
		os.Getenv("PUBLIC_HOST") != "relay.example.test" {
		t.Fatal("paired token+hostname must be kept")
	}

	bootSettingsFixture(t, "")
	t.Setenv("TUNNEL_MODE", "off")
	t.Setenv("TUNNEL_SECRET", "parked-token")
	_ = lowMemWanted(512 << 20)
	if os.Getenv("TUNNEL_SECRET") == "" {
		t.Fatal("lone token under stock TUNNEL_MODE=off must not be cleared")
	}

	// Explicit off parks a lone fixed hostname too: not cleared,
	// and the fallback must not resurrect the tunnel.
	bootSettingsFixture(t, "")
	t.Setenv("TUNNEL_ENABLE", "0")
	t.Setenv("PUBLIC_HOST", "parked.example.test")
	_ = lowMemWanted(512 << 20)
	if os.Getenv("PUBLIC_HOST") != "parked.example.test" ||
		os.Getenv("TUNNEL_ENABLE") != "0" {
		t.Fatalf("parked hostname under TUNNEL_ENABLE=0 mishandled: "+
			"PUBLIC_HOST=%q TUNNEL_ENABLE=%q",
			os.Getenv("PUBLIC_HOST"), os.Getenv("TUNNEL_ENABLE"))
	}
}

// settings 主文件损坏时定档读 .bak（与 loadProfile 同口径），
// 不因主文件损坏退回 cgroup 自动档把控制台决定丢掉。
func TestBugfixDBootSettingsBackupFallback(t *testing.T) {
	dir := bootSettingsFixture(t, "")
	sealed, err := sealEnv([]byte("LOW_MEM=0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(dir, "driftline-settings.dat.bak"), sealed, 0o600,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(dir, "driftline-settings.dat"),
		[]byte("not-a-sealed-blob"), 0o600,
	); err != nil {
		t.Fatal(err)
	}
	if lowMemWanted(128 << 20) {
		t.Fatal("damaged main settings hid the backup LOW_MEM=0")
	}
}

// 明文 settings（操作员手写上传）同样认。
func TestBugfixDBootSettingsPlaintext(t *testing.T) {
	dir := bootSettingsFixture(t, "")
	if err := os.WriteFile(
		filepath.Join(dir, "driftline-settings.dat"),
		[]byte("LOW_MEM=1\n"), 0o600,
	); err != nil {
		t.Fatal(err)
	}
	if !lowMemWanted(512 << 20) {
		t.Fatal("plaintext settings LOW_MEM=1 ignored")
	}
}

// bot 旁路回归钉（P0-4 及 bug-hunt3 bot 族）：thin 兜底面必须
// 有交接状态守卫（taking 后停写、在途 POST 不假报 201、失败
// 重读盘上榜）、SIM_PLAYERS=0 尊重、损坏榜 .bak/.bad 恢复；
// retired 模板同样损坏恢复。源面断言防守卫被误删，行为面
// 由沙箱实测覆盖（见修复报告）。
func TestBugfixDBotTakeoverGuardsPresent(t *testing.T) {
	read := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	contains := func(path, body string, markers ...string) {
		for _, marker := range markers {
			if !strings.Contains(body, marker) {
				t.Errorf("%s missing bot guard %q", path, marker)
			}
		}
	}
	py := read("launcher/python/thin/app.py")
	contains("launcher/python/thin/app.py", py,
		"_engine_state", "SIM_PLAYERS", "503", ".bad-%d", ".bak",
		"_scores[:] = _load_scores()")
	js := read("launcher/node/thin/index.js")
	contains("launcher/node/thin/index.js", js,
		"engineState", "SIM_PLAYERS", "503", ".bad-", ".bak",
		"scores = loadScores()")
	contains("retired_python.go", read("retired_python.go"),
		".bad-%d", "STATE_PATH + \".bak\"")
	contains("retired_node.go", read("retired_node.go"),
		".bad-", "STATE_PATH + '.bak'")
}

// --- D-group handover: snapshot resurrection, fixed-domain
// publish gate, SIM_PLAYERS plaintext marker. ---

// A credential the boot replay deliberately cleared (unpaired
// tunnel token) must not resurrect from the exec-time environ
// views snapshotEnv merges; a later envSet cancels the clear.
func TestBugfixDSnapshotDoesNotResurrectCleared(t *testing.T) {
	t.Setenv("TUNNEL_SECRET", "unpaired-panel-token")
	if err := envUnset("TUNNEL_SECRET"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = envSet("TUNNEL_SECRET", "unpaired-panel-token") })
	app.mu.Lock()
	saved := app.envOverrides
	app.envOverrides = map[string]string{"TUNNEL_SECRET": "stale-copy"}
	app.mu.Unlock()
	defer func() {
		app.mu.Lock()
		app.envOverrides = saved
		app.mu.Unlock()
	}()
	snapshotEnv()
	app.mu.RLock()
	_, present := app.envOverrides["TUNNEL_SECRET"]
	app.mu.RUnlock()
	if present {
		t.Fatal("cleared TUNNEL_SECRET resurrected into the snapshot")
	}
	// Setting it again cancels the clear record.
	if err := envSet("TUNNEL_SECRET", "paired-token"); err != nil {
		t.Fatal(err)
	}
	app.mu.Lock()
	app.envOverrides = map[string]string{}
	app.mu.Unlock()
	snapshotEnv()
	app.mu.RLock()
	got := app.envOverrides["TUNNEL_SECRET"]
	app.mu.RUnlock()
	if got != "paired-token" {
		t.Fatalf("re-set TUNNEL_SECRET = %q, want captured", got)
	}
}

// A fixed hostname during LINK_FAIL=warming is not a live node:
// subscription, publishable set and tunnel entrances all withhold
// it until the connector confirms (LINK_FAIL cleared).
func TestBugfixDWarmingFixedDomainNotPublished(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	setReachEnv(s, "CHANNEL_MODE", "single")
	setReachEnv(s, "CHANNEL_PROTOCOL", "vless")
	setReachEnv(s, "LINK_FAIL", "warming")
	s.uuid = "11111111-2222-4333-8444-555555555555"
	s.mu.Lock()
	s.argoDomain = "fixed.example.com"
	s.tunnelUp = true
	s.argoInboundLive = true
	s.mu.Unlock()
	s.noteEngineBuilt(s.currentForm(), true, true, true)

	s.adoptRelayHost()
	s.mu.RLock()
	up := s.tunnelUp
	s.mu.RUnlock()
	if up {
		t.Fatal("adoptRelayHost marked warming tunnel up")
	}
	sub := s.refreshSubscription()
	if subHasWSNode(sub) {
		t.Fatal("warming fixed domain published as a live WS node")
	}
	if _, _, ws := s.reachPublishable(); ws {
		t.Fatal("reachPublishable claims WS during warming")
	}
	if s.tunnelLiveNow() {
		t.Fatal("tunnelLiveNow true during warming")
	}
	s.mu.RLock()
	errWord := s.tunnelErr
	s.mu.RUnlock()
	if errWord != "warming" {
		t.Fatalf("tunnelErr = %q, want warming", errWord)
	}

	// Connector confirms: the same domain publishes.
	setReachEnv(s, "LINK_FAIL", "")
	s.mu.Lock()
	s.tunnelUp = true
	s.mu.Unlock()
	sub = s.refreshSubscription()
	if !subHasWSNode(sub) {
		t.Fatal("confirmed tunnel did not publish its WS node")
	}
}

// Console SIM_PLAYERS saves (and settings load) write the
// plaintext marker the thin fallback reads; both thin launchers
// actually consult it.
func TestBugfixDSimPlayersMarker(t *testing.T) {
	s := adminTestState(t)
	setReachEnv(s, "SIM_PLAYERS", "0")
	s.syncSimPlayersMarker()
	marker := filepath.Join(s.baseDir, ".local", "state", "driftline-game.json")
	raw, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"sim_players": 0`) {
		t.Fatalf("marker = %s, want sim_players 0", raw)
	}

	// Console save path writes it too.
	setReachEnv(s, "SIM_PLAYERS", "1")
	s.syncSimPlayersMarker()
	if _, err := s.adminSave("", url.Values{"SIM_PLAYERS": {"0"}}); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"sim_players": 0`) {
		t.Fatalf("marker after console save = %s, want sim_players 0", raw)
	}

	// Settings load syncs it before any save (restart fallback).
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	fresh := &runtimeState{baseDir: s.baseDir, envOverrides: map[string]string{}}
	fresh.loadProfileAndEnvFile("")
	raw, err = os.ReadFile(marker)
	if err != nil {
		t.Fatalf("marker not synced on settings load: %v", err)
	}
	if !strings.Contains(string(raw), `"sim_players": 0`) {
		t.Fatalf("marker after load = %s, want sim_players 0", raw)
	}

	for _, path := range []string{
		"launcher/python/thin/app.py",
		"launcher/node/thin/index.js",
	} {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(src), "driftline-game.json") ||
			!strings.Contains(string(src), "sim_players") {
			t.Fatalf("%s does not read the sim marker", path)
		}
	}
}
