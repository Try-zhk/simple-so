package main

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func adminTestState(t *testing.T) *runtimeState {
	t.Helper()
	adminFailDelay = func(int) {}
	adminState.dropAllSessions()
	adminState.mu.Lock()
	adminState.failures = make(map[string]*adminFailure)
	adminState.mu.Unlock()
	dir := tempDirRetry(t)
	return &runtimeState{
		port: 10385, baseDir: dir,
		runtimeDir:   filepath.Join(dir, ".local", "state"),
		envOverrides: make(map[string]string),
	}
}

func adminCookieFrom(t *testing.T, resp string) string {
	t.Helper()
	m := regexp.MustCompile(`driftline_admin=([0-9a-f]+)`).FindStringSubmatch(resp)
	if m == nil {
		t.Fatalf("no session cookie in %q", resp)
	}
	return "driftline_admin=" + m[1]
}

func adminCSRF(t *testing.T, resp string) string {
	t.Helper()
	m := regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`).FindStringSubmatch(resp)
	if m == nil {
		t.Fatalf("no csrf in %q", resp)
	}
	return m[1]
}

// loginAndChange drives default-password login (no forced change:
// settings are reachable at once) + a voluntary change, and returns
// a session cookie for the given door.
func loginAndChange(t *testing.T, s *runtimeState, base string) string {
	t.Helper()
	resp := driftRespond(t, s, "POST", base+"/login", "192.0.2.40:1", nil,
		"password="+url.QueryEscape(adminDefaultPassword))
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("default login = %q", statusLine(resp))
	}
	cookie := adminCookieFrom(t, resp)
	// No forced change: settings load immediately on the default
	// password, with only a voluntary change form offered.
	resp = driftRespond(t, s, "GET", base, "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	if strings.Contains(resp, "首次登录请先修改默认口令") {
		t.Fatalf("forced-change gate still present: %q", respBody(resp))
	}
	if base == "/admin" {
		// Ordinary door must not offer password change (takeover).
		if strings.Contains(resp, "/password") {
			t.Fatalf("ordinary door offers password change: %q", respBody(resp))
		}
		return cookie
	}
	if !strings.Contains(resp, "可自愿修改") || !strings.Contains(resp, "/password") {
		t.Fatalf("voluntary change form missing: %q", respBody(resp))
	}
	csrf := adminCSRF(t, resp)
	resp = driftRespond(t, s, "POST", base+"/password", "192.0.2.40:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&current_password="+url.QueryEscape(adminDefaultPassword)+
			"&new_password="+url.QueryEscape("correct horse battery"))
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("password change = %q %q", statusLine(resp), respBody(resp))
	}
	return adminCookieFrom(t, resp)
}

func TestAdminDualDoorsAndSave(t *testing.T) {
	s := adminTestState(t)
	secret := s.adminSecretPath()
	if secret == "" || secret == "/admin" {
		t.Fatalf("secret path = %q", secret)
	}
	cookie := loginAndChange(t, s, "/admin")

	// Ordinary door: game settings only, no node variables.
	resp := driftRespond(t, s, "GET", "/admin", "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	for _, want := range []string{"机器人陪练", "UDP 游戏回包"} {
		if !strings.Contains(resp, want) {
			t.Errorf("/admin missing %q", want)
		}
	}
	for _, banned := range []string{"TUNNEL_ENABLE", "TUNNEL_SECRET", "隧道接入"} {
		if strings.Contains(resp, banned) {
			t.Errorf("/admin leaks node field %q", banned)
		}
	}
	// Save a game setting: hot through envOverrides + sealed file.
	csrf := adminCSRF(t, resp)
	resp = driftRespond(t, s, "POST", "/admin/save", "192.0.2.40:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&SIM_PLAYERS=0&SIM_LEVEL=lively&UDP_GAME=0")
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("game save = %q", statusLine(resp))
	}
	if s.getEnv("SIM_PLAYERS", "") != "0" || s.getEnv("SIM_LEVEL", "") != "lively" {
		t.Fatalf("game settings not live: %q %q",
			s.getEnv("SIM_PLAYERS", ""), s.getEnv("SIM_LEVEL", ""))
	}
	raw, err := os.ReadFile(filepath.Join(s.baseDir, "driftline-settings.dat"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "SIM_LEVEL") {
		t.Fatal("settings file not sealed")
	}
	if plain, ok := unsealEnv(raw); !ok || !strings.Contains(string(plain), "SIM_LEVEL=lively") {
		t.Fatalf("sealed settings round-trip failed ok=%v", ok)
	}

	// Operator door needs its own login scope: the /admin session
	// (scope admin) must not open it. Unauthenticated, the door
	// answers as the game's ordinary 404 page; only the heading
	// links (quietly) to the login form.
	resp = driftRespond(t, s, "GET", secret, "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	if !strings.Contains(statusLine(resp), " 404 ") {
		t.Fatalf("secret door unauthenticated = %q, want 404", statusLine(resp))
	}
	for _, want := range []string{"404 — page not found", "Back to Driftline",
		`href="` + secret + `/login"`} {
		if !strings.Contains(resp, want) {
			t.Errorf("secret door 404 missing %q", want)
		}
	}
	for _, banned := range []string{"管理员口令", "隧道接入", "Driftline 服务器后台"} {
		if strings.Contains(resp, banned) {
			t.Errorf("secret door 404 leaks %q", banned)
		}
	}
	// No 404 differential: a same-length unknown path gets the
	// identical answer modulo the path the requester sent.
	unknown := "/" + strings.Repeat("x", len(secret)-1)
	uresp := driftRespond(t, s, "GET", unknown, "192.0.2.40:1", nil, "")
	if got, want := respBody(uresp),
		strings.ReplaceAll(respBody(resp), secret, unknown); got != want {
		t.Errorf("404 differential:\nunknown %q\nsecret  %q", got, want)
	}
	// The heading link lands on the login form.
	resp = driftRespond(t, s, "GET", secret+"/login", "192.0.2.40:1", nil, "")
	if !strings.Contains(resp, "管理员登录") || !strings.Contains(resp, `action="`+secret+`/login"`) {
		t.Fatalf("secret login page = %q", respBody(resp))
	}
	resp = driftRespond(t, s, "POST", secret+"/login", "192.0.2.40:1", nil,
		"password="+url.QueryEscape(adminDefaultPassword))
	cookie = adminCookieFrom(t, resp)
	resp = driftRespond(t, s, "GET", secret, "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	for _, want := range []string{"隧道接入", "隧道令牌", "小规格模式"} {
		if !strings.Contains(resp, want) {
			t.Errorf("secret door missing %q", want)
		}
	}
	// Save floats: fixed-position button, reachable without
	// scrolling to the bottom of the long settings list.
	if !strings.Contains(resp, "保存 / 重启") || !strings.Contains(resp, "刷新状态") ||
		!strings.Contains(resp, ".savebar{position:fixed") {
		t.Fatal("floating save bar missing")
	}
	// Relay toggle on: want-file for the launcher + core state flip.
	csrf = adminCSRF(t, resp)
	resp = driftRespond(t, s, "POST", secret+"/save", "192.0.2.40:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&TUNNEL_ENABLE=1&TUNNEL_SECRET="+url.QueryEscape("tok-secret-value")+"&PUBLIC_HOST=tunnel.example.com")
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("relay save = %q %q", statusLine(resp), respBody(resp))
	}
	want, err := os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if err != nil || !strings.HasPrefix(string(want), "restart ") {
		// Toggle on with a fresh credential restarts the connector
		// in place so the new token takes effect at once.
		t.Fatalf("relay want = %q err=%v", want, err)
	}
	if s.disableArgo {
		t.Fatal("core still has relay disabled after toggle on")
	}
	// Operator door shows the node subscription (base64) with a copy
	// button and variable names; ordinary door shows neither.
	// The relay save kicked an async subscription refresh that may
	// land after this fake value is planted. Hold subRefreshMu
	// across plant+render so the refresh cannot interleave --
	// deterministic, no replant loop. The page render itself never
	// refreshes synchronously (cached value only).
	s.subRefreshMu.Lock()
	s.mu.Lock()
	s.cachedSub = "bm9kZS1zdWItYjY0"
	s.mu.Unlock()
	resp = driftRespond(t, s, "GET", secret, "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	s.subRefreshMu.Unlock()
	for _, want := range []string{`type="hidden" id="node-sub" value="bm9kZS1zdWItYjY0"`, "复制节点", "复制订阅", "TUNNEL_ENABLE", "ACCESS_TOKEN"} {
		if !strings.Contains(resp, want) {
			t.Errorf("secret door missing %q", want)
		}
	}
	respAdmin := driftRespond(t, s, "GET", "/admin", "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	for _, banned := range []string{"bm9kZS1zdWItYjY0", "节点订阅", "ACCESS_TOKEN"} {
		if strings.Contains(respAdmin, banned) {
			t.Errorf("/admin leaks %q", banned)
		}
	}
	// Sensitive value shown on operator door.
	resp = driftRespond(t, s, "GET", secret, "192.0.2.40:1",
		map[string]string{"Cookie": cookie}, "")
	if !strings.Contains(resp, "tok-secret-value") {
		t.Fatal("secret value not shown on operator door")
	}
	// Toggle off: want-file off, core disabled.
	csrf = adminCSRF(t, resp)
	driftRespond(t, s, "POST", secret+"/save", "192.0.2.40:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&TUNNEL_ENABLE=0")
	want, _ = os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if !strings.HasPrefix(string(want), "off ") || !s.disableArgo {
		t.Fatalf("relay off: want=%q disableArgo=%v", want, s.disableArgo)
	}
}

func TestAdminCSRFAndLockout(t *testing.T) {
	s := adminTestState(t)
	cookie := loginAndChange(t, s, "/admin")
	resp := driftRespond(t, s, "POST", "/admin/save", "192.0.2.41:1",
		map[string]string{"Cookie": cookie}, "SIM_PLAYERS=0")
	if !strings.Contains(statusLine(resp), " 403 ") {
		t.Fatalf("save without csrf = %q, want 403", statusLine(resp))
	}
	// Operator door locks after 5 failures (stricter than /admin's 10).
	secret := s.adminSecretPath()
	for i := 0; i < 5; i++ {
		driftRespond(t, s, "POST", secret+"/login", "192.0.2.42:1", nil, "password=wrong")
	}
	resp = driftRespond(t, s, "POST", secret+"/login", "192.0.2.42:1", nil,
		"password="+url.QueryEscape("correct horse battery"))
	if !strings.Contains(statusLine(resp), " 429 ") {
		t.Fatalf("locked secret login = %q, want 429", statusLine(resp))
	}
}

func TestAdminEnvManagedWins(t *testing.T) {
	s := adminTestState(t)
	t.Setenv("SIM_LEVEL", "quiet")
	cookie := loginAndChange(t, s, "/admin")
	resp := driftRespond(t, s, "GET", "/admin", "192.0.2.43:1",
		map[string]string{"Cookie": cookie}, "")
	if !strings.Contains(resp, "已在面板环境变量里设置") {
		t.Fatal("env-managed note missing")
	}
	csrf := adminCSRF(t, resp)
	driftRespond(t, s, "POST", "/admin/save", "192.0.2.43:1",
		map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&SIM_LEVEL=lively&SIM_PLAYERS=1")
	if got := s.envOverrides["SIM_LEVEL"]; got != "" {
		t.Fatalf("env-managed field written to settings: %q", got)
	}
	if s.getEnv("SIM_LEVEL", "") != "quiet" {
		t.Fatal("environment no longer wins")
	}
}

func TestAdminTempRelayHostPlaceholder(t *testing.T) {
	s := adminTestState(t)
	temp := "calm-river-1234.trycloudflare.com"
	t.Setenv("PUBLIC_HOST", temp) // runtime-published quick hostname
	s.argoDomain = temp
	s.tunnelHost = temp
	s.tunnelMode = "quick"
	form := s.adminSettingsForm("secret", "/x", "csrf")
	want := `name="PUBLIC_HOST" value="" placeholder="临时隧道：` + temp + `（填固定域名保存即更新）">`
	if !strings.Contains(form, want) {
		t.Fatalf("temp host not shown as empty-value placeholder; want %q in form", want)
	}
	if strings.Contains(form, `value="`+temp+`"`) {
		t.Fatal("temp host leaked into field value")
	}
	// A configured fixed hostname stays the value, no temp hint.
	s.mu.Lock()
	s.envOverrides["RELAY_CONSOLE"] = "1"
	s.envOverrides["PUBLIC_HOST"] = "relay.example.com"
	s.mu.Unlock()
	form = s.adminSettingsForm("secret", "/x", "csrf")
	if !strings.Contains(form, `name="PUBLIC_HOST" value="relay.example.com">`) {
		t.Fatal("fixed host not shown as value")
	}
	if strings.Contains(form, "临时隧道：") {
		t.Fatal("temp placeholder shown over fixed host")
	}
}

// Filling a fixed token+hostname while the temporary tunnel is
// running (runtime hostname in the environ, old token in the panel
// environment) must switch in place: fields editable, save writes
// a restart want, console values win over the environment, and
// clearing both returns to the temporary tunnel the same way.
func TestAdminRelayDirectUpdate(t *testing.T) {
	s := adminTestState(t)
	t.Setenv("PUBLIC_HOST", "abc-def.trycloudflare.com")
	t.Setenv("TUNNEL_SECRET", "panel-old-token")
	t.Setenv("ARGO_AUTH", "panel-old-token")
	form := s.adminSettingsForm("secret", "/x", "csrf")
	if strings.Contains(form, `name="PUBLIC_HOST" value="abc-def.trycloudflare.com"`) {
		t.Fatal("temporary hostname shown as configured value")
	}
	if strings.Contains(form, `name="TUNNEL_SECRET" value="panel-old-token" placeholder="未设置，留空不改" autocomplete="off" disabled`) {
		t.Fatal("token field locked by panel environment")
	}
	_, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"1"},
		"TUNNEL_SECRET": {"fixed-new-token"},
		"PUBLIC_HOST":   {"relay.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if !strings.HasPrefix(string(want), "restart ") {
		t.Fatalf("direct update want = %q, want restart", want)
	}
	if got := s.getEnv("TUNNEL_SECRET", ""); got != "fixed-new-token" {
		t.Fatalf("console token does not win: %q", got)
	}
	if got := s.relayHost(); got != "relay.example.com" {
		t.Fatalf("relay host = %q", got)
	}
	if os.Getenv("TUNNEL_SECRET") != "fixed-new-token" ||
		os.Getenv("PUBLIC_HOST") != "relay.example.com" ||
		os.Getenv("ARGO_AUTH") != "" {
		t.Fatal("live environ not updated for connector restart")
	}
	// Unchanged re-save must not touch the connector at all:
	// relay.want keeps its previous generation (change-set save).
	before := string(want)
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"1"},
		"TUNNEL_SECRET": {"fixed-new-token"},
		"PUBLIC_HOST":   {"relay.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	want, _ = os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if string(want) != before {
		t.Fatalf("unchanged save rewrote relay.want: %q -> %q", before, want)
	}
	// Clearing both returns to the temporary tunnel, still winning
	// over the panel environment.
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"1"},
		"TUNNEL_SECRET": {""},
		"PUBLIC_HOST":   {""},
	}); err != nil {
		t.Fatal(err)
	}
	want, _ = os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if !strings.HasPrefix(string(want), "restart ") {
		t.Fatalf("clear want = %q, want restart", want)
	}
	if got := s.getEnv("TUNNEL_SECRET", ""); got != "" {
		t.Fatalf("cleared token resurrected from panel env: %q", got)
	}
	if os.Getenv("TUNNEL_SECRET") != "" || os.Getenv("PUBLIC_HOST") != "" {
		t.Fatal("live environ not cleared")
	}
}

func TestAdminCommonVariableFields(t *testing.T) {
	secret := map[string]adminField{}
	for _, f := range adminFields("secret") {
		secret[f.key] = f
	}
	for _, key := range []string{"API_PATH", "API_PATH_SEED", "EDGE_HOST", "EDGE_PORT",
		"TLS_PORT", "UDP_PORT", "UDP_BRUTAL", "UDP_UP_MBPS", "UDP_DOWN_MBPS",
		"UDP_LAX", "UDP_MASK", "UDP_MASK_KEY", "CONN_LIMIT", "DNS_FINAL",
		"AS_TAG", "NOTIFY_API", "UUID", "DEBUG_LOG"} {
		f, ok := secret[key]
		if !ok {
			t.Fatalf("secret console missing common variable %s", key)
		}
		if f.note == "" {
			t.Fatalf("field %s has no operator note", key)
		}
	}
	if secret["UDP_LAX"].restart || secret["AS_TAG"].restart {
		t.Fatal("UDP_LAX/AS_TAG must be hot-applied via subscription refresh")
	}
	if !secret["UUID"].restart || !secret["API_PATH"].restart {
		t.Fatal("UUID/API_PATH must be marked restart-required")
	}
	ordinary := map[string]bool{}
	for _, f := range adminFields("game") {
		ordinary[f.key] = true
	}
	if !ordinary["SIM_MAX"] || !ordinary["SIM_TZ"] {
		t.Fatal("game console missing SIM_MAX/SIM_TZ")
	}
	s := adminTestState(t)
	if _, err := s.adminSave("secret", url.Values{"EDGE_PORT": {"99999"}}); err == nil {
		t.Fatal("out-of-range EDGE_PORT accepted")
	}
	if _, err := s.adminSave("secret", url.Values{"UUID": {"not-a-uuid"}}); err == nil {
		t.Fatal("invalid UUID accepted")
	}
	if _, err := s.adminSave("secret", url.Values{"API_PATH": {"a b"}}); err == nil {
		t.Fatal("invalid API_PATH accepted")
	}
}
