package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testUUID  = "11111111-2222-4333-8444-555555555555"
	testToken = "0123456789abcdef0123456789abcdef"
	testHost  = "alpha-beta-gamma.trycloudflare.com"
)

func testEngine() *engine {
	return &engine{
		st: &state{
			UUID: testUUID, PublicKey: "pubkey", ShortID: "abcd1234",
			SubToken: testToken,
		},
		port: 8443, sni: "www.microsoft.com", nodeHost: "203.0.113.7",
		originPort: 18080, vmessPort: 18081,
		health: "ok", startedAt: time.Now(), quit: make(chan struct{}),
		tunnelHost: testHost, tunnelUp: true,
	}
}

func TestRedact(t *testing.T) {
	in := "node: vless://" + testUUID + "@203.0.113.7:8443?pbk=SECRET&sid=abcd " +
		"hysteria2://" + testUUID + "@x " +
		"https://" + testHost + "/zhkarc/" + testToken + " bare /zhkarc end k=abc123"
	out := redact(in)
	for _, bad := range []string{testUUID, "SECRET", testHost, testToken, "abc123", "zhkarc", ".trycloudflare.com", "vless", "hysteria"} {
		if strings.Contains(out, bad) {
			t.Fatalf("redact leaked %q in %q", bad, out)
		}
	}
}

func TestBareSubscriptionPath(t *testing.T) {
	e := testEngine()
	h := e.handler()
	get := func(path string, hdr map[string]string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:12345" // local caller (healthz gate)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Bare path serves the subscription directly (5 nodes, tunnel
	// up); the legacy token form serves the identical body.
	code, body := get("/zhkarc", nil)
	if code != 200 {
		t.Fatalf("bare path -> %d", code)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body))
	if err != nil || strings.Count(string(raw), "://") != 5 {
		t.Fatalf("subscription body not 5 nodes: %v %q", err, raw)
	}
	if code, legacy := get("/zhkarc/"+testToken, nil); code != 200 || legacy != body {
		t.Fatalf("legacy token path -> %d, body differs from bare path", code)
	}

	// Everything else is a byte-identical 404: trailing slash,
	// wrong token, old /sub forms, unknown paths, healthz via Argo.
	_, want404 := get("/definitely-not-here", nil)
	for _, path := range []string{
		"/zhkarc/", "/zhkarc/wrong-token-wrong-token",
		"/zhkarc/" + testToken + "/extra",
		"/sub", "/sub?k=" + testToken, "/admin", "/nodes",
		"/index.html", "/ws",
	} {
		code, body := get(path, nil)
		if code != 404 || body != want404 {
			t.Fatalf("%s -> %d %q, want identical 404 %q", path, code, body, want404)
		}
	}
	for _, hdr := range []map[string]string{nil, {"Cf-Ray": "x"}, {"Cf-Connecting-Ip": "203.0.113.9"}} {
		if code, body := get("/healthz", hdr); code != 404 || body != want404 {
			t.Fatalf("healthz on main port hdr=%v -> %d %q, want identical 404", hdr, code, body)
		}
	}
	// Disguise homepage at exact root: plain page, no secrets,
	// no hidden-path or node-shaped strings.
	code, body = get("/", nil)
	if code != 200 || !strings.Contains(body, "<title>") {
		t.Fatalf("homepage -> %d %q", code, body)
	}
	for _, bad := range []string{testUUID, testHost, testToken, "zhkarc", "zhkare", "vless", "vmess", "hysteria", "trycloudflare", "subscription"} {
		if strings.Contains(strings.ToLower(body), bad) {
			t.Fatalf("homepage leaked %q", bad)
		}
	}
	// Non-GET on root and on the bare path joins the unified 404.
	for _, path := range []string{"/", "/zhkarc"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 404 || rec.Body.String() != want404 {
			t.Fatalf("POST %s -> %d %q, want identical 404", path, rec.Code, rec.Body.String())
		}
	}
	// Local healthz (watchdog, origin port) still works, no secrets.
	{
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		rec := httptest.NewRecorder()
		e.originHandler().ServeHTTP(rec, req)
		code, body = rec.Code, rec.Body.String()
	}
	if code != 200 || strings.Contains(body, testHost) || strings.Contains(body, testUUID) {
		t.Fatalf("local healthz -> %d %q", code, body)
	}
	var hz map[string]any
	if err := json.Unmarshal([]byte(body), &hz); err != nil || len(hz) != 2 ||
		hz["ok"] != true || hz["uptime_s"] == nil {
		t.Fatalf("healthz must carry only ok/uptime_s: %s", body)
	}
}

func TestStatusDesensitized(t *testing.T) {
	e := testEngine()
	e.tunnelErr = "dial https://" + testHost + " uuid " + testUUID
	gMu.Lock()
	g = e
	gMu.Unlock()
	defer func() {
		gMu.Lock()
		g = nil
		gMu.Unlock()
	}()
	raw := statusJSON()
	for _, bad := range []string{testUUID, testHost, testToken, "vless://", "vmess://", "hysteria2://", "zhkarc", "pubkey", "abcd1234"} {
		if strings.Contains(raw, bad) {
			t.Fatalf("Status leaked %q: %s", bad, raw)
		}
	}
	for _, want := range []string{`"count":5`, `"remote_up":true`, `"owner_file":"notes-`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("Status missing %s: %s", want, raw)
		}
	}
}

func TestPublishNodesOwnerFileOnly(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e := testEngine()
	logMu.Lock()
	logRing = nil
	logMu.Unlock()
	e.publishNodes()
	path := variantPath(t, dir, "notes", "dat")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("nodes file: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("nodes file perm %o, want 600", fi.Mode().Perm())
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), testHost) || strings.Contains(string(raw), "zhkarc") {
		t.Fatalf("owner file must be encoded, found plaintext: %q", raw)
	}
	plain, err := decodeBlob(raw)
	// Subscription URL must point at the direct front door, never
	// the tunnel hostname (tunnel origin is the VMess inbound;
	// the subscription path does not exist there).
	if err != nil || !strings.Contains(string(plain), "http://203.0.113.7:8443/zhkarc\n") {
		t.Fatalf("decoded owner file missing direct subscription URL: %v %q", err, plain)
	}
	if !strings.Contains(string(plain), "console (tunnel): https://"+testHost+consoleBase) {
		t.Fatalf("owner file missing tunnel console URL")
	}
	if !strings.Contains(string(plain), "console (direct): http://203.0.113.7:8443"+consoleBase) {
		t.Fatalf("owner file missing direct console URL")
	}
	if strings.Contains(string(plain), "password") || strings.Contains(string(plain), adminDefaultPassword) {
		t.Fatalf("owner file must not carry any password")
	}
	for _, line := range logTail(10) {
		for _, bad := range []string{testUUID, testHost, testToken, "vless://", "zhkarc"} {
			if strings.Contains(line, bad) {
				t.Fatalf("log leaked %q: %s", bad, line)
			}
		}
	}
}

func TestSubTokenWeakEnvIgnored(t *testing.T) {
	e := testEngine()
	t.Setenv("SUB_TOKEN", "short")
	if e.subToken() != testToken {
		t.Fatalf("weak SUB_TOKEN env must be ignored")
	}
	t.Setenv("SUB_TOKEN", "pinned-token-0123456789abcdef")
	if e.subToken() != "pinned-token-0123456789abcdef" {
		t.Fatalf("valid SUB_TOKEN env must pin the segment")
	}
}

// --- tunnel layer (official cloudflared embedded) ---

func TestTunnelArgs(t *testing.T) {
	e := testEngine() // vmessPort 18081
	quick := strings.Join(e.tunnelArgs(false, "", "", false), " ")
	wantQuick := "cloudflared tunnel --edge-ip-version auto --no-autoupdate " +
		"--protocol http2 --loglevel info --url http://127.0.0.1:18081"
	if quick != wantQuick {
		t.Fatalf("quick args = %q, want %q", quick, wantQuick)
	}
	// Fixed token form carries no --url: origin ingress is the
	// dashboard's job (sbx-native template).
	fixed := strings.Join(e.tunnelArgs(true, "tok123", "", false), " ")
	wantFixed := "cloudflared tunnel --edge-ip-version auto --no-autoupdate " +
		"--protocol http2 run --token tok123"
	if fixed != wantFixed {
		t.Fatalf("fixed args = %q, want %q", fixed, wantFixed)
	}
	jsonForm := strings.Join(e.tunnelArgs(true, "", "/tmp/x/tunnel.yml", true), " ")
	wantJSON := "cloudflared tunnel --edge-ip-version auto --config /tmp/x/tunnel.yml run"
	if jsonForm != wantJSON {
		t.Fatalf("json args = %q, want %q", jsonForm, wantJSON)
	}
}

func TestJSONTunnelConfig(t *testing.T) {
	e := testEngine()
	cred := `{"AccountTag":"acct","TunnelSecret":"c2VjcmV0","TunnelID":"11111111-2222-4333-8444-555555555555"}`
	cfg, cleanup, err := e.writeJSONTunnelConfig(cred, "fixed.example.com")
	if err != nil {
		t.Fatalf("writeJSONTunnelConfig: %v", err)
	}
	defer cleanup()
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"protocol: http2", "hostname: fixed.example.com",
		"service: http://127.0.0.1:18081", "tunnel: 11111111-2222-4333-8444-555555555555"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("tunnel.yml missing %q:\n%s", want, raw)
		}
	}
	if _, _, err := e.writeJSONTunnelConfig(`{"TunnelSecret":"x"}`, "fixed.example.com"); err == nil {
		t.Fatal("incomplete JSON credentials must be rejected")
	}
}

// Tunnel nodes: three protocols share one tunnel, field by field.
// Early data is off by default (path /ws, inbound transport has
// neither max_early_data nor the header name); EARLY_DATA=1 turns
// both sides on together, never one side alone.
func TestTunnelNodeFields(t *testing.T) {
	e := testEngine() // tunnel up, host = testHost
	decode := func(link string) map[string]any {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(link, "vmess://"))
		if err != nil {
			t.Fatalf("decode vmess link: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal vmess link: %v", err)
		}
		return m
	}
	links := e.nodes()
	if len(links) != 5 {
		t.Fatalf("nodes = %d, want 5 (2 direct + 3 tunnel)", len(links))
	}
	pref := decode(links[2])
	for name, m := range map[string]map[string]any{"vmess": pref} {
		for k, want := range map[string]any{
			"v": "2", "port": "443", "id": testUUID, "aid": "0",
			"scy": "auto", "net": "ws", "type": "none",
			"host": testHost, "sni": testHost, "tls": "tls",
			"path": "/ws", "alpn": "http/1.1", "fp": "firefox",
		} {
			if m[k] != want {
				t.Fatalf("%s node field %s = %v, want %v (full: %v)", name, k, m[k], want, m)
			}
		}
	}
	if pref["ps"] != "Argo-VMess" || pref["add"] == testHost || pref["add"] == "" {
		t.Fatalf("vmess node ps/add wrong: %v", pref)
	}
	if !strings.HasPrefix(links[3], "vless://") || !strings.Contains(links[3], "path=%2Fvless-ws") || strings.Contains(links[3], "flow=") {
		t.Fatalf("vless-ws link wrong: %s", links[3])
	}
	if !strings.HasPrefix(links[4], "trojan://") || !strings.Contains(links[4], "path=%2Ftrojan-ws") {
		t.Fatalf("trojan-ws link wrong: %s", links[4])
	}
	// Default off: inbound transport carries no early-data keys.
	tr := vmessTransport(e.earlyData, "/ws")
	if _, ok := tr["max_early_data"]; ok {
		t.Fatalf("default transport must not set max_early_data: %v", tr)
	}
	if _, ok := tr["early_data_header_name"]; ok {
		t.Fatalf("default transport must not set early_data_header_name: %v", tr)
	}
	// Opt-in: both sides switch together from the one field.
	e.earlyData = true
	if got := decode(e.nodes()[2])["path"]; got != "/ws?ed=2560" {
		t.Fatalf("EARLY_DATA=1 node path = %v, want /ws?ed=2560", got)
	}
	tr = vmessTransport(e.earlyData, "/ws")
	if tr["max_early_data"] != earlyDataMax || tr["early_data_header_name"] != "Sec-WebSocket-Protocol" {
		t.Fatalf("EARLY_DATA=1 transport not paired: %v", tr)
	}
}

// Leftover TUNNEL_* variables must not reach upstream flag
// parsing, and must come back afterwards for the next round.
// Double-filled but unusable credentials must never publish the
// configured fixed host: publication follows the live connector
// only. Fixed round unregistered -> 2 nodes; degraded quick round
// registered -> tunnel nodes carry the quick host, not the fixed.
func TestPublishOnlyLiveHost(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e := testEngine()
	e.tunnelUp = false
	e.tunnelHost = ""
	e.tunnelDomain = "fixed.example.com" // configured, never registered
	if n := len(e.nodes()); n != 2 {
		t.Fatalf("unregistered fixed host published: nodes=%d, want 2", n)
	}
	// Next supervisor round degrades to quick: domain reset, then
	// banner + registration for the quick host.
	e.tunnelDomain = ""
	e.handleTunnelLogLine("INF |  https://" + testHost + "  |")
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0 location=SIN protocol=http2")
	links := e.nodes()
	if len(links) != 5 {
		t.Fatalf("nodes after quick registration = %d, want 5", len(links))
	}
	for _, link := range links[2:] {
		raw := link
		if strings.HasPrefix(link, "vmess://") {
			dec, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(link, "vmess://"))
			if err != nil {
				t.Fatal(err)
			}
			raw = string(dec)
		}
		if strings.Contains(raw, "fixed.example.com") {
			t.Fatalf("dead fixed host leaked into published node: %s", raw)
		}
		if !strings.Contains(raw, testHost) {
			t.Fatalf("published node must carry live quick host: %s", raw)
		}
	}
	// REALITY node keeps sid/pbk (regression lock, P1-4).
	if !strings.Contains(links[0], "sid=abcd1234") || !strings.Contains(links[0], "pbk=pubkey") {
		t.Fatalf("reality node missing sid/pbk: %s", links[0])
	}
}

func TestIsolateTunnelEnv(t *testing.T) {
	t.Setenv("TUNNEL_HOSTNAME", "leftover.example.com")
	t.Setenv("TUNNEL_TOKEN", "tok123")
	t.Setenv("KEEP_ME", "yes")
	restore := isolateTunnelEnv()
	if os.Getenv("TUNNEL_HOSTNAME") != "" || os.Getenv("TUNNEL_TOKEN") != "" {
		t.Fatal("TUNNEL_* must be unset during isolation")
	}
	if os.Getenv("KEEP_ME") != "yes" {
		t.Fatal("non-TUNNEL_ variables must survive isolation")
	}
	restore()
	if os.Getenv("TUNNEL_HOSTNAME") != "leftover.example.com" || os.Getenv("TUNNEL_TOKEN") != "tok123" {
		t.Fatal("TUNNEL_* must be restored after isolation")
	}
}

func TestClearingTunnelConfig(t *testing.T) {
	path, cleanup, err := writeClearingTunnelConfig()
	if err != nil {
		t.Fatalf("writeClearingTunnelConfig: %v", err)
	}
	defer cleanup()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`tunnel: ""`, `credentials-file: ""`, "ingress: []", "protocol: http2"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("clearing config missing %q:\n%s", want, raw)
		}
	}
	// Clearing config rides along on quick/token args without
	// changing their shape otherwise.
	e := testEngine()
	quick := strings.Join(e.tunnelArgs(false, "", path, false), " ")
	if !strings.Contains(quick, "--config "+path) || !strings.Contains(quick, "--url http://127.0.0.1:18081") {
		t.Fatalf("quick args with clearing config wrong: %q", quick)
	}
	fixed := strings.Join(e.tunnelArgs(true, "tok123", path, false), " ")
	if !strings.Contains(fixed, "--config "+path) || !strings.HasSuffix(fixed, "run --token tok123") {
		t.Fatalf("fixed args with clearing config wrong: %q", fixed)
	}
}

func TestTunnelLogLineUpDown(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e := testEngine()
	e.tunnelUp = false
	e.tunnelHost = ""
	e.tunnelDomain = ""

	// Quick hostname banner: captured but NOT published yet.
	e.handleTunnelLogLine("INF |  https://" + testHost + "  |")
	if e.tunnelDomain != testHost || e.tunnelHost != "" || e.tunnelUp {
		t.Fatalf("banner state wrong: domain=%q host=%q up=%v", e.tunnelDomain, e.tunnelHost, e.tunnelUp)
	}
	if n := len(e.nodes()); n != 2 {
		t.Fatalf("nodes before registration = %d, want 2", n)
	}
	// Registration confirmed: up, host published, third node live.
	if !e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0 location=SIN protocol=http2") {
		t.Fatal("registered line must report registered=true")
	}
	if !e.tunnelUp || e.tunnelHost != testHost {
		t.Fatalf("registered state wrong: up=%v host=%q", e.tunnelUp, e.tunnelHost)
	}
	if n := len(e.nodes()); n != 5 {
		t.Fatalf("nodes after registration = %d, want 5", n)
	}
	// Drop: down again, third node no longer advertised.
	e.handleTunnelLogLine("ERR Connection terminated error=\"connection closed\"")
	if e.tunnelUp {
		t.Fatal("tunnelUp must clear on connection terminated")
	}
	if n := len(e.nodes()); n != 2 {
		t.Fatalf("nodes after drop = %d, want 2", n)
	}
	// 429 surfaces in tunnelErr for the supervisor long-backoff.
	e.handleTunnelLogLine("ERR Failed to request quick Tunnel error=\"429 Too Many Requests\"")
	if !strings.Contains(e.tunnelErr, "429") {
		t.Fatalf("429 cause not recorded: %q", e.tunnelErr)
	}
	// Log ring must stay secret-free through all of it.
	for _, line := range logTail(30) {
		if strings.Contains(line, testHost) || strings.Contains(line, testUUID) {
			t.Fatalf("log leaked secret: %s", line)
		}
	}
}

func TestLogsAndStatusNoProtocolWords(t *testing.T) {
	in := "REALITY HY2 VLESS VMess Argo Cloudflare cloudflared tunnel sing-box simple-so hysteria2 trycloudflare connector dashboard registered registration quick edge"
	out := strings.ToLower(redact(in))
	for _, bad := range []string{"reality", "hy2", "vless", "vmess", "argo", "cloudflare", "tunnel", "sing-box", "simple-so", "hysteria", "connector", "dashboard", "registered", "registration", "quick", "edge"} {
		if strings.Contains(out, bad) {
			t.Fatalf("redact leaked protocol word %q in %q", bad, out)
		}
	}
	e := testEngine()
	e.tunnelErr = "tunnel failed permanently: cloudflare 429"
	gMu.Lock()
	g = e
	gMu.Unlock()
	defer func() { gMu.Lock(); g = nil; gMu.Unlock() }()
	raw := strings.ToLower(statusJSON())
	for _, bad := range []string{"tunnel", "cloudflare", "vless", "vmess", "reality", "node_count"} {
		if strings.Contains(raw, bad) {
			t.Fatalf("Status leaked %q: %s", bad, raw)
		}
	}
	if !strings.Contains(raw, "429") {
		t.Fatalf("Status must keep error code for diagnosis: %s", raw)
	}
}

func TestStateEncodedMigration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	t.Setenv("UUID", "")
	legacy := filepath.Join(dir, legacyStateName)
	_ = os.WriteFile(legacy, []byte(`{"uuid":"`+testUUID+`"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, legacyNodesName), []byte("x"), 0o600)
	st, err := loadState("www.microsoft.com")
	if err != nil || st.UUID != testUUID {
		t.Fatalf("migration load: %v %+v", err, st)
	}
	raw, err := os.ReadFile(variantPath(t, dir, "cache", "dat"))
	if err != nil {
		t.Fatalf("encoded state missing: %v", err)
	}
	if strings.Contains(string(raw), testUUID) || strings.Contains(string(raw), "private_key") {
		t.Fatalf("state file plaintext leak: %q", raw)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatal("legacy state file must be removed after migration")
	}
	if _, err := os.Stat(filepath.Join(dir, legacyNodesName)); !os.IsNotExist(err) {
		t.Fatal("legacy nodes file must be removed after migration")
	}
	// Reload from encoded form keeps identity.
	st2, err := loadState("www.microsoft.com")
	if err != nil || st2.UUID != testUUID || st2.PrivateKey != st.PrivateKey {
		t.Fatalf("encoded reload changed identity: %v", err)
	}
}

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestDetectPort(t *testing.T) {
	cases := []struct {
		env  map[string]string
		want int
	}{
		{map[string]string{}, 8443},
		{map[string]string{"PORT": "9000"}, 9000},
		// Panel allocation outranks the generic PORT.
		{map[string]string{"SERVER_PORT": "2519", "PORT": "9000"}, 2519},
		{map[string]string{"P_SERVER_PORT": "2519"}, 2519},
		// Invalid values fall through to the next candidate.
		{map[string]string{"SERVER_PORT": "99999", "PORT": "9000"}, 9000},
		{map[string]string{"SERVER_PORT": "abc", "ALLOCATION_PORT": "7777"}, 7777},
		{map[string]string{"SERVER_PORT": "0"}, 8443},
	}
	for _, c := range cases {
		if got := detectPort(envOf(c.env)); got != c.want {
			t.Fatalf("detectPort(%v) = %d, want %d", c.env, got, c.want)
		}
	}
}

func TestDetectNodeHost(t *testing.T) {
	cases := []struct {
		env        map[string]string
		want       string
		source     string
		needEgress bool
	}{
		{map[string]string{}, "", "", true},
		{map[string]string{"NODE_HOST": "198.51.100.7"}, "198.51.100.7", "manual", false},
		// Manual override beats the allocation.
		{map[string]string{"NODE_HOST": "198.51.100.7", "SERVER_IP": "203.0.113.9"}, "198.51.100.7", "manual", false},
		// Public allocation IP / FQDN hostname: no lookup needed.
		{map[string]string{"SERVER_IP": "203.0.113.9"}, "203.0.113.9", "panel", false},
		{map[string]string{"SERVER_IP": "node1.example-host.xyz"}, "node1.example-host.xyz", "panel", false},
		{map[string]string{"SERVER_IP": "https://node1.example-host.xyz:2519/x"}, "node1.example-host.xyz", "panel", false},
		// Private/loopback candidates are skipped, never placeholders.
		{map[string]string{"SERVER_IP": "172.18.0.5"}, "", "", true},
		{map[string]string{"NODE_HOST": "127.0.0.1"}, "", "", true},
		{map[string]string{"NODE_HOST": "192.168.1.9", "SERVER_IP": "203.0.113.9"}, "203.0.113.9", "panel", false},
		// A later public candidate beats an earlier private one.
		{map[string]string{"SERVER_IP": "172.18.0.5", "PUBLIC_IP": "203.0.113.9"}, "203.0.113.9", "panel", false},
		// Single-label / internal hostnames are not publishable.
		{map[string]string{"SERVER_IP": "panelhost"}, "", "", true},
		{map[string]string{"SERVER_IP": "host.local"}, "", "", true},
		// Junk values are ignored, not published.
		{map[string]string{"NODE_HOST": "not a host!", "SERVER_IP": "0.0.0.0"}, "", "", true},
	}
	for _, c := range cases {
		host, source, need := detectNodeHost(envOf(c.env))
		if host != c.want || source != c.source || need != c.needEgress {
			t.Fatalf("detectNodeHost(%v) = %q,%q,%v want %q,%q,%v", c.env, host, source, need, c.want, c.source, c.needEgress)
		}
	}
}

func TestFetchEgressIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.55\n"))
	}))
	defer srv.Close()
	if got := testEngine().fetchEgressIP(srv.Client(), []string{srv.URL}); got != "203.0.113.55" {
		t.Fatalf("fetchEgressIP = %q", got)
	}
	// Private / junk answers are rejected.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("192.168.1.1"))
	}))
	defer bad.Close()
	if got := testEngine().fetchEgressIP(bad.Client(), []string{bad.URL}); got != "" {
		t.Fatalf("fetchEgressIP(private) = %q, want empty", got)
	}
	if eps := egressEndpoints(envOf(map[string]string{"IP_LOOKUP_ENDPOINTS": "off"})); eps != nil {
		t.Fatalf("egress off = %v, want nil", eps)
	}
}
