package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPublishableHost(t *testing.T) {
	for h, want := range map[string]bool{
		"": false, "127.0.0.1": false, "::1": false,
		"10.0.0.8": false, "172.16.3.4": false, "192.168.1.1": false,
		"169.254.1.1": false, "100.64.1.1": false, "198.18.0.9": false,
		"224.0.0.1": false, "0.0.0.0": false, "240.0.0.1": false,
		"203.0.113.7": true, "198.51.100.7": true, "8.8.8.8": true,
		"localhost": false, "panelhost": false, "host.local": false,
		"host.internal": false, "node1.example.com": true,
	} {
		if got := publishableHost(h); got != want {
			t.Fatalf("publishableHost(%q) = %v, want %v", h, got, want)
		}
	}
}

// Per-node publish gate: nothing placeholder-shaped ships, the
// subscription endpoint 503s with zero publishable nodes, and
// tunnel nodes alone publish while the direct host is pending.
func TestPublishGateAndSub503(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e := testEngine()
	e.nodeHost, e.tunnelUp, e.tunnelHost = "", false, ""
	if n := len(e.nodes()); n != 0 {
		t.Fatalf("unready nodes = %d, want 0", n)
	}
	h := e.handler()
	for _, path := range []string{"/zhkarc", "/zhkarc/" + testToken} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("%s unready -> %d, want 503 + Retry-After", path, rec.Code)
		}
	}
	e.publishNodes()
	plain, err := decodeBlob(mustRead(t, variantPath(t, dir, "notes", "dat")))
	if err != nil || strings.Contains(string(plain), "127.0.0.1") ||
		!strings.Contains(string(plain), "pending") {
		t.Fatalf("pending owner file wrong: %v", err)
	}
	// Tunnel registered, direct still pending: exactly 3 nodes,
	// subscription live, no loopback anywhere.
	e.tunnelUp, e.tunnelHost = true, testHost
	links := e.nodes()
	if len(links) != 3 {
		t.Fatalf("tunnel-only nodes = %d, want 3", len(links))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/zhkarc", nil))
	raw, _ := base64.StdEncoding.DecodeString(rec.Body.String())
	if rec.Code != 200 || strings.Contains(string(raw), "127.0.0.1") {
		t.Fatalf("tunnel-only subscription -> %d", rec.Code)
	}
	// Direct confirmed: five.
	e.nodeHost = "203.0.113.7"
	if n := len(e.nodes()); n != 5 {
		t.Fatalf("ready nodes = %d, want 5", n)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TG capture harness: explicit fake credentials + local API base.
type tgCapture struct {
	mu     sync.Mutex
	texts  []string
	failN  int
	server *httptest.Server
}

func newTGCapture(t *testing.T) *tgCapture {
	t.Helper()
	c := &tgCapture{}
	c.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		c.mu.Lock()
		fail := c.failN > 0
		if fail {
			c.failN--
		} else {
			c.texts = append(c.texts, r.FormValue("text"))
		}
		c.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(c.server.Close)
	t.Setenv("TG_API_BASE", c.server.URL)
	return c
}

func (c *tgCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.texts)
}

func (c *tgCapture) text(i int) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.texts[i]
}

func (c *tgCapture) waitCount(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c.count() >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("TG count = %d, want %d", c.count(), want)
}

func tgEngine() *engine {
	e := testEngine()
	e.saved = settings{BotToken: "test-bot", ChatID: "test-chat"}
	e.tunnelRestart = make(chan struct{}, 1)
	return e
}

// The headline regression: tunnel on, registration and public
// host both delayed. No notice may fire until both land, then
// exactly one five-node notice with no loopback.
func TestTGWaitsForTunnelAndPublicHost(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	cap := newTGCapture(t)
	e := tgEngine()
	e.nodeHost, e.tunnelUp, e.tunnelHost, e.tunnelDomain = "", false, "", ""

	e.publishNodes() // startup publish: nothing ready
	e.resolveCountryPublish()
	if cap.count() != 0 {
		t.Fatalf("TG fired before ready: %d", cap.count())
	}
	// Public host lands first: still gated on tunnel.
	e.mu.Lock()
	e.nodeHost = "203.0.113.7"
	e.mu.Unlock()
	e.publishNodes()
	if cap.count() != 0 {
		t.Fatalf("TG fired before tunnel registration: %d", cap.count())
	}
	// Banner alone is not registration.
	e.handleTunnelLogLine("INF |  https://" + testHost + "  |")
	if cap.count() != 0 {
		t.Fatalf("TG fired on banner: %d", cap.count())
	}
	// Registered: exactly one five-node notice.
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0")
	cap.waitCount(t, 1)
	time.Sleep(100 * time.Millisecond)
	if cap.count() != 1 {
		t.Fatalf("TG count = %d, want exactly 1", cap.count())
	}
	text := cap.text(0)
	if strings.Contains(text, "127.0.0.1") {
		t.Fatal("TG text carries loopback")
	}
	if !strings.Contains(text, "五节点已就绪") ||
		!strings.Contains(text, "203.0.113.7:8443/zhkarc") ||
		!strings.Contains(text, testHost+"/zhkarc") ||
		!strings.Contains(text, "203.0.113.7:8443"+consoleBase) ||
		!strings.Contains(text, testHost+consoleBase) {
		t.Fatal("TG text missing entries/console links")
	}
	// Embedded subscription decodes to the same five nodes.
	sub := text[strings.LastIndex(text, "<pre>")+5 : strings.LastIndex(text, "</pre>")]
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sub))
	if err != nil || strings.Count(string(raw), "://") != 5 {
		t.Fatalf("TG subscription not 5 nodes: %v", err)
	}
	// Repeat publishes / drop+reconnect same host: no resend.
	e.publishNodes()
	e.handleTunnelLogLine("ERR Connection terminated")
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0")
	time.Sleep(100 * time.Millisecond)
	if cap.count() != 1 {
		t.Fatalf("TG resent on same fingerprint: %d", cap.count())
	}
}

// resolveCountryPublish stands in for the country-probe publish.
func (e *engine) resolveCountryPublish() { e.publishNodes() }

// Tunnel disabled: wait for the public host, then one direct
// notice. Fingerprint change inside the debounce window is
// delayed and merged, never dropped.
func TestTGDirectOnlyAndDebounceMerge(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	cap := newTGCapture(t)
	oldWindow := tgDebounceWindow
	tgDebounceWindow = 300 * time.Millisecond
	defer func() { tgDebounceWindow = oldWindow }()

	e := tgEngine()
	off := false
	e.saved.TunnelEnable = &off
	e.nodeHost, e.tunnelUp, e.tunnelHost = "", false, ""
	e.publishNodes()
	if cap.count() != 0 {
		t.Fatal("TG fired before public host (tunnel off)")
	}
	e.mu.Lock()
	e.nodeHost = "203.0.113.7"
	e.mu.Unlock()
	e.publishNodes()
	cap.waitCount(t, 1)
	if !strings.Contains(cap.text(0), "直连节点已就绪") || strings.Contains(cap.text(0), "127.0.0.1") {
		t.Fatal("direct notice wrong")
	}
	// Host changes twice inside the window: one merged resend
	// with the latest host after the window.
	e.mu.Lock()
	e.nodeHost = "198.51.100.9"
	e.mu.Unlock()
	e.publishNodes()
	e.mu.Lock()
	e.nodeHost = "198.51.100.10"
	e.mu.Unlock()
	e.publishNodes()
	if cap.count() != 1 {
		t.Fatal("debounce window must hold the resend")
	}
	cap.waitCount(t, 2)
	if !strings.Contains(cap.text(1), "198.51.100.10") {
		t.Fatal("merged resend must carry the latest host")
	}
	time.Sleep(400 * time.Millisecond)
	if cap.count() != 2 {
		t.Fatalf("merged resend duplicated: %d", cap.count())
	}
}

// Send failure: no bookkeeping, automatic retry, one success.
func TestTGSendFailureRetries(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	cap := newTGCapture(t)
	cap.failN = 2
	oldBase := tgRetryBase
	tgRetryBase = 50 * time.Millisecond
	defer func() { tgRetryBase = oldBase }()

	e := tgEngine() // ready: public host + tunnel up
	e.publishNodes()
	cap.waitCount(t, 1)
	time.Sleep(200 * time.Millisecond)
	if cap.count() != 1 {
		t.Fatalf("retry produced %d successes, want 1", cap.count())
	}
	e.mu.Lock()
	sent := e.tgSentOnce
	e.mu.Unlock()
	if !sent {
		t.Fatal("success must be booked")
	}
}

// Force test send respects the ready gate.
func TestTGForceRespectsGate(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	cap := newTGCapture(t)
	e := tgEngine()
	e.nodeHost, e.tunnelUp, e.tunnelHost = "", false, ""
	if queued, why := e.tgNotifyReady(true); queued || why == "" {
		t.Fatalf("force while unready queued=%v why=%q", queued, why)
	}
	if cap.count() != 0 {
		t.Fatal("force sent while unready")
	}
	e.nodeHost, e.tunnelUp, e.tunnelHost = "203.0.113.7", true, testHost
	if queued, _ := e.tgNotifyReady(true); !queued {
		t.Fatal("force while ready must queue")
	}
	cap.waitCount(t, 1)
}

// Egress loop: fails, retries, lands; a manual host set meanwhile
// is never overwritten by a late probe result.
func TestEgressRetryAndManualWins(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("203.0.113.55\n"))
	}))
	defer srv.Close()
	t.Setenv("IP_LOOKUP_ENDPOINTS", srv.URL)
	oldBackoffs, oldRecheck, oldDelay := egressBackoffs, egressRecheck, egressDelayUnit
	egressBackoffs = []time.Duration{10 * time.Millisecond}
	egressRecheck = 0
	egressDelayUnit = 0
	defer func() { egressBackoffs, egressRecheck, egressDelayUnit = oldBackoffs, oldRecheck, oldDelay }()

	e := tgEngine()
	e.nodeHost, e.tunnelUp, e.tunnelHost = "", false, ""
	off := false
	e.saved.TunnelEnable = &off
	go e.resolveEgress(0)
	deadline := time.Now().Add(5 * time.Second)
	for {
		e.mu.Lock()
		host, source := e.nodeHost, e.hostSource
		e.mu.Unlock()
		if host == "203.0.113.55" && source == "egress" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("egress never landed: host=%q source=%q", host, source)
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if calls < 3 {
		t.Fatalf("egress calls = %d, want retries", calls)
	}
	mu.Unlock()

	// Manual wins: probe started at gen 0, manual set bumps gen.
	e2 := tgEngine()
	e2.nodeHost, e2.hostSource, e2.hostGen = "198.51.100.7", "manual", 1
	e2.resolveEgress(0) // stale generation: must not overwrite
	e2.mu.Lock()
	defer e2.mu.Unlock()
	if e2.nodeHost != "198.51.100.7" {
		t.Fatalf("stale egress overwrote manual host: %q", e2.nodeHost)
	}
}

// Registered-before-banner still publishes tunnel nodes once the
// hostname lands.
func TestRegisteredBeforeBanner(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := testEngine()
	e.tunnelUp, e.tunnelHost, e.tunnelDomain = false, "", ""
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0")
	if n := len(e.nodes()); n != 2 {
		t.Fatalf("nodes with up-but-no-host = %d, want 2", n)
	}
	e.handleTunnelLogLine("INF |  https://" + testHost + "  |")
	if n := len(e.nodes()); n != 5 {
		t.Fatalf("nodes after late banner = %d, want 5", n)
	}
}

// Password layering: env > saved > launcher > default.
func TestConsolePasswordLayers(t *testing.T) {
	t.Setenv("ADMIN_PASS", "")
	t.Setenv("ADMIN_PASSWORD", "")
	e := testEngine()
	if pw, src := e.consolePasswordSource(); pw != adminDefaultPassword || src != "default" {
		t.Fatalf("default layer: src=%q", src)
	}
	e.launcher = settings{ConsolePass: "launcher-pw"}
	if pw, src := e.consolePasswordSource(); pw != "launcher-pw" || src != "launcher" {
		t.Fatalf("launcher layer: %q %q", pw, src)
	}
	e.saved = settings{ConsolePass: "saved-pw"}
	if pw, src := e.consolePasswordSource(); pw != "saved-pw" || src != "saved" {
		t.Fatalf("saved layer: %q %q", pw, src)
	}
	t.Setenv("ADMIN_PASSWORD", "env-pw-legacy")
	if pw, src := e.consolePasswordSource(); pw != "env-pw-legacy" || src != "env" {
		t.Fatalf("env legacy layer: %q %q", pw, src)
	}
	t.Setenv("ADMIN_PASS", "env-pw")
	if pw, src := e.consolePasswordSource(); pw != "env-pw" || src != "env" {
		t.Fatalf("env layer: %q %q", pw, src)
	}
	// Env override: console change is refused, not silently saved.
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e.tunnelRestart = make(chan struct{}, 1)
	h := e.handler()
	form := url.Values{"password": {"env-pw"}}
	req := httptest.NewRequest("POST", consoleBase+"/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "198.51.100.24:40000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "site_session" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("env password login failed")
	}
	body, _ := json.Marshal(map[string]string{"console_pass": "another-pass"})
	req = httptest.NewRequest("POST", consoleBase+"/api/save", strings.NewReader(string(body)))
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), "环境变量") {
		t.Fatalf("env-override change must be refused: %s", rec.Body)
	}
}

// Login throttle: repeated failures lock the client out, even
// for the right password, until the lock expires; a forged CDN
// header from a direct peer does not move the bucket.
func TestLoginThrottle(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	t.Setenv("ADMIN_PASS", "")
	t.Setenv("ADMIN_PASSWORD", "")
	e := testEngine()
	h := e.handler()
	login := func(pw, remote string, hdr map[string]string) int {
		form := url.Values{"password": {pw}}
		req := httptest.NewRequest("POST", consoleBase+"/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = remote
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	peer := "198.51.100.99:40000"
	for i := 0; i < 5; i++ {
		if code := login("wrong-password", peer, nil); code != 404 {
			t.Fatalf("failure %d -> %d", i, code)
		}
	}
	if code := login(adminDefaultPassword, peer, nil); code != 404 {
		t.Fatalf("locked client with right password -> %d, want 404", code)
	}
	// Forged CDN header from the same direct peer: same bucket.
	if code := login(adminDefaultPassword, peer, map[string]string{"Cf-Connecting-Ip": "203.0.113.1"}); code != 404 {
		t.Fatalf("forged header dodged lockout -> %d", code)
	}
	// A different peer is unaffected.
	if code := login(adminDefaultPassword, "198.51.100.100:40000", nil); code != http.StatusSeeOther {
		t.Fatalf("other peer login -> %d", code)
	}
	// Lock expiry restores access.
	loginMu.Lock()
	for _, b := range loginBuckets {
		b.lockedUntil = time.Now().Add(-time.Second)
	}
	loginMu.Unlock()
	if code := login(adminDefaultPassword, peer, nil); code != http.StatusSeeOther {
		t.Fatalf("post-lock login -> %d", code)
	}
}

// Upgrade keeps identity: an old state file (with legacy console
// fields) loads with the same UUID/keys/token, nodes unchanged,
// and a fresh state mints no console path/password.
func TestUpgradeKeepsIdentity(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	t.Setenv("UUID", "")
	old := &state{
		UUID: testUUID, PrivateKey: "priv", PublicKey: "pubkey",
		ShortID: "abcd1234", CertPEM: "cert", KeyPEM: "key",
		SubToken: testToken, ConsolePath: "/c-legacy", ConsolePass: "legacy-pw",
	}
	raw, _ := json.Marshal(old)
	if err := os.WriteFile(filepath.Join(dir, stateFileName), encodeBlob(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := loadState("www.microsoft.com")
	if err != nil {
		t.Fatal(err)
	}
	if st.UUID != testUUID || st.PrivateKey != "priv" || st.PublicKey != "pubkey" ||
		st.ShortID != "abcd1234" || st.SubToken != testToken ||
		st.ConsolePath != "/c-legacy" || st.ConsolePass != "legacy-pw" {
		t.Fatalf("identity changed on upgrade: %+v", st)
	}
	// WS routes are minted random on first load of an old state
	// (guessable fixed paths differential-probe to a 101), then
	// persisted stable; identity fields above never change.
	for i, p := range st.WSPaths {
		if !validWSPath(p) || p == "/ws" {
			t.Fatalf("ws path %d not random-persisted: %q", i, p)
		}
	}
	e2 := testEngine()
	e2.st = st
	joined := strings.Join(e2.nodes(), "\n")
	if !strings.Contains(joined, testUUID) {
		t.Fatal("nodes lost identity across upgrade")
	}
	// Reload is stable.
	st2, err := loadState("www.microsoft.com")
	if err != nil || st2.UUID != testUUID || st2.SubToken != testToken ||
		st2.WSPaths != st.WSPaths {
		t.Fatalf("reload changed identity: %v", err)
	}
	// Fresh install: no console path/password minted.
	dir2 := t.TempDir()
	t.Setenv("STATE_DIR", dir2)
	fresh, err := loadState("www.microsoft.com")
	if err != nil {
		t.Fatal(err)
	}
	if fresh.ConsolePath != "" || fresh.ConsolePass != "" {
		t.Fatalf("fresh state minted legacy console fields: %+v", fresh)
	}
	if fresh.UUID == "" || !validSubToken(fresh.SubToken) {
		t.Fatal("fresh identity incomplete")
	}
}

// Console state shows pending honestly and names the reason a
// hand-filled private host is not published.
func TestConsoleStatePending(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := testEngine()
	e.nodeHost, e.tunnelUp, e.tunnelHost = "", false, ""
	e.saved = settings{NodeHost: "192.168.1.5"}
	st := e.consoleState()
	if st["detected_host"] != "探测中" {
		t.Fatalf("detected_host = %v", st["detected_host"])
	}
	if note, _ := st["node_host_note"].(string); !strings.Contains(note, "未公布") {
		t.Fatalf("node_host_note = %q", note)
	}
	if names, _ := st["node_names"].([]string); len(names) != 0 {
		t.Fatalf("node_names = %v, want empty", names)
	}
}
