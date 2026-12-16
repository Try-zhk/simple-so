package main

// Regression tests for bug-hunt4 group A (settings/admin/console/
// TG/honeypot/lowmem): stock-contamination load filtering,
// console ownership families, login parallel gate, field
// validation, TG send semantics, record-based honeypot escape,
// subscription token rate limiting and concurrent-save order.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func bugfix3State(t *testing.T, overrides map[string]string) *runtimeState {
	t.Helper()
	if overrides == nil {
		overrides = make(map[string]string)
	}
	dir := tempDirRetry(t)
	return &runtimeState{
		baseDir:      dir,
		runtimeDir:   filepath.Join(dir, ".local", "state"),
		envOverrides: overrides,
	}
}

func TestBugfix3LoadFiltersStockContamination(t *testing.T) {
	bugfix2UnsetEnv(t, "ADMIN_PASSWORD")
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "panel-notify-token")
	hash, err := hashAdminPassword("changed-password-1")
	if err != nil {
		t.Fatal(err)
	}
	s := bugfix3State(t, nil)
	bugfix2WriteSettings(t, s, strings.Join([]string{
		"ADMIN_PASSWORD=old-settings-password",
		"ADMIN_PASSWORD_HASH=" + hash,
		"NOTIFY_TOKEN=panel-notify-token",
		"PATH=/usr/bin",
		"DIRECT_MODE=relay",
		"NOTIFY_NAME=keep-name",
		"",
	}, "\n"), true)
	s.loadProfileAndEnvFile("")
	if _, ok := s.envOverrides["ADMIN_PASSWORD"]; ok {
		t.Fatal("stock ADMIN_PASSWORD loaded from settings")
	}
	if state, _ := s.adminPasswordState(); state != "hash" {
		t.Fatalf("password state = %q, want hash (old password must not override)", state)
	}
	if !s.checkAdminPassword("changed-password-1") {
		t.Fatal("changed password does not verify")
	}
	// A no-change console save cleans the file on disk.
	if _, err := s.adminSave("secret", url.Values{}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, banned := range []string{"ADMIN_PASSWORD=", "old-settings-password",
		"NOTIFY_TOKEN", "panel-notify-token", "PATH=", "DIRECT_MODE"} {
		if strings.Contains(plain, banned) {
			t.Fatalf("no-change save left %q in settings:\n%s", banned, plain)
		}
	}
	if !strings.Contains(plain, "NOTIFY_NAME=keep-name") {
		t.Fatalf("genuine setting lost:\n%s", plain)
	}
}

func TestBugfix3EmptyEnvironAndAliasDoNotStripSettings(t *testing.T) {
	bugfix2SetEnv(t, "EDGE_HOST", "")
	bugfix2SetEnv(t, "CFIP", "panel-alias-host.example.com")
	s := bugfix3State(t, map[string]string{"EDGE_HOST": "console-host.example.com"})
	if s.environSourcedKey("EDGE_HOST") {
		t.Fatal("empty environ variable registered as sourced")
	}
	bugfix2WriteSettings(t, s, "EDGE_HOST=console-host.example.com\n", false)
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "EDGE_HOST=console-host.example.com") {
		t.Fatalf("alias panel variable stripped console setting:\n%s", plain)
	}
	// Live precedence: the panel alias wins while it exists.
	if got := s.getEnv("EDGE_HOST", ""); got != "panel-alias-host.example.com" {
		t.Fatalf("alias precedence = %q", got)
	}
}

func TestBugfix3SelfPublishedDoesNotLockConsole(t *testing.T) {
	bugfix2SetEnv(t, "LOW_MEM", "1")
	bugfix2SetEnv(t, "CONN_LIMIT", "48")
	noteSelfPublishedEnv("LOW_MEM", "1")
	noteSelfPublishedEnv("CONN_LIMIT", "48")
	t.Cleanup(func() {
		noteSelfPublishedEnv("LOW_MEM", "")
		noteSelfPublishedEnv("CONN_LIMIT", "")
	})
	s := bugfix3State(t, map[string]string{"LOW_MEM": "1", "CONN_LIMIT": "48"})
	if s.envManaged("LOW_MEM") || s.envManaged("CONN_LIMIT") {
		t.Fatal("self-published environ value panel-locked the console field")
	}
	if s.environSourcedKey("LOW_MEM") || s.environSourcedKey("CONN_LIMIT") {
		t.Fatal("self-published environ value treated as panel copy")
	}
	bugfix2WriteSettings(t, s, "LOW_MEM=1\nCONN_LIMIT=48\n", false)
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "LOW_MEM=1") || !strings.Contains(plain, "CONN_LIMIT=48") {
		t.Fatalf("console lowmem/conn settings stripped:\n%s", plain)
	}
}

func TestBugfix3TunnelModeTombstoneSurvives(t *testing.T) {
	s := bugfix3State(t, nil)
	if err := s.persistAdminSettings(map[string]string{"TUNNEL_MODE": ""}); err != nil {
		t.Fatal(err)
	}
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "TUNNEL_MODE=\n") {
		t.Fatalf("TUNNEL_MODE tombstone stripped without relay ownership:\n%s", plain)
	}
}

func TestBugfix3HealDoesNotCopyEnviron(t *testing.T) {
	bugfix2SetEnv(t, "TUNNEL_SECRET", "panel-tunnel-token")
	s := bugfix3State(t, map[string]string{
		"RELAY_CONSOLE": "1",
		"TUNNEL_ENABLE": "1",
		// In-memory copy identical to the panel value: heal must
		// not seal it just because the marker exists.
		"TUNNEL_SECRET": "panel-tunnel-token",
	})
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if strings.Contains(plain, "panel-tunnel-token") {
		t.Fatalf("heal copied environ secret into settings:\n%s", plain)
	}
}

func TestBugfix3LoginParallelGate(t *testing.T) {
	g := &adminGuard{
		sessions: make(map[string]*adminSession),
		failures: make(map[string]*adminFailure),
		inflight: make(map[string]int),
	}
	// Secret door limit is 5: five parallel reservations pass,
	// the sixth is refused before any failure is recorded.
	for i := 0; i < 5; i++ {
		if !g.beginLogin("1.2.3.4|secret", "secret") {
			t.Fatalf("reservation %d refused", i)
		}
	}
	if g.beginLogin("1.2.3.4|secret", "secret") {
		t.Fatal("parallel burst bypassed the login gate")
	}
	g.endLogin("1.2.3.4|secret")
	if !g.beginLogin("1.2.3.4|secret", "secret") {
		t.Fatal("released slot not reusable")
	}
	if cap(scryptSem) != 2 {
		t.Fatalf("scrypt concurrency cap = %d, want 2", cap(scryptSem))
	}
}

func TestBugfix3FieldValidationFamily(t *testing.T) {
	s := bugfix3State(t, nil)
	bad := []struct{ key, val string }{
		{"API_PATH", "admin"},
		{"API_PATH", "api/score"},
		{"API_PATH", "a b"},
		{"TLS_SNI", "www.example.com&x=1"},
		{"UDP_SNI", "https://www.example.com"},
		{"EDGE_HOST", "https://edge.example.com:8443/x"},
		{"EDGE_HOST", "abc.trycloudflare.com"},
		{"PUBLIC_HOST", "abc.trycloudflare.com"},
		{"MEDIA_MAX_STREAMS", "9"},
		{"ACCESS_TOKEN_PREV_UNTIL", "tomorrow"},
		{"ACCESS_TOKEN", "short"},
		{"HONEYPOT_TOKEN", "short"},
		{"NOTIFY_API", "http://api.example.com"},
		{"NOTIFY_API", "https://user:pass@api.example.com"},
		{"NOTIFY_CHAT", "not-a-chat"},
		{"CONN_LIMIT", "0"},
		{"CONN_LIMIT", "99999"},
		{"UDP_UP_MBPS", "0"},
		{"SIM_TZ", "Mars/Olympus"},
		{"DNS_FINAL", "udp://8.8.8.8:53"},
	}
	for _, tc := range bad {
		f := adminField{key: tc.key, label: tc.key, kind: "text"}
		if _, err := s.validateAdminFieldValue(f, tc.val); err == nil {
			t.Errorf("%s=%q accepted, want rejection", tc.key, tc.val)
		}
	}
	good := []struct{ key, val, want string }{
		{"DNS_FINAL", "1.1.1.1", "udp:1.1.1.1"},
		{"DNS_FINAL", "https://1.1.1.1/dns-query", "https:1.1.1.1"},
		{"API_PATH", "/my-sub_1", "my-sub_1"},
		{"TLS_SNI", "WWW.Example.COM", "www.example.com"},
		{"NOTIFY_API", "https://api.telegram.org/", "https://api.telegram.org"},
	}
	for _, tc := range good {
		f := adminField{key: tc.key, label: tc.key, kind: "text"}
		got, err := s.validateAdminFieldValue(f, tc.val)
		if err != nil || got != tc.want {
			t.Errorf("%s=%q -> %q, %v; want %q", tc.key, tc.val, got, err, tc.want)
		}
	}
}

func TestBugfix3Prev2VisibleAndClearable(t *testing.T) {
	found := false
	for _, f := range adminFields("secret") {
		if f.key == "ACCESS_TOKEN_PREV2" {
			found = true
		}
	}
	if !found {
		t.Fatal("ACCESS_TOKEN_PREV2 has no console field")
	}
	bugfix2SetEnv(t, "ACCESS_TOKEN_PREV2", "panel-prev2-token")
	bugfix2UnsetEnv(t, "ACCESS_TOKEN")
	bugfix2UnsetEnv(t, "SUB_TOKEN")
	s := bugfix3State(t, map[string]string{"ACCESS_TOKEN_PREV2": "panel-prev2-token"})
	form := url.Values{
		"ACCESS_TOKEN_PREV2":        {"panel-prev2-token"},
		"ACCESS_TOKEN_PREV2__clear": {"1"},
	}
	if _, err := s.adminSave("secret", form); err != nil {
		t.Fatal(err)
	}
	if got := s.getEnv("ACCESS_TOKEN_PREV2", ""); got != "" {
		t.Fatalf("cleared PREV2 resurrected from panel: %q", got)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "ACCESS_TOKEN_PREV2=\n") {
		t.Fatalf("PREV2 tombstone not persisted:\n%s", plain)
	}
}

func TestBugfix3NotifyConsolePriorityAndTombstone(t *testing.T) {
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "panel-notify-token")
	bugfix2SetEnv(t, "NOTIFY_CHAT", "123456")
	bugfix2UnsetEnv(t, "NOTIFY_ON")
	s := bugfix3State(t, map[string]string{
		"NOTIFY_TOKEN": "panel-notify-token", "NOTIFY_CHAT": "123456",
	})
	if !s.tgNotifyEnabled() {
		t.Fatal("panel-configured notifications should start enabled")
	}
	// Console turns notifications off despite panel variables.
	if _, err := s.adminSave("secret", url.Values{"NOTIFY_ON": {"0"}}); err != nil {
		t.Fatal(err)
	}
	if s.tgNotifyEnabled() {
		t.Fatal("console NOTIFY_ON=0 did not override panel")
	}
	// Clearing both halves disables; compiled defaults must not
	// resurrect or mix with the panel half.
	form := url.Values{
		"NOTIFY_TOKEN":        {"panel-notify-token"},
		"NOTIFY_TOKEN__clear": {"1"},
		"NOTIFY_CHAT":         {""},
	}
	if _, err := s.adminSave("secret", form); err != nil {
		t.Fatal(err)
	}
	if chat, token := s.tgCreds(); chat != "" || token != "" {
		t.Fatal("cleared notification credentials resurrected from defaults/panel")
	}
	// Half-configured: token only, no default-chat mixing.
	s2 := bugfix3State(t, map[string]string{"NOTIFY_TOKEN": "only-token-123"})
	bugfix2UnsetEnv(t, "NOTIFY_TOKEN")
	bugfix2UnsetEnv(t, "NOTIFY_CHAT")
	if chat, token := s2.tgCreds(); chat != "" || token != "" {
		t.Fatal("half-configured credentials mixed with defaults")
	}
	if s2.notifyHalfSetNote() == "" {
		t.Fatal("half-configured credentials have no operator note")
	}
	// Unknown NOTIFY_ON spelling reads as off, not on.
	if notifyOnValue("flase") || notifyOnValue("disabled") || !notifyOnValue("on") {
		t.Fatal("NOTIFY_ON spelling table wrong")
	}
}

func TestBugfix3TelegramSendVerdicts(t *testing.T) {
	var mode atomic.Int32
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch mode.Load() {
		case 0: // 200 + ok:false
			fmt.Fprint(w, `{"ok":false,"error_code":400}`)
		case 1: // 429 + retry_after
			w.WriteHeader(429)
			fmt.Fprint(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":7}}`)
		default:
			fmt.Fprint(w, `{"ok":true}`)
		}
	}))
	defer srv.Close()
	bugfix2SetEnv(t, "NOTIFY_API", srv.URL)
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "test-token-123")
	bugfix2SetEnv(t, "NOTIFY_CHAT", "123456")
	s := bugfix3State(t, nil)

	mode.Store(0)
	if err := s.sendTelegramText("x"); err == nil {
		t.Fatal("200 ok:false judged success")
	}
	if calls.Load() != 1 {
		t.Fatalf("permanent 400 blind-retried: %d calls", calls.Load())
	}
	mode.Store(1)
	err := s.sendTelegramText("x")
	if tgRetryAfter(err) != 7*time.Second {
		t.Fatalf("retry_after ignored: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("429 blind-retried: %d calls", calls.Load())
	}
	mode.Store(2)
	if err := s.sendTelegramText("x"); err != nil {
		t.Fatal(err)
	}
}

func TestBugfix3TelegramPartsResume(t *testing.T) {
	var part1, part2 atomic.Int32
	var failPart2 atomic.Bool
	failPart2.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		text := r.Form.Get("text")
		if strings.Contains(text, "第 1/") {
			part1.Add(1)
		}
		if strings.Contains(text, "第 2/") {
			part2.Add(1)
			if failPart2.Load() {
				fmt.Fprint(w, `{"ok":false,"error_code":400}`)
				return
			}
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()
	bugfix2SetEnv(t, "NOTIFY_API", srv.URL)
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "test-token-123")
	bugfix2SetEnv(t, "NOTIFY_CHAT", "123456")
	s := bugfix3State(t, nil)
	sub := strings.Repeat("A", 9000)
	if err := s.sendTelegramNotification(sub); err == nil {
		t.Fatal("part failure swallowed")
	}
	failPart2.Store(false)
	if err := s.sendTelegramNotification(sub); err != nil {
		t.Fatal(err)
	}
	if part1.Load() != 1 {
		t.Fatalf("part 1 sent %d times, want resume without duplicate", part1.Load())
	}
	if part2.Load() != 2 {
		t.Fatalf("part 2 sent %d times, want fail + resume", part2.Load())
	}
	parts := s.telegramCardParts(sub)
	if strings.Contains(parts[0], "无可公布节点") {
		t.Fatalf("first part falsely claims no nodes:\n%s", parts[0])
	}
}

func TestBugfix3HoneypotBurnedNeverResurrects(t *testing.T) {
	bugfix2SetEnv(t, "ACCESS_TOKEN", "old-panel-token")
	bugfix2UnsetEnv(t, "SUB_TOKEN")
	bugfix2SetEnv(t, "HONEYPOT_TOKEN", "decoy-token-1")
	bugfix2SetEnv(t, "NOTIFY_ON", "0")
	s := bugfix3State(t, nil)
	if s.subTokenAccepted("decoy-token-1") {
		t.Fatal("honeypot accepted")
	}
	newTok := s.getEnv("ACCESS_TOKEN", "")
	if newTok == "" || newTok == "old-panel-token" {
		t.Fatal("token not rotated")
	}
	if !s.subTokenAccepted("old-panel-token") {
		t.Fatal("grace token rejected inside window")
	}
	// Grace expires; panel token unchanged: no escape, no
	// resurrection -- also after PREV is cleared.
	s.mu.Lock()
	s.envOverrides["ACCESS_TOKEN_PREV_UNTIL"] = strconv.FormatInt(time.Now().Unix()-10, 10)
	s.mu.Unlock()
	if s.subTokenAccepted("old-panel-token") {
		t.Fatal("burned token accepted after grace")
	}
	if got := s.getEnv("ACCESS_TOKEN", ""); got != newTok {
		t.Fatalf("unchanged panel token escaped back into force: %q", got)
	}
	if err := s.persistAdminSettings(map[string]string{
		"ACCESS_TOKEN_PREV": "", "ACCESS_TOKEN_PREV_UNTIL": "",
	}); err != nil {
		t.Fatal(err)
	}
	if got := s.getEnv("ACCESS_TOKEN", ""); got != newTok {
		t.Fatalf("clearing PREV resurrected burned panel token: %q", got)
	}
	// A genuinely fresh panel token escapes and retires the set.
	bugfix2SetEnv(t, "ACCESS_TOKEN", "fresh-panel-token")
	if s.rotationOwned() {
		t.Fatal("fresh panel token did not escape")
	}
	if got := s.getEnv("ACCESS_TOKEN", ""); got != "fresh-panel-token" {
		t.Fatalf("escape token not live: %q", got)
	}
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if strings.Contains(plain, "ACCESS_TOKEN_ROTATED=1") ||
		strings.Contains(plain, newTok) {
		t.Fatalf("rotated set not retired after escape:\n%s", plain)
	}
	if !strings.Contains(plain, "ACCESS_TOKEN_BURNED=") {
		t.Fatalf("burned fingerprints not retained:\n%s", plain)
	}
	if s.subTokenAccepted("old-panel-token") {
		t.Fatal("burned token accepted after escape")
	}
}

func TestBugfix3HoneypotAliasEscape(t *testing.T) {
	bugfix2UnsetEnv(t, "ACCESS_TOKEN")
	bugfix2SetEnv(t, "SUB_TOKEN", "alias-panel-token")
	bugfix2SetEnv(t, "HONEYPOT_TOKEN", "decoy-token-2")
	bugfix2SetEnv(t, "NOTIFY_ON", "0")
	s := bugfix3State(t, nil)
	if s.subTokenAccepted("decoy-token-2") {
		t.Fatal("honeypot accepted")
	}
	newTok := s.getEnv("ACCESS_TOKEN", "")
	if newTok == "" || newTok == "alias-panel-token" {
		t.Fatal("token not rotated (alias panel)")
	}
	// Unchanged alias: no escape. Fresh alias: escape.
	if got := s.getEnv("ACCESS_TOKEN", ""); got != newTok {
		t.Fatalf("unchanged alias token escaped: %q", got)
	}
	bugfix2SetEnv(t, "SUB_TOKEN", "fresh-alias-token")
	if s.rotationOwned() {
		t.Fatal("fresh alias token did not escape (alias-blind hatch)")
	}
}

func TestBugfix3HoneypotRepeatAndEncodedParams(t *testing.T) {
	bugfix2SetEnv(t, "ACCESS_TOKEN", "real-token-123")
	bugfix2SetEnv(t, "HONEYPOT_TOKEN", "decoy token")
	bugfix2SetEnv(t, "NOTIFY_ON", "0")
	s := bugfix3State(t, nil)
	vals := queryValues("token=wrong&token=decoy+token", "token")
	if len(vals) != 2 || vals[1] != "decoy token" {
		t.Fatalf("queryValues = %q", vals)
	}
	if s.subTokensAccepted(vals, "198.51.100.9") {
		t.Fatal("repeated-parameter honeypot evaded or accepted")
	}
	if s.getEnv("ACCESS_TOKEN", "") == "real-token-123" {
		t.Fatal("repeated-parameter honeypot did not trigger rotation")
	}
	// Distinct non-honeypot tokens reject as a multi-guess.
	if s.subTokensAccepted([]string{"a", "b"}, "198.51.100.10") {
		t.Fatal("multi-token guess accepted")
	}
}

func TestBugfix3SubTokenRateLimit(t *testing.T) {
	bugfix2SetEnv(t, "ACCESS_TOKEN", "real-token-456")
	bugfix2UnsetEnv(t, "HONEYPOT_TOKEN")
	s := bugfix3State(t, nil)
	key := "198.51.100.20"
	for i := 0; i < subTokenFailLimit; i++ {
		if s.subTokensAccepted([]string{fmt.Sprintf("guess-%d", i)}, key) {
			t.Fatal("wrong token accepted")
		}
	}
	if s.subTokensAccepted([]string{"real-token-456"}, key) {
		t.Fatal("rate-limited client still accepted")
	}
	if !s.subTokensAccepted([]string{"real-token-456"}, "198.51.100.21") {
		t.Fatal("other client wrongly rate-limited")
	}
	subTokenRecordSuccess(key)
}

func TestBugfix3ConnLimitTypoFallback(t *testing.T) {
	bugfix2SetEnv(t, "LOW_MEM", "1")
	bugfix2SetEnv(t, "CONN_LIMIT", "not-a-number")
	oldMode := lowMemMode
	t.Cleanup(func() {
		lowMemMode = oldMode
		noteSelfPublishedEnv("CONN_LIMIT", "")
		noteSelfPublishedEnv("LOW_MEM", "")
		_ = os.Unsetenv("CONN_LIMIT")
	})
	tuneRuntime()
	if tunedConnLimit != 48 {
		t.Fatalf("typo CONN_LIMIT fallback = %d, want 128MB tier 48", tunedConnLimit)
	}
}

func TestBugfix3ConcurrentSavesStayConsistent(t *testing.T) {
	bugfix2UnsetEnv(t, "TUNNEL_ENABLE")
	bugfix2UnsetEnv(t, "TUNNEL_SECRET")
	bugfix2UnsetEnv(t, "PUBLIC_HOST")
	s := bugfix3State(t, nil)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			v := "0"
			if i%2 == 0 {
				v = "1"
			}
			_, _ = s.adminSave("secret", url.Values{"TUNNEL_ENABLE": {v}})
		}(i)
	}
	wg.Wait()
	plain := bugfix2SettingsPlain(t, s, "")
	s.mu.RLock()
	disabled := s.disableArgo
	s.mu.RUnlock()
	persistedOn := strings.Contains(plain, "TUNNEL_ENABLE=1")
	if persistedOn == disabled {
		t.Fatalf("persisted tunnel switch inverted vs live state:\n%s\ndisableArgo=%v",
			plain, disabled)
	}
}

func TestBugfix3DisplaySpellingNormalisation(t *testing.T) {
	s := bugfix3State(t, map[string]string{
		"LOW_MEM": "true", "CDN_PROTOCOL": "QUIC", "NODE_PORT": "0443",
		"NOTIFY_ON": "flase",
	})
	bugfix2UnsetEnv(t, "LOW_MEM")
	bugfix2UnsetEnv(t, "CDN_PROTOCOL")
	bugfix2UnsetEnv(t, "NODE_PORT")
	bugfix2UnsetEnv(t, "NOTIFY_ON")
	cases := map[string]string{
		"LOW_MEM": "1", "CDN_PROTOCOL": "quic",
		"NODE_PORT": "443", "NOTIFY_ON": "0",
	}
	for _, f := range adminFields("secret") {
		if want, ok := cases[f.key]; ok {
			if got := s.adminFieldCurrent(f); got != want {
				t.Errorf("%s display = %q, want %q", f.key, got, want)
			}
		}
	}
	if warn := func() string {
		bugfix2SetEnv(t, "ADMIN_PATH", "/admin")
		return s.adminPathWarning()
	}(); warn == "" {
		t.Fatal("colliding ADMIN_PATH produced no warning")
	}
}
