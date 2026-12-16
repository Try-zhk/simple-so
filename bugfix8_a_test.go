package main

// Regression tests for bug-fix8 group A (admin/settings/escape/
// console): hunt9 team01 (OFFLINE stock merge, temp canonical
// burying a real alias, heal alias/records), team05 (TUNNEL_MODE /
// NODE_WS latent tunnel), team13 (UNTIL sliding window, pending
// restore resurrection, stock marker escape), team18 (cross-seed
// reserved paths, API_PATH first segment, failures table full,
// subscription-token sweep) plus same-file P3s. Shapes mirror
// production: sealed settings loaded through loadProfileAndEnvFile,
// profile JSON, whole-form adminSave, real HTTP routing via
// driftRespond, loopback Telegram capture (never a real send).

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
	"testing"
	"time"
)

// team01 P2-1 / team05 P2-4: a stock DISABLE_ARGO copy sealed by an
// old build must be stripped, not merged into a pinned
// OFFLINE_MODE=1 that survives deleting the panel variable. A
// genuine handwritten alias still merges toward off. Team01 P2-2:
// a temp-host canonical must not bury the real ARGO_DOMAIN alias.
func TestBugfix8OfflineStockMergeAndTempAlias(t *testing.T) {
	bugfix7Unset(t, "OFFLINE_MODE", "TUNNEL_ENABLE", "TUNNEL_MODE",
		"TUNNEL_SECRET", "PUBLIC_HOST", "ARGO_AUTH", "ARGO_DOMAIN")
	bugfix2SetEnv(t, "DISABLE_ARGO", "1")
	s := bugfix3State(t, nil)
	bugfix2WriteSettings(t, s, "DISABLE_ARGO=1\nNODE_PREFIX=x\n", false)
	s.loadProfileAndEnvFile("")
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if strings.Contains(plain, "OFFLINE_MODE=1") ||
		strings.Contains(plain, "DISABLE_ARGO") {
		t.Fatalf("stock DISABLE_ARGO pinned as hard-off:\n%s", plain)
	}
	// Panel variable deleted: a fresh load must not stay offline.
	_ = os.Unsetenv("DISABLE_ARGO")
	s2 := bugfix3State(t, nil)
	s2.baseDir = s.baseDir
	s2.runtimeDir = s.runtimeDir
	s2.loadProfileAndEnvFile("")
	if s2.tunnelIntent().offline {
		t.Fatal("hard-off survived panel-variable deletion")
	}
	// Genuine handwritten alias (no panel copy) still merges.
	s3 := bugfix3State(t, nil)
	bugfix2WriteSettings(t, s3, "OFFLINE_MODE=0\nDISABLE_ARGO=1\n", false)
	s3.loadProfileAndEnvFile("")
	if err := s3.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	if plain := bugfix2SettingsPlain(t, s3, ""); !strings.Contains(plain, "OFFLINE_MODE=1") {
		t.Fatalf("genuine DISABLE_ARGO did not merge toward off:\n%s", plain)
	}
	// Temp canonical + real alias: the alias is the only real entry.
	s4 := bugfix3State(t, map[string]string{
		"RELAY_CONSOLE": "1",
		"PUBLIC_HOST":   "abc.trycloudflare.com",
		"ARGO_DOMAIN":   "fixed.example.com",
	})
	bugfix2WriteSettings(t, s4, "RELAY_CONSOLE=1\n"+
		"PUBLIC_HOST=abc.trycloudflare.com\n"+
		"ARGO_DOMAIN=fixed.example.com\n", false)
	if err := s4.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain = bugfix2SettingsPlain(t, s4, "")
	if !strings.Contains(plain, "ARGO_DOMAIN=fixed.example.com") {
		t.Fatalf("real alias buried with temp canonical:\n%s", plain)
	}
	if strings.Contains(plain, "trycloudflare") {
		t.Fatalf("temp host sealed:\n%s", plain)
	}
	if got := s4.envOverrides["ARGO_DOMAIN"]; got != "fixed.example.com" {
		t.Fatalf("alias purged from memory: %q", got)
	}
}

// team05 P2-2/P2-3 + P3-3: NODE_WS=on and (heying) TUNNEL_MODE=quick
// derive a tunnel request with TUNNEL_ENABLE unset; the switch must
// display that truth under OFFLINE and be clearable there. Choosing
// quick in the console must actually request the tunnel on every
// variant.
func TestBugfix8TunnelModeNodeWSLatent(t *testing.T) {
	bugfix7Unset(t, "TUNNEL_ENABLE", "TUNNEL_MODE", "OFFLINE_MODE",
		"DISABLE_ARGO", "TUNNEL_SECRET", "PUBLIC_HOST", "ARGO_AUTH",
		"ARGO_DOMAIN", "NODE_WS")
	t.Cleanup(func() {
		for _, k := range []string{"TUNNEL_ENABLE", "TUNNEL_MODE"} {
			_ = envUnset(k)
			noteSelfPublishedEnv(k, "")
		}
	})
	f := adminField{key: "TUNNEL_ENABLE", kind: "toggle"}
	s := bugfix3State(t, map[string]string{
		"OFFLINE_MODE": "1", "NODE_WS": "on",
	})
	if got := s.adminFieldCurrent(f); got != "1" {
		t.Fatalf("offline NODE_WS=on switch displays %q, want 1", got)
	}
	if _, err := s.adminSave("secret", url.Values{
		"OFFLINE_MODE": {"1"}, "TUNNEL_ENABLE": {"0"}, "NODE_WS": {"on"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.adminSave("secret", url.Values{
		"OFFLINE_MODE": {""}, "TUNNEL_ENABLE": {"0"}, "NODE_WS": {"on"},
	}); err != nil {
		t.Fatal(err)
	}
	if s.connectorInitialStart() || s.currentForm().wantConnector {
		t.Fatal("NODE_WS tunnel resurrected after offline toggle-off + lift")
	}
	// NODE_WS=on alone really does start the connector: display 1.
	for _, k := range []string{"TUNNEL_ENABLE", "TUNNEL_MODE"} {
		_ = envUnset(k)
		noteSelfPublishedEnv(k, "")
	}
	s2 := bugfix3State(t, map[string]string{"NODE_WS": "on"})
	if got := s2.adminFieldCurrent(f); got != "1" {
		t.Fatalf("NODE_WS=on switch displays %q, want 1", got)
	}
	if !s2.connectorInitialStart() {
		t.Fatal("setup: NODE_WS=on does not start connector")
	}
	// TUNNEL_MODE=quick stock: display must match this variant's
	// request fact (heying derives, small/big do not).
	s3 := bugfix3State(t, map[string]string{
		"OFFLINE_MODE": "1", "TUNNEL_MODE": "quick",
	})
	want := "0"
	if s3.tunnelRequested() {
		want = "1"
	}
	// tunnelRequested is offline-suppressed; judge the derivation
	// on a non-offline twin.
	s3b := bugfix3State(t, map[string]string{"TUNNEL_MODE": "quick"})
	want = "0"
	if s3b.tunnelRequested() {
		want = "1"
	}
	if got := s3.adminFieldCurrent(f); got != want {
		t.Fatalf("offline TUNNEL_MODE=quick switch displays %q, want %q", got, want)
	}
	// Choosing quick in the console requests the tunnel everywhere.
	s4 := bugfix3State(t, nil)
	if _, err := s4.adminSave("secret", url.Values{
		"TUNNEL_MODE": {"quick"}, "TUNNEL_ENABLE": {s4.adminFieldCurrent(f)},
	}); err != nil {
		t.Fatal(err)
	}
	if !s4.tunnelRequested() || !s4.connectorInitialStart() {
		t.Fatal("console TUNNEL_MODE=quick did not request the tunnel")
	}
}

// team13 P2-1: an over-window UNTIL is anchored at first sight --
// rejected forever in-process and tombstoned on disk at load, so
// the sliding 30-day window can never revive it.
func TestBugfix8UntilSlidingAnchor(t *testing.T) {
	bugfix7Unset(t, "ACCESS_TOKEN", "SUB_TOKEN", "HONEYPOT_TOKEN",
		"ACCESS_TOKEN_ROTATED", "ACCESS_TOKEN_PREV",
		"ACCESS_TOKEN_PREV_UNTIL")
	now := time.Now()
	raw31 := strconv.FormatInt(now.Add(31*24*time.Hour).Unix(), 10)
	if got := graceUntil(raw31, now); got != 0 {
		t.Fatalf("graceUntil(+31d) = %d, want 0", got)
	}
	if got := graceUntil(raw31, now.Add(2*24*time.Hour)); got != 0 {
		t.Fatalf("graceUntil(+31d) revived when window caught up: %d", got)
	}
	near := strconv.FormatInt(now.Add(29*24*time.Hour).Unix(), 10)
	if graceUntil(near, now) == 0 || graceUntil(near, now.Add(24*time.Hour)) == 0 {
		t.Fatal("in-window UNTIL rejected")
	}
	s := bugfix3State(t, nil)
	bugfix2WriteSettings(t, s, "ACCESS_TOKEN_ROTATED=1\n"+
		"ACCESS_TOKEN=current-token-123\n"+
		"ACCESS_TOKEN_PREV=grace-token-12345\n"+
		"ACCESS_TOKEN_PREV_UNTIL="+raw31+"\n"+
		"HONEYPOT_TOKEN=decoy-token-12345\n"+
		"ACCESS_TOKEN_PANEL_FP=-\n"+
		"ACCESS_TOKEN_BURNED="+tokenFingerprint("grace-token-12345")+"\n", false)
	s.loadProfileAndEnvFile("")
	plain := bugfix2SettingsPlain(t, s, "")
	if strings.Contains(plain, raw31) {
		t.Fatalf("over-window UNTIL left on disk to revive later:\n%s", plain)
	}
	if got := s.getEnv("ACCESS_TOKEN_PREV_UNTIL", ""); got != "" {
		t.Fatalf("over-window UNTIL still live in memory: %q", got)
	}
	if s.subTokenAcceptedInner("grace-token-12345") {
		t.Fatal("burned grace token accepted under anchored UNTIL")
	}
}

// team13 P2-2 + P3-2: a pending alert being sent must not be
// restored from its still-on-disk record by a mid-send hit (that
// re-sent it after success), and claim-then-queue must not merge
// the absorbed record a second time.
func TestBugfix8PendingRestoreResurrect(t *testing.T) {
	bugfix7Unset(t, "NOTIFY_ON", "TG_NOTIFY", "NOTIFY_TOKEN",
		"TG_BOT_TOKEN", "NOTIFY_CHAT", "TG_CHAT_ID", "NOTIFY_API",
		"TG_API_BASE", "ACCESS_TOKEN", "SUB_TOKEN")
	resetHoneypotAlertGate()
	defer resetHoneypotAlertGate()
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	var mu sync.Mutex
	count := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		count++
		mu.Unlock()
		entered <- struct{}{}
		<-release
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()
	bugfix2SetEnv(t, "NOTIFY_API", srv.URL)
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "test-token-123")
	bugfix2SetEnv(t, "NOTIFY_CHAT", "123456")
	bugfix2SetEnv(t, "NOTIFY_ON", "1")
	s := bugfix3State(t, nil)
	stamp := time.Now().Add(-time.Hour)
	queuePendingHoneypotAlert(s, rotateDone, stamp, 1, 0)
	s.flushPendingHoneypotAlert()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("pending flush never reached the capture server")
	}
	// A fresh hit lands mid-send.
	if alert, _, _ := claimHoneypotAlert(s, time.Now(), true); alert {
		t.Fatal("mid-send hit claimed a second alert slot")
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		plain := bugfix2SettingsPlain(t, s, "")
		if !strings.Contains(plain, "HONEYPOT_PENDING=") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending record not cleared after send:\n%s", plain)
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.flushPendingHoneypotAlert()
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	got := count
	mu.Unlock()
	if got != 1 {
		t.Fatalf("pending alert sent %d times, want 1", got)
	}
	// Claim absorbs the queued record; queueing the claimed alert
	// (notifications off) must not merge it again.
	resetHoneypotAlertGate()
	s2 := bugfix3State(t, nil)
	old := time.Now().Add(-2 * time.Hour)
	queuePendingHoneypotAlert(s2, rotateDone, old, 2, 0)
	now := time.Now()
	alert, suppressed, attempts := claimHoneypotAlert(s2, now, false)
	if !alert || suppressed != 3 {
		t.Fatalf("claim = %v suppressed %d, want true/3", alert, suppressed)
	}
	queuePendingHoneypotAlert(s2, rotateDone, now, suppressed, attempts)
	pendingHoneypotMu.Lock()
	p := pendingHoneypot
	pendingHoneypotMu.Unlock()
	if p == nil || p.suppressed != 3 || !p.stamp.Equal(now) {
		t.Fatalf("claim+queue double-merged: %+v", p)
	}
}

// team13 P2-3 + P3-5: a stock ROTATED marker + panel record must
// not trigger escape tombstones; a stale layer fingerprint must
// not override the live record. A genuine escape still fires.
func TestBugfix8StockMarkerEscapeAndStaleFP(t *testing.T) {
	bugfix2SetEnv(t, "ACCESS_TOKEN", "fresh-panel-token-9")
	bugfix7Unset(t, "SUB_TOKEN", "ACCESS_TOKEN_ROTATED",
		"ACCESS_TOKEN_PANEL_FP", "HONEYPOT_TOKEN")
	until := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	fp := tokenFingerprint("old-panel-1")
	s := bugfix3State(t, nil)
	bugfix2WriteSettings(t, s, "ACCESS_TOKEN_ROTATED=1\n"+
		"ACCESS_TOKEN=rotated-token-123\n"+
		"ACCESS_TOKEN_PREV=grace-token-12345\n"+
		"ACCESS_TOKEN_PREV_UNTIL="+until+"\n"+
		"HONEYPOT_TOKEN=decoy-token-12345\n"+
		"ACCESS_TOKEN_PANEL_FP="+fp+"\n", false)
	profile := `{"ACCESS_TOKEN_ROTATED":"1","ACCESS_TOKEN":"rotated-token-123",` +
		`"ACCESS_TOKEN_PREV":"grace-token-12345","ACCESS_TOKEN_PREV_UNTIL":"` + until + `",` +
		`"HONEYPOT_TOKEN":"decoy-token-12345","ACCESS_TOKEN_PANEL_FP":"` + fp + `"}`
	s.loadProfileAndEnvFile(profile)
	if s.rotationEscape(nil, nil) {
		t.Fatal("stock marker+FP triggered escape")
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, want := range []string{"HONEYPOT_TOKEN=decoy-token-12345",
		"ACCESS_TOKEN_PREV=grace-token-12345"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("stock-marker escape tombstoned %q:\n%s", want, plain)
		}
	}
	// Stale layer FP vs live record matching the panel: no escape.
	bugfix2SetEnv(t, "ACCESS_TOKEN", "panel-token-12345")
	s2 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN_ROTATED":  "1",
		"ACCESS_TOKEN":          "rotated-token-123",
		"ACCESS_TOKEN_PANEL_FP": tokenFingerprint("panel-token-12345"),
	})
	layer := map[string]string{
		"ACCESS_TOKEN_ROTATED":  "1",
		"ACCESS_TOKEN":          "rotated-token-123",
		"ACCESS_TOKEN_PANEL_FP": fp,
	}
	if s2.rotationEscape(layer, nil) {
		t.Fatal("stale layer FP caused false escape")
	}
	// Genuine fresh panel token still escapes.
	bugfix2SetEnv(t, "ACCESS_TOKEN", "fresh-panel-token-9")
	s3 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN_ROTATED":  "1",
		"ACCESS_TOKEN":          "rotated-token-123",
		"ACCESS_TOKEN_PANEL_FP": fp,
	})
	if !s3.rotationEscape(nil, nil) {
		t.Fatal("genuine escape no longer fires")
	}
}

// team18 P2-1/P2-3 + P3-1: reserved channel/hook paths cover both
// seed states in both directions; the console API_PATH check
// matches boot's first-segment rule; an API_PATH_SEED switch into
// the door path is refused.
func TestBugfix8SeedCollisionAPIPathFirstSegment(t *testing.T) {
	bugfix7Unset(t, "ADMIN_PATH", "API_PATH", "SUB_PATH",
		"API_PATH_SEED", "SUB_PATH_RANDOM", "SEED_MODE")
	hasSeed := false
	for _, f := range adminFields("secret") {
		if f.key == "SEED_MODE" {
			hasSeed = true
		}
	}
	if hasSeed {
		off := bugfix3State(t, map[string]string{"SEED_MODE": "0"})
		on := bugfix3State(t, map[string]string{"SEED_MODE": "1"})
		reservedOff := map[string]bool{}
		for _, p := range adminReservedWSPaths(off) {
			reservedOff[p] = true
		}
		for _, p := range adminReservedWSPaths(on) {
			if !reservedOff[p] {
				t.Fatalf("seed-off reserved set misses derived channel %q", p)
			}
		}
		hooksOff := map[string]bool{}
		for _, p := range adminReservedHookPaths(off) {
			hooksOff[p] = true
		}
		for _, p := range adminReservedHookPaths(on) {
			if !hooksOff[p] {
				t.Fatalf("seed-off reserved set misses derived hook %q", p)
			}
		}
		// Console API_PATH validation == boot first-segment rule.
		for _, ws := range adminReservedWSPaths(on) {
			first := strings.Split(strings.TrimLeft(ws, "/"), "/")[0]
			candidate := first + "/custom-sub"
			if _, err := on.validateAdminFieldValue(
				adminField{key: "API_PATH", label: "订阅路径"}, candidate); err == nil {
				t.Fatalf("API_PATH %q accepted by console, boot would reject it", candidate)
			}
			if on.validManualSubPath(candidate) {
				t.Fatalf("setup: boot accepts API_PATH %q", candidate)
			}
		}
		// Switching seed state into a stock API_PATH collision refuses.
		derived := adminReservedWSPaths(on)
		var stock string
		for _, ws := range derived {
			first := strings.Split(strings.TrimLeft(ws, "/"), "/")[0]
			if first != "ws" && first != "ws-vless" && first != "ws-trojan" {
				stock = first + "/custom-sub"
			}
		}
		if stock != "" {
			s := bugfix3State(t, map[string]string{
				"SEED_MODE": "1", "API_PATH": stock,
			})
			if _, err := s.adminSave("secret", url.Values{
				"SEED_MODE": {"0"},
			}); err == nil {
				t.Fatal("SEED_MODE switch with first-segment API_PATH saved silently")
			}
		}
	}
	// API_PATH_SEED switch walking the subscription onto the door.
	s := bugfix3State(t, map[string]string{
		"API_PATH_SEED": "1", "ADMIN_PATH": "/" + sDefSub,
	})
	s.subPath = s.derivedSubPath()
	if _, err := s.adminSave("secret", url.Values{
		"API_PATH_SEED": {"0"},
	}); err == nil {
		t.Fatal("API_PATH_SEED 1->0 onto the door path saved silently")
	}
	s2 := bugfix3State(t, map[string]string{
		"API_PATH_SEED": "0", "ADMIN_PATH": "/" + s2Derived(t),
	})
	s2.subPath = sDefSub
	if _, err := s2.adminSave("secret", url.Values{
		"API_PATH_SEED": {"1"},
	}); err == nil {
		t.Fatal("API_PATH_SEED 0->1 onto the door path saved silently")
	}
}

func s2Derived(t *testing.T) string {
	t.Helper()
	s := bugfix3State(t, nil)
	return s.derivedSubPath()
}

// team18 P2-2/P2-4: a failures table full of count-2 entries must
// still admit a new source (oldest unlocked evicted, locked kept),
// and the subscription-token failure table must sweep/evict so a
// new source is recorded again.
func TestBugfix8GuardTablesFullAndSubTokenSweep(t *testing.T) {
	now := time.Now()
	g := &adminGuard{
		sessions:  make(map[string]*adminSession),
		failures:  make(map[string]*adminFailure),
		inflight:  make(map[string]int),
		successes: make(map[string]*adminFailure),
	}
	for i := 0; i < adminMaxFailures; i++ {
		g.failures[fmt.Sprintf("192.0.%d.%d", i/250, i%250)] =
			&adminFailure{count: 2, last: now}
	}
	g.failures["198.51.100.99"] = &adminFailure{
		count: 0, last: now, lockedUntil: now.Add(time.Hour)}
	if ok := g.beginLogin("203.0.113.7", "secret"); !ok {
		t.Fatal("new source refused by count-2-full failures table")
	}
	g.endLogin("203.0.113.7")
	if !g.locked("198.51.100.99", "secret") {
		t.Fatal("locked entry evicted to admit new source")
	}
	if len(g.failures) > adminMaxFailures {
		t.Fatalf("failures table grew past cap: %d", len(g.failures))
	}
	g.recordFailure("203.0.113.8", "secret")
	if g.failures["203.0.113.8"] == nil {
		t.Fatal("new source failure not recorded at full table")
	}
	if len(g.failures) > adminMaxFailures {
		t.Fatalf("failures table grew past cap: %d", len(g.failures))
	}

	subTokenGuardMu.Lock()
	saved := subTokenFailures
	subTokenFailures = make(map[string]*subTokenFailure)
	subTokenGuardMu.Unlock()
	defer func() {
		subTokenGuardMu.Lock()
		subTokenFailures = saved
		subTokenGuardMu.Unlock()
	}()
	// Expired fill: sweep must make room again.
	for i := 0; i < subTokenMaxFailures; i++ {
		subTokenFailures[fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255)] =
			&subTokenFailure{count: 1, since: now.Add(-11 * time.Minute)}
	}
	for i := 0; i < subTokenFailLimit; i++ {
		subTokenRecordFailure("203.0.113.9", now)
	}
	if !subTokenRateLimited("203.0.113.9", now) {
		t.Fatal("new source never recorded after expired fill (dead sweep)")
	}
	// Fresh fill: eviction must still record a new source.
	subTokenGuardMu.Lock()
	subTokenFailures = make(map[string]*subTokenFailure)
	for i := 0; i < subTokenMaxFailures; i++ {
		subTokenFailures[fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255)] =
			&subTokenFailure{count: 1, since: now}
	}
	subTokenGuardMu.Unlock()
	for i := 0; i < subTokenFailLimit; i++ {
		subTokenRecordFailure("203.0.113.10", now)
	}
	if !subTokenRateLimited("203.0.113.10", now) {
		t.Fatal("new source never recorded at fresh-full table")
	}
	subTokenGuardMu.Lock()
	n := len(subTokenFailures)
	subTokenGuardMu.Unlock()
	if n > subTokenMaxFailures {
		t.Fatalf("subscription failure table grew past cap: %d", n)
	}
}

// team01 P3-1/P3-2/P3-3/P3-6 + team13 P3-3/P3-4: heal restores
// alias-spelled family values (normalised), the notify temp/part
// records and the door/subscription paths; a stock notify record
// is stripped; a real pending record survives a profile copy; a
// plaintext-planted pending never heals back.
func TestBugfix8HealAliasAndRecords(t *testing.T) {
	bugfix7Unset(t, "TUNNEL_SECRET", "ARGO_AUTH", "TUNNEL_TOKEN",
		"PUBLIC_HOST", "ARGO_DOMAIN", "NOTIFY_LAST_SIG",
		"NOTIFY_LAST_AT", "NOTIFY_LAST_TEMP", "NOTIFY_PART_SIG",
		"NOTIFY_PART_DONE", "API_PATH", "SUB_PATH", "ADMIN_PATH",
		"RELAY_CONSOLE")
	resetHoneypotAlertGate()
	defer resetHoneypotAlertGate()
	s := bugfix3State(t, map[string]string{
		"RELAY_CONSOLE":    "1",
		"ARGO_AUTH":        "alias-secret-123",
		"ARGO_DOMAIN":      "fixed.example.com",
		"NOTIFY_LAST_TEMP": "temp.example.com",
		"NOTIFY_PART_SIG":  "part-sig",
		"NOTIFY_PART_DONE": "1",
		"API_PATH":         "custom-sub",
		"ADMIN_PATH":       "/custom-door",
	})
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, want := range []string{
		"TUNNEL_SECRET=alias-secret-123",
		"PUBLIC_HOST=fixed.example.com",
		"NOTIFY_LAST_TEMP=temp.example.com",
		"NOTIFY_PART_SIG=part-sig",
		"NOTIFY_PART_DONE=1",
		"API_PATH=custom-sub",
		"ADMIN_PATH=/custom-door",
	} {
		if !strings.Contains(plain, want) {
			t.Fatalf("heal lost %q:\n%s", want, plain)
		}
	}
	// Stock notify record strips instead of turning genuine later.
	bugfix2SetEnv(t, "NOTIFY_LAST_SIG", "forgedsig")
	s2 := bugfix3State(t, nil)
	bugfix2WriteSettings(t, s2, "NOTIFY_LAST_SIG=forgedsig\nNOTIFY_LAST_AT=123\n", false)
	s2.loadProfileAndEnvFile("")
	if err := s2.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	if plain := bugfix2SettingsPlain(t, s2, ""); strings.Contains(plain, "forgedsig") {
		t.Fatalf("stock NOTIFY_LAST_SIG kept on disk:\n%s", plain)
	}
	_ = os.Unsetenv("NOTIFY_LAST_SIG")
	// Real pending record + exact profile copy: not stripped.
	pending := "1,1765000000,2,0,0"
	s3 := bugfix3State(t, nil)
	bugfix2WriteSettings(t, s3, "HONEYPOT_PENDING="+pending+"\nSIM_LEVEL=normal\n", false)
	s3.loadProfileAndEnvFile(`{"HONEYPOT_PENDING":"` + pending + `"}`)
	if err := s3.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	if plain := bugfix2SettingsPlain(t, s3, ""); !strings.Contains(plain, "HONEYPOT_PENDING="+pending) {
		t.Fatalf("profile copy stripped the pending alert:\n%s", plain)
	}
	// Plaintext-planted pending: filtered from disk, must not heal.
	s4 := bugfix3State(t, nil)
	path := filepath.Join(s4.baseDir, "driftline-settings.dat")
	if err := os.WriteFile(path, []byte("SIM_LEVEL=quiet\nHONEYPOT_PENDING="+pending+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s4.loadProfileAndEnvFile("")
	if err := s4.persistAdminSettings(map[string]string{"SIM_LEVEL": "normal"}); err != nil {
		t.Fatal(err)
	}
	if plain := bugfix2SettingsPlain(t, s4, ""); strings.Contains(plain, "HONEYPOT_PENDING") {
		t.Fatalf("planted pending healed back:\n%s", plain)
	}
}

// team05 P3-1 + team13 P3-1 + team18 P3-4/P3-5: derived UUID is
// displayed and its constructed clear refused; duplicated/comma
// token spellings judge as one token; success-budget refusal must
// not evict a live session first; ordinary re-login must not kill
// the presented secret-door session.
func TestBugfix8ConsoleP3s(t *testing.T) {
	bugfix7Unset(t, "UUID", "UID", "ACCESS_TOKEN", "SUB_TOKEN",
		"HONEYPOT_TOKEN", "ADMIN_PASSWORD", "ADMIN_PATH")
	s := bugfix3State(t, nil)
	s.uuid = "123e4567-e89b-42d3-a456-426614174000"
	f := adminField{key: "UUID", kind: "secret"}
	if got := s.adminFieldCurrent(f); got != s.uuid {
		t.Fatalf("derived UUID displays %q, want %q", got, s.uuid)
	}
	if _, err := s.adminSave("secret", url.Values{
		"UUID": {s.uuid}, "UUID__clear": {"1"},
	}); err == nil {
		t.Fatal("derived UUID clear silently reported success")
	}
	// Duplicated valid header + comma token judge as one token.
	subTokenGuardMu.Lock()
	saved := subTokenFailures
	subTokenFailures = make(map[string]*subTokenFailure)
	subTokenGuardMu.Unlock()
	defer func() {
		subTokenGuardMu.Lock()
		subTokenFailures = saved
		subTokenGuardMu.Unlock()
	}()
	resetHoneypotAlertGate()
	defer resetHoneypotAlertGate()
	s2 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN":   "current-token-123",
		"HONEYPOT_TOKEN": "decoy-token-12345",
	})
	if !s2.subTokensAccepted([]string{
		"current-token-123, current-token-123", "current-token-123",
	}, "192.0.2.61") {
		t.Fatal("duplicated valid header rejected")
	}
	s3 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN":   "comma,token-12345",
		"HONEYPOT_TOKEN": "decoy-token-12345",
	})
	if !s3.subTokensAccepted([]string{
		"comma,token-12345", "comma", "token-12345",
	}, "192.0.2.62") {
		t.Fatal("comma-bearing token rejected")
	}
	if s2.subTokensAccepted([]string{
		"current-token-123", "other-token-12345",
	}, "192.0.2.63") {
		t.Fatal("two distinct tokens accepted")
	}
	// Success budget exhausted + session table full: the refusal
	// must not evict the oldest live session on its way.
	s4 := adminTestState(t)
	adminState.mu.Lock()
	adminState.successes = map[string]*adminFailure{
		"192.0.2.60": {count: adminSuccessLimit, last: time.Now()},
	}
	adminState.sessions = make(map[string]*adminSession)
	for i := 0; i < adminMaxSessions; i++ {
		adminState.sessions[fmt.Sprintf("sess-%d", i)] = &adminSession{
			scope: "admin", csrf: "x", created: time.Now(),
			expires: time.Now().Add(time.Hour), seq: uint64(i + 1),
			epoch: adminState.epoch,
		}
	}
	adminState.mu.Unlock()
	defer adminState.dropAllSessions()
	resp := driftRespond(t, s4, "POST", "/admin/login", "192.0.2.60:1",
		nil, "password="+url.QueryEscape(adminDefaultPassword))
	if !strings.Contains(statusLine(resp), " 429 ") {
		t.Fatalf("budget-exhausted login = %q, want 429", statusLine(resp))
	}
	adminState.mu.Lock()
	_, oldestAlive := adminState.sessions["sess-0"]
	adminState.mu.Unlock()
	if !oldestAlive {
		t.Fatal("budget refusal evicted the oldest live session")
	}
	// Ordinary re-login keeps the presented secret-door session.
	adminState.dropAllSessions()
	adminState.mu.Lock()
	adminState.successes = make(map[string]*adminFailure)
	adminState.mu.Unlock()
	secretID, _ := adminState.newSession("secret")
	resp = driftRespond(t, s4, "POST", "/admin/login", "192.0.2.61:1",
		map[string]string{"Cookie": "driftline_admin=" + secretID},
		"password="+url.QueryEscape(adminDefaultPassword))
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("ordinary re-login = %q", statusLine(resp))
	}
	if adminState.session(secretID, "secret") == nil {
		t.Fatal("ordinary re-login killed the secret-door session")
	}
}

// Integration P3 (team01 P3-4 / team13 P3-4 core half):
// profile cannot mint a pending alert, and a plaintext
// upload's internal records never enter memory.
func TestBugfix8IntPlaintextInternalRecords(t *testing.T) {
	pending := "1,1765000000,2,0,0"
	s := bugfix3State(t, nil)
	s.loadProfileAndEnvFile(`{"HONEYPOT_PENDING":"` + pending + `"}`)
	s.mu.RLock()
	_, planted := s.envOverrides["HONEYPOT_PENDING"]
	s.mu.RUnlock()
	if planted {
		t.Fatal("profile planted HONEYPOT_PENDING")
	}
	s2 := bugfix3State(t, nil)
	path := filepath.Join(s2.baseDir, "driftline-settings.dat")
	plain := "SIM_LEVEL=quiet\nHONEYPOT_PENDING=" + pending +
		"\nNOTIFY_LAST_SIG=planted\nNOTIFY_LAST_AT=123\n"
	if err := os.WriteFile(path, []byte(plain), 0600); err != nil {
		t.Fatal(err)
	}
	s2.loadProfileAndEnvFile("")
	s2.mu.RLock()
	_, p2 := s2.envOverrides["HONEYPOT_PENDING"]
	_, p3 := s2.envOverrides["NOTIFY_LAST_SIG"]
	s2.mu.RUnlock()
	if p2 || p3 {
		t.Fatal("plaintext internal record entered memory")
	}
}
