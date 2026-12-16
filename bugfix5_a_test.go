package main

// Regression tests for bug-fix5 group A (settings/heal/honeypot/TG/
// login/console): heal must not adopt stock secrets through the
// ownership guard, boot escape must tombstone the panel decoy/grace,
// snapshot panel token record, honeypot pending backoff through the
// real flush path, bounded session/failure tables, dual-door lock
// merge, path collisions, and the P2/P3 console items. TG sends go
// to loopback httptest servers only.

import (
	"bufio"
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func bugfix5Unset(t *testing.T, keys ...string) {
	t.Helper()
	for _, k := range keys {
		bugfix2UnsetEnv(t, k)
	}
}

// Heal (disk layer lost) must not seal snapshot copies of the three
// console-owned families, exact name or alias spelling alike.
func TestBugfix5HealDoesNotAdoptSnapshotSecrets(t *testing.T) {
	bugfix5Unset(t, "TUNNEL_SECRET", "ARGO_AUTH", "TUNNEL_TOKEN",
		"PUBLIC_HOST", "ARGO_DOMAIN", "NOTIFY_TOKEN", "TG_BOT_TOKEN",
		"NOTIFY_CHAT", "TG_CHAT_ID", "ACCESS_TOKEN", "SUB_TOKEN",
		"HONEYPOT_TOKEN")
	s := bugfix3State(t, map[string]string{
		"RELAY_CONSOLE": "1", "NOTIFY_CONSOLE": "1",
		"ACCESS_TOKEN_ROTATED": "1",
		"TUNNEL_SECRET":        "stock-tunnel-secret",
		"NOTIFY_TOKEN":         "stock-notify-secret",
		"ACCESS_TOKEN":         "stock-access-secret",
		"SUB_TOKEN":            "stock-access-secret",
		"TG_BOT_TOKEN":         "stock-notify-secret",
	})
	noteEnvironSnapshotKeys(s, map[string]bool{
		"TUNNEL_SECRET": true, "TG_BOT_TOKEN": true, "SUB_TOKEN": true,
	})
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, banned := range []string{"stock-tunnel-secret",
		"stock-notify-secret", "stock-access-secret"} {
		if strings.Contains(plain, banned) {
			t.Fatalf("heal adopted snapshot secret %q:\n%s", banned, plain)
		}
	}
}

// Taking ownership must not heal untouched stock family values from
// memory when the disk layer never carried them.
func TestBugfix5NewOwnershipDoesNotHealStock(t *testing.T) {
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "panel-notify-new")
	bugfix5Unset(t, "TG_BOT_TOKEN", "NOTIFY_CHAT", "TG_CHAT_ID")
	s := bugfix3State(t, map[string]string{
		"NOTIFY_TOKEN": "stock-notify-old", "NOTIFY_ON": "1",
	})
	if _, err := s.adminSave("secret", url.Values{"NOTIFY_ON": {"0"}}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if strings.Contains(plain, "stock-notify-old") {
		t.Fatalf("new ownership healed stock notify token:\n%s", plain)
	}
}

// Boot escape: the panel's old decoy and burned grace token must be
// tombstoned, not resurrected once the rotated set is purged.
func TestBugfix5BootEscapeTombstonesPanelDecoyGrace(t *testing.T) {
	bugfix2SetEnv(t, "ACCESS_TOKEN", "fresh-panel-token-1")
	bugfix2SetEnv(t, "HONEYPOT_TOKEN", "old-panel-decoy-1")
	bugfix2SetEnv(t, "ACCESS_TOKEN_PREV", "burned-grace-token-1")
	bugfix5Unset(t, "SUB_TOKEN")
	until := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	bugfix2SetEnv(t, "ACCESS_TOKEN_PREV_UNTIL", until)
	s := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN_ROTATED":    "1",
		"ACCESS_TOKEN":            "rotated-token-123",
		"ACCESS_TOKEN_PREV":       "burned-grace-token-1",
		"ACCESS_TOKEN_PREV_UNTIL": until,
		"HONEYPOT_TOKEN":          "rotated-decoy-123",
		"ACCESS_TOKEN_PANEL_FP":   tokenFingerprint("old-panel-token-1"),
		"ACCESS_TOKEN_BURNED": tokenFingerprint("burned-grace-token-1") +
			"," + tokenFingerprint("old-panel-decoy-1"),
	})
	bugfix2WriteSettings(t, s, "ACCESS_TOKEN_ROTATED=1\n"+
		"ACCESS_TOKEN=rotated-token-123\n"+
		"ACCESS_TOKEN_PREV=burned-grace-token-1\n"+
		"ACCESS_TOKEN_PREV_UNTIL="+until+"\n"+
		"HONEYPOT_TOKEN=rotated-decoy-123\n"+
		"ACCESS_TOKEN_PANEL_FP="+tokenFingerprint("old-panel-token-1")+"\n"+
		"ACCESS_TOKEN_BURNED="+tokenFingerprint("burned-grace-token-1")+
		","+tokenFingerprint("old-panel-decoy-1")+"\n", false)
	s.retireRotationEscapeAtBoot()
	if got := s.getEnv("ACCESS_TOKEN", ""); got != "fresh-panel-token-1" {
		t.Fatalf("fresh panel token not live: %q", got)
	}
	if got := s.getEnv("HONEYPOT_TOKEN", ""); got != "" {
		t.Fatalf("panel decoy resurrected after escape: %q", got)
	}
	if got := s.getEnv("ACCESS_TOKEN_PREV", ""); got != "" {
		t.Fatalf("burned grace resurrected after escape: %q", got)
	}
	if s.subTokenAcceptedInner("burned-grace-token-1") {
		t.Fatal("burned grace token accepted after escape")
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "HONEYPOT_TOKEN=\n") ||
		strings.Contains(plain, "rotated-decoy-123") {
		t.Fatalf("escape tombstones missing on disk:\n%s", plain)
	}
}

// Late-setenv snapshot panel token: the recorded panel fingerprint
// must be the snapshot token's, never "-".
func TestBugfix5SnapshotPanelTokenRecorded(t *testing.T) {
	bugfix5Unset(t, "ACCESS_TOKEN", "SUB_TOKEN")
	s := bugfix3State(t, map[string]string{
		"SUB_TOKEN": "snapshot-panel-token",
	})
	noteEnvironSnapshotKeys(s, map[string]bool{"SUB_TOKEN": true})
	if _, err := s.adminSave("secret", url.Values{
		"HONEYPOT_TOKEN": {"decoy-token-12345"},
	}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain,
		"ACCESS_TOKEN_PANEL_FP="+tokenFingerprint("snapshot-panel-token")) {
		t.Fatalf("snapshot panel fingerprint not recorded:\n%s", plain)
	}
}

// Real flush path: attempts survive flush -> failure -> requeue, so
// backoff keeps growing instead of resetting to 5 minutes forever.
func TestBugfix5HoneypotFlushAttemptsGrow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(500)
			fmt.Fprint(w, `{"ok":false}`)
		}))
	defer srv.Close()
	bugfix2SetEnv(t, "NOTIFY_API", srv.URL)
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "test-token-123")
	bugfix2SetEnv(t, "NOTIFY_CHAT", "123456")
	bugfix2SetEnv(t, "NOTIFY_ON", "1")
	s := bugfix3State(t, nil)
	resetHoneypotAlertGate()
	defer resetHoneypotAlertGate()
	queuePendingHoneypotAlert(s, rotateDone, time.Now(), 0, 0)
	pendingHoneypotMu.Lock()
	pendingHoneypot.attempts = 3
	pendingHoneypotMu.Unlock()
	before := time.Now()
	s.flushPendingHoneypotAlert()
	deadline := time.Now().Add(30 * time.Second)
	for {
		pendingHoneypotMu.Lock()
		p := pendingHoneypot
		pendingHoneypotMu.Unlock()
		if p != nil {
			if p.attempts < 4 {
				t.Fatalf("flush reset attempts to %d", p.attempts)
			}
			if p.nextTry.Before(before.Add(30 * time.Minute)) {
				t.Fatalf("flush backoff reset: nextTry in %v",
					p.nextTry.Sub(before))
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("failed flush never requeued")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A fresh hit must not bypass a pending alert's backoff, and a
// failed send must restart the debounce window at failure time.
func TestBugfix5HoneypotHitDoesNotBypassBackoff(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(500)
			fmt.Fprint(w, `{"ok":false}`)
		}))
	defer srv.Close()
	bugfix2SetEnv(t, "NOTIFY_API", srv.URL)
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "test-token-123")
	bugfix2SetEnv(t, "NOTIFY_CHAT", "123456")
	bugfix2SetEnv(t, "NOTIFY_ON", "1")
	bugfix5Unset(t, "ACCESS_TOKEN", "SUB_TOKEN")
	s := bugfix3State(t, map[string]string{
		"HONEYPOT_TOKEN": "decoy-token-12345",
	})
	resetHoneypotAlertGate()
	defer resetHoneypotAlertGate()
	queuePendingHoneypotAlert(s, rotateDone, time.Now(), 0, 0)
	setPendingHoneypotNextTry(time.Now().Add(time.Hour))
	honeypotAlertGate.Lock()
	honeypotAlertGate.last = time.Now().Add(-time.Hour)
	honeypotAlertGate.Unlock()
	if !s.checkHoneypot("decoy-token-12345") {
		t.Fatal("decoy hit not recognised")
	}
	time.Sleep(150 * time.Millisecond)
	if hits.Load() != 0 {
		t.Fatal("fresh hit bypassed pending backoff and sent")
	}
	// Failure stamps the gate: the next hit merges, not re-fires.
	resetHoneypotAlertGate()
	before := time.Now()
	s.notifyHoneypotResult(rotateDone, time.Now(), 0, false)
	honeypotAlertGate.Lock()
	last := honeypotAlertGate.last
	honeypotAlertGate.Unlock()
	if last.Before(before) {
		t.Fatalf("failure did not update gate.last: %v < %v", last, before)
	}
}

// Session table hard cap + oldest eviction; success-login rate cap.
func TestBugfix5SessionCapAndSuccessRate(t *testing.T) {
	g := &adminGuard{
		sessions: make(map[string]*adminSession),
		failures: make(map[string]*adminFailure),
		inflight: make(map[string]int),
	}
	var first, last string
	for i := 0; i < 400; i++ {
		id, _ := g.newSession("secret")
		if i == 0 {
			first = id
		}
		last = id
	}
	if len(g.sessions) > 256 {
		t.Fatalf("session table unbounded: %d", len(g.sessions))
	}
	if g.session(first, "secret") != nil {
		t.Fatal("oldest session not evicted at cap")
	}
	if g.session(last, "secret") == nil {
		t.Fatal("newest session missing")
	}

	s := adminTestState(t)
	defer adminState.dropAllSessions()
	limited := false
	for i := 0; i < 40; i++ {
		resp := driftRespond(t, s, "POST", "/admin/login",
			"198.51.100.77:1", nil,
			"password="+url.QueryEscape(adminDefaultPassword))
		if strings.Contains(statusLine(resp), " 429 ") {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("successful logins never rate-limited")
	}
}

// Failure tables: hard cap refuses new keys; dual doors share one
// counter at the strict limit (same password both doors).
func TestBugfix5FailureCapsAndDualDoorMerge(t *testing.T) {
	g := &adminGuard{
		sessions: make(map[string]*adminSession),
		failures: make(map[string]*adminFailure),
		inflight: make(map[string]int),
	}
	for i := 0; i < 5; i++ {
		g.recordFailure("192.0.2.9|admin", "admin")
	}
	if !g.locked("192.0.2.9|secret", "secret") {
		t.Fatal("ordinary-door failures do not lock the operator door")
	}
	if g.beginLogin("192.0.2.9|secret", "secret") {
		t.Fatal("merged lockout bypassed via operator door")
	}
	now := time.Now()
	for i := 0; i < 6000; i++ {
		g.failures[fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255)] =
			&adminFailure{count: 1, last: now}
	}
	// fix7 A: a full table evicts the oldest low-count
	// unlocked entry instead of refusing every new source
	// for up to an hour; locked/high-count entries stay.
	if !g.beginLogin("203.0.113.1|secret", "secret") {
		t.Fatal("failure table cap still refuses a new key")
	}
	if !g.locked("192.0.2.9|secret", "secret") {
		t.Fatal("eviction dropped the locked entry")
	}
	before := len(g.failures)
	g.recordFailure("203.0.113.2|secret", "secret")
	if len(g.failures) > before+1 {
		t.Fatal("recordFailure grew the table past its cap")
	}

	subTokenGuardMu.Lock()
	saved := subTokenFailures
	subTokenFailures = make(map[string]*subTokenFailure)
	for i := 0; i < 6000; i++ {
		subTokenFailures[fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255)] =
			&subTokenFailure{count: 1, since: now}
	}
	subTokenGuardMu.Unlock()
	defer func() {
		subTokenGuardMu.Lock()
		subTokenFailures = saved
		subTokenGuardMu.Unlock()
	}()
	subTokenRecordFailure("203.0.113.3", now)
	subTokenGuardMu.Lock()
	n := len(subTokenFailures)
	subTokenGuardMu.Unlock()
	if n > 6000 {
		t.Fatalf("subscription failure table grew past cap: %d", n)
	}
}

// ADMIN_PATH reverse nesting + charset; API_PATH against hook/ws.
func TestBugfix5PathCollisionsAndCharset(t *testing.T) {
	s := bugfix3State(t, nil)
	s.subPath = "ops/sub"
	if p := s.adminPathProblem("/ops"); p == "" {
		t.Fatal("ADMIN_PATH above subscription path accepted")
	}
	if p := s.adminPathProblem("/ops/sub/deep"); p == "" {
		t.Fatal("ADMIN_PATH below subscription path accepted")
	}
	for _, bad := range []string{"/a\tb", "/a\"b", "/a'b", "/a<b",
		"/a>b", "/a\r\nb", "/a/./b", "/a/../b", "/" + strings.Repeat("x", 200)} {
		if p := s.adminPathProblem(bad); p == "" {
			t.Fatalf("ADMIN_PATH %q accepted", bad)
		}
	}
	if hook := reachHookPath(s); hook != "" {
		parent := hook[:strings.LastIndex(hook, "/")]
		if parent != "" && s.adminPathProblem(parent) == "" {
			t.Fatalf("ADMIN_PATH %q above hook path accepted", parent)
		}
	}
	f := adminField{key: "API_PATH", label: "订阅路径"}
	for _, ws := range reachWSPaths(s) {
		if _, err := s.validateAdminFieldValue(f,
			strings.TrimPrefix(ws, "/")); err == nil {
			t.Fatalf("API_PATH colliding with channel %q accepted", ws)
		}
		if _, err := s.validateAdminFieldValue(f,
			strings.TrimPrefix(ws, "/")+"/x"); err == nil {
			t.Fatalf("API_PATH below channel %q accepted", ws)
		}
	}
	if hook := reachHookPath(s); hook != "" {
		if _, err := s.validateAdminFieldValue(f,
			strings.TrimPrefix(hook, "/")); err == nil {
			t.Fatal("API_PATH colliding with hook path accepted")
		}
	}
}

// Only changing UNTIL must not resurrect a burned grace token.
func TestBugfix5UntilChangeDoesNotResurrectBurned(t *testing.T) {
	bugfix5Unset(t, "ACCESS_TOKEN", "SUB_TOKEN", "HONEYPOT_TOKEN")
	past := strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)
	s := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN_ROTATED":    "1",
		"ACCESS_TOKEN":            "current-token-123",
		"ACCESS_TOKEN_PREV":       "burned-token-1234",
		"ACCESS_TOKEN_PREV_UNTIL": past,
		"ACCESS_TOKEN_BURNED":     tokenFingerprint("burned-token-1234"),
	})
	future := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	if _, err := s.adminSave("secret", url.Values{
		"ACCESS_TOKEN_PREV_UNTIL": {future},
	}); err == nil {
		t.Fatal("UNTIL-only extension of burned grace accepted")
	}
	if s.subTokenAcceptedInner("burned-token-1234") {
		t.Fatal("burned grace token resurrected")
	}
}

// UUID cannot be cleared (identity persists in .c4); the form must
// not offer a clear checkbox and a stale clear submit is refused.
func TestBugfix5UUIDClearRefused(t *testing.T) {
	bugfix5Unset(t, "UUID")
	s := bugfix3State(t, map[string]string{
		"UUID": "123e4567-e89b-42d3-a456-426614174000",
	})
	form := s.adminSettingsForm("secret", s.adminSecretPath(), "csrf")
	if strings.Contains(form, `name="UUID__clear"`) {
		t.Fatal("UUID clear checkbox rendered")
	}
	if _, err := s.adminSave("secret", url.Values{
		"UUID":        {"123e4567-e89b-42d3-a456-426614174000"},
		"UUID__clear": {"1"},
	}); err == nil {
		t.Fatal("UUID clear save accepted")
	}
}

// Pair clear in the same save as an explicit off must not pin
// TUNNEL_ENABLE=1 latently; a pre-existing stock TUNNEL_MODE=off
// is ignored, so that clear pins the quick tunnel on instead.
func TestBugfix5PairClearExplicitOffNoPin(t *testing.T) {
	bugfix5Unset(t, "TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST",
		"TUNNEL_MODE", "OFFLINE_MODE", "DISABLE_ARGO")
	s := bugfix3State(t, map[string]string{
		"TUNNEL_SECRET": "fixed-token-123", "PUBLIC_HOST": "fixed.example.com",
	})
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_SECRET":        {"fixed-token-123"},
		"TUNNEL_SECRET__clear": {"1"},
		"PUBLIC_HOST":          {"fixed.example.com"},
		"TUNNEL_ENABLE":        {"0"},
	}); err != nil {
		t.Fatal(err)
	}
	if plain := bugfix2SettingsPlain(t, s, ""); strings.Contains(
		plain, "TUNNEL_ENABLE=1") {
		t.Fatalf("explicit-off pair clear pinned tunnel on:\n%s", plain)
	}

	bugfix5Unset(t, "TUNNEL_ENABLE")
	s2 := bugfix3State(t, map[string]string{
		"TUNNEL_MODE":   "off",
		"TUNNEL_SECRET": "fixed-token-123", "PUBLIC_HOST": "fixed.example.com",
	})
	if _, err := s2.adminSave("secret", url.Values{
		"TUNNEL_SECRET":        {"fixed-token-123"},
		"TUNNEL_SECRET__clear": {"1"},
		"PUBLIC_HOST":          {"fixed.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	if plain := bugfix2SettingsPlain(t, s2, ""); !strings.Contains(
		plain, "TUNNEL_ENABLE=1") {
		t.Fatalf("stock mode-off pair clear did not pin quick on:\n%s", plain)
	}
	if !s2.tunnelIntent().requested {
		t.Fatal("stock mode-off pair clear turned tunnel off")
	}
}

// Oversized admin body: refused whole, never a silent partial save.
func TestBugfix5AdminBodyTooLargeRefused(t *testing.T) {
	s := adminTestState(t)
	defer adminState.dropAllSessions()
	id, sess := adminState.newSession("secret")
	req := &requestHead{method: "POST",
		path: s.adminSecretPath() + "/save", remote: "192.0.2.55:1",
		headers: map[string]string{"cookie": adminSessionCookie + "=" + id}}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	body := coverBody{tooLarge: true,
		data: []byte("csrf=" + sess.csrf + "&NOTIFY_NAME=partial-name")}
	s.respondAdmin(bw, req, body, false)
	_ = bw.Flush()
	if !strings.Contains(statusLine(buf.String()), " 413 ") {
		t.Fatalf("oversized admin body = %q, want 413", statusLine(buf.String()))
	}
	if got := s.getEnv("NOTIFY_NAME", ""); got == "partial-name" {
		t.Fatal("oversized body partially saved")
	}
}

// Self-published LOW_MEM displays as auto, not as an operator choice.
func TestBugfix5LowMemSelfPublishedShowsAuto(t *testing.T) {
	// Boot record is process-global (set once in production);
	// isolate from earlier tests' simulated panel boots.
	prevOn, prevExpl := lowMemBootOn, lowMemBootExplicit
	prevSource, prevPanel := lowMemBootSource, lowMemBootPanelValue
	t.Cleanup(func() {
		recordLowMemBoot(prevOn, prevExpl, prevSource, prevPanel)
	})
	recordLowMemBoot(true, false, lowMemSourceCgroup, "")
	bugfix2SetEnv(t, "LOW_MEM", "1")
	noteSelfPublishedEnv("LOW_MEM", "1")
	defer noteSelfPublishedEnv("LOW_MEM", "")
	s := bugfix3State(t, map[string]string{"LOW_MEM": "1"})
	if got := s.adminFieldValue(adminField{key: "LOW_MEM"}); got != "" {
		t.Fatalf("self-published LOW_MEM displayed as %q, want auto", got)
	}
}

// P3: clear+new value refused; untouched duplicate stock does not
// block unrelated saves; ACCESS_TOKEN clear carries a warning.
func TestBugfix5ClearRefillDupTouchedClearWarning(t *testing.T) {
	bugfix5Unset(t, "ACCESS_TOKEN", "SUB_TOKEN", "HONEYPOT_TOKEN",
		"NOTIFY_NAME")
	s := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN": "current-token-123",
	})
	if _, err := s.adminSave("secret", url.Values{
		"ACCESS_TOKEN":        {"brand-new-token-1"},
		"ACCESS_TOKEN__clear": {"1"},
	}); err == nil {
		t.Fatal("clear plus new value silently accepted")
	}
	form := s.adminSettingsForm("secret", s.adminSecretPath(), "csrf")
	if !strings.Contains(form, "清除后订阅") {
		t.Fatal("ACCESS_TOKEN clear warning missing")
	}

	s2 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN":      "duplicate-token-1",
		"ACCESS_TOKEN_PREV": "duplicate-token-1",
	})
	if _, err := s2.adminSave("secret", url.Values{
		"NOTIFY_NAME": {"instance-a"},
	}); err != nil {
		t.Fatalf("untouched duplicate stock blocked unrelated save: %v", err)
	}
	// Touching one side of a duplicate still refuses.
	if _, err := s2.adminSave("secret", url.Values{
		"HONEYPOT_TOKEN": {"duplicate-token-1"},
	}); err == nil {
		t.Fatal("touched duplicate accepted")
	}
}

// P3: rotation keeps a still-valid PREV2 when PREV already expired,
// and burned pruning drops the oldest, never the just-burned.
func TestBugfix5RotationPrev2AndBurnedOrder(t *testing.T) {
	bugfix5Unset(t, "ACCESS_TOKEN", "SUB_TOKEN", "HONEYPOT_TOKEN")
	now := time.Now()
	s := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN":             "current-token-123",
		"ACCESS_TOKEN_PREV":        "expired-token-123",
		"ACCESS_TOKEN_PREV_UNTIL":  strconv.FormatInt(now.Add(-time.Hour).Unix(), 10),
		"ACCESS_TOKEN_PREV2":       "older-valid-token",
		"ACCESS_TOKEN_PREV2_UNTIL": strconv.FormatInt(now.Add(time.Hour).Unix(), 10),
		"HONEYPOT_TOKEN":           "decoy-token-12345",
	})
	var fps []string
	for i := 0; i < 32; i++ {
		fps = append(fps, tokenFingerprint(fmt.Sprintf("old-burned-%d", i)))
	}
	s.mu.Lock()
	s.envOverrides["ACCESS_TOKEN_BURNED"] = strings.Join(fps, ",")
	s.mu.Unlock()
	if r := s.rotateOnHoneypotResult(now); r != rotateDone {
		t.Fatalf("rotation = %v", r)
	}
	if got := s.getEnv("ACCESS_TOKEN_PREV2", ""); got != "older-valid-token" {
		t.Fatalf("valid PREV2 cleared by rotation: %q", got)
	}
	burned := s.burnedFingerprints(nil)
	if len(burned) > 32 {
		t.Fatalf("burned set unbounded: %d", len(burned))
	}
	if !burned[tokenFingerprint("current-token-123")] ||
		!burned[tokenFingerprint("decoy-token-12345")] {
		t.Fatal("just-burned fingerprints pruned")
	}
	if burned[fps[0]] {
		t.Fatal("oldest burned fingerprint kept over newest")
	}
}

// P3: password-change endpoint is rate-limited like login.
func TestBugfix5PasswordEndpointRateLimited(t *testing.T) {
	s := adminTestState(t)
	defer adminState.dropAllSessions()
	id, sess := adminState.newSession("secret")
	limited := false
	for i := 0; i < 8; i++ {
		req := &requestHead{method: "POST",
			path:   s.adminSecretPath() + "/password",
			remote: "192.0.2.56:1",
			headers: map[string]string{
				"cookie": adminSessionCookie + "=" + id}}
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		form := "csrf=" + sess.csrf +
			"&current_password=wrong-password&new_password=new-password-1"
		s.respondAdmin(bw, req, coverBody{data: []byte(form)}, false)
		_ = bw.Flush()
		if strings.Contains(statusLine(buf.String()), " 429 ") {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("password endpoint never rate-limited")
	}
}

// Profile-layer stock must not heal either (registry fed by the
// loader; see noteProfileSnapshotKeys handoff to core.go).
func TestBugfix5HealDoesNotAdoptProfileSecrets(t *testing.T) {
	bugfix5Unset(t, "NOTIFY_TOKEN", "TG_BOT_TOKEN")
	s := bugfix3State(t, map[string]string{
		"NOTIFY_CONSOLE": "1", "NOTIFY_TOKEN": "profile-notify-secret",
	})
	noteProfileSnapshotKeys(s, map[string]string{
		"NOTIFY_TOKEN": "profile-notify-secret",
	})
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	if plain := bugfix2SettingsPlain(t, s, ""); strings.Contains(
		plain, "profile-notify-secret") {
		t.Fatalf("heal adopted profile secret:\n%s", plain)
	}
}

// Channel rebuild busy: one coalesced retry waits for the slot
// and rebuilds once, however many saves arrived meanwhile.
func TestBugfix5ChannelRebuildCoalescedRetry(t *testing.T) {
	s := bugfix3State(t, nil)
	s.mu.Lock()
	s.engineRebuildBusy = true
	s.mu.Unlock()
	var calls atomic.Int32
	oldFn, oldInterval := channelRebuildFn, channelRebuildInterval
	channelRebuildInterval = 5 * time.Millisecond
	channelRebuildFn = func(s *runtimeState) {
		calls.Add(1)
		s.mu.Lock()
		s.engineRebuildBusy = false
		s.mu.Unlock()
	}
	defer func() {
		channelRebuildFn, channelRebuildInterval = oldFn, oldInterval
	}()
	scheduleChannelRebuildRetry(s)
	scheduleChannelRebuildRetry(s)
	time.Sleep(50 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatal("retry rebuilt while slot busy")
	}
	s.mu.Lock()
	s.engineRebuildBusy = false
	s.mu.Unlock()
	deadline := time.Now().Add(30 * time.Second)
	for calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if calls.Load() != 1 {
		t.Fatalf("coalesced retry calls = %d, want 1", calls.Load())
	}
}

// Entropy failure refuses session minting instead of falling
// back to a time-derived token.
func TestBugfix5AdminTokenRandFailure(t *testing.T) {
	old := adminRandRead
	adminRandRead = func([]byte) (int, error) {
		return 0, fmt.Errorf("entropy unavailable")
	}
	defer func() { adminRandRead = old }()
	if _, err := adminRandomToken(); err == nil {
		t.Fatal("rand failure produced a token")
	}
	g := &adminGuard{sessions: make(map[string]*adminSession)}
	if id, sess := g.newSession("secret"); id != "" || sess != nil {
		t.Fatal("rand failure minted a session")
	}
}
