package main

// Regression tests for bug-fix7 group A (admin/settings/escape/
// console): hunt8 team13 (UNTIL rolling cap P1, pending alert
// persistence, marker-less escape), team01 (stock marker+family,
// TUNNEL_MODE-only ownership, BURNED/FP heal, plaintext empty
// marker, alias shadow, lowercase dead keys, NOTIFY_LAST/OFFLINE
// heal), team05 (OFFLINE pair-derived latent, OFFLINE alias
// shadow), team18 (cross-seed reserved paths, failures-table
// eviction) plus same-file P3s. Shapes mirror production: sealed
// settings files loaded through loadProfileAndEnvFile, profile
// JSON blobs, whole-form adminSave submissions, real HTTP routing
// via driftRespond, loopback Telegram capture (never a real send).

import (
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func bugfix7Unset(t *testing.T, keys ...string) {
	t.Helper()
	for _, k := range keys {
		bugfix2UnsetEnv(t, k)
	}
}

// team13 P1: a far-future UNTIL (panel/profile/hand-edited, never
// through the console's 30-day refusal) must not roll forward
// forever. It is invalid grace, like an overflowing one; a
// deadline inside the window still works.
func TestBugfix7UntilFarFutureRejected(t *testing.T) {
	bugfix7Unset(t, "ACCESS_TOKEN", "SUB_TOKEN", "HONEYPOT_TOKEN")
	now := time.Now()
	far := "4102444800" // 2100-01-01
	if got := graceUntil(far, now); got != 0 {
		t.Fatalf("graceUntil(far) = %d, want 0 (no rolling cap)", got)
	}
	if got := graceUntil(far, now.AddDate(10, 0, 0)); got != 0 {
		t.Fatalf("graceUntil(far, +10y) = %d, want 0", got)
	}
	near := strconv.FormatInt(now.Add(29*24*time.Hour).Unix(), 10)
	if got := graceUntil(near, now); got == 0 {
		t.Fatal("graceUntil inside 30d window rejected")
	}
	s := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN":            "current-token-123",
		"ACCESS_TOKEN_PREV":       "grace-token-12345",
		"ACCESS_TOKEN_PREV_UNTIL": far,
		"ACCESS_TOKEN_BURNED":     tokenFingerprint("grace-token-12345"),
	})
	if s.subTokenAcceptedInner("grace-token-12345") {
		t.Fatal("burned grace token accepted under far-future UNTIL")
	}
	s.mu.Lock()
	s.envOverrides["ACCESS_TOKEN_PREV_UNTIL"] = near
	s.mu.Unlock()
	if !s.subTokenAcceptedInner("grace-token-12345") {
		t.Fatal("grace token inside window rejected")
	}
}

// team13 P2-1 + P3-4: a queued honeypot alert survives a restart
// (memory gate reset + fresh state over the same sealed settings,
// loaded the production way) and flushes once notifications are
// on, with the hit time on the card, not the send time. Success
// clears the persisted record so it cannot re-send next boot.
func TestBugfix7PendingHoneypotPersisted(t *testing.T) {
	bugfix7Unset(t, "NOTIFY_ON", "TG_NOTIFY", "NOTIFY_TOKEN",
		"TG_BOT_TOKEN", "NOTIFY_CHAT", "TG_CHAT_ID", "NOTIFY_API",
		"TG_API_BASE", "ACCESS_TOKEN", "SUB_TOKEN")
	resetHoneypotAlertGate()
	defer resetHoneypotAlertGate()
	s := bugfix3State(t, nil)
	stamp := time.Date(2026, 12, 1, 10, 20, 30, 0, time.UTC)
	queuePendingHoneypotAlert(s, rotateDone, stamp, 2, 1)
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "HONEYPOT_PENDING=") {
		t.Fatalf("pending alert not persisted:\n%s", plain)
	}
	// Restart: process memory gone, same disk.
	resetHoneypotAlertGate()
	cap := &tgCapture{}
	srv := cap.server(t)
	bugfix2SetEnv(t, "NOTIFY_API", srv.URL)
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "test-token-123")
	bugfix2SetEnv(t, "NOTIFY_CHAT", "123456")
	bugfix2SetEnv(t, "NOTIFY_ON", "1")
	s2 := &runtimeState{baseDir: s.baseDir,
		runtimeDir:   filepath.Join(s.baseDir, ".local", "state"),
		envOverrides: map[string]string{}}
	s2.loadProfileAndEnvFile("")
	s2.flushPendingHoneypotAlert()
	cap.waitCount(t, 1)
	cap.mu.Lock()
	body := cap.bodies[0]
	cap.mu.Unlock()
	if !strings.Contains(body, "2026-12-01 18:20:30") {
		t.Fatalf("card does not carry hit time (UTC+8): %q", body)
	}
	if !strings.Contains(body, "另有 2 次") {
		t.Fatalf("card lost merged count: %q", body)
	}
	// Persisted record cleared after delivery; a second flush and
	// a second restart send nothing more.
	deadline := time.Now().Add(5 * time.Second)
	for {
		plain = bugfix2SettingsPlain(t, s2, "")
		if !strings.Contains(plain, "HONEYPOT_PENDING=") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending record not cleared after send:\n%s", plain)
		}
		time.Sleep(10 * time.Millisecond)
	}
	s2.flushPendingHoneypotAlert()
	time.Sleep(200 * time.Millisecond)
	if cap.count() != 1 {
		t.Fatalf("pending alert sent %d times, want 1", cap.count())
	}
}

// team13 P2-2 + P3-1: without the ROTATED marker there is no
// rotated set to retire, so a panel-token change must not make an
// unrelated persist tombstone the decoy/grace set. With the
// marker, an uppercase stored panel fingerprint still matches the
// unchanged panel token (no false escape).
func TestBugfix7EscapeNeedsMarker(t *testing.T) {
	bugfix2SetEnv(t, "ACCESS_TOKEN", "fresh-panel-token-9")
	bugfix7Unset(t, "SUB_TOKEN")
	until := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	s := bugfix3State(t, nil)
	bugfix2WriteSettings(t, s, "ACCESS_TOKEN=console-token-123\n"+
		"ACCESS_TOKEN_PREV=grace-token-12345\n"+
		"ACCESS_TOKEN_PREV_UNTIL="+until+"\n"+
		"HONEYPOT_TOKEN=decoy-token-12345\n"+
		"ACCESS_TOKEN_PANEL_FP="+tokenFingerprint("old-panel-1")+"\n", false)
	s.loadProfileAndEnvFile("")
	if s.rotationEscape(nil, nil) {
		t.Fatal("escape fired without ROTATED marker")
	}
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, want := range []string{"HONEYPOT_TOKEN=decoy-token-12345",
		"ACCESS_TOKEN_PREV=grace-token-12345"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("marker-less persist tombstoned %q:\n%s", want, plain)
		}
	}
	// Uppercase fingerprint + marker + unchanged panel: no escape.
	bugfix2SetEnv(t, "ACCESS_TOKEN", "panel-token-12345")
	s2 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN_ROTATED":  "1",
		"ACCESS_TOKEN":          "rotated-token-123",
		"ACCESS_TOKEN_PANEL_FP": strings.ToUpper(tokenFingerprint("panel-token-12345")),
	})
	if s2.rotationEscape(nil, nil) {
		t.Fatal("uppercase panel fingerprint caused false escape")
	}
}

// team01 P2-1 + P3-1/P3-2: heal restores the burned set, panel
// record, notification debounce record and hard switches from
// memory when the disk layer is lost, even mid-escape (rotation
// not owned). Stock copies still do not heal.
func TestBugfix7HealBurnedAndHardSwitches(t *testing.T) {
	bugfix2SetEnv(t, "ACCESS_TOKEN", "fresh-panel-token-9")
	bugfix7Unset(t, "SUB_TOKEN", "OFFLINE_MODE", "DISABLE_ARGO",
		"TUNNEL_MODE", "NOTIFY_LAST_SIG", "NOTIFY_LAST_AT")
	burned := tokenFingerprint("burned-token-1")
	s := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN_ROTATED":  "1",
		"ACCESS_TOKEN_BURNED":   burned,
		"ACCESS_TOKEN_PANEL_FP": tokenFingerprint("old-panel-1"),
		"NOTIFY_LAST_SIG":       "sig-abc",
		"NOTIFY_LAST_AT":        "1765000000",
		"OFFLINE_MODE":          "1",
		"TUNNEL_MODE":           "off",
	})
	// No settings file: disk layer lost, escape pending.
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, want := range []string{
		"ACCESS_TOKEN_BURNED=" + burned,
		"ACCESS_TOKEN_PANEL_FP=" + tokenFingerprint("old-panel-1"),
		"NOTIFY_LAST_SIG=sig-abc", "NOTIFY_LAST_AT=1765000000",
		"OFFLINE_MODE=1", "TUNNEL_MODE=off",
	} {
		if !strings.Contains(plain, want) {
			t.Fatalf("heal lost %q:\n%s", want, plain)
		}
	}
}

// team01 P2-2: a stock ownership marker sealed together with
// stock family values must not pin the stock values: one
// unrelated persist strips marker and family copies (relay and
// rotation forms), so later profile/panel rotation takes effect.
func TestBugfix7StockMarkerFamilyStripped(t *testing.T) {
	bugfix7Unset(t, "ACCESS_TOKEN", "SUB_TOKEN", "TUNNEL_SECRET",
		"ARGO_AUTH", "PUBLIC_HOST", "ARGO_DOMAIN", "NOTIFY_TOKEN",
		"TG_BOT_TOKEN")
	s := bugfix3State(t, nil)
	bugfix2WriteSettings(t, s, "RELAY_CONSOLE=1\n"+
		"TUNNEL_SECRET=profile-tunnel-secret\n"+
		"PUBLIC_HOST=profile.example.com\n"+
		"ACCESS_TOKEN_ROTATED=1\n"+
		"ACCESS_TOKEN=profile-old-token-1\n"+
		"NOTIFY_CONSOLE=1\n"+
		"NOTIFY_TOKEN=profile-notify-secret\n", false)
	profile := `{"RELAY_CONSOLE":"1","TUNNEL_SECRET":"profile-tunnel-secret",` +
		`"PUBLIC_HOST":"profile.example.com","ACCESS_TOKEN_ROTATED":"1",` +
		`"ACCESS_TOKEN":"profile-old-token-1","NOTIFY_CONSOLE":"1",` +
		`"NOTIFY_TOKEN":"profile-notify-secret"}`
	s.loadProfileAndEnvFile(profile)
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, banned := range []string{"profile-tunnel-secret",
		"profile.example.com", "profile-old-token-1",
		"profile-notify-secret", "RELAY_CONSOLE=1",
		"ACCESS_TOKEN_ROTATED=1", "NOTIFY_CONSOLE=1"} {
		if strings.Contains(plain, banned) {
			t.Fatalf("stock marker+family pinned %q:\n%s", banned, plain)
		}
	}
}

// team01 P2-3: changing only TUNNEL_MODE in the console takes
// relay ownership, so the mode survives the next unrelated save
// and restart instead of the panel mode resurrecting.
func TestBugfix7TunnelModeOnlyTakesOwnership(t *testing.T) {
	bugfix2SetEnv(t, "TUNNEL_MODE", "quick")
	t.Cleanup(func() {
		_ = envUnset("TUNNEL_MODE")
		noteSelfPublishedEnv("TUNNEL_MODE", "")
	})
	bugfix7Unset(t, "TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST",
		"OFFLINE_MODE", "DISABLE_ARGO", "ARGO_AUTH", "ARGO_DOMAIN")
	s := bugfix3State(t, map[string]string{"TUNNEL_MODE": "quick"})
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_MODE": {"off"},
	}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "RELAY_CONSOLE=1") ||
		!strings.Contains(plain, "TUNNEL_MODE=off") {
		t.Fatalf("mode-only save did not take ownership:\n%s", plain)
	}
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain = bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "TUNNEL_MODE=off") {
		t.Fatalf("unrelated save stripped console mode:\n%s", plain)
	}
	// Simple logic: saved mode=off is stock config, ignored;
	// with no switch/pair the tunnel is simply not requested.
	if s.tunnelIntent().explicitOff {
		t.Fatal("console mode=off still explicit off")
	}
	if s.tunnelIntent().requested {
		t.Fatal("mode=off alone requested tunnel without switch")
	}
}

// team01 P2-6 (admin half) + P3-5 + P3-4: a plaintext upload that
// filters to empty reseals with the version marker (boot readers
// must not fall back to stale legacy files); lowercase dead keys
// leave disk+memory on persist; an alias value survives when the
// canonical entry itself is stripped as a panel copy.
func TestBugfix7PlaintextEmptyAndDeadKeys(t *testing.T) {
	bugfix7Unset(t, "ADMIN_PASSWORD", "ACCESS_TOKEN", "SUB_TOKEN")
	s := bugfix3State(t, nil)
	path := filepath.Join(s.baseDir, "driftline-settings.dat")
	if err := os.WriteFile(path, []byte("ADMIN_PASSWORD=only-never-persist\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s.loadProfileAndEnvFile("")
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "SETTINGS_VERSION=1") ||
		strings.Contains(plain, "only-never-persist") {
		t.Fatalf("filtered-empty plaintext resealed without marker:\n%q", plain)
	}

	s2 := bugfix3State(t, map[string]string{
		"access_token": "dead-lowercase-token",
		"SIM_LEVEL":    "normal",
	})
	bugfix2WriteSettings(t, s2,
		"access_token=dead-lowercase-token\nSIM_LEVEL=normal\n", false)
	if err := s2.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain = bugfix2SettingsPlain(t, s2, "")
	if strings.Contains(plain, "dead-lowercase-token") {
		t.Fatalf("lowercase dead key kept on disk:\n%s", plain)
	}
	if _, ok := s2.envOverrides["access_token"]; ok {
		t.Fatal("lowercase dead key kept in memory")
	}

	bugfix2SetEnv(t, "ACCESS_TOKEN", "panel-copy-token-1")
	s3 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN": "panel-copy-token-1",
		"SUB_TOKEN":    "handwritten-alias-1",
	})
	bugfix2WriteSettings(t, s3, "ACCESS_TOKEN=panel-copy-token-1\n"+
		"SUB_TOKEN=handwritten-alias-1\n", false)
	if err := s3.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain = bugfix2SettingsPlain(t, s3, "")
	if !strings.Contains(plain, "SUB_TOKEN=handwritten-alias-1") {
		t.Fatalf("alias value buried with stripped canonical:\n%s", plain)
	}
	if strings.Contains(plain, "ACCESS_TOKEN=panel-copy-token-1") {
		t.Fatalf("panel copy kept:\n%s", plain)
	}
}

// team05 P2-1 + P3-1: under OFFLINE, a credential pair with no
// explicit TUNNEL_ENABLE displays the switch ON (it will start
// when offline lifts) and can be turned off while offline;
// mode=off+pair displays ON: stock mode ignored, pair decides.
func TestBugfix7OfflinePairLatentDisplay(t *testing.T) {
	bugfix7Unset(t, "TUNNEL_ENABLE", "TUNNEL_MODE", "OFFLINE_MODE",
		"DISABLE_ARGO", "TUNNEL_SECRET", "PUBLIC_HOST", "ARGO_AUTH",
		"ARGO_DOMAIN")
	f := adminField{key: "TUNNEL_ENABLE", kind: "toggle"}
	t.Cleanup(func() {
		_ = envUnset("TUNNEL_ENABLE")
		noteSelfPublishedEnv("TUNNEL_ENABLE", "")
	})
	s := bugfix3State(t, map[string]string{
		"OFFLINE_MODE":  "1",
		"TUNNEL_SECRET": "fixed-token-123",
		"PUBLIC_HOST":   "fixed.example.com",
	})
	if got := s.adminFieldCurrent(f); got != "1" {
		t.Fatalf("offline pair-derived switch displays %q, want 1", got)
	}
	if _, err := s.adminSave("secret", url.Values{
		"OFFLINE_MODE": {"1"}, "TUNNEL_ENABLE": {"0"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.adminSave("secret", url.Values{
		"OFFLINE_MODE": {""}, "TUNNEL_ENABLE": {"0"},
	}); err != nil {
		t.Fatal(err)
	}
	if s.tunnelRequested() || s.tunnelIntent().requested {
		t.Fatal("pair tunnel resurrected after offline toggle-off + lift")
	}
	t.Setenv("TUNNEL_ENABLE", "")
	s2 := bugfix3State(t, map[string]string{
		"TUNNEL_MODE":   "off",
		"TUNNEL_SECRET": "fixed-token-123",
		"PUBLIC_HOST":   "fixed.example.com",
	})
	if got := s2.adminFieldCurrent(f); got != "1" {
		t.Fatalf("mode=off pair switch displays %q, want 1 (mode ignored)", got)
	}
}

// team05 P2-2: OFFLINE_MODE=0 sealed beside DISABLE_ARGO=1 is
// offline (any-true semantics): the form shows 1, a no-change
// save keeps the hard-off (merged toward off, never stripped
// toward on), and only an explicit operator 0 lifts it.
func TestBugfix7OfflineAliasShadow(t *testing.T) {
	bugfix7Unset(t, "OFFLINE_MODE", "DISABLE_ARGO", "TUNNEL_ENABLE",
		"TUNNEL_MODE", "TUNNEL_SECRET", "PUBLIC_HOST")
	s := bugfix3State(t, nil)
	bugfix2WriteSettings(t, s,
		"OFFLINE_MODE=0\nDISABLE_ARGO=1\nTUNNEL_ENABLE=1\n", false)
	s.loadProfileAndEnvFile("")
	if !s.tunnelIntent().offline {
		t.Fatal("DISABLE_ARGO=1 beside OFFLINE_MODE=0 not offline")
	}
	offField := adminField{key: "OFFLINE_MODE", kind: "select",
		options: []string{"", "1", "0"}}
	if got := s.adminFieldCurrent(offField); got != "1" {
		t.Fatalf("offline form displays %q, want 1", got)
	}
	// No-change save exactly as displayed.
	if _, err := s.adminSave("secret", url.Values{
		"OFFLINE_MODE": {"1"}, "TUNNEL_ENABLE": {"1"},
	}); err != nil {
		t.Fatal(err)
	}
	if !s.tunnelIntent().offline {
		t.Fatal("no-change save dismantled the hard-off")
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "OFFLINE_MODE=1") &&
		!strings.Contains(plain, "DISABLE_ARGO=1") {
		t.Fatalf("hard-off lost from disk:\n%s", plain)
	}
	// Explicit operator lift works.
	if _, err := s.adminSave("secret", url.Values{
		"OFFLINE_MODE": {"0"}, "TUNNEL_ENABLE": {"1"},
	}); err != nil {
		t.Fatal(err)
	}
	if s.tunnelIntent().offline || !s.tunnelIntent().requested {
		t.Fatal("explicit offline lift did not restore tunnel request")
	}
}

// team18 P2-2 + P3-5: a failures table full of fresh low-count
// entries must not refuse a brand-new source (the operator on a
// new IP); the oldest low-count unlocked entry is evicted, a
// locked entry is never evicted. Same for the successes table.
func TestBugfix7GuardTablesEvictLowCount(t *testing.T) {
	g := &adminGuard{
		sessions:  make(map[string]*adminSession),
		failures:  make(map[string]*adminFailure),
		inflight:  make(map[string]int),
		successes: make(map[string]*adminFailure),
	}
	for i := 0; i < 5; i++ {
		g.recordFailure("198.51.100.99", "secret")
	}
	if !g.locked("198.51.100.99", "secret") {
		t.Fatal("setup: key not locked")
	}
	for i := 0; len(g.failures) < adminMaxFailures; i++ {
		g.recordFailure("192.0."+strconv.Itoa(i/250)+"."+strconv.Itoa(i%250), "secret")
	}
	if ok := g.beginLogin("203.0.113.7", "secret"); !ok {
		t.Fatal("new source refused by full failures table")
	}
	g.endLogin("203.0.113.7")
	if !g.locked("198.51.100.99", "secret") {
		t.Fatal("locked entry evicted to admit new source")
	}
	if len(g.failures) > adminMaxFailures {
		t.Fatalf("failures table grew past cap: %d", len(g.failures))
	}
	for i := 0; i < adminMaxSuccesses; i++ {
		if !g.recordSuccess("192.0." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250)) {
			t.Fatalf("setup success %d refused", i)
		}
	}
	if !g.recordSuccess("203.0.113.8") {
		t.Fatal("new source refused by full successes table")
	}
}

// team18 P2-1 (heying): reserved paths cover both seed states,
// so a door/subscription path chosen with seed on cannot collide
// after switching seed off (and the SEED_MODE save itself is
// refused while a stock path collides). Small/big have no
// SEED_MODE field and skip.
func TestBugfix7CrossSeedReservedPaths(t *testing.T) {
	hasSeed := false
	for _, f := range adminFields("secret") {
		if f.key == "SEED_MODE" {
			hasSeed = true
		}
	}
	if !hasSeed {
		t.Skip("no SEED_MODE field on this variant")
	}
	bugfix2SetEnv(t, "SEED_MODE", "")
	bugfix7Unset(t, "ADMIN_PATH", "API_PATH", "SUB_PATH")
	s := bugfix3State(t, map[string]string{"SEED_MODE": "1"})
	for _, p := range []string{"/ws-vless", "/ws-trojan", "/hooks/inbox"} {
		if problem := s.adminPathProblem(p); problem == "" {
			t.Fatalf("seed-on ADMIN_PATH %q not reserved (seed-off collision)", p)
		}
		if _, err := s.validateAdminFieldValue(
			adminField{key: "API_PATH", label: "订阅路径"},
			strings.TrimLeft(p, "/")); err == nil {
			t.Fatalf("seed-on API_PATH %q not reserved", p)
		}
	}
	s2 := bugfix3State(t, map[string]string{
		"SEED_MODE": "1", "ADMIN_PATH": "/ws-vless",
	})
	if _, err := s2.adminSave("secret", url.Values{
		"SEED_MODE": {"0"},
	}); err == nil {
		t.Fatal("SEED_MODE switch into door collision saved silently")
	}
}

// team13 P3 bundle: decoy equal to a grace/current token is not
// kept in grace after rotation; an open subscription does not
// oracle burned tokens; a duplicated header spelling still trips
// the decoy; profile copies of BURNED/FP do not strip the real
// records; an UNTIL-only save does not silently cancel a pending
// escape.
func TestBugfix7HoneypotP3s(t *testing.T) {
	bugfix7Unset(t, "ACCESS_TOKEN", "SUB_TOKEN", "HONEYPOT_TOKEN",
		"NOTIFY_ON", "TG_NOTIFY")
	resetHoneypotAlertGate()
	defer resetHoneypotAlertGate()
	now := time.Now()
	until := strconv.FormatInt(now.Add(time.Hour).Unix(), 10)
	s := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN":            "current-token-123",
		"ACCESS_TOKEN_PREV":       "shared-decoy-12345",
		"ACCESS_TOKEN_PREV_UNTIL": until,
		"HONEYPOT_TOKEN":          "shared-decoy-12345",
	})
	if r := s.rotateOnHoneypotResult(now); r != rotateDone {
		t.Fatalf("rotation = %v", r)
	}
	if s.subTokenAcceptedInner("shared-decoy-12345") {
		t.Fatal("decoy=grace value still accepted after rotation")
	}
	// Open subscription: burned token is not an oracle.
	s2 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN_BURNED": tokenFingerprint("burned-open-1"),
	})
	if !s2.subTokenAcceptedInner("burned-open-1") ||
		!s2.subTokenAcceptedInner("anything") {
		t.Fatal("open subscription oracles burned tokens")
	}
	// Duplicated x-sub-token header arrives comma-joined.
	s3 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN":   "current-token-123",
		"HONEYPOT_TOKEN": "decoy-token-12345",
	})
	if s3.subTokensAccepted([]string{"decoy-token-12345, decoy-token-12345"},
		"192.0.2.1") {
		t.Fatal("duplicated decoy header accepted")
	}
	if got := s3.getEnv("HONEYPOT_TOKEN", ""); got == "decoy-token-12345" {
		t.Fatal("duplicated decoy header did not trip rotation")
	}
	// Profile exact copies of BURNED/FP must not strip the real
	// records on the next persist.
	burned := tokenFingerprint("burned-profile-1")
	fp := tokenFingerprint("old-panel-1")
	s4 := bugfix3State(t, nil)
	bugfix2WriteSettings(t, s4, "ACCESS_TOKEN_ROTATED=1\n"+
		"ACCESS_TOKEN=rotated-token-123\n"+
		"ACCESS_TOKEN_BURNED="+burned+"\n"+
		"ACCESS_TOKEN_PANEL_FP="+fp+"\n", false)
	s4.loadProfileAndEnvFile(`{"ACCESS_TOKEN_BURNED":"` + burned +
		`","ACCESS_TOKEN_PANEL_FP":"` + fp + `"}`)
	if err := s4.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s4, "")
	if !strings.Contains(plain, "ACCESS_TOKEN_BURNED="+burned) ||
		!strings.Contains(plain, "ACCESS_TOKEN_PANEL_FP="+fp) {
		t.Fatalf("profile copy stripped burned/FP records:\n%s", plain)
	}
	// UNTIL-only save while escape is pending: escape proceeds
	// (panel token wins), it is not silently cancelled.
	bugfix2SetEnv(t, "ACCESS_TOKEN", "fresh-panel-token-9")
	s5 := bugfix3State(t, nil)
	bugfix2WriteSettings(t, s5, "ACCESS_TOKEN_ROTATED=1\n"+
		"ACCESS_TOKEN=rotated-token-123\n"+
		"ACCESS_TOKEN_PREV=grace-token-12345\n"+
		"ACCESS_TOKEN_PREV_UNTIL="+until+"\n"+
		"HONEYPOT_TOKEN=decoy-token-12345\n"+
		"ACCESS_TOKEN_PANEL_FP="+fp+"\n", false)
	s5.loadProfileAndEnvFile("")
	// Boot escape already retired the set; rebuild the pending
	// shape in memory+disk without a boot retire to judge the
	// save itself.
	s5.mu.Lock()
	s5.envOverrides["ACCESS_TOKEN_ROTATED"] = "1"
	s5.envOverrides["ACCESS_TOKEN"] = "rotated-token-123"
	s5.envOverrides["ACCESS_TOKEN_PREV"] = "grace-token-12345"
	s5.envOverrides["ACCESS_TOKEN_PREV_UNTIL"] = until
	s5.envOverrides["HONEYPOT_TOKEN"] = "decoy-token-12345"
	s5.envOverrides["ACCESS_TOKEN_PANEL_FP"] = fp
	s5.mu.Unlock()
	bugfix2WriteSettings(t, s5, "ACCESS_TOKEN_ROTATED=1\n"+
		"ACCESS_TOKEN=rotated-token-123\n"+
		"ACCESS_TOKEN_PREV=grace-token-12345\n"+
		"ACCESS_TOKEN_PREV_UNTIL="+until+"\n"+
		"HONEYPOT_TOKEN=decoy-token-12345\n"+
		"ACCESS_TOKEN_PANEL_FP="+fp+"\n", false)
	newUntil := strconv.FormatInt(now.Add(2*time.Hour).Unix(), 10)
	if _, err := s5.adminSave("secret", url.Values{
		"ACCESS_TOKEN_PREV_UNTIL": {newUntil},
	}); err != nil {
		t.Fatal(err)
	}
	if got := s5.getEnv("ACCESS_TOKEN", ""); got != "fresh-panel-token-9" {
		t.Fatalf("UNTIL-only save cancelled escape: ACCESS_TOKEN=%q", got)
	}
}

// team18 P3 bundle + team05 P3-4/P3-6: scope-mismatched logout
// without CSRF does not delete the session; a duplicated cookie
// with a planted invalid first value still finds the real
// session; re-login invalidates the presented old session; a
// managed secret clear is refused honestly; clearing ACCESS
// while filling a new grace token keeps the submitted UNTIL.
func TestBugfix7ConsoleP3s(t *testing.T) {
	bugfix7Unset(t, "ADMIN_PATH", "ADMIN_PASSWORD", "UDP_MASK_KEY",
		"HY2_OBFS_PWD", "ACCESS_TOKEN", "SUB_TOKEN")
	s := adminTestState(t)
	adminState.mu.Lock()
	adminState.successes = make(map[string]*adminFailure)
	adminState.mu.Unlock()
	defer adminState.dropAllSessions()
	adminID, _ := adminState.newSession("admin")
	secretBase := s.adminSecretPath()
	resp := driftRespond(t, s, "POST", secretBase+"/logout",
		"192.0.2.50:1",
		map[string]string{"Cookie": "driftline_admin=" + adminID}, "")
	_ = resp
	if adminState.session(adminID, "admin") == nil {
		t.Fatal("scope-mismatched logout without CSRF deleted session")
	}
	resp = driftRespond(t, s, "GET", "/admin", "192.0.2.50:1",
		map[string]string{"Cookie": "driftline_admin=deadbeef; driftline_admin=" + adminID}, "")
	if !strings.Contains(resp, "退出登录") {
		t.Fatalf("duplicated cookie hid the real session: %.200q", resp)
	}
	resp = driftRespond(t, s, "POST", "/admin/login", "192.0.2.50:1",
		map[string]string{"Cookie": "driftline_admin=" + adminID},
		"password="+url.QueryEscape(adminDefaultPassword))
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("re-login = %q", statusLine(resp))
	}
	if adminState.session(adminID, "admin") != nil {
		t.Fatal("old session survived re-login")
	}
	// Managed secret clear refused honestly.
	bugfix2SetEnv(t, "HY2_OBFS_PWD", "panel-mask-secret")
	s2 := bugfix3State(t, map[string]string{"HY2_OBFS_PWD": "panel-mask-secret"})
	if _, err := s2.adminSave("secret", url.Values{
		"UDP_MASK_KEY":        {"panel-mask-secret"},
		"UDP_MASK_KEY__clear": {"1"},
	}); err == nil {
		t.Fatal("managed UDP_MASK_KEY clear silently reported success")
	}
	// Clear ACCESS + fill new grace in one save keeps UNTIL.
	until := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	s3 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN":            "current-token-123",
		"ACCESS_TOKEN_PREV":       "old-grace-12345",
		"ACCESS_TOKEN_PREV_UNTIL": until,
	})
	bugfix2WriteSettings(t, s3, "ACCESS_TOKEN=current-token-123\n"+
		"ACCESS_TOKEN_PREV=old-grace-12345\n"+
		"ACCESS_TOKEN_PREV_UNTIL="+until+"\n", false)
	if _, err := s3.adminSave("secret", url.Values{
		"ACCESS_TOKEN":            {"current-token-123"},
		"ACCESS_TOKEN__clear":     {"1"},
		"ACCESS_TOKEN_PREV":       {"new-grace-12345"},
		"ACCESS_TOKEN_PREV_UNTIL": {until},
	}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s3, "")
	if !strings.Contains(plain, "ACCESS_TOKEN_PREV=new-grace-12345") ||
		!strings.Contains(plain, "ACCESS_TOKEN_PREV_UNTIL="+until) {
		t.Fatalf("clear-access cascade ate new grace UNTIL:\n%s", plain)
	}
}
