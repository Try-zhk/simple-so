package main

// Regression tests for bug-fix6 group A (admin/industrial/settings):
// profile layer must not press console ownership/tombstones/rotation,
// provenance for the six internal keys, empty-settings marker,
// filter stock copies, latent tunnel pin bypasses, OFFLINE latent /
// connector close, alias-spelling clears, escape in snapshot-only
// form, UNTIL caps, decoy promotion, inflight bound, password-change
// session epoch, and all-channel path collisions. Shapes mirror
// production: sealed settings files, profile JSON blobs, snapshot
// registry entries, whole-form adminSave submissions.

import (
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func bugfix6Unset(t *testing.T, keys ...string) {
	t.Helper()
	for _, k := range keys {
		bugfix2UnsetEnv(t, k)
	}
}

// Profile (launcher defaults blob) fills only keys the settings
// layer did not decide: tombstones, ownership markers, the password
// hash and the rotated set survive a stale profile; internal keys
// are never minted by profile; nested values are skipped and
// lowercase spellings normalised.
func TestBugfix6ProfileDoesNotPressSettings(t *testing.T) {
	bugfix6Unset(t, "ACCESS_TOKEN", "SUB_TOKEN", "HONEYPOT_TOKEN",
		"ACCESS_TOKEN_PREV", "NOTIFY_TOKEN", "TG_BOT_TOKEN",
		"TUNNEL_SECRET", "ARGO_AUTH", "ADMIN_PASSWORD", "NODE_PREFIX")
	s := bugfix3State(t, nil)
	until := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	bugfix2WriteSettings(t, s, strings.Join([]string{
		"RELAY_CONSOLE=1",
		"TUNNEL_SECRET=console-tunnel-secret",
		"NOTIFY_CONSOLE=1",
		"NOTIFY_TOKEN=console-notify-secret",
		"ACCESS_TOKEN_ROTATED=1",
		"ACCESS_TOKEN=rotated-token-123",
		"ACCESS_TOKEN_PREV=",
		"ACCESS_TOKEN_PREV_UNTIL=" + until,
		"HONEYPOT_TOKEN=",
		"ACCESS_TOKEN_BURNED=" + tokenFingerprint("burned-grace-1"),
		"ACCESS_TOKEN_PANEL_FP=" + tokenFingerprint("old-panel-1"),
		"ADMIN_PASSWORD_HASH=scrypt$c2FsdA==$aGFzaA==",
		"",
	}, "\n"), false)
	profile := `{
		"ACCESS_TOKEN":"old-panel-token-1",
		"ACCESS_TOKEN_PREV":"burned-grace-1",
		"HONEYPOT_TOKEN":"old-decoy-12345",
		"ACCESS_TOKEN_ROTATED":"0",
		"RELAY_CONSOLE":"0",
		"NOTIFY_TOKEN":"profile-notify-secret",
		"TUNNEL_SECRET":"profile-tunnel-secret",
		"ADMIN_PASSWORD_HASH":"scrypt$cHJvZmlsZQ==$aGFzaA==",
		"ACCESS_TOKEN_BURNED":"deadbeef",
		"node_prefix":"profile-prefix",
		"SIM_LEVEL":{"nested":true},
		"SIM_MAX":[1,2]
	}`
	s.loadProfileAndEnvFile(profile)
	if got := s.getEnv("ACCESS_TOKEN", ""); got != "rotated-token-123" {
		t.Fatalf("profile pressed rotated token: %q", got)
	}
	if got := s.getEnv("ACCESS_TOKEN_PREV", ""); got != "" {
		t.Fatalf("profile revived tombstoned grace: %q", got)
	}
	if got := s.getEnv("HONEYPOT_TOKEN", ""); got != "" {
		t.Fatalf("profile revived tombstoned decoy: %q", got)
	}
	if s.subTokenAcceptedInner("burned-grace-1") {
		t.Fatal("burned grace accepted via profile revival")
	}
	if state, stored := s.adminPasswordState(); state != "hash" ||
		stored != "scrypt$c2FsdA==$aGFzaA==" {
		t.Fatalf("profile pressed password hash: %q %q", state, stored)
	}
	if !s.relayConsoleOwned() || !s.notifyConsoleOwned() || !s.rotationOwned() {
		t.Fatal("profile killed an ownership marker")
	}
	if got := s.getEnv("TUNNEL_SECRET", ""); got != "console-tunnel-secret" {
		t.Fatalf("profile pressed relay secret: %q", got)
	}
	if got := s.getEnv("NOTIFY_TOKEN", ""); got != "console-notify-secret" {
		t.Fatalf("profile pressed notify secret: %q", got)
	}
	if got := s.getEnv("NODE_PREFIX", ""); got != "profile-prefix" {
		t.Fatalf("profile fill (lowercase normalised) missing: %q", got)
	}
	if _, ok := s.envOverrides["SIM_LEVEL"]; ok {
		t.Fatal("nested profile value entered merged view")
	}
	if _, ok := s.envOverrides["SIM_MAX"]; ok {
		t.Fatal("array profile value entered merged view")
	}
}

// The six internal keys get provenance too: stock copies from the
// profile/environ layers are neither healed into a lost settings
// file nor kept when an old build sealed them.
func TestBugfix6ProvenanceSixKeys(t *testing.T) {
	bugfix6Unset(t, "ACCESS_TOKEN", "SUB_TOKEN", "ADMIN_PASSWORD")
	stock := map[string]string{
		"ADMIN_PASSWORD_HASH":   "scrypt$c3RvY2s=$aGFzaA==",
		"RELAY_CONSOLE":         "1",
		"NOTIFY_CONSOLE":        "1",
		"ACCESS_TOKEN_ROTATED":  "1",
		"ACCESS_TOKEN_BURNED":   tokenFingerprint("stock-burned-1"),
		"ACCESS_TOKEN_PANEL_FP": tokenFingerprint("stock-panel-1"),
	}
	// Heal path: disk layer lost, memory holds only stock copies.
	s := bugfix3State(t, map[string]string{})
	for k, v := range stock {
		s.mu.Lock()
		s.envOverrides[k] = v
		s.mu.Unlock()
	}
	noteProfileSnapshotKeys(s, stock)
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for k := range stock {
		if strings.Contains(plain, k+"=") {
			t.Fatalf("heal adopted stock %s:\n%s", k, plain)
		}
	}
	// Filter path: an old build sealed the stock copies.
	s2 := bugfix3State(t, map[string]string{})
	for k, v := range stock {
		s2.mu.Lock()
		s2.envOverrides[k] = v
		s2.mu.Unlock()
	}
	noteProfileSnapshotKeys(s2, stock)
	var lines []string
	for k, v := range stock {
		lines = append(lines, k+"="+v)
	}
	bugfix2WriteSettings(t, s2, strings.Join(lines, "\n")+"\n", false)
	if err := s2.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain = bugfix2SettingsPlain(t, s2, "")
	for k := range stock {
		if strings.Contains(plain, k+"=") {
			t.Fatalf("filter kept stock %s:\n%s", k, plain)
		}
	}
}

// Clearing every setting writes a non-empty sealed file (version
// marker), so boot/classic first-non-empty readers cannot fall
// back to stale legacy files; the marker leaves once real keys
// return.
func TestBugfix6EmptySettingsMarker(t *testing.T) {
	s := bugfix3State(t, map[string]string{"SIM_LEVEL": "quiet"})
	bugfix2WriteSettings(t, s, "SIM_LEVEL=quiet\n", false)
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": ""}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "SETTINGS_VERSION=1") {
		t.Fatalf("empty settings sealed without marker:\n%q", plain)
	}
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "normal"}); err != nil {
		t.Fatal(err)
	}
	plain = bugfix2SettingsPlain(t, s, "")
	if strings.Contains(plain, "SETTINGS_VERSION") ||
		!strings.Contains(plain, "SIM_LEVEL=normal") {
		t.Fatalf("marker outlived real keys:\n%s", plain)
	}
}

// Filter strips stock copies in the default branch too: profile
// copies, compiled-default copies, and alias spellings shadowed by
// a canonical settings entry.
func TestBugfix6FilterStockCopies(t *testing.T) {
	bugfix6Unset(t, "API_PATH", "SUB_PATH", "EDGE_HOST", "CFIP",
		"ACCESS_TOKEN", "SUB_TOKEN")
	setBuildDefault("EDGE_HOST", "default-edge.example.com")
	defer setBuildDefault("EDGE_HOST", "")
	s := bugfix3State(t, map[string]string{
		"API_PATH":     "profile-sub-path",
		"EDGE_HOST":    "default-edge.example.com",
		"ACCESS_TOKEN": "console-token-123",
		"SUB_TOKEN":    "alias-stock-token",
	})
	noteProfileSnapshotKeys(s, map[string]string{"API_PATH": "profile-sub-path"})
	bugfix2WriteSettings(t, s, "API_PATH=profile-sub-path\n"+
		"EDGE_HOST=default-edge.example.com\n"+
		"ACCESS_TOKEN=console-token-123\n"+
		"SUB_TOKEN=alias-stock-token\n", false)
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, banned := range []string{"profile-sub-path",
		"default-edge.example.com", "alias-stock-token", "SUB_TOKEN="} {
		if strings.Contains(plain, banned) {
			t.Fatalf("filter kept stock copy %q:\n%s", banned, plain)
		}
	}
	if !strings.Contains(plain, "ACCESS_TOKEN=console-token-123") {
		t.Fatalf("filter dropped genuine console token:\n%s", plain)
	}
}

// Mode on/quick/fixed plus an explicit TUNNEL_ENABLE=0: clearing
// the credential pair must not pin the tunnel back on.
func TestBugfix6PairClearModeEnable0NoPin(t *testing.T) {
	bugfix6Unset(t, "TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST",
		"TUNNEL_MODE", "OFFLINE_MODE", "DISABLE_ARGO", "ARGO_AUTH",
		"ARGO_DOMAIN")
	for _, mode := range []string{"quick", "fixed", "on"} {
		s := bugfix3State(t, map[string]string{
			"TUNNEL_MODE":   mode,
			"TUNNEL_ENABLE": "0",
			"TUNNEL_SECRET": "fixed-token-123",
			"PUBLIC_HOST":   "fixed.example.com",
		})
		bugfix2WriteSettings(t, s, "TUNNEL_MODE="+mode+"\n"+
			"TUNNEL_ENABLE=0\nTUNNEL_SECRET=fixed-token-123\n"+
			"PUBLIC_HOST=fixed.example.com\n", false)
		formMode := mode
		if formMode == "on" {
			formMode = "quick" // the form normalises on -> quick
		}
		// Submit the toggle exactly as the form displays it
		// (heying: mode outranks the old switch name, so it
		// displays on; small/big: explicit 0 displays off).
		formEnable := s.adminFieldCurrent(
			adminField{key: "TUNNEL_ENABLE", kind: "toggle"})
		if _, err := s.adminSave("secret", url.Values{
			"TUNNEL_ENABLE":        {formEnable},
			"TUNNEL_MODE":          {formMode},
			"TUNNEL_SECRET":        {"fixed-token-123"},
			"TUNNEL_SECRET__clear": {"1"},
			"PUBLIC_HOST":          {"fixed.example.com"},
		}); err != nil {
			t.Fatalf("mode %s: %v", mode, err)
		}
		plain := bugfix2SettingsPlain(t, s, "")
		if strings.Contains(plain, "TUNNEL_ENABLE=1") {
			t.Fatalf("mode %s + enable=0 pair clear pinned tunnel on:\n%s",
				mode, plain)
		}
		// The latent pin's harm: once the mode is later cleared,
		// a pinned enable=1 would resurrect the tunnel. With
		// the mode gone the explicit enable=0 must rule.
		s.mu.Lock()
		s.envOverrides["TUNNEL_MODE"] = ""
		s.mu.Unlock()
		if s.tunnelRequested() {
			t.Fatalf("mode %s: tunnel requested after explicit-off clear", mode)
		}
	}
}

// OFFLINE hides nothing: a stored TUNNEL_ENABLE=1 shows as on in
// the form (with the hard-off note) and can be cleared while
// offline, so lifting OFFLINE does not resurrect it.
func TestBugfix6OfflineLatentEnable(t *testing.T) {
	bugfix6Unset(t, "TUNNEL_ENABLE", "TUNNEL_MODE", "OFFLINE_MODE",
		"DISABLE_ARGO", "TUNNEL_SECRET", "PUBLIC_HOST")
	s := bugfix3State(t, map[string]string{
		"OFFLINE_MODE": "1", "TUNNEL_ENABLE": "1",
	})
	f := adminField{key: "TUNNEL_ENABLE", kind: "toggle"}
	if got := s.adminFieldCurrent(f); got != "1" {
		t.Fatalf("offline form hides stored enable: current=%q", got)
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
	if s.tunnelRequested() {
		t.Fatal("latent enable resurrected after offline lifted")
	}
	// Toggling on under OFFLINE is visible on redisplay, not latent.
	s2 := bugfix3State(t, map[string]string{"OFFLINE_MODE": "1"})
	if _, err := s2.adminSave("secret", url.Values{
		"OFFLINE_MODE": {"1"}, "TUNNEL_ENABLE": {"1"},
	}); err != nil {
		t.Fatal(err)
	}
	if got := s2.adminFieldCurrent(f); got != "1" {
		t.Fatalf("toggle-on under offline not visible: current=%q", got)
	}
	if s2.tunnelRequested() {
		t.Fatal("offline tunnel requested")
	}
}

// Saving OFFLINE_MODE=1 alone closes the connector now (relay.want
// off), not at some later restart.
func TestBugfix6OfflineSaveClosesConnector(t *testing.T) {
	bugfix6Unset(t, "TUNNEL_ENABLE", "TUNNEL_MODE", "OFFLINE_MODE",
		"DISABLE_ARGO", "TUNNEL_SECRET", "PUBLIC_HOST")
	s := bugfix3State(t, map[string]string{"TUNNEL_ENABLE": "1"})
	if _, err := s.adminSave("secret", url.Values{
		"OFFLINE_MODE": {"1"},
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(s.runtimeDir, relayWantName))
	if err != nil {
		t.Fatalf("offline save wrote no relay.want: %v", err)
	}
	if !strings.HasPrefix(string(raw), "off") {
		t.Fatalf("offline save relay.want = %q, want off", raw)
	}
}

// Clearing a secret also removes its alias-spelling stock entries
// from disk and memory; the value cannot resurrect through the
// alias, and clearing the access token clears its grace slots.
func TestBugfix6AliasClear(t *testing.T) {
	bugfix6Unset(t, "UDP_MASK_KEY", "HY2_OBFS_PWD", "NOTIFY_TOKEN",
		"TG_BOT_TOKEN", "ACCESS_TOKEN", "SUB_TOKEN")
	s := bugfix3State(t, map[string]string{
		"HY2_OBFS_PWD": "alias-mask-secret",
	})
	bugfix2WriteSettings(t, s, "HY2_OBFS_PWD=alias-mask-secret\n", false)
	if _, err := s.adminSave("secret", url.Values{
		"UDP_MASK_KEY":        {"alias-mask-secret"},
		"UDP_MASK_KEY__clear": {"1"},
	}); err != nil {
		t.Fatal(err)
	}
	if got := s.getEnv("UDP_MASK_KEY", ""); got != "" {
		t.Fatalf("alias mask key resurrected after clear: %q", got)
	}
	if plain := bugfix2SettingsPlain(t, s, ""); strings.Contains(plain, "alias-mask-secret") {
		t.Fatalf("alias secret left on disk:\n%s", plain)
	}

	s2 := bugfix3State(t, map[string]string{
		"NOTIFY_CONSOLE": "1",
		"NOTIFY_TOKEN":   "notify-secret-123",
		"TG_BOT_TOKEN":   "notify-secret-123",
	})
	bugfix2WriteSettings(t, s2, "NOTIFY_CONSOLE=1\n"+
		"NOTIFY_TOKEN=notify-secret-123\nTG_BOT_TOKEN=notify-secret-123\n", false)
	if _, err := s2.adminSave("secret", url.Values{
		"NOTIFY_TOKEN":        {"notify-secret-123"},
		"NOTIFY_TOKEN__clear": {"1"},
	}); err != nil {
		t.Fatal(err)
	}
	if plain := bugfix2SettingsPlain(t, s2, ""); strings.Contains(plain, "notify-secret-123") {
		t.Fatalf("notify alias secret left on disk:\n%s", plain)
	}

	until := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	s3 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN_ROTATED":    "1",
		"ACCESS_TOKEN":            "current-token-123",
		"SUB_TOKEN":               "alias-token-12345",
		"ACCESS_TOKEN_PREV":       "grace-token-12345",
		"ACCESS_TOKEN_PREV_UNTIL": until,
	})
	bugfix2WriteSettings(t, s3, "ACCESS_TOKEN_ROTATED=1\n"+
		"ACCESS_TOKEN=current-token-123\nSUB_TOKEN=alias-token-12345\n"+
		"ACCESS_TOKEN_PREV=grace-token-12345\n"+
		"ACCESS_TOKEN_PREV_UNTIL="+until+"\n", false)
	if _, err := s3.adminSave("secret", url.Values{
		"ACCESS_TOKEN":        {"current-token-123"},
		"ACCESS_TOKEN__clear": {"1"},
	}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s3, "")
	for _, banned := range []string{"alias-token-12345", "grace-token-12345"} {
		if strings.Contains(plain, banned) {
			t.Fatalf("access clear left %q on disk:\n%s", banned, plain)
		}
	}
	if s3.subTokenAcceptedInner("grace-token-12345") &&
		s3.getEnv("ACCESS_TOKEN", "") != "" {
		t.Fatal("grace token survived access clear")
	}
}

// Escape in the snapshot-only shape (classic file header /
// late-setenv): the fresh panel token stays the live credential,
// the subscription does not open to arbitrary tokens.
func TestBugfix6EscapeSnapshotOnly(t *testing.T) {
	bugfix6Unset(t, "ACCESS_TOKEN", "SUB_TOKEN", "HONEYPOT_TOKEN",
		"ACCESS_TOKEN_PREV")
	s := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN": "fresh-panel-token-9",
	})
	// Boot snapshot captured the panel token, then settings loaded
	// the rotated set over it and the live environ was scrubbed.
	noteEnvironSnapshotKeys(s, map[string]bool{"ACCESS_TOKEN": true})
	until := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	s.mu.Lock()
	s.envOverrides["ACCESS_TOKEN_ROTATED"] = "1"
	s.envOverrides["ACCESS_TOKEN"] = "rotated-token-123"
	s.envOverrides["ACCESS_TOKEN_PREV"] = "burned-grace-1"
	s.envOverrides["ACCESS_TOKEN_PREV_UNTIL"] = until
	s.envOverrides["HONEYPOT_TOKEN"] = "rotated-decoy-123"
	s.envOverrides["ACCESS_TOKEN_PANEL_FP"] = tokenFingerprint("old-panel-1")
	s.envOverrides["ACCESS_TOKEN_BURNED"] = tokenFingerprint("burned-grace-1")
	s.mu.Unlock()
	bugfix2WriteSettings(t, s, "ACCESS_TOKEN_ROTATED=1\n"+
		"ACCESS_TOKEN=rotated-token-123\n"+
		"ACCESS_TOKEN_PREV=burned-grace-1\n"+
		"ACCESS_TOKEN_PREV_UNTIL="+until+"\n"+
		"HONEYPOT_TOKEN=rotated-decoy-123\n"+
		"ACCESS_TOKEN_PANEL_FP="+tokenFingerprint("old-panel-1")+"\n"+
		"ACCESS_TOKEN_BURNED="+tokenFingerprint("burned-grace-1")+"\n", false)
	s.retireRotationEscapeAtBoot()
	if got := s.getEnv("ACCESS_TOKEN", ""); got != "fresh-panel-token-9" {
		t.Fatalf("snapshot escape lost panel token: %q", got)
	}
	if s.subTokenAcceptedInner("anything-at-all") ||
		s.subTokenAcceptedInner("") {
		t.Fatal("snapshot escape opened the subscription")
	}
	if !s.subTokenAcceptedInner("fresh-panel-token-9") {
		t.Fatal("fresh panel token not accepted after escape")
	}
	if s.subTokenAcceptedInner("burned-grace-1") {
		t.Fatal("burned grace accepted after snapshot escape")
	}
}

// UNTIL caps: rotation caps shifted/retained grace at 24h,
// honeypot-only rotation clears grace slots, overflow deadlines
// never accept, and the console refuses far-future deadlines.
func TestBugfix6UntilCaps(t *testing.T) {
	bugfix6Unset(t, "ACCESS_TOKEN", "SUB_TOKEN", "HONEYPOT_TOKEN")
	now := time.Now()
	far := "4102444800" // 2100-01-01
	s := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN":            "current-token-123",
		"ACCESS_TOKEN_PREV":       "grace-token-12345",
		"ACCESS_TOKEN_PREV_UNTIL": far,
		"HONEYPOT_TOKEN":          "decoy-token-12345",
	})
	if r := s.rotateOnHoneypotResult(now); r != rotateDone {
		t.Fatalf("rotation = %v", r)
	}
	until2, err := strconv.ParseInt(s.getEnv("ACCESS_TOKEN_PREV2_UNTIL", ""), 10, 64)
	if err != nil || until2 > now.Add(24*time.Hour+time.Minute).Unix() {
		t.Fatalf("shifted grace deadline not capped: %q", s.getEnv("ACCESS_TOKEN_PREV2_UNTIL", ""))
	}
	if tokenBurned(s, "grace-token-12345") != true {
		t.Fatal("grace token not burned by rotation")
	}

	// Honeypot-only (no current token): grace slots cleared.
	s2 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN_PREV":       "grace-token-12345",
		"ACCESS_TOKEN_PREV_UNTIL": far,
		"HONEYPOT_TOKEN":          "decoy-token-12345",
	})
	if r := s2.rotateOnHoneypotResult(now); r != rotateHoneypotOnly {
		t.Fatalf("honeypot-only rotation = %v", r)
	}
	if got := s2.getEnv("ACCESS_TOKEN_PREV", ""); got != "" {
		t.Fatalf("honeypot-only left grace slot: %q", got)
	}
	s2.mu.Lock()
	s2.envOverrides["ACCESS_TOKEN"] = "new-current-token"
	s2.mu.Unlock()
	if s2.subTokenAcceptedInner("grace-token-12345") {
		t.Fatal("burned grace accepted after honeypot-only rotation")
	}

	// Overflow deadline: parse error means no grace, not forever.
	s3 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN":            "current-token-123",
		"ACCESS_TOKEN_PREV":       "grace-token-12345",
		"ACCESS_TOKEN_PREV_UNTIL": "99999999999999999999",
	})
	if s3.subTokenAcceptedInner("grace-token-12345") {
		t.Fatal("overflow UNTIL accepted as permanent grace")
	}

	// Console refuses a far-future deadline honestly.
	s4 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN": "current-token-123",
	})
	if _, err := s4.adminSave("secret", url.Values{
		"ACCESS_TOKEN_PREV":       {"grace-token-12345"},
		"ACCESS_TOKEN_PREV_UNTIL": {far},
	}); err == nil {
		t.Fatal("console accepted year-2100 grace deadline")
	}
}

// A panel token equal to the live decoy is not an escape: the
// decoy must never be promoted to the real credential.
func TestBugfix6DecoyNotPromotedByEscape(t *testing.T) {
	bugfix2SetEnv(t, "ACCESS_TOKEN", "live-decoy-12345")
	bugfix6Unset(t, "SUB_TOKEN")
	s := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN_ROTATED":  "1",
		"ACCESS_TOKEN":          "rotated-token-123",
		"HONEYPOT_TOKEN":        "live-decoy-12345",
		"ACCESS_TOKEN_PANEL_FP": tokenFingerprint("old-panel-1"),
	})
	if s.rotationEscape(nil, nil) {
		t.Fatal("panel token equal to live decoy counted as escape")
	}
}

// Inflight entries die with their attempt; the locking failure
// still carries a delay.
func TestBugfix6InflightBounded(t *testing.T) {
	g := &adminGuard{
		sessions:  make(map[string]*adminSession),
		failures:  make(map[string]*adminFailure),
		inflight:  make(map[string]int),
		successes: make(map[string]*adminFailure),
	}
	for i := 0; i < 2000; i++ {
		key := "192.0.2." + strconv.Itoa(i%250) + "." + strconv.Itoa(i) + "|secret"
		if g.beginLogin(key, "secret") {
			g.endLogin(key)
		}
	}
	if len(g.inflight) != 0 {
		t.Fatalf("inflight table kept %d zero entries", len(g.inflight))
	}
	var last int
	for i := 0; i < 5; i++ {
		last = g.recordFailure("198.51.100.9|secret", "secret")
	}
	if last == 0 {
		t.Fatal("locking failure reported zero delay count")
	}
	if !g.locked("198.51.100.9|secret", "secret") {
		t.Fatal("failure budget did not lock")
	}
}

// Password change epoch: a login verified before dropAllSessions
// cannot mint a session after it; sessions also have an absolute
// lifetime cap.
func TestBugfix6SessionEpoch(t *testing.T) {
	g := &adminGuard{
		sessions:  make(map[string]*adminSession),
		failures:  make(map[string]*adminFailure),
		inflight:  make(map[string]int),
		successes: make(map[string]*adminFailure),
	}
	ok, epoch := g.beginLoginEpoch("192.0.2.1|secret", "secret")
	if !ok {
		t.Fatal("beginLoginEpoch refused")
	}
	g.endLogin("192.0.2.1|secret")
	oldID, _ := g.newSession("secret")
	g.dropAllSessions() // password change
	if g.session(oldID, "secret") != nil {
		t.Fatal("pre-change session survived drop")
	}
	if id, sess := g.newSessionEpoch("secret", epoch); id != "" || sess != nil {
		t.Fatal("in-flight login minted a session across password change")
	}
	id, sess := g.newSession("secret")
	if id == "" || sess == nil {
		t.Fatal("post-change session mint failed")
	}
	sess.created = time.Now().Add(-25 * time.Hour)
	sess.expires = time.Now().Add(time.Hour)
	if g.session(id, "secret") != nil {
		t.Fatal("session outlived absolute lifetime cap")
	}
}

// Path collisions consider every channel path, not only the
// active one (heying single mode), for both the operator door
// and the subscription path; a CHANNEL switch that would collide
// with the configured door is refused at save time.
func TestBugfix6AllChannelPathCollisions(t *testing.T) {
	bugfix6Unset(t, "ADMIN_PATH", "API_PATH", "SUB_PATH")
	s := bugfix3State(t, map[string]string{"SEED_MODE": "0"})
	paths := adminReservedWSPaths(s)
	if len(paths) == 0 {
		t.Fatal("no reserved WS paths")
	}
	hasChannelField := false
	for _, f := range adminFields("secret") {
		if f.key == "CHANNEL_PROTOCOL" {
			hasChannelField = true
		}
	}
	// Dual-state union (hunt9 team18): fixed three plus
	// seed-derived three, so a seed toggle cannot land a
	// channel on the door.
	if hasChannelField && len(paths) != 6 {
		t.Fatalf("heying reserved paths = %v, want dual-state six", paths)
	}
	for _, p := range paths {
		if problem := s.adminPathProblem(p); problem == "" {
			t.Fatalf("ADMIN_PATH %q not flagged as channel collision", p)
		}
		if _, err := s.validateAdminFieldValue(
			adminField{key: "API_PATH", label: "订阅路径"},
			strings.TrimLeft(p, "/")); err == nil {
			t.Fatalf("API_PATH %q not flagged as channel collision", p)
		}
	}
	if hook := reachHookPath(s); hook != "" {
		if _, err := s.validateAdminFieldValue(
			adminField{key: "API_PATH", label: "订阅路径"},
			strings.TrimLeft(hook, "/")); err == nil {
			t.Fatalf("API_PATH %q not flagged as hook collision", hook)
		}
		if problem := s.adminPathProblem(hook); problem == "" {
			t.Fatalf("ADMIN_PATH %q not flagged as hook collision", hook)
		}
	}
	if hasChannelField {
		s2 := bugfix3State(t, map[string]string{
			"SEED_MODE": "0", "ADMIN_PATH": paths[len(paths)-1],
		})
		bugfix2SetEnv(t, "ADMIN_PATH", paths[len(paths)-1])
		if _, err := s2.adminSave("secret", url.Values{
			"CHANNEL_PROTOCOL": {"vless"},
		}); err == nil {
			t.Fatal("CHANNEL switch into door collision saved silently")
		}
	}
}

// A no-change save heals a lost settings file from memory instead
// of reporting success over the loss.
func TestBugfix6NoChangeSaveHealsLostFile(t *testing.T) {
	bugfix6Unset(t, "TUNNEL_SECRET", "ARGO_AUTH", "ADMIN_PASSWORD")
	s := bugfix3State(t, map[string]string{
		"ADMIN_PASSWORD_HASH": "scrypt$c2FsdA==$aGFzaA==",
		"RELAY_CONSOLE":       "1",
		"TUNNEL_SECRET":       "console-tunnel-secret",
		"PUBLIC_HOST":         "fixed.example.com",
	})
	// No settings file on disk at all.
	if err := s.cleanSettingsIfContaminated(); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "ADMIN_PASSWORD_HASH=scrypt$") ||
		!strings.Contains(plain, "TUNNEL_SECRET=console-tunnel-secret") {
		t.Fatalf("no-change save did not heal lost settings:\n%s", plain)
	}
}

// Honeypot P3s: whitespace decoy trips, reburned fingerprints move
// to the tail so pruning cannot resurrect them, uppercase stored
// fingerprints still match.
func TestBugfix6HoneypotP3s(t *testing.T) {
	bugfix6Unset(t, "ACCESS_TOKEN", "SUB_TOKEN", "NOTIFY_ON")
	resetHoneypotAlertGate()
	defer resetHoneypotAlertGate()
	now := time.Now()
	s := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN":   "current-token-123",
		"HONEYPOT_TOKEN": "decoy-token-12345",
	})
	if !s.checkHoneypot("  decoy-token-12345  ") {
		t.Fatal("whitespace-padded decoy did not trip")
	}
	// Reburn refresh: grace fingerprint at the head of a full table.
	var fps []string
	fps = append(fps, tokenFingerprint("grace-token-12345"))
	for i := 0; i < 31; i++ {
		fps = append(fps, tokenFingerprint("old-burned-"+strconv.Itoa(i)))
	}
	s2 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN":             "current-token-123",
		"ACCESS_TOKEN_PREV2":       "grace-token-12345",
		"ACCESS_TOKEN_PREV2_UNTIL": strconv.FormatInt(now.Add(time.Hour).Unix(), 10),
		"HONEYPOT_TOKEN":           "decoy-token-12345",
		"ACCESS_TOKEN_BURNED":      strings.Join(fps, ","),
	})
	if r := s2.rotateOnHoneypotResult(now); r != rotateDone {
		t.Fatalf("rotation = %v", r)
	}
	if !tokenBurned(s2, "grace-token-12345") {
		t.Fatal("reburned fingerprint pruned from full table")
	}
	s3 := bugfix3State(t, map[string]string{
		"ACCESS_TOKEN_BURNED": strings.ToUpper(tokenFingerprint("burned-x-123")),
	})
	if !tokenBurned(s3, "burned-x-123") {
		t.Fatal("uppercase stored fingerprint not recognised")
	}
}

// UUID clear honesty: managed (panel) UUID clear is refused, an
// invalid stock entry can be cleared back to the derived identity.
func TestBugfix6UUIDClearHonesty(t *testing.T) {
	bugfix2SetEnv(t, "UUID", "123e4567-e89b-42d3-a456-426614174000")
	s := bugfix3State(t, nil)
	if _, err := s.adminSave("secret", url.Values{
		"UUID": {"123e4567-e89b-42d3-a456-426614174000"}, "UUID__clear": {"1"},
	}); err == nil {
		t.Fatal("managed UUID clear silently reported success")
	}
	bugfix2UnsetEnv(t, "UUID")
	s2 := bugfix3State(t, map[string]string{"UUID": "not-a-uuid-stock"})
	bugfix2WriteSettings(t, s2, "UUID=not-a-uuid-stock\n", false)
	if _, err := s2.adminSave("secret", url.Values{
		"UUID": {"not-a-uuid-stock"}, "UUID__clear": {"1"},
	}); err != nil {
		t.Fatalf("invalid stock UUID clear refused: %v", err)
	}
	if plain := bugfix2SettingsPlain(t, s2, ""); strings.Contains(plain, "not-a-uuid-stock") {
		t.Fatalf("invalid stock UUID left on disk:\n%s", plain)
	}
}
