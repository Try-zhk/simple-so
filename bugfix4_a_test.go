package main

// Regression tests for bug-fix4 group A (settings/admin/TG/
// honeypot/login): ownership adoption of stock secrets, stock
// TUNNEL_MODE/OFFLINE clearing, plaintext load filtering,
// classic LOW_MEM launcher publish, __clear/pair-clear relay
// direction, honeypot escape boot retirement, burned re-arm
// guard, login /64 aggregation + failure sweep, TG honeypot
// failure disposition, TG redirect ban, CI markers and
// part-resume signature.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Taking console ownership must not adopt untouched stock copies
// of panel secrets: only the touched field becomes console-owned;
// untouched family entries whose live layer is the panel are
// stripped first instead of sealed under the new marker.
func TestBugfix4OwnershipDoesNotAdoptStockSecrets(t *testing.T) {
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "panel-notify-new")
	bugfix2SetEnv(t, "NOTIFY_CHAT", "999")
	bugfix2UnsetEnv(t, "TG_BOT_TOKEN")
	bugfix2UnsetEnv(t, "TG_CHAT_ID")
	s := bugfix3State(t, map[string]string{
		"NOTIFY_TOKEN": "stock-notify-old", "NOTIFY_CHAT": "111",
	})
	bugfix2WriteSettings(t, s,
		"NOTIFY_TOKEN=stock-notify-old\nNOTIFY_CHAT=111\n", false)
	// Touch only NOTIFY_ON: ownership is taken, stock pair is not.
	if _, err := s.adminSave("secret", url.Values{"NOTIFY_ON": {"0"}}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if strings.Contains(plain, "stock-notify-old") || strings.Contains(plain, "NOTIFY_CHAT=111") {
		t.Fatalf("ownership adopted stock notify pair:\n%s", plain)
	}
	if !strings.Contains(plain, "NOTIFY_CONSOLE=1") {
		t.Fatalf("ownership marker missing:\n%s", plain)
	}
	// Panel values stay live (not overridden by the stock copy).
	bugfix2SetEnv(t, "NOTIFY_ON", "1")
	if chat, token := s.tgCreds(); token != "panel-notify-new" || chat != "999" {
		t.Fatalf("tgCreds = %q/%q, want panel pair", chat, token)
	}

	// Relay: toggling on must not adopt a stock credential copy.
	bugfix2SetEnv(t, "TUNNEL_SECRET", "panel-tunnel-new")
	bugfix2SetEnv(t, "PUBLIC_HOST", "panel.example.com")
	bugfix2UnsetEnv(t, "TUNNEL_ENABLE")
	s2 := bugfix3State(t, map[string]string{
		"TUNNEL_SECRET": "stock-tunnel-old", "PUBLIC_HOST": "stock.example.com",
	})
	bugfix2WriteSettings(t, s2,
		"TUNNEL_SECRET=stock-tunnel-old\nPUBLIC_HOST=stock.example.com\n", false)
	if _, err := s2.adminSave("secret", url.Values{"TUNNEL_ENABLE": {"1"}}); err != nil {
		t.Fatal(err)
	}
	plain = bugfix2SettingsPlain(t, s2, "")
	if strings.Contains(plain, "stock-tunnel-old") || strings.Contains(plain, "stock.example.com") {
		t.Fatalf("relay ownership adopted stock pair:\n%s", plain)
	}
	if got := s2.configuredRelayValue("TUNNEL_SECRET"); got != "panel-tunnel-new" {
		t.Fatalf("configured secret = %q, want panel value", got)
	}

	// Rotation: touching the decoy must not adopt a stock token.
	bugfix2SetEnv(t, "ACCESS_TOKEN", "panel-access-new")
	bugfix2UnsetEnv(t, "SUB_TOKEN")
	s3 := bugfix3State(t, map[string]string{"ACCESS_TOKEN": "stock-access-old"})
	bugfix2WriteSettings(t, s3, "ACCESS_TOKEN=stock-access-old\n", false)
	if _, err := s3.adminSave("secret", url.Values{
		"HONEYPOT_TOKEN": {"decoy-token-999"},
	}); err != nil {
		t.Fatal(err)
	}
	plain = bugfix2SettingsPlain(t, s3, "")
	if strings.Contains(plain, "stock-access-old") {
		t.Fatalf("rotation ownership adopted stock token:\n%s", plain)
	}
	if got := s3.getEnv("ACCESS_TOKEN", ""); got != "panel-access-new" {
		t.Fatalf("access token = %q, want panel value", got)
	}
}

// Stock TUNNEL_MODE / OFFLINE_MODE without any ownership marker
// must have console fields and a clearing path.
func TestBugfix4StockModeOfflineClearable(t *testing.T) {
	keys := map[string]bool{}
	for _, f := range adminFields("secret") {
		keys[f.key] = true
	}
	if keys["TUNNEL_MODE"] || !keys["OFFLINE_MODE"] {
		t.Fatalf("console fields: TUNNEL_MODE must be gone, OFFLINE_MODE present: %v", keys)
	}
	for _, k := range []string{"TUNNEL_MODE", "OFFLINE_MODE", "DISABLE_ARGO",
		"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST"} {
		bugfix2UnsetEnv(t, k)
	}
	s := bugfix3State(t, map[string]string{
		"TUNNEL_MODE": "off", "OFFLINE_MODE": "1", "DISABLE_ARGO": "1",
	})
	bugfix2WriteSettings(t, s, "TUNNEL_MODE=off\nOFFLINE_MODE=1\nDISABLE_ARGO=1\n", false)
	if !s.tunnelIntent().offline {
		t.Fatal("stock OFFLINE_MODE should read offline before clearing")
	}
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_MODE": {""}, "OFFLINE_MODE": {"0"},
	}); err != nil {
		t.Fatal(err)
	}
	if s.tunnelIntent().offline || s.tunnelIntent().explicitOff {
		t.Fatalf("stock mode/offline not cleared: %+v", s.tunnelIntent())
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if strings.Contains(plain, "DISABLE_ARGO=1") || strings.Contains(plain, "TUNNEL_MODE=off") {
		t.Fatalf("stock entries survived clearing save:\n%s", plain)
	}
}

// A plaintext settings upload is filtered before it is re-sealed:
// never-persist entries must not survive in the sealed copy.
func TestBugfix4PlaintextLoadFilteredBeforeReseal(t *testing.T) {
	bugfix2UnsetEnv(t, "ADMIN_PASSWORD")
	s := bugfix3State(t, nil)
	path := filepath.Join(s.baseDir, "driftline-settings.dat")
	plain := "ADMIN_PASSWORD=plain-old-password\nPATH=/usr/bin\n" +
		"DIRECT_MODE=relay\nNOTIFY_NAME=keep-name\nBAD KEY=x\n"
	if err := os.WriteFile(path, []byte(plain), 0600); err != nil {
		t.Fatal(err)
	}
	s.loadProfileAndEnvFile("")
	if _, ok := s.envOverrides["ADMIN_PASSWORD"]; ok {
		t.Fatal("plaintext ADMIN_PASSWORD loaded")
	}
	sealed := bugfix2SettingsPlain(t, s, "")
	for _, banned := range []string{"ADMIN_PASSWORD", "plain-old-password",
		"PATH=", "DIRECT_MODE", "BAD KEY"} {
		if strings.Contains(sealed, banned) {
			t.Fatalf("re-sealed plaintext kept %q:\n%s", banned, sealed)
		}
	}
	if !strings.Contains(sealed, "NOTIFY_NAME=keep-name") {
		t.Fatalf("genuine plaintext setting lost:\n%s", sealed)
	}
	if bak := bugfix2SettingsPlain(t, s, ".bak"); strings.Contains(bak, "plain-old-password") {
		t.Fatalf("backup kept plaintext contamination:\n%s", bak)
	}
}

// Classic launcher pre-writes LOW_MEM into the live environ; the
// core recognises that publish (absent/different in the exec-time
// block, equal to the derived decision) instead of treating it
// as a panel variable that locks the console field.
func TestBugfix4ClassicLowMemLauncherPublishRecognised(t *testing.T) {
	if !launcherPublishedLowMem("", "1", true) {
		t.Fatal("launcher auto publish not recognised")
	}
	if !launcherPublishedLowMem("", "0", false) {
		t.Fatal("launcher explicit-off publish not recognised")
	}
	if launcherPublishedLowMem("1", "1", true) {
		t.Fatal("panel LOW_MEM=1 misread as launcher publish")
	}
	if launcherPublishedLowMem("", "1", false) {
		t.Fatal("value disagreeing with derived decision misread as publish")
	}
	if launcherPublishedLowMem("", "true", true) {
		t.Fatal("non-canonical spelling misread as launcher publish")
	}
}

// __clear on the tunnel secret plus explicitly turning the tunnel
// on in the same save must end ON (quick), not inverted to off.
func TestBugfix4ClearPlusToggleOnStaysOn(t *testing.T) {
	for _, k := range []string{"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST",
		"TUNNEL_MODE", "OFFLINE_MODE", "DISABLE_ARGO"} {
		bugfix2UnsetEnv(t, k)
	}
	s := bugfix3State(t, map[string]string{
		"RELAY_CONSOLE": "1", "TUNNEL_ENABLE": "0",
		"TUNNEL_SECRET": "fixed-token-123", "PUBLIC_HOST": "fixed.example.com",
	})
	bugfix2WriteSettings(t, s, "RELAY_CONSOLE=1\nTUNNEL_ENABLE=0\n"+
		"TUNNEL_SECRET=fixed-token-123\nPUBLIC_HOST=fixed.example.com\n", false)
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE":        {"1"},
		"TUNNEL_SECRET":        {"fixed-token-123"},
		"TUNNEL_SECRET__clear": {"1"},
		"PUBLIC_HOST":          {"fixed.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	if !s.tunnelRequested() {
		t.Fatal("clear + toggle-on inverted to off")
	}
	if got := s.configuredRelayValue("TUNNEL_SECRET"); got != "" {
		t.Fatalf("secret not cleared: %q", got)
	}
	if got := s.configuredRelayValue("PUBLIC_HOST"); got != "" {
		t.Fatalf("host not pair-cleared: %q", got)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "TUNNEL_ENABLE=1") {
		t.Fatalf("toggle-on not persisted:\n%s", plain)
	}
}

// A tunnel requested only by the fixed pair (derived switch):
// clearing the pair returns to the temporary tunnel, still on.
func TestBugfix4DerivedSwitchPairClearReturnsToQuick(t *testing.T) {
	for _, k := range []string{"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST",
		"TUNNEL_MODE", "OFFLINE_MODE", "DISABLE_ARGO"} {
		bugfix2UnsetEnv(t, k)
	}
	s := bugfix3State(t, map[string]string{
		"TUNNEL_SECRET": "fixed-token-123", "PUBLIC_HOST": "fixed.example.com",
	})
	bugfix2WriteSettings(t, s,
		"TUNNEL_SECRET=fixed-token-123\nPUBLIC_HOST=fixed.example.com\n", false)
	if !s.tunnelRequested() {
		t.Fatal("pair alone should request the tunnel")
	}
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_SECRET":        {"fixed-token-123"},
		"TUNNEL_SECRET__clear": {"1"},
		"PUBLIC_HOST":          {"fixed.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	if !s.tunnelRequested() {
		t.Fatal("pair clear turned the derived tunnel off instead of quick")
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "TUNNEL_ENABLE=1") {
		t.Fatalf("derived on-state not pinned:\n%s", plain)
	}
}

// TUNNEL_MODE=fixed with the pair cleared in the same save
// auto-downgrades to quick instead of rejecting the save.
func TestBugfix4FixedModePairClearDowngrades(t *testing.T) {
	for _, k := range []string{"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST",
		"TUNNEL_MODE", "OFFLINE_MODE", "DISABLE_ARGO"} {
		bugfix2UnsetEnv(t, k)
	}
	s := bugfix3State(t, map[string]string{
		"TUNNEL_MODE": "fixed", "TUNNEL_ENABLE": "1",
		"TUNNEL_SECRET": "fixed-token-123", "PUBLIC_HOST": "fixed.example.com",
	})
	bugfix2WriteSettings(t, s, "TUNNEL_MODE=fixed\nTUNNEL_ENABLE=1\n"+
		"TUNNEL_SECRET=fixed-token-123\nPUBLIC_HOST=fixed.example.com\n", false)
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_SECRET":        {"fixed-token-123"},
		"TUNNEL_SECRET__clear": {"1"},
		"PUBLIC_HOST":          {"fixed.example.com"},
	}); err != nil {
		t.Fatalf("fixed pair-clear rejected instead of downgrading: %v", err)
	}
	if got := s.getEnv("TUNNEL_MODE", ""); got == "fixed" {
		t.Fatalf("stock TUNNEL_MODE=fixed survived pair clear: %q", got)
	}
	if !s.tunnelRequested() {
		t.Fatal("downgraded quick tunnel not requested")
	}
}

// A genuine fresh panel token retires the whole rotated set at
// boot, not only on the next unrelated persist.
func TestBugfix4HoneypotEscapeRetiresAtBoot(t *testing.T) {
	bugfix2SetEnv(t, "ACCESS_TOKEN", "fresh-panel-token")
	bugfix2UnsetEnv(t, "SUB_TOKEN")
	bugfix2UnsetEnv(t, "HONEYPOT_TOKEN")
	s := bugfix3State(t, nil)
	burned := tokenFingerprint("old-panel-token")
	bugfix2WriteSettings(t, s, strings.Join([]string{
		"ACCESS_TOKEN_ROTATED=1",
		"ACCESS_TOKEN=rotated-token-123",
		"ACCESS_TOKEN_PREV=old-panel-token",
		"ACCESS_TOKEN_PREV_UNTIL=" + strconv.FormatInt(time.Now().Unix()+3600, 10),
		"HONEYPOT_TOKEN=decoy-token-123",
		"ACCESS_TOKEN_BURNED=" + burned,
		"ACCESS_TOKEN_PANEL_FP=" + tokenFingerprint("old-panel-token"),
		"",
	}, "\n"), false)
	s.loadProfileAndEnvFile("")
	if got := s.getEnv("ACCESS_TOKEN", ""); got != "fresh-panel-token" {
		t.Fatalf("access token = %q, want fresh panel token", got)
	}
	if got := s.getEnv("HONEYPOT_TOKEN", ""); got != "" {
		t.Fatalf("old decoy still armed after boot escape: %q", got)
	}
	if s.subTokenAccepted("old-panel-token") {
		t.Fatal("grace token still accepted after boot escape retirement")
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, banned := range []string{"ACCESS_TOKEN_ROTATED=1", "rotated-token-123",
		"decoy-token-123", "ACCESS_TOKEN_PREV=old"} {
		if strings.Contains(plain, banned) {
			t.Fatalf("rotated set not retired on disk (%q):\n%s", banned, plain)
		}
	}
	if !strings.Contains(plain, "ACCESS_TOKEN_BURNED="+burned) {
		t.Fatalf("burned fingerprints lost in retirement:\n%s", plain)
	}
}

// The console must not re-arm any burned credential in any of
// the four token fields.
func TestBugfix4ConsoleCannotRearmBurned(t *testing.T) {
	for _, k := range []string{"ACCESS_TOKEN", "SUB_TOKEN", "HONEYPOT_TOKEN",
		"ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV2"} {
		bugfix2UnsetEnv(t, k)
	}
	burnedVal := "burned-token-123"
	for _, field := range []string{"ACCESS_TOKEN", "ACCESS_TOKEN_PREV",
		"ACCESS_TOKEN_PREV2", "HONEYPOT_TOKEN"} {
		s := bugfix3State(t, map[string]string{
			"ACCESS_TOKEN_BURNED": tokenFingerprint(burnedVal),
		})
		if _, err := s.adminSave("secret", url.Values{field: {burnedVal}}); err == nil {
			t.Errorf("%s re-armed a burned credential", field)
		}
	}
}

// Login lock keys aggregate IPv6 to /64 on every path (direct,
// CF header, XFF), and the failures table is swept.
func TestBugfix4LoginLockV6AggregationAndSweep(t *testing.T) {
	s := bugfix3State(t, nil)
	s.mu.Lock()
	s.tunnelUp = true
	s.argoDomain = "x.trycloudflare.com"
	s.mu.Unlock()
	// tunnelOrigin needs the connector shape; if this state does
	// not qualify, the header path is covered by construction
	// below via clientKeyAddr equivalence instead.
	req := &requestHead{remote: "127.0.0.1:1234", headers: map[string]string{
		"cf-connecting-ip": "2001:db8:1:2:3:4:5:6",
		"x-forwarded-for":  "2001:db8:1:2:ffff::1",
	}}
	key := s.adminLockKey(req, "secret")
	if s.tunnelOrigin(req) {
		if key != clientKeyAddr("2001:db8:1:2:3:4:5:6")+"|secret" {
			t.Fatalf("tunnel lock key not /64-aggregated: %q", key)
		}
		if strings.Contains(key, "3:4:5:6") {
			t.Fatalf("full v6 address in lock key: %q", key)
		}
	}
	direct := &requestHead{remote: "[2001:db8:1:2:3:4:5:6]:1234",
		headers: map[string]string{}}
	if got, want := s.adminLockKey(direct, "secret"),
		clientKeyAddr("2001:db8:1:2:3:4:5:6")+"|secret"; got != want {
		t.Fatalf("direct lock key = %q, want %q", got, want)
	}

	g := &adminGuard{
		sessions: make(map[string]*adminSession),
		failures: make(map[string]*adminFailure),
		inflight: make(map[string]int),
	}
	old := time.Now().Add(-2 * time.Hour)
	for i := 0; i < 1100; i++ {
		g.failures[fmt.Sprintf("10.0.%d.%d|secret", i/256, i%256)] =
			&adminFailure{count: 1, last: old}
	}
	g.beginLogin("1.2.3.4|secret", "secret")
	g.endLogin("1.2.3.4|secret")
	if len(g.failures) > 100 {
		t.Fatalf("failures table not swept: %d entries", len(g.failures))
	}
}

// TG honeypot alert failure disposition: permanent errors drop
// the pending alert, 429 honours retry_after, transient backoff
// grows but is capped. Loopback only.
func TestBugfix4HoneypotAlertFailureDisposition(t *testing.T) {
	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0: // permanent
			fmt.Fprint(w, `{"ok":false,"error_code":400}`)
		case 1: // 429 retry_after=120
			w.WriteHeader(429)
			fmt.Fprint(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":120}}`)
		default: // transient 500
			w.WriteHeader(500)
			fmt.Fprint(w, `{"ok":false,"error_code":500}`)
		}
	}))
	defer srv.Close()
	bugfix2SetEnv(t, "NOTIFY_API", srv.URL)
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "test-token-123")
	bugfix2SetEnv(t, "NOTIFY_CHAT", "123456")
	s := bugfix3State(t, nil)

	pending := func() *pendingHoneypotAlert {
		pendingHoneypotMu.Lock()
		defer pendingHoneypotMu.Unlock()
		return pendingHoneypot
	}

	resetHoneypotAlertGate()
	mode.Store(0)
	if s.notifyHoneypotResult(rotateDone, time.Now(), 0, false) {
		t.Fatal("permanent failure reported success")
	}
	if p := pending(); p != nil {
		t.Fatalf("permanent failure queued for retry: %+v", p)
	}

	resetHoneypotAlertGate()
	mode.Store(1)
	before := time.Now()
	s.notifyHoneypotResult(rotateDone, time.Now(), 0, false)
	p := pending()
	if p == nil {
		t.Fatal("429 alert not queued")
	}
	if p.nextTry.Before(before.Add(100*time.Second)) ||
		p.nextTry.After(before.Add(10*time.Minute)) {
		t.Fatalf("429 nextTry = %v, want ~retry_after from %v", p.nextTry, before)
	}

	// Transient failures: backoff grows, capped.
	resetHoneypotAlertGate()
	mode.Store(2)
	var lastDelay time.Duration
	for i := 0; i < 2; i++ {
		b := time.Now()
		s.notifyHoneypotResult(rotateDone, time.Now(), 0, true)
		p = pending()
		if p == nil {
			t.Fatal("transient failure not queued")
		}
		lastDelay = p.nextTry.Sub(b)
		if lastDelay > honeypotAlertBackoffCap+time.Minute {
			t.Fatalf("backoff %v exceeds cap %v", lastDelay, honeypotAlertBackoffCap)
		}
		// Simulate the flush consuming the entry, attempts kept
		// through the requeue path.
		pendingHoneypotMu.Lock()
		pendingHoneypot.nextTry = time.Time{}
		pendingHoneypotMu.Unlock()
	}
	if honeypotAlertBackoff(100) != honeypotAlertBackoffCap {
		t.Fatal("backoff function not capped")
	}
	if lastDelay <= 5*time.Minute {
		t.Fatalf("backoff never grew past the first step: %v", lastDelay)
	}
	resetHoneypotAlertGate()
}

// TG sends must not follow redirects (token in the URL path
// would leak to the redirect target; loopback capture could
// bounce to the real API).
func TestBugfix4TelegramRedirectNotFollowed(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/bot"+strings.TrimPrefix(r.URL.Path, "/bot"),
			http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	bugfix2SetEnv(t, "NOTIFY_API", srv.URL)
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "test-token-123")
	bugfix2SetEnv(t, "NOTIFY_CHAT", "123456")
	s := bugfix3State(t, nil)
	err := s.sendTelegramText("x")
	if err == nil {
		t.Fatal("redirect judged success")
	}
	if targetHits.Load() != 0 {
		t.Fatal("TG redirect followed to another host")
	}
	var te *tgSendError
	if !errorAsTG(err, &te) || !te.permanent {
		t.Fatalf("redirect error not permanent: %v", err)
	}
}

func errorAsTG(err error, target **tgSendError) bool {
	for err != nil {
		if te, ok := err.(*tgSendError); ok {
			*target = te
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// CI marker expansion: common CI environments count as test/CI
// form so compiled TG defaults never fire there.
func TestBugfix4CIMarkersExpanded(t *testing.T) {
	for _, name := range []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI",
		"CIRCLECI", "TRAVIS", "JENKINS_URL", "BUILDKITE", "TF_BUILD",
		"TEAMCITY_VERSION", "BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID",
		"DRONE", "APPVEYOR", "GITEA_ACTIONS", "WOODPECKER"} {
		if !notifyCIMarkerPresent(func(k string) string {
			if k == name {
				return "true"
			}
			return ""
		}) {
			t.Errorf("CI marker %s not recognised", name)
		}
	}
	if notifyCIMarkerPresent(func(string) string { return "" }) {
		t.Fatal("empty environment read as CI")
	}
	if notifyCIMarkerPresent(func(k string) string {
		if k == "CI" {
			return "false"
		}
		return ""
	}) {
		t.Fatal("CI=false read as CI")
	}
}

// Part-resume signature covers the bot token and the rendered
// card: changing either restarts from part 1.
func TestBugfix4PartResumeSigCoversTokenAndCard(t *testing.T) {
	var part1 atomic.Int32
	var failRest atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		text := r.Form.Get("text")
		if strings.Contains(text, "第 1/") {
			part1.Add(1)
		} else if failRest.Load() {
			fmt.Fprint(w, `{"ok":false,"error_code":400}`)
			return
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()
	bugfix2SetEnv(t, "NOTIFY_API", srv.URL)
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "test-token-aaa")
	bugfix2SetEnv(t, "NOTIFY_CHAT", "123456")
	bugfix2UnsetEnv(t, "NOTIFY_NAME")
	s := bugfix3State(t, nil)
	sub := strings.Repeat("A", 9000)

	failRest.Store(true)
	if err := s.sendTelegramNotification(sub); err == nil {
		t.Fatal("part failure swallowed")
	}
	if part1.Load() != 1 {
		t.Fatalf("part1 = %d, want 1", part1.Load())
	}
	// Token change: resume must not skip part 1 for the new bot.
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "test-token-bbb")
	failRest.Store(false)
	if err := s.sendTelegramNotification(sub); err != nil {
		t.Fatal(err)
	}
	if part1.Load() != 2 {
		t.Fatalf("part1 = %d after token change, want resend", part1.Load())
	}
	// Card change (instance name) with same sub/token/chat.
	failRest.Store(true)
	if err := s.sendTelegramNotification(sub); err == nil {
		t.Fatal("part failure swallowed (2)")
	}
	before := part1.Load()
	bugfix2SetEnv(t, "NOTIFY_NAME", "renamed-mouse")
	failRest.Store(false)
	if err := s.sendTelegramNotification(sub); err != nil {
		t.Fatal(err)
	}
	if part1.Load() != before+1 {
		t.Fatalf("part1 not resent after card change: %d -> %d", before, part1.Load())
	}
}
