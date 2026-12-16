package main

// Regression tests for hunt7 fix6 group B (watchHost / TG
// notification / refused backoff / .sig fallback / counter
// floor). Pins use real shapes: real wall-clock timestamps
// across a >1s gap for part resume, the launchers' actual
// cache-file shapes for the counter floor, and the sealed
// settings record for the restart debounce.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Classic connector hostname change/death is adopted within
// one connectorLoop minute tick, not the 10m idle refresh.
func TestBugfix6BClassicDomainAdoptedOnTick(t *testing.T) {
	s := bugfix2FTGState(t)
	r := s.reach()
	r.mu.Lock()
	r.engineBuilt = false // reconcile is not under test here
	r.mu.Unlock()
	s.mu.Lock()
	s.disableArgo = false
	s.argoDomain = "old-name.trycloudflare.com"
	s.tunnelUp = true
	s.mu.Unlock()
	// Classic watch writes only the environ.
	t.Setenv("LINK_FAIL", "")
	t.Setenv("PUBLIC_HOST", "new-name.trycloudflare.com")
	s.connectorLoopTick()
	s.mu.RLock()
	domain, up := s.argoDomain, s.tunnelUp
	s.mu.RUnlock()
	if domain != "new-name.trycloudflare.com" || !up {
		t.Fatalf("tick did not adopt classic domain: domain=%q up=%v", domain, up)
	}
	// Death: LINK_FAIL=stopped drops the published link on
	// the same tick cadence.
	t.Setenv("LINK_FAIL", "stopped")
	s.connectorLoopTick()
	s.mu.RLock()
	up = s.tunnelUp
	s.mu.RUnlock()
	if up {
		t.Fatal("dead classic connector still marked up after tick")
	}
}

// Empty LINK_FAIL with no live tunnel escalates like warming
// instead of clearing the clock forever (silent dead zone).
func TestBugfix6BEmptyReasonWatchdogEscalates(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	t0 := time.Unix(1700000000, 0)
	now := t0
	r.nowFn = func() time.Time { return now }
	var actions []string
	r.connectorActionFn = func(a string) { actions = append(actions, a) }
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.connectorNextTry = t0.Add(-time.Minute)
	r.mu.Unlock()
	s.mu.Lock()
	s.tunnelUp = false
	s.mu.Unlock()
	t.Setenv("LINK_FAIL", "")
	s.connectorWatchdog()
	if len(actions) != 0 {
		t.Fatalf("empty reason escalated immediately: %v", actions)
	}
	now = t0.Add(11 * time.Minute)
	s.connectorWatchdog()
	if len(actions) != 1 || actions[0] != "restart" {
		t.Fatalf("empty-reason timeout actions=%v want [restart]", actions)
	}
}

// refused retries on a long backoff; arch stays terminal.
func TestBugfix6BRefusedWatchdogLongBackoff(t *testing.T) {
	s := reachTestState(t)
	r := s.reach()
	t0 := time.Unix(1700000000, 0)
	now := t0
	r.nowFn = func() time.Time { return now }
	var actions []string
	r.connectorActionFn = func(a string) { actions = append(actions, a) }
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.connectorNextTry = t0.Add(-time.Minute)
	r.mu.Unlock()
	t.Setenv("LINK_FAIL", "refused")
	s.connectorWatchdog()
	if len(actions) != 0 {
		t.Fatalf("refused restarted on first sighting: %v", actions)
	}
	r.mu.Lock()
	next := r.connectorNextTry
	r.mu.Unlock()
	if !next.Equal(t0.Add(15 * time.Minute)) {
		t.Fatalf("refused first nextTry=%v want t0+15m", next)
	}
	now = t0.Add(16 * time.Minute)
	s.connectorWatchdog()
	if len(actions) != 1 || actions[0] != "restart" {
		t.Fatalf("refused backoff actions=%v want [restart]", actions)
	}
	r.mu.Lock()
	next = r.connectorNextTry
	r.mu.Unlock()
	if next.Before(now.Add(12 * time.Minute)) {
		t.Fatalf("refused retry spacing too short: next=%v now=%v", next, now)
	}
	// Terminal hard failures still never restart.
	t.Setenv("LINK_FAIL", "arch")
	now = t0.Add(3 * time.Hour)
	s.connectorWatchdog()
	if len(actions) != 1 {
		t.Fatalf("arch restarted: %v", actions)
	}
}

// Counter floor reads both real launcher cache shapes:
// string counter in driftline-assets.json (thin py/node) and
// numeric counter in index-cache.json (heying thin).
func TestBugfix6BCounterFloorRealCacheShapes(t *testing.T) {
	s := bugfix3State(t, nil)
	dir := filepath.Dir(s.relayWantPath())
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)
	shaC := strings.Repeat("c", 64)
	// Real thin shape: asset table plus string counter.
	real := fmt.Sprintf(`{"engine-x86.so":%q,"net-x86.so":%q,"_rollback_counter":"60","_index_sha256":%q}`,
		shaA, shaB, shaC)
	if err := os.WriteFile(filepath.Join(dir, "driftline-assets.json"), []byte(real), 0600); err != nil {
		t.Fatal(err)
	}
	if floor, sha := s.launcherCounterFloor(); floor != 60 || sha != shaC {
		t.Fatalf("string-counter floor=%d sha=%q want 60/%q", floor, sha, shaC)
	}
	// The floor actually gates a replayed older manifest.
	if s.checkVerifiedManifest([]byte(`{"rollback_counter":59}`), 59, "net-x86.so", shaB) {
		t.Fatal("manifest below launcher floor accepted")
	}
	// Heying shape: numeric counter, no underscore fields.
	heying := fmt.Sprintf(`{"rollback_counter":70,"index_sha256":%q,"assets":{"net-x86.so":%q},"prev_assets":{},"revoked":false}`,
		shaA, shaB)
	if err := os.WriteFile(filepath.Join(dir, "index-cache.json"), []byte(heying), 0600); err != nil {
		t.Fatal(err)
	}
	if floor, sha := s.launcherCounterFloor(); floor != 70 || sha != shaA {
		t.Fatalf("index-cache floor=%d sha=%q want 70/%q", floor, sha, shaA)
	}
	// Lower second record never lowers the floor.
	heying = fmt.Sprintf(`{"rollback_counter":50,"index_sha256":%q,"assets":{}}`, shaA)
	if err := os.WriteFile(filepath.Join(dir, "index-cache.json"), []byte(heying), 0600); err != nil {
		t.Fatal(err)
	}
	if floor, _ := s.launcherCounterFloor(); floor != 60 {
		t.Fatalf("floor lowered to %d, want 60", floor)
	}
}

// .sig fetch failure falls back to the verified cache /
// download backoff; a fetched-but-invalid signature refuses.
func TestBugfix6BSigFetchTransientFallback(t *testing.T) {
	digest := strings.Repeat("a", 64)
	cachedDigest := strings.Repeat("d", 64)
	var sigMode atomic.Int32 // 0=404, 1=garbage signature
	var moduleHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case strings.HasSuffix(req.URL.Path, "/assets.json.sig"):
			if sigMode.Load() == 0 {
				http.NotFound(w, req)
				return
			}
			_, _ = w.Write([]byte("not-a-signature"))
		case strings.HasSuffix(req.URL.Path, "/assets.json"):
			_, _ = fmt.Fprintf(w, `{"assets":[{"name":"net-x86.so","sha256":%q},{"name":"net-arm.so","sha256":%q}]}`,
				digest, digest)
		case strings.HasSuffix(req.URL.Path, ".so"):
			moduleHits.Add(1)
			_, _ = w.Write([]byte("not an elf"))
		default:
			http.NotFound(w, req)
		}
	}))
	defer srv.Close()
	t.Setenv("DRIFTLINE_UPDATE", "")
	t.Setenv("DRIFTLINE_UPDATE_URL", srv.URL+"/lib")
	oldKeys := releaseKeys
	releaseKeys = []string{base64.StdEncoding.EncodeToString(make([]byte, 32))}
	defer func() { releaseKeys = oldKeys }()

	// No verified cache: transient download, no module fetch.
	s := bugfix3State(t, nil)
	body, _, reason := s.openNetPluginStream()
	if body != nil || reason != "download" || moduleHits.Load() != 0 {
		t.Fatalf("sig 404 no-cache: body=%v reason=%q hits=%d want nil/download/0",
			body, reason, moduleHits.Load())
	}
	// Verified cache present: module streams under the
	// previously verified digest despite the .sig outage.
	arch := netArch()
	if arch == "" {
		t.Skip("unsupported arch")
	}
	sum := sha256.Sum256([]byte("earlier verified manifest"))
	s.storeNetManifestRecord(netManifestRecord{
		Counter: 60, BodySHA: hex.EncodeToString(sum[:]),
		Asset: "net-" + arch + ".so", Digest: cachedDigest,
	})
	body, want, reason := s.openNetPluginStream()
	if body == nil || want != cachedDigest || reason != "" {
		t.Fatalf("sig 404 with cache: body=%v want=%q reason=%q", body, want, reason)
	}
	_ = body.Close()
	// Signature fetched but invalid: hard refused, no fetch.
	sigMode.Store(1)
	hits := moduleHits.Load()
	body, _, reason = s.openNetPluginStream()
	if body != nil || reason != "refused" || moduleHits.Load() != hits {
		t.Fatalf("bad sig: body=%v reason=%q hits=%d want nil/refused/%d",
			body, reason, moduleHits.Load(), hits)
	}
}

// Change cards are rate-capped and flap-backs to an already
// delivered signature are adopted silently.
func TestBugfix6BTGFlapRateAndRepeat(t *testing.T) {
	s := bugfix2FTGState(t)
	setReachEnv(s, "NOTIFY_ON", "1")
	w := &tgWatcherState{}
	sends := 0
	send := func(string) error { sends++; return nil }
	now := time.Now()
	s.tgNotifyStep(w, now, send)
	if sends != 1 {
		t.Fatalf("first card sends=%d", sends)
	}
	// Novel change inside the rate window: held, then sent.
	setReachEnv(s, "NODE_HOST", "203.0.113.10")
	s.tgNotifyStep(w, now.Add(30*time.Second), send)
	s.tgNotifyStep(w, now.Add(41*time.Second), send)
	if sends != 1 {
		t.Fatalf("change card inside rate window sent: %d", sends)
	}
	s.tgNotifyStep(w, now.Add(2*time.Minute+11*time.Second), send)
	if sends != 2 {
		t.Fatalf("change card after rate window sends=%d want 2", sends)
	}
	// Flap back to the first card: already delivered inside
	// the repeat window, adopted without a third card.
	setReachEnv(s, "NODE_HOST", "203.0.113.9")
	s.tgNotifyStep(w, now.Add(2*time.Minute+30*time.Second), send)
	s.tgNotifyStep(w, now.Add(3*time.Minute), send)
	if sends != 2 {
		t.Fatalf("flap-back re-sent delivered card: sends=%d", sends)
	}
	// Oscillation stays bounded.
	for i := 0; i < 6; i++ {
		host := "203.0.113.10"
		if i%2 == 1 {
			host = "203.0.113.9"
		}
		setReachEnv(s, "NODE_HOST", host)
		s.tgNotifyStep(w, now.Add(3*time.Minute+time.Duration(i)*11*time.Second), send)
	}
	if sends != 2 {
		t.Fatalf("oscillation sent %d cards, want 2", sends)
	}
}

// Restart debounce: the sealed last-send record suppresses
// the same boot card inside the window (crash loop), a
// changed card still waits out the rate clock, and after
// the window the boot card sends again.
func TestBugfix6BTGRestartDebounce(t *testing.T) {
	s1 := bugfix2FTGState(t)
	setReachEnv(s1, "NOTIFY_ON", "1")
	w1 := &tgWatcherState{}
	sends := 0
	send := func(string) error { sends++; return nil }
	now := time.Now()
	s1.tgNotifyStep(w1, now, send)
	if sends != 1 {
		t.Fatalf("first boot sends=%d", sends)
	}
	plain := bugfix2SettingsPlain(t, s1, "")
	if !strings.Contains(plain, "NOTIFY_LAST_SIG=") ||
		!strings.Contains(plain, "NOTIFY_LAST_AT=") {
		t.Fatalf("last-send record not sealed into settings:\n%s", plain)
	}
	restart := func() (*runtimeState, *tgWatcherState) {
		s := bugfix2FTGState(t)
		setReachEnv(s, "NOTIFY_ON", "1")
		s.baseDir = s1.baseDir
		s1.mu.RLock()
		sig, at := s1.envOverrides["NOTIFY_LAST_SIG"], s1.envOverrides["NOTIFY_LAST_AT"]
		s1.mu.RUnlock()
		setReachEnv(s, "NOTIFY_LAST_SIG", sig)
		setReachEnv(s, "NOTIFY_LAST_AT", at)
		return s, &tgWatcherState{}
	}
	// Same card one minute after restart: suppressed.
	s2, w2 := restart()
	s2.tgNotifyStep(w2, now.Add(time.Minute), send)
	if sends != 1 {
		t.Fatalf("crash-loop boot card re-sent: sends=%d", sends)
	}
	// Changed card 30s after restart: rate clock holds it,
	// then it sends once the interval opens.
	s3, w3 := restart()
	setReachEnv(s3, "NODE_HOST", "203.0.113.10")
	s3.tgNotifyStep(w3, now.Add(30*time.Second), send)
	if sends != 1 {
		t.Fatalf("changed card inside restart rate window sent: %d", sends)
	}
	s3.tgNotifyStep(w3, now.Add(2*time.Minute+11*time.Second), send)
	if sends != 2 {
		t.Fatalf("changed card after restart window sends=%d want 2", sends)
	}
	// Same card after the debounce window: sends again.
	s4, w4 := restart()
	s4.tgNotifyStep(w4, now.Add(11*time.Minute), send)
	if sends != 3 {
		t.Fatalf("boot card after debounce window sends=%d want 3", sends)
	}
}

// Multi-part resume survives a real >1s gap (the identity
// timestamp no longer changes the resume signature).
func TestBugfix6BPartsResumeAcrossSeconds(t *testing.T) {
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
	t.Setenv("NOTIFY_API", srv.URL)
	t.Setenv("NOTIFY_TOKEN", "test-token-123")
	t.Setenv("NOTIFY_CHAT", "123456")
	t.Setenv("NOTIFY_ON", "1")
	t.Setenv("TG_NOTIFY", "")
	s := bugfix3State(t, nil)
	sub := strings.Repeat("A", 9000)
	if err := s.sendTelegramNotification(sub); err == nil {
		t.Fatal("part failure swallowed")
	}
	// Real retry gap: the rendered identity clock ticks.
	time.Sleep(1100 * time.Millisecond)
	failPart2.Store(false)
	if err := s.sendTelegramNotification(sub); err != nil {
		t.Fatal(err)
	}
	if part1.Load() != 1 {
		t.Fatalf("part1 sent %d times across seconds, want resume", part1.Load())
	}
	if part2.Load() != 2 {
		t.Fatalf("part2 sent %d times, want fail+resume", part2.Load())
	}
}

// 408/409/425 are retryable, NOTIFY_ON gates the send layer,
// and a destination edit mid-retry aborts the old delivery.
func TestBugfix6BSendVerdictsAndSwitch(t *testing.T) {
	var mode atomic.Int32 // HTTP status to return
	var hits atomic.Int32
	var flipChat atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if flipChat.Load() {
			_ = os.Setenv("NOTIFY_CHAT", "999999")
		}
		code := int(mode.Load())
		if code == 0 {
			fmt.Fprint(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(code)
		fmt.Fprintf(w, `{"ok":false,"error_code":%d}`, code)
	}))
	defer srv.Close()
	t.Setenv("NOTIFY_API", srv.URL)
	t.Setenv("NOTIFY_TOKEN", "test-token-123")
	t.Setenv("NOTIFY_CHAT", "123456")
	t.Setenv("NOTIFY_ON", "1")
	t.Setenv("TG_NOTIFY", "")
	s := bugfix3State(t, nil)

	for _, code := range []int{408, 409, 425} {
		mode.Store(int32(code))
		stop := make(chan struct{})
		close(stop) // skip internal-retry sleeps; verdict is the pin
		s.mu.Lock()
		s.stopCh = stop
		s.mu.Unlock()
		err := s.sendTelegramText("x")
		if err == nil || tgPermanent(err) {
			t.Fatalf("HTTP %d err=%v permanent=%v, want retryable", code, err, tgPermanent(err))
		}
	}
	s.mu.Lock()
	s.stopCh = nil
	s.mu.Unlock()
	// 408 with live retries: three attempts, still retryable
	// (honeypot alert queues instead of being dropped).
	mode.Store(408)
	before := hits.Load()
	if err := s.sendTelegramText("x"); err == nil || tgPermanent(err) {
		t.Fatalf("408 retry err=%v permanent=%v", err, tgPermanent(err))
	}
	if got := hits.Load() - before; got != 3 {
		t.Fatalf("408 attempts=%d want 3", got)
	}
	// Switch off: send layer refuses before any HTTP hit.
	t.Setenv("NOTIFY_ON", "0")
	mode.Store(0)
	before = hits.Load()
	if err := s.sendTelegramText("x"); err == nil {
		t.Fatal("send with NOTIFY_ON=0 succeeded")
	}
	if hits.Load() != before {
		t.Fatal("send with NOTIFY_ON=0 hit the API")
	}
	t.Setenv("NOTIFY_ON", "1")
	// Destination edited during internal retry: abort.
	mode.Store(500)
	flipChat.Store(true)
	before = hits.Load()
	err := s.sendTelegramText("x")
	flipChat.Store(false)
	if err == nil || !strings.Contains(err.Error(), "destination changed") {
		t.Fatalf("mid-retry destination edit err=%v", err)
	}
	if got := hits.Load() - before; got != 1 {
		t.Fatalf("old destination got %d hits, want 1", got)
	}
}

// Environ double-off beats console-owned NOTIFY_ON=1; a
// single environ off remains subject to ownership.
func TestBugfix6BDoubleOffBeatsOwnership(t *testing.T) {
	s := bugfix3State(t, map[string]string{
		"NOTIFY_CONSOLE": "1",
		"NOTIFY_ON":      "1",
		"NOTIFY_TOKEN":   "test-token-123",
		"NOTIFY_CHAT":    "123456",
	})
	t.Setenv("NOTIFY_ON", "0")
	t.Setenv("TG_NOTIFY", "0")
	if s.tgNotifyEnabled() {
		t.Fatal("tool double-off overridden by console-owned settings")
	}
	t.Setenv("TG_NOTIFY", "")
	if !s.tgNotifyEnabled() {
		t.Fatal("single environ off should stay subject to console ownership")
	}
}

// Watcher wake: a console-save wake re-steps immediately
// instead of waiting out the sleep; retry_after is honoured
// beyond the old 10m cap.
func TestBugfix6BWatcherWakeAndRetryAfter(t *testing.T) {
	s := bugfix2FTGState(t)
	setReachEnv(s, "NOTIFY_ON", "1")
	w := &tgWatcherState{}
	delay := s.tgNotifyStep(w, time.Now(), func(string) error {
		return &tgSendError{msg: "telegram HTTP 429", retryAfter: 25 * time.Minute}
	})
	if delay != 25*time.Minute {
		t.Fatalf("retry_after delay=%v want 25m uncapped", delay)
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()
	s2 := bugfix2FTGState(t) // NOTIFY_ON=0 in envOverrides
	setReachEnv(s2, "NOTIFY_API", srv.URL)
	stop := make(chan struct{})
	s2.mu.Lock()
	s2.stopCh = stop
	s2.running = true // fix7 F: watcher only starts on a running runtime
	s2.mu.Unlock()
	s2.startTelegramNotify()
	// Enable + force, then wake via the console-save path.
	setReachEnv(s2, "NOTIFY_ON", "1")
	s2.mu.Lock()
	s2.tgForceNotify = true
	s2.tgForceAt = time.Now()
	s2.mu.Unlock()
	start := time.Now()
	s2.startTelegramNotify()
	deadline := start.Add(3 * time.Second)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	close(stop)
	if hits.Load() == 0 {
		t.Fatal("watcher did not wake on console-save path within 3s")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("wake took %v", elapsed)
	}
}

// Card parts stay inside Telegram's limit even when the
// subscription escapes heavily.
func TestBugfix6BCardPartsEscapedLength(t *testing.T) {
	s := bugfix3State(t, nil)
	parts := s.telegramCardParts(strings.Repeat("&", 9000))
	if len(parts) < 3 {
		t.Fatalf("parts=%d want split", len(parts))
	}
	for i, part := range parts {
		if n := len([]rune(part)); n > 4096 {
			t.Fatalf("part %d is %d runes, over Telegram limit", i+1, n)
		}
	}
}
