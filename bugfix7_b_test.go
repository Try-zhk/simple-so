package main

// Regression tests for hunt8 fix7 group B (domain adoption /
// TG notification debounce / refused backoff). Real shapes:
// console-owned host-only vs live quick hostname in the
// environ, sealed NOTIFY_LAST record carried across a
// simulated restart, loopback capture server for send-layer
// verdicts. No real Telegram egress.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// P2 (team02-1): console-owned host-only (no token pair) must
// not shadow the live quick-tunnel hostname; a paired fixed
// hostname still wins.
func TestBugfix7BHostOnlyDoesNotShadowLiveTemp(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "RELAY_CONSOLE", "1")
	setReachEnv(s, "PUBLIC_HOST", "fixed.example.com")
	t.Setenv("PUBLIC_HOST", "new-name.trycloudflare.com")
	t.Setenv("LINK_FAIL", "")
	if got := s.relayHost(); got != "new-name.trycloudflare.com" {
		t.Fatalf("host-only relayHost=%q, want live temp hostname", got)
	}
	s.mu.Lock()
	s.disableArgo = false
	s.mu.Unlock()
	s.adoptRelayHost()
	s.mu.RLock()
	domain, up := s.argoDomain, s.tunnelUp
	s.mu.RUnlock()
	if domain != "new-name.trycloudflare.com" || !up {
		t.Fatalf("adopt domain=%q up=%v, want live temp up", domain, up)
	}
	// Paired token+host: the fixed hostname wins over the
	// temp name still sitting in the environ.
	setReachEnv(s, "TUNNEL_SECRET", "paired-token")
	if got := s.relayHost(); got != "fixed.example.com" {
		t.Fatalf("paired relayHost=%q, want fixed.example.com", got)
	}
}

// bugfix7TempState builds a TG state whose card carries a
// temporary tunnel hostname.
func bugfix7TempState(t *testing.T, host string) *runtimeState {
	t.Helper()
	s := bugfix2FTGState(t)
	setReachEnv(s, "NOTIFY_ON", "1")
	t.Setenv("PUBLIC_HOST", host)
	t.Setenv("LINK_FAIL", "")
	s.mu.Lock()
	s.disableArgo = false
	s.argoDomain = host
	s.tunnelHost = host
	s.tunnelUp = true
	s.argoInboundLive = true
	s.mu.Unlock()
	s.noteEngineBuilt(s.currentForm(), true, true, true)
	return s
}

func bugfix7CarryLastSend(t *testing.T, from, to *runtimeState) {
	t.Helper()
	from.mu.RLock()
	vals := map[string]string{}
	for _, k := range []string{"NOTIFY_LAST_SIG", "NOTIFY_LAST_AT", "NOTIFY_LAST_TEMP"} {
		vals[k] = from.envOverrides[k]
	}
	from.mu.RUnlock()
	for k, v := range vals {
		if v != "" {
			setReachEnv(to, k, v)
		}
	}
	to.baseDir = from.baseDir
}

// P2 (team02-2, TG half): a warming verdict means the
// hostname is not confirmed registered yet (classic residue
// shape), so the card must wait out the warm grace instead
// of sending a possibly-dead tunnel entrance at once.
func TestBugfix7BWarmingTempNotTGReady(t *testing.T) {
	s := bugfix7TempState(t, "old-name.trycloudflare.com")
	t.Setenv("LINK_FAIL", "warming")
	w := &tgWatcherState{}
	sends := 0
	send := func(string) error { sends++; return nil }
	now := time.Now()
	s.tgNotifyStep(w, now, send)
	if sends != 0 {
		t.Fatalf("warming card sent immediately: sends=%d", sends)
	}
	s.tgNotifyStep(w, now.Add(tgWarmGrace+time.Second), send)
	if sends != 1 {
		t.Fatalf("card after warm grace sends=%d want 1", sends)
	}
}

// P2 (team12-1): temporary tunnel renames every restart, so
// the restart debounce must hold the first post-restart card
// for the debounce window even though the signature changed.
func TestBugfix7BTGRestartTempSigDebounce(t *testing.T) {
	s1 := bugfix7TempState(t, "aaa-name.trycloudflare.com")
	w1 := &tgWatcherState{}
	sends := 0
	send := func(string) error { sends++; return nil }
	now := time.Now()
	s1.tgNotifyStep(w1, now, send)
	if sends != 1 {
		t.Fatalf("first boot sends=%d", sends)
	}
	// Crash-loop boots with a fresh temp hostname each time.
	for i, at := range []time.Duration{3 * time.Minute, 6 * time.Minute, 9 * time.Minute} {
		s := bugfix7TempState(t, fmt.Sprintf("boot%d-name.trycloudflare.com", i))
		bugfix7CarryLastSend(t, s1, s)
		s.tgNotifyStep(&tgWatcherState{}, now.Add(at), send)
		if sends != 1 {
			t.Fatalf("boot at +%v sent inside restart debounce: sends=%d", at, sends)
		}
	}
	// After the window the latest card goes out.
	s := bugfix7TempState(t, "final-name.trycloudflare.com")
	bugfix7CarryLastSend(t, s1, s)
	s.tgNotifyStep(&tgWatcherState{}, now.Add(11*time.Minute), send)
	if sends != 2 {
		t.Fatalf("card after debounce window sends=%d want 2", sends)
	}
}

// P3 (team12-1): watcher rebuild (rt1->rt0 same process)
// must not lose the repeat window / rate clock.
func TestBugfix7BWatcherRebuildKeepsRepeatWindow(t *testing.T) {
	s := bugfix2FTGState(t)
	setReachEnv(s, "NOTIFY_ON", "1")
	w := &tgWatcherState{}
	sends := 0
	send := func(string) error { sends++; return nil }
	now := time.Now()
	s.tgNotifyStep(w, now, send) // A
	setReachEnv(s, "NODE_HOST", "203.0.113.10")
	s.tgNotifyStep(w, now.Add(2*time.Minute), send)
	s.tgNotifyStep(w, now.Add(2*time.Minute+11*time.Second), send) // B
	if sends != 2 {
		t.Fatalf("setup sends=%d want 2", sends)
	}
	// Rebuilt watcher, flap back to A inside the repeat
	// window: adopted silently, not re-sent.
	setReachEnv(s, "NODE_HOST", "203.0.113.9")
	w2 := &tgWatcherState{}
	s.tgNotifyStep(w2, now.Add(5*time.Minute), send)
	s.tgNotifyStep(w2, now.Add(5*time.Minute+11*time.Second), send)
	if sends != 2 {
		t.Fatalf("rebuilt watcher re-sent delivered card: sends=%d", sends)
	}
}

// P3 (team12-2): clock step backwards must not void the
// restart debounce or the change-card rate cap.
func TestBugfix7BClockBackwards(t *testing.T) {
	s1 := bugfix2FTGState(t)
	setReachEnv(s1, "NOTIFY_ON", "1")
	sends := 0
	send := func(string) error { sends++; return nil }
	now := time.Now()
	s1.tgNotifyStep(&tgWatcherState{}, now, send)
	if sends != 1 {
		t.Fatalf("first sends=%d", sends)
	}
	// Persisted record stamped in the future (clock stepped
	// back across the restart): same card still suppressed.
	s2 := bugfix2FTGState(t)
	setReachEnv(s2, "NOTIFY_ON", "1")
	bugfix7CarryLastSend(t, s1, s2)
	setReachEnv(s2, "NOTIFY_LAST_AT", strconv.FormatInt(now.Add(time.Hour).Unix(), 10))
	s2.tgNotifyStep(&tgWatcherState{}, now.Add(time.Minute), send)
	if sends != 1 {
		t.Fatalf("future-stamped record re-sent boot card: sends=%d", sends)
	}
	// In-process step back: a change card inside the rate
	// window stays held even though elapsed went negative.
	setReachEnv(s1, "NODE_HOST", "203.0.113.10")
	w := &tgWatcherState{}
	// w is fresh but the runtime rate clock must hold.
	s1.tgNotifyStep(w, now.Add(-time.Minute), send)
	s1.tgNotifyStep(w, now.Add(-time.Minute+11*time.Second), send)
	if sends != 1 {
		t.Fatalf("clock-back change card sent inside rate window: sends=%d", sends)
	}
}

// P3 (team12-3): NOTIFY_LAST_* is a sealed-settings record;
// profile/environ copies must not forge it, and an environ
// name must not strip the sealed copy on an unrelated save.
func TestBugfix7BNotifyLastSourceLayer(t *testing.T) {
	s := bugfix3State(t, nil)
	s.loadProfileAndEnvFile(`{"NOTIFY_LAST_SIG":"planted-sig","NOTIFY_LAST_AT":"1234567890"}`)
	s.mu.RLock()
	_, planted := s.envOverrides["NOTIFY_LAST_SIG"]
	s.mu.RUnlock()
	if planted {
		t.Fatal("profile planted NOTIFY_LAST_SIG into merged view")
	}
	if sig, _, _ := s.tgPersistedLastSend(); sig != "" {
		t.Fatalf("profile-forged last-send record accepted: %q", sig)
	}
	// Environ copy in the merged view is not the record.
	t.Setenv("NOTIFY_LAST_SIG", "environ-sig")
	t.Setenv("NOTIFY_LAST_AT", "1234567890")
	s2 := bugfix3State(t, map[string]string{
		"NOTIFY_LAST_SIG": "environ-sig",
		"NOTIFY_LAST_AT":  "1234567890",
	})
	if sig, _, _ := s2.tgPersistedLastSend(); sig != "" {
		t.Fatalf("environ-forged last-send record accepted: %q", sig)
	}
	// Sealed record survives filter even when the panel
	// environment also carries the name (with its own
	// values; an exact stock copy strips, hunt9 team01).
	layer := map[string]string{
		"NOTIFY_LAST_SIG": "sealed-sig",
		"NOTIFY_LAST_AT":  "1234567891",
	}
	kept, _, _, _, _, _, _ := s2.filterSettingsLayer(layer, nil)
	if kept["NOTIFY_LAST_SIG"] != "sealed-sig" || kept["NOTIFY_LAST_AT"] != "1234567891" {
		t.Fatalf("sealed last-send record stripped by filter: %v", kept)
	}
}

// P3 (team12-4/5/6, team02-8): send-layer verdicts —
// honeypot retry_after uncapped, HTTP-date Retry-After,
// ok:false without error_code permanent, 408 honouring
// Retry-After instead of internal blind retries.
func TestBugfix7BSendVerdicts(t *testing.T) {
	var mode atomic.Int32
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch mode.Load() {
		case 1: // 429 + JSON retry_after a day
			w.WriteHeader(429)
			fmt.Fprint(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":86400}}`)
		case 2: // 429 + HTTP-date Retry-After, no JSON params
			w.Header().Set("Retry-After", time.Now().Add(10*time.Minute).UTC().Format(http.TimeFormat))
			w.WriteHeader(429)
			fmt.Fprint(w, `{"ok":false,"error_code":429}`)
		case 3: // 200 ok:false, no error_code
			fmt.Fprint(w, `{"ok":false}`)
		case 4: // 408 + Retry-After 60
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(408)
			fmt.Fprint(w, `{"ok":false,"error_code":408}`)
		default:
			fmt.Fprint(w, `{"ok":true}`)
		}
	}))
	defer srv.Close()
	t.Setenv("NOTIFY_API", srv.URL)
	t.Setenv("NOTIFY_TOKEN", "test-token-123")
	t.Setenv("NOTIFY_CHAT", "123456")
	t.Setenv("NOTIFY_ON", "1")
	t.Setenv("TG_NOTIFY", "")
	s := bugfix3State(t, nil)

	mode.Store(2)
	err := s.sendTelegramText("x")
	if ra := tgRetryAfter(err); ra < 9*time.Minute || ra > 11*time.Minute {
		t.Fatalf("HTTP-date Retry-After parsed as %v, want ~10m (err=%v)", ra, err)
	}
	mode.Store(3)
	before := hits.Load()
	err = s.sendTelegramText("x")
	if err == nil || !tgPermanent(err) {
		t.Fatalf("ok:false no code err=%v permanent=%v, want permanent", err, tgPermanent(err))
	}
	if got := hits.Load() - before; got != 1 {
		t.Fatalf("ok:false no code hits=%d want 1 (no blind retry)", got)
	}
	mode.Store(4)
	before = hits.Load()
	err = s.sendTelegramText("x")
	if got := hits.Load() - before; got != 1 {
		t.Fatalf("408+Retry-After hits=%d want 1 (defer to watcher)", got)
	}
	if ra := tgRetryAfter(err); ra != 60*time.Second {
		t.Fatalf("408 retryAfter=%v want 60s", ra)
	}
	// Honeypot pending: retry_after beyond the 6h cap is
	// honoured in full.
	mode.Store(1)
	pendingHoneypotMu.Lock()
	pendingHoneypot = nil
	pendingHoneypotMu.Unlock()
	s.notifyHoneypotResult(rotateDone, time.Now(), 0, false)
	pendingHoneypotMu.Lock()
	p := pendingHoneypot
	pendingHoneypot = nil
	pendingHoneypotMu.Unlock()
	if p == nil {
		t.Fatal("honeypot alert not queued after 429")
	}
	if until := time.Until(p.nextTry); until < 23*time.Hour {
		t.Fatalf("honeypot retry_after capped: nextTry in %v, want ~24h", until)
	}
}

// P3 (team12-7): multi-part resume survives a restart via
// the sealed record; part 1 is not re-sent.
func TestBugfix7BPartsResumeAcrossRestart(t *testing.T) {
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
	sub := strings.Repeat("A", 9000)
	s1 := bugfix3State(t, nil)
	if err := s1.sendTelegramNotification(sub); err == nil {
		t.Fatal("part failure swallowed")
	}
	// Restart: fresh state, only the sealed record carries.
	s2 := bugfix3State(t, nil)
	s2.baseDir = s1.baseDir
	s1.mu.RLock()
	carried := map[string]string{}
	for k, v := range s1.envOverrides {
		if strings.HasPrefix(k, "NOTIFY_PART_") {
			carried[k] = v
		}
	}
	s1.mu.RUnlock()
	if len(carried) == 0 {
		t.Fatal("part resume state not sealed for restart")
	}
	for k, v := range carried {
		setReachEnv(s2, k, v)
	}
	failPart2.Store(false)
	if err := s2.sendTelegramNotification(sub); err != nil {
		t.Fatal(err)
	}
	if part1.Load() != 1 {
		t.Fatalf("part1 sent %d times across restart, want resume", part1.Load())
	}
	if part2.Load() != 2 {
		t.Fatalf("part2 sent %d times, want fail+resume", part2.Load())
	}
}

// P3 (team02-6): refused first sighting schedules even when
// the shared attempt counter is already high; a long-lived
// warming+temp link resets the attempt ladder.
func TestBugfix7BRefusedFirstSightAndStableWarming(t *testing.T) {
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
	r.connectorAttempt = 3
	r.connectorNextTry = t0.Add(-time.Minute)
	r.mu.Unlock()
	s.mu.Lock()
	s.tunnelUp = false
	s.mu.Unlock()
	t.Setenv("LINK_FAIL", "refused")
	s.connectorWatchdog()
	if len(actions) != 0 {
		t.Fatalf("refused first sighting restarted immediately: %v", actions)
	}
	r.mu.Lock()
	next := r.connectorNextTry
	r.mu.Unlock()
	if next.Before(t0.Add(10*time.Minute)) || next.After(t0.Add(20*time.Minute)) {
		t.Fatalf("refused first-sight schedule next=%v, want ~+15m", next)
	}
	// Still refused after the schedule: restart fires.
	now = next.Add(time.Second)
	s.connectorWatchdog()
	if len(actions) != 1 || actions[0] != "restart" {
		t.Fatalf("refused after schedule actions=%v want [restart]", actions)
	}
	// Stable warming+temp link resets the ladder.
	r.mu.Lock()
	r.connectorAttempt = 3
	r.connectorStableSince = now.Add(-11 * time.Minute)
	r.mu.Unlock()
	s.mu.Lock()
	s.tunnelUp = true
	s.argoDomain = "live-name.trycloudflare.com"
	s.mu.Unlock()
	t.Setenv("LINK_FAIL", "warming")
	s.connectorWatchdog()
	r.mu.Lock()
	attempt := r.connectorAttempt
	r.mu.Unlock()
	if attempt != 0 {
		t.Fatalf("stable warming link attempt=%d want reset 0", attempt)
	}
}

// P3 (team02-5): core hostname normalisation alignment —
// all-numeric labels rejected, case folded, trailing dots
// tolerated like the classic launchers.
func TestBugfix7BNormalizeRelayHost(t *testing.T) {
	cases := map[string]string{
		"999.999.999.999":            "",
		"123":                        "",
		"EXAMPLE.COM..":              "example.com",
		"Foo-Name.TryCloudflare.COM": "foo-name.trycloudflare.com",
		"fixed.example.com":          "fixed.example.com",
		"a1.example.com":             "a1.example.com",
	}
	for in, want := range cases {
		if got := normalizeRelayHost(in); got != want {
			t.Errorf("normalizeRelayHost(%q)=%q want %q", in, got, want)
		}
	}
}

// P3 (team02-7): adopting a new hostname wakes the TG
// watcher instead of waiting out a permanent/retry sleep.
func TestBugfix7BDomainChangeWakesTG(t *testing.T) {
	s := reachTestState(t)
	s.mu.Lock()
	s.disableArgo = false
	s.argoDomain = "old-name.trycloudflare.com"
	s.tunnelUp = true
	s.tgWake = make(chan struct{}, 1)
	wake := s.tgWake
	s.mu.Unlock()
	t.Setenv("PUBLIC_HOST", "new-name.trycloudflare.com")
	t.Setenv("LINK_FAIL", "")
	s.adoptRelayHost()
	select {
	case <-wake:
	default:
		t.Fatal("domain change did not wake TG watcher")
	}
}

// P3 (team02-9): a failed relay.want write must not consume
// the watchdog backoff ladder.
func TestBugfix7BRelayWantWriteFailureKeepsBackoff(t *testing.T) {
	s := reachTestState(t)
	// runtimeDir under a regular file: MkdirAll fails.
	blocker := filepath.Join(s.baseDir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	s.runtimeDir = filepath.Join(blocker, "state")
	r := s.reach()
	t0 := time.Unix(1700000000, 0)
	r.nowFn = func() time.Time { return t0 }
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.connectorAttempt = 0
	r.connectorNextTry = t0.Add(-time.Minute)
	r.mu.Unlock()
	s.mu.Lock()
	s.tunnelUp = false
	s.mu.Unlock()
	t.Setenv("LINK_FAIL", "stopped")
	s.connectorWatchdog()
	r.mu.Lock()
	attempt, next := r.connectorAttempt, r.connectorNextTry
	r.mu.Unlock()
	if attempt != 0 {
		t.Fatalf("failed relay.want write advanced attempt to %d", attempt)
	}
	if next.After(t0.Add(2 * time.Minute)) {
		t.Fatalf("failed relay.want write parked retry until %v", next)
	}
}

// P3 (team02-3/4 thin half): same hostname with LINK_FAIL
// externally rewritten to refused is republished/cleared;
// a persistently malformed cf_host surfaces as stopped
// instead of warming churn forever.
func TestBugfix7BThinWatchRefusedClearAndBadHost(t *testing.T) {
	clearTunnelIntentEnv(t)
	oldFast, oldSlow, oldGrace := watchPollFast, watchPollSlow, watchDisconnectGrace
	watchPollFast, watchPollSlow, watchDisconnectGrace = 5*time.Millisecond, 5*time.Millisecond, 40*time.Millisecond
	t.Cleanup(func() { watchPollFast, watchPollSlow, watchDisconnectGrace = oldFast, oldSlow, oldGrace })
	t.Setenv("LINK_FAIL", "")
	t.Setenv("PUBLIC_HOST", "")
	s := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	fake := &bugfix3Plugin{hostVal: "sim-aaa.trycloudflare.com"}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on")
	waitFor(t, "initial publish", func() bool {
		return os.Getenv("PUBLIC_HOST") == "sim-aaa.trycloudflare.com" &&
			os.Getenv("LINK_FAIL") == ""
	})
	// External refused verdict over the same live hostname:
	// watch must clear it, not sit suppressed for 15m+.
	_ = os.Setenv("LINK_FAIL", "refused")
	waitFor(t, "refused cleared by watch", func() bool {
		return os.Getenv("LINK_FAIL") == ""
	})
	m.applyMu.Lock()
	watchDone := m.watchDone
	m.applyMu.Unlock()
	m.apply("off")
	<-watchDone

	// Malformed fixed hostname from cf_host: stopped, not
	// endless warming.
	t.Setenv("LINK_FAIL", "")
	t.Setenv("PUBLIC_HOST", "")
	s2 := &runtimeState{port: 18080, envOverrides: map[string]string{}}
	bad := &bugfix3Plugin{hostVal: "bad_host.example.com"}
	m2 := &netManager{s: s2, load: func() (netPlugin, string) { return bad, "" }}
	m2.apply("on")
	waitFor(t, "bad host stopped", func() bool {
		return os.Getenv("LINK_FAIL") == "stopped"
	})
	m2.applyMu.Lock()
	watchDone2 := m2.watchDone
	m2.applyMu.Unlock()
	m2.apply("off")
	<-watchDone2
}
