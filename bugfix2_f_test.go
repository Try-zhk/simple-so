package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Bug-hunt3 F group: honeypot/TG integration fixes in industrial.go.

// A second rotation inside the first grace window must not void the
// first grace token: it shifts to PREV2 with its deadline intact.
func TestHoneypotSecondRotationKeepsFirstGrace(t *testing.T) {
	s := &runtimeState{baseDir: tempDirRetry(t)}
	t.Setenv("ACCESS_TOKEN", "token-a")
	t.Setenv("HONEYPOT_TOKEN", "decoy-a")
	if s.subTokenAccepted("decoy-a") {
		t.Fatal("decoy accepted")
	}
	tokenB := s.getEnv("ACCESS_TOKEN", "")
	if tokenB == "" || tokenB == "token-a" || !s.subTokenAccepted("token-a") {
		t.Fatal("first rotation/grace broken")
	}
	// Second hit after the debounce window, presenting the new decoy.
	s.lastHoneypotRotate = time.Now().Add(-honeypotDebounce - time.Minute)
	decoyB := s.getEnv("HONEYPOT_TOKEN", "")
	if decoyB == "" || decoyB == "decoy-a" {
		t.Fatal("decoy not rotated")
	}
	if s.subTokenAccepted(decoyB) {
		t.Fatal("second decoy accepted")
	}
	tokenC := s.getEnv("ACCESS_TOKEN", "")
	if tokenC == "" || tokenC == tokenB {
		t.Fatal("second rotation did not mint a new token")
	}
	if !s.subTokenAccepted(tokenC) || !s.subTokenAccepted(tokenB) {
		t.Fatal("current/previous token rejected after second rotation")
	}
	if !s.subTokenAccepted("token-a") {
		t.Fatal("first grace token voided by second rotation")
	}
	// PREV2 expiry is honoured.
	t.Setenv("ACCESS_TOKEN_PREV2_UNTIL", strconv.FormatInt(time.Now().Unix()-10, 10))
	// The rotated value wins over the panel env, so expire it in the
	// override layer the way time passing would.
	s.mu.Lock()
	s.envOverrides["ACCESS_TOKEN_PREV2_UNTIL"] = strconv.FormatInt(time.Now().Unix()-10, 10)
	s.mu.Unlock()
	if s.subTokenAccepted("token-a") {
		t.Fatal("expired PREV2 grace token accepted")
	}
}

// Escape hatch: a fresh panel token (neither current nor grace)
// hands ownership back to the panel; the untouched pre-rotation
// panel value must not.
func TestRotationEscapeHatchFreshPanelToken(t *testing.T) {
	s := &runtimeState{baseDir: tempDirRetry(t)}
	t.Setenv("ACCESS_TOKEN", "token-a")
	t.Setenv("HONEYPOT_TOKEN", "decoy-a")
	if s.subTokenAccepted("decoy-a") {
		t.Fatal("decoy accepted")
	}
	rotated := s.getEnv("ACCESS_TOKEN", "")
	if rotated == "token-a" || !s.rotationOwned() {
		t.Fatal("rotation should own credentials while panel is untouched")
	}
	// Operator sets a brand-new token in the panel: it wins.
	t.Setenv("ACCESS_TOKEN", "operator-fresh")
	if s.rotationOwned() {
		t.Fatal("fresh panel token must escape rotation ownership")
	}
	if got := s.getEnv("ACCESS_TOKEN", ""); got != "operator-fresh" {
		t.Fatalf("panel token not honoured: %q", got)
	}
	if !s.subTokenAccepted("operator-fresh") {
		t.Fatal("fresh panel token rejected")
	}
}

// A failed alert send keeps the debounce stamp: rolling it back
// let the next hit re-alert immediately and duplicate a card
// whose delivery was merely ambiguous. The failed alert retries
// from the pending queue after a backoff instead.
func TestHoneypotAlertFailureKeepsDebounce(t *testing.T) {
	resetHoneypotAlertGate()
	t.Cleanup(resetHoneypotAlertGate)
	s := &runtimeState{}
	stamp := time.Now()
	s.lastHoneypotAlert = stamp
	honeypotAlertGate.Lock()
	honeypotAlertGate.last = stamp
	honeypotAlertGate.inFlight = true
	honeypotAlertGate.Unlock()
	s.honeypotAlertFailed(stamp, 2)
	if !s.lastHoneypotAlert.Equal(stamp) {
		t.Fatal("failed send clobbered the alert stamp")
	}
	honeypotAlertGate.Lock()
	defer honeypotAlertGate.Unlock()
	if !honeypotAlertGate.last.Equal(stamp) {
		t.Fatal("failed send released the shared debounce stamp")
	}
	if honeypotAlertGate.inFlight {
		t.Fatal("failed send left the alert slot in flight")
	}
}

// Suppressed hits are reported on the next card, not silently reset.
func TestHoneypotCardReportsSuppressed(t *testing.T) {
	s := &runtimeState{port: 443, serverIP: "203.0.113.7"}
	card := s.honeypotCardSuppressed(time.Now(), true, 3)
	if !strings.Contains(card, "另有 3 次命中已合并") {
		t.Fatalf("card missing suppressed count: %q", card)
	}
	if strings.Contains(s.honeypotCardAt(time.Now(), true), "另有") {
		t.Fatal("zero suppressed must not add the line")
	}
}

// The decoy is checked even with no ACCESS_TOKEN configured (the
// HTTP layer must call subTokenAccepted unconditionally; this pins
// the industrial.go half of that contract).
func TestHoneypotCheckedWithoutAccessToken(t *testing.T) {
	s := &runtimeState{baseDir: tempDirRetry(t)}
	t.Setenv("ACCESS_TOKEN", "")
	t.Setenv("HONEYPOT_TOKEN", "decoy-only")
	if s.subTokenAccepted("decoy-only") {
		t.Fatal("decoy accepted as open subscription")
	}
	if !s.subTokenAccepted("anything-else") {
		t.Fatal("tokenless subscription should stay open for non-decoys")
	}
}

// --- F-group core handover: HTTP honeypot gate, TG watcher,
// identity/cert persistence loudness. ---

// bugfix2FLogSince returns the console lines pushed after mark.
// It must go through the sequence cursor, not snapshot lengths:
// with the ring at cap-1 lines, two pushes grow it by one slot,
// so a length-based slice dropped the first line (the identity
// warning) and kept only the second (the certificate warning) --
// the full-suite-only failure of
// TestBugfix2FIdentityCertWriteErrorsLoud.
func bugfix2FLogSince(mark uint64) string {
	return strings.Join(consoleLogSince(mark), "\n")
}

// The ring-wrap case above, pinned: at cap-1 lines both new
// lines must come back, and only the new lines.
func TestBugfix2FConsoleLogSinceRingWrap(t *testing.T) {
	consoleLogMu.Lock()
	saved := append([]string{}, consoleLogLines...)
	consoleLogLines = nil
	consoleLogMu.Unlock()
	defer func() {
		consoleLogMu.Lock()
		consoleLogLines = saved
		consoleLogMu.Unlock()
	}()
	for i := 0; i < consoleLogCap-1; i++ {
		consoleLogPush("[info] filler " + strconv.Itoa(i))
	}
	mark := consoleLogMark()
	consoleLogPush("[warn] identity state could not be written (regression)")
	consoleLogPush("[warn] certificate generation failed (regression)")
	log := bugfix2FLogSince(mark)
	if !strings.Contains(log, "identity state could not be written") ||
		!strings.Contains(log, "certificate generation failed") {
		t.Fatalf("ring wrap dropped a line, log=%q", log)
	}
	if strings.Contains(log, "filler") {
		t.Fatalf("since returned pre-mark lines, log=%q", log)
	}
	// Full ring: one more push still returns exactly that line.
	mark = consoleLogMark()
	consoleLogPush("[warn] after full (regression)")
	if log := bugfix2FLogSince(mark); !strings.Contains(log, "after full") ||
		strings.Contains(log, "certificate generation failed") {
		t.Fatalf("full-ring since wrong, log=%q", log)
	}
}

// The subscription HTTP entry must call subTokenAccepted
// unconditionally: with no ACCESS_TOKEN the old entry served a
// presented honeypot token like any other request, and in
// heying's default account mode the decoy never fired at all.
func TestBugfix2FHoneypotWithoutAccessToken(t *testing.T) {
	t.Setenv("ACCESS_TOKEN", "")
	s := adminTestState(t)
	s.subPath = "sub123"
	s.cachedSub = "QUJD"
	setReachEnv(s, "HONEYPOT_TOKEN", "decoy-token-123")
	setReachEnv(s, "NOTIFY_ON", "0")
	// Heying's default account mode; the plain forms ignore it.
	setReachEnv(s, "SUB_MODE", "account")

	resp := driftRespond(t, s, "GET", "/sub123?token=decoy-token-123",
		"192.0.2.50:1", nil, "")
	if !strings.Contains(statusLine(resp), " 404 ") {
		t.Fatalf("honeypot presentation = %q, want 404", statusLine(resp))
	}
	s.mu.RLock()
	hp := s.envOverrides["HONEYPOT_TOKEN"]
	rotated := s.envOverrides["ACCESS_TOKEN_ROTATED"]
	s.mu.RUnlock()
	if hp == "decoy-token-123" || rotated != "1" {
		t.Fatalf("honeypot did not trip/rotate: hpChanged=%v rotated=%q",
			hp != "decoy-token-123", rotated)
	}

	// No token at all: open subscription where an endpoint exists,
	// the same 404 where account mode serves none.
	resp = driftRespond(t, s, "GET", "/sub123", "192.0.2.50:1", nil, "")
	if reachSubEndpoint(s) {
		if !strings.Contains(statusLine(resp), " 200 ") {
			t.Fatalf("open subscription = %q, want 200", statusLine(resp))
		}
	} else if !strings.Contains(statusLine(resp), " 404 ") {
		t.Fatalf("account mode subscription = %q, want 404", statusLine(resp))
	}
}

func TestBugfix2FSubHasWSNode(t *testing.T) {
	// base64("vmess://abc")
	if !subHasWSNode("dm1lc3M6Ly9hYmM=") {
		t.Fatal("vmess ws node missed")
	}
	if !subHasWSNode("vless://id@edge:443?security=tls&type=ws&host=h#x\n") {
		t.Fatal("vless ws node missed")
	}
	if !subHasWSNode("trojan://id@edge:443?security=tls&type=ws&host=h#x\n") {
		t.Fatal("trojan ws node missed")
	}
	if subHasWSNode("vless://id@203.0.113.9:443?security=reality&type=tcp#x\n") {
		t.Fatal("direct reality node claimed as ws")
	}
	if subHasWSNode("hysteria2://id@203.0.113.9:443/?sni=x#x\n") {
		t.Fatal("hy2 node claimed as ws")
	}
	if subHasWSNode("") {
		t.Fatal("empty sub claimed ws node")
	}
}

// bugfix2FTGState builds a state whose refreshSubscription yields
// a direct node, with notifications configured but switchable.
func bugfix2FTGState(t *testing.T) *runtimeState {
	t.Helper()
	s := reachTestState(t)
	setReachEnv(s, "NODE_HOST", "203.0.113.9")
	setReachEnv(s, "NOTIFY_TOKEN", "test-bot-token")
	setReachEnv(s, "NOTIFY_CHAT", "424242")
	setReachEnv(s, "NOTIFY_ON", "0")
	s.uuid = "11111111-2222-4333-8444-555555555555"
	s.subPath = "sub123"
	s.publicKey = "test-public-key"
	s.shortID = "0123456789abcdef"
	s.spx = "testspx1"
	s.realitySNI = "www.bing.com"
	s.certPin = "ABCD"
	s.mu.Lock()
	s.disableArgo = true
	s.mu.Unlock()
	s.noteEngineBuilt(s.currentForm(), true, true, true)
	return s
}

func TestBugfix2FTGWatcherHotEnableChangeAndForce(t *testing.T) {
	s := bugfix2FTGState(t)
	w := &tgWatcherState{}
	sends := 0
	send := func(string) error { sends++; return nil }
	now := time.Now()

	// Disabled at boot: no send, but the watcher is alive.
	s.tgNotifyStep(w, now, send)
	if sends != 0 {
		t.Fatalf("sent while disabled: %d", sends)
	}
	// Hot enable: next poll sends, no restart needed.
	setReachEnv(s, "NOTIFY_ON", "1")
	s.tgNotifyStep(w, now, send)
	if sends != 1 {
		t.Fatalf("hot enable did not send: %d", sends)
	}
	// Unchanged: no repeat card.
	s.tgNotifyStep(w, now.Add(time.Minute), send)
	if sends != 1 {
		t.Fatalf("unchanged card re-sent: %d", sends)
	}
	// Changed entrance: debounced one poll, then re-notified.
	setReachEnv(s, "NODE_HOST", "203.0.113.10")
	s.tgNotifyStep(w, now.Add(2*time.Minute), send)
	if sends != 1 {
		t.Fatalf("change sent without stability poll: %d", sends)
	}
	s.tgNotifyStep(w, now.Add(2*time.Minute+11*time.Second), send)
	if sends != 2 {
		t.Fatalf("stable change did not re-notify: %d", sends)
	}
	// Forced (console credential/switch edit): immediate resend.
	s.mu.Lock()
	s.tgForceNotify = true
	s.mu.Unlock()
	s.tgNotifyStep(w, now.Add(3*time.Minute), send)
	if sends != 3 {
		t.Fatalf("forced notify did not send: %d", sends)
	}
}

func TestBugfix2FTGWatcherHardFailureRetriesAndWarns(t *testing.T) {
	s := bugfix2FTGState(t)
	setReachEnv(s, "NOTIFY_ON", "1")
	w := &tgWatcherState{}
	attempts := 0
	fail := func(string) error { attempts++; return errors.New("boom") }
	now := time.Now()
	before := consoleLogMark()
	delay := s.tgNotifyStep(w, now, fail)
	if attempts != 1 || delay != 15*time.Second {
		t.Fatalf("first failure: attempts=%d delay=%v", attempts, delay)
	}
	if log := bugfix2FLogSince(before); !strings.Contains(log, "telegram notification failed") {
		t.Fatalf("hard failure was silent, log=%q", log)
	}
	// No give-up: many failures later it still attempts, with
	// backoff capped at five minutes.
	for i := 0; i < 20; i++ {
		delay = s.tgNotifyStep(w, now.Add(time.Duration(i)*time.Minute), fail)
	}
	if attempts != 21 {
		t.Fatalf("watcher gave up: attempts=%d", attempts)
	}
	if delay > 5*time.Minute {
		t.Fatalf("backoff uncapped: %v", delay)
	}
	// Recovery sends and clears the failure streak.
	sends := 0
	s.tgNotifyStep(w, now.Add(time.Hour), func(string) error { sends++; return nil })
	if sends != 1 || w.failures != 0 {
		t.Fatalf("recovery: sends=%d failures=%d", sends, w.failures)
	}
}

func TestBugfix2FTGWatcherWarmGraceAndWSReady(t *testing.T) {
	// Tunnel warming (not up, not disabled, no hard failure): the
	// direct card goes out after the grace instead of never.
	s := bugfix2FTGState(t)
	setReachEnv(s, "NOTIFY_ON", "1")
	s.mu.Lock()
	s.disableArgo = false
	s.tunnelUp = false
	s.mu.Unlock()
	w := &tgWatcherState{}
	sends := 0
	send := func(string) error { sends++; return nil }
	now := time.Now()
	s.tgNotifyStep(w, now, send)
	if sends != 0 {
		t.Fatalf("sent before warm grace: %d", sends)
	}
	s.tgNotifyStep(w, now.Add(tgWarmGrace+time.Second), send)
	if sends != 1 {
		t.Fatalf("warm grace expired without sending: %d", sends)
	}

	// Tunnel up with a WS channel (vless in heying single mode,
	// vmess in the plain forms): ready immediately, no grace wait.
	s2 := bugfix2FTGState(t)
	setReachEnv(s2, "NOTIFY_ON", "1")
	setReachEnv(s2, "TUNNEL_ENABLE", "1")
	setReachEnv(s2, "CHANNEL_MODE", "single")
	setReachEnv(s2, "CHANNEL_PROTOCOL", "vless")
	s2.mu.Lock()
	s2.disableArgo = false
	s2.tunnelUp = true
	s2.argoDomain = "abc.trycloudflare.com"
	s2.argoInboundLive = true
	s2.mu.Unlock()
	s2.noteEngineBuilt(s2.currentForm(), true, true, true)
	w2 := &tgWatcherState{}
	sends2 := 0
	s2.tgNotifyStep(w2, now, func(string) error { sends2++; return nil })
	if sends2 != 1 {
		t.Fatalf("ws-ready tunnel did not send immediately: %d", sends2)
	}
}

func TestBugfix2FStartTelegramNotifyRestartable(t *testing.T) {
	s := bugfix2FTGState(t) // NOTIFY_ON=0: watcher still runs
	waitRunning := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			s.mu.RLock()
			running := s.tgWatcherRunning
			s.mu.RUnlock()
			if running == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("tgWatcherRunning never became %v", want)
	}
	stop := make(chan struct{})
	s.mu.Lock()
	s.stopCh = stop
	s.running = true // fix7 F watcher gate
	s.mu.Unlock()
	s.startTelegramNotify()
	waitRunning(true)
	close(stop)
	waitRunning(false)
	// A fresh start in the same process gets a fresh watcher (the
	// old sync.Once stayed consumed forever).
	stop2 := make(chan struct{})
	s.mu.Lock()
	s.stopCh = stop2
	s.running = true
	s.mu.Unlock()
	s.startTelegramNotify()
	waitRunning(true)
	close(stop2)
	waitRunning(false)
}

func TestBugfix2FIdentityCertWriteErrorsLoud(t *testing.T) {
	// generateCert surfaces write failures instead of nil.
	dir := tempDirRetry(t)
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	s := &runtimeState{envOverrides: map[string]string{}}
	if err := s.generateCert(filepath.Join(blocker, "tls.crt"),
		filepath.Join(blocker, "tls.key")); err == nil {
		t.Fatal("generateCert swallowed the write error")
	}

	// Identity write failure warns the operator, value still used.
	s2 := adminTestState(t)
	s2.runtimeDir = filepath.Join(blocker, "state")
	setReachEnv(s2, "UUID", "11111111-2222-4333-8444-555555555555")
	before := consoleLogMark()
	if got := s2.resolveStableUUID(); got != "11111111-2222-4333-8444-555555555555" {
		t.Fatalf("resolveStableUUID = %q", got)
	}
	if log := bugfix2FLogSince(before); !strings.Contains(log, "identity file could not be written") {
		t.Fatalf("identity write failure silent, log=%q", log)
	}

	// Keypair/cert state write failures warn instead of vanishing.
	s3 := adminTestState(t)
	s3.runtimeDir = filepath.Join(blocker, "state")
	s3.privateKey = "test-private-key"
	s3.publicKey = "test-public-key"
	s3.shortID = "0123456789abcdef"
	s3.spx = "testspx1"
	before = consoleLogMark()
	if err := s3.ensureKeysAndCerts(); err != nil {
		t.Fatalf("ensureKeysAndCerts should tolerate but warn: %v", err)
	}
	log := bugfix2FLogSince(before)
	if !strings.Contains(log, "identity state could not be written") {
		t.Fatalf("keypair state write failure silent, log=%q", log)
	}
	if !strings.Contains(log, "certificate generation failed") {
		t.Fatalf("certificate failure silent, log=%q", log)
	}
}
