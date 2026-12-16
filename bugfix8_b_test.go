package main

// Regression tests for hunt9 fix8 group B (domain/reach/TG):
// thin snapshot resurrection of temp residue, temp-hostname
// spelling variants, non-canonical fixed hostname mis-clear
// self-heal, and destination-keyed TG failure backoff.
// Real shapes only: environ + boot snapshot + clearPublished's
// envUnset, console-owned configured values, watcher steps
// with fake send / loopback capture. No real Telegram egress.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// P2 (team02-1): clearPublished envUnsets the temp residue,
// but the boot snapshot copy must not resurrect it through
// relayHost under warming (dead VMess entrance + TG card).
func TestBugfix8BSnapshotTempResidueNotRevived(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "PUBLIC_HOST", "old-name.trycloudflare.com")
	noteEnvironSnapshotKeys(s, map[string]bool{"PUBLIC_HOST": true})
	t.Setenv("PUBLIC_HOST", "old-name.trycloudflare.com")
	t.Setenv("ARGO_DOMAIN", "")
	t.Setenv("LINK_FAIL", "warming")
	// clearPublishedHostLocked's exact writes for residue.
	if err := envUnset("PUBLIC_HOST"); err != nil {
		t.Fatal(err)
	}
	if err := envUnset("ARGO_DOMAIN"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		noteEnvCleared("PUBLIC_HOST", false)
		noteEnvCleared("ARGO_DOMAIN", false)
	})
	if got := s.relayHost(); got != "" {
		t.Fatalf("relayHost revived snapshot residue %q, want empty", got)
	}
	s.mu.Lock()
	s.disableArgo = false
	s.argoDomain = ""
	s.tunnelUp = false
	s.mu.Unlock()
	s.adoptRelayHost()
	s.mu.RLock()
	domain, up := s.argoDomain, s.tunnelUp
	s.mu.RUnlock()
	if domain != "" || up {
		t.Fatalf("adopt under warming domain=%q up=%v, want dead residue unpublished", domain, up)
	}
	// A live canonical temp hostname published after the
	// clear is registration evidence and adopts as before.
	t.Setenv("PUBLIC_HOST", "new-name.trycloudflare.com")
	if got := s.relayHost(); got != "new-name.trycloudflare.com" {
		t.Fatalf("live temp relayHost=%q, want new-name.trycloudflare.com", got)
	}
}

// P2 (team02-2): temp-hostname spelling variants (scheme,
// trailing dots, case) are residue/configuration, never a
// live publish: they must not shadow the live quick name,
// must not publish under warming, and must not count as a
// configured fixed pair.
func TestBugfix8BTempSpellingVariants(t *testing.T) {
	variants := []string{
		"https://old-name.trycloudflare.com/",
		"old-name.trycloudflare.com.",
		"old-name.trycloudflare.com..",
		"OLD-NAME.TRYCLOUDFLARE.COM.",
		"Old-Name.TryCloudflare.Com",
	}
	for _, v := range variants {
		// Residue shape: variant sitting in the environ.
		s := reachTestState(t)
		t.Setenv("PUBLIC_HOST", v)
		t.Setenv("ARGO_DOMAIN", "")
		t.Setenv("LINK_FAIL", "warming")
		if got := s.relayHost(); got != "" {
			t.Errorf("residue %q relayHost=%q, want empty", v, got)
		}
		// Adopt also clears the variant spelling out of
		// the environ so cf_start cannot read it as a
		// fixed domain on the next start.
		s.mu.Lock()
		s.disableArgo = false
		s.mu.Unlock()
		s.adoptRelayHost()
		if got := os.Getenv("PUBLIC_HOST"); got != "" {
			t.Errorf("residue %q still in environ after adopt: %q", v, got)
		}
		t.Cleanup(func() { noteEnvCleared("PUBLIC_HOST", false) })
		// Alias residue shape.
		t.Setenv("PUBLIC_HOST", "")
		t.Setenv("ARGO_DOMAIN", v)
		if got := s.relayHost(); got != "" {
			t.Errorf("alias residue %q relayHost=%q, want empty", v, got)
		}
		// Shadowing shape: console-owned paired variant
		// configured value vs live canonical quick name.
		s2 := reachTestState(t)
		setReachEnv(s2, "RELAY_CONSOLE", "1")
		setReachEnv(s2, "PUBLIC_HOST", v)
		setReachEnv(s2, "TUNNEL_SECRET", "paired-token")
		t.Setenv("PUBLIC_HOST", "new-name.trycloudflare.com")
		t.Setenv("ARGO_DOMAIN", "")
		t.Setenv("LINK_FAIL", "")
		if got := s2.relayHost(); got != "new-name.trycloudflare.com" {
			t.Errorf("configured variant %q shadowed live temp: relayHost=%q", v, got)
		}
		s2.mu.Lock()
		s2.disableArgo = false
		s2.mu.Unlock()
		s2.adoptRelayHost()
		if got := os.Getenv("PUBLIC_HOST"); got != "new-name.trycloudflare.com" {
			t.Errorf("adopt cleared live canonical temp environ: %q", got)
		}
		// Variant temp alone is not a configured pair.
		s3 := reachTestState(t)
		setReachEnv(s3, "PUBLIC_HOST", v)
		t.Setenv("PUBLIC_HOST", "")
		t.Setenv("ARGO_DOMAIN", "")
		if s3.relayPairSet() {
			t.Errorf("variant temp %q counted as configured relay pair", v)
		}
	}
	// Non-canonical fixed spellings still normalise and win
	// as a pair (guard against over-rejection).
	s := reachTestState(t)
	setReachEnv(s, "RELAY_CONSOLE", "1")
	setReachEnv(s, "PUBLIC_HOST", "https://Fixed.Example.COM/")
	setReachEnv(s, "TUNNEL_SECRET", "paired-token")
	t.Setenv("PUBLIC_HOST", "new-name.trycloudflare.com")
	if got := s.relayHost(); got != "fixed.example.com" {
		t.Fatalf("paired fixed variant relayHost=%q, want fixed.example.com", got)
	}
}

// P2 (team02-3): thin clearPublished mis-clears a
// non-canonical fixed hostname from the environ (raw string
// compare in net_plugin, outside this group's files); the
// core must republish the normalised configured pair into
// the environ so the next cf_start / watchdog restart has
// both halves instead of dying on token-without-domain.
func TestBugfix8BNonCanonicalFixedHostRepublished(t *testing.T) {
	for _, spelling := range []string{
		"Fixed.Example.COM",
		"https://fixed.example.com/",
		"fixed.example.com.",
	} {
		s := reachTestState(t)
		setReachEnv(s, "PUBLIC_HOST", spelling)
		setReachEnv(s, "TUNNEL_SECRET", "paired-token")
		noteEnvironSnapshotKeys(s, map[string]bool{
			"PUBLIC_HOST": true, "TUNNEL_SECRET": true,
		})
		t.Setenv("PUBLIC_HOST", spelling)
		t.Setenv("TUNNEL_SECRET", "paired-token")
		t.Setenv("ARGO_DOMAIN", "")
		t.Setenv("LINK_FAIL", "start")
		// The mis-clear: environ host gone, secret remains.
		if err := envUnset("PUBLIC_HOST"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { noteEnvCleared("PUBLIC_HOST", false) })
		s.mu.Lock()
		s.disableArgo = false
		s.tunnelUp = false
		s.mu.Unlock()
		s.adoptRelayHost()
		if got := os.Getenv("PUBLIC_HOST"); got != "fixed.example.com" {
			t.Errorf("spelling %q: environ PUBLIC_HOST=%q after adopt, want fixed.example.com", spelling, got)
		}
		if got := os.Getenv("TUNNEL_SECRET"); got != "paired-token" {
			t.Errorf("spelling %q: environ TUNNEL_SECRET=%q, want paired-token", spelling, got)
		}
		s.mu.RLock()
		up := s.tunnelUp
		s.mu.RUnlock()
		if up {
			t.Errorf("spelling %q: tunnelUp true under LINK_FAIL=start", spelling)
		}
	}
	// Watchdog restart path: the pair is republished before
	// the restart signal lands, so cf_start sees both halves.
	s := reachTestState(t)
	setReachEnv(s, "PUBLIC_HOST", "Fixed.Example.COM")
	setReachEnv(s, "TUNNEL_SECRET", "paired-token")
	noteEnvironSnapshotKeys(s, map[string]bool{
		"PUBLIC_HOST": true, "TUNNEL_SECRET": true,
	})
	t.Setenv("PUBLIC_HOST", "")
	t.Setenv("TUNNEL_SECRET", "paired-token")
	t.Setenv("ARGO_DOMAIN", "")
	t.Setenv("LINK_FAIL", "stopped")
	r := s.reach()
	t0 := time.Unix(1700000000, 0)
	r.nowFn = func() time.Time { return t0 }
	hostAtRestart := ""
	r.connectorActionFn = func(a string) {
		if a == "restart" {
			hostAtRestart = os.Getenv("PUBLIC_HOST")
		}
	}
	r.mu.Lock()
	r.form = reachForm{role: rolePanelOnly, wantConnector: true}
	r.formInit = true
	r.connectorAttempt = 0
	r.connectorNextTry = t0.Add(-time.Minute)
	r.mu.Unlock()
	s.mu.Lock()
	s.tunnelUp = false
	s.mu.Unlock()
	s.connectorWatchdog()
	// Simple logic: a stopped fixed pair falls back to a
	// quick tunnel, so the pair is cleared before restart.
	if hostAtRestart != "" {
		t.Fatalf("environ PUBLIC_HOST at watchdog restart=%q, want cleared for quick fallback", hostAtRestart)
	}
	// Host-only guard: an unpaired fixed name must never
	// overwrite the live quick hostname in the environ.
	s2 := reachTestState(t)
	setReachEnv(s2, "RELAY_CONSOLE", "1")
	setReachEnv(s2, "PUBLIC_HOST", "fixed.example.com")
	t.Setenv("PUBLIC_HOST", "new-name.trycloudflare.com")
	t.Setenv("TUNNEL_SECRET", "")
	t.Setenv("LINK_FAIL", "")
	s2.mu.Lock()
	s2.disableArgo = false
	s2.mu.Unlock()
	s2.adoptRelayHost()
	if got := os.Getenv("PUBLIC_HOST"); got != "new-name.trycloudflare.com" {
		t.Fatalf("host-only adopt overwrote live temp environ: %q", got)
	}
}

// P2 (team12-1): retry_after / permanent / failure backoff
// are keyed by destination (chat+token+API), not by card
// signature: sig changes and wakes inside the window must
// not retry into the flood window; a destination change
// clears the debt. Force to the same destination does not
// bypass (declared); force after a destination change
// sends at once because the debt belonged to the old one.
func TestBugfix8BTGBackoffDestinationKeyed(t *testing.T) {
	s := bugfix2FTGState(t)
	setReachEnv(s, "NOTIFY_ON", "1")
	w := &tgWatcherState{}
	attempts := 0
	fail429 := func(string) error {
		attempts++
		return &tgSendError{msg: "telegram HTTP 429", retryAfter: 25 * time.Minute}
	}
	now := time.Now()
	if d := s.tgNotifyStep(w, now, fail429); attempts != 1 || d != 25*time.Minute {
		t.Fatalf("first attempt=%d delay=%v, want 1/25m", attempts, d)
	}
	// Sig changes (candidate flap / tunnel rename) + wake
	// steps inside the flood window: no retry.
	for i, host := range []string{"203.0.113.10", "203.0.113.11", "203.0.113.12"} {
		setReachEnv(s, "NODE_HOST", host)
		d := s.tgNotifyStep(w, now.Add(time.Duration(i+1)*time.Minute), fail429)
		if attempts != 1 {
			t.Fatalf("sig change %d retried inside retry_after: attempts=%d", i, attempts)
		}
		if d <= 20*time.Minute || d > 25*time.Minute {
			t.Fatalf("sig change %d delay=%v, want remaining flood window", i, d)
		}
	}
	// Watcher rebuild (fresh local state, same card) too.
	s.tgNotifyStep(&tgWatcherState{}, now.Add(4*time.Minute), fail429)
	if attempts != 1 {
		t.Fatalf("rebuilt watcher retried inside retry_after: attempts=%d", attempts)
	}
	// Force to the same destination does not bypass.
	s.mu.Lock()
	s.tgForceNotify = true
	s.tgForceAt = now.Add(5 * time.Minute)
	s.mu.Unlock()
	s.tgNotifyStep(w, now.Add(5*time.Minute), fail429)
	if attempts != 1 {
		t.Fatalf("force to same destination bypassed retry_after: attempts=%d", attempts)
	}
	// Destination change clears the debt: immediate attempt.
	setReachEnv(s, "NOTIFY_CHAT", "999999")
	s.tgNotifyStep(w, now.Add(6*time.Minute), fail429)
	if attempts != 2 {
		t.Fatalf("destination change did not clear backoff: attempts=%d", attempts)
	}
	// The new destination's window binds sig changes again.
	setReachEnv(s, "NODE_HOST", "203.0.113.13")
	s.tgNotifyStep(w, now.Add(7*time.Minute), fail429)
	if attempts != 2 {
		t.Fatalf("sig change retried inside new destination window: attempts=%d", attempts)
	}
	// After the window the latest card attempts again.
	s.mu.Lock()
	s.tgForceNotify = false
	s.mu.Unlock()
	s.tgNotifyStep(w, now.Add(32*time.Minute), fail429)
	if attempts != 3 {
		t.Fatalf("no attempt after retry_after window: attempts=%d", attempts)
	}

	// Permanent verdict: same destination-keyed cadence.
	s2 := bugfix2FTGState(t)
	setReachEnv(s2, "NOTIFY_ON", "1")
	w2 := &tgWatcherState{}
	permAttempts := 0
	failPerm := func(string) error {
		permAttempts++
		return &tgSendError{msg: "telegram HTTP 400", permanent: true}
	}
	s2.tgNotifyStep(w2, now, failPerm)
	setReachEnv(s2, "NODE_HOST", "203.0.113.10")
	s2.tgNotifyStep(w2, now.Add(time.Minute), failPerm)
	if permAttempts != 1 {
		t.Fatalf("permanent cadence bypassed by sig change: attempts=%d", permAttempts)
	}
	setReachEnv(s2, "NOTIFY_TOKEN", "other-bot-token")
	s2.tgNotifyStep(w2, now.Add(2*time.Minute), failPerm)
	if permAttempts != 2 {
		t.Fatalf("token change did not clear permanent debt: attempts=%d", permAttempts)
	}

	// Generic failure: streak is destination-keyed too --
	// a sig change inside the backoff neither retries early
	// nor resets the ladder to the first rung.
	s3 := bugfix2FTGState(t)
	setReachEnv(s3, "NOTIFY_ON", "1")
	w3 := &tgWatcherState{}
	genAttempts := 0
	failGen := func(string) error {
		genAttempts++
		return fmt.Errorf("boom")
	}
	if d := s3.tgNotifyStep(w3, now, failGen); genAttempts != 1 || d != 15*time.Second {
		t.Fatalf("generic first attempts=%d delay=%v, want 1/15s", genAttempts, d)
	}
	setReachEnv(s3, "NODE_HOST", "203.0.113.10")
	s3.tgNotifyStep(w3, now.Add(5*time.Second), failGen)
	if genAttempts != 1 {
		t.Fatalf("generic backoff bypassed by sig change: attempts=%d", genAttempts)
	}
	if d := s3.tgNotifyStep(w3, now.Add(16*time.Second), failGen); genAttempts != 2 || d != 30*time.Second {
		t.Fatalf("generic ladder reset by sig change: attempts=%d delay=%v, want 2/30s", genAttempts, d)
	}
}

// P3 (team02-1): tgNotifyFacts tempHost must describe the
// card after refresh/adopt, not the pre-refresh hostname.
func TestBugfix8BTGFactsTempHostAfterRefresh(t *testing.T) {
	s := bugfix7TempState(t, "bbb-name.trycloudflare.com")
	s.mu.Lock()
	s.argoDomain = "fixed.example.com"
	s.tunnelHost = "fixed.example.com"
	s.mu.Unlock()
	if f := s.tgNotifyFacts(); !f.tempHost {
		t.Fatal("facts tempHost=false though refresh adopted a temp hostname")
	}
	s2 := bugfix7TempState(t, "old-name.trycloudflare.com")
	t.Setenv("PUBLIC_HOST", "fixed.example.com")
	if f := s2.tgNotifyFacts(); f.tempHost {
		t.Fatal("facts tempHost=true though refresh adopted a fixed hostname")
	}
}

// P3 (team02-2): an unknown LINK_FAIL reason (panel typo /
// version skew) must not restart the connector at once;
// it follows the warming clock and escalates only past
// the timeout, matching linkSuppressesRelay's no-verdict
// reading.
func TestBugfix8BWatchdogUnknownReason(t *testing.T) {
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
	r.connectorAttempt = 0
	r.connectorNextTry = t0.Add(-time.Minute)
	r.mu.Unlock()
	s.mu.Lock()
	s.tunnelUp = false
	s.mu.Unlock()
	t.Setenv("LINK_FAIL", "garbage-reason")
	s.connectorWatchdog()
	if len(actions) != 0 {
		t.Fatalf("unknown reason restarted immediately: %v", actions)
	}
	now = t0.Add(connectorWarmingTimeout + time.Minute)
	s.connectorWatchdog()
	if len(actions) != 1 || actions[0] != "restart" {
		t.Fatalf("unknown reason past warming timeout actions=%v, want [restart]", actions)
	}
}

// P3 (team12-5/6): send-layer verdicts -- retry_after
// overflow clamps instead of wrapping negative; a 200
// with a non-JSON body is not a delivery (empty-body
// 2xx still is, declared).
func TestBugfix8BSendVerdictClamps(t *testing.T) {
	var mode atomic.Int32
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch mode.Load() {
		case 1: // JSON retry_after overflow
			w.WriteHeader(429)
			fmt.Fprint(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":10000000000}}`)
		case 2: // header retry_after overflow
			w.Header().Set("Retry-After", "10000000000")
			w.WriteHeader(429)
			fmt.Fprint(w, `{"ok":false,"error_code":429}`)
		case 3: // 200 HTML error page from a proxy
			fmt.Fprint(w, `<html><body>bad gateway</body></html>`)
		case 4: // 204 empty
			w.WriteHeader(204)
		case 5: // 200 empty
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

	for _, m := range []int32{1, 2} {
		mode.Store(m)
		err := s.sendTelegramText("x")
		if ra := tgRetryAfter(err); ra <= 0 || ra > 7*24*time.Hour {
			t.Fatalf("mode %d retry_after=%v, want clamped to (0,7d]", m, ra)
		}
	}
	mode.Store(3)
	before := hits.Load()
	if err := s.sendTelegramText("x"); err == nil {
		t.Fatal("200 non-JSON body judged delivered")
	} else if tgPermanent(err) {
		t.Fatal("200 non-JSON body judged permanent (would drop honeypot alerts)")
	}
	if got := hits.Load() - before; got != 1 {
		t.Fatalf("200 non-JSON hits=%d, want 1 (watcher backoff, no blind retry)", got)
	}
	for _, m := range []int32{4, 5} {
		mode.Store(m)
		if err := s.sendTelegramText("x"); err != nil {
			t.Fatalf("mode %d empty-body 2xx err=%v, want delivered", m, err)
		}
	}
}

// P3 (team12-4): NOTIFY_LAST_AT/TEMP get the same
// source-layer check as SIG; an environ copy spliced onto
// a sealed SIG must not forge the restart-debounce record.
func TestBugfix8BNotifyLastAtTempSourceLayer(t *testing.T) {
	at := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	t.Setenv("NOTIFY_LAST_AT", at)
	t.Setenv("NOTIFY_LAST_TEMP", "1")
	s := bugfix3State(t, map[string]string{
		"NOTIFY_LAST_SIG":  "sealed-sig",
		"NOTIFY_LAST_AT":   at,
		"NOTIFY_LAST_TEMP": "1",
	})
	noteEnvironSnapshotKeys(s, map[string]bool{
		"NOTIFY_LAST_AT": true, "NOTIFY_LAST_TEMP": true,
	})
	if sig, _, _ := s.tgPersistedLastSend(); sig != "" {
		t.Fatalf("environ AT/TEMP spliced onto sealed SIG accepted: %q", sig)
	}
	// Control: sealed record with no environ copy is read.
	t.Setenv("NOTIFY_LAST_AT", "")
	t.Setenv("NOTIFY_LAST_TEMP", "")
	s2 := bugfix3State(t, map[string]string{
		"NOTIFY_LAST_SIG":  "sealed-sig",
		"NOTIFY_LAST_AT":   at,
		"NOTIFY_LAST_TEMP": "1",
	})
	if sig, _, temp := s2.tgPersistedLastSend(); sig != "sealed-sig" || !temp {
		t.Fatalf("sealed record rejected: sig=%q temp=%v", sig, temp)
	}
}

// P3 (team12-7b): a repeat-window stamp in the future
// (clock was ahead at send) must not suppress the flap-back
// card until the clock catches up plus the whole window;
// it clamps to first observation.
func TestBugfix8BRepeatWindowFutureStamp(t *testing.T) {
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
	// A's stamp sits an hour in the future; flap back to A.
	for sig := range s.tgRecentSigs {
		if sig != s.tgSentSig {
			s.tgRecentSigs[sig] = now.Add(time.Hour)
		}
	}
	setReachEnv(s, "NODE_HOST", "203.0.113.9")
	s.tgNotifyStep(w, now.Add(5*time.Minute), send)
	if sends != 2 {
		t.Fatalf("flap-back inside repeat window sent: sends=%d", sends)
	}
	s.tgNotifyStep(w, now.Add(36*time.Minute), send)
	s.tgNotifyStep(w, now.Add(36*time.Minute+11*time.Second), send)
	if sends != 3 {
		t.Fatalf("future stamp suppressed past clamped window: sends=%d want 3", sends)
	}
}

// Integration: a temp hostname the boot snapshot captured
// from the live environ (classic publish before boot,
// scrubEnv then wipes libc) is registration evidence until
// a clear removes it; only then is it residue (CI selftest).
func TestBugfix8IntSnapshotTempLiveUntilClear(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "ARGO_DOMAIN", "boot-name.trycloudflare.com")
	noteEnvironSnapshotKeys(s, map[string]bool{"ARGO_DOMAIN": true})
	t.Setenv("PUBLIC_HOST", "")
	if err := envUnset("PUBLIC_HOST"); err != nil {
		t.Fatal(err)
	}
	// Scrub shape: libc no longer holds it, snapshot does,
	// and no deliberate clear of ARGO_DOMAIN happened.
	t.Setenv("ARGO_DOMAIN", "boot-name.trycloudflare.com")
	if err := envUnset("ARGO_DOMAIN"); err != nil {
		t.Fatal(err)
	}
	noteEnvCleared("ARGO_DOMAIN", false)
	t.Cleanup(func() { noteEnvCleared("ARGO_DOMAIN", false) })
	if got := s.relayHost(); got != "boot-name.trycloudflare.com" {
		t.Fatalf("snapshot live temp relayHost=%q, want boot publish", got)
	}
	noteEnvCleared("ARGO_DOMAIN", true)
	if got := s.relayHost(); got != "" {
		t.Fatalf("cleared snapshot temp revived %q, want empty", got)
	}
}
