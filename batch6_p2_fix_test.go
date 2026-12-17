package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// P2-6: cookie Max-Age, server idle expiry and absolute
// lifetime are one number, and the login form says so
// (including the restart caveat: sessions are in-memory).
func TestP2SessionLifetimeAligned(t *testing.T) {
	if adminSessionIdle != adminSessionMaxAge {
		t.Fatalf("idle %v != absolute %v", adminSessionIdle, adminSessionMaxAge)
	}
	cookie := adminSetCookie("abc").value
	want := "Max-Age=" + strconv.Itoa(int(adminSessionMaxAge/time.Second))
	if !strings.Contains(cookie, want) {
		t.Fatalf("cookie %q missing %q", cookie, want)
	}
	form := adminLoginForm("/admin")
	if !strings.Contains(form, "30 天") || !strings.Contains(form, "重启") {
		t.Fatalf("login form lacks lifetime wording: %q", form)
	}
	// A session idle for a day is still valid inside the
	// aligned lifetime; past it, it is not.
	g := &adminGuard{sessions: make(map[string]*adminSession)}
	id, sess := g.newSession("secret")
	if sess == nil {
		t.Fatal("no session")
	}
	g.mu.Lock()
	sess.created = time.Now().Add(-24 * time.Hour)
	sess.expires = time.Now().Add(-time.Hour)
	g.mu.Unlock()
	// Idle expiry is the gate: refresh it as a visit a day
	// after login would have found it (expires = created+idle
	// at mint, renewed on each visit).
	g.mu.Lock()
	sess.expires = sess.created.Add(adminSessionIdle)
	g.mu.Unlock()
	if g.session(id, "secret") == nil {
		t.Fatal("day-old session rejected inside aligned lifetime")
	}
	g.mu.Lock()
	sess.created = time.Now().Add(-adminSessionMaxAge - time.Hour)
	g.mu.Unlock()
	if g.session(id, "secret") != nil {
		t.Fatal("session past absolute lifetime accepted")
	}
}

// P2-10: deferred classification follows the final pending
// action, and the /save path uses the captured classification
// (a double-insurance off over a dead tunnel is not
// disruptive), not a re-derivation from the action word.
func TestP2DeferredClassificationFollowsFinalAction(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("LINK_FAIL", "warming")
	s.mu.Lock()
	s.tunnelUp = true
	s.argoDomain = "fixed.example.test"
	s.mu.Unlock()
	s.beginDeferredConnectorDrive()
	s.recordDeferredConnectorDrive("off") // carrying: disruptive
	if !s.pendingDeferredConnectorDisrupt() {
		t.Fatal("off over carrying connector not disruptive")
	}
	// Operator flips back on in the same window: final
	// pending action is on, classification must follow it.
	t.Setenv("LINK_FAIL", "")
	s.recordDeferredConnectorDrive("on")
	if got := s.pendingDeferredConnectorDrive(); got != "on" {
		t.Fatalf("pending=%q want on", got)
	}
	if s.pendingDeferredConnectorDisrupt() {
		t.Fatal("superseded off left disruptive classification on final on")
	}
	s.cancelDeferredConnectorDrive()

	// /save path: tunnel-origin save turning the tunnel off
	// when no connector may carry the panel (dead verdict,
	// no domain) records a non-disruptive off; the result
	// must not claim disrupt (intermediate page).
	s2 := reachTestState(t)
	t.Setenv("LINK_FAIL", "off")
	form := browserForm(s2, "secret")
	form["TUNNEL_ENABLE"] = []string{"0"}
	res, err := s2.adminSaveHTTP("secret", form, nil, true)
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if res.disrupt {
		t.Fatal("save over dead tunnel classified disruptive")
	}
	if res.deferred != nil {
		res.deferred() // drain window
	}
}

// P2-12: fixed+quic/auto gets a fixed+http2 trial before
// the pair is dropped to quick+http2: one variable at a
// time, fixed domain survives a UDP-only failure.
func TestP2FixedHTTP2LadderStep(t *testing.T) {
	var sup connectorSupervisor
	d := connectorDesired{Want: true, Pair: true, Proto: "quic", ConfigKey: "a"}
	sup.reconcile(supT0, d, warming())
	if a := sup.reconcile(supT0.Add(90*time.Second), d, warming()); a != connectorActionProtoFallbackRestart {
		t.Fatalf("trial1 90s action=%v want proto-fallback restart", a)
	}
	st := sup.snapshot()
	if st.Trial != 2 || st.Mode != "fixed" || st.Proto != "http2" || st.FellBack || !st.ProtoFellBack {
		t.Fatalf("status=%+v want trial2 fixed/http2 protoFellBack only", st)
	}
	if txt := st.panelText(supT0.Add(100 * time.Second)); !strings.Contains(txt, "fixed/http2") ||
		strings.Contains(txt, "降级临时") {
		t.Fatalf("panel=%q want fixed/http2 without quick-fallback wording", txt)
	}
	// Self-published http2 read back must not reset episode.
	d.Proto = "http2"
	if a := sup.reconcile(supT0.Add(100*time.Second), d, warming()); a != connectorActionNone {
		t.Fatalf("trial2 early action=%v want none", a)
	}
	// Fixed+http2 also unregistered at its own 90s: only now
	// drop the pair to quick+http2 (trial 3).
	if a := sup.reconcile(supT0.Add(180*time.Second), d, warming()); a != connectorActionFallbackRestart {
		t.Fatalf("trial2 90s action=%v want quick fallback restart", a)
	}
	st = sup.snapshot()
	if st.Trial != 3 || st.Mode != "quick" || st.Proto != "http2" || !st.FellBack {
		t.Fatalf("status=%+v want trial3 quick/http2 fellBack", st)
	}
	// Trial 3 unregistered: probe, once.
	if a := sup.reconcile(supT0.Add(270*time.Second), d, warming()); a != connectorActionProbe {
		t.Fatalf("trial3 90s action=%v want probe", a)
	}
	// Manual reset retries fixed+quic from trial 1.
	sup.manualReset(supT0.Add(300 * time.Second))
	d.Proto = "quic"
	sup.reconcile(supT0.Add(300*time.Second), d, warming())
	st = sup.snapshot()
	if st.Trial != 1 || st.Mode != "fixed" || st.Proto != "quic" || st.FellBack || st.ProtoFellBack {
		t.Fatalf("after reset status=%+v want trial1 fixed/quic clean", st)
	}
	// Fixed+http2 from the start: no proto step to take,
	// straight to quick fallback at 90s.
	var sup2 connectorSupervisor
	d2 := connectorDesired{Want: true, Pair: true, Proto: "http2", ConfigKey: "b"}
	sup2.reconcile(supT0, d2, warming())
	if a := sup2.reconcile(supT0.Add(90*time.Second), d2, warming()); a != connectorActionFallbackRestart {
		t.Fatalf("fixed+http2 90s action=%v want quick fallback", a)
	}
	if st := sup2.snapshot(); st.Trial != 2 || st.Mode != "quick" {
		t.Fatalf("fixed+http2 status=%+v want trial2 quick", st)
	}
	// Quick+quic: proto step is the fallback (no pair to
	// drop), trial 2 quick+http2, then probe.
	var sup3 connectorSupervisor
	d3 := connectorDesired{Want: true, Proto: "auto"}
	sup3.reconcile(supT0, d3, warming())
	if a := sup3.reconcile(supT0.Add(90*time.Second), d3, warming()); a != connectorActionFallbackRestart {
		t.Fatalf("quick+auto 90s action=%v want fallback restart", a)
	}
	if st := sup3.snapshot(); st.Trial != 2 || st.Mode != "quick" || st.Proto != "http2" {
		t.Fatalf("quick+auto status=%+v want trial2 quick/http2", st)
	}
	// A proto-step signal that never landed is not consumed:
	// actionFailed rolls the step back for the retry.
	var sup4 connectorSupervisor
	d4 := connectorDesired{Want: true, Pair: true, Proto: "quic", ConfigKey: "c"}
	sup4.reconcile(supT0, d4, warming())
	if a := sup4.reconcile(supT0.Add(90*time.Second), d4, warming()); a != connectorActionProtoFallbackRestart {
		t.Fatalf("sup4 action=%v want proto fallback", a)
	}
	sup4.actionFailed(supT0.Add(90 * time.Second))
	if a := sup4.reconcile(supT0.Add(90*time.Second+2*time.Minute), d4, warming()); a != connectorActionProtoFallbackRestart {
		t.Fatalf("after failed signal action=%v want proto fallback retry", a)
	}
}

// P2-13: a relay.want without a generation (legacy/manual
// writer) still triggers the thin watcher: the dedupe key
// carries action+content+mtime, not gen alone.
func TestP2RelayWantNoGenKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, relayWantName)
	write := func(body string, mtime time.Time) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	base := time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)
	write("off\n", base)
	action1, key1 := relayWantKey(path)
	if action1 != "off" || key1 == "" {
		t.Fatalf("no-gen off action=%q key=%q", action1, key1)
	}
	// Unchanged file: same key (stale-at-boot stays stale).
	if _, key := relayWantKey(path); key != key1 {
		t.Fatal("unchanged relay.want key moved")
	}
	// Action flip with no gen and even the same mtime: new key.
	write("on\n", base)
	action2, key2 := relayWantKey(path)
	if action2 != "on" || key2 == key1 {
		t.Fatalf("no-gen flip action=%q key unchanged=%v", action2, key2 == key1)
	}
	// Same action rewritten (new mtime): re-trigger, classic
	// watcher parity.
	write("on\n", base.Add(time.Second))
	if _, key3 := relayWantKey(path); key3 == key2 {
		t.Fatal("rewritten no-gen on kept old key")
	}
	// Gen form still parses and dedupes.
	write("restart abc123\n", base.Add(2*time.Second))
	action4, key4 := relayWantKey(path)
	if action4 != "restart" || key4 == "" {
		t.Fatalf("gen form action=%q key=%q", action4, key4)
	}
	// Missing file: no action, empty key.
	if action, key := relayWantKey(filepath.Join(dir, "absent")); action != "" || key != "" {
		t.Fatalf("absent action=%q key=%q", action, key)
	}
}

// P2-12 executor half: a manual press after the http2 steps
// restores the console-configured transport into the
// environ, so trial 1's shape is what actually restarts.
func TestP2ManualResetRestoresConfiguredProto(t *testing.T) {
	s := reachTestState(t)
	s.mu.Lock()
	s.envOverrides["RELAY_CONSOLE"] = "1"
	s.envOverrides["CDN_PROTOCOL"] = "quic"
	s.mu.Unlock()
	publishRelayEnv(map[string]string{"CDN_PROTOCOL": "http2"})
	s.manualConnectorReset()
	if got := environValueOf("CDN_PROTOCOL"); got != "quic" {
		t.Fatalf("environ CDN_PROTOCOL=%q want configured quic restored", got)
	}
}
