package main

import (
	"strings"
	"testing"
	"time"
)

// P2-3: a blocked-7844 verdict must survive later watchdog
// ticks while parked; warming/stopped observations used to
// overwrite Phase/Reason and the panel lost the diagnosis.
func TestP2BlockedVerdictSurvivesTicks(t *testing.T) {
	var sup connectorSupervisor
	d := connectorDesired{Want: true, Proto: "http2"}
	sup.reconcile(supT0, d, warming())
	if a := sup.reconcile(supT0.Add(90*time.Second), d, warming()); a != connectorActionProbe {
		t.Fatalf("action=%v want probe", a)
	}
	sup.recordProbe(supT0.Add(90*time.Second), 0)
	for _, obs := range []connectorObserved{
		warming(),
		{Reason: "stopped"},
		{Reason: ""},
		{Reason: "off"},
	} {
		if a := sup.reconcile(supT0.Add(5*time.Minute), d, obs); a != connectorActionNone {
			t.Fatalf("parked obs=%q action=%v want none", obs.Reason, a)
		}
		st := sup.snapshot()
		if st.Phase != connectorFailed || st.Reason != "edge-7844-blocked" || st.Probe7844 != "blocked" {
			t.Fatalf("obs=%q overwrote blocked verdict: %+v", obs.Reason, st)
		}
		if txt := st.panelText(supT0.Add(5 * time.Minute)); !strings.Contains(txt, "7844 被封") {
			t.Fatalf("obs=%q panel lost blocked wording: %q", obs.Reason, txt)
		}
	}
	// After the park expires the ladder retries (restart), and
	// a live registration clears the stale blocked probe word.
	if a := sup.reconcile(supT0.Add(32*time.Minute), d, warming()); a != connectorActionRestart {
		t.Fatalf("after park action=%v want restart", a)
	}
	sup.reconcile(supT0.Add(33*time.Minute), d,
		connectorObserved{Host: "x.trycloudflare.com", Live: true})
	if st := sup.snapshot(); st.Phase != connectorUp || st.Probe7844 != "" {
		t.Fatalf("live status=%+v want up with probe word cleared", st)
	}
}

// P2-7: zero-value supervisor (panel before first watchdog
// tick) must not render as failed/未连通, and a fresh manual
// reset must not render trial 0 / empty mode.
func TestP2ZeroValuePanel(t *testing.T) {
	var sup connectorSupervisor
	txt := sup.snapshot().panelText(supT0)
	if strings.Contains(txt, "未连通") || strings.Contains(txt, "第 0 试") {
		t.Fatalf("zero-value panel=%q", txt)
	}
	if !strings.Contains(txt, "确认中") {
		t.Fatalf("zero-value panel=%q want confirming wording", txt)
	}
	d := connectorDesired{Want: true, Pair: true, Proto: "http2"}
	sup.reconcile(supT0, d, warming())
	sup.manualReset(supT0.Add(time.Minute))
	txt = sup.snapshot().panelText(supT0.Add(time.Minute))
	if strings.Contains(txt, "第 0 试") || strings.Contains(txt, "（/") {
		t.Fatalf("post-reset panel=%q", txt)
	}
	if !strings.Contains(txt, "fixed") {
		t.Fatalf("post-reset panel=%q want mode carried over", txt)
	}
}

// P2-5: half-pair save aligns with simple logic -- accepted,
// kept in settings, tunnel decision is quick; completing the
// pair later goes fixed. Clearing one half keeps the other.
func TestP2HalfPairSaveAccepted(t *testing.T) {
	s := reachTestState(t)
	form := browserForm(s, "secret")
	form["TUNNEL_SECRET"] = []string{"tok-half"}
	if _, err := s.adminSave("secret", form); err != nil {
		t.Fatalf("token-only save rejected: %v", err)
	}
	if got := s.configuredRelayValue("TUNNEL_SECRET"); got != "tok-half" {
		t.Fatalf("token not kept: %q", got)
	}
	if dec := s.tunnelDecision(); dec.Mode != TunnelQuick {
		t.Fatalf("half pair decision=%+v want quick", dec)
	}
	// Complete the pair: fixed.
	form = browserForm(s, "secret")
	form["PUBLIC_HOST"] = []string{"fixed.example.com"}
	if _, err := s.adminSave("secret", form); err != nil {
		t.Fatalf("completing pair rejected: %v", err)
	}
	if dec := s.tunnelDecision(); dec.Mode != TunnelFixed {
		t.Fatalf("complete pair decision=%+v want fixed", dec)
	}
	// Clear the host half (typed empty): token stays, quick.
	// (The secret __clear checkbox is the explicit
	// clear-the-pair gesture and still clears both.)
	form = browserForm(s, "secret")
	form["PUBLIC_HOST"] = []string{""}
	if _, err := s.adminSave("secret", form); err != nil {
		t.Fatalf("clearing one half rejected: %v", err)
	}
	if got := s.configuredRelayValue("TUNNEL_SECRET"); got != "tok-half" {
		t.Fatalf("token half cascade-cleared: %q", got)
	}
	if dec := s.tunnelDecision(); dec.Mode != TunnelQuick {
		t.Fatalf("host-only decision=%+v want quick", dec)
	}
}

// P2-8: after fixed->quick fallback, a manual WS restart
// retries fixed first (pair republished, fallback latch and
// supervisor episode reset) instead of restarting quick.
func TestP2ManualRestartRetriesFixed(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "1")
	form := browserForm(s, "secret")
	form["TUNNEL_SECRET"] = []string{"tok-fixed"}
	form["PUBLIC_HOST"] = []string{"fixed.example.com"}
	if _, err := s.adminSave("secret", form); err != nil {
		t.Fatalf("pair save: %v", err)
	}
	// Simulate the fallback: pair cleared from environ, latch on.
	r := s.reach()
	r.mu.Lock()
	r.fixedFallback = true
	r.sup.fallbackDone = true
	r.mu.Unlock()
	publishRelayEnv(map[string]string{"TUNNEL_SECRET": "", "PUBLIC_HOST": ""})
	s.driveConnectorRestartNow(false)
	r.mu.Lock()
	fellBack, supFellBack := r.fixedFallback, r.sup.fallbackDone
	r.mu.Unlock()
	if fellBack || supFellBack {
		t.Fatalf("manual restart kept fallback latch: fixedFallback=%v sup=%v", fellBack, supFellBack)
	}
	if environValueOf("TUNNEL_SECRET") != "tok-fixed" ||
		environValueOf("PUBLIC_HOST") != "fixed.example.com" {
		t.Fatalf("pair not republished for fixed retry: secret set=%v host=%q",
			environValueOf("TUNNEL_SECRET") != "", environValueOf("PUBLIC_HOST"))
	}
}

// P2-11: the 7844 probe must not hold relayDecisionMu (a
// console save / manual restart queued behind a ~6s dial),
// and a manual reset landing mid-probe must not be consumed
// by the stale probe result.
func TestP2ProbeDoesNotHoldDecisionLock(t *testing.T) {
	s := reachTestState(t)
	t.Setenv("TUNNEL_ENABLE", "1")
	r := s.reach()
	// Warming long past the trial bound, quick+http2 shape:
	// next watchdog tick goes straight to probe.
	desired := connectorDesired{Want: true, Proto: "http2",
		ConfigKey: s.connectorConfigKey()}
	r.mu.Lock()
	r.sup.version = 1
	r.sup.desiredFP = desired.fingerprint()
	r.sup.lastDesired = desired
	r.sup.trialSince = r.now().Add(-2 * time.Minute)
	r.sup.status = connectorStatus{Phase: connectorStarting, Trial: 1}
	probeStarted := make(chan struct{})
	releaseProbe := make(chan struct{})
	r.connectorProbeFn = func() int {
		close(probeStarted)
		<-releaseProbe
		return 0 // blocked, if it were still consumed
	}
	r.mu.Unlock()
	done := make(chan struct{})
	go func() {
		s.connectorWatchdog()
		close(done)
	}()
	<-probeStarted
	// Decision lock must be free while the probe dials.
	locked := make(chan struct{})
	go func() {
		relayDecisionMu.Lock()
		// Operator press lands mid-probe: fresh episode.
		r.mu.Lock()
		r.sup.manualReset(r.now())
		ver := r.sup.version
		r.mu.Unlock()
		_ = ver
		relayDecisionMu.Unlock()
		close(locked)
	}()
	select {
	case <-locked:
	case <-time.After(3 * time.Second):
		t.Fatal("relayDecisionMu held during probe")
	}
	close(releaseProbe)
	<-done
	r.mu.Lock()
	st := r.sup.snapshot()
	probeDone := r.sup.probeDone
	r.mu.Unlock()
	if probeDone || st.Probe7844 == "blocked" || st.Reason == "edge-7844-blocked" {
		t.Fatalf("stale probe consumed after manual reset: %+v probeDone=%v", st, probeDone)
	}
}
