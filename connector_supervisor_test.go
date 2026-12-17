package main

import (
	"strings"
	"testing"
	"time"
)

var supT0 = time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)

func warming() connectorObserved { return connectorObserved{Reason: "warming"} }

// Fixed+quic unregistered at 90s -> trial 2 fixed+http2
// (P2-12, pair kept), then trial 3 quick+http2, then probe.
func TestSupervisorFixedFallsBackAt90s(t *testing.T) {
	var sup connectorSupervisor
	d := connectorDesired{Want: true, Pair: true, Proto: "quic", ConfigKey: "a"}
	if a := sup.reconcile(supT0, d, warming()); a != connectorActionNone {
		t.Fatalf("t0 action=%v want none", a)
	}
	if a := sup.reconcile(supT0.Add(89*time.Second), d, warming()); a != connectorActionNone {
		t.Fatalf("89s action=%v want none", a)
	}
	if a := sup.reconcile(supT0.Add(90*time.Second), d, warming()); a != connectorActionProtoFallbackRestart {
		t.Fatalf("90s action=%v want proto fallback restart", a)
	}
	st := sup.snapshot()
	if st.Trial != 2 || st.Mode != "fixed" || st.Proto != "http2" || st.FellBack || !st.ProtoFellBack {
		t.Fatalf("status=%+v want trial2 fixed/http2 protoFellBack", st)
	}
	// Self-published http2 read back as desired must not reset.
	d.Proto = "http2"
	if a := sup.reconcile(supT0.Add(100*time.Second), d, warming()); a != connectorActionNone {
		t.Fatalf("trial2 early action=%v want none", a)
	}
	// Trial 2 unregistered at its own 90s -> quick fallback.
	if a := sup.reconcile(supT0.Add(180*time.Second), d, warming()); a != connectorActionFallbackRestart {
		t.Fatalf("trial2 90s action=%v want fallback restart", a)
	}
	st = sup.snapshot()
	if st.Trial != 3 || st.Mode != "quick" || st.Proto != "http2" || !st.FellBack {
		t.Fatalf("status=%+v want trial3 quick/http2 fellBack", st)
	}
	// Trial 3 unregistered at its own 90s -> probe, once.
	if a := sup.reconcile(supT0.Add(270*time.Second), d, warming()); a != connectorActionProbe {
		t.Fatalf("trial3 90s action=%v want probe", a)
	}
	if a := sup.recordProbe(supT0.Add(270*time.Second), 1); a != connectorActionRestart {
		t.Fatalf("probe ok follow=%v want restart", a)
	}
	// No second probe in this episode.
	later := supT0.Add(270*time.Second + 3*time.Minute)
	if a := sup.reconcile(later, d, warming()); a == connectorActionProbe {
		t.Fatal("second probe in same episode")
	}
}

// Quick+http2 already: no fallback trial, probe at 90s;
// blocked 7844 parks with named reason, no restart churn.
func TestSupervisorProbeBlockedParks(t *testing.T) {
	var sup connectorSupervisor
	d := connectorDesired{Want: true, Proto: "http2"}
	sup.reconcile(supT0, d, warming())
	if a := sup.reconcile(supT0.Add(90*time.Second), d, warming()); a != connectorActionProbe {
		t.Fatalf("action=%v want probe", a)
	}
	if a := sup.recordProbe(supT0.Add(90*time.Second), 0); a != connectorActionNone {
		t.Fatalf("blocked follow=%v want none", a)
	}
	st := sup.snapshot()
	if st.Reason != "edge-7844-blocked" || st.Probe7844 != "blocked" {
		t.Fatalf("status=%+v want edge-7844-blocked", st)
	}
	if txt := st.panelText(supT0.Add(2 * time.Minute)); !strings.Contains(txt, "7844 被封") {
		t.Fatalf("panel=%q want 7844 blocked wording", txt)
	}
	if a := sup.reconcile(supT0.Add(5*time.Minute), d, warming()); a != connectorActionNone {
		t.Fatalf("parked action=%v want none", a)
	}
	// Manual press retests: fresh episode, probe allowed again.
	sup.manualReset(supT0.Add(6 * time.Minute))
	sup.reconcile(supT0.Add(6*time.Minute), d, warming())
	if a := sup.reconcile(supT0.Add(6*time.Minute+90*time.Second), d, warming()); a != connectorActionProbe {
		t.Fatalf("after manual reset action=%v want probe", a)
	}
}

// Config change (corrected pair) starts a fresh fixed trial.
func TestSupervisorConfigChangeRetriesFixed(t *testing.T) {
	var sup connectorSupervisor
	d := connectorDesired{Want: true, Pair: true, ConfigKey: "bad"}
	sup.reconcile(supT0, d, warming())
	sup.reconcile(supT0.Add(90*time.Second), d, warming())
	if !sup.snapshot().FellBack {
		t.Fatal("want fell back")
	}
	d.ConfigKey = "fixed"
	sup.reconcile(supT0.Add(2*time.Minute), d, warming())
	st := sup.snapshot()
	if st.FellBack || st.Trial != 1 || st.Mode != "fixed" {
		t.Fatalf("status=%+v want fresh fixed trial", st)
	}
}

// Live, off, refused, terminal, stale-off semantics preserved.
func TestSupervisorVerdicts(t *testing.T) {
	var sup connectorSupervisor
	d := connectorDesired{Want: true, Pair: true}
	live := connectorObserved{Reason: "", Host: "x.example.com", Live: true}
	sup.reconcile(supT0, d, live)
	if sup.snapshot().Phase != connectorUp {
		t.Fatal("want up")
	}
	// Terminal host incompatibility never restarts.
	if a := sup.reconcile(supT0.Add(time.Minute), d,
		connectorObserved{Reason: "arch"}); a != connectorActionNone {
		t.Fatalf("arch action=%v want none", a)
	}
	if sup.snapshot().Reason != "arch" {
		t.Fatal("panel must name terminal reason")
	}
	// Stale off heals with on.
	var sup2 connectorSupervisor
	if a := sup2.reconcile(supT0, d, connectorObserved{Reason: "off"}); a != connectorActionOn {
		t.Fatalf("off action=%v want on", a)
	}
	// Refused: first sighting schedules only.
	var sup3 connectorSupervisor
	if a := sup3.reconcile(supT0, d, connectorObserved{Reason: "refused"}); a != connectorActionNone {
		t.Fatalf("refused first action=%v want none", a)
	}
	if a := sup3.reconcile(supT0.Add(16*time.Minute), d,
		connectorObserved{Reason: "refused"}); a == connectorActionNone {
		t.Fatal("refused after 15m must act")
	}
	// Hard off never starts.
	var sup4 connectorSupervisor
	off := connectorDesired{Want: true, HardOff: true, Pair: true}
	if a := sup4.reconcile(supT0, off, warming()); a != connectorActionNone {
		t.Fatalf("hard off action=%v want none", a)
	}
}

func TestClassifyConnectorDetail(t *testing.T) {
	cases := map[string]string{
		"dial tcp 198.41.200.43:7844: i/o timeout": "edge-dial",
		"Unauthorized: invalid token":              "auth",
		"dial tcp: lookup x: no such host":         "dns",
		"x509: certificate expired":                "tls",
		"origin connection refused 502":            "ingress",
		"429 too many requests":                    "rate-limit",
		"something else entirely":                  "other",
		"":                                         "",
	}
	for raw, want := range cases {
		if got := classifyConnectorDetail(raw); got != want {
			t.Errorf("classify(%q)=%q want %q", raw, got, want)
		}
	}
	// Panel names the death reason, never raw text.
	st := connectorStatus{Phase: connectorFailed, Reason: "stopped", Detail: "auth"}
	if txt := st.panelText(supT0); !strings.Contains(txt, "token 被拒绝") {
		t.Fatalf("panel=%q want auth wording", txt)
	}
}
