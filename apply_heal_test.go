package main

// Regression pins for the G1 apply-heal residual: a console
// save with no field change used to skip every reach key
// (relayToggled/reachChanged both false), never re-apply the
// form, and signal nothing -- pressing 保存/应用 over a
// warming/stopped/download/refused/hard-failed connector
// did nothing. Manual save/apply must restart those states
// (response-first when the save arrived through the
// tunnel), and must never misfire without tunnel intent.

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// No-change save (the submitted tunnel switch equals the
// current value, so the unchanged-field skip drops it)
// restarts every dead verdict state, and keeps the off
// verdict on its "on" heal.
func TestApplyHealNoChangeSaveRestartsDeadConnector(t *testing.T) {
	for _, reason := range []string{
		"warming", "stopped", "download", "refused",
		"load", "start", "cpu", "arch", "libc", "noexec",
		"manifest",
	} {
		t.Run(reason, func(t *testing.T) {
			s := reachTestState(t)
			setReachEnv(s, "TUNNEL_ENABLE", "1")
			t.Setenv("LINK_FAIL", reason)
			if _, err := s.adminSave("secret", url.Values{
				"TUNNEL_ENABLE": {"1"}, // unchanged: skipped
			}); err != nil {
				t.Fatal(err)
			}
			if want := healRelayWant(t, s); !strings.HasPrefix(want, "restart") {
				t.Fatalf("no-change save over %s: relay.want = %q, want restart",
					reason, want)
			}
		})
	}
	t.Run("off", func(t *testing.T) {
		s := reachTestState(t)
		setReachEnv(s, "TUNNEL_ENABLE", "1")
		t.Setenv("LINK_FAIL", "off")
		if _, err := s.adminSave("secret", url.Values{
			"TUNNEL_ENABLE": {"1"},
		}); err != nil {
			t.Fatal(err)
		}
		if want := healRelayWant(t, s); !strings.HasPrefix(want, "on") {
			t.Fatalf("no-change save over off: relay.want = %q, want on", want)
		}
	})
}

// A hard verdict outranks a stale tunnelUp flag on save;
// warming over a live tunnel is a registered link and an
// unrelated/no-change save must not bounce it.
func TestApplyHealSaveStaleUpVersusLiveWarming(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	s.mu.Lock()
	s.tunnelUp = true // stale: verdict says stopped
	s.mu.Unlock()
	t.Setenv("LINK_FAIL", "stopped")
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"1"},
	}); err != nil {
		t.Fatal(err)
	}
	if want := healRelayWant(t, s); !strings.HasPrefix(want, "restart") {
		t.Fatalf("stale-up stopped save: relay.want = %q, want restart", want)
	}

	s2 := reachTestState(t)
	setReachEnv(s2, "TUNNEL_ENABLE", "1")
	s2.mu.Lock()
	s2.tunnelUp = true
	s2.argoDomain = "live-name.trycloudflare.com"
	s2.mu.Unlock()
	t.Setenv("LINK_FAIL", "warming")
	if _, err := s2.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"1"},
	}); err != nil {
		t.Fatal(err)
	}
	if want := healRelayWant(t, s2); want != "" {
		t.Fatalf("live warming save bounced the connector: relay.want = %q", want)
	}
}

// Manual apply restarts dead verdicts (requested tunnel and
// NODE_WS-only alike); a non-manual apply (boot) does not
// bounce a warming connector, and warming over a live
// tunnel is never restarted.
func TestApplyHealManualApplyRestarts(t *testing.T) {
	for _, reason := range []string{"warming", "stopped", "refused", "arch"} {
		t.Run(reason, func(t *testing.T) {
			s := reachTestState(t)
			setReachEnv(s, "TUNNEL_ENABLE", "1")
			t.Setenv("LINK_FAIL", reason)
			r := s.reach()
			var actions []string
			r.mu.Lock()
			r.connectorActionFn = func(a string) { actions = append(actions, a) }
			r.connectorNextTry = time.Now().Add(time.Hour) // ladder parked
			r.mu.Unlock()
			s.applyForm(true)
			if len(actions) != 1 || actions[0] != "restart" {
				t.Fatalf("manual apply over %s = %v, want [restart]", reason, actions)
			}
		})
	}

	// NODE_WS=on only, already started once, verdict stopped.
	s := reachTestState(t)
	setReachEnv(s, "NODE_WS", "on")
	t.Setenv("LINK_FAIL", "stopped")
	r := s.reach()
	var actions []string
	r.mu.Lock()
	r.connectorActionFn = func(a string) { actions = append(actions, a) }
	r.started = true
	r.mu.Unlock()
	s.applyForm(true)
	if len(actions) != 1 || actions[0] != "restart" {
		t.Fatalf("manual NODE_WS apply over stopped = %v, want [restart]", actions)
	}

	// Boot (non-manual) apply does not bounce warming.
	s2 := reachTestState(t)
	setReachEnv(s2, "TUNNEL_ENABLE", "1")
	t.Setenv("LINK_FAIL", "warming")
	r2 := s2.reach()
	var actions2 []string
	r2.mu.Lock()
	r2.connectorActionFn = func(a string) { actions2 = append(actions2, a) }
	r2.mu.Unlock()
	s2.applyForm(false)
	if len(actions2) != 0 {
		t.Fatalf("boot apply over warming signalled %v, want none", actions2)
	}

	// Warming over a live tunnel: registered, never bounced.
	s3 := reachTestState(t)
	setReachEnv(s3, "TUNNEL_ENABLE", "1")
	s3.mu.Lock()
	s3.tunnelUp = true
	s3.argoDomain = "live-name.trycloudflare.com"
	s3.mu.Unlock()
	t.Setenv("LINK_FAIL", "warming")
	r3 := s3.reach()
	var actions3 []string
	r3.mu.Lock()
	r3.connectorActionFn = func(a string) { actions3 = append(actions3, a) }
	r3.mu.Unlock()
	s3.applyForm(true)
	if len(actions3) != 0 {
		t.Fatalf("manual apply over live warming signalled %v, want none", actions3)
	}
}

// No tunnel intent (explicit switch-off / offline; the
// unset switch is default-on intent now): a no-change save
// and a manual apply must not resurrect the connector,
// whatever the verdict.
func TestApplyHealNoIntentNoMisfire(t *testing.T) {
	for name, setup := range map[string]func(*runtimeState){
		"switch-off": func(s *runtimeState) {
			setReachEnv(s, "TUNNEL_ENABLE", "0")
		},
		"explicit-off": func(s *runtimeState) {
			setReachEnv(s, "TUNNEL_ENABLE", "0")
			setReachEnv(s, "NODE_WS", "on")
		},
		"offline": func(s *runtimeState) {
			setReachEnv(s, "OFFLINE_MODE", "1")
			setReachEnv(s, "TUNNEL_ENABLE", "1")
			setReachEnv(s, "NODE_WS", "on")
		},
		"mode-off": func(s *runtimeState) {
			setReachEnv(s, "TUNNEL_MODE", "off")
			setReachEnv(s, "TUNNEL_ENABLE", "1")
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := reachTestState(t)
			setup(s)
			t.Setenv("LINK_FAIL", "stopped")
			form := url.Values{}
			if name == "mode-off" {
				// H2: under TUNNEL_MODE=off the switch
				// displays its actual state (0), so an
				// unchanged whole-form save submits
				// 0 + mode=off. Submitting the stored
				// TUNNEL_ENABLE=1 is no longer "unchanged"
				// -- it is the documented toggle-on escape
				// hatch that clears mode=off (see
				// TestH2ModeOffToggleOnEscape), not a
				// heal misfire. Judge no-intent on the
				// form the operator actually sees.
				form["TUNNEL_ENABLE"] = []string{"0"}
				form["TUNNEL_MODE"] = []string{"off"}
			} else if v := s.getEnv("TUNNEL_ENABLE", ""); v != "" {
				form["TUNNEL_ENABLE"] = []string{v} // unchanged
			}
			if _, err := s.adminSave("secret", form); err != nil {
				t.Fatal(err)
			}
			s.applyForm(true)
			if want := healRelayWant(t, s); strings.HasPrefix(want, "restart") ||
				strings.HasPrefix(want, "on") {
				t.Fatalf("healed without tunnel intent: relay.want = %q", want)
			}
		})
	}
}

// Tunnel-origin no-change save over a dead connector: the
// restart is recorded response-first (200 intermediate
// page, no redirect to the moving domain, relay.want only
// after the flush), so the save cannot cut its own answer.
func TestApplyHealTunnelSaveDefersRestart(t *testing.T) {
	oldDelay := adminSaveConnectorDelay
	adminSaveConnectorDelay = 30 * time.Millisecond
	t.Cleanup(func() { adminSaveConnectorDelay = oldDelay })

	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	t.Setenv("LINK_FAIL", "warming")
	cookie, csrf := healSecretSession(t, s)
	secret := s.adminSecretPath()

	resp := driftRespond(t, s, "POST", secret+"/save", "127.0.0.1:1",
		map[string]string{
			"Cookie":           cookie,
			"CF-Ray":           "test-ray",
			"CF-Connecting-IP": "198.51.100.9",
		},
		"csrf="+csrf+"&TUNNEL_ENABLE=1") // unchanged
	if !strings.Contains(statusLine(resp), " 200 ") ||
		strings.Contains(resp, "Location:") {
		t.Fatalf("tunnel no-change heal save = %q, want 200 intermediate\n%s",
			statusLine(resp), respBody(resp))
	}
	if want := healRelayWant(t, s); strings.HasPrefix(want, "restart") {
		t.Fatalf("relay.want restart written before response flush: %q", want)
	}
	healPollWant(t, s, "restart")
}

// Direct-origin no-change save heals synchronously with the
// ordinary 303: its response never travels the connector.
func TestApplyHealDirectSaveSynchronous(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	t.Setenv("LINK_FAIL", "download")
	cookie, csrf := healSecretSession(t, s)

	resp := driftRespond(t, s, "POST", s.adminSecretPath()+"/save",
		"192.0.2.40:1", map[string]string{"Cookie": cookie},
		"csrf="+csrf+"&TUNNEL_ENABLE=1") // unchanged
	if !strings.Contains(statusLine(resp), " 303 ") {
		t.Fatalf("direct no-change heal save = %q, want 303\n%s",
			statusLine(resp), respBody(resp))
	}
	if want := healRelayWant(t, s); !strings.HasPrefix(want, "restart") {
		t.Fatalf("direct heal relay.want = %q, want immediate restart", want)
	}
}

// A save that already signals the connector itself
// (credential restart) must not signal a second time from
// the heal re-apply: one press, one restart.
func TestApplyHealCredentialSaveSingleSignal(t *testing.T) {
	s := reachTestState(t)
	setReachEnv(s, "TUNNEL_ENABLE", "1")
	t.Setenv("LINK_FAIL", "warming")
	r := s.reach()
	var actions []string
	r.mu.Lock()
	r.connectorActionFn = func(a string) { actions = append(actions, a) }
	r.mu.Unlock()
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"1"},
		"TUNNEL_SECRET": {"fixed-new-token"},
		"PUBLIC_HOST":   {"relay.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	if want := healRelayWant(t, s); !strings.HasPrefix(want, "restart") {
		t.Fatalf("credential save relay.want = %q, want restart", want)
	}
	if len(actions) != 0 {
		t.Fatalf("heal re-apply signalled a second time: %v", actions)
	}
}
