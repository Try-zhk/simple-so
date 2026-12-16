package main

import "testing"

// Decision-matrix tests for the one tunnel decision (refactor group 03).
// Rows A1-A9 mirror the acceptance matrix in
// refactor-simple-work/group03-tunnel-decision.md; the exhaustive sweep
// then pins every remaining combination so the table cannot drift.

func envGetter(env map[string]string) func(string) string {
	return func(k string) string { return env[k] }
}

func decideEnv(env map[string]string, fixedFailed bool) TunnelDecision {
	return DecideTunnel(tunnelInputFromEnv(envGetter(env), fixedFailed))
}

func TestDecideTunnelAcceptanceMatrix(t *testing.T) {
	pair := map[string]string{
		"TUNNEL_SECRET": "tok",
		"PUBLIC_HOST":   "relay.example.com",
	}
	cases := []struct {
		name        string
		env         map[string]string
		fixedFailed bool
		wantMode    TunnelMode
		wantHost    string
		wantProto   string
		wantReason  string
	}{
		// A1: fresh deploy, nothing filled -> quick, three nodes.
		{"A1 empty", map[string]string{}, false, TunnelQuick, "", "http2", "quick-no-pair"},
		// A2: half pair either way -> quick, no missing-half error.
		{"A2 domain only", map[string]string{"PUBLIC_HOST": "relay.example.com"}, false, TunnelQuick, "", "http2", "quick-half-pair"},
		{"A2 token only", map[string]string{"TUNNEL_SECRET": "tok"}, false, TunnelQuick, "", "http2", "quick-half-pair"},
		// A3: complete pair -> fixed on the configured host.
		{"A3 pair", pair, false, TunnelFixed, "relay.example.com", "http2", "fixed"},
		// A4: pair failed to register this run -> quick + forced http2,
		// even with a stock quic transport configured.
		{"A4 pair failed", pair, true, TunnelQuick, "", "http2", "quick-fixed-failed"},
		{"A4 pair failed quic", map[string]string{
			"TUNNEL_SECRET": "tok", "PUBLIC_HOST": "relay.example.com",
			"CDN_PROTOCOL": "quic",
		}, true, TunnelQuick, "", "http2", "quick-fixed-failed"},
		// A5: explicit switch off -> off, pair or not.
		{"A5 switch off", map[string]string{"TUNNEL_ENABLE": "0"}, false, TunnelOff, "", "", "switch-off"},
		{"A5 switch off with pair", map[string]string{
			"TUNNEL_ENABLE": "off", "TUNNEL_SECRET": "tok",
			"PUBLIC_HOST": "relay.example.com",
		}, false, TunnelOff, "", "", "switch-off"},
		// A6: hard off beats switch-on and a complete pair.
		{"A6 offline", map[string]string{
			"OFFLINE_MODE": "1", "TUNNEL_ENABLE": "1",
			"TUNNEL_SECRET": "tok", "PUBLIC_HOST": "relay.example.com",
		}, false, TunnelOff, "", "", "hard-off"},
		{"A6 disable argo", map[string]string{
			"DISABLE_ARGO": "true", "TUNNEL_ENABLE": "1",
			"TUNNEL_SECRET": "tok", "PUBLIC_HOST": "relay.example.com",
		}, false, TunnelOff, "", "", "hard-off"},
		// A6b: alias shadowing must not hide a hard off.
		{"A6b offline false + disable 1", map[string]string{
			"OFFLINE_MODE": "false", "DISABLE_ARGO": "1",
		}, false, TunnelOff, "", "", "hard-off"},
		// A7: stock TUNNEL_MODE values are inert, every spelling.
		{"A7 mode off", map[string]string{"TUNNEL_MODE": "off"}, false, TunnelQuick, "", "http2", "quick-no-pair"},
		{"A7 mode fixed no pair", map[string]string{"TUNNEL_MODE": "fixed"}, false, TunnelQuick, "", "http2", "quick-no-pair"},
		{"A7 mode quick with pair", map[string]string{
			"TUNNEL_MODE": "quick", "TUNNEL_SECRET": "tok",
			"PUBLIC_HOST": "relay.example.com",
		}, false, TunnelFixed, "relay.example.com", "http2", "fixed"},
		{"A7 mode off with pair", map[string]string{
			"TUNNEL_MODE": "off", "TUNNEL_SECRET": "tok",
			"PUBLIC_HOST": "relay.example.com",
		}, false, TunnelFixed, "relay.example.com", "http2", "fixed"},
		// A8: empty switch spelling (whole-form save) is unset, not off.
		{"A8 empty switch", map[string]string{"TUNNEL_ENABLE": ""}, false, TunnelQuick, "", "http2", "quick-no-pair"},
		{"A8 blank switch", map[string]string{"TUNNEL_ENABLE": "  "}, false, TunnelQuick, "", "http2", "quick-no-pair"},
		// A9: stale temporary hostname residue, any spelling, is not
		// configuration and never completes a pair.
		{"A9 temp residue", map[string]string{
			"TUNNEL_SECRET": "tok", "PUBLIC_HOST": "old-name.trycloudflare.com",
		}, false, TunnelQuick, "", "http2", "quick-half-pair"},
		{"A9 temp residue dressed", map[string]string{
			"TUNNEL_SECRET": "tok",
			"PUBLIC_HOST":   "https://OLD-NAME.trycloudflare.com../",
		}, false, TunnelQuick, "", "http2", "quick-half-pair"},
		// Switch spellings: truthy set on, rest explicitly off.
		{"switch enabled", map[string]string{"TUNNEL_ENABLE": "enabled"}, false, TunnelQuick, "", "http2", "quick-no-pair"},
		{"switch garbage is off", map[string]string{"TUNNEL_ENABLE": "maybe"}, false, TunnelOff, "", "", "switch-off"},
		// Alias spellings complete a pair; wrong first spelling does
		// not shadow a correct second one.
		{"alias pair", map[string]string{
			"ARGO_AUTH": "tok", "ARGO_DOMAIN": "relay.example.com",
		}, false, TunnelFixed, "relay.example.com", "http2", "fixed"},
		{"legacy token spelling", map[string]string{
			"TUNNEL_TOKEN": "tok", "PUBLIC_HOST": "relay.example.com",
		}, false, TunnelFixed, "relay.example.com", "http2", "fixed"},
		{"bad public host, good argo domain", map[string]string{
			"TUNNEL_SECRET": "tok", "PUBLIC_HOST": "192.0.2.1",
			"ARGO_DOMAIN": "relay.example.com",
		}, false, TunnelFixed, "relay.example.com", "http2", "fixed"},
		{"temp public host, good argo domain", map[string]string{
			"TUNNEL_SECRET": "tok",
			"PUBLIC_HOST":   "old-name.trycloudflare.com",
			"ARGO_DOMAIN":   "relay.example.com",
		}, false, TunnelFixed, "relay.example.com", "http2", "fixed"},
		// Domain normalisation: scheme/case/trailing dot accepted.
		{"domain dressed", map[string]string{
			"TUNNEL_SECRET": "tok",
			"PUBLIC_HOST":   "https://Relay.Example.COM./",
		}, false, TunnelFixed, "relay.example.com", "http2", "fixed"},
		// Protocol: configured transport honoured outside degradation,
		// typo degrades to http2.
		{"quic honoured", map[string]string{"CDN_PROTOCOL": "quic"}, false, TunnelQuick, "", "quic", "quick-no-pair"},
		{"protocol typo", map[string]string{"CDN_PROTOCOL": "quicc"}, false, TunnelQuick, "", "http2", "quick-no-pair"},
		{"protocol alias", map[string]string{"ARGO_PROTOCOL": "auto"}, false, TunnelQuick, "", "auto", "quick-no-pair"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := decideEnv(tc.env, tc.fixedFailed)
			if got.Mode != tc.wantMode || got.Host != tc.wantHost ||
				got.Protocol != tc.wantProto || got.Reason != tc.wantReason {
				t.Fatalf("got %+v, want mode=%s host=%q proto=%q reason=%q",
					got, tc.wantMode, tc.wantHost, tc.wantProto, tc.wantReason)
			}
			if got.Run != (tc.wantMode != TunnelOff) {
				t.Fatalf("Run=%v inconsistent with mode %s", got.Run, got.Mode)
			}
			if tc.wantMode == TunnelFixed && got.Token == "" {
				t.Fatalf("fixed decision must carry the token")
			}
			if tc.wantMode != TunnelFixed && got.Token != "" {
				t.Fatalf("non-fixed decision must not carry a token")
			}
			wantDegraded := tc.wantReason == "quick-fixed-failed"
			if got.Degraded != wantDegraded {
				t.Fatalf("Degraded=%v, want %v", got.Degraded, wantDegraded)
			}
		})
	}
}

// Every combination of the normalised facts, checked against the table
// restated independently: hard-off > switch-off > run; run is fixed only
// for a complete pair that has not failed this run.
func TestDecideTunnelExhaustive(t *testing.T) {
	switches := []TunnelSwitch{TunnelSwitchUnset, TunnelSwitchOn, TunnelSwitchOff}
	pairs := []struct{ token, domain string }{
		{"", ""}, {"tok", ""}, {"", "relay.example.com"}, {"tok", "relay.example.com"},
	}
	for _, hardOff := range []bool{false, true} {
		for _, sw := range switches {
			for _, p := range pairs {
				for _, failed := range []bool{false, true} {
					in := TunnelInput{
						HardOff: hardOff, Switch: sw,
						Token: p.token, Domain: p.domain,
						Protocol: "quic", FixedFailed: failed,
					}
					got := DecideTunnel(in)
					paired := p.token != "" && p.domain != ""
					var want TunnelMode
					switch {
					case hardOff || sw == TunnelSwitchOff:
						want = TunnelOff
					case paired && !failed:
						want = TunnelFixed
					default:
						want = TunnelQuick
					}
					if got.Mode != want {
						t.Fatalf("in=%+v got %s want %s", in, got.Mode, want)
					}
					// Degradation is the only path that rewrites
					// the configured transport.
					if got.Degraded && got.Protocol != "http2" {
						t.Fatalf("in=%+v degraded but protocol %q", in, got.Protocol)
					}
					if got.Run && !got.Degraded && got.Protocol != "quic" {
						t.Fatalf("in=%+v protocol rewritten to %q", in, got.Protocol)
					}
				}
			}
		}
	}
}

func TestNextFixedFailedLatch(t *testing.T) {
	fixed := TunnelDecision{Run: true, Mode: TunnelFixed}
	quick := TunnelDecision{Run: true, Mode: TunnelQuick}
	off := TunnelDecision{Mode: TunnelOff}
	cases := []struct {
		prev, failed bool
		running      TunnelDecision
		want         bool
	}{
		{false, true, fixed, true},   // fixed registration failed: latch
		{false, false, fixed, false}, // fixed registered: no latch
		{false, true, quick, false},  // quick failure never burns the latch
		{false, true, off, false},
		{true, false, quick, true}, // latched for the rest of the run
		{true, false, fixed, true},
	}
	for _, tc := range cases {
		if got := nextFixedFailed(tc.prev, tc.running, tc.failed); got != tc.want {
			t.Fatalf("nextFixedFailed(%v, %s, %v)=%v want %v",
				tc.prev, tc.running.Mode, tc.failed, got, tc.want)
		}
	}
}

func TestTunnelPublishable(t *testing.T) {
	cases := []struct {
		up        bool
		host      string
		nodeWSOff bool
		want      bool
	}{
		{true, "relay.example.com", false, true},
		{true, "old-name.trycloudflare.com", false, true},
		{false, "relay.example.com", false, false}, // starting: not yet
		{true, "", false, false},
		{true, "relay.example.com", true, false}, // node individually off
		{false, "", true, false},
	}
	for _, tc := range cases {
		if got := tunnelPublishable(tc.up, tc.host, tc.nodeWSOff); got != tc.want {
			t.Fatalf("tunnelPublishable(%v,%q,%v)=%v want %v",
				tc.up, tc.host, tc.nodeWSOff, got, tc.want)
		}
	}
}
