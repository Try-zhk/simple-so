package main

// G2 P1 regression pins (fix group F10): a stock settings
// credential pair without RELAY_CONSOLE never reached the
// environ, so the connector ran quick while adopt published
// the fixed hostname dead. Three legs: boot replay fills the
// missing half (never overwriting a complete panel pair),
// adminSave rejects quick+pair instead of auto-clearing the
// credential, and an as-is save of the stock pair takes
// ownership + publishes + restarts. Plus TUNNEL_ENABLE=enabled
// reading as on everywhere envTruthy decides.

import (
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

var replayPairEnvKeys = []string{
	"TUNNEL_ENABLE", "TUNNEL_SECRET", "ARGO_AUTH", "TUNNEL_TOKEN",
	"PUBLIC_HOST", "ARGO_DOMAIN", "TUNNEL_MODE",
	"OFFLINE_MODE", "DISABLE_ARGO",
}

// replayPairClearEnv unsets every relay environ name and
// registers cleanup for the self-published / cleared records
// the replay writes, so cases cannot leak into each other or
// into the boot-snapshot tests.
func replayPairClearEnv(t *testing.T) {
	t.Helper()
	// A previous save's async refreshSubscription re-publishes
	// its pair into the environ; let it land before clearing,
	// or it overwrites this case's environ mid-flight.
	time.Sleep(75 * time.Millisecond)
	for _, key := range replayPairEnvKeys {
		bugfix2UnsetEnv(t, key)
		noteSelfPublishedEnv(key, "")
		noteEnvCleared(key, false)
		t.Cleanup(func() {
			noteSelfPublishedEnv(key, "")
			noteEnvCleared(key, false)
		})
	}
}

// Boot replay fill matrix: environ completeness x settings
// completeness x mode/enable gates. The environ after replay
// is what cf_start reads, so that is what is pinned.
func TestReplayPairFillMatrix(t *testing.T) {
	const (
		stockSecret = "stock-settings-token"
		stockHost   = "stock.example.test"
		panelSecret = "panel-token"
		panelHost   = "panel.example.test"
	)
	pair := map[string]string{
		"TUNNEL_SECRET": stockSecret, "PUBLIC_HOST": stockHost,
	}
	cases := []struct {
		name  string
		env   map[string]string
		saved map[string]string
		want  map[string]string // environ after replay ("" = absent)
	}{
		{
			name:  "settings pair, environ empty fills both",
			saved: pair,
			want: map[string]string{
				"TUNNEL_SECRET": stockSecret, "PUBLIC_HOST": stockHost,
			},
		},
		{
			name:  "panel secret kept, settings host fills",
			env:   map[string]string{"TUNNEL_SECRET": panelSecret},
			saved: pair,
			want: map[string]string{
				"TUNNEL_SECRET": panelSecret, "PUBLIC_HOST": stockHost,
			},
		},
		{
			name:  "panel host kept, settings secret fills",
			env:   map[string]string{"PUBLIC_HOST": panelHost},
			saved: pair,
			want: map[string]string{
				"TUNNEL_SECRET": stockSecret, "PUBLIC_HOST": panelHost,
			},
		},
		{
			name: "complete panel pair never overwritten",
			env: map[string]string{
				"TUNNEL_SECRET": panelSecret, "PUBLIC_HOST": panelHost,
			},
			saved: pair,
			want: map[string]string{
				"TUNNEL_SECRET": panelSecret, "PUBLIC_HOST": panelHost,
			},
		},
		{
			name: "complete alias panel pair never overwritten",
			env: map[string]string{
				"ARGO_AUTH": panelSecret, "ARGO_DOMAIN": panelHost,
			},
			saved: pair,
			want: map[string]string{
				"TUNNEL_SECRET": "", "PUBLIC_HOST": "",
				"ARGO_AUTH": panelSecret, "ARGO_DOMAIN": panelHost,
			},
		},
		{
			name:  "settings secret only completes panel host",
			env:   map[string]string{"PUBLIC_HOST": panelHost},
			saved: map[string]string{"TUNNEL_SECRET": stockSecret},
			want: map[string]string{
				"TUNNEL_SECRET": stockSecret, "PUBLIC_HOST": panelHost,
			},
		},
		{
			name:  "settings host only completes panel secret",
			env:   map[string]string{"TUNNEL_SECRET": panelSecret},
			saved: map[string]string{"PUBLIC_HOST": stockHost},
			want: map[string]string{
				"TUNNEL_SECRET": panelSecret, "PUBLIC_HOST": stockHost,
			},
		},
		{
			name:  "lone settings secret does not fill",
			saved: map[string]string{"TUNNEL_SECRET": stockSecret},
			want:  map[string]string{"TUNNEL_SECRET": "", "PUBLIC_HOST": ""},
		},
		{
			name:  "lone settings host does not fill or synthesise enable",
			saved: map[string]string{"PUBLIC_HOST": stockHost},
			want: map[string]string{
				"TUNNEL_SECRET": "", "PUBLIC_HOST": "", "TUNNEL_ENABLE": "",
			},
		},
		{
			name: "quick mode does not fill",
			saved: map[string]string{
				"TUNNEL_MODE":   "quick",
				"TUNNEL_SECRET": stockSecret, "PUBLIC_HOST": stockHost,
			},
			want: map[string]string{
				"TUNNEL_SECRET": "", "PUBLIC_HOST": "",
				"TUNNEL_MODE": "quick",
			},
		},
		{
			name: "off mode parks the pair unfilled",
			saved: map[string]string{
				"TUNNEL_MODE":   "off",
				"TUNNEL_SECRET": stockSecret, "PUBLIC_HOST": stockHost,
			},
			want: map[string]string{
				"TUNNEL_SECRET": "", "PUBLIC_HOST": "",
				"TUNNEL_MODE": "off",
			},
		},
		{
			name: "saved enable=0 parks the pair unfilled",
			saved: map[string]string{
				"TUNNEL_ENABLE": "0",
				"TUNNEL_SECRET": stockSecret, "PUBLIC_HOST": stockHost,
			},
			want: map[string]string{"TUNNEL_SECRET": "", "PUBLIC_HOST": ""},
		},
		{
			name: "fixed mode fills both",
			saved: map[string]string{
				"TUNNEL_MODE":   "fixed",
				"TUNNEL_SECRET": stockSecret, "PUBLIC_HOST": stockHost,
			},
			want: map[string]string{
				"TUNNEL_SECRET": stockSecret, "PUBLIC_HOST": stockHost,
				"TUNNEL_MODE": "fixed",
			},
		},
		{
			name: "temporary environ host is a missing half",
			env: map[string]string{
				"TUNNEL_SECRET": panelSecret,
				"PUBLIC_HOST":   "live-name.trycloudflare.com",
			},
			saved: pair,
			want: map[string]string{
				"TUNNEL_SECRET": panelSecret, "PUBLIC_HOST": stockHost,
			},
		},
		{
			name:  "enable=enabled is on, pair fills",
			env:   map[string]string{"TUNNEL_ENABLE": "enabled"},
			saved: pair,
			want: map[string]string{
				"TUNNEL_SECRET": stockSecret, "PUBLIC_HOST": stockHost,
			},
		},
		{
			name: "canonical tombstone blocks alias resurrection",
			env:  map[string]string{"PUBLIC_HOST": panelHost},
			saved: map[string]string{
				"TUNNEL_SECRET": "", "ARGO_AUTH": stockSecret,
				"PUBLIC_HOST": stockHost,
			},
			// No secret fills; the lone environ host then
			// downgrades to quick with the request kept.
			want: map[string]string{
				"TUNNEL_SECRET": "", "PUBLIC_HOST": "",
				"TUNNEL_ENABLE": "1",
			},
		},
		{
			name: "unusable settings host fills neither half",
			saved: map[string]string{
				"TUNNEL_SECRET": stockSecret,
				"PUBLIC_HOST":   "not a host!",
			},
			want: map[string]string{"TUNNEL_SECRET": "", "PUBLIC_HOST": ""},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			replayPairClearEnv(t)
			for k, v := range tc.env {
				bugfix2SetEnv(t, k, v)
			}
			applyBootSettingsReplay(tc.saved)
			for k, want := range tc.want {
				if got := os.Getenv(k); got != want {
					t.Errorf("environ %s = %q, want %q", k, got, want)
				}
			}
		})
	}

	// Filled halves are recorded self-published, so the boot
	// snapshot does not reclassify them as panel copies and
	// strip the settings pair on the next console save.
	t.Run("filled halves are self-published", func(t *testing.T) {
		replayPairClearEnv(t)
		applyBootSettingsReplay(pair)
		if !isSelfPublishedEnv("TUNNEL_SECRET", stockSecret) ||
			!isSelfPublishedEnv("PUBLIC_HOST", stockHost) {
			t.Fatal("filled pair not recorded self-published")
		}
	})
}

// adminSave as-is takeover: stock settings pair, no marker,
// whole-form values unchanged -> marker sealed, pair
// published to the environ, connector restart signalled.
func TestReplayPairAdminAsIsTakeover(t *testing.T) {
	replayPairClearEnv(t)
	s := bugfix3State(t, map[string]string{
		"TUNNEL_SECRET": "stock-settings-token",
		"PUBLIC_HOST":   "stock.example.test",
	})
	bugfix2WriteSettings(t, s,
		"TUNNEL_SECRET=stock-settings-token\nPUBLIC_HOST=stock.example.test\n",
		false)
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"1"},
		"TUNNEL_MODE":   {""},
		"TUNNEL_SECRET": {"stock-settings-token"},
		"PUBLIC_HOST":   {"stock.example.test"},
	}); err != nil {
		t.Fatal(err)
	}
	if !s.relayConsoleOwned() {
		t.Fatal("as-is save did not take relay ownership")
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, want := range []string{
		"RELAY_CONSOLE=1", "TUNNEL_SECRET=stock-settings-token",
		"PUBLIC_HOST=stock.example.test",
	} {
		if !strings.Contains(plain, want) {
			t.Fatalf("settings missing %q:\n%s", want, plain)
		}
	}
	if os.Getenv("TUNNEL_SECRET") != "stock-settings-token" ||
		os.Getenv("PUBLIC_HOST") != "stock.example.test" {
		t.Fatalf("pair not published: secret set=%v host=%q",
			os.Getenv("TUNNEL_SECRET") != "", os.Getenv("PUBLIC_HOST"))
	}
	if want := healRelayWant(t, s); !strings.HasPrefix(want, "restart") {
		t.Fatalf("relay.want = %q, want restart", want)
	}
}

// Mixed pair as-is: panel secret + settings host. Ownership
// seals only the settings half; the panel secret is published
// (effective pair) but never copied into settings, and the
// stale stock secret behind it is stripped.
func TestReplayPairAdminAsIsMixedPair(t *testing.T) {
	replayPairClearEnv(t)
	bugfix2SetEnv(t, "TUNNEL_SECRET", "panel-token")
	s := bugfix3State(t, map[string]string{
		"TUNNEL_SECRET": "stock-settings-token",
		"PUBLIC_HOST":   "stock.example.test",
	})
	bugfix2WriteSettings(t, s,
		"TUNNEL_SECRET=stock-settings-token\nPUBLIC_HOST=stock.example.test\n",
		false)
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"1"},
		"TUNNEL_MODE":   {""},
		"TUNNEL_SECRET": {"panel-token"},
		"PUBLIC_HOST":   {"stock.example.test"},
	}); err != nil {
		t.Fatal(err)
	}
	if !s.relayConsoleOwned() {
		t.Fatal("mixed as-is save did not take relay ownership")
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "RELAY_CONSOLE=1") ||
		!strings.Contains(plain, "PUBLIC_HOST=stock.example.test") {
		t.Fatalf("settings half not sealed under marker:\n%s", plain)
	}
	if strings.Contains(plain, "panel-token") ||
		strings.Contains(plain, "stock-settings-token") {
		t.Fatalf("panel/stock secret sealed into settings:\n%s", plain)
	}
	if os.Getenv("TUNNEL_SECRET") != "panel-token" ||
		os.Getenv("PUBLIC_HOST") != "stock.example.test" {
		t.Fatalf("effective pair not published: secret set=%v host=%q",
			os.Getenv("TUNNEL_SECRET") != "", os.Getenv("PUBLIC_HOST"))
	}
	if want := healRelayWant(t, s); !strings.HasPrefix(want, "restart") {
		t.Fatalf("relay.want = %q, want restart", want)
	}
}

// A complete panel pair saved as-is is not adopted: no marker,
// panel secret never sealed (bugfix4 guard stays).
func TestReplayPairAdminPanelPairNotAdopted(t *testing.T) {
	replayPairClearEnv(t)
	// Distinct values: an async refresh from the previous
	// test may re-publish its pair after cleanup, and a panel
	// value identical to a self-published one is
	// indistinguishable by design.
	bugfix2SetEnv(t, "TUNNEL_SECRET", "panel-token-2")
	bugfix2SetEnv(t, "PUBLIC_HOST", "panel2.example.test")
	s := bugfix3State(t, map[string]string{
		"TUNNEL_SECRET": "stock-settings-token",
		"PUBLIC_HOST":   "stock.example.test",
	})
	bugfix2WriteSettings(t, s,
		"TUNNEL_SECRET=stock-settings-token\nPUBLIC_HOST=stock.example.test\n",
		false)
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"1"},
		"TUNNEL_MODE":   {""},
		"TUNNEL_SECRET": {"panel-token-2"},
		"PUBLIC_HOST":   {"panel2.example.test"},
	}); err != nil {
		t.Fatal(err)
	}
	if s.relayConsoleOwned() {
		t.Fatal("panel pair as-is save took ownership")
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if strings.Contains(plain, "RELAY_CONSOLE=1") ||
		strings.Contains(plain, "panel-token-2") {
		t.Fatalf("panel pair adopted into settings:\n%s", plain)
	}
}

// Parked stock pair (explicit enable=0) saved as-is still
// takes ownership and publishes, but signals no restart.
func TestReplayPairAdminAsIsParked(t *testing.T) {
	replayPairClearEnv(t)
	s := bugfix3State(t, map[string]string{
		"TUNNEL_ENABLE": "0",
		"TUNNEL_SECRET": "stock-settings-token",
		"PUBLIC_HOST":   "stock.example.test",
	})
	bugfix2WriteSettings(t, s, "TUNNEL_ENABLE=0\n"+
		"TUNNEL_SECRET=stock-settings-token\nPUBLIC_HOST=stock.example.test\n",
		false)
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"0"},
		"TUNNEL_MODE":   {""},
		"TUNNEL_SECRET": {"stock-settings-token"},
		"PUBLIC_HOST":   {"stock.example.test"},
	}); err != nil {
		t.Fatal(err)
	}
	if !s.relayConsoleOwned() {
		t.Fatal("parked as-is save did not take ownership")
	}
	if os.Getenv("TUNNEL_SECRET") != "stock-settings-token" ||
		os.Getenv("PUBLIC_HOST") != "stock.example.test" {
		t.Fatal("parked pair not published")
	}
	if want := healRelayWant(t, s); strings.HasPrefix(want, "restart") ||
		strings.HasPrefix(want, "on") {
		t.Fatalf("parked takeover signalled %q, want no start", want)
	}
}

// Quick + pair mirror validation: reject with the way out
// spelled, never auto-clear the credential. Clearing the pair
// in the same save, or quick with no pair, still saves.
func TestReplayPairAdminQuickRejectsPair(t *testing.T) {
	stock := func(t *testing.T, extra map[string]string, body string) *runtimeState {
		t.Helper()
		replayPairClearEnv(t)
		overrides := map[string]string{
			"TUNNEL_SECRET": "stock-settings-token",
			"PUBLIC_HOST":   "stock.example.test",
		}
		for k, v := range extra {
			overrides[k] = v
		}
		s := bugfix3State(t, overrides)
		bugfix2WriteSettings(t, s, body, false)
		return s
	}
	pairBody := "TUNNEL_SECRET=stock-settings-token\nPUBLIC_HOST=stock.example.test\n"

	// Selecting quick with the pair as-is: rejected, pair intact.
	s := stock(t, nil, pairBody)
	_, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"1"},
		"TUNNEL_MODE":   {"quick"},
		"TUNNEL_SECRET": {"stock-settings-token"},
		"PUBLIC_HOST":   {"stock.example.test"},
	})
	if err == nil || !strings.Contains(err.Error(), "quick") ||
		!strings.Contains(err.Error(), "清空") {
		t.Fatalf("quick+pair save err = %v, want quick rejection", err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "TUNNEL_SECRET=stock-settings-token") ||
		strings.Contains(plain, "RELAY_CONSOLE=1") ||
		strings.Contains(plain, "TUNNEL_MODE=quick") {
		t.Fatalf("rejected quick save mutated settings:\n%s", plain)
	}
	if os.Getenv("TUNNEL_SECRET") != "" {
		t.Fatal("rejected quick save published the pair")
	}

	// Stock quick+pair submitted as-is (mode unchanged): the
	// whole form still selects quick with the pair, rejected.
	s = stock(t, map[string]string{"TUNNEL_MODE": "quick"},
		"TUNNEL_MODE=quick\n"+pairBody)
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_ENABLE": {"1"},
		"TUNNEL_MODE":   {"quick"},
		"TUNNEL_SECRET": {"stock-settings-token"},
		"PUBLIC_HOST":   {"stock.example.test"},
	}); err == nil {
		t.Fatal("stock quick+pair as-is save was not rejected")
	}

	// Quick with a lone credential half: also rejected.
	replayPairClearEnv(t)
	s = bugfix3State(t, map[string]string{
		"TUNNEL_SECRET": "stock-settings-token",
	})
	bugfix2WriteSettings(t, s, "TUNNEL_SECRET=stock-settings-token\n", false)
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_MODE":   {"quick"},
		"TUNNEL_SECRET": {"stock-settings-token"},
		"PUBLIC_HOST":   {""},
	}); err == nil {
		t.Fatal("quick+lone secret save was not rejected")
	}

	// Quick + clearing the pair in the same save: saves, pair
	// gone, quick requested.
	s = stock(t, nil, pairBody)
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_MODE":          {"quick"},
		"TUNNEL_SECRET":        {"stock-settings-token"},
		"TUNNEL_SECRET__clear": {"1"},
		"PUBLIC_HOST":          {"stock.example.test"},
	}); err != nil {
		t.Fatalf("quick+pair-clear rejected: %v", err)
	}
	if got := s.getEnv("TUNNEL_MODE", ""); got != "quick" {
		t.Fatalf("TUNNEL_MODE = %q, want quick", got)
	}
	if s.configuredRelayValue("TUNNEL_SECRET") != "" ||
		s.configuredRelayValue("PUBLIC_HOST") != "" {
		t.Fatal("pair not cleared under quick")
	}
	if !s.tunnelRequested() {
		t.Fatal("quick after pair clear not requested")
	}

	// Quick with no pair at all: saves.
	replayPairClearEnv(t)
	s = bugfix3State(t, nil)
	if _, err := s.adminSave("secret", url.Values{
		"TUNNEL_MODE": {"quick"},
	}); err != nil {
		t.Fatalf("quick without pair rejected: %v", err)
	}

	// Unrelated constructed save under stock quick+pair is not
	// blocked by the residue (no relay fields submitted).
	s = stock(t, map[string]string{"TUNNEL_MODE": "quick"},
		"TUNNEL_MODE=quick\n"+pairBody)
	if _, err := s.adminSave("secret", url.Values{
		"NOTIFY_NAME": {"mouse-1"},
	}); err != nil {
		t.Fatalf("unrelated save blocked by stock quick+pair: %v", err)
	}
	if s.relayConsoleOwned() {
		t.Fatal("unrelated save took relay ownership")
	}
}

// TUNNEL_ENABLE=enabled: envTruthy, the request fact and the
// console switch display all read it as on.
func TestReplayPairEnvTruthyEnabled(t *testing.T) {
	for _, v := range []string{"enabled", "Enabled", " ENABLED "} {
		if !envTruthy(v) {
			t.Errorf("envTruthy(%q) = false, want true", v)
		}
	}
	for _, v := range []string{"disabled", "enable", "0", "false", ""} {
		if envTruthy(v) {
			t.Errorf("envTruthy(%q) = true, want false", v)
		}
	}
	replayPairClearEnv(t)
	s := bugfix3State(t, map[string]string{"TUNNEL_ENABLE": "enabled"})
	if !s.tunnelRequested() {
		t.Fatal("TUNNEL_ENABLE=enabled not requested")
	}
	f := adminField{key: "TUNNEL_ENABLE", kind: "toggle"}
	if got := s.adminFieldCurrent(f); got != "1" {
		t.Fatalf("TUNNEL_ENABLE=enabled displays %q, want 1", got)
	}
}
