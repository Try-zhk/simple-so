package configresolve

import (
	"reflect"
	"strings"
	"testing"
)

func hasNotice(cfg *Config, key, code string) bool {
	for _, n := range cfg.Notices {
		if n.Key == key && n.Code == code {
			return true
		}
	}
	return false
}

// Perspective 1: precedence per class, provenance always attached.
func TestPrecedenceMatrix(t *testing.T) {
	// A class: panel locks.
	cfg := Resolve(1, Layers{
		Panel:    map[string]string{"NODE_PREFIX": "panel"},
		Settings: map[string]string{"NODE_PREFIX": "console"},
		Profile:  map[string]string{"NODE_PREFIX": "profile"},
		Build:    map[string]string{"NODE_PREFIX": "build"},
	}, Options{})
	if r := cfg.Fields["NODE_PREFIX"]; r.Value != "panel" || r.Source != LayerPanel || !r.Locked {
		t.Fatalf("A panel lock: %+v", r)
	}
	// A class without panel: settings > profile > build > code.
	cfg = Resolve(1, Layers{
		Settings: map[string]string{"NODE_PREFIX": "console"},
		Profile:  map[string]string{"NODE_PREFIX": "profile"},
	}, Options{})
	if r := cfg.Fields["NODE_PREFIX"]; r.Value != "console" || r.Source != LayerSettings || r.Locked {
		t.Fatalf("A settings: %+v", r)
	}
	// Classic file-header defaults are profile layer, lowest
	// explicit layer, and never masquerade as panel values.
	cfg = Resolve(1, Layers{Profile: map[string]string{"TUNNEL_ENABLE": "0"}}, Options{})
	if r := cfg.Fields["TUNNEL_ENABLE"]; r.Value != "0" || r.Source != LayerProfile {
		t.Fatalf("profile layer: %+v", r)
	}
	// B unowned: panel wins; B owned: settings wins.
	cfg = Resolve(1, Layers{
		Panel:    map[string]string{"NOTIFY_CHAT": "panel-chat"},
		Settings: map[string]string{"NOTIFY_CHAT": "console-chat"},
	}, Options{})
	if cfg.Get("NOTIFY_CHAT") != "panel-chat" {
		t.Fatalf("B unowned panel should win, got %q", cfg.Get("NOTIFY_CHAT"))
	}
	cfg = Resolve(1, Layers{
		Panel:    map[string]string{"NOTIFY_CHAT": "panel-chat"},
		Settings: map[string]string{"NOTIFY_CHAT": "console-chat", "NOTIFY_CONSOLE": "1"},
	}, Options{})
	if r := cfg.Fields["NOTIFY_CHAT"]; r.Value != "console-chat" || r.Source != LayerSettings {
		t.Fatalf("B owned settings should win: %+v", r)
	}
	// C internal: panel/profile forgery ignored.
	cfg = Resolve(1, Layers{
		Panel:   map[string]string{"ADMIN_PASSWORD_HASH": "forged", "RELAY_CONSOLE": "1"},
		Profile: map[string]string{"ACCESS_TOKEN_BURNED": "forged"},
	}, Options{})
	if cfg.Get("ADMIN_PASSWORD_HASH") != "" || cfg.Get("ACCESS_TOKEN_BURNED") != "" {
		t.Fatalf("C class must be settings-only: %q %q", cfg.Get("ADMIN_PASSWORD_HASH"), cfg.Get("ACCESS_TOKEN_BURNED"))
	}
	if cfg.Get("RELAY_CONSOLE") != "" {
		t.Fatalf("panel must not forge ownership marker")
	}
}

// Perspective 2: aliases fold at ingest, tombstone suppresses
// alias, OFFLINE any-true, provenance spelling recorded.
func TestAliasIngest(t *testing.T) {
	cfg := Resolve(1, Layers{Panel: map[string]string{"ARGO_DOMAIN": "fixed.example.com", "ARGO_AUTH": "tok"}}, Options{})
	if cfg.Tunnel.Form != TunnelFixed || cfg.Tunnel.Host != "fixed.example.com" {
		t.Fatalf("alias pair should be fixed: %+v", cfg.Tunnel)
	}
	if cfg.Fields["PUBLIC_HOST"].Spelling != "ARGO_DOMAIN" {
		t.Fatalf("spelling provenance lost: %+v", cfg.Fields["PUBLIC_HOST"])
	}
	// Canonical tombstone in owned settings suppresses panel alias.
	cfg = Resolve(1, Layers{
		Panel:    map[string]string{"ARGO_AUTH": "old", "ARGO_DOMAIN": "old.example.com"},
		Settings: map[string]string{"TUNNEL_SECRET": "", "PUBLIC_HOST": "", "RELAY_CONSOLE": "1"},
	}, Options{})
	if cfg.Tunnel.Form != TunnelQuick || cfg.Get("TUNNEL_SECRET") != "" {
		t.Fatalf("cleared pair must go quick, not resurrect alias: %+v", cfg.Tunnel)
	}
	// Unowned tombstone still beats panel (console clear).
	cfg = Resolve(1, Layers{
		Panel:    map[string]string{"NOTIFY_TOKEN": "panel-tok"},
		Settings: map[string]string{"NOTIFY_TOKEN": ""},
	}, Options{})
	if cfg.Get("NOTIFY_TOKEN") != "" || cfg.Fields["NOTIFY_TOKEN"].Source != LayerSettings {
		t.Fatalf("unowned tombstone must win: %+v", cfg.Fields["NOTIFY_TOKEN"])
	}
	// OFFLINE any-true: alias truthy beats canonical false.
	cfg = Resolve(1, Layers{Panel: map[string]string{"OFFLINE_MODE": "0", "DISABLE_ARGO": "1"}}, Options{})
	if !cfg.Tunnel.HardOff || cfg.Tunnel.Form != TunnelOff {
		t.Fatalf("any-true offline: %+v", cfg.Tunnel)
	}
}

// Tunnel derivation matrix: the simple rule, once.
func TestTunnelMatrix(t *testing.T) {
	cases := []struct {
		name string
		in   Layers
		form TunnelForm
		half string
	}{
		{"default on, no pair -> quick", Layers{}, TunnelQuick, ""},
		{"empty switch = absent = on", Layers{Settings: map[string]string{"TUNNEL_ENABLE": "", "RELAY_CONSOLE": "1"}}, TunnelQuick, ""},
		{"explicit off", Layers{Settings: map[string]string{"TUNNEL_ENABLE": "0", "RELAY_CONSOLE": "1"}}, TunnelOff, ""},
		{"complete pair -> fixed", Layers{Panel: map[string]string{"TUNNEL_SECRET": "s", "PUBLIC_HOST": "a.example.com"}}, TunnelFixed, ""},
		{"pair split panel+settings -> fixed", Layers{
			Panel:    map[string]string{"PUBLIC_HOST": "a.example.com"},
			Settings: map[string]string{"TUNNEL_SECRET": "s"},
		}, TunnelFixed, ""},
		{"host only -> quick parked", Layers{Panel: map[string]string{"PUBLIC_HOST": "a.example.com"}}, TunnelQuick, "host"},
		{"secret only -> quick parked", Layers{Panel: map[string]string{"TUNNEL_SECRET": "s"}}, TunnelQuick, "secret"},
		{"temp host is not a half", Layers{Panel: map[string]string{"PUBLIC_HOST": "x.trycloudflare.com", "TUNNEL_SECRET": "s"}}, TunnelQuick, "secret"},
		{"IP host is not a half", Layers{Panel: map[string]string{"PUBLIC_HOST": "203.0.113.7", "TUNNEL_SECRET": "s"}}, TunnelQuick, "secret"},
		{"scheme/case temp host rejected", Layers{Panel: map[string]string{"PUBLIC_HOST": "https://X.TryCloudflare.com/", "TUNNEL_SECRET": "s"}}, TunnelQuick, "secret"},
		{"hard off beats pair", Layers{Panel: map[string]string{"OFFLINE_MODE": "1", "TUNNEL_SECRET": "s", "PUBLIC_HOST": "a.example.com"}}, TunnelOff, ""},
		{"NODE_WS on, switch unset", Layers{Settings: map[string]string{"NODE_WS": "on", "TUNNEL_ENABLE": "0"}}, TunnelOff, ""},
	}
	for _, tc := range cases {
		cfg := Resolve(1, tc.in, Options{})
		if cfg.Tunnel.Form != tc.form || cfg.Tunnel.ParkedHalf != tc.half {
			t.Errorf("%s: got form=%s half=%q want %s/%q", tc.name, cfg.Tunnel.Form, cfg.Tunnel.ParkedHalf, tc.form, tc.half)
		}
		// Invariant: never "2 direct + no reason": off only when
		// hard-off or explicit switch off.
		if cfg.Tunnel.Form == TunnelOff && !cfg.Tunnel.HardOff && cfg.Tunnel.SwitchOn {
			t.Errorf("%s: off without hard-off or switch-off", tc.name)
		}
	}
}

// Garbage rules: panel blocks, lower layers skip, fail-closed.
func TestGarbageRules(t *testing.T) {
	cfg := Resolve(1, Layers{
		Panel:    map[string]string{"LOW_MEM": "banana"},
		Settings: map[string]string{"LOW_MEM": "1"},
	}, Options{})
	if cfg.Get("LOW_MEM") != "" || !hasNotice(cfg, "LOW_MEM", "invalid_panel") {
		t.Fatalf("panel garbage must block to default+notice: %q %+v", cfg.Get("LOW_MEM"), cfg.Notices)
	}
	cfg = Resolve(1, Layers{
		Settings: map[string]string{"CDN_PROTOCOL": "banana"},
		Profile:  map[string]string{"CDN_PROTOCOL": "quic"},
	}, Options{})
	if cfg.Get("CDN_PROTOCOL") != "quic" || !hasNotice(cfg, "CDN_PROTOCOL", "invalid_settings") {
		t.Fatalf("settings garbage must skip to profile: %q", cfg.Get("CDN_PROTOCOL"))
	}
	cfg = Resolve(1, Layers{Panel: map[string]string{"MEDIA_ENABLE": "banana", "NOTIFY_ON": "banana"}}, Options{})
	if cfg.Get("MEDIA_ENABLE") != "0" || cfg.Get("NOTIFY_ON") != "0" {
		t.Fatalf("fail-closed toggles: media=%q notify=%q", cfg.Get("MEDIA_ENABLE"), cfg.Get("NOTIFY_ON"))
	}
	cfg = Resolve(1, Layers{Panel: map[string]string{"NODE_PORT": "99999"}, Settings: map[string]string{"NODE_PORT": "8443"}}, Options{})
	if cfg.Get("NODE_PORT") != "" {
		t.Fatalf("panel port garbage blocks: %q", cfg.Get("NODE_PORT"))
	}
	// Numeric canonicalisation: 0443 == 443.
	cfg = Resolve(1, Layers{Panel: map[string]string{"EDGE_PORT": "0443"}}, Options{})
	if cfg.Get("EDGE_PORT") != "443" {
		t.Fatalf("canonical int: %q", cfg.Get("EDGE_PORT"))
	}
}

// Boundary: tombstones minted in exactly one place; parked half
// never delivered; mode always tombstoned.
func TestConnectorEnvBoundary(t *testing.T) {
	cfg := Resolve(1, Layers{Panel: map[string]string{"PUBLIC_HOST": "a.example.com"}}, Options{})
	env := ConnectorEnv(cfg)
	if env["PUBLIC_HOST"] != "" || env["TUNNEL_SECRET"] != "" {
		t.Fatalf("parked half must not be delivered: %v", env)
	}
	for _, k := range []string{"TUNNEL_MODE", "ARGO_AUTH", "TUNNEL_TOKEN", "ARGO_DOMAIN", "ARGO_PROTOCOL", "DISABLE_ARGO"} {
		v, ok := env[k]
		if !ok || v != "" {
			t.Fatalf("%s must be present-but-empty tombstone, got %q ok=%v", k, v, ok)
		}
	}
	if env["TUNNEL_ENABLE"] != "1" || env["CDN_PROTOCOL"] != "http2" {
		t.Fatalf("quick delivery: %v", env)
	}
	cfg = Resolve(1, Layers{Panel: map[string]string{"TUNNEL_SECRET": "s", "PUBLIC_HOST": "a.example.com", "CDN_PROTOCOL": "quic"}}, Options{})
	env = ConnectorEnv(cfg)
	if env["TUNNEL_SECRET"] != "s" || env["PUBLIC_HOST"] != "a.example.com" || env["CDN_PROTOCOL"] != "quic" {
		t.Fatalf("fixed delivery: %v", env)
	}
	// Publish is the single writer and writes the same map.
	written := map[string]string{}
	PublishConnectorEnv(cfg, func(k, v string) { written[k] = v })
	if !reflect.DeepEqual(written, env) {
		t.Fatalf("publish != connector env")
	}
}

// Notices never carry values (secret discipline).
func TestNoticesValueFree(t *testing.T) {
	cfg := Resolve(1, Layers{
		Panel:    map[string]string{"TUNNEL_SECRET": "s3cr3t-value", "PUBLIC_HOST": "bad host!", "WHATEVER": "x", "LINK_FAIL": "boom"},
		Settings: map[string]string{"ADMIN_PASSWORD": "plaintext"},
	}, Options{})
	for _, n := range cfg.Notices {
		if strings.Contains(n.Key+n.Code, "s3cr3t") || strings.Contains(n.Key+n.Code, "plaintext") {
			t.Fatalf("notice leaked a value: %+v", n)
		}
	}
	if !hasNotice(cfg, "LINK_FAIL", "runtime_not_config") {
		t.Fatalf("runtime signal must be refused explicitly: %+v", cfg.Notices)
	}
	if cfg.Get("ADMIN_PASSWORD") != "" {
		t.Fatalf("never-persist name resolved as config")
	}
}

// Variant calibration stays out of the shared table.
func TestVariantDefaults(t *testing.T) {
	small := Resolve(1, Layers{}, Options{})
	big := Resolve(1, Layers{}, Options{VariantDefaults: map[string]string{"UDP_BRUTAL": "1"}})
	if small.Get("UDP_BRUTAL") != "" || big.Get("UDP_BRUTAL") != "1" {
		t.Fatalf("variant default: small=%q big=%q", small.Get("UDP_BRUTAL"), big.Get("UDP_BRUTAL"))
	}
	if got := ChangedKeys(small, big); !reflect.DeepEqual(got, []string{"UDP_BRUTAL"}) {
		t.Fatalf("changed keys: %v", got)
	}
}

// Field-table hygiene: unique keys, B families have markers,
// aliases never collide with canonical keys.
func TestFieldTableHygiene(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range Fields {
		if seen[f.Key] {
			t.Fatalf("duplicate field %s", f.Key)
		}
		seen[f.Key] = true
		if f.Class == ClassConsoleOwned {
			if _, ok := OwnershipMarkers[f.Family]; !ok {
				t.Fatalf("B field %s family %q has no marker", f.Key, f.Family)
			}
		}
		if f.Kind == KindSelect && f.Default != "" {
			ok := false
			for _, o := range f.Options {
				ok = ok || o == f.Default
			}
			if !ok {
				t.Fatalf("select %s default %q not an option", f.Key, f.Default)
			}
		}
	}
	for canonical, aliases := range Aliases {
		if !seen[canonical] {
			t.Fatalf("alias target %s not in field table", canonical)
		}
		for _, a := range aliases {
			if seen[a] {
				t.Fatalf("alias %s collides with canonical key", a)
			}
		}
	}
}
