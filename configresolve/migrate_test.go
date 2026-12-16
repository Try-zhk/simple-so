package configresolve

import (
	"reflect"
	"testing"
)

func migrateTwice(t *testing.T, settings, panel, profile map[string]string) (map[string]string, []Notice) {
	t.Helper()
	out, notices, _ := Migrate(settings, panel, profile)
	out2, notices2, changed2 := Migrate(out, panel, profile)
	if changed2 || len(notices2) != 0 || !reflect.DeepEqual(out, out2) {
		t.Fatalf("migration not idempotent:\n first=%v\nsecond=%v changed=%v notices=%v", out, out2, changed2, notices2)
	}
	return out, notices
}

// Perspective 3: every stock form has a disposition, and the
// migrated settings resolve to three nodes or explicit off.
func TestMigrateStockForms(t *testing.T) {
	// mode=off: explicit off survives panel switch-on.
	out, _ := migrateTwice(t,
		map[string]string{"TUNNEL_MODE": "off"},
		map[string]string{"TUNNEL_ENABLE": "1"}, nil)
	cfg := Resolve(1, Layers{Panel: map[string]string{"TUNNEL_ENABLE": "1"}, Settings: out}, Options{})
	if cfg.Tunnel.Form != TunnelOff {
		t.Fatalf("mode=off must stay off: %+v out=%v", cfg.Tunnel, out)
	}
	// mode=quick + complete pair: pair decides -> fixed, creds kept.
	out, _ = migrateTwice(t,
		map[string]string{"TUNNEL_MODE": "quick", "TUNNEL_SECRET": "s", "PUBLIC_HOST": "a.example.com"}, nil, nil)
	cfg = Resolve(1, Layers{Settings: out}, Options{})
	if cfg.Tunnel.Form != TunnelFixed {
		t.Fatalf("quick+pair -> fixed: %+v", cfg.Tunnel)
	}
	// mode=fixed + no pair -> quick, not dead.
	out, _ = migrateTwice(t, map[string]string{"TUNNEL_MODE": "fixed"}, nil, nil)
	if cfg = Resolve(1, Layers{Settings: out}, Options{}); cfg.Tunnel.Form != TunnelQuick {
		t.Fatalf("fixed without pair -> quick: %+v", cfg.Tunnel)
	}
	// mode tombstone retires, switch untouched.
	out, _ = migrateTwice(t, map[string]string{"TUNNEL_MODE": "", "TUNNEL_ENABLE": "0", "RELAY_CONSOLE": "1"}, nil, nil)
	if cfg = Resolve(1, Layers{Settings: out}, Options{}); cfg.Tunnel.Form != TunnelOff {
		t.Fatalf("switch off after mode tombstone: %+v", cfg.Tunnel)
	}
	// Half pair parked, not deleted, tunnel quick.
	out, notices := migrateTwice(t, map[string]string{"PUBLIC_HOST": "a.example.com"}, nil, nil)
	if out["PUBLIC_HOST"] != "a.example.com" {
		t.Fatalf("parked host deleted: %v", out)
	}
	found := false
	for _, n := range notices {
		found = found || n.Code == "half_pair_parked_host"
	}
	if !found {
		t.Fatalf("half-pair notice missing: %v", notices)
	}
	// Temp host residue deleted; secret half then parks.
	out, _ = migrateTwice(t, map[string]string{"PUBLIC_HOST": "x.trycloudflare.com", "TUNNEL_SECRET": "s"}, nil, nil)
	if _, ok := out["PUBLIC_HOST"]; ok || out["TUNNEL_SECRET"] != "s" {
		t.Fatalf("temp host cleanup: %v", out)
	}
	// Empty switch deleted -> default on.
	out, _ = migrateTwice(t, map[string]string{"TUNNEL_ENABLE": ""}, nil, nil)
	if cfg = Resolve(1, Layers{Settings: out}, Options{}); cfg.Tunnel.Form != TunnelQuick {
		t.Fatalf("empty switch default on: %+v", cfg.Tunnel)
	}
	// Alias spellings fold; canonical tombstone suppresses alias.
	out, _ = migrateTwice(t, map[string]string{"ARGO_AUTH": "s", "ARGO_DOMAIN": "a.example.com"}, nil, nil)
	if cfg = Resolve(1, Layers{Settings: out}, Options{}); cfg.Tunnel.Form != TunnelFixed {
		t.Fatalf("alias pair migrated: %v %+v", out, cfg.Tunnel)
	}
	out, _ = migrateTwice(t, map[string]string{"TUNNEL_SECRET": "", "ARGO_AUTH": "stale"}, nil, nil)
	if out["TUNNEL_SECRET"] != "" {
		t.Fatalf("tombstone must survive migration: %v", out)
	}
	if _, ok := out["ARGO_AUTH"]; ok {
		t.Fatalf("alias must be folded away: %v", out)
	}
	// Legacy / never-persist / KSRT / unknown stripped.
	out, _ = migrateTwice(t, map[string]string{
		"DIRECT_MODE": "x", "ADMIN_PASSWORD": "p", "KSRT_FOO": "1",
		"LINK_FAIL": "x", "NOPE_KEY": "x", "PATH": "/usr/bin",
	}, nil, nil)
	for _, k := range []string{"DIRECT_MODE", "ADMIN_PASSWORD", "KSRT_FOO", "LINK_FAIL", "NOPE_KEY", "PATH"} {
		if _, ok := out[k]; ok {
			t.Fatalf("%s survived migration: %v", k, out)
		}
	}
	// Garbage protocol deleted -> http2 default.
	out, _ = migrateTwice(t, map[string]string{"CDN_PROTOCOL": "banana"}, nil, nil)
	if cfg = Resolve(1, Layers{Settings: out}, Options{}); cfg.Tunnel.Protocol != "http2" {
		t.Fatalf("protocol default: %+v", cfg.Tunnel)
	}
}

// Stock-copy strip: unowned copy goes, owned value stays,
// internal records never stripped, panel rotation then works.
func TestMigrateStockCopy(t *testing.T) {
	panel := map[string]string{"NOTIFY_CHAT": "chat-1", "NODE_PREFIX": "pfx"}
	out, _ := migrateTwice(t,
		map[string]string{"NOTIFY_CHAT": "chat-1", "NODE_PREFIX": "pfx", "ADMIN_PASSWORD_HASH": "h"},
		panel, nil)
	if _, ok := out["NOTIFY_CHAT"]; ok {
		t.Fatalf("unowned stock copy kept: %v", out)
	}
	if _, ok := out["NODE_PREFIX"]; ok {
		t.Fatalf("A-class stock copy kept: %v", out)
	}
	if out["ADMIN_PASSWORD_HASH"] != "h" {
		t.Fatalf("internal record stripped: %v", out)
	}
	// Panel rotates after migration: new value is what resolves.
	cfg := Resolve(1, Layers{Panel: map[string]string{"NOTIFY_CHAT": "chat-2"}, Settings: out}, Options{})
	if cfg.Get("NOTIFY_CHAT") != "chat-2" {
		t.Fatalf("panel rotation shadowed: %q", cfg.Get("NOTIFY_CHAT"))
	}
	// Owned console value equal to panel is a real value: stays.
	out, _ = migrateTwice(t,
		map[string]string{"NOTIFY_CHAT": "chat-1", "NOTIFY_CONSOLE": "1"}, panel, nil)
	if out["NOTIFY_CHAT"] != "chat-1" {
		t.Fatalf("owned value stripped: %v", out)
	}
	// Profile (classic file header) copy stripped the same way.
	out, _ = migrateTwice(t,
		map[string]string{"TUNNEL_ENABLE": "0"},
		nil, map[string]string{"TUNNEL_ENABLE": "0"})
	if _, ok := out["TUNNEL_ENABLE"]; ok {
		t.Fatalf("profile stock copy kept: %v", out)
	}
}

// Migration never mutates inputs and is a no-op when stamped.
func TestMigratePurity(t *testing.T) {
	in := map[string]string{"TUNNEL_MODE": "off", "ARGO_AUTH": "s"}
	snapshot := map[string]string{"TUNNEL_MODE": "off", "ARGO_AUTH": "s"}
	Migrate(in, nil, nil)
	if !reflect.DeepEqual(in, snapshot) {
		t.Fatalf("input mutated: %v", in)
	}
	stamped := map[string]string{"SETTINGS_VERSION": "2", "TUNNEL_MODE": "off"}
	out, notices, changed := Migrate(stamped, nil, nil)
	if changed || len(notices) != 0 || !reflect.DeepEqual(out, stamped) {
		t.Fatalf("stamped settings must pass through: %v %v %v", out, notices, changed)
	}
	// Even unmigrated, Resolve alone never lets TUNNEL_MODE decide.
	cfg := Resolve(1, Layers{Settings: stamped}, Options{})
	if cfg.Tunnel.Form != TunnelQuick {
		t.Fatalf("mode must not decide at resolve: %+v", cfg.Tunnel)
	}
}

// Persistable gate: last blacklist before sealing.
func TestPersistable(t *testing.T) {
	kept, dropped := Persistable(map[string]string{
		"NODE_PREFIX": "x", "ADMIN_PASSWORD": "p", "KSRT_A": "1",
		"DIRECT_MODE": "x", "TUNNEL_MODE": "off", "UNKNOWN": "x",
		"RELAY_CONSOLE": "1",
	})
	if len(kept) != 2 || kept["NODE_PREFIX"] != "x" || kept["RELAY_CONSOLE"] != "1" {
		t.Fatalf("kept: %v", kept)
	}
	if len(dropped) != 5 {
		t.Fatalf("dropped: %v", dropped)
	}
}
