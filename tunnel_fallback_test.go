package main

import (
	"os"
	"testing"
)

// 2026-12-16 regression: restart came up with only the two
// direct nodes. Stock shapes that must not kill the tunnel:
// empty TUNNEL_ENABLE in console-owned settings, a complete
// pair that cannot register, legacy config-refusal words.
func TestTunnelFallbackStockShapes(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{
		"RELAY_CONSOLE": "1",
		"TUNNEL_ENABLE": "",
	}}
	if v, ok := s.ownedSettingsValue("TUNNEL_ENABLE"); ok {
		t.Fatalf("empty TUNNEL_ENABLE owned as %q, want fallthrough to default", v)
	}
	s.envOverrides["TUNNEL_ENABLE"] = "0"
	if v, ok := s.ownedSettingsValue("TUNNEL_ENABLE"); !ok || v != "0" {
		t.Fatalf("explicit off = %q,%v want 0,true", v, ok)
	}
	for _, w := range []string{"nodomain", "notoken", "nopair", "manifest", "refused"} {
		if hardConnectorFailure(w) {
			t.Fatalf("%s must be watchdog-retryable, not terminal", w)
		}
	}
}

func TestMaybeFixedFallbackClearsEnvironPair(t *testing.T) {
	t.Setenv("TUNNEL_SECRET", "dummy-token")
	t.Setenv("PUBLIC_HOST", "fixed.example.com")
	t.Setenv("CDN_PROTOCOL", "quic")
	s := &runtimeState{envOverrides: map[string]string{}}
	if !s.maybeFixedFallback() {
		t.Fatal("complete pair: fallback did not trigger")
	}
	if os.Getenv("TUNNEL_SECRET") != "" || os.Getenv("PUBLIC_HOST") != "" {
		t.Fatal("pair still in environ after fallback")
	}
	if os.Getenv("CDN_PROTOCOL") != "http2" {
		t.Fatal("fallback must force http2")
	}
	if s.maybeFixedFallback() {
		t.Fatal("fallback must trigger once per run")
	}
	// Republish must not resurrect the dead pair.
	s.envOverrides["RELAY_CONSOLE"] = "1"
	s.envOverrides["TUNNEL_SECRET"] = "dummy-token"
	s.envOverrides["PUBLIC_HOST"] = "fixed.example.com"
	s.republishConfiguredFixedHost()
	defer func() {
		_ = envUnset("CDN_PROTOCOL")
		noteSelfPublishedEnv("CDN_PROTOCOL", "")
	}()
	if os.Getenv("TUNNEL_SECRET") != "" {
		t.Fatal("republish resurrected dead pair behind fallback")
	}
}

func TestRelayHostAfterFixedFallbackUsesLiveTemp(t *testing.T) {
	t.Setenv("PUBLIC_HOST", "live-temp.trycloudflare.com")
	s := &runtimeState{envOverrides: map[string]string{
		"RELAY_CONSOLE": "1",
		"TUNNEL_SECRET": "dummy-token",
		"PUBLIC_HOST":   "fixed.example.com",
	}}
	if got := s.relayHost(); got != "fixed.example.com" {
		t.Fatalf("before fallback relayHost=%q want fixed", got)
	}
	r := s.reach()
	r.mu.Lock()
	r.fixedFallback = true
	r.mu.Unlock()
	if got := s.relayHost(); got != "live-temp.trycloudflare.com" {
		t.Fatalf("after fallback relayHost=%q want live temp", got)
	}
}

// Clearing the pair must leave present-but-empty tombstones:
// the connector module falls back to its Go-runtime environ
// snapshot for absent names, resurrecting the dead fixed pair.
func TestPublishRelayEnvClearLeavesTombstones(t *testing.T) {
	t.Setenv("TUNNEL_SECRET", "dummy-token")
	t.Setenv("ARGO_AUTH", "dummy-token")
	t.Setenv("TUNNEL_TOKEN", "dummy-token")
	t.Setenv("PUBLIC_HOST", "fixed.example.com")
	t.Setenv("ARGO_DOMAIN", "fixed.example.com")
	publishRelayEnv(map[string]string{"TUNNEL_SECRET": "", "PUBLIC_HOST": ""})
	for _, k := range []string{"TUNNEL_SECRET", "ARGO_AUTH", "TUNNEL_TOKEN", "PUBLIC_HOST", "ARGO_DOMAIN"} {
		v, present := os.LookupEnv(k)
		if !present || v != "" {
			t.Fatalf("%s present=%v value=%q, want present-but-empty tombstone", k, present, v)
		}
	}
}

// No pair + stock quic: watchdog escalation must force http2
// instead of restarting the same UDP-blocked transport, and
// must not burn the fixed-fallback latch.
func TestMaybeFixedFallbackProtocolOnly(t *testing.T) {
	t.Setenv("TUNNEL_SECRET", "")
	t.Setenv("PUBLIC_HOST", "")
	t.Setenv("CDN_PROTOCOL", "quic")
	defer func() {
		noteSelfPublishedEnv("CDN_PROTOCOL", "")
	}()
	s := &runtimeState{envOverrides: map[string]string{}}
	if !s.maybeFixedFallback() {
		t.Fatal("quic with no pair: protocol fallback did not trigger")
	}
	if os.Getenv("CDN_PROTOCOL") != "http2" {
		t.Fatal("protocol fallback must force http2")
	}
	r := s.reach()
	r.mu.Lock()
	burned := r.fixedFallback
	r.mu.Unlock()
	if burned {
		t.Fatal("protocol-only fallback must not burn fixed-fallback latch")
	}
}

// After fixed fallback, a fixed name still in the live
// environ (libc) must not shadow the live quick name under
// the other spelling: the libc branch carries the same
// fellBack guard as the snapshot branch.
func TestRelayHostAfterFixedFallbackLibcFixedSkipped(t *testing.T) {
	t.Setenv("PUBLIC_HOST", "fixed.example.com")
	t.Setenv("ARGO_DOMAIN", "live-temp.trycloudflare.com")
	s := &runtimeState{envOverrides: map[string]string{}}
	r := s.reach()
	r.mu.Lock()
	r.fixedFallback = true
	r.mu.Unlock()
	if got := s.relayHost(); got != "live-temp.trycloudflare.com" {
		t.Fatalf("after fallback relayHost=%q want live temp, not libc fixed", got)
	}
	t.Setenv("ARGO_DOMAIN", "")
	if got := s.relayHost(); got != "" {
		t.Fatalf("after fallback relayHost=%q want \"\" (dead fixed only)", got)
	}
}

// configuredRelayValue blanks a temporary hostname in any
// spelling (scheme/path/trailing dots/case), not only the
// canonical suffix form.
func TestConfiguredRelayValueBlanksTempSpellings(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{}}
	for _, raw := range []string{
		"old.trycloudflare.com",
		"OLD.TryCloudflare.COM",
		"old.trycloudflare.com.",
		"old.trycloudflare.com..",
		"https://old.trycloudflare.com/",
		"https://old.trycloudflare.com/path",
	} {
		t.Setenv("PUBLIC_HOST", raw)
		if got := s.configuredRelayValue("PUBLIC_HOST"); got != "" {
			t.Errorf("configuredRelayValue(%q)=%q want \"\"", raw, got)
		}
	}
	t.Setenv("PUBLIC_HOST", "fixed.example.com")
	if got := s.configuredRelayValue("PUBLIC_HOST"); got != "fixed.example.com" {
		t.Fatalf("configuredRelayValue fixed=%q want fixed.example.com", got)
	}
}
