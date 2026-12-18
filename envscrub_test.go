package main

import (
	"os"
	"testing"
)

func TestEnvScrub(t *testing.T) {
	defer func() {
		envSnapMu.Lock()
		envSnap = map[string]string{}
		envSnapLive = false
		envSnapMu.Unlock()
	}()
	t.Setenv(envTunnelToken, "tok-value")
	t.Setenv(envAdminPass, "pw-value")
	t.Setenv("KEEP_ME_PLAIN", "yes")
	scrubSensitiveEnv()
	if _, ok := os.LookupEnv(envTunnelToken); ok {
		t.Fatal("tunnel token still in environ after scrub")
	}
	if _, ok := os.LookupEnv(envAdminPass); ok {
		t.Fatal("admin pass still in environ after scrub")
	}
	if v := envGet(envTunnelToken); v != "tok-value" {
		t.Fatalf("snapshot lost tunnel token: %q", v)
	}
	if v := envGet(envAdminPass); v != "pw-value" {
		t.Fatalf("snapshot lost admin pass: %q", v)
	}
	if v := envGet("KEEP_ME_PLAIN"); v != "yes" {
		t.Fatalf("plain env broken: %q", v)
	}
	// First-read scrub: set after the sweep, read captures+removes.
	t.Setenv(envSubToken, "sub-value")
	if v := envGet(envSubToken); v != "sub-value" {
		t.Fatalf("first read lost value: %q", v)
	}
	if _, ok := os.LookupEnv(envSubToken); ok {
		t.Fatal("sub token still in environ after first read")
	}
	if !sensitiveEnvName("SOME_TOKEN") || sensitiveEnvName("PORT") {
		t.Fatal("sensitive name classification wrong")
	}
}
