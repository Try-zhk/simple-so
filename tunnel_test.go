package main

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

// compileDefaults mirrors what .github/workflows/main.yml writes into
// BUILD_DEFAULTS_B64, so the tunnel decision can be tested against the values a
// build actually carries.
func compileDefaults(t *testing.T, values map[string]string) {
	t.Helper()
	raw, err := json.Marshal(values)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	buildDefaults = map[string]string{}
	loadBuildDefaults(encoded)
	t.Cleanup(func() { buildDefaults = map[string]string{} })
}

// clearEnv removes every variable the tunnel decision reads, so a test does not
// depend on the shell it runs in.
func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST", "ARGO_DOMAIN",
		"OFFLINE_MODE", "TUNNEL_MODE", "DISABLE_ARGO",
	} {
		t.Setenv(k, "")
	}
}

// The workflow's enable_argo checkbox is the only thing most deployments touch.
// Checked must turn the tunnel on; unchecked must turn it off. Both directions
// are compiled into buildDefaults, and both have to reach tunnelRequested().
func TestTunnelCheckboxOn(t *testing.T) {
	clearEnv(t)
	compileDefaults(t, map[string]string{"TUNNEL_ENABLE": "1"})
	s := &runtimeState{}
	if !s.tunnelRequested() {
		t.Fatalf("TUNNEL_ENABLE=1 in build defaults did not enable the tunnel")
	}
}

func TestTunnelCheckboxOff(t *testing.T) {
	clearEnv(t)
	compileDefaults(t, map[string]string{"OFFLINE_MODE": "true"})
	s := &runtimeState{}
	if s.tunnelRequested() {
		t.Fatalf("OFFLINE_MODE=true did not disable the tunnel")
	}
}

// A build with no tunnel settings at all defaults to the
// three-node form: switch unset runs a quick tunnel. Only an
// explicit switch-off or OFFLINE/DISABLE_ARGO hard-off stops it.
func TestTunnelDefaultsOnQuick(t *testing.T) {
	clearEnv(t)
	compileDefaults(t, map[string]string{})
	s := &runtimeState{}
	d := s.tunnelDecision()
	if !d.Run || d.Mode != TunnelQuick {
		t.Fatalf("unconfigured decision = %+v, want run/quick", d)
	}
}

// A token alone is a half pair: quick tunnel, never a refusal.
func TestTunnelFixedCredentialsImplyOn(t *testing.T) {
	clearEnv(t)
	compileDefaults(t, map[string]string{"TUNNEL_SECRET": "eyJhIjoiabc"})
	s := &runtimeState{}
	if !s.tunnelRequested() {
		t.Fatalf("TUNNEL_SECRET did not enable the tunnel")
	}
}

func TestTunnelHostnameImpliesOn(t *testing.T) {
	clearEnv(t)
	compileDefaults(t, map[string]string{"PUBLIC_HOST": "edge.example.com"})
	s := &runtimeState{}
	if !s.tunnelRequested() {
		t.Fatalf("PUBLIC_HOST did not enable the tunnel")
	}
}

// OFFLINE_MODE wins over everything: an operator needs a way to force the
// tunnel off without deleting the credentials first.
func TestTunnelOfflineOverridesEnable(t *testing.T) {
	clearEnv(t)
	compileDefaults(t, map[string]string{
		"TUNNEL_ENABLE": "1",
		"TUNNEL_SECRET": "token",
		"OFFLINE_MODE":  "true",
	})
	s := &runtimeState{}
	if s.tunnelRequested() {
		t.Fatalf("OFFLINE_MODE did not override the other settings")
	}
}

// An explicit TUNNEL_ENABLE=0 in the environment must beat a compiled
// TUNNEL_ENABLE=1: the runtime environment is the operator's last word.
func TestTunnelEnvBeatsBuildDefault(t *testing.T) {
	clearEnv(t)
	compileDefaults(t, map[string]string{"TUNNEL_ENABLE": "1"})
	t.Setenv("TUNNEL_ENABLE", "0")
	s := &runtimeState{}
	if s.tunnelRequested() {
		t.Fatalf("TUNNEL_ENABLE=0 in the environment did not win")
	}
}

// disableArgo is what the rest of the runtime reads, so the mapping has to be
// the exact inverse.
func TestDisableArgoIsTheInverse(t *testing.T) {
	clearEnv(t)
	compileDefaults(t, map[string]string{"TUNNEL_ENABLE": "1"})
	s := &runtimeState{}
	s.disableArgo = !s.tunnelRequested()
	if s.disableArgo {
		t.Fatalf("tunnel requested but disableArgo is true")
	}

	clearEnv(t)
	compileDefaults(t, map[string]string{"TUNNEL_ENABLE": "0"})
	s = &runtimeState{}
	s.disableArgo = !s.tunnelRequested()
	if !s.disableArgo {
		t.Fatalf("explicit switch-off but disableArgo is false")
	}
}
