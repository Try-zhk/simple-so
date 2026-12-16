//go:build linux

package main

import (
	"testing"
)

// NEW-4: LINK_FAIL is a runtime signal the launcher writes after boot
// (Python os.environ / Node process.env, both libc setenv), while Go's
// os.Getenv is the snapshot taken at dlopen. The old getEnv-only read
// returned the snapshot forever, so a warming value present at boot
// shadowed the daemon's later "stopped" write and the core kept
// publishing a dead vmess node.
//
// These tests stage exactly that split with setenvLibcOnly (libc only --
// os.Setenv would update both views and cannot stage it; a _test.go file
// cannot import "C" on this toolchain, so the call lives in
// env_libc_linux.go). Each test leaves the two views in agreement again:
// t.Setenv's cleanup unsets the key from both, and the test itself
// re-syncs libc to the snapshot value before returning, so no later test
// reads a stale libc value through the new libc-first order.

func TestLinkFailureSeesLibcLateWrite(t *testing.T) {
	s := &runtimeState{envOverrides: make(map[string]string)}
	// Snapshot says warming: the tunnel was warming at boot.
	t.Setenv("LINK_FAIL", "warming")
	if got := s.linkFailure(); got != "warming" {
		t.Fatalf("snapshot warming: linkFailure() = %q, want %q", got, "warming")
	}

	// The daemon later writes stopped through libc setenv only. The Go
	// snapshot still says warming; the new read must see stopped.
	setenvLibcOnly("LINK_FAIL", "stopped")
	if got := s.linkFailure(); got != "stopped" {
		t.Fatalf("libc stopped over snapshot warming: linkFailure() = %q, want %q", got, "stopped")
	}

	// Normalisation still applies on the libc leg.
	setenvLibcOnly("LINK_FAIL", "  STOPPED  ")
	if got := s.linkFailure(); got != "stopped" {
		t.Fatalf("libc '  STOPPED  ': linkFailure() = %q, want %q", got, "stopped")
	}

	// An empty libc value counts as absent (envFromLibc's rule, same as
	// relayHost): fall back to the snapshot instead of reading "" as a
	// reason. The launcher only ever writes non-empty reason words, so
	// an empty libc entry here means "not written yet".
	setenvLibcOnly("LINK_FAIL", "")
	if got := s.linkFailure(); got != "warming" {
		t.Fatalf("libc empty over snapshot warming: linkFailure() = %q, want %q", got, "warming")
	}

	// Leave the two views in agreement again for later tests.
	setenvLibcOnly("LINK_FAIL", "warming")
}

func TestLinkFailureSeesLibcWithNoSnapshot(t *testing.T) {
	s := &runtimeState{envOverrides: make(map[string]string)}
	t.Setenv("LINK_FAIL", "")
	if got := s.linkFailure(); got != "" {
		t.Fatalf("LINK_FAIL unset: linkFailure() = %q, want %q", got, "")
	}

	// A late libc write is visible even when the snapshot never had the
	// key -- this already worked through readEnv's libc fallback and
	// must keep working under the new order.
	setenvLibcOnly("LINK_FAIL", "stopped")
	if got := s.linkFailure(); got != "stopped" {
		t.Fatalf("libc stopped, no snapshot: linkFailure() = %q, want %q", got, "stopped")
	}
	setenvLibcOnly("LINK_FAIL", "")
	if got := s.linkFailure(); got != "" {
		t.Fatalf("libc cleared, no snapshot: linkFailure() = %q, want %q", got, "")
	}
}

// End to end: the stale warming snapshot must not keep a dead vmess node
// published once the daemon reports stopped through libc.
func TestRefreshDropsDeadVmessOnLibcLateWrite(t *testing.T) {
	t.Setenv("LINK_FAIL", "warming")
	s := tunnelBoot(t, map[string]string{
		"TUNNEL_ENABLE": "1",
		"PUBLIC_HOST":   "sim-aaa.trycloudflare.com",
	})
	if !hasVmess(t, s) {
		t.Fatal("LINK_FAIL=warming: no vmess node to begin with")
	}
	setenvLibcOnly("LINK_FAIL", "stopped")
	defer setenvLibcOnly("LINK_FAIL", "warming")
	if hasVmess(t, s) {
		t.Fatal("libc LINK_FAIL=stopped over snapshot warming: dead vmess node still published")
	}
	if s.tunnelUp {
		t.Fatal("libc LINK_FAIL=stopped over snapshot warming: tunnelUp still true after refresh")
	}
}
