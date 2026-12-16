//go:build linux

package main

import (
	"os"
	"strings"
	"testing"
)

// Phase 3(a): snapshotEnv must capture known tunnel keys that arrived only
// through a late libc setenv -- the shape of the ARGO case.
//
// selftest.py used to pop ARGO_DOMAIN and set it again before dlopen. The
// pop took the key out of every snapshot source (Go's os.Environ() copy
// and /proc/self/environ, both exec-time), and the re-set only reached the
// libc environ block. The old snapshotEnv only re-read through libc the
// keys the first two sources already knew about, so the key was never
// captured -- and scrubEnv() then wiped the libc block right after the
// snapshot, destroying the only copy. initConfig then read "" for a key
// the operator had set.
//
// This test stages exactly that split with setenvLibcOnly (libc only --
// os.Setenv would update both views and cannot stage it; see
// link_fail_libc_test.go for the same technique). It runs against the
// global app because snapshotEnv() works on app, so the test saves and
// restores app.envOverrides and the ambient values of the keys it touches.
func TestSnapshotEnvCapturesLateTunnelKeys(t *testing.T) {
	// Stage: the keys are absent from the Go snapshot and from /proc
	// (both exec-time views), present only in the libc block.
	staged := map[string]string{
		"ARGO_DOMAIN":   "late-argo.trycloudflare.com",
		"TUNNEL_SECRET": "late-secret-token",
		"TUNNEL_ENABLE": "1",
		"PUBLIC_HOST":   "late-host.trycloudflare.com",
	}
	keys := make([]string, 0, len(staged)+1)
	for k := range staged {
		keys = append(keys, k)
	}
	// OFFLINE_MODE is staged empty on purpose: a present-but-empty libc
	// entry must not invent a value in the snapshot.
	keys = append(keys, "OFFLINE_MODE")

	// Remember the ambient values so the process is left as it was found.
	ambient := map[string]string{}
	ambientSet := map[string]bool{}
	for _, k := range keys {
		v, ok := os.LookupEnv(k)
		ambient[k] = v
		ambientSet[k] = ok
	}
	defer func() {
		for _, k := range keys {
			if ambientSet[k] {
				os.Setenv(k, ambient[k])
			} else {
				os.Unsetenv(k)
			}
		}
	}()

	for _, k := range keys {
		os.Unsetenv(k)
	}
	for k, v := range staged {
		setenvLibcOnly(k, v)
	}
	setenvLibcOnly("OFFLINE_MODE", "")

	app.mu.Lock()
	saved := app.envOverrides
	app.envOverrides = nil
	app.mu.Unlock()
	defer func() {
		app.mu.Lock()
		app.envOverrides = saved
		app.mu.Unlock()
	}()

	snapshotEnv()

	// The late values must be in the snapshot now.
	for k, want := range staged {
		app.mu.RLock()
		got, ok := app.envOverrides[k]
		app.mu.RUnlock()
		if !ok || got != want {
			t.Fatalf("snapshotEnv: envOverrides[%q] = %q (present=%v), want %q", k, got, ok, want)
		}
	}
	// An empty libc entry must not create a snapshot entry.
	app.mu.RLock()
	_, present := app.envOverrides["OFFLINE_MODE"]
	app.mu.RUnlock()
	if present {
		t.Fatalf("snapshotEnv: envOverrides has OFFLINE_MODE, want it absent (libc value was empty)")
	}

	// The scrub that runs right after the snapshot wipes the libc block
	// for the sensitive names. Simulate exactly that wipe for the two
	// sensitive keys under test, then the service must still resolve the
	// captured values from the snapshot -- that is the whole point of
	// capturing them before the scrub.
	setenvLibcOnly("ARGO_DOMAIN", "")
	setenvLibcOnly("TUNNEL_SECRET", "")
	if got := app.getEnv("ARGO_DOMAIN", ""); got != "late-argo.trycloudflare.com" {
		t.Fatalf("after libc wipe: getEnv(ARGO_DOMAIN) = %q, want %q", got, "late-argo.trycloudflare.com")
	}
	if got := app.getEnv("TUNNEL_SECRET", ""); got != "late-secret-token" {
		t.Fatalf("after libc wipe: getEnv(TUNNEL_SECRET) = %q, want %q", got, "late-secret-token")
	}
	// The alias chain still resolves through the captured value.
	if got := app.getEnv("PUBLIC_HOST", ""); got != "late-host.trycloudflare.com" {
		t.Fatalf("after libc wipe: getEnv(PUBLIC_HOST) = %q, want %q", got, "late-host.trycloudflare.com")
	}
	if got := app.getEnv("TUNNEL_ENABLE", ""); got != "1" {
		t.Fatalf("after libc wipe: getEnv(TUNNEL_ENABLE) = %q, want %q", got, "1")
	}
	// OFFLINE_MODE was never set to a usable value, so it stays unset.
	if got := app.getEnv("OFFLINE_MODE", ""); got != "" {
		t.Fatalf("after libc wipe: getEnv(OFFLINE_MODE) = %q, want empty", got)
	}
}

// The complement: a tunnel key absent from every source stays absent --
// the new libc pass must not invent values out of nothing.
func TestSnapshotEnvLeavesUnknownTunnelKeysAbsent(t *testing.T) {
	ambient := map[string]string{}
	ambientSet := map[string]bool{}
	for _, k := range snapshotLateKeys {
		v, ok := os.LookupEnv(k)
		ambient[k] = v
		ambientSet[k] = ok
	}
	defer func() {
		for _, k := range snapshotLateKeys {
			if ambientSet[k] {
				os.Setenv(k, ambient[k])
			} else {
				os.Unsetenv(k)
			}
		}
	}()
	for _, k := range snapshotLateKeys {
		os.Unsetenv(k)
	}
	app.mu.Lock()
	saved := app.envOverrides
	app.envOverrides = nil
	app.mu.Unlock()
	defer func() {
		app.mu.Lock()
		app.envOverrides = saved
		app.mu.Unlock()
	}()

	snapshotEnv()

	app.mu.RLock()
	defer app.mu.RUnlock()
	for _, k := range snapshotLateKeys {
		if v, ok := app.envOverrides[k]; ok {
			t.Fatalf("snapshotEnv: envOverrides[%q] = %q, want absent (key was set nowhere)", k, v)
		}
	}
}

// Z1 (2026-12-11): the same late-setenv hole as the tunnel keys, for the
// subscription path and the other scrubbed names. The launcher file sets
// API_PATH="zhkarc" via os.environ before dlopen; before the fix the
// snapshot never captured it, scrubEnv wiped the only copy, and
// initConfig fell back to the derived subscription path.
func TestSnapshotEnvCapturesLateApiPath(t *testing.T) {
	staged := map[string]string{
		"API_PATH":     "zhkarc",
		"SUB_PATH":     "sub-custom",
		"ACCESS_TOKEN": "late-sub-token",
		"NOTIFY_TOKEN": "late-notify-token",
		"UUID":         "late-uuid-value",
	}
	keys := make([]string, 0, len(staged)+1)
	for k := range staged {
		keys = append(keys, k)
	}
	// API_PATH_SEED is staged empty on purpose: a present-but-empty libc
	// entry must not invent a value in the snapshot.
	keys = append(keys, "API_PATH_SEED")

	ambient := map[string]string{}
	ambientSet := map[string]bool{}
	for _, k := range keys {
		v, ok := os.LookupEnv(k)
		ambient[k] = v
		ambientSet[k] = ok
	}
	defer func() {
		for _, k := range keys {
			if ambientSet[k] {
				os.Setenv(k, ambient[k])
			} else {
				os.Unsetenv(k)
			}
		}
	}()

	for _, k := range keys {
		os.Unsetenv(k)
	}
	for k, v := range staged {
		setenvLibcOnly(k, v)
	}
	setenvLibcOnly("API_PATH_SEED", "")

	app.mu.Lock()
	saved := app.envOverrides
	app.envOverrides = nil
	app.mu.Unlock()
	defer func() {
		app.mu.Lock()
		app.envOverrides = saved
		app.mu.Unlock()
	}()

	snapshotEnv()

	for k, want := range staged {
		app.mu.RLock()
		got, ok := app.envOverrides[k]
		app.mu.RUnlock()
		if !ok || got != want {
			t.Fatalf("snapshotEnv: envOverrides[%q] = %q (present=%v), want %q", k, got, ok, want)
		}
	}
	app.mu.RLock()
	_, present := app.envOverrides["API_PATH_SEED"]
	app.mu.RUnlock()
	if present {
		t.Fatalf("snapshotEnv: envOverrides has API_PATH_SEED, want it absent (libc value was empty)")
	}

	// The scrub that runs right after the snapshot wipes the libc block
	// for the sensitive names. Simulate exactly that wipe, then the
	// service must still resolve the captured values from the snapshot.
	for k := range staged {
		setenvLibcOnly(k, "")
	}
	if got := app.getEnv("API_PATH", ""); got != "zhkarc" {
		t.Fatalf("after libc wipe: getEnv(API_PATH) = %q, want %q", got, "zhkarc")
	}
	if got := app.getEnv("SUB_PATH", ""); got != "sub-custom" {
		t.Fatalf("after libc wipe: getEnv(SUB_PATH) = %q, want %q", got, "sub-custom")
	}
	if got := app.getEnv("ACCESS_TOKEN", ""); got != "late-sub-token" {
		t.Fatalf("after libc wipe: getEnv(ACCESS_TOKEN) = %q, want %q", got, "late-sub-token")
	}
	if got := app.getEnv("NOTIFY_TOKEN", ""); got != "late-notify-token" {
		t.Fatalf("after libc wipe: getEnv(NOTIFY_TOKEN) = %q, want %q", got, "late-notify-token")
	}
	if got := app.getEnv("UUID", ""); got != "late-uuid-value" {
		t.Fatalf("after libc wipe: getEnv(UUID) = %q, want %q", got, "late-uuid-value")
	}
}

// The drift guard for Z1: every name in sensitivePrefixes that can arrive
// late must be in snapshotLateKeys, or the scrub silently loses it again.
// STATE_SEAL_KEY is the one deliberate exception: fetchedSealKey reads
// os.Getenv directly, not getEnv, so a snapshot entry would never reach
// it (and the seal-key prototype is default-off).
func TestSnapshotLateKeysCoverSensitivePrefixes(t *testing.T) {
	late := make(map[string]bool, len(snapshotLateKeys))
	for _, k := range snapshotLateKeys {
		late[k] = true
	}
	for _, k := range sensitivePrefixes {
		if k == "STATE_SEAL_KEY" {
			continue
		}
		if !late[k] {
			t.Fatalf("sensitivePrefixes[%q] is not in snapshotLateKeys: a late-set value would be lost at the scrub", k)
		}
	}
	if !late["API_PATH"] || !late["SUB_PATH"] {
		t.Fatalf("snapshotLateKeys is missing API_PATH/SUB_PATH (Z1)")
	}
}

// G2 (2026-12-11): a libc value longer than the 8 KiB read buffer must not
// be mistaken for an erased (scrubbed) value. envFromLibcPresent reports
// the over-long case the same way as present-but-empty (the L15 contract:
// present but unusable, never truncated), and snapshotEnv's re-read loop
// used to blank the good value the snapshot already held on that verdict.
// The loop now asks envFromLibcTooLong first and keeps the remembered
// value when the live one simply does not fit the buffer.
func TestSnapshotEnvKeepsValueWhenLibcValueOverlong(t *testing.T) {
	const key = "TEST_OVERLONG_KEEP"
	const good = "good-value"

	ambient, ambientSet := os.LookupEnv(key)
	defer func() {
		if ambientSet {
			os.Setenv(key, ambient)
		} else {
			os.Unsetenv(key)
		}
	}()

	// The good value is in the Go view (os.Setenv updates both views);
	// then only the libc view is replaced with an over-long value.
	os.Setenv(key, good)
	setenvLibcOnly(key, strings.Repeat("x", 9000))

	app.mu.Lock()
	saved := app.envOverrides
	app.envOverrides = nil
	app.mu.Unlock()
	defer func() {
		app.mu.Lock()
		app.envOverrides = saved
		app.mu.Unlock()
	}()

	snapshotEnv()

	app.mu.RLock()
	got, ok := app.envOverrides[key]
	app.mu.RUnlock()
	if !ok || got != good {
		t.Fatalf("snapshotEnv: envOverrides[%q] = %q (present=%v), want %q (over-long libc value must not erase it)", key, got, ok, good)
	}
}
