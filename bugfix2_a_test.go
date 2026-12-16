package main

// Regression tests for the settings-persistence P0 (bug-hunt3):
// persist used to write the whole merged envOverrides view --
// environ snapshot included -- into driftline-settings.dat and its
// backup, so every panel secret was sealed into the settings file
// and deleting/rotating a panel variable resurrected the stale
// copy (an old ADMIN_PASSWORD even overrode a changed hash). Also
// covers the swallowed settings-load warnings (core.go collected
// them, then re-fed them to the collector instead of
// operatorWarnf).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func bugfix2SetEnv(t *testing.T, key, value string) {
	t.Helper()
	old, had := os.LookupEnv(key)
	if err := os.Setenv(key, value); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func bugfix2UnsetEnv(t *testing.T, key string) {
	t.Helper()
	old, had := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(key, old)
		}
	})
}

func bugfix2State(t *testing.T, overrides map[string]string) *runtimeState {
	t.Helper()
	if overrides == nil {
		overrides = make(map[string]string)
	}
	return &runtimeState{baseDir: tempDirRetry(t), envOverrides: overrides}
}

func bugfix2SettingsPlain(t *testing.T, s *runtimeState, suffix string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(s.baseDir, "driftline-settings.dat"+suffix))
	if err != nil {
		t.Fatal(err)
	}
	plain, ok := unsealEnv(raw)
	if !ok {
		t.Fatalf("settings file %q does not unseal", suffix)
	}
	return string(plain)
}

func bugfix2WriteSettings(t *testing.T, s *runtimeState, plain string, backup bool) {
	t.Helper()
	sealed, err := sealEnv([]byte(plain))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.baseDir, "driftline-settings.dat")
	if err := os.WriteFile(path, sealed, 0600); err != nil {
		t.Fatal(err)
	}
	if backup {
		backupStateFile(path)
	}
}

// The environ snapshot living in envOverrides must never reach the
// settings file or its backup; only the caller's update is
// written, and the live snapshot stays in memory.
func TestBugfix2PersistExcludesEnvironSnapshot(t *testing.T) {
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "panel-notify-token")
	bugfix2SetEnv(t, "ADMIN_PASSWORD", "panel-admin-password")
	bugfix2SetEnv(t, "TUNNEL_SECRET", "panel-tunnel-token")
	s := bugfix2State(t, map[string]string{
		"NOTIFY_TOKEN":   "panel-notify-token",
		"ADMIN_PASSWORD": "panel-admin-password",
		"TUNNEL_SECRET":  "panel-tunnel-token",
		"PATH":           "/usr/local/bin:/usr/bin",
		"HOME":           "/home/panel",
		"CUSTOM_PANEL":   "panel-only-value",
		"NOTIFY_NAME":    "from-panel",
	})
	// CUSTOM_PANEL/NOTIFY_NAME arrived via a libc setenv the Go
	// environ copy never saw: the snapshot registry is what marks
	// them environ-sourced.
	noteEnvironSnapshotKeys(s, map[string]bool{"CUSTOM_PANEL": true, "NOTIFY_NAME": true})
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "lively"}); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", ".bak"} {
		plain := bugfix2SettingsPlain(t, s, suffix)
		if plain != "SIM_LEVEL=lively\n" {
			t.Fatalf("settings%s = %q, want only the update", suffix, plain)
		}
	}
	// Live values are untouched: the snapshot is still the config
	// source for this process, it just never reaches disk.
	if s.envOverrides["NOTIFY_TOKEN"] != "panel-notify-token" ||
		s.envOverrides["ADMIN_PASSWORD"] != "panel-admin-password" {
		t.Fatalf("live snapshot was purged: %v", s.envOverrides)
	}
	if s.envOverrides["SIM_LEVEL"] != "lively" {
		t.Fatalf("update not committed to memory: %v", s.envOverrides)
	}
}

// A settings file already contaminated by the old whole-view
// persist is cleaned on the next save: environ copies, the old
// ADMIN_PASSWORD, process entries, runtime signals, legacy keys
// and the temporary tunnel hostname leave both generations, while
// genuine settings entries survive.
func TestBugfix2PersistCleansContaminatedSettings(t *testing.T) {
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "panel-notify-token")
	bugfix2SetEnv(t, "TUNNEL_SECRET", "panel-tunnel-token")
	bugfix2UnsetEnv(t, "ADMIN_PASSWORD")
	s := bugfix2State(t, map[string]string{
		"ADMIN_PASSWORD": "old-settings-password",
		"DIRECT_MODE":    "relay",
	})
	bugfix2WriteSettings(t, s, strings.Join([]string{
		"ADMIN_PASSWORD=old-settings-password",
		"NOTIFY_TOKEN=panel-notify-token",
		"TUNNEL_SECRET=panel-tunnel-token",
		"PATH=/usr/local/bin:/usr/bin",
		"LINK_FAIL=stopped",
		"DIRECT_MODE=relay",
		"PUBLIC_HOST=abc.trycloudflare.com",
		"KSRT_STEALTH=0",
		"GOOD_KEY=keep-me",
		"NOTIFY_NAME=keep-name",
		"",
	}, "\n"), true)
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", ".bak"} {
		plain := bugfix2SettingsPlain(t, s, suffix)
		for _, banned := range []string{
			"ADMIN_PASSWORD", "NOTIFY_TOKEN", "TUNNEL_SECRET", "PATH=",
			"LINK_FAIL", "DIRECT_MODE", "trycloudflare", "KSRT_",
			"old-settings-password", "panel-notify-token", "panel-tunnel-token",
		} {
			if strings.Contains(plain, banned) {
				t.Fatalf("settings%s still contains %q:\n%s", suffix, banned, plain)
			}
		}
		for _, want := range []string{"GOOD_KEY=keep-me", "NOTIFY_NAME=keep-name", "SIM_LEVEL=quiet"} {
			if !strings.Contains(plain, want) {
				t.Fatalf("settings%s lost %q:\n%s", suffix, want, plain)
			}
		}
	}
	// The settings-sourced old password and the legacy key also
	// leave the live view, so a changed hash is not overridden in
	// this process either.
	if _, ok := s.envOverrides["ADMIN_PASSWORD"]; ok {
		t.Fatal("settings-sourced ADMIN_PASSWORD survived in memory")
	}
	if _, ok := s.envOverrides["DIRECT_MODE"]; ok {
		t.Fatal("legacy key survived in memory")
	}
}

// Console-owned relay values and honeypot-rotated credentials are
// settings by design: they survive a save even when the panel
// environment carries the same names.
func TestBugfix2PersistKeepsConsoleOwnedAndRotated(t *testing.T) {
	bugfix2SetEnv(t, "TUNNEL_SECRET", "panel-tunnel-token")
	bugfix2SetEnv(t, "ACCESS_TOKEN", "panel-access-token")
	s := bugfix2State(t, nil)
	bugfix2WriteSettings(t, s, strings.Join([]string{
		"RELAY_CONSOLE=1",
		"TUNNEL_ENABLE=1",
		"TUNNEL_SECRET=console-tunnel-token",
		"PUBLIC_HOST=relay.example.com",
		"ACCESS_TOKEN_ROTATED=1",
		"ACCESS_TOKEN=rotated-access-token",
		"HONEYPOT_TOKEN=rotated-honeypot-token",
		"ADMIN_PASSWORD_HASH=scrypt$c2FsdA==$aGFzaA==",
		"",
	}, "\n"), false)
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "normal"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, want := range []string{
		"RELAY_CONSOLE=1", "TUNNEL_SECRET=console-tunnel-token",
		"PUBLIC_HOST=relay.example.com", "ACCESS_TOKEN_ROTATED=1",
		"ACCESS_TOKEN=rotated-access-token",
		"HONEYPOT_TOKEN=rotated-honeypot-token",
		"ADMIN_PASSWORD_HASH=scrypt$c2FsdA==$aGFzaA==",
		"SIM_LEVEL=normal",
	} {
		if !strings.Contains(plain, want) {
			t.Fatalf("settings lost %q:\n%s", want, plain)
		}
	}
	if strings.Contains(plain, "panel-tunnel-token") || strings.Contains(plain, "panel-access-token") {
		t.Fatalf("panel values leaked into settings:\n%s", plain)
	}
}

// Sequential saves preserve the on-disk settings layer, deletions
// delete, relay tombstones persist as explicit empty lines, and
// the backup is the same filtered generation as the main file.
func TestBugfix2PersistPreservesLayerAndTombstones(t *testing.T) {
	s := bugfix2State(t, nil)
	if err := s.persistAdminSettings(map[string]string{
		"NOTIFY_NAME": "first", "NODE_PREFIX": "np",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "lively"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, want := range []string{"NOTIFY_NAME=first", "NODE_PREFIX=np", "SIM_LEVEL=lively"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("second save lost %q:\n%s", want, plain)
		}
	}
	if err := s.persistAdminSettings(map[string]string{
		"NOTIFY_NAME": "", "RELAY_CONSOLE": "1",
		"TUNNEL_SECRET": "", "PUBLIC_HOST": "", "TUNNEL_MODE": "",
	}); err != nil {
		t.Fatal(err)
	}
	plain = bugfix2SettingsPlain(t, s, "")
	if strings.Contains(plain, "NOTIFY_NAME") {
		t.Fatalf("deleted key survived:\n%s", plain)
	}
	for _, want := range []string{"TUNNEL_SECRET=\n", "PUBLIC_HOST=\n", "TUNNEL_MODE=\n", "RELAY_CONSOLE=1"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("tombstone %q missing:\n%s", want, plain)
		}
	}
	if bak := bugfix2SettingsPlain(t, s, ".bak"); bak != plain {
		t.Fatalf("backup generation differs:\nmain:\n%s\nbak:\n%s", plain, bak)
	}
	// The tombstones survive the next unrelated save too.
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "quiet"}); err != nil {
		t.Fatal(err)
	}
	plain = bugfix2SettingsPlain(t, s, "")
	if !strings.Contains(plain, "TUNNEL_SECRET=\n") || !strings.Contains(plain, "SIM_LEVEL=quiet") {
		t.Fatalf("tombstone lost on later save:\n%s", plain)
	}
}

// Newline/key injection and non-settings keys are rejected whole:
// no file is written and memory is not committed.
func TestBugfix2PersistRejectsInjection(t *testing.T) {
	s := bugfix2State(t, nil)
	if err := s.persistAdminSettings(map[string]string{"NOTIFY_NAME": "before"}); err != nil {
		t.Fatal(err)
	}
	before := bugfix2SettingsPlain(t, s, "")
	bad := []map[string]string{
		{"NOTIFY_NAME": "x\nADMIN_PASSWORD=pwned"},
		{"NOTIFY_NAME": "x\rADMIN_PASSWORD=pwned"},
		{"NOTIFY_NAME": "x\x00y"},
		{"EVIL\nADMIN_PASSWORD": "pwned"},
		{"ADMIN_PASSWORD": "pwned"},
		{"PATH": "/tmp/evil"},
		{"DIRECT_MODE": "relay"},
		{"NOTIFY_NAME": "\"quoted\""},
		{"NOTIFY_NAME": " padded "},
	}
	for _, updates := range bad {
		if err := s.persistAdminSettings(updates); err == nil {
			t.Fatalf("persist accepted %q", updates)
		}
	}
	if plain := bugfix2SettingsPlain(t, s, ""); plain != before {
		t.Fatalf("rejected saves changed the file:\n%s", plain)
	}
	if s.envOverrides["NOTIFY_NAME"] != "before" {
		t.Fatalf("rejected saves changed memory: %v", s.envOverrides)
	}
	if _, ok := s.envOverrides["ADMIN_PASSWORD"]; ok {
		t.Fatal("injected ADMIN_PASSWORD reached memory")
	}
}

// End to end: a panel variable present at save time is not sealed,
// so after the operator deletes it and restarts, the old value
// does not resurrect from settings.
func TestBugfix2DeletedPanelVarDoesNotResurrect(t *testing.T) {
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "panel-notify-token")
	s := bugfix2State(t, map[string]string{"NOTIFY_TOKEN": "panel-notify-token"})
	if err := s.persistAdminSettings(map[string]string{"SIM_LEVEL": "normal"}); err != nil {
		t.Fatal(err)
	}
	// Restart with the panel variable deleted.
	if err := os.Unsetenv("NOTIFY_TOKEN"); err != nil {
		t.Fatal(err)
	}
	fresh := &runtimeState{baseDir: s.baseDir, envOverrides: make(map[string]string)}
	fresh.loadProfileAndEnvFile("")
	if got := fresh.getEnv("NOTIFY_TOKEN", ""); got != "" {
		t.Fatalf("deleted panel variable resurrected from settings: %q", got)
	}
	if got := fresh.getEnv("SIM_LEVEL", ""); got != "normal" {
		t.Fatalf("saved setting lost across restart: %q", got)
	}
}

// Settings-load warnings must reach the operator log: a damaged
// file restored from backup, and a damaged file with no backup,
// both say so instead of silently resetting.
func TestBugfix2SettingsWarningReachesOperatorLog(t *testing.T) {
	assertWarned := func(t *testing.T, before []string, want string) {
		t.Helper()
		after := consoleLogSnapshot()
		if len(after) <= len(before) {
			t.Fatalf("no operator warning logged, want %q", want)
		}
		joined := strings.Join(after[len(before):], "\n")
		if !strings.Contains(joined, want) {
			t.Fatalf("operator log %q does not contain %q", joined, want)
		}
	}

	// Damaged main, usable backup: restored, and says so.
	s := bugfix2State(t, nil)
	bugfix2WriteSettings(t, s, "NOTIFY_NAME=still-here\n", true)
	path := filepath.Join(s.baseDir, "driftline-settings.dat")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)/2] ^= 0xff
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	before := consoleLogSnapshot()
	s.loadProfileAndEnvFile("")
	assertWarned(t, before, "restored from backup")
	if s.envOverrides["NOTIFY_NAME"] != "still-here" {
		t.Fatalf("backup settings not loaded: %v", s.envOverrides)
	}

	// Damaged main, no backup: quarantined, defaults, and says so.
	s2 := bugfix2State(t, nil)
	bugfix2WriteSettings(t, s2, "NOTIFY_NAME=gone\n", false)
	path2 := filepath.Join(s2.baseDir, "driftline-settings.dat")
	raw2, err := os.ReadFile(path2)
	if err != nil {
		t.Fatal(err)
	}
	raw2[len(raw2)/2] ^= 0xff
	if err := os.WriteFile(path2, raw2, 0600); err != nil {
		t.Fatal(err)
	}
	before = consoleLogSnapshot()
	s2.loadProfileAndEnvFile("")
	assertWarned(t, before, "damaged or empty")
}

// When the disk layer is lost mid-run, the bounded settings-owned
// entries (password hash, console-owned relay) heal from memory on
// the next save, while environ secrets in the same merged view do
// not.
func TestBugfix2PersistHealsOwnedEntriesWhenDiskLost(t *testing.T) {
	bugfix2SetEnv(t, "NOTIFY_TOKEN", "panel-notify-token")
	s := bugfix2State(t, map[string]string{
		"ADMIN_PASSWORD_HASH": "scrypt$c2FsdA==$aGFzaA==",
		"RELAY_CONSOLE":       "1",
		"TUNNEL_ENABLE":       "1",
		"TUNNEL_SECRET":       "console-tunnel-token",
		"PUBLIC_HOST":         "relay.example.com",
		"NOTIFY_TOKEN":        "panel-notify-token",
		"SIM_LEVEL":           "lively",
	})
	if err := s.persistAdminSettings(map[string]string{"NODE_PREFIX": "np"}); err != nil {
		t.Fatal(err)
	}
	plain := bugfix2SettingsPlain(t, s, "")
	for _, want := range []string{
		"ADMIN_PASSWORD_HASH=scrypt$", "RELAY_CONSOLE=1",
		"TUNNEL_SECRET=console-tunnel-token", "PUBLIC_HOST=relay.example.com",
		"NODE_PREFIX=np",
	} {
		if !strings.Contains(plain, want) {
			t.Fatalf("healed settings lost %q:\n%s", want, plain)
		}
	}
	if strings.Contains(plain, "NOTIFY_TOKEN") || strings.Contains(plain, "panel-notify-token") {
		t.Fatalf("environ secret healed into settings:\n%s", plain)
	}
}
