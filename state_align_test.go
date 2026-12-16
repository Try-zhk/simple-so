package main

// Patrol-cats state alignment: store .db -> .json dual-read migration,
// engine cache .c3 -> driftline-cache.db, leaderboard file present from
// first load, and restart recovery across all three.

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreLegacyDBMigratesToJSON(t *testing.T) {
	dir := tempDirRetry(t)
	path := filepath.Join(dir, ".c4")
	identity := []byte("11111111-2222-3333-4444-555555555555\n")
	sealed, err := sealState(identity)
	if err != nil {
		t.Fatal(err)
	}
	doc := storeDoc{Version: 1, Entries: map[string]string{
		"arena-id": base64.StdEncoding.EncodeToString(sealed),
	}}
	body, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(dir, legacyStoreFileName), body, 0600); err != nil {
		t.Fatal(err)
	}
	// Read through the legacy name: identity intact.
	got, ok := readStateFile(path)
	if !ok || string(got) != string(identity) {
		t.Fatalf("legacy store read = %q, %v", got, ok)
	}
	// A write lands under the new name and removes the legacy file.
	if err := writeSealedState(path, identity); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, storeFileName)); err != nil {
		t.Fatalf("new store name missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, legacyStoreFileName)); !os.IsNotExist(err) {
		t.Fatalf("legacy store name still present")
	}
	// Restart recovery: a fresh read still returns the identity.
	got, ok = readStateFile(path)
	if !ok || string(got) != string(identity) {
		t.Fatalf("post-migration read = %q, %v", got, ok)
	}
}

func TestCacheLegacyNameMigrates(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{runtimeDir: dir}
	if err := os.WriteFile(filepath.Join(dir, ".c3"), []byte("cache-bytes"), 0660); err != nil {
		t.Fatal(err)
	}
	got := s.statePath("cache.db")
	if filepath.Base(got) != "driftline-cache.db" {
		t.Fatalf("cache path = %s", got)
	}
	raw, err := os.ReadFile(got)
	if err != nil || string(raw) != "cache-bytes" {
		t.Fatalf("migrated cache = %q, %v", raw, err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".c3")); !os.IsNotExist(err) {
		t.Fatalf("legacy cache name still present")
	}
}

func TestLeaderboardFileAppearsOnFirstLoad(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{runtimeDir: dir}
	st := s.driftState()
	if st.scoreCount() != 0 {
		t.Fatalf("fresh board not empty")
	}
	raw, err := os.ReadFile(filepath.Join(dir, driftlineStateFile))
	if err != nil {
		t.Fatalf("leaderboard file absent after first load: %v", err)
	}
	var stored struct {
		Scores []scoreEntry `json:"scores"`
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("leaderboard file not valid JSON: %v", err)
	}
	// Score persists and survives a restart (fresh state object).
	if _, persisted := st.addScore(dir, "pilot", 42); !persisted {
		t.Fatalf("score not persisted")
	}
	s2 := &runtimeState{runtimeDir: dir}
	if s2.driftState().scoreCount() != 1 {
		t.Fatalf("score lost across restart")
	}
}

// Regression (patrol-cats P1): identity fragments are normally
// absent once merged into the store, while a legacy .c3 cache may
// still be present. Asking for any other state file first must not
// claim the cache for it; the cache then migrates byte-identical.
func TestStatePathDoesNotClaimCacheForIdentity(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{runtimeDir: dir}
	cache := []byte("cache-bytes-unchanged")
	if err := os.WriteFile(filepath.Join(dir, ".c3"), cache, 0660); err != nil {
		t.Fatal(err)
	}
	for _, legacy := range []string{"machine.id", "tls.crt", "tls.key", "state.dat"} {
		_ = s.statePath(legacy)
	}
	raw, err := os.ReadFile(filepath.Join(dir, ".c3"))
	if err != nil || string(raw) != string(cache) {
		t.Fatalf("legacy cache claimed or altered: %q, %v", raw, err)
	}
	for _, fragment := range []string{".c4", ".c1", ".c2", ".c5"} {
		if _, err := os.Stat(filepath.Join(dir, fragment)); !os.IsNotExist(err) {
			t.Fatalf("fragment %s created from cache", fragment)
		}
	}
	got := s.statePath("cache.db")
	raw, err = os.ReadFile(got)
	if err != nil || string(raw) != string(cache) {
		t.Fatalf("migrated cache = %q, %v", raw, err)
	}
}

// Both cache names present: the readable cache wins untouched and
// the differing legacy cache is preserved under a readable legacy
// name, never deleted and never left hidden.
func TestCacheBothPresentPreservesLegacy(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{runtimeDir: dir}
	if err := os.WriteFile(filepath.Join(dir, "driftline-cache.db"), []byte("current"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".c3"), []byte("older-cache"), 0660); err != nil {
		t.Fatal(err)
	}
	got := s.statePath("cache.db")
	raw, err := os.ReadFile(got)
	if err != nil || string(raw) != "current" {
		t.Fatalf("current cache = %q, %v", raw, err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".c3")); !os.IsNotExist(err) {
		t.Fatalf("hidden legacy cache still present")
	}
	raw, err = os.ReadFile(filepath.Join(dir, "driftline-cache-legacy.db"))
	if err != nil || string(raw) != "older-cache" {
		t.Fatalf("preserved legacy cache = %q, %v", raw, err)
	}
}

// Both cache names present with identical bytes: the duplicate is
// removed, which loses nothing.
func TestCacheBothPresentIdenticalRemoved(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{runtimeDir: dir}
	for _, name := range []string{"driftline-cache.db", ".c3"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("same"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.statePath("cache.db")
	if _, err := os.Stat(filepath.Join(dir, ".c3")); !os.IsNotExist(err) {
		t.Fatalf("identical legacy cache still present")
	}
	if _, err := os.Stat(filepath.Join(dir, "driftline-cache-legacy.db")); !os.IsNotExist(err) {
		t.Fatalf("legacy backup created for identical cache")
	}
}

// The leaderboard is owner-only like its neighbouring state files:
// created 0600, and a group-writable board from an older install is
// tightened on load.
func TestLeaderboardFileMode0600(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{runtimeDir: dir}
	_ = s.driftState()
	info, err := os.Stat(filepath.Join(dir, driftlineStateFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("leaderboard mode = %o, want 600", info.Mode().Perm())
	}
	if err := os.Chmod(filepath.Join(dir, driftlineStateFile), 0660); err != nil {
		t.Fatal(err)
	}
	s2 := &runtimeState{runtimeDir: dir}
	_ = s2.driftState()
	info, err = os.Stat(filepath.Join(dir, driftlineStateFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("tightened leaderboard mode = %o, want 600", info.Mode().Perm())
	}
}
