package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Apocalypse-mouse batch 1 (R007): a truncated store must restore
// from the .bak written by the last save, identity intact, instead
// of silently regenerating.
func TestStoreTruncatedRestoresFromBackup(t *testing.T) {
	dir := tempDirRetry(t)
	idPath := filepath.Join(dir, ".c4")
	identity := []byte("11111111-2222-3333-4444-555555555555\n")
	if err := writeSealedState(idPath, identity); err != nil {
		t.Fatal(err)
	}
	if err := writeSealedState(filepath.Join(dir, ".c5"),
		[]byte("state-material")); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(dir, storeFileName)
	if _, err := os.Stat(store + ".bak"); err != nil {
		t.Fatalf("backup not written on save: %v", err)
	}
	raw, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store, raw[:len(raw)/2], 0600); err != nil {
		t.Fatal(err)
	}
	got, ok := readStateFile(idPath)
	if !ok || !bytes.Equal(got, identity) {
		t.Fatalf("identity after truncation = %q ok=%v, want restored", got, ok)
	}
	// Main file itself is repaired, so a second restart is stable.
	restored, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseStore(restored); !ok {
		t.Fatalf("main store not repaired from backup")
	}
}

// R007 double damage: main and backup both torn -> damaged bytes
// are quarantined (never silently overwritten) and the store reads
// as empty so regeneration is explicit, not hidden.
func TestStoreDoubleDamageQuarantines(t *testing.T) {
	dir := tempDirRetry(t)
	idPath := filepath.Join(dir, ".c4")
	if err := writeSealedState(idPath, []byte("identity\n")); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(dir, storeFileName)
	for _, name := range []string{store, store + ".bak"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, raw[:len(raw)/2], 0600); err != nil {
			t.Fatal(err)
		}
	}
	doc := loadStore(dir)
	if len(doc.Entries) != 0 {
		t.Fatalf("double-damaged store returned entries: %v", doc.Entries)
	}
	aside, err := filepath.Glob(store + ".bad-*")
	if err != nil || len(aside) != 1 {
		t.Fatalf("quarantine files = %v err=%v, want exactly one", aside, err)
	}
	if _, err := os.Stat(store); !os.IsNotExist(err) {
		t.Fatalf("damaged main still in place")
	}
	// A subsequent save must not resurrect or clobber the quarantine.
	if err := writeSealedState(idPath, []byte("new-identity\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(aside[0]); err != nil {
		t.Fatalf("quarantine lost after save: %v", err)
	}
}

// R008: a bit-flipped sealed settings file restores from backup;
// the marker setting survives and the file is not rewritten larger
// with garbage.
func TestSettingsBitflipRestoresFromBackup(t *testing.T) {
	base := tempDirRetry(t)
	plain := []byte("NOTIFY_NAME=marker-keep\n")
	sealed, err := sealEnv(plain)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, "driftline-settings.dat")
	if err := os.WriteFile(path, sealed, 0600); err != nil {
		t.Fatal(err)
	}
	backupStateFile(path)
	damaged := append([]byte(nil), sealed...)
	damaged[len(damaged)/2] ^= 0xff
	if err := os.WriteFile(path, damaged, 0600); err != nil {
		t.Fatal(err)
	}
	s := &runtimeState{envOverrides: map[string]string{}}
	s.baseDir = base
	s.loadProfileAndEnvFile("")
	if got := s.envOverrides["NOTIFY_NAME"]; got != "marker-keep" {
		t.Fatalf("NOTIFY_NAME = %q, want restored marker", got)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := unsealEnv(raw); !ok || !bytes.Equal(got, plain) {
		t.Fatalf("settings file not repaired: ok=%v got=%q", ok, got)
	}
}

// R008 without a backup: quarantine + defaults, never rewrite the
// damaged bytes into a fresh seal.
func TestSettingsDamagedNoBackupQuarantines(t *testing.T) {
	base := tempDirRetry(t)
	sealed, err := sealEnv([]byte("NOTIFY_NAME=marker\n"))
	if err != nil {
		t.Fatal(err)
	}
	sealed[len(sealed)/2] ^= 0xff
	path := filepath.Join(base, "driftline-settings.dat")
	if err := os.WriteFile(path, sealed, 0600); err != nil {
		t.Fatal(err)
	}
	s := &runtimeState{envOverrides: map[string]string{}}
	s.baseDir = base
	s.loadProfileAndEnvFile("")
	if _, ok := s.envOverrides["NOTIFY_NAME"]; ok {
		t.Fatalf("damaged settings leaked a value")
	}
	aside, err := filepath.Glob(path + ".bad-*")
	if err != nil || len(aside) != 1 {
		t.Fatalf("quarantine files = %v err=%v, want exactly one", aside, err)
	}
	kept, err := os.ReadFile(aside[0])
	if err != nil || !bytes.Equal(kept, sealed) {
		t.Fatalf("quarantined bytes changed: err=%v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("damaged settings still in place / rewritten")
	}
}

// Plaintext upload (including a Chinese value) still seals and
// loads: the damage discriminator must not eat the designed path.
func TestSettingsPlaintextUploadStillSeals(t *testing.T) {
	base := tempDirRetry(t)
	path := filepath.Join(base, "driftline-settings.dat")
	if err := os.WriteFile(path,
		[]byte("NOTIFY_NAME=小影一号\nGOOD=keep\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s := &runtimeState{envOverrides: map[string]string{}}
	s.baseDir = base
	s.loadProfileAndEnvFile("")
	if got := s.envOverrides["NOTIFY_NAME"]; got != "小影一号" {
		t.Fatalf("NOTIFY_NAME = %q, want plaintext value", got)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := unsealEnv(raw); !ok {
		t.Fatalf("plaintext settings not sealed after load")
	}
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Fatalf("settings backup not written: %v", err)
	}
}

// Audit 1.1: a bit flip inside a base64 store entry leaves valid
// JSON holding an unopenable identity. It must be treated as
// damage and restored from backup, not read as healthy until the
// next save overwrites both copies.
func TestStoreEntryBitflipRestoresFromBackup(t *testing.T) {
	dir := tempDirRetry(t)
	idPath := filepath.Join(dir, ".c4")
	identity := []byte("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n")
	if err := writeSealedState(idPath, identity); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(dir, storeFileName)
	raw, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	damaged := flipStoreEntryChar(t, raw)
	if _, ok := parseStore(damaged); ok {
		t.Fatalf("entry-damaged store still parses as healthy")
	}
	if err := os.WriteFile(store, damaged, 0600); err != nil {
		t.Fatal(err)
	}
	got, ok := readStateFile(idPath)
	if !ok || !bytes.Equal(got, identity) {
		t.Fatalf("identity after entry flip = %q ok=%v, want restored", got, ok)
	}
	restored, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseStore(restored); !ok {
		t.Fatalf("main store not repaired from backup")
	}
	// The backup itself must survive untouched for the next round.
	bak, err := os.ReadFile(store + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseStore(bak); !ok {
		t.Fatalf("backup damaged by restore")
	}
}

// Audit 1.1, double entry damage: main and backup both hold
// JSON-valid garbage entries -> quarantine, empty doc, and no
// "identity preserved" path taken.
func TestStoreEntryDamageBothCopiesQuarantines(t *testing.T) {
	dir := tempDirRetry(t)
	idPath := filepath.Join(dir, ".c4")
	if err := writeSealedState(idPath, []byte("identity\n")); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(dir, storeFileName)
	for _, name := range []string{store, store + ".bak"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, flipStoreEntryChar(t, raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	doc := loadStore(dir)
	if len(doc.Entries) != 0 {
		t.Fatalf("entry-damaged store returned entries: %v", doc.Entries)
	}
	aside, err := filepath.Glob(store + ".bad-*")
	if err != nil || len(aside) != 1 {
		t.Fatalf("quarantine files = %v err=%v, want exactly one", aside, err)
	}
}

func flipStoreEntryChar(t *testing.T, raw []byte) []byte {
	t.Helper()
	out := append([]byte(nil), raw...)
	marker := []byte(`"arena-id":"`)
	at := bytes.Index(out, marker)
	if at < 0 {
		t.Fatalf("store has no arena-id entry: %s", raw)
	}
	pos := at + len(marker) + 8
	if out[pos] == 'A' {
		out[pos] = 'B'
	} else {
		out[pos] = 'A'
	}
	return out
}

// Audit 2.1: settings truncated to zero (or comment-only) must
// restore from backup, never seal the empty file over the backup.
func TestSettingsEmptyRestoresFromBackup(t *testing.T) {
	for _, empty := range [][]byte{{}, []byte("# only a comment\n\n")} {
		base := tempDirRetry(t)
		plain := []byte("NOTIFY_NAME=marker-keep\n")
		sealed, err := sealEnv(plain)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(base, "driftline-settings.dat")
		if err := os.WriteFile(path, sealed, 0600); err != nil {
			t.Fatal(err)
		}
		backupStateFile(path)
		bakBefore, err := os.ReadFile(path + ".bak")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, empty, 0600); err != nil {
			t.Fatal(err)
		}
		s := &runtimeState{envOverrides: map[string]string{}}
		s.baseDir = base
		s.loadProfileAndEnvFile("")
		if got := s.envOverrides["NOTIFY_NAME"]; got != "marker-keep" {
			t.Fatalf("empty=%q NOTIFY_NAME = %q, want restored marker", empty, got)
		}
		bakAfter, err := os.ReadFile(path + ".bak")
		if err != nil || !bytes.Equal(bakAfter, bakBefore) {
			t.Fatalf("empty=%q backup polluted: err=%v", empty, err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := unsealEnv(raw); !ok || !bytes.Equal(got, plain) {
			t.Fatalf("empty=%q settings not repaired: ok=%v got=%q", empty, ok, got)
		}
	}
}

// Audit 2.1 without a backup: an empty settings file is
// quarantined and defaults used, not sealed as "clear everything".
func TestSettingsEmptyNoBackupQuarantines(t *testing.T) {
	base := tempDirRetry(t)
	path := filepath.Join(base, "driftline-settings.dat")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	s := &runtimeState{envOverrides: map[string]string{}}
	s.baseDir = base
	s.loadProfileAndEnvFile("")
	aside, err := filepath.Glob(path + ".bad-*")
	if err != nil || len(aside) != 1 {
		t.Fatalf("quarantine files = %v err=%v, want exactly one", aside, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("empty settings rewritten instead of quarantined")
	}
}

// Cheap item: main file deleted but backup survives -> restore
// from backup (store and settings), identity/settings preserved.
func TestMainMissingRestoresFromBackup(t *testing.T) {
	dir := tempDirRetry(t)
	idPath := filepath.Join(dir, ".c4")
	identity := []byte("identity-survives-deletion\n")
	if err := writeSealedState(idPath, identity); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, storeFileName)); err != nil {
		t.Fatal(err)
	}
	got, ok := readStateFile(idPath)
	if !ok || !bytes.Equal(got, identity) {
		t.Fatalf("identity after main deletion = %q ok=%v", got, ok)
	}

	base := tempDirRetry(t)
	sealed, err := sealEnv([]byte("NOTIFY_NAME=still-here\n"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, "driftline-settings.dat")
	if err := os.WriteFile(path, sealed, 0600); err != nil {
		t.Fatal(err)
	}
	backupStateFile(path)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	s := &runtimeState{envOverrides: map[string]string{}}
	s.baseDir = base
	s.loadProfileAndEnvFile("")
	if got := s.envOverrides["NOTIFY_NAME"]; got != "still-here" {
		t.Fatalf("NOTIFY_NAME after main deletion = %q", got)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("settings main not restored: %v", err)
	}
}

// Audit 5.1: every About copy must claim the backup files, the
// resource list and the .bad-<time> quarantine files, so the disk
// listing never contradicts the page. Launcher copies are files,
// checked by reading them.
func TestAboutCopiesClaimStateFiles(t *testing.T) {
	copies := map[string]string{
		"engine":         driftlineAboutPage,
		"retired python": retiredPythonTemplate,
		"retired node":   retiredJSTemplate,
	}
	for _, name := range []string{
		"launcher/python/thin/app.py",
		"launcher/python/offline/app.py",
		"launcher/node/thin/index.js",
		"launcher/node/offline/index.js",
	} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		copies[name] = string(raw)
	}
	for name, body := range copies {
		for _, want := range []string{
			"driftline-store.json.bak",
			"driftline-settings.dat.bak",
			".bad-<time>",
		} {
			if !bytes.Contains([]byte(body), []byte(want)) {
				t.Errorf("%s About does not claim %s", name, want)
			}
		}
	}
	// The resource list exists wherever the engine downloads or
	// the classic form runs; offline launchers never create it.
	for _, name := range []string{
		"engine", "retired python", "retired node",
		"launcher/python/thin/app.py", "launcher/node/thin/index.js",
	} {
		if !bytes.Contains([]byte(copies[name]),
			[]byte("driftline-assets.json")) {
			t.Errorf("%s About does not claim driftline-assets.json", name)
		}
	}
	// Retired state-file counting must include the same files.
	for name, body := range map[string]string{
		"retired python": retiredPythonTemplate,
		"retired node":   retiredJSTemplate,
	} {
		for _, want := range []string{
			"driftline-store.json.bak",
			"driftline-settings.dat.bak",
			"driftline-assets.json",
		} {
			// Once in About, once in STATE_FILES.
			if bytes.Count([]byte(body), []byte(want)) < 2 {
				t.Errorf("%s mentions %s <2 times (About+STATE_FILES)", name, want)
			}
		}
	}
}

// A damaged store with no usable copy must not resurrect a stale
// fragment beside it: the store superseded that fragment, so the
// read is damage (regenerate), never the old identity. The fragment
// is quarantined, and a second read stays damaged instead of
// migrating the fragment in. Both shapes: main+backup entry damage,
// and main deleted with a damaged backup.
func TestStoreDamageDoesNotResurrectStaleFragment(t *testing.T) {
	seed := func(t *testing.T) (dir, idPath, store string) {
		t.Helper()
		dir = tempDirRetry(t)
		idPath = filepath.Join(dir, ".c4")
		if err := writeSealedState(idPath, []byte("current-identity\n")); err != nil {
			t.Fatal(err)
		}
		store = filepath.Join(dir, storeFileName)
		// Stale pre-store fragment beside the store.
		if err := os.WriteFile(idPath, []byte("stale-identity\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return dir, idPath, store
	}
	flip := func(t *testing.T, name string) {
		t.Helper()
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, flipStoreEntryChar(t, raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, store string)
	}{
		{"main and backup damaged", func(t *testing.T, store string) {
			flip(t, store)
			flip(t, store+".bak")
		}},
		{"main missing, backup damaged", func(t *testing.T, store string) {
			flip(t, store+".bak")
			if err := os.Remove(store); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, idPath, store := seed(t)
			tc.damage(t, store)
			if got, ok := readStateFile(idPath); ok {
				t.Fatalf("damaged store resurrected stale fragment: %q", got)
			}
			if _, err := os.Stat(idPath); !os.IsNotExist(err) {
				t.Fatalf("stale fragment still in place (err=%v)", err)
			}
			if aside, _ := filepath.Glob(idPath + ".bad-*"); len(aside) != 1 {
				t.Fatalf("fragment quarantine = %v, want exactly one", aside)
			}
			if got, ok := readStateFile(idPath); ok {
				t.Fatalf("second read resurrected stale fragment: %q", got)
			}
		})
	}
}
