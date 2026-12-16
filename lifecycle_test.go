// Lifecycle matrix: repeated restarts, state-file deletion and corruption,
// and the upgrade path from pre-seal plaintext state. Fake data only.
// These are the cases a single boot can never show: identity is a property
// of the state directory across boots, not of one boot.
package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lifecycleBoot boots env-free (no UUID in the environment) against base, so
// the identity is the IP-derived one. Each call is one "restart".
func lifecycleBoot(t *testing.T, base string) *runtimeState {
	t.Helper()
	for k, v := range map[string]string{
		"SERVER_IP":   simIP,
		"SERVER_PORT": "10385",
		"EXPORT_FILE": "0",
	} {
		t.Setenv(k, v)
	}
	// Make sure no UUID leaks in from an earlier test in this process.
	t.Setenv("UUID", "")
	t.Setenv("PASSWORD", "")
	s := &runtimeState{envOverrides: make(map[string]string)}
	s.baseDir = base
	if err := s.initConfig(); err != nil {
		t.Fatalf("initConfig: %v", err)
	}
	if err := s.ensureKeysAndCerts(); err != nil {
		t.Fatalf("ensureKeysAndCerts: %v", err)
	}
	s.serverIP = simIP
	return s
}

type identity struct {
	uuid, pbk, sid, spx, pin string
	nodes                    []string
}

func snapshot(t *testing.T, s *runtimeState) identity {
	t.Helper()
	return identity{
		uuid: s.uuid, pbk: s.publicKey, sid: s.shortID, spx: s.spx, pin: s.certPin,
		nodes: simDecode(t, s),
	}
}

// sameIdentity compares two snapshots field by field (identity holds a
// slice, so == does not compile).
func sameIdentity(a, b identity) bool {
	if a.uuid != b.uuid || a.pbk != b.pbk || a.sid != b.sid || a.spx != b.spx || a.pin != b.pin {
		return false
	}
	if len(a.nodes) != len(b.nodes) {
		return false
	}
	for i := range a.nodes {
		if a.nodes[i] != b.nodes[i] {
			return false
		}
	}
	return true
}

func stateFile(t *testing.T, base, name string) string {
	t.Helper()
	return filepath.Join(base, ".local", "state", name)
}

// Three restarts against the same state dir must not move anything.
func TestRestartPreservesIdentity(t *testing.T) {
	base := tempDirRetry(t)
	first := snapshot(t, lifecycleBoot(t, base))
	for i := 0; i < 3; i++ {
		got := snapshot(t, lifecycleBoot(t, base))
		if !sameIdentity(got, first) {
			t.Fatalf("restart %d changed the identity:\n%+v\n%+v", i+1, first, got)
		}
	}
}

// Deleting one state file at a time: what survives, what rotates.
func TestStateDeletionMatrix(t *testing.T) {
	base := tempDirRetry(t)
	orig := snapshot(t, lifecycleBoot(t, base))

	// .c5 (state.dat) holds the keypair: deleting it mints a new pbk, and
	// the VLESS node (which carries the pbk) changes with it. The UUID is
	// in .c4, so it survives; sid/spx are derived from the private key,
	// so they rotate with the keypair; the HY2 node (uuid + pin) is
	// byte-identical.
	removeStoreEntries(t, base, ".c5")
	afterC5 := snapshot(t, lifecycleBoot(t, base))
	if afterC5.uuid != orig.uuid {
		t.Fatalf(".c5 delete changed the uuid")
	}
	if afterC5.pbk == orig.pbk {
		t.Fatalf(".c5 delete kept the old keypair")
	}
	if afterC5.sid == orig.sid || afterC5.spx == orig.spx {
		t.Fatalf(".c5 delete kept sid/spx (they derive from the keypair now)")
	}
	if afterC5.nodes[1] != orig.nodes[1] {
		t.Fatalf(".c5 delete changed the HY2 node")
	}
	if afterC5.nodes[0] == orig.nodes[0] {
		t.Fatalf(".c5 delete kept the VLESS node (pbk should differ)")
	}

	// .c4 (machine.id) holds the UUID: deleting it mints a NEW
	// random identity (fix6, hunt7 P1-13 -- no IP derivation to
	// fall back to), while keypair/cert in other entries survive.
	removeStoreEntries(t, base, ".c4")
	afterC4 := snapshot(t, lifecycleBoot(t, base))
	if afterC4.uuid == afterC5.uuid || !isValidUUIDv4(afterC4.uuid) {
		t.Fatalf(".c4 delete kept/invalid uuid: %q -> %q", afterC5.uuid, afterC4.uuid)
	}
	if afterC4.pbk != afterC5.pbk || afterC4.pin != afterC5.pin {
		t.Fatalf(".c4 delete changed keypair/cert:\n%+v\n%+v", afterC5, afterC4)
	}

	// Wiping the whole state dir: new random UUID, new keypair,
	// new certificate -- nothing is reproducible from the IP.
	if err := os.RemoveAll(filepath.Join(base, ".local", "state")); err != nil {
		t.Fatalf("wipe state: %v", err)
	}
	afterWipe := snapshot(t, lifecycleBoot(t, base))
	if afterWipe.uuid == orig.uuid || !isValidUUIDv4(afterWipe.uuid) {
		t.Fatalf("wipe kept/invalid uuid: %q -> %q", orig.uuid, afterWipe.uuid)
	}
	if afterWipe.pbk == orig.pbk {
		t.Fatalf("wipe kept the old keypair")
	}
	if afterWipe.pin == orig.pin {
		t.Fatalf("wipe kept the old certificate pin")
	}
}

// Corrupting one state file at a time, in three morphologies each: the boot
// must still succeed, and the damage must heal the way L12/L13 specify.
func TestStateCorruptionMatrix(t *testing.T) {
	// corrupt applies one damage morphology to one store entry
	// (the store-merge shape of a damaged fragment file).
	corrupt := func(t *testing.T, base, name, how string) {
		t.Helper()
		dir := filepath.Join(base, ".local", "state")
		switch how {
		case "sealed-garbage":
			setStoreEntryEncoded(t, dir, name,
				base64.StdEncoding.EncodeToString([]byte("enc:v2:AAAA-not-valid-base64-!!!!")))
		case "zeroed":
			sealStoreEntry(t, dir, name, []byte{})
		case "plain-garbage":
			sealStoreEntry(t, dir, name, []byte("this is not a uuid or a key\n"))
		}
	}

	for _, file := range []string{".c1", ".c2", ".c4", ".c5"} {
		for _, how := range []string{"sealed-garbage", "zeroed", "plain-garbage"} {
			base := tempDirRetry(t)
			orig := snapshot(t, lifecycleBoot(t, base))
			corrupt(t, base, file, how)
			got := snapshot(t, lifecycleBoot(t, base))
			if len(got.nodes) != 2 {
				t.Fatalf("%s %s: got %d nodes, want 2", file, how, len(got.nodes))
			}
			if how == "sealed-garbage" {
				// Entry-level damage (valid JSON, unopenable
				// entry): the store is damaged as a whole and
				// the .bak generation restores the identity
				// intact (audit 1.1). Regeneration below is
				// only for entries that unseal to garbage.
				if !sameIdentity(got, orig) {
					t.Fatalf("%s %s: identity not restored from backup:\n%+v\n%+v", file, how, orig, got)
				}
				continue
			}
			switch file {
			case ".c1", ".c2":
				// The certificate is regenerated; the keypair and the
				// identity are untouched. A zeroed .c2 is the exact case
				// from the original report.
				if got.pin == "" || got.pin == orig.pin {
					t.Fatalf("%s %s: pin=%q (was %q), expected a new pin", file, how, got.pin, orig.pin)
				}
				if got.pbk != orig.pbk || got.uuid != orig.uuid {
					t.Fatalf("%s %s: cert damage moved the keypair/uuid", file, how)
				}
			case ".c4":
				if how == "plain-garbage" {
					// Disk identity is shape-validated: garbage
					// self-heals by derivation from the same IP,
					// so the UUID comes back identical.
					if got.uuid != orig.uuid {
						t.Fatalf(".c4 plain-garbage: uuid=%q, want derived %q",
							got.uuid, orig.uuid)
					}
				} else {
					// Sealed damage (or an empty file) re-derives from
					// the same IP, so the UUID comes back identical.
					if got.uuid != orig.uuid {
						t.Fatalf(".c4 %s: uuid changed %q -> %q", how, orig.uuid, got.uuid)
					}
				}
			case ".c5":
				if how == "plain-garbage" {
					// The state blob does not parse as a keypair, so a
					// new one is minted; sid/spx re-derive from the new
					// private key, not the UUID.
					if got.pbk == orig.pbk {
						t.Fatalf(".c5 plain-garbage: keypair unchanged")
					}
				} else {
					if got.pbk == orig.pbk {
						t.Fatalf(".c5 %s: keypair unchanged", how)
					}
					if got.uuid != orig.uuid {
						t.Fatalf(".c5 %s: uuid moved", how)
					}
					if got.sid == orig.sid || got.spx == orig.spx {
						t.Fatalf(".c5 %s: sid/spx kept the old keypair's values", how)
					}
				}
			}
		}
	}
}

// Upgrade path: a deployment that predates sealing has plaintext state
// files. Booting the new code must keep every value and seal the files.
func TestUpgradeFromPlaintextState(t *testing.T) {
	base := tempDirRetry(t)
	orig := snapshot(t, lifecycleBoot(t, base))
	dir := filepath.Join(base, ".local", "state")

	// Un-seal every entry by hand: read the plaintext, drop the
	// store, write plaintext fragments back raw (pre-seal shape).
	plains := map[string][]byte{}
	for _, name := range []string{".c1", ".c2", ".c4", ".c5"} {
		plain, ok := readStateFile(filepath.Join(dir, name))
		if !ok {
			t.Fatalf("read %s: failed", name)
		}
		plains[name] = plain
	}
	if err := os.Remove(filepath.Join(dir, storeFileName)); err != nil {
		t.Fatalf("remove store: %v", err)
	}
	for _, name := range []string{".c1", ".c2", ".c4", ".c5"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, plains[name], 0600); err != nil {
			t.Fatalf("un-seal %s: %v", name, err)
		}
		if raw, _ := os.ReadFile(p); !looksLikePlaintextState(raw) {
			t.Fatalf("%s is still sealed", name)
		}
	}

	got := snapshot(t, lifecycleBoot(t, base))
	if got.uuid != orig.uuid || got.pbk != orig.pbk || got.sid != orig.sid ||
		got.spx != orig.spx || got.pin != orig.pin {
		t.Fatalf("upgrade changed the identity:\n%+v\n%+v", orig, got)
	}
	if got.nodes[0] != orig.nodes[0] || got.nodes[1] != orig.nodes[1] {
		t.Fatalf("upgrade changed the subscription")
	}
	// And the values live in the store now, sealed markerless;
	// the plaintext fragments are gone.
	for _, name := range []string{".c1", ".c2", ".c4", ".c5"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s fragment still on disk after migration (err=%v)", name, err)
		}
		raw := storeEntryBlob(t, dir, name)
		if strings.HasPrefix(string(raw), "enc:v2:") || looksLikePlaintextState(raw) {
			t.Fatalf("%s was not migrated to the markerless sealed form", name)
		}
		if got, ok := unsealState(raw); !ok || string(got) != string(plains[name]) {
			t.Fatalf("%s does not unseal to the original after migration", name)
		}
	}
}

// Upgrade path: a deployment whose state was sealed by an older build
// ("enc:v2:" + base64) boots with every value unchanged, and the files are
// rewritten markerless by that boot. This is the panel-compatibility case:
// no state wipe, no identity rotation, only the storage shape moves.
func TestUpgradeFromLegacySealedState(t *testing.T) {
	base := tempDirRetry(t)
	orig := snapshot(t, lifecycleBoot(t, base))
	dir := filepath.Join(base, ".local", "state")

	// Re-wrap every sealed entry as a legacy fragment file, as the
	// old writer left it, and drop the store.
	blobs := map[string][]byte{}
	for _, name := range []string{".c1", ".c2", ".c4", ".c5"} {
		blobs[name] = storeEntryBlob(t, dir, name)
	}
	if err := os.Remove(filepath.Join(dir, storeFileName)); err != nil {
		t.Fatalf("remove store: %v", err)
	}
	for _, name := range []string{".c1", ".c2", ".c4", ".c5"} {
		legacy := []byte("enc:v2:" + base64.StdEncoding.EncodeToString(blobs[name]))
		if err := os.WriteFile(filepath.Join(dir, name), legacy, 0600); err != nil {
			t.Fatalf("legacy-wrap %s: %v", name, err)
		}
	}

	got := snapshot(t, lifecycleBoot(t, base))
	if got.uuid != orig.uuid || got.pbk != orig.pbk || got.sid != orig.sid ||
		got.spx != orig.spx || got.pin != orig.pin {
		t.Fatalf("legacy-sealed upgrade changed the identity:\n%+v\n%+v", orig, got)
	}
	for _, name := range []string{".c1", ".c2", ".c4", ".c5"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s fragment still on disk after legacy upgrade (err=%v)", name, err)
		}
		raw := storeEntryBlob(t, dir, name)
		if strings.HasPrefix(string(raw), "enc:v2:") {
			t.Fatalf("%s still carries the legacy marker after boot", name)
		}
		if _, ok := unsealState(raw); !ok {
			t.Fatalf("%s does not unseal after legacy upgrade", name)
		}
	}
}

// The pre-seal state.dat format is "# state v1\n<base64 json>\n": build one
// from scratch (not by un-sealing) and check the values survive.
func TestUpgradeFromHandBuiltOldStateDat(t *testing.T) {
	base := tempDirRetry(t)
	s := lifecycleBoot(t, base)
	dir := filepath.Join(base, ".local", "state")

	blob, _ := json.Marshal(map[string]string{
		"k": s.privateKey, "v": s.publicKey, "s": s.shortID, "x": s.spx,
	})
	old := "# state v1\n" + base64.StdEncoding.EncodeToString(blob) + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".c5"), []byte(old), 0600); err != nil {
		t.Fatalf("write old .c5: %v", err)
	}
	got := snapshot(t, lifecycleBoot(t, base))
	if got.pbk != s.publicKey || got.sid != s.shortID || got.spx != s.spx {
		t.Fatalf("old-format .c5 was not honoured: %+v", got)
	}
}
