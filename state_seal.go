package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Sealed state files
//
// The runtime keeps seven files on the writable layer. Before this, only the
// config was sealed; the rest were plaintext:
//
//	.c1  TLS certificate        PEM, harmless on its own
//	.c2  TLS private key        PEM -- the key for every TLS session
// driftline-cache.db  launcher's verified-engine cache; the old
//                     numbered cache (.c3) retires to
//                     driftline-cache-legacy.db and is never opened
//	.c4  instance UUID          the identity every node and every client uses
//	.c5  reality state          the reality keypair plus the short id and
//	                            spider path from every subscription (state.dat)
//	.c7  config                 already sealed
//
// A directory listing said nothing (the names are neutral), but `cat .c5`
// printed a working reality private key, and `cat .c4` printed the UUID that
// every node in the subscription authenticates with. On a panel whose file
// manager is one click away, that is the whole deployment in two commands.
//
// The seal below is the same construction the config already used: AES-256-GCM
// under a key derived from a fixed label. Newly written files are the raw
// nonce|ciphertext blob with no marker at all: the old form announced itself
// ("enc:v2:" + base64), which told anyone listing the directory exactly which
// files were sealed and how. A raw blob is just opaque data, like the engine
// cache beside it. The old prefixed form is still read (and rewritten in the
// new form on first read), so an existing deployment keeps its identity
// across the upgrade; only the bytes on disk change shape.
//
// It is not a secret store. Anything running in this container can derive the
// same key, so it raises the cost of `cat`, of an image layer, and of a support
// bundle -- it does not stop code execution inside the container. That is the
// same boundary the config seal already had, stated there and stated here.
// ---------------------------------------------------------------------------

const (
	// legacyStateSealPrefix is the marker older builds wrote in front of a
	// base64 blob. It is read-only now: sealState never writes it, but
	// unsealState still accepts it so state written before this change
	// loads unchanged (and readStateFile then rewrites it markerless).
	legacyStateSealPrefix = "enc:v2:"
	stateSealLabel        = "runtime-state-seal-v1"
)

// stateSealKey derives the key for the state files.
//
// A separate label from the config seal, so a file sealed as config cannot be
// swapped in for a state file (the GCM tag would reject it anyway, but a
// distinct key means the two cannot even be confused).
//
// ---------------------------------------------------------------------------
// PROTOTYPE: fetched seal key (harden round 1, 2026-12-10).
// NOT the default, and not a deployment-contract change: unless the launcher
// supplies STATE_SEAL_KEY, everything below behaves exactly as before and
// this key is the one in use. Do not "finish" this by flipping the default;
// that needs Han's decision, because it changes what a deployment can read.
//
// Why it exists: this constant is public -- it is in the repository, and
// anyone who reads the launcher or the core can derive it and unseal .c5 in
// ~40 lines (red round 1, R6; the accepted cost of M5). A key fetched at
// boot from Han's own server and held only in memory closes the cheap path
// for one attacker: someone who copies the state files off disk after the
// launcher has retired (no URL on disk any more, no key on disk at all).
//
// What it does NOT do (do not oversell it):
//   - It does not stop a live host. The key must be in memory to be used,
//     the fetch URL sits in the launcher file for the seconds before retire,
//     and a host who reads either can fetch the key themselves. A memory
//     dump still wins; this only raises the bar from `cat` to live memory
//     forensics, same as everything else in this round.
//   - It does not cover default.c7 / MODULE_KEY. That file is sealed by CI
//     under the config label, which the build must be able to produce
//     without Han's per-deployment key. Only files the deployment itself
//     writes (.c1-.c5, the subscription file) use this key. The config
//     file is now written markerless like the state files (CI, core
//     sealEnv and tools/seal_settings.py flipped together; every reader
//     in this tree dual-reads the legacy enc:v1: form). The accepted
//     cost: a pre-dual-read launcher/core paired with a new pack reads
//     the raw blob as plaintext and loses the codec key, so that
//     combination is no longer supported.
//   - It does not survive a failed fetch. If the key server is unreachable
//     on a boot where a fetched-key .c5 already exists, the core falls back
//     to the constant key, cannot read the file, and mints a fresh identity
//     (new REALITY keypair, new subscription path). That is the price of
//     the scheme: fail-open to the old key would silently hand the identity
//     back to the constant, fail-closed (refuse to start) would take the
//     service down on every network blip. The fallback below is the
//     migration path, not a silent downgrade: an old constant-sealed file
//     still reads, and readStateFile re-seals it under the fetched key.
//
// ---------------------------------------------------------------------------
func stateSealKey() []byte {
	sum := sha256.Sum256([]byte(stateSealLabel))
	return sum[:]
}

// stateSealKeyEnv is the environment name the launcher uses to hand a
// fetched key to the core. It must be set before dlopen: the Go runtime
// copies the environment when the core loads, and the launcher fetches the
// key before loading the core. The value is 64 lowercase hex chars (32
// bytes). Anything else is ignored and the constant key is used.
const stateSealKeyEnv = "STATE_SEAL_KEY"

// fetchedSealKey returns the launcher-supplied key, if it is well-formed.
func fetchedSealKey() ([]byte, bool) {
	raw := strings.TrimSpace(os.Getenv(stateSealKeyEnv))
	if len(raw) != 64 {
		return nil, false
	}
	key, err := hex.DecodeString(raw)
	if err != nil || len(key) != 32 {
		return nil, false
	}
	return key, true
}

// sealKeys returns the keys sealState writes with, best first: the fetched
// key when one was supplied, otherwise the public constant.
func sealKeys() [][]byte {
	if key, ok := fetchedSealKey(); ok {
		return [][]byte{key}
	}
	return [][]byte{stateSealKey()}
}

// unsealKeys returns the keys unsealState tries, best first: the fetched key
// when one was supplied, then the public constant (so a file sealed before
// the key was fetched still reads, and readStateFile upgrades it).
func unsealKeys() [][]byte {
	if key, ok := fetchedSealKey(); ok {
		return [][]byte{key, stateSealKey()}
	}
	return [][]byte{stateSealKey()}
}

// sealState encrypts raw and returns the raw nonce|ciphertext blob: no
// prefix, no base64, nothing that says what the bytes are. The GCM tag is
// the only authenticator, exactly as it was under the old prefixed form --
// the prefix never authenticated anything, it only labelled the file.
// The key is the fetched key when the launcher supplied one, else the
// public constant (prototype: see stateSealKey).
func sealState(raw []byte) ([]byte, error) {
	block, err := aes.NewCipher(sealKeys()[0])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, raw, nil), nil
}

// unsealState decrypts a sealed blob. ok is false when the input is not sealed
// or the tag does not verify, which is how a plaintext file is recognised.
// It tries the fetched key first and the public constant second, so files
// sealed before a key was fetched still open (prototype: see stateSealKey).
func unsealState(raw []byte) ([]byte, bool) {
	plain, _, _, ok := unsealStateDetailed(raw)
	return plain, ok
}

// unsealStateDetailed is unsealState plus how the blob was stored: legacy is
// true for the old "enc:v2:" + base64 form, and keyIndex is which of
// unsealKeys() opened it (0 is the best key; >0 means a fallback key did).
// readStateFile uses both to decide whether the file on disk should be
// rewritten in the current form under the current key.
//
// Two storage forms are accepted, and they cannot be confused: the legacy
// form is ASCII text starting with the prefix, the current form is the raw
// blob the legacy form base64-wrapped. A current-form blob is tried as-is;
// its first bytes are a random nonce, so it does not start with the prefix
// except with negligible probability -- and even then the legacy branch
// fails its base64/tag check and the raw branch below still gets its turn,
// because a legacy-prefixed input that does not open is retried raw before
// giving up. (The reverse confusion -- a legacy file opening as raw --
// cannot happen: its bytes are the ASCII prefix and base64 alphabet, and
// the tag check over them fails.)
func unsealStateDetailed(raw []byte) (plain []byte, legacy bool, keyIndex int, ok bool) {
	if text := strings.TrimSpace(string(raw)); strings.HasPrefix(text, legacyStateSealPrefix) {
		if blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(text, legacyStateSealPrefix)); err == nil {
			for i, key := range unsealKeys() {
				if plain, ok := unsealStateWithKey(blob, key); ok {
					return plain, true, i, true
				}
			}
		}
		// Fall through to the raw attempt: see the comment above.
	}
	// Current form: the file is the blob. A trailing newline is tolerated
	// (an operator who copied the file through a text editor), but only
	// when stripping it is what makes the tag verify -- the unstripped
	// bytes are tried first, so a blob that legitimately ends in 0x0a is
	// never truncated into a different value.
	for _, candidate := range trailingNewlineCandidates(raw) {
		if len(candidate) == 0 {
			continue
		}
		for i, key := range unsealKeys() {
			if plain, ok := unsealStateWithKey(candidate, key); ok {
				return plain, false, i, true
			}
		}
	}
	return nil, false, 0, false
}

// trailingNewlineCandidates returns raw plus the forms with one
// trailing "\n" and one trailing "\r\n" removed. Both stripped forms
// are needed: a blob whose last ciphertext byte happens to be '\r'
// followed by an editor-added "\n" must lose only the "\n", while a
// CRLF copy must lose both. The tag check decides which is right.
func trailingNewlineCandidates(raw []byte) [][]byte {
	candidates := [][]byte{raw}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return candidates
	}
	trimmed := raw[:len(raw)-1]
	candidates = append(candidates, trimmed)
	if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
		candidates = append(candidates, trimmed[:len(trimmed)-1])
	}
	return candidates
}

// looksLikePlaintextState reports whether raw could be a plaintext state
// file from a build that predates sealing. Every such format is text: a PEM
// block (.c1/.c2), a UUID line (.c4), or "# state v1" plus a base64 line
// (.c5). The engine cache is binary but never passes through here --
// it is the launcher's verified-engine copy and it is not sealed.
//
// This is the damaged-vs-plaintext discriminator now that sealed files carry
// no marker. A sealed blob that fails its tag check is random-looking
// binary; calling it plaintext would "wash" the damage into a fresh seal
// (and, for .c4, publish the garbage as the identity). Non-text bytes are
// therefore treated as damaged sealed data, never as plaintext. The only
// overlap is a damaged blob that happens to be all printable ASCII, which
// for a >=28-byte blob is a ~1e-12 coincidence on top of the damage itself;
// a valid blob is recognised by its tag before this is ever consulted.
func looksLikePlaintextState(raw []byte) bool {
	for _, b := range raw {
		if b == '\n' || b == '\r' || b == '\t' {
			continue
		}
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

// unsealStateWithKey is the single-key attempt behind unsealState, exposed
// so tests can prove a fetched-key blob does not open under the constant.
func unsealStateWithKey(blob, key []byte) ([]byte, bool) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	if len(blob) < gcm.NonceSize() {
		return nil, false
	}
	plain, err := gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], nil)
	if err != nil {
		return nil, false
	}
	return plain, true
}

// ---------------------------------------------------------------------------
// Store merge (dual-read switch).
//
// The numbered fragments (.c1/.c2/.c4/.c5) merge into one ordinary
// file, driftline-store.json, beside them in the state directory: a
// small JSON container whose entries are the same sealed blobs the
// fragments held, keyed by fragment name. Reads prefer the store
// (generation rule: a store entry wins over a stale fragment, and a
// damaged store entry is damage, not a reason to resurrect the old
// fragment). A fragment read with no store entry migrates into the
// store on the spot; the fragment file is then removed (the dual-read
// cycle has shipped, so the store is the only shape left).
// Writes go to the store only; if the store write fails the fragment
// write below is the fallback, so a read-only store never strands
// identity. The old numbered cache (.c3) is not merged: nothing
// opens it any more; retireLegacyCache renames it aside.
// ---------------------------------------------------------------------------

// The store is a JSON document, so it carries a .json name; the
// previous .db name is read as a fallback and removed once a write
// lands under the new name (dual-read migration, identity intact).
const storeFileName = "driftline-store.json"
const legacyStoreFileName = "driftline-store.db"

var storeEntryNames = map[string]bool{
	".c1": true, ".c2": true, ".c4": true, ".c5": true,
}

// storeEntryKeys names store entries by what they hold in game
// terms, so the store document reads like a game save instead of
// numbered fragments. The numbered keys are the previous shape:
// reads fall back to them and the next write migrates the entry.
var storeEntryKeys = map[string]string{
	".c1": "arena-cert",
	".c2": "arena-key",
	".c4": "arena-id",
	".c5": "arena-state",
}

func storeEntryKeyFor(name string) string {
	if key, ok := storeEntryKeys[name]; ok {
		return key
	}
	return name
}

var storeMu sync.Mutex

type storeDoc struct {
	Version int               `json:"version"`
	Entries map[string]string `json:"entries"`
}

// operatorWarnf is the always-visible operator log line for damaged
// state. logf is DEBUG_LOG-gated by design, which made a truncated
// store regenerate the server identity with zero trace (apocalypse
// R007) and a bit-flipped settings file silently reset (R008). A
// plain game-server warning on stdout is ordinary operator output,
// the same channel the launcher already prints on.
func operatorWarnf(format string, args ...interface{}) {
	line := fmt.Sprintf(format, args...)
	consoleLogPush("[warn] " + line)
	// stdout gets the redacted line too, not the raw one.
	fmt.Printf("Driftline WARNING: %s\n", redact(line))
}

// atomicWrite0600 writes body to path via a same-directory temp file,
// fsync, and rename, so a kill mid-write never leaves a torn file.
func atomicWrite0600(path string, body []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".s-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// backupStateFile copies the current (known-good) file to path+".bak"
// atomically. Best-effort: a failed backup never fails the save, but
// it is never silent either -- a stale backup quietly stops being
// the last generation, and the operator log must say so.
func backupStateFile(path string) {
	backupStateFileWarn(path, operatorWarnf)
}

// backupStateFileWarn is backupStateFile with a caller-supplied
// warning sink: callers holding s.mu must collect warnings and emit
// them after unlocking (operatorWarnf re-reads env under a read
// lock and would self-deadlock against the held write lock).
func backupStateFileWarn(path string, warnf func(string, ...interface{})) {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		warnf("could not read %s to refresh its backup; backup may be stale", filepath.Base(path))
		return
	}
	if err := atomicWrite0600(path+".bak", raw); err != nil {
		warnf("could not write backup %s (%v); backup may be stale", filepath.Base(path)+".bak", err)
	}
}

// quarantineDamaged moves a damaged state file aside as
// path+".bad-<unix>", keeping only the newest quarantine so repeated
// damage cannot pile files up. Older quarantines are deleted only
// after the new one is safely in place: deleting first and then
// failing the rename would destroy the old evidence and lose the
// new bytes too. Returns the new name, or "".
func quarantineDamaged(path string) string {
	aside := fmt.Sprintf("%s.bad-%d", path, time.Now().Unix())
	if err := os.Rename(path, aside); err != nil {
		return ""
	}
	_ = os.Chmod(aside, 0600)
	if old, err := filepath.Glob(path + ".bad-*"); err == nil {
		for _, name := range old {
			if name != aside {
				_ = os.Remove(name)
			}
		}
	}
	return aside
}

// quarantineClause phrases where damaged bytes went, honestly:
// callers must not log "kept as ." when the rename failed and the
// next save will overwrite the damaged bytes.
func quarantineClause(aside string) string {
	if aside == "" {
		return "could not be kept aside"
	}
	return "kept as " + filepath.Base(aside)
}

// parseStore validates the document and every entry in it. JSON
// structure alone is not enough: a bit flip inside a base64 entry
// leaves valid JSON holding an unopenable identity, and treating
// that as healthy skips the backup until the next save overwrites
// both (audit 1.1). An entry that does not base64-decode and
// unseal -- under either the fetched or the constant key, legacy
// form included -- makes the whole document damaged.
func parseStore(raw []byte) (storeDoc, bool) {
	var parsed storeDoc
	if json.Unmarshal(raw, &parsed) != nil || parsed.Entries == nil {
		return storeDoc{}, false
	}
	for _, encoded := range parsed.Entries {
		blob, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return storeDoc{}, false
		}
		if _, _, _, ok := unsealStateDetailed(blob); !ok {
			return storeDoc{}, false
		}
	}
	return parsed, true
}

// quarantineStaleFragments keeps numbered fragment files beside an
// unrecoverably damaged store from being resurrected as the current
// identity. The generation rule is that a store entry wins over a
// stale fragment and a damaged store entry is damage, not a reason
// to fall back to the fragment the store superseded; returning an
// empty doc while the fragments stay in place would break that rule
// on the very next read. The fragments are quarantined, not
// deleted, so the bytes stay available to the operator. A fresh
// install (no store copy ever existed) never reaches here, so the
// plaintext-fragment migration path is untouched.
func quarantineStaleFragments(dir string) {
	kept := false
	for _, name := range []string{".c1", ".c2", ".c4", ".c5"} {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err != nil {
			continue
		}
		if quarantineDamaged(path) != "" {
			kept = true
		}
	}
	if kept {
		operatorWarnf("older state fragments beside the damaged store were kept aside and will not be resurrected")
	}
}

// loadStore reads the store, distinguishing missing from damaged.
// A damaged main file is never silently treated as empty (the next
// save would overwrite the remaining entries and the identity would
// regenerate with no trace): the .bak copy written by every save is
// restored first; if that fails too, the damaged bytes are
// quarantined and the regeneration is announced on the operator log.
func loadStore(dir string) storeDoc {
	empty := storeDoc{Version: 1, Entries: map[string]string{}}
	main := filepath.Join(dir, storeFileName)
	raw, err := os.ReadFile(main)
	// damagedCopy records that some store copy existed but could
	// not be opened. If no copy is usable, stale fragments beside
	// the store must not be resurrected (see
	// quarantineStaleFragments); a store that never existed leaves
	// the fragment migration path alone.
	damagedCopy := false
	if err == nil {
		if doc, ok := parseStore(raw); ok {
			return doc
		}
		damagedCopy = true
	}
	// Main is missing or damaged. Prefer the backup: it is the
	// last successfully saved generation, so identity survives.
	// A missing main with a live backup is a deletion accident,
	// not a reset request -- resetting means removing both.
	missing := err != nil
	if bak, err2 := os.ReadFile(main + ".bak"); err2 == nil {
		if doc, ok := parseStore(bak); ok {
			what := "was damaged"
			if missing {
				what = "was missing"
			}
			if werr := atomicWrite0600(main, bak); werr != nil {
				operatorWarnf("server store %s %s; backup loaded but the main file could not be rewritten (%v), identity preserved for this run", storeFileName, what, werr)
			} else {
				operatorWarnf("server store %s %s; restored from backup, identity preserved", storeFileName, what)
			}
			return doc
		}
		damagedCopy = true
		operatorWarnf("server store backup %s is damaged and cannot be used", storeFileName+".bak")
	}
	legacyPath := filepath.Join(dir, legacyStoreFileName)
	if legacy, err2 := os.ReadFile(legacyPath); err2 == nil {
		if doc, ok := parseStore(legacy); ok {
			// Repair the main file from the older store so this
			// does not repeat (and re-warn) on every load.
			if !missing {
				_ = quarantineDamaged(main)
			}
			if werr := atomicWrite0600(main, legacy); werr != nil {
				operatorWarnf("server store %s was unusable; older store file loaded but the main file could not be rewritten (%v)", storeFileName, werr)
			} else {
				backupStateFile(main)
				operatorWarnf("server store %s was unusable; restored from the older store file", storeFileName)
			}
			return doc
		}
		damagedCopy = true
		aside := quarantineDamaged(legacyPath)
		operatorWarnf("older server store %s was damaged; %s", legacyStoreFileName, quarantineClause(aside))
	}
	if missing {
		if damagedCopy {
			quarantineStaleFragments(dir)
		}
		return empty
	}
	quarantineStaleFragments(dir)
	aside := quarantineDamaged(main)
	operatorWarnf("server store %s was damaged and no usable backup exists; damaged file %s and a new server identity will be created", storeFileName, quarantineClause(aside))
	return empty
}

// saveStoreEntry seals raw under the fragment name inside the store.
func saveStoreEntry(path string, raw []byte) error {
	sealed, err := sealState(raw)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	storeMu.Lock()
	defer storeMu.Unlock()
	doc := loadStore(dir)
	doc.Version = 1
	doc.Entries[storeEntryKeyFor(filepath.Base(path))] = base64.StdEncoding.EncodeToString(sealed)
	delete(doc.Entries, filepath.Base(path))
	body, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	body = append(body, '\n')
	if err := atomicWrite0600(filepath.Join(dir, storeFileName), body); err != nil {
		return err
	}
	// Keep a same-generation backup beside the store: if the main
	// file is later truncated or torn, loadStore restores this copy
	// instead of regenerating the identity. Written only after a
	// successful save, so a damaged main can never poison it.
	backupStateFile(filepath.Join(dir, storeFileName))
	// The new name holds the store now; the legacy name is dead
	// weight with a misleading extension.
	_ = os.Remove(filepath.Join(dir, legacyStoreFileName))
	return nil
}

// readStoreEntry returns the plaintext for a fragment name from the
// store. present reports whether the store holds the entry at all;
// a present-but-unopenable entry returns present=true, ok=false so
// callers treat it as damage instead of falling back to the stale
// fragment the store superseded.
func readStoreEntry(path string) (plain []byte, present, ok bool) {
	dir := filepath.Dir(path)
	storeMu.Lock()
	doc := loadStore(dir)
	storeMu.Unlock()
	encoded, present := doc.Entries[storeEntryKeyFor(filepath.Base(path))]
	migrated := false
	if !present {
		// Previous numbered-key shape: read it, migrate on success.
		encoded, present = doc.Entries[filepath.Base(path)]
		migrated = present
	}
	if !present {
		return nil, false, false
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, true, false
	}
	plain, legacy, keyIndex, opened := unsealStateDetailed(blob)
	if !opened {
		return nil, true, false
	}
	if legacy || keyIndex > 0 || migrated {
		_ = saveStoreEntry(path, plain)
	}
	return plain, true, true
}

// writeSealedState writes raw to path, sealed.
//
// The write goes through a temporary file in the same directory and is renamed
// into place: a state file that is half-written when the container is killed is
// worse than a missing one, because the missing one is regenerated and the
// half-written one is not.
func writeSealedState(path string, raw []byte) error {
	// Store merge: fragment writes land in driftline-store.json; the
	// fragment file is only the fallback when the store write fails.
	if storeEntryNames[filepath.Base(path)] {
		if err := saveStoreEntry(path, raw); err == nil {
			// The store holds the value now; a legacy fragment
			// beside it is dead weight with a numbered name.
			_ = os.Remove(path)
			return nil
		}
	}
	sealed, err := sealState(raw)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".s-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		// Remove the temp file if the rename did not happen.
		_ = os.Remove(name)
	}()
	// Tighten the mode before writing, not after: CreateTemp opens with 0600
	// and then widens it to 0666 &^ umask, and a chmod after the write leaves a
	// window where the ciphertext is readable. On a platform where chmod is a
	// no-op the mode is whatever CreateTemp gave, which is the narrowest this
	// can be.
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(sealed); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// Rename keeps the temp file's mode, so the final file is 0600.
	return os.Rename(name, path)
}

// warnStateResealOnce reports a failed in-place re-seal once per
// path per process: readStateFile runs several times per boot for
// the same files, and a read-only layer must be loud without
// flooding the operator log.
var stateResealWarned sync.Map

func warnStateResealOnce(path string, err error) {
	if _, loaded := stateResealWarned.LoadOrStore(path, true); loaded {
		return
	}
	operatorWarnf("state file %s could not be re-sealed (%v); it stays in its previous form until a write succeeds", filepath.Base(path), err)
}

// readStateFile reads path and returns the plaintext.
//
// Four cases, all of which occur on a real deployment:
//
//   - the file is sealed (current raw form, or the legacy prefixed form):
//     return the plaintext. A legacy-form file, or one opened by a fallback
//     key, is rewritten in the current form under the current key, so the
//     marker disappears on the first boot after upgrade instead of whenever
//     the value next happens to change -- .c4/.c5 may not be rewritten for
//     the life of a deployment. The plaintext (the identity) is unchanged;
//     only the storage shape moves.
//   - the file is plaintext (an install that predates sealing): return it
//     as-is and re-seal it in place;
//   - the file is sealed but damaged (the tag does not verify and the bytes
//     are not plausible plaintext -- see looksLikePlaintextState): report
//     false, and leave the bytes alone. Re-sealing the garbage would "wash"
//     it into a file that looks sealed and healthy while the value inside
//     is still garbage, so nothing downstream ever regenerates it;
//   - the file is missing: report false.
//
// The in-place rewrites are what make the upgrade transparent: nothing has
// to be deleted, and the identity survives. They are best-effort -- a
// read-only layer is not a reason to fail the boot; the value is still
// usable, it just stays in its old shape until a write succeeds.
func readStateFile(path string) ([]byte, bool) {
	// Store merge: a store entry wins over the retained fragment.
	if storeEntryNames[filepath.Base(path)] {
		if plain, present, ok := readStoreEntry(path); present {
			if ok {
				// Store is authoritative; drop any legacy
				// fragment a previous cycle retained.
				_ = os.Remove(path)
			}
			return plain, ok
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	if plain, _, _, ok := unsealStateDetailed(raw); ok {
		// Migrate into the store (also refreshes legacy/fallback
		// forms); writeSealedState removes the fragment on success.
		if err := writeSealedState(path, plain); err != nil {
			warnStateResealOnce(path, err)
		}
		return plain, true
	}
	// Not sealed, or sealed and damaged. The legacy prefix is unambiguous
	// damage; so are non-text bytes, which no plaintext state format
	// contains. Callers treat a false return as "no usable value" and
	// regenerate the file (a new keypair, a re-derived identity), which is
	// the self-heal a damaged file needs. The bytes are left untouched so
	// the damage stays visible instead of being sealed over.
	if strings.HasPrefix(strings.TrimSpace(string(raw)), legacyStateSealPrefix) ||
		!looksLikePlaintextState(raw) {
		return nil, false
	}
	// Plaintext from an older build. Seal it now so the next `cat` shows
	// opaque bytes instead of the key. A failed seal leaves identity
	// material in plaintext on disk: tolerated for this boot, never
	// silent.
	if err := writeSealedState(path, raw); err != nil {
		warnStateResealOnce(path, err)
	}
	return raw, true
}
