package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// --- the seal itself -----------------------------------------------------

func TestSealRoundTrip(t *testing.T) {
	plain := []byte("-----BEGIN EC PRIVATE KEY-----\nsecret\n")
	sealed, err := sealState(plain)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	// No marker: the old form announced itself ("enc:v2:" + base64); the
	// current form is the raw nonce|ciphertext blob and nothing else.
	if strings.HasPrefix(string(sealed), legacyStateSealPrefix) {
		t.Fatalf("sealed blob still carries the legacy prefix")
	}
	if len(sealed) != 12+len(plain)+16 {
		t.Fatalf("sealed blob is %d bytes, want nonce+plain+tag = %d", len(sealed), 12+len(plain)+16)
	}
	if strings.Contains(string(sealed), "PRIVATE") {
		t.Fatalf("sealed blob still contains the plaintext")
	}
	got, ok := unsealState(sealed)
	if !ok {
		t.Fatalf("unseal failed")
	}
	if string(got) != string(plain) {
		t.Fatalf("round trip changed the bytes")
	}
}

func TestSealIsNotDeterministic(t *testing.T) {
	// A fresh nonce per call: two seals of the same input must differ, or the
	// same key would produce the same ciphertext and a reader could tell two
	// files hold the same secret.
	a, _ := sealState([]byte("same"))
	b, _ := sealState([]byte("same"))
	if string(a) == string(b) {
		t.Fatalf("two seals of the same input are identical")
	}
}

func TestUnsealRejectsPlaintext(t *testing.T) {
	if _, ok := unsealState([]byte("just some text")); ok {
		t.Fatalf("plaintext was accepted as sealed")
	}
}

func TestUnsealRejectsTampered(t *testing.T) {
	sealed, _ := sealState([]byte("value"))
	// Flip a byte in the ciphertext/tag.
	body := []byte(string(sealed))
	body[len(body)-3] ^= 0x01
	if _, ok := unsealState(body); ok {
		t.Fatalf("a tampered blob verified")
	}
}

// A config sealed with the config key must not open with the state key: the two
// labels are separate on purpose.
func TestStateKeyDiffersFromConfigKey(t *testing.T) {
	cfg, err := sealEnv([]byte("SECRET=1"))
	if err != nil {
		t.Fatalf("sealEnv: %v", err)
	}
	if _, ok := unsealState(cfg); ok {
		t.Fatalf("a config-sealed blob opened with the state key")
	}
}

// The config reader dual-reads: the markerless raw nonce|ciphertext
// blob sealEnv now writes, and the legacy "enc:v1:" form older builds
// wrote. Plaintext must still be recognised as not sealed, or
// loadProfileAndEnvFile would stop sealing first-boot uploads.
func TestUnsealEnvDualRead(t *testing.T) {
	plain := []byte("API_PATH=zhkarc\n")
	blob, err := sealEnv(plain)
	if err != nil {
		t.Fatalf("sealEnv: %v", err)
	}
	if strings.HasPrefix(string(blob), envSealPrefix) {
		t.Fatalf("sealEnv still writes the legacy marker")
	}
	legacy := []byte(envSealPrefix + base64.StdEncoding.EncodeToString(blob))
	if got, ok := unsealEnv(legacy); !ok || string(got) != string(plain) {
		t.Fatalf("legacy form did not open: ok=%v got=%q", ok, got)
	}
	if got, ok := unsealEnv(blob); !ok || string(got) != string(plain) {
		t.Fatalf("markerless form did not open: ok=%v got=%q", ok, got)
	}
	if got, ok := unsealEnv(append(append([]byte{}, blob...), '\n')); !ok || string(got) != string(plain) {
		t.Fatalf("markerless form with trailing newline did not open: ok=%v", ok)
	}
	if _, ok := unsealEnv(plain); ok {
		t.Fatalf("plaintext config was accepted as sealed")
	}
	tampered := append([]byte{}, blob...)
	tampered[len(tampered)-1] ^= 0x01
	if _, ok := unsealEnv(tampered); ok {
		t.Fatalf("tampered markerless blob verified")
	}
}

// --- store helpers -------------------------------------------------------
// Since the store merge the numbered fragments live as sealed entries
// inside driftline-store.json; tests that damage or delete state must
// manipulate the store entry, not a fragment file the store supersedes.

func writeStoreDoc(t *testing.T, dir string, doc storeDoc) {
	t.Helper()
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal store: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, storeFileName), append(body, '\n'), 0600); err != nil {
		t.Fatalf("write store: %v", err)
	}
}

func setStoreEntryEncoded(t *testing.T, dir, name, encoded string) {
	t.Helper()
	doc := loadStore(dir)
	doc.Entries[storeEntryKeyFor(name)] = encoded
	writeStoreDoc(t, dir, doc)
}

// sealStoreEntry stores plain as the sealed store entry for name, the
// store-merge shape of a fragment holding plain.
func sealStoreEntry(t *testing.T, dir, name string, plain []byte) {
	t.Helper()
	sealed, err := sealState(plain)
	if err != nil {
		t.Fatalf("seal %s: %v", name, err)
	}
	setStoreEntryEncoded(t, dir, name, base64.StdEncoding.EncodeToString(sealed))
}

func storeEntryBlob(t *testing.T, dir, name string) []byte {
	t.Helper()
	encoded, present := loadStore(dir).Entries[storeEntryKeyFor(name)]
	if !present {
		t.Fatalf("store has no %s entry", name)
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("store %s entry is not base64: %v", name, err)
	}
	return blob
}

// --- file helpers --------------------------------------------------------

func TestWriteSealedStateRoundTrip(t *testing.T) {
	dir := tempDirRetry(t)
	path := filepath.Join(dir, ".c2")
	want := []byte("-----BEGIN EC PRIVATE KEY-----\nabc\n")

	if err := writeSealedState(path, want); err != nil {
		t.Fatalf("write: %v", err)
	}

	// The write lands in the store, not a fragment file: no .c2 on
	// disk, and the store bytes must not contain the plaintext.
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("fragment file exists after store write (err=%v)", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, storeFileName))
	if err != nil {
		t.Fatalf("read store back: %v", err)
	}
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatalf("the store on disk still holds the key:\n%s", raw)
	}
	blob := storeEntryBlob(t, dir, ".c2")
	if strings.HasPrefix(string(blob), legacyStateSealPrefix) || looksLikePlaintextState(blob) {
		t.Fatalf("the entry is not sealed in the current form")
	}
	if got, ok := unsealState(blob); !ok || string(got) != string(want) {
		t.Fatalf("store entry does not unseal to the value: ok=%v", ok)
	}

	// Permissions: owner only. On Windows Go's chmod only toggles the read-only
	// bit, so the mode is checked where the mode means something.
	st, err := os.Stat(filepath.Join(dir, storeFileName))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if runtime.GOOS != "windows" {
		if st.Mode().Perm() != 0600 {
			t.Fatalf("mode is %v, want 0600", st.Mode().Perm())
		}
	}

	got, ok := readStateFile(path)
	if !ok {
		t.Fatalf("readStateFile failed")
	}
	if string(got) != string(want) {
		t.Fatalf("readStateFile returned the wrong bytes")
	}
}

// An install that predates the seal has plaintext on disk. Reading it must
// work, and the read must upgrade the file in place -- deleting it would rotate
// the identity and invalidate every client.
func TestReadStateFileMigratesPlaintext(t *testing.T) {
	dir := tempDirRetry(t)
	path := filepath.Join(dir, ".c4")
	plain := []byte("12345678-1234-1234-1234-123456789abc\n")
	if err := os.WriteFile(path, plain, 0600); err != nil {
		t.Fatalf("seed: %v", err)
	}

	got, ok := readStateFile(path)
	if !ok {
		t.Fatalf("readStateFile rejected a plaintext file")
	}
	if string(got) != string(plain) {
		t.Fatalf("readStateFile changed the value")
	}

	// The plaintext fragment must now be gone, migrated into the
	// store as a sealed entry; the UUID is not readable on disk.
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("plaintext fragment still on disk after migration (err=%v)", err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, storeFileName))
	if strings.Contains(string(raw), "12345678") {
		t.Fatalf("the UUID is still readable on disk")
	}
	blob := storeEntryBlob(t, dir, ".c4")
	if strings.HasPrefix(string(blob), legacyStateSealPrefix) || looksLikePlaintextState(blob) {
		t.Fatalf("the migrated entry is not sealed in the current form")
	}
	if got, ok := unsealState(blob); !ok || string(got) != string(plain) {
		t.Fatalf("migrated entry does not unseal to the plaintext: ok=%v", ok)
	}

	// And a second read still returns the same value.
	again, ok := readStateFile(path)
	if !ok || string(again) != string(plain) {
		t.Fatalf("second read returned %q", again)
	}
}

func TestReadStateFileMissing(t *testing.T) {
	if _, ok := readStateFile(filepath.Join(tempDirRetry(t), "nope")); ok {
		t.Fatalf("a missing file reported ok")
	}
}

func TestWriteSealedStateIsAtomic(t *testing.T) {
	// A half-written state file is worse than a missing one: the missing one is
	// regenerated, the half-written one is not. The write goes through a temp
	// file and a rename, so a reader never sees a partial file.
	dir := tempDirRetry(t)
	path := filepath.Join(dir, ".c3")

	if err := writeSealedState(path, []byte("first")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := writeSealedState(path, []byte("second")); err != nil {
		t.Fatalf("rewrite: %v", err)
	}

	got, ok := readStateFile(path)
	if !ok || string(got) != "second" {
		t.Fatalf("after rewrite got %q", got)
	}

	// No temp files left behind.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != ".c3" {
			t.Fatalf("leftover file: %s", e.Name())
		}
	}
}

// The upgrade that matters: a deployment whose state was written by an older
// build ("enc:v2:" + base64) must load with the identity byte-for-byte
// unchanged, and the file must be rewritten markerless on that first read --
// .c4/.c5 are otherwise rewritten only when the identity itself changes, so
// waiting for the next write would leave the marker on disk indefinitely.
func TestReadStateFileMigratesLegacySealed(t *testing.T) {
	dir := tempDirRetry(t)
	path := filepath.Join(dir, ".c5")
	plain := []byte("# state v1\nidentity-bytes\n")

	// Build the legacy form exactly as the old writer did: the same raw
	// blob, base64-wrapped behind the prefix.
	blob, err := sealState(plain)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	legacy := []byte(legacyStateSealPrefix + base64.StdEncoding.EncodeToString(blob))
	if err := os.WriteFile(path, legacy, 0600); err != nil {
		t.Fatalf("seed legacy: %v", err)
	}

	got, ok := readStateFile(path)
	if !ok || !bytes.Equal(got, plain) {
		t.Fatalf("legacy file did not load unchanged: ok=%v got=%q", ok, got)
	}
	raw, _ := os.ReadFile(path)
	if strings.HasPrefix(string(raw), legacyStateSealPrefix) {
		t.Fatalf("legacy marker still on disk after read")
	}
	if again, ok := readStateFile(path); !ok || !bytes.Equal(again, plain) {
		t.Fatalf("migrated file did not read back: ok=%v got=%q", ok, again)
	}
}

// A damaged current-form file must be reported as damage, not washed into a
// fresh seal of the garbage (the L13 invariant, now without a marker to
// recognise damage by: non-text bytes that fail the tag check are damage,
// because every plaintext state format is text).
func TestReadStateFileDamagedRawSealed(t *testing.T) {
	dir := tempDirRetry(t)
	path := filepath.Join(dir, ".c4")
	sealed, err := sealState([]byte("12345678-1234-4333-8444-123456789abc\n"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	sealed[0] = 0x00 // deterministic non-text byte: damage, not plaintext
	sealed[len(sealed)-1] ^= 0x01
	if err := os.WriteFile(path, sealed, 0600); err != nil {
		t.Fatalf("seed damaged: %v", err)
	}
	if got, ok := readStateFile(path); ok {
		t.Fatalf("damaged sealed file read as ok: %q", got)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(after, sealed) {
		t.Fatalf("damaged file was rewritten (washed)")
	}

	// Truncated to below nonce+tag: same verdict, bytes untouched.
	truncated := sealed[:20]
	if err := os.WriteFile(path, truncated, 0600); err != nil {
		t.Fatalf("seed truncated: %v", err)
	}
	if _, ok := readStateFile(path); ok {
		t.Fatalf("truncated sealed file read as ok")
	}
	after, _ = os.ReadFile(path)
	if !bytes.Equal(after, truncated) {
		t.Fatalf("truncated file was rewritten (washed)")
	}
}

// A markerless blob whose last byte is '\r', copied through an editor
// that appended "\n", must lose only the "\n" -- stripping "\r\n"
// truncates the ciphertext and the tag fails (this was a 1-in-256
// flake in TestUnsealEnvDualRead).
func TestUnsealEnvBlobEndingInCR(t *testing.T) {
	plain := []byte("API_PATH=zhkarc\n")
	for i := 0; i < 100000; i++ {
		// sealEnv writes the markerless raw blob now.
		blob, err := sealEnv(plain)
		if err != nil {
			t.Fatalf("sealEnv: %v", err)
		}
		if blob[len(blob)-1] != '\r' {
			continue
		}
		if got, ok := unsealEnv(append(append([]byte{}, blob...), '\n')); !ok ||
			string(got) != string(plain) {
			t.Fatalf("CR-ending blob with trailing newline did not open: ok=%v", ok)
		}
		if got, ok := unsealEnv(append(append([]byte{}, blob...), '\r', '\n')); !ok ||
			string(got) != string(plain) {
			t.Fatalf("CR-ending blob with trailing CRLF did not open: ok=%v", ok)
		}
		return
	}
	t.Fatal("no CR-ending blob in 100000 seals")
}

// Store merge: a fragment written by an older build migrates into
// driftline-store.json on first read with identity unchanged, writes
// land in the store only, and a store entry wins over the retained
// fragment.
func TestStoreMergeDualRead(t *testing.T) {
	dir := tempDirRetry(t)
	idPath := filepath.Join(dir, ".c4")
	identity := []byte("11111111-2222-3333-4444-555555555555\n")
	sealed, err := sealState(identity)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if err := os.WriteFile(idPath, sealed, 0600); err != nil {
		t.Fatal(err)
	}
	got, ok := readStateFile(idPath)
	if !ok || !bytes.Equal(got, identity) {
		t.Fatalf("fragment read = %q ok=%v", got, ok)
	}
	if _, err := os.Stat(filepath.Join(dir, storeFileName)); err != nil {
		t.Fatalf("store not created on migration: %v", err)
	}
	if _, err := os.Stat(idPath); !os.IsNotExist(err) {
		t.Fatalf("legacy fragment not removed after migration")
	}
	// Store wins even if a fragment reappears with a different
	// identity, and the reappeared fragment is removed again.
	other, _ := sealState([]byte("99999999-8888-7777-6666-555555555555\n"))
	if err := os.WriteFile(idPath, other, 0600); err != nil {
		t.Fatal(err)
	}
	got, ok = readStateFile(idPath)
	if !ok || !bytes.Equal(got, identity) {
		t.Fatalf("store did not win: %q ok=%v", got, ok)
	}
	if _, err := os.Stat(idPath); !os.IsNotExist(err) {
		t.Fatalf("reappeared legacy fragment not removed")
	}
	// Fresh write with no fragment at all lands in the store.
	keyPath := filepath.Join(dir, ".c2")
	if err := writeSealedState(keyPath, []byte("key-material")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("fragment file created despite store write")
	}
	got, ok = readStateFile(keyPath)
	if !ok || string(got) != "key-material" {
		t.Fatalf("store-only read = %q ok=%v", got, ok)
	}
}
