// Fetched seal key prototype tests (harden round 1, staging only).
//
// The default is unchanged: with no STATE_SEAL_KEY in the environment the
// constant key seals and unseals exactly as before. These tests prove the
// three prototype properties and the two failure modes:
//  1. a fetched-key blob does NOT open under the public constant alone
//     (the 40-line decode from red round 1 / R6 stops working);
//  2. a constant-sealed file still reads once a fetched key is supplied,
//     and the read upgrades it to the fetched key (migration);
//  3. a malformed key value is ignored, never fatal.
package main

import (
	"os"
	"path/filepath"
	"testing"
)

const fetchedTestKeyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func setSealKeyEnv(t *testing.T, v string) {
	t.Helper()
	if v == "" {
		t.Setenv(stateSealKeyEnv, "")
	} else {
		t.Setenv(stateSealKeyEnv, v)
	}
}

func TestFetchedKeyBlobDoesNotOpenUnderConstant(t *testing.T) {
	setSealKeyEnv(t, fetchedTestKeyHex)
	sealed, err := sealState([]byte("reality-private-key-material"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	// The constant-only decode -- the R6 attack -- must fail.
	blob := sealed // current form: the file is the raw blob, no marker
	if _, ok := unsealStateWithKey(blob, stateSealKey()); ok {
		t.Fatalf("fetched-key blob opened under the public constant")
	}
	// And the normal path (fetched key present) still opens it.
	if got, ok := unsealState(sealed); !ok || string(got) != "reality-private-key-material" {
		t.Fatalf("unseal with fetched key failed: ok=%v got=%q", ok, got)
	}
}

func TestFetchedKeyMigrationKeepsIdentity(t *testing.T) {
	dir := tempDirRetry(t)
	path := filepath.Join(dir, ".c5")
	plain := []byte("# state v1\nidentity-bytes\n")

	// Old deployment: sealed under the constant.
	setSealKeyEnv(t, "")
	if err := writeSealedState(path, plain); err != nil {
		t.Fatalf("write (constant): %v", err)
	}

	// New deployment: fetched key supplied. The old file must still read...
	setSealKeyEnv(t, fetchedTestKeyHex)
	got, ok := readStateFile(path)
	if !ok || string(got) != string(plain) {
		t.Fatalf("old constant-sealed file did not read under fetched key: ok=%v got=%q", ok, got)
	}
	// ...and that read must already have upgraded it to the fetched key,
	// so the constant alone can no longer open the file on disk. (The
	// upgrade used to wait for the next write; readStateFile now rewrites
	// a fallback-key file on read, same as a legacy-format file.)
	raw, _ := os.ReadFile(path)
	blob := raw
	if _, ok := unsealStateWithKey(blob, stateSealKey()); ok {
		t.Fatalf("rewritten file still opens under the public constant")
	}
	// The service itself still reads it.
	if got, ok := readStateFile(path); !ok || string(got) != string(plain) {
		t.Fatalf("rewritten file did not read back: ok=%v got=%q", ok, got)
	}
}

func TestFetchedKeyFallbackWhenFetchFails(t *testing.T) {
	// No key supplied (fetch failed / never configured): behaviour is
	// exactly the old behaviour -- constant seals, constant opens.
	setSealKeyEnv(t, "")
	sealed, err := sealState([]byte("x"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if got, ok := unsealState(sealed); !ok || string(got) != "x" {
		t.Fatalf("constant fallback broken: ok=%v got=%q", ok, got)
	}
}

func TestFetchedKeyMalformedIgnored(t *testing.T) {
	for _, bad := range []string{
		"short",
		"zz112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		"00112233445566778899aabbccddeeff00112233445566778899aabbccddeef",    // 63 chars
		"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00", // 66 chars
	} {
		setSealKeyEnv(t, bad)
		if _, ok := fetchedSealKey(); ok {
			t.Fatalf("malformed key %q was accepted", bad)
		}
		sealed, err := sealState([]byte("x"))
		if err != nil {
			t.Fatalf("seal with bad key %q: %v", bad, err)
		}
		// Sealed under the constant, so it must still open with no key.
		setSealKeyEnv(t, "")
		if got, ok := unsealState(sealed); !ok || string(got) != "x" {
			t.Fatalf("bad key %q changed the seal: ok=%v got=%q", bad, ok, got)
		}
	}
}

func TestSealKeyEnvIsScrubbed(t *testing.T) {
	found := false
	for _, p := range sensitivePrefixes {
		if p == stateSealKeyEnv {
			found = true
		}
	}
	if !found {
		t.Fatalf("%s is not in sensitivePrefixes: the fetched key would survive in /proc/PID/environ", stateSealKeyEnv)
	}
}
