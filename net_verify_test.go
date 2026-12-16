package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func TestVerifyManifest(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	sum := sha256.Sum256(pub)
	keyID := "driftline-release-128mb-" + hex.EncodeToString(sum[:])[:12]
	raw, _ := json.Marshal(map[string]interface{}{
		"version": 1, "key_id": keyID,
		"rollback_counter": time.Now().Unix(),
		"expires_at":       time.Now().Add(time.Hour).Unix(),
		"assets":           map[string]string{},
	})
	sig, _ := json.Marshal(map[string]string{
		"alg": "ed25519", "key_id": keyID,
		"signature": base64.StdEncoding.EncodeToString(
			ed25519.Sign(priv, raw)),
	})
	old := releaseKeys
	defer func() { releaseKeys = old }()
	releaseKeys = nil
	if !verifyManifest(raw, nil) {
		t.Fatal("hash-only era must pass (declared unsigned)")
	}
	releaseKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	if !verifyManifest(raw, sig) {
		t.Fatal("valid signature refused")
	}
	if verifyManifest(raw, nil) {
		t.Fatal("missing signature accepted with keys configured")
	}
	tampered := append([]byte{}, raw...)
	tampered[10] ^= 1
	if verifyManifest(tampered, sig) {
		t.Fatal("tampered manifest accepted")
	}
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	badSig, _ := json.Marshal(map[string]string{
		"alg": "ed25519", "key_id": keyID,
		"signature": base64.StdEncoding.EncodeToString(
			ed25519.Sign(otherPriv, raw)),
	})
	if verifyManifest(raw, badSig) {
		t.Fatal("wrong-key signature accepted")
	}
}
