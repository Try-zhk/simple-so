package main

// Manifest signature check for the net module supply path.
// releaseKeys is empty until the signing ceremony fills it (see
// docs/abi-v1.md sibling runbook in the night-build ledger):
// while empty, the manifest digest is trusted on hash alone and
// the console log says so plainly. Once a key is configured, a
// missing or invalid signature refuses the manifest outright --
// verify-if-present becomes fail-closed with no code change.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var releaseKeys []string

// envelopeInt64 is a manifest envelope integer in the one
// spelling every segment accepts: a plain decimal integer
// inside the JS safe-integer range. The py launcher refuses
// integral floats (type(counter) is not int: 5.0/1e3 out),
// the node launcher refuses magnitudes past 2^53-1
// (Number.isSafeInteger), and bool version is out in node/Go
// (py's True==1 is the outlier). fix6's flexInt64 accepted
// 1.0/5.0/1e3 in Go on the mistaken premise both launchers
// did (hunt8 team15 P3-4), splitting the segments on a
// manifest the py launcher had already rejected. The signer
// only ever produces plain integers, so strictness costs
// nothing and unifies the口径.
type envelopeInt64 int64

// maxEnvelopeCounter is the JS safe-integer ceiling every
// segment shares: envelope counters, the launcher floor and
// the net record all live inside it, so a value past it is
// poison wherever it appears (hunt9 team15 P3-5).
const maxEnvelopeCounter = int64(9007199254740991)

func (f *envelopeInt64) UnmarshalJSON(raw []byte) error {
	s := strings.TrimSpace(string(raw))
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > maxEnvelopeCounter || n < -maxEnvelopeCounter {
		return fmt.Errorf("not a plain safe envelope integer: %s", s)
	}
	*f = envelopeInt64(n)
	return nil
}

// exactJSONFields decodes a JSON object keeping keys
// verbatim. Struct decoding is case-insensitive, so
// {"Version":1} or {"version":2,"Version":1} used to verify
// in Go while both launchers read the exact key and refuse
// (hunt9 team15 P3-4). Exact-key extraction is the launcher
// 口径: a case-variant key is just an unknown extra field,
// and exact duplicates keep last-wins like py/node.
func exactJSONFields(raw []byte) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, false
	}
	return fields, true
}

func exactEnvelopeInt(fields map[string]json.RawMessage,
	key string) (envelopeInt64, bool) {
	raw, ok := fields[key]
	if !ok {
		return 0, false
	}
	var n envelopeInt64
	if json.Unmarshal(raw, &n) != nil {
		return 0, false
	}
	return n, true
}

func exactJSONString(fields map[string]json.RawMessage,
	key string) (string, bool) {
	raw, ok := fields[key]
	if !ok {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// verifyManifest returns true when the manifest may be trusted:
// no keys configured (hash-only era, declared), or a valid,
// unexpired ed25519 signature from a configured key.
func verifyManifest(raw, sigRaw []byte) bool {
	if len(releaseKeys) == 0 {
		return true
	}
	envFields, ok := exactJSONFields(raw)
	if !ok {
		return false
	}
	version, okV := exactEnvelopeInt(envFields, "version")
	envKeyID, okK := exactJSONString(envFields, "key_id")
	counter, okC := exactEnvelopeInt(envFields, "rollback_counter")
	expires, okE := exactEnvelopeInt(envFields, "expires_at")
	_, hasAssets := envFields["assets"]
	sigFields, ok := exactJSONFields(sigRaw)
	if !ok {
		return false
	}
	alg, okA := exactJSONString(sigFields, "alg")
	sigKeyID, okSK := exactJSONString(sigFields, "key_id")
	sigText, okS := exactJSONString(sigFields, "signature")
	if !okV || !okK || !okC || !okE || !hasAssets ||
		!okA || !okSK || !okS {
		return false
	}
	if version != 1 || alg != "ed25519" ||
		envKeyID == "" || sigKeyID != envKeyID ||
		counter <= 0 || expires <= 0 ||
		time.Now().Unix() > int64(expires) {
		return false
	}
	signature, err := base64.StdEncoding.DecodeString(
		strings.TrimSpace(sigText))
	if err != nil || len(signature) != ed25519.SignatureSize {
		return false
	}
	// A malformed configured key (bad base64, wrong length)
	// is skipped, never fatal: one mistyped key during
	// rotation must not brick verification for the good keys
	// behind it.
	for _, encoded := range releaseKeys {
		pub, err := base64.StdEncoding.DecodeString(
			strings.TrimSpace(encoded))
		if err != nil || len(pub) != ed25519.PublicKeySize {
			continue
		}
		// key_id binds the verifying key's fingerprint, same
		// derivation as the launchers: a renamed/impersonated
		// id refuses even with a valid signature.
		sum := sha256.Sum256(pub)
		if envKeyID != "driftline-release-128mb-"+hex.EncodeToString(sum[:])[:12] {
			continue
		}
		if ed25519.Verify(ed25519.PublicKey(pub), raw, signature) {
			return true
		}
	}
	return false
}
