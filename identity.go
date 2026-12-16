package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

// resolveStableUUID returns the node identity. The UUID is
// also the HY2 password and the VMess id, so it must be a
// secret: the old derivation, SHA-256("ip|"+public address)
// with no salt, let anyone who knew the public IP:port
// recompute it offline and connect without the subscription
// (hunt7 team 20, P1).
//
// Order, highest priority first:
//
//  1. UUID / UID / TUUID / PASSWORD / PROXY_PASSWORD from the environment.
//     An operator who sets one has decided the value; nothing overrides it.
//
//  2. The file on disk (.c4), unless it holds a legacy
//     predictable value (below): an operator-chosen or
//     already-rotated identity is kept verbatim, so stock
//     deployments that already run a random UUID never churn.
//
//  3. Minted from the REALITY private key (HMAC, label
//     "node-uuid"): the key is crypto/rand per deployment,
//     sealed in .c5 and never published, so the identity is
//     unguessable from outside yet stable -- losing the
//     identity entry re-derives the same value, and only losing .c5 (which
//     already changes pbk/sid/spx and breaks every imported
//     client anyway) moves it. With no keypair available
//     (unit-test states, key minting failure) an independent
//     crypto/rand UUID is minted and persisted instead; the
//     predictable legacy seed is the last resort only when
//     even crypto/rand fails, because a predictable identity
//     still serves nodes while no identity bricks them.
//
// Stock migration, declared: a disk value equal to a legacy
// derivation for any address/host still visible to this
// deployment (current primary, shadowed alloc candidates,
// spelling variants, the constant host seed -- see
// legacySeedCandidates) is rotated once to the minted value
// and persisted, case-insensitively: clients parse UUIDs
// case-insensitively, so an upper-case copy of the legacy
// value is the same predictable HY2 password (hunt8
// team05/team20). The server never bricks -- it boots and
// publishes a fresh subscription -- but already-imported
// clients carry the old UUID (HY2 password included) and
// must re-import once, the same one-time cost the
// obfs-password re-derivation charged. A legacy value
// derived from an address the deployment no longer has at
// all cannot be recognised and is kept. An explicit env
// value is still the operator's decision and is kept, but
// reviving a legacy value that way is warned loudly on
// every boot instead of silently undoing the rotation; the
// disk copy it writes rotates once the env value is removed.
func (s *runtimeState) resolveStableUUID() string {
	idPath := s.statePath("machine.id")

	for _, k := range []string{"UUID", "UID", "TUUID", "PASSWORD", "PROXY_PASSWORD"} {
		if v := s.getEnv(k, ""); len(v) >= 8 {
			// The value becomes the node identity verbatim: VLESS uuid,
			// HY2 password and VMess id all carry it, and clients validate
			// the shape. An operator who typed a password or a truncated
			// string here used to get it written to .c4 and published as-is,
			// and the failure only surfaced later, far away, when sing-box
			// refused the config. Reject the shape here instead and fall
			// through to the file / derived identity, with a debug line
			// saying which key was ignored.
			if !isValidUUIDv4(v) {
				debugf("ignoring %s: not a v4 UUID, falling back", k)
				continue
			}
			if s.isLegacyPredictableUUID(v) {
				// Operator value kept (declared tradeoff),
				// never silently: this exact value is
				// recomputable from the public address, and
				// pasting the pre-rotation UUID back to
				// avoid re-importing clients is the natural
				// way the rotation gets undone (hunt8
				// team20 P2-3). The value itself is not
				// logged.
				operatorWarnf("configured node identity in %s is derivable from the public address; anyone who knows the address can recompute it -- remove %s (or set a random UUID) and re-import the subscription on clients", k, k)
			}
			if err := writeSealedState(idPath, []byte(v+"\n")); err != nil {
				operatorWarnf("identity file could not be written (%v); the configured identity is in use for this run but will not be remembered", err)
			}
			return v
		}
	}

	// Whatever valid identity is on disk wins. Shape is
	// checked, not just length: a malformed value an old
	// boot (or a damaged/plaintext file) left behind used
	// to become the node identity verbatim and only fail
	// later, far away, when clients/sing-box rejected it.
	// An invalid disk value falls through to derivation
	// below, which overwrites it -- self-heal, stable from
	// the next boot on.
	if raw, ok := readStateFile(idPath); ok {
		if txt := strings.TrimSpace(string(raw)); isValidUUIDv4(txt) {
			if !s.isLegacyPredictableUUID(txt) {
				return txt
			}
			// Stock rotation: this value is recomputable
			// from the public address, and it is the HY2
			// password. Rotate once to a secret-derived
			// identity; the subscription republishes with
			// the new value, imported clients re-import
			// once. The minted value is stable (private-key
			// HMAC), so even if persisting it fails the
			// next boot rotates to the same value instead
			// of churning.
			uid := s.mintNodeUUID()
			if err := writeSealedState(idPath, []byte(uid+"\n")); err != nil {
				operatorWarnf("identity file could not be written (%v); the rotated identity is in use for this run but will not be remembered", err)
			}
			operatorWarnf("node identity was derivable from the public address and has been rotated once; re-import the subscription on clients")
			return uid
		} else if txt != "" {
			operatorWarnf("stored node identity is not a valid UUID; deriving a fresh identity")
		}
	}

	uid := s.mintNodeUUID()
	if err := writeSealedState(idPath, []byte(uid+"\n")); err != nil {
		operatorWarnf("identity file could not be written (%v); a fresh identity will be derived next start and imported clients will break", err)
	}
	return uid
}

// legacyIdentitySeed reproduces the pre-fix identity seed for
// the current address/host, for recognising stock values
// that are computable offline. It must never mint a new
// identity again except as the crypto/rand-failure last
// resort in mintNodeUUID.
func (s *runtimeState) legacyIdentitySeed() string {
	if ip := s.primaryIP(); ip != "" {
		return "ip|" + ip
	}
	var parts []string
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil {
			if t := strings.TrimSpace(string(b)); t != "" {
				parts = append(parts, t)
				break
			}
		}
	}
	if host, err := os.Hostname(); err == nil && host != "" {
		parts = append(parts, host)
	}
	seed := strings.Join(parts, "|")
	if seed == "" {
		seed = "app-runtime-stable-seed"
	}
	return "host|" + seed
}

// isLegacyPredictableUUID reports whether txt is a value the
// old unsalted derivation would have produced for this
// deployment. Comparison is case-insensitive (an upper-case
// copy pasted from a client export is the same identity to
// every client), and the seed set is every candidate the
// old code could have used that is still visible -- not
// just today's primary address (hunt8 team05 P2-3 /
// team20 P2-3).
func (s *runtimeState) isLegacyPredictableUUID(txt string) bool {
	lowered := strings.ToLower(strings.TrimSpace(txt))
	for _, seed := range s.legacySeedCandidates() {
		if lowered == uuidFromSeed(seed) {
			return true
		}
	}
	return false
}

// legacySeedCandidates enumerates every seed the pre-fix
// derivation could have minted from inputs still visible:
// the current seed, every alloc-candidate env spelling
// (shadowed candidates included -- the minting address may
// still be in env behind a higher-priority one), NODE_HOST,
// local interface addresses, address spelling variants
// (case, trailing dot, IPv6 compressed/expanded), and the
// host-seed family including the constant
// host|app-runtime-stable-seed stock value (same on every
// deployment that ever minted without machine-id/hostname).
func (s *runtimeState) legacySeedCandidates() []string {
	seen := map[string]bool{}
	var out []string
	var add func(seed string)
	add = func(seed string) {
		if seed == "" || seen[seed] {
			return
		}
		seen[seed] = true
		out = append(out, seed)
		if lowered := strings.ToLower(seed); lowered != seed {
			add(lowered)
		}
	}
	add(s.legacyIdentitySeed())
	add("host|app-runtime-stable-seed")

	addAddress := func(raw string) {
		v := cleanAllocCandidate(raw)
		if v == "" {
			return
		}
		variants := []string{v, strings.TrimSuffix(v, "."),
			strings.TrimSuffix(v, ".") + "."}
		if ip := net.ParseIP(strings.TrimSuffix(v, ".")); ip != nil {
			variants = append(variants, ip.String())
			if ip.To4() == nil {
				// Expanded IPv6 spelling.
				parts := make([]string, 8)
				b := ip.To16()
				for i := 0; i < 8; i++ {
					parts[i] = fmt.Sprintf("%04x",
						uint16(b[2*i])<<8|uint16(b[2*i+1]))
				}
				variants = append(variants, strings.Join(parts, ":"))
			}
		}
		for _, variant := range variants {
			add("ip|" + variant)
		}
	}
	for _, k := range allocCandidateKeys {
		addAddress(s.getEnv(k, ""))
	}
	addAddress(s.getEnv("NODE_HOST", ""))
	if ip := s.primaryIP(); ip != "" {
		addAddress(ip)
	}
	for _, addr := range localAddrs() {
		addAddress(addr)
	}

	// Host-seed family: machine-id and/or hostname in every
	// combination the old join could produce.
	machineID := ""
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil {
			if t := strings.TrimSpace(string(b)); t != "" {
				machineID = t
				break
			}
		}
	}
	host, _ := os.Hostname()
	for _, parts := range [][]string{
		{machineID}, {host}, {machineID, host},
	} {
		var kept []string
		for _, part := range parts {
			if part != "" {
				kept = append(kept, part)
			}
		}
		if len(kept) > 0 {
			add("host|" + strings.Join(kept, "|"))
		}
	}
	return out
}

// mintNodeUUID creates a secret node identity: HMAC of the
// REALITY private key when a keypair is available (loading
// or minting it here, before initConfig's own call, which
// then no-ops), else an independent crypto/rand UUID. The
// legacy seed is reached only if crypto/rand itself fails.
func (s *runtimeState) mintNodeUUID() string {
	if s.privateKey == "" && s.runtimeDir != "" {
		// A minting failure here is not fatal to identity:
		// initConfig retries ensureRealityKeypair and aborts
		// there if the keypair truly cannot be made.
		_ = s.ensureRealityKeypair()
	}
	if s.privateKey != "" {
		return uuidFromBytes(s.keyHMAC("node-uuid"))
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err == nil {
		return uuidFromBytes(raw[:])
	}
	return uuidFromSeed(s.legacyIdentitySeed())
}

// uuidFromBytes shapes the first 16 bytes as a v4 UUID.
func uuidFromBytes(raw []byte) string {
	var b [16]byte
	copy(b[:], raw)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// isValidUUIDv4 reports whether v is a well-formed version-4 UUID:
// 8-4-4-4-12 hex digits, a version nibble of 4 and a variant nibble of
// 8, 9, a or b. This is the shape uuidFromSeed produces and the shape
// clients validate, so it is the shape the environment branch must demand
// too -- see resolveStableUUID.
func isValidUUIDv4(v string) bool {
	if len(v) != 36 {
		return false
	}
	for i, c := range []byte(v) {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '4' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'A' && c != 'b' && c != 'B' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}

// primaryIP is the address the identity is derived from on first boot.
func (s *runtimeState) primaryIP() string {
	if v := s.panelIP(); v != "" {
		return v
	}
	return hostIP()
}

// uuidFromSeed builds a UUID-shaped string from a seed. It
// survives only to recognise legacy predictable identities
// (and as the crypto/rand-failure last resort); new
// identities come from mintNodeUUID.
//
// The version and variant bits are set so the result is a well-formed v4 UUID:
// clients validate the shape, and a string that merely looks like one is
// rejected by some of them.
func uuidFromSeed(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	sum[6] = (sum[6] & 0x0f) | 0x40
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// ============================================================================
// Crypto & TLS Provisioning
// ============================================================================

// validRealityKeypair reports whether k/v are a matching
// X25519 pair in the raw-url base64 spelling this server
// mints and publishes.
func validRealityKeypair(k, v string) bool {
	privBytes, err := base64.RawURLEncoding.DecodeString(k)
	if err != nil || len(privBytes) != 32 {
		return false
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(pubBytes) != 32 {
		return false
	}
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return false
	}
	return string(priv.PublicKey().Bytes()) == string(pubBytes)
}

// validSpxValue: the spider path is hex this server derives;
// anything else in sealed state is residue, not a value to
// publish.
func validSpxValue(v string) bool {
	if len(v) > 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			continue
		}
		return false
	}
	return len(v) > 0
}

// ensureRealityKeypair loads the REALITY keypair from sealed state, or mints
// one with crypto/rand and seals it.
//
// It runs on a normal boot from resolveStableUUID/initConfig, so the
// node identity and subscription path can be seeded from the private
// key, and again from ensureKeysAndCerts, which adds the
// short id, the spider path and the certificate. The second call is a no-op
// when the first already filled the fields. A failure to generate (crypto/rand
// failing) is an error, not a fallback: without a keypair there is no REALITY
// node and no seeded subscription path, so the start aborts. A failure to
// write the sealed file is tolerated the same way the old code tolerated it
// -- the keys live in memory for this boot, and the next boot mints fresh
// ones.
func (s *runtimeState) ensureRealityKeypair() error {
	if s.privateKey != "" && s.publicKey != "" {
		return nil
	}
	settingsPath := s.statePath("state.dat")
	if raw, ok := readStateFile(settingsPath); ok {
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) > 0 {
			if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[len(lines)-1])); err == nil {
				var kv map[string]string
				if json.Unmarshal(dec, &kv) == nil && kv["k"] != "" && kv["v"] != "" {
					// Validate the pair, not just presence:
					// both halves must be 32-byte X25519
					// keys and v must be k's public half.
					// A malformed/mismatched kv used to
					// become the REALITY identity and fail
					// only at engine/client handshake time.
					// Invalid: fall through to minting,
					// which overwrites the sealed state.
					if validRealityKeypair(kv["k"], kv["v"]) {
						s.privateKey = kv["k"]
						s.publicKey = kv["v"]
						if len(kv["s"]) == 16 && isLowerHex(kv["s"]) {
							s.shortID = kv["s"]
						}
						if len(kv["x"]) >= 8 && validSpxValue(kv["x"]) {
							s.spx = kv["x"]
						}
					} else {
						operatorWarnf("stored REALITY keypair is malformed; minting a fresh keypair")
					}
				}
			}
		}
	}

	if s.privateKey == "" || s.publicKey == "" {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		s.privateKey = base64.RawURLEncoding.EncodeToString(priv.Bytes())
		s.publicKey = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
		blob, err := json.Marshal(map[string]string{"k": s.privateKey, "v": s.publicKey})
		if err != nil {
			return err
		}
		enc := "# state v1\n" + base64.StdEncoding.EncodeToString(blob) + "\n"
		if err := writeSealedState(settingsPath, []byte(enc)); err != nil {
			// Tolerated (the keys work for this boot) but never
			// silent: next boot mints a fresh keypair and every
			// imported client breaks, so the operator must hear
			// about it now, not after the restart.
			operatorWarnf("server identity state could not be written (%v); a fresh keypair will be minted next start and imported clients will break", err)
		}
	}
	return nil
}

// validManualSubPath is the console's API_PATH validation,
// applied to the environment-direct value too: charset and
// segment shape, no cover/admin/ws/health first segment, and
// no collision with the secret door in either direction
// (nested under it or containing it). WS channel paths are
// checked live so channel forms reserve their own routes.
func (s *runtimeState) validManualSubPath(p string) bool {
	if p == "" || len(p) > 128 || strings.Contains(p, "//") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '-' || c == '_' ||
				c == '.' || c == '~' {
				continue
			}
			return false
		}
	}
	first := strings.Split(p, "/")[0]
	switch first {
	case "admin", "api", "media", "gallery", "assets", "spectate",
		"leaderboard", "about", "health", "healthz", "ping", "ws",
		"favicon.ico", "robots.txt":
		return false
	}
	for _, wsPath := range adminReservedWSPaths(s) {
		wsFirst := strings.Split(strings.TrimLeft(wsPath, "/"), "/")[0]
		if first == wsFirst {
			return false
		}
	}
	if sp := strings.TrimPrefix(s.adminSecretPath(), "/"); sp != "" &&
		(p == sp || strings.HasPrefix(p, sp+"/") ||
			strings.HasPrefix(sp, p+"/")) {
		return false
	}
	// Webhook receiver path too (console validation already
	// checked it; env-direct API_PATH skipped it and could
	// shadow the receiver route).
	for _, hook := range adminReservedHookPaths(s) {
		if adminPathCollides("/"+p, hook) {
			return false
		}
	}
	return true
}

// subPathSeeded parses API_PATH_SEED: it returns (seeded, explicit), where
// explicit reports whether the operator set the variable at all. Unset or
// "0"/"false"/"no"/"off" means the documented fixed default path;
// "1"/"true"/"yes"/"on" means the derived per-deployment path.
func subPathSeeded(raw string) (seeded, explicit bool) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "":
		return false, false
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, true
	}
}

// derivedSubPath is the opt-in (API_PATH_SEED=1) subscription path: the first 16 hex digits of
// HMAC-SHA-256 keyed by the REALITY private key.
//
// The key matters, not the construction. The old construction keyed the HMAC
// with the UUID, and the UUID was SHA-256("ip|"+public IP) -- anyone who
// could reach the port already knew the IP, so they could recompute the
// UUID and then the path offline, no request needed. The private key is minted per
// deployment with crypto/rand, sealed into .c5, and only its public half ever
// leaves the machine, so the path is unguessable from outside -- a capability
// URL, not a public one. That is what lets the subscription stay
// unauthenticated by default: the path itself is the secret, 64 bits of it.
//
// Fallback: if the keypair is empty -- a runtimeState that never ran
// initConfig, which is what the unit tests build -- there is no
// per-deployment secret to key with, and the old UUID-keyed derivation is
// used so the service still answers; in production initConfig always
// mints the keypair before the path is derived, so this branch never
// runs there.
func (s *runtimeState) derivedSubPath() string {
	if s.privateKey != "" {
		key, err := base64.RawURLEncoding.DecodeString(s.privateKey)
		if err != nil || len(key) == 0 {
			key = []byte(s.privateKey)
		}
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("sub-path"))
		return hex.EncodeToString(mac.Sum(nil))[:16]
	}
	debugf("no reality keypair; deriving subscription path from UUID")
	mac := hmac.New(sha256.New, []byte(s.uuid+"|r|manifest"))
	mac.Write([]byte("p"))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

// keyHMAC is the shared construction for the values derived from the REALITY
// private key: HMAC-SHA-256 keyed by the key, over a distinct label per value.
// The key is minted per deployment with crypto/rand and never leaves the
// machine, so none of these is computable from the public IP the way the old
// UUID-keyed derivations were.
func (s *runtimeState) keyHMAC(label string) []byte {
	key, err := base64.RawURLEncoding.DecodeString(s.privateKey)
	if err != nil || len(key) == 0 {
		key = []byte(s.privateKey)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

// derivedShortID is the REALITY short id: 16 hex digits from the private key.
// Fallback (no keypair -- unit tests only) is the old UUID derivation.
func (s *runtimeState) derivedShortID() string {
	if s.privateKey != "" {
		return hex.EncodeToString(s.keyHMAC("short-id"))[:16]
	}
	sum := sha256.Sum256([]byte(s.uuid + "|sid"))
	return hex.EncodeToString(sum[:8])
}

// derivedSpx is the REALITY spx: 12 hex digits from the private key.
// Fallback (no keypair -- unit tests only) is the old UUID derivation.
func (s *runtimeState) derivedSpx() string {
	if s.privateKey != "" {
		return hex.EncodeToString(s.keyHMAC("spx"))[:12]
	}
	sum := sha256.Sum256([]byte(s.uuid + "|spx"))
	return hex.EncodeToString(sum[:6])
}

// derivedObfsPassword is the HY2 salamander password: 16 hex digits from the
// private key. Fallback (no keypair -- unit tests only) is the old UUID
// derivation. Unlike sid/spx it is not sealed in .c5: the keypair is stable
// across boots, so the derivation is stable too, and there is nothing to
// preserve across a keypair rotation anyway.
func (s *runtimeState) derivedObfsPassword() string {
	if s.privateKey != "" {
		return hex.EncodeToString(s.keyHMAC("obfs-password"))[:16]
	}
	sum := sha256.Sum256([]byte(s.uuid + "|obfs"))
	return hex.EncodeToString(sum[:])[:16]
}

func (s *runtimeState) ensureKeysAndCerts() error {
	if err := s.ensureRealityKeypair(); err != nil {
		return err
	}
	settingsPath := s.statePath("state.dat")

	//
	// An empty short_id plus fp=chrome plus a fixed spx=%2F is the default shape
	// of every deployment in this ecosystem, so one sample matches all of them.
	// Derive both from the REALITY private key, not from the UUID: the UUID
	// is SHA-256("ip|"+public IP), so the old derivation let anyone who knows
	// the IP compute sid and spx offline, without ever seeing the subscription.
	// Values already sealed in .c5 keep winning (below), so an existing
	// deployment keeps its sid/spx -- only a fresh keypair gets the new
	// derivation, which is the same no-rotation property the subscription
	// path has. The UUID is private-key HMAC as well
	// (resolveStableUUID); it is no longer IP-derivable.
	if len(s.shortID) != 16 || !isLowerHex(s.shortID) {
		s.shortID = s.derivedShortID()
	}
	if len(s.spx) < 8 || !validSpxValue(s.spx) {
		s.spx = s.derivedSpx()
	}
	if s.privateKey != "" && s.publicKey != "" {
		blob, err := json.Marshal(map[string]string{
			"k": s.privateKey, "v": s.publicKey, "s": s.shortID, "x": s.spx,
		})
		if err != nil {
			operatorWarnf("server identity state could not be encoded (%v); identity will not be remembered across restarts", err)
		} else {
			enc := "# state v1\n" + base64.StdEncoding.EncodeToString(blob) + "\n"
			if err := writeSealedState(settingsPath, []byte(enc)); err != nil {
				operatorWarnf("server identity state could not be written (%v); a fresh keypair will be minted next start and imported clients will break", err)
			}
		}
	}

	certFile := s.statePath("tls.crt")
	keyFile := s.statePath("tls.key")

	// Validate the pair for real, not just "the files exist and look big
	// enough". A truncated key, a corrupted certificate, or a key that does
	// not match the certificate all used to pass the size check and then
	// fail the engine start with "tls material unavailable". X509KeyPair
	// parses both PEM blocks and verifies the key matches the certificate;
	// anything it rejects is regenerated below, as a pair. (Expiry is
	// deliberately not a trigger: a clock that jumps forward would
	// otherwise rotate the pin out from under clients that already hold
	// it, while the old certificate works again once the clock is right.)
	needCert := true
	if certPEM, ok := readStateFile(certFile); ok {
		if keyPEM, ok := readStateFile(keyFile); ok {
			if _, err := tls.X509KeyPair(certPEM, keyPEM); err == nil {
				needCert = false
			}
		}
	}

	if needCert {
		if err := s.generateCert(certFile, keyFile); err != nil {
			// A certificate that cannot be generated must not take the
			// whole site down: the VLESS node and the frontend do not
			// need it, and the next boot retries the generation.
			// Warn the operator (not DEBUG-gated: a silently
			// missing HY2 node is exactly the failure nobody
			// notices) and continue; the pin stays empty, which
			// is what keeps the HY2 entry out of the subscription
			// and the inbound out of the engine.
			operatorWarnf("certificate generation failed (%v); continuing without the UDP node, will retry next start", err)
		}
	}

	// The pin is only meaningful for a pair the engine can actually load:
	// it must be computed from a certificate that parses against its key.
	// A corrupt-but-decodable file used to set a pin for a certificate
	// nothing could use, and -- now that generation can fail -- the
	// subscription would then advertise an HY2 node whose inbound never
	// started.
	if certPEM, ok := readStateFile(certFile); ok {
		if keyPEM, ok := readStateFile(keyFile); ok {
			if _, err := tls.X509KeyPair(certPEM, keyPEM); err == nil {
				lines := strings.Split(string(certPEM), "\n")
				var cleanB64 strings.Builder
				for _, l := range lines {
					l = strings.TrimSpace(l)
					if l != "" && !strings.HasPrefix(l, "-----") {
						cleanB64.WriteString(l)
					}
				}
				if der, err := base64.StdEncoding.DecodeString(cleanB64.String()); err == nil {
					sum := sha256.Sum256(der)
					s.certPin = strings.ToUpper(hex.EncodeToString(sum[:]))
				}
			}
		}
	}
	return nil
}

// generateCert creates a fresh self-signed P-256 certificate and writes the
// pair (sealed) to certFile/keyFile. It returns the first error it hits; the
// caller decides whether that error is fatal.
func (s *runtimeState) generateCert(certFile, keyFile string) error {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		// The name is deliberately generic, not the handshake SNI. The SNI
		// (www.bing.com by default) is what the client sends; the
		// certificate used to claim the same name, which is impersonation
		// with no function: the pin in the subscription is the SHA-256 of
		// the whole DER certificate, and no client checks the name against
		// the SNI when a pin is present -- a self-signed localhost
		// certificate is what a test service would present, and it stays
		// that way. One correction to the earlier claim here: sing-box
		// 1.14.4 does NOT verify that DER pin. Its only pin field,
		// certificate_public_key_sha256, compares the SHA-256 of the
		// public key (SPKI), and 1.14.4 has no DER-pin field (the
		// whole-certificate field, certificate_sha256, arrives in 1.15).
		// So a sing-box-core client that maps the link's pinSHA256 onto
		// the SPKI field rejects this certificate, while a client that
		// honours the DER pin (the official hysteria client, Xray's
		// pinnedPeerCertSha256) accepts it. Which one a given client
		// does is client behaviour, not something this server controls:
		// the 2026-11-27 build shipped this exact DER pin-only link and
		// connected in NekoBox, so the pin is at least tolerated there.
		// The pair is generated once and kept until it is corrupt or
		// mismatched, so existing deployments keep the certificate they
		// already have.
		Subject:   pkix.Name{CommonName: "localhost"},
		DNSNames:  []string{"localhost"},
		NotBefore: time.Now().Add(-24 * time.Hour),
		// 397 days: the longest validity a public CA may issue, so the
		// certificate does not advertise itself as a decade-long self-signed
		// one. It is still self-signed (there is no public name to issue
		// for), and the pin is what clients check, so a shorter life costs
		// nothing: the pair is generated once and kept until it is corrupt
		// or mismatched, and expiry deliberately does not trigger a
		// rotation -- a clock jump would otherwise rotate the pin out from
		// under clients that already hold it.
		NotAfter:    time.Now().Add(397 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &privKey.PublicKey, privKey)
	if err != nil {
		return err
	}
	keyBytes, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return err
	}
	var certBuf, keyBuf bytes.Buffer
	certBuf.WriteString("-----BEGIN CERTIFICATE-----\n")
	b64c := base64.StdEncoding.EncodeToString(derBytes)
	for i := 0; i < len(b64c); i += 64 {
		end := i + 64
		if end > len(b64c) {
			end = len(b64c)
		}
		certBuf.WriteString(b64c[i:end] + "\n")
	}
	certBuf.WriteString("-----END CERTIFICATE-----\n")

	keyBuf.WriteString("-----BEGIN EC PRIVATE KEY-----\n")
	b64k := base64.StdEncoding.EncodeToString(keyBytes)
	for i := 0; i < len(b64k); i += 64 {
		end := i + 64
		if end > len(b64k) {
			end = len(b64k)
		}
		keyBuf.WriteString(b64k[i:end] + "\n")
	}
	keyBuf.WriteString("-----END EC PRIVATE KEY-----\n")

	// Both writes are checked: reporting success while the pair
	// never landed (or only half of it did) left the pin empty
	// and the UDP node silently absent, with the mismatch only
	// surfacing as a regeneration next boot.
	if err := writeSealedState(certFile, certBuf.Bytes()); err != nil {
		return fmt.Errorf("write certificate: %w", err)
	}
	if err := writeSealedState(keyFile, keyBuf.Bytes()); err != nil {
		return fmt.Errorf("write certificate key: %w", err)
	}
	return nil
}
