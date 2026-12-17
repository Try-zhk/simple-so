package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// envAliases maps each documented variable to the name it is read under, plus
// the spellings it replaced.
//
// The environment is readable by anything that can read /proc, so a variable
// name is public: one that names a protocol or a provider describes the whole
// service in a glance. The names on the left are what a generic web service
// would plausibly have.
//
// Lookup order is the new name, then the old ones in the given order. Keeping
// the old spellings means a deployment configured before the rename keeps
// working; the new ones are what documentation and a fresh setup use.
var envAliases = map[string][]string{
	// Link
	"TUNNEL_SECRET":  {"ARGO_AUTH", "TUNNEL_TOKEN"},
	"PUBLIC_HOST":    {"ARGO_DOMAIN"},
	"CDN_PROTOCOL":   {"ARGO_PROTOCOL"},
	"OFFLINE_MODE":   {"DISABLE_ARGO"},
	"UPSTREAM_PROXY": {"TUNNEL_PROXY"},

	// Edge / preferred address
	"EDGE_HOST": {"CFIP"},
	"EDGE_PORT": {"CFPORT"},

	// Subscription / HTTP surface
	"ACCESS_TOKEN":  {"SUB_TOKEN"},
	"API_PATH":      {"SUB_PATH"},
	"API_PATH_SEED": {"SUB_PATH_RANDOM"},
	"EXPORT_FILE":   {"SUB_FILE"},
	"EXPORT_TTL":    {"SUB_FILE_TTL"},
	"NODE_PREFIX":   {"NODE_TAG"},

	// Notification
	"NOTIFY_TOKEN": {"TG_BOT_TOKEN"},
	"NOTIFY_CHAT":  {"TG_CHAT_ID"},
	"NOTIFY_ON":    {"TG_NOTIFY"},
	"NOTIFY_API":   {"TG_API_BASE"},
	"NOTIFY_NAME":  {"INSTANCE_NAME"},

	// TLS / transport parameters
	"TLS_SNI":       {"REALITY_SNI"},
	"TLS_PORT":      {"REALITY_PORT"},
	"UDP_SNI":       {"HY2_SNI"},
	"UDP_PORT":      {"HY2_PORT"},
	"UDP_MASK":      {"HY2_OBFS"},
	"UDP_MASK_KEY":  {"HY2_OBFS_PWD"},
	"UDP_LAX":       {"HY2_INSECURE"},
	"UDP_BRUTAL":    {"HY2_BRUTAL"},
	"UDP_UP_MBPS":   {"HY2_UP_MBPS"},
	"UDP_DOWN_MBPS": {"HY2_DOWN_MBPS"},
}

// lookupEnv reads key, then each name it replaces, and returns the first with a
// non-empty value. Empty strings count as absent, which matches how getEnv has
// always treated a scrubbed entry.
// ownedSettingsValue returns the settings-layer value for a
// console-owned family key (relay / notification / token), or an
// explicit empty tombstone, which outrank the panel environment
// by design. ok=false means the family is not console-owned or
// never saved this key, so ordinary precedence applies.
func (s *runtimeState) ownedSettingsValue(key string) (string, bool) {
	owned := (rotationKey(key) && s.rotationOwned()) ||
		(relayConsoleKey(key) && s.relayConsoleOwned()) ||
		(notifyConsoleKey(key) && s.notifyConsoleOwned())
	s.mu.RLock()
	v, present := s.envOverrides[key]
	s.mu.RUnlock()
	if !present {
		return "", false
	}
	if owned {
		// An empty TUNNEL_ENABLE in console-owned settings is
		// not a decision: the switch defaults on (build
		// default), and a whole-form save that recorded the
		// empty spelling must not blank that default and
		// silently kill the tunnel (2026-12-16 regression:
		// restart came up with only the two direct nodes).
		// Explicit off is stored as "0" and still wins.
		if key == "TUNNEL_ENABLE" && strings.TrimSpace(v) == "" {
			return "", false
		}
		return strings.TrimSpace(v), true
	}
	if tombstoneSettingsKey(key) && strings.TrimSpace(v) == "" {
		// Explicit console clear without (or before) the
		// family marker: still a decision, not an absence.
		return "", true
	}
	return "", false
}

func (s *runtimeState) lookupEnv(key string) (string, bool) {
	names := []string{key}
	if extra, ok := envAliases[key]; ok {
		names = append(names, extra...)
	}
	if v, ok := s.ownedSettingsValue(key); ok {
		return v, true
	}
	// Environment pass across every spelling before the settings
	// pass: panel variable (canonical or alias) > console
	// settings. The old per-name order let a canonical settings
	// entry shadow an alias-spelled panel variable forever, so
	// rotating SUB_TOKEN/CFIP in the panel never took effect.
	// Self-published values (our own environ writes) and the
	// connector's temporary hostname are deferred behind the
	// settings pass: they are derived/runtime state, not panel
	// configuration.
	deferred := ""
	for _, name := range names {
		v := environValueOf(name)
		if v == "" && s.environSnapshotHas(name) {
			// Environ value scrubbed from the live block after
			// the boot snapshot; the snapshot copy is the
			// environ layer for this name.
			s.mu.RLock()
			v = strings.TrimSpace(s.envOverrides[name])
			s.mu.RUnlock()
		}
		if v == "" || strings.IndexByte(v, 0) >= 0 {
			continue
		}
		if isSelfPublishedEnv(name, v) ||
			((name == "PUBLIC_HOST" || name == "ARGO_DOMAIN") &&
				isTempRelayHost(v)) {
			if deferred == "" {
				deferred = v
			}
			continue
		}
		return v, true
	}
	// Settings pass (sealed settings + profile merged view).
	for _, name := range names {
		if s.environSnapshotHas(name) {
			continue // environ layer, handled above
		}
		s.mu.RLock()
		v, ok := s.envOverrides[name]
		s.mu.RUnlock()
		if ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), true
		}
	}
	if deferred != "" {
		return deferred, true
	}
	return "", false
}

func (s *runtimeState) getEnv(key, def string) string {
	if v, ok := s.lookupEnv(key); ok {
		return v
	}
	// Compiled defaults go through the same alias chain as the environment.
	//
	// The workflow writes the neutral names, but advanced_json passes whatever
	// an operator typed straight through -- including an old spelling, which is
	// still documented in older notes. Looking only for key here meant a value
	// compiled in under one spelling was never found by a lookup for the other,
	// and the setting silently did nothing.
	names := []string{key}
	if extra, ok := envAliases[key]; ok {
		names = append(names, extra...)
	}
	for _, name := range names {
		if raw, _ := buildDefaultValue(name); strings.TrimSpace(raw) != "" {
			v := strings.TrimSpace(raw)
			return v
		}
	}
	return def
}

func (s *runtimeState) getInt(key string, def, minV, maxV int) int {
	raw := s.getEnv(key, "")
	val := def
	if raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			val = n
		}
	}
	if minV > 0 && val < minV {
		val = minV
	}
	if maxV > 0 && val > maxV {
		val = maxV
	}
	return val
}

func decryptProfileBlob(raw string) []byte {
	p := strings.TrimSpace(raw)
	if p == "" {
		return nil
	}
	if strings.HasPrefix(p, "{") {
		return []byte(p)
	}
	open := func(blob []byte) ([]byte, bool) {
		if len(blob) < 28 {
			return nil, false
		}
		keySeed := sha256.Sum256([]byte("kestrel-runtime-profile-seal-v1"))
		block, err := aes.NewCipher(keySeed[:])
		if err != nil {
			return nil, false
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil || len(blob) < gcm.NonceSize() {
			return nil, false
		}
		plain, err := gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], nil)
		return plain, err == nil
	}
	if strings.HasPrefix(p, "enc:v1:") {
		blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(p, "enc:v1:"))
		if err != nil {
			return nil
		}
		if plain, ok := open(blob); ok {
			return plain
		}
		return nil
	}
	// Markerless form: the raw nonce|ciphertext blob, either as bytes in the
	// string or base64-wrapped without the old prefix. The GCM tag decides;
	// a plain base64 JSON profile that does not open is returned as before.
	if plain, ok := open([]byte(p)); ok {
		return plain
	}
	if dec, err := base64.StdEncoding.DecodeString(p); err == nil {
		if plain, ok := open(dec); ok {
			return plain
		}
		return dec
	}
	return nil
}

// envSealPrefix marks a sealed config file in the legacy form, kept
// only so unsealEnv can still read files written by older builds. The
// key is derived from a constant like the profile seal, so this is
// obfuscation against casual inspection, not a secret store: anything
// running in this container can derive the same key. sealEnv now
// writes the markerless raw blob (nonce|ciphertext), like the state
// files: a readable "enc:v1:" tag on disk is a fingerprint with no
// remaining job, since every reader in this tree dual-reads. Writers
// flipped together (core, CI default.c7/module-master.c7,
// tools/seal_settings.py); a pre-dual-read launcher/core paired with
// a new pack is no longer a supported combination.
const envSealPrefix = "enc:v1:"

func envSealKey() []byte {
	sum := sha256.Sum256([]byte("runtime-config-seal-v1"))
	return sum[:]
}

func sealEnv(raw []byte) ([]byte, error) {
	block, err := aes.NewCipher(envSealKey())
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
	blob := gcm.Seal(nonce, nonce, raw, nil)
	return blob, nil
}

func unsealEnv(raw []byte) ([]byte, bool) {
	block, err := aes.NewCipher(envSealKey())
	if err != nil {
		return nil, false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	open := func(blob []byte) ([]byte, bool) {
		if len(blob) < gcm.NonceSize() {
			return nil, false
		}
		plain, err := gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], nil)
		return plain, err == nil
	}
	// Legacy form: "enc:v1:" + base64(nonce|ciphertext).
	if text := strings.TrimSpace(string(raw)); strings.HasPrefix(text, envSealPrefix) {
		if blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(text, envSealPrefix)); err == nil {
			if plain, ok := open(blob); ok {
				return plain, true
			}
		}
		// Fall through to the raw attempt, mirroring unsealStateDetailed: a
		// markerless blob whose nonce happens to start with the prefix bytes
		// still gets its turn.
	}
	// Markerless form: the file is the raw nonce|ciphertext blob. One
	// trailing newline is tolerated only when stripping it is what makes
	// the tag verify (unstripped bytes are tried first).
	for _, candidate := range trailingNewlineCandidates(raw) {
		if len(candidate) == 0 {
			continue
		}
		if plain, ok := open(candidate); ok {
			return plain, true
		}
	}
	return nil, false
}

// looksLikePlaintextSettings reports whether raw could be settings
// an operator uploaded in clear: valid UTF-8 (values may be Chinese,
// so looksLikePlaintextState's ASCII rule cannot be reused), no
// control bytes, and most content lines shaped like KEY=value. A
// sealed blob with a flipped bit is random bytes and fails this,
// which is what stops the loader from "washing" damaged sealed
// settings into a fresh seal over garbage (apocalypse R008: the
// file was rewritten and every setting silently reset).
//
// An empty or comment-only file is NOT plaintext settings: it is
// what truncation to zero leaves behind, and sealing it over the
// backup would destroy both copies at once (audit 2.1). It takes
// the damaged path instead -- backup restore, or quarantine plus
// defaults. Clearing settings is done by saving from the admin
// page, not by uploading an empty file.
func looksLikePlaintextSettings(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	if !utf8.Valid(raw) {
		return false
	}
	for _, b := range raw {
		if b == '\n' || b == '\r' || b == '\t' {
			continue
		}
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	content, shaped := 0, 0
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		content++
		k, _, found := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !found || k == "" {
			continue
		}
		ok := true
		for i, r := range k {
			if r != '_' && !(r >= 'A' && r <= 'Z') && !(r >= 'a' && r <= 'z') &&
				!(i > 0 && r >= '0' && r <= '9') {
				ok = false
				break
			}
		}
		if ok {
			shaped++
		}
	}
	return content > 0 && shaped*2 > content
}

// envFilePath resolves the settings file. The write side has
// flipped to the ordinary name: dual-read shipped a cycle ago, so
// launchers in the field already honour driftline-settings.dat.
// A surviving ".c7" (or the older "config.env") is migrated to the
// new name on first read and the old name removed, so the numbered
// fragment shape leaves the deployment directory instead of being
// rewritten forever. Migration is copy-then-remove with the sealed
// bytes unchanged; on any failure the old path is returned and the
// boot proceeds exactly as before.
func (s *runtimeState) envFilePath(warnf func(string, ...interface{})) string {
	named := filepath.Join(s.baseDir, "driftline-settings.dat")
	if _, err := os.Stat(named); err == nil {
		return named
	}
	// Main missing but a usable backup survives: that is the last
	// saved generation and outranks any older legacy file. The
	// loader restores it (and says so); deleting the main file
	// alone is not a reset -- remove the backup too for that.
	if bak, err := os.ReadFile(named + ".bak"); err == nil {
		if _, ok := unsealEnv(bak); ok {
			return named
		}
	}
	for _, old := range []string{".c7", "config.env"} {
		previous := filepath.Join(s.baseDir, old)
		raw, err := os.ReadFile(previous)
		if err != nil {
			continue
		}
		if _, ok := unsealEnv(raw); !ok {
			if !looksLikePlaintextSettings(raw) {
				// Damaged sealed settings: quarantine, never
				// seal the garbage over and call it migrated.
				aside := quarantineDamaged(previous)
				warnf("settings file %s was damaged or empty; %s and defaults will be used", old, quarantineClause(aside))
				continue
			}
			if sealed, err2 := sealEnv(filterPlaintextSettings(raw)); err2 == nil {
				raw = sealed
			}
		}
		if err2 := atomicWrite0600(named, raw); err2 == nil {
			backupStateFileWarn(named, warnf)
			_ = os.Remove(previous)
			return named
		}
		return previous
	}
	return named
}

func (s *runtimeState) loadProfileAndEnvFile(profileStr string) {
	// 警告先收集、解锁后再打：operatorWarnf 会经 consoleLogScrub 回读
	// getEnv/app.mu 抢读锁，持写锁打日志是自死锁（.bak 恢复场景必现，
	// bug-hunt P0-2）。收集器只格式化，不碰任何锁。
	var warnings []string
	warnf := func(format string, args ...interface{}) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	}
	s.loadProfileLocked(profileStr, warnf)
	for _, w := range warnings {
		operatorWarnf("%s", w)
	}
	// Keep the thin fallback's plaintext game marker current with
	// the settings just loaded, before any console save happens.
	s.syncSimPlayersMarker()
	// A fresh panel token retires the rotated set now, at boot,
	// not whenever the next unrelated save happens to persist.
	s.retireRotationEscapeAtBoot()
}

func (s *runtimeState) loadProfileLocked(profileStr string,
	warnf func(string, ...interface{})) {
	s.mu.Lock()
	defer s.mu.Unlock()

	envFile := s.envFilePath(warnf)
	raw, readErr := os.ReadFile(envFile)
	restoredPlain := false
	plaintextUpload := false
	if readErr != nil {
		// Main file missing: a surviving backup is the last saved
		// generation, not a reset request. Restore and say so.
		if bak, err2 := os.ReadFile(envFile + ".bak"); err2 == nil {
			if plain, ok := unsealEnv(bak); ok {
				if werr := atomicWrite0600(envFile, bak); werr != nil {
					warnf("settings file %s was missing; backup loaded but the main file could not be rewritten (%v)", filepath.Base(envFile), werr)
				} else {
					warnf("settings file %s was missing; restored from backup", filepath.Base(envFile))
				}
				raw = plain
				readErr = nil
				restoredPlain = true
			} else {
				warnf("settings file %s was missing and its backup is damaged; defaults will be used", filepath.Base(envFile))
			}
		}
	}
	// Settings-layer decisions, for the profile merge below:
	// profile is launcher defaults and ranks BELOW settings
	// (environment > console settings > launcher file), so it
	// may only fill keys settings did not decide -- tombstones
	// and ownership markers included.
	settingsPresent := map[string]bool{}
	settingsVals := map[string]string{}
	if readErr == nil {
		// The file may already be sealed from a previous boot.
		if restoredPlain {
			// Already unsealed from the backup above.
		} else if plain, ok := unsealEnv(raw); ok {
			raw = plain
		} else if looksLikePlaintextSettings(raw) {
			plaintextUpload = true
			// First boot: the operator uploaded it in clear. Re-read it into
			// memory, then replace the file with a sealed copy so the settings
			// are not sitting in plaintext on the writable layer afterwards.
			if sealed, err := sealEnv(filterPlaintextSettings(raw)); err == nil {
				if atomicWrite0600(envFile, sealed) == nil {
					backupStateFileWarn(envFile, warnf)
				}
			}
		} else if bak, err2 := os.ReadFile(envFile + ".bak"); err2 == nil {
			// Sealed but damaged: restore the backup written by the
			// last successful save instead of resetting every
			// setting in silence.
			if plain, ok := unsealEnv(bak); ok {
				if werr := atomicWrite0600(envFile, bak); werr != nil {
					warnf("settings file %s was damaged or empty; backup loaded but the main file could not be rewritten (%v)", filepath.Base(envFile), werr)
				} else {
					warnf("settings file %s was damaged or empty; restored from backup", filepath.Base(envFile))
				}
				raw = plain
			} else {
				aside := quarantineDamaged(envFile)
				warnf("settings file %s was damaged or empty and no usable backup exists; %s and defaults will be used", filepath.Base(envFile), quarantineClause(aside))
				raw = nil
			}
		} else {
			aside := quarantineDamaged(envFile)
			warnf("settings file %s was damaged or empty and no usable backup exists; %s and defaults will be used", filepath.Base(envFile), quarantineClause(aside))
			raw = nil
		}
		var dropped []string
		var environCopies []string
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
				continue
			}
			parts := strings.SplitN(line, "=", 2)
			k := strings.TrimSpace(parts[0])
			v := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
			// Stock contamination filter: a settings file sealed
			// by an old whole-view persist carries never-settings
			// names (a plaintext ADMIN_PASSWORD above all). They
			// must not load at all -- the old password otherwise
			// overrides the changed hash and blocks password
			// change -- and the next save (even a no-change one)
			// rewrites the file without them.
			// A plaintext upload must not plant core-written
			// internal records (pending alert / notify
			// debounce) into memory either: filterPlaintext
			// Settings already keeps them out of the sealed
			// copy, but the raw parse below applied them for
			// this boot (hunt9 team13 P3-4 core half).
			if plaintextUpload && (k == honeypotPendingKey ||
				strings.HasPrefix(k, "NOTIFY_LAST_") ||
				strings.HasPrefix(k, "NOTIFY_PART_")) {
				dropped = append(dropped, k)
				continue
			}
			if !validSettingsKey(k) || neverPersistSettingsKey(k) {
				if k != "" {
					dropped = append(dropped, k)
				}
				continue
			}
			if v != "" && !validSettingsValue(v) {
				dropped = append(dropped, k)
				continue
			}
			// Migration declaration for the indistinguishable
			// residue: a settings entry under a name the panel
			// environment also carries may be an old environ
			// copy or a genuine console value. The panel value
			// wins live; the entry is cleaned on the next save
			// unless its family is console-owned. Names only,
			// never values.
			if v != "" && s.environSourcedKey(k) &&
				!relayConsoleKey(k) && !notifyConsoleKey(k) &&
				!rotationKey(k) {
				environCopies = append(environCopies, k)
			}
			// An empty value must not overwrite a value the snapshot (or
			// an earlier source) already holds: a blank line in the env
			// file means "not set here", not "clear the setting" --
			// except explicit tombstone keys, where empty IS the
			// console's clear decision.
			if v != "" || tombstoneSettingsKey(k) || k == "RELAY_CONSOLE" {
				s.envOverrides[k] = v
				settingsPresent[k] = true
				settingsVals[k] = v
			}
		}
		if len(dropped) > 0 {
			sort.Strings(dropped)
			warnf("settings cleanup: ignored non-settings entries %s from the settings file; they will be removed on the next console save",
				strings.Join(dropped, ", "))
		}
		if len(environCopies) > 0 {
			sort.Strings(environCopies)
			warnf("settings migration: entries %s also exist as panel environment variables; the panel values win and the settings copies will be cleaned on the next console save (re-save them in the console after removing the panel variable if they were console settings)",
				strings.Join(environCopies, ", "))
		}
	}

	if jsonBytes := decryptProfileBlob(profileStr); len(jsonBytes) > 0 {
		var kv map[string]interface{}
		dec := json.NewDecoder(strings.NewReader(string(jsonBytes)))
		dec.UseNumber()
		if dec.Decode(&kv) == nil {
			profileMap := make(map[string]string, len(kv))
			for rawK, v := range kv {
				// Scalars only, in the settings line shape:
				// nested maps/arrays used to format as
				// "map[...]" into the merged view, and a
				// lowercase spelling landed where no reader
				// looks yet persisted forever.
				var sv string
				switch tv := v.(type) {
				case string:
					sv = strings.TrimSpace(tv)
				case bool:
					sv = fmt.Sprintf("%v", tv)
				case json.Number:
					sv = tv.String()
				default:
					continue
				}
				k := strings.ToUpper(strings.TrimSpace(rawK))
				if k == "" || sv == "" || !validSettingsKey(k) ||
					!validSettingsValue(sv) ||
					neverPersistSettingsKey(k) {
					continue
				}
				// Provenance records every profile entry, even
				// one not applied below, so heal/filter can
				// still recognise a stock copy on disk.
				profileMap[k] = sv
				// Internal keys are console state, never
				// launcher configuration: profile must not mint
				// or kill ownership, replace the password hash,
				// or rewrite the burned set / panel record.
				switch k {
				case "ADMIN_PASSWORD_HASH", "RELAY_CONSOLE",
					"NOTIFY_CONSOLE", "ACCESS_TOKEN_ROTATED",
					"ACCESS_TOKEN_BURNED", "ACCESS_TOKEN_PANEL_FP",
					"NOTIFY_LAST_SIG", "NOTIFY_LAST_AT",
					"NOTIFY_LAST_TEMP", "NOTIFY_PART_SIG",
					"NOTIFY_PART_DONE", honeypotPendingKey:
					continue
				}
				// Console-owned families: once the marker is in
				// settings, profile values for the family are
				// stock pressing a console decision (rotated
				// token, tombstoned grace/decoy, relay/notify
				// values) even for a key settings left absent.
				if (relayConsoleKey(k) && settingsVals["RELAY_CONSOLE"] == "1") ||
					(notifyConsoleKey(k) && settingsVals["NOTIFY_CONSOLE"] == "1") ||
					(rotationKey(k) && settingsVals["ACCESS_TOKEN_ROTATED"] == "1") {
					continue
				}
				// Fill only: a key settings decided (any
				// spelling, empty tombstone included) or the
				// environ snapshot carries outranks profile.
				// Overwriting the snapshot copy also corrupted
				// the environ layer lookupEnv reads back.
				decided := false
				for _, name := range settingsKeyNames(k) {
					if settingsPresent[name] || s.environSnapshotHas(name) {
						decided = true
						break
					}
				}
				if decided {
					continue
				}
				s.envOverrides[k] = sv
			}
			// Provenance for heal/filter: profile-layer copies
			// are stock, never console-owned (bug-hunt6 team1).
			noteProfileSnapshotKeys(s, profileMap)
		}
	}
}

// resolveBaseDir finds the directory state files live under.
//
// APP_BASE_DIR goes through getEnv like every other variable, not through
// os.Getenv: a launcher that sets a variable just before dlopen updates the
// C environ block, and the Go runtime's copy -- the one os.Getenv reads --
// was taken at exec time and misses it, so the old os.Getenv read saw an
// empty value and state files silently landed in the working directory.
// getenv(3), which getEnv falls back to, sees the late write. In
// production the panel sets the variable at exec time, so both reads agree
// there; the difference only bites test scaffolds and any caller that sets
// the variable in-process before the start.
func (s *runtimeState) resolveBaseDir() string {
	if baseDir := strings.TrimSpace(s.getEnv("APP_BASE_DIR", "")); baseDir != "" {
		return baseDir
	}
	if cwd, err := os.Getwd(); err == nil {
		return cwd
	}
	return "."
}

func findFreePort(lo, hi int, avoid map[int]bool) (int, error) {
	for p := lo; p < hi; p++ {
		if avoid[p] {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			_ = ln.Close()
			return p, nil
		}
	}
	// Exhausted: every port in the range is taken or avoided. Returning lo
	// here used to hand the caller a port that was already in use -- and if
	// it happened to equal mainPort, the engine failed at bind time with an
	// error that pointed nowhere near the cause. Fail loudly instead, so the
	// start aborts with the range in the message.
	return 0, fmt.Errorf("no free port in %d-%d", lo, hi-1)
}

// ephemeralPortRange returns the OS ephemeral range the kernel itself
// allocates worker ports from, so a loopback worker port is
// statistically indistinguishable from an OS-assigned one. The old
// 20000-59999 range overlapped it only partly: ports below the
// ephemeral floor are a small fingerprint of hand-rolled allocation.
func ephemeralPortRange() (int, int) {
	lo, hi := 32768, 61000
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return lo, hi
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		return lo, hi
	}
	a, err1 := strconv.Atoi(fields[0])
	b, err2 := strconv.Atoi(fields[1])
	if err1 != nil || err2 != nil || a < 1024 || b <= a || b > 65535 {
		return lo, hi
	}
	return a, b + 1
}

// randomLoopbackPort picks a free loopback port from the OS ephemeral
// range starting at a random offset. The internal workers used to sit
// in fixed 18800/19000 blocks, which is a fingerprint an operator can
// recognise across deployments; an ephemeral-range port looks like
// any other local worker. Probing closes the listener before the
// engine binds, the same race findFreePort always had, and a lost
// race surfaces as a bind error at engine start, not silent
// misrouting.
func randomLoopbackPort(avoid map[int]bool) (int, error) {
	lo, hi := ephemeralPortRange()
	span := big.NewInt(int64(hi - lo))
	off, err := rand.Int(rand.Reader, span)
	if err != nil {
		return findFreePort(lo, hi, avoid)
	}
	start := lo + int(off.Int64())
	for i := 0; i < hi-lo; i++ {
		p := lo + (start-lo+i)%(hi-lo)
		if avoid[p] {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			_ = ln.Close()
			return p, nil
		}
	}
	return 0, fmt.Errorf("no free loopback port in %d-%d", lo, hi-1)
}

// configValue is the single resolved-configuration reader for
// decision code. getEnv remains the implementation because it
// already owns alias, console-ownership, tombstone, environ,
// settings/profile and compiled-default precedence; callers that
// decide behaviour must not re-read raw layers or invent another
// precedence chain.
func (s *runtimeState) configValue(key string) string {
	return s.getEnv(key, "")
}

// envTruthy / envExplicitOff are the one truth-spelling table
// for the whole core: readers and console display both judge
// by these, so a spelling can never display on while the
// reader treats it as off (or the reverse). Deliberate
// exceptions, each with its own contract: parseLowMemRaw
// (tri-state + numeric + y/n, mirrored in the tunnel runtime),
// media enable/disable (fail-closed on garbage, layered on
// top of these), AS_TAG (value-or-off), and the separate
// tunnelwrap/notifygate binaries.
func envTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on", "enabled":
		return true
	}
	return false
}

func envExplicitOff(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "false", "no", "off", "disabled":
		return true
	}
	return false
}

// udpBrutalDefault is the variant's code default for UDP_BRUTAL
// when nothing is configured; the console displays the same
// default so the toggle never lies about the effective state.
var udpBrutalDefault = "false"
var udpBrutalDefaultOn = false

// tunnelDecision is the production wiring for DecideTunnel.
// Every layer executes or displays this answer; no caller
// re-derives switch, pair, protocol or TUNNEL_MODE semantics.
// fixedFailed is runtime latch state, not configuration, and
// does not change Run, so the request/form path passes false;
// the connector supervisor owns the live degradation latch.
func (s *runtimeState) tunnelDecision() TunnelDecision {
	return DecideTunnel(tunnelInputFromEnv(s.configValue, false))
}

func (s *runtimeState) tunnelRequested() bool {
	return s.tunnelDecision().Run
}
