package main

// Group16: single-source settings + identity pack. Replaces the provenance
// layer (sourceCopyValue/buildDefaultCopyValue/filterSettingsLayer/
// healSettingsLayer/cleanSettingsIfContaminated): layers stay separate and
// read-only, resolution is pure, saving writes only the settings layer.
// Warnings carry key names and basenames only, never values.

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Owned families: once the console takes one over, settings (including an
// empty tombstone) beat panel env. The list is fixed; no per-key inference.
var psOwnedFamilies = map[string][]string{
	"relay":    {"TUNNEL_ENABLE", "PUBLIC_HOST", "TUNNEL_SECRET"},
	"notify":   {"NOTIFY_TOKEN", "NOTIFY_CHAT", "NOTIFY_API", "NOTIFY_CONSOLE"},
	"rotation": {"ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV_UNTIL", "ACCESS_TOKEN_PREV2", "ACCESS_TOKEN_PREV2_UNTIL", "HONEYPOT_TOKEN"},
}

func psOwnedKey(key string, owned map[string]bool) bool {
	for fam := range owned {
		for _, k := range psOwnedFamilies[fam] {
			if k == key {
				return true
			}
		}
	}
	return false
}

// psNormalize: alias -> canonical (canonical wins), OFFLINE merges toward
// off, TUNNEL_MODE dropped (retired: never decides again).
func psNormalize(layer map[string]string) map[string]string {
	rev := map[string]string{}
	for canon, aliases := range envAliases {
		for _, a := range aliases {
			rev[a] = canon
		}
	}
	out := map[string]string{}
	for k, v := range layer {
		ck := k
		if c, ok := rev[k]; ok {
			ck = c
		}
		if ck == "TUNNEL_MODE" {
			continue
		}
		if ck == "OFFLINE_MODE" {
			if v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "on") {
				out[ck] = "1"
			} else if _, ok := out[ck]; !ok {
				out[ck] = v
			}
			continue
		}
		if _, ok := out[ck]; !ok || k == ck {
			out[ck] = v
		}
	}
	return out
}

// psResolve is pure: default < settings < panel (rescue channel), except
// owned families where the settings decision (incl. tombstone) stands.
// Returns values plus the source of each, for display only.
func psResolve(defaults, panel, settings map[string]string, owned map[string]bool) (map[string]string, map[string]string) {
	d, p, s := psNormalize(defaults), psNormalize(panel), psNormalize(settings)
	values, source := map[string]string{}, map[string]string{}
	for _, step := range []struct {
		layer map[string]string
		name  string
	}{{d, "default"}, {s, "settings"}, {p, "panel"}} {
		for k, v := range step.layer {
			if neverPersistSettingsKey(k) {
				continue
			}
			if step.name == "panel" && psOwnedKey(k, owned) {
				if _, decided := s[k]; decided {
					continue
				}
			}
			values[k], source[k] = v, step.name
		}
	}
	return values, source
}

// psStripContaminationOnce is the one-time migration cleanup of stock panel
// copies an old build sealed into settings. Decisions (owned, tombstone,
// manual-off, internal records, password hash, unknown future keys) are
// never stripped for merely equalling the panel value. Names only out.
func psStripContaminationOnce(settings, panel map[string]string) (map[string]string, []string) {
	p := psNormalize(panel)
	kept := map[string]string{}
	var stripped []string
	for k, v := range psNormalize(settings) {
		switch {
		case neverPersistSettingsKey(k), !validSettingsKey(k), v != "" && !validSettingsValue(v):
			stripped = append(stripped, k)
		case p[k] == v && func() bool { _, ok := p[k]; return ok }() &&
			!psOwnedKey(k, map[string]bool{"relay": true, "notify": true, "rotation": true}) &&
			!tombstoneSettingsKey(k) && !strings.HasPrefix(k, "NOTIFY_LAST_") &&
			!strings.HasPrefix(k, "NOTIFY_PART_") && k != "ADMIN_PASSWORD_HASH" &&
			k != "NODE_TCP" && k != "NODE_UDP" && k != "NODE_WS":
			stripped = append(stripped, k)
		default:
			kept[k] = v
		}
	}
	sort.Strings(stripped)
	return kept, stripped
}

// psQuarantineDamaged moves one damaged copy of path aside under the
// main file's own prefix: path+".bad-<unix>" for the main copy and
// path+".bad-bak-<unix>" for its backup, so a double-bad load keeps
// both damaged copies side by side (glob path+".bad-*" finds the
// pair) with their provenance in the name. The shared
// quarantineDamaged would file the backup under path+".bak.bad-*"
// instead, splitting the pair across two prefixes. Only the newest
// quarantine per source is kept -- pruning the other source's copy
// here would destroy half the double-bad evidence, and pruning
// happens only after the new copy is safely in place. A name already
// taken (same-second damage) gets a counter suffix rather than
// overwriting the earlier evidence. Returns the new name, or "".
func psQuarantineDamaged(path, cand string) string {
	prefix := path + ".bad-"
	if cand != path {
		prefix = path + ".bad-bak-"
	}
	base := fmt.Sprintf("%s%d", prefix, time.Now().Unix())
	aside := base
	for i := 2; ; i++ {
		if _, err := os.Lstat(aside); err != nil {
			if !os.IsNotExist(err) {
				return ""
			}
			break
		}
		aside = fmt.Sprintf("%s-%d", base, i)
	}
	if err := os.Rename(cand, aside); err != nil {
		return ""
	}
	_ = os.Chmod(aside, 0600)
	if old, err := filepath.Glob(path + ".bad-*"); err == nil {
		for _, name := range old {
			if name == aside {
				continue
			}
			if strings.HasPrefix(name, path+".bad-bak-") == (cand != path) {
				_ = os.Remove(name)
			}
		}
	}
	if cand != path {
		// Retire the pre-ps naming for the backup copy so an old
		// path+".bak.bad-*" quarantine cannot pile up beside the pair.
		if old, err := filepath.Glob(path + ".bak.bad-*"); err == nil {
			for _, name := range old {
				_ = os.Remove(name)
			}
		}
	}
	return aside
}

// psLoadWithBak: shared recovery for settings and identity.
// main -> .bak (restore main, warn, contents unchanged) -> quarantine each
// damaged copy and warn. existed distinguishes damage from fresh install:
// damaged is never treated as empty.
func psLoadWithBak(path, label string, validate func([]byte) bool) (raw []byte, existed, fromBak bool) {
	for _, cand := range []string{path, path + ".bak"} {
		body, err := os.ReadFile(cand)
		if err != nil {
			if !os.IsNotExist(err) {
				existed = true
				operatorWarnf("%s %s could not be read; trying its backup", label, filepath.Base(cand))
			}
			continue
		}
		existed = true
		if len(body) > 0 && validate(body) {
			if cand != path {
				operatorWarnf("%s main copy missing or damaged; restored from backup, contents unchanged", label)
				if err := atomicWrite0600(path, body); err != nil {
					operatorWarnf("%s backup in use but main copy could not be restored", label)
				}
				return body, true, true
			}
			return body, true, false
		}
		aside := psQuarantineDamaged(path, cand)
		operatorWarnf("%s %s was damaged or empty; %s", label, filepath.Base(cand), quarantineClause(aside))
	}
	return nil, existed, false
}

// psSaveWithBak writes main atomically (0600), then the same generation to
// .bak. Main failure is returned; backup failure is warned, never silent.
func psSaveWithBak(path string, body []byte) error {
	if err := atomicWrite0600(path, body); err != nil {
		return err
	}
	if err := atomicWrite0600(path+".bak", body); err != nil {
		operatorWarnf("could not write backup %s; backup may be stale", filepath.Base(path)+".bak")
	}
	return nil
}

func psEncodeSettings(layer map[string]string) []byte {
	keys := make([]string, 0, len(layer))
	for k := range layer {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + layer[k] + "\n")
	}
	if b.Len() == 0 {
		return []byte("SETTINGS_VERSION=1\n")
	}
	return []byte(b.String())
}

// psSettings is the settings layer exactly as on disk; nothing else merges in.
type psSettings struct {
	path  string
	layer map[string]string
}

func (s *psSettings) decode(raw []byte) ([]byte, bool) {
	if plain, ok := unsealEnv(raw); ok {
		return plain, true
	}
	if looksLikePlaintextSettings(raw) { // operator rescue upload, filtered
		kept, stripped := psStripContaminationOnce(parseSettingsLayer(raw), nil)
		if len(stripped) > 0 {
			operatorWarnf("plaintext settings upload: dropped keys %s", strings.Join(stripped, ","))
		}
		return psEncodeSettings(kept), true
	}
	return nil, false
}

func (s *psSettings) load() map[string]string {
	raw, existed, _ := psLoadWithBak(s.path, "settings", func(b []byte) bool {
		_, ok := s.decode(b)
		return ok
	})
	if raw == nil {
		if existed {
			operatorWarnf("settings unrecoverable; starting from defaults, manual decisions must be re-entered")
		}
		s.layer = map[string]string{}
		return s.layer
	}
	plain, _ := s.decode(raw)
	s.layer = parseSettingsLayer(plain)
	return s.layer
}

// save applies console updates to the settings layer only. Never-persist,
// retired and malformed keys are refused by name; tombstones and explicit
// off are kept; unknown keys on disk survive; memory commits after write.
func (s *psSettings) save(updates map[string]string) ([]string, error) {
	next := map[string]string{}
	for k, v := range s.layer {
		next[k] = v
	}
	var refused []string
	for k, v := range psNormalize(updates) {
		if neverPersistSettingsKey(k) || !validSettingsKey(k) || !validSettingsValue(v) {
			refused = append(refused, k)
			continue
		}
		if v == "" && !tombstoneSettingsKey(k) && k != "NODE_TCP" && k != "NODE_UDP" && k != "NODE_WS" && k != "TUNNEL_ENABLE" {
			delete(next, k)
		} else {
			next[k] = v
		}
	}
	for k := range next {
		if neverPersistSettingsKey(k) || k == "TUNNEL_MODE" {
			delete(next, k)
			refused = append(refused, k)
		}
	}
	sealed, err := sealEnv(psEncodeSettings(next))
	if err != nil {
		return refused, err
	}
	if err := psSaveWithBak(s.path, sealed); err != nil {
		return refused, err // memory not committed: no pretend-save
	}
	s.layer = next
	sort.Strings(refused)
	if len(refused) > 0 {
		operatorWarnf("settings save refused keys %s", strings.Join(refused, ","))
	}
	return refused, nil
}

// --- identity pack: one record, whole-pack validation, never silent change ---

type psIdentity struct {
	Version     int    `json:"version"`
	UUID        string `json:"uuid"`
	RealityPriv string `json:"reality_priv"` // base64 raw X25519
	RealityPub  string `json:"reality_pub"`
	ShortID     string `json:"short_id"`
	SPX         string `json:"spx"`
	CertPEM     string `json:"cert_pem"`
	KeyPEM      string `json:"key_pem"`
}

var psUUID4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var psShortID = regexp.MustCompile(`^[0-9a-f]{2,16}$`)

func psDeriveUUID(priv string) string { // same priv -> same uuid (recovery)
	mac := hmac.New(sha256.New, []byte(priv))
	mac.Write([]byte("uuid"))
	h := mac.Sum(nil)[:16]
	h[6] = h[6]&0x0f | 0x40
	h[8] = h[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

func psValidateIdentity(idn *psIdentity) bool {
	if idn == nil || idn.Version != 1 {
		return false
	}
	if idn.UUID != "" && !psUUID4.MatchString(idn.UUID) {
		return false
	}
	priv, err1 := base64.RawURLEncoding.DecodeString(idn.RealityPriv)
	pub, err2 := base64.RawURLEncoding.DecodeString(idn.RealityPub)
	if err1 != nil || err2 != nil {
		return false
	}
	key, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil || hex.EncodeToString(key.PublicKey().Bytes()) != hex.EncodeToString(pub) {
		return false
	}
	if !psShortID.MatchString(idn.ShortID) {
		return false
	}
	if _, err := tls.X509KeyPair([]byte(idn.CertPEM), []byte(idn.KeyPEM)); err != nil {
		return false // pairing only; expiry never rotates identity
	}
	return true
}

// psLoadIdentity four-grid: main / .bak (unchanged, warned) / both damaged
// but existed (quarantined above, STRONG warning, mint) / fresh (mint).
func psLoadIdentity(path string, mint func() (*psIdentity, error)) (*psIdentity, string, error) {
	raw, existed, fromBak := psLoadWithBak(path, "identity", func(b []byte) bool {
		plain, ok := unsealState(b)
		if !ok {
			return false
		}
		var idn psIdentity
		return json.Unmarshal(plain, &idn) == nil && psValidateIdentity(&idn)
	})
	if raw != nil {
		plain, _ := unsealState(raw)
		var idn psIdentity
		_ = json.Unmarshal(plain, &idn)
		if idn.UUID == "" {
			idn.UUID = psDeriveUUID(idn.RealityPriv)
			operatorWarnf("identity uuid entry was missing; derived the same uuid from the stored key")
		}
		if fromBak {
			return &idn, "bak", nil
		}
		return &idn, "main", nil
	}
	idn, err := mint()
	if err != nil {
		return nil, "", err
	}
	if idn.UUID == "" {
		idn.UUID = psDeriveUUID(idn.RealityPriv)
	}
	how := "fresh"
	if existed {
		how = "replaced"
		operatorWarnf("STRONG: identity was unrecoverable and has been REPLACED; damaged copies were kept aside; clients must re-import")
	}
	body, err := json.Marshal(idn)
	if err != nil {
		return nil, "", err
	}
	sealed, err := sealState(body)
	if err != nil {
		return nil, "", err
	}
	if err := psSaveWithBak(path, sealed); err != nil {
		operatorWarnf("identity could not be persisted; it will change on restart")
		return idn, how, err
	}
	return idn, how, nil
}
