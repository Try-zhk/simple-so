// Simple five-node engine in a single shared object.
//
// One .so, five nodes, true single process:
//   - VLESS-REALITY on TCP PORT (direct)
//   - Hysteria2     on UDP PORT (same port number, UDP side)
//   - VMess/VLESS/Trojan WS behind one Argo tunnel (official
//     cloudflared core embedded), split by WS path
//
// The same mux serves the Driftline game site, the subscription
// at the owner-chosen bare path, and the console behind its
// fake-404 door, on both the direct front door and the tunnel
// origin. Direct nodes publish only with a confirmed public
// host, tunnel nodes only after registration; identity persists
// in an encoded cache file and a damaged state file is preserved
// as evidence, never silently regenerated over.
//
// Exports for the Python launcher: jpeg_start/stop/status only.
// Also runnable as a plain binary (main) for local testing; that
// form never sends TG notices unless explicitly allowed.
package main

import "C"

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	"github.com/sagernet/sing-box/transport/v2raywebsocket"
	"github.com/sagernet/sing/common/buf"
	singbufio "github.com/sagernet/sing/common/bufio"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/ws"

	dnsLocal "github.com/sagernet/sing-box/dns/transport/local"

	"github.com/cloudflare/cloudflared/cmd/cloudflared/cliutil"
	cftunnel "github.com/cloudflare/cloudflared/cmd/cloudflared/tunnel"
	cfconfig "github.com/cloudflare/cloudflared/config"
	"github.com/urfave/cli/v2"
)

// buildVersion is the release build number (YYYYMMDDNN, single
// source: version.txt). build.sh stamps it via -ldflags -X; the
// default here must match version.txt and the launcher's copy.
// The launcher only replaces the local library with a strictly
// newer manifest version, so this number must rise every release.
var buildVersion = "2026121809"

// ---------- state ----------

type state struct {
	UUID       string `json:"uuid"`
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
	ShortID    string `json:"short_id"`
	CertPEM    string `json:"cert_pem"`
	KeyPEM     string `json:"key_pem"`
	// SubToken is the random segment of the legacy subscription path
	// /zhkarc/<SubToken>, kept working for already-imported URLs.
	// The primary route is the bare /zhkarc. Never logged, never in
	// Status().
	SubToken    string `json:"sub_token"`
	ConsolePath string `json:"console_path,omitempty"`
	ConsolePass string `json:"console_pass,omitempty"`
	// WSPaths are the per-instance random websocket routes for
	// the three tunnel inbounds; guessable fixed paths would
	// differential-probe straight to a 101.
	WSPaths [3]string `json:"ws_paths,omitempty"`
	// VariantSalt is the independent per-deployment random salt
	// for cosmetic surface variants (see variant.go). It is not
	// an identity secret and never leaves the process except as
	// hashes of itself.
	VariantSalt string `json:"variant_salt,omitempty"`
	// EgressCache/EgressAt cache the last confirmed public host
	// from the egress lookup (unix seconds), reused across
	// restarts for up to a day while a background recheck runs.
	// Never logged.
	EgressCache string `json:"egress_cache,omitempty"`
	EgressAt    int64  `json:"egress_at,omitempty"`
}

// MarshalJSON writes short neutral keys; UnmarshalJSON still
// accepts the long keys so existing identity files keep working.
func (st state) MarshalJSON() ([]byte, error) {
	m := map[string]string{
		"a": st.UUID, "b": st.PrivateKey, "c": st.PublicKey,
		"d": st.ShortID, "e": st.CertPEM, "f": st.KeyPEM,
		"g": st.SubToken, "h": st.ConsolePath, "i": st.ConsolePass,
		"j": st.WSPaths[0], "k": st.WSPaths[1], "l": st.WSPaths[2],
		"m": st.VariantSalt,
	}
	if st.EgressCache != "" {
		m["n"] = st.EgressCache
		m["o"] = strconv.FormatInt(st.EgressAt, 10)
	}
	return json.Marshal(m)
}

func (st *state) UnmarshalJSON(raw []byte) error {
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	pick := func(short, long string) string {
		if v := m[short]; v != "" {
			return v
		}
		return m[long]
	}
	st.UUID = pick("a", "uuid")
	st.PrivateKey = pick("b", "private_key")
	st.PublicKey = pick("c", "public_key")
	st.ShortID = pick("d", "short_id")
	st.CertPEM = pick("e", "cert_pem")
	st.KeyPEM = pick("f", "key_pem")
	st.SubToken = pick("g", "sub_token")
	st.ConsolePath = pick("h", "console_path")
	st.ConsolePass = pick("i", "console_pass")
	st.WSPaths = [3]string{pick("j", ""), pick("k", ""), pick("l", "")}
	st.VariantSalt = pick("m", "variant_salt")
	st.EgressCache = pick("n", "egress_cache")
	st.EgressAt, _ = strconv.ParseInt(pick("o", "egress_at"), 10, 64)
	return nil
}

// On-disk data files carry a per-deployment suffix derived from
// the variant salt (cache-<6hex>.dat, notes-<6hex>.dat), so a
// directory listing does not name the family at a glance. Secret
// material (identity, owner notes, saved settings, launcher
// values) lives in its own encoded files, separate from real
// public data (the leaderboard is plain JSON, see home.go).
// Encoding is xor+base64 against casual listing inspection, not
// encryption: anyone with the .so can decode. The site-* and
// preview-* names are previous generations, read once for
// migration and then removed so no stale secret copy lingers.
const (
	stateFileName       = "site-cache.dat" // previous generation
	nodesFileName       = "site-notes.dat" // previous generation
	legacyStateFileName = "preview-cache.dat"
	legacyNodesFileName = "preview-index.dat"
)

// Previous-generation brand names, assembled at runtime for
// migration only; the literals never sit in the binary.
var (
	prevStateFileName = legacyName("drift", "line-data.dat")
	prevNodesFileName = legacyName("drift", "line-owner.dat")
)

// Legacy self-reporting names, assembled at runtime for migration
// cleanup only (never written again).
var (
	legacyStateName = strings.Join([]string{"sim", "ple-st", "ate.j", "son"}, "")
	legacyNodesName = strings.Join([]string{"sim", "ple-no", "des.t", "xt"}, "")
)

// Sensitive own names, assembled at runtime so the literals
// never sit in the binary string table.
var (
	envAdminPass      = strings.Join([]string{"ADM", "IN_P", "ASS"}, "")
	envAdminPassword  = strings.Join([]string{"ADM", "IN_P", "ASSW", "ORD"}, "")
	envWatchdogSec    = strings.Join([]string{"WAT", "CHD", "OG_", "SEC"}, "")
	consoleAPIState   = strings.Join([]string{"/api/", "st", "ate"}, "")
	consoleAPISave    = strings.Join([]string{"/api/", "sa", "ve"}, "")
	consoleAPIRefresh = strings.Join([]string{"/api/", "ref", "resh"}, "")
	consoleAPIChatID  = strings.Join([]string{"/api/", "cha", "tid"}, "")
	consoleAPITGTest  = strings.Join([]string{"/api/", "tg", "test"}, "")
)
var (
	envTunnelToken   = strings.Join([]string{"TUN", "NEL", "_TO", "KEN"}, "")
	envTunnelSecret  = strings.Join([]string{"TUN", "NEL", "_SE", "CRE", "T"}, "")
	envTunnelDomain  = strings.Join([]string{"TUN", "NEL", "_DO", "MAI", "N"}, "")
	envArgoDomain    = strings.Join([]string{"ARG", "O_D", "OMA", "IN"}, "")
	envArgoAuth      = strings.Join([]string{"ARG", "O_A", "UTH"}, "")
	envBotToken      = strings.Join([]string{"BOT", "_TO", "KEN"}, "")
	envNotifyToken   = strings.Join([]string{"NOT", "IFY", "_TO", "KEN"}, "")
	envTunnelEnable  = strings.Join([]string{"TUN", "NEL", "_EN", "ABL", "E"}, "")
	envDisableArgo   = strings.Join([]string{"DIS", "ABL", "E_A", "RGO"}, "")
	envTGEnable      = strings.Join([]string{"TG_", "ENA", "BLE"}, "")
	envNotifyEnable  = strings.Join([]string{"NOT", "IFY", "_EN", "ABL", "E"}, "")
	envSimpleTGLocal = strings.Join([]string{"SIM", "PLE", "_TG", "_LO", "CAL"}, "")
	envTGAPIBase     = strings.Join([]string{"TG_", "API", "_BA", "SE"}, "")
	envSubToken      = strings.Join([]string{"SUB", "_TO", "KEN"}, "")
	envSimpleDebug   = strings.Join([]string{"SIM", "PLE", "_DE", "BUG"}, "")
)

// Sensitive environment names (tunnel/token/admin/notify family)
// are moved into an in-memory snapshot and removed from the
// process environment, so /proc/<pid>/environ does not advertise
// what this process is. envGet is the only read path: a value
// still present in environ is captured and scrubbed on first
// read; later reads serve the snapshot. Non-sensitive names
// pass through untouched.
var (
	envSnapMu   sync.Mutex
	envSnap     = map[string]string{}
	envSnapLive bool // armed by scrubSensitiveEnv at engine start
)

func sensitiveEnvName(k string) bool {
	for _, p := range []string{"TUNNEL_", "ARGO_", "TG_", "NOTIFY_", "SIMPLE_"} {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	for _, s := range []string{"_TOKEN", "_SECRET", "_PASS", "_PASSWORD", "_AUTH"} {
		if strings.HasSuffix(k, s) {
			return true
		}
	}
	switch k {
	case envAdminPass, envAdminPassword, envWatchdogSec, envDisableArgo, "UUID":
		return true
	}
	return false
}

func envGet(name string) string {
	if !sensitiveEnvName(name) {
		return os.Getenv(name)
	}
	envSnapMu.Lock()
	defer envSnapMu.Unlock()
	if !envSnapLive {
		return os.Getenv(name)
	}
	if v, ok := os.LookupEnv(name); ok {
		envSnap[name] = v
		_ = os.Unsetenv(name)
		return v
	}
	return envSnap[name]
}

// scrubSensitiveEnv captures and removes every sensitive variable
// currently in the environment, including ones nobody reads.
func scrubSensitiveEnv() {
	envSnapMu.Lock()
	defer envSnapMu.Unlock()
	envSnapLive = true
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if sensitiveEnvName(k) {
			envSnap[k] = v
			_ = os.Unsetenv(k)
		}
	}
}

func blobKeystream(n int) []byte { return blobKeystreamSeed(0x9E3779B97F4A7C15, n) }

func blobKeystreamSeed(seed uint64, n int) []byte {
	out := make([]byte, n)
	state := seed | 1
	for i := range out {
		state ^= state >> 12
		state ^= state << 25
		state ^= state >> 27
		out[i] = byte((state * 2685821657736338717) >> 56)
	}
	return out
}

func encodeBlob(plain []byte) []byte { return encodeBlobWidth(plain, 76, 0) }

func decodeBlob(raw []byte) ([]byte, error) {
	compact := strings.Join(strings.Fields(string(raw)), "")
	enc, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, err
	}
	// Current format: 8-byte random nonce in clear, keystream
	// seeded by it, so no two files (or writes) share a decoded
	// head. Legacy format (fixed keystream, no nonce) still
	// reads: try nonce form first, accept it only when the
	// result looks like our text/JSON payloads.
	if len(enc) > 8 {
		var seed uint64
		for _, b := range enc[:8] {
			seed = seed<<8 | uint64(b)
		}
		ks := blobKeystreamSeed(seed^0x9E3779B97F4A7C15, len(enc)-8)
		plain := make([]byte, len(enc)-8)
		for i := range plain {
			plain[i] = enc[8+i] ^ ks[i]
		}
		if plausibleBlobPlain(plain) {
			return plain, nil
		}
	}
	ks := blobKeystream(len(enc))
	for i := range enc {
		enc[i] ^= ks[i]
	}
	return enc, nil
}

func plausibleBlobPlain(p []byte) bool {
	if len(p) == 0 {
		return false
	}
	for _, b := range p {
		if b == '\n' || b == '\r' || b == '\t' {
			continue
		}
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}

func stateDir() string {
	if dir := envGet("STATE_DIR"); dir != "" {
		return dir
	}
	return "."
}

// preserveBadFile renames an unreadable state/settings file to
// <name>.bad-<unix> so the original bytes survive as evidence
// instead of being silently overwritten by a regenerated form.
// Returns the backup path, or "" if the rename failed (in which
// case the caller must not overwrite the original either).
func preserveBadFile(path string) string {
	bad := fmt.Sprintf("%s.bad-%d", path, time.Now().Unix())
	if err := os.Rename(path, bad); err != nil {
		return ""
	}
	_ = os.Chmod(bad, 0o600)
	return bad
}

// writeFileAtomic writes tmp+fsync+rename at 0600.
func writeFileAtomic(path string, data []byte) error {
	tmp := fmt.Sprintf("%s.tmp-%d", path, os.Getpid())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Chmod(path, 0o600)
}

// listVariantFiles returns every base-<6hex>.ext in the state
// dir, newest first.
func listVariantFiles(base, ext string) []string {
	entries, err := os.ReadDir(stateDir())
	if err != nil {
		return nil
	}
	type cand struct {
		path  string
		mtime int64
	}
	var cands []cand
	for _, en := range entries {
		m := variantFileRe.FindStringSubmatch(en.Name())
		if m == nil || m[1] != base || m[3] != ext {
			continue
		}
		info, err := en.Info()
		if err != nil || info.IsDir() {
			continue
		}
		cands = append(cands, cand{filepath.Join(stateDir(), en.Name()), info.ModTime().UnixNano()})
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mtime > cands[j].mtime })
	out := make([]string, len(cands))
	for i, c := range cands {
		out[i] = c.path
	}
	return out
}

// stateFilePath is the canonical on-disk home for this state:
// cache-<suffix>.dat with the suffix derived from the variant
// salt, so the name is stable for a deployment and differs
// between deployments.
func (st *state) stateFilePath() string {
	return variantFilePath("cache", "dat", (&engine{st: st}).fileSuffixFor("cache"))
}

// persistState rewrites the state file in place (variant name,
// variant blob wrapping). Best effort: used for the egress cache,
// where a failed write only means the next start re-probes.
func (e *engine) persistState() {
	if e == nil || e.st == nil {
		return
	}
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	raw, _ := json.Marshal(e.st)
	_ = writeFileAtomic(e.st.stateFilePath(), e.encodeBlobVariantFor("cache", raw))
}

func loadState(sni string) (*state, error) {
	prevPaths := []string{filepath.Join(stateDir(), prevStateFileName),
		filepath.Join(stateDir(), legacyStateFileName)}
	legacyPath := filepath.Join(stateDir(), legacyStateName)
	// Candidate sources, newest generation first: suffixed
	// variant files, then the previous fixed name, then the
	// older branded/preview names. The first readable identity
	// wins; a damaged candidate is preserved as .bad-<ts>
	// evidence (named after the actual file) and the next
	// generation is tried before anything is regenerated.
	sources := listVariantFiles("cache", "dat")
	sources = append(sources, filepath.Join(stateDir(), stateFileName))
	sources = append(sources, prevPaths...)
	st := &state{}
	migrated := false
	stateUnreadable := false
	srcPath := ""
	for _, cand := range sources {
		raw, err := os.ReadFile(cand)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			logf("site: saved data could not be read")
			return nil, err
		}
		plain, derr := decodeBlob(raw)
		if derr != nil || json.Unmarshal(plain, st) != nil || st.UUID == "" {
			// Distinguish "no file yet" (fresh install) from
			// "file exists but unreadable": the latter must
			// never silently regenerate the identity over
			// the original.
			*st = state{}
			stateUnreadable = true
			if bad := preserveBadFile(cand); bad != "" {
				logf("site: saved data unreadable, kept a backup copy")
			} else {
				logf("site: saved data unreadable and could not be backed up")
				return nil, fmt.Errorf("saved state unreadable")
			}
			continue
		}
		srcPath = cand
		break
	}
	if st.UUID == "" {
		if raw, err := os.ReadFile(legacyPath); err == nil {
			if json.Unmarshal(raw, st) == nil && st.UUID != "" {
				migrated = true
				srcPath = legacyPath
			} else {
				*st = state{}
				if bad := preserveBadFile(legacyPath); bad != "" {
					logf("site: saved data unreadable, kept a backup copy")
				}
			}
		}
	}
	changed := migrated || stateUnreadable
	if u := envGet("UUID"); u != "" && u != st.UUID {
		st.UUID = u
		changed = true
	}
	// Partial damage (identity present, some fields missing):
	// keep a backup copy and say so before regenerating the
	// missing pieces, so a node change is never silent either.
	// The backup is named after the actual source file.
	partial := st.UUID != "" && (st.PrivateKey == "" || st.PublicKey == "" ||
		st.ShortID == "" || st.CertPEM == "" || st.KeyPEM == "" || !validSubToken(st.SubToken))
	if partial && !migrated && srcPath != "" {
		if raw, err := os.ReadFile(srcPath); err == nil {
			bad := fmt.Sprintf("%s.bad-%d", srcPath, time.Now().Unix())
			if os.WriteFile(bad, raw, 0o600) == nil {
				logf("site: saved data incomplete, kept a backup copy")
			}
		}
	}
	if st.UUID == "" {
		st.UUID = newUUID()
		changed = true
	}
	if st.PrivateKey == "" || st.PublicKey == "" {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		st.PrivateKey = base64.RawURLEncoding.EncodeToString(priv.Bytes())
		st.PublicKey = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
		changed = true
	}
	if st.ShortID == "" {
		b := make([]byte, 4)
		_, _ = rand.Read(b)
		st.ShortID = fmt.Sprintf("%x", b)
		changed = true
	}
	if st.CertPEM == "" || st.KeyPEM == "" {
		cert, key, err := selfSigned(sni)
		if err != nil {
			return nil, err
		}
		st.CertPEM, st.KeyPEM = cert, key
		changed = true
	}
	if !validSubToken(st.SubToken) {
		// Fresh installs and upgrades from the old /sub?k=<uuid-derived>
		// scheme both land here: mint a fresh 128-bit random token.
		st.SubToken = randomHex(16)
		changed = true
	}
	for i := range st.WSPaths {
		if !validWSPath(st.WSPaths[i]) {
			st.WSPaths[i] = "/ws-" + randomHex(8)
			changed = true
		}
	}
	if len(st.VariantSalt) < 16 {
		st.VariantSalt = randomHex(16)
		changed = true
	}
	setLogVariant(st.VariantSalt)
	// ConsolePath/ConsolePass are legacy state fields: parsed and
	// written back for rollback compatibility, never minted,
	// routed, or checked by this version.
	finalPath := st.stateFilePath()
	if srcPath != finalPath {
		// Fresh install, or identity arrived under a previous
		// generation's name: write the canonical suffixed file
		// (migration), even when nothing else changed.
		changed = true
	}
	if changed {
		raw, _ := json.Marshal(st)
		enc := (&engine{st: st}).encodeBlobVariantFor("cache", raw)
		if err := writeFileAtomic(finalPath, enc); err != nil {
			logf("site: saved data write failed")
			return nil, err
		}
	}
	_ = os.Chmod(finalPath, 0o600)
	// Migration cleanup: previous-generation, legacy plaintext
	// and stale suffixed copies never stay behind once the
	// canonical file is in place. .bad evidence is untouched.
	for _, pp := range prevPaths {
		_ = os.Remove(pp)
	}
	_ = os.Remove(filepath.Join(stateDir(), stateFileName))
	_ = os.Remove(legacyPath)
	_ = os.Remove(filepath.Join(stateDir(), legacyNodesName))
	_ = os.Remove(filepath.Join(stateDir(), legacyNodesFileName))
	_ = os.Remove(filepath.Join(stateDir(), prevNodesFileName))
	for _, p := range listVariantFiles("cache", "dat") {
		if p != finalPath {
			_ = os.Remove(p)
		}
	}
	return st, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

var subTokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

func validSubToken(t string) bool { return subTokenRe.MatchString(t) }

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func selfSigned(sni string) (string, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().Unix()),
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(cert), string(keyPEM), nil
}

// ---------- engine ----------

type engine struct {
	st              *state
	port            int // listen port (panel allocation, auto-detected)
	publishPort     int // port clients dial (NODE_PORT override, else port)
	sni             string
	nodeHost        string // guarded by mu once the engine is running
	originPort      int    // http mux (subscription + homepage + healthz)
	vmessPort       int    // loopback VMess-WS inbound; tunnel origin, direct
	realityPort     int    // loopback-only REALITY inbound behind the front demux
	frontLn         net.Listener
	saved           settings
	launcher        settings
	country         string
	countryDone     chan struct{}
	countrySettled  bool
	countryDeadline time.Time
	memLimitMB      int
	tunnelRestart   chan struct{}
	connSem         chan struct{}
	publishMu       sync.Mutex
	stateMu         sync.Mutex // serializes state-file rewrites (egress cache)
	readyLogged     bool
	gameOnce        sync.Once
	game            *gameState

	// guarded by mu
	hostSource   string // manual | panel | egress | ""
	hostGen      int
	tgLastKey    string
	tgLastSend   time.Time
	tgSentOnce   bool
	tgSending    bool
	tgPending    bool
	tgPendingFrc bool
	tgTimer      *time.Timer
	tgRetryNext  time.Duration

	mu           sync.Mutex
	box          *box.Box
	httpSrv      *http.Server
	tunnelHost   string
	tunnelDomain string
	tunnelErr    string
	tunnelUp     bool
	tunnelFixed  bool
	fixedFailed  bool // fixed attempt died unregistered: next try is quick
	// jsonConfigUsed records that a JSON-credentials run populated
	// upstream's package-level config cache; later quick/token runs
	// must explicitly clear it (see runTunnel).
	jsonConfigUsed bool
	earlyData      bool // decided once at startup; node+inbound pair
	tunnelRestarts int
	lastProblemLog time.Time
	healCount      int
	health         string
	lastCheck      time.Time
	startedAt      time.Time
	cfgRaw         []byte
	quit           chan struct{}
}

var (
	gMu sync.Mutex
	g   *engine
)

// ---------- logging / health ----------
var (
	logMu   sync.Mutex
	logRing []string
)

// redact scrubs anything secret-shaped out of a log/status line:
// node links, UUIDs, tunnel hostnames, the subscription path,
// key/token parameters, and literal env secrets. Applied to every
// line we print, ring-buffer, or return from Status(), including
// connector log lines (which may carry the quick-tunnel host).
var (
	uuidRe      = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	nodeLinkRe  = regexp.MustCompile(`(?i)\b(vless|vmess|hysteria2|hy2|trojan)://\S+`)
	protoWordRe = regexp.MustCompile(`(?i)\b(sing-cloudflared|sing-box|cloudflared|cloudflare|trycloudflare|hysteria2|hysteria|reality|vless|vmess|argo|tunnel|hy2|simple-so|connector|dashboard|registered|registration|quick|edge)\b`)
	quickURLRe  = regexp.MustCompile(`[a-z0-9-]+\.trycloudflare\.com`)
	subPathRe   = regexp.MustCompile(subPrefix + `(/[A-Za-z0-9_-]+)?([^A-Za-z0-9_-]|$)`)
	consoleRe   = regexp.MustCompile(consoleBase + `(/[^\s"']*)?`)
	secretKVRe  = regexp.MustCompile(`(?i)\b(pbk|sid|k|token|password|uuid)=[^&\s"']+`)
)

func redact(s string) string {
	s = nodeLinkRe.ReplaceAllString(s, "<redacted>")
	s = subPathRe.ReplaceAllString(s, "/<redacted>$2")
	s = consoleRe.ReplaceAllString(s, "/<redacted>")
	s = quickURLRe.ReplaceAllString(s, "<host>")
	s = uuidRe.ReplaceAllString(s, "<uuid>")
	s = secretKVRe.ReplaceAllString(s, "$1=<redacted>")
	s = protoWordRe.ReplaceAllString(s, "<redacted>")
	for _, key := range []string{envTunnelToken, envSubToken, envArgoAuth, envBotToken, envNotifyToken} {
		if v := strings.TrimSpace(envGet(key)); len(v) >= 8 {
			s = strings.ReplaceAll(s, v, "<redacted>")
		}
	}
	return s
}

// logSeenAt throttles repeats per message, not just consecutive
// ones: a retry loop alternating two lines must stay as quiet
// as one repeating a single line.
var logSeenAt = map[string]time.Time{}

// logf prints one plain line; the same message inside five
// minutes is suppressed so retry loops never flood the panel
// log. Distinct state changes still print immediately.
func logf(format string, args ...any) {
	msg := redact(fmt.Sprintf(format, args...))
	// The leading "site: " in call sites is a placeholder for
	// this deployment's log prefix variant (see variant.go);
	// only that line-leading prefix is swapped, "debug: " and
	// any later text pass through untouched.
	if strings.HasPrefix(msg, "site: ") {
		msg = currentLogPrefix() + ": " + strings.TrimPrefix(msg, "site: ")
	}
	now := time.Now()
	logMu.Lock()
	if at, ok := logSeenAt[msg]; ok && now.Sub(at) < 5*time.Minute {
		logMu.Unlock()
		return
	}
	if len(logSeenAt) > 256 {
		for k, at := range logSeenAt {
			if now.Sub(at) >= 5*time.Minute {
				delete(logSeenAt, k)
			}
		}
	}
	logSeenAt[msg] = now
	line := now.Format("15:04:05") + " " + msg
	logRing = append(logRing, line)
	if len(logRing) > 100 {
		logRing = logRing[len(logRing)-100:]
	}
	logMu.Unlock()
	fmt.Println(line)
}

// debugf is the opt-in full-flow trace (SIMPLE_DEBUG=1): every
// tunnel step, subscription fetch and origin arrival, so a stuck
// node can be localized to one hop. Off by default; never logs
// tokens or node links.
func debugf(format string, args ...any) {
	if envGet(envSimpleDebug) != "1" {
		return
	}
	logf("debug: "+format, args...)
}

func logTail(n int) []string {
	logMu.Lock()
	defer logMu.Unlock()
	if len(logRing) <= n {
		return append([]string{}, logRing...)
	}
	return append([]string{}, logRing[len(logRing)-n:]...)
}

func envInt(key string, def int) int {
	if v, err := strconv.Atoi(envGet(key)); err == nil && v > 0 {
		return v
	}
	return def
}

// ---------- auto-detection: port + public host ----------
//
// Nobody should have to hand-fill PORT / NODE_HOST on a panel host:
// Pterodactyl (and its forks) already export the allocation in the
// environment. Detection order, best evidence first:
//
//	port: SERVER_PORT > P_SERVER_PORT > PORT > PROT > WEBSITES_PORT
//	      > APP_PORT > HTTP_PORT > WEB_PORT > PORT0 > ALLOCATION_PORT
//	      (first valid 1-65535 wins; none -> 8443)
//	host: NODE_HOST (manual override) > panel allocation address
//	      (SERVER_IP and friends, public IP or hostname) > egress IP
//	      looked up over HTTPS in the background with backoff retry.
//
// Only a confirmed public host is ever published: loopback/private
// candidates are skipped, never used as placeholders, and direct
// nodes stay unpublished until a public host is known. The egress
// lookup never blocks startup and never logs the address. Egress
// is a candidate, not proof of ingress (NAT panels may map a
// different address); a manual NODE_HOST / NODE_PORT still
// outranks every probe.

var portEnvKeys = []string{
	"SERVER_PORT", "P_SERVER_PORT", "PORT", "PROT", "WEBSITES_PORT",
	"APP_PORT", "HTTP_PORT", "WEB_PORT", "PORT0", "ALLOCATION_PORT",
}

var allocEnvKeys = []string{
	"SERVER_IP", "P_SERVER_IP", "ALLOCATION_IP", "PTERODACTYL_IP",
	"DOMAIN", "PUBLIC_DOMAIN", "CF_DOMAIN",
	"RAILWAY_PUBLIC_DOMAIN", "RENDER_EXTERNAL_HOSTNAME", "KOYEB_PUBLIC_DOMAIN",
	"ZEABUR_WEB_URL", "SPACE_HOST", "PUBLIC_IP", "NODE_IP",
}

func detectPort(getenv func(string) string) int {
	for _, k := range portEnvKeys {
		if p, err := strconv.Atoi(strings.TrimSpace(getenv(k))); err == nil && p >= 1 && p <= 65535 {
			return p
		}
	}
	return 8443
}

// cleanHostCandidate strips scheme/path/port decoration from an
// allocation value and validates what is left as an IP or hostname.
// Returns "" for anything implausible, so a typo falls through to
// the next candidate instead of publishing a broken node.
func cleanHostCandidate(raw string) string {
	v := strings.TrimSpace(raw)
	if idx := strings.Index(v, "://"); idx != -1 {
		v = v[idx+3:]
	}
	v = strings.SplitN(v, "/", 2)[0]
	if strings.HasPrefix(v, "[") && strings.Contains(v, "]") {
		v = v[1:strings.Index(v, "]")]
	} else if strings.Count(v, ":") == 1 {
		v = strings.SplitN(v, ":", 2)[0]
	}
	v = strings.TrimSuffix(strings.TrimSpace(v), ".")
	if v == "" || len(v) > 253 || v == "0.0.0.0" || v == "::" ||
		strings.EqualFold(v, "localhost") ||
		strings.ContainsAny(v, " \t\r\n\\@,;#?[]") {
		return ""
	}
	if ip := net.ParseIP(v); ip != nil {
		return v
	}
	for _, label := range strings.Split(v, ".") {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return ""
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' || r == '-') {
				return ""
			}
		}
	}
	return v
}

func isPublicIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() ||
		ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	// Ranges Go's IsPrivate does not cover but which are never a
	// dialable public host: shared/CGNAT, benchmarking, reserved.
	for _, cidr := range []string{"100.64.0.0/10", "198.18.0.0/15", "240.0.0.0/4", "192.0.0.0/24"} {
		_, netw, err := net.ParseCIDR(cidr)
		if err == nil && netw.Contains(ip) {
			return false
		}
	}
	return true
}

// publishableHost is the single gate for every published direct
// address (nodes, subscription, owner file, TG, console links):
// a public IP, or an FQDN hostname that is not an internal name.
// Loopback/private/single-label candidates are never published.
func publishableHost(h string) bool {
	h = cleanHostCandidate(h)
	if h == "" {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return isPublicIP(ip)
	}
	lower := strings.ToLower(h)
	if !strings.Contains(lower, ".") {
		return false
	}
	for _, suf := range []string{".local", ".internal", ".intranet", ".home", ".lan", ".corp", ".localhost"} {
		if strings.HasSuffix(lower, suf) {
			return false
		}
	}
	return true
}

func validWSPath(p string) bool {
	if len(p) < 8 || p[0] != '/' {
		return false
	}
	for _, r := range p[1:] {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// wsPath returns the persisted random route for tunnel inbound i.
func (e *engine) wsPath(i int) string {
	if e.st != nil && validWSPath(e.st.WSPaths[i]) {
		return e.st.WSPaths[i]
	}
	return []string{"/ws", "/vless-ws", "/trojan-ws"}[i]
}

// detectNodeHost returns the best publishable host known
// synchronously, its source, and whether an egress lookup is
// still needed. No publishable candidate -> ("", "", true):
// there is no placeholder host any more.
func detectNodeHost(getenv func(string) string) (host, source string, needEgress bool) {
	if v := cleanHostCandidate(getenv("NODE_HOST")); publishableHost(v) {
		return v, "manual", false
	}
	for _, k := range allocEnvKeys {
		v := cleanHostCandidate(getenv(k))
		if publishableHost(v) {
			return v, "panel", false
		}
	}
	return "", "", true
}

// egressEndpoints are assembled at runtime so the lookup hosts do
// not sit as plain literals in the string table.
func egressEndpoints(getenv func(string) string) []string {
	if raw := strings.TrimSpace(getenv("IP_LOOKUP_ENDPOINTS")); raw != "" {
		if strings.EqualFold(raw, "off") {
			return nil
		}
		var out []string
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' }) {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		return out
	}
	join := func(parts ...string) string { return strings.Join(parts, "") }
	return []string{
		join("https://api.", "ipify", ".org"),
		join("https://", "icanhazip", ".com"),
		join("https://", "ifconfig", ".me/ip"),
		join("https://", "checkip.amazonaws", ".com"),
	}
}

// fetchEgressIP asks each endpoint in turn for the public egress
// address, presenting this deployment's neutral tool-style user
// agent (outboundUA), consistent with a plain HTTP client's TLS
// fingerprint.
func (e *engine) fetchEgressIP(client *http.Client, endpoints []string) string {
	for _, ep := range endpoints {
		req, err := http.NewRequest(http.MethodGet, ep, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", e.outboundUA())
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		if ip := net.ParseIP(strings.TrimSpace(string(body))); isPublicIP(ip) {
			return ip.String()
		}
	}
	return ""
}

// Test seams (shrunk by unit tests; production values stand).
var (
	egressBackoffs = []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second,
		time.Minute, 2 * time.Minute, 5 * time.Minute}
	egressRecheck = time.Hour
	// egressDelayUnit scales the per-deployment startup jitter
	// (0-4 units; survival first: ready must not wait on decor) before the first egress probe, so fleets do
	// not all query the lookup endpoints in the same second
	// after boot.
	egressDelayUnit = time.Second
)

// egressStartDelay is this deployment's startup jitter, 0-4s
// derived from the variant salt: stable per deployment, spread
// across deployments.
func (e *engine) egressStartDelay() time.Duration {
	return time.Duration(e.variantInt("egress-delay", 5)) * egressDelayUnit
}

// egressOrder returns the endpoints in a per-deployment shuffled
// order, so the first-hit lookup host is not the same for every
// installation.
func (e *engine) egressOrder(endpoints []string) []string {
	out := append([]string{}, endpoints...)
	h := e.variantHash("egress-order")
	for i := len(out) - 1; i > 0; i-- {
		j := int(h[i%len(h)]) % (i + 1)
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// cachedEgress returns the persisted egress address when it is
// still fresh (under a day old), for instant reuse at startup
// while the background recheck runs.
func (e *engine) cachedEgress() (string, bool) {
	if e == nil || e.st == nil || e.st.EgressAt <= 0 {
		return "", false
	}
	ip := net.ParseIP(e.st.EgressCache)
	if !isPublicIP(ip) {
		return "", false
	}
	age := time.Since(time.Unix(e.st.EgressAt, 0))
	if age < -24*time.Hour || age >= 24*time.Hour {
		return "", false
	}
	return ip.String(), true
}

// egressStale reports whether this probe generation has been
// superseded (settings apply) or a confirmed manual/panel host
// has won; either way the probe must stop without touching the
// published host.
func (e *engine) egressStale(gen int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return gen != e.hostGen || e.hostSource == "manual" || e.hostSource == "panel"
}

// waitEgress sleeps for d, waking early on shutdown, and reports
// whether the probe is still current afterwards.
func (e *engine) waitEgress(gen int, d time.Duration) bool {
	if d > 0 {
		select {
		case <-e.quit:
			return false
		case <-time.After(d):
		}
	}
	return !e.egressStale(gen)
}

// adoptEgress publishes ip as the egress host when the probe is
// still current. Reports (changed, adopted).
func (e *engine) adoptEgress(gen int, ip string) (bool, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if gen != e.hostGen || e.hostSource == "manual" || e.hostSource == "panel" {
		return false, false
	}
	changed := e.nodeHost != ip
	e.nodeHost, e.hostSource = ip, "egress"
	return changed, true
}

// resolveEgress fills in the public host in the background when
// neither a manual host nor a public allocation was available
// (startEngine only launches it then; a manual host set meanwhile
// bumps the generation and stops the loop). A fresh cached
// address from the state file is republished immediately, then
// rechecked in the background; the first probe waits out a
// per-deployment startup jitter so boots do not burst-query the
// lookup endpoints in lockstep. It retries with backoff until it
// lands (failure only ever means "not ready yet", never a
// placeholder publication), then re-checks hourly while the host
// source stays egress. The address itself is never logged.
func (e *engine) resolveEgress(gen int) {
	endpoints := e.egressOrder(egressEndpoints(envGet))
	if len(endpoints) == 0 || e.egressStale(gen) {
		return
	}
	if ip, fresh := e.cachedEgress(); fresh {
		if changed, ok := e.adoptEgress(gen, ip); ok && changed {
			e.publishNodes()
		}
	}
	if !e.waitEgress(gen, e.egressStartDelay()) {
		return
	}
	client := &http.Client{Timeout: 3 * time.Second}
	round := 0
	for {
		ip := e.fetchEgressIP(client, endpoints)
		if ip != "" {
			changed, ok := e.adoptEgress(gen, ip)
			if !ok {
				return
			}
			// Refresh the cross-restart cache (address only
			// ever lands in the encoded state file, never
			// in a log line).
			if e.st != nil {
				e.st.EgressCache, e.st.EgressAt = ip, time.Now().Unix()
				e.persistState()
			}
			if changed {
				e.publishNodes()
			}
			round = 0
			if egressRecheck <= 0 {
				return
			}
			if !e.waitEgress(gen, egressRecheck) {
				return
			}
			continue
		}
		wait := egressBackoffs[len(egressBackoffs)-1]
		if round < len(egressBackoffs) {
			wait = egressBackoffs[round]
		}
		round++
		// Small jitter so fleets do not retry in lockstep.
		wait += time.Duration(time.Now().UnixNano() % int64(time.Second))
		if !e.waitEgress(gen, wait) {
			return
		}
	}
}

func portFree(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func freePort() int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 18080
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// WebSocket early data is OFF by default. The node path and the
// inbound transport must agree exactly: node "?ed=N" pairs with
// inbound max_early_data=N + early_data_header_name, and either
// both are present or neither is. Half-open (node carries ed,
// inbound header only) let the client stuff the first bytes into
// the Sec-WebSocket-Protocol subprotocol header, which the
// preferred-front + edge + http2 tunnel layers may strip or
// reject, killing the handshake while registration looks healthy.
// EARLY_DATA=1 (panel env, set before process start) opts in to
// the fully paired form; verify on the real client before relying
// on it.
const earlyDataMax = 2560

// vmessTransport builds a WS inbound transport, paired with the
// published node path by construction: both read the same engine
// field, decided once at startup, so the two sides never drift.
func vmessTransport(on bool, path string) map[string]any {
	tr := map[string]any{"type": "ws", "path": path}
	if on {
		tr["max_early_data"] = earlyDataMax
		tr["early_data_header_name"] = "Sec-WebSocket-Protocol"
	}
	return tr
}

func startEngine() error {
	scrubSensitiveEnv()
	gMu.Lock()
	defer gMu.Unlock()
	if g != nil {
		return nil
	}
	saved := loadSettingsFile(prefsFileName)
	launcher := loadSettingsFile(launcherFileName)
	probe := &engine{saved: saved, launcher: launcher}
	sni := probe.cfg("sni")
	if sni == "" {
		sni = "www.microsoft.com"
	}
	st, err := loadState(sni)
	if err != nil {
		return err
	}
	port := detectPort(envGet)
	// ARGO_PORT is the tunnel origin mux: console, subscription,
	// homepage and the three WS protocol paths all land here, so
	// the fixed-token dashboard origin stays http://127.0.0.1:8001
	// by default exactly like the template.
	argo := probe.argoPortCfg()
	if argo == port || !portFree(argo) {
		argo = freePort()
		for argo == port {
			argo = freePort()
		}
		defer logf("site: local port adjusted")
	}
	used := map[int]bool{port: true, argo: true}
	alloc := func() int {
		for {
			p := freePort()
			if !used[p] {
				used[p] = true
				return p
			}
		}
	}
	nodeHost, hostSource, needEgress := detectNodeHost(envGet)
	if v := probe.cfg("node_host"); v != "" {
		// Saved/launcher hand-filled host wins only if publishable;
		// a loopback/private value is ignored (console shows why)
		// and detection/egress carries on instead.
		if h := cleanHostCandidate(v); publishableHost(h) {
			nodeHost, hostSource, needEgress = h, "manual", false
		}
	}
	e := &engine{
		st: st, port: port, sni: sni, nodeHost: nodeHost, hostSource: hostSource,
		originPort: argo, vmessPort: argo,
		realityPort: alloc(),
		saved:       saved, launcher: launcher,
		health: "starting", startedAt: time.Now(),
		quit: make(chan struct{}), tunnelRestart: make(chan struct{}, 1),
	}
	e.memLimitMB = applyMemoryBudget()
	e.connSem = make(chan struct{}, e.maxConn())
	e.earlyData = e.earlyDataOn()
	e.publishPort = port
	if n, err := strconv.Atoi(e.cfg("node_port")); err == nil && n >= 1 && n <= 65535 {
		e.publishPort = n
	}
	e.cfgRaw = e.buildBoxConfig()
	if err := e.startBox(); err != nil {
		return err
	}
	e.startHTTP()
	if err := e.startFront(); err != nil {
		return err
	}
	g = e
	logf("site: listening on %d", e.port)
	e.countryDone = make(chan struct{})
	e.countryDeadline = time.Now().Add(countryWaitBound)
	go e.resolveCountry()
	e.publishNodes()
	// Egress probing only runs when no publishable host is
	// confirmed yet: a manual NODE_HOST / saved host or a public
	// panel allocation sets needEgress=false in detectNodeHost
	// (and the saved-host override above), so a confirmed host
	// never triggers lookup traffic.
	if needEgress {
		go e.resolveEgress(0)
	}
	go e.watchdog()
	go e.tunnelSupervisor()
	return nil
}

// buildBoxConfig renders the sing-box config from current
// settings: REALITY + HY2 direct, VMess/VLESS/Trojan WS inbounds
// on loopback behind the ARGO_PORT mux. WS inbounds carry no tls
// block (TLS terminates at the edge; origin is plain WS).
func (e *engine) buildBoxConfig() []byte {
	st := e.st
	sni := e.cfg("sni")
	if sni == "" {
		sni = "www.microsoft.com"
	}
	e.sni = sni
	dnsCfg := map[string]any{
		"servers": []map[string]any{{"type": "local", "tag": "local"}},
		"final":   "local", "strategy": "prefer_ipv4",
	}
	if ds := e.cfg("dns"); ds != "" {
		dnsCfg = map[string]any{
			"servers": []map[string]any{{"type": "udp", "tag": "local", "server": ds}},
			"final":   "local", "strategy": "prefer_ipv4",
		}
	}
	hy2 := map[string]any{
		"tag": "hy2", "type": "hysteria2",
		"listen": "::", "listen_port": e.port,
		"users": []map[string]any{{"password": st.UUID}},
		"tls": map[string]any{
			"enabled": true, "alpn": []string{"h3"},
			"certificate": []string{st.CertPEM},
			"key":         []string{st.KeyPEM},
		},
	}
	up, _ := strconv.Atoi(e.cfg("hy2_up"))
	down, _ := strconv.Atoi(e.cfg("hy2_down"))
	if up > 0 || down > 0 {
		if up > 0 {
			hy2["up_mbps"] = up
		}
		if down > 0 {
			hy2["down_mbps"] = down
		}
	} else {
		hy2["ignore_client_bandwidth"] = true
	}
	wsTr := func(path string) map[string]any { return vmessTransport(e.earlyData, path) }
	cfg := map[string]any{
		"log": map[string]any{"disabled": true},
		"dns": dnsCfg,
		"inbounds": []map[string]any{
			{
				"tag": "reality", "type": "vless",
				"listen": "127.0.0.1", "listen_port": e.realityPort,
				"users": []map[string]any{{"uuid": st.UUID, "flow": "xtls-rprx-vision"}},
				"tls": map[string]any{
					"enabled": true, "server_name": sni,
					"reality": map[string]any{
						"enabled":     true,
						"handshake":   map[string]any{"server": sni, "server_port": 443},
						"private_key": st.PrivateKey,
						"short_id":    []string{st.ShortID},
					},
				},
			},
			hy2,
			{
				// No listen address: the site mux upgrades the
				// websocket itself and injects the connection
				// (see wsInbound), so these inbounds open no
				// loopback listener of their own.
				"tag": "vmess-ws", "type": "vmess",
				"users":     []map[string]any{{"uuid": st.UUID, "alterId": 0}},
				"transport": wsTr(e.wsPath(0)),
			},
			{
				"tag": "vless-ws", "type": "vless",
				"users":     []map[string]any{{"uuid": st.UUID}},
				"transport": wsTr(e.wsPath(1)),
			},
			{
				"tag": "trojan-ws", "type": "trojan",
				"users":     []map[string]any{{"password": st.UUID}},
				"transport": wsTr(e.wsPath(2)),
			},
		},
		"outbounds": []map[string]any{{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct", "default_domain_resolver": "local"},
	}
	raw, _ := json.Marshal(cfg)
	return raw
}

func (e *engine) startBox() error {
	ctx := buildContext(context.Background())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, e.cfgRaw)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		return fmt.Errorf("core: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return fmt.Errorf("start: %w", err)
	}
	e.mu.Lock()
	e.box = inst
	e.mu.Unlock()
	return nil
}

// subPrefix is the owner-chosen subscription path, assembled at
// runtime so the literal does not appear in the .so string table.
var subPrefix = strings.Join([]string{"/zhk", "arc"}, "")

// subPath is the legacy subscription route: the bare path plus a
// persisted 128-bit random token segment, kept working for URLs
// imported before the bare path became the primary route. The old
// /sub and every other unknown path return a byte-identical 404.
func (e *engine) subPath() string { return subPrefix + "/" + e.subToken() }

// notFound is the one and only 404: same status, headers and
// body bytes for unknown paths, bare WS paths, unauthenticated
// console/API paths, wrong passwords and method mismatches.
// Every copy carries the same script-built login form (heading
// click creates it, posting to <current-path>/login); only at
// the console base does that post land anywhere, everywhere
// else it returns this same page. No probe can tell the door
// from a dead end by bytes, length or headers.
// The error pages are per-deployment variants: title and heading
// wording, colour scheme, font stack, column width, alignment,
// paragraph order and button text all derive from the variant
// salt, so a random-path 404 does not name the family in one
// request, while every 404 within a deployment stays
// byte-identical (no door differential). The 400 page shares the
// style pools so the two look like one ordinary site. No brand
// word appears on either page; the home link is generic.

// errorStyle is the shared cosmetic pick for both error pages.
type errorStyle struct {
	bg, fg, accent, border, inputBg string
	font, width, align, home        string
	order                           int
}

func (e *engine) errorStyle() errorStyle {
	schemes := []struct{ bg, fg, accent, border, inputBg string }{
		{"#050914", "#edf6ff", "#75dcff", "#2b4066", "#0d1d35"},
		{"#0a1730", "#e8eef7", "#8fd0ff", "#2b4066", "#16233a"},
		{"#0e1420", "#e8eef7", "#8fd0ff", "#2b4066", "#16233a"},
		{"#0b1220", "#dbeafe", "#7dd3fc", "#1e3a5f", "#111c2e"},
		{"#101827", "#e2e8f0", "#93c5fd", "#334155", "#1e293b"},
		{"#0d1526", "#e0f2fe", "#38bdf8", "#1e40af", "#172554"},
	}
	sc := schemes[e.variantInt("err-scheme", len(schemes))]
	return errorStyle{
		bg: sc.bg, fg: sc.fg, accent: sc.accent, border: sc.border, inputBg: sc.inputBg,
		font: e.variantPick("err-font", []string{
			"system-ui,sans-serif",
			"-apple-system,'Segoe UI',Roboto,sans-serif",
			"'Helvetica Neue',Arial,sans-serif",
			"Georgia,'Times New Roman',serif",
			"Verdana,Geneva,sans-serif",
			"'Trebuchet MS',Tahoma,sans-serif",
		}),
		width: e.variantPick("err-width", []string{"560px", "640px", "700px", "760px", "820px"}),
		align: e.variantPick("err-align", []string{"left", "left", "center"}),
		home: e.variantPick("err-home", []string{
			"Back to home", "Return to the homepage", "Go to the front page",
			"Home", "Back to start", "Return home",
		}),
		order: e.variantInt("err-order", 3),
	}
}

func (st errorStyle) css(extra bool) string {
	css := "body{font-family:" + st.font + ";background:" + st.bg +
		";color:" + st.fg + ";max-width:" + st.width +
		";margin:0 auto;padding:20px;line-height:1.5;text-align:" + st.align + "}" +
		"a{color:" + st.accent + "}"
	if extra {
		css += "input,button{font:inherit;padding:8px 12px;border-radius:8px;border:1px solid " +
			st.border + ";background:" + st.inputBg + ";color:" + st.fg + "}" +
			"button{cursor:pointer}"
	}
	return css
}

// errorBody assembles heading/intro/home-link in the deployment's
// paragraph order. headingHTML is already-rendered markup.
func (st errorStyle) errorBody(headingHTML, intro string) string {
	home := `<p><a href="/">` + st.home + `</a></p>`
	para := ""
	if intro != "" {
		para = "<p>" + intro + "</p>"
	}
	switch st.order {
	case 1:
		return headingHTML + home + para
	case 2:
		if para == "" {
			return headingHTML + home
		}
		return headingHTML + para
	default:
		return headingHTML + para + home
	}
}

// notFoundPage renders this deployment's 404. The static markup
// carries no form element at all: the login form is built by
// script when the heading is clicked (posting to
// <current-path>/login), so the served bytes show an ordinary
// error page and only the console base answers the post.
func (e *engine) notFoundPage() string {
	st := e.errorStyle()
	title := e.variantPick("404-title", []string{
		"Not found", "Page not found", "404 Not Found", "Not Found",
		"404", "Page Not Found", "404 - Not Found",
	})
	heading := e.variantPick("404-heading", []string{
		"404 — page not found", "Page not found", "404 Not Found",
		"This page could not be found", "Not found", "404 — Not Found",
		"The page you requested was not found", "Oops, page not found",
	})
	intro := e.variantPick("404-intro", []string{
		"The page you are looking for does not exist or has been moved.",
		"Sorry, we could not find that page.",
		"The requested URL was not found on this server.",
		"It may have been removed, renamed, or is temporarily unavailable.",
		"The link may be broken, or the page may have been removed.",
		"",
	})
	button := e.variantPick("404-button", []string{
		"Sign in", "Log in", "Continue", "Submit", "Enter",
	})
	titleID := e.variantPick("404-title-id", []string{"t", "title", "h", "heading", "ttl"})
	formID := e.variantPick("404-form-id", []string{"f", "login", "signin", "auth", "gate"})
	placeholder := ""
	if e.variantInt("404-placeholder", 2) == 0 {
		placeholder = "Password"
	}
	// Script skeleton variants: trigger event, binding style,
	// variable names, action construction and append target all
	// vary per deployment, so the door script is not one fixed
	// skeleton across installations. Function is unchanged:
	// heading interaction builds the form posting to
	// <current-path>/login, and every 404 stays byte-identical
	// within the deployment.
	fv := e.variantPick("404-fvar", []string{"f", "fm", "form", "el", "box"})
	iv := e.variantPick("404-ivar", []string{"i", "pw", "inp", "field", "p"})
	bv := e.variantPick("404-bvar", []string{"b", "btn", "go", "sb", "ok"})
	act := e.variantPick("404-action", []string{
		`location.pathname.replace(/\/$/,"")+"/login"`,
		`location.pathname.replace(/\/+$/,"")+"/login"`,
		`(location.pathname.endsWith("/")?location.pathname.slice(0,-1):location.pathname)+"/login"`,
		`location.pathname.split("/").filter(Boolean).join("/").replace(/^/,"/")+"/login"`,
	})
	appendTo := e.variantPick("404-append", []string{
		"document.body",
		`document.getElementById("` + titleID + `").parentNode.parentNode`,
		"document.querySelector('main')||document.body",
	})
	ph := ""
	if placeholder != "" {
		ph = iv + `.placeholder="` + placeholder + `";`
	}
	ac := ""
	if e.variantInt("404-autocomplete", 2) == 0 {
		ac = iv + `.autocomplete="current-password";`
	}
	body := `if(document.getElementById("` + formID + `"))return;` +
		`var ` + fv + `=document.createElement("form");` + fv + `.id="` + formID + `";` + fv + `.method="post";` +
		fv + `.action=` + act + `;` + fv + `.style.marginTop="18px";` +
		`var ` + iv + `=document.createElement("input");` + iv + `.name="password";` + iv + `.type="password";` +
		ac + iv + `.setAttribute("aria-label","Password");` + ph +
		`var ` + bv + `=document.createElement("button");` + bv + `.textContent="` + button + `";` +
		fv + `.appendChild(` + iv + `);` + fv + `.appendChild(document.createTextNode(" "));` + fv + `.appendChild(` + bv + `);` +
		appendTo + `.appendChild(` + fv + `);` + iv + `.focus()`
	ev := e.variantPick("404-event", []string{"click", "click", "click", "dblclick"})
	var script string
	switch e.variantInt("404-bind", 3) {
	case 1:
		script = `<script>document.getElementById("` + titleID + `").addEventListener("` + ev + `",function(){` + body + `});</script>`
	case 2:
		script = `<script>var h=document.getElementById("` + titleID + `");h["on` + ev + `"]=function(){` + body + `};</script>`
	default:
		script = `<script>document.getElementById("` + titleID + `").on` + ev + `=function(){` + body + `};</script>`
	}
	headingHTML := `<h1><a id="` + titleID + `" style="color:inherit;text-decoration:none">` + heading + `</a></h1>`
	return `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<title>` + title + `</title><style>` + st.css(true) + `</style></head>` +
		`<body>` + st.errorBody(headingHTML, intro) + script + `</body></html>`
}

// badRequestPage renders this deployment's 400 in the same style
// pools as the 404, so garbage bytes and a missing Host get an
// ordinary-looking site error, not a family signature.
func (e *engine) badRequestPage() string {
	st := e.errorStyle()
	title := e.variantPick("400-title", []string{
		"Bad request", "400 Bad Request", "Bad Request", "400",
		"400 - Bad Request",
	})
	heading := e.variantPick("400-heading", []string{
		"400 — bad request", "Bad request", "400 Bad Request",
		"Bad Request", "400 — Bad Request",
	})
	intro := e.variantPick("400-intro", []string{
		"Your browser sent a request that this server could not understand.",
		"The request could not be understood by the server.",
		"Sorry, that request was not valid.",
		"",
	})
	return `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<title>` + title + `</title><style>` + st.css(false) + `</style></head>` +
		`<body>` + st.errorBody("<h1>"+heading+"</h1>", intro) + `</body></html>`
}

// Default (stateless) renders, kept under the old names for
// callers/tests without an engine at hand. A real deployment's
// pages come from its own salt via the methods above; a
// stateless engine renders exactly these bytes.
var (
	notFoundPage   = (&engine{}).notFoundPage()
	badRequestPage = (&engine{}).badRequestPage()
)

func (e *engine) notFound(w http.ResponseWriter) {
	page := e.notFoundPage()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(page)))
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, page)
}

// notFoundDoor is kept as a name for the console-base call site;
// it serves exactly the same bytes as every other 404.
func (e *engine) notFoundDoor(w http.ResponseWriter) { e.notFound(w) }

// badRequestResponse is the raw 400 answer for bytes that never
// reach the HTTP server (front-door garbage, missing Host). The
// header set and order mirror an ordinary Go server response:
// Content-Type and X-Content-Type-Options as the site's handler
// sets them, then the automatic Date and Content-Length, then
// Connection: close.
func (e *engine) badRequestResponse() string {
	body := e.badRequestPage()
	return fmt.Sprintf("HTTP/1.1 400 Bad Request\r\n"+
		"Content-Type: text/html; charset=utf-8\r\n"+
		"X-Content-Type-Options: nosniff\r\n"+
		"Date: %s\r\n"+
		"Content-Length: %d\r\nConnection: close\r\n\r\n%s",
		time.Now().UTC().Format(http.TimeFormat), len(body), body)
}

// hasTunnelHeaders reports whether the request arrived through
// the tunnel edge (which stamps Cf-* headers) rather than from a
// direct loopback caller such as the watchdog.
func hasTunnelHeaders(r *http.Request) bool {
	for name := range r.Header {
		if strings.HasPrefix(strings.ToLower(name), "cf-") {
			return true
		}
	}
	return false
}

// handler is the public front door (main port); originHandler is
// the loopback origin the tunnel connector dials. They share one
// mux except /healthz: on the main port it is always the plain
// 404, with or without tunnel headers, so no probe can tell the
// path exists; only a direct loopback GET/HEAD on the origin
// (the watchdog) gets the health reply.
// validWSUpgrade reports whether r is a well-formed websocket
// upgrade (the shape a real WS client sends). Anything else
// carrying an Upgrade header is a failed upgrade: it gets the
// ordinary 404 face and the connection closes, exactly like an
// ordinary request that asked for Connection: close, instead of
// hanging open on keepalive as a differential tell.
func validWSUpgrade(r *http.Request) bool {
	return r.Method == http.MethodGet &&
		strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") &&
		r.Header.Get("Sec-WebSocket-Key") != "" &&
		r.Header.Get("Sec-WebSocket-Version") != ""
}

func (e *engine) handler() http.Handler { return e.handlerOn(false) }

func (e *engine) originHandler() http.Handler { return e.handlerOn(true) }

func (e *engine) handlerOn(origin bool) http.Handler {
	// One mux for front door and tunnel origin alike: game site,
	// image preview, subscription, console, and the three WS
	// protocol paths proxied to their loopback inbounds. Route
	// order is collision priority: subscription and console are
	// matched before the public game paths, and everything else
	// is the same byte-identical 404.
	wsTags := map[string]string{
		e.wsPath(0): "vmess-ws", e.wsPath(1): "vless-ws", e.wsPath(2): "trojan-ws",
	}
	serveSub := func(w http.ResponseWriter, r *http.Request) {
		e.waitCountry(r)
		snap := e.snapshot()
		links := e.nodesFrom(snap)
		if len(links) == 0 {
			// Nothing publishable yet (direct host unconfirmed and
			// tunnel unregistered): say so instead of handing a
			// client an empty/placeholder subscription to import.
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "not ready\n")
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Robots-Tag", "noindex")
		_, _ = io.WriteString(w, subscriptionFrom(links))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Tag which face the request arrived on (direct front
		// door vs tunnel origin) so asset tags can be
		// domain-separated per face downstream.
		r = withFace(r, origin)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.RequestURI == "*" {
			// Asterisk-form (OPTIONS *): same face as any
			// unknown path, never a stock server reply.
			e.notFound(w)
			return
		}
		path := r.URL.Path
		if r.Header.Get("Upgrade") != "" && !r.Close &&
			!(wsTags[path] != "" && validWSUpgrade(r)) {
			// Failed upgrade (unknown path, or a WS path with a
			// malformed upgrade): answer and close, the same
			// face an ordinary Connection: close request gets.
			// First requests on a connection are rewritten by
			// the peek layer so the server itself emits the
			// close header in canonical position (r.Close is
			// already set then); this covers later keepalive
			// requests. A valid upgrade on a real WS path is
			// untouched.
			w.Header().Set("Connection", "close")
		}
		sub := e.subPrefixCfg()
		cp := consoleBase
		get := r.Method == http.MethodGet || r.Method == http.MethodHead
		switch {
		case path == "/" && get:
			e.serveHome(w, r)
		case path == "/preview" && r.Method == http.MethodPost:
			e.servePreview(w, r)
		case path == sub && get:
			serveSub(w, r)
		case strings.HasPrefix(path, sub+"/") && get &&
			subtle.ConstantTimeCompare([]byte(path), []byte(sub+"/"+e.subToken())) == 1:
			serveSub(w, r)
		case wsTags[path] != "":
			if !validWSUpgrade(r) {
				// Same face as every unknown path. A bare probe
				// (no Upgrade header) keeps keepalive as usual;
				// a failed upgrade closes, per the preset above.
				e.notFound(w)
				return
			}
			in := wsInboundByTag(wsTags[path])
			if in == nil {
				if !r.Close {
					w.Header().Set("Connection", "close")
				}
				e.notFound(w)
				return
			}
			if !e.acquireConn() {
				w.Header().Set("Retry-After", "30")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "busy\n")
				return
			}
			defer e.releaseConn()
			in.serveWS(w, r, e)
		case path == "/healthz":
			remoteHost, _, _ := net.SplitHostPort(r.RemoteAddr)
			if !origin || !get ||
				net.ParseIP(remoteHost) == nil || !net.ParseIP(remoteHost).IsLoopback() ||
				hasTunnelHeaders(r) {
				e.notFound(w)
				return
			}
			// ok means the site is serving, exactly as on the
			// public face: a degraded remote link does not make
			// the homepage down, so it must not flip ok either.
			// Field names match /api/status (uptime_s).
			raw, _ := json.Marshal(map[string]any{
				"ok":       true,
				"uptime_s": e.uptimeSec(),
			})
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
			_, _ = w.Write(raw)
		case path == cp && get:
			// Console base: signed-in browsers get the console;
			// everyone else gets the ordinary fake 404 whose
			// heading is the only door. No naked login page.
			if !validSession(r) {
				e.notFoundDoor(w)
				return
			}
			e.serveConsole(w, r, cp)
		case path == cp+"/login" && r.Method == http.MethodPost:
			e.serveLogin(w, r, cp)
		case strings.HasPrefix(path, cp+"/api/"):
			if !validSession(r) {
				e.notFound(w)
				return
			}
			e.serveConsole(w, r, cp)
		case get && path == "/favicon.ico":
			e.serveFavicon(w, r)
		case get && path == "/robots.txt":
			serveRobots(w, r)
		case get && path == "/leaderboard":
			e.serveLeaderboardPage(w, r)
		case get && path == "/spectate":
			e.serveSpectate(w, r)
		case get && path == "/image-preview":
			e.servePreviewPage(w, r)
		case get && path == "/about":
			e.serveAbout(w, r)
		case get && path == "/assets/arena.css":
			e.serveAsset(w, r, "text/css; charset=utf-8", arenaCSS)
		case get && path == "/assets/arena.js":
			e.serveAsset(w, r, "text/javascript; charset=utf-8", arenaJS)
		case get && path == "/api/status":
			e.serveGameStatus(w, r)
		case get && path == "/api/leaderboard":
			e.serveGameLeaderboard(w, r)
		case path == "/api/join" && r.Method == http.MethodPost:
			e.serveJoin(w, r)
		case path == "/api/score" && r.Method == http.MethodPost:
			e.serveScore(w, r)
		default:
			e.notFound(w)
		}
	})
}

// serveLogin is the internal login post behind the fake-404
// heading. Wrong password, throttled attempts and every other
// failure answer the same byte-identical 404.
func (e *engine) serveLogin(w http.ResponseWriter, r *http.Request, cp string) {
	key := loginKey(r)
	if loginLocked(key) {
		e.notFound(w)
		return
	}
	_ = r.ParseForm()
	if subtle.ConstantTimeCompare([]byte(r.FormValue("password")), []byte(e.consolePassword())) != 1 {
		// No artificial delay: a fixed failure sleep would make
		// this endpoint distinguishable from an unknown path by
		// timing alone. The lockout in recordLoginFailure is the
		// throttle; failure, lockout and unknown path all answer
		// the same 404 at the same speed.
		recordLoginFailure(key)
		e.notFound(w)
		return
	}
	clearLoginFailures(key)
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: newSession(), Path: cp,
		MaxAge: 30 * 24 * 3600, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, cp, http.StatusSeeOther)
}

func (e *engine) serveConsole(w http.ResponseWriter, r *http.Request, cp string) {
	path := r.URL.Path
	if path == cp && r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, e.consolePage())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	switch {
	case path == cp+consoleAPIState && r.Method == http.MethodGet:
		_ = enc.Encode(e.consoleState())
	case path == cp+consoleAPISave && r.Method == http.MethodPost:
		var body map[string]string
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil {
			_ = enc.Encode(map[string]string{"error": "请求格式不对"})
			return
		}
		e.mu.Lock()
		old := e.saved
		next := old
		e.mu.Unlock()
		next.TunnelEnable = parseBoolSel(body["tunnel_enable"])
		next.TGEnable = parseBoolSel(body["tg_enable"])
		next.EarlyData = parseBoolSel(body["early_data"])
		next.ArgoPort, next.ArgoDomain = body["argo_port"], body["argo_domain"]
		next.NodeHost, next.NodePort = body["node_host"], body["node_port"]
		next.Preferred, next.SubPath = body["preferred"], body["sub_path"]
		next.ChatID, next.Prefix = body["chat_id"], body["prefix"]
		// Clearing a hand-filled prefix returns to the detected
		// country; the tombstone stops launcher/env resurrecting it.
		if next.Prefix != "" {
			next.PrefixCleared = false
		} else if old.Prefix != "" {
			next.PrefixCleared = true
		}
		next.HY2Up, next.HY2Down = body["hy2_up"], body["hy2_down"]
		next.SNI, next.FP, next.DNS, next.MaxConn = body["sni"], body["fp"], body["dns"], body["max_conn"]
		// Secret fields: blank = keep, "-" = clear.
		if v := body["argo_auth"]; v == "-" {
			next.ArgoAuth = ""
		} else if v != "" {
			next.ArgoAuth = v
		}
		passChanged := false
		if v := body["console_pass"]; v == "-" {
			// "-" clears the saved password, falling back to the
			// launcher value or the built-in default.
			passChanged = next.ConsolePass != ""
			next.ConsolePass = ""
		} else if v != "" {
			if _, src := e.consolePasswordSource(); src == "env" {
				_ = enc.Encode(map[string]string{"error": "环境变量 " + envAdminPass + " 覆盖中，改密不生效，先撤环境变量"})
				return
			}
			if v == adminDefaultPassword {
				_ = enc.Encode(map[string]string{"error": "新密码不能和默认密码相同"})
				return
			}
			if len(v) < 8 {
				_ = enc.Encode(map[string]string{"error": "新密码至少 8 位"})
				return
			}
			passChanged = next.ConsolePass != v
			next.ConsolePass = v
		}
		if body["bot_token"] == "-" && body["chat_id"] == "-" {
			next.BotToken, next.ChatID, next.TGCleared = "", "", true
		} else {
			if v := body["bot_token"]; v != "" && v != "-" {
				next.BotToken = v
				next.TGCleared = false
			}
			if body["chat_id"] != "" && body["chat_id"] != "-" {
				next.TGCleared = false
			}
		}
		if msg := validateSettings(next, e); msg != "" {
			_ = enc.Encode(map[string]string{"error": msg})
			return
		}
		if err := savePrefs(next); err != nil {
			_ = enc.Encode(map[string]string{"error": "保存落盘失败，配置未改动"})
			return
		}
		e.mu.Lock()
		e.saved = next
		e.mu.Unlock()
		if passChanged {
			// A password change kicks every other session; the
			// current one stays signed in.
			if tok, ok := sessionToken(r); ok {
				dropOtherSessions(tok)
			}
		}
		// Respond first, apply in background: no 502/404/bounce.
		_ = enc.Encode(map[string]string{"ok": "已保存"})
		go e.applySettings(old, next)
	case path == cp+consoleAPIRefresh && r.Method == http.MethodPost:
		e.restartTunnel()
		_ = enc.Encode(map[string]string{"ok": "隧道刷新中，域名可能变化"})
	case path == cp+consoleAPIChatID && r.Method == http.MethodPost:
		id, err := e.tgFetchChatID()
		if err != nil {
			_ = enc.Encode(map[string]string{"error": "获取失败：" + err.Error()})
			return
		}
		_ = enc.Encode(map[string]string{"chat_id": id})
	case path == cp+consoleAPITGTest && r.Method == http.MethodPost:
		if !e.tgEnabled() {
			_ = enc.Encode(map[string]string{"error": "TG 通知开关是关的"})
			return
		}
		// Force bypasses debounce/fingerprint, never the ready
		// gate: an unready test send would ship placeholder data.
		if queued, why := e.tgNotifyReady(true); !queued {
			_ = enc.Encode(map[string]string{"error": why})
			return
		}
		_ = enc.Encode(map[string]string{"ok": "测试通知已排发"})
	default:
		e.notFound(w)
	}
}

// readHeaderTimeout bounds how long a connection may take to
// deliver its request head, identically at every layer that
// peeks at the first bytes (front-door classifier, Host peek)
// and in the HTTP servers themselves, so a half-sent token
// hangs no longer here than on an ordinary web server.
const readHeaderTimeout = 10 * time.Second

func (e *engine) startHTTP() {
	srv := &http.Server{Addr: fmt.Sprintf("127.0.0.1:%d", e.vmessPort), Handler: e.originHandler(), ReadHeaderTimeout: readHeaderTimeout, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	e.mu.Lock()
	e.httpSrv = srv
	e.mu.Unlock()
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		logf("site: local port unavailable, retrying")
		return
	}
	go func() { _ = srv.Serve(hostPeekListener{ln, e}) }()
}

// ---------- front door: one TCP port, web + REALITY ----------
//
// The panel port is shared: plain HTTP (browser homepage and the
// subscription path) is served by the same mux as the tunnel
// origin, everything else (TLS ClientHello) is relayed untouched
// to the loopback REALITY inbound. Published node port unchanged.

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

type chanListener struct {
	ch   chan net.Conn
	addr net.Addr
	done chan struct{}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *chanListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return nil
}
func (l *chanListener) Addr() net.Addr { return l.addr }

// Front-door classification. The port carries plain HTTP (the
// site) and TLS (the direct node) side by side, so the first
// bytes decide. Classification reads until the decision is
// certain instead of trusting one Read: a request line split
// across TCP segments ("G" then "ET / ...") must land on the
// web server exactly like an unsplit one, and every method
// token (TRACE, CONNECT, custom verbs) is HTTP, not just the
// common seven. A TLS record is decided on its first byte so
// the handshake is never held up waiting for more. Anything
// else is neither and gets the site's plain 400, the same
// answer an ordinary web server gives garbage bytes, instead
// of being forwarded into the TLS inbound where its fallback
// behaviour would be a tell.
type frontKind int

const (
	frontNeedMore frontKind = iota
	frontHTTP
	frontTLS
	frontOther
)

func classifyFront(b []byte) frontKind {
	if len(b) == 0 {
		return frontNeedMore
	}
	if b[0] == 0x16 { // TLS handshake record
		return frontTLS
	}
	// Method token per RFC 7230 tchar, the same set Go's own
	// HTTP parser accepts: one-char and dotted methods are
	// HTTP here exactly as they are to the web server behind
	// us, so the boundary is the parser's, not a private one.
	// The length cap only bounds the undecided read.
	for i, c := range b {
		if c == ' ' {
			if i >= 1 {
				return frontHTTP
			}
			return frontOther
		}
		if !isTokenChar(c) {
			return frontOther
		}
		if i >= 64 {
			return frontOther
		}
	}
	return frontNeedMore
}

func isHTTPStart(b []byte) bool { return classifyFront(b) == frontHTTP }

// isTokenChar reports RFC 7230 tchar membership.
func isTokenChar(c byte) bool {
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func (e *engine) startFront() error {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", e.port))
	if err != nil {
		return fmt.Errorf("front bind %d: %w", e.port, err)
	}
	e.mu.Lock()
	e.frontLn = ln
	e.mu.Unlock()
	cl := &chanListener{ch: make(chan net.Conn, 16), addr: ln.Addr(), done: make(chan struct{})}
	web := &http.Server{Handler: e.handler(), ReadHeaderTimeout: readHeaderTimeout, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	go func() { _ = web.Serve(hostPeekListener{cl, e}) }()
	go func() {
		defer func() { _ = cl.Close() }()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go e.frontConn(conn, cl)
		}
	}()
	return nil
}

// acquireConn takes one long-connection slot (direct front-door
// connections and tunnel WS upgrades share the cap). A nil
// semaphore (unit-test engines) means uncapped.
func (e *engine) acquireConn() bool {
	if e.connSem == nil {
		return true
	}
	select {
	case e.connSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (e *engine) releaseConn() {
	if e.connSem == nil {
		return
	}
	select {
	case <-e.connSem:
	default:
	}
}

// releaseConnWrap returns the slot when the wrapped conn closes
// (HTTP connections handed to the web server).
type releaseConnWrap struct {
	net.Conn
	once sync.Once
	e    *engine
}

func (c *releaseConnWrap) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.e.releaseConn)
	return err
}

func (e *engine) frontConn(conn net.Conn, cl *chanListener) {
	if !e.acquireConn() {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(readHeaderTimeout))
	var head []byte
	buf := make([]byte, 4096)
	for classifyFront(head) == frontNeedMore {
		n, err := conn.Read(buf)
		if n > 0 {
			head = append(head, buf[:n]...)
		}
		if err != nil || len(head) >= 64<<10 {
			break
		}
	}
	if len(head) == 0 {
		_ = conn.Close()
		e.releaseConn()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if k := classifyFront(head); k == frontOther || k == frontNeedMore {
		// Neither HTTP nor TLS (including a half-sent token
		// that hit the header deadline): plain site-style 400
		// and close, like any web server handed garbage bytes.
		resp := e.badRequestResponse()
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(conn, resp)
		_ = conn.Close()
		e.releaseConn()
		return
	}
	if classifyFront(head) == frontHTTP {
		pc := &releaseConnWrap{e: e, Conn: &prefixConn{Conn: conn, r: io.MultiReader(strings.NewReader(string(head)), conn)}}
		select {
		case cl.ch <- pc:
		case <-cl.done:
			_ = pc.Close()
		}
		return
	}
	defer e.releaseConn()
	up, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", e.realityPort), 5*time.Second)
	if err != nil {
		_ = conn.Close()
		return
	}
	if _, err := up.Write(head); err != nil {
		_ = up.Close()
		_ = conn.Close()
		return
	}
	go func() {
		_, _ = io.Copy(up, conn)
		_ = up.Close()
	}()
	_, _ = io.Copy(conn, up)
	_ = conn.Close()
	_ = up.Close()
}

// ---------- missing-Host 400 in site style ----------
//
// Go's http server answers an HTTP/1.1 request without a Host
// header itself, in bare stock style unlike anything else the
// site serves, before the handler ever runs. The peek listener
// reads the first request head; a missing/empty Host on
// HTTP/1.1+ (absolute-form targets excepted, they carry the
// host) gets the site's own 400 page and a close, everything
// else is replayed untouched into the server. Later keepalive
// requests on the same connection are the server's business,
// as on any ordinary site.

type hostPeekListener struct {
	net.Listener
	e *engine // for this deployment's 400 variant
}

func (l hostPeekListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &hostPeekConn{Conn: conn, e: l.e}, nil
}

type hostPeekConn struct {
	net.Conn
	e       *engine
	buf     []byte
	checked bool
	err     error
}

func (c *hostPeekConn) Read(p []byte) (int, error) {
	if !c.checked {
		c.checked = true
		c.peek()
	}
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Read(p)
}

func (c *hostPeekConn) peek() {
	_ = c.Conn.SetReadDeadline(time.Now().Add(readHeaderTimeout))
	defer func() { _ = c.Conn.SetReadDeadline(time.Time{}) }()
	tmp := make([]byte, 4096)
	for len(c.buf) < 64<<10 {
		n, err := c.Conn.Read(tmp)
		if n > 0 {
			c.buf = append(c.buf, tmp[:n]...)
		}
		if err != nil || headerHeadComplete(c.buf) {
			break
		}
	}
	if rewritten, ok := rewriteAsterisk(c.buf); ok {
		// OPTIONS *: Go's server answers it itself (stock 200,
		// or stock 400 without Host) before the handler runs.
		// Rewrite the target to / (splicing a Host if missing)
		// so the handler answers the site's own 404 face.
		c.buf = rewritten
		return
	}
	if rewritten, ok := c.e.rewriteUpgradeClose(c.buf); ok {
		// Failed websocket upgrade (unknown path, or a WS path
		// with a malformed upgrade): splice a close token into
		// the Connection header so the server answers with the
		// ordinary 404 face, emits Connection: close in its
		// canonical position, and closes — instead of leaving
		// the probe hanging on keepalive. Valid upgrades on
		// the real WS paths pass through untouched.
		c.buf = rewritten
		return
	}
	if malformedHead(c.buf) || missingHost(c.buf) {
		// fall through to site-style 400 below
	} else {
		return
	}
	resp := c.e.badRequestResponse()
	_ = c.Conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c.Conn, resp)
	c.buf = nil
	c.err = io.EOF
}

func headerHeadComplete(b []byte) bool {
	s := string(b)
	return strings.Contains(s, "\r\n\r\n") || strings.Contains(s, "\n\n")
}

// rewriteAsterisk rewrites an OPTIONS * request head to
// OPTIONS / (plus a spliced Host when missing), reporting
// whether the head was asterisk-form at all.
func rewriteAsterisk(head []byte) ([]byte, bool) {
	if !headerHeadComplete(head) {
		return nil, false
	}
	lines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	fields := strings.Fields(lines[0])
	if len(fields) != 3 || fields[0] != "OPTIONS" || fields[1] != "*" {
		return nil, false
	}
	hasHost := false
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		if name, value, ok := strings.Cut(line, ":"); ok &&
			strings.EqualFold(strings.TrimSpace(name), "host") &&
			strings.TrimSpace(value) != "" {
			hasHost = true
		}
	}
	lines[0] = fields[0] + " / " + fields[2]
	if !hasHost {
		lines = append([]string{lines[0], "Host: localhost"}, lines[1:]...)
	}
	// Only the head is rewritten; any bytes already read past it
	// (a body, a pipelined request) pass through verbatim.
	for i, line := range lines {
		if line == "" {
			lines = lines[:i+1]
			break
		}
	}
	rest := ""
	if i := strings.Index(string(head), "\r\n\r\n"); i >= 0 {
		rest = string(head[i+4:])
	} else if i := strings.Index(string(head), "\n\n"); i >= 0 {
		rest = string(head[i+2:])
	}
	return []byte(strings.Join(lines, "\r\n") + "\r\n" + rest), true
}

// rewriteUpgradeClose splices a "close" token into the
// Connection header of a failed websocket upgrade — an Upgrade
// header on anything but a well-formed upgrade to a real WS
// path — reporting whether it rewrote the head. The handler
// still answers the ordinary 404 face; the spliced token only
// makes the server close after the reply, exactly as it does
// for an ordinary Connection: close request.
func (e *engine) rewriteUpgradeClose(head []byte) ([]byte, bool) {
	if !headerHeadComplete(head) {
		return nil, false
	}
	lines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	fields := strings.Fields(lines[0])
	if len(fields) != 3 {
		return nil, false
	}
	hdr := map[string][]string{}
	connIdx, blankIdx := -1, -1
	for i, line := range lines[1:] {
		if line == "" {
			blankIdx = i + 1
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		hdr[name] = append(hdr[name], strings.TrimSpace(value))
		if name == "connection" && connIdx < 0 {
			connIdx = i + 1
		}
	}
	if len(hdr["upgrade"]) == 0 || blankIdx < 0 {
		return nil, false
	}
	hasToken := func(name, token string) bool {
		for _, v := range hdr[name] {
			for _, t := range strings.Split(v, ",") {
				if strings.EqualFold(strings.TrimSpace(t), token) {
					return true
				}
			}
		}
		return false
	}
	if hasToken("connection", "close") {
		return nil, false // already closing; nothing to splice
	}
	path := requestTargetPath(fields[1])
	valid := fields[0] == http.MethodGet &&
		strings.EqualFold(hdr["upgrade"][0], "websocket") &&
		hasToken("connection", "upgrade") &&
		len(hdr["sec-websocket-key"]) > 0 && hdr["sec-websocket-key"][0] != "" &&
		len(hdr["sec-websocket-version"]) > 0 && hdr["sec-websocket-version"][0] != "" &&
		(path == e.wsPath(0) || path == e.wsPath(1) || path == e.wsPath(2))
	if valid {
		return nil, false // real WS node path: untouched
	}
	if connIdx >= 0 {
		lines[connIdx] = strings.TrimRight(lines[connIdx], " \t") + ", close"
	} else {
		lines = append(lines[:blankIdx],
			append([]string{"Connection: close"}, lines[blankIdx:]...)...)
		blankIdx++
	}
	// Only the head is rewritten; any bytes already read past it
	// (a body, a pipelined request) pass through verbatim.
	lines = lines[:blankIdx+1]
	rest := ""
	if i := strings.Index(string(head), "\r\n\r\n"); i >= 0 {
		rest = string(head[i+4:])
	} else if i := strings.Index(string(head), "\n\n"); i >= 0 {
		rest = string(head[i+2:])
	}
	return []byte(strings.Join(lines, "\r\n") + "\r\n" + rest), true
}

// requestTargetPath extracts the path from a request target in
// origin-form or absolute-form, dropping any query.
func requestTargetPath(target string) string {
	if i := strings.Index(target, "://"); i >= 0 {
		rest := target[i+3:]
		if j := strings.Index(rest, "/"); j >= 0 {
			target = rest[j:]
		} else {
			target = "/"
		}
	}
	if i := strings.Index(target, "?"); i >= 0 {
		target = target[:i]
	}
	if unescaped, err := url.PathUnescape(target); err == nil {
		target = unescaped
	}
	return target
}

// malformedHead reports whether a complete request head is
// syntactically off in a way Go's parser would answer itself in
// stock plain text (two-token request line, unknown HTTP
// version, header line without a colon). Those get the site's
// own 400 face instead, so no second parser voice leaks.
func malformedHead(head []byte) bool {
	if !headerHeadComplete(head) {
		return false
	}
	lines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	fields := strings.Fields(lines[0])
	if len(fields) != 3 || strings.Count(lines[0], " ") != 2 {
		return true
	}
	for i := 0; i < len(fields[1]); i++ {
		if fields[1][i] == '%' && (i+2 >= len(fields[1]) || !isHexDigit(fields[1][i+1]) || !isHexDigit(fields[1][i+2])) {
			return true
		}
	}
	for _, c := range head {
		if (c < 0x20 && c != '\r' && c != '\n' && c != '\t') || c == 0x7f {
			return true
		}
	}
	if fields[2] != "HTTP/1.0" && fields[2] != "HTTP/1.1" {
		return true
	}
	hosts, cls := 0, map[string]bool{}
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			return true
		}
		switch strings.ToLower(name) {
		case "expect":
			if !strings.EqualFold(strings.TrimSpace(value), "100-continue") {
				return true
			}
		case "transfer-encoding":
			if !strings.EqualFold(strings.TrimSpace(value), "chunked") {
				return true
			}
		case "host":
			hosts++
			if hosts > 1 {
				return true
			}
		case "content-length":
			v := strings.TrimSpace(value)
			if v == "" {
				return true
			}
			for _, c := range v {
				if c < '0' || c > '9' {
					return true
				}
			}
			cls[v] = true
			if len(cls) > 1 {
				return true
			}
		}
	}
	return false
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// missingHost reports whether a complete-enough request head is
// HTTP/1.1+ with neither a Host header nor an absolute target.
func missingHost(head []byte) bool {
	lines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return false
	}
	fields := strings.Fields(lines[0])
	if len(fields) != 3 || !strings.HasPrefix(fields[2], "HTTP/") {
		return false
	}
	if fields[2] == "HTTP/1.0" || strings.Contains(fields[1], "://") {
		return false
	}
	if fields[0] == "OPTIONS" && fields[1] == "*" {
		return false // asterisk-form: peek splices Host, handler 404s
	}
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		if name, value, ok := strings.Cut(line, ":"); ok &&
			strings.EqualFold(strings.TrimSpace(name), "host") &&
			strings.TrimSpace(value) != "" {
			return false
		}
	}
	return headerHeadComplete(head)
}

// ---------- watchdog: health check + self-heal ----------

func (e *engine) checkOnce() (tcpOK, udpOK, httpOK, vmessOK bool) {
	if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", e.port), 2*time.Second); err == nil {
		_ = c.Close()
		tcpOK = true
	}
	// The websocket inbounds live inside the mux (no listener of
	// their own): health must not claim the tunnel nodes work
	// while their inbounds are unregistered.
	vmessOK = wsInboundByTag("vmess-ws") != nil &&
		wsInboundByTag("vless-ws") != nil &&
		wsInboundByTag("trojan-ws") != nil
	// UDP port occupied by HY2 => binding it must fail.
	if pc, err := net.ListenPacket("udp", fmt.Sprintf(":%d", e.port)); err != nil {
		udpOK = true
	} else {
		_ = pc.Close()
	}
	client := &http.Client{Timeout: 2 * time.Second}
	if resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz", e.vmessPort)); err == nil {
		_ = resp.Body.Close()
		httpOK = resp.StatusCode == 200
	}
	return
}

func (e *engine) watchdog() {
	interval := time.Duration(envInt(envWatchdogSec, 15)) * time.Second
	fails := 0
	for {
		select {
		case <-e.quit:
			return
		case <-time.After(interval):
		}
		tcpOK, udpOK, httpOK, vmessOK := e.checkOnce()
		e.mu.Lock()
		e.lastCheck = time.Now()
		if tcpOK && udpOK && httpOK && vmessOK {
			e.health = "ok"
		} else {
			e.health = "degraded"
			debugf("check tcp=%v udp=%v http=%v origin=%v", tcpOK, udpOK, httpOK, vmessOK)
		}
		e.mu.Unlock()
		if tcpOK && udpOK && httpOK && vmessOK {
			if fails > 0 {
				logf("site: recovered")
			}
			fails = 0
			continue
		}
		fails++
		logf("site: service degraded")
		if fails < 3 {
			continue
		}
		// Self-heal: rebuild what is dead, keep identity/config.
		e.mu.Lock()
		e.healCount++
		oldBox, oldSrv := e.box, e.httpSrv
		e.mu.Unlock()
		logf("site: restarting the service core")
		if !httpOK && oldSrv != nil {
			_ = oldSrv.Close()
			e.startHTTP()
		}
		if !tcpOK || !udpOK || !vmessOK {
			if oldBox != nil {
				_ = oldBox.Close()
			}
			if !tcpOK {
				e.mu.Lock()
				fln := e.frontLn
				e.mu.Unlock()
				if fln != nil {
					_ = fln.Close()
				}
			}
			time.Sleep(time.Second)
			if !tcpOK {
				if err := e.startFront(); err != nil {
					logf("site: front door restart failed")
				}
			}
			if err := e.startBox(); err != nil {
				logf("site: service core restart failed")
			} else {
				logf("site: service core restarted")
			}
		}
		fails = 0
	}
}

// tunnelSupervisor restarts the connector with backoff until Stop.
func (e *engine) tunnelSupervisor() {
	backoff := 5 * time.Second
	for {
		if !e.tunnelEnabled() {
			e.mu.Lock()
			wasUp := e.tunnelUp || e.tunnelHost != ""
			e.tunnelUp, e.tunnelHost, e.tunnelDomain = false, "", ""
			e.mu.Unlock()
			if wasUp {
				// Withdraw tunnel nodes and let the direct-only
				// notice fire through the ready gate.
				e.publishNodes()
			}
			select {
			case <-e.quit:
				return
			case <-e.tunnelRestart:
				continue
			case <-time.After(30 * time.Second):
				continue
			}
		}
		manual := e.runTunnel()
		select {
		case <-e.quit:
			return
		default:
		}
		e.mu.Lock()
		wasUp := e.tunnelUp
		e.tunnelUp = false
		e.tunnelRestarts++
		terr := e.tunnelErr
		e.mu.Unlock()
		if wasUp {
			e.publishNodes()
		}
		if strings.Contains(terr, "429") || strings.Contains(strings.ToLower(terr), "too many") {
			if backoff < 5*time.Minute {
				backoff = 5 * time.Minute
			}
			logf("site: remote connection unavailable, retrying")
		}
		if manual {
			backoff = 5 * time.Second
			continue
		}
		select {
		case <-e.quit:
			return
		case <-e.tunnelRestart:
			backoff = 5 * time.Second
		case <-time.After(backoff):
		}
		if backoff < 60*time.Second {
			backoff *= 2
		}
	}
}

// ---------- websocket inbounds inside the mux ----------
//
// The three tunnel inbounds used to listen on their own loopback
// ports, where a bare probe got an empty 404 unlike anything the
// site itself serves. Instead the mux upgrades the websocket on
// the site face (unknown or bare paths get the site's own 404,
// then the connection closes) and injects the upgraded
// connection into the protocol inbound, which therefore opens
// no listener at all. The inner inbound is constructed exactly
// as upstream would (transport options included, so protocol
// quirks like VMess header protection keep their paired
// setting) but never started: its Start is what would bind the
// loopback port. Early-data handling mirrors upstream's
// websocket transport server.

type wsInbound struct {
	inner       adapter.TCPInjectableInbound
	tag         string
	typ         string
	path        string
	earlyHeader string
}

var wsInbounds sync.Map // tag -> *wsInbound, live box only

func wsInboundByTag(tag string) *wsInbound {
	if v, ok := wsInbounds.Load(tag); ok {
		return v.(*wsInbound)
	}
	return nil
}

func wrapWSInbound(tag string, inner adapter.Inbound, tr *option.V2RayTransportOptions) (adapter.Inbound, error) {
	if tr == nil || tr.Type != "ws" {
		return inner, nil
	}
	inj, ok := inner.(adapter.TCPInjectableInbound)
	if !ok {
		return nil, fmt.Errorf("inbound %s is not injectable", tag)
	}
	path := tr.WebsocketOptions.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return &wsInbound{
		inner: inj, tag: tag, typ: inner.Type(), path: path,
		earlyHeader: tr.WebsocketOptions.EarlyDataHeaderName,
	}, nil
}

func registerWSInbounds(reg *inbound.Registry) {
	inbound.Register[option.VMessInboundOptions](reg, "vmess",
		func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.VMessInboundOptions) (adapter.Inbound, error) {
			inner, err := vmess.NewInbound(ctx, router, logger, tag, options)
			if err != nil {
				return nil, err
			}
			return wrapWSInbound(tag, inner, options.Transport)
		})
	inbound.Register[option.VLESSInboundOptions](reg, "vless",
		func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.VLESSInboundOptions) (adapter.Inbound, error) {
			inner, err := vless.NewInbound(ctx, router, logger, tag, options)
			if err != nil {
				return nil, err
			}
			return wrapWSInbound(tag, inner, options.Transport)
		})
	inbound.Register[option.TrojanInboundOptions](reg, "trojan",
		func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TrojanInboundOptions) (adapter.Inbound, error) {
			inner, err := trojan.NewInbound(ctx, router, logger, tag, options)
			if err != nil {
				return nil, err
			}
			return wrapWSInbound(tag, inner, options.Transport)
		})
}

func (in *wsInbound) Type() string { return in.typ }
func (in *wsInbound) Tag() string  { return in.tag }

func (in *wsInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	wsInbounds.Store(in.tag, in)
	scope.Add(func() error {
		// Only unregister ourselves: a rebuilt box may already
		// have registered its replacement under the same tag.
		wsInbounds.CompareAndDelete(in.tag, in)
		return nil
	})
	return nil
}

// serveWS upgrades one mux request and injects it into the
// protocol inbound. The handler pre-checked the upgrade shape;
// anything that still fails gets the site 404 and a close.
func (in *wsInbound) serveWS(w http.ResponseWriter, r *http.Request, e *engine) {
	var earlyData []byte
	var err error
	if in.earlyHeader == "" {
		if strings.HasPrefix(r.URL.RequestURI(), in.path) {
			suffix := r.URL.RequestURI()[len(in.path):]
			if suffix != "" {
				earlyData, err = base64.RawURLEncoding.DecodeString(suffix)
			}
		} else {
			err = fmt.Errorf("bad path")
		}
	} else if v := r.Header.Get(in.earlyHeader); v != "" {
		earlyData, err = base64.RawURLEncoding.DecodeString(v)
	}
	if err != nil {
		w.Header().Set("Connection", "close")
		e.notFound(w)
		return
	}
	wsConn, _, _, err := ws.UpgradeHTTP(r, w)
	if err != nil {
		// The upgrader may already have answered; if the
		// connection was hijacked there is nothing to write to.
		if _, hijacked := w.(http.Hijacker); hijacked {
			if hj, ok := w.(interface {
				Hijack() (net.Conn, *bufio.ReadWriter, error)
			}); ok {
				if conn, _, herr := hj.Hijack(); herr == nil {
					_ = conn.Close()
				}
			}
		}
		return
	}
	source := M.ParseSocksaddr(r.RemoteAddr).Unwrap()
	var conn net.Conn = v2raywebsocket.NewConn(wsConn, source, ws.StateServerSide)
	if len(earlyData) > 0 {
		conn = singbufio.NewCachedConn(conn, buf.As(earlyData))
	}
	metadata := adapter.InboundContext{Source: source}
	in.inner.NewConnection(context.WithoutCancel(r.Context()), conn, metadata,
		func(error) { _ = conn.Close() })
}

func buildContext(ctx context.Context) context.Context {
	inReg := inbound.NewRegistry()
	registerWSInbounds(inReg)
	hysteria2.RegisterInbound(inReg)
	outReg := outbound.NewRegistry()
	direct.RegisterOutbound(outReg)
	dnsReg := dns.NewTransportRegistry()
	transport.RegisterUDP(dnsReg)
	transport.RegisterHTTPS(dnsReg)
	dnsLocal.RegisterTransport(dnsReg)
	return box.Context(ctx, inReg, outReg, endpoint.NewRegistry(), dnsReg,
		service.NewRegistry(), certificate.NewRegistry())
}

// ---------- argo ----------

// Tunnel layer: the official cloudflared core, embedded in-process
// as a library and driven through its own CLI command tree, the
// same invocation sbx-native-style launchers use:
//
//	quick:       cloudflared tunnel --edge-ip-version auto
//	             --no-autoupdate --protocol http2 --loglevel info
//	             --url http://127.0.0.1:<vmessPort>
//	fixed token: cloudflared tunnel --edge-ip-version auto
//	             --no-autoupdate --protocol http2 run --token <token>
//	             (no --url: origin ingress lives in the Cloudflare
//	             dashboard, pointed at 127.0.0.1:<vmessPort>)
//	fixed JSON:  cloudflared tunnel --edge-ip-version auto
//	             --config <tunnel.yml> run
//	             (TunnelSecret credentials; yml carries protocol
//	             http2 + ingress hostname -> 127.0.0.1:<vmessPort>)
//
// The one deliberate deviation from the sbx-native template: no
// --logfile boot.log on quick. Their launcher is a separate process
// that must scrape a file; we are in-process and capture the same
// official log stream from stderr directly, so no hostname-bearing
// log file lands on disk.
//
// The tunnel origin is the loopback VMess-WS inbound itself: no
// intermediate HTTP mux / reverse-proxy hop. (The origin mux still
// serves the homepage and subscription on the front door.) Quick
// provisioning, ingress construction, edge registration and
// reconnects are all upstream's own code paths now.
//
// Semantics kept from before: TUNNEL_TOKEN+TUNNEL_DOMAIN paired ->
// fixed; missing/half pair -> quick; a fixed attempt that dies or
// never registers degrades to quick on the next supervisor round
// (and the round after that retries fixed). The third node is
// published only after upstream logs "Registered tunnel
// connection", never on hostname assignment alone.
//
// Upstream logs to stderr via zerolog; we swap os.Stderr for a pipe
// for the duration of the run and parse each line: quick hostname
// capture, registration, failures (incl. 429 for the supervisor's
// long backoff). Lines are never passed through raw: debugf/logf
// redact hostnames and protocol wording.
// tunnelArgs builds the official CLI invocation. jsonForm selects
// the fixed JSON-credentials form (config carries everything);
// fixed selects the token form; otherwise quick. configPath, when
// set on the quick/token forms, is a clearing config that stops
// upstream picking up a leftover default config file or its own
// cached configuration from an earlier JSON-form run.
//
// The quick origin is 127.0.0.1, not localhost: the inbound binds
// IPv4 loopback only, and localhost may resolve to ::1 first.
func (e *engine) tunnelArgs(fixed bool, token, configPath string, jsonForm bool) []string {
	if jsonForm {
		return []string{
			"cloudflared", "tunnel",
			"--edge-ip-version", "auto",
			"--config", configPath, "run",
		}
	}
	args := []string{
		"cloudflared", "tunnel",
		"--edge-ip-version", "auto",
		"--no-autoupdate",
		"--protocol", "http2",
	}
	if configPath != "" {
		args = append(args, "--config", configPath)
	}
	if fixed {
		return append(args, "run", "--token", token)
	}
	return append(args,
		"--loglevel", "info",
		"--url", fmt.Sprintf("http://127.0.0.1:%d", e.vmessPort))
}

// writeClearingTunnelConfig materializes a config that explicitly
// clears every field a JSON-form run or a leftover default config
// could have planted in upstream's package-level configuration
// cache (tunnel id, ingress, credentials file). Used only when a
// default config file exists on disk or a JSON-form run already
// happened in this process; the normal quick/token path passes
// no --config at all, exactly like the template.
func writeClearingTunnelConfig() (configPath string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", currentLogPrefix()+"-cache-")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	configPath = filepath.Join(dir, "tunnel.yml")
	body := "tunnel: \"\"\ncredentials-file: \"\"\nprotocol: http2\nno-autoupdate: true\ningress: []\n"
	if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
		cleanup()
		return "", nil, err
	}
	return configPath, cleanup, nil
}

// isolateTunnelEnv removes every TUNNEL_* variable from the
// process environment for the duration of one connector run and
// returns a restore function. Upstream binds dozens of flags to
// TUNNEL_* env vars (TUNNEL_HOSTNAME, TUNNEL_NAME, TUNNEL_URL,
// TUNNEL_TOKEN, ...); a leftover panel variable would silently
// change the connector's behaviour. Our own TUNNEL_TOKEN /
// TUNNEL_DOMAIN / TUNNEL_ENABLE are already read into locals
// before isolation, and restored afterwards so the next
// supervisor round reads the same values.
func isolateTunnelEnv() (restore func()) {
	saved := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "TUNNEL_") {
			saved[k] = v
			_ = os.Unsetenv(k)
		}
	}
	return func() {
		for k, v := range saved {
			_ = os.Setenv(k, v)
		}
	}
}

// writeJSONTunnelConfig materializes the TunnelSecret credentials
// form: a credentials JSON plus a tunnel.yml (protocol http2,
// ingress hostname -> loopback VMess inbound), both 0600 in a temp
// dir the caller removes after the run. Nothing secret is logged.
func (e *engine) writeJSONTunnelConfig(credJSON, domain string) (configPath string, cleanup func(), err error) {
	var cred struct {
		AccountTag   string `json:"AccountTag"`
		TunnelSecret string `json:"TunnelSecret"`
		TunnelID     string `json:"TunnelID"`
	}
	if err := json.Unmarshal([]byte(credJSON), &cred); err != nil ||
		cred.AccountTag == "" || cred.TunnelSecret == "" || cred.TunnelID == "" {
		return "", nil, fmt.Errorf("uplink credentials incomplete")
	}
	dir, err := os.MkdirTemp("", currentLogPrefix()+"-cache-")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	credPath := filepath.Join(dir, "credentials.json")
	if err := os.WriteFile(credPath, []byte(credJSON), 0o600); err != nil {
		cleanup()
		return "", nil, err
	}
	yml := fmt.Sprintf("tunnel: %s\ncredentials-file: %s\nprotocol: http2\nno-autoupdate: true\ningress:\n  - hostname: %s\n    service: http://127.0.0.1:%d\n  - service: http_status:404\n",
		cred.TunnelID, credPath, domain, e.vmessPort)
	configPath = filepath.Join(dir, "tunnel.yml")
	if err := os.WriteFile(configPath, []byte(yml), 0o600); err != nil {
		cleanup()
		return "", nil, err
	}
	return configPath, cleanup, nil
}

// handleTunnelLogLine folds one upstream connector log line into
// engine state. registered reports whether this line confirmed a
// registered edge connection.
func (e *engine) handleTunnelLogLine(line string) (registered bool) {
	if host := quickURLRe.FindString(line); host != "" {
		e.mu.Lock()
		changed := e.tunnelDomain != host
		if changed {
			e.tunnelDomain = host // published only after registration
			debugf("remote host assigned (unpublished until ready)")
		}
		// Registration may beat the hostname banner: if already
		// up, promote the late hostname and publish now instead
		// of waiting for a reconnect that may never come.
		promote := e.tunnelUp && e.tunnelHost != host
		if promote {
			e.tunnelHost = host
		}
		e.mu.Unlock()
		if promote {
			e.publishNodes()
		}
	}
	switch {
	case strings.Contains(line, "Registered tunnel connection"):
		e.mu.Lock()
		wasUp, prevHost := e.tunnelUp, e.tunnelHost
		e.tunnelUp = true
		e.tunnelErr = ""
		if e.tunnelDomain != "" {
			e.tunnelHost = e.tunnelDomain
		}
		hostChanged := e.tunnelHost != prevHost
		e.mu.Unlock()
		if !wasUp || hostChanged {
			e.publishNodes()
		}
		return true
	case strings.Contains(line, "Connection terminated") ||
		strings.Contains(line, "Failed to serve tunnel connection") ||
		strings.Contains(line, "failed to connect to the edge") ||
		strings.Contains(line, "Unable to establish connection"):
		// Edge connection lost: stop advertising the third node as
		// live until upstream re-registers (it retries internally;
		// the outer supervisor only restarts on process exit).
		e.mu.Lock()
		wasUp := e.tunnelUp
		e.tunnelUp = false
		e.tunnelErr = redact(line)
		e.mu.Unlock()
		if wasUp {
			e.publishNodes()
		}
	case strings.Contains(line, "429") || strings.Contains(line, "Too Many Requests") ||
		strings.Contains(line, "ERR"):
		e.mu.Lock()
		if e.tunnelErr == "" || strings.Contains(line, "429") {
			e.tunnelErr = redact(line)
		}
		throttle := time.Since(e.lastProblemLog) < 5*time.Minute
		if !throttle {
			e.lastProblemLog = time.Now()
		}
		e.mu.Unlock()
		if !throttle {
			logf("site: remote connection unavailable, retrying")
		}
	}
	return false
}

func (e *engine) runTunnel() (manualRestart bool) {
	token := e.cfg("argo_auth")
	domain := e.cfg("argo_domain")
	paired := token != "" && domain != "" && !strings.HasSuffix(domain, ".trycloudflare.com")
	e.mu.Lock()
	fixed := paired && !e.fixedFailed
	e.fixedFailed = false // consumed; a fresh fixed failure re-arms it
	e.tunnelFixed = fixed
	hadLive := e.tunnelUp || e.tunnelHost != ""
	e.tunnelUp = false
	e.tunnelDomain = ""
	e.tunnelHost = ""
	if fixed {
		e.tunnelDomain = domain // published only after registration
	}
	e.mu.Unlock()
	if hadLive {
		// Withdraw the previous round's tunnel nodes promptly;
		// the TG ready gate holds any notice until re-registered.
		e.publishNodes()
	}
	configPath := ""
	jsonForm := false
	if fixed && strings.Contains(token, "TunnelSecret") {
		var cleanup func()
		var err error
		configPath, cleanup, err = e.writeJSONTunnelConfig(token, domain)
		if err != nil {
			e.mu.Lock()
			e.tunnelErr = redact(err.Error())
			e.fixedFailed = true // degrade to quick next round
			e.mu.Unlock()
			logf("site: remote connection unavailable, retrying")
			return false
		}
		defer cleanup()
		jsonForm = true
		e.mu.Lock()
		e.jsonConfigUsed = true
		e.mu.Unlock()
	}
	// Upstream caches its parsed configuration in a package-level
	// global and, without an explicit --config, picks up any
	// leftover default config file (~/.cloudflared/config.yml and
	// friends). Reset the cache every round; when a default file
	// exists or a JSON-form run already populated the cache, pass
	// an explicit clearing config so no stale tunnel id / ingress
	// / credentials file leaks into this round.
	*cfconfig.GetConfiguration() = cfconfig.Configuration{}
	if !jsonForm {
		e.mu.Lock()
		usedJSON := e.jsonConfigUsed
		e.mu.Unlock()
		if usedJSON || cfconfig.FindDefaultConfigPath() != "" {
			var cleanup func()
			var err error
			configPath, cleanup, err = writeClearingTunnelConfig()
			if err != nil {
				e.mu.Lock()
				e.tunnelErr = redact(err.Error())
				e.mu.Unlock()
				logf("site: remote connection unavailable, retrying")
				return
			}
			defer cleanup()
		}
	}
	args := e.tunnelArgs(fixed, token, configPath, jsonForm)
	debugf("remote start fixed=%v json=%v origin port=%d", fixed, jsonForm, e.vmessPort)
	// Keep leftover TUNNEL_* panel variables out of upstream's
	// flag parsing for this run (restored for the next round).
	defer isolateTunnelEnv()()

	grace := make(chan struct{})
	cftunnel.Init(cliutil.GetBuildInfo("", "DEV"), grace)
	app := &cli.App{
		Name:     "cloudflared",
		Flags:    cftunnel.Flags(),
		Commands: cftunnel.Commands(),
		// Upstream writes its own usage/errors to stderr, which we
		// capture below; keep cli from also printing them.
		ExitErrHandler: func(*cli.Context, error) {},
	}

	// Capture upstream stderr (zerolog console writer binds
	// os.Stderr when the logger is created inside the run).
	r, w, err := os.Pipe()
	if err != nil {
		e.mu.Lock()
		e.tunnelErr = redact(err.Error())
		e.mu.Unlock()
		logf("site: remote connection unavailable, retrying")
		return false
	}
	oldStderr := os.Stderr
	os.Stderr = w
	registered := make(chan struct{}, 1)
	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			if e.handleTunnelLogLine(sc.Text()) {
				select {
				case registered <- struct{}{}:
				default:
				}
			}
		}
	}()

	runErr := make(chan error, 1)
	go func() { runErr <- app.Run(args) }()

	// Upstream retries internally forever, so an attempt that never
	// registers must be cut off here or the supervisor (and the
	// fixed->quick degradation) would never get a turn.
	registerDeadline := time.NewTimer(120 * time.Second)
	var errRun error
	everRegistered := false
loop:
	for {
		select {
		case errRun = <-runErr:
			break loop
		case <-registered:
			everRegistered = true
			registerDeadline.Stop()
		case <-registerDeadline.C:
			debugf("remote: not ready within 120s, restarting attempt fixed=%v", fixed)
			close(grace)
			errRun = <-runErr
			if errRun == nil {
				errRun = fmt.Errorf("uplink registration timeout")
			}
			break loop
		case <-e.quit:
			close(grace)
			errRun = <-runErr
			break loop
		case <-e.tunnelRestart:
			manualRestart = true
			close(grace)
			errRun = <-runErr
			break loop
		}
	}
	registerDeadline.Stop()
	os.Stderr = oldStderr
	_ = w.Close()
	<-scanDone
	_ = r.Close()

	select {
	case <-e.quit:
		return false
	default:
	}
	if errRun != nil {
		e.mu.Lock()
		if e.tunnelErr == "" {
			e.tunnelErr = redact(errRun.Error())
		}
		e.mu.Unlock()
		logf("site: remote connection unavailable, retrying")
	}
	if fixed && !everRegistered {
		// Fixed pair configured but never came up: degrade to a
		// quick tunnel next round instead of looping on a dead
		// fixed registration forever.
		e.mu.Lock()
		e.fixedFailed = true
		e.mu.Unlock()
	}
	return manualRestart
}

// ---------- nodes / subscription ----------

// publishSnapshot is the single source every published surface
// (nodes, subscription, owner file, TG text, console state) is
// built from, so one notice can never mix two moments' state.
type publishSnapshot struct {
	nodeHost    string
	nodeReady   bool
	tunnelOn    bool
	tunnelUp    bool
	tunnelHost  string
	publishPort int
	subPath     string
	prefix      string
	country     string
	// countryPending: no hand prefix, country not settled yet and
	// the bounded wait has not expired; TG/subscription hold for it.
	countryPending bool
}

func (e *engine) snapshot() publishSnapshot {
	sub := e.subPrefixCfg()
	cfgPrefix := e.cfg("prefix")
	e.mu.Lock()
	defer e.mu.Unlock()
	prefix := cfgPrefix
	if prefix == "" {
		prefix = e.country
	}
	port := e.publishPort
	if port == 0 {
		port = e.port
	}
	return publishSnapshot{
		nodeHost: e.nodeHost, nodeReady: publishableHost(e.nodeHost),
		tunnelOn: e.tunnelEnabledLocked(), tunnelUp: e.tunnelUp,
		tunnelHost: e.tunnelHost, publishPort: port,
		subPath: sub, prefix: prefix, country: e.country,
		countryPending: cfgPrefix == "" && e.country == "" &&
			!e.countrySettled && !e.countryDeadline.IsZero() &&
			time.Now().Before(e.countryDeadline),
	}
}

// tgReady is the notice gate: direct host confirmed public, and
// when the tunnel is enabled it must be registered with a host.
func (s publishSnapshot) tgReady() bool {
	if s.countryPending {
		return false
	}
	if !s.nodeReady {
		return false
	}
	if s.tunnelOn && !(s.tunnelUp && s.tunnelHost != "") {
		return false
	}
	return true
}

func (e *engine) nodes() []string { return e.nodesFrom(e.snapshot()) }

// nodesFrom applies the per-node publish gate: direct nodes only
// with a confirmed public host, tunnel nodes only while the
// connector is registered. Nothing placeholder-shaped ever ships.
func (e *engine) nodesFrom(s publishSnapshot) []string {
	st := e.st
	name := func(n string) string {
		if s.prefix != "" {
			return s.prefix + "-" + n
		}
		return n
	}
	sni := e.cfg("sni")
	if sni == "" {
		sni = "www.microsoft.com"
	}
	links := []string{}
	if s.nodeReady {
		// HY2 bandwidth in the link is client-perspective, so the
		// directions swap: client up is bounded by server down and
		// client down by server up. Only configured sides ship;
		// unconfigured keeps the plain link (BBR) unchanged.
		hy2bw := ""
		if up, _ := strconv.Atoi(e.cfg("hy2_up")); up > 0 {
			hy2bw += fmt.Sprintf("&downmbps=%d", up)
		}
		if down, _ := strconv.Atoi(e.cfg("hy2_down")); down > 0 {
			hy2bw += fmt.Sprintf("&upmbps=%d", down)
		}
		links = append(links,
			fmt.Sprintf("vless://%s@%s:%d?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=%s&pbk=%s&sid=%s&type=tcp#%s",
				st.UUID, s.nodeHost, s.publishPort, sni, e.fp(), st.PublicKey, st.ShortID, name("REALITY")),
			fmt.Sprintf("hysteria2://%s@%s:%d?sni=%s&insecure=1%s#%s",
				st.UUID, s.nodeHost, s.publishPort, sni, hy2bw, name("Hysteria2")),
		)
	}
	if s.tunnelHost != "" && s.tunnelUp {
		host := s.tunnelHost
		front := e.preferredFront()
		ed := ""
		if e.earlyData {
			ed = fmt.Sprintf("?ed=%d", earlyDataMax)
		}
		vmessJSON, _ := json.Marshal(map[string]any{
			"v": "2", "ps": name("Argo-VMess"), "add": front, "port": "443",
			"id": st.UUID, "aid": "0", "scy": "auto", "net": "ws",
			"type": "none", "host": host, "path": e.wsPath(0) + ed,
			"tls": "tls", "sni": host, "alpn": "http/1.1", "fp": e.fp(),
		})
		links = append(links, "vmess://"+base64.StdEncoding.EncodeToString(vmessJSON))
		q := func(path string) string {
			v := url.Values{
				"security": {"tls"}, "sni": {host}, "fp": {e.fp()},
				"alpn": {"http/1.1"}, "type": {"ws"}, "host": {host},
				"path": {path + ed},
			}
			return v.Encode()
		}
		links = append(links,
			fmt.Sprintf("vless://%s@%s:443?encryption=none&%s#%s", st.UUID, front, q(e.wsPath(1)), name("Argo-VLESS")),
			fmt.Sprintf("trojan://%s@%s:443?%s#%s", st.UUID, front, q(e.wsPath(2)), name("Argo-Trojan")),
		)
	}
	return links
}

func (e *engine) subToken() string {
	// SUB_TOKEN env may pin the token segment, but only if it is long
	// and URL-safe enough to stay unguessable; weak values are ignored
	// in favour of the persisted random token.
	if t := strings.TrimSpace(envGet(envSubToken)); validSubToken(t) {
		return t
	}
	return e.st.SubToken
}

func subscriptionFrom(links []string) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))
}

func (e *engine) subscription() string {
	return subscriptionFrom(e.nodes())
}

// notesPath is the owner-notes file for this deployment:
// notes-<suffix>.dat, suffix derived from the variant salt.
func (e *engine) notesPath() string {
	return variantFilePath("notes", "dat", e.fileSuffixFor("notes"))
}

func (e *engine) notesFileName() string { return filepath.Base(e.notesPath()) }

// publishNodes writes the currently publishable node links plus
// subscription/console URLs to an owner-only (0600) encoded file
// next to the state file — the panel file manager is the private
// channel. Unready parts are written as address-free pending
// lines, and no password ever lands in the file. Logs only ever
// get a neutral ready line: node links, UUIDs, tunnel host and
// subscription/console paths must never reach stdout/stderr.
func (e *engine) publishNodes() {
	e.publishMu.Lock()
	defer e.publishMu.Unlock()
	s := e.snapshot()
	links := e.nodesFrom(s)
	debugf("publish count=%d ready=%v up=%v", len(links), s.nodeReady, s.tunnelUp)
	var b strings.Builder
	b.WriteString("# owner only, do not share\n")
	for _, n := range links {
		b.WriteString(n + "\n")
	}
	if s.nodeReady {
		fmt.Fprintf(&b, "subscription (direct): http://%s:%d%s\n", s.nodeHost, s.publishPort, s.subPath)
		fmt.Fprintf(&b, "console (direct): http://%s:%d%s\n", s.nodeHost, s.publishPort, consoleBase)
	} else {
		b.WriteString("# direct address pending (public host not confirmed yet)\n")
	}
	if s.tunnelUp && s.tunnelHost != "" {
		fmt.Fprintf(&b, "subscription (tunnel): https://%s%s\n", s.tunnelHost, s.subPath)
		fmt.Fprintf(&b, "console (tunnel): https://%s%s\n", s.tunnelHost, consoleBase)
	}
	path := e.notesPath()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, e.encodeBlobVariantFor("notes", []byte(b.String())), 0o600); err == nil {
		_ = os.Chmod(tmp, 0o600)
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			logf("site: owner notes write failed")
			return
		}
		_ = os.Chmod(path, 0o600)
		// Previous generations and stale suffixed copies never
		// linger once the current notes file is in place.
		_ = os.Remove(filepath.Join(stateDir(), nodesFileName))
		_ = os.Remove(filepath.Join(stateDir(), legacyNodesName))
		_ = os.Remove(filepath.Join(stateDir(), legacyNodesFileName))
		_ = os.Remove(filepath.Join(stateDir(), prevNodesFileName))
		for _, p := range listVariantFiles("notes", "dat") {
			if p != path {
				_ = os.Remove(p)
			}
		}
	}
	// One ready line, only when everything enabled is actually
	// up: direct host confirmed and, when the remote connection
	// is on, registered. Partial states stay silent instead of
	// announcing ready early, and repeats never re-announce.
	ready := s.nodeReady && (!s.tunnelOn || (s.tunnelUp && s.tunnelHost != ""))
	if ready && !e.readyLogged {
		e.readyLogged = true
		logf("site: ready")
	} else if !ready {
		e.readyLogged = false
	}
	e.tgNotifyReady(false)
}

// ---------- exports ----------

func engineStart() C.int {
	if err := startEngine(); err != nil {
		logf("site: start failed: %v", err)
		return 1
	}
	return 0
}

func engineStop() {
	gMu.Lock()
	defer gMu.Unlock()
	if g == nil {
		return
	}
	close(g.quit)
	if g.frontLn != nil {
		_ = g.frontLn.Close()
	}
	if g.httpSrv != nil {
		_ = g.httpSrv.Close()
	}
	if g.box != nil {
		_ = g.box.Close()
	}
	g = nil
}

func engineStatus() *C.char { return C.CString(statusJSON()) }

func statusJSON() string {
	gMu.Lock()
	e := g
	gMu.Unlock()
	if e == nil {
		return `{"running":false}`
	}
	e.mu.Lock()
	hostKnown, terr, up := e.tunnelHost != "", e.tunnelErr, e.tunnelUp
	health, heals, trestarts, last := e.health, e.healCount, e.tunnelRestarts, e.lastCheck
	e.mu.Unlock()
	// Count what nodes() would actually publish right now, so
	// this can never drift from the subscription contents.
	nodeCount := len(e.nodes())
	// Desensitized by design: no node links, no subscription content
	// or path, no tunnel hostname, no UUID/keys. The owner reads
	// those from the 0600 nodes file; Status() is safe to log.
	raw, _ := json.Marshal(map[string]any{
		"running": true, "port": e.port,
		"remote_up": up, "remote_host_known": hostKnown,
		"remote_error":    redact(terr),
		"remote_restarts": trestarts, "heal_count": heals,
		"health": health, "uptime_s": e.uptimeSec(),
		"build_version": buildVersion,
		"last_check":    last.Format(time.RFC3339),
		"count":         nodeCount, "owner_file": e.notesFileName(),
		"logs": logTail(30),
	})
	return string(raw)
}

// bareBinary marks the plain-binary local form (main), as
// opposed to the launcher loading the .so on a real deployment.
// TG notices never fire from the bare form unless explicitly
// allowed, so a local trial run cannot message the owner.
var bareBinary bool

func main() {
	bareBinary = true
	if err := startEngine(); err != nil {
		fmt.Println(currentLogPrefix()+":", redact(err.Error()))
		os.Exit(1)
	}
	select {}
}

// JPEG-flavoured export aliases: the module presents as an image codec
// plugin (like the reference 7.1MB stripped .so), so the launcher calls
// jpeg_start/jpeg_stop/jpeg_status instead of obvious engine names.

//export jpeg_start
func jpeg_start() C.int { return engineStart() }

//export jpeg_stop
func jpeg_stop() { engineStop() }

//export jpeg_status
func jpeg_status() *C.char { return engineStatus() }
