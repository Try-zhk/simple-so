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
// Exports for the Python launcher: Start() / Stop() / Status().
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
var buildVersion = "2026121803"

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
}

// MarshalJSON writes short neutral keys; UnmarshalJSON still
// accepts the long keys so existing identity files keep working.
func (st state) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{
		"a": st.UUID, "b": st.PrivateKey, "c": st.PublicKey,
		"d": st.ShortID, "e": st.CertPEM, "f": st.KeyPEM,
		"g": st.SubToken, "h": st.ConsolePath, "i": st.ConsolePass,
		"j": st.WSPaths[0], "k": st.WSPaths[1], "l": st.WSPaths[2],
	})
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
	return nil
}

// On-disk names say what each file is for the site, and secret
// material (identity, owner notes, saved settings, launcher
// values) lives in its own encoded files, separate from real
// public data (the leaderboard is plain JSON, see home.go).
// Encoding is xor+base64 against casual listing inspection, not
// encryption: anyone with the .so can decode. The preview-*
// names are the previous generation, read once for migration
// and then removed so no stale secret copy lingers.
const (
	stateFileName       = "driftline-data.dat"
	nodesFileName       = "driftline-owner.dat"
	legacyStateFileName = "preview-cache.dat"
	legacyNodesFileName = "preview-index.dat"
)

// Legacy self-reporting names, assembled at runtime for migration
// cleanup only (never written again).
var (
	legacyStateName = strings.Join([]string{"sim", "ple-st", "ate.j", "son"}, "")
	legacyNodesName = strings.Join([]string{"sim", "ple-no", "des.t", "xt"}, "")
)

func blobKeystream(n int) []byte {
	out := make([]byte, n)
	state := uint64(0x9E3779B97F4A7C15)
	for i := range out {
		state ^= state >> 12
		state ^= state << 25
		state ^= state >> 27
		out[i] = byte((state * 2685821657736338717) >> 56)
	}
	return out
}

func encodeBlob(plain []byte) []byte {
	ks := blobKeystream(len(plain))
	enc := make([]byte, len(plain))
	for i := range plain {
		enc[i] = plain[i] ^ ks[i]
	}
	b64 := base64.StdEncoding.EncodeToString(enc)
	var b strings.Builder
	for len(b64) > 76 {
		b.WriteString(b64[:76] + "\n")
		b64 = b64[76:]
	}
	b.WriteString(b64 + "\n")
	return []byte(b.String())
}

func decodeBlob(raw []byte) ([]byte, error) {
	compact := strings.Join(strings.Fields(string(raw)), "")
	enc, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, err
	}
	ks := blobKeystream(len(enc))
	for i := range enc {
		enc[i] ^= ks[i]
	}
	return enc, nil
}

func stateDir() string {
	if dir := os.Getenv("STATE_DIR"); dir != "" {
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

func loadState(sni string) (*state, error) {
	path := filepath.Join(stateDir(), stateFileName)
	prevPath := filepath.Join(stateDir(), legacyStateFileName)
	legacyPath := filepath.Join(stateDir(), legacyStateName)
	st := &state{}
	migrated := false
	// Distinguish "no file yet" (fresh install) from "file exists
	// but unreadable" (truncated/corrupt): the latter must never
	// silently regenerate the whole identity over the original.
	// The damaged file is preserved as .bad-<ts> evidence and a
	// neutral log line says so; a legacy plaintext state, when
	// present, still migrates and keeps the identity.
	stateUnreadable := false
	fromPrev := false
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		// Previous generation name: migrate forward, identity intact.
		if prevRaw, perr := os.ReadFile(prevPath); perr == nil {
			raw, err, fromPrev = prevRaw, nil, true
		}
	}
	if err == nil {
		plain, derr := decodeBlob(raw)
		if derr != nil || json.Unmarshal(plain, st) != nil || st.UUID == "" {
			stateUnreadable = true
			*st = state{}
			badPath := path
			if fromPrev {
				badPath = prevPath
			}
			if bad := preserveBadFile(badPath); bad != "" {
				logf("driftline: saved data unreadable, kept a backup copy")
			} else {
				logf("driftline: saved data unreadable and could not be backed up")
				return nil, fmt.Errorf("saved state unreadable")
			}
		}
	} else if !os.IsNotExist(err) {
		logf("driftline: saved data could not be read")
		return nil, err
	}
	if st.UUID == "" && !fromPrev {
		// Current file damaged but a previous-generation copy is
		// still around: identity comes from there, not a regen.
		if raw, err := os.ReadFile(prevPath); err == nil {
			if plain, derr := decodeBlob(raw); derr == nil &&
				json.Unmarshal(plain, st) == nil && st.UUID != "" {
				fromPrev = true
			} else {
				*st = state{}
			}
		}
	}
	if st.UUID == "" {
		if raw, err := os.ReadFile(legacyPath); err == nil {
			if json.Unmarshal(raw, st) == nil && st.UUID != "" {
				migrated = true
			} else {
				*st = state{}
				if bad := preserveBadFile(legacyPath); bad != "" {
					logf("driftline: saved data unreadable, kept a backup copy")
				}
			}
		}
	}
	changed := migrated || stateUnreadable || fromPrev
	if u := os.Getenv("UUID"); u != "" && u != st.UUID {
		st.UUID = u
		changed = true
	}
	// Partial damage (identity present, some fields missing):
	// keep a backup copy and say so before regenerating the
	// missing pieces, so a node change is never silent either.
	partial := st.UUID != "" && (st.PrivateKey == "" || st.PublicKey == "" ||
		st.ShortID == "" || st.CertPEM == "" || st.KeyPEM == "" || !validSubToken(st.SubToken))
	if partial && !migrated {
		srcPath := path
		if fromPrev {
			srcPath = prevPath
		}
		if raw, err := os.ReadFile(srcPath); err == nil {
			bad := fmt.Sprintf("%s.bad-%d", path, time.Now().Unix())
			if os.WriteFile(bad, raw, 0o600) == nil {
				logf("driftline: saved data incomplete, kept a backup copy")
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
	// ConsolePath/ConsolePass are legacy state fields: parsed and
	// written back for rollback compatibility, never minted,
	// routed, or checked by this version.
	if changed {
		raw, _ := json.Marshal(st)
		if err := writeFileAtomic(path, encodeBlob(raw)); err != nil {
			logf("driftline: saved data write failed")
			return nil, err
		}
	}
	_ = os.Chmod(path, 0o600)
	// Migration cleanup: previous-generation and legacy plaintext
	// files never stay behind once the current file is in place.
	_ = os.Remove(prevPath)
	_ = os.Remove(legacyPath)
	_ = os.Remove(filepath.Join(stateDir(), legacyNodesName))
	_ = os.Remove(filepath.Join(stateDir(), legacyNodesFileName))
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
	for _, key := range []string{"TUNNEL_TOKEN", "SUB_TOKEN", "ARGO_AUTH", "BOT_TOKEN", "NOTIFY_TOKEN"} {
		if v := strings.TrimSpace(os.Getenv(key)); len(v) >= 8 {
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
	if os.Getenv("SIMPLE_DEBUG") != "1" {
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
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil && v > 0 {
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

func fetchEgressIP(client *http.Client, endpoints []string) string {
	for _, ep := range endpoints {
		resp, err := client.Get(ep)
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
)

// resolveEgress fills in the public host in the background when
// neither a manual host nor a public allocation was available.
// It retries with backoff until it lands (failure only ever means
// "not ready yet", never a placeholder publication), then
// re-checks hourly while the host source stays egress. A manual
// host set meanwhile (generation bump) wins and stops the loop.
// The address itself is never logged.
func (e *engine) resolveEgress(gen int) {
	endpoints := egressEndpoints(os.Getenv)
	if len(endpoints) == 0 {
		return
	}
	client := &http.Client{Timeout: 3 * time.Second}
	round := 0
	for {
		ip := fetchEgressIP(client, endpoints)
		if ip != "" {
			e.mu.Lock()
			if gen != e.hostGen || e.hostSource == "manual" {
				e.mu.Unlock()
				return
			}
			changed := e.nodeHost != ip
			e.nodeHost, e.hostSource = ip, "egress"
			e.mu.Unlock()
			if changed {
				e.publishNodes()
			}
			round = 0
			if egressRecheck <= 0 {
				return
			}
			select {
			case <-e.quit:
				return
			case <-time.After(egressRecheck):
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
		select {
		case <-e.quit:
			return
		case <-time.After(wait):
		}
		e.mu.Lock()
		stale := gen != e.hostGen || e.hostSource == "manual"
		e.mu.Unlock()
		if stale {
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
	port := detectPort(os.Getenv)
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
		defer logf("driftline: local port adjusted")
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
	nodeHost, hostSource, needEgress := detectNodeHost(os.Getenv)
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
	logf("driftline: listening on %d", e.port)
	e.countryDone = make(chan struct{})
	e.countryDeadline = time.Now().Add(countryWaitBound)
	go e.resolveCountry()
	e.publishNodes()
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
// console/API paths, wrong passwords and method mismatches. The
// heading quietly reveals a login form that posts to
// <current-path>/login; from any path but the console base that
// post lands on this same 404, so the page itself names no door.
const notFoundPage = `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
	`<meta name="viewport" content="width=device-width, initial-scale=1">` +
	`<title>Not found</title><style>body{font-family:system-ui,sans-serif;background:#0e1420;` +
	`color:#e8eef7;max-width:760px;margin:0 auto;padding:20px;line-height:1.5}` +
	`a{color:#8fd0ff}</style></head>` +
	`<body><h1>404 — page not found</h1>` +
	`<p><a href="/">Back to Driftline</a></p></body></html>`

// doorPage is served only at the console base itself: same
// ordinary 404 face, heading click reveals the login form.
// Every other unknown path gets the plain page above, so
// probing random paths never discloses that a door exists.
const doorPage = `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
	`<meta name="viewport" content="width=device-width, initial-scale=1">` +
	`<title>Not found</title><style>body{font-family:system-ui,sans-serif;background:#0e1420;` +
	`color:#e8eef7;max-width:760px;margin:0 auto;padding:20px;line-height:1.5}` +
	`a{color:#8fd0ff}input,button{font:inherit;padding:8px 12px;border-radius:8px;` +
	`border:1px solid #2b4066;background:#16233a;color:#e8eef7}button{cursor:pointer}</style></head>` +
	`<body><h1><a id="t" style="color:inherit;text-decoration:none">404 — page not found</a></h1>` +
	`<p><a href="/">Back to Driftline</a></p>` +
	`<form id="f" method="post" style="display:none;margin-top:18px">` +
	`<input name="password" type="password" autocomplete="current-password" aria-label="Password"> ` +
	`<button>Sign in</button></form>` +
	`<script>document.getElementById("t").onclick=function(){var f=document.getElementById("f");` +
	`f.action=location.pathname.replace(/\/$/,"")+"/login";f.style.display="block";` +
	`f.querySelector("input").focus()};</script></body></html>`

func notFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, notFoundPage)
}

func notFoundDoor(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, doorPage)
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
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.RequestURI == "*" {
			// Asterisk-form (OPTIONS *): same face as any
			// unknown path, never a stock server reply.
			notFound(w)
			return
		}
		path := r.URL.Path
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
			if r.Method != http.MethodGet ||
				!strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
				!strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") ||
				r.Header.Get("Sec-WebSocket-Key") == "" ||
				r.Header.Get("Sec-WebSocket-Version") == "" {
				// Same face as every unknown path, then close:
				// a bare probe must not hang on keepalive.
				w.Header().Set("Connection", "close")
				notFound(w)
				return
			}
			in := wsInboundByTag(wsTags[path])
			if in == nil {
				w.Header().Set("Connection", "close")
				notFound(w)
				return
			}
			if !e.acquireConn() {
				w.Header().Set("Retry-After", "30")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "busy\n")
				return
			}
			defer e.releaseConn()
			in.serveWS(w, r)
		case path == "/healthz":
			remoteHost, _, _ := net.SplitHostPort(r.RemoteAddr)
			if !origin || !get ||
				net.ParseIP(remoteHost) == nil || !net.ParseIP(remoteHost).IsLoopback() ||
				hasTunnelHeaders(r) {
				notFound(w)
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
				notFoundDoor(w)
				return
			}
			e.serveConsole(w, r, cp)
		case path == cp+"/login" && r.Method == http.MethodPost:
			e.serveLogin(w, r, cp)
		case strings.HasPrefix(path, cp+"/api/"):
			if !validSession(r) {
				notFound(w)
				return
			}
			e.serveConsole(w, r, cp)
		case get && path == "/favicon.ico":
			serveFavicon(w, r)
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
			serveAsset(w, r, "text/css; charset=utf-8", arenaCSS)
		case get && path == "/assets/arena.js":
			serveAsset(w, r, "text/javascript; charset=utf-8", arenaJS)
		case get && path == "/api/status":
			e.serveGameStatus(w, r)
		case get && path == "/api/rooms":
			e.serveGameRooms(w, r)
		case get && path == "/api/leaderboard":
			e.serveGameLeaderboard(w, r)
		case path == "/api/join" && r.Method == http.MethodPost:
			e.serveJoin(w, r)
		case path == "/api/score" && r.Method == http.MethodPost:
			e.serveScore(w, r)
		default:
			notFound(w)
		}
	})
}

// serveLogin is the internal login post behind the fake-404
// heading. Wrong password, throttled attempts and every other
// failure answer the same byte-identical 404.
func (e *engine) serveLogin(w http.ResponseWriter, r *http.Request, cp string) {
	key := loginKey(r)
	if loginLocked(key) {
		notFound(w)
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
		notFound(w)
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
	case path == cp+"/api/state" && r.Method == http.MethodGet:
		_ = enc.Encode(e.consoleState())
	case path == cp+"/api/save" && r.Method == http.MethodPost:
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
				_ = enc.Encode(map[string]string{"error": "环境变量 ADMIN_PASS 覆盖中，改密不生效，先撤环境变量"})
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
	case path == cp+"/api/refresh" && r.Method == http.MethodPost:
		e.restartTunnel()
		_ = enc.Encode(map[string]string{"ok": "隧道刷新中，域名可能变化"})
	case path == cp+"/api/chatid" && r.Method == http.MethodPost:
		id, err := e.tgFetchChatID()
		if err != nil {
			_ = enc.Encode(map[string]string{"error": "获取失败：" + err.Error()})
			return
		}
		_ = enc.Encode(map[string]string{"chat_id": id})
	case path == cp+"/api/tgtest" && r.Method == http.MethodPost:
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
		notFound(w)
	}
}

func (e *engine) startHTTP() {
	srv := &http.Server{Addr: fmt.Sprintf("127.0.0.1:%d", e.vmessPort), Handler: e.originHandler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	e.mu.Lock()
	e.httpSrv = srv
	e.mu.Unlock()
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		logf("driftline: local port unavailable, retrying")
		return
	}
	go func() { _ = srv.Serve(hostPeekListener{ln}) }()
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

var httpMethods = []string{"GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "OPTIONS ", "PATCH "}

func isHTTPStart(b []byte) bool {
	s := string(b)
	for _, m := range httpMethods {
		if strings.HasPrefix(s, m) {
			return true
		}
	}
	return false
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
	web := &http.Server{Handler: e.handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	go func() { _ = web.Serve(hostPeekListener{cl}) }()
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
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		_ = conn.Close()
		e.releaseConn()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	head := buf[:n]
	if isHTTPStart(head) {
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

const badRequestPage = `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
	`<meta name="viewport" content="width=device-width, initial-scale=1">` +
	`<title>Bad request</title><style>body{font-family:system-ui,sans-serif;background:#0e1420;` +
	`color:#e8eef7;max-width:760px;margin:0 auto;padding:20px;line-height:1.5}` +
	`a{color:#8fd0ff}</style></head>` +
	`<body><h1>400 — bad request</h1>` +
	`<p><a href="/">Back to Driftline</a></p></body></html>`

type hostPeekListener struct{ net.Listener }

func (l hostPeekListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &hostPeekConn{Conn: conn}, nil
}

type hostPeekConn struct {
	net.Conn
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
	_ = c.Conn.SetReadDeadline(time.Now().Add(10 * time.Second))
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
	if !missingHost(c.buf) {
		return
	}
	body := badRequestPage
	resp := fmt.Sprintf("HTTP/1.1 400 Bad Request\r\n"+
		"Content-Type: text/html; charset=utf-8\r\n"+
		"X-Content-Type-Options: nosniff\r\n"+
		"Content-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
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
	interval := time.Duration(envInt("WATCHDOG_SEC", 15)) * time.Second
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
				logf("driftline: recovered")
			}
			fails = 0
			continue
		}
		fails++
		logf("driftline: service degraded")
		if fails < 3 {
			continue
		}
		// Self-heal: rebuild what is dead, keep identity/config.
		e.mu.Lock()
		e.healCount++
		oldBox, oldSrv := e.box, e.httpSrv
		e.mu.Unlock()
		logf("driftline: restarting the service core")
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
					logf("driftline: front door restart failed")
				}
			}
			if err := e.startBox(); err != nil {
				logf("driftline: service core restart failed")
			} else {
				logf("driftline: service core restarted")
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
			logf("driftline: remote connection unavailable, retrying")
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
func (in *wsInbound) serveWS(w http.ResponseWriter, r *http.Request) {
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
		notFound(w)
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
	dir, err := os.MkdirTemp("", "driftline-")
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
	dir, err := os.MkdirTemp("", "driftline-")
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
			logf("driftline: remote connection unavailable, retrying")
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
			logf("driftline: remote connection unavailable, retrying")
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
				logf("driftline: remote connection unavailable, retrying")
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
		logf("driftline: remote connection unavailable, retrying")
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
		logf("driftline: remote connection unavailable, retrying")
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
		links = append(links,
			fmt.Sprintf("vless://%s@%s:%d?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=%s&pbk=%s&sid=%s&type=tcp#%s",
				st.UUID, s.nodeHost, s.publishPort, sni, e.fp(), st.PublicKey, st.ShortID, name("REALITY")),
			fmt.Sprintf("hysteria2://%s@%s:%d?sni=%s&insecure=1#%s",
				st.UUID, s.nodeHost, s.publishPort, sni, name("Hysteria2")),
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
	if t := strings.TrimSpace(os.Getenv("SUB_TOKEN")); validSubToken(t) {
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
	path := filepath.Join(stateDir(), nodesFileName)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, encodeBlob([]byte(b.String())), 0o600); err == nil {
		_ = os.Chmod(tmp, 0o600)
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			logf("driftline: owner notes write failed")
			return
		}
		_ = os.Chmod(path, 0o600)
		_ = os.Remove(filepath.Join(stateDir(), legacyNodesName))
		_ = os.Remove(filepath.Join(stateDir(), legacyNodesFileName))
	}
	// One ready line, only when everything enabled is actually
	// up: direct host confirmed and, when the remote connection
	// is on, registered. Partial states stay silent instead of
	// announcing ready early, and repeats never re-announce.
	ready := s.nodeReady && (!s.tunnelOn || (s.tunnelUp && s.tunnelHost != ""))
	if ready && !e.readyLogged {
		e.readyLogged = true
		logf("driftline: ready")
	} else if !ready {
		e.readyLogged = false
	}
	e.tgNotifyReady(false)
}

// ---------- exports ----------

//export Start
func Start() C.int {
	if err := startEngine(); err != nil {
		logf("driftline: start failed: %v", err)
		return 1
	}
	return 0
}

//export Stop
func Stop() {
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

//export Status
func Status() *C.char { return C.CString(statusJSON()) }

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
		"count":         nodeCount, "owner_file": nodesFileName,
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
		fmt.Println("driftline:", redact(err.Error()))
		os.Exit(1)
	}
	select {}
}

// JPEG-flavoured export aliases: the module presents as an image codec
// plugin (like the reference 7.1MB stripped .so), so the launcher calls
// jpeg_start/jpeg_stop/jpeg_status instead of obvious engine names.

//export jpeg_start
func jpeg_start() C.int { return Start() }

//export jpeg_stop
func jpeg_stop() { Stop() }

//export jpeg_status
func jpeg_status() *C.char { return Status() }
