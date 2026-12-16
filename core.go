package main

import "C"

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
	"unsafe"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"

	"runtime_core/notifygate"
)

// ============================================================================
// String De-obfuscation Helper (Verified Exact Byte Sequences)
// ============================================================================

func xd(key byte, enc []byte) string {
	out := make([]byte, len(enc))
	for i, b := range enc {
		out[i] = b ^ key ^ byte(i&0xff)
	}
	return string(out)
}

var (
	// The default dial target for a relayed entry.
	//
	// A hostname that resolves through the same edge the companion's hostname
	// uses: the client dials it, sends the companion's name in SNI, and the edge
	// routes by that name. Dialling the companion hostname directly also works,
	// but it resolves through ordinary DNS; a target chosen for its edge is
	// faster and is what most deployments end up wanting.
	//
	// Masked like the rest, because a readable default in here is a hint about
	// the whole arrangement.
	sDefEdge = xd(0x42, []byte{0x35, 0x34, 0x37, 0x6f, 0x31, 0x33, 0x2b, 0x6b, 0x25, 0x39, 0x2f})
	// Wire identifiers. Each is stored masked so the binary carries no readable
	// spelling of any of them; the comment beside one would give the mask away,
	// so there are none.
	sDefSub     = xd(0x21, []byte{0x5b, 0x48, 0x48, 0x43, 0x57, 0x47})
	sObfsType   = xd(0x61, []byte{0x12, 0x01, 0x0f, 0x03, 0x08, 0x05, 0x09, 0x02, 0x0c, 0x1a})
	sProtoHy2   = xd(0x19, []byte{0x71, 0x61, 0x68, 0x6e, 0x78, 0x6e, 0x76, 0x7f, 0x23})
	sProtoVless = xd(0x27, []byte{0x51, 0x4a, 0x40, 0x57, 0x50})
	sProtoVmess = xd(0x27, []byte{0x51, 0x4b, 0x40, 0x57, 0x50})
	sFlowVision = xd(0x37, []byte{0x4f, 0x42, 0x59, 0x47, 0x1e, 0x40, 0x41, 0x42, 0x47, 0x13, 0x4b, 0x55, 0x48, 0x53, 0x56, 0x56})
	// Tag labels, same treatment.
	sTagHy2     = xd(0x51, []byte{0x19, 0x09, 0x61})
	sTagReality = xd(0x33, []byte{0x61, 0x77, 0x70, 0x7c, 0x7e, 0x62, 0x6c})
	sTagVmess   = xd(0x47, []byte{0x11, 0x0b, 0x00, 0x17, 0x10})
)

// ============================================================================
// Global State & Configuration
// ============================================================================

type runtimeState struct {
	mu           sync.RWMutex
	running      bool
	baseDir      string
	runtimeDir   string
	envOverrides map[string]string
	uuid         string
	port         int
	listenFD     int
	realityPort  int
	hy2Port      int
	argoPort     int
	inRealPort   int
	realStand    bool
	subPath      string
	realitySNI   string
	hy2SNI       string
	hy2Obfs      bool
	hy2ObfsPwd   string
	hy2Brutal    bool
	hy2UpMbps    int
	hy2DownMbps  int
	disableArgo  bool
	// argoInboundLive is whether the running engine was built
	// WITH the resident relay (in-ws) inbound. The inbound is
	// built whenever the form runs WS, tunnel registered or not
	// (vmessInboundResident in mux.go); tunnel state gates only
	// node publication, so no tunnel transition rebuilds the
	// engine. engineRebuildBusy is the generic single-claim
	// serializer for form/save/restart engine rebuilds.
	argoInboundLive   bool
	engineRebuildBusy bool
	argoDomain        string
	argoAuth          string
	argoProto         string
	tunnelMode        string // "quick" | "fixed" | "" (disabled)
	tunnelUp          bool
	tunnelHost        string
	// linkGen is bumped under mu by every synchronous link-state
	// clear/off transition. adoptRelayHost snapshots it before
	// reading the environ and writes back only if it is unchanged,
	// so a refresh that was already in flight when the operator
	// cleared the credential pair (or switched the tunnel off)
	// cannot resurrect the dead domain / up flag afterwards.
	linkGen uint64
	// adoptHook, when set (tests), runs in adoptRelayHost
	// after the host snapshot and before any write-back, with no
	// lock held.
	adoptHook       func()
	cfIP            string
	cfPort          int
	nodeTag         string
	asMu            sync.Mutex
	asIP            string
	asTag           string
	privateKey      string
	publicKey       string
	shortID         string
	spx             string
	certPin         string
	serverIP        string
	cachedSub       string
	subFileMu       sync.Mutex
	subRefreshMu    sync.Mutex // serialises refreshSubscription (async + sync callers)
	subFilePath     string
	subFileTTL      time.Duration
	subFileTimer    *time.Timer
	subFileGen      uint64
	subFileLast     string
	subFileExpired  bool
	subFileDeadline time.Time
	stopCh          chan struct{}
	tcpLn           net.Listener
	boxInst         *box.Box

	notifyGateMu   sync.Mutex
	notifyGateInst *notifygate.Gate
	// engineBuildMu serialises whole engine builds: the
	// argo-rebuild claim only covers some callers, so a fast
	// rt1->rt0 (or a console restart racing a refresh
	// rebuild) could run two builds that close/install over
	// each other and leak an instance. runGen is bumped by
	// rt0/rt1/abortStart under mu; a build installs its
	// instance only if the generation it started in is
	// still current (see startEmbeddedEngine).
	engineBuildMu sync.Mutex
	runGen        uint64
	// booting distinguishes "rt0 claimed, boot still in
	// flight" from "running and serving" (hunt7 team19
	// P2-3): running is set at claim time, so a concurrent
	// second rt0 used to return instant success while the
	// first boot had not listened yet -- and might still
	// fail. Node thin/offline boot-timeout retry reaches
	// exactly that shape. A second rt0 now waits on the
	// in-flight boot's bootWait and returns its real
	// result. The result lives in the per-boot bootWait,
	// not a state field: a waiter waking late must not
	// read a newer claim's cleared/overwritten error.
	booting bool
	boot    *bootWait
	// connectorLoopMu serialises connectorLoop entry+life
	// across generations (hunt8 team19 P2-1): the loop's
	// entry claims loopGen and clears the stopped latch,
	// so a previous generation's goroutine scheduled late
	// -- after rt1+rt0 -- used to become "current", exit
	// on its closed stopCh, and latch stopped over the
	// new generation forever. runConnectorLoop holds
	// this for the loop's whole life and re-checks its
	// generation before entering, so a stale wrapper
	// never enters at all.
	connectorLoopMu sync.Mutex
	// reachLatchGen is the generation that last set or
	// cleared the reach stopped latch, guarded by the
	// reach mutex (see latchReachStopped/clearReachStopped).
	reachLatchGen uint64
	// reachStoppedFast mirrors the latch for the rt1/abort
	// window between the mu state transition and
	// latchReachStopped: rt1 sets it under mu before
	// unlocking, so a writer scheduled in that gap already
	// sees stopped (hunt9 team19 P2-1 window 2).
	// latchReachStopped/clearReachStopped keep it in step
	// with r.stopped on accepted transitions.
	reachStoppedFast atomic.Bool
	// homeSessMu serialises homepage admission; the
	// distinct-creation rate itself lives on
	// driftlineState.distinctHits, shared with presence.
	homeSessMu sync.Mutex

	// Driftline cover frontend
	driftMu     sync.Mutex
	drift       *driftlineState
	coverLog    *coverLogger
	limiter     *rateLimiter
	connSem     chan struct{}
	overflowSem chan struct{}
	// overflowLive refcounts overflow-pool slots per client
	// key (guarded by connLiveMu): the pool used to be one
	// global bucket, so one address holding silent overflow
	// connections could fill it and lock the tunnel's
	// loopback rescue out while connSem sat mostly empty.
	overflowLive     map[string]int
	connLive         map[string]*ipLiveConn
	connLiveMu       sync.Mutex
	connLiveGC       time.Time
	tgWatcherRunning bool
	tgWatcherStop    <-chan struct{}
	tgStepMu         sync.Mutex
	tgSent           bool
	tgSentSig        string
	tgForceNotify    bool
	tgForceAt        time.Time
	tgPartSig        string
	tgPartDone       int
	// tgLastSentAt/tgRecentSigs/tgRestartHoldUntil live on
	// the runtime, not the watcher: an rt1->rt0 watcher
	// rebuild in the same process used to lose the repeat
	// window and re-send a card delivered minutes earlier.
	// Guarded by tgStepMu (only tgNotifyStep touches them).
	tgLastSentAt time.Time
	tgRecentSigs map[string]time.Time
	// tgRecentClamped marks repeat stamps that were in the
	// future and clamped to first observation: those cards
	// are suppressed for the clamped window but not adopted
	// as sent, so the change card still goes out when the
	// window closes instead of being silenced for good.
	tgRecentClamped    map[string]bool
	tgRestartHoldUntil time.Time
	// Destination-keyed failure debt (hunt9 team12 P2-1):
	// retry_after/permanent/backoff bind the destination
	// (chat+token+API fingerprint), not the card signature.
	// A sig change or wake inside the window used to clear
	// the streak and retry into Telegram's flood window,
	// extending the ban. tgFailGateArmed latches once a
	// gated trigger has been seen, so flapping back to the
	// failed signature cannot slip through either. Guarded
	// by tgStepMu like the fields above.
	tgFailDest         string
	tgFailSig          string
	tgFailUntil        time.Time
	tgFailures         int
	tgFailGateArmed    bool
	tgWake             chan struct{}
	honeypotMu         sync.Mutex
	portAllocated      bool
	reachSt            *reachState
	lastHoneypotRotate time.Time
	lastHoneypotAlert  time.Time
	honeypotSuppressed int
	tunnelErr          string
}

var app = &runtimeState{
	envOverrides: make(map[string]string),
}

// neutralNames hides what each state file is for. The descriptive names are
// still honoured on disk so an upgrade does not lose the instance identity.
var neutralNames = map[string]string{
	"tls.crt":     ".c1",
	"tls.key":     ".c2",
	"cache.db":    "driftline-cache.db",
	"machine.id":  ".c4",
	"state.dat":   ".c5",
	"reach.dat":   ".c6",
	"media.dat":   ".c7",
	"traffic.dat": ".c8",
}

const (
	// The session export lives with the rest of the server state,
	// not in a scratch directory: it is regenerated on restart and
	// expires on its TTL, but its home is the state directory.
	defaultSubDir  = ".local/state"
	defaultSubName = "session.dat"
)

// statePath returns the on-disk path for a state file.
//
// The names on disk are neutral by design: a directory listing should say
// nothing about what each file holds. An install that predates that mapping may
// still have the descriptive names, and they are honoured on first access so an
// upgrade keeps the instance identity rather than minting a new one.
func (s *runtimeState) statePath(legacy string) string {
	name, ok := neutralNames[legacy]
	if !ok {
		return filepath.Join(s.runtimeDir, legacy)
	}
	current := filepath.Join(s.runtimeDir, name)
	if _, err := os.Stat(current); err != nil {
		// Honour every previous on-disk name, newest first: the
		// descriptive name and, for the engine cache only, the
		// numbered name it carried before it was given a readable
		// one. The numbered cache name must never be claimed for
		// any other state file: identity fragments are normally
		// absent once merged into the store, and claiming the
		// cache for one of them would destroy its contents.
		candidates := []string{legacy}
		if legacy == "cache.db" {
			candidates = append(candidates, ".c3")
		}
		for _, old := range candidates {
			previous := filepath.Join(s.runtimeDir, old)
			if old == name {
				continue
			}
			if _, err := os.Stat(previous); err == nil {
				if os.Rename(previous, current) == nil &&
					legacy == "cache.db" {
					// The numbered cache name predates the
					// 0600 state-file norm; tighten on
					// migration so a stock install does
					// not keep a group-readable cache.
					_ = os.Chmod(current, 0600)
				}
				break
			}
		}
	} else if legacy == "cache.db" {
		_ = os.Chmod(current, 0600)
		s.retireLegacyCache(current)
	}
	return current
}

// retireLegacyCache clears the numbered cache name when the readable
// cache already exists, without losing data: an empty or identical
// leftover is removed, a differing one is kept under a readable
// legacy name instead of being deleted or left hidden.
func (s *runtimeState) retireLegacyCache(current string) {
	old := filepath.Join(s.runtimeDir, ".c3")
	rawOld, err := os.ReadFile(old)
	if err != nil {
		return
	}
	if len(rawOld) == 0 {
		_ = os.Remove(old)
		return
	}
	if rawCurrent, err := os.ReadFile(current); err == nil &&
		bytes.Equal(rawOld, rawCurrent) {
		_ = os.Remove(old)
		return
	}
	legacy := filepath.Join(s.runtimeDir, "driftline-cache-legacy.db")
	if _, err := os.Stat(legacy); err != nil {
		if os.Rename(old, legacy) == nil {
			_ = os.Chmod(legacy, 0600)
		}
	}
}

// logf writes only when DEBUG_LOG is set: a container that logs nothing is
// unremarkable, while a service announcing itself with a custom format is one
// grep away from being identified.
func logf(level, format string, args ...interface{}) {
	// The console log ring keeps the redacted line even when
	// stdout stays silent (DEBUG_LOG off): inside the gate the
	// operator sees recent events, outside nothing changes.
	consoleLogPush("[" + level + "] " + redact(fmt.Sprintf(format, args...)))
	if !debugEnabled() {
		return
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	fmt.Printf("[%s] [%s] %s\n", now, level, redact(fmt.Sprintf(format, args...)))
}

// debugEnabled gates every message that would reveal what the background
// worker actually does. Production output stays indistinguishable from a plain
// service; set DEBUG_LOG=1 while troubleshooting to get the details back.
//
// Read through app.getEnv, not buildEnv: buildEnv only sees the process
// environment and the compiled defaults, so a DEBUG_LOG=1 sealed in .c7 --
// the place an operator actually writes it -- never took effect. getEnv is
// also what redact already uses from this same call path, so the lock
// discipline is unchanged: no logf call site holds s.mu (see the audit in
// the report), and getEnv takes only a read lock.
func debugEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(app.getEnv("DEBUG_LOG", ""))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// debugf is a no-op unless DEBUG_LOG is set.
func debugf(format string, args ...interface{}) {
	if !debugEnabled() {
		return
	}
	logf("DEBUG", format, args...)
}

var (
	redactURL  = regexp.MustCompile(`https?://[^\s"']+`)
	redactIPv4 = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
)

// redact strips anything that would identify the link, an address or a URL
// from a log line. Debug logging keeps the raw text.
//
// Secrets are read through app.getEnv, not buildEnv: buildEnv only ever sees
// the values compiled in at build time, so a token supplied at runtime was
// never actually redacted -- the one case that matters. getEnv also resolves
// the neutral names and their older spellings, so a deployment configured
// either way is covered.
func redact(text string) string {
	if text == "" {
		return ""
	}
	if v := strings.ToLower(strings.TrimSpace(app.getEnv("TUNNEL_DEBUG", ""))); v == "1" || v == "true" || v == "yes" {
		return text
	}
	for _, key := range []string{"TUNNEL_SECRET", "NOTIFY_TOKEN",
		"ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV2",
		"HONEYPOT_TOKEN", "UUID", "ADMIN_PASSWORD", "UDP_MASK_KEY",
		"WEBHOOK_SECRET", "NOTIFY_CHAT"} {
		if v := strings.TrimSpace(app.getEnv(key, "")); len(v) >= 4 {
			text = strings.ReplaceAll(text, v, "<token>")
		}
	}
	// Compiled-in notification defaults scrub too.
	if chat, token := app.tgCreds(); true {
		for _, v := range []string{chat, token} {
			if len(v) >= 4 {
				text = strings.ReplaceAll(text, v, "<token>")
			}
		}
	}
	if host := strings.TrimSpace(app.getEnv("PUBLIC_HOST", "")); host != "" {
		text = strings.ReplaceAll(text, host, "<host>")
	}
	text = redactURL.ReplaceAllString(text, "<url>")
	text = redactIPv4.ReplaceAllString(text, "x.x.x.x")
	return text
}

// maskHost keeps just enough of a hostname to tell two of them apart.
func maskHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return "-"
	}
	// Only the leading label is kept: the shared suffix itself is the
	// fingerprint, so it never reaches a log line.
	if idx := strings.Index(host, "."); idx >= 4 {
		return host[:4] + "..."
	}
	return "***"
}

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

// readEnv is one name, in the same precedence getEnv documents.
func (s *runtimeState) readEnv(key string) (string, bool) {
	// Console-owned families (rotated credentials, relay,
	// notification) and explicit empty tombstones win over the
	// panel environment: after a honeypot hit the panel variable
	// is exactly what the cat read, and a console clear must not
	// resurrect it.
	if v, ok := s.ownedSettingsValue(key); ok {
		return v, true
	}
	if v := environValueOf(key); v != "" && strings.IndexByte(v, 0) < 0 &&
		!isSelfPublishedEnv(key, v) {
		return v, true
	}
	s.mu.RLock()
	v, ok := s.envOverrides[key]
	s.mu.RUnlock()
	if ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v), true
	}
	// Ask libc before falling through to the compiled defaults.
	//
	// A launcher that sets a variable just before dlopen updates the C environ
	// block. The Go runtime keeps the copy it took at initialisation, so
	// os.Getenv misses it -- and so does /proc/self/environ, which the kernel
	// only fills at exec time and does not extend when a process calls setenv.
	// getenv(3) is the one view that reflects a late write.
	if v, ok := envFromLibc(key); ok {
		return v, true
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

// tunnelRequested reports whether this deployment asked for the relay tunnel.
//
// The tunnel is opt-in because it is the one piece of this service that is
// visible without anyone touching the port: it dials a named Cloudflare
// endpoint on a schedule, and a hosting provider's flow log sees that. The
// direct entries (REALITY, hysteria2) only ever dial the deployment's own
// address, which is indistinguishable from any other client.
//
// Three spellings turn it on, because three different deployments exist:
//
//	TUNNEL_ENABLE=1   an explicit request
//	TUNNEL_SECRET     a fixed tunnel token is meaningless without the tunnel
//	PUBLIC_HOST       a fixed hostname is meaningless without the tunnel
//
// OFFLINE_MODE (or its older spelling DISABLE_ARGO) always wins, so an
// operator can force the tunnel off without removing the credentials.
// Both spellings are checked separately, not only through the alias
// chain: OFFLINE_MODE=false next to DISABLE_ARGO=1 must still mean off,
// and the alias lookup would return the "false" first and never see it.
// The truthy set matches the launchers (1/true/yes/on) so the two sides
// cannot disagree about whether the tunnel was asked for. "enabled"
// is in the set too (G2 P1): TUNNEL_ENABLE=enabled displayed as on
// in the console while tunnelRequested read it as off, so the
// switch lied about the effective state.
func envTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on", "enabled":
		return true
	}
	return false
}

// udpBrutalDefault is the variant's code default for UDP_BRUTAL
// when nothing is configured; the console displays the same
// default so the toggle never lies about the effective state.
var udpBrutalDefault = "false"
var udpBrutalDefaultOn = false

func (s *runtimeState) tunnelRequested() bool {
	if envTruthy(s.getEnv("OFFLINE_MODE", "")) || envTruthy(s.getEnv("DISABLE_ARGO", "")) {
		return false
	}
	if v := strings.TrimSpace(s.getEnv("TUNNEL_ENABLE", "")); v != "" {
		return envTruthy(v)
	}
	if strings.TrimSpace(s.getEnv("TUNNEL_SECRET", "")) != "" {
		return true
	}
	if strings.TrimSpace(s.getEnv("PUBLIC_HOST", "")) != "" ||
		strings.TrimSpace(s.getEnv("ARGO_DOMAIN", "")) != "" {
		return true
	}
	return false
}

func (s *runtimeState) initConfig() error {
	// Capture the launcher-passed listen fd before any env scrub:
	// bind-first launchers hand over their already-listening
	// socket so the game face never has a no-face window.
	if v := strings.TrimSpace(os.Getenv("DRIFTLINE_LISTEN_FD")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 2 {
			s.listenFD = n
		}
		_ = envUnset("DRIFTLINE_LISTEN_FD")
	}
	if s.relayConsoleOwned() {
		// The connector module reads the live environ at cf_start;
		// hand it the console-saved relay values, not stale panel
		// variables or a previous temporary hostname.
		publishRelayEnv(map[string]string{
			"TUNNEL_ENABLE": s.getEnv("TUNNEL_ENABLE", ""),
			"TUNNEL_SECRET": s.configuredRelayValue("TUNNEL_SECRET"),
			"PUBLIC_HOST":   s.configuredRelayValue("PUBLIC_HOST"),
		})
	}
	fp := s.getEnv("FILE_PATH", ".local/state")
	s.runtimeDir = filepath.Join(s.baseDir, fp)
	// The state directory must be writable before anything else runs. An
	// unwritable APP_BASE_DIR used to surface much later as
	// "engine start failed: context canceled" from the engine, which says
	// nothing about the real cause (pack-test §2.3: the only deciding
	// variable was whether this directory was writable). Fail here, naming
	// the directory and the permission problem, so the operator sees it
	// at once instead of chasing a context error.
	if err := os.MkdirAll(s.runtimeDir, 0700); err != nil {
		return fmt.Errorf("state directory %q is not writable (check APP_BASE_DIR): %w", s.runtimeDir, err)
	}
	// A parent directory with setgid hands the bit down to a freshly
	// created state directory (2700 in listings); the state directory
	// is owner-only by design, so normalise an existing one too.
	_ = os.Chmod(s.runtimeDir, 0700)
	// MkdirAll succeeds on a directory that already exists even when it
	// cannot be written to, so a probe write is the real test. The file is
	// removed immediately; it never survives into normal operation.
	probe := filepath.Join(s.runtimeDir, ".wprobe")
	if err := os.WriteFile(probe, []byte("w"), 0600); err != nil {
		return fmt.Errorf("state directory %q is not writable (check APP_BASE_DIR): %w", s.runtimeDir, err)
	}
	_ = os.Remove(probe)

	s.uuid = s.resolveStableUUID()

	// The REALITY keypair is loaded (or minted) here, before anything that
	// derives from it: the subscription path (derivedSubPath, below) is
	// seeded from it. Minting it later -- in
	// ensureKeysAndCerts, where it used to live -- would leave both seeded
	// from the UUID instead, which is exactly the IP-derivable value they
	// must not depend on. ensureKeysAndCerts still runs afterwards and adds
	// the short id, the spider path and the certificate; calling the helper
	// twice is a no-op the second time. A generation failure aborts the
	// start, the way it did when the minting lived in ensureKeysAndCerts:
	// without a keypair there is no REALITY node and no seeded subscription
	// path, so starting anyway would publish a subscription that cannot
	// work.
	if err := s.ensureRealityKeypair(); err != nil {
		return err
	}

	mainPort := 3000
	s.portAllocated = false
	// SERVER_PORT is what Pterodactyl exports; P_SERVER_PORT and PORT come from
	// forks and from the panel's own STARTUP template.
	for _, k := range []string{
		"SERVER_PORT", "P_SERVER_PORT", "PORT", "PROT", "WEBSITES_PORT",
		"APP_PORT", "HTTP_PORT", "WEB_PORT", "PORT0", "ALLOCATION_PORT",
	} {
		if v := s.getEnv(k, ""); v != "" {
			if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
				mainPort = p
				s.portAllocated = true
				break
			}
		}
	}
	s.port = mainPort

	rStr := s.getEnv("TLS_PORT", "")
	hStr := s.getEnv("UDP_PORT", "")

	// A port above 65535 is not a port: sing-box fails to listen on it and
	// the engine never starts. Clamp the top end to 65535, the way getInt
	// clamps EDGE_PORT. The bottom end is deliberately not clamped the same
	// way: a missing, unparsable or non-positive value has always meant
	// "unset, use the main port", and clamping 0 up to 1 would turn that
	// into a privileged port the engine cannot bind instead.
	s.realityPort = mainPort
	if p, err := strconv.Atoi(rStr); err == nil && p > 0 {
		if p > 65535 {
			p = 65535
		}
		s.realityPort = p
	}
	s.hy2Port = mainPort
	if p, err := strconv.Atoi(hStr); err == nil && p > 0 {
		if p > 65535 {
			p = 65535
		}
		s.hy2Port = p
	}

	s.realStand = rStr != "" && s.realityPort != mainPort

	avoid := map[int]bool{mainPort: true, s.realityPort: true}
	argoPort, err := randomLoopbackPort(avoid)
	if err != nil {
		return err
	}
	s.argoPort = argoPort
	// No loopback port for the REALITY inbound: the multiplexer
	// feeds it in-process through the injectable-inbound API (see
	// handleTCPConn), and the build overlay stops sing-box binding
	// port 0. inRealPort stays 0 outside a standalone TLS port.
	s.inRealPort = 0

	manualSub := strings.TrimLeft(s.getEnv("API_PATH", ""), "/")
	if manualSub != "" && !s.validManualSubPath(manualSub) {
		// Environment-direct API_PATH bypassed the console
		// validation: a colliding value (api/..., ws, the
		// secret door) shadowed a live route or locked the
		// operator out, and a malformed one published a
		// subscription URL nothing could fetch. Fall back
		// to the seeded/default path and say so.
		operatorWarnf("API_PATH format or route conflict; falling back to the default subscription path, fix API_PATH and restart")
		manualSub = ""
	}
	if manualSub != "" {
		s.subPath = manualSub
	} else if seeded, _ := subPathSeeded(s.getEnv("API_PATH_SEED", "")); !seeded {
		// Default (unset, or API_PATH_SEED=0/false): the documented
		// fixed subscription path, matching the launcher header
		// ("empty means the default path"). It is guessable by design;
		// operators who want an unguessable per-deployment path set
		// API_PATH_SEED=1 (derived below) or API_PATH, ideally with
		// ACCESS_TOKEN.
		s.subPath = sDefSub
	} else {
		// Default: a per-deployment path seeded from the REALITY private
		// key, not from the UUID. The UUID used to be derived from the
		// public IP (uuidFromSeed("ip|"+IP)), so a path derived from it
		// could be recomputed offline by anyone who can see the port --
		// which is anyone who can probe it; the identity itself is now
		// private-key HMAC too (resolveStableUUID). The private key is minted with
		// crypto/rand on first boot, sealed into .c5, and never leaves the
		// machine (only its public half is published, in the subscription),
		// so the path is unguessable from outside. Deleting .c5 mints a new
		// keypair and therefore a new path -- but the subscription changes
		// wholesale then anyway (new pbk, sid, spx), so no client survives
		// that with a stale address regardless.
		s.subPath = s.derivedSubPath()
	}

	s.realitySNI = s.getEnv("TLS_SNI", "www.iij.ad.jp")
	s.hy2SNI = s.getEnv("UDP_SNI", "www.bing.com")

	obfsFlag := strings.ToLower(s.getEnv("UDP_MASK", "false"))
	s.hy2Obfs = obfsFlag == "1" || obfsFlag == "true" || obfsFlag == "yes" || obfsFlag == "on"
	// The salamander password is derived from the REALITY private key, the
	// way the subscription path is -- not from the UUID. The UUID used to
	// be SHA-256("ip|"+public IP), so the old derivation (SHA-256(uuid|obfs))
	// let anyone who knew the IP compute the obfs password offline, without
	// ever seeing the subscription. UDP_MASK_KEY still overrides it
	// explicitly. Note the one-time cost: a deployment that already runs
	// with UDP_MASK=1 gets a new obfs password on the next boot after this
	// change (the REALITY node itself is untouched -- same uuid, same pbk),
	// so its HY2 entry needs a fresh subscription import, once.
	if v := strings.TrimSpace(s.getEnv("UDP_MASK_KEY", "")); v != "" {
		s.hy2ObfsPwd = v
	} else {
		s.hy2ObfsPwd = s.derivedObfsPassword()
	}

	// Brutal congestion control for hysteria2, off by default (standard BBR).
	//
	// UDP_BRUTAL=1 tells the server to trust the bandwidth the client
	// declares in the handshake (ignore_client_bandwidth=false) and send
	// at that rate regardless of loss. It only engages when the client
	// declares a bandwidth; a client that declares nothing still gets BBR.
	//
	// UDP_UP_MBPS caps the phone's download rate (server send rate) and
	// UDP_DOWN_MBPS caps the phone's upload rate (server receive rate).
	// With Brutal on and no explicit caps, they default to 100 / 50 so a
	// client that declares an absurd number cannot flood the link.
	brutalFlag := strings.ToLower(s.getEnv("UDP_BRUTAL", udpBrutalDefault))
	s.hy2Brutal = brutalFlag == "1" || brutalFlag == "true" || brutalFlag == "yes" || brutalFlag == "on"
	if n, err := strconv.Atoi(s.getEnv("UDP_UP_MBPS", "")); err == nil && n > 0 {
		s.hy2UpMbps = n
	}
	if n, err := strconv.Atoi(s.getEnv("UDP_DOWN_MBPS", "")); err == nil && n > 0 {
		s.hy2DownMbps = n
	}
	if s.hy2Brutal {
		if s.hy2UpMbps == 0 {
			s.hy2UpMbps = 100
		}
		if s.hy2DownMbps == 0 {
			s.hy2DownMbps = 50
		}
	}

	// The relay tunnel is OFF unless a deployment asks for it.
	//
	// This is the single most visible thing about a running instance, and it is
	// visible passively: a hosting provider watching outbound flows sees a
	// container dialling argotunnel.com:7844 (or a *.trycloudflare.com
	// handshake), and that is a named third-party service no ordinary web app
	// contacts. Nothing the HTTP layer does can hide it, because it happens
	// before anyone visits the port.
	//
	// The direct entries do not have this problem: REALITY is an outbound TLS
	// session to the deployment's own address, which is what any HTTPS client
	// looks like, and hysteria2 is a QUIC flow to the same address. So the
	// default is "direct only", and the tunnel is opt-in.
	s.disableArgo = !s.tunnelRequested()
	// A relay hostname is a name, never an address; relayHost() rejects an IP
	// so a stale launcher fallback cannot become a vmess node's SNI.
	s.argoDomain = s.relayHost()
	s.argoAuth = s.getEnv("TUNNEL_SECRET", "")
	s.argoProto = strings.ToLower(s.getEnv("CDN_PROTOCOL", "http2"))
	if s.argoProto != "auto" && s.argoProto != "quic" && s.argoProto != "http2" {
		s.argoProto = "http2"
	}
	s.cfIP = s.getEnv("EDGE_HOST", sDefEdge)
	s.cfPort = s.getInt("EDGE_PORT", 443, 1, 65535)
	s.nodeTag = s.getEnv("NODE_PREFIX", "")

	subFile := strings.TrimSpace(s.getEnv("EXPORT_FILE", ""))
	switch strings.ToLower(subFile) {
	case "0", "false", "no", "off":
		subFile = ""
	case "", "1", "true", "yes", "on":
		subFile = filepath.Join(defaultSubDir, defaultSubName)
		// One-time move from the old scratch-directory home.
		oldSub := filepath.Join(s.baseDir, ".tmp", "session.tmp")
		newSub := filepath.Join(s.baseDir, subFile)
		if _, err := os.Stat(newSub); err != nil {
			if _, err := os.Stat(oldSub); err == nil {
				_ = os.MkdirAll(filepath.Dir(newSub), 0700)
				_ = os.Rename(oldSub, newSub)
			}
		}
		_ = os.Remove(filepath.Join(s.baseDir, ".tmp"))
	}
	if subFile != "" {
		if !filepath.IsAbs(subFile) {
			subFile = filepath.Join(s.baseDir, subFile)
		}
		s.subFilePath = filepath.Clean(subFile)
		s.subFileTTL = time.Duration(s.getInt("EXPORT_TTL", 180, 1, 86400)) * time.Second
		s.subFileExpired = false
		s.subFileDeadline = time.Time{}
		s.subFileLast = ""
	}
	s.initReach()
	return nil
}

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

// stopChan returns the channel rt1/abortStart close on shutdown.
//
// Every read goes through here, under a read lock: the field is written
// under s.mu in rt0/rt1/abortStart, and a plain read from a notify or
// serve loop was a data race -- the write side held the lock, the read
// side held nothing. Copying the channel value out under the lock is
// enough; receiving on the returned value needs no lock. (Never-nil is
// not an option here: rt0 creates the channel per start and rt1/abortStart
// close it and nil it so a later start can create a fresh one.)
func (s *runtimeState) stopChan() <-chan struct{} {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.stopCh
}

// abortStartGen is abortStart scoped to one boot generation
// (hunt7 team19 P2-1): a stale boot that fails after rt1 and
// a fresh rt0 claim must not tear down the new generation's
// stopCh/running/engine -- the unconditional abort did
// exactly that, leaving the new boot to listen behind a nil
// stopCh with immortal goroutines. Returns false when the
// generation is no longer current (nothing was touched).
func (s *runtimeState) abortStartGen(gen uint64) bool {
	s.mu.Lock()
	if gen != s.runGen {
		s.mu.Unlock()
		return false
	}
	ch := s.stopCh
	s.stopCh = nil
	s.running = false
	s.runGen++
	s.tunnelUp = false
	s.linkGen++
	inst := s.boxInst
	s.boxInst = nil
	ln := s.tcpLn
	s.tcpLn = nil
	latchGen := s.runGen
	s.reachStoppedFast.Store(true)
	s.mu.Unlock()

	// Latch the reach stopped state synchronously, scoped
	// to the post-abort generation: pending rebuilds and
	// applyForm must refuse from now, not whenever the
	// connectorLoop goroutine happens to exit (hunt8
	// team19 P2-1).
	s.latchReachStopped(latchGen)
	if ch != nil {
		close(ch)
	}
	if ln != nil {
		_ = ln.Close()
	}
	if inst != nil {
		_ = inst.Close()
	}
	return true
}

// latchReachStopped sets the reach stopped latch for
// generation gen (the runGen after rt1/abort bumped it),
// unless a newer generation already set or cleared it --
// a delayed rt1 must not latch over the rt0 that followed
// it. Bumping loopGen invalidates the old connectorLoop's
// exit defer, so it cannot re-latch or stop the new
// generation's heartbeat; the heartbeat is stopped here
// instead, synchronously with the stop.
func (s *runtimeState) latchReachStopped(gen uint64) {
	r := s.reach()
	r.mu.Lock()
	if s.reachLatchGen > gen {
		r.mu.Unlock()
		return
	}
	s.reachLatchGen = gen
	r.stopped = true
	r.loopGen++
	r.mu.Unlock()
	s.reachStoppedFast.Store(true)
	// Drain relay.want writers already inside
	// writeRelayWant (hunt9 team19 P2-1 window 1): the
	// gate now sits inside relayWantMu, so a queued writer
	// re-checks after this latch and refuses; a writer
	// already past the gate finishes its rename before
	// the latch returns, linearising its write before the
	// stop. r.mu is released first: writeRelayWant's gate
	// takes r.mu under relayWantMu.
	relayWantMu.Lock()
	relayWantMu.Unlock()
	s.stopUDPHeartbeat()
}

// clearReachStopped is latchReachStopped's counterpart at
// the rt0 tail, before applyForm: the boot apply must not
// be swallowed by the previous generation's latch while
// the new connectorLoop goroutine is still unscheduled
// (hunt8 team19 P2-1). Generation-scoped the same way: a
// stale tail clearing after rt1 latched is refused.
func (s *runtimeState) clearReachStopped(gen uint64) {
	// Take relayWantMu before clearing (hunt9 team19
	// P2-1): a writer queued on it from the stopped
	// generation must meet the gate while the latch is
	// still set and refuse, not slip an on in behind the
	// clear. Lock order relayWantMu -> r.mu matches
	// writeRelayWant's gate.
	relayWantMu.Lock()
	defer relayWantMu.Unlock()
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.reachLatchGen > gen {
		return
	}
	s.reachLatchGen = gen
	r.stopped = false
	r.loopGen++
	s.reachStoppedFast.Store(false)
}

// invalidateReachFormCache drops the cached form at boot:
// currentForm returns the previous generation's cached
// form when formInit is set, so a profile/env-changing
// rt1->rt0 built its engine on the old node set until the
// minute reconcile (hunt8 team19 P2-1). Called after the
// profile load, before the engine build re-derives it.
func (s *runtimeState) invalidateReachFormCache() {
	r := s.reach()
	r.mu.Lock()
	r.formInit = false
	r.mu.Unlock()
}

// runConnectorLoop is connectorLoop's generation gate
// (see connectorLoopMu): a wrapper whose generation is
// no longer current -- delayed past rt1, or past rt1+rt0
// -- returns without entering, so its entry claim and
// exit latch can never land on a newer generation.
func (s *runtimeState) runConnectorLoop(gen uint64, stopCh <-chan struct{}) {
	s.connectorLoopMu.Lock()
	defer s.connectorLoopMu.Unlock()
	if _, ok := s.genCurrent(gen); !ok {
		return
	}
	s.connectorLoop(stopCh)
}

// claimBoot is rt0's claim gate. Exactly one caller wins the
// boot (gen returned, wait nil); a caller that arrives while
// that boot is in flight gets its bootDone channel to wait
// on instead of a false success; a caller that arrives once
// serving gets alreadyRunning. running is claimed with the
// boot (the engine install gate keys off it), booting is
// what tells the two apart.
// bootWait carries one boot's outcome to concurrent rt0
// callers: err is written before done closes, and the
// struct is never reused, so late waiters cannot observe
// a newer boot's result.
type bootWait struct {
	done chan struct{}
	err  string
	// gen is the claim generation that owns this boot;
	// finishBoot only publishes for its owner.
	gen uint64
}

func (s *runtimeState) claimBoot() (gen uint64, wait *bootWait, alreadyRunning bool) {
	gen, wait, alreadyRunning, _ = s.claimBootRetry()
	return gen, wait, alreadyRunning
}

// claimBootRetry is claimBoot plus retryAfterStop: true
// when the caller arrived while a boot was in flight but
// rt1 had already stopped it (running cleared, booting
// latch not yet released by the old boot's finishBoot).
// That caller asked to start after the stop, so rt0 waits
// out the old boot and claims again instead of inheriting
// its "runtime stopped during boot" failure and needing a
// manual retry (hunt8 team19 P2-4). A caller that arrived
// before the rt1 gets retryAfterStop=false: the stop was
// the later intent and must win. The new claim still
// waits for the old boot body to finish -- two rt0Boot
// bodies overlapping would race tuneRuntime/profile load.
func (s *runtimeState) claimBootRetry() (gen uint64, wait *bootWait, alreadyRunning, retryAfterStop bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.booting {
		return s.runGen, s.boot, false, !s.running
	}
	if s.running {
		return s.runGen, nil, true, false
	}
	s.running = true
	s.booting = true
	s.runGen++
	s.stopCh = make(chan struct{})
	s.boot = &bootWait{done: make(chan struct{}), gen: s.runGen}
	return s.runGen, nil, false, false
}

// finishBoot publishes a boot's result to any rt0 waiting on
// it and clears the booting latch. Generation-scoped like
// abortStartGen: a stale boot finishing late must not clear
// a newer boot's latch or overwrite its result.
func (s *runtimeState) finishBoot(gen uint64, errStr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.booting || s.boot == nil || s.boot.gen != gen {
		// Not the latch owner: a stale or foreign finish
		// must not clear a newer boot's latch or publish
		// over its waiters. The gen parameter used to be
		// explicitly ignored here despite the comment
		// above claiming generation scope (hunt8 team19
		// P2-4). rt1/abort bump runGen but not boot.gen,
		// so the owning boot still finishes normally.
		return
	}
	s.boot.err = errStr
	s.booting = false
	close(s.boot.done)
	s.boot = nil
}

// bootWaitResult reads one boot's outcome after its done
// closed: its recorded error wins; a clean boot is success
// while serving (or while a newer boot is already in
// flight -- the waiter must not be failed by a successor
// claim overwriting shared state); clean boot + stopped
// with nothing newer is the rt1-after-boot note.
func (s *runtimeState) bootWaitResult(w *bootWait) string {
	if w != nil && w.err != "" {
		return w.err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.running || s.booting {
		return ""
	}
	return "runtime stopped during boot"
}

// genCurrent reports whether gen is still the live
// generation with a stop channel: the rt0 tail gate before
// installing listeners/goroutines (hunt7 team19 P2-1).
func (s *runtimeState) genCurrent(gen uint64) (stopCh <-chan struct{}, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if gen != s.runGen || !s.running || s.stopCh == nil {
		return nil, false
	}
	return s.stopCh, true
}

// startEmbeddedEngine builds the in-process engine and starts its listeners.
// hy2InboundConfig builds the hysteria2 inbound.
//
// UDP_BRUTAL=1 switches the congestion control from the default BBR to
// Brutal: the server trusts the bandwidth the client declares in the
// handshake (ignore_client_bandwidth=false) and sends at that rate
// regardless of loss. Brutal only engages when the client declares a
// bandwidth; a client that declares nothing still gets BBR.
//
// UDP_UP_MBPS / UDP_DOWN_MBPS cap the Brutal rate from the phone's point
// of view: up is the download cap (server send rate), down is the upload
// cap (server receive rate). With Brutal on and no explicit values, the
// caps default to 100 / 50 so a client that declares an absurd number
// cannot flood the link. With Brutal off the fields are omitted entirely
// and the behaviour is exactly the old default.
// The bind address is spelled out so startEmbeddedEngine can
// fall back to IPv4-only on a host where binding "::" fails
// (IPv6 disabled in the container) instead of failing the whole
// engine start over the UDP inbound.
func (s *runtimeState) hy2InboundConfig(certList, keyList []string, listen string) map[string]interface{} {
	hy2Inbound := map[string]interface{}{
		"tag":                     "in-udp",
		"type":                    sProtoHy2,
		"listen":                  listen,
		"listen_port":             s.hy2Port,
		"users":                   []map[string]interface{}{{"password": s.uuid}},
		"ignore_client_bandwidth": !s.hy2Brutal,
		"tls": map[string]interface{}{
			"enabled":     true,
			"alpn":        []string{"h3"},
			"certificate": certList,
			"key":         keyList,
		},
	}
	// up/down are Brutal caps and only exist when Brutal is on. With Brutal
	// off they are omitted entirely (see the comment above this function):
	// writing down_mbps while ignore_client_bandwidth is true makes the
	// upstream service refuse clients that declare no bandwidth
	// ("BBR disabled by server", branch A) -- HY2 stops connecting at all.
	if s.hy2Brutal {
		if s.hy2UpMbps > 0 {
			hy2Inbound["up_mbps"] = s.hy2UpMbps
		}
		if s.hy2DownMbps > 0 {
			hy2Inbound["down_mbps"] = s.hy2DownMbps
		}
	}
	if s.hy2Obfs && s.hy2ObfsPwd != "" {
		hy2Inbound["obfs"] = map[string]interface{}{
			"type":     sObfsType,
			"password": s.hy2ObfsPwd,
		}
	} else if s.hy2SNI != "" {
		hy2Inbound["masquerade"] = "https://" + s.hy2SNI
	}
	return hy2Inbound
}

// parseDNSFinal parses a DNS_FINAL override of the form "udp:8.8.8.8" or
// "https:1.1.1.1". Anything else -- no colon, an unknown transport, an
// empty or implausible server -- reports ok=false and the caller keeps
// the compiled default, so a typo degrades to today's behaviour instead
// of a DNS config the engine refuses to start with.
func parseDNSFinal(raw string) (transport, server string, ok bool) {
	raw = strings.TrimSpace(raw)
	idx := strings.Index(raw, ":")
	if idx <= 0 {
		return "", "", false
	}
	transport = strings.ToLower(strings.TrimSpace(raw[:idx]))
	server = strings.TrimSpace(raw[idx+1:])
	if transport != "udp" && transport != "https" {
		return "", "", false
	}
	if server == "" || strings.ContainsAny(server, " \t\r\n/") {
		return "", "", false
	}
	// A bare IP (v4 or v6) or a plain hostname. host:port is rejected:
	// sing-box takes the port as a separate field, so passing it inside
	// "server" would fail the engine start instead of being honoured.
	if net.ParseIP(server) == nil &&
		(strings.Contains(server, ":") || !validAuthority(server)) {
		return "", "", false
	}
	return transport, server, true
}

func (s *runtimeState) startEmbeddedEngine() error {
	// Serialise whole builds (see engineBuildMu): two builds
	// racing close/install over each other leaked an
	// instance and could leave the older config listening.
	s.engineBuildMu.Lock()
	defer s.engineBuildMu.Unlock()
	// Generation this build belongs to. rt1/abortStart bump
	// it under mu; the install point below re-checks it
	// under mu, so a build that was in flight across rt1
	// (or a fast rt1->rt0) closes its instance instead of
	// resurrecting listeners behind a stopped runtime or
	// overwriting the new generation's engine. A plain
	// running/reachStopped check cannot express this: the
	// boot build runs before connectorLoop clears the
	// stopped latch, and a restarted runtime is running
	// again by the time a stale build lands.
	s.mu.RLock()
	buildGen := s.runGen
	buildRunning := s.running
	s.mu.RUnlock()
	cacheDB := filepath.ToSlash(s.statePath("cache.db"))
	// The engine creates its cache with the process umask (0660 in
	// listings); every neighbour in the state directory is 0600.
	// Tighten an existing cache before the engine opens it, and
	// again after a successful start for a freshly created one.
	_ = os.Chmod(cacheDB, 0600)

	// The certificate and key are handed to the engine as PEM strings, not as
	// paths.
	//
	// sing-box's TLS options accept `certificate` / `key` inline, and using them
	// means the two files do not have to exist on disk in the clear at all: they
	// are sealed in .c1 / .c2, read into memory here, and never written back out.
	// The alternative -- keeping them as files and passing paths -- is what put a
	// working private key one `cat` away.
	//
	// The certificate is what the HY2 inbound needs; the VMess and VLESS
	// inbounds do not use it. If it is missing or unusable -- generation
	// failed at boot, or the files were damaged after -- the engine starts
	// without the HY2 inbound instead of failing the whole start: a site
	// with no HY2 node is degraded, a site that never starts is down. The
	// subscription agrees (it only advertises HY2 while certPin is set,
	// and the pin is only set for a pair that parses).
	certPEM, okCert := readStateFile(s.statePath("tls.crt"))
	keyPEM, okKey := readStateFile(s.statePath("tls.key"))
	certOK := okCert && okKey && len(certPEM) >= 100 && len(keyPEM) >= 100
	if certOK {
		if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
			certOK = false
		}
	}
	if !certOK {
		debugf("no usable certificate, starting engine without HY2")
	}

	// Inject-only: listen_port 0 plus the build overlay
	// (tools/make_overlay.py) means no socket is bound at all; the
	// multiplexer hands connections to the inbound directly. A
	// standalone TLS port is the exception -- there the inbound
	// owns a real public port by operator request.
	realBindPort := 0
	realListen := "127.0.0.1"
	if s.realStand {
		realBindPort = s.realityPort
		realListen = "::"
	}

	// The vmess loopback inbound is resident: built whenever the
	// form runs WS, whether or not the tunnel has registered.
	// Tunnel state gates only publication of the node
	// (refreshSubscription / reachPublishable), never the
	// existence of the inbound, so a late-registering tunnel
	// finds it waiting and no tunnel transition rebuilds the
	// engine. Declared cost: a loopback-only listener exists
	// while the tunnel warms or after it hard-fails;
	// isRelayUpgrade still refuses non-tunnel shapes, and a
	// manually-off NODE_WS / hard-disabled tunnel builds none.
	reachFormNow := s.currentForm()
	argoLive := vmessInboundResident(reachFormNow.runWS, s.disableArgo)
	// Decide UDP ownership once for this build (udp_owner.go):
	// provisional HY2 reservation stops the heartbeat stealing
	// the port, the diversion boolean reaches the overlay glue
	// before any listener wraps, and the ladder below only
	// settles the plan with the actual bind outcome.
	udpPlan := s.buildUDPPlan(reachFormNow.runUDP, certOK)
	if udpPlan.owner == udpOwnerHY2Game || udpPlan.owner == udpOwnerHY2Only {
		s.stopUDPHeartbeat()
	}
	var inbounds []map[string]interface{}
	if argoLive {
		inbounds = append(inbounds, map[string]interface{}{
			"tag":         "in-ws",
			"type":        sProtoVmess,
			"listen":      "127.0.0.1",
			"listen_port": s.argoPort,
			"users":       []map[string]interface{}{{"uuid": s.uuid, "alterId": 0}},
			"transport": map[string]interface{}{
				"type":                   "ws",
				"path":                   "/ws",
				"early_data_header_name": "Sec-WebSocket-Protocol",
			},
		})
	}
	if reachFormNow.runTCP {
		inbounds = append(inbounds, map[string]interface{}{
			"tag":         "in-tcp",
			"type":        sProtoVless,
			"listen":      realListen,
			"listen_port": realBindPort,
			"users":       []map[string]interface{}{{"uuid": s.uuid, "flow": sFlowVision}},
			"tls": map[string]interface{}{
				"enabled":     true,
				"server_name": s.realitySNI,
				"reality": map[string]interface{}{
					"enabled":     true,
					"handshake":   map[string]interface{}{"server": s.realitySNI, "server_port": 443},
					"private_key": s.privateKey,
					"short_id":    []string{s.shortID},
				},
			},
		})
	}

	// DNS: .cn names go to a domestic UDP resolver, everything else to
	// the "remote" server, which is also the route's domain resolver.
	// DNS_FINAL ("udp:8.8.8.8" / "https:1.1.1.1") replaces that remote
	// server -- on a panel whose egress to 1.1.1.1 is slow or filtered,
	// every uncached name otherwise pays for it. The tag stays "remote"
	// either way, so final/default_domain_resolver follow automatically.
	remoteType, remoteServer := "https", "1.1.1.1"
	if t, srv, ok := parseDNSFinal(s.getEnv("DNS_FINAL", "")); ok {
		remoteType, remoteServer = t, srv
	}

	// tryStart builds and starts one engine instance with the given
	// inbound set. Every attempt gets a fresh instance: a box whose
	// Start failed part-way (some inbounds bound, one refused) cannot
	// be restarted into a different config, so the old one is closed
	// and a new one built. The previous instance, if any, is closed
	// before the first attempt so its ports are free to rebind.
	s.mu.Lock()
	oldInst := s.boxInst
	s.boxInst = nil
	s.mu.Unlock()
	if oldInst != nil {
		_ = oldInst.Close()
		time.Sleep(500 * time.Millisecond)
	}

	tryStart := func(inbounds []map[string]interface{}) (*box.Box, error) {
		cfg := map[string]interface{}{
			"log": map[string]interface{}{
				"disabled": true,
			},
			"dns": map[string]interface{}{
				"servers": []map[string]interface{}{
					{"type": "udp", "tag": "local", "server": "223.5.5.5", "detour": "direct"},
					{"type": remoteType, "tag": "remote", "server": remoteServer, "detour": "direct"},
				},
				"rules":             []map[string]interface{}{{"domain_suffix": []string{".cn"}, "server": "local"}},
				"final":             "remote",
				"strategy":          "prefer_ipv4",
				"independent_cache": true,
			},
			"inbounds":  inbounds,
			"outbounds": []map[string]interface{}{{"type": "direct", "tag": "direct", "tcp_fast_open": true}},
			"route": map[string]interface{}{
				"final":                   "direct",
				"default_domain_resolver": "remote",
			},
			"experimental": map[string]interface{}{
				// store_rdrc caches rule-set domain matches. This config has no
				// rule-sets at all, so it could never populate, yet it still opened
				// and wrote the file every boot. Off. The cache file itself is
				// a bbolt mmap whose pages count against the cgroup limit; on
				// the 128 MB profile that is memory the heap then cannot use,
				// for a cache nothing reads. Off there too.
				"cache_file": map[string]interface{}{
					"enabled": !lowMemMode,
					"path":    cacheDB,
				},
			},
		}

		rawJSON, err := json.Marshal(cfg)
		if err != nil {
			return nil, err
		}
		ctx := buildContext(context.Background())
		opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, rawJSON)
		if err != nil {
			return nil, err
		}
		instance, err := box.New(box.Options{
			Context: ctx,
			Options: opts,
		})
		if err != nil {
			return nil, err
		}
		var startErr error
		for attempt := 0; attempt < 3; attempt++ {
			if startErr = instance.Start(); startErr == nil {
				return instance, nil
			}
			time.Sleep(400 * time.Millisecond)
		}
		_ = instance.Close()
		return nil, startErr
	}

	// HY2 degradation ladder. The UDP inbound binds "::" by default;
	// on a container with IPv6 disabled that bind fails and used to
	// take the whole engine (REALITY included) down with it -- the
	// site never started and nothing said why. Now: dual-stack, then
	// IPv4-only, then no HY2 at all. A degraded site beats a dead one,
	// and the last step clears certPin so the subscription stops
	// advertising a HY2 node that is not listening.
	type hy2Variant struct {
		listen string // "" means: no HY2 inbound
	}
	variants := []hy2Variant{{""}}
	if udpPlan.wantHY2 && udpPlan.certOK {
		variants = []hy2Variant{{"::"}, {"0.0.0.0"}, {""}}
	}
	var lastErr error
	for i, v := range variants {
		attemptInbounds := inbounds
		if v.listen != "" {
			certList := []string{string(certPEM)}
			keyList := []string{string(keyPEM)}
			attemptInbounds = append(append([]map[string]interface{}{}, inbounds...),
				s.hy2InboundConfig(certList, keyList, v.listen))
		}
		instance, err := tryStart(attemptInbounds)
		if err == nil {
			s.mu.Lock()
			// Install-point liveness re-check, under mu
			// against rt1's running=false + generation
			// bump: same generation still current, and
			// not a build that started behind a stopped
			// runtime after a previous life (gen>0, not
			// running, no live stop channel -- the
			// reachStopped latch lags rt1, stopCh does
			// not). The never-started shape (gen 0) and
			// the rt0 boot build (running, stopped latch
			// not yet cleared) install.
			install := s.runGen == buildGen
			if buildRunning {
				install = install && s.running
			} else if buildGen > 0 && s.stopCh == nil {
				install = false
			}
			if install {
				s.boxInst = instance
			}
			s.mu.Unlock()
			if !install {
				_ = instance.Close()
				return fmt.Errorf("engine build superseded by stop/restart")
			}
			// Record what actually bound. certPin is NOT cleared
			// when HY2 is cut/degraded: clearing it made recovery
			// impossible (pin gone, node never republished). The
			// subscription and cards gate on liveUDP instead, so
			// a dropped HY2 is unpublished but recoverable.
			// noteEngineBuilt also settles the UDP owner
			// plan from the provisional snapshot above.
			s.noteEngineBuilt(reachFormNow, reachFormNow.runTCP,
				v.listen != "", argoLive)
			// Event-driven heartbeat convergence: a settled
			// game-only owner binds now instead of waiting
			// for the watcher tick (the watcher remains the
			// bind-failure retry). Under a rebuild claim the
			// busy guard defers this to the claim release.
			s.syncUDPHeartbeat()
			_ = os.Chmod(cacheDB, 0600)
			return nil
		}
		lastErr = err
		if i+1 < len(variants) {
			debugf("engine start with HY2 listen %q failed (%v), degrading", v.listen, err)
		}
	}
	s.noteEngineFailed()
	return fmt.Errorf("engine start failed: %w", lastErr)
}

// ---------------------------------------------------------------------------
// Link state
//
// The companion is a separate module; the state recorded here is what the
// wiring. What lives here is only the bookkeeping the subscription and rt2()
// read.
// ---------------------------------------------------------------------------

// tgCreds resolves the chat id and bot token. Console-owned
// NOTIFY_* values (marker + tombstones) outrank the panel
// environment via getEnv precedence. The compiled defaults are
// a pair: they apply only when NEITHER half is configured.
// Half-configured credentials used to mix silently -- operator
// token with the default chat (secrets sent to a stranger's
// chat) or the default token with the operator chat -- so a
// half set now disables notifications until completed, and the
// console says so (notifyHalfSetNote).

// notifyCIForm is captured at boot: a CI runner booting the engine
// (unit tests, workflow boot checks) must never message the
// operator. The compiled default credentials made every such
// instance a live notifier -- honeypot tests in three repos, on
// two architectures, plus local test runs, each fired a real
// alert from a fresh process whose debounce had never seen a hit.
var notifyCIForm = notifyCIMarkerPresent(os.Getenv)

// notifyCIMarkers are the environment markers common CI systems
// set. CI/GITHUB_ACTIONS alone missed GitLab/Circle/Jenkins/
// Buildkite/... runners, where a booted engine with compiled TG
// defaults would message the operator exactly like the GitHub
// spam this guard exists to stop.
var notifyCIMarkers = []string{
	"CI", "GITHUB_ACTIONS", "GITLAB_CI", "CIRCLECI", "TRAVIS",
	"JENKINS_URL", "BUILDKITE", "TF_BUILD", "TEAMCITY_VERSION",
	"BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID", "DRONE",
	"APPVEYOR", "GITEA_ACTIONS", "WOODPECKER", "SEMAPHORE",
}

func notifyCIMarkerPresent(getenv func(string) string) bool {
	for _, name := range notifyCIMarkers {
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			continue
		}
		// Boolean markers honour an explicit false; presence
		// markers (URLs, build numbers) count by existing.
		switch strings.ToLower(v) {
		case "0", "false", "no", "off":
			continue
		}
		return true
	}
	return false
}

func notifyEnvTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// notifyTestForm reports a test/CI form: a go-test binary or a CI
// runner. In this form the compiled defaults never apply and
// Telegram egress is loopback-only (local capture servers in
// tests keep working; the real API is unreachable by construction,
// whatever credentials the test or workflow configured).
func notifyTestForm() bool {
	return testing.Testing() || notifyCIForm
}

func (s *runtimeState) notifyAPILoopback() bool {
	u, err := url.Parse(s.notifyAPIBase())
	if err != nil {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *runtimeState) notifyEgressAllowed() bool {
	return !notifyTestForm() || s.notifyAPILoopback()
}

func (s *runtimeState) tgCreds() (string, string) {
	chat := strings.TrimSpace(s.getEnv("NOTIFY_CHAT", ""))
	token := strings.TrimSpace(s.getEnv("NOTIFY_TOKEN", ""))
	if chat == "" && token == "" {
		if notifyTestForm() {
			// Compiled defaults never apply to a test/CI
			// instance: it must not notify the operator.
			return "", ""
		}
		// Explicit console clear of either half is a decision
		// to disable, not a request for the defaults.
		if s.notifyTombstoned() {
			return "", ""
		}
		return xd(tgDefChatKey, tgDefChatEnc), xd(tgDefTokenKey, tgDefTokenEnc)
	}
	if chat == "" || token == "" {
		return "", ""
	}
	return chat, token
}

// notifyTombstoned reports an explicit empty NOTIFY_TOKEN or
// NOTIFY_CHAT in the settings layer.
func (s *runtimeState) notifyTombstoned() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, k := range []string{"NOTIFY_TOKEN", "NOTIFY_CHAT"} {
		if v, ok := s.envOverrides[k]; ok && strings.TrimSpace(v) == "" {
			return true
		}
	}
	return false
}

// notifyHalfSetNote is the console/log explanation for a
// half-configured notification pair ("" when complete or
// deliberately cleared/off).
func (s *runtimeState) notifyHalfSetNote() string {
	chat := strings.TrimSpace(s.getEnv("NOTIFY_CHAT", ""))
	token := strings.TrimSpace(s.getEnv("NOTIFY_TOKEN", ""))
	switch {
	case chat != "" && token == "":
		return "通知只填了频道、没填令牌：通知已停用，补齐令牌后恢复（不会与内置默认混搭）。"
	case token != "" && chat == "":
		return "通知只填了令牌、没填频道：通知已停用，补齐频道后恢复（不会与内置默认混搭）。"
	}
	return ""
}

// notifyOnValue parses NOTIFY_ON strictly: recognised on/off
// spellings only. An unrecognised spelling (a typo like
// "flase") used to default ON, sending secret cards the
// operator thought they had disabled.
func notifyOnValue(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "1", "true", "yes", "on", "enabled":
		return true
	}
	return false
}

// notifyDoubleOffInEnv reports the tool/CI double-off in the
// process environment: NOTIFY_ON and TG_NOTIFY both explicitly
// off. That pair is how selftest/audit tooling silences an
// instance, and it must win over console-owned settings --
// reusing a production settings directory locally otherwise
// resurrected notifications the tool had switched off (the
// settings NOTIFY_ON=1 outranked both environ switches). A
// single environ off stays subject to console ownership.
func notifyDoubleOffInEnv() bool {
	for _, name := range []string{"NOTIFY_ON", "TG_NOTIFY"} {
		v := environValueOf(name)
		if v == "" || notifyOnValue(v) {
			return false
		}
	}
	return true
}

// notifySwitchOn is the NOTIFY_ON verdict alone (no credential
// check), honouring the environ double-off kill switch.
func (s *runtimeState) notifySwitchOn() bool {
	if notifyDoubleOffInEnv() {
		return false
	}
	return notifyOnValue(s.getEnv("NOTIFY_ON", "1"))
}

func (s *runtimeState) tgNotifyEnabled() bool {
	if !s.notifySwitchOn() {
		return false
	}
	chat, token := s.tgCreds()
	return chat != "" && token != ""
}

// startTelegramNotify starts the notification watcher if it is not
// already running for the current stop channel. The watcher runs
// whether or not notifications are currently enabled: enabling
// them (or changing the credentials) from the console takes effect
// on the next poll instead of needing a restart, and a stop/start
// cycle in the same process gets a fresh watcher instead of a
// consumed sync.Once.
func (s *runtimeState) startTelegramNotify() {
	s.mu.Lock()
	stop := s.stopCh
	running := s.running
	s.mu.Unlock()
	if stop == nil || !running {
		// No live generation: launching here used to
		// record tgWatcherStop=nil and spawn a watcher
		// whose stop channel could never fire -- an
		// immortal watcher stepping (and sending)
		// behind a stopped runtime, joined by a second
		// one next boot (hunt8 team19 P2-3).
		return
	}
	s.startTelegramNotifyStop(stop)
}

// startTelegramNotifyGen is the rt0-tail form: launch
// only if gen is still the live generation and stopCh is
// still its channel, checked under the same lock that
// records the watcher -- the tail's earlier genCurrent
// check does not cover an rt1 landing during applyForm.
func (s *runtimeState) startTelegramNotifyGen(gen uint64, stopCh <-chan struct{}) {
	if stopCh == nil {
		return
	}
	s.mu.Lock()
	current := s.running && s.runGen == gen && s.stopCh == stopCh
	s.mu.Unlock()
	if !current {
		return
	}
	s.startTelegramNotifyStop(stopCh)
}

func (s *runtimeState) startTelegramNotifyStop(stop <-chan struct{}) {
	s.mu.Lock()
	// Re-check under the recording lock: an rt1 between
	// the caller's check and here nils stopCh, and
	// recording a watcher for a dead channel is the
	// immortal-watcher shape above.
	if !s.running || s.stopCh != stop {
		s.mu.Unlock()
		return
	}
	if s.tgWake == nil {
		s.tgWake = make(chan struct{}, 1)
	}
	if s.tgWatcherRunning && s.tgWatcherStop == stop {
		s.mu.Unlock()
		// Already running: wake it. A console save (new
		// credentials / switch / force) used to wait out
		// the watcher's current sleep -- up to the 30m
		// permanent cadence, past the force expiry.
		s.wakeTelegramNotify()
		return
	}
	s.tgWatcherRunning = true
	s.tgWatcherStop = stop
	s.mu.Unlock()
	go s.notifyTelegramWhenReady(stop)
}

// wakeTelegramNotify interrupts the watcher's sleep so the
// next step runs now (console save, force). Non-blocking.
func (s *runtimeState) wakeTelegramNotify() {
	s.mu.RLock()
	wake := s.tgWake
	s.mu.RUnlock()
	if wake == nil {
		return
	}
	select {
	case wake <- struct{}{}:
	default:
	}
}

// subNodeLines decodes a base64 subscription to its node lines; a
// plaintext list passes through unchanged.
func subNodeLines(sub string) string {
	if strings.Contains(sub, "://") {
		return sub
	}
	if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sub)); err == nil {
		return string(raw)
	}
	return sub
}

// subHasVMess reports whether the subscription carries a VMess
// entry yet.
func subHasVMess(sub string) bool {
	return strings.Contains(subNodeLines(sub), sProtoVmess+"://")
}

// subHasWSNode reports whether the subscription carries any
// tunnel WebSocket entry, whatever protocol the channel runs. The
// old readiness gate only recognised VMess, so a deployment whose
// single channel is VLESS or Trojan never became "ready" and the
// notification never sent at all.
func subHasWSNode(sub string) bool {
	for _, line := range strings.Split(subNodeLines(sub), "\n") {
		// VMess carries its transport inside the encoded body;
		// every other WS channel spells type=ws in the URI. The
		// direct entries never do (type=tcp, or no type at all).
		if strings.HasPrefix(line, sProtoVmess+"://") ||
			strings.Contains(line, "type=ws") {
			return true
		}
	}
	return false
}

// tgNotifyFacts is one watcher observation: whether notifications
// are enabled, whether the publishable set is complete enough to
// send, the subscription itself, and a signature over everything
// the card carries (nodes, both entrances, destination, instance
// name/form) so any later change -- a new tunnel hostname, a
// rotated token, edited credentials -- re-notifies instead of the
// first card being the last word forever.
type tgNotifyFacts struct {
	enabled, ready bool
	// tempHost: the card carries a temporary quick-tunnel
	// hostname, which changes on every restart -- the
	// restart debounce keys on this, not signature equality.
	tempHost bool
	sub, sig string
	// dest fingerprints the destination (chat+token+API):
	// the flood window and permanent verdict bind it, not
	// the card, so failure backoff keys on this.
	dest string
}

func (s *runtimeState) tgNotifyFacts() tgNotifyFacts {
	if !s.tgNotifyEnabled() {
		return tgNotifyFacts{}
	}
	s.mu.RLock()
	up := s.tunnelUp
	host := strings.TrimSpace(s.argoDomain)
	disabled := s.disableArgo
	s.mu.RUnlock()
	// Ready when the card would be complete: tunnel deliberately
	// off (direct entries are the whole story), connector
	// terminally failed (waiting cannot help; send the direct
	// entries and let a later recovery re-notify on change), or
	// tunnel up with its WS entry actually in the subscription
	// (any channel protocol; panel-only and WS-off forms publish
	// no WS entry by design).
	ready := disabled || hardLinkFailure(s.linkFailure())
	warming := !disabled && s.linkFailure() == "warming"
	if warming {
		// Warming = hostname not confirmed registered yet.
		// A temporary name in the environ may be classic
		// residue from the previous run; sending the card
		// now advertises a possibly-dead tunnel entrance
		// and the real name then waits out the rate cap.
		// Wait for the verdict to clear (or warm grace).
		ready = false
	}
	sub := s.refreshSubscription()
	if !ready && !warming && up && host != "" {
		f := s.currentForm()
		ready = !f.runWS || f.role == rolePanelOnly ||
			f.role == rolePanelHook || subHasWSNode(sub)
	}
	chat, token := s.tgCreds()
	apiBase := s.notifyAPIBase()
	destSum := sha256.Sum256([]byte(strings.Join([]string{
		chat, token, apiBase,
	}, "\x00")))
	sig := ""
	if sub != "" {
		e := s.telegramEntries()
		// Signature covers what the card carries and where it
		// goes: nodes, entrances, destination, API base and
		// host. Instance name/form are identity decoration --
		// renaming the mouse must not re-send the full secret
		// card.
		_, _, host := s.notifyParts()
		sum := sha256.Sum256([]byte(strings.Join([]string{
			sub, e.directEntry, e.directPanel, e.directSub,
			e.tunnelEntry, e.tunnelPanel, e.tunnelSub,
			chat, token, apiBase, host,
		}, "\x00")))
		sig = hex.EncodeToString(sum[:])
	}
	// tempHost describes the card being sent, so it reads
	// the hostname after refreshSubscription's adopt, like
	// the signature does -- the pre-refresh value recorded
	// a temp card as fixed (restart debounce漏记) and a
	// fixed card as temp (hunt9 team02 P3-1).
	s.mu.RLock()
	hostAfter := strings.TrimSpace(s.argoDomain)
	s.mu.RUnlock()
	return tgNotifyFacts{enabled: true, ready: ready,
		tempHost: tempRelayHostValue(hostAfter), sub: sub, sig: sig,
		dest: hex.EncodeToString(destSum[:])}
}

// tgWatcherState is the watcher's local bookkeeping across polls.
type tgWatcherState struct {
	failures int
	// failedSig is the card signature that last failed.
	// The streak itself lives on the runtime keyed by
	// destination (tgFail*): a changed card does not reset
	// it, only a changed destination or a success does.
	failedSig    string
	pendingSig   string
	pendingSince time.Time
	// Separate grace clocks: waiting for any publishable node
	// and waiting for the tunnel to complete the card used to
	// share one timer, so time spent empty consumed the
	// tunnel-warm grace and a half card went out immediately
	// (or a stale waiting stamp from an earlier card did).
	waitingEmptySince time.Time
	waitingReadySince time.Time
	readySig          string
	warnedEmpty       bool
	warnedHalf        bool
	// The change-card rate clock and repeat window live on
	// runtimeState (tgLastSentAt/tgRecentSigs) so a watcher
	// rebuild cannot lose them.
}

// tgChangeMinInterval is the minimum spacing between
// non-forced notification cards.
const tgChangeMinInterval = 2 * time.Minute

// tgRepeatSigWindow suppresses re-sending a card signature
// that was already delivered inside the window.
const tgRepeatSigWindow = 30 * time.Minute

// tgRestartDebounce suppresses the boot card when the same
// signature was sent this recently before a restart
// (crash-loop / redeploy spam: tgSentSig is memory-only).
const tgRestartDebounce = 10 * time.Minute

// tgPersistedLastSend reads the sealed-settings record of
// the last delivered card (NOTIFY_LAST_SIG/NOTIFY_LAST_AT/
// NOTIFY_LAST_TEMP, written on every successful send).
// Settings-layer only: a value that is exactly an environ
// snapshot / profile / live-environ copy is not the record
// and must not forge it (profile loading also refuses the
// names outright).
func (s *runtimeState) tgPersistedLastSend() (string, time.Time, bool) {
	s.mu.RLock()
	sig := strings.TrimSpace(s.envOverrides["NOTIFY_LAST_SIG"])
	atRaw := strings.TrimSpace(s.envOverrides["NOTIFY_LAST_AT"])
	tempRaw := strings.TrimSpace(s.envOverrides["NOTIFY_LAST_TEMP"])
	s.mu.RUnlock()
	sec, err := strconv.ParseInt(atRaw, 10, 64)
	if sig == "" || err != nil || sec <= 0 {
		return "", time.Time{}, false
	}
	// The whole record is settings-layer or none of it is:
	// checking only SIG let an environ AT/TEMP splice onto
	// a sealed SIG and forge the debounce (future AT holds
	// the first card, past AT voids it; hunt9 team12 P3-4).
	if s.sourceCopyValue("NOTIFY_LAST_SIG", sig) ||
		s.sourceCopyValue("NOTIFY_LAST_AT", atRaw) ||
		(tempRaw != "" && s.sourceCopyValue("NOTIFY_LAST_TEMP", tempRaw)) {
		return "", time.Time{}, false
	}
	return sig, time.Unix(sec, 0), tempRaw == "1"
}

// tgRecordLastSend persists the delivered-card record for
// the restart debounce. Best-effort: a failed write keeps
// the in-memory rate limits and is not silent in debug.
func (s *runtimeState) tgRecordLastSend(sig string, now time.Time, tempHost bool) {
	s.mu.RLock()
	baseDir := s.baseDir
	s.mu.RUnlock()
	if baseDir == "" {
		return
	}
	temp := ""
	if tempHost {
		temp = "1"
	}
	if err := s.persistAdminSettings(map[string]string{
		"NOTIFY_LAST_SIG":  sig,
		"NOTIFY_LAST_AT":   strconv.FormatInt(now.Unix(), 10),
		"NOTIFY_LAST_TEMP": temp,
	}); err != nil {
		debugf("telegram last-send record not persisted: %v", err)
	}
}

// tgWarmGrace bounds how long the watcher waits for a warming
// tunnel before sending the direct-entry card anyway. The tunnel
// landing later changes the signature and re-notifies; waiting
// forever (the old behaviour outside the disabled case) left the
// operator with no notification at all.
const tgWarmGrace = 3 * time.Minute

// tgNotifyStep is one watcher poll; it returns the delay until the
// next. Split out of the loop so the send/change/failure logic is
// unit-testable without real time or a real Telegram endpoint.
func (s *runtimeState) tgNotifyStep(w *tgWatcherState, now time.Time, send func(string) error) time.Duration {
	// Serialise steps: a stop/start overlap can briefly leave two
	// watchers alive, and both must not send the same card.
	s.tgStepMu.Lock()
	defer s.tgStepMu.Unlock()
	if s.reachStopped() {
		// rt1 latched: a step crossing the stop (or a
		// sleep select that chose wake over stop) must not
		// send a card or persist last-send behind the
		// stopped runtime (hunt9 team19 P3-1).
		return 30 * time.Second
	}
	facts := s.tgNotifyFacts()
	if !facts.enabled {
		// Hot-enable is a poll away. A force flag must not
		// survive a disabled period and re-send the full
		// secret card on some later re-enable.
		w.pendingSig = ""
		w.waitingEmptySince = time.Time{}
		w.waitingReadySince = time.Time{}
		w.readySig = ""
		s.mu.Lock()
		s.tgForceNotify = false
		s.tgForceAt = time.Time{}
		s.mu.Unlock()
		if note := s.notifyHalfSetNote(); note != "" && !w.warnedHalf {
			w.warnedHalf = true
			operatorWarnf("%s", note)
		}
		return 5 * time.Second
	}
	w.warnedHalf = false
	// Flush a honeypot alert queued while notifications were off.
	s.flushPendingHoneypotAlert()
	s.mu.RLock()
	sentSig, force, forceAt := s.tgSentSig, s.tgForceNotify, s.tgForceAt
	s.mu.RUnlock()
	if force && !forceAt.IsZero() && now.Sub(forceAt) > 10*time.Minute {
		// Stale force (card never became sendable): expire it
		// instead of ambushing a later poll with a full card.
		force = false
		s.mu.Lock()
		s.tgForceNotify = false
		s.tgForceAt = time.Time{}
		s.mu.Unlock()
	}
	if facts.sub == "" || facts.sig == "" {
		if w.waitingEmptySince.IsZero() {
			w.waitingEmptySince = now
		}
		w.waitingReadySince = time.Time{}
		w.readySig = ""
		if now.Sub(w.waitingEmptySince) >= tgWarmGrace && !w.warnedEmpty {
			w.warnedEmpty = true
			operatorWarnf("telegram notification waiting: no publishable nodes yet; will send when nodes appear")
		}
		return 2 * time.Second
	}
	w.warnedEmpty = false
	w.waitingEmptySince = time.Time{}
	if !force {
		if s.tgLastSentAt.IsZero() {
			// First step of this process: seed the rate
			// clock from the persisted last send, and
			// adopt (do not re-send) the same card when
			// it went out inside the restart debounce --
			// a crash loop otherwise sends one full card
			// per boot. A future stamp (clock stepped
			// back across the restart) clamps to now
			// instead of voiding the debounce.
			if psig, pat, ptemp := s.tgPersistedLastSend(); !pat.IsZero() {
				if pat.After(now) {
					pat = now
				}
				s.tgLastSentAt = pat
				if sentSig == "" && psig == facts.sig &&
					now.Sub(pat) < tgRestartDebounce {
					sentSig = facts.sig
					s.mu.Lock()
					s.tgSent = true
					s.tgSentSig = facts.sig
					s.mu.Unlock()
					if s.tgRecentSigs == nil {
						s.tgRecentSigs = map[string]time.Time{}
					}
					s.tgRecentSigs[facts.sig] = pat
				} else if sentSig == "" && (ptemp || facts.tempHost) &&
					now.Sub(pat) < tgRestartDebounce {
					// Temporary hostname: every restart
					// renames it, so signature equality
					// never hits and the debounce was
					// dead code in the default form --
					// one full card per boot. Hold the
					// first post-restart card until the
					// debounce window closes; the latest
					// signature then sends once. Force
					// (console save) bypasses. Tradeoff,
					// declared: a legitimate restart's
					// new-name card can wait up to
					// tgRestartDebounce.
					s.tgRestartHoldUntil = pat.Add(tgRestartDebounce)
				}
			}
		}
		if sentSig != "" && facts.sig != sentSig {
			if at, ok := s.tgRecentSigs[facts.sig]; ok && at.After(now) {
				// Stamp from a clock that was ahead at
				// send: clamp to first observation, or
				// the flap-back card stays suppressed
				// until the clock catches up plus the
				// whole window (hunt9 team12 P3-7).
				s.tgRecentSigs[facts.sig] = now
				if s.tgRecentClamped == nil {
					s.tgRecentClamped = map[string]bool{}
				}
				s.tgRecentClamped[facts.sig] = true
			}
			if at, ok := s.tgRecentSigs[facts.sig]; ok &&
				now.Sub(at) < tgRepeatSigWindow {
				if s.tgRecentClamped[facts.sig] {
					// Clamped stamp: hold for the
					// clamped window without
					// adopting, so the change card
					// sends when it closes.
					if w.pendingSig != facts.sig {
						w.pendingSig = facts.sig
						w.pendingSince = now
					}
					return tgRepeatSigWindow - now.Sub(at)
				}
				// Flap back to a card already delivered
				// inside the window (tunnel down/up,
				// candidate oscillation): adopt it
				// silently, the operator holds that card.
				s.mu.Lock()
				s.tgSentSig = facts.sig
				s.mu.Unlock()
				w.pendingSig = ""
				w.waitingReadySince = time.Time{}
				w.readySig = ""
				return 30 * time.Second
			}
			delete(s.tgRecentClamped, facts.sig)
		}
	}
	if !force && facts.sig == sentSig {
		w.pendingSig = ""
		w.waitingReadySince = time.Time{}
		w.readySig = ""
		w.failures = 0
		return 30 * time.Second
	}
	if !facts.ready {
		if w.readySig != facts.sig || w.waitingReadySince.IsZero() {
			// A new card shape gets its own warm grace; a
			// stamp left by an earlier card must not cut it.
			w.readySig = facts.sig
			w.waitingReadySince = now
		}
		if now.Sub(w.waitingReadySince) < tgWarmGrace {
			return 2 * time.Second
		}
		// Grace expired: send what exists now; the tunnel entry
		// landing later is a signature change and re-notifies.
	} else {
		w.waitingReadySince = time.Time{}
		w.readySig = ""
	}
	if sentSig != "" && !force {
		// A changed card must be stable across one poll before it
		// re-notifies, so a flapping candidate address cannot
		// spam the chat with intermediate cards.
		if w.pendingSig != facts.sig {
			w.pendingSig = facts.sig
			w.pendingSince = now
			return 10 * time.Second
		}
		if now.Sub(w.pendingSince) < 10*time.Second {
			return 10 * time.Second
		}
	}
	if !force && now.Before(s.tgRestartHoldUntil) {
		return s.tgRestartHoldUntil.Sub(now)
	}
	if !force && !s.tgLastSentAt.IsZero() {
		// Change-card rate cap (also across a restart via
		// the persisted clock): coalesce flapping into at
		// most one novel card per interval; the latest
		// signature sends when the window opens. Force
		// (console save) and the first card are exempt.
		// A negative elapsed is a clock step backwards:
		// treat as zero, never as window-expired, and
		// clamp the stamp so the cap is bounded by the
		// interval instead of the clock skew.
		if s.tgLastSentAt.After(now) {
			s.tgLastSentAt = now
		}
		elapsed := now.Sub(s.tgLastSentAt)
		if elapsed < 0 {
			elapsed = 0
		}
		if elapsed < tgChangeMinInterval {
			return tgChangeMinInterval - elapsed
		}
	}
	// Destination-keyed failure debt: the flood window /
	// permanent cadence / backoff bind chat+token+API, not
	// the card. A signature change (tunnel rename, candidate
	// flap) or a wake inside the window must not clear the
	// streak and retry into the window -- that extended
	// Telegram's ban, the exact failure honouring
	// retry_after exists to prevent (hunt9 team12 P2-1).
	// Only a destination change clears the debt. Force to
	// the same destination does not bypass (declared): a
	// credential save that actually changes the destination
	// clears it above and sends at once; re-saving the same
	// credentials inside a flood window waits it out, and
	// the card still sends when the window opens.
	if s.tgFailDest != "" && s.tgFailDest != facts.dest {
		s.tgFailDest = ""
		s.tgFailSig = ""
		s.tgFailUntil = time.Time{}
		s.tgFailures = 0
		s.tgFailGateArmed = false
		w.failedSig = ""
	}
	if !s.tgFailUntil.IsZero() && now.Before(s.tgFailUntil) {
		// The one ungated shape is this watcher's own
		// scheduled retry of the same card: its sleep
		// already enforced the delay. Every new trigger
		// -- changed signature, force, a rebuilt watcher
		// (local streak out of sync with the runtime's),
		// or any step after a gated trigger latched --
		// waits out the remaining window.
		if force || facts.sig != s.tgFailSig || s.tgFailGateArmed ||
			w.failures != s.tgFailures {
			s.tgFailGateArmed = true
			return s.tgFailUntil.Sub(now)
		}
	} else if !s.tgFailUntil.IsZero() {
		s.tgFailUntil = time.Time{}
		s.tgFailGateArmed = false
	}
	w.failures = s.tgFailures
	if s.reachStopped() {
		return 30 * time.Second // rt1 during sampling, see above
	}
	if err := send(facts.sub); err != nil {
		w.failures++
		w.failedSig = facts.sig
		// A hard failure (bad token, dead network) is never
		// silent and never terminal: warn the operator on the
		// console surface (the one channel that still works),
		// then keep retrying with backoff for as long as the
		// process runs. The old loop gave up after six hours
		// without a word. The error itself is not logged: the
		// transport error carries the bot endpoint.
		if w.failures == 1 || w.failures%12 == 0 {
			operatorWarnf("telegram notification failed (attempt %d); retrying with backoff, nodes remain available in the console", w.failures)
		}
		delay := 15 * time.Second
		for i := 1; i < w.failures && delay < 5*time.Minute; i++ {
			delay *= 2
		}
		if delay > 5*time.Minute {
			delay = 5 * time.Minute
		}
		if ra := tgRetryAfter(err); ra > delay {
			// Honour retry_after in full: capping it at
			// 10m retried inside Telegram's flood window
			// and extended the ban. The watcher sleep is
			// sliced/wakeable, so a long delay no longer
			// parks credential fixes.
			delay = ra
		}
		if tgPermanent(err) {
			// Permanent verdict (bad token/chat/card):
			// retrying cannot fix it, so drop to a
			// half-hour cadence instead of every few
			// minutes forever. A destination change
			// clears the debt above; a card change to
			// the same destination waits out the cadence.
			delay = 30 * time.Minute
		}
		// Record the debt against the destination so a
		// signature change, wake or watcher rebuild inside
		// the window cannot retry early (see the gate
		// above). The watcher sleep still returns the
		// same delay for the ordinary scheduled retry.
		s.tgFailDest = facts.dest
		s.tgFailSig = facts.sig
		s.tgFailUntil = now.Add(delay)
		s.tgFailures = w.failures
		s.tgFailGateArmed = false
		return delay
	}
	w.failures = 0
	s.tgFailDest = ""
	s.tgFailSig = ""
	s.tgFailUntil = time.Time{}
	s.tgFailures = 0
	s.tgFailGateArmed = false
	w.pendingSig = ""
	w.waitingEmptySince = time.Time{}
	w.waitingReadySince = time.Time{}
	w.readySig = ""
	s.tgLastSentAt = now
	s.tgRestartHoldUntil = time.Time{}
	if s.tgRecentSigs == nil {
		s.tgRecentSigs = map[string]time.Time{}
	}
	for sig, at := range s.tgRecentSigs {
		if now.Sub(at) >= tgRepeatSigWindow {
			delete(s.tgRecentSigs, sig)
			delete(s.tgRecentClamped, sig)
		}
	}
	s.tgRecentSigs[facts.sig] = now
	delete(s.tgRecentClamped, facts.sig)
	s.mu.Lock()
	s.tgSent = true
	s.tgSentSig = facts.sig
	s.tgForceNotify = false
	s.tgForceAt = time.Time{}
	s.mu.Unlock()
	s.tgRecordLastSend(facts.sig, now, facts.tempHost)
	logf("INFO", "notify sent")
	return 30 * time.Second
}

// notifyTelegramWhenReady is the long-lived watcher: first card
// when the publishable set is ready (or the warm grace expires),
// a fresh card whenever the signature changes, retries with
// backoff and operator warnings on hard failure, and no deadline
// after which notifications silently stop for the life of the
// process.
func (s *runtimeState) notifyTelegramWhenReady(stop <-chan struct{}) {
	w := &tgWatcherState{}
	for {
		// A watcher launched before rt1 but first
		// scheduled after it (or after rt1+rt0) must not
		// run even one step behind the stopped runtime:
		// check the stop channel before stepping, not
		// only in the sleep after it (hunt8 team19
		// P2-3). A nil stop is the same dead shape.
		if stop == nil {
			return
		}
		select {
		case <-stop:
			s.mu.Lock()
			superseded := s.tgWatcherStop != stop
			if !superseded {
				s.tgWatcherRunning = false
				s.tgWatcherStop = nil
			}
			s.mu.Unlock()
			if superseded {
				// This watcher may have consumed the
				// wake meant for its successor;
				// hand it back instead of letting
				// the new watcher sleep out its
				// delay (up to the 30m cadence).
				s.wakeTelegramNotify()
			}
			return
		default:
		}
		delay := s.tgNotifyStep(w, time.Now(), s.sendTelegramNotification)
		// Sleep in slices: a long delay (permanent 30m,
		// retry_after, backoff) must not park a console
		// save / force / queued honeypot alert. Wake
		// re-steps at once; slice expiry only flushes the
		// pending alert (self-gated on its nextTry) and
		// checks the force flag, so failure backoff is
		// never shortened by the slicing itself.
		deadline := time.Now().Add(delay)
		for {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				break
			}
			slice := remaining
			if slice > 30*time.Second {
				slice = 30 * time.Second
			}
			s.mu.RLock()
			wake := s.tgWake
			s.mu.RUnlock()
			select {
			case <-stop:
				s.mu.Lock()
				superseded := s.tgWatcherStop != stop
				if !superseded {
					s.tgWatcherRunning = false
					s.tgWatcherStop = nil
				}
				s.mu.Unlock()
				if superseded {
					s.wakeTelegramNotify()
				}
				return
			case <-wake:
				remaining = 0
			case <-time.After(slice):
				if slice < remaining {
					s.flushPendingHoneypotAlert()
					s.mu.RLock()
					forced := s.tgForceNotify
					s.mu.RUnlock()
					if forced {
						remaining = 0
					}
				}
			}
			if remaining <= 0 {
				break
			}
		}
	}
}

// claimEngineRebuild takes the single engine-rebuild slot. Form
// applies, console saves and node restarts share it so two builds
// never close/install over each other; a caller that loses the
// claim coalesces into one queued retry (rebuildEngineDesired).
// Tunnel transitions never take this claim: the VMess inbound is
// resident and publication follows the tunnel without a rebuild.
// The holder releases the claim by clearing engineRebuildBusy.
func (s *runtimeState) claimEngineRebuild() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engineRebuildBusy {
		return false
	}
	s.engineRebuildBusy = true
	return true
}

func (s *runtimeState) subscriptionURL() string {
	s.mu.RLock()
	port := s.port
	subPath := strings.TrimLeft(s.subPath, "/")
	s.mu.RUnlock()
	// Same publish-address口径 as node publication and TG:
	// manual > allocation > best candidate. A stale cached
	// serverIP must not outrank a fresher allocation.
	host := s.ingressCandidate()
	if mp := s.manualNodePort(); mp > 0 {
		port = mp
	}
	if host == "" {
		// No direct ingress: subscription via the connector name
		// only when the WS node is actually publishable through a
		// live connector (never panel-only, never a dead tunnel).
		if _, _, pubWS := s.reachPublishable(); pubWS {
			s.mu.RLock()
			domain := s.argoDomain
			s.mu.RUnlock()
			if domain != "" {
				link := "https://" + domain
				if subPath != "" {
					link += "/" + subPath
				}
				if token := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", "")); token != "" {
					link += "?token=" + url.QueryEscape(token)
				}
				return link
			}
		}
		return ""
	}
	if host == "" || port < 1 || port > 65535 {
		return ""
	}
	host = strings.Trim(host, "[]")
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	link := fmt.Sprintf("http://%s:%d", host, port)
	if subPath != "" {
		link += "/" + subPath
	}
	if token := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", "")); token != "" {
		link += "?token=" + url.QueryEscape(token)
	}
	return link
}

// stripNotifyTimestamp removes the " · 时间: ..." tail of
// the identity line (to end of line) for resume hashing.
func stripNotifyTimestamp(part string) string {
	idx := strings.Index(part, " · 时间: ")
	if idx < 0 {
		return part
	}
	rest := part[idx:]
	if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
		return part[:idx] + rest[nl:]
	}
	return part[:idx]
}

func (s *runtimeState) sendTelegramNotification(subscription string) error {
	chatID, token := s.tgCreds()
	if token == "" || chatID == "" {
		return errors.New("telegram not configured")
	}
	parts := s.telegramCardParts(subscription)
	// Resume a partially-sent card instead of re-sending the
	// parts that already landed: a failure on part 2 used to
	// duplicate part 1 on every watcher retry.
	// Resume identity covers the bot token and the rendered
	// card itself: a token change mid-card must not skip part 1
	// for the new bot, and a changed card (entrances/identity)
	// must not resume into differently-shaped parts.
	// The identity line carries a second-resolution wall
	// clock; hashing the rendered card verbatim made the
	// resume signature change on every retry (watcher
	// retries are >=15s apart), so part 1 re-sent each time.
	// Strip the timestamp segment: name/form/host changes
	// still restart the card, time alone does not.
	normalized := make([]string, len(parts))
	for i, part := range parts {
		normalized[i] = stripNotifyTimestamp(part)
	}
	cardSum := sha256.Sum256([]byte(strings.Join(normalized, "\x00")))
	sum := sha256.Sum256([]byte(subscription + "\x00" + chatID + "\x00" +
		token + "\x00" + s.notifyAPIBase() + "\x00" + hex.EncodeToString(cardSum[:])))
	sig := hex.EncodeToString(sum[:])
	s.mu.Lock()
	start := 0
	if s.tgPartSig == sig && s.tgPartDone > 0 && s.tgPartDone < len(parts) {
		start = s.tgPartDone
	}
	sealedSig := strings.TrimSpace(s.envOverrides["NOTIFY_PART_SIG"])
	sealedDone := strings.TrimSpace(s.envOverrides["NOTIFY_PART_DONE"])
	baseDir := s.baseDir
	s.mu.Unlock()
	if start == 0 && sealedSig == sig && baseDir != "" &&
		!s.sourceCopyValue("NOTIFY_PART_SIG", sealedSig) {
		// Resume across a restart: the sealed record of a
		// partially-delivered card (part 1 landed, part 2
		// failed, process died) -- without it part 1
		// re-sends after every such restart.
		if done, err := strconv.Atoi(sealedDone); err == nil &&
			done > 0 && done < len(parts) {
			start = done
		}
	}
	for i := start; i < len(parts); i++ {
		if err := s.sendTelegramText(parts[i]); err != nil {
			s.mu.Lock()
			s.tgPartSig = sig
			s.tgPartDone = i
			s.mu.Unlock()
			if baseDir != "" && i > 0 {
				_ = s.persistAdminSettings(map[string]string{
					"NOTIFY_PART_SIG":  sig,
					"NOTIFY_PART_DONE": strconv.Itoa(i),
				})
			}
			return err
		}
	}
	s.mu.Lock()
	s.tgPartSig = ""
	s.tgPartDone = 0
	s.mu.Unlock()
	if baseDir != "" && sealedSig != "" {
		_ = s.persistAdminSettings(map[string]string{
			"NOTIFY_PART_SIG":  "",
			"NOTIFY_PART_DONE": "",
		})
	}
	return nil
}

// notifyAPIBase is the effective Telegram API base (console /
// panel NOTIFY_API, else the official endpoint).
func (s *runtimeState) notifyAPIBase() string {
	base := strings.TrimSpace(s.getEnv("NOTIFY_API", ""))
	if base == "" {
		return "https://api.telegram.org"
	}
	return strings.TrimRight(base, "/")
}

// telegramCardParts splits an over-long card instead of letting
// Telegram reject the whole message (4096-char limit) and the
// retry loop burn three attempts on a card that can never land:
// entrances first, node base64 in its own copyable blocks.
func (s *runtimeState) telegramCardParts(subscription string) []string {
	card := s.renderTelegramCard(subscription)
	if len([]rune(card)) <= 4096 {
		return []string{card}
	}
	first := s.renderTelegramCard("")
	// The first part carries entrances only; rendering it with
	// an empty subscription made the note claim "no publishable
	// nodes" on a card whose nodes follow in later parts.
	first = strings.Replace(first,
		"当前无可公布节点：暂无可用地址且隧道未开启，详情见控制台。",
		"节点在后续部分。", 1)
	parts := []string{first}
	rest := subscription
	for len(rest) > 0 {
		// Chunk by escaped length: a plaintext subscription
		// full of '&' escapes 5x, so a 3500-byte raw chunk
		// could exceed Telegram's 4096 limit and 400-loop.
		chunk := rest
		if len(html.EscapeString(chunk)) > 3400 {
			cut := 0
			for cut < len(rest) {
				_, size := utf8.DecodeRuneInString(rest[cut:])
				if len(html.EscapeString(rest[:cut+size])) > 3400 {
					break
				}
				cut += size
			}
			if cut == 0 {
				cut = len(rest)
			}
			chunk = rest[:cut]
		}
		rest = rest[len(chunk):]
		parts = append(parts, "节点:\n<pre>"+html.EscapeString(chunk)+"</pre>")
	}
	for i := range parts {
		parts[i] = fmt.Sprintf("（第 %d/%d 部分）\n", i+1, len(parts)) + parts[i]
	}
	return parts
}

// renderTelegramCard: both entrances, each address in its own
// <pre> code block (Telegram renders a one-tap "Copy code"
// button under it; never auto-linked). Direct entrance and
// tunnel entrance are labelled separately; the node base64 is
// its own copyable block. Secrets go only to the operator's
// Telegram, never to logs.
func (s *runtimeState) renderTelegramCard(subscription string) string {
	heading := regionFromASTag(s.asTagFor(s.ingressCandidate()))
	if heading == "" {
		heading = "NODE"
	}
	var b strings.Builder
	b.WriteString(heading)
	b.WriteString("\n")
	b.WriteString(html.EscapeString(s.notifyIdentity()))
	e := s.telegramEntries()
	block := func(label, value string) {
		if value == "" {
			return
		}
		b.WriteString("\n\n" + label + ":\n<pre>")
		b.WriteString(html.EscapeString(value))
		b.WriteString("</pre>")
	}
	if e.directEntry != "" {
		b.WriteString("\n\n直连入口: <code>")
		b.WriteString(html.EscapeString(e.directEntry))
		b.WriteString("</code>")
	}
	block("面板（直连）", e.directPanel)
	block("订阅（直连）", e.directSub)
	if e.tunnelEntry != "" {
		b.WriteString("\n\n隧道入口: <code>")
		b.WriteString(html.EscapeString(e.tunnelEntry))
		b.WriteString("</code>")
	}
	block("面板（隧道）", e.tunnelPanel)
	block("订阅（隧道）", e.tunnelSub)
	if note := s.reachNotifyNote(subscription); note != "" {
		b.WriteString("\n\n")
		b.WriteString(html.EscapeString(note))
	}
	block("节点", subscription)
	return b.String()
}

// tgSendError carries Telegram's own verdict: retry_after for
// 429, permanent for 4xx that retrying cannot fix (bad token,
// chat not found, malformed card).
type tgSendError struct {
	msg        string
	retryAfter time.Duration
	permanent  bool
}

func (e *tgSendError) Error() string { return e.msg }

func errorAsTGError(err error, target **tgSendError) bool {
	return errors.As(err, target)
}

func tgPermanent(err error) bool {
	var te *tgSendError
	return errors.As(err, &te) && te.permanent
}

func tgRetryAfter(err error) time.Duration {
	var te *tgSendError
	if errors.As(err, &te) {
		return te.retryAfter
	}
	return 0
}

// tgRetryAfterClamp bounds a server-supplied retry_after:
// seconds are clamped before the Duration multiply, or a
// huge value from a self-hosted NOTIFY_API proxy overflowed
// negative and the watcher retried inside the flood window
// it was told to wait out (hunt9 team12 P3-5). Seven days
// is far beyond any real Telegram flood window.
func tgRetryAfterClamp(secs int64) time.Duration {
	const maxSecs = 7 * 24 * 3600
	if secs <= 0 {
		return 0
	}
	if secs > maxSecs {
		secs = maxSecs
	}
	return time.Duration(secs) * time.Second
}

// sendTelegramText posts one already-rendered HTML card. Split out
// so alerts (honeypot) are not wrapped in the subscription card:
// a security alert under a "节点:" heading reads as a node list
// and, worse, does not say which instance sent it.
//
// The response body decides success, not the HTTP status alone:
// Telegram answers 200 with {"ok":false} for some failures, and
// blind-retrying 400/429 (ignoring retry_after) both spams and
// extends the rate limit.
func (s *runtimeState) sendTelegramText(body string) error {
	if !s.notifySwitchOn() {
		// The send layer itself honours NOTIFY_ON (and
		// the environ double-off): callers gate at entry,
		// but a switch-off during the internal retries
		// must not still deliver to the old destination.
		// Non-permanent: a queued honeypot alert retries
		// after re-enable instead of being dropped.
		return &tgSendError{msg: "telegram notifications disabled"}
	}
	if !s.notifyEgressAllowed() {
		// Single Telegram egress point: a test/CI form may
		// only talk to a loopback capture server, never to
		// the real API, whatever credentials are configured.
		return &tgSendError{msg: "telegram egress disabled in test/CI form", permanent: true}
	}
	chatID, token := s.tgCreds()
	if token == "" || chatID == "" {
		return errors.New("telegram not configured")
	}
	base := s.notifyAPIBase()
	if u, err := url.Parse(base); err != nil || u.Host == "" ||
		u.User != nil || (u.Scheme != "https" &&
		!(u.Scheme == "http" && (u.Hostname() == "localhost" ||
			(net.ParseIP(u.Hostname()) != nil &&
				net.ParseIP(u.Hostname()).IsLoopback())))) {
		return &tgSendError{msg: "telegram API base is not a valid https URL", permanent: true}
	}
	form := url.Values{}
	form.Set("chat_id", chatID)
	form.Set("text", body)
	form.Set("parse_mode", "HTML")
	endpoint := base + "/bot" + token + "/sendMessage"
	// Never follow redirects: the bot token rides in the URL
	// path, so a 307/308 would re-POST it to the redirect
	// target (and a loopback capture server could bounce a
	// test-form send to the real API).
	client := &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			// Re-check before every retry: notifications
			// switched off, or credentials/API base edited
			// (e.g. the card was going to the wrong chat),
			// abort instead of delivering to the old
			// destination; the watcher re-sends under the
			// new signature.
			chatNow, tokenNow := s.tgCreds()
			if !s.notifySwitchOn() || chatNow != chatID ||
				tokenNow != token || s.notifyAPIBase() != base {
				return &tgSendError{msg: "telegram destination changed during send"}
			}
		}
		req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			var verdict struct {
				OK         *bool `json:"ok"`
				ErrorCode  int   `json:"error_code"`
				Parameters struct {
					RetryAfter int `json:"retry_after"`
				} `json:"parameters"`
			}
			_ = json.Unmarshal(raw, &verdict)
			ok := resp.StatusCode >= 200 && resp.StatusCode < 300
			if verdict.OK != nil {
				ok = ok && *verdict.OK
			}
			if ok && verdict.OK == nil &&
				len(strings.TrimSpace(string(raw))) > 0 {
				// 2xx with a non-JSON body is a proxy
				// error page, not a delivery: recording
				// it as sent lost the card forever
				// (hunt9 team12 P3-6). Retryable, not
				// permanent (a permanent verdict drops
				// honeypot alerts), and returned at once
				// so watcher/pending backoff owns the
				// retry. Declared tradeoff: an empty-body
				// 2xx still counts as delivered, for
				// proxies that strip the body.
				return &tgSendError{msg: fmt.Sprintf(
					"telegram HTTP %d non-JSON response", resp.StatusCode)}
			}
			if ok {
				return nil
			}
			code := resp.StatusCode
			if verdict.ErrorCode != 0 {
				code = verdict.ErrorCode
			}
			te := &tgSendError{msg: fmt.Sprintf("telegram HTTP %d", code)}
			if verdict.Parameters.RetryAfter > 0 {
				te.retryAfter = tgRetryAfterClamp(int64(verdict.Parameters.RetryAfter))
			} else if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
				// 503/429 from a self-hosted NOTIFY_API
				// proxy carries the delay in the header,
				// not Telegram's JSON parameters -- in
				// delta-seconds or HTTP-date form.
				if secs, err := strconv.ParseInt(ra, 10, 64); err == nil && secs > 0 {
					te.retryAfter = tgRetryAfterClamp(secs)
				} else if when, err := http.ParseTime(ra); err == nil {
					if d := time.Until(when); d > 0 {
						if max := tgRetryAfterClamp(7 * 24 * 3600); d > max {
							d = max
						}
						te.retryAfter = d
					}
				}
			}
			if verdict.OK != nil && !*verdict.OK &&
				verdict.ErrorCode == 0 && te.retryAfter == 0 &&
				resp.StatusCode < 500 {
				// ok:false with no error_code is a verdict,
				// not a transient: blind internal retries
				// plus watcher backoff looped forever on a
				// card that can never land.
				te.permanent = true
				return te
			}
			if code == 429 {
				if te.retryAfter == 0 {
					te.retryAfter = 30 * time.Second
				}
				return te // watcher waits retry_after; no blind retry
			}
			if code >= 300 && code < 400 {
				te.permanent = true
				return te // redirect refused, see client above
			}
			if code >= 400 && code < 500 &&
				code != 408 && code != 409 && code != 425 {
				te.permanent = true
				return te
			}
			// 408/409/425 are retryable (proxy timeout /
			// conflict / too-early): judging them permanent
			// dropped honeypot alerts on one proxy hiccup.
			// They fall through to the internal retries,
			// then the watcher/pending backoff -- unless
			// the proxy named a Retry-After longer than
			// the internal spacing, which the internal
			// retries must not trample.
			if te.retryAfter > time.Duration(attempt+1)*2*time.Second {
				return te
			}
			lastErr = te
		} else {
			lastErr = err
		}
		select {
		case <-s.stopChan():
			return lastErr
		case <-time.After(time.Duration(attempt+1) * 2 * time.Second):
		}
	}
	return lastErr
}

// panelIP returns the address the panel handed us, without any network I/O.
//
// Split out of detectPublicIP because the identity needs it before the service
// starts: detectPublicIP falls back to an HTTP lookup, which can block for
// seconds and must never sit in the path of UUID resolution.
//
// The order matters. An operator-supplied PUBLIC_IP or DOMAIN wins over the
// allocation, since that is the address clients actually reach. A private
// allocation is returned only when nothing public was given, because on a
// NAT'ed panel host it is still a stable identity even though it is not
// routable.
func (s *runtimeState) panelIP() string {
	private := ""
	for _, k := range []string{
		"SERVER_IP", "P_SERVER_IP", "ALLOCATION_IP", "PTERODACTYL_IP",
		"DOMAIN", "PUBLIC_DOMAIN", "CF_DOMAIN",
		"RAILWAY_PUBLIC_DOMAIN", "RENDER_EXTERNAL_HOSTNAME", "KOYEB_PUBLIC_DOMAIN",
		"ZEABUR_WEB_URL", "SPACE_HOST", "PUBLIC_IP", "NODE_IP",
	} {
		v := s.getEnv(k, "")
		if v == "" {
			continue
		}
		if idx := strings.Index(v, "://"); idx != -1 {
			v = v[idx+3:]
		}
		v = strings.SplitN(v, "/", 2)[0]
		if strings.HasPrefix(v, "[") && strings.Contains(v, "]") {
			v = v[1:strings.Index(v, "]")]
		} else if strings.Count(v, ":") == 1 {
			v = strings.SplitN(v, ":", 2)[0]
		}
		if v == "" || v == "0.0.0.0" || v == "127.0.0.1" || v == "localhost" {
			continue
		}
		if ip := net.ParseIP(v); ip != nil && !isPrivateIP(ip) {
			return v
		}
		if private == "" {
			private = v
		}
	}
	return private
}

// hostIP falls back to this machine's own interface addresses when the panel
// did not provide one. Offline, and enough to tell two hosts apart.
func hostIP() string {
	for _, addr := range localAddrs() {
		if net.ParseIP(addr) != nil {
			return addr
		}
	}
	return ""
}

// manualNodeHost is the operator-typed ingress address (NODE_HOST,
// set in the operator console or the environment). It outranks every
// probe: on a host whose ingress and egress addresses differ, the
// egress address detection finds is exactly the one clients cannot
// dial. Empty means "detect as before". A hostname is accepted --
// an ingress name that resolves to the mapped address is as good as
// the address itself -- but scheme/path/port decoration is stripped
// and anything that is not a plausible host is ignored, so a typo
// falls back to detection instead of publishing a broken node.
func (s *runtimeState) manualNodeHost() string {
	return normalizeManualNodeHost(s.getEnv("NODE_HOST", ""))
}

func normalizeManualNodeHost(raw string) string {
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
	// Hostname: dot-separated labels of letters, digits, hyphens.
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

// manualNodePort is the operator-typed ingress port (NODE_PORT):
// the port clients dial when NAT/panel mapping forwards a different
// external port to the listen port. It only changes what the
// subscription advertises, never what the engine binds. 0 = unset,
// advertise the listen port as before.
func (s *runtimeState) manualNodePort() int {
	p, err := strconv.Atoi(strings.TrimSpace(s.getEnv("NODE_PORT", "")))
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

// detectPublicIP now answers the ingress question only: manual
// host, else public/hostname allocation, else private allocation
// as identity fallback, else loopback. The egress lookup that
// used to live here moved to egressIP (diagnostics only): egress
// is not ingress, must never be published or used as evidence,
// and offline deployments must make zero outbound queries.
func (s *runtimeState) detectPublicIP() string {
	if host := s.ingressCandidate(); host != "" {
		return host
	}
	if class, cand := s.allocInfo(); class == allocPrivateOnly {
		return cand
	}
	for _, addr := range localAddrs() {
		return addr
	}
	return "127.0.0.1"
}

func isPrivateIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
}

// localAddrs returns non-loopback IPv4 addresses of this host, in interface
// order, so a node can still name an address the client might reach.
func localAddrs() []string {
	var out []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if v4 := ipn.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsUnspecified() {
					out = append(out, v4.String())
				}
			}
		}
	}
	return out
}

func sanitizeASTag(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		raw = raw[idx+3:]
	}
	if len(raw) >= 4 && strings.EqualFold(raw[:4], "www.") {
		raw = raw[4:]
	}
	if idx := strings.IndexAny(raw, "/?#"); idx >= 0 {
		raw = raw[:idx]
	}

	var b strings.Builder
	dash := false
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_':
			b.WriteRune(r)
			dash = false
		case r == '-':
			if b.Len() > 0 && !dash {
				b.WriteByte('-')
				dash = true
			}
		default:
			if b.Len() > 0 && !dash {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	tag := strings.Trim(b.String(), "-.")
	if len(tag) > 56 {
		tag = strings.Trim(tag[:56], "-.")
	}
	return tag
}

func sanitizeCountry(raw string) string {
	raw = strings.ToUpper(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			if b.Len() >= 3 {
				break
			}
		}
	}
	return b.String()
}

func appendASTagCountry(tag, country string) string {
	tag = strings.Trim(tag, "-.")
	country = sanitizeCountry(country)
	if tag == "" || country == "" {
		return tag
	}
	if strings.HasSuffix(strings.ToUpper(tag), "-"+country) {
		return tag
	}
	return tag + "-" + country
}

func lookupASTag(ip string) string {
	client := &http.Client{Timeout: 3 * time.Second}

	req, err := http.NewRequest("GET", "https://ipwho.is/"+url.PathEscape(ip), nil)
	if err == nil {
		req.Header.Set("User-Agent", "curl/7.88.1")
		if resp, err := client.Do(req); err == nil {
			var info struct {
				Success     bool   `json:"success"`
				CountryCode string `json:"country_code"`
				Connection  struct {
					ASN    int    `json:"asn"`
					Org    string `json:"org"`
					Domain string `json:"domain"`
				} `json:"connection"`
			}
			decodeErr := json.NewDecoder(resp.Body).Decode(&info)
			_ = resp.Body.Close()
			if decodeErr == nil && resp.StatusCode == http.StatusOK && info.Success {
				if tag := sanitizeASTag(info.Connection.Domain); tag != "" {
					return appendASTagCountry(tag, info.CountryCode)
				}
				if org := sanitizeASTag(info.Connection.Org); org != "" {
					if info.Connection.ASN > 0 {
						org = fmt.Sprintf("as%d-%s", info.Connection.ASN, org)
					}
					return appendASTagCountry(org, info.CountryCode)
				}
			}
		}
	}

	req, err = http.NewRequest("GET", "https://ipinfo.io/"+url.PathEscape(ip)+"/json", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "curl/7.88.1")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var info struct {
		Org     string `json:"org"`
		Country string `json:"country"`
	}
	if json.NewDecoder(resp.Body).Decode(&info) != nil {
		return ""
	}
	return appendASTagCountry(sanitizeASTag(info.Org), info.Country)
}

func (s *runtimeState) asTagFor(ip string) string {
	ip = strings.Trim(strings.TrimSpace(ip), "[]")
	parsed := net.ParseIP(ip)
	if parsed == nil || isPrivateIP(parsed) {
		return ""
	}

	if raw := strings.TrimSpace(s.getEnv("AS_TAG", "")); raw != "" {
		switch strings.ToLower(raw) {
		case "0", "false", "no", "off":
			return ""
		}
		if tag := sanitizeASTag(raw); tag != "" {
			return tag
		}
	}

	if s.tunnelIntent().offline {
		return "" // OFFLINE = zero outbound probes, AS lookup included
	}
	s.asMu.Lock()
	if s.asIP == ip {
		tag := s.asTag
		s.asMu.Unlock()
		return tag
	}
	s.asMu.Unlock()

	tag := lookupASTag(ip)
	s.asMu.Lock()
	s.asIP = ip
	s.asTag = tag
	s.asMu.Unlock()
	return tag
}

func regionFromASTag(tag string) string {
	tag = strings.Trim(tag, "-.")
	if tag == "" {
		return ""
	}
	if idx := strings.LastIndex(tag, "-"); idx >= 0 {
		tag = tag[idx+1:]
	}
	tag = strings.ToUpper(strings.TrimSpace(tag))
	if len(tag) != 2 {
		return ""
	}
	for _, r := range tag {
		if r < 'A' || r > 'Z' {
			return ""
		}
	}
	return tag
}

func (s *runtimeState) tagName(proto, asTag string) string {
	label := proto
	if region := regionFromASTag(asTag); region != "" {
		label = region + "-" + label
	}
	if s.nodeTag != "" {
		label = s.nodeTag + "-" + label
	}
	return url.QueryEscape(label)
}

func (s *runtimeState) refreshSubscription() string {
	// Serialise: applyForm/admin spawn refresh goroutines while
	// subscription requests refresh synchronously; interleaved
	// runs could publish a stale set after a fresh one (and raced
	// test map writes into a concurrent-map panic).
	s.subRefreshMu.Lock()
	defer s.subRefreshMu.Unlock()
	// Adopt an address the connector published after boot.
	//
	// The launcher only waits a few seconds at startup; a connector on a slow
	// or filtered path often registers later and writes its hostname into the
	// environment when it does. adoptRelayHost reads that through libc (so a
	// late setenv is visible), rejects anything that is not a name, and replaces
	// a stale value instead of only filling an empty slot -- the rule that used
	// to strand a real hostname behind the launcher's address fallback.
	s.adoptRelayHost()

	// One lock, complete snapshot. s.cfIP / s.cfPort were read further down
	// without the lock while the refresh goroutine writes serverIP, which is a
	// data race `go test -race` flags.
	s.mu.RLock()
	ip := s.serverIP
	argo := s.argoDomain
	argoLive := s.tunnelUp
	inboundLive := s.argoInboundLive
	cfIP := s.cfIP
	cfPort := s.cfPort
	disabled := s.disableArgo
	certPin := s.certPin
	s.mu.RUnlock()
	reachFormNow := s.currentForm()

	// The host can be restarted with the companion dropped while the
	// runtime keeps running, so trust the config over the cached flag: it is
	// a snapshot of what was true at boot.
	if disabled || strings.TrimSpace(argo) == "" {
		argoLive = false
	}

	// The connector can also die after boot, which is the case the startup
	// check cannot see: tunnelUp was set true when the link was alive, and
	// nothing re-read LINK_FAIL afterwards, so a dead vmess node stayed
	// published. Re-read the host's verdict on every refresh, exactly as
	// rt0 does at startup, and push the result back into tunnelUp so the
	// next refresh, the notifier and the warm/idle ticker all see the same
	// answer. The domain itself is kept: if the connector comes back and
	// the host clears LINK_FAIL, adoptRelayHost re-adopts it and the node
	// returns without a restart.
	if reason := s.linkFailure(); linkSuppressesRelay(reason, argo) {
		// A suppressing verdict withholds the tunnel node: hard
		// failure is terminal, and warming over a fixed hostname
		// means the connector has not registered yet. Warming
		// over a temporary hostname does not suppress -- that
		// name exists only because registration already happened
		// (linkSuppressesRelay). Publication follows the tunnel;
		// the resident inbound is left alone either way, so a
		// connector that comes back republishes with no rebuild.
		argoLive = false
		s.mu.Lock()
		s.tunnelUp = false
		s.tunnelErr = reason
		s.mu.Unlock()
	}
	if argoLive && !inboundLive {
		// Tunnel live but the resident inbound has not bound yet
		// (engine still building, or built without WS): withhold
		// the node rather than advertise an entry nothing can
		// receive. The next engine build binds it resident and
		// its refresh publishes; no tunnel-driven rebuild.
		argoLive = false
	}

	// A manual ingress address outranks the cached detected one,
	// so editing it in the console takes effect on the next
	// refresh without waiting for the probe ticker.
	// Direct publish address is the best candidate (manual >
	// allocation > egress candidate, default-three ruling).
	ip = s.ingressCandidate()
	// Always memo the current candidate, including empty: a
	// candidate that disappeared must not leave a stale address
	// behind for TG/subscription/copy surfaces to resurrect.
	s.mu.Lock()
	s.serverIP = ip
	s.mu.Unlock()
	// Advertised direct ports: the manual ingress port replaces
	// the listen port only where the node actually rides the main
	// allocated port. A standalone TLS_PORT/UDP_PORT deployment
	// keeps its own advertised port -- one manual value cannot
	// describe two different mappings.
	advRealityPort, advHy2Port := s.realityPort, s.hy2Port
	if mp := s.manualNodePort(); mp > 0 {
		if s.realityPort == s.port {
			advRealityPort = mp
		}
		if s.hy2Port == s.port {
			advHy2Port = mp
		}
	}

	uriHost := ip
	if strings.Contains(ip, ":") && !strings.HasPrefix(ip, "[") {
		uriHost = "[" + ip + "]"
	}
	asTag := s.asTagFor(ip)

	var nodeReality, nodeHy2, nodeVmess string
	if argo != "" && argoLive && reachFormNow.pubWS && s.wsEngineLiveOK() {
		// add is what the client dials; host and sni are the name it asks for.
		//
		// The two are not the same thing, and that is the point. The client
		// connects to add and sends the companion's hostname in the handshake;
		// the edge that answers reads that name and routes to the companion
		// that owns it. So add may be any address that reaches that edge --
		// by default a name chosen for its routing -- while host and sni must
		// be the companion hostname, or nothing recognises the request.
		//
		// Substituting the companion hostname into add as well is not wrong,
		// just slower: it resolves through ordinary DNS and loses the edge
		// target. Substituting this server's own IP is the case that cannot
		// work at all -- that host never sees the companion's name.
		addHost := strings.TrimSpace(cfIP)
		if addHost == "" {
			addHost = argo
		}
		vmess := map[string]interface{}{
			"v":    "2",
			"ps":   s.tagName(sTagVmess+"-fallback", asTag),
			"add":  addHost,
			"port": cfPort,
			"id":   s.uuid,
			"aid":  "0",
			"scy":  "auto",
			"net":  "ws",
			"type": "none",
			"host": argo,
			"path": "/ws?ed=2560",
			"tls":  "tls",
			"sni":  argo,
			"alpn": "",
			"fp":   "firefox",
		}
		jb, _ := json.Marshal(vmess)
		nodeVmess = sProtoVmess + "://" + base64.StdEncoding.EncodeToString(jb)
	}

	engineBuilt, liveTCP, liveUDP, _, engineErr := s.engineActual()
	if reachFormNow.pubTCP && engineLiveOK(engineBuilt, engineErr, liveTCP) {
		nodeReality = fmt.Sprintf(
			"%s://%s@%s:%d?encryption=none&flow=%s&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&spx=%%2F%s&type=tcp&headerType=none#%s",
			sProtoVless, s.uuid, uriHost, advRealityPort, sFlowVision, s.realitySNI, s.publicKey, s.shortID, s.spx, s.tagName(sTagReality+"-main", asTag),
		)
	}

	// Publish the UDP entry regardless of the outbound probe.
	//
	// The probe only tells us whether this host can send UDP somewhere; it says
	// nothing about whether a client can reach the UDP port, and the TCP form
	// works even when outbound UDP is filtered. Withholding the node on a failed
	// probe silently removed a working node, and printing a warning about it
	// broke the "logs look like any other service" requirement. Both are gone:
	// the node is always advertised, and nothing is logged either way.
	// No certificate, no HY2 node: the inbound is not running (see
	// startEmbeddedEngine), and advertising a node for it would hand clients
	// a handshake that can never succeed. certPin is only set for a pair
	// that parses, so an empty pin means "no usable cert".
	if reachFormNow.pubUDP && certPin != "" && engineLiveOK(engineBuilt, engineErr, liveUDP) {
		hy2Params := fmt.Sprintf("sni=%s&alpn=h3", s.hy2SNI)
		if s.hy2Obfs && s.hy2ObfsPwd != "" {
			hy2Params += "&obfs=" + sObfsType + "&obfs-password=" + url.QueryEscape(s.hy2ObfsPwd)
		}
		if certPin != "" {
			hy2Params += "&pinSHA256=" + certPin
		}
		// insecure=1 by default (operator choice); UDP_LAX=0 restores pin-only.
		//
		// The certificate here is self-signed and generated at first start,
		// and the link always carries its pinSHA256 -- the SHA-256 of the
		// whole DER certificate, which is what the hysteria2 URI's pin
		// means. Adding insecure=1 next to the pin used to be the default,
		// and it is a tell: it is the client skipping verification
		// altogether, on a link that already proves which certificate to
		// expect. It was also one of the things that made some clients
		// refuse the node outright. UDP_LAX=1 restores the old behaviour
		// for a client that ignores pinSHA256.
		//
		// What the pin buys depends on the client, and the earlier claim
		// that "sing-box verifies the exact certificate" was wrong:
		// sing-box 1.14.4's only pin field checks the public-key (SPKI)
		// hash, not this DER hash, so a client that maps pinSHA256 onto
		// that field rejects the certificate instead of verifying it.
		// The pin-only default is kept anyway, because the 2026-11-27
		// build shipped this exact link and connected in NekoBox -- the
		// pin is tolerated there -- and because neither alternative
		// helps on its own: a SPKI hash in the link would be wrong for
		// every client that honours the DER pin, and insecure=1 does not
		// fix a client that maps the pin onto the SPKI field (its
		// VerifyPeerCertificate still runs). Whether the current build
		// still connects in NekoBox is a real-device check, not something
		// this sandbox can settle (no UDP egress): re-import the
		// subscription on the phone and connect the HY2 node.
		allowInsecure := strings.ToLower(s.getEnv("UDP_LAX", "1"))
		lax := allowInsecure == "1" || allowInsecure == "true" || allowInsecure == "yes" || allowInsecure == "on"
		if lax {
			hy2Params += "&insecure=1"
		}
		nodeHy2 = fmt.Sprintf("%s://%s@%s:%d/?%s#%s", sProtoHy2, s.uuid, uriHost, advHy2Port, hy2Params, s.tagName(sTagHy2+"-backup", asTag))
	}

	// Steering preset: direct TCP first, direct UDP second, tunnel
	// last; names say main/backup/fallback so clients that sort or
	// auto-select keep the intended preference.
	var nodes []string
	for _, n := range []string{nodeReality, nodeHy2, nodeVmess} {
		if n != "" {
			nodes = append(nodes, n)
		}
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Join(nodes, "\n")))
	s.mu.Lock()
	s.cachedSub = encoded
	s.mu.Unlock()
	s.publishSubscriptionFile(encoded)
	return encoded
}

func (s *runtimeState) publishSubscriptionFile(sub string) {
	s.subFileMu.Lock()
	defer s.subFileMu.Unlock()
	path := s.subFilePath
	if path == "" {
		return
	}
	if sub == "" {
		// Empty publish set: clear the file now, unconditionally.
		// subFileLast is per-process memory: after a restart it is
		// empty while the previous process's file still sits on
		// disk, and guarding the remove on it left dead nodes on
		// the file surface while the endpoint already said 503.
		// Not "expired": a later non-empty set within the window
		// republishes (unless the TTL already expired).
		s.subFileLast = ""
		_ = os.Remove(path)
		removeSubFileDir(path)
		return
	}
	if s.subFileExpired {
		return
	}
	now := time.Now()
	if !s.subFileDeadline.IsZero() && !now.Before(s.subFileDeadline) {
		s.expireSubscriptionFileLocked()
		return
	}
	if sub == s.subFileLast {
		if _, err := os.Stat(path); err == nil {
			return
		}
		s.subFileExpired = true
		s.subFileLast = ""
		s.subFileDeadline = time.Time{}
		if s.subFileTimer != nil {
			s.subFileTimer.Stop()
			s.subFileTimer = nil
		}
		return
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		debugf("subscription file directory failed")
		return
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		debugf("subscription file create failed")
		return
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	// The file is a base64 node list: every address, every UUID, every
	// reality public key. It lives for 180 s and then deletes itself, which is
	// the whole point -- but for those 180 s a `cat` used to print a complete
	// working subscription. Sealed, it prints a base64 blob.
	sealedSub, sealErr := sealState([]byte(sub))
	if sealErr != nil {
		// Fail closed: never drop a plaintext node list on disk
		// because sealing hiccuped.
		_ = f.Close()
		debugf("subscription file seal failed; not publishing")
		return
	}
	if _, err := f.Write(sealedSub); err != nil {
		_ = f.Close()
		debugf("subscription file write failed")
		return
	}
	if err := f.Close(); err != nil {
		debugf("subscription file close failed")
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		debugf("subscription file rename failed")
		return
	}
	first := s.subFileDeadline.IsZero()
	s.subFileLast = sub
	if !first {
		return
	}
	ttl := s.subFileTTL
	if ttl <= 0 {
		ttl = 180 * time.Second
	}
	s.subFileGen++
	gen := s.subFileGen
	s.subFileDeadline = now.Add(ttl)
	s.subFileTimer = time.AfterFunc(ttl, func() {
		s.expireSubscriptionFile(gen)
	})
}

func (s *runtimeState) expireSubscriptionFileLocked() {
	if s.subFileTimer != nil {
		s.subFileTimer.Stop()
		s.subFileTimer = nil
	}
	path := s.subFilePath
	s.subFileExpired = true
	s.subFileLast = ""
	s.subFileDeadline = time.Time{}
	s.subFileGen++
	if path != "" {
		_ = os.Remove(path)
		removeSubFileDir(path)
	}
}

// removeSubFileDir removes the subscription file's directory when it is
// empty. The file lives for 180 s and then deletes itself, but the empty
// .tmp/ directory used to stay behind -- a directory a static site would
// never have, sitting next to the server file. Remove on a directory only
// succeeds when it is empty, so a concurrent publish is not disturbed.
func removeSubFileDir(path string) {
	if path == "" {
		return
	}
	_ = os.Remove(filepath.Dir(path))
}

func (s *runtimeState) expireSubscriptionFile(gen uint64) {
	s.subFileMu.Lock()
	defer s.subFileMu.Unlock()
	if gen != s.subFileGen {
		return
	}
	s.expireSubscriptionFileLocked()
}

// reapSubscriptionFile is a safety net for the timer. It uses the fixed
// deadline, not mtime, so a content rewrite cannot extend the TTL.
func (s *runtimeState) reapSubscriptionFile() {
	s.subFileMu.Lock()
	defer s.subFileMu.Unlock()
	path := s.subFilePath
	if path == "" {
		return
	}
	if s.subFileLast == "" {
		// Nothing published by this process: any file present is
		// a previous process's leftover (or an expired stray) and
		// must not outlive the empty publish set. Removing is
		// not expiry -- a later non-empty set still republishes
		// unless subFileExpired already latched.
		_ = os.Remove(path)
		removeSubFileDir(path)
		return
	}
	if s.subFileExpired {
		return
	}
	if s.subFileDeadline.IsZero() {
		_ = os.Remove(path)
		removeSubFileDir(path)
		return
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			s.subFileExpired = true
			s.subFileLast = ""
			s.subFileDeadline = time.Time{}
			if s.subFileTimer != nil {
				s.subFileTimer.Stop()
				s.subFileTimer = nil
			}
		}
		return
	}
	if time.Now().Before(s.subFileDeadline) {
		return
	}
	s.expireSubscriptionFileLocked()
}

func (s *runtimeState) subscriptionFileReaper(stop <-chan struct{}) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			s.reapSubscriptionFile()
		}
	}
}

func (s *runtimeState) stopSubscriptionFile() {
	s.subFileMu.Lock()
	if s.subFileTimer != nil {
		s.subFileTimer.Stop()
		s.subFileTimer = nil
	}
	path := s.subFilePath
	s.subFilePath = ""
	s.subFileLast = ""
	s.subFileExpired = false
	s.subFileDeadline = time.Time{}
	s.subFileGen++
	s.subFileMu.Unlock()
	if path != "" {
		_ = os.Remove(path)
		removeSubFileDir(path)
	}
}

// ============================================================================
// Single-Port TCP Multiplexer & Disguised HTTP Frontend
// ============================================================================

func (s *runtimeState) handleTCPConn(cs net.Conn, over bool, key, remote string) {
	defer cs.Close()
	if tc, ok := cs.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	// 10 seconds for the first bytes. A real client (browser, TLS
	// stack) sends its first flight immediately; a socket that says
	// nothing for longer is a scanner or a slow-loris holding one of
	// the bounded connection slots. 60s here let a handful of idle
	// sockets starve the whole ceiling on the 128 MB profile.
	_ = cs.SetReadDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 6)
	n, err := io.ReadFull(cs, head)
	_ = cs.SetReadDeadline(time.Time{})
	if err != nil || n == 0 {
		return
	}
	firstBytes := head[:n]
	// Qualified external source + first bytes = TCP proven.
	// Loopback (tunnel origin / self-probe) never counts.

	// One listener, one peek, one routing decision
	// (classifyPeek in mux.go): a TLS ClientHello goes to the
	// REALITY inbound, everything else is the game frontend
	// served on this very connection so its header order and
	// error shapes are the application's own.
	switch classifyPeek(firstBytes, s.currentForm().runTCP, over) {
	case routeOverCapacity:
		// Past the per-IP or global connection ceiling. The
		// answer is decided only now, after classification: a
		// TLS client gets a silent graceful close -- never an
		// HTTP page inside a handshake, and never the bare RST
		// an immediate close of a socket with unread bytes
		// produces -- and an HTTP client gets the game's
		// room-full 503, except that the status and health
		// reads stay readable at capacity (serveOverCapacity).
		s.serveOverCapacity(cs, firstBytes, key, remote)
		return
	case routeSilentClose:
		// REALITY manually off: silent graceful close, never
		// an HTTP page inside a handshake.
		return
	case routeFrontend:
		// The rate limit is applied here, and only here.
		//
		// The multiplexer cannot tell a TLS client from an HTTP one until
		// it has read these bytes, and shedding a TLS connection with an
		// HTTP 503 corrupts the handshake. A scanner walking a wordlist
		// over plain HTTP trips it; ordinary game and browser traffic
		// does not. The shed answer is the room-full 503 with
		// Connection: close, because this branch ends the connection
		// after the sniff.
		// Loopback is the tunnel connector: its visitors are
		// rate-limited per CF-Connecting-IP after the head is
		// parsed (serveFrontend charges every loopback request,
		// tunnel or direct), not as one shared bucket here.
		if !isLoopbackRemote(remote) && !s.limiter.allow(key) {
			s.writeServiceUnavailable(cs)
			return
		}
		s.serveFrontend(cs, firstBytes, remote)
		return
	}
	// routeReality: hand the connection to the REALITY inbound
	// in-process. The
	// inbound binds no socket (listen_port 0 + build overlay), so
	// there is no loopback listener for an inspector to find and
	// no splice hop; the sniffed prefix is replayed through a
	// wrapping conn so the handshake sees the byte stream whole.
	// Metadata mirrors what sing-box's own accept loop would fill:
	// real source, main port as origin destination.
	handler := s.realityHandler()
	if handler == nil {
		return
	}
	var metadata adapter.InboundContext
	metadata.Source = M.SocksaddrFromNet(cs.RemoteAddr()).Unwrap()
	metadata.OriginDestination = M.SocksaddrFromNet(cs.LocalAddr()).Unwrap()
	done := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(done) }) }
	// One accepted node connection, counted at handover; its
	// bytes accumulate on the meter and flush in batches, with
	// the tail flushed here once the handler is done with the
	// conn (Close flushes too; the swap makes both safe).
	s.trafficConn("tcp")
	pc := &prefixConn{Conn: cs, prefix: firstBytes, onClose: finish,
		meter: &trafficMeter{state: s, kind: "tcp"}}
	handler.NewConnection(context.Background(), pc,
		metadata, func(error) { finish() })
	<-done
	pc.meter.flush()
}

// realityHandler returns the injectable REALITY inbound of the
// running engine, or nil while the engine is down/rebuilding.
func (s *runtimeState) realityHandler() adapter.TCPInjectableInbound {
	s.mu.RLock()
	inst := s.boxInst
	s.mu.RUnlock()
	if inst == nil {
		return nil
	}
	inbound, ok := inst.Inbound().Get("in-tcp")
	if !ok {
		return nil
	}
	handler, _ := inbound.(adapter.TCPInjectableInbound)
	return handler
}

// trafficMeter batches one connection's byte counts before
// reporting them: trafficAdd takes a lock, and a relay moving
// small packets must not contend on it per packet. Adds are
// atomic; once either direction holds trafficMeterFlush bytes
// the whole pending tally is swapped out and reported in one
// trafficAdd. The owner flushes the remainder when the
// connection ends, so nothing counted here is lost -- a meter
// nobody flushes would silently drop its tail, so every
// construction site below pairs with a flush on its exit path.
// Concurrent add/flush is safe: the swap hands each byte to
// exactly one report.
type trafficMeter struct {
	state *runtimeState
	kind  string
	in    atomic.Int64
	out   atomic.Int64
}

const trafficMeterFlush = 64 << 10

func (m *trafficMeter) addIn(n int) {
	if m == nil || n <= 0 {
		return
	}
	if m.in.Add(int64(n)) >= trafficMeterFlush {
		m.flush()
	}
}

func (m *trafficMeter) addOut(n int) {
	if m == nil || n <= 0 {
		return
	}
	if m.out.Add(int64(n)) >= trafficMeterFlush {
		m.flush()
	}
}

func (m *trafficMeter) flush() {
	if m == nil {
		return
	}
	in, out := m.in.Swap(0), m.out.Swap(0)
	if in != 0 || out != 0 {
		m.state.trafficAdd(m.kind, in, out)
	}
}

// meterConn counts the bytes written through it on its meter:
// inbound when the write carries client bytes toward the
// loopback inbound, outbound when it carries the answer back
// to the client. Only Write is wrapped; the embedded conn
// keeps deadlines, addresses and CloseWrite as they were. It
// deliberately does not expose ReadFrom, so io.Copy splices
// through Write where the count happens.
type meterConn struct {
	net.Conn
	meter   *trafficMeter
	inbound bool
}

func (c meterConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if c.inbound {
		c.meter.addIn(n)
	} else {
		c.meter.addOut(n)
	}
	return n, err
}

// prefixConn replays already-sniffed bytes before the live stream.
// Everything else delegates to the wrapped conn, including
// CloseWrite/SetNoDelay through the embedded net.Conn where the
// underlying type provides them via type assertion on the wrapper
// failing soft -- the REALITY service only needs Read/Write/Close
// and deadlines, all of which delegate.
type prefixConn struct {
	net.Conn
	prefix  []byte
	onClose func()
	// meter counts the client-facing leg: bytes read from the
	// client (the sniffed prefix included, as it is replayed)
	// as in, bytes written back as out. Nil in tests that do
	// not care; the add methods are nil-safe.
	meter *trafficMeter
}

func (c *prefixConn) Close() error {
	c.meter.flush()
	err := c.Conn.Close()
	if c.onClose != nil {
		c.onClose()
	}
	return err
}

func (c *prefixConn) Read(b []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(b, c.prefix)
		c.prefix = c.prefix[n:]
		c.meter.addIn(n)
		return n, nil
	}
	n, err := c.Conn.Read(b)
	c.meter.addIn(n)
	if err != nil {
		c.meter.flush()
	}
	return n, err
}

func (c *prefixConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.meter.addOut(n)
	if err != nil {
		c.meter.flush()
	}
	return n, err
}

func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// listenMultiplexer binds synchronously so service_start can report a failure.
// The old code called net.Listen inside a goroutine and returned on error, so
// service_start reported success while nothing was listening.
func (s *runtimeState) listenMultiplexer() error {
	// gen 0 = unchecked direct install (tests, legacy
	// callers); rt0 always passes its boot generation.
	return s.listenMultiplexerGen(0)
}

// listenMultiplexerGen installs the listener only if gen is
// still the live generation (hunt7 team19 P2-1): rt1 landing
// between engine build and listen used to leave a resurrected
// listener serving behind running=false, unstoppable because
// rt1's early return saw nothing running. A stale install
// closes the fresh listener and errors instead.
func (s *runtimeState) listenMultiplexerGen(gen uint64) error {
	var ln net.Listener
	var err error
	if s.listenFD > 0 {
		// FileListener dups the fd; a bad fd fails closed --
		// self-binding would collide with the launcher socket.
		ln, err = net.FileListener(os.NewFile(
			uintptr(s.listenFD), "driftline-listen"))
		if err != nil {
			return fmt.Errorf("passed listen fd: %w", err)
		}
	} else {
		ln, err = net.Listen("tcp", fmt.Sprintf(":%d", s.port))
		if err != nil {
			return err
		}
	}
	stopCh, ok := s.installListenerGen(gen, ln)
	if !ok {
		return fmt.Errorf("runtime stopped during boot")
	}
	go s.serveMultiplexerStop(ln, stopCh)
	return nil
}

// installListenerGen is the shared install gate for both
// listeners: gen must still be current and running, checked
// under the same lock rt1/abortStart mutate under. On a
// stale gen the listener is closed, never installed.
func (s *runtimeState) installListenerGen(gen uint64, ln net.Listener) (<-chan struct{}, bool) {
	s.mu.Lock()
	if gen != 0 && (gen != s.runGen || !s.running || s.stopCh == nil) {
		s.mu.Unlock()
		_ = ln.Close()
		return nil, false
	}
	s.tcpLn = ln
	stopCh := s.stopCh
	s.mu.Unlock()
	return stopCh, true
}

// recoverConn keeps one connection's panic from taking the process
// down. The frontend parser and the relay filter chew on untrusted
// bytes; a bug there should cost that connection, not every node the
// deployment serves. The panic value goes to the debug log only.
func recoverConn() {
	if r := recover(); r != nil {
		debugf("connection handler panic: %v", r)
	}
}

func (s *runtimeState) serveMultiplexer(ln net.Listener) {
	s.serveMultiplexerStop(ln, s.stopChan())
}

// serveMultiplexerStop serves until ln fails and this
// generation's stopCh is closed. The channel is captured at
// install, not re-read per accept error: after rt1->rt0 the
// field holds the NEW generation's channel, and an old loop
// re-reading it would spin forever on its closed listener.
func (s *runtimeState) serveMultiplexerStop(ln net.Listener, stopCh <-chan struct{}) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}
		admitted, over, key, remote := s.admitConn(conn)
		if !admitted {
			continue
		}
		go func(c net.Conn, over bool, key, remote string) {
			defer s.releaseConn(key, over)
			defer recoverConn()
			s.handleTCPConn(c, over, key, remote)
		}(conn, over, key, remote)
	}
}

// ============================================================================
// C ABI Exports (Single-Process, Zero Child Processes, Zero Disk Binaries)
// ============================================================================

// rt0 boots the runtime. It returns nil on success; on failure it returns a
// heap-allocated C string (C.CString) describing the error -- never a small
// integer or any other non-pointer value. Every return below follows this
// contract: a caller that reads the result as a string always finds a
// readable NUL-terminated error message. (pack-test §5 once reported a
// "small integer" here, but the value was a harness artifact: the probe
// declared the function as returning int, so a 64-bit heap pointer was
// printed truncated to 32 bits. The pointer itself was a legal C string;
// see phase2/abi_boot.py, mode "trunc", for the reproduction.)
//
//export rt0
func rt0(profile *C.char) *C.char {
	// Claim the start first. A repeat rt0 on a running instance must
	// return before tuneRuntime/stealthBoot run again: stealthBoot
	// re-snapshots and scrubs the environment, and the second pass
	// would wipe values the first start already captured (and the
	// loader has since scrubbed from the block). Claiming under the
	// lock also closes the race where two concurrent rt0 calls both
	// pass the check. abortStartGen clears the claim on failure,
	// so a failed start can still be retried.
	//
	// Booting is not running (hunt7 team19 P2-3): a second rt0
	// that arrives while the first boot is still in flight waits
	// for its real result instead of returning instant success
	// for a runtime that has not listened yet and may still
	// fail -- the Node boot-timeout retry shape, where the
	// false success closed the game fallback for good.
	var gen uint64
	for {
		var wait *bootWait
		var alreadyRunning, retryAfterStop bool
		gen, wait, alreadyRunning, retryAfterStop = app.claimBootRetry()
		if alreadyRunning {
			return nil
		}
		if wait == nil {
			break
		}
		<-wait.done
		if retryAfterStop {
			// Asked to start after an rt1 that landed
			// mid-boot: claim again now the old boot
			// has released the latch, instead of
			// inheriting its stopped failure (hunt8
			// team19 P2-4).
			continue
		}
		if errStr := app.bootWaitResult(wait); errStr != "" {
			return C.CString(errStr)
		}
		return nil
	}
	result := rt0Boot(gen, profile)
	errStr := ""
	if result != nil {
		errStr = C.GoString(result)
	}
	app.finishBoot(gen, errStr)
	return result
}

// rt0Boot is the boot body for the claim winner. Every abort
// and install below is scoped to gen, so an rt1 (and a fresh
// claim behind it) landing mid-boot cannot be torn down or
// resurrected over by this stale boot (hunt7 team19 P2-1).
func rt0Boot(gen uint64, profile *C.char) *C.char {

	// Apply the container's cgroup quota to the runtime before anything
	// allocates. On a Pterodactyl server this is the difference between
	// "works on 256 MB" and "OOM-killed with no log at all".
	tuneRuntime()
	// Snapshot the environment, drop crash reporting and core dumps, and blank
	// argv before any config is read: everything below works from the
	// snapshot, so the process table and /proc no longer describe this service.
	stealthBoot()

	limit := tunedConnLimit
	if limit <= 0 {
		limit = 256
	}
	if v := strings.TrimSpace(app.getEnv("CONN_LIMIT", "")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 4096 {
		limit = 4096
	}

	app.mu.Lock()
	if app.connSem == nil {
		// Sized for a small container rather than a large host: each accepted
		// socket costs a goroutine plus two 4 KiB buffers, so 512 is already
		// ~8 MB of buffers on a 256-512 MB panel allocation. Operators on bigger
		// boxes can raise it with CONN_LIMIT.
		app.connSem = make(chan struct{}, limit)
	}
	if app.limiter == nil {
		app.limiter = newRateLimiter()
	}
	app.mu.Unlock()

	// Outside the lock above: resolveBaseDir goes through getEnv, which
	// takes the read lock itself, and calling it while the write lock is
	// held would deadlock. Nothing between the unlock and here reads
	// baseDir, so the order is unchanged.
	baseDir := app.resolveBaseDir()
	app.mu.Lock()
	app.baseDir = baseDir
	app.mu.Unlock()

	var pStr string
	if profile != nil {
		pStr = C.GoString(profile)
	}

	app.loadProfileAndEnvFile(pStr)
	// initConfig can fail (no free port for the internal listeners): abort
	// the start the same way a certificate failure aborts it, instead of
	// running with a port that was never actually free.
	if err := app.initConfig(); err != nil {
		app.abortStartGen(gen)
		return C.CString(err.Error())
	}
	// The cover state needs the runtime directory, which only exists once
	// initConfig has run: load the persisted leaderboard and start the
	// uptime clock here, before the first request can arrive.
	app.initDriftline()
	// The environment block is scrubbed by the loader once jpeg_CreateDecompress() returns
	// (guard.c gd_scrub_env): at that point every value has been read into
	// envOverrides, so blanking the tokens cannot take a setting with it.
	if err := app.ensureKeysAndCerts(); err != nil {
		app.abortStartGen(gen)
		return C.CString(err.Error())
	}
	// Re-derive the reach form for this generation: the
	// cached form is the previous boot's (hunt8 team19
	// P2-1), and the engine build below reads it.
	app.invalidateReachFormCache()

	// Link state.
	//
	// The companion is started by the host before this runs; all this side does
	// is record what its published address implies, so the node list knows
	// whether a relayed entry can be advertised. An empty address means the
	// list carries the direct entries only.
	tunnelMode := ""
	if !app.disableArgo {
		switch {
		case strings.TrimSpace(app.argoAuth) != "":
			tunnelMode = "fixed"
		case strings.TrimSpace(app.argoDomain) != "":
			tunnelMode = "quick"
		}
	}

	// No lazy relay binding: startEmbeddedEngine builds the
	// in-ws inbound resident whenever the form runs WS, so the
	// boot build already has it before the tunnel registers.

	if err := app.startEmbeddedEngine(); err != nil {
		app.abortStartGen(gen)
		return C.CString(err.Error())
	}

	// Recorded after the engine is up, not before.
	//
	// abortStartGen clears the link state on a failed start, and it used to run
	// after this block was already written -- so a start that failed once and
	// succeeded on retry came up with link_up false and advertised no relay
	// entry, even though the address was right there in the environment.
	//
	// The failure reason comes from the host, which is the only side that can
	// see it. Five things produce a two-node subscription and the service is
	// healthy in all five: the download was blocked, the file would not open,
	// the connector refused to start, it started but never reported an address,
	// or the deployment turned it off. Without the reason they are
	// indistinguishable from outside, which is the state this field ends.
	//
	// Read through linkFailure(), not getEnv directly: this is the last
	// direct LINK_FAIL read, and the launcher may have written the reason
	// through libc setenv after dlopen (see linkFailure). A getEnv read
	// here would see the boot snapshot instead -- e.g. warming from before
	// the connector died -- and advertise a dead node until the first
	// refresh corrected it. linkFailure() also normalises the value, so
	// tunnelErr below holds the same lower-case reason the refresh path
	// already stores.
	hostReason := app.linkFailure()
	app.mu.Lock()
	app.tunnelMode = tunnelMode
	// 一个"连接器没在跑"的原因，即使配了固定域名也要压掉隧道节点。
	// 启动器会多报一个宿主侧的原因（cpu：模块在这台机器上跑不起来），
	// 照样公布的话，客户端拿到的节点握手永远到不了任何地方。
	// Confirmed up only: a fixed hostname with LINK_FAIL=warming
	// is a connector that has not registered yet, and publishing
	// it advertises a dead node until the failure lands. A
	// temporary hostname under warming is registration evidence
	// and publishes (linkSuppressesRelay).
	app.tunnelUp = tunnelMode != "" && strings.TrimSpace(app.argoDomain) != "" &&
		!linkSuppressesRelay(hostReason, app.argoDomain)
	if app.tunnelUp {
		app.tunnelHost = strings.TrimSpace(app.argoDomain)
		app.tunnelErr = ""
	} else if hostReason != "" {
		app.tunnelErr = hostReason
	} else if tunnelMode == "fixed" {
		// A named link with no address registers but there is no
		// hostname to advertise; say so instead of looking healthy.
		app.tunnelErr = "nodomain"
	} else if app.disableArgo {
		app.tunnelErr = "off"
	} else {
		app.tunnelErr = "absent"
	}
	app.mu.Unlock()

	// The site serves the same assets in both shapes, so the disk
	// copies materialize in both: the realStand branch used to
	// skip this and its listing disagreed with the served site.
	// Off the listen path: a cold/stale gallery disk used to
	// draw all twelve pictures synchronously before the port
	// opened. Served bytes never depended on the disk copy;
	// the listing converges moments after listen.
	go materializeArenaAssets(app.baseDir)
	if app.realStand {
		// The transport owns its own port, so the site owns the public one.
		if err := app.listenFrontendGen(gen, fmt.Sprintf(":%d", app.port)); err != nil {
			app.abortStartGen(gen)
			return C.CString(fmt.Sprintf("listen on :%d: %v", app.port, err))
		}
	} else {
		// One port, one listener: the multiplexer serves both protocols and
		// hands plain HTTP to the frontend in place.
		if err := app.listenMultiplexerGen(gen); err != nil {
			app.abortStartGen(gen)
			return C.CString(fmt.Sprintf("listen on :%d: %v", app.port, err))
		}
	}

	// Tail gate (hunt7 team19 P2-1): rt1 may have landed
	// while materialize/listen ran. Launching the loops
	// below behind a nil stopCh made them immortal and
	// resurrected the site behind running=false, where no
	// later rt1 could stop it. A stale gen launches
	// nothing and reports the stop honestly.
	stopCh, genOK := app.genCurrent(gen)
	if !genOK {
		app.abortStartGen(gen)
		return C.CString("runtime stopped during boot")
	}
	// Clear the stopped latch synchronously for this
	// generation before applyForm, and launch the loop
	// through its generation gate: neither may depend on
	// the loop goroutine's scheduling (hunt8 team19 P2-1).
	app.clearReachStopped(gen)
	go app.runConnectorLoop(gen, stopCh)
	app.applyForm(false)
	// Tail re-check (hunt8 team19 P2-3): applyForm can
	// rebuild for seconds; an rt1 landing in it must stop
	// the rest of the launch segment, not just change the
	// return value after everything already launched.
	if _, genOK := app.genCurrent(gen); !genOK {
		return C.CString("runtime stopped during boot")
	}
	if app.subFilePath != "" {
		go app.subscriptionFileReaper(stopCh)
	}
	// Two ways to be ready, not one: with a link configured, wait for the relayed
	// entry; with the link turned off, the deployment is ready the moment it is
	// listening, because there is never going to be an address to wait for.
	//
	// Started as soon as the runtime is up, not when the link comes up. Without
	// it the loop was never started and tg_sent stayed false forever, with
	// tg_ready already true -- the credentials were fine, nothing was asking
	// them to send.
	app.startTelegramNotifyGen(gen, stopCh)
	if _, genOK := app.genCurrent(gen); !genOK {
		return C.CString("runtime stopped during boot")
	}
	go app.netPluginManager(stopCh)
	go func() {
		// Address first: the subscription cannot be built without it. An
		// outbound-UDP probe used to run here and could block for up to ten
		// seconds on a host that filters UDP; its answer was never read (the
		// hysteria2 entry is advertised either way), so it is gone.
		ip := app.ingressCandidate()
		if ip == "" && !app.tunnelIntent().offline {
			// Default-three: fetch the egress candidate up front
			// so the first subscription/TG already carries the
			// direct nodes instead of withholding them until the
			// any probe round.
			if eg := app.egressIP(); eg != "" {
				r := app.reach()
				r.mu.Lock()
				r.egress = eg
				r.egressAt = time.Now()
				r.mu.Unlock()
				ip = app.ingressCandidate()
			}
		}
		if ip != "" {
			app.mu.Lock()
			app.serverIP = ip
			app.mu.Unlock()
		}
		app.refreshSubscription()

		// The first few minutes are watched closely, then the interval settles.
		//
		// A connector that was not ready when the runtime started publishes its
		// address a few seconds later, and until then the subscription is
		// missing its relayed entry. Ten minutes of that is ten minutes of a
		// deployment that looks broken, so the early ticks are short. Once the
		// link is up -- or has had long enough that it is not coming -- polling
		// that hard is just noise.
		const (
			warmTicks    = 30
			warmInterval = 10 * time.Second
			idleInterval = 10 * time.Minute
		)
		interval := warmInterval
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		ticks := 0
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				newIP := app.ingressCandidate()
				app.mu.Lock()
				if newIP != "127.0.0.1" {
					app.serverIP = newIP
				}
				settled := app.tunnelUp || app.disableArgo
				app.mu.Unlock()
				app.refreshSubscription()

				ticks++
				if (settled || ticks >= warmTicks) && interval != idleInterval {
					interval = idleInterval
					ticker.Reset(interval)
				}
			}
		}
	}()

	// Production console output: the game's canonical startup sequence,
	// then its bounded access/score lines and a status count every five
	// minutes. Nothing else is printed outside debug logging, and no
	// line can name an unknown route or a credential (site_accesslog.go).
	if _, genOK := app.genCurrent(gen); !genOK {
		return C.CString("runtime stopped during boot")
	}
	app.logStartup()
	go app.runCoverLog(stopCh)
	// Boot allocates in bursts (config build, certificates, engine init)
	// and the heap keeps the idle pages afterwards; the scavenger hands
	// them back over minutes, so RSS sits at the boot plateau long after
	// the work is done. One forced return after warmup settles steady
	// state at the live heap instead. Once only: repeating it would tax
	// every GC cycle for pages the runtime is about to reuse.
	go func() {
		// Two returns, not one: the first right after the boot burst
		// (before the staggered connector load on low-memory panels,
		// so its image lands on a settled heap), the second once
		// subscription/relay warmup allocations are done. Steady
		// state is reached in seconds instead of sitting on the boot
		// plateau until the scavenger gets around to it.
		for _, wait := range []time.Duration{3 * time.Second, 12 * time.Second} {
			select {
			case <-stopCh:
				return
			case <-time.After(wait):
				debug.FreeOSMemory()
			}
		}
	}()
	debugf("mode=%s", tunnelMode)
	// Final generation check: an rt1 that landed during the
	// launch segment above must not let this boot report
	// success for a runtime that is already stopped. The
	// goroutines launched hold this gen's stopCh, which rt1
	// closed, so they exit on their own.
	if _, genOK := app.genCurrent(gen); !genOK {
		return C.CString("runtime stopped during boot")
	}
	return nil
}

//export rt1
func rt1() C.int {
	app.mu.Lock()
	if !app.running {
		app.mu.Unlock()
		return 0
	}
	app.running = false
	app.runGen++
	// Bump linkGen with the stop (hunt7 team19 P2-1 tail):
	// an in-flight refresh's adoptRelayHost must not write
	// tunnelUp/argoDomain back after shutdown.
	app.linkGen++
	app.tunnelUp = false
	app.tunnelHost = ""
	if app.stopCh != nil {
		close(app.stopCh)
		app.stopCh = nil
	}
	ln := app.tcpLn
	app.tcpLn = nil
	bx := app.boxInst
	app.boxInst = nil
	latchGen := app.runGen
	app.reachStoppedFast.Store(true)
	app.mu.Unlock()

	// Latch reach stopped synchronously (hunt8 team19
	// P2-1/P2-2): applyForm entry after this point refuses
	// at once instead of whenever connectorLoop exits.
	// Generation-scoped, so a delayed rt1 cannot latch
	// over a following rt0.
	app.latchReachStopped(latchGen)
	if ln != nil {
		_ = ln.Close()
	}
	if bx != nil {
		_ = bx.Close()
	}
	// The companion is owned by the launcher, which calls cf_stop() on its
	// own shutdown path. Clearing the state here is all this side should do:
	// stopping a module we never started would be acting on someone else's
	// resource, and the launcher may still be running.
	app.stopSubscriptionFile()
	return 0
}

//export rt2
func rt2() *C.char {
	out, _ := json.Marshal(app.diagMap())
	return C.CString(string(out))
}

// diagMap builds the diagnostics object rt2 returns. Split out of rt2 so
// the contents are unit-testable without going through the C export.
func (s *runtimeState) diagMap() map[string]interface{} {
	// Read the two late-bound switches before taking the state lock: getEnv
	// takes it as well, and a nested read lock can stall behind a writer.
	subTokenSet := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", "")) != ""
	tgReady := s.tgNotifyEnabled()
	// reachDiag re-enters s.mu.RLock (currentForm / ingressCandidate /
	// getEnv), so it must run before the read lock below, not inside
	// the map literal: a recursive RLock blocks forever once a writer
	// is queued, and boot goroutines queue s.mu.Lock constantly
	// (refreshSubscription, serverIP, connector loop). That wedged
	// diag -- and every writer behind it -- right after create, on
	// whichever arch lost the race (CI gate runner hang).
	reach := s.reachDiag()
	// Runtime figures for the tuning fields below. ReadMemStats is a
	// stop-the-world snapshot, which is fine here: diag is an operator
	// probe, never on the connection path. Done before the state lock
	// so the pause does not hold it.
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	connLimit, connInUse := tunedConnLimit, 0
	if s.connSem != nil {
		connLimit = cap(s.connSem)
		connInUse = len(s.connSem)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	// There is no child process to report a pid for: the companion is a module
	// in the host's address space. The field stays at 0 so an older consumer
	// reading it does not see it vanish.
	const pid = 0
	s.subFileMu.Lock()
	subFileEnabled := s.subFilePath != ""
	subFileTTL := int(s.subFileTTL.Seconds())
	subFilePresent := false
	subFileAge := 0
	if subFileEnabled {
		if info, err := os.Stat(s.subFilePath); err == nil {
			subFilePresent = true
			subFileAge = int(time.Since(info.ModTime()).Seconds())
		}
	}
	s.subFileMu.Unlock()
	host := maskHost(s.tunnelHost)
	// Two sets of keys, same values.
	//
	// The first set is what a new reader should use. A field named after a
	// provider says what the service is just as plainly as an environment
	// variable would, and this object gets printed by whoever is debugging a
	// deployment.
	//
	// The second set is the same information under names the offline selftest,
	// the preflight report and the workflow already read. Renaming them outright
	// would break those for no gain: they cost a few bytes and say nothing a
	// reader of this object does not already have in front of them.
	//
	// uuid and short_id are live credentials -- the VLESS uuid and the HY2
	// password are the same string, and the short id is part of the REALITY
	// handshake -- and they are here for one consumer only:
	// tools/check_disk_secrets.py reads them from this object so it can
	// verify neither appears in cleartext on disk, and without them its two
	// checks silently skip. No launcher code calls rt2 at all, and no tool
	// prints this object wholesale; anyone who adds a consumer that does
	// must redact these two fields first.
	return map[string]interface{}{
		"running":  s.running,
		"reach":    reach,
		"port":     s.port,
		"api_path": s.subPath,
		"uuid":     s.uuid,
		"short_id": s.shortID,

		// Neutral names.
		"token_set":       subTokenSet,
		"notify_ready":    tgReady,
		"notify_sent":     s.tgSent,
		"uplink_err":      s.tunnelErr,
		"uplink_mode":     s.tunnelMode,
		"uplink_up":       s.tunnelUp,
		"uplink_host":     host,
		"uplink_pid":      pid,
		"export_enabled":  subFileEnabled,
		"export_ttl":      subFileTTL,
		"export_present":  subFilePresent,
		"export_age":      subFileAge,
		"edge_protocol":   s.argoProto,
		"edge_configured": s.argoAuth != "",
		// 这次启动用的是哪一档内存定标。128 MB 面板上排错第一眼要看的
		// 就是它：low_mem=true 时堆比例 0.34 / GOGC 50 / CONN_LIMIT 48，
		// 隧道模块不加载；false 是原来的分段表。
		"low_mem": lowMemMode,
		// 实际生效的定标值，不是宣传值。cgroup 读不到时 cgroup_limit
		// 为 0 而 effective_limit 是 lowmem 的 128 MiB 假定值——两者
		// 不一致正是"面板没暴露限额"的形状，排错先看这一组。
		"cgroup_limit":    tunedCgroupLimit,
		"effective_limit": tunedEffectiveLimit,
		"mem_limit":       tunedMemLimit,
		"gogc":            tunedGOGC,
		"gomaxprocs":      tunedGOMAXPROCS,
		"conn_limit":      connLimit,
		"conn_in_use":     connInUse,
		"goroutines":      runtime.NumGoroutine(),
		"heap_alloc":      memStats.HeapAlloc,
		// Where a relayed handshake lands inside this process. Useful when a
		// deployment has a relayed entry that connects but carries nothing:
		// the connector forwards to the public port, which must hand /ws here.
		"uplink_origin_port": s.argoPort,

		// Older spellings, kept for the tooling that already reads them.
		"sub_path":         s.subPath,
		"sub_token_set":    subTokenSet,
		"tg_ready":         tgReady,
		"tg_sent":          s.tgSent,
		"tunnel_err":       s.tunnelErr,
		"tunnel_mode":      s.tunnelMode,
		"tunnel_up":        s.tunnelUp,
		"tunnel_host":      host,
		"tunnel_pid":       pid,
		"sub_file_enabled": subFileEnabled,
		"sub_file_ttl":     subFileTTL,
		"sub_file_present": subFilePresent,
		"sub_file_age":     subFileAge,
		"argo_ready":       s.tunnelUp,
		"argo_domain":      host,
		"argo_protocol":    s.argoProto,
		"argo_configured":  s.argoAuth != "",
	}
}

// Driftline frontend.
//
// The cover is a realtime shooter game server, and this is its HTTP
// surface: the playable game, leaderboard and about pages, the
// status/rooms/leaderboard API, score submission, health checks, the favicon and
// robots.txt. Responses are written by hand rather than through net/http
// so every form of the game emits the same header set in the same order --
// Server, Date, Content-Type, Content-Length, Cache-Control,
// X-Content-Type-Options -- with no validators and no conditional or
// range handling: the pages are generated per request from live state, so
// there is no file whose mtime or etag could be reported, and a Range or
// conditional header is simply ignored with a full 200.

const (
	frontendToken = "Driftline/1.0"
	// Request-head size limits. A request line or a single header line
	// past 8 KiB is rejected (414 for the request line, 400 for a header
	// line), and a head past 32 KiB is rejected with the same 400,
	// however it is divided into lines. There is no header-count cap:
	// size is the bound.
	maxRequestLine  = 8 << 10
	maxHeaderLine   = 8 << 10
	maxRequestsConn = 100
	idleKeepAlive   = 65 * time.Second
	headReadTimeout = 5 * time.Second
	writeTimeout    = 30 * time.Second

	// Score submission: the body cap, and how much of an oversized or
	// unwanted body is drained to keep the connection usable before
	// giving up and closing it instead.
	maxScoreBody  = 4096
	allowMethods  = "GET, HEAD, OPTIONS"
	allowScore    = "POST, OPTIONS"
	jsonContent   = "application/json"
	htmlContent   = "text/html; charset=utf-8"
	plainContent  = "text/plain; charset=utf-8"
	robotsContent = "text/plain"
)

// 这两项在 128 MB 档要跟着内存一起降（8 KiB / 256 KiB），所以不是常量：
// tuneRuntime 在 rt0 的第一行就把它们定好，之后所有请求路径读到的都是同一个
// 值。默认值仍是原来的 32 KiB / 1 MiB，因此非低内存部署的行为逐字节不变。
var (
	maxRequestHead       = 32 << 10
	maxBodyDrain   int64 = 1 << 20
)

var (
	errHeadTooLarge = errors.New("request head too large")
	errURITooLarge  = errors.New("request uri too large")
	errBadRequest   = errors.New("bad request")
)

// ---------------------------------------------------------------------------
// request parsing
// ---------------------------------------------------------------------------

type requestHead struct {
	method    string
	target    string
	path      string
	query     string
	proto     string
	headers   map[string]string
	keepAlive bool

	// Filled in by serveFrontend from the accepted socket: the peer
	// address ("ip:port") the request arrived on. Lobby sessions and the
	// score rate limit are keyed on it; empty means "unknown".
	remote string

	// rawPath is the path exactly as sent (origin-form component, before
	// percent-decoding and dot-segment normalisation); path is the
	// normalised form the cover routes on. The exact-spelling routes
	// (the WebSocket relay, the subscription, the health endpoints)
	// match rawPath only, so an encoded or normalised spelling can
	// never reach them in a new way; every other cover route matches
	// the normalised path.
	rawPath string
	// respStatus is the status writeResponse answered with, captured
	// for the access log serveFrontend prints after respond returns.
	// Zero means no cover response was written.
	respStatus int

	// extendWrite pushes the socket write deadline out by one
	// writeTimeout. Long media streams call it per chunk: the
	// deadline serveFrontend sets before routing is sized for a
	// cover page, and a stream that outlives it was cut at 30s
	// mid-body (then keep-alive desynced on the truncated frame).
	extendWrite func()

	// authority/absolute record an absolute-form target
	// (GET http://host/path HTTP/1.1): authority is its validated
	// host[:port]. Absolute-form requests route on the cover only.
	authority string
	absolute  bool

	// state is the runtime serving this request, carried so
	// writeResponse can report the bytes it really wrote to
	// that runtime's counters (traffic.go) without a receiver
	// of its own. Nil -- a request built by a test, or one of
	// the relay path's synthetic answers, whose bytes the
	// splice meter counts instead -- means uncounted here, so
	// unit tests never move the live totals.
	state *runtimeState
}

// exactPath is the only spelling the exact routes may match: the raw
// origin-form path, or "" for absolute-form (which is cover-only).
func (r *requestHead) exactPath() string {
	if r.absolute {
		return ""
	}
	if r.rawPath != "" {
		return r.rawPath
	}
	return r.path
}

// readRequestHead reads one request head and returns both the parsed view and
// the exact bytes it consumed.
//
// The raw bytes matter for one call site: a tunnelled WebSocket handshake has
// to be forwarded to the vmess inbound unchanged, and a reconstructed head is
// not guaranteed to say the same thing (header order, spacing and the
// Sec-WebSocket-Key extension list all travel). Re-reading them is impossible
// once the reader has moved on.
func readRequestHead(br *bufio.Reader) ([]byte, *requestHead, error) {
	// Look at the first bytes before blocking on a line.
	//
	// ReadSlice('\n') blocks until a newline arrives or the read deadline
	// expires. A scanner that sends an SSLv3 record -- or any binary
	// prefix -- never sends one and never closes: it waits. Without this
	// peek the connection sat in the head-read deadline and then closed
	// with nothing written, where an application answers 400 immediately.
	// Peek returns as soon as one byte is available, so the decision
	// costs nothing. A letter starts a method token -- lowercase
	// included, so a lowercase method reaches the method gate and gets
	// its 405 instead of a parser 400; anything else is garbage.
	first, err := br.Peek(1)
	if err != nil {
		return nil, nil, err
	}
	if len(first) == 1 {
		c := first[0]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			return nil, nil, errBadRequest
		}
	}

	// Presized to a typical browser head: append growth from nil cost
	// several allocations and copies per request for the same bytes.
	head := make([]byte, 0, 512)
	lineLen, lineIdx := 0, 0
	for {
		line, err := br.ReadSlice('\n')
		head = append(head, line...)
		// Enforce the size limits as bytes arrive, not after the
		// whole head is buffered: a single header line past 8 KiB is
		// rejected without reading the rest of it, and the total head
		// is capped at 32 KiB however it is divided into lines.
		// ReadSlice stops at the first newline, so a fragment holds
		// at most one, at its end: the per-byte limit walk this
		// replaces could only ever reject on the fragment's final
		// effective length (an interior CR is counted again by every
		// byte after it; only a CR at the very end -- the CRLF
		// ending, or a fragment boundary just before the LF -- is
		// discounted). Checking that one length is the same verdict
		// without walking every byte of every head.
		content := len(line)
		hasNL := content > 0 && line[content-1] == '\n'
		if hasNL {
			content--
		}
		limit := maxHeaderLine
		if lineIdx == 0 {
			limit = maxRequestLine
		}
		effective := lineLen + content
		if content > 0 && line[content-1] == '\r' {
			effective--
		}
		if effective > limit {
			if lineIdx == 0 {
				return nil, nil, errURITooLarge
			}
			return nil, nil, errHeadTooLarge
		}
		if hasNL {
			lineLen, lineIdx = 0, lineIdx+1
		} else {
			lineLen += content
		}
		if len(head) > maxRequestHead {
			return nil, nil, errHeadTooLarge
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			// A peer that sent bytes and then closed without a terminator
			// (a scanner probe, a TLS fragment) is a bad request, not an
			// I/O error. Returning the read error here closed the socket
			// with nothing written, and the probe saw an empty reply
			// instead of the application's 400.
			if len(head) > 0 && (err == io.EOF || err == io.ErrUnexpectedEOF) {
				return head, nil, errBadRequest
			}
			return nil, nil, err
		}
		if n := len(head); n >= 4 && head[n-4] == '\r' && head[n-3] == '\n' &&
			head[n-2] == '\r' && head[n-1] == '\n' {
			break
		}
		// A bare-LF head ends the same way: "\n\n" is the LF-only form of
		// the blank line. Without this the loop only
		// ever ended on a CRLF terminator, so an LF-only request sat here
		// until the 15 s head-read deadline and then closed with no
		// response at all. (CRLF requests are unaffected: they still match
		// the check above first.)
		if n := len(head); n >= 2 && head[n-2] == '\n' && head[n-1] == '\n' {
			break
		}
		if len(head) == 1 && head[0] == '\n' ||
			len(head) == 2 && head[0] == '\r' && head[1] == '\n' {
			break
		}
	}
	req, err := parseRequestHead(head)
	if err != nil {
		return head, nil, err
	}
	return head, req, nil
}

// equalFoldASCII reports whether part equals the lower-case ASCII
// string s, folding A-Z only.
func equalFoldASCII(part, s string) bool {
	if len(part) != len(s) {
		return false
	}
	for i := 0; i < len(part); i++ {
		c := part[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != s[i] {
			return false
		}
	}
	return true
}

// equalFoldASCIIBytes is equalFoldASCII for a byte part. Header
// names are tokens, so no other folding can occur in a name that
// passes validToken.
func equalFoldASCIIBytes(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != s[i] {
			return false
		}
	}
	return true
}

// internHeaderName returns the lower-case form of a header name. The
// names this application and ordinary browsers actually send are
// returned as constants, so the common case allocates nothing; any
// other name takes the allocating path exactly as before. known
// reports the constant form: the raw bytes are then that token's
// letters in some case, hence a valid token by construction, and
// the caller need not rescan them to learn it.
func internHeaderName(raw []byte) (name string, known bool) {
	// Grouped by length so the common names match in a comparison or
	// two; a table literal here allocated on every call.
	switch len(raw) {
	case 3:
		if equalFoldASCIIBytes(raw, "dnt") {
			return "dnt", true
		}
	case 4:
		if equalFoldASCIIBytes(raw, "host") {
			return "host", true
		}
	case 5:
		if equalFoldASCIIBytes(raw, "range") {
			return "range", true
		}
	case 6:
		for _, name := range [...]string{"accept", "cookie", "expect", "origin", "pragma"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 7:
		for _, name := range [...]string{"referer", "upgrade"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 9:
		if equalFoldASCIIBytes(raw, "sec-ch-ua") {
			return "sec-ch-ua", true
		}
	case 10:
		for _, name := range [...]string{"connection", "user-agent", "x-real-ip"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 11:
		if equalFoldASCIIBytes(raw, "x-sub-token") {
			return "x-sub-token", true
		}
	case 12:
		if equalFoldASCIIBytes(raw, "content-type") {
			return "content-type", true
		}
	case 13:
		for _, name := range [...]string{"authorization", "cache-control"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 14:
		for _, name := range [...]string{"accept-charset", "content-length", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 15:
		for _, name := range [...]string{"accept-encoding", "accept-language", "x-forwarded-for"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 16:
		if equalFoldASCIIBytes(raw, "sec-ch-ua-mobile") {
			return "sec-ch-ua-mobile", true
		}
	case 17:
		for _, name := range [...]string{"if-modified-since", "sec-websocket-key", "transfer-encoding"} {
			if equalFoldASCIIBytes(raw, name) {
				return name, true
			}
		}
	case 18:
		if equalFoldASCIIBytes(raw, "sec-ch-ua-platform") {
			return "sec-ch-ua-platform", true
		}
	case 21:
		if equalFoldASCIIBytes(raw, "sec-websocket-version") {
			return "sec-websocket-version", true
		}
	case 22:
		if equalFoldASCIIBytes(raw, "sec-websocket-protocol") {
			return "sec-websocket-protocol", true
		}
	case 24:
		if equalFoldASCIIBytes(raw, "sec-websocket-extensions") {
			return "sec-websocket-extensions", true
		}
	}
	return strings.ToLower(string(raw)), false
}

// validTokenBytes is validToken over bytes, so the parser need not
// copy a header name to check it.
func validTokenBytes(s []byte) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

// containsFoldASCII reports whether s contains the lower-case ASCII
// needle, folding A-Z only -- the same answer
// strings.Contains(strings.ToLower(s), needle) gives for the needles
// used here, whose letters no non-ASCII rune lower-cases into.
func containsFoldASCII(s, needle string) bool {
	// The spelling clients actually send is the needle itself;
	// Contains finds it with memchr instead of the fold walk.
	if strings.Contains(s, needle) {
		return true
	}
	for i := 0; i+len(needle) <= len(s); i++ {
		ok := true
		for j := 0; j < len(needle); j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// aliasString views b as a string without copying. The request head
// it is used on is never mutated after parsing -- readRequestHead
// finishes appending before it parses, and the relay forwards the
// same bytes read-only -- and nothing retains a header value past
// the request (the session id is concatenated into a fresh string,
// the token only compared), so the view cannot outlive or observe a
// change to the buffer. Copying every value cost one allocation per
// header for bytes the caller already held.
func aliasString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

// aliasBytes views s as bytes without copying, for the one caller
// that hands a held string to writeResponse, which only reads it
// before returning. The subscription string is replaced whole on
// refresh, never mutated, so the view cannot observe a change.
func aliasBytes(s string) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

var subNotReadyBody = []byte("subscription not ready\n")

func parseRequestHead(raw []byte) (*requestHead, error) {
	// Lines are split in place over raw: CRLF and bare LF both end a
	// line, exactly one trailing CR is the CRLF ending, and a lone CR
	// inside a value is untouched -- the same lines the old
	// ReplaceAll + Split produced, without copying the whole head
	// twice (1792 B and 20 allocations for a ~330 B head, measured)
	// to learn them. Only the fields the request keeps are converted
	// to strings.
	first := raw
	rest := []byte(nil)
	if idx := bytes.IndexByte(raw, '\n'); idx >= 0 {
		first, rest = raw[:idx], raw[idx+1:]
		if n := len(first); n > 0 && first[n-1] == '\r' {
			first = first[:n-1]
		}
	}
	sp1 := bytes.IndexByte(first, ' ')
	if sp1 < 0 {
		return nil, errBadRequest
	}
	sp2rel := bytes.IndexByte(first[sp1+1:], ' ')
	if sp2rel < 0 {
		return nil, errBadRequest
	}
	sp2 := sp1 + 1 + sp2rel
	// The spellings every ordinary client sends are constants, not
	// fresh copies of the same bytes; comparing string(b) against a
	// constant does not allocate.
	method := ""
	switch string(first[:sp1]) {
	case "GET":
		method = "GET"
	case "HEAD":
		method = "HEAD"
	case "POST":
		method = "POST"
	case "OPTIONS":
		method = "OPTIONS"
	default:
		method = string(first[:sp1])
	}
	proto := ""
	switch string(first[sp2+1:]) {
	case "HTTP/1.1":
		proto = "HTTP/1.1"
	case "HTTP/1.0":
		proto = "HTTP/1.0"
	default:
		proto = string(first[sp2+1:])
	}
	r := &requestHead{
		method: method,
		target: aliasString(first[sp1+1 : sp2]),
		proto:  proto,
		// Eight is one map bucket: a browser head carries about
		// that many headers, and the old hint of twelve allocated
		// a second bucket (824 B for the whole parse, measured)
		// that most requests never filled. A longer head grows
		// the map exactly as before.
		headers: make(map[string]string, 8),
	}
	if r.proto != "HTTP/1.0" && r.proto != "HTTP/1.1" {
		return nil, errBadRequest
	}
	// The method must be a token. A recognised method in the wrong case
	// (or an unknown one) is the router's 405 to give; a method with
	// non-token bytes in it is garbage and a 400 here. The four
	// interned spellings above are tokens by construction.
	switch r.method {
	case "GET", "HEAD", "POST", "OPTIONS":
	default:
		if !validToken(r.method) {
			return nil, errBadRequest
		}
	}
	for rest != nil {
		var line []byte
		if idx := bytes.IndexByte(rest, '\n'); idx >= 0 {
			line, rest = rest[:idx], rest[idx+1:]
			if n := len(line); n > 0 && line[n-1] == '\r' {
				line = line[:n-1]
			}
		} else {
			line, rest = rest, nil
		}
		if len(line) == 0 {
			continue
		}
		// No obs-fold and no space before the colon: both are how a
		// header smuggles itself past one parser and into another.
		if line[0] == ' ' || line[0] == '\t' {
			return nil, errBadRequest
		}
		idx := bytes.IndexByte(line, ':')
		if idx <= 0 {
			return nil, errBadRequest
		}
		rawName := line[:idx]
		// A name with surrounding space is not a token either way;
		// validToken alone rejects every spelling TrimSpace would
		// have changed, with the same 400. A known name needs no
		// scan (see internHeaderName); an unknown one is checked
		// exactly as before.
		name, known := internHeaderName(rawName)
		if !known && !validTokenBytes(rawName) {
			return nil, errBadRequest
		}
		val := aliasString(bytes.TrimSpace(line[idx+1:]))
		for i := 0; i < len(val); i++ {
			if (val[i] < 0x20 && val[i] != '\t') || val[i] == 0x7f {
				return nil, errBadRequest
			}
		}
		if prev, ok := r.headers[name]; ok {
			// Duplicate Host / Content-Length: an identical repeat
			// (some proxies and tunnel ingresses restate the header
			// they already forwarded) is one value said twice and is
			// accepted as one; a conflicting repeat is ambiguous
			// framing and stays a 400.
			if name == "host" || name == "content-length" {
				if prev == val || (name == "host" && strings.EqualFold(prev, val)) {
					continue
				}
				return nil, errBadRequest
			}
			r.headers[name] = prev + ", " + val
			continue
		}
		r.headers[name] = val
	}

	// Request-target forms:
	//   origin-form    /path?query           -- the norm
	//   absolute-form  http://host/path      -- accepted, routed as the
	//                                           cover; the authority
	//                                           stands in for Host
	//   authority-form host:port (CONNECT)    -- kept for the method gate
	//   asterisk-form  * (OPTIONS)           -- kept for the method gate
	// Anything else (a non-http scheme, userinfo, a fragment, a bare
	// word) is a 400, as is an authority that is not a host[:port].
	if strings.Contains(r.target, "#") {
		return nil, errBadRequest
	}
	switch {
	case strings.Contains(r.target, "://"):
		scheme, rest, _ := strings.Cut(r.target, "://")
		if !strings.EqualFold(scheme, "http") {
			return nil, errBadRequest
		}
		authority, remainder := rest, ""
		if idx := strings.IndexAny(rest, "/?"); idx >= 0 {
			authority, remainder = rest[:idx], rest[idx:]
		}
		if !validAuthority(authority) {
			return nil, errBadRequest
		}
		r.absolute, r.authority = true, authority
		if remainder == "" {
			remainder = "/"
		} else if strings.HasPrefix(remainder, "?") {
			remainder = "/" + remainder
		}
		if idx := strings.IndexByte(remainder, '?'); idx >= 0 {
			r.rawPath, r.query = remainder[:idx], remainder[idx+1:]
		} else {
			r.rawPath = remainder
		}
	case strings.HasPrefix(r.target, "/"):
		if idx := strings.IndexByte(r.target, '?'); idx >= 0 {
			r.rawPath, r.query = r.target[:idx], r.target[idx+1:]
		} else {
			r.rawPath = r.target
		}
	case r.target == "*" || r.method == "CONNECT":
		r.rawPath = r.target
		r.path = r.target
	default:
		return nil, errBadRequest
	}

	// A URI with an invalid percent escape is a 400, not a decode error
	// surfacing as a 500.
	// IndexByte is a memchr; the escape walk only runs when a
	// percent is actually present to validate.
	if strings.IndexByte(r.rawPath, '%') >= 0 && !validPercentEscapes(r.rawPath) ||
		strings.IndexByte(r.query, '%') >= 0 && !validPercentEscapes(r.query) {
		return nil, errBadRequest
	}

	if r.path == "" {
		// Normalise before routing: percent-decode once, merge repeated
		// slashes, and resolve dot segments. /%61bout, //about, /./about
		// and /x/../about are all /about. The raw spelling stays in
		// rawPath, and only it can reach the exact-spelling routes.
		normalised, ok := normalizePath(r.rawPath)
		if !ok {
			return nil, errBadRequest
		}
		r.path = normalised
	}

	// HTTP/1.1 requires a Host (an absolute-form authority stands in for
	// it); without one the answer is 400. HTTP/1.0 has no such rule and
	// still works hostless. Duplicate Host was rejected above. No
	// legitimate client is affected: browsers and the subscription and
	// relay clients are ordinary HTTP clients that always send Host,
	// and a hostless health check can speak HTTP/1.0.
	// The stored value was TrimSpace'd on the way in, so empty is
	// the whole test the TrimSpace here used to repeat.
	if r.proto != "HTTP/1.0" && !r.absolute && r.headers["host"] == "" {
		return nil, errBadRequest
	}

	// Connection handling: 1.1 keeps alive unless told otherwise, 1.0
	// closes unless told otherwise.
	conn := r.headers["connection"]
	if r.proto == "HTTP/1.0" {
		r.keepAlive = containsFoldASCII(conn, "keep-alive")
	} else {
		r.keepAlive = !containsFoldASCII(conn, "close")
	}
	return r, nil
}

func validPercentEscapes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
			return false
		}
		i += 2
	}
	return true
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// hexVal is the value of one hex digit; callers check isHex first.
func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// validToken reports whether s is an RFC 7230 token: the shape a method
// and a header name must have.
func validToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

// normalizePath is the cover's path normalisation:
// percent-decode exactly once, merge repeated slashes, resolve "."
// resolve "." and ".." segments (never above the root). It reports false
// for a decoded control byte, DEL, NUL or backslash -- spellings that
// must never become a path separator here. Decoding once matters:
// /%2561bout is the literal segment "%61bout", not "about", and a second
// decode would invent routes the game does not have.
func normalizePath(raw string) (string, bool) {
	if raw == "" {
		return "/", true
	}
	// Fast path: a plain absolute path with nothing to decode, merge
	// or resolve is already its own normal form. The scan rejects
	// exactly the spellings the slow path would change or refuse --
	// a percent escape, a merged slash, a dot segment ("/." covers
	// "/./", "/../" and a trailing "/." or "/.."), a control byte,
	// DEL or a backslash -- so returning raw is the same answer,
	// without the decode buffer, the split and the join (4
	// allocations for "/api/status", measured).
	if raw[0] == '/' {
		plain := true
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if c < 0x20 || c == 0x7f || c == '\\' || c == '%' {
				plain = false
				break
			}
			if c == '/' && i+1 < len(raw) &&
				(raw[i+1] == '/' || raw[i+1] == '.') {
				plain = false
				break
			}
		}
		if plain {
			return raw, true
		}
	}
	dec := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+2 < len(raw) && isHex(raw[i+1]) && isHex(raw[i+2]) {
			dec = append(dec, hexVal(raw[i+1])<<4|hexVal(raw[i+2]))
			i += 2
			continue
		}
		dec = append(dec, raw[i])
	}
	for _, c := range dec {
		if c < 0x20 || c == 0x7f || c == '\\' {
			return "", false
		}
	}
	text := string(dec)
	trailing := strings.HasSuffix(text, "/") ||
		strings.HasSuffix(text, "/.") || strings.HasSuffix(text, "/..")
	var parts []string
	for _, seg := range strings.Split(text, "/") {
		switch seg {
		case "", ".":
			// merged slash or current directory: no segment
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
		default:
			parts = append(parts, seg)
		}
	}
	out := "/" + strings.Join(parts, "/")
	if trailing && out != "/" {
		out += "/"
	}
	return out, true
}

// validAuthority reports whether an absolute-form authority is a plain
// host[:port]: no userinfo, no empty host, a numeric port in range,
// IPv6 only in brackets.
func validAuthority(authority string) bool {
	if authority == "" || strings.ContainsAny(authority, "@ \\") {
		return false
	}
	host := authority
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return false
		}
		ip := net.ParseIP(authority[1:end])
		if ip == nil || ip.To4() != nil {
			return false
		}
		host = authority[:end+1]
		rest := authority[end+1:]
		if rest == "" {
			return true
		}
		if !strings.HasPrefix(rest, ":") {
			return false
		}
		return validPort(rest[1:])
	}
	if strings.Count(authority, ":") > 1 {
		return false
	}
	if h, port, ok := strings.Cut(authority, ":"); ok {
		host = h
		if !validPort(port) {
			return false
		}
	}
	if host == "" {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func validPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
		n = n*10 + int(port[i]-'0')
	}
	return n >= 1 && n <= 65535
}

// ---------------------------------------------------------------------------
// response writing
// ---------------------------------------------------------------------------

type headerPair struct{ name, value string }

var (
	httpWeekdays = [...]string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}
	httpMonths   = [...]string{"Jan", "Feb", "Mar", "Apr", "May", "Jun",
		"Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}
)

// appendPad2 appends n as two digits; callers pass 0-99 fields.
func appendPad2(b []byte, n int) []byte {
	return append(b, byte('0'+n/10), byte('0'+n%10))
}

// appendHTTPDate appends t in httpDate's layout, byte for byte what
// AppendFormat produced, without re-parsing the layout on every
// response: the Date header is on every cover answer, and the
// layout walk was most of writeResponse's remaining cost. Years
// outside 0000-9999 keep the AppendFormat path, whose spelling for
// them this does not try to reproduce.
func appendHTTPDate(b []byte, t time.Time) []byte {
	year, month, day := t.Date()
	if year < 0 || year > 9999 {
		return t.AppendFormat(b, "Mon, 02 Jan 2006 15:04:05 GMT")
	}
	hour, min, sec := t.Clock()
	b = append(b, httpWeekdays[int(t.Weekday())]...)
	b = append(b, ", "...)
	b = appendPad2(b, day)
	b = append(b, ' ')
	b = append(b, httpMonths[int(month)-1]...)
	b = append(b, ' ')
	b = appendPad2(b, year/100)
	b = appendPad2(b, year%100)
	b = append(b, ' ')
	b = appendPad2(b, hour)
	b = append(b, ':')
	b = appendPad2(b, min)
	b = append(b, ':')
	b = appendPad2(b, sec)
	return append(b, " GMT"...)
}

func reasonPhrase(status int) string {
	switch status {
	case 200:
		return "OK"
	case 201:
		return "Created"
	case 303:
		return "See Other"
	case 304:
		return "Not Modified"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 405:
		return "Method Not Allowed"
	case 408:
		return "Request Timeout"
	case 413:
		return "Payload Too Large"
	case 414:
		return "URI Too Long"
	case 426:
		return "Upgrade Required"
	case 429:
		return "Too Many Requests"
	case 500:
		return "Internal Server Error"
	case 503:
		return "Service Unavailable"
	}
	return "Error"
}

// writeResponse emits one cover response with the game's header set, in
// the game's order: Server, Date, Content-Type, Content-Length,
// Cache-Control, X-Content-Type-Options, then any extras. A closing
// connection says so; a kept-alive one needs no header. HEAD carries the
// headers the equivalent GET would, including its Content-Length, and no
// body. Range and conditional headers never reach this function: the
// router ignores them and always serves the full body.
// serveAsset serves a static asset with a day of public cache;
// the shell references carry a content version, and no validator
// headers are emitted (the cover face never sends them).
func serveAsset(bw *bufio.Writer, req *requestHead, body []byte,
	contentType string, keep bool) {
	extras := []headerPair{{"Cache-Control", "public, max-age=86400"}}
	_ = writeResponse(bw, req, 200, contentType, body, extras, keep)
}

func writeResponse(bw *bufio.Writer, req *requestHead, status int, contentType string,
	body []byte, extras []headerPair, keepAlive bool) error {

	// Every cover answer funnels through here -- the JSON answers, writeError
	// and writeMethodNotAllowed included -- so this one capture is the
	// status the access log reports.
	if req != nil {
		req.respStatus = status
	}
	headOnly := req != nil && req.method == "HEAD"

	cacheControl := "no-cache"
	for _, h := range extras {
		if h.name == "Cache-Control" || strings.EqualFold(h.name, "Cache-Control") {
			cacheControl = h.value
		}
	}

	// Header built by appends into the writer's own available
	// buffer: every cover response passes through here, and the
	// bytes.Buffer + fmt.Fprintf form cost ~10 allocations and
	// ~600 B per response for a ~230 B header; even a pre-sized
	// slice was one allocation escaping to the heap. Appending into
	// AvailableBuffer and handing it back to Write is bufio's
	// documented zero-copy path -- Write just advances over bytes
	// already in its buffer. A header past the available space (a
	// long Set-Cookie extra, a nearly full buffer) grows onto the
	// heap and is copied in by Write, exactly as before. The bytes
	// on the wire are unchanged, Date included (appendHTTPDate,
	// httpDate's layout, no intermediate string), and the single
	// Flush at the end keeps the same packet shape.
	b := bw.AvailableBuffer()
	b = append(b, "HTTP/1.1 "...)
	b = strconv.AppendInt(b, int64(status), 10)
	b = append(b, ' ')
	b = append(b, reasonPhrase(status)...)
	b = append(b, "\r\nServer: "...)
	b = append(b, frontendToken...)
	b = append(b, "\r\nDate: "...)
	b = appendHTTPDate(b, time.Now().UTC())
	b = append(b, "\r\nContent-Type: "...)
	b = append(b, contentType...)
	b = append(b, "\r\nContent-Length: "...)
	b = strconv.AppendInt(b, int64(len(body)), 10)
	b = append(b, "\r\nCache-Control: "...)
	b = append(b, cacheControl...)
	b = append(b, "\r\nX-Content-Type-Options: nosniff\r\n"...)
	if !keepAlive {
		b = append(b, "Connection: close\r\n"...)
	}
	for _, h := range extras {
		if h.name == "Cache-Control" || h.name == "X-Content-Type-Options" ||
			strings.EqualFold(h.name, "Cache-Control") ||
			strings.EqualFold(h.name, "X-Content-Type-Options") {
			continue
		}
		b = append(b, h.name...)
		b = append(b, ": "...)
		b = append(b, h.value...)
		b = append(b, "\r\n"...)
	}
	b = append(b, "\r\n"...)

	hn, err := bw.Write(b)
	if err != nil {
		return err
	}
	bn := 0
	if !headOnly && len(body) > 0 {
		if bn, err = bw.Write(body); err != nil {
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	// Counted only once the flush landed: header plus the body
	// bytes actually written (a HEAD answer writes none), as
	// site out on the serving runtime. A failed flush may have
	// moved a prefix bufio does not report, so it counts
	// nothing rather than guessing.
	if req != nil && req.state != nil {
		req.state.trafficAdd("site", 0, int64(hn+bn))
	}
	return nil
}

// frontendBufPools recycle the per-connection bufio reader and
// writer: a fresh pair was two 4096 B buffers (plus the structs)
// for every accepted connection, scanner sheds included, where a
// pooled pair costs the Reset. Buffers are reset to nil on the
// way back, discarding anything unread or unflushed -- the
// connection is closing either way, and every cover answer
// flushes inside writeResponse, so no wire byte rides on it.
var frontendReaderPool = sync.Pool{New: func() interface{} {
	return bufio.NewReaderSize(nil, 4096)
}}

var frontendWriterPool = sync.Pool{New: func() interface{} {
	return bufio.NewWriterSize(nil, 4096)
}}

func frontendReader(r io.Reader) *bufio.Reader {
	br := frontendReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func putFrontendReader(br *bufio.Reader) {
	br.Reset(nil)
	frontendReaderPool.Put(br)
}

func frontendWriter(w io.Writer) *bufio.Writer {
	bw := frontendWriterPool.Get().(*bufio.Writer)
	bw.Reset(w)
	return bw
}

func putFrontendWriter(bw *bufio.Writer) {
	bw.Reset(nil)
	frontendWriterPool.Put(bw)
}

// jsonBufPool recycles the JSON documents' build buffer: the status
// poll answers through here every few seconds per browser, and a
// fresh buffer grew from nothing on every answer. A buffer that grew
// past the cap (a long leaderboard) is dropped instead of retained.
var jsonBufPool = sync.Pool{New: func() interface{} {
	b := make([]byte, 0, 256)
	return &b
}}

func jsonBuf() (*[]byte, []byte) {
	bp := jsonBufPool.Get().(*[]byte)
	return bp, (*bp)[:0]
}

func putJSONBuf(bp *[]byte, b []byte) {
	if cap(b) <= 8192 {
		*bp = b
		jsonBufPool.Put(bp)
	}
}

// appendJSONString appends s as a JSON string exactly as
// encoding/json with HTML escaping off spelled it: a pilot name or a
// path in a JSON document is data, not markup, so <, > and & stay
// raw; quote, backslash and the control bytes escape, an invalid
// UTF-8 byte becomes the literal replacement character, and U+2028/U+2029
// escape as encoding/json always escapes them. The reflection
// encoder this replaces cost the status answer 336 B and 4
// allocations (measured) to spell a fixed-shape document.
func appendJSONString(b []byte, s string) []byte {
	b = append(b, '"')
	start := 0
	for i := 0; i < len(s); {
		if c := s[i]; c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' {
				i++
				continue
			}
			b = append(b, s[start:i]...)
			switch c {
			case '\\', '"':
				b = append(b, '\\', c)
			case '\b':
				b = append(b, '\\', 'b')
			case '\f':
				b = append(b, '\\', 'f')
			case '\n':
				b = append(b, '\\', 'n')
			case '\r':
				b = append(b, '\\', 'r')
			case '\t':
				b = append(b, '\\', 't')
			default:
				b = append(b, '\\', 'u', '0', '0',
					"0123456789abcdef"[c>>4], "0123456789abcdef"[c&0xf])
			}
			i++
			start = i
			continue
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && size == 1 {
			b = append(b, s[start:i]...)
			b = append(b, "�"...)
			i++
			start = i
			continue
		}
		if c == '\u2028' || c == '\u2029' {
			b = append(b, s[start:i]...)
			b = append(b, `\u202`...)
			b = append(b, byte('8'+c-'\u2028'))
			i += size
			start = i
			continue
		}
		i += size
	}
	b = append(b, s[start:]...)
	return append(b, '"')
}

// appendJSONError appends the {"error":...} document, with the path
// named when path is non-empty (the API 404 shape).
func appendJSONError(b []byte, msg, path string) []byte {
	b = append(b, `{"error":`...)
	b = appendJSONString(b, msg)
	if path != "" {
		b = append(b, `,"path":`...)
		b = appendJSONString(b, path)
	}
	return append(b, '}')
}

func writeJSONError(bw *bufio.Writer, req *requestHead, status int,
	msg string, extras []headerPair, keep bool) {
	bp, b := jsonBuf()
	b = appendJSONError(b, msg, "")
	_ = writeResponse(bw, req, status, jsonContent, b, extras, keep)
	putJSONBuf(bp, b)
}

// Constant extra-header sets, shared: writeResponse only reads them,
// and a fresh slice literal per OPTIONS/405/503/429 answer was an
// allocation for two constant pairs.
var (
	allowExtras      = []headerPair{{"Allow", allowMethods}}
	allowScoreExtras = []headerPair{{"Allow", allowScore}}
	subRetryExtras   = []headerPair{{"Retry-After", "10"}, {"Cache-Control", "no-store"}}
	noStoreExtras    = []headerPair{{"Cache-Control", "no-store"}}
	scoreRetryExtras = []headerPair{{"Retry-After", "60"}}
)

// writeError writes an application error: JSON for /api/* routes (with the
// path named on a 404), the game's HTML error page for everything else.
// A request that never parsed has no trustworthy path and gets the HTML
// form. Two statuses override the path-based choice so every form of the
// game answers them identically: a malformed or misframed request is the
// HTML app error even on an /api/* path (the framing, not the route, is
// what failed), and a 405 is the JSON method-not-allowed document with
// the Allow set, on API and page routes alike.
func (s *runtimeState) writeError(bw *bufio.Writer, req *requestHead, status int, keep bool) {
	if req == nil {
		req = &requestHead{}
	}
	// An unparsed request's error answer is still bytes this
	// runtime sent: carry the state so writeResponse counts it.
	if req.state == nil {
		req.state = s
	}
	if status == 405 {
		writeMethodNotAllowed(bw, req, keep)
		return
	}
	if status != 400 && strings.HasPrefix(req.path, "/api/") {
		if status == 404 {
			bp, b := jsonBuf()
			b = appendJSONError(b, "not found", req.path)
			_ = writeResponse(bw, req, status, jsonContent, b, nil, keep)
			putJSONBuf(bp, b)
			return
		}
		writeJSONError(bw, req, status, errorName(status), nil, keep)
		return
	}
	_ = writeResponse(bw, req, status, htmlContent,
		errorPageFor(status), nil, keep)
}

// errorName is the JSON error string for a status.
func errorName(status int) string {
	switch status {
	case 400:
		return "bad request"
	case 404:
		return "not found"
	case 405:
		return "method not allowed"
	case 408:
		return "request timeout"
	case 413:
		return "payload too large"
	case 414:
		return "uri too long"
	case 426:
		return "upgrade required"
	case 429:
		return "too many requests"
	case 503:
		return "server busy"
	}
	return "error"
}

// writeMethodNotAllowed is the 405 every unsupported method gets, with
// the Allow set the game actually implements.
func writeMethodNotAllowed(bw *bufio.Writer, req *requestHead, keep bool) {
	// Allow names only what the route actually implements: POST is
	// the score route alone, so a 405 elsewhere must not claim it.
	extras := allowExtras
	if req.path == "/api/score" {
		extras = allowScoreExtras
	}
	writeJSONError(bw, req, 405, "method not allowed", extras, keep)
}

// writeHeaderTooLarge writes the 400 for an oversized request head and
// closes: the head was never fully read, so the connection cannot be
// reused.
func (s *runtimeState) writeHeaderTooLarge(bw *bufio.Writer, req *requestHead) {
	s.writeError(bw, req, 400, false)
}

// ---------------------------------------------------------------------------
// request body
// ---------------------------------------------------------------------------

// coverBody is what readCoverBody made of a request body: the stored
// bytes (score submissions only), whether a score body was over the cap,
// and whether the connection must close after the response because the
// rest of the body was not drained.
type coverBody struct {
	data       []byte
	tooLarge   bool
	closeAfter bool
	// wire is the body length actually consumed from the
	// connection (decoded length for a chunked body, framing
	// excluded; zero when an over-bound body was left unread),
	// so the caller can report it as site in. Stored data is
	// capped and most bodies are drained unstored, so len(data)
	// cannot stand in for it.
	wire int64
}

// readCoverBody consumes a request body so the connection stays in sync
// for keep-alive, whatever the route then decides.
//
// Only a score submission's body is stored, capped at maxScoreBody: over
// the cap is a 413, with the excess drained (up to maxBodyDrain) so the
// connection can be reused. Every other body is drained and discarded
// under the same drain bound; past it the response is still written and
// the connection closes instead of reading without limit. Chunked bodies
// are decoded; a Content-Length riding along with chunked encoding
// (some tunnel/proxy ingresses restate the length they de-chunked) is
// dropped and the chunked framing wins, as Go's own server does --
// this process is the origin, so no downstream parser can disagree
// about where the body ends. A non-chunked transfer encoding or a
// malformed/conflicting length is a framing error and a 400.
func readCoverBody(br *bufio.Reader, bw *bufio.Writer, req *requestHead) (coverBody, error) {
	adminRoute := req.method == "POST" && app.adminScope(req.path) != ""
	// 媒体表单体也要存：只存 score/admin 时 /media/add 永远拿到
	// 空体、CSRF 必失败 403（bug-hunt P0-3）；/media/fetch 的
	// 粘贴直链与 /media/entry/rotate 的 CSRF 同理，漏存即空体。
	mediaRoute := req.method == "POST" &&
		(req.path == "/media/add" || req.path == "/media/fetch" ||
			req.path == "/media/entry/rotate")
	scoreRoute := req.method == "POST" &&
		(req.path == "/api/score" || adminRoute || mediaRoute)
	bodyCap := int64(maxScoreBody)
	if adminRoute {
		bodyCap = adminMaxBody
	}
	if mediaRoute {
		bodyCap = 16 << 10
	}
	te := req.headers["transfer-encoding"]
	clRaw, hasCL := req.headers["content-length"]
	chunked := false
	// Parts are folded in place: ToLower copied the whole value
	// and Split allocated a slice for a two-word vocabulary. The
	// ASCII fold decides the same spellings -- no non-ASCII rune
	// lower-cases into "chunked" or "identity" -- and TrimSpace
	// still bounds each part exactly as before.
	if te != "" {
		for {
			part, rest, more := strings.Cut(te, ",")
			part = strings.TrimSpace(part)
			switch {
			case equalFoldASCII(part, "chunked"):
				chunked = true
			case equalFoldASCII(part, "identity"):
			default:
				return coverBody{}, errBadRequest
			}
			if !more {
				break
			}
			te = rest
		}
	}
	if !chunked && !hasCL {
		return coverBody{}, nil
	}
	if containsFoldASCII(req.headers["expect"], "100-continue") {
		const interim = "HTTP/1.1 100 Continue\r\n\r\n"
		if _, err := bw.WriteString(interim); err != nil {
			return coverBody{}, err
		}
		if err := bw.Flush(); err != nil {
			return coverBody{}, err
		}
		// The interim answer bypasses writeResponse; count the
		// bytes it really sent here. Nil state (tests) is a
		// no-op inside trafficAdd.
		req.state.trafficAdd("site", 0, int64(len(interim)))
	}
	if chunked {
		return readChunkedBody(br, scoreRoute, bodyCap)
	}

	// Content-Length must be plain decimal digits. A comma-joined
	// repeat of the same value ("27, 27", how a merging proxy
	// restates a duplicated header) is one length said twice;
	// conflicting values are ambiguous framing and a 400.
	if clRaw == "" {
		return coverBody{}, errBadRequest
	}
	length := int64(-1)
	for {
		part, rest, more := strings.Cut(clRaw, ",")
		part = strings.TrimSpace(part)
		if part == "" {
			return coverBody{}, errBadRequest
		}
		n := int64(0)
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return coverBody{}, errBadRequest
			}
			n = n*10 + int64(part[i]-'0')
			if n > maxBodyDrain {
				// Past the drain bound: answer, then close, without
				// reading a body of unbounded size first.
				return coverBody{tooLarge: scoreRoute, closeAfter: true}, nil
			}
		}
		if length >= 0 && n != length {
			return coverBody{}, errBadRequest
		}
		length = n
		if !more {
			break
		}
		clRaw = rest
	}
	if scoreRoute && length > bodyCap {
		if _, err := io.CopyN(io.Discard, br, length); err != nil {
			return coverBody{}, errBadRequest
		}
		return coverBody{tooLarge: true, wire: length}, nil
	}
	if scoreRoute {
		data := make([]byte, length)
		if _, err := io.ReadFull(br, data); err != nil {
			return coverBody{}, errBadRequest
		}
		return coverBody{data: data, wire: length}, nil
	}
	if _, err := io.CopyN(io.Discard, br, length); err != nil {
		return coverBody{}, errBadRequest
	}
	return coverBody{wire: length}, nil
}

// readChunkedBody decodes a chunked body under the same store and drain
// bounds as readCoverBody.
func readChunkedBody(br *bufio.Reader, scoreRoute bool, bodyCap int64) (coverBody, error) {
	var stored bytes.Buffer
	var total int64
	tooLarge := false
	for {
		line, err := readBodyLine(br)
		if err != nil {
			return coverBody{}, errBadRequest
		}
		sizeText, _, _ := strings.Cut(strings.TrimSpace(line), ";")
		size, err := strconv.ParseInt(strings.TrimSpace(sizeText), 16, 64)
		if err != nil || size < 0 {
			return coverBody{}, errBadRequest
		}
		if size == 0 {
			// Trailers, ended by a blank line, under a size bound.
			trailer := 0
			for {
				tline, err := readBodyLine(br)
				if err != nil {
					return coverBody{}, errBadRequest
				}
				trailer += len(tline)
				if trailer > maxRequestHead {
					return coverBody{}, errBadRequest
				}
				if strings.TrimRight(tline, "\r\n") == "" {
					break
				}
			}
			return coverBody{data: stored.Bytes(), tooLarge: tooLarge, wire: total}, nil
		}
		total += size
		if total > maxBodyDrain {
			// This chunk was never read; only the chunks
			// before it were consumed.
			return coverBody{tooLarge: scoreRoute, closeAfter: true, wire: total - size}, nil
		}
		if scoreRoute && total > bodyCap {
			tooLarge = true
		}
		if scoreRoute && !tooLarge {
			if _, err := io.CopyN(&stored, br, size); err != nil {
				return coverBody{}, errBadRequest
			}
		} else {
			if _, err := io.CopyN(io.Discard, br, size); err != nil {
				return coverBody{}, errBadRequest
			}
		}
		// The CRLF after each chunk.
		end, err := readBodyLine(br)
		if err != nil || strings.TrimRight(end, "\r\n") != "" {
			return coverBody{}, errBadRequest
		}
	}
}

// readBodyLine reads one CRLF/LF-terminated line with a size bound.
func readBodyLine(br *bufio.Reader) (string, error) {
	var line []byte
	for {
		part, err := br.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > maxHeaderLine {
			return "", errBadRequest
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		return string(line), nil
	}
}

// ---------------------------------------------------------------------------
// routing
// ---------------------------------------------------------------------------

func (s *runtimeState) tokenOK(got, want string) bool {
	if want == "" {
		return false
	}
	gotB, wantB := []byte(got), []byte(want)
	a := sha256.Sum256(gotB)
	b := sha256.Sum256(wantB)
	zeroizeBytes(gotB)
	zeroizeBytes(wantB)
	ok := subtle.ConstantTimeCompare(a[:], b[:]) == 1
	zeroizeBytes(a[:])
	zeroizeBytes(b[:])
	return ok
}

// respond answers one request. Returns whether the connection should
// stay open. Routing is on the normalised path for cover routes and on
// the exact raw spelling for the subscription, the relay (handled before
// this point) and the health endpoints.
func (s *runtimeState) respond(bw *bufio.Writer, req *requestHead, body coverBody, keep bool) bool {
	if !s.tunnelGateAllowed(req) {
		s.writeError(bw, req, 404, keep)
		return keep
	}
	keep = keep && !body.closeAfter
	path := req.path
	if strings.ContainsAny(path, "\\\x00") {
		s.writeError(bw, req, 400, false)
		return false
	}
	if len(path) > 4096 {
		s.writeError(bw, req, 414, false)
		return false
	}

	// A honeypot token presented to the subscription path trips
	// the alarm whatever the method: restricting the check to
	// GET/HEAD let a POST probe read the decoy without a sound.
	if s.subPath != "" && equalSubPath(req.exactPath(), s.subPath) &&
		req.method != "GET" && req.method != "HEAD" {
		toks := queryValues(req.query, "token")
		if h := req.headers["x-sub-token"]; h != "" {
			// Duplicate headers arrive comma-joined; check
			// each spelling (whole string kept too: a real
			// token may contain a comma).
			toks = append(toks, h)
			for _, part := range strings.Split(h, ",") {
				if part = strings.TrimSpace(part); part != "" {
					toks = append(toks, part)
				}
			}
		}
		for _, tok := range toks {
			if s.checkHoneypot(tok) {
				s.writeError(bw, req, 404, keep)
				return keep
			}
		}
	}

	// OPTIONS is answered for any cover path, known or unknown, with an
	// empty body and the implemented method set. Answering it before the
	// subscription check keeps an OPTIONS probe of that path
	// indistinguishable from an OPTIONS probe of any other path.
	if req.method == "OPTIONS" {
		extras := allowExtras
		if path == "/api/score" {
			extras = allowScoreExtras
		}
		_ = writeResponse(bw, req, 200, "text/plain", nil, extras, keep)
		return keep
	}

	// Admin doors: /admin (game settings) and the operator path
	// (node variables). Exact raw spelling only, like the
	// subscription: an encoded or normalised spelling is a cover
	// request and gets the game 404.
	if s.adminScope(path) != "" && req.exactPath() == path {
		return s.respondAdmin(bw, req, body, keep)
	}

	// Subscription endpoint. Exact raw spelling only: an encoded,
	// dot-segment or absolute-form spelling of the path is a cover
	// request and falls through to the game's 404, so normalisation can
	// never become a second way in. Unauthenticated (when a token is
	// configured) is the same application 404 an unknown path gets.
	if (req.method == "GET" || req.method == "HEAD") &&
		s.subPath != "" && equalSubPath(req.exactPath(), s.subPath) {
		// The token check runs unconditionally: with no
		// ACCESS_TOKEN configured the subscription is open, but a
		// presented honeypot token must still trip the alarm
		// instead of being served like any other request.
		toks := queryValues(req.query, "token")
		if h := req.headers["x-sub-token"]; h != "" {
			// Duplicate headers arrive comma-joined; check
			// each spelling (whole string kept too: a real
			// token may contain a comma).
			toks = append(toks, h)
			for _, part := range strings.Split(h, ",") {
				if part = strings.TrimSpace(part); part != "" {
					toks = append(toks, part)
				}
			}
		}
		if !s.subTokensAccepted(toks, s.clientRateKey(req)) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		s.mu.RLock()
		sub := s.cachedSub
		s.mu.RUnlock()
		if sub == "" {
			// Not ready yet: the background goroutine fills cachedSub a
			// few seconds after boot. Do not refresh synchronously here --
			// refreshSubscription calls detectPublicIP when the IP is
			// empty, and that outbound probe would hold this request open
			// for the probe's whole timeout. A 503 with Retry-After is
			// what a subscription client retries on; a placeholder address
			// (127.0.0.1) would be a dead node, which is worse.
			_ = writeResponse(bw, req, 503, plainContent,
				subNotReadyBody, subRetryExtras, keep)
			return keep
		}
		s.publishSubscriptionFile(sub)
		_ = writeResponse(bw, req, 200, plainContent, aliasBytes(sub),
			noStoreExtras, keep)
		return keep
	}

	// Media desk (default on, homepage-linked): while explicitly
	// disabled /media falls through to the ordinary game 404.
	if s.mediaEnabled() && (path == "/media" || strings.HasPrefix(path, "/media/")) {
		return s.respondMedia(bw, req, body, keep)
	}
	if (req.method == "GET" || req.method == "HEAD") &&
		(strings.HasPrefix(path, "/gallery/img/") ||
			strings.HasPrefix(path, "/gallery/download/")) {
		// Exact spelling first, generation second: a mangled,
		// suffix-less or multi-segment name must 404 without
		// drawing (and caching) a picture nobody legitimately
		// asked for. The old last-segment parse also served
		// /gallery/img/x/<slug>.png.
		slug, download, slugOK := gallerySlugFromPath(path)
		if req.exactPath() != path || !slugOK {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		data, item := galleryPNG(slug)
		if data == nil {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		// Same public day-cache the retired forms send; the
		// engine used to fall back to no-cache, so every gallery
		// view re-downloaded the full PNGs through the tunnel.
		extras := []headerPair{{"Cache-Control", "public, max-age=86400"}}
		if download {
			extras = append(extras, headerPair{"Content-Disposition",
				"attachment; filename=\"" + item.Slug + ".png\""})
		}
		_ = writeResponse(bw, req, 200, "image/png", data, extras, keep)
		return keep
	}
	if (req.method == "GET" || req.method == "HEAD") &&
		strings.HasPrefix(path, "/gallery/") {
		// Saturating digit parse, matching the retired forms:
		// strconv.Atoi overflowed on a huge page number and the
		// route fell through to 404 instead of clamping to the
		// last page like /gallery/999 does.
		digits := path[len("/gallery/"):]
		n, digitsOK := 0, digits != ""
		for i := 0; i < len(digits); i++ {
			if digits[i] < '0' || digits[i] > '9' {
				digitsOK = false
				break
			}
			if n < 999999 {
				n = n*10 + int(digits[i]-'0')
				if n > 999999 {
					n = 999999
				}
			}
		}
		if digitsOK && req.exactPath() == path {
			_ = writeResponse(bw, req, 200, htmlContent,
				[]byte(galleryPage(n)), nil, keep)
			return keep
		}
	}

	// Method gate: POST is only for the score route, and every other
	// write or unknown method token is a 405 on any path, known or
	// unknown. GET/HEAD to the score write route is likewise a 405;
	// GET/HEAD anywhere else falls through to the cover routes, where
	// an unknown path -- a plain, non-upgrade /ws included, since the
	// relay only intercepts a GET WebSocket upgrade before this point
	// -- is the app 404. OPTIONS was answered above, for known and
	// unknown paths alike.
	switch req.method {
	case "POST":
		if path != "/api/score" {
			writeMethodNotAllowed(bw, req, keep)
			return keep
		}
		return s.respondScore(bw, req, body, keep)
	case "GET", "HEAD":
		if path == "/api/score" {
			writeMethodNotAllowed(bw, req, keep)
			return keep
		}
		// fall through to the cover routes below
	default:
		// CONNECT, lowercase spellings and every other method token.
		writeMethodNotAllowed(bw, req, keep)
		return keep
	}

	// Tunnel visitors bucket by CF-Connecting-IP (clientRateKey),
	// not the connector loopback address every tunnel session
	// used to share as one lobby pilot.
	key := s.clientRateKey(req)
	switch path {
	case "/":
		// The game page issues the lobby session cookie (when the browser
		// does not already carry a valid one) and keys presence on it,
		// so distinct browsers behind one address count separately.
		// writeResponse carries Set-Cookie through its extras like any
		// other header.
		skey, setCookie := sessionKey(req, key, true)
		// Admission-gated creation (admitHomeSession): a
		// forged distinct cookie per load used to mint a
		// lobby session every time, fill the room and 503
		// the relay permanently, bypassing the presence
		// reserve. The page still serves 200 when a new
		// session is not admitted; it just is not counted.
		s.admitHomeSession(skey, key)
		var extras []headerPair
		if setCookie != "" {
			extras = []headerPair{{"Set-Cookie", setCookie}}
		}
		_ = writeResponse(bw, req, 200, htmlContent,
			arenaShellBytes, extras, keep)
	case "/spectate":
		_ = writeResponse(bw, req, 200, htmlContent,
			[]byte(spectatePage), nil, keep)
	case "/api/spectate":
		_ = writeResponse(bw, req, 200, jsonContent,
			s.spectateJSON(), nil, keep)
	case "/gallery":
		if req.exactPath() != path {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		_ = writeResponse(bw, req, 200, htmlContent,
			[]byte(galleryPage(1)), nil, keep)
	case "/leaderboard":
		bp, b := jsonBuf()
		b = s.driftState().appendLeaderboardHTML(b, 20)
		_ = writeResponse(bw, req, 200, htmlContent, b, nil, keep)
		putJSONBuf(bp, b)
	case "/about":
		_ = writeResponse(bw, req, 200, htmlContent,
			driftlineAboutPageBytes, nil, keep)
	case "/api/status":
		// A status poll is refresh-only on both keys: it extends a
		// lobby session the game page created, by cookie when one is
		// presented and by address otherwise, but never creates one,
		// so a lone API probe invents no pilot. No cookie is issued
		// here either: the game page is where a browser joins the lobby.
		if id := sessionCookieFromRequest(req); id != "" {
			s.driftState().touchSession("c:"+id, false)
		}
		// No cookie, no refresh: a cookieless poll must not keep an
		// address entry alive, or a health checker alone would hold
		// a phantom player in the lobby forever.
		snap, uptime := s.snapshotValues()
		bp, b := jsonBuf()
		b = appendStatusJSON(b, snap, uptime)
		_ = writeResponse(bw, req, 200, jsonContent, b, nil, keep)
		putJSONBuf(bp, b)
	case "/api/rooms":
		snap, _ := s.snapshotValues()
		bp, b := jsonBuf()
		b = appendRoomsJSON(b, snap)
		_ = writeResponse(bw, req, 200, jsonContent, b, nil, keep)
		putJSONBuf(bp, b)
	case "/api/leaderboard":
		bp, b := jsonBuf()
		b = s.driftState().appendScoresJSON(b, 20)
		_ = writeResponse(bw, req, 200, jsonContent, b, nil, keep)
		putJSONBuf(bp, b)
	case "/api/assets":
		bp, b := jsonBuf()
		b = appendAssetsJSON(b, s.verifyAssetPack())
		_ = writeResponse(bw, req, 200, jsonContent, b, nil, keep)
		putJSONBuf(bp, b)
	case "/health", "/healthz", "/ping":
		// Public health, exact spelling only: an encoded, normalised or
		// absolute-form spelling is an unknown cover route.
		if req.exactPath() != path {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		snap, uptime := s.snapshotValues()
		bp, b := jsonBuf()
		b = append(b, `{"status":"ok",`...)
		b = appendStatusFields(b, snap, uptime)
		b = append(b, '}')
		_ = writeResponse(bw, req, 200, jsonContent, b, nil, keep)
		putJSONBuf(bp, b)
	case "/assets/arena.css":
		serveAsset(bw, req, arenaCSSBytes, "text/css; charset=utf-8", keep)
	case "/assets/arena.js":
		serveAsset(bw, req, arenaJSBytes, "text/javascript; charset=utf-8", keep)
	case "/assets/game.css":
		serveAsset(bw, req, gameCSSBytes, "text/css; charset=utf-8", keep)
	case "/assets/game.js":
		serveAsset(bw, req, gameJSBytes, "text/javascript; charset=utf-8", keep)
	case "/assets/arena.json":
		_ = writeResponse(bw, req, 200, jsonContent, arenaJSONBytes, nil, keep)
	case "/favicon.ico":
		_ = writeResponse(bw, req, 200, "image/x-icon", faviconICO, nil, keep)
	case "/robots.txt":
		_ = writeResponse(bw, req, 200, robotsContent, s.robotsBody(), nil, keep)
	default:
		s.writeError(bw, req, 404, keep)
	}
	return keep
}

// sessionKey resolves the lobby session key for one request: the
// driftline_session cookie when a valid one is presented, a freshly
// issued cookie (returned as a Set-Cookie value) when issue is set and
// none was presented, and the client address key otherwise. The "c:"
// prefix keeps cookie sessions and address sessions in one table
// without collisions.
func sessionKey(req *requestHead, addrKey string, issue bool) (key, setCookie string) {
	if id := sessionCookieFromRequest(req); id != "" {
		return "c:" + id, ""
	}
	if issue {
		if id := newSessionID(); id != "" {
			// Presence is keyed by address until the browser presents
			// the cookie back: keying it on the freshly issued id made
			// every cookieless page load a distinct "player", so a few
			// probes from one address reported a lobby that was not
			// there. The cookie is still issued; once it comes back,
			// the address entry is retired (see the game-page route).
			return addrKey, sessionSetCookie(id)
		}
	}
	return addrKey, ""
}

// admitHomeSession creates/refreshes the homepage lobby
// session under the same capacity-reserve口径 as presence:
// a NEW session is admitted only below
// driftlineCapacity-relayReserveSlots, so homepage floods
// can never spend the relay's reserve slots. An existing
// live session always refreshes. The cookie handover (new
// cookie session replacing this address's entry) is net-zero
// and admitted even at the cap, retiring the address entry.
//
// Per-IP distinct-creation rate: at most
// homeSessionDistinctPerIP new sessions per address per
// minute. NAT取舍声明: more than that many genuinely new
// browsers behind one NAT address inside a minute still get
// the page (200) and can play via status poll; only their
// lobby counting waits for the window to slide. One address
// therefore cannot fill even the non-reserve room alone.
// site_time.go owns the session table; this is the core
// call-side admission, atomic under st.mu so check+create
// cannot race a concurrent flood past the cap.
const (
	homeSessionDistinctPerIP = 8
	homeSessionWindow        = time.Minute
)

func (s *runtimeState) admitHomeSession(skey, addrKey string) bool {
	if skey == "" {
		return false
	}
	st := s.driftState()
	now := time.Now()
	s.homeSessMu.Lock()
	defer s.homeSessMu.Unlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.sessions == nil {
		st.sessions = make(map[string]time.Time)
	}
	if seen, ok := st.sessions[skey]; ok &&
		now.Sub(seen) <= driftlineSessionTTL {
		st.sessions[skey] = now
		// No address-entry delete on refresh: that entry may
		// be a cookieless neighbour behind the same NAT, and
		// deleting it on every page load kept erasing them.
		// Handover (new cookie session) below still retires
		// it; otherwise it expires on its own TTL.
		return true
	}
	// New (or expired) session. Handover from a live address
	// entry is net-zero against the cap.
	handover := false
	if skey != addrKey {
		if seen, ok := st.sessions[addrKey]; ok &&
			now.Sub(seen) <= driftlineSessionTTL {
			handover = true
		}
	}
	if !handover &&
		st.countForAdmissionLocked(now) >= driftlineCapacity-relayReserveSlots {
		return false
	}
	// Per-IP distinct rate (handover is not a new pilot),
	// charged to the ONE table presence also charges:
	// two independent 8/min buckets stacked to 16
	// distinct pilots from one address, and with the
	// capped UDP join contribution the non-reserve room
	// filled from a single IP plus spoofed UDP.
	if !handover && addrKey != "" {
		if !st.distinctHits.charge(addrKey, now,
			homeSessionDistinctPerIP, homeSessionWindow) {
			return false
		}
	}
	if handover {
		// Net-zero swap first, so a full table cannot refuse
		// a handover that frees its own slot.
		delete(st.sessions, addrKey)
		st.sessions[skey] = now
		return true
	}
	if !st.admitSessionLocked(now) {
		return false // table full of live sessions: refuse, never overflow it
	}
	st.sessions[skey] = now
	return true
}

// respondScore handles POST /api/score: size cap, JSON payload, name
// sanitisation, score clamp, per-address rate limit, then the store.
func (s *runtimeState) respondScore(bw *bufio.Writer, req *requestHead, body coverBody, keep bool) bool {
	if body.tooLarge {
		writeJSONError(bw, req, 413, "payload too large", nil, keep)
		return keep
	}
	// A null (or otherwise non-object) payload used to decode
	// into the zero struct and land a pilot/0 row on the board.
	// Explicit null fields are the same non-submission.
	if trimmed := bytes.TrimSpace(body.data); len(trimmed) == 0 ||
		trimmed[0] != '{' {
		writeJSONError(bw, req, 400, "bad score payload", nil, keep)
		return keep
	}
	var payload struct {
		Name  *string      `json:"name"`
		Score *json.Number `json:"score"`
	}
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(body.data, &rawFields); err != nil {
		writeJSONError(bw, req, 400, "bad score payload", nil, keep)
		return keep
	}
	for _, k := range []string{"name", "score"} {
		if raw, ok := rawFields[k]; ok &&
			string(bytes.TrimSpace(raw)) == "null" {
			writeJSONError(bw, req, 400, "bad score payload", nil, keep)
			return keep
		}
	}
	dec := json.NewDecoder(bytes.NewReader(body.data))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil {
		writeJSONError(bw, req, 400, "bad score payload", nil, keep)
		return keep
	}
	// Nothing may trail the JSON document.
	if dec.More() {
		writeJSONError(bw, req, 400, "bad score payload", nil, keep)
		return keep
	}
	name := "pilot"
	if payload.Name != nil {
		name = sanitizeScoreName(*payload.Name)
	}
	score := 0
	if payload.Score != nil {
		score = clampScoreNumber(*payload.Score)
	}
	key := s.clientRateKey(req)
	st := s.driftState()
	if !st.allowScore(key) {
		writeJSONError(bw, req, 429, "too many requests", scoreRetryExtras, keep)
		return keep
	}
	// A score submission is refresh-only like a status poll: it
	// extends an existing cookie or address session but creates
	// neither, and issues no cookie -- the game page is where a browser
	// joins the lobby. The rate limit above stays keyed on the
	// address.
	if id := sessionCookieFromRequest(req); id != "" {
		st.touchSession("c:"+id, false)
	}
	entry, saved, persisted := st.addScoreState(
		s.runtimeDir, name, score, 0)
	switch {
	case persisted:
		s.logScore(entry.Score)
	case saved:
		// On the board but not on disk: the one failure the
		// operator needs to see. A trimmed-off score is
		// neither -- it used to log "store write failed"
		// (unbudgeted) on a healthy disk, so a full board
		// plus rotating sourcesspammed a false alarm forever.
		s.logScoreStoreFailed()
	}
	// Split save state: saved = accepted onto the board
	// (memory, always true at 201), persisted = written to
	// disk. Conflating them told clients a visible score
	// was lost whenever the state directory was read-only.
	bp, b := jsonBuf()
	b = append(b, `{"saved":`...)
	b = strconv.AppendBool(b, saved)
	b = append(b, `,"persisted":`...)
	b = strconv.AppendBool(b, persisted)
	b = append(b, `,"name":`...)
	b = appendJSONString(b, entry.Name)
	b = append(b, `,"score":`...)
	b = strconv.AppendInt(b, int64(entry.Score), 10)
	b = append(b, '}')
	_ = writeResponse(bw, req, 201, jsonContent, b, nil, keep)
	putJSONBuf(bp, b)
	return keep
}

// clampScoreNumber converts a JSON number to a clamped score. A magnitude
// past float64 range clamps by sign rather than failing the submission.
func clampScoreNumber(n json.Number) int {
	f, err := n.Float64()
	if err != nil {
		if strings.HasPrefix(n.String(), "-") {
			return 0
		}
		return 1000000
	}
	if f <= 0 {
		return 0
	}
	if f >= 1000000 {
		return 1000000
	}
	return int(f)
}

// equalSubPath reports whether exact, trailing slashes trimmed,
// equals "/" + sub with trailing slashes trimmed -- the comparison
// respond and logAccess make on every request, without building
// the concatenated string to compare against.
func equalSubPath(exact, sub string) bool {
	a := trimTrailingSlash(exact)
	// Virtual length of "/" + sub after trimming: at least the
	// leading slash itself survives.
	n := 1 + len(sub)
	for n > 1 && sub[n-2] == '/' {
		n--
	}
	return len(a) == n && a[0] == '/' && a[1:] == sub[:n-1]
}

func trimTrailingSlash(p string) string {
	for len(p) > 1 && strings.HasSuffix(p, "/") {
		p = p[:len(p)-1]
	}
	return p
}

// queryValues returns every value presented for key, URL-decoded.
// A token check that only reads the first raw value is evaded by
// "token=wrong&token=<honeypot>" and by percent-encoding the
// decoy; both spellings must reach the checker.
func queryValues(query, key string) []string {
	var out []string
	for query != "" {
		var pair string
		if idx := strings.IndexByte(query, '&'); idx >= 0 {
			pair, query = query[:idx], query[idx+1:]
		} else {
			pair, query = query, ""
		}
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		if k != key {
			continue
		}
		if dv, err := url.QueryUnescape(v); err == nil {
			v = dv
		}
		out = append(out, v)
	}
	return out
}

func queryValue(query, key string) string {
	if vals := queryValues(query, key); len(vals) > 0 {
		return vals[0]
	}
	return ""
}

// ---------------------------------------------------------------------------
// connection serving
// ---------------------------------------------------------------------------

// serveFrontend answers HTTP on an already-accepted connection. `first`
// holds bytes the multiplexer consumed while sniffing, and is replayed in
// front.
func (s *runtimeState) serveFrontend(conn net.Conn, first []byte, remote string) {
	// Close with a half-close first, then the full close.
	//
	// A bare conn.Close() right after a write discards whatever is still
	// in the socket buffer and sends RST instead of FIN, so a peer that
	// was answered with a 400 sees ECONNRESET and no response at all.
	// CloseWrite flushes and shuts the send side, which is what makes the
	// 400 reach the scanner; the full Close then releases the descriptor.
	// Held frontend connections are not lobby presence by themselves
	// (see playersOnline): only game sessions and joined presence
	// sockets count, so parallel connections from one browser stay
	// one pilot.
	defer func() {
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = conn.Close()
	}()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	var r io.Reader = conn
	if len(first) > 0 {
		r = io.MultiReader(bytes.NewReader(first), conn)
	}
	br := frontendReader(r)
	bw := frontendWriter(conn)
	defer putFrontendReader(br)
	defer putFrontendWriter(bw)
	// remote is the peer address admitConn formatted once for
	// this connection, not per keep-alive request.

	for served := 0; served < maxRequestsConn; served++ {
		_ = conn.SetReadDeadline(time.Now().Add(headReadTimeout))

		raw, req, err := readRequestHead(br)
		if err == errHeadTooLarge {
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			s.writeHeaderTooLarge(bw, nil)
			return
		}
		if err == errURITooLarge {
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			s.writeError(bw, nil, 414, false)
			return
		}
		if err != nil {
			if err == errBadRequest {
				_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
				s.writeError(bw, nil, 400, false)
			} else if isTimeoutErr(err) {
				_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
				s.writeError(bw, nil, 408, false)
			}
			return
		}

		// The peer address rides on the request: lobby sessions and the
		// score rate limit are keyed on it.
		req.remote = remote
		req.state = s
		req.extendWrite = func() {
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		}
		// The parsed head is site in -- except a relay upgrade,
		// whose head serveRelay reports as ws in; counting it
		// in both would double it. A relay head shed by the
		// gate or the rate limits below never reaches the
		// splice, so those branches count it as site in
		// instead: the bytes arrived either way.
		relay := s.isRelayUpgrade(req)
		if !relay {
			s.trafficAdd("site", int64(len(raw)), 0)
		}
		// Tunnel-role gate before relay/presence/respond: panel-only
		// fails closed on loopback for everything but console+health.
		if !s.tunnelGateAllowed(req) {
			if relay {
				s.trafficAdd("site", int64(len(raw)), 0)
			}
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			s.writeError(bw, req, 404, false)
			_ = bw.Flush()
			return
		}
		// Every loopback request is charged here, not only
		// tunnel-origin ones: the sniff/accept paths exempted
		// loopback so tunnel visitors could bucket per
		// CF-Connecting-IP, and a direct loopback request with no
		// CF headers must still land in its own (peer) bucket or
		// a local flood is unlimited. Non-loopback connections
		// were charged once at the sniff/accept -- for the
		// first request. Keep-alive successors are charged
		// here per request: charging only the connection made
		// the nominal 30 req/s into 100x that on one socket.
		if isLoopbackRemote(remote) && !s.allowLoopbackRequest(req) {
			if relay {
				s.trafficAdd("site", int64(len(raw)), 0)
			}
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			_ = writeResponse(bw, req, 503, jsonContent,
				[]byte(`{"error":"room full","capacity":32}`), nil, false)
			_ = bw.Flush()
			return
		}
		if served > 0 && !isLoopbackRemote(remote) &&
			!s.limiter.allow(clientKeyAddr(remote)) {
			if relay {
				s.trafficAdd("site", int64(len(raw)), 0)
			}
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			_ = writeResponse(bw, req, 503, jsonContent,
				[]byte(`{"error":"room full","capacity":32}`), nil, false)
			_ = bw.Flush()
			return
		}

		// A relayed client arrives through the connector as plain HTTP on
		// this port. The vmess+ws inbound listens on a loopback-only port,
		// so the upgrade is handed to it here, head bytes unchanged and
		// any early data still buffered in br forwarded with it. The
		// browser client's presence/telemetry join takes the same path:
		// the upgrade is accepted, the join is met with silence (no
		// welcome or state message, as the about page says), and the
		// game keeps playing on its status poll either way.
		if relay {
			s.serveRelay(conn, br, raw)
			return
		}
		// Relay not live: the claimed presence socket still upgrades
		// and joins silently (presence_ws.go), so the game page's
		// socket works in every deployment shape.
		if isPresenceUpgrade(req) {
			s.servePresenceWS(conn, br, bw, req)
			return
		}

		// Consume the body before routing so keep-alive stays in sync
		// whatever the answer is.
		_ = conn.SetReadDeadline(time.Now().Add(headReadTimeout))
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		body, err := readCoverBody(br, bw, req)
		if err != nil {
			s.writeError(bw, req, 400, false)
			return
		}
		// The consumed body completes the site-in tally the
		// head started. A body that failed mid-read counts
		// nothing: how much arrived is not reported back.
		if body.wire > 0 {
			s.trafficAdd("site", body.wire, 0)
		}

		// The connection closes after coverKeepaliveRequests responses
		// instead of being held open without limit.
		keep := req.keepAlive && served < coverKeepaliveRequests-1
		more := s.respond(bw, req, body, keep)
		// Access log after the answer: known cover routes only, under
		// budget; unknown routes -- the subscription included -- are
		// never logged (site_accesslog.go).
		s.logAccess(req)
		if !more || !keep {
			return
		}
		// Park on the keep-alive timeout rather than the header timeout.
		_ = conn.SetReadDeadline(time.Now().Add(idleKeepAlive))
	}
}

// isRelayUpgrade reports whether the request is the tunnelled WebSocket
// handshake that belongs to the vmess inbound.
//
// Both conditions are checked. The path alone would let an ordinary probe reach
// the inbound (a needless difference in answers), and the header alone would
// hijack a request aimed at the site's own paths. Together they identify the
// one shape a relayed node produces.
func (s *runtimeState) isRelayUpgrade(req *requestHead) bool {
	if req == nil || req.method != "GET" {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(req.headers["upgrade"]), "websocket") {
		return false
	}
	s.mu.RLock()
	disabled := s.disableArgo || !s.argoInboundLive
	s.mu.RUnlock()
	if disabled || !s.currentForm().runWS {
		return false
	}
	// Exact spelling only, no trailing-slash tolerance: "/ws" is the
	// relay route (presence lives at /api/presence), so "/ws/" and every
	// other variant are ordinary unknown cover routes and get the
	// app-shaped 404 (Server/Date included), never the bare stack
	// answer the loopback inbound gives a path it does not serve.
	return req.exactPath() == "/ws"
}

// serveRelay forwards an already-parsed WebSocket handshake to the loopback
// vmess inbound and then splices the two connections.
//
// `head` already includes the bytes the multiplexer consumed while sniffing,
// so it is written as-is and nothing is replayed twice. `br` may still hold
// bytes that arrived with the handshake (early data); those are forwarded
// before the splice starts, or the inbound would see a gap. The upstream
// direction (client to inbound) is a plain splice, early data included.
// The downstream direction goes through copyRelayDownstream, which gives
// the 101 answer the game's header set and de-duplicates a doubled close
// frame; everything else passes through byte for byte.
func (s *runtimeState) serveRelay(conn net.Conn, br *bufio.Reader, head []byte) {
	up, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", s.argoPort), 8*time.Second)
	if err != nil {
		// No splice ever existed, so no ws connection; the
		// head the client sent still arrived and counts as
		// site in, the same fallback as a shed upgrade.
		s.trafficAdd("site", int64(len(head)), 0)
		return
	}
	defer up.Close()

	// The HTTP path set deadlines for the head exchange. A tunnel connection is
	// long-lived, so both ends go back to no deadline before the splice.
	// copyRelayDownstream sets its own short read deadlines for the
	// response head and the close-hold window, and clears them after.
	_ = conn.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	if tc, ok := up.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	if _, err := up.Write(head); err != nil {
		s.trafficAdd("site", int64(len(head)), 0)
		return
	}
	early := int64(0)
	if n := br.Buffered(); n > 0 {
		copied, err := io.CopyN(up, br, int64(n))
		early = copied
		if err != nil {
			s.trafficAdd("site", int64(len(head))+early, 0)
			return
		}
	}

	// The splice is established: one ws connection, and its
	// client-facing bytes on one meter -- head and early data
	// as in, the upstream splice counted on its way to the
	// inbound, the downstream splice counted on its way back
	// to the client (copyRelayDownstream's own answers ride
	// the same wrapped conn, so its synthetic requests stay
	// stateless and nothing counts twice). The loopback leg
	// is never reported separately. The tail flushes once
	// both directions are done, below.
	s.trafficConn("ws")
	meter := &trafficMeter{state: s, kind: "ws"}
	meter.addIn(len(head) + int(early))
	defer meter.flush()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(meterConn{Conn: up, meter: meter, inbound: true}, conn)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		s.copyRelayDownstream(meterConn{Conn: conn, meter: meter}, up)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		// The downstream side is finished (the inbound closed, or a
		// handshake error was answered with Connection: close):
		// closing the inbound unblocks the upstream splice instead
		// of waiting on a client that has already seen the FIN.
		_ = up.Close()
		done <- struct{}{}
	}()
	<-done
	<-done
}

const (
	// relayHeadTimeout bounds the wait for the head. On expiry the
	// buffered bytes are flushed as-is and the splice continues raw:
	// a slow inbound must not lose bytes to the transformer.
	relayHeadTimeout = 10 * time.Second
	// relayCloseHold is how long a downstream close frame is held
	// waiting for a duplicate to drop. A doubled close is emitted
	// back to back by the same stack, so the window only has to cover
	// one scheduling hiccup; after it the held close is sent, so a
	// peer waiting for the closing handshake is never stalled.
	relayCloseHold = 50 * time.Millisecond
)

// relayHeadLimit bounds the downstream response head buffered while looking for
// its terminator. A real 101 head is a few hundred bytes; past this the stream
// is passed through untouched. It is a variable because the 128 MB profile
// halves it (see lowmemHeadLimit).
var relayHeadLimit = 32 << 10

// copyRelayDownstream splices inbound-to-client traffic, transforming
// only three things, all fail-open:
//
//   - a 101 response head gains the game's Server and Date headers
//     when the inbound omitted them, so the upgrade answer carries the
//     same header set as every other response on the port.
//   - a non-101 error head (a rejected handshake: a bad
//     Sec-WebSocket-Key is a 400, a wrong Sec-WebSocket-Version a 426)
//     is re-answered as the game's own error: the same status, the
//     Driftline header set in the game's order, the HTML app error
//     page as the body, any Sec-WebSocket-Version the inbound named
//     kept as an extra, and Connection: close. The inbound stack's
//     bare library answer -- no Server, no Date, a plain-text
//     handshake-error body -- never reaches the client, so a failed
//     upgrade looks like every other answer on the port, exactly as
//     the retired forms answer it. An error head this cannot parse
//     with confidence (chunked, an absurd Content-Length, a body
//     that never arrives) and an oversized or never-terminating head
//     pass through byte for byte.
//   - after a 101, server-to-client WebSocket frames are parsed
//     incrementally and streamed; close frames are held briefly and a
//     duplicate identical close is dropped, so the client sees one
//     close, not the inbound stack's doubled one. Any parse
//     uncertainty (masked server frame, reserved opcode, malformed
//     control frame, absurd length) flushes what is buffered and
//     falls back to a raw splice for the rest of the connection.
//
// A completed 101 also counts as one relay socket for the lobby
// count (relayReserve/relayLeft, room capacity 32), for exactly
// the life of this splice.
// relayChunkPool recycles the downstream splice's read chunks: a
// fresh 32 KiB (filter) or 4 KiB (head scan) allocation per relay
// connection was pure churn on the tunnel's hot path, and the pool
// bounds what it retains to one chunk per P.
var relayChunkPool = sync.Pool{New: func() interface{} {
	b := make([]byte, lowMemChunk())
	return &b
}}

func relayChunk() *[]byte { return relayChunkPool.Get().(*[]byte) }

func putRelayChunk(bp *[]byte) { relayChunkPool.Put(bp) }

// findRelayHeadEnd finds the response head terminator in buf at or
// after from, with the original search's preference: a CRLF
// terminator anywhere in the searched range wins over an LF one,
// wherever each sits. Callers pass from = the previous length-3 so
// a terminator split across reads is still found, and bytes already
// searched are not rescanned on every 4 KiB chunk of a long head.
func findRelayHeadEnd(buf []byte, from int) int {
	if from < 0 {
		from = 0
	}
	if idx := bytes.Index(buf[from:], []byte("\r\n\r\n")); idx >= 0 {
		return from + idx + 4
	}
	if idx := bytes.Index(buf[from:], []byte("\n\n")); idx >= 0 {
		return from + idx + 2
	}
	return -1
}

func (s *runtimeState) copyRelayDownstream(dst, src net.Conn) {
	_ = src.SetReadDeadline(time.Now().Add(relayHeadTimeout))
	buf := make([]byte, 0, 512)
	chunkp := relayChunk()
	chunk := (*chunkp)[:4096]
	defer putRelayChunk(chunkp)
	headEnd := -1
	scanned := 0
	for headEnd < 0 {
		if idx := findRelayHeadEnd(buf, scanned); idx >= 0 {
			headEnd = idx
			break
		}
		if len(buf) > relayHeadLimit {
			break
		}
		scanned = len(buf) - 3
		n, err := src.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
		}
		if err != nil {
			// Timeout, EOF or a dead inbound: whatever arrived is
			// flushed untouched. A timeout is not the end -- the
			// splice continues raw, with the deadline cleared.
			_ = src.SetReadDeadline(time.Time{})
			_, _ = dst.Write(buf)
			if isTimeoutErr(err) {
				_, _ = io.Copy(dst, src)
			}
			return
		}
	}
	_ = src.SetReadDeadline(time.Time{})

	if headEnd < 0 || headEnd > relayHeadLimit || !isSwitchingProtocols(buf[:headEnd]) {
		// Not a 101: a parseable error head is re-answered in the
		// game's shape; anything else is byte-for-byte passthrough.
		if headEnd >= 0 && headEnd <= relayHeadLimit &&
			s.writeRelayHandshakeError(dst, src, buf, headEnd) {
			return
		}
		if _, err := dst.Write(buf); err != nil {
			return
		}
		_, _ = io.Copy(dst, src)
		return
	}

	head := injectRelayHeadHeaders(buf[:headEnd])
	rest := buf[headEnd:]
	// Relay sockets hold no lobby session: they count through
	// relayReserve, under the same room capacity (32) every
	// other form enforces. At capacity the upgrade is answered
	// room-full in the game's shape instead of splicing a
	// thirty-third pilot the lobby never reports.
	st := s.driftState()
	if !st.relayReserve() {
		_ = dst.SetWriteDeadline(time.Now().Add(writeTimeout))
		bw := frontendWriter(dst)
		req := &requestHead{method: "GET", path: "/ws",
			headers: map[string]string{}}
		_ = writeResponse(bw, req, 503, jsonContent,
			[]byte(`{"error":"room full","capacity":`+
				strconv.Itoa(driftlineCapacity)+`}`), nil, false)
		putFrontendWriter(bw)
		if dst.RemoteAddr() != nil {
			s.logRemoteAccess(dst.RemoteAddr().String(), "GET", "/ws", 503)
		}
		return
	}
	defer st.relayLeft()
	if _, err := dst.Write(head); err != nil {
		return
	}
	// The completed 101 is one access line, like any other known-route
	// answer; the splice that follows logs nothing.
	if dst.RemoteAddr() != nil {
		s.logRemoteAccess(dst.RemoteAddr().String(), "GET", "/ws", 101)
	}
	f := &wsDownstreamFilter{dst: dst}
	f.run(src, rest)
}

// isTimeoutErr reports whether err is a network read timeout, the one
// read failure after which the connection is still usable.
func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// isSwitchingProtocols reports whether head is an HTTP 101 response
// head: an HTTP status line whose code is 101.
func isSwitchingProtocols(head []byte) bool {
	line := head
	if idx := bytes.IndexByte(line, '\n'); idx >= 0 {
		line = line[:idx]
	}
	fields := strings.Fields(aliasString(line))
	return len(fields) >= 2 && strings.HasPrefix(fields[0], "HTTP/") &&
		fields[1] == "101"
}

// injectRelayHeadHeaders inserts Server and Date -- the game's token
// and the current time, in the game's order -- directly after the
// status line, for whichever of the two the head does not already
// carry. Existing headers are never rewritten or reordered.
func injectRelayHeadHeaders(head []byte) []byte {
	// Lines and names are scanned in place: Split(string(head))
	// copied the head and allocated a slice, and ToLower copied
	// every header name, once per relay handshake. The ASCII
	// fold decides the same names -- no non-ASCII rune
	// lower-cases into "server" or "date" -- and TrimSpace
	// still bounds the name exactly as before.
	hasServer, hasDate := false, false
	for rest := head; ; {
		line := rest
		if idx := bytes.IndexByte(rest, '\n'); idx >= 0 {
			line, rest = rest[:idx], rest[idx+1:]
		} else {
			rest = nil
		}
		if idx := bytes.IndexByte(line, ':'); idx >= 0 {
			name := bytes.TrimSpace(bytes.TrimRight(line[:idx], "\r"))
			switch {
			case equalFoldASCIIBytes(name, "server"):
				hasServer = true
			case equalFoldASCIIBytes(name, "date"):
				hasDate = true
			}
		}
		if rest == nil {
			break
		}
	}
	if hasServer && hasDate {
		return head
	}
	eol := "\n"
	if bytes.Contains(head, []byte("\r\n")) {
		eol = "\r\n"
	}
	idx := bytes.IndexByte(head, '\n')
	if idx < 0 {
		return head
	}
	out := make([]byte, 0, len(head)+96)
	out = append(out, head[:idx+1]...)
	if !hasServer {
		out = append(out, "Server: "...)
		out = append(out, frontendToken...)
		out = append(out, eol...)
	}
	if !hasDate {
		out = append(out, "Date: "...)
		out = appendHTTPDate(out, time.Now().UTC())
		out = append(out, eol...)
	}
	out = append(out, head[idx+1:]...)
	return out
}

// writeRelayHandshakeError re-answers one non-101 error response from
// the loopback inbound in the game's shape, reporting whether it
// handled the stream. Only a head it can parse with confidence is
// touched: an HTTP error status, no chunked framing, and a small
// Content-Length whose body actually arrives. Anything else reports
// false and the caller passes the buffered bytes through untouched --
// a transformer that guesses at framing could eat a real response,
// one that steps aside cannot. The library body is discarded either
// way once the head is accepted: the client gets the HTML app error
// page every other non-API error on the port gets, with the game's
// header set and Connection: close, and the answer is access-logged
// like any other known-route answer.
func (s *runtimeState) writeRelayHandshakeError(dst, src net.Conn, buf []byte, headEnd int) bool {
	// Lines are scanned in place over buf: the string copy,
	// ReplaceAll and Split allocated three times over the same
	// head, and ToLower copied every header name. A trailing CR
	// is trimmed per line, the same lines ReplaceAll produced.
	head := buf[:headEnd]
	first := head
	restLines := []byte(nil)
	if idx := bytes.IndexByte(head, '\n'); idx >= 0 {
		first, restLines = head[:idx], head[idx+1:]
	}
	fields := strings.Fields(aliasString(bytes.TrimRight(first, "\r")))
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return false
	}
	status, err := strconv.Atoi(fields[1])
	if err != nil || status < 400 || status > 599 {
		return false
	}
	contentLength := -1
	var extras []headerPair
	for restLines != nil {
		var line []byte
		if idx := bytes.IndexByte(restLines, '\n'); idx >= 0 {
			line, restLines = restLines[:idx], restLines[idx+1:]
		} else {
			line, restLines = restLines, nil
		}
		idx := bytes.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		name := bytes.TrimSpace(line[:idx])
		value := aliasString(bytes.TrimSpace(line[idx+1:]))
		switch {
		case equalFoldASCIIBytes(name, "content-length"):
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 || n > 8192 {
				return false
			}
			contentLength = n
		case equalFoldASCIIBytes(name, "transfer-encoding"):
			return false
		case equalFoldASCIIBytes(name, "sec-websocket-version"):
			// The one library header with protocol meaning: a 426
			// names the version the server speaks. Keep it, in the
			// extras position every other extra takes. The value
			// aliases buf, which outlives the write below.
			if value != "" && len(extras) == 0 {
				extras = append(extras,
					headerPair{"Sec-WebSocket-Version", value})
			}
		}
	}
	if contentLength < 0 {
		return false
	}
	// Consume the library body before answering, so nothing of it can
	// leak after the game's answer on the closing connection.
	rest := buf[headEnd:]
	if len(rest) < contentLength {
		_ = src.SetReadDeadline(time.Now().Add(relayHeadTimeout))
		need := make([]byte, contentLength-len(rest))
		_, err := io.ReadFull(src, need)
		_ = src.SetReadDeadline(time.Time{})
		if err != nil {
			// The body never arrived whole: hand back exactly what
			// did, untouched, and let the splice end on the dead
			// inbound.
			_, _ = dst.Write(buf)
			_, _ = dst.Write(need)
			return true
		}
	}
	body := errorPageFor(status)
	_ = dst.SetWriteDeadline(time.Now().Add(writeTimeout))
	bw := frontendWriter(dst)
	defer putFrontendWriter(bw)
	req := &requestHead{method: "GET", path: "/ws",
		headers: map[string]string{}}
	_ = writeResponse(bw, req, status, htmlContent, body, extras, false)
	if dst.RemoteAddr() != nil {
		s.logRemoteAccess(dst.RemoteAddr().String(), "GET", "/ws", status)
	}
	return true
}

// wsDownstreamFilter is the frame-aware half of copyRelayDownstream.
// Non-close frames stream: header and payload are forwarded as their
// bytes arrive, so a frame of any size (a large binary payload, a
// fragmented message) is never buffered whole, and split TCP reads are
// just short feeds. Close frames are the only ones collected -- they
// are at most 127 bytes on the wire -- held for relayCloseHold, and
// dropped when identical to the close already held or already sent.
// The first sign of a stream this parser does not fully understand
// switches it to raw passthrough permanently (fail-open): a filter
// that guesses at framing could corrupt the stream, one that steps
// aside cannot.
type wsDownstreamFilter struct {
	dst io.Writer
	raw bool

	// pendingHeader is a non-close frame header waiting for its first
	// payload segment, so the two go out in one writev instead of a
	// 2-14 byte write followed by the payload (two syscalls and, with
	// NoDelay, a tiny segment per frame). Copied, not aliased: the
	// header may sit at the end of a read chunk the caller reuses.
	pendingHeader []byte

	buf         []byte // fed bytes not yet consumed
	inPayload   bool   // a frame header was consumed, payload streaming
	payloadLeft int64
	holdFrame   bool   // current frame is a close: collect, do not stream
	frameBuf    []byte // header+payload of the close being collected

	heldClose []byte // complete close awaiting its dedupe window
	sentClose []byte // close already sent; identical repeats are dropped
}

// run feeds rest, then splices src through the filter until EOF or a
// write failure. Buffered bytes are flushed as-is at the end, so a
// truncated final frame reaches the client exactly as it arrived.
func (f *wsDownstreamFilter) run(src net.Conn, rest []byte) {
	if err := f.feed(rest); err != nil {
		return
	}
	if f.raw {
		_, _ = io.Copy(f.dst, src)
		return
	}
	chunkp := relayChunk()
	chunk := *chunkp
	defer putRelayChunk(chunkp)
	for {
		// The hold window is a read deadline: data arriving inside it
		// is parsed for a duplicate, silence flushes the held close.
		if f.heldClose != nil {
			_ = src.SetReadDeadline(time.Now().Add(relayCloseHold))
		} else {
			_ = src.SetReadDeadline(time.Time{})
		}
		n, err := src.Read(chunk)
		if n > 0 {
			if ferr := f.feed(chunk[:n]); ferr != nil {
				return
			}
			if f.raw {
				_ = src.SetReadDeadline(time.Time{})
				_, _ = io.Copy(f.dst, src)
				return
			}
		}
		if err != nil {
			if isTimeoutErr(err) && f.heldClose != nil {
				if ferr := f.flushHeld(); ferr != nil {
					return
				}
				continue
			}
			_ = f.flushPendingHeader()
			_ = f.flushHeld()
			if f.holdFrame && len(f.frameBuf) > 0 {
				_, _ = f.dst.Write(f.frameBuf)
			}
			if len(f.buf) > 0 {
				_, _ = f.dst.Write(f.buf)
			}
			return
		}
	}
}

// feed consumes data through the frame parser, writing whatever may go
// out now. It returns only write errors; parse uncertainty is handled
// internally by switching to raw passthrough.
//
// When nothing is buffered, data is parsed in place instead of copied
// into buf first: the downstream splice is the tunnel's hot path, and
// the copy cost a fresh 32 KiB allocation and a memcpy for every chunk
// read (measured: 32768 B/op, one alloc, per 32 KiB feed). Writes are
// synchronous and the same sizes as before, so the wire -- packet
// boundaries included -- is unchanged. Only the unconsumed tail (an
// incomplete header, a few bytes) is copied out before returning,
// because the caller's chunk is reused for the next read; a close
// frame being collected already copies into frameBuf.
func (f *wsDownstreamFilter) feed(data []byte) error {
	if f.raw {
		_, err := f.dst.Write(data)
		return err
	}
	if len(f.buf) > 0 {
		f.buf = append(f.buf, data...)
		return f.feedBuffered()
	}
	f.buf = data
	err := f.feedBuffered()
	if len(f.buf) > 0 {
		f.buf = append(make([]byte, 0, len(f.buf)), f.buf...)
	} else {
		f.buf = nil
	}
	return err
}

// feedBuffered is feed's parser loop over f.buf.
func (f *wsDownstreamFilter) feedBuffered() error {
	for {
		if f.raw {
			if len(f.buf) == 0 {
				return nil
			}
			_, err := f.dst.Write(f.buf)
			f.buf = f.buf[:0]
			return err
		}
		if !f.inPayload {
			progress, err := f.parseHeader()
			if err != nil || !progress {
				return err
			}
			continue
		}
		if len(f.buf) == 0 {
			return nil
		}
		take := int64(len(f.buf))
		if take > f.payloadLeft {
			take = f.payloadLeft
		}
		part := f.buf[:take]
		f.buf = f.buf[take:]
		f.payloadLeft -= take
		if f.holdFrame {
			f.frameBuf = append(f.frameBuf, part...)
		} else if err := f.writePayload(part); err != nil {
			return err
		}
		if f.payloadLeft == 0 {
			f.inPayload = false
			if f.holdFrame {
				f.holdFrame = false
				frame := f.frameBuf
				f.frameBuf = nil
				if err := f.completeClose(frame); err != nil {
					return err
				}
			}
		}
	}
}

// parseHeader consumes one frame header from buf when it is complete,
// reporting progress=false when more bytes are needed. Validation is
// strict where framing depends on it and permissive where it does not:
// RSV1 on a data frame (permessage-deflate) still frames by length and
// streams, while a masked server frame, a reserved opcode, a
// fragmented or oversized control frame, a one-byte close payload or
// a length with the reserved bit set are all parse uncertainty and
// switch the filter to raw passthrough.
func (f *wsDownstreamFilter) parseHeader() (bool, error) {
	if len(f.buf) < 2 {
		return false, nil
	}
	b0, b1 := f.buf[0], f.buf[1]
	fin := b0&0x80 != 0
	rsv := b0 & 0x70
	opcode := b0 & 0x0f
	masked := b1&0x80 != 0
	len7 := int64(b1 & 0x7f)
	ext := 0
	switch len7 {
	case 126:
		ext = 2
	case 127:
		ext = 8
	}
	headerLen := 2 + ext
	if masked {
		headerLen += 4
	}
	control := opcode >= 8
	validOpcode := opcode <= 2 || opcode == 8 || opcode == 9 || opcode == 10
	if masked || !validOpcode || rsv&0x30 != 0 || (control && (rsv != 0 || !fin || len7 > 125)) {
		return true, f.failOpen()
	}
	if len(f.buf) < headerLen {
		return false, nil
	}
	payloadLen := len7
	if ext == 2 {
		payloadLen = int64(f.buf[2])<<8 | int64(f.buf[3])
	} else if ext == 8 {
		if f.buf[2]&0x80 != 0 {
			return true, f.failOpen()
		}
		payloadLen = 0
		for i := 0; i < 8; i++ {
			payloadLen = payloadLen<<8 | int64(f.buf[2+i])
		}
	}
	if opcode == 8 && payloadLen == 1 {
		return true, f.failOpen()
	}
	// A close header is copied into frameBuf (held past this feed);
	// any other header is copied into pendingHeader and written
	// together with its first payload segment (writePayload), so a
	// frame costs one write, not two. The copy is at most 14 bytes
	// into a reused buffer -- no per-frame allocation.
	header := f.buf[:headerLen]
	f.buf = f.buf[headerLen:]
	f.inPayload = true
	f.payloadLeft = payloadLen
	if opcode == 8 {
		f.holdFrame = true
		f.frameBuf = append(make([]byte, 0, headerLen), header...)
	} else {
		// Any non-close frame ends the dedupe window: the held close
		// goes out first, preserving wire order.
		if err := f.flushHeld(); err != nil {
			return true, err
		}
		f.pendingHeader = append(f.pendingHeader[:0], header...)
	}
	if f.payloadLeft == 0 {
		f.inPayload = false
		if f.holdFrame {
			f.holdFrame = false
			frame := f.frameBuf
			f.frameBuf = nil
			if err := f.completeClose(frame); err != nil {
				return true, err
			}
		} else if err := f.flushPendingHeader(); err != nil {
			// Empty-payload frame: no payload segment is coming to
			// merge with, so the header goes out now.
			return true, err
		}
	}
	return true, nil
}

// writePayload writes one payload segment, merging a pending frame
// header into the same write. On a real connection that is one
// writev; on any other writer (tests, discard) it is the same two
// writes as before, byte for byte.
func (f *wsDownstreamFilter) writePayload(part []byte) error {
	if len(f.pendingHeader) == 0 {
		_, err := f.dst.Write(part)
		return err
	}
	header := f.pendingHeader
	f.pendingHeader = f.pendingHeader[:0]
	if conn, ok := f.dst.(net.Conn); ok {
		bufs := net.Buffers{header, part}
		_, err := bufs.WriteTo(conn)
		return err
	}
	if _, err := f.dst.Write(header); err != nil {
		return err
	}
	_, err := f.dst.Write(part)
	return err
}

// flushPendingHeader writes a held frame header on its own: the
// empty-payload frame, the end of the stream, and the fail-open path
// all reach a point where no payload segment will merge with it.
func (f *wsDownstreamFilter) flushPendingHeader() error {
	if len(f.pendingHeader) == 0 {
		return nil
	}
	_, err := f.dst.Write(f.pendingHeader)
	f.pendingHeader = f.pendingHeader[:0]
	return err
}

// completeClose records one whole close frame: dropped when identical
// to the close already held or already sent, otherwise held for the
// dedupe window (flushing any different close held before it, so two
// distinct closes both reach the client, in order).
func (f *wsDownstreamFilter) completeClose(frame []byte) error {
	if bytes.Equal(frame, f.heldClose) || bytes.Equal(frame, f.sentClose) {
		return nil
	}
	if err := f.flushHeld(); err != nil {
		return err
	}
	f.heldClose = frame
	return nil
}

// flushHeld sends the held close, if any, and remembers it so an
// identical repeat arriving after the window is still dropped.
func (f *wsDownstreamFilter) flushHeld() error {
	if f.heldClose == nil {
		return nil
	}
	frame := f.heldClose
	f.heldClose = nil
	f.sentClose = frame
	_, err := f.dst.Write(frame)
	return err
}

// failOpen abandons frame parsing: the held close (which arrived
// first) and every buffered byte go out as-is, and the rest of the
// connection is a raw splice.
func (f *wsDownstreamFilter) failOpen() error {
	if err := f.flushHeld(); err != nil {
		return err
	}
	if err := f.flushPendingHeader(); err != nil {
		return err
	}
	f.raw = true
	if f.holdFrame && len(f.frameBuf) > 0 {
		if _, err := f.dst.Write(f.frameBuf); err != nil {
			return err
		}
		f.frameBuf = nil
		f.holdFrame = false
	}
	return nil
}

// serveFrontendListener accepts on a listener the game frontend owns
// directly (the transport on its own port).
// listenFrontend binds synchronously so service_start can report the failure,
// then serves in the background.
func (s *runtimeState) listenFrontend(listenAddr string) error {
	return s.listenFrontendGen(0, listenAddr)
}

// listenFrontendGen is listenFrontend with the rt0
// generation install gate (see listenMultiplexerGen).
func (s *runtimeState) listenFrontendGen(gen uint64, listenAddr string) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	stopCh, ok := s.installListenerGen(gen, ln)
	if !ok {
		return fmt.Errorf("runtime stopped during boot")
	}
	go s.serveFrontendListenerStop(ln, stopCh)
	return nil
}

func (s *runtimeState) serveFrontendListener(ln net.Listener) {
	s.serveFrontendListenerStop(ln, s.stopChan())
}

func (s *runtimeState) serveFrontendListenerStop(ln net.Listener, stopCh <-chan struct{}) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}
		admitted, over, key, remote := s.admitConn(conn)
		if !admitted {
			continue
		}
		go func(c net.Conn, over bool, key, remote string) {
			defer s.releaseConn(key, over)
			defer recoverConn()
			if over {
				// Same post-classification shed as the multiplexer:
				// sniff first, then status/health readable and the
				// room-full 503 for other HTTP, silent FIN for TLS.
				_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
				head := make([]byte, 6)
				n, err := io.ReadFull(c, head)
				_ = c.SetReadDeadline(time.Time{})
				if err == nil && n > 0 {
					s.serveOverCapacity(c, head[:n], key, remote)
				}
				_ = c.Close()
				return
			}
			// This listener only ever serves the game frontend, so the
			// rate limit applies to every connection here -- there is no
			// TLS client to confuse. The multiplexer's path applies it
			// after the first-byte sniff instead. Loopback is charged
			// per request in serveFrontend, as on the multiplexer.
			if !isLoopbackRemote(remote) && !s.limiter.allow(key) {
				s.writeServiceUnavailable(c)
				_ = c.Close()
				return
			}
			s.serveFrontend(c, nil, remote)
		}(conn, over, key, remote)
	}
}

// overCapacityReadable reports whether one parsed request is a status
// or health read: the answers that stay readable when the room is at
// capacity. The status route matches on the normalised path, the
// health trio on the exact spelling only, exactly as the router
// serves them; only GET and HEAD read.
func overCapacityReadable(req *requestHead) bool {
	if req == nil || (req.method != "GET" && req.method != "HEAD") {
		return false
	}
	if req.path == "/api/status" {
		return true
	}
	switch req.path {
	case "/health", "/healthz", "/ping":
		return req.exactPath() == req.path
	}
	return false
}

// serveOverCapacity answers one connection past the per-IP or global
// ceiling, after the first-bytes classification. TLS gets the silent
// graceful close it always got. HTTP is parsed -- one bounded head,
// inside the overflow pool that already bounds how many such
// connections can be waiting -- and only a status or health read is
// served, as a single Connection: close response under the same rate
// limit ordinary HTTP answers under; every other request, and a head
// that does not parse, gets the room-full 503. The capacity therefore
// gates joins and game connections without gating the poll that
// reports the room full, in this form and in the retired forms alike.
func (s *runtimeState) serveOverCapacity(conn net.Conn, first []byte, key, remote string) {
	if isTLSClientHello(first) {
		drainAndCloseWrite(conn)
		return
	}
	var r io.Reader = conn
	if len(first) > 0 {
		r = io.MultiReader(bytes.NewReader(first), conn)
	}
	br := frontendReader(r)
	bw := frontendWriter(conn)
	defer putFrontendReader(br)
	defer putFrontendWriter(bw)
	_ = conn.SetReadDeadline(time.Now().Add(headReadTimeout))
	raw, req, err := readRequestHead(br)
	if err == nil {
		req.remote = remote
		req.state = s
		// Tunnel arrivals bucket by CF-Connecting-IP here too;
		// the accept-time key is the connector loopback for all.
		if s.tunnelOrigin(req) {
			key = s.clientRateKey(req)
		}
		// Head bytes are site in, except a relay upgrade the
		// rescue below may splice (serveRelay reports it as
		// ws in; a shed rescue counts it as site in there).
		if !(s.tunnelOrigin(req) && s.isRelayUpgrade(req)) {
			s.trafficAdd("site", int64(len(raw)), 0)
		}
	}
	// Tunnel WebSocket rescue: relay/presence upgrades arrive
	// from the connector loopback, so the aggregate loopback
	// admit bucket filled first and every tunnel WS join got
	// the room-full 503 while direct visitors still joined.
	// A proven tunnel upgrade is re-bucketed per visitor
	// (per-IP ceiling + loopback rate aggregate) and must
	// still take a global connection slot; the overflow slot
	// the caller holds bounds how many rescues can wait.
	// Non-tunnel WS keeps the exact shed.
	if err == nil && s.tunnelOrigin(req) &&
		(s.isRelayUpgrade(req) || isPresenceUpgrade(req)) {
		if !s.tunnelGateAllowed(req) || !s.allowLoopbackRequest(req) ||
			!s.admitIP(key) {
			if s.isRelayUpgrade(req) {
				s.trafficAdd("site", int64(len(raw)), 0)
			}
			s.writeServiceUnavailable(conn)
			return
		}
		defer s.releaseIP(key)
		if s.connSem != nil {
			select {
			case s.connSem <- struct{}{}:
				defer func() { <-s.connSem }()
			default:
				if s.isRelayUpgrade(req) {
					s.trafficAdd("site", int64(len(raw)), 0)
				}
				s.writeServiceUnavailable(conn)
				return
			}
		}
		_ = conn.SetReadDeadline(time.Time{})
		if s.isRelayUpgrade(req) {
			s.serveRelay(conn, br, raw)
		} else {
			s.servePresenceWS(conn, br, bw, req)
		}
		return
	}
	// Tunnel rescue: admission counted the connector loopback
	// as one bucket because CF-Connecting-IP is only visible
	// after the head parses. A request that proves tunnel
	// origin is re-bucketed per visitor here: admitted under
	// that visitor's own per-IP ceiling (released after the
	// single response), instead of shedding every tunnel
	// visitor once the aggregate loopback bucket fills. The
	// overflow pool still bounds how many such rescues wait.
	// Non-tunnel loopback keeps the exact room-capacity shed.
	// Tunnel WebSocket upgrades are rescued above.
	tunnelRescue := err == nil && s.tunnelOrigin(req) &&
		!strings.EqualFold(strings.TrimSpace(req.headers["upgrade"]), "websocket")
	if tunnelRescue {
		if !s.admitIP(key) {
			s.writeServiceUnavailable(conn)
			return
		}
		defer s.releaseIP(key)
	}
	// The rescue is rate-limited like any other loopback arrival:
	// the visitor's own bucket (key, re-bucketed per CF-IP above)
	// plus the loopback aggregate, so rotating CF-Connecting-IP
	// cannot turn the rescue into an unbounded bypass of a full
	// room.
	rateOK := s.limiter.allow(key)
	if rateOK && isLoopbackRemote(remote) {
		rateOK = s.limiter.allowCap(loopbackAggKey, loopbackAggBurst)
	}
	if err != nil || (!tunnelRescue && !overCapacityReadable(req)) ||
		!rateOK {
		s.writeServiceUnavailable(conn)
		return
	}
	if tunnelRescue && !s.tunnelGateAllowed(req) {
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		s.writeError(bw, req, 404, false)
		_ = bw.Flush()
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	body, err := readCoverBody(br, bw, req)
	if err != nil {
		s.writeError(bw, req, 400, false)
		s.logAccess(req)
		drainAndCloseWrite(conn)
		return
	}
	if body.wire > 0 {
		s.trafficAdd("site", body.wire, 0)
	}
	s.respond(bw, req, body, false)
	s.logAccess(req)
	drainAndCloseWrite(conn)
}

// writeServiceUnavailable writes the room-full 503 -- the same header set
// as every cover response, Connection: close -- and then closes
// gracefully. It is the shed answer for both the connection ceiling and
// the request rate limit, written raw because those paths never parsed a
// request head.
//
// appendServiceUnavailable appends the room-full 503 exactly as
// the concatenated form spelled it. The shed path is the one a
// scanner flood drives, and the old form allocated the body, the
// date string, the joined header and its []byte copy per shed.
func appendServiceUnavailable(b []byte, now time.Time) []byte {
	const body = `{"error":"room full","capacity":32}`
	b = append(b, "HTTP/1.1 503 Service Unavailable\r\nServer: "...)
	b = append(b, frontendToken...)
	b = append(b, "\r\nDate: "...)
	b = appendHTTPDate(b, now.UTC())
	b = append(b, "\r\nContent-Type: "...)
	b = append(b, jsonContent...)
	b = append(b, "\r\nContent-Length: "...)
	b = strconv.AppendInt(b, int64(len(body)), 10)
	b = append(b, "\r\nCache-Control: no-cache\r\n"+
		"X-Content-Type-Options: nosniff\r\n"+
		"Connection: close\r\n\r\n"...)
	return append(b, body...)
}

// writeServiceUnavailable writes appendServiceUnavailable's head
// and closes gracefully (see above). The shed answer bypasses
// writeResponse, so the bytes it really wrote are reported as
// site out here -- under a scanner flood this is most of the
// site's out traffic and must not read as zero.
func (s *runtimeState) writeServiceUnavailable(conn net.Conn) {
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	bp, b := jsonBuf()
	b = appendServiceUnavailable(b, time.Now())
	n, _ := conn.Write(b)
	putJSONBuf(bp, b)
	if n > 0 {
		s.trafficAdd("site", 0, int64(n))
	}
	drainAndCloseWrite(conn)
}

// drainAndCloseWrite half-closes the send side, then briefly drains
// whatever the peer already sent before the caller's full Close.
// Closing a socket with unread received bytes is what turns the
// peer's read into ECONNRESET; draining first is what makes the
// close a FIN -- and a 503 already written actually arrive.
func drainAndCloseWrite(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	_, _ = io.Copy(io.Discard, io.LimitReader(conn, 64<<10))
	_ = conn.SetReadDeadline(time.Time{})
}

const (
	// maxConnPerIP is the live-connection ceiling for one client key
	// (one v4 address, or one v6 /64). 32 is generous for a single
	// deployment -- a proxy client multiplexes many streams over one TCP
	// connection, and a browser page is a handful -- and small enough
	// that one address can no longer take the whole 512-slot semaphore.
	maxConnPerIP = 32
	// maxConnClients bounds the per-IP table itself. It can only fill
	// while that many keys each hold a live connection, which the 512
	// semaphore already makes impossible; the cap is a backstop against
	// unbounded map growth, and a full table fails closed.
	maxConnClients = 4096
	// maxOverflowConns bounds the pool of over-ceiling connections
	// waiting to be classified and shed (see admitConn). The low-memory
	// profile halves it (overflowChan): each overflow socket is a
	// goroutine plus a sniff, and 32 of them against a 48-connection
	// ceiling is most of the budget spent on shedding.
	maxOverflowConns = 32
	// connLiveIdle is how long an entry may go untouched before the
	// sweep drops it. Entries normally leave the moment their last
	// connection closes, so the sweep only ever fires for a caller
	// that admitted without releasing -- today there is none, both
	// callers defer releaseConn -- and dropping such an entry can only
	// under-count that key, never drop a live connection.
	connLiveIdle = 30 * time.Minute
)

// ipLiveConn is one entry of the per-IP live-connection table.
type ipLiveConn struct {
	count int
	last  time.Time
}

// admitConn implements the concurrency ceiling: a per-IP cap and a
// global semaphore, checked before the first byte is read because the
// request rate limiter only ever sees non-TLS HTTP, and a cap applied
// after the sniff would leave the TLS side unbounded.
//
// A connection past either ceiling is not refused here. It is admitted
// into a small bounded overflow pool and flagged over: the handler
// classifies it first (TLS or HTTP) and then sheds it -- room-full 503
// for HTTP, silent graceful close for TLS, with only the status and
// health reads still served (serveOverCapacity), so a full room can
// still be seen to be full. Refusing at accept time with
// a bare close was an exact-32-plus-RST fingerprint; the game answers
// the excess request with its room-full response, and only a connection
// past the overflow pool as well is closed unseen. The overflow pool is
// what keeps the shed bounded: excess connections cost a goroutine and a
// sniff, never unbounded state, and the ceilings themselves are
// unchanged.
// admitConn also hands back the connection's client key and peer
// address, formatted once here: RemoteAddr().String() allocated
// afresh at admit, at the rate limiter, in serveFrontend and
// again in the release defer -- four copies of one address per
// connection, sheds included.
func (s *runtimeState) admitConn(conn net.Conn) (admitted, over bool, key, remote string) {
	if conn != nil && conn.RemoteAddr() != nil {
		remote = conn.RemoteAddr().String()
	}
	key = clientKeyAddr(remote)
	if s.admitIP(key) {
		select {
		case s.connSem <- struct{}{}:
			return true, false, key, remote
		default:
			s.releaseIP(key)
		}
	}
	// Overflow fairness: one key may hold at most a quarter
	// of the pool (loopback exempt -- it aggregates every
	// tunnel visitor, and its rescue path is what a filled
	// pool used to lock out). Silent holders refresh every
	// sniff deadline, so without this 64 cheap connections
	// owned the pool indefinitely.
	pool := s.overflowChan()
	if key != "" && !isLoopbackRemote(remote) {
		s.connLiveMu.Lock()
		if s.overflowLive == nil {
			s.overflowLive = map[string]int{}
		}
		capPerKey := cap(pool) / 4
		if capPerKey < 2 {
			capPerKey = 2
		}
		if s.overflowLive[key] >= capPerKey {
			s.connLiveMu.Unlock()
			_ = conn.Close()
			return false, false, key, remote
		}
		// Loopback reserve: non-loopback holders may take
		// at most pool-reserve slots, so a quarter of the
		// pool always remains for the tunnel's loopback
		// rescue. The per-key cap alone raised the attack
		// from 1 address to 4 (4 x pool/4 = the whole
		// pool, silently closing the next loopback
		// connection before serveOverCapacity could run).
		reserve := cap(pool) / 4
		if reserve < 2 {
			reserve = 2
		}
		held := 0
		for _, n := range s.overflowLive {
			held += n
		}
		if held >= cap(pool)-reserve {
			s.connLiveMu.Unlock()
			_ = conn.Close()
			return false, false, key, remote
		}
		s.overflowLive[key]++
		s.connLiveMu.Unlock()
		select {
		case pool <- struct{}{}:
			return true, true, key, remote
		default:
			s.releaseOverflowKey(key)
			_ = conn.Close()
			return false, false, key, remote
		}
	}
	select {
	case pool <- struct{}{}:
		return true, true, key, remote
	default:
		_ = conn.Close()
		return false, false, key, remote
	}
}

// releaseOverflowKey drops one overflow refcount for key.
func (s *runtimeState) releaseOverflowKey(key string) {
	if key == "" {
		return
	}
	s.connLiveMu.Lock()
	if s.overflowLive[key] <= 1 {
		delete(s.overflowLive, key)
	} else {
		s.overflowLive[key]--
	}
	s.connLiveMu.Unlock()
}

// overflowChan is the bounded pool excess connections are classified
// in, created on first use so every runtimeState has one.
func (s *runtimeState) overflowChan() chan struct{} {
	s.connLiveMu.Lock()
	defer s.connLiveMu.Unlock()
	if s.overflowSem == nil {
		size := maxOverflowConns
		if lowMemMode {
			size = maxOverflowConns / 2
		}
		s.overflowSem = make(chan struct{}, size)
	}
	return s.overflowSem
}

// perIPConnLimit is the live-connection ceiling for one client key,
// scaled to the global ceiling: half of it, clamped to [8, 32]. A
// fixed 32 against the low-memory profile's global 48 (24 before)
// let one address take the whole semaphore; half keeps a single
// client from starving everyone else while staying generous for a
// browser's parallel connections. No semaphore yet (tests, early
// boot) keeps the historical 32.
func (s *runtimeState) perIPConnLimit() int {
	if s.connSem == nil {
		return maxConnPerIP
	}
	n := cap(s.connSem) / 2
	if cap(s.connSem) >= 16 && n < 8 {
		n = 8
	}
	if n < 1 {
		// Tiny ceilings (CONN_LIMIT down to 1): the old
		// floor of 8 exceeded the whole semaphore, so one
		// address could take every slot. Half the ceiling
		// (at least one) keeps the fairness shape.
		n = 1
	}
	if n > maxConnPerIP {
		n = maxConnPerIP
	}
	return n
}

// admitIP records one live connection for key, refusing when the key is
// already at the per-IP ceiling or when the table itself is full. A key
// with no address to key on (a nil connection, a unix socket) is not
// limited: refusing it would block the callers that have no peer at all.
func (s *runtimeState) admitIP(key string) bool {
	if key == "" {
		return true
	}
	now := time.Now()
	s.connLiveMu.Lock()
	defer s.connLiveMu.Unlock()
	if s.connLive == nil {
		s.connLive = make(map[string]*ipLiveConn)
	}
	// Drop stale entries occasionally, the same shape as the rate
	// limiter's GC: a long-running process that never forgets an
	// address leaks one map entry per source.
	if now.Sub(s.connLiveGC) > time.Minute {
		for k, e := range s.connLive {
			// Only empty entries: last moves on admit/release,
			// so a long-lived connection's entry looks idle
			// while count > 0. Deleting it reset that key's
			// per-IP ceiling every 30 minutes and one address
			// could walk its live count up to the whole
			// global semaphore.
			if e.count == 0 && now.Sub(e.last) > connLiveIdle {
				delete(s.connLive, k)
			}
		}
		s.connLiveGC = now
	}
	if e, ok := s.connLive[key]; ok {
		if e.count >= s.perIPConnLimit() {
			return false
		}
		e.count++
		e.last = now
		return true
	}
	if len(s.connLive) >= maxConnClients {
		return false
	}
	s.connLive[key] = &ipLiveConn{count: 1, last: now}
	return true
}

// releaseIP drops one live connection for key, removing the entry when its
// last connection closes so the table only ever holds live connections.
func (s *runtimeState) releaseIP(key string) {
	if key == "" {
		return
	}
	s.connLiveMu.Lock()
	defer s.connLiveMu.Unlock()
	if s.connLive == nil {
		return
	}
	if e, ok := s.connLive[key]; ok {
		if e.count <= 1 {
			delete(s.connLive, key)
		} else {
			e.count--
			e.last = time.Now()
		}
	}
}

func (s *runtimeState) releaseConn(key string, over bool) {
	if over {
		s.releaseOverflowKey(key)
		select {
		case <-s.overflowChan():
		default:
		}
		return
	}
	s.releaseIP(key)
	select {
	case <-s.connSem:
	default:
	}
}
func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Container-aware runtime tuning.
//
// A Pterodactyl (Pterodactyl server is a container with a hard memory and CPU quota,
// usually far below what the host advertises. Go reads neither quota by
// default: it sizes itself from the *host's* total RAM and CPU count, so inside
// a 256 MB / 1-core allocation it happily grows a heap sized for a 32 GB
// machine. The observable results are:
//
//   * RSS climbs until the cgroup kills the process (OOM kill, no trace, not
//     even a log line -- which also violates the "logs stay clean" requirement
//     because there is nothing to see at all);
//   * the GC target sits above the limit, so every GC cycle is the losing side
//     of a fight it cannot win;
//   * GOMAXPROCS matches host cores, so N OS threads thrash over one core's
//     worth of quota, and the scheduler spends its budget on preemption.
//
// Reading the quota once at startup and setting GOMEMLIMIT / GOMAXPROCS to it
// fixes all three.
//
// The fraction is not constant. A fixed 0.62 leaves ~79 MB of heap on a 128 MB
// allocation, which sounds fine until the runtime's own non-heap memory is
// counted: goroutine stacks, span metadata, the zstd decoder arena, and the
// per-connection buffers (CONN_LIMIT x 2 x 4 KiB) all sit outside the Go heap
// and outside GOMEMLIMIT. On 256 MB that overhead fit in the remaining 38%; on
// 128 MB the same 38% is 49 MB and the process gets killed while the heap still
// looks healthy.
//
// So small allocations get a smaller fraction and a matching connection
// ceiling: the goal is to survive at 128 MB, not to use every byte of it.

const (
	// Bands, largest limit first. The first match wins.
	//
	//   limit >= 512 MB : 0.80, overhead is a rounding error
	//   limit >= 256 MB : 0.72, the measured optimum
	//   limit >= 192 MB : 0.66
	//   limit >= 176 MB : 0.50, the last band before the 128 MB profile
	//   128-176 MB      : the low-memory profile (lowmem.go), not this table
	//   below 128 MB    : the low-memory profile, smallest tier
	memFractionLarge  = 0.80
	memFractionNormal = 0.72
	memFractionSmall  = 0.66
	memFractionTight  = 0.45
	memFractionFloor  = 0.40

	// A heap limit below this is worse than none: the runtime spends its whole
	// budget in GC and never finishes starting. 20 MiB, not 32: at 32 the
	// sub-107 MB tiers computed a target under the floor and got no limit
	// at all -- the smaller the machine, the less protection it had.
	minHeapTarget = 20 << 20
)

// cgroupRoot is a variable so the parsers can be unit-tested against a fixture
// tree instead of the live one.
var cgroupRoot = "/sys/fs/cgroup"

// procSelfCgroup names the file that says which cgroup this process is
// actually in. A variable for the same reason as cgroupRoot.
var procSelfCgroup = "/proc/self/cgroup"

func readFileTrim(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// parseProcSelfCgroup parses /proc/self/cgroup content into the v2 path
// (the "0::/path" line) and the v1 controller paths ("5:memory:/path",
// "4:cpu,cpuacct:/path"). Pure, so the shapes panels actually produce
// can be unit-tested without a container.
func parseProcSelfCgroup(content string) (v2 string, v1 map[string]string) {
	v1 = make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(parts) < 3 {
			continue
		}
		controllers, cpath := parts[1], strings.TrimSpace(parts[2])
		if controllers == "" {
			v2 = cpath
			continue
		}
		for _, c := range strings.Split(controllers, ",") {
			v1[c] = cpath
		}
	}
	return v2, v1
}

// cgroupAncestorDirs lists root+rel, then each parent up to root itself.
// The limit that binds a process is the smallest value on that chain:
// a panel may set memory.max on the container's slice while the mount
// root still reads "max", which is exactly the shape the old root-only
// read missed (limit came back 0, low-memory profile never engaged,
// heap sized for the host, OOM kill with no log).
func cgroupAncestorDirs(root, rel string) []string {
	root = strings.TrimSuffix(root, "/")
	rel = path.Clean("/" + rel)
	var dirs []string
	for {
		if rel == "/" {
			dirs = append(dirs, root)
			break
		}
		dirs = append(dirs, root+rel)
		rel = path.Dir(rel)
	}
	return dirs
}

func cgroupSelfPaths() (string, map[string]string) {
	b, err := os.ReadFile(procSelfCgroup)
	if err != nil {
		return "", nil
	}
	return parseProcSelfCgroup(string(b))
}

// cgroupMemoryLimit returns the memory ceiling in bytes, or 0 when unlimited.
// Handles both cgroup v2 (memory.max) and v1 (memory.limit_in_bytes),
// including the container's own nested path: every ancestor of the
// process's cgroup is read and the smallest finite value wins.
func cgroupMemoryLimit() int64 {
	v2Path, v1Paths := cgroupSelfPaths()
	var best int64
	consider := func(file string) {
		v, ok := readFileTrim(file)
		if !ok || v == "" || v == "max" {
			return
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return
		}
		// v1 reports a huge sentinel when unlimited.
		if n >= 1<<60 {
			return
		}
		if best == 0 || n < best {
			best = n
		}
	}
	for _, dir := range cgroupAncestorDirs(cgroupRoot, v2Path) {
		consider(dir + "/memory.max")
	}
	for _, dir := range cgroupAncestorDirs(cgroupRoot+"/memory", v1Paths["memory"]) {
		consider(dir + "/memory.limit_in_bytes")
	}
	return best
}

// cgroupCPUQuota returns the effective CPU limit in whole cores, or 0.
// v2: "max 100000" or "50000 100000";  v1: cfs_quota_us / cfs_period_us.
// Like the memory limit, every ancestor is read and the smallest
// quota/period ratio wins -- a slice-level cpu.max binds just as hard
// as one on the container itself.
func cgroupCPUQuota() int {
	v2Path, v1Paths := cgroupSelfPaths()
	var best float64
	consider := func(quota, period int64) {
		if quota <= 0 || period <= 0 {
			return
		}
		ratio := float64(quota) / float64(period)
		if best == 0 || ratio < best {
			best = ratio
		}
	}
	for _, dir := range cgroupAncestorDirs(cgroupRoot, v2Path) {
		v, ok := readFileTrim(dir + "/cpu.max")
		if !ok || v == "" {
			continue
		}
		fields := strings.Fields(v)
		if len(fields) != 2 || fields[0] == "max" {
			continue
		}
		quota, err1 := strconv.ParseInt(fields[0], 10, 64)
		period, err2 := strconv.ParseInt(fields[1], 10, 64)
		if err1 == nil && err2 == nil {
			consider(quota, period)
		}
	}
	for _, dir := range cgroupAncestorDirs(cgroupRoot+"/cpu", v1Paths["cpu"]) {
		quotaRaw, ok1 := readFileTrim(dir + "/cpu.cfs_quota_us")
		periodRaw, ok2 := readFileTrim(dir + "/cpu.cfs_period_us")
		if !ok1 || !ok2 {
			continue
		}
		quota, err1 := strconv.ParseInt(quotaRaw, 10, 64)
		period, err2 := strconv.ParseInt(periodRaw, 10, 64)
		if err1 == nil && err2 == nil {
			consider(quota, period)
		}
	}
	if best == 0 {
		return 0
	}
	cores := int(best)
	if float64(cores) < best {
		cores++
	}
	if cores < 1 {
		cores = 1
	}
	return cores
}

// heapFraction picks the share of the container limit that may become Go heap.
//
// The bands are not arbitrary: each one was chosen so that the *non-heap* part
// of the process -- runtime metadata, goroutine stacks, the zstd decoder arena,
// the connection buffers -- still fits in what is left. See the comment on the
// constants above for the arithmetic.
func heapFraction(limit int64) float64 {
	// 128 MB 专用档：堆只拿 0.34，剩下的留给核心镜像、启动器和 QUIC 缓冲。
	// 这一档由 lowMemMode 决定（LOW_MEM=1 或 cgroup <= 160 MB），不看
	// limit 的具体数值，因为面板报的限额可能是 128M 也可能是 134217728+ε。
	if lowMemMode {
		fraction, _, _ := lowMemTier(limit)
		return fraction
	}
	switch {
	case limit >= 512<<20:
		return memFractionLarge
	case limit >= 256<<20:
		return memFractionNormal
	case limit >= 192<<20:
		return memFractionSmall
	case limit >= 176<<20:
		return memFractionTight
	default:
		return memFractionFloor
	}
}

// connCeilingFor sizes the accepted-connection ceiling against the same limit.
//
// Every accepted socket costs a goroutine (2 KiB stack, grows) plus two 4 KiB
// buffers, so the ceiling is really a memory setting wearing a concurrency name.
// 256 was chosen for a 256-512 MB box; on 128 MB that is ~4-6 MB of buffers plus
// the stacks, which is a quarter of what is left after the heap.
func connCeilingFor(limit int64) int {
	if lowMemMode {
		_, _, conns := lowMemTier(limit)
		return conns
	}
	switch {
	case limit <= 0:
		return 256
	case limit >= 512<<20:
		return 512
	case limit >= 256<<20:
		return 256
	case limit >= 192<<20:
		return 192
	case limit >= 176<<20:
		// 176-192 MB 是最后一段“宽裕”的区间，256 太大，128 太小。
		return 96
	default:
		return 48
	}
}

// The values tuneRuntime actually applied, recorded for diagMap.
// "low_mem=true" alone could not distinguish "profile engaged" from
// "profile wanted but cgroup unreadable, so nothing was set" -- which
// was the common failure. Zero mem_limit means no soft limit is set.
var (
	tunedCgroupLimit    int64
	tunedEffectiveLimit int64
	tunedMemLimit       int64
	tunedGOGC           int
	tunedGOMAXPROCS     int
	tunedConnLimit      int
)

// tuneRuntime applies the container's quota to the Go runtime. Explicit
// environment variables always win, so an operator can override either one.
func tuneRuntime() {
	// --- 128 MB profile, decided first ---
	//
	// Everything below reads lowMemMode (buffers, head limits, GC target), so it
	// has to be settled before the first allocation the profile cares about.
	limit := cgroupMemoryLimit()
	lowMemMode = lowMemWanted(limit)
	if lowMemMode {
		maxRequestHead = lowMemHeadLimit()
		maxBodyDrain = lowMemDrainLimit()
		relayHeadLimit = lowMemHeadLimit()
	}

	// The effective limit is what the tuning below is sized against.
	// LOW_MEM=1 exists for panels that expose no cgroup limit at all;
	// the old code then skipped GOMEMLIMIT/GOGC/CONN_LIMIT entirely
	// (each was gated on limit > 0), so the profile shrank the buffers
	// and nothing else. An explicit low-memory request with no readable
	// limit is sized as the 128 MB machine it claims to be.
	effective := limit
	if lowMemMode && effective == 0 {
		effective = 128 << 20
	}
	tunedCgroupLimit = limit
	tunedEffectiveLimit = effective

	// --- memory ---
	// Explicit knobs are read through bootEnvRaw, not
	// os.Getenv (hunt7 team07 P1): the classic launcher
	// setenvs its file-header GOMEMLIMIT/GOGC/GOMAXPROCS/
	// CONN_LIMIT into libc environ before dlopen, which the
	// Go runtime's exec-time snapshot never sees. Judging
	// "explicit" by os.Getenv alone silently overwrote all
	// four header knobs with tier values. A libc-only value
	// also has to be applied by hand below -- the runtime
	// never sized itself by it.
	tunedMemLimit = 0
	if cur := debug.SetMemoryLimit(-1); cur < 1<<62 {
		tunedMemLimit = cur
	}
	memApplied := false
	if raw := bootEnvRaw("GOMEMLIMIT"); raw != "" {
		if v, ok := parseGoMemLimit(raw); ok {
			memApplied = true
			if v < 0 { // off
				debug.SetMemoryLimit(1 << 62)
				tunedMemLimit = 0
			} else {
				debug.SetMemoryLimit(v)
				tunedMemLimit = v
			}
		} else {
			operatorWarnf("GOMEMLIMIT %q is not a size or off; using the tier value", raw)
			if effective == 0 {
				// Roomy, no tier to fall back to: clear
				// whatever the runtime applied from the
				// exec spelling instead of keeping a
				// refused soft limit (hunt9 team07 P3-4).
				debug.SetMemoryLimit(1 << 62)
				tunedMemLimit = 0
			}
		}
	}
	if !memApplied && effective > 0 {
		target := int64(float64(effective) * heapFraction(effective))
		if target > minHeapTarget {
			debug.SetMemoryLimit(target)
			tunedMemLimit = target
		}
	}

	// Deliberately does NOT touch GOGC on a roomy box.
	//
	// Raising it to 200 was measured on this box: peak RSS 126 -> 166 MB and
	// throughput 16.8k -> 15.0k req/s, i.e. worse on both counts. The idea that
	// "GOMEMLIMIT caps RSS so a laxer GC is free" does not survive measurement
	// -- the extra live heap costs cache locality. GOMEMLIMIT alone is what
	// keeps the process inside the container.
	//
	// The other direction is worth it on a small box, though: the default
	// GOGC=100 lets the heap double between cycles, which GOMEMLIMIT then has to
	// fight. A tighter target trades throughput for never touching the limit at
	// all. 128 MB is that case, but 30 overdid it: GC cycles ran ~3x as
	// often as default on the one core that also does TLS and QUIC. 50
	// (a cycle after ~22 MB of growth on a 43.5 MB heap) keeps most of
	// the headroom at roughly half the GC CPU.
	if tunedGOGC == 0 {
		tunedGOGC = 100
	}
	gogcApplied := false
	if raw := bootEnvRaw("GOGC"); raw != "" {
		if v, ok := parseGoGCPercent(raw); ok {
			// Apply, don't just record: a file-header GOGC
			// never reached the runtime (see memory above).
			debug.SetGCPercent(v)
			tunedGOGC = v
			gogcApplied = true
		} else {
			operatorWarnf("GOGC %q is not a positive number or off; using the tier value", raw)
			if !lowMemMode && (effective == 0 || effective >= 96<<20) {
				// Roomy rejected value: the runtime may
				// be running the launcher's rewritten
				// exec spelling (or GOGC=0's GC-every-
				// alloc); land the default explicitly.
				debug.SetGCPercent(100)
				tunedGOGC = 100
			}
		}
	}
	if gogcApplied {
		// explicit value landed; tier does not override
	} else if lowMemMode {
		_, gogc, _ := lowMemTier(effective)
		debug.SetGCPercent(gogc)
		tunedGOGC = gogc
	} else if effective > 0 && effective < 96<<20 {
		debug.SetGCPercent(50)
		tunedGOGC = 50
	}

	// --- connection ceiling ---
	//
	// rt0 reads CONN_LIMIT into app.connSem; when the environment did not set
	// one, adopt the value this function derived. Written as an environment
	// variable so the operator's own setting still wins by simply existing.
	raw := bootEnvRaw("CONN_LIMIT")
	connFromEnv := raw != ""
	if raw == "" {
		// Console-saved CONN_LIMIT: tuneRuntime runs before the
		// settings load, so read the sealed layer directly
		// (same direct read as LOW_MEM). The derived tier value
		// used to be published into the environ first and then
		// shadow the console value forever.
		raw = strings.TrimSpace(bootSettings()["CONN_LIMIT"])
	}
	if raw == "" {
		n := connCeilingFor(effective)
		_ = envSet("CONN_LIMIT", strconv.Itoa(n))
		noteSelfPublishedEnv("CONN_LIMIT", strconv.Itoa(n))
		tunedConnLimit = n
	} else if n, err := strconv.Atoi(raw); err == nil && n > 0 {
		if n > 4096 {
			n = 4096
		}
		// Publish the effective value for rt0's environ read,
		// recorded as self-published so the console field is
		// not panel-locked by our own write. A genuine panel
		// or classic file-header value already in the environ
		// is left untouched and stays panel-managed (the
		// header value lives only in libc environ, which is
		// why this checks connFromEnv, not os.Getenv).
		if !connFromEnv {
			_ = envSet("CONN_LIMIT", strconv.Itoa(n))
			noteSelfPublishedEnv("CONN_LIMIT", strconv.Itoa(n))
		}
		tunedConnLimit = n
	} else {
		// Typo fallback is the tier value, never a flat 256:
		// on a 128 MB box 256 connections is the OOM the tier
		// exists to prevent.
		n := connCeilingFor(effective)
		operatorWarnf("CONN_LIMIT %q is not a positive number; using the tier value %d", raw, n)
		_ = envSet("CONN_LIMIT", strconv.Itoa(n))
		noteSelfPublishedEnv("CONN_LIMIT", strconv.Itoa(n))
		tunedConnLimit = n
	}

	// --- CPU ---
	//
	// The quota is what the container may use; the host's core count is
	// irrelevant to it. Taking the quota directly, with no floor, is what makes
	// startup responsive again: a host given four cores was running the whole
	// init -- three inbounds, key generation, a self-signed certificate -- on
	// the two it had been handed by a floor meant for single-core allocations.
	//
	// An extra P on top of a single-core quota is still worth it: one blocked
	// goroutine (a syscall, a cgo call) would otherwise stall the scheduler,
	// and at a quota of one that is the whole machine.
	//
	// The 128 MB profile caps at exactly two Ps, quota or no quota. The
	// old code only declined to raise 1 to 2, so a panel that hid its
	// CPU quota got one P per host core -- dozens of mcache/GC-worker
	// sets thrashing a 1-core allocation. Two is the floor the paragraph
	// above argues for and the ceiling the memory budget allows; the
	// second P's mcache costs a few MB and buys back the QUIC/TLS
	// latency a single P spent in GC assist.
	procsApplied := false
	if raw := bootEnvRaw("GOMAXPROCS"); raw != "" {
		if v, ok := parseGoMaxProcs(raw); ok {
			// File-header value: the runtime never saw it.
			setMaxProcs(v)
			procsApplied = true
		} else {
			operatorWarnf("GOMAXPROCS %q is not a positive number; using the tier value", raw)
		}
	}
	if !procsApplied {
		var cores int
		if lowMemMode {
			cores = 2
		} else {
			cores = cgroupCPUQuota()
			if cores <= 0 {
				cores = hostProcs()
			}
			if cores < 2 {
				cores = 2
			}
			if cores > hostProcs() {
				cores = hostProcs()
			}
		}
		if cores > 0 {
			setMaxProcs(cores)
		}
	}
	tunedGOMAXPROCS = runtime.GOMAXPROCS(0)

	// Node V8 cap, cgroup-auto tier included (hunt7 team07
	// P2-3): the thin/offline Node launchers only warn on
	// explicit LOW_MEM=1, so the default 128MB shape (cgroup
	// auto) ran the Node host uncapped and unwarned, and a
	// substring check let a 4096 cap pose as capped. The
	// core knows the full lowMemMode decision; warn here
	// with the cap value parsed, not substring-matched.
	// tuneRuntime runs before stealthBoot blanks argv, so
	// cmdline still carries any execArgv cap.
	if lowMemMode {
		exe, _ := os.Executable()
		cmdline, _ := os.ReadFile("/proc/self/cmdline")
		if nodeV8CapWarningNeeded(true, filepath.Base(exe),
			bootEnvRaw("NODE_OPTIONS"),
			strings.ReplaceAll(string(cmdline), "\x00", " ")) {
			operatorWarnf("low-memory profile: Node host has no effective V8 heap cap; restart with NODE_OPTIONS=--max-old-space-size=32 (cap covers the JS heap only)")
		}
	}
}
func hostProcs() int {
	n := 1
	if v, ok := readFileTrim("/proc/cpuinfo"); ok {
		n = strings.Count(v, "processor\t:") + strings.Count(v, "processor :")
		if n < 1 {
			n = 1
		}
	}
	return n
}

func setMaxProcs(n int) { runtime.GOMAXPROCS(n) }

func main() {}
