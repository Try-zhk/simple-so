package main

import (
	"bytes"
	"fmt"
	box "github.com/sagernet/sing-box"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime_core/notifygate"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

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
