package main

// Manual node form + single-connector multiplexing.
//
// User ruling (2026-12-15): no automatic reachability judgement.
// The program cannot reliably discover whether the public ingress
// works (self-dialling its own IP:port may only prove NAT hairpin),
// so there is no sentinel, no verdict, no auto-cut: all three
// nodes run and publish by default, and the operator turns off
// per node what does not work (persisted NODE_TCP/NODE_UDP/
// NODE_WS switches). The panel entrance follows the tunnel
// switch: tunnel on = panel reachable through the same connector,
// tunnel off = direct only. Explicit tunnel off / OFFLINE still
// wins over everything. Publish address is the best candidate:
// manual NODE_HOST > panel allocation > egress candidate.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Connector restart backoff, jittered ±20% at use.
var reachConnectorBackoff = []time.Duration{
	time.Minute, 2 * time.Minute, 5 * time.Minute,
	15 * time.Minute, 30 * time.Minute, time.Hour,
}

type allocClass int

const (
	allocNone allocClass = iota
	allocPrivateOnly
	allocPublic
	allocHostname
)

func (a allocClass) String() string {
	switch a {
	case allocPrivateOnly:
		return "private-only"
	case allocPublic:
		return "public"
	case allocHostname:
		return "hostname"
	}
	return "none"
}

// argoRole: what the single connector is for. (The webhook
// panel+hook role died with the plain form: no webhook input
// ever reached deriveForm, so the role was unreachable.)
type argoRole int

const (
	roleOff argoRole = iota
	rolePanelOnly
	roleNodePanel
)

// labelCN is the operator-facing role wording (门内大白话);
// String() stays the short diag code.
func (r argoRole) labelCN() string {
	switch r {
	case rolePanelOnly:
		return "面板专用隧道"
	case roleNodePanel:
		return "节点+面板隧道"
	}
	return "隧道关"
}

func (r argoRole) String() string {
	switch r {
	case rolePanelOnly:
		return roleLabelSolo
	case roleNodePanel:
		return "node+panel"
	}
	return "off"
}

// --- settings parsing (illegal values never cut, never start) ---

func normNodeSwitch(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on":
		return "on"
	case "off":
		return "off"
	}
	return "auto"
}

func (s *runtimeState) envSourceLayer(key string) string {
	names := []string{key}
	names = append(names, envAliases[key]...)
	// Mirror lookupEnv/getEnv precedence exactly, or the label
	// lies about which layer supplied the effective value:
	// console-owned families + tombstones first, then the
	// environment across every spelling, then settings across
	// every spelling, then self-published/deferred values,
	// then compiled defaults.
	if _, ok := s.ownedSettingsValue(key); ok {
		return "console"
	}
	// One pass over the spellings collecting every layer's
	// hit, then decide in precedence order. (The old three
	// loops re-read the environ/snapshot/overrides per layer
	// and could label from a torn read if a save landed
	// between loops.)
	var envHit, consoleHit, deferred, defaultHit bool
	s.mu.RLock()
	overrides := make(map[string]string, len(names))
	for _, n := range names {
		if v, ok := s.envOverrides[n]; ok {
			overrides[n] = v
		}
	}
	s.mu.RUnlock()
	for _, n := range names {
		snapshot := s.environSnapshotHas(n)
		v := environValueOf(n)
		if v == "" && snapshot {
			// Scrubbed after the boot snapshot: the snapshot
			// copy in envOverrides is still the environ layer,
			// not a console setting.
			v = strings.TrimSpace(overrides[n])
		}
		if v != "" {
			if isSelfPublishedEnv(n, v) ||
				((n == "PUBLIC_HOST" || n == "ARGO_DOMAIN") &&
					tempRelayHostValue(v)) {
				deferred = true
			} else {
				envHit = true
			}
		}
		if !snapshot && strings.TrimSpace(overrides[n]) != "" {
			consoleHit = true
		}
		if raw, _ := buildDefaultValue(n); strings.TrimSpace(raw) != "" {
			defaultHit = true
		}
	}
	switch {
	case envHit:
		return "env"
	case consoleHit:
		return "console"
	case deferred:
		return "env"
	case defaultHit:
		return "default"
	}
	return ""
}

// tunnelIntent is the form-layer view of the one tunnel
// decision. It carries no independent semantics: requested,
// explicitOff and offline are projections of DecideTunnel over
// the single resolved-configuration reader. TUNNEL_MODE is
// never consulted.
type tunnelIntent struct {
	requested   bool
	explicitOff bool
	offline     bool
	// softOff: switch explicitly off, as distinct from the
	// OFFLINE_MODE / DISABLE_ARGO hard off.
	softOff bool
}

func (s *runtimeState) tunnelIntent() tunnelIntent {
	input := tunnelInputFromEnv(s.configValue, false)
	decision := DecideTunnel(input)
	return tunnelIntent{
		requested:   decision.Run,
		explicitOff: !decision.Run,
		offline:     input.HardOff,
		softOff:     !decision.Run && !input.HardOff,
	}
}

// --- allocation / ingress / egress ---

var allocCandidateKeys = []string{
	"SERVER_IP", "P_SERVER_IP", "ALLOCATION_IP", "PTERODACTYL_IP",
	"DOMAIN", "PUBLIC_DOMAIN", "CF_DOMAIN",
	"RAILWAY_PUBLIC_DOMAIN", "RENDER_EXTERNAL_HOSTNAME", "KOYEB_PUBLIC_DOMAIN",
	"ZEABUR_WEB_URL", "SPACE_HOST", "PUBLIC_IP", "NODE_IP",
}

func cleanAllocCandidate(v string) string {
	v = strings.TrimSpace(v)
	if idx := strings.Index(v, "://"); idx != -1 {
		v = v[idx+3:]
	}
	v = strings.SplitN(v, "/", 2)[0]
	if strings.HasPrefix(v, "[") && strings.Contains(v, "]") {
		v = v[1:strings.Index(v, "]")]
	} else if strings.Count(v, ":") == 1 {
		v = strings.SplitN(v, ":", 2)[0]
	}
	return strings.TrimSpace(v)
}

// classifyAlloc is pure: candidate values in, class + publishable
// candidate out. Relay hostname candidates are skipped (a name
// reachable *through* the relay is not this host's ingress).
func classifyAlloc(values []string, relayName string) (allocClass, string) {
	private := ""
	for _, raw := range values {
		v := cleanAllocCandidate(raw)
		if v == "" || v == "0.0.0.0" || v == "127.0.0.1" || strings.EqualFold(v, "localhost") {
			continue
		}
		if relayName != "" && strings.EqualFold(strings.TrimSuffix(v, "."), relayName) {
			continue
		}
		if ip := net.ParseIP(v); ip != nil {
			if !isNonPublicIP(ip) {
				return allocPublic, v
			}
			if private == "" {
				private = v
			}
			continue
		}
		if normalizeManualNodeHost(v) != "" {
			return allocHostname, v
		}
		if private == "" {
			private = v
		}
	}
	if private != "" {
		return allocPrivateOnly, private
	}
	return allocNone, ""
}

func (s *runtimeState) allocInfo() (allocClass, string) {
	values := make([]string, 0, len(allocCandidateKeys))
	for _, k := range allocCandidateKeys {
		values = append(values, s.getEnv(k, ""))
	}
	relay := strings.ToLower(strings.TrimSuffix(s.relayHost(), "."))
	return classifyAlloc(values, relay)
}

// ingressCandidate is the address direct nodes publish, best
// candidate first: manual NODE_HOST > public/hostname allocation
// > egress IP as candidate > cached detected address. Default-three
// ruling (2026-12-15): nodes publish by default and the operator
// turns off what does not work, so an egress-only deployment
// publishes the egress address as the candidate instead of
// withholding direct nodes; the console/TG wording says it is a
// candidate that may not be the ingress address.
// OFFLINE/private-manual exception: a typed private address, or a
// private allocation while offline, is publishable for LAN use
// (design-review M-13); non-offline private allocation is not.
func (s *runtimeState) ingressCandidate() string {
	if host := s.manualNodeHost(); host != "" {
		return host
	}
	class, cand := s.allocInfo()
	if class == allocPublic || class == allocHostname {
		return cand
	}
	r := s.reach()
	r.mu.Lock()
	egress := r.egress
	r.mu.Unlock()
	if egress != "" && normalizeManualNodeHost(egress) != "" {
		return egress
	}
	// Cached detected address last: it is a memo of an earlier
	// candidate, so a fresher egress/alloc/manual value must win
	// over it instead of the stale copy pinning the publish
	// address forever.
	s.mu.RLock()
	cached := strings.TrimSpace(s.serverIP)
	s.mu.RUnlock()
	if cached != "" {
		if ip := net.ParseIP(cached); ip == nil || !isPrivateIP(ip) {
			if normalizeManualNodeHost(cached) != "" {
				return cached
			}
		}
	}
	if class == allocPrivateOnly && s.tunnelIntent().offline {
		return cand
	}
	return ""
}

// egressIP feeds the exclusion set, the console one-click confirm
// and, since the default-three ruling, the publish candidate when
// nothing better exists. Never evidence. Offline: no query at
// all (DR-10).
func (s *runtimeState) egressIP() string {
	if s.tunnelIntent().offline {
		return ""
	}
	endpoints := []string{"https://api.ipify.org", "https://icanhazip.com"}
	if raw := strings.TrimSpace(s.getEnv("IP_LOOKUP_ENDPOINTS", "")); raw != "" {
		endpoints = nil
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' }) {
			if part = strings.TrimSpace(part); part != "" {
				endpoints = append(endpoints, part)
			}
		}
	}
	client := &http.Client{Timeout: 4 * time.Second}
	for _, ep := range endpoints {
		req, err := http.NewRequest("GET", ep, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "curl/7.88.1")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		_ = resp.Body.Close()
		if ip := strings.TrimSpace(string(b)); net.ParseIP(ip) != nil {
			return ip
		}
	}
	return ""
}

// --- form derivation (pure, manual switches only) ---

type reachFormInput struct {
	nodeTCP, nodeUDP string
	nodeWS           string
	intent           tunnelIntent
	ingress          string
	certOK           bool
	offlineForm      bool // offline launcher form: no connector exists
}

type reachForm struct {
	runTCP, runUDP, runWS      bool
	pubTCP, pubUDP, pubWS      bool
	role                       argoRole
	wantConnector              bool
	cutTCPReason, cutUDPReason string
	comboNote                  string
}

// deriveForm: auto/on both run (auto is the default-on spelling
// kept for persisted values); only an explicit off stops a node
// (the directCap/hy2Cap/webhook inputs were dead fields: plain
// form hardcoded cap=true, webhook=false, so every branch on
// them was unreachable). Tunnel on puts the panel on the same
// connector; tunnel off means direct panel only.
func deriveForm(in reachFormInput) reachForm {
	var f reachForm
	cut := func(node string) (bool, string) {
		if node == "off" {
			return false, "manual-off"
		}
		return true, ""
	}
	f.runTCP, f.cutTCPReason = cut(in.nodeTCP)
	f.runUDP, f.cutUDPReason = cut(in.nodeUDP)
	f.pubTCP = f.runTCP && in.ingress != ""
	f.pubUDP = f.runUDP && in.ingress != "" && in.certOK

	tunnelWanted := in.intent.requested || in.nodeWS == "on"
	switch {
	case in.intent.offline || in.intent.explicitOff || in.offlineForm:
		f.role = roleOff
		if in.offlineForm && tunnelWanted {
			f.comboNote = "offline-form"
		}
	case tunnelWanted && in.nodeWS != "off":
		f.role = roleNodePanel
		f.wantConnector = true
	case tunnelWanted:
		f.role = rolePanelOnly
		f.wantConnector = true
	default:
		f.role = roleOff
	}
	f.runWS = f.role == roleNodePanel && in.nodeWS != "off"
	f.pubWS = f.runWS
	return f
}

func isNonPublicIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsPrivate() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true
	}
	return false
}

func remoteIP(remote string) string {
	if h, _, err := net.SplitHostPort(remote); err == nil {
		return h
	}
	return clientKeyAddr(remote)
}

func backoffFor(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt >= len(reachConnectorBackoff) {
		attempt = len(reachConnectorBackoff) - 1
	}
	return reachConnectorBackoff[attempt]
}

// hardConnectorFailure is the watchdog-terminal subset of
// hardLinkFailure: retrying the same start cannot heal it.
// The config-refusal words (nodomain/notoken/nopair, I4)
// belong here for the same reason arch/libc do -- the
// connector refused on configuration, so the watchdog must
// not bounce it on the ladder; only a config change plus a
// manual press (manualConnectorRestartReason) restarts it.
func hardConnectorFailure(reason string) bool {
	switch reason {
	case "arch", "libc", "noexec", "cpu":
		return true
	}
	return false
}

// --- runtime state ---

type reachState struct {
	mu sync.Mutex
	// formApplyMu serialises applyForm's decision half
	// (sample, form/pair transition, driveConnector): two
	// concurrent applies used to interleave samples so the
	// older one could land last and invert the operator's
	// switch. The rebuild runs outside it (see applyForm).
	formApplyMu sync.Mutex

	egress   string // publish candidate when nothing better exists
	egressAt time.Time

	form           reachForm
	formInit       bool
	formGen        uint64
	started        bool // we started the connector via relay.want
	wantOffWritten bool
	// connectorMayRun: the connector is believed running (or was
	// wanted by the previous form), whoever started it. Clearing
	// the credential pair that was the only reason the tunnel
	// ran must still notify it off; started alone missed that
	// because a user-requested tunnel is launcher-owned and
	// never sets started (bug-hunt3 清凭据漏关).
	connectorMayRun bool
	// Credential-pair presence tracking: a set->unset transition
	// is the console clearing TUNNEL_SECRET/PUBLIC_HOST. Only
	// presence is kept, never the values.
	pairSeen bool
	pairSet  bool
	// pairClearedSticky stays true from a clear until a pair is
	// set again or the form wants the connector for another
	// reason; the thin manager consults it so a staggered
	// initial "on" cannot resurrect a just-cleared tunnel.
	pairClearedSticky bool

	// fixedFallback: a complete credential pair failed to
	// register this run, so the connector was restarted as a
	// quick tunnel (pair cleared from the environ only;
	// settings keep the pair and the next restart tries
	// fixed first again). republishConfiguredFixedHost must
	// not resurrect the dead pair behind the fallback.
	fixedFallback bool

	connectorAttempt int
	// sup is the single connector supervisor (group04):
	// all retry/fallback/probe policy lives there; the
	// watchdog below is only its adapter.
	sup              connectorSupervisor
	connectorDetail  string
	connectorProbeFn func() int
	netMgr           *netManager
	loopTicks        int
	// lastConnectorReason is the LINK_FAIL verdict the
	// previous watchdog tick saw: refused first-sighting
	// scheduling keys on the reason transition, not the
	// shared attempt counter other failures inflated.
	lastConnectorReason  string
	connectorNextTry     time.Time
	connectorStableSince time.Time
	// warmingSince: first watchdog tick that saw
	// LINK_FAIL=warming with no live tunnel. Warming had
	// no deadline: a connector wedged before registration
	// (or a launcher that died mid-start) left the node
	// unpublished and unretried forever.
	warmingSince time.Time
	engineBuilt  bool
	engineForm   reachForm // form of last successful engine build
	// engineFingerprint is the engine-affecting settings snapshot
	// at the last successful build (CHANNEL_*/DIRECT_ENABLE/
	// DISGUISE). A save whose rebuild was dropped behind a busy
	// claim (heying CHANNEL/DIRECT) leaves it stale, and the
	// periodic reconcile rebuilds instead of silently keeping
	// the old inbound set while the save reported success.
	engineFingerprint  string
	liveTCP, liveUDP   bool
	liveWS             bool
	engineErr          string
	rebuildPending     bool
	rebuildFailures    int
	nextRebuildRetry   time.Time
	heartbeatHealAt    time.Time
	heartbeatHealQueue bool
	// heartbeatHealAttempts counts consecutive heal rebuilds
	// that did not recover HY2; the cooldown follows the
	// backoff ladder instead of a fixed 30s, so a HY2 that
	// can never bind (port held by something else) does not
	// flap the whole engine every minute forever.
	heartbeatHealAttempts int
	// stopped latches when connectorLoop exits (rt1): pending
	// rebuilds, heartbeat sync and heal queueing all refuse
	// until the next connectorLoop entry (rt0) clears it.
	// loopGen keeps a slow old loop's exit from latching
	// stopped over a newer start.
	stopped bool
	loopGen int

	// Deferred connector drive (tunnel-origin console save):
	// while driveDeferred is set, driveConnector records the
	// relay.want action it would have written instead of
	// writing it, so the save response can flush through the
	// connector before the signal stops/restarts that same
	// connector (self-cut 502). drivePendingGen invalidates
	// timers from superseded saves; a newer deferred save
	// inherits the pending action and reschedules it after
	// its own response, a synchronous save that drives the
	// connector cancels it outright.
	driveDeferred      bool
	drivePendingAction string // "", "off", "on", "restart"
	// drivePendingDisrupt is captured at record time: an
	// "off" only disrupts when a connector may be carrying
	// the panel then; the double-insurance off an explicit
	// -off apply writes over an already-dead tunnel must not
	// turn an ordinary direct switch into an intermediate
	// page. Restart (incl. wedged on) always disrupts.
	drivePendingDisrupt bool
	drivePendingGen     uint64

	// test seams
	nowFn              func() time.Time
	connectorFn        func(on bool)
	connectorActionFn  func(action string)
	egressFn           func() string
	engineBuildFn      func() error
	rebuildRetryDelay  time.Duration
	rebuildMaxAttempts int
}

var reachInitMu sync.Mutex

// reach lazy-inits under its own mutex: callers may already hold
// s.mu (diagMap does), so s.mu here would self-deadlock.
func (s *runtimeState) reach() *reachState {
	reachInitMu.Lock()
	defer reachInitMu.Unlock()
	if s.reachSt == nil {
		s.reachSt = &reachState{}
	}
	return s.reachSt
}

func (r *reachState) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

// reachStopped reports the rt1 latch. The fast mirror
// covers the rt1 window before latchReachStopped runs
// (hunt9 team19 P2-1 window 2).
func (s *runtimeState) reachStopped() bool {
	if s.reachStoppedFast.Load() {
		return true
	}
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopped
}

// seedPairSample records the credential-pair presence at
// boot, before any console save can be the first sample.
// Without it, a clear that happened to be the first
// applyForm ever seen was indistinguishable from "never
// set" and wrote no off (first-sample race).
func (s *runtimeState) seedPairSample() {
	pairSet := s.relayPairSet()
	r := s.reach()
	r.mu.Lock()
	if !r.pairSeen {
		r.pairSeen = true
		r.pairSet = pairSet
	}
	r.mu.Unlock()
}

func (s *runtimeState) currentFormInput() reachFormInput {
	in := reachFormInput{
		nodeTCP: normNodeSwitch(s.getEnv("NODE_TCP", "")),
		nodeUDP: normNodeSwitch(s.getEnv("NODE_UDP", "")),
		nodeWS:  normNodeSwitch(s.getEnv("NODE_WS", "")),
		intent:  s.tunnelIntent(),
		ingress: s.ingressCandidate(),
	}
	s.mu.RLock()
	in.certOK = s.certPin != ""
	s.mu.RUnlock()
	in.offlineForm = s.offlineMode()
	return in
}

func (s *runtimeState) currentForm() reachForm {
	r := s.reach()
	r.mu.Lock()
	if r.formInit {
		f := r.form
		r.mu.Unlock()
		// Publish flags follow ingress/cert facts live, in both
		// directions: boot may derive before they exist, and an
		// address that later disappears must stop being published
		// (never an empty-address node).
		s.mu.RLock()
		certOK := s.certPin != ""
		s.mu.RUnlock()
		ingress := s.ingressCandidate()
		f.pubTCP = f.runTCP && ingress != ""
		f.pubUDP = f.runUDP && ingress != "" && certOK
		f.pubWS = f.runWS
		return f
	}
	r.mu.Unlock()
	f := deriveForm(s.currentFormInput())
	r.mu.Lock()
	if !r.formInit {
		r.form = f
		r.formInit = true
	}
	f = r.form
	r.mu.Unlock()
	return f
}

// connectorSoftOffBlocked: explicit tunnel off blocks connector
// start in every form (thin manager gate).
func (s *runtimeState) connectorSoftOffBlocked() bool {
	in := s.currentFormInput()
	if !in.intent.explicitOff || in.intent.offline {
		return false
	}
	return !deriveForm(in).wantConnector
}

// connectorInitialStart is the thin connector manager's boot
// decision: the derived form is the only gate, so the offline
// launcher form (no connector exists) never initial-starts one
// even when the tunnel switch itself is on.
func (s *runtimeState) connectorInitialStart() bool {
	return s.currentForm().wantConnector &&
		!s.tunnelIntent().offline && !s.connectorSoftOffBlocked()
}

// relayPairSet reports whether a fixed-tunnel credential pair
// (token and/or fixed hostname, as the console would show them)
// is configured. A running connector publishes its temporary
// hostname into PUBLIC_HOST; configuredRelayValue blanks that,
// so a quick tunnel alone does not count as a pair.
// relayPairComplete is the DecideTunnel pair fact: token AND
// fixed hostname. A half pair is a quick tunnel, so the
// supervisor must not report or trial it as fixed. Configured
// (console/settings) values are read, not the live environ the
// fallback path clears, so the episode fingerprint is stable.
func (s *runtimeState) relayPairComplete() bool {
	return s.configuredRelayValue("TUNNEL_SECRET") != "" &&
		relayHostCandidate(s.configuredRelayValue("PUBLIC_HOST"), false) != ""
}

func (s *runtimeState) relayPairSet() bool {
	// A temp hostname in any spelling is the running (or a
	// previous) connector's output, not a configured pair
	// half: configuredRelayValue blanks it by normalised
	// spelling, and relayHostCandidate judges the rest.
	return s.configuredRelayValue("TUNNEL_SECRET") != "" ||
		relayHostCandidate(s.configuredRelayValue("PUBLIC_HOST"), false) != ""
}

// linkConfigDeadReason reports the configuration verdicts the
// connector refuses to start on: fixed mode with an incomplete
// credential pair (nodomain/notoken/nopair). Since I4 they are
// in hardLinkFailure's publish list and hardConnectorFailure's
// watchdog-terminal list too; this helper remains the card/
// entrance spelling that names the missing half (guidance
// below) ahead of the generic hard-failure wording.
func linkConfigDeadReason(reason string) bool {
	switch reason {
	case "nodomain", "notoken", "nopair":
		return true
	}
	return false
}

// linkConfigDeadGuidance is the plain-words diagnosis + fix for
// a config-dead verdict (and off), so the console names the
// missing half instead of a bare reason word or "启动中".
func linkConfigDeadGuidance(reason string) string {
	switch reason {
	case "nodomain":
		return "固定隧道缺固定域名（nodomain）：已填凭据但没填固定域名，补齐固定域名成对，或清掉凭据走临时域名"
	case "notoken":
		return "固定隧道缺凭据（notoken）：已填固定域名但没填凭据，补齐隧道凭据成对，或清掉固定域名走临时域名"
	case "nopair":
		return "固定隧道缺凭据和固定域名（nopair）：两者补齐成对，或都清掉走临时域名"
	case "off":
		return "连接器已关闭（off）"
	}
	return ""
}

// relayPairCleared is the thin manager's resurrection gate: the
// pair was cleared in the console and nothing since has asked
// for the connector again.
func (s *runtimeState) relayPairCleared() bool {
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pairClearedSticky
}

// engineSettingsFingerprint snapshots the settings that change
// the engine's inbound set without necessarily changing the
// manual form. Values only; no secrets are in this key set.
func (s *runtimeState) engineSettingsFingerprint() string {
	var b strings.Builder
	// UDP gate keys included: the overlay wrap decision
	// reads the installed plan's diversion boolean at
	// listener build, so a hot UDP_MASK-off / UDP_GAME-on
	// save that does
	// not rebuild leaves the responder unwrapped (gate
	//热开失效) until restart.
	for _, k := range []string{"CHANNEL_MODE", "CHANNEL_PROTOCOL",
		"DIRECT_ENABLE", "DISGUISE",
		"UDP_MASK", "HY2_OBFS", "UDP_GAME"} {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(strings.TrimSpace(s.getEnv(k, "")))
		b.WriteByte('\n')
	}
	return b.String()
}

// heartbeatListening reports whether the standalone UDP game
// heartbeat currently owns the HY2 port.
func (s *runtimeState) heartbeatListening() bool {
	h := s.heartbeat()
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conn != nil && s.hy2Port > 0 && h.port == s.hy2Port
}

// recordRebuildFailure schedules the periodic reconcile retry
// with the same backoff ladder as the connector watchdog, so a
// permanently failing build flaps at most once per rung instead
// of every minute, and a transient failure still self-heals
// without the operator re-saving (an unchanged re-save is a
// no-op in adminSave and never re-applied the form).
func (s *runtimeState) recordRebuildFailure() {
	r := s.reach()
	r.mu.Lock()
	r.rebuildFailures++
	r.nextRebuildRetry = r.now().Add(backoffFor(r.rebuildFailures - 1))
	r.mu.Unlock()
}

func (s *runtimeState) recordRebuildSuccess() {
	r := s.reach()
	r.mu.Lock()
	r.rebuildFailures = 0
	r.nextRebuildRetry = time.Time{}
	r.mu.Unlock()
}

// applyForm recomputes the manual form and drives
// engine/connector/subscription. No judgement, no rate limiting:
// the operator's switch is the only input.
//
// Serialisation: the decision half (sample input, form/pair
// transition, driveConnector, rebuild decision) runs under
// formApplyMu, so two concurrent applies cannot interleave
// samples and land the older one last. The rebuild itself
// runs outside the lock: a form change that lands mid-build
// must be recorded (formGen bump) for rebuildClaimed's
// superseded loop to pick up, not queued behind the build
// it supersedes -- holding the lock across the build
// deadlocked exactly that path.
// rebuildOutcome is what one applyForm's engine rebuild
// actually did, so a console save can answer honestly
// instead of saved=1 over a failed/queued build.
type rebuildOutcome int

const (
	rebuildNone rebuildOutcome = iota
	rebuildOK
	rebuildFailed
	rebuildQueued
)

func (s *runtimeState) applyForm(manual bool) reachForm {
	f, _ := s.applyFormOutcome(manual)
	return f
}

func (s *runtimeState) applyFormOutcome(manual bool) (reachForm, rebuildOutcome) {
	return s.applyFormOutcomeHeal(manual, false)
}

// applyFormOutcomeHeal is applyFormOutcome with the manual
// connector heal optionally suppressed: a console save that
// already signalled the connector itself (toggle on,
// credential restart, hard-off release) still re-applies the
// form, but must not signal a second on/restart for the same
// press.
func (s *runtimeState) applyFormOutcomeHeal(manual bool, suppressHeal bool) (reachForm, rebuildOutcome) {
	if s.reachStopped() {
		// rt1 latch: a late console save / watchdog apply must
		// not drive the connector or rebuild behind a stopped
		// runtime (driveConnector had no stopped check).
		return s.currentForm(), rebuildNone
	}
	r := s.reach()
	r.formApplyMu.Lock()
	if s.reachStopped() {
		// Queued behind formApplyMu while rt1 latched: the
		// entry check above already passed (team19 P2-2).
		r.formApplyMu.Unlock()
		return s.currentForm(), rebuildNone
	}
	in := s.currentFormInput()
	f := deriveForm(in)
	// Credential-pair transition, sampled on every apply: the
	// console save that clears the pair calls applyForm after
	// persisting, and that is the one moment the clear is
	// visible as a transition. First sample only seeds.
	pairSet := s.relayPairSet()
	r.mu.Lock()
	prev := r.form
	hadPrev := r.formInit
	changed := !hadPrev || prev != f
	if changed {
		r.form = f
		r.formInit = true
		r.formGen++
	}
	gen := r.formGen
	if changed {
		// A form change is a new situation for HY2; the
		// heal backoff starts over.
		r.heartbeatHealAttempts = 0
		r.heartbeatHealAt = time.Time{}
	}
	pairCleared := r.pairSeen && r.pairSet && !pairSet
	r.pairSeen = true
	r.pairSet = pairSet
	if pairSet || f.wantConnector && in.intent.requested {
		r.pairClearedSticky = false
	}
	if pairCleared {
		r.pairClearedSticky = true
	}
	r.mu.Unlock()
	// UDP ownership follows the form transition immediately
	// (provisional reservation / game-only), so a watcher tick
	// during the rebuild cannot bind against the incoming HY2.
	// No-op when the deciding facts are unchanged.
	s.refreshUDPPlan()
	s.watchUDPHeartbeat()
	// The connector is driven even when the form is unchanged:
	// clearing the pair while NODE_WS=on keeps the same form
	// (fixed -> quick is a connector restart, not a form
	// change), and clearing it as the tunnel's only reason
	// flips the form to roleOff, where the old code wrote
	// nothing because the launcher-owned connector never set
	// started -- the old token/domain stayed online behind a
	// roleOff tunnel gate that lets everything through.
	s.driveConnector(f, in, pairCleared, manual, suppressHeal)
	// A hot settings change that does not move the form
	// (heying CHANNEL_*/DIRECT_ENABLE with nodes already
	// off) still changes the inbound set; if its rebuild
	// was dropped behind a busy claim, rebuild here and
	// in the periodic reconcile instead of dropping it.
	//
	// The WS leg compares EFFECTIVE inbounds, not the raw
	// runWS flag: in-ws is resident whenever the form runs
	// WS (effectiveWSInbound), so a tunnel transition alone
	// changes no inbound and never rebuilds the engine;
	// only a form flip does. Against a
	// built engine the actual liveWS is the baseline;
	// before any build, the previous form's effective WS
	// under current tunnel facts is.
	r.mu.Lock()
	engineBuilt, liveWS := r.engineBuilt, r.liveWS
	r.mu.Unlock()
	effWS := s.effectiveWSInbound(f)
	prevEffWS := s.effectiveWSInbound(prev)
	if engineBuilt {
		prevEffWS = liveWS
	}
	rebuild := s.engineSettingsStale() ||
		changed && (!hadPrev || prev.runTCP != f.runTCP ||
			prev.runUDP != f.runUDP || prevEffWS != effWS) ||
		engineBuilt && prevEffWS != effWS
	r.formApplyMu.Unlock()

	outcome := rebuildNone
	if rebuild {
		// HY2 taking the UDP port back: release the
		// standalone heartbeat socket before the engine
		// rebuild binds it. rebuildClaimed repeats this
		// immediately before every build attempt, which
		// is what closes the stale-want race (a watcher
		// tick that computed want=true before the flip
		// and binds after this stop but before the
		// queued rebuild).
		if f.runUDP {
			s.stopUDPHeartbeat()
		}
		outcome = s.rebuildEngineDesired(prev, gen, in)
	}
	if changed {
		go s.refreshSubscription()
	}
	s.syncUDPHeartbeat()
	return f, outcome
}

// effectiveWSInbound reports whether form f's WS node is built
// as a resident engine inbound: runWS alone decides (plus the
// hard tunnel disable); tunnel registration never adds or
// removes the inbound.
func (s *runtimeState) effectiveWSInbound(f reachForm) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return vmessInboundResident(f.runWS, s.disableArgo)
}

// engineSettingsStale reports whether the running engine was
// built from different engine-affecting settings than the
// current ones. Before the first build there is nothing stale:
// the boot build reads current settings.
func (s *runtimeState) engineSettingsStale() bool {
	r := s.reach()
	r.mu.Lock()
	built, fp := r.engineBuilt, r.engineFingerprint
	r.mu.Unlock()
	return built && fp != s.engineSettingsFingerprint()
}

// relayDecisionMu serialises every relay.want writer's
// decision+write as one step: console save (applyForm /
// applyRelayToggle), node restart and the connector
// watchdog. writeRelayWant alone was locked, but the
// decision sampled before it was not, so a watchdog "on"
// sampled before a save's "off" could land after it and
// invert the operator's switch with no self-heal.
var relayDecisionMu sync.Mutex

// connectorSignalOpts carries the per-caller bookkeeping that
// legitimately differs between signal paths; the signalling
// sequence itself lives only in signalConnector.
type connectorSignalOpts struct {
	// deferrable: record in an open response-first window
	// instead of writing (a tunnel-origin save must not cut
	// its own response). The delayed node restart is the one
	// non-deferrable path: it already waited and revalidated.
	deferrable bool
	// recordOnly: only merge into the pending deferred slot,
	// never write (WS-restart record inside an open window;
	// a closed window must stay silent, not write at once).
	recordOnly bool
	// Captured test hooks (nil in production, and on paths
	// that never honoured them: toggle, delayed restart).
	hook        func(on bool)
	actionHook  func(action string)
	onDeferred  func() // action recorded, not written
	beforeWrite func() // immediately before the write attempt
}

// signalConnector is the single entry for every connector
// signal -- form drive, console toggle, delayed node restart,
// watchdog -- owning the one sequence: record deferred, else
// test hook, else beforeWrite, else writeRelayWant (the
// physical single writer). Writing callers hold
// relayDecisionMu so decision+write stay atomic; their gates
// (stopped latch, explicit/hard off, role) stay with them, as
// those gates also guard their other side effects. recordOnly
// writes nothing and needs no decision lock. attempted=false
// means recorded/hook-consumed; else err is the write result.
func (s *runtimeState) signalConnector(action string, opts connectorSignalOpts) (attempted bool, err error) {
	if opts.recordOnly {
		s.recordDeferredConnectorDrive(action)
		return false, nil
	}
	if opts.deferrable && s.recordDeferredConnectorDrive(action) {
		if opts.onDeferred != nil {
			opts.onDeferred()
		}
		return false, nil
	}
	if opts.actionHook != nil {
		opts.actionHook(action)
		return false, nil
	}
	if opts.hook != nil {
		opts.hook(action != "off")
		return false, nil
	}
	if opts.beforeWrite != nil {
		opts.beforeWrite()
	}
	return true, s.writeRelayWant(action)
}

// --- deferred connector drive (response-first save) ---

// beginDeferredConnectorDrive opens a deferral window for
// one tunnel-origin console save and returns its
// generation. A pending action from an earlier save is
// inherited, not dropped: this save's timer (scheduled
// after its own response flushes) becomes the one that
// executes it, and the earlier timer is invalidated by
// the generation bump so it cannot fire mid-save and cut
// this save's response.
func (s *runtimeState) beginDeferredConnectorDrive() uint64 {
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.drivePendingGen++
	r.driveDeferred = true
	return r.drivePendingGen
}

// connectorOnWouldRestart reports whether an "on" signal
// would restart a connector that may still be carrying the
// panel (the wedged shape: process running, verdict
// non-empty, hostname still configured -- the thin manager
// converts that duplicate on into a restart, classic alike).
// Such an on is disruptive exactly like a restart: classifying
// it as a harmless start answered a 303 back to the entrance
// the restart then cut (502). A fresh start is not disruptive:
// no verdict (healthy/no-op or never started), or off with the
// link already down (the heal-off / toggle-on start).
func (s *runtimeState) connectorOnWouldRestart() bool {
	return s.linkFailure() != "" && s.connectorMayCarryPanel()
}

// connectorMayCarryPanel reports whether a connector may be
// carrying this panel right now: a configured/published name
// plus a live flag, or a non-off verdict over that name (the
// wedged/starting shape). Domain residue with verdict off
// and the link down carries nothing.
func (s *runtimeState) connectorMayCarryPanel() bool {
	reason := s.linkFailure()
	s.mu.RLock()
	up, domain := s.tunnelUp, s.argoDomain
	s.mu.RUnlock()
	if domain == "" {
		return false
	}
	return up || (reason != "" && reason != "off")
}

// recordDeferredConnectorDrive merges one relay.want action
// into the pending slot. Restart dominates (it also starts
// a stopped connector); otherwise the latest specific
// action wins. A wedged "on" is recorded as the restart it
// will actually perform, so every caller's disruptive
// classification (off/restart -- /save and /reach alike)
// covers it with no second rule to drift. Returns false
// when no deferral window is open and the caller must drive
// synchronously.
func (s *runtimeState) recordDeferredConnectorDrive(action string) bool {
	disrupt := action == "restart"
	if action == "on" && s.connectorOnWouldRestart() {
		action = "restart"
		disrupt = true
	}
	if action == "off" && s.connectorMayCarryPanel() {
		disrupt = true
	}
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.driveDeferred {
		return false
	}
	// Classification follows the final pending action
	// (P2-10): a disruptive off superseded by an on in the
	// same window must not leave its intermediate-page
	// classification stuck on the on. Only a restart that
	// dominates (and so is not replaced) keeps its own.
	if action == "restart" || r.drivePendingAction != "restart" {
		r.drivePendingAction = action
		r.drivePendingDisrupt = disrupt
	}
	return true
}

// pendingDeferredConnectorDrive reports the recorded action
// ("" = nothing will be signalled) without consuming it.
func (s *runtimeState) pendingDeferredConnectorDrive() string {
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.drivePendingAction
}

// pendingDeferredConnectorDisrupt is the one disruptive
// classification for a deferred window, judged by the pending
// signal itself (never by re-deriving what the press "should"
// do): a restart, a wedged on (recorded as restart), or an
// off over a connector that may carry the panel stops or
// bounces the entrance the response travels, so the answer
// must be the 200 intermediate page. An inherited pending
// action from an earlier save classifies the same way, which
// is what keeps a heal-restart recorded by an unrelated node
// switch from hiding behind a 303.
func (s *runtimeState) pendingDeferredConnectorDisrupt() bool {
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.drivePendingAction != "" && r.drivePendingDisrupt
}

// cancelDeferredConnectorDrive drops any pending action and
// closes the window: a synchronous save that is about to
// drive the connector itself has taken over the final
// state, and the older timer must not re-drive afterwards.
func (s *runtimeState) cancelDeferredConnectorDrive() {
	r := s.reach()
	r.mu.Lock()
	r.drivePendingGen++
	r.driveDeferred = false
	r.drivePendingAction = ""
	r.drivePendingDisrupt = false
	r.mu.Unlock()
}

// executeDeferredConnectorDrive runs one deferred action
// after the save response has flushed. The action is
// revalidated against current settings: an intervening
// change that was not itself a driving save (environment
// flip, reconcile) must not be inverted by a stale
// recorded action, while a recorded restart still
// restarts onto the newest credentials.
func (s *runtimeState) executeDeferredConnectorDrive(gen uint64) {
	r := s.reach()
	r.mu.Lock()
	if r.drivePendingGen != gen || !r.driveDeferred {
		r.mu.Unlock()
		return // superseded or already taken over
	}
	action := r.drivePendingAction
	r.driveDeferred = false
	r.drivePendingAction = ""
	r.drivePendingDisrupt = false
	r.mu.Unlock()
	if action == "" {
		return
	}
	in := s.currentFormInput()
	f := deriveForm(in)
	switch {
	case in.intent.offline || in.intent.explicitOff || !f.wantConnector:
		s.applyRelayToggle(false, false)
	case action == "restart":
		s.applyRelayToggle(true, true)
	default: // "on", or a stale "off" the settings no longer ask for
		s.applyRelayToggle(true, false)
	}
}

// manualConnectorRestartReason reports whether a LINK_FAIL
// verdict earns a connector restart on a manual save/apply:
// warming that never connected, stopped/download/refused,
// and every hard failure (arch/libc/noexec/cpu/manifest/
// load/start, plus the config-refusal words nodomain/
// notoken/nopair -- after the operator fixes the pair the
// stale refusal word is exactly what the press must clear).
// The watchdog retries some of these on a long
// ladder and terminal hard failures never; an operator
// pressing 应用/保存 is the rescue either way, and used to
// signal nothing at all for every reason except off.
// Empty/unknown verdicts keep the watchdog's warming clock
// (no verdict, no bounce), and off keeps its "on" heal.
func manualConnectorRestartReason(reason string) bool {
	return reason == "warming" ||
		(hardLinkFailure(reason) && reason != "off")
}

// connectorHealSignalReason reports whether a manual apply
// in this verdict state signals the connector at all (the
// off "on" heal or a restart heal). adminSave uses it to
// decide whether a synchronous heal save takes over from a
// pending deferred signal.
func connectorHealSignalReason(reason string) bool {
	return reason == "off" || manualConnectorRestartReason(reason)
}

// driveConnector drives the connector toward form f.
// manual marks an operator-initiated apply (console save /
// node apply): it may force the LINK_FAIL=off heal below
// immediately instead of waiting out the watchdog ladder,
// and it restarts a warming/stopped/hard-failed connector
// instead of leaving the press without any signal.
// suppressHeal marks a save that already signalled the
// connector itself, so the form re-apply does not signal
// twice for one press.
func (s *runtimeState) driveConnector(f reachForm, in reachFormInput, pairCleared bool, manual bool, suppressHeal bool) {
	relayDecisionMu.Lock()
	defer relayDecisionMu.Unlock()
	if s.reachStopped() && !in.intent.offline && !in.intent.explicitOff {
		return // rt1 latched while queued on relayDecisionMu
	}
	r := s.reach()
	r.mu.Lock()
	hook := r.connectorFn
	actionHook := r.connectorActionFn
	r.mu.Unlock()
	drive := func(action string) {
		// Bookkeeping in the caller still runs synchronously;
		// only the relay.want write (and the disableArgo clear
		// that pairs with an on/restart) waits for the
		// deferred executor in a response-first window.
		s.signalConnector(action, connectorSignalOpts{
			deferrable: true,
			hook:       hook,
			actionHook: actionHook,
			beforeWrite: func() {
				if action != "off" {
					s.mu.Lock()
					s.disableArgo = false
					s.mu.Unlock()
				}
			},
		})
	}
	// healOff re-asserts a LINK_FAIL=off verdict: the form wants a
	// connector, nothing hard-off forbids it, yet the
	// launcher verdict says off (stale off from an earlier
	// toggle, a low-memory skip, a dead connector). The
	// requested branch used to early-return as
	// launcher-owned and the NODE_WS branch was gated by
	// the started flag, so pressing 应用 did nothing and
	// the card sat at 等连接器连通 forever. Re-assert "on"
	// on the watchdog ladder; a manual apply forces it now
	// but still arms the ladder so the watchdog does not
	// immediately duplicate the signal.
	healOff := func() {
		if suppressHeal || s.linkFailure() != "off" {
			return
		}
		r.mu.Lock()
		now := r.now()
		if !manual && now.Before(r.connectorNextTry) {
			r.mu.Unlock()
			return
		}
		r.connectorAttempt++
		r.connectorNextTry = now.Add(backoffFor(r.connectorAttempt))
		if manual {
			r.sup.manualReset(now)
			r.fixedFallback = false
		}
		r.started = true
		r.connectorMayRun = true
		r.mu.Unlock()
		s.republishConfiguredFixedHost()
		drive("on")
	}
	// healRestart is the manual-press rescue for the other
	// dead verdicts: warming with no live tunnel, stopped,
	// download, refused and the hard failures. "restart",
	// not "on": stopped is also the wedged shape (connector
	// process still running, hostname gone) where a classic
	// launcher's "on" early-returns on its running flag, and
	// for a connector that is simply down restart is the
	// same fresh start. Warming over a live tunnel is a
	// registered link (the name was assigned), never bounced;
	// a hard verdict outranks a stale tunnelUp flag. The
	// ladder is armed like healOff so the watchdog does not
	// immediately duplicate the signal -- refused keeps its
	// long rung. The signal itself goes through drive(), so
	// a tunnel-origin save still records it response-first
	// and cannot cut its own answer.
	healRestart := func() bool {
		if !manual || suppressHeal {
			return false
		}
		reason := s.linkFailure()
		if !manualConnectorRestartReason(reason) {
			return false
		}
		if reason == "warming" && s.tunnelLiveNow() {
			// Warming over a live (temporary-host) link is
			// registered; warming over a fixed hostname
			// with a stale up flag is not, and the manual
			// press is its rescue.
			return false
		}
		r.mu.Lock()
		now := r.now()
		r.connectorAttempt++
		r.connectorNextTry = now.Add(backoffFor(r.connectorAttempt))
		if reason == "refused" &&
			r.connectorNextTry.Before(now.Add(15*time.Minute)) {
			r.connectorNextTry = now.Add(15 * time.Minute)
		}
		// Fresh registration clock: the restart just asked
		// for is the new warming episode's start.
		r.warmingSince = now
		// Manual press = fresh supervisor episode: retry
		// fixed first, probe may run once more.
		r.sup.manualReset(now)
		r.fixedFallback = false
		r.started = true
		r.connectorMayRun = true
		r.mu.Unlock()
		s.republishConfiguredFixedHost()
		drive("restart")
		return true
	}
	if in.intent.offline || in.intent.explicitOff {
		// Explicit off wins: write want-off once (double insurance
		// against an old classic launcher) and mark core state.
		r.mu.Lock()
		already := r.wantOffWritten
		r.wantOffWritten = true
		wasStarted := r.started || r.connectorMayRun
		r.started = false
		r.connectorMayRun = false
		r.mu.Unlock()
		if !already || wasStarted {
			drive("off")
		}
		s.mu.Lock()
		s.disableArgo = true
		s.tunnelUp = false
		s.linkGen++
		s.mu.Unlock()
		return
	}
	r.mu.Lock()
	r.wantOffWritten = false
	r.mu.Unlock()
	if f.wantConnector {
		r.mu.Lock()
		r.connectorMayRun = true
		r.mu.Unlock()
		if pairCleared {
			// The fixed pair was cleared and the form still
			// wants a connector (default three-node form,
			// explicit switch, or NODE_WS=on): restart it
			// onto the quick tunnel. Without this the old
			// fixed token/domain stayed online indefinitely.
			// The stale fixed domain must not be adopted
			// back while the quick one registers.
			// Clear the live environ pair too: a refresh
			// racing this transition must not re-adopt the
			// dead fixed hostname from the environ residue
			// republishConfiguredFixedHost mirrored there.
			publishRelayEnv(map[string]string{
				"TUNNEL_SECRET": "",
				"PUBLIC_HOST":   "",
			})
			s.mu.Lock()
			s.tunnelUp = false
			s.argoDomain = ""
			s.tunnelHost = ""
			s.linkGen++
			s.mu.Unlock()
			drive("restart")
			go s.refreshSubscription()
			return
		}
		if in.intent.requested {
			// User-requested tunnel is owned by the
			// launcher/thin manager; don't rewrite relay.want
			// -- unless the verdict says the connector is
			// dead (off, or a manual press over warming/
			// stopped/hard failure) while the form wants it
			// and no hard off forbids it: then nobody owns
			// the restart and the tunnel stays dead until
			// re-asserted.
			if !healRestart() {
				healOff()
			}
			return
		}
		// NODE_WS=on asked for the tunnel: start it ourselves.
		// A manual press over a dead verdict restarts instead
		// of "on" even on the first start we drive: the
		// connector may be wedged behind a launcher that
		// no-ops "on" while it believes it is running.
		if healRestart() {
			return
		}
		r.mu.Lock()
		already := r.started
		if !already {
			r.started = true
			r.connectorNextTry = r.now().Add(backoffFor(r.connectorAttempt))
		}
		r.mu.Unlock()
		if !already {
			drive("on")
		} else {
			// Already started once, but the verdict fell
			// back to off: the started flag alone used to
			// make every later apply a no-op.
			healOff()
		}
		return
	}
	// Form wants no connector. Notify off whenever one may be
	// running, whoever started it -- not only when we started
	// it via NODE_WS. This is the clear-the-pair path (and any
	// other want->off transition): silence here left the old
	// connector online with the tunnel gate in roleOff.
	r.mu.Lock()
	mayRun := r.started || r.connectorMayRun
	r.started = false
	r.connectorMayRun = false
	r.mu.Unlock()
	if mayRun || pairCleared {
		drive("off")
		s.mu.Lock()
		s.disableArgo = true
		s.tunnelUp = false
		s.linkGen++
		if pairCleared {
			// The cleared pair's domain is dead credential
			// residue; keeping it lets a later LINK_FAIL
			// clear resurrect a node nobody configured.
			s.argoDomain = ""
			s.tunnelHost = ""
		}
		s.mu.Unlock()
		go s.refreshSubscription()
	}
}

// rebuildEngineDesired reports what the rebuild did:
// rebuildOK/Failed when it ran synchronously under the
// claim, rebuildQueued when the claim was busy and a
// coalesced retry will build the latest form, rebuildNone
// when there is no engine to rebuild (or rt1 latched).
func (s *runtimeState) rebuildEngineDesired(prevForm reachForm, gen uint64, in reachFormInput) rebuildOutcome {
	if s.reachStopped() {
		return rebuildNone // rt1: never build an engine behind a stopped runtime
	}
	r := s.reach()
	r.mu.Lock()
	buildFn := r.engineBuildFn
	delay := r.rebuildRetryDelay
	maxAttempts := r.rebuildMaxAttempts
	r.mu.Unlock()
	if delay <= 0 {
		delay = 2 * time.Second
	}
	if maxAttempts <= 0 {
		maxAttempts = 30
	}
	if buildFn == nil {
		s.mu.RLock()
		hasEngine := s.boxInst != nil
		s.mu.RUnlock()
		if !hasEngine {
			return rebuildNone
		}
	}
	if !s.claimEngineRebuild() {
		r.mu.Lock()
		if r.rebuildPending {
			r.mu.Unlock()
			return rebuildQueued // one coalesced retry already queued; it builds latest
		}
		r.rebuildPending = true
		r.mu.Unlock()
		go func() {
			defer func() {
				r.mu.Lock()
				r.rebuildPending = false
				r.mu.Unlock()
			}()
			for attempt := 0; attempt < maxAttempts; attempt++ {
				time.Sleep(delay)
				if s.reachStopped() {
					return // pending rebuild dies with rt1
				}
				if s.claimEngineRebuild() {
					// Fresh generation/input at claim time: a stale
					// prevForm/in must not resurrect an old intent
					// (e.g. relay.want on after explicit off).
					r.mu.Lock()
					genNow := r.formGen
					r.mu.Unlock()
					s.rebuildClaimed(prevForm, genNow, s.currentFormInput())
					return
				}
			}
			s.rebuildExhausted(prevForm)
		}()
		return rebuildQueued
	}
	if err := s.rebuildClaimed(prevForm, gen, in); err != nil {
		return rebuildFailed
	}
	return rebuildOK
}

// rebuildExhausted: claim never freed within the bound. Say so
// (engineErr + banner), roll desired back to what the engine
// actually runs when there is one, and re-drive connector
// from fresh input so no stale intent is written. The next
// applyForm re-derives from settings and retries the switch.
func (s *runtimeState) rebuildExhausted(prevForm reachForm) {
	r := s.reach()
	r.mu.Lock()
	built := r.engineBuilt
	engineForm := r.engineForm
	if built {
		r.form = engineForm
		r.formInit = true
		r.formGen++
	}
	r.engineErr = "rebuild-exhausted"
	r.mu.Unlock()
	debugf("engine rebuild retry exhausted; desired rolled back, engine unchanged")
	// Desired form now diverges from settings; schedule the
	// periodic reconcile retry instead of waiting for a
	// re-save that adminSave would treat as unchanged.
	s.recordRebuildFailure()
	if built {
		s.driveConnector(engineForm, s.currentFormInput(), false, false, false)
	}
	s.syncUDPHeartbeat()
	go s.refreshSubscription()
}

// rebuildClaimed runs with the claim held and releases it. The
// generation participates for real: each build snapshots formGen,
// and a desired form that changed during the build is rebuilt
// under the same claim (bounded), instead of being coalesced
// into a pending retry nobody runs. A failed build never rolls
// back over a newer desired form. The returned error is the
// desired-form build failure (nil on success), so callers
// that answer an operator save can report it honestly
// instead of a false saved=1.
func (s *runtimeState) rebuildClaimed(prevForm reachForm, gen uint64, in reachFormInput) error {
	defer func() {
		s.mu.Lock()
		s.engineRebuildBusy = false
		s.mu.Unlock()
		// Converge the heartbeat after the claim is released:
		// udpHeartbeatWanted refuses while a rebuild is busy,
		// so syncing inside the claim would leave a degraded
		// HY2 port ownerless until the watcher tick, and a
		// recovered HY2 must not leave the heartbeat bound.
		s.syncUDPHeartbeat()
	}()
	r := s.reach()
	for loop := 0; ; loop++ {
		if s.reachStopped() {
			return fmt.Errorf("engine rebuild stopped")
		}
		r.mu.Lock()
		buildFn := r.engineBuildFn
		genAtBuild := r.formGen
		desired := r.form
		rollback := prevForm
		if r.engineBuilt {
			rollback = r.engineForm
		} else if gen != genAtBuild {
			// Stale caller and nothing built yet: the current
			// desired form is the only honest rollback target.
			rollback = desired
		}
		r.mu.Unlock()
		s.syncArgoInboundLive()
		// Unified heartbeat收口: every engine build that wants
		// HY2 first releases the standalone heartbeat socket,
		// immediately before binding -- not only the applyForm
		// path. Console UDP restart, tunnel-inbound rebuilds
		// and queued form switches all funnel through a build;
		// a heartbeat bound by a stale-want watcher tick after
		// applyForm's stop must not steal the port here and
		// degrade HY2 permanently.
		if desired.runUDP {
			s.stopUDPHeartbeat()
		}
		fpAtBuild := s.engineSettingsFingerprint()
		build := buildFn
		if build == nil {
			build = s.startEmbeddedEngine
		}
		err := build()
		r.mu.Lock()
		newerForm := r.form
		genNow := r.formGen
		r.mu.Unlock()
		// Superseded only matters when the newer desired form
		// actually changes the inbound set; a publish-flag-only
		// generation bump must not rebuild the engine again.
		// The WS leg is effective-inbound based: the inbound
		// is resident under runWS, so only a form flip that
		// changes runWS forces a second build.
		superseded := genNow != genAtBuild &&
			(newerForm.runTCP != desired.runTCP ||
				newerForm.runUDP != desired.runUDP ||
				s.effectiveWSInbound(newerForm) != s.effectiveWSInbound(desired))
		if s.engineSettingsFingerprint() != fpAtBuild {
			// Engine-affecting settings changed mid-build:
			// noteEngineBuilt captured the new fingerprint
			// for inbounds built from the old one. Restore
			// the at-build fingerprint so staleness is
			// visible and the loop/reconcile rebuilds.
			r.mu.Lock()
			if r.engineBuilt {
				r.engineFingerprint = fpAtBuild
			}
			r.mu.Unlock()
			superseded = true
		}
		if err == nil {
			r.mu.Lock()
			switch r.engineErr {
			case "rebuild-failed", "rollback-failed", "engine-failed", "rebuild-exhausted":
				r.engineErr = ""
			}
			r.mu.Unlock()
			if superseded && loop < 2 {
				continue // build the newer desired form under this claim
			}
			if superseded {
				r.mu.Lock()
				r.engineErr = "rebuild-exhausted"
				r.mu.Unlock()
				s.recordRebuildFailure()
				go s.refreshSubscription()
				return fmt.Errorf("engine rebuild superseded repeatedly")
			}
			s.recordRebuildSuccess()
			go s.refreshSubscription()
			return nil
		}
		debugf("engine rebuild for desired form failed: %v", err)
		if superseded && loop < 2 {
			continue // newer desired wins; do not roll back over it
		}
		// Restore desired form to what the engine actually runs,
		// so cards/subscription agree with reality. Connector is
		// re-driven from FRESH input, never the captured old one.
		r.mu.Lock()
		r.form = rollback
		r.formInit = true
		r.formGen++
		r.mu.Unlock()
		s.driveConnector(rollback, s.currentFormInput(), false, false, false)
		if rollback.runUDP {
			s.stopUDPHeartbeat()
		}
		if s.reachStopped() {
			// rt1 landed during the failed build: the
			// rollback build must not resurrect an
			// engine behind the stopped runtime.
			return err
		}
		if err2 := build(); err2 != nil {
			debugf("engine rollback rebuild failed: %v", err2)
			r.mu.Lock()
			r.engineErr = "rollback-failed"
			r.liveTCP, r.liveUDP, r.liveWS = false, false, false
			r.mu.Unlock()
		} else {
			// After the rollback build (which clears the code on
			// success): the switch failure stays visible.
			r.mu.Lock()
			r.engineErr = "rebuild-failed"
			r.mu.Unlock()
		}
		// Form is rolled back to the engine's form while
		// settings still ask for the new one: that fork is
		// now explicit (engineErr) and self-healing via the
		// periodic reconcile on the backoff ladder, instead
		// of only healing if the operator changes something
		// else (re-saving the same value is a no-op).
		s.recordRebuildFailure()
		go s.refreshSubscription()
		return err
	}
}

// noteEngineBuilt records what the running engine actually bound.
// Called by startEmbeddedEngine on success; subscription publish
// and node cards gate on this, not on desired form alone.
func (s *runtimeState) noteEngineBuilt(f reachForm, tcp, udp, ws bool) {
	fp := s.engineSettingsFingerprint()
	r := s.reach()
	r.mu.Lock()
	r.engineBuilt = true
	r.engineForm = f
	r.engineFingerprint = fp
	r.liveTCP, r.liveUDP, r.liveWS = tcp, udp, ws
	if f.runUDP && udp {
		r.heartbeatHealAttempts = 0
		r.heartbeatHealAt = time.Time{}
	}
	if udp == f.runUDP && tcp == f.runTCP {
		r.engineErr = ""
	} else if f.runUDP && !udp {
		r.engineErr = "hy2-bind-failed"
	}
	r.mu.Unlock()
	// Resident inbound actual, recorded outside r.mu (lock order).
	s.mu.Lock()
	s.argoInboundLive = ws
	s.mu.Unlock()
	// Settle UDP ownership from the same actuals: liveUDP and
	// the owner plan must never diverge, whichever build path
	// recorded them. A degraded HY2 settles game-only here so
	// the heartbeat fallback may bind; a bound HY2 settles
	// hy2* so it must not.
	s.settleUDPPlanForBuild(f.runUDP, udp)
	// Heartbeat port-steal self-heal for build paths that do
	// not funnel through rebuildClaimed (channel rebuild,
	// rt1->rt0 restart in the same process): HY2 was
	// wanted, did not bind, a certificate exists so it could
	// have bound, and the standalone heartbeat is sitting on
	// its port. Release the port and queue one rebuild; the
	// rebuild stops the heartbeat before binding, so this
	// cannot loop -- the heal build's own note sees no
	// heartbeat listening. Without a certificate the heartbeat
	// is the intended fallback and is left alone.
	if f.runUDP && !udp && s.heartbeatListening() {
		s.mu.RLock()
		certOK := s.certPin != ""
		s.mu.RUnlock()
		if certOK {
			s.queueHeartbeatHeal()
		}
	}
}

// queueHeartbeatHeal stops the heartbeat and queues a single
// engine rebuild, coalesced and rate-limited so a HY2 that
// cannot bind for another reason does not flap the heartbeat
// on every build. The periodic reconcile retries after the
// cooldown if the steal is still present.
const heartbeatHealMaxAttempts = 6

func (s *runtimeState) queueHeartbeatHeal() {
	if s.reachStopped() {
		return
	}
	r := s.reach()
	r.mu.Lock()
	// Exponential cooldown on the connector backoff ladder
	// (1m, 2m, 5m, ... 1h cap), counted from the last heal
	// attempt: the first retry is still prompt, a HY2 that
	// can never bind stops flapping the whole engine --
	// REALITY/VMess included -- every minute forever.
	// Termination cap: after this many consecutive heals
	// without HY2 recovering, stop rebuilding the whole
	// engine (hourly flap forever was the old shape). A
	// form change or a successful HY2 bind resets the
	// counter, so an operator fix re-arms the heal; the
	// cap also re-arms daily, so a port freed overnight
	// (or a transient holder gone) heals without needing
	// an operator touch or a restart.
	if r.heartbeatHealAttempts >= heartbeatHealMaxAttempts {
		if r.now().Sub(r.heartbeatHealAt) < 24*time.Hour {
			r.mu.Unlock()
			return
		}
		r.heartbeatHealAttempts = 0
	}
	cooldown := backoffFor(r.heartbeatHealAttempts)
	if r.heartbeatHealQueue ||
		!r.heartbeatHealAt.IsZero() &&
			r.now().Sub(r.heartbeatHealAt) < cooldown {
		r.mu.Unlock()
		return
	}
	r.heartbeatHealQueue = true
	r.heartbeatHealAt = r.now()
	r.heartbeatHealAttempts++
	r.mu.Unlock()
	s.stopUDPHeartbeat()
	r.mu.Lock()
	gen := r.formGen
	r.mu.Unlock()
	go func() {
		defer func() {
			r.mu.Lock()
			r.heartbeatHealQueue = false
			r.mu.Unlock()
		}()
		s.rebuildEngineDesired(s.currentForm(), gen, s.currentFormInput())
	}()
}

func (s *runtimeState) noteEngineFailed() {
	r := s.reach()
	r.mu.Lock()
	r.engineErr = "engine-failed"
	r.liveTCP, r.liveUDP, r.liveWS = false, false, false
	r.mu.Unlock()
	s.mu.Lock()
	s.argoInboundLive = false
	s.mu.Unlock()
}

// engineLiveOK gates publishing one inbound: optimistic only
// before the first build AND with no engine error recorded. A
// first-build failure (engineBuilt=false, engineErr set) must
// unpublish, not keep advertising dead nodes forever.
func engineLiveOK(built bool, errCode string, live bool) bool {
	return live || (!built && errCode == "")
}

// reachPublishable is THE publishable set (form pub flags +
// engine actuals + cert/domain/tunnel facts). The subscription
// builder, empty-subscription wording, TG entrances and every
// other honesty surface consume this set; nobody re-derives
// publish gates locally (the subscription's hand-rolled copy
// drifted from the config-dead verdict before it was deleted).
func (s *runtimeState) reachPublishable() (tcp, udp, ws bool) {
	f := s.currentForm()
	built, liveTCP, liveUDP, liveWS, errCode := s.engineActual()
	s.mu.RLock()
	certOK := s.certPin != ""
	inboundLive := s.argoInboundLive
	s.mu.RUnlock()
	tcp = f.pubTCP && engineLiveOK(built, errCode, liveTCP)
	udp = f.pubUDP && certOK && engineLiveOK(built, errCode, liveUDP)
	// One live gate for publishable, status/output cards and
	// entrances: tunnelLiveNow (suppressing verdicts and
	// config-dead refusals included), never bare
	// tunnelUp&&domain, which advertised a dead entrance
	// under hard failure / warming-fixed / half-pair.
	ws = vmessPublishable(f.pubWS, inboundLive, s.tunnelLiveNow()) &&
		engineLiveOK(built, errCode, liveWS)
	return tcp, udp, ws
}

// engineActual returns (built, liveTCP, liveUDP, liveWS, errCode).
func (s *runtimeState) engineActual() (bool, bool, bool, bool, string) {
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.engineBuilt, r.liveTCP, r.liveUDP, r.liveWS, r.engineErr
}

// syncArgoInboundLive records the resident in-ws desired state:
// built whenever the form runs WS and the tunnel is not
// hard-disabled, regardless of tunnel registration. The engine
// build itself is the authority (noteEngineBuilt); this keeps
// the flag honest between form flips and the build that follows.
func (s *runtimeState) syncArgoInboundLive() {
	f := s.currentForm()
	s.mu.Lock()
	s.argoInboundLive = vmessInboundResident(f.runWS, s.disableArgo)
	s.mu.Unlock()
}

// --- connector watchdog ---

// connectorWarmingTimeout (90s trial bound) is defined with
// the supervisor in connector_supervisor.go.

// maybeFixedFallback: simple logic, survival first. A complete
// credential pair means fixed, but a pair that cannot register
// (stale token, hostname bound elsewhere, CF ingress mismatch)
// must not leave only the two direct nodes forever: clear the
// pair from the environ for this run, force http2 (a stock quic
// transport on a UDP-blocked host fails the same way), and let
// the caller's restart bring up a quick tunnel. Settings keep
// the pair; the next restart tries fixed first again.
func (s *runtimeState) maybeFixedFallback() bool {
	r := s.reach()
	r.mu.Lock()
	if r.fixedFallback {
		r.mu.Unlock()
		return false
	}
	r.mu.Unlock()
	if !s.relayPairSet() {
		// No pair to clear, but a stock quic/auto transport
		// on a UDP-7844-blocked host fails registration the
		// same way and the watchdog would restart it with
		// the same protocol forever. Force http2 once;
		// do not burn the fixed-fallback latch, so a pair
		// saved later in this run can still fall back.
		proto := strings.ToLower(strings.TrimSpace(s.getEnv("CDN_PROTOCOL", "")))
		if proto == "quic" || proto == "auto" {
			publishRelayEnv(map[string]string{"CDN_PROTOCOL": "http2"})
			operatorWarnf("tunnel did not register over %s; retrying over http2 for this run", proto)
			return true
		}
		return false
	}
	// Only fall back when the pair actually reached the
	// connector: a configured pair whose environ half was
	// mis-cleared was never tried, and the caller's
	// republish + restart must get one fixed attempt first
	// (burning the latch here would strand it on quick).
	if environValueOf("TUNNEL_SECRET") == "" && environValueOf("ARGO_AUTH") == "" && environValueOf("TUNNEL_TOKEN") == "" {
		return false
	}
	if relayHostCandidate(environValueOf("PUBLIC_HOST"), false) == "" && relayHostCandidate(environValueOf("ARGO_DOMAIN"), false) == "" {
		return false
	}
	r.mu.Lock()
	if r.fixedFallback {
		r.mu.Unlock()
		return false
	}
	r.fixedFallback = true
	r.mu.Unlock()
	publishRelayEnv(map[string]string{
		"TUNNEL_SECRET": "",
		"PUBLIC_HOST":   "",
		"CDN_PROTOCOL":  "http2",
	})
	s.mu.Lock()
	s.disableArgo = false
	s.tunnelUp = false
	s.argoDomain = ""
	s.tunnelHost = ""
	s.linkGen++
	s.mu.Unlock()
	operatorWarnf("fixed tunnel did not register; falling back to a temporary tunnel for this run (check the fixed domain/token and CF ingress port)")
	return true
}

// connectorWatchdog is the supervisor's adapter: gather the
// desired snapshot + observations, execute the one action
// reconcile returns. All policy (90s trials, fallback once,
// probe once, backoff, refused/off/terminal handling) lives
// in connector_supervisor.go; nothing here decides retries.
func (s *runtimeState) connectorWatchdog() {
	// relayDecisionMu is held for decision+signal atomicity,
	// but NOT across the 7844 probe dial (P2-11): the probe
	// branch below drops and re-takes it, so a console save
	// or manual restart never queues behind a ~6s dial.
	relayDecisionMu.Lock()
	if s.reachStopped() {
		relayDecisionMu.Unlock()
		return // never restart a connector behind rt1
	}
	f := s.currentForm()
	in := s.currentFormInput()
	r := s.reach()
	now := r.now()
	r.mu.Lock()
	fixedFallback := r.fixedFallback
	r.mu.Unlock()
	desired := connectorDesired{
		Want:    f.wantConnector,
		HardOff: in.intent.offline || in.intent.explicitOff,
		// Complete pair only (half pair = quick). Once the
		// fixed trial has fallen back, keep Pair true for
		// this episode: the fallback clears the live pair
		// from the environ, and flipping Pair would reset
		// the episode and resurrect the dead fixed trial.
		Pair:      s.relayPairComplete() || fixedFallback,
		Proto:     tunnelInputFromEnv(s.configValue, false).Protocol,
		ConfigKey: s.connectorConfigKey(),
	}
	s.mu.RLock()
	host, up, disabled := s.argoDomain, s.tunnelUp, s.disableArgo
	s.mu.RUnlock()
	reason := s.linkFailure()
	// Supervisor-live is registration evidence, not the
	// publish fact tunnelLiveNow: an up flag with a cleared
	// verdict counts even before/without a domain string
	// (stable-10m backoff clear keys on it), while any
	// suppressing verdict still kills it.
	// Config-dead words need no second check: they are in
	// hardLinkFailure, so linkSuppressesRelay covers them.
	live := up && !disabled && !linkSuppressesRelay(reason, host)
	r.mu.Lock()
	detail := r.connectorDetail
	r.mu.Unlock()
	if detail == "" {
		// Classic form: launcher writes the classified code.
		detail = classifyConnectorDetail(environValueOf("LINK_DETAIL"))
		if detail == "" {
			detail = environValueOf("LINK_DETAIL")
		}
	}
	obs := connectorObserved{
		Reason: reason,
		Host:   host,
		Live:   live,
		Detail: detail,
	}
	r.mu.Lock()
	// Seed from legacy mirrors once (tests / pre-supervisor
	// state); afterwards the supervisor is the only writer.
	if r.sup.version == 0 {
		r.sup.trialSince = r.warmingSince
		r.sup.nextTry = r.connectorNextTry
		r.sup.attempt = r.connectorAttempt
		r.sup.stableSince = r.connectorStableSince
		r.sup.fallbackDone = r.fixedFallback
		r.sup.prevReason = r.lastConnectorReason
	} else if !r.connectorStableSince.IsZero() &&
		(r.sup.stableSince.IsZero() ||
			r.connectorStableSince.Before(r.sup.stableSince)) {
		r.sup.stableSince = r.connectorStableSince
	}
	action := r.sup.reconcile(now, desired, obs)
	// Keep the legacy mirrors other code reads in step.
	r.fixedFallback = r.sup.fallbackDone && desired.Pair
	r.warmingSince = r.sup.trialSince
	r.connectorNextTry = r.sup.nextTry
	r.lastConnectorReason = r.sup.prevReason
	r.connectorAttempt = r.sup.attempt
	r.connectorStableSince = r.sup.stableSince
	hook := r.connectorFn
	actionHook := r.connectorActionFn
	probeFn := r.connectorProbeFn
	r.mu.Unlock()

	var execute func(act connectorAction)
	execute = func(act connectorAction) {
		switch act {
		case connectorActionNone:
			return
		case connectorActionProbe:
			// Once per episode, failure transition only.
			// Dial WITHOUT relayDecisionMu (P2-11): up to
			// ~6s of TCP timeouts must not block console
			// saves / manual restarts queued on the lock.
			r.mu.Lock()
			probeVersion := r.sup.version
			r.mu.Unlock()
			relayDecisionMu.Unlock()
			result := 2
			if probeFn != nil {
				result = probeFn()
			} else {
				result = s.probeEdge7844()
			}
			relayDecisionMu.Lock()
			// A manual press / config change / explicit off
			// that landed mid-dial owns the connector now:
			// the stale result must not consume the new
			// episode's probe or restart behind the operator.
			inNow := s.currentFormInput()
			stopped := s.reachStopped() // locks r.mu: before, not under
			r.mu.Lock()
			stale := r.sup.version != probeVersion ||
				inNow.intent.offline || inNow.intent.explicitOff ||
				!deriveForm(inNow).wantConnector || stopped
			var follow connectorAction
			if !stale {
				follow = r.sup.recordProbe(r.now(), result)
			}
			r.mu.Unlock()
			if !stale {
				execute(follow)
			}
			return
		case connectorActionProtoFallbackRestart:
			// Fixed+http2 step (P2-12): pair stays
			// published (republish first in case an
			// environ half was mis-cleared), only the
			// transport drops to http2 for this run.
			// Settings keep the configured protocol;
			// the next restart/manual press trials as
			// configured again.
			s.republishConfiguredFixedHost()
			publishRelayEnv(map[string]string{"CDN_PROTOCOL": "http2"})
			operatorWarnf("fixed tunnel did not register over the configured transport; retrying fixed over http2 for this run")
		case connectorActionFallbackRestart:
			r.mu.Lock()
			r.fixedFallback = false // supervisor latch is the gate now
			r.mu.Unlock()
			// Republish first: a configured pair whose environ
			// half was mis-cleared must be whole again before
			// maybeFixedFallback judges it, or its
			// never-reached-the-connector guard refuses and
			// the republish after it resurrects the dead pair
			// into the trial-2 restart. Trial 1 has had its
			// 90s (or died outright); trial 2 is quick+http2.
			s.republishConfiguredFixedHost()
			if !s.maybeFixedFallback() {
				// Half pair (token-only / host-only) or other
				// shape maybeFixedFallback declines: the
				// supervisor already decided trial 2, so the
				// executor still delivers quick+http2 instead
				// of restarting the same broken shape.
				publishRelayEnv(map[string]string{
					"TUNNEL_SECRET": "",
					"PUBLIC_HOST":   "",
					"CDN_PROTOCOL":  "http2",
				})
				r.mu.Lock()
				r.fixedFallback = desired.Pair
				r.mu.Unlock()
				s.mu.Lock()
				s.disableArgo = false
				s.tunnelUp = false
				s.argoDomain = ""
				s.tunnelHost = ""
				s.linkGen++
				s.mu.Unlock()
				operatorWarnf("fixed tunnel did not register; falling back to a temporary tunnel for this run (check the fixed domain/token and CF ingress port)")
			}
		case connectorActionRestart:
			s.republishConfiguredFixedHost()
		case connectorActionOn:
			s.republishConfiguredFixedHost()
		}
		signal := "restart"
		if act == connectorActionOn {
			signal = "on"
		}
		_, err := s.signalConnector(signal, connectorSignalOpts{
			deferrable: true,
			hook:       hook,
			actionHook: actionHook,
			beforeWrite: func() {
				if act == connectorActionOn {
					s.mu.Lock()
					s.disableArgo = false
					s.linkGen++
					s.mu.Unlock()
				}
			},
		})
		if err != nil {
			r.mu.Lock()
			r.sup.actionFailed(r.now())
			r.mu.Unlock()
		}
	}
	execute(action)
	// Execute can move supervisor state after the pre-execute
	// mirror sync (probe verdict, actionFailed rollback of a
	// relay.want write that never landed): re-sync so the
	// legacy mirrors other code reads never keep a ladder
	// rung the supervisor already gave back.
	r.mu.Lock()
	r.fixedFallback = r.sup.fallbackDone && desired.Pair
	r.warmingSince = r.sup.trialSince
	r.connectorNextTry = r.sup.nextTry
	r.lastConnectorReason = r.sup.prevReason
	r.connectorAttempt = r.sup.attempt
	r.connectorStableSince = r.sup.stableSince
	r.mu.Unlock()
	relayDecisionMu.Unlock()
}

// connectorConfigKey hashes the configured pair for episode
// versioning; values never leave this function.
func (s *runtimeState) connectorConfigKey() string {
	sum := sha256.Sum256([]byte(s.configuredRelayValue("TUNNEL_SECRET") +
		"\x00" + s.configuredRelayValue("PUBLIC_HOST")))
	return hex.EncodeToString(sum[:8])
}

// manualConnectorReset is the operator-press half every manual
// restart path owes the supervisor (P2-8): fresh episode and
// the fixed-fallback latch cleared, with the configured pair
// republished into the environ, so the restart that follows
// retries fixed first instead of restarting the quick tunnel
// the fallback left behind. healOff/healRestart always did
// this; the WS restart button, the node-on press and a relay
// save did not, so "下次重启先试固定" was false for exactly
// the presses an operator makes. Callers still own their
// signal; the deferred executor must NOT call this (a watchdog
// fallback restart recorded in a response-first window would
// resurrect the dead fixed pair).
func (s *runtimeState) manualConnectorReset() {
	r := s.reach()
	r.mu.Lock()
	r.sup.manualReset(r.now())
	r.fixedFallback = false
	r.mu.Unlock()
	s.republishConfiguredFixedHost()
	// Restore the configured transport too (P2-12): the
	// fixed+http2 / quick+http2 steps published http2 into
	// the environ, and a console-configured quic/auto would
	// otherwise show as trial 1's shape while the connector
	// actually restarted over http2.
	switch proto := strings.ToLower(strings.TrimSpace(
		s.configuredRelayValue("CDN_PROTOCOL"))); proto {
	case "quic", "auto", "http2":
		publishRelayEnv(map[string]string{"CDN_PROTOCOL": proto})
	}
}

// connectorStatusSnapshot is the panel's single status source.
func (s *runtimeState) connectorStatusSnapshot() connectorStatus {
	r := s.reach()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sup.snapshot()
}

// setConnectorDetail records the classified cf_lasterr code
// (thin executor) for the supervisor/panel. Raw text is
// classified here and never stored.
func (s *runtimeState) setConnectorDetail(raw string) {
	code := classifyConnectorDetail(raw)
	r := s.reach()
	r.mu.Lock()
	r.connectorDetail = code
	if code != "" {
		r.sup.status.Detail = code
	}
	r.mu.Unlock()
}

// probeEdge7844 runs the one failure-transition probe: the
// module's cf_probe when the thin plugin is loaded, else a
// direct TCP dial to the same two edge targets (classic).
func (s *runtimeState) probeEdge7844() int {
	r := s.reach()
	r.mu.Lock()
	mgr := r.netMgr
	r.mu.Unlock()
	if mgr != nil {
		if result, ok := mgr.probe7844(); ok {
			return result
		}
	}
	return dialEdge7844()
}

// reconcileReach is the periodic self-heal for hot-rebuild
// forks that no single save path can close on its own:
//   - desired form rolled back after a failed/exhausted rebuild
//     while settings still ask for the new form (re-saving the
//     same value is an adminSave no-op, so nothing retried);
//   - engine-affecting settings (heying CHANNEL_*/DIRECT_ENABLE)
//     whose rebuild was dropped behind a busy claim while the
//     save reported success;
//   - HY2 degraded with the standalone heartbeat on its port
//     after a build path that never stopped the heartbeat
//     (tunnel-inbound rebuild, rt1->rt0 in-process restart).
//
// Retries follow the rebuild backoff ladder; a manual applyForm
// always retries immediately.
func (s *runtimeState) reconcileReach() {
	r := s.reach()
	r.mu.Lock()
	built, form, next := r.engineBuilt, r.form, r.nextRebuildRetry
	liveUDP := r.liveUDP
	now := r.now()
	r.mu.Unlock()
	if !built || now.Before(next) {
		return
	}
	in := s.currentFormInput()
	derived := deriveForm(in)
	if derived.runTCP != form.runTCP || derived.runUDP != form.runUDP ||
		derived.runWS != form.runWS || derived.role != form.role ||
		derived.wantConnector != form.wantConnector {
		s.applyForm(true)
		return
	}
	if s.engineSettingsStale() {
		r.mu.Lock()
		gen := r.formGen
		r.mu.Unlock()
		s.rebuildEngineDesired(form, gen, in)
		return
	}
	if form.runUDP && !liveUDP && s.heartbeatListening() {
		s.mu.RLock()
		certOK := s.certPin != ""
		s.mu.RUnlock()
		if certOK {
			s.queueHeartbeatHeal()
		}
	}
}

// connectorLoop: the only periodic reach work left -- connector
// watchdog plus an hourly egress-candidate refresh when no better
// publish address exists. No probing of our own ingress, ever.
func (s *runtimeState) connectorLoop(stopCh <-chan struct{}) {
	// Entry must not clear a latch rt1 already set (hunt9
	// team19 P2-1 window 3): runConnectorLoop's generation
	// check ran before entry, and rt1 closes stopCh before
	// latching, so a closed stopCh at entry means this
	// loop's generation is already stopped -- refuse
	// instead of clearing the latch and seeding watchers
	// for a dead generation.
	select {
	case <-stopCh:
		return
	default:
	}
	r0 := s.reach()
	r0.mu.Lock()
	r0.loopGen++
	gen := r0.loopGen
	r0.stopped = false
	r0.mu.Unlock()
	s.seedPairSample()
	// Ensure the heartbeat watcher exists for this run: the
	// previous run's watcher exits on the stopped latch, and
	// applyForm may have raced it.
	s.watchUDPHeartbeat()
	defer func() {
		r := s.reach()
		r.mu.Lock()
		current := r.loopGen == gen
		if current {
			r.stopped = true
		}
		r.mu.Unlock()
		if current {
			// rt1: heartbeat socket and watcher stop
			// with the runtime instead of answering
			// game packets behind a stopped engine.
			s.stopUDPHeartbeat()
		}
	}()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
		}
		// Double-ready select may pick the tick after rt1
		// closed stopCh (hunt9 team19 P2-2 shape): re-check
		// before running a tick behind the stopped runtime.
		select {
		case <-stopCh:
			return
		default:
		}
		s.connectorLoopTick()
	}
}

// connectorLoopTick runs every 15s so the supervisor's 90s
// trial bound is honoured promptly; the heavier reconcile /
// refresh / egress work keeps its old 1-minute cadence.
func (s *runtimeState) connectorLoopTick() {
	r := s.reach()
	r.mu.Lock()
	r.loopTicks++
	heavy := r.loopTicks%4 == 1
	r.mu.Unlock()
	// Adopt a classic connector's hostname change/death
	// within one tick, every tick: the classic watch only
	// writes the environ and cannot trigger a refresh, and
	// the core's own refresh ticker idles at 10 minutes
	// once settled (TG off, the default, masked nothing),
	// so a renamed/dead tunnel stayed published that long.
	// Adoption is cheap local bookkeeping and runs before
	// the watchdog so the supervisor judges fresh facts;
	// the full subscription refresh keeps the 1-minute
	// heavy cadence below.
	s.adoptRelayHost()
	if heavy {
		s.reconcileReach()
	}
	s.connectorWatchdog()
	if !heavy {
		return
	}
	s.refreshSubscription()
	if s.tunnelIntent().offline {
		return
	}
	r = s.reach()
	r.mu.Lock()
	stale := r.egress == "" || r.now().Sub(r.egressAt) > time.Hour
	r.mu.Unlock()
	if stale && s.manualNodeHost() == "" {
		if class, _ := s.allocInfo(); class != allocPublic && class != allocHostname {
			eg := ""
			if r.egressFn != nil {
				eg = r.egressFn()
			} else {
				eg = s.egressIP()
			}
			r.mu.Lock()
			if eg != "" {
				r.egress = eg
			}
			r.egressAt = r.now()
			r.mu.Unlock()
			if eg != "" {
				go s.refreshSubscription()
			}
		}
	}
}

// initReach derives the initial manual form.
func (s *runtimeState) initReach() {
	s.seedPairSample()
	_ = s.currentForm()
}

func (s *runtimeState) tunnelOrigin(req *requestHead) bool {
	if req == nil {
		return false
	}
	ip := net.ParseIP(remoteIP(req.remote))
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	if req.headers["cf-ray"] != "" || req.headers["cf-connecting-ip"] != "" {
		return true
	}
	s.mu.RLock()
	domain := s.argoDomain
	s.mu.RUnlock()
	host := strings.ToLower(strings.TrimSpace(req.headers["host"]))
	if domain != "" && (host == strings.ToLower(domain) ||
		strings.HasPrefix(host, strings.ToLower(domain)+":")) {
		return true
	}
	return false
}

func isLoopbackRemote(remote string) bool {
	ip := net.ParseIP(remoteIP(remote))
	return ip != nil && ip.IsLoopback()
}

// isCoverPath reports whether path is part of the public game
// face: pages, assets, status/score APIs, media, spectate and the
// ordinary /admin door. The secret console, subscription, relay
// /ws and hook are gated separately by the caller.
func isCoverPath(path string) bool {
	switch path {
	case "/", "/leaderboard", "/about", "/media", "/spectate",
		"/api/status", "/api/rooms", "/api/leaderboard",
		"/api/assets", "/api/score", "/api/spectate",
		"/api/presence", "/favicon.ico", "/robots.txt", "/gallery",
		"/admin":
		return true
	}
	return strings.HasPrefix(path, "/assets/") ||
		strings.HasPrefix(path, "/gallery/") ||
		strings.HasPrefix(path, "/media/") ||
		strings.HasPrefix(path, "/admin/")
}

// tunnelGateAllowed decides whether a request may pass given the
// connector role. Direct (non-tunnel) requests always pass here;
// other gates apply. Panel-only/panel+hook fail closed on
// loopback regardless of headers (M-16). Node+panel serves the
// whole public face through the tunnel domain too -- the game,
// media and spectate are the site the domain names -- so only
// non-cover, non-operator paths stay closed there.
func (s *runtimeState) tunnelGateAllowed(req *requestHead) bool {
	f := s.currentForm()
	if f.role == roleOff {
		return true
	}
	path := req.exactPath()
	secret := s.adminSecretPath()
	isSecret := path == secret || strings.HasPrefix(path, secret+"/")
	isHealth := path == "/health" || path == "/healthz" || path == "/ping"
	isWS := path == "/ws"
	isSub := s.subPath != "" && equalSubPath(path, s.subPath)
	switch f.role {
	case rolePanelOnly:
		if !isLoopbackRemote(req.remote) {
			return true // direct visitor: ordinary rules
		}
		return isSecret || isHealth
	case roleNodePanel:
		if !s.tunnelOrigin(req) {
			return true
		}
		return isSecret || isHealth || isWS || isSub ||
			isCoverPath(path)
	}
	return true
}

// adminLockKey: tunnel visitors bucket by real client IP when the
// request provably came through the connector; direct requests
// never trust forwarding headers.
func (s *runtimeState) adminLockKey(req *requestHead, scope string) string {
	key := clientKeyAddr(req.remote)
	if s.tunnelOrigin(req) {
		// Same /64 aggregation as direct peers on every path:
		// a raw v6 header value let an attacker rotate inside
		// its prefix and wash the lockout clean per address.
		if v := strings.TrimSpace(req.headers["cf-connecting-ip"]); v != "" &&
			net.ParseIP(v) != nil {
			key = clientKeyAddr(v)
		} else if xff := req.headers["x-forwarded-for"]; xff != "" {
			parts := strings.Split(xff, ",")
			last := strings.TrimSpace(parts[len(parts)-1])
			if net.ParseIP(last) != nil {
				key = clientKeyAddr(last)
			}
		}
	}
	return key + "|" + scope
}

// clientRateKey buckets per-client limits (score, media image):
// tunnel visitors by their CF-Connecting-IP, everyone else by
// peer address. Without this every tunnel visitor shares the
// connector's loopback bucket and one player rate-limits all.
func (s *runtimeState) clientRateKey(req *requestHead) string {
	if s.tunnelOrigin(req) {
		if v := strings.TrimSpace(req.headers["cf-connecting-ip"]); v != "" &&
			net.ParseIP(v) != nil {
			// Same /64 aggregation as direct peers, so a v6
			// visitor cannot rotate inside its prefix to wash
			// a bucket clean.
			return clientKeyAddr(v)
		}
	}
	return clientKeyAddr(req.remote)
}

// reachDiag: form codes only, no IPs or hostnames.
func (s *runtimeState) reachDiag() map[string]interface{} {
	f := s.currentForm()
	return map[string]interface{}{
		"role": f.role.String(),
		"tcp":  f.runTCP, "udp": f.runUDP, "ws": f.runWS,
	}
}

type telegramEntrySet struct {
	directEntry, directPanel, directSub string
	tunnelEntry, tunnelPanel, tunnelSub string
}

// tunnelLiveNow is the connector fact TG/panel entrances, the
// status/output cards and the publishable set all gate on:
// confirmed up, not disabled, no suppressing link verdict
// (hard failure -- config-dead refusals included via
// hardLinkFailure -- or warming over a fixed hostname; warming
// over a temporary hostname is already registered). A residual
// domain with a dead connector is not an entrance, however
// stale tunnelUp is.
func (s *runtimeState) tunnelLiveNow() bool {
	s.mu.RLock()
	up, disabled, domain := s.tunnelUp, s.disableArgo, s.argoDomain
	s.mu.RUnlock()
	reason := s.linkFailure()
	return up && !disabled && domain != "" &&
		!linkSuppressesRelay(reason, domain)
}

// telegramEntries builds both entrances for the operator card,
// gated on the same publishable facts as the console copy row:
//   - address is ingressCandidate() only (manual > allocation >
//     best candidate), never a stale cached serverIP first;
//   - subscription entrances exist only where a subscription
//     endpoint is actually served (heying account mode has none)
//     and the corresponding nodes are publishable (engine
//     actuals, not desired form);
//   - tunnel entrances exist only while the connector is live;
//     panel-only still gets its panel entrance, never a tunnel
//     subscription.
func (s *runtimeState) telegramEntries() telegramEntrySet {
	var e telegramEntrySet
	s.mu.RLock()
	port := s.port
	subPath := strings.TrimLeft(s.subPath, "/")
	domain := s.argoDomain
	s.mu.RUnlock()
	host := s.ingressCandidate()
	if mp := s.manualNodePort(); mp > 0 {
		port = mp
	}
	tokenQ := ""
	if token := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", "")); token != "" {
		tokenQ = "?token=" + url.QueryEscape(token)
	}
	secretPath := s.adminSecretPath()
	pubTCP, pubUDP, pubWS := s.reachPublishable()
	if host != "" && port >= 1 && port <= 65535 {
		h := strings.Trim(host, "[]")
		if strings.Contains(h, ":") {
			h = "[" + h + "]"
		}
		e.directEntry = h + ":" + strconv.Itoa(port)
		base := "http://" + e.directEntry
		if secretPath != "" {
			e.directPanel = base + secretPath
		}
		if pubTCP || pubUDP {
			e.directSub = base
			if subPath != "" {
				e.directSub += "/" + subPath
			}
			e.directSub += tokenQ
		}
	}
	f := s.currentForm()
	if f.role != roleOff && s.tunnelLiveNow() {
		e.tunnelEntry = domain
		base := "https://" + domain
		if secretPath != "" {
			e.tunnelPanel = base + secretPath
		}
		if pubWS {
			e.tunnelSub = base
			if subPath != "" {
				e.tunnelSub += "/" + subPath
			}
			e.tunnelSub += tokenQ
		}
	}
	return e
}

// reachNotifyNote: plain-ops TG line for panel-only / candidate
// states, consistent with the entrances the card actually lists.
func (s *runtimeState) reachNotifyNote(subscription string) string {
	f := s.currentForm()
	if f.role == rolePanelOnly && !f.pubWS {
		s.mu.RLock()
		domain := s.argoDomain
		s.mu.RUnlock()
		if domain != "" && s.tunnelLiveNow() {
			return "面板专用隧道已通（面板入口见上方隧道入口）；隧道节点未开启，需要时去控制台节点行开启。"
		}
		return "面板专用隧道启动中，通了会带面板入口；隧道节点未开启，需要时去控制台节点行开启。"
	}
	if s.ingressCandidate() == "" && subscription == "" {
		return "当前无可公布节点：暂无可用地址且隧道未开启，详情见控制台。"
	}
	r := s.reach()
	r.mu.Lock()
	egress := r.egress
	r.mu.Unlock()
	if egress != "" && s.manualNodeHost() == "" && s.ingressCandidate() == egress {
		return "直连公布地址暂用出口地址作候选，入出地址不同时可能不通；不通的节点可逐个关。"
	}
	return ""
}
