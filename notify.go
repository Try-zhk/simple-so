package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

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
