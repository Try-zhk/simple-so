package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Industrial upgrade (Boss moves, selective): credential rotation
// grace + optional honeypot + secret zeroize audit helpers.
//
// Rotation: ACCESS_TOKEN is the current subscription token.
// ACCESS_TOKEN_PREV keeps the previous token valid until
// ACCESS_TOKEN_PREV_UNTIL (unix seconds; empty/0 = no grace), so
// rotating the token does not instantly break imported clients.
// Node UUID rotation stays manual (console field) because it
// invalidates every imported subscription by construction.
//
// Honeypot: HONEYPOT_TOKEN is a format-valid credential the real
// business never uses. If a request presents it, someone read it
// from memory/state they should not have: log loudly, alert, and
// auto-rotate the subscription token (old token keeps a 24h grace
// so imported clients keep working; node UUID and tunnel are
// untouched) plus the honeypot itself. Never self-destruct, so a
// false positive cannot kill the node. Empty (default) disables
// the honeypot entirely.

// zeroizeBytes overwrites a secret-bearing buffer in place. Go
// strings are immutable and cannot be wiped; this covers the
// []byte copies made for hashing/comparison so plaintext-derived
// material does not linger past its use window.
func zeroizeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// tokenFingerprint is the persisted identity of a burned
// credential: enough to recognise it forever without storing it.
func tokenFingerprint(v string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(v)))
	return hex.EncodeToString(sum[:])
}

func (s *runtimeState) burnedFingerprints(extra map[string]string) map[string]bool {
	out := map[string]bool{}
	add := func(raw string) {
		for _, fp := range strings.Split(raw, ",") {
			// Stored fingerprints are lowercase hex; a hand-edited
			// uppercase copy must still match, not silently unburn.
			if fp = strings.ToLower(strings.TrimSpace(fp)); fp != "" {
				out[fp] = true
			}
		}
	}
	s.mu.RLock()
	add(s.envOverrides["ACCESS_TOKEN_BURNED"])
	s.mu.RUnlock()
	if extra != nil {
		add(extra["ACCESS_TOKEN_BURNED"])
	}
	return out
}

func tokenBurned(s *runtimeState, v string) bool {
	if strings.TrimSpace(v) == "" {
		return false
	}
	return s.burnedFingerprints(nil)[tokenFingerprint(v)]
}

// panelAccessToken is the panel-environment subscription token
// under either spelling (canonical or the SUB_TOKEN alias the
// escape hatch used to be blind to). Snapshot-aware: a token that
// arrived by late setenv (classic file header) was scrubbed from
// the live environ after the boot snapshot, so the live block
// alone read "" and the recorded panel fingerprint became "-",
// after which heal adopted the panel token as a console value
// and escape could never fire correctly.
func (s *runtimeState) panelAccessToken() string {
	for _, name := range []string{"ACCESS_TOKEN", "SUB_TOKEN"} {
		if v := environValueOf(name); v != "" &&
			!isSelfPublishedEnv(name, v) {
			return v
		}
	}
	for _, name := range []string{"ACCESS_TOKEN", "SUB_TOKEN"} {
		if v, ok := s.environSnapshotValue(name); ok && v != "" {
			return v
		}
	}
	// Deliberately NOT the launcher-profile token: profile is a
	// defaults blob whose token may be pre-rotation stock, and
	// counting it as a fresh panel token fired a false escape
	// at boot, retiring the rotated set for a stale credential.
	// The console remains the escape route for profile-only
	// deployments (declared trade, hunt7 team1 P3-4).
	return ""
}

// subTokenAccepted reports whether tok may fetch the subscription:
// current token, or previous token inside its grace window.
// A honeypot hit is reported and never accepted. A burned token
// is accepted only inside its recorded grace window, never as
// the current token again.
func (s *runtimeState) subTokenAccepted(tok string) bool {
	// A duplicated x-sub-token header arrives comma-joined by
	// the head parser; each presented spelling must face the
	// decoy check, not only the joined string.
	for _, part := range strings.Split(tok, ",") {
		if s.checkHoneypot(part) {
			return false
		}
	}
	return s.subTokenAcceptedInner(tok)
}

// maxGraceWindow bounds any grace deadline, however it arrived
// (console, panel, profile, hand-edited settings). A deadline
// further out than the window is no grace at all, exactly like
// an unparseable/overflowing one: clamping it to now+window on
// every read rolled the cap forward forever, so a year-2100
// UNTIL from the panel/profile accepted a burned token
// permanently. The console already refuses such input; the
// acceptance path now agrees. (Rotation shifting a grace slot
// writes its own anchored 24h deadline, see capUntil there.)
const maxGraceWindow = 30 * 24 * time.Hour

// rejectedGraceUntil anchors an over-window deadline at first
// sight. The plain sliding comparison revived it once time
// advanced into the 30-day window (set +31d today, accepted for
// 30 days starting tomorrow; set 2100, accepted in 2099): the
// console refuses >30d at input, so an over-window value is
// invalid grace permanently, not grace that starts later. The
// boot/persist paths also tombstone it on disk (see
// anchorOverWindowGraceUntil / filterSettingsLayer), so the
// anchor survives restart; this registry covers the in-process
// window before any persist. An explicit console/persist write
// of an in-window value clears its entry.
var rejectedGraceUntilMu sync.Mutex
var rejectedGraceUntil = map[string]bool{}

func graceUntilOverWindow(raw string, now time.Time) bool {
	until, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	return err == nil && until > now.Add(maxGraceWindow).Unix()
}

func noteRejectedGraceUntil(raw string) {
	rejectedGraceUntilMu.Lock()
	rejectedGraceUntil[strings.TrimSpace(raw)] = true
	rejectedGraceUntilMu.Unlock()
}

func clearRejectedGraceUntil(raw string) {
	rejectedGraceUntilMu.Lock()
	delete(rejectedGraceUntil, strings.TrimSpace(raw))
	rejectedGraceUntilMu.Unlock()
}

func graceUntil(raw string, now time.Time) int64 {
	until, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || until <= 0 {
		return 0
	}
	if until > now.Add(maxGraceWindow).Unix() {
		noteRejectedGraceUntil(raw)
		return 0
	}
	rejectedGraceUntilMu.Lock()
	rejected := rejectedGraceUntil[strings.TrimSpace(raw)]
	rejectedGraceUntilMu.Unlock()
	if rejected {
		return 0
	}
	return until
}

// anchorOverWindowGraceUntil tombstones over-window grace
// deadlines at load: settings/profile/panel values never passed
// the console's 30-day refusal, and leaving them in place let
// the sliding window revive a burned token years later. The
// empty tombstone outranks the panel value on every later boot.
func (s *runtimeState) anchorOverWindowGraceUntil() {
	now := time.Now()
	updates := map[string]string{}
	for _, slot := range []string{"ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV2"} {
		raw := s.getEnv(slot+"_UNTIL", "")
		if graceUntilOverWindow(raw, now) {
			noteRejectedGraceUntil(raw)
			updates[slot+"_UNTIL"] = ""
		}
	}
	if len(updates) == 0 {
		return
	}
	s.mu.RLock()
	baseDir := s.baseDir
	s.mu.RUnlock()
	if baseDir == "" {
		// No settings home yet (unit-test shape): tombstone in
		// memory only; the registry rejects it either way.
		s.mu.Lock()
		for k := range updates {
			s.envOverrides[k] = ""
		}
		s.mu.Unlock()
		return
	}
	if err := s.persistAdminSettingsMode(updates, true); err != nil {
		consoleLogPush("[warn] 安全告警：超期宽限截止退役保存失败（内存中已退役）")
	} else {
		consoleLogPush("[warn] 安全告警：宽限截止超过30天上限，已退役该宽限")
	}
}

func (s *runtimeState) subTokenAcceptedInner(tok string) bool {
	want := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", ""))
	if want == "" {
		// Open subscription: every token is accepted, burned
		// ones included -- rejecting only the burned spelling
		// was an oracle confirming a value had been rotated.
		return true
	}
	now := time.Now()
	// Grace slots first for burned tokens: the pre-rotation
	// token is burned and grace-accepted at the same time.
	for _, slot := range []string{"ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV2"} {
		prev := strings.TrimSpace(s.getEnv(slot, ""))
		if prev == "" || prev == want {
			continue
		}
		until := graceUntil(s.getEnv(slot+"_UNTIL", ""), now)
		if until > now.Unix() && s.tokenOK(tok, prev) {
			return true
		}
	}
	if tok != "" && tokenBurned(s, tok) {
		return false
	}
	return s.tokenOK(tok, want)
}

// --- subscription token guessing rate limit --------------------
//
// Per-client failure budget: 20 wrong presented tokens in
// 10 minutes locks that client out of the subscription endpoint
// (same 404 either way). Honeypot presentation is checked
// before the limit so the alarm can never be rate-limited away.
type subTokenFailure struct {
	count int
	since time.Time
}

var subTokenGuardMu sync.Mutex
var subTokenFailures = map[string]*subTokenFailure{}

const (
	subTokenFailLimit  = 20
	subTokenFailWindow = 10 * time.Minute
)

func subTokenRateLimited(key string, now time.Time) bool {
	if key == "" {
		return false
	}
	subTokenGuardMu.Lock()
	defer subTokenGuardMu.Unlock()
	f := subTokenFailures[key]
	return f != nil && now.Sub(f.since) < subTokenFailWindow &&
		f.count >= subTokenFailLimit
}

// subTokenMaxFailures hard-caps the failure table: the sweep
// only drops expired windows, so a rotating-source flood inside
// one window grew it without bound. At the cap new keys are
// simply not recorded (known keys keep their budget); the
// honeypot check runs before the limit either way.
const subTokenMaxFailures = 4096

var subTokenLastSweep time.Time

func subTokenRecordFailure(key string, now time.Time) {
	if key == "" {
		return
	}
	subTokenGuardMu.Lock()
	defer subTokenGuardMu.Unlock()
	f := subTokenFailures[key]
	if f == nil && len(subTokenFailures) >= subTokenMaxFailures {
		// The sweep used to require len > cap while admission
		// refused at len >= cap: dead code, and one fill of
		// 4096 sources disabled the limit for every new source
		// until restart. Sweep expired windows (rate-limited),
		// then evict the oldest sampled entry so a new source
		// is always recorded -- a rotating-source attacker
		// already bypasses a per-client budget, while the
		// operator's fresh address must not stay unrecorded.
		if now.Sub(subTokenLastSweep) >= time.Second {
			subTokenLastSweep = now
			for k, e := range subTokenFailures {
				if now.Sub(e.since) >= subTokenFailWindow {
					delete(subTokenFailures, k)
				}
			}
		}
		if len(subTokenFailures) >= subTokenMaxFailures {
			victim := ""
			var victimF *subTokenFailure
			examined := 0
			for k, e := range subTokenFailures {
				if examined >= 64 && victimF != nil {
					break
				}
				examined++
				if victimF == nil || e.count < victimF.count ||
					(e.count == victimF.count && e.since.Before(victimF.since)) {
					victim, victimF = k, e
				}
			}
			if victim == "" {
				return
			}
			delete(subTokenFailures, victim)
		}
	}
	if f == nil || now.Sub(f.since) >= subTokenFailWindow {
		f = &subTokenFailure{since: now}
		subTokenFailures[key] = f
	}
	f.count++
}

func subTokenRecordSuccess(key string) {
	subTokenGuardMu.Lock()
	defer subTokenGuardMu.Unlock()
	delete(subTokenFailures, key)
}

// subTokensAccepted handles every token spelling a request
// presented (repeated query parameters, header): any honeypot
// among them trips the alarm and rejects; more than one distinct
// token rejects outright instead of letting a request guess
// several values at once.
// normalizePresentedTokens folds the spellings one request
// arrives in back to the tokens actually presented. The core
// passes a duplicated header as the comma-joined value plus its
// split spellings: judging all of them as distinct rejected a
// duplicated valid header, and split a genuine comma-bearing
// token into fake distinct guesses. A joined spelling whose
// parts are exactly the other presented spellings is one token
// (collapsed when every part is the same); anything else stays
// distinct and is rejected as a multi-guess below. The decoy
// check still sees every part either way.
func normalizePresentedTokens(toks []string) []string {
	seen := map[string]bool{}
	var distinct []string
	for _, tok := range toks {
		tok = strings.TrimSpace(tok)
		if tok == "" || seen[tok] {
			continue
		}
		seen[tok] = true
		distinct = append(distinct, tok)
	}
	for _, tok := range distinct {
		if !strings.Contains(tok, ",") {
			continue
		}
		parts := []string{}
		partSet := map[string]bool{}
		for _, part := range strings.Split(tok, ",") {
			part = strings.TrimSpace(part)
			if part != "" && !partSet[part] {
				partSet[part] = true
				parts = append(parts, part)
			}
		}
		others := 0
		folded := true
		for _, other := range distinct {
			if other == tok {
				continue
			}
			others++
			if !partSet[other] {
				folded = false
			}
		}
		if folded && others > 0 && others == len(parts) {
			if len(parts) == 1 {
				return parts
			}
			return []string{tok}
		}
	}
	return distinct
}

func (s *runtimeState) subTokensAccepted(toks []string, clientKey string) bool {
	distinct := normalizePresentedTokens(toks)
	for _, tok := range distinct {
		// Duplicated headers arrive comma-joined; check each
		// presented spelling against the decoy. Acceptance
		// still judges the joined value as one token, so a
		// genuine token containing a comma is not split.
		for _, part := range strings.Split(tok, ",") {
			if s.checkHoneypot(part) {
				return false
			}
		}
	}
	now := time.Now()
	if subTokenRateLimited(clientKey, now) {
		return false
	}
	if len(distinct) > 1 {
		subTokenRecordFailure(clientKey, now)
		return false
	}
	tok := ""
	if len(distinct) == 1 {
		tok = distinct[0]
	}
	if s.subTokenAcceptedInner(tok) {
		subTokenRecordSuccess(clientKey)
		return true
	}
	if tok != "" {
		subTokenRecordFailure(clientKey, now)
	}
	return false
}

// rotateResult is the honest disposition of a honeypot hit, so
// logs and the alert card never claim a rotation that the
// debounce (or a mint failure) prevented.
type rotateResult int

const (
	rotateFailed rotateResult = iota
	rotateDone
	rotateDebounced
	rotateHoneypotOnly // no subscription token set; decoy still replaced
)

// honeypotAlertGate is the process-wide alert debounce. It used to
// live on runtimeState, so every fresh state -- each test, each CI
// boot, each restart, each extra instance in the process --
// alerted on its first hit with no memory of the others, and a
// minute of parallel test runs became a minute of Telegram spam.
// One gate per process: a hit inside the window (or while an alert
// send is in flight) only increments the merged count, which the
// next delivered card reports. Cross-process instances cannot
// share this; the test/CI egress block in core.go is what stops
// those from reaching the operator at all.
var honeypotAlertGate struct {
	sync.Mutex
	last       time.Time
	suppressed int
	inFlight   bool
	// pendingAttempts carries a merged pending alert's retry
	// count across an in-flight merge, so absorbing the pending
	// entry never resets its backoff.
	pendingAttempts int
}

// resetHoneypotAlertGate clears the gate and any queued alert.
// Tests only; production never calls it.
func resetHoneypotAlertGate() {
	honeypotAlertGate.Lock()
	honeypotAlertGate.last = time.Time{}
	honeypotAlertGate.suppressed = 0
	honeypotAlertGate.inFlight = false
	honeypotAlertGate.pendingAttempts = 0
	honeypotAlertGate.Unlock()
	pendingHoneypotMu.Lock()
	pendingHoneypot = nil
	pendingHoneypotOwner = nil
	pendingHoneypotClaimed = nil
	pendingHoneypotMu.Unlock()
	rejectedGraceUntilMu.Lock()
	rejectedGraceUntil = map[string]bool{}
	rejectedGraceUntilMu.Unlock()
}

// claimHoneypotAlert takes the alert slot for a hit at now, or
// merges the hit into the suppressed count. A claimed alert
// absorbs any queued pending alert (its hits ride on this card
// instead of sending a second one) and inherits its retry
// attempts, so a failure of this send continues the backoff
// instead of resetting it. A pending alert still inside its
// failure backoff (nextTry in the future) blocks the claim: a
// fresh hit must not bypass the backoff and re-fire early.
func claimHoneypotAlert(s *runtimeState, now time.Time, sending bool) (bool, int, int) {
	restorePendingHoneypotAlert(s)
	honeypotAlertGate.Lock()
	defer honeypotAlertGate.Unlock()
	pendingHoneypotMu.Lock()
	pending := pendingHoneypot
	pendingHoneypotMu.Unlock()
	if honeypotAlertGate.inFlight ||
		(!honeypotAlertGate.last.IsZero() &&
			now.Sub(honeypotAlertGate.last) < honeypotDebounce) ||
		(pending != nil && now.Before(pending.nextTry)) {
		honeypotAlertGate.suppressed++
		return false, 0, 0
	}
	honeypotAlertGate.last = now
	if sending {
		honeypotAlertGate.inFlight = true
	}
	suppressed := honeypotAlertGate.suppressed
	honeypotAlertGate.suppressed = 0
	attempts := honeypotAlertGate.pendingAttempts
	honeypotAlertGate.pendingAttempts = 0
	pendingHoneypotMu.Lock()
	if p := pendingHoneypot; p != nil {
		suppressed += p.suppressed + 1
		if p.attempts > attempts {
			attempts = p.attempts
		}
		notePendingClaimedLocked(p)
		pendingHoneypot = nil
	}
	pendingHoneypotMu.Unlock()
	return true, suppressed, attempts
}

// checkHoneypot reports whether tok is the decoy. Alert and log
// are debounced on the same 10-minute window as rotation: a
// flood of hits must not flood Telegram, the console log ring,
// or stamp a timing fingerprint of one outbound alert per 404.
// Suppressed hits are counted and reported on the next alert;
// when notifications are off the alert is queued and flushed
// when they are enabled, not dropped.
func (s *runtimeState) checkHoneypot(tok string) bool {
	// Trim like the GET path (subTokensAccepted) does: a padded
	// decoy on a non-GET probe must trip the same alarm.
	tok = strings.TrimSpace(tok)
	hp := strings.TrimSpace(s.getEnv("HONEYPOT_TOKEN", ""))
	if hp == "" || tok == "" || !s.tokenOK(tok, hp) {
		return false
	}
	now := time.Now()
	result := s.rotateOnHoneypotResult(now)
	enabled := s.tgNotifyEnabled()
	alert, suppressed, attempts := claimHoneypotAlert(s, now, enabled)
	s.honeypotMu.Lock()
	if alert {
		s.lastHoneypotAlert = now
		s.honeypotSuppressed = 0
	} else {
		s.honeypotSuppressed++
	}
	s.honeypotMu.Unlock()
	if !alert {
		return true
	}
	switch result {
	case rotateDone:
		consoleLogPush("[warn] 安全告警：诱饵凭据被使用，疑似未授权读取，已自动轮换订阅令牌（旧令牌宽限24小时）")
	case rotateDebounced:
		consoleLogPush("[warn] 安全告警：诱饵凭据被使用，10分钟内已轮换过，本次未重复轮换")
	case rotateHoneypotOnly:
		consoleLogPush("[warn] 安全告警：诱饵凭据被使用，未设订阅令牌，仅更换诱饵")
	default:
		consoleLogPush("[warn] 安全告警：诱饵凭据被使用，自动轮换失败，请手动更换订阅令牌")
	}
	if enabled {
		go s.notifyHoneypotResultAttempts(result, now, suppressed, attempts)
	} else {
		queuePendingHoneypotAlert(s, result, now, suppressed, attempts)
	}
	return true
}

// pendingHoneypot is the single process-wide queued alert: hits
// raised while notifications were off, or whose send failed,
// merge into one entry instead of one per state. nextTry is the
// failure backoff; queueing a newer hit never resets it, so a
// failing send cannot be retried early by fresh hits.
type pendingHoneypotAlert struct {
	result     rotateResult
	stamp      time.Time
	suppressed int
	nextTry    time.Time
	attempts   int
}

// honeypotAlertBackoffCap bounds the pending-alert retry delay:
// transient failures back off exponentially from 5 minutes, a
// 429 honours retry_after, and neither may park the alert
// beyond the cap.
const honeypotAlertBackoffCap = 6 * time.Hour

func honeypotAlertBackoff(attempts int) time.Duration {
	d := 5 * time.Minute
	for i := 0; i < attempts && d < honeypotAlertBackoffCap; i++ {
		d *= 2
	}
	if d > honeypotAlertBackoffCap {
		d = honeypotAlertBackoffCap
	}
	return d
}

var pendingHoneypotMu sync.Mutex
var pendingHoneypot *pendingHoneypotAlert

// pendingHoneypotClaimed records the encoded records a claim or
// flush has taken out of memory while their sealed copy is still
// on disk. Restore must not resurrect exactly those: a hit
// landing mid-send restored the in-flight record, and the
// success path then re-persisted it as a newer alert and sent
// it again. Process-only on purpose -- a crash mid-send leaves
// the disk record for the next boot to deliver. A successful
// persist of the current queue clears the set (the disk no
// longer holds any claimed record).
var pendingHoneypotClaimed map[string]bool

// notePendingClaimedLocked: caller holds pendingHoneypotMu.
func notePendingClaimedLocked(p *pendingHoneypotAlert) {
	if p == nil {
		return
	}
	if pendingHoneypotClaimed == nil {
		pendingHoneypotClaimed = map[string]bool{}
	}
	pendingHoneypotClaimed[encodePendingHoneypot(p)] = true
}

// pendingHoneypotOwner is the state whose sealed settings carry
// the queued alert, so paths without a state handle (backoff
// stamping) can still persist it.
var pendingHoneypotOwner *runtimeState

// honeypotPendingKey is the sealed-settings record of the queued
// alert: "result,stampUnix,suppressed,attempts,nextTryUnix". The
// queue used to be process memory only, so a restart during a
// notification outage (or with notifications off) silently lost
// the intrusion alert forever -- the decoy had already rotated,
// so nothing re-triggered it.
const honeypotPendingKey = "HONEYPOT_PENDING"

func encodePendingHoneypot(p *pendingHoneypotAlert) string {
	nextTry := int64(0)
	if !p.nextTry.IsZero() {
		nextTry = p.nextTry.Unix()
	}
	return fmt.Sprintf("%d,%d,%d,%d,%d", int(p.result),
		p.stamp.Unix(), p.suppressed, p.attempts, nextTry)
}

func decodePendingHoneypot(raw string) *pendingHoneypotAlert {
	parts := strings.Split(strings.TrimSpace(raw), ",")
	if len(parts) != 5 {
		return nil
	}
	nums := make([]int64, 5)
	for i, part := range parts {
		n, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64)
		if err != nil {
			return nil
		}
		nums[i] = n
	}
	if nums[0] < 0 || nums[0] > int64(rotateHoneypotOnly) ||
		nums[1] <= 0 || nums[2] < 0 || nums[2] > 1000000 ||
		nums[3] < 0 || nums[3] > 1000000 || nums[4] < 0 {
		return nil
	}
	p := &pendingHoneypotAlert{
		result:     rotateResult(nums[0]),
		stamp:      time.Unix(nums[1], 0),
		suppressed: int(nums[2]),
		attempts:   int(nums[3]),
	}
	if nums[4] > 0 {
		p.nextTry = time.Unix(nums[4], 0)
	}
	return p
}

// persistPendingHoneypotAlert seals the current queue (or its
// absence) into the owner's settings. Best-effort with a loud
// log: the in-memory queue still retries this process either way.
func persistPendingHoneypotAlert(s *runtimeState) {
	if s == nil {
		return
	}
	s.mu.RLock()
	baseDir := s.baseDir
	s.mu.RUnlock()
	if baseDir == "" {
		return
	}
	pendingHoneypotMu.Lock()
	pending := pendingHoneypot
	pendingHoneypotMu.Unlock()
	value := ""
	if pending != nil {
		value = encodePendingHoneypot(pending)
	}
	if err := s.persistAdminSettingsMode(
		map[string]string{honeypotPendingKey: value}, true); err != nil {
		consoleLogPush("[warn] 安全告警：待发告警落盘失败（内存中仍会重试）")
	} else {
		pendingHoneypotMu.Lock()
		pendingHoneypotClaimed = nil
		pendingHoneypotMu.Unlock()
	}
}

// restorePendingHoneypotAlert reloads the queued alert from the
// sealed settings layer after a restart. Settings-layer only
// (read from disk, never the merged view), so an environ/profile
// value cannot forge an alert. Called lazily from the flush and
// claim paths -- the TG watcher polls flush, so a restored alert
// sends on the first poll after notifications are on.
func restorePendingHoneypotAlert(s *runtimeState) {
	if s == nil {
		return
	}
	s.mu.RLock()
	baseDir := s.baseDir
	s.mu.RUnlock()
	if baseDir == "" {
		return
	}
	pendingHoneypotMu.Lock()
	if pendingHoneypot != nil {
		pendingHoneypotOwner = s
		pendingHoneypotMu.Unlock()
		return
	}
	pendingHoneypotMu.Unlock()
	layer := readSettingsLayer(filepath.Join(baseDir,
		"driftline-settings.dat"))
	p := decodePendingHoneypot(layer[honeypotPendingKey])
	if p == nil {
		return
	}
	pendingHoneypotMu.Lock()
	if pendingHoneypot == nil && !pendingHoneypotClaimed[encodePendingHoneypot(p)] {
		pendingHoneypot = p
		pendingHoneypotOwner = s
	}
	pendingHoneypotMu.Unlock()
}

// clearPersistedPendingHoneypotAlert drops the sealed record
// after delivery (or a permanent refusal), unless a newer alert
// has queued meanwhile -- that one is persisted instead.
func clearPersistedPendingHoneypotAlert(s *runtimeState, stamp time.Time) {
	pendingHoneypotMu.Lock()
	queued := pendingHoneypot != nil
	pendingHoneypotMu.Unlock()
	if queued {
		persistPendingHoneypotAlert(s)
		return
	}
	if s == nil {
		return
	}
	s.mu.RLock()
	baseDir := s.baseDir
	s.mu.RUnlock()
	if baseDir == "" {
		return
	}
	layer := readSettingsLayer(filepath.Join(baseDir,
		"driftline-settings.dat"))
	if p := decodePendingHoneypot(layer[honeypotPendingKey]); p != nil &&
		p.stamp.After(stamp) {
		pendingHoneypotMu.Lock()
		claimed := pendingHoneypotClaimed[encodePendingHoneypot(p)]
		pendingHoneypotMu.Unlock()
		if !claimed {
			return // a newer alert's record; not ours to clear
		}
	}
	if layer[honeypotPendingKey] == "" {
		return
	}
	persistPendingHoneypotAlert(s)
}

func queuePendingHoneypotAlert(s *runtimeState, result rotateResult, stamp time.Time, suppressed, attempts int) {
	queuePendingHoneypotAlertRetry(s, result, stamp, suppressed, attempts, time.Time{})
}

// queuePendingHoneypotAlertRetry queues with its backoff deadline
// in the same critical section: queue-then-stamp left a window
// where flush saw an expired nextTry and retried inside the
// backoff it was supposed to honour.
func queuePendingHoneypotAlertRetry(s *runtimeState, result rotateResult, stamp time.Time, suppressed, attempts int, nextTry time.Time) {
	restorePendingHoneypotAlert(s)
	pendingHoneypotMu.Lock()
	if s != nil {
		pendingHoneypotOwner = s
	}
	if old := pendingHoneypot; old != nil {
		if old.attempts > attempts {
			attempts = old.attempts
		}
		if old.nextTry.After(nextTry) {
			nextTry = old.nextTry
		}
		pendingHoneypot = &pendingHoneypotAlert{
			result:     result,
			stamp:      old.stamp,
			suppressed: suppressed + old.suppressed + 1,
			nextTry:    nextTry,
			attempts:   attempts,
		}
		pendingHoneypotMu.Unlock()
		persistPendingHoneypotAlert(s)
		return
	}
	pendingHoneypot = &pendingHoneypotAlert{result: result, stamp: stamp,
		suppressed: suppressed, attempts: attempts, nextTry: nextTry}
	pendingHoneypotMu.Unlock()
	persistPendingHoneypotAlert(s)
}

func setPendingHoneypotNextTry(t time.Time) {
	pendingHoneypotMu.Lock()
	owner := pendingHoneypotOwner
	changed := false
	if pendingHoneypot != nil && pendingHoneypot.nextTry.Before(t) {
		pendingHoneypot.nextTry = t
		changed = true
	}
	pendingHoneypotMu.Unlock()
	if changed {
		persistPendingHoneypotAlert(owner)
	}
}

// flushPendingHoneypotAlert sends the queued alert once
// notifications are enabled (called from the TG watcher). If a
// direct alert is already in flight the queued hits merge into
// the suppressed pool instead of sending a second card.
func (s *runtimeState) flushPendingHoneypotAlert() {
	restorePendingHoneypotAlert(s)
	if !s.tgNotifyEnabled() {
		return
	}
	pendingHoneypotMu.Lock()
	pending := pendingHoneypot
	if pending == nil || time.Now().Before(pending.nextTry) {
		pendingHoneypotMu.Unlock()
		return
	}
	notePendingClaimedLocked(pending)
	pendingHoneypot = nil
	pendingHoneypotMu.Unlock()
	honeypotAlertGate.Lock()
	if honeypotAlertGate.inFlight {
		honeypotAlertGate.suppressed += pending.suppressed + 1
		if pending.attempts > honeypotAlertGate.pendingAttempts {
			honeypotAlertGate.pendingAttempts = pending.attempts
		}
		honeypotAlertGate.Unlock()
		return
	}
	honeypotAlertGate.inFlight = true
	pending.suppressed += honeypotAlertGate.suppressed
	honeypotAlertGate.suppressed = 0
	if honeypotAlertGate.pendingAttempts > pending.attempts {
		pending.attempts = honeypotAlertGate.pendingAttempts
	}
	honeypotAlertGate.pendingAttempts = 0
	honeypotAlertGate.Unlock()
	// Attempts ride through the flush: dropping them here reset
	// the backoff to 5 minutes on every retry, forever.
	go s.notifyHoneypotResultAttempts(pending.result, pending.stamp,
		pending.suppressed, pending.attempts)
}

// --- Auto-rotation on a honeypot hit -----------------------------------
//
// The cat read memory/state, so every credential it could have seen
// is burned: mint a fresh ACCESS_TOKEN and a fresh HONEYPOT_TOKEN,
// keep the old subscription token as ACCESS_TOKEN_PREV for a 24h
// grace (imported clients/subscriptions keep working, nobody has to
// re-import), and persist into the sealed settings. Node UUID and
// tunnel credentials are deliberately NOT touched. The
// ACCESS_TOKEN_ROTATED marker makes the rotated values win over a
// panel environment variable after a restart (same pattern as
// RELAY_CONSOLE for the relay fields). Debounced: repeat hits
// inside 10 minutes do not rotate again.
//
// Escape is record-based, not inferred: the panel token's
// fingerprint at rotation time is recorded
// (ACCESS_TOKEN_PANEL_FP, "-" when the panel had none), and every
// burned credential's fingerprint is kept (ACCESS_TOKEN_BURNED).
// An unchanged panel token therefore never "escapes" back into
// force -- not after the grace expires, not after PREV is
// cleared, not after repeated hits. Only a genuinely fresh panel
// token (different from the record, never burned, not a grace
// token) hands ownership back, and the next persist then retires
// the whole rotated set.

const honeypotGrace = 24 * time.Hour
const honeypotDebounce = 10 * time.Minute

func rotationKey(key string) bool {
	switch key {
	case "ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV_UNTIL",
		"ACCESS_TOKEN_PREV2", "ACCESS_TOKEN_PREV2_UNTIL", "HONEYPOT_TOKEN":
		return true
	}
	return false
}

// rotationEscape reports a genuine operator escape: the panel now
// carries a fresh token that is neither the recorded
// pre-rotation panel token, nor a grace/current token, nor
// burned. layer/updates let the persist filter judge with the
// on-disk values; nil means judge from memory alone.
func (s *runtimeState) rotationEscape(layer, updates map[string]string) bool {
	if updates != nil {
		if _, ok := updates["ACCESS_TOKEN"]; ok {
			return false // console is taking ownership right now
		}
		if updates["ACCESS_TOKEN_ROTATED"] == "1" {
			return false
		}
	}
	// Escape retires a rotated set; without the ROTATED marker
	// (legacy file, marker stripped as stock, hand edit) there
	// is no rotated set, and a panel-token change must not make
	// an unrelated persist tombstone the decoy/grace entries.
	// Same precondition as retireRotationEscapeAtBoot and
	// rotationOwned.
	// A stock marker (exact profile/environ copy) confers no
	// ownership -- markerOwned's rule. Without it, a template
	// carrying ROTATED=1 + panel record made the first panel
	// token change tombstone a decoy/grace set that was never
	// a real rotated set.
	marker := false
	s.mu.RLock()
	memMarker := s.envOverrides["ACCESS_TOKEN_ROTATED"] == "1"
	s.mu.RUnlock()
	if (memMarker || (layer != nil && layer["ACCESS_TOKEN_ROTATED"] == "1")) &&
		!s.sourceCopyValue("ACCESS_TOKEN_ROTATED", "1") {
		marker = true
	}
	if updates != nil && updates["ACCESS_TOKEN_ROTATED"] == "1" {
		marker = true
	}
	if !marker {
		return false
	}
	panel := s.panelAccessToken()
	if panel == "" {
		return false
	}
	known := map[string]bool{}
	var recorded []string
	s.mu.RLock()
	// The live decoy is known too: a panel token copied from the
	// decoy must not count as a fresh-token escape and promote
	// the decoy to the real credential.
	for _, k := range []string{"ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV2", "HONEYPOT_TOKEN"} {
		if v := strings.TrimSpace(s.envOverrides[k]); v != "" {
			known[v] = true
		}
	}
	if v := strings.TrimSpace(s.envOverrides["ACCESS_TOKEN_PANEL_FP"]); v != "" &&
		!s.sourceCopyValue("ACCESS_TOKEN_PANEL_FP", v) {
		recorded = append(recorded, v)
	}
	s.mu.RUnlock()
	if layer != nil {
		for _, k := range []string{"ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV2", "HONEYPOT_TOKEN"} {
			if v := strings.TrimSpace(layer[k]); v != "" {
				known[v] = true
			}
		}
		if v := strings.TrimSpace(layer["ACCESS_TOKEN_PANEL_FP"]); v != "" &&
			!s.sourceCopyValue("ACCESS_TOKEN_PANEL_FP", v) {
			recorded = append(recorded, v)
		}
	}
	if len(recorded) == 0 {
		// Legacy rotation without a record: fail closed. The
		// console remains an escape route; inferring escape
		// from an unknown panel token is what resurrected
		// burned tokens.
		return false
	}
	if known[panel] {
		return false
	}
	// Memory and layer records are a union, like the known set:
	// a stale layer fingerprint (persist failure / backup
	// rollback) must not override the live record matching the
	// unchanged panel token. A stock record counts for neither
	// side (filtered above).
	for _, rec := range recorded {
		if rec != "-" && tokenFingerprint(panel) == strings.ToLower(rec) {
			return false
		}
	}
	if s.burnedFingerprints(layer)[tokenFingerprint(panel)] {
		return false
	}
	return true
}

func (s *runtimeState) rotationOwned() bool {
	s.mu.RLock()
	owned := s.envOverrides["ACCESS_TOKEN_ROTATED"] == "1"
	s.mu.RUnlock()
	if !owned {
		return false
	}
	return !s.rotationEscape(nil, nil)
}

// retireRotationEscapeAtBoot retires the whole rotated set at
// boot when the panel carries a genuinely fresh token. Escape
// used to take effect only on the next persist: until then the
// old decoy stayed armed, grace tokens stayed accepted and the
// marker stayed on disk, even though the fresh panel token was
// already the live credential. Burned fingerprints and the
// panel record stay; only the rotated set and marker go.
func (s *runtimeState) retireRotationEscapeAtBoot() {
	s.anchorOverWindowGraceUntil()
	s.mu.RLock()
	marker := s.envOverrides["ACCESS_TOKEN_ROTATED"] == "1"
	s.mu.RUnlock()
	if !marker || !s.rotationEscape(nil, nil) {
		return
	}
	// An empty update set: the persist filter's escape path
	// purges the rotated set from disk and memory and writes
	// empty tombstones pressing the panel's old decoy/grace
	// values, which otherwise resurrect on purge. Commit even
	// if the write fails -- the decoy must not stay armed in
	// this process.
	if err := s.persistAdminSettingsMode(map[string]string{}, true); err != nil {
		consoleLogPush("[warn] 安全告警：旧轮换凭据退役保存失败（内存中已退役）")
	} else {
		consoleLogPush("[ok] 检测到面板新令牌，旧轮换凭据已退役")
	}
}

func mintToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// rotateOnHoneypot burns the exposed credentials (bool form kept
// for existing callers/tests).
func (s *runtimeState) rotateOnHoneypot(now time.Time) bool {
	r := s.rotateOnHoneypotResult(now)
	return r == rotateDone || r == rotateDebounced || r == rotateHoneypotOnly
}

func (s *runtimeState) rotateOnHoneypotResult(now time.Time) rotateResult {
	s.honeypotMu.Lock()
	defer s.honeypotMu.Unlock()
	if !s.lastHoneypotRotate.IsZero() && now.Sub(s.lastHoneypotRotate) < honeypotDebounce {
		return rotateDebounced
	}
	cur := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", ""))
	oldHP := strings.TrimSpace(s.getEnv("HONEYPOT_TOKEN", ""))
	prev := strings.TrimSpace(s.getEnv("ACCESS_TOKEN_PREV", ""))
	prev2 := strings.TrimSpace(s.getEnv("ACCESS_TOKEN_PREV2", ""))
	burned := s.burnedFingerprints(nil)
	for _, v := range []string{cur, prev, prev2, oldHP} {
		if v != "" {
			burned[tokenFingerprint(v)] = true
		}
	}
	mintFresh := func() (string, error) {
		for i := 0; i < 8; i++ {
			v, err := mintToken()
			if err != nil {
				return "", err
			}
			if !burned[tokenFingerprint(v)] && v != cur && v != prev &&
				v != prev2 && v != oldHP {
				return v, nil
			}
		}
		return "", errMintCollision
	}
	newHP, err := mintFresh()
	if err != nil {
		consoleLogPush("[warn] 安全告警：令牌轮换生成失败")
		return rotateFailed
	}
	updates := map[string]string{
		"HONEYPOT_TOKEN":       newHP,
		"ACCESS_TOKEN_ROTATED": "1",
	}
	if panel := s.panelAccessToken(); panel != "" {
		updates["ACCESS_TOKEN_PANEL_FP"] = tokenFingerprint(panel)
	} else {
		updates["ACCESS_TOKEN_PANEL_FP"] = "-"
	}
	result := rotateHoneypotOnly
	// Every grace credential this rotation burns gets at most the
	// documented 24h from now, whatever deadline it carried in:
	// an operator/panel UNTIL of 2100 (or an overflowing one)
	// must not keep a burned token accepted past the rotation.
	graceCap := now.Add(honeypotGrace).Unix()
	capUntil := func(raw string) int64 {
		// Anchored cap, written to disk below: a far-future
		// deadline is pulled back to the rotation grace, an
		// unparseable/overflowing one is no grace. (The
		// acceptance path rejects far deadlines outright;
		// here the shifted slot gets a real, fixed deadline.)
		until, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || until <= 0 {
			return 0
		}
		if until > graceCap {
			return graceCap
		}
		return until
	}
	if cur != "" {
		newTok, err := mintFresh()
		if err != nil {
			consoleLogPush("[warn] 安全告警：令牌轮换生成失败")
			return rotateFailed
		}
		updates["ACCESS_TOKEN"] = newTok
		// Shift a still-valid grace token to PREV2 instead of
		// voiding it: a second hit inside 24h must not break
		// clients imported under the token before last. Its
		// deadline is capped at the rotation grace, not kept
		// verbatim.
		prevUntil := capUntil(s.getEnv("ACCESS_TOKEN_PREV_UNTIL", ""))
		prev2Until := capUntil(s.getEnv("ACCESS_TOKEN_PREV2_UNTIL", ""))
		switch {
		case prev != "" && prev != cur && prev != oldHP && prevUntil > now.Unix():
			updates["ACCESS_TOKEN_PREV2"] = prev
			updates["ACCESS_TOKEN_PREV2_UNTIL"] = strconv.FormatInt(prevUntil, 10)
		case prev2 != "" && prev2 != oldHP && prev2Until > now.Unix():
			// Retained PREV2: same cap, token kept.
			updates["ACCESS_TOKEN_PREV2_UNTIL"] = strconv.FormatInt(prev2Until, 10)
		case prev2 != "":
			updates["ACCESS_TOKEN_PREV2"] = ""
			updates["ACCESS_TOKEN_PREV2_UNTIL"] = ""
		}
		if cur == oldHP {
			// The current token IS the decoy value just
			// proved leaked: no grace for it.
			updates["ACCESS_TOKEN_PREV"] = ""
			updates["ACCESS_TOKEN_PREV_UNTIL"] = ""
		} else {
			updates["ACCESS_TOKEN_PREV"] = cur
			updates["ACCESS_TOKEN_PREV_UNTIL"] = strconv.FormatInt(graceCap, 10)
		}
		result = rotateDone
	} else {
		// Honeypot-only: no current token to rotate, but the
		// grace slots were just burned too. Leaving them (with
		// a far-future UNTIL) accepted a burned token the
		// moment a new current token was set; clear both slots.
		updates["ACCESS_TOKEN_PREV"] = ""
		updates["ACCESS_TOKEN_PREV_UNTIL"] = ""
		updates["ACCESS_TOKEN_PREV2"] = ""
		updates["ACCESS_TOKEN_PREV2_UNTIL"] = ""
	}
	// Persist the burned set bounded at 32, oldest pruned
	// first: the stored order is chronological and the
	// just-burned credentials append last. (Map iteration
	// order used to prune at random, sometimes dropping the
	// credential burned seconds ago.)
	s.mu.RLock()
	storedBurned := s.envOverrides["ACCESS_TOKEN_BURNED"]
	s.mu.RUnlock()
	var fps []string
	seenFP := map[string]bool{}
	for _, fp := range strings.Split(storedBurned, ",") {
		if fp = strings.ToLower(strings.TrimSpace(fp)); fp != "" && !seenFP[fp] {
			seenFP[fp] = true
			fps = append(fps, fp)
		}
	}
	for _, v := range []string{prev2, prev, cur, oldHP} {
		if v == "" {
			continue
		}
		fp := tokenFingerprint(v)
		// A reburn refreshes position: a fingerprint already in
		// the table (still sitting in a grace slot, burned again
		// now) moves to the tail, or the 32-cap prune below
		// could drop exactly the credential just burned.
		for i, old := range fps {
			if old == fp {
				fps = append(fps[:i], fps[i+1:]...)
				break
			}
		}
		seenFP[fp] = true
		fps = append(fps, fp)
	}
	if len(fps) > 32 {
		fps = fps[len(fps)-32:]
	}
	updates["ACCESS_TOKEN_BURNED"] = strings.Join(fps, ",")
	// In-memory overrides apply even if the sealed write fails, so
	// this process is protected either way; the failure is logged.
	// (Ordinary saves commit memory only after a successful write.)
	if err := s.persistAdminSettingsMode(updates, true); err != nil {
		consoleLogPush("[warn] 安全告警：令牌轮换保存失败（内存中已生效）")
	}
	s.lastHoneypotRotate = now
	return result
}

var errMintCollision = &mintCollisionError{}

type mintCollisionError struct{}

func (*mintCollisionError) Error() string { return "mint collision" }

// --- Instance identity for notifications -------------------------------
//
// One operator runs many mice and every alert lands in the same chat,
// so a bare "honeypot presented" does not say WHICH mouse rang. Every
// notification therefore carries an identity line: instance name,
// form, host and time. The name is operator-chosen (NOTIFY_NAME in
// the console or environment, alias INSTANCE_NAME); without one it
// falls back to the node prefix, then the machine hostname, and the
// host falls back through the addresses the runtime already knows.
// No network I/O here: an alert must never block on a probe, and the
// identity must never carry a secret (name/host/form/time only).

// cleanNotifyLabel trims a label to one short printable line so a
// typed name cannot break the message layout.
func cleanNotifyLabel(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(v))
	r := []rune(v)
	if len(r) > 48 {
		r = r[:48]
	}
	return strings.TrimSpace(string(r))
}

// notifyForm names the deployment form plus tunnel mode, e.g.
// "thin/quick", "classic/fixed", "offline".
func (s *runtimeState) notifyForm() string {
	form := "classic"
	switch {
	case s.offlineMode():
		form = "offline"
	case s.pluginMode():
		form = "thin"
	}
	s.mu.RLock()
	mode := strings.TrimSpace(s.tunnelMode)
	disabled := s.disableArgo
	s.mu.RUnlock()
	if disabled || mode == "" {
		return form
	}
	return form + "/" + mode
}

// notifyParts resolves (instance name, form, host:port) with no
// network I/O, shared by the one-line identity and the honeypot card.
func (s *runtimeState) notifyParts() (string, string, string) {
	name := cleanNotifyLabel(s.getEnv("NOTIFY_NAME", ""))
	if name == "" {
		name = cleanNotifyLabel(s.getEnv("NODE_PREFIX", ""))
	}
	hostname, _ := os.Hostname()
	if name == "" {
		name = cleanNotifyLabel(hostname)
	}
	if name == "" {
		name = "未命名"
	}
	s.mu.RLock()
	serverIP := strings.TrimSpace(s.serverIP)
	argo := strings.TrimSpace(s.argoDomain)
	if argo == "" {
		argo = strings.TrimSpace(s.tunnelHost)
	}
	port := s.port
	s.mu.RUnlock()
	host := s.manualNodeHost()
	withPort := true
	if host == "" {
		host = serverIP
	}
	if host == "" {
		host = argo
		withPort = false // relay name is dialled on 443, not s.port
	}
	if host == "" {
		host = cleanNotifyLabel(s.getEnv("PUBLIC_HOST", ""))
		withPort = false
	}
	if host == "" {
		host = cleanNotifyLabel(hostname)
	}
	if host == "" {
		host = "未知主机"
	}
	if mp := s.manualNodePort(); mp > 0 {
		port = mp
	}
	if withPort && port >= 1 && port <= 65535 {
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			host = "[" + host + "]"
		}
		host += ":" + strconv.Itoa(port)
	}
	return name, s.notifyForm(), host
}

// notifyTime renders an instant in UTC+8 (the operator's clock),
// whatever timezone the panel host runs in.
func notifyTime(now time.Time) string {
	return now.In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02 15:04:05 +08:00")
}

// notifyIdentityAt renders the identity line at a given instant
// (split out so tests can pin the clock).
func (s *runtimeState) notifyIdentityAt(now time.Time) string {
	name, form, host := s.notifyParts()
	return notifyMarkPrefix + name + " · 形态: " + form +
		" · 主机: " + host + " · 时间: " + notifyTime(now)
}

// honeypotCardAt is the operator-approved cute alert card: which
// mouse (instance/form), where (IP:port), when (UTC+8), and the
// disposition (auto-rotated, nodes/tunnel untouched).
func (s *runtimeState) honeypotCardAt(now time.Time, rotated bool) string {
	return s.honeypotCardSuppressed(now, rotated, 0)
}

func (s *runtimeState) honeypotCardSuppressed(now time.Time, rotated bool, suppressed int) string {
	result := rotateFailed
	if rotated {
		result = rotateDone
	}
	return s.honeypotCardResult(now, result, suppressed)
}

func (s *runtimeState) honeypotCardResult(now time.Time, result rotateResult, suppressed int) string {
	name, form, host := s.notifyParts()
	lock := alertLockLine
	switch result {
	case rotateDone:
	case rotateDebounced:
		lock = "🔒 10 分钟内已自动轮换过，本次未重复轮换；节点与隧道照常"
	case rotateHoneypotOnly:
		lock = "🔒 未设订阅令牌，仅更换了诱饵凭据；节点与隧道照常"
	default:
		lock = "订阅令牌未自动轮换（轮换失败），请手动更换；节点与隧道照常"
	}
	card := alertHeadLine +
		"📍 " + html.EscapeString(name) + " · " + html.EscapeString(form) + "\n" +
		"🌐 " + html.EscapeString(host) + " · " + notifyTime(now) + "\n" +
		lock
	if suppressed > 0 {
		card += "\n（另有 " + strconv.Itoa(suppressed) + " 次命中已合并，未逐条告警）"
	}
	return card
}

func (s *runtimeState) notifyIdentity() string {
	return s.notifyIdentityAt(time.Now())
}

// notifyHoneypot alerts via the existing notification channel with
// the cute card. Rotation already happened in checkHoneypot; the
// card only reports it. It never carries a secret.
func (s *runtimeState) notifyHoneypot(rotated bool, stamp time.Time, suppressed int) {
	result := rotateFailed
	if rotated {
		result = rotateDone
	}
	alert, merged, attempts := claimHoneypotAlert(s, time.Now(), true)
	if !alert {
		return
	}
	s.notifyHoneypotResultAttempts(result, stamp, suppressed+merged, attempts)
}

// notifyHoneypotResult sends one claimed alert; the caller holds
// the gate's in-flight slot. Success restarts the debounce window
// at delivery. Failure keeps the window stamp -- rolling it back
// let the very next hit re-alert immediately, so an ambiguous
// failure (delivered, but the response was lost) duplicated the
// card and a hit flood during an outage re-fired per hit. The
// failed alert instead queues as the single pending entry and
// retries after a backoff; hits meanwhile merge into the count.
func (s *runtimeState) notifyHoneypotResult(result rotateResult, stamp time.Time, suppressed int, requeue bool) bool {
	return s.notifyHoneypotResultAttempts(result, stamp, suppressed, 0)
}

// notifyHoneypotResultAttempts is notifyHoneypotResult with the
// pending alert's prior attempt count: failure requeues with
// attempts+1 and a backoff from the prior count, so retries
// through the real flush path keep backing off to the cap.
func (s *runtimeState) notifyHoneypotResultAttempts(result rotateResult, stamp time.Time, suppressed, attempts int) bool {
	// The card carries the hit time, not the send time: a
	// queued alert flushed hours later must not misdate the
	// intrusion.
	cardAt := stamp
	if cardAt.IsZero() {
		cardAt = time.Now()
	}
	err := s.sendTelegramText(s.honeypotCardResult(cardAt, result, suppressed))
	honeypotAlertGate.Lock()
	honeypotAlertGate.inFlight = false
	// Success and failure both stamp the gate at completion:
	// leaving the claim-time stamp on failure let the next hit
	// claim immediately once the send had taken a while,
	// bypassing the pending backoff.
	honeypotAlertGate.last = time.Now()
	if err == nil {
		honeypotAlertGate.pendingAttempts = 0
	}
	honeypotAlertGate.Unlock()
	if err != nil {
		s.honeypotAlertFailed(stamp, suppressed)
		var te *tgSendError
		if errorAsTGError(err, &te) && te.permanent {
			// Permanent verdict (bad token/chat, redirect):
			// retrying can never land this card. Drop it
			// instead of queueing it for the life of the
			// process; the console log line is the record.
			consoleLogPush("[warn] 安全告警：告警发送被永久拒绝，已放弃重试，请检查通知配置")
			clearPersistedPendingHoneypotAlert(s, stamp)
			return false
		}
		consoleLogPush("[warn] 安全告警：告警发送失败，已排队重试")
		// Self-computed backoff is capped; Telegram's
		// retry_after is not (same ruling as the watcher):
		// retrying inside the flood window extends the ban.
		delay := honeypotAlertBackoff(attempts)
		if ra := tgRetryAfter(err); ra > delay {
			delay = ra
		}
		queuePendingHoneypotAlertRetry(s, result, stamp, suppressed,
			attempts+1, time.Now().Add(delay))
		return false
	}
	clearPersistedPendingHoneypotAlert(s, stamp)
	return true
}

// honeypotAlertFailed records a failed send without releasing
// the debounce stamp: the window stays consumed and the pending
// entry carries the merged count into the backoff retry, so
// neither the next hit nor the retry can double-send. The stamp
// and suppressed arguments are kept for call-site clarity; the
// count itself lives in the pending entry, not pooled twice.
func (s *runtimeState) honeypotAlertFailed(stamp time.Time, suppressedOpt ...int) {
	honeypotAlertGate.Lock()
	honeypotAlertGate.inFlight = false
	honeypotAlertGate.Unlock()
}
