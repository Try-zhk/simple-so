package main

// Single connector supervisor (refactor group04).
//
// Before: four layers retried the connector and guessed each
// other's state (tunnelwrap start, netManager retry/wedged,
// reach watchdog word ladder, driveConnector manual heal), and
// the connector's own death reason (cf_lasterr / cf_probe) was
// never wired to the panel. Now this type is the only place
// that decides what happens next to the connector:
//
//   - one desired snapshot (want / pair / proto), versioned by
//     fingerprint: any config change starts a fresh episode;
//   - one status snapshot the panel renders verbatim;
//   - one written-down ladder, one variable at a time
//     (P2-12): trial 1 as configured; fixed+quic/auto 90s
//     unregistered -> fixed+http2 (pair kept: a UDP-only
//     failure must not cost the fixed domain), then
//     quick+http2; fixed+http2 and quick+quic/auto go
//     straight to quick+http2; final trial unregistered ->
//     one 7844 probe, then backoff 2/5/15/30m. ~3-4.5min to
//     three nodes or a named failure, never silent warming
//     forever;
//   - the 7844 probe runs once per failure episode, only on
//     the failure transition, never periodically and never on
//     the success path.
//
// Executors stay executors: netManager (thin) / classic
// launcher still start/stop the module and publish the host,
// cloudflared still reconnects to the edge itself, and
// driveConnector still signals on/off for form changes. They
// no longer own retry policy: the watchdog adapter feeds
// observations in and executes the returned action, and a
// manual press is manualReset + immediate reconcile.

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// connectorRegisterTimeout bounds one registration trial.
// Trial 1 (as configured) and trial 2 (quick+http2) each get
// this long; two trials + probe stay inside ~3 minutes.
const connectorRegisterTimeout = 90 * time.Second

// connectorWarmingTimeout kept as the historical name other
// code/tests reference; it is the same 90s trial bound now
// (was 2min, which with the 1min watchdog tick put the third
// node at 3.5-5min).
const connectorWarmingTimeout = connectorRegisterTimeout

var connectorRetryBackoff = []time.Duration{
	2 * time.Minute, 5 * time.Minute,
	15 * time.Minute, 30 * time.Minute,
}

type connectorPhase string

const (
	connectorOff      connectorPhase = "off"
	connectorStarting connectorPhase = "starting"
	connectorUp       connectorPhase = "up"
	connectorFailed   connectorPhase = "failed"
)

// connectorDesired is the supervisor's only input. Version is
// derived from the fingerprint, not supplied by callers.
type connectorDesired struct {
	Want    bool   // form wants a connector
	HardOff bool   // offline / explicit off: never start
	Pair    bool   // complete fixed credential pair configured
	Proto   string // http2 | quic | auto ("" = http2)
	// ConfigKey hashes the configured pair (never the values):
	// saving a corrected token/domain is a new episode even
	// though Pair stays true.
	ConfigKey string
}

func (d connectorDesired) fingerprint() string {
	return fmt.Sprintf("%v|%v|%v|%s|%s", d.Want, d.HardOff, d.Pair, d.ConfigKey,
		strings.ToLower(strings.TrimSpace(d.Proto)))
}

// connectorObserved is one tick's facts, gathered by the
// adapter. Reason is the LINK_FAIL word; Detail is the
// classified cf_lasterr code (never raw text, see
// classifyConnectorDetail).
type connectorObserved struct {
	Reason string
	Host   string
	Live   bool
	Detail string
}

// connectorStatus is the single status source for the panel.
type connectorStatus struct {
	Phase         connectorPhase
	Mode          string // fixed | quick | ""
	Proto         string
	Host          string
	Trial         int
	Since         time.Time
	NextRetryAt   time.Time
	Reason        string // LINK_FAIL word or supervisor verdict
	Detail        string // classified death-reason code
	Probe7844     string // "" untested | ok | blocked | unknown
	FellBack      bool   // quick+http2 fallback in effect (pair dropped)
	ProtoFellBack bool   // fixed+http2 step in effect (pair kept)
	Version       uint64
}

type connectorAction int

const (
	connectorActionNone connectorAction = iota
	// Signal "on" (stale off verdict heal).
	connectorActionOn
	// Signal "restart" as-is.
	connectorActionRestart
	// Clear pair from environ + force http2 (maybeFixedFallback),
	// then signal "restart": the quick+http2 trial.
	connectorActionFallbackRestart
	// Force http2 only, pair stays published, then signal
	// "restart": the fixed+http2 trial (P2-12).
	connectorActionProtoFallbackRestart
	// Run the one 7844 probe, then recordProbe decides.
	connectorActionProbe
)

type connectorSupervisor struct {
	desiredFP   string
	lastDesired connectorDesired
	version     uint64
	status      connectorStatus

	trialSince        time.Time
	attempt           int
	nextTry           time.Time
	stableSince       time.Time
	prevReason        string
	fallbackDone      bool
	protoFallbackDone bool
	// pendingStep is the signal action the adapter is
	// executing right now; actionFailed rolls exactly that
	// action back (attempt only for the actions that
	// incremented it). Cleared on the next reconcile (a
	// landed signal needs no rollback).
	pendingStep connectorAction
	probeDone   bool
	// pendingRestartAfterProbe: the restart the probe gates.
	pendingRestart bool
}

func (sup *connectorSupervisor) snapshot() connectorStatus {
	st := sup.status
	st.Version = sup.version
	st.NextRetryAt = sup.nextTry
	// A manual reset zeroes Mode/Proto until the next tick;
	// the panel must not render "（/）" meanwhile (P2-7).
	// The last desired shape is what the fresh episode will
	// trial first, so carry it over.
	if st.Mode == "" && sup.version > 0 {
		st.Mode, st.Proto = trialShape(sup.lastDesired,
			sup.fallbackDone, sup.protoFallbackDone)
	}
	return st
}

// manualReset is the operator press: fresh episode, retry
// fixed first again, probe may run once more. The signal
// itself is still sent by driveConnector; this only clears
// the policy state that used to be re-armed by hand in
// healOff/healRestart.
func (sup *connectorSupervisor) manualReset(now time.Time) {
	sup.version++
	sup.resetEpisode(now)
}

func (sup *connectorSupervisor) resetEpisode(now time.Time) {
	sup.trialSince = now
	sup.attempt = 0
	sup.nextTry = time.Time{}
	sup.stableSince = time.Time{}
	sup.prevReason = ""
	sup.fallbackDone = false
	sup.protoFallbackDone = false
	sup.pendingStep = connectorActionNone
	sup.probeDone = false
	sup.pendingRestart = false
	sup.status = connectorStatus{Phase: connectorStarting, Trial: 1, Since: now}
}

func (sup *connectorSupervisor) backoff() time.Duration {
	// attempt counts actions already taken (callers increment
	// before asking), so the first retry waits the first rung
	// (2m), not the second.
	i := sup.attempt - 1
	if i >= len(connectorRetryBackoff) {
		i = len(connectorRetryBackoff) - 1
	}
	if i < 0 {
		i = 0
	}
	return connectorRetryBackoff[i]
}

// needsProtoTrial reports whether the fixed+http2 step
// (P2-12) differs from trial 1: only a fixed pair on a
// quic/auto transport has a proto-only step to take before
// the pair itself is dropped. Quick+quic/auto has no pair
// to preserve, so its proto drop is the fallback trial.
func needsProtoTrial(d connectorDesired) bool {
	if !d.Pair {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(d.Proto)) {
	case "quic", "auto":
		return true
	}
	return false
}

// needsFallbackTrial reports whether the quick+http2 trial
// differs from trial 1 at all: a fixed pair can drop to
// quick, a quic/auto transport can drop to http2.
// Quick+http2 already is that shape, so it goes straight
// to probe+backoff.
func needsFallbackTrial(d connectorDesired) bool {
	if d.Pair {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(d.Proto)) {
	case "quic", "auto":
		return true
	}
	return false
}

func trialShape(d connectorDesired, fellBack, protoFellBack bool) (mode, proto string) {
	proto = strings.ToLower(strings.TrimSpace(d.Proto))
	if proto == "" {
		proto = "http2"
	}
	mode = "quick"
	if d.Pair {
		mode = "fixed"
	}
	if protoFellBack {
		proto = "http2"
	}
	if fellBack {
		mode, proto = "quick", "http2"
	}
	return mode, proto
}

// reconcile is the whole policy. It mutates only supervisor
// state and returns at most one action for the adapter to
// execute. Signal-write failure is reported back through
// actionFailed so the ladder is not consumed by a signal
// that never landed.
func (sup *connectorSupervisor) reconcile(now time.Time, d connectorDesired, obs connectorObserved) connectorAction {
	// A new tick means the previous action's signal landed
	// (failure is reported synchronously via actionFailed
	// before the next tick): no step left to roll back.
	sup.pendingStep = connectorActionNone
	if fp := d.fingerprint(); fp != sup.desiredFP {
		// Trial 2 forces http2 into the environ, which the
		// adapter then reads back as desired proto: that
		// self-published change must not reset the episode
		// it belongs to.
		protoOnly := (sup.fallbackDone || sup.protoFallbackDone) &&
			strings.ToLower(strings.TrimSpace(d.Proto)) == "http2" &&
			d.Want == sup.lastDesired.Want &&
			d.HardOff == sup.lastDesired.HardOff &&
			d.Pair == sup.lastDesired.Pair &&
			d.ConfigKey == sup.lastDesired.ConfigKey
		sup.desiredFP = fp
		if !protoOnly {
			sup.version++
			sup.resetEpisode(now)
		}
	}
	sup.lastDesired = d
	reason := strings.ToLower(strings.TrimSpace(obs.Reason))
	switch reason {
	case "", "warming", "off", "refused", "stopped", "download",
		"load", "start", "cpu", "arch", "libc", "noexec", "manifest",
		"nodomain", "notoken", "nopair":
	default:
		reason = "warming" // unknown word: no verdict, trial clock
	}
	prevReason := sup.prevReason
	sup.prevReason = reason
	if obs.Detail != "" {
		sup.status.Detail = obs.Detail
	}

	if !d.Want || d.HardOff {
		sup.status.Phase = connectorOff
		sup.status.Host = ""
		sup.status.Reason = reason
		return connectorActionNone
	}
	mode, proto := trialShape(d, sup.fallbackDone, sup.protoFallbackDone)
	sup.status.Mode, sup.status.Proto = mode, proto
	sup.status.FellBack = sup.fallbackDone
	sup.status.ProtoFellBack = sup.protoFallbackDone && !sup.fallbackDone

	// Live: registered host confirmed. Warming over a live
	// temporary name is registration evidence, same as "".
	if obs.Live && (reason == "" || reason == "warming") {
		sup.status.Phase = connectorUp
		sup.status.Host = obs.Host
		sup.status.Reason = ""
		sup.status.Detail = ""
		// Registered: an earlier blocked-probe word is stale
		// evidence now, not a current diagnosis (P2-3).
		sup.status.Probe7844 = ""
		sup.trialSince = time.Time{}
		if sup.stableSince.IsZero() {
			sup.stableSince = now
		} else if now.Sub(sup.stableSince) >= 10*time.Minute {
			sup.attempt = 0
			sup.nextTry = time.Time{}
		}
		return connectorActionNone
	}
	sup.stableSince = time.Time{}
	sup.status.Host = ""

	// Parked on a blocked-7844 verdict (P2-3): later ticks
	// (warming/stopped/off/empty) must not overwrite the
	// named diagnosis with a generic starting state -- the
	// panel lost "7844 被封" one tick after the probe and
	// the operator was back to guessing why only the two
	// direct nodes exist. The verdict stands until the park
	// expires (ladder retry below), the connector registers
	// (live branch above), config changes or a manual press
	// resets the episode.
	if sup.probeDone && sup.status.Probe7844 == "blocked" &&
		sup.status.Reason == "edge-7844-blocked" && now.Before(sup.nextTry) {
		sup.status.Phase = connectorFailed
		sup.status.Detail = "edge-dial"
		return connectorActionNone
	}

	// Terminal host incompatibility: retrying cannot heal it.
	// Manual press (manualReset) is the rescue.
	if hardConnectorFailure(reason) {
		sup.status.Phase = connectorFailed
		sup.status.Reason = reason
		return connectorActionNone
	}

	if reason == "off" {
		// Stale off verdict while the form wants a connector:
		// re-assert "on" on the backoff ladder.
		sup.status.Phase = connectorStarting
		sup.status.Reason = reason
		if now.Before(sup.nextTry) {
			return connectorActionNone
		}
		sup.attempt++
		sup.pendingStep = connectorActionOn
		sup.nextTry = now.Add(sup.backoff())
		sup.trialSince = now
		return connectorActionOn
	}

	if reason == "refused" {
		// Supply-side refusal (CDN skew, 403, digest): first
		// sighting only schedules, then restart at >=15m.
		sup.status.Phase = connectorFailed
		sup.status.Reason = reason
		if prevReason != "refused" {
			if sup.nextTry.Before(now.Add(15 * time.Minute)) {
				sup.nextTry = now.Add(15 * time.Minute)
			}
			return connectorActionNone
		}
		if now.Before(sup.nextTry) {
			return connectorActionNone
		}
		return sup.scheduleRestart(now, 15*time.Minute)
	}

	if reason != "" && reason != "warming" {
		// stopped/download/load/start/manifest/config words:
		// connector is down, restart on the ladder. A fixed
		// pair that dies outright earns the same trial-2
		// fallback as one that never registers.
		sup.status.Phase = connectorFailed
		sup.status.Reason = reason
		if now.Before(sup.nextTry) {
			return connectorActionNone
		}
		if !sup.protoFallbackDone && needsProtoTrial(d) {
			return sup.startProtoFallbackTrial(now)
		}
		if !sup.fallbackDone && needsFallbackTrial(d) {
			return sup.startFallbackTrial(now)
		}
		if sup.fallbackDone && !sup.probeDone {
			sup.pendingRestart = true
			return connectorActionProbe
		}
		return sup.scheduleRestart(now, 0)
	}

	// Warming / empty verdict, not live: one trial clock.
	sup.status.Phase = connectorStarting
	sup.status.Reason = reason
	if sup.trialSince.IsZero() {
		sup.trialSince = now
		sup.status.Since = now
	}
	if now.Sub(sup.trialSince) < connectorRegisterTimeout ||
		now.Before(sup.nextTry) {
		return connectorActionNone
	}
	// 90s unregistered: proto step first (pair kept), then
	// the pair drop, then probe.
	if !sup.protoFallbackDone && needsProtoTrial(d) {
		return sup.startProtoFallbackTrial(now)
	}
	if !sup.fallbackDone && needsFallbackTrial(d) {
		return sup.startFallbackTrial(now)
	}
	if !sup.probeDone {
		sup.pendingRestart = true
		return connectorActionProbe
	}
	return sup.scheduleRestart(now, 0)
}

// startProtoFallbackTrial is the fixed+http2 step: same
// pair, transport dropped to http2, its own full 90s.
func (sup *connectorSupervisor) startProtoFallbackTrial(now time.Time) connectorAction {
	sup.protoFallbackDone = true
	sup.pendingStep = connectorActionProtoFallbackRestart
	sup.status.Trial = 2
	sup.status.ProtoFellBack = true
	sup.status.Mode, sup.status.Proto = "fixed", "http2"
	sup.status.Since = now
	sup.trialSince = now
	sup.nextTry = time.Time{}
	return connectorActionProtoFallbackRestart
}

func (sup *connectorSupervisor) startFallbackTrial(now time.Time) connectorAction {
	sup.fallbackDone = true
	sup.pendingStep = connectorActionFallbackRestart
	// Trial 3 when the fixed+http2 step ran first, else 2.
	sup.status.Trial = 2
	if sup.protoFallbackDone {
		sup.status.Trial = 3
	}
	sup.status.FellBack = true
	sup.status.ProtoFellBack = false
	sup.status.Mode, sup.status.Proto = "quick", "http2"
	sup.status.Since = now
	sup.trialSince = now
	// The fallback trial gets its own full 90s before
	// probe/backoff; nextTry only gates the restart after.
	sup.nextTry = time.Time{}
	return connectorActionFallbackRestart
}

func (sup *connectorSupervisor) scheduleRestart(now time.Time, floor time.Duration) connectorAction {
	sup.attempt++
	sup.pendingStep = connectorActionRestart
	wait := sup.backoff()
	if wait < floor {
		wait = floor
	}
	sup.nextTry = now.Add(wait)
	sup.trialSince = now
	sup.status.Since = now
	return connectorActionRestart
}

// recordProbe consumes the one probe result (cf_probe:
// 1 reachable, 0 blocked, 2 unknown) and returns the gated
// follow-up. Blocked 7844 will not heal by restarting:
// park on the long rung and say so; the operator can press
// manual reset to retest. Reachable/unknown: restart now.
func (sup *connectorSupervisor) recordProbe(now time.Time, result int) connectorAction {
	sup.probeDone = true
	pending := sup.pendingRestart
	sup.pendingRestart = false
	switch result {
	case 1:
		sup.status.Probe7844 = "ok"
	case 0:
		sup.status.Probe7844 = "blocked"
		sup.status.Phase = connectorFailed
		sup.status.Reason = "edge-7844-blocked"
		sup.status.Detail = "edge-dial"
		sup.nextTry = now.Add(30 * time.Minute)
		return connectorActionNone
	default:
		sup.status.Probe7844 = "unknown"
	}
	if !pending {
		return connectorActionNone
	}
	return sup.scheduleRestart(now, 0)
}

// actionFailed rolls the ladder back when the adapter's
// signal write never landed: retry in a minute, do not
// consume the backoff rung or the trial. Only the action
// actually in flight is rolled back: the fallback steps
// never incremented attempt, so their failure must not
// hand back a rung an earlier restart earned, and the
// panel shape (Mode/Proto) returns to the trial that is
// still in effect instead of advertising the step whose
// signal never landed.
func (sup *connectorSupervisor) actionFailed(now time.Time) {
	// A ladder step whose signal never landed is not
	// consumed: roll its latch back so the retry re-issues
	// the same step instead of skipping to the next rung
	// (fixed+http2 skipped straight to quick, or quick
	// skipped straight to probe).
	switch sup.pendingStep {
	case connectorActionProtoFallbackRestart:
		sup.protoFallbackDone = false
		sup.status.Trial = 1
	case connectorActionFallbackRestart:
		sup.fallbackDone = false
		sup.status.Trial = 1
		if sup.protoFallbackDone {
			sup.status.Trial = 2
		}
	case connectorActionOn, connectorActionRestart:
		if sup.attempt > 0 {
			sup.attempt--
		}
	default:
		// No signal in flight: nothing to roll back, and
		// the retry clock must not move either.
		return
	}
	if sup.pendingStep == connectorActionProtoFallbackRestart ||
		sup.pendingStep == connectorActionFallbackRestart {
		sup.status.Mode, sup.status.Proto = trialShape(
			sup.lastDesired, sup.fallbackDone,
			sup.protoFallbackDone)
		sup.status.FellBack = sup.fallbackDone
		sup.status.ProtoFellBack = sup.protoFallbackDone &&
			!sup.fallbackDone
	}
	sup.pendingStep = connectorActionNone
	sup.nextTry = now.Add(time.Minute)
	sup.trialSince = now.Add(-connectorRegisterTimeout)
}

// classifyConnectorDetail maps free-text cf_lasterr to a
// small code vocabulary. Raw text never reaches the panel
// or environ (it can carry token-shaped strings); unknown
// shapes are "other", not a guessed class.
func classifyConnectorDetail(raw string) string {
	s := strings.ToLower(raw)
	switch {
	case s == "":
		return ""
	case containsAny(s, "rate limit", "too many requests", "429"):
		return "rate-limit"
	case containsAny(s, "unauthorized", "authentication", "invalid token",
		"token is invalid", "403", "401"):
		return "auth"
	case containsAny(s, "no such host", "dns", "name resolution", "server misbehaving"):
		return "dns"
	case containsAny(s, "tls", "certificate", "x509"):
		return "tls"
	case containsAny(s, "origin", "ingress", "connection refused to",
		"dial tcp 127.0.0.1", "502", "503"):
		return "ingress"
	case containsAny(s, "7844", "edge", "i/o timeout",
		"dial tcp", "connection refused", "network is unreachable",
		"no route to host"):
		return "edge-dial"
	default:
		return "other"
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func connectorDetailCN(code string) string {
	switch code {
	case "edge-dial":
		return "连不上 Cloudflare 边缘（多为对外 7844 被封或网络不通，与 token/域名无关）"
	case "auth":
		return "token 被拒绝（查固定隧道 token 是否失效或填错）"
	case "ingress":
		return "边缘转发到本机不通（查 CF 后台 ingress 端口/协议，应指向本机服务端口）"
	case "dns":
		return "DNS 解析失败（查部署环境 DNS）"
	case "tls":
		return "TLS 握手失败（查系统时间与对外 TLS 拦截）"
	case "rate-limit":
		return "临时隧道注册被限流（等几分钟自动重试）"
	case "other":
		return "连接器报错（未分类，看日志）"
	}
	return ""
}

// panelText is the one-line status the console renders, so a
// screenshot settles "why only two direct nodes".
func (st connectorStatus) panelText(now time.Time) string {
	switch st.Phase {
	case "":
		// Zero value: panel rendered before the first
		// watchdog tick (P2-7). Not a failure verdict --
		// claiming 未连通 here contradicted a live tunnel
		// on the same card for the first minute.
		return "隧道连接器：状态确认中（等首次巡检，约 1 分钟内刷新）"
	case connectorOff:
		return "隧道连接器：已关闭"
	case connectorUp:
		s := fmt.Sprintf("隧道连接器：已连通（%s/%s）", st.Mode, st.Proto)
		if st.FellBack {
			s += "；固定未注册，已降级临时隧道（settings 里的固定对保留，下次重启先试固定）"
		} else if st.ProtoFellBack {
			s += "；固定保留，quic 未注册已改 http2 连通"
		}
		return s
	case connectorStarting:
		waited := 0
		if !st.Since.IsZero() {
			waited = int(now.Sub(st.Since).Seconds())
			if waited < 0 {
				waited = 0
			}
		}
		trial := st.Trial
		if trial < 1 {
			trial = 1
		}
		shape := ""
		if st.Mode != "" {
			shape = st.Mode + "/" + st.Proto + "，"
		}
		s := fmt.Sprintf("隧道连接器：第 %d 试注册中（%s已等 %d 秒，%d 秒未注册自动下一步）",
			trial, shape, waited, int(connectorRegisterTimeout.Seconds()))
		if st.FellBack {
			s += "；已降级临时+http2"
		} else if st.ProtoFellBack {
			s += "；固定保留，改 http2 重试"
		}
		if d := connectorDetailCN(st.Detail); d != "" {
			s += "；最近错误：" + d
		}
		return s
	default: // failed
		s := "隧道连接器：未连通"
		if st.Reason == "edge-7844-blocked" {
			s += "，对外 7844 被封，隧道起不来（与 token/域名无关）；直连节点不受影响，可换部署环境或关隧道只用直连"
		} else if st.Reason != "" {
			s += "（" + st.Reason + "）"
		}
		if d := connectorDetailCN(st.Detail); d != "" && st.Reason != "edge-7844-blocked" {
			s += "；死因：" + d
		}
		switch st.Probe7844 {
		case "ok":
			s += "；7844 检测：通（不是封锁）"
		case "unknown":
			s += "；7844 检测：测不准（DNS 问题）"
		}
		if !st.NextRetryAt.IsZero() && st.NextRetryAt.After(now) {
			s += fmt.Sprintf("；约 %d 分钟后自动重试，手动保存可立即重试",
				int(st.NextRetryAt.Sub(now).Minutes())+1)
		}
		return s
	}
}

// dialEdge7844 is the classic-form probe (no module in core):
// same two edge targets cf_probe uses. 1 reachable, 0
// blocked, 2 unknown (DNS). Called once per failure episode
// by the supervisor, never periodically.
var edge7844Targets = []string{"198.41.200.43:7844", "162.159.192.1:7844"}

func dialEdge7844() int {
	unknown := false
	for _, target := range edge7844Targets {
		conn, err := net.DialTimeout("tcp", target, 3*time.Second)
		if err == nil {
			_ = conn.Close()
			return 1
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			unknown = true
		}
	}
	if unknown {
		return 2
	}
	return 0
}
