// Package notifygate is the single entry point for every operator
// notification (startup/late snapshot card and honeypot alert).
//
// Design (refactor-simple group 12, 5-seat scheme):
//
//   - Snapshot-hash driven: a notification is sent because the
//     published subscription snapshot changed, never because some
//     subsystem shouted. Same hash -> no send (restart/refresh are
//     silent); changed hash -> send (tunnel registering late resends
//     the complete 3-node card automatically).
//   - One unified gate: isolation (test/CI), merge window, debounce
//     and the global rate bucket all live here. Callers only report
//     facts; they never send directly.
//   - No network code in this package at all. The sender is injected,
//     so tests use a counting fake and can never reach Telegram.
//
// The gate serialises sends under its mutex on purpose (single entry,
// no duplicate concurrent sends). Callers must therefore invoke it
// from a goroutine, never synchronously on a request path. Rotation
// itself stays outside the gate and is never blocked by a slow send.
package notifygate

import (
	"crypto/sha256"
	"encoding/hex"
	"html"
	"sort"
	"strings"
	"sync"
	"time"
)

// Mode is the isolation decision for this instance.
type Mode int

const (
	// ModeOff: never send. Explicit NOTIFY_ON=0, a test/dry-run
	// marker, or a CI environment. This is a hard gate: it wins
	// over every other setting, so a CI/test instance that happens
	// to carry compiled-in default credentials stays silent.
	ModeOff Mode = iota
	// ModeZeroConfig: only compiled-in defaults, nothing explicitly
	// configured by the operator. Sends the startup snapshot
	// sequence (an incomplete card may be upgraded once to the
	// complete card when the tunnel arrives late) and debounced
	// honeypot alerts; further snapshot changes are suppressed.
	// A stray local/test instance therefore emits at most a small,
	// recognisable number of cards instead of a stream.
	ModeZeroConfig
	// ModeExplicit: operator explicitly configured notification
	// (token/chat/name). Normal behaviour.
	ModeExplicit
)

func (m Mode) String() string {
	switch m {
	case ModeOff:
		return "off"
	case ModeZeroConfig:
		return "zero-config"
	case ModeExplicit:
		return "explicit"
	}
	return "unknown"
}

// ciMarkers are generic CI environment markers. Presence of any one
// (with a non-false value) means "this is not the operator's real
// panel instance".
var ciMarkers = []string{
	"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI",
	"TF_BUILD", "JENKINS_URL", "TEAMCITY_VERSION", "DRONE",
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no", "off":
		return false
	}
	return true
}

// DecideMode resolves the isolation mode from an environment snapshot
// plus whether the operator explicitly configured notification.
// env is a plain map so the decision is a pure, testable function;
// the adapter fills it from getEnv/os.Getenv.
func DecideMode(env map[string]string, explicit bool) Mode {
	if v, ok := env["NOTIFY_ON"]; ok && strings.TrimSpace(v) != "" && !truthy(v) {
		return ModeOff
	}
	if truthy(env["NOTIFY_TEST"]) || truthy(env["NOTIFY_DRY_RUN"]) {
		return ModeOff
	}
	for _, k := range ciMarkers {
		if truthy(env[k]) {
			return ModeOff
		}
	}
	if explicit {
		return ModeExplicit
	}
	return ModeZeroConfig
}

// Identity names the instance on a card: operator name (or hostname)
// and the published host. Two levels only; no form/mode string (that
// was intelligence for an inspector and noise for the operator).
type Identity struct {
	Name string
	Host string
}

// CleanLabel trims a label to one short printable line so a typed
// name cannot break the card layout.
func CleanLabel(v string) string {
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

// Snapshot is one published subscription state: exactly what the
// subscription endpoint and the console publish, nothing else.
type Snapshot struct {
	SubscriptionURL string
	Nodes           []string // node URIs, any order
	// TunnelExpected: a tunnel node should exist (tunnel switch on).
	// TunnelReady: it is registered and published in Nodes.
	// Expected-but-not-ready snapshots are held for the merge
	// window instead of immediately sending a 2-node card.
	TunnelExpected bool
	TunnelReady    bool
	// Note is an operator-facing plain-ops line for states with
	// nothing publishable (panel-only, no ingress). A note-only
	// snapshot still sends once, and a changed note (tunnel
	// starting -> up) resends, exactly like a changed node list.
	Note     string
	Identity Identity
}

// canonicalNodes trims, drops empties, de-duplicates and sorts.
func canonicalNodes(nodes []string) []string {
	seen := make(map[string]bool, len(nodes))
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// SnapshotHash is the content identity of a snapshot. Identity
// (name/host) is deliberately excluded: renaming an instance must
// not resend the node card. TunnelReady is included so an
// incomplete card and the later complete card never collide even
// if the node list somehow stayed equal.
func SnapshotHash(s Snapshot) string {
	h := sha256.New()
	h.Write([]byte(strings.TrimSpace(s.SubscriptionURL)))
	h.Write([]byte{0})
	for _, n := range canonicalNodes(s.Nodes) {
		h.Write([]byte(n))
		h.Write([]byte{0})
	}
	if s.TunnelExpected && !s.TunnelReady {
		h.Write([]byte("tunnel-pending"))
	}
	h.Write([]byte{0})
	h.Write([]byte(strings.TrimSpace(s.Note)))
	return hex.EncodeToString(h.Sum(nil))
}

// Store persists the last successfully sent snapshot hash across
// restarts. The hash is written only after a successful send, so a
// failed send is retried after restart instead of being forgotten.
type Store interface {
	LoadHash() string
	SaveHash(hash string) error
}

// FuncStore adapts plain functions (e.g. the sealed-settings
// persist path in the real binary) to Store.
type FuncStore struct {
	Load func() string
	Save func(hash string) error
}

func (f FuncStore) LoadHash() string {
	if f.Load == nil {
		return ""
	}
	return f.Load()
}

func (f FuncStore) SaveHash(hash string) error {
	if f.Save == nil {
		return nil
	}
	return f.Save(hash)
}

// MemoryStore is for tests and as a no-persistence fallback.
type MemoryStore struct {
	mu   sync.Mutex
	hash string
}

func (m *MemoryStore) LoadHash() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hash
}

func (m *MemoryStore) SaveHash(hash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hash = hash
	return nil
}

// Config tunes the gate. Zero values get the documented defaults.
type Config struct {
	Mode Mode
	// MergeWindow: how long an expected-but-not-ready tunnel holds
	// the snapshot card, waiting to send one complete card instead
	// of an incomplete one plus a resend. Default 120s.
	MergeWindow time.Duration
	// HoneypotWindow: alert debounce window, same as the rotation
	// debounce. Default 10m.
	HoneypotWindow time.Duration
	// Global bucket: at most PerMinute sends in any rolling minute
	// and PerHour in any rolling hour. Honeypot first alerts bypass
	// the minute limit (priority) but not the hour limit.
	PerMinute int // default 2
	PerHour   int // default 10
	// Send attempts per flush, with Sleep between attempts.
	MaxAttempts int             // default 3
	Backoff     []time.Duration // default 2s, 4s
	// RetryDelay: after a failed flush, Tick retries no earlier
	// than this. Default 30s.
	RetryDelay time.Duration
}

func (c *Config) applyDefaults() {
	if c.MergeWindow <= 0 {
		c.MergeWindow = 120 * time.Second
	}
	if c.HoneypotWindow <= 0 {
		c.HoneypotWindow = 10 * time.Minute
	}
	if c.PerMinute <= 0 {
		c.PerMinute = 2
	}
	if c.PerHour <= 0 {
		c.PerHour = 10
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = 3
	}
	if len(c.Backoff) == 0 {
		c.Backoff = []time.Duration{2 * time.Second, 4 * time.Second}
	}
	if c.RetryDelay <= 0 {
		c.RetryDelay = 30 * time.Second
	}
}

// Action is what the gate decided to do with one report.
type Action int

const (
	ActionSent        Action = iota
	ActionDuplicate          // same snapshot hash as last sent: silent
	ActionDeferred           // held by the merge window / retry schedule
	ActionMerged             // honeypot hit folded into the window summary
	ActionIsolated           // test/CI/off/zero-config limit: silent, logged
	ActionRateLimited        // global bucket exhausted; kept for Tick
	ActionFailed             // sender failed; hash not recorded, will retry
	ActionEmpty              // nothing publishable in the snapshot
)

func (a Action) String() string {
	switch a {
	case ActionSent:
		return "sent"
	case ActionDuplicate:
		return "duplicate"
	case ActionDeferred:
		return "deferred"
	case ActionMerged:
		return "merged"
	case ActionIsolated:
		return "isolated"
	case ActionRateLimited:
		return "rate-limited"
	case ActionFailed:
		return "failed"
	case ActionEmpty:
		return "empty"
	}
	return "unknown"
}

// Result reports one gate decision. Err is the sender error on
// ActionFailed; PersistErr is a hash-store error after a successful
// send (the card went out, but a restart may resend it once).
type Result struct {
	Action     Action
	Hash       string
	Suppressed int // honeypot hits folded into the pending summary
	Err        error
	PersistErr error
}

// Sender delivers one rendered card. In production this is the
// existing Telegram poster; in tests a counting fake. This package
// never dials anything itself.
type Sender func(card string) error

type pendingSnapshot struct {
	snap       Snapshot
	hash       string
	reason     string
	since      time.Time // first held (merge window anchor)
	retryAt    time.Time // earliest Tick retry after failure/limit
	incomplete bool      // merge window expired while tunnel pending
}

// Gate is the unified notification gate. Safe for concurrent use.
type Gate struct {
	mu    sync.Mutex
	cfg   Config
	send  Sender
	store Store
	now   func() time.Time
	sleep func(time.Duration)
	logf  func(format string, args ...any)

	lastHash         string
	pending          *pendingSnapshot
	zeroCompleteSent bool
	sentAt           []time.Time

	honeypotWindowStart time.Time
	honeypotSuppressed  int
	honeypotIdentity    Identity
	honeypotPersistFail bool
}

// Option customises a Gate (clock/sleep/log injection for tests).
type Option func(*Gate)

func WithClock(now func() time.Time) Option { return func(g *Gate) { g.now = now } }
func WithSleep(sleep func(time.Duration)) Option {
	return func(g *Gate) { g.sleep = sleep }
}
func WithLogf(logf func(format string, args ...any)) Option {
	return func(g *Gate) { g.logf = logf }
}

// New builds a gate. A nil sender means "never send" (every report
// is isolated) so a wiring mistake fails silent, not loud. A nil
// store means the hash lives only in memory.
func New(cfg Config, send Sender, store Store, opts ...Option) *Gate {
	cfg.applyDefaults()
	g := &Gate{
		cfg:   cfg,
		send:  send,
		store: store,
		now:   time.Now,
		sleep: time.Sleep,
		logf:  func(string, ...any) {},
	}
	if store != nil {
		g.lastHash = strings.TrimSpace(store.LoadHash())
	}
	for _, o := range opts {
		o(g)
	}
	return g
}

// Mode reports the gate's isolation mode.
func (g *Gate) Mode() Mode { return g.cfg.Mode }

// NotifySnapshot is the single entry for snapshot cards. Triggers in
// production: startup complete, relay host adopted/changed, console
// save that changed published nodes. Everything else is a duplicate
// by hash and costs nothing.
func (g *Gate) NotifySnapshot(reason string, snap Snapshot) Result {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.snapshotLocked(reason, snap, g.now())
}

func (g *Gate) snapshotLocked(reason string, snap Snapshot, now time.Time) Result {
	hash := SnapshotHash(snap)
	if g.cfg.Mode == ModeOff || g.send == nil {
		g.logf("notify: snapshot suppressed (mode=%s reason=%s)", g.cfg.Mode, reason)
		return Result{Action: ActionIsolated, Hash: hash}
	}
	if strings.TrimSpace(snap.SubscriptionURL) == "" && len(canonicalNodes(snap.Nodes)) == 0 && strings.TrimSpace(snap.Note) == "" {
		return Result{Action: ActionEmpty, Hash: hash}
	}
	if hash == g.lastHash {
		if g.pending != nil && g.pending.hash == hash {
			g.pending = nil
		}
		return Result{Action: ActionDuplicate, Hash: hash}
	}
	complete := !snap.TunnelExpected || snap.TunnelReady
	if g.cfg.Mode == ModeZeroConfig && g.zeroCompleteSent {
		g.logf("notify: snapshot suppressed (zero-config limit reason=%s)", reason)
		return Result{Action: ActionIsolated, Hash: hash}
	}
	if !complete {
		// Hold for the merge window: one complete card beats an
		// incomplete card plus a resend. The anchor is the first
		// time this incomplete state was seen, so repeated
		// triggers cannot extend the wait forever.
		if g.pending == nil || g.pending.hash != hash {
			g.pending = &pendingSnapshot{snap: snap, hash: hash, reason: reason, since: now}
		} else {
			g.pending.snap = snap
			g.pending.reason = reason
		}
		if now.Sub(g.pending.since) < g.cfg.MergeWindow {
			return Result{Action: ActionDeferred, Hash: hash}
		}
		g.pending.incomplete = true
	}
	return g.flushSnapshotLocked(reason, snap, hash, now)
}

func (g *Gate) flushSnapshotLocked(reason string, snap Snapshot, hash string, now time.Time) Result {
	if !g.bucketOKLocked(now, false) {
		if g.pending == nil || g.pending.hash != hash {
			g.pending = &pendingSnapshot{snap: snap, hash: hash, reason: reason, since: now}
		}
		g.pending.retryAt = now.Add(g.cfg.RetryDelay)
		g.logf("notify: snapshot rate-limited (reason=%s)", reason)
		return Result{Action: ActionRateLimited, Hash: hash}
	}
	card := RenderSnapshotCard(snap, now)
	if err := g.sendWithRetryLocked(card); err != nil {
		// Hash is NOT recorded: the next trigger or Tick retries,
		// and a restart still owes the operator this card.
		if g.pending == nil || g.pending.hash != hash {
			g.pending = &pendingSnapshot{snap: snap, hash: hash, reason: reason, since: now}
		} else {
			g.pending.snap = snap
		}
		g.pending.retryAt = now.Add(g.cfg.RetryDelay)
		g.logf("notify: snapshot send failed (reason=%s): %v", reason, err)
		return Result{Action: ActionFailed, Hash: hash, Err: err}
	}
	g.recordSendLocked(now)
	g.lastHash = hash
	g.pending = nil
	if !snap.TunnelExpected || snap.TunnelReady {
		g.zeroCompleteSent = true
	}
	res := Result{Action: ActionSent, Hash: hash}
	if g.store != nil {
		if err := g.store.SaveHash(hash); err != nil {
			res.PersistErr = err
			g.logf("notify: sent-hash persist failed: %v", err)
		}
	}
	g.logf("notify: snapshot sent (reason=%s)", reason)
	return res
}

// NotifyHoneypot is the single entry for honeypot alerts. The first
// hit in a window sends immediately; further hits in the same window
// are counted and reported as one summary by Tick after the window.
// Rotation has already happened outside the gate; this only alerts.
func (g *Gate) NotifyHoneypot(d Disposition, persistFailed bool, id Identity) Result {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if g.cfg.Mode == ModeOff || g.send == nil {
		g.logf("notify: honeypot alert suppressed (mode=%s)", g.cfg.Mode)
		return Result{Action: ActionIsolated}
	}
	if !g.honeypotWindowStart.IsZero() && now.Sub(g.honeypotWindowStart) < g.cfg.HoneypotWindow {
		g.honeypotSuppressed++
		g.honeypotIdentity = id
		if persistFailed {
			g.honeypotPersistFail = true
		}
		return Result{Action: ActionMerged, Suppressed: g.honeypotSuppressed}
	}
	// New window. Flush any stale summary count first by folding it
	// into this card's suppressed total, so no hit is silently lost
	// when Tick was never called.
	stale := g.honeypotSuppressed
	g.honeypotWindowStart = now
	g.honeypotSuppressed = 0
	g.honeypotIdentity = id
	g.honeypotPersistFail = persistFailed
	if !g.bucketOKLocked(now, true) {
		g.honeypotSuppressed = stale + 1
		g.logf("notify: honeypot alert rate-limited; folded into summary")
		return Result{Action: ActionRateLimited, Suppressed: g.honeypotSuppressed}
	}
	card := RenderHoneypotCard(d, persistFailed, stale, id, now)
	if err := g.sendWithRetryLocked(card); err != nil {
		// Keep the hit owed: Tick will deliver it as the summary.
		g.honeypotSuppressed = stale + 1
		g.logf("notify: honeypot alert send failed: %v", err)
		return Result{Action: ActionFailed, Suppressed: g.honeypotSuppressed, Err: err}
	}
	g.recordSendLocked(now)
	return Result{Action: ActionSent, Suppressed: stale}
}

// Tick flushes whatever became due: an expired merge window, a
// retry after failure/rate-limit, and the honeypot window summary.
// The adapter calls it from one timer goroutine; tests call it with
// a fake clock. Returns the actions taken, honeypot first (priority).
func (g *Gate) Tick() []Result {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	var out []Result
	if g.cfg.Mode == ModeOff || g.send == nil {
		return out
	}
	if g.honeypotSuppressed > 0 && !g.honeypotWindowStart.IsZero() &&
		now.Sub(g.honeypotWindowStart) >= g.cfg.HoneypotWindow {
		if g.bucketOKLocked(now, true) {
			card := RenderHoneypotSummary(g.honeypotSuppressed, g.honeypotPersistFail, g.honeypotIdentity, now)
			if err := g.sendWithRetryLocked(card); err != nil {
				out = append(out, Result{Action: ActionFailed, Suppressed: g.honeypotSuppressed, Err: err})
			} else {
				g.recordSendLocked(now)
				out = append(out, Result{Action: ActionSent, Suppressed: g.honeypotSuppressed})
				g.honeypotSuppressed = 0
				g.honeypotWindowStart = time.Time{}
				g.honeypotPersistFail = false
			}
		} else {
			out = append(out, Result{Action: ActionRateLimited, Suppressed: g.honeypotSuppressed})
		}
	}
	if g.pending != nil {
		p := g.pending
		due := false
		switch {
		case !p.retryAt.IsZero() && !now.Before(p.retryAt):
			due = true
		case p.snap.TunnelExpected && !p.snap.TunnelReady &&
			now.Sub(p.since) >= g.cfg.MergeWindow:
			due = true // merge window expired: send incomplete, say so
		}
		if due {
			// Re-enter through the same decision path so hash,
			// zero-config and bucket rules still apply exactly once.
			reason := p.reason
			snap := p.snap
			if p.snap.TunnelExpected && !p.snap.TunnelReady {
				// snapshotLocked would defer again only inside the
				// window; we are past it, so it flushes with the
				// incomplete note rendered from the snapshot.
			}
			out = append(out, g.snapshotLocked(reason+"-tick", snap, now))
		}
	}
	return out
}

// PendingDeadline reports the next time Tick could have work, so the
// adapter can arm one timer instead of polling.
func (g *Gate) PendingDeadline() (time.Time, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var best time.Time
	consider := func(t time.Time) {
		if !t.IsZero() && (best.IsZero() || t.Before(best)) {
			best = t
		}
	}
	if g.pending != nil {
		consider(g.pending.retryAt)
		if g.pending.snap.TunnelExpected && !g.pending.snap.TunnelReady {
			consider(g.pending.since.Add(g.cfg.MergeWindow))
		}
	}
	if g.honeypotSuppressed > 0 && !g.honeypotWindowStart.IsZero() {
		consider(g.honeypotWindowStart.Add(g.cfg.HoneypotWindow))
	}
	return best, !best.IsZero()
}

// bucketOKLocked is the global anti-flood bucket. It exists for the
// unknown bug with the unknown resend loop, not for normal traffic:
// normal traffic is already hash-deduped and window-debounced.
func (g *Gate) bucketOKLocked(now time.Time, honeypotPriority bool) bool {
	minute, hour := 0, 0
	for _, t := range g.sentAt {
		if now.Sub(t) < time.Hour {
			hour++
			if now.Sub(t) < time.Minute {
				minute++
			}
		}
	}
	if hour >= g.cfg.PerHour {
		return false
	}
	if !honeypotPriority && minute >= g.cfg.PerMinute {
		return false
	}
	return true
}

func (g *Gate) recordSendLocked(now time.Time) {
	g.sentAt = append(g.sentAt, now)
	// Prune outside the hour window so the slice stays tiny.
	keep := g.sentAt[:0]
	for _, t := range g.sentAt {
		if now.Sub(t) < time.Hour {
			keep = append(keep, t)
		}
	}
	g.sentAt = keep
}

func (g *Gate) sendWithRetryLocked(card string) error {
	var err error
	for attempt := 0; attempt < g.cfg.MaxAttempts; attempt++ {
		if attempt > 0 {
			d := g.cfg.Backoff[len(g.cfg.Backoff)-1]
			if attempt-1 < len(g.cfg.Backoff) {
				d = g.cfg.Backoff[attempt-1]
			}
			g.sleep(d)
		}
		if err = g.send(card); err == nil {
			return nil
		}
	}
	return err
}

// --- Cards ------------------------------------------------------------
// One header skeleton for every card: instance, host, time (UTC+8,
// the operator's clock). No form/mode, no secret on honeypot cards.

func cardHeader(id Identity, now time.Time) string {
	name := CleanLabel(id.Name)
	if name == "" {
		name = "未命名"
	}
	host := CleanLabel(id.Host)
	if host == "" {
		host = "未知主机"
	}
	t := now.In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02 15:04:05 +08:00")
	return "📍 " + html.EscapeString(name) + "\n🌐 " + html.EscapeString(host) + " · " + t
}

// RenderSnapshotCard renders the subscription/node card. An
// incomplete snapshot (merge window expired, tunnel still pending)
// says so plainly; the complete card follows automatically when the
// tunnel registers and the hash changes.
func RenderSnapshotCard(s Snapshot, now time.Time) string {
	var b strings.Builder
	b.WriteString("🐭 节点已公布\n")
	b.WriteString(cardHeader(s.Identity, now))
	b.WriteString("\n")
	if s.TunnelExpected && !s.TunnelReady {
		b.WriteString("\n⚠️ 隧道未起，暂只有直连节点；隧道起来后会自动补发完整版。\n")
	}
	if note := strings.TrimSpace(s.Note); note != "" {
		b.WriteString("\n" + html.EscapeString(note) + "\n")
	}
	if u := strings.TrimSpace(s.SubscriptionURL); u != "" {
		b.WriteString("\n订阅:\n<pre>" + html.EscapeString(u) + "</pre>\n")
	}
	if nodes := canonicalNodes(s.Nodes); len(nodes) > 0 {
		b.WriteString("\n节点:\n<pre>")
		for i, n := range nodes {
			if i > 0 {
				b.WriteString("\n")
			}
			b.WriteString(html.EscapeString(n))
		}
		b.WriteString("</pre>")
	}
	return b.String()
}
