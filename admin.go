package main

// Driftline server admin: two doors, one story.
//
// /admin is the ordinary game-server backend: relay on/off, duty
// reminders, small-spec mode, bot warm-up, UDP game replies. Field
// names are game vocabulary; nothing here names a protocol.
//
// The second door is the operator's own path, built into the core
// module only (masked below, garble-obfuscated in the shipped .so;
// the launcher files never carry the string). It holds the sensitive
// variables: relay credential/hostname, reminder token, node
// variables. Stricter lockout than /admin. Unauthenticated, the
// operator door answers with the game's ordinary 404 page (status
// included); only the 404 heading itself is a quiet link to the
// login form, so the door looks like any other missing page.
//
// Auth: a built-in default password (masked, core only) works as-is;
// changing it is voluntary (settings page). ADMIN_PASSWORD in the
// environment overrides it. The changed
// password is stored as a salted scrypt hash in the sealed settings.
// Sessions are in-memory, HttpOnly + SameSite=Strict, idle-expired;
// every write needs the per-session CSRF token.
//
// Precedence: environment > admin (sealed settings) > launcher file
// defaults > built-in. A field the environment manages is shown
// disabled in the panel and ignored on save, so the panel can never
// fight the operator's rescue channel. Sensitive fields live only
// behind the operator door and show their current value there (the
// operator asked to see/edit them; the page is authenticated and
// no-store). The ordinary /admin door carries no sensitive fields.
//
// Hot apply: warm-up, UDP replies and reminders read through getEnv
// on every use, so an envOverrides update is live at once. The relay
// is owned by the launcher (it downloads/loads the connector module),
// so saving the relay toggle writes a small want-file in the state
// directory; the launcher watcher starts/stops the connector, and
// the core's refresh adopts the hostname and rebuilds the relay
// inbound. Small-spec mode and node SNI variables need a restart and
// the page says so.

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/scrypt"
)

// Masked like the wire identifiers in core.go: the shipped module
// carries no readable spelling of the operator path or the default
// password, and neither string exists in any launcher file.
var (
	adminSecretPathDefault = xd(0x5a, []byte{0x75, 0x21, 0x30, 0x32, 0x3f, 0x2d, 0x39})
	adminDefaultPassword   = xd(0x3c, []byte{0x0d, 0x0f, 0x0d, 0x0b, 0x0d, 0x0f, 0x0d, 0x03, 0x0d, 0x6f, 0x59, 0x42, 0x1e})
)

const (
	adminSessionCookie = "driftline_admin"
	adminSessionIdle   = 30 * time.Minute
	// Absolute session lifetime: sliding idle renewal alone let
	// a stolen session live forever while kept warm.
	adminSessionMaxAge = 24 * time.Hour
	// Whole-form saves at every field's own cap exceed 16 KiB
	// (long tunnel token + several secrets); 32 KiB covers the
	// legitimate form without opening a memory hole.
	adminMaxBody  = 32768
	relayWantName = "relay.want"
)

// adminPathCollides reports whether two absolute paths are the
// same or one nests under the other, in either direction: an
// operator door above the subscription/hook/channel path swallows
// it (adminScope matches the prefix first), and one below it is
// swallowed by it.
func adminPathCollides(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if !strings.HasPrefix(a, "/") {
		a = "/" + a
	}
	if !strings.HasPrefix(b, "/") {
		b = "/" + b
	}
	a = strings.TrimSuffix(a, "/")
	b = strings.TrimSuffix(b, "/")
	return a == b || strings.HasPrefix(a, b+"/") ||
		strings.HasPrefix(b, a+"/")
}

// tunnelModeDerivesRequest: on this variant TUNNEL_MODE=quick/
// fixed/on alone requests the tunnel (heying core), so the
// console switch must display it; small/big derive only from
// the switch/pair/NODE_WS, and choosing a mode there pins the
// switch on instead (adminSave).
const tunnelModeDerivesRequest = false

// adminReservedWSPaths is every WS channel path a configured
// door/subscription path must not collide with, active or not.
// Small/big have the single /ws channel; heying overrides this
// helper in its admin.go to reserve all three seeded channels,
// so a path chosen in single mode cannot become a collision
// when CHANNEL_PROTOCOL later switches.
func adminReservedWSPaths(s *runtimeState) []string {
	return reachWSPaths(s)
}

// adminReservedHookPaths is every webhook receive path a
// configured door/subscription path must not collide with
// (heying reserves both seed states; small/big have none).
func adminReservedHookPaths(s *runtimeState) []string {
	if hook := reachHookPath(s); hook != "" {
		return []string{hook}
	}
	return nil
}

// adminPathProblem reports why a configured ADMIN_PATH cannot be
// the operator door ("" = usable). A colliding or malformed path
// used to fail silently: the door simply never matched and the
// operator was locked out with no hint anywhere.
func (s *runtimeState) adminPathProblem(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if !strings.HasPrefix(v, "/") {
		v = "/" + v
	}
	v = strings.TrimSuffix(v, "/")
	if v == "" || v == "/" {
		return "ADMIN_PATH 不能是根路径"
	}
	if len(v) > 128 {
		return "ADMIN_PATH 过长（最多 128 字符）"
	}
	// Strict charset: quotes/angle brackets/tab/CRLF in the path
	// break the login-form href and header shapes the door is
	// rendered into, and dot segments normalise away from the
	// configured spelling so the door never matches.
	for _, seg := range strings.Split(strings.TrimPrefix(v, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "ADMIN_PATH 含非法段（不要带 .、.. 或空段）"
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '-' || c == '_' ||
				c == '.' || c == '~') {
				return "ADMIN_PATH 只能含字母、数字、-、_、.、~ 和 /"
			}
		}
	}
	first := strings.Split(strings.TrimPrefix(v, "/"), "/")[0]
	switch first {
	case "admin", "api", "media", "gallery", "assets", "spectate",
		"leaderboard", "about", "health", "healthz", "ping", "ws",
		"favicon.ico", "robots.txt":
		return "ADMIN_PATH 与游戏页面路径冲突"
	}
	s.mu.RLock()
	sub := strings.TrimLeft(s.subPath, "/")
	s.mu.RUnlock()
	if sub != "" && adminPathCollides(v, "/"+sub) {
		return "ADMIN_PATH 与订阅路径冲突"
	}
	for _, hook := range adminReservedHookPaths(s) {
		if adminPathCollides(v, hook) {
			return "ADMIN_PATH 与业务接收路径冲突"
		}
	}
	for _, ws := range adminReservedWSPaths(s) {
		if adminPathCollides(v, ws) {
			return "ADMIN_PATH 与通道路径冲突"
		}
	}
	return ""
}

var adminPathWarnOnce sync.Once

// adminPathSourceNote names where ADMIN_PATH actually came
// from: a stock settings/profile entry keeps the door moved
// after the panel variable is deleted, and telling the operator
// to fix a panel variable that does not exist wastes the hunt.
func (s *runtimeState) adminPathSourceNote() string {
	if s.environSourcedKey("ADMIN_PATH") {
		return "改面板变量 ADMIN_PATH 后重启"
	}
	return "该值来自 settings/启动器默认而非面板变量，改掉那一处后重启"
}

func (s *runtimeState) adminSecretPath() string {
	if v := strings.TrimSpace(s.getEnv("ADMIN_PATH", "")); v != "" {
		if problem := s.adminPathProblem(v); problem != "" {
			adminPathWarnOnce.Do(func() {
				operatorWarnf("%s，已回退默认后台路径；请%s", problem,
					s.adminPathSourceNote())
			})
			return adminSecretPathDefault
		}
		if !strings.HasPrefix(v, "/") {
			v = "/" + v
		}
		return strings.TrimSuffix(v, "/")
	}
	return adminSecretPathDefault
}

// adminPathWarning is the in-console version of the same fact, so
// an operator who reaches the ordinary door can see why the
// operator door is not where they configured it.
func (s *runtimeState) adminPathWarning() string {
	v := strings.TrimSpace(s.getEnv("ADMIN_PATH", ""))
	if v == "" {
		return ""
	}
	if problem := s.adminPathProblem(v); problem != "" {
		return problem + "，当前已回退默认后台路径；" +
			s.adminPathSourceNote() + "生效。"
	}
	return ""
}

// adminScope: "" not admin, "admin" ordinary door, "secret" operator door.
func (s *runtimeState) adminScope(path string) string {
	if path == "/admin" || strings.HasPrefix(path, "/admin/") {
		return "admin"
	}
	sp := s.adminSecretPath()
	if sp != "" && sp != "/admin" && (path == sp || strings.HasPrefix(path, sp+"/")) {
		return "secret"
	}
	return ""
}

// --- password ---------------------------------------------------------------

// adminPasswordState: "env" (ADMIN_PASSWORD set), "hash" (changed,
// stored), "default" (built-in; change is voluntary).
func (s *runtimeState) adminPasswordState() (state, stored string) {
	// Only a real environ value counts as the env password: a
	// settings-layer copy (stock contamination) must never
	// override the stored hash.
	if v := environValueOf("ADMIN_PASSWORD"); v != "" {
		return "env", v
	}
	s.mu.RLock()
	h := s.envOverrides["ADMIN_PASSWORD_HASH"]
	s.mu.RUnlock()
	if strings.HasPrefix(h, "scrypt$") {
		return "hash", h
	}
	return "default", ""
}

// scryptSem bounds concurrent scrypt work process-wide: each
// verify/hash allocates ~16 MB, so an unbounded parallel login
// burst is a memory amplifier on a 128 MB box even before the
// per-IP lockout counter moves.
var scryptSem = make(chan struct{}, 2)

func hashAdminPassword(pw string) (string, error) {
	scryptSem <- struct{}{}
	defer func() { <-scryptSem }()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	// Low scrypt parameters: 128 MB deployments hash on the request
	// path; N=16384/r=8/p=1 is ~16 MB and tens of ms.
	dk, err := scrypt.Key([]byte(pw), salt, 16384, 8, 1, 32)
	if err != nil {
		return "", err
	}
	return "scrypt$" + base64.StdEncoding.EncodeToString(salt) + "$" +
		base64.StdEncoding.EncodeToString(dk), nil
}

func verifyAdminPassword(pw, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 3 || parts[0] != "scrypt" {
		return false
	}
	salt, err1 := base64.StdEncoding.DecodeString(parts[1])
	want, err2 := base64.StdEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	scryptSem <- struct{}{}
	dk, err := scrypt.Key([]byte(pw), salt, 16384, 8, 1, len(want))
	<-scryptSem
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(dk, want) == 1
}

func (s *runtimeState) checkAdminPassword(pw string) bool {
	state, stored := s.adminPasswordState()
	switch state {
	case "env":
		return s.tokenOK(pw, stored)
	case "hash":
		return verifyAdminPassword(pw, stored)
	default:
		return s.tokenOK(pw, adminDefaultPassword)
	}
}

// --- sessions + lockout -----------------------------------------------------

type adminSession struct {
	scope   string
	csrf    string
	created time.Time
	expires time.Time
	seq     uint64
	epoch   uint64
}

type adminGuard struct {
	mu       sync.Mutex
	sessions map[string]*adminSession
	failures map[string]*adminFailure
	// inflight counts login attempts currently being verified,
	// per lock key and in total. The lockout counter only moves
	// after a verification finishes, so without reserving a slot
	// up front a parallel burst all passed the "not locked"
	// check before any failure was recorded (24 parallel wrong
	// passwords, zero 429s, 24 scrypt allocations).
	inflight      map[string]int
	inflightTotal int
	// successes bounds successful-login rate per merged key: the
	// failure budget alone let a known (default) password mint
	// sessions without limit from one address.
	successes map[string]*adminFailure
	seq       uint64
	lastSweep time.Time
	// epoch increments on every dropAllSessions (password
	// change): a login verified before the drop but minting
	// after it must not survive the kick it raced.
	epoch uint64
}

type adminFailure struct {
	count       int
	lockedUntil time.Time
	last        time.Time
}

var adminState = &adminGuard{
	sessions:  make(map[string]*adminSession),
	failures:  make(map[string]*adminFailure),
	inflight:  make(map[string]int),
	successes: make(map[string]*adminFailure),
}

// Hard caps for the guard tables. A rotating-source flood used to
// grow failures/sessions without bound inside their windows (the
// sweep only dropped stale entries); at the cap new keys are
// refused and the oldest sessions evicted, so memory stays flat
// and established keys keep working.
const (
	adminMaxSessions   = 256
	adminMaxFailures   = 4096
	adminMaxSuccesses  = 4096
	adminSuccessLimit  = 30
	adminSuccessWindow = 10 * time.Minute
)

// adminMergeLockKey folds the two doors into one lockout bucket:
// both doors share one password, so per-scope counters let an
// attacker guess at the ordinary door's weaker rate and alternate
// doors to wash the count.
func adminMergeLockKey(key string) string {
	key = strings.TrimSuffix(key, "|admin")
	key = strings.TrimSuffix(key, "|secret")
	return key
}

// adminLoginGlobalCap bounds concurrent verifications across all
// source addresses (scrypt memory + connection holding).
const adminLoginGlobalCap = 8

// beginLogin reserves a verification slot for key, or reports
// false when the key is locked, its failure budget is already
// fully reserved by in-flight attempts, or the global cap is
// reached. The caller must call endLogin exactly once.
// sweepFailuresLocked drops stale failure/success entries so the
// tables cannot grow without bound under a rotating-source flood.
// An entry still inside its lock window is never swept. Sweeps are
// rate-limited to one per second: a flood that keeps the table
// full of fresh entries must not turn every login into a full scan.
func (g *adminGuard) sweepFailuresLocked(now time.Time) {
	if len(g.failures) <= 1024 && len(g.successes) <= 1024 {
		return
	}
	if now.Sub(g.lastSweep) < time.Second {
		return
	}
	g.lastSweep = now
	for k, f := range g.failures {
		if now.Sub(f.last) > time.Hour && !now.Before(f.lockedUntil) {
			delete(g.failures, k)
		}
	}
	for k, f := range g.successes {
		if now.Sub(f.last) > adminSuccessWindow {
			delete(g.successes, k)
		}
	}
}

// evictGuardEntryLocked frees one slot in a full guard table.
// Low-count unlocked entries go first; when none exist (a flood
// failing twice per source filled the table with count-2
// entries and the low-count-only rule refused every new source
// again, just at twice the cost) the oldest unlocked entry
// goes regardless of count -- a source that can rotate 4096
// addresses already bypasses the per-address budget, while the
// operator on a fresh address must get in. A locked entry is
// never evicted. The scan is sampled: once 64 entries have
// been examined and a victim exists, it stops, so a full-table
// flood cannot turn every login into a 4096-entry scan under
// the guard mutex (the all-locked case still scans fully,
// because there the answer must be exact).
func evictGuardEntryLocked(table map[string]*adminFailure, now time.Time) bool {
	lowVictim, anyVictim := "", ""
	var lowF, anyF *adminFailure
	examined := 0
	for k, f := range table {
		examined++
		if !now.Before(f.lockedUntil) {
			if anyF == nil || f.last.Before(anyF.last) {
				anyVictim, anyF = k, f
			}
			if f.count <= 1 && (lowF == nil || f.count < lowF.count ||
				(f.count == lowF.count && f.last.Before(lowF.last))) {
				lowVictim, lowF = k, f
			}
		}
		if examined >= 64 && anyF != nil {
			break
		}
	}
	victim := lowVictim
	if victim == "" {
		victim = anyVictim
	}
	if victim == "" {
		return false
	}
	delete(table, victim)
	return true
}

func (g *adminGuard) epochNow() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.epoch
}

func (g *adminGuard) beginLogin(key, scope string) bool {
	ok, _ := g.beginLoginEpoch(key, scope)
	return ok
}

// beginLoginEpoch is beginLogin plus the session epoch at
// reservation time, for the login path to re-check at mint.
func (g *adminGuard) beginLoginEpoch(key, scope string) (bool, uint64) {
	limit, _ := adminLockLimit(scope)
	key = adminMergeLockKey(key)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepFailuresLocked(time.Now())
	if g.inflight == nil {
		g.inflight = make(map[string]int)
	}
	f := g.failures[key]
	if f != nil && time.Now().Before(f.lockedUntil) {
		return false, g.epoch
	}
	recorded := 0
	if f != nil && time.Since(f.last) <= time.Hour {
		recorded = f.count
	}
	if recorded+g.inflight[key] >= limit {
		return false, g.epoch
	}
	if g.inflightTotal >= adminLoginGlobalCap {
		return false, g.epoch
	}
	// Evict only once the attempt will actually be admitted:
	// evicting before the caps above let an inflight flood
	// churn the failures table one entry per refused login.
	if f == nil && len(g.failures) >= adminMaxFailures &&
		!evictGuardEntryLocked(g.failures, time.Now()) {
		return false, g.epoch // full of locked entries
	}
	g.inflight[key]++
	g.inflightTotal++
	return true, g.epoch
}

func (g *adminGuard) endLogin(key string) {
	key = adminMergeLockKey(key)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inflight[key] > 0 {
		g.inflight[key]--
		if g.inflight[key] == 0 {
			// Zero entries are never swept elsewhere: rotating
			// sources grew this table without bound for the
			// life of the process.
			delete(g.inflight, key)
		}
	}
	if g.inflightTotal > 0 {
		g.inflightTotal--
	}
}

// recordSuccess counts one successful login against the per-key
// success budget; false means the budget (or the table cap for a
// new key) is exhausted and no session may be minted.
func (g *adminGuard) recordSuccess(key string) bool {
	ok, _ := g.reserveSuccessEpoch(key, nil)
	return ok
}

// reserveSuccessEpoch is recordSuccess with the session-epoch
// check folded in, so the login path can reserve budget BEFORE
// minting (a budget refusal used to mint first, evicting the
// oldest live session from a full table, then delete the new
// session) without an epoch refusal consuming budget. A mint
// failure after a successful reserve refunds via refundSuccess.
func (g *adminGuard) reserveSuccessEpoch(key string, epoch *uint64) (bool, bool) {
	key = adminMergeLockKey(key)
	g.mu.Lock()
	defer g.mu.Unlock()
	if epoch != nil && *epoch != g.epoch {
		return false, false
	}
	g.sweepFailuresLocked(time.Now())
	if g.successes == nil {
		g.successes = make(map[string]*adminFailure)
	}
	f := g.successes[key]
	if f == nil || time.Since(f.last) > adminSuccessWindow {
		if f == nil && len(g.successes) >= adminMaxSuccesses &&
			!evictGuardEntryLocked(g.successes, time.Now()) {
			// Success entries carry counts above 1, so the
			// low-count eviction may find nobody: fall back
			// to the oldest window, whose budget is nearest
			// expiry anyway. Filling this table needs the
			// correct password per key, so eviction here
			// cannot be farmed by guessing.
			oldest := ""
			var oldestF *adminFailure
			for k, e := range g.successes {
				if oldestF == nil || e.last.Before(oldestF.last) {
					oldest, oldestF = k, e
				}
			}
			if oldest == "" {
				return false, true
			}
			delete(g.successes, oldest)
		}
		// last is the fixed window start, not the latest
		// success: a sliding stamp would lock out a steady
		// legitimate login rhythm forever.
		f = &adminFailure{last: time.Now()}
		g.successes[key] = f
	}
	if f.count >= adminSuccessLimit {
		return false, true
	}
	f.count++
	return true, true
}

func (g *adminGuard) refundSuccess(key string) {
	key = adminMergeLockKey(key)
	g.mu.Lock()
	defer g.mu.Unlock()
	if f := g.successes[key]; f != nil && f.count > 0 {
		f.count--
	}
}

// Test seam: lockout delay is real in production, zero in tests.
var adminFailDelay = func(count int) {
	d := time.Duration(1<<min(count, 6)) * 250 * time.Millisecond
	if d > 4*time.Second {
		d = 4 * time.Second
	}
	time.Sleep(d)
}

// adminRandRead is a test seam for the entropy failure path.
var adminRandRead = rand.Read

// adminRandomToken mints a session/CSRF token. An entropy failure
// is an error, never a time-derived fallback: a guessable session
// id is worse than a refused login.
func adminRandomToken() (string, error) {
	b := make([]byte, 24)
	if _, err := adminRandRead(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (g *adminGuard) newSession(scope string) (id string, sess *adminSession) {
	g.mu.Lock()
	epoch := g.epoch
	g.mu.Unlock()
	return g.newSessionEpoch(scope, epoch)
}

// newSessionEpoch mints only if no password change (epoch bump)
// landed since the login was verified.
func (g *adminGuard) newSessionEpoch(scope string, epoch uint64) (id string, sess *adminSession) {
	id, err := adminRandomToken()
	if err != nil {
		return "", nil
	}
	csrf, err := adminRandomToken()
	if err != nil {
		return "", nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if epoch != g.epoch {
		return "", nil
	}
	if g.sessions == nil {
		g.sessions = make(map[string]*adminSession)
	}
	// Incremental sweep: examine a bounded slice of the table per
	// login instead of scanning it whole (the full scan made
	// session minting O(n^2) under a default-password flood).
	now := time.Now()
	examined := 0
	for k, v := range g.sessions {
		if examined >= 32 {
			break
		}
		examined++
		if now.After(v.expires) {
			delete(g.sessions, k)
		}
	}
	// Hard cap: evict least-recently-used (earliest idle
	// expiry) until there is room, so an active operator
	// session is not the one a login flood pushes out. The
	// scan is bounded by the cap itself.
	for len(g.sessions) >= adminMaxSessions {
		oldestID := ""
		var oldest *adminSession
		for k, v := range g.sessions {
			if oldest == nil || v.expires.Before(oldest.expires) ||
				(v.expires.Equal(oldest.expires) && v.seq < oldest.seq) {
				oldestID, oldest = k, v
			}
		}
		delete(g.sessions, oldestID)
	}
	g.seq++
	sess = &adminSession{scope: scope, csrf: csrf, created: now,
		expires: now.Add(adminSessionIdle), seq: g.seq, epoch: g.epoch}
	g.sessions[id] = sess
	return id, sess
}

func (g *adminGuard) session(id, scope string) *adminSession {
	if id == "" {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	sess := g.sessions[id]
	if sess == nil || time.Now().After(sess.expires) ||
		sess.epoch != g.epoch ||
		(!sess.created.IsZero() && time.Since(sess.created) > adminSessionMaxAge) {
		delete(g.sessions, id)
		return nil
	}
	// A secret-door session may use the ordinary door; not the reverse.
	if sess.scope != scope && sess.scope != "secret" {
		return nil
	}
	sess.expires = time.Now().Add(adminSessionIdle)
	return sess
}

func (g *adminGuard) dropAllSessions() {
	g.mu.Lock()
	g.sessions = make(map[string]*adminSession)
	g.epoch++
	g.mu.Unlock()
}

// Lockout limit: 5 failures / 60 min on BOTH doors. The doors
// share one password, so a weaker ordinary-door limit was simply
// the guessing rate for the operator door too.
func adminLockLimit(scope string) (int, time.Duration) {
	return 5, 60 * time.Minute
}

func (g *adminGuard) locked(key, scope string) bool {
	key = adminMergeLockKey(key)
	g.mu.Lock()
	defer g.mu.Unlock()
	f := g.failures[key]
	return f != nil && time.Now().Before(f.lockedUntil)
}

func (g *adminGuard) recordFailure(key, scope string) int {
	limit, lockFor := adminLockLimit(scope)
	key = adminMergeLockKey(key)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepFailuresLocked(time.Now())
	f := g.failures[key]
	if f == nil && len(g.failures) >= adminMaxFailures &&
		!evictGuardEntryLocked(g.failures, time.Now()) {
		return limit // full of locked/high-count entries: max delay
	}
	if f == nil || time.Since(f.last) > time.Hour {
		f = &adminFailure{}
		g.failures[key] = f
	}
	f.count++
	f.last = time.Now()
	if f.count >= limit {
		f.lockedUntil = time.Now().Add(lockFor)
		f.count = 0
		// The locking failure gets the longest delay, not the
		// shortest: returning the reset count made this one
		// answer fastest of the whole sequence.
		return limit
	}
	return f.count
}

func (g *adminGuard) clearFailures(key string) {
	key = adminMergeLockKey(key)
	g.mu.Lock()
	delete(g.failures, key)
	g.mu.Unlock()
}

// clearFailuresIfIdle clears the failure budget only when no
// other attempt for the key is in flight: a concurrent guess
// whose failure lands after the clear would otherwise restart
// at count 1, letting parallel guessing wash the budget through
// the operator's own successful login.
func (g *adminGuard) clearFailuresIfIdle(key string) {
	key = adminMergeLockKey(key)
	g.mu.Lock()
	if g.inflight[key] == 0 {
		delete(g.failures, key)
	}
	g.mu.Unlock()
}

// --- settings persistence ---------------------------------------------------

// envManaged reports whether the real environment (panel variables,
// libc) carries the key -- under its canonical name OR any alias
// spelling it replaced. Those win over the panel and are shown
// disabled. Checking only the canonical name let an alias-deployed
// secret (TG_BOT_TOKEN, SUB_TOKEN, CFIP, REALITY_SNI, ...) render
// editable and a whole-form save copy it into the sealed settings
// under the canonical key, after which alias rotation in the panel
// environment could never win again. envOverrides (sealed settings)
// and compiled defaults do not count: the panel owns those layers.
// selfPublishedEnv records name=value pairs this process itself
// wrote into the environ for another runtime's benefit (LOW_MEM
// tier publish, derived CONN_LIMIT, boot replay of console relay
// decisions, the tunnel-request preservation). Those writes must
// not turn into "panel-managed" locks or environ-sourced strips:
// the console LOW_MEM field locking itself after one restart and
// the derived CONN_LIMIT shadowing the console value forever were
// exactly that self-own. A panel value that differs from the
// recorded publish is still panel-managed.
var selfPublishedMu sync.Mutex
var selfPublishedEnv = map[string]string{}

func noteSelfPublishedEnv(key, value string) {
	selfPublishedMu.Lock()
	defer selfPublishedMu.Unlock()
	if strings.TrimSpace(value) == "" {
		delete(selfPublishedEnv, key)
		return
	}
	selfPublishedEnv[key] = strings.TrimSpace(value)
}

func isSelfPublishedEnv(key, value string) bool {
	selfPublishedMu.Lock()
	defer selfPublishedMu.Unlock()
	v, ok := selfPublishedEnv[key]
	return ok && v == strings.TrimSpace(value)
}

// notifyConsoleKey: the notification family is console-owned on
// save, like the relay family. Panel variables used to lock these
// fields outright, so the console could not turn notifications
// off, change the destination, or clear the credentials --
// contradicting the documented console behaviour.
func notifyConsoleKey(key string) bool {
	switch key {
	case "NOTIFY_ON", "NOTIFY_TOKEN", "NOTIFY_CHAT", "NOTIFY_API", "NOTIFY_NAME":
		return true
	}
	return false
}

func (s *runtimeState) notifyConsoleOwned() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.envOverrides["NOTIFY_CONSOLE"] == "1"
}

// tombstoneSettingsKey: keys whose explicit empty settings value
// is a decision (cleared in the console) that must keep winning
// over a panel variable after restart, instead of the empty line
// being dropped and the panel value resurrecting.
func tombstoneSettingsKey(key string) bool {
	switch key {
	case "TUNNEL_SECRET", "PUBLIC_HOST", "TUNNEL_MODE",
		"NOTIFY_TOKEN", "NOTIFY_CHAT", "NOTIFY_API",
		"ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV_UNTIL",
		"ACCESS_TOKEN_PREV2", "ACCESS_TOKEN_PREV2_UNTIL", "HONEYPOT_TOKEN":
		return true
	}
	return false
}

func (s *runtimeState) envManaged(key string) bool {
	// Console-owned families are never panel-locked: saving them
	// in the console takes ownership (marker + tombstones), the
	// same contract the relay fields already had.
	if notifyConsoleKey(key) || rotationKey(key) {
		return false
	}
	names := []string{key}
	names = append(names, envAliases[key]...)
	for _, name := range names {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" &&
			!isSelfPublishedEnv(name, v) {
			return true
		}
		if v, ok := envFromLibc(name); ok && !isSelfPublishedEnv(name, v) {
			return true
		}
	}
	return false
}

// environValueOf is the live environ value of one exact name
// (Go copy first, then libc), "" when absent/empty.
func environValueOf(name string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	if v, ok := envFromLibc(name); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// envManagedViaAlias reports whether the environment carries the
// key only under an old spelling, for the honest form note.
func (s *runtimeState) envManagedViaAlias(key string) bool {
	if v := environValueOf(key); v != "" && !isSelfPublishedEnv(key, v) {
		return false
	}
	for _, name := range envAliases[key] {
		if v := environValueOf(name); v != "" && !isSelfPublishedEnv(name, v) {
			return true
		}
	}
	return false
}

// relayConsoleKey marks the three relay fields the operator door
// always owns. The running connector publishes its (possibly
// temporary) hostname into the environ, and a panel variable may
// also carry an old token/host; neither may lock the fields --
// filling in a fixed token+hostname and saving must switch the
// tunnel in place, without an off/on round trip. Once saved from
// the console (RELAY_CONSOLE marker in the sealed settings) the
// console values win over the panel environment, including after
// a restart; before that the environment still wins as before.
func relayConsoleKey(key string) bool {
	switch key {
	case "TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST", "TUNNEL_MODE":
		return true
	}
	return false
}

func (s *runtimeState) relayConsoleOwned() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.envOverrides["RELAY_CONSOLE"] == "1"
}

// configuredRelayValue is what the console shows/edits for the
// token and hostname: the operator's configured value, never the
// temporary hostname the running connector published at runtime.
func (s *runtimeState) configuredRelayValue(key string) string {
	if s.relayConsoleOwned() {
		s.mu.RLock()
		v, ok := s.envOverrides[key]
		s.mu.RUnlock()
		if ok {
			return strings.TrimSpace(v)
		}
		// Console owns the relay toggle but never saved this
		// field: the environment value is still the configured
		// one. (Ownership alone must not blank it, and an
		// unrelated save must not mirror it into settings.)
	}
	v := strings.TrimSpace(s.getEnv(key, ""))
	if key == "PUBLIC_HOST" && strings.HasSuffix(strings.ToLower(v), quickTunnelSuffix) {
		return ""
	}
	return v
}

// publishRelayEnv mirrors console-owned relay values into the live
// environ the connector module reads at cf_start, clearing stale
// alias spellings so an old ARGO_* value cannot shadow the new one.
// CDN_PROTOCOL rides along: the connector reads its transport
// from the environ only, so a console-saved protocol that never
// published (and never replayed at boot, lowmem.go) left the
// connector on http2 while the console showed quic/auto.
func publishRelayEnv(values map[string]string) {
	for _, key := range []string{"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST", "TUNNEL_MODE", "CDN_PROTOCOL"} {
		v, ok := values[key]
		if !ok {
			continue
		}
		if strings.TrimSpace(v) == "" {
			// Present-but-empty tombstone, not unset: the
			// connector module falls back to its Go-runtime
			// environ snapshot when a name is absent, which
			// resurrects a cleared fixed pair (snapshot still
			// holds the exec-time / boot-replayed values) and
			// the fallback restart runs fixed again instead
			// of quick. Empty counts as absent for every core
			// reader (lookupEnv), so the tombstone is safe.
			_ = envSet(key, "")
			noteEnvCleared(key, true)
			noteSelfPublishedEnv(key, "")
		} else {
			_ = envSet(key, v)
			noteSelfPublishedEnv(key, v)
		}
	}
	// Alias spellings get the same present-but-empty
	// tombstone for the snapshot-fallback reason above.
	if _, ok := values["TUNNEL_SECRET"]; ok {
		_ = envSet("ARGO_AUTH", "")
		noteEnvCleared("ARGO_AUTH", true)
		_ = envSet("TUNNEL_TOKEN", "")
		noteEnvCleared("TUNNEL_TOKEN", true)
	}
	if _, ok := values["PUBLIC_HOST"]; ok {
		_ = envSet("ARGO_DOMAIN", "")
		noteEnvCleared("ARGO_DOMAIN", true)
	}
	if _, ok := values["CDN_PROTOCOL"]; ok {
		_ = envSet("ARGO_PROTOCOL", "")
		noteEnvCleared("ARGO_PROTOCOL", true)
	}
}

// legacyReachKeys are the deleted sentinel-era档位 keys. They are
// ignored by every reader now; a settings file still carrying them
// gets a console notice and the next persist strips them, instead
// of silently keeping a dead档位 forever.
var legacyReachKeys = []string{"DIRECT_MODE", "PANEL_MODE", "NO_PUBLIC_PORT"}

func (s *runtimeState) legacyReachKeysPresent() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for _, k := range legacyReachKeys {
		if _, ok := s.envOverrides[k]; ok {
			out = append(out, k)
		}
	}
	return out
}

// adminPersistMu serialises settings writes process-wide: two
// concurrent saves (node action + whole-form) must not snapshot
// under the lock and then race the file write outside it, letting
// the later writer clobber the earlier one's newer values.
var adminPersistMu sync.Mutex

// environSnapshotKeys records, per runtime state, which names
// snapshotEnv copied out of the process environment at boot
// (stealth_linux.go). envOverrides deliberately mixes three layers
// -- the environ snapshot, the sealed settings file and the
// launcher profile -- because every reader wants one merged view.
// Persistence must not: writing the merged view back copied every
// panel variable (tokens, ADMIN_PASSWORD, PATH, ...) into the
// sealed settings file, after which deleting or rotating the panel
// variable resurrected the stale copy on the next boot and the
// envManaged "console never copies the environment" design was
// bypassed wholesale. persistAdminSettingsMode therefore writes
// only the settings layer already on disk plus the caller's
// updates, and this registry (plus the live environ) identifies
// environ-sourced names so a settings file contaminated by an
// older build is cleaned on the next save.
var environSnapshotMu sync.Mutex
var environSnapshotKeys = map[*runtimeState]map[string]bool{}

// environSnapshotValues keeps the snapshot copy of the bounded
// console-owned family names (and their aliases) as it was at
// snapshot time, before the settings/profile layers overwrote
// envOverrides. Key presence alone cannot tell a panel copy from
// a console value that later replaced it in the merged view:
// heal adopted the stock copy, and the panel-token record read
// "-" for a late-setenv token the scrub had already removed from
// the live environ. Values make both judgements exact.
var environSnapshotValues = map[*runtimeState]map[string]string{}

// profileSnapshotValues is the same record for the launcher
// profile layer (classic file-header / advanced defaults blob),
// which loadProfileLocked merges over the settings layer with no
// provenance at all. The loader must call noteProfileSnapshotKeys
// with the entries it applied (core.go); until it does, heal's
// newly-owned guard is the profile defence.
var profileSnapshotValues = map[*runtimeState]map[string]string{}

// snapshotValueKey bounds which names get a value record: the
// three console-owned families plus their alias spellings, the
// six internal keys heal/filter judge (password hash, ownership
// markers, burned set, panel record -- without provenance a
// stock copy of any of them was adopted/sealed as console-owned),
// and the classic codec keys heal restores.
func snapshotValueKey(name string) bool {
	switch name {
	case "TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST", "TUNNEL_MODE",
		"ARGO_AUTH", "TUNNEL_TOKEN", "ARGO_DOMAIN",
		"NOTIFY_ON", "NOTIFY_TOKEN", "NOTIFY_CHAT", "NOTIFY_API",
		"NOTIFY_NAME", "TG_BOT_TOKEN", "TG_CHAT_ID", "TG_NOTIFY",
		"TG_API_BASE", "INSTANCE_NAME",
		"ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV_UNTIL",
		"ACCESS_TOKEN_PREV2", "ACCESS_TOKEN_PREV2_UNTIL",
		"HONEYPOT_TOKEN", "SUB_TOKEN",
		"ADMIN_PASSWORD_HASH", "RELAY_CONSOLE", "NOTIFY_CONSOLE",
		"ACCESS_TOKEN_ROTATED", "ACCESS_TOKEN_BURNED",
		"ACCESS_TOKEN_PANEL_FP", "CODEC_KEY", "MODULE_KEY",
		"OFFLINE_MODE", "DISABLE_ARGO", "HONEYPOT_PENDING",
		"API_PATH", "SUB_PATH", "ADMIN_PATH",
		"NOTIFY_LAST_SIG", "NOTIFY_LAST_AT", "NOTIFY_LAST_TEMP",
		"NOTIFY_PART_SIG", "NOTIFY_PART_DONE":
		return true
	}
	return false
}

func noteEnvironSnapshotKeys(s *runtimeState, keys map[string]bool) {
	if s == nil {
		return
	}
	// Capture values before taking the registry lock. The caller
	// (snapshotEnv) holds s.mu and envOverrides still holds the
	// pure snapshot at this point; taking s.mu here would
	// self-deadlock, and no other goroutine writes the map yet.
	vals := make(map[string]string)
	for k := range keys {
		if snapshotValueKey(k) {
			if v := strings.TrimSpace(s.envOverrides[k]); v != "" {
				vals[k] = v
			}
		}
	}
	environSnapshotMu.Lock()
	defer environSnapshotMu.Unlock()
	// Replace, never accumulate: a same-process service restart
	// takes a fresh snapshot, and the previous boot's provenance
	// must not keep judging (and stripping) values equal to a
	// panel variable that no longer exists.
	dst := make(map[string]bool, len(keys))
	for k := range keys {
		dst[k] = true
	}
	environSnapshotKeys[s] = dst
	environSnapshotValues[s] = vals
}

func (s *runtimeState) environSnapshotHas(name string) bool {
	environSnapshotMu.Lock()
	defer environSnapshotMu.Unlock()
	return environSnapshotKeys[s][name]
}

func (s *runtimeState) environSnapshotValue(name string) (string, bool) {
	environSnapshotMu.Lock()
	defer environSnapshotMu.Unlock()
	v, ok := environSnapshotValues[s][name]
	return v, ok
}

// noteProfileSnapshotKeys records the profile-layer entries the
// loader applied, for heal/filter provenance. Called by
// loadProfileLocked (core.go) with the profile map it merged.
func noteProfileSnapshotKeys(s *runtimeState, values map[string]string) {
	if s == nil {
		return
	}
	environSnapshotMu.Lock()
	defer environSnapshotMu.Unlock()
	// Replace per load, same reason as the environ snapshot.
	dst := make(map[string]string, len(values))
	profileSnapshotValues[s] = dst
	// Every profile key, not only the bounded family table:
	// filter's stock-copy strip judges general keys (API_PATH,
	// EDGE_*, CDN_PROTOCOL) by profile provenance too, and the
	// profile blob is operator-sized, not the whole environ.
	for k, v := range values {
		if strings.TrimSpace(v) != "" {
			dst[k] = strings.TrimSpace(v)
		}
	}
}

func (s *runtimeState) profileSnapshotValue(name string) (string, bool) {
	environSnapshotMu.Lock()
	defer environSnapshotMu.Unlock()
	v, ok := profileSnapshotValues[s][name]
	return v, ok
}

// sourceCopyValue reports whether v is exactly a non-settings
// source copy for key: the boot environ snapshot (any spelling),
// the launcher profile layer (any spelling), or the live environ
// (any spelling, self-published excluded). Such a value in the
// merged view is stock, not a console decision, and neither
// filter nor heal may seal it under a console ownership marker.
func (s *runtimeState) sourceCopyValue(key, v string) bool {
	if v == "" {
		return false
	}
	for _, name := range settingsKeyNames(key) {
		if sv, ok := s.environSnapshotValue(name); ok && sv == v {
			return true
		}
		if pv, ok := s.profileSnapshotValue(name); ok && pv == v {
			return true
		}
		if environValueOf(name) == v && !isSelfPublishedEnv(name, v) {
			return true
		}
	}
	// Snapshot presence without a captured value (a name noted
	// before value capture existed): exact-name presence is
	// still a panel copy claim heal must not adopt.
	if _, captured := s.environSnapshotValue(key); !captured &&
		s.environSnapshotHas(key) {
		return true
	}
	return false
}

// buildDefaultCopyValue reports whether v is exactly the
// compiled/launcher default for key (any spelling): a settings
// entry carrying it is a distribution copy, not a decision.
func (s *runtimeState) buildDefaultCopyValue(key, v string) bool {
	if v == "" {
		return false
	}
	for _, name := range settingsKeyNames(key) {
		if dv, ok := buildDefaultValue(name); ok &&
			strings.TrimSpace(dv) == v {
			return true
		}
	}
	return false
}

// envClearedKeys records names this process deliberately unset
// before the boot snapshot (applyBootSettingsReplay clearing an
// unpaired tunnel credential, a TUNNEL_MODE tombstone, stale relay
// aliases). snapshotEnv merges the exec-time /proc/self/environ
// block, which still carries the panel value the clear removed;
// without this record the snapshot resurrects exactly the value
// the replay decided must not run. A later envSet of the same name
// cancels the record.
var envClearedMu sync.Mutex
var envClearedKeys = map[string]bool{}

func noteEnvCleared(key string, cleared bool) {
	envClearedMu.Lock()
	defer envClearedMu.Unlock()
	if cleared {
		envClearedKeys[key] = true
	} else {
		delete(envClearedKeys, key)
	}
}

func envClearedHas(key string) bool {
	envClearedMu.Lock()
	defer envClearedMu.Unlock()
	return envClearedKeys[key]
}

// simPlayersMarkerName is the plaintext game-settings marker the
// thin launcher's fallback reads. The sealed settings are
// deliberately opaque to the launcher (it is a plain game server
// and must not touch operator configuration), so a console
// SIM_PLAYERS=0 never reached the fallback bots: they kept
// warming the arena while the operator had turned them off. The
// marker carries only this one non-secret game toggle.
const simPlayersMarkerName = "driftline-game.json"

// syncSimPlayersMarker writes the effective SIM_PLAYERS toggle to
// the plaintext marker beside the leaderboard, where the thin
// fallback looks. Called after settings load and on console save,
// so the marker is current before the next restart's fallback
// window. Skipped when baseDir is unknown (unit-test states): the
// deployment directory is the only place the launcher reads.
func (s *runtimeState) syncSimPlayersMarker() {
	s.mu.RLock()
	base := s.baseDir
	s.mu.RUnlock()
	if base == "" {
		return
	}
	cfg := s.simConfig()
	on := 1
	if !cfg.enabled {
		on = 0
	}
	tz := strings.TrimSpace(s.getEnv("SIM_TZ", ""))
	if tz == "" {
		tz = strings.TrimSpace(os.Getenv("TZ"))
	}
	dir := filepath.Join(base, ".local", "state")
	if err := os.MkdirAll(dir, 0700); err != nil {
		operatorWarnf("game settings marker could not be written (%v); the fallback server may not honour the bot toggle", err)
		return
	}
	// The fallback reads sim_level/sim_max/sim_tz too; writing
	// only the toggle left console level/cap/timezone behind
	// when the engine was down.
	body := fmt.Sprintf("{\"sim_players\": %d, \"sim_level\": %q, "+
		"\"sim_max\": %d, \"sim_tz\": %q}\n",
		on, cfg.level, cfg.maxBots, tz)
	if err := atomicWrite0600(filepath.Join(dir, simPlayersMarkerName), []byte(body)); err != nil {
		operatorWarnf("game settings marker could not be written (%v); the fallback server may not honour the bot toggle", err)
	}
}

// settingsKeyNames returns key plus every alias spelling in both
// directions: the names a canonical key replaced, and (when key is
// itself an old spelling found in a settings file) its canonical
// name and sibling spellings.
func settingsKeyNames(key string) []string {
	names := []string{key}
	names = append(names, envAliases[key]...)
	for canonical, aliases := range envAliases {
		for _, alias := range aliases {
			if alias == key {
				names = append(names, canonical)
				names = append(names, aliases...)
			}
		}
	}
	seen := make(map[string]bool, len(names))
	out := names[:0]
	for _, name := range names {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// environSourcedKey reports whether the process environment carries
// the key (any spelling): the boot snapshot registry covers values
// that arrived through libc setenv and were scrubbed from the block
// afterwards, os.Getenv covers the exec-time copy, and envFromLibc
// covers names published into the live block after boot (the
// connector's temporary hostname, relay values republished by
// publishRelayEnv).
// environSourcedAnyKey is environSourcedKey across alias
// spellings, for display hints only (strip logic stays exact).
func (s *runtimeState) environSourcedAnyKey(key string) bool {
	for _, name := range settingsKeyNames(key) {
		if s.environSourcedKey(name) {
			return true
		}
	}
	return false
}

func (s *runtimeState) environSourcedKey(key string) bool {
	// Same exact name only. An alias-spelled panel variable
	// (SUB_TOKEN, CFIP, ...) used to strip the console's
	// canonical settings entry on an unrelated save, even though
	// the live precedence already lets the panel alias win while
	// it exists; the console value must survive for the day the
	// alias is removed. A canonical copy sealed by an old build
	// from an alias panel value is indistinguishable from a
	// genuine console value -- that residue is declared at load
	// (see loadProfileLocked) rather than silently deleted.
	if v := environValueOf(key); v != "" && isSelfPublishedEnv(key, v) {
		return false
	}
	if s.environSnapshotHas(key) {
		// Self-published names are pruned from the registry at
		// snapshot time, so a registry hit is a panel copy.
		return true
	}
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return true
	}
	if _, ok := envFromLibc(key); ok {
		return true
	}
	return false
}

// validSettingsKey is the KEY shape the settings loader and the
// plaintext discriminator accept. Anything else (a newline smuggled
// in a key, punctuation) can never round-trip and must not be
// written: one injected line could mint a whole extra setting.
func validSettingsKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c == '_' || ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') ||
			(i > 0 && '0' <= c && c <= '9') {
			continue
		}
		return false
	}
	return true
}

// validSettingsValue rejects values the line format cannot
// round-trip: CR/LF/NUL and other control bytes would inject extra
// settings lines on the next load, and leading/trailing space or
// quote characters are trimmed by the loader, silently corrupting
// the stored value. Rejecting honestly beats persisting a value
// that reads back as a different one.
func validSettingsValue(v string) bool {
	if v != strings.TrimSpace(v) {
		return false
	}
	if strings.HasPrefix(v, "\"") || strings.HasPrefix(v, "'") ||
		strings.HasSuffix(v, "\"") || strings.HasSuffix(v, "'") {
		return false
	}
	for i := 0; i < len(v); i++ {
		if (v[i] < 0x20 && v[i] != '\t') || v[i] == 0x7f {
			return false
		}
	}
	return true
}

// neverPersistSettingsKeys are names that are never settings, no
// matter which layer they arrived from: ADMIN_PASSWORD (the stored
// form is the salted hash; a plaintext copy in settings outlives
// panel-variable deletion and overrides a changed password),
// runtime signals and seal material, and plain process-environment
// entries a whole-environ snapshot used to copy in. KSRT_* decision
// switches and the legacy sentinel keys are handled alongside.
// NOTIFY_LAST_SIG/NOTIFY_LAST_AT are deliberately NOT in this
// list: they are internal sealed-settings records (restart
// debounce for notification cards), written only by the core,
// never console-editable fields, and read back settings-layer
// only so an environ/profile value cannot forge them.
var neverPersistSettingsKeys = map[string]bool{
	"ADMIN_PASSWORD": true, "LINK_FAIL": true, "STATE_SEAL_KEY": true,
	"PATH": true, "HOME": true, "USER": true, "LOGNAME": true,
	"SHELL": true, "TERM": true, "PWD": true, "OLDPWD": true,
	"SHLVL": true, "HOSTNAME": true, "LS_COLORS": true,
	"LANG": true, "LC_ALL": true, "LC_CTYPE": true,
	"GOTRACEBACK": true, "GOMEMLIMIT": true, "GOGC": true,
	"GOMAXPROCS": true, "NODE_ENV": true,
}

func neverPersistSettingsKey(key string) bool {
	if neverPersistSettingsKeys[key] || strings.HasPrefix(key, "KSRT_") {
		return true
	}
	for _, lk := range legacyReachKeys {
		if key == lk {
			return true
		}
	}
	return false
}

// parseSettingsLayer reads KEY=value lines exactly the way
// loadProfileLocked does (trimmed line, trimmed key, quote-trimmed
// value, last duplicate wins), so the layer persist rewrites is
// the layer the loader would have read.
func parseSettingsLayer(plain []byte) map[string]string {
	layer := make(map[string]string)
	for _, line := range strings.Split(string(plain), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, found := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !found || k == "" {
			continue
		}
		layer[k] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return layer
}

// filterPlaintextSettings drops lines the loader would ignore
// (never-persist names, malformed keys/values, legacy keys) from
// an operator plaintext upload BEFORE it is re-sealed. Sealing
// the raw upload kept a plaintext ADMIN_PASSWORD (and friends)
// inside the sealed copy and its backup forever, even though the
// load itself filtered them out of memory.
func filterPlaintextSettings(raw []byte) []byte {
	var b strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		k, v, found := strings.Cut(trimmed, "=")
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if !found || !validSettingsKey(k) || neverPersistSettingsKey(k) {
			continue
		}
		if k != strings.ToUpper(k) {
			// Lowercase keys are dead: every reader looks up
			// the uppercase name, so the entry only pollutes
			// the file and shadows nothing.
			continue
		}
		if k == honeypotPendingKey {
			// Core-written sealed state; an upload must not
			// plant a forged queued alert.
			continue
		}
		// Internal notification records are core-written
		// sealed state; an operator plaintext upload must
		// not plant a forged last-send / part-resume record.
		if strings.HasPrefix(k, "NOTIFY_LAST_") ||
			strings.HasPrefix(k, "NOTIFY_PART_") {
			continue
		}
		if v != "" && !validSettingsValue(v) {
			continue
		}
		if v == "" && !tombstoneSettingsKey(k) && k != "RELAY_CONSOLE" {
			continue
		}
		b.WriteString(k + "=" + v + "\n")
	}
	if b.Len() == 0 {
		// Filtered to empty (only never-persist/dead lines):
		// reseal with the version marker, or boot/classic
		// first-non-empty readers skip this file and replay
		// stale legacy decisions the upload meant to clear.
		return []byte("SETTINGS_VERSION=1\n")
	}
	return []byte(b.String())
}

// readSettingsLayer returns the settings layer currently on disk:
// the main file when it unseals (or is an operator plaintext
// upload), otherwise the same-generation backup. A damaged main
// file is quarantined and warned about, never silently overwritten
// -- and a damaged backup is quarantined too, instead of being
// silently replaced by the next backup refresh.
func readSettingsLayer(path string) map[string]string {
	if raw, err := os.ReadFile(path); err == nil {
		if plain, ok := unsealEnv(raw); ok {
			return parseSettingsLayer(plain)
		}
		if looksLikePlaintextSettings(raw) {
			return parseSettingsLayer(raw)
		}
		aside := quarantineDamaged(path)
		operatorWarnf("settings file %s was damaged or empty; %s", filepath.Base(path), quarantineClause(aside))
	} else if !os.IsNotExist(err) {
		operatorWarnf("settings file %s could not be read (%v); falling back to its backup", filepath.Base(path), err)
	}
	if raw, err := os.ReadFile(path + ".bak"); err == nil {
		if plain, ok := unsealEnv(raw); ok {
			return parseSettingsLayer(plain)
		}
		if looksLikePlaintextSettings(raw) {
			return parseSettingsLayer(raw)
		}
		aside := quarantineDamaged(path + ".bak")
		operatorWarnf("settings backup %s was damaged or empty; %s", filepath.Base(path)+".bak", quarantineClause(aside))
	} else if !os.IsNotExist(err) {
		operatorWarnf("settings backup %s could not be read (%v)", filepath.Base(path)+".bak", err)
	}
	return make(map[string]string)
}

// filterSettingsLayer decides which inherited on-disk entries may
// be written back. Console-owned relay values and honeypot-rotated
// credentials are settings by design and survive even when the
// panel environment also carries the name (that override is their
// whole point); internal markers and the password hash likewise.
// Everything environ-sourced is stripped so deleting or rotating a
// panel variable takes effect instead of resurrecting the copy an
// older build sealed into the file. purgeMemory lists entries that
// must also leave the live merged view: legacy keys, malformed
// entries, and a settings-sourced ADMIN_PASSWORD (an environ one
// stays live -- it is the operator's current password source, it
// just never reaches disk).
func (s *runtimeState) filterSettingsLayer(layer, updates map[string]string) (kept map[string]string, purgeMemory []string, relayOwned, rotationOwned, notifyOwned, escape bool, stripped []string) {
	// A stock ownership marker (exact profile/environ copy) does
	// not confer ownership: an old build sealing the marker
	// together with stock family values pinned those values
	// forever, because the owned branch kept them without the
	// stock check every other branch applies. This save's own
	// marker always counts.
	markerOwned := func(marker string, memOwned bool) bool {
		if updates[marker] == "1" {
			return true
		}
		if layer[marker] == "1" && !s.sourceCopyValue(marker, "1") {
			return true
		}
		return memOwned && !s.sourceCopyValue(marker, "1")
	}
	relayOwned = markerOwned("RELAY_CONSOLE", s.relayConsoleOwned())
	// A genuine fresh-panel-token escape retires the whole
	// rotated set on this persist; the burned fingerprints stay.
	escape = s.rotationEscape(layer, updates)
	rotationOwned = !escape && markerOwned("ACCESS_TOKEN_ROTATED", s.rotationOwned())
	notifyOwned = markerOwned("NOTIFY_CONSOLE", s.notifyConsoleOwned())
	// Ownership taken by THIS save must not adopt untouched stock
	// entries: a settings copy sealed by an old build (or typed
	// before the marker existed) whose live layer is still the
	// panel would otherwise be sealed under the new marker and
	// override every later panel rotation. Untouched family
	// entries with layer == panel are stripped first; a genuine
	// console value (no panel variable, layer == console) and
	// entries this save actually touched are kept.
	relayNewly := updates["RELAY_CONSOLE"] == "1" &&
		layer["RELAY_CONSOLE"] != "1" && !s.relayConsoleOwned()
	notifyNewly := updates["NOTIFY_CONSOLE"] == "1" &&
		layer["NOTIFY_CONSOLE"] != "1" && !s.notifyConsoleOwned()
	rotationNewly := !escape && updates["ACCESS_TOKEN_ROTATED"] == "1" &&
		layer["ACCESS_TOKEN_ROTATED"] != "1" && !s.rotationOwned()
	// Alias spellings shadowed by a canonical settings entry
	// (this layer or this save, tombstone included) are dead
	// stock: the canonical value wins every read, and the alias
	// secret otherwise stays sealed on disk forever, ready to
	// resurrect when the canonical entry is later retired.
	// OFFLINE_MODE/DISABLE_ARGO are any-true semantics, not
	// canonical-wins: a sealed OFFLINE_MODE=0 beside
	// DISABLE_ARGO=1 is offline, and stripping the alias as
	// shadowed dismantled the hard-off toward ON on a
	// no-change save. Merge toward off instead (kept below).
	_, offlineInUpdates := updates["OFFLINE_MODE"]
	// A stock DISABLE_ARGO copy (exact panel/profile value
	// sealed by an old build) must not merge: merging pinned
	// OFFLINE_MODE=1 into settings, so deleting the panel
	// variable left the tunnel hard-off with no visible cause.
	// It falls through to the stock-strip branches instead. A
	// handwritten alias differing from any panel value merges.
	offlineAliasMerge := !offlineInUpdates &&
		envTruthy(layer["DISABLE_ARGO"]) &&
		!envTruthy(layer["OFFLINE_MODE"]) &&
		!s.sourceCopyValue("DISABLE_ARGO", layer["DISABLE_ARGO"])
	// canonicalKept mirrors the switch below: an alias is only
	// dead stock when the canonical entry itself survives this
	// persist. When the canonical is stripped as a panel copy,
	// a handwritten alias value is the only real entry and
	// must not be buried with it.
	canonicalKept := func(k, v string) bool {
		if _, inUpd := updates[k]; inUpd {
			return true
		}
		if k != strings.ToUpper(k) || !validSettingsKey(k) ||
			!validSettingsValue(v) || neverPersistSettingsKey(k) {
			return false
		}
		if escape && (rotationKey(k) || k == "ACCESS_TOKEN_ROTATED" ||
			k == "SUB_TOKEN") {
			return false
		}
		if v == "" {
			return tombstoneSettingsKey(k)
		}
		if (k == "RELAY_CONSOLE" || k == "ACCESS_TOKEN_ROTATED" ||
			k == "NOTIFY_CONSOLE") && v != "1" {
			return false
		}
		if k == "PUBLIC_HOST" && isTempRelayHost(v) {
			// The temp-host canonical is dropped by the main
			// switch; judging it kept buried the real
			// ARGO_DOMAIN alias with it.
			return false
		}
		if (k == "ACCESS_TOKEN_PREV_UNTIL" ||
			k == "ACCESS_TOKEN_PREV2_UNTIL") &&
			graceUntilOverWindow(v, time.Now()) {
			return false
		}
		if strings.HasPrefix(k, "NOTIFY_LAST_") ||
			strings.HasPrefix(k, "NOTIFY_PART_") {
			return !s.sourceCopyValue(k, v)
		}
		if v != "" && ((relayNewly && relayConsoleKey(k)) ||
			(notifyNewly && notifyConsoleKey(k)) ||
			(rotationNewly && rotationKey(k))) &&
			(s.envSourceLayer(k) == "env" || s.sourceCopyValue(k, v)) {
			return false
		}
		if relayOwned && relayConsoleKey(k) ||
			rotationOwned && rotationKey(k) ||
			notifyOwned && notifyConsoleKey(k) {
			return !s.sourceCopyValue(k, v)
		}
		switch k {
		case "ADMIN_PASSWORD_HASH", "RELAY_CONSOLE",
			"ACCESS_TOKEN_ROTATED", "NOTIFY_CONSOLE",
			"ACCESS_TOKEN_BURNED", "ACCESS_TOKEN_PANEL_FP",
			honeypotPendingKey:
			return !s.sourceCopyValue(k, v)
		}
		if s.environSourcedKey(k) {
			return false
		}
		return !s.sourceCopyValue(k, v) && !s.buildDefaultCopyValue(k, v)
	}
	aliasShadowed := map[string]bool{}
	for canonical, aliases := range envAliases {
		if canonical == "OFFLINE_MODE" && offlineAliasMerge {
			continue
		}
		if v, inLayer := layer[canonical]; inLayer && canonicalKept(canonical, v) {
			for _, alias := range aliases {
				aliasShadowed[alias] = true
			}
			continue
		}
		if _, inUpd := updates[canonical]; inUpd {
			for _, alias := range aliases {
				aliasShadowed[alias] = true
			}
		}
	}
	kept = make(map[string]string, len(layer))
	for k, v := range layer {
		if _, inUpdates := updates[k]; inUpdates {
			continue // the caller's update (or deletion) decides
		}
		switch {
		case escape && (rotationKey(k) || k == "ACCESS_TOKEN_ROTATED" ||
			k == "SUB_TOKEN"):
			purgeMemory = append(purgeMemory, k)
		case k == "DISABLE_ARGO" && offlineAliasMerge:
			// Any-true hard-off merged into the canonical
			// spelling, toward OFF. The live merged view
			// already reads offline via the alias; the disk
			// form now says so in one name.
			kept["OFFLINE_MODE"] = "1"
		case k == "OFFLINE_MODE" && offlineAliasMerge:
			// The false canonical beside a true alias: the
			// merge above replaces it.
		case k != strings.ToUpper(k):
			// Dead lowercase key (readers use uppercase).
			stripped = append(stripped, k)
			purgeMemory = append(purgeMemory, k)
		case aliasShadowed[k]:
			stripped = append(stripped, k)
			if !s.environSnapshotHas(k) {
				// A snapshot alias is the live panel source,
				// not the disk copy; only the disk entry goes.
				purgeMemory = append(purgeMemory, k)
			}
		case !validSettingsKey(k) || !validSettingsValue(v):
			purgeMemory = append(purgeMemory, k)
		case neverPersistSettingsKey(k):
			if k == "ADMIN_PASSWORD" && !s.environSourcedKey(k) {
				purgeMemory = append(purgeMemory, k)
			}
			for _, lk := range legacyReachKeys {
				if k == lk {
					purgeMemory = append(purgeMemory, k)
				}
			}
		case v == "" && tombstoneSettingsKey(k):
			// Explicit cleared-in-console tombstone. This must
			// survive even without the family ownership marker:
			// a TUNNEL_MODE="" saved on the variant that has a
			// mode field but no relay ownership was stripped on
			// the next save and the panel "off" resurrected.
			kept[k] = v
		case v == "":
			// A dead empty line: the loader ignores it.
		case (k == "RELAY_CONSOLE" || k == "ACCESS_TOKEN_ROTATED" || k == "NOTIFY_CONSOLE") && v != "1":
			// A dead marker value: ownership is "1" or nothing.
		case v != "" && ((relayNewly && relayConsoleKey(k)) ||
			(notifyNewly && notifyConsoleKey(k)) ||
			(rotationNewly && rotationKey(k))) &&
			(s.envSourceLayer(k) == "env" || s.sourceCopyValue(k, v)):
			stripped = append(stripped, k)
			// The in-memory copy is the stock settings value,
			// not the panel snapshot: once the marker lands it
			// would read as console-owned, so purge it from
			// memory in the same commit.
			s.mu.RLock()
			memVal := s.envOverrides[k]
			s.mu.RUnlock()
			if memVal != "" && memVal != s.getEnv(k, "") {
				purgeMemory = append(purgeMemory, k)
			}
		case (k == "ACCESS_TOKEN_PREV_UNTIL" ||
			k == "ACCESS_TOKEN_PREV2_UNTIL") &&
			graceUntilOverWindow(v, time.Now()):
			// Anchor the over-window deadline as a tombstone
			// (see graceUntil): left in place, the sliding
			// 30-day window revives it years later.
			noteRejectedGraceUntil(v)
			kept[k] = ""
			purgeMemory = append(purgeMemory, k)
		case strings.HasPrefix(k, "NOTIFY_LAST_") ||
			strings.HasPrefix(k, "NOTIFY_PART_"):
			// Core-written sealed records (restart debounce,
			// part resume): a panel variable carrying the
			// same name must not strip the sealed copy on an
			// unrelated save (the SIG half went, the AT half
			// stayed). A stock copy (exact panel/profile
			// value sealed by an old build) does strip: kept,
			// it turned genuine once the panel variable was
			// deleted and suppressed a real card.
			if s.sourceCopyValue(k, v) {
				stripped = append(stripped, k)
				purgeMemory = append(purgeMemory, k)
			} else {
				kept[k] = v
			}
		case k == "PUBLIC_HOST" && isTempRelayHost(v):
			// The connector's runtime hostname is not operator
			// configuration and must not be sealed as if it were.
		case relayOwned && relayConsoleKey(k) && s.sourceCopyValue(k, v):
			// Owned family, stock value: the marker may be
			// genuine while this entry is a sealed profile/
			// panel copy. Keeping it pinned the stock value
			// under console ownership. Disk copy only; the
			// live stock value is untouched (same declared
			// indistinguishable-value trade as the default
			// branch below).
			stripped = append(stripped, k)
		case rotationOwned && rotationKey(k) && s.sourceCopyValue(k, v):
			stripped = append(stripped, k)
		case notifyOwned && notifyConsoleKey(k) && s.sourceCopyValue(k, v):
			stripped = append(stripped, k)
		case relayOwned && relayConsoleKey(k):
			kept[k] = v
		case rotationOwned && rotationKey(k):
			kept[k] = v
		case notifyOwned && notifyConsoleKey(k):
			kept[k] = v
		case k == "ADMIN_PASSWORD_HASH" || k == "RELAY_CONSOLE" ||
			k == "ACCESS_TOKEN_ROTATED" || k == "NOTIFY_CONSOLE" ||
			k == "ACCESS_TOKEN_BURNED" || k == "ACCESS_TOKEN_PANEL_FP" ||
			k == honeypotPendingKey:
			// Internal keys are settings by design, but a stock
			// copy (profile/environ provenance, exact value) is
			// not a console decision: keeping it sealed the
			// stock hash/marker/burned set under console
			// ownership forever. A genuine console value equal
			// to the stock value is indistinguishable and goes
			// with it (same declared trade as environ copies).
			// Burned set / panel record accompanying a real
			// rotated set on disk are runtime state, not
			// stock, even when the profile happens to carry
			// exact copies (template copied from settings):
			// stripping them resurrects burned tokens. A
			// bare stock copy with no rotated set beside it
			// still strips (fix6 provenance).
			rotationState := ((k == "ACCESS_TOKEN_BURNED" ||
				k == "ACCESS_TOKEN_PANEL_FP") &&
				layer["ACCESS_TOKEN_ROTATED"] == "1" &&
				(layer["ACCESS_TOKEN"] != "" ||
					layer["HONEYPOT_TOKEN"] != "")) ||
				// A queued alert on disk is core-written state;
				// an exact profile copy (template copied from
				// settings) must not strip it before it sends.
				k == honeypotPendingKey
			if s.sourceCopyValue(k, v) && !rotationState {
				stripped = append(stripped, k)
				purgeMemory = append(purgeMemory, k)
			} else {
				kept[k] = v
			}
		case s.environSourcedKey(k):
			// Environ copy sealed in by an older build: strip it
			// so the panel variable stays the single source. The
			// live snapshot in memory is untouched. Declared,
			// not silent: a genuine console value under a name
			// the panel also carries is indistinguishable from
			// the copy and is stripped with it (the panel value
			// wins live either way); persist logs the names.
			stripped = append(stripped, k)
		case s.sourceCopyValue(k, v) || s.buildDefaultCopyValue(k, v):
			// Profile-layer or compiled-default copy sealed in
			// by an older whole-table persist: keeping it pins
			// the distribution default into settings and later
			// default rotation never takes effect. Same
			// indistinguishable-value trade as above; the live
			// value is untouched, only the disk copy goes.
			stripped = append(stripped, k)
		default:
			kept[k] = v
		}
	}
	if escape {
		// Retire the rotated set completely: empty tombstones
		// press the panel's old decoy/grace values, which
		// otherwise resurrect the moment the rotated entries
		// are purged (the panel variable is still there).
		// ACCESS_TOKEN itself gets no tombstone -- the fresh
		// panel token is the live credential now. A key this
		// save explicitly sets wins over its tombstone.
		for _, k := range []string{"ACCESS_TOKEN_PREV",
			"ACCESS_TOKEN_PREV_UNTIL", "ACCESS_TOKEN_PREV2",
			"ACCESS_TOKEN_PREV2_UNTIL", "HONEYPOT_TOKEN"} {
			if _, inUpdates := updates[k]; !inUpdates {
				kept[k] = ""
			}
		}
	}
	return kept, purgeMemory, relayOwned, rotationOwned, notifyOwned, escape, stripped
}

// healSettingsLayer restores the bounded set of settings-owned
// entries from memory when the disk layer lost them (main and
// backup both damaged/deleted mid-run, or a honeypot rotation
// whose sealed write failed): the password hash, the ownership
// markers, and the values those markers own. Nothing else is
// healed from the merged view -- environ and profile values are
// indistinguishable there, and copying them back is the bug.
func (s *runtimeState) healSettingsLayer(kept, updates map[string]string, relayOwned, rotationOwned, notifyOwned bool, skip ...map[string]bool) {
	// Codec keys ride along: a lost settings file plus an
	// unrelated save used to rewrite settings without them and
	// the classic offline form could no longer start. The
	// sourceCopy guard below still refuses stock copies.
	// BURNED/PANEL_FP heal unconditionally: gating them on
	// rotationOwned lost the burned set exactly in the escape
	// window (disk lost + panel rotated + unrelated save), after
	// which a burned token could be set back. The notification
	// debounce record and the hard switches (OFFLINE/TUNNEL_MODE)
	// ride along for the same disk-loss reason; the sourceCopy
	// guard below still refuses stock copies of every one.
	keys := []string{"ADMIN_PASSWORD_HASH", "CODEC_KEY", "MODULE_KEY",
		"ACCESS_TOKEN_BURNED", "ACCESS_TOKEN_PANEL_FP",
		"NOTIFY_LAST_SIG", "NOTIFY_LAST_AT", "NOTIFY_LAST_TEMP",
		"NOTIFY_PART_SIG", "NOTIFY_PART_DONE",
		"OFFLINE_MODE", "DISABLE_ARGO", "TUNNEL_MODE",
		"API_PATH", "ADMIN_PATH",
		honeypotPendingKey}
	if relayOwned {
		keys = append(keys, "RELAY_CONSOLE")
	}
	if rotationOwned {
		keys = append(keys, "ACCESS_TOKEN_ROTATED")
	}
	if notifyOwned {
		keys = append(keys, "NOTIFY_CONSOLE")
	}
	if relayOwned {
		keys = append(keys, "TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST", "TUNNEL_MODE")
	}
	if rotationOwned {
		keys = append(keys, "ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV_UNTIL",
			"ACCESS_TOKEN_PREV2", "ACCESS_TOKEN_PREV2_UNTIL", "HONEYPOT_TOKEN",
			"ACCESS_TOKEN_BURNED", "ACCESS_TOKEN_PANEL_FP")
	}
	if notifyOwned {
		keys = append(keys, "NOTIFY_ON", "NOTIFY_TOKEN", "NOTIFY_CHAT",
			"NOTIFY_API", "NOTIFY_NAME")
	}
	s.mu.RLock()
	mem := make(map[string]string, len(keys))
	for _, k := range keys {
		if v, ok := s.envOverrides[k]; ok {
			mem[k] = v
			continue
		}
		// Alias-spelled stock settings (handwritten ARGO_AUTH /
		// TG_BOT_TOKEN / SUB_TOKEN family): heal normalised to
		// the canonical name instead of losing the value with
		// the disk layer. The sourceCopy guard below judges
		// every spelling, so a panel copy still cannot heal.
		// OFFLINE_MODE is excepted: DISABLE_ARGO heals under
		// its own name above.
		if k == "OFFLINE_MODE" {
			continue
		}
		for _, alias := range envAliases[k] {
			if v, ok := s.envOverrides[alias]; ok && v != "" {
				mem[k] = v
				break
			}
		}
	}
	s.mu.RUnlock()
	for k, v := range mem {
		if len(skip) > 0 && skip[0][k] {
			// Stripped by this persist (stock copy / adoption
			// guard): healing it back from the merged view
			// would undo the strip in the same write.
			continue
		}
		if _, ok := kept[k]; ok {
			continue
		}
		if _, ok := updates[k]; ok {
			continue
		}
		if k == honeypotPendingKey {
			// Only the live queue heals. A value that merely
			// sits in the merged view (plaintext upload the
			// reseal filtered out, profile plant) must not
			// be written back as a forged queued alert.
			pendingHoneypotMu.Lock()
			live := pendingHoneypot != nil &&
				encodePendingHoneypot(pendingHoneypot) == v
			pendingHoneypotMu.Unlock()
			if !live {
				continue
			}
		}
		if (k == "ACCESS_TOKEN_PREV_UNTIL" ||
			k == "ACCESS_TOKEN_PREV2_UNTIL") &&
			graceUntilOverWindow(v, time.Now()) {
			noteRejectedGraceUntil(v)
			kept[k] = ""
			continue
		}
		if !validSettingsValue(v) {
			continue
		}
		if (k == "RELAY_CONSOLE" || k == "ACCESS_TOKEN_ROTATED" || k == "NOTIFY_CONSOLE") && v != "1" {
			continue
		}
		// Never heal a stock copy: a value identical to the boot
		// environ snapshot, the launcher profile layer or the
		// live environ (any spelling) is panel/profile stock
		// the merged view happens to hold, not a console value
		// the disk lost. This is the filter's ownership guard
		// applied to the heal path, which used to bypass it
		// whenever the environ had been scrubbed after the
		// snapshot (late-setenv / classic file-header shape).
		if s.sourceCopyValue(k, v) {
			// Same rotation-state exemption as filter: the
			// burned set / panel record beside a live rotated
			// set in memory are state, not stock.
			rotationState := k == "ACCESS_TOKEN_BURNED" ||
				k == "ACCESS_TOKEN_PANEL_FP"
			if rotationState {
				s.mu.RLock()
				rotationState = s.envOverrides["ACCESS_TOKEN_ROTATED"] == "1" &&
					(s.envOverrides["ACCESS_TOKEN"] != "" ||
						s.envOverrides["HONEYPOT_TOKEN"] != "")
				s.mu.RUnlock()
			}
			if !rotationState {
				continue
			}
		}
		// A secret identical to a compiled/launcher default is
		// likewise stock: sealing it would pin the default
		// into settings and override later default rotation.
		switch k {
		case "TUNNEL_SECRET", "PUBLIC_HOST", "NOTIFY_TOKEN",
			"NOTIFY_CHAT", "NOTIFY_API", "ACCESS_TOKEN",
			"ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV2",
			"HONEYPOT_TOKEN", "ADMIN_PASSWORD_HASH",
			"API_PATH", "ADMIN_PATH":
			stock := false
			for _, name := range settingsKeyNames(k) {
				if dv, ok := buildDefaultValue(name); ok &&
					strings.TrimSpace(dv) == v {
					stock = true
				}
			}
			if stock {
				continue
			}
		}
		if k == "PUBLIC_HOST" && isTempRelayHost(v) {
			continue
		}
		if v == "" && !tombstoneSettingsKey(k) {
			continue
		}
		kept[k] = v
	}
}

// persistAdminSettings merges updates into the sealed settings
// file atomically. Empty value deletes the key (relay token/host/
// mode keep an explicit empty tombstone). Only the settings layer
// already on disk, the bounded healed entries and this call's
// updates are written -- never the merged envOverrides view, whose
// environ snapshot must not reach disk. Memory commits only after
// the file write succeeds: a failed write must not leave hot
// fields live in memory yet gone after restart while the panel
// reports failure. The commit merges into the live map instead of
// replacing it, so a concurrent update landing during the file
// write is not clobbered by a stale snapshot.
func (s *runtimeState) persistAdminSettings(updates map[string]string) error {
	return s.persistAdminSettingsMode(updates, false)
}

// commitOnFailure is the honeypot-rotation exception: burned
// credentials must stay burned in this process even if the sealed
// write fails.
func (s *runtimeState) persistAdminSettingsMode(updates map[string]string, commitOnFailure bool) error {
	// Anchor over-window grace deadlines on the way in, whoever
	// wrote them; an in-window write is an explicit re-set and
	// clears any earlier rejection of that exact value.
	for _, k := range []string{"ACCESS_TOKEN_PREV_UNTIL",
		"ACCESS_TOKEN_PREV2_UNTIL"} {
		if v, ok := updates[k]; ok && v != "" {
			if graceUntilOverWindow(v, time.Now()) {
				noteRejectedGraceUntil(v)
				updates[k] = ""
			} else {
				clearRejectedGraceUntil(v)
			}
		}
	}
	for k, v := range updates {
		if !validSettingsKey(k) || neverPersistSettingsKey(k) {
			return fmt.Errorf("设置项 %q 不允许写入设置文件，未保存", k)
		}
		if !validSettingsValue(v) {
			return fmt.Errorf("设置项 %s 的值含换行/控制字符或首尾引号空格，未保存", k)
		}
	}
	adminPersistMu.Lock()
	defer adminPersistMu.Unlock()
	s.mu.RLock()
	baseDir := s.baseDir
	s.mu.RUnlock()
	if baseDir == "" {
		baseDir = s.resolveBaseDir()
	}
	path := filepath.Join(baseDir, "driftline-settings.dat")
	layer := readSettingsLayer(path)
	kept, purgeMemory, relayOwned, rotationOwned, notifyOwned, escape, stripped :=
		s.filterSettingsLayer(layer, updates)
	strippedSet := make(map[string]bool, len(stripped))
	for _, k := range stripped {
		strippedSet[k] = true
	}
	// Ownership taken by THIS persist: untouched family entries
	// whose live source is the panel/profile must not heal back
	// from memory either -- the filter stripped the disk copy,
	// and memory holds the same stock value when the disk layer
	// never carried it (snapshot/profile/classic-header shape).
	{
		newly := map[string]bool{}
		if updates["RELAY_CONSOLE"] == "1" && layer["RELAY_CONSOLE"] != "1" &&
			!s.relayConsoleOwned() {
			for _, k := range []string{"TUNNEL_ENABLE", "TUNNEL_SECRET",
				"PUBLIC_HOST", "TUNNEL_MODE"} {
				newly[k] = true
			}
		}
		if updates["NOTIFY_CONSOLE"] == "1" && layer["NOTIFY_CONSOLE"] != "1" &&
			!s.notifyConsoleOwned() {
			for _, k := range []string{"NOTIFY_ON", "NOTIFY_TOKEN",
				"NOTIFY_CHAT", "NOTIFY_API", "NOTIFY_NAME"} {
				newly[k] = true
			}
		}
		if !escape && updates["ACCESS_TOKEN_ROTATED"] == "1" &&
			layer["ACCESS_TOKEN_ROTATED"] != "1" && !s.rotationOwned() {
			for _, k := range []string{"ACCESS_TOKEN", "ACCESS_TOKEN_PREV",
				"ACCESS_TOKEN_PREV_UNTIL", "ACCESS_TOKEN_PREV2",
				"ACCESS_TOKEN_PREV2_UNTIL", "HONEYPOT_TOKEN"} {
				newly[k] = true
			}
		}
		if len(newly) > 0 {
			s.mu.RLock()
			mem := make(map[string]string, len(newly))
			for k := range newly {
				mem[k] = strings.TrimSpace(s.envOverrides[k])
			}
			s.mu.RUnlock()
			for k := range newly {
				if _, touched := updates[k]; touched {
					continue
				}
				if s.envSourceLayer(k) == "env" ||
					s.sourceCopyValue(k, mem[k]) {
					strippedSet[k] = true
				}
			}
		}
	}
	s.healSettingsLayer(kept, updates, relayOwned, rotationOwned, notifyOwned, strippedSet)
	for k, v := range updates {
		if v == "" && !tombstoneSettingsKey(k) {
			delete(kept, k)
		} else {
			// Tombstone keys keep an explicit empty value:
			// clearing them in the console must keep winning
			// over a panel variable after a restart, not
			// resurrect it.
			kept[k] = v
		}
	}
	if len(stripped) > 0 {
		sort.Strings(stripped)
		operatorWarnf("settings cleanup: removed panel-environment copies of %s from the settings file (the panel variables remain the live source; console values under those names cannot be told apart from copies)",
			strings.Join(stripped, ", "))
	}
	// An empty settings layer still seals as a non-empty file:
	// boot/classic readers take the first non-empty candidate,
	// so a sealed empty table fell back to stale legacy files
	// and replayed decisions the operator had cleared. The
	// version marker is that non-empty proof; it leaves as soon
	// as real keys return.
	if len(kept) == 0 {
		kept["SETTINGS_VERSION"] = "1"
	} else {
		delete(kept, "SETTINGS_VERSION")
	}
	escapePanel := ""
	if escape {
		escapePanel = s.panelAccessToken()
	}
	commit := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.envOverrides == nil {
			s.envOverrides = make(map[string]string)
		}
		if _, ok := kept["SETTINGS_VERSION"]; ok {
			s.envOverrides["SETTINGS_VERSION"] = "1"
		} else {
			delete(s.envOverrides, "SETTINGS_VERSION")
		}
		for _, k := range legacyReachKeys {
			delete(s.envOverrides, k)
		}
		for _, k := range purgeMemory {
			if _, inUpdates := updates[k]; inUpdates {
				continue
			}
			if escape && k == "ACCESS_TOKEN" && escapePanel != "" {
				// The fresh panel token is the live credential.
				// Deleting the entry opened the subscription in
				// the snapshot-only shape: lookupEnv's snapshot
				// branch reads this merged copy, the live
				// environ was scrubbed, and ACCESS_TOKEN
				// resolved empty (= no token required). The
				// panel value is memory-only, never sealed.
				s.envOverrides[k] = escapePanel
			} else if k == "ACCESS_TOKEN_PREV_UNTIL" ||
				k == "ACCESS_TOKEN_PREV2_UNTIL" {
				// Anchored deadline: tombstone in memory too,
				// or the panel/profile far value walks back
				// into the merged view on the next read.
				s.envOverrides[k] = ""
			} else if escape && tombstoneSettingsKey(k) && k != "ACCESS_TOKEN" {
				// Escape tombstone in memory too: deleting the
				// entry would let the panel decoy/grace value
				// straight back into the merged view.
				s.envOverrides[k] = ""
			} else {
				delete(s.envOverrides, k)
			}
		}
		if escape {
			for _, k := range []string{"ACCESS_TOKEN_PREV",
				"ACCESS_TOKEN_PREV_UNTIL", "ACCESS_TOKEN_PREV2",
				"ACCESS_TOKEN_PREV2_UNTIL", "HONEYPOT_TOKEN"} {
				if _, inUpdates := updates[k]; !inUpdates {
					s.envOverrides[k] = ""
				}
			}
		}
		for k, v := range updates {
			if v == "" && !tombstoneSettingsKey(k) {
				delete(s.envOverrides, k)
			} else {
				s.envOverrides[k] = v
			}
		}
	}
	keys := make([]string, 0, len(kept))
	for k := range kept {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + kept[k] + "\n")
	}
	sealed, err := sealEnv([]byte(b.String()))
	if err != nil {
		if commitOnFailure {
			commit()
		}
		return err
	}
	// Same atomic write as every other state path: unique temp
	// name (no fixed .tmp for concurrent saves to stomp), 0600
	// before any bytes land, fsync before rename.
	if err := atomicWrite0600(path, sealed); err != nil {
		if commitOnFailure {
			commit()
		}
		return err
	}
	commit()
	// Same-generation backup, as with the server store: a later
	// torn or bit-flipped settings file restores from this copy.
	// The backup is a copy of the just-written filtered file, so
	// stripped environ copies leave both generations at once.
	backupStateFile(path)
	return nil
}

// writeRelayWant signals the launcher watcher: on/off/restart plus a
// generation so a same-state save (new credential) still re-triggers.
var relayWantMu sync.Mutex
var relayWantGen uint64

func (s *runtimeState) writeRelayWant(action string) error {
	relayWantMu.Lock()
	defer relayWantMu.Unlock()
	// Gate inside relayWantMu (hunt9 team19 P2-1 window
	// 1): checking before the lock let a writer that passed
	// the gate queue behind another writer while rt1
	// latched, then land its on behind the stopped
	// runtime. latchReachStopped drains relayWantMu after
	// setting the latch, so every writer either renames
	// before the latch returns or meets this gate after it.
	if action != "off" && s.reachStopped() {
		return fmt.Errorf("relay stopped") // last gate
	}
	dir := s.runtimeDir
	if dir == "" {
		base := s.baseDir
		if base == "" {
			base = s.resolveBaseDir()
		}
		dir = filepath.Join(base, s.getEnv("FILE_PATH", ".local/state"))
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		operatorWarnf("relay signal %q not written: %v", action, err)
		return err
	}
	relayWantGen++
	gen := strconv.FormatInt(time.Now().UnixNano(), 36) + "-" +
		strconv.FormatUint(relayWantGen, 36)
	tmp := filepath.Join(dir, relayWantName+".tmp-"+gen)
	if err := os.WriteFile(tmp, []byte(action+" "+gen+"\n"), 0600); err != nil {
		operatorWarnf("relay signal %q not written: %v", action, err)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, relayWantName)); err != nil {
		_ = os.Remove(tmp)
		operatorWarnf("relay signal %q not written: %v", action, err)
		return err
	}
	return nil
}

// applyRelayToggle flips the core side of the relay and signals the
// launcher. The connector itself is launcher-owned.
var relayToggleMu sync.Mutex

func (s *runtimeState) applyRelayToggle(on bool, restart bool) {
	relayToggleMu.Lock()
	defer relayToggleMu.Unlock()
	// Decision+write atomic against watchdog/applyForm
	// relay.want writers (see relayDecisionMu).
	relayDecisionMu.Lock()
	defer relayDecisionMu.Unlock()
	if on && s.reachStopped() {
		on = false // rt1: toggle-on must not resurrect connector
		restart = false
	}
	if on && (s.tunnelIntent().offline || reachTunnelModeOff(s)) {
		// Hard explicit off (OFFLINE/DISABLE_ARGO, TUNNEL_MODE=off
		// where that spelling exists) refuses toggle-on and
		// actively writes relay.want off -- double insurance
		// against an old classic launcher.
		on = false
		restart = false
	}
	// Response-first window (tunnel-origin console save):
	// record the signal instead of writing relay.want, so
	// stopping/restarting the connector cannot cut the
	// save response travelling through that connector.
	// The deferred executor revalidates and signals after
	// the response flushes. An on/restart still clears
	// disableArgo now (form/subscription state), but
	// tunnelUp is left for the connector's own report.
	action := "on"
	switch {
	case !on:
		action = "off"
	case restart:
		action = "restart"
	}
	if s.recordDeferredConnectorDrive(action) {
		if on {
			s.mu.Lock()
			s.disableArgo = false
			s.linkGen++
			s.mu.Unlock()
		}
		return
	}
	s.mu.Lock()
	s.disableArgo = !on
	s.linkGen++
	if !on {
		s.tunnelUp = false
		s.tunnelErr = "off"
	}
	s.mu.Unlock()
	switch {
	case !on:
		s.writeRelayWant("off")
	case restart:
		s.writeRelayWant("restart")
	default:
		s.writeRelayWant("on")
	}
	go s.refreshSubscription()
}

// --- HTTP handling ----------------------------------------------------------

// adminCookieValues lists every driftline_admin value presented,
// in order. Duplicate Cookie headers (some proxies restate them)
// arrive merged with ", " by the head parser, so a ";" part can
// carry "a=1, driftline_admin=xyz"; split on both separators.
// The session id is hex, so a comma can never be part of its
// value.
func adminCookieValues(req *requestHead) []string {
	var out []string
	raw := req.headers["cookie"]
	for raw != "" {
		part, rest, more := strings.Cut(raw, ";")
		for {
			p, r, m := strings.Cut(part, ",")
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok && k == adminSessionCookie {
				out = append(out, strings.TrimSpace(v))
			}
			if !m {
				break
			}
			part = r
		}
		if !more {
			break
		}
		raw = rest
	}
	return out
}

func adminCookieValue(req *requestHead) string {
	// A planted invalid duplicate (subdomain-written parent
	// cookie) must not shadow the real session behind it:
	// return the first presented value that names a live
	// session, else the first presented value.
	values := adminCookieValues(req)
	adminState.mu.Lock()
	defer adminState.mu.Unlock()
	for _, id := range values {
		if sess := adminState.sessions[id]; sess != nil &&
			sess.epoch == adminState.epoch &&
			!time.Now().After(sess.expires) {
			return id
		}
	}
	if len(values) > 0 {
		return values[0]
	}
	return ""
}

func adminSetCookie(id string) headerPair {
	return headerPair{"Set-Cookie", adminSessionCookie + "=" + id +
		"; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000"}
}

// adminPage is the shared shell for every page outside the
// secret console's main screen: the ordinary game backend, both
// doors' login forms, error pages and save/logout receipts. It
// uses the same dark card style as the secret console (page
// #0d1117, card #161b22, border #30363d, accent #1f6feb) so
// moving between doors never changes visual language. The shell
// itself carries no operator vocabulary: the ordinary door and
// the login forms must read as a plain game backend.
func adminPage(title, body string) []byte {
	return []byte("<!doctype html><html lang=\"zh\"><head><meta charset=\"utf-8\">" +
		"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">" +
		"<meta name=\"color-scheme\" content=\"dark\">" +
		"<title>" + html.EscapeString(title) + " · Driftline</title>" +
		"<style>body{background:#0d1117;color:#e6edf3;" +
		"font-family:system-ui,-apple-system,\"Segoe UI\",Roboto,\"PingFang SC\",\"Microsoft YaHei\",sans-serif;" +
		"margin:0;padding:0 0 calc(96px + max(env(safe-area-inset-bottom,0px),0px))}" +
		".wrap{max-width:640px;margin:20px auto;padding:0 14px 20px}" +
		"h1{font-size:20px;margin:0 0 12px;line-height:1.5}" +
		".badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;" +
		"background:#30363d;color:#e6edf3;vertical-align:2px;white-space:nowrap}" +
		".badge.on{background:#1f6feb;color:#fff}" +
		".card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:14px;margin:12px 0}" +
		"label{display:block;font-size:13px;color:#8b949e;margin:10px 0 4px;line-height:1.6}" +
		"label:first-child{margin-top:0}" +
		"input,select,textarea{width:100%;box-sizing:border-box;background:#0d1117;color:#e6edf3;" +
		"border:1px solid #30363d;border-radius:6px;padding:8px;font-size:14px;font-family:inherit;outline:none}" +
		"input:focus,select:focus,textarea:focus{border-color:#1f6feb}" +
		"input:disabled,select:disabled,textarea:disabled{opacity:.55}" +
		"button{background:#1f6feb;color:#fff;border:0;border-radius:6px;padding:9px 16px;" +
		"font-size:14px;cursor:pointer;margin:14px 8px 8px 0;font-family:inherit}" +
		"button:hover{filter:brightness(1.12)}" +
		"button.ghost{background:#30363d}" +
		"a{color:#58a6ff}" +
		".note{color:#8b949e;font-size:12px;line-height:1.6}" +
		".err{color:#ff9c9c;font-size:14px;line-height:1.6}" +
		".ok{color:#9fe8b1;font-size:14px;line-height:1.6}" +
		// Floating save: the settings list is long, so the save
		// button stays pinned to the viewport corner instead of
		// forcing a scroll to the very bottom. Body bottom
		// padding above keeps the last fields clear of it.
		".savebar{position:fixed;right:16px;bottom:calc(16px + max(env(safe-area-inset-bottom,0px),0px));" +
		"z-index:10;margin:0;padding:12px 28px;border:1px solid #30363d;border-radius:999px;" +
		"background:#1f6feb;color:#fff;font-size:16px;box-shadow:0 4px 16px rgba(0,0,0,.45);cursor:pointer}" +
		"@media (prefers-reduced-motion:reduce){*,*::before,*::after{transition-duration:.01ms !important}}" +
		"</style></head>" +
		"<body><div class=\"wrap\"><h1>" + html.EscapeString(title) +
		" <span class=\"badge\">Driftline</span></h1>" +
		"<div class=\"card\">" + body + "</div></div></body></html>")
}

// adminWrite is every console answer's exit. The socket write
// deadline is set before routing (30s), but a whole-form save
// applies synchronously first -- persist, connector signal,
// engine rebuild -- and a slow rebuild outlived that deadline,
// so the saved receipt died on flush and the tunnel front
// answered its own 502: the operator saw failure for a save
// that had landed. Extend the deadline at write time (the
// media stream rule), and on a real write failure say so:
// return close (keep-alive on a truncated frame desyncs the
// next response) and record it where the operator looks,
// instead of discarding the error and reporting keep.
func (s *runtimeState) adminWrite(bw *bufio.Writer, req *requestHead, status int, body []byte, extras []headerPair, keep bool) bool {
	if req != nil && req.extendWrite != nil {
		req.extendWrite()
	}
	extras = append(extras, headerPair{"Cache-Control", "no-store"})
	if err := writeResponse(bw, req, status, htmlContent, body, extras, keep); err != nil {
		operatorWarnf("console response write failed (%v); connection closed, refresh to confirm the save result", err)
		return false
	}
	return keep
}

// secretDoorNotFound is the game's ordinary 404 page with one
// quiet difference: the heading links to the operator login form,
// styled to inherit the heading look so nothing on the page reads
// as a door. Everything else -- title, style block, back link --
// matches appErrorPage(404, ...) exactly.
func secretDoorNotFound(base string) []byte {
	return []byte("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
		"<title>Not found</title>" + driftlinePageStyle + "</head><body><h1>" +
		"<a href=\"" + html.EscapeString(base) + "/login\" " +
		"style=\"color:inherit;text-decoration:none\">404 — page not found</a></h1>" +
		"<p><a href=\"/\">Back to Driftline</a></p></body></html>")
}

func (s *runtimeState) respondAdmin(bw *bufio.Writer, req *requestHead, body coverBody, keep bool) bool {
	scope := s.adminScope(req.path)
	base := "/admin"
	if scope == "secret" {
		base = s.adminSecretPath()
	}
	rest := strings.TrimPrefix(req.path, base)
	ipKey := s.adminLockKey(req, scope)
	cookieIDs := adminCookieValues(req)
	var sess *adminSession
	sessID := ""
	for _, id := range cookieIDs {
		if sess = adminState.session(id, scope); sess != nil {
			sessID = id
			break
		}
	}
	if body.tooLarge && req.method == "POST" {
		// Oversized body: the stored bytes are a truncated
		// prefix (chunked) or nothing (content-length).
		// Parsing either would silently save a partial form
		// and report success; refuse the whole request.
		return s.adminWrite(bw, req, 413, adminPage("请求过大",
			"<p class=\"err\">表单过大，未保存任何设置。</p>"), nil, keep)
	}

	switch {
	case rest == "/login" && req.method == "POST":
		form, perr := url.ParseQuery(string(body.data))
		if perr != nil {
			return s.adminWrite(bw, req, 400, adminPage("登录",
				"<p class=\"err\">表单格式不正确，未登录。</p>"), nil, keep)
		}
		loginOK, loginEpoch := adminState.beginLoginEpoch(ipKey, scope)
		if !loginOK {
			return s.adminWrite(bw, req, 429, adminPage("登录",
				"<p class=\"err\">尝试次数过多，请稍后再试。</p>"), nil, keep)
		}
		ok := s.checkAdminPassword(form.Get("password"))
		if !ok {
			// Record before releasing the slot, so a parallel
			// attempt cannot slip between the two and exceed
			// the failure budget.
			n := adminState.recordFailure(ipKey, scope)
			adminState.endLogin(ipKey)
			adminFailDelay(n)
			return s.adminWrite(bw, req, 401, adminPage("登录",
				"<p class=\"err\">口令不正确。</p>"+adminLoginForm(base)), nil, keep)
		}
		// Reserve success budget (epoch-checked) before minting:
		// a budget refusal must not mint first and evict the
		// oldest live session from a full table on its way to
		// 429, and an epoch refusal must not consume budget.
		budgetOK, epochOK := adminState.reserveSuccessEpoch(ipKey, &loginEpoch)
		if !epochOK {
			adminState.endLogin(ipKey)
			return s.adminWrite(bw, req, 500, adminPage("登录",
				"<p class=\"err\">会话创建失败，请重试。</p>"), nil, keep)
		}
		if !budgetOK {
			adminState.endLogin(ipKey)
			return s.adminWrite(bw, req, 429, adminPage("登录",
				"<p class=\"err\">登录过于频繁，请稍后再试。</p>"), nil, keep)
		}
		id, _ := adminState.newSessionEpoch(scope, loginEpoch)
		if id == "" {
			adminState.refundSuccess(ipKey)
			adminState.endLogin(ipKey)
			return s.adminWrite(bw, req, 500, adminPage("登录",
				"<p class=\"err\">会话创建失败，请重试。</p>"), nil, keep)
		}
		adminState.endLogin(ipKey)
		adminState.clearFailuresIfIdle(ipKey)
		// Re-login invalidates the presented old session(s):
		// a stolen cookie must not outlive the operator
		// signing in again. Other devices' cookies are not
		// presented here and are untouched.
		adminState.mu.Lock()
		for _, oldID := range cookieIDs {
			if oldID == id {
				continue
			}
			// Only this door's sessions die (the secret door
			// takes both): an ordinary re-login used to kill
			// the presented secret-door session too.
			if old := adminState.sessions[oldID]; old == nil ||
				old.scope == scope || scope == "secret" {
				delete(adminState.sessions, oldID)
			}
		}
		adminState.mu.Unlock()
		return s.adminWrite(bw, req, 303, adminPage("已登录", "<p class=\"ok\">正在进入后台…</p>"),
			[]headerPair{adminSetCookie(id), {"Location", base}}, keep)
	case rest == "/logout" && req.method == "POST":
		// Only a session valid for THIS door, with CSRF, is
		// deleted. A scope-mismatched session (ordinary-door
		// cookie at the secret door) used to be deleted with
		// no CSRF at all because sess read nil.
		if sess != nil {
			form, perr := url.ParseQuery(string(body.data))
			if perr != nil || !s.adminCSRFOK(sess, form) {
				return s.adminWrite(bw, req, 403, adminPage("已拒绝",
					"<p class=\"err\">表单已过期，请刷新重试。</p>"), nil, keep)
			}
			adminState.mu.Lock()
			delete(adminState.sessions, sessID)
			adminState.mu.Unlock()
		}
		return s.adminWrite(bw, req, 303, adminPage("已退出", "<p class=\"ok\">已退出登录。</p>"),
			[]headerPair{{"Set-Cookie", adminSessionCookie + "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"},
				{"Location", base}}, keep)
	}

	if sess == nil {
		if scope == "secret" && rest != "/login" {
			// Hidden in plain sight: the operator door itself
			// answers exactly like a missing game page. The 404
			// heading is the only way in -- it links to the
			// login form below. No no-store header here, so the
			// answer matches writeError's 404 byte for byte in
			// shape (status, headers, page furniture).
			if req.extendWrite != nil {
				req.extendWrite()
			}
			// No failure record here: this is the
			// unauthenticated probe surface, and logging
			// write failures would let probes fill the
			// operator log. Close on error like adminWrite.
			if err := writeResponse(bw, req, 404, htmlContent,
				secretDoorNotFound(base), nil, keep); err != nil {
				return false
			}
			return keep
		}
		if req.method != "GET" && req.method != "HEAD" {
			return s.adminWrite(bw, req, 405, adminPage("登录", adminLoginForm(base)), nil, keep)
		}
		return s.adminWrite(bw, req, 200, adminPage("Driftline Admin",
			"<p class=\"note\">Administrator sign-in · 管理员登录。</p>"+adminLoginForm(base)), nil, keep)
	}

	switch {
	case rest == "/password" && req.method == "POST" && scope == "secret":
		// Password change is operator-door only: the ordinary
		// /admin door shares the default password, so letting it
		// change the password hands full takeover (both doors)
		// to anyone who knows the default.
		form, perr := url.ParseQuery(string(body.data))
		if perr != nil || !s.adminCSRFOK(sess, form) {
			return s.adminWrite(bw, req, 403, adminPage("已拒绝", "<p class=\"err\">表单已过期，请刷新重试。</p>"), nil, keep)
		}
		// Current-password guessing here is the same guessing as
		// login (a stolen/default session must not get an
		// unlimited oracle): same merged lockout bucket.
		if !adminState.beginLogin(ipKey, scope) {
			return s.adminWrite(bw, req, 429, adminPage("修改管理员口令",
				"<p class=\"err\">尝试次数过多，请稍后再试。</p>"), nil, keep)
		}
		if !s.checkAdminPassword(form.Get("current_password")) {
			n := adminState.recordFailure(ipKey, scope)
			adminState.endLogin(ipKey)
			adminFailDelay(n)
			return s.adminWrite(bw, req, 403, adminPage("修改管理员口令",
				"<p class=\"err\">当前口令不正确。</p>"+
					adminPasswordForm(base, sess.csrf)), nil, keep)
		}
		adminState.endLogin(ipKey)
		adminState.clearFailuresIfIdle(ipKey)
		pw := form.Get("new_password")
		if len(pw) < 8 || pw == adminDefaultPassword {
			return s.adminWrite(bw, req, 400, adminPage("修改管理员口令",
				"<p class=\"err\">新口令至少 8 位，且不能与默认口令相同。</p>"+
					adminPasswordForm(base, sess.csrf)), nil, keep)
		}
		if state, _ := s.adminPasswordState(); state == "env" {
			return s.adminWrite(bw, req, 400, adminPage("修改管理员口令",
				"<p class=\"err\">口令已在面板环境变量里设置，请在面板中修改。</p>"), nil, keep)
		}
		hash, err := hashAdminPassword(pw)
		if err != nil {
			return s.adminWrite(bw, req, 500, adminPage("修改失败", "<p class=\"err\">保存失败，请重试。</p>"), nil, keep)
		}
		if adminState.epochNow() != sess.epoch {
			// Another password change landed first and kicked
			// this session; do not overwrite it.
			return s.adminWrite(bw, req, 403, adminPage("已拒绝",
				"<p class=\"err\">会话已失效，请重新登录。</p>"), nil, keep)
		}
		if err := s.persistAdminSettings(map[string]string{"ADMIN_PASSWORD_HASH": hash}); err != nil {
			return s.adminWrite(bw, req, 500, adminPage("修改失败", "<p class=\"err\">保存失败，请重试。</p>"), nil, keep)
		}
		consoleLogPush("[ok] 管理员口令已修改，全部会话已踢掉")
		adminState.dropAllSessions()
		id, _ := adminState.newSession(scope)
		if id == "" {
			return s.adminWrite(bw, req, 500, adminPage("已修改",
				"<p class=\"err\">口令已修改，但会话创建失败，请重新登录。</p>"), nil, keep)
		}
		return s.adminWrite(bw, req, 303, adminPage("已修改", "<p class=\"ok\">口令已修改。</p>"),
			[]headerPair{adminSetCookie(id), {"Location", base}}, keep)
	case (rest == "" || rest == "/") && (req.method == "GET" || req.method == "HEAD"):
		msg := ""
		if q := queryValue(req.query, "saved"); q == "1" {
			msg = "已保存。"
		} else if q == "restart" {
			msg = "已保存，部分设置重启后生效。"
		} else if q == "queued" {
			msg = "已排队执行（引擎/连接器处理中），稍后刷新本页确认结果。"
		}
		if scope == "secret" {
			return s.adminWrite(bw, req, 200,
				consolePage(s.adminSettingsFormMsg(scope, base, sess.csrf, msg)), nil, keep)
		}
		if msg != "" {
			msg = "<p><span class=\"badge on\">" + html.EscapeString(msg) + "</span></p>"
		}
		return s.adminWrite(bw, req, 200, adminPage("Driftline Admin",
			msg+s.adminSettingsForm(scope, base, sess.csrf)), nil, keep)
	case rest == "/reach" && req.method == "POST" && scope == "secret":
		return s.respondReachAction(bw, req, body, keep, base, sess)
	case rest == "/save" && req.method == "POST":
		form, perr := url.ParseQuery(string(body.data))
		if perr != nil {
			// A malformed pair used to drop silently while the
			// save reported success for the rest.
			return s.adminWrite(bw, req, 400, adminPage("保存失败",
				"<p class=\"err\">表单格式不正确，未保存任何设置。</p>"), nil, keep)
		}
		if !s.adminCSRFOK(sess, form) {
			return s.adminWrite(bw, req, 403, adminPage("已拒绝", "<p class=\"err\">表单已过期，请刷新重试。</p>"), nil, keep)
		}
		// Response-first connector signal: a save arriving
		// through the tunnel defers relay.want until after
		// this response flushes (see adminSavePlan), so
		// stopping/restarting the connector cannot cut the
		// panel connection carrying the answer.
		result, err := s.adminSaveHTTP(scope, form, &sess.epoch,
			s.tunnelOrigin(req))
		scheduleDeferred := func() {
			if result.deferred != nil {
				fn := result.deferred
				delay := adminSaveConnectorDelay
				go func() {
					time.Sleep(delay)
					fn()
				}()
			}
		}
		if err == nil && scope == "secret" {
			consoleLogPush("[ok] 控制台配置已保存")
		}
		if err != nil {
			msg := err.Error()
			if !strings.Contains(msg, "未保存") &&
				!strings.Contains(msg, "已保存") {
				msg += "（未保存）"
			}
			// adminWrite flushes inside writeResponse; only
			// then may the deferred connector signal land.
			keepOut := s.adminWrite(bw, req, 500, adminPage("保存失败",
				"<p class=\"err\">保存失败："+html.EscapeString(msg)+"</p>"), nil, keep)
			scheduleDeferred()
			return keepOut
		}
		if result.disrupt {
			// The connector carrying this panel is about to
			// stop/restart: answer 200 with an intermediate
			// page and no redirect, instead of a 303 back to
			// the old (possibly dead/renamed) domain. Close
			// the connection so the browser does not reuse
			// the tunnel connection that is going away.
			keepOut := s.adminWrite(bw, req, 200, adminPage("已保存",
				"<p class=\"ok\">设置已保存，连接器正在按新设置停止/重启。</p>"+
					"<p class=\"note\">本页不会自动跳转，避免跳回已失效的旧地址。"+
					"临时域名可能变化；请稍等几秒后用直连入口或新域名重新打开控制台确认。</p>"),
				nil, false)
			scheduleDeferred()
			return keepOut
		}
		loc := base + "?saved=1"
		if result.queued {
			loc = base + "?saved=queued"
		} else if result.restart {
			loc = base + "?saved=restart"
		}
		keepOut := s.adminWrite(bw, req, 303, adminPage("已保存", "<p class=\"ok\">已保存。</p>"),
			[]headerPair{{"Location", loc}}, keep)
		scheduleDeferred()
		return keepOut
	default:
		s.writeError(bw, req, 404, keep)
		return keep
	}
}

func (s *runtimeState) adminCSRFOK(sess *adminSession, form url.Values) bool {
	got := form.Get("csrf")
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(sess.csrf)) == 1
}

func adminLoginForm(base string) string {
	return "<form method=\"post\" action=\"" + base + "/login\">" +
		"<label>Password · 管理员口令</label><input type=\"password\" name=\"password\" autocomplete=\"current-password\">" +
		"<button type=\"submit\">Sign in · 登录</button></form>"
}

func adminPasswordForm(base, csrf string) string {
	return "<form method=\"post\" action=\"" + base + "/password\">" +
		"<input type=\"hidden\" name=\"csrf\" value=\"" + csrf + "\">" +
		"<label>当前口令</label><input type=\"password\" name=\"current_password\" autocomplete=\"current-password\">" +
		"<label>新口令（至少 8 位）</label><input type=\"password\" name=\"new_password\" autocomplete=\"new-password\">" +
		"<button type=\"submit\">修改口令</button></form>"
}

// adminField describes one panel field.
type adminField struct {
	key     string // settings variable
	label   string
	kind    string // toggle | select | text | secret
	options []string
	note    string
	restart bool
}

func adminFields(scope string) []adminField {
	if scope == "secret" {
		// Every node/operator variable lives behind the operator
		// door: relay toggle and credential, reminders, small-spec
		// mode, node variables. The ordinary /admin door carries
		// game settings only, so probing it reveals a game backend
		// and nothing about how entries are published.
		return []adminField{
			{"TUNNEL_ENABLE", "隧道接入", "toggle", nil, "隧道开关，开=起隧道（填凭据+固定域名成对则固定域名，否则临时域名）；保存即下载/拆除，约几秒生效。存量隧道模式不再决定开关，离线硬关闭时压不过。", false},
			{"TUNNEL_MODE", "隧道模式", "select", []string{"", "quick", "fixed", "off"}, "存量兼容项：隧道由上方开关决定，成对凭据+固定域名=固定，否则临时；此项不再压过开关，可留空或清除。重启后生效。", true},
			{"OFFLINE_MODE", "离线模式", "select", []string{"", "1", "0"}, "1=硬关闭隧道（任何开关压不过）；0=明确不离线；留空不设。存量设置里的旧离线标记可在此清除。重启后生效。", true},
			{"TUNNEL_SECRET", "隧道令牌", "secret", nil, "固定隧道令牌（推荐长期用：域名不变、不用每次重导订阅）。三步：①Cloudflare Zero Trust 建 Tunnel 复制 token 填这里；②下面填绑定的固定域名；③保存即自动切换重连。清空并保存回到临时隧道。", false},
			{"PUBLIC_HOST", "隧道固定域名", "text", nil, "固定隧道域名，与上面令牌成对（在 Cloudflare 给隧道绑的那个域名）。填好保存即切换；清空并保存回到临时域名（每次重启会变）。", false},
			{"NODE_HOST", "手动入口 IP/域名", "text", nil, "直连节点公布的入口地址，手动填写优先于自动探测（出入口 IP 不同时填入口）；留空自动探测。保存即生效。", false},
			{"NODE_PORT", "手动入口端口", "text", nil, "直连节点公布的入口端口，NAT/面板映射端口与监听端口不同时填写；留空用监听端口。保存即生效。", false},
			{"NODE_TCP", "直连TCP节点", "select", []string{"auto", "on", "off"}, "REALITY 节点手动开关，auto/on=开（默认全开），off=停用，保存即生效且重启不擅自恢复。", false},
			{"NODE_UDP", "直连UDP节点", "select", []string{"auto", "on", "off"}, "HY2 节点手动开关，auto/on=开（默认全开），off=停用，保存即生效且重启不擅自恢复。", false},
			{"NODE_WS", "隧道WS节点", "select", []string{"auto", "on", "off"}, "隧道 WS 节点手动开关，auto=随隧道开关，on=请求起隧道，off=不建不公布（隧道开时面板仍可走隧道）。保存即生效。", false},
			{"MEDIA_ENABLE", "媒体库", "toggle", nil, "私人媒体库开关（默认开，首页导航可见）；/media 页面公开，管理页需入口链接或本控制台会话，播放走签名链接；显式关才下线。保存即生效。", false},
			{"MEDIA_PUBLIC_FETCH", "公开转发", "toggle", nil, "公开转发开关（默认开）；开=任何人可在 /media/fetch 粘贴直链生成签名转发链接并播放，关=只关公开转发（已生成的转发链接一并停播），媒体库不受影响。保存即生效。", false},
			{"MEDIA_PUBLIC_IMG", "公开贴图代理", "toggle", nil, "公开图片代理开关（默认关）；仅图片、限流、SSRF 防护。保存即生效。", false},
			{"MEDIA_MAX_STREAMS", "媒体并发路数", "text", nil, "同时播放路数 1-4，默认 2。保存即生效。", false},
			{"TRAFFIC_MANUAL_TOTAL_BYTES", "全站汇总流量真值", "text", nil, "手工填写的全站汇总流量，单位字节，非负整数；流量卡与本站流量区按此显示并标注为后台填写。留空不设（清空保存即撤下）。保存即生效。", false},
			{"TRAFFIC_MANUAL_NOTE", "全站汇总说明", "text", nil, "全站汇总流量的说明文字（如统计口径或更新时间），随上面真值一起显示；留空不显示。保存即生效。", false},
			{"NOTIFY_ON", "启动通知", "toggle", nil, "启动通知开关，推送订阅地址与节点。", false},
			{"NOTIFY_TOKEN", "通知令牌", "secret", nil, "通知机器人令牌。", false},
			{"NOTIFY_CHAT", "通知频道", "text", nil, "通知接收频道/会话编号。", false},
			{"NOTIFY_NAME", "实例标识名", "text", nil, "通知与安全告警里标注是哪一台（多台部署时区分）；留空依次用节点前缀/主机名。保存即生效。", false},
			{"LOW_MEM", "小规格模式", "select", []string{"", "1", "0"}, "低内存档（连接数/堆/并发）；自动/开/关，重启后生效。", true},
			{"NODE_PREFIX", "节点名称前缀", "text", nil, "订阅里各节点显示名前缀，重启后生效。", true},
			{"TLS_SNI", "直连入口名称", "text", nil, "直连 TCP 节点借用的握手域名，重启后生效。", true},
			{"UDP_SNI", "UDP 入口名称", "text", nil, "UDP 节点证书/握手域名，重启后生效。", true},
			{"CDN_PROTOCOL", "隧道传输方式", "select", []string{"http2", "quic", "auto"}, "隧道传输协议 http2/quic/auto，重启后生效。", true},
			{"ACCESS_TOKEN", "订阅访问令牌", "secret", nil, "订阅路径访问令牌，设置后订阅地址需带令牌。", false},
			{"ACCESS_TOKEN_PREV", "订阅令牌轮换宽限（旧令牌）", "secret", nil, "轮换订阅令牌时填旧令牌，宽限期内旧订阅仍可拉取；留空不启用。", false},
			{"ACCESS_TOKEN_PREV_UNTIL", "旧令牌宽限截止（Unix 秒）", "text", nil, "旧订阅令牌失效时刻（Unix 秒）；过期后仅新令牌有效。", false},
			{"ACCESS_TOKEN_PREV2", "订阅令牌轮换宽限（更旧令牌）", "secret", nil, "第二次轮换时移入的更旧令牌，宽限期内仍可拉取；可在此查看或清除。", false},
			{"ACCESS_TOKEN_PREV2_UNTIL", "更旧令牌宽限截止（Unix 秒）", "text", nil, "更旧订阅令牌失效时刻（Unix 秒）；过期后仅新令牌有效。", false},
			{"HONEYPOT_TOKEN", "诱饵凭据（可选）", "secret", nil, "业务永不使用的诱饵令牌，有人用它拉订阅即判定未授权读取，自动轮换订阅令牌（旧令牌宽限24小时，节点与隧道不动）并告警；留空关闭。", false},
			{"API_PATH", "订阅路径", "text", nil, "自定义订阅路径（不带斜杠）；留空用默认固定路径。重启后生效，旧订阅地址随之失效。", true},
			{"API_PATH_SEED", "订阅路径模式", "select", []string{"", "0", "1"}, "空/0=默认固定路径，1=每部署派生不可猜路径（API_PATH 填写时优先）。重启后生效。", true},
			{"EDGE_HOST", "隧道入口地址", "text", nil, "隧道节点公布的入口地址（IP/域名）；留空用内置默认。重启后生效。", true},
			{"EDGE_PORT", "隧道入口端口", "text", nil, "隧道节点公布的入口端口；留空 443。重启后生效。", true},
			{"TLS_PORT", "直连独立端口", "text", nil, "直连 TCP 节点独立监听端口（面板多端口映射时用）；留空与主端口相同。重启后生效。", true},
			{"UDP_PORT", "UDP 独立端口", "text", nil, "UDP 节点独立监听端口；留空与主端口相同。重启后生效。", true},
			{"UDP_BRUTAL", "UDP Brutal 拥塞", "toggle", nil, "开=信任客户端声明带宽强发（大规格默认开、小规格默认关）；重启后生效，客户端需重新导入订阅。", true},
			{"UDP_UP_MBPS", "Brutal 上传上限 Mbps", "text", nil, "客户端下载方向上限；留空默认 100。重启后生效。", true},
			{"UDP_DOWN_MBPS", "Brutal 下载上限 Mbps", "text", nil, "客户端上传方向上限；留空默认 50。重启后生效。", true},
			{"UDP_LAX", "UDP 不安全连接", "toggle", nil, "订阅 UDP 节点带 insecure=1（默认开）；关=只校验证书。保存即刷新订阅。", false},
			{"UDP_MASK", "UDP 报文处理", "toggle", nil, "UDP 报文变换处理；开启后 UDP 游戏回包自动停用。重启后生效，客户端需重新导入订阅。", true},
			{"UDP_MASK_KEY", "UDP 报文处理口令", "secret", nil, "处理口令，未设置时自动派生，留空不改。重启后生效。", true},
			{"CONN_LIMIT", "连接数上限", "text", nil, "全局并发连接上限；留空按规格档位。重启后生效。", true},
			{"DNS_FINAL", "出口 DNS", "text", nil, "节点出口解析用的 DNS（如 1.1.1.1、udp:1.1.1.1 或 https:1.1.1.1）；留空自动。重启后生效。", true},
			{"AS_TAG", "节点地区标签", "text", nil, "订阅节点名地区标签，填 0 关闭自动探测；留空自动。保存即刷新订阅。", false},
			{"NOTIFY_API", "通知接口", "text", nil, "通知接口基地址（自建反代时填）；留空官方。保存即生效。", false},
			{"UUID", "节点身份 UUID", "secret", nil, "全部节点共用身份（v4 UUID）；身份持久保存、不能清除，换身份直接填新 UUID。改动后所有客户端必须重新导入订阅，留空不改。重启后生效，慎改。", true},
			{"DEBUG_LOG", "调试日志", "select", []string{"", "1", "0"}, "详细诊断日志开关；排查问题时开。重启后生效。", true},
		}
	}
	return []adminField{
		{"SIM_PLAYERS", "机器人陪练", "toggle", nil, "陪练机器人填充房间，声明身份。", false},
		{"SIM_LEVEL", "陪练强度", "select", []string{"quiet", "normal", "lively"}, "", false},
		{"UDP_GAME", "UDP 游戏回包", "toggle", nil, "关闭时不回 UDP 游戏包。", false},
		{"SIM_MAX", "陪练人数上限", "text", nil, "机器人陪练最多人数；留空按强度档位。保存即生效。", false},
		{"SIM_TZ", "陪练时区", "text", nil, "昼夜曲线时区（如 Asia/Shanghai）；留空跟随服务器。保存即生效。", false},
	}
}

// validManualNodeHost mirrors manualNodeHost's acceptance test for
// a value that has not been saved yet, so the console rejects a
// typo instead of silently falling back to detection.
func validManualNodeHost(v string) bool {
	return normalizeManualNodeHost(v) != ""
}

func (s *runtimeState) adminFieldValue(f adminField) string {
	// Console-owned families display the configured value: once
	// ownership is taken, the settings layer (empty tombstone
	// included) is the truth, not a panel variable it overrides.
	if notifyConsoleKey(f.key) && s.notifyConsoleOwned() {
		s.mu.RLock()
		v, ok := s.envOverrides[f.key]
		s.mu.RUnlock()
		if ok {
			return strings.TrimSpace(v)
		}
	}
	if rotationKey(f.key) && s.rotationOwned() {
		s.mu.RLock()
		v, ok := s.envOverrides[f.key]
		s.mu.RUnlock()
		if ok {
			return strings.TrimSpace(v)
		}
	}
	v := strings.TrimSpace(s.getEnv(f.key, ""))
	if f.key == "LOW_MEM" {
		// Display口径 lives in lowmem.go: panel-managed shows
		// the panel decision, a saved console value shows as
		// saved, and our own environ publish (derived tier)
		// shows auto instead of pinning itself on save.
		s.mu.RLock()
		baseDir := s.baseDir
		s.mu.RUnlock()
		if baseDir != "" {
			layer := readSettingsLayer(filepath.Join(baseDir, "driftline-settings.dat"))
			saved, savedSet := layer["LOW_MEM"]
			return lowMemDisplayValue(saved, savedSet)
		}
		if lowMemPanelManaged() {
			return lowMemDisplayValue("", false)
		}
		if v != "" && isSelfPublishedEnv(f.key, v) {
			return ""
		}
	}
	if f.key == "CONN_LIMIT" && v != "" && isSelfPublishedEnv(f.key, v) {
		// Derived tier value we published ourselves: show the
		// field as unset (placeholder explains the default)
		// unless the settings layer really carries a console
		// value.
		s.mu.RLock()
		baseDir := s.baseDir
		s.mu.RUnlock()
		if baseDir != "" {
			layer := readSettingsLayer(filepath.Join(baseDir, "driftline-settings.dat"))
			if _, ok := layer["CONN_LIMIT"]; !ok {
				return ""
			}
		}
	}
	return v
}

// cleanSettingsIfContaminated rewrites the settings file when a
// no-change console save finds stock contamination (never-persist
// keys, environ copies, dead empties) still on disk. Without it,
// an operator who only opens the console and saves unchanged
// keeps the contaminated file forever, because change-set saves
// with zero updates used to skip persistence entirely.
func (s *runtimeState) cleanSettingsIfContaminated() error {
	adminPersistMu.Lock()
	s.mu.RLock()
	baseDir := s.baseDir
	s.mu.RUnlock()
	if baseDir == "" {
		baseDir = s.resolveBaseDir()
	}
	layer := readSettingsLayer(filepath.Join(baseDir, "driftline-settings.dat"))
	kept, purge, relayOwned, rotationOwned, notifyOwned, _, stripped :=
		s.filterSettingsLayer(layer, nil)
	// A lost settings file (main+bak gone mid-run) leaves layer
	// and kept equally empty: the no-change save must still
	// persist so heal restores the hash/markers/family values
	// from memory, instead of reporting success over the loss.
	healed := make(map[string]string, len(kept))
	for k, v := range kept {
		healed[k] = v
	}
	strippedSet := make(map[string]bool, len(stripped))
	for _, k := range stripped {
		strippedSet[k] = true
	}
	s.healSettingsLayer(healed, nil, relayOwned, rotationOwned,
		notifyOwned, strippedSet)
	adminPersistMu.Unlock()
	if len(layer) == len(kept) && len(purge) == 0 && len(stripped) == 0 &&
		len(healed) == len(kept) {
		same := true
		for k, v := range layer {
			if kept[k] != v {
				same = false
			}
		}
		if same {
			return nil
		}
	}
	return s.persistAdminSettings(map[string]string{})
}

// adminSelectDefault is the effective value of a select field when
// nothing is configured (or the configured value is not an option
// the form can show). The form must render THIS as selected and a
// save must compare against it: rendering nothing selected made
// the browser submit the first option, and whole-form saves pinned
// that default into settings on any unrelated edit.
func adminSelectDefault(key string) string {
	switch key {
	case "NODE_TCP", "NODE_UDP", "NODE_WS", "CHANNEL_PROTOCOL", "RESOURCE_TIER":
		return "auto"
	case "CDN_PROTOCOL":
		return "http2"
	case "SIM_LEVEL":
		if lowMemMode {
			return "quiet"
		}
		return "normal"
	case "CHANNEL_MODE":
		return "single"
	case "SUB_MODE":
		return "account"
	case "DISGUISE":
		return "game"
	case "SEED_MODE":
		return "1"
	}
	return ""
}

// adminFieldCurrent is the field's current effective value in the
// exact spelling the form submits (toggle "1"/"0", select option,
// text/secret value). Display and change-set save both use it, so
// what the operator sees is what an unchanged save compares equal
// to -- including code defaults a plain env read misses (the
// big-mouse UDP_BRUTAL default-on, empty-means-on toggles, the
// tunnel toggle following TUNNEL_SECRET/PUBLIC_HOST presence).
func (s *runtimeState) adminFieldCurrent(f adminField) string {
	switch f.key {
	case "TUNNEL_ENABLE":
		// The stored/derived switch, ignoring OFFLINE: OFFLINE
		// suppresses the tunnel, it must not hide the switch.
		// An explicit TUNNEL_ENABLE decides; unset, a fixed
		// credential pair derives ON (tunnelRequested's rule).
		// Showing 0 for the pair-derived form made it latent
		// under OFFLINE (invisible, unclearable, resurrecting
		// when offline lifted). The form note covers the
		// hard-off.
		// TUNNEL_MODE=off is the exception that outranks even
		// an explicit TUNNEL_ENABLE=1: tunnelIntent reads it
		// as explicit-off, so displaying the stored 1 lied
		// (switch on, tunnel off) and an unchanged whole-form
		// save then compared equal on both fields, so the
		// toggle-on escape hatch in adminSave (which needs a
		// real switch change to write the mode tombstone)
		// could never fire. Displaying the actual 0 makes
		// toggling on a real change again; the mode field
		// right below still shows the off that causes it,
		// and the form note spells out the way back on.
		if reachTunnelModeOff(s) {
			return "0"
		}
		if v := strings.TrimSpace(s.getEnv("TUNNEL_ENABLE", "")); v != "" {
			if envTruthy(v) {
				return "1"
			}
			return "0"
		}
		switch strings.ToLower(strings.TrimSpace(s.getEnv("TUNNEL_MODE", ""))) {
		case "quick", "fixed", "on":
			if tunnelModeDerivesRequest {
				return "1"
			}
		}
		if normNodeSwitch(s.getEnv("NODE_WS", "")) == "on" {
			// NODE_WS=on requests the connector by itself
			// (deriveForm tunnelWanted): showing 0 made it
			// latent under OFFLINE and unclearable there.
			// Toggling the displayed 1 off writes an explicit
			// TUNNEL_ENABLE=0, which does override it.
			return "1"
		}
		if strings.TrimSpace(s.getEnv("TUNNEL_SECRET", "")) != "" ||
			strings.TrimSpace(s.getEnv("PUBLIC_HOST", "")) != "" ||
			strings.TrimSpace(s.getEnv("ARGO_DOMAIN", "")) != "" {
			return "1"
		}
		return "0"
	case "OFFLINE_MODE":
		// Any-true semantics, same as tunnelIntent: either
		// spelling truthy displays offline, even when the
		// canonical name carries a false value that shadows
		// the alias in the plain lookup chain.
		if envTruthy(s.getEnv("OFFLINE_MODE", "")) ||
			envTruthy(s.getEnv("DISABLE_ARGO", "")) {
			return "1"
		}
	case "TUNNEL_SECRET", "PUBLIC_HOST":
		return s.configuredRelayValue(f.key)
	case "UUID":
		// Show the live identity even when it is derived or
		// alias-sourced (UID/...): an empty field hid it, and
		// a constructed clear then reported success while the
		// identity persisted. An invalid configured entry
		// still shows itself, so it can be cleared.
		if v := strings.TrimSpace(s.getEnv("UUID", "")); v != "" {
			return v
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.uuid
	}
	val := s.adminFieldValue(f)
	switch f.kind {
	case "toggle":
		switch strings.ToLower(val) {
		case "1", "true", "yes", "on", "enabled":
			return "1"
		case "0", "false", "no", "off", "disabled":
			return "0"
		}
		if val != "" && f.key == "NOTIFY_ON" {
			// An unrecognised NOTIFY_ON spelling reads as OFF
			// in tgNotifyEnabled; displaying "on" would lie
			// and an unchanged save would pin the lie.
			return "0"
		}
		if val != "" && (f.key == "MEDIA_ENABLE" ||
			f.key == "MEDIA_PUBLIC_FETCH" ||
			f.key == "MEDIA_PUBLIC_IMG") {
			// The media readers accept enable/disable and
			// fail CLOSED on any other unrecognised spelling
			// (a typo must not leave a face the operator
			// believed disabled open): display that truth,
			// not the default-on the empty case follows.
			if strings.ToLower(val) == "enable" {
				return "1"
			}
			return "0"
		}
		if val == "" && f.key == "UDP_BRUTAL" {
			// Variant code default (big-mouse on, others off),
			// invisible to a plain env read.
			if udpBrutalDefaultOn {
				return "1"
			}
			return "0"
		}
		// Empty (or an unrecognised spelling the readers treat
		// as unset) follows the field's code default.
		if adminToggleDefaultOn(f.key) {
			return "1"
		}
		return "0"
	case "select":
		v := strings.ToLower(val)
		switch f.key {
		case "TUNNEL_MODE":
			switch v {
			case "none", "disabled":
				v = "off"
			case "on":
				v = "quick"
			}
		case "LOW_MEM", "DEBUG_LOG", "API_PATH_SEED", "SEED_MODE", "OFFLINE_MODE":
			switch v {
			case "true", "yes", "on":
				v = "1"
			case "false", "no", "off":
				v = "0"
			}
		}
		for _, opt := range f.options {
			if v == opt {
				return v
			}
		}
		return adminSelectDefault(f.key)
	}
	// Numeric text fields display in canonical decimal so an
	// env spelling like "0443" or "+443" compares equal to what
	// the form submits and an unchanged save stays a no-op.
	if f.key == "TRAFFIC_MANUAL_TOTAL_BYTES" {
		if n, err := strconv.ParseUint(val, 10, 64); err == nil {
			return strconv.FormatUint(n, 10)
		}
	}
	switch f.key {
	case "NODE_PORT", "EDGE_PORT", "TLS_PORT", "UDP_PORT",
		"UDP_UP_MBPS", "UDP_DOWN_MBPS", "CONN_LIMIT", "SIM_MAX",
		"MEDIA_MAX_STREAMS", "ACCESS_TOKEN_PREV_UNTIL",
		"ACCESS_TOKEN_PREV2_UNTIL":
		if n, err := strconv.ParseInt(val, 10, 64); err == nil {
			return strconv.FormatInt(n, 10)
		}
	}
	return val
}

// isTempRelayHost reports whether host is a quick-tunnel hostname
// assigned at runtime, as opposed to a fixed hostname the operator
// configured.
func isTempRelayHost(host string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(host)), quickTunnelSuffix)
}

// tempRelayHost returns the live quick-tunnel hostname, or "" when
// the relay is fixed/off. The connector publishes it as PUBLIC_HOST,
// so it must never be mistaken for operator configuration: the panel
// shows it as a placeholder hint, not as the field value.
func (s *runtimeState) tempRelayHost() string {
	s.mu.RLock()
	candidates := []string{s.argoDomain, s.tunnelHost}
	mode := s.tunnelMode
	s.mu.RUnlock()
	candidates = append(candidates, s.relayHost())
	for _, host := range candidates {
		host = normalizeRelayHost(host)
		if host != "" && (isTempRelayHost(host) || mode == "quick") {
			return host
		}
	}
	return ""
}

func (s *runtimeState) adminSettingsForm(scope, base, csrf string) string {
	return s.adminSettingsFormMsg(scope, base, csrf, "")
}

// adminSettingsFormMsg renders the settings page body. The secret
// door is the reskinned console (dark single page: copy row, node
// rows, status card, config card with every variable, output
// card, floating save bar). The ordinary door renders the same
// dark card style through adminPage, with game fields only.
func (s *runtimeState) adminSettingsFormMsg(scope, base, csrf, msg string) string {
	var b strings.Builder
	snap, uptime := s.snapshotValues()
	secret := scope == "secret"
	fields := adminFields(scope)
	if secret {
		fields = consoleOrderedFields(fields)
		badges, nodes, status := s.reachConsoleParts(base, csrf)
		b.WriteString("<h1>" + html.EscapeString(consoleTitle) +
			" " + badges + "</h1>")
		b.WriteString(s.consoleCopyRow())
		b.WriteString(nodes)
		b.WriteString(status)
		fmt.Fprintf(&b, "<p class=\"note\">在线 %d · 房间 %d · 运行 %d 秒</p>",
			snap.players, len(snap.rooms), uptime)
	} else {
		fmt.Fprintf(&b, "<p><span class=\"badge on\">在线 %d</span> "+
			"<span class=\"badge\">房间 %d</span> "+
			"<span class=\"badge\">运行 %d 秒</span></p>",
			snap.players, len(snap.rooms), uptime)
	}
	// The path warning names operator variables, so it renders
	// on the secret door only; the ordinary door stays a plain
	// game backend with no operator vocabulary.
	if warn := s.adminPathWarning(); secret && warn != "" {
		b.WriteString("<p class=\"note\">" + html.EscapeString(warn) + "</p>")
	}
	if secret {
		if note := s.notifyHalfSetNote(); note != "" {
			b.WriteString("<p class=\"note\">" + html.EscapeString(note) + "</p>")
		}
		b.WriteString(`<div class="card">`)
	}
	b.WriteString("<form method=\"post\" action=\"" + base + "/save\">")
	b.WriteString("<input type=\"hidden\" name=\"csrf\" value=\"" + csrf + "\">")
	for _, f := range fields {
		managed := s.envManaged(f.key) && !relayConsoleKey(f.key)
		dis := ""
		if managed {
			dis = " disabled"
		}
		val := s.adminFieldValue(f)
		if f.kind == "toggle" || f.kind == "select" {
			// Render the effective value (code defaults
			// included) as the selected option; an unselected
			// select submits its first option and would pin a
			// default the operator never chose.
			val = s.adminFieldCurrent(f)
		}
		if f.key == "TUNNEL_SECRET" || f.key == "PUBLIC_HOST" {
			val = s.configuredRelayValue(f.key)
		}
		placeholder := ""
		if f.key == "PUBLIC_HOST" && (val == "" || isTempRelayHost(val)) {
			if temp := s.tempRelayHost(); temp != "" {
				// Quick-tunnel hostname as a hint only: visible in
				// the box, but not the value, so typing a fixed
				// hostname starts from empty and saving empty
				// keeps the temporary relay untouched.
				placeholder = "临时隧道：" + temp + "（填固定域名保存即更新）"
				val = ""
				managed = false
				dis = ""
			}
		}
		if secret {
			effect := "热生效"
			if f.restart {
				effect = "重启生效"
			}
			keyLine := f.key + " · " + effect
			if f.kind == "secret" {
				keyLine += " · 秘密"
			}
			hint := f.note
			if f.kind == "secret" {
				// Honest per-field wording: TUNNEL_SECRET empty
				// really clears back to the temporary tunnel;
				// every other secret keeps its value on empty.
				if f.key == "TUNNEL_SECRET" {
					if val != "" {
						hint = "已设置，清空保存 = 清掉回临时隧道。" + hint
					} else {
						hint = "未设置（临时隧道），填上切固定隧道。" + hint
					}
				} else if val != "" {
					hint = "已设置，留空不改。" + hint
				} else {
					hint = "未设置，留空不改。" + hint
				}
			}
			b.WriteString("<label>" + html.EscapeString(f.label) +
				` <span class="key">` + html.EscapeString(keyLine) + `</span>`)
			if hint != "" {
				b.WriteString(` <span class="hint">` + html.EscapeString(hint) + `</span>`)
			}
			b.WriteString("</label>")
		} else {
			b.WriteString("<label>" + html.EscapeString(f.label) + "</label>")
		}
		switch f.kind {
		case "toggle":
			on := val == "1"
			sel := func(v bool) string {
				if v == on {
					return " selected"
				}
				return ""
			}
			b.WriteString("<select name=\"" + f.key + "\"" + dis + ">" +
				"<option value=\"1\"" + sel(true) + ">开</option>" +
				"<option value=\"0\"" + sel(false) + ">关</option></select>")
		case "select":
			b.WriteString("<select name=\"" + f.key + "\"" + dis + ">")
			for _, opt := range f.options {
				label := opt
				if secret {
					label = consoleOptionLabel(f.key, opt)
				} else if opt == "" {
					label = "自动"
				}
				sel := ""
				if opt == val {
					sel = " selected"
				}
				b.WriteString("<option value=\"" + html.EscapeString(opt) + "\"" + sel + ">" +
					html.EscapeString(label) + "</option>")
			}
			b.WriteString("</select>")
		case "secret":
			// Operator door only: value viewable inside the gate,
			// masked by default with click-to-reveal + copy +
			// auto-hide (screenshot guard). No placeholder demo
			// text; the label hint carries the state. Empty on
			// save still means keep (TUNNEL_SECRET excepted).
			b.WriteString(`<div class="secretrow"><input type="password" class="secretval" name="` + f.key + `" value="` +
				html.EscapeString(val) + `" autocomplete="off"` + dis + `>` +
				`<button type="button" class="revealbtn ghost">点开显示</button>` +
				`<button type="button" class="copybtn ghost">复制</button></div>`)
			if val != "" && !managed && f.key != "UUID" {
				clearLabel := "清除此秘密（保存后生效）"
				switch f.key {
				case "ACCESS_TOKEN":
					clearLabel = "清除此秘密（保存后生效；清除后订阅不再需要令牌，拿到订阅地址即可拉取）"
				case "HONEYPOT_TOKEN":
					clearLabel = "清除此秘密（保存后生效；清除后诱饵停用，不再自动轮换告警）"
				}
				b.WriteString(`<label class="hint"><input type="checkbox" name="` +
					f.key + `__clear" value="1"> ` + clearLabel + `</label>`)
			}
		default:
			ph := ""
			if placeholder != "" {
				ph = " placeholder=\"" + html.EscapeString(placeholder) + "\""
			} else if val == "" {
				// Code-default fields show the default as a
				// hint, never as a filled value an unchanged
				// save would pin into settings.
				switch f.key {
				case "TLS_SNI", "UDP_SNI", "EDGE_HOST", "EDGE_PORT",
					"MEDIA_MAX_STREAMS", "CONN_LIMIT", "API_PATH",
					"UDP_UP_MBPS", "UDP_DOWN_MBPS", "DNS_FINAL":
					ph = " placeholder=\"留空用默认\""
				}
			}
			b.WriteString("<input type=\"text\" name=\"" + f.key + "\" value=\"" +
				html.EscapeString(val) + "\"" + ph + dis + ">")
		}
		if managed {
			if s.envManagedViaAlias(f.key) {
				b.WriteString("<p class=\"note\">已在面板环境变量（旧拼写）里设置，如需修改请改面板变量后重启；控制台不会把旧拼写的值抄进设置。</p>")
			} else {
				b.WriteString("<p class=\"note\">已在面板环境变量里设置，如需修改请改面板变量后重启。</p>")
			}
		} else if secret && (f.key == "NODE_TCP" || f.key == "NODE_UDP") && !reachDirectCap(s) {
			b.WriteString("<p class=\"note\">直连未启用（策略关闭/当前配置不含），此开关暂不生效；先在设置里开启直连再调它。</p>")
		} else if secret && f.key == "NODE_UDP" && !reachHy2Cap(s) {
			b.WriteString("<p class=\"note\">当前配置未包含 UDP 直连，此开关不生效。</p>")
		} else if secret && f.key == "NODE_WS" && s.tunnelIntent().explicitOff {
			if s.tunnelIntent().offline {
				b.WriteString("<p class=\"note\">离线硬关闭中；NODE_WS=on 会在离线解除后请求起隧道，隧道接入开关已按此显示，可在上方先拨关。</p>")
			} else {
				b.WriteString("<p class=\"note\">隧道已显式关闭，此开关压不过它；先开隧道接入（或改隧道模式）再调它。</p>")
			}
		} else if secret && f.key == "TUNNEL_ENABLE" && s.getEnv("TUNNEL_MODE", "") != "" {
			b.WriteString("<p class=\"note\">存量隧道模式已忽略：隧道由上方开关决定，成对凭据+固定域名=固定，否则临时；可在隧道模式项清除。离线硬关闭时还须先解除离线。</p>")
		} else if secret && f.key == "TUNNEL_ENABLE" && s.tunnelIntent().offline {
			b.WriteString("<p class=\"note\">隧道被 OFFLINE/DISABLE_ARGO 硬关闭，此开关现在压不过它；上方显示的是已保存的开关值，离线解除后将按它生效，可在此先改好。</p>")
		} else if secret && (f.key == "TUNNEL_SECRET" || f.key == "PUBLIC_HOST") &&
			s.tunnelIntent().explicitOff && !s.tunnelIntent().offline {
			b.WriteString("<p class=\"note\">隧道当前显式关闭：填好凭据保存也不会启动，先打开隧道接入（或改隧道模式）再保存。</p>")
		} else if secret && s.envSourceLayer(f.key) == "default" && val != "" {
			b.WriteString("<p class=\"note\">当前值来自构建/启动器默认值；改动保存后以控制台为准，清空保存恢复默认值。</p>")
		} else if (notifyConsoleKey(f.key) || rotationKey(f.key)) &&
			s.environSourcedAnyKey(f.key) && !s.notifyConsoleOwned() && !s.rotationOwned() {
			b.WriteString("<p class=\"note\">面板环境变量也有此项；在此填写保存后以控制台为准，清空保存则停用并压过面板变量。</p>")
		} else if relayConsoleKey(f.key) && s.envManaged(f.key) && f.key != "PUBLIC_HOST" {
			b.WriteString("<p class=\"note\">面板环境变量也有此项；在此直接填写保存后以控制台为准，重启后仍以控制台保存值为准。</p>")
			if !secret && f.note != "" {
				b.WriteString("<p class=\"note\">" + html.EscapeString(f.note) + "</p>")
			}
		} else if !secret && f.note != "" {
			b.WriteString("<p class=\"note\">" + html.EscapeString(f.note) + "</p>")
		}
	}
	if secret {
		// Floating save bar triggers the same whole-form save.
		b.WriteString(consoleSaveBar(base, msg))
		b.WriteString("</form></div>")
		b.WriteString(s.mediaDivisionCard())
		b.WriteString(s.trafficCardHTML())
		b.WriteString(s.consoleOutputCard())
	} else {
		b.WriteString("<button class=\"savebar\" type=\"submit\">保存</button></form>")
	}
	if secret {
		b.WriteString(`<div class="card">`)
	}
	if secret {
		if state, _ := s.adminPasswordState(); state != "env" {
			b.WriteString("<p class=\"note\">管理员口令可自愿修改，不改也能正常使用后台。</p>")
			b.WriteString(adminPasswordForm(base, csrf))
		}
	}
	b.WriteString("<form method=\"post\" action=\"" + base + "/logout\">" +
		"<input type=\"hidden\" name=\"csrf\" value=\"" + csrf + "\">" +
		"<button type=\"submit\">退出登录</button></form>")
	b.WriteString("<p class=\"note\">建议经 https 访问后台。</p>")
	if secret {
		b.WriteString(`</div>`)
	}
	return b.String()
}

// adminSave applies one panel save. Returns whether any CHANGED
// field needs a restart to take effect.
//
// Change-set save: the form submits every field, but only values
// that differ from the current effective value (adminFieldCurrent,
// code defaults included) are persisted. Whole-form persistence
// pinned defaults into settings on any unrelated edit, copied
// alias-deployed secrets under their canonical key, stole relay
// ownership, and (big-mouse) silently turned UDP_BRUTAL off
// because the toggle displayed the empty env, not the default.

// validHostnameValue is a strict DNS hostname (labels of
// letters/digits/hyphens, no scheme/port/path/userinfo), used
// for SNI and edge values that are interpolated into node URIs
// and handshake parameters: anything with &, =, #, @ or / in it
// is parameter injection, not a hostname.
func validHostnameValue(v string) bool {
	if v == "" || len(v) > 253 || net.ParseIP(v) != nil {
		return false
	}
	for _, label := range strings.Split(v, ".") {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// validateAdminFieldValue checks one changed console value and
// returns its normalised form. Illegal values reject the whole
// save honestly at save time instead of reporting success and
// exploding (or silently falling back) at the next restart.
func (s *runtimeState) validateAdminFieldValue(f adminField, v string) (string, error) {
	if v == "" {
		return v, nil
	}
	// The settings line format cannot round-trip leading/trailing
	// quotes (the loader trims them); say so plainly instead of
	// a generic persist failure.
	if strings.HasPrefix(v, "\"") || strings.HasPrefix(v, "'") ||
		strings.HasSuffix(v, "\"") || strings.HasSuffix(v, "'") {
		return "", fmt.Errorf("%s 不能以引号开头或结尾（设置文件无法原样保存），未保存", f.label)
	}
	switch f.key {
	case "PUBLIC_HOST":
		if isTempRelayHost(v) {
			return "", fmt.Errorf("临时隧道域名不能填作固定域名（它重启就变）；固定隧道请填自己绑定的域名，临时隧道请把令牌和域名都清空")
		}
		if strings.ToLower(normalizeRelayHost(v)) != strings.ToLower(v) {
			return "", fmt.Errorf("隧道固定域名格式不正确（只填域名，不要带 https://、端口或路径）")
		}
		return strings.ToLower(v), nil
	case "NODE_HOST":
		if isTempRelayHost(v) {
			return "", fmt.Errorf("临时隧道域名不能填作手动入口（它重启就变）")
		}
		if !validManualNodeHost(v) || normalizeManualNodeHost(v) != v {
			return "", fmt.Errorf("手动入口 IP/域名格式不正确（只填 IP 或域名，不要带协议、端口或路径）")
		}
	case "TLS_SNI", "UDP_SNI":
		if !validHostnameValue(v) {
			return "", fmt.Errorf("%s 须为纯域名（如 www.example.com，不要带协议、端口、路径或参数）", f.label)
		}
		return strings.ToLower(v), nil
	case "EDGE_HOST":
		if isTempRelayHost(v) {
			return "", fmt.Errorf("临时隧道域名不能填作隧道入口地址")
		}
		if normalizeManualNodeHost(v) != v {
			return "", fmt.Errorf("隧道入口地址格式不正确（只填 IP 或域名，不要带协议、端口、路径或参数）")
		}
	case "API_PATH":
		p := strings.Trim(v, "/")
		if p == "" || len(p) > 128 || strings.Contains(v, "//") {
			return "", fmt.Errorf("订阅路径格式不正确")
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return "", fmt.Errorf("订阅路径格式不正确（不要带 . 或 .. 段）")
			}
			for _, r := range seg {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
					r >= '0' && r <= '9' || r == '-' || r == '_' ||
					r == '.' || r == '~') {
					return "", fmt.Errorf("订阅路径只能含字母、数字、-、_、.、~ 和 /")
				}
			}
		}
		first := strings.Split(p, "/")[0]
		switch first {
		case "admin", "api", "media", "gallery", "assets", "spectate",
			"leaderboard", "about", "health", "healthz", "ping", "ws",
			"favicon.ico", "robots.txt":
			return "", fmt.Errorf("订阅路径与游戏页面路径冲突，请换一个")
		}
		if sp := strings.TrimPrefix(s.adminSecretPath(), "/"); sp != "" &&
			(p == sp || strings.HasPrefix(p, sp+"/") ||
				strings.HasPrefix(sp, p+"/")) {
			return "", fmt.Errorf("订阅路径与后台路径冲突，请换一个")
		}
		for _, hook := range adminReservedHookPaths(s) {
			if adminPathCollides("/"+p, hook) {
				return "", fmt.Errorf("订阅路径与业务接收路径冲突，请换一个")
			}
		}
		for _, ws := range adminReservedWSPaths(s) {
			// Boot (validManualSubPath) rejects a shared first
			// segment with any channel, not only equal/nested:
			// a console-accepted <channel-word>/custom-sub
			// silently fell back to the default subscription
			// path at restart. Same rule here.
			wsFirst := strings.Split(strings.TrimLeft(ws, "/"), "/")[0]
			if first == wsFirst || adminPathCollides("/"+p, ws) {
				return "", fmt.Errorf("订阅路径与通道路径冲突，请换一个")
			}
		}
		return p, nil
	case "DNS_FINAL":
		if t, srv, ok := parseDNSFinal(v); ok {
			return t + ":" + srv, nil
		}
		// Bare host/IP and https://host/dns-query spellings the
		// field note used to advertise: normalise to the form
		// the engine parser actually honours instead of saving
		// a value that silently does nothing.
		if strings.HasPrefix(strings.ToLower(v), "https://") {
			u, err := url.Parse(v)
			if err == nil && u.Host != "" && u.User == nil && u.Port() == "" &&
				(u.Path == "" || u.Path == "/dns-query") &&
				u.RawQuery == "" && u.Fragment == "" {
				host := u.Hostname()
				if net.ParseIP(host) != nil || validHostnameValue(host) {
					return "https:" + host, nil
				}
			}
			return "", fmt.Errorf("出口 DNS 格式不正确（如 1.1.1.1、udp:1.1.1.1 或 https:1.1.1.1）")
		}
		if net.ParseIP(v) != nil || validHostnameValue(v) {
			return "udp:" + v, nil
		}
		return "", fmt.Errorf("出口 DNS 格式不正确（如 1.1.1.1、udp:1.1.1.1 或 https:1.1.1.1）")
	case "NOTIFY_API":
		u, err := url.Parse(v)
		if err != nil || u.Host == "" || u.User != nil ||
			u.RawQuery != "" || u.Fragment != "" {
			return "", fmt.Errorf("通知接口须为完整的 https 基地址（如 https://api.telegram.org）")
		}
		host := u.Hostname()
		loopback := host == "localhost" ||
			(net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())
		if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
			return "", fmt.Errorf("通知接口须为 https（令牌会发往该地址），仅本机回环可用 http")
		}
		if net.ParseIP(host) == nil && !validHostnameValue(host) {
			return "", fmt.Errorf("通知接口主机名格式不正确")
		}
		return strings.TrimRight(v, "/"), nil
	case "NOTIFY_CHAT":
		if strings.HasPrefix(v, "@") {
			name := strings.TrimPrefix(v, "@")
			ok := len(name) >= 5
			for _, r := range name {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
					r >= '0' && r <= '9' || r == '_') {
					ok = false
				}
			}
			if !ok {
				return "", fmt.Errorf("通知频道格式不正确（填数字会话编号或 @频道名）")
			}
			return v, nil
		}
		if _, err := strconv.ParseInt(v, 10, 64); err != nil {
			return "", fmt.Errorf("通知频道格式不正确（填数字会话编号或 @频道名）")
		}
	case "ACCESS_TOKEN", "HONEYPOT_TOKEN":
		if len(v) < 12 {
			return "", fmt.Errorf("%s 至少 12 位（太短会被猜中），未保存", f.label)
		}
	case "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV2":
		if len(v) < 8 {
			return "", fmt.Errorf("%s 至少 8 位，未保存", f.label)
		}
	case "NOTIFY_TOKEN", "UDP_MASK_KEY", "WEBHOOK_SECRET":
		if len(v) < 8 || strings.ContainsAny(v, " \t") {
			return "", fmt.Errorf("%s 格式不正确（至少 8 位、无空格），未保存", f.label)
		}
	case "TRAFFIC_MANUAL_TOTAL_BYTES":
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return "", fmt.Errorf("全站汇总流量真值须为非负整数（单位字节），未保存")
		}
		return strconv.FormatUint(n, 10), nil
	case "TRAFFIC_MANUAL_NOTE":
		if len([]rune(v)) > 200 {
			return "", fmt.Errorf("全站汇总说明太长（最多 200 字），未保存")
		}
	case "MEDIA_MAX_STREAMS":
		if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 4 {
			return "", fmt.Errorf("媒体并发路数须为 1-4 的数字")
		}
	case "ACCESS_TOKEN_PREV_UNTIL", "ACCESS_TOKEN_PREV2_UNTIL":
		if n, err := strconv.ParseInt(v, 10, 64); err != nil ||
			n < 0 || n > time.Now().Add(maxGraceWindow).Unix() {
			return "", fmt.Errorf("%s 须为 Unix 秒数字，且宽限最长 30 天", f.label)
		}
	case "CONN_LIMIT":
		if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 4096 {
			return "", fmt.Errorf("连接数上限须为 1-4096 的数字（留空按规格档位）")
		}
	case "UDP_UP_MBPS", "UDP_DOWN_MBPS":
		if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 100000 {
			return "", fmt.Errorf("%s 须为 1-100000 的数字", f.label)
		}
	case "SIM_MAX":
		if n, err := strconv.Atoi(v); err != nil || n < 0 || n > 1000 {
			return "", fmt.Errorf("陪练人数上限须为 0-1000 的数字")
		}
	case "SIM_TZ":
		if _, err := time.LoadLocation(v); err != nil {
			return "", fmt.Errorf("陪练时区不正确（如 Asia/Shanghai）")
		}
	case "NODE_PREFIX", "NOTIFY_NAME":
		if len([]rune(v)) > 64 {
			return "", fmt.Errorf("%s 太长（最多 64 字）", f.label)
		}
	case "AS_TAG":
		if v != "0" && sanitizeASTag(v) == "" {
			return "", fmt.Errorf("节点地区标签格式不正确（填 0 关闭自动探测）")
		}
	case "WEBHOOK_FORWARD_URL":
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") ||
			u.Host == "" || u.User != nil {
			return "", fmt.Errorf("Webhook 下游地址须为完整的 http(s) URL")
		}
	}
	return v, nil
}

// channelSwitchCollision judges the effective ADMIN_PATH /
// API_PATH (this save's value or the stored one) against every
// reserved channel/hook path.
func (s *runtimeState) channelSwitchCollision(updates map[string]string) error {
	eff := func(key string) string {
		if v, ok := updates[key]; ok {
			return strings.TrimSpace(v)
		}
		return strings.TrimSpace(s.getEnv(key, ""))
	}
	if v := eff("ADMIN_PATH"); v != "" {
		if problem := s.adminPathProblem(v); problem != "" {
			return fmt.Errorf("%s；切换通道前请先改后台路径，未保存", problem)
		}
	}
	if v := strings.Trim(eff("API_PATH"), "/"); v != "" {
		for _, hook := range adminReservedHookPaths(s) {
			if adminPathCollides("/"+v, hook) {
				return fmt.Errorf("订阅路径与业务接收路径冲突；切换通道前请先改订阅路径，未保存")
			}
		}
		first := strings.Split(v, "/")[0]
		for _, ws := range adminReservedWSPaths(s) {
			wsFirst := strings.Split(strings.TrimLeft(ws, "/"), "/")[0]
			if first == wsFirst || adminPathCollides("/"+v, ws) {
				return fmt.Errorf("订阅路径与通道路径冲突；切换通道前请先改订阅路径，未保存")
			}
		}
	}
	// The subscription path after this switch (manual, default or
	// derived) must not land on the door: an API_PATH_SEED flip
	// used to walk it onto ADMIN_PATH and the door silently fell
	// back to the default at restart.
	effSub := strings.Trim(eff("API_PATH"), "/")
	if effSub == "" {
		if seeded, _ := subPathSeeded(eff("API_PATH_SEED")); seeded {
			effSub = s.derivedSubPath()
		} else {
			effSub = sDefSub
		}
	}
	if v := eff("ADMIN_PATH"); v != "" && effSub != "" &&
		adminPathCollides(v, "/"+effSub) {
		return fmt.Errorf("订阅路径与后台路径冲突；切换前请先改后台路径或订阅路径，未保存")
	}
	return nil
}

// adminSaveMu serialises whole console saves. Persist alone was
// serialised, but two concurrent saves could still interleave
// read-current -> persist -> apply-toggle so the persisted
// tunnel switch and the live connector ended up inverted and
// never self-healed.
var adminSaveMu sync.Mutex

func (s *runtimeState) adminSave(scope string, form url.Values) (bool, error) {
	return s.adminSaveEpoch(scope, form, nil)
}

// adminSavePlan carries the HTTP save path's response-first
// connector handling. A save that arrives through the
// tunnel must not write relay.want before its own response
// flushes: stopping/restarting the connector first cuts
// the panel connection and the 303 lands on a dead domain
// (502). Persist still happens synchronously; only the
// connector signal is deferred ~1s past the flush, and a
// disruptive (off/restart) deferred signal answers with a
// 200 intermediate page instead of a redirect to the old
// domain. Direct-origin saves keep the synchronous signal
// (their response does not travel the connector, and the
// operator gets immediate effect).
type adminSavePlan struct {
	deferConnector bool
	gen            uint64
	disrupt        bool // deferred signal stops/restarts the connector
	queued         bool // engine rebuild queued behind the claim
	deferred       func()
}

type adminSaveResult struct {
	restart  bool
	disrupt  bool
	queued   bool
	deferred func()
}

// adminSaveConnectorDelay is how long after the response
// flush the deferred connector signal lands: long enough
// for the intermediate page to reach the browser through
// the connector it is about to stop/restart.
var adminSaveConnectorDelay = time.Second

func (s *runtimeState) adminSaveHTTP(scope string, form url.Values, epoch *uint64, deferConnector bool) (adminSaveResult, error) {
	plan := &adminSavePlan{deferConnector: deferConnector}
	restart, err := s.adminSaveEpochPlan(scope, form, epoch, plan)
	return adminSaveResult{
		restart:  restart,
		disrupt:  plan.disrupt,
		queued:   plan.queued,
		deferred: plan.deferred,
	}, err
}

// adminSaveEpoch is adminSave with the caller's session epoch:
// a password change (dropAllSessions) landing while the save
// was being prepared must not let the kicked session's write
// land. The epoch is re-checked immediately before persist.
func (s *runtimeState) adminSaveEpoch(scope string, form url.Values, epoch *uint64) (bool, error) {
	return s.adminSaveEpochPlan(scope, form, epoch, nil)
}

func (s *runtimeState) adminSaveEpochPlan(scope string, form url.Values, epoch *uint64, plan *adminSavePlan) (bool, error) {
	adminSaveMu.Lock()
	defer adminSaveMu.Unlock()
	// Hard-off snapshot before the save: releasing
	// OFFLINE_MODE/TUNNEL_MODE=off hot must produce a relay
	// signal (see the tail), which neither the toggle
	// switch nor driveConnector's launcher-owned early
	// return used to emit.
	hardOffBefore := s.tunnelIntent().offline || reachTunnelModeOff(s)
	if plan != nil && plan.deferConnector {
		plan.gen = s.beginDeferredConnectorDrive()
		defer func() {
			// Hand the window to the caller even on an early
			// validation/persist error, and even when this
			// save recorded nothing: the timer is scheduled
			// after the response flushes, so a signal
			// recorded in the gap (watchdog, reconcile) still
			// lands response-first instead of being dropped
			// with the invalidated earlier timer or cutting
			// the response. The executor closes the window.
			action := s.pendingDeferredConnectorDrive()
			gen := plan.gen
			plan.deferred = func() { s.executeDeferredConnectorDrive(gen) }
			plan.disrupt = action == "off" || action == "restart"
		}()
	}
	// Snapshot node keys before the save: only a real change
	// re-applies the manual form.
	// 隧道开关/凭据/域名也在内：热开隧道后 form（wantConnector/
	// runWS/角色分流）必须重算，否则节点与面板分流失效到重启
	// （bug-hunt P0-6）。applyRelayToggle 只驱动连接器，不重算 form。
	reachKeys := []string{"NODE_TCP", "NODE_UDP",
		"NODE_WS", "NODE_HOST", "NODE_PORT", "DIRECT_ENABLE", "DISGUISE", "TUNNEL_MODE",
		"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST",
		// OFFLINE_MODE alone must drive the connector off now:
		// it used to wait for a restart while the form promised
		// a hard close nothing could override.
		"OFFLINE_MODE",
		// Gate/channel keys rebuild the form on save too: a
		// hot UDP/HY2/channel change used to wait for restart
		// or an unrelated node save (bug-hunt6 team4/18).
		"UDP_GAME", "UDP_MASK", "HY2_OBFS",
		"CHANNEL_MODE", "CHANNEL_PROTOCOL"}
	reachBefore := make(map[string]string, len(reachKeys))
	for _, k := range reachKeys {
		v := s.getEnv(k, "")
		switch k {
		case "NODE_TCP", "NODE_UDP", "NODE_WS":
			v = normNodeSwitch(v)
		}
		reachBefore[k] = v
	}
	updates := make(map[string]string)
	restart := false
	relayOn := s.tunnelRequested()
	// Request fact with every explicit-off spelling honoured:
	// mode=off, OFFLINE, and a stored TUNNEL_ENABLE=0 all mean
	// not requested. The old mode switch treated quick/fixed/on
	// as requested without looking at the explicit enable=0, so
	// clearing the pair pinned TUNNEL_ENABLE=1 and opened a
	// temporary tunnel the operator had explicitly closed.
	wasRequested := s.tunnelIntent().requested
	for _, f := range adminFields(scope) {
		if s.envManaged(f.key) && !relayConsoleKey(f.key) {
			// A constructed UUID clear against a panel-managed
			// identity used to report success and do nothing.
			if f.key == "UUID" && len(form[f.key+"__clear"]) > 0 &&
				form[f.key+"__clear"][0] == "1" {
				return restart, fmt.Errorf("节点身份 UUID 已在面板环境变量里设置，控制台不能清除；请改面板变量后重启，未保存")
			}
			if f.kind == "secret" && len(form[f.key+"__clear"]) > 0 &&
				form[f.key+"__clear"][0] == "1" {
				// Same honesty for every panel-managed
				// secret: a constructed clear used to report
				// success while the panel value stayed live.
				return restart, fmt.Errorf("%s 已在面板环境变量里设置，控制台不能清除；请改面板变量后重启，未保存", f.label)
			}
			continue
		}
		raw, present := form[f.key]
		if !present || len(raw) == 0 {
			continue
		}
		v := strings.TrimSpace(raw[0])
		if f.kind == "secret" && len(form[f.key+"__clear"]) > 0 &&
			form[f.key+"__clear"][0] == "1" {
			if f.key == "UUID" &&
				(s.adminFieldCurrent(f) == "" ||
					isValidUUIDv4(s.adminFieldCurrent(f))) {
				// Identity persists in the state file (.c4):
				// clearing the settings entry only resurrects
				// the same UUID at restart. Refuse honestly;
				// changing identity means filling a new UUID.
				// An invalid stock entry is the exception: it is
				// ignored by identity resolution, so clearing it
				// back to the derived identity is real.
				return restart, fmt.Errorf("节点身份 UUID 不能清除（身份持久保存，清除后重启仍是原身份）；换身份请直接填新 UUID，未保存")
			}
			if v != "" && v != s.adminFieldCurrent(f) {
				return restart, fmt.Errorf("%s 同时勾选清除又填了新值，二选一后重新保存，未保存", f.label)
			}
			// Explicit clear: empty alone means keep, so clearing
			// a secret needs its own unambiguous signal.
			updates[f.key] = ""
			// Alias-spelling stock entries go with it: clearing
			// only the canonical name left HY2_OBFS_PWD /
			// TG_BOT_TOKEN / SUB_TOKEN / ARGO_AUTH sealed on
			// disk, resurrecting the secret (UDP_MASK_KEY
			// immediately, the rest when their tombstone was
			// retired).
			for _, alias := range envAliases[f.key] {
				updates[alias] = ""
			}
			// Grace slots belong to the token they grace:
			// clearing the access token clears them, and
			// clearing a grace token clears its deadline, or a
			// later token inherits a live grace window.
			switch f.key {
			case "ACCESS_TOKEN":
				updates["ACCESS_TOKEN_PREV"] = ""
				updates["ACCESS_TOKEN_PREV_UNTIL"] = ""
				updates["ACCESS_TOKEN_PREV2"] = ""
				updates["ACCESS_TOKEN_PREV2_UNTIL"] = ""
			case "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV2":
				updates[f.key+"_UNTIL"] = ""
			}
			if f.restart {
				restart = true
			}
			// Clearing the tunnel secret clears the pair back to
			// the temporary tunnel; it is not an off switch.
			// Forcing relayOn=false here inverted a same-save
			// explicit toggle-on into off.
			continue
		}
		if f.kind == "secret" && v == "" && f.key != "TUNNEL_SECRET" {
			continue // empty means keep the current value
		}
		// Normalise node switches before comparing: the form
		// submits auto/on/off, current is already normalised.
		if f.key == "NODE_TCP" || f.key == "NODE_UDP" || f.key == "NODE_WS" {
			if v != "auto" && v != "on" && v != "off" {
				return restart, fmt.Errorf("%s 取值不合法：%q", f.label, v)
			}
		}
		if v == s.adminFieldCurrent(f) {
			continue // unchanged: never pin, copy or take ownership
		}
		// Strict validation of changed values only. An illegal
		// value rejects the whole save honestly instead of being
		// silently skipped while the panel reports success; an
		// unchanged illegal env value does not block unrelated
		// edits (it was compared equal above and skipped).
		if f.kind == "toggle" && v != "1" && v != "0" {
			return restart, fmt.Errorf("%s 取值不合法：%q", f.label, v)
		}
		if f.kind == "select" {
			ok := false
			for _, opt := range f.options {
				if v == opt {
					ok = true
				}
			}
			if !ok {
				return restart, fmt.Errorf("%s 取值不合法：%q", f.label, v)
			}
		}
		limit := 512
		if f.key == "TUNNEL_SECRET" {
			limit = 4096
		}
		if len(v) > limit || strings.ContainsAny(v, "\r\n\x00") {
			return restart, fmt.Errorf("%s 过长或含非法字符，未保存", f.label)
		}
		switch f.key {
		case "NODE_PORT", "EDGE_PORT", "TLS_PORT", "UDP_PORT":
			if v != "" {
				if p, err := strconv.Atoi(v); err != nil || p < 1 || p > 65535 {
					return restart, fmt.Errorf("%s 须为 1-65535 的数字", f.label)
				}
			}
		case "UUID":
			if v != "" && !isValidUUIDv4(v) {
				return restart, fmt.Errorf("节点身份 UUID 须为 v4 UUID 格式")
			}
		}
		norm, verr := s.validateAdminFieldValue(f, v)
		if verr != nil {
			return restart, verr
		}
		v = norm
		updates[f.key] = v
		if f.restart {
			restart = true
		}
		if f.key == "TUNNEL_ENABLE" {
			relayOn = v == "1"
		}
	}
	// Clearing ACCESS cascades empty grace deadlines into
	// updates; filling a NEW grace token in the same save with
	// a non-empty submitted UNTIL must keep that deadline, not
	// inherit the cascade's empty one.
	for _, slot := range []string{"ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV2"} {
		if updates[slot] != "" && updates[slot+"_UNTIL"] == "" {
			if raw, present := form[slot+"_UNTIL"]; present &&
				len(raw) > 0 && strings.TrimSpace(raw[0]) != "" {
				if _, cascaded := updates[slot+"_UNTIL"]; cascaded {
					delete(updates, slot+"_UNTIL")
				}
			}
		}
	}
	// Stock pair, no ownership marker, saved as-is (G2 P1):
	// the whole-form save submits the configured token+host
	// unchanged, so the change-set loop above skipped both
	// fields -- no marker, no publish, no restart signal --
	// and the connector kept running quick off an environ
	// that never received the settings pair while adopt
	// published the fixed hostname dead. An as-is save of a
	// usable pair is a relay decision: take ownership now.
	// Only the settings-sourced half (or halves) is sealed
	// under the marker; a panel/profile/default half stays
	// owned by its layer (sealing it would adopt a stock
	// copy and pin it against panel rotation, the bugfix4
	// guard), but the effective pair is published either
	// way. Injecting the settings half into updates makes
	// secretChanged/hostChanged below true, which is what
	// writes RELAY_CONSOLE, publishes and signals restart.
	// A complete panel pair (neither half settings-sourced)
	// is not adopted: the environ already carries it.
	relayPublishPair := map[string]string(nil)
	formPairAsIs := false
	if scope == "secret" {
		curSecret := s.configuredRelayValue("TUNNEL_SECRET")
		curHost := s.configuredRelayValue("PUBLIC_HOST")
		formSecret, secretPresent := form["TUNNEL_SECRET"]
		formHost, hostPresent := form["PUBLIC_HOST"]
		clearFlag := func(key string) bool {
			return len(form[key+"__clear"]) > 0 &&
				form[key+"__clear"][0] == "1"
		}
		if secretPresent && hostPresent &&
			len(formSecret) > 0 && len(formHost) > 0 &&
			curSecret != "" && curHost != "" &&
			strings.TrimSpace(formSecret[0]) == curSecret &&
			strings.TrimSpace(formHost[0]) == curHost &&
			!clearFlag("TUNNEL_SECRET") && !clearFlag("PUBLIC_HOST") {
			formPairAsIs = true
		}
		if formPairAsIs && !s.relayConsoleOwned() {
			if host := normalizeRelayHost(curHost); host != "" &&
				!isTempRelayHost(host) {
				settingsSourced := func(key, val string) bool {
					return s.envSourceLayer(key) == "console" &&
						!s.sourceCopyValue(key, val) &&
						!s.buildDefaultCopyValue(key, val)
				}
				secretStock := settingsSourced("TUNNEL_SECRET", curSecret)
				hostStock := settingsSourced("PUBLIC_HOST", curHost)
				if secretStock || hostStock {
					if secretStock {
						updates["TUNNEL_SECRET"] = curSecret
					}
					if hostStock {
						updates["PUBLIC_HOST"] = host
					}
					relayPublishPair = map[string]string{
						"TUNNEL_SECRET": curSecret,
						"PUBLIC_HOST":   host,
					}
				}
			}
		}
	}
	// Clearing TUNNEL_MODE=off in the form while the switch
	// submits the 0 it displayed under mode=off: honour that
	// submitted off. The display suppression (adminFieldCurrent)
	// made the switch compare unchanged, so without this pin
	// clearing the mode alone silently revived a stored
	// TUNNEL_ENABLE=1 (or a pair/NODE_WS-derived request) the
	// form had just shown as off. Choosing quick/fixed instead
	// is itself an on-decision and keeps the existing rules;
	// a constructed save with no switch field at all also
	// keeps them (mode clear resumes the stored switch).
	if scope == "secret" && reachTunnelModeOff(s) {
		if mode, ok := updates["TUNNEL_MODE"]; ok && mode == "" {
			if raw, present := form["TUNNEL_ENABLE"]; present &&
				len(raw) > 0 && strings.TrimSpace(raw[0]) == "0" {
				if _, toggled := updates["TUNNEL_ENABLE"]; !toggled {
					updates["TUNNEL_ENABLE"] = "0"
					relayOn = false
				}
			}
		}
	}
	// Relay ownership is taken only by a real relay change: an
	// unrelated save while the tunnel is on must not write
	// RELAY_CONSOLE or mirror the credential/hostname into
	// settings (after which panel-variable changes stop working).
	_, relayToggled := updates["TUNNEL_ENABLE"]
	_, secretChanged := updates["TUNNEL_SECRET"]
	_, hostChanged := updates["PUBLIC_HOST"]
	relayRestart := secretChanged || hostChanged
	if _, modeChosen := updates["TUNNEL_MODE"]; relayToggled && relayOn && !modeChosen && reachTunnelModeOff(s) {
		// TUNNEL_MODE=off from the panel environment: an
		// explicit console toggle-on is the escape hatch,
		// recorded as a
		// console-owned empty tombstone that wins over env. An
		// explicit TUNNEL_MODE in this same save (e.g. fixed)
		// must never be overwritten by the tombstone.
		updates["TUNNEL_MODE"] = ""
	}
	_, modeChanged := updates["TUNNEL_MODE"]
	// A mode-only change is a relay decision too: without the
	// marker the non-empty mode was stripped by the next
	// unrelated save and the panel mode resurrected (console
	// off silently reopening). Newly-owned guards still refuse
	// to adopt untouched stock secret/host/enable entries.
	relaySaved := relayToggled || relayRestart || modeChanged
	if mode, ok := updates["TUNNEL_MODE"]; ok &&
		(mode == "quick" || mode == "fixed") && !relayToggled &&
		(strings.TrimSpace(s.getEnv("TUNNEL_ENABLE", "")) == "" ||
			s.envSourceLayer("TUNNEL_ENABLE") == "default") {
		// Choosing a tunnel mode is choosing the tunnel on.
		// On variants where the mode alone does not derive a
		// request, quick alone saved a switch that stayed
		// off; pin the explicit on-state (an explicit toggle
		// in the same save, or a stored explicit 0, still wins:
		// pinning over enable=0 was the latent-resurrection bug).
		updates["TUNNEL_ENABLE"] = "1"
		relayOn = true
		relayToggled = true
		relaySaved = true
	}
	if secretChanged || hostChanged {
		// Token and fixed domain are a pair: exactly one set is a
		// dead tunnel that looks configured (token alone never
		// publishes a host, domain alone is ignored by the quick
		// tunnel). Reject the save with the way out spelled.
		effSecret := s.configuredRelayValue("TUNNEL_SECRET")
		if v, ok := updates["TUNNEL_SECRET"]; ok {
			effSecret = v
		}
		effHost := s.configuredRelayValue("PUBLIC_HOST")
		if v, ok := updates["PUBLIC_HOST"]; ok {
			effHost = v
		}
		if (effSecret == "") != (effHost == "") {
			// Clearing one half clears the pair: the field
			// hint promises "clear = back to temporary
			// tunnel", so rejecting the whole save for the
			// still-filled other half contradicted it.
			// Filling only one half from empty still rejects.
			switch {
			case effSecret == "" && updates["TUNNEL_SECRET"] == "" &&
				secretChanged && !hostChanged:
				updates["PUBLIC_HOST"] = ""
				hostChanged = true
				relayRestart = true
				relaySaved = true
			case effHost == "" && updates["PUBLIC_HOST"] == "" &&
				hostChanged && !secretChanged:
				updates["TUNNEL_SECRET"] = ""
				secretChanged = true
				relayRestart = true
				relaySaved = true
			default:
				return restart, fmt.Errorf("隧道令牌与固定域名须成对填写（固定隧道两个都填；临时隧道两个都清空）")
			}
		}
	}
	// Pair cleared back to the temporary tunnel: a tunnel that
	// was requested only by the pair (derived switch, no explicit
	// TUNNEL_ENABLE) stays on as quick -- pin the on-state instead
	// of letting the request evaporate with the credential. A
	// fixed mode with no pair left auto-downgrades to quick
	// instead of rejecting the clear.
	{
		effSecret := s.configuredRelayValue("TUNNEL_SECRET")
		if v, ok := updates["TUNNEL_SECRET"]; ok {
			effSecret = v
		}
		effHost := s.configuredRelayValue("PUBLIC_HOST")
		if v, ok := updates["PUBLIC_HOST"]; ok {
			effHost = v
		}
		pairCleared := secretChanged && hostChanged &&
			effSecret == "" && effHost == ""
		if pairCleared {
			if _, modeChosen := updates["TUNNEL_MODE"]; !modeChosen &&
				strings.EqualFold(strings.TrimSpace(s.getEnv("TUNNEL_MODE", "")), "fixed") {
				updates["TUNNEL_MODE"] = "quick"
			}
			explicitOff := false
			switch strings.ToLower(strings.TrimSpace(updates["TUNNEL_MODE"])) {
			case "off", "none", "disabled":
				explicitOff = true
			}
			if envTruthy(updates["OFFLINE_MODE"]) {
				explicitOff = true
			}
			if wasRequested && !relayToggled && !explicitOff {
				updates["TUNNEL_ENABLE"] = "1"
				relayOn = true
				relayToggled = true
				relaySaved = true
			}
		}
		// Explicit fixed mode needs the pair in the same save.
		if mode, ok := updates["TUNNEL_MODE"]; ok && mode == "fixed" &&
			(effSecret == "" || effHost == "") {
			return restart, fmt.Errorf("隧道模式 fixed 须与隧道令牌+固定域名成对填写；临时隧道请选 quick 或清空令牌与域名")
		}
		// Mirror image (G2 P1): quick must not coexist with a
		// credential pair. The connector ignores the pair
		// under quick and runs a temporary tunnel, while the
		// configured fixed hostname still reads as the live
		// entrance -- the dead-domain loop. Reject with the
		// way out spelled instead of auto-clearing the pair:
		// silently deleting a credential the operator may
		// still need (防误删) is worse than one refused save.
		// Triggered by selecting quick, by touching the relay
		// fields under an effective quick, or by an as-is
		// whole-form save that submits quick+pair; an
		// unrelated constructed save without relay fields is
		// not blocked by stock residue, and a save that turns
		// the tunnel explicitly off is never blocked either.
		effMode := strings.ToLower(strings.TrimSpace(s.getEnv("TUNNEL_MODE", "")))
		if v, ok := updates["TUNNEL_MODE"]; ok {
			effMode = strings.ToLower(strings.TrimSpace(v))
		}
		quickSelected := false
		if raw, present := form["TUNNEL_MODE"]; present && len(raw) > 0 &&
			strings.EqualFold(strings.TrimSpace(raw[0]), "quick") {
			quickSelected = true
		}
		relayTouched := modeChanged || secretChanged || hostChanged ||
			formPairAsIs || (relayToggled && relayOn)
		turningOff := updates["TUNNEL_ENABLE"] == "0" ||
			envTruthy(updates["OFFLINE_MODE"])
		if scope == "secret" && effMode == "quick" &&
			(effSecret != "" || effHost != "") &&
			(quickSelected || relayTouched) && !turningOff {
			return restart, fmt.Errorf("隧道模式 quick（临时域名）不能与隧道令牌/固定域名同时保存：要用临时隧道请先清空令牌与固定域名再选 quick；要用固定域名请选 fixed 或留空。未保存，凭据不会被自动清除")
		}
	}
	// OFFLINE_MODE console decision also clears the DISABLE_ARGO
	// alias spelling in settings, or a stock alias entry keeps the
	// tunnel hard-off after the operator cleared the field.
	if v, ok := updates["OFFLINE_MODE"]; ok {
		updates["DISABLE_ARGO"] = v
		restart = true
	}
	if relaySaved {
		updates["RELAY_CONSOLE"] = "1"
	}
	// Console ownership for the notification and token families,
	// taken only on a real change to those fields.
	rotationTouched, rotationBodyTouched := false, false
	for k := range updates {
		if notifyConsoleKey(k) {
			updates["NOTIFY_CONSOLE"] = "1"
		}
		if rotationKey(k) {
			rotationTouched = true
			if k != "ACCESS_TOKEN_PREV_UNTIL" &&
				k != "ACCESS_TOKEN_PREV2_UNTIL" {
				rotationBodyTouched = true
			}
		}
	}
	if rotationTouched && (rotationBodyTouched || !s.rotationEscape(nil, nil)) {
		updates["ACCESS_TOKEN_ROTATED"] = "1"
		// Record the panel token this console decision
		// overrides, so only a genuinely fresh panel token
		// can later hand ownership back. An UNTIL-only edit
		// while an escape is pending is NOT a takeover: it
		// must not re-record the fresh panel fingerprint and
		// silently cancel the operator's panel-side reclaim;
		// the persist escape path retires the set instead.
		if panel := s.panelAccessToken(); panel != "" {
			updates["ACCESS_TOKEN_PANEL_FP"] = tokenFingerprint(panel)
		} else {
			updates["ACCESS_TOKEN_PANEL_FP"] = "-"
		}
	}
	{
		eff := func(key string) string {
			if v, ok := updates[key]; ok {
				return v
			}
			return s.adminFieldValue(adminField{key: key})
		}
		seen := map[string]string{}
		for _, k := range []string{"ACCESS_TOKEN", "ACCESS_TOKEN_PREV",
			"ACCESS_TOKEN_PREV2", "HONEYPOT_TOKEN"} {
			v := eff(k)
			if v == "" {
				continue
			}
			if other, dup := seen[v]; dup {
				// Only a duplicate this save touches refuses:
				// untouched stock duplicates must not block
				// unrelated edits forever.
				_, touchedK := updates[k]
				_, touchedOther := updates[other]
				if touchedK || touchedOther {
					return restart, fmt.Errorf("诱饵凭据与订阅令牌（含宽限旧令牌）不能相同（%s 与 %s 相同则诱饵不触发或旧令牌重新生效），未保存", other, k)
				}
			}
			seen[v] = k
			// All four token fields refuse a burned credential:
			// re-arming it as a grace token resurrects it, and
			// re-arming it as the decoy hands the cat a known
			// trigger. Only a value this save actually changed
			// is judged; an untouched stock entry does not block
			// unrelated edits.
			if tokenBurned(s, v) {
				if _, changed := updates[k]; changed {
					return restart, fmt.Errorf("该凭据已被安全轮换烧掉，不能再设回订阅令牌/宽限令牌/诱饵凭据，请换一个新令牌，未保存")
				}
				// Extending only the grace deadline resurrects a
				// burned grace token just as surely as re-typing
				// it: the paired UNTIL change is judged too.
				if _, untilChanged := updates[k+"_UNTIL"]; untilChanged &&
					(k == "ACCESS_TOKEN_PREV" || k == "ACCESS_TOKEN_PREV2") {
					return restart, fmt.Errorf("该宽限令牌已被安全轮换烧掉，延长宽限截止会让它重新生效，未保存；请换一个新令牌")
				}
			}
		}
	}
	// A channel switch must not walk the configured door or
	// subscription path into a collision: refuse the save here
	// instead of silently falling back to the default door/path
	// afterwards. (Reserved paths cover inactive channels too,
	// so this also catches pre-existing stock collisions.)
	for _, switchKey := range []string{"CHANNEL_MODE",
		"CHANNEL_PROTOCOL", "SEED_MODE", "API_PATH_SEED"} {
		if _, changed := updates[switchKey]; changed {
			if err := s.channelSwitchCollision(updates); err != nil {
				return restart, err
			}
			break
		}
	}
	if epoch != nil && adminState.epochNow() != *epoch {
		return restart, fmt.Errorf("会话已失效（口令已被修改），未保存；请重新登录")
	}
	if len(updates) > 0 {
		if err := s.persistAdminSettings(updates); err != nil {
			return restart, err
		}
	} else if err := s.cleanSettingsIfContaminated(); err != nil {
		return restart, err
	}
	for _, k := range []string{"SIM_PLAYERS", "SIM_LEVEL", "SIM_MAX", "SIM_TZ"} {
		if _, ok := updates[k]; ok {
			s.syncSimPlayersMarker()
			break
		}
	}
	for _, k := range []string{"NOTIFY_ON", "NOTIFY_TOKEN", "NOTIFY_CHAT", "NOTIFY_API"} {
		if _, ok := updates[k]; ok {
			// Hot enable / credential change: force a fresh card
			// to the (possibly new) destination and make sure
			// the watcher is running, instead of waiting for a
			// restart that may never come. A rename alone does
			// not re-send the full secret card.
			s.mu.Lock()
			s.tgForceNotify = true
			s.tgForceAt = time.Now()
			s.mu.Unlock()
			s.startTelegramNotify()
			break
		}
	}
	if relaySaved {
		if len(relayPublishPair) > 0 {
			// As-is stock-pair takeover: publish the
			// effective pair even when only the
			// settings-sourced half was sealed into
			// updates (the other half is panel/profile
			// owned and must reach the connector without
			// being copied into settings).
			publish := make(map[string]string, len(updates)+2)
			for k, v := range updates {
				publish[k] = v
			}
			for k, v := range relayPublishPair {
				publish[k] = v
			}
			publishRelayEnv(publish)
		} else {
			publishRelayEnv(updates)
		}
	} else if _, ok := updates["CDN_PROTOCOL"]; ok {
		// A transport-only save is not a relay decision (no
		// ownership marker), but the connector reads
		// CDN_PROTOCOL from the environ at cf_start: publish
		// it now so the next connector restart uses it,
		// instead of waiting for a process restart replay.
		// publishRelayEnv only mirrors its listed keys, and
		// relaySaved=false means updates carries no relay
		// change to mirror alongside.
		publishRelayEnv(updates)
	}
	reachChanged := false
	for _, key := range reachKeys {
		if v, ok := updates[key]; ok && v != reachBefore[key] {
			reachChanged = true
			break
		}
	}
	// Manual-save heal: a save with no reach change (the
	// unchanged-field skip above leaves relayToggled and
	// reachChanged both false) used to apply nothing, so
	// pressing 保存/应用 over a warming/stopped/download/
	// refused/hard-failed connector signalled nothing and
	// the card sat dead until the watchdog ladder -- or
	// forever for terminal hard failures. When the form
	// wants a connector that is not up (a hard verdict
	// outranks a stale up flag), the tail below re-applies
	// the form unconditionally and driveConnector's manual
	// heal signals on/restart. No tunnel intent (explicit
	// or hard off, NODE_WS off with no request) derives
	// wantConnector=false and never misfires; a live tunnel
	// is not bounced by an unrelated save.
	healApply, healSignal := false, false
	if deriveForm(s.currentFormInput()).wantConnector {
		reason := s.linkFailure()
		s.mu.RLock()
		up := s.tunnelUp
		s.mu.RUnlock()
		healApply = !up || hardLinkFailure(reason)
		healSignal = healApply && connectorHealSignalReason(reason)
	}
	// Relay signal decision, including the hard-off release
	// transition: OFFLINE_MODE/TUNNEL_MODE=off cleared hot
	// while the tunnel is wanted used to produce no signal
	// at all (no toggle change, and driveConnector treats a
	// requested tunnel as launcher-owned), so the connector
	// stayed off until a restart. Release writes "on"
	// directly -- through the same response-first deferral
	// when this save arrived via the tunnel. An explicit
	// TUNNEL_ENABLE=0 still wins: then nothing is requested
	// and the form wants no connector.
	relayAction, relayActionRestart, relayActionSet := false, false, false
	switch {
	case relayToggled && !relayOn:
		relayAction, relayActionSet = false, true
	case relayRestart && s.tunnelRequested():
		// Token/host edited while the relay is (now) requested:
		// restart the connector in place with the new values.
		relayAction, relayActionRestart, relayActionSet = true, true, true
	case relayToggled:
		relayAction, relayActionSet = relayOn, true
	}
	hardOffAfter := s.tunnelIntent().offline || reachTunnelModeOff(s)
	if hardOffBefore && !hardOffAfter && !relayActionSet &&
		(s.tunnelIntent().requested ||
			deriveForm(s.currentFormInput()).wantConnector) {
		relayAction, relayActionSet = true, true
	}
	if (relayActionSet || reachChanged || healSignal) &&
		(plan == nil || !plan.deferConnector) {
		// Synchronous save taking over the connector state:
		// cancel any pending deferred signal from an earlier
		// tunnel-origin save so its timer cannot re-drive
		// (or re-restart) after this save already landed. A
		// heal save whose verdict signals nothing (empty/
		// unknown) does not cancel: the pending signal is
		// still the only rescue in flight.
		s.cancelDeferredConnectorDrive()
	}
	if relayActionSet {
		s.applyRelayToggle(relayAction, relayActionRestart)
	}
	if _, ok := updates["NODE_HOST"]; ok {
		// Drop the cached detected address so clearing the manual
		// value re-probes instead of keeping the old manual host.
		s.mu.Lock()
		s.serverIP = ""
		s.mu.Unlock()
	}
	outcome := rebuildNone
	if reachChanged || healApply {
		// Suppress the heal signal when this save already
		// signalled on/restart itself (toggle, credential,
		// hard-off release): one press, one signal. The
		// form still re-applies either way. A tunnel-origin
		// heal records its restart in the deferred slot, so
		// the response flushes before the connector it
		// arrived through is restarted (plan.disrupt then
		// answers the intermediate page, never a redirect
		// back to the moving domain).
		_, outcome = s.applyFormOutcomeHeal(true,
			relayActionSet && relayAction)
		s.refreshSubscription()
	}
	for _, key := range []string{"NODE_HOST", "NODE_PORT", "UDP_LAX", "AS_TAG",
		"CHANNEL_MODE", "CHANNEL_PROTOCOL", "ACCESS_TOKEN"} {
		if _, ok := updates[key]; ok {
			// Synchronous: the redirect lands back on the
			// console copy row, which must not show the
			// pre-save node list while an async refresh runs.
			s.refreshSubscription()
			break
		}
	}
	if outcome == rebuildQueued && plan != nil {
		// The rebuild claim was busy: a coalesced retry will
		// build the latest form. Answer queued, not saved=1,
		// and do not hold the response for the build.
		plan.queued = true
	}
	if outcome == rebuildFailed {
		// Settings persisted, engine did not switch: say so
		// instead of the old false saved=1. The form was
		// rolled back to what the engine actually runs and
		// the periodic reconcile retries on the ladder; any
		// deferred connector signal still executes after
		// this error response flushes.
		return restart, fmt.Errorf("设置已保存，但引擎重建失败，节点仍按上一配置运行（状态卡已标注）；稍后刷新确认，仍异常请重启节点")
	}
	return restart, nil
}

// channelRebuildRetry coalesces a channel/direct rebuild that
// found the rebuild slot busy: one pending retry per state waits
// for the slot and rebuilds with the then-current configuration,
// instead of dropping the change until restart or the next save.
var channelRebuildRetryMu sync.Mutex
var channelRebuildPending = map[*runtimeState]bool{}
var channelRebuildInterval = 500 * time.Millisecond
var channelRebuildTries = 600
var channelRebuildFn = func(s *runtimeState) {
	// The caller holds the engine-rebuild claim; release it here
	// (the deleted tunnel-rebuild chain used to). The resident
	// inbound set comes from the current form at build time.
	defer func() {
		s.mu.Lock()
		s.engineRebuildBusy = false
		s.mu.Unlock()
	}()
	if s.reachStopped() {
		return
	}
	s.syncArgoInboundLive()
	if err := s.startEmbeddedEngine(); err != nil {
		debugf("channel engine rebuild failed: %v", err)
		return
	}
	s.refreshSubscription()
}

func scheduleChannelRebuildRetry(s *runtimeState) {
	channelRebuildRetryMu.Lock()
	if channelRebuildPending[s] {
		channelRebuildRetryMu.Unlock()
		return
	}
	channelRebuildPending[s] = true
	channelRebuildRetryMu.Unlock()
	go func() {
		defer func() {
			channelRebuildRetryMu.Lock()
			delete(channelRebuildPending, s)
			channelRebuildRetryMu.Unlock()
		}()
		// Bounded wait (~5 minutes at the default interval): a
		// rebuild slot stuck longer than that is a wedged
		// engine, and the next save/refresh reconciles anyway.
		for i := 0; i < channelRebuildTries; i++ {
			time.Sleep(channelRebuildInterval)
			if s.claimEngineRebuild() {
				channelRebuildFn(s)
				return
			}
		}
		// Exhausted: say so where the operator looks (engine
		// error surface + console log) instead of silently
		// leaving the old inbound set behind new nodes.
		r := s.reach()
		r.mu.Lock()
		r.engineErr = "rebuild-exhausted"
		r.mu.Unlock()
		consoleLogPush("[warn] 通道重建等待超时，引擎仍是旧通道集合；请稍后重新保存或重启")
	}()
}
