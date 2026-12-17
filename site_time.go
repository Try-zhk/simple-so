package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
)

// ---------------------------------------------------------------------------
// Driftline live state: uptime, lobby sessions and the score store
//
// The cover is a small realtime shooter game server. Its observable
// state has
// to behave like one: uptime grows from boot, the lobby count follows
// game sessions still inside their TTL plus joined presence sockets, and
// submitted scores persist across restarts in the deployment's state
// directory as driftline.json. A fresh deployment has an empty leaderboard:
// no seeded scores, because invented pilots would be checkable against the
// file on disk.
// ---------------------------------------------------------------------------

const (
	driftlineCapacity    = 32
	driftlineSessionTTL  = 45 * time.Second
	driftlineScoreKeep   = 100
	driftlineScoreRate   = 6
	driftlineScoreWindow = time.Minute
	driftlineStateFile   = "driftline.json"
	// driftlineSessionCookie names one lobby browser. The game page issues
	// it, status polls and score submissions present it back, and the
	// lobby count keys on it -- so two browsers behind one address are
	// two pilots, and one browser polling is still one.
	driftlineSessionCookie = "driftline_session"
	// driftlineSessionTable bounds the session table itself. The room
	// cap is 32; the table holds a few rooms' worth of recently seen
	// sessions so expiry, not eviction, is the normal way out.
	driftlineSessionTable = 4 * driftlineCapacity
)

// scoreEntry is one leaderboard row, in the JSON shape every form of the
// game serves and stores: {"name": ..., "score": ..., "at": ...}.
type scoreEntry struct {
	Name  string `json:"name"`
	Score int    `json:"score"`
	At    int64  `json:"at"`
}

// driftlineState is the mutable cover state. It is created lazily so a
// runtimeState that never ran the full boot (unit tests, a failed start)
// still answers the cover routes with a coherent, empty game.
type driftlineState struct {
	mu         sync.Mutex
	started    time.Time
	scores     []scoreEntry
	loadedPath string
	// loadedDir is the directory loadedPath was built from, so
	// ensureLoaded's steady state is a string compare under the
	// lock instead of a filepath.Join allocation on every
	// driftState call -- several per cover request.
	loadedDir string
	sessions  map[string]time.Time
	// udpSessions counts Driftline UDP game clients (join/heartbeat
	// on the game port) by source address, same TTL as web sessions,
	// so the UDP reply and the HTTP health count the same pilots.
	udpSessions map[string]time.Time
	scoreHits   map[string][]time.Time
	// joinedSockets counts held sockets: presence
	// (/api/presence, presenceReserveBudget) plus relay
	// (/ws, relayReserve, the relaySockets subset).
	joinedSockets int
	// relaySockets is the subset of joinedSockets admitted through
	// relayReserve: relay (/ws) clients with no lobby session of
	// their own. They count for admission only (relayCountLocked,
	// countForAdmissionLocked), never in the displayed pilot
	// count: a relay socket is not a lobby pilot, and painting
	// relay clients as pilots would make the lobby number track
	// relay traffic. Presence sockets are the rest
	// (joinedSockets-relaySockets); their browsers hold lobby
	// sessions, so they are not added on top of the session count.
	relaySockets int
	// presenceKeys refcounts presence sockets by lobby session
	// key: one browser with many tabs is one pilot, however
	// many sockets it holds. presenceAnon counts keyless
	// sockets (each its own pilot). presenceIPs caps sockets
	// per client address so one source cannot spend the whole
	// socket budget.
	presenceKeys map[string]int
	presenceIPs  map[string]int
	presenceAnon int
	// presenceIPKeys refcounts distinct presence keys per
	// client address, and presenceAnonIPs keyless sockets per
	// address: one source holding 24 distinct keys (or keyless
	// sockets) used to spend the whole non-reserve room and
	// refuse every later legitimate session. Distinct pilots
	// per address are capped like homepage creation is.
	presenceIPKeys  map[string]map[string]int
	presenceAnonIPs map[string]int
	// distinctHits bounds distinct pilot creations per
	// address per minute across BOTH faces (homepage
	// admitHomeSession and presenceReserveBudget charge
	// the same table): two independent buckets stacked
	// to 16 from one address, plus the capped UDP join
	// contribution that filled the non-reserve room.
	distinctHits distinctCreationRate
	// scorePersistMu serialises board file writes, which now
	// happen outside mu (a double fsync under mu stalled
	// sessions, presence and relay admission on a slow panel
	// disk). scoreGen/scorePersistedGen stop an older snapshot
	// landing after a newer one and regressing the file.
	scorePersistMu    sync.Mutex
	scoreGen          int64
	scorePersistedGen int64
	// loadedDirs remembers directories already merged, so
	// switching state dir back and forth cannot re-merge (and
	// duplicate) the same board.
	loadedDirs map[string]bool
	// loadPending marks directories whose board could not be
	// read for a transient reason (not missing, not corrupt):
	// ensureLoaded retries instead of marking them loaded, and
	// persistLocked refuses to overwrite a board it never read.
	loadPending map[string]bool
	// sim is the ambient-pilot (bot warm-up) state, advanced
	// lazily by snapshot(); nil until first read.
	sim *simState
}

// driftState returns the cover state, creating it on first use and loading
// the persisted scores once the state directory is known.
func (s *runtimeState) driftState() *driftlineState {
	s.driftMu.Lock()
	if s.drift == nil {
		s.drift = &driftlineState{
			started:   time.Now(),
			sessions:  make(map[string]time.Time),
			scoreHits: make(map[string][]time.Time),
		}
	}
	st := s.drift
	s.driftMu.Unlock()
	st.ensureLoaded(s.runtimeDir)
	return st
}

// initDriftline marks the real boot: uptime counts from here and the score
// store is loaded before the first request can arrive.
func (s *runtimeState) initDriftline() {
	st := s.driftState()
	st.mu.Lock()
	st.started = time.Now()
	if st.sim != nil {
		// In-process restart clears the room and the
		// cold-start grace, but not the bot score budget:
		// nil-ing the whole sim reset the 24/day cap and
		// the 20-minute spacing on every restart.
		st.sim.bots = nil
		st.sim.started = st.started
		st.sim.lastTick = st.started
		st.sim.ou = 0
	}
	st.mu.Unlock()
	cfg := s.simConfig()
	if cfg.enabled {
		logf("INFO", "driftline: ambient pilots on (level=%s, tz=%s)", cfg.level, cfg.loc)
	} else {
		logf("INFO", "driftline: ambient pilots off")
	}
}

// ensureLoaded reads driftline.json from the state directory, once per
// directory. Scores already held in memory are merged in rather than
// dropped, so a state directory that only becomes known after the first
// submission cannot erase it. A missing or unreadable file is an empty
// leaderboard, not an error: the game must still serve.
func (st *driftlineState) ensureLoaded(dir string) {
	if dir == "" {
		return
	}
	// Fast path: already loaded for this directory. Taking
	// scorePersistMu first made every driftState reader
	// (status/health/rooms/presence/UDP/score) queue behind
	// an in-flight board fsync even though nothing needed
	// loading -- the head-of-line block the out-of-mu write
	// was meant to remove, back through another lock. The
	// check is read-only under mu and releases it before
	// the persistMu path, so the lock order below is intact.
	st.mu.Lock()
	loaded := st.loadedDir == dir
	st.mu.Unlock()
	if loaded {
		return
	}
	// scorePersistMu before mu, the one lock order every
	// board writer follows: addScoreState snapshots under mu,
	// releases it, then writes under scorePersistMu, so the
	// load-time persist here cannot interleave with (or be
	// overwritten by) an older in-flight snapshot.
	st.scorePersistMu.Lock()
	defer st.scorePersistMu.Unlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.loadedDir == dir {
		return
	}
	path := filepath.Join(dir, driftlineStateFile)
	if st.loadedDirs == nil {
		st.loadedDirs = map[string]bool{}
	}
	if st.loadedDirs[dir] {
		st.loadedPath = path
		st.loadedDir = dir
		return // already merged once; never duplicate the board
	}
	// Not marked loaded yet: a transient read error below must
	// stay retryable. Marking first (the old shape) turned one
	// failed read into an empty board that the next save then
	// persisted over the unread original.
	markLoaded := func() {
		st.loadedPath = path
		st.loadedDir = dir
		st.loadedDirs[dir] = true
		delete(st.loadPending, dir)
	}
	markPending := func() {
		if st.loadPending == nil {
			st.loadPending = map[string]bool{}
		}
		st.loadPending[dir] = true
		// loadedDir stays unset/different so the next
		// driftState call retries the read.
		if st.loadedDir == dir {
			st.loadedDir = ""
		}
	}
	// State files are owner-only like their neighbours; an older
	// install may have created the board group-writable. Only a
	// regular file itself: chmod follows symlinks, and a planted
	// link must not retarget the permission change.
	chmodScoreFile0600(path)
	// quarantine moves a corrupt copy aside (.bad-<unix>, with a
	// counter so two corruptions in one second cannot overwrite
	// each other's evidence) instead of letting the next save
	// destroy it.
	quarantine := func(target string) {
		base := target + ".bad-" +
			strconv.FormatInt(time.Now().Unix(), 10)
		bad := base
		for i := 1; ; i++ {
			if _, serr := os.Stat(bad); os.IsNotExist(serr) {
				break
			}
			bad = base + "-" + strconv.Itoa(i)
		}
		if rerr := os.Rename(target, bad); rerr == nil {
			chmodScoreFile0600(bad)
		}
	}
	raw, err := readScoreFile(path)
	if err == errScoreBoardTooLarge {
		// Oversize is corrupt, not transient: fall through to
		// the quarantine + .bak path below with no rows.
		raw, err = nil, nil
	} else if err != nil {
		if !os.IsNotExist(err) {
			markPending() // transient: retry, never overwrite
			return
		}
		// A surviving .bak is the last saved board; only a
		// truly fresh deployment writes the empty board. A
		// corrupt .bak is quarantined first -- writing the
		// empty board over it used to destroy the only
		// recovery copy before anyone looked at it. A .bak
		// that exists but cannot be read right now is
		// transient, not corrupt: keep it and retry.
		bak, berr := readScoreFile(path + ".bak")
		switch {
		case berr == nil:
			if rows, ok := parseScoreBoard(bak); ok {
				st.mergeScoresLocked(rows)
				markLoaded()
				_ = st.persistLocked(dir)
				return
			}
			quarantine(path + ".bak")
		case berr == errScoreBoardTooLarge:
			quarantine(path + ".bak")
		case !os.IsNotExist(berr):
			markPending()
			return
		}
		markLoaded()
		_ = st.persistLocked(dir)
		return
	}
	rows, ok := parseScoreBoard(raw)
	if !ok {
		// Corrupt board: quarantine the original (.bad-<unix>)
		// so the first save cannot overwrite the only recovery
		// copy, then fall back to .bak. The About page promises
		// exactly this; the engine used to silently start empty
		// and overwrite the evidence. A corrupt .bak gets the
		// same treatment, not a silent overwrite on first save.
		quarantine(path)
		bak, berr := readScoreFile(path + ".bak")
		switch {
		case berr == nil:
			if brows, bok := parseScoreBoard(bak); bok {
				st.mergeScoresLocked(brows)
				markLoaded()
				_ = st.persistLocked(dir)
				return
			}
			quarantine(path + ".bak")
		case berr == errScoreBoardTooLarge:
			quarantine(path + ".bak")
		case !os.IsNotExist(berr):
			markPending()
			return
		}
		markLoaded()
		return
	}
	st.mergeScoresLocked(rows)
	markLoaded()
}

// driftlineBoardMaxBytes bounds a board file read: 100 kept
// rows marshal to a few KiB, so 256 KiB is generous headroom
// for hand-edited boards while a pre-placed multi-MB file
// cannot be read whole (and parsed row by row, holding mu)
// at startup on a 128 MB box. Oversize reads as corrupt:
// quarantined, .bak tried, evidence kept.
const driftlineBoardMaxBytes = 256 << 10

var errScoreBoardTooLarge = &scoreBoardTooLargeError{}

type scoreBoardTooLargeError struct{}

func (*scoreBoardTooLargeError) Error() string { return "score board too large" }

// chmodScoreFile0600 tightens a board file to owner-only
// without following a symlink to its target.
func chmodScoreFile0600(path string) {
	if st, err := os.Lstat(path); err == nil &&
		st.Mode().IsRegular() {
		_ = os.Chmod(path, 0600)
	}
}

func readScoreFile(path string) ([]byte, error) {
	// Stat before open, open non-blocking: a FIFO planted at
	// the board path used to wedge ensureLoaded (and with it
	// every driftState reader) in os.Open forever, waiting
	// for a writer that never comes.
	if st, err := os.Stat(path); err != nil {
		return nil, err
	} else if !st.Mode().IsRegular() {
		return nil, &os.PathError{Op: "open", Path: path,
			Err: os.ErrInvalid}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil ||
		!st.Mode().IsRegular() {
		return nil, &os.PathError{Op: "open", Path: path,
			Err: os.ErrInvalid}
	}
	raw, err := io.ReadAll(io.LimitReader(f, driftlineBoardMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > driftlineBoardMaxBytes {
		return nil, errScoreBoardTooLarge
	}
	return raw, nil
}

// parseScoreBoard parses driftline.json tolerantly per row: a
// float score, a string score or one malformed row must not
// discard the whole board (a single 123.5 used to zero it).
// ok=false only when the document shape itself is unusable.
func parseScoreBoard(raw []byte) ([]scoreEntry, bool) {
	if len(raw) > driftlineBoardMaxBytes {
		return nil, false
	}
	var doc struct {
		Scores []json.RawMessage `json:"scores"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		// Accept a bare array too (older/hand-edited boards).
		var arr []json.RawMessage
		if json.Unmarshal(raw, &arr) != nil {
			return nil, false
		}
		doc.Scores = arr
	}
	// {}, {"scores":null} and null are an empty board, not
	// corruption: they used to quarantine and roll back to
	// .bak (or pending on other faces) for a hand-edited
	// empty object. A wrong-typed scores field still fails
	// the unmarshal above and quarantines.
	rows := make([]scoreEntry, 0, len(doc.Scores))
	for _, rawRow := range doc.Scores {
		var row struct {
			Name  interface{} `json:"name"`
			Score interface{} `json:"score"`
			At    interface{} `json:"at"`
		}
		if json.Unmarshal(rawRow, &row) != nil {
			continue
		}
		name, _ := row.Name.(string)
		score, sok := scoreNumber(row.Score)
		if !sok {
			continue
		}
		at, _ := scoreNumber(row.At)
		// Timestamp clamp: a future or negative stamp is not
		// history the board can sort or display honestly.
		if at < 0 {
			at = 0
		}
		if now := time.Now().Unix(); int64(at) > now {
			at = int(now)
		}
		rows = append(rows, scoreEntry{
			Name:  sanitizeScoreName(name),
			Score: clampScore(score),
			At:    int64(at),
		})
		// Bounded selection: a hand-amplified board must not
		// materialise every row before the 100-row trim.
		// Periodically keep only the current top rows; the
		// final merge sorts and trims exactly.
		if len(rows) >= 1024 {
			sort.SliceStable(rows, func(i, j int) bool {
				if rows[i].Score != rows[j].Score {
					return rows[i].Score > rows[j].Score
				}
				return rows[i].At < rows[j].At
			})
			rows = rows[:driftlineScoreKeep]
		}
	}
	return rows, true
}

func scoreNumber(v interface{}) (int, bool) {
	switch n := v.(type) {
	case float64:
		if n > 1e15 {
			return 1000000, true
		}
		if n < -1e15 {
			return 0, true
		}
		return int(n), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err != nil {
			return 0, false
		}
		return scoreNumber(f)
	case nil:
		return 0, true
	}
	return 0, false
}

// mergeScoresLocked adds rows beyond the copies already held
// (exact name/score/at, counted with multiplicity), so a
// directory switch or a .bak restore can never duplicate
// entries -- while legitimate duplicate rows (same pilot,
// same score, same second, submitted twice) survive a
// restart instead of collapsing to one. Caller holds st.mu.
func (st *driftlineState) mergeScoresLocked(rows []scoreEntry) {
	held := make(map[scoreEntry]int, len(st.scores))
	for _, e := range st.scores {
		held[e]++
	}
	for _, e := range rows {
		if held[e] > 0 {
			held[e]--
			continue
		}
		st.scores = append(st.scores, e)
	}
	st.sortScoresLocked()
}

// sortScoresLocked orders the board best-first and trims it to the kept
// size. Caller holds st.mu.
func (st *driftlineState) sortScoresLocked() {
	sort.SliceStable(st.scores, func(i, j int) bool {
		if st.scores[i].Score != st.scores[j].Score {
			return st.scores[i].Score > st.scores[j].Score
		}
		return st.scores[i].At < st.scores[j].At
	})
	if len(st.scores) > driftlineScoreKeep {
		st.scores = st.scores[:driftlineScoreKeep]
	}
}

// scoresSnapshot returns up to limit rows, best first.
func (st *driftlineState) scoresSnapshot(limit int) []scoreEntry {
	st.mu.Lock()
	defer st.mu.Unlock()
	n := len(st.scores)
	if limit >= 0 && n > limit {
		n = limit
	}
	out := make([]scoreEntry, n)
	copy(out, st.scores[:n])
	return out
}

func (st *driftlineState) scoreCount() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.scores)
}

// addScore records one score and persists the board, reporting whether
// the board reached disk. Persistence is best-effort: a read-only state
// directory still gets a working game for the life of the process, just
// not across a restart -- but the caller logs the failure, so the two
// cases never look the same on the console. An empty dir is in-memory
// operation by design (unit tests, a state directory not yet known),
// not a write failure.
func (st *driftlineState) addScore(dir, name string, score int) (scoreEntry, bool) {
	return st.addScoreAt(dir, name, score, time.Now().Unix())
}

// addScoreAt records a score with its real event time: a bot
// that departed during a catch-up window used to be stamped
// with the batch time, so a whole catch-up landed as one
// identical timestamp.
func (st *driftlineState) addScoreAt(dir, name string, score int, at int64) (scoreEntry, bool) {
	entry, _, persisted := st.addScoreState(dir, name, score, at)
	return entry, persisted
}

// addScoreState is addScoreAt with the save state split:
// saved = the entry is on the board (memory), persisted =
// saved and the board reached disk. A trimmed-off entry is
// neither; a read-only state directory is saved only.
func (st *driftlineState) addScoreState(dir, name string, score int, at int64) (scoreEntry, bool, bool) {
	if dir != "" {
		// Never write over a readable board this state
		// has not read: a caller that skipped driftState
		// used to overwrite the on-disk board with only
		// its own in-memory rows. Peek first: a missing
		// or corrupt board keeps the old write path
		// (trimmed scores still write nothing), a
		// readable one is merged via ensureLoaded, and
		// loadPending still refuses the write below.
		st.mu.Lock()
		loaded := st.loadedDir == dir || st.loadedDirs[dir]
		st.mu.Unlock()
		if !loaded {
			if raw, err := readScoreFile(filepath.Join(
				dir, driftlineStateFile)); err == nil {
				if rows, ok := parseScoreBoard(raw); ok &&
					len(rows) > 0 {
					st.ensureLoaded(dir)
				}
			}
		}
	}
	if at <= 0 || at > time.Now().Unix() {
		at = time.Now().Unix()
	}
	entry := scoreEntry{Name: name, Score: clampScore(score), At: at}
	st.mu.Lock()
	before := 0
	for _, e := range st.scores {
		if e == entry {
			before++
		}
	}
	st.scores = append(st.scores, entry)
	st.sortScoresLocked()
	after := 0
	for _, e := range st.scores {
		if e == entry {
			after++
		}
	}
	saved := after > before
	if !saved {
		// Trimmed straight off a full board: the board is
		// byte-identical to before, so there is nothing to
		// write. The old shape rewrote and double-fsynced
		// the whole board (under mu) for a no-op, and the
		// caller then logged a store failure for it.
		st.mu.Unlock()
		return entry, false, false
	}
	if dir == "" {
		st.mu.Unlock()
		return entry, true, true // in-memory by design
	}
	if st.loadPending[dir] {
		st.mu.Unlock()
		return entry, true, false // never overwrite an unread board
	}
	raw := st.marshalScoresLocked()
	st.scoreGen++
	gen := st.scoreGen
	st.mu.Unlock()
	if raw == nil {
		return entry, true, false
	}
	// File IO outside mu: sessions, presence and relay
	// admission no longer queue behind a slow disk's fsyncs.
	// scorePersistMu + the generation check keep snapshots
	// landing in order.
	st.scorePersistMu.Lock()
	defer st.scorePersistMu.Unlock()
	if gen <= st.scorePersistedGen {
		return entry, true, true // a newer board already landed
	}
	if !writeScoreBoard(dir, raw) {
		return entry, true, false
	}
	st.scorePersistedGen = gen
	st.mu.Lock()
	st.notePersistedLocked(dir)
	st.mu.Unlock()
	return entry, true, true
}

// marshalScoresLocked renders the board file bytes. Caller
// holds st.mu; nil on marshal failure (unreachable for this
// shape, but never write a partial board).
func (st *driftlineState) marshalScoresLocked() []byte {
	scores := st.scores
	if scores == nil {
		scores = []scoreEntry{}
	}
	raw, err := json.Marshal(struct {
		Scores []scoreEntry `json:"scores"`
	}{Scores: scores})
	if err != nil {
		return nil
	}
	return append(raw, '\n')
}

// notePersistedLocked records a successful board write.
// Caller holds st.mu.
func (st *driftlineState) notePersistedLocked(dir string) {
	st.loadedPath = filepath.Join(dir, driftlineStateFile)
	st.loadedDir = dir
	if st.loadedDirs == nil {
		st.loadedDirs = map[string]bool{}
	}
	st.loadedDirs[dir] = true
}

// persistLocked writes the board atomically: a sibling temp file renamed
// over driftline.json, so a crash mid-write leaves the previous board.
// It reports whether the board is on disk afterwards; an empty dir
// counts as persisted (in-memory operation, see addScore). Caller holds
// st.mu and scorePersistMu (the ensureLoaded load path; submissions
// write outside mu via addScoreState).
func (st *driftlineState) persistLocked(dir string) bool {
	if dir == "" {
		return true
	}
	if st.loadPending[dir] {
		return false // never overwrite a board we failed to read
	}
	raw := st.marshalScoresLocked()
	if raw == nil || !writeScoreBoard(dir, raw) {
		return false
	}
	st.scoreGen++
	st.scorePersistedGen = st.scoreGen
	st.notePersistedLocked(dir)
	return true
}

// writeScoreBoard lands raw as driftline.json plus its .bak
// mirror, each via a unique O_EXCL temp file renamed over the
// target (a fixed .tmp-<pid> name followed a pre-planted
// symlink and collided between writers). fsync before rename:
// without it a power loss could rename an empty/partial file
// over the good board. A failed .bak does not un-save the
// main file. No st.mu is held here.
var scoreBakWarnAt atomic.Int64

func writeScoreBoard(dir string, raw []byte) bool {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return false
	}
	path := filepath.Join(dir, driftlineStateFile)
	write := func(target string) bool {
		f, err := os.CreateTemp(dir, ".driftline-*.tmp")
		if err != nil {
			return false
		}
		tmp := f.Name()
		if _, err := f.Write(raw); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return false
		}
		if err := f.Chmod(0600); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return false
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return false
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(tmp)
			return false
		}
		if err := os.Rename(tmp, target); err != nil {
			_ = os.Remove(tmp)
			return false
		}
		return true
	}
	if !write(path) {
		return false
	}
	if !write(path + ".bak") {
		// Main landed, recovery mirror did not: say so
		// (throttled) instead of reporting plain success
		// while the .bak silently rots.
		now := time.Now().Unix()
		if last := scoreBakWarnAt.Load(); now-last >= 60 &&
			scoreBakWarnAt.CompareAndSwap(last, now) {
			consoleLogPush("[warn] 排行榜备份副本写入失败，主文件已落盘")
		}
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return true
}

// touchSession records lobby presence for one session key. The key is
// the driftline_session cookie when the browser presents one and the
// client address otherwise (see sessionKey in core.go). Only loading
// the game page creates a session; status polls and score submissions are
// refresh-only on both their cookie and address keys, so a lone API
// probe -- cookie or not -- never invents a pilot.
func (st *driftlineState) touchSession(key string, create bool) {
	if key == "" {
		return
	}
	now := time.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.sessions == nil {
		// Bare state (tests, a future caller that skips
		// driftState): assignment to a nil map panicked,
		// and the presence ping goroutine has no recover.
		st.sessions = map[string]time.Time{}
	}
	if seen, ok := st.sessions[key]; ok && now.Sub(seen) > driftlineSessionTTL {
		// Expired is expired: a refresh-only touch (status poll,
		// score) must not revive a session past its TTL just
		// because playersOnline has not purged it yet -- that
		// invented a pilot from a lone API probe. A creating
		// touch (game page load, live presence socket) is a real
		// visit and starts a fresh session below.
		delete(st.sessions, key)
		ok = false
		if !create {
			return
		}
		if !st.admitSessionLocked(now) {
			return
		}
	} else if !ok {
		if !create {
			return
		}
		if !st.admitSessionLocked(now) {
			return
		}
	}
	st.sessions[key] = now
}

// forgetSession drops one presence entry outright. The game page uses
// it to retire the address-keyed entry once the browser presents the
// cookie its first load was issued, so the handover never counts one
// browser as two pilots.
func (st *driftlineState) forgetSession(key string) {
	if key == "" {
		return
	}
	st.mu.Lock()
	delete(st.sessions, key)
	st.mu.Unlock()
}

// admitSessionLocked bounds the session table before a new key is
// admitted: expired entries are swept, and a table still full of
// live entries refuses the newcomer instead of evicting the
// oldest. Evict-oldest let a client rotating forged cookies push
// legitimate pilots out of the table one by one; refusal only
// costs the newcomer its lobby count until entries expire (the
// page itself still serves, and the relay gate caps what lobby
// sessions can block -- see relayReserve). Caller holds st.mu.
func (st *driftlineState) admitSessionLocked(now time.Time) bool {
	if len(st.sessions) >= driftlineSessionTable {
		for k, seen := range st.sessions {
			if now.Sub(seen) > driftlineSessionTTL {
				delete(st.sessions, k)
			}
		}
	}
	return len(st.sessions) < driftlineSessionTable
}

// socketJoined/socketLeft are the keyless socket accounting
// pair, kept for tests and any caller without a session key;
// production presence goes through presenceReserveBudget and
// relay through relayReserve.
func (st *driftlineState) socketJoined() {
	st.mu.Lock()
	st.joinedSockets++
	st.presenceAnon++
	st.mu.Unlock()
}

func (st *driftlineState) socketLeft() {
	st.mu.Lock()
	if st.joinedSockets > 0 {
		st.joinedSockets--
	}
	if st.presenceAnon > 0 {
		st.presenceAnon--
	}
	st.mu.Unlock()
}

// relayReserve atomically checks room capacity and counts one
// relay (/ws) socket, reporting whether it was admitted. Relay
// clients hold no lobby session, so without this gate they
// bypassed the capacity every other form enforces (presence
// reserve, retired session cap). The gate is admission-only:
// relay sockets are not displayed as lobby pilots (see
// countLocked). The caller that splices
// a relay socket must close it when this returns false and call
// relayLeft exactly once for every admitted socket.
func (st *driftlineState) relayReserve() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	// Presence sockets are unauthenticated and cheap: they must
	// not be able to fill the room and 503 the relay node for
	// real clients. Lobby sessions are just as cheap -- a valid
	// shaped cookie costs nothing to forge, and the game page
	// creates a session for it -- and UDP joins are cheaper
	// still. So the relay gate caps the combined unauthenticated
	// contribution (sessions + UDP) at capacity-reserve: forged
	// sessions and multi-address UDP joins can fill the lobby
	// display, but relayReserveSlots relay sockets always get
	// in. Only relay sockets themselves count past the cap.
	if st.relayCountLocked(time.Now()) >= driftlineCapacity {
		return false
	}
	st.joinedSockets++
	st.relaySockets++
	return true
}

// relayCountLocked is the relay gate's view: relay sockets plus
// the unauthenticated lobby (sessions + UDP) capped at
// capacity-relayReserveSlots. Caller holds st.mu.
func (st *driftlineState) relayCountLocked(now time.Time) int {
	unauth := 0
	for k, seen := range st.sessions {
		if now.Sub(seen) > driftlineSessionTTL {
			delete(st.sessions, k)
			continue
		}
		unauth++
	}
	for k, seen := range st.udpSessions {
		if now.Sub(seen) > driftlineSessionTTL {
			delete(st.udpSessions, k)
			continue
		}
		unauth++
	}
	if cap := driftlineCapacity - relayReserveSlots; unauth > cap {
		unauth = cap
	}
	return unauth + st.relaySockets
}

func (st *driftlineState) relayLeft() {
	st.mu.Lock()
	if st.joinedSockets > 0 {
		st.joinedSockets--
	}
	if st.relaySockets > 0 {
		st.relaySockets--
	}
	st.mu.Unlock()
}

// playersOnline is the human lobby count every form of the game
// reports, capped at the room capacity the status document
// advertises: game sessions seen inside the TTL (keyed by distinct
// session cookie, else by client; API polls and score submissions
// only refresh a session the game page created), joined presence
// sockets still held, and UDP game clients that joined or
// heartbeated inside the TTL. Relay (/ws) sockets never count
// here -- they are not lobby pilots -- though admission still
// charges them against the room (countForAdmissionLocked). Held
// frontend connections as such do not count: parallel connections
// from one browser are one pilot, however many sockets they hold
// open. Ambient bots are added on top by snapshot(), which
// reports the human/bot split alongside the total.
func (st *driftlineState) playersOnline() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.playersOnlineLocked(time.Now())
}

// playersOnlineLocked is playersOnline with st.mu held.
func (st *driftlineState) playersOnlineLocked(now time.Time) int {
	return st.countLocked(now, true)
}

// countLocked is the union count. Presence contributes distinct
// session keys (multi-tab browsers count once) plus keyless
// sockets; with includePresence=false it is the relay gate's
// view (see relayReserve).
func (st *driftlineState) countLocked(now time.Time, includePresence bool) int {
	sessions := 0
	for k, seen := range st.sessions {
		if now.Sub(seen) > driftlineSessionTTL {
			delete(st.sessions, k)
			continue
		}
		sessions++
	}
	udp := 0
	for k, seen := range st.udpSessions {
		if now.Sub(seen) > driftlineSessionTTL {
			delete(st.udpSessions, k)
			continue
		}
		udp++
	}
	// Union, not max over everything and not a plain sum:
	// presence sockets belong to browsers that hold (or are just
	// creating) a lobby session, so that pair contributes
	// max(sessions, distinct presence keys). UDP clients hold no
	// lobby session, so each is a distinct pilot added on top.
	// Relay sockets are excluded: this is the displayed count,
	// and relay clients are not lobby pilots. Admission keeps
	// charging them (countForAdmissionLocked).
	n := sessions
	if includePresence {
		presence := len(st.presenceKeys) + st.presenceAnon
		if presence > n {
			n = presence
		}
	}
	// Display caps the spoofable UDP contribution at the
	// same reserve size admission does: 32 forged joins
	// (32 packets per TTL) used to paint the spectate page
	// full while admission still let everyone in -- display
	// and admission contradicting each other is itself the
	// tell. Real UDP pilots past the cap still get replies;
	// only the unauthenticated display contribution stops.
	if udp > relayReserveSlots {
		udp = relayReserveSlots
	}
	n += udp
	if n > driftlineCapacity {
		n = driftlineCapacity
	}
	return n
}

// countForAdmissionLocked is the admission count for new
// sessions: like the displayed countLocked, plus relay sockets
// (admission charges every held socket against the room even
// though the display never paints relay clients as pilots), and
// with the UDP contribution capped at the relay reserve size: UDP sources are spoofable and a join costs
// one packet per TTL, so 24 forged joins used to refuse
// every legitimate new web session while the room sat empty.
// The displayed count stays the honest union; admission
// simply refuses to let the cheapest signal spend the room.
func (st *driftlineState) countForAdmissionLocked(now time.Time) int {
	sessions := 0
	for k, seen := range st.sessions {
		if now.Sub(seen) > driftlineSessionTTL {
			delete(st.sessions, k)
			continue
		}
		sessions++
	}
	udp := 0
	for k, seen := range st.udpSessions {
		if now.Sub(seen) > driftlineSessionTTL {
			delete(st.udpSessions, k)
			continue
		}
		udp++
	}
	if udp > relayReserveSlots {
		udp = relayReserveSlots
	}
	n := sessions
	if presence := len(st.presenceKeys) + st.presenceAnon; presence > n {
		n = presence
	}
	n += udp + st.relaySockets
	if n > driftlineCapacity {
		n = driftlineCapacity
	}
	return n
}

// sessionLiveLocked reports a live lobby session for key.
// Caller holds st.mu.
func (st *driftlineState) sessionLiveLocked(key string, now time.Time) bool {
	seen, ok := st.sessions[key]
	return ok && now.Sub(seen) <= driftlineSessionTTL
}

// udpJoin registers (or refreshes) one UDP game client in the
// lobby count. The table is bounded like the session table; a
// flood of distinct sources evicts nobody, it just stops counting
// new ones until entries expire.
func (st *driftlineState) udpJoin(addr string, now time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.udpSessions == nil {
		st.udpSessions = make(map[string]time.Time)
	}
	if _, ok := st.udpSessions[addr]; !ok && len(st.udpSessions) >= driftlineSessionTable {
		// Sweep expired before refusing: a table full of stale
		// entries used to lock legitimate new clients out until
		// some other surface happened to purge it.
		for k, seen := range st.udpSessions {
			if now.Sub(seen) > driftlineSessionTTL {
				delete(st.udpSessions, k)
			}
		}
		if len(st.udpSessions) >= driftlineSessionTable {
			return
		}
	}
	st.udpSessions[addr] = now
}

// validSessionID reports whether id has the shape this server issues:
// 16 random bytes, lowercase hex. Anything else presented as the
// session cookie is ignored (and replaced on the game page), so a cookie
// value can never become an unbounded or markup-bearing session key.
func validSessionID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// newSessionID mints one session cookie value, or "" when the system
// random source fails -- the caller then keys the session by client
// address and sets no cookie, which is the pre-cookie behaviour.
func newSessionID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

// sessionCookieFromRequest reads a valid driftline_session value from
// the Cookie header, or "" when there is none. Pairs are
// semicolon-separated; a duplicate Cookie header was joined with ", "
// by the parser, so a leading comma on a pair is tolerated. Only the
// strict issued shape is accepted (see validSessionID).
func sessionCookieFromRequest(req *requestHead) string {
	if req == nil {
		return ""
	}
	// Pairs are scanned in place: Split allocated a slice per status
	// poll and game-page load for substrings of a header already held.
	cookie := req.headers["cookie"]
	for cookie != "" {
		var pair string
		if idx := strings.IndexByte(cookie, ';'); idx >= 0 {
			pair, cookie = cookie[:idx], cookie[idx+1:]
		} else {
			pair, cookie = cookie, ""
		}
		name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(strings.TrimPrefix(name, ",")) != driftlineSessionCookie {
			continue
		}
		if value = strings.TrimSpace(value); validSessionID(value) {
			return value
		}
	}
	return ""
}

// sessionSetCookie is the Set-Cookie value issuing id: a session cookie
// for the whole site, not readable from script (the client never needs
// it -- the browser presents it on the status poll by itself).
func sessionSetCookie(id string) string {
	return driftlineSessionCookie + "=" + id + "; Path=/; HttpOnly; SameSite=Lax"
}

// driftlineRoom is one lobby room in the status document.
type driftlineRoom struct {
	Name     string `json:"name"`
	Players  int    `json:"players"`
	Capacity int    `json:"capacity"`
}

// driftlineStatus is the /api/status document, field order included: every
// form of the game emits the same shape.
type driftlineStatus struct {
	Game          string          `json:"game"`
	Version       string          `json:"version"`
	UptimeS       int64           `json:"uptime_s"`
	PlayersOnline int             `json:"players_online"`
	Humans        int             `json:"humans"`
	AmbientBots   int             `json:"ambient_bots"`
	Capacity      int             `json:"capacity"`
	Rooms         []driftlineRoom `json:"rooms"`
	AssetPack     string          `json:"asset_pack"`
}

// statusValues is the live part of the status document -- lobby
// count and uptime -- read under one lock hold. status() built the
// whole struct (rooms slice included) and the JSON encoder then
// reflected over it, per poll; the append builders below spell the
// same document from these two numbers.
func (s *runtimeState) statusValues() (players int, uptime int64) {
	snap, uptime := s.snapshotValues()
	return snap.players, uptime
}

// snapshotValues is statusValues with the full room breakdown:
// one snapshot feeds health, status, rooms and the UDP reply, so
// the surfaces cannot disagree.
func (s *runtimeState) snapshotValues() (simSnapshot, int64) {
	st := s.driftState()
	now := time.Now()
	snap := s.snapshot(now)
	st.mu.Lock()
	uptime := int64(now.Sub(st.started).Seconds())
	st.mu.Unlock()
	if uptime < 0 {
		uptime = 0
	}
	return snap, uptime
}

// appendStatusFields appends the status document's fields (no
// braces), in driftlineStatus's field order.
func appendRoomsList(b []byte, rooms []driftlineRoom) []byte {
	b = append(b, '[')
	for i, r := range rooms {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, `{"name":"`...)
		b = append(b, r.Name...)
		b = append(b, `","players":`...)
		b = strconv.AppendInt(b, int64(r.Players), 10)
		b = append(b, `,"capacity":`...)
		b = strconv.AppendInt(b, int64(r.Capacity), 10)
		b = append(b, '}')
	}
	return append(b, ']')
}

func appendStatusFields(b []byte, snap simSnapshot, uptime int64) []byte {
	b = append(b, `"game":"driftline","version":"1.0","uptime_s":`...)
	b = strconv.AppendInt(b, uptime, 10)
	b = append(b, `,"players_online":`...)
	b = strconv.AppendInt(b, int64(snap.players), 10)
	// The split is part of the document, not a footnote: the
	// total is humans + ambient bots (snapshot keeps the three
	// in balance), so no reader has to guess how much of the
	// lobby is bot warm-up.
	b = append(b, `,"humans":`...)
	b = strconv.AppendInt(b, int64(snap.humans), 10)
	b = append(b, `,"ambient_bots":`...)
	b = strconv.AppendInt(b, int64(snap.bots), 10)
	b = append(b, `,"capacity":`...)
	b = strconv.AppendInt(b, driftlineCapacity, 10)
	b = append(b, `,"rooms":`...)
	b = appendRoomsList(b, snap.rooms)
	return append(b, `,"asset_pack":"driftline-assets-1.0"`...)
}

func appendStatusJSON(b []byte, snap simSnapshot, uptime int64) []byte {
	b = append(b, '{')
	b = appendStatusFields(b, snap, uptime)
	return append(b, '}')
}

func appendRoomsJSON(b []byte, snap simSnapshot) []byte {
	b = append(b, `{"rooms":`...)
	b = appendRoomsList(b, snap.rooms)
	return append(b, '}')
}

// appendScoresJSON appends the /api/leaderboard document straight
// from the board under the lock: the snapshot copy it replaces
// allocated the whole 20-row slice (864 B with the encoder,
// measured) to spell rows the lock already guards. An empty board
// is [], never null, as the snapshot's non-nil slice spelled it.
func (st *driftlineState) appendScoresJSON(b []byte, limit int) []byte {
	st.mu.Lock()
	defer st.mu.Unlock()
	n := len(st.scores)
	if limit >= 0 && n > limit {
		n = limit
	}
	b = append(b, `{"scores":[`...)
	for i := 0; i < n; i++ {
		e := st.scores[i]
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, `{"name":`...)
		b = appendJSONString(b, e.Name)
		b = append(b, `,"score":`...)
		b = strconv.AppendInt(b, int64(e.Score), 10)
		b = append(b, `,"at":`...)
		b = strconv.AppendInt(b, e.At, 10)
		b = append(b, '}')
	}
	return append(b, `]}`...)
}

// status builds the current status document from live state.
func (s *runtimeState) status() driftlineStatus {
	snap, uptime := s.snapshotValues()
	return driftlineStatus{
		Game:          "driftline",
		Version:       "1.0",
		UptimeS:       uptime,
		PlayersOnline: snap.players,
		Humans:        snap.humans,
		AmbientBots:   snap.bots,
		Capacity:      driftlineCapacity,
		Rooms:         snap.rooms,
		AssetPack:     "driftline-assets-1.0",
	}
}

// sanitizeScoreName strips control characters (newlines included), trims
// surrounding space and caps the name at 24 runes. An empty result is the
// default pilot name.
func sanitizeScoreName(raw string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, raw)
	cleaned = strings.TrimSpace(cleaned)
	if runes := []rune(cleaned); len(runes) > 24 {
		cleaned = strings.TrimSpace(string(runes[:24]))
	}
	if cleaned == "" {
		return "pilot"
	}
	return cleaned
}

// clampScore bounds a score to the range the game can produce.
func clampScore(score int) int {
	if score < 0 {
		return 0
	}
	if score > 1000000 {
		return 1000000
	}
	return score
}
