package main

// Driftline game site: the public face on both the direct front
// door and the tunnel origin (one mux, one state). Everything
// shown is real: online = browsers that joined a lobby room
// (cookie + TTL, refreshed by the status poll; merely fetching
// the homepage counts nobody), rooms are joinable and
// counted from those sessions, uptime is the process uptime
// (same source as healthz), and the leaderboard is submitted
// scores persisted to disk, empty on a fresh install. No
// simulated pilots, no traffic or byte figures, and nothing
// about the engine behind the site.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	gameCookieName = "player_session"
	gameSessionTTL = 45 * time.Second
	gameSessionCap = 128
	// gameScoresFile is the previous-generation leaderboard
	// name; the board now lives in scores-<suffix>.json and
	// this name is only read once, migrated, and removed.
	gameScoresFile   = "leaderboard.json"
	legacyScoresFile = "preview-scores.dat"
	gameScoresKeep   = 100
	gameDistinctMax  = 8 // new sessions per client address per minute
	gameScoreMax     = 6 // score submissions per client address per minute
)

// Previous-generation branded names, assembled at runtime so
// the literals never sit in the binary.
var (
	legacyGameCookie = legacyName("drift", "line_session")
	prevScoresFile   = legacyName("drift", "line-scores.json")
)

var gameRooms = []struct {
	Name     string
	Capacity int
}{
	{"arena-1", 16},
	{"arena-2", 8},
	{"arena-3", 8},
}

type scoreEntry struct {
	Name  string `json:"name"`
	Score int    `json:"score"`
	At    int64  `json:"at"`
}

type gameSession struct {
	room int
	seen time.Time
}

type gameState struct {
	mu           sync.Mutex
	sessions     map[string]gameSession
	scores       []scoreEntry
	loaded       bool
	distinctHits map[string][]time.Time
	scoreHits    map[string][]time.Time
	// suffix is this deployment's scores-file suffix, injected
	// by engine.gameState from the variant salt; scoresSuffix
	// is the suffix of the scores file actually discovered or
	// persisted, reused so the name is stable across restarts
	// (and even across a salt change) once a file exists.
	suffix       string
	scoresSuffix string
}

func (e *engine) gameState() *gameState {
	e.gameOnce.Do(func() {
		e.game = &gameState{
			sessions:     map[string]gameSession{},
			distinctHits: map[string][]time.Time{},
			scoreHits:    map[string][]time.Time{},
			suffix:       e.fileSuffixFor("scores"),
		}
	})
	return e.game
}

func (e *engine) uptimeSec() int {
	if e.startedAt.IsZero() {
		return 0
	}
	if s := int(time.Since(e.startedAt).Seconds()); s > 0 {
		return s
	}
	return 0
}

// clientAddrKey is only a rate-limit/distinct key. The CDN
// client-IP header is preferred when present; on the direct face
// a forged value can only dilute the caller's own limits, with
// capacity and table caps still bounding the total.
func clientAddrKey(r *http.Request) string {
	if cf := strings.TrimSpace(r.Header.Get("Cf-Connecting-Ip")); cf != "" {
		return cf
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func validGameCookie(v string) bool {
	if len(v) != 32 {
		return false
	}
	for _, c := range v {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// sweepLocked drops expired sessions. Caller holds g.mu.
func (g *gameState) sweepLocked(now time.Time) {
	for id, s := range g.sessions {
		if now.Sub(s.seen) > gameSessionTTL {
			delete(g.sessions, id)
		}
	}
}

// roomCountsLocked counts live sessions per room. Caller holds
// g.mu and has swept.
func (g *gameState) roomCountsLocked() []int {
	counts := make([]int, len(gameRooms))
	for _, s := range g.sessions {
		if s.room >= 0 && s.room < len(counts) {
			counts[s.room]++
		}
	}
	return counts
}

// hitLocked records one event in a per-address minute window and
// reports whether it is within the limit. Caller holds g.mu.
func hitLocked(table map[string][]time.Time, key string, now time.Time, max int) bool {
	cutoff := now.Add(-time.Minute)
	hits := table[key][:0]
	for _, t := range table[key] {
		if t.After(cutoff) {
			hits = append(hits, t)
		}
	}
	if len(hits) >= max {
		table[key] = hits
		return false
	}
	table[key] = append(hits, now)
	if len(table) > 4096 {
		for k, v := range table {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > time.Hour {
				delete(table, k)
			}
		}
	}
	return true
}

// admit registers or refreshes a lobby session in a room.
// Returns counted=false when admission limits apply (the page
// still serves normally, the visitor just is not counted), and
// full=true when the target room has no seat.
func (g *gameState) admit(id, addr string, room int, now time.Time) (counted, full bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepLocked(now)
	if s, ok := g.sessions[id]; ok {
		if s.room == room {
			s.seen = now
			g.sessions[id] = s
			return true, false
		}
		if g.roomCountsLocked()[room] >= gameRooms[room].Capacity {
			return true, true // stays in the old room, still counted
		}
		s.room, s.seen = room, now
		g.sessions[id] = s
		return true, false
	}
	if g.roomCountsLocked()[room] >= gameRooms[room].Capacity {
		return false, true
	}
	if len(g.sessions) >= gameSessionCap {
		return false, false
	}
	if !hitLocked(g.distinctHits, addr, now, gameDistinctMax) {
		return false, false
	}
	g.sessions[id] = gameSession{room: room, seen: now}
	return true, false
}

// touch refreshes an existing session only; polling without a
// live session never creates or revives one.
func (g *gameState) touch(id string, now time.Time) {
	if !validGameCookie(id) {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if s, ok := g.sessions[id]; ok && now.Sub(s.seen) <= gameSessionTTL {
		s.seen = now
		g.sessions[id] = s
	}
}

func (g *gameState) sessionRoom(id string, now time.Time) (int, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.sessions[id]
	if !ok || now.Sub(s.seen) > gameSessionTTL {
		return 0, false
	}
	return s.room, true
}

// hasLiveSession reports whether id is a real, unexpired lobby
// session. It is the gate for legacy-cookie migration: only a
// visitor the server already knows keeps their id under the
// new cookie name.
func (g *gameState) hasLiveSession(id string, now time.Time) bool {
	_, ok := g.sessionRoom(id, now)
	return ok
}

type roomJSON struct {
	// ID is the internal join-protocol name (arena-1/2/3);
	// Name is this deployment's display name for the room.
	ID       string `json:"id"`
	Name     string `json:"name"`
	Players  int    `json:"players"`
	Capacity int    `json:"capacity"`
}

// roomNameSchemes are the per-deployment display-name sets for
// the three rooms. The internal ids (and capacities) never
// change, so the join protocol is untouched; only what the
// lobby calls the rooms varies between deployments.
var roomNameSchemes = [][]string{
	{"North Arena", "East Arena", "West Arena"},
	{"Arena A", "Arena B", "Arena C"},
	{"Alpha Arena", "Beta Arena", "Gamma Arena"},
	{"Arena One", "Arena Two", "Arena Three"},
	{"Harbor Arena", "Summit Arena", "Ember Arena"},
	{"Room One", "Room Two", "Room Three"},
}

func (e *engine) roomDisplayNames() []string {
	return roomNameSchemes[e.variantInt("roomscheme", len(roomNameSchemes))]
}

// snapshot is the one count source for status, rooms and the
// server-rendered pages: players_online is the room sum by
// construction. names carries the deployment's room display
// names; the internal id rides along for joins.
func (g *gameState) snapshot(now time.Time, names []string) ([]roomJSON, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepLocked(now)
	counts := g.roomCountsLocked()
	rooms := make([]roomJSON, len(gameRooms))
	online := 0
	for i, rm := range gameRooms {
		name := fmt.Sprintf("Arena %d", i+1)
		if i < len(names) && names[i] != "" {
			name = names[i]
		}
		rooms[i] = roomJSON{ID: rm.Name, Name: name, Players: counts[i], Capacity: rm.Capacity}
		online += counts[i]
	}
	return rooms, online
}

func (e *engine) statusPayload() map[string]any {
	rooms, online := e.gameState().snapshot(time.Now(), e.roomDisplayNames())
	return map[string]any{
		"game": e.variantPick("gamename", []string{
			"arena", "arcade", "shooter",
			"space-arena", "web-arena", "browser-arena",
		}),
		"version": e.variantPick("version", []string{
			"1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7",
		}),
		"uptime_s": e.uptimeSec(), "players_online": online,
		"capacity": 32, "rooms": rooms,
	}
}

// ---------- leaderboard store ----------

// loadScoresLocked reads the board from the first source that
// exists, newest generation first: scores-<suffix>.json (found
// by scanning, so the exact suffix need not be known up
// front), then the previous plain names, then the oldest
// encoded name. A board read from an older name is migrated
// to the suffixed file and the old name removed; a damaged
// file is kept aside as .bad-<unix> and the board starts
// empty, never overwritten in place.
func (g *gameState) loadScoresLocked() {
	if g.loaded {
		return
	}
	g.loaded = true
	type candidate struct {
		path    string
		suffix  string
		encoded bool
		migrate bool
	}
	var cands []candidate
	if path, suffix, found := findVariantFile("scores", "json"); found {
		cands = append(cands, candidate{path: path, suffix: suffix})
	}
	cands = append(cands,
		candidate{path: filepath.Join(stateDir(), gameScoresFile), migrate: true},
		candidate{path: filepath.Join(stateDir(), prevScoresFile), migrate: true},
		candidate{path: filepath.Join(stateDir(), legacyScoresFile), encoded: true, migrate: true},
	)
	for _, cand := range cands {
		raw, err := os.ReadFile(cand.path)
		if os.IsNotExist(err) {
			continue // try the next older name
		}
		if err != nil {
			return
		}
		plain := raw
		if cand.encoded {
			decoded, derr := decodeBlob(raw)
			if derr != nil {
				preserveScoresBad(cand.path)
				return
			}
			plain = decoded
		}
		var scores []scoreEntry
		if json.Unmarshal(plain, &scores) != nil {
			// Keep the damaged file as evidence, start empty.
			preserveScoresBad(cand.path)
			return
		}
		// Owner-only like the other state files: tighten a
		// pre-existing file (older builds wrote 0644) on load,
		// not only on the next write. A migrated source is
		// removed by persistScoresLocked below; tightening it
		// first also covers a failed migration write.
		_ = os.Chmod(cand.path, 0o600)
		sortScores(scores)
		if len(scores) > gameScoresKeep {
			scores = scores[:gameScoresKeep]
		}
		g.scores = scores
		if cand.suffix != "" {
			g.scoresSuffix = cand.suffix
			removeLegacyScoreFiles()
		}
		if cand.migrate {
			g.persistScoresLocked()
		}
		return
	}
	// Fresh install: empty board, no seeds.
}

// preserveScoresBad keeps a damaged scores file aside as
// .bad-<unix>, tightened to owner-only like preserveBadFile
// does for the other state files.
func preserveScoresBad(path string) {
	bad := fmt.Sprintf("%s.bad-%d", path, time.Now().Unix())
	if os.Rename(path, bad) == nil {
		_ = os.Chmod(bad, 0o600)
	}
}

func removeLegacyScoreFiles() {
	for _, name := range []string{gameScoresFile, prevScoresFile, legacyScoresFile} {
		_ = os.Remove(filepath.Join(stateDir(), name))
	}
}

func sortScores(scores []scoreEntry) {
	sort.SliceStable(scores, func(i, j int) bool { return scores[i].Score > scores[j].Score })
}

func (g *gameState) topScores(limit int) []scoreEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.loadScoresLocked()
	out := []scoreEntry{}
	for i, s := range g.scores {
		if i >= limit {
			break
		}
		out = append(out, s)
	}
	return out
}

// persistScoresLocked writes the board atomically as plain
// JSON, owner-only (0600) like the other state files, to
// scores-<suffix>.json. The suffix is the discovered file's
// when one exists (stable across restarts), else this
// deployment's variant suffix. Previous-generation names are
// removed. Caller holds g.mu.
func (g *gameState) persistScoresLocked() bool {
	raw, err := json.MarshalIndent(g.scores, "", "  ")
	if err != nil {
		return false
	}
	suffix := g.scoresSuffix
	if suffix == "" {
		if _, foundSuffix, found := findVariantFile("scores", "json"); found {
			suffix = foundSuffix
		}
	}
	if suffix == "" {
		suffix = g.suffix
	}
	if suffix == "" {
		suffix = randomHex(3)
	}
	g.scoresSuffix = suffix
	path := variantFilePath("scores", "json", suffix)
	tmp := path + ".tmp"
	// Tighten a leftover tmp from an older build before the
	// board lands in it; WriteFile alone would keep its mode.
	_ = os.Chmod(tmp, 0o600)
	if os.WriteFile(tmp, append(raw, '\n'), 0o600) != nil {
		return false
	}
	_ = os.Chmod(tmp, 0o600)
	if os.Rename(tmp, path) != nil {
		_ = os.Remove(tmp)
		return false
	}
	_ = os.Chmod(path, 0o600)
	removeLegacyScoreFiles()
	return true
}

func sanitizeScoreName(name string) string {
	var b []rune
	for _, r := range strings.TrimSpace(name) {
		if unicode.IsControl(r) {
			continue
		}
		b = append(b, r)
		if len(b) >= 24 {
			break
		}
	}
	if len(b) == 0 {
		return "pilot"
	}
	return string(b)
}

// ---------- pages ----------

// lsPrefix is this deployment's localStorage key prefix. The
// script ships with a __LS_PREFIX__ placeholder that
// renderAsset swaps for this value, so stored keys are
// neutral and differ between deployments.
func (e *engine) lsPrefix() string {
	word := e.variantPick("lsword", []string{
		"play", "game", "arena", "pilot", "arcade", "web", "site",
	})
	return word + "-" + e.variantHex("lsprefix", 4) + "-"
}

// renderAsset applies the per-deployment substitutions to a
// static asset body (currently the localStorage prefix).
func (e *engine) renderAsset(body string) string {
	if strings.Contains(body, "__LS_PREFIX__") {
		return strings.ReplaceAll(body, "__LS_PREFIX__", e.lsPrefix())
	}
	return body
}

// assetTagFace is the per-deployment cache tag for a static
// asset on one face (direct vs tunnel origin): the rendered
// content hash salted with the deployment's independent
// variant salt and the face, so the ETag and the ?v= in page
// markup differ on every install, differ between the two
// entrances of the same install, and never derive from the
// identity secrets. The salt never leaves the process; only
// its hash with the body is shown.
func (e *engine) assetTagFace(face, body string) string {
	if face == "" {
		face = "direct"
	}
	sum := sha256.Sum256([]byte(e.variantSalt() + "\x00asset\x00" + face + "\x00" + e.renderAsset(body)))
	return hex.EncodeToString(sum[:])[:12]
}

// assetTag is the direct-face tag (the common case, and what
// page markup on the front door carries).
func (e *engine) assetTag(body string) string {
	return e.assetTagFace("direct", body)
}

func etagMatches(r *http.Request, etag string) bool {
	match := r.Header.Get("If-None-Match")
	if match == "" {
		return false
	}
	for _, cand := range strings.Split(match, ",") {
		cand = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(cand), "W/"))
		if cand == "*" || cand == etag {
			return true
		}
	}
	return false
}

func (e *engine) serveAsset(w http.ResponseWriter, r *http.Request, contentType, body string) {
	rendered := e.renderAsset(body)
	etag := `"` + e.assetTagFace(faceOf(r), rendered) + `"`
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("ETag", etag)
	if etagMatches(r, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(rendered)))
	_, _ = io.WriteString(w, rendered)
}

// themeColor is the deployment's pick from a pool of near-
// identical dark blues for the browser chrome hint.
func (e *engine) themeColor() string {
	return e.variantPick("themecolor", []string{
		"#0e1420", "#0b1220", "#101826",
		"#0d1526", "#0e1a24", "#121420",
	})
}

// emptyBoardText is the deployment's wording for an empty
// leaderboard.
func (e *engine) emptyBoardText() string {
	return e.variantPick("emptyboard", []string{
		"No scores yet. Yours could be first.",
		"No scores on the board yet. Set the first one.",
		"The board is empty. Your score could open it.",
	})
}

func (e *engine) gameHead(face, title string) string {
	links := []string{
		`<a href="/leaderboard">Leaderboard</a>`,
		`<a href="/spectate">Spectate</a>`,
		`<a href="/image-preview">Image Preview</a>`,
		`<a href="/about">About</a>`,
	}
	orders := [][]int{{0, 1, 2, 3}, {0, 2, 1, 3}, {1, 0, 2, 3}, {2, 0, 1, 3}}
	var nav strings.Builder
	nav.WriteString(`<a href="/">Play</a>`)
	for _, i := range orders[e.variantInt("navorder", len(orders))] {
		nav.WriteString(links[i])
	}
	return `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<title>` + html.EscapeString(title) + `</title>` +
		`<meta name="theme-color" content="` + e.themeColor() + `">` +
		`<link rel="icon" href="/favicon.ico">` +
		`<link rel="stylesheet" href="/assets/arena.css?v=` + e.assetTagFace(face, arenaCSS) + `"></head><body>` +
		`<header><h1>Driftline</h1><nav>` + nav.String() + `</nav>`
}

const previewCard = `<section class="card preview"><h2>Image Preview</h2>` +
	`<p class="muted small">Preview and shrink an image. Upload a JPEG, PNG or GIF and get a web-sized preview back. Nothing is stored.</p>` +
	`<form id="previewForm" method="post" action="/preview" enctype="multipart/form-data">` +
	`<input type="file" name="image" accept="image/jpeg,image/png,image/gif" required>` +
	`<button class="primary">Preview</button></form><div id="previewOut"></div></section>` +
	`<script>document.getElementById("previewForm").onsubmit=async function(ev){ev.preventDefault();` +
	`var out=document.getElementById("previewOut");out.textContent="Working…";` +
	`try{var r=await fetch("/preview",{method:"POST",body:new FormData(ev.target)});` +
	`if(!r.ok)throw 0;var b=await r.blob();var u=URL.createObjectURL(b);` +
	`out.innerHTML='<img alt="Preview"><p><a download="preview.jpg">Download preview</a></p>';` +
	`out.querySelector("img").src=u;out.querySelector("a").href=u;}` +
	`catch(e){out.textContent="Could not preview that file."}};</script>`

func boardHTML(scores []scoreEntry, empty string) string {
	if len(scores) == 0 {
		return `<ol class="board"><li>` + html.EscapeString(empty) + `</li></ol>`
	}
	var b strings.Builder
	b.WriteString(`<ol class="board">`)
	for _, s := range scores {
		fmt.Fprintf(&b, `<li><span>%s</span><b>%d</b></li>`, html.EscapeString(s.Name), s.Score)
	}
	b.WriteString(`</ol>`)
	return b.String()
}

// Cookie handling. The lobby cookie is player_session; the
// previous branded name is still recognised, but only for a
// visitor whose session id is live in the server table (a
// real returning pilot): they are migrated to the new name
// with the same id and never lose their seat. A legacy-name
// cookie with an unknown id is treated as an ordinary new
// visitor -- its id is never echoed back in a Set-Cookie, so
// probing with the old name confirms nothing.
func cookieValue(r *http.Request, name string) (string, bool) {
	if c, err := r.Cookie(name); err == nil && validGameCookie(c.Value) {
		return c.Value, true
	}
	return "", false
}

func setGameCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name: gameCookieName, Value: id, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// ensureGameCookie returns the visitor's lobby id, minting and
// setting a fresh cookie when the presented one is missing,
// malformed, or an unknown legacy-name id.
func (e *engine) ensureGameCookie(w http.ResponseWriter, r *http.Request) string {
	if id, ok := cookieValue(r, gameCookieName); ok {
		return id
	}
	if id, ok := cookieValue(r, legacyGameCookie); ok &&
		e.gameState().hasLiveSession(id, time.Now()) {
		setGameCookie(w, id) // migrate the name, keep the seat
		return id
	}
	id := randomHex(16)
	setGameCookie(w, id)
	return id
}

// touchGameCookie refreshes the caller's live session for the
// polling endpoints, migrating a known legacy-name cookie to
// the new name in passing. Unknown ids (either name) create
// nothing and are never echoed.
func (e *engine) touchGameCookie(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	if id, ok := cookieValue(r, gameCookieName); ok {
		e.gameState().touch(id, now)
		return
	}
	if id, ok := cookieValue(r, legacyGameCookie); ok &&
		e.gameState().hasLiveSession(id, now) {
		e.gameState().touch(id, now)
		setGameCookie(w, id)
	}
}

func (e *engine) serveHome(w http.ResponseWriter, r *http.Request) {
	face := faceOf(r)
	g := e.gameState()
	id := e.ensureGameCookie(w, r)
	now := time.Now()
	// Fetching the homepage counts nobody: a pilot is online
	// only after joining a room (the page script joins arena-1
	// on load), and the status poll then keeps the session
	// alive. An existing session is refreshed, never created.
	if _, ok := g.sessionRoom(id, now); ok {
		g.touch(id, now)
	}
	rooms, online := g.snapshot(now, e.roomDisplayNames())
	top := g.topScores(5)
	var roomRows strings.Builder
	for _, rm := range rooms {
		pct := 0
		if rm.Capacity > 0 {
			pct = rm.Players * 100 / rm.Capacity
		}
		fmt.Fprintf(&roomRows, `<div class="room"><span>%s · %d/%d</span><span class="bar2"><i style="width:%d%%"></i></span></div>`,
			rm.Name, rm.Players, rm.Capacity, pct)
	}
	lobbyCard := fmt.Sprintf(`<section class="card"><div class="lobby-head"><h2>Lobby</h2><span class="muted small">%s</span></div>`+
		`<div id="rooms">%s</div><p id="lobbyMsg" class="muted small" role="status" aria-live="polite"></p></section>`,
		e.variantPick("lobbynote", []string{
			"rooms of real pilots", "real pilots, real rooms", "live rooms, live pilots",
		}), roomRows.String())
	topCard := fmt.Sprintf(`<section class="card"><h2>Top pilots</h2><ol id="top"></ol>`+
		`<p class="small"><a href="/leaderboard">Full leaderboard</a></p><noscript>%s</noscript></section>`,
		boardHTML(top, e.emptyBoardText()))
	sideCards := []string{lobbyCard, topCard, previewCard}
	sideOrders := [][]int{{0, 1, 2}, {1, 0, 2}, {0, 2, 1}, {2, 0, 1}}
	var side strings.Builder
	for _, i := range sideOrders[e.variantInt("sideorder", len(sideOrders))] {
		side.WriteString(sideCards[i])
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, `%s
<p>%s</p>
<p class="muted small">%s</p>
<p class="muted small"><span id="online">%d pilots online</span> · <span id="uptime">up %ds</span></p></header>
<main><div class="layout"><div>
<div class="game-shell">
<canvas id="game" width="480" height="640" role="img" aria-label="Driftline game area. Fly with arrow keys, WASD, mouse or touch."></canvas>
<section id="startPanel" class="start-panel" aria-label="Game start menu">
<div class="start-content">
<div class="start-kicker">%s</div>
<div class="start-title">DRIFTLINE</div>
<div class="start-sub">%s</div>
<div class="ship-select" aria-label="Choose your fighter">
<button type="button" data-ship="0" class="active">01 · FALCON</button>
<button type="button" data-ship="1">02 · WRAITH</button>
<button type="button" data-ship="2">03 · TITAN</button>
</div>
<button id="startGame" type="button" class="primary start-launch">▶ &nbsp; INITIATE FLIGHT</button>
<div class="start-hint">MOVE · WASD / ARROWS / TOUCH<br>WEAPONS AUTO-FIRE · Q SKILL · B BOMB · P PAUSE</div>
<div class="start-stats"><span><b>03</b>FIGHTERS</span><span><b>∞</b>WAVES</span><span><b>01</b>MISSION</span></div>
</div>
</section>
<section id="upgradePanel" class="upgrade-panel" aria-label="Choose a combat upgrade" hidden>
<div class="upgrade-content">
<div class="start-kicker">Combat data acquired</div>
<h2>SELECT AN UPGRADE</h2>
<p class="upgrade-sub">Choose one module before the next wave.</p>
<div id="upgradeChoices" class="upgrade-choices"></div>
<p class="upgrade-hint">Tap a module or press 1, 2, or 3</p>
</div>
</section>
</div>
<div class="row"><span>Score: <b id="score">0</b></span>
<span class="muted">Best: <b id="best">0</b></span>
<input id="name" placeholder="pilot name" aria-label="Pilot name" maxlength="24" autocomplete="nickname">
<button id="submit" class="primary">Submit score</button>
<button id="restart">Restart</button>
<button id="pause">Pause</button>
<button id="bomb">Bomb</button>
<button id="style">Style: Pixel</button>
<button id="ship">Ship: Falcon</button>
<button id="skill">Skill</button>
<button id="form">Transform</button>
<button id="sound">Sound: off</button>
<button id="shot">Screenshot</button>
<span id="msg" class="muted" role="status" aria-live="polite"></span></div>
<noscript><p>Driftline needs JavaScript to run.</p></noscript>
</div>
<div class="side">
%s
</div></div></main>
<script src="/assets/arena.js?v=%s"></script>
</body></html>`,
		e.gameHead(face, "Driftline - Endless Hybrid Space Combat"),
		e.variantPick("tagline", []string{
			"Endless arena sci-fi shooter. Survive escalating drone waves, install combat upgrades, and destroy a capital ship every fifth wave.",
			"An endless arena shooter in space. Weather growing drone waves, fit combat upgrades between waves, and bring down a capital ship every fifth wave.",
			"Endless sci-fi arena combat. Outlast escalating waves of drones, install upgrades as you go, and destroy a capital ship every fifth wave.",
		}),
		e.variantPick("controls", []string{
			"Move with arrows, WASD, mouse or touch drag. Guns fire on their own; B or Space drops a bomb, Q uses your ship skill, F transforms into a trio, P pauses. Scores go to the local leaderboard.",
			"Fly with arrows, WASD, mouse or touch. Your guns fire by themselves; B or Space is a bomb, Q is your ship skill, F forms a trio, P pauses. Scores land on the local leaderboard.",
			"Steer with arrows, WASD, mouse or a touch drag. Weapons auto-fire; drop a bomb with B or Space, use your skill with Q, transform with F, pause with P. Scores go to the local leaderboard.",
		}),
		online, e.uptimeSec(),
		e.variantPick("kicker", []string{
			"Endless combat protocol", "Endless arena protocol",
			"Combat protocol online", "Arena combat protocol",
		}),
		e.variantPick("startsub", []string{
			"Survive · Adapt · Dominate",
			"Survive · Upgrade · Prevail",
			"Adapt · Upgrade · Endure",
		}),
		side.String(), e.assetTagFace(face, arenaJS))
}

func (e *engine) serveLeaderboardPage(w http.ResponseWriter, r *http.Request) {
	top := e.gameState().topScores(20)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, `%s<p class="muted small">Local leaderboard: scores submitted from this site, kept on this server.</p></header>
<main><section class="card"><h2>Top pilots</h2>%s</section></main></body></html>`,
		e.gameHead(faceOf(r), "Driftline leaderboard"),
		boardHTML(top, e.emptyBoardText()))
}

func (e *engine) serveSpectate(w http.ResponseWriter, r *http.Request) {
	rooms, online := e.gameState().snapshot(time.Now(), e.roomDisplayNames())
	top := e.gameState().topScores(10)
	var rows strings.Builder
	for _, rm := range rooms {
		fmt.Fprintf(&rows, `<div class="room"><span>%s · %d/%d</span></div>`, rm.Name, rm.Players, rm.Capacity)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, `%s<p class="muted small">Who is around right now, refreshed every few seconds.</p></header>
<main><div class="side">
<section class="card"><div class="lobby-head"><h2>Lobby</h2><span id="online" class="muted small">%d pilots online</span></div>
<div id="rooms">%s</div><p class="muted small" id="uptime">up %ds</p></section>
<section class="card"><h2>Top pilots</h2><div id="board">%s</div></section>
</div></main>
<script>
function fmtUptime(s){var h=Math.floor(s/3600),m=Math.floor(s%%3600/60),x=s%%60;
return "up "+(h?h+"h ":"")+(m||h?m+"m ":"")+x+"s"}
function esc(t){var d=document.createElement("span");d.textContent=t;return d.innerHTML}
function poll(){if(document.hidden)return;
fetch("/api/status").then(function(r){return r.json()}).then(function(s){
document.getElementById("online").textContent=s.players_online+(s.players_online===1?" pilot":" pilots")+" online";
document.getElementById("uptime").textContent=fmtUptime(s.uptime_s);
document.getElementById("rooms").innerHTML=s.rooms.map(function(rm){
return '<div class="room"><span>'+esc(rm.name)+" · "+rm.players+"/"+rm.capacity+"</span></div>"}).join("");
}).catch(function(){});
fetch("/api/leaderboard").then(function(r){return r.json()}).then(function(d){
var rows=(d.scores||[]).slice(0,10);
document.getElementById("board").innerHTML=rows.length?
'<ol class="board">'+rows.map(function(row){
return "<li><span>"+esc(row.name)+"</span><b>"+row.score+"</b></li>"}).join("")+"</ol>":
'<ol class="board"><li>No scores yet.</li></ol>';
}).catch(function(){})}
poll();setInterval(poll,5e3);
</script></body></html>`,
		e.gameHead(faceOf(r), "Driftline spectate"), online, rows.String(), e.uptimeSec(),
		boardHTML(top, "No scores yet."))
}

func (e *engine) servePreviewPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, `%s<p class="muted small">A small tool that lives alongside the game.</p></header>
<main><div class="side">%s</div></main></body></html>`,
		e.gameHead(faceOf(r), "Image Preview - Driftline"), previewCard)
}

func (e *engine) serveAbout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, `%s</header><main><section class="card"><h2>About Driftline</h2>
<p>Driftline is a small realtime browser game: an endless arena vertical shooter.
Choose Falcon, Wraith or Titan, each with its own skill, and fly through waves of
enemy drones, interceptors and gunships, grab power-ups, and take on the capital
ship every fifth wave.</p>
<p>The lobby count is real: it counts browsers that joined a lobby room on this
server (joining happens when the game page loads or a room button is pressed;
a session cookie is refreshed while the page is open and expires about
45 seconds after the last refresh). Merely fetching this page counts nobody,
and there are no simulated pilots. Rooms hold
16, 8 and 8 pilots; joining a room moves your session there.</p>
<p>Scores go to the local leaderboard kept on this server. They are submitted by
the browser and are not independently verified, so treat the board as a friendly
local record. A fresh server starts with an empty board.</p>
<p>The image preview tool shrinks an uploaded JPEG, PNG or GIF in memory and stores
nothing.</p>
<p>Game design and mechanics adapted from pimenta by izag8216, used under the
MIT License; sprites are drawn in code.</p>
</section></main></body></html>`, e.gameHead(faceOf(r), "About Driftline"))
}

// ---------- favicon / robots (real entities, not 404s) ----------

// faviconICO is a real 16x16 ICO (PNG payload) drawn in code:
// the ship mark on the site background. The background and
// foreground shades come from per-deployment pools and every
// pixel's shade is nudged by a hash stream seeded from the
// variant salt (edge pixels most visibly), so the file bytes
// are effectively unique per deployment instead of one of a
// handful of global variants. The mark itself is unchanged.
func (e *engine) faviconICO() []byte {
	return buildFaviconICO(e.variantHash("favicon"))
}

func buildFaviconICO(seed [32]byte) []byte {
	// Expand the seed into a byte stream, one hash block at a
	// time, so each pixel can draw its own shade step.
	var stream []byte
	for len(stream) < 1024 {
		block := append(append([]byte{}, seed[:]...), byte(len(stream)/32))
		sum := sha256.Sum256(block)
		stream = append(stream, sum[:]...)
	}
	next := 0
	draw := func() int {
		v := int(stream[next%len(stream)])
		next++
		return v
	}
	bgPool := []color.RGBA{
		{0x0e, 0x14, 0x20, 0xff}, {0x0b, 0x12, 0x22, 0xff},
		{0x10, 0x18, 0x26, 0xff}, {0x0d, 0x15, 0x26, 0xff},
		{0x0e, 0x1a, 0x24, 0xff}, {0x12, 0x14, 0x20, 0xff},
	}
	fgPool := []color.RGBA{
		{0x8f, 0xd0, 0xff, 0xff}, {0x7f, 0xc8, 0xf5, 0xff},
		{0x9d, 0xd8, 0xff, 0xff}, {0x86, 0xc4, 0xee, 0xff},
		{0xa8, 0xe0, 0xf8, 0xff}, {0x94, 0xcc, 0xf2, 0xff},
	}
	accentPool := []color.RGBA{
		{0xff, 0xb3, 0x5e, 0xff}, {0xff, 0xd7, 0x5e, 0xff},
		{0x5e, 0xe0, 0xff, 0xff}, {0xff, 0x9d, 0x5e, 0xff},
	}
	bg := bgPool[draw()%len(bgPool)]
	fg := fgPool[draw()%len(fgPool)]
	accent := accentPool[draw()%len(accentPool)]
	shift := func(c color.RGBA, d int) color.RGBA {
		clamp := func(v uint8) uint8 {
			n := int(v) + d
			if n < 0 {
				n = 0
			}
			if n > 255 {
				n = 255
			}
			return uint8(n)
		}
		return color.RGBA{clamp(c.R), clamp(c.G), clamp(c.B), c.A}
	}
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	for y := 0; y < 16; y++ {
		for x := 0; x < 16; x++ {
			img.Set(x, y, shift(bg, draw()%5-2))
		}
	}
	// Ship silhouette: nose at top centre, wings at the base,
	// notch cut from the bottom middle (same mark as the logo).
	for y := 2; y <= 13; y++ {
		half := (y - 2) * 4 / 11
		for x := 8 - half; x <= 7+half; x++ {
			if y >= 10 && x >= 7 && x <= 8 {
				continue
			}
			img.Set(x, y, shift(fg, draw()%9-4))
		}
	}
	// Engine glow under the notch, in the accent shade.
	img.Set(7, 14, shift(accent, draw()%7-3))
	img.Set(8, 14, shift(accent, draw()%7-3))
	// Edge pattern: each perimeter pixel takes a wider shade
	// step from the stream, a few lifting toward the accent.
	for i := 0; i < 16; i++ {
		for _, pt := range [][2]int{{i, 0}, {i, 15}, {0, i}, {15, i}} {
			d := draw()
			if d%11 == 0 {
				img.Set(pt[0], pt[1], shift(bg, 14+d%10))
			} else {
				img.Set(pt[0], pt[1], shift(bg, d%13-6))
			}
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		return nil
	}
	payload := pngBuf.Bytes()
	var ico bytes.Buffer
	_ = binary.Write(&ico, binary.LittleEndian, []uint16{0, 1, 1})
	ico.WriteByte(16) // width
	ico.WriteByte(16) // height
	ico.WriteByte(0)  // palette colours
	ico.WriteByte(0)  // reserved
	_ = binary.Write(&ico, binary.LittleEndian, []uint16{1, 32})
	_ = binary.Write(&ico, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&ico, binary.LittleEndian, uint32(22))
	ico.Write(payload)
	return ico.Bytes()
}

func (e *engine) serveFavicon(w http.ResponseWriter, r *http.Request) {
	body := e.faviconICO()
	etag := `"` + e.assetTagFace(faceOf(r), string(body)) + `"`
	w.Header().Set("Content-Type", "image/x-icon")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("ETag", etag)
	if etagMatches(r, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

func serveRobots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = io.WriteString(w, "User-agent: *\nAllow: /\n")
}

// ---------- game APIs ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (e *engine) serveGameStatus(w http.ResponseWriter, r *http.Request) {
	e.touchGameCookie(w, r)
	writeJSON(w, http.StatusOK, e.statusPayload())
}

func (e *engine) serveGameRooms(w http.ResponseWriter, r *http.Request) {
	e.touchGameCookie(w, r)
	rooms, _ := e.gameState().snapshot(time.Now(), e.roomDisplayNames())
	writeJSON(w, http.StatusOK, map[string]any{"rooms": rooms})
}

func (e *engine) serveGameLeaderboard(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"scores": e.gameState().topScores(20)})
}

func (e *engine) serveJoin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Room *string `json:"room"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
	if err := dec.Decode(&body); err != nil || body.Room == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	room := -1
	for i, rm := range gameRooms {
		if rm.Name == *body.Room {
			room = i
		}
	}
	if room < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no such room"})
		return
	}
	id := e.ensureGameCookie(w, r)
	_, full := e.gameState().admit(id, clientAddrKey(r), room, time.Now())
	if full {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "room full"})
		return
	}
	payload := e.statusPayload()
	payload["ok"] = true
	payload["room"] = gameRooms[room].Name
	writeJSON(w, http.StatusOK, payload)
}

func (e *engine) serveScore(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	nameRaw, hasName := fields["name"]
	scoreRaw, hasScore := fields["score"]
	if !hasName || !hasScore || string(nameRaw) == "null" || string(scoreRaw) == "null" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	var name string
	var score float64
	if json.Unmarshal(nameRaw, &name) != nil || json.Unmarshal(scoreRaw, &score) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	g := e.gameState()
	now := time.Now()
	e.touchGameCookie(w, r)
	g.mu.Lock()
	if !hitLocked(g.scoreHits, clientAddrKey(r), now, gameScoreMax) {
		g.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "slow down"})
		return
	}
	g.loadScoresLocked()
	entry := scoreEntry{Name: sanitizeScoreName(name), At: now.Unix()}
	entry.Score = int(score)
	if entry.Score < 0 {
		entry.Score = 0
	}
	if entry.Score > 1_000_000 {
		entry.Score = 1_000_000
	}
	g.scores = append(g.scores, entry)
	sortScores(g.scores)
	rank := 0
	for i, s := range g.scores {
		if s == entry {
			rank = i + 1
			break
		}
	}
	if len(g.scores) > gameScoresKeep {
		g.scores = g.scores[:gameScoresKeep]
	}
	if rank > gameScoresKeep {
		rank = 0
	}
	persisted := g.persistScoresLocked()
	g.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{
		"saved": true, "persisted": persisted,
		"name": entry.Name, "score": entry.Score, "rank": rank,
	})
}
