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
	gameCookieName   = "driftline_session"
	gameSessionTTL   = 45 * time.Second
	gameSessionCap   = 128
	gameScoresFile   = "driftline-scores.json"
	legacyScoresFile = "preview-scores.dat"
	gameScoresKeep   = 100
	gameDistinctMax  = 8 // new sessions per client address per minute
	gameScoreMax     = 6 // score submissions per client address per minute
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
}

func (e *engine) gameState() *gameState {
	e.gameOnce.Do(func() {
		e.game = &gameState{
			sessions:     map[string]gameSession{},
			distinctHits: map[string][]time.Time{},
			scoreHits:    map[string][]time.Time{},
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

type roomJSON struct {
	Name     string `json:"name"`
	Players  int    `json:"players"`
	Capacity int    `json:"capacity"`
}

// snapshot is the one count source for status, rooms and the
// server-rendered pages: players_online is the room sum by
// construction.
func (g *gameState) snapshot(now time.Time) ([]roomJSON, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepLocked(now)
	counts := g.roomCountsLocked()
	rooms := make([]roomJSON, len(gameRooms))
	online := 0
	for i, rm := range gameRooms {
		rooms[i] = roomJSON{Name: rm.Name, Players: counts[i], Capacity: rm.Capacity}
		online += counts[i]
	}
	return rooms, online
}

func (e *engine) statusPayload() map[string]any {
	rooms, online := e.gameState().snapshot(time.Now())
	return map[string]any{
		"game": "driftline", "version": "1.0",
		"uptime_s": e.uptimeSec(), "players_online": online,
		"capacity": 32, "rooms": rooms,
	}
}

// ---------- leaderboard store ----------

func (g *gameState) loadScoresLocked() {
	if g.loaded {
		return
	}
	g.loaded = true
	// The leaderboard is public data, so it is stored as plain
	// JSON under its own name, separate from the encoded secret
	// files. The previous encoded name is read once, migrated,
	// and removed.
	path := filepath.Join(stateDir(), gameScoresFile)
	raw, err := os.ReadFile(path)
	legacy := false
	if os.IsNotExist(err) {
		legacyPath := filepath.Join(stateDir(), legacyScoresFile)
		if legacyRaw, lerr := os.ReadFile(legacyPath); lerr == nil {
			raw, err, legacy = legacyRaw, nil, true
			path = legacyPath
		}
	}
	if err != nil {
		return // fresh install: empty board, no seeds
	}
	plain := raw
	if legacy {
		decoded, derr := decodeBlob(raw)
		if derr != nil {
			_ = os.Rename(path, fmt.Sprintf("%s.bad-%d", path, time.Now().Unix()))
			return
		}
		plain = decoded
	}
	var scores []scoreEntry
	if json.Unmarshal(plain, &scores) != nil {
		// Keep the damaged file as evidence, start empty, and
		// never overwrite it in place.
		_ = os.Rename(path, fmt.Sprintf("%s.bad-%d", path, time.Now().Unix()))
		return
	}
	sortScores(scores)
	if len(scores) > gameScoresKeep {
		scores = scores[:gameScoresKeep]
	}
	g.scores = scores
	if legacy {
		g.persistScoresLocked()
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
// JSON (public data, normal file permissions). Caller holds g.mu.
func (g *gameState) persistScoresLocked() bool {
	raw, err := json.MarshalIndent(g.scores, "", "  ")
	if err != nil {
		return false
	}
	path := filepath.Join(stateDir(), gameScoresFile)
	tmp := path + ".tmp"
	if os.WriteFile(tmp, append(raw, '\n'), 0o644) != nil {
		return false
	}
	_ = os.Chmod(tmp, 0o644)
	if os.Rename(tmp, path) != nil {
		_ = os.Remove(tmp)
		return false
	}
	_ = os.Chmod(path, 0o644)
	_ = os.Remove(filepath.Join(stateDir(), legacyScoresFile))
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

var (
	arenaCSSHash = assetHash(arenaCSS)
	arenaJSHash  = assetHash(arenaJS)
)

func assetHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:8]
}

// writePage sends one buffered page with an explicit
// Content-Length; HEAD gets the identical headers and no body,
// so a HEAD probe never sees a chunked or length-less reply
// that a GET would not produce.
func writePage(w http.ResponseWriter, r *http.Request, contentType, cache string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	if cache != "" {
		w.Header().Set("Cache-Control", cache)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func serveAsset(w http.ResponseWriter, r *http.Request, contentType, body string) {
	etag := `"` + assetHash(body) + `"`
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("ETag", etag)
	if match := r.Header.Get("If-None-Match"); match != "" {
		for _, cand := range strings.Split(match, ",") {
			cand = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(cand), "W/"))
			if cand == "*" || cand == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, body)
	}
}

func gameHead(title string) string {
	return `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<title>` + html.EscapeString(title) + `</title>` +
		`<meta name="theme-color" content="#0e1420">` +
		`<link rel="icon" href="/favicon.ico">` +
		`<link rel="stylesheet" href="/assets/arena.css?v=` + arenaCSSHash + `"></head><body>` +
		`<header><h1>Driftline</h1><nav><a href="/">Play</a>` +
		`<a href="/leaderboard">Leaderboard</a><a href="/spectate">Spectate</a>` +
		`<a href="/image-preview">Image Preview</a><a href="/about">About</a></nav>`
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

// ensureGameCookie returns the visitor's lobby id, minting and
// setting a fresh cookie when the presented one is missing or
// malformed.
func ensureGameCookie(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(gameCookieName); err == nil && validGameCookie(c.Value) {
		return c.Value
	}
	id := randomHex(16)
	http.SetCookie(w, &http.Cookie{
		Name: gameCookieName, Value: id, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	return id
}

func (e *engine) serveHome(w http.ResponseWriter, r *http.Request) {
	g := e.gameState()
	id := ensureGameCookie(w, r)
	now := time.Now()
	// Fetching the homepage counts nobody: a pilot is online
	// only after joining a room (the page script joins arena-1
	// on load), and the status poll then keeps the session
	// alive. An existing session is refreshed, never created.
	if _, ok := g.sessionRoom(id, now); ok {
		g.touch(id, now)
	}
	rooms, online := g.snapshot(now)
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
	body := fmt.Sprintf(`%s
<p>Endless arena sci-fi shooter. Survive escalating drone waves, install combat upgrades, and destroy a capital ship every fifth wave.</p>
<p class="muted small">Move with arrows, WASD, mouse or touch drag. Guns fire on their own; B or Space drops a bomb, Q uses your ship skill, F transforms into a trio, P pauses. Scores go to the local leaderboard.</p>
<p class="muted small"><span id="online">%d pilots online</span> · <span id="uptime">up %ds</span></p></header>
<main><div class="layout"><div>
<div class="game-shell">
<canvas id="game" width="480" height="640" role="img" aria-label="Driftline game area. Fly with arrow keys, WASD, mouse or touch."></canvas>
<section id="startPanel" class="start-panel" aria-label="Game start menu">
<div class="start-content">
<div class="start-kicker">Endless combat protocol</div>
<div class="start-title">DRIFTLINE</div>
<div class="start-sub">Survive · Adapt · Dominate</div>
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
<section class="card"><div class="lobby-head"><h2>Lobby</h2><span class="muted small">rooms of real pilots</span></div>
<div id="rooms">%s</div><p id="lobbyMsg" class="muted small" role="status" aria-live="polite"></p></section>
<section class="card"><h2>Top pilots</h2><ol id="top"></ol>
<p class="small"><a href="/leaderboard">Full leaderboard</a></p>
<noscript>%s</noscript></section>
%s
</div></div></main>
<script src="/assets/arena.js?v=%s"></script>
</body></html>`,
		gameHead("Driftline - Endless Hybrid Space Combat"),
		online, e.uptimeSec(), roomRows.String(),
		boardHTML(top, "No scores yet. Yours could be first."),
		previewCard, arenaJSHash)
	writePage(w, r, "text/html; charset=utf-8", "no-store", []byte(body))
}

func (e *engine) serveLeaderboardPage(w http.ResponseWriter, r *http.Request) {
	top := e.gameState().topScores(20)
	body := fmt.Sprintf(`%s<p class="muted small">Local leaderboard: scores submitted from this site, kept on this server.</p></header>
<main><section class="card"><h2>Top pilots</h2>%s</section></main></body></html>`,
		gameHead("Driftline leaderboard"),
		boardHTML(top, "No scores yet. Yours could be first."))
	writePage(w, r, "text/html; charset=utf-8", "no-store", []byte(body))
}

func (e *engine) serveSpectate(w http.ResponseWriter, r *http.Request) {
	rooms, online := e.gameState().snapshot(time.Now())
	top := e.gameState().topScores(10)
	var rows strings.Builder
	for _, rm := range rooms {
		fmt.Fprintf(&rows, `<div class="room"><span>%s · %d/%d</span></div>`, rm.Name, rm.Players, rm.Capacity)
	}
	body := fmt.Sprintf(`%s<p class="muted small">Who is around right now, refreshed every few seconds.</p></header>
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
		gameHead("Driftline spectate"), online, rows.String(), e.uptimeSec(),
		boardHTML(top, "No scores yet."))
	writePage(w, r, "text/html; charset=utf-8", "no-store", []byte(body))
}

func (e *engine) servePreviewPage(w http.ResponseWriter, r *http.Request) {
	body := fmt.Sprintf(`%s<p class="muted small">A small tool that lives alongside the game.</p></header>
<main><div class="side">%s</div></main></body></html>`,
		gameHead("Image Preview - Driftline"), previewCard)
	writePage(w, r, "text/html; charset=utf-8", "no-store", []byte(body))
}

func (e *engine) serveAbout(w http.ResponseWriter, r *http.Request) {
	body := fmt.Sprintf(`%s</header><main><section class="card"><h2>About Driftline</h2>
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
</section></main></body></html>`, gameHead("About Driftline"))
	writePage(w, r, "text/html; charset=utf-8", "no-store", []byte(body))
}

// ---------- favicon / robots (real entities, not 404s) ----------

// faviconICO is a real 16x16 ICO (PNG payload) drawn in code:
// the Driftline ship mark on the site background.
var faviconICO = buildFaviconICO()

func buildFaviconICO() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	bg := color.RGBA{0x0e, 0x14, 0x20, 0xff}
	fg := color.RGBA{0x8f, 0xd0, 0xff, 0xff}
	for y := 0; y < 16; y++ {
		for x := 0; x < 16; x++ {
			img.Set(x, y, bg)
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
			img.Set(x, y, fg)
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

func serveFavicon(w http.ResponseWriter, r *http.Request) {
	writePage(w, r, "image/x-icon", "public, max-age=86400", faviconICO)
}

func serveRobots(w http.ResponseWriter, r *http.Request) {
	writePage(w, r, "text/plain; charset=utf-8", "public, max-age=86400",
		[]byte("User-agent: *\nAllow: /\n"))
}

// ---------- game APIs ----------

func writeJSON(w http.ResponseWriter, r *http.Request, code int, v any) {
	raw, _ := json.Marshal(v)
	raw = append(raw, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(code)
	if r.Method != http.MethodHead {
		_, _ = w.Write(raw)
	}
}

func (e *engine) serveGameStatus(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(gameCookieName); err == nil {
		e.gameState().touch(c.Value, time.Now())
	}
	writeJSON(w, r, http.StatusOK, e.statusPayload())
}

func (e *engine) serveGameRooms(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(gameCookieName); err == nil {
		e.gameState().touch(c.Value, time.Now())
	}
	rooms, _ := e.gameState().snapshot(time.Now())
	writeJSON(w, r, http.StatusOK, map[string]any{"rooms": rooms})
}

func (e *engine) serveGameLeaderboard(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, map[string]any{"scores": e.gameState().topScores(20)})
}

func (e *engine) serveJoin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Room *string `json:"room"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
	if err := dec.Decode(&body); err != nil || body.Room == nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	room := -1
	for i, rm := range gameRooms {
		if rm.Name == *body.Room {
			room = i
		}
	}
	if room < 0 {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "no such room"})
		return
	}
	id := ensureGameCookie(w, r)
	_, full := e.gameState().admit(id, clientAddrKey(r), room, time.Now())
	if full {
		writeJSON(w, r, http.StatusConflict, map[string]string{"error": "room full"})
		return
	}
	payload := e.statusPayload()
	payload["ok"] = true
	payload["room"] = gameRooms[room].Name
	writeJSON(w, r, http.StatusOK, payload)
}

func (e *engine) serveScore(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	nameRaw, hasName := fields["name"]
	scoreRaw, hasScore := fields["score"]
	if !hasName || !hasScore || string(nameRaw) == "null" || string(scoreRaw) == "null" {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	var name string
	var score float64
	if json.Unmarshal(nameRaw, &name) != nil || json.Unmarshal(scoreRaw, &score) != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	g := e.gameState()
	now := time.Now()
	if c, err := r.Cookie(gameCookieName); err == nil {
		g.touch(c.Value, now)
	}
	g.mu.Lock()
	if !hitLocked(g.scoreHits, clientAddrKey(r), now, gameScoreMax) {
		g.mu.Unlock()
		writeJSON(w, r, http.StatusTooManyRequests, map[string]string{"error": "slow down"})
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
	writeJSON(w, r, http.StatusCreated, map[string]any{
		"saved": true, "persisted": persisted,
		"name": entry.Name, "score": entry.Score, "rank": rank,
	})
}
