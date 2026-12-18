package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func gameReq(h http.Handler, method, path, body string, cookie *http.Cookie, remote string) *httptest.ResponseRecorder {
	var rdr *strings.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	} else {
		rdr = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if remote != "" {
		req.RemoteAddr = remote
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func gameCookieOf(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == gameCookieName {
			return c
		}
	}
	return nil
}

func statusOf(t *testing.T, h http.Handler, cookie *http.Cookie) map[string]any {
	t.Helper()
	rec := gameReq(h, "GET", "/api/status", "", cookie, "")
	if rec.Code != 200 {
		t.Fatalf("status -> %d", rec.Code)
	}
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestGamePresenceAndRooms(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := testEngine()
	h := e.handler()

	// Polling without a session counts nobody.
	if got := statusOf(t, h, nil)["players_online"]; got != float64(0) {
		t.Fatalf("online without session = %v, want 0", got)
	}
	// Fetching the homepage counts nobody; joining counts.
	rec := gameReq(h, "GET", "/", "", nil, "198.51.100.1:1000")
	c1 := gameCookieOf(rec)
	if c1 == nil || !validGameCookie(c1.Value) {
		t.Fatal("homepage must set a lobby cookie")
	}
	if got := statusOf(t, h, c1)["players_online"]; got != float64(0) {
		t.Fatalf("online after homepage fetch = %v, want 0", got)
	}
	if rec := gameReq(h, "POST", "/api/join", `{"room":"arena-1"}`, c1, "198.51.100.1:1000"); rec.Code != 200 {
		t.Fatalf("join arena-1 -> %d %s", rec.Code, rec.Body)
	}
	st := statusOf(t, h, c1)
	if st["players_online"] != float64(1) {
		t.Fatalf("online after join = %v, want 1", st["players_online"])
	}
	// Same cookie again: still one. Second visitor joins: two.
	_ = gameReq(h, "GET", "/", "", c1, "198.51.100.1:1000")
	if got := statusOf(t, h, c1)["players_online"]; got != float64(1) {
		t.Fatalf("online after revisit = %v, want 1", got)
	}
	rec = gameReq(h, "GET", "/", "", nil, "198.51.100.2:1000")
	c2 := gameCookieOf(rec)
	if got := statusOf(t, h, c2)["players_online"]; got != float64(1) {
		t.Fatalf("online before second join = %v, want 1", got)
	}
	_ = gameReq(h, "POST", "/api/join", `{"room":"arena-1"}`, c2, "198.51.100.2:1000")
	if got := statusOf(t, h, c2)["players_online"]; got != float64(2) {
		t.Fatalf("online with two pilots = %v, want 2", got)
	}
	// Forged cookie format is replaced, not counted as presented.
	bad := &http.Cookie{Name: gameCookieName, Value: "not-a-session"}
	rec = gameReq(h, "GET", "/", "", bad, "198.51.100.3:1000")
	if c := gameCookieOf(rec); c == nil || c.Value == "not-a-session" {
		t.Fatal("forged cookie must be reissued")
	}
	// Join arena-2: counts move, total holds.
	rec = gameReq(h, "POST", "/api/join", `{"room":"arena-2"}`, c1, "198.51.100.1:1000")
	if rec.Code != 200 {
		t.Fatalf("join -> %d %s", rec.Code, rec.Body)
	}
	st = statusOf(t, h, c1)
	rooms := st["rooms"].([]any)
	counts := []float64{}
	for _, r := range rooms {
		counts = append(counts, r.(map[string]any)["players"].(float64))
	}
	if st["players_online"] != float64(2) || counts[0] != 1 || counts[1] != 1 || counts[2] != 0 {
		t.Fatalf("room counts wrong: online=%v counts=%v", st["players_online"], counts)
	}
	// Unknown room 400; score does not create a session.
	if rec := gameReq(h, "POST", "/api/join", `{"room":"arena-9"}`, c1, ""); rec.Code != 400 {
		t.Fatalf("join unknown room -> %d, want 400", rec.Code)
	}
	before := statusOf(t, h, nil)["players_online"]
	_ = gameReq(h, "POST", "/api/score", `{"name":"solo","score":10}`, nil, "198.51.100.9:1000")
	if got := statusOf(t, h, nil)["players_online"]; got != before {
		t.Fatalf("score created a session: %v -> %v", before, got)
	}
	// TTL expiry drops the count.
	g := e.gameState()
	g.mu.Lock()
	for id, s := range g.sessions {
		s.seen = time.Now().Add(-gameSessionTTL - time.Second)
		g.sessions[id] = s
	}
	g.mu.Unlock()
	if got := statusOf(t, h, nil)["players_online"]; got != float64(0) {
		t.Fatalf("online after TTL = %v, want 0", got)
	}
}

func TestGameRoomFullAndDistinctLimit(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := testEngine()
	h := e.handler()
	g := e.gameState()
	now := time.Now()
	// Fill arena-2 (capacity 8).
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("%032x", i+1)
		if counted, full := g.admit(id, fmt.Sprintf("198.51.100.%d", i+10), 1, now); !counted || full {
			t.Fatalf("admit %d counted=%v full=%v", i, counted, full)
		}
	}
	rec := gameReq(h, "GET", "/", "", nil, "198.51.100.50:1000")
	c := gameCookieOf(rec)
	_ = gameReq(h, "POST", "/api/join", `{"room":"arena-1"}`, c, "198.51.100.50:1000")
	if rec := gameReq(h, "POST", "/api/join", `{"room":"arena-2"}`, c, "198.51.100.50:1000"); rec.Code != 409 {
		t.Fatalf("join full room -> %d, want 409", rec.Code)
	}
	// The refused pilot stays counted in arena-1.
	st := statusOf(t, h, c)
	if st["players_online"] != float64(9) {
		t.Fatalf("online = %v, want 9", st["players_online"])
	}
	// Distinct-new limit: 8 new sessions per address per minute.
	e2 := testEngine()
	h2 := e2.handler()
	for i := 0; i < gameDistinctMax; i++ {
		_ = gameReq(h2, "POST", "/api/join", `{"room":"arena-1"}`, nil, "198.51.100.77:1000")
	}
	rec = gameReq(h2, "POST", "/api/join", `{"room":"arena-1"}`, nil, "198.51.100.77:1000")
	if rec.Code != 200 {
		t.Fatalf("over-limit join -> %d, want 200", rec.Code)
	}
	if got := statusOf(t, h2, nil)["players_online"]; got != float64(gameDistinctMax) {
		t.Fatalf("online = %v, want capped at %d", got, gameDistinctMax)
	}
}

func TestGameLeaderboard(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e := testEngine()
	h := e.handler()

	rec := gameReq(h, "GET", "/api/leaderboard", "", nil, "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"scores":[]`) {
		t.Fatalf("empty board -> %d %s", rec.Code, rec.Body)
	}
	post := func(body, remote string) *httptest.ResponseRecorder {
		return gameReq(h, "POST", "/api/score", body, nil, remote)
	}
	if rec := post(`{"name":"ace","score":1200}`, "198.51.100.1:1"); rec.Code != 201 {
		t.Fatalf("score -> %d %s", rec.Code, rec.Body)
	}
	if rec := post(`{"name":"<script>x</script>","score":3000}`, "198.51.100.2:1"); rec.Code != 201 {
		t.Fatalf("score2 -> %d", rec.Code)
	}
	if rec := post(`{"name":"neg","score":-50}`, "198.51.100.3:1"); rec.Code != 201 ||
		!strings.Contains(rec.Body.String(), `"score":0`) {
		t.Fatalf("clamp low -> %d %s", rec.Code, rec.Body)
	}
	if rec := post(`{"name":"big","score":99999999}`, "198.51.100.4:1"); rec.Code != 201 ||
		!strings.Contains(rec.Body.String(), `"score":1000000`) {
		t.Fatalf("clamp high -> %d %s", rec.Code, rec.Body)
	}
	for _, bad := range []string{`null`, `{"name":null,"score":1}`, `{"name":"x"}`, `not json`, `[1,2]`} {
		if rec := post(bad, "198.51.100.5:1"); rec.Code != 400 {
			t.Fatalf("bad score body %q -> %d, want 400", bad, rec.Code)
		}
	}
	// HTML board escapes names; JSON keeps them raw.
	rec = gameReq(h, "GET", "/leaderboard", "", nil, "")
	if strings.Contains(rec.Body.String(), "<script>x</script>") ||
		!strings.Contains(rec.Body.String(), "&lt;script&gt;") {
		t.Fatal("leaderboard HTML must escape names")
	}
	rec = gameReq(h, "GET", "/api/leaderboard", "", nil, "")
	var board struct {
		Scores []scoreEntry `json:"scores"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &board); err != nil || len(board.Scores) != 4 {
		t.Fatalf("board = %v %+v", err, board)
	}
	if board.Scores[0].Score != 1000000 || board.Scores[3].Score != 0 {
		t.Fatalf("board order wrong: %+v", board.Scores)
	}
	// Rate limit: 6/min/address.
	for i := 0; i < gameScoreMax; i++ {
		_ = post(`{"name":"spam","score":1}`, "198.51.100.6:1")
	}
	if rec := post(`{"name":"spam","score":1}`, "198.51.100.6:1"); rec.Code != 429 {
		t.Fatalf("7th score -> %d, want 429", rec.Code)
	}
	// Persisted: a fresh engine on the same dir reads it back.
	// Plain JSON, but owner-only (0600) like the other state
	// files, separate from the encoded secret files.
	fi, err := os.Stat(variantPath(t, dir, "scores", "json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("scores file: %v perm %v", err, fi.Mode().Perm())
	}
	if raw := mustRead(t, variantPath(t, dir, "scores", "json")); !strings.Contains(string(raw), "ace") {
		t.Fatal("scores file must be plain JSON")
	}
	e2 := testEngine()
	if top := e2.gameState().topScores(20); len(top) == 0 || top[0].Score != 1000000 {
		t.Fatalf("persisted board not read back: %+v", top)
	}
	// Corrupt file is isolated, board restarts empty and writable.
	dir2 := t.TempDir()
	t.Setenv("STATE_DIR", dir2)
	_ = os.WriteFile(filepath.Join(dir2, gameScoresFile), []byte("garbage"), 0o600)
	e3 := testEngine()
	if top := e3.gameState().topScores(20); len(top) != 0 {
		t.Fatalf("corrupt board = %+v, want empty", top)
	}
	matches, _ := filepath.Glob(filepath.Join(dir2, gameScoresFile+".bad-*"))
	if len(matches) != 1 {
		t.Fatalf("corrupt file not isolated: %v", matches)
	}
}

func TestGamePublicSurfaceClean(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := testEngine()
	h := e.handler()
	paths := []string{"/", "/leaderboard", "/spectate", "/image-preview", "/about",
		"/assets/arena.css", "/assets/arena.js", "/api/status", "/api/rooms", "/api/leaderboard"}
	words := []string{"vless", "vmess", "trojan", "hysteria", "reality", "argo",
		"tunnel", "cloudflare", "trycloudflare", "sing-box", "subscription",
		"console", "admin", "uuid", "token", "password", "zhkarc", "zhkare"}
	for _, path := range paths {
		rec := gameReq(h, "GET", path, "", nil, "198.51.100.1:1000")
		if rec.Code != 200 {
			t.Fatalf("%s -> %d", path, rec.Code)
		}
		body := strings.ToLower(rec.Body.String())
		for _, w := range words {
			if strings.Contains(body, w) {
				t.Fatalf("%s leaks word %q", path, w)
			}
		}
		for _, secret := range []string{testUUID, testHost, testToken} {
			if strings.Contains(rec.Body.String(), secret) {
				t.Fatalf("%s leaks a secret value", path)
			}
		}
	}
	// Assets: long cache, hash in shell matches content hash.
	rec := gameReq(h, "GET", "/assets/arena.js", "", nil, "")
	if !strings.Contains(rec.Header().Get("Cache-Control"), "max-age=86400") {
		t.Fatal("asset cache header missing")
	}
	home := gameReq(h, "GET", "/", "", nil, "198.51.100.1:1000").Body.String()
	if !strings.Contains(home, "/assets/arena.js?v="+e.assetTag(arenaJS)) ||
		!strings.Contains(home, "/assets/arena.css?v="+e.assetTag(arenaCSS)) {
		t.Fatal("shell asset hashes mismatch")
	}
	if len(arenaCSS)+len(arenaJS) > 80*1024 {
		t.Fatalf("assets too large: %d", len(arenaCSS)+len(arenaJS))
	}
	// Wrong methods on public paths join the unified 404.
	want := gameReq(h, "GET", "/definitely-not-here", "", nil, "").Body.String()
	for _, mp := range [][2]string{{"POST", "/"}, {"POST", "/api/status"},
		{"GET", "/api/join"}, {"GET", "/api/score"}, {"DELETE", "/leaderboard"}} {
		rec := gameReq(h, mp[0], mp[1], "", nil, "")
		if rec.Code != 404 || rec.Body.String() != want {
			t.Fatalf("%s %s -> %d, want identical 404", mp[0], mp[1], rec.Code)
		}
	}
	// Uptime single source: status and healthz agree.
	e.startedAt = time.Now().Add(-time.Hour)
	st := statusOf(t, h, nil)
	req := httptest.NewRequest("GET", "/healthz", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec = httptest.NewRecorder()
	e.originHandler().ServeHTTP(rec, req)
	var hz map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &hz)
	diff := st["uptime_s"].(float64) - hz["uptime_s"].(float64)
	if diff < -1 || diff > 1 {
		t.Fatalf("uptime drift: status=%v healthz=%v", st["uptime_s"], hz["uptime_s"])
	}
	// Subscription path collision: user-chosen /leaderboard still
	// serves the subscription (route order priority).
	e2 := testEngine()
	e2.saved = settings{SubPath: "/leaderboard"}
	rec = gameReq(e2.handler(), "GET", "/leaderboard", "", nil, "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "Top pilots") {
		t.Fatalf("sub collision -> %d", rec.Code)
	}
}

// Regression: scores-<suffix>.json is a state file like the
// others and must land owner-only (0600), not world-readable
// (0644). A pre-existing 0644 file (written by an older build)
// is tightened when the board is loaded and when it is next
// written; migration and corrupt-file isolation keep 0600 too.
func TestScoresFilePerm0600(t *testing.T) {
	assertPerm := func(t *testing.T, path string) {
		t.Helper()
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm %o, want 600", filepath.Base(path), fi.Mode().Perm())
		}
	}
	write644 := func(t *testing.T, path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil { // defeat umask
			t.Fatal(err)
		}
	}

	// Fresh write via score submission.
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e := testEngine()
	rec := gameReq(e.handler(), "POST", "/api/score",
		`{"name":"ace","score":42}`, nil, "198.51.100.7:1")
	if rec.Code != 201 {
		t.Fatalf("score post -> %d %s", rec.Code, rec.Body)
	}
	assertPerm(t, variantPath(t, dir, "scores", "json"))

	// Pre-existing 0644 suffixed file: loading the board (the
	// startup path, no write) tightens it in place.
	dir2 := t.TempDir()
	t.Setenv("STATE_DIR", dir2)
	existing := filepath.Join(dir2, "scores-abcdef.json")
	write644(t, existing, []byte(`[{"name":"ace","score":42,"at":1}]`))
	e2 := testEngine()
	if top := e2.gameState().topScores(5); len(top) != 1 || top[0].Name != "ace" {
		t.Fatalf("existing board not loaded: %+v", top)
	}
	assertPerm(t, existing)

	// Same file loosened again, then written by a submission:
	// the write path also lands 0600 on the same name.
	if err := os.Chmod(existing, 0o644); err != nil {
		t.Fatal(err)
	}
	e3 := testEngine()
	rec = gameReq(e3.handler(), "POST", "/api/score",
		`{"name":"bea","score":7}`, nil, "198.51.100.8:1")
	if rec.Code != 201 {
		t.Fatalf("score post -> %d %s", rec.Code, rec.Body)
	}
	assertPerm(t, existing)
	if files := scoresFiles(t, dir2); len(files) != 1 || files[0] != existing {
		t.Fatalf("scores files = %v, want only %s", files, existing)
	}

	// Migration from the previous plain name (0644) produces a
	// 0600 suffixed file.
	dir3 := t.TempDir()
	t.Setenv("STATE_DIR", dir3)
	write644(t, filepath.Join(dir3, gameScoresFile),
		[]byte(`[{"name":"ace","score":42,"at":1}]`))
	e4 := testEngine()
	if top := e4.gameState().topScores(5); len(top) != 1 {
		t.Fatalf("migrated board = %+v", top)
	}
	assertPerm(t, variantPath(t, dir3, "scores", "json"))

	// Corrupt 0644 suffixed file kept aside as .bad-* is
	// tightened too, like other preserved state files.
	dir4 := t.TempDir()
	t.Setenv("STATE_DIR", dir4)
	bad := filepath.Join(dir4, "scores-abcdef.json")
	write644(t, bad, []byte("garbage"))
	e5 := testEngine()
	if top := e5.gameState().topScores(5); len(top) != 0 {
		t.Fatalf("corrupt board = %+v, want empty", top)
	}
	matches, _ := filepath.Glob(bad + ".bad-*")
	if len(matches) != 1 {
		t.Fatalf("corrupt file not isolated: %v", matches)
	}
	assertPerm(t, matches[0])
}
