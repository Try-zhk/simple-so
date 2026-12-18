package main

// Round 5 (mouse, group B): per-deployment surface variants for
// the game site -- neutral status fields, room display names,
// localStorage prefix injection, face-separated asset tags,
// hash-seeded favicon, legacy-cookie gating, suffixed scores
// file.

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

func saltedEngine(salt string) *engine {
	e := testEngine()
	e.st.VariantSalt = salt
	return e
}

func TestRound5BStatusNeutralAndRoomNames(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	games := map[string]bool{}
	versions := map[string]bool{}
	schemes := map[string]bool{}
	for i := 0; i < 24; i++ {
		e := saltedEngine(fmt.Sprintf("round5b-salt-%d", i))
		payload := e.statusPayload()
		game, _ := payload["game"].(string)
		if game == "" || strings.Contains(strings.ToLower(game), "drift") {
			t.Fatalf("status game field = %q, want neutral variant", game)
		}
		games[game] = true
		version, _ := payload["version"].(string)
		if len(version) != 3 || !strings.HasPrefix(version, "1.") {
			t.Fatalf("status version = %q, want 1.x pool value", version)
		}
		versions[version] = true
		rooms, _ := payload["rooms"].([]roomJSON)
		if len(rooms) != 3 {
			t.Fatalf("rooms = %+v", rooms)
		}
		wantIDs := []string{"arena-1", "arena-2", "arena-3"}
		wantCaps := []int{16, 8, 8}
		seen := map[string]bool{}
		var names []string
		for j, rm := range rooms {
			if rm.ID != wantIDs[j] || rm.Capacity != wantCaps[j] {
				t.Fatalf("room %d = %+v, want id %s cap %d", j, rm, wantIDs[j], wantCaps[j])
			}
			if rm.Name == "" || rm.Name == rm.ID || seen[rm.Name] {
				t.Fatalf("room display name = %q (id %q)", rm.Name, rm.ID)
			}
			seen[rm.Name] = true
			names = append(names, rm.Name)
		}
		schemes[strings.Join(names, "/")] = true
	}
	if len(schemes) < 3 || len(games) < 2 || len(versions) < 2 {
		t.Fatalf("variants too uniform: schemes=%d games=%d versions=%d",
			len(schemes), len(games), len(versions))
	}
	// Raw JSON: no branded game value, no internal id as name.
	e := saltedEngine("round5b-status")
	rec := gameReq(e.handler(), "GET", "/api/status", "", nil, "")
	body := rec.Body.String()
	if strings.Contains(body, `"game":"driftline"`) ||
		strings.Contains(body, `"name":"arena-`) ||
		!strings.Contains(body, `"id":"arena-1"`) {
		t.Fatalf("status body leaks branded/internal names: %s", body)
	}
	// Join protocol compatibility: internal id still joins, and
	// the display name is what status shows.
	rec = gameReq(e.handler(), "POST", "/api/join", `{"room":"arena-2"}`, nil, "198.51.100.9:1")
	if rec.Code != 200 {
		t.Fatalf("join by id -> %d %s", rec.Code, rec.Body)
	}
	var joined map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &joined); err != nil || joined["room"] != "arena-2" {
		t.Fatalf("join payload = %v %v", joined, err)
	}
	st := statusOf(t, e.handler(), gameCookieOf(rec))
	rooms := st["rooms"].([]any)
	second := rooms[1].(map[string]any)
	if second["id"] != "arena-2" || second["players"] != float64(1) ||
		second["name"] == "arena-2" {
		t.Fatalf("status room after join = %v", second)
	}
	// Frontend joins by id and displays name.
	if !strings.Contains(arenaJS, "joinRoom(rm.id||rm.name)") ||
		!strings.Contains(arenaJS, "label.textContent=rm.name") {
		t.Fatal("renderLobby must join by rm.id and display rm.name")
	}
}

func TestRound5BLocalStoragePrefixInjected(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	if strings.Contains(arenaJS, "driftline-") {
		t.Fatal("arenaJS still carries branded localStorage keys")
	}
	prefixes := map[string]bool{}
	for i := 0; i < 16; i++ {
		e := saltedEngine(fmt.Sprintf("round5b-ls-%d", i))
		prefixes[e.lsPrefix()] = true
		if strings.Contains(e.lsPrefix(), "drift") {
			t.Fatalf("ls prefix = %q", e.lsPrefix())
		}
	}
	if len(prefixes) < 8 {
		t.Fatalf("ls prefixes too uniform: %d/16", len(prefixes))
	}
	e := saltedEngine("round5b-ls-serve")
	rec := httptest.NewRecorder()
	e.serveAsset(rec, httptest.NewRequest("GET", "/assets/arena.js", nil),
		"text/javascript; charset=utf-8", arenaJS)
	body := rec.Body.String()
	if strings.Contains(body, "__LS_PREFIX__") ||
		!strings.Contains(body, `var LSP="`+e.lsPrefix()+`"`) {
		t.Fatal("served arena.js must carry the injected ls prefix")
	}
	// Legacy keys are read once and migrated, assembled at
	// runtime rather than shipped as branded literals.
	if !strings.Contains(body, `LSO="drift"+"line-"`) ||
		!strings.Contains(body, "localStorage.getItem(LSO+k)") ||
		!strings.Contains(body, "localStorage.setItem(LSP+k,v)") {
		t.Fatal("served arena.js missing legacy-key migration")
	}
	for _, key := range []string{"best", "name", "style", "ship"} {
		if !strings.Contains(body, `lsGet("`+key+`")`) ||
			!strings.Contains(body, `lsSet("`+key+`"`) {
			t.Fatalf("localStorage key %q not routed through helpers", key)
		}
	}
	// ETag is over the rendered (prefix-injected) body.
	if got, want := rec.Header().Get("ETag"), `"`+e.assetTag(arenaJS)+`"`; got != want {
		t.Fatalf("arena.js ETag = %s, want %s", got, want)
	}
}

func TestRound5BAssetTagFaceAndIdentityFree(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := saltedEngine("round5b-etag")
	direct := e.assetTagFace("direct", arenaCSS)
	origin := e.assetTagFace("origin", arenaCSS)
	if direct == origin {
		t.Fatal("asset tags identical across faces")
	}
	if e.assetTag(arenaCSS) != direct {
		t.Fatal("assetTag must be the direct-face tag")
	}
	// Identity secrets no longer feed the tag.
	e2 := saltedEngine("round5b-etag")
	e2.st.UUID = "99999999-8888-4777-8666-555555555555"
	e2.st.SubToken = "ffffffffffffffffffffffffffffffff"
	if e2.assetTag(arenaCSS) != direct || string(e2.faviconICO()) != string(e.faviconICO()) {
		t.Fatal("asset tag / favicon still derive from identity secrets")
	}
	// The variant salt does.
	if saltedEngine("round5b-etag-other").assetTag(arenaCSS) == direct {
		t.Fatal("asset tag ignores the variant salt")
	}
	// Served ETags and page ?v= follow the request face.
	etagOf := func(originFace bool, serve func(http.ResponseWriter, *http.Request)) string {
		req := httptest.NewRequest("GET", "/", nil)
		if originFace {
			req = withFace(req, true)
		}
		rec := httptest.NewRecorder()
		serve(rec, req)
		return rec.Header().Get("ETag")
	}
	serveCSS := func(w http.ResponseWriter, r *http.Request) {
		e.serveAsset(w, r, "text/css; charset=utf-8", arenaCSS)
	}
	if etagOf(false, serveCSS) == etagOf(true, serveCSS) {
		t.Fatal("served asset ETag identical across faces")
	}
	if etagOf(false, e.serveFavicon) == etagOf(true, e.serveFavicon) {
		t.Fatal("favicon ETag identical across faces")
	}
	if !strings.Contains(e.gameHead("direct", "t"), "/assets/arena.css?v="+direct) ||
		!strings.Contains(e.gameHead("origin", "t"), "/assets/arena.css?v="+origin) {
		t.Fatal("gameHead ?v= must follow the face")
	}
	// Home markup on the direct face matches assetTag, and the
	// theme-color comes from the variant pool.
	home := gameReq(e.handler(), "GET", "/", "", nil, "198.51.100.1:1").Body.String()
	if !strings.Contains(home, "/assets/arena.js?v="+e.assetTag(arenaJS)) ||
		!strings.Contains(home, "/assets/arena.css?v="+e.assetTag(arenaCSS)) ||
		!strings.Contains(home, `<meta name="theme-color" content="`+e.themeColor()+`">`) {
		t.Fatal("home shell asset tags / theme-color mismatch")
	}
}

func TestRound5BFaviconPerDeployment(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 16; i++ {
		ico := saltedEngine(fmt.Sprintf("round5b-favicon-%d", i)).faviconICO()
		if len(ico) < 22 || ico[0] != 0 || ico[1] != 0 || ico[2] != 1 || ico[3] != 0 {
			t.Fatalf("favicon not an ICO: %d bytes", len(ico))
		}
		seen[string(ico)] = true
	}
	if len(seen) < 10 {
		t.Fatalf("favicon variants = %d/16, want >= 10", len(seen))
	}
	// Stable within a deployment.
	e := saltedEngine("round5b-favicon-stable")
	if string(e.faviconICO()) != string(e.faviconICO()) {
		t.Fatal("favicon not stable within a deployment")
	}
}

func TestRound5BLegacyCookieGating(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := saltedEngine("round5b-cookie")
	h := e.handler()
	stranger := "0123456789abcdef0123456789abcdef"
	legacy := &http.Cookie{Name: legacyGameCookie, Value: stranger}

	// Unknown legacy id on the homepage: fresh id minted, the
	// presented id is never echoed.
	rec := gameReq(h, "GET", "/", "", legacy, "198.51.100.1:1")
	if c := gameCookieOf(rec); c == nil || c.Value == stranger || !validGameCookie(c.Value) {
		t.Fatalf("stranger legacy cookie echoed or not reissued: %+v", c)
	}
	// Unknown legacy id on status: no migration cookie at all.
	rec = gameReq(h, "GET", "/api/status", "", legacy, "")
	if c := gameCookieOf(rec); c != nil {
		t.Fatalf("status echoed stranger legacy cookie: %+v", c)
	}
	// Unknown legacy id joining: admitted under a fresh id.
	rec = gameReq(h, "POST", "/api/join", `{"room":"arena-1"}`, legacy, "198.51.100.2:1")
	if rec.Code != 200 {
		t.Fatalf("stranger legacy join -> %d", rec.Code)
	}
	if c := gameCookieOf(rec); c == nil || c.Value == stranger {
		t.Fatalf("join echoed stranger legacy cookie: %+v", c)
	}

	// A real live session under the legacy name migrates with
	// the same id and keeps its seat.
	real := "fedcba9876543210fedcba9876543210"
	if counted, full := e.gameState().admit(real, "198.51.100.3", 1, time.Now()); !counted || full {
		t.Fatalf("admit real session counted=%v full=%v", counted, full)
	}
	realLegacy := &http.Cookie{Name: legacyGameCookie, Value: real}
	rec = gameReq(h, "GET", "/", "", realLegacy, "198.51.100.3:1")
	if c := gameCookieOf(rec); c == nil || c.Value != real {
		t.Fatalf("live legacy cookie not migrated in place: %+v", c)
	}
	rec = gameReq(h, "GET", "/api/status", "", realLegacy, "")
	if c := gameCookieOf(rec); c == nil || c.Value != real {
		t.Fatalf("status did not migrate live legacy cookie: %+v", c)
	}
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	rooms := st["rooms"].([]any)
	if rooms[1].(map[string]any)["players"] != float64(1) {
		t.Fatalf("migrated pilot lost seat: %v", rooms[1])
	}
	// Joining (moving rooms) under the legacy name also keeps
	// the id for a live session.
	rec = gameReq(h, "POST", "/api/join", `{"room":"arena-3"}`, realLegacy, "198.51.100.3:1")
	if c := gameCookieOf(rec); rec.Code != 200 || c == nil || c.Value != real {
		t.Fatalf("live legacy join -> %d cookie %+v", rec.Code, c)
	}

	// An expired session is no longer a known pilot: its id is
	// not echoed either.
	g := e.gameState()
	g.mu.Lock()
	sess := g.sessions[real]
	sess.seen = time.Now().Add(-gameSessionTTL - time.Second)
	g.sessions[real] = sess
	g.mu.Unlock()
	rec = gameReq(h, "GET", "/", "", realLegacy, "198.51.100.3:1")
	if c := gameCookieOf(rec); c == nil || c.Value == real {
		t.Fatalf("expired legacy cookie echoed: %+v", c)
	}
}

func scoresFiles(t *testing.T, dir string) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "scores-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

func TestRound5BScoresSuffixedMigration(t *testing.T) {
	// Previous plain name migrates to scores-<suffix>.json.
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, gameScoresFile),
		[]byte(`[{"name":"ace","score":42,"at":1}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	e := saltedEngine("round5b-scores")
	if top := e.gameState().topScores(5); len(top) != 1 || top[0].Name != "ace" {
		t.Fatalf("scores not migrated: %+v", top)
	}
	if _, err := os.Stat(filepath.Join(dir, gameScoresFile)); !os.IsNotExist(err) {
		t.Fatal("previous scores file left behind")
	}
	files := scoresFiles(t, dir)
	if len(files) != 1 || filepath.Base(files[0]) != "scores-"+e.fileSuffixFor("scores")+".json" {
		t.Fatalf("suffixed scores files = %v, want scores-%s.json", files, e.fileSuffixFor("scores"))
	}
	if raw := mustRead(t, files[0]); !strings.Contains(string(raw), "ace") {
		t.Fatal("migrated scores must be plain JSON")
	}
	// A later engine with a different salt finds the same file
	// by scanning and keeps writing to it (no second file).
	e2 := saltedEngine("round5b-scores-other-salt")
	if top := e2.gameState().topScores(5); len(top) != 1 || top[0].Score != 42 {
		t.Fatalf("suffixed board not rediscovered: %+v", top)
	}
	rec := gameReq(e2.handler(), "POST", "/api/score",
		`{"name":"bea","score":7}`, nil, "198.51.100.4:1")
	if rec.Code != 201 {
		t.Fatalf("score post -> %d %s", rec.Code, rec.Body)
	}
	if files2 := scoresFiles(t, dir); len(files2) != 1 || files2[0] != files[0] {
		t.Fatalf("scores file hopped suffix: %v -> %v", files, files2)
	}

	// Branded previous name and oldest encoded name migrate too.
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{prevScoresFile, []byte(`[{"name":"ace","score":42,"at":1}]`)},
		{legacyScoresFile, encodeBlob([]byte(`[{"name":"ace","score":42,"at":1}]`))},
	} {
		dir2 := t.TempDir()
		t.Setenv("STATE_DIR", dir2)
		if err := os.WriteFile(filepath.Join(dir2, tc.name), tc.raw, 0o600); err != nil {
			t.Fatal(err)
		}
		e3 := saltedEngine("round5b-scores-legacy")
		if top := e3.gameState().topScores(5); len(top) != 1 || top[0].Name != "ace" {
			t.Fatalf("%s not migrated: %+v", tc.name, top)
		}
		if _, err := os.Stat(filepath.Join(dir2, tc.name)); !os.IsNotExist(err) {
			t.Fatalf("%s left behind", tc.name)
		}
		if files := scoresFiles(t, dir2); len(files) != 1 {
			t.Fatalf("%s migration files = %v", tc.name, files)
		}
	}

	// Corrupt suffixed file is kept aside as .bad-*, board
	// restarts empty and writable under the deployment suffix.
	dir3 := t.TempDir()
	t.Setenv("STATE_DIR", dir3)
	bad := filepath.Join(dir3, "scores-abcdef.json")
	if err := os.WriteFile(bad, []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	e4 := saltedEngine("round5b-scores-corrupt")
	if top := e4.gameState().topScores(5); len(top) != 0 {
		t.Fatalf("corrupt board = %+v, want empty", top)
	}
	if matches, _ := filepath.Glob(bad + ".bad-*"); len(matches) != 1 {
		t.Fatalf("corrupt suffixed file not isolated: %v", matches)
	}
	rec = gameReq(e4.handler(), "POST", "/api/score",
		`{"name":"cy","score":9}`, nil, "198.51.100.5:1")
	if rec.Code != 201 {
		t.Fatalf("score after corrupt -> %d %s", rec.Code, rec.Body)
	}
	if files := scoresFiles(t, dir3); len(files) != 1 ||
		filepath.Base(files[0]) != "scores-"+e4.fileSuffixFor("scores")+".json" {
		t.Fatalf("post-corrupt scores files = %v", files)
	}

	// Corrupt previous-name file keeps the .bad logic too.
	dir4 := t.TempDir()
	t.Setenv("STATE_DIR", dir4)
	if err := os.WriteFile(filepath.Join(dir4, gameScoresFile),
		[]byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	e5 := saltedEngine("round5b-scores-corrupt-legacy")
	if top := e5.gameState().topScores(5); len(top) != 0 {
		t.Fatalf("corrupt legacy board = %+v, want empty", top)
	}
	if matches, _ := filepath.Glob(filepath.Join(dir4, gameScoresFile+".bad-*")); len(matches) != 1 {
		t.Fatalf("corrupt legacy file not isolated: %v", matches)
	}
}
