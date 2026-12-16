package main

// Driftline cover tests: the live game frontend, its score store, and the
// retired Python/Node renderings of the same game. These pin the pivot
// spec -- Server: Driftline/1.0, the game/leaderboard/about pages, the
// JSON API, public health JSON, the app-shaped 404, OPTIONS 200, other
// methods 405, score rate/clamp/persistence, and no Alt-Svc, ETag,
// Last-Modified or Accept-Ranges anywhere on the cover.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// driftRespond drives one request (with an optional body, read the way
// serveFrontend reads it) through the real parser and router.
func driftRespond(t *testing.T, s *runtimeState, method, target, remote string, headers map[string]string, body string) string {
	t.Helper()
	var rb strings.Builder
	rb.WriteString(method + " " + target + " HTTP/1.1\r\nHost: example.test\r\n")
	for k, v := range headers {
		rb.WriteString(k + ": " + v + "\r\n")
	}
	if body != "" && headers["Content-Length"] == "" && headers["Transfer-Encoding"] == "" {
		fmt.Fprintf(&rb, "Content-Length: %d\r\n", len(body))
	}
	rb.WriteString("\r\n")
	rb.WriteString(body)
	br := bufio.NewReader(strings.NewReader(rb.String()))
	_, req, err := readRequestHead(br)
	if err != nil {
		t.Fatalf("parse %s %s: %v", method, target, err)
	}
	req.remote = remote
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	cb, err := readCoverBody(br, bw, req)
	if err != nil {
		s.writeError(bw, req, 400, false)
		_ = bw.Flush()
		return buf.String()
	}
	s.respond(bw, req, cb, req.keepAlive)
	_ = bw.Flush()
	return buf.String()
}

func driftPostScore(t *testing.T, s *runtimeState, remote, payload string) string {
	t.Helper()
	return driftRespond(t, s, "POST", "/api/score", remote,
		map[string]string{"Content-Type": "application/json"}, payload)
}

// assertDriftHeaders checks the cover header contract on one raw response:
// Driftline token, the fixed header set/order, and none of the retired
// static-site validators or advertisements.
func assertDriftHeaders(t *testing.T, what, resp string) {
	t.Helper()
	head, _, _ := strings.Cut(resp, "\r\n\r\n")
	lines := strings.Split(head, "\r\n")
	if len(lines) < 2 || lines[1] != "Server: Driftline/1.0" {
		t.Errorf("%s: second line = %q, want Server: Driftline/1.0\n%s", what, lines[1], head)
	}
	for _, banned := range []string{"Alt-Svc:", "ETag:", "Last-Modified:", "Accept-Ranges:", "Content-Range:", "nginx", "Kestrel"} {
		if strings.Contains(head, banned) {
			t.Errorf("%s: header block carries %q:\n%s", what, banned, head)
		}
	}
	for _, want := range []string{"Date: ", "Content-Type: ", "Content-Length: ",
		"Cache-Control: ", "X-Content-Type-Options: nosniff"} {
		if !strings.Contains(head, want) {
			t.Errorf("%s: missing %q:\n%s", what, want, head)
		}
	}
	// Content-Length must agree with the body actually sent (HEAD aside,
	// which callers check separately by passing a GET).
	if !strings.HasPrefix(resp, "HTTP/1.1 100") {
		if got := headerValue(resp, "Content-Length"); got != fmt.Sprint(len(respBody(resp))) {
			// HEAD responses legitimately differ; only flag when a body
			// was sent at all.
			if len(respBody(resp)) > 0 {
				t.Errorf("%s: Content-Length %q, body %d bytes", what, got, len(respBody(resp)))
			}
		}
	}
}

func TestDriftlineLiveRoutesAndHeaders(t *testing.T) {
	s := &runtimeState{port: 10385, subPath: "zhkarc", runtimeDir: tempDirRetry(t)}
	cases := []struct {
		method, target, wantStatus, wantType, wantBody string
	}{
		{"GET", "/", " 200 ", "text/html; charset=utf-8", "Driftline"},
		{"GET", "/leaderboard", " 200 ", "text/html; charset=utf-8", "Leaderboard"},
		{"GET", "/about", " 200 ", "text/html; charset=utf-8", "About Driftline"},
		{"GET", "/api/status", " 200 ", "application/json", `"game":"driftline"`},
		{"GET", "/api/rooms", " 200 ", "application/json", `"arena-1"`},
		{"GET", "/api/leaderboard", " 200 ", "application/json", `"scores":[]`},
		{"GET", "/health", " 200 ", "application/json", `"status":"ok"`},
		{"GET", "/healthz", " 200 ", "application/json", `"status":"ok"`},
		{"GET", "/ping", " 200 ", "application/json", `"status":"ok"`},
		{"GET", "/favicon.ico", " 200 ", "image/x-icon", ""},
		{"GET", "/robots.txt", " 200 ", "text/plain", "Disallow: /api/"},
		{"GET", "/nope", " 404 ", "text/html; charset=utf-8", "404"},
		{"GET", "/api/nope", " 404 ", "application/json", `"error":"not found"`},
		{"GET", "/index.html", " 404 ", "text/html; charset=utf-8", "404"},
		{"GET", "/journal", " 404 ", "text/html; charset=utf-8", "404"},
		{"GET", "/sitemap.xml", " 404 ", "text/html; charset=utf-8", "404"},
		{"GET", "/assets/app.css", " 404 ", "text/html; charset=utf-8", "404"},
		{"HEAD", "/", " 200 ", "text/html; charset=utf-8", ""},
		{"HEAD", "/api/status", " 200 ", "application/json", ""},
		{"OPTIONS", "/", " 200 ", "text/plain", ""},
		{"OPTIONS", "/nope", " 200 ", "text/plain", ""},
		{"OPTIONS", "*", " 200 ", "text/plain", ""},
		{"POST", "/", " 405 ", "application/json", `"error":"method not allowed"`},
		{"POST", "/api/status", " 405 ", "application/json", `"error":"method not allowed"`},
		{"PUT", "/", " 405 ", "application/json", `"error":"method not allowed"`},
		{"DELETE", "/api/score", " 405 ", "application/json", `"error":"method not allowed"`},
		{"CONNECT", "example.com:443", " 405 ", "application/json", `"error":"method not allowed"`},
		{"get", "/", " 405 ", "application/json", `"error":"method not allowed"`},
		{"GET", "/api/score", " 405 ", "application/json", `"error":"method not allowed"`},
	}
	for _, c := range cases {
		resp := driftRespond(t, s, c.method, c.target, "192.0.2.10:1234", nil, "")
		if got := statusLine(resp); !strings.Contains(got, c.wantStatus) {
			t.Errorf("%s %s = %q, want%s", c.method, c.target, got, c.wantStatus)
			continue
		}
		if got := headerValue(resp, "Content-Type"); got != c.wantType {
			t.Errorf("%s %s Content-Type = %q, want %q", c.method, c.target, got, c.wantType)
		}
		if c.wantBody != "" && !strings.Contains(respBody(resp), c.wantBody) {
			t.Errorf("%s %s body missing %q: %q", c.method, c.target, c.wantBody, respBody(resp))
		}
		if c.method == "HEAD" && respBody(resp) != "" {
			t.Errorf("HEAD %s wrote a body", c.target)
		}
		if c.method == "OPTIONS" || strings.Contains(c.wantStatus, "405") {
			wantAllow := "GET, HEAD, OPTIONS"
			if c.target == "/api/score" {
				wantAllow = "POST, OPTIONS"
			}
			if got := headerValue(resp, "Allow"); got != wantAllow {
				t.Errorf("%s %s Allow = %q, want %q", c.method, c.target, got, wantAllow)
			}
		}
		assertDriftHeaders(t, c.method+" "+c.target, resp)
	}
	// The game page claims the arena shooter and links the board.
	home := respBody(driftRespond(t, s, "GET", "/", "192.0.2.10:1234", nil, "")) + arenaJS
	for _, want := range []string{"Endless arena", `href="/leaderboard"`, `href="/about"`, "/api/presence", "/api/score", "/api/status"} {
		if !strings.Contains(home, want) {
			t.Errorf("game page missing %q", want)
		}
	}
	// Range/conditional headers are ignored: full 200, no validators.
	for _, h := range []map[string]string{
		{"Range": "bytes=0-9"},
		{"If-None-Match": `"deadbeef-1"`},
		{"If-Modified-Since": "Thu, 01 Jan 1970 00:00:00 GMT"},
		{"If-Match": `"deadbeef-1"`},
	} {
		resp := driftRespond(t, s, "GET", "/favicon.ico", "192.0.2.10:1234", h, "")
		if !strings.Contains(statusLine(resp), " 200 ") || len(respBody(resp)) != len(faviconICO) {
			t.Errorf("conditional/range %v = %q body %d, want full 200", h, statusLine(resp), len(respBody(resp)))
		}
		assertDriftHeaders(t, "favicon conditional", resp)
	}
}

func TestDriftlineHealthAndStatusJSON(t *testing.T) {
	s := &runtimeState{port: 10385, subPath: "zhkarc", runtimeDir: tempDirRetry(t)}
	// Public: a non-loopback peer gets the same health document.
	for _, path := range []string{"/health", "/healthz", "/ping"} {
		resp := driftRespond(t, s, "GET", path, "192.0.2.99:1234", nil, "")
		var doc map[string]interface{}
		if err := json.Unmarshal([]byte(respBody(resp)), &doc); err != nil {
			t.Fatalf("%s body is not JSON: %v (%q)", path, err, respBody(resp))
		}
		if doc["status"] != "ok" || doc["game"] != "driftline" || doc["version"] != "1.0" {
			t.Errorf("%s doc = %v", path, doc)
		}
		if doc["capacity"] != float64(32) {
			t.Errorf("%s capacity = %v, want 32", path, doc["capacity"])
		}
		rooms, _ := doc["rooms"].([]interface{})
		if len(rooms) != 1 {
			t.Errorf("%s rooms = %v", path, doc["rooms"])
		}
	}
	// Exact spelling only: a normalised spelling is an unknown route.
	for _, path := range []string{"/%68ealth", "/./health", "//health", "/x/../health"} {
		resp := driftRespond(t, s, "GET", path, "192.0.2.99:1234", nil, "")
		if !strings.Contains(statusLine(resp), " 404 ") {
			t.Errorf("GET %s = %q, want app 404", path, statusLine(resp))
		}
	}
	// Status shape and lobby counting: loading the game creates a
	// session; a lone status probe does not invent a pilot.
	fresh := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t)}
	st := fresh.status()
	if st.Game != "driftline" || st.Capacity != 32 || len(st.Rooms) != 1 ||
		st.Rooms[0].Name != "arena-1" || st.PlayersOnline != 0 {
		t.Fatalf("fresh status = %+v", st)
	}
	_ = driftRespond(t, fresh, "GET", "/api/status", "192.0.2.1:1", nil, "")
	if got := fresh.status().PlayersOnline; got != 0 {
		t.Fatalf("status probe invented a pilot: %d online", got)
	}
	_ = driftRespond(t, fresh, "GET", "/", "192.0.2.1:1", nil, "")
	if got := fresh.status().PlayersOnline; got != 1 {
		t.Fatalf("game load: %d online, want 1", got)
	}
}

func TestDriftlineScoreXSSClampPersist(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{port: 10385, runtimeDir: dir}
	resp := driftPostScore(t, s, "192.0.2.20:1",
		`{"name":"<script>alert(1)</script>","score":99999999}`)
	if !strings.Contains(statusLine(resp), " 201 ") {
		t.Fatalf("score POST = %q body %q", statusLine(resp), respBody(resp))
	}
	var saved struct {
		Saved bool   `json:"saved"`
		Name  string `json:"name"`
		Score int    `json:"score"`
	}
	if err := json.Unmarshal([]byte(respBody(resp)), &saved); err != nil || !saved.Saved {
		t.Fatalf("score response %q err %v", respBody(resp), err)
	}
	if saved.Score != 1000000 {
		t.Fatalf("clamped score = %d, want 1000000", saved.Score)
	}
	// Negative and fractional scores clamp/truncate; names are capped and
	// control characters stripped.
	resp = driftPostScore(t, s, "192.0.2.21:1", `{"name":"  a\nb  ","score":-5}`)
	if !strings.Contains(respBody(resp), `"score":0`) {
		t.Fatalf("negative score not clamped: %q", respBody(resp))
	}
	// The leaderboard page escapes the name; the JSON API carries it as data.
	board := respBody(driftRespond(t, s, "GET", "/leaderboard", "192.0.2.20:1", nil, ""))
	if strings.Contains(board, "<script>alert(1)</script>") {
		t.Fatalf("leaderboard carries unescaped pilot name:\n%s", board)
	}
	if !strings.Contains(board, "&lt;script&gt;") {
		t.Fatalf("leaderboard missing escaped name:\n%s", board)
	}
	// Persisted to driftline.json in the state dir, and a fresh state
	// over the same dir reads it back (restart parity).
	raw, err := os.ReadFile(filepath.Join(dir, "driftline.json"))
	if err != nil {
		t.Fatalf("driftline.json not persisted: %v", err)
	}
	if !strings.Contains(string(raw), `"score":1000000`) {
		t.Fatalf("persisted board = %s", raw)
	}
	s2 := &runtimeState{port: 10385, runtimeDir: dir}
	api := respBody(driftRespond(t, s2, "GET", "/api/leaderboard", "192.0.2.20:1", nil, ""))
	if !strings.Contains(api, `"score":1000000`) {
		t.Fatalf("restarted board lost the score: %s", api)
	}
	// A fresh deployment has an empty board: no seed scores.
	s3 := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t)}
	if got := s3.driftState().scoreCount(); got != 0 {
		t.Fatalf("fresh board has %d seed scores", got)
	}
}

func TestDriftlineScoreRate413AndBadPayload(t *testing.T) {
	s := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t)}
	// Six accepted submissions per minute per client key; the seventh is
	// 429. A different key is unaffected.
	for i := 0; i < 6; i++ {
		resp := driftPostScore(t, s, "192.0.2.30:1", fmt.Sprintf(`{"name":"p%d","score":%d}`, i, i))
		if !strings.Contains(statusLine(resp), " 201 ") {
			t.Fatalf("submission %d = %q, want 201", i+1, statusLine(resp))
		}
	}
	resp := driftPostScore(t, s, "192.0.2.30:2", `{"name":"p7","score":7}`)
	if !strings.Contains(statusLine(resp), " 429 ") ||
		!strings.Contains(respBody(resp), `"error":"too many requests"`) {
		t.Fatalf("7th submission = %q %q, want 429", statusLine(resp), respBody(resp))
	}
	resp = driftPostScore(t, s, "192.0.2.31:1", `{"name":"other","score":1}`)
	if !strings.Contains(statusLine(resp), " 201 ") {
		t.Fatalf("other client blocked by rate limit: %q", statusLine(resp))
	}
	// Oversized score body: 413 JSON, and it does not spend the budget.
	big := `{"name":"` + strings.Repeat("a", 5000) + `","score":1}`
	resp = driftPostScore(t, s, "192.0.2.32:1", big)
	if !strings.Contains(statusLine(resp), " 413 ") ||
		!strings.Contains(respBody(resp), `"error":"payload too large"`) {
		t.Fatalf("oversized score = %q %q, want 413", statusLine(resp), respBody(resp))
	}
	// Malformed payloads: 400, no score recorded.
	before := s.driftState().scoreCount()
	for _, payload := range []string{`not json`, `{"name":1}`, `{"score":"x"}`, `{"score":1} trailing`, ``} {
		resp = driftPostScore(t, s, "192.0.2.33:1", payload)
		if !strings.Contains(statusLine(resp), " 400 ") {
			t.Errorf("payload %q = %q, want 400", payload, statusLine(resp))
		}
	}
	if got := s.driftState().scoreCount(); got != before {
		t.Fatalf("bad payloads recorded scores: %d -> %d", before, got)
	}
	// Top-100 keep: the board never grows past the cap.
	st := (&runtimeState{runtimeDir: tempDirRetry(t)}).driftState()
	for i := 0; i < 150; i++ {
		st.addScore("", "pilot", i)
	}
	if got := st.scoreCount(); got != 100 {
		t.Fatalf("board keeps %d, want 100", got)
	}
	if top := st.scoresSnapshot(20); len(top) != 20 || top[0].Score != 149 {
		t.Fatalf("snapshot = %v", top)
	}
}

func TestDriftlineSubscriptionUnauthIsApp404(t *testing.T) {
	t.Setenv("ACCESS_TOKEN", "test-token-value")
	t.Setenv("SUB_TOKEN", "")
	s := &runtimeState{port: 10385, subPath: "zhkarc", runtimeDir: tempDirRetry(t)}
	s.cachedSub = "c3Vic2NyaXB0aW9u"
	unknown := driftRespond(t, s, "GET", "/definitely-not-a-page", "192.0.2.40:1", nil, "")
	for _, target := range []string{"/zhkarc", "/zhkarc?token=wrong", "/%7ahkarc", "//zhkarc"} {
		resp := driftRespond(t, s, "GET", target, "192.0.2.40:1", nil, "")
		if !strings.Contains(statusLine(resp), " 404 ") {
			t.Errorf("GET %s unauthenticated = %q, want app 404", target, statusLine(resp))
		}
		if respBody(resp) != respBody(unknown) {
			t.Errorf("GET %s 404 body differs from unknown-path 404:\n%q\n%q",
				target, respBody(resp), respBody(unknown))
		}
		if strings.Contains(resp, "c3Vic2NyaXB0aW9u") {
			t.Errorf("GET %s leaked the subscription", target)
		}
		assertDriftHeaders(t, "unauth sub", resp)
	}
	// The right token still serves, by query and by header.
	resp := driftRespond(t, s, "GET", "/zhkarc?token=test-token-value", "192.0.2.40:1", nil, "")
	if !strings.Contains(statusLine(resp), " 200 ") || respBody(resp) != "c3Vic2NyaXB0aW9u" {
		t.Fatalf("authenticated subscription = %q %q", statusLine(resp), respBody(resp))
	}
	resp = driftRespond(t, s, "GET", "/zhkarc", "192.0.2.40:1",
		map[string]string{"X-Sub-Token": "test-token-value"}, "")
	if !strings.Contains(statusLine(resp), " 200 ") {
		t.Fatalf("header-token subscription = %q", statusLine(resp))
	}
	// OPTIONS on the subscription path is the same OPTIONS as anywhere.
	resp = driftRespond(t, s, "OPTIONS", "/zhkarc", "192.0.2.40:1", nil, "")
	if !strings.Contains(statusLine(resp), " 200 ") || strings.Contains(resp, "c3Vic2NyaXB0aW9u") {
		t.Fatalf("OPTIONS subscription = %q", statusLine(resp))
	}
}

// driftWordlist is the vocabulary that must not survive the pivot in any
// rendered cover form.
var driftWordlist = []string{
	"Kestrel", "kestrel", "nginx", "Alt-Svc", "ETag", "Last-Modified",
	"Accept-Ranges", "journal", "sitemap", "apple-touch-icon",
	"inter-subset", "Thumbnails", "/api/list", "sthttpd",
}

func TestDriftlineRetiredTemplatesClean(t *testing.T) {
	s := &runtimeState{}
	for _, tc := range []struct{ target, marker string }{
		{"/tmp/app.py", "# Driftline game server."},
		{"/tmp/index.js", "// Driftline - realtime browser shooter game server."},
	} {
		rendered := s.buildRetiredServer(tc.target)
		if !strings.Contains(rendered, tc.marker) {
			t.Errorf("%s: missing marker %q", tc.target, tc.marker)
		}
		if strings.Contains(rendered, "__SITE_JSON__") {
			t.Errorf("%s: placeholder not substituted", tc.target)
		}
		for _, banned := range driftWordlist {
			if strings.Contains(rendered, banned) {
				t.Errorf("%s: rendered template still carries %q", tc.target, banned)
			}
		}
		// No seed scores baked in: the placeholder renders as {} and no
		// pilot rows ship in the template.
		if !strings.Contains(rendered, "{}") {
			t.Errorf("%s: placeholder not rendered as {}", tc.target)
		}
		if !strings.Contains(rendered, "Driftline/1.0") &&
			!strings.Contains(rendered, "'Driftline/'") &&
			!strings.Contains(rendered, "\"Driftline/\"") {
			t.Errorf("%s: template does not construct Driftline/1.0 token", tc.target)
		}
		for _, route := range []string{"/leaderboard", "/about", "/api/status",
			"/api/rooms", "/api/leaderboard", "/api/assets", "/api/score", "/health",
			"/healthz", "/ping", "/favicon.ico", "/robots.txt", "/api/presence",
			"driftline.json"} {
			if !strings.Contains(rendered, route) {
				t.Errorf("%s: template missing %q", tc.target, route)
			}
		}
	}
	// Template syntax, where the runtime is available.
	dir := tempDirRetry(t)
	py := filepath.Join(dir, "app.py")
	if err := os.WriteFile(py, []byte(s.buildRetiredServer(py)), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("python3"); err == nil {
		if out, err := exec.Command("python3", "-m", "py_compile", py).CombinedOutput(); err != nil {
			t.Fatalf("retired python does not compile: %v\n%s", err, out)
		}
	}
	js := filepath.Join(dir, "index.js")
	if err := os.WriteFile(js, []byte(s.buildRetiredServer(js)), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("node"); err == nil {
		if out, err := exec.Command("node", "--check", js).CombinedOutput(); err != nil {
			t.Fatalf("retired node does not parse: %v\n%s", err, out)
		}
	}
}

// driftParity compares a live response with a retired-template response
// semantically: same status, Driftline token, content type, Allow set,
// core header order, no forbidden headers, and the same body family
// (JSON error/document shape, HTML game/error page, robots text, icon).
// Page bytes themselves are each form's own rendering of the same game.
func driftParity(t *testing.T, what string,
	liveStatus, retStatus int,
	liveOrder, retOrder []string,
	liveVals, retVals map[string]string,
	liveBody, retBody []byte) {
	t.Helper()
	if liveStatus != retStatus {
		t.Errorf("%s: status live=%d retired=%d", what, liveStatus, retStatus)
	}
	for _, side := range []struct {
		name  string
		order []string
		vals  map[string]string
	}{{"live", liveOrder, liveVals}, {"retired", retOrder, retVals}} {
		if got := side.vals["Server"]; got != "Driftline/1.0" {
			t.Errorf("%s: %s Server = %q, want Driftline/1.0", what, side.name, got)
		}
		for _, banned := range []string{"Alt-Svc", "ETag", "Last-Modified",
			"Accept-Ranges", "Content-Range"} {
			if _, ok := side.vals[banned]; ok {
				t.Errorf("%s: %s sends forbidden header %s", what, side.name, banned)
			}
		}
		// Core headers appear in the game's order.
		core := []string{"Server", "Date", "Content-Type", "Content-Length",
			"Cache-Control", "X-Content-Type-Options"}
		idx := 0
		for _, name := range side.order {
			if idx < len(core) && name == core[idx] {
				idx++
			}
		}
		if idx != len(core) {
			t.Errorf("%s: %s core header order broken: %v", what, side.name, side.order)
		}
		if got := side.vals["X-Content-Type-Options"]; got != "nosniff" {
			t.Errorf("%s: %s X-Content-Type-Options = %q", what, side.name, got)
		}
	}
	normType := func(v string) string {
		return strings.TrimSpace(strings.Split(v, ";")[0])
	}
	if normType(liveVals["Content-Type"]) != normType(retVals["Content-Type"]) {
		t.Errorf("%s: Content-Type live=%q retired=%q", what,
			liveVals["Content-Type"], retVals["Content-Type"])
	}
	if liveVals["Allow"] != retVals["Allow"] {
		t.Errorf("%s: Allow live=%q retired=%q", what, liveVals["Allow"], retVals["Allow"])
	}
	// Body family.
	liveJSON := normType(liveVals["Content-Type"]) == "application/json"
	retJSON := normType(retVals["Content-Type"]) == "application/json"
	if liveJSON != retJSON {
		t.Errorf("%s: body family differs (live JSON=%v retired JSON=%v): live %q retired %q",
			what, liveJSON, retJSON, liveBody, retBody)
		return
	}
	if liveJSON && len(liveBody) > 0 && len(retBody) > 0 {
		var liveDoc, retDoc map[string]interface{}
		if err := json.Unmarshal(liveBody, &liveDoc); err != nil {
			t.Errorf("%s: live JSON does not parse: %v", what, err)
			return
		}
		if err := json.Unmarshal(retBody, &retDoc); err != nil {
			t.Errorf("%s: retired JSON does not parse: %v (%q)", what, err, retBody)
			return
		}
		for k := range liveDoc {
			if _, ok := retDoc[k]; !ok {
				t.Errorf("%s: retired JSON missing key %q (live %v retired %v)",
					what, k, liveDoc, retDoc)
			}
		}
		if e, ok := liveDoc["error"]; ok && retDoc["error"] != e {
			t.Errorf("%s: JSON error live=%v retired=%v", what, e, retDoc["error"])
		}
		for _, k := range []string{"game", "version", "capacity", "status"} {
			if v, ok := liveDoc[k]; ok && retDoc[k] != v {
				t.Errorf("%s: JSON %s live=%v retired=%v", what, k, v, retDoc[k])
			}
		}
		return
	}
	if normType(liveVals["Content-Type"]) == "text/html" {
		for _, side := range []struct {
			name string
			body []byte
		}{{"live", liveBody}, {"retired", retBody}} {
			if len(side.body) == 0 {
				continue // HEAD
			}
			if !bytes.Contains(bytes.ToLower(side.body), []byte("driftline")) &&
				!bytes.Contains(side.body, []byte(fmt.Sprint(liveStatus))) {
				t.Errorf("%s: %s HTML body names neither Driftline nor %d: %q",
					what, side.name, liveStatus, side.body)
			}
		}
	}
	if normType(liveVals["Content-Type"]) == "text/plain" &&
		len(liveBody) > 0 && len(retBody) > 0 &&
		!bytes.Equal(liveBody, retBody) {
		t.Errorf("%s: text body live=%q retired=%q", what, liveBody, retBody)
	}
}
