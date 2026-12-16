package main

// Batch 5 tests (live form): the canonical console log -- startup
// sequence, bounded access/score lines, unknown routes never logged --
// and the lobby count with no frontend floor and refresh-only API
// polls.

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// batch5Capture points the state's console logger at a buffer.
func batch5Capture(s *runtimeState) *bytes.Buffer {
	var buf bytes.Buffer
	s.logger().out = &buf
	return &buf
}

var batch5LinePrefix = regexp.MustCompile(
	`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} driftline `)

// batch5Messages strips the canonical timestamp prefix from each line,
// failing on any line that does not carry it.
func batch5Messages(t *testing.T, raw string) []string {
	t.Helper()
	raw = strings.TrimRight(raw, "\n")
	if raw == "" {
		return nil
	}
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		loc := batch5LinePrefix.FindStringIndex(line)
		if loc == nil {
			t.Fatalf("line %d lacks canonical prefix: %q", i, line)
		}
		lines[i] = line[loc[1]:]
	}
	return lines
}

func TestBatch5StartupSequence(t *testing.T) {
	assetDir := tempDirRetry(t)
	stateDir := tempDirRetry(t)
	baseDir := tempDirRetry(t)
	asset1 := []byte("asset-one")
	asset2 := []byte("asset-two-longer")
	for name, content := range map[string][]byte{
		"driftline-assets-1.pack": asset1, "driftline-assets-2.pack": asset2,
	} {
		if err := os.WriteFile(filepath.Join(assetDir, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Since the store merge the state files are the store in the
	// state directory and settings in the deployment root.
	shards := map[string][]byte{"driftline-store.json": []byte("a"), "driftline-settings.dat": []byte("ccc")}
	for name, content := range shards {
		dir := stateDir
		if name == "driftline-settings.dat" {
			dir = baseDir
		}
		if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("ASSET_CACHE_DIR", assetDir)
	t.Setenv("SYNC_HOST", "")
	s := &runtimeState{port: 10385, hy2Port: 10385, argoPort: 18801,
		inRealPort: 19001, runtimeDir: stateDir, baseDir: baseDir}
	buf := batch5Capture(s)
	s.logStartup()
	s.logStartup() // once only: a retried boot must not repeat it
	want := []string{
		"presence socket ready",
		"session worker ready",
		"udp telemetry listening on 10385",
		fmt.Sprintf("game files verified, 4 files, %d bytes total",
			len(asset1)+len(asset2)+1+3),
		"leaderboard sync off",
		"listening on http://0.0.0.0:10385 (tcp+udp), capacity 32",
	}
	got := batch5Messages(t, buf.String())
	if len(got) != len(want) {
		t.Fatalf("startup lines = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("startup line %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestBatch5StartupMissingAssetAndSyncHost(t *testing.T) {
	t.Setenv("ASSET_CACHE_DIR", tempDirRetry(t)) // empty: both assets missing
	t.Setenv("SYNC_HOST", "https://sync.example.com:8443/path?token=secret")
	s := &runtimeState{port: 8080, argoPort: 18802, inRealPort: 19002,
		runtimeDir: tempDirRetry(t)}
	buf := batch5Capture(s)
	s.logStartup()
	got := batch5Messages(t, buf.String())
	want := []string{
		"presence socket ready",
		"session worker ready",
		"udp telemetry listening on 8080",
		"asset pack still missing driftline-assets-1.pack after 5 retries; " +
			"the game runs without the cached pack",
		"asset pack still missing driftline-assets-2.pack after 5 retries; " +
			"the game runs without the cached pack",
		"game files verified, 0 files, 0 bytes total",
		"leaderboard sync enabled for sync.example.com:8443",
		"listening on http://0.0.0.0:8080 (tcp+udp), capacity 32",
	}
	if len(got) != len(want) {
		t.Fatalf("startup lines = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("startup line %d = %q, want %q", i, got[i], want[i])
		}
	}
	if strings.Contains(buf.String(), "secret") {
		t.Fatalf("sync line leaked query: %q", buf.String())
	}
	// Sanitisation bounds whatever SYNC_HOST carries.
	for raw, wantHost := range map[string]string{
		"":                                  "",
		"  sync.example.com  ":              "sync.example.com",
		"user@sync.example.com:9000":        "sync.example.com:9000",
		"evil\n2026-01-01 driftline status": "evil",
		strings.Repeat("a", 200):            strings.Repeat("a", 64),
		"!!!":                               "",
	} {
		if got := sanitizeSyncHost(raw); got != wantHost {
			t.Errorf("sanitizeSyncHost(%q) = %q, want %q", raw, got, wantHost)
		}
	}
}

func TestBatch5AccessLogKnownOnly(t *testing.T) {
	s := &runtimeState{port: 10385, subPath: "zhkarc", runtimeDir: tempDirRetry(t)}
	buf := batch5Capture(s)
	// Known routes, allowlisted methods/statuses, v4 and v6 peers.
	s.logAccessLine("203.0.113.9", "GET", "/", 200)
	s.logAccessLine("2001:db8::1", "HEAD", "/api/status", 200)
	s.logAccessLine("203.0.113.9", "POST", "/api/score", 201)
	s.logAccessLine("203.0.113.9", "GET", "/ws", 101)
	s.logAccessLine("::1", "OPTIONS", "/health", 200)
	// Never logged: unknown routes (subscription probing included),
	// unlisted methods/statuses, unparseable addresses.
	s.logAccessLine("203.0.113.9", "GET", "/zhkarc", 200)
	s.logAccessLine("203.0.113.9", "GET", "/definitely-not-a-page", 404)
	s.logAccessLine("203.0.113.9", "DELETE", "/", 405)
	s.logAccessLine("203.0.113.9", "GET", "/", 418)
	s.logAccessLine("999.1.1.1", "GET", "/", 200)
	s.logAccessLine("", "GET", "/", 200)
	want := []string{
		"203.0.113.9 GET / 200",
		"2001:db8::1 HEAD /api/status 200",
		"203.0.113.9 POST /api/score 201",
		"203.0.113.9 GET /ws 101",
		"::1 OPTIONS /health 200",
	}
	got := batch5Messages(t, buf.String())
	if len(got) != len(want) {
		t.Fatalf("access lines = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("access line %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestBatch5AccessLogAfterRespond(t *testing.T) {
	s := &runtimeState{port: 10385, subPath: "zhkarc", runtimeDir: tempDirRetry(t)}
	s.cachedSub = "c3Vic2NyaXB0aW9u"
	buf := batch5Capture(s)
	// Drive requests the way serveFrontend does: respond, then log.
	drive := func(method, target string) {
		t.Helper()
		var rb strings.Builder
		rb.WriteString(method + " " + target + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
		br := bufio.NewReader(strings.NewReader(rb.String()))
		_, req, err := readRequestHead(br)
		if err != nil {
			t.Fatalf("parse %s %s: %v", method, target, err)
		}
		req.remote = "192.0.2.7:40000"
		var out bytes.Buffer
		bw := bufio.NewWriter(&out)
		body, err := readCoverBody(br, bw, req)
		if err != nil {
			t.Fatalf("body %s %s: %v", method, target, err)
		}
		s.respond(bw, req, body, req.keepAlive)
		_ = bw.Flush()
		s.logAccess(req)
	}
	drive("GET", "/")
	drive("GET", "/zhkarc")      // subscription: invisible
	drive("GET", "/nope")        // unknown: invisible
	drive("OPTIONS", "/zhkarc")  // unknown path: invisible
	drive("POST", "/api/status") // known path, 405: logged
	got := batch5Messages(t, buf.String())
	want := []string{"192.0.2.7 GET / 200", "192.0.2.7 POST /api/status 405"}
	if len(got) != len(want) {
		t.Fatalf("access lines = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("access line %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestBatch5LogBudgetsAndSuppressedSummary(t *testing.T) {
	s := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t)}
	buf := batch5Capture(s)
	for i := 0; i < driftlineAccessPerMinute+5; i++ {
		s.logAccessLine("192.0.2.1", "GET", "/", 200)
	}
	for i := 0; i < driftlineScorePerMinute+3; i++ {
		s.logScore(100 + i)
	}
	got := batch5Messages(t, buf.String())
	if len(got) != driftlineAccessPerMinute+driftlineScorePerMinute {
		t.Fatalf("budgeted lines = %d, want %d: %q", len(got),
			driftlineAccessPerMinute+driftlineScorePerMinute, got)
	}
	if got[driftlineAccessPerMinute] != "score submitted score=100" {
		t.Fatalf("first score line = %q", got[driftlineAccessPerMinute])
	}
	// Next window: each budget summarises its suppressed lines once,
	// before the line that opens the window.
	l := s.logger()
	l.mu.Lock()
	l.access.windowStart = time.Now().Add(-2 * time.Minute)
	l.score.windowStart = time.Now().Add(-2 * time.Minute)
	l.mu.Unlock()
	buf.Reset()
	s.logAccessLine("192.0.2.1", "GET", "/", 200)
	s.logScore(7)
	got = batch5Messages(t, buf.String())
	want := []string{
		"(5 similar log lines suppressed)",
		"192.0.2.1 GET / 200",
		"(3 similar log lines suppressed)",
		"score submitted score=7",
	}
	if len(got) != len(want) {
		t.Fatalf("summary lines = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("summary line %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestBatch5ScoreLogAndPersistFailure(t *testing.T) {
	s := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t)}
	buf := batch5Capture(s)
	resp := driftPostScore(t, s, "192.0.2.20:1", `{"name":"ace","score":42}`)
	if !strings.Contains(statusLine(resp), " 201 ") {
		t.Fatalf("score POST = %q", statusLine(resp))
	}
	if got := batch5Messages(t, buf.String()); len(got) != 1 ||
		got[0] != "score submitted score=42" {
		t.Fatalf("score log = %q", got)
	}
	if strings.Contains(resp, "Set-Cookie") {
		t.Fatalf("score issued a session cookie:\n%s", resp)
	}
	// A state directory that cannot be written: exact failure line,
	// no score-submitted line, score still answered.
	blocker := filepath.Join(tempDirRetry(t), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	s2 := &runtimeState{port: 10385, runtimeDir: blocker}
	buf2 := batch5Capture(s2)
	resp = driftPostScore(t, s2, "192.0.2.21:1", `{"name":"ace","score":9}`)
	if !strings.Contains(statusLine(resp), " 201 ") {
		t.Fatalf("unpersisted score POST = %q", statusLine(resp))
	}
	if got := batch5Messages(t, buf2.String()); len(got) != 1 ||
		got[0] != "score store write failed" {
		t.Fatalf("persist failure log = %q", got)
	}
}

func TestBatch5PlayersOnlineNoFrontendFloorPollNoCreate(t *testing.T) {
	s := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t)}
	batch5Capture(s)
	cookie := map[string]string{
		"Cookie": "driftline_session=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	// A status poll creates nothing, with or without a cookie.
	_ = driftRespond(t, s, "GET", "/api/status", "192.0.2.1:1", nil, "")
	_ = driftRespond(t, s, "GET", "/api/status", "192.0.2.1:1", cookie, "")
	if got := s.status().PlayersOnline; got != 0 {
		t.Fatalf("status poll invented a pilot: %d online", got)
	}
	// A score submission creates nothing and issues no cookie.
	resp := driftPostScore(t, s, "192.0.2.1:1", `{"name":"ace","score":1}`)
	if strings.Contains(resp, "Set-Cookie") {
		t.Fatalf("score issued a session cookie:\n%s", resp)
	}
	if got := s.status().PlayersOnline; got != 0 {
		t.Fatalf("score invented a pilot: %d online", got)
	}
	// The game still creates: one session, refreshed (not duplicated)
	// by the poll and the score that follow it.
	_ = driftRespond(t, s, "GET", "/", "192.0.2.1:1", cookie, "")
	_ = driftRespond(t, s, "GET", "/api/status", "192.0.2.1:1", cookie, "")
	_ = driftPostScore(t, s, "192.0.2.1:1", `{"name":"ace","score":2}`)
	if got := s.status().PlayersOnline; got != 1 {
		t.Fatalf("game session players_online = %d, want 1", got)
	}
	// Joined sockets add; the total caps at capacity.
	st := s.driftState()
	for i := 0; i < driftlineCapacity+5; i++ {
		st.socketJoined()
	}
	if got := s.status().PlayersOnline; got != driftlineCapacity {
		t.Fatalf("capped players_online = %d, want %d", got, driftlineCapacity)
	}
}

// Cookieless page loads from one address are one pilot, however many
// times the page is fetched: presence keys on the address until the
// issued cookie is presented back, and the handover retires the
// address entry instead of double-counting the browser.
func TestBatch5CookielessLoadsCountOnce(t *testing.T) {
	s := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t)}
	batch5Capture(s)
	for i := 0; i < 3; i++ {
		_ = driftRespond(t, s, "GET", "/", "192.0.2.9:1", nil, "")
	}
	if got := s.status().PlayersOnline; got != 1 {
		t.Fatalf("cookieless loads players_online = %d, want 1", got)
	}
	cookie := map[string]string{
		"Cookie": "driftline_session=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}
	_ = driftRespond(t, s, "GET", "/", "192.0.2.9:1", cookie, "")
	if got := s.status().PlayersOnline; got != 1 {
		t.Fatalf("cookie handover players_online = %d, want 1", got)
	}
}
