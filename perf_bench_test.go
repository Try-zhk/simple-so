package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func BenchmarkWriteArena(b *testing.B) {
	req := &requestHead{method: "GET", headers: map[string]string{}}
	bw := bufio.NewWriterSize(io.Discard, 4096)
	b.ReportAllocs()
	b.SetBytes(int64(len(driftlineArenaPageBytes)))
	for i := 0; i < b.N; i++ {
		_ = writeResponse(bw, req, 200, htmlContent, driftlineArenaPageBytes, nil, true)
	}
}
func BenchmarkWriteSmall(b *testing.B) {
	req := &requestHead{method: "GET", headers: map[string]string{}}
	bw := bufio.NewWriterSize(io.Discard, 4096)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = writeResponse(bw, req, 200, robotsContent, (&runtimeState{}).robotsBody(), nil, true)
	}
}
func BenchmarkLeaderboard(b *testing.B) {
	scores := make([]scoreEntry, 20)
	for i := range scores {
		scores[i] = scoreEntry{Name: "pilot<>&", Score: 1000 - i}
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		bp, page := jsonBuf()
		page = appendLeaderboardPage(page, scores)
		putJSONBuf(bp, page)
	}
}
func BenchmarkErrorPage(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = notFoundPage()
	}
}
func BenchmarkHTTPDate(b *testing.B) {
	now := time.Now()
	var stack [29]byte
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = appendHTTPDate(stack[:0], now.UTC())
	}
}

// Batch-5 benches: the pooled per-connection bufio pair, the
// room-full shed head, and the relay 101 header injection.
func BenchmarkFrontendBuffers(b *testing.B) {
	src := bytes.NewReader(nil)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		src.Reset(nil)
		br := frontendReader(src)
		bw := frontendWriter(io.Discard)
		putFrontendReader(br)
		putFrontendWriter(bw)
	}
}
func BenchmarkServiceUnavailable(b *testing.B) {
	now := time.Now()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		bp, buf := jsonBuf()
		buf = appendServiceUnavailable(buf, now)
		putJSONBuf(bp, buf)
	}
}
func BenchmarkInjectRelayHead(b *testing.B) {
	head := []byte("HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = injectRelayHeadHeaders(head)
	}
}
func BenchmarkStatusJSON(b *testing.B) {
	s := &runtimeState{}
	req := &requestHead{method: "GET", headers: map[string]string{}}
	bw := bufio.NewWriterSize(io.Discard, 4096)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		players, uptime := s.statusValues()
		bp, body := jsonBuf()
		body = appendStatusJSON(body, simSnapshot{players: players, rooms: []driftlineRoom{{Name: "arena-1", Players: players, Capacity: driftlineCapacity}}}, uptime)
		_ = writeResponse(bw, req, 200, jsonContent, body, nil, true)
		putJSONBuf(bp, body)
	}
}

// Allocation evidence for the frontend parse and the relay splice:
// parseRequestHead measured 4008 ns/op, 1792 B/op, 20 allocs/op for
// this head before the in-place parser; the WS feed measured a fresh
// 32 KiB allocation and copy per chunk before it parsed in place.
var benchHead = []byte("GET /api/status HTTP/1.1\r\nHost: example.com\r\n" +
	"User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36\r\n" +
	"Accept: */*\r\nAccept-Language: en-US,en;q=0.9\r\n" +
	"Accept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n" +
	"Cookie: driftline_session=0123456789abcdef0123456789abcdef\r\n\r\n")

func BenchmarkParseHead(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		r, err := parseRequestHead(benchHead)
		if err != nil || r.path != "/api/status" {
			b.Fatal(err)
		}
	}
}
func BenchmarkReadParseHead(b *testing.B) {
	b.ReportAllocs()
	br := bufio.NewReaderSize(bytes.NewReader(nil), 4096)
	for i := 0; i < b.N; i++ {
		br.Reset(bytes.NewReader(benchHead))
		_, r, err := readRequestHead(br)
		if err != nil || r.path != "/api/status" {
			b.Fatal(err)
		}
	}
}
func BenchmarkNormalizeSimple(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		p, ok := normalizePath("/api/status")
		if !ok || p != "/api/status" {
			b.Fatal(p)
		}
	}
}
func BenchmarkWSFeedPayload(b *testing.B) {
	chunk := make([]byte, 32<<10)
	f := &wsDownstreamFilter{dst: io.Discard, inPayload: true, payloadLeft: 1 << 40}
	b.ReportAllocs()
	b.SetBytes(int64(len(chunk)))
	for i := 0; i < b.N; i++ {
		if err := f.feed(chunk); err != nil {
			b.Fatal(err)
		}
	}
}
func BenchmarkWSFeedSmallFrames(b *testing.B) {
	var buf bytes.Buffer
	payload := bytes.Repeat([]byte{0x61}, 512)
	for buf.Len() < 32<<10 {
		buf.Write([]byte{0x82, 126, 2, 0})
		buf.Write(payload)
	}
	chunk := buf.Bytes()
	f := &wsDownstreamFilter{dst: io.Discard}
	b.ReportAllocs()
	b.SetBytes(int64(len(chunk)))
	for i := 0; i < b.N; i++ {
		f.buf = f.buf[:0]
		f.inPayload = false
		f.payloadLeft = 0
		if err := f.feed(chunk); err != nil {
			b.Fatal(err)
		}
	}
}

// Batch-3 candidates: the access line every cover request logs, and
// the per-connection client key. Before batch 3 (300k iters):
// LogAccessLine 1203 ns/op, 216 B/op, 9 allocs/op; ParseHead
// 2142 ns, 1032 B, 13 allocs; ReadParseHead 2967 ns, 1592 B, 15;
// WriteSmall 385 ns; HTTPDate 251 ns; StatusJSON 2642 ns, 560 B,
// 6 allocs. After: 403 ns/0/0, 1500 ns/824 B/5, 2143 ns/1384 B/7,
// 248 ns, 108 ns, 2006 ns/336 B/4.
func BenchmarkLogAccessLine(b *testing.B) {
	s := &runtimeState{coverLog: &coverLogger{
		access: logBudget{perMinute: 1 << 30},
		out:    io.Discard,
	}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s.logAccessLine("203.0.113.7", "GET", "/api/status", 200)
	}
}
func BenchmarkClientKeyAddr(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if clientKeyAddr("203.0.113.7:54321") != "203.0.113.7" {
			b.Fatal("key")
		}
	}
}

// Batch-3 equivalence: the hand-appended dates must spell exactly
// what Format spelled, across weekday/month/year boundaries.
func TestAppendDatesMatchFormat(t *testing.T) {
	for _, ts := range []time.Time{
		time.Date(2026, 12, 12, 7, 3, 8, 0, time.UTC),
		time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(999, 2, 3, 4, 5, 6, 0, time.UTC),
		time.Date(2031, 10, 31, 23, 59, 59, 0, time.UTC),
		time.Date(2024, 2, 29, 12, 30, 45, 0, time.UTC),
	} {
		if got, want := string(appendHTTPDate(nil, ts.UTC())), ts.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"); got != want {
			t.Fatalf("appendHTTPDate(%v) = %q, want %q", ts, got, want)
		}
		if got, want := string(appendLogTime(nil, ts)), ts.Format("2006-01-02 15:04:05"); got != want {
			t.Fatalf("appendLogTime(%v) = %q, want %q", ts, got, want)
		}
	}
}

// Batch-4 candidates: the full access-log entry (not just the line
// formatter), the status/rooms/health/leaderboard JSON answers as
// respond builds them, score-name sanitising, the session-cookie and
// query scans, and the relay head terminator search.
func BenchmarkLogAccess(b *testing.B) {
	s := &runtimeState{subPath: "zhkarc", coverLog: &coverLogger{
		access: logBudget{perMinute: 1 << 30},
		out:    io.Discard,
	}}
	req := &requestHead{method: "GET", path: "/api/status",
		remote: "203.0.113.7:54321", respStatus: 200,
		headers: map[string]string{}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s.logAccess(req)
	}
}
func BenchmarkRespondStatus(b *testing.B) {
	s := &runtimeState{subPath: "zhkarc"}
	req := &requestHead{method: "GET", path: "/api/status", rawPath: "/api/status",
		remote: "203.0.113.7:54321", headers: map[string]string{
			"cookie": "driftline_session=0123456789abcdef0123456789abcdef"}}
	bw := bufio.NewWriterSize(io.Discard, 4096)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s.respond(bw, req, coverBody{}, true)
	}
}
func BenchmarkRespondRooms(b *testing.B) {
	s := &runtimeState{subPath: "zhkarc"}
	req := &requestHead{method: "GET", path: "/api/rooms", rawPath: "/api/rooms",
		remote: "203.0.113.7:54321", headers: map[string]string{}}
	bw := bufio.NewWriterSize(io.Discard, 4096)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s.respond(bw, req, coverBody{}, true)
	}
}
func BenchmarkRespondHealth(b *testing.B) {
	s := &runtimeState{subPath: "zhkarc"}
	req := &requestHead{method: "GET", path: "/health", rawPath: "/health",
		remote: "203.0.113.7:54321", headers: map[string]string{}}
	bw := bufio.NewWriterSize(io.Discard, 4096)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s.respond(bw, req, coverBody{}, true)
	}
}
func BenchmarkRespondLeaderboardJSON(b *testing.B) {
	s := &runtimeState{subPath: "zhkarc"}
	st := s.driftState()
	for i := 0; i < 20; i++ {
		st.scores = append(st.scores, scoreEntry{Name: "pilot<>&", Score: 1000 - i, At: 1700000000})
	}
	req := &requestHead{method: "GET", path: "/api/leaderboard", rawPath: "/api/leaderboard",
		remote: "203.0.113.7:54321", headers: map[string]string{}}
	bw := bufio.NewWriterSize(io.Discard, 4096)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s.respond(bw, req, coverBody{}, true)
	}
}
func BenchmarkSanitizeName(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if sanitizeScoreName("  pilot-42  ") != "pilot-42" {
			b.Fatal("name")
		}
	}
}
func BenchmarkSessionCookie(b *testing.B) {
	req := &requestHead{headers: map[string]string{
		"cookie": "theme=dark; driftline_session=0123456789abcdef0123456789abcdef; x=1"}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if sessionCookieFromRequest(req) == "" {
			b.Fatal("cookie")
		}
	}
}
func BenchmarkQueryValue(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if queryValue("a=1&token=abc123&b=2", "token") != "abc123" {
			b.Fatal("query")
		}
	}
}
func BenchmarkAppErrorPage(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = appErrorPage(500, "Internal Server Error", "internal server error")
	}
}

// Batch-4 equivalence: the hand-appended JSON documents must spell
// exactly what encoding/json (HTML escaping off, the old writeJSON
// form) spelled for the same values, including hostile strings.
func jsonDoc(t *testing.T, v interface{}) string {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return strings.TrimRight(buf.String(), "\n")
}

func TestAppendJSONStringMatchesEncodingJSON(t *testing.T) {
	cases := []string{"", "pilot", `a"b\c`, "<>&", "a/b",
		"\x00\x01\x08\x0c\n\r\t\x0b\x1f\x7f", "\xff\xfe\x80",
		"héllo→", "\u2028\u2029", "\u2028x\u2029", "\xc3\x28", "tab\tname"}
	for i := 0; i < 256; i++ {
		cases = append(cases, string([]byte{byte(i)}))
	}
	for _, s := range cases {
		if got, want := string(appendJSONString(nil, s)), jsonDoc(t, s); got != want {
			t.Fatalf("appendJSONString(%q) = %s, want %s", s, got, want)
		}
	}
}

func TestAppendJSONDocumentsMatchEncodingJSON(t *testing.T) {
	for _, tc := range []struct {
		players int
		uptime  int64
	}{{0, 0}, {3, 3661}, {32, 999999}} {
		st := driftlineStatus{Game: "driftline", Version: "1.0",
			UptimeS: tc.uptime, PlayersOnline: tc.players,
			Capacity: driftlineCapacity,
			Rooms: []driftlineRoom{{Name: "arena-1", Players: tc.players,
				Capacity: driftlineCapacity}},
			AssetPack: "driftline-assets-1.0"}
		if got, want := string(appendStatusJSON(nil, simSnapshot{players: tc.players, rooms: st.Rooms}, tc.uptime)),
			jsonDoc(t, st); got != want {
			t.Fatalf("status = %s, want %s", got, want)
		}
		rooms := struct {
			Rooms []driftlineRoom `json:"rooms"`
		}{st.Rooms}
		if got, want := string(appendRoomsJSON(nil, simSnapshot{players: tc.players, rooms: st.Rooms})),
			jsonDoc(t, rooms); got != want {
			t.Fatalf("rooms = %s, want %s", got, want)
		}
		health := struct {
			Status string `json:"status"`
			driftlineStatus
		}{"ok", st}
		b := append([]byte(`{"status":"ok",`),
			appendStatusFields(nil, simSnapshot{players: tc.players, rooms: st.Rooms}, tc.uptime)...)
		b = append(b, '}')
		if got, want := string(b), jsonDoc(t, health); got != want {
			t.Fatalf("health = %s, want %s", got, want)
		}
	}
	// Scores: empty board is [], hostile names escape identically.
	st := &driftlineState{sessions: map[string]time.Time{},
		scoreHits: map[string][]time.Time{}}
	if got := string(st.appendScoresJSON(nil, 20)); got != `{"scores":[]}` {
		t.Fatalf("empty scores = %s", got)
	}
	st.scores = []scoreEntry{
		{Name: `p<>&"ilot`, Score: 100, At: 1700000000},
		{Name: "héllo\n", Score: 0, At: 1},
	}
	want := jsonDoc(t, struct {
		Scores []scoreEntry `json:"scores"`
	}{st.scores})
	if got := string(st.appendScoresJSON(nil, 20)); got != want {
		t.Fatalf("scores = %s, want %s", got, want)
	}
	// Assets and errors.
	entries := []driftlineAssetEntry{
		{Name: "driftline-assets-1.pack", Present: true, Bytes: 123, SHA256: "abc"},
		{Name: "driftline-assets-2.pack"},
	}
	manifest := driftlineAssetManifest{Game: "driftline",
		AssetPack: "driftline-assets-1.0",
		Present:   1, Total: 2, BytesTotal: 123}
	if got, want := string(appendAssetsJSON(nil, entries)),
		jsonDoc(t, manifest); got != want {
		t.Fatalf("assets = %s, want %s", got, want)
	}
	errDoc := struct {
		Error string `json:"error"`
		Path  string `json:"path"`
	}{"not found", "/api/x<>&\""}
	if got, want := string(appendJSONError(nil, "not found", "/api/x<>&\"")),
		jsonDoc(t, errDoc); got != want {
		t.Fatalf("error = %s, want %s", got, want)
	}
}

// Batch-4 equivalence: equalSubPath against the concatenated form,
// splitHostFast against net.SplitHostPort, findRelayHeadEnd against
// the whole-buffer search.
func TestEqualSubPathMatchesConcat(t *testing.T) {
	subs := []string{"zhkarc", "zhkarc/", "/zhkarc", "/", "///", "a/b/",
		"a//", "", "x"}
	exacts := []string{"/zhkarc", "/zhkarc/", "/zhkarc//", "//zhkarc",
		"/", "//", "/a/b", "/a/b/", "/x", "", "/zhkar"}
	for _, sub := range subs {
		for _, exact := range exacts {
			want := trimTrailingSlash(exact) == trimTrailingSlash("/"+sub)
			if got := equalSubPath(exact, sub); got != want {
				t.Fatalf("equalSubPath(%q,%q)=%v want %v", exact, sub, got, want)
			}
		}
	}
}

func TestSplitHostFastMatchesSplitHostPort(t *testing.T) {
	addrs := []string{"203.0.113.7:54321", "203.0.113.7:", "203.0.113.7:http",
		"203.0.113.7", "01.2.3.4:80", "1.2.3.4.5:80", "999.1.1.1:80",
		"[::1]:80", "[fe80::1%eth0]:443", "[abc]:80", "[]:80",
		"[::1]:http", "[::1]", "::1", "example.com:80", ":80", "",
		"1.2.3.4:8.0", "[v1.fe80::]:80", "1.2.3.4:80:90"}
	for _, a := range addrs {
		host, _, ok := splitHostFast(a)
		if !ok {
			continue
		}
		want, _, err := net.SplitHostPort(a)
		if err != nil || host != want {
			t.Fatalf("splitHostFast(%q)=%q, SplitHostPort=%q err=%v",
				a, host, want, err)
		}
	}
	// clientKeyAddr end-to-end on the same shapes.
	for _, a := range addrs {
		_ = clientKeyAddr(a)
	}
	if clientKeyAddr("203.0.113.7:54321") != "203.0.113.7" ||
		clientKeyAddr("[2001:db8:1:2:3:4:5:6]:80") != "2001:db8:1:2::" {
		t.Fatal("clientKeyAddr changed")
	}
}

func TestFindRelayHeadEndMatchesWholeSearch(t *testing.T) {
	naive := func(buf []byte) int {
		if idx := bytes.Index(buf, []byte("\r\n\r\n")); idx >= 0 {
			return idx + 4
		}
		if idx := bytes.Index(buf, []byte("\n\n")); idx >= 0 {
			return idx + 2
		}
		return -1
	}
	heads := []string{
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nrest",
		"HTTP/1.1 400 Bad\n\nrest",
		"a\n\nb\r\n\r\n",
		"no terminator here",
		"\r\n\r\n",
		"\n\n",
		"x\r\n\r",
	}
	for _, h := range heads {
		buf := []byte(h)
		// Per-read equivalence: the original loop searched the
		// whole buffer after every read, so a terminator that
		// completed in an earlier read won over one arriving
		// later, whatever the whole-buffer preference would say.
		// Feed both searches the same 3-byte reads.
		scanned, got, want := 0, -1, -1
		for n := 0; n <= len(buf); n += 3 {
			end := n + 3
			if end > len(buf) {
				end = len(buf)
			}
			if idx := naive(buf[:end]); idx >= 0 {
				want = idx
			}
			if idx := findRelayHeadEnd(buf[:end], scanned); idx >= 0 {
				got = idx
			}
			if want >= 0 || got >= 0 || end == len(buf) {
				break
			}
			scanned = end - 3
		}
		if got != want {
			t.Fatalf("head %q: incremental %d, per-read %d", h, got, want)
		}
	}
}

// Batch-4 numbers (300k iters, same host): Leaderboard 2875 ns/
// 1408 B/1 -> ~1700/1280/1; StatusJSON 1997/336/4 -> 439/0/0;
// ParseHead 1735/824/5 -> 1322/496/3; ReadParseHead 2054/1384/7 ->
// ~1900/1056/5; RespondStatus 2733/384/5 -> ~800/48/1 (the last
// allocation is the "c:"+id session key, kept by design);
// RespondRooms 1844/192/4 -> 503/0/0; RespondHealth 2716/368/4 ->
// 564/0/0; RespondLeaderboardJSON 7377/864/4 -> 1764/0/0;
// QueryValue 119/48/1 -> 40/0/0; AppErrorPage 329/387/2 ->
// 227/384/1; ClientKeyAddr 60 -> 53; LogAccess 453 -> ~430.

// Batch-5 equivalence: the constant error pages spell exactly
// what appErrorPage(status, reasonPhrase, ToLower(reasonPhrase))
// spelled, for every status either caller can hand it.
func TestErrorPageForMatchesBuilt(t *testing.T) {
	// 400/404/414/503 keep their pre-existing constant pages
	// (title casing included); the rest must match the built form.
	for _, status := range []int{200, 201, 405, 413,
		426, 429, 500, 418, 502} {
		want := appErrorPage(status, reasonPhrase(status),
			strings.ToLower(reasonPhrase(status)))
		if got := errorPageFor(status); !bytes.Equal(got, want) {
			t.Fatalf("errorPageFor(%d) = %q, want %q", status, got, want)
		}
	}
}

// Batch-5 equivalence: the appended shed head spells exactly the
// concatenated form, date included.
func TestAppendServiceUnavailableMatchesConcat(t *testing.T) {
	now := time.Date(2026, 12, 12, 7, 3, 8, 0, time.UTC)
	body := `{"error":"room full","capacity":32}`
	want := "HTTP/1.1 503 Service Unavailable\r\n" +
		"Server: " + frontendToken + "\r\nDate: " +
		now.Format("Mon, 02 Jan 2006 15:04:05 GMT") + "\r\n" +
		"Content-Type: " + jsonContent + "\r\n" +
		"Content-Length: 35\r\n" +
		"Cache-Control: no-cache\r\n" +
		"X-Content-Type-Options: nosniff\r\n" +
		"Connection: close\r\n\r\n" + body
	if got := string(appendServiceUnavailable(nil, now)); got != want {
		t.Fatalf("appendServiceUnavailable = %q, want %q", got, want)
	}
}

// Batch-5 equivalence: transfer-encoding / expect folding decides
// the same spellings the ToLower form did, trailing commas and
// all.
func TestReadCoverBodyFoldSpellings(t *testing.T) {
	mk := func(headers map[string]string, wire string) (coverBody, error) {
		req := &requestHead{method: "POST", path: "/api/score",
			headers: headers}
		br := bufio.NewReader(strings.NewReader(wire))
		bw := bufio.NewWriter(io.Discard)
		return readCoverBody(br, bw, req)
	}
	chunkedWire := "2\r\nhi\r\n0\r\n\r\n"
	for _, te := range []string{"chunked", "Chunked", "CHUNKED",
		"identity, chunked", " chunked ", "identity,chunked"} {
		body, err := mk(map[string]string{"transfer-encoding": te},
			chunkedWire)
		if err != nil || string(body.data) != "hi" {
			t.Fatalf("te %q: body=%q err=%v", te, body.data, err)
		}
	}
	for _, te := range []string{"gzip", "chunked,", ",chunked",
		"chunked,,identity", "chunked identity", ""} {
		if te == "" {
			continue // no TE and no CL is the empty-body path
		}
		if _, err := mk(map[string]string{"transfer-encoding": te},
			chunkedWire); err == nil {
			t.Fatalf("te %q accepted, want framing error", te)
		}
	}
	// identity alone with a length still reads by length.
	body, err := mk(map[string]string{
		"transfer-encoding": "Identity", "content-length": "2"}, "hi")
	if err != nil || string(body.data) != "hi" {
		t.Fatalf("identity+CL: body=%q err=%v", body.data, err)
	}
}

// Batch-5 numbers (300 ms benchtime, same host): Leaderboard
// 1861 ns/1280 B/1 -> ~1300/0/0 (pooled append); HTTPDate
// 93/32/1 -> 63/0/0 (append form, httpDate deleted);
// FrontendBuffers (per-connection bufio pair) 3459/8192/2 ->
// 69/0/0 (pooled); ServiceUnavailable head 504/320/2 ->
// 111/0/0 (appended into the pooled buffer); InjectRelayHead
// 1281/648/10 -> 439/240/1 (in-place line scan; the one
// allocation left is the returned head itself). Error pages
// for 201/405/413/426/429/500 are constants now, as
// 400/404/414/503 already were. admitConn formats the peer
// address and client key once per connection instead of at
// admit, limiter, serveFrontend and release.
