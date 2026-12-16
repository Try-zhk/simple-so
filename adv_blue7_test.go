// Blue batch-2 tests, Driftline form: homepage coherence, no validators,
// robots, path normalisation without mux bypasses, absolute-form, Host
// rules, header-size limits, Range/conditional ignored, the connection-cap
// shed, and no Alt-Svc. Live answers are compared with both retired
// templates for the wire-level cases.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// --- A1/A2: homepage coherence ---------------------------------------------

func TestBlue7HomepageCoherent(t *testing.T) {
	s := &runtimeState{port: 10385, subPath: "zhkarc", runtimeDir: tempDirRetry(t)}
	home := respondTo(t, s, "GET", "/", "example.com")
	body := respBody(home) + arenaJS
	for _, want := range []string{"Driftline", "Endless arena",
		`href="/leaderboard"`, `href="/about"`, `href="/api/status"`,
		"/api/score", "/api/presence", "<canvas"} {
		if !strings.Contains(body, want) {
			t.Errorf("homepage missing %q", want)
		}
	}
	for _, banned := range driftWordlist {
		if strings.Contains(body, banned) {
			t.Errorf("homepage still carries %q", banned)
		}
	}
	// Every linked cover route resolves.
	for _, path := range []string{"/", "/leaderboard", "/about", "/api/status"} {
		if resp := respondTo(t, s, "GET", path, "example.com"); !strings.Contains(statusLine(resp), " 200 ") {
			t.Errorf("GET %s = %q, want 200", path, statusLine(resp))
		}
	}
	// The retired forms serve the same game (their own rendering).
	for _, target := range []string{"/tmp/app.py", "/tmp/index.js"} {
		rendered := s.buildRetiredServer(target)
		for _, want := range []string{"Driftline", "/leaderboard", "/about", "/api/status"} {
			if !strings.Contains(rendered, want) {
				t.Errorf("%s missing %q", target, want)
			}
		}
	}
}

// --- A3: no validators -------------------------------------------------------

func TestBlue7NoValidators(t *testing.T) {
	s := &runtimeState{port: 10385, subPath: "zhkarc", runtimeDir: tempDirRetry(t)}
	for _, path := range []string{"/", "/about", "/leaderboard",
		"/api/status", "/health", "/favicon.ico", "/robots.txt", "/nope"} {
		resp := respondTo(t, s, "GET", path, "example.com")
		assertDriftHeaders(t, "GET "+path, resp)
		cond := respondToHeaders(t, s, "GET", path, "example.com",
			map[string]string{"If-None-Match": `"deadbeef-1"`})
		if statusLine(cond) != statusLine(resp) {
			t.Errorf("GET %s with If-None-Match = %q, want %q",
				path, statusLine(cond), statusLine(resp))
		}
	}
}

// --- A4: robots --------------------------------------------------------------

func TestBlue7RobotsCanonical(t *testing.T) {
	s := &runtimeState{port: 10385, subPath: "zhkarc", argoDomain: "tunnel.example.net", runtimeDir: tempDirRetry(t)}
	a := respondTo(t, s, "GET", "/robots.txt", "evil.example.org")
	b := respondTo(t, s, "GET", "/robots.txt", "other.example.com")
	if respBody(a) != respBody(b) {
		t.Fatalf("robots.txt body depends on Host")
	}
	if got := respBody(a); got != "User-agent: *\nDisallow: /api/\n" {
		t.Fatalf("robots.txt = %q", got)
	}
	for _, banned := range []string{"evil.example.org", "other.example.com",
		"tunnel.example.net", "Sitemap:"} {
		if strings.Contains(respBody(a), banned) {
			t.Fatalf("robots.txt reflects %q", banned)
		}
	}
	// No sitemap route at all.
	if resp := respondTo(t, s, "GET", "/sitemap.xml", "example.com"); !strings.Contains(statusLine(resp), " 404 ") {
		t.Fatalf("GET /sitemap.xml = %q, want app 404", statusLine(resp))
	}
}

// --- B5/B6/B7: normalisation, absolute-form, Host --------------------------

func TestBlue7PathNormalisation(t *testing.T) {
	s := &runtimeState{port: 10385, subPath: "zhkarc"}
	s.cachedSub = "c3Vic2NyaXB0aW9u"
	for _, target := range []string{"/%61bout", "/./about", "//about",
		"/leaderboard/../about", "/leaderboard/%2e%2e/about", "/%2e%2e/about",
		"/about/.", "/about//", "/%6ceaderboard"} {
		resp := respondTo(t, s, "GET", target, "example.com")
		want := " 200 "
		if target == "/about/." || target == "/about//" {
			want = " 404 " // trailing slash is not the route
		}
		if !strings.Contains(statusLine(resp), want) {
			t.Errorf("GET %s = %q, want %s", target, statusLine(resp), want)
		}
	}
	// Decode once only, and traversal lands at the root, not outside it.
	for _, target := range []string{"/%2561bout", "/../../etc/passwd", "/leaderboard/../../etc/passwd"} {
		resp := respondTo(t, s, "GET", target, "example.com")
		if !strings.Contains(statusLine(resp), " 404 ") {
			t.Errorf("GET %s = %q, want 404", target, statusLine(resp))
		}
	}
	// Encoded control/backslash/NUL spellings are rejected at parse.
	for _, target := range []string{"/about%5cx", "/about%00", "/about%0a", "/about\\x"} {
		raw := "GET " + target + " HTTP/1.1\r\nHost: example.com\r\n\r\n"
		if _, err := parseRequestHead([]byte(raw)); err == nil {
			t.Errorf("GET %s parsed, want rejection", target)
		}
	}
}

func TestBlue7NormalisationCannotReachMux(t *testing.T) {
	t.Setenv("TUNNEL_ENABLE", "1")
	s := &runtimeState{port: 10385, subPath: "zhkarc", argoInboundLive: true}
	s.cachedSub = "c3Vic2NyaXB0aW9u"
	// Exact spelling reaches the subscription; no other spelling does.
	if resp := respondTo(t, s, "GET", "/zhkarc", "example.com"); !strings.Contains(respBody(resp), "c3Vic2NyaXB0aW9u") {
		t.Fatalf("exact subscription path did not serve: %q", statusLine(resp))
	}
	for _, target := range []string{"/%7ahkarc", "/./zhkarc", "//zhkarc",
		"/leaderboard/../zhkarc", "http://example.com/zhkarc"} {
		resp := respondTo(t, s, "GET", target, "example.com")
		if strings.Contains(respBody(resp), "c3Vic2NyaXB0aW9u") {
			t.Errorf("GET %s reached the subscription", target)
		}
		if !strings.Contains(statusLine(resp), " 404 ") {
			t.Errorf("GET %s = %q, want app 404", target, statusLine(resp))
		}
	}
	// Encoded /ws never becomes a relay upgrade; exact /ws still does.
	for _, target := range []string{"/%77s", "/./ws", "//ws", "/leaderboard/../ws",
		"http://example.com/ws"} {
		req, err := parseRequestHead([]byte("GET " + target +
			" HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n"))
		if err != nil {
			t.Fatalf("parse %s: %v", target, err)
		}
		if s.isRelayUpgrade(req) {
			t.Errorf("GET %s became a relay upgrade", target)
		}
	}
	req, err := parseRequestHead([]byte(
		"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n"))
	if err != nil || !s.isRelayUpgrade(req) {
		t.Fatalf("exact /ws upgrade lost: err=%v", err)
	}
}

func TestBlue7AbsoluteFormAndHost(t *testing.T) {
	s := &runtimeState{port: 10385, subPath: "zhkarc"}
	ok := []string{
		"GET http://example.com/about HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"GET http://example.com/about HTTP/1.1\r\n\r\n", // authority stands in for Host
		"GET http://example.com HTTP/1.1\r\n\r\n",
		"GET http://example.com:8080/about?x=1 HTTP/1.1\r\n\r\n",
		"GET /about HTTP/1.0\r\n\r\n", // 1.0 hostless still works
		"GET /about HTTP/1.0\r\nHost: example.com\r\n\r\n",
	}
	for _, raw := range ok {
		req, err := parseRequestHead([]byte(raw))
		if err != nil {
			t.Errorf("parse %q: %v", raw, err)
			continue
		}
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		s.respond(bw, req, coverBody{}, false)
		_ = bw.Flush()
		if !strings.Contains(statusLine(buf.String()), " 200 ") {
			t.Errorf("%q = %q, want 200", raw, statusLine(buf.String()))
		}
	}
	bad := []string{
		"GET https://example.com/about HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"GET ftp://example.com/about HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"GET http://user@example.com/about HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"GET http://example.com/about#frag HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"GET http://example.com:99999/about HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"GET http:///about HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"GET /about HTTP/1.1\r\n\r\n",                       // 1.1 no Host
		"GET /about HTTP/1.1\r\nHost:\r\n\r\n",              // empty Host
		"GET /about HTTP/1.1\r\nHost:  \r\n\r\n",            // blank Host
		"GET /about HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", // duplicate
		"GET about HTTP/1.1\r\nHost: example.com\r\n\r\n",
	}
	for _, raw := range bad {
		if _, err := parseRequestHead([]byte(raw)); err == nil {
			t.Errorf("parse %q succeeded, want 400-class rejection", raw)
		}
	}
	// Absolute-form /index.html is the app 404, never a redirect, and
	// absolute-form health/subscription spellings do not reach the exact
	// routes.
	for _, raw := range []string{
		"GET http://example.com:8080/index.html HTTP/1.1\r\n\r\n",
		"GET http://example.com/health HTTP/1.1\r\n\r\n",
	} {
		req, err := parseRequestHead([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		s.respond(bw, req, coverBody{}, false)
		_ = bw.Flush()
		if !strings.Contains(statusLine(buf.String()), " 404 ") ||
			strings.Contains(buf.String(), "Location:") {
			t.Fatalf("%q = %q, want app 404 without Location", raw, statusLine(buf.String()))
		}
	}
}

// --- B8: header limits ------------------------------------------------------

func TestBlue7HeaderLimits(t *testing.T) {
	read := func(raw string) error {
		_, _, err := readRequestHead(bufio.NewReader(strings.NewReader(raw)))
		return err
	}
	line := func(n int) string { // one header line of exactly n bytes
		return "GET / HTTP/1.1\r\nHost: x\r\nX-Pad: " +
			strings.Repeat("a", n-len("X-Pad: ")) + "\r\n\r\n"
	}
	if err := read(line(8192)); err != nil {
		t.Fatalf("8192-byte header line rejected: %v", err)
	}
	if err := read(line(8193)); err != errHeadTooLarge {
		t.Fatalf("8193-byte header line err = %v, want errHeadTooLarge", err)
	}
	if err := read(line(16384)); err != errHeadTooLarge {
		t.Fatalf("16K header line err = %v, want errHeadTooLarge", err)
	}
	// Total head past 32 KiB in small lines.
	var b strings.Builder
	b.WriteString("GET / HTTP/1.1\r\nHost: x\r\n")
	for i := 0; i < 90; i++ {
		b.WriteString("X-Pad: " + strings.Repeat("a", 400) + "\r\n")
	}
	b.WriteString("\r\n")
	if err := read(b.String()); err != errHeadTooLarge {
		t.Fatalf("36K head err = %v, want errHeadTooLarge", err)
	}
	// Request line past 8 KiB is 414-class.
	long := "GET /" + strings.Repeat("a", 9000) + " HTTP/1.1\r\nHost: x\r\n\r\n"
	if err := read(long); err != errURITooLarge {
		t.Fatalf("long request line err = %v, want errURITooLarge", err)
	}
	// The wire answer: the app 400 page, Driftline token, no 431.
	s := &runtimeState{port: 10385}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s.writeHeaderTooLarge(bw, nil)
	_ = bw.Flush()
	out := buf.String()
	if !strings.HasPrefix(out, "HTTP/1.1 400 Bad Request\r\n") ||
		!strings.Contains(out, "Server: Driftline/1.0") ||
		!strings.Contains(out, "400") ||
		strings.Contains(out, "431") {
		t.Fatalf("header-too-large answer wrong:\n%s", out)
	}
}

// --- B9: Range/conditional ignored -------------------------------------------

func TestBlue7RangeIgnored(t *testing.T) {
	s := &runtimeState{port: 10385, subPath: "zhkarc", runtimeDir: tempDirRetry(t)}
	for _, h := range []map[string]string{
		{"Range": "bytes=0-9,20-29,-5"},
		{"Range": "bytes=999999-,888888-"},
		{"Range": "bytes=0-9,xyz"},
		{"If-Range": `"deadbeef-1"`, "Range": "bytes=0-9"},
		{"If-None-Match": `"deadbeef-1"`, "Range": "bytes=0-9"},
		{"If-Match": `"deadbeef-1"`},
	} {
		resp := respondToHeaders(t, s, "GET", "/favicon.ico", "example.com", h)
		if !strings.Contains(statusLine(resp), " 200 ") ||
			respBody(resp) != string(faviconICO) {
			t.Errorf("%v = %q body %d, want full 200", h, statusLine(resp), len(respBody(resp)))
		}
		assertDriftHeaders(t, "range/conditional", resp)
	}
}

// --- B10/B11: connection shed and no Alt-Svc ---------------------------------

func TestBlue7NoAltSvcAnywhere(t *testing.T) {
	s := &runtimeState{port: 10385, subPath: "zhkarc", runtimeDir: tempDirRetry(t)}
	for _, target := range []string{"/", "/about", "/leaderboard", "/nope",
		"/robots.txt", "/api/status", "/health", "/index.html"} {
		resp := respondTo(t, s, "GET", target, "example.com")
		if strings.Contains(resp, "Alt-Svc") {
			t.Errorf("GET %s carried Alt-Svc", target)
		}
		assertDriftHeaders(t, "GET "+target, resp)
	}
	// Subscription ready or not, and public health: still none.
	if resp := respondTo(t, s, "GET", "/zhkarc", "example.com"); strings.Contains(resp, "Alt-Svc") {
		t.Errorf("subscription 503 carried Alt-Svc")
	}
	s.cachedSub = "c3Vic2NyaXB0aW9u"
	if resp := respondTo(t, s, "GET", "/zhkarc", "example.com"); strings.Contains(resp, "Alt-Svc") {
		t.Errorf("subscription 200 carried Alt-Svc")
	}
	if resp := respondToAs(t, s, "GET", "/healthz", "example.com", "192.0.2.1:1"); strings.Contains(resp, "Alt-Svc") {
		t.Errorf("health answer carried Alt-Svc")
	}
}

func TestBlue7OverflowShed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	s := &runtimeState{port: port, connSem: make(chan struct{}, 512),
		limiter: newRateLimiter()}
	go s.serveMultiplexer(ln)

	// Fill the per-IP ceiling with idle connections.
	var held []net.Conn
	for i := 0; i < maxConnPerIP; i++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	// Give the accept loop a moment to admit them all.
	time.Sleep(200 * time.Millisecond)

	// The excess HTTP connection gets the room-full 503, not an RST.
	over, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer over.Close()
	_ = over.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(over, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	raw, err := io.ReadAll(over)
	if err != nil {
		t.Fatalf("excess HTTP read: %v (RST instead of 503?)", err)
	}
	if !strings.HasPrefix(string(raw), "HTTP/1.1 503 ") ||
		!strings.Contains(string(raw), "Server: Driftline/1.0") ||
		!strings.Contains(string(raw), `"error":"room full"`) ||
		strings.Contains(string(raw), "Alt-Svc") {
		t.Fatalf("excess HTTP answer wrong:\n%s", raw)
	}

	// The excess TLS connection gets a silent FIN: no HTTP bytes.
	tlsConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
	hello := []byte{0x16, 0x03, 0x01, 0x00, 0x2c, 0x01, 0x00, 0x00, 0x28}
	hello = append(hello, make([]byte, 40)...)
	if _, err := tlsConn.Write(hello); err != nil {
		t.Fatal(err)
	}
	raw, err = io.ReadAll(tlsConn)
	if err != nil {
		t.Fatalf("excess TLS read: %v (RST instead of FIN?)", err)
	}
	if len(raw) != 0 {
		t.Fatalf("excess TLS got %d HTTP bytes: %q", len(raw), raw)
	}
}

// --- retired parity for the wire-level batch-2 cases ------------------------

func TestBlue7RetiredParity(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	pyPort := freePort(t)
	blue3StartRetiredPython(t, pyPort)
	var nodePort int
	if _, err := exec.LookPath("node"); err == nil {
		nodePort = freePort(t)
		blue3StartRetiredNode(t, nodePort)
	}
	var big strings.Builder
	big.WriteString("GET / HTTP/1.1\r\nHost: x\r\n")
	for i := 0; i < 90; i++ {
		big.WriteString("X-Pad: " + strings.Repeat("a", 400) + "\r\n")
	}
	big.WriteString("Connection: close\r\n\r\n")
	cases := []struct{ name, raw string }{
		{"encoded about", "GET /%61bout HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"dot about", "GET /./about HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"double slash about", "GET //about HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"dotdot about", "GET /leaderboard/../about HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"absolute about", "GET http://example.com/about HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"absolute no host", "GET http://example.com/about HTTP/1.1\r\nConnection: close\r\n\r\n"},
		{"absolute https", "GET https://example.com/about HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"absolute userinfo", "GET http://user@example.com/about HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"no host 1.1", "GET /about HTTP/1.1\r\nConnection: close\r\n\r\n"},
		{"empty host 1.1", "GET /about HTTP/1.1\r\nHost:\r\nConnection: close\r\n\r\n"},
		{"no host 1.0", "GET /about HTTP/1.0\r\n\r\n"},
		{"evil host robots", "GET /robots.txt HTTP/1.1\r\nHost: evil.example.org\r\nConnection: close\r\n\r\n"},
		{"sitemap is 404", "GET /sitemap.xml HTTP/1.1\r\nHost: evil.example.org\r\nConnection: close\r\n\r\n"},
		{"health public", "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"range ignored", "GET /favicon.ico HTTP/1.1\r\nHost: x\r\nRange: bytes=0-9,20-29\r\nConnection: close\r\n\r\n"},
		{"if-range ignored", "GET /favicon.ico HTTP/1.1\r\nHost: x\r\nRange: bytes=0-9,20-29\r\nIf-Range: \"deadbeef-1\"\r\nConnection: close\r\n\r\n"},
		{"if-match ignored", "GET /favicon.ico HTTP/1.1\r\nHost: x\r\nIf-Match: \"deadbeef-1\"\r\nConnection: close\r\n\r\n"},
		{"header 16k", "GET / HTTP/1.1\r\nHost: x\r\nX-Big: " + strings.Repeat("a", 16000) + "\r\nConnection: close\r\n\r\n"},
		{"head over 32k", big.String()},
		{"request line 9k", "GET /" + strings.Repeat("a", 9000) + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"encoded backslash", "GET /about%5cx HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
	}
	for _, c := range cases {
		live := blue4LiveRaw(t, s, c.raw)
		blue3CompareResp(t, c.name+" (python)", live, blue3RetiredRaw(t, pyPort, c.raw))
		if nodePort != 0 {
			blue3CompareResp(t, c.name+" (node)", live, blue3RetiredRaw(t, nodePort, c.raw))
		}
	}
}
