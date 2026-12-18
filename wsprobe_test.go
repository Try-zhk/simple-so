package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A websocket upgrade to an unknown path used to get the plain
// 404 body but no Connection: close, hanging on keepalive,
// while an ordinary Connection: close request closed at once —
// a differential tell. Failed upgrades must now answer and
// close exactly like an ordinary close request; valid upgrades
// on the real WS paths and ordinary keepalive 404s are
// untouched.

const wsProbeHead = "GET %s HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n" +
	"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
	"Sec-WebSocket-Version: 13\r\n\r\n"

func TestRewriteUpgradeClose(t *testing.T) {
	e := testEngine()
	cases := []struct {
		name string
		head string
		want bool // rewritten?
	}{
		{"unknown path", sprintfHead(wsProbeHead, "/definitely-not-here"), true},
		{"console door", sprintfHead(wsProbeHead, consoleBase), true},
		{"valid ws path", sprintfHead(wsProbeHead, e.wsPath(0)), false},
		{"valid ws path with query", sprintfHead(wsProbeHead, e.wsPath(1)+"?ed=2560"), false},
		{"absolute-form unknown", sprintfHead(wsProbeHead, "http://x/definitely-not-here"), true},
		{"absolute-form valid", sprintfHead(wsProbeHead, "http://x"+e.wsPath(2)), false},
		{"ordinary request", "GET /definitely-not-here HTTP/1.1\r\nHost: x\r\n\r\n", false},
		{"ordinary close", "GET /definitely-not-here HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", false},
		{"upgrade already close", strings.Replace(
			sprintfHead(wsProbeHead, "/definitely-not-here"),
			"Connection: Upgrade", "Connection: Upgrade, close", 1), false},
		{"ws path missing key", strings.Replace(
			sprintfHead(wsProbeHead, e.wsPath(0)),
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n", "", 1), true},
		{"ws path wrong method", strings.Replace(
			sprintfHead(wsProbeHead, e.wsPath(0)), "GET ", "POST ", 1), true},
		{"upgrade without connection header", strings.Replace(
			sprintfHead(wsProbeHead, "/definitely-not-here"),
			"Connection: Upgrade\r\n", "", 1), true},
	}
	for _, c := range cases {
		out, ok := e.rewriteUpgradeClose([]byte(c.head))
		if ok != c.want {
			t.Fatalf("%s: rewritten=%v, want %v", c.name, ok, c.want)
		}
		if !ok {
			continue
		}
		if !strings.Contains(strings.ToLower(string(out)), "connection:") ||
			!strings.Contains(strings.ToLower(string(out)), "close") {
			t.Fatalf("%s: rewritten head lacks close token:\n%s", c.name, out)
		}
	}
}

func sprintfHead(format, arg string) string {
	return strings.Replace(format, "%s", arg, 1)
}

func TestWSProbeHandlerClose(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := testEngine()
	h := e.handler()
	probe := func(path string, upgrade bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "198.51.100.1:1000"
		if upgrade {
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
			req.Header.Set("Sec-WebSocket-Version", "13")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	plain := probe("/definitely-not-here", false)
	if plain.Code != 404 || plain.Header().Get("Connection") != "" {
		t.Fatalf("ordinary 404 changed: %d Connection=%q",
			plain.Code, plain.Header().Get("Connection"))
	}
	for _, path := range []string{"/definitely-not-here", consoleBase, e.wsPath(0)} {
		// wsPath(0) here is a valid upgrade shape but no inbound
		// is registered in the test engine, so it too must
		// answer the plain 404 and close.
		rec := probe(path, true)
		if rec.Code != 404 || rec.Body.String() != plain.Body.String() {
			t.Fatalf("WS probe %s -> %d, body differs from plain 404", path, rec.Code)
		}
		if rec.Header().Get("Connection") != "close" {
			t.Fatalf("WS probe %s Connection=%q, want close",
				path, rec.Header().Get("Connection"))
		}
	}
	// Bare probe on a WS path (no Upgrade header) is unchanged.
	bare := probe(e.wsPath(0), false)
	if bare.Code != 404 || bare.Header().Get("Connection") != "" ||
		bare.Body.String() != plain.Body.String() {
		t.Fatalf("bare WS probe changed: %d Connection=%q",
			bare.Code, bare.Header().Get("Connection"))
	}
}

// Wire level: a WS probe to an unknown path must be
// byte-identical (modulo Date) to an ordinary Connection: close
// 404 and the connection must actually close; an ordinary
// keepalive 404 must still keep the connection usable.
func TestWSProbeWireDifferential(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := testEngine()
	e.port = freePort()
	e.realityPort = freePort()
	if err := e.startFront(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		e.mu.Lock()
		fln := e.frontLn
		e.mu.Unlock()
		if fln != nil {
			_ = fln.Close()
		}
	}()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(e.port))

	roundTripClose := func(req string) string {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := io.WriteString(c, req); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		raw, err := io.ReadAll(c) // returns on EOF; timeout = hang
		if err != nil {
			t.Fatalf("connection did not close: %v (got %.200q)", err, raw)
		}
		return string(raw)
	}
	stripDate := func(resp string) string {
		var keep []string
		for _, line := range strings.Split(resp, "\r\n") {
			if strings.HasPrefix(line, "Date: ") {
				continue
			}
			keep = append(keep, line)
		}
		return strings.Join(keep, "\r\n")
	}

	ordinary := roundTripClose(
		"GET /definitely-not-here HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	probe := roundTripClose(sprintfHead(wsProbeHead, "/definitely-not-here"))
	if stripDate(probe) != stripDate(ordinary) {
		t.Fatalf("WS probe response differs from ordinary close 404:\nprobe:\n%s\nordinary:\n%s",
			probe, ordinary)
	}

	// Ordinary keepalive 404 unchanged: no close header, and a
	// second request on the same connection still answers. A WS
	// probe as that second request must then close.
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c,
		"GET /definitely-not-here HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	first := readHTTPResponse(t, c)
	if !strings.Contains(first, "404 Not Found") ||
		strings.Contains(first, "Connection: close") {
		t.Fatalf("ordinary keepalive 404 changed:\n%s", first)
	}
	if _, err := io.WriteString(c, sprintfHead(wsProbeHead, "/also-not-here")); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("second-request WS probe did not close: %v", err)
	}
	if !strings.Contains(string(raw), "404 Not Found") ||
		!strings.Contains(string(raw), "Connection: close") {
		t.Fatalf("second-request WS probe response:\n%s", raw)
	}
}

func readHTTPResponse(t *testing.T, c net.Conn) string {
	t.Helper()
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		n, err := c.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			t.Fatalf("reading response: %v (got %.200q)", err, buf)
		}
		head, body, ok := strings.Cut(string(buf), "\r\n\r\n")
		if !ok {
			continue
		}
		cl := -1
		for _, line := range strings.Split(head, "\r\n") {
			if strings.HasPrefix(strings.ToLower(line), "content-length:") {
				cl, _ = strconv.Atoi(strings.TrimSpace(line[len("content-length:"):]))
			}
		}
		if cl >= 0 && len(body) >= cl {
			return string(buf)
		}
	}
}
