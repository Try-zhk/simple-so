package main

// Batch 7 consistency tests (waves 27-28): a rejected WebSocket
// handshake is answered in the game's shape, not the inbound stack's
// bare library shape; the room capacity gates joins and game
// connections without gating the status/health reads that report the
// room full; and the player-facing about page no longer describes
// server internals.

import (
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// tcpPair returns the two ends of one loopback connection.
func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	server, err = ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

func readAll(t *testing.T, conn net.Conn) string {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			return b.String()
		}
	}
}

func TestBatch7RelayHandshakeErrorShape(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	cases := []struct {
		name, bare, wantStatus, wantBody, wantExtra string
	}{
		{"bad key",
			"HTTP/1.1 400 Bad Request\nContent-Type: text/plain; charset=utf-8\n" +
				"Content-Length: 47\n\nhandshake error: bad \"Sec-WebSocket-Key\" header",
			"HTTP/1.1 400 Bad Request", "<h1>400 — bad request</h1>", ""},
		{"bad version",
			"HTTP/1.1 426 Upgrade Required\nContent-Type: text/plain; charset=utf-8\n" +
				"Sec-WebSocket-Version: 13\nContent-Length: 51\n\n" +
				"handshake error: bad \"Sec-WebSocket-Version\" header",
			"HTTP/1.1 426 Upgrade Required",
			"<h1>426 — upgrade required</h1>",
			"Connection: close\r\nSec-WebSocket-Version: 13\r\n"},
	}
	for _, tc := range cases {
		client, dst := tcpPair(t)
		_, src := tcpPair(t)
		headEnd := strings.Index(tc.bare, "\n\n") + 2
		done := make(chan bool, 1)
		go func() {
			done <- s.writeRelayHandshakeError(dst, src,
				[]byte(tc.bare), headEnd)
			_ = dst.Close()
		}()
		resp := readAll(t, client)
		if !<-done {
			t.Fatalf("%s: error head not handled", tc.name)
		}
		if !strings.HasPrefix(resp, tc.wantStatus+"\r\n") {
			t.Errorf("%s: status line wrong:\n%s", tc.name, resp)
		}
		assertDriftHeaders(t, tc.name, resp)
		if !strings.Contains(resp, "Content-Type: text/html; charset=utf-8") ||
			!strings.Contains(resp, tc.wantBody) ||
			strings.Contains(resp, "handshake error") {
			t.Errorf("%s: body not the app error page:\n%s", tc.name, resp)
		}
		if !strings.Contains(resp, "Connection: close\r\n") {
			t.Errorf("%s: no Connection: close:\n%s", tc.name, resp)
		}
		if tc.wantExtra != "" && !strings.Contains(resp, tc.wantExtra) {
			t.Errorf("%s: extra header missing/misordered:\n%s",
				tc.name, resp)
		}
	}
	// Heads this cannot parse with confidence are stepped aside from,
	// never guessed at: chunked framing, a non-error status, an
	// absurd Content-Length.
	for _, bare := range []string{
		"HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
		"HTTP/1.1 400 Bad Request\r\nContent-Length: 99999\r\n\r\n",
		"garbage\r\n\r\n",
	} {
		_, dst := tcpPair(t)
		_, src := tcpPair(t)
		headEnd := strings.Index(bare, "\r\n\r\n") + 4
		if s.writeRelayHandshakeError(dst, src, []byte(bare), headEnd) {
			t.Errorf("unparseable head handled: %q", bare)
		}
	}
}

func TestBatch7OverCapacityReadable(t *testing.T) {
	for _, tc := range []struct {
		method, target string
		want           bool
	}{
		{"GET", "/api/status", true},
		{"HEAD", "/api/status", true},
		{"GET", "/health", true},
		{"GET", "/healthz", true},
		{"GET", "/ping", true},
		{"POST", "/api/status", false},
		{"GET", "/", false},
		{"GET", "/about", false},
		{"GET", "/ws", false},
		{"GET", "/api/rooms", false},
	} {
		req := &requestHead{method: tc.method, path: tc.target,
			rawPath: tc.target, headers: map[string]string{}}
		if got := overCapacityReadable(req); got != tc.want {
			t.Errorf("overCapacityReadable(%s %s) = %v, want %v",
				tc.method, tc.target, got, tc.want)
		}
	}
	// An encoded health spelling is an unknown route, at capacity too.
	req := &requestHead{method: "GET", path: "/health",
		rawPath: "/%68ealth", headers: map[string]string{}}
	if overCapacityReadable(req) {
		t.Error("encoded /health readable over capacity")
	}
}

func TestBatch7ServeOverCapacity(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t), limiter: newRateLimiter()}
	cases := []struct{ name, request, want string }{
		{"status", "GET /api/status HTTP/1.1\r\nHost: x\r\n\r\n",
			"HTTP/1.1 200 OK"},
		{"health", "GET /health HTTP/1.1\r\nHost: x\r\n\r\n",
			"HTTP/1.1 200 OK"},
		{"about shed", "GET /about HTTP/1.1\r\nHost: x\r\n\r\n",
			"HTTP/1.1 503 Service Unavailable"},
		{"ws shed", "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
			"Sec-WebSocket-Version: 13\r\n\r\n",
			"HTTP/1.1 503 Service Unavailable"},
		{"garbage shed", "garbage\r\n\r\n",
			"HTTP/1.1 503 Service Unavailable"},
	}
	for _, tc := range cases {
		client, server := tcpPair(t)
		done := make(chan struct{})
		go func() {
			s.serveOverCapacity(server, []byte(tc.request[:6]),
				clientKeyAddr(server.RemoteAddr().String()), server.RemoteAddr().String())
			_ = server.Close()
			close(done)
		}()
		if _, err := io.WriteString(client, tc.request[6:]); err != nil {
			t.Fatalf("%s: write: %v", tc.name, err)
		}
		resp := readAll(t, client)
		<-done
		if !strings.HasPrefix(resp, tc.want) {
			t.Errorf("%s: got %q, want %s", tc.name,
				strings.SplitN(resp, "\r\n", 2)[0], tc.want)
		}
		if tc.want == "HTTP/1.1 200 OK" &&
			!strings.Contains(resp, "Connection: close\r\n") {
			t.Errorf("%s: status at capacity not close:\n%s",
				tc.name, resp)
		}
		if tc.want == "HTTP/1.1 503 Service Unavailable" &&
			!strings.Contains(resp, `{"error":"room full","capacity":32}`) {
			t.Errorf("%s: shed body not room full:\n%s", tc.name, resp)
		}
	}
	// TLS over capacity keeps the silent graceful close: no HTTP
	// bytes inside a handshake.
	client, server := tcpPair(t)
	hello := []byte{0x16, 0x03, 0x01, 0x00, 0x2e, 0x01, 0x00, 0x00, 0x2a}
	done := make(chan struct{})
	go func() {
		s.serveOverCapacity(server, hello[:6],
			clientKeyAddr(server.RemoteAddr().String()), server.RemoteAddr().String())
		_ = server.Close()
		close(done)
	}()
	_, _ = client.Write(hello[6:])
	if resp := readAll(t, client); resp != "" {
		t.Errorf("TLS over capacity answered %q, want silence", resp)
	}
	<-done
}

func TestBatch7AboutTrimmed(t *testing.T) {
	for _, want := range []string{
		"endless arena", "local leaderboard", "lobby count", "UDP game datagrams",
		"ambient bot pilots",
		"presence", "/api/status", "/api/assets", "native engine content pack",
		"pimenta by izag8216",
	} {
		if !strings.Contains(driftlineAboutPage, want) {
			t.Errorf("about page lost %q", want)
		}
	}
	// Server internals belong in the retired docstrings/code comments
	// for a panel inspector, not on the player-facing page.
	for _, banned := range []string{
		".c1", ".c5", ".c7", "/tmp/.cache", "SYNC_HOST",
		"embedded store", "One server process",
		"shard", "working directory",
		"Core dumps", "installer finalises", "loopback",
		"does not serve rooms without it",
	} {
		if strings.Contains(driftlineAboutPage, banned) {
			t.Errorf("about page still discloses %q", banned)
		}
	}
	// The retired forms carry the same trimmed page (byte parity is
	// pinned by parity_test.go) and keep the full explanations in
	// their docstrings/comments.
	for name, template := range map[string]string{
		"python": retiredPythonTemplate,
		"node":   retiredJSTemplate,
	} {
		if strings.Contains(template, "One server process serves") ||
			strings.Contains(template, "SYNC_HOST is configured") {
			t.Errorf("%s template still carries the old about page", name)
		}
		for _, kept := range []string{"driftline-store.json", "driftline-cache.db", "SYNC_HOST"} {
			if !strings.Contains(template, kept) {
				t.Errorf("%s template lost the inspector explanation %q",
					name, kept)
			}
		}
	}
}

// At capacity, every form serves status/health and sheds the game
// page and a presence join with the room-full 503.
func TestBatch7CapacityStatusReadableAllForms(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	assetDir := tempDirRetry(t)

	// Live form: the real frontend listener, whose per-IP ceiling is
	// the room capacity.
	live := &runtimeState{
		subPath:    "zhkarc",
		runtimeDir: filepath.Join(tempDirRetry(t), "state"),
		baseDir:    tempDirRetry(t),
		connSem:    make(chan struct{}, 512),
		limiter:    newRateLimiter(),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("live listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go live.serveFrontendListener(ln)
	forms := []struct {
		name string
		port int
	}{
		{"live", ln.Addr().(*net.TCPAddr).Port},
		{"python", parityRetired(t, assetDir, "app.py")},
		{"node", parityRetired(t, assetDir, "index.js")},
	}
	for _, form := range forms {
		var held []net.Conn
		for i := 0; i < 32; i++ {
			conn, err := net.DialTimeout("tcp",
				fmt.Sprintf("127.0.0.1:%d", form.port), 5*time.Second)
			if err != nil {
				t.Fatalf("%s hold %d: %v", form.name, i, err)
			}
			held = append(held, conn)
		}
		// Let the accept loops register the held sockets.
		time.Sleep(300 * time.Millisecond)
		for _, tc := range []struct{ name, request, want string }{
			{"status", parityRequest("GET", "/api/status", "", ""),
				"HTTP/1.1 200 OK"},
			{"health", parityRequest("GET", "/health", "", ""),
				"HTTP/1.1 200 OK"},
			{"about", parityRequest("GET", "/about", "", ""),
				"HTTP/1.1 503 Service Unavailable"},
			{"ws join", parityRequest("GET", "/api/presence",
				"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
					"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
					"Sec-WebSocket-Version: 13\r\n", ""),
				"HTTP/1.1 503 Service Unavailable"},
		} {
			resp := string(parityRaw(t, form.port, tc.request))
			if !strings.HasPrefix(resp, tc.want) {
				t.Errorf("%s at capacity %s: got %q, want %s\n%s",
					form.name, tc.name,
					strings.SplitN(resp, "\r\n", 2)[0], tc.want, resp)
			}
			if tc.name == "status" &&
				!strings.Contains(resp, `"capacity":32`) {
				t.Errorf("%s status at capacity lacks capacity:\n%s",
					form.name, resp)
			}
		}
		for _, conn := range held {
			_ = conn.Close()
		}
	}
}
