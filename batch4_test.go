package main

// Batch 4 consistency tests (waves 19-20 divergences): exact /ws relay
// spelling, 101 header injection, downstream close dedupe, and a lobby
// count that varies with distinct browsers and joined sockets (batch 5
// removed the held-frontend-connection floor).

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

func TestBatch4RelayUpgradeExactSpelling(t *testing.T) {
	s := &runtimeState{port: 10385, argoInboundLive: true}
	for _, tc := range []struct {
		target string
		want   bool
	}{
		{"/ws", true},
		{"/ws?ed=2560", true},
		{"/ws/", false},
		{"/WS", false},
		{"/%77s", false},
		{"//ws", false},
		{"/./ws", false},
	} {
		raw := "GET " + tc.target + " HTTP/1.1\r\nHost: example.test\r\n" +
			"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
			"Sec-WebSocket-Version: 13\r\n\r\n"
		_, req, err := readRequestHead(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			t.Fatalf("parse %s: %v", tc.target, err)
		}
		if got := s.isRelayUpgrade(req); got != tc.want {
			t.Errorf("isRelayUpgrade(%s) = %v, want %v", tc.target, got, tc.want)
		}
	}
	// /ws/ with upgrade headers is an ordinary unknown cover route:
	// app-shaped 404 with the game header set, never a bare stack answer.
	resp := driftRespond(t, s, "GET", "/ws/", "203.0.113.9:40000",
		map[string]string{"Upgrade": "websocket", "Connection": "Upgrade"}, "")
	if !strings.Contains(resp, " 404 ") {
		t.Fatalf("GET /ws/ not 404:\n%s", resp)
	}
	assertDriftHeaders(t, "GET /ws/", resp)
}

func TestBatch4InjectRelayHeadHeaders(t *testing.T) {
	bare := []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" +
		"Connection: Upgrade\r\nSec-WebSocket-Accept: abc=\r\n\r\n")
	out := string(injectRelayHeadHeaders(bare))
	lines := strings.Split(out, "\r\n")
	if lines[1] != "Server: Driftline/1.0" || !strings.HasPrefix(lines[2], "Date: ") {
		t.Fatalf("injected head wrong order:\n%s", out)
	}
	if !strings.Contains(out, "Sec-WebSocket-Accept: abc=") {
		t.Fatalf("existing headers lost:\n%s", out)
	}
	// Already-complete heads pass through untouched.
	full := []byte("HTTP/1.1 101 Switching Protocols\r\nServer: Driftline/1.0\r\n" +
		"Date: Fri, 11 Dec 2026 00:00:00 GMT\r\nUpgrade: websocket\r\n\r\n")
	if got := injectRelayHeadHeaders(full); !bytes.Equal(got, full) {
		t.Fatalf("complete head rewritten:\n%s", got)
	}
	if isSwitchingProtocols([]byte("HTTP/1.1 404 Not Found\r\n\r\n")) {
		t.Fatal("404 mistaken for 101")
	}
}

func TestBatch4DownstreamCloseDedupe(t *testing.T) {
	closeFrame := []byte{0x88, 0x02, 0x03, 0xe8}
	pong := []byte{0x8a, 0x02, 'h', 'i'}
	binary := []byte{0x82, 0x03, 1, 2, 3}
	var out bytes.Buffer
	f := &wsDownstreamFilter{dst: &out}
	// Split feeds, doubled identical close at the end.
	stream := append(append(append([]byte{}, pong...), binary...), closeFrame...)
	stream = append(stream, closeFrame...)
	for i := 0; i < len(stream); i += 3 {
		end := i + 3
		if end > len(stream) {
			end = len(stream)
		}
		if err := f.feed(stream[i:end]); err != nil {
			t.Fatalf("feed: %v", err)
		}
	}
	if err := f.flushHeld(); err != nil {
		t.Fatalf("flushHeld: %v", err)
	}
	want := append(append(append([]byte{}, pong...), binary...), closeFrame...)
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("deduped stream = % x, want % x", out.Bytes(), want)
	}
	// A different second close is not dropped.
	out.Reset()
	f2 := &wsDownstreamFilter{dst: &out}
	other := []byte{0x88, 0x02, 0x03, 0xe9}
	_ = f2.feed(append(append([]byte{}, closeFrame...), other...))
	_ = f2.flushHeld()
	if got := out.Bytes(); !bytes.Equal(got, append(append([]byte{}, closeFrame...), other...)) {
		t.Fatalf("distinct closes = % x", got)
	}
	// Masked server frame: fail open, bytes pass through untouched.
	out.Reset()
	f3 := &wsDownstreamFilter{dst: &out}
	masked := []byte{0x82, 0x81, 1, 2, 3, 4, 0x61}
	_ = f3.feed(masked)
	if !f3.raw || !bytes.Equal(out.Bytes(), masked) {
		t.Fatalf("masked frame not fail-open: raw=%v out=% x", f3.raw, out.Bytes())
	}
}

func TestBatch4PlayersOnlineVaries(t *testing.T) {
	s := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t)}
	if got := s.status().PlayersOnline; got != 0 {
		t.Fatalf("fresh players_online = %d, want 0", got)
	}
	// Two browsers (distinct cookies) in the lobby.
	for _, cookie := range []string{"driftline_session=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"driftline_session=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"} {
		driftRespond(t, s, "GET", "/", "203.0.113.9:40000",
			map[string]string{"Cookie": cookie}, "")
	}
	if got := s.status().PlayersOnline; got != 2 {
		t.Fatalf("two-cookie players_online = %d, want 2", got)
	}
	// Held frontend connections alone do not move the count (batch 5:
	// no frontend floor); only game sessions and joined sockets do.
	st := s.driftState()
	// A joined presence socket belongs to a browser that already
	// holds a session: it must not count the same pilot twice.
	st.socketJoined()
	if got := s.status().PlayersOnline; got != 2 {
		t.Fatalf("socket players_online = %d, want 2 (no double count)", got)
	}
	st.socketLeft()
	if got := s.status().PlayersOnline; got != 2 {
		t.Fatalf("after leave players_online = %d, want 2", got)
	}
}
