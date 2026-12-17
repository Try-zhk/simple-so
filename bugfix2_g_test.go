package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// G: online is a union (sessions/presence pair + UDP; relay
// sockets count for admission only, never in the display),
// expired sessions are not revived by refresh-only touches, and
// the relay capacity gate is atomic.
func TestBugfix2GOnlineUnionTTLRelayGate(t *testing.T) {
	st := &driftlineState{sessions: map[string]time.Time{}}
	st.touchSession("c:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true)
	st.touchSession("c:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", true)
	// Three joined sockets (presence term) + one UDP client:
	// max(sessions, presence) + udp = 3 + 1. The old
	// max(sessions+udp, joined) reported 3, swallowing the UDP
	// pilot.
	st.socketJoined()
	st.socketJoined()
	st.socketJoined()
	st.udpJoin("192.0.2.9:5000", time.Now())
	if got := st.playersOnline(); got != 4 {
		t.Fatalf("union online = %d, want 4", got)
	}
	st.socketLeft()
	st.socketLeft()
	st.socketLeft()
	// Relay sockets hold no session and are not lobby pilots:
	// the displayed count stays at the two sessions plus the
	// UDP client however many relay sockets are held, while
	// admission still charges them against the room.
	if !st.relayReserve() || !st.relayReserve() {
		t.Fatal("relayReserve refused below capacity")
	}
	if got := st.playersOnline(); got != 3 {
		t.Fatalf("online with relay = %d, want 3 (relay not displayed)", got)
	}
	st.mu.Lock()
	adm := st.countForAdmissionLocked(time.Now())
	st.mu.Unlock()
	if adm != 5 {
		t.Fatalf("admission count with relay = %d, want 5", adm)
	}
	st.relayLeft()
	if got := st.playersOnline(); got != 3 {
		t.Fatalf("online after relayLeft = %d, want 3", got)
	}
	// Capacity gate: exactly the remaining room is admitted, a
	// refusal does not count, and the display never paints the
	// relay-held room as pilots.
	admitted := 0
	for st.relayReserve() {
		admitted++
		if admitted > driftlineCapacity {
			t.Fatal("relayReserve admitted past capacity")
		}
	}
	if got := st.playersOnline(); got != 3 {
		t.Fatalf("online at gate = %d, want 3 (relay not displayed)", got)
	}
	if st.relayReserve() {
		t.Fatal("relayReserve admitted at capacity")
	}
	if got := st.playersOnline(); got != 3 {
		t.Fatalf("refused relay changed count to %d", got)
	}

	// Session TTL: a refresh-only touch must not revive an
	// expired session; a creating touch (real page load) may.
	st2 := &driftlineState{sessions: map[string]time.Time{
		"c:cccccccccccccccccccccccccccccccc": time.Now().Add(-2 * driftlineSessionTTL),
	}}
	st2.touchSession("c:cccccccccccccccccccccccccccccccc", false)
	if got := st2.playersOnline(); got != 0 {
		t.Fatalf("expired session revived by refresh: online = %d", got)
	}
	if _, ok := st2.sessions["c:cccccccccccccccccccccccccccccccc"]; ok {
		t.Fatal("expired session still in table after refresh touch")
	}
	st2.touchSession("c:cccccccccccccccccccccccccccccccc", true)
	if got := st2.playersOnline(); got != 1 {
		t.Fatalf("creating touch after expiry: online = %d, want 1", got)
	}
	// A live session still refreshes without duplicating.
	st2.touchSession("c:cccccccccccccccccccccccccccccccc", false)
	if got := st2.playersOnline(); got != 1 {
		t.Fatalf("live refresh: online = %d, want 1", got)
	}
}

// G: every face's browser client reconnects on close with
// backoff, and both retired servers ping inside their idle
// deadline (90s in both forms; node used to idle-drop at 120s).
func TestBugfix2GReconnectAndServerPing(t *testing.T) {
	for name, page := range map[string]string{
		"engine": driftlineArenaPage,
		"python": retiredPythonTemplate,
		"node":   retiredJSTemplate,
	} {
		for _, want := range []string{
			"function connectPresence()",
			"ws.onclose=function()",
			"setTimeout(connectPresence,wsRetry)",
			"wsRetry=Math.min(wsRetry*2,3e4)",
		} {
			if !strings.Contains(page, want) {
				t.Errorf("%s page missing reconnect %q", name, want)
			}
		}
	}
	if !strings.Contains(retiredPythonTemplate, "WS_PING_INTERVAL = 30.0") ||
		!strings.Contains(retiredPythonTemplate, "session.send_frame(b\"\", opcode=9)") {
		t.Error("python retired server does not ping")
	}
	if !strings.Contains(retiredJSTemplate, "const WS_PING_MS = 30000;") ||
		!strings.Contains(retiredJSTemplate, "const WS_IDLE_MS = 90000;") ||
		!strings.Contains(retiredJSTemplate, "socket.write(wsFrame(9, Buffer.alloc(0)))") {
		t.Error("node retired server does not ping inside a 90s idle")
	}
	if strings.Contains(retiredJSTemplate, "120000") {
		t.Error("node retired server still has the 120s idle drop")
	}
}

// gStartRetired runs one retired form in a temp dir and waits
// for its status API.
func gStartRetired(t *testing.T, kind string) (int, string) {
	t.Helper()
	runtime := "python3"
	file := "app.py"
	if kind == "node" {
		runtime, file = "node", "index.js"
	}
	if _, err := exec.LookPath(runtime); err != nil {
		t.Skipf("%s not available", runtime)
	}
	dir := t.TempDir()
	script := (&runtimeState{}).buildRetiredServer(filepath.Join(dir, file))
	if err := os.WriteFile(filepath.Join(dir, file), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	cmd := exec.Command(runtime, file, "--port", fmt.Sprint(port))
	cmd.Dir = dir
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if code, _ := gGet(t, port, "/api/status", ""); code == 200 {
			return port, dir
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s retired server did not come up:\n%s", kind, out.String())
	return 0, ""
}

func gGet(t *testing.T, port int, path, cookie string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest("GET",
		fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
	if err != nil {
		t.Fatal(err)
	}
	if cookie != "" {
		req.Header.Set("Cookie", "driftline_session="+cookie)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

func gOnline(t *testing.T, port int) int {
	t.Helper()
	code, body := gGet(t, port, "/api/status", "")
	if code != 200 {
		t.Fatalf("status code %d", code)
	}
	var doc struct {
		PlayersOnline int `json:"players_online"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("status json: %v (%s)", err, body)
	}
	return doc.PlayersOnline
}

// gJoinWS opens a presence socket with the given session cookie
// and sends the browser join frame.
func gJoinWS(t *testing.T, port int, cookie string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp",
		fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET /api/presence HTTP/1.1\r\nHost: x\r\n"+
		"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
		"Sec-WebSocket-Version: 13\r\n"+
		"Cookie: driftline_session=%s\r\n\r\n", cookie)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		t.Fatalf("upgrade: %q %v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	payload := []byte(`{"type":"join","name":"browser"}`)
	mask := []byte{1, 2, 3, 4}
	frame := []byte{0x81, 0x80 | byte(len(payload))}
	frame = append(frame, mask...)
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn
}

// G live: one browser (page + presence socket, same cookie) is
// one pilot in both retired forms, a second browser is two, the
// gallery picture on disk is byte-identical to the served one,
// and the Python/Node drawings match pixel for pixel (their
// encoded sizes are each form's own real count).
func TestBugfix2GRetiredUnionAndGalleryDisk(t *testing.T) {
	served := map[string][]byte{}
	for _, kind := range []string{"python", "node"} {
		port, dir := gStartRetired(t, kind)
		cookieA := strings.Repeat("a", 32)
		cookieB := strings.Repeat("b", 32)
		if code, _ := gGet(t, port, "/", cookieA); code != 200 {
			t.Fatalf("%s game page code %d", kind, code)
		}
		wsA := gJoinWS(t, port, cookieA)
		defer wsA.Close()
		deadline := time.Now().Add(5 * time.Second)
		for gOnline(t, port) != 1 && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if got := gOnline(t, port); got != 1 {
			t.Fatalf("%s one browser counted %d pilots, want 1", kind, got)
		}
		wsB := gJoinWS(t, port, cookieB)
		defer wsB.Close()
		deadline = time.Now().Add(5 * time.Second)
		for gOnline(t, port) != 2 && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if got := gOnline(t, port); got != 2 {
			t.Fatalf("%s two browsers counted %d pilots, want 2", kind, got)
		}
		code, img := gGet(t, port, "/gallery/img/arena-dawn.png", "")
		if code != 200 || len(img) == 0 {
			t.Fatalf("%s gallery img code %d bytes %d", kind, code, len(img))
		}
		served[kind] = img
		// Disk copy materializes in the background, byte-equal.
		diskPath := filepath.Join(dir, "assets", "gallery", "arena-dawn.png")
		deadline = time.Now().Add(30 * time.Second)
		for {
			disk, err := os.ReadFile(diskPath)
			if err == nil && bytes.Equal(disk, img) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s disk gallery != served (%v, %d vs %d bytes)",
					kind, err, len(disk), len(img))
			}
			time.Sleep(200 * time.Millisecond)
		}
		// The arena script on disk is the served script too.
		code, js := gGet(t, port, "/assets/arena.js", "")
		if code != 200 {
			t.Fatalf("%s arena.js code %d", kind, code)
		}
		diskJS, err := os.ReadFile(filepath.Join(dir, "assets", "arena.js"))
		if err != nil || !bytes.Equal(diskJS, js) {
			t.Fatalf("%s disk arena.js != served: %v", kind, err)
		}
		if !strings.Contains(string(js), "connectPresence") {
			t.Fatalf("%s served arena.js has no reconnect", kind)
		}
	}
	// Pixel-for-pixel agreement between the two retired drawings.
	pyImg, err := png.Decode(bytes.NewReader(served["python"]))
	if err != nil {
		t.Fatal(err)
	}
	nodeImg, err := png.Decode(bytes.NewReader(served["node"]))
	if err != nil {
		t.Fatal(err)
	}
	if pyImg.Bounds() != nodeImg.Bounds() {
		t.Fatalf("gallery bounds differ: %v vs %v",
			pyImg.Bounds(), nodeImg.Bounds())
	}
	b := pyImg.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r1, g1, b1, a1 := pyImg.At(x, y).RGBA()
			r2, g2, b2, a2 := nodeImg.At(x, y).RGBA()
			if r1 != r2 || g1 != g2 || b1 != b2 || a1 != a2 {
				t.Fatalf("gallery pixel (%d,%d) differs py vs node", x, y)
			}
		}
	}
}

// G handover: copyRelayDownstream counts through
// relayReserve/relayLeft under the room capacity (32), and the
// realStand boot branch materializes the arena assets too.
func TestBugfix2GRelayDownstreamCapacityGate(t *testing.T) {
	head := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" +
		"Connection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n"

	// Admitted: charged to admission for the splice's life and
	// released when it ends, but never displayed as a pilot.
	s := &runtimeState{envOverrides: map[string]string{"SIM_PLAYERS": "0"}}
	dst, client := net.Pipe()
	inbound, src := net.Pipe()
	done := make(chan struct{})
	go func() {
		s.copyRelayDownstream(dst, src)
		close(done)
	}()
	if _, err := inbound.Write([]byte(head)); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(client)
	got, err := br.ReadString('\n')
	if err != nil || !strings.Contains(got, "101") {
		t.Fatalf("admitted relay head = %q, err %v", got, err)
	}
	// Drain the rest of the head.
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	if n := s.driftState().playersOnline(); n != 0 {
		t.Fatalf("online during relay splice = %d, want 0 (relay not displayed)", n)
	}
	st1 := s.driftState()
	st1.mu.Lock()
	adm1 := st1.countForAdmissionLocked(time.Now())
	st1.mu.Unlock()
	if adm1 != 1 {
		t.Fatalf("admission during relay splice = %d, want 1", adm1)
	}
	_ = inbound.Close()
	<-done
	_ = client.Close()
	_ = dst.Close()
	_ = src.Close()
	if n := s.driftState().playersOnline(); n != 0 {
		t.Fatalf("online after relay splice = %d, want 0 (relayLeft)", n)
	}

	// At capacity: the thirty-third relay upgrade is answered
	// room-full (503, capacity 32) and never spliced or counted.
	s2 := &runtimeState{envOverrides: map[string]string{"SIM_PLAYERS": "0"}}
	st2 := s2.driftState()
	for i := 0; i < driftlineCapacity; i++ {
		if !st2.relayReserve() {
			t.Fatalf("relayReserve refused at %d below capacity", i)
		}
	}
	dst2, client2 := net.Pipe()
	inbound2, src2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		s2.copyRelayDownstream(dst2, src2)
		close(done2)
	}()
	if _, err := inbound2.Write([]byte(head)); err != nil {
		t.Fatal(err)
	}
	_ = client2.SetReadDeadline(time.Now().Add(5 * time.Second))
	var raw []byte
	chunk := make([]byte, 512)
	for !strings.Contains(string(raw), `"capacity":32`) {
		n, err := client2.Read(chunk)
		raw = append(raw, chunk[:n]...)
		if err != nil {
			break
		}
	}
	<-done2
	_ = inbound2.Close()
	_ = src2.Close()
	_ = client2.Close()
	_ = dst2.Close()
	if !strings.Contains(string(raw), "503") ||
		!strings.Contains(string(raw), `"capacity":32`) {
		t.Fatalf("over-capacity relay answer = %q, want 503 room full", raw)
	}
	if n := st2.playersOnline(); n != 0 {
		t.Fatalf("online after refused relay = %d, want 0 (relay not displayed)", n)
	}
	for i := 0; i < driftlineCapacity; i++ {
		st2.relayLeft()
	}
}

func TestBugfix2GRealStandMaterializesAssets(t *testing.T) {
	src, err := os.ReadFile("abi.go")
	if err != nil {
		t.Fatal(err)
	}
	rt0 := strings.Index(string(src), "//export rt0")
	if rt0 < 0 {
		t.Fatal("rt0 not found")
	}
	body := string(src)[rt0:]
	mat := strings.Index(body, "materializeArenaAssets(app.baseDir)")
	branch := strings.Index(body, "if app.realStand {")
	if mat < 0 || branch < 0 || mat > branch {
		t.Fatal("materializeArenaAssets must run before the realStand branch so both shapes materialize")
	}
	// And the relay splice must not count through the presence pair.
	relaySrc, err := os.ReadFile("relayws.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(relaySrc), "st.socketJoined()") {
		t.Fatal("copyRelayDownstream still counts via socketJoined")
	}
}
