package main

import (
	"bufio"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The claimed presence socket upgrades even when the relay channel
// is not live, joins silently, answers ping, and echoes close.
func TestPresenceWSUpgradeSilentJoin(t *testing.T) {
	s := &runtimeState{baseDir: tempDirRetry(t), runtimeDir: tempDirRetry(t)}
	client, server := net.Pipe()
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	req := &requestHead{method: "GET", path: "/api/presence", rawPath: "/api/presence",
		headers: map[string]string{
			"upgrade": "websocket", "connection": "Upgrade",
			"sec-websocket-key": key, "sec-websocket-version": "13",
		}}
	if !isPresenceUpgrade(req) {
		t.Fatal("presence upgrade not recognised")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.servePresenceWS(server, bufio.NewReader(server),
			bufio.NewWriter(server), req)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(client)
	var head strings.Builder
	for !strings.HasSuffix(head.String(), "\r\n\r\n") {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read 101 head: %v (%q)", err, head.String())
		}
		head.WriteString(line)
	}
	if !strings.HasPrefix(head.String(), "HTTP/1.1 101") ||
		!strings.Contains(head.String(), "Sec-WebSocket-Accept: "+wsAcceptKey(key)) ||
		!strings.Contains(head.String(), "Server: Driftline/1.0") {
		t.Fatalf("bad 101 head: %q", head.String())
	}
	// Masked text join frame: met with silence (no frame back).
	join := []byte{0x81, 0x84, 1, 2, 3, 4, 'j' ^ 1, 'o' ^ 2, 'i' ^ 3, 'n' ^ 4}
	if _, err := client.Write(join); err != nil {
		t.Fatal(err)
	}
	// Masked ping "hi" -> pong "hi".
	ping := []byte{0x89, 0x82, 5, 6, 7, 8, 'h' ^ 5, 'i' ^ 6}
	if _, err := client.Write(ping); err != nil {
		t.Fatal(err)
	}
	pong := make([]byte, 4)
	if _, err := br.Read(pong); err != nil {
		t.Fatalf("read pong: %v", err)
	}
	if pong[0] != 0x8a || pong[1] != 2 || string(pong[2:]) != "hi" {
		t.Fatalf("bad pong frame: %v", pong)
	}
	// Masked close -> close echo, handler returns.
	cls := []byte{0x88, 0x80, 9, 9, 9, 9}
	if _, err := client.Write(cls); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 2)
	if _, err := br.Read(echo); err != nil {
		t.Fatalf("read close echo: %v", err)
	}
	if echo[0] != 0x88 {
		t.Fatalf("bad close echo: %v", echo)
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("presence handler did not return after close")
	}
}

// A malformed handshake gets the game error page, not a 404 and not
// a bare library answer.
func TestPresenceWSBadHandshake(t *testing.T) {
	s := &runtimeState{baseDir: tempDirRetry(t), runtimeDir: tempDirRetry(t)}
	client, server := net.Pipe()
	req := &requestHead{method: "GET", path: "/api/presence", rawPath: "/api/presence",
		headers: map[string]string{
			"upgrade": "websocket", "connection": "Upgrade",
			"sec-websocket-key": "not-a-key", "sec-websocket-version": "13",
		}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.servePresenceWS(server, bufio.NewReader(server),
			bufio.NewWriter(server), req)
		_ = server.Close()
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	n, _ := client.Read(buf)
	resp := string(buf[:n])
	if !strings.HasPrefix(resp, "HTTP/1.1 400") ||
		!strings.Contains(resp, "Server: Driftline/1.0") {
		t.Fatalf("bad handshake answer: %q", resp)
	}
	_ = client.Close()
	<-done
}

// Thin deployments carry the engine plugin file instead of asset
// packs; /api/assets must count it so present agrees with rooms
// actually serving.
func TestAssetsCountsThinEngineFile(t *testing.T) {
	for _, mode := range []string{"plugin", "offline"} {
		t.Run(mode, func(t *testing.T) {
			testAssetsCountsEngineFile(t, mode)
		})
	}
}

func testAssetsCountsEngineFile(t *testing.T, mode string) {
	t.Setenv("DRIFTLINE_ENGINE_MODE", mode)
	base := tempDirRetry(t)
	engine := []byte("engine-bytes")
	if err := os.WriteFile(filepath.Join(base, "driftline-engine.so"),
		engine, 0644); err != nil {
		t.Fatal(err)
	}
	s := &runtimeState{baseDir: base, runtimeDir: tempDirRetry(t)}
	entries := s.verifyAssetPack()
	if len(entries) != 1 || !entries[0].Present ||
		entries[0].Name != "driftline-engine.so" ||
		entries[0].Bytes != int64(len(engine)) {
		t.Fatalf("thin engine not counted: %+v", entries)
	}
	body := string(appendAssetsJSON(nil, entries))
	if !strings.Contains(body, `"present":1,"total":1`) {
		t.Fatalf("assets body disagrees: %s", body)
	}
}

// Numbered store keys from the previous shape read back and migrate
// to game-named keys on first read; identity bytes are unchanged.
func TestStoreEntryKeyMigration(t *testing.T) {
	dir := tempDirRetry(t)
	want := []byte("identity-bytes")
	sealed, err := sealState(want)
	if err != nil {
		t.Fatal(err)
	}
	doc := storeDoc{Version: 1, Entries: map[string]string{
		".c4": base64.StdEncoding.EncodeToString(sealed),
	}}
	writeStoreDoc(t, dir, doc)
	got, ok := readStateFile(filepath.Join(dir, ".c4"))
	if !ok || string(got) != string(want) {
		t.Fatalf("legacy entry read: %q ok=%v", got, ok)
	}
	after := loadStore(dir).Entries
	if _, present := after["arena-id"]; !present {
		t.Fatalf("entry not migrated to arena-id: %v", after)
	}
	if _, present := after[".c4"]; present {
		t.Fatalf("numbered key survived migration: %v", after)
	}
}
