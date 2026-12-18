package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resetLog(t *testing.T) {
	t.Helper()
	logMu.Lock()
	logRing = nil
	logSeenAt = map[string]time.Time{}
	logMu.Unlock()
}

func countLog(substr string) int {
	n := 0
	for _, line := range logTail(100) {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

// Previous-generation secret files migrate forward with identity
// and settings intact, and the old names do not linger.
func TestLegacyFileMigration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	st1, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	raw := mustRead(t, filepath.Join(dir, stateFileName))
	dir2 := t.TempDir()
	t.Setenv("STATE_DIR", dir2)
	if err := os.WriteFile(filepath.Join(dir2, legacyStateFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	st2, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if st2.UUID != st1.UUID || st2.PrivateKey != st1.PrivateKey || st2.SubToken != st1.SubToken {
		t.Fatal("identity must survive the file rename")
	}
	if _, err := os.Stat(filepath.Join(dir2, stateFileName)); err != nil {
		t.Fatalf("current state file missing after migration: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir2, legacyStateFileName)); !os.IsNotExist(err) {
		t.Fatal("legacy state file must be removed after migration")
	}

	// Saved settings and launcher values migrate the same way.
	prefsRaw := encodeBlob([]byte(`{"j":"HK","k":"saved-pass"}`))
	if err := os.WriteFile(filepath.Join(dir2, legacyPrefsFileName), prefsRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadSettingsFile(prefsFileName); got.Prefix != "HK" || got.ConsolePass != "saved-pass" {
		t.Fatalf("prefs migration lost values: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir2, legacyPrefsFileName)); !os.IsNotExist(err) {
		t.Fatal("legacy prefs file must be removed after migration")
	}
	launcherRaw := encodeBlob([]byte(`{"j":"JP"}`))
	if err := os.WriteFile(filepath.Join(dir2, legacyLauncherName), launcherRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadSettingsFile(launcherFileName); got.Prefix != "JP" {
		t.Fatalf("launcher migration lost values: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir2, legacyLauncherName)); !os.IsNotExist(err) {
		t.Fatal("legacy launcher file must be removed after migration")
	}

	// Leaderboard: encoded legacy file becomes plain JSON.
	scoresRaw, _ := json.Marshal([]scoreEntry{{Name: "ace", Score: 42, At: 1}})
	if err := os.WriteFile(filepath.Join(dir2, legacyScoresFile), encodeBlob(scoresRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	e := testEngine()
	if top := e.gameState().topScores(5); len(top) != 1 || top[0].Name != "ace" {
		t.Fatalf("legacy scores not read: %+v", top)
	}
	plain := mustRead(t, filepath.Join(dir2, gameScoresFile))
	if !strings.Contains(string(plain), "ace") {
		t.Fatal("migrated scores must be plain JSON")
	}
	if _, err := os.Stat(filepath.Join(dir2, legacyScoresFile)); !os.IsNotExist(err) {
		t.Fatal("legacy scores file must be removed after migration")
	}
}

// The ready line fires once, only when everything enabled is up.
func TestReadyLogGate(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	resetLog(t)
	e := testEngine()
	e.tunnelUp = false
	e.tunnelHost = ""
	e.publishNodes() // direct ready, remote not: silence
	if n := countLog("image-service: ready"); n != 0 {
		t.Fatalf("ready announced before remote registration (%d lines)", n)
	}
	e.tunnelUp = true
	e.tunnelHost = testHost
	e.publishNodes()
	e.publishNodes()
	if n := countLog("image-service: ready"); n != 1 {
		t.Fatalf("ready lines = %d, want exactly 1", n)
	}
	if _, err := os.Stat(filepath.Join(dir, legacyNodesFileName)); !os.IsNotExist(err) {
		t.Fatal("legacy owner file must not be written")
	}
}

// Alternating repeat lines are throttled too, not just
// consecutive duplicates.
func TestLogDedupAlternating(t *testing.T) {
	resetLog(t)
	logf("image-service: remote connection unavailable, retrying")
	logf("image-service: service degraded")
	logf("image-service: remote connection unavailable, retrying")
	logf("image-service: service degraded")
	if got := len(logTail(10)); got != 2 {
		t.Fatalf("log lines = %d, want 2 after dedup: %v", got, logTail(10))
	}
}

func TestFaviconAndRobots(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	h := testEngine().handler()
	req := httptest.NewRequest(http.MethodGet, "/favicon.ico", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.Bytes()
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/x-icon" ||
		len(body) < 22 || body[2] != 1 || body[4] != 1 {
		t.Fatalf("favicon -> %d %q %d bytes", rec.Code, rec.Header().Get("Content-Type"), len(body))
	}
	req = httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "User-agent: *") ||
		strings.Contains(rec.Body.String(), "zhk") {
		t.Fatalf("robots -> %d %q", rec.Code, rec.Body.String())
	}
}

// HTTP/1.1 without Host gets the site-styled 400 and a close;
// with Host the request head is replayed untouched.
func TestMissingHostStyled400(t *testing.T) {
	client, server := net.Pipe()
	peek := &hostPeekConn{Conn: server}
	respCh := make(chan []byte, 1)
	go func() {
		_, _ = io.WriteString(client, "GET / HTTP/1.1\r\nAccept: */*\r\n\r\n")
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, _ := io.ReadAll(client)
		respCh <- resp
	}()
	buf := make([]byte, 64)
	if _, err := peek.Read(buf); err != io.EOF {
		t.Fatalf("peek read err = %v, want EOF after styled 400", err)
	}
	_ = server.Close()
	resp := <-respCh
	if !strings.Contains(string(resp), "400 Bad Request") ||
		!strings.Contains(string(resp), "Back to Driftline") ||
		!strings.Contains(string(resp), "Connection: close") {
		t.Fatalf("missing-host response not site styled: %q", resp)
	}
	_ = client.Close()
	_ = server.Close()

	client, server = net.Pipe()
	peek = &hostPeekConn{Conn: server}
	want := "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
	go func() { _, _ = io.WriteString(client, want) }()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(peek, got); err != nil || string(got) != want {
		t.Fatalf("host-present replay = %q err %v", got, err)
	}
	_ = client.Close()
	_ = server.Close()
}
