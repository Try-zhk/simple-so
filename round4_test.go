package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Round 4 (cat-and-mouse): differential surfaces must not tell
// the console door, the WS paths, or a split request line apart
// from an ordinary dead end on an ordinary site.

func Test404ByteIdenticalEverywhere(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := testEngine()
	h := e.handler()
	get := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = "198.51.100.1:1000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	want := get("GET", "/definitely-not-here")
	if want.Code != 404 {
		t.Fatalf("unknown path -> %d", want.Code)
	}
	cases := [][2]string{
		{"GET", consoleBase},  // the door itself
		{"GET", e.wsPath(0)},  // bare WS probe
		{"GET", e.wsPath(1)},  //
		{"POST", e.wsPath(2)}, // wrong method on WS path
		{"GET", consoleBase + "/api/state"},
		{"DELETE", "/leaderboard"}, // wrong method on a real page
		{"TRACE", "/definitely-not-here"},
		{"GET", "/healthz"}, // front-door healthz is a dead end
	}
	for _, c := range cases {
		rec := get(c[0], c[1])
		if rec.Code != want.Code || rec.Body.String() != want.Body.String() {
			t.Fatalf("%s %s -> %d, body differs from plain 404", c[0], c[1], rec.Code)
		}
		for _, hdr := range []string{"Content-Type", "Content-Length", "Connection", "X-Content-Type-Options"} {
			if rec.Header().Get(hdr) != want.Header().Get(hdr) {
				t.Fatalf("%s %s header %s = %q, want %q",
					c[0], c[1], hdr, rec.Header().Get(hdr), want.Header().Get(hdr))
			}
		}
	}
	// OPTIONS * through the handler is the same page too.
	req := httptest.NewRequest("OPTIONS", "/", nil)
	req.RequestURI = "*"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 404 || rec.Body.String() != want.Body.String() {
		t.Fatalf("OPTIONS * -> %d, body differs", rec.Code)
	}
	// The login form rides on every 404, so the door still works.
	if strings.Contains(want.Body.String(), "<form") ||
		!strings.Contains(want.Body.String(), "createElement") ||
		!strings.Contains(want.Body.String(), "/login") {
		t.Fatal("404 page lost the JS-built hidden login form")
	}
}

func TestClassifyFront(t *testing.T) {
	cases := []struct {
		in   string
		want frontKind
	}{
		{"", frontNeedMore},
		{"G", frontNeedMore},   // split request line, undecided
		{"GET", frontNeedMore}, //
		{"GET / HTTP/1.1", frontHTTP},
		{"TRACE / HTTP/1.1", frontHTTP},
		{"CONNECT example.com:443 HTTP/1.1", frontHTTP},
		{"PROPFIND /dav HTTP/1.1", frontHTTP},
		{"PRI * HTTP/2.0", frontHTTP},
		{"\x16\x03\x01\x02\x00", frontTLS},
		{"\x16", frontTLS},
		{"\x00\x01garbage", frontOther},
		{"SSH-2.0-OpenSSH", frontNeedMore}, // tchar token, undecided
		{"SSH-2.0-OpenSSH_9\r\n", frontOther},
		{"GET\r\n", frontOther},
		{strings.Repeat("A", 40), frontNeedMore},
		{strings.Repeat("A", 70), frontOther},
		{"a b", frontHTTP}, // one-letter method: Go parser accepts it
		{"M-SEARCH * HTTP/1.1", frontHTTP},
		{"X.Y / HTTP/1.1", frontHTTP},
	}
	for _, c := range cases {
		if got := classifyFront([]byte(c.in)); got != c.want {
			t.Fatalf("classifyFront(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestFrontConnSplitTraceAndGarbage(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	// Dummy TLS inbound: records whatever the front forwards.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	forwarded := make(chan []byte, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				b, _ := io.ReadAll(c)
				forwarded <- b
				_ = c.Close()
			}(c)
		}
	}()
	e := testEngine()
	e.port = freePort()
	e.realityPort = ln.Addr().(*net.TCPAddr).Port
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
	roundTrip := func(chunks ...string) string {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for _, ch := range chunks {
			if _, err := io.WriteString(c, ch); err != nil {
				t.Fatal(err)
			}
			time.Sleep(60 * time.Millisecond) // force separate segments
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		b, _ := io.ReadAll(c)
		return string(b)
	}
	// Split GET lands on the web server, same 404 as unsplit.
	resp := roundTrip("G", "ET /definitely-not-here HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if !strings.Contains(resp, "404") || !strings.Contains(resp, notFoundPage) {
		t.Fatalf("split GET response not the site 404: %.200q", resp)
	}
	// TRACE is HTTP, not forwarded to the TLS inbound.
	resp = roundTrip("TRACE /definitely-not-here HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if !strings.Contains(resp, notFoundPage) {
		t.Fatalf("TRACE response not the site 404: %.200q", resp)
	}
	// Garbage bytes get the site 400, not the TLS fallback.
	resp = roundTrip("\x00\x01\x02garbage\r\n\r\n")
	if !strings.Contains(resp, "400") || !strings.Contains(resp, badRequestPage) {
		t.Fatalf("garbage response not the site 400: %.200q", resp)
	}
	select {
	case b := <-forwarded:
		t.Fatalf("non-TLS bytes were forwarded to the TLS inbound: %q", b)
	default:
	}
	// A TLS record still goes to the TLS inbound untouched.
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	hello := []byte{0x16, 0x03, 0x01, 0x00, 0x2a, 0x01, 0x00}
	if _, err := c.Write(hello); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	select {
	case b := <-forwarded:
		if string(b) != string(hello) {
			t.Fatalf("TLS bytes mangled: %q", b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("TLS bytes never reached the TLS inbound")
	}
}

func TestAssetTagAndFaviconPerDeployment(t *testing.T) {
	e1 := testEngine()
	e2 := testEngine()
	e2.st = &state{UUID: "99999999-8888-4777-8666-555555555555", SubToken: testToken, VariantSalt: "different-salt-0123456789"}
	if e1.assetTag(arenaCSS) == e2.assetTag(arenaCSS) {
		t.Fatal("asset tag identical across deployments")
	}
	if e1.assetTag(arenaCSS) != e1.assetTag(arenaCSS) {
		t.Fatal("asset tag not stable within a deployment")
	}
	// Favicon: valid ICO, and not one global byte string.
	seen := map[string]bool{}
	for i := 0; i < 16; i++ {
		e := testEngine()
		e.st = &state{VariantSalt: strings.Repeat(string(rune('a'+i)), 32)}
		ico := e.faviconICO()
		if len(ico) < 22 || ico[0] != 0 || ico[1] != 0 || ico[2] != 1 {
			t.Fatalf("favicon not an ICO: %d bytes", len(ico))
		}
		seen[string(ico)] = true
	}
	if len(seen) < 2 {
		t.Fatal("favicon bytes identical across deployments")
	}
}

func TestLegacyBrandedFilesMigrate(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	// Identity under the previous branded name.
	st := &state{
		UUID: testUUID, PrivateKey: "priv", PublicKey: "pub",
		ShortID: "abcd1234", CertPEM: "cert", KeyPEM: "key",
		SubToken: testToken,
		WSPaths:  [3]string{"/ws-aaaa1111", "/ws-bbbb2222", "/ws-cccc3333"},
	}
	raw, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(dir, prevStateFileName), encodeBlob(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadState("www.microsoft.com")
	if err != nil || got.UUID != testUUID {
		t.Fatalf("loadState = %+v, %v", got, err)
	}
	if p := variantPath(t, dir, "cache", "dat"); p == "" {
		t.Fatalf("migrated state file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, prevStateFileName)); !os.IsNotExist(err) {
		t.Fatal("branded state file left behind")
	}
	// Settings under the previous branded name.
	sraw, _ := json.Marshal(settings{ConsolePass: "pw123456"})
	if err := os.WriteFile(filepath.Join(dir, prevPrefsFileName), encodeBlob(sraw), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := loadSettingsFile(prefsFileName); s.ConsolePass != "pw123456" {
		t.Fatalf("settings not migrated: %+v", s)
	}
	if _, err := os.Stat(filepath.Join(dir, prevPrefsFileName)); !os.IsNotExist(err) {
		t.Fatal("branded settings file left behind")
	}
	// Leaderboard under the previous branded name.
	if err := os.WriteFile(filepath.Join(dir, prevScoresFile),
		[]byte(`[{"name":"ace","score":42,"at":1}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	e := testEngine()
	if top := e.gameState().topScores(5); len(top) != 1 || top[0].Name != "ace" {
		t.Fatalf("scores not migrated: %+v", top)
	}
	if p := variantPath(t, dir, "scores", "json"); p == "" {
		t.Fatalf("migrated scores file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, prevScoresFile)); !os.IsNotExist(err) {
		t.Fatal("branded scores file left behind")
	}
}

func TestLegacyGameCookieMigrates(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := testEngine()
	h := e.handler()
	id := "0123456789abcdef0123456789abcdef"
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: legacyGameCookie, Value: id})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	c := gameCookieOf(rec)
	if c == nil || c.Value == id {
		t.Fatalf("stranger legacy cookie must not be echoed back: %+v", c)
	}
}

func TestPreviewErrorSiteStyle(t *testing.T) {
	e := testEngine()
	req := httptest.NewRequest("POST", "/preview", strings.NewReader("not multipart"))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	e.servePreview(rec, req)
	if rec.Code != 400 {
		t.Fatalf("preview bad upload -> %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("preview error content type %q, want site HTML", ct)
	}
	if !strings.Contains(rec.Body.String(), "<!doctype html>") {
		t.Fatalf("preview error not in site style: %.120q", rec.Body.String())
	}
}
