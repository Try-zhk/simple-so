package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// Build number is one value in three places: version.txt (the
// source build.sh stamps into the engine and CI writes into the
// manifest), the engine default, and the launcher copy the
// downgrade guard compares against.
func TestBuildVersionInSync(t *testing.T) {
	raw, err := os.ReadFile("version.txt")
	if err != nil {
		t.Fatal(err)
	}
	v := strings.TrimSpace(string(raw))
	if v == "" || strings.Trim(v, "0123456789") != "" {
		t.Fatalf("version.txt must be digits only, got %q", v)
	}
	if buildVersion != v {
		t.Fatalf("engine buildVersion %q != version.txt %q", buildVersion, v)
	}
	app, err := os.ReadFile("app.py")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(app), "_BUILD_VERSION = "+v) {
		t.Fatalf("app.py _BUILD_VERSION must equal version.txt %q", v)
	}
}

// healthz ok means serving, same as the public face: a degraded
// remote link must not flip it, and the uptime field name matches
// /api/status (uptime_s everywhere).
func TestHealthzOKSemantics(t *testing.T) {
	e := testEngine()
	e.health = "degraded"
	e.startedAt = time.Now().Add(-time.Minute)
	req := httptest.NewRequest("GET", "/healthz", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	e.originHandler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("healthz -> %d", rec.Code)
	}
	var hz map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &hz); err != nil {
		t.Fatal(err)
	}
	if len(hz) != 2 || hz["ok"] != true {
		t.Fatalf("healthz must be {ok:true, uptime_s:N}: %s", rec.Body)
	}
	if up, ok := hz["uptime_s"].(float64); !ok || up < 55 || up > 65 {
		t.Fatalf("healthz uptime_s wrong: %s", rec.Body)
	}
}

// Join answers the lobby state only; admission bookkeeping
// (counted) is not part of the public response.
func TestJoinResponseHasNoCounted(t *testing.T) {
	e := testEngine()
	rec := gameReq(e.handler(), "POST", "/api/join", `{"room":"arena-1"}`, nil, "198.51.100.9:1")
	if rec.Code != 200 {
		t.Fatalf("join -> %d %s", rec.Code, rec.Body)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if _, leaked := payload["counted"]; leaked {
		t.Fatalf("join response leaks counted: %s", rec.Body)
	}
	if payload["ok"] != true || payload["room"] != "arena-1" {
		t.Fatalf("join payload wrong: %s", rec.Body)
	}
}

// OPTIONS * (asterisk-form) gets the site's own 404 face, with or
// without a Host header, never a stock 400/200.
func TestOptionsAsteriskSameFace404(t *testing.T) {
	e := testEngine()
	h := e.handler()
	want := gameReq(h, "GET", "/definitely-not-here", "", nil, "").Body.String()
	req := httptest.NewRequest("OPTIONS", "http://example.com/", nil)
	req.RequestURI = "*"
	req.URL.Path = "*"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 404 || rec.Body.String() != want {
		t.Fatalf("OPTIONS * -> %d %q, want identical 404", rec.Code, rec.Body)
	}
	if missingHost([]byte("OPTIONS * HTTP/1.1\r\n\r\n")) {
		t.Fatal("OPTIONS * without Host must reach the handler, not the 400 page")
	}
	rw, ok := rewriteAsterisk([]byte("OPTIONS * HTTP/1.1\r\n\r\n"))
	if !ok || !strings.HasPrefix(string(rw), "OPTIONS / HTTP/1.1\r\nHost: localhost\r\n") {
		t.Fatalf("OPTIONS * no-Host rewrite wrong: %q", rw)
	}
	rw, ok = rewriteAsterisk([]byte("OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	if !ok || string(rw) != "OPTIONS / HTTP/1.1\r\nHost: example.com\r\n\r\n" {
		t.Fatalf("OPTIONS * with-Host rewrite wrong: %q", rw)
	}
	rw, ok = rewriteAsterisk([]byte("OPTIONS * HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\na\nb"))
	if !ok || !strings.HasSuffix(string(rw), "\r\n\r\na\nb") {
		t.Fatalf("rewrite must preserve body verbatim: %q", rw)
	}
	if _, ok := rewriteAsterisk([]byte("GET / HTTP/1.1\r\n\r\n")); ok {
		t.Fatal("plain GET is not asterisk-form")
	}
	if !missingHost([]byte("GET / HTTP/1.1\r\n\r\n")) {
		t.Fatal("plain missing-Host request must still be caught")
	}
}

// Assets carry an ETag and honour If-None-Match with a bare 304.
func TestAssetETag(t *testing.T) {
	e := testEngine()
	h := e.handler()
	rec := gameReq(h, "GET", "/assets/arena.css", "", nil, "")
	if rec.Code != 200 {
		t.Fatalf("asset -> %d", rec.Code)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" || !strings.HasPrefix(etag, `"`) {
		t.Fatalf("asset ETag missing/malformed: %q", etag)
	}
	if rec.Header().Get("Content-Length") == "" {
		t.Fatal("asset must carry Content-Length")
	}
	for _, inm := range []string{etag, "W/" + etag, `"other", ` + etag, "*"} {
		req := httptest.NewRequest("GET", "/assets/arena.css", nil)
		req.Header.Set("If-None-Match", inm)
		r2 := httptest.NewRecorder()
		h.ServeHTTP(r2, req)
		if r2.Code != http.StatusNotModified || r2.Body.Len() != 0 {
			t.Fatalf("If-None-Match %s -> %d body %dB, want bare 304", inm, r2.Code, r2.Body.Len())
		}
		if r2.Header().Get("ETag") != etag {
			t.Fatal("304 must repeat the ETag")
		}
	}
	req := httptest.NewRequest("GET", "/assets/arena.css", nil)
	req.Header.Set("If-None-Match", `"stale"`)
	r3 := httptest.NewRecorder()
	h.ServeHTTP(r3, req)
	if r3.Code != 200 || r3.Body.Len() == 0 {
		t.Fatalf("stale ETag -> %d, want full 200", r3.Code)
	}
}
