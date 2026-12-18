package main

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestConsoleAuthAndSave(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	t.Setenv("ADMIN_PASS", "")
	t.Setenv("ADMIN_PASSWORD", "")
	e := testEngine()
	// Legacy random console path/password in state are retired.
	e.st.ConsolePath = "/c-testsecret"
	e.st.ConsolePass = "pw123456"
	e.tunnelRestart = make(chan struct{}, 1)
	h := e.handler()
	get := func(path string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	login := func(pw string) *httptest.ResponseRecorder {
		form := url.Values{"password": {pw}}
		req := httptest.NewRequest("POST", consoleBase+"/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "198.51.100.23:40000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	// Unknown paths, legacy secret path, direct login page and
	// console subpaths are one byte-identical plain 404 with no
	// login form; only the console base itself serves the door
	// variant (same face, heading click reveals the form).
	want := get("/nope-unknown", nil)
	for _, path := range []string{"/c-testsecret", "/c-testsecret/login",
		consoleBase + "/login", consoleBase + "/", consoleBase + "/api/state"} {
		rec := get(path, nil)
		if rec.Code != 404 || rec.Body.String() != want.Body.String() {
			t.Fatalf("%s must be identical plain 404: %d", path, rec.Code)
		}
	}
	if !strings.Contains(want.Body.String(), "404 — page not found") ||
		strings.Contains(want.Body.String(), "<form") ||
		strings.Contains(want.Body.String(), "password") {
		t.Fatal("plain 404 must carry no login form")
	}
	door := get(consoleBase, nil)
	if door.Code != 404 || !strings.Contains(door.Body.String(), "404 — page not found") ||
		!strings.Contains(door.Body.String(), "<form") {
		t.Fatal("console base must serve the door 404")
	}
	// Legacy random password and wrong password: same 404.
	for _, pw := range []string{"pw123456", "wrong-password"} {
		if rec := login(pw); rec.Code != 404 || rec.Body.String() != want.Body.String() {
			t.Fatalf("bad login -> %d, want identical 404", rec.Code)
		}
	}
	// Built-in default password (via the transplanted variable,
	// never a literal) signs in: session cookie + redirect.
	rec := login(adminDefaultPassword)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != consoleBase {
		t.Fatalf("default login -> %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "preview_session" {
			cookie = c
		}
	}
	if cookie == nil || cookie.MaxAge <= 0 || cookie.Path != consoleBase {
		t.Fatal("session cookie with MaxAge and console Path required")
	}
	if rec := get(consoleBase, cookie); rec.Code != 200 || !strings.Contains(rec.Body.String(), "保存并生效") {
		t.Fatalf("console page -> %d", rec.Code)
	}
	// Save hot-applies publish fields and persists.
	save := func(body map[string]string, ck *http.Cookie) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", consoleBase+"/api/save", bytes.NewReader(raw))
		req.AddCookie(ck)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec = save(map[string]string{"prefix": "HK", "preferred": "cdn.example.com"}, cookie)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "已保存") {
		t.Fatalf("save -> %d %s", rec.Code, rec.Body)
	}
	if got := loadSettingsFile(prefsFileName); got.Prefix != "HK" {
		t.Fatalf("prefs not persisted: %+v", got)
	}
	// Invalid port / private node host / reserved sub path rejected.
	for _, body := range []map[string]string{
		{"argo_port": "99999"},
		{"node_host": "127.0.0.1"},
		{"node_host": "192.168.0.8"},
		{"sub_path": "/ws"},
		{"sub_path": consoleBase},
		{"sub_path": "/foo/login"},
	} {
		if rec := save(body, cookie); !strings.Contains(rec.Body.String(), "error") {
			t.Fatalf("invalid save %v must error: %s", body, rec.Body)
		}
	}
	// Change password: other sessions kicked, current kept, old
	// (default) password dead, new one works; "-" clears back.
	other := login(adminDefaultPassword)
	var otherCookie *http.Cookie
	for _, c := range other.Result().Cookies() {
		if c.Name == "preview_session" {
			otherCookie = c
		}
	}
	if rec := save(map[string]string{"console_pass": "new-pass-123"}, cookie); !strings.Contains(rec.Body.String(), "已保存") {
		t.Fatalf("change password save: %s", rec.Body)
	}
	if rec := get(consoleBase, otherCookie); rec.Code != 404 {
		t.Fatalf("other session must be kicked, got %d", rec.Code)
	}
	if rec := get(consoleBase, cookie); rec.Code != 200 {
		t.Fatalf("current session must survive password change, got %d", rec.Code)
	}
	if rec := login(adminDefaultPassword); rec.Code != 404 {
		t.Fatalf("default must die after change, got %d", rec.Code)
	}
	if rec := login("new-pass-123"); rec.Code != http.StatusSeeOther {
		t.Fatalf("new password login -> %d", rec.Code)
	}
	if rec := save(map[string]string{"console_pass": adminDefaultPassword}, cookie); !strings.Contains(rec.Body.String(), "error") {
		t.Fatal("setting password to the default must be rejected")
	}
	if rec := save(map[string]string{"console_pass": "-"}, cookie); !strings.Contains(rec.Body.String(), "已保存") {
		t.Fatalf("clear password save: %s", rec.Body)
	}
	if rec := login(adminDefaultPassword); rec.Code != http.StatusSeeOther {
		t.Fatalf("default must return after clear, got %d", rec.Code)
	}
}

func TestSettingsResolutionAndTGCreds(t *testing.T) {
	e := testEngine()
	e.launcher = settings{ArgoDomain: "launcher.example.com", BotToken: "lt", ChatID: "lc"}
	if e.cfg("argo_domain") != "launcher.example.com" {
		t.Fatal("launcher layer must resolve")
	}
	e.saved = settings{ArgoDomain: "saved.example.com"}
	if e.cfg("argo_domain") != "saved.example.com" {
		t.Fatal("saved layer must win")
	}
	// Half pair disables TG; explicit pair works.
	e.saved = settings{BotToken: "only-token"}
	e.launcher = settings{}
	if tok, chat := e.tgCreds(); tok != "" || chat != "" {
		t.Fatal("half pair must disable")
	}
	e.saved = settings{BotToken: "t", ChatID: "c"}
	if tok, chat := e.tgCreds(); tok != "t" || chat != "c" {
		t.Fatal("explicit pair must resolve")
	}
	// Cleared tombstone: no default resurrection.
	e.saved = settings{TGCleared: true}
	if tok, chat := e.tgCreds(); tok != "" || chat != "" {
		t.Fatal("cleared must not resurrect defaults")
	}
}

func TestImagePreview(t *testing.T) {
	e := testEngine()
	img := image.NewRGBA(image.Rect(0, 0, 1600, 900))
	for y := 0; y < 900; y++ {
		for x := 0; x < 1600; x++ {
			img.Set(x, y, color.RGBA{120, 80, 200, 255})
		}
	}
	var buf bytes.Buffer
	_ = jpeg.Encode(&buf, img, nil)
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	fw, _ := mw.CreateFormFile("image", "x.jpg")
	_, _ = fw.Write(buf.Bytes())
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/preview", &form)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	e.handler().ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatalf("preview -> %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	out, err := jpeg.Decode(rec.Body)
	if err != nil || out.Bounds().Dx() > 800 {
		t.Fatalf("thumb wrong: %v %v", err, out.Bounds())
	}
	// Homepage is the Driftline game site with the image tool
	// kept as a station feature.
	rec = httptest.NewRecorder()
	e.handler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	body := rec.Body.String()
	for _, want := range []string{"Driftline", `id="game"`, "Image Preview", `action="/preview"`, "Lobby", "Top pilots"} {
		if !strings.Contains(body, want) {
			t.Fatalf("homepage missing %q", want)
		}
	}
}
