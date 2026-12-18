package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Round 4: the console base must not be a 404 differential
// oracle. The generic 404 and the console-base 404 are the same
// bytes and the same headers, heading-click login form
// included, on every path and method; the form posts to
// <current-path>/login, and only the console base's own login
// post can ever sign in. The owner's dark-door interaction
// (open the base, click the title, type the password) is
// unchanged.
func TestOne404EverywhereNoOracle(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	t.Setenv("ADMIN_PASS", "")
	t.Setenv("ADMIN_PASSWORD", "")
	e := testEngine()
	h := e.handler()
	serve := func(method, path, body string) *httptest.ResponseRecorder {
		var rdr *strings.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		} else {
			rdr = strings.NewReader("")
		}
		req := httptest.NewRequest(method, path, rdr)
		req.RemoteAddr = "198.51.100.9:12345"
		if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	want := serve("GET", "/definitely-not-here", "")
	if want.Code != 404 {
		t.Fatalf("unknown path -> %d", want.Code)
	}
	// The one face carries the dark-door form and names no door.
	body := want.Body.String()
	for _, frag := range []string{"404 — page not found", `id="t"`, "<form",
		`location.pathname.replace(/\/$/,"")+"/login"`} {
		if !strings.Contains(body, frag) {
			t.Fatalf("404 face missing %q", frag)
		}
	}
	if strings.Contains(body, consoleBase) {
		t.Fatal("404 face must not name the console base")
	}
	if got := want.Header().Get("Content-Length"); got != strconv.Itoa(len(body)) {
		t.Fatalf("404 Content-Length %q, want %d", got, len(body))
	}
	same := func(rec *httptest.ResponseRecorder, what string) {
		t.Helper()
		if rec.Code != 404 || rec.Body.String() != body ||
			!reflect.DeepEqual(rec.Header(), want.Header()) {
			t.Fatalf("%s -> %d hdr=%v body=%q, want the one 404 hdr=%v",
				what, rec.Code, rec.Header(), rec.Body.String(), want.Header())
		}
	}
	paths := []string{
		"/definitely-not-here", consoleBase, consoleBase + "/",
		consoleBase + "/login", consoleBase + "/api/state",
		consoleBase + "/api/save", "/healthz", "/ws",
		e.wsPath(0), e.wsPath(1), e.wsPath(2),
		"/login", "/nope/login",
	}
	for _, path := range paths {
		same(serve("GET", path, ""), "GET "+path)
	}
	for _, method := range []string{"POST", "PUT", "DELETE", "OPTIONS", "PATCH"} {
		for _, path := range []string{"/definitely-not-here", consoleBase, "/", "/api/status"} {
			same(serve(method, path, ""), method+" "+path)
		}
	}
	// HEAD: identical headers (Content-Length included), no body.
	head := serve("HEAD", consoleBase, "")
	if head.Code != 404 || head.Body.Len() != 0 ||
		!reflect.DeepEqual(head.Header(), want.Header()) {
		t.Fatalf("HEAD console base -> %d hdr=%v bodylen=%d",
			head.Code, head.Header(), head.Body.Len())
	}
	// The form from any other path posts to that path's /login
	// and lands on the same 404 even with the right password:
	// no session is minted off the console base.
	form := url.Values{"password": {adminDefaultPassword}}.Encode()
	for _, path := range []string{"/definitely-not-here/login", "/login", "/nope/login"} {
		rec := serve("POST", path, form)
		same(rec, "POST "+path+" (right password, wrong door)")
		if len(rec.Result().Cookies()) != 0 {
			t.Fatalf("POST %s minted a session off-base", path)
		}
	}
	// Wrong password at the base: same 404. Right password at
	// the base: the one true login.
	same(serve("POST", consoleBase+"/login",
		url.Values{"password": {"wrong-password"}}.Encode()),
		"POST console login (wrong password)")
	rec := serve("POST", consoleBase+"/login", form)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != consoleBase {
		t.Fatalf("console login -> %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
}

// Round 4: the homepage sets the lobby cookie once. A request
// already carrying a valid cookie gets no fresh Set-Cookie,
// and HEAD answers with the GET headers (explicit
// Content-Length) and no body instead of a length-less reply.
func TestHomeCookieOnceAndHeadLength(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := testEngine()
	h := e.handler()
	serve := func(method string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/", nil)
		req.RemoteAddr = "198.51.100.1:1000"
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	first := serve("GET", nil)
	cookie := gameCookieOf(first)
	if cookie == nil || !validGameCookie(cookie.Value) {
		t.Fatal("first homepage fetch must set the lobby cookie")
	}
	if got := first.Header().Get("Content-Length"); got != strconv.Itoa(first.Body.Len()) {
		t.Fatalf("GET / Content-Length %q, want %d", got, first.Body.Len())
	}
	again := serve("GET", cookie)
	if again.Code != 200 {
		t.Fatalf("GET / with cookie -> %d", again.Code)
	}
	if sc := again.Header().Values("Set-Cookie"); len(sc) != 0 {
		t.Fatalf("valid cookie must not be reissued, got %v", sc)
	}
	head := serve("HEAD", cookie)
	if head.Code != 200 || head.Body.Len() != 0 {
		t.Fatalf("HEAD / -> %d bodylen=%d", head.Code, head.Body.Len())
	}
	if sc := head.Header().Values("Set-Cookie"); len(sc) != 0 {
		t.Fatalf("HEAD / with cookie must not reissue, got %v", sc)
	}
	cl, err := strconv.Atoi(head.Header().Get("Content-Length"))
	if err != nil || cl <= 0 {
		t.Fatalf("HEAD / Content-Length %q, want a positive length",
			head.Header().Get("Content-Length"))
	}
	// Same page, same length as the GET beside it (uptime digit
	// rollover between the two calls is the only wiggle room).
	if diff := cl - again.Body.Len(); diff < -1 || diff > 1 {
		t.Fatalf("HEAD / length %d vs GET body %d", cl, again.Body.Len())
	}
	// The other public pages answer HEAD the same way.
	for _, path := range []string{"/leaderboard", "/spectate", "/image-preview",
		"/about", "/favicon.ico", "/robots.txt", "/assets/arena.css",
		"/assets/arena.js", "/api/status"} {
		req := httptest.NewRequest("HEAD", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 || rec.Body.Len() != 0 {
			t.Fatalf("HEAD %s -> %d bodylen=%d", path, rec.Code, rec.Body.Len())
		}
		if n, err := strconv.Atoi(rec.Header().Get("Content-Length")); err != nil || n <= 0 {
			t.Fatalf("HEAD %s Content-Length %q", path, rec.Header().Get("Content-Length"))
		}
	}
}
