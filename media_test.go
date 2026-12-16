package main

import (
	"context"
	"html"
	"net"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMediaSSRFTable(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1/x.mp4", "http://10.0.0.5/x", "http://192.168.1.1/x",
		"http://169.254.169.254/latest/meta-data", "http://100.64.0.1/x",
		"http://[::1]/x", "http://[fe80::1]/x", "http://[fd00::1]/x",
		"http://[::ffff:127.0.0.1]/x", "ftp://example.com/x",
		"https://user:pass@example.com/x", "https://example.com:22/x",
		"https://example.com:6379/x", "http://0.0.0.0/x", "http://224.0.0.1/x",
		"http://[2002:7f00:1::]/x", "http://[2001:0:7f00:1::]/x",
	}
	for _, raw := range blocked {
		u, _ := url.Parse(raw)
		if _, err := mediaValidateTarget(context.Background(), u, mediaPolicyLibrary); err == nil {
			t.Errorf("SSRF target allowed: %s", raw)
		}
	}
	u, _ := url.Parse("https://8.8.8.8/x.mp4")
	if _, err := mediaValidateTarget(context.Background(), u, mediaPolicyLibrary); err != nil {
		t.Errorf("public IP rejected: %v", err)
	}
	u, _ = url.Parse("https://8.8.8.8:8443/x.mp4")
	if _, err := mediaValidateTarget(context.Background(), u, mediaPolicyPublic); err == nil {
		t.Error("public img allowed non-80/443 port")
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if mediaIPBlocked(net.ParseIP(ip)) {
			t.Errorf("public %s blocked", ip)
		}
	}
}

func TestMediaDefaultOnAndSign(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	// Default ON and homepage-visible: unset serves the face.
	if !s.mediaEnabled() {
		t.Fatal("media not enabled by default")
	}
	resp := driftRespond(t, s, "GET", "/media", "192.0.2.40:1", nil, "")
	if !strings.Contains(resp, "Media library") ||
		!strings.Contains(resp, "items in the library") {
		t.Fatalf("/media default face = %.160q", resp)
	}
	// Only an explicit off spelling disables it.
	for _, off := range []string{"0", "false", "no", "off", " OFF "} {
		t.Setenv("MEDIA_ENABLE", off)
		if s.mediaEnabled() {
			t.Fatalf("MEDIA_ENABLE=%q still enabled", off)
		}
	}
	resp = driftRespond(t, s, "GET", "/media", "192.0.2.40:1", nil, "")
	if !strings.Contains(resp, "404") {
		t.Fatalf("/media while explicitly off = %.80q, want 404", resp)
	}
	t.Setenv("MEDIA_ENABLE", "1")
	if !s.mediaEnabled() {
		t.Fatal("MEDIA_ENABLE=1 not honoured")
	}
	exp := time.Now().Add(time.Hour).Unix()
	sig := s.mediaSign("stream", "abc", exp)
	if !s.mediaVerify("stream", "abc", sig, exp) {
		t.Fatal("valid sig rejected")
	}
	if s.mediaVerify("hls", "abc", sig, exp) {
		t.Fatal("cross-scope sig accepted")
	}
	if s.mediaVerify("stream", "abd", sig, exp) {
		t.Fatal("tampered id accepted")
	}
	if s.mediaVerify("stream", "abc", sig, time.Now().Add(-time.Hour).Unix()) {
		t.Fatal("expired sig accepted")
	}
	resp = driftRespond(t, s, "GET", "/media", "192.0.2.40:1", nil, "")
	if !strings.Contains(resp, "Media library") {
		t.Fatalf("/media while on missing face: %.120q", resp)
	}
	// Console entry link must round-trip through the verifier:
	// same scope/id and a real /media/enter path.
	card := s.mediaDivisionCard()
	i := strings.Index(card, "/media/enter?sig=")
	if i < 0 {
		t.Fatalf("division card entry link broken: %.160q", card)
	}
	// Browsers unescape the hidden input value on copy.
	link := html.UnescapeString(card[i:])
	if j := strings.IndexAny(link, "\"< "); j >= 0 {
		link = link[:j]
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	exp2, _ := strconv.ParseInt(u.Query().Get("exp"), 10, 64)
	if !s.mediaVerify("entry", "desk", u.Query().Get("sig"), exp2) {
		t.Fatal("division card entry sig does not verify")
	}
	// New scope: the desk list is public without login, but
	// adding items and revoking entry links stay operator-only
	// and still answer 404 without a session.
	resp = driftRespond(t, s, "GET", "/media/desk", "192.0.2.40:1", nil, "")
	if !strings.HasPrefix(resp, "HTTP/1.1 200") {
		t.Fatalf("desk without auth not public 200: %.80q", resp)
	}
	for _, path := range []string{"/media/add", "/media/entry/rotate"} {
		resp = driftRespond(t, s, "POST", path, "192.0.2.40:1", nil,
			"csrf=x&url=https%3A%2F%2Fexample.com%2Fx.mp4")
		if !strings.HasPrefix(resp, "HTTP/1.1 404") {
			t.Fatalf("POST %s without auth not 404: %.80q", path, resp)
		}
	}
}

func TestMediaHLSRewrite(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	pl := "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"key.bin\"\n" +
		"#EXT-X-STREAM-INF:BANDWIDTH=800000\nlow/index.m3u8\n" +
		"seg1.ts\nhttps://cdn.example.com/seg2.ts\n"
	out := s.mediaHLSRewrite(pl, "https://origin.example.com/v/master.m3u8", "item1", 0)
	for _, want := range []string{"/media/hls/item1/r?u=", "URI=\"/media/hls/item1/r?u="} {
		if !strings.Contains(out, want) {
			t.Fatalf("rewrite missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\nseg1.ts") || strings.Contains(out, "cdn.example.com/seg2.ts\n") {
		t.Fatalf("bare URI leaked:\n%s", out)
	}
}

func TestMediaConcurrencyCap(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	if !s.mediaAcquire() || !s.mediaAcquire() {
		t.Fatal("first two streams refused")
	}
	if s.mediaAcquire() {
		t.Fatal("third stream allowed over cap 2")
	}
	s.mediaRelease()
	if !s.mediaAcquire() {
		t.Fatal("stream after release refused")
	}
	s.mediaRelease()
	s.mediaRelease()
}

// The disguise faces are visible from the homepage, not hidden
// behind the operator door: nav links Media and Spectate, both
// resolve, the media face leaks no item/operator detail, and
// spectate reports the same online count as the status API.
func TestVisibleFacesNavAndSpectate(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	for _, want := range []string{
		`<a href="/media">Media</a>`, `<a href="/spectate">Spectate</a>`,
	} {
		if !strings.Contains(driftlineArenaPage, want) {
			t.Errorf("homepage nav missing %q", want)
		}
		if !strings.Contains(arenaShell, want) {
			t.Errorf("served shell nav missing %q", want)
		}
		for _, target := range []string{"/tmp/app.py", "/tmp/index.js"} {
			if !strings.Contains(s.buildRetiredServer(target), want) {
				t.Errorf("retired %s nav missing %q", target, want)
			}
		}
	}
	// Seed a private item: the public face shows aggregates only.
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	st.Items = append(st.Items, &mediaItem{ID: "abc123",
		URL:   "https://origin.example/secret-title.mp4",
		Title: "secret-title", Kind: "prog"})
	rt.mu.Unlock()
	face := driftRespond(t, s, "GET", "/media", "192.0.2.41:1", nil, "")
	if !strings.Contains(face, "1 items in the library (1 video)") {
		t.Fatalf("media face aggregates wrong: %.200q", face)
	}
	for _, banned := range []string{"secret-title", "origin.example",
		"MEDIA_ENABLE", "sig=", "/media/enter"} {
		if strings.Contains(face, banned) {
			t.Errorf("media face leaks %q", banned)
		}
	}
	// The desk list is public without a session/entry cookie;
	// add/rotate POSTs stay operator-only (404 without auth).
	desk := driftRespond(t, s, "GET", "/media/desk", "192.0.2.41:1", nil, "")
	if !strings.HasPrefix(desk, "HTTP/1.1 200") {
		t.Fatalf("desk without auth not public 200: %.80q", desk)
	}
	for _, path := range []string{"/media/add", "/media/entry/rotate"} {
		resp := driftRespond(t, s, "POST", path, "192.0.2.41:1", nil,
			"csrf=x&url=https%3A%2F%2Fexample.com%2Fx.mp4")
		if !strings.HasPrefix(resp, "HTTP/1.1 404") {
			t.Fatalf("POST %s without auth not 404: %.80q", path, resp)
		}
	}
	page := driftRespond(t, s, "GET", "/spectate", "192.0.2.41:1", nil, "")
	if !strings.Contains(page, "Driftline spectate") ||
		!strings.Contains(page, `<a href="/media">Media</a>`) {
		t.Fatalf("spectate page wrong: %.160q", page)
	}
	status := driftRespond(t, s, "GET", "/api/status", "192.0.2.41:1", nil, "")
	spec := driftRespond(t, s, "GET", "/api/spectate", "192.0.2.41:1", nil, "")
	field := func(doc, key string) string {
		i := strings.Index(doc, `"`+key+`":`)
		if i < 0 {
			t.Fatalf("%s missing in %.160q", key, doc)
		}
		rest := doc[i+len(key)+3:]
		j := strings.IndexAny(rest, ",}")
		return rest[:j]
	}
	if field(status, "players_online") != field(spec, "players_online") {
		t.Fatalf("spectate online %s != status online %s",
			field(spec, "players_online"), field(status, "players_online"))
	}
	if !strings.Contains(spec, `"top":{"scores":[`) {
		t.Fatalf("spectate top scores missing: %.160q", spec)
	}
	// Console toggle shows the default-on truth, not empty=off.
	for _, f := range adminFields("secret") {
		if f.key == "MEDIA_ENABLE" && s.adminFieldCurrent(f) != "1" {
			t.Fatal("MEDIA_ENABLE toggle does not show default on")
		}
	}
}
