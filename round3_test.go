package main

import (
	"bytes"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Round 3: /healthz must not be a differential oracle. On the
// main port it is the plain 404 for every method, caller and
// tunnel-header combination, byte-identical to an unknown path.
// Only a direct loopback GET/HEAD on the origin port (watchdog)
// gets the health reply; every other origin arrival (tunnel
// headers, non-loopback, other methods) joins the same 404.
func TestHealthzNoDifferential(t *testing.T) {
	e := testEngine()
	front, origin := e.handler(), e.originHandler()

	serve := func(h http.Handler, method, path, remote string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = remote
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	same404 := func(rec, want *httptest.ResponseRecorder, what string) {
		t.Helper()
		if rec.Code != 404 || rec.Body.String() != want.Body.String() ||
			rec.Header().Get("Content-Type") != want.Header().Get("Content-Type") ||
			rec.Header().Get("X-Content-Type-Options") != want.Header().Get("X-Content-Type-Options") {
			t.Fatalf("%s -> %d %q, want byte-identical 404 %q",
				what, rec.Code, rec.Body.String(), want.Body.String())
		}
	}

	cfSets := []map[string]string{
		nil,
		{"Cf-Ray": "abc123"},
		{"Cf-Connecting-Ip": "203.0.113.9"},
		{"Cf-Ray": "abc123", "Cf-Connecting-Ip": "203.0.113.9", "Cf-Visitor": `{"scheme":"https"}`},
	}
	methods := []string{"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"}
	remotes := []string{"127.0.0.1:12345", "[::1]:12345", "198.51.100.9:12345"}

	// Main port: always the unknown-path 404, headers or not.
	for _, m := range methods {
		want := serve(front, m, "/definitely-not-here", remotes[0], nil)
		for _, remote := range remotes {
			for _, hdr := range cfSets {
				same404(serve(front, m, "/healthz", remote, hdr), want,
					"front "+m+" /healthz from "+remote)
			}
		}
	}
	// Origin: tunnel arrivals, non-loopback callers and non-GET/HEAD
	// methods are the same 404.
	for _, m := range methods {
		want := serve(origin, m, "/definitely-not-here", remotes[0], nil)
		for _, hdr := range cfSets[1:] {
			same404(serve(origin, m, "/healthz", remotes[0], hdr), want,
				"origin "+m+" /healthz via tunnel")
		}
		same404(serve(origin, m, "/healthz", "198.51.100.9:12345", nil), want,
			"origin "+m+" /healthz non-loopback")
		if m != "GET" && m != "HEAD" {
			same404(serve(origin, m, "/healthz", remotes[0], nil), want,
				"origin "+m+" /healthz loopback")
		}
	}
	// Origin loopback GET/HEAD: the watchdog reply, nothing else.
	for _, remote := range remotes[:2] {
		rec := serve(origin, "GET", "/healthz", remote, nil)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) {
			t.Fatalf("origin GET /healthz from %s -> %d %q", remote, rec.Code, rec.Body.String())
		}
		head := serve(origin, "HEAD", "/healthz", remote, nil)
		if head.Code != 200 ||
			head.Header().Get("Content-Length") != rec.Header().Get("Content-Length") ||
			head.Header().Get("Content-Type") != rec.Header().Get("Content-Type") {
			t.Fatalf("origin HEAD /healthz from %s -> %d CL=%q, want GET parity",
				remote, head.Code, head.Header().Get("Content-Length"))
		}
	}
}

// Round 3: a 1x1 image previews in every advertised format. The
// classic 1x1 transparent GIF used to die as "unsupported image"
// because no GIF decoder was registered.
func TestPreviewOneByOne(t *testing.T) {
	e := testEngine()
	img := image.NewRGBA(image.Rect(0, 0, 1, 1))
	img.Set(0, 0, color.RGBA{200, 40, 60, 255})
	encoders := map[string]func(*bytes.Buffer) error{
		"jpeg": func(b *bytes.Buffer) error { return jpeg.Encode(b, img, nil) },
		"png":  func(b *bytes.Buffer) error { return png.Encode(b, img) },
		"gif":  func(b *bytes.Buffer) error { return gif.Encode(b, img, nil) },
	}
	for name, encode := range encoders {
		var raw bytes.Buffer
		if err := encode(&raw); err != nil {
			t.Fatalf("%s encode: %v", name, err)
		}
		var form bytes.Buffer
		mw := multipart.NewWriter(&form)
		fw, _ := mw.CreateFormFile("image", "pixel."+name)
		_, _ = fw.Write(raw.Bytes())
		_ = mw.Close()
		req := httptest.NewRequest("POST", "/preview", &form)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := httptest.NewRecorder()
		e.handler().ServeHTTP(rec, req)
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/jpeg" {
			t.Fatalf("1x1 %s preview -> %d %q", name, rec.Code, rec.Body.String())
		}
		out, err := jpeg.Decode(rec.Body)
		if err != nil || out.Bounds().Dx() != 1 || out.Bounds().Dy() != 1 {
			t.Fatalf("1x1 %s thumb wrong: %v %v", name, err, out.Bounds())
		}
	}
}
