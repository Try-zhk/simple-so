package main

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

// respondTo runs one request through the real router and returns the raw
// response bytes.
func respondTo(t *testing.T, s *runtimeState, method, target, host string) string {
	t.Helper()
	raw := method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	req, err := parseRequestHead([]byte(raw))
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s.respond(bw, req, coverBody{}, false)
	_ = bw.Flush()
	return buf.String()
}

func statusLine(resp string) string {
	if i := strings.Index(resp, "\r\n"); i >= 0 {
		return resp[:i]
	}
	return resp
}

// The game answers OPTIONS with 200 and its implemented method set, on
// known and unknown paths alike.
func TestOptionsIsAnswered(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	for _, target := range []string{"/", "/nope", "/zhkarc", "*"} {
		resp := respondTo(t, s, "OPTIONS", target, "example.com")
		if got := statusLine(resp); !strings.Contains(got, " 200 ") {
			t.Fatalf("OPTIONS %s = %q, want 200", target, got)
		}
		if !strings.Contains(resp, "Allow: GET, HEAD, OPTIONS\r\n") {
			t.Fatalf("OPTIONS %s missing Allow:\n%s", target, resp)
		}
		if !strings.Contains(resp, "Server: Driftline/1.0\r\n") {
			t.Fatalf("OPTIONS %s missing Driftline token:\n%s", target, resp)
		}
	}
}

func TestPostIsMethodNotAllowed(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	for _, target := range []string{"/", "/about", "/api/status", "/nope"} {
		resp := respondTo(t, s, "POST", target, "example.com")
		if got := statusLine(resp); !strings.Contains(got, " 405 ") {
			t.Fatalf("POST %s = %q, want 405", target, got)
		}
		if !strings.Contains(resp, "Allow: GET, HEAD, OPTIONS\r\n") {
			t.Fatalf("POST %s missing Allow:\n%s", target, resp)
		}
	}
}

// There is no index.html in an application server: it is an unknown route
// and gets the same app 404 as any other, with no redirect.
func TestIndexHTMLIsApp404(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	unknown := respondTo(t, s, "GET", "/definitely-not-a-page", "example.com")
	for _, target := range []string{"/index.html", "/home/index.html", "/home/"} {
		resp := respondTo(t, s, "GET", target, "example.com")
		if got := statusLine(resp); !strings.Contains(got, " 404 ") {
			t.Fatalf("GET %s = %q, want 404", target, got)
		}
		if strings.Contains(resp, "Location:") {
			t.Fatalf("GET %s carried a Location header:\n%s", target, resp)
		}
		if respBody(resp) != respBody(unknown) {
			t.Fatalf("GET %s 404 body differs from unknown-path 404", target)
		}
	}
}

// The game has no static asset tree; only the favicon is a binary route.
func TestStaticAssetsAre404(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	for _, path := range []string{
		"/assets/app.css", "/assets/img/mark.svg",
		"/assets/fonts/inter-subset.woff2", "/favicon.svg",
		"/apple-touch-icon.png", "/sitemap.xml", "/journal", "/work",
	} {
		resp := respondTo(t, s, "GET", path, "example.com")
		if got := statusLine(resp); !strings.Contains(got, " 404 ") {
			t.Fatalf("GET %s = %q, want 404", path, got)
		}
	}
}

func TestFaviconICOIsServed(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	resp := respondTo(t, s, "GET", "/favicon.ico", "example.com")
	if got := statusLine(resp); !strings.Contains(got, " 200 ") {
		t.Fatalf("GET /favicon.ico = %q, want 200", got)
	}
	if !strings.Contains(resp, "Content-Type: image/x-icon") {
		t.Fatalf("favicon served with the wrong type:\n%s", resp)
	}
	if respBody(resp) != string(faviconICO) {
		t.Fatalf("favicon body is not the generated icon")
	}
}

func TestRobotsHasRules(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	resp := respondTo(t, s, "GET", "/robots.txt", "example.com")
	if got := respBody(resp); got != "User-agent: *\nDisallow: /api/\n" {
		t.Fatalf("robots.txt = %q", got)
	}
	if strings.Contains(resp, "Sitemap:") {
		t.Fatalf("robots.txt still advertises a sitemap:\n%s", resp)
	}
}

// --- TLS sniffing ---------------------------------------------------------

func TestIsTLSClientHelloAcceptsRealClients(t *testing.T) {
	// record version 0x0301 (TLS 1.0 pinned) and 0x0303 (TLS 1.2) are both
	// what live clients send; handshake type 0x01.
	cases := [][]byte{
		{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00},
		{0x16, 0x03, 0x03, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00},
	}
	for _, buf := range cases {
		if !isTLSClientHello(buf) {
			t.Fatalf("rejected a real ClientHello prefix: % x", buf)
		}
	}
}

// SSLv3 and TLS 1.1 are not sent by any current client; they are what a
// scanner sends. Routing them to the site is a signature.
func TestIsTLSClientHelloRejectsScanners(t *testing.T) {
	cases := [][]byte{
		{0x16, 0x03, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00}, // SSLv3
		{0x16, 0x03, 0x02, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00}, // TLS 1.1
		{0x16, 0x03, 0x05, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00}, // nonexistent
		{0x15, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00}, // not handshake
	}
	for _, buf := range cases {
		if isTLSClientHello(buf) {
			t.Fatalf("accepted a non-client record: % x", buf)
		}
	}
}

// --- authority validation -------------------------------------------------

// Absolute-form authorities are validated as host[:port]: IPv6 in
// brackets, no userinfo, no junk.
func TestValidAuthority(t *testing.T) {
	for _, ok := range []string{"example.com", "example.com:8080",
		"[2001:db8::1]:8080", "[2001:db8::1]", "127.0.0.1:10385"} {
		if !validAuthority(ok) {
			t.Errorf("validAuthority(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "exa mple.com", "user@example.com",
		"[not-an-ip]", "a<b", "example.com:99999", "example.com:", ":8080",
		"2001:db8::1"} {
		if validAuthority(bad) {
			t.Errorf("validAuthority(%q) = true, want rejection", bad)
		}
	}
}

// --- memory tuning --------------------------------------------------------

// 128 MB is the band where the core image and the launcher leave the least
// room. It must not get the same connection ceiling as 256 MB.
func TestConnCeilingAt128MB(t *testing.T) {
	defer func(prev bool) { lowMemMode = prev }(lowMemMode)

	// 128-160 MB is the low-memory profile: 48 connections, not 64.
	// (24 starved browsers' parallel connections; see lowmem.go.)
	lowMemMode = true
	if got := connCeilingFor(128 << 20); got != 48 {
		t.Fatalf("connCeilingFor(128 MB, lowmem) = %d, want 48", got)
	}
	// Without the profile the older bands still apply (176-192 MB -> 96).
	lowMemMode = false
	if got := connCeilingFor(128 << 20); got != 48 {
		t.Fatalf("connCeilingFor(128 MB, legacy) = %d, want 48", got)
	}
	if got := connCeilingFor(256 << 20); got != 256 {
		t.Fatalf("connCeilingFor(256 MB) = %d, want 256", got)
	}
	// LOW_MEM=1 on a big box is an explicit request for the small profile, so
	// the tier follows the flag, not the limit: 48, not 256.
	lowMemMode = true
	if got := connCeilingFor(256 << 20); got != 48 {
		t.Fatalf("connCeilingFor(256 MB, forced lowmem) = %d, want 48", got)
	}
}

func TestHeapFractionAt128MB(t *testing.T) {
	defer func(prev bool) { lowMemMode = prev }(lowMemMode)

	lowMemMode = true
	if got := heapFraction(128 << 20); got != 0.34 {
		t.Fatalf("heapFraction(128 MB, lowmem) = %v, want 0.34", got)
	}
	// 0.34 x 128 = 43.5 MB of heap, leaving ~84 MB for the 22.4 MB core image,
	// the launcher and the buffers. 0.45 (57.6 MB) was measured to be too much.
	if memFractionTight > 0.48 {
		t.Fatalf("memFractionTight = %v, too large for a 128 MB box", memFractionTight)
	}
}

// Every status the cover emits has its reason phrase, or the response
// line is malformed.
func TestReasonPhrases(t *testing.T) {
	want := map[int]string{
		200: "OK", 201: "Created", 400: "Bad Request", 404: "Not Found",
		405: "Method Not Allowed", 413: "Payload Too Large",
		414: "URI Too Long", 429: "Too Many Requests",
		500: "Internal Server Error", 503: "Service Unavailable",
	}
	for code, phrase := range want {
		if got := reasonPhrase(code); got != phrase {
			t.Errorf("reasonPhrase(%d) = %q, want %q", code, got, phrase)
		}
	}
}

// HTTP/1.1 without a Host is a 400 before routing; HTTP/1.0 hostless and
// absolute-form (authority stands in for Host) still work.
func TestHostRules(t *testing.T) {
	if _, err := parseRequestHead([]byte("GET / HTTP/1.1\r\n\r\n")); err == nil {
		t.Fatalf("Host-less HTTP/1.1 request parsed, want rejection")
	}
	if _, err := parseRequestHead([]byte("GET / HTTP/1.0\r\n\r\n")); err != nil {
		t.Fatalf("Host-less HTTP/1.0 rejected: %v", err)
	}
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	req, err := parseRequestHead([]byte("GET http://example.com/about HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatalf("absolute-form without Host rejected: %v", err)
	}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s.respond(bw, req, coverBody{}, false)
	_ = bw.Flush()
	if got := statusLine(buf.String()); !strings.Contains(got, " 200 ") {
		t.Fatalf("absolute-form /about = %q, want 200", got)
	}
	if strings.Contains(buf.String(), "Location:") {
		t.Fatalf("absolute-form answer carried a Location:\n%s", buf.String())
	}
}
