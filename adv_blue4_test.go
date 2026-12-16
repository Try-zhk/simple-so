// Blue team round 4 tests, Driftline form (R15 parser edges; redaction
// and baked-error cases adapted to the no-log, app-error cover).
//
// These sit next to adv_blue3_test.go and cover only what round 4 changed,
// so a failure here names the round-4 fix that broke. Live answers are
// driven through the real parser (readRequestHead + respond) with the same
// branches serveFrontend applies for a bad or oversized head, so the
// retired servers are compared against what the live port actually sends.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// blue4LiveRaw drives the live core for one raw request, including the
// serveFrontend branches for a rejected or oversized head and its body
// consumption (readCoverBody) before routing.
func blue4LiveRaw(t *testing.T, s *runtimeState, raw string) blue3Resp {
	t.Helper()
	br := bufio.NewReader(strings.NewReader(raw))
	_, req, err := readRequestHead(br)
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	switch {
	case err == errHeadTooLarge:
		s.writeHeaderTooLarge(bw, nil)
	case err == errURITooLarge:
		s.writeError(bw, nil, 414, false)
	case err != nil:
		s.writeError(bw, nil, 400, false)
	default:
		body, berr := readCoverBody(br, bw, req)
		if berr != nil {
			s.writeError(bw, req, 400, false)
			break
		}
		s.respond(bw, req, body, req.keepAlive && !body.closeAfter)
	}
	_ = bw.Flush()
	return blue3ReadResp(t, bufio.NewReader(&buf), false)
}

func TestBlue4RetiredR15(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	s := &runtimeState{}
	pyPort := freePort(t)
	blue3StartRetiredPython(t, pyPort)
	var nodePort int
	if _, err := exec.LookPath("node"); err == nil {
		nodePort = freePort(t)
		blue3StartRetiredNode(t, nodePort)
	}
	long := strings.Repeat("a", 5000)
	// One raw request per case, exactly as the red-round-4 battery sends
	// it: status, reason, header order/values (sans Date) and body must
	// match the live port on both retired templates.
	cases := []struct{ name, raw string }{
		// R15(a): both templates diverged.
		{"version trailing garbage", "GET / HTTP/1.1 extra\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"HTTP/1.2", "GET / HTTP/1.2\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"HTTP/1.9", "GET / HTTP/1.9\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"HTTP/1. empty minor", "GET / HTTP/1.\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"absolute-form", "GET http://127.0.0.1:18080/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"absolute-form with query", "GET http://127.0.0.1:18080/about?y=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"encoded leaderboard %6c", "GET /%6ceaderboard HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"encoded leaderboard upper %6C", "GET /%6Ceaderboard HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"backslash path", "GET /about\\x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"long path 5000", "GET /" + long + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"POST long path 5000", "POST /" + long + " HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
		// R15(b): Node only (llhttp accepts what live rejects, or the
		// reverse); the Python side must stay green on the same inputs.
		{"HTTP/2.0", "GET / HTTP/2.0\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"double space reqline", "GET  / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"two-part reqline", "GET /\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"empty-target", "GET  HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"double slash //about", "GET //about HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"dot /./about", "GET /./about HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"dotdot /leaderboard/../about", "GET /leaderboard/../about HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"LF-only endings", "GET / HTTP/1.1\nHost: x\nConnection: close\n\n"},
		{"no Host http11", "GET / HTTP/1.1\r\nConnection: close\r\n\r\n"},
		{"Host space before colon", "GET / HTTP/1.1\r\nHost : x\r\nConnection: close\r\n\r\n"},
		// R15(c): Python only (Host with a space before the colon).
		{"robots Host-space", "GET /robots.txt HTTP/1.1\r\nHost : x\r\nConnection: close\r\n\r\n"},
		{"robots no-Host", "GET /robots.txt HTTP/1.1\r\nConnection: close\r\n\r\n"},
		{"leaderboard no-Host no-Conn", "GET /leaderboard HTTP/1.1\r\n\r\n"},
		{"Connection space-before-colon", "GET / HTTP/1.1\r\nHost: x\r\nConnection : close\r\n\r\n"},
		{"dup Connection keep-alive,close", "GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n"},
		{"dup Connection close,keep-alive", "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nConnection: keep-alive\r\n\r\n"},
		{"leading-space Host line", "GET / HTTP/1.1\r\n Host: x\r\nConnection: close\r\n\r\n"},
		{"Host tab-before-colon", "GET / HTTP/1.1\r\nHost\t: x\r\nConnection: close\r\n\r\n"},
		{"trailing-version keep-alive echo", "GET / HTTP/1.1 extra\r\nHost: x\r\n\r\n"},
		{"query-encoded about", "GET /about?x=%61 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"method G@T", "G@T / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"header X Custom", "GET / HTTP/1.1\r\nHost: x\r\nX Custom: v\r\nConnection: close\r\n\r\n"},
		{"header empty-name", "GET / HTTP/1.1\r\nHost: x\r\n : v\r\nConnection: close\r\n\r\n"},
		{"header colon-first", "GET / HTTP/1.1\r\nHost: x\r\n: v\r\nConnection: close\r\n\r\n"},
		{"leading-CRLF+GET", "\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"double-blank then GET", "\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"triple-blank then GET", "\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"LF double-blank then GET", "\n\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"blank then bad head", "\r\n\r\nG@T / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"blank-line then header-only", "\r\nHost: x\r\n\r\n"},
		{"index.html no-Host no-Conn", "GET /index.html HTTP/1.1\r\n\r\n"},
		{"index.html no-Host close", "GET /index.html HTTP/1.1\r\nConnection: close\r\n\r\n"},
		{"about-slash no-Host no-Conn", "GET /about/ HTTP/1.1\r\n\r\n"},
		// R15-adjacent: size limits, no header-count cap. 101 small
		// headers parse; one 17K line and a >32K head are 400.
		{"101 headers", "GET / HTTP/1.1\r\nHost: x\r\n" + strings.Repeat("X-Pad: v\r\n", 101) + "Connection: close\r\n\r\n"},
		{"head line 17KB", "GET / HTTP/1.1\r\nHost: x\r\nX-Big: " + strings.Repeat("a", 17000) + "\r\nConnection: close\r\n\r\n"},
	}
	for _, c := range cases {
		live := blue4LiveRaw(t, s, c.raw)
		blue3CompareResp(t, c.name+" (python)", live, blue3RetiredRaw(t, pyPort, c.raw))
		if nodePort != 0 {
			blue3CompareResp(t, c.name+" (node)", live, blue3RetiredRaw(t, nodePort, c.raw))
		}
	}
}

// TestBlue4DeepEncodingCannotReachSub: however deeply the subscription
// path is percent-encoded, it never reaches the subscription -- only
// the exact raw spelling does, and with a token configured even that
// needs the token. (The old form of this test checked log redaction;
// there is no log now.)
func blue4EncodeN(s string, n int) string {
	for i := 0; i < n; i++ {
		var b strings.Builder
		for j := 0; j < len(s); j++ {
			fmt.Fprintf(&b, "%%%02x", s[j])
		}
		s = b.String()
	}
	return s
}

func TestBlue4DeepEncodingCannotReachSub(t *testing.T) {
	t.Setenv("ACCESS_TOKEN", "TOKREF999")
	s := &runtimeState{
		port: 10385, subPath: "af709bdf3004871c",
		uuid: "6999c632-602c-4e3c-a1ec-18118154e8dc", runtimeDir: tempDirRetry(t),
	}
	s.cachedSub = "c3Vic2NyaXB0aW9u"
	for depth := 1; depth <= 6; depth++ {
		target := blue4EncodeN("/af709bdf3004871c", depth)
		// A fully-encoded target may not even parse as origin-form, and
		// at depth 6 it is past the request-line limit (414); either way
		// it must not reach the subscription.
		resp := blue4LiveRaw(t, s, "GET "+target+" HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
		if strings.Contains(string(resp.body), "c3Vic2NyaXB0aW9u") ||
			(resp.status != 404 && resp.status != 400 && resp.status != 414) {
			t.Errorf("depth %d (target %d bytes) = %d, want app 404/400/414", depth, len(target), resp.status)
		}
	}
}

// TestBlue4RenderedErrorShapes: both retired templates carry the app
// error shapes (Driftline token, JSON API errors, HTML error page) and
// none of the old static-site error vocabulary. The placeholder renders
// as {} -- no baked site blob, no seed scores.
func TestBlue4RenderedErrorShapes(t *testing.T) {
	s := &runtimeState{}
	for _, target := range []string{"/tmp/x.py", "/tmp/x.js"} {
		rendered := s.buildRetiredServer(target)
		for _, want := range []string{"driftline", "not found",
			"method not allowed", "payload too large"} {
			if !strings.Contains(strings.ToLower(rendered), want) {
				t.Errorf("%s: missing error shape %q", target, want)
			}
		}
		for _, banned := range driftWordlist {
			if strings.Contains(rendered, banned) {
				t.Errorf("%s: still carries %q", target, banned)
			}
		}
		if strings.Contains(rendered, "__SITE_JSON__") {
			t.Errorf("%s: placeholder not substituted", target)
		}
	}
	// Live error bodies are the app shapes the templates mirror.
	live := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t)}
	if body := respBody(respondTo(t, live, "GET", "/nope", "example.com")); !strings.Contains(body, "404") || !strings.Contains(body, "Driftline") {
		t.Fatalf("live 404 body = %q", body)
	}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	live.writeError(bw, nil, 414, false)
	_ = bw.Flush()
	if !strings.Contains(buf.String(), "414") || strings.Contains(buf.String(), "nginx") {
		t.Fatalf("live 414 = %q", buf.String())
	}
}
