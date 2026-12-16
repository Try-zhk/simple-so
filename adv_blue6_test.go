// Blue team round 6 tests, Driftline form (R18 body draining, R19
// CONNECT, W-new18 framing errors).
//
// These sit next to adv_blue5_test.go and cover only what round 6 changed,
// so a failure here names the round-6 fix that broke. Live answers are
// driven through the real parser (readRequestHead + respond) with the same
// branches serveFrontend applies, so the retired servers are compared
// against what the live port actually sends.
package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestBlue6RetiredConnect: R19 -- CONNECT must be answered 405, like the
// live server. Node used to route CONNECT to the 'connect' event, which
// had no listener, so the socket closed with zero bytes. The pre-fix
// Node answer is "no response at all", and this test fails on it.
//
// The keep-alive cases also pin the second half of the fix: after a
// keep-alive 405 the connection must still serve the next request (live
// answers 405 then 200), which needs the socket handed back to the HTTP
// server with its pipelined bytes unshifted -- a plain write of the 405
// leaves the parser detached and the next request unanswered.
func TestBlue6RetiredConnect(t *testing.T) {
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
	// Closing connection: exactly one response, the live one.
	closeRaw := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: close\r\n\r\n"
	live := blue4LiveRaw(t, s, closeRaw)
	blue3CompareResp(t, "CONNECT close (python)", live, blue3RetiredRaw(t, pyPort, closeRaw))
	if nodePort != 0 {
		blue3CompareResp(t, "CONNECT close (node)", live, blue3RetiredRaw(t, nodePort, closeRaw))
	}
	// Keep-alive connection: one 405, connection stays open.
	kaRaw := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
	liveKA := []blue3Resp{blue4LiveRaw(t, s, kaRaw)}
	blue5CompareAll(t, "CONNECT keep-alive (python)", liveKA, blue5ReadAllResponses(t, pyPort, kaRaw))
	if nodePort != 0 {
		blue5CompareAll(t, "CONNECT keep-alive (node)", liveKA, blue5ReadAllResponses(t, nodePort, kaRaw))
	}
	// Pipelined CONNECT then GET on one connection: live answers 405
	// then 200. The GET rides in the connect event's head buffer, so
	// this is the case that catches a fix that writes the 405 but
	// forgets to hand the socket (and its bytes) back to the parser.
	pipeRaw := kaRaw + "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
	livePipe := []blue3Resp{
		blue4LiveRaw(t, s, kaRaw),
		blue4LiveRaw(t, s, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
	}
	blue5CompareAll(t, "CONNECT then GET pipelined (python)", livePipe, blue5ReadAllResponses(t, pyPort, pipeRaw))
	if nodePort != 0 {
		blue5CompareAll(t, "CONNECT then GET pipelined (node)", livePipe, blue5ReadAllResponses(t, nodePort, pipeRaw))
	}
	// CONNECT with a path target, not an authority: same 405.
	pathRaw := "CONNECT / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
	livePath := blue4LiveRaw(t, s, pathRaw)
	blue3CompareResp(t, "CONNECT / close (python)", livePath, blue3RetiredRaw(t, pyPort, pathRaw))
	if nodePort != 0 {
		blue3CompareResp(t, "CONNECT / close (node)", livePath, blue3RetiredRaw(t, nodePort, pathRaw))
	}
}

// TestBlue6RetiredUnreadBody: a POST body is consumed before routing
// whatever the route decides, so a keep-alive connection carries exactly
// one response and stays in sync for the next request.
func TestBlue6RetiredUnreadBody(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	pyPort := freePort(t)
	blue3StartRetiredPython(t, pyPort)
	var nodePort int
	if _, err := exec.LookPath("node"); err == nil {
		nodePort = freePort(t)
		blue3StartRetiredNode(t, nodePort)
	}
	cases := []struct{ name, raw string }{
		{"POST CL body hello keep-alive", "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello"},
		{"POST CL body HELLO keep-alive", "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nHELLO"},
		{"POST CL body hello close", "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"},
		{"chunked POST / keep-alive", "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
		// Pipelined: the drained body must not eat the next request.
		{"POST body then GET pipelined", "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhelloGET /about HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
	}
	for _, c := range cases {
		live := []blue3Resp{blue4LiveRaw(t, s, c.raw)}
		if strings.Contains(c.name, "pipelined") {
			live = append(live, blue4LiveRaw(t, s,
				"GET /about HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
		}
		blue5CompareAll(t, c.name+" (python)", live, blue5ReadAllResponses(t, pyPort, c.raw))
		if nodePort != 0 {
			blue5CompareAll(t, c.name+" (node)", live, blue5ReadAllResponses(t, nodePort, c.raw))
		}
	}
}

// TestBlue6RetiredContentLengthTransferEncoding: framing errors are
// 400 on every form -- a non-chunked transfer encoding, and a
// Content-Length riding along with chunked encoding whose body is
// not actually chunk-framed (the length is dropped and the chunked
// framing wins, so "hello" is a bad chunk size, not a 5-byte body).
func TestBlue6RetiredContentLengthTransferEncoding(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	pyPort := freePort(t)
	blue3StartRetiredPython(t, pyPort)
	var nodePort int
	if _, err := exec.LookPath("node"); err == nil {
		nodePort = freePort(t)
		blue3StartRetiredNode(t, nodePort)
	}
	cases := []struct{ name, raw string }{
		{"POST TE gzip + CL close", "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"},
		{"POST TE chunked + CL close", "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello\r\n"},
		{"GET TE gzip + CL close", "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"},
		{"POST TE gzip no CL close", "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\n"},
		{"GET TE gzip no CL close", "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\n"},
	}
	for _, c := range cases {
		live := blue4LiveRaw(t, s, c.raw)
		if live.status != 400 {
			t.Fatalf("%s: live = %d, want 400", c.name, live.status)
		}
		blue3CompareResp(t, c.name+" (python)", live, blue3RetiredRaw(t, pyPort, c.raw))
		if nodePort != 0 {
			blue3CompareResp(t, c.name+" (node)", live, blue3RetiredRaw(t, nodePort, c.raw))
		}
	}
}

// TestBlue6RetiredWiring: the round-6 wiring is present in the rendered
// templates (behaviour is verified by the tests above and the sim
// battery; these assertions guard against deletion).
func TestBlue6RetiredWiring(t *testing.T) {
	s := &runtimeState{}
	py := s.buildRetiredServer("/tmp/x.py")
	for _, want := range []string{
		"def read_body", // bodies consumed before routing
		"def route_request",
		"Driftline",
	} {
		if !strings.Contains(py, want) {
			t.Errorf("retired python server is missing %q", want)
		}
	}
	js := s.buildRetiredServer("/tmp/x.js")
	for _, want := range []string{
		"handleConnection", // CONNECT goes through the loop
		"parseHead",        // framing validation lives here
		"Driftline",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("retired node server is missing %q", want)
		}
	}
}
