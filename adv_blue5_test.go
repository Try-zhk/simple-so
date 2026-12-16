// Blue team round 5 tests, Driftline form (R16/R17 body handling,
// S-new2 scrub, W-new15/W-new16 timeout wiring).
//
// These sit next to adv_blue4_test.go and cover only what round 5 changed,
// so a failure here names the round-5 fix that broke. Live answers are
// driven through the real parser (readRequestHead + respond) with the same
// branches serveFrontend applies, so the retired servers are compared
// against what the live port actually sends.
package main

import (
	"bufio"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// blue5ReadAllResponses dials a retired server, writes raw, and returns
// every complete response that arrives before the connection closes or
// the window runs out. One-response readers cannot see R17: the phantom
// 400 arrives after the real response, on the same connection.
func blue5ReadAllResponses(t *testing.T, port int, raw string) []blue3Resp {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial retired: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, err := conn.Write([]byte(raw)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	var out []blue3Resp
	br := bufio.NewReader(conn)
	for {
		// Peek: a clean close ends the list; a live keep-alive socket
		// with nothing more to say ends it on the deadline instead.
		if _, err := br.Peek(1); err != nil {
			break
		}
		out = append(out, blue3ReadResp(t, br, false))
	}
	return out
}

func blue5CompareAll(t *testing.T, what string, live []blue3Resp, ret []blue3Resp) {
	t.Helper()
	if len(ret) != len(live) {
		t.Errorf("%s: retired sent %d response(s), live sent %d", what, len(ret), len(live))
		for i, r := range ret {
			t.Errorf("%s: retired response %d: %d %q (%d body bytes)", what, i+1, r.status, r.reason, len(r.body))
		}
		return
	}
	for i := range live {
		blue3CompareResp(t, fmt.Sprintf("%s (response %d)", what, i+1), live[i], ret[i])
	}
}

// TestBlue5RetiredExpectContinue: a request with Expect: 100-continue
// and a body gets the interim 100 and then the final response, on live
// and both retired templates (the readers skip the interim head). A
// bodyless GET gets just the final response.
func TestBlue5RetiredExpectContinue(t *testing.T) {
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
	bigBody := strings.Repeat("x", 2000)
	cases := []struct{ name, raw string }{
		{"POST Expect CL0", "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"},
		{"GET Expect", "GET / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"},
		{"POST Expect big body", "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2000\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n" + bigBody},
		{"POST score Expect", "POST /api/score HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 24\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n{\"name\":\"ace\",\"score\":5}"},
	}
	for _, c := range cases {
		live := blue4LiveRaw(t, s, c.raw)
		blue3CompareResp(t, c.name+" (python)", live, blue3RetiredRaw(t, pyPort, c.raw))
		if nodePort != 0 {
			blue3CompareResp(t, c.name+" (node)", live, blue3RetiredRaw(t, nodePort, c.raw))
		}
	}
}

// TestBlue5RetiredChunkedBody: a chunked request body is decoded and
// consumed before routing, so exactly one response arrives -- on closing
// and keep-alive connections alike, with no phantom second response.
func TestBlue5RetiredChunkedBody(t *testing.T) {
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
		{"chunked POST / close", "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"},
		{"chunked POST /leaderboard close", "POST /leaderboard HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"},
		{"chunked GET / close", "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"},
		{"chunked POST / keep-alive", "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
		{"chunked score keep-alive", "POST /api/score HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n18\r\n{\"name\":\"ace\",\"score\":5}\r\n0\r\n\r\n"},
	}
	for _, c := range cases {
		live := []blue3Resp{blue4LiveRaw(t, s, c.raw)}
		blue5CompareAll(t, c.name+" (python)", live, blue5ReadAllResponses(t, pyPort, c.raw))
		if nodePort != 0 {
			blue5CompareAll(t, c.name+" (node)", live, blue5ReadAllResponses(t, nodePort, c.raw))
		}
	}
}

// TestBlue5ScrubCoversEverySecretName: S-new2 -- every name in
// sensitivePrefixes (not just the three tokens red round 5 probed) is
// gone from /proc/self/environ after stealthBoot, while the service
// still resolves the values from its snapshot. The C loader's table
// (tools/guard.c) carries the same nine names; it takes effect when the
// loader is rebuilt, and is checked by the standalone harness in
// adv-blue5/sim/, not by this Go test.
func TestBlue5ScrubCoversEverySecretName(t *testing.T) {
	// The nine names red round 5 found missing must be on the list; a
	// test that only iterated the list could not catch a removal.
	want := []string{"UUID", "UID", "TUUID", "PASSWORD", "PROXY_PASSWORD",
		"NOTIFY_CHAT", "TG_CHAT_ID", "UDP_MASK_KEY", "HY2_OBFS_PWD"}
	have := map[string]bool{}
	for _, n := range sensitivePrefixes {
		have[n] = true
	}
	for _, n := range want {
		if !have[n] {
			t.Errorf("sensitivePrefixes is missing %q", n)
		}
	}
	extra := make([]string, 0, len(sensitivePrefixes))
	for _, n := range sensitivePrefixes {
		extra = append(extra, n+"=BLUE5-MARK-"+n)
	}
	out, _ := hardenRunChild(t, "scrub-names", nil, extra, false, "")
	t.Logf("child output:\n%s", out)
	seen := map[string]bool{}
	seenLibc := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		// The libc lines are the real probe: the /proc lines read false
		// for a non-root child even without any scrub (the block is
		// unreadable once dumpable=0 -- see TestHardenChild), so on
		// their own they cannot tell "scrubbed" from "unreadable".
		if strings.HasPrefix(line, "CHILD scrub-names-libc ") {
			rest := strings.TrimPrefix(line, "CHILD scrub-names-libc ")
			kv := strings.SplitN(rest, " present=", 2)
			if len(kv) != 2 {
				continue
			}
			seenLibc[kv[0]] = true
			if kv[1] != "false" {
				t.Errorf("secret %q still present in the libc environ block after stealthBoot", kv[0])
			}
			continue
		}
		if !strings.HasPrefix(line, "CHILD scrub-names ") {
			continue
		}
		rest := strings.TrimPrefix(line, "CHILD scrub-names ")
		if strings.HasPrefix(rest, "getEnv ") {
			if !strings.Contains(rest, "UUID=true") ||
				!strings.Contains(rest, "NOTIFY_CHAT=true") ||
				!strings.Contains(rest, "UDP_MASK_KEY=true") {
				t.Errorf("service must still resolve scrubbed values from its snapshot: %s", rest)
			}
			continue
		}
		kv := strings.SplitN(rest, " present=", 2)
		if len(kv) != 2 {
			continue
		}
		seen[kv[0]] = true
		if !strings.HasPrefix(kv[1], "false ") || !strings.Contains(kv[1], "name_present=false") {
			t.Errorf("secret %q still present in /proc/self/environ after stealthBoot", kv[0])
		}
	}
	for _, n := range sensitivePrefixes {
		if !seen[n] {
			t.Errorf("no scrub-names line for %q in child output:\n%s", n, out)
		}
		if !seenLibc[n] {
			t.Errorf("no scrub-names-libc line for %q in child output:\n%s", n, out)
		}
	}
}

// TestBlue5RetiredTimeoutWiring: the timeout/body wiring is present in
// the rendered templates. Actual deadlines are verified in the sim
// battery, where a real connection can be held open; these assertions
// only guard against the wiring being deleted.
func TestBlue5RetiredTimeoutWiring(t *testing.T) {
	s := &runtimeState{}
	py := s.buildRetiredServer("/tmp/x.py")
	for _, want := range []string{
		"def read_body",              // body consumption before routing
		"HTTP/1.1 100 Continue",      // Expect handling
		"conn.sock.settimeout(5.0)",  // head window
		"conn.sock.settimeout(15.0)", // idle keep-alive window
		"MAX_HEAD_TOTAL = 32768",     // head size limit
		"MAX_HEAD_LINE = 8192",       // line size limit
	} {
		if !strings.Contains(py, want) {
			t.Errorf("retired python server is missing %q", want)
		}
	}
	js := s.buildRetiredServer("/tmp/x.js")
	for _, want := range []string{
		"handleConnection",       // one loop owns every head
		"parseHead",              // head classifier
		"HTTP/1.1 100 Continue",  // Expect handling
		"socket.setTimeout(5000", // head deadline
		"MAX_HEAD = 32768",       // head size limit
		"MAX_LINE = 8192",        // line size limit
	} {
		if !strings.Contains(js, want) {
			t.Errorf("retired node server is missing %q", want)
		}
	}
}
