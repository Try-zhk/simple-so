package main

// Byte-parity battery (waves 25-26): the live Go cover, the retired
// Python server and the retired Node server are three renderings of
// one game, so the same raw request must get the same raw response
// from each -- status line, header set and order, and body bytes.
// Only genuinely dynamic values are normalised before comparing:
// the Date header, a freshly issued session cookie value, uptime_s
// and score timestamps. Everything else, JSON spacing and HTML
// escaping included, must match exactly.

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var parityNormalisers = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(?m)^Date: .*$`), "Date: <date>"},
	{regexp.MustCompile(`driftline_session=[0-9a-f]+`),
		"driftline_session=<cookie>"},
	{regexp.MustCompile(`"uptime_s":\d+`), `"uptime_s":<n>`},
	// uptime 位数跨界时 Content-Length 随之差 1，正文已逐字比，长度归一。
	{regexp.MustCompile(`(?m)^Content-Length: \d+`), "Content-Length: <n>"},
	{regexp.MustCompile(`"at":\d+`), `"at":<n>`},
}

func parityNormalise(raw []byte) string {
	out := string(raw)
	for _, n := range parityNormalisers {
		out = n.re.ReplaceAllString(out, n.with)
	}
	return out
}

// parityRaw sends one literal request and reads one literal response
// (skipping a 100 Continue interim), head and body exactly as sent.
func parityRaw(t *testing.T, port int, request string) []byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp",
		fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial %d: %v", port, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("write request: %v", err)
	}
	br := bufio.NewReader(conn)
	for {
		var head bytes.Buffer
		contentLength := 0
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read response head: %v (got %q)", err, head.String())
			}
			head.WriteString(line)
			trimmed := strings.TrimRight(line, "\r\n")
			if strings.HasPrefix(strings.ToLower(trimmed),
				"content-length:") {
				contentLength, _ = strconv.Atoi(strings.TrimSpace(
					trimmed[len("content-length:"):]))
			}
			if trimmed == "" {
				break
			}
		}
		if strings.HasPrefix(head.String(), "HTTP/1.1 100") {
			continue
		}
		bodyLen := contentLength
		if strings.HasPrefix(request, "HEAD ") {
			bodyLen = 0
		}
		body := make([]byte, bodyLen)
		if _, err := io.ReadFull(br, body); err != nil {
			t.Fatalf("read response body: %v", err)
		}
		return append(head.Bytes(), body...)
	}
}

func parityRequest(method, target, extra, body string) string {
	var b strings.Builder
	b.WriteString(method + " " + target + " HTTP/1.1\r\n")
	b.WriteString("Host: example.test\r\n")
	b.WriteString(extra)
	if body != "" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	b.WriteString("\r\n")
	b.WriteString(body)
	return b.String()
}

func parityScore(payload string) string {
	return parityRequest("POST", "/api/score",
		"Content-Type: application/json\r\n", payload)
}

// parityCases is the shared script, run in order against each form
// from a fresh state, so stateful answers (leaderboard, rate limit,
// lobby count) evolve identically on each side.
func parityCases() []struct{ name, request string } {
	cookie := "Cookie: driftline_session=" +
		"0123456789abcdef0123456789abcdef\r\n"
	longAPI := "/api/" + strings.Repeat("a", 4100)
	longPage := "/" + strings.Repeat("a", 4100)
	longLine := "/" + strings.Repeat("a", 9000)
	bigScore := `{"name":"` + strings.Repeat("a", 5000) + `","score":1}`
	get := func(target string) string {
		return parityRequest("GET", target, "", "")
	}
	return []struct{ name, request string }{
		{"home fresh cookie", get("/")},
		{"home presented cookie", parityRequest("GET", "/", cookie, "")},
		{"home head", parityRequest("HEAD", "/", "", "")},
		{"leaderboard empty", get("/leaderboard")},
		{"about", get("/about")},
		{"status", get("/api/status")},
		{"rooms", get("/api/rooms")},
		{"api leaderboard empty", get("/api/leaderboard")},
		{"assets", get("/api/assets")},
		{"health", get("/health")},
		{"healthz", get("/healthz")},
		{"ping", get("/ping")},
		{"health encoded spelling", get("/%68ealth")},
		{"health double slash", get("//health")},
		{"health absolute form",
			"GET http://example.test/health HTTP/1.1\r\n" +
				"Host: example.test\r\n\r\n"},
		{"about encoded spelling", get("/%61bout")},
		{"about trailing slash", get("/about/")},
		{"favicon", get("/favicon.ico")},
		{"favicon head", parityRequest("HEAD", "/favicon.ico", "", "")},
		{"robots", get("/robots.txt")},
		{"unknown page", get("/nope")},
		{"unknown api", get("/api/nope")},
		{"unknown api query", get("/api/nope?x=1")},
		{"plain ws", get("/api/presence")}, {"plain relay ws", get("/ws")},
		{"unknown head", parityRequest("HEAD", "/nope", "", "")},
		{"options page", parityRequest("OPTIONS", "/", "", "")},
		{"options asterisk", parityRequest("OPTIONS", "*", "", "")},
		{"put page", parityRequest("PUT", "/", "", "")},
		{"post about", parityRequest("POST", "/about", "", "")},
		{"get score route", get("/api/score")},
		{"garbage bytes", "\x00\x01garbage\r\n\r\n"},
		{"bad request line", "HELLO\r\n\r\n"},
		{"bad header line",
			"GET / HTTP/1.1\r\nHost: example.test\r\nBadHeader\r\n\r\n"},
		{"missing host", "GET / HTTP/1.1\r\n\r\n"},
		{"long api path", get(longAPI)},
		{"long page path", get(longPage)},
		{"long request line", get(longLine)},
		{"score not json", parityScore("not json")},
		{"score name not string", parityScore(`{"name":1,"score":5}`)},
		{"score numeric string", parityScore(`{"name":"x","score":"5"}`)},
		{"score string garbage", parityScore(`{"name":"x","score":"x"}`)},
		{"score trailing", parityScore(`{"name":"x","score":5} trailing`)},
		{"score array", parityScore(`[1,2]`)},
		{"score empty body", parityRequest("POST", "/api/score",
			"Content-Type: application/json\r\nContent-Length: 0\r\n", "")},
		{"score escaping name",
			parityScore(`{"name":"<b>\"'&","score":500}`)},
		{"score unicode name",
			parityScore("{\"name\":\"\u98de\u884c\u5458\",\"score\":400}")},
		{"score missing fields", parityScore(`{}`)},
		{"score float", parityScore(`{"name":"floaty","score":12.9}`)},
		{"score over max", parityScore(`{"name":"top","score":1000001}`)},
		{"score rate limited", parityScore(`{"name":"late","score":1}`)},
		{"score too large", parityScore(bigScore)},
		{"leaderboard populated", get("/leaderboard")},
		{"api leaderboard populated", get("/api/leaderboard")},
		{"status after scores", get("/api/status")},
		{"health after scores", get("/health")},
		{"assets head", parityRequest("HEAD", "/api/assets", "", "")},
		{"close connection",
			"GET /about HTTP/1.1\r\nHost: example.test\r\n" +
				"Connection: close\r\n\r\n"},
	}
}

// parityLive starts the live cover on a real socket: serveFrontend
// itself, so garbage-request answers come from the real path too.
func parityLive(t *testing.T, assetDir string) int {
	t.Helper()
	t.Setenv("ASSET_CACHE_DIR", assetDir)
	dir := tempDirRetry(t)
	s := &runtimeState{
		argoInboundLive: true,
		subPath:         "zhkarc",
		runtimeDir:      filepath.Join(dir, "state"),
		baseDir:         dir,
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("live listen: %v", err)
	}
	s.port = ln.Addr().(*net.TCPAddr).Port
	s.argoPort = parityFakeInbound(t)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveFrontend(conn, nil, conn.RemoteAddr().String())
		}
	}()
	return s.port
}

// parityFakeInbound stands in for the loopback presence inbound the
// live form relays /ws upgrades to: it answers a malformed handshake
// with the bare library shape (no Server, no Date, a plain-text
// handshake-error body), so the parity battery proves the live form
// re-answers it in the game's shape, byte-identical to the retired
// forms' own validation. A well-formed handshake is never sent by
// the battery; it would be a 101 splice, not a cover response.
func parityFakeInbound(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake inbound listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(conn)
				headers := map[string]string{}
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimRight(line, "\r\n")
					if line == "" {
						break
					}
					if name, value, ok := strings.Cut(line, ":"); ok {
						headers[strings.ToLower(strings.TrimSpace(name))] =
							strings.TrimSpace(value)
					}
				}
				bare := func(status int, reason, extra, body string) {
					_, _ = fmt.Fprintf(conn,
						"HTTP/1.1 %d %s\nContent-Type: text/plain; "+
							"charset=utf-8\n%sContent-Length: %d\n\n%s",
						status, reason, extra, len(body), body)
				}
				connTokens := strings.Split(
					strings.ToLower(headers["connection"]), ",")
				hasUpgrade := false
				for _, token := range connTokens {
					if strings.TrimSpace(token) == "upgrade" {
						hasUpgrade = true
					}
				}
				key := headers["sec-websocket-key"]
				decoded, derr := base64.StdEncoding.DecodeString(key)
				version, hasVersion := headers["sec-websocket-version"]
				switch {
				case !hasUpgrade:
					bare(400, "Bad Request", "",
						`handshake error: bad "Connection" header`)
				case derr != nil || len(decoded) != 16:
					bare(400, "Bad Request", "",
						`handshake error: bad "Sec-WebSocket-Key" header`)
				case !hasVersion || version == "":
					bare(400, "Bad Request", "",
						`handshake error: bad "Sec-WebSocket-Version" header`)
				case version != "13":
					bare(426, "Upgrade Required",
						"Sec-WebSocket-Version: 13\n",
						`handshake error: bad "Sec-WebSocket-Version" header`)
				default:
					bare(400, "Bad Request", "",
						`handshake error: bad "Upgrade" header`)
				}
				// The library holds the socket; the live form closes
				// its side after re-answering, which ends this read.
				_, _ = io.Copy(io.Discard, br)
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func parityRetired(t *testing.T, assetDir, script string) int {
	t.Helper()
	dir := tempDirRetry(t)
	var cmd *exec.Cmd
	port := freePort(t)
	if script == "app.py" {
		writeRetiredServer(t, dir)
		cmd = exec.Command("python3", "app.py", "--port", fmt.Sprint(port))
	} else {
		writeRetiredNodeServer(t, dir)
		cmd = exec.Command("node", "index.js", "--port", fmt.Sprint(port))
	}
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"ASSET_CACHE_DIR="+assetDir,
		"DRIFTLINE_ASSET_DIR="+assetDir,
		"SYNC_HOST=",
	)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", script, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	waitServing(t, port, 10*time.Second)
	return port
}

func parityForms(t *testing.T) []struct {
	name string
	port int
} {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	// One shared asset pack, so the manifest (sizes, hash prefixes)
	// is the same document on every form.
	assetDir := tempDirRetry(t)
	for name, size := range map[string]int{
		"driftline-assets-1.pack": 12345,
		"driftline-assets-2.pack": 678,
	} {
		body := bytes.Repeat([]byte("driftline-assets-"), size/17+1)[:size]
		if err := os.WriteFile(filepath.Join(assetDir, name), body,
			0o644); err != nil {
			t.Fatal(err)
		}
	}
	return []struct {
		name string
		port int
	}{
		{"live", parityLive(t, assetDir)},
		{"python", parityRetired(t, assetDir, "app.py")},
		{"node", parityRetired(t, assetDir, "index.js")},
	}
}

func parityRun(t *testing.T, cases []struct{ name, request string }) {
	t.Helper()
	forms := parityForms(t)
	answers := make([][]string, len(forms))
	for i, form := range forms {
		for _, c := range cases {
			raw := parityRaw(t, form.port, c.request)
			answers[i] = append(answers[i], parityNormalise(raw))
		}
	}
	for ci, c := range cases {
		for fi := 1; fi < len(forms); fi++ {
			if answers[fi][ci] != answers[0][ci] {
				t.Errorf("%s: %s differs from live\nlive:   %q\n%s: %q",
					c.name, forms[fi].name,
					answers[0][ci], forms[fi].name, answers[fi][ci])
			}
		}
	}
}

func TestCoverByteParityLiveVsRetired(t *testing.T) {
	parityRun(t, parityCases())
}

// Edge spellings and framings, from a fresh state so the score
// submissions here have their own rate budget.
func TestCoverByteParityEdgeCases(t *testing.T) {
	cookie := "Cookie: driftline_session=" +
		"0123456789abcdef0123456789abcdef\r\n"
	chunked := "{\"name\":\"chunky\",\"score\":42}"
	cases := []struct{ name, request string }{
		{"http10 about", "GET /about HTTP/1.0\r\n\r\n"},
		{"http10 keepalive",
			"GET /about HTTP/1.0\r\nHost: example.test\r\n" +
				"Connection: keep-alive\r\n\r\n"},
		{"about query", parityRequest("GET", "/about?x=1", "", "")},
		{"head score route", parityRequest("HEAD", "/api/score", "", "")},
		{"head unknown api", parityRequest("HEAD", "/api/nope", "", "")},
		{"post about body", parityRequest("POST", "/about", "", "hello")},
		{"options body", parityRequest("OPTIONS", "/", "", "hello")},
		{"range ignored", parityRequest("GET", "/about",
			"Range: bytes=0-9\r\n", "")},
		{"conditional ignored", parityRequest("GET", "/about",
			"If-None-Match: \"deadbeef\"\r\n", "")},
		{"absolute about",
			"GET http://example.test/about HTTP/1.1\r\n" +
				"Host: example.test\r\n\r\n"},
		{"absolute unknown api",
			"GET http://example.test/api/nope HTTP/1.1\r\n" +
				"Host: example.test\r\n\r\n"},
		{"status with cookie",
			parityRequest("GET", "/api/status", cookie, "")},
		{"score chunked",
			"POST /api/score HTTP/1.1\r\nHost: example.test\r\n" +
				"Content-Type: application/json\r\n" +
				"Transfer-Encoding: chunked\r\n\r\n" +
				fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n",
					len(chunked), chunked)},
		{"score expect continue",
			parityRequest("POST", "/api/score",
				"Content-Type: application/json\r\n"+
					"Expect: 100-continue\r\n",
				`{"name":"expecty","score":41}`)},
		{"score name controls",
			parityScore("{\"name\":\"  a\\nb  \",\"score\":40}")},
		{"score name long",
			parityScore(`{"name":"` +
				"aaaaaaaaaaaaaaaaaaaaaaa bbbb" + `","score":39}`)},
		{"score negative", parityScore(`{"name":"neg","score":-5}`)},
		{"score bool", parityScore(`{"name":"x","score":true}`)},
		{"score name bool", parityScore(`{"name":true,"score":1}`)},
		{"leaderboard edge populated",
			parityRequest("GET", "/leaderboard", "", "")},
		{"ws bad key", parityRequest("GET", "/api/presence",
			"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
				"Sec-WebSocket-Key: !!!notbase64!!!\r\n"+
				"Sec-WebSocket-Version: 13\r\n", "")},
		{"ws short key", parityRequest("GET", "/api/presence",
			"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
				"Sec-WebSocket-Key: aGk=\r\n"+
				"Sec-WebSocket-Version: 13\r\n", "")},
		{"ws missing key", parityRequest("GET", "/api/presence",
			"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
				"Sec-WebSocket-Version: 13\r\n", "")},
		{"ws bad version", parityRequest("GET", "/api/presence",
			"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
				"Sec-WebSocket-Version: 12\r\n", "")},
		{"ws missing version", parityRequest("GET", "/api/presence",
			"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n", "")},
		{"ws head upgrade", parityRequest("HEAD", "/api/presence",
			"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
				"Sec-WebSocket-Key: !!!notbase64!!!\r\n"+
				"Sec-WebSocket-Version: 13\r\n", "")},
		{"ws missing connection token", parityRequest("GET", "/api/presence",
			"Upgrade: websocket\r\n"+
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
				"Sec-WebSocket-Version: 13\r\n", "")},
	}
	parityRun(t, cases)
}
