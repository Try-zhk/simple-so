// Live tests for the retired Driftline game servers (the Python in
// retired_python.go and the Node in retired_node.go). The Go side only writes
// the file; these tests extract it and run it with the system python3 (or
// node), the way a restarted container would. Skipped when the runtime is
// not available.
package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeRetiredServer(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "app.py")
	script := (&runtimeState{}).buildRetiredServer(p)
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatalf("write retired server: %v", err)
	}
	if out, err := exec.Command("python3", "-m", "py_compile", p).CombinedOutput(); err != nil {
		t.Fatalf("retired server does not compile: %v\n%s", err, out)
	}
	return p
}

func writeRetiredNodeServer(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "index.js")
	script := (&runtimeState{}).buildRetiredServer(p)
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatalf("write retired node server: %v", err)
	}
	if out, err := exec.Command("node", "--check", p).CombinedOutput(); err != nil {
		t.Fatalf("retired node server does not parse: %v\n%s", err, out)
	}
	return p
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// holdFreePort returns a port plus a listener holding it. freePort alone
// releases the port before the caller rebinds, so on a busy CI runner
// another process can grab it in between; retry with a fresh port instead
// of failing the test on the collision.
func holdFreePort(t *testing.T) (int, net.Listener) {
	t.Helper()
	for attempt := 0; attempt < 20; attempt++ {
		port := freePort(t)
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return port, ln
		}
	}
	t.Fatalf("could not hold a free port after retries")
	return 0, nil
}

// rawGet sends a literal request line (no URL normalisation) and returns the
// status line, so %2e%2e%2f traversals arrive exactly as written.
func rawGet(t *testing.T, port int, target string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", target)
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if i := strings.Index(string(raw), "\r\n"); i >= 0 {
		return string(raw)[:i]
	}
	return string(raw)
}

func httpGet(t *testing.T, port int, target string) (int, []byte) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d%s", port, target))
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

// httpDo sends one request with extra headers and returns status, headers
// and body. Redirects are not followed.
func httpDo(t *testing.T, port int, method, target string, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", port, target), nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, body
}

// The retired server ignores Range/conditional headers like the live
// cover: full 200, Driftline token, no validators.
func TestRetiredRangeAndConditionalIgnored(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := tempDirRetry(t)
	writeRetiredServer(t, dir)
	port := freePort(t)
	startRetired(t, dir, port)
	waitServing(t, port, 10*time.Second)

	code, hdr, full := httpDo(t, port, "GET", "/", nil)
	if code != 200 {
		t.Fatalf("GET / = %d", code)
	}
	if got := hdr.Get("Server"); got != "Driftline/1.0" {
		t.Fatalf("Server = %q, want Driftline/1.0", got)
	}
	for _, banned := range []string{"ETag", "Last-Modified", "Accept-Ranges", "Alt-Svc"} {
		if got := hdr.Get(banned); got != "" {
			t.Fatalf("plain 200 carries %s: %q", banned, got)
		}
	}
	for _, h := range []map[string]string{
		{"Range": "bytes=0-9"},
		{"Range": "bytes=-10"},
		{"Range": "bytes=999999-"},
		{"Range": "bytes=0-9,20-29"},
		{"If-None-Match": `"deadbeef-1"`},
		{"If-Modified-Since": "Thu, 01 Jan 1970 00:00:00 GMT"},
	} {
		code, hdr, body := httpDo(t, port, "GET", "/", h)
		if code != 200 || !bytes.Equal(body, full) {
			t.Errorf("%v = %d body %d bytes, want full 200 (%d)", h, code, len(body), len(full))
		}
		if hdr.Get("Content-Range") != "" {
			t.Errorf("%v carried Content-Range", h)
		}
	}
	code, hdr, body := httpDo(t, port, "HEAD", "/",
		map[string]string{"Range": "bytes=0-9"})
	if code != 200 || len(body) != 0 ||
		hdr.Get("Content-Length") != fmt.Sprint(len(full)) {
		t.Fatalf("HEAD Range = %d len=%d Content-Length=%q", code, len(body), hdr.Get("Content-Length"))
	}
}

// The retired server is the same game the live port served: Driftline
// game, leaderboard, API and public health -- no journal/work/sitemap
// or gallery routes.
func TestRetiredServesDriftlineIdentity(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := tempDirRetry(t)
	writeRetiredServer(t, dir)
	port := freePort(t)
	startRetired(t, dir, port)
	waitServing(t, port, 10*time.Second)
	checkRetiredDriftline(t, port)
}

// checkRetiredDriftline is the shared route/identity battery for both
// retired forms.
func checkRetiredDriftline(t *testing.T, port int) {
	t.Helper()
	code, body := httpGet(t, port, "/")
	if code != 200 {
		t.Fatalf("GET / = %d, want 200", code)
	}
	if !strings.Contains(string(body), "Driftline") {
		t.Fatalf("landing page does not name Driftline")
	}
	for _, banned := range driftWordlist {
		if strings.Contains(string(body), banned) {
			t.Fatalf("landing page still carries %q", banned)
		}
	}
	for _, path := range []string{"/leaderboard", "/about", "/api/status",
		"/api/rooms", "/api/leaderboard", "/health", "/healthz", "/ping",
		"/favicon.ico", "/robots.txt"} {
		if code, _ := httpGet(t, port, path); code != 200 {
			t.Errorf("GET %s = %d, want 200", path, code)
		}
	}
	if code, body := httpGet(t, port, "/robots.txt"); code == 200 &&
		string(body) != "User-agent: *\nDisallow: /api/\n" {
		t.Errorf("robots.txt = %q", body)
	}
	if code, body := httpGet(t, port, "/health"); code == 200 &&
		(!strings.Contains(string(body), `"status"`) ||
			!strings.Contains(string(body), `"driftline"`)) {
		t.Errorf("health = %q", body)
	}
	// Fresh board: no seed scores.
	if code, body := httpGet(t, port, "/api/leaderboard"); code == 200 &&
		!strings.Contains(string(body), `"scores": []`) &&
		!strings.Contains(string(body), `"scores":[]`) {
		t.Errorf("fresh leaderboard = %q, want empty", body)
	}
	// Old cover routes are the app 404.
	for _, path := range []string{"/journal", "/work", "/sitemap.xml",
		"/assets/app.css", "/favicon.svg", "/apple-touch-icon.png",
		"/index.html", "/api/list", "/img/img_0001.jpg"} {
		if code, _ := httpGet(t, port, path); code != 404 {
			t.Errorf("GET %s = %d, want app 404", path, code)
		}
	}
	// Traversals stay 404.
	for _, target := range []string{"/%2e%2e%2fapp.py", "/..%2fapp.py"} {
		if got := rawGet(t, port, target); !strings.Contains(got, " 404 ") {
			t.Errorf("GET %s = %q, want 404", target, got)
		}
	}
	// OPTIONS 200, other methods 405 with the implemented Allow set.
	code, hdr, _ := httpDo(t, port, "OPTIONS", "/", nil)
	if code != 200 || hdr.Get("Allow") != "GET, HEAD, OPTIONS" {
		t.Errorf("OPTIONS / = %d Allow=%q, want 200 with Allow", code, hdr.Get("Allow"))
	}
	code, hdr, _ = httpDo(t, port, "POST", "/", nil)
	if code != 405 || hdr.Get("Allow") != "GET, HEAD, OPTIONS" {
		t.Errorf("POST / = %d Allow=%q, want 405 with Allow", code, hdr.Get("Allow"))
	}
	if got := hdr.Get("Server"); got != "Driftline/1.0" {
		t.Errorf("Server = %q, want Driftline/1.0", got)
	}
	// Score submission round-trips and persists to driftline.json.
	req, err := http.NewRequest("POST",
		fmt.Sprintf("http://127.0.0.1:%d/api/score", port),
		strings.NewReader(`{"name":"<b>ace</b>","score":123}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("POST /api/score: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("POST /api/score = %d, want 201", resp.StatusCode)
	}
	if code, body := httpGet(t, port, "/leaderboard"); code != 200 ||
		strings.Contains(string(body), "<b>ace</b>") ||
		!strings.Contains(string(body), "&lt;b&gt;ace") {
		t.Errorf("leaderboard after score = %d %q", code, body)
	}
}

// The Node retirement is a Node server, not Python in a .js file: it
// parses under node and serves the same Driftline game.
func TestRetiredNodeServerRuns(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	dir := tempDirRetry(t)
	writeRetiredNodeServer(t, dir)
	port := freePort(t)
	cmd := exec.Command("node", "index.js", "--port", fmt.Sprint(port))
	cmd.Dir = dir
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start retired node server: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	waitServing(t, port, 10*time.Second)
	checkRetiredDriftline(t, port)
	if errBuf.Len() > 0 {
		t.Logf("node stderr: %s", errBuf.String())
	}
}

// startRetired launches the server and waits until it answers or exits.
func startRetired(t *testing.T, dir string, port int) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("python3", "app.py", "--port", fmt.Sprint(port))
	cmd.Dir = dir
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start retired server: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd
}

func waitServing(t *testing.T, port int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("server on %d never started listening", port)
}

// waitHTTP200 polls for a real HTTP 200, not just a TCP accept: while the
// old process still holds the port, a TCP dial succeeds against ITS listener
// too, so a connect-only check would report "up" immediately.
func waitHTTP200(t *testing.T, port int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: time.Second}
	for time.Now().Before(deadline) {
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("server on %d never answered HTTP 200", port)
}

func TestRetiredServesImmediatelyWhenFree(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := tempDirRetry(t)
	writeRetiredServer(t, dir)
	port := freePort(t)
	startRetired(t, dir, port)
	waitServing(t, port, 10*time.Second)
	if code, _ := httpGet(t, port, "/"); code != 200 {
		t.Fatalf("GET / = %d, want 200", code)
	}
}

// The probe must give up instead of hanging forever when the port never
// frees. This takes ~30 s by design; it runs once.
func TestRetiredPortProbeTimeout(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := tempDirRetry(t)
	writeRetiredServer(t, dir)
	port, holder := holdFreePort(t)
	defer holder.Close()

	cmd := exec.Command("python3", "app.py", "--port", fmt.Sprint(port))
	cmd.Dir = dir
	var errBuf bytes.Buffer
	cmd.Stdout = &errBuf
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("server exited 0 with the port held")
		}
		if !strings.Contains(errBuf.String(), "cannot bind") &&
			!strings.Contains(errBuf.String(), "still in use") {
			t.Fatalf("output missing the bind-failure message: %q", errBuf.String())
		}
		t.Logf("exited as expected: %v (output: %q)", err, strings.TrimSpace(errBuf.String()))
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("server still running 60 s after start with the port held")
	}
}

// The probe must still wait when the old process exits a few seconds in:
// hold the port, release it after 4 s, and the server must come up.
func TestRetiredPortProbeWaitsThenServes(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := tempDirRetry(t)
	writeRetiredServer(t, dir)
	port, holder := holdFreePort(t)
	go func() {
		time.Sleep(4 * time.Second)
		_ = holder.Close()
	}()
	start := time.Now()
	startRetired(t, dir, port)
	waitHTTP200(t, port, 20*time.Second)
	if waited := time.Since(start); waited < 3*time.Second {
		t.Fatalf("server came up after %v, it cannot have waited for the holder", waited)
	}
	if code, _ := httpGet(t, port, "/"); code != 200 {
		t.Fatalf("GET / = %d, want 200", code)
	}
}
