// Blue team round 2 tests, Driftline form (R9/R11/S8 adapted: no access
// log, no site anchor; S9, S2 and retired parity unchanged in intent).
//
// These sit next to adv_blue_test.go (round 1) and cover only what round 2
// changed, so a failure here names the round-2 fix that broke.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// R9 (Driftline): there is no access log to redact. The cover writes no
// per-request log file and its console lines carry only counts, so a
// subscription fetch leaves no file naming the path, the UUID or a token.
// ---------------------------------------------------------------------------

func TestBlue2NoAccessLogNamesSubPath(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{
		port: 10385, subPath: "91a55b6eb6a4a39d",
		uuid: "6999c632-602c-4e3c-a1ec-18118154e8dc", runtimeDir: dir,
	}
	s.cachedSub = "c3Vic2NyaXB0aW9u"
	for _, target := range []string{"/91a55b6eb6a4a39d", "/", "/api/status", "/nope"} {
		_ = respondTo(t, s, "GET", target, "example.com")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read state dir: %v", err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		for _, secret := range []string{"91a55b6eb6a4a39d",
			"6999c632-602c-4e3c-a1ec-18118154e8dc"} {
			if strings.Contains(string(raw), secret) {
				t.Fatalf("%s names %q", e.Name(), secret)
			}
		}
		if strings.HasSuffix(e.Name(), ".log") {
			t.Fatalf("cover wrote a log file: %s", e.Name())
		}
	}
}

// ---------------------------------------------------------------------------
// S8 (Driftline): no site anchor or post dates. The game pages are the
// same on every deployment and across restarts; uptime is the only clock
// the cover reports, and it counts from boot.
// ---------------------------------------------------------------------------

func TestBlue2CoverPagesStableAcrossDeployments(t *testing.T) {
	a := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t)}
	b := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t)}
	for _, path := range []string{"/", "/about", "/leaderboard", "/robots.txt"} {
		ra := respondTo(t, a, "GET", path, "example.com")
		rb := respondTo(t, b, "GET", path, "example.com")
		if respBody(ra) != respBody(rb) {
			t.Errorf("GET %s differs across deployments", path)
		}
		// No validators or dates to drift.
		assertDriftHeaders(t, "GET "+path, ra)
	}
	if a.status().UptimeS < 0 || a.status().UptimeS > 60 {
		t.Fatalf("fresh uptime = %ds", a.status().UptimeS)
	}
}

// ---------------------------------------------------------------------------
// S9: sid / spx / obfs password come from the private key, not the UUID
// ---------------------------------------------------------------------------

func testKeyHMAC(t *testing.T, key []byte, label string) string {
	t.Helper()
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(label))
	return hex.EncodeToString(mac.Sum(nil))
}

func TestBlue2KeyDerivedSidSpxObfs(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	raw := priv.Bytes()
	privB64 := base64.RawURLEncoding.EncodeToString(raw)
	uuid := "6999c632-602c-4e3c-a1ec-18118154e8dc"
	s := &runtimeState{uuid: uuid, privateKey: privB64}

	// Not the old UUID derivations.
	oldSid := hex.EncodeToString(func() []byte { sum := sha256.Sum256([]byte(uuid + "|sid")); return sum[:8] }())
	oldSpx := hex.EncodeToString(func() []byte { sum := sha256.Sum256([]byte(uuid + "|spx")); return sum[:6] }())
	oldObfs := hex.EncodeToString(func() []byte { sum := sha256.Sum256([]byte(uuid + "|obfs")); return sum[:] }())[:16]
	if got := s.derivedShortID(); got == oldSid {
		t.Fatalf("sid is still UUID-derived: %s", got)
	}
	if got := s.derivedSpx(); got == oldSpx {
		t.Fatalf("spx is still UUID-derived: %s", got)
	}
	if got := s.derivedObfsPassword(); got == oldObfs {
		t.Fatalf("obfs password is still UUID-derived: %s", got)
	}

	// Exactly the keyed derivations, and stable.
	if got, want := s.derivedShortID(), testKeyHMAC(t, raw, "short-id")[:16]; got != want {
		t.Fatalf("sid = %s, want %s", got, want)
	}
	if got, want := s.derivedSpx(), testKeyHMAC(t, raw, "spx")[:12]; got != want {
		t.Fatalf("spx = %s, want %s", got, want)
	}
	if got, want := s.derivedObfsPassword(), testKeyHMAC(t, raw, "obfs-password")[:16]; got != want {
		t.Fatalf("obfs = %s, want %s", got, want)
	}
	if s.derivedShortID() != s.derivedShortID() || s.derivedObfsPassword() != s.derivedObfsPassword() {
		t.Fatalf("keyed derivations are not stable")
	}

	// Two keypairs give different values for the same IP/UUID.
	priv2, _ := ecdh.X25519().GenerateKey(rand.Reader)
	s2 := &runtimeState{uuid: uuid, privateKey: base64.RawURLEncoding.EncodeToString(priv2.Bytes())}
	if s2.derivedShortID() == s.derivedShortID() || s2.derivedObfsPassword() == s.derivedObfsPassword() {
		t.Fatalf("keyed derivations do not differ across keypairs")
	}
}

func TestBlue2SealedSidSpxKept(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	blob, _ := json.Marshal(map[string]string{
		"k": privB64, "v": pubB64, "s": "0011223344556677", "x": "aabbccddeeff",
	})
	enc := "# state v1\n" + base64.StdEncoding.EncodeToString(blob) + "\n"

	dir := tempDirRetry(t)
	stateDir := filepath.Join(dir, ".local", "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	s := &runtimeState{
		baseDir: dir, runtimeDir: stateDir,
		uuid: "6999c632-602c-4e3c-a1ec-18118154e8dc",
	}
	if err := writeSealedState(s.statePath("state.dat"), []byte(enc)); err != nil {
		t.Fatalf("seed .c5: %v", err)
	}
	if err := s.ensureKeysAndCerts(); err != nil {
		t.Fatalf("ensureKeysAndCerts: %v", err)
	}
	// Sealed values win: an existing deployment keeps its sid/spx, so the
	// new derivation costs it no rotation.
	if s.shortID != "0011223344556677" {
		t.Fatalf("shortID = %q, want the sealed value", s.shortID)
	}
	if s.spx != "aabbccddeeff" {
		t.Fatalf("spx = %q, want the sealed value", s.spx)
	}
}

// ---------------------------------------------------------------------------
// S2: fresh HY2 certificates no longer claim to be bing
// ---------------------------------------------------------------------------

func TestBlue2CertCommonName(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{hy2SNI: "www.bing.com"}
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	if err := s.generateCert(certFile, keyFile); err != nil {
		t.Fatalf("generateCert: %v", err)
	}
	certPEM, ok := readStateFile(certFile)
	if !ok {
		t.Fatalf("cert was not written")
	}
	keyPEM, ok := readStateFile(keyFile)
	if !ok {
		t.Fatalf("key was not written")
	}
	cert, err := x509.ParseCertificate(mustDER(t, certPEM))
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	_ = keyPEM
	if cert.Subject.CommonName != "localhost" {
		t.Fatalf("CN = %q, want localhost", cert.Subject.CommonName)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "localhost" {
		t.Fatalf("SANs = %v, want [localhost]", cert.DNSNames)
	}
}

func mustDER(t *testing.T, pem []byte) []byte {
	t.Helper()
	var clean strings.Builder
	for _, l := range strings.Split(string(pem), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "-----") {
			clean.WriteString(l)
		}
	}
	der, err := base64.StdEncoding.DecodeString(clean.String())
	if err != nil {
		t.Fatalf("decode cert: %v", err)
	}
	return der
}

// ---------------------------------------------------------------------------
// R11: the retired server answers exactly like the live core
// ---------------------------------------------------------------------------

// blue2Resp is one raw HTTP response, headers in wire order.
type blue2Resp struct {
	status int
	order  []string
	vals   map[string]string
	body   []byte
}

func blue2ReadResp(t *testing.T, br *bufio.Reader, headOnly bool) blue2Resp {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	var proto string
	var status int
	if _, err := fmt.Sscanf(strings.TrimSpace(line), "%s %d", &proto, &status); err != nil {
		t.Fatalf("parse status line %q: %v", line, err)
	}
	if status == 100 {
		// Interim 100 Continue: consume its blank line, read the final.
		if _, err := br.ReadString('\n'); err != nil {
			t.Fatalf("read 100 terminator: %v", err)
		}
		return blue2ReadResp(t, br, headOnly)
	}
	resp := blue2Resp{status: status, vals: map[string]string{}}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		l = strings.TrimRight(l, "\r\n")
		if l == "" {
			break
		}
		name, value, _ := strings.Cut(l, ":")
		name = strings.TrimSpace(name)
		resp.order = append(resp.order, name)
		resp.vals[name] = strings.TrimSpace(value)
	}
	if headOnly || status == 304 {
		return resp
	}
	n := 0
	if v := resp.vals["Content-Length"]; v != "" {
		fmt.Sscanf(v, "%d", &n)
	}
	if n > 0 {
		resp.body = make([]byte, n)
		if _, err := io.ReadFull(br, resp.body); err != nil {
			t.Fatalf("read body: %v", err)
		}
	}
	return resp
}

// blue2Live drives the live core's respond() in-process and returns the raw
// response, the way it would go on the wire.
func blue2Live(t *testing.T, s *runtimeState, method, target string, headers map[string]string) blue2Resp {
	t.Helper()
	var rb strings.Builder
	rb.WriteString(method + " " + target + " HTTP/1.1\r\n")
	rb.WriteString("Host: example.test\r\n")
	rb.WriteString("Connection: keep-alive\r\n")
	for k, v := range headers {
		rb.WriteString(k + ": " + v + "\r\n")
	}
	rb.WriteString("\r\n")
	_, req, err := readRequestHead(bufio.NewReader(strings.NewReader(rb.String())))
	if err != nil {
		t.Fatalf("parse request %s %s: %v", method, target, err)
	}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s.respond(bw, req, coverBody{}, true)
	_ = bw.Flush()
	return blue2ReadResp(t, bufio.NewReader(&buf), method == "HEAD")
}

// blue2Retired sends one request to a running retired server and returns the
// raw response.
func blue2Retired(t *testing.T, port int, method, target string, headers map[string]string) blue2Resp {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial retired: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var rb strings.Builder
	rb.WriteString(method + " " + target + " HTTP/1.1\r\n")
	rb.WriteString("Host: example.test\r\n")
	rb.WriteString("Connection: keep-alive\r\n")
	for k, v := range headers {
		rb.WriteString(k + ": " + v + "\r\n")
	}
	rb.WriteString("\r\n")
	if _, err := conn.Write([]byte(rb.String())); err != nil {
		t.Fatalf("write request: %v", err)
	}
	return blue2ReadResp(t, bufio.NewReader(conn), method == "HEAD")
}

func blue2CompareResp(t *testing.T, what string, live, ret blue2Resp) {
	t.Helper()
	driftParity(t, what, live.status, ret.status, live.order, ret.order,
		live.vals, ret.vals, live.body, ret.body)
}

func TestBlue2RetiredHeaderParity(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	dir := tempDirRetry(t)
	p := filepath.Join(dir, "app.py")
	script := s.buildRetiredServer(p)
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatalf("write retired server: %v", err)
	}
	if out, err := exec.Command("python3", "-m", "py_compile", p).CombinedOutput(); err != nil {
		t.Fatalf("retired server does not compile: %v\n%s", err, out)
	}
	port := freePort(t)
	startRetired(t, dir, port)
	waitServing(t, port, 10*time.Second)

	cases := []struct {
		method, target string
		headers        map[string]string
	}{
		{"GET", "/", nil},
		{"GET", "/leaderboard", nil},
		{"GET", "/about", nil},
		{"GET", "/api/status", nil},
		{"GET", "/api/rooms", nil},
		{"GET", "/api/leaderboard", nil},
		{"GET", "/health", nil},
		{"GET", "/healthz", nil},
		{"GET", "/ping", nil},
		{"GET", "/favicon.ico", nil},
		{"GET", "/robots.txt", nil},
		{"GET", "/index.html", nil},
		{"GET", "/journal", nil},
		{"GET", "/sitemap.xml", nil},
		{"POST", "/", nil},
		{"PUT", "/", nil},
		{"OPTIONS", "/", nil},
		{"OPTIONS", "/nope", nil},
		{"GET", "/nope", nil},
		{"GET", "/api/nope", nil},
		{"GET", "/", map[string]string{"Range": "bytes=0-9"}},
		{"GET", "/", map[string]string{"If-None-Match": `"deadbeef-1"`}},
		{"HEAD", "/", nil},
		{"HEAD", "/api/status", nil},
	}
	for _, c := range cases {
		what := c.method + " " + c.target
		if len(c.headers) > 0 {
			for k, v := range c.headers {
				what += " [" + k + "=" + v + "]"
			}
		}
		live := blue2Live(t, s, c.method, c.target, c.headers)
		ret := blue2Retired(t, port, c.method, c.target, c.headers)
		blue2CompareResp(t, what, live, ret)
	}
}

// The keep-alive budget: the 100th response on a connection closes it,
// matching the live cover's per-connection budget. One connection, 100
// requests, then EOF.
func blue2KeepAliveBudget(t *testing.T, port int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	for i := 1; i <= 100; i++ {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\n\r\n")
		resp := blue2ReadResp(t, br, false)
		if resp.status != 200 {
			t.Fatalf("request %d: status %d, want 200", i, resp.status)
		}
		if i < 100 && resp.vals["Connection"] == "close" {
			t.Fatalf("request %d: Connection = close before the budget", i)
		}
		if i == 100 && resp.vals["Connection"] != "close" {
			t.Fatalf("request 100: Connection = %q, want close", resp.vals["Connection"])
		}
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("after the 100th response the connection is still open (read err = %v)", err)
	}
}

func TestBlue2RetiredKeepAliveBudgetPython(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	s := &runtimeState{}
	dir := tempDirRetry(t)
	p := filepath.Join(dir, "app.py")
	if err := os.WriteFile(p, []byte(s.buildRetiredServer(p)), 0o755); err != nil {
		t.Fatalf("write retired server: %v", err)
	}
	port := freePort(t)
	startRetired(t, dir, port)
	waitServing(t, port, 10*time.Second)
	blue2KeepAliveBudget(t, port)
}

func TestBlue2RetiredKeepAliveBudgetNode(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	s := &runtimeState{}
	dir := tempDirRetry(t)
	p := filepath.Join(dir, "index.js")
	if err := os.WriteFile(p, []byte(s.buildRetiredServer(p)), 0o755); err != nil {
		t.Fatalf("write retired node server: %v", err)
	}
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
	blue2KeepAliveBudget(t, port)
}
