// Tests for the old-files merge items: M1 (Range/conditional ignored by
// the Driftline cover), M2 (per-IP gate), M4 (subscription 503), M9
// (certificate degrade), M10 (public health JSON),
// M3 verification (T7 ii, live HTTP late-tunnel check), NEW-4 (rt2 diag).
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// respondToHeaders runs one request with extra headers through the router.
func respondToHeaders(t *testing.T, s *runtimeState, method, target, host string, headers map[string]string) string {
	t.Helper()
	var sb strings.Builder
	sb.WriteString(method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\n")
	for k, v := range headers {
		sb.WriteString(k + ": " + v + "\r\n")
	}
	sb.WriteString("\r\n")
	req, err := parseRequestHead([]byte(sb.String()))
	if err != nil {
		t.Fatalf("parse %q: %v", sb.String(), err)
	}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s.respond(bw, req, coverBody{}, false)
	_ = bw.Flush()
	return buf.String()
}

// respondToAs is respondTo with a peer address attached (as serveFrontend
// does from the accepted socket).
func respondToAs(t *testing.T, s *runtimeState, method, target, host, remote string) string {
	t.Helper()
	raw := method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	req, err := parseRequestHead([]byte(raw))
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	req.remote = remote
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s.respond(bw, req, coverBody{}, false)
	_ = bw.Flush()
	return buf.String()
}

func headerValue(resp, name string) string {
	for _, line := range strings.Split(resp, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), strings.ToLower(name)+":") {
			return strings.TrimSpace(line[len(name)+1:])
		}
	}
	return ""
}

func respBody(resp string) string {
	if i := strings.Index(resp, "\r\n\r\n"); i >= 0 {
		return resp[i+4:]
	}
	return ""
}

// ---------------------------------------------------------------------------
// M1: Range and conditional headers are ignored by the game cover: the
// pages are generated per request, so every answer is the full current
// body with no validators.
// ---------------------------------------------------------------------------

func TestRangeAndConditionalIgnored(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc", runtimeDir: tempDirRetry(t)}
	full := respondTo(t, s, "GET", "/favicon.ico", "example.com")
	if !strings.Contains(statusLine(full), " 200 ") {
		t.Fatalf("plain GET = %q, want 200", statusLine(full))
	}
	for _, h := range []map[string]string{
		{"Range": "bytes=0-9"},
		{"Range": "bytes=-10"},
		{"Range": "bytes=999999-"},
		{"Range": "bytes=0-9,20-29"},
		{"Range": "bytes=abc"},
		{"If-None-Match": `"deadbeef-1"`},
		{"If-None-Match": "*"},
		{"If-Modified-Since": "Thu, 01 Jan 1970 00:00:00 GMT"},
		{"If-Match": `"deadbeef-1"`},
		{"If-Range": `"deadbeef-1"`, "Range": "bytes=0-9"},
	} {
		resp := respondToHeaders(t, s, "GET", "/favicon.ico", "example.com", h)
		if !strings.Contains(statusLine(resp), " 200 ") {
			t.Errorf("%v = %q, want full 200", h, statusLine(resp))
		}
		if respBody(resp) != string(faviconICO) {
			t.Errorf("%v body is not the full icon", h)
		}
		assertDriftHeaders(t, "favicon range/conditional", resp)
	}
	// HEAD with a Range: 200 headers for the full body, no body.
	head := respondToHeaders(t, s, "HEAD", "/favicon.ico", "example.com",
		map[string]string{"Range": "bytes=0-9"})
	if !strings.Contains(statusLine(head), " 200 ") || respBody(head) != "" ||
		headerValue(head, "Content-Length") != fmt.Sprint(len(faviconICO)) {
		t.Fatalf("HEAD Range = %q CL=%q body=%d", statusLine(head),
			headerValue(head, "Content-Length"), len(respBody(head)))
	}
	// Same on the game page and robots.txt.
	for _, path := range []string{"/", "/robots.txt", "/leaderboard"} {
		plain := respondTo(t, s, "GET", path, "example.com")
		ranged := respondToHeaders(t, s, "GET", path, "example.com",
			map[string]string{"Range": "bytes=0-9"})
		if respBody(ranged) != respBody(plain) {
			t.Errorf("GET %s with Range differs from plain GET", path)
		}
	}
}

// ---------------------------------------------------------------------------
// M2: clientKey
// ---------------------------------------------------------------------------

type fakeAddr struct{ s string }

func (a fakeAddr) Network() string { return "tcp" }
func (a fakeAddr) String() string  { return a.s }

type fakePeerConn struct {
	net.Conn
	addr   net.Addr
	closed bool
}

func (c *fakePeerConn) RemoteAddr() net.Addr { return c.addr }
func (c *fakePeerConn) Close() error         { c.closed = true; return nil }

func fakeConn(addr string) *fakePeerConn {
	return &fakePeerConn{addr: fakeAddr{addr}}
}

func TestClientKeyAggregation(t *testing.T) {
	cases := []struct {
		addr, want string
	}{
		{"192.0.2.1:1234", "192.0.2.1"},
		{"127.0.0.1:9", "127.0.0.1"},
		{"[::ffff:192.0.2.1]:1234", "192.0.2.1"}, // v4-mapped: reduced to v4
		{"[2001:db8:85a3::8a2e:370:7334]:1234", "2001:db8:85a3::"},
		{"[2001:db8:85a3::1:2:3]:80", "2001:db8:85a3::"}, // same /64, same key
		{"[2001:db8:85a4::1]:80", "2001:db8:85a4::"},     // different /64
		{"[::1]:1234", "::"},                             // ::1's own /64 is :: -- aggregation, not identity
	}
	for _, tc := range cases {
		if got := clientKeyAddr(tc.addr); got != tc.want {
			t.Fatalf("clientKey(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}
	if got := clientKeyAddr(""); got != "" {
		t.Fatalf("clientKeyAddr(empty) = %q, want empty", got)
	}
	if got := clientKeyAddr("not-an-ip:1234"); got != "not-an-ip" {
		t.Fatalf("clientKey(unparsable) = %q", got)
	}
}

// ---------------------------------------------------------------------------
// M2: per-IP live-connection gate
// ---------------------------------------------------------------------------

func TestAdmitIPCeiling(t *testing.T) {
	s := &runtimeState{}
	key := "192.0.2.1"
	for i := 0; i < maxConnPerIP; i++ {
		if !s.admitIP(key) {
			t.Fatalf("admit %d/%d refused", i+1, maxConnPerIP)
		}
	}
	if s.admitIP(key) {
		t.Fatalf("admit %d accepted, want refusal at the ceiling", maxConnPerIP+1)
	}
	// A different key is unaffected.
	if !s.admitIP("192.0.2.2") {
		t.Fatalf("a second key was refused while the first is at its ceiling")
	}
	// Releasing one frees one slot, and the entry leaves when it empties.
	s.releaseIP(key)
	if !s.admitIP(key) {
		t.Fatalf("admit after release refused")
	}
	for i := 0; i < maxConnPerIP; i++ {
		s.releaseIP(key)
	}
	s.connLiveMu.Lock()
	_, stillThere := s.connLive[key]
	s.connLiveMu.Unlock()
	if stillThere {
		t.Fatalf("entry for %q survived its last release", key)
	}
	// Releasing a key that was never admitted is a no-op, not a panic.
	s.releaseIP("203.0.113.99")
	s.releaseIP("")
	if !s.admitIP("") {
		t.Fatalf("empty key was refused")
	}
}

func TestAdmitIPTableCap(t *testing.T) {
	s := &runtimeState{}
	for i := 0; i < maxConnClients; i++ {
		if !s.admitIP(fmt.Sprintf("10.0.%d.%d", i>>8, i&0xff)) {
			t.Fatalf("admit %d/%d refused", i+1, maxConnClients)
		}
	}
	if s.admitIP("192.0.2.250") {
		t.Fatalf("a new key was admitted past the table cap")
	}
	// An existing key can still come back under its own ceiling.
	if !s.admitIP("10.0.0.0") {
		t.Fatalf("an existing key was refused while the table is full")
	}
}

func TestAdmitIPGCSweepsStaleEntries(t *testing.T) {
	s := &runtimeState{}
	if !s.admitIP("192.0.2.1") {
		t.Fatal("admit refused")
	}
	// A live entry (count > 0) is never swept, however idle it
	// looks: deleting it reset the per-IP ceiling every TTL
	// (hunt7 team11). Backdate + force sweep: it must survive.
	s.connLiveMu.Lock()
	s.connLive["192.0.2.1"].last = time.Now().Add(-connLiveIdle - time.Minute)
	s.connLiveGC = time.Now().Add(-2 * time.Minute)
	s.connLiveMu.Unlock()
	if !s.admitIP("192.0.2.2") {
		t.Fatal("admit refused")
	}
	s.connLiveMu.Lock()
	_, liveKept := s.connLive["192.0.2.1"]
	s.connLiveMu.Unlock()
	if !liveKept {
		t.Fatalf("live entry was swept")
	}
	// Once released (count 0) and idle past the TTL, the sweep
	// drops it.
	s.connLiveMu.Lock()
	if e, ok := s.connLive["192.0.2.1"]; ok {
		e.count = 0 // released; entry retained for the sweep
		e.last = time.Now().Add(-connLiveIdle - time.Minute)
	}
	s.connLiveGC = time.Now().Add(-2 * time.Minute)
	s.connLiveMu.Unlock()
	if !s.admitIP("192.0.2.3") {
		t.Fatal("admit refused")
	}
	s.connLiveMu.Lock()
	_, gone := s.connLive["192.0.2.1"]
	s.connLiveMu.Unlock()
	if gone {
		t.Fatalf("stale entry survived the sweep")
	}
}

// admitConn end to end: past the global semaphore a connection lands
// in the bounded overflow pool flagged over (to be classified and shed
// with a 503 / silent FIN, not RST at accept time), the per-IP count
// is undone, and releaseConn drops both counts.
func TestAdmitConnReleasesPerIPOnSemFull(t *testing.T) {
	s := &runtimeState{connSem: make(chan struct{}, 1)}
	c1 := fakeConn("192.0.2.1:1")
	c2 := fakeConn("192.0.2.1:2")
	if admitted, over, _, _ := s.admitConn(c1); !admitted || over {
		t.Fatal("first admit refused or flagged over")
	}
	if admitted, over, _, _ := s.admitConn(c2); !admitted || !over {
		t.Fatal("second admit not admitted into the overflow pool")
	}
	if c2.closed {
		t.Fatal("overflow connection was closed at accept time")
	}
	s.releaseConn(clientKeyAddr(c2.RemoteAddr().String()), true)
	s.connLiveMu.Lock()
	n := 0
	if e, ok := s.connLive["192.0.2.1"]; ok {
		n = e.count
	}
	s.connLiveMu.Unlock()
	if n != 1 {
		t.Fatalf("per-IP count = %d after a semaphore refusal, want 1", n)
	}
	s.releaseConn(clientKeyAddr(c1.RemoteAddr().String()), false)
	s.connLiveMu.Lock()
	_, stillThere := s.connLive["192.0.2.1"]
	s.connLiveMu.Unlock()
	if stillThere {
		t.Fatalf("per-IP entry survived releaseConn")
	}
	if admitted, over, _, _ := s.admitConn(fakeConn("192.0.2.1:3")); !admitted || over {
		t.Fatal("admit after release refused or flagged over")
	}
}

func TestAdmitConnPerIPCeiling(t *testing.T) {
	s := &runtimeState{connSem: make(chan struct{}, 512)}
	var conns []*fakePeerConn
	for i := 0; i < maxConnPerIP; i++ {
		c := fakeConn(fmt.Sprintf("192.0.2.1:%d", i))
		if admitted, over, _, _ := s.admitConn(c); !admitted || over {
			t.Fatalf("admit %d refused or flagged over", i+1)
		}
		conns = append(conns, c)
	}
	over := fakeConn("192.0.2.1:9999")
	if admitted, isOver, _, _ := s.admitConn(over); !admitted || !isOver {
		t.Fatalf("33rd connection from one IP not flagged over")
	}
	if over.closed {
		t.Fatal("over-ceiling connection was closed at accept time")
	}
	s.releaseConn(clientKeyAddr(over.RemoteAddr().String()), true)
	s.releaseConn(clientKeyAddr(conns[0].RemoteAddr().String()), false)
	if admitted, over, _, _ := s.admitConn(fakeConn("192.0.2.1:10000")); !admitted || over {
		t.Fatal("admit after a release refused or flagged over")
	}
}

// Concurrent admit/release under -race: the table must stay consistent and
// never admit past the ceiling for one key.
func TestAdmitIPConcurrent(t *testing.T) {
	s := &runtimeState{connSem: make(chan struct{}, 512)}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			key := fmt.Sprintf("192.0.2.%d", n)
			for i := 0; i < 200; i++ {
				if s.admitIP(key) {
					s.releaseIP(key)
				}
			}
		}(g)
	}
	wg.Wait()
	s.connLiveMu.Lock()
	left := len(s.connLive)
	s.connLiveMu.Unlock()
	if left != 0 {
		t.Fatalf("%d entries left after balanced admit/release", left)
	}
}

// ---------------------------------------------------------------------------
// M4: subscription 503 while not ready
// ---------------------------------------------------------------------------

func TestSubscriptionNotReady503(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	resp := respondTo(t, s, "GET", "/zhkarc", "example.com")
	if !strings.Contains(statusLine(resp), " 503 ") {
		t.Fatalf("empty cachedSub = %q, want 503", statusLine(resp))
	}
	if got := headerValue(resp, "Retry-After"); got != "10" {
		t.Fatalf("Retry-After = %q, want 10", got)
	}
	if strings.Contains(resp, "vmess://") || strings.Contains(resp, "vless://") {
		t.Fatalf("503 body carried a node")
	}

	// Once the background refresh has filled it, the same endpoint is 200.
	s.cachedSub = base64.StdEncoding.EncodeToString([]byte("vless://example"))
	resp = respondTo(t, s, "GET", "/zhkarc", "example.com")
	if !strings.Contains(statusLine(resp), " 200 ") {
		t.Fatalf("filled cachedSub = %q, want 200", statusLine(resp))
	}
}

// ---------------------------------------------------------------------------
// M9: no certificate, no HY2 node -- but VLESS (and VMess) still publish
// ---------------------------------------------------------------------------

func TestNoCertMeansNoHY2Node(t *testing.T) {
	s := simBoot(t, nil)
	// Simulate "generation failed at boot": the state has no usable cert,
	// so the pin is empty.
	s.certPin = ""
	nodes := simDecode(t, s)
	for _, n := range nodes {
		if strings.HasPrefix(n, sProtoHy2+"://") {
			t.Fatalf("HY2 node published with no certificate:\n%s", strings.Join(nodes, "\n"))
		}
	}
	foundVless := false
	for _, n := range nodes {
		if strings.HasPrefix(n, sProtoVless+"://") {
			foundVless = true
		}
	}
	if !foundVless {
		t.Fatalf("VLESS node missing in the degraded subscription:\n%s", strings.Join(nodes, "\n"))
	}
}

// removeStoreEntries deletes named entries from driftline-store.json and
// any same-named fragment files beside it.
func removeStoreEntries(t *testing.T, base string, names ...string) {
	t.Helper()
	dir := filepath.Join(base, ".local", "state")
	doc := loadStore(dir)
	for _, name := range names {
		delete(doc.Entries, name)
		delete(doc.Entries, storeEntryKeyFor(name))
		_ = os.Remove(filepath.Join(dir, name))
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal store: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, storeFileName), append(body, '\n'), 0600); err != nil {
		t.Fatalf("write store: %v", err)
	}
}

// corruptStoreEntry replaces a store entry with a decodable but
// unopenable blob (the store-merge shape of a corrupted fragment)
// and removes the backup copy, so the corruption is unrecoverable:
// with a live .bak, loadStore would restore the original entry and
// the caller would never see the damage.
func corruptStoreEntry(t *testing.T, base, name string) {
	t.Helper()
	dir := filepath.Join(base, ".local", "state")
	doc := loadStore(dir)
	doc.Entries[storeEntryKeyFor(name)] = base64.StdEncoding.EncodeToString([]byte("enc:v2:AAAA"))
	delete(doc.Entries, name)
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal store: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, storeFileName), append(body, '\n'), 0600); err != nil {
		t.Fatalf("write store: %v", err)
	}
	_ = os.Remove(filepath.Join(dir, storeFileName+".bak"))
}

// generateCert produces a pair X509KeyPair accepts, and ensureKeysAndCerts
// sets the pin from it.
// The engine starts without a certificate: VLESS and VMess come up, HY2
// is simply absent. This is the M9 degrade path end to end -- not just the
// subscription gate, the actual in-process engine.
func TestEngineStartsWithoutCert(t *testing.T) {
	s := simBoot(t, nil)
	// Isolate the UDP probe on a unique free port: simBoot pins
	// hy2Port to the fixed sim port 10385, which any residual
	// listener in this process (an earlier test's heartbeat
	// watcher re-binding, an unclosed engine) or a parallel test
	// process on the same host may legitimately hold. Probing
	// 10385 then reports "listening" for a socket this engine
	// never bound -- the full-suite flake this guards against.
	// The assertion itself is unchanged, just aimed at a port
	// only this engine could own.
	s.hy2Port = freeUDPPort(t)
	// Remove the certificate the boot just generated. Since the store
	// merge it lives as .c1/.c2 entries inside driftline-store.json, not
	// as fragment files, so delete the entries (and any fragment
	// files a fallback write may have left).
	removeStoreEntries(t, s.baseDir, ".c1", ".c2")
	s.certPin = ""
	if err := s.startEmbeddedEngine(); err != nil {
		if strings.Contains(err.Error(), "with_utls") {
			t.Skip("engine needs -tags with_utls (the production build tags)")
		}
		t.Fatalf("startEmbeddedEngine without a cert: %v", err)
	}
	s.mu.RLock()
	inst := s.boxInst
	s.mu.RUnlock()
	if inst == nil {
		t.Fatalf("engine started but boxInst is nil")
	}
	t.Cleanup(func() { s.stopUDPHeartbeat(); _ = inst.Close() })

	// The VLESS inbound is inject-only: it binds no loopback port
	// (the multiplexer feeds it in-process), so there is nothing to
	// dial -- the handler must exist instead. The HY2 UDP port has
	// nothing behind it either.
	if s.realityHandler() == nil {
		t.Fatalf("VLESS inbound handler missing after engine start")
	}
	// Pin down *who* is listening, not just that the port
	// answers: the engine must not record a live HY2 inbound,
	// and the settled game-only owner binds the standalone
	// heartbeat as the intended degraded fallback (event-driven
	// convergence in startEmbeddedEngine; the watcher is only
	// the bind-failure retry). What answers on the port is the
	// game heartbeat, never HY2.
	if s.hy2LiveForHeartbeat() {
		t.Fatalf("engine records a live HY2 inbound without a certificate")
	}
	if !s.heartbeatListening() {
		t.Fatalf("standalone heartbeat did not bind UDP port %d as the game-only fallback without a certificate", s.hy2Port)
	}
	if plan := s.currentUDPPlan(); plan.owner != udpOwnerGameOnly || !plan.settled {
		t.Fatalf("UDP owner plan = %v settled=%v, want settled game-only", plan.owner, plan.settled)
	}
}

// Control for the no-cert test: with a certificate the engine starts too,
// and the HY2 UDP port has something behind it. The UDP probe distinguishes
// "listening" (the packet is swallowed, the read times out) from "nothing
// there" (ICMP port unreachable, the read fails at once).
func TestEngineStartsWithCert(t *testing.T) {
	s := simBoot(t, nil)
	// Same unique-port isolation as the no-cert test: on the fixed
	// sim port a residual/parallel listener would make the HY2
	// bind fail, the degradation ladder would drop HY2, and the
	// probe would still see the stranger's socket and pass for
	// the wrong reason.
	s.hy2Port = freeUDPPort(t)
	if err := s.startEmbeddedEngine(); err != nil {
		if strings.Contains(err.Error(), "with_utls") {
			t.Skip("engine needs -tags with_utls (the production build tags)")
		}
		t.Fatalf("startEmbeddedEngine with a cert: %v", err)
	}
	s.mu.RLock()
	inst := s.boxInst
	s.mu.RUnlock()
	if inst == nil {
		t.Fatalf("engine started but boxInst is nil")
	}
	t.Cleanup(func() { s.stopUDPHeartbeat(); _ = inst.Close() })
	// The listener behind the probe must be HY2 itself, not the
	// standalone heartbeat fallback.
	if !s.hy2LiveForHeartbeat() {
		t.Fatalf("engine does not record a live HY2 inbound with a certificate")
	}
	if s.heartbeatListening() {
		t.Fatalf("standalone heartbeat bound HY2 UDP port %d alongside a live HY2", s.hy2Port)
	}
	if !udpListening(t, s.hy2Port) {
		t.Fatalf("HY2 UDP port %d is not listening with a certificate", s.hy2Port)
	}
}

// udpListening sends one byte at a UDP port on loopback and reports whether
// something answered the bind: a listener swallows the packet (read times
// out), an empty port answers ICMP unreachable (read fails at once).
func udpListening(t *testing.T, port int) bool {
	t.Helper()
	conn, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatalf("UDP dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{0}); err != nil {
		return false
	}
	buf := make([]byte, 1)
	_, err = conn.Read(buf)
	if err == nil {
		return true // something replied: definitely listening
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return true // swallowed: listening, nothing to say to a stray byte
	}
	return false
}

func TestGenerateCertProducesValidPair(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{hy2SNI: "example.com"}
	certFile := dir + "/tls.crt"
	keyFile := dir + "/tls.key"
	if err := s.generateCert(certFile, keyFile); err != nil {
		t.Fatalf("generateCert: %v", err)
	}
	certPEM, ok := readStateFile(certFile)
	if !ok {
		t.Fatalf("readStateFile(cert) failed")
	}
	keyPEM, ok := readStateFile(keyFile)
	if !ok {
		t.Fatalf("readStateFile(key) failed")
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("generated pair does not parse: %v", err)
	}
}

// The pin is only set for a pair that parses: a corrupt-but-decodable cert
// must not leave a pin behind for a certificate nothing can use.
func TestCertPinRequiresValidPair(t *testing.T) {
	base := tempDirRetry(t)
	s := lifecycleBoot(t, base)
	pin := s.certPin
	if pin == "" {
		t.Fatal("boot left no pin")
	}
	// Corrupt the certificate in place (valid base64, invalid DER) and
	// re-run the cert half of ensureKeysAndCerts via a fresh state.
	corruptStoreEntry(t, base, ".c1")
	s2 := &runtimeState{envOverrides: make(map[string]string)}
	s2.baseDir = base
	s2.runtimeDir = s.runtimeDir
	// Point the second boot at the same state dir without regenerating the
	// keypair: reuse the first state's identity fields.
	s2.uuid = s.uuid
	s2.hy2SNI = s.hy2SNI
	if err := s2.ensureKeysAndCerts(); err != nil {
		t.Fatalf("ensureKeysAndCerts: %v", err)
	}
	if s2.certPin == "" {
		t.Fatalf("regeneration after corruption left no pin")
	}
	if s2.certPin == pin {
		t.Fatalf("pin unchanged after the certificate was regenerated")
	}
}

// ---------------------------------------------------------------------------
// M10: public health endpoints (Driftline): /health, /healthz and /ping
// answer the status JSON to any peer, exact spelling only.
// ---------------------------------------------------------------------------

func TestHealthEndpointsPublicJSON(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc", runtimeDir: tempDirRetry(t)}
	for _, path := range []string{"/healthz", "/health", "/ping"} {
		for _, remote := range []string{"127.0.0.1:1234", "[::1]:1234",
			"192.0.2.1:1234", "[2001:db8::1]:1234", ""} {
			resp := respondToAs(t, s, "GET", path, "example.com", remote)
			if !strings.Contains(statusLine(resp), " 200 ") {
				t.Fatalf("GET %s from %q = %q, want 200", path, remote, statusLine(resp))
			}
			body := respBody(resp)
			if !strings.Contains(body, `"status":"ok"`) ||
				!strings.Contains(body, `"game":"driftline"`) ||
				!strings.Contains(body, `"capacity":32`) {
				t.Fatalf("GET %s from %q body = %q", path, remote, body)
			}
			assertDriftHeaders(t, "health", resp)
		}
	}
	// POST is 405; a normalised spelling is the app 404.
	if resp := respondToAs(t, s, "POST", "/healthz", "example.com", "127.0.0.1:1"); !strings.Contains(statusLine(resp), " 405 ") {
		t.Fatalf("POST /healthz = %q, want 405", statusLine(resp))
	}
	for _, path := range []string{"/%68ealthz", "/./healthz", "//healthz"} {
		if resp := respondTo(t, s, "GET", path, "example.com"); !strings.Contains(statusLine(resp), " 404 ") {
			t.Errorf("GET %s = %q, want app 404", path, statusLine(resp))
		}
	}
}

// ---------------------------------------------------------------------------
// M3 verification (T7 ii): a tunnel-less core, a late PUBLIC_HOST, and the
// subscription over real HTTP. No tunnel binary, no launcher -- the core
// alone, on a loopback listener.
// ---------------------------------------------------------------------------

func TestLateTunnelPublishesVmessLive(t *testing.T) {
	// Tunnel REQUESTED (TUNNEL_ENABLE=1) but not yet registered: no
	// PUBLIC_HOST at boot, so there is no vmess node -- and that is the
	// state a late connector has to rescue. (TUNNEL_ENABLE=0 would mean
	// "no tunnel at all", and adoptRelayHost correctly stays out; that
	// deployment has no connector to rescue it.)
	s := simBoot(t, map[string]string{"TUNNEL_ENABLE": "1"})
	s.connSem = make(chan struct{}, 256)
	s.limiter = newRateLimiter()
	s.stopCh = make(chan struct{})
	defer close(s.stopCh)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go s.serveFrontendListener(ln)
	base := "http://" + ln.Addr().String() + "/"

	client := &http.Client{Timeout: 5 * time.Second}
	get := func(path string) (int, string, http.Header) {
		t.Helper()
		resp, err := client.Get(base + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.String(), resp.Header
	}

	// 1. Before any refresh the endpoint is 503 (M4), not a blocking probe.
	code, _, hdr := get(s.subPath)
	if code != 503 {
		t.Fatalf("unready subscription GET = %d, want 503", code)
	}
	if hdr.Get("Retry-After") != "10" {
		t.Fatalf("Retry-After = %q, want 10", hdr.Get("Retry-After"))
	}

	// 2. Tunnel requested but not yet registered: no vmess node.
	s.refreshSubscription()
	code, body, _ := get(s.subPath)
	if code != 200 {
		t.Fatalf("subscription GET = %d, want 200", code)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body))
	if err != nil {
		t.Fatalf("subscription is not base64: %v", err)
	}
	if strings.Contains(string(raw), sProtoVmess+"://") {
		t.Fatalf("unregistered tunnel published a vmess node:\n%s", raw)
	}
	if !strings.Contains(string(raw), sProtoVless+"://") {
		t.Fatalf("tunnel-less boot has no VLESS node:\n%s", raw)
	}

	// 3. The connector registers late: PUBLIC_HOST appears after
	// boot. With lazy relay binding the node is published only
	// once the relay inbound is live (in production the engine
	// rebuild flips argoInboundLive and refreshes; here there is
	// no engine, so flip it the way the rebuild would).
	t.Setenv("PUBLIC_HOST", "late-aaa.trycloudflare.com")
	t.Setenv("LINK_FAIL", "")
	s.refreshSubscription()
	code, body, _ = get(s.subPath)
	if code != 200 {
		t.Fatalf("subscription GET after late host = %d, want 200", code)
	}
	raw, err = base64.StdEncoding.DecodeString(strings.TrimSpace(body))
	if err != nil {
		t.Fatalf("subscription is not base64: %v", err)
	}
	if strings.Contains(string(raw), sProtoVmess+"://") {
		t.Fatalf("vmess published before the relay inbound is live:\n%s", raw)
	}
	s.mu.Lock()
	s.argoInboundLive = true
	s.mu.Unlock()
	s.refreshSubscription()
	code, body, _ = get(s.subPath)
	if code != 200 {
		t.Fatalf("subscription GET after inbound live = %d, want 200", code)
	}
	raw, err = base64.StdEncoding.DecodeString(strings.TrimSpace(body))
	if err != nil {
		t.Fatalf("subscription is not base64: %v", err)
	}
	if !strings.Contains(string(raw), sProtoVmess+"://") {
		t.Fatalf("late PUBLIC_HOST did not publish a vmess node:\n%s", raw)
	}
}

// ---------------------------------------------------------------------------
// NEW-4: the diag object carries uuid and short_id so check_disk_secrets.py
// can verify they never appear in cleartext on disk. Tested through
// diagMap (the pure-Go half of rt2) -- the C export itself needs no test,
// it only marshals this map.
// ---------------------------------------------------------------------------

func TestDiagMapCarriesUUIDAndShortID(t *testing.T) {
	app.mu.Lock()
	oldUUID, oldSID := app.uuid, app.shortID
	app.uuid = "11111111-2222-4333-8444-555555555555"
	app.shortID = "0123456789abcdef"
	app.mu.Unlock()
	defer func() {
		app.mu.Lock()
		app.uuid, app.shortID = oldUUID, oldSID
		app.mu.Unlock()
	}()

	info := app.diagMap()
	if info["uuid"] != "11111111-2222-4333-8444-555555555555" {
		t.Fatalf("diag uuid = %v", info["uuid"])
	}
	if info["short_id"] != "0123456789abcdef" {
		t.Fatalf("diag short_id = %v", info["short_id"])
	}
	// The rest of the object is unchanged: the pre-existing fields are
	// still there under both spellings.
	if info["running"] == nil || info["tunnel_up"] == nil || info["uplink_up"] == nil {
		t.Fatalf("diag lost pre-existing fields: %v", info)
	}
}
