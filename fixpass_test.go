// Fix-pass tests: one test per repaired finding, with the boundary and
// failure-path cases the original reports only exercised once (or never).
// Fake UUIDs, IPs and keys only; nothing here touches a real deployment.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hasVmess reports whether the decoded subscription carries a vmess node.
func hasVmess(t *testing.T, s *runtimeState) bool {
	t.Helper()
	for _, line := range simDecode(t, s) {
		if strings.HasPrefix(line, "vmess://") {
			return true
		}
	}
	return false
}

// tunnelBoot boots with the relay tunnel on and up, the way rt0 leaves it
// when the connector is alive at startup.
func tunnelBoot(t *testing.T, env map[string]string) *runtimeState {
	t.Helper()
	s := simBoot(t, env)
	s.tunnelUp = true
	// Connector alive at startup means the relay inbound was built
	// with the engine (lazy binding only defers it while warming).
	s.argoInboundLive = true
	s.argoDomain = "sim-aaa.trycloudflare.com"
	s.tunnelMode = "quick"
	return s
}

// --- M2: a connector that dies mid-run must stop being published --------

// Every terminal LINK_FAIL reason must suppress the vmess node on the next
// refresh, while the direct nodes stay. warming (and empty/unknown) must not.
func TestRefreshDropsDeadVmessAllReasons(t *testing.T) {
	for _, reason := range []string{"refused", "download", "load", "start", "cpu", "stopped"} {
		// Clear any LINK_FAIL a previous iteration left behind: the value
		// is read live from the environment on every refresh.
		t.Setenv("LINK_FAIL", "")
		s := tunnelBoot(t, map[string]string{
			"TUNNEL_ENABLE": "1",
			"PUBLIC_HOST":   "sim-aaa.trycloudflare.com",
		})
		if !hasVmess(t, s) {
			t.Fatalf("LINK_FAIL unset: no vmess node to begin with")
		}
		t.Setenv("LINK_FAIL", reason)
		if hasVmess(t, s) {
			t.Fatalf("LINK_FAIL=%q: dead vmess node still published", reason)
		}
		if s.tunnelUp {
			t.Fatalf("LINK_FAIL=%q: tunnelUp still true after refresh", reason)
		}
		if got := s.tunnelErr; got != reason {
			t.Fatalf("LINK_FAIL=%q: tunnelErr=%q, want %q", reason, got, reason)
		}
		// The direct nodes must survive: the deployment is still healthy.
		lines := simDecode(t, s)
		if len(lines) != 2 {
			t.Fatalf("LINK_FAIL=%q: got %d nodes, want 2 direct", reason, len(lines))
		}
		if !strings.HasPrefix(lines[0], "vless://") || !strings.HasPrefix(lines[1], "hysteria2://") {
			t.Fatalf("LINK_FAIL=%q: direct nodes wrong: %v", reason, lines)
		}
	}
}

func TestRefreshKeepsVmessWhenWarming(t *testing.T) {
	for _, reason := range []string{"", "warming", "WARMING", "something-unknown"} {
		t.Setenv("LINK_FAIL", reason)
		s := tunnelBoot(t, map[string]string{
			"TUNNEL_ENABLE": "1",
			"PUBLIC_HOST":   "sim-aaa.trycloudflare.com",
		})
		if !hasVmess(t, s) {
			t.Fatalf("LINK_FAIL=%q: vmess node wrongly suppressed", reason)
		}
		if !s.tunnelUp {
			t.Fatalf("LINK_FAIL=%q: tunnelUp wrongly cleared", reason)
		}
	}
}

// Death at different times: the connector dies after several healthy
// refreshes, and the very next refresh must drop the node -- not the one
// after, and not never.
func TestRefreshDropsDeadVmessAfterHealthyRefreshes(t *testing.T) {
	s := tunnelBoot(t, map[string]string{
		"TUNNEL_ENABLE": "1",
		"PUBLIC_HOST":   "sim-aaa.trycloudflare.com",
	})
	for i := 0; i < 3; i++ {
		if !hasVmess(t, s) {
			t.Fatalf("refresh %d: vmess node missing while healthy", i)
		}
	}
	t.Setenv("LINK_FAIL", "stopped")
	if hasVmess(t, s) {
		t.Fatalf("first refresh after death still published the node")
	}
}

// Recovery: the connector comes back and the host clears LINK_FAIL, and the
// next refresh re-adopts the domain and publishes the node again -- without
// a restart.
func TestRefreshRecoversVmessWhenLinkReturns(t *testing.T) {
	s := tunnelBoot(t, map[string]string{
		"TUNNEL_ENABLE": "1",
		"PUBLIC_HOST":   "sim-aaa.trycloudflare.com",
	})
	t.Setenv("LINK_FAIL", "stopped")
	if hasVmess(t, s) {
		t.Fatalf("dead vmess node still published")
	}
	t.Setenv("LINK_FAIL", "")
	if !hasVmess(t, s) {
		t.Fatalf("vmess node did not return after LINK_FAIL cleared")
	}
	if !s.tunnelUp {
		t.Fatalf("tunnelUp did not return after LINK_FAIL cleared")
	}
}

// A death that arrives while the tunnel is off changes nothing: no vmess
// node exists to suppress, and the direct nodes are untouched.
func TestRefreshDeadLinkWithTunnelOffIsNoop(t *testing.T) {
	s := simBoot(t, nil)
	t.Setenv("LINK_FAIL", "cpu")
	lines := simDecode(t, s)
	if len(lines) != 2 {
		t.Fatalf("tunnel-off + LINK_FAIL=cpu: got %d nodes, want 2", len(lines))
	}
}

// --- M1 (Driftline): no access/error log files ---------------------------
//
// The cover logs minimally to the console (startup + periodic status
// counts) and writes no per-request log file, so nothing on disk can name
// a route or a token. initConfig still creates the state directory, and
// serving cover requests creates no log files in it.
func TestNoAccessLogAfterInitConfig(t *testing.T) {
	s := simBoot(t, nil)
	if s.runtimeDir == "" {
		t.Fatalf("runtimeDir is empty after initConfig")
	}
	if _, err := os.Stat(s.runtimeDir); err != nil {
		t.Fatalf("state directory missing after initConfig: %v", err)
	}
	for _, target := range []string{"/", "/api/status", "/nope"} {
		_ = respondTo(t, s, "GET", target, "example.com")
	}
	for _, name := range []string{"access.log", "access.log.1", "error.log"} {
		if _, err := os.Stat(filepath.Join(s.runtimeDir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s exists in the state directory", name)
		}
	}
}

// --- M9: findFreePort must fail loudly when the range is exhausted ------

func TestFindFreePortExhausted(t *testing.T) {
	// Occupy a whole range, then ask for a port in it. The range must be
	// chosen dynamically: a fixed range flakes on shared CI runners when
	// another process already holds one of its ports (Build runtime #25,
	// aarch64: 50102 already in use). Scan for three consecutive ports we
	// can actually hold; a collision just moves the scan on.
	acquire := func() (int, []net.Listener) {
		for base := 40000; base+3 <= 60000; base += 3 {
			var held []net.Listener
			for p := base; p < base+3; p++ {
				ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
				if err != nil {
					for _, h := range held {
						_ = h.Close()
					}
					held = nil
					break
				}
				held = append(held, ln)
			}
			if len(held) == 3 {
				return base, held
			}
		}
		t.Fatalf("no three consecutive free ports in 40000-60000")
		return 0, nil
	}

	// Retry the whole scenario if another process grabs the freed middle
	// port before findFreePort probes it; exhaustion itself is stable
	// while all three listeners are held.
	for attempt := 0; attempt < 20; attempt++ {
		base, held := acquire()
		closeHeld := func() {
			for _, ln := range held {
				if ln != nil {
					_ = ln.Close()
				}
			}
		}
		if port, err := findFreePort(base, base+3, nil); err == nil {
			closeHeld()
			t.Fatalf("exhausted range returned port %d with no error", port)
		} else if !strings.Contains(err.Error(), fmt.Sprint(base)) {
			closeHeld()
			t.Fatalf("error %q does not name the range", err)
		}

		// One port free in the middle of the range: it must be the one returned.
		_ = held[1].Close()
		held[1] = nil
		port, err := findFreePort(base, base+3, nil)
		if err != nil || port != base+1 {
			closeHeld()
			continue
		}

		// The avoid map still applies.
		if port, err := findFreePort(base, base+3, map[int]bool{base + 1: true}); err == nil {
			closeHeld()
			t.Fatalf("avoided the only free port but got %d", port)
		}
		closeHeld()
		return
	}
	t.Fatalf("middle port kept being grabbed by another process")
}

// Loopback worker ports come from a wide random high range, not the
// old fixed 18800/19000 blocks an operator could recognise across
// deployments; the two workers never share a port or the main port.
func TestInitConfigLoopbackPortsRandomRange(t *testing.T) {
	base := tempDirRetry(t)
	for k, v := range map[string]string{
		"SERVER_IP":   simIP,
		"SERVER_PORT": "10385",
		"UUID":        simUUID,
		"EXPORT_FILE": "0",
	} {
		t.Setenv(k, v)
	}
	s := &runtimeState{envOverrides: make(map[string]string)}
	s.baseDir = base
	if err := s.initConfig(); err != nil {
		t.Fatalf("initConfig: %v", err)
	}
	lo, hi := ephemeralPortRange()
	// The REALITY inbound is inject-only since the overlay: it
	// binds no loopback port at all, so inRealPort stays 0. Only
	// the relay (argo) worker still takes a random ephemeral port.
	if s.inRealPort != 0 {
		t.Fatalf("inRealPort = %d, want 0 (inject-only, no loopback bind)", s.inRealPort)
	}
	if s.argoPort < lo || s.argoPort >= hi {
		t.Fatalf("argoPort = %d, want OS ephemeral range %d-%d", s.argoPort, lo, hi-1)
	}
	if s.argoPort == 10385 {
		t.Fatalf("argoPort collides with the main port")
	}
}

// --- M10: TLS/UDP ports are clamped to 1-65535 ----------------------------

func TestPortClamp(t *testing.T) {
	cases := []struct {
		tls, udp          string
		wantReal, wantHy2 int
	}{
		{"70000", "99999", 65535, 65535}, // above the range: clamped, not accepted
		{"65535", "65535", 65535, 65535}, // the top edge itself
		{"65536", "65536", 65535, 65535}, // one past the top
		{"443", "8443", 443, 8443},       // ordinary values pass through
		{"0", "0", 10385, 10385},         // zero still means "unset"
		{"-5", "-5", 10385, 10385},       // negative still means "unset"
		{"abc", "abc", 10385, 10385},     // unparsable still means "unset"
		{"", "", 10385, 10385},           // empty still means "unset"
	}
	for _, tc := range cases {
		s := simBoot(t, map[string]string{"TLS_PORT": tc.tls, "UDP_PORT": tc.udp})
		if s.realityPort != tc.wantReal || s.hy2Port != tc.wantHy2 {
			t.Errorf("TLS_PORT=%q UDP_PORT=%q: reality=%d hy2=%d, want %d/%d",
				tc.tls, tc.udp, s.realityPort, s.hy2Port, tc.wantReal, tc.wantHy2)
		}
	}
}

// --- L16: DEBUG_LOG=1 sealed in .c7 must enable debug logging ------------

func TestDebugEnabledReadsSealedConfig(t *testing.T) {
	old := app.envOverrides
	defer func() { app.envOverrides = old }()

	// The process environment still counts.
	t.Setenv("DEBUG_LOG", "1")
	if !debugEnabled() {
		t.Fatalf("DEBUG_LOG=1 in the process environment did not enable debug")
	}
	t.Setenv("DEBUG_LOG", "")
	if debugEnabled() {
		t.Fatalf("DEBUG_LOG empty still enabled debug")
	}

	// The sealed config (.c7 lands in envOverrides) is the case that was
	// broken: buildEnv never saw it.
	app.envOverrides = map[string]string{"DEBUG_LOG": "1"}
	if !debugEnabled() {
		t.Fatalf("DEBUG_LOG=1 in envOverrides did not enable debug")
	}
	for _, v := range []string{"true", "yes", "on", " TRUE "} {
		app.envOverrides = map[string]string{"DEBUG_LOG": v}
		if !debugEnabled() {
			t.Fatalf("DEBUG_LOG=%q did not enable debug", v)
		}
	}
	for _, v := range []string{"0", "false", "no", "off", ""} {
		app.envOverrides = map[string]string{"DEBUG_LOG": v}
		if debugEnabled() {
			t.Fatalf("DEBUG_LOG=%q enabled debug", v)
		}
	}
}

// --- L17: environment UUIDs must be well-formed v4 ------------------------

func TestEnvUUIDShapeValidation(t *testing.T) {
	derived := uuidFromSeed("ip|" + simIP) // must NOT be used (fix6)

	valid := []string{
		"11111111-2222-4333-8444-555555555555", // simUUID
		"AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE", // upper case
		"aaaaaaaa-bbbb-4ccc-9ddd-eeeeeeeeeeee", // variant 9
		"aaaaaaaa-bbbb-4ccc-addd-eeeeeeeeeeee", // variant a
		"aaaaaaaa-bbbb-4ccc-bddd-eeeeeeeeeeee", // variant b
	}
	for _, v := range valid {
		s := simBoot(t, map[string]string{"UUID": v})
		if s.uuid != v {
			t.Errorf("valid UUID %q: got uuid %q", v, s.uuid)
		}
	}

	invalid := []string{
		"not-a-uuid",
		"12345678-1234-1234-1234-123456789abc",  // version 1, not 4
		"11111111-2222-3333-8444-555555555555",  // version 3
		"11111111-2222-4333-0444-555555555555",  // variant 0
		"11111111-2222-4333-c444-555555555555",  // variant c
		"11111111-2222-4333-8444-55555555555",   // one hex short
		"11111111-2222-4333-8444-5555555555555", // one hex long
		"111111112222-4333-8444-555555555555",   // dash in the wrong place
		"zzzzzzzz-2222-4333-8444-555555555555",  // non-hex
		"correcthorsebatterystaple",             // a password, not a UUID
	}
	for _, v := range invalid {
		s := simBoot(t, map[string]string{"UUID": v})
		if s.uuid == v {
			t.Errorf("invalid UUID %q was accepted verbatim", v)
		}
		if !isValidUUIDv4(s.uuid) || s.uuid == derived {
			t.Errorf("invalid UUID %q: fell back to %q, want fresh random v4 (not IP-derived)", v, s.uuid)
		}
	}
}

// The fallback is per-key: a bad UUID must not shadow a good PASSWORD.
func TestEnvUUIDInvalidFallsThroughToNextKey(t *testing.T) {
	const good = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	s := simBoot(t, map[string]string{"UUID": "not-a-uuid", "PASSWORD": good})
	if s.uuid != good {
		t.Fatalf("bad UUID shadowed a good PASSWORD: uuid=%q", s.uuid)
	}
}

// A stale invalid .c4 no longer wins: disk identity is
// shape-validated (bug-hunt6 team20) and an invalid stored
// UUID self-heals by derivation instead of reaching nodes.
func TestStaleInvalidUUIDOnDiskStillWins(t *testing.T) {
	base := tempDirRetry(t)
	boot := func(env map[string]string) *runtimeState {
		for k, v := range map[string]string{
			"SERVER_IP": simIP, "SERVER_PORT": "10385", "EXPORT_FILE": "0",
		} {
			t.Setenv(k, v)
		}
		for k, v := range env {
			t.Setenv(k, v)
		}
		s := &runtimeState{envOverrides: make(map[string]string)}
		s.baseDir = base
		if err := s.initConfig(); err != nil {
			t.Fatalf("initConfig: %v", err)
		}
		return s
	}
	// Seed .c4 with an invalid value, the way an old boot would have.
	boot(map[string]string{"UUID": "11111111-2222-4333-8444-555555555555"})
	idPath := filepath.Join(base, ".local", "state", ".c4")
	if err := writeSealedState(idPath, []byte("not-a-uuid\n")); err != nil {
		t.Fatalf("seed .c4: %v", err)
	}
	s2 := boot(map[string]string{"UUID": "also-not-a-uuid"})
	if s2.uuid == "not-a-uuid" || !isValidUUIDv4(s2.uuid) {
		t.Fatalf("stale invalid .c4 not self-healed: got %q", s2.uuid)
	}
	// Derived identity is stable across boots (same inputs).
	s3 := boot(map[string]string{"UUID": "also-not-a-uuid"})
	if s3.uuid != s2.uuid {
		t.Fatalf("derived uuid unstable: %q -> %q", s2.uuid, s3.uuid)
	}
}

// --- L21: LF-only request heads -------------------------------------------

func TestLFOnlyRequestHead(t *testing.T) {
	raw := "GET / HTTP/1.1\nHost: example.com\nUser-Agent: test\n\n"
	br := bufio.NewReader(bytes.NewReader([]byte(raw)))
	head, req, err := readRequestHead(br)
	if err != nil {
		t.Fatalf("LF-only head: %v", err)
	}
	if len(head) == 0 || req == nil {
		t.Fatalf("LF-only head returned no request")
	}
	if req.method != "GET" || req.path != "/" || req.headers["host"] != "example.com" {
		t.Fatalf("LF-only head parsed as %+v", req)
	}
	if req.headers["user-agent"] != "test" {
		t.Fatalf("LF-only header lost: %+v", req.headers)
	}

	// Through the router: an LF-only GET / is a 200, not a silent close.
	req2, err := parseRequestHead([]byte(raw))
	if err != nil {
		t.Fatalf("parse LF-only: %v", err)
	}
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s.respond(bw, req2, coverBody{}, false)
	_ = bw.Flush()
	if got := statusLine(buf.String()); !strings.Contains(got, " 200 ") {
		t.Fatalf("LF-only GET / = %q, want 200", got)
	}
}

func TestRequestHeadLineEndings(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string // expected Host value
	}{
		{"crlf", "GET / HTTP/1.1\r\nHost: a.example\r\n\r\n", "a.example"},
		{"lf-only", "GET / HTTP/1.1\nHost: a.example\n\n", "a.example"},
		{"mixed", "GET / HTTP/1.1\r\nHost: a.example\n\n", "a.example"},
		{"lf-then-crlf", "GET / HTTP/1.1\nHost: a.example\r\n\r\n", "a.example"},
	}
	for _, tc := range cases {
		br := bufio.NewReader(bytes.NewReader([]byte(tc.raw)))
		_, req, err := readRequestHead(br)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if req.headers["host"] != tc.want {
			t.Errorf("%s: host=%q, want %q", tc.name, req.headers["host"], tc.want)
		}
	}

	// A lone CR inside a header value is rejected outright: it is the
	// classic response-splitting shape, and the Driftline parser does
	// not normalise it into a value another parser might split on.
	br := bufio.NewReader(bytes.NewReader([]byte(
		"GET / HTTP/1.1\r\nX-Test: a\rb\r\nHost: a.example\r\n\r\n")))
	if _, _, err := readRequestHead(br); err == nil {
		t.Fatalf("lone-CR value was accepted")
	}
}

// --- L19 (Driftline): no index redirects ----------------------------------
//
// /index.html and friends are unknown routes: the app 404, with or
// without a Host, and never a Location. A Host-less HTTP/1.1 request is
// rejected at parse before routing.
func TestIndexPathsAreApp404Variants(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc", runtimeDir: tempDirRetry(t)}
	for _, path := range []string{"/index.html", "/home/index.html", "/home/"} {
		resp := respondTo(t, s, "GET", path, "example.com")
		if got := statusLine(resp); !strings.Contains(got, " 404 ") {
			t.Fatalf("GET %s = %q, want app 404", path, got)
		}
		if strings.Contains(resp, "Location:") {
			t.Fatalf("GET %s carried a Location:\n%s", path, resp)
		}
		raw := "GET " + path + " HTTP/1.1\r\n\r\n"
		if _, err := parseRequestHead([]byte(raw)); err == nil {
			t.Fatalf("Host-less GET %s parsed, want rejection", path)
		}
	}
}

// --- L13: damaged sealed state is damage, not plaintext -------------------

func TestReadStateFileDamagedSealed(t *testing.T) {
	dir := tempDirRetry(t)
	path := filepath.Join(dir, ".c4")

	// Valid sealed: still reads.
	if err := writeSealedState(path, []byte("hello\n")); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if got, ok := readStateFile(path); !ok || string(got) != "hello\n" {
		t.Fatalf("valid sealed: got %q, ok=%v", got, ok)
	}

	// The cases below damage the fragment file itself, so clear the
	// store first: with a store entry present it is authoritative
	// and the fragment is dead weight (store-merge generation rule).
	// Clearing means removing the backup copy too: a missing main
	// with a live .bak is a deletion accident loadStore restores
	// from, not a reset (apocalypse R007 semantics).
	clearStore := func() {
		for _, name := range []string{storeFileName, storeFileName + ".bak"} {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
				t.Fatalf("clear store: %v", err)
			}
		}
	}
	clearStore()

	// Prefix + invalid base64: damaged, not plaintext. Must report false
	// AND leave the bytes alone (no "wash" into a sealed-looking file).
	bad := []byte("enc:v2:AAAA-not-valid-base64-!!!!")
	if err := os.WriteFile(path, bad, 0600); err != nil {
		t.Fatalf("seed bad: %v", err)
	}
	if got, ok := readStateFile(path); ok {
		t.Fatalf("damaged sealed read as ok: %q", got)
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(bad) {
		t.Fatalf("damaged file was rewritten: %q", after)
	}

	// Prefix + valid base64 + bad tag (tampered ciphertext): same verdict.
	sealed, _ := sealState([]byte("value"))
	tampered := []byte(string(sealed))
	tampered[len(tampered)-3] ^= 0x01
	if err := os.WriteFile(path, tampered, 0600); err != nil {
		t.Fatalf("seed tampered: %v", err)
	}
	if got, ok := readStateFile(path); ok {
		t.Fatalf("tampered sealed read as ok: %q", got)
	}
	after, _ = os.ReadFile(path)
	if string(after) != string(tampered) {
		t.Fatalf("tampered file was rewritten")
	}

	// Truncated sealed body: same verdict.
	if err := os.WriteFile(path, []byte("enc:v2:AAAA"), 0600); err != nil {
		t.Fatalf("seed truncated: %v", err)
	}
	if _, ok := readStateFile(path); ok {
		t.Fatalf("truncated sealed read as ok")
	}

	// A damaged STORE entry is damage too, and must not resurrect
	// a stale fragment beside it.
	sealStoreEntry(t, dir, ".c4", []byte("hello\n"))
	setStoreEntryEncoded(t, dir, ".c4",
		base64.StdEncoding.EncodeToString([]byte("enc:v2:AAAA")))
	if err := os.WriteFile(path, []byte("12345678-1234-4333-8444-123456789abc\n"), 0600); err != nil {
		t.Fatalf("seed stale fragment: %v", err)
	}
	if got, ok := readStateFile(path); ok {
		t.Fatalf("damaged store entry read as ok: %q", got)
	}
	clearStore()

	// Plaintext still migrates (the upgrade path L13 must not break).
	plain := []byte("12345678-1234-4333-8444-123456789abc\n")
	if err := os.WriteFile(path, plain, 0600); err != nil {
		t.Fatalf("seed plain: %v", err)
	}
	if got, ok := readStateFile(path); !ok || string(got) != string(plain) {
		t.Fatalf("plaintext: got %q, ok=%v", got, ok)
	}
	// Migration lands in the store; the fragment is removed.
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("plaintext fragment still on disk after migration (err=%v)", err)
	}
	if got, ok := unsealState(storeEntryBlob(t, dir, ".c4")); !ok || string(got) != string(plain) {
		t.Fatalf("migrated entry does not unseal to the plaintext: ok=%v got=%q", ok, got)
	}
	clearStore()

	// Empty file: still the old behaviour (empty plaintext, ok).
	if err := os.WriteFile(path, []byte{}, 0600); err != nil {
		t.Fatalf("seed empty: %v", err)
	}
	if got, ok := readStateFile(path); !ok || len(got) != 0 {
		t.Fatalf("empty file: got %q, ok=%v", got, ok)
	}
}

// --- L12: certificates self-heal ------------------------------------------

func TestCertSelfHealMatrix(t *testing.T) {
	boot := func() (*runtimeState, string) {
		s := simBoot(t, nil)
		return s, filepath.Join(s.baseDir, ".local", "state")
	}
	// (a) A healthy pair is untouched: same pin, same bytes.
	s, dir := boot()
	pin0 := s.certPin
	// Compare the cert/key entries only: other entries may be
	// re-sealed (fresh nonce) by a boot without the pair changing.
	cert0 := loadStore(dir).Entries["arena-cert"]
	key0 := loadStore(dir).Entries["arena-key"]
	s2 := rebootState(s)
	if err := s2.ensureKeysAndCerts(); err != nil {
		t.Fatalf("healthy re-ensure: %v", err)
	}
	if s2.certPin != pin0 {
		t.Fatalf("healthy pair: pin changed %q -> %q", pin0, s2.certPin)
	}
	if loadStore(dir).Entries["arena-cert"] != cert0 || loadStore(dir).Entries["arena-key"] != key0 {
		t.Fatalf("healthy pair was rewritten")
	}

	// (b) Truncated key (empty value in the store): regenerated,
	// pin changes, pair valid.
	sealStoreEntry(t, dir, ".c2", []byte{})
	s3 := rebootState(s)
	if err := s3.ensureKeysAndCerts(); err != nil {
		t.Fatalf("truncated key re-ensure: %v", err)
	}
	if s3.certPin == "" || s3.certPin == pin0 {
		t.Fatalf("truncated key: pin=%q (was %q), expected a new pin", s3.certPin, pin0)
	}
	if _, err := tls.X509KeyPair(mustReadState(t, filepath.Join(dir, ".c1")), mustReadState(t, filepath.Join(dir, ".c2"))); err != nil {
		t.Fatalf("regenerated pair after truncated key does not parse: %v", err)
	}

	// (c) Corrupted certificate (sealed bytes flipped): regenerated.
	s4, dir4 := boot()
	pin4 := s4.certPin
	raw := storeEntryBlob(t, dir4, ".c1")
	raw[len(raw)-3] ^= 0x01
	setStoreEntryEncoded(t, dir4, ".c1", base64.StdEncoding.EncodeToString(raw))
	// Double damage: with the backup intact loadStore restores the
	// original pair (identity preserved); regeneration is the
	// no-usable-backup path this case exercises.
	if err := os.Remove(filepath.Join(dir4, storeFileName+".bak")); err != nil {
		t.Fatalf("remove backup: %v", err)
	}
	s5 := rebootState(s4)
	if err := s5.ensureKeysAndCerts(); err != nil {
		t.Fatalf("corrupted cert re-ensure: %v", err)
	}
	if s5.certPin == "" || s5.certPin == pin4 {
		t.Fatalf("corrupted cert: pin=%q (was %q), expected a new pin", s5.certPin, pin4)
	}
	if _, err := tls.X509KeyPair(mustReadState(t, filepath.Join(dir4, ".c1")), mustReadState(t, filepath.Join(dir4, ".c2"))); err != nil {
		t.Fatalf("regenerated pair after corrupted cert does not parse: %v", err)
	}

	// (d) Mismatched pair: a valid cert from one boot, a valid key from
	// another. Both parse alone; together they must be rejected and the
	// pair regenerated.
	_, dirA := boot()
	sB, dirB := boot()
	certA := storeEntryBlob(t, dirA, ".c1")
	setStoreEntryEncoded(t, dirB, ".c1", base64.StdEncoding.EncodeToString(certA))
	s6 := rebootState(sB)
	if err := s6.ensureKeysAndCerts(); err != nil {
		t.Fatalf("mismatched pair re-ensure: %v", err)
	}
	if s6.certPin == sB.certPin {
		t.Fatalf("mismatched pair: pin unchanged, pair was not regenerated")
	}
	if _, err := tls.X509KeyPair(mustReadState(t, filepath.Join(dirB, ".c1")), mustReadState(t, filepath.Join(dirB, ".c2"))); err != nil {
		t.Fatalf("regenerated pair after mismatch does not parse: %v", err)
	}

	// (e) Missing key file: regenerated.
	s7, _ := boot()
	pin7 := s7.certPin
	removeStoreEntries(t, s7.baseDir, ".c2")
	s8 := rebootState(s7)
	if err := s8.ensureKeysAndCerts(); err != nil {
		t.Fatalf("missing key re-ensure: %v", err)
	}
	if s8.certPin == "" || s8.certPin == pin7 {
		t.Fatalf("missing key: pin=%q (was %q)", s8.certPin, pin7)
	}

	// (f) Plaintext (pre-seal) PEM pair: still accepted, not regenerated.
	s9, dir9 := boot()
	pin9 := s9.certPin
	certPEM, ok1 := readStateFile(filepath.Join(dir9, ".c1"))
	keyPEM, ok2 := readStateFile(filepath.Join(dir9, ".c2"))
	if !ok1 || !ok2 {
		t.Fatalf("read plaintext pair: %v %v", ok1, ok2)
	}
	// Pre-seal shape: plaintext fragments and no store entries.
	removeStoreEntries(t, s9.baseDir, ".c1", ".c2")
	if err := os.WriteFile(filepath.Join(dir9, ".c1"), certPEM, 0600); err != nil {
		t.Fatalf("write plain cert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir9, ".c2"), keyPEM, 0600); err != nil {
		t.Fatalf("write plain key: %v", err)
	}
	s10 := rebootState(s9)
	if err := s10.ensureKeysAndCerts(); err != nil {
		t.Fatalf("plaintext pair re-ensure: %v", err)
	}
	if s10.certPin != pin9 {
		t.Fatalf("plaintext pair: pin changed %q -> %q", pin9, s10.certPin)
	}
}

// rebootState returns a fresh state pointing at an existing state dir, the
// way a second boot sees it: same base, same runtime dir, same identity.
// A bare &runtimeState{} would leave runtimeDir empty and make statePath
// resolve against the working directory instead of the state dir.
func rebootState(src *runtimeState) *runtimeState {
	s := &runtimeState{envOverrides: make(map[string]string)}
	s.baseDir = src.baseDir
	s.runtimeDir = src.runtimeDir
	s.uuid = src.uuid
	return s
}

func mustReadState(t *testing.T, path string) []byte {
	t.Helper()
	raw, ok := readStateFile(path)
	if !ok {
		t.Fatalf("readStateFile(%s) failed", path)
	}
	return raw
}

// --- L18: stopCh under -race -----------------------------------------------

func TestStopChanNoRace(t *testing.T) {
	s := &runtimeState{envOverrides: make(map[string]string)}
	s.stopCh = make(chan struct{})

	done := make(chan struct{})
	// Readers: the exact pattern the notify/serve loops use.
	for i := 0; i < 4; i++ {
		go func() {
			for {
				select {
				case <-s.stopChan():
				case <-done:
					return
				default:
				}
			}
		}()
	}
	// Writer: close + nil + recreate, the way rt1/abortStart/rt0 do it.
	for i := 0; i < 200; i++ {
		s.mu.Lock()
		ch := s.stopCh
		if ch != nil {
			close(ch)
			s.stopCh = nil
		} else {
			s.stopCh = make(chan struct{})
		}
		s.mu.Unlock()
	}
	close(done)
}

// stopChan must return the current channel, and reflect a recreation.
func TestStopChanTracksRecreation(t *testing.T) {
	s := &runtimeState{envOverrides: make(map[string]string)}
	s.stopCh = make(chan struct{})
	first := s.stopChan()
	if first == nil {
		t.Fatalf("stopChan returned nil for a live channel")
	}
	s.mu.Lock()
	close(s.stopCh)
	s.stopCh = nil
	s.mu.Unlock()
	if got := s.stopChan(); got != nil {
		t.Fatalf("stopChan after close+nil = %v, want nil", got)
	}
	s.mu.Lock()
	s.stopCh = make(chan struct{})
	s.mu.Unlock()
	second := s.stopChan()
	if second == nil || second == first {
		t.Fatalf("stopChan after recreate did not return the new channel")
	}
}

// --- G1: an empty value in the env file or profile must not overwrite a
// value an earlier source already holds ---------------------------------
//
// A `.c7` line like `API_PATH=` (or a JSON profile entry `"API_PATH": ""`)
// used to write "" into envOverrides, wiping the launcher file's value
// out of the snapshot -- the core then fell back to the derived
// subscription path. A blank entry means "not set here", not "clear it".
func TestLoadProfileAndEnvFileSkipsEmptyValues(t *testing.T) {
	// JSON branch: empty and null entries must not overwrite, a real
	// entry still lands.
	s := &runtimeState{envOverrides: map[string]string{
		"API_PATH": "zhkarc",
		"GOOD":     "keep",
	}}
	s.baseDir = tempDirRetry(t)
	s.loadProfileAndEnvFile(`{"API_PATH": "", "GOOD": "", "NEW": "val", "NULLKEY": null}`)
	if got := s.envOverrides["API_PATH"]; got != "zhkarc" {
		t.Fatalf("JSON branch: API_PATH = %q, want %q (empty entry overwrote it)", got, "zhkarc")
	}
	if got := s.envOverrides["GOOD"]; got != "keep" {
		t.Fatalf("JSON branch: GOOD = %q, want %q (empty entry overwrote it)", got, "keep")
	}
	if got := s.envOverrides["NEW"]; got != "val" {
		t.Fatalf("JSON branch: NEW = %q, want %q", got, "val")
	}
	if _, ok := s.envOverrides["NULLKEY"]; ok {
		t.Fatalf("JSON branch: NULLKEY present, want absent (null must not invent a value)")
	}

	// Env-file branch: a blank line in the .c7 must not overwrite, a
	// real line still lands. (The file is re-sealed on disk by the load;
	// that happens in the temp dir, not in a real state dir.)
	base := tempDirRetry(t)
	if err := os.WriteFile(filepath.Join(base, ".c7"),
		[]byte("API_PATH=\nGOOD2=keep2\n# comment\n\n"), 0600); err != nil {
		t.Fatalf("writing test .c7: %v", err)
	}
	s2 := &runtimeState{envOverrides: map[string]string{"API_PATH": "zhkarc"}}
	s2.baseDir = base
	s2.loadProfileAndEnvFile("")
	if got := s2.envOverrides["API_PATH"]; got != "zhkarc" {
		t.Fatalf("env-file branch: API_PATH = %q, want %q (blank line overwrote it)", got, "zhkarc")
	}
	if got := s2.envOverrides["GOOD2"]; got != "keep2" {
		t.Fatalf("env-file branch: GOOD2 = %q, want %q", got, "keep2")
	}
}

// Lazy relay binding: a tunnel that is up but whose inbound has not
// been built yet must not publish the vmess node (the inbound cannot
// receive), and refresh without an engine must not claim the rebuild
// slot. Once the inbound is live the node appears. This is what keeps
// a warming-then-hard-failing tunnel from ever binding the loopback
// port inside the startup window.
func TestRefreshLazyArgoInbound(t *testing.T) {
	t.Setenv("LINK_FAIL", "")
	s := simBoot(t, map[string]string{
		"TUNNEL_ENABLE": "1",
		"PUBLIC_HOST":   "sim-aaa.trycloudflare.com",
	})
	s.tunnelUp = true
	s.argoDomain = "sim-aaa.trycloudflare.com"
	s.tunnelMode = "quick"
	if hasVmess(t, s) {
		t.Fatal("vmess published before the relay inbound is live")
	}
	if s.engineRebuildBusy {
		t.Fatal("rebuild slot claimed with no engine to rebuild")
	}
	s.argoInboundLive = true
	if !hasVmess(t, s) {
		t.Fatal("vmess missing once the relay inbound is live")
	}
	// The rebuild claim is single-flight.
	if !s.claimEngineRebuild() {
		t.Fatal("first rebuild claim refused")
	}
	if s.claimEngineRebuild() {
		t.Fatal("second concurrent rebuild claim granted")
	}
	s.mu.Lock()
	s.engineRebuildBusy = false
	s.mu.Unlock()
}
