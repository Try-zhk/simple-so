// Simulation-only tests (added in the work copy, NOT in the reviewed tree).
// Fake UUID/IP/keys only. Exercises refreshSubscription + ensureKeysAndCerts
// through the real code paths.
package main

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const simUUID = "11111111-2222-4333-8444-555555555555"
const simIP = "203.0.113.10" // TEST-NET-3, documentation only

func simBoot(t *testing.T, env map[string]string) *runtimeState {
	t.Helper()
	base := tempDirRetry(t)
	for k, v := range map[string]string{
		"SERVER_IP":     simIP,
		"SERVER_PORT":   "10385",
		"UUID":          simUUID,
		"EXPORT_FILE":   "0", // no subscription file side effect
		"TUNNEL_ENABLE": "0", // reset: t.Setenv persists within one test fn,
		"PUBLIC_HOST":   "",  // so each boot must clear the previous case's
		"TUNNEL_SECRET": "",  // tunnel settings before applying `env`.
		"OFFLINE_MODE":  "",
		"TUNNEL_MODE":   "",
		"DISABLE_ARGO":  "",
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
	if err := s.ensureKeysAndCerts(); err != nil {
		t.Fatalf("ensureKeysAndCerts: %v", err)
	}
	s.serverIP = simIP
	return s
}

func simDecode(t *testing.T, s *runtimeState) []string {
	t.Helper()
	enc := s.refreshSubscription()
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		t.Fatalf("subscription base64 decode: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	t.Logf("decoded %d node(s):\n%s", len(lines), string(raw))
	return lines
}

func simParse(t *testing.T, line string) (scheme string, q url.Values, frag string) {
	t.Helper()
	u, err := url.Parse(line)
	if err != nil {
		t.Fatalf("parse %q: %v", line, err)
	}
	return u.Scheme, u.Query(), u.Fragment
}

func TestSimSubscriptionMatrix(t *testing.T) {
	// --- default ---
	s := simBoot(t, nil)
	lines := simDecode(t, s)
	if len(lines) != 2 {
		t.Fatalf("default: got %d nodes, want 2 (vless+hy2)", len(lines))
	}
	sch, q, _ := simParse(t, lines[0])
	if sch != "vless" {
		t.Fatalf("node0 scheme=%q want vless", sch)
	}
	if q.Get("pbk") != s.publicKey || q.Get("pbk") == "" {
		t.Fatalf("vless pbk mismatch: %q vs state %q", q.Get("pbk"), s.publicKey)
	}
	if q.Get("sid") != s.shortID || q.Get("sni") != "www.iij.ad.jp" {
		t.Fatalf("vless sid/sni: sid=%q sni=%q", q.Get("sid"), q.Get("sni"))
	}
	sch, q, _ = simParse(t, lines[1])
	if sch != "hysteria2" {
		t.Fatalf("node1 scheme=%q want hysteria2", sch)
	}
	t.Logf("default HY2 params: %v", q)
	// insecure=1 by default (operator choice); UDP_LAX=0 is pin-only.
	if q.Get("insecure") != "1" {
		t.Fatalf("default HY2 insecure=%q want 1", q.Get("insecure"))
	}
	if q.Get("pinSHA256") == "" {
		t.Fatalf("default HY2 missing pinSHA256")
	}
	if q.Get("obfs") != "" {
		t.Fatalf("default HY2 obfs=%q want empty", q.Get("obfs"))
	}
	if q.Get("sni") != "www.bing.com" || q.Get("alpn") != "h3" {
		t.Fatalf("default HY2 sni/alpn: %v", q)
	}

	// --- UDP_MASK=1 ---
	s2 := simBoot(t, map[string]string{"UDP_MASK": "1"})
	lines2 := simDecode(t, s2)
	_, q2, _ := simParse(t, lines2[1])
	t.Logf("UDP_MASK=1 HY2 params: %v", q2)
	if q2.Get("obfs") != "salamander" {
		t.Fatalf("UDP_MASK=1 obfs=%q want salamander", q2.Get("obfs"))
	}
	if q2.Get("obfs-password") == "" {
		t.Fatalf("UDP_MASK=1 missing obfs-password")
	}
	if q2.Get("obfs-password") != s2.hy2ObfsPwd {
		t.Fatalf("obfs-password %q != derived %q", q2.Get("obfs-password"), s2.hy2ObfsPwd)
	}
	if q2.Get("insecure") != "1" {
		t.Fatalf("UDP_MASK=1 insecure=%q want 1 (default)", q2.Get("insecure"))
	}

	// --- UDP_LAX=1 restores the old insecure default ---
	s2b := simBoot(t, map[string]string{"UDP_LAX": "1"})
	lines2b := simDecode(t, s2b)
	_, q2b, _ := simParse(t, lines2b[1])
	if q2b.Get("insecure") != "1" {
		t.Fatalf("UDP_LAX=1 insecure=%q want 1", q2b.Get("insecure"))
	}
	if q2b.Get("pinSHA256") == "" {
		t.Fatalf("UDP_LAX=1 missing pinSHA256")
	}

	// --- UDP_MASK=1 + UDP_LAX=0 (pin-only, like the 2026-11-27 build) ---
	s3 := simBoot(t, map[string]string{"UDP_MASK": "1", "UDP_LAX": "0"})
	lines3 := simDecode(t, s3)
	_, q3, _ := simParse(t, lines3[1])
	t.Logf("UDP_MASK=1 UDP_LAX=0 HY2 params: %v", q3)
	if q3.Get("insecure") != "" {
		t.Fatalf("UDP_LAX=0 insecure=%q want absent", q3.Get("insecure"))
	}
	if q3.Get("pinSHA256") == "" || q3.Get("obfs") != "salamander" {
		t.Fatalf("UDP_LAX=0 pin/obfs: %v", q3)
	}

	// --- UDP_LAX=0 alone ---
	s3b := simBoot(t, map[string]string{"UDP_LAX": "0"})
	lines3b := simDecode(t, s3b)
	_, q3b, _ := simParse(t, lines3b[1])
	if q3b.Get("insecure") != "" {
		t.Fatalf("UDP_LAX=0 alone insecure=%q want absent", q3b.Get("insecure"))
	}

	// --- tunnel on: vmess is the fallback, listed last ---
	s4 := simBoot(t, map[string]string{"TUNNEL_ENABLE": "1", "PUBLIC_HOST": "sim-aaa.trycloudflare.com"})
	s4.tunnelUp = true
	s4.argoInboundLive = true
	s4.argoDomain = "sim-aaa.trycloudflare.com"
	s4.tunnelMode = "quick"
	lines4 := simDecode(t, s4)
	if len(lines4) != 3 {
		t.Fatalf("tunnel-on: got %d nodes, want 3", len(lines4))
	}
	u4, err := url.Parse(lines4[2])
	if err != nil || u4.Scheme != "vmess" {
		t.Fatalf("node2 not vmess: %v %q", err, lines4[2])
	}
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(lines4[2], "vmess://"))
	var vm map[string]interface{}
	if err := json.Unmarshal(raw, &vm); err != nil {
		t.Fatalf("vmess json: %v", err)
	}
	t.Logf("vmess json: %v", vm)
	if vm["add"] == simIP {
		t.Fatalf("vmess add is the direct IP (must be edge/argo host)")
	}
	if vm["id"] != simUUID || vm["net"] != "ws" || vm["tls"] != "tls" || vm["sni"] != "sim-aaa.trycloudflare.com" {
		t.Fatalf("vmess fields wrong: %v", vm)
	}

	// --- tunnel off (default): no vmess ---
	s5 := simBoot(t, nil)
	if s5.disableArgo != true {
		t.Fatalf("default disableArgo=%v want true", s5.disableArgo)
	}
}

func TestSimStateDeletion(t *testing.T) {
	base := tempDirRetry(t)
	boot := func() *runtimeState {
		t.Setenv("SERVER_IP", simIP)
		t.Setenv("SERVER_PORT", "10385")
		t.Setenv("UUID", simUUID)
		t.Setenv("EXPORT_FILE", "0")
		s := &runtimeState{envOverrides: make(map[string]string)}
		s.baseDir = base
		if err := s.initConfig(); err != nil {
			t.Fatalf("initConfig: %v", err)
		}
		if err := s.ensureKeysAndCerts(); err != nil {
			t.Fatalf("ensureKeys: %v", err)
		}
		return s
	}
	// NOTE: t.Setenv inside a closure called twice in one test is fine
	// (same values), but TempDir state dir persists across boots.
	s1 := boot()
	uuid1, pbk1, sid1, spx1 := s1.uuid, s1.publicKey, s1.shortID, s1.spx
	t.Logf("boot1 uuid=%s pbk=%s sid=%s spx=%s", uuid1, pbk1, sid1, spx1)
	stateDir := filepath.Join(base, ".local", "state")
	entries, _ := os.ReadDir(stateDir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	t.Logf("state dir files: %v", names)

	// Delete .c5 (state.dat = REALITY keypair + sid + spx) only:
	// since the store merge that is removing its store entry.
	removeStoreEntries(t, base, ".c5")
	s2 := boot()
	t.Logf("after .c5 delete: uuid=%s pbk=%s sid=%s spx=%s", s2.uuid, s2.publicKey, s2.shortID, s2.spx)
	if s2.uuid != uuid1 {
		t.Fatalf("uuid changed after .c5 delete: %q -> %q", uuid1, s2.uuid)
	}
	if s2.publicKey == pbk1 {
		t.Fatalf("pbk UNCHANGED after .c5 delete (expected new keypair)")
	}
	// sid/spx rotate with the keypair now: they are derived from the
	// REALITY private key, not the UUID, so a fresh .c5 mints fresh ones
	// alongside the fresh pbk. The subscription changes wholesale on a
	// .c5 delete anyway (new pbk, new path), so no client survives it
	// with a stale address regardless.
	if s2.shortID == sid1 || s2.spx == spx1 {
		t.Fatalf("sid/spx UNCHANGED after .c5 delete: %q/%q (expected a fresh keypair to mint fresh ones)", sid1, spx1)
	}
	// HY2 node must be identical except nothing (uuid same, cert pin same
	// because .c1/.c2 untouched): compare full HY2 line.
	s1.serverIP, s2.serverIP = simIP, simIP
	l1 := simDecode(t, s1)
	l2 := simDecode(t, s2)
	if l1[1] != l2[1] {
		t.Fatalf("HY2 line changed after .c5 delete:\n%s\n%s", l1[1], l2[1])
	}
	if l1[0] == l2[0] {
		t.Fatalf("VLESS line UNCHANGED after .c5 delete (pbk should differ)")
	}

	// Delete .c4 (machine.id = UUID) only, keep .c5: UUID is env-pinned here
	// (UUID env wins), so it must stay. Then also test env-free derivation.
	removeStoreEntries(t, base, ".c4")
	s3 := boot()
	if s3.uuid != uuid1 {
		t.Fatalf("uuid changed after .c4 delete with UUID env set: %q", s3.uuid)
	}
	if s3.publicKey != s2.publicKey {
		t.Fatalf("pbk changed after .c4-only delete (c5 kept): %q -> %q", s2.publicKey, s3.publicKey)
	}

	// Wipe whole state dir, no UUID env: derived UUID from panel IP seed.
	_ = os.RemoveAll(stateDir)
	// (env UUID still set in this test process via t.Setenv, so use a fresh
	// sub-process-free check: unset is not possible with t.Setenv; instead
	// verify determinism by booting twice with UUID env cleared via
	// os.Unsetenv + fresh state objects.)
	_ = os.Unsetenv("UUID")
	bootNoEnv := func() *runtimeState {
		s := &runtimeState{envOverrides: make(map[string]string)}
		s.baseDir = base
		if err := s.initConfig(); err != nil {
			t.Fatalf("initConfig: %v", err)
		}
		if err := s.ensureKeysAndCerts(); err != nil {
			t.Fatalf("ensureKeys: %v", err)
		}
		return s
	}
	sa := bootNoEnv()
	_ = os.RemoveAll(stateDir)
	sb := bootNoEnv()
	t.Logf("no-UUID-env uuid: bootA=%s bootB=%s (same SERVER_IP=%s)", sa.uuid, sb.uuid, simIP)
	// fix6 (hunt7 P1-13): wiping state mints a NEW random
	// identity; same IP must not reproduce the old UUID
	// (it doubled as the HY2 password).
	if sa.uuid == sb.uuid {
		t.Fatalf("UUID deterministic across wipe with same panel IP: %q", sa.uuid)
	}
	if !isValidUUIDv4(sa.uuid) || !isValidUUIDv4(sb.uuid) {
		t.Fatalf("wiped-state uuids not valid v4: %q %q", sa.uuid, sb.uuid)
	}
	if sa.uuid == simUUID || sb.uuid == simUUID {
		t.Fatalf("random UUID equals the fake env UUID (should differ)")
	}
	// restore env UUID for any later test in this package run
	t.Setenv("UUID", simUUID)
}

// Manual ingress host/port (operator console): typed values outrank
// the detected egress address in every direct node and in the
// subscription URL; empty means detect as before.
func TestSimManualNodeHostPort(t *testing.T) {
	s := simBoot(t, map[string]string{
		"NODE_HOST": "198.51.100.7", // TEST-NET-2, ingress != egress
		"NODE_PORT": "23456",
		"AS_TAG":    "0",
	})
	lines := simDecode(t, s)
	if len(lines) != 2 {
		t.Fatalf("manual: got %d nodes, want 2", len(lines))
	}
	for _, line := range lines {
		if !strings.Contains(line, "@198.51.100.7:23456") {
			t.Fatalf("node does not carry manual host:port: %s", line)
		}
		if strings.Contains(line, simIP) {
			t.Fatalf("node still carries detected IP: %s", line)
		}
	}
	if link := s.subscriptionURL(); !strings.Contains(link, "http://198.51.100.7:23456/") {
		t.Fatalf("subscriptionURL = %q, want manual host:port", link)
	}
	if got := s.detectPublicIP(); got != "198.51.100.7" {
		t.Fatalf("detectPublicIP = %q, want manual host without probing", got)
	}

	// Hostname form and decoration stripping; garbage falls back.
	t.Setenv("NODE_HOST", "")
	t.Setenv("NODE_PORT", "")
	for raw, want := range map[string]string{
		"ingress.example.com":         "ingress.example.com",
		"https://198.51.100.7:9999/x": "198.51.100.7",
		"[2001:db8::1]:8443":          "2001:db8::1",
		"not a host!":                 "",
		"localhost":                   "",
		"":                            "",
	} {
		probe := &runtimeState{envOverrides: map[string]string{"NODE_HOST": raw}}
		if got := probe.manualNodeHost(); got != want {
			t.Fatalf("manualNodeHost(%q) = %q, want %q", raw, got, want)
		}
	}
	for raw, want := range map[string]int{"23456": 23456, "0": 0, "65536": 0, "abc": 0, "": 0} {
		probe := &runtimeState{envOverrides: map[string]string{"NODE_PORT": raw}}
		if got := probe.manualNodePort(); got != want {
			t.Fatalf("manualNodePort(%q) = %d, want %d", raw, got, want)
		}
	}

	// Console save: valid values persist, typos are rejected.
	t.Setenv("NODE_HOST", "")
	t.Setenv("NODE_PORT", "")
	st := adminTestState(t)
	if _, err := st.adminSave("secret", url.Values{
		"NODE_HOST": {"198.51.100.7"}, "NODE_PORT": {"23456"},
	}); err != nil {
		t.Fatalf("adminSave manual: %v", err)
	}
	if st.envOverrides["NODE_HOST"] != "198.51.100.7" || st.envOverrides["NODE_PORT"] != "23456" {
		t.Fatalf("overrides = %v", st.envOverrides)
	}
	if _, err := st.adminSave("secret", url.Values{"NODE_PORT": {"99999"}}); err == nil {
		t.Fatalf("adminSave accepted out-of-range NODE_PORT")
	}
	if _, err := st.adminSave("secret", url.Values{"NODE_HOST": {"not a host!"}}); err == nil {
		t.Fatalf("adminSave accepted invalid NODE_HOST")
	}
}
