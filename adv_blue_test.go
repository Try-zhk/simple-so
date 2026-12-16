// Blue-team round 1 tests: the red team's confirmed findings (R1-R3) must
// stay fixed, checked the way the red team checked them -- by recomputing
// from the public IP offline and comparing against what the deployment
// serves. Fake data only (TEST-NET-3 addresses, generated keys).
package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// oldUUIDPath is the pre-fix derivation the red team recomputed offline:
// HMAC(key=uuid+"|r|manifest", msg="p")[:16], with uuid = uuidFromSeed("ip|"+IP).
func oldUUIDPath(uuid string) string {
	mac := hmac.New(sha256.New, []byte(uuid+"|r|manifest"))
	mac.Write([]byte("p"))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

// oldSalt is the pre-fix landing-page marker: SHA-256(uuid|reality SNI)[:4].
func oldSalt(uuid, sni string) string {
	sum := sha256.Sum256([]byte(uuid + "|" + sni))
	return hex.EncodeToString(sum[:4])
}

// oldAssetVersion is the pre-fix ?v= value: SHA-256(SHA-256("site|"+uuid+"|"+sni) + "asset")[:4].
func oldAssetVersion(uuid, sni string) string {
	seed := sha256.Sum256([]byte("site|" + uuid + "|" + sni))
	sum := sha256.Sum256(append(seed[:], []byte("asset")...))
	return hex.EncodeToString(sum[:4])
}

// TestDerivedSubPathNotDerivableFromIP (R1+R2): the default subscription
// path must not be computable from the public IP. The red team's offline
// recomputation -- IP -> UUID -> path -- must fail, and the path must be
// stable across restarts of the same state directory.
func TestDerivedSubPathNotDerivableFromIP(t *testing.T) {
	base := tempDirRetry(t)
	boot := func() *runtimeState {
		t.Setenv("SERVER_IP", simIP)
		t.Setenv("SERVER_PORT", "10385")
		t.Setenv("UUID", "")
		t.Setenv("PASSWORD", "")
		t.Setenv("EXPORT_FILE", "0")
		st := &runtimeState{envOverrides: make(map[string]string)}
		st.baseDir = base
		if err := st.initConfig(); err != nil {
			t.Fatalf("initConfig: %v", err)
		}
		return st
	}
	t.Setenv("API_PATH", "")
	t.Setenv("API_PATH_SEED", "")

	first := boot()
	// fix6: identity is random per deployment, never derived
	// from the public IP (hunt7 P1-13: IP-derived UUID doubled
	// as the HY2 password, computable offline from IP:port).
	if !isValidUUIDv4(first.uuid) {
		t.Fatalf("uuid = %q, want valid v4", first.uuid)
	}
	if first.uuid == uuidFromSeed("ip|"+simIP) {
		t.Fatalf("uuid is IP-derived: %q", first.uuid)
	}
	if first.subPath != "zhkarc" {
		t.Fatalf("default subPath = %q, want fixed default", first.subPath)
	}
	if first.subPath == "" {
		t.Fatalf("default subPath is empty")
	}
	second := boot()
	if second.uuid != first.uuid {
		t.Fatalf("uuid moved across restart: %q -> %q", first.uuid, second.uuid)
	}
	if second.subPath != first.subPath {
		t.Fatalf("subPath moved across restart: %q -> %q", first.subPath, second.subPath)
	}
	if second.privateKey != first.privateKey {
		t.Fatalf("keypair moved across restart")
	}

	if got := respondTo(t, second, "GET", "/"+second.subPath, "example.com"); !strings.Contains(statusLine(got), " 503 ") && !strings.Contains(statusLine(got), " 200 ") {
		t.Fatalf("GET default path = %q, want 200 or 503 (not ready)", statusLine(got))
	}
	// Opt-in derived path still works.
	t.Setenv("API_PATH_SEED", "1")
	seededBoot := boot()
	if seededBoot.subPath == "zhkarc" || seededBoot.subPath == "" {
		t.Fatalf("API_PATH_SEED=1 subPath = %q, want derived", seededBoot.subPath)
	}
	t.Setenv("API_PATH_SEED", "0")
	plain := boot()
	if plain.subPath != "zhkarc" {
		t.Fatalf("API_PATH_SEED=0 subPath = %q, want zhkarc", plain.subPath)
	}
	t.Setenv("API_PATH_SEED", "")
	t.Setenv("API_PATH", "/custom-path")
	custom := boot()
	if custom.subPath != "custom-path" {
		t.Fatalf("API_PATH subPath = %q, want custom-path", custom.subPath)
	}
}

// TestSiteIdentityNotDerivableFromIP (R3, Driftline form): no served
// cover value may be predictable from the public IP -- the game page
// carries no salt/marker comment, no asset version and no per-deployment
// dates; two deployments serve the same game pages.
func TestSiteIdentityNotDerivableFromIP(t *testing.T) {
	s := simBoot(t, nil)
	uuid := s.uuid
	sni := s.realitySNI

	home := respBody(respondTo(t, s, "GET", "/", "example.com"))
	if strings.Contains(home, "<!--") {
		t.Fatalf("game page carries an HTML comment: %q", firstLineWith(home, "<!--"))
	}
	for _, derived := range []string{oldSalt(uuid, sni), oldAssetVersion(uuid, sni)} {
		if derived != "" && strings.Contains(home, derived) {
			t.Fatalf("game page carries IP-derived value %q", derived)
		}
	}
	other := simBoot(t, nil)
	otherHome := respBody(respondTo(t, other, "GET", "/", "example.com"))
	if home != otherHome {
		t.Fatalf("two deployments serve different game pages")
	}
	if s.status().AssetPack != other.status().AssetPack {
		t.Fatalf("asset pack differs across deployments")
	}
}

func firstLineWith(body, needle string) string {
	for _, line := range strings.Split(body, "\n") {
		if strings.Contains(line, needle) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// TestWriteResponseHeaderContract: every cover response carries the
// Driftline header set in order, Content-Length agreeing with the body,
// HEAD with headers only, and no validators.
func TestWriteResponseHeaderContract(t *testing.T) {
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	req := &requestHead{method: "GET", headers: map[string]string{}}
	_ = writeResponse(bw, req, 200, "text/html; charset=utf-8", []byte("hello"), nil, true)
	out := buf.String()
	lines := strings.Split(strings.Split(out, "\r\n\r\n")[0], "\r\n")
	wantOrder := []string{"HTTP/1.1 200 OK", "Server: Driftline/1.0", "Date: ",
		"Content-Type: text/html; charset=utf-8", "Content-Length: 5",
		"Cache-Control: no-cache", "X-Content-Type-Options: nosniff"}
	if len(lines) != len(wantOrder) {
		t.Fatalf("header lines = %v, want %d lines", lines, len(wantOrder))
	}
	for i, want := range wantOrder {
		if !strings.HasPrefix(lines[i], want) {
			t.Fatalf("header %d = %q, want prefix %q", i, lines[i], want)
		}
	}
	for _, banned := range []string{"ETag:", "Last-Modified:", "Alt-Svc:", "Accept-Ranges:"} {
		if strings.Contains(out, banned) {
			t.Fatalf("response carries %q:\n%s", banned, out)
		}
	}
	// HEAD: same Content-Length, no body. Closing: Connection: close.
	buf.Reset()
	bw = bufio.NewWriter(&buf)
	head := &requestHead{method: "HEAD", headers: map[string]string{}}
	_ = writeResponse(bw, head, 200, "text/html; charset=utf-8", []byte("hello"), nil, false)
	out = buf.String()
	if !strings.Contains(out, "Content-Length: 5") || respBody(out) != "" ||
		!strings.Contains(out, "Connection: close") {
		t.Fatalf("HEAD closing response wrong:\n%s", out)
	}
}

// TestSubPathSeededParsing covers the API_PATH_SEED values.
func TestSubPathSeededParsing(t *testing.T) {
	cases := map[string][2]bool{
		"":      {false, false},
		"1":     {true, true},
		"true":  {true, true},
		"yes":   {true, true},
		"on":    {true, true},
		"0":     {false, true},
		"false": {false, true},
		"no":    {false, true},
		"off":   {false, true},
	}
	for raw, want := range cases {
		if seeded, explicit := subPathSeeded(raw); seeded != want[0] || explicit != want[1] {
			t.Errorf("subPathSeeded(%q) = (%v, %v), want (%v, %v)", raw, seeded, explicit, want[0], want[1])
		}
	}
}
