package main

// Round 5A (cat-and-mouse): per-deployment surface variants for
// the error pages, front-door 400, on-disk file names, log
// prefix and egress probing. Same deployment: byte-stable, no
// differential. Different deployments: no shared face.

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func round5aEngine(salt string) *engine {
	e := testEngine()
	e.st.VariantSalt = salt
	return e
}

// restoreSiteLogPrefix puts the global log prefix back to the
// neutral default so other tests see a stable prefix.
func restoreSiteLogPrefix(t *testing.T) {
	t.Helper()
	for i := 0; i < 200; i++ {
		setLogVariant(fmt.Sprintf("restore-%d-0123456789abcdef", i))
		if currentLogPrefix() == "site" {
			return
		}
	}
	t.Fatal("no salt maps to the site log prefix")
}

func TestRound5A404VariantPerDeployment(t *testing.T) {
	pages := map[string]bool{}
	for i := 0; i < 12; i++ {
		e := round5aEngine(fmt.Sprintf("salt-%d-0123456789abcdef0123", i))
		page := e.notFoundPage()
		// Same deployment: identical bytes every render.
		if page != e.notFoundPage() {
			t.Fatal("404 page not stable within a deployment")
		}
		// No static form element: the login form is script-built.
		if strings.Contains(page, "<form") {
			t.Fatalf("404 page carries a static form element: %.200q", page)
		}
		for _, want := range []string{
			`createElement("form")`, `createElement("input")`,
			`.name="password"`, `.type="password"`, `+"/login"`,
			"getElementById",
		} {
			if !strings.Contains(page, want) {
				t.Fatalf("404 page missing login script piece %q", want)
			}
		}
		if strings.Contains(strings.ToLower(page), "driftline") {
			t.Fatal("404 page carries the brand name")
		}
		pages[page] = true
	}
	if len(pages) < 4 {
		t.Fatalf("404 pages barely vary across deployments: %d distinct of 12", len(pages))
	}
	// Handler level: every dead end in one deployment is the
	// same bytes, and the door is one of them.
	e := round5aEngine("handler-salt-0123456789abcdef")
	h := e.handler()
	get := func(path string) string {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = "198.51.100.1:1000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 404 {
			t.Fatalf("GET %s -> %d, want 404", path, rec.Code)
		}
		return rec.Body.String()
	}
	want := get("/definitely-not-here")
	if want != e.notFoundPage() {
		t.Fatal("handler 404 differs from engine 404 page")
	}
	for _, path := range []string{consoleBase, "/also-not-here", e.wsPath(0)} {
		if got := get(path); got != want {
			t.Fatalf("GET %s body differs from plain 404", path)
		}
	}
}

func TestRound5A400DateAndVariant(t *testing.T) {
	pages := map[string]bool{}
	for i := 0; i < 12; i++ {
		e := round5aEngine(fmt.Sprintf("salt-%d-0123456789abcdef0123", i))
		resp := e.badRequestResponse()
		head, body, ok := strings.Cut(resp, "\r\n\r\n")
		if !ok {
			t.Fatalf("400 response has no header terminator: %q", resp)
		}
		lines := strings.Split(head, "\r\n")
		if lines[0] != "HTTP/1.1 400 Bad Request" {
			t.Fatalf("400 status line %q", lines[0])
		}
		hdr := map[string]string{}
		for _, line := range lines[1:] {
			k, v, _ := strings.Cut(line, ": ")
			hdr[k] = v
		}
		// Date present and parseable, like an ordinary server.
		if _, err := http.ParseTime(hdr["Date"]); err != nil {
			t.Fatalf("400 Date header %q unparseable: %v", hdr["Date"], err)
		}
		if hdr["Content-Type"] != "text/html; charset=utf-8" ||
			hdr["X-Content-Type-Options"] != "nosniff" ||
			hdr["Connection"] != "close" {
			t.Fatalf("400 header set drifted: %v", hdr)
		}
		if n, err := strconv.Atoi(hdr["Content-Length"]); err != nil || n != len(body) {
			t.Fatalf("400 Content-Length %q vs body %d bytes", hdr["Content-Length"], len(body))
		}
		if strings.Contains(strings.ToLower(body), "driftline") {
			t.Fatal("400 page carries the brand name")
		}
		pages[body] = true
	}
	if len(pages) < 4 {
		t.Fatalf("400 pages barely vary across deployments: %d distinct of 12", len(pages))
	}

	// Wire level: garbage at the front door gets the dated 400.
	t.Setenv("STATE_DIR", t.TempDir())
	e := round5aEngine("front-salt-0123456789abcdef00")
	e.port = freePort()
	e.realityPort = freePort()
	if err := e.startFront(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		e.mu.Lock()
		fln := e.frontLn
		e.mu.Unlock()
		if fln != nil {
			_ = fln.Close()
		}
	}()
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(e.port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "\x00\x01\x02garbage\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	raw, _ := io.ReadAll(c)
	resp := string(raw)
	if !strings.Contains(resp, "400 Bad Request") || !strings.Contains(resp, "\r\nDate: ") {
		t.Fatalf("front-door garbage response lacks dated 400: %.300q", resp)
	}
	if !strings.Contains(resp, e.badRequestPage()) {
		t.Fatalf("front-door 400 body is not this deployment's variant: %.300q", resp)
	}
}

func TestRound5AStateSuffixMigration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	t.Setenv("UUID", "")
	defer restoreSiteLogPrefix(t)
	// Identity under the previous fixed name, salt already minted.
	st := &state{
		UUID: testUUID, PrivateKey: "priv", PublicKey: "pub",
		ShortID: "abcd1234", CertPEM: "cert", KeyPEM: "key",
		SubToken:    testToken,
		WSPaths:     [3]string{"/ws-aaaa1111", "/ws-bbbb2222", "/ws-cccc3333"},
		VariantSalt: "0123456789abcdef0123456789abcdef",
	}
	raw, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(dir, stateFileName), encodeBlob(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadState("www.microsoft.com")
	if err != nil || got.UUID != testUUID || got.PrivateKey != "priv" {
		t.Fatalf("migration load = %+v, %v", got, err)
	}
	want := variantFilePath("cache", "dat", (&engine{st: got}).fileSuffixFor("cache"))
	if _, err := os.Stat(want); err != nil {
		t.Fatalf("suffixed state file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, stateFileName)); !os.IsNotExist(err) {
		t.Fatal("previous fixed-name state file left behind")
	}
	// Reload: same file, identity stable, zero churn.
	before, _ := os.ReadFile(want)
	got2, err := loadState("www.microsoft.com")
	if err != nil || got2.UUID != testUUID || got2.VariantSalt != got.VariantSalt {
		t.Fatalf("reload changed identity: %+v, %v", got2, err)
	}
	after, _ := os.ReadFile(want)
	if string(before) != string(after) {
		t.Fatal("healthy reload churned the state file")
	}
	// Fresh install lands directly on a suffixed name.
	dir2 := t.TempDir()
	t.Setenv("STATE_DIR", dir2)
	fresh, err := loadState("www.microsoft.com")
	if err != nil || fresh.UUID == "" {
		t.Fatalf("fresh load = %+v, %v", fresh, err)
	}
	files := listVariantFiles("cache", "dat")
	if len(files) != 1 || filepath.Base(files[0]) != filepath.Base(fresh.stateFilePath()) {
		t.Fatalf("fresh state files = %v", files)
	}
	if _, err := os.Stat(filepath.Join(dir2, stateFileName)); !os.IsNotExist(err) {
		t.Fatal("fresh install wrote the previous fixed name")
	}
}

func TestRound5ADamagedVariantStatePreserved(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	t.Setenv("UUID", "")
	defer restoreSiteLogPrefix(t)
	damaged := filepath.Join(dir, "cache-abcdef.dat")
	if err := os.WriteFile(damaged, []byte("not a blob at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadState("www.microsoft.com")
	if err != nil || got.UUID == "" {
		t.Fatalf("load after damage = %+v, %v", got, err)
	}
	entries, _ := os.ReadDir(dir)
	var bad, live int
	for _, en := range entries {
		if strings.HasPrefix(en.Name(), "cache-abcdef.dat.bad-") {
			bad++
		}
		if strings.HasPrefix(en.Name(), "cache-") && strings.HasSuffix(en.Name(), ".dat") {
			live++
		}
	}
	if bad != 1 {
		t.Fatalf("damaged variant file not preserved as .bad: %v", entries)
	}
	if live != 1 {
		t.Fatalf("expected exactly one live suffixed state file, got %d", live)
	}
}

func TestRound5ANotesSuffixAndCleanup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e := round5aEngine("notes-salt-0123456789abcdef000")
	// Stale previous-generation notes must not linger.
	if err := os.WriteFile(filepath.Join(dir, nodesFileName), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes-000000.dat"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.publishNodes()
	if _, err := os.Stat(e.notesPath()); err != nil {
		t.Fatalf("suffixed notes file missing: %v", err)
	}
	if !strings.HasPrefix(e.notesFileName(), "notes-") || !strings.HasSuffix(e.notesFileName(), ".dat") {
		t.Fatalf("notes file name %q not suffixed", e.notesFileName())
	}
	for _, stale := range []string{nodesFileName, "notes-000000.dat"} {
		if _, err := os.Stat(filepath.Join(dir, stale)); !os.IsNotExist(err) {
			t.Fatalf("stale notes file %s left behind", stale)
		}
	}
}

func TestRound5ALogPrefixVariant(t *testing.T) {
	defer restoreSiteLogPrefix(t)
	// Find a salt whose prefix is not the neutral default.
	prefix := ""
	for i := 0; i < 200 && prefix == ""; i++ {
		setLogVariant(fmt.Sprintf("log-%d-0123456789abcdef", i))
		if currentLogPrefix() != "site" {
			prefix = currentLogPrefix()
		}
	}
	if prefix == "" {
		t.Fatal("log prefix never varies")
	}
	uniq := fmt.Sprintf("round5a-%d", time.Now().UnixNano())
	logf("site: %s", uniq)
	if !logRingHas(prefix + ": " + uniq) {
		t.Fatalf("log line missing variant prefix %q", prefix)
	}
	if logRingHas("site: " + uniq) {
		t.Fatal("log line kept the placeholder prefix")
	}
	// debug: lines are not rewritten.
	t.Setenv("SIMPLE_DEBUG", "1")
	uniq2 := fmt.Sprintf("round5a-debug-%d", time.Now().UnixNano())
	debugf("%s", uniq2)
	if !logRingHas("debug: " + uniq2) {
		t.Fatal("debug line lost its prefix")
	}
	if logRingHas(prefix + ": " + uniq2) {
		t.Fatal("debug line got the variant prefix")
	}
}

func TestRound5AManualHostSkipsEgress(t *testing.T) {
	// A confirmed manual (or panel) host means no egress lookup
	// is launched at startup: needEgress stays false.
	for _, env := range []map[string]string{
		{"NODE_HOST": "198.51.100.7"},
		{"SERVER_IP": "203.0.113.9"},
	} {
		if _, _, need := detectNodeHost(envOf(env)); need {
			t.Fatalf("detectNodeHost(%v) needEgress=true with confirmed host", env)
		}
	}
	if _, _, need := detectNodeHost(envOf(map[string]string{})); !need {
		t.Fatal("detectNodeHost(empty) needEgress=false, want true")
	}
	// And a probe that finds a manual host already in place
	// stops without touching it, even with endpoints configured.
	t.Setenv("STATE_DIR", t.TempDir())
	t.Setenv("IP_LOOKUP_ENDPOINTS", "https://example.invalid/ip")
	e := round5aEngine("manual-salt-0123456789abcdef0")
	e.nodeHost, e.hostSource = "198.51.100.7", "manual"
	e.resolveEgress(0)
	if e.nodeHost != "198.51.100.7" || e.hostSource != "manual" {
		t.Fatalf("manual host overwritten: %q %q", e.nodeHost, e.hostSource)
	}
}

func TestRound5AEgressCacheOrderAndUA(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	oldUnit, oldRecheck := egressDelayUnit, egressRecheck
	egressDelayUnit, egressRecheck = 0, 0
	defer func() { egressDelayUnit, egressRecheck = oldUnit, oldRecheck }()

	// Endpoint order is a per-deployment permutation.
	eps := []string{"https://a.example", "https://b.example", "https://c.example", "https://d.example"}
	orders := map[string]bool{}
	for i := 0; i < 12; i++ {
		e := round5aEngine(fmt.Sprintf("salt-%d-0123456789abcdef0123", i))
		got := e.egressOrder(eps)
		if len(got) != len(eps) {
			t.Fatalf("egressOrder dropped endpoints: %v", got)
		}
		seen := map[string]bool{}
		for _, ep := range got {
			seen[ep] = true
		}
		if len(seen) != len(eps) {
			t.Fatalf("egressOrder not a permutation: %v", got)
		}
		orders[strings.Join(got, ",")] = true
		// Startup jitter stays inside 0-4 units (ready fast).
		if d := e.variantInt("egress-delay", 5); d < 0 || d > 4 {
			t.Fatalf("egress delay pick %d out of range", d)
		}
	}
	if len(orders) < 3 {
		t.Fatalf("egress endpoint order barely varies: %d distinct of 12", len(orders))
	}

	// Fresh cache is adopted, then the background recheck lands
	// and refreshes the persisted cache; the probe presents the
	// neutral outbound UA, never a browser costume.
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		_, _ = w.Write([]byte("203.0.113.99\n"))
	}))
	defer srv.Close()
	t.Setenv("IP_LOOKUP_ENDPOINTS", srv.URL)
	e := round5aEngine("egress-salt-0123456789abcdef00")
	e.nodeHost, e.hostSource, e.tunnelUp = "", "", false
	off := false
	e.saved.TunnelEnable = &off
	e.st.EgressCache, e.st.EgressAt = "203.0.113.10", time.Now().Unix()
	if ip, fresh := e.cachedEgress(); !fresh || ip != "203.0.113.10" {
		t.Fatalf("cachedEgress = %q, %v", ip, fresh)
	}
	e.resolveEgress(0)
	if e.nodeHost != "203.0.113.99" || e.hostSource != "egress" {
		t.Fatalf("egress recheck did not land: %q %q", e.nodeHost, e.hostSource)
	}
	if gotUA != e.outboundUA() || strings.Contains(gotUA, "Mozilla") {
		t.Fatalf("egress probe UA = %q, want %q", gotUA, e.outboundUA())
	}
	if e.st.EgressCache != "203.0.113.99" || e.st.EgressAt == 0 {
		t.Fatalf("egress cache not refreshed in state: %+v", e.st)
	}
	raw, err := os.ReadFile(e.st.stateFilePath())
	if err != nil {
		t.Fatalf("persisted state missing: %v", err)
	}
	plain, err := decodeBlob(raw)
	if err != nil {
		t.Fatal(err)
	}
	var back state
	if err := json.Unmarshal(plain, &back); err != nil || back.EgressCache != "203.0.113.99" {
		t.Fatalf("persisted egress cache = %+v, %v", back, err)
	}
	// A stale cache is not reused.
	e.st.EgressAt = time.Now().Add(-25 * time.Hour).Unix()
	if _, fresh := e.cachedEgress(); fresh {
		t.Fatal("stale egress cache reported fresh")
	}
}
