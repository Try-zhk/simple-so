package main

// Regression pins for bug-fix7 group C (media/gallery/bot/
// leaderboard/presence/UDP/admission, hunt8 teams 04/08/09/
// 10/11). Behaviour, not source shape, except the overlay
// gate which only exists as generated source.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Panel double-key UDP_MASK=0 + HY2_OBFS=1: the overlay wrap
// gate must follow the canonical key, not close on the stale
// alias while the handler stays enabled. The gate no longer
// re-reads the environment in generated overlay source (that
// was the second derivation that disagreed); the ownership
// plan decides once from the canonical key and pushes the
// diversion boolean through udpDivertSink into the overlay's
// UDPGameEnabled. Pin both halves: the pushed boolean under
// the double key, and the overlay carrying no env gate.
func TestBugfix7CUDPAliasOverlayGate(t *testing.T) {
	var pushed []bool
	oldSink := udpDivertSink
	udpDivertSink = func(b bool) { pushed = append(pushed, b) }
	defer func() { udpDivertSink = oldSink }()

	// Canonical off wins over the stale alias: HY2 bound and
	// diverting, and the boolean the overlay receives is on.
	s := &runtimeState{envOverrides: map[string]string{
		"UDP_MASK": "0", "HY2_OBFS": "1"}}
	prov := s.buildUDPPlan(true, true)
	if got := s.settleUDPPlan(prov, true); got.owner != udpOwnerHY2Game || !got.divert {
		t.Fatalf("double-key plan owner=%s divert=%v, want hy2+game diverting",
			got.owner, got.divert)
	}
	if len(pushed) == 0 || !pushed[len(pushed)-1] {
		t.Fatalf("overlay divert pushes = %v, want last true", pushed)
	}
	if !s.udpGameEnabled() {
		t.Fatal("handler gate closed under UDP_MASK=0 + HY2_OBFS=1")
	}
	// The alias alone still means mask on: no diversion, and
	// the overlay is told so.
	s2 := &runtimeState{envOverrides: map[string]string{
		"HY2_OBFS": "1"}}
	prov2 := s2.buildUDPPlan(true, true)
	if got := s2.settleUDPPlan(prov2, true); got.owner != udpOwnerHY2Only || got.divert {
		t.Fatalf("alias-only plan owner=%s divert=%v, want hy2-only silent",
			got.owner, got.divert)
	}
	if pushed[len(pushed)-1] {
		t.Fatalf("overlay divert pushes = %v, want last false", pushed)
	}
	// Generated overlay: boolean sink only, no env re-read of
	// either spelling (a gate there could only disagree with
	// the plan the handler follows).
	raw, err := os.ReadFile("tools/make_overlay.py")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if !strings.Contains(src, "udpDivertSink = listener.UDPGameEnabled.Store") {
		t.Fatal("overlay glue does not wire the divert sink")
	}
	for _, envGate := range []string{
		`os.Getenv("UDP_MASK")`, `os.Getenv("HY2_OBFS")`,
		"func udpGameGateOpen()",
	} {
		if strings.Contains(src, envGate) {
			t.Fatalf("overlay still carries an env gate: %s", envGate)
		}
	}
}

// Gate-off DLG1 flood is bounded by the processing budget:
// past it, packets drop before gate/limiter/classify work.
func TestBugfix7CUDPProcessBudgetGateOff(t *testing.T) {
	udpGameLimiter.mu.Lock()
	savedCounts, savedTotal, savedWindow :=
		udpGameLimiter.counts, udpGameLimiter.total,
		udpGameLimiter.window
	udpGameLimiter.counts = map[string]int{}
	udpGameLimiter.total = 0
	udpGameLimiter.window = time.Now()
	udpGameLimiter.mu.Unlock()
	// Packed state is the budget; mirrors alone do not
	// reset it. Fresh epoch too: starting near a window
	// boundary rolled the count mid-flood on CI arm
	// (669 at the assert, budget still enforced).
	savedEpoch := udpGameLimiter.procEpoch
	udpGameLimiter.procEpoch = time.Now()
	udpGameLimiter.procState.Store(0)
	udpGameLimiter.procWindow.Store(0)
	udpGameLimiter.procCount.Store(0)
	defer func() {
		udpGameLimiter.mu.Lock()
		udpGameLimiter.counts, udpGameLimiter.total,
			udpGameLimiter.window =
			savedCounts, savedTotal, savedWindow
		udpGameLimiter.mu.Unlock()
		udpGameLimiter.procEpoch = savedEpoch
		udpGameLimiter.procState.Store(0)
		udpGameLimiter.procWindow.Store(0)
		udpGameLimiter.procCount.Store(0)
	}()
	s := &runtimeState{envOverrides: map[string]string{
		"UDP_GAME": "0"}}
	pkt := buildUDPGameRequest(udpGamePing, 1,
		[]byte{1, 2, 3, 4, 5, 6, 7, 8}, 64)
	addr := &net.UDPAddr{IP: net.ParseIP("198.51.100.7"),
		Port: 1234}
	for i := 0; i < udpGameProcessGlobal+500; i++ {
		if r := s.handleUDPGamePacket(pkt, addr); r != nil {
			t.Fatal("gate-off packet answered")
		}
	}
	if got := udpGameLimiter.procCount.Load(); got <=
		udpGameProcessGlobal {
		t.Fatalf("process budget not charged: %d", got)
	}
	udpGameLimiter.mu.Lock()
	total := udpGameLimiter.total
	udpGameLimiter.mu.Unlock()
	if total > udpGameRateGlobal {
		t.Fatalf("reply limiter total %d past global cap", total)
	}
	// Direct budget check: fresh limiter admits exactly the cap.
	lim := &udpGameRateLimiter{counts: map[string]int{}}
	now := time.Now()
	admitted := 0
	for i := 0; i < udpGameProcessGlobal+100; i++ {
		if lim.processAllow(now) {
			admitted++
		}
	}
	if admitted != udpGameProcessGlobal {
		t.Fatalf("processAllow admitted %d, want %d",
			admitted, udpGameProcessGlobal)
	}
}

// Sequential forged-cookie presence joins are rate-limited:
// one address cannot walk the concurrent distinct cap by
// joining, leaving and rejoining under fresh keys.
func TestBugfix7CPresenceSequentialRate(t *testing.T) {
	st := &driftlineState{sessions: map[string]time.Time{}}
	admitted := 0
	for i := 0; i < 40; i++ {
		key := fmt.Sprintf("c:forged%d", i)
		if st.presenceReserveBudget(key, "198.51.100.7",
			presenceMaxSockets, presenceMaxPerIP) {
			admitted++
			st.touchSession(key, true)
			st.presenceLeft(key, "198.51.100.7")
		}
	}
	if admitted > presenceMaxDistinctPerIP {
		t.Fatalf("sequential joins admitted %d, want <= %d",
			admitted, presenceMaxDistinctPerIP)
	}
	// A legitimate newcomer from another address still joins,
	// and a socket joining its own live session is exempt
	// from the rate (normal page-first browser).
	if !st.presenceReserveBudget("c:legit", "198.51.100.8",
		presenceMaxSockets, presenceMaxPerIP) {
		t.Fatal("other-address newcomer refused")
	}
	st2 := &driftlineState{sessions: map[string]time.Time{}}
	for i := 0; i < presenceMaxDistinctPerIP; i++ {
		key := fmt.Sprintf("c:seq%d", i)
		if !st2.presenceReserveBudget(key, "198.51.100.9",
			presenceMaxSockets, presenceMaxPerIP) {
			t.Fatalf("join %d refused early", i)
		}
		st2.presenceLeft(key, "198.51.100.9")
	}
	st2.touchSession("c:pagefirst", true)
	if !st2.presenceReserveBudget("c:pagefirst",
		"198.51.100.9", presenceMaxSockets, presenceMaxPerIP) {
		t.Fatal("own-session socket charged the distinct rate")
	}
}

// Presence budget is monotonic in the connection ceiling.
func TestBugfix7CPresenceBudgetMonotonic(t *testing.T) {
	prev := 0
	for limit := 1; limit <= 64; limit++ {
		b := presenceSocketBudget(limit)
		if b < prev {
			t.Fatalf("budget(%d)=%d < budget(%d)=%d",
				limit, b, limit-1, prev)
		}
		if b < 1 || b > limit {
			t.Fatalf("budget(%d)=%d out of range", limit, b)
		}
		prev = b
	}
	if presenceSocketBudget(48) != 32 {
		t.Fatal("normal tier budget changed")
	}
}

// Origin default-port spellings are the same authority.
func TestBugfix7CPresenceOriginDefaultPort(t *testing.T) {
	for _, tc := range []struct {
		origin, host string
		ok           bool
	}{
		{"https://example.com:443", "example.com", true},
		{"https://example.com", "example.com:443", true},
		{"http://example.com:80", "example.com", true},
		{"https://example.com:8443", "example.com", false},
		{"https://evil.example", "example.com", false},
		{"null", "example.com", false},
	} {
		req := &requestHead{headers: map[string]string{
			"origin": tc.origin, "host": tc.host}}
		if got := presenceOriginOK(req); got != tc.ok {
			t.Errorf("origin %q host %q = %v, want %v",
				tc.origin, tc.host, got, tc.ok)
		}
	}
}

// Frame limiter charges before the payload is read: an
// exhausted limiter rejects without consuming the payload.
func TestBugfix7CPresenceFrameLimitBeforePayload(t *testing.T) {
	payload := bytes.Repeat([]byte{0x61}, 4096)
	var frame bytes.Buffer
	frame.WriteByte(0x82)
	frame.WriteByte(0xfe) // masked, 126 length
	frame.WriteByte(byte(len(payload) >> 8))
	frame.WriteByte(byte(len(payload)))
	frame.Write([]byte{1, 2, 3, 4}) // mask
	frame.Write(payload)
	lim := &wsFrameLimiter{tokens: 0, last: time.Now()}
	br := bufio.NewReader(bytes.NewReader(frame.Bytes()))
	if _, _, _, err := readWSFrameFinLimited(br, lim); err == nil {
		t.Fatal("exhausted limiter admitted frame")
	}
	if br.Buffered() == 0 {
		t.Fatal("payload was consumed before the limiter charged")
	}
}

// ensureLoaded fast path does not queue behind a board write.
func TestBugfix7CEnsureLoadedFastPath(t *testing.T) {
	dir := tempDirRetry(t)
	st := &driftlineState{sessions: map[string]time.Time{}}
	st.ensureLoaded(dir)
	st.scorePersistMu.Lock()
	done := make(chan struct{})
	go func() {
		st.ensureLoaded(dir)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		st.scorePersistMu.Unlock()
		t.Fatal("ensureLoaded queued behind scorePersistMu")
	}
	st.scorePersistMu.Unlock()
}

// Board shape: empty spellings are an empty board; a FIFO at
// the board path does not wedge the read.
func TestBugfix7CScoreBoardShapesAndFIFO(t *testing.T) {
	for _, raw := range []string{`{}`, `{"scores":null}`,
		`null`, `[]`, `{"scores":[]}`} {
		rows, ok := parseScoreBoard([]byte(raw))
		if !ok || len(rows) != 0 {
			t.Errorf("parseScoreBoard(%s) = %v,%v want empty ok",
				raw, rows, ok)
		}
	}
	if _, ok := parseScoreBoard([]byte(`{"scores":"x"}`)); ok {
		t.Fatal("wrong-typed scores accepted")
	}
	dir := tempDirRetry(t)
	fifo := filepath.Join(dir, driftlineStateFile)
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readScoreFile(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO board read as a file")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FIFO board wedged readScoreFile")
	}
}

// Bot yield departs now; a trimmed bot score does not burn
// the daily budget.
func TestBugfix7CBotYieldAndBudget(t *testing.T) {
	now := time.Date(2026, 12, 16, 5, 50, 0, 0, time.UTC)
	sim := &simState{started: now.Add(-time.Hour),
		lastTick: now,
		rng:      rand.New(rand.NewSource(1)),
		bots: []simBot{{
			name: "vex", joined: now.Add(-time.Hour),
			leave: now.Add(90 * time.Minute), seed: 7}}}
	cfg := simConfig{enabled: true, scale: 1,
		maxBots: simMaxBots, loc: time.UTC}
	departed := sim.step(cfg, now, 2*time.Second,
		driftlineCapacity)
	if len(departed) != 1 {
		t.Fatalf("yield departed %d, want 1", len(departed))
	}
	if !departed[0].leave.Equal(now) {
		t.Fatalf("yield leave = %v, want departure now %v",
			departed[0].leave, now)
	}
	// Full board of higher scores: bot score trims off and
	// the budget is refunded.
	st := &driftlineState{sessions: map[string]time.Time{},
		sim: &simState{}}
	for i := 0; i < driftlineScoreKeep; i++ {
		st.scores = append(st.scores, scoreEntry{
			Name: fmt.Sprintf("p%d", i), Score: 9000,
			At: now.Unix()})
	}
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	// Find a seed whose roll passes.
	for seed := uint64(1); ; seed++ {
		b := simBot{name: "vex", leave: now.Add(2 * time.Hour),
			seed: seed}
		before := st.sim.scoresToday
		s.simMaybeScore(st, cfg, b,
			now.Add(2*time.Hour))
		if st.sim.scoresToday != before {
			t.Fatalf("trimmed bot score burned budget: %d -> %d",
				before, st.sim.scoresToday)
		}
		if seed > 50 {
			break // roll passed at least once by then
		}
		// Reset spacing so each attempt can land.
		st.sim.lastScoreAt = time.Time{}
		st.sim.scoreDay = ""
		st.sim.scoresToday = 0
	}
}

// Content-Range is the skip evidence, not the request.
func TestBugfix7CMediaRespSkipsHead(t *testing.T) {
	for _, tc := range []struct {
		status int
		cr, ct string
		want   bool
	}{
		{200, "", "video/mp4", false},
		{206, "bytes 0-99/1000", "video/mp4", false},
		{206, "bytes 500-999/1000", "video/mp4", true},
		{206, "", "video/mp4", true},
		{206, "garbage", "video/mp4", true},
		{206, "bytes */1000", "video/mp4", true},
		{206, "bytes 0-99/1000", "multipart/byteranges; boundary=x", true},
	} {
		resp := &http.Response{StatusCode: tc.status,
			Header: http.Header{}}
		if tc.cr != "" {
			resp.Header.Set("Content-Range", tc.cr)
		}
		resp.Header.Set("Content-Type", tc.ct)
		if got := mediaRespSkipsHead(resp); got != tc.want {
			t.Errorf("status %d cr %q ct %q = %v, want %v",
				tc.status, tc.cr, tc.ct, got, tc.want)
		}
	}
}

// Probe failure is inconclusive (fail closed), never a
// silent "not a playlist".
func TestBugfix7CMediaSniffFailClosed(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	item := &mediaItem{ID: "item1",
		URL: "https://origin.example/v/m.m3u8"}
	// Unresolvable/private target: fetch refuses, probe must
	// report inconclusive.
	_, conclusive := s.mediaSniffPlaylistMode(context.Background(),
		mediaHLSItemFetch(item), "http://127.0.0.1:9/seg.ts", 0)
	if conclusive {
		t.Fatal("failed probe reported conclusive")
	}
}

// Rewrite: non-URI URL positions, DEFINE, empty/query/self
// URIs and variable references never leak or sign the base.
func TestBugfix7CMediaRewriteLeaks(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	pl := "#EXTM3U\n" +
		"#EXT-X-DEFINE:NAME=\"cdn\",VALUE=\"https://secret-cdn.example/token123\"\n" +
		"# a comment https://secret-cdn.example/comment-leak.ts\n" +
		"#EXTINF:6,https://secret-cdn.example/title-leak.ts\n" +
		"#EXT-X-MEDIA:TYPE=AUDIO,NAME=\"https://secret-cdn.example/name-leak\",URI=\"audio.m3u8\"\n" +
		"{$cdn}/seg.ts\n" +
		"#EXT-X-KEY:METHOD=AES-128,URI=\"\"\n" +
		"#EXT-X-KEY:METHOD=AES-128,URI=\"?sig=abc\"\n" +
		"seg-ok.ts\n"
	out, ok := s.mediaHLSRewriteExp(pl,
		"https://origin.example/v/m.m3u8?tok=BASESECRET",
		"item1", 0, 0)
	if !ok {
		t.Fatal("rewrite refused")
	}
	for _, leak := range []string{"secret-cdn", "token123",
		"comment-leak", "title-leak", "name-leak",
		"BASESECRET", "origin.example", "{$cdn}"} {
		if strings.Contains(out, leak) {
			t.Errorf("rewrite leaked %q:\n%s", leak, out)
		}
	}
	// Signed u= payloads must not decode to the base either.
	for _, field := range strings.FieldsFunc(out,
		func(r rune) bool {
			return r == '"' || r == '\n' || r == ' ' ||
				r == ',' || r == '='
		}) {
		if dec, err := base64.RawURLEncoding.DecodeString(
			field); err == nil &&
			strings.Contains(string(dec), "BASESECRET") {
			t.Errorf("signed payload leaks base: %s", dec)
		}
	}
	if !strings.Contains(out, "seg-ok") &&
		!strings.Contains(out, "/media/hls/item1/r?u=") {
		t.Fatalf("legit segment not rewritten:\n%s", out)
	}
}

// Rewrite/fetch static host gate: trailing-dot, numeric and
// wildcard-DNS spellings of non-public targets are refused.
func TestBugfix7CMediaHostStaticGate(t *testing.T) {
	for _, host := range []string{
		"localhost.", "foo.localhost.", "foo.local.",
		"2130706433", "0177.0.0.1", "127.1", "0x7f000001",
		"10.0.0.5.nip.io", "127.0.0.1.sslip.io",
		"metadata.google.internal", "fe80::1%eth0",
	} {
		if !mediaHostStaticBlocked(host) {
			t.Errorf("host %q not statically blocked", host)
		}
	}
	for _, host := range []string{
		"cdn.example.com", "8.8.8.8", "media-1.example.org",
	} {
		if mediaHostStaticBlocked(host) {
			t.Errorf("host %q wrongly blocked", host)
		}
	}
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	out, ok := s.mediaHLSRewriteExp(
		"#EXTM3U\nhttp://localhost./seg.ts\n"+
			"http://2130706433/seg.ts\nseg.ts\n",
		"https://origin.example/v/m.m3u8", "item1", 0, 0)
	if !ok {
		t.Fatal("rewrite refused")
	}
	if strings.Contains(out, "localhost") ||
		strings.Contains(out, "2130706433") {
		t.Fatalf("rewrite signed non-canonical host:\n%s", out)
	}
}

// Special-purpose IPv4 ranges are blocked like IPv6 ones.
func TestBugfix7CMediaSpecialIPv4(t *testing.T) {
	for _, ip := range []string{
		"192.31.196.1", "192.52.193.1", "192.88.99.1",
		"192.175.48.1", "192.12.109.1", "198.97.38.1",
	} {
		if !mediaIPBlocked(net.ParseIP(ip)) {
			t.Errorf("%s not blocked", ip)
		}
	}
	if mediaIPBlocked(net.ParseIP("8.8.8.8")) {
		t.Fatal("public address blocked")
	}
}

// Gallery FIFO does not wedge the disk check or
// materialization; the page total is the catalogue constant.
func TestBugfix7CGalleryFIFO(t *testing.T) {
	dir := tempDirRetry(t)
	gdir := filepath.Join(dir, "assets", "gallery")
	if err := os.MkdirAll(gdir, 0o755); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(gdir, "arena-dawn.png")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan bool, 1)
	go func() { done <- galleryDiskCurrent("arena-dawn", fifo) }()
	select {
	case cur := <-done:
		if cur {
			t.Fatal("FIFO claimed current")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FIFO wedged galleryDiskCurrent")
	}
	// Materialization replaces the FIFO and completes.
	mdone := make(chan struct{})
	go func() {
		materializeArenaAssets(dir)
		close(mdone)
	}()
	select {
	case <-mdone:
	case <-time.After(30 * time.Second):
		t.Fatal("FIFO wedged materializeArenaAssets")
	}
	st, err := os.Stat(fifo)
	if err != nil || !st.Mode().IsRegular() ||
		st.Size() != int64(galleryItemBySlug("arena-dawn").Size) {
		t.Fatalf("materialized arena-dawn = %v, %v", st, err)
	}
	wantTotal := fmt.Sprintf("%d pictures, %d bytes in total",
		len(galleryItems), galleryCatalogueTotal())
	if page := galleryPage(1); !strings.Contains(page, wantTotal) {
		t.Fatalf("gallery page lacks constant total %q", wantTotal)
	}
}

// Overflow pool keeps a loopback reserve: 4 addresses at the
// per-key cap cannot lock the tunnel rescue out.
func TestBugfix7COverflowLoopbackReserve(t *testing.T) {
	s := &runtimeState{connSem: make(chan struct{}, 1)}
	s.connSem <- struct{}{}
	mk := func(ip string) net.Conn {
		return &fix6FakeConn{addr: &net.TCPAddr{
			IP: net.ParseIP(ip), Port: 1234}}
	}
	nonLoop := 0
	for i := 0; i < 8; i++ {
		for j := 0; j < maxOverflowConns; j++ {
			ok, over, key, _ := s.admitConn(
				mk(fmt.Sprintf("198.51.100.%d", i+1)))
			if ok && over {
				nonLoop++
				defer s.releaseConn(key, true)
			}
		}
	}
	reserve := maxOverflowConns / 4
	if nonLoop > maxOverflowConns-reserve {
		t.Fatalf("non-loopback held %d overflow slots, "+
			"want <= %d", nonLoop, maxOverflowConns-reserve)
	}
	for i := 0; i < reserve; i++ {
		ok, over, key, _ := s.admitConn(mk("127.0.0.1"))
		if !ok || !over {
			t.Fatalf("loopback rescue %d locked out", i)
		}
		defer s.releaseConn(key, true)
	}
}

// Heartbeat status is honest: stopped clears the error,
// game-off outranks a stale error, no engine means nobody
// answers (not "HY2 answers").
func TestBugfix7CHeartbeatStatusHonest(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{}}
	h := s.heartbeat()
	h.mu.Lock()
	h.err = "bind udp/1 failed: boom"
	h.mu.Unlock()
	s.stopUDPHeartbeat()
	if st := s.udpHeartbeatStatus(); strings.Contains(st, "boom") {
		t.Fatalf("stopped heartbeat reports stale error: %s", st)
	}
	if st := s.udpHeartbeatStatus(); strings.Contains(st,
		"由 HY2 端口应答") {
		t.Fatalf("no-engine status claims HY2 answers: %s", st)
	}
	off := &runtimeState{envOverrides: map[string]string{
		"UDP_GAME": "0"}}
	oh := off.heartbeat()
	oh.mu.Lock()
	oh.err = "write: boom"
	oh.mu.Unlock()
	if st := off.udpHeartbeatStatus(); !strings.Contains(st,
		"UDP_GAME=0") {
		t.Fatalf("game-off status = %s", st)
	}
}

// UDP display contribution is capped like admission.
func TestBugfix7CUDPDisplayCap(t *testing.T) {
	st := &driftlineState{sessions: map[string]time.Time{}}
	now := time.Now()
	for i := 0; i < 32; i++ {
		st.udpJoin(fmt.Sprintf("198.51.100.%d", i), now)
	}
	st.mu.Lock()
	got := st.countLocked(now, true)
	st.mu.Unlock()
	if got > relayReserveSlots {
		t.Fatalf("display count %d past UDP cap %d",
			got, relayReserveSlots)
	}
}

// Sniff releases binary bodies after the 4 KiB decision
// window (hunt9 team09: the verdict must not depend on
// chunking) without filling the 64 KiB sniff cap.
func TestBugfix7CMediaSniffBinaryEarly(t *testing.T) {
	data := make([]byte, 4<<10)
	data[1], data[2], data[3] = 1, 2, 3
	body := &slowBinaryReader{data: data}
	done := make(chan struct{})
	go func() {
		prefix, isPlaylist, err :=
			mediaReadSniffPrefix(body, nil)
		if err != nil || isPlaylist || len(prefix) != 4<<10 {
			t.Errorf("sniff = %d bytes playlist=%v err=%v",
				len(prefix), isPlaylist, err)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("binary sniff waited to fill the window")
	}
}

type slowBinaryReader struct {
	data []byte
	read bool
}

func (r *slowBinaryReader) Read(p []byte) (int, error) {
	if r.read {
		// Silence after the first chunk: a fill-the-window
		// sniff would block here.
		time.Sleep(10 * time.Second)
		return 0, io.EOF
	}
	r.read = true
	return copy(p, r.data), nil
}
