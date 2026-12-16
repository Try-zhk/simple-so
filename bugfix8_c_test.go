package main

// Regression pins for bug-fix8 group C (media/gallery/bot/
// presence/UDP/admission, hunt9 teams 04/08/09/10/11).
// Behaviour on the real paths where a loopback upstream is
// not required; constructed responses only where the SSRF
// gate forbids a local upstream (media fetch shapes).

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// processAllow must not key its window on the wall clock:
// exhausting a future window then stepping back (the shape a
// wall-clock rollback presents) must not silence the budget
// until the wall clock catches up, and the window must roll
// on elapsed time. Concurrent callers admit exactly the cap.
func TestBugfix8CUDPProcessAllowMonotonic(t *testing.T) {
	lim := &udpGameRateLimiter{counts: map[string]int{}}
	now := time.Now()
	future := now.Add(time.Hour)
	for i := 0; i < udpGameProcessGlobal; i++ {
		if !lim.processAllow(future) {
			t.Fatalf("future window refused at %d", i)
		}
	}
	if lim.processAllow(future) {
		t.Fatal("future window admitted past cap")
	}
	// Stepping back to now is a different elapsed window, not
	// a negative age that freezes the exhausted window.
	if !lim.processAllow(now) {
		t.Fatal("stepped-back clock still silenced by future window")
	}
	// Window rolls on elapsed time.
	lim2 := &udpGameRateLimiter{counts: map[string]int{}}
	for i := 0; i < udpGameProcessGlobal; i++ {
		lim2.processAllow(now)
	}
	if lim2.processAllow(now) {
		t.Fatal("admitted past cap in same window")
	}
	if !lim2.processAllow(now.Add(2 * time.Second)) {
		t.Fatal("window did not roll after elapsed window")
	}
	// Exact cap under concurrency (no reset race).
	lim3 := &udpGameRateLimiter{counts: map[string]int{}}
	var wg sync.WaitGroup
	var mu sync.Mutex
	admitted := 0
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := 0
			for i := 0; i < 100; i++ {
				if lim3.processAllow(now) {
					n++
				}
			}
			mu.Lock()
			admitted += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	if admitted != udpGameProcessGlobal {
		t.Fatalf("concurrent admitted %d, want %d",
			admitted, udpGameProcessGlobal)
	}
}

// Invalid-type DLG1-shaped packets must not spend the
// processing/reply budgets: a type=99 flood used to starve
// legitimate pings from other addresses for the window.
func TestBugfix8CUDPInvalidTypeNoBudget(t *testing.T) {
	// Reset the shared limiter budgets.
	udpGameLimiter.mu.Lock()
	savedCounts, savedTotal, savedWindow :=
		udpGameLimiter.counts, udpGameLimiter.total,
		udpGameLimiter.window
	udpGameLimiter.counts = map[string]int{}
	udpGameLimiter.total = 0
	udpGameLimiter.window = time.Now()
	udpGameLimiter.mu.Unlock()
	udpGameLimiter.procState.Store(0)
	defer func() {
		udpGameLimiter.mu.Lock()
		udpGameLimiter.counts, udpGameLimiter.total,
			udpGameLimiter.window =
			savedCounts, savedTotal, savedWindow
		udpGameLimiter.mu.Unlock()
		udpGameLimiter.procState.Store(0)
	}()
	s := &runtimeState{envOverrides: map[string]string{}}
	bad := buildUDPGameRequest(99, 1,
		[]byte{1, 2, 3, 4, 5, 6, 7, 8}, 64)
	floodAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.9"),
		Port: 1111}
	for i := 0; i < udpGameProcessGlobal+500; i++ {
		if r := s.handleUDPGamePacketStandalone(bad, floodAddr); r != nil {
			t.Fatal("invalid type answered")
		}
	}
	legitAddr := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"),
		Port: 2222}
	ping := buildUDPGameRequest(udpGamePing, 7,
		[]byte{9, 9, 9, 9, 9, 9, 9, 9}, 64)
	if r := s.handleUDPGamePacketStandalone(ping, legitAddr); len(r) != udpGameReplyLen {
		t.Fatal("legit ping starved by invalid-type flood")
	}
}

// Content-Range evidence decides head-skipping at any
// status, not only 206: a 200/203/226 carrying a misaligned
// Content-Range is a slice that must be probed, never
// sniffed in place and streamed raw.
func TestBugfix8CMediaNon206MisalignedRange(t *testing.T) {
	for _, tc := range []struct {
		status int
		cr, ct string
		want   bool
	}{
		{200, "bytes 500-999/1000", "video/mp4", true},
		{203, "bytes 500-999/1000", "video/mp4", true},
		{226, "bytes 500-999/1000", "video/mp4", true},
		{200, "bytes 0-99/1000", "video/mp4", false},
		{200, "", "video/mp4", false},
		{200, "garbage", "video/mp4", true},
		{200, "bytes */1000", "video/mp4", true},
		{200, "", "multipart/byteranges; boundary=x", true},
		{206, "bytes 0-99/1000", "video/mp4", false},
		{206, "", "video/mp4", true},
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

// A non-identity Content-Encoding on a GET body is refused
// at the fetch gate: the sniffers read raw bytes, so a
// compressed playlist used to pass every check and become
// readable again via the forwarded encoding label.
func TestBugfix8CMediaEncodedGate(t *testing.T) {
	for _, tc := range []struct {
		enc  string
		want bool
	}{
		{"", false}, {"identity", false},
		{"Identity", false}, {"gzip", true},
		{"br", true}, {"zstd", true},
		{"gzip, identity", true}, {" identity ", false},
	} {
		resp := &http.Response{StatusCode: 200,
			Header: http.Header{}}
		if tc.enc != "" {
			resp.Header.Set("Content-Encoding", tc.enc)
		}
		if got := mediaEncodedResp(resp); got != tc.want {
			t.Errorf("encoding %q = %v, want %v",
				tc.enc, got, tc.want)
		}
		if got := mediaFetchGateRefuses(resp, "GET"); got != tc.want {
			t.Errorf("GET gate encoding %q = %v, want %v",
				tc.enc, got, tc.want)
		}
		if mediaFetchGateRefuses(resp, "HEAD") {
			t.Errorf("HEAD gate refused encoding %q", tc.enc)
		}
	}
	raw, err := os.ReadFile("media.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw),
		`"Accept-Encoding", "identity"`) {
		t.Fatal("media fetch does not request identity encoding")
	}
}

// Scrub is linear: a 160 KiB tag line full of URL literals
// scrubs in well under a second (the old rescan-per-delete
// shape took ~48 s at this size).
func TestBugfix8CMediaScrubLinear(t *testing.T) {
	line := "#EXTINF:6," +
		strings.Repeat("https://a.example/x ", 8000)
	start := time.Now()
	out := mediaScrubTagURLs(line)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("scrub of 160KiB line took %v", elapsed)
	}
	if strings.Contains(out, "a.example") {
		t.Fatal("scrub left URL literals behind")
	}
	// Bare-host and absolute-path floods are linear too.
	line2 := "# comment " +
		strings.Repeat("secret-cdn.example/seg.ts ", 4000)
	start = time.Now()
	out = mediaScrubTagURLs(line2)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("bare-host scrub took %v", elapsed)
	}
	if strings.Contains(out, "secret-cdn") {
		t.Fatal("bare-host scrub left literals behind")
	}
}

// Rewrite异形 leaks: self-reference spellings (case,
// explicit default port, trailing dot, dot-segments,
// scheme flip), scrub blind spots (paren/tab protocol-
// relative, bare host, bare absolute path, escaped and
// percent-encoded forms) and a non-base64 data: URI.
func TestBugfix8CMediaRewriteVariants(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	pl := "#EXTM3U\n" +
		"https://ORIGIN.example/v/m.m3u8?tok=BASESECRET\n" +
		"https://origin.example:443/v/m.m3u8?tok=BASESECRET\n" +
		"https://origin.example./v/m.m3u8?tok=BASESECRET\n" +
		"http://origin.example/v/m.m3u8?tok=BASESECRET\n" +
		"https://origin.example/v/./m.m3u8?tok=BASESECRET\n" +
		"# comment (//secret-cdn.example/paren-leak.ts)\n" +
		"#\t//secret-cdn.example/tab-leak.ts\n" +
		"# comment secret-cdn.example/bare-leak.ts and /v/TOKENPATH/seg.ts\n" +
		"# esc https:\\/\\/secret.example/esc-leak.ts\n" +
		"#EXT-X-MEDIA:TYPE=AUDIO,NAME=\"https%3A%2F%2Fsecret-cdn.example%2Fenc-leak\",URI=\"audio.m3u8\"\n" +
		"data:text/plain,https://secret-cdn.example/data-leak.ts\n" +
		"#EXT-X-KEY:METHOD=AES-128,URI=\"data:application/octet-stream;base64,a2V5\"\n" +
		"seg-ok.ts\n"
	out, ok := s.mediaHLSRewriteExp(pl,
		"https://origin.example/v/m.m3u8?tok=BASESECRET",
		"item1", 0, 0)
	if !ok {
		t.Fatal("rewrite refused")
	}
	for _, leak := range []string{"secret-cdn", "secret.example",
		"paren-leak", "tab-leak", "bare-leak", "TOKENPATH",
		"esc-leak", "enc-leak", "data-leak", "BASESECRET",
		"origin.example", "ORIGIN.example"} {
		if strings.Contains(out, leak) {
			t.Errorf("rewrite leaked %q:\n%s", leak, out)
		}
	}
	for _, field := range strings.FieldsFunc(out,
		func(r rune) bool {
			return r == '"' || r == '\n' || r == ' ' ||
				r == ',' || r == '='
		}) {
		if dec, err := base64.RawURLEncoding.DecodeString(
			field); err == nil &&
			(strings.Contains(string(dec), "BASESECRET") ||
				strings.Contains(string(dec), "origin.example")) {
			t.Errorf("signed payload leaks base: %s", dec)
		}
	}
	// The inline base64 key and the legit segment survive.
	if !strings.Contains(out, "data:application/octet-stream;base64,a2V5") {
		t.Errorf("inline base64 key mangled:\n%s", out)
	}
	if !strings.Contains(out, "/media/hls/item1/r?u=") {
		t.Errorf("legit segment not rewritten:\n%s", out)
	}
	// Static gate additions (wildcard-DNS / metadata names).
	for _, host := range []string{"lvh.me", "foo.lvh.me",
		"localtest.me", "vcap.me", "metadata.goog",
		"instance-data"} {
		if !mediaHostStaticBlocked(host) {
			t.Errorf("host %q not statically blocked", host)
		}
	}
}

type chunkReader struct {
	chunks [][]byte
	i      int
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if r.i >= len(r.chunks) {
		return 0, io.EOF
	}
	n := copy(p, r.chunks[r.i])
	r.i++
	return n, nil
}

// The sniff verdict must not depend on upstream chunking:
// a 1-byte NUL first chunk used to release the body before
// the playlist marker in the next chunk was ever seen.
func TestBugfix8CMediaSniffNULChunking(t *testing.T) {
	body := "\x00\n#EXTM3U\nhttps://secret.example/seg.ts\n"
	_, sniffed, err := mediaReadSniffPrefix(
		&chunkReader{chunks: [][]byte{
			{0}, []byte("\n#EXTM3U\nhttps://secret.example/seg.ts\n")}},
		nil)
	if err != nil || !sniffed {
		t.Fatalf("chunked NUL+playlist sniffed=%v err=%v", sniffed, err)
	}
	_, sniffed, err = mediaReadSniffPrefix(
		strings.NewReader(body), nil)
	if err != nil || !sniffed {
		t.Fatalf("single-chunk NUL+playlist sniffed=%v err=%v",
			sniffed, err)
	}
	// Binary body: released only after the decision window
	// has been scanned for a marker, however it is chunked.
	binary := bytes.Repeat([]byte{0, 1, 2, 3}, 4096)
	prefix, sniffed, err := mediaReadSniffPrefix(
		&chunkReader{chunks: [][]byte{
			binary[:1], binary[1:100], binary[100:]}}, nil)
	if err != nil || sniffed {
		t.Fatalf("binary sniffed=%v err=%v", sniffed, err)
	}
	if len(prefix) < mediaSniffBinaryWindow {
		t.Fatalf("binary released after %d bytes, window %d",
			len(prefix), 4096)
	}
	// Text body without NUL still scans to the cap/EOF.
	_, sniffed, _ = mediaReadSniffPrefix(
		strings.NewReader("hello\nworld\n"), nil)
	if sniffed {
		t.Fatal("plain text sniffed as playlist")
	}
}

// Gallery Go cleanup: launcher/retired temp names
// (slug.png.tmp-*) and unknown pictures are removed in a
// real directory, but a symlinked gallery directory is
// written to, never cleaned out -- unknown .png files
// there belong to whoever the link points at.
func TestBugfix8CGalleryCleanupAndSymlink(t *testing.T) {
	base := tempDirRetry(t)
	gdir := filepath.Join(base, "assets", "gallery")
	if err := os.MkdirAll(gdir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"capital-approach.png.tmp-195514-0fac3c1c",
		".arena-dawn.png.tmp-123",
		"old-slug.png",
	} {
		if err := os.WriteFile(filepath.Join(gdir, name),
			[]byte("stale"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	materializeArenaAssets(base)
	for _, name := range []string{
		"capital-approach.png.tmp-195514-0fac3c1c",
		".arena-dawn.png.tmp-123", "old-slug.png",
	} {
		if _, err := os.Stat(filepath.Join(gdir, name)); !os.IsNotExist(err) {
			t.Errorf("stale %s not cleaned (err=%v)", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(gdir,
		"arena-dawn.png")); err != nil {
		t.Errorf("known picture not materialized: %v", err)
	}

	base2 := tempDirRetry(t)
	target := tempDirRetry(t)
	if err := os.MkdirAll(filepath.Join(base2, "assets"),
		0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target,
		"someone-elses.png"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target,
		filepath.Join(base2, "assets", "gallery")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	materializeArenaAssets(base2)
	if raw, err := os.ReadFile(filepath.Join(target,
		"someone-elses.png")); err != nil ||
		string(raw) != "keep" {
		t.Fatalf("symlinked gallery dir cleaned out: %q %v",
			raw, err)
	}
}

// Homepage and presence distinct-creation rates are one
// shared bucket: 8 from either face exhausts the address,
// so one IP plus spoofed UDP joins (capped at 8) reaches
// 16 of the 24 non-reserve seats, never all of them.
func TestBugfix8CSharedDistinctRate(t *testing.T) {
	mk := func() (*runtimeState, *driftlineState) {
		st := &driftlineState{sessions: map[string]time.Time{}}
		return &runtimeState{drift: st}, st
	}
	// Presence first, then homepage.
	s, st := mk()
	ip := "198.51.100.7"
	for i := 0; i < presenceMaxDistinctPerIP; i++ {
		key := fmt.Sprintf("c:pres%d", i)
		if !st.presenceReserveBudget(key, ip,
			presenceMaxSockets, presenceMaxPerIP) {
			t.Fatalf("presence %d refused", i)
		}
		st.touchSession(key, true)
		st.presenceLeft(key, ip)
	}
	if s.admitHomeSession("c:home-new", ip) {
		t.Fatal("homepage admitted past shared distinct rate")
	}
	// A page-first browser (live own session) is not
	// double-charged, and another address still joins.
	if !s.admitHomeSession("c:pres0", ip) {
		t.Fatal("own live session refresh refused")
	}
	if !s.admitHomeSession("c:other", "203.0.113.9") {
		t.Fatal("other address refused")
	}
	// Homepage first, then presence.
	s2, st2 := mk()
	for i := 0; i < homeSessionDistinctPerIP; i++ {
		if !s2.admitHomeSession(fmt.Sprintf("c:home%d", i), ip) {
			t.Fatalf("homepage %d refused", i)
		}
	}
	if st2.presenceReserveBudget("c:pres-new", ip,
		presenceMaxSockets, presenceMaxPerIP) {
		t.Fatal("presence admitted past shared distinct rate")
	}
	if !st2.presenceReserveBudget("c:home0", ip,
		presenceMaxSockets, presenceMaxPerIP) {
		t.Fatal("own-session presence refused")
	}
}

// Origin authority normalisation: trailing dot and
// zero-padded default port spellings are the same
// authority; a different host still refuses.
func TestBugfix8CPresenceOriginVariants(t *testing.T) {
	for _, tc := range []struct {
		origin, host string
		want         bool
	}{
		{"https://example.com.", "example.com", true},
		{"https://example.com", "example.com.", true},
		{"https://example.com:0443", "example.com", true},
		{"https://example.com:443", "example.com.", true},
		{"http://example.com:080", "example.com", true},
		{"https://example.com:8443", "example.com", false},
		{"https://evil.example.com.", "example.com", false},
		{"https://example.com@evil.example", "example.com", false},
	} {
		req := &requestHead{headers: map[string]string{
			"origin": tc.origin, "host": tc.host}}
		if got := presenceOriginOK(req); got != tc.want {
			t.Errorf("origin %q host %q = %v, want %v",
				tc.origin, tc.host, got, tc.want)
		}
	}
}

func wsClientFrame(opcode byte, payload []byte) []byte {
	mask := []byte{1, 2, 3, 4}
	var out []byte
	out = append(out, 0x80|opcode)
	switch {
	case len(payload) < 126:
		out = append(out, 0x80|byte(len(payload)))
	case len(payload) <= 0xffff:
		out = append(out, 0x80|126,
			byte(len(payload)>>8), byte(len(payload)))
	default:
		out = append(out, 0x80|127)
		for i := 7; i >= 0; i-- {
			out = append(out, byte(uint64(len(payload))>>(8*i)))
		}
	}
	out = append(out, mask...)
	for i, b := range payload {
		out = append(out, b^mask[i%4])
	}
	return out
}

// Presence frame limiting charges bytes as well as frames:
// 64 KiB frames cannot ride the 60-frame burst to
// ~4 MiB of read/unmask work per socket.
func TestBugfix8CPresenceFrameByteRate(t *testing.T) {
	var lim wsFrameLimiter
	frame := wsClientFrame(2, make([]byte, 64<<10))
	br := bufio.NewReader(bytes.NewReader(
		bytes.Repeat(frame, 10)))
	admitted := 0
	for {
		_, _, _, err := readWSFrameFinLimited(br, &lim)
		if err != nil {
			break
		}
		admitted++
		if admitted > 10 {
			break
		}
	}
	if admitted >= 10 {
		t.Fatalf("byte rate admitted %d full-size frames", admitted)
	}
	if admitted == 0 {
		t.Fatal("byte rate refused the first frame")
	}
	// Small telemetry frames still ride the frame burst.
	var lim2 wsFrameLimiter
	small := wsClientFrame(2, []byte("join"))
	br2 := bufio.NewReader(bytes.NewReader(
		bytes.Repeat(small, 60)))
	for i := 0; i < 60; i++ {
		if _, _, _, err := readWSFrameFinLimited(br2, &lim2); err != nil {
			t.Fatalf("small frame %d refused: %v", i, err)
		}
	}
}

// Bot score refund restores the spacing anchor, and a
// past-day departure processed after a new day opened
// does not flip the budget day back and reset it.
func TestBugfix8CBotRefundAnchorAndDayFlip(t *testing.T) {
	day := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	prev := day.Add(-time.Hour)
	st := &driftlineState{sessions: map[string]time.Time{},
		sim: &simState{scoreDay: "2026-12-16",
			scoresToday: 3, lastScoreAt: prev}}
	for i := 0; i < driftlineScoreKeep; i++ {
		st.scores = append(st.scores, scoreEntry{
			Name: fmt.Sprintf("p%d", i), Score: 9000,
			At: day.Unix()})
	}
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	cfg := simConfig{enabled: true, scale: 1,
		maxBots: simMaxBots, loc: time.UTC}
	// Find a seed whose roll passes; trimmed score refunds.
	landed := false
	for seed := uint64(1); seed < 200 && !landed; seed++ {
		b := simBot{name: "vex", leave: day, seed: seed}
		rng := rand.New(rand.NewSource(
			int64(seed ^ uint64(day.Unix()))))
		if rng.Float64() > 0.35 {
			continue
		}
		landed = true
		s.simMaybeScore(st, cfg, b, day)
	}
	if !landed {
		t.Fatal("no passing seed found")
	}
	if st.sim.scoresToday != 3 {
		t.Fatalf("scoresToday = %d, want refunded 3",
			st.sim.scoresToday)
	}
	if !st.sim.lastScoreAt.Equal(prev) {
		t.Fatalf("lastScoreAt = %v, want restored %v",
			st.sim.lastScoreAt, prev)
	}
	// Yesterday's departure after today opened: no flip.
	yesterday := day.AddDate(0, 0, -1)
	for seed := uint64(1); seed < 200; seed++ {
		b := simBot{name: "vex", leave: yesterday, seed: seed}
		rng := rand.New(rand.NewSource(
			int64(seed ^ uint64(yesterday.Unix()))))
		if rng.Float64() > 0.35 {
			continue
		}
		s.simMaybeScore(st, cfg, b, day)
		break
	}
	if st.sim.scoreDay != "2026-12-16" || st.sim.scoresToday != 3 {
		t.Fatalf("day flipped: %s/%d", st.sim.scoreDay,
			st.sim.scoresToday)
	}
}

// Catch-up does not backdate today's humans: bots yield
// at the final step, not two hours ago.
func TestBugfix8CBotCatchupHumansNow(t *testing.T) {
	now := time.Date(2026, 12, 16, 20, 0, 0, 0, time.UTC)
	st := &driftlineState{sessions: map[string]time.Time{},
		sim: &simState{
			started:  now.Add(-3 * time.Hour),
			lastTick: now.Add(-2 * time.Hour),
			rng:      rand.New(rand.NewSource(1)),
		}}
	for i := 0; i < 5; i++ {
		st.sim.bots = append(st.sim.bots, simBot{
			name:   simNames[i],
			joined: now.Add(-3 * time.Hour),
			leave:  now.Add(time.Hour),
			seed:   uint64(i + 1)})
	}
	// maxBots == resident count: no arrivals and no
	// over-target acceleration during catch-up, so every
	// departure here is the human-crowd yield under test
	// (natural historical departures are legitimate).
	cfg := simConfig{enabled: true, scale: 1,
		maxBots: 5, loc: time.UTC}
	departed := st.simAdvanceLocked(1, cfg, now,
		driftlineCapacity)
	if len(departed) != 5 {
		t.Fatalf("yield departed %d, want 5", len(departed))
	}
	for _, b := range departed {
		// Pressure window is ten minutes; nothing may
		// depart earlier than that on today's humans.
		if now.Sub(b.leave) > 11*time.Minute {
			t.Fatalf("yield backdated: leave %v, now %v",
				b.leave, now)
		}
	}
}

// addScoreState on a never-loaded directory loads first
// instead of overwriting the unread board; allowScore on
// a bare state does not panic on a nil map.
func TestBugfix8CScoreStoreGuards(t *testing.T) {
	dir := tempDirRetry(t)
	raw := []byte("{\"scores\":[{\"name\":\"oldchamp\"," +
		"\"score\":9000,\"at\":1700000000}]}\n")
	if err := os.WriteFile(filepath.Join(dir,
		driftlineStateFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	st := &driftlineState{sessions: map[string]time.Time{}}
	if _, saved, persisted := st.addScoreState(dir,
		"newbie", 10, 0); !saved || !persisted {
		t.Fatalf("addScoreState saved=%v persisted=%v",
			saved, persisted)
	}
	found := false
	for _, e := range st.scores {
		if e.Name == "oldchamp" {
			found = true
		}
	}
	if !found {
		t.Fatal("unread board overwritten by addScoreState")
	}
	bare := &driftlineState{}
	if !bare.allowScore("198.51.100.1") {
		t.Fatal("allowScore refused first submission")
	}
}

// Heartbeat status surfaces a write error while listening
// instead of masking it behind the listening line.
func TestBugfix8CHeartbeatStatusWriteErr(t *testing.T) {
	s := &runtimeState{envOverrides: map[string]string{}}
	h := s.heartbeat()
	conn, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("listen udp: %v", err)
	}
	defer conn.Close()
	h.mu.Lock()
	h.conn = conn
	h.port = 9999
	h.err = "write: simulated"
	h.mu.Unlock()
	status := s.udpHeartbeatStatus()
	if !strings.Contains(status, "write: simulated") {
		t.Fatalf("status masks write error: %s", status)
	}
}
