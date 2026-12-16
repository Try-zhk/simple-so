package main

// Regression pins for fix group C (media/HLS, gallery, spectate/
// presence, bots/leaderboard) from bug-hunt4 teams 8/9/10/11/19.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBugfix3CHLSRewriteNonCanonicalAndLinear(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	pl := "#EXTM3U\n" +
		"#EXT-X-KEY:METHOD=AES-128,URI='https://cdn.example.com/key.bin'\n" +
		"#EXT-X-MAP:uri=\"https://cdn.example.com/init.mp4\"\n" +
		"#EXT-X-MEDIA:TYPE=AUDIO,URI = \"https://cdn.example.com/a.m3u8\",NAME=\"URI=keep\"\n" +
		"#EXT-X-KEY:METHOD=AES-128,URI=https://cdn.example.com/k2.bin\n" +
		"seg1.ts?token=abc\n"
	out, ok := s.mediaHLSRewriteExp(pl, "https://cdn.example.com/v/master.m3u8", "item1", 0, 0)
	if !ok {
		t.Fatal("rewrite failed")
	}
	for _, leak := range []string{"cdn.example.com/key", "cdn.example.com/init",
		"cdn.example.com/a.m3u8", "cdn.example.com/k2", "seg1.ts"} {
		if strings.Contains(out, leak) {
			t.Errorf("upstream URI leaked: %s\n%s", leak, out)
		}
	}
	if !strings.Contains(out, `NAME="URI=keep"`) {
		t.Errorf("non-URI attribute mangled:\n%s", out)
	}
	// Long single tag line: builder rewrite must stay linear.
	var big strings.Builder
	big.WriteString("#EXTM3U\n#EXT-X-MEDIA:")
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&big, "URI=\"https://cdn.example.com/%d.m3u8\",", i)
	}
	big.WriteString("\n")
	start := time.Now()
	if _, ok := s.mediaHLSRewriteExp(big.String(),
		"https://cdn.example.com/master.m3u8", "item1", 0, 0); !ok {
		t.Fatal("big rewrite failed")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("big rewrite too slow: %v", time.Since(start))
	}
	// Depth: children of a max-depth playlist carry d=max+1
	// (segments); rewriting beyond max depth is refused.
	out, ok = s.mediaHLSRewriteExp("#EXTM3U\nseg.ts\n",
		"https://cdn.example.com/v.m3u8", "item1", mediaHLSMaxDepth, 0)
	if !ok || !strings.Contains(out, "&d=4") {
		t.Fatalf("depth-3 children wrong: ok=%v out=%s", ok, out)
	}
	if _, ok := s.mediaHLSRewriteExp("#EXTM3U\nseg.ts\n",
		"https://cdn.example.com/v.m3u8", "item1", mediaHLSMaxDepth+1, 0); ok {
		t.Fatal("rewrite beyond max depth accepted")
	}
	// Over-long target: dead local link, never a signed URL that
	// cannot fit the request line.
	long := "#EXTM3U\nhttps://cdn.example.com/" + strings.Repeat("a", 6000) + ".ts\n"
	out, _ = s.mediaHLSRewriteExp(long, "https://cdn.example.com/v.m3u8", "item1", 0, 0)
	if strings.Contains(out, "cdn.example.com/aaa") || !strings.Contains(out, "u=&sig=") {
		t.Fatalf("long target not dead-linked: %.200s", out)
	}
}

func TestBugfix3CHLSPlaylistDetectBOMDowngrade(t *testing.T) {
	if !mediaHLSIsPlaylist("", "https://x.example.com/v.m3u8?token=1", nil) {
		t.Fatal("query-string playlist not recognised")
	}
	if !mediaHLSIsPlaylist("application/octet-stream",
		"https://x.example.com/stream", []byte("\ufeff#EXTM3U\n")) {
		t.Fatal("BOM playlist sniff failed")
	}
	if mediaHLSIsPlaylist("video/mp2t", "https://x.example.com/seg.ts",
		[]byte{0x47, 0x40}) {
		t.Fatal("segment misread as playlist")
	}
	item := &mediaItem{URL: "https://cdn.example.com/master.m3u8"}
	if !mediaHLSDowngrade(item, "http://cdn.example.com/seg.ts") {
		t.Fatal("https->http downgrade not detected")
	}
	if mediaHLSDowngrade(item, "https://cdn.example.com/seg.ts") {
		t.Fatal("https target flagged as downgrade")
	}
	// BOM playlist through the response path.
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	req := &requestHead{method: "GET", headers: map[string]string{}, keepAlive: true}
	resp := &http.Response{StatusCode: 200,
		Header: http.Header{"Content-Type": {"application/vnd.apple.mpegurl"}},
		Body:   io.NopCloser(strings.NewReader("\xef\xbb\xbf#EXTM3U\nseg.ts\n"))}
	s.mediaHLSPlaylistResp(bw, req, true,
		&mediaItem{ID: "i1", URL: "https://cdn.example.com/master.m3u8"},
		"https://cdn.example.com/master.m3u8", 0, 0, resp, time.Now())
	_ = bw.Flush()
	if !strings.Contains(buf.String(), "200") ||
		strings.Contains(buf.String(), "seg.ts\n") && !strings.Contains(buf.String(), "/media/hls/") {
		t.Fatalf("BOM playlist response wrong: %.200q", buf.String())
	}
}

func TestBugfix3CMediaGuards(t *testing.T) {
	for _, ip := range []string{"192.0.2.1", "198.51.100.1", "203.0.113.1"} {
		if !mediaIPBlocked(net.ParseIP(ip)) {
			t.Errorf("TEST-NET %s not blocked", ip)
		}
	}
	if !mediaContentAllowed("") {
		t.Fatal("empty content type rejected")
	}
	if got := mediaClassifyKind("", "/v/master.m3u8"); got != "hls" {
		t.Fatalf("failed-probe .m3u8 classified %q, want hls", got)
	}
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	t.Setenv("MEDIA_ENABLE", "flase")
	if s.mediaEnabled() {
		t.Fatal("MEDIA_ENABLE typo treated as on")
	}
	t.Setenv("MEDIA_ENABLE", "enabled")
	if !s.mediaEnabled() {
		t.Fatal("MEDIA_ENABLE=enabled not honoured")
	}
	// CSRF with no key fails closed.
	rt := s.mediaRT()
	rt.mu.Lock()
	rt.loaded = true
	rt.st = &mediaState{Daily: map[string]int64{}}
	rt.mu.Unlock()
	if s.mediaCSRF() != "" || s.mediaCSRFValid("anything") {
		t.Fatal("CSRF minted/validated under empty key")
	}
}

func TestBugfix3CMediaStateCorruptBackupSaveError(t *testing.T) {
	dir := tempDirRetry(t)
	s := &runtimeState{runtimeDir: dir}
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	st.Items = append(st.Items, &mediaItem{ID: "keep1", URL: "https://8.8.8.8/x.mp4"})
	err := s.mediaSaveLocked(rt)
	rt.mu.Unlock()
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	path := s.statePath("media.dat")
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Fatalf(".bak not written: %v", err)
	}
	// Corrupt the main file; a fresh runtime must quarantine it
	// and recover the item from .bak.
	if err := writeSealedState(path, []byte("garbage")); err != nil {
		t.Fatal(err)
	}
	s2 := &runtimeState{runtimeDir: dir}
	st2 := s2.mediaLoad()
	if len(st2.Items) != 1 || st2.Items[0].ID != "keep1" {
		t.Fatalf("bak recovery lost items: %+v", st2.Items)
	}
	bads, _ := filepath.Glob(path + ".bad-*")
	if len(bads) != 1 {
		t.Fatalf("corrupt original not quarantined: %v", bads)
	}
	// Save failure is reported, not swallowed.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	s3 := &runtimeState{runtimeDir: blocker}
	rt3 := s3.mediaRT()
	rt3.mu.Lock()
	rt3.loaded = true
	rt3.st = &mediaState{Key: strings.Repeat("ab", 32), Daily: map[string]int64{}}
	err = s3.mediaSaveLocked(rt3)
	rt3.mu.Unlock()
	if err == nil {
		t.Fatal("save failure swallowed")
	}
}

func TestBugfix3CMediaRecordDebounceAndAddGuards(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	_ = s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	rt.lastSave = time.Now().Add(-time.Minute)
	rt.mu.Unlock()
	s.mediaRecord(mediaStat{At: time.Now().Unix(), Item: "x", Kind: "prog", Status: 200, Out: 5})
	raw, ok := readStateFile(s.statePath("media.dat"))
	if !ok {
		t.Fatal("state unreadable after record")
	}
	var doc mediaState
	if json.Unmarshal(raw, &doc) != nil || len(doc.Stats) != 1 {
		t.Fatalf("first record not persisted: %s", raw)
	}
	s.mediaRecord(mediaStat{At: time.Now().Unix(), Item: "x", Kind: "prog", Status: 200, Out: 5})
	raw, _ = readStateFile(s.statePath("media.dat"))
	_ = json.Unmarshal(raw, &doc)
	if len(doc.Stats) != 1 {
		t.Fatalf("second record inside debounce window persisted (%d stats)", len(doc.Stats))
	}
	// Dedupe (fragment-insensitive) returns the existing item
	// without probing.
	rt.mu.Lock()
	rt.st.Items = append(rt.st.Items,
		&mediaItem{ID: "dup1", URL: "https://8.8.8.8/v.m3u8", Kind: "hls"})
	rt.mu.Unlock()
	item, err := s.mediaAdd("https://8.8.8.8/v.m3u8#t=10", "")
	if err != nil || item.ID != "dup1" {
		t.Fatalf("dedupe failed: item=%+v err=%v", item, err)
	}
	// Rate limit.
	rt.mu.Lock()
	rt.addHits = nil
	for i := 0; i < 10; i++ {
		rt.addHits = append(rt.addHits, time.Now())
	}
	rt.mu.Unlock()
	if _, err := s.mediaAdd("https://8.8.4.4/other.mp4", ""); err == nil {
		t.Fatal("add rate limit not enforced")
	}
	// Entry holders get no add form on the desk.
	if strings.Contains(s.mediaDeskPage(false), `action="/media/add"`) {
		t.Fatal("entry desk still shows add form")
	}
	if !strings.Contains(s.mediaDeskPage(true), `action="/media/add"`) {
		t.Fatal("admin desk lost add form")
	}
}

func TestBugfix3CStream304WireFormat(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	req := &requestHead{method: "GET", headers: map[string]string{}, keepAlive: true}
	resp := &http.Response{StatusCode: 304, ContentLength: 1234,
		Header: http.Header{"Content-Type": {"video/mp4"}, "ETag": {`"x"`}},
		Body:   io.NopCloser(strings.NewReader(""))}
	_, _, complete := s.mediaStreamUpstreamCtx(bw, req, resp, 0, nil)
	_ = bw.Flush()
	head := buf.String()
	if !complete || strings.Contains(head, "Content-Length") ||
		strings.Contains(head, "chunked") {
		t.Fatalf("304 wire format wrong: %q", head)
	}
}

func TestBugfix3CImgRLCap(t *testing.T) {
	t.Setenv("MEDIA_PUBLIC_IMG", "1")
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	rt := s.mediaRT()
	rt.mu.Lock()
	for i := 0; i < 1024; i++ {
		rt.imgRL[fmt.Sprintf("10.0.%d.%d", i/256, i%256)] = []time.Time{time.Now()}
	}
	rt.mu.Unlock()
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	req := &requestHead{method: "GET", path: "/media/img",
		query:   "u=aHR0cHM6Ly84LjguOC44L3guanBn",
		remote:  "9.9.9.9:1234",
		headers: map[string]string{}, keepAlive: true}
	s.mediaImg(bw, req, true)
	_ = bw.Flush()
	if !strings.Contains(buf.String(), "429") {
		t.Fatalf("imgRL cap not enforced: %.120q", buf.String())
	}
}

func TestBugfix3CGallerySpectateLog(t *testing.T) {
	page := galleryPage(1)
	for _, want := range []string{`href="/gallery"`, `href="/about"`,
		"Rendering may vary slightly"} {
		if !strings.Contains(page, want) {
			t.Errorf("gallery page missing %q", want)
		}
	}
	if got := driftlineLogPath("/gallery/img/arena-dawn.png"); got != "/gallery" {
		t.Errorf("log path gallery subpath = %q", got)
	}
	if got := driftlineLogPath("/media/item/secret-id"); got != "/media" {
		t.Errorf("log path media subpath = %q", got)
	}
	if got := driftlineLogPath("/unknown/path"); got != "" {
		t.Errorf("unknown path logged as %q", got)
	}
	for _, want := range []string{"document.hidden", "busy", "Reconnecting",
		`href="/gallery"`, `href="/about"`} {
		if !strings.Contains(spectatePage, want) {
			t.Errorf("spectate page missing %q", want)
		}
	}
	// Retired forms carry the same fixes (source pins; the
	// templates are exercised end-to-end elsewhere).
	for name, tmpl := range map[string]string{
		"python": retiredPythonTemplate, "node": retiredJSTemplate} {
		for _, want := range []string{"Rendering may vary slightly",
			"document.hidden", "Reconnecting", "max-age=86400",
			"fsync", "same"} {
			if !strings.Contains(tmpl, want) {
				t.Errorf("%s template missing %q", name, want)
			}
		}
	}
	if !strings.Contains(retiredPythonTemplate, "isascii()") ||
		!strings.Contains(retiredPythonTemplate, "len(digits) <= 6") {
		t.Error("python gallery page parse not crash-proofed")
	}
	if strings.Contains(retiredPythonTemplate, "page=(\\d+)") ||
		strings.Contains(retiredJSTemplate, "page=(\\d+)") {
		t.Error("retired gallery still honours ?page=")
	}
}

func TestBugfix3CPresenceDedupeCapacity(t *testing.T) {
	st := &driftlineState{sessions: map[string]time.Time{}}
	// Many tabs, one browser: one pilot.
	for i := 0; i < 5; i++ {
		if !st.presenceReserveKey("c:aaa", "1.1.1.1") {
			t.Fatal("tab refused below capacity")
		}
	}
	if got := st.playersOnline(); got != 1 {
		t.Fatalf("multi-tab counted %d pilots, want 1", got)
	}
	// Fill the room with distinct keys; own tab still admitted,
	// a new key is refused, and the relay gate is not blocked
	// by presence.
	for i := 0; i < driftlineCapacity-relayReserveSlots-1; i++ {
		// Distinct addresses: one address may no longer hold
		// every distinct key (fix6 cheap-admission cap).
		if !st.presenceReserveKey(fmt.Sprintf("c:k%d", i),
			fmt.Sprintf("2.2.2.%d", i+1)) {
			t.Fatalf("distinct key %d refused below capacity", i)
		}
	}
	if got := st.playersOnline(); got != driftlineCapacity-relayReserveSlots {
		t.Fatalf("presence-full room = %d", got)
	}
	if !st.presenceReserveKey("c:aaa", "1.1.1.1") {
		t.Fatal("own tab refused in full room")
	}
	if st.presenceReserveKey("c:newcomer", "3.3.3.3") {
		t.Fatal("new presence key admitted past capacity")
	}
	if !st.relayReserve() {
		t.Fatal("presence filled the room and blocked relay")
	}
	st.relayLeft()
	// Per-key socket cap.
	st2 := &driftlineState{sessions: map[string]time.Time{}}
	for i := 0; i < presenceMaxPerKey; i++ {
		if !st2.presenceReserveKey("c:tab", "4.4.4.4") {
			t.Fatal("tab below per-key cap refused")
		}
	}
	if st2.presenceReserveKey("c:tab", "4.4.4.4") {
		t.Fatal("per-key socket cap not enforced")
	}
	for i := 0; i < presenceMaxPerKey; i++ {
		st2.presenceLeft("c:tab", "4.4.4.4")
	}
	if got := st2.playersOnline(); got != 0 {
		t.Fatalf("presenceLeft leaked count: %d", got)
	}
}

func TestBugfix3CWSFrameStrict(t *testing.T) {
	bad := [][]byte{
		{0x81, 0xfe, 0, 5, 1, 2, 3, 4},                      // non-minimal 126 length
		{0x88, 0x82, 1, 2, 3, 4, 0x03 ^ 1, 0xec ^ 2},        // close code 1004
		{0x88, 0x82, 1, 2, 3, 4, 0x03 ^ 1, 0xee ^ 2},        // close code 1006
		{0x81, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4}, // 127 length MSB set
	}
	for i, frame := range bad {
		if _, _, err := readWSFrame(bufio.NewReader(bytes.NewReader(frame))); err == nil {
			t.Errorf("bad frame %d accepted", i)
		}
	}
	// Fragmented text start is readable with fin=false (the
	// serve loop owns the state machine).
	frame := []byte{0x01, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2}
	op, payload, fin, err := readWSFrameFin(bufio.NewReader(bytes.NewReader(frame)))
	if err != nil || op != 1 || fin || string(payload) != "hi" {
		t.Fatalf("fragment frame: op=%d fin=%v payload=%q err=%v", op, fin, payload, err)
	}
}

func TestBugfix3CScoreBoardTolerance(t *testing.T) {
	dir := tempDirRetry(t)
	path := filepath.Join(dir, driftlineStateFile)
	raw := `{"scores":[{"name":"floaty","score":123.9,"at":100},` +
		`{"name":"bad","score":"nope","at":1},` +
		`{"name":"str","score":"77","at":90},42]}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	st := &driftlineState{sessions: map[string]time.Time{}}
	st.ensureLoaded(dir)
	rows := st.scoresSnapshot(10)
	if len(rows) != 2 || rows[0].Name != "floaty" || rows[0].Score != 123 ||
		rows[1].Score != 77 {
		t.Fatalf("tolerant parse wrong: %+v", rows)
	}
	// Persist writes .bak; corrupt main recovers from it with
	// the original quarantined.
	if _, ok := st.addScore(dir, "new", 500); !ok {
		t.Fatal("addScore persist failed")
	}
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Fatalf(".bak missing: %v", err)
	}
	if err := os.WriteFile(path, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	st2 := &driftlineState{sessions: map[string]time.Time{}}
	st2.ensureLoaded(dir)
	if st2.scoreCount() != 3 {
		t.Fatalf("bak recovery count = %d, want 3", st2.scoreCount())
	}
	if bads, _ := filepath.Glob(path + ".bad-*"); len(bads) != 1 {
		t.Fatalf("corrupt board not quarantined: %v", bads)
	}
	// Directory switch back and forth does not duplicate.
	other := tempDirRetry(t)
	st2.ensureLoaded(other)
	st2.ensureLoaded(dir)
	if st2.scoreCount() != 3 {
		t.Fatalf("dir switch duplicated board: %d", st2.scoreCount())
	}
	// Past-stamped score keeps its event time.
	past := time.Now().Add(-time.Hour).Unix()
	entry, _ := st2.addScoreAt(dir, "bot", 400, past)
	if entry.At != past {
		t.Fatalf("addScoreAt stamped %d, want %d", entry.At, past)
	}
}

func TestBugfix3CAllowScoreCap(t *testing.T) {
	st := &driftlineState{sessions: map[string]time.Time{},
		scoreHits: map[string][]time.Time{}}
	for i := 0; i < 4096; i++ {
		st.scoreHits[fmt.Sprintf("k%d", i)] = []time.Time{time.Now()}
	}
	if st.allowScore("fresh-key") {
		t.Fatal("scoreHits table grew past hard cap")
	}
}

func TestBugfix3CBotYieldAndDailyRoll(t *testing.T) {
	now := time.Now()
	sim := &simState{started: now.Add(-time.Hour), lastTick: now,
		rng: rand.New(rand.NewSource(1))}
	for i := 0; i < 5; i++ {
		sim.bots = append(sim.bots, simBot{name: fmt.Sprintf("b%d", i),
			joined: now.Add(-time.Minute), leave: now.Add(time.Hour)})
	}
	cfg := simConfig{enabled: true, scale: 1, maxBots: simMaxBots, loc: time.Local}
	departed := sim.step(cfg, now, 2*time.Second, driftlineCapacity)
	if len(sim.bots) != 0 || len(departed) != 5 {
		t.Fatalf("full-room yield: bots=%d departed=%d", len(sim.bots), len(departed))
	}
	// A losing roll must not spend the daily budget.
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	st := &driftlineState{sessions: map[string]time.Time{},
		sim: &simState{}}
	leave := time.Date(2026, 12, 15, 20, 0, 0, 0, time.Local)
	var seed uint64
	for seed = 1; ; seed++ {
		r := rand.New(rand.NewSource(int64(seed ^ uint64(leave.Unix()))))
		if r.Float64() > 0.35 {
			break
		}
	}
	s.simMaybeScore(st, cfg, simBot{name: "vex", seed: seed, leave: leave}, leave)
	if st.sim.scoresToday != 0 {
		t.Fatalf("losing roll spent daily budget: %d", st.sim.scoresToday)
	}
	// simSeed reads identity under s.mu (race pin; meaningful
	// under -race with the writer below).
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			s.mu.Lock()
			s.serverIP = fmt.Sprintf("10.0.0.%d", i%250)
			s.mu.Unlock()
		}
	}()
	for i := 0; i < 200; i++ {
		_ = s.simSeed()
	}
	<-done
}
