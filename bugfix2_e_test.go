package main

// Bug-hunt round 3, group E (media/gallery/presence): regression
// pins for the P1/P2 fixes in media.go, media_hls.go, gallery.go
// and presence_ws.go.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func bugfix2EMediaState(t *testing.T) *runtimeState {
	t.Helper()
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	st.Items = append(st.Items, &mediaItem{ID: "item1",
		URL: "https://origin.example:8443/v/master.m3u8", Kind: "hls"})
	rt.mu.Unlock()
	return s
}

// Playlist fetch takes a stream slot; segment ports are restricted
// to 80/443 or the item's own port, on every hop.
func TestBugfix2EHLSPlaylistSlotAndSegmentPorts(t *testing.T) {
	s := bugfix2EMediaState(t)
	exp := time.Now().Add(time.Hour).Unix()
	sig := s.mediaSign("hls", "item1", exp)
	req := &requestHead{method: "GET", path: "/media/hls/item1/index.m3u8",
		rawPath: "/media/hls/item1/index.m3u8",
		query:   "sig=" + sig + "&exp=" + strconv.FormatInt(exp, 10),
		headers: map[string]string{}}
	// Fill both slots: the playlist must now refuse, not fetch free.
	if !s.mediaAcquire() || !s.mediaAcquire() {
		t.Fatal("slots refused")
	}
	var out bytes.Buffer
	s.mediaHLS(bufio.NewWriter(&out), req, true, "item1/index.m3u8")
	if !strings.Contains(out.String(), "429") {
		t.Fatalf("playlist over cap = %.120q, want 429", out.String())
	}
	s.mediaRelease()
	s.mediaRelease()

	for raw, wantErr := range map[string]bool{
		"https://8.8.8.8:9999/seg.ts": true,  // arbitrary public port
		"https://8.8.8.8:8443/seg.ts": false, // item's own port
		"https://8.8.8.8/seg.ts":      false,
		"http://8.8.8.8:8080/seg.ts":  true,
		"https://8.8.8.8:2375/seg.ts": true,
		"https://8.8.8.8:5900/seg.ts": true,
	} {
		u, _ := url.Parse(raw)
		_, err := mediaValidateTarget(context.Background(), u,
			mediaFetchPolicy{extraPort: 8443})
		if (err != nil) != wantErr {
			t.Errorf("mediaValidateTarget(%s) err=%v wantErr=%v", raw, err, wantErr)
		}
	}
	// Redirect-hop policy is the same validator inside the fetch:
	// a disallowed first hop errors before any dial.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := s.mediaFetchPolicy(ctx, "https://8.8.8.8:9999/x.ts",
		"GET", nil, mediaFetchPolicy{extraPort: 8443}); err == nil {
		t.Fatal("segment fetch to arbitrary port allowed")
	}
	// Depth outside the signed budget is refused before fetch.
	bad := &requestHead{method: "GET", headers: map[string]string{},
		query: "u=" + base64.RawURLEncoding.EncodeToString(
			[]byte("https://8.8.8.8/seg.ts")) + "&d=99&sig=x&exp=" +
			strconv.FormatInt(exp, 10)}
	out.Reset()
	s.mediaHLS(bufio.NewWriter(&out), bad, true, "item1/r")
	if !strings.Contains(out.String(), "404") {
		t.Fatalf("depth 99 = %.120q, want 404", out.String())
	}
}

// Rewrite: every URI attribute, child expiry bounded by parent,
// data: keys untouched, non-http targets never signed or leaked,
// amplification caps refuse instead of expanding.
func TestBugfix2EHLSRewriteBounds(t *testing.T) {
	s := bugfix2EMediaState(t)
	parentExp := time.Now().Add(10 * time.Minute).Unix()
	pl := "#EXTM3U\n" +
		"#EXT-X-MEDIA:TYPE=AUDIO,URI=\"a.m3u8\",GROUP-ID=\"g\",URI=\"b.m3u8\"\n" +
		"#EXT-X-KEY:METHOD=AES-128,URI=\"data:text/plain;base64,AAAA\"\n" +
		"#EXT-X-KEY:METHOD=AES-128,URI=\"file:///etc/passwd\"\n" +
		"seg1.ts\n"
	out, ok := s.mediaHLSRewriteExp(pl, "https://origin.example:8443/v/m.m3u8",
		"item1", 0, parentExp)
	if !ok {
		t.Fatal("rewrite refused a normal playlist")
	}
	if strings.Count(out, "/media/hls/item1/r?u=") < 3 {
		t.Fatalf("not every URI rewritten:\n%s", out)
	}
	if !strings.Contains(out, `URI="data:text/plain;base64,AAAA"`) {
		t.Fatalf("data: key mangled:\n%s", out)
	}
	if strings.Contains(out, "file:///etc/passwd") ||
		strings.Contains(out, "a.m3u8\"") || strings.Contains(out, "\nseg1.ts") {
		t.Fatalf("original URI leaked:\n%s", out)
	}
	if !strings.Contains(out, "&exp="+strconv.FormatInt(parentExp, 10)) {
		t.Fatalf("child expiry not bounded by parent:\n%s", out)
	}
	// Amplification: thousands of two-byte lines must refuse.
	var big strings.Builder
	big.WriteString("#EXTM3U\n")
	for i := 0; i < mediaHLSMaxURIs+10; i++ {
		big.WriteString("a\n")
	}
	if _, ok := s.mediaHLSRewriteExp(big.String(),
		"https://origin.example/v/m.m3u8", "item1", 0, parentExp); ok {
		t.Fatal("over-cap playlist rewrite allowed (amplification)")
	}
	if got := s.mediaHLSRewrite(big.String(),
		"https://origin.example/v/m.m3u8", "item1", 0); got != "" {
		t.Fatal("legacy rewrite wrapper did not refuse over-cap playlist")
	}
}

// Statistics: out counts only flushed bytes, cap delivers exactly
// to the cap, failures record attempts without moving LastPlay,
// the stats ring trims by copy, idle upstream is cancelled.
func TestBugfix2EMediaStatsHonesty(t *testing.T) {
	s := bugfix2EMediaState(t)
	req := &requestHead{method: "GET", keepAlive: true,
		headers: map[string]string{}}
	payload := bytes.Repeat([]byte("x"), 100<<10)
	mkResp := func() *http.Response {
		return &http.Response{StatusCode: 200,
			Header:        http.Header{"Content-Type": []string{"video/mp4"}},
			ContentLength: int64(len(payload)),
			Body:          io.NopCloser(bytes.NewReader(payload))}
	}
	_, out, complete := s.mediaStreamUpstream(
		bufio.NewWriter(io.Discard), req, mkResp(), 1024)
	if complete || out != 1024 {
		t.Fatalf("cap stream out=%d complete=%v, want 1024/false", out, complete)
	}
	// Flush failure: nothing may be counted as delivered.
	failW := &bugfix2EFailWriter{}
	_, out, complete = s.mediaStreamUpstream(
		bufio.NewWriterSize(failW, 64), req, mkResp(), 0)
	if complete || out != 0 {
		t.Fatalf("failed stream out=%d complete=%v, want 0/false", out, complete)
	}
	// Idle watchdog cancels a silent upstream.
	oldIdle := mediaStreamIdle
	mediaStreamIdle = 50 * time.Millisecond
	defer func() { mediaStreamIdle = oldIdle }()
	cancelled := make(chan struct{})
	var once sync.Once
	blockResp := &http.Response{StatusCode: 200,
		Header:        http.Header{"Content-Type": []string{"video/mp4"}},
		ContentLength: -1,
		Body:          io.NopCloser(&bugfix2EBlockReader{ch: cancelled})}
	done := make(chan bool, 1)
	go func() {
		_, _, c := s.mediaStreamUpstreamCtx(bufio.NewWriter(io.Discard),
			req, blockResp, 0, func() { once.Do(func() { close(cancelled) }) })
		done <- c
	}()
	select {
	case c := <-done:
		if c {
			t.Fatal("idle-cut stream reported complete")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("idle watchdog never cancelled silent upstream")
	}
	// Failed attempt: recorded, LastPlay unmoved, BytesOut real.
	s.mediaRecord(mediaStat{At: 1000, Item: "item1", Kind: "prog",
		Out: 10, Status: 502})
	s.mediaRecord(mediaStat{At: 2000, Item: "item1", Kind: "prog",
		Out: 5, Status: 200})
	it := s.mediaFind("item1")
	if it.LastPlay != 2000 || it.BytesOut != 15 {
		t.Fatalf("item LastPlay=%d BytesOut=%d, want 2000/15",
			it.LastPlay, it.BytesOut)
	}
	for i := 0; i < 600; i++ {
		s.mediaRecord(mediaStat{At: int64(3000 + i), Kind: "img", Status: 200})
	}
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	nStats, capStats := len(st.Stats), cap(st.Stats)
	rt.mu.Unlock()
	if nStats != 512 || capStats > 1024 {
		t.Fatalf("stats ring len=%d cap=%d, want 512/bounded", nStats, capStats)
	}
}

type bugfix2EFailWriter struct{ n int }

func (w *bugfix2EFailWriter) Write(p []byte) (int, error) {
	w.n += len(p)
	if w.n > 512 {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

type bugfix2EBlockReader struct{ ch chan struct{} }

func (r *bugfix2EBlockReader) Read(p []byte) (int, error) {
	<-r.ch
	return 0, io.ErrUnexpectedEOF
}

// Desk/entry: entry cookie cannot mint, epoch bump revokes, CSRF
// survives midnight, eviction keeps the just-added item, imgRL
// sweeps, desk rendering does not race the ledger.
func TestBugfix2EMediaDeskAndEntry(t *testing.T) {
	s := bugfix2EMediaState(t)
	exp := time.Now().Add(time.Hour).Unix()
	sig := s.mediaEntrySign(exp)
	if !s.mediaEntryVerify(sig, exp) {
		t.Fatal("entry sig does not verify")
	}
	// Entry-cookie desk shows no mintable link.
	deskEntry := s.mediaDeskPage(false)
	if strings.Contains(deskEntry, "/media/enter?sig=") {
		t.Fatal("entry-cookie desk leaks a fresh entry link (self-renewal)")
	}
	deskAdmin := s.mediaDeskPage(true)
	if !strings.Contains(deskAdmin, "/media/enter?sig=") ||
		!strings.Contains(deskAdmin, "/media/entry/rotate") {
		t.Fatal("admin desk missing entry link / revoke form")
	}
	// Auth kind distinguishes entry from nobody.
	req := &requestHead{headers: map[string]string{
		"cookie": fmt.Sprintf("driftline_media=%s.%d", sig, exp)}}
	if got := s.mediaAuthKind(req); got != 1 {
		t.Fatalf("entry cookie auth kind = %d, want 1", got)
	}
	// Revoke: bump epoch, old link/cookie die.
	st := s.mediaLoad()
	rt := s.mediaRT()
	rt.mu.Lock()
	st.EntryEpoch++
	s.mediaSaveLocked(rt)
	rt.mu.Unlock()
	if s.mediaEntryVerify(sig, exp) || s.mediaAuthKind(req) != 0 {
		t.Fatal("entry credential survived epoch revocation")
	}
	// CSRF: yesterday's form still submits.
	if !s.mediaCSRFValid(s.mediaCSRFDay(time.Now().AddDate(0, 0, -1))) {
		t.Fatal("yesterday CSRF rejected (midnight form death)")
	}
	if s.mediaCSRFValid("bogus") || s.mediaCSRFValid("") {
		t.Fatal("bogus CSRF accepted")
	}
	// Eviction: just-added (LastPlay=0, newest AddedAt) survives.
	full := &mediaState{}
	for i := 0; i < 200; i++ {
		full.Items = append(full.Items, &mediaItem{
			ID: strconv.Itoa(i), AddedAt: int64(i), LastPlay: int64(i)})
	}
	full.Items = append(full.Items, &mediaItem{ID: "new", AddedAt: 9999})
	mediaEvictLocked(full)
	found := false
	for _, it := range full.Items {
		if it.ID == "new" {
			found = true
		}
	}
	if !found || len(full.Items) != 200 {
		t.Fatalf("just-added item evicted: found=%v len=%d", found, len(full.Items))
	}
	// imgRL sweep: expired keys are dropped on the next request.
	t.Setenv("MEDIA_PUBLIC_IMG", "1")
	rt.mu.Lock()
	for i := 0; i < 600; i++ {
		rt.imgRL[fmt.Sprintf("old-%d", i)] =
			[]time.Time{time.Now().Add(-time.Hour)}
	}
	rt.mu.Unlock()
	imgReq := &requestHead{method: "GET", remote: "192.0.2.9:1",
		headers: map[string]string{},
		query: "u=" + base64.RawURLEncoding.EncodeToString(
			[]byte("https://8.8.8.8/x.png"))}
	// Saturate this client's bucket so no fetch is attempted.
	rt.mu.Lock()
	key := s.clientRateKey(imgReq)
	for i := 0; i < 10; i++ {
		rt.imgRL[key] = append(rt.imgRL[key], time.Now())
	}
	rt.mu.Unlock()
	var out bytes.Buffer
	s.mediaImg(bufio.NewWriter(&out), imgReq, true)
	rt.mu.Lock()
	remaining := len(rt.imgRL)
	rt.mu.Unlock()
	if remaining > 2 {
		t.Fatalf("imgRL not swept: %d keys remain", remaining)
	}
	// Desk render vs ledger writes (run with -race).
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_ = s.mediaDeskPage(n%2 == 0)
				s.mediaRecord(mediaStat{At: time.Now().Unix(),
					Item: "item1", Kind: "prog", Out: 1, Status: 200})
			}
		}(i)
	}
	wg.Wait()
	// Explicit stream cap clamps instead of resetting.
	t.Setenv("MEDIA_MAX_STREAMS", "8")
	if got := s.mediaMaxStreams(); got != 4 {
		t.Fatalf("MEDIA_MAX_STREAMS=8 -> %d, want clamp 4", got)
	}
}

// Gallery: unknown slug generates nothing and 404s by contract,
// page bytes reconcile with served bytes, canonical/prev/next and
// lazy dimensioned images are present.
func TestBugfix2EGalleryHonesty(t *testing.T) {
	if data, item := galleryPNG("no-such-slug"); data != nil || item != nil {
		t.Fatal("unknown gallery slug returned data")
	}
	page := galleryPage(2)
	for _, want := range []string{
		`<link rel="canonical" href="/gallery/2">`,
		`<link rel="prev" href="/gallery/1">`,
		`aria-current="page"`, `loading="lazy"`, `height="`,
		`href="/gallery/1"`, `href="/gallery/2"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("gallery page missing %q", want)
		}
	}
	// Every per-picture byte claim equals the served PNG length.
	for _, it := range galleryItems[6:] {
		data, _ := galleryPNG(it.Slug)
		claim := fmt.Sprintf("%s (%s, %dx%d, %d bytes)",
			it.Title, it.Kind, it.W, it.H, len(data))
		if !strings.Contains(page, claim) {
			t.Errorf("gallery claim %q not on page", claim)
		}
	}
	// If a grand total is claimed it must be the real total.
	if i := strings.Index(page, " bytes in total"); i >= 0 {
		rest := page[:i]
		j := strings.LastIndex(rest, ", ")
		claimed, err := strconv.Atoi(rest[j+2:])
		if err != nil || claimed != galleryTotalBytes() {
			t.Fatalf("claimed total %q != real %d", rest[j+2:], galleryTotalBytes())
		}
	}
	// Clamped page canonicalises to the page actually served.
	if p := galleryPage(999); !strings.Contains(p,
		`<link rel="canonical" href="/gallery/2">`) {
		t.Fatal("out-of-range gallery page not canonicalised")
	}
}

// Presence: atomic capacity, union counting, origin gate, frame
// validation, ping inside idle.
func TestBugfix2EPresenceGateAndUnion(t *testing.T) {
	if presenceWSPing >= presenceWSIdle {
		t.Fatal("server ping not inside idle deadline (必断)")
	}
	// Atomic reserve: exactly capacity winners under concurrency.
	st := &driftlineState{sessions: map[string]time.Time{}}
	var wg sync.WaitGroup
	wins := make(chan bool, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); wins <- st.presenceReserve() }()
	}
	wg.Wait()
	close(wins)
	n := 0
	for w := range wins {
		if w {
			n++
		}
	}
	// Presence leaves relayReserveSlots for the relay gate
	// (fake-session presence must not fill the room).
	if n != driftlineCapacity-relayReserveSlots {
		t.Fatalf("presenceReserve winners = %d, want %d", n,
			driftlineCapacity-relayReserveSlots)
	}
	// Origin gate.
	mkReq := func(origin, host string) *requestHead {
		return &requestHead{headers: map[string]string{
			"origin": origin, "host": host}}
	}
	if presenceOriginOK(mkReq("https://evil.example", "game.example")) {
		t.Fatal("cross-site origin accepted")
	}
	if !presenceOriginOK(mkReq("https://game.example", "game.example")) {
		t.Fatal("same-site origin rejected")
	}
	if !presenceOriginOK(mkReq("", "game.example")) {
		t.Fatal("origin-less client rejected")
	}
	if presenceOriginOK(mkReq("null", "game.example")) {
		t.Fatal("opaque origin accepted")
	}
	// Frame validation: RSV, reserved opcode, fragmented/oversized
	// control, 1-byte close all end the socket.
	bad := [][]byte{
		{0xc1, 0x80, 1, 2, 3, 4},           // RSV1 set
		{0x83, 0x80, 1, 2, 3, 4},           // reserved opcode 3
		{0x09, 0x80, 1, 2, 3, 4},           // fragmented ping
		{0x88, 0x81, 1, 2, 3, 4, 0x03 ^ 1}, // 1-byte close
		{0x89, 0xfe, 0, 126, 1, 2, 3, 4},   // oversized ping
	}
	for i, frame := range bad {
		if _, _, err := readWSFrame(bufio.NewReader(bytes.NewReader(frame))); err == nil {
			t.Errorf("bad frame %d accepted", i)
		}
	}
	// Union counting over a real socket: an unrelated session plus
	// this socket's browser = 2; the socket alone with its own
	// session = 1 (never double-counted).
	s := &runtimeState{baseDir: tempDirRetry(t), runtimeDir: tempDirRetry(t)}
	drift := s.driftState()
	drift.touchSession("c:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true)
	client, server := net.Pipe()
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	req := &requestHead{method: "GET", path: "/api/presence",
		rawPath: "/api/presence", remote: "192.0.2.7:1234",
		headers: map[string]string{
			"upgrade": "websocket", "connection": "Upgrade",
			"sec-websocket-key": key, "sec-websocket-version": "13",
			"cookie": "driftline_session=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.servePresenceWS(server, bufio.NewReader(server),
			bufio.NewWriter(server), req)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(client)
	var head strings.Builder
	for !strings.HasSuffix(head.String(), "\r\n\r\n") {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read 101: %v", err)
		}
		head.WriteString(line)
	}
	// playersOnline is max(sessions+udp, joined) in site_time.go;
	// with the socket's session joined, sessions=2 joined=1 -> 2.
	// Before the fix sessions=1 joined=1 -> 1 (undercount).
	deadline := time.Now().Add(2 * time.Second)
	for drift.playersOnline() != 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := drift.playersOnline(); got != 2 {
		t.Fatalf("online with session+socket browsers = %d, want 2 (union)", got)
	}
	cls := []byte{0x88, 0x80, 9, 9, 9, 9}
	if _, err := client.Write(cls); err != nil {
		t.Fatal(err)
	}
	_, _ = br.Read(make([]byte, 2))
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("presence handler did not return")
	}
}
