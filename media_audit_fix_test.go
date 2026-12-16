package main

// Pins for the F3 audit fixes: public HLS https->http
// downgrade refusal (rewrite gate + fetch wiring), dark-shell
// error pages, no variable name on the public face, division
// card wording aligned with the traffic card, playlist body
// counted once (media, not site+media), and public img error
// bodies never relayed.

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMediaAuditFixPublicHLSRewriteDowngrade(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	exp := time.Now().Add(time.Hour).Unix()
	playlist := "#EXTM3U\n#EXTINF:4,\nhttp://cdn.example.com/a.ts\n" +
		"#EXTINF:4,\nhttps://cdn.example.com/b.ts\n" +
		"#EXTINF:4,\nc.ts\n#EXTINF:4,\n//cdn.example.com/d.ts\n"
	out, ok := s.mediaHLSRewriteMode(playlist,
		"https://origin.example.com/list.m3u8", 0, exp,
		mediaHLSFetch{public: true})
	if !ok {
		t.Fatal("public rewrite refused")
	}
	lines := strings.Split(out, "\n")
	// http child of an https base: dead link, never signed.
	if lines[2] != "seg?u=&sig=&exp=0&d=0" {
		t.Fatalf("http child not dead-linked: %q", lines[2])
	}
	if strings.Contains(out, "http://cdn.example.com") {
		t.Fatalf("http child leaked raw: %q", out)
	}
	// https / relative / protocol-relative children still sign.
	for _, i := range []int{4, 6, 8} {
		if !strings.HasPrefix(lines[i], "seg?u=") ||
			strings.HasPrefix(lines[i], "seg?u=&") {
			t.Fatalf("line %d not signed: %q", i, lines[i])
		}
	}
	// An http base has nothing to downgrade: http child signs.
	out, ok = s.mediaHLSRewriteMode(playlist,
		"http://origin.example.com/list.m3u8", 0, exp,
		mediaHLSFetch{public: true})
	if !ok || strings.Split(out, "\n")[2] == "seg?u=&sig=&exp=0&d=0" {
		t.Fatalf("http base http child wrongly dead-linked: %q", out)
	}
}

func TestMediaAuditFixPlaylistBodyCountedOnce(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	raw := "#EXTM3U\n#EXTINF:4,\nseg.ts\n"
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(raw)),
	}
	req := &requestHead{method: "GET", keepAlive: true,
		headers: map[string]string{"host": "example.test"},
		state:   s}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	exp := time.Now().Add(time.Hour).Unix()
	if !s.mediaHLSPlaylistRespCancelMode(bw, req, true,
		mediaHLSFetch{public: true},
		"https://cdn.example.com/list.m3u8", 0, exp, resp,
		time.Now(), nil) {
		t.Fatal("playlist answer did not keep alive")
	}
	_ = bw.Flush()
	if req.state != s {
		t.Fatal("req.state not restored after playlist write")
	}
	wire := buf.String()
	i := strings.Index(wire, "\r\n\r\n")
	if i < 0 {
		t.Fatalf("no header terminator: %.120q", wire)
	}
	body := wire[i+4:]
	_, total := s.trafficSnapshot()
	if total["site"].Out != 0 {
		t.Fatalf("playlist body double-counted as site: %+v",
			total["site"])
	}
	if total["media"].Out != int64(len(body)) ||
		total["media"].In != int64(len(raw)) {
		t.Fatalf("media ledger = %+v, want in=%d out=%d",
			total["media"], len(raw), len(body))
	}
}

func TestMediaAuditFixPublicFaceAndDivisionCard(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t),
		envOverrides: map[string]string{"MEDIA_PUBLIC_FETCH": "0"}}
	face := s.mediaFacePage()
	if !strings.Contains(face, "公开转发已关闭") {
		t.Fatalf("closed face missing note: %.200q", face)
	}
	if strings.Contains(face, "MEDIA_PUBLIC_FETCH") {
		t.Fatal("public face leaks MEDIA_PUBLIC_FETCH variable name")
	}
	card := s.mediaDivisionCard()
	if strings.Contains(card, "未接入统计") {
		t.Fatalf("division card still claims node bytes unmeasured: %q",
			card)
	}
	if strings.Contains(string(s.mediaStatsJSON()), "未接入") {
		t.Fatal("stats JSON still claims node bytes unmeasured")
	}
	if !strings.Contains(card, "节点字节已在流量统计卡按 TCP/UDP/WS") ||
		!strings.Contains(card, "只计与客户端往来的一腿") {
		t.Fatalf("division card not aligned with traffic card: %q", card)
	}
}

// Wiring pins that cannot be exercised without a public
// upstream (the SSRF gate rightly refuses loopback fixtures):
// the three HLS fetches (playlist/segment/sniff) go
// through mediaPolicyHLS, which refuses downgrades on the
// public face and on port-allowance library chains,
// the two operator error pages use the dark shell, and the
// public img route refuses error statuses before streaming.
func TestMediaAuditFixWiringPins(t *testing.T) {
	hls, err := os.ReadFile("media_hls.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(hls),
		"mediaPolicyHLS(f, allowedPort)"); n != 3 {
		t.Fatalf("mediaPolicyHLS wiring count = %d, want 3 "+
			"(playlist/segment/sniff)", n)
	}
	media, err := os.ReadFile("media.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(media)
	for _, bare := range []string{
		`[]byte("<p>作废失败`, `[]byte("<p>添加失败`} {
		if strings.Contains(src, bare) {
			t.Fatalf("bare HTML error page remains: %s", bare)
		}
	}
	for _, shell := range []string{
		`mediaPageHead("入口作废")`, `mediaPageHead("添加媒体")`} {
		if !strings.Contains(src, shell) {
			t.Fatalf("dark-shell error page missing: %s", shell)
		}
	}
	if !strings.Contains(src,
		"if resp.StatusCode >= 400 || resp.StatusCode == 300 ||") {
		t.Fatal("public img error-status refusal missing")
	}
}
