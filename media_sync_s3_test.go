package main

// Sync group S3 pins: the global playlist-rewrite semaphore
// (capacity 1, library + public shared, context-timeout wait,
// honest 429) and the MEDIA_PUBLIC_FETCH console field
// (default on) with its console field order, TRAFFIC_MANUAL_*
// included.

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func syncS3ServePlaylist(t *testing.T, s *runtimeState,
	f mediaHLSFetch) string {
	t.Helper()
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	req := &requestHead{method: "GET",
		headers: map[string]string{}, keepAlive: true}
	resp := &http.Response{StatusCode: 200,
		Header: http.Header{
			"Content-Type": {"application/vnd.apple.mpegurl"}},
		Body: io.NopCloser(strings.NewReader(
			"#EXTM3U\nseg1.ts\n"))}
	s.mediaHLSPlaylistRespCancelMode(bw, req, true, f,
		"https://cdn.example.com/v/master.m3u8", 0, 0, resp,
		time.Now(), nil)
	_ = bw.Flush()
	return buf.String()
}

func TestSyncS3HLSRewriteSemaphoreShared(t *testing.T) {
	if cap(mediaHLSRewriteSem) != 1 {
		t.Fatalf("rewrite semaphore capacity %d, want 1",
			cap(mediaHLSRewriteSem))
	}
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	item := &mediaItem{ID: "i1",
		URL: "https://cdn.example.com/v/master.m3u8"}

	oldWait := mediaHLSRewriteWait
	mediaHLSRewriteWait = 100 * time.Millisecond
	defer func() { mediaHLSRewriteWait = oldWait }()

	// Hold the one slot: both faces must queue for the wait
	// budget, then refuse honestly with 429 -- never rewrite
	// anyway, never serve the playlist unrewritten.
	mediaHLSRewriteSem <- struct{}{}
	for _, tc := range []struct {
		name string
		f    mediaHLSFetch
	}{
		{"library", mediaHLSItemFetch(item)},
		{"public", mediaHLSFetch{public: true}},
	} {
		start := time.Now()
		out := syncS3ServePlaylist(t, s, tc.f)
		if elapsed := time.Since(start); elapsed < 80*time.Millisecond {
			t.Errorf("%s: refused after %v, want a queued wait",
				tc.name, elapsed)
		}
		if !strings.Contains(out, "429") ||
			!strings.Contains(out, "Retry-After") {
			t.Errorf("%s: want honest 429 + Retry-After, got %.200q",
				tc.name, out)
		}
		if strings.Contains(out, "cdn.example.com") ||
			strings.Contains(out, "seg1.ts") {
			t.Errorf("%s: unrewritten playlist leaked: %.200q",
				tc.name, out)
		}
	}
	<-mediaHLSRewriteSem

	// Slot free: the same playlist rewrites and serves 200,
	// and the slot is returned afterwards.
	out := syncS3ServePlaylist(t, s, mediaHLSItemFetch(item))
	if !strings.Contains(out, "200") ||
		!strings.Contains(out, "/media/hls/i1/r?") {
		t.Fatalf("playlist after release wrong: %.200q", out)
	}
	if len(mediaHLSRewriteSem) != 0 {
		t.Fatal("rewrite slot not released after serving")
	}
}

func TestSyncS3MediaPublicFetchFieldAndOrder(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t),
		envOverrides: map[string]string{}}
	var field *adminField
	for i, f := range adminFields("secret") {
		if f.key == "MEDIA_PUBLIC_FETCH" {
			field = &adminFields("secret")[i]
		}
	}
	if field == nil {
		t.Fatal("MEDIA_PUBLIC_FETCH missing from secret fields")
	}
	if field.kind != "toggle" || field.restart {
		t.Fatalf("MEDIA_PUBLIC_FETCH kind=%q restart=%v, want toggle/false",
			field.kind, field.restart)
	}
	// Default on: unset displays on (and the reader agrees),
	// so an unchanged save cannot pin it off.
	if got := s.adminFieldCurrent(*field); got != "1" ||
		!s.mediaPublicFetchEnabled() {
		t.Fatalf("unset MEDIA_PUBLIC_FETCH current=%q enabled=%v, want 1/true",
			got, s.mediaPublicFetchEnabled())
	}
	for v, want := range map[string]string{
		"0": "0", "off": "0", "disable": "0",
		"1": "1", "enable": "1",
		// Unrecognised spelling: reader fails closed, the
		// toggle must display that truth, not default-on.
		"flase": "0",
	} {
		s.envOverrides["MEDIA_PUBLIC_FETCH"] = v
		if got := s.adminFieldCurrent(*field); got != want {
			t.Errorf("MEDIA_PUBLIC_FETCH=%q current=%q, want %q",
				v, got, want)
		}
		if enabled := s.mediaPublicFetchEnabled(); enabled != (want == "1") {
			t.Errorf("MEDIA_PUBLIC_FETCH=%q enabled=%v, want %v",
				v, enabled, want == "1")
		}
	}
	delete(s.envOverrides, "MEDIA_PUBLIC_FETCH")

	// Console order: media group together, traffic-manual
	// pair right after it, all before the notify group --
	// in the order list and in the rendered field sequence.
	wantOrder := []string{"MEDIA_ENABLE", "MEDIA_PUBLIC_FETCH",
		"MEDIA_PUBLIC_IMG", "MEDIA_MAX_STREAMS",
		"TRAFFIC_MANUAL_TOTAL_BYTES", "TRAFFIC_MANUAL_NOTE",
		"NOTIFY_ON"}
	assertOrder := func(name string, keys []string) {
		t.Helper()
		pos := map[string]int{}
		for i, k := range keys {
			if _, dup := pos[k]; dup {
				t.Errorf("%s: %s listed twice", name, k)
			}
			pos[k] = i
		}
		for i := 1; i < len(wantOrder); i++ {
			a, aok := pos[wantOrder[i-1]]
			b, bok := pos[wantOrder[i]]
			if !aok || !bok {
				t.Errorf("%s: %s/%s missing", name,
					wantOrder[i-1], wantOrder[i])
				continue
			}
			if a >= b {
				t.Errorf("%s: %s (at %d) must precede %s (at %d)",
					name, wantOrder[i-1], a, wantOrder[i], b)
			}
		}
	}
	assertOrder("consoleFieldOrder", consoleFieldOrder())
	var rendered []string
	for _, f := range consoleOrderedFields(adminFields("secret")) {
		rendered = append(rendered, f.key)
	}
	assertOrder("consoleOrderedFields", rendered)
}
