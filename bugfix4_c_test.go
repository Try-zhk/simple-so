package main

// Regression pins for bug-fix4 group C (media/gallery/bot/spectate).

import (
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBugfix4CHLSApostropheLeak(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	pl := "#EXTM3U\n" +
		"#EXT-X-MEDIA:NAME=Director's,URI=\"https://cdn.example.com/a.m3u8\"\n" +
		"#EXT-X-MEDIA:NAME=\"Director's cut\",URI=\"https://cdn.example.com/b.m3u8\"\n" +
		"#EXT-X-MEDIA:NAME='Director's',URI=\"https://cdn.example.com/c.m3u8\"\n" +
		"#EXT-X-MEDIA:NAME=\"URI=keep\",URI=\"https://cdn.example.com/d.m3u8\"\n"
	out, ok := s.mediaHLSRewriteExp(pl,
		"https://cdn.example.com/m.m3u8", "i1", 0, 0)
	if !ok {
		t.Fatal("rewrite failed")
	}
	for _, leak := range []string{"cdn.example.com/a", "cdn.example.com/b",
		"cdn.example.com/c", "cdn.example.com/d"} {
		if strings.Contains(out, leak) {
			t.Errorf("apostrophe leak %s:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, `NAME="URI=keep"`) {
		t.Errorf("quoted non-URI attribute mangled:\n%s", out)
	}
}

func TestBugfix4CIPv6SpecialAndRangeSniff(t *testing.T) {
	for _, ip := range []string{"2001:1::1", "2001:2::1", "2001:3::1",
		"2001:4:112::1", "2001:5::1", "2001:10::1", "2001:20::1",
		"2001:db8::1", "2002:7f00:1::", "3fff::1", "64:ff9b::7f00:1",
		"5f00::1"} {
		if !mediaIPBlocked(net.ParseIP(ip)) {
			t.Errorf("special IPv6 allowed: %s", ip)
		}
	}
	for _, ip := range []string{"2606:4700:4700::1111", "2001:4860:4860::8888"} {
		if mediaIPBlocked(net.ParseIP(ip)) {
			t.Errorf("public IPv6 blocked: %s", ip)
		}
	}
	for rng, want := range map[string]bool{
		"": false, "bytes=0-511": false, "bytes=0-": false,
		"bytes=100-200": true, "bytes=-500": true,
		"bytes=0-1,5-6": true, "items=0-1": true,
	} {
		if got := mediaRangeSkipsHead(rng); got != want {
			t.Errorf("mediaRangeSkipsHead(%q)=%v want %v", rng, got, want)
		}
	}
	if !mediaGenericCT("application/octet-stream") ||
		!mediaGenericCT("") || mediaGenericCT("video/mp2t") {
		t.Error("generic CT classification wrong")
	}
}

func TestBugfix4CMaterializeWorkersAndWSRate(t *testing.T) {
	defer func(prev bool) { lowMemMode = prev }(lowMemMode)
	lowMemMode = true
	if galleryMaterializeWorkers() != 1 {
		t.Fatal("lowmem materialize workers != 1")
	}
	lowMemMode = false
	if galleryMaterializeWorkers() != 2 {
		t.Fatal("roomy materialize workers != 2")
	}
	var lim wsFrameLimiter
	now := time.Now()
	for i := 0; i < 60; i++ {
		if !lim.allow(now) {
			t.Fatalf("burst frame %d refused", i)
		}
	}
	if lim.allow(now) {
		t.Fatal("frame flood past burst allowed")
	}
	if !lim.allow(now.Add(200 * time.Millisecond)) {
		t.Fatal("refilled token refused")
	}
	if !strings.Contains(spectatePage, "AbortController") ||
		!strings.Contains(spectatePage, "document.hidden") {
		t.Fatal("spectate polling/timeout missing")
	}
}

func TestBugfix4CBotScoreSpacingAndRooms(t *testing.T) {
	s := simTestState(map[string]string{"SIM_TZ": "UTC"})
	s.runtimeDir = tempDirRetry(t)
	st := s.driftState()
	leave := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	st.mu.Lock()
	st.sim = &simState{started: leave.Add(-time.Hour), lastTick: leave,
		rng: rand.New(rand.NewSource(1))}
	for i, room := range []int{0, 0, 1, 2, 2, 2} {
		st.sim.bots = append(st.sim.bots, simBot{
			name: string(rune('a' + i)), room: room,
			joined: leave.Add(-time.Minute), leave: leave.Add(time.Hour)})
	}
	st.mu.Unlock()
	snap := s.snapshot(leave)
	if len(snap.rooms) != 3 || snap.rooms[0].Players != 2 ||
		snap.rooms[1].Players != 1 || snap.rooms[2].Players != 3 {
		t.Fatalf("rooms not from bot assignment: %+v", snap.rooms)
	}
	// Yield burst: two winning departures at the same instant
	// land at most one bot score; +21 min lands the next.
	cfg := simConfig{enabled: true, scale: 1, maxBots: simMaxBots,
		loc: time.UTC}
	win := func(at time.Time) uint64 {
		for seed := uint64(1); ; seed++ {
			r := rand.New(rand.NewSource(int64(seed ^ uint64(at.Unix()))))
			if r.Float64() <= 0.35 {
				return seed
			}
		}
	}
	s.simMaybeScore(st, cfg, simBot{name: "vex", seed: win(leave),
		leave: leave}, leave)
	s.simMaybeScore(st, cfg, simBot{name: "mira", seed: win(leave),
		leave: leave}, leave)
	if got := st.scoreCount(); got != 1 {
		t.Fatalf("burst landed %d bot scores, want 1", got)
	}
	later := leave.Add(21 * time.Minute)
	s.simMaybeScore(st, cfg, simBot{name: "juno", seed: win(later),
		leave: later}, later)
	if got := st.scoreCount(); got != 2 {
		t.Fatalf("spaced bot score missing: count=%d", got)
	}
}

func TestBugfix4CEngineCorruptBakPreserved(t *testing.T) {
	// Main missing, .bak corrupt: quarantine, never overwrite.
	dir := tempDirRetry(t)
	path := filepath.Join(dir, driftlineStateFile)
	if err := os.WriteFile(path+".bak", []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	st := &driftlineState{sessions: map[string]time.Time{}}
	st.ensureLoaded(dir)
	bad, _ := filepath.Glob(path + ".bak.bad-*")
	if len(bad) != 1 {
		t.Fatalf("corrupt .bak not quarantined: %v", bad)
	}
	if raw, _ := os.ReadFile(bad[0]); string(raw) != "{corrupt" {
		t.Fatalf("quarantined .bak altered: %q", raw)
	}
	// Main and .bak both corrupt: both quarantined.
	dir2 := tempDirRetry(t)
	path2 := filepath.Join(dir2, driftlineStateFile)
	_ = os.WriteFile(path2, []byte("{bad-main"), 0600)
	_ = os.WriteFile(path2+".bak", []byte("{bad-bak"), 0600)
	st2 := &driftlineState{sessions: map[string]time.Time{}}
	st2.ensureLoaded(dir2)
	for _, pat := range []string{path2 + ".bad-*", path2 + ".bak.bad-*"} {
		if m, _ := filepath.Glob(pat); len(m) != 1 {
			t.Fatalf("quarantine missing for %s: %v", pat, m)
		}
	}
}

// Source-face pin (auxiliary): launcher faces are Python/JS
// and cannot be exercised from Go tests; this only guards
// against a face silently dropping a shared behaviour
// marker. Behaviour itself is pinned by the launcher
// syntax/gate suite and the Go-side face tests.
func TestBugfix4CLauncherFaces(t *testing.T) {
	for _, name := range []string{
		"launcher/python/thin/app.py", "launcher/python/offline/app.py",
		"launcher/node/thin/index.js", "launcher/node/offline/index.js",
	} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		wants := []string{"max-age=86400", "AbortController",
			"document.hidden", "4096", "1200"}
		if strings.Contains(name, "/thin/") {
			// 1024 = thin fetch-size cap (4*1024*1024);
			// offline has no fetch channel, so no cap to pin.
			wants = append(wants, "1024")
		}
		for _, want := range wants {
			if !strings.Contains(src, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
		if strings.Contains(src, "page=(") ||
			strings.Contains(src, "setInterval(poll") {
			t.Errorf("%s still honours ?page= or bare interval poll", name)
		}
		if !strings.Contains(src, "min(32,") &&
			!strings.Contains(src, "Math.min(32,") {
			t.Errorf("%s players_online not capped at capacity", name)
		}
	}
	// Eviction rollback snapshot (mediaAdd persist failure).
	raw, err := os.ReadFile("media.go")
	if err != nil {
		t.Fatal(err)
	}
	pipe, err := os.ReadFile("media_pipeline.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "savedItems") ||
		!strings.Contains(string(pipe), "mediaProbePlaylist") {
		t.Fatal("media rollback/sniff missing")
	}
}
