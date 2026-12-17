package main

import (
	"strings"
	"testing"
)

// The shooter upgrade: the live page and both retired templates serve
// the same vertical shoot-em-up, adapted from pimenta (MIT) with the
// attribution in the script and on the about page, no external assets
// and no trace of the old ring/storm arena or the food theme.

var shmupMarkers = []string{
	"vertical shooter",
	"capital ship every fifth wave",
	"CAPITAL SHIP",
	"spawnBoss",
	"gunship",
	"interceptor",
	"drone",
	"Spread shot online",
	"Engine boost online",
	"Shield up",
	"Endless",
	"SELECT AN UPGRADE",
	"Falcon",
	"Wraith",
	"Titan",
	"touchstart",
	"touchmove",
	"AudioContext",
	"requestAnimationFrame",
	"fetch('/api/score'",
	"fetch('/api/status')",
	"fetch('/api/assets')",
	"fetch('/api/leaderboard')",
	"ambient bots, rooms ",
	"Ambient bot pilots may",
	"players_online",
	"ambient_bots",
	"pimenta by izag8216",
	"MIT License",
	"Copyright (c) 2026 izag8216",
	"<canvas id=\"game\" width=\"480\" height=\"640\"",
}

var shmupBanned = []string{
	"room arena-1", // room list comes from /api/status, never hardcoded
	"collect rings",
	"storm cell",
	"Storm cell",
	"innerHTML",
	"http://",
	"https://",
	"chili",
	"tomato",
	"eggplant",
	"pumpkin",
	"ice cream",
	"cdn",
}

func TestShmupLivePage(t *testing.T) {
	// The endless-hybrid client (three fighters, upgrade pool,
	// pixel/vector styles, music) minified whitespace+syntax only;
	// the cap keeps future bloat honest without mangling names.
	if len(driftlineArenaPage) >= 68*1024 {
		t.Fatalf("game page is %d bytes, want under 68KB",
			len(driftlineArenaPage))
	}
	for _, want := range shmupMarkers {
		if !strings.Contains(driftlineArenaPage, want) {
			t.Errorf("game page missing %q", want)
		}
	}
	for _, banned := range shmupBanned {
		if strings.Contains(driftlineArenaPage, banned) {
			t.Errorf("game page still carries %q", banned)
		}
	}
	for _, want := range []string{
		"vertical shooter", "capital ship every fifth wave",
		"pimenta by izag8216", "MIT License", "small private server",
		"ambient bot pilots", "UDP game datagrams",
	} {
		if !strings.Contains(driftlineAboutPage, want) {
			t.Errorf("about page missing %q", want)
		}
	}
}

func TestShmupRetiredParity(t *testing.T) {
	s := &runtimeState{}
	py := s.buildRetiredServer("/tmp/app.py")
	// The Python template embeds the page verbatim.
	if !strings.Contains(py, driftlineArenaPage) {
		t.Errorf("retired Python template does not embed the live page")
	}
	js := s.buildRetiredServer("/tmp/index.js")
	for _, rendered := range []string{py, js} {
		for _, want := range shmupMarkers {
			// The Node template carries the page as escaped
			// single-quoted lines, so quotes arrive backslashed.
			escaped := strings.ReplaceAll(want, "'", "\\'")
			if !strings.Contains(rendered, want) &&
				!strings.Contains(rendered, escaped) {
				t.Errorf("retired template missing %q", want)
			}
		}
		for _, banned := range shmupBanned {
			// The templates legitimately log a listening URL;
			// the no-external-URL rule binds the page itself,
			// checked verbatim above and in TestShmupLivePage.
			if banned == "http://" || banned == "https://" {
				continue
			}
			if strings.Contains(rendered, banned) {
				t.Errorf("retired template still carries %q", banned)
			}
		}
		for _, want := range []string{
			"vertical shooter", "pimenta by izag8216", "MIT License",
		} {
			if !strings.Contains(rendered, want) {
				t.Errorf("retired template missing %q", want)
			}
		}
	}
	// A file retired by the pre-shooter build is still recognised.
	old := "// Driftline - realtime browser arena game server.\n"
	if !isRetiredScript(old) {
		t.Errorf("legacy retired marker no longer recognised")
	}
	if !isRetiredScript(js) || !isRetiredScript(py) {
		t.Errorf("new retired templates not recognised as retired")
	}
}
