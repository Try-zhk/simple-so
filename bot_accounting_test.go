package main

import (
	"encoding/json"
	"math/rand"
	"strings"
	"testing"
	"time"
)

// Bot accounting: relay sockets are admission-only (never painted
// as pilots), the status/spectate documents split humans from
// ambient bots with the total in balance, the homepage declares
// the bots and takes its room list from the status document, and
// the About page counts UDP joins as human pilots.
func TestBotAccountingRelayExcludedSplitBalanced(t *testing.T) {
	s := simTestState(map[string]string{"SIM_TZ": "UTC"})
	st := s.driftState()
	now := time.Now()
	st.touchSession("c:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true)
	st.udpJoin("192.0.2.9", now)
	for i := 0; i < 5; i++ {
		if !st.relayReserve() {
			t.Fatal("relayReserve refused below capacity")
		}
	}
	defer func() {
		for i := 0; i < 5; i++ {
			st.relayLeft()
		}
	}()
	// Display: 1 session + 1 UDP client; relay invisible.
	if got := st.playersOnline(); got != 2 {
		t.Fatalf("playersOnline with relay held = %d, want 2", got)
	}
	// Admission: relay still charged against the room.
	st.mu.Lock()
	adm := st.countForAdmissionLocked(now)
	st.mu.Unlock()
	if adm != 7 {
		t.Fatalf("admission count = %d, want 7 (2 pilots + 5 relay)", adm)
	}
	// Preset three ambient bots; snapshot at lastTick does not
	// advance the simulation.
	st.mu.Lock()
	st.sim = &simState{
		rng:      rand.New(rand.NewSource(1)),
		started:  now.Add(-time.Hour),
		lastTick: now,
		bots: []simBot{
			{name: "vex", room: 0, joined: now, leave: now.Add(time.Hour)},
			{name: "mira", room: 0, joined: now, leave: now.Add(time.Hour)},
			{name: "juno", room: 0, joined: now, leave: now.Add(time.Hour)},
		},
	}
	st.mu.Unlock()
	snap := s.snapshot(now)
	if snap.humans != 2 || snap.bots != 3 || snap.players != 5 {
		t.Fatalf("snapshot = %+v, want humans=2 bots=3 players=5", snap)
	}
	roomSum := 0
	for _, r := range snap.rooms {
		roomSum += r.Players
	}
	if roomSum != snap.players {
		t.Fatalf("room sum %d != players %d", roomSum, snap.players)
	}

	// Status and spectate documents carry the split, in balance.
	type doc struct {
		PlayersOnline int `json:"players_online"`
		Humans        int `json:"humans"`
		AmbientBots   int `json:"ambient_bots"`
	}
	for name, raw := range map[string][]byte{
		"status":   appendStatusJSON(nil, snap, 60),
		"spectate": s.spectateJSON(),
	} {
		var d doc
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatalf("%s JSON: %v (%s)", name, err, raw)
		}
		if d.Humans+d.AmbientBots != d.PlayersOnline {
			t.Fatalf("%s split out of balance: %+v", name, d)
		}
		if !strings.Contains(string(raw), `"humans":`) ||
			!strings.Contains(string(raw), `"ambient_bots":`) {
			t.Fatalf("%s missing split fields: %s", name, raw)
		}
	}
	if st2 := s.status(); st2.Humans+st2.AmbientBots != st2.PlayersOnline {
		t.Fatalf("status() split out of balance: %+v", st2)
	}

	// Over-capacity humans trim the reported bots, never the
	// balance: 31 humans + 3 bots report 32 = 31 + 1.
	st.mu.Lock()
	for i := 0; i < 29; i++ {
		st.sessions[string(rune('a'+i))+"-extra"] = now
	}
	st.sim.lastTick = now
	st.mu.Unlock()
	snap = s.snapshot(now)
	if snap.players != driftlineCapacity ||
		snap.humans+snap.bots != snap.players {
		t.Fatalf("over-capacity snapshot out of balance: %+v", snap)
	}
}

func TestBotAccountingCopyAllFaces(t *testing.T) {
	// Homepage declares the bots and renders rooms from the
	// status document instead of hardcoding one room.
	for _, want := range []string{
		"Ambient bot pilots may",
		"bots yield as humans join",
		"s.humans", "s.ambient_bots", "s.rooms.map",
	} {
		if !strings.Contains(driftlineArenaPage, want) {
			t.Errorf("homepage missing %q", want)
		}
	}
	if strings.Contains(driftlineArenaPage, "room arena-1") {
		t.Error("homepage still hardcodes room arena-1")
	}
	// About counts UDP join/heartbeat clients as human pilots
	// and names the split.
	for _, want := range []string{
		"UDP game clients",
		"that join or heartbeat on the game port",
		"ambient bot pilots are",
		"human and",
		"ambient bot counts separately",
	} {
		if !strings.Contains(driftlineAboutPage, want) {
			t.Errorf("about page missing %q", want)
		}
	}
	// Spectate page shows the split too.
	for _, want := range []string{"d.humans", "d.ambient_bots"} {
		if !strings.Contains(spectatePage, want) {
			t.Errorf("spectate page missing %q", want)
		}
	}
	// Retired faces carry the same copy and status shape
	// (ambient_bots is honestly 0 there: no sim layer).
	s := &runtimeState{}
	for name, rendered := range map[string]string{
		"python": s.buildRetiredServer("/tmp/app.py"),
		"node":   s.buildRetiredServer("/tmp/index.js"),
	} {
		for _, want := range []string{
			"Ambient bot pilots may",
			"that join or heartbeat on the game port",
			"ambient_bots",
			"humans",
		} {
			if !strings.Contains(rendered, want) {
				t.Errorf("retired %s missing %q", name, want)
			}
		}
		if strings.Contains(rendered, "room arena-1") {
			t.Errorf("retired %s still hardcodes room arena-1", name)
		}
	}
}
