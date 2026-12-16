package main

import (
	"testing"
	"time"
)

func simTestState(env map[string]string) *runtimeState {
	s := &runtimeState{envOverrides: env, uuid: "test-uuid", serverIP: "203.0.113.1"}
	return s
}

func TestSimBaselineDiurnal(t *testing.T) {
	loc := time.UTC
	// 2026-12-14 is a Monday; 2026-12-13 a Sunday (verify via Weekday).
	night := simBaseline(time.Date(2026, 12, 14, 3, 0, 0, 0, loc), 1)
	peak := simBaseline(time.Date(2026, 12, 14, 21, 0, 0, 0, loc), 1)
	if !(night < 1.5 && peak > 8) {
		t.Fatalf("baseline night=%.2f peak=%.2f", night, peak)
	}
	if q := simBaseline(time.Date(2026, 12, 14, 21, 0, 0, 0, loc), 0.45); q >= peak {
		t.Fatalf("quiet %.2f must be below normal %.2f", q, peak)
	}
}

func TestSimColdStartAndInvariants(t *testing.T) {
	s := simTestState(map[string]string{"SIM_LEVEL": "normal", "SIM_TZ": "UTC"})
	start := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	snap := s.snapshot(start)
	if snap.players != 0 || len(snap.rooms) != 1 {
		t.Fatalf("cold start players=%d rooms=%v", snap.players, snap.rooms)
	}
	// 20s in: still near-empty.
	snap = s.snapshot(start.Add(20 * time.Second))
	if snap.players > 2 {
		t.Fatalf("T+20s players=%d want <=2", snap.players)
	}
	// Simulate 3 evening hours in 1-minute reads.
	prev := snap.players
	for i := 1; i <= 180; i++ {
		snap = s.snapshot(start.Add(time.Duration(i) * time.Minute))
		sum := 0
		capSum := 0
		for _, r := range snap.rooms {
			sum += r.Players
			capSum += r.Capacity
			if r.Players > r.Capacity {
				t.Fatalf("minute %d room %s players %d over capacity %d", i, r.Name, r.Players, r.Capacity)
			}
		}
		if capSum > driftlineCapacity {
			t.Fatalf("minute %d room capacity sum %d over lobby %d", i, capSum, driftlineCapacity)
		}
		if sum != snap.players {
			t.Fatalf("minute %d room sum %d != players %d", i, sum, snap.players)
		}
		if snap.players > driftlineCapacity {
			t.Fatalf("minute %d players %d over capacity", i, snap.players)
		}
		if d := snap.players - prev; d > 3 || d < -3 {
			t.Fatalf("minute %d jump %d (prev %d now %d)", i, d, prev, snap.players)
		}
		prev = snap.players
	}
	if snap.bots == 0 {
		t.Fatal("evening simulation produced no bots after 3h")
	}
	if snap.bots > simMaxBots {
		t.Fatalf("bots %d over cap %d", snap.bots, simMaxBots)
	}
}

func TestSimOffRestoresHumanOnly(t *testing.T) {
	s := simTestState(map[string]string{"SIM_PLAYERS": "0", "SIM_TZ": "UTC"})
	start := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	for i := 0; i <= 120; i += 10 {
		snap := s.snapshot(start.Add(time.Duration(i) * time.Minute))
		if snap.players != 0 || snap.bots != 0 || len(snap.rooms) != 1 {
			t.Fatalf("SIM_PLAYERS=0 minute %d: %+v", i, snap)
		}
	}
}

func TestSimYieldsToHumans(t *testing.T) {
	s := simTestState(map[string]string{"SIM_LEVEL": "lively", "SIM_TZ": "UTC"})
	start := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	var snap simSnapshot
	for i := 0; i <= 180; i += 5 {
		snap = s.snapshot(start.Add(time.Duration(i) * time.Minute))
	}
	botsBefore := snap.bots
	// Eight humans join over UDP; bots must yield within ~30min.
	st := s.driftState()
	for i := 0; i < 8; i++ {
		st.udpJoin("198.51.100."+string(rune('1'+i))+":5000", start.Add(180*time.Minute))
	}
	// Refresh humans so they stay inside TTL while time advances.
	for i := 185; i <= 215; i += 5 {
		now := start.Add(time.Duration(i) * time.Minute)
		for j := 0; j < 8; j++ {
			st.udpJoin("198.51.100."+string(rune('1'+j))+":5000", now)
		}
		snap = s.snapshot(now)
	}
	if snap.humans != 8 {
		t.Fatalf("humans=%d want 8", snap.humans)
	}
	if snap.players > driftlineCapacity {
		t.Fatalf("players %d over capacity", snap.players)
	}
	if botsBefore > 0 && snap.bots >= botsBefore {
		t.Fatalf("bots did not yield: before=%d after=%d", botsBefore, snap.bots)
	}
}

func TestSimBotPosMoves(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	x1, y1, _, _ := simBotPos(42, t0)
	x2, y2, _, _ := simBotPos(42, t0.Add(10*time.Second))
	if x1 == x2 && y1 == y2 {
		t.Fatal("bot position frozen")
	}
}
