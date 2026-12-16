package main

import (
	"strings"
	"testing"
	"time"
)

// One browser = page session + joined presence socket; count once.
func TestPlayersOnlineNoDoubleCount(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	st := s.driftState()
	st.touchSession("cookie-a", true)
	st.socketJoined()
	if got := st.playersOnline(); got != 1 {
		t.Fatalf("one browser counted as %d pilots, want 1", got)
	}
	st.touchSession("cookie-b", true)
	st.socketJoined()
	if got := st.playersOnline(); got != 2 {
		t.Fatalf("two browsers counted as %d, want 2", got)
	}
	st.udpJoin("192.0.2.9:5000", time.Now())
	if got := st.playersOnline(); got != 3 {
		t.Fatalf("plus one UDP client = %d, want 3", got)
	}
}

// Probe cheap alignment: ordinary faces agree, admin never claims
// maintenance, status is one schema, robots/favicon exist.
func TestProbeFacesAligned(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	admin := driftRespond(t, s, "GET", "/admin", "192.0.2.40:1", nil, "")
	if strings.Contains(strings.ToLower(admin), "maintenance") {
		t.Fatalf("/admin claims maintenance")
	}
	robots := driftRespond(t, s, "GET", "/robots.txt", "192.0.2.40:1", nil, "")
	if !strings.Contains(robots, "User-agent: *") {
		t.Fatalf("robots.txt = %q", robots[:min(len(robots), 120)])
	}
	fav := driftRespond(t, s, "GET", "/favicon.ico", "192.0.2.40:1", nil, "")
	if !strings.Contains(fav, "200") {
		t.Fatalf("favicon status line missing 200: %q", fav[:min(len(fav), 80)])
	}
	status := driftRespond(t, s, "GET", "/api/status", "192.0.2.40:1", nil, "")
	for _, k := range []string{`"game"`, `"players_online"`, `"capacity"`, `"rooms"`} {
		if !strings.Contains(status, k) {
			t.Fatalf("status schema missing %s", k)
		}
	}
	for _, banned := range []string{"shared leaderboard", "never empty"} {
		if strings.Contains(driftlineAboutPage, banned) || strings.Contains(driftlineArenaPage, banned) {
			t.Fatalf("cover still claims %q", banned)
		}
	}
}
