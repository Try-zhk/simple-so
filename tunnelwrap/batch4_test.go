package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Batch 4: the drain forwards exactly the game server's console lines
// and nothing else.
func TestBatch4DriftlineLineWhitelist(t *testing.T) {
	good := []string{
		"2026-12-11 20:00:00 driftline listening on http://0.0.0.0:10385 (tcp+udp), capacity 32",
		"2026-12-11 20:05:00 driftline status players_online=3 capacity=32 uptime_s=300 scores=1",
	}
	for _, line := range good {
		if !driftlineLinePattern.MatchString(line) {
			t.Errorf("game line rejected: %q", line)
		}
	}
	bad := []string{
		"2026-12-11 20:00:00 driftline listening on http://0.0.0.0:10385 (tcp+udp), capacity 32 token=secret",
		"2026-12-11 20:00:00 driftline GET /zhkarc 200",
		"INF Registered tunnel connection connIndex=0 protocol=http2",
		"driftline status players_online=3",
		"2026-12-11 20:05:00 driftline status players_online=3 capacity=32 uptime_s=300 scores=1 extra",
	}
	for _, line := range bad {
		if driftlineLinePattern.MatchString(line) {
			t.Errorf("non-game line forwarded: %q", line)
		}
	}
}

func TestBatch4DrainForwardsGameLinesOnly(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "console.log")
	out, err := os.Create(outPath)
	if err != nil {
		t.Fatal(err)
	}
	consoleMu.Lock()
	consoleFd = int(out.Fd())
	consoleWindow = time.Time{}
	consoleCount = 0
	consoleMu.Unlock()
	defer func() {
		consoleMu.Lock()
		consoleFd = -1
		consoleMu.Unlock()
		_ = out.Close()
	}()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { drain(r, currentGen()); close(done) }()
	_, _ = w.WriteString("INF some connector line with https://example.trycloudflare.com in it\n")
	_, _ = w.WriteString("2026-12-11 20:00:00 driftline listening on http://0.0.0.0:10385 (tcp+udp), capacity 32\n")
	_, _ = w.WriteString("2026-12-11 20:00:01 driftline GET /secret 200\n")
	_ = w.Close()
	<-done
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	if !strings.Contains(got, "driftline listening on http://0.0.0.0:10385") {
		t.Fatalf("game line not forwarded: %q", got)
	}
	if strings.Contains(got, "connector") || strings.Contains(got, "/secret") {
		t.Fatalf("non-game line forwarded: %q", got)
	}
}
