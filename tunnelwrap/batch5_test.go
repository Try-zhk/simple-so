package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Batch 5: the drain whitelist covers exactly the canonical Driftline
// console forms -- startup sequence, access, score, suppressed
// summary, status -- and nothing forged around them.
func TestBatch5DriftlineLineWhitelist(t *testing.T) {
	const ts = "2026-12-11 20:00:00 driftline "
	good := []string{
		ts + "presence worker listening on 127.0.0.1:18801",
		ts + "presence socket ready",
		ts + "game files verified, 3 files, 15722 bytes total",
		ts + "session worker ready",
		ts + "udp telemetry listening on 10385",
		ts + "asset pack still missing entry-0001.bin after 5 retries; the game runs without the cached pack",
		ts + "asset pack still missing entry-0002.bin after 5 retries; the game runs without the cached pack",
		ts + "game files verified, 8 files, 24576 bytes total",
		ts + "game files verified, 0 files, 0 bytes total",
		ts + "leaderboard sync off",
		ts + "leaderboard sync disabled (SYNC_HOST not set)",
		ts + "leaderboard sync enabled for sync.example.com:8443",
		ts + "listening on http://0.0.0.0:10385 (tcp+udp), capacity 32",
		ts + "203.0.113.9 GET / 200",
		ts + "203.0.113.9 HEAD /leaderboard 200",
		ts + "203.0.113.9 GET /about 404",
		ts + "2001:db8::1 GET /api/status 200",
		ts + "::1 POST /api/score 201",
		ts + "fe80::1 GET /api/rooms 200",
		ts + "1:2:3:4:5:6:7:8 GET /api/rooms 200",
		ts + "::ffff:203.0.113.9 GET /api/rooms 200",
		ts + "2001:db8::203.0.113.9 GET /api/rooms 200",
		ts + "203.0.113.9 GET /api/leaderboard 200",
		ts + "203.0.113.9 GET /api/assets 200",
		ts + "203.0.113.9 GET /health 200",
		ts + "203.0.113.9 GET /healthz 503",
		ts + "203.0.113.9 GET /ping 200",
		ts + "203.0.113.9 GET /favicon.ico 200",
		ts + "203.0.113.9 GET /robots.txt 200",
		ts + "203.0.113.9 GET /ws 101",
		ts + "203.0.113.9 GET /ws 400",
		ts + "203.0.113.9 GET /ws 426",
		ts + "203.0.113.9 OPTIONS / 200",
		ts + "203.0.113.9 POST /api/status 405",
		ts + "score submitted score=0",
		ts + "score submitted score=1000000",
		ts + "score store write failed",
		ts + "(5 similar log lines suppressed)",
		ts + "status players_online=3 capacity=32 uptime_s=300 scores=1",
	}
	for _, line := range good {
		if len(line) > 256 {
			t.Errorf("canonical line over forwarding cap: %q", line)
		}
		if !driftlineLinePattern.MatchString(line) {
			t.Errorf("canonical line rejected: %q", line)
		}
	}
	bad := []string{
		// Forged free text after the driftline word.
		ts + "anything at all",
		ts + "token=secret-value",
		ts + "listening on http://0.0.0.0:10385 (tcp+udp), capacity 32 token=secret",
		// Unknown routes, subscription probing included.
		ts + "203.0.113.9 GET /zhkarc 200",
		ts + "203.0.113.9 GET /definitely-not-a-page 404",
		ts + "203.0.113.9 GET /api/status?token=secret 200",
		ts + "203.0.113.9 GET unknown-route 404",
		// Bad address, method or status.
		ts + "999.1.1.1 GET / 200",
		ts + "256.256.256.256 GET / 200",
		ts + "gggg::1 GET / 200",
		ts + "1:2:3:4:5:6:7:8:9 GET / 200",
		ts + "203.0.113.9 DELETE / 405",
		ts + "203.0.113.9 get / 200",
		ts + "203.0.113.9 GET / 418",
		ts + "203.0.113.9 GET / 2000",
		ts + "example.com GET / 200",
		// Near-miss canonical forms.
		ts + "presence worker listening on 0.0.0.0:18801",
		ts + "udp telemetry listening on 127.0.0.1:10385",
		ts + "presence socket ready (in-process)",
		ts + "session worker ready (in-process)",
		ts + "asset pack driftline-engine.so verified, 14160 bytes sha256:0123456789ab",
		ts + "state file .c1 verified, 4096 bytes sha256:0123456789ab",
		ts + "server state files: 1 of 2 present, 1562 bytes total",
		ts + "game files verified, 99 files, 1 bytes total extra",
		ts + "leaderboard sync enabled for sync.example.com/path",
		ts + "leaderboard sync connected to sync.example.com:8443",
		ts + "score submitted name=ace score=42",
		ts + "score submitted score=10000000",
		ts + "score store write failed: permission denied",
		ts + "(5 similar log lines suppressed) extra",
		ts + "status players_online=3 capacity=32 uptime_s=300",
		ts + "player joined",
		ts + "player left",
		// No canonical prefix at all.
		"driftline status players_online=3 capacity=32 uptime_s=300 scores=1",
		"2026-12-11T20:00:00 driftline status players_online=3 capacity=32 uptime_s=300 scores=1",
	}
	for _, line := range bad {
		if driftlineLinePattern.MatchString(line) {
			t.Errorf("forged line forwarded: %q", line)
		}
	}
}

func TestBatch5ForwardRateCapAndLengthCap(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "console.log")
	out, err := os.Create(outPath)
	if err != nil {
		t.Fatal(err)
	}
	consoleMu.Lock()
	consoleFd = int(out.Fd())
	consoleWindow = time.Now()
	consoleCount = 0
	consoleMu.Unlock()
	defer func() {
		consoleMu.Lock()
		consoleFd = -1
		consoleMu.Unlock()
		_ = out.Close()
	}()
	line := "2026-12-11 20:00:00 driftline 203.0.113.9 GET / 200"
	for i := 0; i < consoleForwardPerMinute+10; i++ {
		forwardDriftlineLine(line)
	}
	// Oversized and forged lines never forward, cap or not.
	forwardDriftlineLine(line + strings.Repeat(" ", 300))
	forwardDriftlineLine(fmt.Sprintf(
		"2026-12-11 20:00:00 driftline %s", strings.Repeat("x", 300)))
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(raw), "\n"); got != consoleForwardPerMinute {
		t.Fatalf("forwarded %d lines, want cap %d", got, consoleForwardPerMinute)
	}
	if consoleForwardPerMinute != 90 {
		t.Fatalf("forwarding cap = %d, want 90", consoleForwardPerMinute)
	}
}
