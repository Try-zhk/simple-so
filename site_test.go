package main

import (
	"bufio"
	"strings"
	"testing"
)

// --- Driftline state -------------------------------------------------------

func TestDriftlineFreshStateIsEmptyAndCoherent(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	st := s.driftState()
	if st.scoreCount() != 0 {
		t.Fatalf("fresh board has %d scores, want 0 (no seeds)", st.scoreCount())
	}
	if got := st.playersOnline(); got != 0 {
		t.Fatalf("fresh lobby has %d players", got)
	}
	status := s.status()
	if status.Game != "driftline" || status.Version != "1.0" ||
		status.Capacity != driftlineCapacity || len(status.Rooms) != 1 ||
		status.Rooms[0].Name != "arena-1" ||
		status.Rooms[0].Capacity != 16 ||
		status.AssetPack != "driftline-assets-1.0" {
		t.Fatalf("status = %+v", status)
	}
	if driftlineCapacity != 32 || driftlineScoreKeep != 100 ||
		driftlineScoreRate != 6 {
		t.Fatalf("capacity/keep/rate = %d/%d/%d, want 32/100/6",
			driftlineCapacity, driftlineScoreKeep, driftlineScoreRate)
	}
}

func TestDriftlineScoreSanitiseAndClamp(t *testing.T) {
	cases := map[string]string{
		"": "pilot", "   ": "pilot", "  ace  ": "ace",
		"a\nb\rc\x00d":          "abcd",
		strings.Repeat("x", 40): strings.Repeat("x", 24),
	}
	for in, want := range cases {
		if got := sanitizeScoreName(in); got != want {
			t.Errorf("sanitizeScoreName(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[int]int{-1: 0, 0: 0, 42: 42, 1000000: 1000000, 1000001: 1000000} {
		if got := clampScore(in); got != want {
			t.Errorf("clampScore(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestDriftlineRobotsBody(t *testing.T) {
	s := &runtimeState{}
	if got := string(s.robotsBody()); got != "User-agent: *\nDisallow: /api/\n" {
		t.Fatalf("robotsBody = %q", got)
	}
}

// The cover pages claim exactly the game that runs: endless arena
// vertical shooter,
// shared leaderboard, lobby -- no journal, work or sitemap routes.
func TestDriftlinePagesCoherent(t *testing.T) {
	for _, page := range []string{driftlineArenaPage, driftlineAboutPage} {
		if !strings.Contains(page, "Driftline") {
			t.Fatalf("page does not name Driftline")
		}
		for _, banned := range driftWordlist {
			if strings.Contains(page, banned) {
				t.Fatalf("page still carries %q", banned)
			}
		}
	}
	if !strings.Contains(driftlineArenaPage, "Endless arena") ||
		!strings.Contains(driftlineAboutPage, "endless arena") ||
		!strings.Contains(driftlineAboutPage, "UDP game datagrams") ||
		!strings.Contains(driftlineAboutPage, "ambient bot pilots") {
		t.Fatalf("pages do not claim the arena shooter with rooms/UDP game/bot warm-up")
	}
	for _, page := range []string{driftlineArenaPage, driftlineAboutPage} {
		if strings.Contains(page, "single-player") ||
			strings.Contains(page, "Single-player") {
			t.Fatalf("page still claims single-player against the rooms shape")
		}
	}
	board := string(appendLeaderboardPage(nil, nil))
	if !strings.Contains(board, "No scores yet.") {
		t.Fatalf("empty leaderboard = %q", board)
	}
}

// --- rate limiter --------------------------------------------------------

func TestRateLimiterAllowsBurstThenBlocks(t *testing.T) {
	r := newRateLimiter()
	allowed := 0
	for i := 0; i < rateBurst; i++ {
		if r.allow("10.0.0.1") {
			allowed++
		}
	}
	if allowed != rateBurst {
		t.Fatalf("burst allowed %d, want %d", allowed, rateBurst)
	}
	if r.allow("10.0.0.1") {
		t.Fatalf("limiter allowed a request past the burst")
	}
	// A different address has its own budget.
	if !r.allow("10.0.0.2") {
		t.Fatalf("limiter blocked an unrelated address")
	}
}

func TestRateLimiterRefills(t *testing.T) {
	r := newRateLimiter()
	for i := 0; i < rateBurst; i++ {
		r.allow("10.0.0.1")
	}
	// Backdate the bucket instead of sleeping.
	r.mu.Lock()
	r.buckets["10.0.0.1"].last = r.buckets["10.0.0.1"].last.Add(-rateWindow)
	r.mu.Unlock()
	if !r.allow("10.0.0.1") {
		t.Fatalf("limiter did not refill after a window")
	}
}

func TestNilLimiterAllows(t *testing.T) {
	var r *rateLimiter
	if !r.allow("10.0.0.1") {
		t.Fatalf("nil limiter blocked")
	}
}

// --- request shape -------------------------------------------------------

// There is no header-count cap: size is the bound. Many small headers
// parse; a head past 32 KiB (however divided) is rejected.
func TestHeaderCountHasNoCapButSizeDoes(t *testing.T) {
	build := func(n int) string {
		var b strings.Builder
		b.WriteString("GET / HTTP/1.1\r\nHost: x\r\n")
		for i := 0; i < n; i++ {
			b.WriteString("X-A: b\r\n")
		}
		b.WriteString("\r\n")
		return b.String()
	}
	for _, n := range []int{100, 101, 500} {
		if _, _, err := readRequestHead(bufio.NewReader(strings.NewReader(build(n)))); err != nil {
			t.Fatalf("%d small headers rejected: %v", n, err)
		}
	}
	var b strings.Builder
	b.WriteString("GET / HTTP/1.1\r\nHost: x\r\n")
	for i := 0; i < 90; i++ {
		b.WriteString("X-Pad: " + strings.Repeat("a", 400) + "\r\n")
	}
	b.WriteString("\r\n")
	if _, _, err := readRequestHead(bufio.NewReader(strings.NewReader(b.String()))); err != errHeadTooLarge {
		t.Fatalf("36K head err = %v, want errHeadTooLarge", err)
	}
}

// The method gate: GET/HEAD route, POST only to /api/score, OPTIONS 200,
// everything else 405 with the implemented Allow set.
func TestMethodGate(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc", runtimeDir: tempDirRetry(t)}
	for _, m := range []string{"GET", "HEAD"} {
		if resp := respondTo(t, s, m, "/", "example.com"); !strings.Contains(statusLine(resp), " 200 ") {
			t.Errorf("%s / = %q, want 200", m, statusLine(resp))
		}
	}
	if resp := respondTo(t, s, "OPTIONS", "/", "example.com"); !strings.Contains(statusLine(resp), " 200 ") {
		t.Errorf("OPTIONS / = %q, want 200", statusLine(resp))
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "TRACE", "PATCH", "FOO"} {
		resp := respondTo(t, s, m, "/", "example.com")
		if !strings.Contains(statusLine(resp), " 405 ") {
			t.Errorf("%s / = %q, want 405", m, statusLine(resp))
		}
		if got := headerValue(resp, "Allow"); got != "GET, HEAD, OPTIONS" {
			t.Errorf("%s / Allow = %q", m, got)
		}
	}
}

// A scanner path must be answered exactly like any other unknown route. The
// game does not special-case them: it just does not have that route, so
// the answer is the same app 404 as for a path nobody has ever used.
func TestScannerPathsUseTheNormal404(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	normal := respondTo(t, s, "GET", "/definitely-not-a-page", "example.com")
	for _, p := range []string{
		"/wp-login.php", "/.env", "/xmlrpc.php", "/.git/config",
		"/admin.php", "/phpmyadmin/",
	} {
		got := respondTo(t, s, "GET", p, "example.com")
		// Same status, same headers, same body length: a scanner learns
		// nothing from the shape of the answer.
		if statusLine(got) != statusLine(normal) {
			t.Fatalf("%s answered %q, plain 404 answered %q",
				p, statusLine(got), statusLine(normal))
		}
		if bodyLen(got) != bodyLen(normal) {
			t.Fatalf("%s body is %d bytes, plain 404 is %d",
				p, bodyLen(got), bodyLen(normal))
		}
	}
}

// bodyLen returns the Content-Length header value, or -1.
func bodyLen(resp string) int {
	head, _, _ := strings.Cut(resp, "\r\n\r\n")
	for _, line := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(line, "Content-Length: ") {
			n := 0
			for _, c := range strings.TrimPrefix(line, "Content-Length: ") {
				if c < '0' || c > '9' {
					return -1
				}
				n = n*10 + int(c-'0')
			}
			return n
		}
	}
	return -1
}
