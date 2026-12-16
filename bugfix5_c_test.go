package main

// Regression pins for bug-fix5 group C (media/gallery/bot/
// presence/UDP/retired). Behaviour, not source shape.

import (
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Forged lobby sessions and multi-address UDP joins cannot block
// the relay gate: their combined contribution is capped at
// capacity-reserve, so relayReserveSlots relay sockets always fit.
func TestBugfix5CRelayGateCapsUnauthenticated(t *testing.T) {
	st := &driftlineState{sessions: map[string]time.Time{}}
	now := time.Now()
	for i := 0; i < driftlineSessionTable; i++ {
		st.touchSession(fmt.Sprintf("c:fake%028d", i), true)
		st.udpJoin(fmt.Sprintf("198.51.100.%d", i), now)
	}
	admitted := 0
	for st.relayReserve() {
		admitted++
		if admitted > driftlineCapacity {
			t.Fatal("relay admitted past capacity")
		}
	}
	if admitted != relayReserveSlots {
		t.Fatalf("relay admitted %d under fake-session/UDP flood, want %d",
			admitted, relayReserveSlots)
	}
}

// A full session table refuses newcomers instead of evicting the
// oldest legitimate pilot.
func TestBugfix5CSessionTableRefusesNewcomer(t *testing.T) {
	st := &driftlineState{sessions: map[string]time.Time{}}
	st.touchSession("c:legit", true)
	for i := 0; i < driftlineSessionTable; i++ {
		st.touchSession(fmt.Sprintf("c:fake%028d", i), true)
	}
	st.touchSession("c:newcomer", true)
	st.mu.Lock()
	_, legit := st.sessions["c:legit"]
	_, newcomer := st.sessions["c:newcomer"]
	n := len(st.sessions)
	st.mu.Unlock()
	if !legit {
		t.Fatal("legitimate session evicted by rotating cookies")
	}
	if newcomer || n > driftlineSessionTable {
		t.Fatalf("newcomer admitted into full table: n=%d", n)
	}
}

// Presence: the session-backed "already" branch still respects
// the distinct-pilot cap, and the socket budget leaves a reserve
// against the connection ceiling.
func TestBugfix5CPresenceAlreadyCapAndBudget(t *testing.T) {
	if got := presenceSocketBudget(48); got != 32 {
		t.Fatalf("budget(48)=%d want 32", got)
	}
	if got := presenceSocketBudget(512); got != presenceMaxSockets {
		t.Fatalf("budget(512)=%d want %d", got, presenceMaxSockets)
	}
	if got := presenceSocketBudget(0); got != presenceMaxSockets {
		t.Fatalf("budget(0)=%d want %d", got, presenceMaxSockets)
	}
	st := &driftlineState{sessions: map[string]time.Time{}}
	for i := 0; i < driftlineCapacity; i++ {
		key := fmt.Sprintf("c:pilot%d", i)
		st.touchSession(key, true)
		if !st.presenceReserveKey(key, fmt.Sprintf("10.0.0.%d", i)) {
			t.Fatalf("presence %d refused below distinct cap", i)
		}
	}
	st.touchSession("c:extra", true)
	if st.presenceReserveKey("c:extra", "10.0.1.1") {
		t.Fatal("session-backed presence admitted past distinct cap")
	}
	// A tab of an already-present key is still admitted.
	if !st.presenceReserveKey("c:pilot0", "10.0.0.0") {
		t.Fatal("tab of present pilot refused")
	}
	// Explicit budget binds even tabs.
	st2 := &driftlineState{sessions: map[string]time.Time{}}
	if !st2.presenceReserveBudget("c:a", "1.1.1.1", 1, 64) {
		t.Fatal("first socket refused under budget 1")
	}
	if st2.presenceReserveBudget("c:a", "1.1.1.1", 1, 64) {
		t.Fatal("second socket admitted past budget 1")
	}
}

// UDP reply rate limit keys by client address, not IP:port.
func TestBugfix5CUDPRateLimitByAddress(t *testing.T) {
	lim := &udpGameRateLimiter{counts: map[string]int{}}
	now := time.Now()
	for i := 0; i < udpGameRateMax; i++ {
		addr := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 1000 + i}
		if !lim.allow(addr, now) {
			t.Fatalf("reply %d refused below per-address cap", i)
		}
	}
	addr := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 9999}
	if lim.allow(addr, now) {
		t.Fatal("port rotation minted a fresh UDP budget")
	}
	other := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 1000}
	if !lim.allow(other, now) {
		t.Fatal("distinct address refused by neighbour's budget")
	}
}

// Playlist sniffing scans line starts past 512 bytes of padding,
// and a slow drip is cut by the idle watchdog.
func TestBugfix5CMediaSniffPaddingAndIdle(t *testing.T) {
	padded := strings.Repeat("\n# padding comment\n", 200) +
		"#EXTM3U\nseg.ts\n"
	_, isPlaylist, err := mediaReadSniffPrefix(
		strings.NewReader(padded), nil)
	if err != nil || !isPlaylist {
		t.Fatalf("padded playlist not sniffed: is=%v err=%v", isPlaylist, err)
	}
	_, isPlaylist, err = mediaReadSniffPrefix(
		strings.NewReader(strings.Repeat("\x00\x01\x02", 4000)), nil)
	if err != nil || isPlaylist {
		t.Fatalf("binary sniffed as playlist: is=%v err=%v", isPlaylist, err)
	}

	oldIdle, oldTotal := mediaSniffIdle, mediaSniffTotal
	mediaSniffIdle, mediaSniffTotal = 30*time.Millisecond, time.Second
	defer func() { mediaSniffIdle, mediaSniffTotal = oldIdle, oldTotal }()
	pr, pw := io.Pipe()
	cancelled := make(chan struct{}, 1)
	cancel := func() {
		select {
		case cancelled <- struct{}{}:
		default:
		}
		_ = pr.Close()
	}
	go func() { _, _ = pw.Write([]byte("x")) }()
	start := time.Now()
	_, _, err = mediaReadSniffPrefix(pr, cancel)
	if err == nil {
		t.Fatal("slow-drip sniff returned no error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("slow-drip sniff held slot %v", time.Since(start))
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("idle watchdog never cancelled the fetch")
	}
	_ = pw.Close()
}

// HLS rewrite seals SERVER-URI and strips fragments instead of
// signing a target the fetcher must reject.
func TestBugfix5CHLSRewriteSpecialSegments(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	pl := "#EXTM3U\n" +
		"#EXT-X-CONTENT-STEERING:SERVER-URI=\"https://cdn.example.com/steer.json\"\n" +
		"#EXT-X-MAP:URI=\"init.mp4#frag\"\n" +
		"seg.ts#t=10\n"
	out, ok := s.mediaHLSRewriteExp(pl, "https://cdn.example.com/m.m3u8",
		"i1", 0, 0)
	if !ok {
		t.Fatal("rewrite failed")
	}
	if strings.Contains(out, "cdn.example.com") {
		t.Fatalf("special segment leaked upstream:\n%s", out)
	}
	for _, field := range strings.FieldsFunc(out, func(r rune) bool {
		return r == '"' || r == '\n' || r == ' '
	}) {
		if !strings.Contains(field, "u=") {
			continue
		}
		raw := field[strings.Index(field, "u=")+2:]
		if i := strings.Index(raw, "&"); i >= 0 {
			raw = raw[:i]
		}
		decoded, derr := base64.RawURLEncoding.DecodeString(raw)
		if derr == nil && strings.Contains(string(decoded), "#") {
			t.Fatalf("signed target keeps fragment: %s", decoded)
		}
	}
}

// Media method matrix: known route + wrong method is 405,
// unknown media path is 404.
func TestBugfix5CMediaMethodMatrix(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t),
		envOverrides: map[string]string{}}
	if resp := driftRespond(t, s, "POST", "/media", "192.0.2.1:1",
		nil, ""); !strings.Contains(resp, "405") {
		t.Fatalf("POST /media = %.80q, want 405", resp)
	}
	if resp := driftRespond(t, s, "POST", "/media/nope", "192.0.2.1:1",
		nil, ""); !strings.Contains(resp, "404") {
		t.Fatalf("POST /media/nope = %.80q, want 404", resp)
	}
	if resp := driftRespond(t, s, "DELETE", "/media/desk", "192.0.2.1:1",
		nil, ""); !strings.Contains(resp, "405") {
		t.Fatalf("DELETE /media/desk = %.80q, want 405", resp)
	}
}

// Bot off/on must not replay simulated hours in one read.
func TestBugfix5CBotOffOnNoCatchUpBurst(t *testing.T) {
	env := map[string]string{"SIM_LEVEL": "lively", "SIM_TZ": "UTC"}
	s := simTestState(env)
	start := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	for i := 0; i <= 60; i += 5 {
		s.snapshot(start.Add(time.Duration(i) * time.Minute))
	}
	env["SIM_PLAYERS"] = "0"
	offAt := start.Add(4 * time.Hour)
	if snap := s.snapshot(offAt); snap.bots != 0 {
		t.Fatalf("bots while off: %+v", snap)
	}
	delete(env, "SIM_PLAYERS")
	if snap := s.snapshot(offAt.Add(10 * time.Second)); snap.bots != 0 {
		t.Fatalf("re-open burst: bots=%d want grace-empty", snap.bots)
	}
}

// A transient board read error is retryable and never overwritten
// by the next save.
func TestBugfix5CEnsureLoadedTransientRetry(t *testing.T) {
	dir := tempDirRetry(t)
	board := filepath.Join(dir, driftlineStateFile)
	if err := os.Mkdir(board, 0o700); err != nil {
		t.Fatal(err)
	}
	st := &driftlineState{sessions: map[string]time.Time{}}
	st.ensureLoaded(dir)
	if _, persisted := st.addScore(dir, "pilot", 10); persisted {
		t.Fatal("score claimed persisted over an unread board")
	}
	if fi, err := os.Stat(board); err != nil || !fi.IsDir() {
		t.Fatalf("unread board was overwritten: %v", err)
	}
	if err := os.Remove(board); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"scores":[{"name":"old","score":99,"at":1}]}`)
	if err := os.WriteFile(board, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	st.ensureLoaded(dir)
	found := false
	for _, e := range st.scoresSnapshot(10) {
		if e.Name == "old" && e.Score == 99 {
			found = true
		}
	}
	if !found {
		t.Fatal("board not merged on retry after transient error")
	}
}

// Trimmed-off scores are not "saved"; future timestamps clamp.
func TestBugfix5CScoreTrimHonestyAndClamp(t *testing.T) {
	st := &driftlineState{sessions: map[string]time.Time{}}
	for i := 0; i < driftlineScoreKeep; i++ {
		st.scores = append(st.scores,
			scoreEntry{Name: "top", Score: 1000, At: int64(i)})
	}
	if _, persisted := st.addScore("", "low", 1); persisted {
		t.Fatal("trimmed-off score claimed saved")
	}
	rows, ok := parseScoreBoard([]byte(
		`{"scores":[{"name":"x","score":5,"at":99999999999}]}`))
	if !ok || len(rows) != 1 || rows[0].At > time.Now().Unix() {
		t.Fatalf("future timestamp not clamped: %+v ok=%v", rows, ok)
	}
}

// Gallery disk copies are recognised by hash without drawing,
// and the cache can be evicted and regenerated byte-identically.
func TestBugfix5CGalleryHashSkipAndEvict(t *testing.T) {
	data, item := galleryPNG("arena-dawn")
	if item == nil || len(data) == 0 {
		t.Fatal("gallery item empty")
	}
	dir := tempDirRetry(t)
	path := filepath.Join(dir, "arena-dawn.png")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if !galleryDiskCurrent("arena-dawn", path) {
		t.Fatal("current disk copy not recognised by hash")
	}
	if err := os.WriteFile(path, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if galleryDiskCurrent("arena-dawn", path) {
		t.Fatal("stale disk copy recognised as current")
	}
	galleryEvict("arena-dawn")
	again, _ := galleryPNG("arena-dawn")
	if string(again) != string(data) {
		t.Fatal("regenerated picture differs after evict")
	}
}

// Retired Python: lobby/score tables are hard-capped, Infinity
// scores clamp instead of crashing startup, and a corrupt .bak
// is quarantined rather than destroyed by the first save.
func TestBugfix5CRetiredPythonBounds(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := tempDirRetry(t)
	p := writeRetiredServer(t, dir)
	script := `
import json, os, sys
sys.path.insert(0, os.path.dirname(sys.argv[1]))
os.chdir(os.path.dirname(sys.argv[1]))
import app

class Conn:
    def __init__(self, ip): self.ip = ip

for i in range(500):
    app.touch_lobby(Conn("10.0.0.1"), {"headers": {}},
                    "%032x" % i, create=True)
assert len(app._lobby) <= app._LOBBY_MAX, len(app._lobby)

board = os.path.join(os.path.dirname(sys.argv[1]), "board.json")
with open(board, "w") as fh:
    fh.write('{"scores": [{"name": "inf", "score": Infinity,'
             ' "at": Infinity}, {"name": "neg",'
             ' "score": -Infinity, "at": -5}]}')
rows = app._read_scores(board)
assert rows[0]["score"] == app.SCORE_MAX, rows
assert rows[1]["score"] == 0 and rows[1]["at"] == 0, rows

# Corrupt main + corrupt bak: both quarantined, bak not destroyed.
state_dir = os.path.join(os.path.dirname(sys.argv[1]), "state")
os.makedirs(state_dir, exist_ok=True)
app.DATA_DIR = state_dir
app.STATE_PATH = os.path.join(state_dir, "driftline.json")
with open(app.STATE_PATH, "w") as fh: fh.write("corrupt-main")
with open(app.STATE_PATH + ".bak", "w") as fh: fh.write("corrupt-bak")
app.load_scores()
names = os.listdir(state_dir)
assert any(".bak.bad-" in n for n in names), names
assert any(n.startswith("driftline.json.bad-") for n in names), names
print("ok")
`
	out, err := exec.Command("python3", "-c", script, p).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "ok") {
		t.Fatalf("retired python bounds: %v\n%s", err, out)
	}
}
