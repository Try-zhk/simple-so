package notifygate

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSender counts cards; no test in this package can reach the
// network because the package has no network code and every sender
// is this fake.
type fakeSender struct {
	mu    sync.Mutex
	cards []string
	fail  int // fail the next N attempts
}

func (f *fakeSender) send(card string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail > 0 {
		f.fail--
		return errors.New("fake send failure")
	}
	f.cards = append(f.cards, card)
	return nil
}

func (f *fakeSender) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.cards)
}

func (f *fakeSender) card(i int) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cards[i]
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestGate(mode Mode, sender *fakeSender, clock *fakeClock, store Store) *Gate {
	return New(Config{Mode: mode}, sender.send, store,
		WithClock(clock.now), WithSleep(func(time.Duration) {}))
}

func snap3() Snapshot {
	return Snapshot{
		SubscriptionURL: "https://relay.example.com/sub?token=x",
		Nodes:           []string{"vless://a", "hysteria2://b", "vmess://c"},
		TunnelExpected:  true,
		TunnelReady:     true,
		Identity:        Identity{Name: "小影一号", Host: "203.0.113.7:443"},
	}
}

func snap2Pending() Snapshot {
	s := snap3()
	s.Nodes = []string{"vless://a", "hysteria2://b"}
	s.TunnelReady = false
	return s
}

// Seat 1 (snapshot reliability): same hash never resends, across
// triggers and across restarts (persisted hash).
func TestSnapshotHashDedupAndRestart(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	sender := &fakeSender{}
	store := &MemoryStore{}
	g := newTestGate(ModeExplicit, sender, clock, store)

	if r := g.NotifySnapshot("boot", snap3()); r.Action != ActionSent {
		t.Fatalf("first snapshot: %v", r.Action)
	}
	// Node order and identity changes are not content changes.
	reordered := snap3()
	reordered.Nodes = []string{"vmess://c", "vless://a", "hysteria2://b", "vless://a"}
	reordered.Identity.Name = "改名了"
	if r := g.NotifySnapshot("refresh", reordered); r.Action != ActionDuplicate {
		t.Fatalf("reordered/renamed snapshot: %v, want duplicate", r.Action)
	}
	// Restart: a fresh gate over the same store stays silent.
	g2 := newTestGate(ModeExplicit, sender, clock, store)
	for i := 0; i < 3; i++ {
		if r := g2.NotifySnapshot("boot", snap3()); r.Action != ActionDuplicate {
			t.Fatalf("restart %d: %v, want duplicate", i, r.Action)
		}
	}
	if sender.count() != 1 {
		t.Fatalf("sent %d cards, want 1", sender.count())
	}
}

// Seat 1: tunnel registering late inside the merge window yields
// exactly one complete card, never a 2-node card first.
func TestLateTunnelInsideMergeWindow(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	sender := &fakeSender{}
	g := newTestGate(ModeExplicit, sender, clock, &MemoryStore{})

	if r := g.NotifySnapshot("boot", snap2Pending()); r.Action != ActionDeferred {
		t.Fatalf("pending tunnel at boot: %v, want deferred", r.Action)
	}
	clock.advance(60 * time.Second)
	// Repeated pending triggers do not send and do not extend.
	if r := g.NotifySnapshot("refresh", snap2Pending()); r.Action != ActionDeferred {
		t.Fatalf("pending refresh: %v, want deferred", r.Action)
	}
	if r := g.NotifySnapshot("relay-adopted", snap3()); r.Action != ActionSent {
		t.Fatalf("tunnel late: %v, want sent", r.Action)
	}
	if sender.count() != 1 {
		t.Fatalf("sent %d cards, want exactly 1 complete card", sender.count())
	}
	if !strings.Contains(sender.card(0), "vmess://c") || strings.Contains(sender.card(0), "隧道未起") {
		t.Fatalf("card is not the complete 3-node card:\n%s", sender.card(0))
	}
}

// Seat 1: merge window expiry sends the incomplete card saying so,
// and the late tunnel then resends the complete card (hash change).
func TestMergeWindowExpiryThenLateResend(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	sender := &fakeSender{}
	g := newTestGate(ModeExplicit, sender, clock, &MemoryStore{})

	g.NotifySnapshot("boot", snap2Pending())
	clock.advance(119 * time.Second)
	if out := g.Tick(); len(out) != 0 || sender.count() != 0 {
		t.Fatalf("tick before expiry sent something: %v", out)
	}
	clock.advance(2 * time.Second) // past 120s merge window
	out := g.Tick()
	if len(out) != 1 || out[0].Action != ActionSent {
		t.Fatalf("tick after expiry: %v", out)
	}
	if !strings.Contains(sender.card(0), "隧道未起") {
		t.Fatalf("incomplete card must say tunnel is pending:\n%s", sender.card(0))
	}
	// Tunnel finally registers: hash changes -> complete resend.
	clock.advance(5 * time.Minute)
	if r := g.NotifySnapshot("relay-adopted", snap3()); r.Action != ActionSent {
		t.Fatalf("late complete snapshot: %v, want sent", r.Action)
	}
	if sender.count() != 2 || strings.Contains(sender.card(1), "隧道未起") {
		t.Fatalf("want incomplete+complete cards, got %d", sender.count())
	}
	// And then silence again.
	if r := g.NotifySnapshot("refresh", snap3()); r.Action != ActionDuplicate {
		t.Fatalf("after complete: %v, want duplicate", r.Action)
	}
}

// Seat 1: tunnel deliberately off sends immediately (no waiting for
// a node that will never exist).
func TestTunnelOffSendsImmediately(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	sender := &fakeSender{}
	g := newTestGate(ModeExplicit, sender, clock, &MemoryStore{})
	s := snap2Pending()
	s.TunnelExpected = false
	if r := g.NotifySnapshot("boot", s); r.Action != ActionSent {
		t.Fatalf("tunnel-off snapshot: %v, want sent", r.Action)
	}
	if strings.Contains(sender.card(0), "隧道未起") {
		t.Fatal("tunnel-off card must not claim tunnel pending")
	}
}

// Seat 1: send failure does not record the hash; Tick retries after
// the retry delay, and a restart still owes the card.
func TestSendFailureRetriesAndHashNotRecorded(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	sender := &fakeSender{fail: 3} // exhausts all attempts once
	store := &MemoryStore{}
	g := newTestGate(ModeExplicit, sender, clock, store)

	if r := g.NotifySnapshot("boot", snap3()); r.Action != ActionFailed || r.Err == nil {
		t.Fatalf("failing send: %+v", r)
	}
	if store.LoadHash() != "" {
		t.Fatal("hash recorded despite failed send")
	}
	if out := g.Tick(); len(out) != 0 {
		t.Fatalf("tick before retry delay: %v", out)
	}
	clock.advance(31 * time.Second)
	out := g.Tick()
	if len(out) != 1 || out[0].Action != ActionSent {
		t.Fatalf("retry tick: %v", out)
	}
	if store.LoadHash() == "" || sender.count() != 1 {
		t.Fatal("successful retry must record hash and send once")
	}
}

// Seat 2 (isolation): CI/test/off instances never call the sender,
// for either entry point.
func TestIsolationNeverSends(t *testing.T) {
	cases := []struct {
		name     string
		env      map[string]string
		explicit bool
	}{
		{"notify off", map[string]string{"NOTIFY_ON": "0"}, true},
		{"notify off word", map[string]string{"NOTIFY_ON": "off"}, false},
		{"ci", map[string]string{"CI": "true"}, true},
		{"github actions", map[string]string{"GITHUB_ACTIONS": "true"}, true},
		{"test marker", map[string]string{"NOTIFY_TEST": "1"}, true},
		{"dry run", map[string]string{"NOTIFY_DRY_RUN": "1"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mode := DecideMode(tc.env, tc.explicit)
			if mode != ModeOff {
				t.Fatalf("mode = %v, want off", mode)
			}
			clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
			sender := &fakeSender{}
			g := newTestGate(mode, sender, clock, &MemoryStore{})
			if r := g.NotifySnapshot("boot", snap3()); r.Action != ActionIsolated {
				t.Fatalf("snapshot: %v", r.Action)
			}
			if r := g.NotifyHoneypot(DispRotated, false, Identity{Name: "x"}); r.Action != ActionIsolated {
				t.Fatalf("honeypot: %v", r.Action)
			}
			g.Tick()
			if sender.count() != 0 {
				t.Fatalf("isolated instance sent %d cards", sender.count())
			}
		})
	}
	// CI=false is not CI; explicit config is explicit; bare is zero-config.
	if m := DecideMode(map[string]string{"CI": "false"}, true); m != ModeExplicit {
		t.Fatalf("CI=false explicit: %v", m)
	}
	if m := DecideMode(map[string]string{}, false); m != ModeZeroConfig {
		t.Fatalf("bare env: %v", m)
	}
	if m := DecideMode(map[string]string{"NOTIFY_ON": "1"}, false); m != ModeZeroConfig {
		t.Fatalf("NOTIFY_ON=1 alone is not explicit config: %v", m)
	}
}

// Seat 2: zero-config sends the startup sequence (incomplete may
// upgrade once to complete) and then stops; honeypot still alerts
// under debounce.
func TestZeroConfigLimit(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	sender := &fakeSender{}
	g := newTestGate(ModeZeroConfig, sender, clock, &MemoryStore{})

	g.NotifySnapshot("boot", snap2Pending())
	clock.advance(121 * time.Second)
	g.Tick() // incomplete card
	if r := g.NotifySnapshot("relay-adopted", snap3()); r.Action != ActionSent {
		t.Fatalf("zero-config complete upgrade: %v, want sent", r.Action)
	}
	changed := snap3()
	changed.Nodes = []string{"vless://a2", "hysteria2://b", "vmess://c"}
	clock.advance(time.Hour)
	if r := g.NotifySnapshot("console-save", changed); r.Action != ActionIsolated {
		t.Fatalf("zero-config later change: %v, want isolated", r.Action)
	}
	if r := g.NotifyHoneypot(DispRotated, false, Identity{Name: "x"}); r.Action != ActionSent {
		t.Fatalf("zero-config honeypot: %v, want sent", r.Action)
	}
	if sender.count() != 3 {
		t.Fatalf("sent %d, want incomplete+complete+honeypot", sender.count())
	}
}

// Seat 2: honeypot alert debounce — 100 hits, at most first+summary.
func TestHoneypotDebounce100Hits(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	sender := &fakeSender{}
	g := newTestGate(ModeExplicit, sender, clock, &MemoryStore{})
	id := Identity{Name: "小影一号", Host: "203.0.113.7:443"}

	if r := g.NotifyHoneypot(DispRotated, false, id); r.Action != ActionSent {
		t.Fatalf("first hit: %v", r.Action)
	}
	for i := 0; i < 99; i++ {
		clock.advance(time.Second)
		if r := g.NotifyHoneypot(DispAlreadyHandled, false, id); r.Action != ActionMerged {
			t.Fatalf("hit %d: %v, want merged", i+2, r.Action)
		}
	}
	if sender.count() != 1 {
		t.Fatalf("inside window sent %d, want 1", sender.count())
	}
	clock.advance(10 * time.Minute)
	out := g.Tick()
	if len(out) != 1 || out[0].Action != ActionSent || out[0].Suppressed != 99 {
		t.Fatalf("summary tick: %+v", out)
	}
	if sender.count() != 2 || !strings.Contains(sender.card(1), "99") {
		t.Fatalf("want first+summary(99), got %d cards", sender.count())
	}
	// Next window: a fresh hit alerts immediately again.
	if r := g.NotifyHoneypot(DispRotated, false, id); r.Action != ActionSent {
		t.Fatalf("next window hit: %v", r.Action)
	}
}

// Seat 2: global bucket stops an unknown resend loop; honeypot
// first alert has minute priority but not hour priority.
func TestGlobalBucket(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	sender := &fakeSender{}
	g := New(Config{Mode: ModeExplicit, PerMinute: 2, PerHour: 3},
		sender.send, &MemoryStore{}, WithClock(clock.now), WithSleep(func(time.Duration) {}))

	for i := 0; i < 2; i++ {
		s := snap3()
		s.Nodes = []string{fmt.Sprintf("vless://n%d", i)}
		if r := g.NotifySnapshot("change", s); r.Action != ActionSent {
			t.Fatalf("snapshot %d: %v", i, r.Action)
		}
	}
	s := snap3()
	s.Nodes = []string{"vless://n2"}
	if r := g.NotifySnapshot("change", s); r.Action != ActionRateLimited {
		t.Fatalf("third snapshot in a minute: %v, want rate-limited", r.Action)
	}
	// Honeypot bypasses the minute limit...
	if r := g.NotifyHoneypot(DispRotated, false, Identity{Name: "x"}); r.Action != ActionSent {
		t.Fatalf("honeypot priority: %v", r.Action)
	}
	// ...but the hour cap (3) now blocks even honeypot summaries.
	clock.advance(11 * time.Minute)
	if r := g.NotifyHoneypot(DispRotated, false, Identity{Name: "x"}); r.Action != ActionRateLimited {
		t.Fatalf("honeypot over hour cap: %v, want rate-limited", r.Action)
	}
	if sender.count() != 3 {
		t.Fatalf("sent %d, want bucket cap 3", sender.count())
	}
}

// Seat 1/2: concurrent triggers of the same snapshot send once.
func TestConcurrentSameSnapshotSendsOnce(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	sender := &fakeSender{}
	g := newTestGate(ModeExplicit, sender, clock, &MemoryStore{})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g.NotifySnapshot("boot", snap3())
		}()
	}
	wg.Wait()
	if sender.count() != 1 {
		t.Fatalf("concurrent same snapshot sent %d, want 1", sender.count())
	}
}

func TestEmptySnapshotAndNilSender(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	sender := &fakeSender{}
	g := newTestGate(ModeExplicit, sender, clock, &MemoryStore{})
	if r := g.NotifySnapshot("boot", Snapshot{}); r.Action != ActionEmpty {
		t.Fatalf("empty snapshot: %v", r.Action)
	}
	// Nil sender wiring fails silent, never panics or dials.
	g2 := New(Config{Mode: ModeExplicit}, nil, nil, WithClock(clock.now))
	if r := g2.NotifySnapshot("boot", snap3()); r.Action != ActionIsolated {
		t.Fatalf("nil sender snapshot: %v", r.Action)
	}
	if r := g2.NotifyHoneypot(DispRotated, false, Identity{}); r.Action != ActionIsolated {
		t.Fatalf("nil sender honeypot: %v", r.Action)
	}
}

func TestPendingDeadline(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	sender := &fakeSender{}
	g := newTestGate(ModeExplicit, sender, clock, &MemoryStore{})
	if _, ok := g.PendingDeadline(); ok {
		t.Fatal("no work pending, deadline reported")
	}
	g.NotifySnapshot("boot", snap2Pending())
	d, ok := g.PendingDeadline()
	if !ok || !d.Equal(clock.t.Add(120*time.Second)) {
		t.Fatalf("deadline = %v ok=%v, want merge expiry", d, ok)
	}
}

func TestSnapshotCardEscapesAndIdentity(t *testing.T) {
	s := snap3()
	s.Identity.Name = "<b>evil</b>\nname"
	card := RenderSnapshotCard(s, time.Date(2026, 12, 13, 15, 46, 0, 0, time.UTC))
	if strings.Contains(card, "<b>evil</b>") {
		t.Fatal("identity not escaped")
	}
	if !strings.Contains(card, "2026-12-13 23:46:00 +08:00") {
		t.Fatalf("card time not UTC+8:\n%s", card)
	}
	if strings.Contains(card, "thin") || strings.Contains(card, "classic") || strings.Contains(card, "quick") {
		t.Fatal("card leaks deployment form/mode")
	}
}

// Panel-only / no-ingress states publish no nodes; the note-only
// card must still go out once and resend when the note changes
// (tunnel starting -> up), preserving the old reachNotifyNote path.
func TestNoteOnlySnapshot(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	sender := &fakeSender{}
	g := newTestGate(ModeExplicit, sender, clock, &MemoryStore{})
	s := Snapshot{Note: "面板入口隧道启动中", Identity: Identity{Name: "x"}}
	if r := g.NotifySnapshot("boot", s); r.Action != ActionSent {
		t.Fatalf("note-only snapshot: %v, want sent", r.Action)
	}
	if r := g.NotifySnapshot("refresh", s); r.Action != ActionDuplicate {
		t.Fatalf("same note: %v, want duplicate", r.Action)
	}
	s.Note = "面板入口隧道已通"
	if r := g.NotifySnapshot("relay-adopted", s); r.Action != ActionSent {
		t.Fatalf("changed note: %v, want sent", r.Action)
	}
	if sender.count() != 2 {
		t.Fatalf("sent %d, want 2", sender.count())
	}
}
