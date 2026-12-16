package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// Regression: honeypot alerts spammed the operator's Telegram
// (several in a minute). Chain: compiled default credentials made
// every unconfigured instance a live notifier, honeypot tests /
// CI boots never disabled notifications, and the alert debounce
// was per-runtimeState, so each fresh process alerted on its
// first hit. Fixes pinned here: defaults and non-loopback egress
// are off in test/CI form, and the debounce is process-wide with
// failure backoff instead of stamp rollback.

type tgCapture struct {
	mu     sync.Mutex
	bodies []string
	status int
}

func (c *tgCapture) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		c.mu.Lock()
		c.bodies = append(c.bodies, r.Form.Get("text"))
		status := c.status
		c.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			fmt.Fprint(w, `{"ok":false,"error_code":400}`)
			return
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (c *tgCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.bodies)
}

func (c *tgCapture) waitCount(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c.count() >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("captured %d telegram posts, want at least %d", c.count(), want)
}

func tgSpamEnv(t *testing.T, api string) {
	t.Helper()
	t.Setenv("NOTIFY_API", api)
	t.Setenv("TG_API_BASE", "")
	t.Setenv("ACCESS_TOKEN", "real-token")
	t.Setenv("HONEYPOT_TOKEN", "decoy-token")
}

func tgSpamHit(t *testing.T) {
	t.Helper()
	// A fresh state per hit: a fresh test/process/instance, the
	// exact shape that used to alert every time.
	s := &runtimeState{baseDir: tempDirRetry(t)}
	if s.subTokenAccepted("decoy-token") {
		t.Fatal("honeypot token accepted")
	}
}

func TestNotifyDefaultsAndEgressBlockedInTestForm(t *testing.T) {
	if !notifyTestForm() {
		t.Fatal("go test binary must read as test form")
	}
	// No credentials configured: compiled defaults must not apply.
	tgSpamEnv(t, "")
	t.Setenv("NOTIFY_TOKEN", "")
	t.Setenv("NOTIFY_CHAT", "")
	t.Setenv("TG_BOT_TOKEN", "")
	t.Setenv("TG_CHAT_ID", "")
	t.Setenv("NOTIFY_ON", "")
	t.Setenv("TG_NOTIFY", "")
	s := &runtimeState{baseDir: tempDirRetry(t)}
	if chat, token := s.tgCreds(); chat != "" || token != "" {
		t.Fatal("compiled default credentials applied in test form")
	}
	if s.tgNotifyEnabled() {
		t.Fatal("notifications enabled by defaults in test form")
	}
	// Explicit credentials still cannot reach the real API.
	t.Setenv("NOTIFY_TOKEN", "fake-bot-token")
	t.Setenv("NOTIFY_CHAT", "424242")
	if err := s.sendTelegramText("x"); err == nil {
		t.Fatal("non-loopback telegram egress allowed in test form")
	} else if te, ok := err.(*tgSendError); !ok || !te.permanent {
		t.Fatalf("egress block should be permanent, got %v", err)
	}
	// Loopback capture stays available for tests.
	cap := &tgCapture{}
	srv := cap.server(t)
	t.Setenv("NOTIFY_API", srv.URL)
	if err := s.sendTelegramText("x"); err != nil {
		t.Fatalf("loopback telegram egress blocked: %v", err)
	}
	if cap.count() != 1 {
		t.Fatalf("loopback captures = %d, want 1", cap.count())
	}
	// CI env spellings.
	for v, want := range map[string]bool{
		"true": true, "1": true, "yes": true, "on": true,
		"": false, "false": false, "0": false,
	} {
		if got := notifyEnvTruthy(v); got != want {
			t.Fatalf("notifyEnvTruthy(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestHoneypotAlertSharedDebounceAcrossStates(t *testing.T) {
	resetHoneypotAlertGate()
	t.Cleanup(resetHoneypotAlertGate)
	cap := &tgCapture{}
	srv := cap.server(t)
	tgSpamEnv(t, srv.URL)
	t.Setenv("NOTIFY_TOKEN", "fake-bot-token")
	t.Setenv("NOTIFY_CHAT", "424242")
	t.Setenv("NOTIFY_ON", "1")
	for i := 0; i < 3; i++ {
		tgSpamHit(t)
	}
	cap.waitCount(t, 1)
	// Settle: merged hits must not produce extra cards.
	time.Sleep(300 * time.Millisecond)
	if cap.count() != 1 {
		t.Fatalf("3 fresh-state hits sent %d alerts, want exactly 1", cap.count())
	}
	honeypotAlertGate.Lock()
	suppressed := honeypotAlertGate.suppressed
	honeypotAlertGate.Unlock()
	if suppressed != 2 {
		t.Fatalf("merged suppressed count = %d, want 2", suppressed)
	}
}

func TestHoneypotAlertFailureBacksOffNotResends(t *testing.T) {
	resetHoneypotAlertGate()
	t.Cleanup(resetHoneypotAlertGate)
	cap := &tgCapture{status: 400}
	srv := cap.server(t)
	tgSpamEnv(t, srv.URL)
	t.Setenv("NOTIFY_TOKEN", "fake-bot-token")
	t.Setenv("NOTIFY_CHAT", "424242")
	t.Setenv("NOTIFY_ON", "1")
	tgSpamHit(t)
	cap.waitCount(t, 1)
	// A permanent 400 verdict drops the alert: queueing it
	// would retry a card that can never land for the life of
	// the process. (Transient/429 queueing with capped
	// backoff is pinned in bugfix4_a_test.go.)
	time.Sleep(300 * time.Millisecond)
	pendingHoneypotMu.Lock()
	p := pendingHoneypot
	pendingHoneypotMu.Unlock()
	if p != nil {
		t.Fatalf("permanent failure queued for retry: %+v", p)
	}
	// A fresh hit after the failure merges; it must not re-alert
	// immediately (the old stamp rollback did exactly that).
	tgSpamHit(t)
	time.Sleep(300 * time.Millisecond)
	if cap.count() != 1 {
		t.Fatalf("hit after failed send re-alerted: %d posts, want 1", cap.count())
	}
}

func TestHoneypotPendingMergesAndFlushesOnce(t *testing.T) {
	resetHoneypotAlertGate()
	t.Cleanup(resetHoneypotAlertGate)
	cap := &tgCapture{}
	srv := cap.server(t)
	tgSpamEnv(t, srv.URL)
	t.Setenv("NOTIFY_TOKEN", "fake-bot-token")
	t.Setenv("NOTIFY_CHAT", "424242")
	t.Setenv("NOTIFY_ON", "0")
	for i := 0; i < 3; i++ {
		tgSpamHit(t)
	}
	time.Sleep(200 * time.Millisecond)
	if cap.count() != 0 {
		t.Fatalf("alert sent while notifications off: %d", cap.count())
	}
	pendingHoneypotMu.Lock()
	queued := pendingHoneypot != nil
	pendingHoneypotMu.Unlock()
	if !queued {
		t.Fatal("hits while notifications off were not queued")
	}
	if err := os.Setenv("NOTIFY_ON", "1"); err != nil {
		t.Fatal(err)
	}
	s := &runtimeState{baseDir: tempDirRetry(t)}
	s.flushPendingHoneypotAlert()
	cap.waitCount(t, 1)
	s.flushPendingHoneypotAlert()
	time.Sleep(300 * time.Millisecond)
	if cap.count() != 1 {
		t.Fatalf("pending flush sent %d alerts, want exactly 1", cap.count())
	}
	cap.mu.Lock()
	body := cap.bodies[0]
	cap.mu.Unlock()
	if !strings.Contains(body, "另有 2 次命中已合并") {
		t.Fatalf("flushed card lost the merged count: %q", body)
	}
}
