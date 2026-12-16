package main

// Bug-hunt round 3, group B: the watchHost chain was unreachable on
// a real connector because this module only ever recorded the first
// hostname and never reset `connected`. These tests drive the real
// observation path (observeConnectorOutput / drain), not a fake
// plugin, so the chain is pinned where it actually broke.

import (
	"os"
	"testing"
	"time"
)

// resetConnectorState puts the module globals into a running,
// empty state and restores them afterwards: the other tests in
// this package set the same globals directly.
func resetConnectorState(t *testing.T) int {
	t.Helper()
	mu.Lock()
	oldGen, oldRunning, oldStarted := gen, running, started
	oldQuit, oldDone := quit, done
	gen, running, started = 41, true, true
	quit, done = nil, nil
	mu.Unlock()
	hostMu.Lock()
	oldHost, oldConnected := hostname, connected
	oldMask, oldGeneric, oldDown := connMask, connGeneric, linkDown
	oldCapture, oldSince := captureFailed, hostSince
	hostname, connected = "", false
	connMask, connGeneric, linkDown = 0, false, false
	captureFailed, hostSince = false, time.Time{}
	hostMu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		gen, running, started = oldGen, oldRunning, oldStarted
		quit, done = oldQuit, oldDone
		mu.Unlock()
		hostMu.Lock()
		hostname, connected = oldHost, oldConnected
		connMask, connGeneric, linkDown = oldMask, oldGeneric, oldDown
		captureFailed, hostSince = oldCapture, oldSince
		hostMu.Unlock()
	})
	return 41
}

func observe(t *testing.T, gen int, lines string) {
	t.Helper()
	observeConnectorOutput([]byte(lines), gen, false)
}

// A reconnect prints a new quick-tunnel hostname; it must replace
// the old one so the host watcher can republish it.
func TestBugfix2BHostnameChangeReplacesOld(t *testing.T) {
	g := resetConnectorState(t)
	observe(t, g, "INF Your quick Tunnel has been created! Visit it at https://aaa.trycloudflare.com\n")
	observe(t, g, "INF Registered tunnel connection connIndex=0 protocol=http2\n")
	if h := hostReady(); h != "aaa.trycloudflare.com" {
		t.Fatalf("hostReady=%q, want aaa", h)
	}
	observe(t, g, "INF Your quick Tunnel has been created! Visit it at https://bbb.trycloudflare.com\n")
	if h := hostReady(); h != "bbb.trycloudflare.com" {
		t.Fatalf("hostReady=%q, want bbb (hostname change ignored)", h)
	}
}

// One of several connections terminating is routine; the last one
// going away unpublishes, and a fresh registration republishes.
func TestBugfix2BDisconnectResetsConnected(t *testing.T) {
	g := resetConnectorState(t)
	observe(t, g, "INF Registered tunnel connection connIndex=0\n"+
		"INF Registered tunnel connection connIndex=1\n"+
		"INF Visit it at https://aaa.trycloudflare.com\n")
	if h := hostReady(); h == "" {
		t.Fatal("host not ready after registration")
	}
	observe(t, g, "ERR Connection terminated error=boom connIndex=0\n")
	if h := hostReady(); h == "" {
		t.Fatal("one of two connections dropping unpublished the host")
	}
	observe(t, g, "INF Lost connection with the edge connIndex=1\n")
	if h := hostReady(); h != "" {
		t.Fatalf("hostReady=%q after last disconnect, want empty", h)
	}
	if st := state(); st != "connecting" {
		t.Fatalf("state=%q while reconnecting, want connecting", st)
	}
	observe(t, g, "INF Registered tunnel connection connIndex=1\n")
	if h := hostReady(); h != "aaa.trycloudflare.com" {
		t.Fatalf("hostReady=%q after re-register, want aaa back", h)
	}
}

// A known disconnect defeats the 45s fallback, and with capture
// working the fallback no longer publishes an unregistered fixed
// hostname at all. It survives only for a failed stdio redirect.
func TestBugfix2BFallbackOnlyWhenCaptureFailed(t *testing.T) {
	g := resetConnectorState(t)
	hostMu.Lock()
	hostname = "fixed.example.com"
	hostSince = time.Now().Add(-time.Minute)
	hostMu.Unlock()
	if h := hostReady(); h != "" {
		t.Fatalf("unregistered fixed host published: %q", h)
	}
	hostMu.Lock()
	captureFailed = true
	hostMu.Unlock()
	if h := hostReady(); h != "fixed.example.com" {
		t.Fatalf("capture-failed fallback lost: %q", h)
	}
	observe(t, g, "INF Unregistered tunnel connection connIndex=0\n")
	if h := hostReady(); h != "" {
		t.Fatalf("known disconnect still published via fallback: %q", h)
	}
}

// cf_stop clears the hostname: a watcher polling cf_host after a
// deliberate stop must not read the old name back and resurrect it.
func TestBugfix2BStopClearsHostname(t *testing.T) {
	resetConnectorState(t)
	mu.Lock()
	quit = make(chan struct{})
	done = make(chan struct{})
	close(done)
	mu.Unlock()
	hostMu.Lock()
	hostname = "aaa.trycloudflare.com"
	connected = true
	hostMu.Unlock()
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
	if h := hostReady(); h != "" {
		t.Fatalf("hostReady=%q after stop, want empty", h)
	}
	hostMu.Lock()
	left := hostname
	hostMu.Unlock()
	if left != "" {
		t.Fatalf("hostname %q retained after stop", left)
	}
}

// Buffered output from a stale generation, or after the connector
// stopped, applies nothing.
func TestBugfix2BStaleOutputIgnored(t *testing.T) {
	g := resetConnectorState(t)
	observe(t, g+1, "INF Registered tunnel connection connIndex=0\n"+
		"INF Visit it at https://aaa.trycloudflare.com\n")
	if h := hostReady(); h != "" {
		t.Fatalf("stale generation published %q", h)
	}
	mu.Lock()
	running = false
	mu.Unlock()
	observe(t, g, "INF Registered tunnel connection connIndex=0\n"+
		"INF Visit it at https://aaa.trycloudflare.com\n")
	if h := hostReady(); h != "" {
		t.Fatalf("stopped connector published %q", h)
	}
}

// Events split across pipe reads are reassembled from the tail
// overlap, in order, through the real drain.
func TestBugfix2BDrainSplitChunks(t *testing.T) {
	g := resetConnectorState(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	doneCh := make(chan struct{})
	go func() { drain(r, g); close(doneCh) }()
	_, _ = w.WriteString("INF Registered tunnel conn")
	_, _ = w.WriteString("ection connIndex=0 protocol=http2\n")
	_, _ = w.WriteString("INF Visit it at https://aaa.trycloud")
	_, _ = w.WriteString("flare.com\n")
	_, _ = w.WriteString("2026-12-15 00:00:00 driftline status players_online=1 capacity=32 uptime_s=9 scores=0\n")
	_ = w.Close()
	<-doneCh
	_ = r.Close()
	if h := hostReady(); h != "aaa.trycloudflare.com" {
		t.Fatalf("hostReady=%q after split chunks, want aaa", h)
	}
}

// An unknown-index disconnect clears only the generic slot; known
// connections keep the link up.
func TestBugfix2BGenericDisconnectKeepsKnown(t *testing.T) {
	g := resetConnectorState(t)
	observe(t, g, "INF Registered tunnel connection connIndex=0\n"+
		"INF Registered tunnel connection\n"+
		"INF Visit it at https://aaa.trycloudflare.com\n")
	observe(t, g, "INF Unregistered tunnel connection\n")
	if h := hostReady(); h == "" {
		t.Fatal("generic disconnect unpublished a known connection")
	}
	observe(t, g, "ERR Connection terminated error=boom connIndex=0\n")
	if h := hostReady(); h != "" {
		t.Fatalf("hostReady=%q after all connections gone", h)
	}
}

// Simple logic: a named tunnel token with no hostname (half
// pair) degrades to a quick tunnel instead of refusing.
func TestBugfix2BTokenWithoutDomainDegradesQuick(t *testing.T) {
	resetStartStateForTest(t)
	_, captured := bugfix9Stub(t)
	for _, k := range []string{"TUNNEL_TOKEN", "TUNNEL_SECRET", "ARGO_AUTH",
		"PUBLIC_HOST", "ARGO_DOMAIN", "TUNNEL_MODE"} {
		t.Setenv(k, "")
	}
	t.Setenv("TUNNEL_SECRET", "dummy")
	if rc := start("http://127.0.0.1:3000"); rc != 0 {
		t.Fatalf("start with token but no domain rc=%d, want quick start", rc)
	}
	c := bugfix9WaitCapture(t, captured)
	if !bugfix9ArgsContain(c.args, "--url") || bugfix9ArgsContain(c.args, "run") {
		t.Fatalf("orphan-token args=%v, want --url quick tunnel", c.args)
	}
	if got := state(); got == "nodomain" {
		t.Fatal("orphan token still latched nodomain refusal")
	}
	if le := bugfix9LastErr(); le == "nodomain" {
		t.Fatal("orphan token still latched nodomain lastErr")
	}
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
}

// RESOURCE_TIER sizes this runtime too; explicit LOW_MEM wins.
func TestBugfix2BResourceTier(t *testing.T) {
	cases := []struct {
		raw, tier string
		limit     int64
		want      bool
	}{
		{"", "strict", 512 << 20, true},
		{"", "128", 512 << 20, true},
		{"", "roomy", 128 << 20, false},
		{"", "full", 128 << 20, false},
		{"", "auto", 128 << 20, true},
		{"0", "strict", 128 << 20, false},
		{"1", "roomy", 512 << 20, true},
	}
	for _, c := range cases {
		if got := lowMemDecisionTier(c.raw, c.tier, c.limit); got != c.want {
			t.Errorf("lowMemDecisionTier(%q,%q,%d)=%v want %v",
				c.raw, c.tier, c.limit, got, c.want)
		}
	}
}

// The connector heap limit scales with the cgroup tier instead of
// pinning every low-memory panel to the 128 MiB tier's 20 MiB.
func TestBugfix2BTunnelMemLimitScales(t *testing.T) {
	cases := []struct {
		limit int64
		want  int64
	}{
		{0, 20 << 20},
		{64 << 20, 12 << 20},
		{96<<20 - 1, 12 << 20},
		{96 << 20, 16 << 20},
		{128<<20 - 1, 16 << 20},
		{128 << 20, 20 << 20},
		{160 << 20, 20 << 20},
		{192 << 20, 20 << 20},
		{512 << 20, 20 << 20},
	}
	for _, c := range cases {
		if got := tunnelMemLimit(c.limit); got != c.want {
			t.Errorf("tunnelMemLimit(%d)=%d want %d", c.limit, got, c.want)
		}
	}
}

// hostReady checks running itself: cached hostname+connected from
// a connector that already stopped/died is not publishable.
func TestBugfix2BHostReadyRequiresRunning(t *testing.T) {
	resetConnectorState(t)
	hostMu.Lock()
	hostname = "aaa.trycloudflare.com"
	connected = true
	hostMu.Unlock()
	if h := hostReady(); h == "" {
		t.Fatal("running connector host not ready")
	}
	mu.Lock()
	running = false
	mu.Unlock()
	if h := hostReady(); h != "" {
		t.Fatalf("hostReady=%q while not running, want empty", h)
	}
}

// cf_stop order: closeQuit, bounded wait for done, then restore
// stdio -- synchronously when the connector exits in time, via a
// generation-tagged goroutine when it does not.
func TestBugfix2BStopWaitsDoneBeforeRestore(t *testing.T) {
	resetConnectorState(t)
	oldWait := cfStopWait
	cfStopWait = 50 * time.Millisecond
	t.Cleanup(func() { cfStopWait = oldWait })

	restored := make(chan struct{}, 2)
	stdioMu.Lock()
	oldRestore, oldGen := g_restoreStdio, g_stdioGen
	g_restoreStdio = func() { restored <- struct{}{} }
	g_stdioGen = 41
	stdioMu.Unlock()
	t.Cleanup(func() {
		stdioMu.Lock()
		g_restoreStdio, g_stdioGen = oldRestore, oldGen
		stdioMu.Unlock()
	})

	// Connector exits promptly: restore happens before cf_stop
	// returns, not in a later goroutine.
	mu.Lock()
	quit = make(chan struct{})
	done = make(chan struct{})
	close(done)
	mu.Unlock()
	if rc := cf_stop(); rc != 0 {
		t.Fatalf("cf_stop rc=%d", rc)
	}
	select {
	case <-restored:
	default:
		t.Fatal("stdio not restored synchronously after done")
	}

	// Connector hangs: cf_stop returns after the bounded wait
	// without restoring, then restores once done finally closes.
	mu.Lock()
	gen, running, started = 41, true, true
	quit = make(chan struct{})
	done = make(chan struct{})
	doneCh := done
	mu.Unlock()
	stdioMu.Lock()
	g_restoreStdio = func() { restored <- struct{}{} }
	g_stdioGen = 41
	stdioMu.Unlock()
	start := time.Now()
	if rc := cf_stop(); rc != 2 {
		t.Fatalf("cf_stop (hanging) rc=%d, want 2 (still exiting)", rc)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("cf_stop blocked %v on a hanging connector", elapsed)
	}
	select {
	case <-restored:
		t.Fatal("stdio restored before the connector exited")
	default:
	}
	close(doneCh)
	select {
	case <-restored:
	case <-time.After(3 * time.Second):
		t.Fatal("stdio not restored after late exit")
	}
}
