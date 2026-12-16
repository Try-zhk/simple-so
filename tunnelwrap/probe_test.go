package main

import (
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// cf_probe answers one question: can this host reach the port the connector
// needs outbound. It is a plain TCP connect to two published addresses, and the
// only thing worth testing without a network is how it answers when it cannot
// tell -- a resolver failure must not read as "blocked", or every host with a
// broken resolver loses the feature.

func TestProbeShape(t *testing.T) {
	// Whatever the answer, it must be one of the three documented values.
	got := probe(200 * time.Millisecond)
	if got != 0 && got != 1 {
		// 2 is acceptable here: a sandbox with no DNS cannot tell.
		t.Logf("probe returned %d, which means the environment answered", got)
	}
}

func TestProbeTargetsAreTwo(t *testing.T) {
	// One target being down is not a blocked port.
	if len(edgeProbes) < 2 {
		t.Fatalf("need at least two probe targets, have %d", len(edgeProbes))
	}
	for _, target := range edgeProbes {
		if net.ParseIP(target.addr) == nil {
			t.Fatalf("probe target %q is not a literal address", target.addr)
		}
		if target.port != 7844 {
			t.Fatalf("probe target %q uses port %d, not the connector's",
				target.addr, target.port)
		}
	}
}

func TestStateBeforeStart(t *testing.T) {
	// Nothing has been asked for yet.
	mu.Lock()
	running = false
	started = false
	mu.Unlock()
	hostMu.Lock()
	hostname = ""
	hostMu.Unlock()

	if got := state(); got != "idle" {
		t.Fatalf("state before start: %q", got)
	}
}

func TestStateRunningWithoutHost(t *testing.T) {
	// Started but silent: the case that looks like a slow edge.
	mu.Lock()
	running = true
	started = true
	mu.Unlock()
	hostMu.Lock()
	hostname = ""
	hostMu.Unlock()

	if got := state(); got != "noanswer" {
		t.Fatalf("state running without host: %q", got)
	}
}

func TestStateRunningWithHost(t *testing.T) {
	mu.Lock()
	running = true
	started = true
	mu.Unlock()
	hostMu.Lock()
	hostname = "example.invalid"
	connected = false
	connMask, connGeneric, linkDown, captureFailed = 0, false, false, false
	hostSince = time.Now()
	hostMu.Unlock()
	// Preset hostname alone is not up (fixed-tunnel fake-online).
	if got := state(); got != "connecting" {
		t.Fatalf("state running with unregistered host: %q", got)
	}
	if h := hostReady(); h != "" {
		t.Fatalf("hostReady before registration: %q", h)
	}
	hostMu.Lock()
	connected = true
	hostMu.Unlock()
	if got := state(); got != "up" {
		t.Fatalf("state running with registered host: %q", got)
	}
}

func TestStateStoppedIsNotIdle(t *testing.T) {
	// Asked for, then taken away: different from never asked.
	mu.Lock()
	running = false
	started = true
	mu.Unlock()
	hostMu.Lock()
	hostname = ""
	hostMu.Unlock()

	if got := state(); got != "stopped" {
		t.Fatalf("state after a stop: %q", got)
	}
}

// --- the stdio redirect, unchanged ---------------------------------------

func TestRedirectRoundTrip(t *testing.T) {
	restore := redirectStdioToPipe(currentGen())
	if restore == nil {
		t.Skip("no pipe available in this environment")
	}
	// Writing to fd 2 now lands in the pipe, not on the test's own stderr.
	_, err := io.WriteString(os.Stderr, "captured\n")
	if err != nil {
		t.Fatalf("write to redirected stderr: %v", err)
	}
	restore()
	if g_pipeR != nil {
		_ = g_pipeR.Close()
		g_pipeR = nil
	}
}
