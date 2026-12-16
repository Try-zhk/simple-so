package main

// Bug-hunt4 group B regressions (tunnelwrap segment).

import (
	"testing"
	"time"
)

// Partial stdio redirect: capture counts only when fd 2 was
// redirected.
func TestBugfix3BStdioCaptureOKPartial(t *testing.T) {
	if stdioCaptureOK([]int{1}) {
		t.Fatal("fd1-only redirect counted as capture")
	}
	if !stdioCaptureOK([]int{2}) || !stdioCaptureOK([]int{1, 2}) {
		t.Fatal("fd2 redirect not counted as capture")
	}
	if stdioCaptureOK(nil) {
		t.Fatal("empty redirect counted as capture")
	}
	restore, captureOK := redirectStdioToPipeFull(currentGen())
	if restore == nil {
		t.Skip("no pipe available in this environment")
	}
	if !captureOK {
		t.Fatal("full redirect reported capture failure")
	}
	restore()
	stdioMu.Lock()
	if g_pipeR != nil {
		_ = g_pipeR.Close()
		g_pipeR = nil
	}
	stdioMu.Unlock()
}

// Self-death restores stdio without waiting for cf_stop;
// a stale generation restores nothing.
func TestBugfix3BConnectorExitedRestoresStdio(t *testing.T) {
	resetConnectorState(t)
	restored := make(chan struct{}, 2)
	stdioMu.Lock()
	oldRestore, oldGen := g_restoreStdio, g_stdioGen
	g_restoreStdio = func() { restored <- struct{}{} }
	g_stdioGen = 77
	stdioMu.Unlock()
	t.Cleanup(func() {
		stdioMu.Lock()
		g_restoreStdio, g_stdioGen = oldRestore, oldGen
		stdioMu.Unlock()
	})
	mu.Lock()
	gen, running, started = 77, true, true
	mu.Unlock()
	hostMu.Lock()
	hostname = "sim-aaa.trycloudflare.com"
	connected = true
	linkDown = false
	hostMu.Unlock()

	connectorExited(76) // stale generation
	select {
	case <-restored:
		t.Fatal("stale generation restored stdio")
	default:
	}
	connectorExited(77)
	select {
	case <-restored:
	default:
		t.Fatal("self-death did not restore stdio")
	}
	mu.Lock()
	stillRunning := running
	mu.Unlock()
	if stillRunning {
		t.Fatal("running still set after exit")
	}
	if h := hostReady(); h != "" {
		t.Fatalf("hostReady=%q after death", h)
	}
}

// Slow cf_stop exit: stdio is restored only when the
// connector actually leaves, never on a timer.
func TestBugfix3BStopSlowExitNoForceRestore(t *testing.T) {
	resetConnectorState(t)
	oldWait := cfStopWait
	cfStopWait = 20 * time.Millisecond
	t.Cleanup(func() { cfStopWait = oldWait })
	restored := make(chan struct{}, 2)
	stdioMu.Lock()
	oldRestore, oldGen := g_restoreStdio, g_stdioGen
	g_restoreStdio = func() { restored <- struct{}{} }
	g_stdioGen = 88
	stdioMu.Unlock()
	t.Cleanup(func() {
		stdioMu.Lock()
		g_restoreStdio, g_stdioGen = oldRestore, oldGen
		stdioMu.Unlock()
	})
	mu.Lock()
	gen, running, started = 88, true, true
	quit = make(chan struct{})
	done = make(chan struct{})
	doneCh := done
	mu.Unlock()
	if rc := cf_stop(); rc != 2 {
		t.Fatalf("cf_stop rc=%d, want 2 (still exiting)", rc)
	}
	// Well past cfStopWait, connector still exiting: no restore.
	time.Sleep(120 * time.Millisecond)
	select {
	case <-restored:
		t.Fatal("stdio force-restored while connector still exiting")
	default:
	}
	close(doneCh)
	select {
	case <-restored:
	case <-time.After(2 * time.Second):
		t.Fatal("stdio not restored after connector exit")
	}
}
