package main

import (
	"testing"
	"time"
)

// H: syncUDPHeartbeat must compute `want` while holding h.mu.
// Computing it before the lock let a watcher tick sample the old
// form, block behind a concurrent stop/sync, then act on the stale
// verdict -- binding the standalone heartbeat onto a port HY2 had
// just taken back (or closing a listener that had just become
// wanted). Holding h.mu here stands in for that concurrent holder:
// the form flips while sync is queued, and sync must obey the form
// as of lock acquisition, not as of call time.
func TestBugfix2HSyncHeartbeatWantUnderLock(t *testing.T) {
	t.Setenv("UDP_GAME", "")

	setForm := func(s *runtimeState, runUDP, liveUDP bool) {
		r := s.reach()
		r.mu.Lock()
		r.formInit = true
		r.form = reachForm{runUDP: runUDP}
		r.engineBuilt = true
		r.engineForm = reachForm{runUDP: runUDP}
		r.liveUDP = liveUDP
		r.rebuildPending = false
		r.mu.Unlock()
		// The form flip is the transition that re-decides UDP
		// ownership (udp_owner.go); poking reach fields alone
		// no longer moves the owner.
		prov := s.buildUDPPlan(runUDP, true)
		if runUDP && !liveUDP {
			// provisional reservation only
		} else {
			s.settleUDPPlan(prov, liveUDP)
		}
	}
	listening := func(s *runtimeState) bool {
		h := s.heartbeat()
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.conn != nil
	}
	// queuedSync runs sync behind a held h.mu, flips the form
	// while it is queued, then releases it.
	queuedSync := func(s *runtimeState, flip func()) {
		h := s.heartbeat()
		h.mu.Lock()
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.syncUDPHeartbeat()
		}()
		// Let the goroutine reach the lock (old code sampled
		// `want` before blocking here).
		time.Sleep(150 * time.Millisecond)
		flip()
		h.mu.Unlock()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("syncUDPHeartbeat did not return (deadlock?)")
		}
	}

	// HY2 off -> on while sync is queued: must not bind.
	s := &runtimeState{runtimeDir: tempDirRetry(t), hy2Port: freeUDPPort(t)}
	setForm(s, false, false)
	if !s.udpHeartbeatWanted() {
		t.Fatal("precondition: heartbeat should be wanted with HY2 off")
	}
	queuedSync(s, func() { setForm(s, true, true) })
	defer s.stopUDPHeartbeat()
	if listening(s) {
		t.Fatal("stale want=true bound heartbeat after HY2 took the port back")
	}

	// HY2 on -> off while sync is queued: must bind.
	s2 := &runtimeState{runtimeDir: tempDirRetry(t), hy2Port: freeUDPPort(t)}
	setForm(s2, true, true)
	if s2.udpHeartbeatWanted() {
		t.Fatal("precondition: heartbeat should not be wanted with HY2 live")
	}
	queuedSync(s2, func() { setForm(s2, false, false) })
	defer s2.stopUDPHeartbeat()
	if !listening(s2) {
		t.Fatalf("stale want=false left port ownerless after HY2 off: %s", s2.udpHeartbeatStatus())
	}
}
